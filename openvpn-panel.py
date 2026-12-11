#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpenVPN 管理面板
  - 客户端配置下载（autologin，证书认证，无需账号密码）
  - 新建客户端（调用 openvpn-ce.sh add-client）
  - 域名白名单管理（只允许白名单域名，其余通过 dnsmasq 返回 0.0.0.0 阻断）

仅依赖 Python 标准库。
"""

import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_CONFIG_PATH = "/etc/openvpn-panel/config.json"
CONFIG_PATH = os.environ.get("PANEL_CONFIG", DEFAULT_CONFIG_PATH)

SESSION_TTL = 8 * 3600          # 会话有效期
LOGIN_MAX_FAILS = 5             # 连续失败次数上限
LOGIN_LOCK_SECONDS = 300        # 触发后锁定时长

_sessions = {}                  # token -> expire_ts
_fails = {}                     # ip -> [count, lock_until]


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    cfg.setdefault("port", 8080)
    cfg.setdefault("bind", "0.0.0.0")
    cfg.setdefault("clients_dir", "/root/openvpn-clients")
    cfg.setdefault("whitelist_file", "/etc/openvpn-panel/whitelist.txt")
    cfg.setdefault("dnsmasq_conf", "/etc/dnsmasq.d/openvpn-whitelist.conf")
    cfg.setdefault("upstream_dns", "1.1.1.1")
    cfg.setdefault("vpn_gateway", "10.8.0.1")
    cfg.setdefault("apply_command", "systemctl reload-or-restart dnsmasq")
    cfg.setdefault("ce_script", "/usr/local/sbin/openvpn-ce.sh")
    cfg.setdefault("tls_cert", "")
    cfg.setdefault("tls_key", "")
    # dns_mode: split=分流（正常解析，国内网站不受影响） / whitelist=只放行白名单
    cfg.setdefault("dns_mode", "split")
    cfg.setdefault("cn_dns", "223.5.5.5")
    # 自定义分流规则: [{"target": "example.com", "via": "vpn"|"direct", "ips": [...]}]
    cfg.setdefault("routes", [])
    cfg.setdefault("routes_file", "/etc/openvpn/ce-extra-routes.conf")
    return cfg


def verify_password(cfg, password):
    stored = cfg.get("password_hash", "")
    parts = stored.split("$")
    if len(parts) != 3 or parts[0] != "sha256":
        return False
    salt = parts[1]
    expect = parts[2]
    calc = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return hmac.compare_digest(calc, expect)


def make_password_hash(password):
    salt = secrets.token_hex(16)
    h = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return "sha256$%s$%s" % (salt, h)


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


# ---------------------------------------------------------------------------
# 白名单
# ---------------------------------------------------------------------------
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")

# 分流模式下，这些域名后缀交给国内 DNS 解析（就近节点，速度更快）
CN_DOMAIN_SUFFIXES = [
    "cn",
    "baidu.com", "bdstatic.com", "bdimg.com",
    "qq.com", "gtimg.com", "qpic.com", "tencent.com", "weixin.com",
    "taobao.com", "tmall.com", "alicdn.com", "aliyun.com", "alipay.com",
    "alibaba.com", "aliimg.com", "taobao.net",
    "jd.com", "360buyimg.com", "jdpay.com",
    "bilibili.com", "hdslb.com", "bilivideo.com",
    "zhihu.com", "zhimg.com",
    "douyin.com", "bytedance.com", "toutiao.com", "ixigua.com", "feishu.cn",
    "weibo.com", "weibo.cn", "sina.com.cn", "sinaimg.cn", "sina.cn",
    "163.com", "126.net", "netease.com", "yeah.net",
    "sohu.com", "iqiyi.com", "youku.com", "mgtv.com",
    "meituan.com", "dianping.com", "ele.me", "ctrip.com", "qunar.com",
    "12306.cn", "amap.com", "autonavi.com", "didiglobal.com",
    "mi.com", "xiaomi.com", "miui.com", "huawei.com", "hicloud.com",
    "oppo.com", "vivo.com", "kuaishou.com", "douban.com",
    "csdn.net", "gitee.com", "cnblogs.com", "51cto.com", "oschina.net",
    "aliyuncs.com", "myqcloud.com", "qcloud.com", "jianshu.com",
]


def read_whitelist(cfg):
    path = cfg["whitelist_file"]
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            d = line.strip().lower()
            if d and not d.startswith("#"):
                out.append(d)
    return out


def write_whitelist(cfg, domains):
    path = cfg["whitelist_file"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# OpenVPN 域名白名单（每行一个，由管理面板维护）\n")
        for d in domains:
            f.write(d + "\n")
    os.replace(tmp, path)


def render_dnsmasq_conf(cfg, domains):
    """生成 dnsmasq 配置

    split     : 正常解析，国内域名走国内 DNS、其余走上游；不阻断任何域名，
                谁走 VPN 由客户端路由决定（推荐，国内网站不受影响）
    whitelist : 只放行白名单，其余全部返回 0.0.0.0
    """
    mode = cfg.get("dns_mode", "split")
    head = [
        "# 由 OpenVPN 管理面板生成，请勿手工编辑",
        "# 生成时间: %s" % time.strftime("%Y-%m-%d %H:%M:%S"),
        "# 模式: %s" % ("分流（不阻断任何域名）" if mode == "split"
                        else "白名单管控（其余域名全部阻断）"),
        "",
        "# 只监听 VPN 内网网关，不影响宿主其他网卡",
        "listen-address=%s" % cfg["vpn_gateway"],
        "bind-dynamic",
        "no-resolv",
        "no-hosts",
        "cache-size=2000",
        "",
    ]

    if mode == "split":
        lines = head + ["# 国内域名：交给国内 DNS，解析到就近节点", ]
        cn_dns = cfg.get("cn_dns", "")
        if cn_dns:
            for suf in CN_DOMAIN_SUFFIXES:
                lines.append("server=/%s/%s" % (suf, cn_dns))
            lines.append("")
        lines.append("# 其余域名：走上游（经 VPN 出去，无污染）")
        lines.append("server=%s" % cfg["upstream_dns"])
        lines.append("")
        return "\n".join(lines)

    lines = head + [
        "# 兜底：所有未命中白名单的域名一律返回 0.0.0.0（阻断）",
        "address=/#/0.0.0.0",
        "",
        "# 白名单：转发到上游 DNS",
    ]
    upstream = cfg["upstream_dns"]
    for d in domains:
        lines.append("server=/%s/%s" % (d, upstream))
    lines.append("")
    return "\n".join(lines)


def apply_dnsmasq(cfg, domains):
    conf = render_dnsmasq_conf(cfg, domains)
    path = cfg["dnsmasq_conf"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(conf)
    os.replace(tmp, path)

    try:
        proc = subprocess.run(
            cfg["apply_command"], shell=True,
            capture_output=True, text=True, timeout=30,
        )
        ok = proc.returncode == 0
        return ok, (proc.stdout + proc.stderr).strip()[:800]
    except Exception as e:  # noqa: BLE001
        return False, str(e)


# ---------------------------------------------------------------------------
# 自定义分流规则（域名 / IP）
# ---------------------------------------------------------------------------
IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
CIDR_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}$")


def _valid_ipv4(s):
    parts = s.split(".")
    return len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def resolve_target(target):
    """IP / CIDR / 域名 → (类型, [IP...])；失败返回 (None, 原因)"""
    t = target.strip()
    if CIDR_RE.match(t):
        ip, pfx = t.split("/")
        if not _valid_ipv4(ip) or not 0 <= int(pfx) <= 32:
            return None, "CIDR 不合法"
        return "cidr", [t]
    if IPV4_RE.match(t):
        if not _valid_ipv4(t):
            return None, "IP 不合法"
        return "ip", [t]
    if not DOMAIN_RE.match(t):
        return None, "既不是 IP/CIDR，也不是合法域名"
    try:
        infos = socket.getaddrinfo(t, None, socket.AF_INET)
    except OSError as e:
        return None, "解析失败（%s）" % e
    ips = sorted({i[4][0] for i in infos})
    if not ips:
        return None, "没有 A 记录"
    return "domain", ips


def write_routes_file(cfg):
    """把自定义规则写成 openvpn-ce.sh 认识的格式"""
    path = cfg["routes_file"]
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    lines = ["# 由 OpenVPN 管理面板生成，请勿手工编辑",
             "# via = 走 VPN，direct = 直连"]
    n = 0
    for e in cfg.get("routes", []):
        tag = "via" if e.get("via") == "vpn" else "direct"
        for ip in e.get("ips", []):
            lines.append("%s %s" % (tag, ip))
            n += 1
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, path)
    return n


def regenerate_clients(cfg):
    """重新导出所有 .ovpn，让新规则生效"""
    names = [c["name"] for c in list_clients(cfg)]
    if not names:
        return True, "规则已保存（还没有客户端，下次新建时生效）"
    failed = []
    for n in names:
        ok, out = create_client(cfg, n)
        if not ok:
            failed.append("%s（%s）" % (n, out[-100:]))
    if failed:
        return False, "规则已保存，但重新生成失败: " + "；".join(failed)
    return True, "规则已保存，%d 个客户端配置已重新生成，请重新下载 .ovpn" % len(names)


# ---------------------------------------------------------------------------
# 客户端
# ---------------------------------------------------------------------------
CLIENT_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def list_clients(cfg):
    d = cfg["clients_dir"]
    if not os.path.isdir(d):
        return []
    out = []
    for name in sorted(os.listdir(d)):
        if not name.endswith(".ovpn"):
            continue
        p = os.path.join(d, name)
        try:
            st = os.stat(p)
        except OSError:
            continue
        out.append({
            "name": name[:-5],
            "size": st.st_size,
            "mtime": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
        })
    return out


def create_client(cfg, name):
    script = cfg["ce_script"]
    if not os.path.exists(script):
        return False, "未找到 %s，请先部署 openvpn-ce.sh" % script
    try:
        proc = subprocess.run(
            ["bash", script, "add-client", name],
            capture_output=True, text=True, timeout=120,
        )
        ok = proc.returncode == 0
        return ok, (proc.stdout + proc.stderr).strip()[-800:]
    except Exception as e:  # noqa: BLE001
        return False, str(e)


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
CSS = """
:root{--bg:#f6f7f9;--card:#fff;--line:#e3e6ea;--text:#1f2328;--muted:#656d76;
--accent:#2563eb;--danger:#dc2626;--ok:#15803d;--warn:#b45309}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:920px;margin:0 auto;padding:24px 16px 60px}
h1{font-size:20px;margin:0 0 4px}
h2{font-size:15px;margin:0 0 12px;font-weight:600}
.sub{color:var(--muted);font-size:13px;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:18px;margin-bottom:16px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line);font-size:13px}
th{color:var(--muted);font-weight:500}
tr:last-child td{border-bottom:none}
td.num{width:92px;color:var(--muted)}
td.act{width:136px;text-align:right}
input[type=text],input[type=password]{width:100%;padding:8px 10px;border:1px solid var(--line);
border-radius:6px;font-size:14px;background:#fff;color:var(--text)}
input:focus{outline:2px solid rgba(37,99,235,.25);border-color:var(--accent)}
button,.btn{display:inline-block;padding:8px 14px;border:1px solid var(--line);border-radius:6px;
background:#fff;color:var(--text);font-size:13px;cursor:pointer;text-decoration:none}
button:hover,.btn:hover{border-color:#c9ced6;background:#fafbfc}
.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.primary:hover{background:#1d4ed8;border-color:#1d4ed8;color:#fff}
.danger{color:var(--danger);border-color:#f0c9c9}
.danger:hover{background:#fef2f2}
.row{display:flex;gap:8px;align-items:center}
.row input{flex:1}
.msg{padding:10px 12px;border-radius:6px;margin-bottom:14px;font-size:13px}
.msg.ok{background:#ecfdf3;color:var(--ok);border:1px solid #c7f0d6}
.msg.err{background:#fef2f2;color:var(--danger);border:1px solid #f5cdcd}
.msg.warn{background:#fffbeb;color:var(--warn);border:1px solid #f7e3b5}
.tag{display:inline-block;padding:1px 7px;border-radius:20px;font-size:11px;
background:#eef2ff;color:#4338ca}
.empty{color:var(--muted);font-size:13px;padding:14px 0}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
"""


def page(title, body, authed=True):
    nav = ""
    if authed:
        nav = '<div class="top"><div><h1>OpenVPN 管理面板</h1>' \
              '<div class="sub">配置下载 · 域名白名单</div></div>' \
              '<a class="btn" href="/logout">退出</a></div>'
    return (
        "<!doctype html><html lang=zh-CN><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        "<title>%s</title><style>%s</style></head><body><div class=wrap>%s%s</div></body></html>"
        % (html.escape(title), CSS, nav, body)
    )


def login_page(err=""):
    msg = '<div class="msg err">%s</div>' % html.escape(err) if err else ""
    body = """
<div class="card" style="max-width:380px;margin:60px auto">
  <h1 style="margin-bottom:16px">OpenVPN 管理面板</h1>
  %s
  <form method=post action="/login">
    <div class="row" style="margin-bottom:12px">
      <input type="password" name="password" placeholder="管理密码" autofocus required>
    </div>
    <button class="primary" style="width:100%%">登录</button>
  </form>
</div>""" % msg
    return page("登录", body, authed=False)


def dashboard(cfg, msg="", err="", warn=""):
    clients = list_clients(cfg)
    domains = read_whitelist(cfg)

    banner = ""
    if msg:
        banner += '<div class="msg ok">%s</div>' % html.escape(msg)
    if err:
        banner += '<div class="msg err">%s</div>' % html.escape(err)
    if warn:
        banner += '<div class="msg warn">%s</div>' % html.escape(warn)

    # 客户端表
    if clients:
        rows = "".join(
            "<tr><td><b>%s</b></td><td class=mono>%s</td><td class=num>%s</td>"
            "<td class=act><a class='btn' href='/download/%s'>下载 .ovpn</a></td></tr>"
            % (html.escape(c["name"]), c["mtime"], "%d B" % c["size"],
               urllib.parse.quote(c["name"]))
            for c in clients
        )
        client_table = "<table><tr><th>名称</th><th>更新时间</th><th>大小</th><th></th></tr>%s</table>" % rows
    else:
        client_table = '<div class="empty">还没有客户端配置，用下面的表单新建一个。</div>'

    # 白名单
    if domains:
        drows = "".join(
            "<tr><td class=mono>%s</td><td class=act>"
            "<form method=post action='/whitelist/delete' style=display:inline>"
            "<input type=hidden name=domain value='%s'>"
            "<button class='danger'>移除</button></form></td></tr>"
            % (html.escape(d), html.escape(d))
            for d in domains
        )
        domain_table = "<table><tr><th>域名</th><th></th></tr>%s</table>" % drows
    else:
        domain_table = '<div class="empty">白名单为空——管控模式下所有域名都会被阻断。</div>'

    mode = cfg.get("dns_mode", "split")
    split_on = (mode == "split")

    # 自定义分流规则
    routes = cfg.get("routes", [])
    if routes:
        rrows = ""
        for e in routes:
            direction = "走 VPN" if e.get("via") == "vpn" else "直连"
            ips = ", ".join(e.get("ips", [])) or "-"
            rrows += (
                "<tr><td class=mono>%s</td><td class=mono style='color:var(--muted)'>%s</td>"
                "<td><span class=tag>%s</span></td><td class=act>"
                "<form method=post action='/routes/delete' style=display:inline>"
                "<input type=hidden name=target value='%s'>"
                "<button class='danger'>移除</button></form></td></tr>"
            ) % (html.escape(e["target"]), html.escape(ips), direction,
                 html.escape(e["target"]))
        route_table = ("<table><tr><th>目标</th><th>解析到的 IP</th><th>走向</th><th></th></tr>%s</table>"
                       % rrows)
    else:
        route_table = ('<div class="empty">还没有自定义规则。分流模式会按 IP 段自动判断，'
                       '这里只用来给个别站点开小灶。</div>')

    route_card = """
<div class="card">
  <h2>代理范围 <span class="tag">域名 / IP 自定义</span></h2>
  <div class="sub" style="margin:-6px 0 12px">
    OpenVPN 只能按 IP 分流，所以域名在保存时会解析成当前 IP 写进 .ovpn。
    Google、Cloudflare 这类 CDN 站点的 IP 会变，隔一阵点一次「重新解析」即可。
  </div>
  %s
  <form method=post action="/routes/add" class="row" style="margin-top:14px">
    <input type="text" name="target" placeholder="域名或 IP/CIDR，如 chatgpt.com 或 1.2.3.0/24">
    <select name="via" style="padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:#fff">
      <option value="vpn">走 VPN</option>
      <option value="direct">直连</option>
    </select>
    <button class="primary">添加</button>
  </form>
  <form method=post action="/routes/apply" style="margin-top:10px">
    <button>重新解析并生成全部客户端配置</button>
  </form>
  <div class="sub" style="margin:10px 0 0">
    当前分流模式由部署时决定：china-direct 默认全部走 VPN、国内段直连；
    foreign 默认只走内置国外段。这里的规则会覆盖在上面。
  </div>
</div>
""" % route_table

    mode_card = """
<div class="card">
  <h2>DNS 策略</h2>
  <div class="sub" style="margin:-6px 0 12px">
    决定客户端的域名解析方式，改完自动生效。
  </div>
  <form method=post action="/mode">
    <label style="display:block;padding:10px 0;border-bottom:1px solid var(--line)">
      <input type=radio name=mode value=split %s>
      <b>分流（推荐）</b> — 正常解析，不阻断任何域名。
      国内网站直连、国外网站走 VPN，由客户端路由表决定。
    </label>
    <label style="display:block;padding:10px 0">
      <input type=radio name=mode value=whitelist %s>
      <b>白名单管控</b> — 只放行下面列表里的域名，其余全部返回 0.0.0.0。
      注意：国内网站也会一起打不开。
    </label>
    <button class="primary" style="margin-top:6px">保存策略</button>
  </form>
</div>
""" % ("checked" if split_on else "", "checked" if not split_on else "")

    if split_on:
        whitelist_note = (
            '<div class="msg warn" style="margin-bottom:12px">'
            '当前是分流模式，白名单不参与阻断。这里维护的列表会被保留，'
            '切回「白名单管控」后立即恢复作用。</div>'
        )
    else:
        whitelist_note = (
            '<div class="sub" style="margin:-6px 0 12px">'
            '未在列表中的域名一律返回 0.0.0.0 阻断。修改后需点击「应用」生效。</div>'
        )

    body = """
%s

<div class="card">
  <h2>客户端配置 <span class="tag">autologin · 无需账号密码</span></h2>
  %s
  <form method=post action="/clients/new" class="row" style="margin-top:14px">
    <input type="text" name="name" placeholder="新客户端名称，如 phone / laptop" required>
    <button class="primary">新建</button>
  </form>
  <div class="sub" style="margin:10px 0 0">
    下载后直接导入 OpenVPN 客户端即可连接，无连接数限制。
  </div>
</div>

%s

%s

<div class="card">
  <h2>域名白名单 <span class="tag">%s</span></h2>
  %s
  %s
  <form method=post action="/whitelist" class="row" style="margin-top:14px">
    <input type="text" name="domain" placeholder="添加域名，如 example.com（支持一行多个，逗号或空格分隔）">
    <button class="primary">添加</button>
  </form>
  <form method=post action="/apply" style="margin-top:10px">
    <button>应用配置到 dnsmasq</button>
  </form>
</div>

<div class="card">
  <h2>当前生效配置</h2>
  <div class="mono" style="color:var(--muted)">
    DNS 策略: %s · 白名单域名: %d 个 · 自定义规则: %d 条 · 客户端: %d 个<br>
    上游 DNS: %s · 国内 DNS: %s · VPN 网关: %s
  </div>
</div>
""" % (banner, client_table, mode_card, route_card,
       "仅放行以下域名" if not split_on else "已停用（分流模式）",
       whitelist_note, domain_table,
       "分流" if split_on else "白名单管控",
       len(domains), len(routes), len(clients),
       html.escape(cfg["upstream_dns"]), html.escape(cfg.get("cn_dns", "-")),
       html.escape(cfg["vpn_gateway"]))
    return page("管理面板", body)


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "OpenVPNPanel/1.0"
    cfg = None

    # ---- 工具 ----
    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def client_ip(self):
        return self.client_address[0]

    def is_locked(self):
        rec = _fails.get(self.client_ip())
        if not rec:
            return 0
        until = rec[1]
        if until and until > time.time():
            return int(until - time.time())
        if until:
            # 锁定期已过，清零重新计数
            _fails.pop(self.client_ip(), None)
        return 0

    def note_fail(self):
        ip = self.client_ip()
        rec = _fails.get(ip, [0, 0])
        rec[0] += 1
        if rec[0] >= LOGIN_MAX_FAILS:
            rec = [0, time.time() + LOGIN_LOCK_SECONDS]
        _fails[ip] = rec

    def authed(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return False
        c = SimpleCookie()
        try:
            c.load(raw)
        except Exception:  # noqa: BLE001
            return False
        m = c.get("sid")
        if not m:
            return False
        exp = _sessions.get(m.value)
        if not exp or exp < time.time():
            _sessions.pop(m.value, None)
            return False
        return True

    def send_html(self, body, code=200, headers=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, to, headers=None):
        self.send_response(303)
        self.send_header("Location", to)
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()

    def read_form(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 64 * 1024:
            return {}
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    # ---- 路由 ----
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        cfg = self.cfg

        if path == "/health":
            self.send_html("ok")
            return

        if path == "/login":
            self.send_html(login_page())
            return

        if path == "/logout":
            raw = self.headers.get("Cookie")
            if raw:
                c = SimpleCookie()
                try:
                    c.load(raw)
                    m = c.get("sid")
                    if m:
                        _sessions.pop(m.value, None)
                except Exception:  # noqa: BLE001
                    pass
            self.redirect("/login", [("Set-Cookie", "sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")])
            return

        if not self.authed():
            self.redirect("/login")
            return

        if path == "/":
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            self.send_html(dashboard(
                cfg,
                msg=(qs.get("msg") or [""])[0],
                err=(qs.get("err") or [""])[0],
                warn=(qs.get("warn") or [""])[0],
            ))
            return

        if path.startswith("/download/"):
            name = urllib.parse.unquote(path[len("/download/"):])
            if not CLIENT_NAME_RE.match(name):
                self.send_html(page("错误", '<div class="msg err">名称不合法</div>'), 400)
                return
            fp = os.path.join(cfg["clients_dir"], name + ".ovpn")
            if not os.path.isfile(fp):
                self.send_html(page("错误", '<div class="msg err">配置不存在</div>'), 404)
                return
            with open(fp, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-openvpn-profile")
            self.send_header("Content-Disposition", 'attachment; filename="%s.ovpn"' % name)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self.send_html(page("未找到", '<div class="msg err">页面不存在</div>'), 404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        cfg = self.cfg

        if path == "/login":
            locked = self.is_locked()
            if locked:
                self.send_html(login_page("尝试过于频繁，请 %d 秒后再试" % locked), 429)
                return
            form = self.read_form()
            if verify_password(cfg, form.get("password", "")):
                _fails.pop(self.client_ip(), None)
                token = secrets.token_urlsafe(32)
                _sessions[token] = time.time() + SESSION_TTL
                self.redirect("/", [
                    ("Set-Cookie", "sid=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d"
                     % (token, SESSION_TTL)),
                ])
            else:
                self.note_fail()
                self.send_html(login_page("密码错误"), 401)
            return

        if not self.authed():
            self.redirect("/login")
            return

        form = self.read_form()

        if path == "/mode":
            m = form.get("mode", "")
            if m not in ("split", "whitelist"):
                self.redirect("/?err=" + urllib.parse.quote("策略值不合法"))
                return
            cfg["dns_mode"] = m
            save_config(cfg)
            ok, out = apply_dnsmasq(cfg, read_whitelist(cfg))
            label = "分流" if m == "split" else "白名单管控"
            if ok:
                self.redirect("/?msg=" + urllib.parse.quote("已切换为「%s」并生效" % label))
            else:
                self.redirect("/?err=" + urllib.parse.quote(
                    "已切换为「%s」，但 dnsmasq 重载失败: %s" % (label, out)))
            return

        if path == "/routes/add":
            target = form.get("target", "").strip().lower()
            via = "vpn" if form.get("via") == "vpn" else "direct"
            if not target:
                self.redirect("/?err=" + urllib.parse.quote("请输入域名或 IP"))
                return
            kind, val = resolve_target(target)
            if kind is None:
                self.redirect("/?err=" + urllib.parse.quote(
                    "无法添加 %s：%s" % (target, val)))
                return
            routes = [e for e in cfg.get("routes", []) if e.get("target") != target]
            routes.append({"target": target, "via": via, "ips": val, "kind": kind})
            cfg["routes"] = routes
            save_config(cfg)
            write_routes_file(cfg)
            ok, out = regenerate_clients(cfg)
            key = "msg" if ok else "err"
            self.redirect("/?%s=%s" % (key, urllib.parse.quote(
                "%s %s → %s。%s" % (target, "走 VPN" if via == "vpn" else "直连",
                                    ", ".join(val[:4]) + ("…" if len(val) > 4 else ""), out))))
            return

        if path == "/routes/delete":
            target = form.get("target", "").strip().lower()
            cfg["routes"] = [e for e in cfg.get("routes", []) if e.get("target") != target]
            save_config(cfg)
            write_routes_file(cfg)
            ok, out = regenerate_clients(cfg)
            key = "msg" if ok else "err"
            self.redirect("/?%s=%s" % (key, urllib.parse.quote(
                "已移除 %s。%s" % (target, out))))
            return

        if path == "/routes/apply":
            # 重新解析所有域名（CDN 的 IP 会变），再整体重新生成
            bad = []
            for e in cfg.get("routes", []):
                kind, val = resolve_target(e["target"])
                if kind is None:
                    bad.append("%s（%s）" % (e["target"], val))
                else:
                    e["ips"] = val
            save_config(cfg)
            n = write_routes_file(cfg)
            ok, out = regenerate_clients(cfg)
            if bad:
                self.redirect("/?err=" + urllib.parse.quote(
                    "部分域名解析失败: %s" % "、".join(bad)))
                return
            key = "msg" if ok else "err"
            self.redirect("/?%s=%s" % (key, urllib.parse.quote(
                "已刷新 %d 条规则（%d 个 IP）。%s" % (len(cfg.get("routes", [])), n, out))))
            return

        if path == "/whitelist":
            raw = form.get("domain", "")
            parts = re.split(r"[\s,;]+", raw.strip().lower())
            domains = read_whitelist(cfg)
            added, bad = 0, []
            for p in parts:
                if not p:
                    continue
                if not DOMAIN_RE.match(p):
                    bad.append(p)
                    continue
                if p not in domains:
                    domains.append(p)
                    added += 1
            write_whitelist(cfg, sorted(domains))
            q = "msg=%s" % urllib.parse.quote("已添加 %d 个域名，记得点「应用」" % added) if added else ""
            if bad:
                q += "&err=" + urllib.parse.quote("格式不合法已忽略: " + ", ".join(bad))
            self.redirect("/?" + q if q else "/")
            return

        if path == "/whitelist/delete":
            d = form.get("domain", "").strip().lower()
            domains = [x for x in read_whitelist(cfg) if x != d]
            write_whitelist(cfg, domains)
            self.redirect("/?msg=" + urllib.parse.quote("已移除 %s，记得点「应用」" % d))
            return

        if path == "/apply":
            ok, out = apply_dnsmasq(cfg, read_whitelist(cfg))
            if ok:
                self.redirect("/?msg=" + urllib.parse.quote("配置已应用到 dnsmasq"))
            else:
                self.redirect("/?err=" + urllib.parse.quote("应用失败: " + out))
            return

        if path == "/clients/new":
            name = form.get("name", "").strip()
            if not CLIENT_NAME_RE.match(name):
                self.redirect("/?err=" + urllib.parse.quote("名称只能包含字母数字下划线短横线"))
                return
            ok, out = create_client(cfg, name)
            if ok:
                self.redirect("/?msg=" + urllib.parse.quote("客户端 %s 已创建" % name))
            else:
                self.redirect("/?err=" + urllib.parse.quote("创建失败: " + out))
            return

        self.send_html(page("未找到", '<div class="msg err">页面不存在</div>'), 404)


USAGE = """OpenVPN 管理面板

用法:
  openvpn-panel.py                    启动 Web 面板
  openvpn-panel.py --apply            重新生成 dnsmasq 配置并重载（等价于点「应用」）
  openvpn-panel.py --set-password 新密码
                                      重置面板登录密码
  openvpn-panel.py --status           查看当前配置概览
  openvpn-panel.py -h                 显示本帮助

配置文件: %s（可用环境变量 PANEL_CONFIG 覆盖）
""" % DEFAULT_CONFIG_PATH


def cli_apply():
    cfg = load_config()
    ok, out = apply_dnsmasq(cfg, read_whitelist(cfg))
    if ok:
        print("✅ 已写入 %s 并重载 dnsmasq" % cfg["dnsmasq_conf"])
        return 0
    print("❌ 应用失败: %s" % out, file=sys.stderr)
    return 1


def cli_set_password(newpass):
    if len(newpass) < 6:
        print("❌ 密码至少 6 位", file=sys.stderr)
        return 1
    cfg = load_config()
    cfg["password_hash"] = make_password_hash(newpass)
    save_config(cfg)
    print("✅ 密码已更新，重启面板后生效: systemctl restart openvpn-panel")
    return 0


def cli_status():
    cfg = load_config()
    domains = read_whitelist(cfg)
    clients = list_clients(cfg)
    print("配置文件 : %s" % CONFIG_PATH)
    print("监听地址 : %s:%s" % (cfg["bind"], cfg["port"]))
    print("DNS 策略 : %s" % ("分流（不阻断）" if cfg.get("dns_mode") == "split"
                             else "白名单管控"))
    print("客户端目录: %s（%d 个配置）" % (cfg["clients_dir"], len(clients)))
    print("白名单   : %s（%d 个域名）" % (cfg["whitelist_file"], len(domains)))
    for d in domains:
        print("           - %s" % d)
    print("dnsmasq  : %s" % cfg["dnsmasq_conf"])
    print("上游 DNS : %s" % cfg["upstream_dns"])
    print("VPN 网关 : %s" % cfg["vpn_gateway"])
    routes = cfg.get("routes", [])
    print("自定义规则: %d 条（%s）" % (len(routes), cfg["routes_file"]))
    for e in routes:
        print("           %s %s -> %s" % ("via" if e.get("via") == "vpn" else "direct",
                                          e["target"], ", ".join(e.get("ips", []))))
    return 0


def main():
    args = sys.argv[1:]
    if args and args[0] in ("-h", "--help"):
        print(USAGE, end="")
        return
    if args and args[0] == "--apply":
        sys.exit(cli_apply())
    if args and args[0] == "--set-password":
        if len(args) < 2:
            print("用法: openvpn-panel.py --set-password 新密码", file=sys.stderr)
            sys.exit(2)
        sys.exit(cli_set_password(args[1]))
    if args and args[0] == "--status":
        sys.exit(cli_status())

    cfg = load_config()
    Handler.cfg = cfg

    if not cfg.get("password_hash"):
        print("❌ 配置里缺少 password_hash，请先运行安装脚本设置密码", file=sys.stderr)
        sys.exit(1)

    host = cfg["bind"]
    port = int(cfg["port"])
    httpd = ThreadingHTTPServer((host, port), Handler)

    scheme = "http"
    if cfg.get("tls_cert") and cfg.get("tls_key"):
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cfg["tls_cert"], cfg["tls_key"])
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"

    print("OpenVPN 管理面板已启动: %s://%s:%d" % (scheme, host, port), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
