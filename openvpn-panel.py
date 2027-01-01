#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
OpenVPN 管理面板

  - 客户端配置下载（autologin，证书认证）+ 一次性下载链接
  - 新建 / 吊销客户端
  - 在线连接状态、服务健康与重启
  - DNS 策略：分流（不阻断） / 白名单管控
  - 代理范围：按域名或 IP/CIDR 指定走 VPN 或直连，支持批量导入与命中测试
  - 实验台：贴一批域名，三路 DNS 解析对比 + 逐 IP 判定走向
  - TOTP 二次验证、操作审计、PKI 备份

仅依赖 Python 标准库。
"""

import base64
import hashlib
import hmac
import html
import io
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import struct
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULT_CONFIG_PATH = "/etc/openvpn-panel/config.json"
CONFIG_PATH = os.environ.get("PANEL_CONFIG", DEFAULT_CONFIG_PATH)

SESSION_TTL = 8 * 3600          # 会话有效期
LOGIN_MAX_FAILS = 5             # 连续失败次数上限
LOGIN_LOCK_SECONDS = 300        # 触发后锁定时长
TOKEN_TTL = 300                 # 一次性下载链接有效期
TOKEN_FILE = os.environ.get("PANEL_TOKEN_FILE", "/run/openvpn-panel/tokens.json")   # 令牌落盘，CLI 与面板共用

_sessions = {}                  # token -> expire_ts
_fails = {}                     # ip -> [count, lock_until]
_token_lock = threading.Lock()
_cidr_cache = {}                # (path, mtime) -> [ip_network]
CFG = {}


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
    # dns_mode: split=分流（正常解析） / whitelist=只放行白名单
    cfg.setdefault("dns_mode", "split")
    cfg.setdefault("cn_dns", "223.5.5.5")
    # 自定义分流规则: [{"target": "example.com", "via": "vpn"|"direct", "ips": [...]}]
    cfg.setdefault("routes", [])
    cfg.setdefault("routes_file", "/etc/openvpn/ce-extra-routes.conf")
    # 运维
    cfg.setdefault("status_log", "/var/log/openvpn/openvpn-status.log")
    cfg.setdefault("audit_log", "/var/log/openvpn-panel-audit.log")
    cfg.setdefault("pki_dir", "/etc/openvpn/easy-rsa/pki")
    cfg.setdefault("install_conf", "/etc/openvpn/ce-install.conf")
    cfg.setdefault("limits_file", "/etc/openvpn/ce-limits.conf")
    cfg.setdefault("auth_script", "/usr/local/sbin/openvpn-ce-auth.py")
    cfg.setdefault("users_file", "/etc/openvpn/ce-users.conf")
    cfg.setdefault("nopass_file", "/etc/openvpn/ce-nopass.conf")
    cfg.setdefault("server_conf", "/etc/openvpn/server/server.conf")
    cfg.setdefault("cn_cidr_file", "/etc/openvpn/ce-cn-cidrs.txt")
    cfg.setdefault("cn_apnic_file", "/etc/openvpn/ce-cn-apnic.txt")
    cfg.setdefault("foreign_cidr_file", "/etc/openvpn/ce-foreign-cidrs.txt")
    cfg.setdefault("cats_file", "/etc/openvpn/ce-cats.json")
    cfg.setdefault("ccd_dir", "/etc/openvpn/ccd")
    cfg.setdefault("packages_dir", "/var/lib/openvpn-panel/packages")
    # 开启「不分流（全走 VPN）」的客户端名称列表：本地加 route-nopull，丢掉服务端推的国内直连段
    cfg.setdefault("no_split_clients", [])
    cfg.setdefault("services", ["openvpn-server@server", "dnsmasq", "openvpn-panel"])
    cfg.setdefault("totp_secret", "")
    cfg.setdefault("totp_pending", "")
    cfg.setdefault("auto_refresh_hours", 24)
    return cfg


def save_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, CONFIG_PATH)


# ---------------------------------------------------------------------------
# 密码 / TOTP
# ---------------------------------------------------------------------------
def verify_password(cfg, password):
    stored = cfg.get("password_hash", "")
    parts = stored.split("$")
    if len(parts) != 3 or parts[0] != "sha256":
        return False
    salt, expect = parts[1], parts[2]
    calc = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return hmac.compare_digest(calc, expect)


def make_password_hash(password):
    salt = secrets.token_hex(16)
    h = hashlib.sha256((salt + password).encode("utf-8")).hexdigest()
    return "sha256$%s$%s" % (salt, h)


def new_totp_secret():
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _totp_code(secret, counter, digits=6):
    pad = "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(secret.upper() + pad)
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = h[-1] & 0x0F
    num = struct.unpack(">I", h[off:off + 4])[0] & 0x7FFFFFFF
    return str(num % (10 ** digits)).zfill(digits)


def totp_verify(secret, code, window=1):
    if not secret or not code:
        return False
    code = code.strip().replace(" ", "")
    if not code.isdigit():
        return False
    now = int(time.time()) // 30
    for delta in range(-window, window + 1):
        if hmac.compare_digest(_totp_code(secret, now + delta), code):
            return True
    return False


def otpauth_uri(secret, label="OpenVPN Panel"):
    return ("otpauth://totp/%s?secret=%s&issuer=OpenVPN&period=30&digits=6"
            % (urllib.parse.quote(label), secret))


# ---------------------------------------------------------------------------
# 一次性下载令牌（落盘，面板与 CLI 共用；重启后未用的令牌保留）
# ---------------------------------------------------------------------------
def _load_tokens():
    try:
        with open(TOKEN_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_tokens(data):
    d = os.path.dirname(TOKEN_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = TOKEN_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.chmod(tmp, 0o600)
    os.replace(tmp, TOKEN_FILE)


def issue_token(name, ttl=TOKEN_TTL):
    """签发一次性令牌，返回 token"""
    with _token_lock:
        now = time.time()
        data = {k: v for k, v in _load_tokens().items() if v[1] > now}
        token = secrets.token_urlsafe(24)
        data[token] = [name, now + ttl]
        _save_tokens(data)
    return token


def consume_token(token):
    """取出并作废令牌，返回客户端名称；无效返回 None"""
    with _token_lock:
        data = _load_tokens()
        rec = data.pop(token, None)
        _save_tokens(data)
    if not rec:
        return None
    name, exp = rec
    if exp < time.time():
        return None
    return name


def guess_base_url(cfg):
    """推断面板对外地址，用于拼下载链接"""
    host = ""
    try:
        with open(cfg["install_conf"], "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VPN_PUBLIC_IP="):
                    host = line.split("=", 1)[1].strip()
                    break
    except OSError:
        pass
    if not host:
        host = cfg["bind"]
    if host in ("0.0.0.0", "::", ""):
        host = "<服务器IP>"
    scheme = "https" if (cfg.get("tls_cert") and cfg.get("tls_key")) else "http"
    return "%s://%s:%s" % (scheme, host, cfg["port"])


# ---------------------------------------------------------------------------
# 审计
# ---------------------------------------------------------------------------
def audit(cfg, ip, action, detail=""):
    line = "%s\t%s\t%s\t%s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), ip, action, detail)
    try:
        d = os.path.dirname(cfg["audit_log"])
        if d:
            os.makedirs(d, exist_ok=True)
        with open(cfg["audit_log"], "a", encoding="utf-8") as f:
            f.write(line)
    except OSError:
        pass


def read_audit(cfg, limit=200):
    try:
        with open(cfg["audit_log"], "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return []
    return [x.rstrip("\n") for x in lines[-limit:]][::-1]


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
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# OpenVPN 域名白名单（每行一个，由管理面板维护）\n")
        for x in domains:
            f.write(x + "\n")
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# dnsmasq
# ---------------------------------------------------------------------------
def render_dnsmasq_conf(cfg, domains):
    """生成 dnsmasq 配置

    split     : 正常解析，国内域名走国内 DNS、其余走上游；不阻断任何域名，
                谁走 VPN 由客户端路由决定（推荐，国内网站不受影响）
    whitelist : 只放行白名单，其余全部返回 0.0.0.0

    注意：端口、监听地址、no-resolv 等服务器级参数由
    /etc/dnsmasq.d/00-openvpn-panel-base.conf 统一配置，这里只写解析规则。
    两个文件重复写 no-resolv 会让 dnsmasq 报 "illegal repeated keyword" 起不来。
    """
    mode = cfg.get("dns_mode", "split")
    head = [
        "# 由 OpenVPN 管理面板生成，请勿手工编辑",
        "# 生成时间: %s" % time.strftime("%Y-%m-%d %H:%M:%S"),
        "# 模式: %s" % ("分流（不阻断任何域名）" if mode == "split"
                        else "白名单管控（其余域名全部阻断）"),
        "# 监听/缓存参数见 00-openvpn-panel-base.conf，此处只放解析规则",
        "",
    ]

    if mode == "split":
        lines = head + ["# 国内域名：交给国内 DNS，解析到就近节点"]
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
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(conf)
    os.replace(tmp, path)

    try:
        proc = subprocess.run(
            cfg["apply_command"], shell=True,
            capture_output=True, text=True, timeout=30,
        )
        return proc.returncode == 0, (proc.stdout + proc.stderr).strip()[:800]
    except Exception as e:  # noqa: BLE001
        return False, str(e)


# ---------------------------------------------------------------------------
# 客户端
# ---------------------------------------------------------------------------
CLIENT_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def read_users_file(cfg):
    """读已设置连接密码的客户端名集合"""
    names = set()
    try:
        with open(cfg["users_file"], "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                name, sep, _ = line.partition(":")
                if sep and name.strip():
                    names.add(name.strip().lower())
    except OSError:
        pass
    return names


def read_nopass_file(cfg):
    """读免密客户端名集合（只凭证书就能连的那些）"""
    names = set()
    try:
        with open(cfg["nopass_file"], "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    names.add(line.lower())
    except OSError:
        pass
    return names


def has_embedded(cfg, name):
    """配置里是否已经写死了凭据（免登录）。看 <auth-user-pass> 块即可"""
    fp = os.path.join(cfg["clients_dir"], name + ".ovpn")
    try:
        with open(fp, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip() == "<auth-user-pass>":
                    return True
    except OSError:
        pass
    return False


def cert_expiry(cfg, name):
    """读客户端证书到期时间，返回 (到期时间戳, 剩余天数)；读不到返回 (None, None)"""
    crt = os.path.join(cfg["pki_dir"], "issued", name + ".crt")
    if not os.path.isfile(crt):
        return None, None
    try:
        proc = subprocess.run(
            ["openssl", "x509", "-in", crt, "-noout", "-enddate"],
            capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None, None
    if proc.returncode != 0:
        return None, None
    raw = proc.stdout.strip().split("=", 1)[-1].strip()
    try:
        ts = ssl.cert_time_to_seconds(raw)
    except ValueError:
        return None, None
    return ts, int((ts - time.time()) // 86400)


def list_clients(cfg):
    d = cfg["clients_dir"]
    if not os.path.isdir(d):
        return []
    users = read_users_file(cfg)
    nopass = read_nopass_file(cfg)
    out = []
    for name in sorted(os.listdir(d)):
        if not name.endswith(".ovpn"):
            continue
        p = os.path.join(d, name)
        try:
            st = os.stat(p)
        except OSError:
            continue
        cname = name[:-5]
        # 派生配置（shared-100 / shared-phone）没有自己的证书，不当作客户端列出来
        if cname.startswith("shared-"):
            continue
        ts, left = cert_expiry(cfg, cname)
        out.append({
            "name": cname,
            "size": st.st_size,
            "mtime": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
            "expire_ts": ts,
            "days_left": left,
            "expire": (time.strftime("%Y-%m-%d", time.localtime(ts))
                       if ts else "未知"),
            "has_password": cname.lower() in users,
            "nopass": cname.lower() in nopass,
            "embedded": has_embedded(cfg, cname),
        })
    return out


def _run_ce(cfg, args, timeout=180):
    script = cfg["ce_script"]
    if not os.path.exists(script):
        return False, "未找到 %s，请先部署 openvpn-ce.sh" % script
    try:
        proc = subprocess.run(
            ["bash", script] + args,
            capture_output=True, text=True, timeout=timeout,
        )
        return proc.returncode == 0, (proc.stdout + proc.stderr).strip()[-600:]
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def create_client(cfg, name, days=None):
    args = ["add-client", name]
    if days:
        args.append(str(days))
    return _run_ce(cfg, args, timeout=120)


def renew_client(cfg, name, days):
    return _run_ce(cfg, ["renew", name, str(days)], timeout=180)

def make_shared(cfg, days=None, nopass=False):
    """导出共享配置：一份 .ovpn 装到所有设备（服务端自动开启 duplicate-cn）"""
    args = ["shared"]
    if days:
        args.append(str(days))
    if nopass:
        args.append("--nopass")
    return _run_ce(cfg, args, timeout=180)


def revoke_client(cfg, name):
    return _run_ce(cfg, ["revoke", name], timeout=120)


def make_full_profile(cfg, max_kb=0):
    """把国内网段写进客户端配置本身（桌面 C 客户端用；OpenVPN Connect 装不进）"""
    src = os.path.join(cfg["clients_dir"], "shared.ovpn")
    if not os.path.isfile(src):
        return False, "先生成共享配置，全量版是在它基础上改的"
    script = cfg.get("full_profile_script", "/usr/local/sbin/build_full_profile.py")
    if not os.path.isfile(script):
        return False, "服务器上没有 %s，请重新部署面板" % script
    out = os.path.join(cfg["clients_dir"], "shared-100.ovpn")
    args = [sys.executable, script, src, out, cfg["cn_cidr_file"]]
    if max_kb:
        args.append("--max-kb=%d" % max_kb)
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    out_text = (proc.stdout + proc.stderr).strip()
    if proc.returncode != 0:
        return False, out_text[-400:]
    return True, out_text[-400:]


def set_client_password(cfg, name, password):
    script = cfg["auth_script"]
    if not os.path.exists(script):
        return False, "未找到 %s，请重新执行一次 openvpn-ce.sh install" % script
    try:
        proc = subprocess.run(
            [sys.executable, script, "set", name, password],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[-200:] or "写入失败"
    return True, "ok"


def clear_client_password(cfg, name):
    script = cfg["auth_script"]
    if not os.path.exists(script):
        return False, "未找到 %s" % script
    try:
        proc = subprocess.run(
            [sys.executable, script, "del", name],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        return False, str(e)
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[-200:] or "删除失败"
    return True, "ok"


def embed_client_password(cfg, name, password):
    """把密码写进配置（免登录），服务端照旧校验"""
    return _run_ce(cfg, ["embed", name, password], timeout=120)


def embed_from_store(cfg, name):
    """用已设过的密码生成免登录配置（不需要再输一遍）"""
    return _run_ce(cfg, ["embed", name], timeout=120)


def clear_embedded_password(cfg, name):
    return _run_ce(cfg, ["embed-off", name], timeout=120)


def set_client_nopass(cfg, name):
    """设为免密：加进名单并重新导出该客户端配置（去掉 auth-user-pass）"""
    return _run_ce(cfg, ["nopass", name], timeout=120)


def clear_client_nopass(cfg, name):
    return _run_ce(cfg, ["nopass-del", name], timeout=120)


def set_auth_mode(cfg, mode):
    return _run_ce(cfg, ["auth", mode], timeout=300)


# ---------------------------------------------------------------------------
# 分流规则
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
    """重新导出所有 .ovpn（改分流模式、有效期、认证方式后用）"""
    names = [c["name"] for c in list_clients(cfg)]
    if not names:
        return True, "已保存（还没有客户端，下次新建时生效）"
    failed = []
    for n in names:
        ok, out = create_client(cfg, n)
        if not ok:
            failed.append("%s（%s）" % (n, out[-100:]))
    if failed:
        return False, "已保存，但重新生成失败: " + "；".join(failed)
    return True, "已保存，%d 个客户端配置已重新生成，请重新下载 .ovpn" % len(names)


NO_SPLIT_BEGIN = "# === OPENVPN_PANEL_NO_SPLIT BEGIN ==="
NO_SPLIT_END = "# === OPENVPN_PANEL_NO_SPLIT END ==="
NO_SPLIT_LINES = [
    "route-nopull",
    "redirect-gateway def1 bypass-dhcp",
    "dhcp-option DNS 10.8.0.1",
]


def no_split_names(cfg):
    """开启「不分流（全走 VPN）」的客户端名称集合"""
    return set(cfg.get("no_split_clients") or [])


def render_client_profile(text, no_split):
    """按开关渲染 .ovpn 文本（幂等：先剥掉旧标记块，再按需注入）。

    服务端 china-direct 模式推几千条 net_gateway 国内直连路由，OpenVPN 服务端无法
    只对单个客户端收回（ccd 只能加不能减，反向塞满 ccd 又会撑爆 PUSH_REPLY 上限）。
    所以在客户端本地写 route-nopull 丢掉服务端路由，只按本地 redirect-gateway 全走 VPN。
    """
    out = []
    skip = False
    for line in text.splitlines():
        st = line.strip()
        if st == NO_SPLIT_BEGIN:
            skip = True
            continue
        if st == NO_SPLIT_END:
            skip = False
            continue
        if not skip:
            out.append(line)
    if not no_split:
        return "\n".join(out).rstrip("\n") + "\n"
    block = [
        NO_SPLIT_BEGIN,
        "# 面板已为该账户开启「不分流」：忽略服务端推送的国内直连路由，全部流量走 VPN",
        *NO_SPLIT_LINES,
        NO_SPLIT_END,
    ]
    idx = next((i for i, l in enumerate(out) if l.strip() == "<ca>"), len(out))
    out[idx:idx] = block
    return "\n".join(out).rstrip("\n") + "\n"


def read_client_profile(cfg, name):
    """读取 .ovpn 并应用「不分流」开关，所有下载出口统一走这里。

    为什么不在生成时写一次就完事：openvpn-ce.sh embed / add-client 会重写磁盘上的 .ovpn，
    把注入的行冲掉。这里在出口读文件时统一渲染，并把磁盘文件一并自愈（保留原权限）。
    """
    fp = os.path.join(cfg["clients_dir"], name + ".ovpn")
    with open(fp, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()
    new = render_client_profile(raw, name in no_split_names(cfg))
    if new != raw:
        tmp = "%s.nosplit.%d.tmp" % (fp, os.getpid())
        try:
            st = os.stat(fp)
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(new)
            os.chmod(tmp, st.st_mode & 0o777)
            os.replace(tmp, fp)
        except OSError:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
    return new.encode("utf-8")


def ensure_client_config_dir(cfg):
    """确保 UDP/TCP 服务端配置里有 client-config-dir，返回被修改的文件路径列表。

    apply-routes 重建 server.conf 后由面板兜底复查补上，只有真正补写了行才需要重启对应服务。
    """
    cdir = cfg.get("ccd_dir", "/etc/openvpn/ccd")
    sconf = cfg.get("server_conf", "/etc/openvpn/server/server.conf")
    candidates = [sconf, os.path.join(os.path.dirname(sconf), "server-tcp.conf")]
    changed = []
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        has = any(l.strip().startswith("client-config-dir ") and not l.strip().startswith("#")
                  for l in text.splitlines())
        if has:
            continue
        new_text = text.rstrip("\n") + "\n\n# 由面板启用：按客户端下发分类/场景路由\nclient-config-dir %s\n" % cdir
        tmp = "%s.ccd.%d.tmp" % (path, os.getpid())
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(new_text)
        os.chmod(tmp, os.stat(path).st_mode & 0o777)
        os.replace(tmp, path)
        changed.append(path)
    return changed


def _restart_for_ccd(cfg, changed_files):
    sconf = cfg.get("server_conf", "/etc/openvpn/server/server.conf")
    units = []
    for p in changed_files:
        if p == sconf:
            units.append("openvpn-server@server")
        else:
            base = os.path.splitext(os.path.basename(p))[0]
            units.append("openvpn-server@" + base)
    for u in units:
        chk = subprocess.run(["systemctl", "is-active", u],
                             capture_output=True, text=True, timeout=10)
        was_active = (chk.stdout.strip() == "active")
        if u == "openvpn-server@server" or was_active:
            subprocess.run(["systemctl", "restart", u],
                           capture_output=True, text=True, timeout=60)


def apply_split_routes(cfg):
    """把分流规则下发到服务端并重启（路由走 push，客户端不用重下配置）"""
    ok, out = _run_ce(cfg, ["apply-routes"], timeout=180)
    if not ok:
        return False, "规则已保存，但下发到服务端失败: " + out[-300:]
    changed = ensure_client_config_dir(cfg)
    if changed:
        _restart_for_ccd(cfg, changed)
    return True, "规则已生效（服务端已重启一次，在线设备正在重连；客户端不用重新下载配置）"


def load_cidr_list(path):
    nets = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    pass
    except OSError:
        pass
    return nets


def cidr_list(path):
    try:
        st = os.stat(path)
    except OSError:
        return []
    key = (path, st.st_mtime)
    if key not in _cidr_cache:
        _cidr_cache.clear()
        _cidr_cache[key] = load_cidr_list(path)
    return _cidr_cache[key]


def read_split_mode(cfg):
    try:
        with open(cfg["install_conf"], "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("SPLIT_MODE="):
                    return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def read_auth_mode(cfg):
    """服务端是否启用了用户名密码认证"""
    try:
        with open(cfg["install_conf"], "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("AUTH_MODE="):
                    return line.split("=", 1)[1].strip() or "off"
    except OSError:
        pass
    return "off"


def read_route_max_prefix(cfg):
    """读 install_conf 里的 ROUTE_MAX_PREFIX；0 表示不裁剪"""
    try:
        with open(cfg["install_conf"], "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("ROUTE_MAX_PREFIX="):
                    v = line.split("=", 1)[1].strip()
                    return int(v) if v.lstrip("-").isdigit() else 0
    except (OSError, ValueError):
        pass
    return 21


def write_route_max_prefix(cfg, value):
    """把 ROUTE_MAX_PREFIX 写回 ce-install.conf（0 表示不裁剪，即 100%）"""
    try:
        value = int(value)
    except (TypeError, ValueError):
        return False, "精度必须是整数"
    if value < 0 or value > 32:
        return False, "精度范围 0-32（0 表示不裁剪）"
    path = cfg["install_conf"]
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError as e:
        return False, "读不到 %s: %s" % (path, e)
    hit = False
    for i, line in enumerate(lines):
        if line.startswith("ROUTE_MAX_PREFIX="):
            lines[i] = "ROUTE_MAX_PREFIX=%d" % value
            hit = True
    if not hit:
        lines.append("ROUTE_MAX_PREFIX=%d" % value)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError as e:
        return False, "写入失败: %s" % e
    return True, "ok"


def write_split_mode(cfg, mode):
    """切换路由模型：all（全走隧道）/ china-direct（排除国内）/ foreign（只走境外段）"""
    if mode not in ("all", "china-direct", "foreign"):
        return False, "未知的路由模型: %s" % mode
    path = cfg["install_conf"]
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError as e:
        return False, "读不到 %s: %s" % (path, e)
    hit = False
    for i, line in enumerate(lines):
        if line.startswith("SPLIT_MODE="):
            lines[i] = "SPLIT_MODE=%s" % mode
            hit = True
    if not hit:
        lines.append("SPLIT_MODE=%s" % mode)
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError as e:
        return False, "写入失败: %s" % e
    return True, "ok"


def read_foreign_list(cfg):
    """面板维护的境外网段清单（一行一条 CIDR）"""
    out = []
    try:
        with open(cfg["foreign_cidr_file"], "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    out.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    continue
    except OSError:
        pass
    return out


def write_foreign_list(cfg, text):
    """整份覆盖境外网段清单，返回 (ok, 提示, 有效条数)"""
    nets, bad = [], []
    for raw in (text or "").replace("，", "\n").replace(",", "\n").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            bad.append(line[:40])
    if not nets:
        return False, "一条有效网段都没有，拒绝保存（会退化成全局直连）", 0
    merged = list(ipaddress.collapse_addresses(nets))
    body = "# source=panel\n"
    body += "# 境外网段清单：一行一条 CIDR，切到「只走境外段」时按这个下发\n"
    body += "\n".join(str(n) for n in merged) + "\n"
    path = cfg["foreign_cidr_file"]
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(body)
        os.replace(tmp, path)
    except OSError as e:
        return False, "写入失败: %s" % e
    msg = "已保存 %d 条" % len(merged)
    if len(merged) != len(nets):
        msg += "（%d 条合并成 %d 条）" % (len(nets), len(merged))
    if bad:
        msg += "；忽略无法解析的 %d 行（%s）" % (len(bad), ", ".join(bad[:3]))
    return True, msg, len(merged)


def _mask_to_prefix(mask):
    try:
        return sum(bin(int(x)).count("1") for x in mask.split("."))
    except ValueError:
        return 0


def server_push_lines(cfg):
    """把服务端实际下发的路由整理成 (网段, 走向) 列表"""
    out = []
    try:
        with open(cfg.get("server_conf", "/etc/openvpn/server/server.conf"),
                  "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.startswith('push "route '):
                    continue
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                net, mask = parts[2], parts[3]
                if "net_gateway" in line:
                    via = "直连"
                elif "vpn_gateway" in line:
                    via = "VPN"
                else:
                    via = "?"
                out.append(("%s/%d" % (net, _mask_to_prefix(mask)), via))
    except OSError:
        pass
    return out


def server_push_stats(cfg):
    """统计服务端实际下发的路由：net_gateway（直连）/ vpn_gateway（走 VPN）"""
    stats = {"direct": 0, "vpn": 0, "total": 0, "exists": False}
    try:
        with open(cfg.get("server_conf", "/etc/openvpn/server/server.conf"),
                  "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.startswith('push "route '):
                    continue
                stats["total"] += 1
                if "net_gateway" in line:
                    stats["direct"] += 1
                elif "vpn_gateway" in line:
                    stats["vpn"] += 1
        stats["exists"] = True
    except OSError:
        pass
    return stats


def route_decision(cfg, ip_str, mode=None):
    """判定单个 IP 的实际走向。

    返回 {'via': 'vpn'|'direct'|None, 'reason': str, 'note': str,
          'prefix': int|None, 'net': str, 'mode': str}
    via 为 None 表示判断不了。mode 传值表示「按另一种模型预演」。
    """
    d = {"via": None, "reason": "无法判断", "note": "",
         "prefix": None, "net": "", "mode": "", "source": ""}
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        d["reason"] = "无法判断（不是合法 IP）"
        return d

    # 1. 面板自定义规则，最长前缀优先；写进 .ovpn 时不过滤，一定生效
    best_via, best_net = None, None
    for e in cfg.get("routes", []):
        for t in e.get("ips", []):
            try:
                net = ipaddress.ip_network(t, strict=False)
            except ValueError:
                continue
            if ip in net and (best_net is None or net.prefixlen > best_net.prefixlen):
                best_via, best_net = e.get("via"), net
    if best_via:
        d["via"] = "vpn" if best_via == "vpn" else "direct"
        d["prefix"], d["net"] = best_net.prefixlen, str(best_net)
        d["source"] = "panel"
        d["reason"] = "%s（面板规则 %s）" % (
            "走 VPN" if d["via"] == "vpn" else "直连", best_net)
        return d

    mode = mode or read_split_mode(cfg)
    d["mode"] = mode
    if mode == "all":
        d["via"], d["reason"] = "vpn", "走 VPN（全局代理）"
        return d

    if mode == "china-direct":
        nets = cidr_list(cfg["cn_cidr_file"])
        if not nets:
            d["via"], d["reason"] = "vpn", "走 VPN（国内清单缺失，已回退全局）"
            return d
        # 注意：.ovpn 只写 /MAXP 及更粗的国内段。所以「命中 /24」不等于「能直连」，
        # 要看这条路径上有没有一条前缀够粗、真的被写进配置的网段。
        kept, finest = None, None
        maxp = read_route_max_prefix(cfg)
        for net in nets:
            if ip not in net:
                continue
            if finest is None or net.prefixlen > finest.prefixlen:
                finest = net
            if maxp <= 0 or net.prefixlen <= maxp:
                if kept is None or net.prefixlen > kept.prefixlen:
                    kept = net
        if finest is None:
            d["via"], d["reason"] = "vpn", "走 VPN（非国内 IP 段）"
            return d
        if kept is None:
            d["via"] = "vpn"
            d["prefix"], d["net"] = finest.prefixlen, str(finest)
            d["reason"] = "走 VPN（国内段 %s 比 /%d 细，已被裁剪）" % (finest, maxp)
            d["note"] = ("客户端 .ovpn 只保留 /%d 及更粗的国内网段，这一段不在里面，"
                         "所以实际仍走 VPN" % maxp)
            return d
        d["via"] = "direct"
        d["prefix"], d["net"] = kept.prefixlen, str(kept)
        d["reason"] = "直连（命中国内 IP 段 %s）" % kept
        return d

    if mode == "foreign":
        nets = cidr_list(cfg["foreign_cidr_file"])
        if not nets:
            d["via"], d["reason"] = "direct", "直连（境外网段清单缺失，没有路由可下发）"
            return d
        hit = None
        for net in nets:
            if ip in net and (hit is None or net.prefixlen > hit.prefixlen):
                hit = net
        if hit is None:
            d["via"], d["reason"] = "direct", "直连（不在境外网段清单里）"
            return d
        d["via"] = "vpn"
        d["prefix"], d["net"] = hit.prefixlen, str(hit)
        d["reason"] = "走 VPN（命中境外网段清单 %s）" % hit
        return d

    d["reason"] = "无法判断（未读取到分流模式）"
    return d


def decide_route(cfg, ip_str):
    """判断某个 IP 的走向，用于界面上的规则命中测试"""
    d = route_decision(cfg, ip_str)
    return d["reason"] + ("；" + d["note"] if d["note"] else "")


MODE_LABEL = {"all": "全走隧道", "china-direct": "排除国内", "foreign": "只走境外段"}
MODE_DESC = {
    "china-direct": "默认全走隧道，国内网段改直连。没见过的国内站只是变慢，还能开。",
    "foreign": "默认全走直连，只把清单里的境外网段塞进隧道。清单外的境外站会打不开。",
    "all": "所有流量都走隧道，不做任何分流。",
}


def alt_mode_hint(cfg, ip, cur_via):
    """命中测试里附带一句「换成另一种模型会怎样」，切之前先预演"""
    cur = read_split_mode(cfg)
    same = None
    for m in ("china-direct", "foreign"):
        if m == cur:
            continue
        d = route_decision(cfg, ip, m)
        if d["via"] and d["via"] != cur_via:
            return "；切到「%s」会变成%s" % (
                MODE_LABEL[m], "走 VPN" if d["via"] == "vpn" else "直连")
        same = same or m
    if same:
        return "；切到「%s」结果相同" % MODE_LABEL[same]
    return ""


def _ip_line(cfg, ip):
    d = route_decision(cfg, ip)
    txt = d["reason"] + ("；" + d["note"] if d["note"] else "")
    if d["via"]:
        txt += alt_mode_hint(cfg, ip, d["via"])
    return txt


def decide_dns(cfg, domain):
    if cfg.get("dns_mode") != "whitelist":
        for suf in CN_DOMAIN_SUFFIXES:
            if domain == suf or domain.endswith("." + suf):
                return "交给国内 DNS %s 解析（就近节点）" % cfg.get("cn_dns")
        return "交给上游 DNS %s 解析" % cfg["upstream_dns"]
    for d in read_whitelist(cfg):
        if domain == d or domain.endswith("." + d):
            return "放行（白名单命中 %s）" % d
    return "阻断（返回 0.0.0.0）"


def explain(cfg, target):
    """返回几行人类可读的判断结果"""
    t = target.strip().lower()
    kind, val = resolve_target(t)
    out = []
    if kind in ("ip", "cidr"):
        for ip in val:
            if "/" in ip:
                out.append("%s 整段 → %s" % (ip, _ip_line(cfg, ip.split("/")[0])))
            else:
                out.append("%s → %s" % (ip, _ip_line(cfg, ip)))
        return out
    out.append("DNS：%s" % decide_dns(cfg, t))
    if kind is None:
        out.append("解析失败：%s" % val)
        return out
    out.append("解析到 %d 个 IP：" % len(val))
    for ip in val:
        out.append("　%s → %s" % (ip, _ip_line(cfg, ip)))
    return out


# ---------------------------------------------------------------------------
# 实验台：贴一批域名进来，看它们到底怎么走
# ---------------------------------------------------------------------------
_DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
               4: "NOTIMP", 5: "REFUSED"}
DNS_TIMEOUT = 2.0
LAB_LIMIT = 30                  # 一次最多测这么多个目标


def _dns_skip_name(buf, off):
    while True:
        if off >= len(buf):
            raise ValueError("报文截断")
        n = buf[off]
        if n == 0:
            return off + 1
        if n & 0xC0 == 0xC0:
            return off + 2
        off += 1 + n


def _dns_read_name(buf, off, depth=0):
    if depth > 8:
        return ""
    parts = []
    while off < len(buf):
        n = buf[off]
        if n == 0:
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                break
            ptr = ((n & 0x3F) << 8) | buf[off + 1]
            parts.append(_dns_read_name(buf, ptr, depth + 1))
            break
        parts.append(buf[off + 1:off + 1 + n].decode("ascii", "replace"))
        off += 1 + n
    return ".".join(p for p in parts if p)


def dns_query_a(server, name, timeout=DNS_TIMEOUT):
    """自己发 DNS 报文查 A 记录，不依赖 dig/nslookup（标准库实现）。

    返回 (ips, cname, err)；err 为 None 表示查询成功。
    """
    labels = [p for p in name.rstrip(".").split(".") if p]
    if not labels:
        return [], "", "空域名"
    try:
        qname = b"".join(bytes([len(p)]) + p.encode("idna") for p in labels)
    except UnicodeError as e:
        return [], "", "域名编码失败（%s）" % e
    if len(qname) + 1 > 255:
        return [], "", "域名过长"

    qid = secrets.randbelow(0xFFFF)
    pkt = (struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
           + qname + b"\x00" + struct.pack(">HH", 1, 1))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (server, 53))
        data, _ = sock.recvfrom(4096)
    except socket.timeout:
        return [], "", "超时（%s:53 无响应）" % server
    except OSError as e:
        return [], "", "查询失败（%s）" % e
    finally:
        sock.close()

    if len(data) < 12:
        return [], "", "响应过短"
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if rid != qid:
        return [], "", "响应 ID 不匹配"
    if not flags & 0x8000:
        return [], "", "收到的不是响应报文"
    if flags & 0x0200:
        return [], "", "响应被截断（TC=1），需要 TCP 才能取全"
    rcode = flags & 0x000F
    if rcode:
        return [], "", "DNS 返回 %s" % _DNS_RCODES.get(rcode, "RCODE=%d" % rcode)

    ips, cname = [], ""
    off = 12
    try:
        for _ in range(qd):
            off = _dns_skip_name(data, off) + 4
        for _ in range(an):
            off = _dns_skip_name(data, off)
            if off + 10 > len(data):
                break
            rtype, rclass, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
            off += 10
            if rtype == 5:
                cname = _dns_read_name(data, off)
            elif rtype == 1 and rclass == 1 and rdlen == 4:
                ips.append(socket.inet_ntoa(data[off:off + 4]))
            off += rdlen
    except (ValueError, struct.error):
        pass
    return sorted(set(ips)), cname, None


def parse_targets(text, limit=LAB_LIMIT):
    """从粘贴的文本里提取域名 / IP / CIDR，去重保序。

    容忍一行一个、逗号/空格/分号混排，以及整条 URL。
    返回 (目标列表, 被忽略的片段数)。没有点号的碎片（多半是粘贴进来的
    散文）直接跳过，免得堆一堆无意义的错误行。
    """
    out, seen, dropped = [], set(), 0
    for chunk in re.split(r"[\s,，;；、]+", text or ""):
        t = chunk.strip().strip("\"'`<>()[]")
        if not t or t.startswith("#"):
            continue
        t = t.lower()
        if "://" in t:
            t = re.split(r"[/?#]", t.split("://", 1)[1], 1)[0]
        elif not CIDR_RE.match(t):
            t = t.split("/", 1)[0]
        if not CIDR_RE.match(t) and ":" in t:
            t = t.split(":", 1)[0]          # 去掉端口
        t = t.strip(".")
        if not t:
            continue
        if "." not in t:
            dropped += 1
            continue
        if t in seen:
            continue
        seen.add(t)
        out.append(t)
        if len(out) >= limit:
            break
    return out, dropped


def run_experiment(cfg, targets):
    """对每个目标跑一遍完整链路：三路 DNS 解析 → 逐 IP 判定走向"""
    vpn_dns = cfg.get("vpn_gateway", "10.8.0.1")
    servers = (("客户端 dnsmasq", vpn_dns),
               ("国内 DNS", cfg.get("cn_dns", "223.5.5.5")),
               ("上游 DNS", cfg.get("upstream_dns", "1.1.1.1")))

    rows, jobs = [], []
    for t in targets:
        row = {"target": t, "kind": "", "ips": [], "dns": {}, "items": [],
               "error": "", "verdict": "", "blocked": False}
        if CIDR_RE.match(t):
            ip, pfx = t.split("/")
            if _valid_ipv4(ip) and pfx.isdigit() and 0 <= int(pfx) <= 32:
                row["kind"] = "cidr"
                row["ips"] = [t]
            else:
                row["error"] = "CIDR 不合法"
        elif IPV4_RE.match(t):
            if _valid_ipv4(t):
                row["kind"] = "ip"
                row["ips"] = [t]
            else:
                row["error"] = "IP 不合法"
        elif DOMAIN_RE.match(t):
            row["kind"] = "domain"
            for label, srv in servers:
                jobs.append((len(rows), label, srv, t))
        else:
            row["error"] = "既不是 IP/CIDR，也不是合法域名"
        rows.append(row)

    if jobs:
        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = {pool.submit(dns_query_a, srv, name): (i, label, srv)
                    for i, label, srv, name in jobs}
            for fut in as_completed(futs):
                i, label, srv = futs[fut]
                try:
                    ips, cname, err = fut.result()
                except Exception as e:  # noqa: BLE001
                    ips, cname, err = [], "", "查询异常（%s）" % e
                rows[i]["dns"][label] = {"server": srv, "ips": ips,
                                         "cname": cname, "err": err}

    for row in rows:
        if row["kind"] == "domain":
            # 判定依据按可信度排序：客户端实际用的 dnsmasq → 国内 → 上游 → 系统
            # 保证「显示出来的 IP」和「用来判定的 IP」始终是同一批
            ips, used = [], ""
            for label in ("客户端 dnsmasq", "国内 DNS", "上游 DNS"):
                rec = row["dns"].get(label) or {}
                if rec.get("ips"):
                    ips, used = list(rec["ips"]), label
                    break
            if not ips:
                try:
                    infos = socket.getaddrinfo(row["target"], None, socket.AF_INET)
                    ips = sorted({i[4][0] for i in infos})
                    if ips:
                        used = "系统解析"
                except OSError:
                    ips = []
            row["decided_by"] = used
            if not ips:
                row["error"] = "解析不到 A 记录"
            row["ips"] = ips[:16]
            row["blocked"] = any(ip == "0.0.0.0" for ip in ips)

        for ip in row["ips"]:
            if ip == "0.0.0.0":
                row["items"].append({"ip": ip, "via": "blocked",
                                     "reason": "被拦截（DNS 返回 0.0.0.0）",
                                     "note": "", "prefix": None, "net": "",
                                     "mode": ""})
                continue
            # CIDR 按网络地址判断走向，但显示保留整段
            d = route_decision(cfg, ip.split("/")[0])
            d["ip"] = ip
            row["items"].append(d)

        vias = {i["via"] for i in row["items"]}
        if not row["items"]:
            row["verdict"] = "无结果"
        elif "blocked" in vias:
            row["verdict"] = "被拦截"
        elif vias == {"vpn"}:
            row["verdict"] = "全部走 VPN"
        elif vias == {"direct"}:
            row["verdict"] = "全部直连"
        elif "vpn" in vias and "direct" in vias:
            row["verdict"] = "混合"
        else:
            row["verdict"] = "无法判断"
    return rows


# ---------------------------------------------------------------------------
# 在线状态 / 服务
# ---------------------------------------------------------------------------
def human_size(n):
    n = float(n or 0)
    if n < 1024:
        return "%d B" % n
    for unit in ("KB", "MB", "GB"):
        n /= 1024.0
        if n < 1024 or unit == "GB":
            return "%.1f %s" % (n, unit)
    return "%.1f GB" % n


def _as_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def parse_status(cfg):
    """解析 openvpn-status.log，返回在线列表；文件不存在返回 None

    OpenVPN 2.6 默认写 status-version 3，每行是 CLIENT_LIST,CN,来源,内网IP,...
    老版本写 v1，是 Common Name 表头 + 裸 CSV。两种都得认——
    只认 v1 的话，2.6 上永远显示「在线 0 个」。
    """
    path = cfg["status_log"]
    if not os.path.isfile(path):
        return None
    rows = []
    in_v1 = False
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.rstrip("\n")

                # 新格式（status-version 2/3）
                if line.startswith("CLIENT_LIST,"):
                    p = line.split(",")
                    if len(p) < 8:
                        continue
                    rows.append({
                        "name": p[1],
                        "real": p[2],
                        "vip": p[3],
                        "recv": _as_int(p[5]),
                        "sent": _as_int(p[6]),
                        "since": p[7],
                        "username": p[9] if len(p) > 9 else "",
                    })
                    continue

                # 老格式（status-version 1）
                if line.startswith("Common Name,"):
                    in_v1 = True
                    continue
                if not in_v1:
                    continue
                if (not line.strip() or line.startswith("ROUTING TABLE")
                        or line.startswith("GLOBAL STATS")
                        or line.startswith("END")):
                    in_v1 = False
                    continue
                p = line.split(",")
                if len(p) < 6:
                    continue
                rows.append({
                    "name": p[0],
                    "real": p[1],
                    "vip": p[2],
                    "recv": _as_int(p[3]),
                    "sent": _as_int(p[4]),
                    "since": ",".join(p[5:]).strip(),
                    "username": "",
                })
    except OSError:
        return None
    return rows


def service_state(name):
    try:
        p = subprocess.run(["systemctl", "is-active", name],
                           capture_output=True, text=True, timeout=5)
        return (p.stdout or "").strip() or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def restart_service(cfg, name):
    if name not in cfg.get("services", []):
        return False, "不允许操作该服务"
    try:
        p = subprocess.run(["systemctl", "restart", name],
                           capture_output=True, text=True, timeout=60)
        return p.returncode == 0, (p.stdout + p.stderr).strip()[:400] or "已重启"
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def make_backup(cfg):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        pki = cfg["pki_dir"]
        if os.path.isdir(pki):
            tar.add(pki, arcname="pki")
        if os.path.isfile(CONFIG_PATH):
            tar.add(CONFIG_PATH, arcname="config.json")
    return buf.getvalue()


def make_clients_bundle(cfg):
    """把所有 .ovpn 打成一个 tar.gz，方便一次下载（同样应用「不分流」开关）"""
    buf = io.BytesIO()
    d = cfg["clients_dir"]
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        if os.path.isdir(d):
            for name in sorted(os.listdir(d)):
                if name.endswith(".ovpn") and CLIENT_NAME_RE.match(name[:-5]):
                    data = read_client_profile(cfg, name[:-5])
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    ti.mode = 0o600
                    ti.mtime = int(time.time())
                    tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
CSS = """
:root{--bg:#f6f7f9;--card:#fff;--line:#e3e6ea;--text:#1f2328;--muted:#656d76;
--accent:#2563eb;--danger:#dc2626;--ok:#15803d;--warn:#b45309}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:24px 16px 60px}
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
td.act{width:210px;text-align:right;white-space:nowrap}
input[type=text],input[type=password],textarea,select{width:100%;padding:8px 10px;
border:1px solid var(--line);border-radius:6px;font-size:14px;background:#fff;color:var(--text)}
textarea{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;resize:vertical}
input:focus,textarea:focus{outline:2px solid rgba(37,99,235,.25);border-color:var(--accent)}
button,.btn{display:inline-block;padding:7px 13px;border:1px solid var(--line);border-radius:6px;
background:#fff;color:var(--text);font-size:13px;cursor:pointer;text-decoration:none}
button:hover,.btn:hover{border-color:#c9ced6;background:#fafbfc}
.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.primary:hover{background:#1d4ed8;border-color:#1d4ed8;color:#fff}
.danger{color:var(--danger);border-color:#f0c9c9}
.danger:hover{background:#fef2f2}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row input[type=text]{flex:1;min-width:180px}
.row select{width:auto;min-width:96px}
.subcard{margin-top:14px;padding:12px 14px;border:1px solid var(--line);
border-radius:8px;background:#fafbfc}
.subhead{display:flex;align-items:center;gap:8px;font-size:13px;font-weight:600;
margin-bottom:6px;flex-wrap:wrap}
.subdiv{height:1px;background:var(--line);margin:12px 0}
.check{display:inline-flex;align-items:center;gap:6px;font-size:13px;
color:var(--muted);white-space:nowrap;cursor:pointer;user-select:none}
.check input{margin:0}
.rolegrid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}
.stack{background:#fbfcfd;border:1px solid var(--line);border-radius:12px;
padding:16px 16px 6px;margin-bottom:16px}
.stack .card{background:#fff;margin-bottom:10px;border-radius:8px}
.shead{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap;margin:0}
.shead h2{margin:0;font-size:16px}
.slead{color:var(--muted);font-size:13px;margin:6px 0 0}
.comp{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin:12px 0 4px;
padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:#fff;font-size:12px}
.comp .lab{color:var(--muted)}
.comp a{color:var(--text);text-decoration:none;border-bottom:1px dashed #c3c9d1}
.comp a:hover{color:var(--accent);border-color:var(--accent)}
.comp a.dead{color:#9aa3ad;text-decoration:line-through;border-color:#dde1e6}
.comp b{font-weight:600}
.comp .tot{font-size:13px;font-weight:600}
.comp .op{color:var(--muted)}
.lyr{border-left:2px solid var(--line);padding-left:12px;margin:16px 0 0}
.lyrhead{display:flex;align-items:center;gap:7px;flex-wrap:wrap;margin:0 0 8px}
.lnum{display:inline-flex;align-items:center;justify-content:center;width:20px;height:20px;
border-radius:50%;background:#eef2ff;color:#4338ca;font-size:11px;font-weight:600;flex:0 0 auto}
.lno{display:inline-block;margin-right:6px;padding:0 5px;border-radius:4px;background:#eef2ff;
color:#4338ca;font-size:11px;font-weight:600;vertical-align:1px}
.lyrhead b{font-size:13px}
.ldesc{color:var(--muted);font-size:12px}
.lchips{margin-left:auto;display:flex;gap:5px;flex-wrap:wrap}
.chip{display:inline-block;padding:1px 7px;border-radius:20px;font-size:11px;
background:#f1f3f5;color:var(--muted);white-space:nowrap}
.chip.c1{background:#fef2f2;color:var(--danger)}
.chip.c2{background:#fffbeb;color:var(--warn)}
.chip.c3{background:#ecfdf3;color:var(--ok)}
@media(max-width:620px){.lchips{margin-left:0}.lyr{padding-left:8px}
.stack{padding:12px 10px 2px}.stack .card{padding:14px 12px}
.stack td.act{width:auto;white-space:normal}}

.guide{background:var(--card);border:1px solid var(--line);border-radius:10px;margin-bottom:16px}
.guide summary{cursor:pointer;padding:12px 16px;font-size:13px;display:flex;align-items:center;
gap:8px;flex-wrap:wrap;list-style:none}
.guide summary::-webkit-details-marker{display:none}
.guide summary::before{content:"▸";color:var(--muted);font-size:11px;line-height:1}
.guide[open] summary::before{content:"▾"}
.guide summary b{font-weight:600}
.guide summary span{color:var(--muted)}
.gbody{padding:0 16px 16px}
.ggrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
.ggrid a{display:block;padding:10px 12px;border:1px solid var(--line);border-radius:8px;
text-decoration:none;color:var(--text);background:#fafbfc}
.ggrid a:hover{border-color:var(--accent);background:#f5f8ff}
.ggrid b{display:block;font-size:13px;font-weight:600}
.ggrid span{display:block;font-size:12px;color:var(--muted);margin-top:3px;line-height:1.5}
[id^="g-"]{scroll-margin-top:14px}
@media(max-width:620px){.ggrid{grid-template-columns:1fr}}
.rolegrid button{width:100%}
@media(max-width:620px){.rolegrid{grid-template-columns:repeat(2,minmax(0,1fr))}}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;
background:#f1f3f5;padding:1px 4px;border-radius:4px}
.msg{padding:10px 12px;border-radius:6px;margin-bottom:14px;font-size:13px}
.msg.ok{background:#ecfdf3;color:var(--ok);border:1px solid #c7f0d6}
.msg.err{background:#fef2f2;color:var(--danger);border:1px solid #f5cdcd}
.msg.warn{background:#fffbeb;color:var(--warn);border:1px solid #f7e3b5}
.tag{display:inline-block;padding:1px 7px;border-radius:20px;font-size:11px;
background:#eef2ff;color:#4338ca;font-weight:400}
.tag.on{background:#ecfdf3;color:var(--ok)}
.tag.off{background:#fef2f2;color:var(--danger)}
.empty{color:var(--muted);font-size:13px;padding:14px 0}
.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
pre.mono{background:#fbfcfd;border:1px solid var(--line);border-radius:8px;
padding:12px;overflow:auto;max-height:460px;margin:0;line-height:1.7}
.hint{color:var(--muted);font-size:12px;margin-top:8px}
"""


def page(title, body, authed=True):
    nav = ""
    if authed:
        nav = ('<div class="top"><div><h1>OpenVPN 管理面板</h1>'
               '<div class="sub" style="margin:0">客户端 · 分流 · 运维</div></div>'
               '<div><a class="btn" href="/get">客户端下载</a> '
               '<a class="btn" href="/rules">生效清单</a> '
               '<a class="btn" href="/lab">实验台</a> '
               '<a class="btn" href="/audit">审计日志</a> '
               '<a class="btn" href="/logout">退出</a></div></div>')
    return (
        "<!doctype html><html lang=zh-CN><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        "<title>%s</title><style>%s</style></head><body><div class=wrap>%s%s</div></body></html>"
        % (html.escape(title), CSS, nav, body)
    )


def login_page(err="", need_totp=False):
    msg = '<div class="msg err">%s</div>' % html.escape(err) if err else ""
    totp_input = ""
    if need_totp:
        totp_input = ('<div style="margin-bottom:12px">'
                      '<input type="text" name="code" placeholder="动态验证码（6 位）" '
                      'inputmode="numeric" autocomplete="one-time-code" required></div>')
    body = """
<div class="card" style="max-width:380px;margin:60px auto">
  <h1 style="margin-bottom:16px">OpenVPN 管理面板</h1>
  %s
  <form method=post action="/login">
    <div style="margin-bottom:12px">
      <input type="password" name="password" placeholder="管理密码" autofocus required>
    </div>
    %s
    <button class="primary" style="width:100%%">登录</button>
  </form>
  <div style="text-align:center;margin-top:14px;font-size:13px">
    <a href="/get">下载客户端软件（Windows / 安卓 / 苹果，免登录）</a>
  </div>
</div>""" % (msg, totp_input)
    return page("登录", body, authed=False)


# ---------------------------------------------------------------------------
# 客户端软件安装包托管与下载（App 安装包不含密钥，/get 与 /pkg/<平台> 支持免登录）
# ---------------------------------------------------------------------------
APP_PACKAGES = {
    "windows": {
        "label": "Windows 客户端",
        "sub": "OpenVPN Connect 官方版（Win 10 / Win 11，64 位）",
        "filename": "OpenVPN-Connect-Windows.msi",
        "ctype": "application/x-msi",
        "url": "https://openvpn.net/downloads/openvpn-connect-v3-windows.msi",
        "official_page": "https://openvpn.net/client/",
        "min_size": 30 * 1024 * 1024,
        "howto": "双击 .msi 安装 → 打开 OpenVPN Connect → 右上角「+」→ Upload File 选 .ovpn",
    },
    "macos": {
        "label": "macOS 客户端",
        "sub": "OpenVPN Connect 官方版（macOS 安装镜像 DMG）",
        "filename": "OpenVPN-Connect-macOS.dmg",
        "ctype": "application/x-apple-diskimage",
        "url": "https://openvpn.net/downloads/openvpn-connect-v3-macos.dmg",
        "official_page": "https://openvpn.net/client/",
        "min_size": 50 * 1024 * 1024,
        "howto": "打开 .dmg 把 OpenVPN Connect 拖进「应用程序」→ 首次打开允许添加 VPN 配置 → 导入 .ovpn",
    },
    "android": {
        "label": "安卓 Android 客户端",
        "sub": "APK 直装（开源版 OpenVPN for Android，免谷歌框架，兼容所有 .ovpn）",
        "filename": "OpenVPN-for-Android.apk",
        "ctype": "application/vnd.android.package-archive",
        "url": "",  # 从 F-Droid API 动态解析最新版本
        "official_page": "https://f-droid.org/packages/de.blinkt.openvpn/",
        "min_size": 5 * 1024 * 1024,
        "howto": "允许「安装未知来源应用」→ 安装 APK → 打开 App 点右上角「+」→ 从文件导入 .ovpn",
    },
}
APP_PACKAGE_ORDER = ("windows", "macos", "android")
IOS_APPSTORE_URL = "https://apps.apple.com/app/openvpn-connect/id590379981"
GOOGLE_PLAY_URL = "https://play.google.com/store/apps/details?id=net.openvpn.openvpn"
PKG_MAX_BYTES = 1024 * 1024 * 1024  # 单个安装包上限 1GB，防止异常流量撑爆磁盘

_pkg_state_lock = threading.Lock()
_pkg_state = {}   # key -> {"running": bool, "done": int, "total": int, "msg": str, "ok": bool|None}
_pkg_fetch_locks = {}
PKG_HTTP_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")


def pkg_dir(cfg):
    d = cfg.get("packages_dir") or "/var/lib/openvpn-panel/packages"
    return d


def pkg_local_info(cfg, key):
    """返回 (文件路径或 None, 文件大小字节, sidecar 元数据 dict)"""
    if key not in APP_PACKAGES:
        return None, 0, {}
    meta_info = APP_PACKAGES[key]
    fp = os.path.join(pkg_dir(cfg), meta_info["filename"])
    try:
        sz = os.path.getsize(fp)
    except OSError:
        return None, 0, {}
    if sz < meta_info["min_size"]:
        return None, sz, {}
    meta = {}
    try:
        with open(fp + ".json", "r", encoding="utf-8") as f:
            m = json.load(f)
            if isinstance(m, dict):
                meta = m
    except (OSError, ValueError):
        pass
    return fp, sz, meta


def resolve_package_url(key):
    """解析上游下载地址，返回 (下载 URL, 版本说明文字)；解析失败 url 返回空串"""
    if key not in APP_PACKAGES:
        return "", ""
    meta_info = APP_PACKAGES[key]
    if key != "android":
        return meta_info["url"], ""
    # 安卓：F-Droid API v1 返回 packages 列表（含 versionName / versionCode），
    # 对应仓库文件固定命名为 <包名>_<versionCode>.apk
    try:
        req = urllib.request.Request(
            "https://f-droid.org/api/v1/packages/de.blinkt.openvpn",
            headers={"User-Agent": PKG_HTTP_UA, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=20) as r:
            data = json.loads(r.read(4 * 1024 * 1024).decode("utf-8"))
        pkgs = data.get("packages") or []
        if isinstance(pkgs, dict):
            pkgs = [dict(v, versionName=k) for k, v in pkgs.items()]
        best = None
        for item in pkgs:
            if not isinstance(item, dict):
                continue
            vc = item.get("versionCode")
            if isinstance(vc, int) and (best is None or vc > best.get("versionCode", 0)):
                best = item
        if best and best.get("versionCode"):
            vc = best["versionCode"]
            vn = str(best.get("versionName") or vc)
            return ("https://f-droid.org/repo/de.blinkt.openvpn_%s.apk" % vc,
                    "v%s" % vn)
    except Exception as e:  # noqa: BLE001
        _pkg_log("resolve android url failed: %r" % (e,))
    return "", ""


def _pkg_log(msg):
    try:
        sys.stderr.write("[panel-packages] %s\n" % msg)
        sys.stderr.flush()
    except Exception:  # noqa: BLE001
        pass


def _pkg_state_update(key, **kw):
    with _pkg_state_lock:
        st = dict(_pkg_state.get(key) or {})
        st.update(kw)
        _pkg_state[key] = st


def pkg_state(key):
    with _pkg_state_lock:
        return dict(_pkg_state.get(key) or {})


def validate_package_file(key, path):
    """校验下载到本地的安装包：大小合理、不是 HTML 错误页、魔数匹配"""
    meta_info = APP_PACKAGES[key]
    try:
        sz = os.path.getsize(path)
    except OSError as e:
        return False, "读取文件失败: %s" % e
    if sz < meta_info["min_size"]:
        return False, "文件太小（%d 字节），不像安装包" % sz
    if sz > PKG_MAX_BYTES:
        return False, "文件超过 1GB 上限"
    try:
        with open(path, "rb") as f:
            head = f.read(1024)
            if not head or head.lstrip()[:1] == b"<":
                return False, "下载到的是网页而不是安装包（可能官网返回了错误页）"
            if key == "windows":
                # Windows Installer .msi 是 OLE2 复合文档（D0CF11E0），不是 MZ
                if head[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
                    return False, "不是有效的 MSI 安装包（文件头不匹配）"
            elif key == "android":
                if head[:4] != b"PK\x03\x04":
                    return False, "不是有效的 APK（ZIP）文件"
            elif key == "macos":
                # DMG (UDIF) 尾部 512 字节块以 magic "koly" 标识开头
                f.seek(-512, os.SEEK_END)
                tail = f.read(512)
                if b"koly" not in tail:
                    return False, "不是有效的 DMG 磁盘镜像（尾部缺少 koly 标识）"
    except OSError as e:
        return False, "校验文件失败: %s" % e
    return True, "ok"


def fetch_package(cfg, key):
    """同步流式下载安装包到服务器本地（64KB 分块，内存占用极小）。返回 (ok, message)"""
    if key not in APP_PACKAGES:
        return False, "未知的平台: %s" % key
    with _pkg_state_lock:
        lk = _pkg_fetch_locks.get(key)
        if lk is None:
            lk = threading.Lock()
            _pkg_fetch_locks[key] = lk
    if not lk.acquire(blocking=False):
        return False, "该平台安装包正在拉取中，请稍候刷新查看"

    d = pkg_dir(cfg)
    meta_info = APP_PACKAGES[key]
    final_path = os.path.join(d, meta_info["filename"])
    tmp_path = final_path + ".part"
    try:
        _pkg_state_update(key, running=True, done=0, total=0, msg="正在解析下载地址...", ok=None)
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o755)

        free = shutil.disk_usage(d).free
        if free < meta_info["min_size"] + 300 * 1024 * 1024:
            raise RuntimeError("服务器剩余磁盘不足（仅剩 %.0f MB），已取消拉取以免写满磁盘"
                               % (free / 1048576))

        url, ver_label = resolve_package_url(key)
        if not url:
            if key == "android":
                # API 暂时不可用时按 F-Droid 页面兜底提示，不乱猜版本号
                raise RuntimeError("暂时无法从 F-Droid 获取最新安卓版本号，请稍后重试（或用页面上的官方链接直接下载）")
            url = meta_info["url"]

        _pkg_state_update(key, msg="正在从官方源下载 " + (ver_label or meta_info["label"]))
        req = urllib.request.Request(url, headers={"User-Agent": PKG_HTTP_UA})
        t0 = time.time()
        done = 0
        with urllib.request.urlopen(req, timeout=30) as resp, open(tmp_path, "wb") as out:
            try:
                total = int(resp.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                total = 0
            _pkg_state_update(key, total=total)
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                done += len(chunk)
                if done > PKG_MAX_BYTES:
                    raise RuntimeError("下载超过 1GB 上限，已中止")
                if done % (2 * 1024 * 1024) < 256 * 1024 or done < 1024 * 1024:
                    _pkg_state_update(key, done=done)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())
        _pkg_state_update(key, done=done)

        ok, why = validate_package_file(key, tmp_path)
        if not ok:
            raise RuntimeError("文件校验未通过：" + why)

        os.replace(tmp_path, final_path)
        os.chmod(final_path, 0o644)
        meta = {
            "fetched_at": int(time.time()),
            "fetched_at_str": time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_url": url,
            "version_label": ver_label,
            "size": done,
        }
        try:
            with open(final_path + ".json", "w", encoding="utf-8") as mf:
                json.dump(meta, mf, ensure_ascii=False, indent=2)
            os.chmod(final_path + ".json", 0o644)
        except OSError:
            pass

        dt = max(time.time() - t0, 0.1)
        msg = "已保存到服务器（%.1f MB，平均 %.1f MB/s%s）" % (
            done / 1048576, done / 1048576 / dt, ("，" + ver_label) if ver_label else "")
        _pkg_state_update(key, running=False, ok=True, msg=msg)
        return True, msg
    except Exception as e:  # noqa: BLE001
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        msg = str(e) or repr(e)
        _pkg_state_update(key, running=False, ok=False, msg="拉取失败：" + msg)
        _pkg_log("fetch %s failed: %s" % (key, msg))
        return False, msg
    finally:
        try:
            lk.release()
        except RuntimeError:
            pass


def start_package_fetch(cfg, key):
    """后台守护线程拉取安装包，立即返回（不阻塞面板请求）"""
    if key != "all" and key not in APP_PACKAGES:
        return False, "未知平台"
    keys = list(APP_PACKAGE_ORDER) if key == "all" else [key]
    started = []
    for k in keys:
        st = pkg_state(k)
        if st.get("running"):
            continue
        fp, _, _ = pkg_local_info(cfg, k)
        if st.get("msg") == "正在排队...":
            continue
        _pkg_state_update(k, running=True, msg="正在排队...", done=0)
        import copy as _copy
        snap = _copy.deepcopy(cfg)
        t = threading.Thread(target=fetch_package, args=(snap, k), daemon=True,
                             name="pkg-fetch-" + k)
        t.start()
        started.append(APP_PACKAGES[k]["label"])
    if not started:
        return False, "所选平台的安装包都正在拉取中，请稍候刷新查看进度"
    return True, "已开始后台拉取：" + "、".join(started) + "。安装包较大（约 40~260 MB），页面每 5 秒自动刷新进度。"


def _pkg_fetch_form_btn(key, label, cls=""):
    return ('<form method=post action="/packages/fetch" style="display:inline;margin:2px 2px 0 0">'
            '<input type=hidden name=key value="%s">'
            '<button class="%s">%s</button></form>') % (html.escape(key), cls, html.escape(label))


# 网页内多线程加速下载（同源 fetch + HTTP Range，无需安装任何工具，PC 和安卓手机浏览器通用）
# 原理：跨境线路丢包导致浏览器默认的单 TCP 流拥塞窗口崩塌（实测只剩 ~35KB/s），
# 页面 JS 并发拉取 512KB 分段（卡死 12s 自动中止重试），全部到齐后在浏览器内拼装 Blob 触发保存。
FAST_PKG_JS = r"""<script>
(function(){
  if (window.__fastPkgInit) return;
  window.__fastPkgInit = true;
  var STATES = {};
  window.fastPkgDownload = function(key, filename) {
    var btn = document.getElementById('fastbtn-' + key);
    var box = document.getElementById('fastprog-' + key);
    var bar = document.getElementById('fastbar-' + key);
    var txt = document.getElementById('fasttxt-' + key);
    var url = '/pkg/' + key;
    if (STATES[key] && STATES[key].running) {
      STATES[key].cancelled = true;
      txt.textContent = '正在取消...';
      return;
    }
    var st = { running: true, cancelled: false, ctrls: [] };
    STATES[key] = st;
    btn.textContent = '点击取消下载';
    box.style.display = 'block';
    bar.value = 0;
    txt.textContent = '正在连接服务器获取文件信息...';

    var CHUNK = 512 * 1024;
    var WORKERS = 8;
    var REQ_TIMEOUT = 12000;
    var MAX_RETRY = 25;

    function sleep(ms) { return new Promise(function(res){ setTimeout(res, ms); }); }

    function fetchOnce(s, e, timeoutMs) {
      var ctrl = new AbortController();
      st.ctrls.push(ctrl);
      var timer = setTimeout(function(){ try { ctrl.abort(); } catch(e){} }, timeoutMs);
      return fetch(url, { headers: { Range: 'bytes=' + s + '-' + e }, cache: 'no-store', signal: ctrl.signal })
        .then(function(r){
          clearTimeout(timer);
          return r;
        }, function(err){
          clearTimeout(timer);
          throw err;
        });
    }

    function fetchRange(s, e) {
      var attempt = 0;
      function tryOne() {
        attempt++;
        if (st.cancelled) return Promise.reject(new Error('已取消'));
        return fetchOnce(s, e, REQ_TIMEOUT).then(function(r){
          if (r.status === 200) { window.location.href = url; return Promise.reject(new Error('已跳转普通下载')); }
          if (r.status !== 206) throw new Error('HTTP ' + r.status);
          return r.arrayBuffer();
        }).then(function(ab){
          if (!ab || ab.byteLength !== e - s + 1) throw new Error('分段长度不符');
          return new Uint8Array(ab);
        }).catch(function(err){
          if (st.cancelled || attempt >= MAX_RETRY) throw err;
          return sleep(Math.min(2000, 200 * attempt)).then(tryOne);
        });
      }
      return tryOne();
    }

    function getTotal() {
      var attempt = 0;
      function tryOne() {
        attempt++;
        if (st.cancelled) return Promise.reject(new Error('已取消'));
        return fetchOnce(0, 0, 10000).then(function(r){
          var cr = r.headers.get('Content-Range') || '';
          if (r.status === 200) { window.location.href = url; throw new Error('已跳转普通下载'); }
          if (r.status === 206 && cr.indexOf('/') >= 0) {
            var t = parseInt(cr.split('/')[1], 10);
            if (t > 0) return t;
          }
          throw new Error('bad content-range');
        }).catch(function(err){
          if (st.cancelled || attempt >= 15) throw err;
          return sleep(600).then(tryOne);
        });
      }
      return tryOne();
    }

    getTotal().then(function(total){
      var nChunks = Math.ceil(total / CHUNK);
      var chunks = new Array(nChunks);
      var idxs = [];
      for (var i = nChunks - 1; i >= 0; i--) idxs.push(i); // pop() 顺序取 0,1,2...
      var doneBytes = 0;
      var lastT = Date.now(), lastB = 0;

      var uiTimer = setInterval(function(){
        var now = Date.now();
        var spd = Math.max(0, (doneBytes - lastB) / Math.max((now - lastT) / 1000, 0.1));
        lastT = now; lastB = doneBytes;
        var pct = (doneBytes * 100 / total).toFixed(1);
        var mb = (doneBytes / 1048576).toFixed(1);
        var tmb = (total / 1048576).toFixed(1);
        var kb = Math.round(spd / 1024);
        var eta = spd > 1024 ? Math.round((total - doneBytes) / spd) : -1;
        bar.value = doneBytes * 100 / total;
        txt.textContent = '已下载 ' + pct + '%（' + mb + ' / ' + tmb + ' MB）· 当前 ' + kb +
          ' KB/s' + (eta >= 0 ? ' · 预计还需约 ' + eta + ' 秒' : '') + '（下载中请勿关闭页面）';
      }, 1000);

      function worker() {
        if (st.cancelled || !idxs.length) return Promise.resolve();
        var i = idxs.pop();
        var s = i * CHUNK;
        var e = Math.min(s + CHUNK, total) - 1;
        return fetchRange(s, e).then(function(buf){
          chunks[i] = buf;
          doneBytes += (e - s + 1);
          return worker();
        });
      }

      var pool = [];
      for (var w = 0; w < WORKERS; w++) pool.push(worker());
      return Promise.all(pool).then(function(){
        clearInterval(uiTimer);
        if (st.cancelled) throw new Error('已取消');
        txt.textContent = '下载完成，正在生成文件并保存...';
        var blob = new Blob(chunks, { type: 'application/octet-stream' });
        var objUrl = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = objUrl;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        st.running = false;
        btn.textContent = '加速下载（多线程推荐）';
        bar.value = 100;
        while (txt.firstChild) txt.removeChild(txt.firstChild);
        txt.appendChild(document.createTextNode('文件已生成！若浏览器未自动弹出保存，'));
        var again = document.createElement('a');
        again.href = objUrl;
        again.download = filename;
        again.textContent = '点这里保存 ' + filename;
        txt.appendChild(again);
        txt.appendChild(document.createTextNode('。'));
        setTimeout(function(){ URL.revokeObjectURL(objUrl); }, 10 * 60 * 1000);
      }, function(err){
        clearInterval(uiTimer);
        throw err;
      });
    }).catch(function(err){
      st.running = false;
      btn.textContent = '加速下载（多线程推荐）';
      if (st.cancelled || (err && err.message === '已取消')) {
        txt.textContent = '已取消下载，可重新点击「加速下载」按钮开始。';
      } else {
        txt.textContent = '加速下载未完成：' + (err && err.message ? err.message : String(err)) +
          '。可点击重试，或改用「普通下载 / 官方源直连」。';
      }
    });
  };
})();
</script>"""


def packages_card_body(cfg, authed):
    """生成软件下载主体 HTML。只包含 App 安装包，绝不含任何 .ovpn 或密钥。"""
    cards = []
    for key in APP_PACKAGE_ORDER:
        info = APP_PACKAGES[key]
        fp, sz, meta = pkg_local_info(cfg, key)
        st = pkg_state(key)

        extra_links = []
        if fp:
            size_txt = "%.1f MB" % (sz / 1048576)
            badge = '<span class="tag on">服务器直发</span>'
            src_line = "服务器已存安装包（%s），可直接下载" % size_txt
            btn_txt = "本服务器下载（%s）" % size_txt
            extra_links.append('<a href="/pkg/%s?src=official">也可以试试官方源直连</a>' % key)
            btn_block = (
                '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center">'
                '<button type="button" class="btn primary" id="fastbtn-%s" '
                'onclick="fastPkgDownload(\'%s\',\'%s\')">加速下载（多线程推荐）</button>'
                '<a class="btn" href="/pkg/%s">普通下载（%s）</a></div>'
                '<div id="fastprog-%s" style="display:none;margin-top:8px">'
                '<progress id="fastbar-%s" value="0" max="100" style="width:100%%;height:14px"></progress>'
                '<div class="hint" id="fasttxt-%s" style="margin-top:4px"></div></div>'
            ) % (key, key, info["filename"], key, html.escape(size_txt), key, key, key)
        else:
            badge = '<span class="tag">官方源</span>'
            src_line = "服务器暂未存安装包，点击后自动跳转到官方下载源"
            btn_txt = "下载安装包"
            btn_block = ('<div><a class="btn primary" href="/pkg/%s">%s</a></div>'
                         % (key, html.escape(btn_txt)))

        if key == "android":
            extra_links.append('<a href="%s" target="_blank" rel="noopener">有 Google Play？下官方蓝标 OpenVPN Connect</a>'
                               % html.escape(GOOGLE_PLAY_URL))
            if meta.get("version_label"):
                src_line += " · " + html.escape(meta["version_label"])
        elif key == "windows":
            extra_links.append('<a href="https://openvpn.net/community-downloads/" target="_blank" rel="noopener">偏好经典版 OpenVPN GUI（社区版）？</a>')

        admin_part = ""
        if authed:
            admin_part = (
                '<div style="margin-top:8px;border-top:1px dashed #e5e7eb;padding-top:6px">'
                '%s<div class="hint" style="margin-top:4px">%s</div></div>'
            ) % (
                _pkg_fetch_form_btn(key, "更新安装包到服务器" if fp else "预下载到服务器"),
                html.escape(st.get("msg", "")) if st.get("msg") else "预下载后别人从这台服务器直接拉安装包，速度更快",
            )

        item_html = (
            '<div style="border:1px solid #e3e6ea;border-radius:8px;padding:14px;background:#fbfcfd">'
            '<div style="font-weight:600;font-size:15px;margin-bottom:4px">%s %s</div>'
            '<div class="hint" style="margin:0 0 10px">%s</div>'
            '%s'
            '<div class="hint" style="margin-top:8px">%s</div>'
            '<div class="hint" style="margin-top:8px"><b>导入方法：</b>%s</div>'
            '%s'
            '%s'
            '</div>'
        ) % (
            html.escape(info["label"]), badge, html.escape(info["sub"]),
            btn_block, html.escape(src_line), html.escape(info["howto"]),
            ('<div class="hint" style="margin-top:6px">' + " · ".join(extra_links) + '</div>') if extra_links else "",
            admin_part,
        )
        cards.append(item_html)

    # iOS 单独一张卡片（iOS 不支持直接网页侧载 IPA，只能跳 App Store）
    ios_html = (
        '<div style="border:1px solid #e3e6ea;border-radius:8px;padding:14px;background:#fbfcfd">'
        '<div style="font-weight:600;font-size:15px;margin-bottom:4px">iPhone / iPad 客户端 '
        '<span class="tag">App Store</span></div>'
        '<div class="hint" style="margin:0 0 10px">OpenVPN Connect 官方版（苹果设备只能从 App Store 安装）</div>'
        '<div><a class="btn primary" href="%s" target="_blank" rel="noopener">去 App Store 下载</a></div>'
        '<div class="hint" style="margin-top:8px;color:#b45309">注意：国区 App Store 已下架此类 App。'
        '如果搜不到，需要退出 App Store 账号，换非国区（如美区）Apple ID 登录后再下。</div>'
        '<div class="hint" style="margin-top:8px"><b>导入方法：</b>在 Safari 下载好 .ovpn 配置 → 点浏览器下载记录里的文件 → '
        '左下角「分享」→ 往右滑找到「用 OpenVPN Connect 打开」（或 App 内「+」→ File 选文件）</div>'
        '</div>'
    ) % html.escape(IOS_APPSTORE_URL)
    cards.append(ios_html)

    any_running = any(pkg_state(k).get("running") for k in APP_PACKAGE_ORDER)
    refresh_js = ("<script>setTimeout(function(){location.reload()},5000)</script>"
                  if (authed and any_running) else "")

    admin_box = ""
    if authed:
        admin_box = (
            '<div style="margin-top:12px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px">'
            '<div style="font-size:13px"><b>关于下载速度：</b>跨境线路丢包会让浏览器默认的单线程下载掉到几十 KB/s。'
            '预下载到服务器后，用户点「加速下载（多线程推荐）」可在网页内并发拉取分段拼装，'
            '通常比单线程快数倍到十倍；若官方源本身更快，也可点「官方源直连」。</div>'
            '<div style="margin-top:6px">%s</div>'
            '</div>'
        ) % _pkg_fetch_form_btn("all", "一键预下载 / 更新全部安装包到服务器", "primary")

    tip = ('<div class="hint" style="margin-bottom:12px">这里只提供<b>客户端软件安装包</b>，不含任何账号密钥，'
           '可以直接把免登录下载页发给同事朋友。<b>VPN 配置文件（.ovpn）</b>请在下方「客户端列表」按账户下载。')
    if not authed:
        tip += '建议优先点<b>「加速下载（多线程推荐）」</b>，会自动绕过单线程限速并在完成后弹出保存；下载中请不要关闭本页。'
    tip += '</div>'
    return (
        '%s'
        '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px">%s</div>'
        '%s'
        '%s'
    ) % (tip, "".join(cards), admin_box, refresh_js) + FAST_PKG_JS


def card_apps(cfg, base_url=""):
    share_line = ""
    if base_url:
        share_line = (
            '<div class="hint" style="margin-top:10px">免登录下载页（直接发给别人，对方不用密码就能下软件）：'
            '<a href="%s/get" target="_blank" class="mono">%s/get</a></div>'
        ) % (html.escape(base_url), html.escape(base_url))
    return ('<div class="card"><h2>客户端软件下载（App 安装包） '
            '<span class="tag">免登录可下</span></h2>%s%s</div>'
            ) % (packages_card_body(cfg, True), share_line)


def public_apps_page(cfg, base_url=""):
    login_hint = (
        '<div style="margin-top:16px;padding:10px 12px;border:1px solid #fde68a;background:#fffbeb;'
        'border-radius:8px;font-size:13px;color:#92400e">'
        '<b>还差一步：要连上这台 VPN，你还需要 .ovpn 配置文件。</b><br>'
        '安装包只是软件本身，里面没有你的账号。请找管理员要该账户的 .ovpn 文件'
        '（或一次性配置下载链接），下载后在客户端里导入即可，不需要登录管理后台。</div>'
    )
    body = (
        '<div class="top" style="margin-bottom:12px"><div><h1>OpenVPN 客户端下载</h1>'
        '<div class="sub" style="margin:0">Windows · macOS · 安卓 · iPhone/iPad</div></div></div>'
        '<div class="card"><h2>1. 下载并安装客户端软件</h2>%s</div>'
        '<div class="card"><h2>2. 导入你的 .ovpn 配置文件</h2>'
        '<div style="font-size:13px;line-height:1.9">'
        '① 拿到管理员发给你的 <code>.ovpn</code> 文件（或用管理员给的临时下载链接在浏览器直接下载）；<br>'
        '② 打开刚装好的 OpenVPN 客户端，选择「导入 / Import / 右上角 +」→ 选择文件，找到刚下载的 <code>.ovpn</code>；<br>'
        '③ 保存配置，把开关拨到「连接」。如果提示输入用户名密码，按管理员给你的账号密码填写（内嵌了密码的配置会自动跳过）。'
        '</div>%s</div>'
        '<div style="text-align:center;margin-top:16px" class="hint">'
        '<a href="/login">管理员登录后台 →</a></div>'
    ) % (packages_card_body(cfg, False), login_hint)
    return page("OpenVPN 客户端下载", body, authed=False)


def card_clients(cfg, clients):
    auth_on = read_auth_mode(cfg) == "on"

    if clients:
        trs = []
        for c in clients:
            name = html.escape(c["name"])
            q = urllib.parse.quote(c["name"])
            left = c["days_left"]

            if left is None:
                exp = '<span class=mono>%s</span>' % html.escape(c["expire"])
            else:
                color = ""
                if left <= 7:
                    color = "color:#b91c1c;font-weight:600"
                elif left <= 30:
                    color = "color:#b45309"
                exp = ('<span class=mono style="%s">%s</span>'
                       '<div class=hint style="margin:2px 0 0">剩余 %d 天</div>'
                       % (color, html.escape(c["expire"]), left))

            if c.get("nopass"):
                pw = '<span class="tag">免密</span>'
            elif c.get("embedded"):
                pw = '<span class="tag on">免登录</span>'
            elif c["has_password"]:
                pw = '<span class="tag on">已设置</span>'
            elif auth_on:
                pw = '<span class="tag off">未设置</span>'
            else:
                pw = '<span class="tag">免密</span>'

            # 免密开关：免密的不需要密码，非免密的必须有密码才能连
            if c.get("nopass"):
                np_form = (
                    '<form method=post action="/clients/nopass" class="row" '
                    'style="margin-top:6px">'
                    '<input type=hidden name=name value="%s">'
                    '<input type=hidden name=op value="del">'
                    '<button>取消免密（改为要密码）</button>'
                    '<span class="hint" style="margin:0">取消后必须有密码才能连</span>'
                    '</form>' % name)
            else:
                # 面板上不再提供「设为免密」：免登录已经覆盖了它的全部实际用途，
                # 而且免密的吊销只能靠吊销证书，比改密码麻烦。
                # 真要用（比如设备存不了密码）走命令行：openvpn-ce.sh nopass <名>
                np_form = ""

            if c["name"] in no_split_names(cfg):
                ns_state = '<span class="tag on">不分流（全走 VPN）</span>'
                ns_btn = '<button name="op" value="off">关闭不分流（恢复跟随分流）</button>'
            else:
                ns_state = '<span class="tag">跟随分流</span>'
                ns_btn = '<button name="op" value="on">开启不分流（全部走 VPN）</button>'
            ns_block = (
                '<div style="margin-top:8px;padding:8px 10px;border:1px solid #e3e6ea;border-radius:6px">'
                '<div>路由分流：%s</div>'
                '<form method=post action="/clients/no-split" class="row" style="margin-top:6px">'
                '<input type=hidden name=name value="%s">%s</form>'
                '<div class="hint" style="margin-top:4px">开关改动后，需在该设备重新下载 .ovpn '
                '导入并断开重连才生效；不影响其他账户。</div></div>'
            ) % (ns_state, name, ns_btn)
            detail = (
                '<details style="margin-top:8px;text-align:left">'
                '<summary style="cursor:pointer;font-size:12px;color:#6b7280">'
                '分流 / 认证 / 密码 / 续期</summary>'
                '%s'
                '%s'
                '<form method=post action="/clients/passwd" class="row" '
                'style="margin-top:8px">'
                '<input type=hidden name=name value="%s">'
                '<input type=password name=password placeholder="连接密码（≥6 位）" '
                'style="flex:1;min-width:120px">'
                '<button class="primary">保存</button>'
                '<button name="action" value="clear">清除</button>'
                '</form>'
                '<form method=post action="/clients/renew" class="row" '
                'style="margin-top:6px">'
                '<input type=hidden name=name value="%s">'
                '<input type=text name=days value="365" inputmode=numeric '
                'style="width:88px" title="新的有效期（天）">'
                '<button>续期</button>'
                '<span class="hint" style="margin:0">重新签发，旧配置失效</span>'
                '</form></details>' % (ns_block, np_form, name, name))

            confirm = html.escape("吊销 %s 后该配置立即失效，确定？" % c["name"],
                                  quote=True)
            if c["name"] == "shared":
                shown = ('%s <span class="tag on">共享</span>' % name)
                confirm = html.escape(
                    "吊销共享配置会让所有装了这份文件的设备同时掉线，确定？",
                    quote=True)
            else:
                shown = name
            ns_badge = (' <span class="tag on" title="所有流量走 VPN，不直连国内">不分流</span>'
                        if c["name"] in no_split_names(cfg) else "")
            trs.append(
                '<tr><td><b>%s</b>%s<div class=hint style="margin:2px 0 0">%d B</div></td>'
                '<td>%s</td><td>%s</td>'
                '<td class=act style="width:300px">'
                '<a class="btn" href="/download/%s">下载</a> '
                '<a class="btn" href="/download-embed/%s" '
                'title="凭据写进配置，导入后直接连">下载免登录</a> '
                '<form method=post action="/download-token" style=display:inline>'
                '<input type=hidden name=name value="%s">'
                '<button>链接</button></form> '
                '<form method=post action="/clients/revoke" style=display:inline '
                'onsubmit="return confirm(&quot;%s&quot;)">'
                '<input type=hidden name=name value="%s">'
                '<button class="danger">吊销</button></form>%s</td></tr>'
                % (shown, ns_badge, c["size"], exp, pw, q, q, name, confirm, name, detail))

        table = ("<table><tr><th>客户端</th><th>到期</th><th>认证</th><th></th></tr>"
                 "%s</table>" % "".join(trs))
    else:
        table = '<div class="empty">还没有客户端配置，用下面的表单新建一个。</div>'

    if auth_on:
        mode_tag = '<span class="tag on">已开启</span>'
        toggle = ('<form method=post action="/auth/mode" style=display:inline '
                  'onsubmit="return confirm(&quot;关闭后所有客户端不再需要密码，确定？&quot;)">'
                  '<input type=hidden name=mode value=off>'
                  '<button>关闭密码认证</button></form>')
        mode_hint = ('客户端连接时用户名填客户端名称，密码是下面设置的。'
                     '改密码不需要重新下载配置。'
                     '想让配置文件自己带凭据、导入就能连，点该行的「下载免登录」。')
    else:
        mode_tag = '<span class="tag">未开启</span>'
        toggle = ('<form method=post action="/auth/mode" style=display:inline '
                  'onsubmit="return confirm(&quot;开启后所有客户端都必须输密码，'
                  '且 .ovpn 会重新生成（旧配置失效），确定？&quot;)">'
                  '<input type=hidden name=mode value=on>'
                  '<button class="primary">开启密码认证</button></form>')
        mode_hint = ('开启后 .ovpn 会重新生成，旧配置立即失效，需要重新下载。'
                     '没设密码的客户端会连不上，开启前先把密码设好。')

    has_shared = os.path.isfile(os.path.join(cfg["clients_dir"], "shared.ovpn"))
    has_full = os.path.isfile(os.path.join(cfg["clients_dir"], "shared-100.ovpn"))
    auth_hint = ("连接时用户名密码填自己的账号（面板上设过密码的任一账号）。"
                 if auth_on else "导入即可连，不需要账号密码。")
    dl_shared = ('<a class="btn" href="/download/shared">下载共享配置</a>'
                 if has_shared else "")
    dl_full = ('<a class="btn" href="/download/shared-100">下载 100% 全量版</a>'
               if has_full else "")
    # 注意：<form> 必须是 .row 本身，不能塞在 .row 里——否则 checkbox 和按钮
    # 会在 form 内部竖着排，外面那行看起来就是错位的。
    shared_block = (
        '<div class="subcard">'
        '<div class="subhead">共享配置 <span class="tag">一份多端</span></div>'
        '<div class="hint" style="margin:0 0 10px">'
        '一份文件装到所有设备，多台同时在线不会互相顶掉。<br>'
        + auth_hint +
        '</div>'
        '<form method=post action="/clients/shared" class="row" style="margin:0">'
        + dl_shared +
        '<label class="check"><input type="checkbox" name="nopass" value="1">免密版</label>'
        '<button class="primary">'
        + ("重新生成共享配置" if has_shared else "生成共享配置") +
        '</button></form>'
        '<div class="subdiv"></div>'
        '<div class="hint" style="margin:0 0 10px">'
        '<b>100% 全量版</b>：国内网段写进配置本身（约 330KB / 7456 条），'
        '握手只发 1 条 PUSH_REPLY，弱网也不卡；但只有 '
        '<b>OpenVPN GUI / Tunnelblick / NetworkManager</b> 能导入，'
        'OpenVPN Connect（含 Windows 桌面版）会报 <code>profile is too large</code>，'
        '它只吃上面那份 2.8KB 标准版。'
        '</div>'
        '<form method=post action="/clients/full" class="row" style="margin:0">'
        + dl_full +
        '<button>' + ("重新生成全量版" if has_full else "生成 100% 全量版") +
        '</button></form>'
        '</div>'
    )

    return (
        '<div class="card">'
        '<h2>客户端配置 <span class="tag">%s</span></h2>'
        '%s%s'
        '<div class="row" style="margin-top:14px">'
        '<a class="btn" href="/download-all">打包下载全部（.tar.gz）</a>'
        '<span class="hint" style="margin:0">一次拿全，解压后逐个导入</span>'
        '</div>'
        '<form method=post action="/clients/new" style="margin-top:14px">'
        '<div class="row">'
        '<input type="text" name="name" placeholder="新客户端名称，如 phone / laptop" required>'
        '<input type="text" name="days" value="365" inputmode=numeric '
        'style="width:96px" title="证书有效期（天）">'
        '<button class="primary">新建</button>'
        '</div>'
        '<div class="row" style="margin-top:8px">'
        '<input type="password" name="password" placeholder="连接密码（可留空，之后也能设）">'
        '</div>'
        '</form>'
        '<div class="row" style="margin-top:14px;padding-top:12px;'
        'border-top:1px solid var(--line)">'
        '<span style="font-size:13px">用户名密码认证 %s</span>%s</div>'
        '<div class="hint">%s</div>'
        '<div class="hint">下载后直接导入客户端即可连接。吊销会删除配置并更新 CRL，立即失效。</div>'
        '<div class="hint">服务器上也能直接取：<code>openvpn-panel.py --token phone</code> '
        '生成一次性链接，<code>openvpn-panel.py --bundle</code> 打包到 /root 供 scp。</div>'
        '</div>'
        % ("证书 + 密码" if auth_on else "autologin · 无需账号密码",
           table, shared_block, mode_tag, toggle, mode_hint))


def card_online(cfg, online):
    if online is None:
        inner = ('<div class="empty">读不到状态文件，可能还没部署社区版，'
                 '或服务端没有客户端连接过。</div>')
    elif not online:
        inner = '<div class="empty">当前没有客户端在线。</div>'
    else:
        rows = "".join(
            "<tr><td><b>%s</b></td><td class=mono>%s</td><td class=mono>%s</td>"
            "<td class=num>%s</td><td class=num>%s</td><td class=mono>%s</td></tr>"
            % (html.escape(r["name"]), html.escape(r["real"]), html.escape(r["vip"]),
               human_size(r["recv"]), human_size(r["sent"]), html.escape(r["since"]))
            for r in online
        )
        inner = ("<table><tr><th>客户端</th><th>来源地址</th><th>内网 IP</th>"
                 "<th>接收</th><th>发送</th><th>连接时间</th></tr>%s</table>" % rows)

    count = len(online) if online else 0
    tag_cls = " on" if count else ""
    return f"""
<div class="card">
  <h2>在线连接 <span class="tag{tag_cls}">{count} 个</span></h2>
  {inner}
  <div class="hint">数据来自 {html.escape(cfg["status_log"])}，服务端每 10 秒写一次。
  断开后最多再显示约 2 分钟（要等 keepalive 超时）。</div>
</div>
"""


def card_services(cfg):
    rows = ""
    for name in cfg.get("services", []):
        st = service_state(name)
        cls = "on" if st == "active" else "off"
        rows += ('<tr><td class=mono>%s</td><td><span class="tag %s">%s</span></td>'
                 '<td class=act><form method=post action="/services/restart" style=display:inline>'
                 '<input type=hidden name=name value="%s">'
                 '<button>重启</button></form></td></tr>'
                 % (html.escape(name), cls, html.escape(st), html.escape(name)))
    return f"""
<div class="card">
  <h2>服务状态</h2>
  <table><tr><th>服务</th><th>状态</th><th></th></tr>{rows}</table>
  <div class="hint">重启 dnsmasq 会短暂中断解析；重启 VPN 会断开所有在线连接。</div>
</div>
"""


def card_mode(cfg):
    split_on = (cfg.get("dns_mode", "split") == "split")
    return f"""
<div class="card">
  <h2>DNS 策略</h2>
  <div class="hint" style="margin:-6px 0 12px">决定客户端的域名解析方式，改完自动生效。</div>
  <form method=post action="/mode">
    <label style="display:block;padding:10px 0;border-bottom:1px solid var(--line)">
      <input type=radio name=mode value=split {'checked' if split_on else ''}>
      <b>分流（推荐）</b> — 正常解析，不阻断任何域名。国内网站直连、国外网站走 VPN，由客户端路由表决定。
    </label>
    <label style="display:block;padding:10px 0">
      <input type=radio name=mode value=whitelist {'checked' if not split_on else ''}>
      <b>白名单管控</b> — 只放行白名单里的域名，其余全部返回 0.0.0.0。注意：国内网站也会一起打不开。
    </label>
    <button class="primary" style="margin-top:6px">保存策略</button>
  </form>
</div>
"""


def card_routes(cfg, probe=""):
    routes = cfg.get("routes", [])
    if routes:
        rrows = ""
        for e in routes:
            direction = "走 VPN" if e.get("via") == "vpn" else "直连"
            ips = ", ".join(e.get("ips", [])) or "-"
            rrows += (
                '<tr><td class=mono>%s</td>'
                '<td class=mono style="color:var(--muted)">%s</td>'
                '<td><span class="tag">%s</span></td><td class=act>'
                '<form method=post action="/routes/delete" style=display:inline>'
                '<input type=hidden name=target value="%s">'
                '<button class="danger">移除</button></form></td></tr>'
            ) % (html.escape(e["target"]), html.escape(ips), direction,
                 html.escape(e["target"]))
        table = ('<table><tr><th>目标</th><th>解析到的 IP</th><th>走向</th><th></th></tr>'
                 '%s</table>' % rrows)
    else:
        table = ('<div class="empty">还没有自定义规则。分流模式会按 IP 段自动判断，'
                 '这里只用来给个别站点开小灶。</div>')

    result = ""
    if probe:
        lines = explain(cfg, probe)
        result = ('<div class="msg ok" style="margin-top:12px"><b>%s</b><br>%s</div>'
                  % (html.escape(probe),
                     "<br>".join(html.escape(x) for x in lines)))

    return f"""
<div class="card">
  <h2>代理范围 <span class="tag">域名 / IP 自定义</span></h2>
  <div class="hint" style="margin:-6px 0 12px">
    OpenVPN 只能按 IP 分流，域名在保存时会解析成当前 IP。
    规则由服务端下发，<b>客户端不用重新下载配置</b>；但保存会重算服务端配置并重启一次，
    <b>所有在线设备会断开重连</b>——这一层改的是全局表，没有只影响一台设备的写法。
    CDN 站点的 IP 会变，隔一阵点一次「重新解析」即可。
  </div>
  {table}
  <form method=post action="/routes/add" class="row" style="margin-top:14px">
    <input type="text" name="target" placeholder="域名或 IP/CIDR，如 chatgpt.com 或 1.2.3.0/24">
    <select name="via">
      <option value="vpn">走 VPN</option>
      <option value="direct">直连</option>
    </select>
    <button class="primary">添加</button>
  </form>

  <details style="margin-top:14px">
    <summary style="cursor:pointer;font-size:13px">批量导入（每行一条：目标 [vpn|direct]）</summary>
    <form method=post action="/routes/import" style="margin-top:10px">
      <textarea name="lines" rows="5" placeholder="chatgpt.com vpn&#10;openai.com vpn&#10;1.2.3.0/24 direct"></textarea>
      <div class="row" style="margin-top:8px">
        <select name="default_via">
          <option value="vpn">未标注方向时 → 走 VPN</option>
          <option value="direct">未标注方向时 → 直连</option>
        </select>
        <button class="primary">导入</button>
      </div>
    </form>
  </details>

  <form method=post action="/routes/apply" style="margin-top:14px">
    <button>重新解析并下发到服务端</button>
  </form>

  <form method=post action="/routes/test" class="row" style="margin-top:14px">
    <input type="text" name="target" value="{html.escape(probe)}"
           placeholder="输入域名或 IP，看它会走 VPN 还是直连">
    <button>测试</button>
  </form>
  {result}
</div>
"""


PUSH_LIMIT = 786432  # ovpn3 ProfileParseLimits::MAX_PUSH_SIZE


def push_profile_stats(cfg):
    """各精度下服务端要推送多少（按 ovpn3 的 OptionList 计费：文本 + 选项 64 + 每 token 16）"""
    nets = []
    try:
        with open(cfg["cn_cidr_file"], "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "/" not in line:
                    continue
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except ValueError:
                    continue
    except OSError:
        return {}
    total = sum(n.num_addresses for n in nets) or 1

    def cost(n):
        return len("route %s %s" % (n.network_address, n.netmask)) + 64 + 4 * 16

    out = {}
    for prefix in (0, 12, 16, 20, 21, 22, 23, 24):
        sub = nets if prefix == 0 else [n for n in nets if n.prefixlen <= prefix]
        size = sum(cost(n) for n in sub)
        out[prefix] = {
            "count": len(sub),
            "kb": size / 1024.0,
            "cover": sum(n.num_addresses for n in sub) / total * 100.0,
            "ok": size <= PUSH_LIMIT,
        }
    return out


def precision_choices(cfg):
    """精度选项：(值, 名称, 说明)。条数与推送体积按当前清单实时算"""
    stats = push_profile_stats(cfg)

    def fmt(prefix, name, note):
        s = stats.get(prefix)
        if not s:
            return (prefix, name, note)
        desc = "%d 条 · 推送 %.0fKB · 覆盖 %.2f%%" % (s["count"], s["kb"], s["cover"])
        if not s["ok"]:
            desc += " · 超 768KB 推送上限"
        if note:
            desc += "；" + note
        return (prefix, name, desc)

    return [
        fmt(21, "/21 及更粗（推荐）", "实测最稳：129 条控制消息"),
        fmt(20, "/20 及更粗", "弱网兜底：只用 95 条控制消息"),
        fmt(22, "/22 及更粗", "更准，但要 219 条控制消息，弱网易失败"),
        fmt(16, "/16 及更粗", "很省，小段会误走 VPN"),
        fmt(12, "/12 及更粗", "最省，只适合只看大块直连"),
        fmt(0, "100%（完整清单）", "仅桌面 C 客户端可用"),
    ]


# 一条 PUSH_REPLY 大约装 21 条路由，其余是表头与 redirect-gateway/DNS。
# 这几个档位是 2026-12-12 在真实跨境线路上数出来的，优先用实测值。
PUSH_MSG_MEASURED = {0: 370, 22: 219, 21: 129, 20: 95}


def push_msg_count(prefix, count):
    """估算要拆成多少条控制消息（决定弱网下能不能握手成功）"""
    if prefix in PUSH_MSG_MEASURED:
        return PUSH_MSG_MEASURED[prefix]
    return max(1, int(round(count / 20.7)))


def clear_ccd(cfg):
    """切到非「排除国内」模型时清掉分类/场景的 ccd，避免残留 net_gateway 冒充分流"""
    d = cfg["ccd_dir"]
    n = 0
    for name in ccd_names(cfg):
        p = os.path.join(d, name)
        if os.path.exists(p):
            try:
                os.remove(p)
                n += 1
            except OSError:
                pass
    return n


def card_model(cfg):
    cur = read_split_mode(cfg)
    nets = read_foreign_list(cfg)
    stats = push_profile_stats(cfg) or {}
    maxp = read_route_max_prefix(cfg)
    base = stats.get(maxp) or {}
    base_cnt = base.get("count", 0)
    base_msg = push_msg_count(maxp, base_cnt)
    fn = len(nets)
    fmsg = fn + 2                      # 两条给客户端 DNS 走隧道
    rows = [
        ("china-direct", "排除国内（推荐）",
         "%d 段 · %d 条控制消息 · 猜错只是变慢" % (base_cnt, base_msg)),
        ("foreign", "只走境外段",
         "%d 段 · %d 条控制消息 · 猜错就打不开" % (fn, fmsg)),
        ("all", "全走隧道", "0 条路由 · 所有流量绕服务器一圈"),
    ]
    opts = ""
    for val, name, desc in rows:
        sel = " selected" if val == cur else ""
        opts += ('<option value="%s"%s>%s — %s</option>'
                 % (val, sel, html.escape(name), html.escape(desc)))
    label = MODE_LABEL.get(cur, cur)
    desc = MODE_DESC.get(cur, "未读取到分流模式，可能是手工改过配置。")
    lines = "\n".join(html.escape(str(n)) for n in nets)
    extra = ""
    if cur == "foreign" and not nets:
        extra = ('<div class="msg err" style="margin:12px 0 0">境外网段清单是空的，'
                 '现在等于全直连——任何境外站都打不开。先补一份清单。</div>')
    return f"""
<div class="card">
  <h2>路由模型 <span class="tag">{html.escape(label)}</span></h2>
  <div class="hint" style="margin:-6px 0 12px">
    决定隧道是「默认」还是「例外」。这是分流的根开关：<b>精度、业务分类、工作场景
    三张卡片只在「排除国内」下有意义</b>，换模型后它们下发的东西会一起失效。
  </div>
  <form method=post action="/split/model" class="row">
    <select name="mode" style="flex:1">{opts}</select>
    <button class="primary">切换并下发</button>
  </form>
  <div class="hint">{html.escape(desc)}</div>
  {extra}
  <div class="hint">切换后<b>已在线的设备要断开重连</b>才会换路由：push 的路由只在建连时下发一次。</div>
  <details style="margin-top:14px">
    <summary style="cursor:pointer;font-size:13px">境外网段清单（{fn} 条，切到「只走境外段」时按它下发）</summary>
    <form method=post action="/split/foreign" style="margin-top:10px">
      <textarea name="cidrs" rows="12" class="mono"
        placeholder="一行一条 CIDR，例如 140.82.112.0/20">{lines}</textarea>
      <div class="hint" style="margin:8px 0 0">
        保存时会做一次合并去重。清单外的境外站不会被代理，这也是这个模型唯一的风险来源。
      </div>
      <button class="primary" style="margin-top:8px">保存清单</button>
    </form>
  </details>
</div>
"""


def card_precision(cfg):
    if read_split_mode(cfg) != "china-direct":
        return f"""
<div class="card">
  <h2>分流精度 <span class="tag">当前模型下不适用</span></h2>
  {model_banner(cfg)}
  <div class="hint">精度只是「排除国内」模型里的一个参数：把国内直连段裁剪到多粗。
  换成别的模型后，国内段根本不参与下发，这里没有可调的东西。</div>
</div>
"""
    cur = read_route_max_prefix(cfg)
    stats = push_profile_stats(cfg)
    opts = ""
    for val, name, desc in precision_choices(cfg):
        sel = " selected" if val == cur else ""
        opts += ('<option value="%d"%s>%s — %s</option>'
                 % (val, sel, html.escape(name), html.escape(desc)))
    s = stats.get(cur) or {}
    curlab = "100%" if cur == 0 else "/%d" % cur
    if s and not s["ok"]:
        alt = stats.get(21) or {}
        warn = ('<div class="msg err" style="margin:12px 0 0">'
                '当前 %s 要推送 %.0fKB，超过客户端 768KB 上限（MAX_PUSH_SIZE）。'
                'OpenVPN Connect 会卡在握手阶段——这就是「100%% 清单连不上」的原因。'
                '建议改成 /21（%.0fKB / %d 条控制消息）。</div>'
                % (curlab, s["kb"], alt.get("kb", 0),
                   push_msg_count(21, alt.get("count", 0))))
    elif cur and cur > 21:
        warn = ('<div class="msg err" style="margin:12px 0 0">'
                '当前 %s 体积没超限，但要拆成 <b>约 %d 条控制消息</b>（每 21 条路由一条），'
                '全部走可靠控制通道、逐条等 ACK。弱网下实测 /22 就是这样反复重连、连不上。'
                '建议改成 /21（%d 条控制消息）。</div>'
                % (curlab, push_msg_count(cur, s.get("count", 0)),
                   push_msg_count(21, (stats.get(21) or {}).get("count", 0))))
    else:
        warn = ""
    return f"""
<div class="card">
  <h2>分流精度 <span class="tag">{"100%" if cur == 0 else "/%d 及更粗" % cur}</span></h2>
  <div class="hint" style="margin:-6px 0 12px">
    路由由服务端 push 给客户端，<b>不写进客户端配置文件</b>，所以不受 256KB 的 profile 限制。
    但下发的路由会被拆成多条控制消息（每 21 条路由一条），跨境弱网下这些消息要逐条等 ACK，
    条数比体积更要命：/21 实测 129 条、稳定；/22 是 219 条、会握手超时。
    下面每条都标了实际条数与体积。
  </div>
  <form method=post action="/split/precision" class="row">
    <select name="prefix" style="flex:1">{opts}</select>
    <button class="primary">保存并下发</button>
  </form>
  {warn}
  <div class="hint">保存后自动重算并重启服务端，客户端不用重新下载配置。</div>
  <div class="hint">要「路由写死在本地、完全不依赖 push」，用客户端配置卡片里的
  「生成 100% 全量版」——那是另一个文件，只给桌面 C 客户端用。</div>
  <div class="hint">需求不止「整体粗细」时，用下面的<b>业务分类</b>单独给某类业务更具体的路由。</div>
</div>
"""


# ---------------------------------------------------------------------------
# 业务分类：叠加在「网段分类（精度）」之上的第二层
#
# 网段分类决定「国内大段整体直连到什么粗细」，业务分类决定「某类业务单独怎么办」：
#   follow  跟随基础（默认，不额外下发）
#   direct  强制直连——该业务的网段若比基础更具体，补一条 net_gateway
#   vpn     强制走 VPN——下发比基础更具体的 vpn_gateway，用最长前缀盖掉直连大段
# 网段由域名解析 + 国内分配表反查得到，每个分类只有几条到十几条，控制消息成本很低。
# ---------------------------------------------------------------------------
CAT_SPECS = [
    ("video", "视频",
     "bilibili.com iqiyi.com v.qq.com youku.com mgtv.com douyin.com kuaishou.com ixigua.com"),
    ("music", "音乐", "music.163.com y.qq.com kugou.com kuwo.cn music.migu.cn"),
    ("game", "游戏", "game.qq.com game.163.com mihoyo.com wanmei.com sdo.com 4399.com"),
    ("pay", "支付银行",
     "www.alipay.com www.tenpay.com www.unionpay.com www.icbc.com.cn www.ccb.com "
     "www.abchina.com www.bankofchina.com www.cmbchina.com www.spdb.com.cn"),
    ("shop", "电商购物", "taobao.com tmall.com jd.com pinduoduo.com suning.com vip.com"),
    ("social", "社交资讯",
     "weibo.com zhihu.com xiaohongshu.com douban.com baidu.com tieba.baidu.com "
     "sohu.com sina.com.cn 163.com"),
    ("cloud", "云与IDC",
     "aliyun.com tencent.com huaweicloud.com volcengine.com qiniu.com upyun.com qcloud.com"),
    ("gov", "政务公共", "12306.cn www.chinatax.gov.cn www.mps.gov.cn www.122.gov.cn"),
    ("app", "应用商店", "mi.com www.mi.com sj.qq.com"),
]
CAT_IDS = [c[0] for c in CAT_SPECS]
CAT_NAME = {c[0]: c[1] for c in CAT_SPECS}
CAT_DOMAINS = {c[0]: c[2].split() for c in CAT_SPECS}
CAT_MODES = [("follow", "跟随基础"), ("direct", "强制直连"), ("vpn", "强制走 VPN")]
# 单条分类路由最多放到 /16：再宽就是整个运营商/云厂商的地址池，
# 「强制走 VPN」时会把无关流量一起拖进隧道。
CAT_MAX_PREFIX = 16
# ---------------------------------------------------------------------------
# 工作场景（职业包）
# 切换场景 = 把「这类工作里国内必须直连的站」解析成网段，补一条 net_gateway。
# 海外站默认就走 VPN，列出来只为兜底（万一某个 IP 被国内清单误收录）。
# 顺序按国内实际需求强度排：跨境电商是刚需里的刚需（断网=生意停摆）。
# ---------------------------------------------------------------------------
ROLE_SPECS = [
    ("ecom", "跨境电商 / 外贸", "店铺后台走 VPN，国内 ERP、物流、单一窗口直连",
     "1688.com cainiao.com www.sf-express.com yanwen.com yunexpress.com 4px.com "
     "dianxiaomi.com mabangerp.com eccang.com tongtool.com www.singlewindow.cn "
     "www.chinaport.gov.cn pingpongx.com lianlianpay.com jinritemai.com yangkeduo.com "
     "aliyun.com qcloud.com",
     "amazon.com sellercentral.amazon.com shopify.com tiktok.com facebook.com "
     "business.facebook.com ads.google.com paypal.com wise.com etsy.com ebay.com "
     "aliexpress.com ups.com fedex.com"),
    ("dev", "软件研发", "GitHub / npm / Docker 走 VPN，Gitee、云控制台直连",
     "gitee.com csdn.net juejin.cn oschina.net cnblogs.com segmentfault.com "
     "infoq.cn 51cto.com coding.net tapd.cn atomgit.com gitcode.com "
     "aliyun.com cloud.tencent.com huaweicloud.com volcengine.com",
     "github.com gitlab.com stackoverflow.com npmjs.com pypi.org hub.docker.com "
     "developer.mozilla.org huggingface.co openai.com anthropic.com vercel.com "
     "supabase.com go.dev rust-lang.org"),
    ("ai", "AI / 独立开发", "海外模型 API 走 VPN，国内大模型平台与控制台直连",
     "bigmodel.cn moonshot.cn deepseek.com minimaxi.com baichuan-ai.com "
     "modelscope.cn siliconflow.cn aliyun.com volcengine.com cloud.tencent.com "
     "huaweicloud.com",
     "openai.com chatgpt.com anthropic.com claude.ai huggingface.co "
     "colab.research.google.com kaggle.com replicate.com together.ai groq.com "
     "cursor.com v0.dev vercel.com supabase.com midjourney.com"),
    ("acad", "学术科研", "Google Scholar / arXiv 走 VPN，知网、基金委、CARSI 直连",
     "cnki.net wanfangdata.com.cn cqvip.com sciencenet.cn www.nsfc.gov.cn "
     "ncpssd.org carsi.edu.cn chsi.com.cn",
     "scholar.google.com arxiv.org ieeexplore.ieee.org dl.acm.org "
     "link.springer.com sciencedirect.com nature.com science.org "
     "pubmed.ncbi.nlm.nih.gov webofscience.com jstor.org researchgate.net "
     "overleaf.com zotero.org semanticscholar.org biorxiv.org ssrn.com"),
    ("fin", "金融投资", "海外行情与监管披露走 VPN，行情软件、交易所、网银直连",
     "eastmoney.com 10jqka.com.cn xueqiu.com www.sse.com.cn szse.cn www.chinaclear.cn "
     "www.csrc.gov.cn www.pbc.gov.cn icbc.com.cn ccb.com www.abchina.com www.boc.cn",
     "bloomberg.com tradingview.com finance.yahoo.com marketwatch.com cnbc.com "
     "investing.com reuters.com wsj.com ft.com sec.gov nasdaq.com cmegroup.com "
     "futunn.com tigerbrokers.com"),
    ("design", "设计创意", "Behance / Figma 走 VPN，站酷、花瓣、国内素材站直连",
     "zcool.com.cn huaban.com ui.cn www.gtn9.com ibaotu.com 58pic.com nipic.com "
     "vcg.com gaoding.com canva.cn iconfont.cn js.design mastergo.com",
     "behance.net dribbble.com pinterest.com figma.com adobe.com unsplash.com "
     "pexels.com freepik.com envato.com midjourney.com fontawesome.com"),
    ("film", "影视 / 视频创作", "YouTube / 素材库走 VPN，B站创作中心、国内素材盘直连",
     "bilibili.com member.bilibili.com creator.douyin.com capcut.cn "
     "xinpianchang.com vjshi.com 699pic.com aliyundrive.com pan.baidu.com "
     "v.qq.com iqiyi.com youku.com mgtv.com",
     "youtube.com vimeo.com adobe.com frame.io storyblocks.com artgrid.io "
     "musicbed.com epidemicsound.com soundstripe.com pixabay.com mixkit.co "
     "motionarray.com"),
    ("office", "通用办公 / 协作", "Slack / Notion / Zoom 走 VPN，飞书、企微、金山文档直连",
     "feishu.cn dingtalk.com wework.qq.com yuque.com docs.qq.com kdocs.cn "
     "shimo.im meeting.tencent.com weiyun.com",
     "slack.com notion.so zoom.us teams.microsoft.com atlassian.com asana.com "
     "trello.com monday.com airtable.com miro.com dropbox.com box.com"),
]
ROLE_IDS = [r[0] for r in ROLE_SPECS]
ROLE_NAME = {r[0]: r[1] for r in ROLE_SPECS}
ROLE_DESC = {r[0]: r[2] for r in ROLE_SPECS}
ROLE_DOMAINS = {r[0]: {"direct": r[3].split(), "vpn": r[4].split()} for r in ROLE_SPECS}
# 「走 VPN」方向必须比基础的 /21 更具体，否则最长前缀匹配时盖不住直连大段
ROLE_VPN_PREFIX = 24
_DNS_DEAD = {}          # 问不通的解析器先拉黑 10 分钟，别让每个域名都去等超时


def dns_a(name, servers=("223.5.5.5", "119.29.29.29", "8.8.8.8"), timeout=2.0, tries=2):
    """自己发 A 查询。服务器的 resolv.conf 是 8.8.8.8，解析国内域名经常给出海外节点；
    先问阿里/腾讯 DNS（国内用户实际会拿到的地址），都问不到再回落到系统解析。"""
    name = name.strip().rstrip(".")
    if not name:
        return []
    try:
        q = b"".join(bytes([len(p)]) + p.encode("idna")
                     for p in name.split(".") if p) + b"\x00"
    except UnicodeError:
        return []
    for server in servers:
        if _DNS_DEAD.get(server, 0) > time.time():
            continue
        qid = secrets.randbelow(65535) + 1
        pkt = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack(">HH", 1, 1)
        for _ in range(tries):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(timeout)
            try:
                s.sendto(pkt, (server, 53))
                data = s.recvfrom(4096)[0]
            except OSError:
                _DNS_DEAD[server] = time.time() + 600
                continue
            finally:
                s.close()
            if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
                continue
            ancount = struct.unpack(">H", data[6:8])[0]
            off = 12
            try:
                while off < len(data):
                    n = data[off]
                    if n == 0:
                        off += 1
                        break
                    if n & 0xC0:
                        off += 2
                        break
                    off += n + 1
                off += 4                      # qtype + qclass
                ips = []
                for _ in range(ancount):
                    if data[off] & 0xC0:
                        off += 2
                    else:
                        while data[off]:
                            off += data[off] + 1
                        off += 1
                    rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off:off + 10])
                    off += 10
                    rdata = data[off:off + rdlen]
                    off += rdlen
                    if rtype == 1 and rdlen == 4:
                        ips.append(".".join(str(b) for b in rdata))
            except (IndexError, struct.error):
                continue
            if ips:
                return sorted(set(ips))
    return []


def sys_ips(name):
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(name, None, socket.AF_INET)})
    except OSError:
        return []


def narrowest(nets, addr):
    """包含该地址的最具体网段（/21 比 /16 更具体）"""
    best = None
    for n in nets:
        if addr in n and (best is None or n.prefixlen > best.prefixlen):
            best = n
    return best


def load_cats(cfg):
    data = {"cidrs": {}, "resolved_at": {}, "global": {}, "clients": {}, "errors": {},
            "roles": {}}
    try:
        with open(cfg["cats_file"], "r", encoding="utf-8") as f:
            raw = json.load(f)
        for k in list(data):
            if isinstance(raw.get(k), dict):
                data[k] = raw[k]
    except (OSError, ValueError):
        pass
    for cid in CAT_IDS:
        if data["global"].get(cid) not in ("follow", "direct", "vpn"):
            data["global"][cid] = "follow"
    roles = data["roles"]
    if roles.get("active") not in (None, "") and roles.get("active") not in ROLE_IDS:
        roles["active"] = ""
    roles.setdefault("active", "")
    if not isinstance(roles.get("cache"), dict):
        roles["cache"] = {}
    return data


def save_cats(cfg, data):
    path = cfg["cats_file"]
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def resolve_cats(cfg, data, only=None):
    """把每个分类的域名解析成国内网段；识别不了的（海外节点）直接跳过，不硬塞路由"""
    cn = cidr_list(cfg["cn_cidr_file"])
    apn = cidr_list(cfg["cn_apnic_file"])
    now = int(time.time())
    def one(domain):
        """单个域名 → (网段集合, 是否解析失败, 跳过的海外 IP 数)"""
        ips = dns_a(domain) or sys_ips(domain)
        if not ips:
            return domain, set(), True, 0
        got, unknown = set(), 0
        for ip in ips:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            n = narrowest(cn, a) or narrowest(apn, a)
            if n is None:
                unknown += 1
            elif n.prefixlen < CAT_MAX_PREFIX:
                got.add(ipaddress.ip_network("%s/%d" % (ip, CAT_MAX_PREFIX), strict=False))
            else:
                got.add(n)
        return domain, got, False, unknown

    for cid in (only or CAT_IDS):
        blocks, failed, unknown = set(), [], 0
        with ThreadPoolExecutor(max_workers=6) as ex:
            results = list(ex.map(one, CAT_DOMAINS[cid]))
        for domain, got, bad, unk in results:
            blocks |= got
            unknown += unk
            if bad:
                failed.append(domain)
        data["cidrs"][cid] = [str(n) for n in ipaddress.collapse_addresses(blocks)]
        data["resolved_at"][cid] = now
        data["errors"][cid] = {"failed": failed, "unknown": unknown}


def resolve_role(cfg, data, rid):
    """解析一个工作场景的域名。
    direct 方向只留国内段（识别不了的海外 IP 跳过）；
    vpn 方向按 /24 归一，保证比基础的 /21 更具体、能用最长前缀盖回去。"""
    spec = ROLE_DOMAINS.get(rid)
    if not spec:
        return
    cn = cidr_list(cfg["cn_cidr_file"])
    apn = cidr_list(cfg["cn_apnic_file"])
    now = int(time.time())
    failed, unknown = [], 0

    def worker(job):
        domain, mode = job
        ips = dns_a(domain) or sys_ips(domain)
        if not ips:
            return domain, mode, set(), True, 0
        got, unk = set(), 0
        for ip in ips:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            n = narrowest(cn, a) or narrowest(apn, a)
            if mode == "direct":
                if n is None:
                    unk += 1          # 解析到海外节点，不算国内站，跳过
                    continue
                if n.prefixlen < CAT_MAX_PREFIX:
                    n = ipaddress.ip_network("%s/%d" % (ip, CAT_MAX_PREFIX), strict=False)
                got.add(n)
            else:
                got.add(ipaddress.ip_network("%s/%d" % (ip, ROLE_VPN_PREFIX), strict=False))
                if n is None:
                    unk += 1
        return domain, mode, got, False, unk

    jobs = ([(d, "direct") for d in spec["direct"]]
            + [(d, "vpn") for d in spec["vpn"]])
    direct, vpn = set(), set()
    with ThreadPoolExecutor(max_workers=6) as ex:
        for domain, mode, got, bad, unk in ex.map(worker, jobs):
            (direct if mode == "direct" else vpn).update(got)
            unknown += unk
            if bad:
                failed.append(domain)
    data["roles"].setdefault("cache", {})[rid] = {
        "direct": [str(n) for n in ipaddress.collapse_addresses(direct)],
        "vpn": [str(n) for n in ipaddress.collapse_addresses(vpn)],
        "resolved_at": now,
        "errors": {"failed": failed, "unknown": unknown},
    }


def base_nets(cfg):
    """当前「网段分类」实际会下发的国内直连网段"""
    if read_split_mode(cfg) != "china-direct":
        return []
    maxp = read_route_max_prefix(cfg)
    nets = cidr_list(cfg["cn_cidr_file"])
    return nets if maxp <= 0 else [n for n in nets if n.prefixlen <= maxp]


def cat_push_lines(cfg, modes, data):
    """按分类设置算出要额外 push 的 route 行（跨分类去重）"""
    bases = base_nets(cfg)
    lines = []
    for cid in CAT_IDS:
        mode = modes.get(cid, "follow")
        if mode not in ("direct", "vpn"):
            continue
        for s in data["cidrs"].get(cid) or []:
            try:
                n = ipaddress.ip_network(s)
            except ValueError:
                continue
            if mode == "direct" and any(n.subnet_of(b) for b in bases):
                continue          # 基础已经直连，不用重复下发
            gw = "net_gateway" if mode == "direct" else "vpn_gateway"
            lines.append('push "route %s %s %s"' % (n.network_address, n.netmask, gw))
    return list(dict.fromkeys(lines))


def role_push_lines(cfg, data, rid=None):
    """当前工作场景要补的 route 行（对所有客户端生效）。
    direct：只补基础没有的更具体网段；vpn：只纠正落在基础直连段里的那几个 /24。"""
    roles = data.get("roles") or {}
    rid = rid if rid is not None else (roles.get("active") or "")
    cache = (roles.get("cache") or {}).get(rid) or {}
    if not rid or not cache:
        return []
    bases = base_nets(cfg)
    lines = []
    for s in cache.get("direct") or []:
        try:
            n = ipaddress.ip_network(s)
        except ValueError:
            continue
        if any(n.subnet_of(b) for b in bases):
            continue              # 基础已经直连
        lines.append('push "route %s %s net_gateway"' % (n.network_address, n.netmask))
    for s in cache.get("vpn") or []:
        try:
            n = ipaddress.ip_network(s)
        except ValueError:
            continue
        if not any(n.subnet_of(b) for b in bases):
            continue              # 不在直连段里，本来就走 VPN
        lines.append('push "route %s %s vpn_gateway"' % (n.network_address, n.netmask))
    return list(dict.fromkeys(lines))


def ccd_names(cfg):
    """需要生成 ccd 的 CN 列表：所有客户端 + 共享配置（如果有）"""
    names = [c["name"] for c in list_clients(cfg)]
    if os.path.isfile(os.path.join(cfg["clients_dir"], "shared.ovpn")):
        names.append("shared")
    return names


def ccd_ready(cfg):
    """server.conf 是否已启用 client-config-dir——没启用时 ccd 写了也不生效"""
    try:
        with open(cfg.get("server_conf", "/etc/openvpn/server/server.conf"),
                  "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip().startswith("client-config-dir "):
                    return True
    except OSError:
        pass
    return False


def sync_ccd(cfg, names=None):
    """按当前分类设置重写 client-config-dir；返回写入的文件数"""
    data = load_cats(cfg)
    shared = role_push_lines(cfg, data)      # 工作场景对所有客户端生效
    d = cfg["ccd_dir"]
    os.makedirs(d, exist_ok=True)
    n = 0
    for name in (names or ccd_names(cfg)):
        modes = data["clients"].get(name) or data["global"]
        lines = cat_push_lines(cfg, modes, data) + shared
        path = os.path.join(d, name)
        if lines:
            with open(path, "w", encoding="utf-8") as f:
                f.write("# 由面板按「业务分类 / 工作场景」生成，%d 条\n" % len(lines))
                f.write("\n".join(lines) + "\n")
            n += 1
        elif os.path.exists(path):
            os.remove(path)
    return n


def cat_state_label(modes):
    on = [CAT_NAME[c] for c in CAT_IDS if modes.get(c) in ("direct", "vpn")]
    return "、".join(on) if on else "跟随全局"


def role_stats(cfg, data, rid):
    """场景效果：解析出多少网段、基础已覆盖多少、真正需要补多少"""
    cache = ((data.get("roles") or {}).get("cache") or {}).get(rid) or {}
    bases = base_nets(cfg)
    out = {"nets": 0, "covered": 0, "need": [], "vpn": 0, "vpn_fix": []}
    for s in cache.get("direct") or []:
        try:
            n = ipaddress.ip_network(s)
        except ValueError:
            continue
        out["nets"] += 1
        if any(n.subnet_of(b) for b in bases):
            out["covered"] += 1
        else:
            out["need"].append(s)
    for s in cache.get("vpn") or []:
        try:
            n = ipaddress.ip_network(s)
        except ValueError:
            continue
        out["vpn"] += 1
        if any(n.subnet_of(b) for b in bases):
            out["vpn_fix"].append(s)
    return out


def model_banner(cfg):
    """这两张卡片只在「排除国内」模型下成立，换模型后要明确告知"""
    mode = read_split_mode(cfg)
    if mode == "china-direct":
        return ""
    return ('<div class="msg warn" style="margin:0 0 12px">'
            '当前路由模型是「%s」，这张卡片<b>不生效</b>：它的作用是在'
            '「默认走隧道」的基础上给国内站开直连，模型换了前提就没了。</div>'
            % MODE_LABEL.get(mode, mode))


def card_roles(cfg):
    data = load_cats(cfg)
    roles = data.get("roles") or {}
    active = roles.get("active") or ""
    cache = (roles.get("cache") or {}).get(active) or {}
    btns = ""
    for rid, name, desc, _d, _v in ROLE_SPECS:
        btns += ('<button%s name="role" value="%s" title="%s">%s</button>'
                 % (' class="primary"' if rid == active else "",
                    rid, html.escape(desc), html.escape(name)))

    if not active:
        detail = ('<div class="hint" style="margin:12px 0 0">'
                  '未启用。选一个场景，面板会把它对应的国内域名解析成网段，作为'
                  '<b>强制直连</b>补进客户端配置（只补基础没有的更细段），'
                  '海外域名保持默认走 VPN。切换后重连生效，不用重新下载 .ovpn。</div>')
    else:
        st = role_stats(cfg, data, active)
        at = cache.get("resolved_at")
        when = time.strftime("%m-%d %H:%M", time.localtime(at)) if at else "未解析"
        err = cache.get("errors") or {}
        extra = ""
        if err.get("failed"):
            extra += ' <span class="tag off">%d 个域名解析失败</span>' % len(err["failed"])
        if err.get("unknown"):
            extra += unknown_label(cfg, err["unknown"])
        if st["need"]:
            result = ('<div class="msg warn" style="margin:10px 0 0">'
                      '有 <b>%d 条</b>网段不在当前基础里（%s），已补成强制直连。'
                      '重连后生效。</div>'
                      % (len(st["need"]), html.escape("、".join(st["need"][:3])
                                                      + ("…" if len(st["need"]) > 3 else ""))))
        else:
            result = ('<div class="msg ok" style="margin:10px 0 0">'
                      '当前精度下，这个场景的国内站<b>已经全部直连</b>，'
                      '不需要额外下发——只有把精度调粗（比如 /16）时，这里才会补差集。'
                      '</div>')
        net_block = ""
        if st["need"]:
            net_block = ('<details style="margin-top:8px">'
                         '<summary style="cursor:pointer;font-size:13px">'
                         '查看 %d 条额外下发的网段</summary>'
                         '<pre class="mono" style="max-height:200px">%s</pre></details>'
                         % (len(st["need"]), html.escape("\n".join(st["need"]))))
        warn = ""
        if not ccd_ready(cfg):
            warn = ('<div class="msg warn" style="margin:10px 0 0">服务端还没启用 '
                    '<code>client-config-dir</code>，场景路由暂时不会下发；'
                    '第一次应用时会自动补上并重启一次服务端。</div>')
        detail = ('<div class="subdiv"></div>'
                  '<div class="subhead" style="justify-content:space-between">'
                  '<span>%s <span class="tag">当前场景</span></span>'
                  '<form method=post action="/roles/apply" style="margin:0">'
                  '<button name="role" value="" style="padding:3px 9px;font-size:12px">'
                  '关闭场景</button></form></div>'
                  '<div class="hint" style="margin:0 0 8px">%s</div>'
                  '<div class="row"><span class="hint" style="margin:0">'
                  '本场景 %d 个国内站 → 解析出 %d 条网段，基础已覆盖 %d 条，'
                  '需额外补 %d 条 · 走 VPN 纠正 %d 条 · %s 解析%s</span></div>'
                  '%s%s%s'
                  '<form method=post action="/roles/resolve" style="margin-top:10px">'
                  '<button>重新解析当前场景</button>'
                  '<span class="hint" style="margin:0 0 0 8px">'
                  '域名 IP 会变，建议每周点一次</span></form>'
                  % (html.escape(ROLE_NAME[active]), html.escape(ROLE_DESC[active]),
                     len(ROLE_DOMAINS[active]["direct"]), st["nets"], st["covered"],
                     len(st["need"]), len(st["vpn_fix"]), when, extra,
                     result, net_block, warn))
    return f"""
<div class="card">
  <h2><span class="lno">3a</span>工作场景 <span class="tag">按职业整包补国内站</span></h2>
  {model_banner(cfg)}
  <div class="hint" style="margin:-6px 0 12px">
    「网段分类」管国内大段整体直连到什么粗细；这里按<b>你现在做的事</b>，
    把一批国内专业站补成直连。跨境电商的 ERP/物流/单一窗口、学术的知网/基金委、
    设计的站酷/花瓣，走 VPN 容易被风控、证书握手失败或上传卡住。
    <b>基础精度越粗，这里补的差集越有用。</b>
  </div>
  <form method=post action="/roles/apply">
    <div class="rolegrid">{btns}</div>
  </form>
  {detail}
</div>
"""


def unknown_label(cfg, n):
    """「解析到海外 IP」的说明文案。

    在排除国内 / 全走隧道下，这些 IP 本来就落在默认隧道里，写成「跳过」会让人
    以为没处理、可能不通。只有 foreign 模型下清单外的 IP 才是真直连，那时不能
    跟着说「走 VPN」。"""
    if not n:
        return ""
    if read_split_mode(cfg) == "foreign":
        return (' <span class="tag" title="这些 IP 不在国内段表里，也不在境外网段清单里，'
                '当前模型下走直连">%d 个海外 IP 直连</span>' % n)
    return (' <span class="tag" title="这些 IP 不在国内段表里，因此不会为它们生成直连路由；'
            '当前模型下默认走隧道">%d 个海外 IP 走 VPN</span>' % n)


def card_cats(cfg):
    data = load_cats(cfg)
    bases = base_nets(cfg)
    rows = ""
    direct_total = vpn_total = 0
    for cid in CAT_IDS:
        nets = data["cidrs"].get(cid) or []
        direct = 0
        for s in nets:
            try:
                n = ipaddress.ip_network(s)
            except ValueError:
                continue
            if not any(n.subnet_of(b) for b in bases):
                direct += 1
        mode = data["global"].get(cid, "follow")
        if mode == "direct":
            direct_total += direct
        elif mode == "vpn":
            vpn_total += len(nets)
        at = data["resolved_at"].get(cid)
        when = time.strftime("%m-%d %H:%M", time.localtime(at)) if at else "未解析"
        err = data["errors"].get(cid) or {}
        if isinstance(err, list):          # 兼容旧格式
            err = {"failed": err, "unknown": 0}
        if err.get("failed"):
            when += ' <span class="tag off">%d 个域名解析失败</span>' % len(err["failed"])
        if err.get("unknown"):
            when += unknown_label(cfg, err["unknown"])
        opts = ""
        cur = data["global"].get(cid, "follow")
        for val, label in CAT_MODES:
            opts += ('<option value="%s"%s>%s</option>'
                     % (val, " selected" if val == cur else "", label))
        rows += ('<tr><td>%s</td><td class=hint>%d</td><td class=num>%d</td>'
                 '<td class=hint>%s</td><td><select name="cat_%s" style="min-width:120px">%s'
                 '</select></td></tr>'
                 % (html.escape(CAT_NAME[cid]), len(CAT_DOMAINS[cid]),
                    len(nets), when, cid, opts))

    # 每客户端覆盖：默认跟随全局，单独设置后按客户端的来
    cl_rows = ""
    for c in list_clients(cfg):
        name = c["name"]
        own = data["clients"].get(name)
        cur = own or data["global"]
        sel = ""
        for cid in CAT_IDS:
            opts = ""
            for val, label in CAT_MODES:
                opts += ('<option value="%s"%s>%s%s</option>'
                         % (val, " selected" if cur.get(cid, "follow") == val else "",
                            label, "" if val == "follow" else ""))
            sel += ('<label class="check" style="margin:2px 12px 2px 0">%s'
                    '<select name="cat_%s" style="min-width:110px;padding:4px 6px">%s</select>'
                    '</label>' % (html.escape(CAT_NAME[cid]), cid, opts))
        state = ("<span class=\"tag\">%s</span>" % html.escape(cat_state_label(own))
                 if own else '<span class="tag">跟随全局</span>')
        cl_rows += (
            '<details style="margin-top:8px"><summary style="cursor:pointer;font-size:13px">'
            '%s %s</summary>'
            '<form method=post action="/cats/client" style="margin:8px 0 0">'
            '<input type="hidden" name="cn" value="%s">'
            '<div class="row" style="gap:0 8px">%s</div>'
            '<div class="row" style="margin-top:8px">'
            '<button class="primary">保存该客户端</button>'
            '<button name="reset" value="1">恢复跟随全局</button></div></form></details>'
            % (html.escape(name), state, html.escape(name), sel))
    if not cl_rows:
        cl_rows = '<div class="hint">还没有客户端。</div>'

    ready_hint = ""
    if not ccd_ready(cfg):
        ready_hint = ('<div class="msg warn" style="margin:0 0 12px">服务端还没启用 '
                      '<code>client-config-dir</code>，分类路由暂时不会下发。'
                      '第一次保存时会自动补上并重启一次服务端。</div>')
    return f"""
<div class="card">
  <h2><span class="lno">3b</span>业务分类 <span class="tag">按行业整类指定</span></h2>
  {ready_hint}
  {model_banner(cfg)}
  <div class="hint" style="margin:-6px 0 12px">
    网段分类决定「国内大段整体直连到什么粗细」，这里决定「某类业务单独怎么办」。
    <b>强制直连</b>只补基础没有的更具体网段；<b>强制走 VPN</b>会下发比基础更具体的
    <code>vpn_gateway</code> 路由，用最长前缀把这类业务盖回隧道（比如要看海外版视频）。
    每个分类只有几条到十几条路由，对控制消息几乎没有影响。
  </div>
  <form method=post action="/cats/global">
  <table>
    <tr><th>分类</th><th>域名</th><th>网段</th><th>最近解析</th><th>全局默认</th></tr>
    {rows}
  </table>
  <div class="row" style="margin-top:12px">
    <button class="primary">保存并下发</button>
    <span class="hint" style="margin:0">全局设置下额外下发：直连 {direct_total} 条、走 VPN {vpn_total} 条</span>
  </div>
  </form>
  <form method=post action="/cats/resolve" style="margin-top:10px">
    <button>重新解析全部域名</button>
    <span class="hint" style="margin:0 0 0 8px">保存时会自动解析超过 24 小时的分类</span>
  </form>
  <div class="subdiv"></div>
  <div class="subhead">每客户端覆盖 <span class="tag">不设则跟随全局</span></div>
  {cl_rows}
</div>
"""


def read_limits_conf(cfg):
    """返回 (默认上限, {账号: 上限})；文件不存在按 5 / 空处理"""
    default = 5
    over = {}
    try:
        with open(cfg["limits_file"], "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                p = s.split()
                if len(p) < 2:
                    continue
                try:
                    v = int(p[1])
                except ValueError:
                    continue
                v = max(0, v)
                if p[0].lower() == "default":
                    default = v
                else:
                    over[p[0]] = v
    except OSError:
        pass
    return default, over


def save_limits_conf(cfg, default, over):
    """原子写回 ce-limits.conf；0640 root:nogroup，限制脚本以 nobody 读它"""
    path = cfg["limits_file"]
    lines = [
        "# 每个账号允许同时在线的设备数（0 = 不限制）",
        "# 由面板 / openvpn-ce.sh 维护；default 是未单独设置的账号的默认值",
        "default %d" % default,
    ]
    for name in sorted(over, key=lambda x: x.lower()):
        lines.append("%s %d" % (name, over[name]))
    tmp = path + ".tmp"
    try:
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o640)
        try:
            import grp
            os.chown(tmp, 0, grp.getgrnam("nogroup").gr_gid)
        except (KeyError, OSError, ImportError):
            pass
        os.replace(tmp, path)
    except OSError as e:
        return False, str(e)
    return True, ""


def set_default_limit(cfg, value):
    try:
        v = int(value)
    except (TypeError, ValueError):
        return False, "默认上限必须是整数"
    if v < 0 or v > 999:
        return False, "上限范围 0-999（0 = 不限制）"
    default, over = read_limits_conf(cfg)
    return save_limits_conf(cfg, v, over)


def set_account_limit(cfg, name, value):
    name = (name or "").strip()
    if not name or not re.match(r"^[A-Za-z0-9_.@-]{1,64}$", name):
        return False, "账号名不合法（字母数字 _ . @ -，最多 64 字符）"
    try:
        v = int(value)
    except (TypeError, ValueError):
        return False, "上限必须是整数"
    if v < 0 or v > 999:
        return False, "上限范围 0-999（0 = 不限制）"
    default, over = read_limits_conf(cfg)
    for k in list(over):
        if k.lower() == name.lower():
            del over[k]
    over[name] = v
    return save_limits_conf(cfg, default, over)


def del_account_limit(cfg, name):
    default, over = read_limits_conf(cfg)
    hit = False
    for k in list(over):
        if k.lower() == (name or "").strip().lower():
            del over[k]
            hit = True
    if not hit:
        return False, "该账号没有单独设置上限"
    return save_limits_conf(cfg, default, over)


def limit_events(n=4):
    """从 openvpn 日志尾部取 [limit] 的踢人记录（只读最后 32KB）"""
    out = []
    for path in ("/var/log/openvpn/openvpn.log", "/var/log/openvpn/openvpn-tcp.log"):
        try:
            size = os.path.getsize(path)
            with open(path, "rb") as f:
                f.seek(max(0, size - 32768))
                data = f.read().decode("utf-8", "replace")
        except OSError:
            continue
        for line in reversed(data.splitlines()):
            if "[limit]" in line and ("action=kick" in line or "已踢掉" in line):
                out.append(line.strip())
                if len(out) >= n:
                    return out
    return out


def card_limits(cfg, online):
    default, over = read_limits_conf(cfg)
    counts = {}
    shown = {}
    for row in (online or []):
        k = (row.get("username") or row.get("name") or "").strip()
        if not k:
            continue
        counts[k.lower()] = counts.get(k.lower(), 0) + 1
        shown.setdefault(k.lower(), k)
    for k in over:
        shown.setdefault(k.lower(), k)

    def label(v):
        return "不限" if v == 0 else str(v)

    rows = ""
    for low in sorted(shown, key=lambda x: shown[x].lower()):
        name = shown[low]
        lim = over.get(name)
        if lim is None:
            for k, v in over.items():
                if k.lower() == low:
                    lim = v
                    break
        eff = default if lim is None else lim
        n = counts.get(low, 0)
        over_tag = ('<span class="tag">单独</span>' if lim is not None else "")
        bad = ' style="color:#b42318;font-weight:600"' if (eff and n > eff) else ""
        clear = ""
        if lim is not None:
            clear = ('<form method=post action="/limits/del" style="display:inline">'
                     '<input type=hidden name=name value="%s">'
                     '<button>用默认</button></form>' % html.escape(name, quote=True))
        rows += (
            '<tr><td><b>%s</b> %s</td><td%s>%d</td><td>%s</td>'
            '<td><form method=post action="/limits/set" class="row" style="gap:6px">'
            '<input type=hidden name=name value="%s">'
            '<input name=value type=number min=0 max=999 value="%s" style="width:76px">'
            '<button>保存</button></form></td><td>%s</td></tr>'
            % (html.escape(name), over_tag, bad, n, label(eff),
               html.escape(name, quote=True), "" if lim is None else lim, clear))
    if not rows:
        rows = '<tr><td colspan=5 class="hint">还没有账号在线。</td></tr>'

    events = limit_events()
    ev_html = ""
    if events:
        ev_html = ('<div class="hint" style="margin-top:10px">最近记录：</div>'
                   '<div class="mono" style="font-size:11px;color:var(--muted);'
                   'background:#fbfcfd;border:1px solid var(--line);border-radius:6px;'
                   'padding:8px;margin-top:4px">%s</div>'
                   % "<br>".join(html.escape(e) for e in events))

    return f"""
<div class="card">
  <h2>并发上限 <span class="tag">每账号默认 {label(default)} 端</span></h2>
  <div class="hint" style="margin:-6px 0 12px">
    同一个账号（用户名，免密时按证书名）同时在线的设备数。超了会
    <b>踢掉最早的那条连接</b>让新设备进来，不会把新连接拒之门外。
    0 = 不限制。改完立即生效，不用重启服务。
  </div>
  <form method=post action="/limits/default" class="row">
    <span style="font-size:13px">默认上限</span>
    <input name=value type=number min=0 max=999 value="{default}" style="width:90px">
    <button class="primary">保存默认值</button>
    <span class="hint" style="margin:0">对所有没单独设置的账号生效</span>
  </form>
  <table style="margin-top:12px">
    <thead><tr><th>账号</th><th>在线</th><th>生效上限</th>
    <th style="width:210px">单独设置</th><th style="width:90px"></th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  {ev_html}
  <div class="hint">命令行等价操作：<span class="mono">openvpn-ce.sh limit &lt;账号&gt; 5</span>、
  <span class="mono">openvpn-ce.sh limits</span>。</div>
</div>
"""


def rules_page(cfg, msg="", err=""):
    mode = read_split_mode(cfg)
    maxp = read_route_max_prefix(cfg)
    stats = server_push_stats(cfg)
    domains = read_whitelist(cfg)
    routes = cfg.get("routes", [])

    cn_total = len(cidr_list(cfg["cn_cidr_file"])) if os.path.isfile(cfg["cn_cidr_file"]) else 0
    foreign_total = (len(cidr_list(cfg["foreign_cidr_file"]))
                     if os.path.isfile(cfg["foreign_cidr_file"]) else 0)

    head = ""
    if msg:
        head += '<div class="msg ok">%s</div>' % html.escape(msg)
    if err:
        head += '<div class="msg err">%s</div>' % html.escape(err)

    if mode == "china-direct":
        mode_txt = ("国内 IP 段直连（net_gateway），其余全部走 VPN")
        keep_txt = ("全部 %d 条" % cn_total if maxp == 0
                    else "只下发 /%d 及更粗的，更细的丢弃" % maxp)
    elif mode == "foreign":
        mode_txt = "只把内置国外网段 + 自定义「走 VPN」规则送进隧道，其余直连"
        keep_txt = "按内置国外网段清单下发"
    else:
        mode_txt = "全局代理：所有流量走 VPN，没有例外"
        keep_txt = "—"

    # 内置规则
    builtin = (
        '<table><tr><th>来源</th><th>条数</th><th>说明</th></tr>'
        '<tr><td>内置国内 IP 段</td><td class=num>%d</td>'
        '<td>%s；实际下发 <b>%d</b> 条</td></tr>'
        '<tr><td>内置国外网段</td><td class=num>%d</td>'
        '<td>foreign 模式使用</td></tr>'
        '<tr><td colspan=2>服务端 push 合计</td>'
        '<td>直连 <b>%d</b> 条 / 走 VPN <b>%d</b> 条（共 %d 条）</td></tr>'
        '</table>'
        % (cn_total, html.escape(keep_txt), stats["direct"],
           foreign_total, stats["direct"], stats["vpn"], stats["total"]))

    # 自定义规则
    if routes:
        rrows = "".join(
            '<tr><td class=mono>%s</td><td class=mono>%s</td><td>%s</td></tr>'
            % (html.escape(e["target"]), html.escape(", ".join(e.get("ips", [])) or "-"),
               "走 VPN" if e.get("via") == "vpn" else "直连")
            for e in routes)
        rtable = ('<table><tr><th>目标</th><th>解析到的 IP</th><th>走向</th></tr>'
                  '%s</table>' % rrows)
    else:
        rtable = '<div class="empty">没有自定义规则。</div>'

    # 域名白名单
    if domains:
        drows = "".join('<tr><td class=mono>%s</td></tr>' % html.escape(d)
                        for d in domains)
        dtable = '<table><tr><th>域名</th></tr>%s</table>' % drows
        dnote = ""
    else:
        dtable = '<div class="empty">白名单为空。</div>'
        dnote = ""

    # 实际下发清单（折叠，默认收起）
    pushed = server_push_lines(cfg)
    if pushed:
        lines_txt = "\n".join("%-20s %s" % (net, via) for net, via in pushed)
        full_list = (
            '<details style="margin-top:12px">'
            '<summary style="cursor:pointer;font-size:13px">'
            '展开全部 %d 条实际下发的网段</summary>'
            '<pre class="mono" style="margin-top:10px;max-height:420px">%s</pre>'
            '</details>' % (len(pushed), html.escape(lines_txt)))
    else:
        full_list = '<div class="empty">读不到服务端配置里的 push 路由。</div>'

    return page("生效清单", head + f"""
<div class="card">
  <h2>当前分流策略 <span class="tag">{html.escape(mode)}</span></h2>
  <div class="hint" style="margin:-6px 0 12px">{html.escape(mode_txt)}</div>
  {builtin}
  {full_list}
  <div class="row" style="margin-top:12px">
    <a class="btn" href="/rules/cn.txt">导出实际下发的网段清单</a>
    <a class="btn" href="/">返回面板</a>
  </div>
</div>

<div class="card">
  <h2>域名白名单 <span class="tag">{len(domains)} 个</span></h2>
  <div class="hint" style="margin:-6px 0 12px">
    仅「白名单管控」模式下参与阻断；分流模式下不生效，只是留档。
  </div>
  {dtable}
  {dnote}
</div>

<div class="card">
  <h2>自定义规则 <span class="tag">{len(routes)} 条</span></h2>
  <div class="hint" style="margin:-6px 0 12px">
    这些优先级最高，域名在保存时解析成 IP 后写进服务端 push。
  </div>
  {rtable}
</div>
""")


def card_whitelist(cfg, domains):
    split_on = (cfg.get("dns_mode", "split") == "split")
    if domains:
        drows = "".join(
            '<tr><td class=mono>%s</td><td class=act>'
            '<form method=post action="/whitelist/delete" style=display:inline>'
            '<input type=hidden name=domain value="%s">'
            '<button class="danger">移除</button></form></td></tr>'
            % (html.escape(d), html.escape(d))
            for d in domains
        )
        table = "<table><tr><th>域名</th><th></th></tr>%s</table>" % drows
    else:
        table = '<div class="empty">白名单为空——管控模式下所有域名都会被阻断。</div>'

    note = ('<div class="msg warn" style="margin-bottom:12px">当前是分流模式，白名单不参与阻断。'
            '列表会保留，切回「白名单管控」后立即恢复作用。</div>' if split_on else
            '<div class="hint" style="margin:-6px 0 12px">'
            '未在列表中的域名一律返回 0.0.0.0 阻断。修改后需点击「应用」生效。</div>')
    tag_cls = " off" if split_on else ""
    tag_txt = "已停用（分流模式）" if split_on else "仅放行以下域名"

    return f"""
<div class="card">
  <h2>域名白名单 <span class="tag{tag_cls}">{tag_txt}</span></h2>
  {note}
  {table}
  <form method=post action="/whitelist" class="row" style="margin-top:14px">
    <input type="text" name="domain" placeholder="添加域名，如 example.com（支持一行多个，逗号或空格分隔）">
    <button class="primary">添加</button>
  </form>
  <form method=post action="/apply" style="margin-top:10px">
    <button>应用配置到 dnsmasq</button>
  </form>
</div>
"""


def card_security(cfg, plaintext):
    totp_on = bool(cfg.get("totp_secret"))
    pending = cfg.get("totp_pending", "")

    if totp_on:
        body = ('<div class="msg ok">二次验证已开启，登录时需要密码 + 6 位动态码。</div>'
                '<form method=post action="/totp/disable" class="row">'
                '<input type="password" name="password" placeholder="输入管理密码以关闭" required>'
                '<button class="danger">关闭二次验证</button></form>')
    elif pending:
        body = f"""
<div class="msg warn">把下面这串密钥添加到身份验证器（Google Authenticator / 1Password / 微软验证器），
然后输入它生成的 6 位动态码完成绑定。</div>
<div class="mono" style="background:#fbfcfd;border:1px solid var(--line);border-radius:8px;
padding:12px;margin-bottom:10px;word-break:break-all">{html.escape(pending)}</div>
<div class="mono" style="color:var(--muted);margin-bottom:12px;word-break:break-all">
{html.escape(otpauth_uri(pending))}</div>
<form method=post action="/totp/enable" class="row">
  <input type="text" name="code" placeholder="6 位动态码" inputmode="numeric" required>
  <button class="primary">确认绑定</button>
</form>
<form method=post action="/totp/cancel" style="margin-top:10px">
  <button>取消</button></form>
"""
    else:
        body = ('<div class="hint" style="margin:0 0 12px">面板是整套 VPN 的总开关，'
                '建议开启二次验证。纯离线计算，不依赖手机网络。</div>'
                '<form method=post action="/totp/start">'
                '<button class="primary">开启二次验证</button></form>')

    tls_note = ""
    if plaintext:
        tls_note = ('<div class="msg err" style="margin-bottom:12px">'
                    '当前是明文 HTTP，登录密码和含客户端私钥的 .ovpn 都在公网上裸传。'
                    '建议重装时加 <code>--tls</code>，或把 <code>--bind</code> 改成 127.0.0.1 走 SSH 隧道。'
                    '</div>')

    tag_cls = " on" if totp_on else " off"
    tag_txt = "二次验证已开启" if totp_on else "二次验证未开启"

    return f"""
<div class="card">
  <h2>安全 <span class="tag{tag_cls}">{tag_txt}</span></h2>
  {tls_note}
  {body}
</div>
"""


def card_summary(cfg, domains):
    clients = list_clients(cfg)
    routes = cfg.get("routes", [])
    mode = read_split_mode(cfg)
    dns_label = "分流" if cfg.get("dns_mode") == "split" else "白名单管控"
    return f"""
<div class="card">
  <h2>当前生效配置</h2>
  <div class="mono" style="color:var(--muted)">
    DNS 策略: {dns_label} · 白名单 {len(domains)} 个 · 自定义规则 {len(routes)} 条
    · 客户端 {len(clients)} 个<br>
    分流模式: {html.escape(mode)} · 上游 DNS: {html.escape(cfg['upstream_dns'])}
    · 国内 DNS: {html.escape(cfg.get('cn_dns', '-'))} · VPN 网关: {html.escape(cfg['vpn_gateway'])}
  </div>
  <div class="row" style="margin-top:14px">
    <a class="btn" href="/backup">下载 PKI 备份（tar.gz）</a>
    <span class="hint" style="margin:0">含 easy-rsa 证书与面板配置，泄露等于全量凭证泄露，注意保管。</span>
  </div>
</div>
"""


def anchor(cid, block):
    """给卡片套一个可跳转的锚点。只加一层透明 div，不动卡片自身结构。"""
    return '<div id="%s">%s</div>' % (cid, block)


def lchip(text, kind=""):
    """层头上的小标签：说明作用范围或生效代价。"""
    return '<span class="chip%s">%s</span>' % (
        " " + kind if kind else "", html.escape(text))


def layer(num, title, desc, chips, card, lid=""):
    """一层 = 一条竖线 + 一个层头 + 原有的卡片。

    卡片内部结构一个字符都不动，只在外面标清「第几层 / 管什么 / 影响谁 /
    改完要付什么代价」，这样五张卡的关系在页面上直接可见。"""
    i = ' id="%s"' % lid if lid else ""
    return ('<div class="lyr"%s><div class="lyrhead"><span class="lnum">%s</span>'
            '<b>%s</b><span class="ldesc">%s</span><span class="lchips">%s</span></div>'
            '%s</div>'
            % (i, num, title, desc, "".join(chips), card))


def route_stack(cfg, probe=""):
    """把路由模型 / 分流精度 / 业务分类 / 工作场景 / 代理范围合成一组。

    这五张卡写的其实是同一张路由表，区别只在「写到哪一层」。平铺会让人以为
    它们是五个并列开关，所以在这里加层号、作用范围、生效代价和一条实时合计。"""
    mode = read_split_mode(cfg)
    cn = mode == "china-direct"
    maxp = read_route_max_prefix(cfg)
    stats = push_profile_stats(cfg) or {}
    base_cnt = ((stats.get(maxp) or {}).get("count", 0)) if cn else 0
    data = load_cats(cfg)
    cat_n = len(cat_push_lines(cfg, data.get("global") or {}, data)) if cn else 0
    role_n = len(role_push_lines(cfg, data)) if cn else 0
    route_n = sum(len(e.get("ips") or []) or 1 for e in (cfg.get("routes") or []))
    own = sum(1 for v in (data.get("clients") or {}).values() if v)

    if cn:
        total = base_cnt + cat_n + role_n + route_n
        parts = [("基础", base_cnt, "#g-precision", False),
                 ("分类", cat_n, "#g-patch", False),
                 ("场景", role_n, "#g-patch", False),
                 ("单点", route_n, "#g-route", False)]
    elif mode == "foreign":
        fn = len(read_foreign_list(cfg))
        total = fn + route_n
        parts = [("境外清单", fn, "#g-model", False),
                 ("分类", 0, "#g-patch", True),
                 ("场景", 0, "#g-patch", True),
                 ("单点", route_n, "#g-route", False)]
    else:
        total = route_n
        parts = [("基础", 0, "#g-precision", True),
                 ("分类", 0, "#g-patch", True),
                 ("场景", 0, "#g-patch", True),
                 ("单点", route_n, "#g-route", False)]

    bits = []
    for lab, n, href, dead in parts:
        bits.append('<a href="%s"%s>%s <b>%d</b></a>'
                    % (href, ' class="dead"' if dead else "", lab, n))
    note = ""
    if own:
        note = ('<span class="lab">· 另有 %d 台设备单独设了业务分类，'
                '按各自设置重算</span>' % own)
    tail = "客户端只看到这一张表" if cn else "分类与场景只在「排除国内」下成立"
    comp = ('<div class="comp"><span class="lab">最终下发</span>%s'
            '<span class="op">=</span><span class="tot">%d 条</span>'
            '<span class="lab">· %s</span>%s</div>'
            % ('<span class="op">+</span>'.join(bits), total, tail, note))

    head = ('<div class="stack">'
            '<div class="shead"><h2>IP 走向 <span class="tag">五张卡叠成一张表</span></h2></div>'
            '<div class="slead">不是五个独立开关：第 1 层定方向，第 2 层定粗细，'
            '第 3 层在基础之上补更具体的段，第 4 层单点覆盖。'
            '重叠时<b>网段更具体的那条胜出</b>，和设置顺序无关。</div>'
            + comp)

    l1 = layer(1, "根开关", "决定隧道是默认还是例外；下面三层都建在它之上",
               [lchip("全体客户端"), lchip("保存后重启 · 全体断线", "c1")],
               card_model(cfg), "g-model")
    if cn:
        c2 = [lchip("全体客户端"), lchip("保存后重启 · 全体断线", "c1")]
        c3 = [lchip("按设备下发"), lchip("重连后生效", "c2"),
              lchip("分类 +%d · 场景 +%d 条" % (cat_n, role_n))]
    else:
        c2 = [lchip("当前模型下不适用", "c2")]
        c3 = [lchip("当前模型下不适用", "c2")]
    l2 = layer(2, "基础粗细", "国内段整体裁到多粗；越粗，第 3 层要补的差集越多",
               c2, card_precision(cfg), "g-precision")
    l3 = layer(3, "叠加补丁", "在基础之上补更具体的段，两组可同时开",
               c3, card_roles(cfg) + card_cats(cfg), "g-patch")
    l4 = layer(4, "单点覆盖", "单个目标直接定方向，最具体者胜；改这里代价最大",
               [lchip("全体客户端"), lchip("保存后重算并重启", "c1"),
                lchip("当前 %d 条" % route_n)],
               card_routes(cfg, probe), "g-route")
    return head + l1 + l2 + l3 + l4 + "</div>"


def card_guide():
    """面板有十四张卡，按使用目的分流，避免一进来就面对全部选项。"""
    items = [
        ("#g-basic", "我只是想正常联网",
         "已经配好了，这一页不用改任何东西。要加设备或重下配置才来第一张卡。"),
        ("#g-apps", "要下载客户端软件",
         "Windows / 安卓 / 苹果安装包直接下，还有免登录公开页可发给别人。"),
        ("/lab", "某个网站打不开",
         "去实验台看它被判成「走 VPN」还是「直连」，先定位再改。"),
        ("#g-route", "想给某个站单独指定",
         "在「代理范围」加一条。保存会重启一次，所有在线设备断开重连。"),
        ("#g-model", "一大批境外站都不行",
         "才需要考虑换路由模型。每切一次，所有在线设备都会断开。"),
    ]
    cells = "".join('<a href="%s"><b>%s</b><span>%s</span></a>' % (h, t, d)
                    for h, t, d in items)
    return """
<div class="guide">
  <details open>
    <summary><b>先看这里</b><span>按你的目的选一条，直接跳到对应位置</span></summary>
    <div class="gbody"><div class="ggrid">%s</div></div>
  </details>
</div>
""" % cells


def dashboard(cfg, msg="", err="", warn="", probe="", base_url=""):
    clients = list_clients(cfg)
    domains = read_whitelist(cfg)
    online = parse_status(cfg)
    plaintext = not (cfg.get("tls_cert") and cfg.get("tls_key"))

    banner = ""
    if msg:
        banner += '<div class="msg ok">%s</div>' % html.escape(msg)
    if err:
        banner += '<div class="msg err">%s</div>' % html.escape(err)
    if warn:
        banner += '<div class="msg warn">%s</div>' % html.escape(warn)

    body = (banner
            + card_guide()
            + anchor("g-apps", card_apps(cfg, base_url))
            + anchor("g-basic", card_clients(cfg, clients))
            + card_online(cfg, online)
            + card_services(cfg)
            + card_mode(cfg)
            + route_stack(cfg, probe)
            + card_limits(cfg, online)
            + card_whitelist(cfg, domains)
            + card_security(cfg, plaintext)
            + card_summary(cfg, domains))
    return page("管理面板", body)


def token_page(cfg, name, token, base_url=""):
    if not base_url:
        base_url = guess_base_url(cfg)
    base = base_url.rstrip("/")
    url = "%s/d/%s" % (base, token)
    body = f"""
<div class="card" style="max-width:620px;margin:40px auto">
  <h2>一次性下载链接</h2>
  <div class="msg ok">{html.escape(name)}.ovpn 的临时链接已生成</div>
  <div class="mono" style="background:#fbfcfd;border:1px solid var(--line);border-radius:8px;
  padding:12px;margin-bottom:10px;word-break:break-all"><a href="{html.escape(url)}">{html.escape(url)}</a></div>
  <div class="hint">{TOKEN_TTL // 60} 分钟内有效，下载一次后立即失效。
  可以直接复制<b>上面这个完整网址</b>发给对方，对方不用登录面板。</div>
  <div style="margin-top:14px;padding:10px 12px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;font-size:13px">
    对方设备还没装 OpenVPN 软件？让他先打开
    <a href="{html.escape(base)}/get" target="_blank">{html.escape(base)}/get</a>
    下载安装包（免登录），再回到这个页面下载配置。
  </div>
  <div style="margin-top:16px"><a class="btn" href="/">返回面板</a></div>
</div>"""
    return page("一次性链接", body)


def audit_page(cfg, rows):
    content = "\n".join(html.escape(r) for r in rows) if rows else "（暂无记录）"
    body = f"""
<div class="card">
  <h2>操作审计 <span class="tag">最近 {len(rows)} 条</span></h2>
  <pre class="mono">{content}</pre>
  <div class="hint">格式：时间 · 来源 IP · 操作 · 详情。
  记录登录、下载、新建/吊销、规则变更、服务重启等。</div>
</div>
<div style="margin-top:4px"><a class="btn" href="/">返回面板</a></div>"""
    return page("审计日志", body)


def _lab_ips(rec, limit=4):
    """把一条 DNS 查询记录渲染成简短文本"""
    if not rec:
        return "未查询"
    if rec.get("err"):
        return rec["err"]
    ips = rec.get("ips") or []
    if not ips:
        return "无 A 记录"
    shown = ", ".join(ips[:limit])
    if len(ips) > limit:
        shown += " …（共 %d 个）" % len(ips)
    return shown


LAB_TAG = {"全部走 VPN": "tag on", "全部直连": "tag", "混合": "tag",
           "被拦截": "tag off", "无结果": "tag off", "无法判断": "tag off"}
LAB_ORDER = ("全部走 VPN", "全部直连", "混合", "被拦截", "无结果", "无法判断")


def render_lab_results(cfg, rows, text=""):
    if not rows:
        return ""

    counts = {}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    summary = "，".join("%d 个%s" % (counts[k], k) for k in LAB_ORDER if counts.get(k))
    head = ('<div class="msg ok" style="margin-bottom:14px">共 %d 个目标：%s</div>'
            % (len(rows), summary))

    back = html.escape("/lab?q=" + urllib.parse.quote(text or ""), quote=True)
    trs = []
    for r in rows:
        parts = []

        if r["kind"] == "domain":
            lines, base = [], None
            for label in ("客户端 dnsmasq", "国内 DNS", "上游 DNS"):
                rec = r["dns"].get(label)
                if not rec:
                    continue
                txt = "%s（%s）%s" % (label, rec["server"], _lab_ips(rec))
                if label == "客户端 dnsmasq":
                    base = tuple(rec.get("ips") or ())
                elif base and rec.get("ips") and tuple(rec["ips"]) != base:
                    txt += "　← 与客户端结果不同"
                lines.append(txt)
            parts.append('<div class=mono style="line-height:1.8">%s</div>'
                         % "<br>".join(html.escape(x) for x in lines))
            used = r.get("decided_by") or ""
            if used and used != "客户端 dnsmasq":
                parts.append('<div class=hint style="margin-top:2px">判定依据：%s'
                             '（客户端 dnsmasq 没给出结果）</div>' % html.escape(used))

        if r["error"]:
            parts.append('<div class="msg err" style="margin:6px 0 0">%s</div>'
                         % html.escape(r["error"]))

        for it in r["items"]:
            line = html.escape("%s → %s" % (it["ip"], it["reason"]))
            if it.get("note"):
                line += ('<br><span style="color:#b45309">　　%s</span>'
                         % html.escape(it["note"]))
            parts.append('<div class=mono style="margin-top:5px">%s</div>' % line)

        # 已经有这条规则，但这次解析到的 IP 不在规则里——CDN 换地址了
        if r["kind"] == "domain" and r["items"]:
            rule = next((e for e in cfg.get("routes", [])
                         if e.get("target") == r["target"]), None)
            if rule and not any(it.get("source") == "panel" for it in r["items"]):
                parts.append(
                    '<div class="msg warn" style="margin:8px 0 0;padding:8px 10px">'
                    '已有规则「%s → %s」，但这次解析到的 IP 不在规则里（CDN 换了地址）。'
                    '去「代理范围」点一次「重新解析」就能覆盖新 IP。</div>'
                    % (html.escape(rule["target"]),
                       "走 VPN" if rule.get("via") == "vpn" else "直连"))

        if r["kind"]:
            tgt = html.escape(r["target"], quote=True)
            parts.append(
                '<div style="margin-top:8px">'
                '<form method=post action="/routes/add" style=display:inline>'
                '<input type=hidden name=target value="%s">'
                '<input type=hidden name=via value="vpn">'
                '<input type=hidden name=back value="%s">'
                '<button>加为走 VPN</button></form> '
                '<form method=post action="/routes/add" style=display:inline>'
                '<input type=hidden name=target value="%s">'
                '<input type=hidden name=via value="direct">'
                '<input type=hidden name=back value="%s">'
                '<button>加为直连</button></form></div>'
                % (tgt, back, tgt, back))

        meta = "%d 个 IP" % len(r["ips"]) if r["ips"] else (r["kind"] or "-")
        trs.append(
            "<tr><td style='width:200px'><b>%s</b>"
            "<div class=hint style='margin:2px 0 0'>%s</div></td>"
            "<td><span class='%s'>%s</span>%s</td></tr>"
            % (html.escape(r["target"]), html.escape(meta),
               LAB_TAG.get(r["verdict"], "tag"), html.escape(r["verdict"]),
               "".join(parts)))

    return ('<div class="card"><h2>实验结果 <span class="tag">%d 个目标</span></h2>'
            '%s<table><tr><th>目标</th><th>结果</th></tr>%s</table></div>'
            % (len(rows), head, "".join(trs)))


def lab_page(cfg, text="", rows=None, msg="", err="", dropped=0):
    head = ""
    if msg:
        head += '<div class="msg ok">%s</div>' % html.escape(msg)
    if err:
        head += '<div class="msg err">%s</div>' % html.escape(err)

    info = ("当前分流模式 <b>%s</b>，国内段裁剪到 /%d，自定义规则 %d 条。"
            % (html.escape(read_split_mode(cfg)), read_route_max_prefix(cfg),
               len(cfg.get("routes", []))))
    if dropped:
        info += "（另有 %d 个片段不像域名，已忽略）" % dropped
    results = render_lab_results(cfg, rows, text) if rows is not None else ""

    body = (
        '<div class="card">'
        '<h2>实验台 <span class="tag">贴域名，看它怎么走</span></h2>'
        '<div class="hint" style="margin:-6px 0 12px">'
        '把域名粘进来，一行一个，逗号空格混排也行；IP 和 CIDR 同样可以。'
        '会分别用客户端实际使用的 dnsmasq、国内 DNS、上游 DNS 各解析一次，'
        '再按当前分流模式判断每个 IP 走 VPN 还是直连。</div>'
        '<form method=post action="/lab">'
        '<textarea name="q" rows="6" placeholder="chatgpt.com&#10;www.google.com&#10;'
        'github.com&#10;1.2.3.0/24">%s</textarea>'
        '<div class="row" style="margin-top:10px">'
        '<button class="primary">开始实验</button>'
        '<span class="hint" style="margin:0">最多 %d 个目标，重复自动去重</span>'
        '</div></form>'
        '<div class="hint">%s</div>'
        '</div>%s%s'
        % (html.escape(text), LAB_LIMIT, info, head, results))
    return page("实验台", body)


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "OpenVPNPanel/2.0"
    # HTTP 请求读取超时（秒），防止慢连接长期占用处理线程
    timeout = 20

    def setup(self):
        # TLS 握手放在子线程里做并带超时。
        # 不要包装监听 socket：否则 accept() 会在主线程内联做 TLS 握手，
        # 扫描器连上后不发完整 ClientHello 就会把主线程永久卡死（全站无响应）。
        self.connection = self.request
        self.connection.settimeout(15)
        if getattr(self.server, "tls_context", None) is not None:
            self.connection = self.server.tls_context.wrap_socket(
                self.connection, server_side=True
            )
        self.connection.settimeout(self.timeout)
        self.rfile = self.connection.makefile("rb", self.rbufsize)
        self.wfile = self.connection.makefile("wb", self.wbufsize)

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

    def send_bytes(self, data, ctype, filename=None, code=200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if filename:
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % filename)
        self.end_headers()
        self.wfile.write(data)

    def base_url(self, cfg):
        host = (self.headers.get("Host") or "").strip()
        if not re.match(r"^[A-Za-z0-9.\-:\[\]]+$", host):
            return guess_base_url(cfg)
        scheme = "https" if (cfg.get("tls_cert") and cfg.get("tls_key")) else "http"
        return "%s://%s" % (scheme, host)

    def send_package_file(self, cfg, key):
        """流式发送安装包（支持 Range 断点续传；慢速下载不会被 20s 请求超时掐断）。

        本地未预下载时 302 跳转到官方源，保证任何时候点下载都有东西可下。
        这里只发送 APP_PACKAGES 里写死的安装包，路径不可由用户指定，无目录穿越风险。
        """
        if key not in APP_PACKAGES:
            self.send_html(page("未找到", '<div class="msg err">未知平台</div>'), 404)
            return
        info = APP_PACKAGES[key]
        # ?src=official 强制走官方源直连（跨境带宽窄、从服务器直下慢时可手动切换）
        qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        force_official = (qs.get("src") or [""])[0] == "official"
        fp, sz, _ = pkg_local_info(cfg, key)
        if not fp or force_official:
            url, _v = resolve_package_url(key)
            self.redirect(url or info["official_page"], code=302)
            return

        self.close_connection = True
        try:
            self.connection.settimeout(600)
        except OSError:
            pass

        start, end, code = 0, sz - 1, 200
        rng = self.headers.get("Range") or ""
        if rng.startswith("bytes=") and "," not in rng:
            spec = rng[6:].strip()
            if "-" in spec:
                a, _, b = spec.partition("-")
                a, b = a.strip(), b.strip()
                try:
                    if a == "" and b.isdigit():
                        length = int(b)
                        if length > 0:
                            start = max(0, sz - length)
                            end = sz - 1
                    elif a.isdigit():
                        start = int(a)
                        end = min(int(b), sz - 1) if b.isdigit() else sz - 1
                    if start < 0 or start >= sz or end < start:
                        self.send_response(416)
                        self.send_header("Content-Range", "bytes */%d" % sz)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if rng:
                        code = 206
                except ValueError:
                    pass

        remaining = end - start + 1
        try:
            self.send_response(code)
            self.send_header("Content-Type", info["ctype"])
            self.send_header("Content-Length", str(remaining))
            self.send_header("Accept-Ranges", "bytes")
            if code == 206:
                self.send_header("Content-Range", "bytes %d-%d/%d" % (start, end, sz))
            self.send_header("Content-Disposition",
                             'attachment; filename="%s"' % info["filename"])
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "public, max-age=3600")
            self.end_headers()
            if (self.command or "GET").upper() == "HEAD":
                return
            with open(fp, "rb") as f:
                f.seek(start)
                left = remaining
                while left > 0:
                    chunk = f.read(min(65536, left))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    left -= len(chunk)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            # 客户端取消下载或网络抖动：安静结束，不写 500 错误日志
            return

    def redirect(self, to, headers=None, code=303):
        self.send_response(code)
        self.send_header("Location", to)
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()

    def read_form(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > 256 * 1024:
            return {}
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}

    def go(self, key, text):
        self.redirect("/?%s=%s" % (key, urllib.parse.quote(text)))

    # ---- GET ----
    def do_GET(self):
        self._guard(self._handle_GET)

    def _guard(self, fn):
        """兜住渲染异常：出错时回 500 页面，不要给浏览器一个空响应"""
        try:
            fn()
        except Exception:  # noqa: BLE001
            import traceback
            tb = traceback.format_exc()
            sys.stderr.write("[panel] 未捕获异常:\n" + tb)
            sys.stderr.flush()
            try:
                self.send_html(
                    "<!doctype html><meta charset=utf-8>"
                    "<div style='font-family:-apple-system,sans-serif;padding:28px 32px'>"
                    "<h2 style='margin:0 0 8px'>面板内部错误</h2>"
                    "<p style='color:#666;margin:0 0 14px'>本页渲染失败，错误已写入日志"
                    "（journalctl -u openvpn-panel）。其余功能不受影响。</p>"
                    "<pre style='background:#f6f8fa;border:1px solid #e1e4e8;border-radius:6px;"
                    "padding:12px;overflow:auto;font-size:12px;line-height:1.5'>"
                    + html.escape(tb[-1500:]) + "</pre>"
                    "<p><a href='/'>返回首页</a></p></div>", code=500)
            except Exception:  # noqa: BLE001
                pass

    def _handle_GET(self):
        path = urllib.parse.urlparse(self.path).path
        cfg = CFG

        if path == "/health":
            self.send_html("ok")
            return

        if path == "/login":
            self.send_html(login_page(need_totp=bool(cfg.get("totp_secret"))))
            return

        # 免登录版配置：先确保凭据写进 .ovpn，再走一次性链接直接下载
        if path.startswith("/download-embed/"):
            if not self.authed():
                self.redirect("/login")
                return
            name = urllib.parse.unquote(path[len("/download-embed/"):])
            if not CLIENT_NAME_RE.match(name):
                self.send_html(page("错误", '<div class="msg err">名称不合法</div>'), 400)
                return
            ok, out = embed_from_store(cfg, name)
            audit(cfg, self.client_ip(), "download-embed", "%s -> %s"
                  % (name, "ok" if ok else out[-80:]))
            if not ok:
                tip = html.escape(out[-300:])
                self.send_html(page("无法生成免登录配置",
                                    '<div class="msg err">%s</div>'
                                    '<div class="hint">免登录配置需要用到密码本身。'
                                    '先在「认证 / 密码 / 续期」里给它设一个密码，'
                                    '再点下载免登录。</div>' % tip), 400)
                return
            token = issue_token(name)
            self.redirect("/d/%s" % token)
            return

        # 一次性下载链接：令牌本身就是凭证，不需要登录
        if path.startswith("/d/"):
            token = path[len("/d/"):]
            name = consume_token(token)
            if not name:
                self.send_html(page("链接失效",
                                    '<div class="msg err">链接不存在、已使用或已过期。</div>'), 404)
                return
            if not CLIENT_NAME_RE.match(name):
                self.send_html(page("错误", '<div class="msg err">名称不合法</div>'), 400)
                return
            fp = os.path.join(cfg["clients_dir"], name + ".ovpn")
            if not os.path.isfile(fp):
                self.send_html(page("错误", '<div class="msg err">配置不存在</div>'), 404)
                return
            data = read_client_profile(cfg, name)
            audit(cfg, self.client_ip(), "download-token", name)
            self.send_bytes(data, "application/x-openvpn-profile", "%s.ovpn" % name)
            return

        if path == "/get":
            # 公开软件下载页：只含 App 安装包，不含任何 .ovpn / 私钥
            self.send_html(public_apps_page(cfg, self.base_url(cfg)))
            return

        if path.startswith("/pkg/"):
            key = urllib.parse.unquote(path[len("/pkg/"):]).strip("/")
            self.send_package_file(cfg, key)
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
            self.redirect("/login", [("Set-Cookie",
                                      "sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")])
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
                probe=(qs.get("probe") or [""])[0],
                base_url=self.base_url(cfg),
            ))
            return

        if path == "/rules":
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            self.send_html(rules_page(
                cfg,
                msg=(qs.get("msg") or [""])[0],
                err=(qs.get("err") or [""])[0]))
            return

        if path == "/rules/cn.txt":
            # 直接把服务端实际 push 的路由导成文本，方便核对
            lines = []
            try:
                with open(cfg["server_conf"], "r", encoding="utf-8",
                          errors="replace") as f:
                    for line in f:
                        if line.startswith('push "route '):
                            lines.append(line.strip())
            except OSError as e:
                self.send_html(page("错误", '<div class="msg err">读不到服务端配置: %s</div>'
                                    % html.escape(str(e))), 500)
                return
            data = ("# 服务端实际下发的路由（共 %d 条）\n" % len(lines)
                    + "\n".join(lines) + "\n").encode("utf-8")
            self.send_bytes(data, "text/plain; charset=utf-8", "routes.txt")
            return

        if path == "/audit":
            self.send_html(audit_page(cfg, read_audit(cfg, 200)))
            return

        if path == "/lab":
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            text = (qs.get("q") or [""])[0]
            targets, dropped = parse_targets(text)
            rows = None
            if targets:
                rows = run_experiment(cfg, targets)
                audit(cfg, self.client_ip(), "lab", "%d 个目标" % len(targets))
            self.send_html(lab_page(
                cfg, text, rows,
                msg=(qs.get("msg") or [""])[0],
                err=(qs.get("err") or [""])[0],
                dropped=dropped))
            return

        if path == "/backup":
            try:
                data = make_backup(cfg)
            except Exception as e:  # noqa: BLE001
                self.send_html(page("错误", '<div class="msg err">打包失败: %s</div>'
                                    % html.escape(str(e))), 500)
                return
            audit(cfg, self.client_ip(), "backup", "%d bytes" % len(data))
            self.send_bytes(data, "application/gzip",
                            "openvpn-panel-backup-%s.tar.gz" % time.strftime("%Y%m%d-%H%M%S"))
            return

        if path == "/download-all":
            try:
                data = make_clients_bundle(cfg)
            except Exception as e:  # noqa: BLE001
                self.send_html(page("错误", '<div class="msg err">打包失败: %s</div>'
                                    % html.escape(str(e))), 500)
                return
            if len(data) < 200 and not list_clients(cfg):
                self.send_html(page("没有客户端",
                                    '<div class="msg warn">还没有客户端配置。</div>'), 404)
                return
            audit(cfg, self.client_ip(), "download-all", "%d bytes" % len(data))
            self.send_bytes(data, "application/gzip",
                            "openvpn-clients-%s.tar.gz" % time.strftime("%Y%m%d-%H%M%S"))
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
            data = read_client_profile(cfg, name)
            audit(cfg, self.client_ip(), "download", name)
            self.send_bytes(data, "application/x-openvpn-profile", "%s.ovpn" % name)
            return

        self.send_html(page("未找到", '<div class="msg err">页面不存在</div>'), 404)

    # ---- POST ----
    def do_POST(self):
        self._guard(self._handle_POST)

    def _handle_POST(self):
        path = urllib.parse.urlparse(self.path).path
        cfg = CFG

        if path == "/login":
            locked = self.is_locked()
            if locked:
                self.send_html(login_page("尝试过于频繁，请 %d 秒后再试" % locked,
                                          bool(cfg.get("totp_secret"))), 429)
                return
            form = self.read_form()
            if not verify_password(cfg, form.get("password", "")):
                self.note_fail()
                audit(cfg, self.client_ip(), "login-fail", "密码错误")
                self.send_html(login_page("密码错误", bool(cfg.get("totp_secret"))), 401)
                return
            if cfg.get("totp_secret") and not totp_verify(cfg["totp_secret"],
                                                          form.get("code", "")):
                self.note_fail()
                audit(cfg, self.client_ip(), "login-fail", "动态码错误")
                self.send_html(login_page("动态验证码错误", True), 401)
                return
            _fails.pop(self.client_ip(), None)
            token = secrets.token_urlsafe(32)
            _sessions[token] = time.time() + SESSION_TTL
            audit(cfg, self.client_ip(), "login", "成功")
            self.redirect("/", [
                ("Set-Cookie", "sid=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d"
                 % (token, SESSION_TTL)),
            ])
            return

        if not self.authed():
            self.redirect("/login")
            return

        form = self.read_form()
        ip = self.client_ip()

        # ---------- 客户端 ----------
        if path == "/clients/shared":
            nopass = form.get("nopass") in ("1", "on", "true")
            ok, out = make_shared(cfg, nopass=nopass)
            audit(cfg, ip, "client-shared",
                  "%s %s" % ("nopass" if nopass else "passwd",
                             "ok" if ok else out[-80:]))
            if not ok:
                self.go("err", "生成失败: " + out)
                return
            if nopass:
                self.go("msg", "共享免密版已生成：导入即可连，不需要账号密码。"
                               "注意这份文件本身就是通行证，转发出去谁都能用；"
                               "要单独停用某个人，用带密码的版本。")
            else:
                self.go("msg", "共享配置已生成：一份 shared.ovpn 可以装到所有设备，"
                               "同时在线不会互相顶掉。点「下载共享配置」取走。")
            return

        if path == "/clients/full":
            ok, out = make_full_profile(cfg)
            audit(cfg, ip, "client-full", "ok" if ok else out[-80:])
            if not ok:
                self.go("err", "生成 100% 全量版失败: " + out)
                return
            try:
                kb = os.path.getsize(
                    os.path.join(cfg["clients_dir"], "shared-100.ovpn")) / 1024.0
            except OSError:
                kb = 0
            self.go("msg", "100% 全量版已生成（%.0fKB，7456 条国内网段写进配置）。"
                           "给 OpenVPN GUI / Tunnelblick 用；"
                           "OpenVPN Connect 会报 profile is too large，"
                           "它只能吃 2.8KB 的标准版。" % kb)
            return

        if path == "/clients/new":
            name = form.get("name", "").strip()
            if not CLIENT_NAME_RE.match(name):
                self.go("err", "名称只能包含字母数字下划线短横线")
                return
            days = form.get("days", "").strip()
            if days and not (days.isdigit() and 1 <= int(days) <= 3650):
                self.go("err", "有效期必须是 1-3650 天")
                return
            ok, out = create_client(cfg, name, days or None)
            audit(cfg, ip, "client-new", "%s days=%s -> %s"
                  % (name, days or "-", "ok" if ok else out[-80:]))
            if not ok:
                self.go("err", "创建失败: " + out)
                return
            msg = "客户端 %s 已创建" % name
            try:
                sync_ccd(cfg, [name])       # 新客户端也要拿到分类路由
            except OSError:
                pass
            password = form.get("password", "")
            if password:
                if len(password) < 6:
                    self.go("warn", msg + "，但密码不足 6 位，没有设置")
                    return
                pok, pout = set_client_password(cfg, name, password)
                msg += ("，连接密码已设置" if pok else "，但密码设置失败: " + pout)
            self.go("msg", msg)
            return

        if path == "/clients/passwd":
            name = form.get("name", "").strip()
            if not CLIENT_NAME_RE.match(name):
                self.go("err", "名称不合法")
                return
            if form.get("action") == "clear":
                ok, out = clear_client_password(cfg, name)
                audit(cfg, ip, "client-passwd-clear", "%s -> %s"
                      % (name, "ok" if ok else out))
                self.go("msg" if ok else "err",
                        "%s 的连接密码已清除" % name if ok else "清除失败: " + out)
                return
            password = form.get("password", "")
            if len(password) < 6:
                self.go("err", "密码至少 6 位")
                return
            ok, out = set_client_password(cfg, name, password)
            audit(cfg, ip, "client-passwd", "%s -> %s"
                  % (name, "ok" if ok else out))
            if not ok:
                self.go("err", "设置失败: " + out)
                return
            if read_auth_mode(cfg) != "on":
                self.go("warn", "%s 的密码已保存，但密码认证还没开启，目前不生效" % name)
                return
            # 配置里写着旧密码的，必须同步重写，否则那份配置立刻连不上
            if has_embedded(cfg, name):
                eok, eout = embed_from_store(cfg, name)
                audit(cfg, ip, "client-embed", "%s (passwd后同步) -> %s"
                      % (name, "ok" if eok else eout[-60:]))
                if eok:
                    self.go("msg", "%s 的密码已更新，配置里的凭据也同步重写了，"
                                   "请重新下载" % name)
                else:
                    self.go("warn", "%s 的密码已更新，但重写配置失败: %s；"
                                    "请点「下载免登录」重新生成" % (name, eout))
                return
            self.go("msg", "%s 的密码已更新（用户名 %s），不用重新下载配置"
                    % (name, name))
            return

        if path == "/clients/embed":
            name = form.get("name", "").strip()
            if not CLIENT_NAME_RE.match(name):
                self.go("err", "名称不合法")
                return
            if form.get("action") == "clear":
                ok, out = clear_embedded_password(cfg, name)
                audit(cfg, ip, "client-embed-clear", "%s -> %s"
                      % (name, "ok" if ok else out[-80:]))
                self.go("msg" if ok else "err",
                        "%s 已恢复弹窗输入（配置已重新生成，需重新下载）" % name
                        if ok else "移除失败: " + out)
                return
            password = form.get("password", "")
            if len(password) < 6:
                self.go("err", "密码至少 6 位")
                return
            ok, out = embed_client_password(cfg, name, password)
            audit(cfg, ip, "client-embed", "%s -> %s"
                  % (name, "ok" if ok else out[-80:]))
            if not ok:
                self.go("err", "写入失败: " + out)
                return
            # 直接要文件：写完之后立刻发一次性链接，浏览器当场下载
            if form.get("download") == "1":
                try:
                    token = issue_token(name)
                except OSError as e:
                    self.go("err", "配置已写好，但生成下载链接失败: %s" % e)
                    return
                self.redirect("/d/%s" % token)
                return
            self.go("msg", "%s 的凭据已写进配置，下载后直接导入即可连，"
                           "不再弹登录框" % name)
            return

        if path == "/clients/nopass":
            name = form.get("name", "").strip()
            op = form.get("op", "add")
            if not CLIENT_NAME_RE.match(name):
                self.go("err", "名称不合法")
                return
            if op == "del":
                ok, out = clear_client_nopass(cfg, name)
                audit(cfg, ip, "client-nopass-del", "%s -> %s"
                      % (name, "ok" if ok else out[-80:]))
                if ok:
                    self.go("msg", "%s 已取消免密，现在必须有密码才能连；"
                                   "配置已重新生成，需要重新下载" % name)
                else:
                    self.go("err", "取消失败: " + out)
                return
            ok, out = set_client_nopass(cfg, name)
            audit(cfg, ip, "client-nopass", "%s -> %s"
                  % (name, "ok" if ok else out[-80:]))
            if ok:
                self.go("msg", "%s 已设为免密，连接时不再弹密码框；"
                               "配置已重新生成，需要重新下载" % name)
            else:
                self.go("err", "设置失败: " + out)
            return

        if path == "/clients/renew":
            name = form.get("name", "").strip()
            if not CLIENT_NAME_RE.match(name):
                self.go("err", "名称不合法")
                return
            days = form.get("days", "").strip()
            if not (days.isdigit() and 1 <= int(days) <= 3650):
                self.go("err", "有效期必须是 1-3650 天")
                return
            ok, out = renew_client(cfg, name, days)
            audit(cfg, ip, "client-renew", "%s %s天 -> %s"
                  % (name, days, "ok" if ok else out[-80:]))
            self.go("msg" if ok else "err",
                    "%s 已续期到 %s 天后，需要重新下载配置" % (name, days)
                    if ok else "续期失败: " + out)
            return

        if path == "/split/model":
            mode = form.get("mode", "").strip()
            if mode not in ("all", "china-direct", "foreign"):
                self.go("err", "未知的路由模型: " + mode)
                return
            if mode == "foreign" and not read_foreign_list(cfg):
                self.go("err", "境外网段清单是空的，切过去等于全直连。"
                               "先在「境外网段清单」里填一份再切。")
                return
            ok, out = write_split_mode(cfg, mode)
            if not ok:
                audit(cfg, ip, "split-model", "%s -> %s" % (mode, out))
                self.go("err", "保存路由模型失败: " + out)
                return
            aok, aout = apply_split_routes(cfg)
            cleared = 0
            if mode != "china-direct":
                try:
                    cleared = clear_ccd(cfg)   # 分类/场景的增量在新模型下不成立
                except OSError:
                    pass
            elif aok:
                try:
                    sync_ccd(cfg)              # 切回来，分类增量重新补上
                except OSError:
                    pass
            audit(cfg, ip, "split-model", "%s -> %s"
                  % (mode, "ok" if aok else aout[-80:]))
            if not aok:
                self.go("err", "路由模型已保存，但下发失败: " + aout)
                return
            tip = "；已清掉 %d 个分类 ccd" % cleared if cleared else ""
            self.go("msg", "路由模型已切到「%s」%s。已在线的设备要断开重连才会换路由。"
                    % (MODE_LABEL.get(mode, mode), tip))
            return

        if path == "/split/foreign":
            text = form.get("cidrs", "")
            ok, out, cnt = write_foreign_list(cfg, text)
            if not ok:
                audit(cfg, ip, "split-foreign", "reject: " + out)
                self.go("err", "保存境外清单失败: " + out)
                return
            mode = read_split_mode(cfg)
            if mode == "foreign":
                aok, aout = apply_split_routes(cfg)
                audit(cfg, ip, "split-foreign", "%d 条 -> %s"
                      % (cnt, "ok" if aok else aout[-80:]))
                if not aok:
                    self.go("err", "清单已保存（%s），但下发失败: %s" % (out, aout))
                    return
                self.go("msg", "境外清单%s，已重新下发，客户端需重连生效" % out)
            else:
                audit(cfg, ip, "split-foreign", "%d 条 -> saved" % cnt)
                self.go("msg", "境外清单%s。当前不是「只走境外段」，这份清单先存着，"
                               "切换模型后生效。" % out)
            return

        if path == "/split/precision":
            val = form.get("prefix", "").strip()
            ok, out = write_route_max_prefix(cfg, val)
            if not ok:
                audit(cfg, ip, "split-precision", "%s -> %s" % (val, out))
                self.go("err", "保存精度失败: " + out)
                return
            aok, aout = apply_split_routes(cfg)
            try:
                sync_ccd(cfg)          # 基础集合变了，分类的增量要重算
            except OSError:
                pass
            audit(cfg, ip, "split-precision", "%s -> %s"
                  % (val, "ok" if aok else aout[-80:]))
            if not aok:
                self.go("err", "精度已保存，但下发失败: " + aout)
                return
            stat = (push_profile_stats(cfg) or {}).get(int(val) if val.isdigit() else 0) or {}
            label = "100%（完整清单）" if int(val) == 0 else "/%d 及更粗" % int(val)
            extra = ""
            if stat and not stat["ok"]:
                extra = ("；注意：要推送 %.0fKB，超过客户端 768KB 上限，"
                         "OpenVPN Connect 会握手失败，桌面 C 客户端不受影响" % stat["kb"])
            self.go("msg", "分流精度已改为 %s，规则已重新下发，"
                           "客户端不用重新下载配置%s" % (label, extra))
            return

        if path == "/roles/apply":
            rid = form.get("role", "").strip()
            data = load_cats(cfg)
            if rid and rid not in ROLE_IDS:
                self.go("err", "未知的工作场景")
                return
            data["roles"]["active"] = rid
            if rid:
                cache = (data["roles"].get("cache") or {}).get(rid) or {}
                if (not cache.get("resolved_at")
                        or time.time() - cache["resolved_at"] > 86400):
                    resolve_role(cfg, data, rid)
            save_cats(cfg, data)
            need_restart = bool(rid) and not ccd_ready(cfg)
            n = sync_ccd(cfg)
            audit(cfg, ip, "roles-apply", rid or "off")
            if need_restart:
                aok, aout = apply_split_routes(cfg)
                if not aok:
                    self.go("err", "场景已保存，但下发失败: " + aout)
                    return
                self.go("msg", "已切换到「%s」，并首次启用 client-config-dir 重新下发"
                               "（现有连接会断一次），客户端不用重新下载配置"
                        % ROLE_NAME[rid])
                return
            if rid:
                st = role_stats(cfg, data, rid)
                if st["need"]:
                    self.go("msg", "已切换到「%s」：额外补 %d 条直连、走 VPN 纠正 %d 条，"
                                   "已写入 %d 个客户端配置，重连后生效"
                            % (ROLE_NAME[rid], len(st["need"]),
                               len(st["vpn_fix"]), n))
                else:
                    self.go("msg", "已切换到「%s」：当前精度下这个场景的国内站已全部直连，"
                                   "无需额外路由%s"
                            % (ROLE_NAME[rid],
                               "；已写入 %d 个客户端配置" % n if n else ""))
            else:
                self.go("msg", "已关闭工作场景，只保留网段分类与业务分类的设置")
            return

        if path == "/roles/resolve":
            data = load_cats(cfg)
            rid = data["roles"].get("active") or ""
            if not rid:
                self.go("err", "还没选工作场景")
                return
            resolve_role(cfg, data, rid)
            save_cats(cfg, data)
            sync_ccd(cfg)
            err = ((data["roles"]["cache"].get(rid) or {}).get("errors") or {})
            audit(cfg, ip, "roles-resolve",
                  "%s -> %d failed" % (rid, len(err.get("failed") or [])))
            self.go("msg", "已重新解析「%s」%s"
                    % (ROLE_NAME[rid],
                       "，%d 个域名解析失败（见下方）" % len(err["failed"])
                       if err.get("failed") else ""))
            return

        if path == "/cats/global":
            data = load_cats(cfg)
            for cid in CAT_IDS:
                val = form.get("cat_" + cid, "follow")
                data["global"][cid] = val if val in ("follow", "direct", "vpn") else "follow"
            fresh = [cid for cid in CAT_IDS
                     if not data["cidrs"].get(cid)
                     or time.time() - (data["resolved_at"].get(cid) or 0) > 86400]
            if fresh:
                resolve_cats(cfg, data, fresh)
            save_cats(cfg, data)
            need_restart = not ccd_ready(cfg)
            n = sync_ccd(cfg)
            audit(cfg, ip, "cats-global",
                  ",".join(cid + "=" + data["global"][cid] for cid in CAT_IDS
                           if data["global"][cid] != "follow") or "all-follow")
            if need_restart:
                aok, aout = apply_split_routes(cfg)
                if not aok:
                    self.go("err", "分类已保存，但下发失败: " + aout)
                    return
                self.go("msg", "业务分类已保存。首次使用需要给服务端加 client-config-dir，"
                               "已重新下发并重启（现有连接会断一次），客户端不用重新下载配置")
                return
            self.go("msg", "业务分类已保存并下发到 %d 个客户端配置（ccd），"
                           "重连后生效，不用重新下载 .ovpn" % n)
            return

        if path == "/cats/resolve":
            data = load_cats(cfg)
            resolve_cats(cfg, data)
            save_cats(cfg, data)
            sync_ccd(cfg)
            bad = sum(1 for cid in CAT_IDS if data["errors"].get(cid))
            audit(cfg, ip, "cats-resolve", "%d 个分类有解析失败" % bad)
            self.go("msg", "已重新解析全部分类域名%s"
                    % ("，其中 %d 个分类有域名解析失败（见表格）" % bad if bad else ""))
            return

        if path == "/cats/client":
            cn = form.get("cn", "").strip()
            data = load_cats(cfg)
            if cn not in ccd_names(cfg):
                self.go("err", "客户端不存在: " + cn)
                return
            if form.get("reset"):
                data["clients"].pop(cn, None)
                audit(cfg, ip, "cats-client", "%s -> 跟随全局" % cn)
                msg = "「%s」已恢复跟随全局" % cn
            else:
                modes = {}
                for cid in CAT_IDS:
                    val = form.get("cat_" + cid, "follow")
                    if val in ("direct", "vpn"):
                        modes[cid] = val
                if modes:
                    data["clients"][cn] = modes
                else:
                    data["clients"].pop(cn, None)
                audit(cfg, ip, "cats-client", "%s -> %s" % (cn, modes or "跟随全局"))
                msg = "「%s」的分类设置已保存" % cn
            fresh = [cid for cid in CAT_IDS if not data["cidrs"].get(cid)]
            if fresh:
                resolve_cats(cfg, data, fresh)
            save_cats(cfg, data)
            need_restart = not ccd_ready(cfg)
            sync_ccd(cfg, [cn])
            if need_restart:
                aok, aout = apply_split_routes(cfg)
                if not aok:
                    self.go("err", msg + "，但启用 client-config-dir 失败: " + aout[-120:])
                    return
                self.go("msg", msg + "；已自动补上 client-config-dir 并重启一次服务端"
                                    "（在线设备会自动重连），该客户端重连后生效")
                return
            self.go("msg", msg + "，该客户端重连后生效")
            return

        if path == "/clients/no-split":
            name = form.get("name", "").strip()
            op = form.get("op", "").strip()
            if not CLIENT_NAME_RE.match(name) or not os.path.isfile(
                    os.path.join(cfg["clients_dir"], name + ".ovpn")):
                self.go("err", "客户端不存在: " + name)
                return
            names = list(cfg.get("no_split_clients") or [])
            if op == "on":
                if name not in names:
                    names.append(name)
                cfg["no_split_clients"] = names
                save_config(cfg)
                read_client_profile(cfg, name)
                audit(cfg, ip, "client-no-split", "%s -> on" % name)
                self.go("msg", "「%s」已开启不分流：所有流量都走 VPN，其他账户不受影响。"
                               "请在该设备重新下载 .ovpn 导入，并断开重连一次后生效。" % name)
            elif op == "off":
                cfg["no_split_clients"] = [n for n in names if n != name]
                save_config(cfg)
                read_client_profile(cfg, name)
                audit(cfg, ip, "client-no-split", "%s -> off" % name)
                self.go("msg", "「%s」已恢复跟随全局分流。请在该设备重新下载 .ovpn 导入，"
                               "并断开重连一次后生效。" % name)
            else:
                self.go("err", "未知操作: " + op)
            return

        if path == "/limits/default":
            val = form.get("value", "").strip()
            ok, out = set_default_limit(cfg, val)
            audit(cfg, ip, "limit-default", "%s -> %s" % (val, "ok" if ok else out))
            if not ok:
                self.go("err", "保存默认上限失败: " + out)
                return
            self.go("msg", "默认并发上限已改为 %s（0 = 不限制），新连接立即生效" % val)
            return

        if path == "/limits/set":
            name = form.get("name", "").strip()
            val = form.get("value", "").strip()
            ok, out = set_account_limit(cfg, name, val)
            audit(cfg, ip, "limit-set", "%s=%s -> %s" % (name, val, "ok" if ok else out))
            if not ok:
                self.go("err", "保存失败: " + out)
                return
            self.go("msg", "账号 %s 的并发上限已设为 %s（0 = 不限制）" % (name, val))
            return

        if path == "/limits/del":
            name = form.get("name", "").strip()
            ok, out = del_account_limit(cfg, name)
            audit(cfg, ip, "limit-del", "%s -> %s" % (name, "ok" if ok else out))
            if not ok:
                self.go("err", "操作失败: " + out)
                return
            self.go("msg", "账号 %s 已恢复使用默认上限" % name)
            return

        if path == "/auth/mode":
            mode = form.get("mode", "")
            if mode not in ("on", "off"):
                self.go("err", "参数不合法")
                return
            ok, out = set_auth_mode(cfg, mode)
            audit(cfg, ip, "auth-mode", "%s -> %s"
                  % (mode, "ok" if ok else out[-80:]))
            if ok:
                self.go("msg", "密码认证已%s，所有 .ovpn 已重新生成，请重新下载"
                        % ("开启" if mode == "on" else "关闭"))
            else:
                self.go("err", "切换失败: " + out)
            return

        if path == "/clients/revoke":
            name = form.get("name", "").strip()
            if not CLIENT_NAME_RE.match(name):
                self.go("err", "名称不合法")
                return
            ok, out = revoke_client(cfg, name)
            audit(cfg, ip, "client-revoke", "%s -> %s" % (name, "ok" if ok else out[-80:]))
            if ok:
                try:
                    os.remove(os.path.join(cfg["ccd_dir"], name))
                except OSError:
                    pass
            self.go("msg" if ok else "err",
                    "客户端 %s 已吊销，配置已删除" % name if ok else "吊销失败: " + out)
            return

        if path == "/packages/fetch":
            key = form.get("key", "").strip()
            ok, msg = start_package_fetch(cfg, key)
            audit(cfg, ip, "fetch-packages", "%s -> %s" % (key, "ok" if ok else msg))
            if ok:
                self.go("msg", msg)
            else:
                self.go("err", msg)
            return

        if path == "/download-token":
            name = form.get("name", "").strip()
            if not CLIENT_NAME_RE.match(name):
                self.go("err", "名称不合法")
                return
            try:
                token = issue_token(name)
            except OSError as e:  # noqa: BLE001
                self.go("err", "无法写入令牌文件 %s: %s" % (TOKEN_FILE, e))
                return
            audit(cfg, ip, "token-issue", name)
            self.send_html(token_page(cfg, name, token, self.base_url(cfg)))
            return

        # ---------- DNS 策略 ----------
        if path == "/mode":
            m = form.get("mode", "")
            if m not in ("split", "whitelist"):
                self.go("err", "策略值不合法")
                return
            cfg["dns_mode"] = m
            save_config(cfg)
            ok, out = apply_dnsmasq(cfg, read_whitelist(cfg))
            label = "分流" if m == "split" else "白名单管控"
            audit(cfg, ip, "dns-mode", "%s -> %s" % (m, "ok" if ok else out[:80]))
            if ok:
                self.go("msg", "已切换为「%s」并生效" % label)
            else:
                self.go("err", "已切换为「%s」，但 dnsmasq 重载失败: %s" % (label, out))
            return

        if path == "/apply":
            ok, out = apply_dnsmasq(cfg, read_whitelist(cfg))
            audit(cfg, ip, "dns-apply", "ok" if ok else out[:80])
            self.go("msg" if ok else "err",
                    "配置已应用到 dnsmasq" if ok else "应用失败: " + out)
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
            audit(cfg, ip, "whitelist-add", "added=%d bad=%s" % (added, ",".join(bad)))
            q = ("msg=%s" % urllib.parse.quote("已添加 %d 个域名，记得点「应用」" % added)
                 if added else "")
            if bad:
                q += "&err=" + urllib.parse.quote("格式不合法已忽略: " + ", ".join(bad))
            self.redirect("/?" + q if q else "/")
            return

        if path == "/whitelist/delete":
            d = form.get("domain", "").strip().lower()
            write_whitelist(cfg, [x for x in read_whitelist(cfg) if x != d])
            audit(cfg, ip, "whitelist-del", d)
            self.go("msg", "已移除 %s，记得点「应用」" % d)
            return

        # ---------- 代理范围 ----------
        if path == "/routes/add":
            target = form.get("target", "").strip().lower()
            via = "vpn" if form.get("via") == "vpn" else "direct"
            back = form.get("back", "").strip()
            if not target:
                self.go("err", "请输入域名或 IP")
                return
            kind, val = resolve_target(target)
            if kind is None:
                self.go("err", "无法添加 %s：%s" % (target, val))
                return
            routes = [e for e in cfg.get("routes", []) if e.get("target") != target]
            routes.append({"target": target, "via": via, "ips": val, "kind": kind})
            cfg["routes"] = routes
            save_config(cfg)
            write_routes_file(cfg)
            ok, out = apply_split_routes(cfg)
            audit(cfg, ip, "route-add", "%s %s -> %s" % (target, via, ",".join(val)))
            msg = "%s %s → %s。%s" % (target, "走 VPN" if via == "vpn" else "直连",
                                      ", ".join(val[:4]) + ("…" if len(val) > 4 else ""), out)
            # 从实验台点过来的，回实验台看规则生效后的结果
            if back.startswith("/") and not back.startswith("//"):
                key = "msg" if ok else "err"
                sep = "&" if "?" in back else "?"
                self.redirect("%s%s%s=%s" % (back, sep, key, urllib.parse.quote(msg)))
                return
            self.go("msg" if ok else "err", msg)
            return

        if path == "/routes/import":
            text = form.get("lines", "")
            default_via = "vpn" if form.get("default_via") == "vpn" else "direct"
            routes = {e["target"]: e for e in cfg.get("routes", [])}
            ok_n, bad = 0, []
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                bits = line.split()
                target = bits[0].lower()
                via = default_via
                if len(bits) > 1:
                    word = bits[1].lower()
                    if word in ("vpn", "via"):
                        via = "vpn"
                    elif word in ("direct", "bypass"):
                        via = "direct"
                kind, val = resolve_target(target)
                if kind is None:
                    bad.append("%s（%s）" % (target, val))
                    continue
                routes[target] = {"target": target, "via": via, "ips": val, "kind": kind}
                ok_n += 1
            cfg["routes"] = list(routes.values())
            save_config(cfg)
            write_routes_file(cfg)
            ok, out = apply_split_routes(cfg)
            audit(cfg, ip, "route-import", "ok=%d bad=%d" % (ok_n, len(bad)))
            if bad:
                self.go("err", "导入 %d 条，%d 条失败: %s"
                        % (ok_n, len(bad), "、".join(bad[:5])))
            else:
                self.go("msg" if ok else "err", "导入 %d 条。%s" % (ok_n, out))
            return

        if path == "/routes/delete":
            target = form.get("target", "").strip().lower()
            cfg["routes"] = [e for e in cfg.get("routes", []) if e.get("target") != target]
            save_config(cfg)
            write_routes_file(cfg)
            ok, out = apply_split_routes(cfg)
            audit(cfg, ip, "route-del", target)
            self.go("msg" if ok else "err", "已移除 %s。%s" % (target, out))
            return

        if path == "/routes/apply":
            bad = []
            for e in cfg.get("routes", []):
                kind, val = resolve_target(e["target"])
                if kind is None:
                    bad.append("%s（%s）" % (e["target"], val))
                else:
                    e["ips"] = val
            save_config(cfg)
            n = write_routes_file(cfg)
            ok, out = apply_split_routes(cfg)
            audit(cfg, ip, "route-refresh", "n=%d bad=%d" % (n, len(bad)))
            if bad:
                self.go("err", "部分域名解析失败: " + "、".join(bad))
                return
            self.go("msg" if ok else "err",
                    "已刷新 %d 条规则（%d 个 IP）。%s" % (len(cfg.get("routes", [])), n, out))
            return

        if path == "/routes/test":
            target = form.get("target", "").strip()
            if not target:
                self.go("err", "请输入要测试的域名或 IP")
                return
            self.redirect("/?probe=" + urllib.parse.quote(target))
            return

        # ---------- 实验台 ----------
        if path == "/lab":
            text = form.get("q", "")
            targets, dropped = parse_targets(text)
            if not targets:
                self.send_html(lab_page(cfg, text, None,
                                        err="没识别出任何域名或 IP，检查一下输入",
                                        dropped=dropped))
                return
            rows = run_experiment(cfg, targets)
            audit(cfg, ip, "lab", "%d 个目标" % len(targets))
            self.send_html(lab_page(cfg, text, rows, dropped=dropped))
            return

        # ---------- 运维 ----------
        if path == "/services/restart":
            name = form.get("name", "").strip()
            ok, out = restart_service(cfg, name)
            audit(cfg, ip, "service-restart", "%s -> %s" % (name, out[:80]))
            self.go("msg" if ok else "err",
                    "%s 已重启" % name if ok else "%s 重启失败: %s" % (name, out))
            return

        # ---------- 二次验证 ----------
        if path == "/totp/start":
            cfg["totp_pending"] = new_totp_secret()
            save_config(cfg)
            audit(cfg, ip, "totp-start", "")
            self.go("msg", "请用身份验证器添加下方密钥，再输入动态码完成绑定")
            return

        if path == "/totp/enable":
            pending = cfg.get("totp_pending", "")
            if not pending:
                self.go("err", "没有待绑定的密钥，请重新点击开启")
                return
            if not totp_verify(pending, form.get("code", "")):
                self.go("err", "动态码不正确，请确认手机时间是否准确后重试")
                return
            cfg["totp_secret"] = pending
            cfg["totp_pending"] = ""
            save_config(cfg)
            audit(cfg, ip, "totp-enable", "")
            self.go("msg", "二次验证已开启，下次登录需要输入动态码")
            return

        if path == "/totp/cancel":
            cfg["totp_pending"] = ""
            save_config(cfg)
            self.go("msg", "已取消绑定")
            return

        if path == "/totp/disable":
            if not verify_password(cfg, form.get("password", "")):
                self.go("err", "密码错误，未关闭二次验证")
                return
            cfg["totp_secret"] = ""
            cfg["totp_pending"] = ""
            save_config(cfg)
            audit(cfg, ip, "totp-disable", "")
            self.go("msg", "二次验证已关闭")
            return

        self.send_html(page("未找到", '<div class="msg err">页面不存在</div>'), 404)


# ---------------------------------------------------------------------------
# 后台任务：定期重新解析 CDN IP
# ---------------------------------------------------------------------------
def auto_refresh_loop():
    hours = int(CFG.get("auto_refresh_hours") or 0)
    if hours <= 0:
        return
    while True:
        time.sleep(hours * 3600)
        try:
            cfg = load_config()
            changed = 0
            for e in cfg.get("routes", []):
                kind, val = resolve_target(e["target"])
                if kind and val != e.get("ips"):
                    e["ips"] = val
                    changed += 1
            if changed:
                save_config(cfg)
                write_routes_file(cfg)
                apply_split_routes(cfg)
                audit(cfg, "cron", "auto-refresh", "%d 条规则 IP 有变化" % changed)
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
USAGE = """OpenVPN 管理面板

用法:
  openvpn-panel.py                    启动 Web 面板
  openvpn-panel.py --apply            重新生成 dnsmasq 配置并重载
  openvpn-panel.py --set-password 新密码
  openvpn-panel.py --totp-reset       清除二次验证（手机丢失时救急）
  openvpn-panel.py --status           查看当前配置概览
  openvpn-panel.py --audit [N]        查看最近 N 条审计（默认 50）
  openvpn-panel.py --token <客户端> [分钟]  生成一次性下载链接（默认 5 分钟，可指定更长）
  openvpn-panel.py --bundle [路径]    打包全部客户端配置（默认 /root/*.tar.gz）
  openvpn-panel.py --fetch-packages [all|windows|macos|android]  预下载安装包到服务器供面板直发
  openvpn-panel.py --lab <域名...>    实验台：看这些域名会走 VPN 还是直连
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


def cli_totp_reset():
    cfg = load_config()
    cfg["totp_secret"] = ""
    cfg["totp_pending"] = ""
    save_config(cfg)
    print("✅ 已清除二次验证，重启面板后生效")
    return 0


def cli_status():
    cfg = load_config()
    domains = read_whitelist(cfg)
    clients = list_clients(cfg)
    online = parse_status(cfg)
    print("配置文件 : %s" % CONFIG_PATH)
    print("监听地址 : %s:%s" % (cfg["bind"], cfg["port"]))
    print("传输加密 : %s" % ("HTTPS" if cfg.get("tls_cert") else "HTTP（明文）"))
    print("DNS 策略 : %s" % ("分流（不阻断）" if cfg.get("dns_mode") == "split"
                             else "白名单管控"))
    print("二次验证 : %s" % ("已开启" if cfg.get("totp_secret") else "未开启"))
    print("分流模式 : %s" % read_split_mode(cfg))
    print("客户端   : %d 个" % len(clients))
    for c in clients:
        left = c["days_left"]
        left_txt = "—" if left is None else "%d 天" % left
        print("           - %s  到期 %s（剩余 %s）  %s"
              % (c["name"], c["expire"], left_txt,
                 "免密（仅证书）" if c["nopass"]
                 else ("免登录（凭据在配置里）" if c.get("embedded")
                       else ("已设密码" if c["has_password"] else "未设密码"))))
    print("密码认证 : %s" % ("已开启" if read_auth_mode(cfg) == "on" else "未开启"))
    print("在线连接 : %s" % ("未知（读不到状态文件）" if online is None else "%d 个" % len(online)))
    for r in (online or []):
        print("           - %s %s %s" % (r["name"], r["vip"], r["real"]))
    print("白名单   : %d 个域名" % len(domains))
    routes = cfg.get("routes", [])
    print("自定义规则: %d 条（%s）" % (len(routes), cfg["routes_file"]))
    for e in routes:
        print("           %s %s -> %s" % ("via" if e.get("via") == "vpn" else "direct",
                                          e["target"], ", ".join(e.get("ips", []))))
    return 0


def cli_audit(n=50):
    cfg = load_config()
    for line in read_audit(cfg, n):
        print(line)
    return 0


def cli_lab(argv):
    """命令行版实验台：--lab chatgpt.com github.com"""
    targets, dropped = parse_targets(" ".join(argv))
    if not targets:
        print("❌ 没识别出任何域名或 IP", file=sys.stderr)
        return 2
    if dropped:
        print("（另有 %d 个片段不像域名，已忽略）" % dropped)
    cfg = load_config()
    rows = run_experiment(cfg, targets)
    print("分流模式 %s · 国内段裁剪 /%d · 自定义规则 %d 条"
          % (read_split_mode(cfg), read_route_max_prefix(cfg),
             len(cfg.get("routes", []))))
    print()
    for r in rows:
        print("● %s —— %s" % (r["target"], r["verdict"]))
        if r["kind"] == "domain":
            for label in ("客户端 dnsmasq", "国内 DNS", "上游 DNS"):
                rec = r["dns"].get(label)
                if rec:
                    print("    %s（%s）%s" % (label, rec["server"], _lab_ips(rec, 3)))
        if r["error"]:
            print("    ! %s" % r["error"])
        used = r.get("decided_by") or ""
        if used and used != "客户端 dnsmasq":
            print("    判定依据：%s（客户端 dnsmasq 没给出结果）" % used)
        for it in r["items"]:
            print("    %s → %s" % (it["ip"], it["reason"]))
            if it.get("note"):
                print("        %s" % it["note"])
        print()
    return 0


def cli_token(name, ttl_min=None):
    """生成一次性下载链接，输出可直接在本地执行的 curl 命令

    ttl_min 为 None 时用默认 5 分钟；手工在命令行发链接给同事时，
    5 分钟往往不够（复制、发微信、对方再点开就超时了），
    所以允许 --token <名> <分钟> 临时放宽。
    """
    cfg = load_config()
    if not CLIENT_NAME_RE.match(name):
        print("❌ 名称不合法", file=sys.stderr)
        return 1
    if ttl_min is None:
        ttl = TOKEN_TTL
    else:
        try:
            ttl = int(ttl_min) * 60
        except (TypeError, ValueError):
            print("❌ 有效期必须是分钟数，例如: --token phone 30", file=sys.stderr)
            return 2
        if ttl < 60 or ttl > 24 * 3600:
            print("❌ 有效期范围 1-1440 分钟", file=sys.stderr)
            return 2
    fp = os.path.join(cfg["clients_dir"], name + ".ovpn")
    if not os.path.isfile(fp):
        names = ", ".join(c["name"] for c in list_clients(cfg)) or "（无）"
        print("❌ 没有 %s.ovpn。现有客户端: %s" % (name, names), file=sys.stderr)
        return 1

    try:
        token = issue_token(name, ttl)
    except OSError as e:
        print("❌ 无法写入令牌文件 %s: %s" % (TOKEN_FILE, e), file=sys.stderr)
        print("   面板进程需要对 %s 所在目录有写权限；"
              % os.path.dirname(TOKEN_FILE), file=sys.stderr)
        print("   也可以改用打包下载: openvpn-panel.py --bundle", file=sys.stderr)
        return 1
    url = "%s/d/%s" % (guess_base_url(cfg), token)
    size_kb = max(1, os.path.getsize(fp) // 1024)

    mins = ttl // 60
    span = "%d 分钟" % mins if mins < 60 else "%d 小时" % (mins // 60)
    print("✅ 已生成一次性下载链接（%s内有效，下载一次即失效）" % span)
    print()
    print("  " + url)
    print()
    print("在本地终端执行，即可下载到当前目录：")
    # 用 -o 指定文件名：-OJ 依赖响应头里的文件名，某些 curl 版本会因写文件失败
    print('  curl -o %s.ovpn "%s"' % (name, url))
    print()
    print("文件大小约 %d KB；也可以直接用浏览器打开上面的链接。" % size_kb)
    if "服务器IP" in url:
        print()
        print("⚠ 未能自动识别公网 IP，请把地址里的 <服务器IP> 换成实际 IP。")
    return 0


def cli_bundle(path=""):
    """把所有客户端配置打包到指定文件，方便 scp"""
    cfg = load_config()
    clients = list_clients(cfg)
    if not clients:
        print("❌ 还没有客户端配置", file=sys.stderr)
        return 1
    out = path or "/root/openvpn-clients-%s.tar.gz" % time.strftime("%Y%m%d-%H%M%S")
    data = make_clients_bundle(cfg)
    with open(out, "wb") as f:
        f.write(data)
    os.chmod(out, 0o600)
    print("✅ 已打包 %d 个客户端配置 → %s（%d KB）" % (len(clients), out, len(data) // 1024))
    print()
    print("在本地终端执行，即可拉到当前目录：")
    print("  scp root@%s:%s ." % (guess_base_url(cfg).split("//")[-1].split(":")[0], out))
    return 0


def cli_fetch_packages(which="all"):
    cfg = load_config()
    keys = list(APP_PACKAGE_ORDER) if which in ("all", "") else [which]
    bad = [k for k in keys if k not in APP_PACKAGES]
    if bad:
        print("❌ 未知平台: %s（可选 all / %s）" % (", ".join(bad), " / ".join(APP_PACKAGE_ORDER)),
              file=sys.stderr)
        return 2
    print("安装包保存目录: %s" % pkg_dir(cfg))
    fails = 0
    for k in keys:
        print("▶ 正在拉取 %s ..." % APP_PACKAGES[k]["label"], flush=True)
        ok, msg = fetch_package(cfg, k)
        print("  %s %s" % ("✅" if ok else "❌", msg), flush=True)
        if not ok:
            fails += 1
    print("免登录软件下载页: %s/get" % guess_base_url(cfg))
    return 1 if fails else 0


def main():
    global CFG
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
    if args and args[0] == "--totp-reset":
        sys.exit(cli_totp_reset())
    if args and args[0] == "--status":
        sys.exit(cli_status())
    if args and args[0] == "--audit":
        n = int(args[1]) if len(args) > 1 and args[1].isdigit() else 50
        sys.exit(cli_audit(n))
    if args and args[0] == "--token":
        if len(args) < 2:
            print("用法: openvpn-panel.py --token <客户端名> [有效分钟数]",
                  file=sys.stderr)
            sys.exit(2)
        sys.exit(cli_token(args[1], args[2] if len(args) > 2 else None))
    if args and args[0] == "--fetch-packages":
        sys.exit(cli_fetch_packages(args[1] if len(args) > 1 else "all"))
    if args and args[0] == "--bundle":
        sys.exit(cli_bundle(args[1] if len(args) > 1 else ""))
    if args and args[0] == "--lab":
        sys.exit(cli_lab(args[1:]))

    CFG = load_config()

    if not CFG.get("password_hash"):
        print("❌ 配置里缺少 password_hash，请先运行安装脚本设置密码", file=sys.stderr)
        sys.exit(1)

    host = CFG["bind"]
    port = int(CFG["port"])

    class _PanelHTTPServer(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128
        tls_context = None

    httpd = _PanelHTTPServer((host, port), Handler)

    scheme = "http"
    if CFG.get("tls_cert") and CFG.get("tls_key"):
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(CFG["tls_cert"], CFG["tls_key"])
        httpd.tls_context = ctx
        scheme = "https"

    threading.Thread(target=auto_refresh_loop, daemon=True).start()

    print("OpenVPN 管理面板已启动: %s://%s:%d" % (scheme, host, port), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
