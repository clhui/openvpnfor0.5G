#!/usr/bin/env python3
# 构建「100% 完整清单」客户端配置：路由写进配置，服务端无需推送
#
# 用法: build_full_profile.py <源配置> [输出配置] [网段清单] [--max-kb=N]
#   源配置    从面板 / openvpn-ce.sh 拿到的 .ovpn
#   输出配置  默认在源文件后面加 -100
#   网段清单  默认 /etc/openvpn/ce-cn-cidrs.txt（安装时落盘的那份）
#   --max-kb  按 ovpn3 的 profile 计费裁剪（OpenVPN Connect 用这个上限）
#
# 注意：--max-kb 量的不是文件字节，而是 ovpn3 解析后的 profile 体积。
# openvpn/client/cliconstants.hpp 里写着：
#   MAX_PROFILE_SIZE = 262144   解析后 profile 的上限（不是文件大小）
#   OPT_OVERHEAD     = 64       每个选项额外记 64 字节
#   TERM_OVERHEAD    = 16       每个参数额外记 16 字节
# 所以一条 `route 1.0.1.0 255.255.255.0 net_gateway` 要记 148 字节，
# 7456 条就是 1.1MB —— 文件压到 239KB 也没用，解析时照样报
# ERR_INVALID_CONFIG: option_error: profile is too large（真机实测两轮）。
# 结论：手机上能塞下的路由比服务端 push 的 /20 还少，别把路由写进手机配置。
import ipaddress
import os
import re
import sys

OPT_OVERHEAD = 64
TERM_OVERHEAD = 16
MAX_KB = 0

args = [a for a in sys.argv[1:] if not a.startswith("--")]
opts = {a.split("=", 1)[0].lstrip("-"): a.split("=", 1)[1]
        for a in sys.argv[1:] if a.startswith("--") and "=" in a}

BASE = args[0] if len(args) > 0 else "client.ovpn"
OUT = (args[1] if len(args) > 1
       else BASE[:-5] + "-100.ovpn" if BASE.endswith(".ovpn") else BASE + "-100.ovpn")
LIST = args[2] if len(args) > 2 else "/etc/openvpn/ce-cn-cidrs.txt"
MAX_KB = int(opts.get("max-kb") or 0)


def route_line(net):
    return "route %s %s net_gateway" % (net.network_address, net.netmask)


def route_cost(net):
    return (len("route") + len(str(net.network_address)) + len(str(net.netmask))
            + len("net_gateway") + 3 * TERM_OVERHEAD + OPT_OVERHEAD)


def fixed_cost(src):
    """源配置里除路由以外部分的计费（PEM 块整块算一个选项）"""
    text = "\n".join(src)
    pem = sum(len(m) for m in re.findall(r"<[a-z0-9-]+>.*?</[a-z0-9-]+>", text, re.S))
    text = re.sub(r"<[a-z0-9-]+>.*?</[a-z0-9-]+>", "", text, flags=re.S)
    total = pem
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        terms = line.split()
        total += sum(len(t) for t in terms) + len(terms) * TERM_OVERHEAD + OPT_OVERHEAD
    return total


def build(src, nets):
    idx = [n for n, l in enumerate(src) if l.strip() == "verb 3"][0]
    extra = [
        "",
        "# ===== 100%% 完整清单：%d 条国内网段直连 =====" % len(nets),
        "# 路由随配置下发，服务端只发 1 条 PUSH_REPLY，弱网也能握手成功",
        "route-nopull",
        "redirect-gateway def1 bypass-dhcp",
        "dhcp-option DNS 10.8.0.1",
        "dhcp-option DNS 10.8.0.1",
    ]
    return "\n".join(src[:idx + 1] + extra + [route_line(n) for n in nets] + src[idx + 1:]) + "\n"


def main():
    src = open(BASE, encoding="utf-8").read().splitlines()
    nets = []
    for line in open(LIST, encoding="utf-8"):
        line = line.strip()
        if "/" in line:
            nets.append(ipaddress.ip_network(line, strict=False))
    total_addr = sum(n.num_addresses for n in nets)
    nets = list(ipaddress.collapse_addresses(nets))

    chosen = nets
    if MAX_KB > 0:
        budget = MAX_KB * 1024 - fixed_cost(src)
        used, keep = 0, []
        for n in sorted(nets, key=lambda x: (x.prefixlen, int(x.network_address))):
            c = route_cost(n)
            if used + c > budget:
                break
            used += c
            keep.append(n)
        chosen = keep

    txt = build(src, chosen)
    open(OUT, "w", encoding="utf-8", newline="\n").write(txt)
    footprint = fixed_cost(src) + sum(route_cost(n) for n in chosen)
    print("路由条数: %d / %d" % (len(chosen), len(nets)))
    print("覆盖地址: %.3f%%" % (sum(n.num_addresses for n in chosen) / total_addr * 100))
    print("文件大小: %.0f KB" % (len(txt.encode()) / 1024))
    print("ovpn3 计费: %.0f KB%s" % (footprint / 1024,
                                     "（上限 %d KB）" % MAX_KB if MAX_KB else ""))
    print("凭据内嵌:", "<auth-user-pass>" in txt, "| route-nopull:", "route-nopull" in txt)


if __name__ == "__main__":
    main()
