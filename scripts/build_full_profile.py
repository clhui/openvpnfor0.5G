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
# 所以一条 `route 1.0.1.0 255.255.255.0 net_gateway` 要记 168 字节
# （整行文本 + 选项 64 + 4 个 token×16，指令名本身也算一个 token），
# 7456 条 = 1267KB —— 文件压到 73KB 也没用，解析时照样报
# ERR_INVALID_CONFIG: option_error: profile is too large（真机实测三轮）。
# 能塞下的上限约 1509 条（98.3%），比服务端 push 的 /20（1979 条 / 98.87%）还少。
# 结论：OpenVPN Connect 上别把路由写进配置，用 2.8KB 标准版走 push。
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
    """一条 route 的计费：整行文本字节 + 选项 64 + 4 个 token×16（指令名也算一个 token）"""
    return len(route_line(net)) + 1 + OPT_OVERHEAD + 4 * TERM_OVERHEAD


def profile_cost(text):
    """按 ovpn3 的算法核算整份配置：先 add_string(整段)，再每选项 64、每 token 16"""
    nopt = nterm = 0
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("<"):
            nopt += 1          # inline 块（PEM）整块算一个选项
            continue
        nopt += 1
        nterm += len(s.split())
    return len(text.encode()) + nopt * OPT_OVERHEAD + nterm * TERM_OVERHEAD


def fixed_cost(src):
    """源配置里除路由以外部分的计费"""
    return profile_cost("\n".join(src))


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
        # 1KB 余量：注释行与 build() 追加的指令也要计费，避免卡在上限边缘
        budget = MAX_KB * 1024 - fixed_cost(src) - 1024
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
    footprint = profile_cost(txt)
    print("路由条数: %d / %d" % (len(chosen), len(nets)))
    print("覆盖地址: %.3f%%" % (sum(n.num_addresses for n in chosen) / total_addr * 100))
    print("文件大小: %.0f KB" % (len(txt.encode()) / 1024))
    print("ovpn3 计费: %.1f KB = %d 字节%s" % (footprint / 1024, footprint,
                                              "（上限 %d KB）" % MAX_KB if MAX_KB else ""))
    if footprint > 262144:
        print("⚠ 超过 MAX_PROFILE_SIZE(262144)：OpenVPN Connect 会报 profile is too large")
    print("凭据内嵌:", "<auth-user-pass>" in txt, "| route-nopull:", "route-nopull" in txt)


if __name__ == "__main__":
    main()
