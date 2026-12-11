#!/usr/bin/env python3
# 构建「100% 完整清单」客户端配置：路由写进配置，服务端无需推送
#
# 用法: build_full_profile.py <源配置> [输出配置] [网段清单] [--max-kb=N]
#   源配置    从面板 / openvpn-ce.sh 拿到的 .ovpn
#   输出配置  默认在源文件后面加 -100
#   网段清单  默认 /etc/openvpn/ce-cn-cidrs.txt（安装时落盘的那份）
#   --max-kb  OpenVPN Connect（iOS/Android）对单个配置文件有 256KB 硬限制，
#             超出会直接报 "The file size exceeds the limit of 256 KB" 导入失败。
#             给了这个值就按体积预算裁剪：从最粗的网段开始保留，优先保住覆盖
#             地址最多的段，丢掉的是零碎的 /24（这些地址会走 VPN 而不是直连，
#             慢一点但通，覆盖率通常仍在 99.9% 以上）。
import ipaddress
import os
import sys

OVERHEAD = 3600          # 证书 PEM + 配置头，约 3.5KB，先扣掉
DEFAULT_MAX_KB = 0

args = [a for a in sys.argv[1:] if not a.startswith("--")]
opts = {a.split("=", 1)[0].lstrip("-"): a.split("=", 1)[1]
        for a in sys.argv[1:] if a.startswith("--") and "=" in a}

BASE = args[0] if len(args) > 0 else "client.ovpn"
OUT = (args[1] if len(args) > 1
       else BASE[:-5] + "-100.ovpn" if BASE.endswith(".ovpn") else BASE + "-100.ovpn")
LIST = args[2] if len(args) > 2 else "/etc/openvpn/ce-cn-cidrs.txt"
MAX_KB = int(opts.get("max-kb") or DEFAULT_MAX_KB)


def route_line(net):
    return "route %s %s net_gateway\n" % (net.network_address, net.netmask)


def build(nets):
    src = open(BASE, encoding="utf-8").read().splitlines()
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
    out = src[:idx + 1] + extra + [route_line(n).rstrip("\n") for n in nets] + src[idx + 1:]
    return "\n".join(out) + "\n"


def main():
    nets = []
    for line in open(LIST, encoding="utf-8"):
        line = line.strip()
        if "/" in line:
            nets.append(ipaddress.ip_network(line, strict=False))
    total_addr = sum(n.num_addresses for n in nets)

    # collapse_addresses 对这份清单没有效果（本身已是最小不重叠集合），
    # 留着是为了防止别的清单里存在可合并的相邻段
    nets = list(ipaddress.collapse_addresses(nets))

    chosen = nets
    if MAX_KB > 0:
        budget = MAX_KB * 1024 - OVERHEAD
        used, keep = 0, []
        for n in sorted(nets, key=lambda x: (x.prefixlen, int(x.network_address))):
            cost = len(route_line(n))
            if used + cost > budget:
                break
            used += cost
            keep.append(n)
        chosen = keep
        # 实际写出来再量一次，超了就继续往下裁，别让手机白导入一次
        while chosen and len(build(chosen).encode()) > MAX_KB * 1024:
            chosen = chosen[:-200]

    txt = build(chosen)
    open(OUT, "w", encoding="utf-8", newline="\n").write(txt)
    kept = sum(n.num_addresses for n in chosen) / total_addr * 100
    print("路由条数: %d / %d" % (len(chosen), len(nets)))
    print("覆盖地址: %.3f%%" % kept)
    print("文件大小: %.0f KB%s" % (len(txt.encode()) / 1024,
                                   "（上限 %d KB）" % MAX_KB if MAX_KB else ""))
    print("凭据内嵌:", "<auth-user-pass>" in txt, "| route-nopull:", "route-nopull" in txt)


if __name__ == "__main__":
    main()
