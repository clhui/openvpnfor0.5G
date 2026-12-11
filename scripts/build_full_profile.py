#!/usr/bin/env python3
# 构建「100% 完整清单」客户端配置：路由写进配置，服务端无需推送
# 用法: build_full_profile.py <源配置> [输出配置] [网段清单]
#   源配置    从面板 / openvpn-ce.sh 拿到的 .ovpn
#   输出配置  默认在源文件后面加 -100
#   网段清单  默认 /etc/openvpn/ce-cn-cidrs.txt（安装时落盘的那份）
import ipaddress
import sys

BASE = sys.argv[1] if len(sys.argv) > 1 else "client.ovpn"
OUT = (sys.argv[2] if len(sys.argv) > 2
       else BASE[:-5] + "-100.ovpn" if BASE.endswith(".ovpn") else BASE + "-100.ovpn")
LIST = sys.argv[3] if len(sys.argv) > 3 else "/etc/openvpn/ce-cn-cidrs.txt"

src = open(BASE, encoding="utf-8").read().splitlines()
idx = [n for n, l in enumerate(src) if l.strip() == "verb 3"][0]

routes = []
for line in open(LIST):
    line = line.strip()
    if "/" not in line:
        continue
    net = ipaddress.ip_network(line, strict=False)
    routes.append("route %s %s net_gateway" % (net.network_address, net.netmask))

extra = [
    "",
    "# ===== 100% 完整清单：" + str(len(routes)) + " 条国内网段直连 =====",
    "# 路由随配置下发，服务端只发 1 条 PUSH_REPLY，弱网也能握手成功",
    "route-nopull",
    "redirect-gateway def1 bypass-dhcp",
    "dhcp-option DNS 10.8.0.1",
    "dhcp-option DNS 10.8.0.1",
]

out = src[:idx + 1] + extra + routes + src[idx + 1:]
txt = "\n".join(out) + "\n"
open(OUT, "w", encoding="utf-8", newline="\n").write(txt)
print("路由条数:", len(routes))
print("文件大小: %.0f KB" % (len(txt.encode()) / 1024))
print("凭据内嵌:", "<auth-user-pass>" in txt, "| route-nopull:", "route-nopull" in txt)
