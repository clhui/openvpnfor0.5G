#!/usr/bin/env bash
#
# OpenVPN 社区版 一键部署脚本（无连接数限制）
#
# 用法:
#   sudo bash openvpn-ce.sh install --split china-direct  # 国内直连（推荐）
#   sudo bash openvpn-ce.sh install --split foreign        # 只代理国外常用站点
#   sudo bash openvpn-ce.sh install --clients alice,bob  # 安装并创建多个客户端
#   sudo bash openvpn-ce.sh install --port 1195          # 自定义端口
#   sudo bash openvpn-ce.sh add-client carol             # 后续新增客户端
#   sudo bash openvpn-ce.sh list                         # 查看已有客户端
#   sudo bash openvpn-ce.sh revoke alice                 # 吊销客户端
#
# 环境变量:
#   VPN_PORT      VPN 端口，默认 1194
#   VPN_PROTO     udp 或 tcp，默认 udp
#   VPN_DNS1/2    下发给客户端的 DNS，默认 1.1.1.1 / 8.8.8.8
#   VPN_PUBLIC_IP 客户端连接用的公网地址，默认自动探测
#   SPLIT_MODE    分流模式 all / china-direct / foreign，默认 china-direct
#
set -euo pipefail

VPN_PORT=${VPN_PORT:-1194}
VPN_PROTO=${VPN_PROTO:-udp}
VPN_NET="10.8.0.0"
VPN_NETMASK="255.255.255.0"
VPN_SUBNET="10.8.0.0/24"
VPN_DNS1=${VPN_DNS1:-1.1.1.1}
VPN_DNS2=${VPN_DNS2:-8.8.8.8}
VPN_PUBLIC_IP=${VPN_PUBLIC_IP:-}

# 分流模式:
#   all          全局代理，所有流量走 VPN（国内网站会变慢）
#   china-direct 默认，全部走 VPN，但中国大陆 IP 段直连（国内网站正常）
#   foreign      只把列出的国外网段送进 VPN，其余全部直连（配置最小）
SPLIT_MODE=${SPLIT_MODE:-china-direct}
# china-direct 模式下只保留前缀长度 ≤ 此值的国内网段。
# 这条路由是服务端 push 给客户端的，不写进 .ovpn，所以限制不在 256KB profile，
# 而在控制消息条数：下发的路由每 21 条拆成一条 PUSH_REPLY，跨境弱网逐条等 ACK。
# 21 = 2677 条 / 129 条消息 / 覆盖 99.27%，实测稳定；22 = 219 条消息，实测连不上。
# 20 是兜底档（95 条消息 / 98.87%）。设为 0 表示不裁剪（需桌面 C 客户端）。
ROUTE_MAX_PREFIX=${ROUTE_MAX_PREFIX:-21}

# 客户端认证方式:
#   off  仅证书认证（默认），配置文件谁拿到谁能连
#   on   证书 + 用户名密码，服务端校验，密码对了才放行
AUTH_MODE=${AUTH_MODE:-off}
# 新签发客户端证书的默认有效期（天）
CLIENT_DAYS=${CLIENT_DAYS:-365}
# 检测到 Access Server 时是否直接停掉它（--stop-as）。
# 默认 false：AS 可能是镜像预装的、也可能还在用，替用户做决定不合适。
STOP_AS=${STOP_AS:-false}
CN_CIDR_CACHE="/etc/openvpn/ce-cn-cidrs.txt"
# 面板（openvpn-panel.py）维护的自定义分流规则，格式每行: via <IP或CIDR> / direct <IP或CIDR>
EXTRA_ROUTES_FILE="/etc/openvpn/ce-extra-routes.conf"
# 安装时把内置国外网段落盘，供面板「规则命中测试」复用，避免两处维护
FOREIGN_CIDR_FILE="/etc/openvpn/ce-foreign-cidrs.txt"
CN_CIDR_URLS=(
  "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt"
  "https://ispip.clang.cn/all_cn.txt"
)

# foreign 模式使用的国外网段（可按需增删，格式 CIDR）
FOREIGN_CIDRS=(
  # Google / YouTube
  142.250.0.0/15 172.217.0.0/16 172.253.0.0/16 173.194.0.0/16
  216.58.192.0/19 216.239.32.0/19 74.125.0.0/16 64.233.160.0/19 66.102.0.0/20
  66.249.64.0/19 108.177.0.0/17 209.85.128.0/17 72.14.192.0/18
  # Google Cloud
  34.64.0.0/10 35.184.0.0/13 104.196.0.0/14 130.211.0.0/22
  # Cloudflare（OpenAI / ChatGPT / Claude / 大量站点都在后面）
  104.16.0.0/12 172.64.0.0/13 162.158.0.0/15 188.114.96.0/20 190.93.240.0/20
  197.234.240.0/22 198.41.128.0/17 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
  141.101.64.0/18 108.162.192.0/18 131.0.72.0/22 173.245.48.0/20
  # GitHub
  # Pages 段已含在「其它常用」的 185.199.0.0/16 里，不重复列
  140.82.112.0/20 143.55.64.0/20 192.30.252.0/22
  # Telegram
  91.108.0.0/16 149.154.160.0/20 91.105.192.0/23 185.76.151.0/24
  # X / Twitter
  104.244.42.0/24 199.16.156.0/22 199.59.148.0/22 192.229.133.0/24
  # Meta / Facebook / Instagram / WhatsApp
  31.13.24.0/21 31.13.64.0/18 157.240.0.0/16 179.60.192.0/22 185.60.216.0/22
  45.64.40.0/22 129.134.0.0/16 57.141.0.0/16
  # Wikipedia
  208.80.152.0/22 198.35.26.0/23 103.102.166.0/24
  # Netflix
  45.57.0.0/17 64.120.128.0/17 66.197.128.0/17 108.175.32.0/20 185.2.220.0/22
  185.9.188.0/22 192.173.64.0/18 198.38.96.0/19 198.45.48.0/20 23.246.0.0/18
  37.77.184.0/21
  # Amazon / AWS / CloudFront
  13.32.0.0/15 52.84.0.0/15 54.230.0.0/16 99.84.0.0/16 18.160.0.0/15
  143.204.0.0/16 205.251.192.0/19 176.32.96.0/19 3.160.0.0/14
  # Fastly（Reddit / PyPI / 大量站点）
  151.101.0.0/16 199.232.0.0/16 23.235.32.0/20
  # Discord / Twitch / Spotify
  66.22.196.0/22 52.223.0.0/17 185.42.204.0/22
  # Microsoft 全球（Bing / Office / Copilot）
  13.107.0.0/16 204.79.197.0/24
  # 其它常用
  212.58.244.0/22 146.75.0.0/16 185.199.0.0/16
  # Akamai（铺得比 Cloudflare 还广，大量海外站点与企业后台在它后面）
  23.32.0.0/11 2.16.0.0/13 104.64.0.0/10 184.24.0.0/13
  # Apple（App Store / iCloud 全球节点）
  17.0.0.0/8
  # Microsoft / Azure（Office、Teams、Copilot 的海外入口；20/8 已含 GitHub 那几个 /24）
  20.0.0.0/8 40.64.0.0/10
  # 自建站常用机房（DigitalOcean / Vultr / Linode）
  104.131.0.0/16 159.65.0.0/16 167.99.0.0/16 143.198.0.0/16 206.189.0.0/16
  45.32.0.0/15 108.61.0.0/16 149.28.0.0/16
  45.56.0.0/16 45.79.0.0/16 172.104.0.0/15 139.162.0.0/16
)

# 清单落盘后以文件为准：面板改过的境外网段不能被内置默认值盖回去。
# 文件不存在或读不出内容时才用上面的内置表。
load_foreign_cidrs_file() {
  [[ -s "$FOREIGN_CIDR_FILE" ]] || return 0
  # 文件首行标明来源：panel = 面板里改过，永远以它为准；
  # 其它（含老版本落盘的无标记副本）= 内置表的快照，升级后整体换成新的内置表，
  # 否则新补的缺口永远进不来。
  if [[ "$(head -n 1 "$FOREIGN_CIDR_FILE" 2>/dev/null)" != "# source=panel" ]]; then
    printf '%s\n' "# source=builtin" "${FOREIGN_CIDRS[@]}" > "$FOREIGN_CIDR_FILE" 2>/dev/null || true
    return 0
  fi
  local -a from_file=()
  local line
  while read -r line; do
    line="${line%%#*}"
    line="$(printf '%s' "$line" | tr -d '[:space:]')"
    [[ -z "$line" ]] && continue
    [[ "$line" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] || continue
    from_file+=("$line")
  done < "$FOREIGN_CIDR_FILE"
  if [[ ${#from_file[@]} -gt 0 ]]; then
    FOREIGN_CIDRS=("${from_file[@]}")
  fi
}
load_foreign_cidrs_file

EASYRSA_SRC="/usr/share/easy-rsa"
EASYRSA_DIR="/etc/openvpn/easy-rsa"
SERVER_DIR="/etc/openvpn/server"
LOG_DIR="/var/log/openvpn"
CLIENT_DIR="/root/openvpn-clients"
STATE_FILE="/etc/openvpn/ce-install.conf"
NAT_SCRIPT="/usr/local/sbin/openvpn-nat.sh"
NAT_UNIT="/etc/systemd/system/openvpn-nat.service"
AUTH_SCRIPT="/usr/local/sbin/openvpn-ce-auth.py"
USERS_FILE="/etc/openvpn/ce-users.conf"
# 免密客户端名单：一行一个证书 CN。列在这里的客户端不需要用户名密码，
# 只凭证书就能连（证书本身仍会校验，不是「谁都能连」）
NOPASS_FILE="/etc/openvpn/ce-nopass.conf"
# 明文密码库，只给「生成免登录配置」用；服务端校验永远走 ce-users.conf 的哈希
SECRETS_FILE="/etc/openvpn/ce-secrets.conf"
# 共享证书名单：列在这里的证书 CN 对应「一份配置多端共用」。
# 共用证书时，登录用户名不可能等于 CN，所以对名单里的 CN 放宽
# 「用户名 == CN」这条校验 —— 但账号密码本身仍逐个校验。
SHARED_FILE="/etc/openvpn/ce-shared.conf"
# 共享配置用的固定证书名，所有设备共用同一张证书
SHARED_CN="shared"
# 每账号并发上限：限制脚本 + 配置。脚本以 nobody 运行，所以这两个文件
# 是 0640 root:nogroup，而不是 0600 root
LIMIT_SCRIPT="/usr/local/sbin/openvpn-ce-limit.py"
LIMITS_FILE="/etc/openvpn/ce-limits.conf"
MGMT_PASS="/etc/openvpn/ce-mgmt.pass"
# 默认每账号允许同时在线的设备数，0 = 不限制
DEFAULT_MAX_CLIENTS=${DEFAULT_MAX_CLIENTS:-5}

# ---------------------------------------------------------------------------
log()  { printf '%s\n' "$*"; }
warn() { printf '⚠️  %s\n' "$*" >&2; }
die()  { printf '❌ %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
用法:
  openvpn-ce.sh install [选项]      安装服务端
  openvpn-ce.sh add-client <名称> [天数] [--nopass]   新增客户端（默认 365 天）
  openvpn-ce.sh shared [天数] [--nopass]  导出共享配置：一份 .ovpn 多台设备共用
                                   （自动开启 duplicate-cn；默认沿用当前认证方式）
  openvpn-ce.sh list                列出客户端（到期时间、免密/密码状态）
  openvpn-ce.sh renew <名称> [天数]  续期：重新签发证书并重新导出配置
  openvpn-ce.sh passwd <名称> <密码>  设置客户端连接密码
  openvpn-ce.sh passwd-del <名称>   清除客户端连接密码
  openvpn-ce.sh embed <名称> [密码] 把凭据写进配置：文件即登录，不再弹窗
                                   （省略密码就用已设过的那个）
  openvpn-ce.sh embed-off <名称>    从配置里移除凭据，恢复弹窗输入
  openvpn-ce.sh nopass <名称>       设为免密：服务端按证书放行，完全不要密码
  openvpn-ce.sh nopass-del <名称>   取消免密，恢复要求密码
  openvpn-ce.sh nopass-list         列出免密客户端
  openvpn-ce.sh limits              查看每账号并发上限与当前在线数
  openvpn-ce.sh limit <账号> <N>     设置某账号的并发上限（0 = 不限制）
  openvpn-ce.sh limit-del <账号>     该账号恢复使用默认上限
  openvpn-ce.sh limit-default <N>    默认并发上限（默认 5；超出踢最早的会话）
  openvpn-ce.sh auth on|off         开启/关闭用户名密码认证
  openvpn-ce.sh apply-routes        重新生成服务端分流路由并重启（不用重下配置）
  openvpn-ce.sh set-split <模式>     切换分流模型：all / china-direct / foreign
  openvpn-ce.sh revoke <名称>       吊销客户端
  openvpn-ce.sh status              查看服务状态
  openvpn-ce.sh diag                「连上了但没网」逐层体检（隧道 / 转发 / 解析）

install 选项:
  --clients a,b,c   安装时一并创建的客户端（逗号分隔）
  --port N          服务端口，默认 1194
  --proto udp|tcp   传输协议，默认 udp
  --ip ADDR         客户端连接用的公网地址（默认自动探测）
  --days N          新客户端证书有效期，默认 365 天
  --auth on|off     是否启用用户名密码认证，默认 off（仅证书）
  --split MODE      分流模式，默认 china-direct
                      all           全局代理（所有流量走 VPN）
                      china-direct  全部走 VPN，但国内 IP 段直连（推荐）
                      foreign       只代理国外常用站点，其余直连
  --route-prefix N  china-direct 下只保留前缀 ≤ N 的国内网段，默认 21
                    （2677 条 / 129 条控制消息 / 覆盖 99.3%，实测稳定；
                     /22 是 4489 条 / 219 条控制消息，弱网易握手超时）
  --route-full      不裁剪，保留全部国内网段（桌面端可用，iOS 会导入失败）
  --stop-as         检测到 Access Server 时停用并禁用（systemctl disable），
                    然后继续安装。会连带关掉 AS 上已有的连接，确认没在用再加
  -h, --help        显示帮助

环境变量:
  VPN_PORT / VPN_PROTO / VPN_DNS1 / VPN_DNS2 / VPN_PUBLIC_IP / SPLIT_MODE
  ROUTE_MAX_PREFIX / AUTH_MODE / CLIENT_DAYS
USAGE
}

require_root() {
  [[ ${EUID:-$(id -u)} -eq 0 ]] || die "需要使用 root 运行（已是 root 直接跑，否则用 su - 或 sudo）"
}

load_state() {
  if [[ -f "$STATE_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$STATE_FILE"
  fi
}

save_state() {
  mkdir -p "$(dirname "$STATE_FILE")"
  # VPN_DNS1/2 必须一起存：面板会把客户端 DNS 改成自己的 dnsmasq（10.8.0.1），
  # 不落盘的话重装一次就退回默认的 1.1.1.1 / 8.8.8.8，白名单与分流规则随之失效
  cat > "$STATE_FILE" <<EOF
VPN_PORT=${VPN_PORT}
VPN_PROTO=${VPN_PROTO}
VPN_PUBLIC_IP=${VPN_PUBLIC_IP}
SPLIT_MODE=${SPLIT_MODE}
ROUTE_MAX_PREFIX=${ROUTE_MAX_PREFIX}
AUTH_MODE=${AUTH_MODE}
CLIENT_DAYS=${CLIENT_DAYS}
VPN_DNS1=${VPN_DNS1}
VPN_DNS2=${VPN_DNS2}
DEFAULT_MAX_CLIENTS=${DEFAULT_MAX_CLIENTS}
EOF
  chmod 600 "$STATE_FILE"

  # 内置国外网段落盘，供面板做规则命中测试。
  # 只写一次：文件一旦存在就以面板维护的版本为准，重装/重启不能覆盖用户改过的清单。
  if [[ ${#FOREIGN_CIDRS[@]} -gt 0 && ! -s "$FOREIGN_CIDR_FILE" ]]; then
    printf '%s\n' "# source=builtin" "${FOREIGN_CIDRS[@]}" > "$FOREIGN_CIDR_FILE" 2>/dev/null || true
  fi
}

install_self() {
  local dst="/usr/local/sbin/openvpn-ce.sh"
  local src="${BASH_SOURCE[0]:-}"
  [[ -n "$src" && -f "$src" ]] || return 0
  src="$(cd "$(dirname "$src")" 2>/dev/null && pwd)/$(basename "$src")"
  [[ "$src" == "$dst" ]] && return 0
  if install -m 0755 "$src" "$dst" 2>/dev/null; then
    log "✅ 脚本已安装到 ${dst}（面板的「新建客户端」可直接调用）"
  fi
}

detect_public_ip() {
  if [[ -n "$VPN_PUBLIC_IP" ]]; then
    return 0
  fi
  local ip=""
  for svc in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    ip=$(curl -4 -fsS --connect-timeout 5 --max-time 8 "$svc" 2>/dev/null | tr -d '[:space:]' || true)
    if [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      VPN_PUBLIC_IP="$ip"
      return 0
    fi
  done
  return 1
}

port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -lntu 2>/dev/null | awk '{print $5}' | grep -qE ":${p}$"
  else
    netstat -lntu 2>/dev/null | awk '{print $4}' | grep -qE ":${p}$"
  fi
}

# ---------------------------------------------------------------------------
# 安装
# ---------------------------------------------------------------------------
install_packages() {
  log "正在安装 openvpn / easy-rsa ..."
  export DEBIAN_FRONTEND=noninteractive
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y openvpn easy-rsa curl >/dev/null 2>&1 \
      || die "openvpn 安装失败，请检查 apt 源"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y openvpn easy-rsa curl >/dev/null 2>&1 \
      || die "openvpn 安装失败，请检查 dnf 源"
  elif command -v yum >/dev/null 2>&1; then
    yum install -y openvpn easy-rsa curl >/dev/null 2>&1 \
      || die "openvpn 安装失败，请检查 yum 源"
  else
    die "未识别的包管理器，请手动安装 openvpn 与 easy-rsa"
  fi
  log "✅ 依赖安装完成"
}

init_pki() {
  if [[ -f "${EASYRSA_DIR}/pki/ca.crt" ]]; then
    log "检测到已有 PKI，跳过初始化（保留原 CA）"
    return 0
  fi

  log "正在初始化 PKI ..."
  [[ -d "$EASYRSA_SRC" ]] || die "未找到 ${EASYRSA_SRC}，easy-rsa 安装异常"

  mkdir -p "$(dirname "$EASYRSA_DIR")"
  rm -rf "$EASYRSA_DIR"
  cp -r "$EASYRSA_SRC" "$EASYRSA_DIR"
  cd "$EASYRSA_DIR"

  export EASYRSA_ALGO=ec
  export EASYRSA_CURVE=prime256v1
  export EASYRSA_BATCH=1

  ./easyrsa init-pki >/dev/null 2>&1
  ./easyrsa --req-cn="OpenVPN-CA-$(date +%Y%m%d)" build-ca nopass >/dev/null 2>&1 \
    || die "CA 生成失败"
  log "✅ CA 已生成"
}

build_server_cert() {
  cd "$EASYRSA_DIR"
  export EASYRSA_ALGO=ec EASYRSA_CURVE=prime256v1 EASYRSA_BATCH=1

  if [[ -f "pki/issued/server.crt" ]]; then
    log "服务端证书已存在，跳过"
  else
    log "正在签发服务端证书 ..."
    ./easyrsa build-server-full server nopass >/dev/null 2>&1 \
      || die "服务端证书签发失败"
  fi

  ./easyrsa gen-crl >/dev/null 2>&1 || true

  if [[ ! -f "pki/ta.key" ]]; then
    log "正在生成 tls-crypt 密钥 ..."
    openvpn --genkey secret pki/ta.key >/dev/null 2>&1 \
      || die "tls-crypt 密钥生成失败"
  fi
  log "✅ 服务端证书与 tls-crypt 密钥就绪"
}

write_auth_script() {
  # 认证脚本由 OpenVPN 直接调用，必须能独立运行（不依赖本脚本）
  cat > "$AUTH_SCRIPT" <<'PYEOF'
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OpenVPN auth-user-pass-verify 脚本

两种用法：
  openvpn-ce-auth.py <凭据文件>          OpenVPN 调用（via-file）
  openvpn-ce-auth.py set <用户> <密码>   设置/更新密码
  openvpn-ce-auth.py del <用户>          删除密码
  openvpn-ce-auth.py list                列出已设置密码的用户
  openvpn-ce-auth.py nopass <名称>       把该客户端加入免密名单
  openvpn-ce-auth.py nopass-del <名称>   移出免密名单
  openvpn-ce-auth.py nopass-list         列出免密客户端

免密名单按证书 CN 匹配。服务端配了 auth-user-pass-optional，所以不带
用户名密码的客户端也会调用本脚本——此时 username 为空，只能靠 CN 放行，
不在名单里的一律拒绝，等于没有绕过密码的口子。

密码用 PBKDF2-SHA256 存储，不落明文。
退出码 0 表示认证通过，非 0 表示拒绝。
"""
import base64
import hashlib
import hmac
import os
import secrets
import sys

USERS_FILE = "/etc/openvpn/ce-users.conf"
NOPASS_FILE = "/etc/openvpn/ce-nopass.conf"
# 共享证书名单。列在这里的 CN 是「一份配置多设备共用」的那张证书：
# 用户名不再要求等于 CN（否则所有设备只能填同一个用户名，没法分人管理），
# 但账号密码仍然逐个校验，所以谁连、什么时候连都能查，也能单独停某个账号。
SHARED_FILE = "/etc/openvpn/ce-shared.conf"
# 明文密码库：只给「生成免登录配置」用（服务端校验永远走哈希）。
# 0600 root，OpenVPN 以 nobody 运行时读不到也不需要读。
SECRETS_FILE = "/etc/openvpn/ce-secrets.conf"
ITERATIONS = 200000


def load_users():
    users = {}
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                name, sep, digest = line.partition(":")
                if sep and name.strip():
                    users[name.strip()] = digest.strip()
    except OSError:
        pass
    return users


def save_users(users):
    d = os.path.dirname(USERS_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = USERS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# 由 openvpn-ce 管理，格式：用户名:密码哈希\n")
        for name in sorted(users):
            f.write("%s:%s\n" % (name, users[name]))
    # OpenVPN 降权后是以 nobody/nogroup 身份调用本脚本的，
    # 所以文件要 0640 且属组为 VPN 运行组，否则读不到直接判失败
    os.chmod(tmp, 0o640)
    gid = _vpn_gid()
    if gid >= 0:
        try:
            os.chown(tmp, 0, gid)
        except OSError:
            pass
    os.replace(tmp, USERS_FILE)


def load_secrets():
    """读明文密码库，返回 {名称: 明文}"""
    out = {}
    try:
        with open(SECRETS_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line or line.startswith("#"):
                    continue
                name, sep, secret = line.partition(":")
                if sep and name.strip():
                    out[name.strip()] = secret
    except OSError:
        pass
    return out


def save_secrets(data):
    tmp = SECRETS_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("# 由 openvpn-ce 管理，格式：用户名:明文密码（仅 root 可读）\n")
        for name in sorted(data):
            f.write("%s:%s\n" % (name, data[name]))
    os.chmod(tmp, 0o600)
    os.replace(tmp, SECRETS_FILE)


def load_nopass():
    """免密名单，返回小写名字的集合"""
    names = set()
    try:
        with open(NOPASS_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    names.add(line.lower())
    except OSError:
        pass
    return names


def save_nopass(names):
    d = os.path.dirname(NOPASS_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = NOPASS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# 由 openvpn-ce 管理，一行一个免密客户端名称\n")
        for name in sorted(names):
            f.write("%s\n" % name)
    os.chmod(tmp, 0o640)
    gid = _vpn_gid()
    if gid >= 0:
        try:
            os.chown(tmp, 0, gid)
        except OSError:
            pass
    os.replace(tmp, NOPASS_FILE)


def load_shared():
    """共享证书名单，返回小写 CN 的集合"""
    names = set()
    try:
        with open(SHARED_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    names.add(line.lower())
    except OSError:
        pass
    return names


def save_shared(names):
    d = os.path.dirname(SHARED_FILE)
    if d:
        os.makedirs(d, exist_ok=True)
    tmp = SHARED_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# 由 openvpn-ce 管理，一行一个 CN：这些证书允许多人/多端共用\n")
        for name in sorted(names):
            f.write("%s\n" % name)
    os.chmod(tmp, 0o640)
    gid = _vpn_gid()
    if gid >= 0:
        try:
            os.chown(tmp, 0, gid)
        except OSError:
            pass
    os.replace(tmp, SHARED_FILE)


def _vpn_gid():
    try:
        import grp
    except ImportError:
        return -1
    for name in ("nogroup", "nobody"):
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            continue
    return -1


def make_hash(password):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        ITERATIONS,
        base64.b64encode(salt).decode(),
        base64.b64encode(dk).decode())


def check_hash(stored, password):
    try:
        algo, iters, salt_b64, want_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        want = base64.b64decode(want_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 salt, int(iters))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, want)


def lookup(users, user):
    if user in users:
        return users[user]
    for name, digest in users.items():
        if name.lower() == user.lower():
            return digest
    return None


def do_check(path):
    cn = (os.environ.get("common_name") or "").strip()

    # 免密名单里的客户端：证书已经通过校验了，直接放行。
    # 名单按 CN 匹配，不按用户填的名字，客户端改用户名也绕不过去。
    if cn and cn.lower() in load_nopass():
        return 0

    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return 1
    user = lines[0].strip() if len(lines) > 0 else ""
    password = lines[1] if len(lines) > 1 else ""

    # 没带密码又不在免密名单 → 拒绝。这里就是 auth-user-pass-optional
    # 不会变成绕过口子的关键：删掉配置里的 auth-user-pass 只会走到这条。
    if not user or not password:
        return 1

    # 用户名必须与证书 CN 一致，避免「拿 A 的证书 + B 的密码」拼着用。
    # 共享证书是例外：一张证书发给多台设备/多个人，用户名不可能都等于 CN，
    # 此时退回「账号密码本身必须有效」，各账号仍可单独停用。
    if cn and user.lower() != cn.lower():
        if cn.lower() not in load_shared():
            return 1

    stored = lookup(load_users(), user)
    if not stored:
        return 1
    return 0 if check_hash(stored, password) else 1


def main():
    args = sys.argv[1:]
    if not args:
        print("用法: openvpn-ce-auth.py <凭据文件> | set <用户> <密码> | del <用户> | list",
              file=sys.stderr)
        return 2
    cmd = args[0]
    if cmd == "set":
        if len(args) < 3:
            print("用法: set <用户> <密码>", file=sys.stderr)
            return 2
        users = load_users()
        users[args[1]] = make_hash(args[2])
        save_users(users)
        secrets_map = load_secrets()
        secrets_map[args[1]] = args[2]
        save_secrets(secrets_map)
        print("OK")
        return 0
    if cmd == "del":
        if len(args) < 2:
            print("用法: del <用户>", file=sys.stderr)
            return 2
        users = load_users()
        users.pop(args[1], None)
        save_users(users)
        secrets_map = load_secrets()
        if args[1] in secrets_map:
            secrets_map.pop(args[1], None)
            save_secrets(secrets_map)
        print("OK")
        return 0
    if cmd == "get":
        if len(args) < 2:
            print("用法: get <用户名>", file=sys.stderr)
            return 2
        val = load_secrets().get(args[1])
        if val is None:
            return 1
        print(val)
        return 0
    if cmd == "list":
        for name in sorted(load_users()):
            print(name)
        return 0
    if cmd == "nopass":
        if len(args) < 2:
            print("用法: nopass <名称>", file=sys.stderr)
            return 2
        names = load_nopass()
        names.add(args[1].lower())
        save_nopass(names)
        print("OK")
        return 0
    if cmd == "nopass-del":
        if len(args) < 2:
            print("用法: nopass-del <名称>", file=sys.stderr)
            return 2
        names = load_nopass()
        names.discard(args[1].lower())
        save_nopass(names)
        print("OK")
        return 0
    if cmd == "nopass-list":
        for name in sorted(load_nopass()):
            print(name)
        return 0
    if cmd == "shared":
        if len(args) < 2:
            print("用法: shared <名称>", file=sys.stderr)
            return 2
        names = load_shared()
        names.add(args[1].lower())
        save_shared(names)
        print("OK")
        return 0
    if cmd == "shared-del":
        if len(args) < 2:
            print("用法: shared-del <名称>", file=sys.stderr)
            return 2
        names = load_shared()
        names.discard(args[1].lower())
        save_shared(names)
        print("OK")
        return 0
    if cmd == "shared-list":
        for name in sorted(load_shared()):
            print(name)
        return 0
    return do_check(cmd)


if __name__ == "__main__":
    sys.exit(main())
PYEOF
  chmod 755 "$AUTH_SCRIPT"

  # 用户密码表：默认空文件。0640 + VPN 运行组，
  # 因为 OpenVPN 降权后以 nobody 身份执行本脚本
  if [[ ! -f "$USERS_FILE" ]]; then
    printf '# 由 openvpn-ce 管理，格式：用户名:密码哈希\n' > "$USERS_FILE"
  fi
  chgrp "$(vpn_group_name)" "$USERS_FILE" 2>/dev/null || true
  chmod 640 "$USERS_FILE"

  # 免密名单：同样是 0640 + VPN 运行组，否则 nobody 读不到名单，
  # 免密客户端会被当成「没密码」直接拒掉
  if [[ ! -f "$NOPASS_FILE" ]]; then
    printf '# 由 openvpn-ce 管理，一行一个免密客户端名称\n' > "$NOPASS_FILE"
  fi
  chgrp "$(vpn_group_name)" "$NOPASS_FILE" 2>/dev/null || true
  chmod 640 "$NOPASS_FILE"

  # 共享证书名单：同样 0640 + VPN 运行组
  if [[ ! -f "$SHARED_FILE" ]]; then
    printf '# 由 openvpn-ce 管理，一行一个允许「一份配置多端共用」的证书 CN\n' > "$SHARED_FILE"
  fi
  chgrp "$(vpn_group_name)" "$SHARED_FILE" 2>/dev/null || true
  chmod 640 "$SHARED_FILE"

  # 明文密码库：只用于生成免登录配置。0600 root，刻意不让 nogroup 读——
  # OpenVPN 校验密码只用哈希（ce-users.conf），不需要这份
  if [[ ! -f "$SECRETS_FILE" ]]; then
    printf '# 由 openvpn-ce 管理，格式：用户名:明文密码（仅 root 可读）\n' > "$SECRETS_FILE"
  fi
  chown root:root "$SECRETS_FILE" 2>/dev/null || true
  chmod 600 "$SECRETS_FILE"

  log "✅ 认证脚本就绪: ${AUTH_SCRIPT}"
}

write_limit_script() {
  cat > "$LIMIT_SCRIPT" <<'PYEOF'
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按账号限制并发连接数：超出上限时踢掉最早的会话。

由 OpenVPN 以 client-connect 脚本方式调用，运行身份是 nobody（服务端配了
`user nobody` / `group nogroup`），所以这里只读 0644/0640 的文件，不碰
root-only 的东西（例如 openvpn-status.log 是 0600）。

配置 /etc/openvpn/ce-limits.conf（0644 root:nogroup）：
    # 默认每账号上限，0 = 不限制
    default 5
    pc 2

计数与踢人都走管理接口（server.conf 里的 management + setenv
CE_LIMIT_MGMT_PORTS "7505 7506"），这样 UDP / TCP 两个实例的会话能一起算，
也不必等 status 文件刷新。

退出码始终为 0：限制是「踢旧的」，不是「拒绝新的」。真踢不动（管理口不可达）
就放行并记一条日志——宁可短暂超额，也不能把用户锁在门外。
"""

import os
import re
import socket
import sys
import time

LIMITS_FILE = "/etc/openvpn/ce-limits.conf"
PASS_FILE = "/etc/openvpn/ce-mgmt.pass"
DEFAULT_LIMIT = 5

END_RE = re.compile(rb"(?m)^END\r?$")


def log(msg):
    """stderr 会被 OpenVPN 原样写进 /var/log/openvpn/openvpn.log"""
    sys.stderr.write("[limit] %s\n" % msg)
    sys.stderr.flush()


def read_limits():
    default = DEFAULT_LIMIT
    overrides = {}
    try:
        with open(LIMITS_FILE, "r", encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 2:
                    continue
                try:
                    limit = int(parts[1])
                except ValueError:
                    continue
                if limit < 0:
                    limit = 0
                if parts[0].lower() == "default":
                    default = limit
                else:
                    overrides[parts[0].lower()] = limit
    except OSError:
        pass
    return default, overrides


def read_password():
    try:
        with open(PASS_FILE, "r", encoding="utf-8", errors="replace") as f:
            return f.readline().strip()
    except OSError:
        return ""


class Mgmt(object):
    """一条 management 连接，够用就好"""

    def __init__(self, port, password, timeout=2.0):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = b""
        self._wait(lambda b: b"ENTER PASSWORD:" in b or b">INFO:" in b, 0.8)
        if b"ENTER PASSWORD:" in self.buf:
            self.sock.sendall((password + "\n").encode())
            self._wait(lambda b: b"SUCCESS" in b or b"ERROR" in b, timeout)

    def _wait(self, pred, timeout=3.0):
        deadline = time.time() + timeout
        while not pred(self.buf) and time.time() < deadline:
            try:
                chunk = self.sock.recv(8192)
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            self.buf += chunk
        return self.buf

    def status(self):
        """返回 [(since, cid, cn, username, real)]；失败返回 None"""
        self.sock.sendall(b"status 3\n")
        self.buf = b""
        if not self._wait(lambda b: END_RE.search(b), 3.0) or not END_RE.search(self.buf):
            return None
        idx = {}
        rows = []
        for line in self.buf.decode("utf-8", "replace").splitlines():
            line = line.strip()
            # management 的 status 输出是 TAB 分隔（status 文件才是逗号）
            sep = "\t" if "\t" in line else ","
            fields = line.split(sep)
            if len(fields) >= 2 and fields[0] == "HEADER" and fields[1] == "CLIENT_LIST":
                # 行的第 0 列是 "CLIENT_LIST"，所以表头下标要整体 +1
                idx = {n: i + 1 for i, n in enumerate(fields[2:])}
                continue
            if not fields or fields[0] != "CLIENT_LIST":
                continue
            try:
                since = int(fields[idx["Connected Since (time_t)"]] or 0)
                rows.append((since, fields[idx["Client ID"]], fields[idx["Common Name"]],
                             fields[idx["Username"]] if "Username" in idx else "",
                             fields[idx["Real Address"]]))
            except (ValueError, KeyError, IndexError):
                continue
        return rows

    def kill(self, cid, cn):
        self.sock.sendall(("client-kill %s\n" % cid).encode())
        self.buf = b""
        out = self._wait(lambda b: b"SUCCESS" in b or b"ERROR" in b, 2.0)
        if b"SUCCESS" in out:
            return True
        # 老版本没有 client-kill，退回按 CN 踢（会连带同 CN 的其他会话，
        # 只有 client-kill 不被支持时才会走到这里）
        self.sock.sendall(("kill %s\n" % cn).encode())
        self.buf = b""
        out = self._wait(lambda b: b"SUCCESS" in b or b"ERROR" in b, 2.0)
        return b"SUCCESS" in out

    def close(self):
        try:
            self.sock.sendall(b"quit\n")
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def query_port(port, password):
    try:
        m = Mgmt(port, password)
    except (OSError, socket.timeout):
        return None
    try:
        return m.status()
    finally:
        m.close()


def kill_one(port, password, cid, cn):
    try:
        m = Mgmt(port, password)
    except (OSError, socket.timeout):
        return False
    try:
        return m.kill(cid, cn)
    finally:
        m.close()


def main():
    # 只处理 client-connect
    if os.environ.get("script_type", "client-connect") != "client-connect":
        return 0

    user = os.environ.get("username", "").strip()
    cn = os.environ.get("common_name", "").strip()
    key = user or cn
    if not key:
        return 0

    default, overrides = read_limits()
    limit = overrides.get(key.lower(), default)
    log("connect key=%s user=%s cn=%s ip=%s limit=%d"
        % (key, user or "-", cn or "-", os.environ.get("trusted_ip", "-"), limit))
    if limit <= 0:
        return 0

    raw_ports = os.environ.get("CE_LIMIT_MGMT_PORTS", "7505 7506")
    ports = [int(x) for x in raw_ports.split() if x.isdigit()]
    if not ports:
        return 0

    password = read_password()
    sessions = []
    reachable = 0
    for port in ports:
        rows = query_port(port, password)
        if rows is None:
            continue
        reachable += 1
        for since, cid, rcn, ruser, real in rows:
            if (ruser or rcn or "").lower() == key.lower():
                sessions.append((since, port, cid, rcn, real))

    if not reachable:
        log("key=%s limit=%d active=? 管理口不可达，本次放行" % (key, limit))
        return 0

    active = len(sessions)
    if active < limit:
        return 0

    need = active - limit + 1
    sessions.sort()
    killed = 0
    for since, port, cid, rcn, real in sessions[:need]:
        if kill_one(port, password, cid, rcn):
            killed += 1
            log("key=%s limit=%d active=%d action=kick cid=%s ip=%s since=%d"
                % (key, limit, active, cid, real, since))
    if killed:
        log("key=%s limit=%d active=%d 已踢掉最早 %d 条，放行新连接"
            % (key, limit, active, killed))
    else:
        log("key=%s limit=%d active=%d 踢人失败（管理口无响应），本次放行"
            % (key, limit, active))
    return 0


if __name__ == "__main__":
    sys.exit(main())
PYEOF
  chmod 755 "$LIMIT_SCRIPT"
}

ensure_limits_file() {
  mkdir -p "$(dirname "$LIMITS_FILE")"
  if [[ ! -f "$LIMITS_FILE" ]]; then
    cat > "$LIMITS_FILE" <<EOF
# 每个账号允许同时在线的设备数（0 = 不限制）
# 格式：<账号> <上限>；default 是没单独设置的账号使用的默认值
default ${DEFAULT_MAX_CLIENTS}
EOF
  fi
  chgrp "$(vpn_group_name)" "$LIMITS_FILE" 2>/dev/null || true
  chmod 640 "$LIMITS_FILE"
}

ensure_mgmt_pass() {
  if [[ ! -s "$MGMT_PASS" ]]; then
    ( umask 077; head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$MGMT_PASS" )
    printf '\n' >> "$MGMT_PASS"
  fi
  chgrp "$(vpn_group_name)" "$MGMT_PASS" 2>/dev/null || true
  chmod 640 "$MGMT_PASS"
}

limits_default() {
  awk '$1=="default"{v=$2} END{print v}' "$LIMITS_FILE" 2>/dev/null || true
}

# 给「不是本脚本生成」的配置（例如手工加的 server-tcp.conf）补上限制指令。
# 已经有的不重复写，返回后调用方自己决定是否重启。
ensure_limit_directives() {
  local conf="$1" port="$2"
  [[ -f "$conf" ]] || return 0
  grep -q '^script-security ' "$conf" || printf 'script-security 2\n' >> "$conf"
  # 同一账号多端在线是并发上限的前提，否则第二台会把第一台顶掉
  grep -q '^duplicate-cn' "$conf" || printf 'duplicate-cn\n' >> "$conf"
  grep -q '^client-connect ' "$conf" || printf 'client-connect %s\n' "$LIMIT_SCRIPT" >> "$conf"
  grep -q '^management ' "$conf" \
    || printf 'management 127.0.0.1 %s %s\n' "$port" "$MGMT_PASS" >> "$conf"
  grep -q '^setenv CE_LIMIT_MGMT_PORTS' "$conf" \
    || printf 'setenv CE_LIMIT_MGMT_PORTS "7505 7506"\n' >> "$conf"
}

# 重写 limits 文件：保留注释与其他账号，只替换目标账号那一行
limits_write() {
  local name="$1" value="$2" tmp="${LIMITS_FILE}.tmp"
  ensure_limits_file
  awk -v k="$name" -v v="$value" '
    BEGIN{done=0}
    /^[[:space:]]*#/ {print; next}
    NF<2 {print; next}
    tolower($1)==tolower(k) {if(!done){print $1, v; done=1}; next}
    {print}
    END{if(!done) print k, v}
  ' "$LIMITS_FILE" > "$tmp" && mv "$tmp" "$LIMITS_FILE"
  chgrp "$(vpn_group_name)" "$LIMITS_FILE" 2>/dev/null || true
  chmod 640 "$LIMITS_FILE"
}

limits_remove() {
  local name="$1" tmp="${LIMITS_FILE}.tmp"
  ensure_limits_file
  awk -v k="$name" '
    /^[[:space:]]*#/ {print; next}
    NF<2 {print; next}
    tolower($1)==tolower(k) {next}
    {print}
  ' "$LIMITS_FILE" > "$tmp" && mv "$tmp" "$LIMITS_FILE"
  chgrp "$(vpn_group_name)" "$LIMITS_FILE" 2>/dev/null || true
  chmod 640 "$LIMITS_FILE"
}

# 从两个 status 文件里按「用户名优先、否则 CN」统计在线数
limits_online() {
  local f
  for f in "${LOG_DIR}/openvpn-status.log" "${LOG_DIR}/openvpn-status-tcp.log"; do
    [[ -f "$f" ]] || continue
    awk -F, '/^CLIENT_LIST/ {k=($10!=""?$10:$2); if(k!="") c[tolower(k)]++} END{for(k in c) print k, c[k]}' "$f"
  done | awk '{c[$1]+=$2} END{for(k in c) print k, c[k]}'
}

cmd_limits() {
  ensure_limits_file
  local def tmp
  def="$(limits_default)"
  tmp="$(mktemp)"
  limits_online | awk '{print tolower($1), $2}' > "$tmp"
  log "每账号并发上限（默认 ${def:-未设置}，0 = 不限制）:"
  awk -v def="${def:-5}" -v onfile="$tmp" '
    BEGIN{while((getline line < onfile)>0){split(line,p," "); on[p[1]]=p[2]}}
    /^[[:space:]]*#/ {next}
    NF<2 {next}
    $1=="default" {next}
    {name=$1; lim=$2; printf "  %-16s 上限 %-4s 在线 %s\n", name, lim, (tolower(name) in on ? on[tolower(name)] : 0); seen[tolower(name)]=1}
    END{for (k in on) if (!(k in seen)) printf "  %-16s 上限 %-4s 在线 %s  (默认)\n", k, def, on[k]}
  ' "$LIMITS_FILE"
  rm -f "$tmp"
}

cmd_limit_default() {
  local n="${1:-}"
  [[ "$n" =~ ^[0-9]+$ ]] || die "默认上限必须是非负整数（0 = 不限制），收到: ${n:-<空>}"
  ensure_limits_file
  limits_write "default" "$n"
  DEFAULT_MAX_CLIENTS="$n"
  # 落盘到 install.conf，重装/面板读取时保持一致
  if [[ -f "$STATE_FILE" ]]; then
    if grep -q '^DEFAULT_MAX_CLIENTS=' "$STATE_FILE" 2>/dev/null; then
      sed -i "s/^DEFAULT_MAX_CLIENTS=.*/DEFAULT_MAX_CLIENTS=${n}/" "$STATE_FILE"
    else
      printf 'DEFAULT_MAX_CLIENTS=%s\n' "$n" >> "$STATE_FILE"
    fi
  fi
  log "✅ 默认并发上限已设为 ${n}（0 = 不限制），新连接立即生效，不用重启"
}

vpn_group_name() {
  if getent group nogroup >/dev/null 2>&1; then
    printf 'nogroup'
  else
    printf 'nobody'
  fi
}

write_server_conf() {
  mkdir -p "$SERVER_DIR" "$LOG_DIR"
  local conf="${SERVER_DIR}/server.conf"

  # 并发上限依赖的三件套：执行脚本、名单文件、管理接口密码
  write_limit_script
  ensure_limits_file
  ensure_mgmt_pass

  # RHEL 系没有 nogroup，用 nobody
  local vpn_group="nogroup"
  if ! getent group nogroup >/dev/null 2>&1; then
    vpn_group="nobody"
  fi

  # explicit-exit-notify 仅对 UDP 有效
  local exit_notify=""
  if [[ "$VPN_PROTO" == "udp" ]]; then
    exit_notify="explicit-exit-notify 1"
  fi

  if [[ -f "$conf" ]]; then
    cp -a "$conf" "${conf}.bak.$(date +%Y%m%d_%H%M%S)"
    log "已备份原配置"
  fi

  # foreign 模式下不能下发默认路由，否则「只代理国外」就失效了
  local gw_push=""
  if [[ "$SPLIT_MODE" != "foreign" ]]; then
    gw_push='push "redirect-gateway def1 bypass-dhcp"'
  fi

  # 证书之外再加一道用户名密码。
  #
  # 这里必须带 auth-user-pass-optional，否则不带凭据的客户端根本不会
  # 走到认证脚本，免密客户端就没法单独放行。之所以不怕它变成绕过口子：
  # 认证脚本先看证书 CN 是否在免密名单里，不在名单里且没给密码的一律
  # 拒绝（实测不带 auth-user-pass 时脚本仍会被调用，username 为空）。
  local auth_conf=""
  if [[ "$AUTH_MODE" == "on" ]]; then
    auth_conf="auth-user-pass-verify ${AUTH_SCRIPT} via-file
auth-user-pass-optional"
  fi

  # 分流路由由服务端下发，客户端配置只留证书
  local push_routes=""
  push_routes=$(render_push_routes) || true

  # 面板会把客户端 DNS 指向自己的 dnsmasq，此时 DNS1 == DNS2：
  # 重复下发没有意义，而且第二个 DNS 是绕过白名单 / 分流规则的常见口子
  local dns_push="push \"dhcp-option DNS ${VPN_DNS1}\""
  if [[ -n "${VPN_DNS2:-}" && "${VPN_DNS2}" != "${VPN_DNS1}" ]]; then
    dns_push+=$'\n'"push \"dhcp-option DNS ${VPN_DNS2}\""
  fi

  cat > "$conf" <<EOF
# OpenVPN 社区版服务端配置（由 openvpn-ce.sh 生成）
port ${VPN_PORT}
proto ${VPN_PROTO}
dev tun
topology subnet

ca   ${EASYRSA_DIR}/pki/ca.crt
cert ${EASYRSA_DIR}/pki/issued/server.crt
key  ${EASYRSA_DIR}/pki/private/server.key
dh   none
crl-verify ${EASYRSA_DIR}/pki/crl.pem
tls-crypt ${EASYRSA_DIR}/pki/ta.key
script-security 2
# 管理接口只监听 127.0.0.1：并发限制脚本靠它统计在线会话、踢掉最早的连接
management 127.0.0.1 7505 ${MGMT_PASS}
setenv CE_LIMIT_MGMT_PORTS "7505 7506"
# 每账号并发上限（默认 5，见 /etc/openvpn/ce-limits.conf；0 = 不限制）
client-connect ${LIMIT_SCRIPT}
${auth_conf}

server ${VPN_NET} ${VPN_NETMASK}
# 允许同一张客户端证书多端同时在线。默认 OpenVPN 只认一个 CN 的一条连接，
# 新连接进来会把旧连接踢掉 —— 共用一份配置（手机 + 电脑 + 平板）必然撞上这条，
# 表现就是「一台连上，另一台把它顶下线」。各设备仍会分到不同的 tun IP。
duplicate-cn
ifconfig-pool-persist ${SERVER_DIR}/ipp.txt

${gw_push}
${dns_push}
${push_routes}

keepalive 10 120
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
data-ciphers-fallback AES-256-GCM
tls-version-min 1.2
auth SHA256

# 显式写死 mssfix。2.6 的默认值是 1492，遇到 PPPoE / 移动网络这类
# 实际 MTU 更小的链路，小包（ping、握手）通、大包（TLS、图片）被丢，
# 表现就是「能连上、网页一直转圈」。1450 是兼容性最好的保守值。
mssfix 1450

user nobody
group ${vpn_group}
persist-key
persist-tun

# 每 10 秒刷新一次（默认 60 秒），否则面板「在线连接」要等一分钟才准
status ${LOG_DIR}/openvpn-status.log 10
log-append ${LOG_DIR}/openvpn.log
verb 3
${exit_notify}
EOF
  chmod 600 "$conf"
  log "✅ 服务端配置已写入 ${conf}"
}

enable_forwarding() {
  printf 'net.ipv4.ip_forward=1\n' > /etc/sysctl.d/99-openvpn-forward.conf
  sysctl -p /etc/sysctl.d/99-openvpn-forward.conf >/dev/null 2>&1 || true
  if [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != "1" ]]; then
    die "IP 转发没能打开（net.ipv4.ip_forward != 1）。没有它客户端能连上但上不了网"
  fi
  log "✅ 已开启 IP 转发"
}

# iptables 不是所有镜像都自带：Debian 12 / Ubuntu 24 的精简镜像里可能没有，
# 而 setup_nat 的脚本在缺命令时会静默失败 —— 表现就是「能连上，但没网」。
ensure_iptables() {
  command -v iptables >/dev/null 2>&1 && return 0
  log "未检测到 iptables，正在安装 ..."
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y iptables >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y iptables >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y iptables >/dev/null 2>&1 || true
  fi
  command -v iptables >/dev/null 2>&1 \
    || die "iptables 不可用，无法配置 NAT（客户端会「能连上但没网」）。请先装 iptables 再重跑"
}

detect_default_iface() {
  local iface=""
  iface=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')
  [[ -n "$iface" ]] || iface=$(ip route 2>/dev/null | awk '/^default/ {print $5; exit}')
  printf '%s\n' "${iface:-eth0}"
}

setup_nat() {
  local iface
  ensure_iptables
  iface=$(detect_default_iface)
  log "正在配置 NAT（出口网卡 ${iface}）..."

  cat > "$NAT_SCRIPT" <<EOF
#!/usr/bin/env bash
# 由 openvpn-ce.sh 生成，用于开机恢复 NAT 规则
set -u
IFACE="${iface}"
SUBNET="${VPN_SUBNET}"
# 缺 iptables 时不要静默成功，否则表现成「VPN 连上了但没网」，极难查
command -v iptables >/dev/null 2>&1 || { echo "iptables 不存在" >&2; exit 1; }
iptables -t nat -C POSTROUTING -s "\$SUBNET" -o "\$IFACE" -j MASQUERADE 2>/dev/null \\
  || iptables -t nat -A POSTROUTING -s "\$SUBNET" -o "\$IFACE" -j MASQUERADE || exit 1
iptables -C FORWARD -i tun0 -j ACCEPT 2>/dev/null \\
  || iptables -A FORWARD -i tun0 -j ACCEPT || exit 1
iptables -C FORWARD -o tun0 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \\
  || iptables -A FORWARD -o tun0 -m state --state RELATED,ESTABLISHED -j ACCEPT || exit 1
exit 0
EOF
  chmod +x "$NAT_SCRIPT"
  if ! "$NAT_SCRIPT"; then
    die "NAT 规则写入失败（出口网卡 ${iface}）。请手工检查: iptables -t nat -L POSTROUTING -n"
  fi

  # 写完立刻回读一次：规则「以为写进去了」和「真的在表里」是两件事
  if ! iptables -t nat -C POSTROUTING -s "$VPN_SUBNET" -o "$iface" -j MASQUERADE 2>/dev/null; then
    die "NAT 规则没生效（出口网卡 ${iface}）。客户端会「能连上但没网」。
  手工排查: ip -4 route show default; iptables -t nat -L POSTROUTING -n -v"
  fi

  cat > "$NAT_UNIT" <<EOF
[Unit]
Description=OpenVPN NAT rules
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${NAT_SCRIPT}

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable openvpn-nat.service >/dev/null 2>&1 || true
  log "✅ NAT 规则已生效并设为开机自动恢复"
}

open_firewall() {
  local handled=false
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw allow "${VPN_PORT}/${VPN_PROTO}" >/dev/null 2>&1 || true
    handled=true
  fi
  if systemctl is-active --quiet firewalld 2>/dev/null; then
    firewall-cmd --permanent --add-port="${VPN_PORT}/${VPN_PROTO}" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    handled=true
  fi
  if [[ "$handled" == true ]]; then
    log "✅ 防火墙已放行 ${VPN_PORT}/${VPN_PROTO}"
  else
    log "未检测到活动防火墙，跳过放行（不会关闭任何防火墙）"
  fi
}

start_service() {
  systemctl enable openvpn-server@server.service >/dev/null 2>&1 || true
  if systemctl restart openvpn-server@server.service 2>/dev/null; then
    sleep 2
    if systemctl is-active --quiet openvpn-server@server.service; then
      log "✅ openvpn-server@server 已启动"
    else
      warn "服务未能正常启动，请查看: journalctl -u openvpn-server@server -n 50"
      return 1
    fi
  else
    warn "服务启动失败，请查看: journalctl -u openvpn-server@server -n 50"
    return 1
  fi
}

# ---------------------------------------------------------------------------
# 分流：生成客户端路由
# ---------------------------------------------------------------------------
prefix_to_mask() {
  awk -v p="$1" 'BEGIN{
    o = ""
    for (i = 0; i < 4; i++) {
      if (p >= 8 * (i + 1))      v = 255
      else if (p <= 8 * i)       v = 0
      else                       v = int(256 - 2 ^ (8 - (p - 8 * i)))
      o = o (i ? "." : "") v
    }
    print o
  }'
}

fetch_cn_cidrs() {
  local out="$CN_CIDR_CACHE" url
  if [[ -s "$out" ]] && grep -qE '^[0-9.]+/[0-9]+' "$out" 2>/dev/null; then
    printf '%s\n' "$out"
    return 0
  fi
  for url in "${CN_CIDR_URLS[@]}"; do
    if curl -fsSL --retry 2 --connect-timeout 10 --max-time 90 -o "${out}.tmp" "$url" 2>/dev/null \
       && grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' "${out}.tmp" 2>/dev/null; then
      mv "${out}.tmp" "$out"
      printf '%s\n' "$out"
      return 0
    fi
  done
  rm -f "${out}.tmp" 2>/dev/null || true
  return 1
}

# 把分流规则渲染成服务端的 push 指令，写到 stdout
#
# 为什么不写进 .ovpn：1979 条 route 会让配置文件到 86KB，OpenVPN Connect
# 导入时报 ERR_INVALID_CONFIG: option_error: profile is too large。
# 改成服务端 push 后 .ovpn 只剩证书（约 7KB），任何客户端都能导入；
# 改分流规则也只需要重启服务端，不用让所有人重新下载配置。
render_push_routes() {
  case "$SPLIT_MODE" in
    all)
      : # 服务端已下发 redirect-gateway，不需要额外路由
      ;;
    china-direct)
      local list cnt
      if ! list=$(fetch_cn_cidrs); then
        warn "未能获取国内 IP 段清单，本次为全局代理（国内网站会变慢）"
        return 0
      fi
      cnt=$(grep -cE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' "$list" 2>/dev/null || echo 0)
      if [[ "$ROUTE_MAX_PREFIX" -gt 0 ]]; then
        printf '  分流: 国内大段（/%s 及以内）直连，其余走 VPN；完整清单 %s 段\n' \
          "$ROUTE_MAX_PREFIX" "$cnt" >&2
      else
        printf '  分流: 国内 %s 个 IP 段直连，其余走 VPN\n' "$cnt" >&2
      fi
      awk -v MAXP="$ROUTE_MAX_PREFIX" -F/ '
        function m(p,  i, v, o) {
          o = ""
          for (i = 0; i < 4; i++) {
            if (p >= 8 * (i + 1)) v = 255
            else if (p <= 8 * i)  v = 0
            else                  v = int(256 - 2 ^ (8 - (p - 8 * i)))
            o = o (i ? "." : "") v
          }
          return o
        }
        /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\/[0-9]+$/ {
          p = $2 + 0
          if (MAXP > 0 && p > MAXP) { skip++; next }
          kept++
          printf "push \"route %s %s net_gateway\"\n", $1, m(p)
        }
        END {
          if (skip > 0)
            printf "（已省略 %d 条细碎网段，其流量走 VPN，仅影响速度不影响可用性）\n", skip > "/dev/stderr"
        }' "$list"
      ;;
    foreign)
      local c
      for c in "${FOREIGN_CIDRS[@]}"; do
        printf 'push "route %s %s vpn_gateway"\n' "${c%/*}" "$(prefix_to_mask "${c#*/}")"
      done
      # DNS 必须走隧道，否则国外域名会被本地 DNS 污染，解析到假 IP
      printf 'push "route %s 255.255.255.255 vpn_gateway"\n' "$VPN_DNS1"
      printf 'push "route %s 255.255.255.255 vpn_gateway"\n' "$VPN_DNS2"
      ;;
  esac

  render_extra_routes
}

# 读取面板维护的自定义规则（via / direct），同样渲染成 push 指令
render_extra_routes() {
  [[ -f "$EXTRA_ROUTES_FILE" ]] || return 0

  local tag target net mask pfx
  local lines=()
  while read -r tag target _; do
    [[ -z "${tag:-}" || "$tag" == \#* || -z "${target:-}" ]] && continue
    case "$target" in
      */*) net="${target%/*}"; pfx="${target#*/}"; mask=$(prefix_to_mask "$pfx") ;;
      *)   net="$target"; mask="255.255.255.255" ;;
    esac
    case "$tag" in
      via)    lines+=("push \"route ${net} ${mask} vpn_gateway\"") ;;
      direct) lines+=("push \"route ${net} ${mask} net_gateway\"") ;;
    esac
  done < "$EXTRA_ROUTES_FILE"

  if [[ ${#lines[@]} -gt 0 ]]; then
    printf '%s\n' "${lines[@]}"
    printf '  自定义规则: %s 条（面板维护）\n' "${#lines[@]}" >&2
  fi
}

# ---------------------------------------------------------------------------
# 客户端
# ---------------------------------------------------------------------------
build_client() {
  local name="$1"
  local days="${2:-$CLIENT_DAYS}"
  local embed_pass=""
  [[ "$name" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die "客户端名称只能包含字母数字下划线短横线，且不超过 32 字符"
  [[ "$days" =~ ^[0-9]+$ ]] && [[ "$days" -ge 1 && "$days" -le 3650 ]] \
    || die "有效期必须是 1-3650 天，收到: ${days}"

  local pki="${EASYRSA_DIR}/pki"
  [[ -f "${pki}/ca.crt" ]] || die "PKI 不存在，请先执行 install"

  if [[ -f "${pki}/issued/${name}.crt" ]]; then
    log "客户端 ${name} 已存在，直接重新导出配置"
    log "  （想改有效期请用: $0 renew ${name} <天数>）"
  else
    log "正在签发客户端证书: ${name}（有效期 ${days} 天）"
    cd "$EASYRSA_DIR"
    export EASYRSA_ALGO=ec EASYRSA_CURVE=prime256v1 EASYRSA_BATCH=1
    # 曾经吊销过的同名客户端会留下 CSR 和旧私钥，不清掉会报
    # 「Request file already exists」/「Key file already exists」
    rm -f "pki/reqs/${name}.req" "pki/private/${name}.key"
    local build_out
    if ! build_out=$(./easyrsa --days="$days" build-client-full "$name" nopass 2>&1); then
      printf '%s\n' "$build_out" | tail -6 >&2
      die "客户端证书签发失败"
    fi
  fi

  # 开了密码认证、且这个客户端不在免密名单里，配置里才需要凭据。
  # 免密客户端不能带这行，否则客户端会弹窗要密码，白白多一步。
  #
  # 第三个参数控制「把凭据写进配置」（免登录）：
  #   不传   沿用旧配置里已有的密码（重新导出时不丢）
  #   -      强制不写，回到弹窗输入
  #   <密码> 用这个密码写进 <auth-user-pass> 块
  local auth_line="" auth_desc="仅证书"
  if [[ "$AUTH_MODE" == "on" ]]; then
    if is_nopass "$name"; then
      auth_desc="免密（仅证书）"
    else
      if [[ "${3-}" == "-" ]]; then
        embed_pass=""
      elif [[ -z "${3-}" ]]; then
        embed_pass=$(read_embedded_password "$name")
      else
        embed_pass="$3"
      fi
      if [[ -n "$embed_pass" ]]; then
        # 用户名固定用客户端名：服务端要求用户名与证书 CN 一致
        auth_line=$(printf '<auth-user-pass>\n%s\n%s\n</auth-user-pass>' \
                    "$name" "$embed_pass")
        auth_desc="凭据已写入配置（免登录）"
      else
        auth_line="auth-user-pass"
        auth_desc="用户名密码"
      fi
    fi
  fi

  mkdir -p "$CLIENT_DIR"
  local out="${CLIENT_DIR}/${name}.ovpn"
  local not_after
  not_after=$(cert_end_date "${pki}/issued/${name}.crt")

  {
    cat <<EOF
# OpenVPN 客户端配置 - ${name}
# 生成时间: $(date '+%Y-%m-%d %H:%M:%S')
# 证书到期: ${not_after:-未知}
# 认证方式: ${auth_desc}
# 分流路由由服务端下发，这里只放证书，配置文件约 3KB
client
dev tun
proto ${VPN_PROTO}
remote ${VPN_PUBLIC_IP} ${VPN_PORT}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
${auth_line}
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verb 3

EOF
    echo "<ca>"
    cat "${pki}/ca.crt"
    echo "</ca>"
    echo ""
    echo "<cert>"
    sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "${pki}/issued/${name}.crt"
    echo "</cert>"
    echo ""
    echo "<key>"
    cat "${pki}/private/${name}.key"
    echo "</key>"
    echo ""
    echo "<tls-crypt>"
    cat "${pki}/ta.key"
    echo "</tls-crypt>"
  } > "$out"

  chmod 600 "$out"
  log "✅ 客户端配置已生成: ${out}"
}

# ---------------------------------------------------------------------------
# 共享配置：一次导出，多台设备共用
# ---------------------------------------------------------------------------
# 为什么不能直接复制某个客户端的 .ovpn 给第二台设备用：服务端默认只允许
# 一个 CN 一条连接，第二台连上会把第一台踢下线。duplicate-cn 关掉这个限制，
# 之后同一张证书的多条连接各自分到一个 tun IP，互不干扰。
ensure_duplicate_cn() {
  local conf="${SERVER_DIR}/server.conf"
  [[ -f "$conf" ]] || return 1
  grep -qE '^[[:space:]]*duplicate-cn([[:space:]]|$)' "$conf" && return 1
  if grep -qE '^server[[:space:]]' "$conf"; then
    awk '{print} /^server[[:space:]]/ && !done {print "duplicate-cn"; done=1}' \
      "$conf" > "${conf}.new" && mv "${conf}.new" "$conf"
  else
    printf '\nduplicate-cn\n' >> "$conf"
  fi
  chmod 600 "$conf"
  return 0
}

cmd_shared() {
  local days="$CLIENT_DAYS" nopass=0 a
  for a in "$@"; do
    case "$a" in
      --nopass) nopass=1 ;;
      --days=*) days="${a#--days=}" ;;
      ""|*[!0-9]*) ;;
      *) days="$a" ;;
    esac
  done
  [[ "$days" =~ ^[0-9]+$ && "$days" -ge 1 && "$days" -le 3650 ]] \
    || die "有效期必须是 1-3650 天，收到: ${days}"
  [[ -f "$AUTH_SCRIPT" ]] || write_auth_script
  # 老版本安装的认证脚本没有 shared 子命令，直接调用必然失败；
  # 用功能标记判断，缺了就现场重写一份
  if ! grep -q 'shared-list' "$AUTH_SCRIPT" 2>/dev/null; then
    log "认证脚本是旧版本，正在更新 ..."
    write_auth_script
  fi

  local changed=0
  if ensure_duplicate_cn; then changed=1; fi

  if [[ "$nopass" == 1 ]]; then
    python3 "$AUTH_SCRIPT" nopass "$SHARED_CN" >/dev/null || die "写入免密名单失败"
  else
    # 之前用过 --nopass 的要清掉，否则改回密码模式后仍会被免密放行
    python3 "$AUTH_SCRIPT" nopass-del "$SHARED_CN" >/dev/null 2>&1 || true
  fi

  if [[ "$AUTH_MODE" == "on" && "$nopass" != 1 ]]; then
    # 共用证书时用户名不可能等于 CN，必须登记后才能通过那条校验
    python3 "$AUTH_SCRIPT" shared "$SHARED_CN" >/dev/null || die "写入共享证书名单失败"
  fi

  build_client "$SHARED_CN" "$days"

  # 除了「刚写入」，还要覆盖「上次写进去了但没来得及重启」的情况：
  # 配置比服务启动时间新，说明 duplicate-cn 还没生效
  local need_restart=0
  if [[ "$changed" == 1 ]]; then need_restart=1; fi
  local conf_ts svc_ts
  conf_ts=$(stat -c %Y "${SERVER_DIR}/server.conf" 2>/dev/null || echo 0)
  svc_ts=$(systemctl show -p ActiveEnterTimestampValue --value \
             openvpn-server@server.service 2>/dev/null)
  [[ -n "$svc_ts" ]] && svc_ts=$(date -d "$svc_ts" +%s 2>/dev/null || echo 0) || svc_ts=0
  [[ "${conf_ts:-0}" -gt "${svc_ts:-0}" ]] && need_restart=1

  if [[ "$need_restart" == 1 ]]; then
    if systemctl restart openvpn-server@server.service >/dev/null 2>&1; then
      log "✅ 已开启 duplicate-cn 并重启服务（同一证书可多端同时在线）"
    else
      warn "duplicate-cn 已写入，但服务重启失败：systemctl restart openvpn-server@server"
    fi
  fi

  log ""
  log "共享配置：${CLIENT_DIR}/${SHARED_CN}.ovpn"
  if [[ "$AUTH_MODE" == "on" && "$nopass" != 1 ]]; then
    log "  用法：这一个文件装到所有设备；连接时用户名密码填自己的账号"
    log "        （面板上设过密码的任意账号都行，用户名不必等于证书名）"
    log "  停用某人：openvpn-ce.sh passwd-del <用户名>"
    log "  全部换掉：openvpn-ce.sh revoke ${SHARED_CN}（所有设备同时失效）"
  else
    log "  用法：这一个文件装到所有设备，导入即可连，不用账号密码"
    log "  ⚠️  文件本身就是通行证，谁拿到都能连。泄露后执行"
    log "      openvpn-ce.sh revoke ${SHARED_CN} 让全部设备一起失效。"
  fi
}

cert_end_date() {
  local crt="$1" raw d
  [[ -f "$crt" ]] || return 0
  raw=$(openssl x509 -in "$crt" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
  [[ -n "$raw" ]] || return 0
  if d=$(date -d "$raw" '+%Y-%m-%d' 2>/dev/null); then
    printf '%s' "$d"
  else
    printf '%s' "$raw"
  fi
}

cert_days_left() {
  local crt="$1" raw end now
  [[ -f "$crt" ]] || return 0
  raw=$(openssl x509 -in "$crt" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
  [[ -n "$raw" ]] || return 0
  end=$(date -d "$raw" +%s 2>/dev/null) || return 0
  now=$(date +%s)
  printf '%s' $(( (end - now) / 86400 ))
}

list_clients() {
  local pki="${EASYRSA_DIR}/pki"
  local dir="${pki}/issued"
  if [[ ! -d "$dir" ]]; then
    log "尚未初始化 PKI"
    return 0
  fi
  local found=false
  printf '  %-18s %-8s %-12s %-6s %s\n' "名称" "状态" "到期" "剩余" "认证"
  while IFS= read -r f; do
    local n
    n=$(basename "$f" .crt)
    [[ "$n" == "server" ]] && continue

    # 用 CRL 校验判断是否已被吊销
    local status="有效"
    if [[ -f "${pki}/crl.pem" ]]; then
      if ! openssl verify -crl_check -CAfile "${pki}/ca.crt" -CRLfile "${pki}/crl.pem" "$f" >/dev/null 2>&1; then
        status="已吊销"
      fi
    fi

    local left
    left=$(cert_days_left "$f")
    local left_txt="—"
    [[ -n "$left" ]] && left_txt="${left}天"

    local has_pw="未设置"
    if is_nopass "$n"; then
      has_pw="免密"
    elif is_embedded "$n"; then
      has_pw="免登录"
    elif [[ -f "$USERS_FILE" ]] && grep -qiE "^${n}:" "$USERS_FILE"; then
      has_pw="已设置"
    fi

    printf '  %-18s %-8s %-12s %-6s %s\n' \
      "$n" "$status" "$(cert_end_date "$f")" "$left_txt" "$has_pw"
    found=true
  done < <(find "$dir" -maxdepth 1 -name '*.crt' 2>/dev/null | sort)
  [[ "$found" == true ]] || log "  （暂无客户端）"
}

renew_client() {
  local name="$1"
  local days="${2:-$CLIENT_DAYS}"
  local pki="${EASYRSA_DIR}/pki"
  [[ -f "${pki}/issued/${name}.crt" ]] || die "客户端 ${name} 不存在"
  [[ "$days" =~ ^[0-9]+$ ]] && [[ "$days" -ge 1 && "$days" -le 3650 ]] \
    || die "有效期必须是 1-3650 天，收到: ${days}"

  log "正在重新签发 ${name}（有效期 ${days} 天）..."
  cd "$EASYRSA_DIR"
  export EASYRSA_BATCH=1 EASYRSA_ALGO=ec EASYRSA_CURVE=prime256v1
  # 同名证书不能直接覆盖：先吊销旧证书把 issued 下的文件挪走，再签发新的
  ./easyrsa --batch revoke "$name" >/dev/null 2>&1 || die "旧证书吊销失败"
  # revoke 只挪走 issued/ 下的证书，reqs/ 和 private/ 会留着，
  # 同名重签会被这两个文件挡住
  rm -f "${pki}/reqs/${name}.req" "${pki}/issued/${name}.crt" "${pki}/private/${name}.key"
  ./easyrsa gen-crl >/dev/null 2>&1 || true
  local build_out
  if ! build_out=$(./easyrsa --days="$days" build-client-full "$name" nopass 2>&1); then
    printf '%s\n' "$build_out" | tail -6 >&2
    die "重新签发失败"
  fi

  build_client "$name" "$days" >/dev/null
  log "✅ ${name} 已续期到 $(cert_end_date "${pki}/issued/${name}.crt")"
  log "   新配置: ${CLIENT_DIR}/${name}.ovpn（旧配置已失效，需要重新下载）"
}

set_client_password() {
  local name="$1" pass="$2"
  command -v python3 >/dev/null 2>&1 || die "需要 python3 才能设置密码"
  [[ -n "$pass" ]] || die "密码不能为空"
  [[ ${#pass} -ge 6 ]] || die "密码至少 6 位"
  [[ -f "$AUTH_SCRIPT" ]] || write_auth_script
  chmod 755 "$AUTH_SCRIPT" 2>/dev/null || true
  python3 "$AUTH_SCRIPT" set "$name" "$pass" >/dev/null || die "写入密码失败"
  log "✅ 已设置 ${name} 的连接密码"
  log "   客户端连接时用户名填: ${name}"
  if [[ "$AUTH_MODE" != "on" ]]; then
    warn "当前密码认证未开启，这个密码暂时不生效。执行: $0 auth on"
  fi
  if is_embedded "$name"; then
    warn "${name}.ovpn 里还写着旧密码，改完就连不上了"
    warn "   要同步更新: $0 embed ${name} <新密码>；不想写死就用: $0 embed-off ${name}"
  fi
}

clear_client_password() {
  local name="$1"
  [[ -f "$AUTH_SCRIPT" ]] || die "认证脚本不存在"
  python3 "$AUTH_SCRIPT" del "$name" >/dev/null || die "删除密码失败"
  log "✅ 已清除 ${name} 的连接密码"
}

# 把密码写进配置文件（免登录）：服务端照旧校验，但客户端不用输
#
# 和「免密」的区别：免密是服务端按证书 CN 放行、完全不看密码；
# 这里是凭据照常校验，只是预先写进 .ovpn。改密码后旧文件立刻失效。
embed_client_password() {
  local name="$1" pass="${2-}"
  local pki="${EASYRSA_DIR}/pki"
  command -v python3 >/dev/null 2>&1 || die "需要 python3 才能设置密码"
  [[ -f "${pki}/issued/${name}.crt" ]] || die "没有这个客户端: ${name}（可能已被吊销）"
  [[ -f "$AUTH_SCRIPT" ]] || write_auth_script

  if [[ -n "$pass" ]]; then
    [[ ${#pass} -ge 6 ]] || die "密码至少 6 位"
    python3 "$AUTH_SCRIPT" set "$name" "$pass" >/dev/null || die "写入密码失败"
  else
    # 没给密码：用已经设过的那个（明文库里有），这样「设置密码」和
    # 「下载免登录配置」可以是两个独立动作
    pass=$(python3 "$AUTH_SCRIPT" get "$name" 2>/dev/null) || pass=""
    if [[ -z "$pass" ]]; then
      die "客户端 ${name} 还没设过密码。先执行: $0 passwd ${name} <密码>"
    fi
  fi
  # 免密和「写死凭据」互斥，同一客户端只留一种
  python3 "$AUTH_SCRIPT" nopass-del "$name" >/dev/null 2>&1 || true

  build_client "$name" "" "$pass" >/dev/null || die "重新导出配置失败"

  log "✅ ${name} 的凭据已写进配置：连接时不用再输用户名密码"
  log "   用户名 ${name}，密码就是刚设的那个"
  log "   配置: ${CLIENT_DIR}/${name}.ovpn"
  if [[ "$AUTH_MODE" != "on" ]]; then
    warn "密码认证当前是关的，这个密码不会被校验。执行: $0 auth on"
  fi
  log "   ⚠ 拿到这个文件的人就能连。建议设短有效期: $0 renew ${name} 30"
}

# 把凭据从配置里拿掉，恢复成连接时弹窗输入（密码本身仍保留在服务端）
clear_embedded_password() {
  local name="$1"
  local pki="${EASYRSA_DIR}/pki"
  [[ -f "${pki}/issued/${name}.crt" ]] || die "没有这个客户端: ${name}（可能已被吊销）"
  is_embedded "$name" || { log "${name} 的配置里本来就没有凭据"; return 0; }
  build_client "$name" "" "-" >/dev/null || die "重新导出配置失败"
  log "✅ 已从 ${name}.ovpn 里移除凭据，连接时会重新弹窗要用户名密码"
}

# 把某个客户端设为免密：加进名单 + 重新导出它的配置（去掉 auth-user-pass）
set_client_nopass() {
  local name="$1"
  local pki="${EASYRSA_DIR}/pki"
  [[ -f "${pki}/issued/${name}.crt" ]] || die "没有这个客户端: ${name}"

  [[ -f "$AUTH_SCRIPT" ]] || write_auth_script
  python3 "$AUTH_SCRIPT" nopass "$name" >/dev/null || die "写入免密名单失败"

  build_client "$name" >/dev/null 2>&1 || warn "重新导出 ${name}.ovpn 失败，请手动执行 add-client ${name}"

  log "✅ ${name} 已设为免密：连接时不再需要用户名密码"
  if [[ "$AUTH_MODE" != "on" ]]; then
    log "   （当前密码认证本来就是关的，所有客户端都免密）"
  fi
  log "   ⚠ 免密意味着拿到 ${name}.ovpn 文件的人就能连，"
  log "     建议给这类配置设短有效期: $0 renew ${name} 30"
}

clear_client_nopass() {
  local name="$1"
  local pki="${EASYRSA_DIR}/pki"
  [[ -f "$AUTH_SCRIPT" ]] || die "认证脚本不存在"
  # 必须先确认证书还在：build_client 在证书缺失时会重新签发，
  # 对一个已吊销的客户端执行本命令会把吊销掉的证书又签回来
  [[ -f "${pki}/issued/${name}.crt" ]] || die "没有这个客户端: ${name}（可能已被吊销）"
  python3 "$AUTH_SCRIPT" nopass-del "$name" >/dev/null || die "移出免密名单失败"
  build_client "$name" >/dev/null 2>&1 || warn "重新导出 ${name}.ovpn 失败"

  log "✅ ${name} 已移出免密名单，恢复需要用户名密码"
  if [[ "$AUTH_MODE" == "on" ]] && ! python3 "$AUTH_SCRIPT" list 2>/dev/null | grep -qxF "$name"; then
    warn "它还没有密码，现在连不上。先设置: $0 passwd ${name} <密码>"
  fi
}

list_nopass() {
  if [[ ! -f "$NOPASS_FILE" ]]; then
    log "（无免密客户端）"
    return 0
  fi
  local any=false n
  while IFS= read -r n; do
    [[ -z "$n" || "$n" == \#* ]] && continue
    printf '  %s\n' "$n"
    any=true
  done < "$NOPASS_FILE"
  [[ "$any" == true ]] || log "（无免密客户端）"
}

set_auth_mode() {
  local mode="$1"
  case "$mode" in
    on|off) ;;
    *) die "auth 只能是 on 或 off" ;;
  esac

  AUTH_MODE="$mode"
  write_auth_script
  write_server_conf
  save_state

  # 重新导出所有客户端配置，让 auth-user-pass 行跟着变
  local pki="${EASYRSA_DIR}/pki" n
  for f in "${pki}"/issued/*.crt; do
    [[ -f "$f" ]] || continue
    n=$(basename "$f" .crt)
    [[ "$n" == "server" ]] && continue
    build_client "$n" >/dev/null 2>&1 || warn "重新导出 ${n} 失败"
  done

  if systemctl restart openvpn-server@server >/dev/null 2>&1; then
    log "✅ 服务已重启"
  else
    warn "服务重启失败，请手动检查: journalctl -u openvpn-server@server -n 30"
  fi

  if [[ "$mode" == "on" ]]; then
    log "✅ 已开启用户名密码认证"
    local missing
    missing=$(list_missing_passwords)
    if [[ -n "$missing" ]]; then
      warn "以下客户端还没有密码，现在连不上: ${missing}"
      warn "用 '$0 passwd <名称> <密码>' 逐个设置"
    fi
    log "   客户端连接时用户名 = 客户端名称，密码 = 你设置的那个"
  else
    log "✅ 已关闭用户名密码认证，回到仅证书认证"
  fi
}

# 从已有的 .ovpn 里取出写进配置的密码（没有就输出空）
# 重新导出配置时靠它把凭据带上，否则用户白丢一次
read_embedded_password() {
  local f="${CLIENT_DIR}/${1}.ovpn"
  [[ -f "$f" ]] || return 0
  awk '
    /^<auth-user-pass>/ { inb = 1; ln = 0; next }
    /^<\/auth-user-pass>/ { inb = 0; next }
    inb { ln++; if (ln == 2) { print; exit } }
  ' "$f" 2>/dev/null
}

# 配置里是否已经写死了凭据（免登录）
is_embedded() {
  [[ -n "$(read_embedded_password "$1")" ]]
}

# 该客户端是否在免密名单里（大小写不敏感，整行匹配）
is_nopass() {
  local n="$1"
  [[ -f "$NOPASS_FILE" ]] || return 1
  grep -qixF -- "$n" "$NOPASS_FILE" 2>/dev/null
}

list_missing_passwords() {
  local pki="${EASYRSA_DIR}/pki" n out=""
  for f in "${pki}"/issued/*.crt; do
    [[ -f "$f" ]] || continue
    n=$(basename "$f" .crt)
    [[ "$n" == "server" ]] && continue
    # 免密客户端不需要密码，不算「缺密码」
    is_nopass "$n" && continue
    if [[ ! -f "$USERS_FILE" ]] || ! grep -qiE "^${n}:" "$USERS_FILE"; then
      out="${out} ${n}"
    fi
  done
  printf '%s' "${out# }"
}

revoke_client() {
  local name="$1"
  local pki="${EASYRSA_DIR}/pki"
  [[ -f "${pki}/issued/${name}.crt" ]] || die "客户端 ${name} 不存在"

  cd "$EASYRSA_DIR"
  export EASYRSA_BATCH=1
  ./easyrsa --batch revoke "$name" >/dev/null 2>&1 || die "吊销失败"
  ./easyrsa gen-crl >/dev/null 2>&1 || true
  rm -f "${CLIENT_DIR}/${name}.ovpn"
  # revoke 不动 reqs/private，留着会让同名重签报「文件已存在」；
  # 顺手把它的密码和免密标记也清掉，别在名单里留幽灵
  rm -f "${pki}/reqs/${name}.req" "${pki}/private/${name}.key"
  if [[ -f "$AUTH_SCRIPT" ]]; then
    python3 "$AUTH_SCRIPT" nopass-del "$name" >/dev/null 2>&1 || true
    python3 "$AUTH_SCRIPT" del "$name" >/dev/null 2>&1 || true
  fi
  systemctl restart openvpn-server@server.service >/dev/null 2>&1 || true
  log "✅ 客户端 ${name} 已吊销，配置已删除，CRL 已更新"
}

# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
cmd_install() {
  local clients_arg=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --clients) clients_arg="${2:-}"; shift 2 ;;
      --port)    VPN_PORT="${2:?缺少端口值}"; shift 2 ;;
      --proto)   VPN_PROTO="${2:?缺少协议值}"; shift 2 ;;
      --ip)      VPN_PUBLIC_IP="${2:?缺少 IP}"; shift 2 ;;
      --split)   SPLIT_MODE="${2:?缺少分流模式}"; shift 2 ;;
      --route-full)   ROUTE_MAX_PREFIX=0; shift ;;
      --route-prefix) ROUTE_MAX_PREFIX="${2:?缺少前缀长度}"; shift 2 ;;
      --days)    CLIENT_DAYS="${2:?缺少天数}"; shift 2 ;;
      --auth)    AUTH_MODE="${2:?缺少 on/off}"; shift 2 ;;
      --stop-as) STOP_AS=true; shift ;;
      -h|--help) usage; exit 0 ;;
      *) die "未知参数: $1" ;;
    esac
  done

  case "$SPLIT_MODE" in
    all|china-direct|foreign) ;;
    *) die "--split 只能是 all / china-direct / foreign，收到: $SPLIT_MODE" ;;
  esac

  [[ "$VPN_PROTO" == "udp" || "$VPN_PROTO" == "tcp" ]] || die "proto 只能是 udp 或 tcp"
  [[ "$VPN_PORT" =~ ^[0-9]+$ ]] && [[ "$VPN_PORT" -ge 1 && "$VPN_PORT" -le 65535 ]] \
    || die "端口不合法: $VPN_PORT"
  [[ "$ROUTE_MAX_PREFIX" =~ ^[0-9]+$ ]] && [[ "$ROUTE_MAX_PREFIX" -le 32 ]] \
    || die "--route-prefix 必须是 0-32（0 表示不裁剪）"
  [[ "$CLIENT_DAYS" =~ ^[0-9]+$ ]] && [[ "$CLIENT_DAYS" -ge 1 && "$CLIENT_DAYS" -le 3650 ]] \
    || die "--days 必须是 1-3650"
  [[ "$AUTH_MODE" == "on" || "$AUTH_MODE" == "off" ]] \
    || die "--auth 只能是 on 或 off"

  log "=================================================="
  log "OpenVPN 社区版部署"
  log "  端口: ${VPN_PORT}/${VPN_PROTO}"
  log "  网段: ${VPN_SUBNET}"
  log "  DNS : ${VPN_DNS1}, ${VPN_DNS2}"
  case "$SPLIT_MODE" in
    all)          log "  分流: 全局代理（所有流量走 VPN）" ;;
    china-direct) log "  分流: 国内 IP 直连，其余走 VPN" ;;
    foreign)      log "  分流: 仅 ${#FOREIGN_CIDRS[@]} 个国外网段走 VPN" ;;
  esac
  log "  认证: $([[ "$AUTH_MODE" == "on" ]] && echo "证书 + 用户名密码" || echo "仅证书")"
  log "  有效期: ${CLIENT_DAYS} 天"
  log "=================================================="

  if systemctl is-active --quiet openvpnas 2>/dev/null; then
    if [[ "$STOP_AS" == "true" ]]; then
      warn "检测到 Access Server 正在运行，按 --stop-as 停用并禁用（不会卸载，随时可恢复）"
      systemctl stop openvpnas 2>/dev/null || true
      systemctl disable openvpnas 2>/dev/null || true
      # AS 的 as0t* 接口不随服务停止立刻消失，残留的话 NAT 规则会挂到不存在的网卡上
      sleep 2
      log "openvpnas 已停止。需要恢复: systemctl enable --now openvpnas"
    else
      warn "检测到 OpenVPN Access Server 正在运行，两者会争抢端口（1194/udp、443/tcp、943/tcp）。"
      local as_ports
      as_ports=$(ss -lntup 2>/dev/null | awk '/openvpn|as0t/ {print "    " $1, $5}' | sort -u)
      [[ -n "$as_ports" ]] && { warn "它当前在监听："; printf '%s\n' "$as_ports" >&2; }
      warn "两条路选一条："
      warn "  A. 不再用 AS —— 停掉并禁用后重跑，命令后面加 --stop-as"
      warn "       systemctl stop openvpnas && systemctl disable openvpnas"
      warn "  B. 保留 AS —— 换端口并存（512MB 机器不建议，两套 VPN 各占一份内存）"
      warn "       bash $0 install --port 1195 ..."
      die "已中止，避免破坏现有服务"
    fi
  fi

  if port_in_use "$VPN_PORT"; then
    warn "端口 ${VPN_PORT} 已被占用，占用情况:"
    ss -lntup 2>/dev/null | grep -E ":${VPN_PORT}\b" | sed 's/^/    /' || true
    die "请先停用占用该端口的服务，或用 --port 换一个端口"
  fi

  install_packages
  install_self
  detect_public_ip || warn "未能自动探测公网 IP，请稍后用 --ip 重新生成客户端配置"
  log "客户端连接地址: ${VPN_PUBLIC_IP:-<未探测到>}"

  init_pki
  build_server_cert
  write_auth_script
  write_server_conf
  enable_forwarding
  setup_nat
  open_firewall
  start_service || true
  save_state

  if [[ -n "$clients_arg" ]]; then
    local n
    IFS=',' read -ra names <<< "$clients_arg"
    for n in "${names[@]}"; do
      n=$(printf '%s' "$n" | tr -d '[:space:]')
      [[ -n "$n" ]] && build_client "$n" "$CLIENT_DAYS"
    done
  fi

  echo ""
  log "=================================================="
  log "部署完成"
  log "=================================================="
  log "服务状态: systemctl status openvpn-server@server"
  log "服务日志: journalctl -u openvpn-server@server -f"
  log "客户端配置目录: ${CLIENT_DIR}"
  log ""
  log "后续操作:"
  log "  新增客户端: bash $0 add-client <名称>"
  log "  查看客户端: bash $0 list"
  log "  吊销客户端: bash $0 revoke <名称>"
  log ""
  log "把 ${CLIENT_DIR}/<名称>.ovpn 下载到设备导入即可连接。"
  log "无连接数限制，可签发任意数量客户端。"
  log "=================================================="
}

cmd_apply_routes() {
  write_server_conf
  # 手工加的 TCP 实例配置不归 write_server_conf 管，这里补齐并发限制所需的指令。
  # 不补的话 TCP 443 通道上的连接不受上限约束，也会和 UDP 的计数对不上。
  local tcp_conf="${SERVER_DIR}/server-tcp.conf"
  local tcp_changed=0
  if [[ -f "$tcp_conf" ]]; then
    local before
    before=$(sha256sum "$tcp_conf" 2>/dev/null | awk '{print $1}')
    ensure_limit_directives "$tcp_conf" 7506
    [[ "$(sha256sum "$tcp_conf" 2>/dev/null | awk '{print $1}')" != "$before" ]] && tcp_changed=1
  fi
  if systemctl restart openvpn-server@server >/dev/null 2>&1; then
    log "✅ 分流规则已下发到服务端并重启"
    log "   客户端配置不用重新下载（路由走服务端 push）"
  else
    warn "服务重启失败，请检查: journalctl -u openvpn-server@server -n 30"
    return 1
  fi
  if [[ "$tcp_changed" == 1 ]]; then
    systemctl restart openvpn-server@server-tcp >/dev/null 2>&1 \
      && log "✅ TCP 通道已补齐并发限制并重启" \
      || warn "TCP 通道重启失败: journalctl -u openvpn-server@server-tcp -n 30"
  fi
  return 0
}

cmd_status() {
  systemctl status openvpn-server@server.service --no-pager 2>/dev/null | head -15 || true
  echo ""
  if [[ -f "${LOG_DIR}/openvpn-status.log" ]]; then
    log "当前连接:"
    # 2.6 默认写 CLIENT_LIST 行（status-version 3），老版本是 Common Name 表头
    # 后面跟裸 CSV。两种都要认，否则永远显示「无」
    local _out
    _out=$(awk -F, '
      /^CLIENT_LIST/ { printf "  %-14s %-22s %s\n", $2, $3, $4; n++; next }
      /^Common Name,/ { v1 = 1; next }
      v1 && /^(ROUTING TABLE|GLOBAL STATS|END)/ { v1 = 0; next }
      v1 && NF >= 6 && $1 != "" { printf "  %-14s %-22s %s\n", $1, $2, $3; n++ }
    ' "${LOG_DIR}/openvpn-status.log" 2>/dev/null)
    if [[ -n "$_out" ]]; then printf '%s\n' "$_out"; else log "  （无）"; fi
  fi
}

# ---------------------------------------------------------------------------
# diag：一条命令回答「连上了为什么没网」
#
# 分层查，因为「没网」在客户端看起来一模一样，成因却分三层：
#   隧道层（tun0 起没起） → 转发层（ip_forward / NAT / FORWARD） → 解析层（DNS）
# 每层都给结论，不用用户自己对着 iptables 猜。
# ---------------------------------------------------------------------------
cmd_diag() {
  local gw iface ok=0 fail=0
  gw="$(printf '%s' "$VPN_NET" | awk -F. '{print $1"."$2"."$3".1"}')"
  iface=$(detect_default_iface)

  _ok()   { printf '  \033[32m✓\033[0m %s\n' "$1"; ok=$((ok+1)); }
  _bad()  { printf '  \033[31m✗\033[0m %s\n' "$1"; fail=$((fail+1)); }
  _note() { printf '    %s\n' "$1"; }

  log "── 1. 隧道 ──"
  if systemctl is-active --quiet openvpn-server@server 2>/dev/null; then
    _ok "openvpn-server@server 在运行"
  else
    _bad "openvpn-server@server 没运行"
    _note "journalctl -u openvpn-server@server -n 30 --no-pager"
  fi
  if ip link show tun0 >/dev/null 2>&1; then
    _ok "tun0 存在（$(ip -4 -o addr show tun0 2>/dev/null | awk '{print $4}' | head -1)）"
  else
    _bad "tun0 不存在 —— 没有客户端连上来时这是正常的；有连接时说明服务没起好"
  fi
  # 「能连上」要以服务端视角确认：客户端显示已连接，不等于连的是这台机器
  local ncli
  ncli=$(awk -F, '/^CLIENT_LIST/ {n++} END {print n+0}' "${LOG_DIR}/openvpn-status.log" 2>/dev/null)
  if [[ "${ncli:-0}" -gt 0 ]]; then
    _ok "服务端看到 ${ncli} 个客户端在线"
  else
    _bad "服务端看不到任何在线客户端"
    _note "如果客户端显示「已连接」，那它连的多半是别的机器或旧配置 —— 两台都装过就会这样"
    _note "确认是谁: bash $0 status"
  fi

  log ""
  log "── 2. 转发（这一层断了就是「能连上但没网」）──"
  if [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" == "1" ]]; then
    _ok "net.ipv4.ip_forward = 1"
  else
    _bad "net.ipv4.ip_forward != 1 —— 内核不转发，出不去"
    _note "sysctl -w net.ipv4.ip_forward=1 && echo 'net.ipv4.ip_forward=1' > /etc/sysctl.d/99-openvpn-forward.conf"
  fi
  if command -v iptables >/dev/null 2>&1; then
    _ok "iptables 可用"
  else
    _bad "iptables 不存在 —— NAT 根本写不进去（精简镜像常见）"
    _note "apt install -y iptables   或   dnf install -y iptables"
  fi
  _note "默认路由出口网卡: ${iface}"
  if iptables -t nat -C POSTROUTING -s "$VPN_SUBNET" -o "$iface" -j MASQUERADE 2>/dev/null; then
    _ok "NAT（MASQUERADE）规则在，出口 ${iface}"
  else
    _bad "缺 NAT 规则 —— 客户端能 ping 通 ${gw}，但出不了公网"
    _note "重新应用: bash $0 install 里那段 NAT，或手工:"
    _note "iptables -t nat -A POSTROUTING -s ${VPN_SUBNET} -o ${iface} -j MASQUERADE"
  fi
  if iptables -C FORWARD -i tun0 -j ACCEPT 2>/dev/null; then
    _ok "FORWARD 放行 tun0 入向"
  else
    _bad "FORWARD 没放行 tun0 入向"
    _note "iptables -A FORWARD -i tun0 -j ACCEPT"
  fi
  local fwd_policy
  fwd_policy=$(iptables -S 2>/dev/null | awk '/^-P FORWARD/ {print $3}')
  [[ -n "$fwd_policy" ]] && _note "FORWARD 默认策略: ${fwd_policy}（有上面的 ACCEPT 就不受它影响）"

  log ""
  log "── 3. 解析（这一层断了是「IP 能通、域名全挂」）──"
  local pushed
  pushed=$(grep -oE '^push "dhcp-option DNS [^"]+"' "${SERVER_DIR}/server.conf" 2>/dev/null \
           | awk '{print $4}' | tr -d '"' | paste -sd, -)
  if [[ -n "$pushed" ]]; then
    _note "下发给客户端的 DNS: ${pushed}"
  else
    _note "服务端没下发 DNS，客户端用自己原来的"
  fi
  if printf '%s' "$pushed" | grep -q "$gw"; then
    # DNS 指向 VPN 网关，就必须有东西在网关上应答 53
    if systemctl is-active --quiet dnsmasq 2>/dev/null; then
      _ok "dnsmasq 在运行（DNS 指向 ${gw}，必须有它）"
    else
      _bad "客户端 DNS 指向 ${gw}，但 dnsmasq 没运行 —— 所有域名都会解析失败"
      _note "systemctl restart dnsmasq; journalctl -u dnsmasq -n 20 --no-pager"
    fi
    if ss -lun 2>/dev/null | grep -q "${gw}:53"; then
      _ok "dnsmasq 正在 ${gw}:53 监听"
    else
      _bad "没有进程在 ${gw}:53 监听"
      _note "检查 /etc/dnsmasq.d/00-openvpn-panel-base.conf 里的 listen-address"
    fi
  fi
  # 上游是否可达，直接决定「域名能不能解析出来」
  if command -v dig >/dev/null 2>&1; then
    if dig +short +time=3 +tries=1 @1.1.1.1 baidu.com >/dev/null 2>&1; then
      _ok "本机到上游 DNS 1.1.1.1 可达"
    else
      _bad "本机连不上上游 DNS 1.1.1.1 —— 换个上游（如 223.5.5.5）"
    fi
  fi

  log ""
  log "── 4. 下发给客户端的内容 ──"
  if grep -q '^push "redirect-gateway' "${SERVER_DIR}/server.conf" 2>/dev/null; then
    _ok "下发了 redirect-gateway（客户端默认路由改走 VPN）"
  else
    _bad "没有 redirect-gateway —— 只有被 push 的网段走 VPN，其余仍走本地网络"
    _note "foreign 模式本来就不下发；china-direct / all 缺这条说明配置不对"
  fi
  local nroute mss
  nroute=$(grep -c '^push "route ' "${SERVER_DIR}/server.conf" 2>/dev/null || true)
  _note "push 的路由条数: ${nroute:-0}（100% 约 7456 条，PUSH_REPLY 会被切成多段传）"
  mss=$(awk '/^mssfix/ {print $2; exit}' "${SERVER_DIR}/server.conf" 2>/dev/null)
  _note "mssfix: ${mss:-未设置（2.6 默认 1492；移动网络/PPPoE 可能偏大）}"

  log ""
  log "── 结论 ──"
  if [[ $fail -eq 0 ]]; then
    log "  服务端 ${ok} 项全通。客户端还没网，就只剩客户端侧和 MTU 两种可能。"
    _note "先在客户端（不是服务器）上测这三条："
    _note "  ping 8.8.8.8        → 不通 = 包没出来；通 = 隧道和 NAT 都没问题"
    _note "  nslookup baidu.com  → 失败 = DNS 没生效"
    _note "  ping -M do -s 1400 8.8.8.8  → 小包通、大包不通 = MTU 太大"
    _note "手机：关掉「私有 DNS / 加密 DNS」，它会绕过下发的 1.1.1.1"
  else
    log "  上面 ${fail} 项有问题，按提示修完再跑一次 diag。"
  fi
}

main() {
  local cmd="${1:-}"

  # 帮助信息不需要 root
  case "$cmd" in
    -h|--help|"") usage; exit 0 ;;
  esac

  require_root
  shift || true

  case "$cmd" in
    install)     load_state; cmd_install "$@" ;;
    add-client)  load_state; [[ $# -ge 1 ]] || die "用法: add-client <名称> [天数] [--nopass]"
                 local _np=0 _pos=()
                 for _a in "$@"; do
                   if [[ "$_a" == "--nopass" ]]; then _np=1; else _pos+=("$_a"); fi
                 done
                 build_client "${_pos[0]}" "${_pos[1]:-}"
                 [[ "$_np" == 1 ]] && set_client_nopass "${_pos[0]}" || true ;;
    list)        load_state; log "客户端列表:"; list_clients ;;
    shared)      load_state; cmd_shared "$@" ;;
    renew)       load_state; [[ $# -ge 1 ]] || die "用法: renew <名称> [天数]"
                 renew_client "$1" "${2:-}" ;;
    passwd)      load_state; [[ $# -ge 2 ]] || die "用法: passwd <名称> <密码>"
                 set_client_password "$1" "$2" ;;
    passwd-del)  load_state; [[ $# -ge 1 ]] || die "用法: passwd-del <名称>"
                 clear_client_password "$1" ;;
    embed)       load_state; [[ $# -ge 1 ]] || die "用法: embed <名称> [密码]"
                 embed_client_password "$1" "${2-}" ;;
    embed-off)   load_state; [[ $# -ge 1 ]] || die "用法: embed-off <名称>"
                 clear_embedded_password "$1" ;;
    nopass)      load_state; [[ $# -ge 1 ]] || die "用法: nopass <名称>"
                 set_client_nopass "$1" ;;
    nopass-del)  load_state; [[ $# -ge 1 ]] || die "用法: nopass-del <名称>"
                 clear_client_nopass "$1" ;;
    nopass-list) load_state; log "免密客户端:"; list_nopass ;;
    limit)       load_state; [[ $# -ge 2 ]] || die "用法: limit <账号> <上限>"
                 [[ "$2" =~ ^[0-9]+$ ]] || die "上限必须是非负整数（0 = 不限制）"
                 limits_write "$1" "$2"
                 log "✅ 账号 $1 的并发上限已设为 $2（0 = 不限制）" ;;
    limit-del)   load_state; [[ $# -ge 1 ]] || die "用法: limit-del <账号>"
                 limits_remove "$1"
                 log "✅ 账号 $1 已恢复使用默认上限" ;;
    limit-default) load_state; cmd_limit_default "${1:-}" ;;
    limits)      load_state; cmd_limits ;;
    auth)        load_state; [[ $# -ge 1 ]] || die "用法: auth on|off"
                 set_auth_mode "$1" ;;
    apply-routes) load_state; cmd_apply_routes ;;
    set-split)   load_state; [[ $# -ge 1 ]] || die "用法: set-split all|china-direct|foreign"
                 case "$1" in
                   all|china-direct|foreign) ;;
                   *) die "分流模式只能是 all / china-direct / foreign，收到: $1" ;;
                 esac
                 SPLIT_MODE="$1"; save_state; cmd_apply_routes
                 log "分流模式已切到 ${SPLIT_MODE}（已在线的客户端需断开重连才会换路由）" ;;
    revoke)      load_state; [[ $# -ge 1 ]] || die "用法: revoke <名称>"; revoke_client "$1" ;;
    status)      cmd_status ;;
    diag)        load_state; cmd_diag ;;
    -h|--help|"") usage ;;
    *)           die "未知命令: $cmd（使用 -h 查看帮助）" ;;
  esac
}

main "$@"
