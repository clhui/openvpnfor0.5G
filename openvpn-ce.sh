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
# 20 约 2000 条 / 84KB，覆盖 98.9% 的国内 IP 空间；全部 7456 条会到 327KB，
# 超过 OpenVPN Connect(iOS) 的 256KB 上限而无法导入。设为 0 表示不裁剪。
ROUTE_MAX_PREFIX=${ROUTE_MAX_PREFIX:-20}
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
  142.250.0.0/15 142.251.0.0/16 172.217.0.0/16 172.253.0.0/16 173.194.0.0/16
  216.58.192.0/19 216.239.32.0/19 74.125.0.0/16 64.233.160.0/19 66.102.0.0/20
  66.249.64.0/19 108.177.0.0/17 209.85.128.0/17 72.14.192.0/18
  # Google Cloud
  34.64.0.0/10 35.184.0.0/13 35.190.0.0/17 104.196.0.0/14 130.211.0.0/22
  # Cloudflare（OpenAI / ChatGPT / Claude / 大量站点都在后面）
  104.16.0.0/12 172.64.0.0/13 162.158.0.0/15 188.114.96.0/20 190.93.240.0/20
  197.234.240.0/22 198.41.128.0/17 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
  141.101.64.0/18 108.162.192.0/18 131.0.72.0/22 173.245.48.0/20
  # GitHub
  140.82.112.0/20 143.55.64.0/20 185.199.108.0/22 192.30.252.0/22
  20.201.28.0/24 20.205.243.0/24 20.27.177.0/24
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
  66.22.196.0/22 52.223.0.0/17 185.42.204.0/22 35.186.224.0/19
  # Microsoft 全球（Bing / Office / Copilot）
  13.107.0.0/16 204.79.197.0/24
  # 其它常用
  212.58.244.0/22 146.75.0.0/16 185.199.0.0/16
)

EASYRSA_SRC="/usr/share/easy-rsa"
EASYRSA_DIR="/etc/openvpn/easy-rsa"
SERVER_DIR="/etc/openvpn/server"
LOG_DIR="/var/log/openvpn"
CLIENT_DIR="/root/openvpn-clients"
STATE_FILE="/etc/openvpn/ce-install.conf"
NAT_SCRIPT="/usr/local/sbin/openvpn-nat.sh"
NAT_UNIT="/etc/systemd/system/openvpn-nat.service"

# ---------------------------------------------------------------------------
log()  { printf '%s\n' "$*"; }
warn() { printf '⚠️  %s\n' "$*" >&2; }
die()  { printf '❌ %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
用法:
  openvpn-ce.sh install [选项]      安装服务端
  openvpn-ce.sh add-client <名称>   新增客户端
  openvpn-ce.sh list                列出客户端
  openvpn-ce.sh revoke <名称>       吊销客户端
  openvpn-ce.sh status              查看服务状态

install 选项:
  --clients a,b,c   安装时一并创建的客户端（逗号分隔）
  --port N          服务端口，默认 1194
  --proto udp|tcp   传输协议，默认 udp
  --ip ADDR         客户端连接用的公网地址（默认自动探测）
  --split MODE      分流模式，默认 china-direct
                      all           全局代理（所有流量走 VPN）
                      china-direct  全部走 VPN，但国内 IP 段直连（推荐）
                      foreign       只代理国外常用站点，其余直连
  --route-prefix N  china-direct 下只保留前缀 ≤ N 的国内网段，默认 20
                    （约 2000 条 / 84KB；全部 7456 条会超出 iOS 256KB 上限）
  --route-full      不裁剪，保留全部国内网段（桌面端可用，iOS 会导入失败）
  -h, --help        显示帮助

环境变量:
  VPN_PORT / VPN_PROTO / VPN_DNS1 / VPN_DNS2 / VPN_PUBLIC_IP / SPLIT_MODE / ROUTE_MAX_PREFIX
USAGE
}

require_root() {
  [[ ${EUID:-$(id -u)} -eq 0 ]] || die "需要使用 root 运行（请加 sudo）"
}

load_state() {
  if [[ -f "$STATE_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$STATE_FILE"
  fi
}

save_state() {
  mkdir -p "$(dirname "$STATE_FILE")"
  cat > "$STATE_FILE" <<EOF
VPN_PORT=${VPN_PORT}
VPN_PROTO=${VPN_PROTO}
VPN_PUBLIC_IP=${VPN_PUBLIC_IP}
SPLIT_MODE=${SPLIT_MODE}
ROUTE_MAX_PREFIX=${ROUTE_MAX_PREFIX}
EOF
  chmod 600 "$STATE_FILE"

  # 内置国外网段落盘，供面板做规则命中测试
  if [[ ${#FOREIGN_CIDRS[@]} -gt 0 ]]; then
    printf '%s\n' "${FOREIGN_CIDRS[@]}" > "$FOREIGN_CIDR_FILE" 2>/dev/null || true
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

write_server_conf() {
  mkdir -p "$SERVER_DIR" "$LOG_DIR"
  local conf="${SERVER_DIR}/server.conf"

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

server ${VPN_NET} ${VPN_NETMASK}
ifconfig-pool-persist ${SERVER_DIR}/ipp.txt

${gw_push}
push "dhcp-option DNS ${VPN_DNS1}"
push "dhcp-option DNS ${VPN_DNS2}"

keepalive 10 120
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
data-ciphers-fallback AES-256-GCM
tls-version-min 1.2
auth SHA256

user nobody
group ${vpn_group}
persist-key
persist-tun

status ${LOG_DIR}/openvpn-status.log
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
  log "✅ 已开启 IP 转发"
}

detect_default_iface() {
  local iface=""
  iface=$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')
  [[ -n "$iface" ]] || iface=$(ip route 2>/dev/null | awk '/^default/ {print $5; exit}')
  printf '%s\n' "${iface:-eth0}"
}

setup_nat() {
  local iface
  iface=$(detect_default_iface)
  log "正在配置 NAT（出口网卡 ${iface}）..."

  cat > "$NAT_SCRIPT" <<EOF
#!/usr/bin/env bash
# 由 openvpn-ce.sh 生成，用于开机恢复 NAT 规则
set -u
IFACE="${iface}"
SUBNET="${VPN_SUBNET}"
iptables -t nat -C POSTROUTING -s "\$SUBNET" -o "\$IFACE" -j MASQUERADE 2>/dev/null \\
  || iptables -t nat -A POSTROUTING -s "\$SUBNET" -o "\$IFACE" -j MASQUERADE
iptables -C FORWARD -i tun0 -j ACCEPT 2>/dev/null \\
  || iptables -A FORWARD -i tun0 -j ACCEPT
iptables -C FORWARD -o tun0 -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null \\
  || iptables -A FORWARD -o tun0 -m state --state RELATED,ESTABLISHED -j ACCEPT
exit 0
EOF
  chmod +x "$NAT_SCRIPT"
  "$NAT_SCRIPT"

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

# 把分流规则写到 stdout，由 build_client 拼进 .ovpn
render_client_routes() {
  case "$SPLIT_MODE" in
    all)
      : # 服务端已下发 redirect-gateway，客户端不需要额外路由
      ;;
    china-direct)
      local list cnt
      if ! list=$(fetch_cn_cidrs); then
        warn "未能获取国内 IP 段清单，本次客户端仍为全局代理（国内网站会变慢）"
        return 0
      fi
      cnt=$(grep -cE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+' "$list" 2>/dev/null || echo 0)
      if [[ "$ROUTE_MAX_PREFIX" -gt 0 ]]; then
        printf '# 分流: 国内大段 IP 直连（前缀 /%s 及以内），其余走 VPN\n' "$ROUTE_MAX_PREFIX"
        printf '# 完整清单 %s 段，此处只保留大段以控制配置体积（iOS 上限 256KB）\n' "$cnt"
      else
        printf '# 分流: 国内 %s 个 IP 段直连，其余走 VPN\n' "$cnt"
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
          printf "route %s %s net_gateway\n", $1, m(p)
        }
        END {
          if (skip > 0)
            printf "（已省略 %d 条细碎网段，其流量走 VPN，仅影响速度不影响可用性）\n", skip > "/dev/stderr"
        }' "$list"
      ;;
    foreign)
      local c
      printf '# 分流: 只有下列国外网段走 VPN，其余全部直连\n'
      for c in "${FOREIGN_CIDRS[@]}"; do
        printf 'route %s %s vpn_gateway\n' "${c%/*}" "$(prefix_to_mask "${c#*/}")"
      done
      # DNS 必须走隧道，否则国外域名会被本地 DNS 污染，解析到假 IP
      printf 'route %s 255.255.255.255 vpn_gateway\n' "$VPN_DNS1"
      printf 'route %s 255.255.255.255 vpn_gateway\n' "$VPN_DNS2"
      ;;
  esac

  render_extra_routes
}

# 读取面板维护的自定义规则（via / direct）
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
      via)    lines+=("route ${net} ${mask} vpn_gateway") ;;
      direct) lines+=("route ${net} ${mask} net_gateway") ;;
    esac
  done < "$EXTRA_ROUTES_FILE"

  if [[ ${#lines[@]} -gt 0 ]]; then
    printf '# 面板自定义规则（%s 条）\n' "${#lines[@]}"
    printf '%s\n' "${lines[@]}"
  fi
}

# ---------------------------------------------------------------------------
# 客户端
# ---------------------------------------------------------------------------
build_client() {
  local name="$1"
  [[ "$name" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || die "客户端名称只能包含字母数字下划线短横线，且不超过 32 字符"

  local pki="${EASYRSA_DIR}/pki"
  [[ -f "${pki}/ca.crt" ]] || die "PKI 不存在，请先执行 install"

  if [[ -f "${pki}/issued/${name}.crt" ]]; then
    log "客户端 ${name} 已存在，直接重新导出配置"
  else
    log "正在签发客户端证书: ${name}"
    cd "$EASYRSA_DIR"
    export EASYRSA_ALGO=ec EASYRSA_CURVE=prime256v1 EASYRSA_BATCH=1
    ./easyrsa build-client-full "$name" nopass >/dev/null 2>&1 \
      || die "客户端证书签发失败"
  fi

  mkdir -p "$CLIENT_DIR"
  local out="${CLIENT_DIR}/${name}.ovpn"

  {
    cat <<EOF
# OpenVPN 客户端配置 - ${name}
# 生成时间: $(date '+%Y-%m-%d %H:%M:%S')
client
dev tun
proto ${VPN_PROTO}
remote ${VPN_PUBLIC_IP} ${VPN_PORT}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305
auth SHA256
verb 3

EOF
    render_client_routes
    echo ""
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

list_clients() {
  local pki="${EASYRSA_DIR}/pki"
  local dir="${pki}/issued"
  if [[ ! -d "$dir" ]]; then
    log "尚未初始化 PKI"
    return 0
  fi
  local found=false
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

    local cfg="${CLIENT_DIR}/${n}.ovpn"
    local exists="无配置"
    [[ -f "$cfg" ]] && exists="$cfg"
    printf '  %-20s %-8s %s\n' "$n" "$status" "$exists"
    found=true
  done < <(find "$dir" -maxdepth 1 -name '*.crt' 2>/dev/null | sort)
  [[ "$found" == true ]] || log "  （暂无客户端）"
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
  log "=================================================="

  if systemctl is-active --quiet openvpnas 2>/dev/null; then
    warn "检测到 OpenVPN Access Server 正在运行，两者会争抢端口。"
    warn "如需保留 AS，请用 --port 指定其他端口（如 1195）。"
    die "已中止，避免破坏现有服务"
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
      [[ -n "$n" ]] && build_client "$n"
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

cmd_status() {
  systemctl status openvpn-server@server.service --no-pager 2>/dev/null | head -15 || true
  echo ""
  if [[ -f "${LOG_DIR}/openvpn-status.log" ]]; then
    log "当前连接:"
    grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+,' "${LOG_DIR}/openvpn-status.log" 2>/dev/null | sed 's/^/  /' || log "  （无）"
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
    add-client)  load_state; [[ $# -ge 1 ]] || die "用法: add-client <名称>"; build_client "$1" ;;
    list)        load_state; log "客户端列表:"; list_clients ;;
    revoke)      load_state; [[ $# -ge 1 ]] || die "用法: revoke <名称>"; revoke_client "$1" ;;
    status)      cmd_status ;;
    -h|--help|"") usage ;;
    *)           die "未知命令: $cmd（使用 -h 查看帮助）" ;;
  esac
}

main "$@"
