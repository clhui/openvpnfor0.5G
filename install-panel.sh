#!/usr/bin/env bash
#
# OpenVPN 管理面板 · 安装脚本
# ---------------------------------------------------------------
# 做四件事:
#   1. 装 dnsmasq，并写成「只放行白名单、其余全部 0.0.0.0」的解析模式
#   2. 部署 Web 面板（客户端配置下载 / 新建客户端 / 域名白名单管理）
#   3. 把服务端下发给客户端的 DNS 改成 VPN 网关，让白名单真正生效
#   4. 注册 systemd 服务、按需放行端口
#
# 用法:
#   bash install-panel.sh                       # 全部默认
#   bash install-panel.sh --port 8080 --password 'MyPass123'
#   bash install-panel.sh --tls                 # 自签 HTTPS
#   bash install-panel.sh --tls --renew-cert    # 强制换一张新的自签证书
#   bash install-panel.sh --uninstall
#
# 说明:
#   - 面板只依赖 Python3 标准库，不需要 pip / node
#   - 未在 /usr/local/sbin 找到 openvpn-panel.py 时，会从 GitHub 下载，
#     也可以用 --from 指定本地文件
# ---------------------------------------------------------------

set -euo pipefail

PANEL_RAW_BASE=${PANEL_RAW_BASE:-https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main}

PANEL_DIR="/etc/openvpn-panel"
PANEL_CONF="${PANEL_DIR}/config.json"
PANEL_WHITELIST="${PANEL_DIR}/whitelist.txt"
PANEL_BIN="/usr/local/sbin/openvpn-panel.py"
PANEL_UNIT="/etc/systemd/system/openvpn-panel.service"
DNSMASQ_BASE="/etc/dnsmasq.d/00-openvpn-panel-base.conf"
DNSMASQ_CONF="/etc/dnsmasq.d/openvpn-whitelist.conf"
CE_BIN="/usr/local/sbin/openvpn-ce.sh"
OVPN_SERVER_CONF="/etc/openvpn/server/server.conf"
# 社区版的状态文件：openvpn-ce.sh 的 load_state 会 source 它，
# apply-routes 重建 server.conf 时就是从这里取 DNS / 分流精度
CE_INSTALL_CONF="/etc/openvpn/ce-install.conf"

PANEL_PORT=8080
PANEL_BIND="0.0.0.0"
UPSTREAM_DNS="1.1.1.1"
VPN_GATEWAY="10.8.0.1"
CLIENT_DIR="/root/openvpn-clients"
ADMIN_PASS=""
LOCAL_SRC=""
USE_TLS=false
ROTATE_CERT=false
DO_FIREWALL=true
DO_UNINSTALL=false

# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------
log()  { printf '\033[32m[+]\033[0m %s\n' "$*"; }
info() { printf '\033[36m[·]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[✗]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
OpenVPN 管理面板 · 安装脚本

用法:
  bash install-panel.sh [选项]

可用选项:
  --port N          面板端口，默认 8080
  --bind ADDR       监听地址，默认 0.0.0.0（只允许本机访问用 127.0.0.1）
  --password PASS   面板登录密码，不填则随机生成
  --upstream DNS    白名单域名使用的上游 DNS，默认 1.1.1.1
  --gateway IP      VPN 内网网关，默认 10.8.0.1
  --clients-dir DIR 客户端 .ovpn 存放目录，默认 /root/openvpn-clients
  --from PATH       使用本地 openvpn-panel.py，不联网下载
  --tls             用自签证书启用 HTTPS（浏览器会提示不安全）
  --renew-cert      强制重新生成自签证书（默认沿用已有证书，指纹不变）
  --no-firewall     不改动防火墙
  --uninstall       卸载面板（不动 VPN 服务和客户端配置）
  -h, --help        显示本帮助

示例:
  bash install-panel.sh --port 8080 --password 'MyPass123'
  bash install-panel.sh --tls --upstream 223.5.5.5
EOF
}

# ---------------------------------------------------------------------------
# 参数
# ---------------------------------------------------------------------------
parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --port)        PANEL_PORT="${2:-}"; shift 2 ;;
      --bind)        PANEL_BIND="${2:-}"; shift 2 ;;
      --password)    ADMIN_PASS="${2:-}"; shift 2 ;;
      --upstream)    UPSTREAM_DNS="${2:-}"; shift 2 ;;
      --gateway)     VPN_GATEWAY="${2:-}"; shift 2 ;;
      --clients-dir) CLIENT_DIR="${2:-}"; shift 2 ;;
      --from)        LOCAL_SRC="${2:-}"; shift 2 ;;
      --tls)         USE_TLS=true; shift ;;
      --renew-cert)  ROTATE_CERT=true; shift ;;
      --no-firewall) DO_FIREWALL=false; shift ;;
      --uninstall)   DO_UNINSTALL=true; shift ;;
      -h|--help)     usage; exit 0 ;;
      *)             die "未知参数: $1（用 -h 查看帮助）" ;;
    esac
  done

  [[ "$PANEL_PORT" =~ ^[0-9]+$ ]] && (( PANEL_PORT >= 1 && PANEL_PORT <= 65535 )) \
    || die "端口不合法: $PANEL_PORT"
  [[ "$VPN_GATEWAY" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "网关地址不合法: $VPN_GATEWAY"
  [[ "$UPSTREAM_DNS" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "上游 DNS 不合法: $UPSTREAM_DNS"
  if [[ -n "$ADMIN_PASS" ]] && (( ${#ADMIN_PASS} < 6 )); then
    die "密码至少 6 位"
  fi
}

require_root() {
  [[ ${EUID:-$(id -u)} -eq 0 ]] || die "请用 root 运行（sudo bash $0）"
}

# ---------------------------------------------------------------------------
# 依赖
# ---------------------------------------------------------------------------
PKG=""
detect_pkg() {
  for c in apt-get dnf yum zypper; do
    if command -v "$c" >/dev/null 2>&1; then PKG="$c"; return 0; fi
  done
  die "未识别的包管理器（支持 apt / dnf / yum / zypper）"
}

pkg_install() {
  case "$PKG" in
    apt-get) DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
             DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null ;;
    dnf)     dnf install -y -q "$@" >/dev/null ;;
    yum)     yum install -y -q "$@" >/dev/null ;;
    zypper)  zypper --non-interactive install -y "$@" >/dev/null ;;
    *)       die "不支持的包管理器: $PKG" ;;
  esac
}

install_deps() {
  local need=()
  command -v python3 >/dev/null 2>&1 || need+=(python3)
  command -v curl    >/dev/null 2>&1 || need+=(curl)
  if [[ ${#need[@]} -gt 0 ]]; then
    info "安装依赖: ${need[*]}"
    pkg_install "${need[@]}"
  fi
  command -v python3 >/dev/null 2>&1 || die "python3 安装失败"

  if ! command -v dnsmasq >/dev/null 2>&1; then
    info "安装 dnsmasq"
    pkg_install dnsmasq || die "dnsmasq 安装失败"
  fi
  command -v dnsmasq >/dev/null 2>&1 || die "dnsmasq 安装失败"
}

# ---------------------------------------------------------------------------
# 面板本体
# ---------------------------------------------------------------------------
local_panel_src() {
  local cand dir
  if [[ -n "$LOCAL_SRC" ]]; then
    [[ -f "$LOCAL_SRC" ]] || die "--from 指定的文件不存在: $LOCAL_SRC"
    printf '%s\n' "$LOCAL_SRC"; return 0
  fi
  # 只看当前目录和脚本同目录；不能把安装目标 /usr/local/sbin 当源，
  # 否则重跑安装脚本永远只会复制旧版，无法升级
  for cand in "$PWD/openvpn-panel.py"; do
    [[ -f "$cand" ]] && { printf '%s\n' "$cand"; return 0; }
  done
  dir=$(dirname "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null || echo .)
  [[ -f "${dir}/openvpn-panel.py" ]] && { printf '%s\n' "${dir}/openvpn-panel.py"; return 0; }
  return 1
}

install_panel_bin() {
  local tmp src
  tmp=$(mktemp /tmp/openvpn-panel.XXXXXX) || die "无法创建临时文件"

  if src=$(local_panel_src); then
    cp "$src" "$tmp"
    log "使用本地面板文件: $src"
  else
    info "下载面板: ${PANEL_RAW_BASE}/openvpn-panel.py"
    if ! curl -fsSL --retry 3 --connect-timeout 15 -o "$tmp" \
          "${PANEL_RAW_BASE}/openvpn-panel.py"; then
      rm -f "$tmp"
      die "下载失败。可先下载 openvpn-panel.py 到当前目录，或用 --from 指定路径"
    fi
  fi

  [[ -s "$tmp" ]] || { rm -f "$tmp"; die "面板文件为空，已中止"; }
  head -n 1 "$tmp" | grep -q 'python' \
    || { rm -f "$tmp"; die "文件不是 Python 脚本（可能被网关劫持），已中止"; }
  python3 -m py_compile "$tmp" 2>/dev/null \
    || { rm -f "$tmp"; die "面板脚本语法检查失败，已中止"; }

  install -m 0755 "$tmp" "$PANEL_BIN"
  rm -f "$tmp"
  log "面板已安装到 $PANEL_BIN"

  install_full_profile_script
  install_cn_apnic
}

# 「业务分类」判断某个 IP 是不是国内的，用的是 APNIC 中国分配段（比 ce-cn-cidrs 全）
install_cn_apnic() {
  local dst="/etc/openvpn/ce-cn-apnic.txt" src tmp
  [[ -s "$dst" ]] && { log "APNIC 中国段已存在: $dst"; return 0; }
  for src in "$PWD/scripts/cn-apnic.txt" \
             "$(dirname "${BASH_SOURCE[0]:-/dev/null}")/scripts/cn-apnic.txt"; do
    [[ -f "$src" ]] || continue
    install -m 0644 "$src" "$dst" && { log "APNIC 中国段: $dst"; return 0; }
  done
  tmp=$(mktemp /tmp/cn-apnic.XXXXXX) || return 1
  if curl -fsSL --retry 2 --connect-timeout 15 -o "$tmp" \
        "${PANEL_RAW_BASE}/scripts/cn-apnic.txt" 2>/dev/null; then
    install -m 0644 "$tmp" "$dst" && { log "APNIC 中国段: $dst"; rm -f "$tmp"; return 0; }
  fi
  rm -f "$tmp"
  warn "没拿到 cn-apnic.txt，业务分类里不在主清单中的国内 IP 会被跳过（其余不受影响）"
  return 1
}

# 「生成 100% 全量版」按钮依赖这个脚本，缺了按钮会报错，所以装上（失败不致命）
install_full_profile_script() {
  local dst="/usr/local/sbin/build_full_profile.py" src tmp
  for src in "$PWD/scripts/build_full_profile.py" \
             "$(dirname "${BASH_SOURCE[0]:-/dev/null}")/scripts/build_full_profile.py"; do
    [[ -f "$src" ]] || continue
    install -m 0755 "$src" "$dst" && { log "全量配置生成脚本: $dst"; return 0; }
  done
  tmp=$(mktemp /tmp/build_full_profile.XXXXXX) || return 1
  if curl -fsSL --retry 2 --connect-timeout 15 -o "$tmp" \
        "${PANEL_RAW_BASE}/scripts/build_full_profile.py" 2>/dev/null; then
    install -m 0755 "$tmp" "$dst" && { log "全量配置生成脚本: $dst"; rm -f "$tmp"; return 0; }
  fi
  rm -f "$tmp"
  warn "没拿到 build_full_profile.py，面板上的「生成 100% 全量版」会不可用（其余功能不受影响）"
  return 1
}

# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
gen_password() {
  python3 -c "import secrets,string;print(''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range(12)))"
}

hash_password() {
  python3 -c 'import hashlib,secrets,sys;s=secrets.token_hex(16);print("sha256$%s$%s"%(s,hashlib.sha256((s+sys.argv[1]).encode("utf-8")).hexdigest()))' "$1"
}

write_config() {
  local hash="$1" cert="${2:-}" key="${3:-}"
  install -d -m 0700 "$PANEL_DIR"
  python3 - "$PANEL_CONF" "$hash" "$PANEL_PORT" "$PANEL_BIND" "$UPSTREAM_DNS" \
            "$VPN_GATEWAY" "$CLIENT_DIR" "$cert" "$key" <<'PY'
import json, os, sys

(path, phash, port, bind, upstream, gw, clients, cert, key) = sys.argv[1:10]

# 已存在则在其基础上更新，保留面板里配好的分流规则、DNS 策略等
cfg = {}
if os.path.isfile(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except (ValueError, OSError):
        cfg = {}

cfg.update({
    "password_hash": phash,
    "port": int(port),
    "bind": bind,
    "clients_dir": clients,
    "upstream_dns": upstream,
    "vpn_gateway": gw,
    "tls_cert": cert,
    "tls_key": key,
})
cfg.setdefault("whitelist_file", "/etc/openvpn-panel/whitelist.txt")
cfg.setdefault("dnsmasq_conf", "/etc/dnsmasq.d/openvpn-whitelist.conf")
cfg.setdefault("apply_command", "systemctl reload-or-restart dnsmasq")
cfg.setdefault("ce_script", "/usr/local/sbin/openvpn-ce.sh")
cfg.setdefault("dns_mode", "split")
cfg.setdefault("cn_dns", "223.5.5.5")
cfg.setdefault("routes", [])

tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(cfg, f, ensure_ascii=False, indent=2)
os.chmod(tmp, 0o600)
os.replace(tmp, path)
PY
  chmod 0600 "$PANEL_CONF"
  log "配置已写入 $PANEL_CONF"
}

TLS_CERT=""
TLS_KEY=""

# 已有证书是否还能用：文件齐、未临近过期、CN 正确、私钥与证书配对
tls_cert_usable() {
  local cert="$1" key="$2" pub_cert pub_key
  [[ -f "$cert" && -f "$key" ]] || return 1
  # 剩余有效期不足 7 天就当不可用，避免装完没多久就过期
  openssl x509 -in "$cert" -noout -checkend 604800 >/dev/null 2>&1 || return 1
  openssl x509 -in "$cert" -noout -subject 2>/dev/null | grep -q 'CN *= *openvpn-panel' || return 1
  pub_cert=$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null \
             | openssl pkey -pubin -outform der 2>/dev/null | md5sum | cut -d' ' -f1)
  pub_key=$(openssl pkey -in "$key" -pubout -outform der 2>/dev/null | md5sum | cut -d' ' -f1)
  [[ -n "$pub_cert" && "$pub_cert" = "$pub_key" ]]
}

cert_fingerprint() {
  openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null \
    | sed 's/^.*=//' | tr -d ':' | cut -c1-16
}

make_tls_cert() {
  command -v openssl >/dev/null 2>&1 || { warn "缺少 openssl，跳过 --tls"; return 1; }
  install -d -m 0700 "${PANEL_DIR}/tls"
  local cert="${PANEL_DIR}/tls/panel.crt" key="${PANEL_DIR}/tls/panel.key"

  # 默认沿用已有证书：重装不该让浏览器里已信任的指纹失效
  # （之前每次装都重新签发，浏览器会重新报「不安全」，客户端固定的指纹也会报变）
  if ! $ROTATE_CERT && tls_cert_usable "$cert" "$key"; then
    TLS_CERT="$cert"
    TLS_KEY="$key"
    log "沿用已有自签证书: ${cert}（SHA256 前 16 位 $(cert_fingerprint "$cert")）"
    info "证书到期时间: $(openssl x509 -in "$cert" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')"
    info "需要换新证书时加 --renew-cert"
    return 0
  fi

  if ! openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
        -keyout "$key" -out "$cert" \
        -subj "/CN=openvpn-panel" >/dev/null 2>&1; then
    warn "生成自签证书失败，回退到 HTTP"
    return 1
  fi
  chmod 0600 "$key"
  TLS_CERT="$cert"
  TLS_KEY="$key"
  log "已生成自签证书: ${TLS_CERT}（SHA256 前 16 位 $(cert_fingerprint "$cert")）"
  return 0
}

# ---------------------------------------------------------------------------
# dnsmasq
# ---------------------------------------------------------------------------
write_dnsmasq_base() {
  install -d -m 0755 /etc/dnsmasq.d
  cat > "$DNSMASQ_BASE" <<EOF
# 由 install-panel.sh 生成
# 只监听 VPN 内网网关，不与宿主机 / systemd-resolved 抢 53 端口
port=53
listen-address=${VPN_GATEWAY}
bind-dynamic
no-resolv
no-hosts
cache-size=2000
EOF
  log "dnsmasq 基础配置: $DNSMASQ_BASE"
}

check_dnsmasq_conf() {
  local out
  if ! out=$(dnsmasq --test 2>&1); then
    warn "dnsmasq 配置检查未通过:"
    printf '%s\n' "$out" | sed 's/^/    /'
    return 1
  fi
  # 注意：dnsmasq --test 只查语法，不查「重复关键字」，以 restart 结果为准
  info "dnsmasq 语法检查通过（重复关键字只有真正启动时才会报）"
  return 0
}

restart_dnsmasq() {
  systemctl unmask dnsmasq >/dev/null 2>&1 || true
  systemctl enable dnsmasq >/dev/null 2>&1 || true
  if ! systemctl restart dnsmasq 2>/dev/null; then
    warn "dnsmasq 启动失败，最近日志:"
    journalctl -u dnsmasq -n 15 --no-pager 2>/dev/null | sed 's/^/    /' || true
    return 1
  fi
  log "dnsmasq 已启动"
}

# ---------------------------------------------------------------------------
# 让客户端 DNS 指向面板
# ---------------------------------------------------------------------------
patch_openvpn_dns() {
  [[ -f "$OVPN_SERVER_CONF" ]] || {
    warn "未找到 $OVPN_SERVER_CONF，跳过 DNS 下发（尚未部署社区版？）"
    return 0
  }

  # 先同步状态文件：apply-routes 会用 VPN_DNS1/2 重建 server.conf，
  # 只改 server.conf 的话，下次在面板里改分流精度就被覆盖回默认 1.1.1.1 / 8.8.8.8
  persist_ce_dns

  if grep -qE "^push \"dhcp-option DNS ${VPN_GATEWAY//./\\.}\"" "$OVPN_SERVER_CONF"; then
    log "客户端 DNS 已指向 ${VPN_GATEWAY}，无需修改"
    return 0
  fi

  cp -a "$OVPN_SERVER_CONF" "${OVPN_SERVER_CONF}.bak.$(date +%Y%m%d%H%M%S)"
  # 删掉原来的 DNS 下发（1.1.1.1 / 8.8.8.8 会绕过白名单）
  sed -i '/^push "dhcp-option DNS /d' "$OVPN_SERVER_CONF"
  # 只下发一个 DNS，避免客户端用第二个 DNS 绕过管控
  {
    printf '\n# 由 install-panel.sh 追加：客户端 DNS 统一指向面板管理的 dnsmasq\n'
    printf 'push "dhcp-option DNS %s"\n' "$VPN_GATEWAY"
  } >> "$OVPN_SERVER_CONF"

  log "已把客户端 DNS 改为 ${VPN_GATEWAY}"
  restart_vpn_for_dns
}

# 把面板的 DNS 写进社区版状态文件（openvpn-ce.sh 的 load_state 会读它）。
# 不写的话，面板改一次分流精度 -> apply-routes 重建配置 -> DNS 又回到 1.1.1.1。
persist_ce_dns() {
  [[ -f "$CE_INSTALL_CONF" ]] || return 0
  local k
  for k in VPN_DNS1 VPN_DNS2; do
    if grep -qE "^${k}=" "$CE_INSTALL_CONF" 2>/dev/null; then
      sed -i "s|^${k}=.*|${k}=${VPN_GATEWAY}|" "$CE_INSTALL_CONF"
    else
      printf '%s=%s\n' "$k" "$VPN_GATEWAY" >> "$CE_INSTALL_CONF"
    fi
  done
}

# 社区版用的是 openvpn-server@server，老式 Debian 装机是 openvpn@server。
# 原实现只重启 openvpn@server，社区版环境下等于没重启，新 DNS 要等下次重启才生效。
restart_vpn_for_dns() {
  local unit
  for unit in openvpn-server@server openvpn@server; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
      if systemctl restart "$unit" 2>/dev/null; then
        log "$unit 已重启，新连接生效"
      else
        warn "$unit 重启失败，请手工检查: journalctl -u $unit -n 30"
      fi
      return 0
    fi
  done
}

# ---------------------------------------------------------------------------
# systemd
# ---------------------------------------------------------------------------
install_service() {
  local py
  py=$(command -v python3)
  cat > "$PANEL_UNIT" <<EOF
[Unit]
Description=OpenVPN 管理面板
Documentation=https://github.com/clhui/openvpnfor0.5G
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Environment=PANEL_CONFIG=${PANEL_CONF}
RuntimeDirectory=openvpn-panel
RuntimeDirectoryMode=0700
ExecStart=${py} ${PANEL_BIN}
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable openvpn-panel >/dev/null 2>&1 || true
  if systemctl restart openvpn-panel; then
    log "面板服务已启动: systemctl status openvpn-panel"
  else
    warn "面板启动失败，最近日志:"
    journalctl -u openvpn-panel -n 15 --no-pager 2>/dev/null | sed 's/^/    /' || true
    return 1
  fi
}

# ---------------------------------------------------------------------------
# 防火墙
# ---------------------------------------------------------------------------
open_firewall_port() {
  $DO_FIREWALL || { info "按要求跳过防火墙"; return 0; }

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw allow "${PANEL_PORT}/tcp" >/dev/null 2>&1 || true
    log "ufw 已放行 ${PANEL_PORT}/tcp"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${PANEL_PORT}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    log "firewalld 已放行 ${PANEL_PORT}/tcp"
  else
    info "未检测到已启用的 ufw / firewalld，跳过放行"
  fi
}

# ---------------------------------------------------------------------------
# 卸载
# ---------------------------------------------------------------------------
do_uninstall() {
  log "停止并移除面板服务"
  systemctl stop openvpn-panel 2>/dev/null || true
  systemctl disable openvpn-panel 2>/dev/null || true
  rm -f "$PANEL_UNIT"
  systemctl daemon-reload 2>/dev/null || true

  rm -f "$PANEL_BIN" "/usr/local/sbin/build_full_profile.py" "$DNSMASQ_BASE" "$DNSMASQ_CONF"
  systemctl restart dnsmasq 2>/dev/null || true

  if [[ -f "$OVPN_SERVER_CONF" ]]; then
    sed -i '/^# 由 install-panel.sh 追加/d; /^push "dhcp-option DNS /d' "$OVPN_SERVER_CONF"
    printf 'push "dhcp-option DNS 1.1.1.1"\npush "dhcp-option DNS 8.8.8.8"\n' >> "$OVPN_SERVER_CONF"
    systemctl restart openvpn@server 2>/dev/null || true
    log "已恢复客户端 DNS 为 1.1.1.1 / 8.8.8.8"
  fi

  rm -rf "$PANEL_DIR"
  log "已卸载。VPN 服务与客户端配置均未改动。"
}

# ---------------------------------------------------------------------------
# 汇总
# ---------------------------------------------------------------------------
public_ip() {
  curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || printf '服务器IP'
}

print_summary() {
  local host
  if [[ "$PANEL_BIND" == "0.0.0.0" ]]; then host=$(public_ip); else host="$PANEL_BIND"; fi
  local scheme="http"
  $USE_TLS && scheme="https"

  echo
  echo "──────────────────────────────────────────────"
  echo " 管理面板已就绪"
  echo "──────────────────────────────────────────────"
  printf '  地址    : %s://%s:%s\n' "$scheme" "$host" "$PANEL_PORT"
  printf '  密码    : %s\n' "$ADMIN_PASS"
  echo
  echo "  ── 常用操作 ──"
  # 有些精简系统（容器镜像 / 部分 VPS 模板）没装 sudo，
  # 已经是 root 时提示里就别再带 sudo 了，照抄会报 command not found
  local SUDO=""
  [[ ${EUID:-$(id -u)} -eq 0 ]] || SUDO="sudo "
  echo "  查看状态    : ${SUDO}${PANEL_BIN} --status"
  echo "  重置密码    : ${SUDO}${PANEL_BIN} --set-password '<新密码>'"
  echo "  重载白名单  : ${SUDO}${PANEL_BIN} --apply"
  echo "  服务日志    : ${SUDO}journalctl -u openvpn-panel -f"
  echo "  卸载面板    : ${SUDO}bash install-panel.sh --uninstall"
  echo
  echo "  ── 分流说明 ──"
  echo "  1. 客户端 DNS 已指向 ${VPN_GATEWAY}，由本机 dnsmasq 统一解析"
  echo "  2. 默认「分流」策略：不阻断任何域名，国内域名用 223.5.5.5 就近解析"
  echo "  3. 谁走 VPN 由 .ovpn 里的路由决定（国内 IP 段直连，其余走 VPN）"
  echo "  4. 想改成「只放行白名单」可在面板里切换，注意国内网站也会一起打不开"
  echo
  if [[ "$PANEL_BIND" == "0.0.0.0" ]]; then
    # 装了但浏览器打不开，九成是这一条：脚本只能改本机防火墙，管不到云控制台的安全组
    echo "  ── 浏览器打不开？按这个顺序查 ──"
    echo "  1. 云厂商安全组要放行 ${PANEL_PORT}/tcp"
    echo "     Vultr Firewall / 腾讯云·阿里云安全组 / AWS Security Group"
    echo "     —— 本脚本只改本机 ufw / firewalld，控制台里的规则改不到"
    echo "  2. 本机有没有在听 : ss -lntp | grep :${PANEL_PORT}"
    echo "  3. 服务起没起来   : systemctl status openvpn-panel --no-pager"
    echo "  4. 本机自测       : curl -I http://127.0.0.1:${PANEL_PORT}/"
    echo "     本机能通、外面不通，就是第 1 条"
    echo
  fi
  if [[ "$PANEL_BIND" == "0.0.0.0" ]] && ! $USE_TLS; then
    echo "  ⚠ 面板走的是明文 HTTP，密码和 .ovpn（含客户端证书）在公网上裸传。"
    echo "    建议重装时加 --tls，或把 --bind 改成 127.0.0.1 再用 SSH 隧道访问。"
    echo
  fi
}

# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
main() {
  parse_args "$@"
  require_root
  detect_pkg

  if $DO_UNINSTALL; then
    do_uninstall
    exit 0
  fi

  [[ -f "$OVPN_SERVER_CONF" ]] || warn "未检测到社区版服务端配置，面板可装，但白名单暂时不会生效"
  [[ -f "$CE_BIN" ]] || warn "未找到 ${CE_BIN}，「新建客户端」按钮会不可用（可先部署 openvpn-ce.sh）"

  install_deps
  install_panel_bin

  local hash cert key keep_pass=false
  if [[ -n "$ADMIN_PASS" ]]; then
    hash=$(hash_password "$ADMIN_PASS")
  else
    # 未指定 --password 时沿用已有密码，避免重装把密码改掉
    hash=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('password_hash',''))" \
             "$PANEL_CONF" 2>/dev/null || true)
    if [[ -n "$hash" ]]; then
      keep_pass=true
      info "沿用已有的面板密码（未指定 --password）"
    else
      ADMIN_PASS=$(gen_password)
      info "已生成随机密码"
      hash=$(hash_password "$ADMIN_PASS")
    fi
  fi
  [[ -n "$hash" ]] || die "生成密码哈希失败"

  cert=""; key=""
  if $USE_TLS; then
    if make_tls_cert; then
      cert="$TLS_CERT"; key="$TLS_KEY"
    else
      USE_TLS=false
    fi
  fi

  write_config "$hash" "$cert" "$key"
  $keep_pass && ADMIN_PASS="（未改动，仍是原来的密码）"

  [[ -f "$PANEL_WHITELIST" ]] || : > "$PANEL_WHITELIST"
  chmod 0600 "$PANEL_WHITELIST"

  write_dnsmasq_base
  # 按当前 DNS 策略生成解析规则（默认分流，不阻断）
  PANEL_CONFIG="$PANEL_CONF" python3 "$PANEL_BIN" --apply >/dev/null 2>&1 || true
  check_dnsmasq_conf || warn "dnsmasq 配置检查未通过，见上方输出"
  restart_dnsmasq || {
    warn "dnsmasq 未正常运行，客户端将无法解析域名"
    warn "常见原因：配置里出现重复关键字。可执行 dnsmasq --test 看具体行号"
  }

  patch_openvpn_dns
  install_service
  open_firewall_port
  print_summary
}

main "$@"
