#!/usr/bin/env bash
#
# OpenVPN Access Server 部署 / 版本切换脚本（修复版）
#
# 这是 Access Server 路线：有官方 Web 后台，免费版限 2 个并发连接。
# 需要更多连接数 / 国内外分流 / 自带管理面板，请用社区版 openvpn-ce.sh。
#
# 用法:
#   sudo bash install.sh              # 安装/切换到默认版本 3.2.1
#   sudo bash install.sh 2.13.1       # 指定版本
#   sudo bash install.sh 2.13.1 -y    # 跳过确认
#
# 环境变量:
#   SWAP_SIZE_MB=2048   自定义 swap 大小（默认 1024）
#
set -euo pipefail

# ---------------------------------------------------------------------------
# 常量与全局状态
# ---------------------------------------------------------------------------
DEFAULT_AS_VERSION="3.2.1"
AS_HOME="/usr/local/openvpn_as"
AS_ETC="${AS_HOME}/etc"
LOG_FILE="/var/log/openvpn-as-deploy.log"
BACKUP_DIR="${BACKUP_DIR:-/root}"

SWAP_SIZE_MB=${SWAP_SIZE_MB:-1024}
TARGET_AS_VERSION="$DEFAULT_AS_VERSION"
AUTO_YES=false
IS_FRESH_INSTALL=false
VERSION_SET=false
FORCE=false
SETUP_FIREWALL=false
AUTO_FIX_LICENSE=true
AS_LICENSE_KEY=""

# ---------------------------------------------------------------------------
# 基础工具函数
# ---------------------------------------------------------------------------
log()  { printf '%s\n' "$*"; }
warn() { printf '⚠️  %s\n' "$*" >&2; }
die()  { printf '❌ %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
用法: sudo bash install.sh [版本号] [-y|--yes] [-f|--force] [--firewall] [-h|--help]

  版本号        目标 Access Server 版本，默认 3.2.1，形如 2.13.1
  -y, --yes     跳过交互确认
  -f, --force   即使已是指定版本也强制重装
  --firewall    系统无活动防火墙时，自动安装并启用 ufw/firewalld 并放行端口
                （默认不启用，避免把自己锁在门外）
  --license KEY 安装时直接激活订阅 key（原样透传给官方安装脚本）
  --no-license-fix
                授权为 0 时不自动移除订阅（默认会自动回落到免费 2 连接）
  -h, --help    显示本帮助

环境变量:
  SWAP_SIZE_MB  需要创建 swap 时的大小（MB），默认 1024
  BACKUP_DIR    配置备份存放目录，默认 /root
USAGE
}

# ---------------------------------------------------------------------------
# 0. 前置检查
# ---------------------------------------------------------------------------
require_root() {
  if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    # 有些精简系统（容器镜像 / 部分 VPS 模板）没装 sudo，
    # 提示里同时给出 su - 这条退路，别让人卡在 command not found 上
    die "需要使用 root 运行（已是 root 直接跑，否则用 su - 或 sudo）"
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -y|--yes)
        AUTO_YES=true
        ;;
      -f|--force)
        FORCE=true
        ;;
      --firewall)
        SETUP_FIREWALL=true
        ;;
      --no-license-fix)
        AUTO_FIX_LICENSE=false
        ;;
      --license)
        shift
        AS_LICENSE_KEY="${1:-}"
        [[ -n "$AS_LICENSE_KEY" ]] || die "--license 后面需要跟一个激活 key"
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      -*)
        die "未知参数: $1（使用 -h 查看帮助）"
        ;;
      *)
        if [[ "$VERSION_SET" == true ]]; then
          die "只能指定一个版本号，当前已指定 $TARGET_AS_VERSION，又收到 $1"
        fi
        TARGET_AS_VERSION="$1"
        VERSION_SET=true
        ;;
    esac
    shift
  done

  # 版本号格式校验，防止 -h 之类被误当作版本号传给官方安装脚本
  if [[ ! "$TARGET_AS_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    die "版本号格式不正确: '$TARGET_AS_VERSION'（应形如 3.2.1）"
  fi

  # swap 大小校验
  if [[ ! "$SWAP_SIZE_MB" =~ ^[0-9]+$ ]] || [[ "$SWAP_SIZE_MB" -le 0 ]]; then
    die "SWAP_SIZE_MB 必须是正整数，当前值: '$SWAP_SIZE_MB'"
  fi
}

setup_logging() {
  if [[ -d /var/log ]] && [[ -w /var/log ]]; then
    exec > >(tee -a "$LOG_FILE") 2>&1
    log "日志同步写入: $LOG_FILE"
  fi
}

# ---------------------------------------------------------------------------
# 版本探测与确认
# ---------------------------------------------------------------------------
get_installed_version() {
  if command -v dpkg-query >/dev/null 2>&1 && dpkg -s openvpn-as >/dev/null 2>&1; then
    dpkg-query -W -f='${Version}\n' openvpn-as 2>/dev/null
  elif command -v rpm >/dev/null 2>&1 && rpm -q openvpn-as >/dev/null 2>&1; then
    rpm -q --qf "%{VERSION}" openvpn-as 2>/dev/null
  else
    echo ""
  fi
}

# 从 /dev/tty 读取确认；无终端或超时未输入时返回非 0
CONFIRM_TIMEOUT=${CONFIRM_TIMEOUT:-60}

ask_confirm() {
  local prompt="$1" reply=""
  # 先确认 /dev/tty 真的能打开，避免 cron/CI 环境下卡死
  if [[ -r /dev/tty ]] && { : < /dev/tty; } 2>/dev/null; then
    if ! read -r -t "$CONFIRM_TIMEOUT" -p "$prompt" reply < /dev/tty; then
      printf '\n' >&2
      return 1
    fi
    [[ "$reply" =~ ^[Yy]$ ]]
  else
    return 1
  fi
}

# 归一化版本号：去掉 dpkg epoch(2:) 与构建后缀(-d0affc91-Debian13)
# 例: 2:3.2.1-d0affc91-Debian13 -> 3.2.1
normalize_version() {
  local v="${1#*:}"
  printf '%s\n' "${v%%-*}"
}

confirm_switch_if_needed() {
  local current_ver cur_base tgt_base
  current_ver=$(get_installed_version)

  if [[ -n "$current_ver" ]]; then
    IS_FRESH_INSTALL=false
    cur_base=$(normalize_version "$current_ver")
    tgt_base=$(normalize_version "$TARGET_AS_VERSION")

    # 已是指定版本（忽略构建后缀），避免无意义地备份 + 解锁 + 重装
    if [[ "$cur_base" == "$tgt_base" ]] && [[ "$FORCE" == false ]]; then
      log "======================================================================"
      log "当前已安装版本: ${current_ver}"
      log "目标版本      : ${TARGET_AS_VERSION}"
      log ""
      log "两者主版本号一致，无需切换（官方安装脚本也会输出 'Nothing to do'）。"
      log "如需强制重装/修复，请追加 --force 参数。"
      log "======================================================================"
      exit 0
    fi

    log "======================================================================"
    log "⚠️  检测到系统已安装 OpenVPN Access Server"
    log "   当前版本: ${current_ver}"
    log "   目标版本: ${TARGET_AS_VERSION}"
    if [[ "$cur_base" == "$tgt_base" ]]; then
      log "   操作说明: 版本一致，但因指定了 --force，将强制执行重装。"
    else
      log "   操作说明: 脚本将先备份 ${AS_ETC}，再进行版本切换。"
      log "            (注意: 跨大版本降级可能导致极少数新版配置项不兼容)"
    fi
    log "======================================================================"

    if [[ "$AUTO_YES" == false ]]; then
      if ! ask_confirm "确认要执行平滑版本切换吗？[y/N]: "; then
        warn "未获得确认，已取消操作。如需跳过确认请传入 -y 参数。"
        exit 1
      fi
    fi
  else
    IS_FRESH_INSTALL=true
    log "======================================================================"
    log "未检测到已安装的 OpenVPN Access Server，将执行全新安装 (${TARGET_AS_VERSION})"
    log "即将执行的操作:"
    log "  1. 如无 swap，创建 ${SWAP_SIZE_MB}MB swap 文件"
    if [[ "$SETUP_FIREWALL" == true ]]; then
      log "  2. 无活动防火墙时自动安装并启用，放行 SSH/943/443/1194（不会关闭已有防火墙）"
    else
      log "  2. 仅在已有防火墙中放行 943/tcp、443/tcp、1194/udp（不会关闭也不会新建防火墙）"
    fi
    log "  3. 下载并运行官方安装脚本"
    log "  4. 安装完成后锁定版本，防止被自动升级"
    log "======================================================================"

    if [[ "$AUTO_YES" == false ]]; then
      if ! ask_confirm "确认继续吗？[y/N]: "; then
        warn "未获得确认，已取消操作。如需跳过确认请传入 -y 参数。"
        exit 1
      fi
    fi
  fi
}

# ---------------------------------------------------------------------------
# 备份
# ---------------------------------------------------------------------------
backup_existing_config() {
  if [[ ! -d "$AS_ETC" ]]; then
    log "未发现 ${AS_ETC}，跳过配置备份。"
    return 0
  fi

  local backup_file="${BACKUP_DIR}/openvpn_as_backup_$(date +%Y%m%d_%H%M%S)_$$.tar.gz"

  # 排除体积大且可再生的内容；配置(as.conf)、证书(certs)、用户库(db) 必须保留
  local excludes=(
    --exclude='etc/log'
    --exclude='etc/logs'
    --exclude='etc/tmp'
    --exclude='etc/cache'
  )

  log "正在备份现有配置与证书至 ${backup_file} ..."

  local d
  for d in log logs tmp cache; do
    if [[ -d "${AS_ETC}/${d}" ]]; then
      log "  已排除 ${AS_ETC}/${d}（$(du -sh "${AS_ETC}/${d}" 2>/dev/null | awk '{print $1}')）"
    fi
  done

  if tar --warning=no-file-ignored "${excludes[@]}" -czf "$backup_file" -C "$AS_HOME" etc 2>/dev/null \
     || tar "${excludes[@]}" -czf "$backup_file" -C "$AS_HOME" etc 2>/dev/null; then
    if [[ -s "$backup_file" ]]; then
      local size_mb
      size_mb=$(du -sm "$backup_file" 2>/dev/null | awk '{print $1}')
      log "备份完成: $(du -h "$backup_file" | awk '{print $1}')"

      # 体积异常时给出占用排行，便于定位是哪些目录撑大的
      if [[ "${size_mb:-0}" -gt 100 ]]; then
        warn "备份体积 ${size_mb}MB 偏大，${AS_ETC} 下占用最大的目录:"
        du -sh "${AS_ETC}"/* 2>/dev/null | sort -rh | head -5 | sed 's/^/    /'
      fi
      return 0
    fi
  fi

  rm -f "$backup_file"
  die "配置备份失败，为避免数据丢失已中止操作。请检查磁盘空间与 ${AS_ETC} 权限。"
}

# ---------------------------------------------------------------------------
# Swap
# ---------------------------------------------------------------------------
ensure_swap() {
  if ! command -v free >/dev/null 2>&1; then
    warn "系统缺少 free 命令，跳过 swap 检测。"
    return 0
  fi

  local has_swap
  has_swap=$(free -m 2>/dev/null | awk '/^Swap:/ {print $2+0}')

  if [[ "${has_swap:-0}" -gt 0 ]]; then
    log "Swap 已存在 (${has_swap}MB)，跳过创建。"
    return 0
  fi

  log "正在创建 ${SWAP_SIZE_MB}MB Swap 文件..."

  # 此处已确认系统无活动 swap，/swapfile 不可能正在被使用，可安全重建
  rm -f /swapfile

  local fs_type
  fs_type=$(stat -f -c %T / 2>/dev/null || echo unknown)

  if [[ "$fs_type" == "btrfs" ]]; then
    # btrfs 上 fallocate 产生的文件无法 swapon，必须用 dd 真实写入
    log "检测到 btrfs 根分区，使用 dd 创建 swap 文件..."
    dd if=/dev/zero of=/swapfile bs=1M count="$SWAP_SIZE_MB" status=none
  else
    fallocate -l "${SWAP_SIZE_MB}M" /swapfile 2>/dev/null \
      || dd if=/dev/zero of=/swapfile bs=1M count="$SWAP_SIZE_MB" status=none
  fi

  chmod 600 /swapfile
  mkswap /swapfile >/dev/null
  swapon /swapfile

  if ! grep -qE '^[[:space:]]*/swapfile[[:space:]]' /etc/fstab; then
    printf '/swapfile none swap sw 0 0\n' >> /etc/fstab
  fi

  # 持久化 swappiness，避免重启后失效
  printf 'vm.swappiness=10\n' > /etc/sysctl.d/99-openvpn-as-swap.conf
  sysctl -p /etc/sysctl.d/99-openvpn-as-swap.conf >/dev/null 2>&1 || true

  log "Swap 已启用并写入 /etc/fstab。"
}

# ---------------------------------------------------------------------------
# 防火墙：放行端口，而不是关闭防火墙
# ---------------------------------------------------------------------------
# 探测 SSH 端口，避免启用防火墙后把自己锁在门外
detect_ssh_port() {
  local p=""
  if command -v ss >/dev/null 2>&1; then
    p=$(ss -lntp 2>/dev/null | awk '/sshd/ {print $4}' | sed 's/.*://' | grep -E '^[0-9]+$' | sort -u | head -1 || true)
  fi
  if [[ -z "$p" ]] && command -v netstat >/dev/null 2>&1; then
    p=$(netstat -lntp 2>/dev/null | awk '/sshd/ {print $4}' | sed 's/.*://' | grep -E '^[0-9]+$' | sort -u | head -1 || true)
  fi
  if [[ -z "$p" ]] && [[ -r /etc/ssh/sshd_config ]]; then
    p=$(grep -iE '^[[:space:]]*Port[[:space:]]+' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | head -1 || true)
  fi
  printf '%s\n' "${p:-22}"
}

# ---------------------------------------------------------------------------
# 转发与 NAT：Access Server 的客户端要出网，必须同时满足
#   1) 内核 ip_forward=1    2) FORWARD 放行    3) 出口方向 MASQUERADE
# ufw --force enable 会 flush 掉 AS 启动时自己写进 iptables 的 MASQUERADE，
# 而 ufw 默认 forward 是 DROP —— 只放行端口的话，客户端会「连上但完全没网」。
# ---------------------------------------------------------------------------
as_tun_subnets() {
  local s
  s=$(ip -4 route show 2>/dev/null | awk '/dev as0t/{print $1}' | sort -u | tr '\n' ' ')
  [[ -z "$s" ]] && s="172.27.224.0/21 172.27.232.0/21"
  printf '%s' "$s"
}

nat_ready() {
  local subnets s
  subnets=$(as_tun_subnets)
  for s in $subnets; do
    iptables -t nat -S POSTROUTING 2>/dev/null | grep -q -- "-s ${s} .*MASQUERADE" || return 1
  done
  return 0
}

# ufw reload 是「追加」而不是「替换」*nat 段，多跑几次就会堆一串重复规则。
# 这里把同一网段的多余 MASQUERADE 删掉，只留一条。
dedupe_nat() {
  local iface s n
  iface=$(ip route 2>/dev/null | awk '/^default/{print $5; exit}')
  [[ -z "$iface" ]] && return 0
  for s in $(as_tun_subnets); do
    n=$(iptables -t nat -S POSTROUTING 2>/dev/null | grep -c -- "-s ${s} .*MASQUERADE")
    while [[ "${n:-0}" -gt 1 ]]; do
      iptables -t nat -D POSTROUTING -s "$s" -o "$iface" -j MASQUERADE 2>/dev/null || break
      n=$((n - 1))
    done
  done
  return 0
}

firewall_active() {
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    return 0
  fi
  systemctl is-active --quiet firewalld 2>/dev/null && return 0
  return 1
}

# 在 ufw/firewalld 下放开转发并补上 NAT，可重复执行
ensure_vpn_forwarding() {
  local subnets iface s
  subnets=$(as_tun_subnets)
  iface=$(ip route 2>/dev/null | awk '/^default/{print $5; exit}')
  if [[ -z "$iface" ]]; then
    warn "未找到默认出口网卡，无法配置 NAT。"
    return 1
  fi

  if command -v ufw >/dev/null 2>&1; then
    local changed=false
    if [[ -f /etc/default/ufw ]] && ! grep -q '^DEFAULT_FORWARD_POLICY="ACCEPT"' /etc/default/ufw; then
      cp -a /etc/default/ufw "/etc/default/ufw.bak.$$" 2>/dev/null || true
      sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="ACCEPT"/' /etc/default/ufw
      log "  已放开 ufw 转发（DEFAULT_FORWARD_POLICY=ACCEPT）"
      changed=true
    fi

    if [[ -f /etc/ufw/before.rules ]] && ! grep -q 'OPENVPN_AS_NAT' /etc/ufw/before.rules; then
      cp -a /etc/ufw/before.rules "/etc/ufw/before.rules.bak.$$" 2>/dev/null || true
      {
        echo '# OPENVPN_AS_NAT: 客户端出网所需 NAT（ufw 会 flush iptables，只能写在这里）'
        echo '*nat'
        echo ':POSTROUTING ACCEPT [0:0]'
        for s in $subnets; do
          echo "-A POSTROUTING -s ${s} -o ${iface} -j MASQUERADE"
        done
        echo 'COMMIT'
        echo ''
        cat /etc/ufw/before.rules
      } > /etc/ufw/before.rules.new
      mv /etc/ufw/before.rules.new /etc/ufw/before.rules
      chmod 640 /etc/ufw/before.rules 2>/dev/null || true
      log "  已写入 MASQUERADE 规则: ${subnets}-> ${iface}"
      changed=true
    fi

    # reload 会把 *nat 段再追加一遍，只在确实改过配置时才 reload
    if [[ "$changed" == true ]] && ufw status 2>/dev/null | grep -qi "Status: active"; then
      ufw reload >/dev/null 2>&1 || true
    fi
    dedupe_nat
  fi

  if systemctl is-active --quiet firewalld 2>/dev/null; then
    firewall-cmd --permanent --add-masquerade >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
    log "  已在 firewalld 开启 masquerade"
  fi

  if nat_ready; then
    log "  NAT 就绪: ${subnets}-> ${iface}"
    return 0
  fi
  warn "未确认到 MASQUERADE 规则，客户端可能「能连上但打不开网页」。"
  return 1
}

# 安装并启用 ufw（仅 Debian/Ubuntu）
enable_ufw() {
  if ! command -v ufw >/dev/null 2>&1; then
    if ! command -v apt-get >/dev/null 2>&1; then
      warn "当前系统无 apt-get，无法自动安装 ufw。请手动配置防火墙。"
      return 1
    fi
    log "  正在安装 ufw..."
    apt-get update -qq >/dev/null 2>&1 || true
    if ! apt-get install -y ufw >/dev/null 2>&1; then
      warn "ufw 安装失败，已跳过防火墙配置（不影响 VPN 使用）。"
      return 1
    fi
  fi

  local ssh_port
  ssh_port=$(detect_ssh_port)
  log "  放行 SSH 端口 ${ssh_port}/tcp（防止被锁在门外）"
  ufw allow "${ssh_port}/tcp" >/dev/null 2>&1

  local p
  for p in 943 443; do ufw allow "${p}/tcp" >/dev/null 2>&1; done
  ufw allow 1194/udp >/dev/null 2>&1

  ufw default deny incoming >/dev/null 2>&1
  ufw default allow outgoing >/dev/null 2>&1

  # flush 之前先把转发与 NAT 备好，再 enable，避免客户端只能连不能上
  ensure_vpn_forwarding || true
  ufw --force enable >/dev/null 2>&1
  ensure_vpn_forwarding || true

  log "  ufw 已启用，当前规则:"
  ufw status 2>/dev/null | sed 's/^/    /'
  return 0
}

# 安装并启用 firewalld（仅 RHEL 系）
enable_firewalld() {
  if ! command -v firewall-cmd >/dev/null 2>&1; then
    if command -v dnf >/dev/null 2>&1; then
      dnf install -y firewalld >/dev/null 2>&1 || { warn "firewalld 安装失败，已跳过。"; return 1; }
    elif command -v yum >/dev/null 2>&1; then
      yum install -y firewalld >/dev/null 2>&1 || { warn "firewalld 安装失败，已跳过。"; return 1; }
    else
      warn "当前系统无 dnf/yum，无法自动安装 firewalld。请手动配置防火墙。"
      return 1
    fi
  fi

  systemctl enable --now firewalld >/dev/null 2>&1 || true

  local ssh_port
  ssh_port=$(detect_ssh_port)
  log "  放行 SSH 端口 ${ssh_port}/tcp（防止被锁在门外）"

  firewall-cmd --permanent --add-port="${ssh_port}/tcp" >/dev/null 2>&1
  firewall-cmd --permanent --add-port=943/tcp --add-port=443/tcp --add-port=1194/udp >/dev/null 2>&1
  firewall-cmd --reload >/dev/null 2>&1

  ensure_vpn_forwarding || true

  log "  firewalld 已启用，放行: ${ssh_port}/tcp, 943/tcp, 443/tcp, 1194/udp"
  return 0
}

open_required_ports() {
  local ports_tcp="943 443" ports_udp="1194"
  local handled=false

  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    log "检测到 ufw 已启用，放行所需端口..."
    for p in $ports_tcp; do ufw allow "${p}/tcp" >/dev/null; done
    for p in $ports_udp; do ufw allow "${p}/udp" >/dev/null; done
    handled=true
  fi

  if systemctl is-active --quiet firewalld 2>/dev/null; then
    log "检测到 firewalld 已启用，放行所需端口..."
    firewall-cmd --permanent \
      --add-port=943/tcp --add-port=443/tcp --add-port=1194/udp >/dev/null
    firewall-cmd --reload >/dev/null
    handled=true
  fi

  if [[ "$handled" == true ]]; then
    log "端口放行完成: 943/tcp, 443/tcp, 1194/udp"
    # 防火墙已存在时，AS 的 MASQUERADE 可能早被它 flush 掉了，这里补齐
    ensure_vpn_forwarding || true
    return 0
  fi

  # 没有任何活动防火墙
  if [[ "$SETUP_FIREWALL" != true ]]; then
    log "未检测到活动防火墙，跳过端口配置（脚本不会关闭任何防火墙）。"
    log "如需自动安装并启用防火墙，请追加 --firewall 参数。"
    return 0
  fi

  log "未检测到活动防火墙，正在按 --firewall 要求启用..."
  if command -v apt-get >/dev/null 2>&1; then
    enable_ufw || true
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    enable_firewalld || true
  else
    warn "未识别到包管理器，无法自动配置防火墙。"
  fi
}

# ---------------------------------------------------------------------------
# 版本锁定
# ---------------------------------------------------------------------------
unlock_as_version() {
  log "检查并解除旧版本锁定..."
  if command -v apt-mark >/dev/null 2>&1; then
    apt-mark unhold openvpn-as ovpn-dkms openvpn-dco-dkms >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf versionlock delete openvpn-as >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum versionlock delete openvpn-as >/dev/null 2>&1 || true
  fi
}

lock_as_version() {
  log "正在锁定 openvpn-as 版本，防止自动升级..."
  if command -v apt-mark >/dev/null 2>&1; then
    if apt-mark hold openvpn-as >/dev/null 2>&1; then
      log "版本已锁定 (apt-mark hold)。"
    else
      warn "apt-mark hold 失败，请手动执行: apt-mark hold openvpn-as"
    fi
  elif command -v dnf >/dev/null 2>&1; then
    if dnf versionlock add openvpn-as >/dev/null 2>&1; then
      log "版本已锁定 (dnf versionlock)。"
    else
      warn "dnf versionlock 失败，可能未安装 python3-dnf-plugin-versionlock，请手动确认。"
    fi
  elif command -v yum >/dev/null 2>&1; then
    if yum versionlock add openvpn-as >/dev/null 2>&1; then
      log "版本已锁定 (yum versionlock)。"
    else
      warn "yum versionlock 失败，可能未安装 yum-plugin-versionlock，请手动确认。"
    fi
  else
    warn "未识别到包管理器，请手动锁定 openvpn-as 版本。"
  fi
}

# ---------------------------------------------------------------------------
# 安装
# ---------------------------------------------------------------------------
install_as() {
  local installer
  installer=$(mktemp /tmp/openvpn-as-install.XXXXXX) || die "无法创建临时文件"

  log "正在下载官方安装脚本..."
  # 先下载再执行：避免 curl 失败时 bash 执行空脚本却返回 0，导致失败被伪装成成功
  if ! curl -fsSL --retry 3 --connect-timeout 15 \
        -o "$installer" https://packages.openvpn.net/as/install.sh; then
    rm -f "$installer"
    die "下载官方安装脚本失败，请检查网络或代理设置。"
  fi

  if [[ ! -s "$installer" ]]; then
    rm -f "$installer"
    die "下载的安装脚本为空，已中止。"
  fi

  if ! head -n 1 "$installer" | grep -qE '^#!.*(ba)?sh'; then
    rm -f "$installer"
    die "下载内容不是有效的 shell 脚本（可能被代理/网关劫持），已中止。"
  fi

  log "安装脚本已下载至 ${installer} ($(du -h "$installer" | awk '{print $1}'))"

  local rc=0
  # 官方脚本支持 --license KEY：有订阅的人不必装完再进网页激活
  local installer_args=(--yes --as-version "$TARGET_AS_VERSION")
  if [[ -n "$AS_LICENSE_KEY" ]]; then
    installer_args+=(--license "$AS_LICENSE_KEY")
    log "已附带订阅 key（长度 ${#AS_LICENSE_KEY}），安装时一并激活。"
  fi
  bash "$installer" "${installer_args[@]}" || rc=$?
  rm -f "$installer"

  if [[ $rc -ne 0 ]]; then
    die "官方安装脚本执行失败（退出码 ${rc}），请查看上方输出。配置备份仍在 /root 下。"
  fi
}

# ---------------------------------------------------------------------------
# 收尾校验
# ---------------------------------------------------------------------------
# 检查 UDP daemon 端口是否已持久化到配置库
# AS 会按 configdb 重建 daemon；若缺少 vpn.server.daemon.udp.port，
# 服务一旦重启，1194 就会消失（官方安装脚本存在此缺陷）
ensure_udp_daemon() {
  local sacli="${AS_HOME}/scripts/sacli"
  if [[ ! -x "$sacli" ]]; then
    warn "未找到 sacli，跳过 UDP daemon 检查。"
    return 0
  fi

  local udp_port
  udp_port=$("$sacli" ConfigQuery 2>/dev/null \
    | sed -n 's/.*"vpn.server.daemon.udp.port": *"\([0-9]*\)".*/\1/p' \
    | head -1 || true)

  if [[ -n "$udp_port" ]]; then
    log "✅ UDP daemon 端口已持久化: ${udp_port}"
    return 0
  fi

  warn "配置库缺少 vpn.server.daemon.udp.port，服务重启后 UDP 端口将不再监听。"
  log "  正在补写配置为 1194 并重启服务..."
  if "$sacli" --key vpn.server.daemon.udp.port --value 1194 ConfigPut >/dev/null 2>&1 \
     && "$sacli" start >/dev/null 2>&1; then
    log "✅ 已补写 UDP 端口 1194"
    return 0
  fi

  warn "自动修复失败，请手动执行:"
  warn "  ${sacli} --key vpn.server.daemon.udp.port --value 1194 ConfigPut && ${sacli} start"
  return 1
}

# 读取 LicUsage 的配额数字；读不到时输出空
license_limit() {
  local sacli="${AS_HOME}/scripts/sacli" usage
  usage=$("$sacli" LicUsage 2>/dev/null | tr -d ' \n' || true)
  printf '%s' "$usage" | sed -n 's/.*,\([0-9][0-9]*\).*/\1/p' || true
}

# 解析 sacli SubscriptionStatus（Python dict 字面量），输出 KEY=VALUE 行
# 没有订阅记录时输出为空并返回 1
license_probe() {
  local sacli="${AS_HOME}/scripts/sacli" raw
  [[ -x "$sacli" ]] || return 1
  command -v python3 >/dev/null 2>&1 || return 1

  raw=$("$sacli" SubscriptionStatus 2>/dev/null || true)
  [[ -n "$raw" ]] || return 1

  printf '%s\n' "$raw" | python3 -c '
import ast, sys

raw = sys.stdin.read().strip()
if not raw:
    sys.exit(1)
try:
    info = ast.literal_eval(raw)
except (ValueError, SyntaxError):
    sys.exit(1)
if not isinstance(info, dict) or not info:
    sys.exit(1)

for key in ("name", "state", "cc_limit", "max_cc", "total_cc",
            "fallback_cc", "updates_failed", "error"):
    val = info.get(key)
    if isinstance(val, bool):
        val = "true" if val else "false"
    print("%s=%s" % (key, "" if val is None else val))
' 2>/dev/null | tr -d '\r'
}

# 移除 zero-connections 占位订阅，回落到未授权状态（免费 2 个连接）
fix_zero_license() {
  local sacli="${AS_HOME}/scripts/sacli" limit

  log "检测到零连接占位授权（Linux zero connections），自动回落到免费 2 连接..."
  if ! "$sacli" --method DELETE --url 'api/license/subscription' --value '' apicall >/dev/null 2>&1; then
    warn "移除零连接订阅失败，手动执行："
    warn "  ${sacli} --method DELETE --url 'api/license/subscription' --value '' apicall"
    warn "  ${sacli} start"
    return 1
  fi

  # 让 daemon 重新读取授权，否则内存里仍是 0 个座位
  "$sacli" start >/dev/null 2>&1 || warn "sacli start 返回非 0，稍后校验会再确认一次。"

  limit=$(license_limit)
  if [[ -n "$limit" ]] && [[ "$limit" -gt 0 ]]; then
    log "✅ 已回落免费额度：可用连接 ${limit}"
    return 0
  fi

  warn "移除后配额仍为 ${limit:-未知}，请手动执行 ${sacli} LicUsage 确认。"
  return 1
}

# 检查授权；配额为 0 时自动移除 zero-connections 占位订阅
check_license() {
  local sacli="${AS_HOME}/scripts/sacli"
  [[ -x "$sacli" ]] || return 0

  local probe name="" state="" cc="" limit name_lc
  probe=$(license_probe || true)
  if [[ -n "$probe" ]]; then
    while IFS='=' read -r k v; do
      case "$k" in
        name)     name="$v" ;;
        state)    state="$v" ;;
        cc_limit) cc="$v" ;;
      esac
    done <<< "$probe"
  fi

  # 只有“挂了一条 0 座位的订阅”才走自动修复；未授权状态（无订阅）由下面的 LicUsage 判断
  if [[ -n "$name" ]] && [[ "$cc" == "0" ]]; then
    warn "授权配额为 0：name='${name}' state='${state}'"
    name_lc=$(printf '%s' "$name" | tr 'A-Z' 'a-z')

    if [[ "$AUTO_FIX_LICENSE" != true ]]; then
      warn "  已指定 --no-license-fix，跳过自动修复。手动回落到免费额度："
      warn "    ${sacli} --method DELETE --url 'api/license/subscription' --value '' apicall"
      warn "    ${sacli} start"
      return 1
    fi

    case "$name_lc" in
      *zero*connection*)
        fix_zero_license && return 0
        return 1
        ;;
    esac

    warn "  这条订阅不是 'zero connections' 占位授权，没有自动删除。"
    warn "  请到后台 Configuration → Activation 确认这条订阅的归属后再处理。"
    return 1
  fi

  limit=$(license_limit)
  if [[ -z "$limit" ]]; then
    warn "无法读取许可证状态，跳过检查。"
    return 0
  fi

  if [[ "$limit" -eq 0 ]]; then
    warn "许可证允许的连接数为 0，客户端连接会被拒绝（AUTH_FAILED: license failure）。"
    warn "  回落到免费额度(2 个连接)可执行:"
    warn "    ${sacli} --method DELETE --url 'api/license/subscription' --value '' apicall"
    warn "    ${sacli} start"
    return 1
  fi

  if [[ -n "$name" ]]; then
    log "✅ 可用连接数: ${limit}（订阅: ${name} / ${state}）"
  else
    log "✅ 可用连接数: ${limit}（未授权免费额度）"
  fi
  return 0
}

# 列出正在监听的 943/443/1194
detect_listeners() {
  if command -v ss >/dev/null 2>&1; then
    ss -lntu 2>/dev/null | awk 'NR>1 {print $5}' | grep -oE ':(943|443|1194)$' | sort -u | tr '\n' ' '
  elif command -v netstat >/dev/null 2>&1; then
    netstat -lntu 2>/dev/null | awk 'NR>2 {print $4}' | grep -oE ':(943|443|1194)$' | sort -u | tr '\n' ' '
  fi
}

verify_deployment() {
  local ok=true

  if systemctl is-active --quiet openvpnas 2>/dev/null; then
    log "✅ openvpnas 服务运行中"
  else
    warn "openvpnas 服务未运行，请执行: systemctl status openvpnas"
    ok=false
  fi

  # 先确认 UDP 配置已持久化（可能触发一次重启），再做端口检查
  ensure_udp_daemon || ok=false

  # 服务可能刚被上面的 ensure_udp_daemon 重启，给最多 8 秒启动时间再判定
  local listeners="" i
  for i in 1 2 3 4 5; do
    listeners=$(detect_listeners)
    if [[ "$listeners" == *":943"* ]] && [[ "$listeners" == *":1194"* ]]; then
      break
    fi
    if [[ "$i" -lt 5 ]]; then
      sleep 2
    fi
  done

  if [[ -n "$listeners" ]]; then
    log "✅ 已监听端口: ${listeners}"
  else
    warn "未检测到 943/443/1194 端口监听，服务可能仍在初始化。"
    ok=false
  fi

  if [[ "$listeners" != *":1194"* ]]; then
    warn "UDP 1194 未监听，客户端可能无法通过默认 UDP 方式连接。"
    ok=false
  fi

  check_license || ok=false

  # 防火墙开着但转发/NAT 没放开，客户端能连上却完全没网
  if firewall_active; then
    if ensure_vpn_forwarding; then
      log "✅ 防火墙转发与 NAT 正常（客户端可出网）"
    else
      warn "防火墙已启用，但转发/NAT 未就绪：客户端会「连上却打不开网页」。"
      warn "  手动修复: DEFAULT_FORWARD_POLICY=\"ACCEPT\" + before.rules 里加 MASQUERADE"
      ok=false
    fi
  fi

  [[ "$ok" == true ]]
}

# 从 init.log 中只提取关键凭据行，避免把整份初始化日志刷到终端
extract_credentials() {
  local log="${AS_HOME}/init.log"
  [[ -s "$log" ]] || return 1

  local admin_line client_line pass user pair
  admin_line=$(grep -m1 -E 'Admin[[:space:]]+UI:' "$log" 2>/dev/null | sed 's/^[[:space:]]*//' || true)
  client_line=$(grep -m1 -E 'Client[[:space:]]+UI:' "$log" 2>/dev/null | sed 's/^[[:space:]]*//' || true)
  pass=$(sed -n 's/.*Auto-generated pass = "\([^"]*\)".*/\1/p' "$log" 2>/dev/null | tail -n1 || true)

  if [[ -z "$pass" ]]; then
    # 兜底：匹配 'use the "openvpn" account with "xxx" password'
    pair=$(sed -n 's/.*use the "\([^"]*\)" account with "\([^"]*\)" password.*/\1|\2/p' "$log" 2>/dev/null | tail -n1 || true)
    if [[ -n "$pair" ]]; then
      user="${pair%%|*}"
      pass="${pair##*|}"
    fi
  fi

  [[ -n "${admin_line}${client_line}${pass}" ]] || return 1

  echo "----------------------------------------------------------------------"
  [[ -n "$admin_line"  ]] && echo "  ${admin_line}"
  [[ -n "$client_line" ]] && echo "  ${client_line}"
  if [[ -n "$pass" ]]; then
    echo "  用户名    : ${user:-openvpn}"
    echo "  初始密码  : ${pass}"
    echo "  ⚠️  请登录后立即修改密码"
  else
    echo "  日志中未找到密码，请执行以下命令重置:"
    echo "    sudo ${AS_HOME}/scripts/sacli --user openvpn --new_pass '<新密码>' SetLocalPassword"
  fi
  echo ""
  echo "  ── 后续操作 ──"
  echo "  再次查看凭据: sudo cat ${log}"
  echo "  重置密码    : sudo ${AS_HOME}/scripts/sacli --user openvpn --new_pass '<新密码>' SetLocalPassword"
  echo "  服务状态    : sudo systemctl status openvpnas"
  echo "  完整部署日志: sudo less ${LOG_FILE}"
  return 0
}

show_result() {
  local verified="${1:-true}"

  echo ""
  echo "----------------------------------------------------------------------"
  if [[ "$verified" == true ]]; then
    echo "OpenVPN Access Server ${TARGET_AS_VERSION} 部署/切换完成，版本已锁定。"
  else
    echo "OpenVPN Access Server ${TARGET_AS_VERSION} 已安装，但校验没有全部通过。"
    echo "请先处理上面 ⚠️ 列出的问题再连接客户端；本脚本退出码为 2。"
  fi
  echo "----------------------------------------------------------------------"

  if [[ "$IS_FRESH_INSTALL" == true ]]; then
    if [[ -s "${AS_HOME}/init.log" ]]; then
      echo "首次安装完成，关键凭据如下:"
      if ! extract_credentials; then
        echo "未能从日志中解析出凭据，原始日志末尾 20 行:"
        tail -n 20 "${AS_HOME}/init.log"
      fi
    else
      echo "⚠️  未找到 ${AS_HOME}/init.log。"
      echo "   官方安装脚本可能在后台异步初始化，请稍后执行:"
      echo "     sudo cat ${AS_HOME}/init.log"
      echo "   若始终不存在，可重置管理员密码（账号固定为 openvpn）:"
      echo "     sudo ${AS_HOME}/scripts/sacli --user openvpn --new_pass '<新密码>' SetLocalPassword"
    fi
  else
    echo "本次为版本切换，原有配置与账号已保留。"
    if [[ -s "${AS_HOME}/init.log" ]]; then
      echo ""
      echo "首次安装时的凭据存档如下（若之后改过密码，请以新密码为准）:"
      if ! extract_credentials; then
        echo "未能从日志中解析出凭据，原始日志末尾 20 行:"
        tail -n 20 "${AS_HOME}/init.log"
      fi
    else
      echo "提示: init.log 仅在首次初始化时生成一次，版本切换不会重新生成，"
      echo "      因此该文件不存在或为空属于正常现象。"
      echo "      如已忘记密码，可执行以下命令重置（账号固定为 openvpn）:"
      echo "        sudo ${AS_HOME}/scripts/sacli --user openvpn --new_pass '<新密码>' SetLocalPassword"
      echo "      或直接修改系统账号密码，Web 登录同样生效:"
      echo "        sudo passwd openvpn"
    fi
  fi

  echo "----------------------------------------------------------------------"
}

# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
main() {
  # 先解析参数：-h 应该在任何权限检查之前就能用，
  # 否则非 root 用户连帮助都看不到，只会看到「需要 root」
  parse_args "$@"
  require_root
  setup_logging

  log "目标版本: ${TARGET_AS_VERSION}"

  # 0. 确认
  confirm_switch_if_needed

  # 1. 备份（放在最前面，任何后续失败都不至于丢配置）
  echo "步骤 1/5: 备份现有配置..."
  backup_existing_config

  # 2. Swap
  echo "步骤 2/5: 检查并创建 Swap..."
  ensure_swap

  # 3. 防火墙
  echo "步骤 3/5: 配置防火墙端口..."
  open_required_ports

  # 4. 安装
  echo "步骤 4/5: 安装/切换 OpenVPN Access Server (${TARGET_AS_VERSION})..."
  unlock_as_version
  # 解锁后立刻挂上兜底，任何异常退出都会重新锁定
  trap 'lock_as_version' EXIT
  install_as
  # 成功路径显式锁定，保证输出顺序为「安装 -> 锁定 -> 结果」；随后撤销兜底避免重复执行
  lock_as_version
  trap - EXIT

  # 5. 校验
  echo "步骤 5/5: 校验部署结果..."
  local verified=true
  verify_deployment || verified=false

  show_result "$verified"

  # 校验没过就不要对外报成功，脚本退出码要能反映真实结果
  [[ "$verified" == true ]] || exit 2
}

main "$@"
