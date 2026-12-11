#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "需要使用 root 运行" >&2
  exit 1
fi

SWAP_SIZE_MB=${SWAP_SIZE_MB:-1024}
TARGET_AS_VERSION="3.2.1"
AUTO_YES=false

# 解析参数：支持传入版本号（如 3.2.1）和 -y / --yes 跳过确认
for arg in "$@"; do
  case "$arg" in
    -y|--yes)
      AUTO_YES=true
      ;;
    *)
      TARGET_AS_VERSION="$arg"
      ;;
  esac
done

get_installed_version() {
  if command -v dpkg-query >/dev/null 2>&1 && dpkg -s openvpn-as >/dev/null 2>&1; then
    dpkg-query -W -f='${Version}\n' openvpn-as
  elif command -v rpm >/dev/null 2>&1 && rpm -q openvpn-as >/dev/null 2>&1; then
    rpm -q --qf "%{VERSION}" openvpn-as
  else
    echo ""
  fi
}

confirm_switch_if_needed() {
  local current_ver
  current_ver=$(get_installed_version)

  if [[ -n "$current_ver" ]]; then
    echo "======================================================================"
    echo "⚠️  检测到系统已安装 OpenVPN Access Server"
    echo "   当前版本: ${current_ver}"
    echo "   目标版本: ${TARGET_AS_VERSION}"
    echo "   操作说明: 脚本将自动备份 /usr/local/openvpn_as/etc 配置后进行版本切换。"
    echo "            (注意: 跨大版本降级可能导致极少数新版配置项不兼容)"
    echo "======================================================================"

    if [[ "$AUTO_YES" == false ]]; then
      if [[ -r /dev/tty ]]; then
        read -r -p "确认要执行平滑版本切换吗？[y/N]: " reply < /dev/tty
      else
        echo "非交互式终端，默认取消操作。如需跳过确认，请传入 -y 参数。" >&2
        exit 1
      fi
      if [[ ! "$reply" =~ ^[Yy]$ ]]; then
        echo "已取消操作。"
        exit 0
      fi
    fi
  else
    echo "未检测到已安装的 OpenVPN Access Server，将执行全新安装 (${TARGET_AS_VERSION})..."
  fi
}

ensure_swap() {
  local has_swap
  has_swap=$(free -m | awk '/Swap/ {print $2}')
  if [[ "$has_swap" -eq 0 ]]; then
    echo "正在创建 ${SWAP_SIZE_MB}MB Swap 文件..."
    fallocate -l "${SWAP_SIZE_MB}M" /swapfile || dd if=/dev/zero of=/swapfile bs=1M count="${SWAP_SIZE_MB}"
    chmod 600 /swapfile
    mkswap /swapfile >/dev/null
    swapon /swapfile
    if ! grep -q '^/swapfile' /etc/fstab; then
      echo '/swapfile none swap sw 0 0' >> /etc/fstab
    fi
    sysctl vm.swappiness=10 >/dev/null || true
    echo "Swap 已启用。"
  else
    echo "Swap 已存在，跳过创建。"
  fi
}

disable_firewall() {
  echo "正在禁用防火墙..."
  if command -v ufw >/dev/null 2>&1; then
    ufw disable || true
    systemctl stop ufw >/dev/null 2>&1 || true
    systemctl disable ufw >/dev/null 2>&1 || true
  fi
  if systemctl list-unit-files | grep -q '^firewalld'; then
    systemctl stop firewalld >/dev/null 2>&1 || true
    systemctl disable firewalld >/dev/null 2>&1 || true
  fi
  echo "防火墙处理完成。"
}

unlock_as_version() {
  echo "检查并解除旧版本锁定..."
  if command -v apt-mark >/dev/null 2>&1; then
    apt-mark unhold openvpn-as ovpn-dkms openvpn-dco-dkms >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum versionlock delete openvpn-as kmod-ovpn kmod-ovpn-dco >/dev/null 2>&1 || true
  fi
}

lock_as_version() {
  echo "正在锁定 openvpn-as 版本，防止自动升级..."
  if command -v apt-mark >/dev/null 2>&1; then
    apt-mark hold openvpn-as >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum versionlock add openvpn-as >/dev/null 2>&1 || true
  fi
}

backup_existing_config() {
  if [ -d "/usr/local/openvpn_as/etc" ]; then
    local backup_file="/root/openvpn_as_backup_$(date +%Y%m%d_%H%M%S).tar.gz"
    echo "正在备份现有配置与证书至 ${backup_file} ..."
    tar --warning=no-file-ignored -czf "${backup_file}" -C /usr/local/openvpn_as etc 2>/dev/null || tar -czf "${backup_file}" -C /usr/local/openvpn_as etc
  fi
}

# 0. 检测是否已安装并提示确认
confirm_switch_if_needed

echo "步骤 1/4: 检查并创建 Swap..."
ensure_swap

echo "步骤 2/4: 禁用防火墙..."
disable_firewall

echo "步骤 3/4: 准备安装/切换 OpenVPN Access Server (${TARGET_AS_VERSION})..."
backup_existing_config
unlock_as_version

echo "步骤 4/4: 下载并执行官方安装脚本..."
bash <(curl -fsSL https://packages.openvpn.net/as/install.sh) --yes --as-version "${TARGET_AS_VERSION}"
lock_as_version

echo ""
echo "----------------------------------------------------------------------"
echo "OpenVPN Access Server ${TARGET_AS_VERSION} 部署/切换并锁定完成！"
if [ -f "/usr/local/openvpn_as/init.log" ]; then
  echo "初始化日志及登录凭据如下（若为版本切换，请继续使用原有账号密码）："
  echo "----------------------------------------------------------------------"
  cat /usr/local/openvpn_as/init.log
else
  echo "未找到 init.log（如果是版本切换，原有配置与账号已保留）。"
fi
echo "----------------------------------------------------------------------"
