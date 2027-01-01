#!/usr/bin/env bash
# 改完代码跑一下：shell 语法 + Python 语法 + 关键配置项还在不在
#
#   bash scripts/check.sh
#
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

fail=0
ok()   { printf '  \033[32m✓\033[0m %s\n' "$1"; }
bad()  { printf '  \033[31m✗\033[0m %s\n' "$1"; fail=1; }

echo "shell 语法"
for f in install.sh openvpn-ce.sh install-panel.sh scripts/check.sh; do
  [[ -f "$f" ]] || { bad "$f 不存在"; continue; }
  if bash -n "$f" 2>/dev/null; then ok "$f"; else bad "$f"; bash -n "$f"; fi
done

echo "python 语法"
if python3 -m py_compile openvpn-panel.py 2>/dev/null; then
  ok "openvpn-panel.py"
else
  bad "openvpn-panel.py"
  python3 -m py_compile openvpn-panel.py
fi

echo "关键配置项"
# 这些是踩过坑的地方，被误删会静默失效，所以卡一道
check_grep() {
  local pattern="$1" file="$2" desc="$3"
  if grep -q "$pattern" "$file" 2>/dev/null; then ok "$desc"; else bad "$desc（$file 里找不到 $pattern）"; fi
}
check_grep 'auth-user-pass-verify'        openvpn-ce.sh   "服务端认证脚本已挂上"
check_grep 'auth-user-pass-optional'      openvpn-ce.sh   "免密名单需要 optional"
check_grep 'status .*openvpn-status.log'  openvpn-ce.sh   "status 文件（面板在线连接依赖）"
check_grep 'push "route'                  openvpn-ce.sh   "路由走服务端 push"
check_grep 'os.chown'                     openvpn-ce.sh   "认证脚本降权后仍能写用户表"
check_grep 'HEADER,CLIENT_LIST\|CLIENT_LIST,' openvpn-panel.py "状态解析兼容 2/3 版格式"
# 防火墙这段踩过大坑：只放行端口不放开转发，客户端「连上但没网」
check_grep 'DEFAULT_FORWARD_POLICY'       install.sh      "启用 ufw 时必须放开转发"
check_grep 'OPENVPN_AS_NAT'               install.sh      "必须写入 MASQUERADE 规则"
check_grep 'ensure_vpn_forwarding'        install.sh      "校验阶段要复查转发/NAT"
# 面板曾因为包装监听 socket 在主线程 accept() 里做 TLS 握手且无超时，被扫描器半截握手包卡死
if grep -q 'wrap_socket(httpd.socket' openvpn-panel.py 2>/dev/null; then
  bad "面板不得包装监听 socket（TLS 握手必须在子线程里做，否则会被慢连接卡死）"
else
  ok "面板监听 socket 未包装 SSL（主线程 accept 不阻塞）"
fi
check_grep 'settimeout'                   openvpn-panel.py "面板握手/请求必须设置 socket 超时"
# 单账户「不分流」：必须在下载出口统一注入（否则 embed 重写 .ovpn 会把 route-nopull 冲掉）
check_grep 'def read_client_profile'      openvpn-panel.py "下载出口统一注入函数（防 embed 冲掉）"
check_grep 'route-nopull'                 openvpn-panel.py "单账户不分流通过本地 route-nopull 生效"
check_grep 'no_split_clients'             openvpn-panel.py "config.json 记录不分流客户端名单"
check_grep 'def ensure_client_config_dir' openvpn-panel.py "自动补齐 client-config-dir（UDP/TCP）"
# 客户端软件下载：/get 与 /pkg/ 必须在登录拦截之前，安装包必须流式发送（防 0.5G 小内存爆内存）
check_grep 'def send_package_file'        openvpn-panel.py "安装包流式发送函数（含 Range 支持）"
check_grep 'path == "/get"'               openvpn-panel.py "公开客户端软件下载页 /get"
check_grep 'path.startswith("/pkg/")'     openvpn-panel.py "安装包下载路由 /pkg/<平台>"
check_grep 'validate_package_file'        openvpn-panel.py "安装包魔数/体积校验（防把 HTML 错误页存成包）"
# 跨境丢包下浏览器单线程慢：网页内多线程加速下载（fetch + Range + Blob 拼装）
check_grep 'FAST_PKG_JS'                   openvpn-panel.py "网页内多线程加速下载脚本"
check_grep 'fastPkgDownload'               openvpn-panel.py "客户端卡片带加速下载按钮"

echo
if [[ $fail -eq 0 ]]; then
  echo "全部通过"
else
  echo "有失败项，先修再提交"
fi
exit $fail
