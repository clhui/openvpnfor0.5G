# 变更记录

按时间倒序。每一条都能用 `git show <哈希>` 看具体改动。

格式说明：`新增` / `修复` / `变更` / `破坏性`。标 `破坏性` 的意味着**已下发的客户端配置会失效**，
需要重新下载。

---

## 2026-12-12

### 面板 DNS 不再被 apply-routes 覆盖

- `修复` 面板里改「分流精度」后，客户端 DNS 会被重置回 `1.1.1.1` / `8.8.8.8`。
  原因是面板调 `openvpn-ce.sh apply-routes` 重建 `server.conf`，而 `write_server_conf`
  用的是 `VPN_DNS1/2` 的默认值，把 `install-panel.sh` 打的 `push "dhcp-option DNS 10.8.0.1"`
  覆盖掉了。结果是 DNS 策略、白名单、实验台全部静默失效——服务照跑，只是规则不生效。
  现在 `patch_openvpn_dns` 会把 `VPN_DNS1/2` 一并写进 `/etc/openvpn/ce-install.conf`，
  `load_state` 之后重建配置就还是面板的 DNS。
- `修复` `save_state` 丢掉 `VPN_DNS1/2`。不落盘的话，重装一次同样退回默认 DNS。
- `修复` `install-panel.sh` 打完 DNS 补丁只重启 `openvpn@server`，而社区版用的是
  `openvpn-server@server`，等于没重启，新 DNS 要等下次重启才生效。现在按实际在跑的服务重启。
- `变更` `write_server_conf` 在 `VPN_DNS1 == VPN_DNS2` 时只下发一条 DNS。
  面板场景下两者都是 `10.8.0.1`，原来会推两遍同一条；而多出来的第二个 DNS
  正是绕过白名单的常见口子。

### 仓库整理

- `新增` `.gitignore`：忽略 `__pycache__/`、`*.py[cod]`、`.DS_Store`、`*.swp`、`*~`、
  `tokens.json`、`*.log`。之前 `openvpn-panel.py` 一编译就在仓库里留一堆 `.pyc`。
- `新增` `scripts/check.sh`：改完代码先跑这个。检查 shell 语法、Python 语法，
  以及 6 项一旦写错就会静默失效的关键配置（认证脚本挂载、`optional`、status 文件、
  服务端 push 路由、认证脚本降权后的写权限、状态解析的双格式兼容）。
- `变更` README 顶部重写：不再是「Access Server 一键安装」，改成两条路线的对比与选型表。
  目录按路线分组，避免只想用社区版的人被 Access Server 的章节挡住。

### 提示文案适配精简系统

- `修复` `sudo: command not found`。部分容器镜像 / VPS 模板不带 sudo，但用户已经是 root，
  脚本结尾照抄提示里的 `sudo xxx` 就直接报错。现在按 `EUID` 决定提示里带不带 `sudo`。
- `修复` `require_root` 的提示语改成「已是 root 直接跑，否则用 `su -` 或 `sudo`」。

### 分流精度可调 + 生效清单

- `新增` 面板「分流精度」：`100%` / `/24` / `/20`（默认）/ `/16` / `/12`。
  保存后自动重算并重启，**客户端不用重新下载配置**。
- `新增` 面板「生效清单」页：模式与精度、国内段总数与实际下发条数、服务端 push 合计、
  全部下发网段（可展开，也可导出 `/rules/cn.txt`）、域名白名单、自定义规则。
  此前「到底哪些段在走直连」只能 ssh 上去翻 `server.conf`。
- `新增` `/rules/cn.txt` 纯文本导出，7457 行，方便贴进别的工具对账。
- `变更` 默认精度仍是 `/20`（1979 条），但 `100%` 现在是可选项：7456 条下发后
  服务端配置 380 KB，PUSH_REPLY 被 OpenVPN 自动切成 5 段（`push-continuation`）传完，
  客户端约 6 秒完成连接、7456 条路由全部到位。路由走服务端 push，`.ovpn` 体积不受影响。

### 面板收敛为两个下载按钮

- `变更` 客户端那一行只剩 **下载** / **下载免登录** 两个按钮，加改密码与续期。
- `变更` 移除面板上的「设为免密」入口。免登录已经覆盖了它的全部实际用途，而免密的吊销
  只能靠吊销证书，比改密码麻烦。CLI 保留 `nopass`，列表里仍会显示 `免密`。

### 免登录（凭据写进配置）

- `新增` `embed <名称> [密码]`：把用户名密码写成内联凭据块塞进 `.ovpn`。
  文件即登录，导入后不弹框；服务端**照旧校验密码**，改密码后旧文件立刻失效。
- `新增` `embed-off <名称>`：把凭据从配置里拿掉，恢复弹窗输入。
- `新增` 面板 `/download-embed/<名称>`：用已设过的密码直接生成免登录配置，
  不需要用户再输一遍。
- `新增` `/etc/openvpn/ce-secrets.conf`（`0600 root`）存一份明文密码。
  只存哈希就没法「不输密码生成内联凭据」。服务端校验永远只用 `ce-users.conf` 里的哈希；
  这份明文的风险与服务器上本来就有的 CA 私钥同级。
- `修复` 改密码后配置失联。之前 `passwd` 只更新哈希，`.ovpn` 里还写着旧密码 →
  立刻 `AUTH_FAILED`。现在检测到配置里有凭据就自动重写，并提示重新下载。
- `修复` 重新导出配置（`auth on/off`、`renew`、改分流）会把已有密码带过去，
  从旧 `.ovpn` 里读回来，不会因为一次重新生成就丢掉。

### 在线连接恒为 0

- `修复` OpenVPN 2.6 默认写 `status-version 3`，每行是 `CLIENT_LIST,...`；
  面板只认老版 v1 的 `Common Name,` 表头，于是在 2.6 上永远解析出空列表。
  现在两种格式都认，`openvpn-ce.sh status` 的 grep 也换成了 awk 双分支。
- `变更` status 文件刷新间隔从默认值改为 10 秒，面板显示的延迟相应变小。

### 按客户端免密

- `新增` `nopass` / `nopass-del` / `nopass-list`。全局开关之外，可以只给某个客户端免密。
  实现是服务端配 `auth-user-pass-optional`，认证脚本先看证书 CN 是否在
  `/etc/openvpn/ce-nopass.conf` 里。
- `修复` 不带凭据时服务端**仍会调用**认证脚本（`common_name` 有值、`username` 为空），
  所以删掉配置里的认证行并不能绕过密码，只会走到「没密码 → 拒绝」这条分支。
- `修复` 用户名必须与证书 CN 一致，避免拿 A 的证书配 B 的密码拼着用。
- `修复` `nopass-del` 会复活已吊销的证书：`clear_client_nopass` 走 `build_client`，
  而后者在 `issued/<名>.crt` 缺失时会重新签发。现在先校验证书存在。
- `修复` `revoke` 顺手清理免密名单、密码、`reqs/`、`private/` 里的残留。

### 下载链接与文件名

- `新增` 一次性下载链接支持自定义有效期（默认 5 分钟，下载一次即失效）。
- `修复` 提示里的 `curl -OJ` 在部分版本上会写文件失败（exit 23），
  改为 `curl -o <名>.ovpn "<url>"`。

## 2026-12-12（凌晨，社区版首次落地）

### 路由改由服务端下发（破坏性）

- `变更` 分流路由不再写进 `.ovpn`，改由服务端 `push`。客户端配置从 **86 KB 降到 2.7 KB**。
- 原因：86 KB 的配置在 iOS OpenVPN Connect 上导入直接报
  `ERR_INVALID_CONFIG: option_error: profile is too large`——真实上限远低于文档说的 256 KB。
- 收益不只是体积：改分流规则不用再让所有人重新下载配置，`apply-routes` 一句话的事。
- 早期 `china-direct` 默认裁剪到 `/20` 就是为了压体积，现在裁剪的理由变成「省握手时间」，
  不再是「必须」。

### 客户端有效期与连接密码

- `新增` `add-client <名称> [天数]`，默认 365 天；`renew <名称> [天数]` 续期并重新签发。
- `新增` `passwd` / `passwd-del` / `auth on|off`。密码用 PBKDF2-SHA256 存
  `/etc/openvpn/ce-users.conf`（`0640 root:nogroup`——OpenVPN 降权后以 `nobody` 执行校验脚本，
  权限收太紧会直接认证失败）。
- `变更` 面板显示到期时间与剩余天数，30 天内标橙、7 天内标红。
- `破坏性` `auth on/off` 会重新生成全部 `.ovpn`，旧配置立即失效。改密码本身不需要重新下载。

### 实验台

- `新增` 面板「实验台」与 `--lab <域名...>`：贴一批域名，三路 DNS
  （客户端 dnsmasq / 国内 / 上游）解析对比，再逐个 IP 判定走 VPN 还是直连，
  可直接一键加成规则。判断「这个域名到底走哪边」不再靠猜。

### 服务器端下载能力

- `新增` 一次性链接与打包下载，不用给面板密码也能把配置发给别人。

### 面板与 dnsmasq 修复

- `修复` dnsmasq 启动失败。
- `修复` `install-panel` 的源文件选择：重跑可正常升级，不会拿旧文件覆盖。
- `变更` `dnsmasq --test` 的提示文案改为不误导（它通过不代表规则生效）。

## 2026-12-12（最早）

- `新增` `openvpn-ce.sh`：社区版部署脚本，无连接数限制，内置国内外分流。
- `新增` `install-panel.sh` + `openvpn-panel.py`：管理面板，客户端 / 分流 / 运维。
- `变更` `install.sh` 收尾：UDP daemon 与 license 检查。

---

## 已知问题

- 面板「强制 HTTPS」目前只有红字警告，没有真正强制跳转。
- 审计日志 `/var/log/openvpn-panel-audit.log` 无轮转，会一直长。
- 面板默认 HTTP + 短数字密码在公网暴露时安全性偏弱，建议放反代后面或改长密码。
- 免密配置一旦外传就等于交出访问权，只能靠 `revoke` 收回。给这类配置设短有效期。
