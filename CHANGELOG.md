# 变更记录

按时间倒序。每一条都能用 `git show <哈希>` 看具体改动。

格式说明：`新增` / `修复` / `变更` / `破坏性`。标 `破坏性` 的意味着**已下发的客户端配置会失效**，
需要重新下载。

---

## 2027-01-01

### 新增：客户端下载页支持网页内「多线程加速下载」（免装工具，对抗跨境单线程限速）

实测北京移动宽带直连服务器（保加利亚 Sofia / RETN）时：服务器到中国移动欧洲节点（CMI）0% 丢包，
但进入移动骨干网（`221.183.x.x`）丢包达 12%~20%，裸 ping 丢包 20%，RTT 150~186ms。浏览器默认
单 TCP 连接拥塞窗口被压到 `cwnd:7`，实测单线程仅 **0.29 Mbps（35 KB/s）**，而 16 线程并发分段
可达 3.5~14 Mbps。官方 F-Droid 直连更慢（0.13 Mbps）。

- 在 `/get` 与后台「客户端软件下载」卡片新增 **「加速下载（多线程推荐）」** 按钮（仅服务器本地已托管
  安装包时显示）：纯前端 JS（`fetch` + HTTP `Range`）并发拉 512KB 分段，单请求 12s 超时自动中止
  换新连接重试（最多 25 次），进度条实时显示速度与剩余时间，支持中途取消，完成后在浏览器内拼装
  `Blob` 自动保存（文件名取真实安装包名）
- 保留「普通下载（浏览器自带）」与「官方源直连」作为备选；本地未托管安装包时不显示加速按钮
- 修正 `admin_box` 与 `/get` 提示文案，不再笼统承诺“存到服务器就一定比官网快”

### 新增：客户端软件下载直接集成到面板（支持免登录公开下载页与服务器本机直发）

需求：新设备打开面板就能直接下载 OpenVPN 客户端安装包，不用自己去外网找官网、Google Play 或 APK。

- 新增免登录公开下载页 **`/get`**：提供 Windows（OpenVPN Connect 官方 MSI）、macOS（官方 DMG）、
  安卓（F-Droid 开源版 OpenVPN for Android APK，免谷歌框架；另附 Google Play 官方蓝标 Connect 链接）
  与 iOS（App Store 链接，提示国区下架需非国区 Apple ID）下载入口和 `.ovpn` 导入图文步骤。
  页面只含 App 安装包，**不含任何 `.ovpn` / 私钥 / 账户列表**，可直接发给别人；`/login` 登录页也加了入口
- 新增安装包下载路由 **`/pkg/<windows|macos|android>`**（免登录）：
  - 本地已预下载安装包时，由面板流式分块发送（64KB/块，不把上百 MB 读进内存），支持 `Range` 断点续传
    （206/416），下载期间 socket 超时放宽到 600s，慢速下载不会被 20s 请求超时掐断
  - 本地未预下载时 302 跳转官方源（Windows/macOS 跳 OpenVPN 官方永久直链，安卓实时解析 F-Droid 最新版本号）
  - 支持 `/pkg/<平台>?src=official` 强制跳官方源：跨境裸连服务器丢包限速、直下慢时可一键换官方 CDN 下载
- 管理面板首页新增「客户端软件下载」卡片：显示各平台托管状态/大小，管理员可点按钮后台守护线程预下载/更新
  安装包到 `/var/lib/openvpn-panel/packages`（页面每 5 秒自动刷新进度），下载不阻塞面板其他请求
- 安装包安全校验：流式写 `.part` 临时文件，校验体积、非 HTML 错误页、平台魔数（MSI 为 OLE2 `D0CF11E0`，
  APK 为 `PK`，DMG 尾部 `koly`）全部通过才原子替换正式文件，拉取失败不破坏原有可用安装包；磁盘剩余空间不足时拒绝拉取
- 新增 CLI `openvpn-panel.py --fetch-packages [all|windows|macos|android]` 方便在服务器上一键预下载
- 顺手修复「链接」生成页 `token_page` 只显示相对路径 `/d/...` 的问题：现在显示带域名端口的完整 URL，
  并在页面上附上 `/get` 免登录软件下载链接

### 新增：单个账户可开关「不分流（全走 VPN）」，修复 ccd 首次不自动生效

需求：只想让某一个连接账户全部走 VPN（不使用国内直连分流），其他账户照常分流。

为什么不能只靠服务端 push/ccd：全局 `china-direct` 会给所有客户端推几千条
`route <国内> net_gateway` 直连路由，OpenVPN 服务端无法只对单个客户端收回（ccd 只能加不能减，
反向塞几千条进 ccd 又会撑爆客户端 768KB `PUSH_REPLY` 上限导致握手失败）；「3b 业务分类 →
每客户端覆盖」也只能盖特定业务域名网段，盖不住全部国内直连段。

实现：

- 客户端列表每行「分流 / 认证 / 密码 / 续期」内新增「不分流（全走 VPN）」开关，名字旁显示「不分流」标签
- 开启后在该客户端 `.ovpn` 的 `<ca>` 前注入标记块：`route-nopull` + `redirect-gateway def1 bypass-dhcp`
  + `dhcp-option DNS 10.8.0.1`，让客户端丢掉服务端推的国内直连路由、全部走 VPN；关闭开关即精确移除恢复
- 名单存于 `config.json` 的 `no_split_clients`；所有下载出口（普通下载、一次性链接、下载免登录、
  打包下载 tar.gz）统一经 `read_client_profile` 渲染并自愈磁盘文件——`embed` / `add-client`
  重写 `.ovpn` 也冲不掉开关
- 只改该客户端本地路由，服务端无需为此重启，其他账户零影响；该设备重新下载导入并重连一次生效

同时修复两个 ccd 下发漏项：

- 面板文案写着「第一次保存会自动补上 `client-config-dir` 并重启」，但代码从未写入该行。新增
  `ensure_client_config_dir()`，在 `apply_split_routes()` 下发路由后兜底复查 UDP `server.conf`
  与 `server-tcp.conf`，缺失才补写并重启对应 openvpn 实例
- `/cats/client`（保存单客户端分类）原先不检查 `ccd_ready`，现在缺失时会触发补齐与服务端重启
- 历史影响：此前若只在 TCP 配置里有 `client-config-dir` 而 UDP 没有，走 UDP 的分类覆盖不会下发

### 修复：管理面板被慢连接/扫描器卡死（端口在听但全网打不开）

现象：面板 `systemctl` 显示 `active`、8080 也在监听，防火墙全放行，但外网和本机
`curl https://127.0.0.1:8080` 都超时，访问日志停更。

根因：旧版用 `ctx.wrap_socket(httpd.socket, server_side=True)` 包装**监听 socket**。
这会让 TLS 握手发生在 `ThreadingHTTPServer` 主线程的 `accept()` 内、且在进入子线程之前。
扫描器连上端口后只发几十字节半截 ClientHello 就不再发数据，主线程便永久阻塞在无超时的
`read()` 上，后续所有连接的 accept 队列（默认仅 5）被塞满，整个面板假死。

- 监听 socket 保持纯 TCP，`accept()` 立即返回，主线程绝不做 TLS 握手
- TLS 握手移到 `Handler.setup()`（子线程内）执行，握手超时 15 秒、HTTP 请求读取超时 20 秒
- `request_queue_size` 从默认 5 提到 128，显式开启 `daemon_threads`
- `scripts/check.sh` 增加静态检查：禁止包装监听 socket、必须保留超时设置

## 2026-12-13

### 修复：启用防火墙后自动放开转发并补 NAT

`install.sh` 启用 ufw 后会 flush 掉 Access Server 的 MASQUERADE，且 `DEFAULT_FORWARD_POLICY`
为 DROP，导致客户端「连上但没网」：

- 新增 `ensure_vpn_forwarding()`：`DEFAULT_FORWARD_POLICY="ACCEPT"`，向 `/etc/ufw/before.rules`
  写入带 `# OPENVPN_AS_NAT` 标记的 `*nat` MASQUERADE（firewalld 走 `--add-masquerade`）
- 新增 `dedupe_nat()`：`ufw reload` 对 `*nat` 是追加而非替换，去重并只在改过配置时才 reload
- `verify_deployment` 增加 NAT 检查，`scripts/check.sh` 补对应静态检查

### 修复：装完授权为 0 时自动回落到免费 2 连接

在 Vultr 这类环境全新装 Access Server，授权服务器可能直接下发一条名为 `Linux zero connections`
的占位订阅（`cc_limit=0`、`state=SUBSCRIPTION_OK`）。服务、端口、账号全部正常，唯独客户端一连就被拒：

```
LICENSE: Access Server license failure: Connection exceeds currently allocated connection to this server (0)
```

原脚本只打一行警告，还建议执行 `sacli DeactivateSubscription`——这个子命令在 3.x 里并不存在，
照着敲只会得到 unknown command。实测有效的做法是删掉这条占位订阅，让 AS 回落到未授权状态
（免费 2 连接）。

- 新增 `license_probe()`：用 `ast.literal_eval` 解析 `sacli SubscriptionStatus` 的 Python dict
  输出（不是合法 JSON，不能用 jq），取 name / state / cc_limit
- 新增 `fix_zero_license()`：name 命中 `zero*connection*` 且 `cc_limit=0` 时，自动执行
  `sacli --method DELETE --url 'api/license/subscription' --value '' apicall`，再 `sacli start`
  让 daemon 重读授权，最后用 `LicUsage` 确认已回落到 2 连接
- 只删「零连接占位授权」。其他 0 座位订阅（例如名额被别的服务器占掉的付费订阅）只报警、不动手，
  提示去 `Configuration → Activation` 确认归属
- 新增 `--no-license-fix`：不想让安装脚本碰授权时使用
- 新增 `--license KEY`：透传给官方安装脚本，有订阅的人装完即激活，不必再进网页
- 修掉提示里那个不存在的 `DeactivateSubscription`

### 修复：校验没过时不再谎报「部署完成」

`verify_deployment || true` 加无条件 `show_result`，导致授权为 0、1194 没监听时也照样输出
「部署/切换完成」，`curl | bash` 的退出码恒为 0。现在未通过会明确写「已安装，但校验没有全部通过」，
退出码 2。

### 修复：端口校验的假警报

`ensure_udp_daemon` 可能重启服务，紧接着查端口会误报「未监听」。改为最多 5 次、间隔 2 秒重试；
`ss` / `netstat` 的取列逻辑收进 `detect_listeners()`，不再两处硬编码列号。

### 修复：启用防火墙后客户端「连上但没网」

`ufw --force enable` 会 flush iptables，把 Access Server 启动时写入的 MASQUERADE 一并清掉；而 ufw
默认 `deny (routed)`，转发同样被挡。结果是客户端认证通过、拿到 172.27.x.x、PUSH_REPLY 完全正常，
但一个包都出不去——浏览器全部超时，表现就像「连上了却没网」。

- 新增 `ensure_vpn_forwarding()`：把 `DEFAULT_FORWARD_POLICY` 改成 `ACCEPT`，并在 `before.rules`
  顶部写入 `*nat` 段（MASQUERADE 按 `ip route` 里实际的 `as0t*` 网段生成）；firewalld 走 `--add-masquerade`
- 新增 `dedupe_nat()`：`ufw reload` 对 `*nat` 段是追加而非替换，多跑几次会堆出一串重复规则，这里收敛成一条
- 只有确实改过配置时才 `ufw reload`，避免每次安装都多堆两条 NAT
- `enable_ufw`、`enable_firewalld`、`open_required_ports` 三处都会调用，**已经开着的 ufw 也会被补齐**
  （这正是线上踩到的那种情况：先装 AS、后开 ufw）
- `verify_deployment` 增加「防火墙开着但 NAT 缺失」的判定，命中即视为未通过，不再打印「部署完成」
- `check.sh` 补三条静态检查，防止这段逻辑被误删

验证：连续执行两次 `ensure_vpn_forwarding`，`POSTROUTING` 的 MASQUERADE 从 8 条收敛到 2 条并保持不变，
返回码均为 0，`before.rules` 里始终只有一份 `*nat` 段。

---

## 2026-12-12

### 变更：五张路由卡合成一组，层号与生效代价直接写在页面上

原先「路由模型 / 分流精度 / 业务分类 / 工作场景 / 代理范围」平铺，看起来像五个并列开关，
实际是同一张路由表的四层叠加，用户看不出它们的关系，也看不出改完会发生什么。

- 新增 `route_stack()`：四层分组（1 根开关 / 2 基础粗细 / 3 叠加补丁 / 4 单点覆盖），
  左侧竖线表示层级，层头写明「管什么」，右上角三个标签标出作用范围、生效代价、当前贡献
- 顶部实时合计条：`基础 2677 + 分类 0 + 场景 1 + 单点 1 = 2679 条`，每个数字可点，跳到对应层
- 第 3 层两张卡标 `3a 工作场景` / `3b 业务分类`（工作场景在上，它是唯一常改的开关）
- 非「排除国内」模型下，第 2、3 层层头显示「当前模型下不适用」，合计条把作废项划掉
- 文案纠错：代理范围原先写「改完立即生效」，实际会重算并重启服务端、所有在线设备断开，
  现改为直说代价
- 窄屏（≤620px）收紧内边距与操作列宽度，消除层级缩进造成的横向溢出

### 变更：「跳过 N 个海外 IP」改为按模型说明实际走向

原来的文案会让人以为这些 IP 没被处理、可能不通。实际上在「排除国内」和「全走隧道」
下它们落在默认隧道里，就是走 VPN，只是一句话没说清。现在按当前模型显示：

- 排除国内 / 全走隧道：`N 个海外 IP 走 VPN`
- 只走境外段：`N 个海外 IP 直连`（清单外的确实是直连，不能跟着说走 VPN）

鼠标悬停有说明，讲清楚「不在国内段表里，所以不生成直连路由」。数字含义不变。

### 新增：首页「先看这里」引导条

面板攒到十四张卡，一进去看不出该动哪一张。顶部加一条可折叠的说明，按目的分四个入口：

- 我只是想正常联网 → 说明默认已配好、不用改
- 某个网站打不开 → 跳实验台，先看判定再改
- 想给某个站单独指定 → 跳「代理范围」
- 一大批境外站都不行 → 跳「路由模型」

跳转用 DOM 锚点（`#g-basic` / `#g-model` / `#g-route`），靠 `anchor()` 给卡片套一层透明
`div`，不改卡片内部结构。窄屏（≤620px）下四格自动变单列。

### 新增：路由模型三选一（隧道是默认还是例外）

- `新增` 面板「路由模型」卡片：`排除国内`（默认）/ `只走境外段` / `全走隧道`。
  这是分流的根开关，切换后自动 `apply-routes` 并重启，客户端**需断开重连**才换路由。
- `新增` `openvpn-ce.sh set-split all|china-direct|foreign`，命令行切换模型。
- `新增` 境外网段清单可在面板编辑（一行一条 CIDR，保存时合并去重），
  落盘到 `/etc/openvpn/ce-foreign-cidrs.txt`，并以文件为准——`save_state` 不再覆盖它。
- `变更` 内置境外清单从 91 条补到 **103 条**：补 Akamai（`23.32/11`、`2.16/13`、
  `104.64/10`、`184.24/13`）、Apple（`17/8`）、Microsoft/Azure（`20/8`、`40.64/10`）、
  DigitalOcean / Vultr / Linode 常用段；`20/8` 已含 GitHub 原有的三个 `/24`，去重。
  下发 103 条路由 + 2 条 DNS = 105 条控制消息（`china-direct` 的 `/21` 是 129 条）。
- `新增` 命中测试附带**另一种模型的预演**：判定不同时提示「切到「只走境外段」会变成直连」，
  相同则提示「结果相同」。切换前可以先试。
- `变更` 切到非 `china-direct` 时清空 ccd（分类/场景的增量在那两个模型下不成立），
  精度卡片改为说明「当前模型下不适用」，分类与场景卡片顶部加失效提示；切回来自动重建 ccd。
- `说明` 为什么不把默认改成 `foreign`：漏判方向不对称——`china-direct` 漏判国内站只是变慢，
  `foreign` 漏判境外站是打不开；且境外站分散在多家 CDN 与自建机房，清单只能人工维护。

### 新增：工作场景（按职业一键补国内专业站）

- 8 个场景：跨境电商/外贸、软件研发、AI/独立开发、学术科研、金融投资、设计创意、
  影视/视频创作、通用办公/协作，每套含 9–18 个国内直连站 + 11–17 个海外站
- 切换场景 → 域名解析成网段 → 只补基础没有的更细段 → 写 ccd，所有客户端生效，重连即可
- 与业务分类叠加：分类按业务类型，场景按当前工作内容
- 面板显示「N 个国内站 → M 条网段，基础已覆盖 X 条，需额外补 Y 条」，
  `/21` 下多数场景补 0–1 条（大站都在粗段里），`/16` 下才开始补差集（5 条左右）

### 新增：业务分类（在网段精度之上的第二层）

- `新增` 面板「业务分类」卡片：9 类（视频 / 音乐 / 游戏 / 支付银行 / 电商购物 / 社交资讯 /
  云与 IDC / 政务公共 / 应用商店），每类三态 `跟随基础` / `强制直连` / `强制走 VPN`。
  **全局**设一份，**单个客户端**可覆盖；不设就跟随全局。
- `新增` 网段由「域名解析 + 国内分配表反查」生成：先问 223.5.5.5 / 119.29.29.29
  （服务器的 8.8.8.8 会把国内域名解析到海外节点），再在 `ce-cn-cidrs.txt` /
  `ce-cn-apnic.txt` 里找包含该 IP 的最具体网段，单条最多放到 `/16`；解析到海外的 IP 跳过。
  每个分类 1–14 条，全部加起来十几条，对控制消息几乎无影响。
- `新增` 每客户端差异走 `client-config-dir`：面板写 `/etc/openvpn/ccd/<CN>` 的
  `push "route ..."`，只影响该客户端。`apply-routes` 会往 `server.conf` 补
  `client-config-dir /etc/openvpn/ccd`。
- `新增` `scripts/cn-apnic.txt`（APNIC 中国 IPv4 分配段快照，5499 条合并段），
  `install-panel.sh` 装到 `/etc/openvpn/ce-cn-apnic.txt`；用来识别主清单里没有、
  但确实在国内的地址（如微博的 `36.51.0.0/16`）。
- `修复` 用 Python 改脚本时默认写 CRLF，上传到 Linux 后 shebang 变成 `bash\r`，
  `openvpn-ce.sh` 直接跑不起来。脚本统一转回 LF。
- `实测` 客户端 `phone` 收到 `route 36.51.0.0 255.255.0.0 net_gateway`；
  给它单独设「视频=走 VPN」后收到 11 条 `vpn_gateway`，同时 `pc` 的 ccd 不变；
  全部分类恢复「跟随基础」后 ccd 目录清空，基础 `/21` 的 2677 条不受影响。
- `提示` 分类改完重连即可生效，客户端不用重新下载配置；首次保存若服务端还没启用
  `client-config-dir`，面板会自动补上并重启一次。

### 修复：共享配置卡片排版错位

- `修复` 「下载共享配置 / 免密版 / 重新生成共享配置」三个控件原来不在一条线上：
  `<form>` 被塞进 `.row` 里当 flex 子项，form 内部又是块级流，于是「免密版」勾选框
  单独占一行飘在按钮上方，按钮看着像掉下去了。改成 `<form class="row">` 让 form 自己
  成为 flex 容器，勾选框用 `.check`（`inline-flex`）与按钮基线对齐。
- `变更` 卡片块改用 `.subcard` / `.subhead` / `.subdiv` 三个类，去掉一长串内联样式；
  100% 全量版的说明拆成两行，`profile is too large` 加了 `code` 样式。
- `提示` 纯样式改动，不用重启 OpenVPN，面板服务重启即可（已部署）。

### 变更：分流精度默认 `/21`（`/22` 实测握手失败）

- `变更` 默认裁剪精度 `ROUTE_MAX_PREFIX` 由 20 改为 21：下发 2677 条直连路由、覆盖原始清单
  99.27%（原 1979 条 / 98.87%），服务端 `server.conf` 137KB。
- `依据` 瓶颈是**控制消息条数**而不是推送体积。路由被拆成一条条 `PUSH_REPLY`（每条约 21 条路由），
  逐条等 ACK：`/21` 一条会话实测 **129 条**，跨境弱网能稳定握手；`/22` 是 4489 条 / **219 条**，
  体积 697KB 并没超 768KB 上限，却会反复重连、最终超时（2 分钟内同一 CN 反复
  `Peer Connection Initiated`）。`/20` 仍是 95 条的兜底档。
- `变更` 面板「分流精度」把 `/21` 放到首项并标「推荐」，`/22` 明确写「要 219 条控制消息，弱网易失败」；
  任何「体积没超但条数 > 21」的档位都会红字提示控制消息条数。
- `提示` 已经手动选过 `/21` 的机器不用再动；脚本重装默认即 `/21`。

### 新增：每账号并发上限（默认 5，超出踢最早的）

- `新增` `openvpn-ce.sh limit <账号> <N>` / `limit-del` / `limit-default` / `limits` 四个子命令，
  默认每账号 5 台设备同时在线（0 = 不限制），配置在 `/etc/openvpn/ce-limits.conf`。
- `新增` `openvpn-ce-limit.py`（client-connect 脚本）：按用户名（免密时按证书 CN）统计在线会话，
  超出上限时通过管理接口 `client-kill` 踢掉最早的一条，而不是拒绝新连接——弱网重连会堆积会话，
  拒绝会把用户锁在门外最长 2 分钟。
- `新增` 服务端配置写入 `management 127.0.0.1 7505/7506`（仅本机、带密码，密码在
  `/etc/openvpn/ce-mgmt.pass`）与 `client-connect`；`apply-routes` 会顺带补齐手工维护的
  `server-tcp.conf`（含 `duplicate-cn`），两个实例的会话合并计数。
- `新增` 面板「并发上限」卡片：改默认值、给单个账号设上限/恢复默认、显示在线数与最近踢人记录。
- `提示` 升级后跑一次 `openvpn-ce.sh apply-routes` 生效，会断一次现有连接；客户端配置不用改。

### 修复：选 100% 精度后面板空白（ERR_EMPTY_RESPONSE）

- `修复` `card_precision` 的超限提示串里有字面量 `100%`，它本身又在做 `%` 格式化，
  Python 把 `% 清` 当成格式符，抛 `ValueError: unsupported format character`。
  表现是**首页整页 500**，浏览器显示 `217.217.233.74 未发送任何数据 ERR_EMPTY_RESPONSE`
  ——因为异常发生在写响应头之前，连接被直接关掉。改成 `100%%`。
- `新增` `Handler._guard()`：`do_GET` / `do_POST` 统一兜一层异常，出错时返回 500 页面
  并把 traceback 打到 stderr（`journalctl -u openvpn-panel`），不再给浏览器一个空响应。

### 面板：分流精度实测值 + 100% 全量版按钮

- `修复` 精度卡片原来写着「路由走服务端 push，选 100% 也不会撑大客户端配置」——**这是错的**。
  100% 要推送 1164KB，超过客户端 768KB 的 `MAX_PUSH_SIZE`，这正是当年「选 100% 就连不上」的
  原因。现在每个选项都实时标注条数 / 推送体积 / 覆盖率，超限的标红并直接给出建议值。
- `新增` 精度选项按 `/etc/openvpn/ce-cn-cidrs.txt` 实时计算：`/22` 4489 条 / 697KB / 99.797%
  成为推荐上限（`/21` 415KB、`/20` 306KB、`/23` 824KB 起超限），选了超限精度会在下发后的
  提示里说明「OpenVPN Connect 会握手失败，桌面 C 客户端不受影响」。
- `新增` 客户端卡片「生成 100% 全量版」按钮：调用 `build_full_profile.py` 把 7456 条国内网段
  写进 `shared-100.ovpn`（约 330KB），生成后直接出现下载链接，并注明只有
  OpenVPN GUI / Tunnelblick / NetworkManager 能导入。
- `新增` 共享配置「免密版」勾选框：面板上直接生成 `shared --nopass`。
- `变更` `shared-100` / `shared-phone` 这类派生配置不再出现在客户端列表里（它们没有自己的证书）。
- `变更` `install-panel.sh` 安装/卸载时一并处理 `/usr/local/sbin/build_full_profile.py`，
  取不到只警告、不影响面板其余功能。

### 一份配置多端共用（shared 共享配置）

- `新增` `openvpn-ce.sh shared [天数] [--nopass]`：导出一份 `shared.ovpn`，装到所有设备。
  OpenVPN 默认一个 CN 只允许一条连接，第二台连上会把第一台顶下线；现在
  `write_server_conf` 写入 `duplicate-cn`，同一张证书的多条连接各自分到不同的 tun IP
  （实测 `10.8.0.4` / `.5` / `.6` 三条同时在线，`MULTI_sva: pool returned IPv4=...`）。
- `新增` 共享证书名单 `/etc/openvpn/ce-shared.conf`。共用证书时用户名不可能等于 CN，
  认证脚本对名单里的 CN 放开「用户名 == CN」这条校验，但账号密码仍逐个校验——
  所以能按人停用（`passwd-del`），也能让所有设备一起失效（`revoke shared`）。
- `新增` 面板「共享配置」区块：一键生成 / 下载；客户端表里 `shared` 行带「共享」标记，
  吊销确认语改成「所有设备同时掉线」。
- `变更` `build_full_profile.py` 支持指定源配置与输出路径，可生成 `shared-100.ovpn`
  （7456 条路由内置、约 330KB；`route-nopull` 让服务端推送的路由被忽略，弱网也能握手）。
- `修正` 计费模型少算了「指令名本身也是一个参数」：一条 `route` 实际记 **168 字节**
  （整行 40 + `OPT_OVERHEAD` 64 + 4 个 token×16），不是 148。7456 条 = 1267KB。
- `修正` 因此 `--max-kb` 生成的 73KB / 1671 条备用版**仍然导入失败**
  （OpenVPN Connect 桌面版真机报同一个 `profile is too large`）——它按 148 字节估算，
  实际计费 287KB 已超 262144。`--max-kb` 现在按整份文本精确核算，并留 1KB 余量。
- `修正` OpenVPN Connect 能容纳的路由上限是 **约 1509 条（98.3%）**，比服务端 push 的
  `/20`（1979 条 / 98.87%）还少。结论：Connect（含 Windows 桌面版）别把路由写进配置，
  用 2.8KB 标准版走 push。要更高覆盖率就提高服务端精度：`ROUTE_MAX_PREFIX=22`
  → 4489 条 / 99.797%，推送 689KB，仍在 `MAX_PUSH_SIZE` 768KB 内；`/23` 就超了。
- `变更` `--max-kb=256` 重新生成 `shared-phone.ovpn`：65KB / 1479 条 / 98.24%，
  计费 255.5KB，可正常导入（仅在 push 反复超时时作兜底，精度不如 `/20`）。
- `提示` `shared --nopass` 生成「导入即连」的免密版本：文件本身就是通行证，
  谁拿到都能连；泄露后只能 `revoke shared` 让全部设备一起作废。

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

### README 不再推荐 100% 清单

- `变更` 原文写「7456 条下发后 PUSH_REPLY 被自动切成 5 段、客户端约 6 秒完成连接，所以可以上 100%」。
  实测是 **370 条**控制消息（`/20` 95 条），不是 5 段；本机环回 0.13 秒，不代表跨境弱网也是秒级。
  按这段话去开 100% 的人，很容易遇到握手超时、反复重连，然后先去怀疑端口和密钥（见 #2）。
- `变更` 补一张精度对照表（条数 / 覆盖原始清单地址比例 / 控制消息数），并说明 `/20` 的真实语义是
  **丢掉比 /20 更细的网段**，不是把粗段截断——被丢掉的那部分改走 VPN，只影响速度。
- `变更` 结论从「可以上 100%」改成「技术上可以但不建议，除非有站点真落在被丢掉的 1.1% 里」。

### 重装面板不再重签自签证书

- `修复` `install-panel.sh --tls` 每次重装都无条件重新生成自签证书，浏览器里已经点过
  「继续前往」的信任随之作废，再打开面板又弹一次不安全警告；有客户端固定指纹的场景直接报变。
  现在默认沿用已有证书（文件齐、剩余有效期 > 7 天、`CN=openvpn-panel`、私钥与证书配对），
  任一条件不满足才重签。
- `新增` `--renew-cert`：确实要换证书时用，强制重新签发。
- `变更` 生成 / 沿用证书时都打印 SHA256 指纹前 16 位与到期时间，方便比对是不是换过了。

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
