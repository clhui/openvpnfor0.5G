# OpenVPN 自建：Access Server / 社区版 + 管理面板

低内存服务器（512MB 起）可用的 OpenVPN 一键部署，两条路线任选：官方 Access Server（有现成 Web 后台，免费版限 2 连接），或社区版 + 自带管理面板（无连接数限制，支持国内外分流）。

## 先选路线

| | Access Server | 社区版 + 面板 |
|---|---|---|
| 连接数 | 免费版 2 个并发 | **无限制** |
| 管理界面 | 官方 Web 后台 | 自带面板（客户端 / 分流 / 运维） |
| 国内外分流 | 需手工配路由 | **内置**：国内 IP 段直连，其余走 VPN |
| 客户端配置体积 | — | 约 2.8 KB（路由由服务端下发） |
| 适合 | 只想快点连上、能接受 2 个连接 | 多设备、需要分流和细粒度管控 |
| 入口 | `install.sh` | `openvpn-ce.sh` + `install-panel.sh` |

> 两条路线的 PKI 互不通用，客户端配置不能混用。

## 目录

- **Access Server 路线**
  [安装](#安装) · [指定版本](#指定版本) · [自定义 Swap 大小](#自定义-swap-大小) · [参数说明](#参数说明) · [安装后操作](#安装后操作) · [安全警告](#安全警告)
- **社区版路线（推荐）** — [社区版](#社区版无连接数限制)
  [分流模式](#分流模式) · [子命令](#子命令) · [有效期与密码](#有效期与密码) · [免登录](#免登录把凭据写进配置) · [管理面板](#管理面板)
- [变更记录](CHANGELOG.md)

## 文件说明

| 文件 | 用途 | 连接数 |
|---|---|---|
| `install.sh` | OpenVPN Access Server 一键安装 | 免费版 2 个 |
| `openvpn-ce.sh` | OpenVPN 社区版部署，支持国内外分流 | 无限制 |
| `install-panel.sh` | 管理面板安装脚本（依赖社区版） | — |
| `openvpn-panel.py` | 管理面板本体，由 `install-panel.sh` 下载/调用 | — |
| `scripts/check.sh` | 改完代码自检：shell 语法 + Python 语法 + 关键配置项 | — |
| `CHANGELOG.md` | 变更记录（含已知问题） | — |

## 特性（Access Server 路线）

- **一键安装**：单个命令完成所有部署工作。
- **官方版本**：安装 OpenVPN Access Server，提供友好的 Web 管理界面。
- **免费授权**：包含 2 个免费的并发连接数，适合个人或小型团队使用。
- **低内存优化**：自动创建并启用 Swap 交换分区，缓解低内存服务器的运行压力。
- **只放行必要端口**：检测到 `ufw`/`firewalld` 时只放行 943/443/1194，**不会关闭防火墙**。

## 安装

> 需要 root 权限，命令前请加 `sudo`。

### 方式一：使用管道 (pipe)

```bash
wget -qO- https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh | sudo bash
```

或者

```bash
curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh | sudo bash
```

### 方式二：使用进程替换 (process substitution)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh)
```

> ⚠️ 进程替换无法感知 curl 下载失败：网络异常时 bash 会执行空脚本并返回 0，看起来像成功了。生产环境建议用方式一，或先下载到本地再执行。

## 指定版本

默认安装 3.2.1，可指定其他版本。

### 方式一：使用管道 (pipe)

```bash
curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh | sudo bash -s -- 3.2.0
```

### 方式二：使用进程替换 (process substitution)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh) 3.2.0
```

## 自定义 Swap 大小

默认创建 1024MB 的 Swap。可以通过设置 `SWAP_SIZE_MB` 环境变量来调整大小。

> 注意：环境变量必须加在 `bash` 前面，加在 `curl` 前面不会生效。

### 方式一：使用管道 (pipe)

```bash
curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh | sudo SWAP_SIZE_MB=2048 bash
```

### 方式二：使用进程替换 (process substitution)

```bash
SWAP_SIZE_MB=2048 bash <(curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh)
```

## 参数说明

| 参数 | 说明 |
|---|---|
| 无 | 安装/切换到默认版本 3.2.1 |
| `3.2.0` | 指定目标版本 |
| `-y, --yes` | 跳过交互确认 |
| `-f, --force` | 已是指定版本时也强制重装 |
| `--firewall` | 未检测到防火墙时，主动启用 ufw 并放行必要端口 |
| `-h, --help` | 查看帮助 |

## 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `SWAP_SIZE_MB` | 1024 | 需要创建 swap 时的大小（MB） |
| `BACKUP_DIR` | /root | 配置备份存放目录 |

## Vultr 部署示例

本教程以 Vultr 的共享 CPU (Shared CPU) 实例为例，指导你如何快速部署。

1.  **创建服务器**
    *   登录 Vultr 后台，点击“Deploy Server”。
    *   选择 “Cloud Compute” 或 “High Frequency”。
    *   **Server Location**: 选择你想要的节点，例如 New York (NJ)。
    *   **Server Image**: 在 “Operating System” 标签页下，选择一个受支持的 Linux 发行版，例如 `Ubuntu 22.04 LTS x64`。
    *   **Server Size**: 选择最适合低内存方案的套餐，例如每月 $6 的 `1 vCPU, 1 GB Memory, 25 GB NVMe`。即使是 512MB 内存的套餐也同样适用。
    *   **Additional Features**: 确保 `Enable IPv6` 是勾选的（如果需要）。
    *   **Server Hostname & Label**: 设置一个你喜欢的主机名和标签。
    *   点击 “Deploy Now” 完成创建。

2.  **连接服务器**
    *   在服务器管理页面，你会找到服务器的 IP 地址、用户名 (`root`) 和密码。
    *   使用 SSH 客户端连接到服务器：
        ```bash
        ssh root@<你的服务器IP地址>
        ```

3.  **执行安装脚本**
    *   连接成功后，直接复制并粘贴下面的一键安装指令到终端里，然后按回车执行：
        ```bash
        curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh | bash
        ```

4.  **完成**
    *   脚本会自动完成所有安装和配置。请按照下面的“安装后操作”章节，从终端输出中找到你的管理员密码并开始使用。

## 安装后操作

### 1. 获取登录凭据

安装脚本执行完毕后，**请仔细检查终端的输出日志**。官方安装程序会自动生成管理员界面的 URL、默认用户名 `openvpn` 以及一个**随机密码**。

#### 忘记密码或关闭了窗口怎么办？

如果忘记了初始密码或不慎关闭了安装窗口，可以通过查看日志文件来找回：

```bash
cat /usr/local/openvpn_as/init.log
```

该文件包含了完整的初始安装信息，包括随机生成的密码。

输出示例：

```
+++++++++++++++++++++++++++++++++++++++++++++++
Access Server 3.0.2 has been successfully installed in /usr/local/openvpn_as
Configuration log file has been written to /usr/local/openvpn_as/init.log

Access Server Web UIs are available here:
Admin UI: https://<你的IP>:943/admin
Client UI: https://<你的IP>:943

To login please use the "openvpn" account with "RR4ImyhwbFFq" password.
(password can be changed on Admin UI)
+++++++++++++++++++++++++++++++++++++++++++++++
```

### 2. 登录管理后台

使用上一步获取的 URL（例如 `https://<你的IP>:943/admin`）和凭据登录 **Admin UI**。

### 3. 管理用户和下载配置

- **修改管理员密码**：首次登录后，建议立即修改 `openvpn` 用户的密码。
- **添加新用户**：你可以在 Web 界面中直接添加新用户（免费版总共支持 2 个并发连接）。
- **下载客户端配置**：访问 **Client UI**（例如 `https://<你的IP>:943`），使用你创建的普通用户账号登录，即可下载对应的 `.ovpn` 配置文件。

### 4. 配置免密连接（避免每次输入密码）

OpenVPN 客户端每次连接时可能需要输入用户名和密码。如果你想避免这个步骤，有以下几种方法：

#### 方法一：在管理后台启用证书认证（最简便）

1. 登录 Admin UI (`https://<IP>:943/admin`)。
2. 进入 **User** > 选择你的用户。
3. 配置 **Authentication** 选项，启用证书和密钥认证。
4. 下载包含证书的 `.ovpn` 配置文件，无需输入密码即可连接。

<img width="1312" height="621" alt="image" src="https://github.com/user-attachments/assets/ad0652b1-73de-4012-bfa4-7fae24dd2073" />

 <img width="487" height="610" alt="image" src="https://github.com/user-attachments/assets/6171e86c-6159-4a6a-8ed2-60068f12a51b" />



#### 方法二：在客户端配置文件中保存凭据（本地可操作）

1. 下载获得的 `.ovpn` 配置文件后，用文本编辑器打开它。
2. 在文件末尾添加以下行：
   ```
   auth-user-pass creds.txt
   ```
3. 在同一目录下创建 `creds.txt` 文件，内容为：
   ```
   your_username
   your_password
   ```
   （将 `your_username` 和 `your_password` 替换为你的实际凭据）
4. 保护此文件的权限（重要）：
   ```bash
   chmod 600 creds.txt
   ```
5. 使用修改后的 `.ovpn` 文件连接，OpenVPN 会自动从 `creds.txt` 读取凭据。



#### 方法三：修改 .ovpn 配置文件（仅适用于 Linux/Mac）

在 `.ovpn` 文件中添加：
```
auth-nocache
auth-user-pass
```
然后使用以下命令连接，并在提示时输入密码（系统不会缓存）：
```bash
openvpn --config your_config.ovpn
```

**安全建议**：如果使用方法一保存凭据，请确保 `creds.txt` 文件权限为 `600`（仅所有者可读写），并避免在不安全的网络中使用。

## 安全警告

脚本**不会关闭** `ufw` 或 `firewalld`。检测到防火墙已启用时，只放行 943（Web UI）、443、1194（UDP）三个端口；没有防火墙时也不会主动开启。如果希望脚本代为启用 ufw，加 `--firewall` 参数。

> 早期版本曾直接执行 `ufw disable` 让服务器完全裸奔，该行为已移除。

---

## 社区版（无连接数限制）

Access Server 免费版只有 2 个并发连接。需要更多连接数就用社区版，走 easy-rsa 证书认证，autologin 无需账号密码。

```bash
curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/openvpn-ce.sh -o openvpn-ce.sh
sudo bash openvpn-ce.sh install --split china-direct --clients phone,laptop
```

> **机器上已经装了 Access Server？** 脚本会检测到 `openvpnas` 服务在跑并中止 ——
> 两者要抢同一批端口（1194/udp、443/tcp、943/tcp）。确认不再用 AS，就在命令后加
> `--stop-as`：停掉并 `disable`（**不卸载**，`systemctl enable --now openvpnas` 随时恢复）。
> 要继续用 AS，就 `--port 1195` 换端口并存 —— 但两套 VPN 各占一份内存，512MB 机器不建议。

### 分流模式

`--split` 决定客户端哪些流量走 VPN。国内网站打不开的问题就出在这一步：全局代理会让国内站点绕一圈美国再回来。

| 模式 | 行为 | 下发路由 |
|---|---|---|
| `all` | 全局代理，所有流量走 VPN | 无额外路由 |
| `china-direct`（默认） | 全部走 VPN，但中国大陆 IP 段直连 | 2677 条直连路由 |
| `foreign` | 只把清单里的境外网段送进 VPN，其余全部直连 | 103 条 VPN 路由（+2 条 DNS = 105 条控制消息） |

- `china-direct` 的国内段清单部署时从 GitHub 拉取，缓存在 `/etc/openvpn/ce-cn-cidrs.txt`，拉取失败会自动回退全局代理并告警。
- **路由由服务端 `push` 下发，不写进 `.ovpn`**。客户端配置只有证书，约 **2.7 KB**。
  早期版本把 1979 条 `route` 写进配置文件，会到 86 KB，OpenVPN Connect 导入时直接报
  `ERR_INVALID_CONFIG: option_error: profile is too large`（真实上限远低于文档说的 256 KB）。
  改成服务端下发后配置小到任何客户端都能导入，而且改分流规则不用让所有人重新下载配置。
- 清单共 **7456 段**。默认精度 `/21` 的做法是**丢掉比 /21 更细的网段**（它们改走 VPN，只影响那部分站点的速度，不影响可用性），
  保留 2677 条，覆盖原始清单 **99.3%** 的地址空间。

  | 精度 | 下发条数 | 覆盖原始清单地址 | 控制消息（实测） |
  |---|---|---|---|
  | `100%` | 7456 | 100% | 370 条（1164KB，双超） |
  | `/24` | 6425 | 100% | 约 310 条（824KB，超上限） |
  | `/22` | 4489 | 99.80% | **219 条**（弱网实测失败） |
  | `/21`（默认） | 2677 | 99.27% | **129 条**（实测稳定） |
  | `/20` | 1979 | 98.87% | **95 条**（实测） |
  | `/16` | 828 | 95.2% | 约 40 条 |
  | `/12` | 121 | 56.9% | 约 6 条 |

- **真正的瓶颈是控制消息条数，不是体积**：路由会被 `push-continuation` 拆成一条条 `PUSH_REPLY`，
  每条约塞 21 条路由，全部走可靠控制通道、逐条等 ACK。同样没超 768KB 推送上限，
  `/21` 的 129 条在跨境弱网上能稳定握手，`/22` 的 219 条会反复重连直到超时
  （日志里是 2 分钟内同一个 CN 反复 `Peer Connection Initiated`）。默认因此取 `/21`：
  比 `/20` 多覆盖 0.4% 的地址，消息数仍压在 130 条以内；线路丢包严重时再退到 `/20`。
- **100% 就别想了**：7456 条要推送 1164KB，既超 768KB 上限（`MAX_PUSH_SIZE`），
  又要拆成 370 条控制消息，两个上限同时踩。
- 精度可在面板「分流精度」里选：`100%` / `/24` / `/22` / `/21`（默认）/ `/20` / `/16` / `/12`，
  保存后自动重算并重启，客户端不用重新下载。命令行对应 `--route-full`、`--route-prefix 21`。
- `foreign` 的清单在面板「路由模型 → 境外网段清单」里维护，默认 **103 条**：Google/YouTube、
  Cloudflare（OpenAI、Claude）、GitHub、Telegram、X、Meta、Wikipedia、Netflix、AWS、Fastly、
  Discord，加上 Akamai（`23.32/11`、`2.16/13`、`104.64/10`）、Apple（`17/8`）、
  Microsoft/Azure（`20/8`、`40.64/10`）和 DigitalOcean / Vultr / Linode 的常用机房段。
- **为什么默认不是 `foreign`**：两种模型「猜错」的代价不对称。`china-direct` 漏判一个国内站，
  结果是它绕一圈美国——慢，但打得开；`foreign` 漏判一个境外站，结果是它直连——打不开，
  而这正是开 VPN 的目的。境外站也比国内更难枚举：一个页面会拉主站、静态资源、字体、视频分片，
  分散在 Cloudflare / Akamai / Fastly / 自建机房里，清单只能人工维护；国内段有 APNIC 分配表
  可以整份拉取，永远比手写清单完整。
- 反过来，`foreign` 适合「就固定上那二三十个站」：公司内网、几个 SaaS 后台、SSH 到某台机器。
  语义清楚、路由表干净、控制消息少，也不依赖国内段快照的更新。
- 切换：面板「路由模型」三选一，或 `openvpn-ce.sh set-split foreign`。**已在线的设备要断开重连**，
  push 的路由只在建连时下发一次。切到非 `china-direct` 后，精度、业务分类、工作场景三张卡片
  自动失效（它们的前提是「默认全走隧道」），分类写下的 ccd 会被清空；切回来会重新生成。
- 面板「代理范围」的命中测试会附带另一种模型的判定（「切到「只走境外段」会变成直连」），
  切之前先拿要用的域名预演一遍。
- 改了模式或裁剪精度执行 `apply-routes` 即可，`.ovpn` 不用重新下载。
- 面板「**生效清单**」页把当前在用的规则摊开：模式与精度、国内段总数/实际下发条数、
  全部下发网段（可展开或导出 `routes.txt`）、域名白名单、自定义规则。

### 业务分类（第二层，按需给某类业务更具体的路由）

「分流精度」只回答一个问题：**国内大段整体直连到什么粗细**。它是一刀切的——为了控制消息条数，
0.7% 的细碎网段被丢掉，落到这些网段上的站点就会绕美国再回来。

业务分类在同一套基础上再加一层，按**业务类型**单独决定某几类 IP 怎么走：

| 分类 | 覆盖 | 解析出的网段（示例） |
|---|---|---|
| 视频 | B 站、爱奇艺、腾讯视频、优酷、芒果、抖音、快手、西瓜 | 11 条 |
| 音乐 | 网易云、QQ 音乐、酷狗、酷我、咪咕 | 4 条 |
| 游戏 | 腾讯/网易游戏、米哈游、完美、盛趣、4399 | 6 条 |
| 支付银行 | 支付宝、财付通、银联、工建农中交招浦发 | 4 条 |
| 电商购物 | 淘宝/天猫、京东、拼多多、苏宁、唯品会 | 7 条 |
| 社交资讯 | 微博、知乎、小红书、豆瓣、百度、搜狐、新浪、网易 | 14 条 |
| 云与IDC | 阿里云、腾讯云、华为云、火山、七牛、又拍 | 9 条 |
| 政务公共 | 12306、税务总局、公安部、交管 122 | 6 条 |
| 应用商店 | 小米、华为、应用宝 | 1 条 |

每个分类有三态，**全局**设一份，**单个客户端**可以覆盖（不设就跟随全局）：

- `跟随基础`：什么都不额外下发（默认）；
- `强制直连`：把这些业务落在基础之外的网段补一条 `net_gateway`（补漏，条数很少）；
- `强制走 VPN`：下发比基础**更具体**的 `vpn_gateway` 路由，用最长前缀把这类业务盖回隧道
  ——比如想让腾讯视频走美国出口看海外版，而其他国内站点照旧直连。

工作方式与开销：

- 网段是**域名解析 + 国内分配表反查**得到的：先用阿里/腾讯 DNS 解析（服务器自带的 8.8.8.8
  会把国内域名解析到海外节点），再在 `ce-cn-cidrs.txt` / `ce-cn-apnic.txt` 里找包含该 IP 的
  最具体网段；单条最多放 `/16`，再宽就是整个运营商地址池了。
- 解析到海外 IP 时不生成直连路由（不会把国外地址硬塞成直连）。面板按当前模型标明它们的
  实际走向：「排除国内」和「全走隧道」下是「N 个海外 IP 走 VPN」，`foreign` 下清单外的
  是「N 个海外 IP 直连」——同一个数字，换个模型含义就反了，所以文案跟着模型走。
- 每个分类只有 1–14 条，全部加起来十几条，控制消息成本可以忽略（`/21` 是 129 条，加这些仍是 129–131 条）。
- 每客户端的差异走 OpenVPN 的 `client-config-dir`：面板往 `/etc/openvpn/ccd/<CN>` 写
  `push "route ..."`，只影响该客户端，其他客户端完全不受影响；分类改完重连即生效，不用重下 `.ovpn`。
- 网段随 DNS 变化，保存时自动重新解析超过 24 小时的分类；面板上也能点「重新解析全部域名」。
- `ce-cn-apnic.txt` 是 APNIC 中国 IPv4 分配段的快照（2026-12，5499 条合并段），用来识别
  主清单里没有、但确实在国内的地址（例如微博用的 `36.51.0.0/16`）。

### 工作场景（第三层，按职业一键切换）

业务分类按「业务类型」分，工作场景按「**你现在在做什么**」分。切一个场景，面板会把这个职业
**国内必须直连的专业站**解析成网段，补进客户端配置：

| 场景 | 国内直连站（举例） | 海外站（走 VPN） |
|---|---|---|
| 跨境电商 / 外贸 | 1688、菜鸟、顺丰、燕文、店小秘、马帮、单一窗口、电子口岸、PingPong | 亚马逊后台、Shopify、TikTok、Meta 广告、PayPal |
| 软件研发 | Gitee、CSDN、掘金、开源中国、阿里云/腾讯云/华为云控制台 | GitHub、npm、PyPI、Docker Hub、Stack Overflow |
| AI / 独立开发 | 智谱、Kimi、DeepSeek、MiniMax、魔搭、硅基流动 | OpenAI、Claude、Hugging Face、Colab、Cursor |
| 学术科研 | 知网、万方、维普、基金委、CARSI、学信网 | Google Scholar、arXiv、IEEE、Springer、PubMed |
| 金融投资 | 东方财富、同花顺、雪球、上交所、深交所、中国结算 | Bloomberg、TradingView、SEC、Nasdaq |
| 设计创意 | 站酷、花瓣、UI 中国、包图、千图、视觉中国、稿定 | Behance、Dribbble、Figma、Adobe、Unsplash |
| 影视 / 视频创作 | B 站创作中心、抖音创作者、剪映、新片场、VJ师、阿里云盘 | YouTube、Vimeo、Frame.io、Artgrid |
| 通用办公 / 协作 | 飞书、钉钉、企业微信、语雀、腾讯文档、金山文档、腾讯会议 | Slack、Notion、Zoom、Teams、Jira |

为什么需要它：这些站走 VPN 时最常见的三种故障——**网银/税务的风控与证书握手失败**、
**上传大文件卡住**、**登录态跳变要求重新验证**。它们本来就在国内，直连才对。

实现上就一句话：域名 → DNS → 国内网段 → **只补基础没有的更细段** → 写 ccd，所有客户端生效。

**它在什么情况下真有用**：默认 `/21` 已经覆盖 99.27%，实测切到「学术科研」只需补 1 条
（`115.31.64.0/22`），「跨境电商」补 0 条——因为大站都落在粗段里，再补就是冗余。
**把精度降到 `/16`（828 条、约 40 条控制消息，弱网最稳）时，场景才开始补差集**：
跨境电商补 5 条、学术补 2 条。所以正确用法是「**粗基础换稳定 + 场景补关键站**」，
而不是用场景去替代精度。

- 切换是全局的（所有客户端同一套），不重启 OpenVPN，重连生效。
- 面板显示「本场景 N 个国内站 → 解析出 M 条网段，基础已覆盖 X 条，需额外补 Y 条」。
- 域名 IP 会变，建议每周点一次「重新解析当前场景」。

### 子命令

| 命令 | 说明 |
|---|---|
| `install` | 部署服务端 |
| `add-client <名称> [天数]` | 新增客户端（默认 365 天；同名会重新导出配置） |
| `shared [天数] [--nopass]` | 导出共享配置：一份 `.ovpn` 多台设备共用（自动开启 `duplicate-cn`） |
| `list` | 列出客户端：状态、到期时间、剩余天数、是否设了密码 |
| `renew <名称> [天数]` | 续期：重新签发证书并重新导出配置（旧配置立即失效） |
| `passwd <名称> <密码>` | 设置客户端连接密码 |
| `passwd-del <名称>` | 清除客户端连接密码 |
| `embed <名称> <密码>` | 把凭据写进配置：文件即登录，不弹登录框 |
| `embed-off <名称>` | 从配置里移除凭据，恢复弹窗输入 |
| `nopass <名称>` | 单个客户端免密：完全不要密码，服务端按证书放行 |
| `nopass-del <名称>` | 取消免密，恢复要求密码 |
| `nopass-list` | 列出免密客户端 |
| `limit <账号> <N>` | 该账号最多同时在线 N 台设备（0 = 不限制），超出踢掉最早的 |
| `limit-del <账号>` | 该账号恢复使用默认上限 |
| `limit-default <N>` | 默认每账号上限，默认 5，改完立即生效 |
| `limits` | 查看每账号上限与当前在线数 |
| `auth on\|off` | 开启/关闭用户名密码认证（全局） |
| `apply-routes` | 重新生成服务端分流路由并重启（客户端不用重下配置） |
| `revoke <名称>` | 吊销客户端 |
| `status` | 查看服务状态与当前连接 |
| `diag` | 「连上了但没网」逐层体检：隧道 / 转发（ip_forward、NAT、FORWARD）/ 解析（DNS） |

### 有效期与密码

客户端证书默认 **365 天**，签发时可用 `add-client <名称> 30` 指定，面板里也能填。

到期后证书失效、客户端连不上。`list` 和面板都会显示剩余天数，面板对 30 天内标橙、7 天内标红。

**密码认证**默认关闭（仅证书）。开启后：

```bash
openvpn-ce.sh passwd phone '你的密码'
openvpn-ce.sh auth on
```

客户端连接时**用户名填客户端名称、密码填设置的那个**。配置文件泄露也连不上，因为服务端要校验密码。

> ⚠️ 开启/关闭密码认证会重新生成全部 `.ovpn`，旧配置立即失效，需要重新下载。
> 没设密码的客户端在开启后会连不上，先把密码设好再开。
> 改密码本身不需要重新下载配置。

### 给单个客户端免密

密码认证是全局开关，但**免密可以按客户端单独设**——常见需求：手机那个配置不想每次输密码，
给同事的临时配置要密码。

```bash
openvpn-ce.sh nopass phone        # phone 这个配置以后直接连
openvpn-ce.sh nopass-list         # 看哪些是免密的
openvpn-ce.sh nopass-del phone    # 恢复要密码（记得先 passwd 设一个）
```

> 面板上**不提供**「设为免密」入口：免登录已经覆盖了它的全部实际用途，而免密的吊销
> 只能靠吊销证书，比改密码麻烦。确实需要（比如设备存不了密码）走命令行
> `openvpn-ce.sh nopass <名>`，列表里会显示 `免密`。

实现方式是服务端配 `auth-user-pass-optional`，由认证脚本先看**证书 CN 是否在免密名单**
（`/etc/openvpn/ce-nopass.conf`）里，在名单里直接放行；不在名单里且没带密码的一律拒绝。
所以删掉 `.ovpn` 里的 `auth-user-pass` 行并不能绕过密码——只会走到「没密码 → 拒绝」这条分支。
用户名还必须与证书 CN 一致，避免拿 A 的证书配 B 的密码。

> ⚠️ 免密意味着**拿到那个 `.ovpn` 文件的人就能连**。给这类配置设短有效期
> （`renew <名称> 30`），文件外传后立刻 `revoke`。

### 免登录：把凭据写进配置

免密是「不要密码」，免登录是「**密码还在、只是预先写进文件**」——文件本身就能连，
服务端照旧校验。多数人想要的其实是这个：密码可以随时改，一改旧文件立刻失效。

「设置密码」和「下载免登录配置」是两个独立动作，面板上就是两个按钮：

- **下载** —— 当前配置；没写凭据时会弹登录框
- **下载免登录** —— 用已设过的密码生成一份带凭据的配置，直接给你文件

```bash
openvpn-ce.sh passwd phone '你的密码'   # 第一步：设密码（只需一次）
openvpn-ce.sh embed phone              # 第二步：用这个密码生成免登录配置
openvpn-ce.sh embed phone '新密码'      # 也可以一步设密码并写入
openvpn-ce.sh embed-off phone          # 把凭据从配置里拿掉，恢复弹窗
```

写进去的是标准的内联块，OpenVPN 2.x 官方支持：

```
<auth-user-pass>
phone
密码
</auth-user-pass>
```

几个细节：

- 重新导出配置（`auth on/off`、`renew`、改分流）时会**自动把已有密码带过去**，
  从旧 `.ovpn` 里读回来，不会因为一次重新生成就丢掉。
- `passwd <名称> <新密码>` 之后旧配置里的密码就过期了，脚本会提示；
  要同步就再执行一次 `embed <名称> <新密码>`。
- 面板客户端那一行有两个下载按钮：**下载** / **下载免登录**。列表里显示 `免登录`。
  一个客户端一旦是免登录，它后面所有的「下载」「链接」「打包」拿到的都是免登录版。
- 为了能「不用再输一遍密码就生成免登录配置」，密码会额外存一份明文在
  `/etc/openvpn/ce-secrets.conf`（`0600 root`，OpenVPN 以 nobody 运行时读不到）。
  服务端校验永远只用 `ce-users.conf` 里的哈希。这份明文的风险与服务器上本来就有的
  CA 私钥同级——能读到它的人早就能签发任意证书了。
- OpenVPN Connect（iOS/Android）导入后如果仍然弹一次登录框，输入一次并打开
  「保存密码」即可，之后不再提示；桌面端（Tunnelblick / OpenVPN GUI / NetworkManager）
  直接就是免登录。

认证脚本是 `/usr/local/sbin/openvpn-ce-auth.py`，密码用 PBKDF2-SHA256 存在
`/etc/openvpn/ce-users.conf`（`0640 root:nogroup`——因为 OpenVPN 降权后是以
`nobody` 身份执行校验脚本的，权限收太紧会直接认证失败）。

### 一份配置多端共用（shared）

默认每个客户端一张证书，一份 `.ovpn` 只适合一台设备。想「导出一份，手机 / 电脑 / 平板都装它」，
卡点不是复制文件，而是服务端那条默认规则：**同一个证书名只允许一条连接**，第二台连上会把
第一台顶下线。所以「共用」要同时满足两件事——同一张客户端证书 + 服务端 `duplicate-cn`。
（`tls-crypt` 密钥本来就是全体客户端共用的，不是限制点。）

```bash
openvpn-ce.sh shared            # 生成共享配置，沿用当前认证方式
openvpn-ce.sh shared 730        # 指定有效期
openvpn-ce.sh shared --nopass   # 免密版：导入即可连，不问账号密码
```

产物是 `/root/openvpn-clients/shared.ovpn`，一份文件装到所有设备。脚本会自动：

- 在 `server.conf` 里补 `duplicate-cn`（已存在就跳过；补了会重启一次服务）
- 签发或复用 `shared` 这张客户端证书
- 认证开着的时候，把 `shared` 登记进 `/etc/openvpn/ce-shared.conf`

最后一步是必须的：共用证书后各设备的登录用户名不可能都等于证书 CN，而认证脚本默认要求
「用户名 == CN」来防止「拿 A 的证书 + B 的密码」拼着用。共享名单里的 CN 放开这条限制，
但**账号密码仍然逐个校验**——所以谁连过、连了几台都查得到，也能单独停某个人：

```bash
openvpn-ce.sh passwd-del pc     # pc 这个账号停用，其他人不受影响
openvpn-ce.sh revoke shared     # 所有装了共享配置的设备一起失效
```

每台设备仍会分到不同的隧道 IP（`10.8.0.4` / `.5` / `.6` 这样），互不冲突。

两种模式怎么选：

| 模式 | 命令 | 代价 |
|---|---|---|
| 带账号 | `shared` | 每台设备第一次要输一次账号密码 |
| 免密 | `shared --nopass` | 文件本身就是通行证，转发出去谁都能连 |

免密版适合「都是自己的设备」；万一文件外泄，只能 `revoke shared` 让所有设备一起作废。
要发给别人就用带账号的版本。

面板上对应「客户端配置 → 共享配置」区块，一键生成、一键下载；客户端表里那一行标着「共享」，
吊销时的确认语也会提示「所有装了这份文件的设备同时掉线」。

#### 想要 100% 完整分流

`shared.ovpn` 的路由是服务端推送的（当前精度）。要 7456 条全量、不依赖推送，就把路由写进配置：

```bash
# 清单默认取安装时落盘的 /etc/openvpn/ce-cn-cidrs.txt
python3 scripts/build_full_profile.py shared.ovpn shared-100.ovpn
```

生成的文件约 **330KB**，里面是 `route-nopull` + 7456 条点分掩码路由（写成 `x.x.x.0/24` 无效，
OpenVPN 会当主机名去解析然后静默丢弃）。服务端推送的路由会被忽略，弱网下握手只发 1 条
`PUSH_REPLY`，不会卡在 331 条控制消息上。

**OpenVPN Connect 装不进去，这是客户端的硬限制。** OpenVPN Connect（Windows / macOS / iOS /
Android，全部基于 ovpn3 核心）对 profile 有两道检查：

- 文件字节数 ≤ 256KB，超了报 `The file size exceeds the limit of 256 KB`；
- **解析后**的 profile 体积 ≤ 262144 字节（`ProfileParseLimits::MAX_PROFILE_SIZE`），超了报
  `ERR_INVALID_CONFIG: option_error: profile is too large`。

第二道才是真正的墙，算法在 `openvpn/common/options.hpp` 的 `OptionList::parse_from_config`：先
`add_string(整段文本)`，再每个选项 `+64`（`OPT_OVERHEAD`）、每个参数 `+16`（`TERM_OVERHEAD`）。
所以一条 `route 1.0.1.0 255.255.255.0 net_gateway` 计 **168 字节**（整行 40 字节 + 64 + 4×16，
指令名 `route` 本身也算一个参数）。

7456 条 = **1267KB**，是上限的 4.8 倍。因此**把文件压到 73KB 也没用**——文件过了第一道检查，
解析时照样超限，真机三轮实测（330KB、239KB、73KB）全部报同一个错。

按这套计费，OpenVPN Connect 能容纳的路由上限只有 **约 1509 条（覆盖 98.3%）**，比服务端推送的
`/21`（2677 条 / 99.27%）**还少**。也就是说，在 Connect 上把路由写进配置，精度反而更低。

推送走的是另一条通道（`MAX_PUSH_SIZE = 786432`，不受 profile 限制），各精度实际推送量与
PUSH_REPLY 控制消息条数（每条约 21 条路由）：

| 服务端精度 | 路由条数 | 推送体积 | 覆盖地址 | PUSH_REPLY 条数 | 能否推送 |
|---|---|---|---|---|---|
| `/20` | 1979 | 306KB | 98.870% | **95（实测）** | ✅ 弱网兜底 |
| `/21`（当前） | 2677 | 415KB | 99.273% | **129（实测）** | ✅ 实测稳定 |
| `/22` | 4489 | 698KB | 99.797% | **219（实测）** | ⚠️ 体积没超，弱网实测连不上 |
| `/23` | 5302 | 824KB | 99.915% | ≈253 | ❌ 超 768KB |

`/22` 那次失败很有代表性：697KB 没到 768KB 上限，纯粹是 219 条控制消息在跨境弱网上逐条等 ACK
等不及，日志里 2 分钟内同一个 CN 反复 `Peer Connection Initiated`。所以**能推送 ≠ 能连上**，
选精度要看消息条数，`/21` 的 129 条才是实测能稳住的档位。

**结论：用 2.8KB 的标准版，路由交给服务端 push。** `--max-kb` 只在「push 反复超时、宁可牺牲
精度也要把路由写死在本地」时才有意义，代价是精度比 `/21` 还低：

| 计费预算 | 条数 | 文件大小 | 覆盖原始清单地址 |
|---|---|---|---|
| 256KB（上限） | 1479 | 65KB | 98.24% |
| 240KB | 1376 | 61KB | 98.02% |
| 220KB | 1264 | 56KB | 97.74% |

```bash
python3 scripts/build_full_profile.py shared.ovpn shared-phone.ovpn --max-kb=256
```

若要更高的覆盖率，正确做法是**提高服务端 push 精度**，而不是加大客户端配置：

```bash
# 保留 /21 及更粗的网段（2677 条 / 99.273%，129 条控制消息，实测稳定）
sed -i 's/^ROUTE_MAX_PREFIX=.*/ROUTE_MAX_PREFIX=21/' /etc/openvpn/ce-install.conf
openvpn-ce.sh apply-routes
```

各前缀精度的完整对照（解析计费含 8.3KB 固定开销）：

| 保留前缀 | 条数 | 路由文本 | 解析计费 | 覆盖地址 |
|---|---|---|---|---|
| `≤/16` | 828 | 36KB | 145KB | 95.175% |
| `≤/18` | 1195 | 52KB | 207KB | 97.586% |
| `≤/20` | 1979 | 86KB | 339KB | 98.870%（超限，只能靠 push） |
| `≤/22` | 4489 | 196KB | 763KB | 99.797%（超限） |
| `≤/24` | 6425 | 281KB | 1089KB | 99.996%（超限） |
| 全部 | 7456 | 329KB | 1267KB | 100%（超限） |

桌面端要看用的是哪个客户端：**OpenVPN GUI / Tunnelblick / NetworkManager 是 C 实现，没有这道
限制**，330KB 全量版可以直接用；**OpenVPN Connect 桌面版基于同一套 ovpn3，同样装不进 330KB**。

### 每账号并发上限（默认 5）

同一份配置可以装到多台设备，但「能装多少台」和「能同时在线多少台」是两件事。默认每个账号
最多 **5 台**同时在线，第 6 台连上时会**踢掉最早的那条**，而不是把新连接拒之门外。

为什么是踢旧而不是拒绝：手机在弱网下会反复重连，每次重连都可能留下一条还没超时的会话
（`keepalive 10 120`，最长 2 分钟才回收）。如果按「满 5 条就拒绝」处理，用户会把自己锁在门外
长达两分钟，表现就是「怎么都连不上」。踢旧的则永远给最新一次连接让路。

```bash
openvpn-ce.sh limits                 # 看谁在线、各自的上限
openvpn-ce.sh limit pc 2             # pc 这个账号最多 2 台
openvpn-ce.sh limit-del pc           # 恢复默认
openvpn-ce.sh limit-default 5        # 改默认值（0 = 不限制）
```

配置落在 `/etc/openvpn/ce-limits.conf`（`0640 root:nogroup`）：

```
default 5
pc 2
```

计数按**登录用户名**；免密客户端没有用户名，按证书 CN 算。UDP 1194 与 TCP 443 两个实例的
会话合并统计，踢人走管理接口（`127.0.0.1:7505 / 7506`，只监听本机、带密码，密码在
`/etc/openvpn/ce-mgmt.pass`）。改完立即生效，不用重启，客户端也不用重新下载配置。

老服务器升级到这一版后，跑一次 `openvpn-ce.sh apply-routes` 把 `client-connect`、`management`
写进两个实例的配置并重启（会断一次现有连接）。脚本已经存在时会自动补齐，不会重复写。

面板首页的「并发上限」卡片可以直接改默认值、给单个账号设上限，底部还会列出最近的踢人记录
（`journalctl` 里搜 `[limit]` 也能看到）。

## 管理面板

```bash
curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install-panel.sh -o install-panel.sh
sudo bash install-panel.sh --port 8080 --password '你的密码'
```

功能：

- **客户端管理**：新建、下载、**吊销**（删除配置并更新 CRL，立即失效）
- **共享配置**：一份 `shared.ovpn` 装到所有设备，多端同时在线（服务端自动开 `duplicate-cn`）；
  勾「免密版」生成导入即连的版本；「生成 100% 全量版」把 7456 条国内网段写进配置本身
  （约 330KB，仅桌面 C 客户端可导入；OpenVPN Connect 会报 `profile is too large`）
- **有效期**：新建时可填天数，列表显示到期时间与剩余天数，支持一键**续期**
- **连接密码**：按客户端设置用户名密码，服务端校验；面板一键开关密码认证
- **一次性下载链接**：生成 5 分钟有效、下载一次即失效的短链，发给别人不用给面板密码
- **在线连接**：谁在线、来源 IP、内网 IP、上下行流量、连接时长
  （读服务端 status 文件，每 10 秒刷新；断开后最多再显示约 2 分钟，等 keepalive 超时）
- **IP 走向（五张卡合为一组）**：路由模型 / 分流精度 / 业务分类 / 工作场景 / 代理范围
  按四层排列，每层标出**作用范围**（全体客户端还是按设备）、**生效代价**（重启断线 / 重连 / 即时）
  和**当前贡献条数**，顶部一条实时合计：`基础 + 分类 + 场景 + 单点 = 最终下发`。
  这五张不是五个并列开关，而是同一张路由表的四层叠加
- **分流精度**：每个选项实时标注条数、推送体积、覆盖率；超过 768KB 推送上限的精度会提示
  客户端握手失败（`/22` 697KB / 99.797% 是推荐上限，`/23` 起超限）
- **服务健康**：VPN / dnsmasq / 面板三个服务的状态与一键重启
- **DNS 策略**：分流（不阻断）／白名单管控（只放行列表内域名，其余返回 0.0.0.0）
- **代理范围**：按域名或 IP/CIDR 指定「走 VPN」还是「直连」，支持批量导入和**规则命中测试**
- **实验台**：把一批域名贴进来，三路 DNS（客户端 dnsmasq / 国内 / 上游）解析对比，
  再逐个 IP 判定走 VPN 还是直连，可直接一键加成规则
- **安全**：TOTP 二次验证、操作审计日志、PKI 备份下载

> OpenVPN 只能按 IP 分流，域名在保存时会解析成当前 IP 写入配置。CDN 站点 IP 会变，
> 面板上点「重新解析」刷新即可；也可以由面板每 24 小时自动刷新一次。

安装脚本会把客户端 DNS 指向 VPN 网关，并生成 systemd 服务：

```bash
systemctl status openvpn-panel
openvpn-panel.py --status                 # 当前策略、规则、在线连接
openvpn-panel.py --set-password '新密码'   # 重置面板密码
openvpn-panel.py --totp-reset             # 手机丢了，清除二次验证
openvpn-panel.py --audit 100              # 最近 100 条操作记录
openvpn-panel.py --apply                  # 重新生成 dnsmasq 配置
openvpn-panel.py --lab google.com baidu.com   # 实验台：看这些域名走 VPN 还是直连
openvpn-panel.py --token phone            # 生成一次性下载链接
openvpn-panel.py --bundle                 # 打包全部客户端配置到 /root
sudo bash install-panel.sh --uninstall    # 卸载面板（不动 VPN）
```

重跑 `install-panel.sh` 是安全的：会保留已有密码、面板里配好的规则，以及自签证书（指纹不变，
浏览器不用再点一次「继续前往」）。确实要换证书就加 `--renew-cert`。

> ⚠️ 面板默认是明文 HTTP，登录密码和含客户端证书的 `.ovpn` 会在公网裸传。加 `--tls` 启用自签 HTTPS，或用 `--bind 127.0.0.1` 配合 SSH 隧道访问。

## 改代码后自检

```bash
bash scripts/check.sh
```

检查 shell 语法、Python 语法，以及几项一旦写错就会**静默失效**的关键配置：
认证脚本是否挂上、`optional` 是否在、status 文件是否生成、路由是否走服务端 push、
认证脚本降权后是否还能写用户表、状态解析是否同时兼容 2/3 版格式。

这几项的共同点是：写错了服务照样启动，只是功能默默不工作（典型如「在线连接恒为 0」
就是 status 解析只认老格式导致的）。所以放在自检里，比每次上线后人工点一遍靠谱。

> 改完面板代码记得 `systemctl restart openvpn-panel`，否则新加的路由还是 404。
