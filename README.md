# OpenVPN Access Server 一键安装脚本（低内存优化）

本项目提供一个 Shell 脚本，用于在低内存（如 512MB）的 Linux 服务器上一键安装 **OpenVPN Access Server**（商业版）。脚本会预先处理 Swap 内存创建和防火墙关闭，然后调用官方安装程序完成安装。

## 特性

- **一键安装**：单个命令完成所有部署工作。
- **官方版本**：安装 OpenVPN Access Server，提供友好的 Web 管理界面。
- **免费授权**：包含 2 个免费的并发连接数，适合个人或小型团队使用。
- **低内存优化**：自动创建并启用 Swap 交换分区，缓解低内存服务器的运行压力。
- **防火墙自动处理**：自动检测并关闭 `ufw` 和 `firewalld`，避免连接问题。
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
sudo bash <(curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh)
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
sudo bash <(curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh) 3.2.0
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
sudo SWAP_SIZE_MB=2048 bash <(curl -fsSL https://raw.githubusercontent.com/clhui/openvpnfor0.5G/main/install.sh)
```

## 参数说明

| 参数 | 说明 |
|---|---|
| 无 | 安装/切换到默认版本 3.2.1 |
| `3.2.0` | 指定目标版本 |
| `-y, --yes` | 跳过交互确认 |
| `-f, --force` | 已是指定版本时也强制重装 |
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

本脚本为了最大程度地简化安装，会自动禁用 `ufw` 和 `firewalld`。这意味着服务器的防火墙将被关闭。在生产环境中，建议根据实际需求配置更精细的防火墙规则，而不是完全禁用。
