# 快速上手

> **语言**：简体中文 | [English](../en/getting-started.md) · [返回文档首页](./README.md)

5 分钟内完成 MyTerm 安装、本地安全库初始化与首次远程连接。

## 1. 安装 MyTerm

前往 [GitHub Releases](https://github.com/scriptk1d/myterm/releases) 下载对应操作系统与 CPU 架构的安装包。所有版本均以 `CGO_ENABLED=0` 编译，无外部动态库依赖。

| 平台 | 支持架构 | 发布产物 |
| :--- | :--- | :--- |
| **Linux** | `amd64`、`arm64`、`riscv64`、`loong64`、`386` | `.deb`、`.rpm`、`.tar.gz`、`PKGBUILD` |
| **Windows** | `amd64`、`arm64` | Setup 安装包（`.exe`）、`.msi`、绿色便携 `.zip` |
| **macOS** | `amd64`、`arm64` | `.dmg`、`.app.zip` |

### 启动工作台

- **桌面启动**：从应用菜单启动 **MyTerm**，或在终端执行 `./myterm`。
- **Windows 说明**：`myterm.exe` 采用原生 GUI 子系统（`-H=windowsgui`）编译，后台采集器均以纯 Go Win32 API 或 `CREATE_NO_WINDOW` 运行，不会闪烁黑框。
- **查看版本与构建信息**：

```bash
./myterm --version
```

### 应用内更新与通道切换

打开 **设置（`Ctrl+,`）-> 常规**（或 **帮助 -> 检查更新**），可在 **稳定版（Stable）** 与 **预览版（Beta / Pre-release）** 通道间切换。环境感知更新器会自动识别 `.deb`、`.rpm`、AppImage、便携压缩包、Windows Setup/MSI 及 macOS `.app`/`.dmg`，并在应用更新前强制校验 `SHA256SUMS.txt`。

## 2. 首次启动与安全初始化

1. **语言与主题**：点击右下角状态栏的语言或主题入口，即可在 `简体中文`、`繁體中文`、`English`、`日本語` 与多款暗色/亮色主题（如 `Catppuccin Mocha`、`Catppuccin Latte`）间实时切换。
2. **开启配置库加密（推荐）**：打开 **设置（`Ctrl+,`）-> 安全与密码库** 设置主密码。MyTerm 使用 **Argon2id** 加密本地保存的凭据与私钥，按下 `Ctrl+Shift+L` 可随时锁屏并清空内存中的已解锁密钥。
3. **开机自启动（可选）**：如需常驻 MyDesk 被控端或后台隧道，可在 **设置 -> 常规** 开启跨平台开机自启。

## 3. 建立你的第一个连接

MyTerm 提供三种快速连接方式：

### 方式一：单行智能快连

直接在左侧 **会话管理（Explorer）** 顶部搜索框输入或粘贴任意连接串并回车：

- SSH 简写：`ops@10.24.8.15` 或 `root@192.168.1.10:2222`
- 完整 OpenSSH 命令：`ssh -p 2222 ubuntu@example.com -i ~/.ssh/id_ed25519 -J bastion@1.2.3.4`
- SFTP 目录挂载：`sftp://ops@10.24.8.15/var/www`
- 图形远控：`mydesk://415-829-603`、`rdp://Administrator@10.0.0.50`、`vnc://10.0.0.60:5901`
- 串口与原始总线：`serial:///dev/ttyUSB0?baud=115200`、`udp://10.24.8.15:2405`

### 方式二：多协议新建连接向导（`Ctrl+N`）

![新建多协议连接向导](../images/manual/02_new_connection_wizard.png)

1. 按下 `Ctrl+N`（或点击 **会话管理** 顶部 `+`）。
2. 选择协议分类：**远程终端**、**图形桌面**、**文件传输**、**串口 / UART** 或 **原始报文**。
3. 填写主机、端口与认证方式（自动 Agent + 密钥 + 密码、私钥文件、KeePass `?keyring_id=` 或 MFA/OTP）。
4. 可选：切换到 **路由与隧道（Route & Tunnel）** 标签页，挂载 WireGuard 隧道（`wg://`）、SSH 跳板机或 SOCKS5/HTTP 代理。
5. 勾选 **保存到会话库**，点击 **连接会话**。

### 方式三：导入现有 SSH 配置

点击 **会话管理** 顶部 **导入 SSH 配置**，可直接从 `~/.ssh/config`（亦支持 PuTTY、MobaXterm）导入主机、端口、`IdentityFile` 与 `ProxyJump`。

## 4. 尝试上传文件

建立 SSH 会话后：

- 直接将本地文件或文件夹**拖放到终端画布**，即可通过复用 SFTP 上传到终端当前工作目录；或
- 将左上角切换到 **文件管理（Filer）**，同屏浏览远端目录、上传下载、打包解压与搜索。

## 下一步

- 打造顺手的日常 SSH 工作流：[替代传统 SSH 客户端](./guides/ssh-client.md)
- 可视化远端网卡/路由并抓包：[远端网络拓扑与交互式抓包](./guides/remote-topology-capture.md)
- 零信任远程桌面：[MyDesk 实战指南](./guides/mydesk.md)
