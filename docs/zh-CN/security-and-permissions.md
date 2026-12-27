# 安全与权限模型

> **语言**：简体中文 | [English](../en/security-and-permissions.md) · [返回文档首页](./README.md)

MyTerm 面向高信任度基础设施运维场景。本页说明凭据加密方式、零信任远控保护机制，以及 MyTerm 在本地与远端如何请求最小权限或在无权限时安全降级。

## 1. 凭据存储与密码库保护

- **Argon2id 加密配置库**：在 **设置（`Ctrl+,`）-> 安全与密码库** 开启主密码后，所有本地保存的会话密码、私钥与 API Token 均经由 Argon2id 派生密钥落盘加密。
- **内存隔离与一键锁屏（`Ctrl+Shift+L`）**：锁屏会立即清除内存中的已解锁密钥及缓存的 sudo/TUN 密码，并关闭所有已打开的提权弹窗。
- **KeePass `.kdbx` 密钥库（`v2.3.0+`）**：纯 Go 原生读写 KDBX 3.1 / 4.0 / 4.1（`Argon2d`、`Argon2id`、`AES-KDF`；`ChaCha20`、`AES-256-CBC`、`Twofish-256-CBC`）。通过 `?keyring_id=<uuid>` 动态绑定凭据，避免明文密码散落在会话配置中。
- **SSH 中间人告警与粘贴防火墙**：主机指纹变更弹窗强制采用防误触按钮层级（**中止连接**为主按钮，**信任新密钥并重连**为红色高危按钮）；多行命令粘贴到终端前会经过粘贴防火墙确认。
- **敏感信息脱敏**：`FormatURI`、路由摘要与 VFS `rsync://` 令牌均会对内嵌代理/会话凭据脱敏（`cred_ref` 为 60 秒一次性内存令牌）。

## 2. 零信任端到端加密（MyDesk 与中继）

- **密钥交换与加密算法**：每次 MyDesk 会话均执行临时 **X25519** 密钥交换，所有视频帧、键鼠输入、远端终端与文件剪贴板数据全部使用 **ChaCha20-Poly1305** 端到端加密。
- **盲中继架构**：当 UDP P2P 打洞回退到自建或公共 `MRLY v1` 中继（`:21118`）时，中继仅通过挑战-响应 `HMAC-SHA256` 完成会话握手撮合，始终无法看到明文画面、剪贴板文件或访问密码。
- **SSRF 与分享加固**：远程快捷指令订阅与 HTTP/Web 分享均启用 DNS 重绑定与云元数据 SSRF 传输层防护、严格 CSP 头与限流保护。

## 3. 本地最小权限提权策略

MyTerm 避免以 root 或管理员身份运行整个图形界面，仅在特定功能需要时按最小权限申请提权：

| 功能 | Linux | Windows | macOS |
| :--- | :--- | :--- | :--- |
| **应用级用户态 WireGuard** | 零权限（纯用户态 `netstack`） | 零权限 | 零权限 |
| **系统级 OS WireGuard TUN** | 通过 `sudo` / `pkexec` 为 `myterm` 授予最小能力 `setcap cap_net_admin+ep` | 校验 `wintun.dll`（Authenticode `WireGuard LLC` 签名固定 + SHA-256 + COFF 架构校验）后通过 UAC `--install-wintun` 安装 | 弹窗请求管理员权限配置 `utun` 路由 |
| **特权端口监听（`< 1024`）** | 最小能力 `setcap cap_net_bind_service+ep` | UAC 提权弹窗 | 管理员授权弹窗 |
| **Windows 服务与 UIPI 控制** | 不适用 | 交互式 UAC 弹窗（`--mydesk-uac-agent`）或 `myterm-mydesk-svc` `LocalSystem` 服务；文件操作、剪贴板与 ConPTY 通过 `WTSQueryUserToken` 自动降权至当前桌面用户 | 不适用 |

### WireGuard 用户态默认安全入站策略（`v2.3.5+`）

新建用户态 WireGuard 隧道默认启用 **`IngressModeBuiltin`（仅暴露 MyTerm 内置服务）**，仅开放活跃的 MyDesk、Relay、Rsync 与 Web/HTTP 分享端口，隔离本机 Redis/数据库等第三方端口。如需更宽泛转发，可在 WireGuard Studio 中显式切换为 `all_local`、`custom` 或 `outbound_only`。

## 4. SSH 远端抓包：8 种权限分支决策矩阵

打开 **远端网络拓扑（`v2.3.5-beta.6+`）** 时，MyTerm 先执行一次**只读**探测，准确识别远端主机抓包条件，再决定交互路径：

| # | 远端主机状态 | MyTerm 行为 |
| :--- | :--- | :--- |
| 1 | 未安装 `tcpdump` | **不支持抓包** — 显示非阻塞诊断条与安装命令（`apt`/`dnf`/`apk`），拓扑浏览完全可用。 |
| 2 | 以 `root`（`uid=0`）连接 | **直接抓包** — 立即启动 `tcpdump`，无需输入密码。 |
| 3 | 非 root 但具备 `cap_net_raw`（`getcap`）或属于 `pcap`/`wireshark` 组 | **直接抓包** — 无需 `sudo` 直接启动。 |
| 4 | 非 root 但配置了免密 `sudo -n tcpdump` | **免密 `sudo -n` 抓包** — 无需输入密码直接启动。 |
| 5 | 非 root 且 `sudo` 需要密码（支持 `setcap`） | **弹出提权窗口** — 提供 **（推荐）授予最小权限 `setcap cap_net_raw,cap_net_admin=eip`**（后续免密）或 **单次 `sudo -S`**（密码仅经内存 stdin 传递，不落盘、不回显）。 |
| 6 | 目标文件系统不支持 `setcap`（`nosuid` / 只读 / OverlayFS） | **自动降级** — 平滑回退为单次 `sudo -S` 抓包。 |
| 7 | 无 `sudo`、当前用户不在 `sudoers` 或处于 `NoNewPrivs: 1` | **不支持抓包** — 清晰说明原因并提供可复制的抓包命令，绝不死循环弹窗。 |
| 8 | 容器或受限命名空间缺少 `CAP_NET_RAW` | **不支持抓包** — 提示缺少网络命名空间能力，保留只读拓扑浏览。 |

![远端抓包最小权限提权弹窗](../images/manual/27_remote_topo_elevate_modal.png)

### 强制抓包安全护栏

- **SSH 防回环保护**：默认附加 `and not (host <ssh_client_ip> and port <ssh_port>)`，避免在管理网卡抓包时引发指数级 SSH 流量回环风暴。
- **严格参数白名单校验**：构造远端命令前对网卡名、IPv4/IPv6、CIDR、MAC 与二进制路径做严格校验。
- **优雅进程清理**：停止抓包或关闭拓扑页时依次发送 `SIGINT` → 等待 `80ms` → `SIGTERM`，再关闭 SSH exec 流，避免远端残留僵尸 `tcpdump` 进程。
