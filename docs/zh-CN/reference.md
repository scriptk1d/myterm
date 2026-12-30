# 技术参考与架构索引

> **语言**：简体中文 | [English](../en/reference.md) · [返回文档首页](./README.md)

本页汇总上游代码仓库维护的架构设计、底层协议规范、命令行参数、默认快捷键与支持的协议 URI 速查。

## 1. 上游架构与协议规范

以下技术文档随代码在上游仓库同步维护：

- **[AI 极速构建与模块编排手册（`AGENTS.md`）](../../AGENTS.md)** — 三层可组合单仓库契约、16 个 `modules/*` 清单、5 大强类型能力接口与 25 行自定义工具示例。
- **[系统整体架构（`docs/ARCHITECTURE.md`）](../ARCHITECTURE.md)** — 完整 56 个 `pkg/*` 底层包与 16 个 `modules/*` 拓扑、并发模型、UI Signal 线程安全边界与零 CGO 构建体系。
- **[P2P 穿透与中继协议规范（`docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`）](../P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md)** — `MRLY v1`（`:21118`）、`MRDP`/`MUDP`（`:21119`）、`HMAC-SHA256` 认证、4 阶段 UDP 打洞与 `UDPStreamConn` SACK 传输规范。
- **[核心能力详述（`docs/features/KEY_CAPABILITIES.md`）](../features/KEY_CAPABILITIES.md)** — 按子系统整理的核心技术特性。
- **[版本更新亮点（`docs/features/RELEASE_HIGHLIGHTS.md`）](../features/RELEASE_HIGHLIGHTS.md)** — 历代版本详细变更记录。
- **[原生 C11 `mydeskd` 守护进程（`mydesk-c/README.md`）](../../mydesk-c/README.md)** — 零外部依赖 C11 中继与被控端守护进程。

### 分模块设计参考（`docs/modules/`）

| 编号 | 模块文档 | 覆盖范围 |
| :--- | :--- | :--- |
| 01 | [应用入口、编排内核与工作台 UI](../modules/01_app_entry_and_workbench_ui.md) | `main.go`、`cmd/*` 组合预设、`pkg/wb` 编排内核、`pkg/workbench` 五区 GPU 外壳、`modules/*`、主题与国际化 |
| 02 | [VT 终端引擎与交互体验](../modules/02_vtterm_engine_and_terminal_ux.md) | 纯 Go `pkg/vtterm`、ECMA-48 / VT520、Kitty Graphics、`OSC 7/8/52/133`、`.cast` 回放 |
| 03 | [多协议、SSH 与串口总线](../modules/03_protocols_ssh_and_serial_bus.md) | `pkg/protocol`、SSH `ControlMaster`、Vault SSH Agent、Telnet、原始 TCP/UDP、本地/远端 UART |
| 04 | [MyDesk 与图形远程桌面](../modules/04_mydesk_and_graphical_remote_desktop.md) | `pkg/mydesk`、DXGI/CoreGraphics/Wayland/X11 采集、E2EE 串流、RDP、VNC |
| 05 | [存储、VFS、S3 与文件传输](../modules/05_storage_vfs_s3_and_file_transfer.md) | `pkg/vfsops`、`pkg/s3vendor`、`pkg/rsync`、`pkg/xferqueue`、SFTP/FTP/TFTP/WebDAV |
| 06 | [隧道、中继与 Web 分享](../modules/06_tunnels_relays_and_web_sharing.md) | `pkg/wireguard`、`pkg/relay`、`pkg/cftunnel`、`pkg/webshare`、`pkg/httpfileshare` |
| 07 | [主机运维、容器与网络诊断](../modules/07_host_ops_containers_and_network_diagnostics.md) | `pkg/nettopo`、`pkg/netdiag`、`pkg/opsprobe`、`pkg/containerctl`、`pkg/libvirt` |
| 08 | [安全、密码库、自动化与工具集](../modules/08_security_vault_automation_and_utilities.md) | `pkg/vault`、`pkg/cryptolab`、`pkg/keepass`、`pkg/playbook`、`pkg/batchrun`、`pkg/updater` |

## 2. 命令行参数（CLI）

| 命令 / 参数 | 说明 |
| :--- | :--- |
| `./myterm` | 启动原生 GPU 图形工作台。 |
| `./myterm --version` | 输出版本号、目标架构、Go 工具链与许可证信息。 |
| `./myterm --mydesk-relay 0.0.0.0:21118 [--mydesk-relay-token <secret>]` | 启动独立无头零信任 MyDesk 公网 NAT 中继与 UDP P2P STUN 撮合节点。 |

## 3. 默认快捷键速查

*（macOS 下主窗口与标签页快捷键自动映射至 `Cmd`，终端组合键保留 `Ctrl`；所有快捷键均可在 **设置 -> 快捷键** 自定义。）*

| 快捷键 | 功能 |
| :--- | :--- |
| `Ctrl+N` | 打开新建多协议会话向导 |
| `Ctrl+T` | 新建本地登录 Shell 标签页 |
| `Ctrl+K` | 打开命令面板与快速会话切换器 |
| `Ctrl+,` | 打开全局设置、安全中心与快捷键配置 |
| `Ctrl+Shift+F` | 搜索当前终端回滚缓冲区 |
| `Ctrl+Shift+C` / `Ctrl+Shift+V` | 复制选中文本 / 粘贴到当前终端（或自动上传剪贴板图片） |
| `Ctrl+W` | 关闭当前标签页 |
| `Ctrl+Tab` | 切换已打开的工作区标签页 |
| `Ctrl+Alt+Enter` | 切换远程桌面（`MyDesk` / `RDP` / `VNC`）沉浸式全屏 |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | 全局 UI 放大 / 缩小 / 重置为 `1.0x (100%)` |
| `Ctrl+滚轮`（拓扑画布内） | 以光标为锚点仅缩放远端网络拓扑画布 |
| `Ctrl+Shift+L` | 立即锁定工作台屏幕（清空内存中的已解锁密钥） |

## 4. 支持的协议 URI 速查

| URI 协议头 | 引擎 / 能力 | 示例 URI |
| :--- | :--- | :--- |
| `ssh://` | SSHv2 PTY 终端 + 复用 SFTP + 端口转发 | `ssh://ops@10.24.8.15:22` |
| `sftp://` | SFTP 远端文件浏览器与并发传输队列 | `sftp://ops@10.24.8.15:22/srv/edge` |
| `mydesk://` | 零信任 E2EE 远程桌面（局域网 UDP / P2P / 中继 + VFS + PTY） | `mydesk://415-829-603` 或 `mydesk://192.168.10.42:21119` |
| `rdp://` / `rdps://` | Windows 远程桌面 + `[MS-RDPECLIP]` 文件粘贴 | `rdp://Administrator@10.0.0.50:3389` |
| `vnc://` | RFB / VNC 图形远程桌面 | `vnc://10.0.0.60:5901` |
| `libvirt://` / `libvirt+ssh://` | 纯 Go KVM/QEMU Libvirt XDR RPC（内嵌 VNC、串口控制台、Guest SSH 与 Studio） | `libvirt+ssh://root@10.20.1.50:22/system?vm=ubuntu-2404&view=vnc` |
| `wg://` / `wireguard://` | 内置 WireGuard 隧道 / 跳板代理 | `ssh://ops@10.88.0.2?proxy_url=wg://office-mesh` |
| `rsync://` / `rsync+ssh://` | 纯 Go Rsync v27 增量传输客户端与服务端 | `rsync://192.168.1.20:8873/backup` |
| `serial://` | 本地与远端 SSH 硬件 UART / RS-232 / RS-485 桥接 | `serial:///dev/ttyUSB0?baud=115200&data=8&stop=1&parity=N` |
| `s3://` / `s3s://` | 多云 S3 对象存储（`AWS`、`R2`、`OSS`、`COS`、`MinIO` 等） | `s3s://accessKey@oss-ap-southeast-1.aliyuncs.com/my-bucket` |
| `ftp://` / `ftps://` | FTP 与显式/隐式 TLS FTPS 文件传输 | `ftps://deploy@files.example.com:21` |
| `tftp://` | TFTP 客户端与沙箱服务端 | `tftp://192.168.1.100:69` |
| `telnet://` | 传统 Telnet 终端与网络设备控制台 | `telnet://192.168.1.1:23` |
| `tcp://` / `udp://` | 原始流与数据报 Hex 报文分析器 / 收发器 | `udp://10.24.8.15:2405` |
| `ws://` / `wss://` | WebSocket 二进制/文本流与 Cloudflare Access 桥接 | `wss://ssh-tunnel.example.com` |
## 支持平台与发布产物

每次发布标签都会通过 GitHub Actions 自动构建并发布预编译二进制与安装包：

| 平台 | 架构 | 发布产物 |
| :--- | :--- | :--- |
| **Linux** | `amd64`、`arm64`、`riscv64`、`loong64`、`386` | `.deb`、`.rpm`、`.tar.gz`、`PKGBUILD`、独立零 CGO 压缩包 |
| **Windows** | `amd64`、`arm64`、`386` | `myterm-v<version>-windows-<arch>-setup.exe`（NSIS）、`myterm-v<version>-windows-<arch>-portable.zip` |
| **macOS** | `arm64`（Apple Silicon）、`amd64`（Intel）、`universal` | `.dmg`、`.app.zip` |
| **`mydeskd`（C11）** | `linux-{amd64,arm64,riscv64}`、`windows-amd64`、`darwin-{arm64,amd64,universal}` | 零外部依赖独立中继与被控端守护进程 |
| **Remote Agent** | 17 种 OS/CPU 目标 | `myterm-agent-<os>-<arch>.gz` + `SHA256SUMS.txt` |

## 源码编译与测试验证

编译 `myterm` 本体仅需 **Go 1.27+**（`CGO_ENABLED=0`，无需 C 编译器）：

```bash
# 编译单文件原生可执行程序
./build.sh
# 或直接执行：
CGO_ENABLED=0 go build -trimpath -o myterm .

# 可选：编译并测试独立 C11 mydeskd 中继 / 被控端守护进程
make -C mydesk-c CC=clang
make -C mydesk-c CC=clang test

# 静态检查与全量 Go 竞态测试
CGO_ENABLED=0 go vet ./...
go test -count=1 -race ./...

# 交叉编译全部 17 种无文件远端 Agent 目标
CGO_ENABLED=0 go run ./scripts/build_agents.go -tier all -out /tmp/myterm-agents
```
