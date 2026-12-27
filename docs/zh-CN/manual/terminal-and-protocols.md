# 操作手册：终端引擎、多协议连接与 Hex 总线分析器

> **语言**：简体中文 | [English](../../en/manual/terminal-and-protocols.md) · [返回文档首页](../README.md)

## 多协议会话管理

### 智能快连、向导与统一树形目录

- **单行智能快连**：支持简写（`ops@host:port`）、完整 `ssh ...` 命令行以及全部协议 URI（`ssh://`、`sftp://`、`mydesk://`、`rdp://`、`vnc://`、`libvirt+ssh://`、`serial://`、`s3s://`、`rsync://`、`tcp://`、`udp://`、`ws://`）。
- **新建 / 编辑多协议会话（`Ctrl+N`）**：按 **远程终端**、**图形桌面**、**文件传输**、**串口 / UART**、**原始报文** 五大类组织，配备独立的 **路由与隧道（Route & Tunnel）** 标签页配置 WireGuard（`wg://`）、SSH ProxyJump 与 SOCKS5/HTTP 代理链。标题留空时自动以目标 IP/主机名、串口名、设备 ID、虚拟机名或 S3 存储桶命名。
- **统一文件夹协议树与接缝拖拽**：支持按文件夹细分子协议分类、GPU 虚线树形导轨（`| ->`）、`Ctrl/Cmd+单击` 与 `Shift+单击` 多选、无间隙接缝拖拽排序以及批量操作（**全部打开**、**置顶/取消置顶**、**移动**、**导出**、**批量删除**）。

![统一文件夹协议树形导轨](../../images/manual/15_unified_folder_proto_tree_rails_and_drilldown.png)

## 纯 Go 虚拟终端引擎（`vtterm`）

- **标准与渲染能力**：完整实现 ECMA-48 / VT520 / `xterm-256color` / 24 位真彩色、Kitty 图形协议、`OSC 7`（目录同步）、`OSC 8`（超链接）、`OSC 52`（剪贴板）、`OSC 133`（语义命令块）、`500+` 配色主题与 `.cast` 录制回放。
- **高频效率能力**：
  - `Ctrl+Shift+F`：终端回滚缓冲区全文搜索。
  - **终端粘贴防火墙**：多行粘贴自动弹窗二次确认（主按钮为**取消**，高危红色按钮为**确认并粘贴**）。
  - **拖放上传**：拖拽本地文件/文件夹到终端画布，或 `Ctrl+Shift+V` 粘贴剪贴板图片，自动上传到远端当前工作目录。
  - **SSH 复用与代理**：内置 `ControlMaster` 连接复用、`SSH_AUTH_SOCK` Vault SSH Agent、OpenSSH 用户证书（`-cert.pub`）与最多 3 次自动重连上限。
  - **Windows ConPTY 适配**：支持 `DECSET 9001`（`win32-input-mode`），确保 Windows PowerShell 双击快捷指令干净执行。

## 硬件串口（UART）与网络总线 Hex 帧分析器

![Hex 总线分析器与隧道](../../images/manual/09_hex_bus_analyzer_and_tunnels.png)

- **本地与远端 SSH 串口**：直连本地 `/dev/ttyUSB*`、`/dev/ttyACM*`、`COM*`，或穿透远端 Linux/Windows SSH 主机枚举并桥接其物理/USB 串口（支持 `baud`、`data`、`stop`、`parity` 参数）。
- **原始 TCP / UDP / WebSocket Hex 工作台**：双栏 Hex + ASCII 实时解析收发报文帧，附带时间戳帧头、校验检查与 **单包重放（Single-Packet Replay）**，适合嵌入式与工业协议调试。
