# 实战指南：替代传统 SSH 客户端

> **语言**：简体中文 | [English](../../en/guides/ssh-client.md) · [返回文档首页](../README.md)

本指南带你把日常 SSH 工作流迁移到 MyTerm：导入已有书签、配置跳板机与 Vault SSH Agent、分屏与悬浮标签、使用 OS 感知快捷指令以及无感上传文件。

## 1. 导入已有会话书签

1. 点击左侧 **会话管理（Explorer）** 顶部的 **导入 SSH 配置**，直接导入 `~/.ssh/config`（同样支持 PuTTY 与 MobaXterm）中的主机、端口、用户名、`IdentityFile` 与 `ProxyJump`。
2. 支持将书签按嵌套文件夹分类并自定义颜色徽章，按住 `Ctrl/Cmd+单击` 或 `Shift+单击` 可多选批量打开、置顶、移动、导出或删除。

![会话管理协议图标与多选操作](../../images/manual/12_explorer_protocol_icons_and_filer_multiselect.png)

## 2. 通过跳板机、WireGuard 或代理链连接

打开 **新建会话（`Ctrl+N`）** 或编辑已有会话，切换到 **路由与隧道（Route & Tunnel）** 标签页：

- **SSH ProxyJump**：选择已保存的跳板机或输入 `bastion@1.2.3.4:22`。所有跳板节点强制校验 `known_hosts`，且遵循 fail-closed 策略，跳板不可达时绝不静默回退直连。
- **内置 WireGuard（`wg://`）**：点击已保存的 WireGuard 客户端胶囊即可通过加密网格接入（应用级用户态模式无需驱动或管理员权限）。
- **SOCKS5 / HTTP CONNECT**：支持 `|` 分隔的多跳串联或 `proxy_url` 链式配置，URI 与路由摘要会自动脱敏代理凭据。

## 3. 使用密钥、证书或 KeePass 认证

- **自动 Agent + 密钥 + 密码**：无缝串联系统 `SSH_AUTH_SOCK`、内置 Vault SSH Agent 与本地密钥。
- **OpenSSH 用户证书**：可同时挂载签发的 `-cert.pub` 证书，适配短期 CA 鉴权环境。
- **KeePass 密钥库**：通过 `?keyring_id=<uuid>` 绑定 `.kdbx` 条目，集中管理并统一轮换凭据。

## 4. 高效终端操作

- **分屏与悬浮标签**：支持任意多个标签页水平/垂直分屏，也可点击标签上的 **悬浮为独立窗口** 按钮把 SSH 会话弹出到独立可移动窗口。
- **拖放上传**：将本地文件或文件夹直接拖到终端画布，通过复用 SFTP 通道上传至当前工作目录。
- **广播输入模式**：在底部状态栏切换 **直连 / 广播模式**，同时向多个分屏终端下发命令。
- **OS 感知 QuickBar**：一键订阅官方指令库（`snippets/quick-commands.json`），双击直接执行，或点击 `[发送]` 将命令填入终端且不自动回车。

完整参数与进阶配置请见 [操作手册：终端与多协议连接](../manual/terminal-and-protocols.md) 和 [操作手册：自动化工具](../manual/automation.md)。
