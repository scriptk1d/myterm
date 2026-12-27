# 实战指南：零信任远程桌面（MyDesk）

> **语言**：简体中文 | [English](../../en/guides/mydesk.md) · [返回文档首页](../README.md)

**MyDesk** 是 MyTerm 内置的端到端加密（`X25519 + ChaCha20-Poly1305`）远程桌面、远端终端（`mydesk-sh://`）与文件剪贴板协议，原生支持局域网自动发现与 4 阶段 UDP P2P NAT 打洞。

![MyDesk 零信任局域网被控端](../../images/manual/04_mydesk_zerotrust_lan_host.png)

## 1. 在目标主机开启 MyDesk 被控端

1. 打开右侧停靠区的 **工具箱（Toolkit）-> MyDesk Host**。
2. 查看自动生成的 9 位 **设备 ID**（如 `415-829-603`）并设置强 **访问密码**。
3. 选择监听网卡与端口（默认 `:21119`）；如需跨公网访问，可绑定一个或多个 **公网 NAT 中继服务器**（`:21118` + `HMAC-SHA256` 令牌）。
4. 开启 **MyDesk Host**。后续修改密码、画质预设、UDP P2P 开关或中继绑定均支持在线热更新，不会中断当前串流会话。

> **无头 Linux / 服务器部署**：无图形界面或轻量服务器也可直接运行 `mydesk-c/` 中的零外部依赖 C11 守护进程（`mydeskd`）。

## 2. 局域网与跨公网连接

- **局域网自动发现**：同网段在线主机通过局域网 UDP 广播自动出现在 **会话管理** 与 **MyDesk** 面板中，无需手动查 IP。
- **IP 或设备 ID 直连**：在快连栏输入 `mydesk://192.168.10.42:21119` 或 `mydesk://415-829-603`。
- **4 阶段 P2P 穿透**：通过设备 ID 跨 NAT 连接时，MyTerm 自动完成 `MUDP` STUN 探测、二层同网段优先级排序与双向 UDP 同时打洞（典型建连 `~28 ms`，切换直连后中继零流量）；若遇双端对称 NAT 拦截 UDP，则在 `850 ms` 内无缝回退至 E2EE TCP 中继。

## 3. 双区 HUD 与双向文件剪贴板

![MyDesk 观看端双区 HUD](../../images/manual/05_mydesk_viewer_twozone_hud.png)

- **沉浸式全屏**：按 `Ctrl+Alt+Enter` 切换全屏，可在可折叠顶部 HUD 中切换多显示器、调整画质与实时分辨率。
- **双向文件与文件夹复制粘贴**：支持本地桌面与远端桌面/终端直接复制粘贴文件或整个目录，目标重名时弹出交互式冲突处理弹窗（**覆盖**、**重命名新文件**、**重命名已有文件**、**跳过** 及批量应用）。
- **自适应 HiDPI 与原生 Wayland**：自动适配 macOS Retina 多屏与 Linux Wayland 分数缩放（`125%`–`200%`，基于 `org.freedesktop.portal.RemoteDesktop` + `ScreenCast`）。

## 4. Windows UAC、UIPI 与 RDP（`3389`）断连自愈

![MyDesk 3389 控制台恢复与工具箱](../../images/manual/13_mydesk_3389_console_recovery_and_toolkit.png)

- **控制管理员窗口（UIPI）**：安装并启动内置 `myterm-mydesk-svc` `LocalSystem` 服务（或启用 `--mydesk-uac-agent`），即可正常点击任务管理器、UAC 弹窗与 `Winlogon` 锁屏界面；同时文件管理、剪贴板暂存与远端 `ConPTY` 会自动通过 `WTSQueryUserToken` 降权至当前登录桌面用户。
- **RDP 断连防黑屏**：运行 `myterm-mydesk-svc` 后，关闭 Windows `3389` RDP 会话时会自动执行 `tscon.exe /dest:console` 交还控制台渲染，避免黑屏。

完整配置请见 [操作手册：图形远控](../manual/remote-desktop.md) 与 [P2P 穿透与中继协议规范](../../P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md)。
