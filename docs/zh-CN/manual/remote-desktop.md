# 操作手册：图形远控（MyDesk / RDP / VNC）

> **语言**：简体中文 | [English](../../en/manual/remote-desktop.md) · [返回文档首页](../README.md)

## MyDesk 零信任 E2EE 远程桌面

### 被控端配置与在线热更新

打开 **工具箱 -> MyDesk Host** 可配置并实时热更新以下参数（修改时不断开活跃画面）：

- **设备 ID 与访问密码**：自动生成 9 位设备 ID 并支持自定义访问密码。
- **监听网卡与端口**：可绑定指定网卡或全地址监听（默认 `:21119`）。
- **多中继注册表**：支持保存与探测多个 `MRLY v1` 中继服务器（`IP:21118` + `HMAC-SHA256` 令牌），并展示在线设备 ID 发现胶囊（`Role 0x08`）。
- **跨平台 60 FPS 采集引擎**：Windows 纯 Go **DXGI Desktop Duplication + `CopyRect`**、macOS **CoreGraphics**、Linux **Wayland `RemoteDesktop` + `ScreenCast` Portal** 与 X11 回退，支持带外硬件光标与 Retina/分数缩放 HiDPI 坐标自适应。

![MyDesk 多中继与设备发现](../../images/manual/18_mydesk_multi_relay_and_device_discovery.png)

### 观看端控制、文件剪贴板与 Windows 自愈

- **可折叠双区 HUD**：`Ctrl+Alt+Enter` 切换全屏，支持多屏切换、画质预设/实时分辨率调整、打开 `mydesk-sh://` 远端终端与发送 Ctrl+Alt+Del。
- **点击捕获指针隔离**：防止滚轮与悬停事件意外溢出远控画布。
- **双向文件与目录剪贴板**：支持桌面及 `mydesk-sh://` 双向文件/文件夹复制粘贴，目标冲突时弹出 **覆盖 / 重命名新文件 / 重命名已有文件 / 跳过** 对话框。
- **Windows `myterm-mydesk-svc` 与 UIPI**：纯 Go `LocalSystem` 服务支持 UAC/`Winlogon` 锁屏操作及 `RDP 3389` 断连后自动 `tscon.exe /dest:console` 恢复，同时通过 `WTSQueryUserToken` 将文件操作、剪贴板暂存与 ConPTY 降权至当前登录桌面用户。

## RDP（`rdp://` / `rdps://`）与 VNC（`vnc://`）

- **RDP**：原生 Windows 远程桌面客户端，支持 `[MS-RDPECLIP]` 文件复制粘贴、动态分辨率缩放、多跳代理/WireGuard 隧道与 KeePass 凭据绑定。
- **VNC**：纯 Go `RFB 3.8` 客户端，兼容标准 VNC 服务及经 SSH 隧道映射的 KVM/Libvirt 回环画面（`127.0.0.1:590x` 与 Unix `vnc.sock`）。
