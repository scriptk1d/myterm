# 实战指南：零信任远程桌面（MyDesk）

> **语言**：简体中文 | [English](../../en/guides/mydesk.md) · [返回文档首页](../README.md)

**MyDesk** 是 MyTerm 内置的端到端加密（`X25519 + ChaCha20-Poly1305`）远程桌面、远端终端（`mydesk-sh://`）与文件剪贴板协议，原生支持局域网自动发现、4 阶段 UDP P2P NAT 打洞、全分支 `MRDP-*` / `MRLY-*` 精确错误码识别以及 `ssh -v` 风格状态机诊断日志。

![MyDesk 零信任局域网被控端](../../images/manual/04_mydesk_zerotrust_lan_host.png)

## 1. 在目标主机开启 MyDesk 被控端

1. 打开右侧停靠区的 **工具箱（Toolkit）-> MyDesk Host**。
2. 查看自动生成的 9 位 **设备 ID**（如 `415-829-603`）并设置强 **访问密码**。
3. 选择监听网卡与端口（默认 `:21119`）；如需跨公网访问，可绑定一个或多个 **公网 NAT 中继服务器**（`:21118` + `HMAC-SHA256` 令牌）。
4. 开启 **MyDesk Host**。后续修改密码、画质预设、UDP P2P 开关或中继绑定均支持在线热更新，不会中断当前串流会话。

> **无头 Linux / 服务器部署**：无图形界面或轻量服务器可直接运行 `mydesk-c/` 中的零外部依赖 C11 守护进程（`mydeskd -v --host ...` 或 `mydeskd -vv --relay ...`）。

## 2. 局域网与跨公网连接

- **局域网自动发现**：同网段在线主机通过局域网 UDP 广播自动出现在 **会话管理** 与 **MyDesk** 面板中，无需手动查 IP。
- **IP 或设备 ID 直连**：在快连栏输入 `mydesk://192.168.10.42:21119` 或 `mydesk://415-829-603`（可附加 `?debug=v`、`?debug=vv` 或 `?debug=vvv` 直接输出分级握手诊断流）。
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

## 5. 全分支协议状态码识别与 `ssh -v` 风格详细诊断

MyDesk 对每一个握手阶段、系统套接字错误码、外协议端口横幅与运行时异常均执行确定性分类（共 27 个 `MRDP-*` / `MRLY-*` 状态码），绝不笼统归结为“连接失败”：

- **高频诊断码速查**：
  - `MRDP-401` / `MRLY-401`：被控端访问密码错误，或公网中继 `HMAC-SHA256` 令牌不匹配。
  - `MRDP-403` / `MRLY-403`：远端用户点击“拒绝连接”，或中继服务端启用了 `--no-port-tunnels` 策略禁用端口穿透。
  - `MRDP-409` / `MRLY-409`：被控端当前已有活动远控会话（占线），或设备 ID 在中继上存在多机冲突 / Ed25519 主机密钥已绑定其他设备。
  - `MRDP-410` / `MRLY-410`：远端被控端主动优雅停止会话（`MsgDisconnect 0x36`），或中继临时唤醒会话号 `sid` 已过期。
  - `MRDP-426` / `MRLY-426`：端口协议不匹配（例如直连误填了中继端口 `21118`，或将 `?relay=` 误指向被控端端口 `21119`、SSH、VNC、HTTPS 端口，系统自动识别首 6 字节协议横幅）。
  - `MRDP-429`：触发被控端防暴力破解限流（60 秒内连续 >= 5 次密码错误；占线 `MRDP-409` 绝不误计入限流）。
  - `MRDP-501` / `MRLY-501`：被控端主机名或中继域名 DNS 解析失败。
  - `MRDP-507` / `MRDP-508`：`ChaCha20-Poly1305` AEAD 密文认证标签校验失败，或 `4.5s` 加密会话心跳保活超时。
  - `MRLY-503` / `MRLY-504`：中继服务器并发会话数已达 `--max-sessions` 上限，或被控端响应唤醒超时。
- **开启 `ssh -v`（`debug1:` / `debug2:` / `debug3:`）分级协议追踪**：
  - **图形界面一键诊断**：连接异常卡片上直接点击 **“诊断重连 (-v)”**，即可自动展开底部协议日志台并升至 `-vv` 级别重新握手；也可在日志台标题栏随时点击 **`调试: 关 / Debug: -v / -vv / -vvv`** 实时切换追踪粒度。
  - **命令行与环境变量**：`myterm` 支持 `--mydesk-debug vv` 或 `MYDESK_DEBUG=2`；C11 `mydeskd` 支持 `-v`、`-vv`、`-vvv`、`--verbose`、`--debug 1..3` 或 `MYDESK_DEBUG=1..3`。所有密码与中继令牌均自动脱敏为 SHA-256 指纹标签（`<set:len=N,fp=8hex>`），零明文泄漏。

## 6. macOS 录屏、辅助功能授权与更新后 TCC 缓存一键自愈

- **进程内原生 `ScreenCaptureKit` 与 `CGEventPost`**：在 macOS 14 Sonoma / 15 Sequoia+ 上，MyTerm 直接在进程内调用 `ScreenCaptureKit`（`SCScreenshotManager`，macOS 13 Ventura 自动回退 `CoreGraphics`）采集全屏窗口，并通过 `CoreGraphics.framework` 原生注入鼠标移动、双击/三击（`kCGMouseEventClickState`）、非变参滚轮（`CGEventCreateScrollWheelEvent2`）、修饰键组合（`CGEventFlags`）与 Unicode 按键，不再依赖 `osascript` 子进程。
- **为何系统设置已开启却只能看见壁纸与 `myterm` 自身窗口、且无法操控**：当 macOS TCC 尚未对当前运行进程生效（如首次勾选后未重启应用，或旧版 Ad-Hoc 签名更新后旧 `CDHash` 记录仍残留在系统设置列表中导致开关看似开启实则签名校验被拒）时，macOS 会自动抹除所有第三方应用窗口（仅保留壁纸与 `myterm` 自身窗口）并静默拦截键鼠事件。
- **一键自愈恢复**：在 Mac 被控端打开 **服务管理 -> MyDesk 远程桌面控制服务** 首屏警告卡（或在控制端顶部黄色提示条直接点击 **“重置远端失效权限缓存”**），点击 **“重置权限缓存”**（自动执行非 root `tccutil reset ScreenCapture/Accessibility io.github.scriptk1d.myterm` 清除旧缓存），在弹出的系统设置中重新打开两项开关后点击 **“重启应用生效”** 即可。新版打包脚本已采用稳定 Bundle ID 指定要求签名（`designated => identifier "io.github.scriptk1d.myterm"`），避免后续升级再次触发 `CDHash` 失效。

完整报文格式请见 [操作手册：图形远控](../manual/remote-desktop.md) 与 [P2P 穿透与中继协议规范](../../P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md)。
