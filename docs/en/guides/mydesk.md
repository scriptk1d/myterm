# Guide: Zero-Trust Remote Desktop (MyDesk)

> **Language**: English | [简体中文](../../zh-CN/guides/mydesk.md) · [Back to Docs Home](../README.md)

**MyDesk** is MyTerm's built-in end-to-end encrypted (`X25519 + ChaCha20-Poly1305`) remote desktop, remote terminal (`mydesk-sh://`), and file-transfer protocol with automatic LAN discovery and 4-stage UDP P2P NAT traversal.

![MyDesk Zero-Trust LAN Host](../../images/manual/04_mydesk_zerotrust_lan_host.png)

## 1. Enable MyDesk Host on the Target Machine

1. Open **Toolkit -> MyDesk Host** in the right dock.
2. Note the generated **Device ID** (e.g., `415-829-603`) and set a strong **Access Password**.
3. Choose the listen interface/port (`:21119` default) and optionally bind one or more **Public NAT Relay Servers** (`:21118` + `HMAC-SHA256` token) for off-LAN access.
4. Toggle **MyDesk Host** on. You can adjust password, quality preset, UDP P2P toggle, or relay bindings live without dropping active screen capture sessions.

> **Headless Linux/Server Deployment**: For headless or lightweight servers without a GUI, you can also run the standalone zero-dependency C11 daemon in `mydesk-c/` (`mydeskd`).

## 2. Connect Over LAN or WAN

- **Automatic LAN Discovery**: Open **Explorer -> MyDesk** or **Toolkit -> MyDesk**; hosts on the same subnet appear automatically via LAN UDP broadcast.
- **Direct IP or Device ID**: Enter `mydesk://192.168.10.42:21119` or `mydesk://415-829-603` in the Quick-Connect bar.
- **4-Stage P2P Traversal**: When connecting via Device ID across NAT, MyTerm negotiates `MUDP` STUN discovery, ranks L2 on-link/subnet candidates, performs simultaneous UDP hole punching (`~28 ms` typical setup, zero post-cutover relay bytes), and falls back seamlessly to E2EE TCP relay within `850 ms` if symmetric NAT blocks UDP.

## 3. Use the Two-Zone Viewer HUD & File Clipboard

![MyDesk Viewer Two-Zone HUD](../../images/manual/05_mydesk_viewer_twozone_hud.png)

- **Immersive Fullscreen**: Press `Ctrl+Alt+Enter` to toggle fullscreen; switch monitors, quality presets, or live resolution from the collapsible top HUD.
- **Bidirectional File & Folder Copy-Paste**: Copy files or folders on your local desktop and paste directly onto the remote MyDesk screen (or vice versa). Collisions open an interactive conflict dialog (**Overwrite**, **Rename New**, **Rename Existing**, **Skip**, and batch apply).
- **Adaptive HiDPI & Native Wayland**: Automatically scales macOS Retina displays and Linux Wayland fractional scaling (`125%`–`200%`) via `org.freedesktop.portal.RemoteDesktop` + `ScreenCast`.

## 4. Handle Windows UAC, UIPI & RDP (`3389`) Self-Healing

![MyDesk 3389 Console Recovery](../../images/manual/13_mydesk_3389_console_recovery_and_toolkit.png)

- **Admin Windows (UIPI)**: Install and enable the built-in `myterm-mydesk-svc` `LocalSystem` service (or launch `--mydesk-uac-agent`) so you can click Task Manager, UAC prompts, and the `Winlogon` lock screen. File management, clipboard staging, and remote `ConPTY` shells automatically de-elevate to the active desktop user via `WTSQueryUserToken`.
- **Surviving RDP Disconnects**: With `myterm-mydesk-svc` running, closing a Windows `3389` RDP session automatically hands the desktop back to console via `tscon.exe /dest:console` instead of leaving a black screen.

For full protocol details, see [Manual: Graphical Remote Desktops](../manual/remote-desktop.md) and [P2P Traversal & Relay Protocol](../../P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md).
