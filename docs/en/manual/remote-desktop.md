# Manual: Graphical Remote Desktops (MyDesk, RDP & VNC)

> **Language**: English | [简体中文](../../zh-CN/manual/remote-desktop.md) · [Back to Docs Home](../README.md)

## MyDesk Zero-Trust E2EE Remote Desktop

### Host Configuration & Live Hot-Updates

Open **Toolkit -> MyDesk Host** to configure:

- **Device ID & Access Password**: Auto-generated 9-digit Device ID and custom password (modifiable live without interrupting active sessions).
- **Listen NIC & Port**: Bind to a specific NIC or wildcard (`:21119` default).
- **Multi-Relay Registry**: Register and probe multiple `MRLY v1` servers (`IP:21118` + `HMAC-SHA256` token) with online Device-ID discovery pills (`Role 0x08`).
- **Capture Engines**: Pure-Go **DXGI Desktop Duplication + `CopyRect`** (Windows), **CoreGraphics** (macOS), **Wayland `RemoteDesktop` + `ScreenCast` Portal** (Linux Wayland), and X11 fallback—achieving up to 60 FPS with out-of-band hardware cursor updates and adaptive Retina / fractional-scale HiDPI coordinate mapping.

![MyDesk Multi-Relay and Device Discovery](../../images/manual/18_mydesk_multi_relay_and_device_discovery.png)

### Viewer Controls, File Clipboard & Windows Recovery

- **Two-Zone Collapsible HUD**: Toggle fullscreen (`Ctrl+Alt+Enter`), switch displays, adjust live resolution/quality preset, open `mydesk-sh://` remote terminal, or trigger Ctrl+Alt+Del.
- **Click-to-Capture Pointer Isolation**: Prevents stray wheel/hover events from leaking outside the remote canvas.
- **Bidirectional File/Folder Clipboard**: Copy-paste files and folders across desktop and `mydesk-sh://` with interactive collision resolution (**Overwrite**, **Rename New**, **Rename Existing**, **Skip**, batch apply).
- **Windows `myterm-mydesk-svc` & UIPI**: Pure-Go `LocalSystem` service providing UAC/`Winlogon` control and automatic `tscon.exe /dest:console` recovery after `RDP 3389` disconnects, while de-elevating file operations, clipboard staging, and ConPTY shells to the active logged-in desktop user via `WTSQueryUserToken`.

## RDP (`rdp://` / `rdps://`) & VNC (`vnc://`)

- **RDP**: Native Windows Remote Desktop client supporting `[MS-RDPECLIP]` file copy-paste, dynamic resize, multi-hop proxy/WireGuard tunneling, and KeePass credential binding.
- **VNC**: Pure-Go `RFB 3.8` client supporting standard VNC hosts as well as SSH-tunneled KVM/Libvirt loopback displays (`127.0.0.1:590x` and Unix `vnc.sock`).
