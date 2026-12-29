# Guide: Zero-Trust Remote Desktop (MyDesk)

> **Language**: English | [简体中文](../../zh-CN/guides/mydesk.md) · [Back to Docs Home](../README.md)

**MyDesk** is MyTerm's built-in end-to-end encrypted (`X25519 + ChaCha20-Poly1305`) remote desktop, remote terminal (`mydesk-sh://`), and file-transfer protocol with automatic LAN discovery, 4-stage UDP P2P NAT traversal, deterministic `MRDP-*` / `MRLY-*` error classification, and `ssh -v` style protocol diagnostics.

![MyDesk Zero-Trust LAN Host](../../images/manual/04_mydesk_zerotrust_lan_host.png)

## 1. Enable MyDesk Host on the Target Machine

1. Open **Toolkit -> MyDesk Host** in the right dock.
2. Note the generated **Device ID** (e.g., `415-829-603`) and set a strong **Access Password**.
3. Choose the listen interface/port (`:21119` default) and optionally bind one or more **Public NAT Relay Servers** (`:21118` + `HMAC-SHA256` token) for off-LAN access.
4. Toggle **MyDesk Host** on. You can adjust password, quality preset, UDP P2P toggle, or relay bindings live without dropping active screen capture sessions.

> **Headless Linux/Server Deployment**: For headless or lightweight servers without a GUI, run the standalone zero-dependency C11 daemon in `mydesk-c/` (`mydeskd -v --host ...` or `mydeskd -vv --relay ...`).

## 2. Connect Over LAN or WAN

- **Automatic LAN Discovery**: Open **Explorer -> MyDesk** or **Toolkit -> MyDesk**; hosts on the same subnet appear automatically via LAN UDP broadcast.
- **Direct IP or Device ID**: Enter `mydesk://192.168.10.42:21119` or `mydesk://415-829-603` in the Quick-Connect bar (append `?debug=v`, `?debug=vv`, or `?debug=vvv` for instant verbose handshake traces).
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

## 5. Deterministic Protocol Error Codes & `ssh -v` Style Diagnostics

MyDesk classifies every failure branch into a specific status code (`MRDP-400..508`, `MRLY-400..504`) with localized remediation hints rather than a generic connection error:

- **Common Status Codes**:
  - `MRDP-401` / `MRLY-401`: Wrong Host Access Password or Relay `HMAC-SHA256` token.
  - `MRDP-403` / `MRLY-403`: Connection denied by remote user, or `--no-port-tunnels` policy enabled on relay.
  - `MRDP-409` / `MRLY-409`: Host session busy, or Device ID conflict / Ed25519 key-pinning mismatch on relay.
  - `MRDP-410` / `MRLY-410`: Remote host gracefully stopped the session (`MsgDisconnect 0x36`), or temporary relay rendezvous `sid` expired.
  - `MRDP-426` / `MRLY-426`: Wrong service port (e.g., connecting to Relay `:21118` instead of Direct Host `:21119`, or pointing `?relay=` at an `MRDP`/SSH/HTTPS port).
  - `MRDP-429`: Host brute-force protection active (>= 5 wrong passwords within 60s; never triggered by `HOST_BUSY`).
  - `MRDP-501` / `MRLY-501`: Host or Relay DNS hostname lookup failed.
  - `MRDP-507` / `MRDP-508`: `ChaCha20-Poly1305` AEAD frame integrity failure, or `4.5s` session keepalive heartbeat timeout.
  - `MRLY-503` / `MRLY-504`: Relay Hub reached `--max-sessions` capacity, or target host timed out answering wake invite.
- **Enabling `ssh -v` (`debug1:` / `debug2:` / `debug3:`) Traces**:
  - **In the GUI**: Click **`Diagnose (-v)`** on any connection failure card to expand the bottom Protocol Log Console at `-vv` and redial, or toggle the **`Debug: OFF / -v / -vv / -vvv`** pill live inside the Protocol Log Console.
  - **Via CLI / Environment**: Pass `--mydesk-debug vv` (or `MYDESK_DEBUG=2`) to `myterm`, and `-v` / `-vv` / `-vvv` (or `--debug 1..3`) to `mydeskd`. All passwords and tokens are redacted to SHA-256 fingerprint tags (`<set:len=N,fp=8hex>`).

## 6. macOS Screen Recording, Accessibility & Stale TCC Signature Recovery

- **In-Process `ScreenCaptureKit` & Quartz `CGEventPost`**: On macOS 14 Sonoma / 15 Sequoia+, MyTerm captures displays via `ScreenCaptureKit` (`SCScreenshotManager`, falling back automatically to `CoreGraphics` on macOS 13 Ventura) and injects mouse, multi-click (`kCGMouseEventClickState`), smooth scroll (`CGEventCreateScrollWheelEvent2`), modifier chords (`CGEventFlags`), and Unicode keystrokes directly in-process via `CoreGraphics.framework` (no `osascript` child processes).
- **Why Only Wallpaper & `myterm` Window Appear (or Switches Look ON Yet Fail)**: When macOS TCC (`Screen Recording` or `Accessibility`) has not authorized the *active* executable—for example before restarting the app, or after upgrading a previously ad-hoc-signed `.app` whose old `CDHash` row remains cached in System Settings—macOS redacts all third-party windows while still showing `myterm`'s own window, and silently drops `CGEventPost` input.
- **1-Click Self-Heal**: Open **Toolkit -> MyDesk Host** on the Mac (or click **Reset Stale TCC on Mac** in the remote Viewer HUD banner) -> click **Reset TCC Cache** (`tccutil reset ScreenCapture/Accessibility io.github.scriptk1d.myterm`), re-enable both switches in **System Settings -> Privacy & Security**, and click **Relaunch myterm**. Official bundles sign with an identifier-pinned designated requirement (`designated => identifier "io.github.scriptk1d.myterm"`) so future updates preserve your TCC grants.

For full wire framing details, see [Manual: Graphical Remote Desktops](../manual/remote-desktop.md) and [P2P Traversal & Relay Protocol](../../P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md).
