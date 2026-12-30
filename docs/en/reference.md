# Technical Reference & Architecture Index

> **Language**: English | [简体中文](../zh-CN/reference.md) · [Back to Docs Home](./README.md)

This page indexes upstream architectural documentation, protocol specifications, CLI flags, keyboard shortcuts, and supported URI schemes.

## 1. Upstream Architecture & Protocol Specifications

These technical references are maintained directly in the upstream repository alongside the codebase:

- **[AI Agent & Custom Tool Assembly Playbook (`AGENTS.md`)](../../AGENTS.md)** — 3-layer composable monorepo rules, 16 `modules/*` catalog, 5 typed capabilities, and ~25-line custom tool recipes.
- **[System Architecture (`docs/ARCHITECTURE.md`)](../ARCHITECTURE.md)** — Complete 56-package (`pkg/*`) & 16-module (`modules/*`) topology, concurrency model, UI signal boundaries, and zero-CGO build architecture.
- **[P2P Traversal & Relay Protocol (`docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`)](../P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md)** — Wire specification for `MRLY v1` (`:21118`), `MRDP`/`MUDP` (`:21119`), `HMAC-SHA256` rendezvous, 4-stage UDP hole punching, and `UDPStreamConn` SACK streaming.
- **[Key Capabilities (`docs/features/KEY_CAPABILITIES.md`)](../features/KEY_CAPABILITIES.md)** — Subsystem-by-subsystem technical capability summary.
- **[Release Highlights (`docs/features/RELEASE_HIGHLIGHTS.md`)](../features/RELEASE_HIGHLIGHTS.md)** — Detailed engineering changelog across versions.
- **[Native C11 `mydeskd` Daemon (`mydesk-c/README.md`)](../../mydesk-c/README.md)** — Standalone zero-dependency C11 relay and host daemon.

### Per-Module Design References (`docs/modules/`)

| # | Module Document | Scope |
| :--- | :--- | :--- |
| 01 | [App Entry, Kernel & Workbench UI](../modules/01_app_entry_and_workbench_ui.md) | `main.go`, `cmd/*` presets, `pkg/wb` kernel, `pkg/workbench` 5-zone GPU shell, `modules/*`, theming, i18n |
| 02 | [VT Terminal Engine & UX](../modules/02_vtterm_engine_and_terminal_ux.md) | Pure-Go `pkg/vtterm`, ECMA-48 / VT520, Kitty Graphics, `OSC 7/8/52/133`, `.cast` player |
| 03 | [Protocols, SSH & Serial Bus](../modules/03_protocols_ssh_and_serial_bus.md) | `pkg/protocol`, SSH `ControlMaster`, Vault SSH Agent, Telnet, Raw TCP/UDP, local/remote UART |
| 04 | [MyDesk & Graphical Remote Desktop](../modules/04_mydesk_and_graphical_remote_desktop.md) | `pkg/mydesk`, DXGI/CoreGraphics/Wayland/X11 capture, E2EE streaming, RDP, VNC |
| 05 | [Storage, VFS, S3 & File Transfer](../modules/05_storage_vfs_s3_and_file_transfer.md) | `pkg/vfsops`, `pkg/s3vendor`, `pkg/rsync`, `pkg/xferqueue`, SFTP/FTP/TFTP/WebDAV |
| 06 | [Tunnels, Relays & Web Sharing](../modules/06_tunnels_relays_and_web_sharing.md) | `pkg/wireguard`, `pkg/relay`, `pkg/cftunnel`, `pkg/webshare`, `pkg/httpfileshare` |
| 07 | [Host Ops, Containers & Network Diagnostics](../modules/07_host_ops_containers_and_network_diagnostics.md) | `pkg/nettopo`, `pkg/netdiag`, `pkg/opsprobe`, `pkg/containerctl`, `pkg/libvirt` |
| 08 | [Security, Vault, Automation & Utilities](../modules/08_security_vault_automation_and_utilities.md) | `pkg/vault`, `pkg/cryptolab`, `pkg/keepass`, `pkg/playbook`, `pkg/batchrun`, `pkg/updater` |

## 2. Command-Line Flags

| Command / Flag | Description |
| :--- | :--- |
| `./myterm` | Launch the native GPU graphical workbench. |
| `./myterm --version` | Print version, target architecture, Go toolchain, and license metadata. |
| `./myterm --mydesk-relay 0.0.0.0:21118 [--mydesk-relay-token <secret>]` | Run a standalone headless zero-trust MyDesk Public NAT Relay & UDP P2P STUN Rendezvous Hub. |

## 3. Default Keyboard Shortcuts

*(On macOS, `Cmd` maps to primary window/tab shortcuts alongside `Ctrl` terminal bindings; customize any binding in **Settings -> Shortcuts**.)*

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+N` | Open New Multi-Protocol Session Wizard |
| `Ctrl+T` | Open New Local Login Shell Tab |
| `Ctrl+K` | Open Command Palette & Instant Session Switcher |
| `Ctrl+,` | Open Global Preferences, Data Protection & Shortcuts Center |
| `Ctrl+Shift+F` | Search Active Terminal Scrollback Buffer |
| `Ctrl+Shift+C` / `Ctrl+Shift+V` | Copy Selection / Paste into Active Terminal (or Auto-Upload Clipboard Image) |
| `Ctrl+W` | Close Active Tab |
| `Ctrl+Tab` | Cycle Open Workspace Tabs |
| `Ctrl+Alt+Enter` | Toggle Immersive Fullscreen Mode on Remote Desktop (`MyDesk` / `RDP` / `VNC`) |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom Global UI In / Out / Reset to `1.0x (100%)` |
| `Ctrl+Wheel` (on Topology Canvas) | Cursor-anchored zoom on the Remote Host Topology canvas only |
| `Ctrl+Shift+L` | Lock Workbench Screen Immediately (Purges Unlocked Keys from RAM) |

## 4. Supported Protocol URI Schemes

| URI Scheme | Engine / Capability | Example URI |
| :--- | :--- | :--- |
| `ssh://` | SSHv2 PTY Terminal + Multiplexed SFTP + Port Tunneling | `ssh://ops@10.24.8.15:22` |
| `sftp://` | SFTP Remote File System Browser & Concurrent Queue | `sftp://ops@10.24.8.15:22/srv/edge` |
| `mydesk://` | Zero-Trust E2EE Remote Desktop (LAN UDP / P2P / Relay + VFS + PTY) | `mydesk://415-829-603` or `mydesk://192.168.10.42:21119` |
| `rdp://` / `rdps://` | Graphical Windows Remote Desktop + `[MS-RDPECLIP]` File Paste | `rdp://Administrator@10.0.0.50:3389` |
| `vnc://` | Graphical RFB / VNC Remote Desktop | `vnc://10.0.0.60:5901` |
| `libvirt://` / `libvirt+ssh://` | Pure-Go KVM/QEMU Libvirt XDR RPC (VNC, Serial Console, Guest SSH & Studio) | `libvirt+ssh://root@10.20.1.50:22/system?vm=ubuntu-2404&view=vnc` |
| `wg://` / `wireguard://` | Built-In WireGuard Tunnel / Bastion Proxy Hop | `ssh://ops@10.88.0.2?proxy_url=wg://office-mesh` |
| `rsync://` / `rsync+ssh://` | Pure-Go Rsync v27 Delta Transfer Client & Daemon | `rsync://192.168.1.20:8873/backup` |
| `serial://` | Local & Remote SSH Hardware UART / RS-232 / RS-485 Bridge | `serial:///dev/ttyUSB0?baud=115200&data=8&stop=1&parity=N` |
| `s3://` / `s3s://` | Multi-Vendor S3 Object Storage (`AWS`, `R2`, `OSS`, `COS`, `MinIO`, ...) | `s3s://accessKey@oss-ap-southeast-1.aliyuncs.com/my-bucket` |
| `ftp://` / `ftps://` | FTP & Explicit/Implicit TLS FTPS File Transfer | `ftps://deploy@files.example.com:21` |
| `tftp://` | Trivial File Transfer Protocol Client & Sandboxed Server | `tftp://192.168.1.100:69` |
| `telnet://` | Legacy Telnet Terminal & Equipment Console | `telnet://192.168.1.1:23` |
| `tcp://` / `udp://` | Raw Stream & Datagram Hex Packet Analyzer / Transmitter | `udp://10.24.8.15:2405` |
| `ws://` / `wss://` | WebSocket Binary/Text Stream & Cloudflare Access Bridge | `wss://ssh-tunnel.example.com` |
## Supported Platforms & Release Artifacts

Prebuilt binaries and installers are published automatically via GitHub Actions on every release tag:

| Platform | Architectures | Artifacts |
| :--- | :--- | :--- |
| **Linux** | `amd64`, `arm64`, `riscv64`, `loong64`, `386` | `.deb`, `.rpm`, `.tar.gz`, `PKGBUILD`, standalone zero-CGO archives |
| **Windows** | `amd64`, `arm64`, `386` | `myterm-v<version>-windows-<arch>-setup.exe` (NSIS), `myterm-v<version>-windows-<arch>-portable.zip` |
| **macOS** | `arm64` (Apple Silicon), `amd64` (Intel), `universal` | `.dmg`, `.app.zip` |
| **`mydeskd` (C11)** | `linux-{amd64,arm64,riscv64}`, `windows-amd64`, `darwin-{arm64,amd64,universal}` | Zero-dependency standalone relay & host daemons |
| **Remote Agent** | 17 OS/CPU targets | `myterm-agent-<os>-<arch>.gz` + `SHA256SUMS.txt` |

## Building from Source & Testing

Requires **Go 1.27+** (no C compiler needed for `myterm` itself; `CGO_ENABLED=0`).

```bash
# Build single self-contained binary
./build.sh
# Or directly:
CGO_ENABLED=0 go build -trimpath -o myterm .

# Optional: build standalone C11 mydeskd relay / host daemon
make -C mydesk-c CC=clang
make -C mydesk-c CC=clang test

# Static analysis & full Go race test suite
CGO_ENABLED=0 go vet ./...
go test -count=1 -race ./...

# Cross-compile all 17 fileless remote agent targets
CGO_ENABLED=0 go run ./scripts/build_agents.go -tier all -out /tmp/myterm-agents
```
