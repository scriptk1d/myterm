# myterm — Release History & Engineering Milestones

Detailed changelog and architectural highlights across `myterm` releases. See the [root README](../../README.md) for quick-start instructions and [Key Capabilities](./KEY_CAPABILITIES.md) for a subsystem-by-subsystem reference.

---

## v2.3.4 — Unified Network Topology Studio, Built-In WireGuard Mesh & Pure-Go Rsync v27, UI Thread Hardening & KVM Fixes

- **Unified 4-Layer Network Topology Studio (`topology_view.go`, `TabKindTopology`)**: Single reusable workspace visualization uniting **Local Host & Listeners**, **WireGuard Mesh & MyDesk Relay Fabrics**, **Bastion & Multi-Hop Forwarding Chains**, and **Remote Targets & Mesh Peers** in an interactive 4-column DAG with Bezier routing edges, cross-fabric `wg://` tunnel-to-bastion chaining, scope filter pills (`All Fabric`, `WireGuard Mesh`, `Bastion & Chains`, `MyDesk Relay`), and a live right-hand Node Inspector accessible from Toolkit, WireGuard Studio, Tunnel & Chain Studio, MyDesk Relay Manager, Tools Menu, and Command Palette.
- **Built-In Pure-Go WireGuard Mesh Server, Dual-Scope Client & Universal Bastion (`pkg/wireguard`, `wireguard_view.go`, `preconnect.go`, `ssh_driver.go`, `chain_service.go`)**: Zero-CGO `wireguard-go` multi-tenant mesh server with automatic virtual IP allocation, `.conf` export, pure userspace L3 peer-to-peer routing, dual-scope client tunnels (**App-Scoped Userspace Netstack** requiring zero driver/admin privileges vs. **System OS TUN**), and native `wg://<id>` Bastion & ProxyJump chaining across all protocols.
- **Built-In 100% Pure-Go Rsync v27 Suite, Toolkit NIC/IP Hot-Rebind & Interruptible Scans (`pkg/rsync`, `pkg/rsyncctl`, `rsync_daemon_view.go`)**: Native zero-CGO Rsync protocol v27 rolling Adler-32 + MD4 delta-transfer client, `rsync://` daemon server with NIC dropdown and real LAN IP resolution, `rsync+ssh://` transport, VFS Filer integration, and `context.Context` Stop/Cancel controls across directory walks, Directory Diff Sync, File Search, MyDesk LAN Scan, and S3 tasks.
- **KVM / Libvirt Host XDR Fix, Uniform VM Controls & Shutdown Re-Power Guard (`pkg/libvirt`, `kvm_studio_view.go`, `ops_manager.go`, `auto_reconnect.go`)**: Fixed upstream `libvirtd` 160-byte SunRPC `xdr_char[32]` `GetNodeInfo` decoding so hypervisor CPU core count and RAM GiB render accurately. Unified all VM lifecycle button dimensions and borders across Right-Dock `VMs` and full-screen KVM Studio (`RenderUniformVMControlBtn`), and suppressed background VNC/Serial tab auto-reconnect + `AutoStartVM` from powering a VM back on after an intentional Shutdown, Power Off, Pause, or Managed Save.
- **Main-UI-Thread Lifecycle Crash Guard & Smart Default Connection Naming (`ui_lifecycle_guard.go`, `ui_thread_guard.go`, `schema_dialog.go`)**: Eliminated off-thread reactive `ui.Signal` mutations across background workers, added `RecoverUIPanic` / `SafeGo` panic boundaries and `TabSession` lifecycle `context.Context` cancellation, offloaded `SaveVault()` and daemon start/stop transitions off the UI thread, and defaulted blank `New Connection` titles cleanly to target IP/hostname, short serial port name (`ttyACM0` / `COM3`), Device ID, VM name, or S3 bucket.
- **Stable / Beta Update Channel Switcher, Repo-Subscribed Quick Commands & Windows MyDesk Fixes (`pkg/updater`, `about_view.go`, `snippets/quick-commands.json`, `pkg/mydesk`)**: Consolidated Stable vs. Beta channel switching cleanly inside Settings and the Update page (removing the redundant Help menu beta item), grouped subscribed Quick Commands under `<Subscription>/<Category>` with PowerShell ConPTY `DECSET 9001` Enter execution, eliminated the Windows MyDesk 2.22 Hz `IDC_APPSTARTING` cursor spinner, and added automatic first-run Windows firewall rules.
- **83%+ Core Coverage, 25 Adversarial Port Protocol Fuzzers & Dependency Upgrade Contract Gate (`pkg/depcontract`, `scripts/qa_runner.go`)**: Expanded specification tests and `testing.F` fuzzing across exposed TCP/UDP port protocols (`:21118` MRLY, `:21119` MRDP/MUDP, SOCKS5/HTTP CONNECT/Auto listeners, HTTP File Share, Web Screen Share, embedded TFTP, `:8873` Rsync wire mux, and Updater) alongside `-mode=deps` external dependency contract verification.

---

## v2.3.4-beta.2 — Built-In WireGuard Mesh & Bastion, KVM Guest Telemetry, Update Channel Switcher & Windows MyDesk Fixes

- **Built-In Pure-Go WireGuard Server, Dual-Scope Client & Universal Bastion (`pkg/wireguard`, `wireguard_view.go`, `preconnect.go`, `ssh_driver.go`, `chain_service.go`)**: Embedded zero-CGO `wireguard-go` multi-tenant mesh server in Toolkit with automatic virtual IP allocation, Curve25519 + PSK key generation, `.conf` export, pure userspace L3 peer-to-peer mesh routing, and live peer handshake/traffic telemetry. Added built-in WireGuard client tunnels selectable between **App-Scoped Userspace Netstack** (zero driver or admin privileges) and **System OS TUN Adapter**, plus first-class `wg://<id>` / `wireguard://<id>` Bastion & ProxyJump chaining across SSH `jump_host`, `proxy_url` on all protocols, and Multi-Hop Forwarding Chains.
- **Stable / Beta Pre-Release Update Channel Switcher (`pkg/updater`, `about_view.go`, `settings_view.go`, `menubar.go`)**: Added persistent update channel selection (`Stable` vs. `Beta / Pre-release`) across General Settings, Help Menu, and Update Check Modal with SemVer pre-release ordering (`2.3.4-beta.1 < 2.3.4-beta.2 < 2.3.4`), Debian `~` tilde package asset matching, and 1-click channel switching and rollback.
- **Live KVM Virtual Machine Telemetry in `Host Info` & Unified Right-Dock VM Controls (`host_monitor.go`, `kvm_driver_and_sessions.go`, `ops_manager.go`)**: Active KVM VNC Desktop, Serial Console, and KVM Studio tabs now display real-time Libvirt XDR guest VM telemetry in `Host Info` (power state, Domain ID/UUID, firmware, live delta vCPU %, allocated/max RAM, virtual disks/CD-ROMs, virtual NICs & discovered guest IPs, and display/QGA channels). Unified right-dock KVM VM action chips onto a single aligned non-wrapping row (`Console`, `VNC`, `Config`, `Stop`, `Restart`) without overflow.
- **Quick Commands Subscription Hierarchy Cleanup (`snippets_manager.go`, `snippet_sync_dnd.go`, `pkg/snippetsec`)**: Removed redundant subscription row badges and grouped all refreshed subscription feeds inside a dedicated `<Subscription Name>/<Category>` 2-level folder hierarchy with automatic legacy folder migration.
- **Windows MyDesk Cursor Feedback Fix & First-Run Firewall Authorization (`pkg/mydesk`, `main.go`, `scripts/windows_installer_hooks.nsh`)**: Eliminated the 2.22 Hz `IDC_APPSTARTING` cursor spinning circle on Windows MyDesk controlled hosts by reading `GetClipboardSequenceNumber()` in-process before spawning user-session clipboard helpers and enforcing `STARTF_FORCEOFFFEEDBACK` (`0x80`) on `CreateProcessAsUserW`. Added asynchronous first-run Windows firewall traversal warmup plus automatic idempotent `netsh advfirewall` inbound TCP/UDP allow rules during `myterm-mydesk-svc` and NSIS installation.
- **Toolkit Rsync Server NIC/IP Binding, Interruptible Scans & Service Highlighting (`rsync_daemon_view.go`, `pkg/rsync`, `panels_view.go`)**: Consolidated Rsync Server configuration into Toolkit with NIC dropdown, custom listen IP, port hot-rebind, `0.0.0.0:8873` wildcard listening, and real LAN IP `rsync://` share URL resolution. Added `context.Context` cancellation and visible Stop/Interrupt controls across Rsync directory walks, Directory Diff Sync, File Search, MyDesk LAN Scan, and S3 operations, and restricted Toolkit green active borders strictly to running network services.

---

## v2.3.4-beta.1 — Pure-Go Rsync v27 Engine, Repo-Subscribed Quick Commands, PowerShell ConPTY Fix & Non-Stopping QA

- **Repo-Subscribed Quick Commands & Zero AV False-Positive Binary (`snippets/quick-commands.json`, `snippets_builtins.go`)**: Extracted all 130 bilingual operational commands across 14 categories out of the compiled binary into `snippets/quick-commands.json` (zero `//go:embed`) with 1-click Official Repository URL Subscription in QuickBar and `SnippetIO`, eliminating static heuristic AV false positives while keeping audited command execution seamless.
- **Terminal Auto-Focus on `[Send]` & Windows PowerShell ConPTY Double-Click Execution (`pkg/vtterm`, `snippets_manager.go`, `state.go`)**: Clicking `[Send]` (`Send Without Enter`) now transfers keyboard focus directly to the active `vtterm` terminal so pressing `Enter` executes the staged command once instead of re-triggering `[Send]`. Enabled cross-platform ConPTY `DECSET 9001` (`win32-input-mode`) `VK_RETURN` encoding and clean `\r` Enter dispatch (`0` `0x0A` `Ctrl+J` continuation bytes) so double-clicking Quick Commands executes immediately in Windows PowerShell.
- **Non-Blocking Post-Startup All-Category Workload Counts & KVM-over-SSH Fallback (`ops_manager.go`, `pkg/libvirt`)**: Warms all 6 `Containers & VMs` sub-category counts (`Containers`, `VMs`, `systemd` / `Services` / `launchd`, `K8s Pods`, `tmux` / `WSL`, `Cron` / `Scheduled Tasks`) asynchronously post-startup with zero startup latency impact. Fixed remote KVM-over-SSH Unix socket `open failed` errors via multi-tier `StreamExec` sentinel fallback (`nc -U` / `socat` / `python3`).
- **Built-In 100% Pure-Go Rsync v27 Protocol Suite (`pkg/rsync`, `pkg/rsyncctl`)**: Native zero-CGO Rsync protocol v27 rolling Adler-32 + MD4 delta-transfer client, daemon server (`rsync://`), SSH transport (`rsync+ssh://`), and first-class VFS Filer integration with automatic host `rsync` binary fallback.
- **Workbench Input, Remote Desktop Capture & Markdown Notes Studio Upgrades (`popup_text_editor.go`, `remote_desktop_view.go`, `session_notes_view.go`, `close_tray_guard.go`)**: Widened `640px` single-row 4-button Close Confirmation Dialog, single-line anti-crush `TextInput` proxy with `PopupTextEditorModal`, Remote Desktop Click-to-Capture pointer isolation, and persistent Markdown Notes Studio with All-Notes Explorer and GFM Pipe Table rendering.
- **In-App Updater Hardening & Non-Stopping 8-Stage QA Pipeline (`pkg/updater`, `pkg/qatrace`, `scripts/qa_runner.go`)**: Preserves custom Windows installation directories across upgrades, coordinates `myterm-mydesk-svc` locks, prioritizes `/usr/bin/myterm` relaunch on Linux, and archives full non-stopping 8-stage CI/CD test, `-race`, security, benchmark, and coverage traceability reports.

---

## v2.3.3 — Native Pure-Go KVM / Libvirt Virtualization Suite (`virt-manager` Integration) & English Manual Refresh

- **Zero-CGO Pure-Go Libvirt XDR Binary RPC Client (`pkg/libvirt`)**: Direct RFC 4506 XDR binary RPC (`REMOTE_PROGRAM = 0x20008086`, `REMOTE_PROTOCOL_VERSION = 1`) to local `libvirtd`/`virtqemud` Unix domain sockets (`/var/run/libvirt/libvirt-sock`, `/run/libvirt/virtqemud-sock`, user session sockets) and remote hypervisors over multiplexed SSH `direct-streamlocal@openssh.com` (`SSHSession.DialUnix`), with automatic `sudo -S` stdio Unix-socket relay fallback and zero `virsh` CLI scraping.
- **First-Class `libvirt://` & `libvirt+ssh://` Protocol Driver & Live VM Discovery**: Integrated into `New Multi-Protocol Session -> Desktop` and `Explorer` with saved SSH hypervisor bookmark & Keyring credential reuse, live asynchronous **Fetch VM List** probing, optional **Auto-start VM if shut off**, and configurable default entry mode (`Smart Auto`, `Embedded VNC`, `Serial Console`, `Guest SSH Jump`, or `KVM Virtualization Studio`).
- **Three Zero-Port-Exposure Direct VM Channels**:
  1. **SSH-Tunneled Embedded GPU VNC Desktop**: Streams hypervisor loopback `127.0.0.1:590x` or Unix `vnc.sock` directly into the pure-Go `RFB 3.8` Remote Desktop canvas with top KVM HUD quick-switch actions (`Serial Console`, `Guest SSH`, `Config & Snapshots`, `VM Power`).
  2. **Out-of-Band `VIR_NET_STREAM` Serial Console**: Bidirectional XDR `REMOTE_PROC_DOMAIN_OPEN_CONSOLE` (`201`) stream wired straight into the GPU `vtterm` VT520 terminal for networkless boot/kernel rescue.
  3. **3-Tier Guest OS SSH & SFTP ProxyJump**: Auto-discovers Guest VM IPv4 addresses (`dnsmasq` DHCP leases -> `qemu-guest-agent` -> hypervisor `/proc/net/arp` MAC lookup) and jumps directly into the Guest OS via `SSHSession.Dialer()`.
- **Full-Screen `virt-manager`-Grade KVM Studio (`TabKindKVM`) & Right-Dock `VMs` Upgrade**: 7-tab VM Inspector covering Power Lifecycle (`Start`, `ACPI Shutdown`, `Force Power Off`, `Reboot`, `Hard Reset`, `Pause/Resume`, `Managed Save`, `Autostart`, `Undefine`), lossless PCI-preserving vCPU/RAM/Boot editing, Storage Pool `qcow2` volume creation, **Live CD-ROM ISO Hot-Mount & Eject** (with Remote Hypervisor SFTP File Browser), Virtual NIC link state & local port forwarding, Snapshots timeline (`Create`, `Revert`, `Delete`), Raw Domain XML editor with Myers Side-by-Side Diff, **Quick-Create KVM Virtual Machine Wizard** (`x86_64`/`aarch64`, `SeaBIOS`/`UEFI`), and **Dual-Mode SPICE Compatibility** (1-click attach embedded VNC preserving SPICE, or ephemeral `127.0.0.1:0` SSH port-forward launching local `virt-viewer`/`remote-viewer`).

---

## v2.3.2 — Environment-Aware In-App Updater, Windows Service User De-Elevation, Host-Aware Quick Commands & Markdown Ops Notes

- **Environment-Aware In-App Updater & Dependency Security Upgrade (`pkg/updater`, `about_view.go`)**: Detects RPM, DEB, AppImage, Portable `.tar.gz`/`.zip`, Windows Setup/MSI, and macOS `.app.zip`/`.dmg` deployments; downloads matching OS/arch packages in-app with SHA-256 verification, variant disambiguation picker, 1-click install & restart modal, and scrollable concise visual changelog. Upgraded all Go dependencies (`govulncheck` zero vulnerabilities).
- **Windows `LocalSystem` Service Unified Lifecycle & Active-User De-Elevation (`pkg/mydesk`, `pkg/vtterm/pty`)**: Synchronized `myterm-mydesk-svc` state with the unified MyDesk Host toggle and exit confirmation dialog (Keep Service Running vs. Stop Service & Quit). File management (`Home`/`Desktop`/`Downloads`), VFS writes, `CF_HDROP` desktop clipboard staging (`--mydesk-user-clip`), and `ConPTY` remote terminals automatically de-elevate via `WTSQueryUserToken` to the active logged-in desktop user while retaining `SYSTEM` screen capture and UAC input privileges.
- **Bidirectional MyDesk File/Folder Clipboard, Drag-Drop & File Conflict Dialog (`pkg/mydesk`, `pkg/xferqueue`)**: End-to-end encrypted desktop & `mydesk-sh://` remote terminal file/folder copy-paste (`MsgClipFilesReady` barrier, stale-clipboard drop protection), plus interactive destination collision dialog supporting **Overwrite**, **Rename New File**, **Rename Existing Target File**, Skip, and batch apply.
- **Host-Aware Quick Commands & Executable Markdown Ops Notes (`snippet_host_adapter.go`, `session_notes_view.go`)**: Automatic target-OS detection (`Linux` / `Windows` / `macOS` / `Embedded Serial`) with live POSIX ↔ PowerShell and Linux GNU ↔ macOS BSD command syntax translation, double-click run, inline `Edit Before Send` & `Send Without Enter` actions, and Markdown Ops Notes (`Edit` / `Split` / `Preview`) with per-code-block **`Send to Terminal ▾`** target selector.
- **Workbench Ergonomics & Cross-Platform Autostart (`pkg/autostart`, `remote_desktop_view.go`, `host_monitor.go`, `ops_manager.go`)**: Uniform `24px` Remote Desktop toolbar pills, `0.0px` scroll-preserving `Host Info` live auto-refresh, `virsh -c qemu:///system` system KVM virtual machine discovery & sudo lifecycle controls, global incoming connection approval popup, password visibility eye toggle across all secret fields, 5-category protocol classification (`Serial / UART` separated), 3-attempt auto-reconnect cap, hideable status-bar service indicators, and cross-platform Launch-at-Login (`Windows`, `Linux`, `macOS`).

---

## v2.3.1 — Adaptive Cross-OS HiDPI Remote Desktop, Native Wayland Portal Control & Live Service Hot-Updates

- **Adaptive Cross-OS HiDPI & Fractional-Scale Coordinate Mapping (`pkg/mydesk`, `pkg/webshare`)**: Automatic backing-pixel to Quartz logical-point translation on macOS Retina & multi-monitor layouts (`CGDisplayBounds`), and live Wayland `ScreenCast` stream logical geometry / XWayland root-screen auto-adaptation on Linux fractional scaling (125% / 150% / 175% / 200%).
- **Zero-Helper Native Linux Wayland Remote Control**: Direct `org.freedesktop.portal.RemoteDesktop` + `ScreenCast` session negotiation (`NotifyPointerMotionAbsolute`, `NotifyPointerButton`, `NotifyPointerAxisDiscrete`, `NotifyKeyboardKeysym`) with non-blocking async authorization/teardown and VFR fast-ready PipeWire/GStreamer capture.
- **Live Running-Service Hot-Updates Across All Toolkit Daemons**: Modify MyDesk Host password, Device ID, quality preset, UDP P2P toggle, listen NIC/port, and Relay binding; Self-Hosted Relay Hub token/port; HTTP Temporary File Share directory/PIN/upload/port; Computer Screen Web Share source/PIN/FPS/port; and Embedded VNC/TFTP settings live without interrupting active screen capture sessions.
- **Workbench Modal & Welcome Layout Polish**: Fixed-aspect non-overflowing pop-up modal containers, aligned MyDesk Host Device ID & Access Password rows, and uniform welcome screen quick-action tiles.

---

## v2.3.0 — Visual Cryptography Workbench, KeePass `.kdbx` Keyring & Multi-Relay Architecture

- **Visual Cryptography & Encoding Pipeline Studio (`pkg/cryptolab`)**: 82 pure-Go operations across encoding, symmetric AEAD/block/stream ciphers, digests/MACs/checksums, KDFs, asymmetric/JWT/X.509/OpenSSH tools, compression, magic format detection, and reversible pipelines.
- **KeePass-Compatible (`.kdbx` 3.1 / 4.x) Connection Keyring (`pkg/keepass`, `pkg/keyring`)**: Pure-Go KDBX 3.1 & 4.0/4.1 read/write support (Argon2d/Argon2id/AES-KDF, ChaCha20/AES-256-CBC/Twofish-256-CBC), password/passphrase/keypair/TOTP generators, and live `?keyring_id=<uuid>` credential binding across all protocols.
- **Multi-Relay Server Registry & `MRLY v1` Role `0x08` Discovery**: Save, probe, and select multiple Public NAT Relay Servers (`IP:21118` + `HMAC-SHA256` token) with 1-click online Device-ID pills executing the 4-stage P2P traversal pipeline.
- **Standalone LLVM/Clang C11 `mydesk-c/` Subproject**: Zero-dependency C11 `mydeskd` relay & host daemon with 1-command `clang --target=<triple>` multi-arch builds (`Makefile` + `CMakeLists.txt`).
- **Checkbox-Free Explicit Multi-Select & Streamlined Cloudflare Card**: Decluttered Explorer and QuickBar multi-select mode, plus 3-tab non-account Cloudflare Penetration Tunnel card with 1-click `cloudflared` update/remove.

---

## v2.2.0 — 4-Stage P2P NAT Traversal & Zero-Alloc Reliable UDP (`UDPStreamConn`)

- Unified single-entry Multi-Relay configuration across MyDesk Remote Desktop and Public Raw TCP/UDP Port Penetration.
- Challenge-response `HMAC-SHA256` relay authentication, `MUDP` STUN discovery, container-bridge pruning with 3-tier L2 on-link subnet-affinity ranking, simultaneous UDP hole punching (`~28 ms` setup, `0` post-cutover relay bytes), `sync.Pool` zero-allocation `1200 B` SACK streaming, and `850 ms` E2EE TCP relay fallback.
- Complete wire specification published in [`docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`](../P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md).

---

## v1.50.0 – v1.53.0 — Seam Drag-and-Drop, Unified Folder Trees & Windows RDP Self-Healing

- **Multi-Select Seam Drag-and-Drop & Inline Batch Toolbars (`v1.53.0`)**: Native double-click folder/category entry, `Ctrl/Cmd+Click` & `Shift+Click` range selection, multi-row seam dragging with `+N` badge, and batch actions (`Open All`, `Run All`, `Paste All`, `Pin/Unpin`, `Move`, `Export`, `Batch Delete`).
- **Unified Per-Folder Protocol Sub-Categories & GPU Tree Guide Rails (`v1.52.0`)**: Selectable per-folder protocol sub-branches (`Remote Shell`, `Graphical Desktop`, `File Transfer`, `Raw Packet`), GPU dashed tree rails (`| ->`), and clickable file-manager breadcrumbs.
- **Zero-Gap Inter-Item Seam DnD (`v1.51.0`)**: `DrawOver` glowing insertion bars with `0.0 px` hit gaps and zero reactive layout thrashing.
- **Windows RDP (`3389`) Console Self-Healing & Pro Filer (`v1.50.0`)**: `WTSQuerySessionInformationW` + `tscon.exe /dest:console` auto-handoff, pure-Go `LocalSystem` service (`myterm-mydesk-svc`), `Winlogon` secure desktop switching, `[MRDP-505/506]` diagnostic recovery banners, distinct protocol vector icons, and Pro Filer `.zip` pack/extract + hashes.

---

## v1.49.0 — 60 FPS DXGI / `CopyRect` Hybrid Streaming Engine & Ergonomic Audit

- **Windows `DXGI Desktop Duplication` + `CopyRect` Motion Vectors + OOB Hardware Cursor**: COM vtable `syscall.SyscallN` GPU capture, 64-bit SWAR `BGRA -> RGBA` unswizzling, `17 B` `CopyRect` bands, and out-of-band `MsgCursorPos`/`MsgCursorShape`.
- **60 FPS Hybrid Streaming Engine**: `tileEncBatchDeltaZstd`, 2D merged `YCbCr 4:2:0` multi-core JPEG, 3-stage async capture/encode/send pipeline, stationary UI auto-sharpening, and `1.536 MB` MUDP sliding window.
- **Per-Monitor-V2 HiDPI & Standardized Protocol Status Codes**: `MRDP-1xx/2xx/4xx/5xx` & `MRLY-4xx/5xx` diagnostics, IPv4-safe Device-ID disambiguation, and `ProtoCaps` negotiation.
- **100% Virtualized `KeepOffset(true)` & Focus Isolation**: `0.0 px` scroll retention across 21 virtualized lists/tables and 4-locale reactive closures (`en`, `zh-CN`, `zh-TW`, `ja`).

---

## v1.38.0 – v1.42.0 — Pure-Go Native Performance, Cross-OS Alignment & Security Hardening

- **OOM-Safe Bounded Editor & Streaming `.tar.gz` (`v1.42.0`)**: `32 MiB` editor bounds, constant `32 KiB` streaming `PackRemoteTarGz`, Lock-Screen focus isolation, and 48-module architecture docs.
- **macOS `CoreGraphics` 60 FPS Capture & `CREATE_NO_WINDOW` (`v1.41.0`)**: Pure-Go `CoreGraphics` capture via `ebitengine/purego`, zero-alloc MyDesk tile codec, 100% Windows `CREATE_NO_WINDOW` enforcement, and WebShare/HTTPFileShare CSP + rate-limit hardening.
- **MyDesk File Clipboard, UIPI/UAC Helper & Sortable Tables (`v1.39.0`–`v1.40.0`)**: Bidirectional file copy/paste, `--mydesk-uac-agent` loopback IPC, live stream/host resolution control, Active-Connection System Tray Guard, zero-popup native Windows collectors, and full UTF-8/CP936 encoding normalization.
- **ISO 9241-115:2024 Ergonomics, Native Linux `/proc` & Multi-Tier Fallbacks (`v1.38.0`)**: Quick-Connect Omnibox, pure-Go Linux Host Monitor & `/proc` socket inspector, `ethtool -p` NIC LED blinking, 4-tier privilege/service/network fallbacks, and 130 bilingual snippets.

---

## v1.0.0 – v1.37.0 — Core Foundation

- **Pure-Go `pkg/vtterm` Engine & MyGo GPU UI**: Zero external VT libraries, 500+ themes, Kitty Graphics, `OSC 133` Command Blocks.
- **Multi-Vendor S3 Workbench & Pro File Transfers**: 10 cloud S3 presets, SFTP/WebDAV/FTP resumable transfers, Playbook Studio, and Cluster Batch Runner.
- **Cloudflare Tunnels, Packet Dissector & Native Icons**: `cloudflared` Quick/Token/Access bridge, main-view `.pcap` L2–L7 dissector, cross-platform native icon pipeline, and `ControlMaster` SSH multiplexing + `SSH_AUTH_SOCK` agent.
