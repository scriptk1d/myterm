# myterm System Architecture & Composable Modular Engineering Design Guide

`myterm` (`v2.4.3-beta.10`) is a **100% pure-Go, zero-CGO (`CGO_ENABLED=0`), zero-coupled composable native GPU workbench monorepo** built on **Go 1.27** and the **MyGo** retained-mode GPU UI engine (`github.com/egoist/mygo`).

Every capability—from the GPU virtual terminal (`pkg/vtterm`), SSHv2/SFTP/VNC/RDP (`pkg/protocol`, `pkg/remotedesk`), and zero-trust `MyDesk` E2EE remote desktop (`pkg/mydesk`) to multi-vendor S3 (`pkg/s3vendor`), KVM/Libvirt XDR RPC (`pkg/libvirt`), Proxmox VE HTTPS/SSH-Tunnel/`pvesh` (`pkg/pve`), Proxmox VE Cluster Studio (`pkg/pve`), VMware vSphere / ESXi (`pkg/vsphere`), userspace/TUN WireGuard (`pkg/wireguard`), live network topology & GeoIP (`pkg/nettopo`, `pkg/geoip`), L2–L7 `libpcap` packet dissection (`pkg/netdiag`), 82-operation CryptoLab pipelines (`pkg/cryptolab`), and native KeePass KDBX 3.1/4.x vaults (`pkg/keepass`, `pkg/keyring`)—is modularized so that:

1. **Mounting all 17 `modules/*` packages** produces the complete flagship **`myterm`** operations workstation ([`main.go`](../main.go)) with 100% feature, CLI daemon, and `~/.config/myterm/vault.json` backward compatibility.
2. **Mounting any 1..N subset of `modules/*` packages** via `wb.Run(wb.AppSpec{ ... })` produces a focused standalone native GPU desktop application (`cmd/quickterm`, `cmd/remotedesk`, `cmd/mydesk-app`, `cmd/filer-app`, `cmd/ciphervault`, `cmd/nettopo-app`, `cmd/kvm-studio`, `cmd/serial-analyzer`, or custom AI-assembled tools; see [`AGENTS.md`](../AGENTS.md)) with unused menus, context-menu actions, global hotkeys, protocol drivers, and dock zones (`0px` auto-collapse) completely unmounted.

*(Generic atomic UI components live strictly in the separate `scriptk1d/nothing` UI component repository.)*

---

## 1. Core Architectural Principles

### 1.1 Three-Layer Zero-Coupling Composable Monorepo (`pkg/wb` + `pkg/*` + `modules/*`)

The repository eliminates legacy `internal/` monoliths completely and enforces strict one-way dependency rules verified on every CI run by `TestModularArchitectureZeroCouplingASTContract` (`pkg/wb/kernel_test.go`):

- **Layer 1 — Orchestration Kernel & Production 5-Zone GPU Shell (`pkg/wb` + `pkg/workbench`)**:
  - `pkg/wb` exposes the declarative assembly API (`wb.Run`, `wb.AppSpec`, `wb.Module`, `PanelSpec`, `TabSpec`, `LauncherSpec`, `CommandSpec`, `StatusItemSpec`, `SettingsSectionSpec`, `CLIHookSpec`, `LifecycleSpec`) and the generic typed capability registry (`wb.Provide[T]`, `wb.Use[T]`, `wb.UseAll[T]`).
  - `pkg/workbench` (`modular_profile.go` + 5-zone dockable/floating/detached-OS-window GPU engine) dynamically tailors `AppState`, `protocol.Registry`, top menu bars, context menus, tab-strip controls, global hotkeys, Command Palette (`Ctrl+K`), Settings tabs, About dialog module badges, LockScreen, and System Tray tooltips to the active `ModularProfile`.
  - **Zero upward coupling**: neither `pkg/wb` nor any `pkg/*` package ever imports `myterm/modules/*`.
- **Layer 2 — Headless Pure-Go Domain Engines (`pkg/*`, 56 packages)**:
  - Self-contained protocol, storage, cryptography, virtualization, packet dissection, OS fallback, and QA contract libraries usable headlessly or through feature modules.
- **Layer 3 — 16 Zero-Coupled Pluggable Feature Modules (`modules/*`) & Declarative Entrypoints (`main.go`, `cmd/*`)**:
  - Every `modules/<name>` package implements `wb.Module` and **never imports any sibling `modules/<other>` package**.
  - Cross-module synergy (such as `modules/keepass` autofilling `modules/remote` SSH/RDP credentials, `modules/quickcmd` streaming parameterized snippets into `modules/term` or `modules/remote`, or `modules/filer` sending local files into `modules/cryptolab`) happens exclusively through five typed capability interfaces (`TerminalSinkCap`, `CredentialProviderCap`, `VFSProviderCap`, `CryptoServiceCap`, `URIOpenerCap`).
  - Application entrypoints (`main.go` and `cmd/*/main.go`) import **only** `myterm/pkg/wb` and their chosen `myterm/modules/*` packages—never `myterm/pkg/workbench` directly.

### 1.2 True Zero-CGO Single-Binary Portability (`CGO_ENABLED=0`)

Every target binary (`linux/amd64`, `linux/arm64`, `linux/riscv64`, `linux/loong64`, `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`) compiles cleanly with `CGO_ENABLED=0` and ships as one self-contained executable requiring zero C toolchains, zero `.so`/`.dll`/`.dylib` sidecars, and zero Electron/WebView runtimes:

- **Pure-Go Protocol & Crypto Stacks**: Virtual terminal emulation (`pkg/vtterm`), SSHv2/SFTP/Agent/KnownHosts/TOTP (`pkg/protocol`, `pkg/sshagent`, `pkg/knownhosts`, `pkg/totp`), VNC/RDP (`pkg/remotedesk`), `MyDesk` E2EE remote desktop + reliable `MUDP` UDP SACK transport (`pkg/mydesk`), Libvirt XDR RPC (`pkg/libvirt`), userspace/TUN WireGuard (`pkg/wireguard`), pure-Go Rsync v27 (`pkg/rsync`, `pkg/rsyncctl`), ZMODEM/XModem/YModem/TFTP (`pkg/transfer`), L2–L7 `libpcap` dissection & live topology (`pkg/netdiag`, `pkg/nettopo`, `pkg/geoip`), 82-op CryptoLab & KeePass KDBX 3.1/4.x (`pkg/cryptolab`, `pkg/keepass`, `pkg/keyring`), and 10-vendor S3 (`pkg/s3vendor`).
- **Zero-CGO Native OS FFI**:
  - **Windows**: `syscall.NewLazyDLL` (`gdi32.dll`, `user32.dll`, `advapi32.dll`, `shell32.dll`, `iphlpapi.dll`, `dwmapi.dll`, `kernel32.dll`) for Per-Monitor V2 HiDPI `BitBlt` capture, `SendInput`, `CF_HDROP` file clipboards, `TokenIntegrityLevel` UIPI detection, `ShellExecuteExW("runas")` UAC elevation, and `CREATE_NO_WINDOW` (`0x08000000`) enforced on every background helper.
  - **macOS**: `github.com/ebitengine/purego` binding `CoreGraphics.framework` and `CoreFoundation.framework` for in-process 30–60 FPS Retina display capture.
  - **Linux**: Direct `/proc`, `/sys/class/net`, `syscall.Statfs`, pure-Go X11 wire protocol (`XGetImage` + `XFixes` + `XTEST`), and `purego` `PipeWire`/`GStreamer` Wayland DMA-BUF capture.

### 1.3 Strict `Host x Target` Operating System Decoupling

`myterm` strictly separates `runtime.GOOS` (the local **Host** running the GUI) from the remote **Target** operating system on the other end of an SSH, SFTP, Serial, RDP, or MyDesk session:

- **Host Adaptation (`pkg/sysfallback`, `pkg/oskeychain`, `pkg/webshare`, `pkg/flatpak`)**: Governs local shell discovery, Flatpak host portal spawning (`flatpak-spawn --host`), `CREATE_NO_WINDOW` subprocess execution, local clipboards (`CF_HDROP` / `text/uri-list` / `NSPasteboard`), OS keychains (`DPAPI` / `Keychain` / `secret-tool`), and local `/proc` or Win32 telemetry fast paths.
- **Four-Layer Zero-RTT Per-Tab Target OS Detection & PowerShell-Safe Remote Execution (`pkg/protocol/ssh_target_os.go`, `pkg/sysfallback/sysfallback.go`, `pkg/workbench/target_os.go`)**: Resolves per-tab `TargetOS` (`"linux"`, `"windows"`, `"darwin"`) from RFC 4253 SSH banners, SFTP `/C:/` drive roots, live terminal RX stream banners, and 1-RTT polyglot probes—dispatching quote-free `-EncodedCommand` payloads on Windows OpenSSH targets and cascading across `ss -> netstat -> lsof -> /proc/net` and `uid==0 -> sudo -> doas -> su` on POSIX targets.

### 1.4 Reactive GPU UI Ownership, O(1) Virtualization & Focus Isolation

The graphical workbench (`pkg/workbench`) enforces four strict retained-mode GPU invariants:

1. **Permanent Input & Viewport Mounting**: Interactive `ui.TextInput`, `ErgonomicSearchInput`, `ui.Table`, and `ui.List` widgets never mount inside volatile `ui.Dynamic` scopes subscribed to their own edit signal or high-frequency background telemetry.
2. **100% Virtualized `.KeepOffset(true)` Scroll Locking**: Every `ui.Table` and `ui.List` across `pkg/workbench` chains `.KeepOffset(true)` (enforced statically by `TestPhase49ExhaustiveAllFeaturesLiveGUIClickThroughInChineseAndEnglish`) so background refreshes and row selections produce `0.0 px` viewport jump.
3. **Thread-Safe UI Mutation (`PostUI`) & Deterministic Shutdown**: Background network/SSH/capture goroutines commit state snapshots strictly via `app.PostUI(...)`, while `ShutdownAllRemoteServicesAndSessions` deterministically closes in-process listeners (`MyDeskHost`, `MyDeskRelay`, `HTTPFileServer`, `TFTPServer`, `WebStreamer`, `VNCServer`, `PortTunnelMgr`, `RelayMgr`) prior to process exit.
4. **Defense-in-Depth Security**: Untrusted-by-default `MyDesk` capability approval, `MRDP v1` `X25519 + HKDF-SHA256 + ChaCha20-Poly1305` E2EE, `CWE-22` symlink-safe path confinement (`pkg/sysfallback/pathsec.go`), `AES-256-GCM` vaults (`pkg/vault`), and `X25519` RAM sealing on screen lock (`pkg/memguard`).

---

## 2. Three-Layer System Topology

```mermaid
flowchart TB
    subgraph L0["Declarative Application Assemblies (Zero Direct pkg/workbench Imports)"]
        MAIN["main.go (Full 16-Module myterm Suite)"]
        PRESETS["cmd/* Standalone Tools (quickterm, remotedesk, mydesk-app, filer-app, ciphervault, nettopo-app, kvm-studio, serial-analyzer)"]
    end

    subgraph L1["Layer 1: Pluggable Feature Modules (modules/* — Zero Horizontal Sibling Imports)"]
        M1["term · quickcmd · remote · mydesk · filer · nettopo · s3cloud · kvm"]
        M2["wireguard · cryptolab · serialpkt · tunnels · opsmon · automation · keepass · editor · pve · vsphere · k8s · ipmi · adb · hdc"]
    end

    subgraph L2["Layer 2: Composable Orchestration Kernel & 5-Zone GPU Shell"]
        WBK["pkg/wb (Kernel, AppSpec, CLI/Lifecycle Scheduler & Typed Capability Bus Provide/Use)"]
        WBP["pkg/workbench (ModularProfile Feature Gate, 5-Zone Dock, SplitTree, Floating/OS Windows, 4-Locale i18n)"]
    end

    subgraph L3["Layer 3: Pure-Go Domain Engines & Cross-Platform OS Foundation (pkg/*)"]
        VT["pkg/vtterm · pkg/cmdblock · pkg/termhighlight · pkg/asciicast · pkg/expectrule"]
        CONN["pkg/protocol · pkg/mydesk · pkg/remotedesk · pkg/wireguard · pkg/relay · pkg/cftunnel"]
        STOR["pkg/s3vendor · pkg/xferqueue · pkg/vfsops · pkg/rsync · pkg/rsyncctl · pkg/transfer · pkg/webshare · pkg/httpfileshare"]
        OPS["pkg/nettopo · pkg/geoip · pkg/netdiag · pkg/pathdiag · pkg/procman · pkg/opsprobe · pkg/containerctl · pkg/libvirt · pkg/pve · pkg/vsphere · pkg/k8sproto · pkg/ipmi · pkg/adb · pkg/hdc"]
        SEC["pkg/cryptolab · pkg/keepass · pkg/keyring · pkg/vault · pkg/memguard · pkg/oskeychain · pkg/dataprotect · pkg/datasync"]
        BASE["pkg/sysfallback · pkg/flatpak · pkg/appicon · pkg/updater · pkg/autostart · pkg/depcontract · pkg/qatrace"]
    end

    MAIN --> WBK
    PRESETS --> WBK
    MAIN --> L1
    PRESETS --> L1
    L1 --> WBK
    WBK --> WBP
    L1 --> L3
    WBP --> L3
```

---

## 3. Complete 56-Package (`pkg/*`) & 16-Module (`modules/*`) Reference Index

Every package in `pkg/*` and every pluggable feature module in `modules/*` is documented across eight domain-focused engineering guides under `docs/modules/`:

| Guide | Covered `pkg/*` & `modules/*` Packages | Architectural Scope |
| :--- | :--- | :--- |
| [01: App Entry, Kernel & Workbench UI](modules/01_app_entry_and_workbench_ui.md) | `main`, `cmd/*`, `pkg/wb`, `pkg/workbench`, `pkg/appicon`, `pkg/updater`, `pkg/autostart`, `pkg/flatpak`, `pkg/depcontract`, `pkg/qatrace`, `modules/*` | Composable `wb.Run` kernel, `ModularProfile` dynamic feature/dock/menu/hotkey gating, 16 `modules/*` adapters, 5-zone dockable/floating/OS-window GPU UI, Flatpak host-portal bridge, zero-coupling AST & dependency contracts, and `qatrace` structured telemetry |
| [02: Virtual Terminal & Shell UX](modules/02_vtterm_engine_and_terminal_ux.md) | `pkg/vtterm`, `pkg/cmdblock`, `pkg/termhighlight`, `pkg/asciicast`, `pkg/expectrule`, `modules/term` | Pure-Go ECMA-48/VT520 state machine, soft-wrap reflow, smooth glide/breathing cursor, Kitty graphics/keyboard, POSIX PTY & Windows ConPTY, `OSC 133` blocks, ANSI-safe highlighter, `.cast` player, and `Expect -> Send` FSM |
| [03: Protocols, SSH & Serial Bus](modules/03_protocols_ssh_and_serial_bus.md) | `pkg/protocol`, `pkg/sshconfig`, `pkg/sshkeys`, `pkg/sshagent`, `pkg/knownhosts`, `pkg/totp`, `pkg/framer`, `pkg/serialvfs`, `pkg/remoteagent`, `modules/remote`, `modules/serialpkt` | Unified `Session`/`VFSSession` contracts, ref-counted `ControlMaster` SSH pool, `SSH_AUTH_SOCK` & `ForwardAgent` guard, `known_hosts` TOFU/Strict/CA, RFC 6238 TOTP, CRC/SLIP framers, `MYTP-1` UART VFS, and 17-target fileless `MYAG v1` agent |
| [04: MyDesk E2EE & Remote Desktops](modules/04_mydesk_and_graphical_remote_desktop.md) | `pkg/mydesk`, `pkg/remotedesk`, `modules/mydesk` | `MRDP v1` E2EE handshake, `MUDP` SACK UDP & 4-stage P2P NAT hole punching, `:21118` zero-trust relay, `MYDESK-LAN-1` discovery, `64x64` `zstd`+`JPEG` codec, E2EE VFS/PTY/file-clipboard, Windows UIPI/LocalSystem service, VNC, and RDP (`[MS-RDPECLIP]`) |
| [05: Cloud S3, VFS & File Transfer](modules/05_storage_vfs_s3_and_file_transfer.md) | `pkg/s3vendor`, `pkg/xferqueue`, `pkg/vfsops`, `pkg/rsync`, `pkg/rsyncctl`, `pkg/transfer`, `modules/filer`, `modules/s3cloud` | 10-vendor S3 endpoint normalizer & presigner, `.mytermpart` resumable queue, tree delta sync & O(1)-RAM `.tar.gz` streaming, pure-Go Rsync v27 wire engine & controller, ZMODEM/XModem/YModem, TFTP, and rotating DLP logger |
| [06: WireGuard, Tunnels & Web Sharing](modules/06_tunnels_relays_and_web_sharing.md) | `pkg/wireguard`, `pkg/relay`, `pkg/cftunnel`, `pkg/webshare`, `pkg/httpfileshare`, `modules/wireguard`, `modules/tunnels` | Userspace `netstack` & system TUN WireGuard mesh studio, multi-hop proxy chains & failover forwarders, Cloudflare Quick/Token tunnels & pure-Go `DialAccessWebSocket`, zero-CGO screen capture MJPEG WebShare, and PIN/HMAC-hardened HTTP File Share |
| [07: Host Ops, Topology, KVM & NetDiag](modules/07_host_ops_containers_and_network_diagnostics.md) | `pkg/sysfallback`, `pkg/procman`, `pkg/opsprobe`, `pkg/containerctl`, `pkg/libvirt`, `pkg/pve`, `pkg/vsphere`, `pkg/k8sproto`, `pkg/ipmi`, `pkg/adb`, `pkg/hdc`, `pkg/nettopo`, `pkg/geoip`, `pkg/netdiag`, `pkg/pathdiag`, `modules/opsmon`, `modules/nettopo`, `modules/kvm`, `modules/pve`, `modules/vsphere`, `modules/k8s`, `modules/ipmi`, `modules/adb`, `modules/hdc` | Multi-tier privilege & encoding normalizer, `/proc` & Win32 process/socket collectors, multi-OS service/WSL/K8s probes, multi-runtime container engine, pure-Go Libvirt XDR RPC KVM studio, Proxmox VE Cluster Studio (Direct HTTPS / SSH Tunnel / SSH `pvesh` + embedded VNC), live host/network topology & offline MMDB GeoIP, L2–L7 `.pcap` dissector, and TCP/TLS/SSH auditor |
| [08: Vault, CryptoLab, KeePass & Automation](modules/08_security_vault_automation_and_utilities.md) | `pkg/vault`, `pkg/memguard`, `pkg/oskeychain`, `pkg/dataprotect`, `pkg/datasync`, `pkg/snippetsec`, `pkg/cryptolab`, `pkg/keepass`, `pkg/keyring`, `pkg/playbook`, `pkg/batchrun`, `pkg/migration`, `pkg/kvtree`, `pkg/textdiff`, `modules/cryptolab`, `modules/keepass`, `modules/quickcmd`, `modules/automation`, `modules/editor` | AES-256-GCM vault, X25519 sealed RAM enclave, OS keychain, DLP & paste firewall, E2EE `:9760` & S3 sync, 82-op CryptoLab pipeline engine, native KeePass KDBX 3.1/4.x & live TOTP keyring, Playbook FSM, Cluster Batch Runner, 6-format migration, JSON/KV tree AST, and Myers O(ND) diff |

---

## 4. Related Specifications & Playbooks

- **AI Agent & Custom Tool Assembly Playbook**: [`AGENTS.md`](../AGENTS.md)
- **Composable Modular Workbench Guide**: [English (`docs/en/guides/modular-workbench.md`)](en/guides/modular-workbench.md) · [简体中文 (`docs/zh-CN/guides/modular-workbench.md`)](zh-CN/guides/modular-workbench.md)
- **Operational User Guide**: [myterm User Manual (`docs/USER_MANUAL.md`)](USER_MANUAL.md)
- **Doxygen API Reference Mainpage**: [API Reference Overview (`docs/MAINPAGE.md`)](MAINPAGE.md)
- **P2P Traversal & Zero-Knowledge Relay Wire Specification**: [`docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md`](P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md)
- **MyDesk Independent Service (`Background` Host) Full-Platform Architecture**: [`docs/MYDESK_INDEPENDENT_SERVICE_ARCHITECTURE.md`](MYDESK_INDEPENDENT_SERVICE_ARCHITECTURE.md)
