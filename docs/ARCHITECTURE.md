# myterm System Architecture & Engineering Design Guide

`myterm` (`v2.2.0`) is a 100% pure-Go, zero-CGO (`CGO_ENABLED=0`), single-binary multi-protocol terminal, zero-trust end-to-end encrypted (`E2EE`) remote desktop suite (`MyDesk`), multi-vendor S3 object storage browser, live `libpcap` protocol dissector, multi-runtime container/VM operations workbench, and modular multi-hop tunnel studio built on Go 1.27 and the MyGo retained-mode GPU UI engine.

This document explains the architectural principles, subsystem layering, concurrency and reactive UI contracts, cross-platform `Host x Target` decoupling model, zero-trust security architecture, and module organization across all **48 packages** in the repository.

## 1. Core Architectural Principles

### 1.1 True Zero-CGO Single-Binary Portability (`CGO_ENABLED=0`)

Every target binary (`linux/amd64`, `linux/arm64`, `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`) compiles cleanly with `CGO_ENABLED=0` and ships as one self-contained executable requiring zero external C toolchains, zero custom `.so`/`.dll`/`.dylib` sidecars, and zero Electron/WebView runtimes:

- **Pure-Go Protocol Stacks**: Virtual terminal emulation (`pkg/vtterm`), SSHv2/SFTP/Agent/KnownHosts/TOTP (`pkg/protocol`, `pkg/sshagent`, `pkg/knownhosts`, `pkg/totp`), VNC/RDP (`pkg/remotedesk`), `MyDesk` E2EE remote desktop + reliable `MUDP` UDP SACK transport (`pkg/mydesk`), ZMODEM/XModem/YModem/TFTP (`pkg/transfer`), L2-L7 `libpcap` packet dissection (`pkg/netdiag`), and multi-vendor S3 (`pkg/s3vendor`) are implemented natively in Go.
- **Zero-CGO Native OS FFI**: When direct OS kernel or graphics APIs are needed for 60 FPS desktop capture or privilege elevation, `myterm` uses pure-Go dynamic symbol binding without CGO:
  - **Windows**: `syscall.NewLazyDLL` (`gdi32.dll`, `user32.dll`, `advapi32.dll`, `shell32.dll`, `iphlpapi.dll`, `kernel32.dll`) for Per-Monitor V2 HiDPI `BitBlt` screen capture, `SendInput`, `CF_HDROP` file clipboards, `TokenIntegrityLevel` UIPI detection, `ShellExecuteExW("runas")` UAC elevation, and native host/process telemetry with `CREATE_NO_WINDOW` (`0x08000000`) enforced on every background helper.
  - **macOS**: `github.com/ebitengine/purego` (`purego.Dlopen` + `purego.RegisterLibFunc`) binding `CoreGraphics.framework` and `CoreFoundation.framework` (`CGGetActiveDisplayList`, `CGDisplayCreateImage`, `CGDataProviderCopyData`) for in-process 30-60 FPS Retina display capture.
  - **Linux**: Direct `/proc`, `/sys/class/net`, `syscall.Statfs`, pure-Go X11 wire protocol (`XGetImage` + `XFixes` cursor + `XTEST` input), and `purego` `PipeWire`/`GStreamer` Wayland DMA-BUF capture.

### 1.2 Strict `Host x Target` Operating System Decoupling

A core architectural mistake in legacy terminals is conflating `runtime.GOOS` (the local **Host** running the UI) with the remote **Target** operating system on the other end of an SSH, SFTP, Serial, RDP, or MyDesk session. `myterm` decouples them completely:

- **Host Adaptation (`pkg/sysfallback`, `pkg/oskeychain`, `pkg/webshare`)**: Governs local shell discovery, `CREATE_NO_WINDOW` subprocess execution, local clipboard formats (`CF_HDROP` vs `text/uri-list` vs `NSPasteboard`), OS keychain storage (`DPAPI` vs `Keychain` vs `secret-tool`), and local `/proc` or Win32 telemetry fast paths.
- **Four-Layer Zero-RTT Per-Tab Target OS Detection & PowerShell-Safe Remote Execution (`pkg/protocol/ssh_target_os.go`, `pkg/sysfallback/sysfallback.go`, `internal/workbench/target_os.go`)**: Every `TabSession` resolves its own `TargetOS` (`"linux"`, `"windows"`, `"darwin"`) in `0 ms` from the RFC 4253 SSH handshake banner (`OpenSSH_for_Windows`, `Bitvise`, `WinSSHD`, `Ubuntu`/`Debian`, `Apple`), reinforced by SFTP `/C:/` drive-root detection, live terminal RX stream banner matching (`Microsoft Windows [Version ...]`, `Windows PowerShell`, `C:\Users\`), and a 1-RTT polyglot probe. Crucially, remote Windows commands never emit top-level POSIX `||` operators (which trigger a fatal `ParserError` when Windows OpenSSH `DefaultShell` is configured to Windows PowerShell 5.1); instead, `sysfallback.ExecRemoteWindowsWithFallback` dispatches single quote-free `-EncodedCommand` payloads directly to `powershell.exe`, cascading in Go to `pwsh.exe` and `cmd.exe /d /c "..."`.
- **Multi-Tier Graceful Fallbacks**: No probe assumes a single distro binary. Linux probes fall back across `ss -> netstat -> lsof -> pure /proc/net/{tcp,udp} + /proc/[pid]/fd`; privilege escalation cascades across `uid==0 -> sudo -> doas -> su`; service control cascades across `systemd -> OpenRC -> SysVinit -> launchd -> Win32 Get-Service`; and Windows output normalizes mixed UTF-8, UTF-16LE/BE, and legacy OEM/ANSI codepages (`GB18030`/`CP936`, `Big5`, `Shift-JIS`, `Windows-1252`) line by line.

### 1.3 Reactive GPU UI Ownership, O(1) Virtualization & Focus Isolation

The graphical workbench (`internal/workbench`) runs on a retained-mode GPU scene graph (`github.com/egoist/mygo/ui`) governed by four strict invariants:

1. **Permanent Input & Viewport Mounting**: Interactive `ui.TextInput`, `ErgonomicSearchInput`, `ui.Table`, and `ui.List` widgets are never placed directly inside a `ui.Dynamic` scope that subscribes to their own editing/selection signal or to high-frequency background signals (such as 3-second `HostInfo` telemetry, 30 Hz `.cast` playback ticks, or streaming batch/scan results). Only leaf badges, counters, and action buttons wrap in fine-grained `ui.Dynamic` or `ui.Show` blocks.
2. **O(1) Viewport Virtualization & Scroll Locking (`KeepOffset`)**: Large datasets (600+ processes, 1,000+ `systemd` units or Windows Services, 5,000+ packet rows, 2,500+ JSON tree nodes) render exclusively through `ui.Table` or `ui.List` inside `Height(0) + Grow(1) + MinHeight(0)` flex containers with `.KeepOffset(true)` and `.KeepScrollbars(true)` so background refreshes and row selections produce `0 px` viewport jump.
3. **Thread-Safe UI Mutation (`PostUI`)**: Background network/SSH/capture goroutines never touch widget trees directly; they perform bounded I/O off-thread and commit state snapshots onto reactive `*ui.Signal[T]` primitives via `app.PostUI(...)`.
4. **Bounded Memory Budgets**: All in-memory file loads, daemon responses, and clipboard staging enforce explicit `io.LimitReader` / quota guards (e.g., `32 MiB` built-in editor cap, `64 MiB` daemon JSON cap, constant-RAM `io.CopyN` `.tar.gz` streaming, and `4 GiB` symlink-filtered file-clipboard batches).

### 1.4 Defense-in-Depth & Zero-Trust Security Posture

- **Untrusted-by-Default Remote Control (`MyDesk`)**: New `MyDesk` hosts default to `RequireApproval=true`, `AllowInput=false`, `AllowFiles=false`, `AllowShell=false`, and an isolated `0700` `<TempDir>/myterm-mydesk-share` sandbox directory, presenting a top-pinned 4-tier capability approval banner before opening media or control streams.
- **End-to-End Authenticated Encryption (`MRDP v1`)**: Ephemeral `X25519` ECDH + `HKDF-SHA256` + mutual `HMAC-SHA256` password proof + `ChaCha20-Poly1305` AEAD per message ensures even a public NAT relay hub (`--mydesk-relay`) sees only opaque ciphertext.
- **Path-Traversal, Symlink & Escape Confinement (`pkg/sysfallback/pathsec.go`)**: Every file transfer sink (`xferqueue`, `mydesk`, `httpfileshare`, `transfer` ZMODEM/TFTP, `vfsops` tar extraction) validates filenames against traversal tokens, control bytes, Windows DOS device names (`CON`, `NUL`, `COM1`..`LPT9`), and `EvalSymlinks` root escapes (`CWE-22`); terminal paste/clipboard paths strip ANSI/OSC control injections and quote leading-dash paths safely.
- **At-Rest & In-RAM Secret Protection (`pkg/vault`, `pkg/memguard`, `pkg/sshagent`)**: Master vault configurations use authenticated `AES-256-GCM` envelopes; screen lock triggers `memguard` X25519 ephemeral public-key RAM sealing, `mlock`/`VirtualLock` page pinning, heap zeroization, and instant `sshagent.PurgeAll()`.

## 2. Layered System Topology

```mermaid
flowchart TB
    subgraph L1["Layer 1: Entrypoint & Native Windowing"]
        MAIN["main (CLI Flags, --mydesk-relay, --mydesk-uac-agent)"]
        ICON["pkg/appicon + pkg/updater + pkg/autostart (RGBA Emblem, PE .syso, In-App Updater, Launch-at-Login)"]
    end

    subgraph L2["Layer 2: 5-Zone GPU Workbench (internal/workbench)"]
        WB["AppState & Dockable 5-Zone Layout Engine"]
        VIEWS["Terminal / Filer / S3 / MyDesk / Ops / NetDiag / Hex / Settings Views"]
        I18N["4-Locale Reactive i18n & Ergonomic Controls (ISO 9241-115)"]
    end

    subgraph L3["Layer 3: Core Engines (Terminal, Remote Desktop, Storage, Tunnels, Ops)"]
        VT["pkg/vtterm + internal/vt + pty (Pure-Go VT520, Kitty, ConPTY)"]
        DESK["pkg/mydesk + pkg/remotedesk (MRDP v1 E2EE, MUDP P2P, VNC, RDP)"]
        VFS["pkg/protocol + pkg/s3vendor + pkg/xferqueue + pkg/vfsops + pkg/transfer"]
        NET["pkg/relay + pkg/cftunnel + pkg/webshare + pkg/httpfileshare"]
        OPS["pkg/procman + pkg/opsprobe + pkg/containerctl + pkg/netdiag + pkg/pathdiag"]
        AUTO["pkg/playbook + pkg/batchrun + pkg/cmdblock + pkg/expectrule + pkg/asciicast"]
    end

    subgraph L4["Layer 4: Security, Cryptography & Cross-Platform OS Foundation"]
        SEC["pkg/vault + pkg/memguard + pkg/oskeychain + pkg/dataprotect + pkg/datasync"]
        SSHSEC["pkg/sshagent + pkg/sshkeys + pkg/sshconfig + pkg/knownhosts + pkg/totp"]
        SYS["pkg/sysfallback (Path Confinement, Encoding Normalizer, CREATE_NO_WINDOW, Sudo/Doas)"]
        UTIL["pkg/framer + pkg/serialvfs + pkg/remoteagent + pkg/kvtree + pkg/textdiff + pkg/migration"]
    end

    MAIN --> ICON
    MAIN --> WB
    WB --> VIEWS
    VIEWS --> I18N
    VIEWS --> VT
    VIEWS --> DESK
    VIEWS --> VFS
    VIEWS --> NET
    VIEWS --> OPS
    VIEWS --> AUTO
    VT --> SYS
    DESK --> SYS
    VFS --> SSHSEC
    VFS --> SEC
    NET --> SYS
    OPS --> SYS
    AUTO --> VFS
    UTIL --> SYS
```

## 3. Complete 48-Module Architecture Reference Index

Every package in `myterm` is documented in detail across eight domain-focused engineering guides under `docs/modules/`:

| Guide | Covered Packages | Architectural Scope |
| :--- | :--- | :--- |
| [01: App Entry & Workbench UI](modules/01_app_entry_and_workbench_ui.md) | `main`, `pkg/appicon`, `pkg/updater`, `pkg/autostart`, `internal/workbench` | Startup modes (`GUI`, `--mydesk-relay`, `--mydesk-uac-agent`), 5-zone dockable GPU workbench, signal focus isolation, O(1) virtualized tables, 4-locale i18n, cross-platform Launch-at-Login, system tray close guard, and `ui.Tester` live GUI suite |
| [02: Virtual Terminal & Shell UX](modules/02_vtterm_engine_and_terminal_ux.md) | `pkg/vtterm`, `pkg/vtterm/internal/vt`, `pkg/vtterm/pty`, `pkg/cmdblock`, `pkg/termhighlight`, `pkg/asciicast`, `pkg/expectrule` | Pure-Go ECMA-48/VT520 state machine, soft-wrap reflow, Kitty graphics/keyboard, POSIX PTY & Windows ConPTY, `OSC 133` blocks, ANSI-safe log highlighter, `.cast` recorder/player, and `Expect -> Send` FSM |
| [03: Protocols, SSH & Serial Bus](modules/03_protocols_ssh_and_serial_bus.md) | `pkg/protocol`, `pkg/sshconfig`, `pkg/sshkeys`, `pkg/sshagent`, `pkg/knownhosts`, `pkg/totp`, `pkg/framer`, `pkg/serialvfs`, `pkg/remoteagent`, `pkg/remoteagent/agent_src`, `scripts` | Unified `Session`/`VFSSession` contracts, ref-counted `ControlMaster` SSH multiplexing, `SSH_AUTH_SOCK` & `ForwardAgent` guard, `known_hosts` TOFU/Strict/CA, TOTP, Slicing-by-8 framers, `MYTP-1` UART VFS, and 17-target fileless `MYAG v1` agent |
| [04: MyDesk E2EE & Remote Desktops](modules/04_mydesk_and_graphical_remote_desktop.md) | `pkg/mydesk`, `pkg/remotedesk` | `MRDP v1` E2EE handshake, `MUDP` SACK UDP & P2P NAT hole punching, `:21118` zero-trust relay, `MYDESK-LAN-1` broadcast discovery, zero-alloc `64x64` `zstd`+`JPEG` codec, E2EE VFS/PTY/file-clipboard, Windows UIPI `--mydesk-uac-agent`, VNC, and RDP (`[MS-RDPECLIP]`) |
| [05: Cloud S3, VFS & File Transfer](modules/05_storage_vfs_s3_and_file_transfer.md) | `pkg/s3vendor`, `pkg/xferqueue`, `pkg/vfsops`, `pkg/rsyncctl`, `pkg/transfer` | 10-vendor S3 endpoint normalizer & presigner, `.mytermpart` resumable queue & SHA-256 external editor watcher, tree delta sync & O(1)-RAM `.tar.gz` streaming, Rsync controller, ZMODEM/XModem/YModem, TFTP, and rotating DLP logger |
| [06: Tunnels, Relays & Web Sharing](modules/06_tunnels_relays_and_web_sharing.md) | `pkg/relay`, `pkg/cftunnel`, `pkg/webshare`, `pkg/httpfileshare` | Multi-hop proxy chains & failover forwarders, Cloudflare Quick/Token tunnels & pure-Go `DialAccessWebSocket`, Win32 GDI / macOS `purego` `CoreGraphics` / X11 / PipeWire capture, MJPEG WebShare, and CSP/HMAC/429-hardened HTTP File Share |
| [07: Host Ops, Containers & NetDiag](modules/07_host_ops_containers_and_network_diagnostics.md) | `pkg/sysfallback`, `pkg/procman`, `pkg/opsprobe`, `pkg/containerctl`, `pkg/libvirt`, `pkg/netdiag`, `pkg/pathdiag` | Multi-tier privilege & encoding normalizer, `CREATE_NO_WINDOW` & `CWE-22` path confinement, `/proc` & Win32 process/socket collectors, multi-OS service/task/WSL/K8s probes, multi-runtime container/VM engine, L2-L7 `libpcap` dissector, and active TCP/TLS/SSH auditor |
| [08: Security Vault, Automation & Diff](modules/08_security_vault_automation_and_utilities.md) | `pkg/vault`, `pkg/memguard`, `pkg/oskeychain`, `pkg/dataprotect`, `pkg/datasync`, `pkg/snippetsec`, `pkg/playbook`, `pkg/batchrun`, `pkg/migration`, `pkg/kvtree`, `pkg/textdiff` | AES-256-GCM vault, X25519 sealed RAM enclave, OS keychain (`DPAPI`/`Keychain`/`secret-tool`), DLP & paste firewall, E2EE `:9760` & S3 workspace sync, snippet sanitizer, Playbook FSM, parallel SSH batch runner, 6-format migration, JSON/KV tree AST, and Myers O(ND) diff |

## 4. Related Documentation

- **Operational User Guide**: [myterm User Manual (`docs/USER_MANUAL.md`)](USER_MANUAL.md)
- **Doxygen API Reference Mainpage**: [API Reference Overview (`docs/MAINPAGE.md`)](MAINPAGE.md)

### Round-4 Reactive Scroll & Focus Invariants (`v1.43.0`)

1. **100% Virtualized `.KeepOffset(true)` Mandate**: Every `ui.Table` and `ui.List` across `internal/workbench` (`21/21` instances, enforced statically by `TestPhase49ExhaustiveAllFeaturesLiveGUIClickThroughInChineseAndEnglish`) chains `.KeepOffset(true).KeepScrollbars(true)` so background polling and row clicks never reset scroll position.
2. **Master-Detail `ui.ScrollView()` Permanent Mount Rule**: In non-virtualized master-detail views (`cmd_blocks_view.go`, `batch_runner_view.go`, `tmux_manager_view.go`, `playbook_view.go`, `s3_manager_view.go`, `migration_diff_view.go`), `ui.ScrollView()` is mounted *outside* `ui.Dynamic` (wrapping `ui.Dynamic` inside `.Children(...)`) so selecting an item updates highlight state in place with `0.0 px` scroll jump.
3. **Reactive Closure Placeholders (`AppState.TF`)**: Permanently mounted `ui.TextInput` widgets bind `.Placeholder(app.TF("key"))` (`func() string`) so live locale switching updates placeholder text reactively without unmounting the focused input node.

### Round-5 MyDesk HiDPI, Resolution, VFS & Concurrency Invariants (`v2.2.0`)

1. **Process & Per-Thread Per-Monitor-V2 HiDPI Consistency**: On Windows 10/11 (100%..250% scaling), `dpi_windows.go` activates `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` at `init()` before any `HWND` or `--mydesk-uac-agent` child starts, while `win_gdi_windows.go` and `input_windows.go` apply `SetThreadDpiAwarenessContext(-4)` per call, resolve live `EnumDisplaySettingsW(ENUM_CURRENT_SETTINGS)` physical monitor bounds, and enforce `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` on both pointer motion and button down/up packets.
2. **True Unscaled `1:1` Viewport & Sub-Pixel Pointer Projection**: `ComputeDesktopDrawAndSourceRect` renders `1:1` mode via `ui.Painter.ImageRegion` with clamped `(PanX, PanY)` edge auto-panning (never squashing aspect ratios via `FillBox`), and `MapDesktopCanvasPointer` projects pointer events against the exact active GPU bitmap dimensions.
3. **Exclusive Single-Viewer Default & Live Multi-Viewer Concurrency Gate**: `HostConfig.AllowMultipleViewers` defaults to `false`, rejecting concurrent second viewers after password HMAC verification with `ErrHostBusySingleSession` (`0x04`) without queuing duplicate approval banners until `SetAllowMultipleViewers(true)` is toggled.
4. **Dual-Mode Authorized Host Home/Drives vs. Chroot VFS**: When `AllowFiles` is granted and `SharedRootDir` is empty, `pkg/mydesk/vfs.go` exposes the host user's Home directory, `Desktop`, `Downloads`, and Windows logical drives (`/C:`, `/D:`, ...), while non-empty `SharedRootDir` enforces strict symlink-safe chroot confinement.



## P2P Traversal & Zero-Knowledge Relay Wire Specification (`v2.2.0`)

See `docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md` for the complete byte-level specification of `MRLY v1` challenge-response signaling (`roles 0x01..0x08`), `MUDP` STUN discovery, L2 subnet-affinity candidate ranking, simultaneous HMAC-authenticated UDP hole punching, zero-allocation 64-packet SACK `UDPStreamConn` streaming, and zero-knowledge `MRDP v1` TCP relay fallback.
