# MyDesk Independent Service (`Background` Host) Architecture & Full-Platform Acceptance Specification

## 1. Executive Summary & Core Definitions

This specification defines the production architecture, security invariants, control-plane protocol, platform adaptations, and acceptance gates for the **MyDesk Independent Service (`Background` Host)** across all four mandatory first-release target environments:

1. **Windows** (`windows/amd64` and `windows/arm64`)
2. **macOS** (`darwin/arm64` Apple Silicon prioritized, preserving `darwin/amd64` support)
3. **Linux X11** (`linux/amd64`, `linux/arm64`, and existing zero-CGO Linux architectures)
4. **Linux Wayland** (explicitly verifying **GNOME** and **KDE Plasma** compositor combinations)

All four target environments constitute mandatory acceptance targets for the first full-platform release. Per-platform phased implementation is permitted across pull requests, but **single-platform delivery must never be marked as full-platform completion**.

### 1.1 Runtime Mode Taxonomy

The architecture enforces a strict separation among three distinct execution modes:

- **`GUI` (`RuntimeModeGUI`)**: The complete native GPU desktop workbench (`myterm` or `cmd/mydesk-app`). Default GUI startup behavior remains 100% unchanged. The GUI can either host an embedded `mydesk.HostServer` (when no independent owner is running) or attach as a pure local controller/client to an already running independent `Background` Host owner without binding a second listener.
- **`Background` (`RuntimeModeBackground`)**: An independent `MyDesk Host` running inside the target user's graphical desktop session without opening the Workbench main window. Its lifecycle does **not** depend on the Workbench GUI window or an initiating SSH connection: when the GUI has not started, exits, or the initiating SSH session disconnects, the independent Host continues running as long as platform target-session, OS permission, and local viewer-approval requirements remain satisfied. It always presents a visible local status indicator with an explicit 1-click stop/disconnect control and interactive local viewer approval.
  - *Security Boundary*: An independent service is **not** a stealth, zero-consent, root/pre-login backdoor, nor does it guarantee lock-screen control on operating systems whose graphical security model isolates the lock screen from user-session agents.
- **`Headless` (`RuntimeModeHeadless`)**: Non-graphical network services that never attach to a display server or HID input stack—specifically the zero-knowledge Public NAT Relay Hub (`--mydesk-relay`), port penetration tunnels, and pure network forwarders. A desktop `MyDesk Host` must **never** be modeled or launched as a true headless daemon.

---

## 2. Source Audit, Call Chains, Coupling Points & Evidence Classification

Every architectural decision below is grounded directly in the `myterm` repository source tree (`v2.4.3-beta.10`). Key claims are tagged as:
- **`[Source-Verified]`**: Confirmed directly in Go/C source files in this repository.
- **`[Official-Doc-Verified]`**: Confirmed by Apple, Microsoft, systemd, or freedesktop.org (`xdg-desktop-portal` / PipeWire) specifications.
- **`[Technical-Inference]`**: Derived directly from OS security boundaries and verified source behavior.
- **`[Pending-Lab-Verification]`**: Requires physical/VM desktop session validation on target compositors or hardware power states.

### 2.1 Entrypoint Dispatch, `Kernel` / `AppState` Coupling & Vault Lifecycle

1. **Declarative Assembly Invariant**:
   - `main.go` and `cmd/mydesk-app/main.go` invoke `wb.Run(wb.AppSpec{...})` importing only `myterm/pkg/wb` and `myterm/modules/*`, enforced by `TestModularArchitectureZeroCouplingASTContract` (`pkg/wb/kernel_test.go`) **`[Source-Verified]`**.
   - `wb.Run` (`pkg/wb/shell_view.go`) calls `ParseFastGUILaunchFlags(os.Args[1:])` (`pkg/wb/startup_splash.go`). Any CLI subcommand or daemon flag falls through to `runSynchronousCLIOrWindow(spec)` **`[Source-Verified]`**.
2. **Pre-CLI Heavy `AppState` Construction Coupling**:
   - Prior to this design, `runSynchronousCLIOrWindow` constructed `NewKernel(spec)` (`pkg/wb/kernel.go`) *before* `k.dispatchCLIWithLaunchOpts`. `NewKernel` unconditionally allocated 22 `ui.Signal` instances, registered all 16+ mounted UI modules, and called `workbench.NewModularAppState(prof)` (`pkg/workbench/state.go`), which initialized every protocol registry, embedded server, Filer directory probe, and `RelayRules` auto-start pipeline even for short-lived CLI queries **`[Source-Verified]`**.
3. **Vault Storage, Unlock & Single-Writer Gap**:
   - `resolveVaultPathForProfile` (`pkg/workbench/modular_profile.go`) resolves `~/.config/myterm/vault.json` (or `os.UserConfigDir()/<app-id>/vault.json`) **`[Source-Verified]`**.
   - `loadVaultOnStartup` (`pkg/workbench/state.go`) loads unencrypted v2 envelopes directly and unlocks AES-256-GCM + PBKDF2-SHA256 encrypted envelopes automatically when the master password is stored in the OS Keychain (`pkg/oskeychain`). If encrypted without an OS Keychain entry, non-interactive unlock is impossible **`[Source-Verified]`**.
   - `vault.SaveWithOptions` (`pkg/vault/vault.go`) writes atomically via temp-file `0600` + `Sync` + `Rename`, but `AppState.SaveVault()` serializes an entire in-memory `vault.Payload` snapshot without cross-process file locking—creating a lost-update hazard if GUI and Background processes write `vault.json` independently **`[Source-Verified]`**.
4. **Single-Instance, System Tray & Existing Local IPC**:
   - No global single-instance lock existed across GUI launches, and `ShutdownAllRemoteServicesAndSessions` (`pkg/workbench/close_tray_guard.go`) unconditionally stopped in-process `MyDeskHost` whenever the main window closed **`[Source-Verified]`**.
   - `pkg/sshagent/server.go` (`0700` dir + `0600` Unix socket) and `pkg/sshagent/server_windows.go` (`AF_UNIX` + current-user `SID` SDDL DACL) already prove zero-CGO restricted local socket endpoints across POSIX and Windows 10/11 **`[Source-Verified]`**.

### 2.2 `HostServer` Call Chain, `Module.StartHost` Audit & Component Reuse

1. **`modules/mydesk.Module.StartHost` Audit**:
   - Located in `modules/mydesk/module.go` and called solely by `modules/modular_assembly_gui_test.go` **`[Source-Verified]`**.
   - It hardcodes `AllowInput: true`, `AllowFiles: true`, `AllowShell: true`, `RequireApproval: false`, and `TargetFPS: 30`, bypassing zero-trust defaults and Vault configuration. **It must never be used as the background service adapter** **`[Source-Verified]`**.
2. **Order-of-Operations & Error Propagation Gaps in `HostServer.Start`**:
   - `HostServer.Start` (`pkg/mydesk/server.go`) previously bound TCP/UDP `:21119` *before* calling `s.capturer.PrepareRemoteDesktopSession`, and only aborted on Wayland strings matching localized cancel/deny substrings or `context.Canceled`. Missing Wayland portals, missing PipeWire libraries, unreachable X11 `DISPLAY`, or denied macOS TCC permissions left TCP `:21119` listening and `IsRunning() == true`—misreporting a broken/uncontrollable host as `"running"` until a viewer connected and received a `1280x720` diagnostic frame **`[Source-Verified]`**.
3. **Wayland Silent Input Fallback Hazard**:
   - In `pkg/mydesk/input_linux.go`, when `wCap.WaylandInjectPointer` or `WaylandInjectKey` returned `false` (for example, when the desktop user granted capture-only `ScreenCast` and unchecked pointer/keyboard control in the portal dialog), `MoveAndButton` and `Key` silently fell through to XWayland `XTEST` (`ensureXTestLocked()`) and CLI tools (`ydotool` `/dev/uinput`, `xdotool`, `wtype`) **`[Source-Verified]`**. Under Wayland, silent fallback to XWayland or privileged input is a policy and security violation and must be blocked.
   - Furthermore, `wayland_portal_unix.go` drained the D-Bus socket via a raw `conn.Read` discard loop after startup, ignoring `org.freedesktop.portal.Session::Closed` revocation signals **`[Source-Verified]`**.
4. **Windows SCM / Session-Worker & Native Indicator**:
   - `pkg/mydesk/win_service_windows.go`, `win_service_config.go`, `win_session_windows.go`, `win_usertoken_windows.go`, and `win_indicator_windows.go` implement a zero-CGO `Session 0` `LocalSystem` SCM supervisor (`myterm-mydesk-svc`), WTS session tracking, `tscon.exe /dest:console` RDP disconnect recovery, `ImpersonateLoggedOnUser` VFS/PTY de-elevation, and a pure-Win32 topmost floating banner **`[Source-Verified]`**.
   - Three gaps must be closed: (a) GUI previously checked only `QueryServiceStatus` (`SERVICE_RUNNING`) without verifying live worker desktop/capture readiness; (b) `C:\ProgramData\myterm\mydesk_service.json` stored plaintext `access_password` and `relay_token` outside `vault.json`; and (c) `win_indicator_windows.go` hid itself whenever `len(viewers) == 0`, omitting `PendingApprovals` interactive approval buttons **`[Source-Verified]`**.
5. **`mydesk-c` (`mydeskd`) Reuse Assessment**:
   - `mydesk-c` is a standalone zero-dependency C11 implementation of `MRLY v1` and `MRDP v1` (`mydesk-c/src/*.c`), valuable for C11/Go wire interoperability tests (`pkg/mydesk/c_interop_test.go`) and lightweight embedded/headless relays. However, its OS backends lack Wayland Portal/PipeWire, macOS `ScreenCaptureKit`, Windows DXGI & SCM user-token de-elevation, Vault decryption, and local status/approval UI **`[Source-Verified]`**. Duplicating those in C11 is rejected in favor of reusing the single pure-Go `pkg/mydesk` + `pkg/webshare` stack.

---

## 3. Evaluation of Candidate Architectures (Options A–E)

| Option | Functional Scope & Lifecycle Independence | Engineering & Maintenance Cost | Security & Consent Posture | Decision |
| :--- | :--- | :--- | :--- | :--- |
| **A. Hidden Full GUI** (boot all 16+ Workbench modules, hide main window to tray) | Retains heavy GPU UI tree, SSH agent, auto-relays, and Filer watchers; fragile under SSH or headless session startup | Low initial code diff, high long-term UI lifecycle coupling and regression risk | **Poor**: Unnecessarily exposes full workstation capabilities and credentials while running unattended in background | **Rejected** (keep existing GUI minimize-to-tray only for interactive GUI users) |
| **B. Minimal Session Runtime** (`--background --module mydesk` / `service run`, zero main window, decoupled `ServiceCore` + lightweight status/approval UI) | **Full 4-platform coverage**: Runs inside target graphical session, survives GUI exit and SSH disconnect, preserves native event loop, indicator, stop button, and local viewer approval | **Moderate**: Extracts `wb.ServiceRuntime` and `mydesk.ServiceCore` while reusing 100% of `HostServer`, codecs, crypto, and OS backends | **Strong**: Mounts only `mydesk`, enforces zero-trust defaults, two-phase auth-before-listen, and visible local stop/approval controls | **Selected (Primary Runtime)** |
| **C. Pure Headless Daemon** (no graphical session binding) | Valid **only** for `--mydesk-relay` and network tunnels; cannot legally capture screens or display local consent UI on Aqua, X11, Wayland, or Windows Session 0 | Low for relay; infeasible for desktop Host without root/TCC/uinput abuse | **Unacceptable for Desktop Host**: Breaks macOS TCC responsible-process attribution and Wayland/X11 user session isolation | **Restricted strictly to Relay/Tunnels** |
| **D. Reuse Active GUI Owner** (local authenticated IPC attach/reuse) | Eliminates port `:21119` bind collisions and `vault.json` split-brain writes whenever GUI embedded Host or Background Host is already active | **Low**: Built directly atop the local control plane shared with Option B | **Strong**: Enforces single active Host owner, unified status truth, and conflict-free GUI attachment | **Selected (Paired with Option B)** |
| **E. `mydesk-c` (`mydeskd`) Replacement** | Portable C11 binary, but missing Wayland Portal/PipeWire, macOS SCK, Win32 DXGI/SCM de-elevation, Vault encryption, and all local approval/indicator UIs | **Very High**: Would duplicate modern platform backends, Vault crypto, and GUI consent dialogs in C | **Weak for Desktop**: Accepts `--password` in `argv` (`mydesk-c/src/main.c`) and lacks local physical user approval UI | **Not used for desktop Background Host** |

---

## 4. Unified Architecture, Interfaces, Control Plane & Config Ownership

### 4.1 Declarative Module Service Composition (Zero `main.go` Branching)

`main.go` and `cmd/*/main.go` remain 100% untouched. `pkg/wb` introduces an optional `BackgroundServiceModule` interface checked by a fast pre-Kernel router at the top of `wb.Run(spec)`:

1. **Fast Pre-Kernel Dispatch (`pkg/wb/service_cli.go`)**:
   - Before allocating `NewKernel(spec)` or `workbench.AppState`, `wb.Run` inspects `os.Args[1:]` for:
     - `myterm --background [--module <id>]`
     - `myterm service <run|list|status|start|stop> ...`
   - When matched, `wb.NewServiceRuntime(spec, filterModuleID)` instantiates **only** the target module's `ModuleService` implementation with zero `ui.Signal`, zero `workbench.AppState`, and zero unrelated modules mounted.
2. **Six-Phase Lifecycle & Four-Dimension Health Model**:
   - **Phases**: `stopped`, `starting`, `authorizing`, `running`, `blocked`, `stopping`, `failed`.
   - **Independent Health Dimensions**:
     1. `capture`: `ready` | `authorizing` | `blocked` | `error` (reports active backend: `dxgi`, `gdi`, `screencapturekit`, `coregraphics`, `x11`, `wayland-pipewire`, `wayland-gstreamer`).
     2. `input`: `ready` | `authorizing` | `degraded` (explicit view-only) | `blocked` (UIPI, TCC Accessibility denied, lock screen) | `disabled` (policy `AllowInput=false`) | `error`.
     3. `approval`: `ready` (local interactive approval UI active) | `disabled` (`RequireApproval=false` by explicit user config) | `blocked` (no local interactive indicator surface reachable while `RequireApproval=true`).
     4. `relay`: `ready` (connected to configured Relay Hub) | `disabled` (no Relay configured) | `degraded` / `error` (outbound Relay registration failing while direct LAN listener works, or vice versa).
   - **`controllable` Invariant**: `controllable` is `true` **if and only if** `phase == "running"` AND `health["capture"].State == "ready"` AND (`AllowInput == true && health["input"].State == "ready"`). A view-only session reports `phase == "running"`, `view_only == true`, `controllable == false`. A port-listening process whose desktop capture or mandatory input backend is unavailable **never** reports `phase == "running"` or `controllable == true`; it transitions to `blocked` or `failed`.

### 4.2 System Topology & Start / Authorizing / Cancel Sequence

```mermaid
flowchart TB
    subgraph Entry["Declarative Entrypoints (Zero MyDesk Branches in main.go)"]
        RUN["wb.Run(AppSpec)"]
        PRE["wb.TryRunServiceCLI (Pre-Kernel Fast Router)"]
        RUN --> PRE
    end

    subgraph Adapters["Controllers & Session Supervisors (Stateless Adapters)"]
        GUI["Workbench GUI (Embedded Owner or Attached Client)"]
        CLI["myterm service CLI (list / status / start / stop)"]
        SUP["OS Session Supervisors (Win SCM / macOS Aqua LaunchAgent / systemd --user)"]
        HUD["Visible Local Status & Approval Indicator (Win32 / NSStatusItem / X11-Wayland Topmost Pill)"]
    end

    subgraph ServiceLayer["Decoupled Service Core (pkg/wb + pkg/mydesk)"]
        RT["wb.ServiceRuntime (Selective --module Assembly)"]
        IPC["Authenticated Local Control Plane (Unix 0600 PEERCRED / Win SID Pipe DACL)"]
        LOCK["Single-Owner Lock & Single-Writer Vault Coordinator"]
        CORE["mydesk.ServiceCore (6-Phase FSM + 4-Dim Health + Cancelable Prepare)"]
        CFG["mydesk.BuildHostConfigFromVault (Zero-Trust Shared Builder)"]
    end

    subgraph Backends["Zero-CGO Protocol & OS Capture/Input Engine (pkg/mydesk + pkg/webshare)"]
        SRV["mydesk.HostServer (Two-Phase Prepare -> Activate Listeners)"]
        W["Windows: Session0 SCM + Session Worker (DXGI/GDI, SendInput, UAC, DPAPI)"]
        M["macOS: Signed .app Accessory (ScreenCaptureKit, CGEventPost, TCC Preflight)"]
        X["Linux X11: User Session (Pure-Go X11 GetImage, XTEST, Xauthority)"]
        WL["Linux Wayland: User Session (RemoteDesktop/ScreenCast Portal, PipeWire/GStreamer)"]
    end

    PRE -->|"Default GUI Launch"| GUI
    PRE -->|"service list/status/start/stop"| CLI
    PRE -->|"--background / service run"| RT
    SUP -->|"Foreground Supervision"| RT
    GUI <-->|"Local Auth IPC"| IPC
    CLI <-->|"Local Auth IPC"| IPC
    HUD <-->|"Approve / Reject / Stop"| CORE
    RT --> IPC --> CORE
    CORE <--> LOCK
    CORE --> CFG --> SRV
    SRV --> W
    SRV --> M
    SRV --> X
    SRV --> WL
```

```mermaid
sequenceDiagram
    participant CLI as "Controller (CLI / GUI / SSH)"
    participant SUP as "Configured Session Launcher"
    participant CORE as "mydesk.ServiceCore (Target GUI Session)"
    participant OS as "OS Consent / Portal / TCC / X11"
    participant SRV as "mydesk.HostServer"
    participant IND as "Local Visible Status & Approval UI"

    CLI->>CORE: "1. Probe Local Authenticated IPC (Status)"
    alt "Active Owner Exists"
        CORE-->>CLI: "Return Live ServiceStatus (Idempotent Reuse)"
    else "No Active Owner"
        CLI->>SUP: "Trigger Configured Session Launcher (Never Raw SSH Fork)"
        SUP->>CORE: "Start service run mydesk --mode background in GUI Session"
    end

    CLI->>CORE: "2. Start Request (wait_timeout)"
    CORE->>CORE: "stopped -> starting (Unlock Vault, Validate Target Session)"
    CORE->>OS: "Preflight & Request OS Session Authorization (authorizing)"
    CORE->>CORE: "starting -> authorizing"
    opt "CLI Wait Timeout Elapsed While Dialog Open"
        CORE-->>CLI: "ExitCode=10 (phase=authorizing, reason=ERR_AUTHORIZING_PENDING)"
    end

    alt "Concurrent Stop Received During Authorizing"
        CLI->>CORE: "Stop Request"
        CORE->>CORE: "authorizing -> stopping"
        CORE->>SRV: "CancelPendingPrepare() (Abort Portal / Pending Init Immediately)"
        CORE->>CORE: "Rollback Cleanly -> stopped"
        CORE-->>CLI: "ExitCode=0 (phase=stopped)"
    else "Desktop User Completes OS Consent"
        OS-->>CORE: "Grant Verified (Enforce Capture-Only Downgrade Policy)"
        CORE->>SRV: "Bind Direct TCP/UDP :21119 + Start Relay Loop"
        CORE->>IND: "Show Local Visible Indicator & Explicit Stop Control"
        CORE->>CORE: "authorizing -> running (or blocked/failed on violation)"
        CORE-->>CLI: "ExitCode=0 (phase=running, controllable=true/false, 4-dim health)"
    end
```

### 4.3 CLI Contract, Local Authenticated IPC Schema, Exit Codes & Reason Codes

#### Commands
```text
myterm --background --module mydesk
myterm service run mydesk --mode background
myterm service list [--json]
myterm service status [mydesk] [--json]
myterm service start mydesk [--json] [--wait-timeout 15s] [--target-display <display>]
myterm service stop mydesk [--json]
```

- **`--background --module mydesk`**: Boots the minimal `ServiceRuntime` inside the current graphical session, binds the local authenticated control socket, mounts the idle local tray/menu-bar indicator, and waits in `phase: "stopped"` (unless explicit user policy requests auto-listen) **without** implicitly enabling remote control or creating the Workbench main window.
- **`service run mydesk --mode background`**: Explicit foreground supervisor entrypoint (`systemd --user`, macOS `LaunchAgent`, or Windows `--mydesk-session-host`). Starts `MyDeskServiceCore`, runs until `SIGINT`/`SIGTERM` or local user Stop, and executes idempotent teardown.
- **`service start mydesk --json`**:
  1. Dials the local control endpoint. If an active owner (`background_session`, `windows_scm`, or `gui_embedded`) is already `running` or `authorizing`, returns its live `ServiceStatus` idempotently (if the connected `--background` daemon is `stopped`, sends the authenticated `start` IPC command).
  2. If no local owner is reachable: checks whether the caller itself is inside a valid, unambiguous graphical desktop session or whether an explicit OS session launcher (`myterm-mydesk-svc` on Windows, `io.github.scriptk1d.myterm.mydesk` `LaunchAgent` in `gui/<uid>` on macOS, or `myterm-mydesk.service` in `systemd --user` with active `graphical-session.target` on Linux) is configured. If neither holds (e.g., invoked over SSH with no logged-in GUI session, ambiguous multi-X11 displays, or unconfigured launcher), **fails closed immediately without auto-installing, auto-enabling autostart, implicitly elevating via UAC, or forking a bare SSH child process**.

#### Local Authenticated IPC Endpoints
- **Unix (Linux & macOS)**:
  - Socket path: `$XDG_RUNTIME_DIR/myterm/<app-id>-service.sock` on Linux (fallback `os.TempDir()/myterm-<uid>/<app-id>-service.sock` inside `0700` UID-verified directory); `~/Library/Application Support/<app-id>/run/service.sock` (`0700` parent, `0600` socket) on macOS.
  - Peer authentication: Every accepted Unix domain connection verifies kernel peer credentials (`SO_PEERCRED` on Linux via `syscall.GetsockoptUcred`; `LOCAL_PEERCRED` on macOS via `syscall.GetsockoptXucred` / pure-Go `getsockopt`) requiring `peerUID == os.Getuid()` before reading any request bytes **`[Official-Doc-Verified]`**.
- **Windows**:
  - Endpoint: DACL-protected local `AF_UNIX` socket under `%LOCALAPPDATA%\myterm\run\service.sock` for user-session owners, plus a machine-coordinated status/control endpoint under `%ProgramData%\myterm\run\service.sock` (protected via `SetNamedSecurityInfo` SDDL granting access strictly to `SY` `LocalSystem`, `BA` `Administrators`, and the active interactive console/RDP user `SID` resolved via `WTSQueryUserToken`) when `myterm-mydesk-svc` runs **`[Source-Verified]`**.
- **Strict RPC Allowlist**:
  - Allowed operations: `list`, `status`, `start`, `stop`, `kick_viewer`, `disconnect_all`, `sync_config`.
  - **Forbidden operations**: No TCP/UDP network management port; no generic shell/command execution RPC; **no `approve_viewer` RPC over CLI IPC** (incoming viewer connection requests when `RequireApproval == true` can only be approved by the physical desktop user clicking the in-session GUI or native floating indicator).

#### JSON Schema (`schema_version: 1`), Exit Codes & Reason Codes
- **Exit Codes**:
  - `0`: Completed (`running` on `start`, `stopped` on `stop`, or valid read on `list`/`status`).
  - `2`: Invalid CLI flags or arguments (`ERR_INVALID_ARGS`).
  - `3`: No active graphical target session or ambiguous multiple sessions (`ERR_NO_TARGET_SESSION`, `ERR_AMBIGUOUS_SESSION`, `ERR_SSH_DETACHED_NO_LAUNCHER`).
  - `4`: Session launcher / service manager not configured (`ERR_LAUNCHER_NOT_CONFIGURED`).
  - `10`: Pending interactive OS authorization in progress (`ERR_AUTHORIZING_PENDING` — `phase == "authorizing"`).
  - `11`: Permission denied, revoked, root forbidden, or capture-only grant rejected by policy (`ERR_PERMISSION_DENIED`, `ERR_ROOT_FORBIDDEN`, `ERR_CAPTURE_ONLY_FORBIDDEN`, `ERR_TCC_SCREEN_DENIED`, `ERR_TCC_ACCESSIBILITY_DENIED`).
  - `12`: Owner conflict or listener bind collision (`ERR_OWNER_CONFLICT_EMBEDDED`, `ERR_BIND_CONFLICT`).
  - `13`: Encrypted Vault locked without OS Keychain secret (`ERR_VAULT_LOCKED`).
  - `14`: Required OS capture/input runtime backend missing (`ERR_BACKEND_UNAVAILABLE`).

### 4.4 Single-Writer Configuration Ownership & Zero Plaintext Credential Leakage

1. **`vault.json` Single-Writer Lock (`pkg/vault/single_writer.go`)**:
   - Introduces cross-process advisory lock acquisition (`<vaultPath>.lock` using `flock` on Unix and `LockFileEx` on Windows) around read-modify-write section updates (`vault.UpdateMyDeskConfig(vaultPath, masterPassword, mutator)`), preventing GUI and Background processes from overwriting each other's changes.
   - When GUI runs in `Attached` controller mode, MyDesk setting edits in GUI forward through `sync_config` IPC to the active Background owner so live `HostServer` state and `vault.json` stay serialized through a single writer.
2. **Zero Credential Exposure**:
   - `AccessPassword`, `RelayToken`, `MasterPassword`, and Wayland `RestoreToken` **never** appear in `os.Args` (`argv`), `service status/list/start/stop --json` responses, log output, or plaintext sidecar files.
   - On Windows, `ServiceHostFileConfig` seals `AccessPassword` and `RelayToken` using **Windows DPAPI (`crypt32.dll!CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE`)** inside the `SYSTEM`/`Administrators`-only `%ProgramData%\myterm\mydesk_service.json` directory (`EncryptedPasswordB64`, `EncryptedRelayTokenB64`), zeroing plaintext fields on disk.
   - On Linux Wayland, single-use `RemoteDesktop` `restore_token` values are persisted inside `vault.StoredMyDeskConfig.WaylandRestoreToken` (redacted automatically by `vault.SanitizePayloadForShare`), consumed once on session start, and atomically rotated when `RemoteDesktop.Start` returns a replacement token **`[Official-Doc-Verified]`**.

---

## 5. Per-Platform Adaptation, Test Plans, Acceptance Gates & Non-Goals

### 5.1 Cross-Platform Capability & Boundary Matrix

| Capability / State | Windows (`amd64` / `arm64`) | macOS (`arm64` / `amd64`) | Linux X11 | Linux Wayland (GNOME & KDE) |
| :--- | :--- | :--- | :--- | :--- |
| **Primary Supervisor** | `myterm-mydesk-svc` (`LocalSystem` SCM) + Session Worker (or user-session background) | Signed `myterm.app` (`ActivationPolicyAccessory`) via Aqua `LaunchAgent` | Non-root `systemd --user` (`graphical-session.target`) | Non-root `systemd --user` (`graphical-session.target`) |
| **Main Window Created?** | **No** (`CREATE_NO_WINDOW` worker + Win32 indicator pill) | **No** (`Accessory` policy + `NSStatusItem` + on-demand approval panel) | **No** (no Workbench window; lightweight X11 indicator pill) | **No** (no Workbench window; SNI tray / lightweight indicator pill) |
| **Logged-In Desktop** | **Supported** (`[Source-Verified]`) | **Supported** (with TCC Screen + Accessibility granted) | **Supported** (verified `DISPLAY` + `XAUTHORITY` + `XTEST`) | **Supported** (GNOME 45+ & KDE Plasma 6 Portal + PipeWire/GStreamer) |
| **GUI Closed / SSH Exit** | **Continues Running** | **Continues Running** (inside `gui/<uid>` Aqua domain) | **Continues Running** (under `systemd --user`) | **Continues Running** (under `systemd --user`) |
| **Lock Screen** | SCM mode: **Supported** (`Winlogon` + `SendSAS` `[Source-Verified]`); User mode: `blocked` | **Unsupported** (reports `phase=blocked`, `MACOS_SCREEN_LOCKED`) | **Unsupported** (reports `blocked` when screen locker grabs/blanks session) | **Unsupported** (compositor pauses stream/input; reports `blocked`) |
| **Pre-Login / Logged-Out / FileVault** | SCM mode: **Supported** at `Winlogon` (`[Source-Verified]`); User mode: **Unsupported** | **Unsupported** (`Aqua` agent unloads on logout; never runs at FileVault/LoginWindow) | **Unsupported** (stops/revokes cleanly on X11 logout) | **Unsupported** (stops/revokes cleanly on Wayland logout) |
| **UAC / System Auth Dialogs** | SCM mode: **Supported** (`[Source-Verified]`); User mode: `UIPIBlocked` + on-demand UAC helper | **Unsupported** (macOS TCC/Security prompts require local physical user) | **Unsupported** for root Polkit grabs (`blocked`/`degraded`) | **Unsupported** (compositor isolates Polkit/Portal system dialogs) |
| **Capture-Only OS Grant** | N/A | Screen OK + AX Denied -> **Fails** unless `AllowViewOnlyDowngrade=true` | X11 OK + `XTEST` missing -> **Fails** unless `AllowViewOnlyDowngrade=true` | Portal `devices==0` -> **Fails** (`ERR_CAPTURE_ONLY_FORBIDDEN`) unless `AllowViewOnlyDowngrade=true` (zero XWayland/`ydotool` fallback) |

### 5.2 Platform-Specific Acceptance Gates & Explicit Non-Goals

#### Windows (`amd64` / `arm64`)
- **Acceptance Gates**:
  1. Preserves `--mydesk-service-install`, `--mydesk-service-stop`, `--mydesk-service-uninstall`, `--mydesk-service-run`, and `--mydesk-session-host` CLI compatibility.
  2. `myterm service status mydesk --json` queries live session-worker health over local IPC rather than assuming desktop readiness from SCM `SERVICE_RUNNING` alone.
  3. `myterm service start/stop` never triggers an implicit UAC prompt when run from an unprivileged CLI (`ERR_PERMISSION_DENIED`, exit code `11`).
  4. Closing the Workbench GUI leaves the service running and controllable; user logout/switch tears down the old session worker and respawns cleanly on the active session; native Win32 topmost banner displays live viewer status, local approval buttons (`Allow Control`, `View Only`, `Reject`), and 1-click `Disconnect` / `Stop`.
- **Explicit Non-Goals**: Pre-login or UAC Secure Desktop control when running without `myterm-mydesk-svc` installed; interactive popup approval on the `Winlogon` lock screen.

#### macOS (Apple Silicon `arm64` Prioritized + `amd64`)
- **Acceptance Gates**:
  1. Runs the signed `myterm.app/Contents/MacOS/myterm` binary inside the target user's `Aqua` session under `NSApplicationActivationPolicyAccessory` (`1`), keeping the main-thread Cocoa runloop, `NSStatusItem` menu-bar icon (with explicit `Stop MyDesk Service` and `Disconnect Viewers` items), and on-demand floating approval/status panel **without creating the Workbench main window** (verifiable via `CGWindowListCopyWindowInfo`).
  2. Never uses a `LaunchDaemon` or raw SSH child process for desktop capture; SSH `service start` activates only via `launchctl kickstart gui/<uid>/io.github.scriptk1d.myterm.mydesk` or `open -g -a` when `Aqua` session login is active, and fails with exit code `3` when logged out or at FileVault pre-boot.
  3. Verifies TCC `CGPreflightScreenCaptureAccess()` and `AXIsProcessTrusted()` against `io.github.scriptk1d.myterm` and its identifier-anchored Designated Requirement without ever modifying `TCC.db`.
  4. Distinguishes and transitions accurately across logged-in active desktop (`running`), screen lock (`blocked: MACOS_SCREEN_LOCKED`), display sleep / headless clamshell (`blocked: MACOS_DISPLAY_ASLEEP`), and wake recovery (`running` within 3 seconds).
- **Explicit Non-Goals**: Pre-login `LoginWindow` control, FileVault unlock screen control, lock-screen remote input, or programmatic `TCC.db` modification.

#### Linux X11
- **Acceptance Gates**:
  1. Runs strictly as a non-root user process (supervised by `systemd --user` `PartOf=graphical-session.target` when configured); refuses `euid == 0`, never invokes `xhost +`, and never reads another user's `.Xauthority`.
  2. Resolves `DISPLAY` and `XAUTHORITY` from the active X11 user session (`loginctl` / `systemd --user` environment); refuses to guess `:0` and fails with `ERR_AMBIGUOUS_SESSION` (exit code `3`) when multiple X11 sessions are active without an explicit `--target-display`.
  3. Verifies live X11 connection authentication, initial root-window frame capture, and `XTEST` extension availability *before* opening `:21119` or reporting `running`.
  4. Survives Workbench GUI exit and SSH disconnect; displays a visible topmost X11 status/approval indicator with 1-click stop; terminates and revokes active viewers upon X11 session logout.
- **Explicit Non-Goals**: Root/display-manager (`gdm`/`lightdm`/`sddm`) pre-login greeter capture or cross-user X11 snooping.

#### Linux Wayland (GNOME & KDE Plasma)
- **Acceptance Gates**:
  1. Reuses pure-Go D-Bus `org.freedesktop.portal.RemoteDesktop` + `ScreenCast` (`parent_window = ""`) and zero-CGO `purego` `libpipewire-0.3.so.0` / `libgstreamer-1.0.so.0` without requiring a Workbench main window on both **GNOME Wayland** and **KDE Plasma Wayland**.
  2. SSH `service start` may trigger session startup (`phase: "authorizing"`, exit code `10`) and `service stop` immediately cancels an in-flight portal prompt (`CancelPendingPrepare`), but SSH can **never** bypass the desktop user's GNOME/KDE portal consent dialog or MyDesk's local viewer approval.
  3. Strictly blocks silent fallback to XWayland `XTEST`, `ydotool` (`/dev/uinput`), `xdotool`, or `wtype` under Wayland. When the user grants screen capture without input (`devices == 0`), startup fails with `ERR_CAPTURE_ONLY_FORBIDDEN` unless `AllowViewOnlyDowngrade` is explicitly enabled in configuration (in which case `view_only: true` and `controllable: false` are reported explicitly).
  4. Subscribes to `org.freedesktop.portal.Session::Closed` and PipeWire stream errors so revoking sharing from the GNOME top bar or KDE system tray disconnects viewers and transitions out of `running` immediately.
- **Explicit Non-Goals**: Headless compositor-less Wayland remote control without an active user session, bypassing portal dialogs on first grant, or controlling root Polkit authentication prompts.

---

## 6. Phased PR Plan & Dual-Milestone Governance

### 6.1 Strict Separation of Milestones M1 and M2

- **Milestone M1 — Common Framework Complete**:
  - Delivered by **PR-1** and **PR-2**: Declarative `wb.BackgroundServiceModule` + pre-Kernel fast CLI router (`main.go` untouched), Single-Writer `vault.json` lock, shared Zero-Trust `HostConfig` builder, 6-phase `MyDeskServiceCore` with 4-dimension health, two-phase prepare-before-listen `HostServer`, authenticated local IPC control plane, unified `service` CLI, and Workbench GUI `Attached` controller mode.
  - *Governance Rule*: Completing M1 establishes the cross-platform control plane and state machine but **does not** constitute full-platform Host completion.
- **Milestone M2 — Full-Platform Host Complete**:
  - Delivered only when **PR-3 (Windows)**, **PR-4 (Linux X11)**, **PR-5 (Linux Wayland: GNOME + KDE Plasma)**, **PR-6 (macOS: Apple Silicon + Intel)**, and **PR-7 (Cross-Platform Chaos & Acceptance Gate Suite)** have all been verified against their Section 5 acceptance criteria.

### 6.2 Independently Verifiable Pull Request Breakdown

| PR | Scope & Key Candidate Files | Dependencies | Verification Gate |
| :--- | :--- | :--- | :--- |
| **PR-1** | `pkg/wb/service.go`, `pkg/wb/service_cli.go`, `pkg/vault/single_writer.go`, `pkg/mydesk/host_settings.go`: Declarative service contract, pre-Kernel CLI dispatch, single-writer Vault section lock, shared Zero-Trust `HostSettings -> HostConfig` builder | None | Zero-coupling AST contract passes; `main.go` diff is 0 lines; concurrent multi-process Vault writes preserve all fields |
| **PR-2** | `pkg/mydesk/service_core.go`, `pkg/mydesk/control_ipc_*.go`, `pkg/mydesk/server.go`, `modules/mydesk/module.go`, `pkg/workbench/mydesk_view.go`, `close_tray_guard.go`: 6-phase FSM, 4-dim health, two-phase prepare-before-listen, authenticated local IPC, `service` CLI JSON/exit codes, GUI `Attached` mode | PR-1 | Out-of-order chaos FSM tests (`start`/`authorizing`/`stop`/conflict), cross-UID IPC rejection, GUI close while attached keeps background owner alive (**M1 Gate**) |
| **PR-3** | `pkg/mydesk/win_service_*.go`, `pkg/mydesk/win_dpapi_windows.go`, `pkg/mydesk/win_indicator_windows.go`: Windows SCM <-> worker IPC health bridge, DPAPI secret sealing, zero implicit CLI elevation, Win32 native approval buttons | PR-2 | Zero plaintext secrets in `mydesk_service.json`; SCM running without desktop reports `blocked`; Win32 approval/stop indicator verified |
| **PR-4** | `pkg/mydesk/session_linux.go`, `pkg/mydesk/launcher_systemd_linux.go`, `pkg/mydesk/indicator_linux.go`: Non-root `systemd --user` unit support, X11 session/`DISPLAY`/`XAUTHORITY` ambiguity & root guards, X11 preflight + topmost status/approval pill | PR-2 | Multi-X11 ambiguity rejected (`ExitCode=3`); root rejected (`ExitCode=11`); survives GUI exit & SSH disconnect; stops on X11 logout |
| **PR-5** | `pkg/mydesk/input_linux.go`, `pkg/webshare/wayland_portal_unix.go`, `pkg/vault/vault.go`: Block Wayland -> XWayland/`ydotool` silent fallback, enforce capture-only downgrade policy, parse `Session::Closed` revocation signal, persist single-use `restore_token` | PR-2, PR-4 | GNOME & KDE Plasma portal consent without main window, capture-only blocked by default, `stop` cancels pending portal dialog, instant revoke on `Session::Closed` |
| **PR-6** | `pkg/mydesk/mac_accessory_darwin.go`, `pkg/mydesk/mac_session_darwin.go`, `pkg/mydesk/launcher_darwin.go`: Signed `.app` `ActivationPolicyAccessory` mode (0 main window), native `NSStatusItem` menu bar + approval panel, `Aqua` `LaunchAgent` (`LimitLoadToSessionType=Aqua`), lock/sleep probes | PR-2 | Zero main window in `CGWindowList`, TCC identity preserved without touching `TCC.db`, accurate `blocked` reporting across lock/sleep/logout |
| **PR-7** | `pkg/mydesk/service_chaos_test.go`, `modules/mydesk_service_integration_test.go`, architecture doc index updates: Full out-of-order concurrency, crash/rollback, CLI binary E2E, and 4-platform acceptance verification | PR-3..PR-6 | All 4 target platforms pass Section 5 acceptance gates & `CGO_ENABLED=0` cross-builds pass 100% (**M2 Gate**) |
