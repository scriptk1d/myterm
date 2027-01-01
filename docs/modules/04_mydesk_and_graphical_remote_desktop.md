# Module Guide 04: MyDesk Zero-Trust E2EE Remote Control & Graphical Desktops (VNC / RDP)

**Covered Packages**:
- `pkg/mydesk`
- `pkg/remotedesk`

---

## 1. MyDesk Zero-Trust E2EE Remote Desktop Suite (`pkg/mydesk`)

### 1.1 Design Goals

`MyDesk` (`mydesk://`, `26` production files) was engineered to provide sub-millisecond LAN remote control, zero-configuration NAT traversal across the Internet, razor-sharp lossless terminal/code readability, RDP-like bidirectional file copy-paste, and seamless Windows Administrator (`Taskmgr.exe` UIPI) control—all under a **Zero-Trust, Untrusted-Client-by-Default** cryptographic architecture where relay servers never observe plaintext passwords, pixels, keystrokes, or files.

### 1.2 Three-Tier Transport Negotiation & LAN Broadcast Discovery

```mermaid
sequenceDiagram
    participant V as "MyDesk Viewer (ClientSession)"
    participant LAN as "LAN Subnet (MYDESK-LAN-1 UDP :21120)"
    participant R as "Public NAT Relay + STUN (:21118)"
    participant H as "MyDesk Host (HostServer :21119)"

    Note over V,LAN: Tier 0: Automatic LAN Broadcast Device-ID Probe (180ms)
    V->>LAN: UDP Broadcast DISCOVER (target DeviceID)
    H-->>V: Direct LAN Offer (IP:Port, OS, Hostname)
    alt Peer exists on local LAN
        V->>H: Tier 1 Direct LAN MUDP (UDP) / TCP Connect
    else Peer across Internet / NAT
        V->>R: Dial by 9-Digit DeviceID + UDP STUN Endpoint Reflection
        H->>R: Host Registered + UDP STUN Endpoint Reflection
        V<->>H: Tier 2 Simultaneous HMAC-Authenticated UDP P2P Hole Punching
        alt Symmetric NAT blocks UDP P2P
            V<->>R: Tier 3 Zero-Trust TCP Relay Splice (Opaque Ciphertext Only)
            R<->>H: Opaque Ciphertext Splice
        end
    end
    V<->>H: MRDP v1 Handshake (X25519 ECDH + HKDF-SHA256 + Mutual HMAC + ChaCha20-Poly1305)
    H->>H: Local Zero-Trust 4-Tier Capability Approval Banner
```

1. **NIC-Scoped Binding & `MYDESK-LAN-1` UDP Broadcast Discovery (`lan_discovery.go`)**:
   - Hosts can bind strictly to a chosen local network interface IPv4 address or `0.0.0.0`.
   - When connecting by 9-digit `DeviceID`, `DialClient` automatically broadcasts a rate-limited `MYDESK-LAN-1` UDP probe across local subnet broadcast addresses first; if the target `DeviceID` is on the LAN, it connects directly at `< 1 ms` RTT without needing any relay server.
2. **Pure-Go Reliable Ordered UDP Stream (`MUDP` in `udp_p2p.go`) & Simultaneous NAT Hole Punching**:
   - Implements a `net.Conn`-compatible reliable framed UDP transport (`UDPStreamConn`) with MTU-safe `1,200`-byte segments, an expanded `1,280`-packet (`1.536 MB`) sliding window (`MUDPMaxWindowBytes()`), `4 MB` (`SO_RCVBUF` / `SO_SNDBUF`) kernel socket buffer tuning, sub-millisecond micro-burst pacing (`38.4 KB` / `200 us` above 48 unacked packets so stock Linux `rmem_max = 212992` queues never drop keyframe bursts), 64-packet Selective ACK (`SACK`) bitmask, adaptive RTT retransmission, and HMAC-SHA256 authenticated simultaneous hole punching coordinated via single-port UDP STUN endpoint reflection on `RelayServer` (`relay.go`).
3. **Self-Hosted Public Raw TCP & UDP Port Penetration (`port_tunnel.go`)**:
   - Reuses `RelayServer` (`myterm --mydesk-relay 0.0.0.0:21118`) to expose arbitrary local TCP or UDP ports (`SSH :22`, `RDP :3389`, custom telemetry UDP) onto public ports without requiring `cloudflared` on client machines.

### 1.3 `MRDP v1` Cryptographic Handshake & Zero-Trust Capability Bitmasks (`crypto.go`, `server.go`)

- **Authenticated Key Exchange**: Both peers generate fresh ephemeral `X25519` keypairs, derive directional `ChaCha20-Poly1305` AEAD keys and transcript challenge tags via `HKDF-SHA256` bound to both ephemeral public keys, and verify mutual `HMAC-SHA256` knowledge of the access password before exchanging any desktop payload. Per-IP sliding-window brute-force rate limiting blocks password guessing.
- **Zero-Trust Untrusted Client Defaults & Single-Session Concurrency Gate**:
  - `HostConfig` and `MyDeskUIState` default to `RequireApproval=true`, `AllowMultipleViewers=false` (exclusive single-viewer gate rejecting concurrent second viewers post-HMAC with `ErrHostBusySingleSession` before queuing approval prompts), `AllowInput=false`, `AllowFiles=false`, and `AllowShell=false`.
  - When `AllowFiles` is explicitly granted, `SharedRootDir == ""` exposes the host user's Home directory and Windows logical drives (`/C:`, `/D:`, ...), whereas any non-empty `SharedRootDir` enforces strict `CWE-22` + symlink-safe chroot confinement.
  - Each `hostViewer` carries an independent atomic capability mask (`capViewOnly`, `capAllowInput`, `capAllowFiles`, `capAllowShell`) enforced on every incoming RPC message (`MsgPointerEvent`, `MsgKeyEvent`, `MsgClipboardText`, `MsgClipFilePullReq`, `MsgVFSReq`, `MsgShellOpen`).

### 1.4 Zero-CGO Inter-Frame Temporal Residual, 2D Merged `YCbCr 4:2:0` Parallel Codec & 3-Stage 60 FPS Pipeline (`codec.go`, `server.go`, `resolution.go`, `win_gdi_windows.go`)

- **Two-Pass Zero-Alloc Dirty Analyzer & Inter-Frame Temporal Residual Batch (`tileEncBatchDeltaZstd = 0x03`)**:
  - Pass 1 scans `64x64` tiles in 8-byte words via `hashTileRGBAFast` (`0.0` heap allocations and `0` wire bytes on unchanged frames).
  - Pass 2 classifies dirty tiles via a 256-bit full-24-bit RGB multiplicative-hash bitset and inter-frame pixel change ratio (`classifyDirtyTileRGBA`).
  - All crisp UI/terminal/text tiles (`<= 24` colors) and localized partial-motion tiles (`<= 25%` changed pixels, such as mouse cursors or carets over rich wallpapers) are packed into **one consolidated frame-wide Zstandard (`SpeedFastest`) stream** using byte-wise inter-frame temporal residual (`deltaModeTemporalSub`: `currRGB - prevRGB`, compressing 1080p cursor motion to `~650 bytes`).
  - **Zero-Drift Reference Tracking & Stationary UI Auto-Sharpening**: `tileWasLossy` prevents temporal delta accumulation atop lossy history by healing via lossless horizontal `deltaModeSpatialSub`, and `tileStaticTicks` automatically sharpens settled UI/code tiles (`<= 48` colors) back to 100% bit-exact lossless RGB within 2 frames (`~33 ms`) after fast scrolling stops.
- **2D Dirty-Rect Merging & Direct Planar `YCbCr 4:2:0` Multi-Core Parallel JPEG (`mergeMotionTiles2D`, `fillYCbCr420FromRGBA`)**:
  - Coalesces contiguous high-motion tiles horizontally and vertically (`<= 256 px` band height), eliminating 98%+ of duplicate ~600-byte per-tile JPEG table headers while splitting full-screen 1080p/4K motion evenly across multi-core worker goroutines (`encodeMotionRectsParallel` / `decodeJPEGRectsParallel`), reducing 1080p `TestUFO` frames from `~358 KB` to `~33.2 KB` (`12.8 ms` encode time with `CGO_ENABLED=0`).
  - **Zero-Alloc Double-Buffered Decoder (`ApplyFramePatchInto`)**: Pools `batchDecodePool`, `tileDecodeRGBPool`, and `jpegReaderPool` with zero heap escapes (`0.0` allocs/frame on pooled delta updates).
- **3-Stage Decoupled Async 60 FPS Pipeline & Strict Prohibition of Server-Side Upscaling**:
  - **Stage 1 (`captureBroadcastLoop`)**: Captures physical frames (Win32 GDI `500 ms` monitor cache + pure `SRCCOPY` without DWM-stalling `CAPTUREBLT` + 3-slot `outRing`) into reference-counted `captureRGBAPool` buffers and publishes atomic latest-wins `*capturedDesktopFrame` slots (`v.latestRawFrame`) so superseded frames never queue latency.
  - **Stage 2 (`viewerEncodeLoop`) & Stage 3 (`viewerSendLoop`)**: Per-viewer parallel encoder woken immediately by capture or `MsgFrameAck`, feeding a dedicated async socket transmitter (`v.txFrameCh`) at `60 FPS` default (`60 / 30 / 15 FPS` live host selector + `12 ms` viewer frame cadence).
  - **Zero Server-Side Upscaling (`allowUpscale = false`)**: Server stream dimensions are strictly clamped to `min(requestedPreset, hostPhysicalRes)` via multi-core `ScaleRGBAInto` (`1280x720` host requested at `1920x1080` stays `1280x720` on wire; viewer GPU scales locally at zero bandwidth cost), while E2EE remote Host OS display switching remains available for changing actual physical modes.

### 1.5 Bidirectional File Clipboard (`file_clipboard*.go`), Multiplexed VFS (`vfs.go`) & Remote PTY (`shell.go`)

- **Seamless RDP-Like File Copy-Paste (`DesktopFileClipboardSession`)**: Copying files/folders (`Ctrl+C`) on either Viewer or Host advertises a sanitized `MsgClipFilesOffer` manifest (up to `512` items / `4 GiB`, automatically skipping symlinks and special device nodes), streams `128 KiB` chunks over E2EE (`MsgClipFilePullReq` / `MsgClipFilePullResp`) into a `CWE-22`-confined `0700` staging directory while reporting live `FileClipboardProgress` telemetry, and populates native OS file clipboards (`Win32 CF_HDROP`, Linux `wl-copy`/`xclip` `text/uri-list` & `x-special/gnome-copied-files`, macOS `NSPasteboard`).
- **Multiplexed VFS & Remote PTY**: Tunnels full `protocol.VFSSession` browsing/editing and interactive `vtterm` PTY shells (`ConPTY` / `/dev/ptmx`) over the single encrypted `MyDesk` connection without opening extra firewall ports.

### 1.6 Windows UIPI Detection & On-Demand UAC Input Bridge (`uipi_windows.go`, `uac_agent.go`, `input_*.go`)

- **Problem**: Windows Mandatory Integrity Control (**UIPI**) silently drops `SendInput` events from a medium-integrity desktop app whenever a high-integrity Administrator window (`Taskmgr.exe`, `regedit.exe`, `services.msc`) holds foreground focus.
- **Solution**: `DetectForegroundUIPIBlock` inspects the foreground window PID's `TokenIntegrityLevel` (`>= SECURITY_MANDATORY_HIGH_RID 0x3000`) and `SendInput == 0` return counts, sweeps released modifier keys (`ReleaseAllModifierKeys`) so `Ctrl`/`Alt`/`Shift` never stick, alerts the viewer HUD, and—upon 1-click viewer request—launches `myterm.exe --mydesk-uac-agent` via `ShellExecuteExW("runas")` paired over mutual-HMAC + `ChaCha20-Poly1305` loopback `127.0.0.1` IPC to inject mouse/keyboard events seamlessly into Administrator windows.

---

## 2. Standard Graphical Remote Desktops: VNC & RDP (`pkg/remotedesk`)

### 2.1 Shared `DesktopSession` & `DesktopFileClipboardSession` Architecture

`pkg/remotedesk` defines the unified graphical desktop contracts shared by `MyDesk`, `RDP`, and `VNC`, along with `ProtoLogBuffer` structured protocol diagnostics.

### 2.2 Pure-Go RFC 6143 RFB 3.8 VNC Client & Embedded Server

- Supports VNC Authentication (DES challenge), Tight/ZRLE/Hextile/CopyRect/Raw encodings, dynamic `DesktopSize` pseudo-encoding, bidirectional `ServerCutText`/`ClientCutText`, and an optional embedded read-only or interactive VNC server sharing the active workbench or desktop.

### 2.3 Pure-Go MS-RDPBCGR / CredSSP NTLMv2 RDP Client

- **Authentication & Graphics**: Pure-Go X.224 / MCS / TLS / Hybrid CredSSP (NTLMv2) negotiation, bitmap decompression, dynamic display control (`DISP`), and scancode/Unicode input mapping.
- **`[MS-RDPECLIP]` Seamless Virtual File Copy-Paste & `\\tsclient\myterm` Drive Redirection (`[MS-RDPEFS]`)**: Advertises `FileGroupDescriptorW` virtual file lists on `CLIPRDR` and serves on-demand `FileContentsRequest` byte ranges alongside a redirected `\\tsclient\myterm` SMB/RDPDR virtual disk and side-by-side remote PowerShell VT channel.

### v1.49.0 Hardware-Bound Device ID, Vault Settings Persistence & Streaming VFS Progress

- **Deterministic Hardware-Bound 9-Digit Device ID (`pkg/mydesk/device_id*.go`)**: Reads `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` via zero-CGO `advapi32.dll` on Windows, `/etc/machine-id` on Linux, and `IOPlatformUUID` on macOS, hashing via SHA-256 into a canonical fixed `XXX-XXX-XXX` Device ID across restarts.
- **Automatic Vault Persistence (`vault.StoredMyDeskConfig`)**: Persists and restores all MyDesk Host, Listen NIC, Quality/FPS, Zero-Trust permission flags, Multi-Viewer concurrency switch, Shared Root Directory, Public NAT Relay Hub, and Quick-Connect fields across restarts while stripping secrets (`AccessPassword`, `RelayToken`, `HubToken`) in `vault.SanitizePayloadForShare`.
- **Byte-Level VFS Upload & File Clipboard Progress (`pkg/mydesk/upload_progress.go`, `file_clipboard.go`)**: Exposes `UploadLocalFilesWithProgress` and `ClipTransferProgress` so remote desktop HUD and global status-bar progress bars track every 64 KiB E2EE chunk in real time.

### v1.49.0 Hybrid Inter-Frame Temporal Residual Codec, 2D Merged YCbCr 4:2:0 & 3-Stage 60 FPS Pipeline

- **Zero-Drift Inter-Frame Temporal Residual Batching (`tileEncBatchDeltaZstd`)**: Evaluates `64x64` tiles in parallel across CPU cores, computing byte-wise temporal residuals (`currRGB - prevRGB`) on lossless UI/text/partial-motion tiles and packing all dirty UI tiles across the screen into a single consolidated Zstandard (`SpeedFastest`) stream, with automatic Spatial-Sub healing (`tileWasLossy`) whenever a motion block settles.
- **2D Dirty-Rect Merging & Direct Planar `YCbCr 4:2:0` Parallel Multi-Core JPEG (`mergeMotionTiles2D`, `fillYCbCr420FromRGBA`)**: Coalesces contiguous high-motion tiles into 2D horizontal bands (`<= 256px` tall), eliminating 98%+ of duplicate 600-byte per-tile JPEG headers while converting `RGBA` directly into planar `4:2:0` `image.YCbCr` across parallel encoder and decoder workers.
- **3-Stage Decoupled Async Server Pipeline, Zero Host Upscaling & 1.53 MB MUDP Window**: Decouples physical screen capture (4-slot isolated capture ring + 500ms Win32 monitor cache + DWM-friendly `SRCCOPY`), latest-frame atomic slot per-viewer parallel encoding (`allowUpscale = false`), and async encrypted socket transmission (`1280 * 1200B = 1.536 MB` MUDP sliding window + `4 MB` kernel UDP socket buffers) for sustained 60 FPS low-bandwidth streaming.

### v1.49.0 Pure-Go Windows DXGI Desktop Duplication, `CopyRect` Motion Vectors & Out-of-Band Hardware Cursor

- **Zero-CGO Direct3D 11 `DXGI Desktop Duplication` (`pkg/webshare/win_dxgi_windows.go` + `bgra_swar.go`)**: Binds `d3d11.dll` (`D3D11CreateDevice`) and `IDXGIOutput1::DuplicateOutput` via COM vtable `syscall.SyscallN` without C/C++ compilers, releasing the DWM frame immediately after `CopySubresourceRegion` / `CopyResource` onto a `D3D11_USAGE_STAGING` surface so `dwm.exe` and browser VSync never stall. Uses 4x-unrolled 64-bit word SWAR (`swarBGRA2PixelsToOpaqueRGBA`) across multi-core row stripes, returns `Unchanged: true` (`0.0 ms`, `0` PCIe bytes) on `DXGI_ERROR_WAIT_TIMEOUT` or pointer-only updates, recovers automatically from `DXGI_ERROR_ACCESS_LOST`, and falls back instantaneously to Win32 GDI `BitBlt` on multi-adapter `screen:all` or virtualized RDP sessions.
- **Translational Motion-Vector Block Prediction (`tileEncCopyRect = 0x04` in `pkg/mydesk/codec.go`)**: Combines spatial left/top neighbor Motion Vector Predictors (MVP), DXGI `GetFrameMoveRects` hardware hints, and Go runtime `AVX2`/`NEON` `bytes.Index` (`+-160 px` horizontal) + `bytes.Equal` (`+-192 px` vertical) anchor search to coalesce translated screen bands into 17-byte `CopyRect` records (`11.3 KB/frame` at `6.39 ms` on 1080p `TestUFO`, `19.59 KB/frame` on 1080p lossless full-page scroll, `0.0` heap allocations in `ApplyFramePatchInto`).
- **Out-of-Band Hardware Cursor Channel (`MsgCursorPos = 0x0D` & `MsgCursorShape = 0x0E` in `pkg/mydesk/cursor.go`)**: Decodes all three DXGI pointer formats (`MONOCHROME`, `COLOR`, `MASKED_COLOR`) and dual-surface (`black` vs `white`) GDI `HCURSOR` alpha/XOR-I-beam sprites cached by 64-bit FNV-1a `ShapeID`, streaming 13-byte `MsgCursorPos` updates at top priority in `viewerSendLoop` and rendering a dedicated GPU `CursorBitmap` overlay on the viewer (`0` desktop tiles dirtied and `0` 11 MB texture re-uploads on mouse movement).

### v1.49.0 Standardized Protocol Status Codes, IPv4-Safe Device-ID Parsing, `ProtoCaps` Negotiation & Diagnostic UI

- **Canonical `MRDP-*` & `MRLY-*` Status Registry (`pkg/mydesk/status_codes.go`)**: Assigns deterministic status codes to every connection phase and failure mode (`MRDP-100` Transport Dial, `MRDP-101` E2EE Handshake, `MRDP-102` Pending Remote Approval, `MRDP-200` Session Established, `MRDP-400` Bad Target, `MRDP-401` Password Auth Failed, `MRDP-403` Rejected by Operator, `MRDP-404` LAN Device ID Not Found, `MRDP-408` 30s Approval Timeout, `MRDP-409` Single-Viewer Busy, `MRDP-422` Device ID Mismatch, `MRDP-426` Incompatible Port Magic, `MRDP-429` Anti-Brute-Force Rate Limit, `MRDP-502/503/504` Refused/Unreachable/Timeout, and `MRLY-401/404/502/504` Relay Hub diagnostics) while preserving `errors.Is` compatibility via `ProtocolError.Unwrap()`.
- **IPv4-Safe 9-Digit Device ID Validation (`pkg/mydesk/device_id.go` & `crypto.go`)**: `IsNineDigitDeviceID` and `NormalizeDeviceID` strictly reject any token containing `.`, `:`, `/`, `@`, `[`, `]` or matching `net.ParseIP`, ensuring 9-digit IPv4 addresses (such as `172.20.5.150` in `mydesk://:pw@172.20.5.150:21119`) dial directly over UDP/TCP instead of triggering LAN broadcast discovery.
- **Wire Progress `0x10` (`MRDP-102`), 6-Byte Magic Preflight, Sequence-Ordered MUDP `FIN` Flush & `ProtoCaps` Downgrade (`pkg/mydesk/{crypto,server,udp_p2p,codec}.go`)**: Sends immediate `0x10` pending-approval wire notification after password verification, distinguishes explicit operator reject (`0x03`) from 30s timeout (`0x05`), emits `0x02` on per-IP rate limiting, flushes unacknowledged MUDP status bytes with sequence-ordered `udpPktFIN`, reads the 6-byte `MRDP\x00\x01` magic header before the 72-byte preamble so SSH/VNC/HTTP port mismatches return `MRDP-426` immediately, and negotiates `ProtoCaps` (`ProtoCapCopyRect | ProtoCapOOBCursor | ProtoCapStatusV2`) for backward compatibility with older peers.
- **4-Locale Troubleshooting Cards & Auto-Expanded Protocol Console (`pkg/workbench/{i18n_v148,split_workspace,remote_desktop_view,auto_reconnect}.go`)**: Displays live `[MRDP-102]` pending-approval guidance while connecting, renders structured `[CODE]` failure cards with localized causes and troubleshooting steps, auto-opens `LogBarOpen` on connection errors, mirrors `[CODE]` summaries to `MyDeskUI.ErrorText`, extends `mydesk://` connect timeout to `>= 42s`, and prevents auto-reconnect timers from clearing permanent `MRDP-4xx`/`MRLY-4xx` diagnostics.

### v1.49.0 Subnet/IP LAN Discovery, Direct-vs-Relay Auto-Probe & Unclipped Host/HUD Controls

- **CIDR / Range / IP Discovery (`pkg/mydesk/lan_discovery.go`)**: `ParseLANProbeTargetSpec` accepts CIDR blocks up to `/20` (4,096 hosts), IPv4 dash ranges, single `IP` / `IP:Port` targets, or comma-separated lists, combining paced UDP `MYDESK-LAN-1` probes with bounded-concurrency TCP `MRDP` `ServerHello` banner inspection across routed L3 VLANs and VPNs.
- **Direct MRDP Auto-Probe (`pkg/mydesk/client.go`)**: When both `Host` and `DeviceID` are populated on non-21118 ports, `tryProbeDirectMRDPEndpoint` verifies direct `MUDP` or `MRDP` `ServerHello` reachability before falling back to `MRLY` Public Relay dialing.
- **Clean Host & Viewer HUD Layout (`pkg/workbench/mydesk_view.go`, `remote_desktop_view.go`)**: Replaces the redundant host IP bind box with a compact port input next to the NIC selector, moves Codec Quality and Target FPS (`60/45/30/15 FPS`) onto a spacious 2-column row, omits raw IP repetition from active status badges, and localizes Remote Desktop Viewer HUD display options without narrow fixed-width clipping.

### v1.50.0 Pure-Go Windows 3389 Console Handoff, `LocalSystem` Service Supervisor, `Winlogon` Switching & `[MRDP-505/506]` Diagnostics

- **Session Probe & Auto-`tscon` Self-Healing (`pkg/mydesk/win_session_windows.go`, `server.go`, `uac_agent.go`)**: Queries `WTSConnectState` and `WTSClientProtocolType` via `wtsapi32.dll!WTSQuerySessionInformationW`; on `WTSDisconnected` RDP transitions, triggers rate-limited `tscon.exe <SessionID> /dest:console` (directly or via AEAD loopback `UACHelperProxy.HandoffToConsole`) and emits `MRDP-103`.
- **Lock-Thread-Safe Dynamic Input Desktop Switching (`pkg/webshare/win_desktop_switch_windows.go`, `win_gdi_windows.go`, `pkg/mydesk/input_windows.go`)**: Pins capture and `SendInput` OS threads via `runtime.LockOSThread()`, probes `OpenInputDesktop` + `GetUserObjectInformationW(UOI_NAME)`, releases cached DXGI/GDI DCs prior to `SetThreadDesktop` (`Default` <-> `Winlogon`) to avoid `ERROR_BUSY (170)`, and dispatches `sas.dll!SendSAS(0)` for hardware `Ctrl+Alt+Del`.
- **Zero-CGO `LocalSystem` Service Supervisor & Synthetic Diagnostic Frames (`pkg/mydesk/win_service_windows.go`, `diag_frame.go`)**: Implements Win32 SCM `myterm-mydesk-svc` in `Session 0` spawning `--mydesk-session-host` into `WTSGetActiveConsoleSessionId()` via `DuplicateTokenEx` + `SetTokenInformation(TokenSessionId)` + `CreateProcessAsUserW`, while synthesizing cached `1280x720` `[MRDP-505]` / `[MRDP-506]` RGBA frames and 1-click Viewer recovery actions whenever user-mode capture lacks an active desktop surface.

### Full-Platform Independent Background Service (`Background` Host)

- **Decoupled Service Runtime, Control Plane & 4-Platform Acceptance Specification**: See [`docs/MYDESK_INDEPENDENT_SERVICE_ARCHITECTURE.md`](../MYDESK_INDEPENDENT_SERVICE_ARCHITECTURE.md) for the complete `wb.BackgroundServiceModule` / `wb.ServiceRuntime` architecture, 6-phase state machine (`stopped`, `starting`, `authorizing`, `running`, `blocked`, `stopping`, `failed`), 4-dimension health telemetry (`capture`, `input`, `approval`, `relay`), authenticated local IPC control plane, Single-Writer Vault coordination, Windows DPAPI secret sealing, macOS `Aqua` `ActivationPolicyAccessory` & `LaunchAgent` execution, Linux X11 `systemd --user` session binding, and Linux Wayland (GNOME & KDE Plasma) `RemoteDesktop` portal security guarantees.
