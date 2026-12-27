# myterm v2.2.0 User Manual

> **Updated Modular Documentation (`v2.3.5`)**: Browse the split, bilingual documentation hub in [English](./en/README.md) or [简体中文](./zh-CN/README.md) (including Remote Host Topology, Floating Main Tabs, WireGuard Mesh, and Least-Privilege Security Matrix).


Complete feature-by-feature operational guide for `myterm` (`v2.2.0`) — a 100% pure-Go, zero-CGO (`CGO_ENABLED=0`), single-binary multi-protocol terminal, zero-trust E2EE remote desktop suite (`MyDesk`), multi-vendor S3 object storage browser, live packet dissector, and cross-platform systems engineering workbench.

![Main 5-Zone Workbench Overview](images/manual/01_workbench_overview.png)

## Table of Contents

1. [Getting Started & Command-Line Flags](#1-getting-started--command-line-flags)
2. [Five-Zone Dockable Workbench & Narrow-Sidebar Ergonomics](#2-five-zone-dockable-workbench--narrow-sidebar-ergonomics)
3. [Creating & Managing Multi-Protocol Sessions](#3-creating--managing-multi-protocol-sessions)
4. [Virtual Terminal (`vtterm`), Drag-and-Drop Upload & Productivity Tools](#4-virtual-terminal-vtterm-drag-and-drop-upload--productivity-tools)
5. [Unified Local & Remote File Manager (`Filer`) and S3 Object Storage](#5-unified-local--remote-file-manager-filer-and-s3-object-storage)
6. [OS-Aware Quick Commands (`QuickBar`), Playbooks & Cluster Batch Runner](#6-os-aware-quick-commands-quickbar-playbooks--cluster-batch-runner)
7. [MyDesk Zero-Trust E2EE Remote Desktop, LAN Discovery, File Clipboard & Windows UIPI](#7-mydesk-zero-trust-e2ee-remote-desktop-lan-discovery-file-clipboard--windows-uipi)
8. [RDP & VNC Graphical Remote Desktops](#8-rdp--vnc-graphical-remote-desktops)
9. [Host Telemetry Monitor, Categorized NIC Tree & Physical Port LED Identification](#9-host-telemetry-monitor-categorized-nic-tree--physical-port-led-identification)
10. [Remote & Local Process and Listening Port Manager](#10-remote--local-process-and-listening-port-manager)
11. [Containers, VMs, System Services, Scheduled Tasks & Windows UAC Elevation](#11-containers-vms-system-services-scheduled-tasks--windows-uac-elevation)
12. [Visual Property & Log Tree Workbench (`Inspector`)](#12-visual-property--log-tree-workbench-inspector)
13. [Live Network Packet Capture & Multi-Layer Protocol Dissector (`PCAP Analyzer`)](#13-live-network-packet-capture--multi-layer-protocol-dissector-pcap-analyzer)
14. [Hardware Serial & Network Bus Hex Frame Analyzer and Single-Packet Replay](#14-hardware-serial--network-bus-hex-frame-analyzer-and-single-packet-replay)
15. [Multi-Hop Tunnels, Cloudflare Penetration & Temporary Web Screen/File Sharing](#15-multi-hop-tunnels-cloudflare-penetration--temporary-web-screenfile-sharing)
16. [Global Settings, Argon2id Vault Protection & Active-Connection System Tray Guard](#16-global-settings-argon2id-vault-protection--active-connection-system-tray-guard)
17. [Keyboard Shortcuts & Protocol URI Quick Reference](#17-keyboard-shortcuts--protocol-uri-quick-reference)

---

## 1. Getting Started & Command-Line Flags

`myterm` compiles and ships as a single self-contained native executable with zero external dynamic library dependencies (`CGO_ENABLED=0`) on Linux (`amd64`, `arm64`), Windows (`amd64`, `arm64`), and macOS (`amd64`, `arm64`).

### Launching the Graphical Workbench

Run the binary directly to launch the GPU-rendered workbench:

```bash
./myterm
```

On Windows, `myterm.exe` is compiled as a native GUI subsystem binary (`-H=windowsgui`) and runs all background telemetry collectors via pure-Go Win32 APIs or `CREATE_NO_WINDOW` hidden descriptors so zero console windows flash on screen.

### Headless & Utility CLI Modes

- `./myterm --version`: Print version (`v2.2.0`), target architecture, Go toolchain, author metadata, and `MIT NO Anthropic` license summary.
- `./myterm --mydesk-relay 0.0.0.0:21118 [--mydesk-relay-token <secret>]`: Run a standalone headless zero-trust `MyDesk` Public NAT Relay & UDP P2P STUN Rendezvous Hub on a Linux/Windows/macOS server or VPS (the relay never sees plaintext frames or passwords).

---

## 2. Five-Zone Dockable Workbench & Narrow-Sidebar Ergonomics

### Five Dockable Zones + Floating Sub-Windows

The workspace is organized into five resizable zones around the center multi-tab split canvas:

- **Left Top & Left Bottom**: Defaults to **Explorer** / **Filer** (top) and **QuickBar** (bottom).
- **Center Multi-Pane Split Canvas**: Holds interactive VT terminals, `MyDesk` / `RDP` / `VNC` remote desktops, 2-pane S3 object browsers, `Log & Tree` visual inspectors, `PCAP` packet dissectors, and `Hex` bus analyzers. Any two or more tabs can be split horizontally or vertically.
- **Right Top & Right Bottom**: Defaults to **Host Info** / **Outline** (top) and **Containers & VMs** / **Tunnels** (bottom).
- **Bottom Status Bar**: Quick launchers for **Panels**, **Notes**, **Processes**, **Inline History Hints**, **Tmux**, **Rsync**, **PCAP**, **Direct/Broadcast Mode**, **UI Zoom**, **Language**, **Theme**, and **Vault Lock**.

To relocate or float any tool panel:

1. Click the **Panel Layout (`#` grid)** icon on the top-right corner of any panel header (or **Panels** on the bottom-left status bar).
2. Move the panel to **Left Top**, **Left Bottom**, **Right Top**, **Right Bottom**, **Bottom Dock**, **Pop Out as Floating Sub-Window**, or **Hide**.
3. Save custom panel arrangements under **Profiles** in the top-right window header.

### Responsive Narrow-Sidebar Adaptation (`< 252px`)

When you drag a sidebar narrow (down to `180px - 200px`) to maximize terminal or remote desktop space, toolbars adapt automatically so icons and chips never clip or overlap:

- **Filer Overflow Menu (`...`)**: Keeps the four primary file actions (**Upload**, **Download**, **New Folder**, **Delete**) visible and folds secondary actions (**Transfer Queue**, **Deep Search & Hash**, **Toggle Dotfiles**, **Sync Terminal Directory**, **External Editor**) into the `...` (**More Tools**) popover button.
- **Wrapped Navigation & OS Filter Pills**: Quick directory bookmarks (**Home**, **Desktop**, **Downloads**, **Root**) and **QuickBar** OS filter pills wrap cleanly across rows within the narrow boundary.

![Narrow 192px Sidebar Responsive Layout](images/manual/03_narrow_sidebar_responsive.png)

---

## 3. Creating & Managing Multi-Protocol Sessions

`myterm` supports three fast ways to open sessions across 15+ protocols:

### A. One-Line Smart Quick-Connect Bar

Paste or type a connection string directly into the top search/omnibox inside the **Explorer** panel and press `Enter`:

- Standard SSH shorthand: `ops@10.24.8.15` or `root@192.168.1.10:2222`
- Full OpenSSH CLI command paste: `ssh -p 2222 ubuntu@example.com -i ~/.ssh/id_ed25519 -J bastion@1.2.3.4`
- SFTP directory mount: `sftp://ops@10.24.8.15/var/www`
- Graphical desktops: `mydesk://415-829-603`, `mydesk://192.168.10.42:21119`, `rdp://Administrator@10.0.0.50`, `vnc://10.0.0.60:5901`
- Raw buses & serial ports: `serial:///dev/ttyUSB0?baud=115200`, `udp://10.24.8.15:2405`, `tcp://127.0.0.1:9000`

### B. Graphical New Multi-Protocol Session Wizard (`Ctrl+N`)

Click `+` in the **Explorer** header (or press `Ctrl+N`) to open the categorized connection builder:

1. Choose a category at the top: **Remote Shell** (`SSH`, `Local Shell`, `Serial`, `Telnet`), **Desktop** (`MyDesk`, `RDP`, `VNC`), **File Transfer** (`SFTP`, `FTP / FTPS`, `S3 Object Storage`, `TFTP`), or **Raw Packet** (`TCP`, `UDP`, `WebSocket`, `Unix Socket`).
2. Configure host, port, credentials, authentication method (`Auto Agent + Key + Password`, private key file, Vault SSH Agent key, or interactive MFA/OTP), and optional `ProxyJump` / SOCKS5 proxy hop under **Proxy & TLS**.
3. For **Serial (UART / COM)** connections, choose either **Local Workstation** or any saved **Remote SSH Host** — `myterm` enumerates physical and USB-UART adapters remotely on both Linux (`/dev/ttyUSB*`, `/dev/ttyACM*`, `/sys/class/tty`) and Windows SSH hosts (`COM1..COM999` via PnP device metadata) and bridges raw binary UART traffic directly into your local terminal or Hex analyzer.
4. Enable **Save to Explorer Vault** to organize bookmarks into nested folders with custom color badges, then click **Connect Session**.

![New Multi-Protocol Session Wizard](images/manual/02_new_connection_wizard.png)

### C. Importing `~/.ssh/config` & Vault SSH Agent

- Click the **Import SSH Config** icon in the **Explorer** header to import hosts, ports, users, `IdentityFile`, and `ProxyJump` definitions from `~/.ssh/config`.
- Open **Tools -> SSH Key & Agent Manager** to generate or import Ed25519/RSA keys into the encrypted Vault and expose an in-memory `SSH_AUTH_SOCK` agent to both remote sessions and local shells.

### D. Unified Folder Protocol Sub-Categories, Dashed Tree Guide Rails (`| ->`) & Folder Focus Drill-Down (`v1.52.0`)

- **Selectable Protocol Sub-Categories Inside Any Folder (or Flat Mode)**:
  - Both Root and every user folder (such as `Company`) share the same unified hierarchy: inside **New Folder** or right-click -> **Folder Settings & Protocol Categories...**, choose **Group by Protocol Categories** (selecting all protocols for automatic classification or picking specific branches such as `Remote Shell` and `Graphical Desktop`) or choose **No Protocol Categories (Flat List)** (also toggleable in 1 click via right-click -> **Group Items by Protocol Category**).
- **Dashed Parent-Child Tree Guide Rails (`| ->`) Across Tree Views**:
  - **Explorer**, **QuickBar**, **Inspector**, and **Host Info** network trees draw dashed vertical trunk rails and horizontal directional branch arrows (`| ->`) linking every nested child row to its parent folder or protocol category. Whenever a view has no active nesting (`relDepth == 0`, such as top-level items or flat items inside a drilled-in leaf directory), zero connector lines are drawn.
- **Clean Double-Click Folder & Item Entry (Breadcrumb Focus View)**:
  - Folder and protocol category headers stay uncluttered without inline `Enter` buttons: single-click any folder or protocol category header to expand or collapse it inline, and **double-click** any folder or protocol category row (or right-click -> **Open Folder View**) in **Explorer** or **QuickBar** to drill exclusively into that directory's contents under a `[<- Up]  Root > Folder > Category` breadcrumb bar. Double-clicking a saved connection opens its session tab immediately.

![Unified Folder Protocol Sub-Categories, Dashed Tree Guide Rails & Double-Click Drill-Down](images/manual/15_unified_folder_proto_tree_rails_and_drilldown.png)

### E. Multi-Select Drag-and-Drop & Batch Operations (`v1.53.0`)

- **Flexible Multi-Selection Across Explorer, QuickBar & Filer**:
  - Select multiple connections, quick commands, or folders using per-row checkboxes, `Ctrl/Cmd + Click`, `Shift + Click` range extension, or the toolbar **Select** mode toggle pill (where plain clicks accumulate selections without opening sessions or dispatching commands).
- **Contiguous Multi-Item Seam Drag-and-Drop**:
  - Dragging any selected row lifts all selected items/folders together (`+N` floating count pill and multi-row dashed dim veil). Dropping onto an inter-item seam (`1 - 2`) inserts the entire selection contiguously in visual order; dropping onto a folder header, protocol sub-category, Root Drop Bar, or breadcrumb segment relocates all selected items and folders in a single operation. In **Filer**, dragging multi-selected files and folders onto any subdirectory row (or `..`) moves them directly into that directory.
- **Inline Batch Action Toolbars & Multi-Select Context Menus**:
  - Whenever multiple items are selected (or checkbox / **Select** mode is active), an inline Batch Action Bar and right-click context menu expose `All` / `Invert` / `Clear` alongside **Open All**, **Move To Folder / Root**, **Copy URI**, and two-step safe **Delete** in **Explorer**, plus **Run All**, **Paste**, **Pin / Unpin**, **Move To**, **Export JSON**, and two-step safe **Delete** in **QuickBar**.

![Multi-Select Seam Drag-and-Drop & Inline Batch Action Toolbars](images/manual/16_multiselect_drag_and_batch_ops.png)

### F. Official `cloudflared tunnel run --token` & Zero-Trust Account Studio (`v2.2.0`)

- **Tab 1 Default — Official Zero-Trust Connector Token (`Toolkit -> Cloudflare Penetration Tunnel -> Token Run`)**:
  - Paste the entire official command copied from Cloudflare Zero Trust (`cloudflared tunnel run --token eyJhIjoi...`, `sudo cloudflared service install eyJhIjoi...`, `docker run ... --token=...`, or raw `eyJ...`) directly or click **Paste**; `myterm` decodes the embedded `{AccountTag, TunnelID}` JSON payload offline in 0 ms, verifies the token badge immediately, and executes `cloudflared` with `TUNNEL_TOKEN` isolated in process environment variables (never exposed in OS CLI `argv`, and requiring zero hosted DNS zones or legacy `cert.pem` OAuth).
  - **Saved Multi-Token Profiles & Concurrent Auto-Start**: Save multiple account tunnels (e.g., home NAS, lab bastion, office intranet), run several `--token` tunnels simultaneously, toggle **Auto** to launch selected tunnels automatically on startup, and inspect live remote public hostnames pushed from Cloudflare Zero Trust.
  - **Zero-OAuth Local Multi-Rule Ingress Override**: Check **Local Multi-Rule Ingress Override** on the `Token Run` tab to synthesize `<TunnelID>.json` (`0600`) and `<TunnelID>.yml` directly from `--token` alone — routing local `MyDesk :21119`, `SSH :22`, `RDP :3389`, and `Web :8080` services locally without needing `cert.pem`.
- **Cloud API Management (`Cloud API` Tab) & Client-Side Access SSO (`Access` Tab)**:
  - Enter a **Cloudflare API Token** (`Cloudflare Tunnel:Edit` + `DNS:Edit`) on the `Cloud API` tab to create/delete Named Tunnels remotely, upsert proxied custom-domain `CNAME` records, bind Zero-Trust WARP private CIDRs (e.g. `172.20.0.0/16`), and push remote Ingress rules via Pure-Go REST API v4 (with legacy `cert.pem` CLI authorization explicitly labeled for accounts hosting an active DNS zone).
  - On the `Access` tab, click **Account SSO Login** to acquire a `cf-access-token` JWT and stream `ssh`, `sftp`, `rdp`, `vnc`, `mydesk`, or raw `tcp` sessions through `myterm`'s 100% Pure-Go WebSocket bridge with **Edge IPv4/IPv6** and **Post-Quantum (`--post-quantum`)** transport support.

![Cloudflare Quick Penetration Tunnel & Downloaded cloudflared Update/Delete Lifecycle](images/manual/17_cloudflare_account_named_tunnel_studio.png)

---

## 4. Virtual Terminal (`vtterm`), Drag-and-Drop Upload & Productivity Tools

The center terminal runs an in-house pure-Go VT100/VT220/VT520/xterm-256color/24-bit TrueColor engine (`pkg/vtterm`) with Kitty graphics, `OSC 7` working-directory tracking, `OSC 8` clickable URLs, `OSC 52` clipboard control (sanitized against escape injection), and `OSC 133` semantic command blocks.

### Key Terminal Operations

- **Drag-and-Drop File & Clipboard Screenshot Auto-Upload**:
  - Drag one or more local files onto an open SSH terminal, or take a screenshot to your OS clipboard and press paste inside the terminal.
  - `myterm` streams the file over multiplexed SFTP into the tracked working directory (or `/tmp` on POSIX targets / `%TEMP%` on Windows OpenSSH targets) and inserts an injection-safe shell-quoted path (`'...'` on POSIX; single-quoted PowerShell literal `'C:\Users\...\image.png'` on Windows) directly onto your prompt.
- **Inline History Ghost Hints**: Toggle **Hints: On** on the bottom status bar to see fish-style dimmed autocomplete suggestions from your command history; press `Right Arrow` to accept.
- **Command Outline & Semantic Blocks**: Open the **Outline** panel to jump directly to earlier prompts and timestamps, or copy the clean stdout of a specific command block without prompt noise.
- **Split Panes & Synchronized Broadcast Input**:
  - Click the split icon on the right of the tab bar (or right-click any tab -> **Split Right / Split Down**) to view multiple servers side by side.
  - Toggle **Sync: On** on the bottom status bar to broadcast keystrokes simultaneously to all active terminal panes.
- **Session Notes & Asciicast `.cast` Recording**:
  - Click **Notes** on the bottom status bar to keep per-host Markdown operational notes stored inside your vault.
  - Use **Session -> Record Terminal (.cast)** to record timing-accurate Asciicast v2 sessions and replay them later in the built-in GPU player with speed controls and cursor auto-follow.
- **OS-Gated Tmux & Rsync / SFTP Delta Sync**:
  - Click **Tmux** on the bottom status bar to inspect, attach, split, or create remote `tmux` windows graphically (automatically hidden/gated on pure Windows targets, with a 1-click **Open WSL Shell** helper when WSL is present).
  - Click **Rsync** to run incremental directory synchronization; if `rsync` is missing on a Windows workstation or remote target, click the built-in **Switch to SFTP Incremental Sync** action to synchronize directories natively in pure Go.

---

## 5. Unified Local & Remote File Manager (`Filer`) and S3 Object Storage

### Using the Sidebar `Filer`

Whenever you focus an `SSH`, `SFTP`, `FTP/FTPS`, `S3`, or file-enabled `MyDesk` tab, the **Filer** panel automatically mounts that session's remote virtual filesystem (click the green protocol pill at the top-left of **Filer** anytime to toggle between **REMOTE** and **LOCAL** disk view).

1. **Click-to-Sort Column Headers**: Click **Name**, **Size**, or **Modified** headers to sort ascending or descending (`..` stays pinned at top and folders group cleanly above files).
2. **Universal Real-Time File Transfer Progress Bars**: Every file transfer across `myterm` displays a live byte-level progress bar (`percentage · transferred / total · throughput/s`) both inline inside the active workspace (Filer Queue, Directory Sync & `.tar.gz` Archive modal, Two-Pane S3 Object Storage Workbench, Terminal Drag-and-Drop / Clipboard PNG Upload, Serial/SSH `ZMODEM` & `X/YMODEM`, and `MyDesk` E2EE VFS Upload & Bidirectional File Clipboard) and in the clickable **Global Bottom Status Bar** indicator (held briefly at `100%` on completion so fast LAN transfers provide clear visual confirmation). Click **Transfer Queue** (or `... -> Transfer Queue` in narrow mode, or the bottom status-bar progress pill) anytime to inspect, pause/cancel, or retry tasks. All downloads enforce strict CWE-22 filename, symlink, and reserved-device confinement.
3. **Live External & Built-In File Editing**: Double-click or right-click -> **Edit File** on a remote configuration file to edit it in the built-in syntax editor or your configured external editor; every save automatically uploads changes back to the remote server.
4. **Safe Terminal Directory Jump**: Click **Sync Terminal to Current Filer Folder** (`...` menu in narrow mode) to jump the active terminal to the currently browsed folder using control-character-filtered, dash-safe `cd` / `Set-Location -LiteralPath` commands. Context menus automatically hide unsupported POSIX `chmod` actions on Windows, S3, and MyDesk VFS mounts.

5. **Multi-Select Files & Folders, Cross-FS Clipboard, Pure-Go `.zip` Archives & `SHA-256` Properties (`v1.50.0`)**:
   - **Per-Row Checkboxes & Drag-Select**: Click checkboxes directly on any combination of folders and files (or use `Ctrl/Cmd+Click`, `Shift+Click`, or drag-selection) to open the **Batch Selection Bar** (**Batch Download**, **Pack `.zip`**, **Copy**, **Cut**, **Invert**, **Clear**). The built-in **Visual File Picker** also supports multi-selecting mixed local files and folders in a single batch upload dialog.
   - **Cross-Filesystem Clipboard (`Copy` / `Cut` / `Paste` / `Duplicate`)**: Copy or cut files and folders in **Local** view, toggle Filer to any **Remote VFS** (`MyDesk`, `SFTP`, `S3`, `FTP`, `WebDAV`), and click **Paste Here** (or vice versa) to transfer entire directory trees recursively.
   - **Pure-Go Cross-Platform `.zip` Pack & Extract**: Pack any multi-selection of remote or local files and folders into a standard deflated `.zip` archive, or extract `.zip` archives on Windows, MyDesk VFS, SFTP, S3, FTP, and WebDAV without requiring remote `tar` binaries (protected by strict Zip-Slip path traversal validation).
   - **Safe Delete Guard, New Empty File, Back/Forward History & `SHA-256` Checksums**: Clicking **Delete** arms an inline confirmation bar to prevent accidental `RemoveAll`; click `+ File` (or right-click -> **New Empty File**) to create and immediately open new config/script files; use `Back` / `Forward` arrows in the path bar to step across visited folders; and open **Properties & Checksum (`SHA-256`)** to compute streaming `SHA-256` / `MD5` digests or recursive directory byte sizes and file counts.

![Protocol Visual Distinction Icons & Multi-Select File/Folder Manager](images/manual/12_explorer_protocol_icons_and_filer_multiselect.png)

### Two-Pane Multi-Vendor S3 Object Storage Workbench

Select **File Transfer -> S3 Object Storage** in the New Connection dialog to connect to **AWS S3**, **Cloudflare R2**, **Alibaba Cloud OSS**, **Tencent Cloud COS**, **Google Cloud Storage (S3 HMAC)**, **DigitalOcean Spaces**, **Hetzner**, **Backblaze B2**, **Wasabi**, or **MinIO / Ceph RGW**:

- Supports bucket-scoped tokens (gracefully pinning a target bucket when `ListBuckets` returns `403`), recursive drag-and-drop folder uploads/downloads preserving nested prefixes, inline object preview/editing, and 1-click **Generate Presigned URL** (`GET` download or `PUT` upload with `15m` to `7d` expiry).

---

## 6. OS-Aware Quick Commands (`QuickBar`), Playbooks & Cluster Batch Runner

### Using `QuickBar`

The **QuickBar** panel provides 130+ curated operational & security inspection commands across Linux, Windows PowerShell (including `PEASS-ng` privilege/audit checks), macOS, Docker/Kubernetes, and Embedded Linux:

1. **Automatic Target-OS Filtering**: The first filter pill dynamically tracks the active tab's detected OS (`LNX`, `WIN`, or `MAC`), hiding incompatible OS commands so you never accidentally dispatch a Linux `systemd` snippet into a Windows PowerShell session. Click `ALL`, `Linux`, `PowerShell`, `macOS`, or `Embedded` anytime to browse specific sets.
2. **Slash Triggers & Search**: Type `/sysinfo`, `/topcpu`, `/ps-listen`, or keywords into the filter bar to locate snippets instantly. Click a card to run (or preview safely when cross-OS safety gating triggers).
3. **Bilingual Toggle, Sorting & Custom Snippets**:
   - Click `ZH/EN` to switch between pure-language titles and bilingual labels.
   - **Natural Numeric & Target-OS Folder Sorting**: Numbered engineering categories sort in true natural numeric order (`01 < 02 < ... < 11 < 12 < 14`), automatically pinning Windows PowerShell folders (`11`) to the top in `WIN` / `PowerShell` mode while letting you click any folder header (including `11`) to collapse or expand freely at any time.
   - **Zero-Gap Seam Drag-and-Drop (`1 - 2`) & Live Insertion Bar across `Explorer` and `QuickBar` (`v1.51.0`)**:
     - Drag any connection, quick command, or folder directly into the visual seam between two rows (for example, dragging item `3` between `1` and `2`, onto the lower half of `1`, or onto the upper half of `2`): both **Explorer** and **QuickBar** use zero-gap seam slots (`0.0 px` dead zone) and render a glowing horizontal seam insertion bar (`o----------------*`) right inside the gap between `1` and `2`, while displaying a compact offset floating drag pill clear of the pointer so tall cards never block the seam line.
     - Drag any folder onto the **top 28%** or **bottom 28%** of another folder row to insert it as a sibling **before** or **after** that folder (preserving custom folder order without snapping back alphabetically), or onto the **middle 44%** (highlighted with an accent border) to nest it inside that folder.
     - Drag any snippet onto the top **Root / Ungrouped** drop bar (or right-click -> **Move to Root (Ungrouped)**) to move it out of its folder directly to Root. Dropping into a seam while sorted by Name or Trigger automatically freezes the visible order into **Custom** mode and matches the neighbor's `Pinned` tier so the item stays permanently in that exact slot.
     - Click the **Sort** icon (`up/down arrows`) to sort by **Custom / Pinned**, **Name A-Z**, **Name Z-A**, or **Slash Trigger** (or **Reset Folder Sort Order** after manual folder reordering); right-click any connection, snippet, or folder for **Move Up / Move Down** and **Promote Folder to Top Level**.

![Zero-Gap Seam Drag-and-Drop Insertion Indicator in Explorer & QuickBar](images/manual/14_seam_drag_drop_explorer_and_quickbar.png)
   - Click **Import / Export** to share JSON snippet libraries across machines.

### Playbook Studio & Parallel Cluster Batch Runner

- **Tools -> Playbook Studio**: Build repeatable multi-step automation pipelines combining remote command execution (`exec`), SFTP file upload/download, TCP port readiness checks (`wait_tcp`), and delays across hosts.
- **Tools -> Cluster Batch Runner**: Execute an ad-hoc command or inspection script concurrently across `1..32` selected SSH servers, automatically highlighting exit-code outliers and comparing host outputs in a side-by-side Myers diff view.

---

## 7. MyDesk Zero-Trust E2EE Remote Desktop, LAN Discovery, File Clipboard & Windows UIPI

`MyDesk` (`mydesk://`) is `myterm`'s built-in pure-Go end-to-end encrypted (`X25519` ECDH + `HKDF-SHA256` + `ChaCha20-Poly1305`) remote desktop protocol with 3-tier transport negotiation (**Direct LAN UDP -> Simultaneous P2P NAT Hole Punching -> Zero-Trust TCP Relay Fallback**).

### 7.1 Hosting a Zero-Trust MyDesk Server & Selecting a Listen NIC

Open **Tunnels -> Remote Control** in the right sidebar:

1. **Hardware-Bound Fixed 9-Digit Device ID & Persistent Settings**: Your 9-digit `MyDesk` Device ID (`XXX-XXX-XXX`) is deterministically derived from your machine's hardware UUID (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` on Windows, `/etc/machine-id` on Linux, `IOPlatformUUID` on macOS) so it remains permanently bound to your workstation across restarts (click **Hardware ID** anytime if you ever wish to restore the machine-bound ID). All `MyDesk` Host, Listen NIC, Quality/FPS, Permission checkboxes, Multi-Viewer concurrency toggle, Shared Root Directory, Public Relay Hub, and Quick-Connect settings automatically persist in your encrypted Vault across application restarts.
2. **Select Listen Network Interface**: Choose a specific local NIC IPv4 address (for example, a dedicated lab/management VLAN interface `192.168.10.15`) or `0.0.0.0 (All Interfaces)` from the **Listen Network Interface** dropdown. Both the encrypted desktop listener and the LAN UDP discovery responder bind strictly to your chosen interface.
3. **Zero-Trust Untrusted-by-Default Posture**: To prevent unauthorized command or file injection from untrusted peers, new hosts default to:
   - **Require Local Approval on Connect**: `ON` (mandatory interactive prompt before any frame or input channel opens).
   - **Allow multiple simultaneous remote connections**: `OFF` by default (exclusive single-viewer mode rejects second concurrent sessions cleanly with `ErrHostBusySingleSession`; check this box anytime to allow multiple simultaneous viewers).
   - **Allow remote mouse, keyboard & clipboard control**: `OFF` by default until explicitly enabled or granted per viewer.
   - **Allow E2EE File Transfer (VFS)**: `OFF` by default. Once explicitly enabled or approved via **Allow Control + Files**, leaving the VFS root path empty exposes your authorized User Home (`Desktop`, `Downloads`) and all logical drives (`/C:`, `/D:`, ... on Windows), or click **Sandbox** / select any folder to jail VFS and remote shells strictly inside a custom directory.
   - **Allow E2EE Remote Terminal**: `OFF` by default (starts inside your User Home directory when enabled, or inside the configured sandbox folder when set).
4. **Top-Pinned Four-Level Incoming Connection Approval**: When a remote peer authenticates and requests access, an amber approval banner pins immediately to the **very top** of the MyDesk card (no scrolling required). Choose the exact capability tier for that viewer:
   - **View Only (Safe Default)** — screen stream only; zero keyboard, mouse, clipboard, file, or shell rights.
   - **Allow Mouse & Keyboard** — interactive desktop control only; file system and remote shell remain blocked.
   - **Allow Control + Sandboxed Files** — interactive control plus E2EE file clipboard and sandboxed VFS access.
   - **Reject** — disconnect immediately.

![MyDesk Zero-Trust Host, Listen NIC Binding & Top-Pinned 4-Way Approval](images/manual/04_mydesk_zerotrust_lan_host.png)

### 7.2 LAN UDP Broadcast Service Discovery & Automatic Device-ID Probing

- **1-Click LAN Scan**: Under **LAN Device Discovery (UDP Broadcast)** at the bottom of the MyDesk card, click **Scan LAN**. `myterm` broadcasts a rate-limited `MYDESK-LAN-1` UDP probe across local subnet broadcast addresses and lists all discovered hosts (`DeviceID · Hostname · OS · IP:Port · RTT`) with a 1-click **Connect** button.
- **Automatic LAN Probe When Connecting by 9-Digit Device ID**: Even if you type a 9-digit Device ID (such as `415-829-603`) directly into **Control Remote myterm Device** and click **Connect**, `myterm` automatically sends a fast LAN UDP broadcast probe for that exact Device ID first. If the peer exists on your local network, `myterm` connects directly over sub-millisecond LAN UDP/TCP without requiring any relay server configuration; otherwise it seamlessly falls back to your configured Public NAT Relay Hub.

### 7.3 Using the Collapsible Two-Zone Viewer Toolbar

Once connected to a remote `MyDesk` host, the viewer header is cleanly divided into two dedicated zones:

- **Zone 1 — Read-Only Status & Telemetry Strip (Top Row)**: Displays live connection state, active transport (`[LAN UDP]`, `[UDP P2P]`, or `[TCP RELAY]`), stream resolution, `RTT / FPS / Bitrate`, `[Interactive]` vs `[View-Only]` mode, `File Clipboard Synced` status, and elevated UAC input status. Click **Collapse ^** on the far right to fold away all action buttons into a slim `25px` status strip; click **Expand v** anytime to restore the toolbar.
- **Zone 2 — Categorized Action Toolbar (Second Row)**:
  - **Display & Resolution**: Switch between **Fit Window** and **1:1 Pixels**, select remote monitors (`screen:primary`, `screen:0`, ...), open the **Res:** menu to downscale live stream bandwidth (`Native`, `Fit`, `4K` down to `1024x768` with exact mouse coordinate remapping) or switch the **Remote Host Physical Display Resolution** (`ChangeDisplaySettingsExW` on Windows / `xrandr` on Linux X11), adjust codec quality (`auto`, `lossless`, `balanced`, `low_bandwidth`), or enter **Fullscreen** (`Ctrl+Alt+Enter`).
  - **Files & Clipboard**: Click **Remote Files** to mount the remote E2EE sandbox folder in **Filer**, **Copy Files to Remote** to stage local files onto the remote OS clipboard, **Upload Files** for direct VFS transfer, or **Push Clipboard** for manual text sync.
  - **Remote Shell & System Keys**: Open an E2EE multiplexed remote PTY terminal tab or side-by-side split (**Remote Shell v**), or send special OS key combinations (**System Keys v**: `Ctrl+Alt+Del`, `Task Manager (Ctrl+Shift+Esc)`, `Win / Super`, `Alt+Tab`, **Reset Stuck Modifiers**, and **Request Remote UAC Elevation**).
  - **Session Controls**: Request an immediate lossless **Keyframe**, toggle **View-Only**, save a **PNG** screenshot, inspect **Protocol Log**, or **Reconnect**.

![MyDesk Two-Zone Collapsible Viewer HUD & Windows UIPI Elevation Banner](images/manual/05_mydesk_viewer_twozone_hud.png)

### 7.4 Seamless RDP-Like Bidirectional File & Folder Copy-Paste

When file access is permitted on a `MyDesk` session (`AllowFiles`):

- **Local -> Remote (`Ctrl+C` then `Ctrl+V`)**: Copy one or more files or folders in your local Windows Explorer, macOS Finder, or Linux file manager (`Ctrl+C` / `Cmd+C`). Focus the remote `MyDesk` desktop window and press `Ctrl+V` (or right-click -> **Paste** inside a remote folder). `myterm` automatically advertises the file list (`MsgClipFilesOffer`), streams file chunks over E2EE (`MsgClipFilePullReq` / `MsgClipFilePullResp`), materializes them in a clean staging folder, and populates native Windows `CF_HDROP`, Linux `text/uri-list` / `x-special/gnome-copied-files`, or macOS `NSPasteboard` file references. You can also drag local files directly onto the `MyDesk` canvas or click **Copy Files to Remote**.
- **Remote -> Local (`Ctrl+C` then `Ctrl+V`)**: Copy files or folders inside the remote OS desktop (`Ctrl+C`); `myterm`'s host clipboard watcher automatically pushes them over E2EE to your local workstation staging directory and places native file objects onto your local OS clipboard so you can press `Ctrl+V` straight into any local folder.

### 7.5 Controlling Windows Task Manager & Administrator Windows (UIPI Remediation)

On Windows, User Interface Privilege Isolation (**UIPI**) blocks a normal medium-integrity desktop process from injecting mouse clicks or keystrokes into high-integrity Administrator windows such as **Task Manager (`Taskmgr.exe`)**, **Services (`services.msc`)**, **Registry Editor (`regedit.exe`)**, or elevated installers.

`myterm` solves this automatically without restarting the application or dropping your remote session:

1. **Automatic Foreground UIPI Detection**: When an elevated window becomes active on the Windows host (`TokenIntegrityLevel >= SECURITY_MANDATORY_HIGH_RID` or `SendInput == 0`), the viewer displays an amber alert bar directly beneath the toolbar: *"Remote foreground window (Task Manager) runs as Administrator (Windows UIPI)..."*
2. **1-Click On-Demand UAC Input Bridge**: Click **Elevate Remote Input (UAC)** on the alert banner (or **System Keys -> Request Remote UAC Elevation**). The remote Windows host invokes `ShellExecuteExW("runas")` to spawn a minimal high-integrity input helper (`myterm.exe --mydesk-uac-agent`) paired over mutual-HMAC + `ChaCha20-Poly1305` loopback IPC. Once approved on the remote UAC prompt, mouse and keyboard control works seamlessly inside Task Manager and all Administrator windows.
3. **Anti-Stuck Modifier Sweep**: Whenever UIPI blocks focus transitions, `myterm` automatically sweeps released `Ctrl`, `Alt`, `Shift`, and `Win` virtual keys (or click **Reset Modifiers** manually) so modifier keys never remain stuck down.

### 7.6 Surviving Windows RDP (`3389`) Disconnects, `LocalSystem` Service Mode & `Winlogon` Lock-Screen Control (`v1.50.0`)

When you deploy or start `myterm` interactively inside a Windows Remote Desktop (`mstsc.exe` / port `3389`) session and then close the `3389` window, Windows transitions that user session into `WTSDisconnected` and unloads its virtual RDP display driver (`GetDC(0)` and `IDXGIOutput::DuplicateOutput` stop yielding frames even though `MyDesk` E2EE VFS file management and Remote Terminal remain 100% online). Likewise, when Windows locks the screen or shows a UAC prompt, the active input desktop switches from `Default` to the protected `Winlogon` secure desktop.

`myterm` (`v1.50.0`) provides three pure-Go (`CGO_ENABLED=0`) layers to keep remote desktop control seamless across `3389` disconnects and Windows lock screens:

1. **Automatic `tscon` Console Session Self-Healing**:
   - Enabled by default inside **Toolkit -> MyDesk E2EE Remote Control** (**Auto-heal Windows RDP (3389) disconnect by handing session back to local Console**), or click **Exit 3389 -> Local Console** before disconnecting `3389`.
   - Whenever `WTSQuerySessionInformationW` detects that an RDP session has entered `WTSDisconnected`, `myterm` executes `tscon.exe <SessionID> /dest:console` (routing automatically through the elevated `--mydesk-uac-agent` helper if running as standard admin without yet holding elevation) to rebind the Windows desktop to the physical/hypervisor console GPU immediately (`[MRDP-103]`).
2. **Pure-Go `LocalSystem` Windows Service (`myterm-mydesk-svc`) & Dynamic `Winlogon` Desktop Switching**:
   - Click **Install System Service (Lock Screen / 3389)** in the MyDesk host settings (or run `myterm.exe --mydesk-service-install`).
   - `myterm-mydesk-svc` runs in `Session 0` as `LocalSystem`, tracks `WTSGetActiveConsoleSessionId` across logons/locks/fast-user-switching, duplicates its `SYSTEM` token into the active console session via `SetTokenInformation(TokenSessionId)` + `CreateProcessAsUserW` (`--mydesk-session-host`), and dynamically switches both DXGI/GDI capture and `SendInput` threads between `Default` and `Winlogon` secure desktops (`OpenInputDesktop` + `SetThreadDesktop`, releasing cached GDI/DXGI handles prior to desktop transitions and supporting `sas.dll!SendSAS` lock-screen `Ctrl+Alt+Del`).
3. **`[MRDP-505]` / `[MRDP-506]` Synthetic Diagnostic Frame & 1-Click Remote Viewer Recovery**:
   - If a remote user-mode Windows host has no active display surface (`[MRDP-505]` after `3389` disconnect without auto-handoff, or `[MRDP-506]` on `Winlogon` lock screen without the `LocalSystem` service), the viewer never stalls on an empty `WAITING FOR FRAMEBUFFER` canvas: it renders a crisp `1280x720` diagnostic screen alongside a top recovery bar offering 1-click **Hand Off to Console**, **Enable System Service**, and **Open Remote Terminal** actions while keeping **Filer** VFS transfers uninterrupted.

![MyDesk Windows 3389 Disconnect MRDP-505 Diagnostic Frame, 1-Click Console Recovery & Collapsible Toolkit](images/manual/13_mydesk_3389_console_recovery_and_toolkit.png)

---

## 8. RDP & VNC Graphical Remote Desktops

Connect to standard Windows Remote Desktop (`rdp://`) and VNC (`vnc://`) servers directly inside center workbench tabs:

- **Native `[MS-RDPECLIP]` File Copy-Paste & Shared Drive (`\\tsclient\myterm`)**: On RDP tabs, copying local files (`Ctrl+C`) or clicking **Copy Files to Remote** exposes native virtual file descriptors so pressing `Ctrl+V` inside remote Windows Explorer pastes files directly without opening extra transfer dialogs.
- **Embedded PowerShell VT Split & Quick Command Bar**: Click **PowerShell VT** or **Split VT** on an RDP toolbar to launch an interactive true-color PowerShell terminal side-by-side with your graphical Windows desktop, or click **Quick Cmd** to run one-shot PowerShell commands inline.

---

## 9. Host Telemetry Monitor, Categorized NIC Tree & Physical Port LED Identification

The **Host Info** panel displays real-time system health for both remote SSH targets (Linux, macOS, and Windows OpenSSH servers — whether `DefaultShell` is `cmd.exe`, Windows PowerShell 5.1, or PowerShell 7, using zero-RTT SSH banner classification + sub-250ms `.NET` BCL probes with automatic `cmd.exe` fallback when PowerShell is restricted by AppLocker) and local workstations (using zero-subprocess native `/proc` + `/sys` readers on Linux and pure Win32 native APIs on Windows):

- **Collapsible Telemetry Cards**: Click any section header (**System & Kernel**, **CPU & Memory**, **Disk Space**, **Network Interfaces**) to collapse or expand it while keeping a live summary badge visible.
- **Tree-Structured Network Interfaces**: Interfaces are automatically classified into collapsible **Physical NICs**, **Bridges**, and **Virtual & Tunnel NICs** (folding virtual/container veth clutter by default).
- **1-Click Copy & Physical NIC LED Blink (`ethtool -p`)**:
  - Click the **Copy** icon on any interface card to copy its interface name, MAC address, IPv4/IPv6 CIDRs, link speed, and throughput to your clipboard.
  - On supported Linux physical NICs (`CanBlinkLED`), click the **Lightbulb (Blink Port LED)** icon to blink the physical RJ45/SFP transceiver LED on the server chassis for 5 seconds (automatically prompting for `sudo` via `SudoUI` if non-root).

---

## 10. Remote & Local Process and Listening Port Manager

Click **Processes** on the bottom status bar (or **Tools -> Process & Port Manager**) to inspect live processes and listening TCP/UDP sockets on the active remote SSH server or local workstation:

1. **Universal Clickable Sortable Columns**: Click `PID`, `USER`, `CPU%`, `MEM%`, `RSS`, or `COMMAND / EXE` (and `PROTO`, `LOCAL ADDRESS : PORT`, `PID`, `PROCESS / BINDING` on the **Listening Ports** tab) to sort ascending or descending. Transient inspection subshells are automatically filtered out.
2. **`sudo` Privilege Escalation & Toolless Linux `/proc` Deep Fallback**:
   - Check **sudo Elevate (PID / Process / File Bindings)** and click **Refresh** to resolve root-owned socket-to-PID and executable bindings across the entire host.
   - Even on minimal embedded Linux or hardened container hosts lacking `ps`, `ss`, `netstat`, and `lsof`, `myterm` automatically falls back to direct `/proc/[pid]/{stat,status,cmdline,exe,fd}` and `/proc/net/{tcp,tcp6,udp,udp6}` socket-inode correlation.
3. **Zero-Jump Scroll & Focus Retention + Steady-Height Full Command Inspector**:
   - The virtualized process and port tables stay permanently mounted with scroll-offset locking (`KeepOffset`), so scrolling deep into 600+ processes and clicking a row for the first time retains both your exact scroll position (`0 px` jump) and keyboard focus (`Up` / `Down` arrows step through adjacent PIDs immediately, and background refreshes never reset your scroll position).
   - Long command lines size the `COMMAND / EXE` column for smooth horizontal scrolling, while the steady-height **Full Command / Path** inspector docked at the bottom displays the complete untruncated command line and executable path with 1-click **Copy Command** and **Copy Exe Path** buttons.
4. **Sub-350ms Windows SSH Process & Localized Port Inspection + Termination Controls**: On Windows OpenSSH servers (including Chinese/Japanese/English localized Windows editions and PowerShell 5.1 `DefaultShell`), `myterm` samples live per-process CPU% via `[System.Diagnostics.Process]::GetProcesses()` and listening TCP/UDP sockets via native `netstat.exe -ano` (falling back automatically to `cmd.exe` `tasklist /FO CSV /NH` when PowerShell is blocked), exposing `Stop-Process` (`taskkill` fallback) on Windows targets and `SIGHUP`, `SIGTERM`, or `SIGKILL` on POSIX hosts.

![Remote & Local Process and Listening Port Manager](images/manual/06_process_port_manager.png)

---

## 11. Containers, VMs, System Services, Scheduled Tasks & Windows UAC Elevation

The **Containers & VMs** panel adapts automatically to the active tab's detected operating system:

- **Linux & macOS Targets**: Manage **Containers** (`Docker`, `Podman`, `nerdctl`, `crictl`, `Incus`, `LXC` with custom Unix socket probing, 1-click interactive **Shell**, **Logs**, **Inspect**, **Start/Stop/Restart**, and `.tar` image import/export), **VMs** (`KVM virsh`, `Proxmox qm`, `VirtualBox`), **systemd** units (or **launchd** `launchctl` services on macOS), **K8s Pods** (`kubectl` / `k3s` / `microk8s`), **tmux**, and **Cron** jobs.
- **Windows Workstation & Windows SSH Targets**: Replaces POSIX-only tabs with uncapped virtualized **Containers**, **Hyper-V / VirtualBox VMs**, **Win Services** (`Get-Service` with UTF-8 / UTF-16 / GB18030 auto-decoding so localized Chinese/Japanese/Korean service descriptions never display mojibake), **K8s Pods**, **WSL Subsystems** (with 1-click distro shell attach), and **Scheduled Tasks** (uncapped instant discovery with **System Tasks** and **A-Z** filters).

### Interactive Windows UAC Elevation Modal

When starting, stopping, restarting, or changing startup types on protected Windows Services, modifying Windows Scheduled Tasks, or terminating protected Windows processes as a standard user returns `Access is denied` (`0x80070005` / `error 5`):

1. `myterm` automatically intercepts the privilege error and opens the **Windows UAC Administrator Elevation Required** modal, displaying the target host, operation summary, and exact PowerShell command.
2. Click **Elevate via Windows UAC & Execute** to invoke the native Windows UAC prompt (`Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait`) and automatically refresh the service or task state upon completion.

![Windows Services Manager & Interactive UAC Elevation Modal](images/manual/07_windows_services_uac_modal.png)

---

## 12. Visual Property & Log Tree Workbench (`Inspector`)

Clicking **Inspect** or **Logs** on any Container, Kubernetes Pod, System Service, or Cloudflare Tunnel opens a dedicated full-width **Visual Tree & Log Workbench** tab in the center canvas:

- **Collapsible Directory-Tree View**: Automatically parses structured configurations and log streams into an interactive folder hierarchy with `L1`, `L2`, **Expand All**, and **Collapse** depth controls, keyboard arrow navigation (`Up`, `Down`, `Left`, `Right`, `Enter`, `Ctrl+C`), and instant key/value search filtering.
- **Breadcrumb Path & Value Copy**: Click any breadcrumb segment to jump up the tree, or click **Copy Path** / **Copy Value** (and `Raw Text` mode anytime) to extract exact fields without manual JSON parsing.

---

## 13. Live Network Packet Capture & Multi-Layer Protocol Dissector (`PCAP Analyzer`)

Click **PCAP** on the bottom status bar (or the search icon in **Host Info**) to open the Wireshark-style **PCAP Analyzer** side by side with your active terminal:

1. **Cross-Platform Live Capture**: Automatically drives `tcpdump` (with optional `sudo` password prompt) on Linux/macOS targets, and automatically locates Wireshark/Npcap `dumpcap.exe` or `tshark.exe` (`-F pcap -w -`) on Windows hosts and Windows SSH targets (while automatically excluding your active SSH port so capture traffic never loops).
2. **Display Filters & Sortable Packet Table**: Filter live or imported `.pcap` captures using Wireshark-style expressions (`tcp.port == 443 && http`, `dns`, `arp`, `icmp`, `tls`, `ssh`) and click any packet column header to sort.
3. **4-Layer Protocol Tree & Synchronized Hex/ASCII Byte Highlighting**: Expand L2 (`Ethernet` / `VLAN` / `Linux SLL`), L3 (`IPv4` / `IPv6` / `ARP`), L4 (`TCP` / `UDP` / `ICMP`), and L7 (`HTTP` / `TLS SNI+ALPN` / `DNS` / `SSH`) fields in the bottom-left tree to highlight the corresponding bytes in the bottom-right Hex/ASCII dump, follow TCP/UDP streams, or click **Export (.pcap)** / **Open .pcap** for offline forensics.

![Side-by-Side Visual Property/Log Tree & Live PCAP Protocol Dissector](images/manual/08_log_tree_and_packet_analyzer.png)

---

## 14. Hardware Serial & Network Bus Hex Frame Analyzer and Single-Packet Replay

For `Serial (UART / RS-232 / RS-485)`, `TCP`, `UDP`, and industrial/avionics telemetry sessions, switch the top-right view mode toggle between **VT**, **Split** (50/50 terminal + live Hex spy), and **Hex**:

- **Microsecond Timing & Reverse Follow**: Inspect exact arrival timestamps, inter-frame microsecond deltas (`Delta`), direction (`RX` / `TX`), peer endpoint, byte length, and 16-byte aligned Hex + ASCII payloads. Enable **Newest Top** and **Follow** for high-rate telemetry buses.
- **1-Click Single-Frame & Edited Replay**: Select any captured frame and click **Replay Packet** to re-transmit the exact bytes immediately, **Edit & Replay...** to mutate specific bytes before sending, or **Export This Packet** (`.bin`, `.hex`, `.json`).
- **Hex/ASCII Transmitter & Periodic Auto-Send**: Use the bottom transmitter bar to send space-separated Hex bytes or ASCII strings, append framing/CRC checksums (such as Modbus CRC-16), and enable **Cycle(ms) Auto Send** for continuous hardware polling.

![Hex Bus Frame Analyzer, Single-Frame Replay & Tunnels/Sharing Dock](images/manual/09_hex_bus_analyzer_and_tunnels.png)

---

## 15. Multi-Hop Tunnels, Cloudflare Penetration & Temporary Web Screen/File Sharing

Open the **Tunnels** panel in the right sidebar to access six integrated networking & sharing engines:

1. **Port & Multi-Hop Forwarding Chains (`Port & Chains`)**:
   - Configure SSH Local (`-L`), Remote (`-R`), and Dynamic (`-D` SOCKS5) port forwards on any connected SSH tab.
   - Click **+ New Chain / Bridge** to build modular multi-hop proxy chains (`SOCKS5 / HTTP / TCP / UDP Listener -> Hop 1 -> Hop 2 -> Target Group` with round-robin/failover load balancing) or cross-patch two live open packet/serial tabs (`Tab <-> Tab Bridge`).
   - Use **Self-Hosted Public Raw TCP & UDP Port Penetration** (backed by `myterm --mydesk-relay`) to expose any local TCP or UDP port onto a public server port without third-party agents.
2. **Cloudflare Penetration (`Cloudflare`)**:
   - Launch zero-account Quick HTTPS Tunnels (`https://*.trycloudflare.com`) or Zero-Trust token tunnels (`TUNNEL_TOKEN` passed strictly via environment variable, never CLI `argv`) with 1-click official `cloudflared` binary installation and live edge metrics.
   - Use the pure-Go **Cloudflare Access WebSocket TCP Bridge** on the client side to connect SSH, RDP, VNC, or MyDesk through Cloudflare Access-protected hostnames without installing `cloudflared` locally.
3. **Live Computer Screen Web Share (`Screen Share`)**: Stream your primary monitor or specific display (via zero-CGO Win32 GDI `BitBlt` on Windows, pure-Go `CoreGraphics` `CGDisplayCreateImage` on macOS, and native X11 / Wayland PipeWire on Linux) as a low-latency MJPEG web page over HTTP with HMAC-signed PIN protection, per-IP brute-force lockout (`HTTP 429`), strict `Content-Security-Policy` headers, and optional 1-click Cloudflare public link.
4. **Temporary HTTP Web File Share (`File Share`)**: Serve a selected local directory over a clean browser UI with optional PIN authentication, drag-and-drop/`curl` upload toggle, and strict symlink & path-traversal confinement.

---

## 16. Global Settings, Argon2id Vault Protection & Active-Connection System Tray Guard

### Global Preferences, Theme & Vault Security Center (`Ctrl+,`)

Click the **Gear** icon on the top-right titlebar (or press `Ctrl+,`) to configure:

- **General & UI**: Native-endonym **Interface Language** selector (`English`, Simplified Chinese, Japanese, etc.), 500+ unified terminal & window **Color Themes** (`Dracula`, `Catppuccin Mocha`, `Tokyo Night`, ...), **Interface Zoom Multiplier** (`0.8x` to `2.0x`), **Single-Bar Compact Header**, host telemetry polling interval, and default session log directory.
- **Terminal & Protocols**: Font family/size, cursor shape, right-click paste/menu behavior, scrollback line limit, and strict `known_hosts` host-key verification policy.
- **Data Protection**: Encrypt your entire connection vault, private keys, S3 credentials, and session notes at rest with an **Argon2id + XChaCha20-Poly1305** master password, idle auto-lock timer, UI credential URI masking, and emergency shred protection.
- **Data Sync & Backup**: Export/import encrypted portable vault bundles or synchronize encrypted snapshots across workstations.

![Global Preferences, Native Language Endonyms, Theme & Vault Security Center](images/manual/10_global_settings_center.png)

### Active Remote Connection Close Guard & System Tray Residency

- **Zero Friction When Idle**: If no remote connections, tunnels, hosted shares, or file transfers are active, clicking the window close button (`x` or `Alt+F4`) exits immediately.
- **Accidental Disconnect Protection When Active**: Whenever one or more remote sessions (`SSH`, `SFTP`, `MyDesk`, `RDP`, `VNC`, `Serial`, `TCP/UDP`, `S3`), port tunnels, Web/File shares, or transfers are running, closing the window opens the **Active Remote Connections Running** guard listing every live session:
  - Click **Run in System Tray** to hide the main window cleanly into the native OS system tray while keeping all remote sessions, `MyDesk` hosts, and tunnels alive in the background (click the tray icon anytime to restore).
  - Click **Disconnect All & Quit** to terminate all active sessions cleanly and exit.

![Active Remote Connection Close Guard & System Tray Residency Prompt](images/manual/11_active_connection_tray_guard.png)

---

## 17. Keyboard Shortcuts & Protocol URI Quick Reference

### Default Keyboard Shortcuts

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
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom UI In / Out / Reset to `1.0x (100%)` |
| `Ctrl+Shift+L` | Lock Workbench Screen Immediately (Purges Unlocked Keys from RAM) |

*(On macOS, `Cmd` maps to primary window/tab shortcuts alongside `Ctrl` terminal bindings; all shortcuts can be customized under **Settings -> Shortcuts**.)*

### Supported Protocol URI Schemes

| URI Scheme | Protocol / Engine | Example URI |
| :--- | :--- | :--- |
| `ssh://` | SSHv2 PTY Terminal + Multiplexed SFTP + Port Tunneling | `ssh://ops@10.24.8.15:22` |
| `sftp://` | SFTP Remote File System Browser & Concurrent Queue | `sftp://ops@10.24.8.15:22/srv/edge` |
| `mydesk://` | Zero-Trust E2EE Remote Desktop (LAN UDP / P2P / Relay + VFS + PTY) | `mydesk://415-829-603` or `mydesk://192.168.10.42:21119` |
| `rdp://` / `rdps://` | Graphical Windows Remote Desktop + `[MS-RDPECLIP]` File Paste | `rdp://Administrator@10.0.0.50:3389` |
| `libvirt://` / `libvirt+ssh://` | Pure-Go KVM / QEMU Libvirt XDR RPC (Embedded VNC, Serial Console, Guest SSH Jump & KVM Studio) | `libvirt+ssh://root@10.20.1.50:22/system?vm=ubuntu-2404&view=vnc` |
| `vnc://` | Graphical RFB / VNC Remote Desktop | `vnc://10.0.0.60:5901` |
| `serial://` | Local & Remote SSH Hardware UART / RS-232 / RS-485 Bridge | `serial:///dev/ttyUSB0?baud=115200&data=8&stop=1&parity=N` |
| `s3://` / `s3s://` | Multi-Vendor S3 Object Storage (`AWS`, `R2`, `OSS`, `COS`, `MinIO`, ...) | `s3s://accessKey@oss-ap-southeast-1.aliyuncs.com/my-bucket` |
| `ftp://` / `ftps://` | FTP & Explicit/Implicit TLS FTPS File Transfer | `ftps://deploy@files.example.com:21` |
| `tftp://` | Trivial File Transfer Protocol Client & Sandboxed Server | `tftp://192.168.1.100:69` |
| `telnet://` | Legacy Telnet Terminal & Equipment Console | `telnet://192.168.1.1:23` |
| `tcp://` / `udp://` | Raw Stream & Datagram Hex Packet Analyzer / Transmitter | `udp://10.24.8.15:2405` |
| `ws://` / `wss://` | WebSocket Binary/Text Stream & Cloudflare Access Bridge | `wss://ssh-tunnel.example.com` |



---

## 18. Native Pure-Go KVM / Libvirt Virtualization Workbench (`virt-manager` Integration)

`myterm` includes a built-in, zero-CGO (`CGO_ENABLED=0`) Libvirt XDR binary RPC client (`pkg/libvirt`) that manages both local and remote Linux KVM/QEMU hypervisors directly over Unix domain sockets (`/var/run/libvirt/libvirt-sock`, `/run/libvirt/virtqemud-sock`) or multiplexed SSH `direct-streamlocal@openssh.com` channels — requiring **zero `virsh` CLI scraping** and **zero public VNC/SPICE port exposure**.

### Connecting to a Hypervisor or Directly to a Virtual Machine

1. **From an Active SSH Session (`Containers & VMs -> VMs`)**: Connect to any Linux KVM host via SSH and switch the right-dock **Containers & VMs** panel to **VMs**. `myterm` automatically tunnels to `libvirt-sock` (prompting for `sudo` relay elevation if your SSH user is not in the `libvirt` group) and displays live VM cards with 1-click **Console**, **VNC Desktop**, **Guest SSH**, and **Config & Snapshots** actions.
2. **From `New Multi-Protocol Session -> Desktop -> Libvirt`**: Choose **Reuse Saved SSH Host Bookmark**, **Custom SSH Host**, or **Local Libvirt (`qemu:///system` / `session`)**, click **Fetch VM List** to probe remote VMs live, and either open the whole-host **KVM Virtualization Studio** or bookmark a specific VM with **Auto-start VM if shut off** and your preferred entry view (`Smart Auto`, `Embedded VNC`, `Serial Console`, `Guest SSH`, or `KVM Studio`).

![Native Pure-Go KVM Virtualization Studio, Storage Volumes & Live CD-ROM ISO Hot-Mount](images/manual/19_kvm_libvirt_virtualization_studio.png)

### 7-Tab `virt-manager` VM Inspector & Quick-Create VM Wizard

- **7-Tab VM Configuration & Lifecycle**: Manage power states (`Start`, `ACPI Shutdown`, `Force Power Off`, `Reboot`, `Hard Reset`, `Pause/Resume`, `Managed Save`, `Autostart`, `Undefine`), adjust vCPUs and RAM while preserving PCI topologies, hot-mount or eject CD-ROM `.iso` media live (browsing remote hypervisor directories over SFTP), toggle virtual NIC link states, create/revert/delete snapshots, and preview Raw Domain XML edits via Myers Side-by-Side Diff.
- **Quick-Create KVM Virtual Machine Wizard**: Click **`+ New VM`** to allocate a new `qcow2` volume inside a Libvirt storage pool (or attach an existing disk image + installer ISO) and boot a VirtIO-optimized `x86_64` (`q35`/`pc`, `UEFI`/`SeaBIOS`) or `aarch64` (`virt`, `UEFI`) guest in seconds.
- **Dual-Mode SPICE Compatibility**: When opening a SPICE-only VM, `myterm` offers both **1-Click Enable Embedded VNC** (preserving existing SPICE tags) and **Open External `virt-viewer` via SSH Tunnel** (forwarding an ephemeral `127.0.0.1:<port>` listener over SSH).

![Quick-Create KVM Virtual Machine Wizard](images/manual/20_kvm_new_connection_and_quick_create_wizard.png)

![SSH-Tunneled Embedded GPU VNC Desktop with Top KVM Quick-Action HUD](images/manual/21_kvm_embedded_vnc_and_serial_console.png)

---

## 19. Visual Cryptography Pipeline Studio & KeePass (`.kdbx`) Keyring

- **Visual Cryptography & Encoding Workbench (`82` Pure-Go Operations)**: Chain encoding, AEAD/block/stream encryption (`AES-GCM`, `ChaCha20-Poly1305`, `Twofish`, `Blowfish`), hashing/HMAC/CRC, KDFs (`Argon2id`, `scrypt`, `PBKDF2`, `HKDF`, `bcrypt`), RSA/Ed25519/ECDSA/X25519/JWT/X.509 operations, compression, magic format detection, and 1-click reversible pipeline inversion in a dedicated main-view tab or resizable dialog.
- **KeePass-Compatible (`.kdbx` 3.1 / 4.x) Connection Keyring**: Mount external `.kdbx` vaults alongside the built-in keyring, generate high-entropy passwords, passphrases, OpenSSH keypairs, and live TOTP codes, and bind credentials to any protocol bookmark via `?keyring_id=<uuid>` with zero plaintext secrets stored in connection URIs.

![Visual Cryptography & Encoding Workbench and KeePass Keyring](images/manual/22_cryptolab_and_keepass_keyring_studio.png)

---

## Architectural & Per-Module Design Reference

For internal system architecture, cryptographic wire protocols, reactive GPU UI design rules, and package-by-package engineering documentation across all 48 Go modules, see **[System Architecture & Engineering Design Guide (`docs/ARCHITECTURE.md`)](ARCHITECTURE.md)**.


## Unified Human-Usable Studios & Alternate-Screen Paste Pipeline (v2.2.0)

- **Zero-Delay `Ctrl+Shift+V` Paste in `vim` and Full-Screen TUIs**: `vtterm` selectively queries only stream-safe clipboard formats (`FileList`, `URIList`, `Text`, or `PNG` when no text exists) rather than enumerating non-MIME X11 selection targets (`_VIMENC_TEXT`, `_VIM_TEXT`, `MULTIPLE`, `TIMESTAMP`), eliminating 5-second GDK selection conversion timeouts when `vim` owns the X11/XWayland clipboard. `cmdblock.Tracker` and the Terminal Paste Safety Firewall automatically bypass Alternate-Screen (`?1049h`) editor buffers.
- **Unified Multi-Tab Studios**: Consolidates related dialogs into shared-chrome multi-tab centers matching the Automation & Cluster Center:
  - **SSH Security, Keys & Config Center**: `1. SSH Keys & Vault Agent` | `2. Known Hosts` | `3. Preview ~/.ssh/config`.
  - **File Transfer, Directory Sync & Search Center**: `1. Transfer Queue` | `2. Editor Watches` | `3. Directory Sync` | `4. Rsync Sync` | `5. File Search`.
  - **Data Backup & Session Migration Center**: `1. External Session Import & Merge` | `2. Encrypted Vault Backup & Export`.
- **Zero-JSON / Zero-Syntax Visual Builders**: Replaces raw hex CSVs, 5-field cron text dumps, and comma-separated proxy hop URIs with an interactive 2x8 16-Color ANSI Swatch Grid, 1-click Shortcut Key Recorder, Visual Crontab Frequency & Schedule Composer, Visual Multi-Hop Node Builder (with saved SSH bookmark hop picker), and 1-click Hex CRC16-Modbus / CRC32 / Frame preset helpers.
