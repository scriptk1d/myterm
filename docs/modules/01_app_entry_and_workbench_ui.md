# Module Guide 01: Application Entrypoint, Branding & Five-Zone GPU Workbench

**Covered Packages**:
- Root `main` (`main.go`) & Standalone Preset Entrypoints (`cmd/quickterm`, `cmd/remotedesk`, `cmd/mydesk-app`, `cmd/filer-app`, `cmd/ciphervault`, `cmd/nettopo-app`, `cmd/kvm-studio`, `cmd/serial-analyzer`)
- `pkg/wb` (Composable Workbench Orchestration Kernel & Typed Capability Bus)
- `pkg/workbench` (`modular_profile.go` + Production 5-Zone GPU Shell)
- `modules/*` (`term`, `quickcmd`, `remote`, `mydesk`, `filer`, `nettopo`, `s3cloud`, `kvm`, `wireguard`, `cryptolab`, `serialpkt`, `tunnels`, `opsmon`, `automation`, `keepass`, `editor`)
- `pkg/appicon`
- `pkg/updater`
- `pkg/autostart`
- `pkg/flatpak`
- `pkg/depcontract`
- `pkg/qatrace`

---

## 1. Root Application Entrypoint (`main`)

### Design Rationale & Multi-Role Single-Binary Dispatch

`myterm` distributes every capability inside a single static executable so operators never have to deploy separate daemon binaries for NAT relay hubs or Windows UAC input helpers. `main.go` inspects CLI flags prior to initializing any GPU context:

1. **Metadata Mode (`--version` / `-v`)**: Prints semantic version, target OS/architecture, Go toolchain, author links (`scriptk1d`), and `MIT & MITNC-1.0` license notice, then exits cleanly with code `0`.
2. **Headless Public NAT Relay & Port Penetration Hub (`--mydesk-relay <host:port> [--mydesk-relay-token <secret>]`)**: Starts `mydesk.RelayServer` in pure headless daemon mode without opening a GUI window or X11/Wayland/Win32 display connection, suitable for `systemd` or container deployment on Linux/Windows/macOS VPS nodes.
3. **High-Integrity Windows UIPI Input Helper (`--mydesk-uac-agent <loopback_addr> --token <hex>`)**: Invoked automatically via `ShellExecuteExW("runas")` when a remote `MyDesk` viewer clicks **Elevate Remote Input (UAC)** on a Windows host running Task Manager or Administrator tools. Connects back to the medium-integrity `MyDesk` host over loopback TCP authenticated with mutual HMAC-SHA256 + `ChaCha20-Poly1305` and executes `SendInput` inside the elevated desktop integrity level.
4. **Composable Declarative Assembly (`pkg/wb` + `pkg/workbench/modular_profile.go`)**: Both root `main.go` (mounting all 16 `modules/*` packages) and standalone tools under `cmd/*` (mounting any 1..N subset) boot via `wb.Run(wb.AppSpec{ ... })`. `pkg/wb.Kernel` collects module-contributed `FeatureID` flags, slot overrides, CLI daemon hooks (`CLIHookSpec`), lifecycle hooks, custom dock panels/launchers/commands/status pills, and typed capabilities (`wb.Provide[T]` / `wb.Use[T]`), building a `workbench.ModularProfile` that dynamically prunes unmounted protocol drivers, menus, context-menu actions, tab-strip controls, hotkeys, and empty dock zones (`0px` auto-collapse).
5. **Flatpak Sandbox Bridge & Architecture QA Contracts (`pkg/flatpak`, `pkg/depcontract`, `pkg/qatrace`)**: `pkg/flatpak` detects Flatpak container runtimes (`/.flatpak-info`) and transparently bridges host shell/portal execution via `flatpak-spawn --host`; `pkg/depcontract` enforces zero-CGO dependency and import boundary invariants across packages; and `pkg/qatrace` records structured diagnostic spans during automated live GUI verification runs.

---

## 2. Native Application Branding Pipeline (`pkg/appicon`)

### Design Rationale

Monochrome SVG icon shaders lose multi-stop brand colors, while Wayland compositors and Windows Explorer require distinct icon metadata channels. `pkg/appicon` centralizes branding across three layers:

- **In-Memory RGBA Brand Emblem (`AppBrandBitmap`)**: Decodes the embedded PNG brand icon once (`sync.Once`) for crisp full-color rendering via `ui.Image(AppBrandBitmap)` in the custom titlebar and About dialog, paired with a pure-path vector fallback (`IconAppBrand`).
- **Windows PE Resource Integration (`rsrc_windows_amd64.syso`, `rsrc_windows_arm64.syso`)**: Pre-compiled COFF `.rsrc` objects embed multi-resolution `RT_GROUP_ICON` / `RT_ICON` entries directly into `CGO_ENABLED=0` `.exe` binaries so Windows Explorer, Taskbar, and UAC prompts display the native `myterm` icon.
- **Linux Wayland / FreeDesktop Integration**: Registers `$XDG_DATA_HOME/icons/hicolor` and `.desktop` `StartupWMClass` metadata so GTK4/GNOME/KDE Wayland compositors associate the running window with its vector emblem.

---

## 3. Five-Zone GPU IDE Workbench (`pkg/workbench`)

### 3.1 Architectural Responsibilities & State Graph (`AppState`)

`pkg/workbench` (`115` production files) orchestrates the reactive UI layer, connecting user intent to the underlying protocol, storage, diagnostic, and security packages while keeping all domain logic decoupled inside `pkg/*`.

```mermaid
flowchart LR
    subgraph UI["Five-Zone GPU Layout (layout.go / workspace_view.go)"]
        LT["Left Top Dock (Explorer / Filer)"]
        LB["Left Bottom Dock (QuickBar Snippets)"]
        CTR["Center Multi-Pane Split Canvas (VT / MyDesk / RDP / VNC / S3 / Inspector / PCAP / Hex / Editor)"]
        RT["Right Top Dock (Host Info / Outline)"]
        RB["Right Bottom Dock (Containers & VMs / Tunnels & Sharing)"]
        SB["Bottom Status Bar & Floating Sub-Windows"]
    end

    APP["AppState Reactive Store (ui.Signal / ui.Memo)"]
    POOL["ControlMaster SSH Pool & Protocol Drivers"]
    VAULT["AES-256-GCM Vault & MemGuard Enclave"]

    LT <--> APP
    LB <--> APP
    CTR <--> APP
    RT <--> APP
    RB <--> APP
    SB <--> APP
    APP <--> POOL
    APP <--> VAULT
```

### 3.2 Key Subsystems Inside `pkg/workbench`

| Subsystem Files | Design Architecture & Key Mechanisms |
| :--- | :--- |
| `state.go`, `layout.go`, `menubar.go`, `workspace_view.go`, `split_workspace.go` | Central `AppState` reactive signals, 5-zone dockable panel router (`ZoneLeftTop`, `ZoneLeftBottom`, `ZoneRightTop`, `ZoneRightBottom`, `ZoneBottom`, `ZoneFloating`, `ZoneHidden`), recursive binary split-pane tree (`SplitHorizontal`/`SplitVertical`), Workspace Profiles, and `Ctrl+K` Command Palette. |
| `ergonomic_ui.go`, `table_sort_helpers.go`, `tab_ergonomics.go` | ISO 9241-115:2024 progressive disclosure components (`InfoHelpPopover` replacing static prose walls, `ErgonomicSearchInput` with `Escape` and 1-click clear, `ParseSmartConnectionInput` omnibox parser) and universal ascending/descending column sort comparators. |
| `target_os.go`, `host_monitor*.go`, `host_net_tree.go` | Per-tab 1-RTT polyglot `TargetOS` detector (`linux`/`windows`/`darwin`), `ProbeSingleflight` deduplicator, zero-subprocess local Linux (`/proc`, `/sys/class/net`) & local Windows (`RtlGetVersion`, `GetSystemTimes`, `GlobalMemoryStatusEx`, `GetIfEntry2Ex`) collectors, collapsible NIC classification tree (`Physical`, `Bridge`, `Virtual`), and `ethtool -p` port LED blink trigger. |
| `filer_view.go`, `filer_actions.go`, `filer_advanced_view.go`, `xfer_queue_view.go`, `terminal_drop_upload.go` | Responsive sidebar Filer with `< 252px` overflow menu (`...`), automatic active-tab VFS binding, OS-gated context menus (hiding POSIX `chmod` on Windows/S3/MyDesk), dash-safe terminal `cd` sync, drag-and-drop / clipboard screenshot auto-upload to tracked `OSC 7` CWD, and bounded `32 MiB` OOM-safe built-in code editor (`editor_workbench.go`). |
| `mydesk_view.go`, `remote_desktop_view.go`, `os_clipboard_sync.go`, `win_uac_elevate.go` | Zero-Trust MyDesk host governance card (top-pinned 4-tier incoming approval banner, Listen NIC selector, 1-click `Scan LAN`), two-zone collapsible viewer HUD (Zone 1 read-only telemetry + live `ClipTransferProgress`, Zone 2 categorized actions), bidirectional OS file clipboard watcher, and Windows UIPI / Service UAC elevation modals. |
| `procman_view.go`, `ops_manager.go`, `ops_multi_os.go`, `ops_services_k8s.go`, `inspector_tab_view.go` | Steady-height zero-jump Process & Listening Port Manager (`KeepOffset(true)` + `76px` Full Command Inspector), OS-adaptive Container/VM/`systemd`/`launchd`/Windows Services/Scheduled Tasks/WSL/Kubernetes manager, and center-canvas collapsible JSON/KV Property & Log Tree Workbench. |
| `netdiag_view.go`, `pathdiag_view.go`, `hex_packet_ops.go` | Side-by-side multi-layer L2-L7 `PCAP Analyzer` (display filters, stream follower, synchronized Hex+ASCII byte highlighting), active TCPing/Port/X.509/SSH KEX auditor, and microsecond hardware Serial/UDP/TCP Hex Frame Analyzer with single-packet replay. |
| `close_tray_guard.go`, `lockscreen.go`, `settings_view.go`, `datasync_memguard.go`, `i18n*.go` | Active-connection close interceptor with native OS System Tray background residency (`mygo.Tray`), Lock Screen sealed-RAM overlay (isolated from background relay telemetry ticks), Global Preferences Center (native language endonyms, 500+ themes, Argon2id/PBKDF2 vault rotation), and complete 4-locale (`en-US`, `zh-CN`, `zh-TW`, `ja`) reactive dictionary. |

### 3.3 Reactive Focus & Scroll Retention Architecture

A critical UI engineering pattern enforced across `pkg/workbench` is **Fine-Grained Reactive Boundary Isolation**:

- When a parent `ui.Dynamic(func() { ... })` re-executes, every child widget created directly inside that closure is unmounted and recreated—resetting `ui.Table` / `ui.List` scroll positions to `0` and dropping `ui.TextInput` IME/keyboard focus.
- Therefore, every modal and panel mounts its structural layout, `ui.TextInput` fields, and `ui.Table` / `ui.List` viewports **outside** volatile `ui.Dynamic` blocks:
  - Dynamic labels and counts subscribe via `ui.Text(func() string { ... })` or leaf `ui.Dynamic` wrappers.
  - Empty-vs-populated table states toggle via `ui.Show(func() bool { return len(memo.Get()) == 0 }, ...)` and `ui.Show(func() bool { return len(memo.Get()) > 0 }, ...)`.
  - Live-updating tables (`Processes`, `Listening Ports`, `Filer`, `Containers & VMs`) attach `.KeepOffset(true)` so periodic telemetry polls never shift the user's scroll viewport.
- These invariants are continuously enforced in CI by `phase46_v140_gui_reliability_and_usability_test.go` and `phase47_v141_deep_optimization_test.go`, which drive a real `1440x880` GPU framebuffer via `*ui.Tester`, scroll 600-row tables, assert `0.0 px` first-click shift plus `KeyDown`/`KeyUp` focus retention, and type character-by-character while firing 30 Hz background signal storms.

### Round-4 Reactive Scroll & Focus Invariants (`v1.43.0`)

1. **100% Virtualized `.KeepOffset(true)` Mandate**: Every `ui.Table` and `ui.List` across `pkg/workbench` (`21/21` instances, enforced statically by `TestPhase49ExhaustiveAllFeaturesLiveGUIClickThroughInChineseAndEnglish`) chains `.KeepOffset(true).KeepScrollbars(true)` so background polling and row clicks never reset scroll position.
2. **Master-Detail `ui.ScrollView()` Permanent Mount Rule**: In non-virtualized master-detail views (`cmd_blocks_view.go`, `batch_runner_view.go`, `tmux_manager_view.go`, `playbook_view.go`, `s3_manager_view.go`, `migration_diff_view.go`), `ui.ScrollView()` is mounted *outside* `ui.Dynamic` (wrapping `ui.Dynamic` inside `.Children(...)`) so selecting an item updates highlight state in place with `0.0 px` scroll jump.
3. **Reactive Closure Placeholders (`AppState.TF`)**: Permanently mounted `ui.TextInput` widgets bind `.Placeholder(app.TF("key"))` (`func() string`) so live locale switching updates placeholder text reactively without unmounting the focused input node.

### v1.49.0 Linux GTK4 Startup Environment, Quick Commands DnD & Universal Progress Coordinator

- **Clean Linux GTK4 Renderer Validation & Locale Linkage (`main.go`, `gtk_env_linux.go`)**: Links built-in MyGo locale catalogs (`zh-Hans`, `zh-Hant`, `ja`) directly into the binary and validates physical hardware Vulkan DRM drivers + installed Vulkan ICD manifests prior to GTK4 initialization (selecting `GSK_RENDERER=cairo` and `GDK_DISABLE=gl,vulkan` automatically on virtualized DRM drivers such as `vmwgfx`, `virtio_gpu`, `qxl`, and `vboxvideo`, while filtering legacy GTK3-in-GTK4 desktop theme CSS `-gtk-icon-effect` stderr noise).
- **Quick Commands Root Drop Bar, 3-Zone Folder Reordering & Collapsible Natural Sorting (`snippets_manager.go`, `snippet_sync_dnd.go`)**: Provides an always-visible Root / Ungrouped drop strip, top-of-list placement for ungrouped items, 3-zone positional hit-testing (`before 30% / nest 40% / after 30%`) on folder rows, 2-zone (`before / after`) hit-testing on snippet cards, natural numeric sorting (`01..14`), and one-shot initial Windows folder auto-expand that preserves full manual click-to-collapse control.
- **Universal Byte-Level Transfer Progress Coordinator (`transfer_progress_ui.go`)**: Unifies real-time progress signals (`LiveTransferUIState`) and throttled 32 KiB `CopyStreamWithProgress` across Filer, Directory Sync, S3 Workbench, Terminal Drop/Paste, ZMODEM/XYMODEM, MyDesk VFS/Clipboard, and the Global Bottom Status Bar.

### v1.49.0 Collapsible Toolkit Sidebar & Unified New Connection MyDesk Entry

- **Toolkit Accordion Architecture (`pkg/workbench/toolkit_view.go`, `panels_view.go`)**: Replaces the legacy 2x3 filter selector grid with default-collapsed accordion items, uniform `13.5x13.5` Accent vector icons (`IconDisplay` on Computer Screen Web Share, `IconFolder` on HTTP File Share, `IconShield` on MyDesk Host, `IconServer` on Self-Hosted Relay Hub, `IconSearch` on LAN & Subnet Discovery), and right-aligned `RoleSwitch` toggles.
- **Unified MyDesk Client Dialog (`pkg/workbench/schema_dialog.go`)**: Consolidates all MyDesk client session creation inside `New Connection -> Graphical Desktop -> MyDesk` with inline subnet/IP host scanning, 4-locale Schema translations, and `normalizeMyDeskDialogSnapshot` supporting Device-ID-only, direct IP, or combined `ID / Password` inputs.

### v1.50.0 Per-Protocol Vector Identity & Multi-Select Pro File Manager (`filer_pro_ops.go`)

- **Per-Protocol Vector Icons, Accent Colors & Clean Titles (`icons.go`, `conn_categories.go`, `panels_view.go`, `workspace_view.go`)**: Maps `mydesk://` to `MYDESK` (`#a855f7`, `IconProtoMyDesk`), `rdp://` to `RDP` (`#38bdf8`, `IconProtoRDP`), and `vnc://` to `VNC` (`#06b6d4`, `IconProtoVNC`), upgrades legacy generic family `#06b6d4` bookmarks via `BookmarkEffectiveAccentHex`, and strips redundant auto-generated `scheme://` prefixes via `CleanBookmarkDisplayName`.
- **Multi-Select Files & Folders + Cross-FS Operations (`filer_view.go`, `filer_pro_ops.go`, `file_picker_drop.go`)**: Switches Filer and `PickerOpenMulti` tables to `SelectMany` with `s.Palette.AccentText` high-contrast per-row checkboxes, synchronizes `SelectedFile` reactively for single-item callers, and implements recursive batch upload/download, Cross-FS `Copy`/`Cut`/`Paste`/`Duplicate`, inline delete confirmation, New Empty File creation, pure-Go `.zip` pack/extract with Zip-Slip guards, streaming `SHA-256`/`MD5` + recursive size Properties, and Back/Forward directory history.

### v1.51.0 Zero-Gap Seam Drag-and-Drop & Retained-Mode `DrawOver` Insertion Indicator (`seam_dnd.go`)

- **Zero-Pixel Dead Seam Architecture (`panels_view.go`, `snippets_manager.go`)**: Both `Explorer` and `QuickBar` render virtualized `ui.List` trees with `s.Gap(0)` and per-row zero-gap seam slots (`s.Padding(2.5, 0, 2.5, indentPx)`), ensuring `slot[i+1].Y == slot[i].Y + slot[i].H` (`0.0 px` dead zone) with no outer container `OnDrop` handler that could hijack inter-item drops.
- **Zero-Thrash `DrawOver` + `Element.Repaint()` Seam Bar (`SeamDropTracker`, `PaintSeamDropIndicator`)**: Tracks active drag source and hovered seam placement (`before`, `after`, `inside`) without mutating reactive signals mid-drag, calling generation-safe `Element.Repaint()` only on the previous and newly hovered slots to paint a glowing horizontal seam insertion bar (`o----------------*`) dead-center inside the `5.0 px` inter-card gap alongside `.DragRows(...)` + `.DragLabel(...)` offset floating pills.
- **Deterministic Post-Drop Order Preservation (`OrderFolderTreePreservingOrder`, `ReorderOrMoveBookmarkPos`, `ReorderOrMoveSnippetPos`)**: Preserves custom sibling folder ordering in both `BookmarkFolders` and `SnippetFolders`, pre-freezes active `QuickBar` sort order before transitioning into `"custom"`, and aligns `Pinned` tier on adjacent same-folder drops.

### v1.52.0 Unified Folder Protocol Sub-Categories, Dashed Tree Guide Rails (`| ->`) & Folder Focus Drill-Down (`tree_guides.go`)

- **Unified Per-Folder `ExplorerFolderProtoSpec` (`pkg/vault/vault.go`, `explorer_folders.go`, `panels_view.go`)**: Stores per-folder (and `"__root__"`) `Enabled` + optional explicit `Families` (`["shell","desktop","vfs","raw"]`) in Vault, rendering `Folder -> Protocol Category -> Connection` subtrees when enabled or direct `Folder -> Connection` rows when disabled.
- **GPU Dashed Parent-Child Tree Rails (`ComputeTreeRails`, `PaintDashedTreeRails`)**: Computes `AncestorContinues` and `IsLastSibling` over relative depths across `Explorer`, `QuickBar`, `Inspector`, and `Host Info` NIC trees, drawing dashed `| ->` guide rails for `relDepth >= 1` and zero lines for `relDepth == 0`.
- **File-Manager Folder Focus Breadcrumbs (`ExplorerFocusFolderSignal`, `QuickBarFocusFolderSignal`, `RenderTreeFocusBreadcrumbBar`)**: Scopes `Explorer` or `QuickBar` exclusively to a chosen folder or protocol category (`@proto:<folder>:<family>`), resetting `baseRelDepth = 0` inside the focused directory and accepting drag-and-drop onto breadcrumb segments.

### v1.53.0 Multi-Select Drag-and-Drop, Batch Operations & Value-Comparable Double-Click Rows (`multiselect_dnd_ops.go`, `tree_guides.go`, `seam_dnd.go`)

- **Comparable Row Identity (`TreeRailMeta.AncestorMask uint32`)**: Replaces slice fields inside virtualized row structs so `ui.List` compiles native value equality (`sameItem[T]()`) and preserves `vrow` DOM nodes across single-click collapse updates, enabling native OS `Clicks == 2` (`OnActivate`) double-click entry on folders, protocol categories, bookmarks, and quick commands without dedicated `Enter` buttons.
- **Multi-Row Seam Drag & Batch Action Engine (`multiselect_dnd_ops.go`)**: Integrates `ui.List.SelectMany` + `DragRows` + `SeamDropTracker.SetDraggingKeys` with `ReorderOrMoveBookmarksBatchPos`, `ReorderOrMoveSnippetsBatchPos`, `MoveBookmarksAndFoldersBatchToFolder`, `MoveSnippetsAndFoldersBatchToFolder`, and `BatchMoveFilerPathsToDir`, paired with inline Batch Action Toolbars and two-step delete confirmation guards across Explorer, QuickBar, and Filer.


## Online Release Update Checker (`pkg/updater`) & Cross-Platform Launch-at-Login (`pkg/autostart`)

- **Target Repository & Endpoint**: Queries `https://api.github.com/repos/scriptk1d/myterm/releases/latest` (pointing operators to `https://github.com/scriptk1d/myterm/releases`) over pure-Go `net/http` (`CGO_ENABLED=0`) on a background goroutine with an 8-second context deadline so network outages or DNS timeouts never block the Main UI Thread.
- **Environment-Aware In-App Download & 1-Click Restart (`pkg/updater`)**: Detects RPM, DEB, AppImage, Portable `.tar.gz`/`.zip`, Windows Setup/MSI, and macOS `.app.zip`/`.dmg` runtime deployments, streams verified SHA-256 package downloads inside the About dialog, and offers OS/Arch disambiguation plus 1-click install & restart.
- **Cross-Platform Launch-at-Login (`pkg/autostart`)**: Pure-Go (`CGO_ENABLED=0`) user-session autostart registration across Windows (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`), macOS (`~/Library/LaunchAgents/io.github.scriptk1d.myterm.plist` resolving outer `.app` bundles), and Linux FreeDesktop (`$XDG_CONFIG_HOME/autostart/io.github.scriptk1d.myterm.desktop` honoring `$APPIMAGE`).
