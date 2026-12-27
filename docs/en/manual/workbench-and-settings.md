# Manual: Workbench, Floating Tabs & Global Settings

> **Language**: English | [简体中文](../../zh-CN/manual/workbench-and-settings.md) · [Back to Docs Home](../README.md)

## Five-Zone Dockable Workbench

The workspace is divided into five resizable dock zones around the center multi-pane split canvas:

- **Left Top / Left Bottom**: Default hosts for **Explorer** / **Filer** and **QuickBar**.
- **Center Multi-Pane Split Canvas**: Hosts terminals, remote desktops, S3 browsers, Remote Host Topology, KVM Studio, CryptoLab, Packet Analyzer, Hex Bus Analyzer, and the bounded `32 MiB` editor.
- **Right Top / Right Bottom**: Default hosts for **Host Info** / **Outline** and **Containers & VMs** / **Tunnels** / **Toolkit**.
- **Bottom Status Bar**: Quick toggles for **Panels**, **Notes**, **Processes**, **Inline History Hints**, **Tmux**, **Rsync**, **PCAP**, **Direct/Broadcast Mode**, **UI Zoom**, **Language**, **Theme**, and **Vault Lock**.

### Relocating & Floating Tool Panels

1. Click the **Panel Layout** grid icon in any panel header (or **Panels** in the status bar).
2. Assign the panel to **Left Top**, **Left Bottom**, **Right Top**, **Right Bottom**, **Bottom Dock**, **Pop Out as Floating Sub-Window**, or **Hide**.
3. Save and recall full layouts from **Profiles** in the top window bar.

### Floating Main-View Workspace Tabs (`v2.3.5-beta.8+`)

Any Main-View tab (SSH terminal, local shell, Remote Host Topology, Editor, S3 workbench, etc.) can detach into a draggable, resizable, shadeable, maximizable floating window:

- Click the **Float as Window** icon on the active tab, right-click the tab -> **Float as Window**, or drag a tab into the workspace.
- Double-click the floating title bar to maximize/restore; click **Dock Back to Tab Bar** to return the live session to the tab strip with zero disconnect.
- **Unified Floating Z-Order (`v2.3.5-beta.9+`)**: Floating Main-View tabs and floating tool windows (such as Packet Analyzer) share a single unified Z-order stack so whichever window you click or open rises cleanly to the top.

![Floating Main Tab and Floating Tool Window Z-Order](../../images/manual/25_remote_topo_floating_packet_zorder.png)

### Narrow-Sidebar Ergonomics (`< 252px`)

![Narrow 192px Sidebar Responsive Layout](../../images/manual/03_narrow_sidebar_responsive.png)

When sidebars are dragged narrow (`180px`–`252px`), **Filer** keeps the four primary actions (**Upload**, **Download**, **New Folder**, **Delete**) visible and folds secondary actions into `...`, while navigation bookmarks and QuickBar OS pills wrap cleanly across rows.

## Global Settings, Vault Protection & Close Guard (`Ctrl+,`)

![Global Settings Center](../../images/manual/10_global_settings_center.png)

- **General & Appearance**: Switch among `en`, `zh-CN`, `zh-TW`, `ja`; choose built-in dark/light themes (`500+` terminal themes); toggle cross-platform Launch-at-Login; select **Stable** or **Beta / Pre-release** update channel.
- **Security & Vault**: Enable **Argon2id** master-password encryption for saved credentials and private keys. Press `Ctrl+Shift+L` anytime to lock the workbench and scrub unlocked keys and cached elevation passwords from RAM.
- **Shortcuts**: Customize all default bindings in **Settings -> Shortcuts**.
- **Active-Connection Tray Guard**: Closing the main window while remote sessions or hosted daemons (`MyDesk`, `myterm-mydesk-svc`, `Relay`) are active triggers a 4-action dialog allowing you to **Run in System Tray**, **Keep Service Running**, **Stop Service & Quit**, or **Cancel**.

![Active Connection Tray Guard](../../images/manual/11_active_connection_tray_guard.png)
