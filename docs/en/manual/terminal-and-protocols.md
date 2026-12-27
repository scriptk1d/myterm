# Manual: Terminal Engine, Multi-Protocol Connections & Hex Bus Analyzer

> **Language**: English | [简体中文](../../zh-CN/manual/terminal-and-protocols.md) · [Back to Docs Home](../README.md)

## Multi-Protocol Session Management

### Quick-Connect, Wizard & Explorer Tree

- **One-Line Quick-Connect**: Supports shorthand (`ops@host:port`), full `ssh ...` CLI strings, and all URI schemes (`ssh://`, `sftp://`, `mydesk://`, `rdp://`, `vnc://`, `libvirt+ssh://`, `serial://`, `s3s://`, `rsync://`, `tcp://`, `udp://`, `ws://`).
- **New / Edit Multi-Protocol Session (`Ctrl+N`)**: Categorized across **Remote Shell**, **Desktop**, **File Transfer**, **Serial / UART**, and **Raw Packet**, with a dedicated **Route & Tunnel** tab for WireGuard (`wg://`), SSH ProxyJump, and SOCKS5/HTTP proxy chains. Blank titles automatically default to the target IP/hostname, serial port name, Device ID, VM name, or S3 bucket.
- **Unified Folder Tree & Seam Drag-and-Drop**: Supports per-folder protocol sub-categories, GPU dashed tree guide rails (`| ->`), `Ctrl/Cmd+Click` & `Shift+Click` multi-select, seam drag-and-drop reordering, and batch operations (**Open All**, **Pin/Unpin**, **Move**, **Export**, **Delete**).

![Unified Folder Protocol Tree Rails](../../images/manual/15_unified_folder_proto_tree_rails_and_drilldown.png)

## Pure-Go Virtual Terminal (`vtterm`)

- **Standards & Rendering**: Full ECMA-48 / VT520 / `xterm-256color` / 24-bit TrueColor support, Kitty Graphics Protocol, `OSC 7` (cwd tracking), `OSC 8` (hyperlinks), `OSC 52` (clipboard), `OSC 133` (semantic command blocks), `500+` themes, and `.cast` session playback.
- **Productivity Features**:
  - `Ctrl+Shift+F`: Scrollback buffer search.
  - **Terminal Paste Firewall**: Multi-line pastes trigger a confirmation guard (`Abort` primary, `Confirm & Paste` destructive) before hitting the PTY.
  - **Drag-and-Drop Upload**: Drop local files/folders onto the terminal or paste clipboard images (`Ctrl+Shift+V`) to upload automatically to the remote working directory.
  - **SSH Multiplexing & Agent**: Built-in `ControlMaster` connection reuse, `SSH_AUTH_SOCK` Vault SSH Agent, OpenSSH User Certificates (`-cert.pub`), and 3-attempt auto-reconnect cap.
  - **Windows ConPTY**: Supports `DECSET 9001` (`win32-input-mode`) for clean PowerShell double-click command execution.

## Hardware Serial (UART) & Network Bus Hex Frame Analyzer

![Hex Bus Analyzer and Tunnels](../../images/manual/09_hex_bus_analyzer_and_tunnels.png)

- **Local & Remote SSH Serial**: Connects to local `/dev/ttyUSB*`, `/dev/ttyACM*`, `COM*` ports or bridges remote Linux/Windows SSH host UART adapters directly into your local terminal or Hex analyzer (`baud`, `data`, `stop`, `parity`).
- **Raw TCP / UDP / WebSocket Hex Workbench**: Inspect framed RX/TX traffic in side-by-side Hex + ASCII view with timestamped frame headers, checksum verification, and **Single-Packet Replay** for embedded and industrial protocol debugging.
