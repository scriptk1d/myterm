# Manual: Host Operations, Remote Network Topology & Packet Analyzer

> **Language**: English | [简体中文](../../zh-CN/manual/host-ops-and-network.md) · [Back to Docs Home](../README.md)

## Host Telemetry, Processes, Services & Containers

- **Host Info Monitor**: Scroll-preserving (`0.0px` jump) live CPU, memory, disk, categorized NIC tree, `ethtool -p` physical port LED blinking, and live KVM guest telemetry when a KVM tab is active.
- **Process & Listening Port Manager**: Inspect local and remote processes, PIDs, listening TCP/UDP sockets, and kill/filter targets cleanly.

![Process and Port Manager](../../images/manual/06_process_port_manager.png)

- **Containers, VMs, Services & Scheduled Tasks**: Unified right-dock manager with asynchronous post-startup category counts covering **Docker / Podman**, **K8s Pods**, **VMs (Libvirt/KVM)**, **`systemd` / Windows Services (with UAC modal) / `launchd`**, **`tmux` / WSL**, and **Visual 5-Field Crontab / Scheduled Tasks**.

![Windows Services UAC Modal](../../images/manual/07_windows_services_uac_modal.png)

- **Visual Property & Log Tree (`Inspector`)**: Hierarchical JSON/YAML/log viewer with live search and filtering.

## SSH Remote Host Live Network Topology (`v2.3.5+`)

Launch from the SSH session toolbar, **Tools -> Network -> Remote Host Topology**, or Command Palette (`Ctrl+K`).

- **Read-Only Discovery**: Single SSH probe parsing NICs, routing tables (IPv4/IPv6 longest-prefix match), ARP/NDP neighbors, and active sockets/listeners with live RX/TX throughput deltas.
- **Infinite ReactFlow-Style Canvas**:
  - Blank-space drag to pan; free 2D node dragging with live Bezier curves and mid-edge protocol pills (`> 6` fan-out bundles auto-suppress redundant pills).
  - Cursor-anchored `Ctrl+Wheel` canvas-only zoom, **Fit**, and **Reset** controls.
  - Persistent pan, zoom, node offsets, and collapse state across 5-second auto-refreshes (context menus defer structural redraws for 15 seconds while live NIC throughput updates reactively).
  - Automatic grouping for high-density hosts (`> 4` listeners per NIC or `> 8` NICs).
- **Node Inspector & Context Menus**: Right-click any node or canvas for Expand/Collapse, Focus NIC / Listeners / Peer IP, Scoped Capture, Copy Address/Command, or Open in Floating/Standalone Packet Analyzer.

![SSH Remote Host Live Network Topology](../../images/manual/23_remote_host_topology_live.png)

![Light Theme Topology & Node Inspector](../../images/manual/24_remote_topo_light_inspector.png)

## Live Packet Analyzer (`PanelPacket`)

![Log Tree and Packet Analyzer](../../images/manual/08_log_tree_and_packet_analyzer.png)

Registered as a native dockable/floatable workbench window (`PanelPacket`):

- **Filter Handoff**: Receives `Interface`, `Host`, `Port`, `Protocol`, `CustomBPF`, `ExcludeSSHPort`, and `UseSudo` directly from Remote Host Topology nodes.
- **Wireshark-Grade Dissection**: L2–L7 protocol tree (`Ethernet`, `IPv4/IPv6`, `TCP/UDP/ICMP`, `DNS`, `HTTP`, `TLS SNI/Cert`, `SSH`), Wireshark-style display filter bar, **Follow Stream**, **Protocol Hierarchy & IO**, **Endpoints & Conversations**, Hex dump, live pause/clear, drag-and-drop `.pcap` offline analysis, and `.pcap`/`.csv` export.
- **Network Diagnostics**: Built-in `tcping`, TLS certificate inspector, and SSH crypto auditor.
