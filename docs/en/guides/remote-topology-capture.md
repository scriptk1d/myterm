# Guide: Remote Host Topology & Interactive Packet Capture

> **Language**: English | [简体中文](../../zh-CN/guides/remote-topology-capture.md) · [Back to Docs Home](../README.md)

Introduced in `v2.3.5`, **Remote Host Topology** lets you inspect every network interface, routing gateway, listening port, and active remote peer of a live SSH host on an interactive ReactFlow-style canvas—and launch scoped `tcpdump` captures straight into MyTerm's Wireshark-grade **Packet Analyzer**.

## 1. Open Live Topology from Any Active SSH Session

You can launch Remote Host Topology from one unified entry point:

- Click **Network Topology** on the active SSH session toolbar, or
- Open **Tools -> Network -> Remote Host Topology**, or
- Press `Ctrl+K` (Command Palette) and run **Remote Host Topology**.

MyTerm executes a single **read-only** SSH probe (`ip -j -s addr`, `ip -j route show table all`, `ip -6 -j route`, `ip -j neigh`, `ss -tunapH`, with `ifconfig`/`netstat`/`arp` fallbacks) and builds a 4-level collapsible tree:

`Host -> NIC (IP / Live RX·TX) -> Gateway / Next-Hop / Listeners -> Remote Peer IP (Port & Protocol)`

In `v2.3.5-beta.9+`, inbound connections attach cleanly to their matching listening port nodes, and Linux hosts without `ss`/`netstat` automatically fall back to pure `/proc/net/*` socket and process discovery.

![SSH Remote Host Live Network Topology](../../images/manual/23_remote_host_topology_live.png)

![Inbound-on-Listener Topology & Dual-Stack Deduplication](../../images/manual/29_remote_topo_inbound_on_listener.png)

## 2. Navigate, Filter & Focus Dense Hosts

- **Pan, Zoom & Arrange**: Drag blank canvas to pan, drag any node freely in 2D (Bezier curves and protocol pills stay locked at 120 FPS), and use `Ctrl+Wheel` for cursor-anchored canvas-only zoom. Pan, zoom, node offsets, and collapse state persist across 5-second auto-refreshes.
- **Arbitrary-Level Collapse**: Click any `−` / `+N` badge on a Host, NIC, Gateway, or grouped Listener card to collapse or expand that subtree. Hosts with `> 4` listeners per NIC or `> 8` NICs automatically group idle NICs and dense listeners to keep the canvas legible.
- **Filter & Focus**: Use the top toolbar to filter by direction (`All`, `Outbound`, `Inbound`, `Listening`) or search by NIC, gateway, IP, or port. Click any node to open the **Node Inspector** (right sidebar) and toggle **Focus NIC**, **Listeners Only**, or **Focus Peer IP**.
- **Float as Independent Window (`v2.3.5-beta.8+`)**: Click the float icon on the tab strip to pop the topology view out alongside your SSH terminal.

![Light Theme Peer Inspector & Matched Route](../../images/manual/24_remote_topo_light_inspector.png)

## 3. Capture Scoped Traffic with Least-Privilege Elevation

Click any NIC, Gateway, Listener, or Peer node (or right-click it) and choose **Capture Traffic**:

1. **Try-First Execution**: MyTerm first attempts cached credentials, direct unprivileged `tcpdump` (`root`, `cap_net_raw`, or `pcap` group), or passwordless `sudo -n` before asking for a password.
2. **Elevation Modal (When Needed)**: If sudo authentication is required, choose between:
   - **Least-Privilege (`setcap`, Recommended)**: Grants `cap_net_raw,cap_net_admin=eip` to `tcpdump` once so future captures on that host require no password (automatically falls back to `sudo -S` on `nosuid`/read-only filesystems).
   - **One-Shot `sudo -S`**: Pipes the password over memory-only stdin without echoing or touching disk.
3. **Unsupported Host Degradation**: If `tcpdump` or `sudo` is missing, or the user lacks sudoers / runs under `NoNewPrivs`, MyTerm displays a clear diagnostic banner and lets you copy the exact scoped `tcpdump` command instead of looping prompts.
4. **SSH Self-Loopback Protection**: Enabled by default (`and not (host <ssh_client_ip> and port <ssh_port>)`) to prevent recursive capture storms.

![Remote Capture Least-Privilege Elevation Modal](../../images/manual/27_remote_topo_elevate_modal.png)

## 4. Analyze Live Frames in Packet Analyzer

Captured frames stream live into the dockable/floatable **Packet Analyzer** (`PanelPacket`) with pre-filled `Interface`, `Host`, `Port`, `Protocol`, `CustomBPF`, and `ExcludeSSHPort` parameters. Inspect L2–L7 protocol trees, follow TCP/UDP streams, apply Wireshark-style display filters, and export `.pcap` files for offline review.

![Floating Packet Analyzer with Filter Handoff](../../images/manual/26_remote_topo_packet_float_en.png)

For privilege details and edge cases, see [Security & Permissions](../security-and-permissions.md) and [Troubleshooting](../troubleshooting.md).
