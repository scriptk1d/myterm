# Product Overview

> **Language**: English | [简体中文](../zh-CN/overview.md) · [Back to Docs Home](./README.md)

**MyTerm** is a single-binary, zero-CGO (`CGO_ENABLED=0`) cross-platform GPU workbench built with Go and MyGo. It brings together terminal sessions, remote file and S3 management, zero-trust remote desktop, host diagnostics, live network topology and packet analysis, tunneling, virtualization, and cryptography tooling inside one native executable with zero external runtime library dependencies (`.so`, `.dll`, or `.dylib`).

![MyTerm GPU Workbench Overview](../images/manual/01_workbench_overview.png)

## Six Core Capability Domains

| Domain | What You Can Do | Primary Entry |
| :--- | :--- | :--- |
| **Multi-Protocol Terminal & Serial Bus** | Run SSHv2 (with `ControlMaster` multiplexing and Vault SSH Agent), Local PTY/ConPTY, Telnet, WSL, and local/remote hardware UART Serial sessions in a pure-Go `vtterm` GPU engine (`500+` themes, Kitty Graphics, `OSC 133` command blocks, Hex bus frame analyzer). | [SSH Client Guide](./guides/ssh-client.md) |
| **Graphical Remote Desktop** | Control Linux, Windows, and macOS hosts with **MyDesk** (`X25519 + ChaCha20-Poly1305` E2EE, 4-stage UDP P2P NAT traversal, bidirectional file clipboard, Windows UIPI/Winlogon recovery), plus native **RDP** and **VNC** clients. | [MyDesk Guide](./guides/mydesk.md) |
| **Files & Multi-Vendor S3** | Browse local and remote filesystems side by side in `Filer`, manage 10 S3-compatible clouds (AWS, Cloudflare R2, Aliyun OSS, Tencent COS, GCS, Backblaze B2, MinIO, etc.), run pure-Go **Rsync v27** delta sync, and stream `.tar.gz`/`.zip` archives. | [Files & S3 Guide](./guides/files-and-s3.md) |
| **Host Ops, Remote Topology & Packet Dissector** | Inspect host telemetry, processes/ports, services, containers, and logs; visualize live **SSH Remote Host NIC, Route-Gateway & Peer Topology** on an infinite ReactFlow-style canvas; and capture live traffic into the built-in L2–L7 **Packet Analyzer**. | [Remote Topology & Capture Guide](./guides/remote-topology-capture.md) |
| **WireGuard Mesh, Tunnels & Web Sharing** | Run a built-in pure-Go **WireGuard Mesh** server and userspace/TUN client, chain multi-hop proxies (`wg://`, `ssh://`, `socks5://`, `http://`), launch Cloudflare Tunnels, and share local screens or directories over hardened temporary web links. | [Tunnels & Sharing Guide](./guides/tunnels-and-sharing.md) |
| **Virtualization, CryptoLab & Keyring** | Manage local and remote **KVM/Libvirt** hypervisors over pure-Go XDR RPC (embedded VNC, serial console, Guest SSH jump, live ISO mount, snapshots), run 82-operation **CryptoLab** pipelines, and bind credentials directly from **KeePass (`.kdbx`)**. | [KVM & Keyring Guide](./guides/kvm-and-keyring.md) |

## Workbench Architecture: "Everything Is a Window"

MyTerm's interface adapts smoothly from widescreen engineering stations down to narrow sidebars (`< 252px`):

- **Five Dockable Zones**: Left Top (`Explorer` / `Filer`), Left Bottom (`QuickBar`), Center Multi-Pane Split Canvas, Right Top (`Host Info` / `Outline`), and Right Bottom (`Containers & VMs` / `Tunnels` / `Toolkit`).
- **Floating Tool Windows**: Any docked tool panel (including the **Packet Analyzer**) can pop out into a draggable, resizable, shadeable, maximizable floating sub-window and dock back into any zone.
- **Floating Main-View Tabs (`v2.3.5`)**: Any main workspace tab—SSH terminal, local shell, Remote Host Topology, Editor, or S3 browser—can detach into an independent floating window via the tab float icon, tab context menu, or drag-to-workspace without interrupting active sessions.
- **Workspace Profiles**: Save and switch custom layouts from **Profiles** in the window header.

![SSH Remote Host Live Topology & Floating Packet Analyzer](../images/manual/25_remote_topo_floating_packet_zorder.png)

## Who Uses MyTerm?

- **SREs & Infrastructure Engineers** who want SSH, SFTP, live NIC/route topology, packet capture, WireGuard mesh, and KVM management in one fast native tool instead of juggling six separate apps.
- **Developers & Embedded Engineers** who work across remote Linux servers, Docker/K8s workloads, S3 buckets, and local or remote UART serial buses.
- **IT & Support Teams** who need zero-trust E2EE remote desktop (`MyDesk`) with LAN discovery, NAT traversal, and Windows UAC/RDP self-healing.

## Composable Modular Workbench: Assemble Custom Tools in ~25 Lines

Every subsystem in MyTerm is packaged as a zero-coupled `wb.Module` under `modules/*` (`term`, `quickcmd`, `remote`, `mydesk`, `filer`, `nettopo`, `s3cloud`, `kvm`, `wireguard`, `cryptolab`, `serialpkt`, `tunnels`, `opsmon`, `automation`, `keepass`, `editor`). Teams and AI coding assistants can build purpose-built standalone native GPU tools (`cmd/quickterm`, `cmd/remotedesk`, `cmd/mydesk-app`, `cmd/filer-app`, `cmd/ciphervault`, `cmd/nettopo-app`, `cmd/kvm-studio`, `cmd/serial-analyzer`) where unmounted features leave zero unused menus or dock bars. See the [Modular Workbench Guide](./guides/modular-workbench.md) and [`AGENTS.md`](../../AGENTS.md).

Next step: follow [Getting Started](./getting-started.md) to install MyTerm and open your first session.
