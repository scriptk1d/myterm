# MyTerm Documentation

> **Language**: English | [简体中文](../zh-CN/README.md) · [Documentation Architecture](../DOCS_ARCHITECTURE.md)

Welcome to the official **MyTerm** documentation (`v2.3.5`). MyTerm is a single-binary, zero-CGO (`CGO_ENABLED=0`) native GPU operations and connectivity workbench built with Go and MyGo.

![MyTerm GPU Workbench Overview (v2.3.5-beta.10)](../images/manual/01_workbench_overview.png)

![SSH Remote Host Live Topology — Inbound-on-Listener (v2.3.5-beta.10)](../images/manual/29_remote_topo_inbound_on_listener.png)

## Choose Your Path

| Section | Best For | Start Here |
| :--- | :--- | :--- |
| **Overview** | Understanding what MyTerm does and how the workbench is organized | [Product Overview](./overview.md) |
| **Getting Started** | Installing MyTerm, securing your vault, and opening your first session in 5 minutes | [Getting Started](./getting-started.md) |
| **Guides** | End-to-end walkthroughs for real-world ops and engineering workflows | See the 6 guides below |
| **Manual** | Exhaustive module-by-module configuration, panels, and options | See the 8 manual chapters below |
| **Security & Permissions** | Vault encryption, zero-trust E2EE, and least-privilege elevation (`UAC` / `setcap` / `sudo -S`) | [Security & Permissions](./security-and-permissions.md) |
| **Troubleshooting & FAQ** | Symptom-driven diagnostics and conceptual answers | [Troubleshooting](./troubleshooting.md) · [FAQ](./faq.md) |
| **Reference & Architecture** | Upstream system architecture, P2P protocol specs, CLI flags, shortcuts, and URI schemes | [Technical Reference](./reference.md) |
| **Changelog** | Release history and engineering milestones | [Release Highlights](../features/RELEASE_HIGHLIGHTS.md) |

## Guides (Scenario Walkthroughs)

1. [Replacing Your Everyday SSH Client](./guides/ssh-client.md) — Multi-protocol sessions, jump hosts, Vault SSH Agent, split panes, and QuickBar.
2. [Zero-Trust Remote Desktop (MyDesk)](./guides/mydesk.md) — LAN discovery, E2EE streaming, 4-stage UDP P2P traversal, file clipboard, and Windows UIPI.
3. [Cross-Host File Management & Object Storage](./guides/files-and-s3.md) — Unified `Filer` VFS, multi-vendor S3 workbench, drag-and-drop, and pure-Go Rsync v27.
4. [Remote Host Topology & Interactive Packet Capture](./guides/remote-topology-capture.md) — Live SSH NIC/route-gateway/peer topology tree, arbitrary-level collapsing, least-privilege elevation, and Packet Analyzer handoff.
5. [WireGuard Mesh, Tunnels & Temporary Web Sharing](./guides/tunnels-and-sharing.md) — Userspace WireGuard mesh, multi-hop proxy chains, Cloudflare Tunnel, and hardened web/file sharing.
6. [KVM/Libvirt Virtualization, CryptoLab & KeePass Keyring](./guides/kvm-and-keyring.md) — Pure-Go Libvirt XDR management, embedded VNC/serial consoles, 82-op CryptoLab pipelines, and `.kdbx` credential binding.

## Manual (Modular Feature Reference)

1. [Workbench, Floating Tabs & Global Settings](./manual/workbench-and-settings.md)
2. [Terminal Engine, Multi-Protocol Connections & Hex Bus Analyzer](./manual/terminal-and-protocols.md)
3. [Graphical Remote Desktops (MyDesk, RDP & VNC)](./manual/remote-desktop.md)
4. [Files, SFTP, Multi-Vendor S3 & Pure-Go Rsync](./manual/files-and-storage.md)
5. [Host Operations, Remote Network Topology & Packet Analyzer](./manual/host-ops-and-network.md)
6. [WireGuard Mesh, Proxy Chains, Cloudflare Tunnel & Web Sharing](./manual/tunnels-and-sharing.md)
7. [KVM/Libvirt Virtualization Studio, CryptoLab & KeePass Keyring](./manual/virtualization-and-security.md)
8. [Automation: QuickBar, Executable Markdown Notes, Playbooks & Cluster Batch Runner](./manual/automation.md)
