<div align="center">

<img src="./assets/icon.png" alt="myterm logo" width="96" height="96" />

# myterm

**All-in-One Cross-Platform Operations & Remote Connectivity Workbench — Terminal, File & S3 Manager, Remote Desktop, KVM Virtualization, Live Network Topology & Encrypted Keyring in One Native App**

[![CI](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/myterm?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/myterm/releases)
[![License](https://img.shields.io/badge/License-MIT%20NO%20Anthropic%20%26%20MITNC--1.1-red)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

[Wiki (EN)](https://github.com/scriptk1d/myterm/wiki) · [中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home) · [Docs (EN)](./docs/en/README.md) · [中文文档](./docs/zh-CN/README.md) · [Releases](https://github.com/scriptk1d/myterm/releases)

</div>

---

`myterm` replaces a cluttered stack of separate SSH clients, SFTP/S3 tools, remote desktop viewers, network diagnostics, and credential managers with a single fast, native desktop workbench for **Windows**, **macOS**, and **Linux**.

## Key Scenarios

<p align="center">
  <img src="./docs/images/manual/01_workbench_overview.png" alt="myterm Operations Workbench Overview" width="94%" />
</p>

<p align="center">
  <img src="./docs/images/manual/29_remote_topo_inbound_on_listener.png" alt="SSH Remote Host Live Network Topology & Inbound Listener Map" width="46.5%" />
  <img src="./docs/images/manual/25_remote_topo_floating_packet_zorder.png" alt="Floating Main Tabs & Dockable Packet Analyzer" width="46.5%" />
</p>

<p align="center">
  <img src="./docs/images/manual/19_kvm_libvirt_virtualization_studio.png" alt="KVM & Libvirt Virtualization Studio" width="46.5%" />
  <img src="./docs/images/manual/21_kvm_embedded_vnc_and_serial_console.png" alt="Embedded KVM VNC Desktop & Serial Console" width="46.5%" />
</p>

<p align="center">
  <img src="./docs/images/manual/24_remote_topo_light_inspector.png" alt="Light Theme & Route-Gateway Inspector" width="46.5%" />
  <img src="./docs/images/manual/28_unified_network_topology_wg.png" alt="Unified Network Topology & WireGuard Mesh" width="46.5%" />
</p>

## What You Can Do

| Area | Highlights | Guide |
| :--- | :--- | :--- |
| **Terminal & SSH** | Multi-protocol sessions (SSH, local shell, Telnet, serial UART), jump hosts, built-in SSH agent, split panes, floating tabs, and `500+` themes | [SSH Guide](./docs/en/guides/ssh-client.md) |
| **Files & Multi-Cloud S3** | Visual file manager for SFTP, S3 (AWS, R2, OSS, COS, GCS, MinIO, etc.), WebDAV, FTP, and incremental Rsync with drag-and-drop transfer | [Files & S3 Guide](./docs/en/guides/files-and-s3.md) |
| **Remote Desktop (MyDesk, RDP & VNC)** | End-to-end encrypted remote desktop with LAN discovery, NAT traversal, and file clipboard, plus built-in RDP and VNC clients | [MyDesk Guide](./docs/en/guides/mydesk.md) |
| **Host Ops, Topology & Packet Capture** | Live remote host NIC, route-gateway, and listener topology; 1-click scoped packet capture & analyzer; Docker, Podman, Kubernetes, `systemd`, `tmux`, and `cron` | [Topology & Capture Guide](./docs/en/guides/remote-topology-capture.md) |
| **KVM / Libvirt Virtualization** | Manage KVM hosts over SSH, open embedded VNC and serial consoles, hot-mount ISOs, take snapshots, and spin up VMs with a guided wizard | [KVM & Keyring Guide](./docs/en/guides/kvm-and-keyring.md) |
| **WireGuard, Tunnels & Sharing** | Built-in WireGuard mesh, multi-hop proxy chains, Cloudflare Tunnel, and 1-click temporary web file or screen sharing | [Tunnels & Sharing Guide](./docs/en/guides/tunnels-and-sharing.md) |
| **Vault, KeePass & Automation** | Local encrypted Vault, KeePass `.kdbx` keyring, CryptoLab pipelines, QuickBar snippets, Playbooks, and multi-host batch execution | [Automation Manual](./docs/en/manual/automation.md) |

---

## Quick Start

### 1. Download & Run

Download the latest installer or portable archive for **Windows**, **macOS**, or **Linux** from **[GitHub Releases](https://github.com/scriptk1d/myterm/releases)** — launch directly with no extra runtime installation required.

### 2. Open Your First Connection

Launch `myterm`, optionally set a Vault master password, and click **`+`** to connect to SSH, SFTP, S3, RDP, VNC, MyDesk, or KVM—or open a target straight from the command line:

```bash
myterm --connect ssh://user@host:22
```

### 3. Build from Source (Optional)

```bash
git clone https://github.com/scriptk1d/myterm.git && cd myterm
./build.sh   # Windows: .\build.ps1
```

For full CLI flags, supported architectures, `mydeskd` daemon builds, and test suites, see **[Technical Reference & Build Guide](./docs/en/reference.md)**.

---

## Documentation

Browse the complete bilingual documentation in **[GitHub Wiki (EN)](https://github.com/scriptk1d/myterm/wiki)** ([中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home)) or directly in this repository:

- **[Product Overview](./docs/en/overview.md)** — How the workbench is organized and what fits each task
- **[Getting Started](./docs/en/getting-started.md)** — 5-minute installation, Vault setup, and first connection
- **[Scenario Guides](./docs/en/README.md#guides-scenario-walkthroughs)** — 6 step-by-step walkthroughs for real-world ops workflows
- **[Feature Manual](./docs/en/README.md#manual-modular-feature-reference)** — 8 modular chapters covering every panel, protocol, and setting
- **[Security & Permissions](./docs/en/security-and-permissions.md)** — Encryption model and least-privilege elevation guide
- **[Troubleshooting](./docs/en/troubleshooting.md)** & **[FAQ](./docs/en/faq.md)** — Symptom-based fixes and common questions
- **[Technical Reference, Architecture & Testing](./docs/en/reference.md)** — CLI flags, URI schemes, architecture docs, build & test commands
- **[Release History](./docs/features/RELEASE_HIGHLIGHTS.md)** · **[Contributing](./CONTRIBUTING.md)** · **[Security Policy](./SECURITY.md)**

---

## License & Copyright

Copyright © 2026 **scriptk1d** ([GitHub](https://github.com/scriptk1d) · [X](https://x.com/scriptk1d)).

This project is governed cumulatively under **both** of the following source-available licenses (see [`LICENSE`](./LICENSE)):

1. **[MIT NO Anthropic License](./LICENSES/MIT-NO-ANTHROPIC.txt)** — Grants broad MIT-style permissions while strictly excluding Anthropic, PBC, its affiliates, and Anthropic AI models/services.
2. **[MIT + No Capture License (`MITNC-1.1`)](./LICENSES/MITNC-1.1.txt)** ([upstream](https://github.com/the-shop/mitnc)) — Reserves all rights (including TDM under EU 2019/790 Art. 4(3)) against Excluded Parties engaging in asymmetric research restrictions or VIP frontier gating.
