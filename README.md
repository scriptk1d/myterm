<div align="center">

<img src="./assets/icon.png" alt="myterm logo" width="96" height="96" />

# myterm

**Composable Native GPU Operations Workbench & All-in-One Connectivity Suite — Multi-Protocol Terminal, File & S3 Manager, Zero-Trust E2EE Remote Desktop, KVM Virtualization, Live Network Topology, Packet Dissector & KeePass Vault in Pure Go (`CGO_ENABLED=0`)**

[![CI](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/myterm?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/myterm/releases)
[![License](https://img.shields.io/badge/License-MIT%20NO%20Anthropic%20%26%20MITNC--1.1-red)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

[Wiki (EN)](https://github.com/scriptk1d/myterm/wiki) · [中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home) · [Docs (EN)](./docs/en/README.md) · [中文文档](./docs/zh-CN/README.md) · [AI Build Guide (`AGENTS.md`)](./AGENTS.md) · [Releases](https://github.com/scriptk1d/myterm/releases)

</div>

---

`myterm` is both:
1. **A ready-to-run, single-binary native GPU workstation** replacing a fragmented stack of separate SSH clients, SFTP/S3 browsers, remote desktop tools, KVM consoles, network topology/packet analyzers, and credential vaults across **Windows**, **macOS**, and **Linux** (`100%` pure Go, `CGO_ENABLED=0`, zero Electron/WebView, zero external `.so`/`.dll`/`.dylib`).
2. **A zero-coupled composable desktop workbench monorepo (`pkg/wb` + 16 `modules/*`)** where any developer or AI coding agent can assemble a custom, purpose-built native GPU tool (such as a minimal Quick-Command Terminal, a standalone E2EE Remote Desktop tool, a standalone File Browser, or a Cryptography + KeePass Studio) in **~25 lines of Go**, with unused menus, panels, hotkeys, and protocol drivers completely unmounted.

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

## What You Can Do (`16` Pluggable Feature Modules)

| Area | Modules | Highlights | Guide |
| :--- | :--- | :--- | :--- |
| **Terminal & SSH** | `term`, `remote`, `serialpkt` | Pure-Go GPU VT520 terminal, smooth glide/breathing cursor, SSHv2 (`ControlMaster`, jump hosts, Vault SSH Agent), Telnet, local/remote UART serial, N-ary split panes, detached OS windows, and `500+` themes | [SSH Guide](./docs/en/guides/ssh-client.md) |
| **Files & Multi-Cloud S3** | `filer`, `s3cloud` | Unified local & remote VFS File Browser for SFTP, 10-vendor S3 (AWS, R2, OSS, COS, GCS, MinIO, etc.), WebDAV, FTP/FTPS, TFTP, and pure-Go Rsync v27 with multi-select drag-and-drop | [Files & S3 Guide](./docs/en/guides/files-and-s3.md) |
| **Remote Desktop (`MyDesk`, `RDP` & `VNC`)** | `mydesk`, `remote` | Zero-trust `X25519 + ChaCha20-Poly1305` E2EE remote desktop (client, host server, Windows `LocalSystem` service, LAN discovery, 4-stage UDP P2P traversal, public relay, file clipboard), plus native RDP & VNC clients | [MyDesk Guide](./docs/en/guides/mydesk.md) |
| **Host Ops, Topology & Packet Dissector** | `opsmon`, `nettopo`, `serialpkt` | Live SSH NIC, route-gateway, and listener topology with GeoIP badges; 1-click scoped `tcpdump`/`dumpcap` streaming into the L2–L7 Packet Dissector; Process/Port Manager, Docker/Podman/K8s, `systemd`, `tmux`, and `cron` | [Topology & Capture Guide](./docs/en/guides/remote-topology-capture.md) |
| **KVM / Libvirt Virtualization** | `kvm` | Manage local & remote KVM hypervisors over pure-Go Libvirt XDR RPC, open embedded VNC and multi-port Serial/VirtIO consoles, hot-mount ISOs, manage snapshots, and provision VMs | [KVM & Keyring Guide](./docs/en/guides/kvm-and-keyring.md) |
| **WireGuard, Tunnels & Web Sharing** | `wireguard`, `tunnels` | Userspace `netstack` & system TUN WireGuard mesh, multi-hop proxy chains (`SOCKS5`/`HTTP`/`TLS`/`WS`/`SSH`), Cloudflare Tunnel, and hardened temporary web screen/file sharing | [Tunnels & Sharing Guide](./docs/en/guides/tunnels-and-sharing.md) |
| **CryptoLab, KeePass & Automation** | `cryptolab`, `keepass`, `quickcmd`, `automation`, `editor` | 82-operation CryptoLab recipe pipelines, native KeePass `.kdbx` (3.1/4.x Argon2id/Argon2d/ChaCha20) + live 1s RFC 6238 TOTP keyring, QuickBar macros, executable Markdown notes, Playbooks, and Cluster Batch Runner | [Modular Workbench Guide](./docs/en/guides/modular-workbench.md) |

---

## Build Your Own Native GPU Tool in ~25 Lines (AI-Friendly Composable Architecture)

Every feature in `myterm` is decoupled into an independent `modules/<name>` package with **zero horizontal imports** (enforced in CI via Go AST verification). The Workbench Kernel (`pkg/wb` + `pkg/workbench`) automatically orchestrates windowing, 5-zone drag-docking (collapsing unused docks to `0px`), themes, 4-locale i18n, AES-256-GCM vault isolation, and typed cross-module capabilities (`TerminalSinkCap`, `CredentialProviderCap`, `VFSProviderCap`, `CryptoServiceCap`, `URIOpenerCap`).

```go
package main

import (
	"log"

	"myterm/modules/quickcmd"
	"myterm/modules/term"
	"myterm/pkg/wb"
)

func main() {
	if err := wb.Run(wb.AppSpec{
		ID:    "quickterm",
		Title: "QuickTerm",
		Modules: []wb.Module{
			term.New(term.WithAutoOpen(true), term.WithSmoothCursor(true)),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
		},
	}); err != nil {
		log.Fatal(err)
	}
}
```

### Included Standalone Preset Tools (`cmd/*`)

| Preset Target | Command to Build (`CGO_ENABLED=0`) | Mounted Modules |
| :--- | :--- | :--- |
| **`myterm`** (Full Suite) | `CGO_ENABLED=0 go build -trimpath -o myterm .` | All 16 `modules/*` |
| **`QuickTerm`** | `CGO_ENABLED=0 go build -trimpath -o quickterm ./cmd/quickterm` | `term` + `quickcmd` |
| **`RemoteDesk`** | `CGO_ENABLED=0 go build -trimpath -o remotedesk ./cmd/remotedesk` | `remote` + `quickcmd` + `keepass` |
| **`MyDesk`** | `CGO_ENABLED=0 go build -trimpath -o mydesk-app ./cmd/mydesk-app` | `mydesk` (Client, Host Server & `--mydesk-relay`) |
| **`MyFiler`** | `CGO_ENABLED=0 go build -trimpath -o filer-app ./cmd/filer-app` | `filer` (Full-Workspace File Manager) |
| **`CipherVault`** | `CGO_ENABLED=0 go build -trimpath -o ciphervault ./cmd/ciphervault` | `cryptolab` + `keepass` |
| **`NetTopo`** | `CGO_ENABLED=0 go build -trimpath -o nettopo-app ./cmd/nettopo-app` | `nettopo` (Topology, GeoIP & Path Auditor) |
| **`KVMStudio`** | `CGO_ENABLED=0 go build -trimpath -o kvm-studio ./cmd/kvm-studio` | `kvm` (Libvirt Virtualization Studio) |
| **`MySerial`** | `CGO_ENABLED=0 go build -trimpath -o serial-analyzer ./cmd/serial-analyzer` | `serialpkt` + `cryptolab` + `quickcmd` |

Point your AI coding assistant at **[`AGENTS.md`](./AGENTS.md)** or read the **[Composable Modular Workbench Guide](./docs/en/guides/modular-workbench.md)** to assemble custom combinations or author new `wb.Module` extensions in minutes.

---

## Quick Start

### 1. Download & Run

Download the latest installer or portable archive for **Windows**, **macOS**, or **Linux** from **[GitHub Releases](https://github.com/scriptk1d/myterm/releases)** — launch directly with no external runtime installation required.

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

- **[AI & Custom Tool Assembly Playbook (`AGENTS.md`)](./AGENTS.md)** — Build custom native GPU tools or new `wb.Module` packages with AI
- **[Product Overview](./docs/en/overview.md)** — How the 5-zone composable workbench is organized
- **[Getting Started](./docs/en/getting-started.md)** — 5-minute installation, Vault setup, and first connection
- **[Scenario Guides](./docs/en/README.md#guides-scenario-walkthroughs)** — 7 step-by-step walkthroughs including custom modular tool assembly
- **[Feature Manual](./docs/en/README.md#manual-modular-feature-reference)** — 8 modular chapters covering every panel, protocol, and setting
- **[Security & Permissions](./docs/en/security-and-permissions.md)** — Encryption model and least-privilege elevation guide
- **[Troubleshooting](./docs/en/troubleshooting.md)** & **[FAQ](./docs/en/faq.md)** — Symptom-based fixes and common questions
- **[Technical Reference, Architecture & Testing](./docs/en/reference.md)** — System architecture (`docs/ARCHITECTURE.md`), CLI flags, URI schemes, build & test commands
- **[Release History](./docs/features/RELEASE_HIGHLIGHTS.md)** · **[Contributing](./CONTRIBUTING.md)** · **[Security Policy](./SECURITY.md)**

---

## License & Copyright

Copyright © 2026 **scriptk1d** ([GitHub](https://github.com/scriptk1d) · [X](https://x.com/scriptk1d)).

This project is governed cumulatively under **both** of the following source-available licenses (see [`LICENSE`](./LICENSE)):

1. **[MIT License](./LICENSES/MIT.txt)** — Standard permissive MIT terms.
2. **[MIT + NO CLAUDE License (`MITNC-1.0`)](./LICENSES/MITNC-1.0.txt)** ([upstream](https://github.com/the-shop/mitnc)) — MIT-style permissive terms that reserve all rights (including TDM under EU 2019/790 Art. 4(3)) against Anthropic, PBC, its affiliates, and Anthropic AI models/services.
