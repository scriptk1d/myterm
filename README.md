<div align="center">

<img src="./assets/icon.png" alt="myterm logo" width="96" height="96" />

# myterm

**100% Pure-Go, Zero-CGO Cross-Platform GPU Workbench for Multi-Protocol Terminals, Native KVM/Libvirt Virtualization, S3 Object Storage, Zero-Trust E2EE Remote Desktop, KeePass/CryptoLab & Multi-Hop Tunnels**

[![CI](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/myterm?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/myterm/releases)
[![Go Version](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](./go.mod)
[![CGO](https://img.shields.io/badge/CGO-0%20(Pure%20Go)-2ea44f)](./build.sh)
[![License](https://img.shields.io/badge/License-MIT%20NO%20Anthropic%20%26%20MITNC--1.1-red)](./LICENSE)

**English** | [简体中文](./README.zh-CN.md)

[Wiki (EN)](https://github.com/scriptk1d/myterm/wiki) · [中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home) · [Docs (EN)](./docs/en/README.md) · [中文文档](./docs/zh-CN/README.md) · [Architecture](./docs/ARCHITECTURE.md) · [P2P Protocol](./docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md) · [`mydesk-c/` Daemon](./mydesk-c/README.md) · [Releases](https://github.com/scriptk1d/myterm/releases)

</div>

---

<p align="center">
  <img src="./docs/images/manual/01_workbench_overview.png" alt="myterm GPU Workbench Overview" width="94%" />
</p>

<p align="center">
  <img src="./docs/images/manual/19_kvm_libvirt_virtualization_studio.png" alt="Native Pure-Go KVM Libvirt Virtualization Studio" width="46.5%" />
  <img src="./docs/images/manual/21_kvm_embedded_vnc_and_serial_console.png" alt="SSH-Tunneled Embedded KVM VNC Desktop and HUD" width="46.5%" />
</p>

<p align="center">
  <img src="./docs/images/manual/23_remote_host_topology_live.png" alt="SSH Remote Host Live NIC, Route-Gateway and Peer Topology" width="46.5%" />
  <img src="./docs/images/manual/25_remote_topo_floating_packet_zorder.png" alt="Floating Main Tab and Unified Z-Order Packet Analyzer" width="46.5%" />
</p>

## Why myterm?

`myterm` is a single-binary, zero-CGO (`CGO_ENABLED=0`) native GPU operations & security workbench built with **Go 1.27** and **MyGo (`v1.0.0-beta.16`)**. It unifies terminal multiplexing, remote file & S3 object storage, zero-trust E2EE remote desktop (`MyDesk`), VNC/RDP, live SSH remote host network topology & packet dissection, WireGuard mesh networking, cryptography pipelines, KeePass `.kdbx` keyrings, container/host ops, and multi-hop network tunneling in one cohesive native executable with **zero external runtime `.so` / `.dll` / `.dylib` dependencies**.

---

## Core Capabilities at a Glance

| Domain | Highlights | Details |
| :--- | :--- | :--- |
| **Virtual Terminal (`vtterm`)** | In-house Pure-Go ECMA-48 / VT520 / `xterm-256color` / TrueColor engine, Kitty Graphics, `OSC 7/8/52/133`, `500+` themes, `.cast` player, floating main-view tabs | [Module 02](./docs/modules/02_vtterm_engine_and_terminal_ux.md) |
| **Protocols & Serial** | SSH (`ControlMaster` mux + `SSH_AUTH_SOCK` Vault agent), SFTP, Telnet, Raw TCP/UDP, Local PTY/`ConPTY`, UART Serial + `memfd` agent | [Module 03](./docs/modules/03_protocols_ssh_and_serial_bus.md) |
| **KVM / Libvirt (`pkg/libvirt`)** | Pure-Go Libvirt XDR RPC over local/SSH Unix socket (`0` `virsh`), tunneled Embedded VNC, `VIR_NET_STREAM` serial console, Guest SSH jump, Live ISO hot-mount, snapshots & Quick-Create VM Wizard | [Feature Guide](./docs/features/KEY_CAPABILITIES.md#7-native-pure-go-kvm--libvirt-virtualization-suite-pkglibvirt-libvirt--libvirtssh) |
| **MyDesk & Graphical** | `X25519 + ChaCha20-Poly1305` E2EE remote desktop (`DXGI` / `CoreGraphics` / Wayland / X11), 4-stage UDP P2P NAT traversal, VNC/RDP, file clipboard, `mydeskd` C11 daemon | [Module 04](./docs/modules/04_mydesk_and_graphical_remote_desktop.md) |
| **S3 & Pro File Manager** | 10 S3 cloud presets (AWS, R2, OSS, COS, GCS, B2, MinIO…), recursive folder sync, Presigned URLs, SFTP/WebDAV/FTP, pure-Go Rsync v27, `.tar.gz`/`.zip` | [Module 05](./docs/modules/05_storage_vfs_s3_and_file_transfer.md) |
| **CryptoLab & KeePass** | 82-op pure-Go cryptography & encoding recipe pipeline; KDBX 3.1/4.x vault (`Argon2id/d`, `ChaCha20`, `Twofish`) with `?keyring_id=` binding & TOTP | [Feature Guide](./docs/features/KEY_CAPABILITIES.md#1-visual-cryptography--keepass-keyring-v230) |
| **WireGuard, Tunnels & Web Share** | Built-in pure-Go WireGuard mesh (userspace & OS TUN), multi-hop SOCKS5/HTTP/SSH proxy chains, Cloudflare `cloudflared` Quick/Token/Access, hardened Web/Screen Share | [Module 06](./docs/modules/06_tunnels_relays_and_web_sharing.md) |
| **Ops, Remote Topology & PCAP** | Live SSH Remote Host NIC/Route-Gateway/Peer Topology with scoped `tcpdump` capture, dockable/floatable L2–L7 Packet Analyzer, `tcping`/TLS/SSH auditor, Docker/Podman/K8s/`systemd`/Windows Services/WSL/tmux/cron | [Module 07](./docs/modules/07_host_ops_containers_and_network_diagnostics.md) |
| **Automation & Vault** | Encrypted Vault + RAM enclave, Playbook Studio, `1..32`-worker Cluster Batch Runner with Myers diff, 130+ repo-subscribed snippets, OpenSSH/PuTTY/MobaXterm import | [Module 08](./docs/modules/08_security_vault_automation_and_utilities.md) |

> See the full breakdown in **[Documentation Hub (EN)](./docs/en/README.md)**, **[Key Capabilities](./docs/features/KEY_CAPABILITIES.md)**, and **[Release History](./docs/features/RELEASE_HIGHLIGHTS.md)**.

---

## Supported Platforms

Prebuilt binaries and installers are published automatically via GitHub Actions on every release tag:

| Platform | Architectures | Artifacts |
| :--- | :--- | :--- |
| **Linux** | `amd64`, `arm64`, `riscv64`, `loong64`, `386` | `.deb`, `.rpm`, `.tar.gz`, `PKGBUILD`, standalone zero-CGO archives |
| **Windows** | `amd64`, `arm64`, `386` | `myterm-setup-*.exe` (NSIS), `*-portable.zip`, standalone zero-CGO archives |
| **macOS** | `arm64` (Apple Silicon), `amd64` (Intel), `universal` | `.dmg`, `.app.zip` |
| **`mydeskd` (C11)** | `linux-{amd64,arm64,riscv64}`, `windows-amd64`, `darwin-{arm64,amd64,universal}` | Zero-dependency standalone relay & host daemons |
| **Remote Agent** | 17 OS/CPU targets | `myterm-agent-<os>-<arch>.gz` + `SHA256SUMS.txt` |

---

## Quick Start

### Build from Source (`CGO_ENABLED=0`)

Requires **Go 1.27+** (no C compiler needed for `myterm` itself).

```bash
git clone https://github.com/scriptk1d/myterm.git
cd myterm

# Build single self-contained binary
./build.sh
# Or directly:
CGO_ENABLED=0 go build -trimpath -o myterm .

./myterm --version
```

On Windows:

```powershell
.\build.ps1
# or build.bat
```

### Build the Standalone C11 `mydeskd` Relay / Host Daemon (Optional)

```bash
make -C mydesk-c CC=clang
make -C mydesk-c CC=clang test
```

### Common CLI Flags

| Flag | Description |
| :--- | :--- |
| `--connect <uri>` | Connect immediately on launch (e.g. `ssh://user@host:22`, `s3s://account.r2.cloudflarestorage.com/bucket?vendor=r2`, `rdp://host:3389`, `mydesk://804-612-937`, `libvirt+ssh://root@kvm-host:22/system?vm=ubuntu-2404&view=vnc`) |
| `--mode <mode>` | Initial view mode (`vt`, `split`, `hex`, `vfs`, `desktop`) |
| `--workdir <dir>` | Initial local shell working directory |
| `--zoom <scale>` | Initial UI zoom multiplier or percentage (`1.25x`, `125%`) |
| `--mydesk-relay <addr>` | Run headless zero-trust `MRLY v1` Public NAT Relay Hub (e.g. `0.0.0.0:21118`) |
| `--experimental` | Enable experimental extended features (remote SSH serial `memfd` agent, MYTP-1 Serial VFS, embedded TFTP/VNC daemons) |
| `--version` | Print version, author, repository, and license metadata |

---

## Documentation Index

- **[GitHub Wiki (EN)](https://github.com/scriptk1d/myterm/wiki)** · **[中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home)** — Complete browsable documentation with sidebar navigation
- **[Modular Documentation Hub (EN)](./docs/en/README.md)** · **[中文文档目录](./docs/zh-CN/README.md)** — Overview, Getting Started, 6 Guides, 8 Modular Manual chapters, Security & Permissions, Troubleshooting & FAQ
- **[Illustrated User Manual (Legacy Single-File)](./docs/USER_MANUAL.md)** — Annotated screenshot manual
- **[Detailed Key Capabilities](./docs/features/KEY_CAPABILITIES.md)** — Complete technical feature matrix
- **[Release History & Milestones](./docs/features/RELEASE_HIGHLIGHTS.md)** — Version-by-version engineering changelog
- **[Master Architecture Guide](./docs/ARCHITECTURE.md)** & **[Module Design Docs](./docs/modules/01_app_entry_and_workbench_ui.md)** — Internal design, protocols, and GPU UI contracts
- **[P2P Traversal & Relay Protocol](./docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md)** — `MRLY v1`, `MUDP v1`, and `MRDP v1` wire specification
- **[Contributing Guide](./CONTRIBUTING.md)** & **[Security Policy](./SECURITY.md)**

---

## Testing & Verification

```bash
# Static analysis & full Go test suite
CGO_ENABLED=0 go vet ./...
go test -count=1 -race ./...

# Standalone C11 relay & host tests
make -C mydesk-c test

# Cross-compile all 17 fileless remote agent targets
CGO_ENABLED=0 go run ./scripts/build_agents.go -tier all -out /tmp/myterm-agents
```

---

## License & Copyright

Copyright © 2026 **scriptk1d** ([GitHub](https://github.com/scriptk1d) · [X](https://x.com/scriptk1d)).

This project is governed cumulatively under **both** of the following source-available licenses (see [`LICENSE`](./LICENSE)):

1. **[MIT NO Anthropic License](./LICENSES/MIT-NO-ANTHROPIC.txt)** — Grants broad MIT-style permissions while strictly excluding Anthropic, PBC, its affiliates, and Anthropic AI models/services.
2. **[MIT + No Capture License (`MITNC-1.1`)](./LICENSES/MITNC-1.1.txt)** ([upstream](https://github.com/the-shop/mitnc)) — Reserves all rights (including TDM under EU 2019/790 Art. 4(3)) against Excluded Parties engaging in asymmetric research restrictions or VIP frontier gating.
