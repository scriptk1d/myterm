# Composable Modular Workbench Architecture & AI Assembly Guide

`myterm` provides a zero-coupled, composable native GPU desktop workbench architecture designed so developers and AI coding agents can assemble custom, single-binary desktop tools in ~25 lines of declarative Go code.

## Four-Layer Architecture

1. **Layer 1 — Atomic UI & Pure Domain Engines (`pkg/*` + external `nothing` UI kit)**:
   - Pure-Go (`CGO_ENABLED=0`) protocol, cryptography, terminal emulation (`pkg/vtterm`), KeePass KDBX 3.1/4.x (`pkg/keepass`), TOTP (`pkg/totp`), CryptoLab (`pkg/cryptolab`), VNC/RDP (`pkg/remotedesk`), MyDesk E2EE (`pkg/mydesk`), Network Topology & GeoIP (`pkg/nettopo`, `pkg/geoip`), Libvirt XDR RPC (`pkg/libvirt`), WireGuard (`pkg/wireguard`), S3 Cloud (`pkg/s3vendor`), Serial/Framing (`pkg/framer`), Relay/HTTP Share (`pkg/relay`, `pkg/httpfileshare`), Process/Container Ops (`pkg/procman`, `pkg/containerctl`), Automation (`pkg/playbook`, `pkg/migration`, `pkg/asciicast`), and Diff/KV (`pkg/textdiff`, `pkg/kvtree`) engines.
2. **Layer 2 — 16 Zero-Coupled Feature Modules (`modules/*`)**:
   - Self-contained feature packages implementing `wb.Module`.
   - **Zero Horizontal Import Rule**: `modules/<A>` never imports `modules/<B>` (enforced by AST tests). Modules declare UI slots, launchers, commands, scoped persistence, and optional typed capabilities.
3. **Layer 3 — Workbench Kernel (`pkg/wb`)**:
   - Domain-agnostic orchestrator managing window lifecycle, adaptive 5-zone UI slots (auto-collapsing unused rails to zero chrome), multi-tab & side-by-side split workspace, AES-256-GCM scoped module storage, 4-locale i18n (`en`, `zh-CN`, `zh-TW`, `ja`), background task scheduler, CLI daemon hooks, and the generic Capability Broker (`wb.Provide[T]`, `wb.Use[T]`, `wb.UseAll[T]`).
4. **Layer 4 — Declarative App Assemblies (`cmd/*`)**:
   - Minimal `main.go` files selecting an arbitrary subset of modules. Unused modules are eliminated at link time by the Go compiler.

## Complete 16-Module Catalog

| Module Import Path | Provided Capabilities | Consumed Capabilities | UI Slots & Role |
| :--- | :--- | :--- | :--- |
| `myterm/modules/term` | `wb.TerminalSinkCap` | — | Center GPU VT terminal tab + smooth animated cursor + settings |
| `myterm/modules/quickcmd` | — | `wb.TerminalSinkCap` (falls back to clipboard) | `SlotRight` or `SlotBottom` quick commands & `{{param}}` templates |
| `myterm/modules/remote` | `wb.TerminalSinkCap`, `wb.VFSProviderCap`, `wb.URIOpenerCap` | `wb.CredentialProviderCap` | `SlotLeft` bookmarks + `ssh://`, `sftp://`, `vnc://`, `rdp://` tabs |
| `myterm/modules/mydesk` | `wb.URIOpenerCap` | `wb.CredentialProviderCap` | MyDesk E2EE Host Server, Remote Viewer, and `--mydesk-relay` CLI |
| `myterm/modules/filer` | `wb.URIOpenerCap` | `wb.VFSProviderCap`, `wb.CryptoServiceCap`, `wb.TerminalSinkCap` | Local + mounted SFTP/S3 file browser with preview & search |
| `myterm/modules/nettopo` | — | — | Proportional-zoom NIC/Gateway/Peer topology graph + GeoIP MMDB + TCP probe |
| `myterm/modules/s3cloud` | `wb.VFSProviderCap`, `wb.URIOpenerCap` | `wb.CredentialProviderCap` | Multi-vendor S3 (AWS, R2, OSS, COS, MinIO) & WebDAV/FTP bucket mounter |
| `myterm/modules/kvm` | `wb.URIOpenerCap` | `wb.URIOpenerCap` | Pure-Go KVM/Libvirt hypervisor manager, virtual NIC/console & XML architect |
| `myterm/modules/wireguard` | — | — | Pure-Go userspace netstack & system TUN WireGuard tunnel studio |
| `myterm/modules/cryptolab` | `wb.CryptoServiceCap` | — | Hashing, AEAD encryption, KDF, and encoding pipeline studio |
| `myterm/modules/serialpkt` | `wb.URIOpenerCap` | — | Hardware UART serial ports, Raw TCP/UDP bus, CRC16-Modbus & Hex frame spy |
| `myterm/modules/tunnels` | — | — | Cross-protocol TCP/UDP/Serial relay bridges & temporary HTTP file server |
| `myterm/modules/opsmon` | — | `wb.TerminalSinkCap` | Live OS processes, listening sockets, Docker/Podman containers & systemd/tmux |
| `myterm/modules/automation` | — | `wb.TerminalSinkCap`, `wb.URIOpenerCap` | DevOps multi-step playbooks, SSH/CSV session importer & `.cast` player |
| `myterm/modules/keepass` | `wb.CredentialProviderCap`, `wb.URIOpenerCap` | `wb.CryptoServiceCap`, `wb.URIOpenerCap` | KDBX 3.1/4.x password vault + live RFC 6238 TOTP generator |
| `myterm/modules/editor` | — | — | Encrypted scratchpad notes, Myers text diff viewer & JSON/KV tree inspector |

## Ready-to-Build Preset Assemblies

- **Minimal Terminal + Quick Commands**: `CGO_ENABLED=0 go build ./cmd/quickterm`
- **SSH & Graphical Remote Desktop**: `CGO_ENABLED=0 go build ./cmd/remotedesk`
- **MyDesk E2EE Client / Host / Relay**: `CGO_ENABLED=0 go build ./cmd/mydesk-app`
- **Standalone File Browser**: `CGO_ENABLED=0 go build ./cmd/filer-app`
- **CryptoLab + KeePass Vault**: `CGO_ENABLED=0 go build ./cmd/ciphervault`
- **Network Topology & GeoIP Studio**: `CGO_ENABLED=0 go build ./cmd/nettopo-app`
- **KVM Virtualization Studio**: `CGO_ENABLED=0 go build ./cmd/kvm-studio`
- **Serial & Hex Bus Analyzer**: `CGO_ENABLED=0 go build ./cmd/serial-analyzer`
- **Full 16-Module Workbench**: `CGO_ENABLED=0 go build ./cmd/myterm-next`
