# Composable Modular Workbench Architecture

`myterm` is engineered as a **zero-coupled, composable native GPU workbench monorepo** (`CGO_ENABLED=0` pure Go). Both the full `myterm` suite (`main.go`) and custom lightweight desktop tools (`cmd/*`) assemble declarative `wb.Module` blocks onto the exact same production Workbench Kernel (`pkg/wb` + `pkg/workbench`).

## Three-Layer Monorepo Architecture

1. **Workbench Orchestration Kernel (`pkg/wb` + `pkg/workbench`)**:
   - Manages OS windows, 0px square-corner native borders, custom title/menu chrome, 5-zone drag-and-snap docking (auto-collapsing unused docks to `0px`), floating sub-windows, detached OS windows, recursive N-ary `SplitTree` panes, Command Palette (`Ctrl+K`), 4-language live i18n (`en`, `zh-CN`, `zh-TW`, `ja`), 30+ synchronized terminal/UI themes, Lockscreen, System Tray, UAC/`pkexec`/`setcap` elevation, app-scoped AES-256-GCM vault isolation, headless CLI daemon dispatch, and typed cross-module capabilities (`wb.Provide[T]` / `wb.Use[T]`).
   - Enforces **zero upward coupling**: `pkg/wb` never imports `myterm/modules/*`, and the legacy `internal/` monolith directory is completely eliminated.
2. **Domain Protocol & Engine Packages (`pkg/*`)**:
   - 46 pure-Go protocol and engine packages (`pkg/vtterm`, `pkg/protocol`, `pkg/remotedesk`, `pkg/mydesk`, `pkg/libvirt`, `pkg/wireguard`, `pkg/cryptolab`, `pkg/keepass`, `pkg/keyring`, `pkg/nettopo`, `pkg/geoip`, `pkg/s3vendor`, `pkg/rsync`, `pkg/relay`, `pkg/httpfileshare`, etc.) usable headlessly or via feature modules.
3. **16 Zero-Coupled Pluggable Feature Modules (`modules/*`)**:
   - Every feature lives in its own `modules/<name>` package implementing `wb.Module`.
   - **Strict zero horizontal coupling** (enforced in CI via `go/parser` AST audit): `modules/A` never imports `modules/B`. Cross-module synergy (such as KeePass autofilling SSH/MyDesk credentials, QuickBar streaming commands into local/SSH terminals, or Filer handing files to CryptoLab) happens exclusively through typed capabilities (`TerminalSinkCap`, `CredentialProviderCap`, `VFSProviderCap`, `CryptoServiceCap`, `URIOpenerCap`) and dynamic `FeatureID` slot mounting.

## All 16 Composable Feature Modules

| Module Package | Capability / Subsystem |
| --- | --- |
| `modules/term` | GPU virtual terminal (`pkg/vtterm`), smooth cursor glide and breathing animation, OSC 133 command blocks (`TerminalSinkCap`) |
| `modules/quickcmd` | Dockable QuickBar macros and `{{param}}` templates streaming to active shells |
| `modules/remote` | SSHv2, SFTP, Telnet, pure-Go Rsync, VNC (RFB 3.8), and RDP remote desktop (`TerminalSinkCap`, `VFSProviderCap`, `URIOpenerCap`) |
| `modules/mydesk` | Zero-Trust X25519 + ChaCha20-Poly1305 E2EE Remote Control Client, Host Server, Windows Service, and `--mydesk-*` CLI daemons |
| `modules/filer` | Dual/Full-workspace Local and remote VFS File Browser, Directory Sync, Search, and Popup Editor |
| `modules/nettopo` | Proportional-zoom Host and Network Topology canvas, GeoIP MMDB region badges, and TCP/TLS Path Diagnostics |
| `modules/s3cloud` | Multi-Vendor S3 Object Storage (AWS, R2, OSS, COS, GCS, Spaces, MinIO), WebDAV, FTP/FTPS, and TFTP |
| `modules/kvm` | Native Libvirt XDR RPC Virtualization Studio, unified Network Source selector, multi-port Serial/VirtIO switcher, and VNC console |
| `modules/wireguard` | Userspace `netstack` and system TUN WireGuard Mesh Studio plus `--install-wintun` helper |
| `modules/cryptolab` | 82-operation Visual Recipe Pipeline Studio for hashing, AEAD, KDF, asymmetric keys, JWT, and encodings (`CryptoServiceCap`) |
| `modules/serialpkt` | Hardware UART Serial, Raw TCP/UDP/WebSocket/Unix sockets, CRC/SLIP framing, and Hex Packet Analyzer |
| `modules/tunnels` | Multi-hop SOCKS5/HTTP proxy chains, Cloudflare tunnels, port penetration, Web screen share, and PIN-protected HTTP file share |
| `modules/opsmon` | Live Host CPU/RAM/Disk/NIC telemetry, Process and Listening Port Manager, Docker/Podman containers, Crontab, and Tmux Manager |
| `modules/automation` | Multi-step DevOps Playbooks, Cluster Batch Runner, Expect rules, Session Migration Wizard, and `.cast` recorder/player |
| `modules/keepass` | Native KeePass KDBX 3.1/4.x (Argon2id/Argon2d/ChaCha20) vault, SSH Keyring, and live 1s RFC 6238 TOTP (`CredentialProviderCap`) |
| `modules/editor` | Built-in Code Editor, encrypted standalone/session notes, Myers side-by-side text diff, and Outline timeline |

## Building Custom Tools in ~25 Lines of Go

Any developer or AI agent can assemble a focused standalone native GPU desktop application with zero unused menus, panels, or protocol drivers:

```go
package main

import (
	"log"

	"myterm/modules/quickcmd"
	"myterm/modules/term"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "quickterm",
		Title: "QuickTerm",
		Modules: []wb.Module{
			term.New(term.WithAutoOpen(true), term.WithSmoothCursor(true)),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
```

## Ready-to-Build Assemblies in This Monorepo

- **Root `myterm` (`.`)**: Assembles all 16 `modules/*` into the complete `myterm` workstation with 100% feature, CLI daemon, and `~/.config/myterm/vault.json` parity.
- **`cmd/quickterm`**: Minimal GPU terminal + right-docked QuickBar (`Left` and `Bottom` docks auto-collapsed to `0px`).
- **`cmd/remotedesk`**: SSHv2 terminal + VNC/RDP remote desktop + QuickBar + KeePass autofill.
- **`cmd/mydesk-app`**: Standalone Zero-Trust E2EE MyDesk Remote Control Client, Host Server, and `--mydesk-relay` daemon.
- **`cmd/filer-app`**: Standalone full-workspace File Browser (`MyFiler`).
- **`cmd/ciphervault`**: Standalone KeePass KDBX 4.x + TOTP Vault paired with the 82-op CryptoLab Recipe Pipeline Studio.
- **`cmd/nettopo-app`**: Standalone proportional-zoom Host and Network Topology + GeoIP Studio.
- **`cmd/kvm-studio`**: Standalone KVM / Libvirt Virtualization Studio.
- **`cmd/serial-analyzer`**: Standalone Hardware UART Serial and Framed Hex Bus Analyzer + CryptoLab.
