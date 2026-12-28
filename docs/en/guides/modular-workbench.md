# Building Custom Native GPU Tools (Composable Modular Workbench)

> **Language**: English | [简体中文](../../zh-CN/guides/modular-workbench.md) · [Back to Docs Home](../README.md) · [AI Agent Playbook (`AGENTS.md`)](../../../AGENTS.md)

`myterm` is architected as a **zero-coupled, composable native GPU workbench monorepo** (`100%` pure Go, `CGO_ENABLED=0`). Both the full 16-module `myterm` flagship workstation (root `main.go`) and ultra-lightweight single-purpose desktop utilities (`cmd/*`) assemble declarative `wb.Module` building blocks onto the exact same production Workbench Kernel (`pkg/wb` + `pkg/workbench`).

Whether you want a **minimal terminal with quick commands**, an **SSH + Remote Desktop client**, a **standalone MyDesk E2EE client & server**, a **standalone file manager**, or a **CryptoLab + KeePass vault**, you (or your AI coding assistant) can assemble and compile a native Windows/macOS/Linux desktop binary in **~25 lines of Go**.

---

## 1. Three-Layer Monorepo Architecture

1. **Workbench Orchestration Kernel (`pkg/wb` + `pkg/workbench`)**:
   - Manages native OS windowing, sharp `0px` outer frames, custom title/menu chrome, 5-zone drag-and-snap docking (**automatically collapsing unused Left/Right/Bottom docks to `0px`**), floating sub-windows, detached OS windows, recursive N-ary `SplitTree` panes, Command Palette (`Ctrl+K`), 4-language live i18n (`en`, `zh-CN`, `zh-TW`, `ja`), `500+` themes, LockScreen, System Tray, UAC/`pkexec`/`setcap` elevation, app-scoped AES-256-GCM vault storage (`~/.config/<AppSpec.ID>/vault.json`), headless CLI daemon flags, and typed cross-module capabilities (`wb.Provide[T]` / `wb.Use[T]`).
   - Enforces **zero upward coupling**: `pkg/wb` and `pkg/*` never import `myterm/modules/*`, and the legacy `internal/` monolith directory is completely eliminated.
2. **Pure-Go Domain Engines (`pkg/*`, 56 packages)**:
   - Self-contained protocol and engine libraries (`pkg/vtterm`, `pkg/protocol`, `pkg/remotedesk`, `pkg/mydesk`, `pkg/libvirt`, `pkg/wireguard`, `pkg/cryptolab`, `pkg/keepass`, `pkg/keyring`, `pkg/nettopo`, `pkg/geoip`, `pkg/netdiag`, `pkg/s3vendor`, `pkg/rsync`, `pkg/relay`, `pkg/httpfileshare`, etc.).
3. **16 Zero-Coupled Pluggable Feature Modules (`modules/*`)**:
   - Every feature lives in its own `modules/<name>` package implementing `wb.Module`.
   - **Strict zero horizontal coupling** (enforced in CI via Go AST inspection): `modules/A` never imports `modules/B`. Cross-module collaboration happens automatically whenever compatible modules are mounted together:
     - Mounting `term` (or `remote`) + `quickcmd` connects QuickBar macro streaming via `wb.TerminalSinkCap`.
     - Mounting `remote` + `keepass` unlocks 1-click credential & live TOTP autofill via `wb.CredentialProviderCap`.
     - Mounting `filer` + `remote` (or `s3cloud`) mounts active SFTP/S3/WebDAV filesystems into Filer via `wb.VFSProviderCap`.
     - Mounting `filer` (or `term`) + `cryptolab` adds right-click `"Inspect in CryptoLab"` pipeline handoff via `wb.CryptoServiceCap`.

*(Atomic generic UI widgets remain isolated in the separate `scriptk1d/nothing` UI component repository.)*

---

## 2. All 16 Composable Feature Modules

| Module Package | Key Options | Capabilities & Mounted Surfaces |
| :--- | :--- | :--- |
| `myterm/modules/term` | `WithAutoOpen`, `WithWorkDir`, `WithSmoothCursor` | GPU VT520 terminal (`pkg/vtterm`), smooth glide & breathing cursor, `OSC 133` blocks (`TerminalSinkCap`) |
| `myterm/modules/quickcmd` | `WithSlot`, `WithDefaultOpen`, `WithSnippets` | Dockable QuickBar macros and `{{var}}` templates streaming to active terminals |
| `myterm/modules/remote` | `WithBookmarksSidebar` | SSHv2 (`ControlMaster`), SFTP, Telnet, pure-Go Rsync v27, VNC (RFB 3.8), and RDP remote desktop (`TerminalSinkCap`, `VFSProviderCap`, `URIOpenerCap`) |
| `myterm/modules/mydesk` | `WithAutoOpenTab`, `WithRoles` | Zero-Trust `X25519 + ChaCha20-Poly1305` E2EE Remote Control Client, Host Server, Windows `LocalSystem` Service, and 13 `--mydesk-*` CLI daemon flags |
| `myterm/modules/filer` | `WithSlot`, `WithAutoOpenTab`, `WithRoles` | Local & remote VFS File Browser, multi-select Cross-FS Copy/Paste/ZIP, Directory Sync, Search, and built-in file editor |
| `myterm/modules/nettopo` | `WithAutoOpenTab` | Proportional-zoom Local & SSH Remote Host Topology canvas, GeoIP MMDB badges, TCP/TLS Path Auditor, and L2–L7 Packet Dissector |
| `myterm/modules/s3cloud` | — | 10-vendor S3 Object Storage Workbench (AWS, R2, OSS, COS, GCS, Spaces, MinIO), WebDAV, FTP/FTPS, and TFTP (`VFSProviderCap`) |
| `myterm/modules/kvm` | `WithAutoOpenTab` | Native Libvirt XDR RPC Virtualization Studio, Quick-Create VM Wizard, embedded VNC, and multi-port Serial/VirtIO console |
| `myterm/modules/wireguard` | — | Userspace `netstack` & system TUN WireGuard Mesh Studio, `wg://` bastion dialer, and `--install-wintun` CLI helper |
| `myterm/modules/cryptolab` | `WithAutoOpenTab` | 82-operation Visual Recipe Pipeline Studio for hashing, AEAD, KDF, asymmetric keys, X.509, JWT, and encodings (`CryptoServiceCap`) |
| `myterm/modules/serialpkt` | `WithAutoOpenTab` | Hardware UART Serial, Raw TCP/UDP/WS/Unix sockets, CRC/Modbus/SLIP framing, `MYTP-1` Serial VFS, and Hex Frame Analyzer |
| `myterm/modules/tunnels` | `WithSlot`, `WithDefaultOpen`, `WithSnippets` | Multi-hop SOCKS5/HTTP/TLS/WS/SSH proxy chains, Cloudflare Tunnel, port penetration, Web screen share, and PIN-protected HTTP file share |
| `myterm/modules/opsmon` | `WithSlot`, `WithDefaultOpen`, `WithSnippets` | Live Host CPU/RAM/Disk/NIC telemetry, Process & Listening Port Manager, Docker/Podman/K8s/`systemd`/Windows Services, Tmux & Crontab |
| `myterm/modules/automation` | — | Multi-step Runbook Playbooks, Parallel SSH Cluster Batch Runner, `Expect -> Send` rules, 6-format Session Migration Wizard, `.cast` player |
| `myterm/modules/keepass` | `WithAutoOpenTab`, `WithDefaultVaultPath` | Native KeePass KDBX 3.1/4.x (`Argon2id`/`Argon2d`/`ChaCha20`) vault, SSH Keyring, and live 1s RFC 6238 TOTP (`CredentialProviderCap`) |
| `myterm/modules/editor` | — | Syntax-aware Code Editor, executable Markdown Session/Standalone Notes, Myers O(ND) Side-by-Side Diff, and Outline timeline |

---

## 3. Ready-to-Use Assembly Examples

### Example A: Minimal Terminal with Quick Commands (`cmd/quickterm`)

Mounts only the GPU terminal and a right-docked QuickBar. Left and Bottom docks auto-collapse to `0px`, and no remote protocol modals or menus appear:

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

### Example B: SSH & Graphical Remote Desktop Client with KeePass Autofill (`cmd/remotedesk`)

```go
Modules: []wb.Module{
	remote.New(remote.WithBookmarksSidebar(true, true)),
	quickcmd.New(),
	keepass.New(),
}
```

### Example C: Standalone Zero-Trust E2EE Remote Control Client, Host & Relay (`cmd/mydesk-app`)

Includes both the full graphical `MyDesk` Host/Viewer studio and headless `--mydesk-relay` / `--mydesk-service` daemon flags in one executable:

```go
Modules: []wb.Module{
	mydesk.New(mydesk.WithAutoOpenTab(true), mydesk.WithRoles(true, true, true)),
}
```

### Example D: Standalone Cryptography & KeePass Vault (`cmd/ciphervault`)

Mounts the 82-operation CryptoLab Pipeline Studio and native KDBX 4.x + TOTP Vault with zero network connection menus or SSH tabs:

```go
Modules: []wb.Module{
	keepass.New(keepass.WithAutoOpenTab(true)),
	cryptolab.New(),
}
```

---

## 4. Building Any Preset or Custom Tool

Every preset compiles cleanly with `CGO_ENABLED=0` on Linux, Windows, and macOS:

```bash
# Build the full 16-module myterm flagship suite
CGO_ENABLED=0 go build -trimpath -o myterm .

# Build any focused standalone tool from cmd/*
CGO_ENABLED=0 go build -trimpath -o quickterm       ./cmd/quickterm
CGO_ENABLED=0 go build -trimpath -o remotedesk      ./cmd/remotedesk
CGO_ENABLED=0 go build -trimpath -o mydesk-app      ./cmd/mydesk-app
CGO_ENABLED=0 go build -trimpath -o filer-app       ./cmd/filer-app
CGO_ENABLED=0 go build -trimpath -o ciphervault     ./cmd/ciphervault
CGO_ENABLED=0 go build -trimpath -o nettopo-app     ./cmd/nettopo-app
CGO_ENABLED=0 go build -trimpath -o kvm-studio      ./cmd/kvm-studio
CGO_ENABLED=0 go build -trimpath -o serial-analyzer ./cmd/serial-analyzer
```

To author your own custom `wb.Module` contributing dock panels, center studio tabs, Command Palette actions, global shortcuts, status-bar telemetry pills, or CLI flags, follow the complete template in **[`AGENTS.md`](../../../AGENTS.md)**.
