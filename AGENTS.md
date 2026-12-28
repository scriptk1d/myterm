# AGENTS.md — AI Agent & Developer Playbook for the MyTerm Composable Workbench Monorepo

This repository (`scriptk1d/myterm`) is a **100% pure-Go (`CGO_ENABLED=0`), zero-coupled, composable native GPU desktop workbench monorepo** built on **Go 1.27+** and **MyGo Native GPU UI** (`github.com/egoist/mygo`).

Any developer or AI coding agent can assemble a custom, production-grade cross-platform desktop application (`Windows`, `macOS`, `Linux`) in **~25 lines of Go** by picking any combination of the **16 pluggable feature modules** (`modules/*`)—or author new `wb.Module` blocks without touching the core runtime. When all 16 modules are mounted together (see root [`main.go`](./main.go)), they form the complete **`myterm`** flagship operations workbench.

---

## 1. Three-Layer Monorepo Architecture & Hard Invariants

```text
myterm/
├── main.go                 # Full 16-module flagship `myterm` assembly via wb.Run(...)
├── cmd/                    # Focused standalone desktop tools assembled via wb.Run(...)
│   ├── quickterm/          # 1. GPU Terminal + Quick Commands bar
│   ├── remotedesk/         # 2. SSH + VNC/RDP Remote Desktop + QuickBar + KeePass autofill
│   ├── mydesk-app/         # 3. Zero-Trust E2EE MyDesk Remote Control Client, Host & Relay
│   ├── filer-app/          # 4. Standalone Full-Workspace File Browser (MyFiler)
│   ├── ciphervault/        # 5. 82-op CryptoLab Pipeline Studio + KeePass KDBX 4.x & TOTP Vault
│   ├── nettopo-app/        # 6. Proportional-Zoom Host & Network Topology + GeoIP Studio
│   ├── kvm-studio/         # 7. Native Libvirt XDR RPC KVM Virtualization Studio
│   └── serial-analyzer/    # 8. Hardware UART Serial & Framed Hex Bus Analyzer + CryptoLab
├── modules/                # Layer 3: 16 Zero-Coupled Pluggable Feature Modules (wb.Module)
│   ├── term/               ├── quickcmd/           ├── remote/             ├── mydesk/
│   ├── filer/              ├── nettopo/            ├── s3cloud/            ├── kvm/
│   ├── wireguard/          ├── cryptolab/          ├── serialpkt/          ├── tunnels/
│   ├── opsmon/             ├── automation/         ├── keepass/            └── editor/
└── pkg/
    ├── wb/                 # Layer 1A: Public Composable Orchestration Kernel & Capability Bus
    ├── workbench/          # Layer 1B: Production 5-Zone GPU UI, SplitTree, Modals, i18n & Themes
    └── <54 domain pkgs>    # Layer 2: Headless Pure-Go Engines (vtterm, protocol, mydesk, keepass, ...)
```

*(Note: Atomic generic UI widgets belong in the separate `scriptk1d/nothing` UI component repository, never coupled to business domain modules here.)*

### Architectural Contracts Enforced by CI (`TestModularArchitectureZeroCouplingASTContract`)

1. **Zero `internal/` Monolith**: There is no top-level `internal/` directory. Every capability is importable and composable.
2. **Zero Upward Coupling**: `pkg/wb` and `pkg/*` must **never** import `myterm/modules/*`.
3. **Zero Horizontal Module Coupling**: `modules/A` must **never** import `modules/B`. Cross-module collaboration happens exclusively through typed capabilities (`wb.Provide[T]` / `wb.Use[T]`) and kernel slot scheduling.
4. **Declarative Entrypoints Only**: `main.go` and `cmd/<tool>/main.go` import only `myterm/pkg/wb` and their chosen `myterm/modules/*` packages—never `myterm/pkg/workbench` directly.
5. **Zero Unused Chrome**: Unmounted modules leave zero dead menus, zero dead context-menu entries, zero dead global hotkeys, zero unused protocol drivers, and zero empty dock sidebars (unused Left/Right/Bottom docks automatically collapse to `0px`).
6. **Hygiene**:
   - Compile with `CGO_ENABLED=0` across all platforms (`linux`, `windows`, `darwin` on `amd64`/`arm64`).
   - Include dual SPDX header on every new `.go` file:
     ```go
     // SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
     // Copyright (c) 2026 scriptk1d
     ```
   - Write all Go code comments strictly in **English** (zero CJK characters and zero emojis in comments).
   - Never use third-party competitor product brand names in UI strings, identifiers, comments, or docs.
   - Chain `.KeepOffset(true)` on every `ui.Table` and `ui.List` in `pkg/workbench`, and pass every `exec.Command*` through `sysfallback.HideSubprocessWindow`.

---

## 2. Quick Recipe: Assemble Any Custom Desktop Tool in ~25 Lines

To create a new standalone tool (e.g. `cmd/my-devtool/main.go`), select the desired modules from `modules/*` and call `wb.Run`:

```go
// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package main

import (
	"log"

	"myterm/modules/cryptolab"
	"myterm/modules/filer"
	"myterm/modules/keepass"
	"myterm/modules/quickcmd"
	"myterm/modules/term"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:     "my-devtool", // Isolates encrypted config vault under ~/.config/my-devtool/vault.json
		Title:  "MyDevTool",  // Populates OS window title, custom header, About dialog, LockScreen & Tray
		Width:  1360,
		Height: 860,
		Modules: []wb.Module{
			term.New(term.WithAutoOpen(true), term.WithSmoothCursor(true)),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
			filer.New(filer.WithSidebarPanel(true)),
			cryptolab.New(),
			keepass.New(),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
```

Build as a single self-contained native GPU binary with zero external dependencies:

```bash
CGO_ENABLED=0 go build -trimpath -o my-devtool ./cmd/my-devtool
```

### Common Ready-Made Module Combinations

| Target Tool | Modules to Mount in `wb.AppSpec.Modules` | Preset Example |
| :--- | :--- | :--- |
| **1. Terminal + Quick Commands** | `term.New(term.WithAutoOpen(true))`, `quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true))` | [`cmd/quickterm`](./cmd/quickterm/main.go) |
| **2. SSH & Remote Desktop Suite** | `remote.New(remote.WithBookmarksSidebar(true, true))`, `quickcmd.New()`, `keepass.New()` | [`cmd/remotedesk`](./cmd/remotedesk/main.go) |
| **3. MyDesk Remote Control (Client + Server + Relay)** | `mydesk.New(mydesk.WithAutoOpenTab(true), mydesk.WithRoles(true, true, true))` | [`cmd/mydesk-app`](./cmd/mydesk-app/main.go) |
| **4. Standalone File Browser** | `filer.New(filer.WithAutoOpenTab(true))` | [`cmd/filer-app`](./cmd/filer-app/main.go) |
| **5. Cryptography & KeePass Vault** | `keepass.New(keepass.WithAutoOpenTab(true))`, `cryptolab.New()` | [`cmd/ciphervault`](./cmd/ciphervault/main.go) |
| **6. Embedded / Hardware Serial Analyzer** | `serialpkt.New(serialpkt.WithAutoOpenTab(true))`, `cryptolab.New()` | [`cmd/serial-analyzer`](./cmd/serial-analyzer/main.go) |
| **7. Full Flagship `myterm`** | All 16 `modules/*` packages | [`main.go`](./main.go) |

---

## 3. Complete 16-Module Reference Catalog (`modules/*`)

| Module Package | `FeatureID` | Constructor & Key Options | Provided Capabilities | Mounted UI Surfaces |
| :--- | :--- | :--- | :--- | :--- |
| `myterm/modules/term` | `term` | `term.New(WithAutoOpen(bool), WithWorkDir(dir), WithSmoothCursor(bool), WithConnFactory(fn))` | `wb.TerminalSinkCap`, `wb.URIOpenerCap` (`shell://`) | GPU VT520/TrueColor terminal tabs, smooth glide/fade cursor, `OSC 133` command blocks, Paste Firewall |
| `myterm/modules/quickcmd` | `quickcmd` | `quickcmd.New(WithSlot(wb.SlotKind), WithDefaultOpen(bool), WithSnippets(items))` | Consumes `wb.TerminalSinkCap` | Dockable QuickBar macros, `{{var=default}}` prompt templates, OS-adaptive POSIX/PowerShell snippets, terminal context submenu |
| `myterm/modules/remote` | `remote` | `remote.New(WithBookmarksSidebar(enable, defaultOpen bool))` | `wb.TerminalSinkCap`, `wb.VFSProviderCap`, `wb.URIOpenerCap` (`ssh`, `sftp`, `telnet`, `vnc`, `rdp`, `rsync`) | Explorer tree, New Connection wizard, SSH Key/Config/KnownHosts Center, `ControlMaster` pool, Rsync v27, VNC/RDP canvas |
| `myterm/modules/mydesk` | `mydesk` | `mydesk.New(WithAutoOpenTab(bool), WithRoles(client, host, relayCLI bool), WithCustomHostIO(...))` | `wb.URIOpenerCap` (`mydesk`), 13 `--mydesk-*` CLI daemon/UAC/service flags | Zero-Trust E2EE Remote Desktop Viewer, Host Governance Card, Windows `LocalSystem` Service & UIPI UAC helper, Public Relay Hub |
| `myterm/modules/filer` | `filer` | `filer.New(WithAutoOpenTab(bool), WithInitialPath(dir), WithSidebarPanel(enable bool))` | `wb.URIOpenerCap` (`file`), consumes `wb.VFSProviderCap` & `wb.CryptoServiceCap` | Local + Remote VFS File Browser, multi-select Cross-FS Copy/Paste/ZIP, Directory Sync, Search, Transfer Queue, built-in file editor |
| `myterm/modules/nettopo` | `nettopo` | `nettopo.New(WithAutoOpenTab(bool), WithGeoIPPath(dbPath), WithSampleSnapshot(bool))` | — | Proportional-zoom Local & SSH Remote Host NIC/Route-Gateway/Listener Topology canvas, GeoIP MMDB badges, TCP/TLS/SSH Path Auditor, Packet Analyzer |
| `myterm/modules/s3cloud` | `s3cloud` | `s3cloud.New(WithAutoOpenTab(bool))` | `wb.VFSProviderCap`, `wb.URIOpenerCap` (`s3`, `s3s`, `webdav`, `ftp`, `ftps`, `tftp`) | 2-pane S3 Object Storage Workbench (10 cloud vendors), Bucket Manager, Presigned URL generator, WebDAV/FTP/TFTP VFS drivers |
| `myterm/modules/kvm` | `kvm` | `kvm.New(WithAutoOpenTab(bool), WithDefaultURI(uri))` | `wb.URIOpenerCap` (`libvirt`, `libvirt+ssh`) | Pure-Go Libvirt XDR RPC Virtualization Studio, VM Quick-Create Wizard, embedded VNC & multi-port Serial/VirtIO console, Snapshots, ISO hot-mount |
| `myterm/modules/wireguard` | `wireguard` | `wireguard.New(WithAutoOpenTab(bool))` | `wb.URIOpenerCap` (`wg`, `wireguard`), `--install-wintun*` CLI flags | Userspace `netstack` & system TUN WireGuard Mesh Server/Client Studio, peer QR/config generator, `wg://` bastion hop dialer |
| `myterm/modules/cryptolab` | `cryptolab` | `cryptolab.New(WithAutoOpenTab(bool), WithInitialInput(input))` | `wb.CryptoServiceCap` | 82-operation Visual Recipe Pipeline Studio (hashing, AES-GCM/ChaCha20, Argon2/HKDF, RSA/Ed25519, X.509, JWT, encodings) + Terminal/Filer selection quick-inspect |
| `myterm/modules/serialpkt` | `serialpkt` | `serialpkt.New(WithAutoOpenTab(bool))` | `wb.TerminalSinkCap`, `wb.URIOpenerCap` (`serial`, `tcp`, `udp`, `ws`, `wss`, `unix`) | Hardware UART Serial & Raw Socket drivers, CRC16/CRC32/Modbus/COBS/SLIP framers, `MYTP-1` Serial VFS, Hex Frame Analyzer & Packet Replay |
| `myterm/modules/tunnels` | `tunnels` | `tunnels.New(WithAutoOpenTab(bool))` | — | Multi-hop Proxy Chain Studio (`SOCKS5`/`HTTP`/`TLS`/`WS`/`SSH`), Cloudflare Tunnel supervisor & Zero-Trust WS bridge, Port Penetration, Web Screen Share, HTTP File Share |
| `myterm/modules/opsmon` | `opsmon` | `opsmon.New(WithAutoOpenTab(bool))` | — | Live Host CPU/RAM/Disk/NIC telemetry, Process & Listening Port Manager, Docker/Podman/K8s/`systemd`/Windows Services, Tmux & Crontab Manager |
| `myterm/modules/automation` | `automation` | `automation.New(WithAutoOpenTab(bool))` | Consumes `wb.TerminalSinkCap` | Stateful Runbook Playbook Studio, Parallel SSH Cluster Batch Runner, `Expect -> Send` rules, 6-format Session Migration Wizard, `.cast` screencast player |
| `myterm/modules/keepass` | `keepass` | `keepass.New(WithAutoOpenTab(bool), WithDefaultVaultPath(path))` | `wb.CredentialProviderCap`, `wb.URIOpenerCap` (`kdbx`) | Native KeePass KDBX 3.1/4.x (`Argon2id`/`Argon2d`/`ChaCha20`/`Twofish`) Vault, live 1s RFC 6238 TOTP/HOTP, `?keyring_id=` credential autofill, password/SSH-key generator |
| `myterm/modules/editor` | `editor` | `editor.New(WithAutoOpenTab(bool))` | — | Syntax-aware Code Editor tabs, Markdown Session & Standalone Notes (with executable code blocks), Myers O(ND) Side-by-Side Diff, Outline Timeline |

---

## 4. Five Typed Cross-Module Capability Contracts (`pkg/wb/capabilities.go`)

Modules never import each other. Instead, providers call `wb.Provide[CapInterface]` inside `Register(k *wb.Kernel)` and consumers query `wb.Use[CapInterface]` or `wb.UseAll[CapInterface]` at interaction time:

1. **`wb.TerminalSinkCap`** — Implemented by `modules/term`, `modules/remote`, and `modules/serialpkt`. Allows `modules/quickcmd` and custom automation modules to check `wb.ResolveActiveTerminalSink(k)` and stream commands or bytes into whichever terminal tab is currently focused.
2. **`wb.CredentialProviderCap`** — Implemented by `modules/keepass`. Allows connection modules (`remote`, `mydesk`, `s3cloud`) to call `wb.CollectMatchingCredentials(k, target)` for 1-click secret & TOTP autofill when `keepass` is mounted, while running standalone without errors when `keepass` is omitted.
3. **`wb.VFSProviderCap`** — Implemented by `modules/remote` and `modules/s3cloud`. Exposes active SFTP/S3/WebDAV/FTP virtual filesystems to `modules/filer` via `wb.CollectVFSMounts(k)`.
4. **`wb.CryptoServiceCap`** — Implemented by `modules/cryptolab`. Allows `modules/filer`, `modules/term`, or custom modules to send selected bytes/files directly into the 82-operation recipe pipeline (`OpenPayloadInStudio`) or compute digests (`ComputeDigestHex`).
5. **`wb.URIOpenerCap`** — Implemented by protocol and studio modules. Calling `wb.DispatchURI(k, "ssh://ops@10.0.0.5:22")` routes any scheme URI to its owning module.

---

## 5. Authoring a Brand-New Custom `wb.Module`

To add a new custom feature (either under `modules/<yourfeature>` or inside your own tool package), implement `wb.Module` (`ID() string` and `Register(k *wb.Kernel) error`):

```go
// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pingwatch

import (
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/wb"
)

type Module struct{}

func New() *Module { return &Module{} }

func (m *Module) ID() string { return "pingwatch" }

func (m *Module) Register(k *wb.Kernel) error {
	lastTick := ui.NewSignal("ready")

	// 1. Dockable Side Panel (automatically mounted into the production 5-zone dock)
	k.AddPanel(wb.PanelSpec{
		ID:            "pingwatch.panel",
		ModuleID:      m.ID(),
		FallbackTitle: "Ping Watch",
		Slot:          wb.SlotRight,
		DefaultOpen:   true,
		Render: func(k *wb.Kernel) {
			ui.Column().Style(s.Padding(10), s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Text(lastTick).Style(s.Font("monospace"), s.FontSize(12))
				ui.PrimaryButton("Run Probe").OnClick(func() {
					lastTick.Set("Probed at " + time.Now().Format("15:04:05"))
					// Optional cross-module collaboration: if a terminal module is mounted, send a command!
					if sink, ok := wb.ResolveActiveTerminalSink(k); ok {
						_ = sink.SendTerminalCommand("ping -c 1 1.1.1.1", true)
					}
				})
			})
		},
	})

	// 2. Main-View Studio Tab Launcher (shown in Welcome Hub & Tools menu)
	k.AddLauncher(wb.LauncherSpec{
		ID:            "pingwatch.open",
		ModuleID:      m.ID(),
		FallbackTitle: "Open Ping Watch Studio",
		FallbackDesc:  "Open a full-workspace custom monitoring tab",
		Badge:         "PING",
		AccentHex:     "#10b981",
		OnLaunch: func(k *wb.Kernel) {
			k.OpenTab(wb.TabSpec{
				ID:        "pingwatch.studio",
				ModuleID:  m.ID(),
				Title:     ui.NewSignal("Ping Watch Studio"),
				AccentHex: "#10b981",
				Closable:  true,
				Render: func(k *wb.Kernel) {
					ui.Column().Style(s.Padding(16), s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
						ui.Text("Custom Main-View Studio Tab").Style(s.FontSize(15), s.FontWeight(s.Bold))
						ui.Text(lastTick).Style(s.Font("monospace"))
					})
				},
			})
		},
	})

	// 3. Command Palette Action & Global Hotkey (Ctrl+Alt+P)
	k.AddCommand(wb.CommandSpec{
		ID:            "pingwatch.trigger",
		ModuleID:      m.ID(),
		FallbackTitle: "Ping Watch: Trigger Probe Now",
		ShortcutMod:   ui.Ctrl | ui.Alt,
		ShortcutKey:   ui.KeyP,
		Run: func(k *wb.Kernel) {
			lastTick.Set("Hotkey probe @ " + time.Now().Format("15:04:05"))
		},
	})

	// 4. Bottom Status Bar Live Telemetry Pill
	k.AddStatusItem(wb.StatusItemSpec{
		ID:         "pingwatch.status",
		ModuleID:   m.ID(),
		AlignRight: true,
		Text:       func(k *wb.Kernel) string { return "PING: " + lastTick.Get() },
	})

	return nil
}
```

---

## 6. Verification & QA Commands

Always verify changes with zero CGO before committing:

```bash
# 1. Static analysis across all packages, modules, and preset assemblies
CGO_ENABLED=0 go vet ./...

# 2. Enforce zero-coupling AST architecture contract & kernel capability tests
CGO_ENABLED=0 go test -v -count=1 . ./pkg/wb/... ./modules/...

# 3. Verify 100% architecture documentation coverage & relative link integrity
CGO_ENABLED=0 go test -v -count=1 ./pkg/workbench -run TestPhase48Complete48ModuleArchitectureDocsAndLinkIntegrity

# 4. Run full 9-stage CI quality gate runner
go run ./scripts/qa_runner.go
```
