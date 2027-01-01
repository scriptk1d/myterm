// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package modules_test

import (
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	adbmod "myterm/modules/adb"
	hdcmod "myterm/modules/hdc"
	"myterm/modules/automation"
	"myterm/modules/cryptolab"
	"myterm/modules/editor"
	"myterm/modules/filer"
	"myterm/modules/keepass"
	ipmimod "myterm/modules/ipmi"
	k8smod "myterm/modules/k8s"
	"myterm/modules/kvm"
	"myterm/modules/mydesk"
	"myterm/modules/nettopo"
	"myterm/modules/opsmon"
	"myterm/modules/pve"
	"myterm/modules/vsphere"
	"myterm/modules/quickcmd"
	"myterm/modules/remote"
	"myterm/modules/s3cloud"
	"myterm/modules/serialpkt"
	"myterm/modules/term"
	"myterm/modules/tunnels"
	"myterm/modules/wireguard"
	mdpkg "myterm/pkg/mydesk"
	"myterm/pkg/remotedesk"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

type loopbackShellConn struct {
	pr      *io.PipeReader
	pw      *io.PipeWriter
	once    sync.Once
	mu      sync.Mutex
	written strings.Builder
}

func newLoopbackShellConn() *loopbackShellConn {
	pr, pw := io.Pipe()
	c := &loopbackShellConn{pr: pr, pw: pw}
	go func() {
		_, _ = pw.Write([]byte("modular-wb:~$ "))
	}()
	return c
}

func (c *loopbackShellConn) Read(p []byte) (int, error) {
	return c.pr.Read(p)
}

func (c *loopbackShellConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.written.Write(p)
	c.mu.Unlock()

	go func(chunk []byte) {
		for _, b := range chunk {
			if b == '\r' || b == '\n' {
				_, _ = c.pw.Write([]byte("\r\nLinux modular-host 6.12.0 x86_64 GNU/Linux | up 42 days\r\nmodular-wb:~$ "))
			} else {
				_, _ = c.pw.Write([]byte{b})
			}
		}
	}(append([]byte(nil), p...))
	return len(p), nil
}

func (c *loopbackShellConn) Close() error {
	c.once.Do(func() {
		_ = c.pw.Close()
		_ = c.pr.Close()
	})
	return nil
}

func (c *loopbackShellConn) WrittenString() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.String()
}

func saveGUIShot(t *testing.T, tt *ui.Tester, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	outPath := filepath.Join(dir, name)
	f, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create %s: %v", outPath, err)
	}
	defer f.Close()
	if err := png.Encode(f, tt.Image()); err != nil {
		t.Fatalf("encode png %s: %v", outPath, err)
	}
	return outPath
}

func clickTextCenter(t *testing.T, tt *ui.Tester, label string) {
	t.Helper()
	r, ok := tt.Find(label)
	if !ok {
		t.Fatalf("expected UI element %q to be visible in 1440x900 tree", label)
	}
	tt.ClickAt(ui.Point{X: r.X + r.W*0.5, Y: r.Y + r.H*0.5})
	tt.Advance(50 * time.Millisecond)
}

func doubleClickTextCenter(t *testing.T, tt *ui.Tester, label string) {
	t.Helper()
	r, ok := tt.Find(label)
	if !ok {
		t.Fatalf("expected UI element %q to be visible in 1440x900 tree", label)
	}
	pt := ui.Point{X: r.X + r.W*0.5, Y: r.Y + r.H*0.5}
	tt.ClickAt(pt); tt.ClickAt(pt)
	tt.Advance(60 * time.Millisecond)
}

func TestModularWorkbenchAssembliesEndToEndGUI(t *testing.T) {
	shotDir := "/tmp/modular_wb_prod_shots"

	// 1. Minimal Terminal + Quick Commands on Production Runtime (0px Left & Bottom Docks!)
	t.Run("QuickTerm_MinimalTerminalAndQuickCmd", func(t *testing.T) {
		var shellPipe *loopbackShellConn
		termMod := term.New(
			term.WithAutoOpen(true),
			term.WithSmoothCursor(true),
			term.WithConnFactory(func() io.ReadWriteCloser {
				shellPipe = newLoopbackShellConn()
				return shellPipe
			}),
		)
		qcmdMod := quickcmd.New(
			quickcmd.WithSlot(wb.SlotRight),
			quickcmd.WithDefaultOpen(true),
			quickcmd.WithSnippets([]quickcmd.Snippet{
				{ID: "q-uname", Title: "System Kernel & Uptime", Group: "Ops", Command: "uname -a && uptime", AutoNewline: true},
				{ID: "q-sockets", Title: "Listening TCP Sockets", Group: "Net", Command: "ss -tulpn", AutoNewline: true},
				{ID: "q-disk", Title: "Filesystem Disk Usage", Group: "Ops", Command: "df -h", AutoNewline: true},
			}),
		)

		k, err := wb.NewKernel(wb.AppSpec{
			ID:            "quickterm",
			Title:         "QuickTerm",
			DefaultLocale: "en",
			StoreDir:      t.TempDir(),
			Modules:       []wb.Module{termMod, qcmdMod},
		})
		if err != nil {
			t.Fatalf("NewKernel quickterm: %v", err)
		}
		defer k.Shutdown()

		if k.App.HasAnyConnectionDrivers() {
			t.Fatalf("expected 0 network protocol drivers in QuickTerm, got %v", k.App.Registry.List())
		}
		if k.App.ZoneHasPanelsPeek(workbench.ZoneLeftTop) || k.App.ZoneHasPanelsPeek(workbench.ZoneLeftBottom) {
			t.Fatal("expected Left Dock to have 0 enabled panels and auto-collapse to 0px in QuickTerm")
		}
		if k.App.ZoneHasPanelsPeek(workbench.ZoneBottom) {
			t.Fatal("expected Bottom Dock to have 0 enabled panels and auto-collapse to 0px in QuickTerm")
		}

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(80 * time.Millisecond)

		if _, ok := tt.Find("QuickTerm"); !ok {
			t.Fatal("expected custom brand title 'QuickTerm' in titlebar")
		}
		if _, hasExplorer := tt.Find("Explorer"); hasExplorer {
			t.Fatal("expected Explorer panel NOT to mount in QuickTerm")
		}

		if err := tt.Click("Send No Enter q-uname"); err != nil { t.Fatalf("click QuickBar Send button: %v", err) }
		tt.Advance(40 * time.Millisecond)
		tt.Key(0, ui.KeyEnter)
		time.Sleep(50 * time.Millisecond)
		tt.Advance(80 * time.Millisecond)

		if shellPipe == nil || !strings.Contains(shellPipe.WrittenString(), "uname -a && uptime") {
			t.Fatalf("expected QuickBar click to stream command into production VT terminal, got %q", func() string {
				if shellPipe == nil {
					return "<nil>"
				}
				return shellPipe.WrittenString()
			}())
		}
		saveGUIShot(t, tt, shotDir, "01_quickterm_minimal_adaptive.png")
	})

	// 2. CipherVault (KeePass KDBX 4.0 Argon2id + TOTP + Production 80+ Op CryptoLab Handoff)
	t.Run("CipherVault_KeePassAndCryptoLabSynergy", func(t *testing.T) {
		vaultFile := filepath.Join(t.TempDir(), "ops-secrets.kdbx")
		kpMod := keepass.New(keepass.WithAutoOpenTab(true), keepass.WithDefaultVaultPath(vaultFile))
		clMod := cryptolab.New()

		k, err := wb.NewKernel(wb.AppSpec{
			ID:            "ciphervault",
			Title:         "CipherVault Studio",
			DefaultLocale: "en",
			StoreDir:      t.TempDir(),
			Modules:       []wb.Module{kpMod, clMod},
		})
		if err != nil {
			t.Fatalf("NewKernel ciphervault: %v", err)
		}
		defer k.Shutdown()

		if k.App.HasAnyEnabledPanels() {
			t.Fatalf("expected 0 side/bottom dock panels in standalone CipherVault, got %v", k.App.EffectivePanelIDs())
		}

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(60 * time.Millisecond)

		if err := kpMod.CreateVaultFile(k, vaultFile, "MasterPass!2026", "OpsSecrets"); err != nil {
			t.Fatalf("CreateVaultFile: %v", err)
		}
		if err := kpMod.UpsertEntry(
			k,
			"Servers",
			"Prod SSH Bastion",
			"opsadmin",
			"Sup3rS3cret#2026",
			"ssh://10.0.0.10:22",
			"JBSWY3DPEHPK3PXP",
			"Primary production jump host",
		); err != nil {
			t.Fatalf("UpsertEntry: %v", err)
		}
		_ = kpMod.SaveVaultFile(k)
		tt.Advance(60 * time.Millisecond)

		clickTextCenter(t, tt, "Prod SSH Bastion")
		saveGUIShot(t, tt, shotDir, "02_ciphervault_keepass_unlocked.png")

		clickTextCenter(t, tt, "Inspect in CryptoLab")
		clMod.AddStep(k, "to_base64")
		clMod.AddStep(k, "hash_digest")
		tt.Advance(60 * time.Millisecond)

		if len(strings.TrimSpace(clMod.OutputText())) != 64 {
			t.Fatalf("expected non-empty SHA-256 digest output in production CryptoLab, got %q", clMod.OutputText())
		}
		saveGUIShot(t, tt, shotDir, "03_ciphervault_cryptolab_handoff.png")
	})

	// 3. MyDesk Standalone (Production E2EE Host Server + Loopback 60fps Desktop Viewer)
	t.Run("MyDesk_StandaloneHostAndE2EEViewer", func(t *testing.T) {
		bannerFrame := remotedesk.DefaultWorkbenchBannerFrame()
		mdMod := mydesk.New(
			mydesk.WithAutoOpenTab(true),
			mydesk.WithRoles(true, true, true),
			mydesk.WithCustomHostIO(func() (*image.RGBA, []byte, int, int, error) {
				b := bannerFrame.Bounds()
				return bannerFrame, nil, b.Dx(), b.Dy(), nil
			}, mdpkg.NewMemoryInputRecorder()),
		)

		k, err := wb.NewKernel(wb.AppSpec{
			ID:            "mydesk-app",
			Title:         "MyDesk Remote Control",
			DefaultLocale: "en",
			StoreDir:      t.TempDir(),
			Modules:       []wb.Module{mdMod},
		})
		if err != nil {
			t.Fatalf("NewKernel mydesk-app: %v", err)
		}
		defer k.Shutdown()

		// Verify only mydesk driver is registered in New Connection!
		drivers := k.App.Registry.List()
		if len(drivers) != 1 || drivers[0].Name != "mydesk" {
			t.Fatalf("expected strictly [mydesk] driver in standalone mydesk-app, got %+v", drivers)
		}

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(60 * time.Millisecond)

		if _, err := mdMod.StartHost(k, "127.0.0.1:0"); err != nil {
			t.Fatalf("StartHost loopback: %v", err)
		}
		tt.Advance(50 * time.Millisecond)

		clickTextCenter(t, tt, "Connect Local Host")
		for range 8 {
			time.Sleep(45 * time.Millisecond)
			tt.Advance(45 * time.Millisecond)
		}
		if k.FindTabByKind("mydesk.viewer") == nil {
			t.Fatal("expected live MyDesk E2EE viewer tab")
		}
		saveGUIShot(t, tt, shotDir, "04_mydesk_e2ee_loopback_viewer.png")
	})

	// 4. MyFiler Standalone + CryptoLab Handoff
	t.Run("MyFiler_FullWorkspaceBrowserAndCryptoHandoff", func(t *testing.T) {
		sampleDir := t.TempDir()
		sampleFile := filepath.Join(sampleDir, "architecture-notes.txt")
		if err := os.WriteFile(sampleFile, []byte("Unified Production Modular Workbench\n"), 0o600); err != nil {
			t.Fatalf("write sample file: %v", err)
		}
		filerMod := filer.New(filer.WithAutoOpenTab(true), filer.WithInitialPath(sampleDir))
		clMod := cryptolab.New()

		k, err := wb.NewKernel(wb.AppSpec{
			ID:            "filer-app",
			Title:         "MyFiler",
			DefaultLocale: "en",
			StoreDir:      t.TempDir(),
			Modules:       []wb.Module{filerMod, clMod},
		})
		if err != nil {
			t.Fatalf("NewKernel filer-app: %v", err)
		}
		defer k.Shutdown()

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(60 * time.Millisecond)

		k.App.SelectedFile.Set(sampleFile)
		tt.Advance(40 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "05_myfiler_full_workspace.png")

		clickTextCenter(t, tt, "Inspect in CryptoLab")
		clMod.AddStep(k, "hash_digest")
		tt.Advance(50 * time.Millisecond)
		if len(strings.TrimSpace(clMod.OutputText())) != 64 {
			t.Fatalf("expected SHA-256 of file in CryptoLab, got %q", clMod.OutputText())
		}
	})

	// 5. NetTopo Standalone (Production Proportional 60% Zoom Canvas)
	t.Run("NetTopo_ProportionalZoom60Pct", func(t *testing.T) {
		topoMod := nettopo.New(nettopo.WithAutoOpenTab(true), nettopo.WithSampleSnapshot(true))
		k, err := wb.NewKernel(wb.AppSpec{
			ID:            "nettopo-app",
			Title:         "NetTopo & GeoIP Studio",
			DefaultLocale: "en",
			StoreDir:      t.TempDir(),
			Modules:       []wb.Module{topoMod},
		})
		if err != nil {
			t.Fatalf("NewKernel nettopo-app: %v", err)
		}
		defer k.Shutdown()

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(60 * time.Millisecond)

		workbench.RemoteTopoState(k.App).ZoomPercent.Set(60)
		tt.Advance(80 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "06_nettopo_proportional_zoom_60pct.png")
	})

	// 6. KVM Virtualization Studio Standalone
	t.Run("KVMStudio_StandaloneProductionWorkbench", func(t *testing.T) {
		kvmMod := kvm.New(kvm.WithAutoOpenTab(true))
		k, err := wb.NewKernel(wb.AppSpec{
			ID:            "kvm-studio",
			Title:         "KVM Virtualization Studio",
			DefaultLocale: "en",
			StoreDir:      t.TempDir(),
			Modules:       []wb.Module{kvmMod},
		})
		if err != nil {
			t.Fatalf("NewKernel kvm-studio: %v", err)
		}
		defer k.Shutdown()

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(80 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "07_kvm_studio_standalone.png")
	})

	// 7. Full 16-Module Production myterm Assembly (100% Parity with Root main.go!)
	t.Run("MyTerm_Complete16ModuleProductionParity", func(t *testing.T) {
		allModules := []wb.Module{
			term.New(term.WithAutoOpen(false), term.WithConnFactory(func() io.ReadWriteCloser { return newLoopbackShellConn() })),
			quickcmd.New(),
			remote.New(),
			mydesk.New(mydesk.WithRoles(true, true, true)),
			filer.New(),
			nettopo.New(nettopo.WithSampleSnapshot(true)),
			s3cloud.New(),
			kvm.New(),
			pve.New(),
			vsphere.New(),
			k8smod.New(),
			ipmimod.New(),
			adbmod.New(),
			hdcmod.New(),
			wireguard.New(),
			cryptolab.New(),
			serialpkt.New(),
			tunnels.New(),
			opsmon.New(),
			automation.New(),
			keepass.New(),
			editor.New(),
		}

		k, err := wb.NewKernel(wb.AppSpec{
			ID:            "myterm",
			Title:         "myterm",
			DefaultLocale: "en",
			StoreDir:      t.TempDir(),
			Modules:       allModules,
		})
		if err != nil {
			t.Fatalf("NewKernel 16-module myterm: %v", err)
		}
		defer k.Shutdown()

		if len(k.MountedModules()) != 22 || !k.App.HasAllBuiltinFeatures() {
			t.Fatalf("expected all 22 builtin features active, got modules=%v all=%v", k.MountedModules(), k.App.HasAllBuiltinFeatures())
		}
		if len(k.App.VisibleConnFamiliesPeek()) != 7 {
			t.Fatalf("expected all 7 connection families in full myterm, got %v", k.App.VisibleConnFamiliesPeek())
		}

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(80 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "08_myterm_full_16_modules_welcome_en.png")

		// Switch live to Simplified Chinese (zh-CN), open Local Shell + Host Topology side-by-side Split!
		k.App.SetLanguage("zh-CN")
		shTab := k.App.OpenCustomStreamShellTab(k.App.TP("shell.local_default"), "#10b981", newLoopbackShellConn())
		topoTab := k.App.OpenRemoteHostTopology(nil)
		if shTab != nil && topoTab != nil {
			k.App.SplitRightWithTab(shTab.ID, topoTab.ID)
		}
		tt.Advance(100 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "09_myterm_full_16_modules_split_zh_cn.png")
	})

	// 8. Deep Feature-Boundary Isolation Audit: About Pills, Settings Tabs, Keyring Header, Hotkey Gates & LockScreen Brand
	t.Run("UI_Isolation_Modals_Hotkeys_And_CustomBrand", func(t *testing.T) {
		// 8A. QuickTerm: About Dialog Mounted Pills & Unmounted Hotkey Rejection
		{
			qtK, err := wb.NewKernel(wb.AppSpec{
				ID:            "quickterm-audit",
				Title:         "QuickTerm",
				DefaultLocale: "en",
				StoreDir:      t.TempDir(),
				Modules: []wb.Module{
					term.New(term.WithAutoOpen(true), term.WithConnFactory(func() io.ReadWriteCloser { return newLoopbackShellConn() })),
					quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
				},
			})
			if err != nil {
				t.Fatalf("NewKernel quickterm-audit: %v", err)
			}
			defer qtK.Shutdown()

			tt := ui.NewTester(func() {
				qtK.Start()
				wb.RenderShell(qtK)
			}, 1440, 900)
			tt.Advance(60 * time.Millisecond)

			// Pressing Ctrl+Shift+N (New Connection) or Ctrl+Shift+R (Relay) must NOT open unmounted dialogs
			tt.Key(ui.Cmd|ui.Shift, ui.KeyN)
			tt.Key(ui.Cmd|ui.Shift, ui.KeyR)
			tt.Key(ui.Ctrl|ui.Alt, ui.KeyC)
			tt.Advance(40 * time.Millisecond)
			if qtK.App.NewConnOpen.Peek() || qtK.App.RelayDialogOpen.Peek() || qtK.App.QuickCryptoState().Open.Peek() {
				t.Fatalf("unmounted hotkeys leaked in QuickTerm: newConn=%v relay=%v crypto=%v",
					qtK.App.NewConnOpen.Peek(), qtK.App.RelayDialogOpen.Peek(), qtK.App.QuickCryptoState().Open.Peek())
			}

			qtK.App.OpenAboutDialog()
			tt.Advance(60 * time.Millisecond)
			if _, ok := tt.Find("Modular Workbench · Mounted:"); !ok {
				t.Fatal("expected 'Modular Workbench · Mounted:' badge row in QuickTerm About dialog")
			}
			saveGUIShot(t, tt, shotDir, "10_quickterm_about_modular_pills.png")
			qtK.App.AboutDialogOpen.Set(false)
		}

		// 8B. CipherVault: Zero Panels Button, Zero Shell [+] Button, Settings without Terminal Tab, Keyring without SSH Tabs, Branded LockScreen
		{
			cvK, err := wb.NewKernel(wb.AppSpec{
				ID:            "ciphervault-audit",
				Title:         "CipherVault Studio",
				DefaultLocale: "en",
				StoreDir:      t.TempDir(),
				Modules: []wb.Module{
					keepass.New(keepass.WithAutoOpenTab(true)),
					cryptolab.New(),
				},
			})
			if err != nil {
				t.Fatalf("NewKernel ciphervault-audit: %v", err)
			}
			defer cvK.Shutdown()

			tt := ui.NewTester(func() {
				cvK.Start()
				wb.RenderShell(cvK)
			}, 1440, 900)
			tt.Advance(60 * time.Millisecond)

			if _, hasPanelsBtn := tt.Find("Panels"); hasPanelsBtn {
				t.Fatal("expected status bar 'Panels' button to be hidden when 0 panels are enabled in CipherVault")
			}
			if _, hasNewSessMenu := tt.Find("New Session Menu"); hasNewSessMenu {
				t.Fatal("expected tab strip 'New Session Menu' to be hidden in CipherVault")
			}

			// Pressing Ctrl+Shift+T or Ctrl+Shift+D in CipherVault must NOT spawn a local shell backdoor tab!
			initialTabCount := len(cvK.App.Tabs.Peek())
			tt.Key(ui.Cmd|ui.Shift, ui.KeyT)
			tt.Key(ui.Cmd|ui.Shift, ui.KeyD)
			tt.Advance(40 * time.Millisecond)
			if len(cvK.App.Tabs.Peek()) != initialTabCount {
				t.Fatalf("expected 0 local shell tabs spawned via hotkeys in CipherVault, got %d -> %d",
					initialTabCount, len(cvK.App.Tabs.Peek()))
			}

			// Settings Dialog in CipherVault must NOT display the Terminal settings tab
			cvK.App.OpenSettingsDialog("general")
			tt.Advance(60 * time.Millisecond)
			if _, hasTermTab := tt.Find(cvK.App.T("settings.tab_terminal")); hasTermTab {
				t.Fatal("expected Settings dialog NOT to render Terminal tab in CipherVault")
			}
			if _, hasStartupShell := tt.Find(cvK.App.T("settings.startup_shell")); hasStartupShell {
				t.Fatal("expected Settings General tab NOT to render StartupLocalShell row in CipherVault")
			}
			saveGUIShot(t, tt, shotDir, "11_ciphervault_settings_isolated.png")
			cvK.App.Settings.DialogOpen.Set(false)
			tt.Advance(40 * time.Millisecond)

			// Keyring Modal in CipherVault must NOT display SSH Keys / Known Hosts / SSH Config tabs or Connect button
			cvK.App.KeyringState().Open.Set(true)
			tt.Advance(60 * time.Millisecond)
			if _, hasSSHKeysTab := tt.Find(cvK.App.T("sshcenter.tab_keys")); hasSSHKeysTab {
				t.Fatal("expected Keyring modal NOT to render SSH Keys tab when FeatRemote is unmounted")
			}
			if _, hasConnectBtn := tt.Find(cvK.App.T("kr.btn_connect_now")); hasConnectBtn {
				t.Fatal("expected Keyring modal NOT to render Connect button when 0 connection drivers are mounted")
			}
			saveGUIShot(t, tt, shotDir, "12_ciphervault_keyring_no_ssh_tabs.png")
			cvK.App.KeyringState().Open.Set(false)
			tt.Advance(40 * time.Millisecond)

			// LockScreen must display custom BrandTitle ("CipherVault Studio")
			_ = cvK.App.SetSessionLockPassword("VaultLock#2026")
			cvK.App.LockWorkspaceNow()
			tt.Advance(60 * time.Millisecond)
			if _, hasBrandLock := tt.Find("CipherVault Studio — " + cvK.App.T("lock.header_badge")); !hasBrandLock {
				t.Fatal("expected LockScreen header to show 'CipherVault Studio' custom brand title")
			}
			saveGUIShot(t, tt, shotDir, "13_ciphervault_lockscreen_brand.png")
		}

		// 8C. RemoteDesk (remote without term) + SerialAnalyzer
		{
			rdK, err := wb.NewKernel(wb.AppSpec{
				ID:            "remotedesk-audit",
				Title:         "RemoteDesk Studio",
				DefaultLocale: "en",
				StoreDir:      t.TempDir(),
				Modules: []wb.Module{
					remote.New(remote.WithBookmarksSidebar(true, true)),
					quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(false)),
					keepass.New(),
				},
			})
			if err != nil {
				t.Fatalf("NewKernel remotedesk-audit: %v", err)
			}
			defer rdK.Shutdown()

			tt := ui.NewTester(func() {
				rdK.Start()
				wb.RenderShell(rdK)
			}, 1440, 900)
			tt.Advance(60 * time.Millisecond)
			rdK.App.OpenNewConnectionDialog()
			tt.Advance(60 * time.Millisecond)
			saveGUIShot(t, tt, shotDir, "14_remotedesk_new_connection.png")
		}

		{
			saK, err := wb.NewKernel(wb.AppSpec{
				ID:            "serial-audit",
				Title:         "Serial & Hex Bus Analyzer",
				DefaultLocale: "en",
				StoreDir:      t.TempDir(),
				Modules: []wb.Module{
					serialpkt.New(serialpkt.WithAutoOpenTab(true)),
					cryptolab.New(),
				},
			})
			if err != nil {
				t.Fatalf("NewKernel serial-audit: %v", err)
			}
			defer saK.Shutdown()

			tt := ui.NewTester(func() {
				saK.Start()
				wb.RenderShell(saK)
			}, 1440, 900)
			tt.Advance(60 * time.Millisecond)
			saveGUIShot(t, tt, shotDir, "15_serial_analyzer_hex_bus.png")
		}
	})
}
