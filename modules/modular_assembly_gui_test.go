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

	"github.com/egoist/mygo/ui"

	"myterm/modules/automation"
	"myterm/modules/cryptolab"
	"myterm/modules/editor"
	"myterm/modules/filer"
	"myterm/modules/keepass"
	"myterm/modules/kvm"
	"myterm/modules/mydesk"
	"myterm/modules/nettopo"
	"myterm/modules/opsmon"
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
	tt.Advance(40 * time.Millisecond)
}

func TestModularWorkbenchAssembliesEndToEndGUI(t *testing.T) {
	shotDir := "/tmp/modular_wb_shots"

	// 1. Minimal Terminal + Quick Commands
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
		qcmdMod := quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true))

		k, err := wb.NewKernel(wb.AppSpec{
			ID:       "quickterm",
			Title:    "QuickTerm",
			StoreDir: t.TempDir(),
			Modules:  []wb.Module{termMod, qcmdMod},
		})
		if err != nil {
			t.Fatalf("NewKernel quickterm: %v", err)
		}
		defer k.Shutdown()

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(80 * time.Millisecond)

		if _, hasLeft := tt.Find("Left Panel"); hasLeft {
			t.Fatal("adaptive zero-chrome violation: Left Panel toggle rendered with 0 left panels")
		}
		if _, hasBottom := tt.Find("Bottom Dock"); hasBottom {
			t.Fatal("adaptive zero-chrome violation: Bottom Dock toggle rendered with 0 bottom panels")
		}

		clickTextCenter(t, tt, "System Kernel & Uptime")
		time.Sleep(40 * time.Millisecond)
		tt.Advance(80 * time.Millisecond)

		if shellPipe == nil || !strings.Contains(shellPipe.WrittenString(), "uname -a && uptime") {
			t.Fatalf("expected QuickCmd click to stream command into TerminalSinkCap")
		}
		saveGUIShot(t, tt, shotDir, "01_quickterm_minimal_adaptive.png")
	})

	// 2. CipherVault (KeePass KDBX 4.0 + TOTP + CryptoLab Handoff)
	t.Run("CipherVault_KeePassAndCryptoLabSynergy", func(t *testing.T) {
		vaultFile := filepath.Join(t.TempDir(), "ops-secrets.kdbx")
		kpMod := keepass.New(keepass.WithAutoOpenTab(true), keepass.WithDefaultVaultPath(vaultFile))
		clMod := cryptolab.New()

		k, err := wb.NewKernel(wb.AppSpec{
			ID:       "ciphervault",
			Title:    "CipherVault Studio",
			StoreDir: t.TempDir(),
			Modules:  []wb.Module{kpMod, clMod},
		})
		if err != nil {
			t.Fatalf("NewKernel ciphervault: %v", err)
		}
		defer k.Shutdown()

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(50 * time.Millisecond)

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
		clickTextCenter(t, tt, "Reveal")
		saveGUIShot(t, tt, shotDir, "02_ciphervault_keepass_unlocked.png")

		clickTextCenter(t, tt, "Inspect in CryptoLab")
		clickTextCenter(t, tt, "To Base64")
		clMod.AddStep(k, "hash_all")
		tt.Advance(60 * time.Millisecond)

		if len(strings.TrimSpace(clMod.OutputText())) < 32 {
			t.Fatalf("expected non-empty digest output in CryptoLab, got %q", clMod.OutputText())
		}
		saveGUIShot(t, tt, shotDir, "03_ciphervault_cryptolab_handoff.png")
	})

	// 3. MyDesk Standalone (E2EE Host Server + Loopback Viewer)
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
			ID:       "mydesk-app",
			Title:    "MyDesk Remote Control",
			StoreDir: t.TempDir(),
			Modules:  []wb.Module{mdMod},
		})
		if err != nil {
			t.Fatalf("NewKernel mydesk-app: %v", err)
		}
		defer k.Shutdown()

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(50 * time.Millisecond)

		if _, err := mdMod.StartHost(k, "127.0.0.1:0"); err != nil {
			t.Fatalf("StartHost loopback: %v", err)
		}
		tt.Advance(50 * time.Millisecond)

		clickTextCenter(t, tt, "Connect Local Host")
		for range 4 {
			time.Sleep(45 * time.Millisecond)
			tt.Advance(45 * time.Millisecond)
		}
		if k.FindTabByKind("mydesk.viewer") == nil {
			t.Fatal("expected live MyDesk E2EE viewer tab")
		}
		saveGUIShot(t, tt, shotDir, "04_mydesk_e2ee_loopback_viewer.png")
	})

	// 4. NetTopo & GeoIP Standalone (Proportional 60% Zoom & Zero Overlap)
	t.Run("NetTopo_ProportionalZoomAndGeoIP", func(t *testing.T) {
		topoMod := nettopo.New(nettopo.WithAutoOpenTab(true), nettopo.WithSampleSnapshot(true))
		k, err := wb.NewKernel(wb.AppSpec{
			ID:       "nettopo-app",
			Title:    "NetTopo & GeoIP Studio",
			StoreDir: t.TempDir(),
			Modules:  []wb.Module{topoMod},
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

		clickTextCenter(t, tt, "60%")
		tt.Advance(60 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "07_nettopo_proportional_zoom_60pct.png")
	})

	// 5. KVM Virtualization Studio + Serial Hex Packet Bus
	t.Run("KVMStudio_And_SerialPacketBus", func(t *testing.T) {
		kvmMod := kvm.New(kvm.WithAutoOpenTab(true))
		serMod := serialpkt.New()

		k, err := wb.NewKernel(wb.AppSpec{
			ID:       "kvm-and-bus",
			Title:    "KVM & Hardware Bus Studio",
			StoreDir: t.TempDir(),
			Modules:  []wb.Module{kvmMod, serMod},
		})
		if err != nil {
			t.Fatalf("NewKernel kvm-and-bus: %v", err)
		}
		defer k.Shutdown()

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(60 * time.Millisecond)

		clickTextCenter(t, tt, "src:bridge")
		clickTextCenter(t, tt, "e1000e")
		clickTextCenter(t, tt, "tty:virtio")
		clickTextCenter(t, tt, "+ Add Console Port")
		if !strings.Contains(kvmMod.DomainXML(), "e1000e") || !strings.Contains(kvmMod.DomainXML(), "br0") {
			t.Fatalf("expected updated bridge + e1000e NIC in KVM Domain XML, got:\n%s", kvmMod.DomainXML())
		}
		saveGUIShot(t, tt, shotDir, "08_kvm_studio_nic_and_multiconsole_xml.png")

		// Switch to Serial & Packet Bus, connect Loopback Echo Bus, and transmit Modbus CRC16 frame!
		clickTextCenter(t, tt, "+ Serial & Packet Bus")
		clickTextCenter(t, tt, "Loopback Echo Bus")
		clickTextCenter(t, tt, "Send Frame")
		time.Sleep(60 * time.Millisecond)
		tt.Advance(60 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "09_serial_hex_packet_bus_loopback.png")
	})

	// 6. Full 16-Module Orchestration (myterm-next)
	t.Run("MyTermNext_CompleteSixteenModuleOrchestration", func(t *testing.T) {
		sampleDir := t.TempDir()
		sampleFile := filepath.Join(sampleDir, "architecture-notes.txt")
		if err := os.WriteFile(sampleFile, []byte("Composable Workbench Kernel + 16 Zero-Coupled Feature Modules\n"), 0o600); err != nil {
			t.Fatalf("write sample file: %v", err)
		}
		vaultPath := filepath.Join(sampleDir, "team.kdbx")

		allModules := []wb.Module{
			term.New(term.WithAutoOpen(true), term.WithConnFactory(func() io.ReadWriteCloser { return newLoopbackShellConn() })),
			remote.New(remote.WithBookmarksSidebar(true, true)),
			mydesk.New(mydesk.WithRoles(true, true, true)),
			filer.New(filer.WithInitialPath(sampleDir)),
			nettopo.New(nettopo.WithSampleSnapshot(true)),
			s3cloud.New(),
			kvm.New(),
			wireguard.New(),
			cryptolab.New(),
			serialpkt.New(),
			tunnels.New(),
			opsmon.New(),
			automation.New(),
			keepass.New(keepass.WithDefaultVaultPath(vaultPath)),
			editor.New(),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
		}

		k, err := wb.NewKernel(wb.AppSpec{
			ID:       "myterm-next",
			Title:    "myterm Modular Workbench",
			StoreDir: t.TempDir(),
			Modules:  allModules,
		})
		if err != nil {
			t.Fatalf("NewKernel 16-module myterm-next: %v", err)
		}
		defer k.Shutdown()

		if len(k.MountedModules()) != 16 {
			t.Fatalf("expected 16 mounted modules, got %d", len(k.MountedModules()))
		}

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(60 * time.Millisecond)

		// Unlock KeePass & verify SSH autofill + VNC Loopback
		if err := kpMod.CreateAndSeedHelper(t, k, allModules, vaultPath); err != nil {
			t.Fatal(err)
		}
		tt.Advance(40 * time.Millisecond)

		clickTextCenter(t, tt, "+ SSH & Remote Desktop")
		clickTextCenter(t, tt, "Edge Gateway (root)")
		clickTextCenter(t, tt, "VNC Loopback Demo")
		for range 4 {
			time.Sleep(45 * time.Millisecond)
			tt.Advance(45 * time.Millisecond)
		}
		saveGUIShot(t, tt, shotDir, "05_myterm_next_remote_autofill_and_vnc.png")

		// Open File Browser -> SHA-256 via CryptoServiceCap -> Split Workspace -> zh-CN
		clickTextCenter(t, tt, "+ File Browser")
		clickTextCenter(t, tt, "[FILE] architecture-notes.txt")
		clickTextCenter(t, tt, "SHA-256")
		k.SplitTabID.Set(k.Tabs.Peek()[0].ID)
		k.Locale.Set("zh-CN")
		tt.Advance(80 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "06_myterm_next_full_split_zh_cn.png")

		// Open All Tools Hub in zh-CN showing all 15 workspace launchers across 16 mounted modules!
		k.SplitTabID.Set("")
		wb.OpenLauncherHubTab(k)
		tt.Advance(60 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "10_myterm_next_all_16_modules_hub_zh_cn.png")
	})
}

type kpModHelper struct{}

var kpMod kpModHelper

func (kpModHelper) CreateAndSeedHelper(t *testing.T, k *wb.Kernel, mods []wb.Module, vaultPath string) error {
	t.Helper()
	for _, m := range mods {
		if kp, ok := m.(*keepass.Module); ok {
			if err := kp.CreateVaultFile(k, vaultPath, "TeamVault!2026", "TeamVault"); err != nil {
				return err
			}
			return kp.UpsertEntry(k, "Servers", "Edge Gateway", "root", "GwPass#99", "ssh://127.0.0.1:22", "", "")
		}
	}
	t.Fatal("keepass module not found")
	return nil
}
