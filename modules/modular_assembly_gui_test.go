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

	"myterm/modules/cryptolab"
	"myterm/modules/filer"
	"myterm/modules/keepass"
	"myterm/modules/mydesk"
	"myterm/modules/quickcmd"
	"myterm/modules/remote"
	"myterm/modules/term"
	mdpkg "myterm/pkg/mydesk"
	"myterm/pkg/remotedesk"
	"myterm/pkg/wb"
)

// loopbackShellConn implements an in-memory echo shell ReadWriteCloser so
// terminal tabs render live prompts and echo injected QuickCmd lines without
// spawning external host OS login shells during deterministic GUI tests.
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

	// Echo back typed characters and synthesize command output on CR/LF.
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

	// =========================================================================
	// 1. Assembly #1: QuickTerm (Terminal + QuickCmd, Adaptive Zero-Left-Chrome)
	// =========================================================================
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

		// Adaptive chrome verification: unused Left and Bottom dock toggles must NOT render!
		if _, hasLeft := tt.Find("Left Panel"); hasLeft {
			t.Fatal("adaptive zero-chrome violation: Left Panel toggle rendered with 0 left panels")
		}
		if _, hasBottom := tt.Find("Bottom Dock"); hasBottom {
			t.Fatal("adaptive zero-chrome violation: Bottom Dock toggle rendered with 0 bottom panels")
		}
		if _, hasRight := tt.Find("Right Panel"); !hasRight {
			t.Fatal("expected Right Panel toggle for Quick Commands dock")
		}

		// Click Quick Command card in Right Dock -> verify TerminalSinkCap injects into live terminal!
		clickTextCenter(t, tt, "System Kernel & Uptime")
		time.Sleep(40 * time.Millisecond)
		tt.Advance(80 * time.Millisecond)

		if shellPipe == nil || !strings.Contains(shellPipe.WrittenString(), "uname -a && uptime") {
			t.Fatalf("expected QuickCmd click to stream command into TerminalSinkCap, got %q",
				func() string {
					if shellPipe == nil {
						return "<nil>"
					}
					return shellPipe.WrittenString()
				}())
		}
		if !strings.Contains(termMod.ActiveText(), "Linux modular-host") {
			t.Fatalf("expected echoed output rendered inside vtterm buffer, got %q", termMod.ActiveText())
		}

		saveGUIShot(t, tt, shotDir, "01_quickterm_minimal_adaptive.png")
	})

	// =========================================================================
	// 2. Assembly #2: CipherVault (KeePass KDBX 4.0 + TOTP + CryptoLab Handoff)
	// =========================================================================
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
		if err := kpMod.SaveVaultFile(k); err != nil {
			t.Fatalf("SaveVaultFile: %v", err)
		}
		tt.Advance(60 * time.Millisecond)

		clickTextCenter(t, tt, "Prod SSH Bastion")
		clickTextCenter(t, tt, "Reveal")
		saveGUIShot(t, tt, shotDir, "02_ciphervault_keepass_unlocked.png")

		// Cross-module CryptoServiceCap handoff directly from KeePass entry inspector!
		clickTextCenter(t, tt, "Inspect in CryptoLab")
		clickTextCenter(t, tt, "To Base64")
		clMod.AddStep(k, "hash_all")
		tt.Advance(60 * time.Millisecond)

		if len(strings.TrimSpace(clMod.OutputText())) < 32 {
			t.Fatalf("expected non-empty digest output in CryptoLab after KeePass handoff, got %q", clMod.OutputText())
		}
		saveGUIShot(t, tt, shotDir, "03_ciphervault_cryptolab_handoff.png")
	})

	// =========================================================================
	// 3. Assembly #3: MyDesk Standalone (E2EE Host Server + Loopback Viewer)
	// =========================================================================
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

		// Click "Connect Local Host" button in GUI -> performs real X25519 + ChaCha20-Poly1305 E2EE handshake!
		clickTextCenter(t, tt, "Connect Local Host")
		for range 4 {
			time.Sleep(45 * time.Millisecond)
			tt.Advance(45 * time.Millisecond)
		}

		if k.FindTabByKind("mydesk.viewer") == nil {
			t.Fatal("expected live MyDesk E2EE viewer tab after clicking Connect Local Host")
		}
		saveGUIShot(t, tt, shotDir, "04_mydesk_e2ee_loopback_viewer.png")
	})

	// =========================================================================
	// 4. Assembly #4: Full 7-Module Orchestration (myterm-next)
	// =========================================================================
	t.Run("MyTermNext_FullSevenModuleOrchestration", func(t *testing.T) {
		sampleDir := t.TempDir()
		sampleFile := filepath.Join(sampleDir, "architecture-notes.txt")
		if err := os.WriteFile(sampleFile, []byte("Composable Workbench Kernel + Zero-Coupled Feature Modules\n"), 0o600); err != nil {
			t.Fatalf("write sample file: %v", err)
		}
		vaultPath := filepath.Join(sampleDir, "team.kdbx")

		termMod := term.New(
			term.WithAutoOpen(true),
			term.WithConnFactory(func() io.ReadWriteCloser { return newLoopbackShellConn() }),
		)
		remMod := remote.New(remote.WithBookmarksSidebar(true, true))
		mdMod := mydesk.New(mydesk.WithRoles(true, true, true))
		filerMod := filer.New(filer.WithInitialPath(sampleDir))
		cryptoMod := cryptolab.New()
		kpMod := keepass.New(keepass.WithDefaultVaultPath(vaultPath))
		qcmdMod := quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true))

		k, err := wb.NewKernel(wb.AppSpec{
			ID:       "myterm-next",
			Title:    "myterm Modular Workbench",
			StoreDir: t.TempDir(),
			Modules:  []wb.Module{termMod, remMod, mdMod, filerMod, cryptoMod, kpMod, qcmdMod},
		})
		if err != nil {
			t.Fatalf("NewKernel myterm-next: %v", err)
		}
		defer k.Shutdown()

		tt := ui.NewTester(func() {
			k.Start()
			wb.RenderShell(k)
		}, 1440, 900)
		tt.Advance(60 * time.Millisecond)

		// Unlock KeePass & add credential -> verify Remote SSH/Desktop studio picks it up via CredentialProviderCap!
		if err := kpMod.CreateVaultFile(k, vaultPath, "TeamVault!2026", "TeamVault"); err != nil {
			t.Fatalf("CreateVaultFile: %v", err)
		}
		if err := kpMod.UpsertEntry(k, "Servers", "Edge Gateway", "root", "GwPass#99", "ssh://127.0.0.1:22", "", ""); err != nil {
			t.Fatalf("UpsertEntry: %v", err)
		}
		tt.Advance(40 * time.Millisecond)

		clickTextCenter(t, tt, "+ SSH & Remote Desktop")
		// Click the auto-discovered KeePass autofill pill inside Remote Connection Studio!
		clickTextCenter(t, tt, "Edge Gateway (root)")
		if !strings.Contains(k.StatusBanner.Peek(), "Applied credentials from keepass: Edge Gateway") {
			t.Fatalf("expected KeePass -> Remote autofill confirmation, got %q", k.StatusBanner.Peek())
		}

		// Launch live embedded RFB 3.8 VNC session!
		clickTextCenter(t, tt, "VNC Loopback Demo")
		for range 4 {
			time.Sleep(45 * time.Millisecond)
			tt.Advance(45 * time.Millisecond)
		}
		saveGUIShot(t, tt, shotDir, "05_myterm_next_remote_autofill_and_vnc.png")

		// Open File Browser -> click sample file -> compute SHA-256 via CryptoServiceCap -> enable Side-by-Side Split & zh-CN!
		clickTextCenter(t, tt, "+ File Browser")
		clickTextCenter(t, tt, "[FILE] architecture-notes.txt")
		clickTextCenter(t, tt, "SHA-256")
		if !strings.Contains(k.StatusBanner.Peek(), "SHA-256 (architecture-notes.txt):") {
			t.Fatalf("expected Filer -> CryptoLab SHA-256 status, got %q", k.StatusBanner.Peek())
		}

		// Side-by-side Split Workspace + live switch to Simplified Chinese!
		k.SplitTabID.Set(k.Tabs.Peek()[0].ID)
		k.Locale.Set("zh-CN")
		tt.Advance(80 * time.Millisecond)
		saveGUIShot(t, tt, shotDir, "06_myterm_next_full_split_zh_cn.png")
	})
}
