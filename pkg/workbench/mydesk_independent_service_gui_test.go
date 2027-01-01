// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"context"
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
)

func dummyWorkbenchCapturer() (*image.RGBA, []byte, int, int, error) {
	img := image.NewRGBA(image.Rect(0, 0, 128, 96))
	return img, nil, 128, 96, nil
}

type dummyWorkbenchInjector struct{}

func (dummyWorkbenchInjector) MoveAndButton(int, int, uint8) error { return nil }
func (dummyWorkbenchInjector) Key(uint32, uint16, bool) error      { return nil }
func (dummyWorkbenchInjector) SpecialCombo(string) error           { return nil }
func (dummyWorkbenchInjector) SetClipboard(string) error           { return nil }
func (dummyWorkbenchInjector) GetClipboard() (string, error)       { return "", nil }
func (dummyWorkbenchInjector) Close() error                        { return nil }

func TestMyDeskIndependentServiceAttachedGUIToolkitCardAndCloseGuard(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "mt-wb-gui-*")
	if err != nil {
		sockDir = t.TempDir()
	}
	defer os.RemoveAll(sockDir)

	vaultPath := filepath.Join(sockDir, "vault.json")
	sockPath := filepath.Join(sockDir, "service.sock")
	t.Setenv("MYTERM_VAULT_PATH", vaultPath)
	t.Setenv("MYTERM_SERVICE_SOCK", sockPath)

	allowIn := true
	reqApp := true
	_, err = vault.UpdateMyDeskSection(vaultPath, "", func(cur *vault.StoredMyDeskConfig) error {
		cur.BindAddr = "127.0.0.1:0"
		cur.AccessPassword = "gui-attach-secret-pw"
		cur.AllowInput = &allowIn
		cur.RequireApproval = &reqApp
		return nil
	})
	if err != nil {
		t.Fatalf("seed vault: %v", err)
	}

	bgCore := mydesk.NewServiceCore(mydesk.ServiceCoreConfig{
		AppID:             "myterm",
		Mode:              "background",
		OwnerKind:         "background_session",
		VaultPath:         vaultPath,
		ControlSocketPath: sockPath,
		CustomCapture:     dummyWorkbenchCapturer,
		CustomInput:       dummyWorkbenchInjector{},
	})
	if err := bgCore.BindControlIPC(); err != nil {
		t.Fatalf("BindControlIPC: %v", err)
	}
	defer func() { _ = bgCore.Shutdown(context.Background()) }()

	st, err := bgCore.Start(context.Background(), 3*time.Second, "")
	if err != nil || st.Phase != "running" {
		t.Fatalf("bgCore.Start: err=%v st=%+v", err, st)
	}

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	app.VaultPath = vaultPath
	app.RefreshMyDeskExternalAttachment()

	// Open Right Dock Toolkit (`PanelTunnels`) so the full 1440x900 GPU layout renders the Attached MyDesk card.
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	app.TunnelsPanelFilter.Set("all")
	tt.Advance(80 * time.Millisecond)

	if !app.MyDeskUI.AttachedOwner.Peek() || !app.MyDeskUI.Running.Peek() {
		t.Fatalf("expected GUI MyDeskUI to reflect AttachedOwner=true Running=true, got attached=%v running=%v",
			app.MyDeskUI.AttachedOwner.Peek(), app.MyDeskUI.Running.Peek())
	}
	if !strings.Contains(app.MyDeskUI.StatsBadge.Peek(), "Independent Service") {
		t.Fatalf("expected Independent Service stats badge, got %q", app.MyDeskUI.StatsBadge.Peek())
	}

	saveShot := func(name string) {
		outDir := strings.TrimSpace(os.Getenv("MYTERM_GUI_VERIFY_DIR"))
		if outDir == "" {
			return
		}
		_ = os.MkdirAll(outDir, 0o700)
		f, err := os.Create(filepath.Join(outDir, name))
		if err != nil {
			t.Fatalf("Create screenshot: %v", err)
		}
		defer f.Close()
		if err := png.Encode(f, tt.Image()); err != nil {
			t.Fatalf("Encode screenshot: %v", err)
		}
	}
	saveShot("01_workbench_toolkit_attached_independent_service.png")

	// Verify ActiveRemoteActivitySummary flags HasMyDeskWinSvc=true (independent background service) so Close Guard offers
	// "Keep Service Running & Quit", and ConfirmKeepServiceRunningAndQuit does NOT stop bgCore!
	var quitConfirmed atomic.Bool
	app.OnQuitConfirmedHook = func() { quitConfirmed.Store(true) }
	if app.RequestApplicationClose() {
		t.Fatal("expected RequestApplicationClose to present Close Guard dialog when independent Background service is active")
	}
	tt.Advance(60 * time.Millisecond)
	if !app.CloseGuardUI.Open.Peek() {
		t.Fatal("expected CloseGuard dialog open")
	}
	saveShot("02_workbench_close_guard_keep_independent_service_running.png")

	app.ConfirmKeepServiceRunningAndQuit()
	if !quitConfirmed.Load() {
		t.Fatal("expected ConfirmKeepServiceRunningAndQuit to trigger quit confirmation")
	}
	if bgCore.Status().Phase != "running" || !bgCore.Host().IsRunning() {
		t.Fatalf("expected independent Background service to keep running after Workbench GUI Keep-Running-And-Quit, got %+v", bgCore.Status())
	}
}
