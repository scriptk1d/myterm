/**
 * @file phase20_test.go
 * @brief Automated race-tested UI & protocol verification for Phase 20:
 *        1. `Ctrl+Shift+C` strictly freed from MyGo UI Debug Inspector (`DevToolsDisabled` by default) and executing Terminal Copy,
 *        2. Global Interface Zoom Scale Multiplier (`0.50×`..`2.50×` / `50%`..`250%`) across keyboard shortcuts (`Ctrl+=`/`-`/`0`),
 *           `Ctrl+MouseWheel`, Status-Bar Zoom Pill, View Menu, Settings -> General stepper/dropdown, and `vault.json` persistence.
 */
package workbench_test

import (
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/workbench"
	"myterm/pkg/vault"
)

func TestPhase20DevToolsDisabledAndCtrlShiftCTerminalCopy(t *testing.T) {
	// 1. Verify Window PageOptions disables DevTools Inspector by default so Ctrl+Shift+C is NEVER hijacked!
	defOpts := workbench.BuildWindowPageOptions(false)
	if defOpts.DevTools != mygo.DevToolsDisabled {
		t.Fatalf("expected default BuildWindowPageOptions(false).DevTools == DevToolsDisabled (%v), got %v",
			mygo.DevToolsDisabled, defOpts.DevTools)
	}
	optIn := workbench.BuildWindowPageOptions(true)
	if optIn.DevTools != mygo.DevToolsEnabled {
		t.Fatalf("expected opt-in BuildWindowPageOptions(true).DevTools == DevToolsEnabled, got %v", optIn.DevTools)
	}

	tmpDir := t.TempDir()
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	var boundCtx *ui.Context
	tt := ui.NewTester(func() {
		boundCtx = ui.Current()
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	tab := app.OpenLocalShellTab("Local Shell", "#10b981")
	tt.Advance(40 * time.Millisecond)

	// Case A: Fallback Ctrl+Shift+C when terminal is focused without an active drag selection
	tab.LastSelectedText.Set("MYTERM_CTRL_SHIFT_C_FALLBACK_COPY_OK")
	tt.Key(ui.Ctrl|ui.Shift, ui.KeyC)
	tt.Advance(30 * time.Millisecond)

	if _, hasInspector := tt.Find("Inspector"); hasInspector {
		t.Fatal("REGRESSION: pressing Ctrl+Shift+C opened the UI Debug Inspector!")
	}
	if gotClip := boundCtx.Clipboard().Text(); gotClip != "MYTERM_CTRL_SHIFT_C_FALLBACK_COPY_OK" {
		t.Fatalf("expected fallback Ctrl+Shift+C to copy cached selection, got %q", gotClip)
	}

	// Case B: Native pure-Go vtterm live selection (Ctrl+Shift+A Select All -> Ctrl+Shift+C Copy)
	if tab.Term != nil {
		tab.Term.Feed([]byte("\r\nMYTERM_CTRL_SHIFT_C_LIVE_VT_SELECTION_OK\r\n"))
	}
	tt.Advance(30 * time.Millisecond)
	tt.Key(ui.Ctrl|ui.Shift, ui.KeyA)
	tt.Frame()
	tt.Key(ui.Ctrl|ui.Shift, ui.KeyC)
	tt.Advance(30 * time.Millisecond)

	if _, hasInspector := tt.Find("Inspector"); hasInspector {
		t.Fatal("REGRESSION: pressing Ctrl+Shift+C after Select All opened the UI Debug Inspector!")
	}
	gotLiveClip := boundCtx.Clipboard().Text()
	if !strings.Contains(gotLiveClip, "MYTERM_CTRL_SHIFT_C_LIVE_VT_SELECTION_OK") {
		t.Fatalf("expected live terminal selection Ctrl+Shift+C to copy VT buffer text, got %q", gotLiveClip)
	}
}

func TestPhase20UIZoomScaleMultiplierControlsShortcutsAndPersistence(t *testing.T) {
	if got := workbench.ParseUIZoomPct("1.25x"); got != 125 {
		t.Fatalf("ParseUIZoomPct(1.25x) = %d, want 125", got)
	}
	if got := workbench.ParseUIZoomPct("1.5×"); got != 150 {
		t.Fatalf("ParseUIZoomPct(1.5×) = %d, want 150", got)
	}
	if got := workbench.ParseUIZoomPct("200%"); got != 200 {
		t.Fatalf("ParseUIZoomPct(200%%) = %d, want 200", got)
	}
	if got := workbench.ParseUIZoomPct("999"); got != workbench.MaxUIZoomPct {
		t.Fatalf("ParseUIZoomPct(999) = %d, want %d", got, workbench.MaxUIZoomPct)
	}

	tmpDir := t.TempDir()
	vaultFile := filepath.Join(tmpDir, "vault.json")
	app := workbench.NewAppState()
	app.VaultPath = vaultFile
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	var boundCtx *ui.Context
	tt := ui.NewTester(func() {
		boundCtx = ui.Current()
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	_ = app.OpenLocalShellTab("Local Shell", "#10b981")
	tt.Advance(40 * time.Millisecond)

	if math.Abs(float64(boundCtx.Zoom()-1.0)) > 0.001 {
		t.Fatalf("expected initial UI zoom 1.0, got %v", boundCtx.Zoom())
	}

	// 1. Step UI zoom up 2 steps via Ctrl+= (100% -> 110% -> 125% = 1.25x)
	tt.Key(ui.Cmd, ui.KeyEqual)
	tt.Frame()
	tt.Key(ui.Cmd, ui.KeyEqual)
	tt.Frame()
	if app.UIZoomPctPeek() != 125 || math.Abs(float64(boundCtx.Zoom()-1.25)) > 0.005 {
		t.Fatalf("expected UI zoom 125%% (1.25x) after 2x Ctrl+=, got pct=%d ctx.Zoom=%v", app.UIZoomPctPeek(), boundCtx.Zoom())
	}

	// 2. Step UI zoom up once more via Ctrl + MouseWheel up (DY < 0 -> 150% = 1.5x)
	tt.SendScroll(ui.Point{X: 400, Y: 300}, ui.ScrollEvent{DY: -30, Mods: ui.Ctrl})
	tt.Frame()
	if app.UIZoomPctPeek() != 150 || math.Abs(float64(boundCtx.Zoom()-1.50)) > 0.005 {
		t.Fatalf("expected UI zoom 150%% (1.5x) after Ctrl+WheelUp, got pct=%d ctx.Zoom=%v", app.UIZoomPctPeek(), boundCtx.Zoom())
	}

	// 3. Step UI zoom down via Ctrl+- (150% -> 125% = 1.25x)
	tt.Key(ui.Cmd, ui.KeyMinus)
	tt.Frame()
	if app.UIZoomPctPeek() != 125 || math.Abs(float64(boundCtx.Zoom()-1.25)) > 0.005 {
		t.Fatalf("expected UI zoom 125%% (1.25x) after Ctrl+-, got pct=%d ctx.Zoom=%v", app.UIZoomPctPeek(), boundCtx.Zoom())
	}

	// Open Settings -> General at 1.25x zoom and capture visual preview PNG!
	app.OpenSettingsDialog("general")
	tt.Advance(40 * time.Millisecond)
	shotSettingsZoom := savePreviewPNG(t, tt, "phase20_ui_zoom_125pct_settings.png")
	t.Logf("Saved Phase 20 1.25x Zoom Settings UI Preview -> %s", shotSettingsZoom)
	app.Settings.DialogOpen.Set(false)
	tt.Frame()

	// Click Status Bar "UI Zoom Multiplier" pill to open quick zoom popover menu and capture preview!
	if err := tt.Click("UI Zoom Multiplier"); err != nil {
		t.Fatalf("Click('UI Zoom Multiplier') status-bar pill failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	shotZoomMenu := savePreviewPNG(t, tt, "phase20_status_bar_zoom_menu.png")
	t.Logf("Saved Phase 20 Status Bar Zoom Multiplier Menu Preview -> %s", shotZoomMenu)

	// Select 1.5× (150%) directly from the status bar popover menu!
	if err := tt.Click("1.5× (150%)"); err != nil {
		t.Fatalf("Click('1.5× (150%%)') in zoom menu failed: %v", err)
	}
	tt.Frame()
	if app.UIZoomPctPeek() != 150 || math.Abs(float64(boundCtx.Zoom()-1.50)) > 0.005 {
		t.Fatalf("expected 150%% (1.5x) after menu selection, got pct=%d zoom=%v", app.UIZoomPctPeek(), boundCtx.Zoom())
	}

	// 4. Verify Vault persistence reloads 150% (1.5x) automatically on startup!
	appReloaded := workbench.NewAppState()
	appReloaded.VaultPath = vaultFile
	defer appReloaded.ShutdownAll()
	loadedPayload, _, err := vault.Load(vaultFile, "")
	if err != nil {
		t.Fatalf("vault.Load failed: %v", err)
	}
	appReloaded.Settings.ApplyFromVaultSettings(loadedPayload.Settings)
	var reloadedCtx *ui.Context
	tt2 := ui.NewTester(func() {
		reloadedCtx = ui.Current()
		workbench.RenderRootView(appReloaded)
	}, 1440, 880)
	defer tt2.Close()
	tt2.Frame()
	if appReloaded.UIZoomPctPeek() != 150 || math.Abs(float64(reloadedCtx.Zoom()-1.50)) > 0.005 {
		t.Fatalf("expected persisted 1.5x (150%%) zoom applied on startup frame 1, got pct=%d ctx.Zoom=%v",
			appReloaded.UIZoomPctPeek(), reloadedCtx.Zoom())
	}

	// 5. Reset via Ctrl+0 back to 1.0× (100%)
	tt2.Key(ui.Cmd, ui.Key0)
	tt2.Frame()
	if appReloaded.UIZoomPctPeek() != 100 || math.Abs(float64(reloadedCtx.Zoom()-1.0)) > 0.005 {
		t.Fatalf("expected Ctrl+0 to reset zoom to 100%% (1.0x), got pct=%d zoom=%v",
			appReloaded.UIZoomPctPeek(), reloadedCtx.Zoom())
	}
}
