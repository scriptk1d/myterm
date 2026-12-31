/**
 * @file ui_zoom.go
 * @brief Global Interface Zoom Multiplier (`0.50×` / `50%` .. `2.50×` / `250%`) controller, menu builder,
 *        and Window `PageOptions` DevTools-disabling guard (keeping `Ctrl+Shift+C` strictly for Terminal Copy).
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	mygo "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"
)

const (
	MinUIZoomPct     = 50
	MaxUIZoomPct     = 250
	DefaultUIZoomPct = 100
)

// UIZoomPresetSteps defines standard stepped interface zoom multipliers from 0.50× (50%) up to 2.50× (250%).
var UIZoomPresetSteps = []int{50, 67, 75, 80, 90, 100, 110, 125, 150, 175, 200, 225, 250}

// UIZoomPresetStrings returns UIZoomPresetSteps as string keys for `ui.SelectNamed`.
func UIZoomPresetStrings(currentRaw string) []string {
	cur := strconv.Itoa(ParseUIZoomPct(currentRaw))
	out := make([]string, 0, len(UIZoomPresetSteps)+1)
	found := false
	for _, p := range UIZoomPresetSteps {
		s := strconv.Itoa(p)
		if s == cur {
			found = true
		}
		out = append(out, s)
	}
	if !found {
		out = append(out, cur)
	}
	return out
}

// BuildWindowPageOptions constructs `mygo.PageOptions` for myterm native OS windows.
// By default (`enableDevTools == false`), it sets `mygo.DevToolsDisabled` so MyGo's UI Element Inspector
// is NEVER attached in standard `go build` / `go run` builds and NEVER hijacks `Ctrl+Shift+C`, `Ctrl+Shift+I`, or `F12`.
func BuildWindowPageOptions(enableDevTools bool) mygo.PageOptions {
	if enableDevTools {
		return mygo.PageOptions{DevTools: mygo.DevToolsEnabled}
	}
	return mygo.PageOptions{DevTools: mygo.DevToolsDisabled}
}

// ParseUIZoomPct parses either a percentage string ("125", "125%") or a multiplier string ("1.25", "1.25x", "1.5×")
// into a clamped integer percentage in [50, 250] (defaulting to 100).
func ParseUIZoomPct(raw string) int {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return DefaultUIZoomPct
	}
	isMult := strings.HasSuffix(s, "x") || strings.HasSuffix(s, "×")
	s = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(s, "%"), "x"), "×")
	s = strings.TrimSpace(s)
	if s == "" {
		return DefaultUIZoomPct
	}
	val, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
		return DefaultUIZoomPct
	}
	var pct int
	if isMult || val <= 5.0 {
		pct = int(math.Round(val * 100.0))
	} else {
		pct = int(math.Round(val))
	}
	if pct < MinUIZoomPct {
		pct = MinUIZoomPct
	} else if pct > MaxUIZoomPct {
		pct = MaxUIZoomPct
	}
	return pct
}

// FormatUIZoomMultiplier formats an integer zoom percentage as both multiplier and percentage (e.g. "1.25× (125%)").
func FormatUIZoomMultiplier(pct int) string {
	if pct <= 0 {
		pct = DefaultUIZoomPct
	}
	mult := float64(pct) / 100.0
	if pct%10 == 0 {
		return fmt.Sprintf("%.1f× (%d%%)", mult, pct)
	}
	return fmt.Sprintf("%.2f× (%d%%)", mult, pct)
}

// FormatUIZoomBadge formats a compact status-bar label (e.g. "1.0×" or "1.25×").
func FormatUIZoomBadge(pct int) string {
	if pct <= 0 {
		pct = DefaultUIZoomPct
	}
	mult := float64(pct) / 100.0
	if pct%10 == 0 {
		return fmt.Sprintf("%.1f× (%d%%)", mult, pct)
	}
	return fmt.Sprintf("%.2f× (%d%%)", mult, pct)
}

// UIZoomPct reactively reads the current interface zoom percentage (for bindings and `ui.Effect`).
func (a *AppState) UIZoomPct() int {
	if a == nil || a.Settings == nil || a.Settings.UIZoomStr == nil {
		return DefaultUIZoomPct
	}
	return ParseUIZoomPct(a.Settings.UIZoomStr.Get())
}

// UIZoomPctPeek reads the current interface zoom percentage without reactive tracking.
func (a *AppState) UIZoomPctPeek() int {
	if a == nil || a.Settings == nil || a.Settings.UIZoomStr == nil {
		return DefaultUIZoomPct
	}
	return ParseUIZoomPct(a.Settings.UIZoomStr.Peek())
}

// CurrentUIZoomFactor reactively returns the DIP scale factor (`1.0` for 100%, `1.25` for 125%, etc.).
func (a *AppState) CurrentUIZoomFactor() float32 {
	return float32(a.UIZoomPct()) / 100.0
}

// SetUIZoomPct updates the global interface zoom multiplier, applies `ctx.SetZoom(...)` immediately,
// and persists the setting to `vault.json`.
func (a *AppState) SetUIZoomPct(pct int) int {
	if pct < MinUIZoomPct {
		pct = MinUIZoomPct
	} else if pct > MaxUIZoomPct {
		pct = MaxUIZoomPct
	}
	if a == nil {
		return pct
	}
	if a.Settings != nil && a.Settings.UIZoomStr != nil {
		a.Settings.UIZoomStr.Set(strconv.Itoa(pct))
	}
	a.postMu.RLock()
	c := a.uiCtx
	a.postMu.RUnlock()
	if c != nil {
		c.SetZoom(float32(pct) / 100.0)
	}
	_ = a.SaveVault()
	a.StatusBanner.Set(a.TP("zoom.changed_banner") + ": " + FormatUIZoomMultiplier(pct))
	return pct
}

// StepUIZoom steps the interface zoom multiplier up (`dir > 0`) or down (`dir < 0`) along `UIZoomPresetSteps`.
func (a *AppState) StepUIZoom(dir int) int {
	cur := a.UIZoomPctPeek()
	if dir == 0 {
		return cur
	}
	if dir > 0 {
		for _, step := range UIZoomPresetSteps {
			if step > cur {
				return a.SetUIZoomPct(step)
			}
		}
		return a.SetUIZoomPct(MaxUIZoomPct)
	}
	for i := len(UIZoomPresetSteps) - 1; i >= 0; i-- {
		if UIZoomPresetSteps[i] < cur {
			return a.SetUIZoomPct(UIZoomPresetSteps[i])
		}
	}
	return a.SetUIZoomPct(MinUIZoomPct)
}

// ResetUIZoom restores the global interface zoom multiplier to `1.0× (100%)`.
func (a *AppState) ResetUIZoom() int {
	return a.SetUIZoomPct(DefaultUIZoomPct)
}

// CopyActiveSelectionShortcut handles fallback `Ctrl+Shift+C` when focus is outside an active terminal selection
// (copying the active terminal's cached selection/screen or selected Hex packet frame cleanly).
func (a *AppState) CopyActiveSelectionShortcut() bool {
	if a == nil {
		return false
	}
	tab := a.ActiveTab()
	if tab == nil {
		return false
	}
	if tab.LastSelectedText != nil {
		if sel := tab.LastSelectedText.Peek(); sel != "" {
			a.CopyTextToClipboard(sel)
			a.ScheduleClipboardAutoClear()
			return true
		}
	}
	if mode := ViewMode(tab.Mode.Peek()); mode == ViewModeHex || mode == ViewModeSplit {
		if row, ok := FindFrameBySeqBinary(tab.Frames.Peek(), tab.SelectedSeq.Peek()); ok && len(row.Raw) > 0 {
			a.CopyTextToClipboard(FormatHexInlineFast(row.Raw, len(row.Raw)))
			return true
		}
	}
	if tab.Term != nil {
		if txt := strings.TrimRight(tab.Term.Text(), "\n "); txt != "" {
			a.CopyTextToClipboard(txt)
			a.ScheduleClipboardAutoClear()
			return true
		}
	}
	return false
}

// PopulateUIZoomMenu populates an interactive Interface Zoom Multiplier menu (View -> Interface Zoom menu & status bar pill).
func (a *AppState) PopulateUIZoomMenu(m *ui.Menu) {
	if a == nil || m == nil {
		return
	}
	cur := a.UIZoomPctPeek()
	m.Item(a.TP("zoom.in")).
		Shortcut(ui.Cmd, ui.KeyEqual).
		Disabled(cur >= MaxUIZoomPct).
		OnClick(func() { a.StepUIZoom(1) })
	m.Item(a.TP("zoom.out")).
		Shortcut(ui.Cmd, ui.KeyMinus).
		Disabled(cur <= MinUIZoomPct).
		OnClick(func() { a.StepUIZoom(-1) })
	m.Item(a.TP("zoom.reset")).
		Shortcut(ui.Cmd, ui.Key0).
		Disabled(cur == DefaultUIZoomPct).
		OnClick(func() { a.ResetUIZoom() })
	m.Separator()
	for _, step := range UIZoomPresetSteps {
		pct := step
		label := FormatUIZoomMultiplier(pct)
		if pct == DefaultUIZoomPct {
			label += " · " + a.TP("zoom.default_tag")
		}
		m.Item(label).
			Checked(cur == pct).
			OnClick(func() { a.SetUIZoomPct(pct) })
	}
}
