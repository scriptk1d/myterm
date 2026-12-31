// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file geoip_state.go
 * @brief Reactive GeoIP workbench state, online Loyalsoldier/geoip MMDB updater controller,
 *        compact toggleable country/region badge pill, and Settings panel section.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/geoip"
)

// GeoIPUIState holds reactive signals and the live GeoIP manager attached to AppState.
type GeoIPUIState struct {
	Manager    *geoip.Manager
	Revision   *ui.Signal[uint64]
	Updating   *ui.Signal[bool]
	Progress   *ui.Signal[geoip.UpdateProgress]
	StatusText *ui.Signal[string]
	StatusOK   *ui.Signal[bool]
	LastError  *ui.Signal[string]

	// Optional test override for deterministic online update tests without external network calls.
	UpdateOptsOverride *geoip.UpdateOptions

	mu        sync.Mutex
	cancelFn  context.CancelFunc
	updateGen atomic.Uint64
}

// NewGeoIPUIState initializes a GeoIPUIState backed by the default per-user MMDB path.
func NewGeoIPUIState() *GeoIPUIState {
	return &GeoIPUIState{
		Manager:    geoip.NewManager(""),
		Revision:   ui.NewSignal[uint64](1),
		Updating:   ui.NewSignal(false),
		Progress:   ui.NewSignal(geoip.UpdateProgress{}),
		StatusText: ui.NewSignal(""),
		StatusOK:   ui.NewSignal(true),
		LastError:  ui.NewSignal(""),
	}
}

// GeoIPState returns the initialized GeoIPUIState for app.
func (a *AppState) GeoIPState() *GeoIPUIState {
	if a == nil {
		return nil
	}
	if a.GeoIP == nil {
		a.GeoIP = NewGeoIPUIState()
	}
	return a.GeoIP
}

// ShowGeoIPBadgesReactive reports whether GeoIP region badges should be rendered (reactive).
func (a *AppState) ShowGeoIPBadgesReactive() bool {
	if a == nil || a.Settings == nil || a.Settings.ShowGeoIPBadges == nil {
		return true
	}
	return a.Settings.ShowGeoIPBadges.Get()
}

// ToggleGeoIPBadges toggles visibility of GeoIP region badges and persists the preference.
func (a *AppState) ToggleGeoIPBadges() {
	if a == nil || a.Settings == nil || a.Settings.ShowGeoIPBadges == nil {
		return
	}
	a.Settings.ShowGeoIPBadges.Set(!a.Settings.ShowGeoIPBadges.Peek())
	_ = a.SaveVault()
}

// LookupGeoIPReactive resolves an IP/endpoint string reactively so UI cards update live
// whenever a new MMDB database is downloaded or reloaded.
func (a *AppState) LookupGeoIPReactive(raw string) (geoip.Info, bool) {
	if a == nil {
		return geoip.Info{}, false
	}
	g := a.GeoIPState()
	if g == nil || g.Manager == nil {
		return geoip.Info{}, false
	}
	_ = g.Revision.Get()
	return g.Manager.LookupString(raw)
}

// LookupGeoIPFirstReactive tries candidate strings in order and returns the first resolved GeoIP Info.
func (a *AppState) LookupGeoIPFirstReactive(candidates ...string) (geoip.Info, bool) {
	if a == nil {
		return geoip.Info{}, false
	}
	g := a.GeoIPState()
	if g == nil || g.Manager == nil {
		return geoip.Info{}, false
	}
	_ = g.Revision.Get()
	for _, c := range candidates {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if info, ok := g.Manager.LookupString(c); ok {
			return info, true
		}
	}
	return geoip.Info{}, false
}

// CancelGeoIPUpdate cancels any active GeoIP database download.
func (a *AppState) CancelGeoIPUpdate() {
	g := a.GeoIPState()
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.cancelFn != nil {
		g.cancelFn()
		g.cancelFn = nil
	}
	g.mu.Unlock()
	g.Updating.Set(false)
}

// UpdateGeoIPDatabaseAsync downloads, verifies, and hot-reloads the GeoIP MMDB database in the background.
func (a *AppState) UpdateGeoIPDatabaseAsync() {
	if a == nil {
		return
	}
	g := a.GeoIPState()
	if g == nil || g.Manager == nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	g.mu.Lock()
	if g.cancelFn != nil {
		g.cancelFn()
	}
	g.cancelFn = cancel
	gen := g.updateGen.Add(1)
	g.mu.Unlock()

	srcURL := geoip.DefaultLoyalsoldierDownloadURL
	if a.Settings != nil && a.Settings.GeoIPSourceURL != nil {
		if v := strings.TrimSpace(a.Settings.GeoIPSourceURL.Peek()); v != "" {
			srcURL = v
		}
	}

	opts := geoip.UpdateOptions{
		SourceURL: srcURL,
	}
	if g.UpdateOptsOverride != nil {
		opts = *g.UpdateOptsOverride
		if strings.TrimSpace(opts.SourceURL) == "" {
			opts.SourceURL = srcURL
		}
	}
	opts.OnProgress = func(p geoip.UpdateProgress) {
		a.PostUI(func() {
			if g.updateGen.Load() != gen {
				return
			}
			g.Progress.Set(p)
		})
	}

	g.Updating.Set(true)
	g.LastError.Set("")
	g.Progress.Set(geoip.UpdateProgress{Stage: "resolving"})
	g.StatusOK.Set(true)
	g.StatusText.Set(a.TP("geoip.progress_resolving"))

	go func() {
		res, err := g.Manager.UpdateOnline(ctx, opts)
		cancel()

		a.PostUI(func() {
			if g.updateGen.Load() != gen {
				return
			}
			g.Updating.Set(false)
			if err != nil {
				g.LastError.Set(err.Error())
				g.StatusOK.Set(false)
				msg := fmt.Sprintf(a.TP("geoip.update_err_fmt"), err.Error())
				g.StatusText.Set(msg)
				a.StatusBanner.Set(msg)
				return
			}
			g.LastError.Set("")
			g.StatusOK.Set(true)
			ver := res.Meta.Version
			if ver == "" {
				ver = "latest"
			}
			msg := fmt.Sprintf(a.TP("geoip.update_ok_fmt"), ver, formatGeoIPBytes(res.Meta.FileSize))
			g.StatusText.Set(msg)
			a.StatusBanner.Set("[OK] " + msg)
			g.Revision.Set(g.Revision.Peek() + 1)
		})
	}()
}

// geoIPBadgeColor selects a subtle semantic accent color for a resolved GeoIP Info.
func geoIPBadgeColor(info geoip.Info) s.Color {
	if info.IsPrivate {
		return s.Palette.TextMuted
	}
	switch info.BadgeText() {
	case "CF", "AWS", "GOOG", "FST", "TG", "META", "NFLX":
		return s.Hex("#f59e0b")
	default:
		return s.Hex("#38bdf8")
	}
}

// renderGeoIPBadgePill renders a compact, zoom-proportional uppercase country/region pill (e.g., "SG", "US", "GOOG").
func renderGeoIPBadgePill(info geoip.Info, scale float32) {
	if !info.Valid() {
		return
	}
	if scale < 0.35 {
		scale = 0.35
	} else if scale > 1.80 {
		scale = 1.80
	}
	col := geoIPBadgeColor(info)
	fs := 8.2 * scale
	padV := 1.0 * scale
	padH := 4.0 * scale
	rad := 3.0 * scale
	bdrW := max(0.55, 0.8*scale)
	ui.Box().Style(
		s.Padding(padV, padH),
		s.Radius(rad),
		s.Shrink(0),
		s.Background(col.Alpha(0.16)),
		s.BorderWidth(bdrW),
		s.BorderColor(col.Alpha(0.42)),
		s.Align(s.Center),
		s.Justify(s.Center),
	).Children(func() {
		ui.Text(info.BadgeText()).Style(
			s.Font("monospace"),
			s.FontSize(fs),
			s.FontWeight(s.Semibold),
			s.TextColor(col),
			s.SingleLine(true),
		)
	})
}

// renderGeoIPToolbarToggleChip renders a compact 1-click toggle chip in topology toolbars
// to show or hide GeoIP country/region badges on node cards.
func renderGeoIPToolbarToggleChip(app *AppState) {
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		on := app.ShowGeoIPBadgesReactive()
		ChipButton(app.T("geoip.chip_label"), app.TP("geoip.chip_tip"), on, func() {
			app.ToggleGeoIPBadges()
		})
	})
}

// renderGeoIPSettingsSection renders the GeoIP lookup & online Loyalsoldier/geoip updater card in Settings -> General.
func renderGeoIPSettingsSection(app *AppState, ws *WorkbenchSettings) {
	g := app.GeoIPState()
	renderSettingsSectionCard(app.T("geoip.sec_title"), func() {
		renderSettingToggleRow(ws.ShowGeoIPBadges, app.T("geoip.toggle_badges"), func() {
			_ = app.SaveVault()
		})

		// Live database status summary
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			_ = g.Revision.Get()
			st := g.Manager.Status()
			updating := g.Updating.Get()
			prog := g.Progress.Get()
			statusMsg := g.StatusText.Get()
			statusOK := g.StatusOK.Get()

			var summary string
			summaryCol := s.Palette.TextMuted
			if updating {
				summaryCol = s.Palette.Accent
				switch prog.Stage {
				case "downloading":
					summary = fmt.Sprintf(app.TP("geoip.progress_dl_fmt"), formatGeoIPBytes(prog.Downloaded), formatGeoIPBytes(prog.Total), prog.Percent)
				case "verifying", "reloading":
					summary = app.TP("geoip.progress_verifying")
				default:
					summary = app.TP("geoip.progress_resolving")
				}
			} else if st.Loaded {
				summaryCol = s.Palette.Success
				ver := st.Meta.Version
				if ver == "" {
					ver = "local"
				}
				dbType := st.Meta.DatabaseType
				if dbType == "" {
					dbType = "Country.mmdb"
				}
				summary = fmt.Sprintf(app.TP("geoip.status_loaded_fmt"), dbType, ver, formatGeoIPBytes(st.Meta.FileSize))
			} else {
				summary = app.TP("geoip.status_not_loaded")
			}

			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Text(summary).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(summaryCol))
				if !updating && statusMsg != "" && !statusOK {
					ui.Text(statusMsg).Style(s.FontSize(10.5), s.TextColor(s.Palette.Danger))
				}
			})
		})

		// Source URL input + Reset + Update button row
		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("geoip.source_url_label")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(ws.GeoIPSourceURL).
					Placeholder(geoip.DefaultLoyalsoldierDownloadURL).
					OnChange(func() {
						_ = app.SaveVault()
					}).
					Style(s.Grow(1), s.MinWidth(200), s.Height(28), s.Font("monospace"), s.FontSize(11))

				GhostPillButton(app.T("geoip.btn_reset_url"), geoip.DefaultLoyalsoldierDownloadURL, false, func() {
					ws.GeoIPSourceURL.Set(geoip.DefaultLoyalsoldierDownloadURL)
					_ = app.SaveVault()
				})

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					updating := g.Updating.Get()
					if updating {
						GhostPillButton(app.T("geoip.btn_cancel"), app.TP("geoip.btn_cancel"), false, func() {
							app.CancelGeoIPUpdate()
						})
						return
					}
					ui.PrimaryButton(app.T("geoip.btn_update")).
						Style(s.Height(28), s.Padding(0, 12), s.FontSize(11), s.Shrink(0)).
						OnClick(func() {
							app.UpdateGeoIPDatabaseAsync()
						})
				})
			})
		})
	})
}

func formatGeoIPBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
	)
	switch {
	case n >= gb:
		return fmt.Sprintf("%.2f GB", float64(n)/float64(gb))
	case n >= mb:
		return fmt.Sprintf("%.2f MB", float64(n)/float64(mb))
	case n >= kb:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(kb))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
