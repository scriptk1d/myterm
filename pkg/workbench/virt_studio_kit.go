// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file virt_studio_kit.go
 * @brief Unified Virtualization Studio Design System shared across KVM/libvirt, Proxmox VE,
 *        and VMware vSphere/ESXi studios aligned with nothing UI1-UI6 guidelines (>=24px hit
 *        targets, disabled-reason tooltips, keyboard Enter/Space/Arrow navigation, and semantic
 *        RoleTab/Checked accessibility states).
 * @ingroup workbench
 */
package workbench

import (
	"github.com/scriptk1d/nothing/badge"
	"github.com/scriptk1d/nothing/button"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

const (
	// VirtSidebarWidth is the shared inventory sidebar width across KVM, PVE, and vSphere studios.
	VirtSidebarWidth = 252

	// Platform brand accent colors (the only visual differentiator between the three studios).
	VirtAccentPVEHex     = "#f97316"
	VirtAccentVSphereHex = "#0284c7"
)

// VirtFilterItem describes a single option in a studio sidebar filter strip.
type VirtFilterItem struct {
	ID    string
	Label string
}

// VirtTabItem describes a single tab in a studio detail underline tab bar.
type VirtTabItem struct {
	ID    string
	Label string
}

// VirtTreeRowOptions configures a flat inventory tree row in a studio sidebar.
type VirtTreeRowOptions struct {
	Label       string
	AccessLabel string
	Meta        string
	DotColor    s.Color
	Active      bool
	Indent      int
	Accent      s.Color
	OnClick     func()
	ContextMenu func(m *ui.Menu)
}

// VirtContrastText picks WCAG-compliant high-contrast foreground text for a solid accent background.
// When bg is the theme's dynamic Palette.Accent token, it delegates to Palette.AccentText; for explicit
// RGB brand accents, it evaluates relative luminance so pastel accents never receive low-contrast white text.
func VirtContrastText(bg s.Color) s.Color {
	return s.ContrastText(bg)
}

// VirtToneBadge renders a semantic status pill via nothing/badge.
func VirtToneBadge(label string, tone badge.Tone) ui.Element {
	return badge.Pill(label, tone)
}

// VirtStatusBadge renders a unified compact outlined status/version badge.
func VirtStatusBadge(label string, color s.Color) {
	ui.Box().Style(
		s.Padding(2, 7),
		s.Radius(4),
		s.Background(color.Alpha(0.10)),
		s.BorderWidth(1),
		s.BorderColor(color.Alpha(0.55)),
		s.Shrink(0),
	).Children(func() {
		ui.Text(label).Style(
			s.Font("monospace"),
			s.FontSize(10),
			s.FontWeight(s.Semibold),
			s.TextColor(color),
			s.SingleLine(true),
		)
	})
}

// VirtFilterBar renders a unified compact equal-width sidebar filter strip with >=24px height,
// keyboard focus + Enter/Space/Arrow navigation, and semantic RoleTab/Checked state (UI4).
func VirtFilterBar(items []VirtFilterItem, activeID string, accent s.Color, onSelect func(string)) {
	ui.Row().Role(ui.RoleTabList).Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
		for idx, it := range items {
			i := idx
			item := it
			active := activeID == item.ID
			bg := s.Palette.Background
			fg := s.Palette.TextMuted
			if active {
				bg = accent
				fg = VirtContrastText(accent)
			}
			activate := func() {
				if onSelect != nil {
					onSelect(item.ID)
				}
			}
			ui.ButtonBase().
				Role(ui.RoleTab).
				Checked(active).
				Focusable().
				Label(item.Label).
				OnClick(activate).
				OnKey(func(ke ui.KeyEvent) bool {
					if ke.Mods != 0 {
						return false
					}
					switch ke.Key {
					case ui.KeyEnter, ui.KeySpace:
						activate()
						return true
					case ui.KeyRight:
						if onSelect != nil && len(items) > 0 {
							onSelect(items[(i+1)%len(items)].ID)
							return true
						}
					case ui.KeyLeft:
						if onSelect != nil && len(items) > 0 {
							onSelect(items[(i-1+len(items))%len(items)].ID)
							return true
						}
					}
					return false
				}).
				Style(
					s.Grow(1), s.Basis(0),
					s.MinHeight(24),
					s.Padding(3, 5), s.Radius(4),
					s.Align(s.Center), s.Justify(s.Center),
					s.Background(bg), s.Cursor(s.CursorPointer),
				).
				Children(func() {
					ui.Text(item.Label).Style(
						s.FontSize(10.5),
						s.FontWeight(s.Semibold),
						s.TextColor(fg),
						s.SingleLine(true),
					)
				})
		}
	})
}

// VirtTreeOverviewRow renders the top Overview / Cluster Summary item in a studio sidebar (>=24px height).
func VirtTreeOverviewRow(label string, active bool, accent s.Color, onClick func()) {
	bg := s.Transparent
	if active {
		bg = s.Palette.SurfaceHover
	}
	ui.ButtonBase().
		Checked(active).
		Focusable().
		Label(label).
		OnClick(onClick).
		Style(
			s.Width(s.Fill),
			s.MinHeight(26),
			s.Padding(5, 8),
			s.Radius(4),
			s.Background(bg),
			s.Hover(s.Background(s.Palette.SurfaceHover)),
			s.Align(s.Center),
			s.Justify(s.Start),
			s.Gap(6),
			s.Cursor(s.CursorPointer),
		).
		Children(func() {
			ui.Icon(IconServer).Style(s.Width(13), s.Height(13), s.TextColor(accent), s.Shrink(0))
			ui.Text(label).Style(
				s.FontSize(11.5),
				s.FontWeight(s.Semibold),
				s.TextColor(s.Palette.Text),
				s.SingleLine(true),
			)
		})
}

// VirtTreeItemRow renders a clean flat inventory row (host, VM, or LXC) with >=24px hit height.
func VirtTreeItemRow(opts VirtTreeRowOptions) {
	bg := s.Transparent
	if opts.Active {
		bg = s.Palette.SurfaceHover
	}
	accessLbl := opts.AccessLabel
	if accessLbl == "" {
		accessLbl = opts.Label
	}
	leftPad := float32(8 + opts.Indent)
	btn := ui.ButtonBase().Checked(opts.Active).Focusable().Label(accessLbl).OnClick(opts.OnClick)
	if opts.ContextMenu != nil {
		btn = btn.ContextMenu(opts.ContextMenu)
	}
	btn.Style(
		s.Width(s.Fill),
		s.MinHeight(26),
		s.Padding(4, 8, 4, leftPad),
		s.Radius(4),
		s.Background(bg),
		s.Hover(s.Background(s.Palette.SurfaceHover)),
		s.Align(s.Center),
		s.Justify(s.SpaceBetween),
		s.Gap(6),
		s.Cursor(s.CursorPointer),
	).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Grow(1), s.MinWidth(0)).Children(func() {
			ui.Box().Style(
				s.Width(7), s.Height(7), s.Radius(3.5),
				s.Background(opts.DotColor), s.Shrink(0),
			)
			ui.Text(opts.Label).Style(
				s.FontSize(11.5),
				s.TextColor(s.Palette.Text),
				s.SingleLine(true),
				s.Grow(1),
				s.MinWidth(0),
				s.Ellipsis("…"),
			)
		})
		if opts.Meta != "" {
			ui.Text(opts.Meta).Style(
				s.Font("monospace"),
				s.FontSize(10),
				s.TextColor(s.Palette.TextMuted),
				s.SingleLine(true),
				s.Shrink(0),
			)
		}
	})
}

// VirtSubTabBar renders a unified horizontal underline tab strip with >=28px hit height,
// keyboard focus + Enter/Space/Arrow navigation, and semantic RoleTab/Checked state (UI4).
func VirtSubTabBar(tabs []VirtTabItem, activeID string, accent s.Color, onSelect func(string)) {
	ui.Row().Role(ui.RoleTabList).Style(
		s.Width(s.Fill),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
		s.Gap(4),
	).Children(func() {
		for idx, t := range tabs {
			i := idx
			tabItem := t
			active := activeID == tabItem.ID
			fg := s.Palette.TextMuted
			bdr := s.Transparent
			if active {
				fg = accent
				bdr = accent
			}
			activate := func() {
				if onSelect != nil {
					onSelect(tabItem.ID)
				}
			}
			ui.ButtonBase().
				Role(ui.RoleTab).
				Checked(active).
				Focusable().
				Label(tabItem.Label).
				OnClick(activate).
				OnKey(func(ke ui.KeyEvent) bool {
					if ke.Mods != 0 {
						return false
					}
					switch ke.Key {
					case ui.KeyEnter, ui.KeySpace:
						activate()
						return true
					case ui.KeyRight:
						if onSelect != nil && len(tabs) > 0 {
							onSelect(tabs[(i+1)%len(tabs)].ID)
							return true
						}
					case ui.KeyLeft:
						if onSelect != nil && len(tabs) > 0 {
							onSelect(tabs[(i-1+len(tabs))%len(tabs)].ID)
							return true
						}
					}
					return false
				}).
				Style(
					s.MinHeight(28),
					s.Padding(5, 12),
					s.Align(s.Center),
					s.BorderWidth(0, 0, 2, 0),
					s.BorderColor(bdr),
					s.Cursor(s.CursorPointer),
				).
				Children(func() {
					ui.Text(tabItem.Label).Style(
						s.FontSize(11.5),
						s.FontWeight(s.Semibold),
						s.TextColor(fg),
						s.SingleLine(true),
					)
				})
		}
	})
}

// VirtKPICard renders a unified dashboard KPI metric card that wraps cleanly instead of crushing on narrow viewports.
func VirtKPICard(label, value, sub string, color s.Color) {
	ui.Column().Style(
		s.Grow(1), s.Basis(135), s.MinWidth(130),
		s.Padding(10, 12), s.Radius(6),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Gap(3),
	).Children(func() {
		ui.Text(label).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		ui.Text(value).Style(s.FontSize(17), s.FontWeight(s.Bold), s.TextColor(color), s.SingleLine(true))
		if sub != "" {
			ui.Text(sub).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		}
	})
}

// VirtHeaderActionBtn renders a 24px header/toolbar button with optional disabled reason support.
func VirtHeaderActionBtn(label, tooltip string, primary bool, accent s.Color, onClick func()) {
	if !primary {
		GhostPillButton(label, tooltip, true, onClick)
		return
	}
	ui.ButtonBase().
		Focusable().
		Label(label).
		Tooltip(tooltip).
		OnClick(onClick).
		Style(
			s.MinHeight(24),
			s.Padding(0, 10),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.Background(accent),
			s.Hover(s.Opacity(0.90)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Text(label).Style(
				s.FontSize(11),
				s.FontWeight(s.Semibold),
				s.TextColor(VirtContrastText(accent)),
				s.SingleLine(true),
			)
		})
}

// VirtPowerActionBtn renders a 24px VM lifecycle action button with disabled-reason support (UI1 & UI4).
func VirtPowerActionBtn(label string, primary bool, danger bool, accent s.Color, onClick func()) {
	VirtPowerActionBtnState(label, primary, danger, false, "", accent, onClick)
}

// VirtPowerActionBtnState renders a 24px VM lifecycle action button that remains visible when
// disabled and explains why via DisabledReason tooltip (UI1).
func VirtPowerActionBtnState(label string, primary bool, danger bool, disabled bool, disabledReason string, accent s.Color, onClick func()) {
	if disabled {
		button.Render(button.Options{
			Label:          label,
			Variant:        button.VariantSecondary,
			Size:           button.SizeSM,
			Disabled:       true,
			DisabledReason: disabledReason,
		})
		return
	}
	if primary {
		VirtHeaderActionBtn(label, label, true, accent, onClick)
		return
	}
	if danger {
		ui.ButtonBase().
			Focusable().
			Label(label).
			Tooltip(label).
			OnClick(onClick).
			Style(
				s.MinHeight(24),
				s.Padding(0, 9),
				s.Align(s.Center),
				s.Justify(s.Center),
				s.Radius(4),
				s.Background(s.Palette.Danger.Alpha(0.12)),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Danger.Alpha(0.45)),
				s.Hover(s.Background(s.Palette.Danger.Alpha(0.22))),
				s.Cursor(s.CursorPointer),
				s.Shrink(0),
			).
			Children(func() {
				ui.Text(label).Style(
					s.FontSize(11),
					s.FontWeight(s.Semibold),
					s.TextColor(s.Palette.Danger),
					s.SingleLine(true),
				)
			})
		return
	}
	GhostPillButton(label, label, true, onClick)
}
