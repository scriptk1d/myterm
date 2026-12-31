// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file virt_studio_kit.go
 * @brief Unified Virtualization Studio Design System shared across KVM/libvirt, Proxmox VE,
 *        and VMware vSphere/ESXi studios so header bars, sidebars, filter strips, inventory
 *        tree rows, status badges, underline sub-tabs, KPI cards, and action toolbars share
 *        identical geometry, typography, and interaction affordances.
 * @ingroup workbench
 */
package workbench

import (
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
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

// VirtFilterBar renders a unified compact equal-width sidebar filter strip.
func VirtFilterBar(items []VirtFilterItem, activeID string, accent s.Color, onSelect func(string)) {
	ui.Row().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
		for _, it := range items {
			item := it
			active := activeID == item.ID
			bg := s.Palette.Background
			fg := s.Palette.TextMuted
			if active {
				bg = accent
				fg = s.Hex("#ffffff")
			}
			ui.ButtonBase().Label(item.Label).OnClick(func() {
				if onSelect != nil {
					onSelect(item.ID)
				}
			}).Style(
				s.Grow(1), s.Basis(0),
				s.Padding(4, 5), s.Radius(4),
				s.Align(s.Center), s.Justify(s.Center),
				s.Background(bg), s.Cursor(s.CursorPointer),
			).Children(func() {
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

// VirtTreeOverviewRow renders the top Overview / Cluster Summary item in a studio sidebar.
func VirtTreeOverviewRow(label string, active bool, accent s.Color, onClick func()) {
	bg := s.Transparent
	if active {
		bg = s.Palette.SurfaceHover
	}
	ui.ButtonBase().Label(label).OnClick(onClick).Style(
		s.Width(s.Fill),
		s.Padding(6, 8),
		s.Radius(4),
		s.Background(bg),
		s.Hover(s.Background(s.Palette.SurfaceHover)),
		s.Align(s.Center),
		s.Justify(s.Start),
		s.Gap(6),
		s.Cursor(s.CursorPointer),
	).Children(func() {
		ui.Icon(IconServer).Style(s.Width(13), s.Height(13), s.TextColor(accent), s.Shrink(0))
		ui.Text(label).Style(
			s.FontSize(11.5),
			s.FontWeight(s.Semibold),
			s.TextColor(s.Palette.Text),
			s.SingleLine(true),
		)
	})
}

// VirtTreeItemRow renders a clean flat inventory row (host, VM, or LXC) matching PVE's tree density.
func VirtTreeItemRow(opts VirtTreeRowOptions) {
	bg := s.Transparent
	if opts.Active {
		bg = s.Palette.SurfaceHover
	}
	accessLbl := opts.AccessLabel
	if accessLbl == "" {
		accessLbl = opts.Label
	}
	leftPad := 8 + opts.Indent
	btn := ui.ButtonBase().Label(accessLbl).OnClick(opts.OnClick)
	if opts.ContextMenu != nil {
		btn = btn.ContextMenu(opts.ContextMenu)
	}
	btn.Style(
		s.Width(s.Fill),
		s.Padding(5, 8, 5, float32(leftPad)),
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

// VirtSubTabBar renders a unified horizontal underline tab strip across KVM, PVE, and vSphere.
func VirtSubTabBar(tabs []VirtTabItem, activeID string, accent s.Color, onSelect func(string)) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.BorderWidth(0, 0, 1, 0),
		s.BorderColor(s.Palette.Border),
		s.Gap(4),
	).Children(func() {
		for _, t := range tabs {
			tabItem := t
			active := activeID == tabItem.ID
			fg := s.Palette.TextMuted
			bdr := s.Transparent
			if active {
				fg = accent
				bdr = accent
			}
			ui.ButtonBase().Label(tabItem.Label).OnClick(func() {
				if onSelect != nil {
					onSelect(tabItem.ID)
				}
			}).Style(
				s.Padding(6, 12),
				s.BorderWidth(0, 0, 2, 0),
				s.BorderColor(bdr),
				s.Cursor(s.CursorPointer),
			).Children(func() {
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

// VirtKPICard renders a unified dashboard KPI metric card.
func VirtKPICard(label, value, sub string, color s.Color) {
	ui.Column().Style(
		s.Grow(1), s.Basis(0),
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

// VirtHeaderActionBtn renders a compact header/toolbar button matching GhostPillButton height.
func VirtHeaderActionBtn(label, tooltip string, primary bool, accent s.Color, onClick func()) {
	if !primary {
		GhostPillButton(label, tooltip, true, onClick)
		return
	}
	ui.ButtonBase().Label(label).Tooltip(tooltip).OnClick(onClick).Style(
		s.Padding(3, 10),
		s.Radius(4),
		s.Background(accent),
		s.Cursor(s.CursorPointer),
		s.Shrink(0),
	).Children(func() {
		ui.Text(label).Style(
			s.FontSize(11),
			s.FontWeight(s.Semibold),
			s.TextColor(s.Hex("#ffffff")),
			s.SingleLine(true),
		)
	})
}

// VirtPowerActionBtn renders a clean VM lifecycle action button without garish rainbow fills.
func VirtPowerActionBtn(label string, primary bool, danger bool, accent s.Color, onClick func()) {
	if primary {
		VirtHeaderActionBtn(label, label, true, accent, onClick)
		return
	}
	if danger {
		ui.ButtonBase().Label(label).OnClick(onClick).Style(
			s.Padding(3, 9),
			s.Radius(4),
			s.Background(s.Palette.Danger.Alpha(0.12)),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Danger.Alpha(0.45)),
			s.Hover(s.Background(s.Palette.Danger.Alpha(0.22))),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).Children(func() {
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
