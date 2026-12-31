// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mydesk_indicator_win.go
 * @brief Collapsible bottom-right topmost floating indicator window ("Remote Control Active")
 *        that pops up automatically whenever the local machine is being remotely controlled,
 *        viewed, or queried for incoming remote access approval via MyDesk.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/appicon"
	"myterm/pkg/mydesk"
)

const (
	myDeskIndicatorExpandedW      = 324
	myDeskIndicatorExpandedH      = 128
	myDeskIndicatorExpandedDualH  = 168
	myDeskIndicatorCollapsedW     = 136
	myDeskIndicatorCollapsedH     = 40
	myDeskIndicatorScreenMargin   = 16
	myDeskIndicatorCollapsedEdgeY = 24
)

func init() {
	mergeIndicatorI18n := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeIndicatorI18n("en", map[string]string{
		"mydesk.ind.controlling":      "Remote Control Active",
		"mydesk.ind.viewing":          "Remote Viewing Active",
		"mydesk.ind.request":          "Incoming Remote Request",
		"mydesk.ind.collapsed_ctrl":   "◂ Remote",
		"mydesk.ind.collapsed_view":   "◂ Viewing",
		"mydesk.ind.collapsed_req":    "◂ Request",
		"mydesk.ind.collapse_btn":     "Collapse ▸",
		"mydesk.ind.collapse_tip":     "Collapse to bottom-right screen edge",
		"mydesk.ind.expand_tip":       "Expand remote control status window",
		"mydesk.ind.disconnect_btn":   "Disconnect",
		"mydesk.ind.main_win_btn":     "Main Window",
		"mydesk.ind.perm_control":     "Full Control",
		"mydesk.ind.perm_view":        "View Only",
		"mydesk.ind.approve_ctrl":     "Allow Control",
		"mydesk.ind.approve_view":     "View Only",
		"mydesk.ind.reject":           "Reject",
		"mydesk.ind.multi_peers":      "%d remote sessions",
		"mydesk.ind.disconnected_msg": "Disconnected active remote control session",
	})

	mergeIndicatorI18n("zh-CN", map[string]string{
		"mydesk.ind.controlling":      "正在被远程控制",
		"mydesk.ind.viewing":          "正在被远程观看",
		"mydesk.ind.request":          "收到远程控制请求",
		"mydesk.ind.collapsed_ctrl":   "◂ 远控中",
		"mydesk.ind.collapsed_view":   "◂ 观看中",
		"mydesk.ind.collapsed_req":    "◂ 待确认",
		"mydesk.ind.collapse_btn":     "收起 ▸",
		"mydesk.ind.collapse_tip":     "折叠收起到屏幕右下角边缘",
		"mydesk.ind.expand_tip":       "展开远程控制状态小窗",
		"mydesk.ind.disconnect_btn":   "断开连接",
		"mydesk.ind.main_win_btn":     "主界面",
		"mydesk.ind.perm_control":     "键鼠控制",
		"mydesk.ind.perm_view":        "仅观看",
		"mydesk.ind.approve_ctrl":     "允许控制",
		"mydesk.ind.approve_view":     "仅观看",
		"mydesk.ind.reject":           "拒绝",
		"mydesk.ind.multi_peers":      "%d 个远端连接",
		"mydesk.ind.disconnected_msg": "已断开当前远程控制连接",
	})

	mergeIndicatorI18n("zh-TW", map[string]string{
		"mydesk.ind.controlling":      "正在被遠端控制",
		"mydesk.ind.viewing":          "正在被遠端觀看",
		"mydesk.ind.request":          "收到遠端控制請求",
		"mydesk.ind.collapsed_ctrl":   "◂ 遠控中",
		"mydesk.ind.collapsed_view":   "◂ 觀看中",
		"mydesk.ind.collapsed_req":    "◂ 待確認",
		"mydesk.ind.collapse_btn":     "收起 ▸",
		"mydesk.ind.collapse_tip":     "折疊收起到螢幕右下角邊緣",
		"mydesk.ind.expand_tip":       "展開遠端控制狀態小窗",
		"mydesk.ind.disconnect_btn":   "中斷連線",
		"mydesk.ind.main_win_btn":     "主介面",
		"mydesk.ind.perm_control":     "鍵鼠控制",
		"mydesk.ind.perm_view":        "僅觀看",
		"mydesk.ind.approve_ctrl":     "允許控制",
		"mydesk.ind.approve_view":     "僅觀看",
		"mydesk.ind.reject":           "拒絕",
		"mydesk.ind.multi_peers":      "%d 個遠端連線",
		"mydesk.ind.disconnected_msg": "已中斷目前遠端控制連線",
	})

	mergeIndicatorI18n("ja", map[string]string{
		"mydesk.ind.controlling":      "リモート操作中",
		"mydesk.ind.viewing":          "画面共有中（閲覧のみ）",
		"mydesk.ind.request":          "リモート接続リクエスト",
		"mydesk.ind.collapsed_ctrl":   "◂ 遠隔中",
		"mydesk.ind.collapsed_view":   "◂ 閲覧中",
		"mydesk.ind.collapsed_req":    "◂ 承認待ち",
		"mydesk.ind.collapse_btn":     "折りたたむ ▸",
		"mydesk.ind.collapse_tip":     "画面右端へ折りたたむ",
		"mydesk.ind.expand_tip":       "リモート制御ウィンドウを展開",
		"mydesk.ind.disconnect_btn":   "切断",
		"mydesk.ind.main_win_btn":     "メイン画面",
		"mydesk.ind.perm_control":     "操作許可",
		"mydesk.ind.perm_view":        "閲覧のみ",
		"mydesk.ind.approve_ctrl":     "操作許可",
		"mydesk.ind.approve_view":     "閲覧のみ",
		"mydesk.ind.reject":           "拒否",
		"mydesk.ind.multi_peers":      "%d 件のリモート接続",
		"mydesk.ind.disconnected_msg": "リモート接続を切断しました",
	})
}

type myDeskIndicatorController struct {
	mu             sync.Mutex
	win            *mygo.Window
	visible        *ui.Signal[bool]
	collapsed      *ui.Signal[bool]
	durationText   *ui.Signal[string]
	lastReqID      uint64
	lastLayoutMode int
	programClosing bool
	timerStop      chan struct{}
}

func (u *MyDeskUIState) ensureIndicatorCtrl() *myDeskIndicatorController {
	u.indOnce.Do(func() {
		u.indCtrl = &myDeskIndicatorController{
			visible:      ui.NewSignal(false),
			collapsed:    ui.NewSignal(false),
			durationText: ui.NewSignal("00:00"),
		}
	})
	return u.indCtrl
}

// IsMyDeskIndicatorVisible reports reactively whether the bottom-right remote control floating reminder is active.
func (a *AppState) IsMyDeskIndicatorVisible() bool {
	if a == nil || a.MyDeskUI == nil {
		return false
	}
	return a.MyDeskUI.ensureIndicatorCtrl().visible.Get()
}

// IsMyDeskIndicatorVisiblePeek reports whether the bottom-right remote control floating reminder is active without subscribing.
func (a *AppState) IsMyDeskIndicatorVisiblePeek() bool {
	if a == nil || a.MyDeskUI == nil {
		return false
	}
	return a.MyDeskUI.ensureIndicatorCtrl().visible.Peek()
}

// IsMyDeskIndicatorCollapsed reports reactively whether the remote control floating reminder is collapsed to the right screen edge.
func (a *AppState) IsMyDeskIndicatorCollapsed() bool {
	if a == nil || a.MyDeskUI == nil {
		return false
	}
	return a.MyDeskUI.ensureIndicatorCtrl().collapsed.Get()
}

// IsMyDeskIndicatorCollapsedPeek reports whether the remote control floating reminder is collapsed without subscribing.
func (a *AppState) IsMyDeskIndicatorCollapsedPeek() bool {
	if a == nil || a.MyDeskUI == nil {
		return false
	}
	return a.MyDeskUI.ensureIndicatorCtrl().collapsed.Peek()
}

// SetMyDeskIndicatorCollapsed collapses (`true`) or expands (`false`) the bottom-right remote control floating window.
func (a *AppState) SetMyDeskIndicatorCollapsed(collapsed bool) {
	if a == nil || a.MyDeskUI == nil {
		return
	}
	ctrl := a.MyDeskUI.ensureIndicatorCtrl()
	if ctrl.collapsed.Peek() == collapsed {
		return
	}
	ctrl.collapsed.Set(collapsed)
	a.repositionMyDeskIndicatorWindow()
}

// ToggleMyDeskIndicatorCollapsed toggles the bottom-right remote control floating window between expanded card and edge pill.
func (a *AppState) ToggleMyDeskIndicatorCollapsed() bool {
	if a == nil || a.MyDeskUI == nil {
		return false
	}
	next := !a.MyDeskUI.ensureIndicatorCtrl().collapsed.Peek()
	a.SetMyDeskIndicatorCollapsed(next)
	return next
}

// DisconnectAllMyDeskViewers immediately disconnects all connected remote viewers from the local HostServer.
func (a *AppState) DisconnectAllMyDeskViewers() int {
	if a == nil || a.MyDeskHost == nil {
		return 0
	}
	n := a.MyDeskHost.DisconnectAllViewers()
	if a.MyDeskUI != nil {
		a.MyDeskUI.ConnectedViewers.Set(a.MyDeskHost.Viewers())
		a.MyDeskUI.PendingApprovals.Set(a.MyDeskHost.PendingApprovals())
	}
	if n > 0 && a.StatusBanner != nil {
		a.StatusBanner.Set(a.TP("mydesk.ind.disconnected_msg"))
	}
	a.SyncMyDeskRemoteIndicatorWindow()
	return n
}

// ShowMainWindowForMyDesk restores and focuses the main myterm window (even from system tray or minimized state)
// and reveals the MyDesk Remote Control management panel.
// RaiseMyDeskIndicatorInactive ensures the bottom-right remote control floating reminder stays above the main window
// even on bare/minimal X11 environments that do not enforce _NET_WM_STATE_ABOVE automatically, without stealing focus.
// ScheduleRaiseMyDeskIndicatorInactive ensures the bottom-right remote control reminder remains above the main window
// after restoring/focusing the main window on Linux X11 (including bare X11 servers without an EWMH window manager).
func (a *AppState) ScheduleRaiseMyDeskIndicatorInactive() {
	if runtime.GOOS != "linux" || os.Getenv("WAYLAND_DISPLAY") != "" || a == nil || a.MyDeskUI == nil {
		return
	}
	if !a.IsMyDeskIndicatorVisiblePeek() {
		return
	}
	time.AfterFunc(80*time.Millisecond, func() {
		a.PostUI(func() {
			if !a.IsMyDeskIndicatorVisiblePeek() || a.Window() == nil {
				return
			}
			ctrl := a.MyDeskUI.ensureIndicatorCtrl()
			wantCollapsed := ctrl.collapsed.Peek()
			ctrl.mu.Lock()
			oldWin := ctrl.win
			ctrl.win = nil
			ctrl.lastLayoutMode = 0
			ctrl.programClosing = true
			ctrl.mu.Unlock()
			if oldWin != nil {
				oldWin.Close()
			}
			ctrl.collapsed.Set(wantCollapsed)
			a.SyncMyDeskRemoteIndicatorWindow()
		})
	})
}

func (a *AppState) ShowMainWindowForMyDesk() {
	if a == nil {
		return
	}
	a.RestoreFromSystemTray()
	a.SetToolkitSectionExpanded("mydesk", true)
	if a.TunnelsPanelFilter != nil {
		a.TunnelsPanelFilter.Set("mydesk")
	}
	if a.HasFeature(FeatTunnels) {
		a.RevealPanel(PanelTunnels)
	} else {
		a.OpenMyDeskStudioTab()
	}
	a.ScheduleRaiseMyDeskIndicatorInactive()
}

func computeMyDeskIndicatorWorkArea() mygo.Rectangle {
	disp := mygo.Screen.PrimaryDisplay()
	wa := disp.WorkArea
	if wa.Width <= 0 || wa.Height <= 0 {
		wa = disp.Bounds
	}
	if wa.Width <= 0 || wa.Height <= 0 {
		wa = mygo.Rectangle{X: 0, Y: 0, Width: 1440, Height: 900}
	}
	return wa
}

func computeMyDeskIndicatorTargetBounds(wa mygo.Rectangle, collapsed bool, hasBothViewerAndApproval bool) (mygo.Rectangle, int) {
	if collapsed {
		w := myDeskIndicatorCollapsedW
		h := myDeskIndicatorCollapsedH
		x := wa.X + wa.Width - w
		y := wa.Y + wa.Height - h - myDeskIndicatorCollapsedEdgeY
		return mygo.Rectangle{X: x, Y: y, Width: w, Height: h}, 1
	}
	w := myDeskIndicatorExpandedW
	h := myDeskIndicatorExpandedH
	mode := 2
	if hasBothViewerAndApproval {
		h = myDeskIndicatorExpandedDualH
		mode = 3
	}
	x := wa.X + wa.Width - w - myDeskIndicatorScreenMargin
	y := wa.Y + wa.Height - h - myDeskIndicatorScreenMargin
	return mygo.Rectangle{X: x, Y: y, Width: w, Height: h}, mode
}

func applyMyDeskIndicatorWindowGeometry(win *mygo.Window, rect mygo.Rectangle) {
	if win == nil {
		return
	}
	win.SetResizable(true)
	win.SetMinimumSize(rect.Width, rect.Height)
	win.SetMaximumSize(rect.Width, rect.Height)
	win.SetBounds(rect)
	win.SetResizable(false)
}

func formatMyDeskIndicatorDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	secs := int(d.Seconds())
	h := secs / 3600
	m := (secs % 3600) / 60
	s := secs % 60
	if h > 0 {
		return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%02d:%02d", m, s)
}

func (a *AppState) refreshMyDeskIndicatorDurationText() {
	if a == nil || a.MyDeskUI == nil {
		return
	}
	u := a.MyDeskUI
	ctrl := u.ensureIndicatorCtrl()
	viewers := u.ConnectedViewers.Peek()
	if len(viewers) > 0 {
		earliest := viewers[0].ConnectedAt
		for _, v := range viewers[1:] {
			if !v.ConnectedAt.IsZero() && (earliest.IsZero() || v.ConnectedAt.Before(earliest)) {
				earliest = v.ConnectedAt
			}
		}
		if !earliest.IsZero() {
			ctrl.durationText.Set(formatMyDeskIndicatorDuration(time.Since(earliest)))
			return
		}
	}
	pend := u.PendingApprovals.Peek()
	if len(pend) > 0 && !pend[0].RequestedAt.IsZero() {
		ctrl.durationText.Set(formatMyDeskIndicatorDuration(time.Since(pend[0].RequestedAt)))
		return
	}
	ctrl.durationText.Set("00:00")
}

func (a *AppState) ensureMyDeskIndicatorDurationTimer(ctrl *myDeskIndicatorController) {
	ctrl.mu.Lock()
	if ctrl.timerStop != nil {
		ctrl.mu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	ctrl.timerStop = stopCh
	ctrl.mu.Unlock()

	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if a.IsShuttingDown() {
					return
				}
				a.PostUI(func() {
					if !ctrl.visible.Peek() {
						return
					}
					a.refreshMyDeskIndicatorDurationText()
				})
			}
		}
	}()
}

func stopMyDeskIndicatorDurationTimer(ctrl *myDeskIndicatorController) {
	if ctrl == nil {
		return
	}
	ctrl.mu.Lock()
	ch := ctrl.timerStop
	ctrl.timerStop = nil
	ctrl.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func (a *AppState) repositionMyDeskIndicatorWindow() {
	if a == nil || a.MyDeskUI == nil {
		return
	}
	u := a.MyDeskUI
	ctrl := u.ensureIndicatorCtrl()
	ctrl.mu.Lock()
	win := ctrl.win
	ctrl.mu.Unlock()
	if win == nil {
		return
	}
	dual := len(u.ConnectedViewers.Peek()) > 0 && len(u.PendingApprovals.Peek()) > 0
	rect, mode := computeMyDeskIndicatorTargetBounds(computeMyDeskIndicatorWorkArea(), ctrl.collapsed.Peek(), dual)
	ctrl.mu.Lock()
	ctrl.lastLayoutMode = mode
	ctrl.mu.Unlock()
	applyMyDeskIndicatorWindowGeometry(win, rect)
}

// SyncMyDeskRemoteIndicatorWindow creates, resizes, or closes the bottom-right floating remote control
// reminder window to match current MyDesk Host active viewers and pending approvals.
func (a *AppState) SyncMyDeskRemoteIndicatorWindow() {
	if a == nil || a.MyDeskUI == nil {
		return
	}
	u := a.MyDeskUI
	ctrl := u.ensureIndicatorCtrl()

	hostRunning := u.Running.Peek() && !a.IsShuttingDown()
	viewers := u.ConnectedViewers.Peek()
	pend := u.PendingApprovals.Peek()
	shouldShow := hostRunning && (len(viewers) > 0 || len(pend) > 0)

	if !shouldShow {
		a.CloseMyDeskRemoteIndicatorWindow()
		return
	}

	// Automatically expand if a brand-new incoming approval request arrives while collapsed.
	if len(pend) > 0 {
		newestID := pend[len(pend)-1].ID
		ctrl.mu.Lock()
		isNewReq := newestID != 0 && newestID != ctrl.lastReqID
		if isNewReq {
			ctrl.lastReqID = newestID
		}
		ctrl.mu.Unlock()
		if isNewReq && ctrl.collapsed.Peek() {
			ctrl.collapsed.Set(false)
		}
	}

	wasVisible := ctrl.visible.Peek()
	if !wasVisible {
		ctrl.collapsed.Set(false)
		ctrl.visible.Set(true)
	}
	a.refreshMyDeskIndicatorDurationText()
	a.ensureMyDeskIndicatorDurationTimer(ctrl)

	// In headless unit tests without an attached desktop window, keep reactive signals updated without spawning an OS window.
	if a.Window() == nil {
		return
	}

	dual := len(viewers) > 0 && len(pend) > 0
	collapsed := ctrl.collapsed.Peek()
	rect, mode := computeMyDeskIndicatorTargetBounds(computeMyDeskIndicatorWorkArea(), collapsed, dual)

	ctrl.mu.Lock()
	existingWin := ctrl.win
	prevMode := ctrl.lastLayoutMode
	ctrl.mu.Unlock()

	if existingWin != nil {
		if prevMode != mode {
			ctrl.mu.Lock()
			ctrl.lastLayoutMode = mode
			ctrl.mu.Unlock()
			applyMyDeskIndicatorWindowGeometry(existingWin, rect)
		}
		return
	}

	pos := mygo.Point{X: rect.X, Y: rect.Y}
	indWin := mygo.NewWindow(mygo.WindowOptions{
		Title:             a.TP("mydesk.ind.controlling"),
		Width:             rect.Width,
		Height:            rect.Height,
		MinWidth:          rect.Width,
		MinHeight:         rect.Height,
		MaxWidth:          rect.Width,
		MaxHeight:         rect.Height,
		Position:          &pos,
		Panel:             true,
		Frameless:         true,
		AlwaysOnTop:       true,
		SkipTaskbar:       true,
		DisableResize:     true,
		DisableMinimize:   true,
		DisableMaximize:   true,
		DisableFullScreen: true,
		DisableFocus:      true,
		CornerRadius:      10,
		BackgroundColor:   a.CurrentBackgroundHex(),
		Page:              BuildWindowPageOptions(false),
		Content: ui.View(func() {
			RenderMyDeskRemoteIndicatorRoot(a)
		}),
	})
	appicon.ApplyWindowIcon(indWin)

	ctrl.mu.Lock()
	if a.IsShuttingDown() || !ctrl.visible.Peek() {
		ctrl.mu.Unlock()
		indWin.Close()
		return
	}
	ctrl.win = indWin
	ctrl.lastLayoutMode = mode
	ctrl.programClosing = false
	ctrl.mu.Unlock()

	indWin.OnClose(func(e *mygo.CloseEvent) {
		ctrl.mu.Lock()
		closing := ctrl.programClosing || a.IsShuttingDown()
		ctrl.mu.Unlock()
		if !closing {
			// Closing via window manager collapses to edge instead of hiding the security indicator while still controlled!
			e.PreventDefault()
			a.PostUI(func() {
				a.SetMyDeskIndicatorCollapsed(true)
			})
		}
	})
	indWin.OnClosed(func() {
		ctrl.mu.Lock()
		if ctrl.win == indWin {
			ctrl.win = nil
			ctrl.lastLayoutMode = 0
		}
		ctrl.mu.Unlock()
	})
}

// CloseMyDeskRemoteIndicatorWindow tears down the floating bottom-right remote control reminder window cleanly.
func (a *AppState) CloseMyDeskRemoteIndicatorWindow() {
	if a == nil || a.MyDeskUI == nil || a.MyDeskUI.indCtrl == nil {
		return
	}
	ctrl := a.MyDeskUI.indCtrl
	stopMyDeskIndicatorDurationTimer(ctrl)
	ctrl.visible.Set(false)
	ctrl.collapsed.Set(false)

	ctrl.mu.Lock()
	win := ctrl.win
	ctrl.win = nil
	ctrl.lastLayoutMode = 0
	ctrl.programClosing = true
	ctrl.mu.Unlock()

	if win != nil {
		win.Close()
	}
}

func summarizeMyDeskPeerLabel(app *AppState, viewers []mydesk.ViewerSnapshot, pend []mydesk.PendingApproval) (peerText string, hasControl bool, permLabel string) {
	if len(viewers) > 0 {
		for _, v := range viewers {
			if !v.ViewOnly {
				hasControl = true
				break
			}
		}
		if hasControl {
			permLabel = app.T("mydesk.ind.perm_control")
		} else {
			permLabel = app.T("mydesk.ind.perm_view")
		}
		v0 := viewers[0]
		name := strings.TrimSpace(v0.ClientName)
		ep := strings.TrimSpace(v0.RemoteEndpoint)
		switch {
		case len(viewers) > 1:
			base := name
			if base == "" {
				base = ep
			}
			peerText = fmt.Sprintf(app.T("mydesk.ind.multi_peers"), len(viewers))
			if base != "" {
				peerText = base + " · " + peerText
			}
		case name != "" && ep != "":
			peerText = name + " (" + ep + ")"
		case name != "":
			peerText = name
		default:
			peerText = ep
		}
		return peerText, hasControl, permLabel
	}
	if len(pend) > 0 {
		p0 := pend[0]
		name := strings.TrimSpace(p0.ClientName)
		ep := strings.TrimSpace(p0.RemoteEndpoint)
		switch {
		case name != "" && ep != "":
			peerText = name + " (" + ep + ")"
		case name != "":
			peerText = name
		default:
			peerText = ep
		}
	}
	return peerText, false, ""
}

// RenderMyDeskRemoteIndicatorRoot renders the collapsible bottom-right floating remote control status card
// (or its collapsed edge pill) inside either its dedicated OS floating panel or a UI test harness.
func RenderMyDeskRemoteIndicatorRoot(app *AppState) {
	if app == nil || app.MyDeskUI == nil {
		return
	}
	u := app.MyDeskUI
	ctrl := u.ensureIndicatorCtrl()

	ctx := ui.Current()
	if ctx != nil {
		ui.Effect(func() {
			ctx.SetTheme(app.UITheme.Get())
		})
	}
	{
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			collapsed := ctrl.collapsed.Get()
			viewers := u.ConnectedViewers.Get()
			pend := u.PendingApprovals.Get()
			dur := ctrl.durationText.Get()

			peerText, hasControl, permLabel := summarizeMyDeskPeerLabel(app, viewers, pend)

			accentHex := "#ef4444" // High-attention red/coral for active keyboard/mouse remote control
			statusTitle := app.T("mydesk.ind.controlling")
			collapsedLabel := app.T("mydesk.ind.collapsed_ctrl")
			if len(viewers) == 0 && len(pend) > 0 {
				accentHex = "#f59e0b"
				statusTitle = app.T("mydesk.ind.request")
				collapsedLabel = app.T("mydesk.ind.collapsed_req")
			} else if !hasControl {
				accentHex = "#0ea5e9"
				statusTitle = app.T("mydesk.ind.viewing")
				collapsedLabel = app.T("mydesk.ind.collapsed_view")
			}
			accent := s.Hex(accentHex)

			if collapsed {
				ui.Row().
					OnClick(func() { app.SetMyDeskIndicatorCollapsed(false) }).
					Tooltip(app.TP("mydesk.ind.expand_tip")).
					Style(
						s.Width(s.Fill),
						s.Height(s.Fill),
						s.Padding(0, 10),
						s.Gap(6),
						s.Align(s.Center),
						s.Background(s.Palette.Surface),
						s.BorderWidth(2, 0, 2, 2),
						s.BorderColor(accent),
						s.Radius(10, 0, 0, 10),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Box().Style(
							s.Width(8),
							s.Height(8),
							s.Radius(4),
							s.Background(accent),
							s.Shrink(0),
						)
						ui.Text(collapsedLabel).Style(
							s.FontSize(12),
							s.FontWeight(s.Bold),
							s.TextColor(s.Palette.Text),
							s.SingleLine(true),
						)
						ui.Spacer()
						ui.Text(dur).Style(
							s.Font("monospace"),
							s.FontSize(10),
							s.TextColor(s.Palette.TextMuted),
							s.SingleLine(true),
						)
					})
				return
			}

			ui.Column().Style(
				s.Width(s.Fill),
				s.Height(s.Fill),
				s.Padding(10, 12),
				s.Gap(7),
				s.Background(s.Palette.Surface),
				s.BorderWidth(2),
				s.BorderColor(accent),
				s.Radius(10),
				s.Overflow(s.Clip),
			).Children(func() {
				// Row 1: Draggable status header + duration timer + 1-click Collapse button
				ui.Row().Style(
					s.Width(s.Fill),
					s.Gap(7),
					s.Align(s.Center),
					s.Shrink(0),
				).Children(func() {
					ui.Row().
						DragWindow().
						Style(s.Gap(7), s.Align(s.Center), s.Grow(1), s.MinWidth(0), s.Cursor(s.CursorMove)).
						Children(func() {
							ui.Box().Style(
								s.Width(9),
								s.Height(9),
								s.Radius(5),
								s.Background(accent),
								s.Shrink(0),
							)
							ui.Text(statusTitle).Style(
								s.FontSize(13),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Text),
								s.SingleLine(true),
							)
							ui.Text(dur).Style(
								s.Font("monospace"),
								s.FontSize(11),
								s.Padding(1, 5),
								s.Radius(4),
								s.Background(accent.Alpha(0.14)),
								s.TextColor(accent),
								s.SingleLine(true),
								s.Shrink(0),
							)
						})

					ui.Row().
						OnClick(func() { app.SetMyDeskIndicatorCollapsed(true) }).
						Tooltip(app.TP("mydesk.ind.collapse_tip")).
						Style(
							s.Padding(2, 7),
							s.Radius(5),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
							s.Hover(s.BorderColor(accent)),
						).
						Children(func() {
							ui.Text(app.T("mydesk.ind.collapse_btn")).Style(
								s.FontSize(11),
								s.FontWeight(s.Medium),
								s.TextColor(s.Palette.TextMuted),
								s.SingleLine(true),
							)
						})
				})

				// Row 2: Remote peer identity & permission badge
				ui.Row().Style(
					s.Width(s.Fill),
					s.Gap(6),
					s.Align(s.Center),
					s.Shrink(0),
				).Children(func() {
					ui.Icon(IconProtoMyDesk).Style(s.Width(13), s.Height(13), s.TextColor(accent), s.Shrink(0))
					ui.Text(peerText).Style(
						s.FontSize(11),
						s.TextColor(s.Palette.Text),
						s.Grow(1),
						s.MinWidth(0),
						s.SingleLine(true),
					)
					if permLabel != "" {
						ui.Text(permLabel).Style(
							s.FontSize(10),
							s.FontWeight(s.Semibold),
							s.Padding(1, 6),
							s.Radius(4),
							s.Background(accent.Alpha(0.15)),
							s.BorderWidth(1),
							s.BorderColor(accent.Alpha(0.45)),
							s.TextColor(accent),
							s.SingleLine(true),
							s.Shrink(0),
						)
					}
				})

				// Optional pending approval quick actions (when an incoming request awaits confirmation)
				if len(pend) > 0 {
					req := pend[0]
					ui.Row().Style(
						s.Width(s.Fill),
						s.Gap(6),
						s.Align(s.Center),
						s.Shrink(0),
					).Children(func() {
						indActionButton(app.T("mydesk.ind.approve_ctrl"), "#16a34a", "#ffffff", true, func() {
							app.ResolveMyDeskApproval(req.ID, mydesk.ApprovalFullControl)
						})
						indActionButton(app.T("mydesk.ind.approve_view"), "", "", false, func() {
							app.ResolveMyDeskApproval(req.ID, mydesk.ApprovalViewOnly)
						})
						indActionButton(app.T("mydesk.ind.reject"), "#dc2626", "#ffffff", false, func() {
							app.ResolveMyDeskApproval(req.ID, mydesk.ApprovalReject)
						})
					})
				}

				// Active session controls: Main Window + 1-Click Disconnect
				if len(viewers) > 0 {
					ui.Spacer()
					ui.Row().Style(
						s.Width(s.Fill),
						s.Gap(8),
						s.Align(s.Center),
						s.Shrink(0),
					).Children(func() {
						indActionButton(app.T("mydesk.ind.main_win_btn"), "", "", false, func() {
							app.ShowMainWindowForMyDesk()
						})
						indActionButton(app.T("mydesk.ind.disconnect_btn"), "#dc2626", "#ffffff", true, func() {
							app.DisconnectAllMyDeskViewers()
						})
					})
				}
			})
		})
	}
}

func indActionButton(label, bgHex, fgHex string, grow bool, onClick func()) {
	attrs := []s.Attr{
		s.Height(28),
		s.Padding(0, 10),
		s.Radius(6),
		s.Align(s.Center),
		s.Justify(s.Center),
		s.Cursor(s.CursorPointer),
	}
	if grow {
		attrs = append(attrs, s.Grow(1))
	} else {
		attrs = append(attrs, s.Shrink(0))
	}
	if bgHex != "" {
		attrs = append(attrs, s.Background(s.Hex(bgHex)))
	} else {
		attrs = append(attrs,
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		)
	}
	txtColor := s.Palette.Text
	if fgHex != "" {
		txtColor = s.Hex(fgHex)
	}
	attrs = append(attrs, s.Hover(s.Opacity(0.88)))
	ui.Row().
		OnClick(onClick).
		Style(attrs...).
		Children(func() {
			ui.Text(label).Style(
				s.FontSize(11),
				s.FontWeight(s.Semibold),
				s.TextColor(txtColor),
				s.SingleLine(true),
			)
		})
}
