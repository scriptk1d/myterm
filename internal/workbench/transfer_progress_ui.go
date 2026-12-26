/**
 * @file transfer_progress_ui.go
 * @brief Universal real-time byte-level file transfer progress coordinator, throttled `io.Copy` stream tracker,
 *        and reusable inline + bottom status-bar visual progress bar widgets across Filer, S3 Workbench,
 *        Terminal Drag-Drop/Paste/ZMODEM/XYMODEM, Directory Sync, and MyDesk VFS / File Clipboard.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

// LiveTransferUIState holds reactive progress signals for either the global status-bar progress indicator
// or an individual view surface (S3 Workbench, Remote Desktop HUD, Terminal Tab, Directory Sync Modal).
type LiveTransferUIState struct {
	Active *ui.Signal[bool]
	Pct    *ui.Signal[int]
	Label  *ui.Signal[string]
	Detail *ui.Signal[string]

	gen atomic.Uint64
}

// NewLiveTransferUIState constructs reactive signals for a live byte-level transfer progress bar.
func NewLiveTransferUIState() *LiveTransferUIState {
	return &LiveTransferUIState{
		Active: ui.NewSignal(false),
		Pct:    ui.NewSignal(0),
		Label:  ui.NewSignal(""),
		Detail: ui.NewSignal(""),
	}
}

var (
	globalXferMapMu   sync.RWMutex
	globalXferByApp   = make(map[*AppState]*LiveTransferUIState)
	tabXferByTab      = make(map[*TabSession]*LiveTransferUIState)
	s3XferByState     = make(map[*S3WorkbenchTabState]*LiveTransferUIState)
	deskXferByState   = make(map[*RemoteDesktopViewState]*LiveTransferUIState)
	filerAdvXferByApp = make(map[*AppState]*LiveTransferUIState)
)

// GlobalTransferState returns the singleton global transfer progress bar state attached to `a`.
func (a *AppState) GlobalTransferState() *LiveTransferUIState {
	if a == nil {
		return NewLiveTransferUIState()
	}
	globalXferMapMu.RLock()
	st := globalXferByApp[a]
	globalXferMapMu.RUnlock()
	if st != nil {
		return st
	}
	globalXferMapMu.Lock()
	defer globalXferMapMu.Unlock()
	if st = globalXferByApp[a]; st == nil {
		st = NewLiveTransferUIState()
		globalXferByApp[a] = st
	}
	return st
}

// TabTransferProgressState returns the per-tab live transfer progress state (used for Terminal Drop/Paste, ZMODEM, and X/YMODEM).
func TabTransferProgressState(tab *TabSession) *LiveTransferUIState {
	if tab == nil {
		return NewLiveTransferUIState()
	}
	globalXferMapMu.RLock()
	st := tabXferByTab[tab]
	globalXferMapMu.RUnlock()
	if st != nil {
		return st
	}
	globalXferMapMu.Lock()
	defer globalXferMapMu.Unlock()
	if st = tabXferByTab[tab]; st == nil {
		st = NewLiveTransferUIState()
		tabXferByTab[tab] = st
	}
	return st
}

// S3TransferProgressState returns the live transfer progress state attached to an S3/OSS/Cloud VFS Workbench tab.
func S3TransferProgressState(s3st *S3WorkbenchTabState) *LiveTransferUIState {
	if s3st == nil {
		return NewLiveTransferUIState()
	}
	globalXferMapMu.RLock()
	st := s3XferByState[s3st]
	globalXferMapMu.RUnlock()
	if st != nil {
		return st
	}
	globalXferMapMu.Lock()
	defer globalXferMapMu.Unlock()
	if st = s3XferByState[s3st]; st == nil {
		st = NewLiveTransferUIState()
		s3XferByState[s3st] = st
	}
	return st
}

// DesktopTransferProgressState returns the live transfer progress state attached to a Remote Desktop (`MyDesk` / `RDP`) view.
func DesktopTransferProgressState(dv *RemoteDesktopViewState) *LiveTransferUIState {
	if dv == nil {
		return NewLiveTransferUIState()
	}
	globalXferMapMu.RLock()
	st := deskXferByState[dv]
	globalXferMapMu.RUnlock()
	if st != nil {
		return st
	}
	globalXferMapMu.Lock()
	defer globalXferMapMu.Unlock()
	if st = deskXferByState[dv]; st == nil {
		st = NewLiveTransferUIState()
		deskXferByState[dv] = st
	}
	return st
}

// CleanupTabTransferProgress releases per-tab transfer progress registries when a TabSession closes.
func CleanupTabTransferProgress(tab *TabSession) {
	if tab == nil {
		return
	}
	var s3st *S3WorkbenchTabState
	if tab.ID != "" {
		s3TabStatesMu.Lock()
		s3st = s3TabStates[tab.ID]
		delete(s3TabStates, tab.ID)
		s3TabStatesMu.Unlock()
	}
	if s3st != nil {
		s3st.CancelActiveS3Operation()
	}
	globalXferMapMu.Lock()
	delete(tabXferByTab, tab)
	if s3st != nil {
		delete(s3XferByState, s3st)
	}
	if tab.DesktopView != nil {
		delete(deskXferByState, tab.DesktopView)
	}
	globalXferMapMu.Unlock()
}

// CleanupAppScopedRegistries removes an AppState from all package-level UI registries on ShutdownAll
// so short-lived AppState instances (e.g. multi-window or test harnesses) can be garbage-collected cleanly.
func CleanupAppScopedRegistries(a *AppState) {
	if a == nil {
		return
	}
	globalXferMapMu.Lock()
	delete(globalXferByApp, a)
	delete(filerAdvXferByApp, a)
	globalXferMapMu.Unlock()

	appUpdaterMap.Delete(a)
	appCryptoLabMap.Delete(a)
	appQuickCryptoMap.Delete(a)
	appKeyringMap.Delete(a)
	appToolkitRegistry.Delete(a)
	appV220AuxMap.Delete(a)
	kvmAuxMap.Delete(a)

	multiSelStateMu.Lock()
	delete(explorerMultiMap, a)
	delete(quickBarMultiMap, a)
	multiSelStateMu.Unlock()

	seamTrackersMu.Lock()
	delete(explorerSeamTrackers, a)
	delete(quickBarSeamTrackers, a)
	seamTrackersMu.Unlock()

	snipCustomOrderMu.Lock()
	delete(snipCustomOrderMap, a)
	snipCustomOrderMu.Unlock()

	treeFocusMu.Lock()
	delete(explorerFocusFolders, a)
	delete(quickBarFocusFolders, a)
	delete(explorerFolderProtoSpecs, a)
	treeFocusMu.Unlock()

	topoUIMapMu.Lock()
	delete(topoUIMap, a)
	topoUIMapMu.Unlock()

	elevUIMapMu.Lock()
	delete(elevUIMap, a)
	elevUIMapMu.Unlock()

	wgUIMapMu.Lock()
	delete(wgUIMap, a)
	wgUIMapMu.Unlock()
}

// FilerAdvTransferProgressState returns the live transfer progress state for Filer Directory Sync & `.tar.gz` streaming.
func (a *AppState) FilerAdvTransferProgressState() *LiveTransferUIState {
	if a == nil {
		return NewLiveTransferUIState()
	}
	globalXferMapMu.RLock()
	st := filerAdvXferByApp[a]
	globalXferMapMu.RUnlock()
	if st != nil {
		return st
	}
	globalXferMapMu.Lock()
	defer globalXferMapMu.Unlock()
	if st = filerAdvXferByApp[a]; st == nil {
		st = NewLiveTransferUIState()
		filerAdvXferByApp[a] = st
	}
	return st
}

// FormatTransferProgressSummary formats percentage, transferred/total bytes, and throughput into a crisp monospace summary.
func FormatTransferProgressSummary(doneBytes, totalBytes, bytesPerSec int64) (pct int, detail string) {
	if totalBytes > 0 {
		pct = int((max(int64(0), doneBytes) * 100) / totalBytes)
		if pct > 100 {
			pct = 100
		}
		detail = fmt.Sprintf("%d%% · %s / %s", pct, formatByteCount(uint64(max(int64(0), doneBytes))), formatByteCount(uint64(totalBytes)))
	} else if doneBytes > 0 {
		pct = 50
		detail = formatByteCount(uint64(doneBytes))
	} else {
		pct = 0
		detail = "0%"
	}
	if bytesPerSec > 0 {
		detail += " · " + formatByteCount(uint64(bytesPerSec)) + "/s"
	}
	return pct, detail
}

// UpdateLiveTransferProgress updates one or more `LiveTransferUIState` targets (plus `AppState`'s global status-bar progress bar)
// safely on the UI thread.
func (a *AppState) UpdateLiveTransferProgress(
	label string,
	doneBytes, totalBytes, bytesPerSec int64,
	extraTargets ...*LiveTransferUIState,
) {
	if a == nil {
		return
	}
	pct, detail := FormatTransferProgressSummary(doneBytes, totalBytes, bytesPerSec)
	gt := a.GlobalTransferState()
	gt.gen.Add(1)
	for _, t := range extraTargets {
		if t != nil {
			t.gen.Add(1)
		}
	}
	a.PostUI(func() {
		apply := func(st *LiveTransferUIState) {
			if st == nil {
				return
			}
			st.Label.Set(label)
			st.Detail.Set(detail)
			st.Pct.Set(pct)
			st.Active.Set(true)
		}
		apply(gt)
		for _, t := range extraTargets {
			apply(t)
		}
	})
}

// CompleteLiveTransferProgress marks a transfer `100%` complete (or failed when `err != nil`),
// holding the completed `100%` bar visible briefly so even sub-second LAN transfers show clear visual feedback.
func (a *AppState) CompleteLiveTransferProgress(
	label string,
	totalBytes int64,
	err error,
	extraTargets ...*LiveTransferUIState,
) {
	if a == nil {
		return
	}
	gt := a.GlobalTransferState()
	gGen := gt.gen.Add(1)
	targetGens := make([]uint64, len(extraTargets))
	for i, t := range extraTargets {
		if t != nil {
			targetGens[i] = t.gen.Add(1)
		}
	}

	finalPct := 100
	finalDetail := "100%"
	if totalBytes > 0 {
		finalDetail = "100% · " + formatByteCount(uint64(totalBytes))
	}
	finalLabel := label
	holdDur := 2400 * time.Millisecond
	if err != nil {
		finalPct = 0
		finalDetail = err.Error()
		if len(finalDetail) > 72 {
			finalDetail = finalDetail[:72] + "…"
		}
		finalLabel = "[ERR] " + label
		holdDur = 3600 * time.Millisecond
	} else if !strings.HasPrefix(finalLabel, "[OK]") {
		finalLabel = "[OK] " + finalLabel
	}

	a.PostUI(func() {
		apply := func(st *LiveTransferUIState) {
			if st == nil {
				return
			}
			st.Label.Set(finalLabel)
			st.Detail.Set(finalDetail)
			st.Pct.Set(finalPct)
			st.Active.Set(true)
		}
		apply(gt)
		for _, t := range extraTargets {
			apply(t)
		}
	})

	go func() {
		time.Sleep(holdDur)
		a.PostUI(func() {
			if gt.gen.Load() == gGen && a.ActiveTransferCount() == 0 {
				gt.Active.Set(false)
			}
			for i, t := range extraTargets {
				if t != nil && t.gen.Load() == targetGens[i] {
					t.Active.Set(false)
				}
			}
		})
	}()
}

// CopyStreamWithProgress copies from `src` to `dst` in 32 KiB chunks with `ctx` cancellation support,
// invoking `onProgress(doneBytes, totalBytes, bytesPerSec)` immediately at start, every ~40ms during transfer, and at completion.
func CopyStreamWithProgress(
	ctx context.Context,
	dst io.Writer,
	src io.Reader,
	startOffset int64,
	totalBytes int64,
	onProgress func(doneBytes, totalBytes, bytesPerSec int64),
) (int64, error) {
	buf := make([]byte, 32*1024)
	var copied int64
	started := time.Now()
	lastReport := time.Time{}

	emit := func(force bool) {
		if onProgress == nil {
			return
		}
		now := time.Now()
		if !force && !lastReport.IsZero() && now.Sub(lastReport) < 40*time.Millisecond {
			return
		}
		lastReport = now
		var bps int64
		if el := now.Sub(started).Seconds(); el >= 0.02 && copied > 0 {
			bps = int64(float64(copied) / el)
		}
		onProgress(startOffset+copied, totalBytes, bps)
	}

	emit(true)
	for {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return copied, ctx.Err()
			default:
			}
		}
		n, rErr := src.Read(buf)
		if n > 0 {
			nw, wErr := dst.Write(buf[:n])
			copied += int64(nw)
			emit(false)
			if wErr != nil {
				return copied, wErr
			}
			if nw != n {
				return copied, io.ErrShortWrite
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return copied, rErr
		}
	}
	emit(true)
	return copied, nil
}

// RenderInlineTransferProgressBar renders a sleek, high-visibility byte-level progress bar banner
// inside S3 Workbench, Remote Desktop HUD, Terminal Tab, or Directory Sync Modal whenever `st.Active` is true.
func RenderInlineTransferProgressBar(st *LiveTransferUIState) {
	if st == nil {
		return
	}
	ui.Show(func() bool { return st.Active.Get() }, func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(4, 10),
			s.Gap(3),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Width(s.Fill), s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8)).Children(func() {
				ui.Text(st.Label).Style(
					s.Font("monospace"),
					s.FontSize(10.5),
					s.FontWeight(s.Semibold),
					s.TextColor(s.Palette.Accent),
					s.SingleLine(true),
					s.Grow(1),
					s.MinWidth(0),
				)
				ui.Text(st.Detail).Style(
					s.Font("monospace"),
					s.FontSize(10),
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
					s.Shrink(0),
				)
				GhostIconButton(IconClose, "Dismiss", false, func() {
					st.gen.Add(1)
					st.Active.Set(false)
				})
			})
			ui.Box().Style(
				s.Width(s.Fill),
				s.Height(5),
				s.Radius(2.5),
				s.Background(s.Palette.Surface),
			).Children(func() {
				ui.Dynamic(func() {
					p := max(0, min(100, st.Pct.Get()))
					barColor := s.Palette.Accent
					if strings.HasPrefix(st.Label.Get(), "[OK]") {
						barColor = s.Palette.Success
					} else if strings.HasPrefix(st.Label.Get(), "[ERR]") {
						barColor = s.Palette.Danger
					}
					ui.Box().Style(
						s.Width(s.Percent(float32(p))),
						s.Height(5),
						s.Radius(2.5),
						s.Background(barColor),
					)
				})
			})
		})
	})
}

// RenderGlobalStatusBarTransferProgress mounts the persistent visual progress bar pill in the bottom Status Bar
// so file transfers are always visible regardless of which panel or tab is currently focused.
func RenderGlobalStatusBarTransferProgress(app *AppState) {
	if app == nil {
		return
	}
	gt := app.GlobalTransferState()
	ui.Show(func() bool { return gt.Active.Get() }, func() {
		ui.ButtonBase().
			Label("Active File Transfer Progress").
			Tooltip(app.TP("xfer.global_active_tip")).
			OnClick(func() {
				app.OpenTransferQueueDialog("tasks")
			}).
			Style(
				s.Height(20),
				s.MinWidth(180),
				s.MaxWidth(310),
				s.Padding(1, 7),
				s.Gap(6),
				s.Align(s.Center),
				s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.BorderStrong),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Width(s.Fill)).Children(func() {
					ui.Text(gt.Label).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.FontWeight(s.Semibold),
						s.TextColor(s.Palette.Text),
						s.SingleLine(true),
						s.Grow(1),
						s.MinWidth(60),
					)
					ui.Box().Style(
						s.Width(58),
						s.Height(5),
						s.Radius(2.5),
						s.Background(s.Palette.Background),
						s.Shrink(0),
					).Children(func() {
						ui.Dynamic(func() {
							p := max(0, min(100, gt.Pct.Get()))
							barColor := s.Palette.Accent
							if strings.HasPrefix(gt.Label.Get(), "[OK]") {
								barColor = s.Palette.Success
							} else if strings.HasPrefix(gt.Label.Get(), "[ERR]") {
								barColor = s.Palette.Danger
							}
							ui.Box().Style(
								s.Width(s.Percent(float32(p))),
								s.Height(5),
								s.Radius(2.5),
								s.Background(barColor),
							)
						})
					})
					ui.Text(func() string {
						return fmt.Sprintf("%d%%", max(0, min(100, gt.Pct.Get())))
					}).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.TextColor(s.Palette.Accent),
						s.Shrink(0),
					)
				})
			})
	})
}
