/**
 * @file terminal_stream_filter.go
 * @brief In-band terminal stream interceptor providing zero-garbage ZMODEM (`rz` / `sz`) auto/manual transfers,
 *        ANSI-safe real-time keyword & IPv4 highlighting, and anti-idle session keepalive heartbeats.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/termhighlight"
	"myterm/pkg/transfer"
)

// TerminalStreamFilter wraps a protocol.StreamSession right before it feeds into terminal.Terminal,
// transparently demultiplexing ZMODEM (`rz` / `sz`) handshakes without polluting the VT screen,
// applying ANSI-safe real-time keyword highlighting on plain log output, and running anti-idle heartbeats.
type TerminalStreamFilter struct {
	app  *AppState
	tab  *TabSession
	conn protocol.StreamSession
	hl   *termhighlight.StreamHighlighter

	mu            sync.Mutex
	zActive       atomic.Bool
	zCancel       context.CancelFunc
	zRxWriter     *io.PipeWriter
	tail          []byte // up to 5 trailing bytes for cross-chunk "**\x18B0" trigger matching
	pendingStyled []byte
	lastTxUnix atomic.Int64
	closed     atomic.Bool
	stopCh     chan struct{}
	expectSem  chan struct{}
}

// NewTerminalStreamFilter constructs an in-band ZMODEM + Keyword Highlighter + Anti-Idle wrapper for a tab's StreamSession.
func NewTerminalStreamFilter(app *AppState, tab *TabSession, base protocol.StreamSession) *TerminalStreamFilter {
	hlOn := true
	customWords := ""
	if app != nil && app.Settings != nil {
		hlOn = app.Settings.KeywordHighlight.Peek()
		customWords = app.Settings.HighlightCustomWords.Peek()
	}
	f := &TerminalStreamFilter{
		app:       app,
		tab:       tab,
		conn:      base,
		hl:        termhighlight.NewStreamHighlighter(hlOn, customWords),
		stopCh:    make(chan struct{}),
		expectSem: make(chan struct{}, 8),
	}
	if app != nil && tab != nil {
		app.EnsureTabCommandTracker(tab)
	}
	f.lastTxUnix.Store(time.Now().Unix())
	go f.antiIdleLoop()
	return f
}

// SyncHighlighterSettings pushes updated KeywordHighlight and HighlightCustomWords preferences to this tab's stream filter.
func (f *TerminalStreamFilter) SyncHighlighterSettings(enabled bool, customCSV string) {
	if f == nil || f.hl == nil {
		return
	}
	f.hl.SetEnabled(enabled)
	f.hl.SetCustomWordsCSV(customCSV)
}

func (f *TerminalStreamFilter) ID() string                                           { return f.conn.ID() }
func (f *TerminalStreamFilter) Protocol() string                                     { return f.conn.Protocol() }
func (f *TerminalStreamFilter) URI() string                                          { return f.conn.URI() }
func (f *TerminalStreamFilter) State() protocol.SessionState                         { return f.conn.State() }
func (f *TerminalStreamFilter) Stats() protocol.SessionStats                         { return f.conn.Stats() }
func (f *TerminalStreamFilter) OnStateChange(fn func(protocol.SessionState, error)) func() {
	return f.conn.OnStateChange(fn)
}
func (f *TerminalStreamFilter) Tap(fn func(protocol.Frame)) func() { return f.conn.Tap(fn) }
func (f *TerminalStreamFilter) Resize(cols, rows int) error        { return f.conn.Resize(cols, rows) }
func (f *TerminalStreamFilter) SetControlLine(line protocol.ControlLine, active bool) error {
	return f.conn.SetControlLine(line, active)
}
func (f *TerminalStreamFilter) ControlLines() (map[protocol.ControlLine]bool, error) {
	return f.conn.ControlLines()
}
func (f *TerminalStreamFilter) SendBreak(duration time.Duration) error {
	return f.conn.SendBreak(duration)
}

func (f *TerminalStreamFilter) Close() error {
	if f.closed.CompareAndSwap(false, true) {
		close(f.stopCh)
		f.AbortActiveZModem(false)
	}
	return f.conn.Close()
}

func (f *TerminalStreamFilter) Write(p []byte) (int, error) {
	f.lastTxUnix.Store(time.Now().Unix())
	if f.zActive.Load() {
		// Suppress interactive keyboard input from corrupting an active in-band ZMODEM transfer;
		// allow Ctrl+C (0x03) to cancel the active ZMODEM transfer immediately!
		if bytes.IndexByte(p, 0x03) >= 0 {
			f.AbortActiveZModem(true)
		}
		return len(p), nil
	}
	if f.tab != nil && f.tab.CmdTracker != nil {
		f.tab.CmdTracker.FeedTX(p)
	}
	return f.conn.Write(p)
}

func (f *TerminalStreamFilter) Read(p []byte) (int, error) {
	f.mu.Lock()
	if len(f.pendingStyled) > 0 {
		copied := copy(p, f.pendingStyled)
		f.pendingStyled = f.pendingStyled[copied:]
		f.mu.Unlock()
		return copied, nil
	}
	f.mu.Unlock()
	rawBuf := make([]byte, max(len(p), 4096))
	for {
		n, err := f.conn.Read(rawBuf)
		if n > 0 {
			chunk := rawBuf[:n]

			// 1. If a ZMODEM session is currently active, route all incoming wire bytes into zRxWriter!
			f.mu.Lock()
			zw := f.zRxWriter
			active := f.zActive.Load()
			f.mu.Unlock()
			if active && zw != nil {
				_, _ = zw.Write(chunk)
				if err != nil {
					return 0, err
				}
				continue
			}

			// 2. Check for automatic ZMODEM trigger (`**\x18B00` remote `sz` or `**\x18B01` remote `rz`)
			autoZM := f.app == nil || f.app.Settings == nil || f.app.Settings.AutoZModem.Peek()
			if autoZM {
				combined := chunk
				tailLen := len(f.tail)
				if tailLen > 0 {
					combined = make([]byte, tailLen+len(chunk))
					copy(combined, f.tail)
					copy(combined[tailLen:], chunk)
				}
				if dir, idx := transfer.ScanZModemTrigger(combined); dir != "" && idx >= 0 {
					f.tail = nil
					var preBytes []byte
					if idx > tailLen {
						preBytes = combined[tailLen:idx]
					}
					zBytes := append([]byte(nil), combined[idx:]...)
					f.startAutoTriggeredZModem(dir, zBytes)

					if len(preBytes) > 0 {
						styled := f.hl.Feed(preBytes)
						copied := copy(p, styled)
						if copied < len(styled) {
							f.mu.Lock()
							f.pendingStyled = append(f.pendingStyled[:0], styled[copied:]...)
							f.mu.Unlock()
						}
						return copied, err
					}
					if err != nil {
						return 0, err
					}
					continue
				}
				// Save up to 5 trailing bytes in case `**\x18B00` straddles two TCP/SSH reads
				if len(combined) >= 5 {
					f.tail = append(f.tail[:0], combined[len(combined)-5:]...)
				} else {
					f.tail = append(f.tail[:0], combined...)
				}
			}

			// 2b. Interactive Prompt & Boot Triggers (Expect -> Send) + OSC 133 Semantic Command Block Tracking
			f.evaluateExpectTriggersOnChunk(chunk)
			if f.tab != nil && f.tab.CmdTracker != nil {
				f.tab.CmdTracker.FeedRX(chunk)
			}

			// 3. Normal VT terminal stream: apply ANSI-safe real-time keyword & IPv4 highlighting
			styled := f.hl.Feed(chunk)
			if len(styled) <= len(p) {
				copy(p, styled)
				return len(styled), err
			}
			copied := copy(p, styled)
			if copied < len(styled) {
				f.mu.Lock()
				f.pendingStyled = append(f.pendingStyled[:0], styled[copied:]...)
				f.mu.Unlock()
			}
			return copied, err
		}
		if err != nil {
			return 0, err
		}
	}
}

type zModemDuplex struct {
	r io.Reader
	w io.Writer
}

func (d zModemDuplex) Read(p []byte) (int, error)  { return d.r.Read(p) }
func (d zModemDuplex) Write(p []byte) (int, error) { return d.w.Write(p) }

func (f *TerminalStreamFilter) beginZModemPipe() (context.Context, *io.PipeReader, *io.PipeWriter, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed.Load() || f.zActive.Load() || f.app == nil || f.app.IsShuttingDown() {
		return nil, nil, nil, false
	}
	parentCtx := f.app.LifecycleContext()
	if f.tab != nil {
		parentCtx = f.tab.LifecycleContext()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	pr, pw := io.Pipe()
	f.zActive.Store(true)
	f.zCancel = cancel
	f.zRxWriter = pw
	if f.tab != nil && f.tab.ZModemActive != nil && f.app != nil {
		f.app.PostUI(func() {
			f.tab.ZModemActive.Set(true)
		})
	}
	return ctx, pr, pw, true
}

func (f *TerminalStreamFilter) endZModemPipe(pr *io.PipeReader, pw *io.PipeWriter) {
	f.mu.Lock()
	if f.zCancel != nil {
		f.zCancel()
		f.zCancel = nil
	}
	f.zRxWriter = nil
	f.zActive.Store(false)
	f.mu.Unlock()

	if pw != nil {
		_ = pw.Close()
	}
	if pr != nil {
		_ = pr.Close()
	}
	if f.tab != nil && f.tab.ZModemActive != nil && f.app != nil {
		f.app.PostUI(func() {
			f.tab.ZModemActive.Set(false)
		})
	}
}

// AbortActiveZModem cancels any in-flight ZMODEM transfer and sends CANx8+BSx8 so remote `rz`/`sz` exits cleanly.
func (f *TerminalStreamFilter) AbortActiveZModem(sendWireAbort bool) {
	if f == nil {
		return
	}
	f.mu.Lock()
	wasActive := f.zActive.Load()
	cancel := f.zCancel
	pw := f.zRxWriter
	f.zCancel = nil
	f.zRxWriter = nil
	f.zActive.Store(false)
	f.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if pw != nil {
		_ = pw.CloseWithError(errors.New("zmodem cancelled by user"))
	}
	if wasActive && sendWireAbort {
		_ = transfer.AbortZModem(f.conn)
	}
	if wasActive && f.app != nil && f.tab != nil {
		f.app.PostUI(func() {
			if f.tab.ZModemActive != nil {
				f.tab.ZModemActive.Set(false)
			}
			msg := f.app.TP("zmodem.cancelled")
			f.tab.TransferMsg.Set(msg)
			f.app.StatusBanner.Set(msg)
		})
	}
}

func (f *TerminalStreamFilter) startAutoTriggeredZModem(dir string, initialBytes []byte) {
	ctx, pr, pw, ok := f.beginZModemPipe()
	if !ok {
		return
	}

	if dir == "download" {
		// Remote ran `sz <file>...`: feed initial ZRQINIT bytes and download directly to configured DownloadDir!
		destDir := f.app.ResolvedZModemDownloadDir()
		go func() {
			_, _ = pw.Write(initialBytes)
		}()
		go f.runReceiveWorker(ctx, pr, pw, destDir)
		return
	}

	// Remote ran `rz` (`**\x18B01...` ZRINIT): parse ZF0 capability byte if full hex header already arrived,
	// and prompt the user on the UI thread to pick the local file to upload!
	var zf0 byte = 0x23 // default CANFDX | CANOVIO | CANFC32
	if idx := bytes.Index(initialBytes, []byte("**\x18B01")); idx >= 0 && len(initialBytes) >= idx+14 {
		// "**\x18B" (4) + "01" (ftype, 2) + ZF3(2) + ZF2(2) + ZF1(2) + ZF0(2) -> bytes [idx+12 : idx+14]
		hi, lo := initialBytes[idx+12], initialBytes[idx+13]
		if v, okHex := decodeHexByteSimple(hi, lo); okHex {
			zf0 = v
		}
	}

	if f.app == nil || f.app.IsShuttingDown() || f.app.FilePicker == nil {
		_ = transfer.AbortZModem(f.conn)
		f.endZModemPipe(pr, pw)
		return
	}

	var uiDispatched atomic.Bool
	f.app.PostUI(func() {
		uiDispatched.Store(true)
		if f.tab == nil || f.app.IsShuttingDown() {
			f.AbortActiveZModem(true)
			f.endZModemPipe(pr, pw)
			return
		}
		f.tab.TransferMsg.Set(f.app.TP("zmodem.waiting_pick"))
		pickedCh := make(chan string, 1)
		f.app.OpenVisualFilePicker(
			PickerOpenFile,
			f.app.TP("zmodem.pick_upload_title"),
			f.app.FilerDir.Peek(),
			nil,
			func(chosenPath string) {
				select {
				case pickedCh <- chosenPath:
				default:
				}
			},
		)

		// Watch for either file selection OR dialog dismissal (cancel -> abort remote `rz` cleanly!)
		go func() {
			// Wait briefly for dialog to open
			time.Sleep(40 * time.Millisecond)
			ticker := time.NewTicker(60 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case chosen := <-pickedCh:
					if strings.TrimSpace(chosen) == "" {
						f.AbortActiveZModem(true)
						f.endZModemPipe(pr, pw)
						return
					}
					f.runSendWorker(ctx, pr, pw, []string{chosen}, true, zf0)
					return
				case <-ticker.C:
					if f.app.FilePicker != nil && !f.app.FilePicker.Open.Peek() {
						// Give callback 30ms grace in case Confirm just closed Open
						select {
						case chosen := <-pickedCh:
							f.runSendWorker(ctx, pr, pw, []string{chosen}, true, zf0)
						case <-time.After(35 * time.Millisecond):
							f.AbortActiveZModem(true)
							f.endZModemPipe(pr, pw)
						}
						return
					}
				}
			}
		}()
	})
	f.app.SafeGo("zmodem-pick-dispatch-guard", func(_ context.Context) {
		tmr := time.NewTimer(1500 * time.Millisecond)
		defer tmr.Stop()
		select {
		case <-ctx.Done():
			return
		case <-tmr.C:
			if !uiDispatched.Load() {
				f.AbortActiveZModem(true)
				f.endZModemPipe(pr, pw)
			}
		}
	})
}

func (f *TerminalStreamFilter) runReceiveWorker(ctx context.Context, pr *io.PipeReader, pw *io.PipeWriter, destDir string) {
	defer f.endZModemPipe(pr, pw)
	rw := zModemDuplex{r: pr, w: f.conn}
	saved, err := transfer.ReceiveZModem(ctx, rw, destDir, false, func(done, total int64, _ int, status string) {
		f.reportZModemProgress(done, total, status)
	})
	if f.app == nil || f.tab == nil {
		return
	}
	f.app.PostUI(func() {
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				msg := fmt.Sprintf("%s: %v", f.app.TP("zmodem.err_prefix"), err)
				f.tab.TransferMsg.Set(msg)
				f.app.StatusBanner.Set(msg)
			}
			return
		}
		var names []string
		for _, p := range saved {
			names = append(names, filepath.Base(p))
		}
		msg := fmt.Sprintf("%s (%d): %s → %s", f.app.TP("zmodem.rx_done"), len(saved), strings.Join(names, ", "), destDir)
		f.tab.TransferMsg.Set(msg)
		f.app.StatusBanner.Set(msg)
		f.app.appendOutline(f.tab, "ZMODEM ↓ "+strings.Join(names, ", "), destDir, 0, 0)
		if !f.app.IsRemoteFiler() {
			f.app.RefreshFiler(f.app.FilerDir.Peek())
		}
	})
}

func (f *TerminalStreamFilter) runSendWorker(
	ctx context.Context,
	pr *io.PipeReader,
	pw *io.PipeWriter,
	filePaths []string,
	peerSentZRINIT bool,
	zf0 byte,
) {
	defer f.endZModemPipe(pr, pw)
	files, err := transfer.OpenZModemUploadFiles(filePaths)
	if err != nil {
		_ = transfer.AbortZModem(f.conn)
		if f.app != nil && f.tab != nil {
			f.app.PostUI(func() {
				msg := fmt.Sprintf("%s: %v", f.app.TP("zmodem.err_prefix"), err)
				f.tab.TransferMsg.Set(msg)
				f.app.StatusBanner.Set(msg)
			})
		}
		return
	}

	rw := zModemDuplex{r: pr, w: f.conn}
	err = transfer.SendZModem(ctx, rw, files, peerSentZRINIT, zf0, func(done, total int64, _ int, status string) {
		f.reportZModemProgress(done, total, status)
	})
	if f.app == nil || f.tab == nil {
		return
	}
	f.app.PostUI(func() {
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				msg := fmt.Sprintf("%s: %v", f.app.TP("zmodem.err_prefix"), err)
				f.tab.TransferMsg.Set(msg)
				f.app.StatusBanner.Set(msg)
			}
			return
		}
		base := filepath.Base(filePaths[0])
		msg := fmt.Sprintf("%s: %s", f.app.TP("zmodem.tx_done"), base)
		f.tab.TransferMsg.Set(msg)
		f.app.StatusBanner.Set(msg)
		f.app.appendOutline(f.tab, "ZMODEM ↑ "+base, "100%", 0, 0)
	})
}

func (f *TerminalStreamFilter) reportZModemProgress(done, total int64, status string) {
	if f.app == nil || f.tab == nil {
		return
	}
	pct := 0
	if total > 0 {
		pct = int((done * 100) / total)
		if pct > 100 {
			pct = 100
		}
	}
	var msg string
	if total > 0 {
		msg = fmt.Sprintf("%s · %d%% (%s / %s)", status, pct, formatByteCount(uint64(done)), formatByteCount(uint64(total)))
	} else if done > 0 {
		msg = fmt.Sprintf("%s · %s", status, formatByteCount(uint64(done)))
	} else {
		msg = status
	}
	tabProg := TabTransferProgressState(f.tab)
	f.app.UpdateLiveTransferProgress("ZMODEM · "+status, done, total, 0, tabProg)
	if total > 0 && done >= total {
		f.app.CompleteLiveTransferProgress("ZMODEM · "+status, total, nil, tabProg)
	}
	f.app.PostUI(func() {
		f.tab.TransferMsg.Set(msg)
	})
}

func (f *TerminalStreamFilter) antiIdleLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-f.stopCh:
			return
		case <-ticker.C:
			if f.app == nil || f.app.Settings == nil || f.zActive.Load() {
				continue
			}
			sec := f.app.Settings.ResolvedAntiIdleSec()
			if sec <= 0 {
				continue
			}
			idleFor := time.Now().Unix() - f.lastTxUnix.Load()
			if idleFor < int64(sec) {
				continue
			}
			f.lastTxUnix.Store(time.Now().Unix())
			if sshSess, ok := f.conn.(*protocol.SSHSession); ok {
				_ = sshSess.SendKeepalive()
			} else if strings.HasPrefix(f.conn.Protocol(), "telnet") {
				// RFC 854 IAC NOP (255, 241) keeps NATs alive without printing characters
				_, _ = f.conn.Write([]byte{255, 241})
			}
		}
	}
}

func decodeHexByteSimple(hi, lo byte) (byte, bool) {
	nibble := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10, true
		default:
			return 0, false
		}
	}
	h, ok1 := nibble(hi)
	l, ok2 := nibble(lo)
	if !ok1 || !ok2 {
		return 0, false
	}
	return (h << 4) | l, true
}

// --- AppState ZMODEM & Keyword Highlight Helpers ---

// ResolvedZModemDownloadDir returns the user's configured ZMODEM download folder (defaulting to ~/Downloads or temp dir).
func (a *AppState) ResolvedZModemDownloadDir() string {
	if a != nil && a.Settings != nil && a.Settings.ZModemDownloadDir != nil {
		if d := strings.TrimSpace(a.Settings.ZModemDownloadDir.Peek()); d != "" {
			return d
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dl := filepath.Join(home, "Downloads")
		if st, sErr := os.Stat(dl); sErr == nil && st.IsDir() {
			return dl
		}
		return home
	}
	return os.TempDir()
}

// StartTabZModemUploadDialog opens the file picker and initiates a ZMODEM upload (`rz`) on tab.
// If sendRemoteRZCommand is true (for SSH/Telnet shells when remote `rz` is not already waiting),
// sends `rz -y\n` first or lets ZRQINIT auto-trigger remote lrzsz!
func (a *AppState) StartTabZModemUploadDialog(tab *TabSession) {
	if a == nil || tab == nil || tab.StreamFilter == nil {
		return
	}
	a.OpenVisualFilePicker(
		PickerOpenFile,
		a.TP("zmodem.pick_upload_title"),
		a.FilerDir.Peek(),
		nil,
		func(chosenPath string) {
			_ = a.StartTabZModemUploadFile(tab, chosenPath)
		},
	)
}

// StartTabZModemUploadFile begins an immediate ZMODEM upload of filePath on tab.
func (a *AppState) StartTabZModemUploadFile(tab *TabSession, filePath string) error {
	if a == nil || tab == nil || tab.StreamFilter == nil {
		return errors.New("zmodem: session does not have an active stream")
	}
	sf := tab.StreamFilter
	ctx, pr, pw, ok := sf.beginZModemPipe()
	if !ok {
		return errors.New("zmodem: transfer already in progress")
	}
	go sf.runSendWorker(ctx, pr, pw, []string{filePath}, false, 0)
	return nil
}

// StartTabZModemReceiveManual initiates a manual ZMODEM receive (`sz` listener) into destDir (or default download dir).
func (a *AppState) StartTabZModemReceiveManual(tab *TabSession, destDir string) error {
	if a == nil || tab == nil || tab.StreamFilter == nil {
		return errors.New("zmodem: session does not have an active stream")
	}
	if strings.TrimSpace(destDir) == "" {
		destDir = a.ResolvedZModemDownloadDir()
	}
	sf := tab.StreamFilter
	ctx, pr, pw, ok := sf.beginZModemPipe()
	if !ok {
		return errors.New("zmodem: transfer already in progress")
	}
	go sf.runReceiveWorker(ctx, pr, pw, destDir)
	return nil
}

// CancelTabZModem aborts any active ZMODEM transfer on tab.
func (a *AppState) CancelTabZModem(tab *TabSession) {
	if tab != nil && tab.StreamFilter != nil {
		tab.StreamFilter.AbortActiveZModem(true)
	}
}

// SyncAllTabHighlighters propagates updated KeywordHighlight settings live across all open terminal tabs.
func (a *AppState) SyncAllTabHighlighters() {
	if a == nil || a.Settings == nil || a.Tabs == nil {
		return
	}
	on := a.Settings.KeywordHighlight.Peek()
	words := a.Settings.HighlightCustomWords.Peek()
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.StreamFilter != nil {
			t.StreamFilter.SyncHighlighterSettings(on, words)
		}
	}
}

// ToggleKeywordHighlight flips live terminal keyword highlighting and saves to Vault.
func (a *AppState) ToggleKeywordHighlight() {
	if a == nil || a.Settings == nil || a.Settings.KeywordHighlight == nil {
		return
	}
	next := !a.Settings.KeywordHighlight.Peek()
	a.Settings.KeywordHighlight.Set(next)
	a.SyncAllTabHighlighters()
	if next {
		a.StatusBanner.Set(a.TP("term.hl_enabled"))
	} else {
		a.StatusBanner.Set(a.TP("term.hl_disabled"))
	}
	_ = a.SaveVault()
}
