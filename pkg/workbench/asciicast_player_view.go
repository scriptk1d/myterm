/**
 * @file asciicast_player_view.go
 * @brief Asciicast v2 (`.cast`) live terminal screencast recorder and built-in pure-Go GPU `vtterm` player modal
 *        with live cursor auto-follow, ANSI TrueColor rendering, interactive timeline scrubber, and `0.5x ~ 8x` speed control.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/asciicast"
	"myterm/pkg/dataprotect"
	terminal "myterm/pkg/vtterm"
)

// readOnlyCastConn satisfies `vtterm.Options.Conn` for an offline read-only `.cast` playback terminal:
// `Read` blocks until `Close` is called, and `Write` discards any DSR/CPR replies quietly.
type readOnlyCastConn struct {
	closeOnce sync.Once
	done      chan struct{}
}

func newReadOnlyCastConn() *readOnlyCastConn {
	return &readOnlyCastConn{done: make(chan struct{})}
}

func (c *readOnlyCastConn) Read(_ []byte) (int, error) {
	<-c.done
	return 0, io.EOF
}

func (c *readOnlyCastConn) Write(p []byte) (int, error) {
	return len(p), nil
}

func (c *readOnlyCastConn) Close() error {
	c.closeOnce.Do(func() { close(c.done) })
	return nil
}

// AsciicastUIState manages the built-in `.cast` terminal screencast playback dialog.
type AsciicastUIState struct {
	PlayerOpen   *ui.Signal[bool]
	CastFilePath *ui.Signal[string]
	LastRecorded *ui.Signal[string]
	Playing      *ui.Signal[bool]
	SpeedStr     *ui.Signal[string] // "0.5x", "1x", "2x", "4x", "8x"
	AutoFollow   *ui.Signal[bool]
	CurrentSec   *ui.Signal[float64]
	TotalSec     *ui.Signal[float64]
	TitleText    *ui.Signal[string]
	ViewportText *ui.Signal[string]
	StatusText   *ui.Signal[string]
	TermRev      *ui.Signal[int]

	mu          sync.Mutex
	recording   *asciicast.Recording
	fedEventIdx int
	fedSec      float64
	playerTerm  *terminal.Terminal
	playerConn  *readOnlyCastConn
	stopTick    chan struct{}
}

// NewAsciicastUIState constructs reactive state for `.cast` recording and playback.
func NewAsciicastUIState() *AsciicastUIState {
	return &AsciicastUIState{
		PlayerOpen:   ui.NewSignal(false),
		CastFilePath: ui.NewSignal(""),
		LastRecorded: ui.NewSignal(""),
		Playing:      ui.NewSignal(false),
		SpeedStr:     ui.NewSignal("1x"),
		AutoFollow:   ui.NewSignal(true),
		CurrentSec:   ui.NewSignal[float64](0),
		TotalSec:     ui.NewSignal[float64](0),
		TitleText:    ui.NewSignal(""),
		ViewportText: ui.NewSignal(""),
		StatusText:   ui.NewSignal(""),
		TermRev:      ui.NewSignal(0),
	}
}

func (a *AppState) ensureCastPlayerTerminal(cols, rows int) *terminal.Terminal {
	st := a.CastUI
	st.mu.Lock()
	existing := st.playerTerm
	st.mu.Unlock()
	if existing != nil {
		if cols > 0 && rows > 0 {
			existing.Resize(cols, rows)
		}
		return existing
	}

	conn := newReadOnlyCastConn()
	th := a.defaultTerminalTheme()
	font := terminal.Font{Size: 12.5}
	if a.Settings != nil {
		font = a.Settings.ResolvedTerminalFont()
	}
	term, err := terminal.New(terminal.Options{
		Conn:         conn,
		Theme:        th,
		DarkTheme:    th,
		Font:         font,
		NoBlink:       false,
		CursorPainter: MakeTerminalCursorPainterWithApp(a, nil),
		Padding:      terminal.Padding{X: 10, Y: 8},
		CopyOnSelect: terminal.CopyOnSelectClipboard,
	})
	if err != nil {
		_ = conn.Close()
		return nil
	}
	if cols > 0 && rows > 0 {
		term.Resize(cols, rows)
	}
	st.mu.Lock()
	st.playerTerm = term
	st.playerConn = conn
	st.mu.Unlock()
	st.TermRev.Update(func(v int) int { return v + 1 })
	return term
}

// CloseAsciicastPlayerTerminal shuts down the embedded playback VT terminal cleanly when the app exits.
func (a *AppState) CloseAsciicastPlayerTerminal() {
	if a == nil || a.CastUI == nil {
		return
	}
	a.StopAsciicastPlaybackTicker()
	st := a.CastUI
	st.mu.Lock()
	term := st.playerTerm
	conn := st.playerConn
	st.playerTerm = nil
	st.playerConn = nil
	st.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if term != nil {
		_ = term.Close()
	}
}

// ToggleTabAsciicastRecording starts or stops Asciicast v2 (`.cast`) recording on `tab`.
func (a *AppState) ToggleTabAsciicastRecording(tab *TabSession) string {
	if a == nil || tab == nil {
		return ""
	}
	tab.loggerMu.Lock()
	if tab.castRecorder != nil {
		p := tab.castRecorder.Path()
		evs, bytesOut := tab.castRecorder.Stats()
		_ = tab.castRecorder.Close()
		tab.castRecorder = nil
		tab.loggerMu.Unlock()
		if tab.CastRecording != nil {
			tab.CastRecording.Set(false)
		}
		if a.CastUI != nil {
			a.CastUI.LastRecorded.Set(p)
			a.CastUI.CastFilePath.Set(p)
		}
		a.StatusBanner.Set(fmt.Sprintf("Saved .cast recording (%d events, %s) -> %s", evs, formatByteCount(bytesOut), p))
		return p
	}
	tab.loggerMu.Unlock()

	cols, rows := 120, 32
	if tab.Term != nil {
		vp := tab.Term.Viewport()
		if vp.Cols > 0 && vp.Rows > 0 {
			cols, rows = vp.Cols, vp.Rows
		}
	}

	logDir := a.defaultExportDir()
	castPath := filepath.Join(logDir, fmt.Sprintf("%s-%s.cast", tab.ID, time.Now().Format("20060102-150405")))
	var redactor func([]byte) []byte
	if a.Settings == nil || a.Settings.RedactSecretsInLogs.Peek() {
		redactor = dataprotect.RedactSensitiveBytes
	}
	rec, err := asciicast.NewRecorder(castPath, cols, rows, a.CompactTabLabel(tab), redactor)
	if err != nil {
		a.StatusBanner.Set("Asciicast recorder error: " + err.Error())
		return ""
	}

	tab.loggerMu.Lock()
	tab.castRecorder = rec
	tab.loggerMu.Unlock()
	if tab.CastRecording != nil {
		tab.CastRecording.Set(true)
	}
	if a.CastUI != nil {
		a.CastUI.LastRecorded.Set(castPath)
	}
	a.StatusBanner.Set("Recording Asciicast v2 (.cast) -> " + castPath)
	return castPath
}

// OpenAsciicastPlayerModal opens the built-in `.cast` player modal (auto-loading `castPath` or `LastRecorded` if available).
func (a *AppState) OpenAsciicastPlayerModal(castPath string) {
	if a == nil || a.CastUI == nil {
		return
	}
	st := a.CastUI
	p := strings.TrimSpace(castPath)
	if p == "" {
		p = strings.TrimSpace(st.CastFilePath.Peek())
	}
	if p == "" {
		p = strings.TrimSpace(st.LastRecorded.Peek())
	}
	st.PlayerOpen.Set(true)
	if p != "" {
		st.CastFilePath.Set(p)
		_ = a.LoadAsciicastIntoPlayer(p)
	}
}

// LoadAsciicastIntoPlayer parses a `.cast` file from disk, initializes the embedded GPU VT terminal, and seeks to the final frame.
func (a *AppState) LoadAsciicastIntoPlayer(castPath string) error {
	if a == nil || a.CastUI == nil {
		return fmt.Errorf("player unavailable")
	}
	st := a.CastUI
	a.StopAsciicastPlaybackTicker()

	p := strings.TrimSpace(castPath)
	if p == "" {
		p = strings.TrimSpace(st.CastFilePath.Peek())
	}
	rec, err := asciicast.LoadFile(p)
	if err != nil {
		st.StatusText.Set("Load .cast error: " + err.Error())
		return err
	}

	term := a.ensureCastPlayerTerminal(rec.Header.Width, rec.Header.Height)
	if term != nil {
		term.Feed([]byte("\x1bc")) // Full RIS reset before fresh load
	}

	st.mu.Lock()
	st.recording = rec
	st.fedEventIdx = 0
	st.fedSec = -1
	st.mu.Unlock()

	st.CastFilePath.Set(p)
	title := CompactEndpoint(rec.Header.Title)
	if title == "" {
		title = filepath.Base(p)
	}
	st.TitleText.Set(fmt.Sprintf("%s  ·  %dx%d  ·  %d events", title, rec.Header.Width, rec.Header.Height, len(rec.Events)))
	st.TotalSec.Set(rec.Duration)
	a.SeekAsciicastPlayer(rec.Duration)
	st.StatusText.Set(fmt.Sprintf("Loaded %s (%.2fs)", filepath.Base(p), rec.Duration))
	return nil
}

// SeekAsciicastPlayer jumps or advances the `.cast` timeline to `targetSec`, feeding real ANSI/VT bytes into the embedded GPU terminal
// and automatically scrolling to follow the live cursor whenever AutoFollow is enabled.
func (a *AppState) SeekAsciicastPlayer(targetSec float64) {
	if a == nil || a.CastUI == nil {
		return
	}
	st := a.CastUI
	st.mu.Lock()
	rec := st.recording
	prevSec := st.fedSec
	prevIdx := st.fedEventIdx
	term := st.playerTerm
	st.mu.Unlock()
	if rec == nil {
		return
	}
	if term == nil {
		term = a.ensureCastPlayerTerminal(rec.Header.Width, rec.Header.Height)
	}
	if targetSec < 0 {
		targetSec = 0
	}
	if targetSec > rec.Duration {
		targetSec = rec.Duration
	}

	var chunk []byte
	var nextIdx int
	if prevSec < 0 || targetSec < prevSec {
		// Backward seek or initial load: reset VT state and replay from event 0 up to targetSec
		if term != nil {
			term.Feed([]byte("\x1bc"))
		}
		chunk, nextIdx = rec.OutputEventsUpTo(0, targetSec)
	} else {
		// Forward playback tick: feed only newly reached events in O(delta)
		chunk, nextIdx = rec.OutputEventsUpTo(prevIdx, targetSec)
	}

	if term != nil {
		if len(chunk) > 0 {
			term.Feed(chunk)
		}
		if st.AutoFollow.Peek() {
			term.ScrollToBottom()
		}
		if !st.Playing.Peek() || targetSec >= rec.Duration {
			st.ViewportText.Set(term.Text())
		}
	} else {
		st.ViewportText.Set(rec.PlainTextTranscript(targetSec))
	}

	st.mu.Lock()
	st.fedEventIdx = nextIdx
	st.fedSec = targetSec
	st.mu.Unlock()
	st.CurrentSec.Set(targetSec)
}

// ToggleAsciicastPlayPause toggles speed-scaled playback (`0.5x ~ 8x`) inside the `.cast` player modal.
func (a *AppState) ToggleAsciicastPlayPause() {
	if a == nil || a.CastUI == nil {
		return
	}
	st := a.CastUI
	if st.Playing.Peek() {
		a.StopAsciicastPlaybackTicker()
		return
	}
	st.mu.Lock()
	rec := st.recording
	st.mu.Unlock()
	if rec == nil {
		if p := strings.TrimSpace(st.CastFilePath.Peek()); p != "" {
			if err := a.LoadAsciicastIntoPlayer(p); err != nil {
				return
			}
		} else {
			return
		}
	}
	if st.CurrentSec.Peek() >= st.TotalSec.Peek() {
		a.SeekAsciicastPlayer(0)
	}

	stopCh := make(chan struct{})
	st.mu.Lock()
	if st.stopTick != nil {
		close(st.stopTick)
	}
	st.stopTick = stopCh
	st.mu.Unlock()
	st.Playing.Set(true)

	go func() {
		ticker := time.NewTicker(33 * time.Millisecond)
		defer ticker.Stop()
		last := time.Now()
		for {
			select {
			case <-stopCh:
				return
			case now := <-ticker.C:
				dt := now.Sub(last).Seconds()
				last = now
				a.PostUI(func() {
					if !st.PlayerOpen.Peek() || !st.Playing.Peek() {
						a.StopAsciicastPlaybackTicker()
						return
					}
					mult := parsePlaybackSpeed(st.SpeedStr.Peek())
					next := st.CurrentSec.Peek() + dt*mult
					tot := st.TotalSec.Peek()
					if next >= tot {
						a.SeekAsciicastPlayer(tot)
						a.StopAsciicastPlaybackTicker()
						return
					}
					a.SeekAsciicastPlayer(next)
				})
			}
		}
	}()
}

// StopAsciicastPlaybackTicker halts active `.cast` playback cleanly.
func (a *AppState) StopAsciicastPlaybackTicker() {
	if a == nil || a.CastUI == nil {
		return
	}
	st := a.CastUI
	st.mu.Lock()
	ch := st.stopTick
	st.stopTick = nil
	st.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	st.Playing.Set(false)
}

func parsePlaybackSpeed(raw string) float64 {
	str := strings.TrimSuffix(strings.TrimSpace(raw), "x")
	v, err := strconv.ParseFloat(str, 64)
	if err != nil || v <= 0 {
		return 1.0
	}
	return v
}

// RenderAsciicastPlayerDialog mounts the built-in Asciicast v2 (`.cast`) GPU VT terminal player modal.
func RenderAsciicastPlayerDialog(app *AppState) {
	if app == nil || app.CastUI == nil {
		return
	}
	st := app.CastUI

	ui.DialogBase(st.PlayerOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "cast.player_title", 1060, 660)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
				// 1. Clean Modal Header (isolated from 30 Hz playback ticks)
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					title := st.TitleText.Get()
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Icon(IconTerminal).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
							ui.Text(app.T("cast.player_title")).Style(s.FontSize(14.5), s.FontWeight(s.Bold), s.SingleLine(true))
							if title != "" {
								ui.Text(title).Style(
									s.Font("monospace"),
									s.FontSize(11),
									s.TextColor(s.Palette.Accent),
									s.Padding(2, 7),
									s.Radius(4),
									s.Background(s.Palette.Background),
									s.SingleLine(true),
								)
							}
						})
						RenderStudioHeaderRightControls(app, "cast.player_title", 1060, 660, app.TP("conn.close"), func() {
							app.StopAsciicastPlaybackTicker()
							st.PlayerOpen.Set(false)
						})
					})
				})

				// 2. File Path & Translated Browse / Load Bar (st.CastFilePath stays permanently mounted!)
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.TextInput(st.CastFilePath).
						Placeholder("/path/to/session.cast").
						OnSubmit(func() { _ = app.LoadAsciicastIntoPlayer(st.CastFilePath.Peek()) }).
						Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
							ui.Button(app.T("conn.browse")).OnClick(func() {
								app.OpenVisualFilePicker(PickerOpenFile, app.TP("cast.player_title"), st.CastFilePath.Peek(), []string{".cast"}, func(chosen string) {
									st.CastFilePath.Set(chosen)
									_ = app.LoadAsciicastIntoPlayer(chosen)
								})
							})
							SecondaryButtonSM(app.T("cast.load_btn"), func() {
								_ = app.LoadAsciicastIntoPlayer(st.CastFilePath.Peek())
							})
						})
					})
				})

				// 3..5. Playback Timeline, Controls & Virtual Terminal Viewport
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					_ = st.TermRev.Get()
					playing := st.Playing.Get()
					curSec := st.CurrentSec.Get()
					totSec := st.TotalSec.Get()
					status := st.StatusText.Get()

					st.mu.Lock()
					pTerm := st.playerTerm
					hasRec := st.recording != nil
					st.mu.Unlock()

					pct := 0.0
					if totSec > 0 {
						pct = max(0, min(100, (curSec/totSec)*100))
					}

					ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
						// 3. Interactive Click-and-Drag Native Timeline Scrubber Slider
					sliderMax := totSec
					if sliderMax <= 0 {
						sliderMax = 1.0
					}
					scrubSig := ui.NewSignal(curSec)
					ui.Slider(scrubSig, 0, sliderMax).
						Tooltip(app.TP("cast.timeline_tip")).
						Disabled(totSec <= 0).
						OnChange(func() {
							app.SeekAsciicastPlayer(scrubSig.Peek())
						}).
						Style(s.Width(s.Fill))

					// 4. Transport Controls + Auto-Follow Cursor Toggle + Speed Selector
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill), s.Wrap(true)).Children(func() {
						ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
							playLabel := "▶ " + app.T("cast.play")
							if playing {
								playLabel = "⏸ " + app.T("cast.pause")
							}
							ui.PrimaryButton(playLabel).OnClick(func() {
								app.ToggleAsciicastPlayPause()
							})
							GhostPillButton("⏮ "+app.T("cast.restart"), app.TP("cast.restart"), false, func() {
								app.SeekAsciicastPlayer(0)
								if !st.Playing.Peek() {
									app.ToggleAsciicastPlayPause()
								}
							})
							GhostPillButton(app.T("cast.step_back"), "-2s", false, func() {
								app.SeekAsciicastPlayer(curSec - 2.0)
							})
							GhostPillButton(app.T("cast.step_fwd"), "+2s", false, func() {
								app.SeekAsciicastPlayer(curSec + 2.0)
							})
						})

						ui.Row().Style(s.Gap(10), s.Align(s.Center)).Children(func() {
							ui.Checkbox(st.AutoFollow, app.T("cast.auto_follow")).OnChange(func() {
								if st.AutoFollow.Peek() && pTerm != nil {
									pTerm.ScrollToBottom()
								}
							})
							ui.Text(fmt.Sprintf("%.2fs / %.2fs (%.0f%%)", curSec, totSec, pct)).
								Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							ui.Select(st.SpeedStr, []string{"0.5x", "1x", "2x", "4x", "8x"}).Style(s.Width(84), s.MinWidth(0))
						})
					})

					// 5. Real Pure-Go GPU Virtual Terminal Viewport (renders full ANSI colors, tables, alt-screen, and live cursor!)
					ui.Box().Style(
						s.Grow(1),
						s.Width(s.Fill),
						s.MinHeight(240),
						s.Radius(5),
						s.Overflow(s.Clip),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						if !hasRec || pTerm == nil {
							ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Center), s.Justify(s.Center), s.Padding(20)).Children(func() {
								ui.Text(app.T("cast.empty_hint")).Style(s.Font("monospace"), s.FontSize(12), s.TextColor(s.Palette.TextMuted))
							})
						} else {
							terminal.View(pTerm).Style(s.Width(s.Fill), s.Height(s.Fill))
						}
					})

					if status != "" {
						ui.Text(status).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
					})
				})
			})
		})
	})
}
