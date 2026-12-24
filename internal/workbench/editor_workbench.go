/**
 * @file editor_workbench.go
 * @brief Upgraded built-in code editor workbench with source/path header, live dirty tracking,
 *        inline search & `Line:Col` jump bar, soft-wrap toggle, remote/local reload, and cursor status strip.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"myterm/pkg/protocol"
)

// FindExistingEditorTab returns an already-open built-in editor tab for the same VFS + filePath so repeated
// Filer activations or terminal `Ctrl+Click` jumps focus the existing tab cleanly instead of duplicating tabs.
func (a *AppState) FindExistingEditorTab(vfs protocol.VFSSession, filePath string) *TabSession {
	if a == nil || strings.TrimSpace(filePath) == "" {
		return nil
	}
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindEditor && t.EditorPath == filePath && t.EditorRemote == vfs {
			return t
		}
	}
	return nil
}

// SyncEditorTelemetrySignals updates reactive dirty and cursor/line metrics on an editor tab.
func SyncEditorTelemetrySignals(tab *TabSession) {
	if tab == nil || tab.Kind != TabKindEditor || tab.EditorState == nil || tab.EditorState.Buffer == nil {
		return
	}
	buf := tab.EditorState.Buffer
	mod := buf.Modified()
	if tab.EditorDirty != nil && tab.EditorDirty.Peek() != mod {
		tab.EditorDirty.Set(mod)
	}
	pos := tab.EditorState.CursorPos()
	cursorText := fmt.Sprintf("Ln %d, Col %d", pos.Line+1, pos.Col+1)
	if tab.EditorCursorText != nil && tab.EditorCursorText.Peek() != cursorText {
		tab.EditorCursorText.Set(cursorText)
	}
	metaText := fmt.Sprintf("%d lines · %s", buf.LineCount(), formatByteCount(uint64(buf.Len())))
	if tab.EditorMetaText != nil && tab.EditorMetaText.Peek() != metaText {
		tab.EditorMetaText.Set(metaText)
	}
}

// JumpEditorToLineColSpec parses "42" or "42:9" (1-based) and positions the editor caret and viewport there.
func JumpEditorToLineColSpec(tab *TabSession, spec string) bool {
	if tab == nil || tab.EditorState == nil {
		return false
	}
	clean := strings.TrimSpace(spec)
	if clean == "" {
		return false
	}
	line1, col1 := 1, 1
	if colon := strings.IndexByte(clean, ':'); colon >= 0 {
		l, err1 := strconv.Atoi(strings.TrimSpace(clean[:colon]))
		c, err2 := strconv.Atoi(strings.TrimSpace(clean[colon+1:]))
		if err1 != nil || l <= 0 {
			return false
		}
		line1 = l
		if err2 == nil && c > 0 {
			col1 = c
		}
	} else {
		l, err := strconv.Atoi(clean)
		if err != nil || l <= 0 {
			return false
		}
		line1 = l
	}
	targetLine := max(0, line1-1)
	targetCol := max(0, col1-1)
	tab.EditorState.GoTo(editor.Pos{Line: targetLine, Col: targetCol})
	tab.EditorState.ScrollTo(targetLine)
	SyncEditorTelemetrySignals(tab)
	return true
}

// ReloadEditorTab reloads the file contents from local disk or remote VFS into tab's buffer.
func (a *AppState) ReloadEditorTab(tab *TabSession) {
	if a == nil || tab == nil || tab.Kind != TabKindEditor || tab.EditorState == nil {
		return
	}
	targetPath := tab.EditorPath
	vfs := tab.EditorRemote
	connTimeout := a.Settings.ResolvedConnectTimeout()

	go func() {
		var content []byte
		var err error
		if vfs == nil {
			content, err = ReadBoundedLocalEditorFile(targetPath, MaxBuiltInEditorFileBytes)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), connTimeout)
			defer cancel()
			rc, oErr := vfs.OpenReader(ctx, targetPath, 0)
			if oErr != nil {
				err = oErr
			} else {
				content, err = ReadBoundedEditorBytes(rc, MaxBuiltInEditorFileBytes)
				_ = rc.Close()
			}
		}
		a.PostUI(func() {
			if err != nil {
				a.StatusBanner.Set("Reload failed: " + err.Error())
				return
			}
			tab.EditorState.Buffer.Reset(string(content))
			tab.EditorState.Buffer.MarkSaved()
			SyncEditorTelemetrySignals(tab)
			a.StatusBanner.Set("Reloaded " + targetPath)
		})
	}()
}

// MaxBuiltInEditorFileBytes caps in-memory code editor buffers at 32 MiB to prevent accidental OOM freezes
// when double-clicking multi-gigabyte disk images, archives, or raw telemetry dumps.
const MaxBuiltInEditorFileBytes int64 = 32 * 1024 * 1024

// ErrEditorFileTooLarge indicates that a candidate file exceeds `MaxBuiltInEditorFileBytes`.
var ErrEditorFileTooLarge = errors.New("file exceeds 32 MiB built-in editor memory limit (download or open in external editor)")

// ReadBoundedEditorBytes reads up to `maxBytes` from `r`, returning `ErrEditorFileTooLarge` if more data remains.
func ReadBoundedEditorBytes(r io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxBuiltInEditorFileBytes
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrEditorFileTooLarge
	}
	return data, nil
}

// ReadBoundedLocalEditorFile stats and reads a local file up to `maxBytes`, rejecting oversized files in O(1) before reading.
func ReadBoundedLocalEditorFile(localPath string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxBuiltInEditorFileBytes
	}
	fi, err := os.Stat(localPath)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, errors.New("cannot open directory in text editor")
	}
	if fi.Size() > maxBytes {
		return nil, ErrEditorFileTooLarge
	}
	f, err := os.Open(localPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadBoundedEditorBytes(f, maxBytes)
}

// RenderBuiltInCodeEditorWorkbench mounts the full developer code editor header, inline find/goto bar,
// syntax-highlighted GPU code viewport, and bottom cursor/encoding status strip.
func RenderBuiltInCodeEditorWorkbench(app *AppState, tab *TabSession) {
	if tab == nil || tab.EditorState == nil {
		return
	}
	if tab.EditorCursorText == nil {
		tab.EditorCursorText = ui.NewSignal("Ln 1, Col 1")
	}
	if tab.EditorMetaText == nil {
		tab.EditorMetaText = ui.NewSignal("")
	}
	if tab.EditorWrap == nil {
		tab.EditorWrap = ui.NewSignal(tab.EditorState.SoftWrap)
	}
	if tab.EditorGoToDraft == nil {
		tab.EditorGoToDraft = ui.NewSignal("")
	}
	SyncEditorTelemetrySignals(tab)

	ui.Column().
		ObserveInput(func(_ ui.InputEvent) {
			app.PostUI(func() { SyncEditorTelemetrySignals(tab) })
		}).
		Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.Background(s.Palette.Background)).
		Children(func() {
			// 1. Top Editor Action Bar (tab.EditorGoToDraft stays permanently mounted across dirty/wrap/find changes!)
			ui.Dynamic(func() {
				_ = app.Locale.Get()

				protoBadge := "LOCAL"
				badgeCol := "#8b5cf6"
				if tab.EditorRemote != nil {
					protoBadge = strings.ToUpper(tab.EditorRemote.Protocol())
					badgeCol = "#22c55e"
				}

				ui.Row().Style(
					s.Width(s.Fill),
					s.Height(29),
					s.Padding(0, 8),
					s.Gap(6),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(protoBadge).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.FontWeight(s.Bold),
						s.TextColor(s.Hex(badgeCol)),
						s.Shrink(0),
					)

					// Clickable Full File Path (copies path to clipboard)
					ui.ButtonBase().
						Label(tab.EditorPath).
						Tooltip(app.TP("editor.copy_path_tip")).
						OnClick(func() {
							if c := ui.Current(); c != nil {
								c.Clipboard().SetText(tab.EditorPath)
							}
							app.StatusBanner.Set("Copied path: " + tab.EditorPath)
						}).
						Style(
							s.Height(21),
							s.Padding(0, 5),
							s.Align(s.Center),
							s.Radius(3),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
							s.MinWidth(0),
						).
						Children(func() {
							ui.Text(tab.EditorPath).Style(
								s.Font("monospace"),
								s.FontSize(11),
								s.TextColor(s.Palette.Text),
								s.SingleLine(true),
							)
						})

					ui.Dynamic(func() {
						_ = app.Locale.Get()
						if tab.EditorDirty != nil && tab.EditorDirty.Get() {
							ui.Text("* "+app.T("editor.modified")).Style(
								s.FontSize(10.5),
								s.FontWeight(s.Semibold),
								s.TextColor(s.Palette.Warning),
								s.Shrink(0),
							)
						} else {
							ui.Text(app.T("editor.saved_clean")).Style(
								s.FontSize(10.5),
								s.TextColor(s.Palette.Success),
								s.Shrink(0),
							)
						}
					})

					ui.Spacer()

					// Quick Go-to-Line[:Col]
					ui.TextInput(tab.EditorGoToDraft).
						Placeholder(app.T("editor.goto_ph")).
						OnSubmit(func() {
							JumpEditorToLineColSpec(tab, tab.EditorGoToDraft.Peek())
						}).
						Style(s.Font("monospace"), s.FontSize(11), s.Width(72), s.Shrink(0))
					GhostPillButton(app.T("editor.goto_btn"), "Jump to Line[:Col]", false, func() {
						JumpEditorToLineColSpec(tab, tab.EditorGoToDraft.Peek())
					})

					ui.Dynamic(func() {
						_ = app.Locale.Get()
						wrapOn := tab.EditorWrap.Get()
						ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
							GhostIconButton(IconSearch, app.TP("menu.find")+" (Ctrl+F)", tab.FindBarOpen.Get(), func() {
								tab.FindBarOpen.Update(func(v bool) bool { return !v })
							})
							GhostPillButton(app.T("editor.wrap_btn"), app.TP("editor.wrap_btn"), wrapOn, func() {
								next := !tab.EditorWrap.Peek()
								tab.EditorState.SoftWrap = next
								tab.EditorWrap.Set(next)
								tab.EditorState.Refresh()
							})
						})
					})

					GhostPillButton(app.T("diff.vs_saved"), "Myers side-by-side diff against disk/remote", false, func() {
						app.DiffEditorAgainstSaved(tab)
					})

					GhostPillButton(app.T("editor.reload_btn"), app.TP("editor.reload_btn"), false, func() {
						app.ReloadEditorTab(tab)
					})

					ui.Dynamic(func() {
						dirty := tab.EditorDirty != nil && tab.EditorDirty.Get()
						GhostPillButton(app.T("workspace.save_editor"), "Ctrl+S", dirty, func() {
							app.SaveEditorTab(tab)
						})
					})
				})
			})

			// 2. Optional Inline Find Bar (`Ctrl+F`)
			ui.Show(tab.FindBarOpen, func() {
				runFind := func() {
					q := tab.FindQuery.Peek()
					tab.EditorState.Find(q)
					cnt, cur := tab.EditorState.FindMatches()
					if q == "" {
						tab.FindStatus.Set("")
					} else {
						tab.FindStatus.Set(fmt.Sprintf("%d / %d", cur, cnt))
					}
					SyncEditorTelemetrySignals(tab)
				}
				ui.Row().Style(
					s.Width(s.Fill),
					s.Height(28),
					s.Padding(0, 10),
					s.Gap(6),
					s.Align(s.Center),
					s.Background(s.Palette.Surface),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Icon(IconSearch).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.TextMuted))
					ui.TextInput(tab.FindQuery).
						Placeholder(app.TP("workspace.find_ph")).
						OnSubmit(runFind).
						Style(s.Width(220))
					GhostPillButton(app.TP("workspace.next"), app.TP("workspace.next"), false, runFind)
					ui.Text(tab.FindStatus).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
					ui.Spacer()
					GhostIconButton(IconClose, "Close Find Bar", false, func() {
						tab.EditorState.Find("")
						tab.FindStatus.Set("")
						tab.FindBarOpen.Set(false)
					})
				})
			})

			// 3. GPU Syntax-Highlighted Code Editor Body
			editor.View(tab.EditorState).
				Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))

			// 4. Bottom Editor Status Strip
			ui.Row().Style(
				s.Width(s.Fill),
				s.Height(22),
				s.Padding(0, 10),
				s.Gap(12),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1, 0, 0, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(tab.EditorCursorText).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text))
				ui.Text(tab.EditorMetaText).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
				ui.Spacer()
				langName := "Plain Text"
				if tab.EditorState.Buffer != nil && tab.EditorState.Buffer.Language() != nil {
					if n := tab.EditorState.Buffer.Language().Name; n != "" {
						langName = n
					}
				}
				eol := "LF"
				if tab.EditorState.Buffer != nil && tab.EditorState.Buffer.LineEnding() == "\r\n" {
					eol = "CRLF"
				}
				ui.Text(langName).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent))
				ui.Text(eol+" · UTF-8").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
			})
		})
}
