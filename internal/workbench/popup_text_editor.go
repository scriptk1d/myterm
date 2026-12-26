// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file popup_text_editor.go
 * @brief Reusable resizable Popup Long-Text Editor modal (`OpenPopupTextEditorModal` / `RenderPopupTextEditorModal`)
 *        and single-line newline-sanitizing proxy signal (`NewSingleLineSafeProxySignal`) preventing multi-line
 *        programmatic strings from expanding `ui.TextInput` vertically and crushing adjacent viewports.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"unicode/utf8"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"
)

const maxInlineSingleLinePreviewRunes = 420

// PopupTextEditorState holds reactive signals for the global Popup Long-Text Editor modal.
type PopupTextEditorState struct {
	Open        *ui.Signal[bool]
	Title       *ui.Signal[string]
	ReadOnly    *ui.Signal[bool]
	WordWrap    *ui.Signal[bool]
	EditorState *editor.State

	targetSig *ui.Signal[string]
	onApply   func(string)
}

// NewPopupTextEditorState initializes the global Popup Long-Text Editor modal state.
func NewPopupTextEditorState() *PopupTextEditorState {
	buf := editor.NewBuffer("")
	return &PopupTextEditorState{
		Open:     ui.NewSignal(false),
		Title:    ui.NewSignal(""),
		ReadOnly: ui.NewSignal(false),
		WordWrap: ui.NewSignal(true),
		EditorState: &editor.State{
			Buffer:      buf,
			LineHeight:  1.42,
			TabSize:     2,
			SoftWrap:    true,
			NoAutoClose: true,
		},
	}
}

// FlattenSingleLinePreview converts arbitrary multi-line or huge text into a strictly single-line
// (`0` `\r` or `\n` runes) bounded preview string safe for `ui.TextInput` layout measurement.
func FlattenSingleLinePreview(raw string) string {
	if raw == "" {
		return ""
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	flat := strings.ReplaceAll(norm, "\n", " ↵ ")
	if utf8.RuneCountInString(flat) <= maxInlineSingleLinePreviewRunes {
		return flat
	}
	var b strings.Builder
	b.Grow(maxInlineSingleLinePreviewRunes + 8)
	n := 0
	for _, r := range flat {
		if n >= maxInlineSingleLinePreviewRunes {
			b.WriteString(" …")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// CountLogicalLines returns the 1-based line count of raw text (`0` only when empty).
func CountLogicalLines(raw string) int {
	if raw == "" {
		return 0
	}
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")
	return strings.Count(norm, "\n") + 1
}

// NewSingleLineSafeProxySignal binds a strictly newline-free single-line preview signal to `rawSig`
// inside the active reactive scope. Programmatic multi-line updates to `rawSig` are collapsed cleanly
// to `" ↵ "` so `ui.TextInput` never measures multiple vertical lines, while direct single-line typing
// into the returned proxy propagates back to `rawSig` via the returned `onInlineChange` callback.
func NewSingleLineSafeProxySignal(rawSig *ui.Signal[string]) (*ui.Signal[string], func()) {
	initRaw := ""
	if rawSig != nil {
		initRaw = rawSig.Peek()
	}
	initFlat := FlattenSingleLinePreview(initRaw)
	proxy := ui.NewSignal(initFlat)
	lastSyncedFlat := initFlat
	lastWasMultiOrTrunc := strings.ContainsAny(initRaw, "\r\n") || utf8.RuneCountInString(initRaw) > maxInlineSingleLinePreviewRunes

	ui.Effect(func() {
		if rawSig == nil {
			return
		}
		curRaw := rawSig.Get()
		flat := FlattenSingleLinePreview(curRaw)
		lastSyncedFlat = flat
		lastWasMultiOrTrunc = strings.ContainsAny(curRaw, "\r\n") || utf8.RuneCountInString(curRaw) > maxInlineSingleLinePreviewRunes
		if proxy.Peek() != flat {
			proxy.Set(flat)
		}
	})

	onInlineChange := func() {
		if rawSig == nil {
			return
		}
		cur := proxy.Peek()
		if strings.ContainsAny(cur, "\r\n") {
			clean := FlattenSingleLinePreview(cur)
			lastSyncedFlat = clean
			proxy.Set(clean)
			rawSig.Set(strings.ReplaceAll(strings.ReplaceAll(cur, "\r\n", "\n"), "\r", "\n"))
			return
		}
		if cur == lastSyncedFlat {
			return
		}
		// If the user explicitly typed into or cleared the single-line bar, update rawSig
		// (converting visual " ↵ " markers back to "\n" if present from a multi-line preview).
		nextRaw := cur
		if lastWasMultiOrTrunc && !strings.HasSuffix(cur, " …") && strings.Contains(cur, " ↵ ") {
			nextRaw = strings.ReplaceAll(cur, " ↵ ", "\n")
		}
		lastSyncedFlat = cur
		lastWasMultiOrTrunc = strings.Contains(nextRaw, "\n")
		rawSig.Set(nextRaw)
	}
	return proxy, onInlineChange
}

// OpenPopupTextEditorModal opens the global resizable Long-Text Editor modal bound to `targetSig`.
func (a *AppState) OpenPopupTextEditorModal(title string, targetSig *ui.Signal[string], readOnly bool, onApply func(string)) {
	if a == nil {
		return
	}
	if a.PopupEditor == nil {
		a.PopupEditor = NewPopupTextEditorState()
	}
	pe := a.PopupEditor
	if strings.TrimSpace(title) == "" {
		title = a.TP("popupedit.title")
	}
	pe.Title.Set(title)
	pe.ReadOnly.Set(readOnly)
	pe.targetSig = targetSig
	pe.onApply = onApply
	pe.EditorState.ReadOnly = readOnly
	pe.EditorState.SoftWrap = pe.WordWrap.Peek()
	pe.EditorState.NoAutoClose = true

	initial := ""
	if targetSig != nil {
		initial = targetSig.Peek()
	}
	pe.EditorState.Buffer.Reset(initial)
	pe.EditorState.Buffer.MarkSaved()
	pe.Open.Set(true)
}

// RenderPopupEditPillButton renders a compact `Popup Edit` pill button beside an inline input or compact TextArea,
// automatically highlighting with the line count when `targetSig` holds multi-line text.
func RenderPopupEditPillButton(app *AppState, title string, targetSig *ui.Signal[string], readOnly bool, onApply func(string)) {
	if app == nil || targetSig == nil {
		return
	}
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		raw := targetSig.Get()
		lines := CountLogicalLines(raw)
		isLong := lines > 1 || utf8.RuneCountInString(raw) > 140
		lbl := app.T("popupedit.btn")
		if lines > 1 {
			lbl = fmt.Sprintf(app.T("popupedit.btn_lines_fmt"), lines)
		}
		GhostPillButton(lbl, app.TP("popupedit.tip"), isLong, func() {
			app.OpenPopupTextEditorModal(title, targetSig, readOnly, onApply)
		})
	})
}

// RenderPopupTextEditorModal mounts the global resizable Long-Text Editor modal.
func RenderPopupTextEditorModal(app *AppState) {
	if app == nil {
		return
	}
	if app.PopupEditor == nil {
		app.PopupEditor = NewPopupTextEditorState()
	}
	pe := app.PopupEditor

	applyAndClose := func() {
		if !pe.ReadOnly.Peek() {
			newVal := pe.EditorState.Buffer.String()
			if pe.targetSig != nil {
				pe.targetSig.Set(newVal)
			}
			if pe.onApply != nil {
				pe.onApply(newVal)
			}
		}
		pe.Open.Set(false)
	}

	ui.DialogBase(pe.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "popupedit.title", 780, 520)
		panel.OnKey(func(ke ui.KeyEvent) bool {
			if ke.Key == ui.KeyEscape {
				pe.Open.Set(false)
				return true
			}
			if (ke.Mods&ui.Ctrl != 0 || ke.Mods&ui.Cmd != 0) && ke.Key == ui.KeyS {
				applyAndClose()
				return true
			}
			return false
		}).Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ro := pe.ReadOnly.Get()
				wrap := pe.WordWrap.Get()
				pe.EditorState.ReadOnly = ro
				pe.EditorState.SoftWrap = wrap

				ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
					// 1. Header Row
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Icon(IconEdit).Style(s.Width(14), s.Height(14), s.TextColor(s.Palette.Accent), s.Shrink(0))
							ui.Text(func() string {
								if t := strings.TrimSpace(pe.Title.Get()); t != "" {
									return t
								}
								return app.T("popupedit.title")
							}).Style(s.FontSize(14), s.FontWeight(s.Bold), s.SingleLine(true))
						})

						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
							ChipButton(app.T("popupedit.wrap"), app.TP("popupedit.wrap"), wrap, func() {
								pe.WordWrap.Update(func(v bool) bool { return !v })
							})
							ChipButton(app.T("popupedit.copy"), app.TP("popupedit.copy"), false, func() {
								app.CopyTextToClipboard(pe.EditorState.Buffer.String())
								app.StatusBanner.Set(app.TP("popupedit.copy") + " OK")
							})
							if !ro {
								ChipButton(app.T("popupedit.paste"), app.TP("popupedit.paste"), false, func() {
									if clip := app.ReadTextFromHostOSClipboard(); clip != "" {
										pe.EditorState.Buffer.Reset(clip)
									}
								})
								ChipButton(app.T("popupedit.clear"), app.TP("popupedit.clear"), false, func() {
									pe.EditorState.Buffer.Reset("")
								})
							}
							ui.Box().Style(s.Width(1), s.Height(16), s.Background(s.Palette.BorderStrong), s.Shrink(0))
						})

						RenderStudioHeaderRightControls(app, "popupedit.title", 780, 520, app.TP("about.close"), func() {
							pe.Open.Set(false)
						})
					})

					// 2. Full Multi-Line Code/Text Editor Body (never auto-closes backticks/quotes)
					ui.Box().Style(
						s.Width(s.Fill),
						s.Height(0),
						s.Grow(1),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.Radius(5),
						s.Background(s.Palette.Background),
					).Children(func() {
						editor.View(pe.EditorState).Style(s.Width(s.Fill), s.Height(s.Fill))
					})

					// 3. Footer Stats & Cancel / Apply Actions
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Dynamic(func() {
							_ = pe.EditorState.Version()
							txt := pe.EditorState.Buffer.String()
							lc := pe.EditorState.Buffer.LineCount()
							rc := utf8.RuneCountInString(txt)
							ui.Text(fmt.Sprintf(app.T("popupedit.stats_fmt"), lc, rc)).Style(
								s.Font("monospace"),
								s.FontSize(11),
								s.TextColor(s.Palette.TextMuted),
								s.SingleLine(true),
							)
						})

						ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
							ui.Button(app.T("close.btn_cancel")).OnClick(func() {
								pe.Open.Set(false)
							})
							if !ro {
								ui.PrimaryButton(app.T("popupedit.apply")).OnClick(applyAndClose)
							}
						})
					})
				})
			})
		})
	})
}
