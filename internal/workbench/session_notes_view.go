/**
 * @file session_notes_view.go
 * @brief Per-bookmark & per-host encrypted Runbook / Maintenance Notes stored inside AES-256-GCM `vault.json`,
 *        with 1-click "Send Current Line to Terminal" execution guarded by Paste Safety Firewall.
 * @ingroup workbench
 */
package workbench

import (
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"myterm/pkg/dataprotect"
)

// SessionNotesUIState drives the per-host / per-bookmark Runbook & Maintenance Notes modal.
type SessionNotesUIState struct {
	Open        *ui.Signal[bool]
	BookmarkID  string
	TargetURI   string
	TargetLabel *ui.Signal[string]
	EditorState *editor.State
}

func NewSessionNotesUIState() *SessionNotesUIState {
	buf := editor.NewBuffer("")
	if lang := editor.LanguageFor("runbook.sh"); lang != nil {
		buf.SetLanguage(lang)
	}
	return &SessionNotesUIState{
		Open:        ui.NewSignal(false),
		TargetLabel: ui.NewSignal(""),
		EditorState: &editor.State{
			Buffer:     buf,
			LineHeight: 1.4,
			TabSize:    2,
			SoftWrap:   true,
		},
	}
}

func normalizeTargetNoteKey(rawURI string) string {
	clean := strings.TrimSpace(dataprotect.StripURISecrets(rawURI))
	if clean == "" {
		return "shell://local"
	}
	return clean
}

// LookupNotesForTarget returns saved maintenance notes for bookmarkID or rawURI.
func (a *AppState) LookupNotesForTarget(bookmarkID, rawURI string) string {
	if a == nil {
		return ""
	}
	if bookmarkID != "" {
		for _, bm := range a.Bookmarks.Peek() {
			if bm.ID == bookmarkID && strings.TrimSpace(bm.Notes) != "" {
				return bm.Notes
			}
		}
	}
	normKey := normalizeTargetNoteKey(rawURI)
	if a.TargetNotes != nil {
		if txt := a.TargetNotes.Peek()[normKey]; strings.TrimSpace(txt) != "" {
			return txt
		}
	}
	for _, bm := range a.Bookmarks.Peek() {
		if normalizeTargetNoteKey(bm.URI) == normKey && strings.TrimSpace(bm.Notes) != "" {
			return bm.Notes
		}
	}
	return ""
}

// HasNotesForTab reports reactively whether tab's target currently has non-empty runbook notes.
func (a *AppState) HasNotesForTab(tab *TabSession) bool {
	if a == nil || tab == nil {
		return false
	}
	normKey := normalizeTargetNoteKey(tab.RawURI)
	if a.TargetNotes != nil {
		if strings.TrimSpace(a.TargetNotes.Get()[normKey]) != "" {
			return true
		}
	}
	for _, bm := range a.Bookmarks.Get() {
		if normalizeTargetNoteKey(bm.URI) == normKey && strings.TrimSpace(bm.Notes) != "" {
			return true
		}
	}
	return false
}

// SaveNotesForTarget persists text into matching Bookmark(s) AND `a.TargetNotes` inside `vault.json`.
func (a *AppState) SaveNotesForTarget(bookmarkID, rawURI, text string) {
	if a == nil {
		return
	}
	trimmed := strings.TrimRight(text, "\r\n ")
	normKey := normalizeTargetNoteKey(rawURI)

	if a.TargetNotes != nil {
		prev := a.TargetNotes.Peek()
		next := make(map[string]string, len(prev)+1)
		for k, v := range prev {
			next[k] = v
		}
		if trimmed == "" {
			delete(next, normKey)
		} else {
			next[normKey] = trimmed
		}
		a.TargetNotes.Set(next)
	}

	curBMs := a.Bookmarks.Peek()
	updatedBMs := false
	nextBMs := make([]Bookmark, len(curBMs))
	for i, bm := range curBMs {
		if (bookmarkID != "" && bm.ID == bookmarkID) || (rawURI != "" && normalizeTargetNoteKey(bm.URI) == normKey) {
			bm.Notes = trimmed
			updatedBMs = true
		}
		nextBMs[i] = bm
	}
	if updatedBMs {
		a.Bookmarks.Set(nextBMs)
	}
	_ = a.SaveVault()
}

// OpenSessionNotesForBookmark opens the Runbook Notes dialog bound to bm.
func (a *AppState) OpenSessionNotesForBookmark(bm Bookmark) {
	if a == nil || a.NotesUI == nil {
		return
	}
	txt := a.LookupNotesForTarget(bm.ID, bm.URI)
	a.NotesUI.BookmarkID = bm.ID
	a.NotesUI.TargetURI = bm.URI
	ep := CompactEndpoint(bm.URI)
	lbl := strings.TrimSpace(bm.Name)
	if lbl == "" || strings.Contains(lbl, "://") {
		lbl = ep
	} else if ep != "" && !strings.EqualFold(lbl, ep) {
		lbl = lbl + " · " + ep
	}
	a.NotesUI.TargetLabel.Set(lbl)
	a.NotesUI.EditorState.Placeholder = a.TP("notes.placeholder")
	a.NotesUI.EditorState.Buffer.Reset(txt)
	a.NotesUI.EditorState.Buffer.MarkSaved()
	a.NotesUI.Open.Set(true)
}

// OpenSessionNotesForTab opens the Runbook Notes dialog bound to tab (or the active tab).
func (a *AppState) OpenSessionNotesForTab(tab *TabSession) {
	if a == nil || a.NotesUI == nil {
		return
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	rawURI := "shell://local"
	label := "Local Workstation"
	if tab != nil {
		if tab.RawURI != "" {
			rawURI = tab.RawURI
		}
		label = a.CompactTabLabel(tab)
	}
	txt := a.LookupNotesForTarget("", rawURI)
	a.NotesUI.BookmarkID = ""
	a.NotesUI.TargetURI = rawURI
	a.NotesUI.TargetLabel.Set(label)
	a.NotesUI.EditorState.Placeholder = a.TP("notes.placeholder")
	a.NotesUI.EditorState.Buffer.Reset(txt)
	a.NotesUI.EditorState.Buffer.MarkSaved()
	a.NotesUI.Open.Set(true)
}

// SendCurrentNoteLineToActiveTerminal extracts either the active selection or the caret's line from the
// Runbook Notes editor, strips optional leading `$ ` shell prompt markers, and dispatches it to the active terminal!
func (a *AppState) SendCurrentNoteLineToActiveTerminal() bool {
	if a == nil || a.NotesUI == nil || a.NotesUI.EditorState == nil || a.NotesUI.EditorState.Buffer == nil {
		return false
	}
	tab := a.ActiveTab()
	if tab == nil || tab.Kind != TabKindSession {
		a.StatusBanner.Set("Open or focus a terminal session tab first")
		return false
	}
	st := a.NotesUI.EditorState
	cmd := strings.TrimSpace(st.SelectedText())
	if cmd == "" {
		pos := st.CursorPos()
		if pos.Line >= 0 && pos.Line < st.Buffer.LineCount() {
			cmd = strings.TrimSpace(st.Buffer.Line(pos.Line))
		}
	}
	if strings.HasPrefix(cmd, "#") || cmd == "" {
		return false
	}
	cmd = strings.TrimPrefix(cmd, "$ ")
	if a.InterceptOrAllowPaste(tab, cmd, true) {
		return false
	}
	a.RecordCommandHistory(cmd)
	a.dispatchBytesWithSync(tab, []byte(cmd+"\n"))
	a.StatusBanner.Set("Sent note command -> " + tab.Title.Peek())
	return true
}

// RenderSessionNotesDialog mounts the Encrypted Host Runbook & Maintenance Notes modal.
func RenderSessionNotesDialog(app *AppState) {
	if app == nil || app.NotesUI == nil {
		return
	}
	st := app.NotesUI

	saveFn := func() {
		txt := st.EditorState.Buffer.String()
		app.SaveNotesForTarget(st.BookmarkID, st.TargetURI, txt)
		st.EditorState.Buffer.MarkSaved()
		app.StatusBanner.Set("Saved host notes (" + st.TargetLabel.Peek() + ")")
	}

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(s.RGBA(0, 0, 0, 0.54)),
		)
		ApplyResizableStudioPanelStyle(app, panel, "notes.title", 820, 520)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
								ui.Icon(IconNote).Style(s.Width(14.5), s.Height(14.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
								ui.Text(app.T("notes.title")).Style(s.FontSize(14), s.FontWeight(s.Bold), s.SingleLine(true))
							})
							ui.Text(st.TargetLabel).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
						})
						RenderStudioHeaderRightControls(app, "notes.title", 820, 520, app.TP("about.close"), func() {
							saveFn()
							st.Open.Set(false)
						})
					})

					// Notes editor kept distraction-free

					ui.Box().Style(
						s.Width(s.Fill),
						s.Grow(1),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
						s.Radius(4),
						s.Background(s.Palette.Background),
					).Children(func() {
						editor.View(st.EditorState).Style(s.Width(s.Fill), s.Height(s.Fill))
					})

					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						GhostPillButton("▶ "+app.T("notes.send_line_btn"), app.TP("notes.send_line_btn"), true, func() {
							app.SendCurrentNoteLineToActiveTerminal()
						})
						ui.PrimaryButton(app.T("notes.save_btn")).OnClick(func() {
							saveFn()
							st.Open.Set(false)
						})
					})
				})
			})
		})
	})
}
