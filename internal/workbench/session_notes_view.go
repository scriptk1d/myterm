/**
 * @file session_notes_view.go
 * @brief Per-bookmark & per-host encrypted Markdown Runbook / Maintenance Notes stored inside AES-256-GCM `vault.json`,
 *        featuring Edit / Split / Preview modes, fenced code block detection, and top-right "Send to Terminal ▾"
 *        target-terminal selector & execution guarded by Paste Safety Firewall.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"myterm/pkg/dataprotect"
)

// NotesBlockKind classifies a parsed Markdown block inside Runbook Notes.
type NotesBlockKind string

const (
	NotesBlockHeading   NotesBlockKind = "heading"
	NotesBlockCode      NotesBlockKind = "code"
	NotesBlockListItem  NotesBlockKind = "list"
	NotesBlockTaskItem  NotesBlockKind = "task"
	NotesBlockQuote     NotesBlockKind = "quote"
	NotesBlockRule      NotesBlockKind = "rule"
	NotesBlockParagraph NotesBlockKind = "paragraph"
)

// NotesMarkdownBlock represents one structural Markdown block rendered in the Runbook Notes preview pane.
type NotesMarkdownBlock struct {
	Kind      NotesBlockKind
	Level     int    // 1..6 for headings
	Text      string // Heading, paragraph, quote, or list item text
	Bullet    string // "•" or "1." for list items
	Checked   bool   // For task items `- [x]`
	Language  string // Fenced code block language (e.g. "bash", "powershell")
	Code      string // Raw code inside fenced block
	CodeIndex int    // 1-based sequential index among fenced code blocks
}

// SessionNotesUIState drives the per-host / per-bookmark Markdown Runbook & Maintenance Notes modal.
type SessionNotesUIState struct {
	Open        *ui.Signal[bool]
	ViewMode    *ui.Signal[string] // "edit", "split", or "preview"
	BookmarkID  string
	TargetURI   string
	TargetLabel *ui.Signal[string]
	EditorState *editor.State
}

func NewSessionNotesUIState() *SessionNotesUIState {
	buf := editor.NewBuffer("")
	if lang := editor.LanguageFor("runbook.md"); lang != nil {
		buf.SetLanguage(lang)
	} else if langSh := editor.LanguageFor("runbook.sh"); langSh != nil {
		buf.SetLanguage(langSh)
	}
	return &SessionNotesUIState{
		Open:        ui.NewSignal(false),
		ViewMode:    ui.NewSignal("split"),
		TargetLabel: ui.NewSignal(""),
		EditorState: &editor.State{
			Buffer:     buf,
			LineHeight: 1.42,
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

// ParseNotesMarkdown parses a Markdown document into structured blocks (headings, fenced code blocks,
// lists, checklists, blockquotes, horizontal rules, and paragraphs).
func ParseNotesMarkdown(src string) []NotesMarkdownBlock {
	normalized := strings.ReplaceAll(src, "\r\n", "\n")
	if strings.TrimSpace(normalized) == "" {
		return nil
	}
	lines := strings.Split(normalized, "\n")
	var blocks []NotesMarkdownBlock
	codeSeq := 0

	var paraLines []string
	flushPara := func() {
		if len(paraLines) == 0 {
			return
		}
		blocks = append(blocks, NotesMarkdownBlock{
			Kind: NotesBlockParagraph,
			Text: strings.Join(paraLines, "\n"),
		})
		paraLines = nil
	}

	var quoteLines []string
	flushQuote := func() {
		if len(quoteLines) == 0 {
			return
		}
		blocks = append(blocks, NotesMarkdownBlock{
			Kind: NotesBlockQuote,
			Text: strings.Join(quoteLines, "\n"),
		})
		quoteLines = nil
	}

	for i := 0; i < len(lines); i++ {
		rawLine := lines[i]
		trimmed := strings.TrimSpace(rawLine)

		// 1. Fenced code block (` ```lang ` or ` ~~~lang `)
		if fenceChar, fenceLen, info, ok := parseMarkdownFenceOpen(trimmed); ok {
			flushPara()
			flushQuote()
			var codeLines []string
			for i = i + 1; i < len(lines); i++ {
				if isMarkdownFenceClose(strings.TrimSpace(lines[i]), fenceChar, fenceLen) {
					break
				}
				codeLines = append(codeLines, lines[i])
			}
			codeSeq++
			blocks = append(blocks, NotesMarkdownBlock{
				Kind:      NotesBlockCode,
				Language:  info,
				Code:      strings.Join(codeLines, "\n"),
				CodeIndex: codeSeq,
			})
			continue
		}

		// Blank line separates paragraphs / quotes
		if trimmed == "" {
			flushPara()
			flushQuote()
			continue
		}

		// 2. Blockquote (`> ...`)
		if strings.HasPrefix(trimmed, ">") {
			flushPara()
			qTxt := strings.TrimSpace(strings.TrimPrefix(trimmed, ">"))
			quoteLines = append(quoteLines, formatInlineMarkdownText(qTxt))
			continue
		}
		flushQuote()

		// 3. ATX Heading (`#` .. `######`)
		if lvl, hText, ok := parseMarkdownHeading(trimmed); ok {
			flushPara()
			blocks = append(blocks, NotesMarkdownBlock{
				Kind:  NotesBlockHeading,
				Level: lvl,
				Text:  formatInlineMarkdownText(hText),
			})
			continue
		}

		// 4. Horizontal Rule (`---`, `***`, `___`)
		if isMarkdownHorizontalRule(trimmed) {
			flushPara()
			blocks = append(blocks, NotesMarkdownBlock{Kind: NotesBlockRule})
			continue
		}

		// 5. Task item (`- [ ] `, `- [x] `) or Bullet / Ordered List (`- `, `* `, `+ `, `1. `)
		if checked, taskTxt, isTask := parseMarkdownTaskItem(trimmed); isTask {
			flushPara()
			blocks = append(blocks, NotesMarkdownBlock{
				Kind:    NotesBlockTaskItem,
				Checked: checked,
				Text:    formatInlineMarkdownText(taskTxt),
			})
			continue
		}
		if bullet, itemTxt, isList := parseMarkdownListItem(trimmed); isList {
			flushPara()
			blocks = append(blocks, NotesMarkdownBlock{
				Kind:   NotesBlockListItem,
				Bullet: bullet,
				Text:   formatInlineMarkdownText(itemTxt),
			})
			continue
		}

		paraLines = append(paraLines, formatInlineMarkdownText(strings.TrimRight(rawLine, " \t")))
	}

	flushPara()
	flushQuote()
	return blocks
}

func parseMarkdownFenceOpen(trimmed string) (fenceChar byte, fenceLen int, lang string, ok bool) {
	if len(trimmed) < 3 {
		return 0, 0, "", false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, "", false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, "", false
	}
	rest := strings.TrimSpace(trimmed[n:])
	if ch == '`' && strings.ContainsRune(rest, '`') {
		return 0, 0, "", false
	}
	if fields := strings.Fields(rest); len(fields) > 0 {
		lang = strings.ToLower(strings.TrimSpace(fields[0]))
	}
	return ch, n, lang, true
}

func isMarkdownFenceClose(trimmed string, ch byte, minLen int) bool {
	if len(trimmed) < minLen {
		return false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	return n >= minLen && strings.TrimSpace(trimmed[n:]) == ""
}

func parseMarkdownHeading(trimmed string) (int, string, bool) {
	n := 0
	for n < len(trimmed) && n < 6 && trimmed[n] == '#' {
		n++
	}
	if n == 0 || n >= len(trimmed) || (trimmed[n] != ' ' && trimmed[n] != '\t') {
		return 0, "", false
	}
	txt := strings.TrimSpace(strings.TrimRight(trimmed[n:], "# "))
	if txt == "" {
		txt = strings.TrimSpace(trimmed[n:])
	}
	return n, txt, true
}

func isMarkdownHorizontalRule(trimmed string) bool {
	if len(trimmed) < 3 {
		return false
	}
	ch := trimmed[0]
	if ch != '-' && ch != '*' && ch != '_' {
		return false
	}
	cnt := 0
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == ch {
			cnt++
		} else if trimmed[i] != ' ' {
			return false
		}
	}
	return cnt >= 3
}

func parseMarkdownTaskItem(trimmed string) (checked bool, text string, ok bool) {
	for _, pfx := range []string{"- ", "* ", "+ "} {
		if strings.HasPrefix(trimmed, pfx) {
			rest := strings.TrimSpace(trimmed[len(pfx):])
			if strings.HasPrefix(rest, "[ ] ") {
				return false, strings.TrimSpace(rest[4:]), true
			}
			if strings.HasPrefix(rest, "[x] ") || strings.HasPrefix(rest, "[X] ") {
				return true, strings.TrimSpace(rest[4:]), true
			}
		}
	}
	return false, "", false
}

func parseMarkdownListItem(trimmed string) (bullet, text string, ok bool) {
	for _, pfx := range []string{"- ", "* ", "+ "} {
		if strings.HasPrefix(trimmed, pfx) {
			return "•", strings.TrimSpace(trimmed[len(pfx):]), true
		}
	}
	dot := strings.IndexByte(trimmed, '.')
	if dot > 0 && dot <= 4 && dot+1 < len(trimmed) && trimmed[dot+1] == ' ' {
		allDigits := true
		for i := 0; i < dot; i++ {
			if trimmed[i] < '0' || trimmed[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return trimmed[:dot+1], strings.TrimSpace(trimmed[dot+2:]), true
		}
	}
	return "", "", false
}

// formatInlineMarkdownText cleans inline `**bold**`, `__bold__`, and `[label](url)` markers for readable UI text
// while keeping inline `` `code` `` visually distinct with `「...」` or monospace-friendly quotes.
func formatInlineMarkdownText(s string) string {
	out := s
	out = strings.ReplaceAll(out, "**", "")
	out = strings.ReplaceAll(out, "__", "")
	// Convert simple [text](url) -> text (url)
	for {
		lb := strings.IndexByte(out, '[')
		if lb < 0 {
			break
		}
		mid := strings.Index(out[lb:], "](")
		if mid < 0 {
			break
		}
		mid += lb
		rb := strings.IndexByte(out[mid+2:], ')')
		if rb < 0 {
			break
		}
		rb += mid + 2
		lbl := out[lb+1 : mid]
		link := out[mid+2 : rb]
		repl := lbl
		if link != "" && link != lbl {
			repl = lbl + " (" + link + ")"
		}
		out = out[:lb] + repl + out[rb+1:]
	}
	return out
}

func cleanShellCodeBlockForExecution(rawCode, langHint string, isWindowsTarget bool) string {
	normalized := strings.ReplaceAll(rawCode, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	isShellLike := false
	switch strings.ToLower(strings.TrimSpace(langHint)) {
	case "", "sh", "bash", "zsh", "shell", "console", "terminal", "ps1", "powershell", "pwsh", "cmd", "bat":
		isShellLike = true
	}

	var cleaned []string
	for _, ln := range lines {
		cur := strings.TrimRight(ln, "\r")
		if isShellLike {
			trimmedLead := strings.TrimLeft(cur, " \t")
			if strings.HasPrefix(trimmedLead, "$ ") {
				cur = strings.TrimPrefix(trimmedLead, "$ ")
			} else if strings.HasPrefix(trimmedLead, "PS ") {
				if gt := strings.Index(trimmedLead, "> "); gt > 2 && gt < 64 {
					cur = trimmedLead[gt+2:]
				}
			}
		}
		cleaned = append(cleaned, cur)
	}
	for len(cleaned) > 0 && strings.TrimSpace(cleaned[0]) == "" {
		cleaned = cleaned[1:]
	}
	for len(cleaned) > 0 && strings.TrimSpace(cleaned[len(cleaned)-1]) == "" {
		cleaned = cleaned[:len(cleaned)-1]
	}
	eol := "\n"
	if isWindowsTarget {
		eol = "\r\n"
	}
	return strings.Join(cleaned, eol)
}

// ListExecutableTerminalTabs returns all open interactive terminal/shell session tabs eligible to receive code blocks,
// placing the active terminal tab first so the user can target any open terminal in 1 click.
func (a *AppState) ListExecutableTerminalTabs() []*TabSession {
	if a == nil || a.Tabs == nil {
		return nil
	}
	all := a.Tabs.Peek()
	activeID := a.ActiveTabID.Peek()
	var first []*TabSession
	var rest []*TabSession
	for _, t := range all {
		if t == nil || t.Kind != TabKindSession {
			continue
		}
		caps := t.CapabilitiesPeek()
		if caps.IsPureVFS || caps.IsGraphicalDesk {
			continue
		}
		if t.ID == activeID {
			first = append(first, t)
		} else {
			rest = append(rest, t)
		}
	}
	return append(first, rest...)
}

// SendNoteCodeBlockToTab sends a fenced Markdown code block to the chosen terminal `tab` and executes it
// (or stages it without Enter when `execute == false`), honoring the Paste Safety Firewall.
func (a *AppState) SendNoteCodeBlockToTab(tab *TabSession, rawCode, langHint string, execute bool) bool {
	if a == nil || tab == nil || tab.Kind != TabKindSession {
		if a != nil {
			a.StatusBanner.Set("Open or select a terminal session tab first")
		}
		return false
	}
	isWin := PeekTabTargetOS(tab) == "windows" || ExtractURIScheme(tab.RawURI) == "serial"
	payload := cleanShellCodeBlockForExecution(rawCode, langHint, isWin)
	if strings.TrimSpace(payload) == "" {
		return false
	}

	// Switch focus to the chosen terminal tab if requested
	if a.ActiveTabID != nil && a.ActiveTabID.Peek() != tab.ID {
		a.ActiveTabID.Set(tab.ID)
	}

	// Only trigger Paste Guard on genuinely dangerous destructive commands (not merely multi-line code blocks,
	// since the user intentionally clicked "Send to Terminal" on this visible Markdown code block card).
	if a.Settings != nil && a.Settings.GuardDangerousPaste.Peek() {
		assess := dataprotect.AnalyzePasteSafety(payload, false, true)
		if assess.NeedsConfirm {
			if a.NotesUI != nil && a.NotesUI.Open != nil {
				a.NotesUI.Open.Set(false)
			}
			a.Settings.pasteGuardTabID = tab.ID
			a.Settings.pasteGuardAppendNL = execute
			a.Settings.PasteGuardText.Set(payload)
			a.Settings.PasteGuardHazards.Set(assess.MatchedHazards)
			a.Settings.PasteGuardLines.Set(assess.LineCount)
			a.Settings.PasteGuardMulti.Set(assess.IsMultiLine)
			a.Settings.PasteGuardOpen.Set(true)
			return false
		}
	}

	if !execute {
		caps := tab.CapabilitiesPeek()
		if tab.Term != nil && caps.AllowVT && ViewMode(tab.Mode.Peek()) == ViewModeVT {
			tab.Term.Paste(payload)
			tab.setOptimisticTyped(tab.getOptimisticTyped() + payload)
		} else {
			a.dispatchBytesWithSync(tab, []byte(payload))
		}
		a.StatusBanner.Set(a.TP("snippet.staged_no_enter_msg"))
		return true
	}

	eol := "\n"
	if isWin {
		eol = "\r\n"
	}
	for _, histLn := range strings.Split(strings.ReplaceAll(payload, "\r\n", "\n"), "\n") {
		if h := strings.TrimSpace(histLn); h != "" && !strings.HasPrefix(h, "#") {
			a.RecordCommandHistory(h)
		}
	}
	a.dispatchBytesWithSync(tab, []byte(payload+eol))
	a.StatusBanner.Set(fmt.Sprintf(a.TP("notes.sent_block_fmt"), a.CompactTabLabel(tab)))
	return true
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
	if strings.HasPrefix(cmd, "#") || strings.HasPrefix(cmd, "```") || strings.HasPrefix(cmd, "~~~") || cmd == "" {
		return false
	}
	cmd = strings.TrimPrefix(cmd, "$ ")
	if a.InterceptOrAllowPaste(tab, cmd, true) {
		return false
	}
	a.RecordCommandHistory(cmd)
	eol := "\n"
	if PeekTabTargetOS(tab) == "windows" || ExtractURIScheme(tab.RawURI) == "serial" {
		eol = "\r\n"
	}
	a.dispatchBytesWithSync(tab, []byte(cmd+eol))
	a.StatusBanner.Set("Sent note command -> " + tab.Title.Peek())
	return true
}

func renderNotesMarkdownPreviewPane(app *AppState, markdownSrc string) {
	blocks := ParseNotesMarkdown(markdownSrc)
	ui.ScrollView().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Grow(1),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Radius(4),
		s.Background(s.Palette.Background),
	).Children(func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(12, 14),
			s.Gap(8),
		).Children(func() {
			if len(blocks) == 0 {
				ui.Text(app.T("notes.empty_preview")).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
				return
			}

			for _, blkItem := range blocks {
				blk := blkItem
				switch blk.Kind {
				case NotesBlockHeading:
					fsz := float32(12.5)
					showRule := false
					switch blk.Level {
					case 1:
						fsz = 16.5
						showRule = true
					case 2:
						fsz = 14.5
						showRule = true
					case 3:
						fsz = 13
					}
					col := ui.Column().Style(s.Width(s.Fill), s.Gap(4), s.Padding(2, 0, 0, 0))
					col.Children(func() {
						ui.Text(blk.Text).Style(
							s.FontSize(fsz),
							s.FontWeight(s.Bold),
							s.TextColor(s.Palette.Text),
							s.Width(s.Fill),
						)
						if showRule {
							ui.Box().Style(s.Width(s.Fill), s.Height(1), s.Background(s.Palette.Border))
						}
					})

				case NotesBlockRule:
					ui.Box().Style(s.Width(s.Fill), s.Height(1), s.Margin(3, 0), s.Background(s.Palette.Border))

				case NotesBlockQuote:
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(6, 10),
						s.Radius(4),
						s.Background(s.Palette.Surface),
						s.BorderWidth(0, 0, 0, 3),
						s.BorderColor(s.Palette.Accent),
					).Children(func() {
						ui.Text(blk.Text).Style(
							s.FontSize(11.5),
							s.TextColor(s.Palette.TextMuted),
							s.Width(s.Fill),
						)
					})

				case NotesBlockTaskItem:
					boxMark := "[ ]"
					fgCol := s.Palette.Text
					markCol := s.Palette.TextMuted
					if blk.Checked {
						boxMark = "[✓]"
						fgCol = s.Palette.TextMuted
						markCol = s.Palette.Success
					}
					ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Start)).Children(func() {
						ui.Text(boxMark).Style(
							s.Font("monospace"),
							s.FontSize(11),
							s.FontWeight(s.Bold),
							s.TextColor(markCol),
							s.Shrink(0),
						)
						ui.Text(blk.Text).Style(s.FontSize(11.5), s.TextColor(fgCol), s.Grow(1))
					})

				case NotesBlockListItem:
					ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Start)).Children(func() {
						ui.Text(blk.Bullet).Style(
							s.Font("monospace"),
							s.FontSize(11.5),
							s.FontWeight(s.Bold),
							s.TextColor(s.Palette.Accent),
							s.Shrink(0),
						)
						ui.Text(blk.Text).Style(s.FontSize(11.5), s.TextColor(s.Palette.Text), s.Grow(1))
					})

				case NotesBlockCode:
					langTag := blk.Language
					if langTag == "" {
						langTag = "shell"
					}
					codeBody := blk.Code
					blockIdx := blk.CodeIndex

					ui.Column().Style(
						s.Width(s.Fill),
						s.Radius(5),
						s.Overflow(s.Clip),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						// Code Block Header: Language Tag on Left | Copy + "Send to Terminal ▾" Selector on Top-Right!
						ui.Row().Style(
							s.Width(s.Fill),
							s.Height(26),
							s.Padding(0, 8),
							s.Justify(s.SpaceBetween),
							s.Align(s.Center),
							s.Background(s.Palette.Background),
							s.BorderWidth(0, 0, 1, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(strings.ToUpper(langTag)).Style(
								s.Font("monospace"),
								s.FontSize(9.5),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Accent),
								s.SingleLine(true),
							)

							ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
								ui.ButtonBase().
									Label(fmt.Sprintf("Copy Code Block %d", blockIdx)).
									Tooltip(app.TP("notes.copy_code")).
									OnClick(func() {
										app.CopyTextToClipboard(codeBody)
										app.StatusBanner.Set(app.TP("notes.copy_code") + " OK")
									}).
									Style(
										s.Height(20),
										s.Padding(0, 7),
										s.Radius(3),
										s.Align(s.Center),
										s.Background(s.Palette.Surface),
										s.BorderWidth(1),
										s.BorderColor(s.Palette.Border),
										s.Hover(s.Background(s.Palette.SurfaceHover)),
										s.Cursor(s.CursorPointer),
									).
									Children(func() {
										ui.Text(app.T("notes.copy_code")).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									})

								// Top-Right "Send to Terminal" Target Terminal Selector Menu Button!
								ui.ButtonBase().
									Label(fmt.Sprintf("Send Code Block %d to Terminal", blockIdx)).
									Tooltip(app.TP("notes.send_to_term_tip")).
									PopoverMenuButton(func(m *ui.Menu) {
										terms := app.ListExecutableTerminalTabs()
										activeID := app.ActiveTabID.Peek()
										if len(terms) > 0 {
											m.Item(app.TP("notes.menu_pick_term_hdr")).Disabled(true)
											for _, termItem := range terms {
												targetTab := termItem
												lbl := app.CompactTabLabel(targetTab)
												if targetTab.ID == activeID {
													lbl = "★ " + lbl
												}
												m.Item("▶ " + lbl).OnClick(func() {
													app.SendNoteCodeBlockToTab(targetTab, codeBody, blk.Language, true)
												})
											}
											m.Separator()
											m.Item(app.TP("notes.menu_stage_active")).OnClick(func() {
												app.SendNoteCodeBlockToTab(terms[0], codeBody, blk.Language, false)
											})
										} else {
											m.Item("+ " + app.TP("notes.menu_new_local_exec")).OnClick(func() {
												if nt := app.OpenLocalShellTab("", "#22c55e"); nt != nil {
													app.SendNoteCodeBlockToTab(nt, codeBody, blk.Language, true)
												}
											})
										}
									}).
									Style(
										s.Height(20),
										s.Padding(0, 8),
										s.Gap(4),
										s.Radius(3),
										s.Align(s.Center),
										s.Background(s.Palette.SurfaceHover),
										s.BorderWidth(1),
										s.BorderColor(s.Palette.Accent),
										s.Hover(s.Background(s.Palette.Accent.Alpha(0.22))),
										s.Cursor(s.CursorPointer),
									).
									Children(func() {
										ui.Icon(IconTerminal).Style(s.Width(10), s.Height(10), s.TextColor(s.Palette.Accent))
										ui.Text(app.T("notes.send_to_term")).Style(
											s.FontSize(10),
											s.FontWeight(s.Semibold),
											s.TextColor(s.Palette.Accent),
											s.SingleLine(true),
										)
										ui.Icon(IconChevronDown).Style(s.Width(8.5), s.Height(8.5), s.TextColor(s.Palette.Accent))
									})
							})
						})

						// Code Body
						ui.Box().Style(s.Width(s.Fill), s.Padding(8, 10)).Children(func() {
							ui.Text(codeBody).Style(
								s.Font("monospace"),
								s.FontSize(11),
								s.TextColor(s.Palette.Text),
								s.Width(s.Fill),
							)
						})
					})

				default:
					ui.Text(blk.Text).Style(
						s.FontSize(11.5),
						s.TextColor(s.Palette.Text),
						s.Width(s.Fill),
					)
				}
			}
		})
	})
}

// RenderSessionNotesDialog mounts the Encrypted Host Markdown Runbook & Maintenance Notes modal.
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
		ApplyResizableStudioPanelStyle(app, panel, "notes.title", 920, 560)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				mode := st.ViewMode.Get()
				if mode != "edit" && mode != "preview" {
					mode = "split"
				}

				ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
					// Header Row: Title + Target Subtitle | [Edit | Split | Preview] Mode Switch + Window Controls
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
								ui.Icon(IconNote).Style(s.Width(14.5), s.Height(14.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
								ui.Text(app.T("notes.title")).Style(s.FontSize(14), s.FontWeight(s.Bold), s.SingleLine(true))
							})
							ui.Text(st.TargetLabel).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
						})

						ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
							GhostPillButton(app.T("notes.mode_edit"), app.TP("notes.mode_edit"), mode == "edit", func() {
								st.ViewMode.Set("edit")
							})
							GhostPillButton(app.T("notes.mode_split"), app.TP("notes.mode_split"), mode == "split", func() {
								st.ViewMode.Set("split")
							})
							GhostPillButton(app.T("notes.mode_preview"), app.TP("notes.mode_preview"), mode == "preview", func() {
								st.ViewMode.Set("preview")
							})
						})

						RenderStudioHeaderRightControls(app, "notes.title", 920, 560, app.TP("about.close"), func() {
							saveFn()
							st.Open.Set(false)
						})
					})

					// Body: Markdown Source Editor / Live Rendered Preview with Executable Code Blocks
					ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.Gap(8)).Children(func() {
						if mode == "edit" || mode == "split" {
							ui.Box().Style(
								s.Width(0),
								s.Height(s.Fill),
								s.Grow(1),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Radius(4),
								s.Background(s.Palette.Background),
							).Children(func() {
								editor.View(st.EditorState).Style(s.Width(s.Fill), s.Height(s.Fill))
							})
						}

						if mode == "preview" || mode == "split" {
							ui.Box().Style(
								s.Width(0),
								s.Height(s.Fill),
								s.Grow(1),
							).Children(func() {
								ui.Dynamic(func() {
									_ = st.EditorState.Version()
									renderNotesMarkdownPreviewPane(app, st.EditorState.Buffer.String())
								})
							})
						}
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
