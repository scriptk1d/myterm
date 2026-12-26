/**
 * @file cmd_history.go
 * @brief IDE LSP-style cursor-following terminal autocomplete engine unifying command history and folder snippets.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	terminal "myterm/pkg/vtterm"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/dataprotect"
	"myterm/pkg/vault"
)

const maxCommandHistoryEntries = 200

// LSPCompletionKind distinguishes MRU command history items from user/built-in folder snippets in the LSP popup.
type LSPCompletionKind string

const (
	LSPKindHistory LSPCompletionKind = "history"
	LSPKindSnippet LSPCompletionKind = "snippet"
)

// LSPCompletionItem represents one ranked entry in the cursor-following IDE LSP terminal popup.
type LSPCompletionItem struct {
	Kind       LSPCompletionKind
	Label      string              // Primary monospace command or "/trigger -> command"
	InsertText string              // Full command text to complete on the prompt line
	Trigger    string              // Optional snippet trigger keyword
	Detail     string              // Right-hand metadata (e.g. snippet folder/title or shortcut)
	IsTrigger  bool                // True when matched via snippet Trigger rather than literal command prefix
	Snippet    *vault.QuickCommand // Non-nil when backed by a Snippet Library entry
}

// CursorPopupAnchor holds the computed terminal-local DIP coordinates for the cursor-following LSP popup.
type CursorPopupAnchor struct {
	Left         float32
	Top          float32
	CursorX      float32
	CursorY      float32
	CellW        float32
	CellH        float32
	PaneW        float32
	PaneH        float32
	FlippedAbove bool
	Valid        bool
}

func defaultCommandHistory() []string {
	return []string{
		"ls -lah",
		"df -h",
		"free -h",
		"ip -br addr",
		"ss -tulpn",
		"ps aux | head -n 25",
		"uname -a",
		"cat /etc/os-release",
		"docker ps -a",
		"podman ps -a",
		"systemctl list-units --type=service --state=running",
		"journalctl -xe -n 50 --no-pager",
		"dmesg -T | tail -n 30",
		"top -bn1 | head -n 20",
		"netstat -rn",
		"reboot",
	}
}

func defaultPacketHistory() []string {
	return []string{
		"01 03 00 00 00 0A",
		"01 06 00 01 00 FF",
		"AA 55 01 02 03 04",
		"AT+GMR",
		"PING",
	}
}

// MakeTerminalCursorPainter returns a high-precision CursorPainter that draws Block, Hollow-Block, Bar,
// and Underline cursors identically to MyGo's native renderer while capturing sub-pixel cursor & grid DIP geometry
// so the LSP autocomplete popup follows the active cursor smoothly anywhere in the terminal!
func MakeTerminalCursorPainter(tab *TabSession) terminal.CursorPainter {
	return func(p *ui.Painter, c terminal.CursorPaint) {
		if c.Layer == terminal.CursorUnder {
			if tab != nil && c.CellSize.Width > 0 && c.CellSize.Height > 0 {
				localX := float32(12) + (c.Cell.X - c.Grid.X)
				localY := float32(8) + (c.Cell.Y - c.Grid.Y)
				paneW := c.Grid.W + 24
				paneH := c.Grid.H + 16
				tab.recordPaintedCursor(localX, localY, c.CellSize.Width, c.CellSize.Height, paneW, paneH)
			}
			if c.Shown && c.Style == terminal.CursorBlock && c.Focused {
				p.Fill(c.Rect, c.Color, 0)
			}
			return
		}

		// CursorOver layer
		if !c.Shown {
			return
		}
		if c.Style == terminal.CursorBlock {
			if c.Focused {
				c.DrawText(p, c.Rect, c.TextColor)
			} else {
				p.Border(c.Rect, c.Color, 1, 0)
			}
			return
		}
		// CursorBar or CursorUnderline
		p.Fill(c.Rect, c.Color, 0)
	}
}

// visualColumnWidth estimates terminal column count (counting CJK wide runes as 2 cells).
func visualColumnWidth(str string) int {
	cols := 0
	for _, r := range str {
		if r == '\t' {
			cols += 4
		} else if r >= 0x1100 && (unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hangul, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || (r >= 0xFF01 && r <= 0xFF60)) {
			cols += 2
		} else if r >= 0x20 {
			cols++
		}
	}
	return cols
}

// ComputeTerminalLSPPopupPlacement calculates the IDE LSP popup position anchored right at the active terminal cursor,
// flipping cleanly above the cursor row when near the bottom of the pane and clamping horizontally inside the pane.
func ComputeTerminalLSPPopupPlacement(tab *TabSession, prefix string, candidateCount int) CursorPopupAnchor {
	const (
		defaultPadX = float32(12)
		defaultPadY = float32(8)
		popupMaxW   = float32(465)
	)
	estPopupH := float32(28 + candidateCount*26 + 8)

	cellW := float32(8.4)
	cellH := float32(18.0)
	paneW := float32(760)
	paneH := float32(480)
	cursorX := defaultPadX
	cursorY := defaultPadY

	hasPainted := false
	if tab != nil {
		px, py, cw, ch, pw, ph, ok := tab.getPaintedCursor()
		if ok && cw > 0 && ch > 0 {
			hasPainted = true
			cursorX, cursorY = px, py
			cellW, cellH = cw, ch
			if pw > 120 {
				paneW = pw
			}
			if ph > 80 {
				paneH = ph
			}
		}
	}

	// Cross-check with live VT CursorRow / RowText so even before a repaint frame (or during optimistic typing),
	// the popup tracks the exact current row and column!
	if tab != nil && tab.Term != nil {
		vp := tab.Term.Viewport()
		if rh, topPad, ok := tab.Term.RowMetrics(); ok && rh > 0 {
			cellH = rh
			if !hasPainted {
				cellW = rh * 0.52
			}
			if vp.Cols > 0 {
				estW := float32(vp.Cols)*cellW + defaultPadX*2
				if !hasPainted || estW > 120 {
					paneW = max(paneW, estW)
				}
			}
			if vp.Rows > 0 {
				estH := float32(vp.Rows)*cellH + topPad*2
				if !hasPainted || estH > 80 {
					paneH = estH
				}
			}
			if absRow, alt := tab.Term.CursorRow(); !alt && vp.Rows > 0 {
				shownRow := absRow - vp.Top
				if shownRow >= 0 && shownRow < vp.Rows {
					rowY := topPad + float32(shownRow)*cellH
					samePaintedRow := hasPainted && (cursorY-rowY < cellH*0.5 && rowY-cursorY < cellH*0.5)
					cursorY = rowY
					rowText := strings.TrimRight(tab.Term.RowText(shownRow), " \t\r\n")
					rowCols := visualColumnWidth(rowText)
					// Account for prompt trailing space ("$ " / "# ") + un-echoed optimistic characters
					if extracted, hasCmd := ExtractShellPromptCommand(tab.Term.RowText(shownRow)); hasCmd {
						if opt := tab.getOptimisticTyped(); len(opt) > len(extracted) {
							rowCols += visualColumnWidth(opt[len(extracted):])
						}
					} else if isEmptyShellPromptRow(rowText) {
						if rowCols > 0 {
							rowCols++ // space after '$' or '#'
						}
						rowCols += visualColumnWidth(tab.getOptimisticTyped())
					}
					estX := defaultPadX + float32(rowCols)*cellW
					if !samePaintedRow || estX > cursorX {
						cursorX = estX
					}
				}
			}
		} else if !hasPainted {
			if absRow, alt := tab.Term.CursorRow(); !alt {
				vp := tab.Term.Viewport()
				shownRow := max(0, absRow-vp.Top)
				cursorY = defaultPadY + float32(shownRow)*cellH
				rowText := strings.TrimRight(tab.Term.RowText(shownRow), " \t\r\n")
				col := visualColumnWidth(rowText)
				if isEmptyShellPromptRow(rowText) && col > 0 {
					col += 1 + visualColumnWidth(tab.getOptimisticTyped())
				}
				cursorX = defaultPadX + float32(col)*cellW
			}
		}
	}

	// Align left edge of LSP popup with the start of the typed command token (just like VS Code / Zed LSP!)
	prefixWidthPx := float32(visualColumnWidth(prefix)) * cellW
	left := max(defaultPadX-4, cursorX-prefixWidthPx)
	maxLeft := max(8, paneW-popupMaxW-10)
	if left > maxLeft {
		left = maxLeft
	}

	// Place directly below the cursor cell; flip above the cursor cell if near the bottom of the pane!
	top := cursorY + cellH + 4
	flipped := false
	if top+estPopupH > paneH-8 && cursorY-estPopupH-4 >= 4 {
		top = cursorY - estPopupH - 4
		flipped = true
	} else if top+estPopupH > paneH-4 {
		top = max(4, paneH-estPopupH-4)
	}

	return CursorPopupAnchor{
		Left:         left,
		Top:          top,
		CursorX:      cursorX,
		CursorY:      cursorY,
		CellW:        cellW,
		CellH:        cellH,
		PaneW:        paneW,
		PaneH:        paneH,
		FlippedAbove: flipped,
		Valid:        true,
	}
}

// MatchCommandHistory filters and ranks history candidates for query (prefix matches first, then substring matches, MRU order).
func MatchCommandHistory(history []string, query string, maxResults int) []string {
	if maxResults <= 0 {
		maxResults = 8
	}
	q := strings.TrimSpace(query)
	qLower := strings.ToLower(q)

	var prefixes []string
	var contains []string
	seen := make(map[string]bool, len(history))

	for _, item := range history {
		cmd := strings.TrimSpace(item)
		if cmd == "" || seen[cmd] {
			continue
		}
		seen[cmd] = true
		if qLower == "" {
			prefixes = append(prefixes, cmd)
			if len(prefixes) >= maxResults {
				return prefixes
			}
			continue
		}
		cmdLower := strings.ToLower(cmd)
		if cmdLower == qLower {
			continue
		}
		if strings.HasPrefix(cmdLower, qLower) {
			prefixes = append(prefixes, cmd)
		} else if strings.Contains(cmdLower, qLower) {
			contains = append(contains, cmd)
		}
	}

	out := make([]string, 0, min(maxResults, len(prefixes)+len(contains)))
	for _, p := range prefixes {
		out = append(out, p)
		if len(out) >= maxResults {
			return out
		}
	}
	for _, c := range contains {
		out = append(out, c)
		if len(out) >= maxResults {
			return out
		}
	}
	return out
}

// BuildLSPCompletions merges live Command History (`HIST`) and Folder-Organized Snippets (`SNIP`)
// into a single ranked IDE LSP completion list for the user's current typed prompt prefix.
func BuildLSPCompletions(history []string, snippets []vault.QuickCommand, prefix string, maxResults int) []LSPCompletionItem {
	if maxResults <= 0 {
		maxResults = 6
	}
	q := strings.TrimSpace(prefix)
	if q == "" {
		return nil
	}
	qLower := strings.ToLower(q)
	qTrig := strings.TrimPrefix(qLower, "/")

	var exactSnips []LSPCompletionItem
	var prefixHist []LSPCompletionItem
	var fuzzyItems []LSPCompletionItem
	seenInsert := make(map[string]bool, maxResults*2)

	// 1. Match Folder Snippets by Trigger keyword (e.g. "/ports" or "ports") or single-line command prefix
	for i := range snippets {
		qc := snippets[i]
		if qc.IsHex || strings.Contains(qc.Payload, "\n") {
			continue
		}
		pay := strings.TrimSpace(qc.Payload)
		if pay == "" {
			continue
		}
		trig := strings.ToLower(strings.TrimSpace(qc.Trigger))
		biLabel := SnippetDisplayLabel(qc, "zh-CN", true)
		detail := biLabel
		if qc.Folder != "" {
			detail = SnippetDisplayFolder(qc.Folder, "zh-CN", true) + " › " + biLabel
		}
		cp := qc
		if trig != "" && (strings.HasPrefix(trig, qTrig) || strings.HasPrefix("/"+trig, qLower)) {
			key := "snip:" + trig + ":" + pay
			if !seenInsert[key] {
				seenInsert[key] = true
				exactSnips = append(exactSnips, LSPCompletionItem{
					Kind:       LSPKindSnippet,
					Label:      pay,
					InsertText: pay,
					Trigger:    qc.Trigger,
					Detail:     detail,
					IsTrigger:  !strings.HasPrefix(strings.ToLower(pay), qLower),
					Snippet:    &cp,
				})
			}
			continue
		}
		// Bilingual Slash-Query Search: typing `/zombie`, `/cert`, `/k8s`, or localized Chinese/English keywords in terminal matches across ZH & EN!
		if strings.HasPrefix(q, "/") && len(qTrig) >= 2 && SnippetMatchesBilingualQuery(qc, qTrig) {
			key := "snip:bi:" + qc.ID + ":" + pay
			if !seenInsert[key] {
				seenInsert[key] = true
				fuzzyItems = append(fuzzyItems, LSPCompletionItem{
					Kind:       LSPKindSnippet,
					Label:      pay,
					InsertText: pay,
					Trigger:    qc.Trigger,
					Detail:     detail,
					IsTrigger:  true,
					Snippet:    &cp,
				})
			}
			continue
		}
		if len(pay) > len(q) && strings.HasPrefix(strings.ToLower(pay), qLower) && !seenInsert[pay] {
			seenInsert[pay] = true
			exactSnips = append(exactSnips, LSPCompletionItem{
				Kind:       LSPKindSnippet,
				Label:      pay,
				InsertText: pay,
				Trigger:    qc.Trigger,
				Detail:     detail,
				Snippet:    &cp,
			})
		}
	}

	// 2. Match MRU Command History (prefix matches ranked above substring matches)
	for _, cmd := range MatchCommandHistory(history, q, maxResults*2) {
		if seenInsert[cmd] {
			continue
		}
		cmdLower := strings.ToLower(cmd)
		if strings.HasPrefix(cmdLower, qLower) && len(cmd) > len(q) {
			seenInsert[cmd] = true
			prefixHist = append(prefixHist, LSPCompletionItem{
				Kind:       LSPKindHistory,
				Label:      cmd,
				InsertText: cmd,
			})
		} else if len(q) >= 2 && strings.Contains(cmdLower, qLower) && cmdLower != qLower {
			seenInsert[cmd] = true
			fuzzyItems = append(fuzzyItems, LSPCompletionItem{
				Kind:       LSPKindHistory,
				Label:      cmd,
				InsertText: cmd,
				IsTrigger:  true, // Needs prefix replacement via Backspace when accepted
			})
		}
	}

	out := make([]LSPCompletionItem, 0, maxResults)
	// Lead with prefix history & trigger-matched snippets so top candidate is always immediately relevant
	for _, it := range prefixHist {
		out = append(out, it)
		if len(out) >= maxResults {
			return out
		}
	}
	for _, it := range exactSnips {
		out = append(out, it)
		if len(out) >= maxResults {
			return out
		}
	}
	for _, it := range fuzzyItems {
		out = append(out, it)
		if len(out) >= maxResults {
			return out
		}
	}
	return out
}

// RecordCommandHistory inserts a shell/line command at the front of MRU CommandHistory, deduplicating and skipping sensitive lines.
func (a *AppState) RecordCommandHistory(raw string) {
	if a.Settings != nil && !a.Settings.RecordHistory.Peek() {
		return
	}
	cmd := strings.TrimSpace(raw)
	if len(cmd) < 2 || isLikelySensitivePromptOrInput(cmd) {
		return
	}
	cur := a.CommandHistory.Peek()
	next := make([]string, 0, min(maxCommandHistoryEntries, len(cur)+1))
	next = append(next, cmd)
	for _, existing := range cur {
		if existing != cmd {
			next = append(next, existing)
			if len(next) >= maxCommandHistoryEntries {
				break
			}
		}
	}
	a.CommandHistory.Set(next)
	_ = a.SaveVault()
}

// RecordPacketHistory inserts a sanitized raw packet/hex payload at the front of MRU PacketHistory.
func (a *AppState) RecordPacketHistory(raw string) {
	if a.Settings != nil && !a.Settings.RecordHistory.Peek() {
		return
	}
	pay := strings.TrimSpace(raw)
	if pay == "" || isLikelySensitivePromptOrInput(pay) {
		return
	}
	pay = dataprotect.RedactSensitiveText(pay)
	cur := a.PacketHistory.Peek()
	next := make([]string, 0, min(maxCommandHistoryEntries, len(cur)+1))
	next = append(next, pay)
	for _, existing := range cur {
		if existing != pay {
			next = append(next, existing)
			if len(next) >= maxCommandHistoryEntries {
				break
			}
		}
	}
	a.PacketHistory.Set(next)
	_ = a.SaveVault()
}

func isLikelySensitivePromptOrInput(line string) bool {
	lower := strings.ToLower(line)
	for _, kw := range []string{
		"password:", "passphrase:", "[sudo]", "enter pin", "verification code",
		"secret_key=", "api_key=", "token=", "sshpass ", "login:", "username:",
		"password=", "pass=", "passwd=", "private_key=", "client_secret=",
		"aws_secret_access_key=", "authorization:", "bearer ", "curl -u ",
		"--password", "-p'", "mysql_pwd=", "pgpassword=", "ghp_", "github_pat_",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	for _, csKw := range []string{"AKIA", "ASIA", "-----BEGIN "} {
		if strings.Contains(line, csKw) {
			return true
		}
	}
	return false
}

func isEmptyShellPromptRow(rowLine string) bool {
	trimmed := strings.TrimSpace(rowLine)
	if trimmed == "" {
		return true
	}
	for _, suffix := range []string{"$", "#", "%", "\xe2\x9d\xaf", "\xe2\x9e\x9c", ">"} {
		if strings.HasSuffix(trimmed, suffix) && len(trimmed) <= 96 {
			return true
		}
	}
	return false
}

// ExtractShellPromptCommand extracts the user-typed command suffix from a visible VT prompt row.
func ExtractShellPromptCommand(rowLine string) (string, bool) {
	trimmedRight := strings.TrimRight(rowLine, " \t\r\n")
	if trimmedRight == "" || isLikelySensitivePromptOrInput(trimmedRight) {
		return "", false
	}

	bestIdx := -1
	bestLen := 0
	for _, marker := range []string{"$ ", "# ", "% ", "\xe2\x9d\xaf ", "\xe2\x9e\x9c ", "> "} {
		if idx := strings.LastIndex(trimmedRight, marker); idx >= 0 {
			if idx <= 110 && idx+len(marker) >= bestIdx+bestLen {
				bestIdx = idx
				bestLen = len(marker)
			}
		}
	}
	if bestIdx < 0 {
		return "", false
	}
	cmd := strings.TrimLeft(trimmedRight[bestIdx+bestLen:], " ")
	if cmd == "" {
		return "", false
	}
	return cmd, true
}

// IsLiveTypingSuggestionsEnabled reports whether real-time cursor-following LSP suggestions are enabled.
func (a *AppState) IsLiveTypingSuggestionsEnabled() bool {
	if a == nil || a.Settings == nil {
		return true
	}
	return a.Settings.LiveTypingSuggestions.Get()
}

// ToggleLiveTypingSuggestions flips real-time cursor-following LSP autocomplete on or off.
func (a *AppState) ToggleLiveTypingSuggestions() {
	if a == nil || a.Settings == nil {
		return
	}
	next := !a.Settings.LiveTypingSuggestions.Peek()
	a.Settings.LiveTypingSuggestions.Set(next)
	if !next {
		for _, t := range a.Tabs.Peek() {
			a.clearTabLSPSuggestions(t)
			t.setOptimisticTyped("")
		}
		a.StatusBanner.Set(a.TP("status.hints_off"))
	} else {
		a.StatusBanner.Set(a.TP("status.hints_on"))
		if tab := a.ActiveTab(); tab != nil {
			a.SyncTerminalPromptSuggestions(tab)
		}
	}
	_ = a.SaveVault()
}

func (a *AppState) clearTabLSPSuggestions(tab *TabSession) {
	if tab == nil {
		return
	}
	if len(tab.TermSuggestions.Peek()) > 0 {
		tab.TermSuggestions.Set(nil)
	}
	if tab.TermLSPItems != nil && len(tab.TermLSPItems.Peek()) > 0 {
		tab.TermLSPItems.Set(nil)
	}
	if tab.TermSuggestionIdx != nil && tab.TermSuggestionIdx.Peek() != 0 {
		tab.TermSuggestionIdx.Set(0)
	}
	if tab.TermPromptPrefix.Peek() != "" {
		tab.TermPromptPrefix.Set("")
	}
}

// MoveLSPSuggestionSelection moves the highlighted row up (-1) or down (+1) inside the open LSP popup.
func (a *AppState) MoveLSPSuggestionSelection(tab *TabSession, delta int) bool {
	if tab == nil || tab.TermLSPItems == nil || tab.TermSuggestionIdx == nil {
		return false
	}
	items := tab.TermLSPItems.Peek()
	if len(items) == 0 {
		return false
	}
	cur := tab.TermSuggestionIdx.Peek()
	next := (cur + delta + len(items)) % len(items)
	tab.TermSuggestionIdx.Set(next)
	return true
}

// AcceptLSPSuggestionAt completes candidate at index idx from the cursor-following LSP popup onto the active prompt.
func (a *AppState) AcceptLSPSuggestionAt(tab *TabSession, idx int) bool {
	if tab == nil {
		return false
	}
	if tab.TermLSPItems != nil {
		items := tab.TermLSPItems.Peek()
		if idx >= 0 && idx < len(items) {
			return a.ApplyLSPCompletionItem(tab, items[idx])
		}
	}
	sugs := tab.TermSuggestions.Peek()
	if idx >= 0 && idx < len(sugs) {
		a.ApplyTerminalPromptCompletion(tab, sugs[idx])
		return true
	}
	return false
}

// ApplyLSPCompletionItem injects an LSPCompletionItem (either prefix-appending or replacing a trigger/fuzzy prefix,
// and opening the Snippet Variable prompt if the snippet contains `{{var=default}}` placeholders!).
func (a *AppState) ApplyLSPCompletionItem(tab *TabSession, item LSPCompletionItem) bool {
	if tab == nil || item.InsertText == "" {
		return false
	}
	prefix := tab.TermPromptPrefix.Peek()
	if prefix == "" {
		prefix = strings.TrimSpace(tab.getOptimisticTyped())
	}

	// If snippet has {{var=default}} template placeholders, clear the typed trigger word and open Variable Prompt!
	if item.Snippet != nil && len(ExtractSnippetVariables(item.Snippet.Payload)) > 0 {
		runeCnt := utf8.RuneCountInString(prefix)
		if runeCnt > 0 {
			a.dispatchBytesWithSync(tab, []byte(strings.Repeat("\x7f", runeCnt)))
		}
		tab.setOptimisticTyped("")
		a.clearTabLSPSuggestions(tab)
		a.DispatchQuickCommandWithOptions(*item.Snippet, true)
		return true
	}

	chosen := item.InsertText
	if !item.IsTrigger && len(chosen) > len(prefix) && strings.HasPrefix(strings.ToLower(chosen), strings.ToLower(prefix)) {
		suffix := chosen[len(prefix):]
		a.dispatchBytesWithSync(tab, []byte(suffix))
	} else {
		// Replace the typed trigger / substring token cleanly with DEL (\x7f) + full InsertText!
		runeCnt := utf8.RuneCountInString(prefix)
		var wire strings.Builder
		for i := 0; i < runeCnt; i++ {
			wire.WriteByte(0x7f)
		}
		wire.WriteString(chosen)
		a.dispatchBytesWithSync(tab, []byte(wire.String()))
	}

	tab.setOptimisticTyped(chosen)
	tab.TermPromptPrefix.Set(chosen)
	if tab.TermLSPItems != nil {
		tab.TermLSPItems.Set(nil)
	}
	tab.TermSuggestions.Set(nil)
	if tab.TermSuggestionIdx != nil {
		tab.TermSuggestionIdx.Set(0)
	}
	return true
}

// OnTerminalViewObservedInput captures printable character typing events to update cursor-following LSP suggestions immediately.
func (a *AppState) OnTerminalViewObservedInput(tab *TabSession, ev ui.InputEvent) {
	if tab == nil || tab.Disconnected.Peek() {
		return
	}
	a.RecordUserActivity()

	if ev.Text != "" && ev.Mods&(ui.Ctrl|ui.Alt|ui.Super) == 0 {
		var printable strings.Builder
		for _, r := range ev.Text {
			if r >= 0x20 && !unicode.IsControl(r) {
				printable.WriteRune(r)
			}
		}
		if s := printable.String(); s != "" {
			cur := tab.getOptimisticTyped() + s
			tab.setOptimisticTyped(cur)
			if a.Settings == nil || a.Settings.LiveTypingSuggestions.Peek() {
				a.updateSuggestionsFromPrefix(tab, strings.TrimLeft(cur, " "))
			}
			a.schedulePromptSuggestionSync(tab)
		}
	}
}

func (a *AppState) onTerminalBackspaceKey(tab *TabSession) {
	cur := tab.getOptimisticTyped()
	if cur != "" {
		_, sz := utf8.DecodeLastRuneInString(cur)
		if sz > 0 {
			cur = cur[:len(cur)-sz]
			tab.setOptimisticTyped(cur)
		}
	}
	if a.Settings == nil || a.Settings.LiveTypingSuggestions.Peek() {
		trimmed := strings.TrimLeft(cur, " ")
		if trimmed == "" {
			a.clearTabLSPSuggestions(tab)
		} else {
			a.updateSuggestionsFromPrefix(tab, trimmed)
		}
	}
	a.schedulePromptSuggestionSync(tab)
}

func (a *AppState) updateSuggestionsFromPrefix(tab *TabSession, prefix string) {
	if prefix == "" || isLikelySensitivePromptOrInput(prefix) {
		a.clearTabLSPSuggestions(tab)
		return
	}

	var snips []vault.QuickCommand
	if a.QuickCommands != nil {
		rawSnips := a.QuickCommands.Peek()
		tabOS := PeekTabTargetOS(tab)
		isSerial := ExtractURIScheme(tab.RawURI) == "serial"
		filterOn := a.IsSnippetOSFilterEnabledPeek()
		snips = make([]vault.QuickCommand, 0, len(rawSnips))
		for _, qc := range rawSnips {
			if isSerial {
				if filterOn && !MatchesSnippetTargetFilter(qc, "embedded", tabOS) {
					continue
				}
				snips = append(snips, qc)
				continue
			}
			adapted, conv := AdaptQuickCommandForTargetOS(qc, tabOS)
			if filterOn && !conv && !IsSnippetCompatibleWithTargetOS(qc, tabOS) {
				continue
			}
			snips = append(snips, adapted)
		}
	}
	lspItems := BuildLSPCompletions(a.CommandHistory.Peek(), snips, prefix, 6)
	if len(lspItems) == 0 {
		a.clearTabLSPSuggestions(tab)
		return
	}

	plainStrings := make([]string, len(lspItems))
	for i, it := range lspItems {
		plainStrings[i] = it.InsertText
	}

	tab.TermPromptPrefix.Set(prefix)
	if tab.TermLSPItems != nil {
		tab.TermLSPItems.Set(lspItems)
	}
	tab.TermSuggestions.Set(plainStrings)
	if tab.TermSuggestionIdx != nil {
		if curIdx := tab.TermSuggestionIdx.Peek(); curIdx >= len(lspItems) || curIdx < 0 {
			tab.TermSuggestionIdx.Set(0)
		}
	}
	if tab.TermCursorAnchor != nil {
		tab.TermCursorAnchor.Set(ComputeTerminalLSPPopupPlacement(tab, prefix, len(lspItems)))
	}
}

// SyncTerminalPromptSuggestions reconciles the active VT cursor row & geometry with optimistic typing state.
func (a *AppState) SyncTerminalPromptSuggestions(tab *TabSession) {
	if tab == nil || tab.Term == nil || tab.Disconnected.Peek() {
		return
	}
	if a.Settings != nil && !a.Settings.LiveTypingSuggestions.Peek() {
		a.clearTabLSPSuggestions(tab)
		return
	}

	vp := tab.Term.Viewport()
	if vp.Alt || vp.Rows <= 0 {
		tab.setOptimisticTyped("")
		a.clearTabLSPSuggestions(tab)
		return
	}
	absRow, alt := tab.Term.CursorRow()
	if alt {
		tab.setOptimisticTyped("")
		a.clearTabLSPSuggestions(tab)
		return
	}
	shownRow := absRow - vp.Top
	if shownRow < 0 || shownRow >= vp.Rows {
		return
	}

	rowStr := tab.Term.RowText(shownRow)
	if isLikelySensitivePromptOrInput(rowStr) {
		tab.setOptimisticTyped("")
		a.clearTabLSPSuggestions(tab)
		return
	}

	if prefix, ok := ExtractShellPromptCommand(rowStr); ok {
		tab.setOptimisticTyped(prefix)
		a.updateSuggestionsFromPrefix(tab, prefix)
		return
	}

	if isEmptyShellPromptRow(rowStr) {
		if tab.hasRecentOptimisticInput(500 * time.Millisecond) {
			if opt := strings.TrimSpace(tab.getOptimisticTyped()); opt != "" {
				a.updateSuggestionsFromPrefix(tab, opt)
				return
			}
		}
		tab.setOptimisticTyped("")
		a.clearTabLSPSuggestions(tab)
		return
	}

	if opt := strings.TrimSpace(tab.getOptimisticTyped()); opt != "" {
		a.updateSuggestionsFromPrefix(tab, opt)
	}
}

// ApplyTerminalPromptCompletion appends or replaces chosenCmd onto the active VT prompt line.
func (a *AppState) ApplyTerminalPromptCompletion(tab *TabSession, chosenCmd string) {
	if tab == nil || chosenCmd == "" {
		return
	}
	if tab.TermLSPItems != nil {
		for _, it := range tab.TermLSPItems.Peek() {
			if it.InsertText == chosenCmd {
				a.ApplyLSPCompletionItem(tab, it)
				return
			}
		}
	}
	prefix := tab.TermPromptPrefix.Peek()
	if prefix == "" {
		prefix = strings.TrimSpace(tab.getOptimisticTyped())
	}
	if len(chosenCmd) <= len(prefix) || !strings.HasPrefix(strings.ToLower(chosenCmd), strings.ToLower(prefix)) {
		return
	}
	suffix := chosenCmd[len(prefix):]
	a.dispatchBytesWithSync(tab, []byte(suffix))
	tab.setOptimisticTyped(chosenCmd)
	a.clearTabLSPSuggestions(tab)
}

// RenderVTTerminalHistoryOverlay renders an IDE LSP-style cursor-following floating Intellisense popup
// anchored directly beneath (or flipped above) the live terminal cursor!
func RenderVTTerminalHistoryOverlay(app *AppState, tab *TabSession) {
	ui.Dynamic(func() {
		if !app.IsLiveTypingSuggestionsEnabled() || tab.Disconnected.Get() {
			return
		}
		var items []LSPCompletionItem
		if tab.TermLSPItems != nil {
			items = tab.TermLSPItems.Get()
		}
		// Fallback if test populated TermSuggestions directly
		plainSugs := tab.TermSuggestions.Get()
		if len(items) == 0 && len(plainSugs) > 0 {
			items = make([]LSPCompletionItem, len(plainSugs))
			for i, sText := range plainSugs {
				items[i] = LSPCompletionItem{
					Kind:       LSPKindHistory,
					Label:      sText,
					InsertText: sText,
				}
			}
		}
		if len(items) == 0 {
			return
		}

		prefix := tab.TermPromptPrefix.Get()
		activeIdx := 0
		if tab.TermSuggestionIdx != nil {
			activeIdx = tab.TermSuggestionIdx.Get()
			if activeIdx < 0 || activeIdx >= len(items) {
				activeIdx = 0
			}
		}
		var anchor CursorPopupAnchor
		if tab.TermCursorAnchor != nil {
			anchor = tab.TermCursorAnchor.Get()
		}
		if !anchor.Valid {
			anchor = ComputeTerminalLSPPopupPlacement(tab, prefix, len(items))
		}
		_ = app.Locale.Get()

		ui.Box().
			PassThrough(true).
			Style(s.Width(s.Fill), s.Height(s.Fill)).
			Children(func() {
				ui.Column().
					Label("LSP Completion Popup").
					PassThrough(false).
					Style(
						s.Position(s.Absolute),
						s.Left(anchor.Left),
						s.Top(anchor.Top),
						s.Width(455),
						s.MaxWidth(455),
						s.Padding(4),
						s.Gap(1),
						s.Radius(5),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 8, Blur: 22, Color: s.RGBA(0, 0, 0, 0.45)}),
					).
					Children(func() {
						// Ranked LSP Completion Rows (History + Folder Snippets)
						for i, elem := range items {
							idx := i
							cand := elem
							isSelected := idx == activeIdx

							rowBg := s.Transparent
							hoverBg := s.Palette.SurfaceHover
							leftBar := float32(0)
							if isSelected {
								rowBg = s.Palette.SurfaceHover
								leftBar = 2.5
							}

							kindTag := app.T("lsp.kind_hist")
							kindColor := s.Palette.Accent
							if cand.Kind == LSPKindSnippet {
								kindTag = app.T("lsp.kind_snip")
								kindColor = s.Palette.Success
							}

							ui.ButtonBase().
								Label(cand.InsertText).
								Tooltip(app.TP("history.click_complete") + ": " + cand.InsertText).
								OnClick(func() {
									app.ApplyLSPCompletionItem(tab, cand)
								}).
								Style(
									s.Width(s.Fill),
									s.Padding(3.5, 7),
									s.Radius(3),
									s.Background(rowBg),
									s.BorderWidth(0, 0, 0, leftBar),
									s.BorderColor(s.Palette.Accent),
									s.Hover(s.Background(hoverBg)),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
										ui.Row().Style(s.Gap(6), s.Align(s.Center), s.MinWidth(0), s.Grow(1)).Children(func() {
											// Compact LSP Kind Icon Badge (History / Snippet)
											ui.Text(kindTag).Style(
												s.Font("monospace"),
												s.FontSize(8.5),
												s.FontWeight(s.Bold),
												s.TextColor(kindColor),
												s.Shrink(0),
											)

											if cand.Trigger != "" && cand.IsTrigger {
												ui.Text("/" + cand.Trigger).Style(
													s.Font("monospace"),
													s.FontSize(10.5),
													s.FontWeight(s.Bold),
													s.TextColor(s.Palette.Success),
													s.Shrink(0),
												)
											}

											// Highlight matched typed prefix in bold Accent, remaining suffix in crisp Text
											if !cand.IsTrigger && len(prefix) > 0 && len(cand.Label) >= len(prefix) &&
												strings.HasPrefix(strings.ToLower(cand.Label), strings.ToLower(prefix)) {
												ui.Row().Style(s.Gap(0), s.Align(s.Center), s.MinWidth(0)).Children(func() {
													ui.Text(cand.Label[:len(prefix)]).Style(
														s.Font("monospace"),
														s.FontSize(11.5),
														s.FontWeight(s.Bold),
														s.TextColor(s.Palette.Accent),
														s.SingleLine(true),
														s.Shrink(0),
													)
													ui.Text(cand.Label[len(prefix):]).Style(
														s.Font("monospace"),
														s.FontSize(11.5),
														s.TextColor(s.Palette.Text),
														s.SingleLine(true),
														s.MinWidth(0),
													)
												})
											} else {
												ui.Text(cand.Label).Style(
													s.Font("monospace"),
													s.FontSize(11.5),
													s.TextColor(s.Palette.Text),
													s.SingleLine(true),
												)
											}
										})

										rightMeta := cand.Detail
										if rightMeta == "" {
											if isSelected {
												rightMeta = "Tab"
											} else {
												rightMeta = fmt.Sprintf("Ctrl+%d", idx+1)
											}
										}
										ui.Text(rightMeta).Style(
											s.Font("monospace"),
											s.FontSize(9.5),
											s.TextColor(s.Palette.TextMuted),
											s.SingleLine(true),
											s.MaxWidth(135),
											s.Shrink(0),
										)
									})
								})
						}

						// Ultra-compact IDE LSP Status Footer Row
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(2, 5, 1, 5),
							s.Justify(s.SpaceBetween),
							s.Align(s.Center),
							s.BorderWidth(1, 0, 0, 0),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(app.T("lsp.nav_hint")).Style(
								s.FontSize(9.5),
								s.TextColor(s.Palette.TextMuted),
								s.SingleLine(true),
							)
							ui.Row().Style(s.Gap(3), s.Align(s.Center)).Children(func() {
								GhostPillButton(app.T("history.turn_off"), app.TP("menu.live_typing_hints")+" (Ctrl+Shift+H)", false, func() {
									app.ToggleLiveTypingSuggestions()
								})
								GhostIconButton(IconClose, "Esc", false, func() {
									app.clearTabLSPSuggestions(tab)
								})
							})
						})
					})
			})
	})
}

// RenderHistoryAutocompleteInput builds a native MyGo ComboboxBase input with live history popup filtering,
// Up/Down arrow navigation, 1-click History dropdown button, and Enter submission.
func RenderHistoryAutocompleteInput(
	app *AppState,
	draft *ui.Signal[string],
	historySource *ui.Signal[[]string],
	placeholder string,
	label string,
	onSubmit func(),
) {
	historyIdx := -1
	safeDraft, onInlineDraft := NewSingleLineSafeProxySignal(draft)

	cb := ui.ComboboxBase(safeDraft)
	cb.Input.
		Placeholder(placeholder).
		AutoComplete(ui.AutoCompleteList).
		OnChange(onInlineDraft).
		OnSubmit(func() {
			historyIdx = -1
			if onSubmit != nil {
				onSubmit()
			}
		}).
		OnTextKey(func(tk ui.TextKey) bool {
			if cb.Open() {
				return false
			}
			hist := historySource.Peek()
			if len(hist) == 0 {
				return false
			}
			switch tk.Key {
			case ui.KeyUp:
				if historyIdx+1 < len(hist) {
					historyIdx++
					draft.Set(hist[historyIdx])
				}
				return true
			case ui.KeyDown:
				if historyIdx > 0 {
					historyIdx--
					draft.Set(hist[historyIdx])
					return true
				} else if historyIdx == 0 {
					historyIdx = -1
					draft.Set("")
					return true
				}
			}
			return false
		}).
		Label(label).
		Style(
			s.Font("monospace"),
			s.FontSize(12),
			s.Height(26),
			s.Padding(0, 8),
			s.Radius(4),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Focused(s.BorderColor(s.Palette.Accent)),
			s.Grow(1),
			s.MinWidth(0),
			s.MaxHeight(28),
			s.Overflow(s.Clip),
		)

	cb.Popup(func(panel ui.Element) {
		panel.Style(
			s.MinWidth(280),
			s.MaxWidth(560),
			s.MaxHeight(210),
			s.Padding(4),
			s.Radius(4),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
		)
		ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(200), s.PaddingRight(10)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Gap(1)).Children(func() {
				ui.For(
					func() []string {
						return MatchCommandHistory(historySource.Get(), cb.Filter(), 10)
					},
					func(cmd string) string { return cmd },
					func(cmd string) {
						cb.Item(FlattenSingleLinePreview(cmd)).
							Style(
								s.Width(s.Fill),
								s.Padding(4, 8),
								s.Radius(3),
								s.Align(s.Center),
								s.Gap(6),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Checked(s.Background(s.Palette.Accent), s.TextColor(s.Palette.AccentText)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									ui.Icon(IconHistory).Style(s.Width(11), s.Height(11), s.Shrink(0))
									ui.Text(cmd).Style(
										s.Font("monospace"),
										s.FontSize(11.5),
										s.SingleLine(true),
									)
								})
							})
					},
				)
			})
		})
	})

	ui.ButtonBase().
		Label("Command History").
		Tooltip(app.TP("history.tooltip")).
		PopoverMenuButton(func(m *ui.Menu) {
			hist := historySource.Peek()
			if len(hist) == 0 {
				m.Item(app.TP("history.empty")).Disabled(true)
				return
			}
			limit := min(15, len(hist))
			for i := 0; i < limit; i++ {
				cmd := hist[i]
				m.Item(cmd).OnClick(func() {
					draft.Set(cmd)
				})
			}
			m.Separator()
			m.Item(app.TP("history.clear")).Danger().OnClick(func() {
				historySource.Set([]string{})
				_ = app.SaveVault()
			})
		}).
		Style(
			s.Width(24),
			s.Height(24),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(4),
			s.TextColor(s.Palette.TextMuted),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Icon(IconHistory).Style(s.Width(13), s.Height(13))
		})
}
