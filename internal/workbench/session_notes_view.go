// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file session_notes_view.go
 * @brief Encrypted Markdown Notes & Runbook Studio stored inside AES-256-GCM `vault.json`, featuring:
 *        - Zero-interference editing (`NoAutoClose: true` so typing `` ` `` or ```` ``` ```` never auto-pairs)
 *        - File-browser-style All-Notes Explorer supporting both Standalone General Notes (host-independent)
 *          and All Host / Bookmark Runbook Notes with search, create, rename, delete, and `.md` import/export
 *        - Complete Markdown Basic Syntax (`markdownguide.org/basic-syntax`) + GFM Pipe Tables renderer
 *          (ATX & Setext headings, paragraphs & hard breaks, intraword-safe bold/italic/bold-italic/strikethrough,
 *          multi-backtick inline code, backslash escapes, clickable links/autolinks/reference-links, nested blockquotes,
 *          nested ordered/unordered/task lists, fenced & 4-space indented executable code blocks, horizontal rules, and aligned tables)
 *        - Top-right "Send to Terminal ▾" target-terminal selector guarded by Paste Safety Firewall.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/editor"

	"myterm/pkg/dataprotect"
	"myterm/pkg/sysfallback"
	"myterm/pkg/vault"
)

// NotesBlockKind classifies a parsed Markdown block inside Notes Studio.
type NotesBlockKind string

const (
	NotesBlockHeading   NotesBlockKind = "heading"
	NotesBlockCode      NotesBlockKind = "code"
	NotesBlockListItem  NotesBlockKind = "list"
	NotesBlockTaskItem  NotesBlockKind = "task"
	NotesBlockQuote     NotesBlockKind = "quote"
	NotesBlockRule      NotesBlockKind = "rule"
	NotesBlockTable     NotesBlockKind = "table"
	NotesBlockParagraph NotesBlockKind = "paragraph"
)

// NotesTableAlign specifies column alignment in a GFM Markdown pipe table.
type NotesTableAlign string

const (
	NotesAlignLeft   NotesTableAlign = "left"
	NotesAlignCenter NotesTableAlign = "center"
	NotesAlignRight  NotesTableAlign = "right"
)

// NotesInlineSpan represents one styled inline run inside a Markdown heading, paragraph, list item, quote, or table cell.
type NotesInlineSpan struct {
	Text      string
	Bold      bool
	Italic    bool
	Strike    bool
	Code      bool
	LinkURL   string
	LinkTitle string
	LineBreak bool
}

// NotesMarkdownBlock represents one structural Markdown block rendered in the Notes Studio preview pane.
type NotesMarkdownBlock struct {
	Kind        NotesBlockKind
	Level       int               // 1..6 for headings
	IndentLevel int               // 0..N nesting depth for lists, or 1..N depth for nested blockquotes
	Text        string            // Plain/formatted fallback text
	Spans       []NotesInlineSpan // Rich inline spans
	Bullet      string            // "•", "◦", "▪", or "1." for list items
	Checked     bool              // For task items `- [x]`
	Language    string            // Code block language (e.g. "bash", "powershell")
	Code        string            // Raw code inside fenced or indented block
	CodeIndex   int               // 1-based sequential index among code blocks
	TableHeader []string          // Raw Markdown cells for GFM table header
	TableAligns []NotesTableAlign // Per-column alignment
	TableRows   [][]string        // Raw Markdown cells per body row
	RefLinks    map[string]notesRefDef
}

type notesRefDef struct {
	url   string
	title string
}

// NotesExplorerEntry represents one selectable note in the All-Notes Explorer sidebar.
type NotesExplorerEntry struct {
	Key          string // "gen:<id>" or "host:<normURI>"
	IsStandalone bool
	StandaloneID string
	BookmarkID   string
	TargetURI    string
	Title        string
	Subtitle     string
	Folder       string
	PreviewLine  string
}

// SessionNotesUIState drives the All-Notes & Host Runbook Markdown Studio modal.
type SessionNotesUIState struct {
	Open             *ui.Signal[bool]
	ViewMode         *ui.Signal[string] // "edit", "split", or "preview"
	ExplorerOpen     *ui.Signal[bool]
	SearchQuery      *ui.Signal[string]
	ActiveNoteKind   *ui.Signal[string] // "host" or "standalone"
	StandaloneID     *ui.Signal[string]
	StandaloneTitle  *ui.Signal[string]
	StandaloneFolder *ui.Signal[string]
	BookmarkID       string
	TargetURI        string
	TargetLabel      *ui.Signal[string]
	EditorState      *editor.State
}

// NewSessionNotesUIState initializes the Markdown Notes Studio state with symbol auto-pairing disabled (`NoAutoClose: true`).
func NewSessionNotesUIState() *SessionNotesUIState {
	buf := editor.NewBuffer("")
	if lang := editor.LanguageFor("runbook.md"); lang != nil {
		buf.SetLanguage(lang)
	} else if langSh := editor.LanguageFor("runbook.sh"); langSh != nil {
		buf.SetLanguage(langSh)
	}
	return &SessionNotesUIState{
		Open:             ui.NewSignal(false),
		ViewMode:         ui.NewSignal("split"),
		ExplorerOpen:     ui.NewSignal(true),
		SearchQuery:      ui.NewSignal(""),
		ActiveNoteKind:   ui.NewSignal("host"),
		StandaloneID:     ui.NewSignal(""),
		StandaloneTitle:  ui.NewSignal(""),
		StandaloneFolder: ui.NewSignal(""),
		TargetLabel:      ui.NewSignal(""),
		EditorState: &editor.State{
			Buffer:      buf,
			LineHeight:  1.44,
			TabSize:     2,
			SoftWrap:    true,
			NoAutoClose: true,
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

// ============================================================================
// Complete Basic Markdown + GFM Pipe Table Parser
// ============================================================================

// ParseNotesMarkdown parses a Markdown document into structured blocks supporting:
// - ATX (`#`..`######`) & Setext (`===` / `---`) headings
// - Paragraphs & Hard Line Breaks (`2+` trailing spaces, trailing `\`, `<br>`)
// - CommonMark inline emphasis (`***`, `**`, `*`, intraword-safe `_`, `~~`), multi-backtick `` `code` ``,
//   backslash escapes, `[link](url "title")`, `[ref][id]`, and `<https://...>` autolinks
// - Nested blockquotes (`>`, `>>`, `>>>`)
// - Nested ordered (`1.`, `1)`) / unordered (`-`, `*`, `+`) / task (`- [ ]`, `- [x]`) lists
// - Fenced (```` ``` ```` / `~~~`) and 4-space indented code blocks
// - Horizontal rules (`---`, `***`, `___`)
// - Aligned GFM Pipe Tables (`| A | B |` + `| :--- | :---: | ---: |`).
func ParseNotesMarkdown(src string) []NotesMarkdownBlock {
	normalized := strings.ReplaceAll(src, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	if strings.TrimSpace(normalized) == "" {
		return nil
	}

	rawLines := strings.Split(normalized, "\n")
	refDefs, lineIsRefDef := extractMarkdownRefLinkDefinitions(rawLines)

	var blocks []NotesMarkdownBlock
	codeSeq := 0

	type paraEntry struct {
		text      string
		hardBreak bool
	}
	var paraEntries []paraEntry
	flushPara := func() {
		if len(paraEntries) == 0 {
			return
		}
		var sb strings.Builder
		for idx, pe := range paraEntries {
			sb.WriteString(pe.text)
			if idx+1 < len(paraEntries) {
				if pe.hardBreak {
					sb.WriteByte('\n')
				} else {
					sb.WriteByte(' ')
				}
			}
		}
		joined := sb.String()
		spans := ParseNotesInlineSpans(joined, refDefs)
		blocks = append(blocks, NotesMarkdownBlock{
			Kind:     NotesBlockParagraph,
			Text:     spansToPlainDisplayText(spans),
			Spans:    spans,
			RefLinks: refDefs,
		})
		paraEntries = nil
	}

	var quoteDepth int
	var quoteLines []string
	flushQuote := func() {
		if len(quoteLines) == 0 {
			return
		}
		joined := strings.Join(quoteLines, "\n")
		spans := ParseNotesInlineSpans(joined, refDefs)
		blocks = append(blocks, NotesMarkdownBlock{
			Kind:        NotesBlockQuote,
			IndentLevel: max(1, quoteDepth),
			Text:        spansToPlainDisplayText(spans),
			Spans:       spans,
			RefLinks:    refDefs,
		})
		quoteLines = nil
		quoteDepth = 0
	}

	for i := 0; i < len(rawLines); i++ {
		if lineIsRefDef[i] {
			flushPara()
			flushQuote()
			continue
		}
		rawLine := rawLines[i]
		trimmed := strings.TrimSpace(rawLine)

		// 1. Fenced code block (` ```lang ` or ` ~~~lang `)
		if fenceChar, fenceLen, info, ok := parseMarkdownFenceOpen(trimmed); ok {
			flushPara()
			flushQuote()
			var codeLines []string
			for i = i + 1; i < len(rawLines); i++ {
				if isMarkdownFenceClose(strings.TrimSpace(rawLines[i]), fenceChar, fenceLen) {
					break
				}
				codeLines = append(codeLines, rawLines[i])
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

		// 2. Setext Heading (`Heading\n=====` -> H1, `Heading\n-----` -> H2) when paraEntries is non-empty
		if len(paraEntries) > 0 && trimmed != "" {
			if setextLvl, ok := parseMarkdownSetextUnderline(trimmed); ok {
				var sb strings.Builder
				for idx, pe := range paraEntries {
					if idx > 0 {
						sb.WriteByte(' ')
					}
					sb.WriteString(pe.text)
				}
				paraEntries = nil
				spans := ParseNotesInlineSpans(sb.String(), refDefs)
				blocks = append(blocks, NotesMarkdownBlock{
					Kind:     NotesBlockHeading,
					Level:    setextLvl,
					Text:     spansToPlainDisplayText(spans),
					Spans:    spans,
					RefLinks: refDefs,
				})
				continue
			}
		}

		if trimmed == "" {
			flushPara()
			flushQuote()
			continue
		}

		// 3. 4-space or 1-tab Indented Code Block (only when not continuing a paragraph)
		if len(paraEntries) == 0 && len(quoteLines) == 0 && isIndentedCodeLine(rawLine) && !isIndentedListLine(rawLine) {
			var codeLines []string
			for i < len(rawLines) {
				ln := rawLines[i]
				if strings.TrimSpace(ln) == "" {
					nextCode := false
					for k := i + 1; k < len(rawLines); k++ {
						if strings.TrimSpace(rawLines[k]) == "" {
							continue
						}
						nextCode = isIndentedCodeLine(rawLines[k]) && !isIndentedListLine(rawLines[k])
						break
					}
					if !nextCode {
						i--
						break
					}
					codeLines = append(codeLines, "")
					i++
					continue
				}
				if !isIndentedCodeLine(ln) || isIndentedListLine(ln) {
					i--
					break
				}
				codeLines = append(codeLines, stripOneCodeIndent(ln))
				i++
			}
			codeSeq++
			blocks = append(blocks, NotesMarkdownBlock{
				Kind:      NotesBlockCode,
				Language:  "text",
				Code:      strings.TrimRight(strings.Join(codeLines, "\n"), "\n"),
				CodeIndex: codeSeq,
			})
			continue
		}

		// 4. GFM Pipe Table (`Header | Row` followed by `| --- | :---: | ---: |`)
		if i+1 < len(rawLines) && !lineIsRefDef[i+1] && looksLikeTablePipeRow(trimmed) {
			if aligns, ok := parseGFMTableDelimiterRow(strings.TrimSpace(rawLines[i+1])); ok {
				hdrCells := splitGFMTableCells(trimmed)
				if len(hdrCells) > 0 && len(hdrCells) == len(aligns) {
					flushPara()
					flushQuote()
					var bodyRows [][]string
					i += 2
					for ; i < len(rawLines); i++ {
						if lineIsRefDef[i] {
							i--
							break
						}
						rowTrim := strings.TrimSpace(rawLines[i])
						if rowTrim == "" || !looksLikeTablePipeRow(rowTrim) {
							i--
							break
						}
						if _, isFence, _, fOK := parseMarkdownFenceOpen(rowTrim); fOK && isFence >= 3 {
							i--
							break
						}
						cells := splitGFMTableCells(rowTrim)
						for len(cells) < len(hdrCells) {
							cells = append(cells, "")
						}
						if len(cells) > len(hdrCells) {
							cells = cells[:len(hdrCells)]
						}
						bodyRows = append(bodyRows, cells)
					}
					blocks = append(blocks, NotesMarkdownBlock{
						Kind:        NotesBlockTable,
						TableHeader: hdrCells,
						TableAligns: aligns,
						TableRows:   bodyRows,
						RefLinks:    refDefs,
					})
					continue
				}
			}
		}

		// 5. Nested Blockquote (`> ...`, `>> ...`)
		if qDepth, qBody, isQuote := parseMarkdownBlockquoteLine(trimmed); isQuote {
			flushPara()
			if len(quoteLines) > 0 && qDepth != quoteDepth {
				flushQuote()
			}
			quoteDepth = qDepth
			quoteLines = append(quoteLines, qBody)
			continue
		}
		flushQuote()

		// 6. ATX Heading (`#` .. `######`)
		if lvl, hText, ok := parseMarkdownHeading(trimmed); ok {
			flushPara()
			spans := ParseNotesInlineSpans(hText, refDefs)
			blocks = append(blocks, NotesMarkdownBlock{
				Kind:     NotesBlockHeading,
				Level:    lvl,
				Text:     spansToPlainDisplayText(spans),
				Spans:    spans,
				RefLinks: refDefs,
			})
			continue
		}

		// 7. Horizontal Rule (`---`, `***`, `___`)
		if isMarkdownHorizontalRule(trimmed) {
			flushPara()
			blocks = append(blocks, NotesMarkdownBlock{Kind: NotesBlockRule})
			continue
		}

		// 8. Nested Task item (`- [ ] `, `- [x] `) or Unordered / Ordered List (`- `, `* `, `+ `, `1. `, `1) `)
		indentLvl := computeListIndentLevel(rawLine)
		if checked, taskTxt, isTask := parseMarkdownTaskItem(trimmed); isTask {
			flushPara()
			spans := ParseNotesInlineSpans(taskTxt, refDefs)
			blocks = append(blocks, NotesMarkdownBlock{
				Kind:        NotesBlockTaskItem,
				IndentLevel: indentLvl,
				Checked:     checked,
				Text:        spansToPlainDisplayText(spans),
				Spans:       spans,
				RefLinks:    refDefs,
			})
			continue
		}
		if bullet, itemTxt, isList := parseMarkdownListItem(trimmed, indentLvl); isList {
			flushPara()
			spans := ParseNotesInlineSpans(itemTxt, refDefs)
			blocks = append(blocks, NotesMarkdownBlock{
				Kind:        NotesBlockListItem,
				IndentLevel: indentLvl,
				Bullet:      bullet,
				Text:        spansToPlainDisplayText(spans),
				Spans:       spans,
				RefLinks:    refDefs,
			})
			continue
		}

		// 9. Paragraph line with CommonMark Hard Break detection (`2+` trailing spaces or trailing `\`)
		pTxt, hasHardBreak := extractParagraphLineAndHardBreak(rawLine)
		paraEntries = append(paraEntries, paraEntry{text: pTxt, hardBreak: hasHardBreak})
	}

	flushPara()
	flushQuote()
	return blocks
}

func extractMarkdownRefLinkDefinitions(lines []string) (map[string]notesRefDef, []bool) {
	defs := make(map[string]notesRefDef)
	flags := make([]bool, len(lines))
	inFence := false
	var fenceChar byte
	var fenceLen int

	for i, raw := range lines {
		tr := strings.TrimSpace(raw)
		if !inFence {
			if fc, fl, _, ok := parseMarkdownFenceOpen(tr); ok {
				inFence = true
				fenceChar = fc
				fenceLen = fl
				continue
			}
		} else {
			if isMarkdownFenceClose(tr, fenceChar, fenceLen) {
				inFence = false
			}
			continue
		}
		if isIndentedCodeLine(raw) {
			continue
		}
		if !strings.HasPrefix(tr, "[") {
			continue
		}
		rb := strings.Index(tr, "]:")
		if rb <= 1 {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(tr[1:rb]))
		if id == "" || strings.ContainsAny(id, "[]") {
			continue
		}
		rest := strings.TrimSpace(tr[rb+2:])
		if rest == "" {
			continue
		}
		urlPart, titlePart := splitLinkDestAndTitle(rest)
		if urlPart == "" {
			continue
		}
		if _, exists := defs[id]; !exists {
			defs[id] = notesRefDef{url: urlPart, title: titlePart}
		}
		flags[i] = true
	}
	return defs, flags
}

func splitLinkDestAndTitle(rest string) (string, string) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", ""
	}
	if strings.HasPrefix(rest, "<") {
		if gt := strings.IndexByte(rest, '>'); gt > 1 {
			u := rest[1:gt]
			t := extractOptionalQuotedTitle(strings.TrimSpace(rest[gt+1:]))
			return u, t
		}
	}
	sp := strings.IndexAny(rest, " \t")
	if sp < 0 {
		return rest, ""
	}
	u := strings.TrimSpace(rest[:sp])
	t := extractOptionalQuotedTitle(strings.TrimSpace(rest[sp+1:]))
	return u, t
}

func extractOptionalQuotedTitle(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '(' && s[len(s)-1] == ')') {
			return s[1 : len(s)-1]
		}
	}
	return ""
}

func parseMarkdownSetextUnderline(trimmed string) (int, bool) {
	if len(trimmed) < 2 {
		return 0, false
	}
	ch := trimmed[0]
	if ch != '=' && ch != '-' {
		return 0, false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != ch {
			return 0, false
		}
	}
	if ch == '=' {
		return 1, true
	}
	return 2, true
}

func isIndentedCodeLine(raw string) bool {
	if strings.HasPrefix(raw, "\t") {
		return true
	}
	spaces := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == ' ' {
			spaces++
			if spaces >= 4 {
				return true
			}
		} else {
			break
		}
	}
	return false
}

func stripOneCodeIndent(raw string) string {
	if strings.HasPrefix(raw, "\t") {
		return raw[1:]
	}
	if strings.HasPrefix(raw, "    ") {
		return raw[4:]
	}
	return strings.TrimLeft(raw, " ")
}

func isIndentedListLine(raw string) bool {
	tr := strings.TrimSpace(raw)
	if _, _, ok := parseMarkdownTaskItem(tr); ok {
		return true
	}
	_, _, ok := parseMarkdownListItem(tr, 0)
	return ok
}

func computeListIndentLevel(raw string) int {
	cols := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == ' ' {
			cols++
		} else if raw[i] == '\t' {
			cols += 2
		} else {
			break
		}
	}
	return cols / 2
}

func parseMarkdownBlockquoteLine(trimmed string) (int, string, bool) {
	if !strings.HasPrefix(trimmed, ">") {
		return 0, "", false
	}
	depth := 0
	cur := trimmed
	for strings.HasPrefix(cur, ">") {
		depth++
		cur = strings.TrimSpace(cur[1:])
	}
	return depth, cur, true
}

func extractParagraphLineAndHardBreak(raw string) (string, bool) {
	trimmedRight := strings.TrimRight(raw, "\r")
	trailSpaces := 0
	for i := len(trimmedRight) - 1; i >= 0 && trimmedRight[i] == ' '; i-- {
		trailSpaces++
	}
	clean := strings.TrimSpace(trimmedRight)
	if trailSpaces >= 2 {
		return clean, true
	}
	if strings.HasSuffix(clean, `\`) && !strings.HasSuffix(clean, `\\`) {
		return strings.TrimSpace(clean[:len(clean)-1]), true
	}
	return clean, false
}

func looksLikeTablePipeRow(trimmed string) bool {
	inTicks := 0
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '\\' && i+1 < len(trimmed) {
			i++
			continue
		}
		if trimmed[i] == '`' {
			n := 1
			for i+n < len(trimmed) && trimmed[i+n] == '`' {
				n++
			}
			if inTicks == 0 {
				inTicks = n
			} else if inTicks == n {
				inTicks = 0
			}
			i += n - 1
			continue
		}
		if inTicks == 0 && trimmed[i] == '|' {
			return true
		}
	}
	return false
}

func splitGFMTableCells(trimmed string) []string {
	s := strings.TrimSpace(trimmed)
	if strings.HasPrefix(s, "|") {
		s = s[1:]
	}
	if strings.HasSuffix(s, "|") && !strings.HasSuffix(s, `\|`) {
		s = s[:len(s)-1]
	}
	var cells []string
	var cur strings.Builder
	inTicks := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' && i+1 < len(s) {
			if s[i+1] == '|' && inTicks == 0 {
				cur.WriteByte('|')
			} else {
				cur.WriteByte(ch)
				cur.WriteByte(s[i+1])
			}
			i++
			continue
		}
		if ch == '`' {
			n := 1
			for i+n < len(s) && s[i+n] == '`' {
				n++
			}
			for k := 0; k < n; k++ {
				cur.WriteByte('`')
			}
			if inTicks == 0 {
				inTicks = n
			} else if inTicks == n {
				inTicks = 0
			}
			i += n - 1
			continue
		}
		if ch == '|' && inTicks == 0 {
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	cells = append(cells, strings.TrimSpace(cur.String()))
	return cells
}

func parseGFMTableDelimiterRow(trimmed string) ([]NotesTableAlign, bool) {
	if !looksLikeTablePipeRow(trimmed) {
		return nil, false
	}
	cells := splitGFMTableCells(trimmed)
	if len(cells) == 0 {
		return nil, false
	}
	aligns := make([]NotesTableAlign, 0, len(cells))
	for _, cell := range cells {
		c := strings.TrimSpace(cell)
		if c == "" {
			return nil, false
		}
		leftColon := strings.HasPrefix(c, ":")
		rightColon := strings.HasSuffix(c, ":")
		core := strings.TrimSuffix(strings.TrimPrefix(c, ":"), ":")
		if len(core) < 3 {
			return nil, false
		}
		for i := 0; i < len(core); i++ {
			if core[i] != '-' {
				return nil, false
			}
		}
		switch {
		case leftColon && rightColon:
			aligns = append(aligns, NotesAlignCenter)
		case rightColon:
			aligns = append(aligns, NotesAlignRight)
		default:
			aligns = append(aligns, NotesAlignLeft)
		}
	}
	return aligns, true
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
	if n == 0 {
		return 0, "", false
	}
	if n == len(trimmed) {
		return n, "", true
	}
	if trimmed[n] != ' ' && trimmed[n] != '\t' {
		return 0, "", false
	}
	txt := strings.TrimSpace(trimmed[n:])
	if end := strings.TrimRight(txt, "#"); len(end) < len(txt) && (end == "" || strings.HasSuffix(end, " ") || strings.HasSuffix(end, "\t")) {
		txt = strings.TrimSpace(end)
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
		} else if trimmed[i] != ' ' && trimmed[i] != '\t' {
			return false
		}
	}
	return cnt >= 3
}

func parseMarkdownTaskItem(trimmed string) (checked bool, text string, ok bool) {
	for _, pfx := range []string{"- ", "* ", "+ "} {
		if strings.HasPrefix(trimmed, pfx) {
			rest := strings.TrimSpace(trimmed[len(pfx):])
			if strings.HasPrefix(rest, "[ ] ") || rest == "[ ]" {
				return false, strings.TrimSpace(strings.TrimPrefix(rest, "[ ]")), true
			}
			if strings.HasPrefix(rest, "[x] ") || strings.HasPrefix(rest, "[X] ") || rest == "[x]" || rest == "[X]" {
				return true, strings.TrimSpace(rest[3:]), true
			}
		}
	}
	return false, "", false
}

func parseMarkdownListItem(trimmed string, indentLvl int) (bullet, text string, ok bool) {
	ulBullet := "•"
	switch indentLvl % 3 {
	case 1:
		ulBullet = "◦"
	case 2:
		ulBullet = "▪"
	}
	for _, pfx := range []string{"- ", "* ", "+ "} {
		if strings.HasPrefix(trimmed, pfx) {
			return ulBullet, strings.TrimSpace(trimmed[len(pfx):]), true
		}
	}
	sepIdx := -1
	for i := 0; i < len(trimmed) && i <= 9; i++ {
		if trimmed[i] == '.' || trimmed[i] == ')' {
			sepIdx = i
			break
		}
		if trimmed[i] < '0' || trimmed[i] > '9' {
			break
		}
	}
	if sepIdx > 0 && sepIdx+1 < len(trimmed) && (trimmed[sepIdx+1] == ' ' || trimmed[sepIdx+1] == '\t') {
		return trimmed[:sepIdx+1], strings.TrimSpace(trimmed[sepIdx+2:]), true
	}
	return "", "", false
}

func isASCIIPunctEscapable(b byte) bool {
	return strings.ContainsRune(`\!#$%&'()*+,-./:;<=>?@[\]^_`+"`"+`{|}~"`, rune(b))
}

func isAlnumWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}

func prevRuneBefore(s string, idx int) (rune, bool) {
	if idx <= 0 {
		return 0, false
	}
	var last rune
	for _, r := range s[:idx] {
		last = r
	}
	return last, true
}

func nextRuneAt(s string, idx int) (rune, bool) {
	if idx >= len(s) {
		return 0, false
	}
	for _, r := range s[idx:] {
		return r, true
	}
	return 0, false
}

// ParseNotesInlineSpans parses CommonMark / Markdown Guide inline elements:
// backslash escapes, `<br>` hard breaks, multi-backtick `` `code` ``, `<https://...>` / `<user@host>` autolinks,
// `[text](url "title")` and `[text][ref]` links, `***bold italic***`, `**bold**`, `*italic*`,
// intraword-safe `__bold__` / `_italic_`, and `~~strikethrough~~`.
func ParseNotesInlineSpans(src string, refDefs map[string]notesRefDef) []NotesInlineSpan {
	return parseInlineSpansStyled(src, refDefs, false, false, false)
}

func parseInlineSpansStyled(src string, refDefs map[string]notesRefDef, bold, italic, strike bool) []NotesInlineSpan {
	if src == "" {
		return nil
	}
	var out []NotesInlineSpan
	var lit strings.Builder
	flushLit := func() {
		if lit.Len() == 0 {
			return
		}
		out = append(out, NotesInlineSpan{
			Text:   lit.String(),
			Bold:   bold,
			Italic: italic,
			Strike: strike,
		})
		lit.Reset()
	}

	for i := 0; i < len(src); {
		ch := src[i]

		// 1. Explicit newline or `<br>` / `<br/>` / `<br />` hard break
		if ch == '\n' {
			flushLit()
			out = append(out, NotesInlineSpan{LineBreak: true})
			i++
			continue
		}
		if ch == '<' {
			lowerRem := strings.ToLower(src[i:])
			for _, brTag := range []string{"<br>", "<br/>", "<br />"} {
				if strings.HasPrefix(lowerRem, brTag) {
					flushLit()
					out = append(out, NotesInlineSpan{LineBreak: true})
					i += len(brTag)
					goto nextChar
				}
			}
			// Autolink `<https://...>` or `<user@example.com>`
			if gt := strings.IndexByte(src[i+1:], '>'); gt > 3 && gt < 240 {
				inner := src[i+1 : i+1+gt]
				if !strings.ContainsAny(inner, " \t\n<>") {
					if strings.HasPrefix(inner, "http://") || strings.HasPrefix(inner, "https://") || strings.HasPrefix(inner, "mailto:") || strings.HasPrefix(inner, "rsync://") || strings.HasPrefix(inner, "ssh://") {
						flushLit()
						disp := strings.TrimPrefix(inner, "mailto:")
						out = append(out, NotesInlineSpan{
							Text:    disp,
							Bold:    bold,
							Italic:  italic,
							Strike:  strike,
							LinkURL: inner,
						})
						i += gt + 2
						continue
					}
					if at := strings.IndexByte(inner, '@'); at > 0 && strings.Contains(inner[at+1:], ".") {
						flushLit()
						out = append(out, NotesInlineSpan{
							Text:    inner,
							Bold:    bold,
							Italic:  italic,
							Strike:  strike,
							LinkURL: "mailto:" + inner,
						})
						i += gt + 2
						continue
					}
				}
			}
		}

		// 2. Backslash escape (`\*`, `` \` ``, `\|`, `\\`, etc.)
		if ch == '\\' && i+1 < len(src) && isASCIIPunctEscapable(src[i+1]) {
			lit.WriteByte(src[i+1])
			i += 2
			continue
		}

		// 3. Multi-backtick inline code span (`` `code` ``, ``` ``code ` here`` ```)
		if ch == '`' {
			ticks := 1
			for i+ticks < len(src) && src[i+ticks] == '`' {
				ticks++
			}
			closePos := findMatchingBacktickRun(src, i+ticks, ticks)
			if closePos >= 0 {
				flushLit()
				codeContent := src[i+ticks : closePos]
				if len(codeContent) >= 2 && codeContent[0] == ' ' && codeContent[len(codeContent)-1] == ' ' && strings.TrimSpace(codeContent) != "" {
					codeContent = codeContent[1 : len(codeContent)-1]
				}
				out = append(out, NotesInlineSpan{
					Text: codeContent,
					Code: true,
				})
				i = closePos + ticks
				continue
			}
			for k := 0; k < ticks; k++ {
				lit.WriteByte('`')
			}
			i += ticks
			continue
		}

		// 4. Inline link `[label](url "title")` or Reference link `[label][id]` / `[label]`
		if ch == '[' {
			if lblEnd := findClosingBracket(src, i+1); lblEnd > i {
				labelRaw := src[i+1 : lblEnd]
				if lblEnd+1 < len(src) && src[lblEnd+1] == '(' {
					if parenEnd := findClosingLinkParen(src, lblEnd+2); parenEnd >= lblEnd+2 {
						dest, title := splitLinkDestAndTitle(src[lblEnd+2 : parenEnd])
						flushLit()
						childSpans := parseInlineSpansStyled(labelRaw, refDefs, bold, italic, strike)
						if len(childSpans) == 0 {
							childSpans = []NotesInlineSpan{{Text: dest, Bold: bold, Italic: italic, Strike: strike}}
						}
						for idx := range childSpans {
							childSpans[idx].LinkURL = dest
							childSpans[idx].LinkTitle = title
						}
						out = append(out, childSpans...)
						i = parenEnd + 1
						continue
					}
				}
				if lblEnd+1 < len(src) && src[lblEnd+1] == '[' && len(refDefs) > 0 {
					if refEnd := findClosingBracket(src, lblEnd+2); refEnd >= lblEnd+2 {
						refKey := strings.ToLower(strings.TrimSpace(src[lblEnd+2 : refEnd]))
						if refKey == "" {
							refKey = strings.ToLower(strings.TrimSpace(labelRaw))
						}
						if def, ok := refDefs[refKey]; ok {
							flushLit()
							childSpans := parseInlineSpansStyled(labelRaw, refDefs, bold, italic, strike)
							for idx := range childSpans {
								childSpans[idx].LinkURL = def.url
								childSpans[idx].LinkTitle = def.title
							}
							out = append(out, childSpans...)
							i = refEnd + 1
							continue
						}
					}
				}
				if len(refDefs) > 0 {
					if def, ok := refDefs[strings.ToLower(strings.TrimSpace(labelRaw))]; ok {
						flushLit()
						childSpans := parseInlineSpansStyled(labelRaw, refDefs, bold, italic, strike)
						for idx := range childSpans {
							childSpans[idx].LinkURL = def.url
							childSpans[idx].LinkTitle = def.title
						}
						out = append(out, childSpans...)
						i = lblEnd + 1
						continue
					}
				}
			}
		}

		// 5. Strikethrough `~~text~~`
		if ch == '~' && i+1 < len(src) && src[i+1] == '~' {
			if closeIdx := findEmphasisClose(src, i+2, "~~", false); closeIdx > i+2 {
				flushLit()
				out = append(out, parseInlineSpansStyled(src[i+2:closeIdx], refDefs, bold, italic, true)...)
				i = closeIdx + 2
				continue
			}
		}

		// 6. Emphasis (`***`, `**`, `*`, `___`, `__`, `_` with intraword underscore guard)
		if ch == '*' || ch == '_' {
			isUnderscore := ch == '_'
			canOpen := true
			if isUnderscore {
				if prevR, hasPrev := prevRuneBefore(src, i); hasPrev && isAlnumWordRune(prevR) {
					canOpen = false
				}
			}
			if canOpen {
				runLen := 1
				for i+runLen < len(src) && src[i+runLen] == ch && runLen < 3 {
					runLen++
				}
				for tryLen := runLen; tryLen >= 1; tryLen-- {
					if nextR, ok := nextRuneAt(src, i+tryLen); !ok || unicode.IsSpace(nextR) {
						continue
					}
					delim := strings.Repeat(string(ch), tryLen)
					if closeIdx := findEmphasisClose(src, i+tryLen, delim, isUnderscore); closeIdx > i+tryLen {
						flushLit()
						nextBold := bold || tryLen >= 2
						nextItal := italic || tryLen == 1 || tryLen == 3
						out = append(out, parseInlineSpansStyled(src[i+tryLen:closeIdx], refDefs, nextBold, nextItal, strike)...)
						i = closeIdx + tryLen
						goto nextChar
					}
				}
			}
		}

		lit.WriteByte(ch)
		i++
	nextChar:
	}

	flushLit()
	return out
}

func findMatchingBacktickRun(s string, start, count int) int {
	for i := start; i < len(s); {
		if s[i] != '`' {
			i++
			continue
		}
		n := 1
		for i+n < len(s) && s[i+n] == '`' {
			n++
		}
		if n == count {
			return i
		}
		i += n
	}
	return -1
}

func findClosingBracket(s string, start int) int {
	depth := 1
	inTicks := 0
	for i := start; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '`' {
			n := 1
			for i+n < len(s) && s[i+n] == '`' {
				n++
			}
			if inTicks == 0 {
				inTicks = n
			} else if inTicks == n {
				inTicks = 0
			}
			i += n - 1
			continue
		}
		if inTicks > 0 {
			continue
		}
		if s[i] == '[' {
			depth++
		} else if s[i] == ']' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findClosingLinkParen(s string, start int) int {
	depth := 1
	inQuote := byte(0)
	for i := start; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if inQuote != 0 {
			if s[i] == inQuote {
				inQuote = 0
			}
			continue
		}
		if s[i] == '"' || s[i] == '\'' {
			inQuote = s[i]
			continue
		}
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func findEmphasisClose(s string, start int, delim string, checkUnderscoreBoundary bool) int {
	dLen := len(delim)
	ch := delim[0]
	inTicks := 0
	for i := start; i+dLen <= len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '`' {
			n := 1
			for i+n < len(s) && s[i+n] == '`' {
				n++
			}
			if inTicks == 0 {
				inTicks = n
			} else if inTicks == n {
				inTicks = 0
			}
			i += n - 1
			continue
		}
		if inTicks > 0 || s[i] != ch {
			continue
		}
		if s[i:i+dLen] != delim {
			continue
		}
		if prevR, ok := prevRuneBefore(s, i); !ok || unicode.IsSpace(prevR) {
			continue
		}
		if checkUnderscoreBoundary {
			if nextR, hasNext := nextRuneAt(s, i+dLen); hasNext && isAlnumWordRune(nextR) {
				continue
			}
		}
		return i
	}
	return -1
}

func spansToPlainDisplayText(spans []NotesInlineSpan) string {
	var b strings.Builder
	for _, sp := range spans {
		if sp.LineBreak {
			b.WriteByte('\n')
			continue
		}
		b.WriteString(sp.Text)
	}
	return b.String()
}

func formatInlineMarkdownText(s string) string {
	return spansToPlainDisplayText(ParseNotesInlineSpans(s, nil))
}

// ============================================================================
// Terminal Code Block Execution Helpers
// ============================================================================

func cleanShellCodeBlockForExecution(rawCode, langHint string, isWindowsTarget bool) string {
	normalized := strings.ReplaceAll(rawCode, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	isShellLike := false
	switch strings.ToLower(strings.TrimSpace(langHint)) {
	case "", "sh", "bash", "zsh", "shell", "console", "terminal", "ps1", "powershell", "pwsh", "cmd", "bat", "text":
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

// SendNoteCodeBlockToTab sends a Markdown code block to the chosen terminal `tab` and executes it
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

	if a.ActiveTabID != nil && a.ActiveTabID.Peek() != tab.ID {
		a.ActiveTabID.Set(tab.ID)
	}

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
		a.FocusTabTerminal(tab)
		return true
	}

	eol := "\n"
	if isWin {
		eol = "\r"
	}
	for _, histLn := range strings.Split(strings.ReplaceAll(payload, "\r\n", "\n"), "\n") {
		if h := strings.TrimSpace(histLn); h != "" && !strings.HasPrefix(h, "#") {
			a.RecordCommandHistory(h)
		}
	}
	a.DispatchShellCommandExecute(tab, payload, eol, isWin)
	a.FocusTabTerminal(tab)
	a.StatusBanner.Set(fmt.Sprintf(a.TP("notes.sent_block_fmt"), a.CompactTabLabel(tab)))
	return true
}

// ============================================================================
// Standalone General Notes & Host Notes Vault Operations
// ============================================================================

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

// SaveStandaloneNote creates or updates a general host-independent Markdown note inside `vault.json`.
func (a *AppState) SaveStandaloneNote(id, title, folder, content string) vault.StoredStandaloneNote {
	if a == nil {
		return vault.StoredStandaloneNote{}
	}
	if a.StandaloneNotes == nil {
		a.StandaloneNotes = ui.NewSignalFunc([]vault.StoredStandaloneNote{}, nil)
	}
	id = strings.TrimSpace(id)
	if id == "" {
		id = fmt.Sprintf("note-%d", time.Now().UnixNano())
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = deriveNoteTitleFromContent(content, a.TP("notes.untitled"))
	}
	note := vault.StoredStandaloneNote{
		ID:        id,
		Title:     title,
		Folder:    NormalizeFolderPath(folder),
		Content:   strings.TrimRight(content, "\r\n "),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	cur := a.StandaloneNotes.Peek()
	next := make([]vault.StoredStandaloneNote, 0, len(cur)+1)
	found := false
	for _, existing := range cur {
		if existing.ID == id {
			next = append(next, note)
			found = true
		} else {
			next = append(next, existing)
		}
	}
	if !found {
		next = append([]vault.StoredStandaloneNote{note}, next...)
	}
	a.StandaloneNotes.Set(next)
	_ = a.SaveVault()
	return note
}

// DeleteStandaloneNote removes a standalone general note by ID and persists `vault.json`.
func (a *AppState) DeleteStandaloneNote(id string) bool {
	if a == nil || a.StandaloneNotes == nil || strings.TrimSpace(id) == "" {
		return false
	}
	cur := a.StandaloneNotes.Peek()
	next := make([]vault.StoredStandaloneNote, 0, len(cur))
	removed := false
	for _, existing := range cur {
		if existing.ID == id {
			removed = true
			continue
		}
		next = append(next, existing)
	}
	if removed {
		a.StandaloneNotes.Set(next)
		_ = a.SaveVault()
	}
	return removed
}

func deriveNoteTitleFromContent(content, fallback string) string {
	for _, ln := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		tr := strings.TrimSpace(ln)
		if tr == "" {
			continue
		}
		if _, hTxt, ok := parseMarkdownHeading(tr); ok && hTxt != "" {
			return hTxt
		}
		if len(tr) > 42 {
			return tr[:42] + "…"
		}
		return tr
	}
	return fallback
}

func firstNonEmptyPreviewLine(content string) string {
	for _, ln := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		tr := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(ln), "#>-*+ "))
		if tr != "" && !strings.HasPrefix(tr, "```") && !strings.HasPrefix(tr, "~~~") {
			if len(tr) > 54 {
				return tr[:54] + "…"
			}
			return tr
		}
	}
	return ""
}

func (a *AppState) persistActiveNoteBufferIfDirty() {
	if a == nil || a.NotesUI == nil || a.NotesUI.EditorState == nil {
		return
	}
	st := a.NotesUI
	txt := st.EditorState.Buffer.String()
	if st.ActiveNoteKind.Peek() == "standalone" {
		id := strings.TrimSpace(st.StandaloneID.Peek())
		if id != "" || strings.TrimSpace(txt) != "" {
			saved := a.SaveStandaloneNote(id, st.StandaloneTitle.Peek(), st.StandaloneFolder.Peek(), txt)
			st.StandaloneID.Set(saved.ID)
			st.StandaloneTitle.Set(saved.Title)
			st.TargetLabel.Set(saved.Title)
		}
	} else if st.TargetURI != "" || st.BookmarkID != "" {
		if st.EditorState.Buffer.Modified() {
			a.SaveNotesForTarget(st.BookmarkID, st.TargetURI, txt)
		}
	}
	st.EditorState.Buffer.MarkSaved()
}

// CreateAndSelectStandaloneNote creates a new general Markdown note (independent of any host) and focuses it in Notes Studio.
func (a *AppState) CreateAndSelectStandaloneNote(title, initialContent string) vault.StoredStandaloneNote {
	if a == nil || a.NotesUI == nil {
		return vault.StoredStandaloneNote{}
	}
	if a.NotesUI.Open.Peek() {
		a.persistActiveNoteBufferIfDirty()
	}
	if strings.TrimSpace(title) == "" {
		title = a.TP("notes.untitled")
	}
	note := a.SaveStandaloneNote("", title, "", initialContent)
	a.SelectStandaloneNoteInStudio(note.ID)
	a.NotesUI.Open.Set(true)
	return note
}

// SelectStandaloneNoteInStudio switches the Notes Studio editor/preview to the standalone note `id`.
func (a *AppState) SelectStandaloneNoteInStudio(id string) bool {
	if a == nil || a.NotesUI == nil || a.StandaloneNotes == nil {
		return false
	}
	for _, item := range a.StandaloneNotes.Peek() {
		if item.ID == id {
			st := a.NotesUI
			st.ActiveNoteKind.Set("standalone")
			st.StandaloneID.Set(item.ID)
			st.StandaloneTitle.Set(item.Title)
			st.StandaloneFolder.Set(item.Folder)
			st.BookmarkID = ""
			st.TargetURI = ""
			st.TargetLabel.Set(item.Title)
			st.EditorState.NoAutoClose = true
			st.EditorState.Placeholder = a.TP("notes.placeholder")
			st.EditorState.Buffer.Reset(item.Content)
			st.EditorState.Buffer.MarkSaved()
			return true
		}
	}
	return false
}

// OpenStandaloneNotesStudio opens the All-Notes Markdown Studio directly in General Notes mode (creating an initial note if empty).
func (a *AppState) OpenStandaloneNotesStudio() {
	if a == nil || a.NotesUI == nil {
		return
	}
	a.NotesUI.ExplorerOpen.Set(true)
	if a.StandaloneNotes != nil && len(a.StandaloneNotes.Peek()) > 0 {
		first := a.StandaloneNotes.Peek()[0]
		a.SelectStandaloneNoteInStudio(first.ID)
		a.NotesUI.Open.Set(true)
		return
	}
	a.CreateAndSelectStandaloneNote(a.TP("notes.untitled"), "")
}

// OpenSessionNotesForBookmark opens the Runbook Notes dialog bound to bm.
func (a *AppState) OpenSessionNotesForBookmark(bm Bookmark) {
	if a == nil || a.NotesUI == nil {
		return
	}
	txt := a.LookupNotesForTarget(bm.ID, bm.URI)
	a.NotesUI.ActiveNoteKind.Set("host")
	a.NotesUI.StandaloneID.Set("")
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
	a.NotesUI.EditorState.NoAutoClose = true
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
	a.NotesUI.ActiveNoteKind.Set("host")
	a.NotesUI.StandaloneID.Set("")
	a.NotesUI.BookmarkID = ""
	a.NotesUI.TargetURI = rawURI
	a.NotesUI.TargetLabel.Set(label)
	a.NotesUI.EditorState.NoAutoClose = true
	a.NotesUI.EditorState.Placeholder = a.TP("notes.placeholder")
	a.NotesUI.EditorState.Buffer.Reset(txt)
	a.NotesUI.EditorState.Buffer.MarkSaved()
	a.NotesUI.Open.Set(true)
}

// CollectAllNotesExplorerEntries builds the unified file-browser list of all General Standalone Notes and all Host/Bookmark Notes.
func (a *AppState) CollectAllNotesExplorerEntries(query string) (generalNotes, hostNotes []NotesExplorerEntry) {
	if a == nil {
		return nil, nil
	}
	q := strings.ToLower(strings.TrimSpace(query))
	matches := func(title, sub, folder, body string) bool {
		if q == "" {
			return true
		}
		hay := strings.ToLower(title + "\n" + sub + "\n" + folder + "\n" + body)
		return strings.Contains(hay, q)
	}

	if a.StandaloneNotes != nil {
		for _, sn := range a.StandaloneNotes.Get() {
			if !matches(sn.Title, sn.UpdatedAt, sn.Folder, sn.Content) {
				continue
			}
			sub := sn.Folder
			if sub == "" {
				sub = "Markdown"
			}
			generalNotes = append(generalNotes, NotesExplorerEntry{
				Key:          "gen:" + sn.ID,
				IsStandalone: true,
				StandaloneID: sn.ID,
				Title:        sn.Title,
				Subtitle:     sub,
				Folder:       sn.Folder,
				PreviewLine:  firstNonEmptyPreviewLine(sn.Content),
			})
		}
	}

	seenHostKeys := make(map[string]bool)
	if a.NotesUI != nil && a.NotesUI.ActiveNoteKind.Get() == "host" && a.NotesUI.TargetURI != "" {
		nk := normalizeTargetNoteKey(a.NotesUI.TargetURI)
		txt := a.LookupNotesForTarget(a.NotesUI.BookmarkID, a.NotesUI.TargetURI)
		lbl := strings.TrimSpace(a.NotesUI.TargetLabel.Get())
		if lbl == "" {
			lbl = CompactEndpoint(nk)
		}
		if matches(lbl, nk, "", txt) {
			seenHostKeys[nk] = true
			hostNotes = append(hostNotes, NotesExplorerEntry{
				Key:         "host:" + nk,
				BookmarkID:  a.NotesUI.BookmarkID,
				TargetURI:   a.NotesUI.TargetURI,
				Title:       lbl,
				Subtitle:    CompactEndpoint(nk),
				PreviewLine: firstNonEmptyPreviewLine(txt),
			})
		}
	}

	var targetMap map[string]string
	if a.TargetNotes != nil {
		targetMap = a.TargetNotes.Get()
	}
	if a.Bookmarks != nil {
		for _, bm := range a.Bookmarks.Get() {
			nk := normalizeTargetNoteKey(bm.URI)
			if seenHostKeys[nk] {
				continue
			}
			txt := bm.Notes
			if strings.TrimSpace(txt) == "" && targetMap != nil {
				txt = targetMap[nk]
			}
			ep := CompactEndpoint(bm.URI)
			lbl := strings.TrimSpace(bm.Name)
			if lbl == "" || strings.Contains(lbl, "://") {
				lbl = ep
			}
			if strings.TrimSpace(txt) == "" && q == "" {
				continue
			}
			if !matches(lbl, ep, bm.Folder, txt) {
				continue
			}
			seenHostKeys[nk] = true
			hostNotes = append(hostNotes, NotesExplorerEntry{
				Key:         "host:" + nk,
				BookmarkID:  bm.ID,
				TargetURI:   bm.URI,
				Title:       lbl,
				Subtitle:    ep,
				Folder:      bm.Folder,
				PreviewLine: firstNonEmptyPreviewLine(txt),
			})
		}
	}
	if len(targetMap) > 0 {
		extraKeys := make([]string, 0, len(targetMap))
		for k, v := range targetMap {
			if !seenHostKeys[k] && strings.TrimSpace(v) != "" {
				extraKeys = append(extraKeys, k)
			}
		}
		sort.Strings(extraKeys)
		for _, k := range extraKeys {
			txt := targetMap[k]
			ep := CompactEndpoint(k)
			if ep == "" {
				ep = k
			}
			if !matches(ep, k, "", txt) {
				continue
			}
			seenHostKeys[k] = true
			hostNotes = append(hostNotes, NotesExplorerEntry{
				Key:         "host:" + k,
				TargetURI:   k,
				Title:       ep,
				Subtitle:    k,
				PreviewLine: firstNonEmptyPreviewLine(txt),
			})
		}
	}
	return generalNotes, hostNotes
}

// SendCurrentNoteLineToActiveTerminal extracts either the active selection or the caret's line from the
// Notes editor, strips optional leading `$ ` shell prompt markers, and dispatches it to the active terminal!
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
	isWin := PeekTabTargetOS(tab) == "windows"
	eol := "\n"
	if ExtractURIScheme(tab.RawURI) == "serial" {
		eol = "\r\n"
	} else if isWin {
		eol = "\r"
	}
	a.DispatchShellCommandExecute(tab, cmd, eol, isWin)
	a.FocusTabTerminal(tab)
	a.StatusBanner.Set("Sent note command -> " + tab.Title.Peek())
	return true
}

// ============================================================================
// Rich Markdown Preview Renderer (Headings, Inline Spans, Links, Lists, Tables, Code)
// ============================================================================

func renderRichInlineSpansView(app *AppState, spans []NotesInlineSpan, baseSize float32, baseColor s.Color, forceBold bool, textAlign NotesTableAlign) {
	if len(spans) == 0 {
		return
	}
	if len(spans) == 1 && !spans[0].Code && spans[0].LinkURL == "" && !spans[0].LineBreak {
		sp := spans[0]
		attrs := []s.Attr{
			s.FontSize(baseSize),
			s.TextColor(baseColor),
			s.Width(s.Fill),
		}
		if forceBold || sp.Bold {
			attrs = append(attrs, s.FontWeight(s.Bold))
		}
		if sp.Italic {
			attrs = append(attrs, s.Italic(true))
		}
		if sp.Strike {
			attrs = append(attrs, s.Strikethrough(true))
		}
		switch textAlign {
		case NotesAlignCenter:
			attrs = append(attrs, s.TextAlign(s.Center))
		case NotesAlignRight:
			attrs = append(attrs, s.TextAlign(s.End))
		}
		ui.Text(sp.Text).Style(attrs...)
		return
	}

	var lines [][]NotesInlineSpan
	var cur []NotesInlineSpan
	for _, sp := range spans {
		if sp.LineBreak {
			lines = append(lines, cur)
			cur = nil
			continue
		}
		cur = append(cur, sp)
	}
	if len(cur) > 0 || len(lines) == 0 {
		lines = append(lines, cur)
	}

	justify := s.Start
	switch textAlign {
	case NotesAlignCenter:
		justify = s.Center
	case NotesAlignRight:
		justify = s.End
	}

	ui.Column().Style(s.Width(s.Fill), s.Gap(3)).Children(func() {
		for _, lnSpans := range lines {
			if len(lnSpans) == 0 {
				ui.Box().Style(s.Height(baseSize * 0.6))
				continue
			}
			ui.Row().Style(s.Width(s.Fill), s.Wrap(true), s.Align(s.Center), s.Justify(justify), s.Gap(0)).Children(func() {
				for _, spItem := range lnSpans {
					sp := spItem
					if sp.Code {
						ui.Box().Style(
							s.Padding(1, 5),
							s.Margin(0, 2),
							s.Radius(3),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(sp.Text).Style(
								s.Font("monospace"),
								s.FontSize(max(10, baseSize-0.5)),
								s.TextColor(s.Palette.Accent),
							)
						})
						continue
					}

					fg := baseColor
					if sp.LinkURL != "" {
						fg = s.Palette.Accent
					}
					tAttrs := []s.Attr{
						s.FontSize(baseSize),
						s.TextColor(fg),
					}
					if forceBold || sp.Bold {
						tAttrs = append(tAttrs, s.FontWeight(s.Bold))
					}
					if sp.Italic {
						tAttrs = append(tAttrs, s.Italic(true))
					}
					if sp.Strike {
						tAttrs = append(tAttrs, s.Strikethrough(true))
					}
					if sp.LinkURL != "" {
						tAttrs = append(tAttrs, s.Underline(true))
						targetURL := sp.LinkURL
						tip := fmt.Sprintf(app.TP("notes.open_link_tip"), targetURL)
						if sp.LinkTitle != "" {
							tip = sp.LinkTitle + " (" + targetURL + ")"
						}
						ui.ButtonBase().
							Label(sp.Text).
							Tooltip(tip).
							OnClick(func() {
								app.CopyTextToClipboard(targetURL)
								if strings.HasPrefix(targetURL, "http://") || strings.HasPrefix(targetURL, "https://") {
									_ = sysfallback.OpenHostURLOrFile(targetURL)
								}
								app.StatusBanner.Set("Link: " + targetURL)
							}).
							Style(s.Padding(0, 1), s.Cursor(s.CursorPointer)).
							Children(func() {
								ui.Text(sp.Text).Style(tAttrs...)
							})
						continue
					}

					ui.Text(sp.Text).Style(tAttrs...)
				}
			})
		}
	})
}

func renderGFMTableBlock(app *AppState, blk NotesMarkdownBlock) {
	numCols := len(blk.TableHeader)
	if numCols == 0 {
		return
	}
	cellJustify := func(col int) s.Alignment {
		if col < len(blk.TableAligns) {
			switch blk.TableAligns[col] {
			case NotesAlignCenter:
				return s.Center
			case NotesAlignRight:
				return s.End
			}
		}
		return s.Start
	}
	colAlignOf := func(col int) NotesTableAlign {
		if col < len(blk.TableAligns) {
			return blk.TableAligns[col]
		}
		return NotesAlignLeft
	}

	ui.Column().Style(
		s.Width(s.Fill),
		s.Radius(5),
		s.Overflow(s.Clip),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Background(s.Palette.Background),
	).Children(func() {
		ui.Row().Style(
			s.Width(s.Fill),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.BorderStrong),
		).Children(func() {
			for cIdx, hCell := range blk.TableHeader {
				rightBorder := float32(1)
				if cIdx == numCols-1 {
					rightBorder = 0
				}
				spans := ParseNotesInlineSpans(hCell, blk.RefLinks)
				if len(spans) == 0 {
					spans = []NotesInlineSpan{{Text: hCell}}
				}
				ui.Row().Style(
					s.Grow(1),
					s.Basis(0),
					s.MinWidth(60),
					s.Padding(6, 9),
					s.Align(s.Center),
					s.Justify(cellJustify(cIdx)),
					s.BorderWidth(0, rightBorder, 0, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					renderRichInlineSpansView(app, spans, 11, s.Palette.Text, true, colAlignOf(cIdx))
				})
			}
		})

		for rIdx, rowCells := range blk.TableRows {
			rowBg := s.Palette.Background
			if rIdx%2 == 1 {
				rowBg = s.Palette.Surface.Alpha(0.45)
			}
			bottomBorder := float32(1)
			if rIdx == len(blk.TableRows)-1 {
				bottomBorder = 0
			}
			ui.Row().Style(
				s.Width(s.Fill),
				s.Background(rowBg),
				s.BorderWidth(0, 0, bottomBorder, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				for cIdx := 0; cIdx < numCols; cIdx++ {
					val := ""
					if cIdx < len(rowCells) {
						val = rowCells[cIdx]
					}
					rightBorder := float32(1)
					if cIdx == numCols-1 {
						rightBorder = 0
					}
					spans := ParseNotesInlineSpans(val, blk.RefLinks)
					ui.Row().Style(
						s.Grow(1),
						s.Basis(0),
						s.MinWidth(60),
						s.Padding(5, 9),
						s.Align(s.Center),
						s.Justify(cellJustify(cIdx)),
						s.BorderWidth(0, rightBorder, 0, 0),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						renderRichInlineSpansView(app, spans, 11, s.Palette.Text, false, colAlignOf(cIdx))
					})
				}
			})
		}
	})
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
					fsz := float32(12)
					showRule := false
					switch blk.Level {
					case 1:
						fsz = 17
						showRule = true
					case 2:
						fsz = 14.5
						showRule = true
					case 3:
						fsz = 13.2
					case 4:
						fsz = 12.3
					case 5:
						fsz = 11.6
					default:
						fsz = 11.2
					}
					ui.Column().Style(s.Width(s.Fill), s.Gap(4), s.Padding(2, 0, 0, 0)).Children(func() {
						spans := blk.Spans
						if len(spans) == 0 {
							spans = []NotesInlineSpan{{Text: blk.Text}}
						}
						col := s.Palette.Text
						if blk.Level == 6 {
							col = s.Palette.TextMuted
						}
						renderRichInlineSpansView(app, spans, fsz, col, true, NotesAlignLeft)
						if showRule {
							ui.Box().Style(s.Width(s.Fill), s.Height(1), s.Background(s.Palette.Border))
						}
					})

				case NotesBlockRule:
					ui.Box().Style(s.Width(s.Fill), s.Height(1), s.Margin(4, 0), s.Background(s.Palette.Border))

				case NotesBlockQuote:
					depth := max(1, min(5, blk.IndentLevel))
					var renderNestedQuote func(rem int)
					renderNestedQuote = func(rem int) {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(6, 10),
							s.Radius(4),
							s.Background(s.Palette.Surface),
							s.BorderWidth(0, 0, 0, 3),
							s.BorderColor(s.Palette.Accent),
						).Children(func() {
							if rem > 1 {
								renderNestedQuote(rem - 1)
								return
							}
							spans := blk.Spans
							if len(spans) == 0 {
								spans = []NotesInlineSpan{{Text: blk.Text}}
							}
							renderRichInlineSpansView(app, spans, 11.5, s.Palette.TextMuted, false, NotesAlignLeft)
						})
					}
					renderNestedQuote(depth)

				case NotesBlockTaskItem:
					boxMark := "[ ]"
					fgCol := s.Palette.Text
					markCol := s.Palette.TextMuted
					if blk.Checked {
						boxMark = "[✓]"
						fgCol = s.Palette.TextMuted
						markCol = s.Palette.Success
					}
					leftPad := float32(min(6, max(0, blk.IndentLevel))) * 16
					ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Start), s.Padding(0, 0, 0, leftPad)).Children(func() {
						ui.Text(boxMark).Style(
							s.Font("monospace"),
							s.FontSize(11),
							s.FontWeight(s.Bold),
							s.TextColor(markCol),
							s.Shrink(0),
						)
						ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
							spans := blk.Spans
							if len(spans) == 0 {
								spans = []NotesInlineSpan{{Text: blk.Text}}
							}
							renderRichInlineSpansView(app, spans, 11.5, fgCol, false, NotesAlignLeft)
						})
					})

				case NotesBlockListItem:
					leftPad := float32(min(6, max(0, blk.IndentLevel))) * 16
					ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Start), s.Padding(0, 0, 0, leftPad)).Children(func() {
						ui.Text(blk.Bullet).Style(
							s.Font("monospace"),
							s.FontSize(11.5),
							s.FontWeight(s.Bold),
							s.TextColor(s.Palette.Accent),
							s.Shrink(0),
						)
						ui.Box().Style(s.Grow(1), s.MinWidth(0)).Children(func() {
							spans := blk.Spans
							if len(spans) == 0 {
								spans = []NotesInlineSpan{{Text: blk.Text}}
							}
							renderRichInlineSpansView(app, spans, 11.5, s.Palette.Text, false, NotesAlignLeft)
						})
					})

				case NotesBlockTable:
					renderGFMTableBlock(app, blk)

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
					spans := blk.Spans
					if len(spans) == 0 {
						spans = []NotesInlineSpan{{Text: blk.Text}}
					}
					renderRichInlineSpansView(app, spans, 11.5, s.Palette.Text, false, NotesAlignLeft)
				}
			}
		})
	})
}

func renderNotesExplorerSidebar(app *AppState, st *SessionNotesUIState) {
	ui.Column().Style(
		s.Width(236),
		s.Height(s.Fill),
		s.Shrink(0),
		s.Padding(8),
		s.Gap(6),
		s.Radius(5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Row().Style(s.Width(s.Fill), s.Gap(5), s.Align(s.Center)).Children(func() {
			GhostPillButton(app.T("notes.new_general_btn"), app.TP("notes.new_general_btn"), true, func() {
				app.CreateAndSelectStandaloneNote(app.TP("notes.untitled"), "")
			})
			GhostPillButton(app.T("notes.import_btn"), app.TP("notes.import_btn"), false, func() {
				app.OpenVisualFilePicker(PickerOpenFile, app.TP("notes.import_btn"), app.LocalFilerDir(), []string{".md", ".markdown", ".txt"}, func(chosen string) {
					if data, err := os.ReadFile(chosen); err == nil {
						base := strings.TrimSuffix(filepath.Base(chosen), filepath.Ext(chosen))
						app.CreateAndSelectStandaloneNote(base, string(data))
					}
				})
			})
		})

		ui.TextInput(st.SearchQuery).
			Placeholder(app.TP("notes.search_ph")).
			Style(s.Width(s.Fill), s.MinWidth(0), s.Height(26), s.MaxHeight(28), s.Overflow(s.Clip))

		ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1)).Children(func() {
			ui.Dynamic(func() {
				q := st.SearchQuery.Get()
				actKind := st.ActiveNoteKind.Get()
				actGenID := st.StandaloneID.Get()
				actHostKey := normalizeTargetNoteKey(st.TargetURI)
				genList, hostList := app.CollectAllNotesExplorerEntries(q)

				renderEntryCard := func(ent NotesExplorerEntry) {
					isSel := false
					if ent.IsStandalone {
						isSel = actKind == "standalone" && actGenID == ent.StandaloneID
					} else {
						isSel = actKind == "host" && actHostKey == normalizeTargetNoteKey(ent.TargetURI)
					}
					bg := s.Transparent
					bd := s.Transparent
					titleCol := s.Palette.Text
					if isSel {
						bg = s.Palette.SurfaceHover
						bd = s.Palette.Accent
						titleCol = s.Palette.Accent
					}
					ic := IconServer
					if ent.IsStandalone {
						ic = IconNote
					}
					ui.ButtonBase().
						Label("Select Note " + ent.Title).
						OnClick(func() {
							app.persistActiveNoteBufferIfDirty()
							if ent.IsStandalone {
								app.SelectStandaloneNoteInStudio(ent.StandaloneID)
							} else {
								txt := app.LookupNotesForTarget(ent.BookmarkID, ent.TargetURI)
								st.ActiveNoteKind.Set("host")
								st.StandaloneID.Set("")
								st.BookmarkID = ent.BookmarkID
								st.TargetURI = ent.TargetURI
								st.TargetLabel.Set(ent.Title)
								st.EditorState.Buffer.Reset(txt)
								st.EditorState.Buffer.MarkSaved()
							}
						}).
						Style(
							s.Width(s.Fill),
							s.Padding(5, 7),
							s.Radius(4),
							s.Background(bg),
							s.BorderWidth(1),
							s.BorderColor(bd),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Column().Style(s.Width(s.Fill), s.Gap(2), s.MinWidth(0)).Children(func() {
								ui.Row().Style(s.Width(s.Fill), s.Gap(5), s.Align(s.Center), s.MinWidth(0)).Children(func() {
									ui.Icon(ic).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Accent), s.Shrink(0))
									ui.Text(ent.Title).Style(
										s.FontSize(11.5),
										s.FontWeight(s.Semibold),
										s.TextColor(titleCol),
										s.SingleLine(true),
										s.Grow(1),
										s.MinWidth(0),
									)
								})
								if ent.PreviewLine != "" {
									ui.Text(ent.PreviewLine).Style(
										s.FontSize(10),
										s.TextColor(s.Palette.TextMuted),
										s.SingleLine(true),
										s.Width(s.Fill),
									)
								}
							})
						})
				}

				ui.Column().Style(s.Width(s.Fill), s.Gap(6), s.Padding(2, 2)).Children(func() {
					ui.Text(fmt.Sprintf("%s (%d)", app.T("notes.sec_general"), len(genList))).Style(
						s.FontSize(10),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.Accent),
						s.SingleLine(true),
					)
					for _, item := range genList {
						renderEntryCard(item)
					}

					ui.Text(fmt.Sprintf("%s (%d)", app.T("notes.sec_hosts"), len(hostList))).Style(
						s.FontSize(10),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.TextMuted),
						s.Padding(4, 0, 0, 0),
						s.SingleLine(true),
					)
					for _, item := range hostList {
						renderEntryCard(item)
					}

					if len(genList) == 0 && len(hostList) == 0 {
						ui.Text(app.T("notes.no_notes_match")).Style(
							s.FontSize(11),
							s.TextColor(s.Palette.TextMuted),
						)
					}
				})
			})
		})
	})
}

// RenderSessionNotesDialog mounts the Encrypted All-Notes & Host Markdown Studio modal.
func RenderSessionNotesDialog(app *AppState) {
	if app == nil || app.NotesUI == nil {
		return
	}
	st := app.NotesUI
	st.EditorState.NoAutoClose = true

	saveFn := func() {
		txt := st.EditorState.Buffer.String()
		if st.ActiveNoteKind.Peek() == "standalone" {
			saved := app.SaveStandaloneNote(st.StandaloneID.Peek(), st.StandaloneTitle.Peek(), st.StandaloneFolder.Peek(), txt)
			st.StandaloneID.Set(saved.ID)
			st.StandaloneTitle.Set(saved.Title)
			st.TargetLabel.Set(saved.Title)
			st.EditorState.Buffer.MarkSaved()
			app.StatusBanner.Set("Saved note (" + saved.Title + ")")
			return
		}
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
		ApplyResizableStudioPanelStyle(app, panel, "notes.title", 1080, 620)
		panel.Style(s.Overflow(s.Clip)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				mode := st.ViewMode.Get()
				if mode != "edit" && mode != "preview" {
					mode = "split"
				}
				explorerOpen := st.ExplorerOpen.Get()
				isStandalone := st.ActiveNoteKind.Get() == "standalone"

				ui.Column().Style(s.Gap(8), s.Width(s.Fill), s.Height(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
							GhostPillButton(app.T("notes.explorer_btn"), app.TP("notes.explorer_btn"), explorerOpen, func() {
								st.ExplorerOpen.Update(func(v bool) bool { return !v })
							})

							ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
								ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
									ui.Icon(IconNote).Style(s.Width(14.5), s.Height(14.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
									ui.Text(app.T("notes.title")).Style(s.FontSize(14), s.FontWeight(s.Bold), s.SingleLine(true))
								})
								if !isStandalone {
									ui.Text(st.TargetLabel).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
								}
							})
						})

						ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
							GhostPillButton(app.T("notes.export_btn"), app.TP("notes.export_btn"), false, func() {
								defName := "runbook.md"
								if isStandalone && strings.TrimSpace(st.StandaloneTitle.Peek()) != "" {
									defName = strings.TrimSpace(st.StandaloneTitle.Peek()) + ".md"
								}
								defPath := filepath.Join(app.LocalFilerDir(), defName)
								app.OpenVisualFilePicker(PickerSaveFile, app.TP("notes.export_btn"), defPath, []string{".md"}, func(savePath string) {
									if err := os.WriteFile(savePath, []byte(st.EditorState.Buffer.String()), 0o644); err == nil {
										app.StatusBanner.Set("Exported Markdown -> " + savePath)
									}
								})
							})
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

						RenderStudioHeaderRightControls(app, "notes.title", 1080, 620, app.TP("about.close"), func() {
							saveFn()
							st.Open.Set(false)
						})
					})

					if isStandalone {
						ui.Row().Style(s.Width(s.Fill), s.Gap(8), s.Align(s.Center), s.MinWidth(0)).Children(func() {
							ui.TextInput(st.StandaloneTitle).
								Placeholder(app.TP("notes.title_ph")).
								Style(s.Grow(2), s.MinWidth(0), s.Height(26), s.MaxHeight(28), s.Overflow(s.Clip))
							ui.TextInput(st.StandaloneFolder).
								Placeholder(app.TP("notes.folder_ph")).
								Style(s.Grow(1), s.MinWidth(0), s.Height(26), s.MaxHeight(28), s.Overflow(s.Clip))
							GhostPillButton(app.T("notes.delete_btn"), app.TP("notes.delete_btn"), false, func() {
								delID := st.StandaloneID.Peek()
								app.DeleteStandaloneNote(delID)
								if app.StandaloneNotes != nil && len(app.StandaloneNotes.Peek()) > 0 {
									app.SelectStandaloneNoteInStudio(app.StandaloneNotes.Peek()[0].ID)
								} else {
									app.OpenSessionNotesForTab(app.ActiveTab())
								}
							})
						})
					}

					ui.Row().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.Gap(8), s.MinWidth(0)).Children(func() {
						if explorerOpen {
							renderNotesExplorerSidebar(app, st)
						}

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
