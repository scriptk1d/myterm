// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file snippets_manager.go
 * @brief Hierarchical folder-organized input snippet library supporting LSP cursor trigger completion,
 *        Hex/Text/Multi-line scripts, custom line endings (LF/CRLF/CR/None), and `{{var=default}}` template variables.
 * @ingroup workbench
 */
package workbench

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"sync"
	"sync/atomic"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/dataprotect"
	"myterm/pkg/protocol"
	"myterm/pkg/snippetsec"
	"myterm/pkg/vault"
)

var snippetIDSeq atomic.Uint64

var getSnippetVarRegex = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)(?:=([^}]*))?\s*\}\}`)
})

// SnippetVariableSpec describes one `{{name}}` or `{{name=default}}` placeholder inside a snippet payload.
type SnippetVariableSpec struct {
	Name         string
	DefaultValue string
}

// SnippetDialogState holds reactive modal state for creating/editing snippets, creating/renaming snippet folders,
// and filling parameterized `{{var=default}}` placeholders before execution.
type SnippetDialogState struct {
	FolderModalOpen *ui.Signal[bool]
	FolderModalMode *ui.Signal[string] // "create", "rename", "create_and_move"
	FolderOldPath   *ui.Signal[string]
	FolderPathInput *ui.Signal[string]
	FolderMoveID    *ui.Signal[string]
	FolderErr       *ui.Signal[string]

	EditOpen      *ui.Signal[bool]
	EditID        *ui.Signal[string] // Empty when creating a new snippet
	EditLabel     *ui.Signal[string]
	EditFolder    *ui.Signal[string]
	EditTrigger   *ui.Signal[string]
	EditDesc      *ui.Signal[string]
	EditPayload   *ui.Signal[string]
	EditFormat    *ui.Signal[string] // "UTF-8 Text" or "Hex Bytes"
	EditEOL       *ui.Signal[string] // "lf", "crlf", "cr", "none"
	EditAutoSend  *ui.Signal[bool]
	EditErr       *ui.Signal[string]

	VarPromptOpen    *ui.Signal[bool]
	VarTargetSnippet *ui.Signal[vault.QuickCommand]
	VarSpecs         *ui.Signal[[]SnippetVariableSpec]
	VarForceNoEnter  *ui.Signal[bool]
	VarForceExecute  *ui.Signal[bool]
	varSignals       map[string]*ui.Signal[string]

	EditSendOpen     *ui.Signal[bool]
	EditSendTarget   *ui.Signal[vault.QuickCommand]
	EditSendPayload  *ui.Signal[string]
	EditSendAlsoSave *ui.Signal[bool]
}

// NewSnippetDialogState constructs clean reactive dialog signals for the folder-organized Snippet Library.
func NewSnippetDialogState() *SnippetDialogState {
	return &SnippetDialogState{
		FolderModalOpen: ui.NewSignal(false),
		FolderModalMode: ui.NewSignal("create"),
		FolderOldPath:   ui.NewSignal(""),
		FolderPathInput: ui.NewSignal(""),
		FolderMoveID:    ui.NewSignal(""),
		FolderErr:       ui.NewSignal(""),

		EditOpen:     ui.NewSignal(false),
		EditID:       ui.NewSignal(""),
		EditLabel:    ui.NewSignal(""),
		EditFolder:   ui.NewSignal(""),
		EditTrigger:  ui.NewSignal(""),
		EditDesc:     ui.NewSignal(""),
		EditPayload:  ui.NewSignal(""),
		EditFormat:   ui.NewSignal("UTF-8 Text"),
		EditEOL:      ui.NewSignal("lf"),
		EditAutoSend: ui.NewSignal(true),
		EditErr:      ui.NewSignal(""),

		VarPromptOpen:    ui.NewSignal(false),
		VarTargetSnippet: ui.NewSignalFunc(vault.QuickCommand{}, nil),
		VarSpecs:         ui.NewSignalFunc([]SnippetVariableSpec{}, nil),
		VarForceNoEnter:  ui.NewSignal(false),
		VarForceExecute:  ui.NewSignal(false),
		varSignals:       make(map[string]*ui.Signal[string]),

		EditSendOpen:     ui.NewSignal(false),
		EditSendTarget:   ui.NewSignalFunc(vault.QuickCommand{}, nil),
		EditSendPayload:  ui.NewSignal(""),
		EditSendAlsoSave: ui.NewSignal(false),
	}
}

func (sd *SnippetDialogState) varSig(name, defVal string) *ui.Signal[string] {
	if sig, ok := sd.varSignals[name]; ok {
		return sig
	}
	sig := ui.NewSignal(defVal)
	sd.varSignals[name] = sig
	return sig
}

func boolPtr(v bool) *bool { return &v }

// RichDefaultQuickCommands returns the 36-item categorized out-of-the-box engineering snippet library.
func RichDefaultQuickCommands() []vault.QuickCommand {
	return BuiltInQuickCommandCatalog()
}

// ExtractSnippetVariables parses all unique `{{name}}` or `{{name=default}}` variables in payload order.
func ExtractSnippetVariables(payload string) []SnippetVariableSpec {
	if !strings.Contains(payload, "{{") {
		return nil
	}
	matches := getSnippetVarRegex().FindAllStringSubmatch(payload, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(matches))
	out := make([]SnippetVariableSpec, 0, len(matches))
	for _, m := range matches {
		name := strings.TrimSpace(m[1])
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, SnippetVariableSpec{
			Name:         name,
			DefaultValue: strings.TrimSpace(m[2]),
		})
	}
	return out
}

// ExpandSnippetVariables substitutes `{{name}}` / `{{name=default}}` placeholders using values map.
func ExpandSnippetVariables(payload string, values map[string]string) string {
	if !strings.Contains(payload, "{{") {
		return payload
	}
	re := getSnippetVarRegex()
	return re.ReplaceAllStringFunc(payload, func(raw string) string {
		sub := re.FindStringSubmatch(raw)
		if len(sub) < 2 {
			return raw
		}
		name := strings.TrimSpace(sub[1])
		if val, ok := values[name]; ok {
			return val
		}
		if len(sub) >= 3 {
			return strings.TrimSpace(sub[2])
		}
		return ""
	})
}

func resolvedSnippetEOL(qc vault.QuickCommand) string {
	if qc.IsHex {
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(qc.LineEnding)) {
	case "crlf":
		return "\r\n"
	case "cr":
		return "\r"
	case "none":
		return ""
	case "lf":
		return "\n"
	default:
		if qc.AppendLF {
			return "\n"
		}
		return ""
	}
}

func isSnippetAutoSend(qc vault.QuickCommand) bool {
	if qc.AutoSend != nil {
		return *qc.AutoSend
	}
	return true
}

// SortQuickCommandsInPlace sorts `list` according to `sortMode` (`"custom"`, `"pinned"`, `"name_asc"`, `"name_desc"`, `"trigger"`),
// always keeping user-pinned (`Pinned == true`) snippets at the top of their group!
func (a *AppState) SortQuickCommandsInPlace(list []vault.QuickCommand, sortMode string) {
	mode := strings.ToLower(strings.TrimSpace(sortMode))
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].Pinned != list[j].Pinned {
			return list[i].Pinned
		}
		switch mode {
		case "name_asc":
			li := strings.ToLower(a.FormatSnippetLabelDisplayPeek(list[i]))
			lj := strings.ToLower(a.FormatSnippetLabelDisplayPeek(list[j]))
			return li < lj
		case "name_desc":
			li := strings.ToLower(a.FormatSnippetLabelDisplayPeek(list[i]))
			lj := strings.ToLower(a.FormatSnippetLabelDisplayPeek(list[j]))
			return li > lj
		case "trigger":
			ti := strings.ToLower(strings.TrimSpace(list[i].Trigger))
			tj := strings.ToLower(strings.TrimSpace(list[j].Trigger))
			if (ti == "") != (tj == "") {
				return ti != ""
			}
			if ti != tj {
				return ti < tj
			}
			return strings.ToLower(list[i].Label) < strings.ToLower(list[j].Label)
		default:
			return false // Preserve user drag/Move-Up/Move-Down custom order
		}
	})
}

// TogglePinQuickCommand pins or unpins a QuickCommand by ID so favorite commands stay at the top of their folder/bar.
func (a *AppState) TogglePinQuickCommand(id string) bool {
	if a == nil || a.QuickCommands == nil {
		return false
	}
	cur := a.QuickCommands.Peek()
	next := make([]vault.QuickCommand, len(cur))
	copy(next, cur)
	changed := false
	newState := false
	for i := range next {
		if next[i].ID == id {
			next[i].Pinned = !next[i].Pinned
			newState = next[i].Pinned
			changed = true
			break
		}
	}
	if changed {
		a.QuickCommands.Set(next)
		_ = a.SaveVault()
	}
	return newState
}

// MoveQuickCommandStep shifts a QuickCommand up (`delta < 0`) or down (`delta > 0`) within its folder and switches sort mode to `"custom"`.
func (a *AppState) MoveQuickCommandStep(id string, delta int) bool {
	if a == nil || a.QuickCommands == nil || delta == 0 {
		return false
	}
	cur := a.QuickCommands.Peek()
	srcIdx := -1
	for i := range cur {
		if cur[i].ID == id {
			srcIdx = i
			break
		}
	}
	if srcIdx < 0 {
		return false
	}
	folder := NormalizeFolderPath(cur[srcIdx].Folder)
	dstIdx := -1
	if delta < 0 {
		for j := srcIdx - 1; j >= 0; j-- {
			if NormalizeFolderPath(cur[j].Folder) == folder {
				dstIdx = j
				break
			}
		}
	} else {
		for j := srcIdx + 1; j < len(cur); j++ {
			if NormalizeFolderPath(cur[j].Folder) == folder {
				dstIdx = j
				break
			}
		}
	}
	if dstIdx < 0 {
		return false
	}
	next := make([]vault.QuickCommand, len(cur))
	copy(next, cur)
	next[srcIdx], next[dstIdx] = next[dstIdx], next[srcIdx]
	if a.SnippetSortMode != nil {
		a.SnippetSortMode.Set("custom")
	}
	a.QuickCommands.Set(next)
	_ = a.SaveVault()
	return true
}

func parseLeadingFolderNumber(seg string) (int, bool) {
	s := strings.TrimSpace(seg)
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, false
	}
	n, err := strconv.Atoi(s[:i])
	if err != nil {
		return 0, false
	}
	return n, true
}

// CompareNaturalFolderNames compares two hierarchical folder paths segment-by-segment using natural leading
// numeric order (`1 < 2 < ... < 11 < 12 < 14`) so numbered engineering categories never scramble lexicographically.
func CompareNaturalFolderNames(a, b string) int {
	if a == b {
		return 0
	}
	pa := strings.Split(a, "/")
	pb := strings.Split(b, "/")
	n := min(len(pa), len(pb))
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, okA := parseLeadingFolderNumber(pa[i])
		nb, okB := parseLeadingFolderNumber(pb[i])
		if okA && okB && na != nb {
			if na < nb {
				return -1
			}
			return 1
		}
		if okA != okB {
			if !okA {
				return -1
			}
			return 1
		}
		la := strings.ToLower(pa[i])
		lb := strings.ToLower(pb[i])
		if la < lb {
			return -1
		}
		if la > lb {
			return 1
		}
	}
	if len(pa) < len(pb) {
		return -1
	}
	if len(pa) > len(pb) {
		return 1
	}
	return 0
}

func sortSnippetFolderList(res []string, explicitOrder []string, customOrder bool, sortMode string, activeOS string) []string {
	mode := strings.ToLower(strings.TrimSpace(sortMode))
	if mode == "name_asc" {
		sort.Slice(res, func(i, j int) bool {
			return CompareNaturalFolderNames(res[i], res[j]) < 0
		})
		return res
	}
	if mode == "name_desc" {
		sort.Slice(res, func(i, j int) bool {
			return CompareNaturalFolderNames(res[j], res[i]) < 0
		})
		return res
	}

	explicitIdx := make(map[string]int, len(explicitOrder))
	for idx, f := range explicitOrder {
		nf := NormalizeFolderPath(f)
		if nf != "" {
			if _, exists := explicitIdx[nf]; !exists {
				explicitIdx[nf] = idx
			}
		}
	}

	if customOrder && len(explicitIdx) > 0 {
		sort.SliceStable(res, func(i, j int) bool {
			ii, okI := explicitIdx[res[i]]
			ij, okJ := explicitIdx[res[j]]
			if okI && okJ {
				return ii < ij
			}
			if okI != okJ {
				return okI
			}
			return CompareNaturalFolderNames(res[i], res[j]) < 0
		})
		return res
	}

	rootFolderOf := func(f string) string {
		if idx := strings.IndexByte(f, '/'); idx >= 0 {
			return f[:idx]
		}
		return f
	}
	folderRank := func(f string) int {
		root := rootFolderOf(f)
		aff := SnippetFolderOSAffinity(root)
		builtIn := IsBuiltInSnippetFolder(root)
		_, hasLeadingNum := parseLeadingFolderNumber(root)
		if activeOS == "embedded" {
			if root == catEmbZH || root == catEmbEN {
				return 0 // Pin Serial, U-Boot & Embedded folder first on serial:// or EMB mode!
			}
			if !builtIn && !hasLeadingNum {
				return 1
			}
			return 2
		}
		if activeOS == "windows" {
			if aff == "windows" {
				return 0 // Always pin Windows PowerShell folders ("11 · ...", "13 · ...") to very top in WIN/PowerShell mode!
			}
			if !builtIn && !hasLeadingNum {
				return 1
			}
			if aff == "any" && builtIn {
				return 2
			}
			return 3
		}
		if !builtIn && !hasLeadingNum {
			return 0
		}
		if aff == "windows" {
			return 2
		}
		return 1
	}

	sort.Slice(res, func(i, j int) bool {
		ri, rj := folderRank(res[i]), folderRank(res[j])
		if ri != rj {
			return ri < rj
		}
		return CompareNaturalFolderNames(res[i], res[j]) < 0
	})
	return res
}

// AllSnippetFoldersSorted returns the sorted union of explicit snippet folders (including parent prefixes)
// and folders referenced by saved QuickCommands.
func (a *AppState) AllSnippetFoldersSorted() []string {
	seen := make(map[string]bool)
	var explicit []string
	addWithAncestors := func(raw string) {
		norm := NormalizeFolderPath(raw)
		if norm == "" {
			return
		}
		parts := strings.Split(norm, "/")
		for i := 1; i <= len(parts); i++ {
			seen[strings.Join(parts[:i], "/")] = true
		}
	}
	if a.SnippetFolders != nil {
		explicit = a.SnippetFolders.Get()
		for _, f := range explicit {
			addWithAncestors(f)
		}
	}
	if a.QuickCommands != nil {
		for _, qc := range a.QuickCommands.Get() {
			if !a.IsQuickCommandVisible(qc) {
				continue
			}
			addWithAncestors(qc.Folder)
		}
	}
	res := make([]string, 0, len(seen))
	for k := range seen {
		res = append(res, k)
	}
	effMode, activeOS := a.EffectiveSnippetTarget()
	if effMode == "embedded" {
		activeOS = "embedded"
	}
	sortMode := "custom"
	if a.SnippetSortMode != nil {
		sortMode = a.SnippetSortMode.Get()
	}
	customOrder := a.SnippetCustomFolderOrderSignal().Get()
	return sortSnippetFolderList(res, explicit, customOrder, sortMode, activeOS)
}

// AllSnippetFoldersPeek is the non-reactive snapshot variant of AllSnippetFoldersSorted.
func (a *AppState) AllSnippetFoldersPeek() []string {
	seen := make(map[string]bool)
	var explicit []string
	addWithAncestors := func(raw string) {
		norm := NormalizeFolderPath(raw)
		if norm == "" {
			return
		}
		parts := strings.Split(norm, "/")
		for i := 1; i <= len(parts); i++ {
			seen[strings.Join(parts[:i], "/")] = true
		}
	}
	if a.SnippetFolders != nil {
		explicit = a.SnippetFolders.Peek()
		for _, f := range explicit {
			addWithAncestors(f)
		}
	}
	if a.QuickCommands != nil {
		for _, qc := range a.QuickCommands.Peek() {
			if !a.IsQuickCommandVisiblePeek(qc) {
				continue
			}
			addWithAncestors(qc.Folder)
		}
	}
	res := make([]string, 0, len(seen))
	for k := range seen {
		res = append(res, k)
	}
	effMode, activeOS := a.EffectiveSnippetTargetPeek()
	if effMode == "embedded" {
		activeOS = "embedded"
	}
	sortMode := "custom"
	if a.SnippetSortMode != nil {
		sortMode = a.SnippetSortMode.Peek()
	}
	customOrder := a.SnippetCustomFolderOrderSignal().Peek()
	return sortSnippetFolderList(res, explicit, customOrder, sortMode, activeOS)
}

// CreateSnippetFolder creates a new top-level or nested snippet folder (e.g. "Embedded/AT-Commands") and persists to Vault.
func (a *AppState) CreateSnippetFolder(folderPath string) string {
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return ""
	}
	cur := a.AllSnippetFoldersPeek()
	seen := make(map[string]bool, len(cur)+4)
	for _, f := range cur {
		seen[f] = true
	}
	parts := strings.Split(norm, "/")
	for i := 1; i <= len(parts); i++ {
		p := strings.Join(parts[:i], "/")
		if !seen[p] {
			cur = append(cur, p)
			seen[p] = true
		}
	}
	a.SnippetFolders.Set(OrderFolderTreePreservingOrder(cur, nil))
	a.StatusBanner.Set(a.TP("snippet.new_folder") + ": " + norm)
	_ = a.SaveVault()
	return norm
}

// RenameSnippetFolder renames oldPath -> newPath across snippet folders, subfolders, and all contained snippets.
func (a *AppState) RenameSnippetFolder(oldPath, newPath string) {
	oldNorm := NormalizeFolderPath(oldPath)
	newNorm := NormalizeFolderPath(newPath)
	if oldNorm == "" || newNorm == "" || oldNorm == newNorm {
		return
	}
	rewrite := func(p string) string {
		n := NormalizeFolderPath(p)
		if n == oldNorm {
			return newNorm
		}
		if strings.HasPrefix(n, oldNorm+"/") {
			return newNorm + strings.TrimPrefix(n, oldNorm)
		}
		return n
	}

	seen := make(map[string]bool)
	var nextFolders []string
	for _, f := range a.AllSnippetFoldersPeek() {
		rf := rewrite(f)
		parts := strings.Split(rf, "/")
		for i := 1; i <= len(parts); i++ {
			anc := strings.Join(parts[:i], "/")
			if anc != "" && !seen[anc] {
				seen[anc] = true
				nextFolders = append(nextFolders, anc)
			}
		}
	}
	a.SnippetFolders.Set(OrderFolderTreePreservingOrder(nextFolders, nil))

	cur := a.QuickCommands.Peek()
	next := make([]vault.QuickCommand, len(cur))
	for i, qc := range cur {
		qc.Folder = rewrite(qc.Folder)
		next[i] = qc
	}
	a.QuickCommands.Set(next)
	a.StatusBanner.Set(oldNorm + " → " + newNorm)
	_ = a.SaveVault()
}

// DeleteSnippetFolder deletes a snippet folder while safely moving its snippets back to root.
func (a *AppState) DeleteSnippetFolder(folderPath string) {
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return
	}
	matches := func(p string) bool {
		n := NormalizeFolderPath(p)
		return n == norm || strings.HasPrefix(n, norm+"/")
	}
	var nextFolders []string
	for _, f := range a.SnippetFolders.Peek() {
		if !matches(f) {
			nextFolders = append(nextFolders, f)
		}
	}
	a.SnippetFolders.Set(nextFolders)

	cur := a.QuickCommands.Peek()
	next := make([]vault.QuickCommand, len(cur))
	for i, qc := range cur {
		if matches(qc.Folder) {
			qc.Folder = ""
		}
		next[i] = qc
	}
	a.QuickCommands.Set(next)
	qfSig := a.QuickBarFocusFolderSignal()
	if curQF := NormalizeFolderPath(qfSig.Peek()); curQF == norm || strings.HasPrefix(curQF, norm+"/") {
		parent := ""
		if slash := strings.LastIndexByte(norm, '/'); slash > 0 {
			parent = norm[:slash]
		}
		qfSig.Set(parent)
	}
	a.StatusBanner.Set(a.TP("explorer.delete_folder") + ": " + norm)
	_ = a.SaveVault()
}

// SaveOrUpdateSnippet creates a new snippet or updates an existing snippet by ID, creating its target folder if needed.
func (a *AppState) SaveOrUpdateSnippet(qc vault.QuickCommand) vault.QuickCommand {
	qc.Label = strings.TrimSpace(qc.Label)
	qc.Folder = NormalizeFolderPath(qc.Folder)
	qc.Trigger = strings.TrimPrefix(strings.TrimSpace(qc.Trigger), "/")
	qc.Description = strings.TrimSpace(qc.Description)
	if qc.LineEnding == "" {
		if qc.IsHex {
			qc.LineEnding = "none"
		} else if qc.AppendLF {
			qc.LineEnding = "lf"
		} else {
			qc.LineEnding = "none"
		}
	}
	qc.AppendLF = !qc.IsHex && qc.LineEnding != "none"
	if qc.Folder != "" {
		a.CreateSnippetFolder(qc.Folder)
	}

	cur := a.QuickCommands.Peek()
	if qc.ID != "" {
		for i, existing := range cur {
			if existing.ID == qc.ID {
				next := make([]vault.QuickCommand, len(cur))
				copy(next, cur)
				next[i] = qc
				a.QuickCommands.Set(next)
				_ = a.SaveVault()
				return qc
			}
		}
	}
	qc.ID = fmt.Sprintf("qc-u-%d-%d", len(cur)+1, snippetIDSeq.Add(1))
	next := append(append([]vault.QuickCommand{}, cur...), qc)
	a.QuickCommands.Set(next)
	_ = a.SaveVault()
	return qc
}

// MoveSnippetToFolder moves an existing snippet into folderPath (or "" for root).
func (a *AppState) MoveSnippetToFolder(id, folderPath string) bool {
	norm := NormalizeFolderPath(folderPath)
	if norm != "" {
		a.CreateSnippetFolder(norm)
	}
	cur := a.QuickCommands.Peek()
	updated := false
	next := make([]vault.QuickCommand, len(cur))
	for i, qc := range cur {
		if qc.ID == id {
			qc.Folder = norm
			updated = true
		}
		next[i] = qc
	}
	if !updated {
		return false
	}
	a.QuickCommands.Set(next)
	_ = a.SaveVault()
	return true
}

// OpenCreateSnippetFolderModal opens the folder creation dialog for snippets.
func (a *AppState) OpenCreateSnippetFolderModal(parentPrefix, moveSnippetID string) {
	if a.SnippetDialog == nil {
		return
	}
	d := a.SnippetDialog
	d.FolderErr.Set("")
	d.FolderMoveID.Set(moveSnippetID)
	if moveSnippetID != "" {
		d.FolderModalMode.Set("create_and_move")
	} else {
		d.FolderModalMode.Set("create")
	}
	initP := NormalizeFolderPath(parentPrefix)
	if initP != "" {
		initP += "/"
	}
	d.FolderPathInput.Set(initP)
	d.FolderModalOpen.Set(true)
}

// OpenRenameSnippetFolderModal opens the folder rename dialog for snippets.
func (a *AppState) OpenRenameSnippetFolderModal(folderPath string) {
	if a.SnippetDialog == nil {
		return
	}
	norm := NormalizeFolderPath(folderPath)
	d := a.SnippetDialog
	d.FolderErr.Set("")
	d.FolderModalMode.Set("rename")
	d.FolderOldPath.Set(norm)
	d.FolderPathInput.Set(norm)
	d.FolderMoveID.Set("")
	d.FolderModalOpen.Set(true)
}

// OpenSnippetEditorModal opens the Create/Edit Snippet modal (optionally pre-filled from terminal selection!).
func (a *AppState) OpenSnippetEditorModal(existing *vault.QuickCommand, defaultFolder, prefillPayload string) {
	if a.SnippetDialog == nil {
		return
	}
	d := a.SnippetDialog
	d.EditErr.Set("")
	if existing != nil {
		d.EditID.Set(existing.ID)
		d.EditLabel.Set(existing.Label)
		d.EditFolder.Set(NormalizeFolderPath(existing.Folder))
		d.EditTrigger.Set(existing.Trigger)
		d.EditDesc.Set(existing.Description)
		d.EditPayload.Set(existing.Payload)
		if existing.IsHex {
			d.EditFormat.Set("Hex Bytes")
		} else {
			d.EditFormat.Set("UTF-8 Text")
		}
		eol := existing.LineEnding
		if eol == "" {
			if existing.IsHex || !existing.AppendLF {
				eol = "none"
			} else {
				eol = "lf"
			}
		}
		d.EditEOL.Set(eol)
		d.EditAutoSend.Set(isSnippetAutoSend(*existing))
	} else {
		d.EditID.Set("")
		suggestedName := ""
		trimmed := strings.TrimSpace(prefillPayload)
		if trimmed != "" {
			firstLine := trimmed
			if nl := strings.IndexAny(firstLine, "\r\n"); nl >= 0 {
				firstLine = strings.TrimSpace(firstLine[:nl])
			}
			if len(firstLine) > 28 {
				suggestedName = firstLine[:28] + "…"
			} else {
				suggestedName = firstLine
			}
		}
		d.EditLabel.Set(suggestedName)
		d.EditFolder.Set(NormalizeFolderPath(defaultFolder))
		d.EditTrigger.Set("")
		d.EditDesc.Set("")
		d.EditPayload.Set(trimmed)
		d.EditFormat.Set("UTF-8 Text")
		d.EditEOL.Set("lf")
		d.EditAutoSend.Set(true)
	}
	d.EditOpen.Set(true)
}

// OpenQuickCommandEditBeforeSendModal opens a focused modal pre-populated with `qc.Payload` (auto-converted for the connected host's OS
// and with smart default variable expansion) so the user can edit arguments on the fly and choose either "Send & Execute (Enter)" or "Send (No Enter)".
func (a *AppState) OpenQuickCommandEditBeforeSendModal(qc vault.QuickCommand) {
	if a == nil || a.SnippetDialog == nil {
		return
	}
	sd := a.SnippetDialog
	adaptedQC, _ := AdaptQuickCommandForTargetOS(qc, a.ActiveSnippetTargetOSPeek())
	prefill := adaptedQC.Payload
	if vars := ExtractSnippetVariables(adaptedQC.Payload); len(vars) > 0 {
		activeHost := ""
		if tab := a.ActiveTab(); tab != nil && tab.RawURI != "" && !tab.IsLocalTerm {
			if _, cfg, err := protocol.ParseURI(tab.RawURI); err == nil {
				activeHost = cfg.String("host")
			}
		}
		vals := make(map[string]string, len(vars))
		for _, spec := range vars {
			def := spec.DefaultValue
			if (spec.Name == "host" || spec.Name == "ip") && activeHost != "" && (def == "" || def == "127.0.0.1") {
				def = activeHost
			}
			vals[spec.Name] = def
		}
		prefill = ExpandSnippetVariables(qc.Payload, vals)
	}
	sd.EditSendTarget.Set(qc)
	sd.EditSendPayload.Set(prefill)
	sd.EditSendAlsoSave.Set(false)
	sd.EditSendOpen.Set(true)
}

// DispatchQuickCommandExecuteNow sends `qc` and forces an Enter line ending so double-clicking a snippet
// executes it immediately on the active terminal session.
func (a *AppState) DispatchQuickCommandExecuteNow(qc vault.QuickCommand) {
	a.dispatchQuickCommandInternal(qc, false, true)
}

// DispatchQuickCommandWithOptions executes a snippet, prompting for `{{var=default}}` template parameters if present,
// or staging without Enter when `forceStageOnly` or `!isSnippetAutoSend(qc)` is requested.
func (a *AppState) DispatchQuickCommandWithOptions(qc vault.QuickCommand, forceStageOnly bool) {
	a.dispatchQuickCommandInternal(qc, forceStageOnly, false)
}

func (a *AppState) dispatchQuickCommandInternal(qc vault.QuickCommand, forceStageOnly bool, forceExecute bool) {
	effTarget, activeOS := a.EffectiveSnippetTargetPeek()
	if effTarget != "embedded" {
		adapted, converted := AdaptQuickCommandForTargetOS(qc, activeOS)
		if converted {
			qc = adapted
		} else {
			qc.LineEnding = adapted.LineEnding
		}
	}
	vars := ExtractSnippetVariables(qc.Payload)
	if len(vars) > 0 && a.SnippetDialog != nil {
		sd := a.SnippetDialog
		// Smart context auto-fill: if variable is "host" and active session has a remote host, suggest it!
		activeHost := ""
		if tab := a.ActiveTab(); tab != nil && tab.RawURI != "" && !tab.IsLocalTerm {
			_, cfg, err := protocol.ParseURI(tab.RawURI)
			if err == nil {
				activeHost = cfg.String("host")
			}
		}
		for _, spec := range vars {
			def := spec.DefaultValue
			if (spec.Name == "host" || spec.Name == "ip") && activeHost != "" && (def == "" || def == "127.0.0.1") {
				def = activeHost
			}
			sd.varSig(spec.Name, def).Set(def)
		}
		sd.VarTargetSnippet.Set(qc)
		sd.VarSpecs.Set(vars)
		sd.VarForceNoEnter.Set(forceStageOnly)
		sd.VarForceExecute.Set(forceExecute && !forceStageOnly)
		sd.VarPromptOpen.Set(true)
		return
	}
	if forceExecute && !forceStageOnly && !qc.IsHex {
		qc.AppendLF = true
		if qc.LineEnding == "" || qc.LineEnding == "none" {
			if effTarget == "windows" || activeOS == "windows" {
				qc.LineEnding = "cr"
			} else {
				qc.LineEnding = "lf"
			}
		}
	}
	a.dispatchResolvedQuickCommand(qc, qc.Payload, forceStageOnly, forceExecute)
}

func (a *AppState) dispatchResolvedQuickCommand(qc vault.QuickCommand, resolvedPayload string, forceStageOnly bool, forceExecute bool) {
	tab := a.ActiveTab()
	if tab == nil || tab.Kind != TabKindSession {
		a.StatusBanner.Set("Open or select a session tab first")
		return
	}
	caps := tab.CapabilitiesPeek()
	if caps.IsPureVFS {
		a.StatusBanner.Set("File-transfer VFS session does not accept raw command payloads")
		return
	}
	if qc.IsHex && !caps.AllowPacketTx {
		a.StatusBanner.Set("Raw Hex frame injection is disabled on interactive shell sessions")
		return
	}

	// Anti-Injection Defense-in-Depth for Remote Subscribed / Untrusted Snippets:
	// 1. Always scrub ANSI/OSC-52 terminal escapes and Trojan-Source Unicode Bidi control chars at execution time!
	// 2. Remote subscribed (`qc.Untrusted`) snippets NEVER blindly auto-send Enter (`autoSend = false`).
	// 3. Any untrusted snippet with flagged risk warnings MUST pass explicit Paste Firewall confirmation!
	if qc.Untrusted || strings.HasPrefix(qc.Source, "url:") {
		resolvedPayload, _, _ = snippetsec.StripTerminalEscapeAndTrojanRunes(resolvedPayload)
		if !qc.IsHex && (len(qc.RiskWarnings) > 0 || len(snippetsec.DetectCommandInjectionRisks(resolvedPayload, qc.IsHex)) > 0) && a.Settings != nil {
			hazards := append([]string{}, qc.RiskWarnings...)
			if len(hazards) == 0 {
				hazards = snippetsec.DetectCommandInjectionRisks(resolvedPayload, qc.IsHex)
			}
			assess := dataprotect.AnalyzePasteSafety(resolvedPayload, true, true)
			for _, hz := range assess.MatchedHazards {
				hazards = append(hazards, hz)
			}
			a.Settings.pasteGuardTabID = tab.ID
			a.Settings.pasteGuardAppendNL = forceExecute && !forceStageOnly
			a.Settings.PasteGuardText.Set(resolvedPayload)
			a.Settings.PasteGuardHazards.Set(hazards)
			a.Settings.PasteGuardLines.Set(max(1, assess.LineCount))
			a.Settings.PasteGuardMulti.Set(assess.IsMultiLine)
			a.Settings.PasteGuardOpen.Set(true)
			a.StatusBanner.Set("Anti-Injection Guard: review subscribed command before staging")
			return
		}
	}

	targetOS := PeekTabTargetOS(tab)
	_, wasAdapted := AdaptQuickCommandForTargetOS(qc, targetOS)
	if !wasAdapted && ExtractURIScheme(tab.RawURI) != "serial" {
		// Also recognize already-adapted payloads passed via variable modal / edit-before-send
		if orig, ok := LookupBuiltInSnippet(qc.ID); ok && qc.Payload != orig.Payload {
			wasAdapted = true
		}
	}
	crossOSMismatch := !wasAdapted && !IsSnippetCompatibleWithTargetOS(qc, targetOS)
	if crossOSMismatch {
		a.StatusBanner.Set(a.TP("snippet.cross_os_staged"))
	} else if wasAdapted && a != nil {
		hostBadge := strings.ToUpper(targetOS)
		switch targetOS {
		case "windows":
			hostBadge = "Windows PowerShell"
		case "darwin":
			hostBadge = "macOS"
		case "linux":
			hostBadge = "Linux"
		}
		a.StatusBanner.Set(fmt.Sprintf(a.TP("snippet.host_adapted_fmt"), hostBadge))
	}
	allowAuto := isSnippetAutoSend(qc) && !qc.Untrusted
	if forceExecute && !forceStageOnly {
		allowAuto = true
	}
	autoSend := allowAuto && !forceStageOnly && !crossOSMismatch

	if !autoSend {
		stagedPayload := strings.TrimRight(resolvedPayload, "\r\n")
		// Stage without sending Enter: paste straight into VT prompt without newline and shift focus directly to the terminal!
		if !qc.IsHex && tab.Term != nil && caps.AllowVT && ViewMode(tab.Mode.Peek()) == ViewModeVT {
			if !a.InterceptOrAllowPaste(tab, stagedPayload, false) {
				tab.Term.Paste(stagedPayload)
				tab.setOptimisticTyped(tab.getOptimisticTyped() + stagedPayload)
				if forceStageOnly {
					a.StatusBanner.Set(a.TP("snippet.staged_no_enter_msg"))
				}
				a.FocusTabTerminal(tab)
			}
			return
		}
		if caps.AllowPacketTx {
			tab.SendInput.Set(stagedPayload)
			if qc.IsHex {
				tab.SendFormat.Set("Hex")
			} else {
				tab.SendFormat.Set("UTF-8")
			}
			if forceStageOnly {
				a.StatusBanner.Set(a.TP("snippet.staged_no_enter_msg"))
			}
			a.FocusTabTerminal(tab)
			return
		}
		if caps.AllowLocalBar && !qc.IsHex {
			tab.LocalComposerOn.Set(true)
			tab.LocalCmdDraft.Set(stagedPayload)
			if forceStageOnly {
				a.StatusBanner.Set(a.TP("snippet.staged_no_enter_msg"))
			}
			a.FocusTabTerminal(tab)
			return
		}
	}

	if qc.IsHex {
		clean := strings.NewReplacer(" ", "", "0x", "", "\n", "", "\r", "", "\t", "").Replace(resolvedPayload)
		b, err := hex.DecodeString(clean)
		if err != nil {
			a.StatusBanner.Set("Snippet Hex error: " + err.Error())
			return
		}
		a.RecordPacketHistory(resolvedPayload)
		a.dispatchBytesWithSync(tab, b)
		a.FocusTabTerminal(tab)
		return
	}

	if a.InterceptOrAllowPaste(tab, resolvedPayload, true) {
		return
	}
	a.RecordCommandHistory(strings.TrimSpace(resolvedPayload))
	effTarget, _ := a.EffectiveSnippetTargetPeek()
	isWinCmd := effTarget == "windows" || targetOS == "windows" || SnippetOSCompatibility(qc) == "windows" || looksLikeNativePowerShellPayload(resolvedPayload)
	a.DispatchShellCommandExecute(tab, resolvedPayload, resolvedSnippetEOL(qc), isWinCmd)
	a.FocusTabTerminal(tab)
}

func truncateSnippetMenuRunes(text string, maxRunes int) string {
	clean := strings.Join(strings.Fields(strings.TrimSpace(text)), " ")
	if maxRunes <= 0 {
		return clean
	}
	r := []rune(clean)
	if len(r) <= maxRunes {
		return clean
	}
	return strings.TrimSpace(string(r[:maxRunes-1])) + "…"
}

func compactSnippetMenuFolderLabel(a *AppState, folderPath string) string {
	locale := "zh-CN"
	if a != nil && a.Locale != nil {
		locale = a.Locale.Peek()
	}
	// Always use single-language folder names in right-click popup submenus so menus stay compact and never obscure the screen.
	single := SnippetDisplayFolder(folderPath, locale, false)
	return truncateSnippetMenuRunes(single, 26)
}

func compactSnippetMenuItemLabel(a *AppState, qc vault.QuickCommand) string {
	locale := "zh-CN"
	if a != nil && a.Locale != nil {
		locale = a.Locale.Peek()
	}
	base := truncateSnippetMenuRunes(SnippetDisplayLabel(qc, locale, false), 28)
	if trig := strings.TrimSpace(qc.Trigger); trig != "" && len([]rune(trig)) <= 12 {
		return base + "  /" + trig
	}
	return base
}

// PopulateTerminalSnippetsSubmenu builds a compact hierarchical folder submenu inside the Terminal Right-Click Menu
// without multi-hundred-character command subtitles so popup submenus never overflow or obscure the workspace.
func (a *AppState) PopulateTerminalSnippetsSubmenu(m *ui.Menu) {
	all := a.QuickCommands.Peek()
	folders := a.AllSnippetFoldersPeek()

	effMode, activeOS := a.EffectiveSnippetTargetPeek()
	byFolder := make(map[string][]vault.QuickCommand)
	var rootItems []vault.QuickCommand
	for _, qc := range all {
		if !a.IsQuickCommandVisiblePeek(qc) {
			continue
		}
		if effMode != "all" && !MatchesSnippetTargetFilter(qc, effMode, activeOS) {
			continue
		}
		nf := NormalizeFolderPath(qc.Folder)
		if nf == "" {
			rootItems = append(rootItems, qc)
		} else {
			byFolder[nf] = append(byFolder[nf], qc)
		}
	}

	for _, fPath := range folders {
		fp := fPath
		items := byFolder[fp]
		if len(items) == 0 {
			continue
		}
		fDisp := compactSnippetMenuFolderLabel(a, fp)
		m.Submenu(fDisp, func(sub *ui.Menu) {
			for _, elem := range items {
				qc := elem
				lbl := compactSnippetMenuItemLabel(a, qc)
				sub.Item(lbl).OnClick(func() {
					a.DispatchQuickCommandWithOptions(qc, false)
				})
			}
		})
	}
	if len(rootItems) > 0 {
		if len(folders) > 0 {
			m.Separator()
		}
		for _, elem := range rootItems {
			qc := elem
			lbl := compactSnippetMenuItemLabel(a, qc)
			m.Item(lbl).OnClick(func() {
				a.DispatchQuickCommandWithOptions(qc, false)
			})
		}
	}
}

// renderSnippetLibraryPanelBody replaces the flat QuickBar with a full folder-organized, searchable Snippet Library.
func renderSnippetLibraryPanelBody(app *AppState, horizontal bool) {
	collapsedFolders := ui.NewSignalFunc(DefaultCollapsedBuiltInSnippetFolders(), nil)
	userToggledFolders := make(map[string]bool)
	lastAutoExpandedOS := ""
	rootDropHover := ui.NewSignal(false)
	quickBarToolbarExpanded := ui.NewSignal(false)

	ui.Column().
		OnFileDrop(func(files []string) {
			for _, fp := range files {
				if strings.HasSuffix(strings.ToLower(fp), ".json") {
					if rep, err := app.ImportQuickCommandsFromFile(fp, ""); err == nil {
						app.StatusBanner.Set(formatSnippetAuditSummary(rep))
					} else {
						app.StatusBanner.Set("Snippet import error: " + err.Error())
					}
				}
			}
		}).
		Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		toggleAllSnippetFolders := func() {
			allF := app.AllSnippetFoldersPeek()
			prev := collapsedFolders.Peek()
			allCollapsed := len(allF) > 0
			for _, f := range allF {
				userToggledFolders[f] = true
				if !prev[f] {
					allCollapsed = false
				}
			}
			if allCollapsed {
				collapsedFolders.Set(map[string]bool{})
			} else {
				next := make(map[string]bool, len(allF))
				for _, f := range allF {
					next[f] = true
				}
				collapsedFolders.Set(next)
			}
		}

		populateSnippetOverflowMenu := func(m *ui.Menu) {
			qbFocus := app.QuickBarFocusFolderSignal().Peek()
			m.Item("+ " + app.TP("snippet.new_item")).OnClick(func() {
				app.OpenSnippetEditorModal(nil, qbFocus, "")
			})
			m.Item(app.TP("snippet.new_folder")).OnClick(func() {
				app.OpenCreateSnippetFolderModal(qbFocus, "")
			})
			m.Separator()
			toolbarLbl := app.TP("ui.expand_filters")
			if quickBarToolbarExpanded.Peek() {
				toolbarLbl = app.TP("ui.collapse_filters")
			}
			m.Item(toolbarLbl).Checked(quickBarToolbarExpanded.Peek()).OnClick(func() {
				quickBarToolbarExpanded.Update(func(v bool) bool { return !v })
			})
			m.Submenu(app.TP("snippet.os_filter_menu"), func(sub *ui.Menu) {
				curTarget := "auto"
				if app.SnippetTargetMode != nil {
					curTarget = app.SnippetTargetMode.Peek()
				}
				for _, opt := range [][2]string{
					{"auto", "Auto"},
					{"all", "ALL"},
					{"linux", "Linux"},
					{"windows", "PowerShell"},
					{"darwin", "macOS"},
					{"embedded", app.TP("snippet.target_emb")},
				} {
					k, lbl := opt[0], opt[1]
					sub.Item(lbl).Checked(curTarget == k).OnClick(func() {
						app.SetSnippetTargetFilterMode(k)
					})
				}
			})
			m.Submenu(app.TP("snippet.sort_menu_tip"), func(sub *ui.Menu) {
				curSort := "custom"
				if app.SnippetSortMode != nil {
					curSort = app.SnippetSortMode.Peek()
				}
				for _, opt := range [][2]string{
					{"custom", app.TP("snippet.sort_custom")},
					{"name_asc", app.TP("snippet.sort_name_asc")},
					{"name_desc", app.TP("snippet.sort_name_desc")},
					{"trigger", app.TP("snippet.sort_trigger")},
				} {
					k, lbl := opt[0], opt[1]
					sub.Item(lbl).Checked(curSort == k).OnClick(func() {
						if app.SnippetSortMode != nil {
							app.SnippetSortMode.Set(k)
						}
					})
				}
				if app.SnippetCustomFolderOrderSignal().Peek() {
					sub.Separator()
					sub.Item(app.TP("snippet.folder_reset_order")).OnClick(func() {
						app.ResetSnippetFolderOrder()
					})
				}
			})
			m.Separator()
			m.Item(app.TP("snip.bilingual_pill")).Checked(app.IsSnippetBilingualEnabled()).OnClick(func() {
				app.ToggleSnippetBilingualMode()
			})
			compactOn := app.SnippetCompactMode != nil && app.SnippetCompactMode.Peek()
			m.Item(app.TP("snippet.compact_btn")).Checked(compactOn).OnClick(func() {
				if app.SnippetCompactMode != nil {
					app.SnippetCompactMode.Update(func(v bool) bool { return !v })
				}
			})
			qbMultiSig := app.QuickBarMultiSelectModeSignal()
			m.Item(app.TP("msel.toggle_btn")).Checked(qbMultiSig.Peek()).OnClick(func() {
				if qbMultiSig.Peek() {
					app.ClearQuickBarSelection()
					return
				}
				app.EnterQuickBarMultiSelectMode("")
			})
			m.Item(app.TP("snippet.toggle_folders")).OnClick(toggleAllSnippetFolders)
			m.Separator()
			m.Item(app.TP("snippet.io_btn")).OnClick(func() {
				if app.SnippetIO != nil {
					app.SnippetIO.Open.Set(true)
				}
			})
		}

		// Single Compact Header Row: Internal-Icon Search + Active OS Pill + "..." Overflow Menu (also accepts drops to move items to Root with 0px layout shift!)
		ui.Row().
			OnDragOver(func(_ DraggedSnippet, over bool) { rootDropHover.Set(over) }).
			OnDragOver(func(_ DraggedSnippetFolder, over bool) { rootDropHover.Set(over) }).
			OnDrop(func(v DraggedSnippet, _ ui.Point) {
				rootDropHover.Set(false)
				app.MoveSnippetsAndFoldersBatchToFolder(v.AllIDs(), v.Folders, "", true)
			}).
			OnDrop(func(v DraggedSnippetFolder, _ ui.Point) {
				rootDropHover.Set(false)
				paths := v.AllPaths()
				if len(paths) > 0 {
					app.MoveSnippetsAndFoldersBatchToFolder(nil, paths, "", false)
				}
			}).
			Style(
			s.Width(s.Fill),
			s.Padding(5, 6, 4, 6),
			s.Gap(4),
			s.Align(s.Center),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.MinWidth(0),
		).Children(func() {
			ErgonomicSearchInput(
				app,
				app.SnippetFilter,
				func() string { return app.T("snippet.filter_ph") },
				nil,
				func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						effMode, _ := app.EffectiveSnippetTarget()
						curTargetMode := "auto"
						if app.SnippetTargetMode != nil {
							curTargetMode = app.SnippetTargetMode.Get()
						}
						if !app.IsSnippetOSFilterEnabled() && curTargetMode == "auto" {
							curTargetMode = "all"
						}
						badge := "ALL"
						switch effMode {
						case "windows":
							badge = "WIN"
						case "darwin":
							badge = "MAC"
						case "linux":
							badge = "LNX"
						case "embedded":
							badge = "EMB"
						}
						GhostPillButton(badge, app.TP("snippet.os_filter_tip"), quickBarToolbarExpanded.Get() || curTargetMode != "all", func() {
							quickBarToolbarExpanded.Update(func(v bool) bool { return !v })
						})
					})
					ui.ButtonBase().
						Label("QuickBar More Menu").
						Tooltip(app.TP("ui.more_actions")).
						PopoverMenuButton(populateSnippetOverflowMenu).
						Style(
							s.Width(22),
							s.Height(22),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(4),
							s.TextColor(s.Palette.TextMuted),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Icon(IconMoreDots).Style(s.Width(13), s.Height(13))
						})
				},
			)
		})

		// Collapsible Secondary Filter & View Options Strip (collapsed by default)
		ui.Show(func() bool { return quickBarToolbarExpanded.Get() }, func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				osOn := app.IsSnippetOSFilterEnabled()
				curTargetMode := "auto"
				if app.SnippetTargetMode != nil {
					curTargetMode = app.SnippetTargetMode.Get()
				}
				if !osOn && curTargetMode == "auto" {
					curTargetMode = "all"
				}
				curOS := app.ActiveSnippetTargetOS()
				autoTag := "LNX"
				switch curOS {
				case "windows":
					autoTag = "WIN"
				case "darwin":
					autoTag = "MAC"
				}
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(4, 6),
					s.Gap(3),
					s.Background(s.Palette.Surface),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Width(s.Fill), s.Gap(3), s.Wrap(true), s.Align(s.Center)).Children(func() {
						for _, item := range [][2]string{
							{"auto", autoTag},
							{"all", "ALL"},
							{"linux", "Linux"},
							{"windows", "PowerShell"},
							{"darwin", "macOS"},
							{"embedded", app.T("snippet.target_emb")},
						} {
							modeID, lbl := item[0], item[1]
							GhostPillButton(lbl, app.TP("snippet.os_filter_tip"), curTargetMode == modeID, func() {
								app.SetSnippetTargetFilterMode(modeID)
							})
						}
					})
					ui.Row().Style(s.Width(s.Fill), s.Gap(3), s.Wrap(true), s.Align(s.Center)).Children(func() {
						biOn := app.IsSnippetBilingualEnabled()
						GhostPillButton(app.T("snip.bilingual_pill"), app.TP("snippet.bilingual_tip"), biOn, func() {
							app.ToggleSnippetBilingualMode()
						})
						compactOn := app.SnippetCompactMode != nil && app.SnippetCompactMode.Get()
						GhostPillButton(app.T("snippet.compact_btn"), app.TP("snippet.compact_tip"), compactOn, func() {
							if app.SnippetCompactMode != nil {
								app.SnippetCompactMode.Update(func(v bool) bool { return !v })
							}
						})
						qbMultiSig := app.QuickBarMultiSelectModeSignal()
						GhostPillButton(app.T("msel.toggle_btn"), app.TP("msel.toggle_tip"), qbMultiSig.Get(), func() {
							if qbMultiSig.Peek() {
								app.ClearQuickBarSelection()
								return
							}
							app.EnterQuickBarMultiSelectMode("")
						})
						ui.Spacer()
						GhostPillButton("+ "+app.TP("snippet.new_item"), app.TP("snippet.new_item"), true, func() {
							app.OpenSnippetEditorModal(nil, app.QuickBarFocusFolderSignal().Peek(), "")
						})
					})
				})
			})
		})

		qbFocusSig := app.QuickBarFocusFolderSignal()
		qbSelSet := app.QuickBarSelectedSet()
		qbMultiSig := app.QuickBarMultiSelectModeSignal()

		// 100% Value-Comparable Virtual Row Struct (preserves DOM row nodes across expand/collapse & double-clicks!)
		type snippetVirtualRow struct {
			Key           string
			IsFolder      bool
			FolderPath    string
			FolderName    string
			SubCount      int
			RelDepth      int
			ItemID        string
			ItemLabel     string
			ItemFolder    string
			ItemTrigger   string
			ItemDesc      string
			ItemPayload   string
			ItemPinned    bool
			ItemIsHex     bool
			ItemUntrusted bool
			ItemHasRisk   bool
			ItemSource    string
			Rails         TreeRailMeta
			IndentPx      float32
		}

		qcByIDSnap := make(map[string]vault.QuickCommand)

		flatRowsMemo := ui.NewMemoFunc(func() []snippetVirtualRow {
			_ = app.Locale.Get()
			_ = app.IsSnippetBilingualEnabled()
			effMode, activeOS := app.EffectiveSnippetTarget()
			targetMode := effMode
			sortMode := "custom"
			if app.SnippetSortMode != nil {
				sortMode = app.SnippetSortMode.Get()
			}
			q := strings.ToLower(strings.TrimSpace(app.SnippetFilter.Get()))
			allCmds := app.QuickCommands.Get()
			allFolders := app.AllSnippetFoldersSorted()
			colMap := collapsedFolders.Get()
			focusFP := NormalizeFolderPath(qbFocusSig.Get())

			nextSnap := make(map[string]vault.QuickCommand, len(allCmds))
			for _, qc := range allCmds {
				nextSnap[qc.ID] = qc
			}
			qcByIDSnap = nextSnap

			makeQCRow := func(key string, qc vault.QuickCommand, relDepth int) snippetVirtualRow {
				dispPayload := qc.Payload
				dispDesc := qc.Description
				if targetMode != "embedded" {
					if adapted, conv := AdaptQuickCommandForTargetOS(qc, activeOS); conv {
						dispPayload = adapted.Payload
					}
				}
				return snippetVirtualRow{
					Key:           key,
					IsFolder:      false,
					RelDepth:      relDepth,
					ItemID:        qc.ID,
					ItemLabel:     qc.Label,
					ItemFolder:    NormalizeFolderPath(qc.Folder),
					ItemTrigger:   qc.Trigger,
					ItemDesc:      dispDesc,
					ItemPayload:   dispPayload,
					ItemPinned:    qc.Pinned,
					ItemIsHex:     qc.IsHex,
					ItemUntrusted: qc.Untrusted,
					ItemHasRisk:   len(qc.RiskWarnings) > 0,
					ItemSource:    qc.Source,
				}
			}

			var flatVisible []vault.QuickCommand
			var rootItems []vault.QuickCommand
			byFolder := make(map[string][]vault.QuickCommand)

			for _, qc := range allCmds {
				if !app.IsQuickCommandVisible(qc) || !MatchesSnippetTargetFilter(qc, targetMode, activeOS) {
					continue
				}
				nf := NormalizeFolderPath(qc.Folder)
				if q != "" && !SnippetMatchesBilingualQuery(qc, q) {
					continue
				}
				flatVisible = append(flatVisible, qc)
				if nf == "" {
					rootItems = append(rootItems, qc)
				} else {
					byFolder[nf] = append(byFolder[nf], qc)
				}
			}

			if horizontal {
				app.SortQuickCommandsInPlace(flatVisible, sortMode)
				rows := make([]snippetVirtualRow, 0, len(flatVisible))
				for _, qc := range flatVisible {
					rows = append(rows, makeQCRow("item:"+qc.ID, qc, 0))
				}
				return rows
			}

			app.SortQuickCommandsInPlace(rootItems, sortMode)
			for fk := range byFolder {
				app.SortQuickCommandsInPlace(byFolder[fk], sortMode)
			}

			parentOf := func(fp string) string {
				if idx := strings.LastIndexByte(fp, '/'); idx >= 0 {
					return fp[:idx]
				}
				return ""
			}
			childrenByParent := make(map[string][]string, len(allFolders)+1)
			folderSet := make(map[string]bool, len(allFolders))
			for _, fp := range allFolders {
				folderSet[fp] = true
				childrenByParent[parentOf(fp)] = append(childrenByParent[parentOf(fp)], fp)
			}
			if focusFP != "" && !folderSet[focusFP] {
				focusFP = ""
			}

			countSubtree := func(fp string) int {
				total := len(byFolder[fp])
				pfx := fp + "/"
				for k, list := range byFolder {
					if strings.HasPrefix(k, pfx) {
						total += len(list)
					}
				}
				return total
			}

			profileTrackKey := targetMode + ":" + activeOS
			if profileTrackKey != lastAutoExpandedOS {
				lastAutoExpandedOS = profileTrackKey
				autoOpenFolder := ""
				switch targetMode {
				case "windows":
					autoOpenFolder = catWinZH
				case "embedded":
					autoOpenFolder = catEmbZH
				default:
					autoOpenFolder = catSysZH
				}
				if autoOpenFolder != "" && !userToggledFolders[autoOpenFolder] && colMap[autoOpenFolder] {
					nextMap := make(map[string]bool, len(colMap))
					for k, v := range colMap {
						if k != autoOpenFolder {
							nextMap[k] = v
						}
					}
					colMap = nextMap
					collapsedFolders.Set(nextMap)
				}
			}

			rows := make([]snippetVirtualRow, 0, len(flatVisible)+len(allFolders))
			var emitSnippetScope func(scopeFP string, relDepth int)
			emitSnippetScope = func(scopeFP string, relDepth int) {
				if scopeFP == "" {
					for _, qc := range rootItems {
						rows = append(rows, makeQCRow("root:"+qc.ID, qc, 0))
					}
				}
				for _, fp := range childrenByParent[scopeFP] {
					subCnt := countSubtree(fp)
					dispFullFolder := app.FormatSnippetFolderDisplay(fp)
					if subCnt == 0 && targetMode != "all" && IsBuiltInSnippetFolder(fp) {
						continue
					}
					showEmpty := q == "" || ContainsFoldFast(fp, q) || ContainsFoldFast(dispFullFolder, q)
					if subCnt == 0 && !showEmpty {
						continue
					}
					baseName := dispFullFolder
					if strings.Contains(fp, "/") {
						rawSeg := fp[strings.LastIndexByte(fp, '/')+1:]
						baseName = app.FormatSnippetFolderDisplay(rawSeg)
					}
					isCol := colMap[fp] && q == ""
					rows = append(rows, snippetVirtualRow{
						Key:        "dir:" + fp,
						IsFolder:   true,
						FolderPath: fp,
						FolderName: baseName,
						SubCount:   subCnt,
						RelDepth:   relDepth,
					})
					if !isCol {
						emitSnippetScope(fp, relDepth+1)
					}
				}
				if scopeFP != "" {
					for _, qc := range byFolder[scopeFP] {
						rows = append(rows, makeQCRow("item:"+qc.ID, qc, relDepth))
					}
				}
			}

			emitSnippetScope(focusFP, 0)

			depths := make([]int, len(rows))
			for i := range rows {
				depths[i] = rows[i].RelDepth
			}
			rails := ComputeTreeRails(depths)
			for i := range rows {
				rows[i].Rails = rails[i]
				rows[i].IndentPx = rails[i].IndentPx()
			}
			return rows
		}, nil)

		visibleQuickBarKeys := func() []string {
			items := flatRowsMemo.Peek()
			keys := make([]string, 0, len(items))
			for _, it := range items {
				keys = append(keys, it.Key)
			}
			return keys
		}

		resolveQC := func(r snippetVirtualRow) vault.QuickCommand {
			if qc, ok := qcByIDSnap[r.ItemID]; ok {
				return qc
			}
			return vault.QuickCommand{
				ID:          r.ItemID,
				Label:       r.ItemLabel,
				Folder:      r.ItemFolder,
				Trigger:     r.ItemTrigger,
				Description: r.ItemDesc,
				Payload:     r.ItemPayload,
				Pinned:      r.ItemPinned,
				IsHex:       r.ItemIsHex,
				Untrusted:   r.ItemUntrusted,
				Source:      r.ItemSource,
			}
		}

		if horizontal {
			ui.ScrollView().Style(s.Width(s.Fill), s.Grow(1)).Children(func() {
				ui.Dynamic(func() {
					rows := flatRowsMemo.Get()
					ui.Row().Style(s.Padding(6, 10, 6, 8), s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						for _, r := range rows {
							renderRichSnippetCard(app, resolveQC(r), true)
						}
					})
				})
			})
		} else {
			seam := app.QuickBarSeamTracker()

			enterQuickBarFolder := func(fp string) {
				if fp == "" {
					return
				}
				userToggledFolders[fp] = true
				if collapsedFolders.Peek()[fp] {
					prev := collapsedFolders.Peek()
					next := make(map[string]bool, len(prev))
					for k, v := range prev {
						if k != fp {
							next[k] = v
						}
					}
					collapsedFolders.Set(next)
				}
				app.ClearQuickBarSelection()
				qbFocusSig.Set(fp)
			}

			var lastDispatchedID string
			var lastDispatchedAt time.Time
			dispatchQuickCommandExecuteGuarded := func(qc vault.QuickCommand) {
				now := time.Now()
				if lastDispatchedID == qc.ID && !lastDispatchedAt.IsZero() && now.Sub(lastDispatchedAt) < 350*time.Millisecond {
					return
				}
				lastDispatchedID = qc.ID
				lastDispatchedAt = now
				app.DispatchQuickCommandExecuteNow(qc)
			}

			ui.Column().
				ContextMenu(func(m *ui.Menu) {
					if NormalizeFolderPath(qbFocusSig.Peek()) != "" {
						m.Item(app.TP("tree.exit_focus_menu")).OnClick(func() {
							qbFocusSig.Set("")
						})
						m.Separator()
					}
					populateSnippetOverflowMenu(m)
				}).
				Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).
				Children(func() {
					// Inline Multi-Select Batch Action Toolbar
					RenderQuickBarMultiSelectBar(app, visibleQuickBarKeys)

					// File-Manager Style Breadcrumb Navigation Bar when drilled into a folder, OR Root Drop Bar when at Root
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						_ = app.IsSnippetBilingualEnabled()
						focusFP := NormalizeFolderPath(qbFocusSig.Get())
						if focusFP != "" {
							segments := []TreeBreadcrumbSegment{
								{Label: app.T("tree.root_crumb"), FocusValue: "", DropFolder: ""},
							}
							parts := strings.Split(focusFP, "/")
							for i := range parts {
								p := strings.Join(parts[:i+1], "/")
								segments = append(segments, TreeBreadcrumbSegment{
									Label:      app.FormatSnippetFolderDisplay(parts[i]),
									FocusValue: p,
									DropFolder: p,
								})
							}
							parentFP := ""
							if len(parts) > 1 {
								parentFP = strings.Join(parts[:len(parts)-1], "/")
							}
							RenderTreeFocusBreadcrumbBar(
								app,
								parentFP,
								parentFP,
								segments,
								func(targetFocus string) {
									qbFocusSig.Set(targetFocus)
								},
								func(el ui.Element, dropFolder string) ui.Element {
									return el.
										OnDrop(func(v DraggedSnippet, _ ui.Point) {
											app.MoveSnippetsAndFoldersBatchToFolder(v.AllIDs(), v.Folders, dropFolder, false)
										}).
										OnDrop(func(v DraggedSnippetFolder, _ ui.Point) {
											app.MoveSnippetsAndFoldersBatchToFolder(nil, v.AllPaths(), dropFolder, false)
										})
								},
								nil,
							)
							return
						}

						hover := rootDropHover.Get()
						if !hover {
							return
						}
						borderCol := s.Palette.Border
						bgCol := s.Palette.Surface
						txtCol := s.Palette.TextMuted
						if hover {
							borderCol = s.Palette.Accent
							bgCol = s.Palette.SurfaceHover
							txtCol = s.Palette.Accent
						}
						ui.Row().
							Tooltip(app.TP("snippet.root_drop_tip")).
							OnDragOver(func(_ DraggedSnippet, over bool) { rootDropHover.Set(over) }).
							OnDragOver(func(_ DraggedSnippetFolder, over bool) { rootDropHover.Set(over) }).
							OnDrop(func(v DraggedSnippet, _ ui.Point) {
								rootDropHover.Set(false)
								app.MoveSnippetsAndFoldersBatchToFolder(v.AllIDs(), v.Folders, "", true)
							}).
							OnDrop(func(v DraggedSnippetFolder, _ ui.Point) {
								rootDropHover.Set(false)
								paths := v.AllPaths()
								if len(paths) == 0 {
									return
								}
								hasSub := false
								for _, p := range paths {
									if strings.Contains(p, "/") {
										hasSub = true
										break
									}
								}
								if hasSub {
									app.MoveSnippetsAndFoldersBatchToFolder(nil, paths, "", false)
								} else if allF := app.AllSnippetFoldersPeek(); len(allF) > 0 {
									app.ReorderSnippetFoldersBatchRelative(paths, allF[0], false)
								}
							}).
							Style(
								s.Width(s.Fill),
								s.Margin(3, 6, 1, 6),
								s.Padding(3, 8),
								s.Gap(5),
								s.Align(s.Center),
								s.Radius(4),
								s.Background(bgCol),
								s.BorderWidth(1),
								s.BorderColor(borderCol),
							).
							Children(func() {
								ui.Icon(IconFolder).Style(s.Width(10.5), s.Height(10.5), s.TextColor(txtCol), s.Shrink(0))
								ui.Text(app.T("snippet.root_drop_bar")).
									Style(s.FontSize(10), s.TextColor(txtCol), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
							})
					})

					ui.Show(func() bool { return len(flatRowsMemo.Get()) == 0 }, func() {
						ui.Column().Style(s.Padding(18, 12), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
							ui.Text(func() string {
								if NormalizeFolderPath(qbFocusSig.Get()) != "" {
									return app.T("tree.empty_folder")
								}
								if len(app.QuickCommands.Get()) == 0 && strings.TrimSpace(app.SnippetFilter.Get()) == "" {
									return app.T("snippet.empty_sub_hint")
								}
								return app.T("snippet.empty_hint")
							}).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
							ui.Show(func() bool {
								return len(app.QuickCommands.Get()) == 0 && strings.TrimSpace(app.SnippetFilter.Get()) == "" && NormalizeFolderPath(qbFocusSig.Get()) == ""
							}, func() {
								ui.Row().Style(s.Gap(6), s.Wrap(true), s.Justify(s.Center), s.Width(s.Fill)).Children(func() {
									ui.PrimaryButton(func() string { return app.T("snippet.sub_official_btn") }).
										Tooltip(OfficialQuickCommandsSubscriptionURL).
										OnClick(func() {
											app.SubscribeOfficialQuickCommandsAsync()
										})
									ui.Button(func() string { return app.T("snippet.io_tab_url") }).
										OnClick(func() {
											app.OpenOfficialQuickCommandsSubscriptionModal()
										})
								})
							})
						})
					})

					ui.Show(func() bool { return len(flatRowsMemo.Get()) > 0 }, func() {
						renderSnippetRow := func(r snippetVirtualRow, row ui.ListRow) {
							compactCards := app.SnippetCompactMode != nil && app.SnippetCompactMode.Get() && NormalizeFolderPath(qbFocusSig.Get()) == ""
							slotKey := r.Key
							rails := r.Rails
							indentPx := r.IndentPx

							var lastPressClicks int
							var savedKeysBeforePress []string
							row.Element().OnPointer(func(ev ui.PointerEvent) {
								if ev.Kind == ui.PointerPress && ev.Button == 0 {
									lastPressClicks = ev.Clicks
									if qbMultiSig.Peek() && ev.Clicks == 1 {
										savedKeysBeforePress = append([]string(nil), qbSelSet.PeekKeys()...)
									} else {
										savedKeysBeforePress = nil
									}
								}
							})
							row.Element().OnClick(func() {
								if lastPressClicks >= 2 {
									return
								}
								mods := ui.Current().Modifiers()
								st := app.quickBarMultiState()
								if qbMultiSig.Peek() {
									if (mods&ui.Shift) != 0 && st.LastAnchor != "" {
										qbSelSet.Replace(savedKeysBeforePress...)
										app.ToggleQuickBarCheckboxKey(slotKey, visibleQuickBarKeys())
										return
									}
									inPrev := false
									next := make([]string, 0, len(savedKeysBeforePress)+1)
									for _, k := range savedKeysBeforePress {
										if k == slotKey {
											inPrev = true
											continue
										}
										next = append(next, k)
									}
									if !inPrev {
										next = append(next, slotKey)
									}
									qbSelSet.Replace(next...)
									st.LastAnchor = slotKey
									st.ExplicitBar.Set(true)
									st.ConfirmDel.Set(false)
									return
								}
								// Power-user shortcut: Ctrl/Cmd+Click auto-enters checkbox-free Multi-Select Mode.
								if (mods&ui.Cmd) != 0 && slotKey != "" {
									app.EnterQuickBarMultiSelectMode(slotKey)
									return
								}
								// Normal mode: never accumulate multi-selection outside MultiMode.
								if slotKey != "" && !r.IsFolder {
									qbSelSet.Replace(slotKey)
								} else {
									qbSelSet.Clear()
								}
								st.LastAnchor = slotKey
								st.ExplicitBar.Set(false)
								if r.IsFolder {
									fp := r.FolderPath
									userToggledFolders[fp] = true
									prev := collapsedFolders.Peek()
									next := make(map[string]bool, len(prev)+1)
									for k, v := range prev {
										next[k] = v
									}
									next[fp] = !prev[fp]
									collapsedFolders.Set(next)
									return
								}
								// Single-click selects the snippet row; double-click (`OnActivate`) sends & executes with Enter!
							})
							row.Element().OnDragging(func(on bool) {
								if !on {
									seam.SetDraggingKeys(nil, false)
								} else {
									seam.SetDragging(slotKey, true)
								}
							})

							if r.IsFolder {
								fp := r.FolderPath

								var foldSlot ui.Element
								foldSlot = ui.Box().
									OnDragOver(func(_ DraggedSnippet, over bool) {
										if !over {
											seam.ClearKey(slotKey)
										}
									}).
									OnDragMove(func(_ DraggedSnippet, at ui.Point) {
										pl := ComputeFolderSeamPlacementForItem(foldSlot.Bounds(), at, r.RelDepth)
										seam.Set(slotKey, pl, indentPx)
									}).
									OnDrop(func(v DraggedSnippet, at ui.Point) {
										pl := ComputeFolderSeamPlacementForItem(foldSlot.Bounds(), at, r.RelDepth)
										seam.ClearAll()
										if pl == SeamPlacementBefore {
											app.MoveSnippetsAndFoldersBatchToFolder(v.AllIDs(), v.Folders, "", true)
											return
										}
										app.MoveSnippetsAndFoldersBatchToFolder(v.AllIDs(), v.Folders, fp, true)
									}).
									OnDragOver(func(_ DraggedSnippetFolder, over bool) {
										if !over {
											seam.ClearKey(slotKey)
										}
									}).
									OnDragMove(func(v DraggedSnippetFolder, at ui.Point) {
										if v.ConflictsWithTarget(fp) {
											seam.ClearKey(slotKey)
											return
										}
										pl := ComputeFolderSeamPlacementForFolder(foldSlot.Bounds(), at)
										seam.Set(slotKey, pl, indentPx)
									}).
									OnDrop(func(v DraggedSnippetFolder, at ui.Point) {
										pl := ComputeFolderSeamPlacementForFolder(foldSlot.Bounds(), at)
										seam.ClearAll()
										switch pl {
										case SeamPlacementBefore:
											app.ReorderSnippetFoldersBatchRelative(v.AllPaths(), fp, false)
										case SeamPlacementAfter:
											app.ReorderSnippetFoldersBatchRelative(v.AllPaths(), fp, true)
										default:
											app.MoveSnippetsAndFoldersBatchToFolder(nil, v.AllPaths(), fp, false)
										}
									}).
									DrawOver(func(p *ui.Painter, rct ui.Rect) {
										PaintDashedTreeRails(p, rct, rails)
										PaintSeamDropIndicator(p, rct, seam, slotKey, indentPx)
									}).
									Style(s.Width(s.Fill), s.MinWidth(0), s.Padding(2.5, 0, 2.5, indentPx)).
									Children(func() {
										ui.Dynamic(func() {
											checked := qbMultiSig.Get() && qbSelSet.Has(slotKey)
											isCol := collapsedFolders.Get()[fp] && strings.TrimSpace(app.SnippetFilter.Get()) == ""
											bgCol := s.Transparent
											bdrCol := s.Transparent
											if checked {
												bgCol = s.Palette.Accent.Alpha(0.18)
												bdrCol = s.Palette.Accent
											}
											ui.Row().
												Tooltip(app.TP("tree.dblclick_tip")).
												ContextMenu(func(m *ui.Menu) {
													PrependQuickBarMultiSelectContextMenu(m, app, slotKey)
													m.Item(app.TP("tree.enter_menu")).OnClick(func() { enterQuickBarFolder(fp) })
													m.Separator()
													m.Item(app.TP("snippet.new_here")).OnClick(func() {
														app.OpenSnippetEditorModal(nil, fp, "")
													})
													m.Item(app.TP("explorer.new_subfolder")).OnClick(func() {
														app.OpenCreateSnippetFolderModal(fp, "")
													})
													m.Item(app.TP("explorer.rename_folder")).OnClick(func() {
														app.OpenRenameSnippetFolderModal(fp)
													})
													m.Separator()
													m.Item(app.TP("snippet.folder_move_up")).OnClick(func() {
														app.MoveSnippetFolderStep(fp, -1)
													})
													m.Item(app.TP("snippet.folder_move_down")).OnClick(func() {
														app.MoveSnippetFolderStep(fp, 1)
													})
													if strings.Contains(fp, "/") {
														m.Item(app.TP("snippet.folder_promote_root")).OnClick(func() {
															app.NestSnippetFolder(fp, "")
														})
													}
													m.Separator()
													m.Item(app.TP("explorer.delete_folder")).Danger().OnClick(func() {
														app.DeleteSnippetFolder(fp)
													})
												}).
												Style(
													s.Width(s.Fill),
													s.MinWidth(0),
													s.Padding(4, 6, 4, 5),
													s.Gap(5),
													s.Align(s.Center),
													s.Radius(4),
													s.Background(bgCol),
													s.BorderWidth(1),
													s.BorderColor(bdrCol),
													s.Hover(s.Background(s.Palette.SurfaceHover)),
													s.Cursor(s.CursorPointer),
												).
												Children(func() {
													if checked {
														RenderMultiSelectAccentBar()
													}
													chev := IconChevronDown
													fIc := IconFolderOpen
													if isCol {
														chev = IconChevronRight
														fIc = IconFolder
													}
													foldPath := r.FolderPath
													ui.ButtonBase().
														Label("Toggle Snippet Folder " + foldPath).
														OnClick(func() {
															userToggledFolders[foldPath] = true
															prev := collapsedFolders.Peek()
															next := make(map[string]bool, len(prev)+1)
															for k, v := range prev {
																next[k] = v
															}
															next[foldPath] = !prev[foldPath]
															collapsedFolders.Set(next)
														}).
														Style(s.Width(15), s.Height(15), s.Align(s.Center), s.Justify(s.Center), s.Radius(3), s.Shrink(0), s.Cursor(s.CursorPointer)).
														Children(func() {
															ui.Icon(chev).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Palette.Accent))
														})
													ui.Icon(fIc).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
													ui.Text(r.FolderName).Style(
														s.FontSize(11.5),
														s.FontWeight(s.Semibold),
														s.TextColor(s.Palette.Text),
														s.SingleLine(true),
														s.Grow(1),
														s.MinWidth(0),
													)
													ui.Text(fmt.Sprintf("%d", r.SubCount)).Style(
														s.Font("monospace"),
														s.FontSize(9.5),
														s.TextColor(s.Palette.TextMuted),
														s.Shrink(0),
													)
												})
										})
									})
								seam.BindSlot(slotKey, foldSlot)
								return
							}

							qc := resolveQC(r)
							var itemSlot ui.Element
							itemSlot = ui.Box().
								OnDragOver(func(_ DraggedSnippet, over bool) {
									if !over {
										seam.ClearKey(slotKey)
									}
								}).
								OnDragMove(func(v DraggedSnippet, at ui.Point) {
									if v.ContainsID(qc.ID) {
										seam.ClearKey(slotKey)
										return
									}
									seam.Set(slotKey, ComputeItemSeamPlacement(itemSlot.Bounds(), at), indentPx)
								}).
								OnDrop(func(v DraggedSnippet, at ui.Point) {
									pl := ComputeItemSeamPlacement(itemSlot.Bounds(), at)
									seam.ClearAll()
									if v.ContainsID(qc.ID) {
										return
									}
									if len(v.Folders) > 0 {
										app.MoveSnippetsAndFoldersBatchToFolder(nil, v.Folders, qc.Folder, false)
									}
									app.ReorderOrMoveSnippetsBatchPos(v.AllIDs(), qc.ID, qc.Folder, pl == SeamPlacementAfter)
								}).
								OnDragOver(func(_ DraggedSnippetFolder, over bool) {
									if !over {
										seam.ClearKey(slotKey)
									}
								}).
								OnDragMove(func(v DraggedSnippetFolder, at ui.Point) {
									if f := NormalizeFolderPath(qc.Folder); f != "" && !v.ConflictsWithTarget(f) {
										seam.Set(slotKey, ComputeItemSeamPlacement(itemSlot.Bounds(), at), 0)
									} else {
										seam.ClearKey(slotKey)
									}
								}).
								OnDrop(func(v DraggedSnippetFolder, at ui.Point) {
									pl := ComputeItemSeamPlacement(itemSlot.Bounds(), at)
									seam.ClearAll()
									if f := NormalizeFolderPath(qc.Folder); f != "" {
										app.ReorderSnippetFoldersBatchRelative(v.AllPaths(), f, pl == SeamPlacementAfter)
									}
								}).
								DrawOver(func(p *ui.Painter, rct ui.Rect) {
									PaintDashedTreeRails(p, rct, rails)
									PaintSeamDropIndicator(p, rct, seam, slotKey, indentPx)
								}).
								Style(s.Width(s.Fill), s.MinWidth(0), s.Padding(1, 0, 1, indentPx)).
								Children(func() {
									renderRichSnippetCardWithSeam(app, seam, slotKey, qc, compactCards, visibleQuickBarKeys)
								})
							seam.BindSlot(slotKey, itemSlot)
						}
						ui.List(flatRowsMemo, func(r snippetVirtualRow) string { return r.Key }, renderSnippetRow).
							KeepOffset(true).
							SelectMany(qbSelSet).
							SelectionColor(s.Transparent).
							MenuKeepsSelection().
							OnActivate(func(r snippetVirtualRow) {
								if r.IsFolder {
									enterQuickBarFolder(r.FolderPath)
									return
								}
								dispatchQuickCommandExecuteGuarded(resolveQC(r))
							}).
							DragRows(func(rows []int) any {
								items := flatRowsMemo.Peek()
								var snipIDs []string
								var folders []string
								var dragSlotKeys []string
								for _, idx := range rows {
									if idx < 0 || idx >= len(items) {
										continue
									}
									it := items[idx]
									dragSlotKeys = append(dragSlotKeys, it.Key)
									if it.IsFolder {
										folders = append(folders, it.FolderPath)
									} else {
										snipIDs = append(snipIDs, it.ItemID)
									}
								}
								if len(snipIDs) == 0 && len(folders) == 0 {
									return nil
								}
								seam.SetDraggingKeys(dragSlotKeys, true)
								if len(snipIDs) == 0 {
									return DraggedSnippetFolder{Path: folders[0], Paths: folders}
								}
								return DraggedSnippet{ID: snipIDs[0], IDs: snipIDs, Folders: folders}
							}).
							DragLabel(func(rows []int) string {
								items := flatRowsMemo.Peek()
								var firstLabel string
								validCnt := 0
								for _, idx := range rows {
									if idx < 0 || idx >= len(items) {
										continue
									}
									it := items[idx]
									validCnt++
									if firstLabel == "" {
										if it.IsFolder {
											firstLabel = it.FolderName
										} else {
											firstLabel = app.FormatSnippetLabelDisplayPeek(resolveQC(it))
										}
									}
								}
								if validCnt > 1 {
									return fmt.Sprintf("%s (+%d)", firstLabel, validCnt-1)
								}
								return firstLabel
							}).
							EstimatedRowHeight(28).
							Overscan(8).
							Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0), s.Padding(4, 10, 8, 6), s.Gap(0))
					})
				})
		}
	})
}

func renderRichSnippetCard(app *AppState, qc vault.QuickCommand, compactChip bool) {
	renderRichSnippetCardWithSeam(app, nil, "", qc, compactChip, nil)
}

func renderRichSnippetCardWithSeam(
	app *AppState,
	seam *SeamDropTracker,
	slotKey string,
	qc vault.QuickCommand,
	compactChip bool,
	visibleKeysFn func() []string,
) {
	hasVars := len(ExtractSnippetVariables(qc.Payload)) > 0
	tag := "TXT"
	if qc.Pinned {
		tag = "PIN"
	}
	tagColor := s.Palette.Accent
	if qc.IsHex {
		tag = "HEX"
		tagColor = s.Palette.Warning
	} else if hasVars {
		tag = "VAR"
		tagColor = s.Palette.Success
	}
	_ = visibleKeysFn
	qbSelSet := app.QuickBarSelectedSet()
	qbMultiSig := app.QuickBarMultiSelectModeSignal()

	ui.Dynamic(func() {
		checked := slotKey != "" && qbMultiSig.Get() && qbSelSet.Has(slotKey)
		bgCol := s.Palette.Background
		bdrCol := s.Palette.Border
		if checked {
			bgCol = s.Palette.Accent.Alpha(0.18)
			bdrCol = s.Palette.Accent
		}

		var card ui.Element
		card = ui.Column()
		if seam == nil {
			card = card.
				Drag(DraggedSnippet{ID: qc.ID}).
				OnPointer(func(ev ui.PointerEvent) {
					if ev.Kind == ui.PointerPress && ev.Button == 0 && ev.Clicks >= 2 {
						app.DispatchQuickCommandExecuteNow(qc)
					}
				})
		}
		card = card.
			ContextMenu(func(m *ui.Menu) {
				if slotKey != "" {
					PrependQuickBarMultiSelectContextMenu(m, app, slotKey)
				}
				m.Item(app.TP("quickbar.send")).OnClick(func() {
					app.DispatchQuickCommandExecuteNow(qc)
				})
				m.Item(app.TP("snippet.tip_edit_send")).OnClick(func() {
					app.OpenQuickCommandEditBeforeSendModal(qc)
				})
				m.Item(app.TP("snippet.paste_only")).OnClick(func() {
					app.DispatchQuickCommandWithOptions(qc, true)
				})
				if app.HasFeature(FeatAutomation) && !qc.IsHex && strings.TrimSpace(qc.Payload) != "" {
					m.Item(app.TP("auto.menu_run_batch")).OnClick(func() {
						app.SendCommandToBatchTab(qc.Payload)
					})
					m.Item(app.TP("auto.menu_add_playbook")).OnClick(func() {
						app.AppendCommandToCurrentPlaybook(qc.Payload)
					})
				}
				m.Separator()
				pinLabel := app.TP("snippet.pin_top")
				if qc.Pinned {
					pinLabel = app.TP("snippet.unpin_top")
				}
				m.Item(pinLabel).OnClick(func() {
					app.TogglePinQuickCommand(qc.ID)
				})
				m.Item(app.TP("snippet.move_up")).OnClick(func() {
					app.MoveQuickCommandStep(qc.ID, -1)
				})
				m.Item(app.TP("snippet.move_down")).OnClick(func() {
					app.MoveQuickCommandStep(qc.ID, 1)
				})
				if NormalizeFolderPath(qc.Folder) != "" {
					m.Item(app.TP("snippet.move_root_direct")).OnClick(func() {
						app.MoveSnippetToFolder(qc.ID, "")
					})
				}
				m.Separator()
				m.Item(app.TP("snippet.edit_item")).OnClick(func() {
					cp := qc
					app.OpenSnippetEditorModal(&cp, qc.Folder, "")
				})
				m.Submenu(app.TP("snippet.move_folder"), func(sub *ui.Menu) {
					curF := NormalizeFolderPath(qc.Folder)
					sub.Item(app.TP("snippet.move_root")).
						Checked(curF == "").
						OnClick(func() {
							app.MoveSnippetToFolder(qc.ID, "")
						})
					folders := app.AllSnippetFoldersPeek()
					if len(folders) > 0 {
						sub.Separator()
						for _, fItem := range folders {
							fp := fItem
							sub.Item(fp).
								Checked(curF == fp).
								OnClick(func() {
									app.MoveSnippetToFolder(qc.ID, fp)
								})
						}
					}
					sub.Separator()
					sub.Item(app.TP("explorer.move_new_folder")).OnClick(func() {
						app.OpenCreateSnippetFolderModal("", qc.ID)
					})
				})
				m.Item(app.TP("snippet.duplicate")).OnClick(func() {
					dup := qc
					dup.ID = ""
					dup.Label = qc.Label + " (Copy)"
					app.SaveOrUpdateSnippet(dup)
				})
				m.Separator()
				m.Item(app.TP("quickbar.delete")).Danger().OnClick(func() {
					deleteQuickCommand(app, qc.ID)
				})
			}).
			Tooltip(func() string {
				desc := app.FormatSnippetDescDisplay(qc)
				if desc != "" {
					return desc + "\n" + qc.Payload
				}
				return qc.Payload
			}).
			Style(
				s.Dynamic(func() s.Attr {
					if compactChip && seam != nil {
						cBg := s.Transparent
						cBdr := s.Transparent
						if checked {
							cBg = bgCol
							cBdr = bdrCol
						}
						return s.Of(s.Padding(3, 6), s.Background(cBg), s.BorderWidth(1), s.BorderColor(cBdr), s.Width(s.Fill), s.MinWidth(0))
					}
					return s.Of(s.Padding(5, 7), s.Background(bgCol), s.BorderWidth(1), s.BorderColor(bdrCol))
				}),
				s.Radius(4),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Cursor(s.CursorPointer),
				s.Gap(1.5),
			)
		if seam == nil {
			card.OnDrop(func(v DraggedSnippet, at ui.Point) {
				b := card.Bounds()
				insertAfter := b.H > 0 && (at.Y-b.Y) >= b.H*0.5
				app.ReorderOrMoveSnippetsBatchPos(v.AllIDs(), qc.ID, qc.Folder, insertAfter)
			})
		}
		if !compactChip {
			card.Style(s.Width(s.Fill), s.MinWidth(0))
		}

		card.Children(func() {
			dispLabel := app.FormatSnippetLabelDisplay(qc)
			dispDesc := app.FormatSnippetDescDisplay(qc)
			ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				if checked {
					RenderMultiSelectAccentBar()
				}
				ui.Text(tag).Style(
					s.Font("monospace"),
					s.FontSize(8.5),
					s.FontWeight(s.Bold),
					s.TextColor(tagColor),
					s.Background(tagColor.Alpha(0.14)),
					s.Padding(1, 3.5),
					s.Radius(3),
					s.Shrink(0),
				)
				ui.Text(dispLabel).Style(s.FontSize(11.5), s.FontWeight(s.Medium), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				if len(qc.RiskWarnings) > 0 {
					ui.Text(app.T("snippet.badge_risk")).Style(s.Font("monospace"), s.FontSize(8.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Danger), s.Shrink(0))
				}
				if qc.Trigger != "" {
					ui.Text("/" + qc.Trigger).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.TextColor(s.Palette.Accent),
						s.SingleLine(true),
						s.MaxWidth(64),
						s.Shrink(0),
					)
				}
				// Inline Quick Action Buttons: [Edit & Send] + [Send without Enter] (Double-click row = Send & Execute with Enter)
				renderMiniSnippetBtn := func(lbl, tip, aria string, accent bool, onClick func()) {
					fg := s.Palette.TextMuted
					bdr := s.Palette.Border
					if accent {
						fg = s.Palette.Accent
						bdr = s.Palette.Accent.Alpha(0.55)
					}
					ui.ButtonBase().
						Label(aria).
						Tooltip(tip).
						OnClick(onClick).
						Style(
							s.Height(18),
							s.Padding(0, 5),
							s.Align(s.Center),
							s.Justify(s.Center),
							s.Radius(3),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(bdr),
							s.TextColor(fg),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
							s.Cursor(s.CursorPointer),
							s.Shrink(0),
						).
						Children(func() {
							ui.Text(lbl).Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.SingleLine(true))
						})
				}
				qcSnap := qc
				renderMiniSnippetBtn(
					app.T("snippet.inline_edit_send"),
					app.TP("snippet.tip_edit_send"),
					"Edit Before Send "+qcSnap.ID,
					false,
					func() { app.OpenQuickCommandEditBeforeSendModal(qcSnap) },
				)
				renderMiniSnippetBtn(
					app.T("snippet.inline_send_no_ent"),
					app.TP("snippet.tip_send_no_enter"),
					"Send No Enter "+qcSnap.ID,
					true,
					func() { app.DispatchQuickCommandWithOptions(qcSnap, true) },
				)
			})
			if !compactChip || seam == nil {
				previewPayload := qc.Payload
				if eff, curOS := app.EffectiveSnippetTargetPeek(); eff != "embedded" {
					if adapted, conv := AdaptQuickCommandForTargetOS(qc, curOS); conv {
						previewPayload = adapted.Payload
					}
				}
				preview := strings.ReplaceAll(strings.TrimSpace(previewPayload), "\n", " ↵ ")
				if dispDesc != "" && !compactChip {
					ui.Text(dispDesc).Style(
						s.FontSize(10),
						s.TextColor(s.Palette.TextMuted),
						s.SingleLine(true),
					)
				}
				ui.Text(preview).Style(
					s.Font("monospace"),
					s.FontSize(10),
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
				)
			}
		})
	})
}

// RenderSnippetManagerDialogs mounts the Create/Rename Snippet Folder modal, Create/Edit Rich Snippet modal,
// and Parameterized Variable Fill prompt modal.
func RenderSnippetManagerDialogs(app *AppState) {
	if app.SnippetDialog == nil {
		return
	}
	d := app.SnippetDialog

	// 1. Create / Rename Snippet Folder Modal
	ui.DialogBase(d.FolderModalOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "snippet.folder_create_ttl", 460, 0)
		panel.Style(s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.38)}))

		submitFolder := func() {
			norm := NormalizeFolderPath(d.FolderPathInput.Peek())
			if norm == "" {
				d.FolderErr.Set("Folder name cannot be empty")
				return
			}
			switch d.FolderModalMode.Peek() {
			case "rename":
				app.RenameSnippetFolder(d.FolderOldPath.Peek(), norm)
			case "create_and_move":
				app.CreateSnippetFolder(norm)
				if id := d.FolderMoveID.Peek(); id != "" {
					app.MoveSnippetToFolder(id, norm)
				}
			default:
				app.CreateSnippetFolder(norm)
			}
			d.FolderErr.Set("")
			d.FolderModalOpen.Set(false)
		}

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string {
					if d.FolderModalMode.Get() == "rename" {
						return app.T("snippet.folder_rename_ttl")
					}
					return app.T("snippet.folder_create_ttl")
				}).Style(s.FontSize(15), s.FontWeight(s.Semibold))
				RenderStudioHeaderRightControls(app, "snippet.folder_create_ttl", 460, 0, app.TP("conn.close"), func() {
					d.FolderModalOpen.Set(false)
				})
			})

			ui.Text(func() string { return app.T("folder.dlg_subtitle") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("folder.dlg_name_label") }).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(d.FolderPathInput).
					Placeholder(app.T("snip.folder_ph")).
					OnSubmit(submitFolder).
					Style(s.Width(s.Fill))
			})

			ui.Show(func() bool { return d.FolderErr.Get() != "" }, func() {
				ui.Text(d.FolderErr).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
				ui.Button(app.T("conn.cancel")).OnClick(func() {
					d.FolderModalOpen.Set(false)
				})
				ui.PrimaryButton(app.T("folder.dlg_save")).OnClick(submitFolder)
			})
		})
	})

	// 2. Comprehensive Create / Edit Snippet Modal
	ui.DialogBase(d.EditOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "snippet.dlg_create_title", 580, 0)
		panel.Style(s.Shadow(s.BoxShadow{Y: 16, Blur: 40, Color: s.RGBA(0, 0, 0, 0.4)}))

		submitSnippet := func() {
			lbl := strings.TrimSpace(d.EditLabel.Peek())
			pay := d.EditPayload.Peek()
			if lbl == "" || strings.TrimSpace(pay) == "" {
				d.EditErr.Set("Snippet name and payload are required")
				return
			}
			isHex := d.EditFormat.Peek() == "Hex Bytes"
			autoSend := d.EditAutoSend.Peek()
			eol := d.EditEOL.Peek()
			if isHex {
				eol = "none"
			}
			app.SaveOrUpdateSnippet(vault.QuickCommand{
				ID:          d.EditID.Peek(),
				Label:       lbl,
				Folder:      d.EditFolder.Peek(),
				Trigger:     d.EditTrigger.Peek(),
				Description: d.EditDesc.Peek(),
				Payload:     pay,
				IsHex:       isHex,
				AppendLF:    !isHex && eol != "none",
				LineEnding:  eol,
				AutoSend:    boolPtr(autoSend),
			})
			d.EditErr.Set("")
			d.EditOpen.Set(false)
		}

		ui.Column().Style(s.Gap(9), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string {
					if d.EditID.Get() != "" {
						return app.T("snippet.dlg_edit_title")
					}
					return app.T("snippet.dlg_create_title")
				}).Style(s.FontSize(15.5), s.FontWeight(s.Semibold))
				RenderStudioHeaderRightControls(app, "snippet.dlg_create_title", 580, 0, app.TP("conn.close"), func() {
					d.EditOpen.Set(false)
				})
			})

			ui.Text(func() string { return app.T("snippet.dlg_subtitle") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

			// Row 1: Display Name + LSP Trigger Keyword
			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Grow(2), s.Basis(0), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("snippet.lbl_name") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(d.EditLabel).
						Placeholder(app.TP("snippet.lbl_name_ph")).
						Style(s.Width(s.Fill))
				})
				ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("snippet.lbl_trigger") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(d.EditTrigger).
						Placeholder(app.TP("snippet.lbl_trigger_ph")).
						Style(s.Font("monospace"), s.Width(s.Fill))
				})
			})

			// Row 2: Folder Path + Quick-Pick Folder Chips
			ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("snippet.lbl_folder") }).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
				ui.TextInput(d.EditFolder).
					Placeholder(app.TP("snippet.lbl_folder_ph")).
					Style(s.Width(s.Fill))
				ui.Dynamic(func() {
					folders := app.AllSnippetFoldersSorted()
					if len(folders) == 0 {
						return
					}
					curF := NormalizeFolderPath(d.EditFolder.Get())
					ui.Row().Style(s.Gap(4), s.Wrap(true), s.Padding(2, 0, 0, 0)).Children(func() {
						GhostPillButton("Root", app.TP("snippet.move_root"), curF == "", func() {
							d.EditFolder.Set("")
						})
						for _, fItem := range folders {
							fp := fItem
							GhostPillButton(fp, fp, curF == fp, func() {
								d.EditFolder.Set(fp)
							})
						}
					})
				})
			})

			// Row 3: Format + Line Ending + Description
			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Width(130), s.Shrink(0)).Children(func() {
					ui.Text(func() string { return app.T("snippet.lbl_mode") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					ui.Select(d.EditFormat, []string{"UTF-8 Text", "Hex Bytes"}).Style(s.Width(s.Fill))
				})
				ui.Column().Style(s.Gap(3), s.Width(120), s.Shrink(0)).Children(func() {
					ui.Text(func() string { return app.T("snippet.lbl_eol") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					ui.Select(d.EditEOL, []string{"lf", "crlf", "cr", "none"}).Style(s.Width(s.Fill))
				})
				ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("snippet.lbl_desc") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(d.EditDesc).
						Placeholder(app.TP("snippet.lbl_desc_ph")).
						Style(s.Width(s.Fill))
				})
			})

			// Row 4: Multi-line Payload Input
			ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return app.T("snippet.lbl_payload") }).
						Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					RenderPopupEditPillButton(app, app.TP("snippet.lbl_payload"), d.EditPayload, false, nil)
				})
				ui.TextArea(d.EditPayload).
					Placeholder(app.T("snip.payload_ph")).
					Style(s.Font("monospace"), s.Width(s.Fill), s.Height(84))
			})

			ui.Checkbox(d.EditAutoSend, app.T("snippet.lbl_autosend"))

			ui.Show(func() bool { return d.EditErr.Get() != "" }, func() {
				ui.Text(d.EditErr).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
				ui.Button(app.T("conn.cancel")).OnClick(func() {
					d.EditOpen.Set(false)
				})
				ui.PrimaryButton(app.T("quickbar.save")).OnClick(submitSnippet)
			})
		})
	})

	// 3. Parameterized Template Variable Prompt Modal (`{{var=default}}`)
	ui.DialogBase(d.VarPromptOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "snippet.var_dlg_title", 480, 0)
		panel.Style(s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.38)}))

		runExpanded := func() {
			qc := d.VarTargetSnippet.Peek()
			specs := d.VarSpecs.Peek()
			vals := make(map[string]string, len(specs))
			for _, sp := range specs {
				vals[sp.Name] = d.varSig(sp.Name, sp.DefaultValue).Peek()
			}
			expanded := ExpandSnippetVariables(qc.Payload, vals)
			noEnter := d.VarForceNoEnter.Peek()
			forceExec := d.VarForceExecute.Peek()
			d.VarPromptOpen.Set(false)
			if forceExec && !noEnter && !qc.IsHex {
				qc.AppendLF = true
				if qc.LineEnding == "" || qc.LineEnding == "none" {
					qc.LineEnding = "lf"
				}
			}
			app.dispatchResolvedQuickCommand(qc, expanded, noEnter, forceExec && !noEnter)
		}

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string {
					return app.T("snippet.var_dlg_title") + " — " + app.FormatSnippetLabelDisplay(d.VarTargetSnippet.Get())
				}).Style(s.FontSize(15), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				RenderStudioHeaderRightControls(app, "snippet.var_dlg_title", 480, 0, app.TP("conn.close"), func() {
					d.VarPromptOpen.Set(false)
				})
			})
			ui.Text(func() string { return app.T("snippet.var_dlg_sub") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

			ui.Dynamic(func() {
				specs := d.VarSpecs.Get()
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					for _, item := range specs {
						sp := item
						sig := d.varSig(sp.Name, sp.DefaultValue)
						ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
							ui.Text("{{" + sp.Name + "}}").
								Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
							ui.TextInput(sig).
								Placeholder(sp.DefaultValue).
								OnSubmit(runExpanded).
								Style(s.Font("monospace"), s.Width(s.Fill))
						})
					}
				})
			})

			// Live expanded command preview
			ui.Dynamic(func() {
				qc := d.VarTargetSnippet.Get()
				specs := d.VarSpecs.Get()
				vals := make(map[string]string, len(specs))
				for _, sp := range specs {
					vals[sp.Name] = d.varSig(sp.Name, sp.DefaultValue).Get()
				}
				preview := ExpandSnippetVariables(qc.Payload, vals)
				ui.Box().Style(
					s.Width(s.Fill),
					s.Padding(6, 10),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(preview).Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.Text))
				})
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
				ui.Button(app.T("conn.cancel")).OnClick(func() {
					d.VarPromptOpen.Set(false)
				})
				ui.PrimaryButton(app.T("snippet.var_run_btn")).OnClick(runExpanded)
			})
		})
	})

	// 4. Edit Before Send Modal (1-off edit + Send without Enter OR Send & Execute with Enter)
	ui.DialogBase(d.EditSendOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "snippet.edit_send_title", 540, 0)
		panel.Style(s.Shadow(s.BoxShadow{Y: 14, Blur: 36, Color: s.RGBA(0, 0, 0, 0.40)}))

		dispatchEdited := func(noEnter bool) {
			qc := d.EditSendTarget.Peek()
			edited := d.EditSendPayload.Peek()
			if d.EditSendAlsoSave.Peek() && qc.ID != "" && strings.TrimSpace(edited) != "" {
				updated := qc
				updated.Payload = edited
				app.SaveOrUpdateSnippet(updated)
			}
			d.EditSendOpen.Set(false)
			if !noEnter && !qc.IsHex {
				qc.AppendLF = true
				if qc.LineEnding == "" || qc.LineEnding == "none" {
					qc.LineEnding = "lf"
				}
			}
			app.dispatchResolvedQuickCommand(qc, edited, noEnter, !noEnter)
		}

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string {
					lbl := app.FormatSnippetLabelDisplay(d.EditSendTarget.Get())
					if lbl != "" {
						return app.T("snippet.edit_send_title") + " — " + lbl
					}
					return app.T("snippet.edit_send_title")
				}).Style(s.FontSize(15), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
				RenderStudioHeaderRightControls(app, "snippet.edit_send_title", 540, 0, app.TP("conn.close"), func() {
					d.EditSendOpen.Set(false)
				})
			})

			ui.Text(func() string { return app.T("snippet.edit_send_sub") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

			ui.TextArea(d.EditSendPayload).
				Placeholder(app.T("snip.payload_ph")).
				Style(s.Font("monospace"), s.Width(s.Fill), s.Height(106))

			ui.Dynamic(func() {
				_ = app.Locale.Get()
				if d.EditSendTarget.Get().ID != "" {
					ui.Checkbox(d.EditSendAlsoSave, app.T("snippet.edit_send_save_chk"))
				}
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Wrap(true), s.Width(s.Fill), s.Padding(4, 0, 0, 0)).Children(func() {
				ui.Button(app.T("conn.cancel")).OnClick(func() {
					d.EditSendOpen.Set(false)
				})
				ui.Button(app.T("snippet.btn_send_no_enter")).OnClick(func() {
					dispatchEdited(true)
				})
				ui.PrimaryButton(app.T("snippet.btn_send_exec")).OnClick(func() {
					dispatchEdited(false)
				})
			})
		})
	})
}
