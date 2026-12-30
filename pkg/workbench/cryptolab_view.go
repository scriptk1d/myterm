// SPDX-License-Identifier: MIT
// Copyright (c) 2026 scriptk1d
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file cryptolab_view.go
 * @brief Resizable Main-View Visual Cryptographic & Encoding Pipeline Workbench (`TabKindCrypto`, 82 operations
 *        across 7 categories, Magic format auto-detection, 1-click presets, 1-click reversible pipeline inversion,
 *        live Auto-Run with zero focus loss, per-step execution trace, and Keyring bridge) plus the Console Terminal
 *        Selected-Fragment Quick Transform Dialog.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/cryptolab"
	"myterm/pkg/keyring"
	"myterm/pkg/vault"
)

type visualCryptoStep struct {
	ID         string
	OpID       string
	Disabled   *ui.Signal[bool]
	ParamSigs  map[string]*ui.Signal[string]
	BoolSigs   map[string]*ui.Signal[bool]
	TraceBadge *ui.Signal[string]
	TraceErr   *ui.Signal[string]
}

// CryptoLabStudioState holds reactive UI signals for a Cryptographic & Encoding Pipeline Workbench instance.
type CryptoLabStudioState struct {
	Open           *ui.Signal[bool]
	PaletteOpen    *ui.Signal[bool]
	BoundTabID     *ui.Signal[string]
	SearchQuery    *ui.Signal[string]
	ActiveCategory *ui.Signal[string] // "all" | CategoryID
	PresetChoice   *ui.Signal[string]
	SaveRecipeName *ui.Signal[string]
	ShowSaveBar    *ui.Signal[bool]
	AutoBake       *ui.Signal[bool]

	InputText     *ui.Signal[string]
	OutputText    *ui.Signal[string]
	OutputHexText *ui.Signal[string]
	TraceReport   *ui.Signal[string]
	InputFormat   *ui.Signal[string] // "utf8" | "hex" | "base64" | "hexdump"
	OutputFormat  *ui.Signal[string] // "utf8" | "hex" | "base64" | "hexdump"
	OutputViewTab *ui.Signal[string] // "utf8" | "hex" | "trace"
	InputStats    *ui.Signal[string]
	OutputStats   *ui.Signal[string]
	BakeErr       *ui.Signal[string]
	StatusMsg     *ui.Signal[string]

	MagicRev     *ui.Signal[uint64]
	StepsRev     *ui.Signal[uint64]
	RecipesRev   *ui.Signal[uint64]
	SaveToKrOpen *ui.Signal[bool]
	SaveToKrName *ui.Signal[string]
	SaveToKrKind *ui.Signal[string]

	mu               sync.Mutex
	steps            []*visualCryptoStep
	lastRawOut       []byte
	rawInOverride    []byte
	rawInDisplaySnap string
	magicList        []cryptolab.MagicSuggestion
	savedRecipes []vault.StoredCryptoRecipe
	stepSeq      atomic.Uint64
}

var appCryptoLabMap sync.Map   // map[*AppState]*CryptoLabStudioState
var appQuickCryptoMap sync.Map // map[*AppState]*CryptoLabStudioState

func newCryptoLabStudioState() *CryptoLabStudioState {
	return &CryptoLabStudioState{
		Open:           ui.NewSignal(false),
		PaletteOpen:    ui.NewSignal(true),
		BoundTabID:     ui.NewSignal(""),
		SearchQuery:    ui.NewSignal(""),
		ActiveCategory: ui.NewSignal("all"),
		PresetChoice:   ui.NewSignal(""),
		SaveRecipeName: ui.NewSignal(""),
		ShowSaveBar:    ui.NewSignal(false),
		AutoBake:       ui.NewSignal(false),
		InputText:      ui.NewSignal(""),
		OutputText:     ui.NewSignal(""),
		OutputHexText:  ui.NewSignal(""),
		TraceReport:    ui.NewSignal(""),
		InputFormat:    ui.NewSignal("utf8"),
		OutputFormat:   ui.NewSignal("utf8"),
		OutputViewTab:  ui.NewSignal("utf8"),
		InputStats:     ui.NewSignal("0 B"),
		OutputStats:    ui.NewSignal("0 B · 0.00 bits/B"),
		BakeErr:        ui.NewSignal(""),
		StatusMsg:      ui.NewSignal(""),
		MagicRev:       ui.NewSignal[uint64](1),
		StepsRev:       ui.NewSignal[uint64](1),
		RecipesRev:     ui.NewSignal[uint64](1),
		SaveToKrOpen:   ui.NewSignal(false),
		SaveToKrName:   ui.NewSignal(""),
		SaveToKrKind:   ui.NewSignal(keyring.KindPassword),
	}
}

// HasCryptoLabState reports whether the primary CryptoLabStudioState has been initialized for app.
func (a *AppState) HasCryptoLabState() bool {
	if a == nil {
		return false
	}
	_, ok := appCryptoLabMap.Load(a)
	return ok
}

// HasQuickCryptoState reports whether the Quick Selection CryptoLabStudioState has been initialized for app.
func (a *AppState) HasQuickCryptoState() bool {
	if a == nil {
		return false
	}
	_, ok := appQuickCryptoMap.Load(a)
	return ok
}

// IsQuickCryptoOpenPeek reports whether the Quick Selection Crypto popup is currently open without allocating state.
func (a *AppState) IsQuickCryptoOpenPeek() bool {
	if a == nil {
		return false
	}
	if v, ok := appQuickCryptoMap.Load(a); ok {
		return v.(*CryptoLabStudioState).Open.Peek()
	}
	return false
}

// CryptoLabState returns the primary per-AppState CryptoLabStudioState bound to the Main-View `TabKindCrypto` tab.
func (a *AppState) CryptoLabState() *CryptoLabStudioState {
	if a == nil {
		return newCryptoLabStudioState()
	}
	if v, ok := appCryptoLabMap.Load(a); ok {
		return v.(*CryptoLabStudioState)
	}
	created := newCryptoLabStudioState()
	actual, loaded := appCryptoLabMap.LoadOrStore(a, created)
	if !loaded {
		a.bumpLazyStudiosRev()
	}
	return actual.(*CryptoLabStudioState)
}

// QuickCryptoState returns the isolated per-AppState CryptoLabStudioState for the Terminal Selected-Fragment Quick Popup.
func (a *AppState) QuickCryptoState() *CryptoLabStudioState {
	if a == nil {
		return newCryptoLabStudioState()
	}
	if v, ok := appQuickCryptoMap.Load(a); ok {
		return v.(*CryptoLabStudioState)
	}
	created := newCryptoLabStudioState()
	actual, loaded := appQuickCryptoMap.LoadOrStore(a, created)
	if !loaded {
		a.bumpLazyStudiosRev()
	}
	return actual.(*CryptoLabStudioState)
}

func (a *AppState) findPrimaryCryptoLabTab() *TabSession {
	if a == nil {
		return nil
	}
	primary := a.CryptoLabState()
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindCrypto && (t.CryptoState == nil || t.CryptoState == primary) {
			return t
		}
	}
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindCrypto {
			return t
		}
	}
	return nil
}

// OpenCryptoLabTab opens or focuses the full resizable Main-View `TabKindCrypto` workspace tab.
func (a *AppState) OpenCryptoLabTab(seedInput string) *TabSession {
	if a == nil {
		return nil
	}
	st := a.CryptoLabState()
	if seedInput != "" {
		st.InputText.Set(seedInput)
	}
	st.BakeNow()
	st.Open.Set(true)

	if existing := a.findPrimaryCryptoLabTab(); existing != nil {
		if existing.CryptoState == nil {
			existing.CryptoState = st
		}
		a.SetActiveTab(existing.ID)
		return existing
	}

	tab := a.newBlankTab(a.TP("clab.title"), a.TP("clab.subtitle"), "crypto://workbench", "#8b5cf6", ViewModeVT)
	tab.Kind = TabKindCrypto
	tab.CryptoState = st
	tab.StateText.Set("crypto")
	a.mountTab(tab)
	return tab
}

// OpenNewCryptoLabTab creates an additional independent Main-View `TabKindCrypto` tab (for side-by-side split comparison).
func (a *AppState) OpenNewCryptoLabTab(seedInput string) *TabSession {
	if a == nil {
		return nil
	}
	st := newCryptoLabStudioState()
	// Copy saved custom recipes into the secondary tab state
	primary := a.CryptoLabState()
	primary.mu.Lock()
	st.savedRecipes = append([]vault.StoredCryptoRecipe(nil), primary.savedRecipes...)
	primary.mu.Unlock()
	if seedInput != "" {
		st.InputText.Set(seedInput)
	}
	st.BakeNow()
	st.Open.Set(true)

	idx := 1
	for _, t := range a.Tabs.Peek() {
		if t != nil && t.Kind == TabKindCrypto {
			idx++
		}
	}
	title := fmt.Sprintf("%s #%d", a.TP("clab.title"), idx)
	tab := a.newBlankTab(title, a.TP("clab.subtitle"), "crypto://workbench", "#8b5cf6", ViewModeVT)
	tab.Kind = TabKindCrypto
	tab.CryptoState = st
	tab.StateText.Set("crypto")
	a.mountTab(tab)
	return tab
}

// OpenCryptoLabStudio opens the Cryptographic & Encoding Workbench directly in the resizable Main Workspace View (`TabKindCrypto`).
func (a *AppState) OpenCryptoLabStudio(seedInput string) {
	_ = a.OpenCryptoLabTab(seedInput)
}

// SyncCryptoLabTabLifecycle keeps `CryptoLabState().Open` and the primary Main-View `TabKindCrypto` tab synchronized.
func SyncCryptoLabTabLifecycle(app *AppState) {
	if app == nil {
		return
	}
	st := app.CryptoLabState()
	wasOpen := false
	ui.Effect(func() {
		openNow := st.Open.Get()
		if openNow && !wasOpen {
			if app.findPrimaryCryptoLabTab() == nil {
				_ = app.OpenCryptoLabTab("")
			}
		} else if !openNow && wasOpen {
			for _, t := range app.Tabs.Peek() {
				if t != nil && t.Kind == TabKindCrypto && (t.CryptoState == nil || t.CryptoState == st) {
					app.CloseTab(t.ID)
				}
			}
		}
		wasOpen = openNow
	})
}

// ResolveTerminalSelectionText extracts highlighted terminal text from tab (checking live VT selection first,
// then cached LastSelectedText, then prompt prefix).
func (a *AppState) ResolveTerminalSelectionText(tab *TabSession) string {
	if tab == nil {
		return ""
	}
	if tab.Term != nil {
		if txt, ok := tab.Term.SelectedText(); ok && strings.TrimSpace(txt) != "" {
			if tab.LastSelectedText != nil {
				tab.LastSelectedText.Set(txt)
			}
			return txt
		}
	}
	if tab.LastSelectedText != nil {
		if cached := tab.LastSelectedText.Peek(); strings.TrimSpace(cached) != "" {
			return cached
		}
	}
	return ""
}

// OpenQuickSelectionCryptoFromTab captures the active selection (or clipboard fallback) from tab and opens the Quick Transform Popup.
func (a *AppState) OpenQuickSelectionCryptoFromTab(tab *TabSession) {
	if a == nil {
		return
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	sel := a.ResolveTerminalSelectionText(tab)
	if sel == "" && tab != nil && tab.TermPromptPrefix != nil {
		sel = strings.TrimSpace(tab.TermPromptPrefix.Peek())
	}
	a.OpenQuickSelectionCryptoDialog(tab, sel, nil)
}

// OpenQuickSelectionCryptoDialog opens the resizable Terminal Selected-Fragment Quick Transform Dialog pre-populated with seedText and optional steps.
func (a *AppState) OpenQuickSelectionCryptoDialog(tab *TabSession, seedText string, steps []cryptolab.RecipeStep) {
	if a == nil {
		return
	}
	qst := a.QuickCryptoState()
	// Sync custom saved recipes from primary state
	pst := a.CryptoLabState()
	pst.mu.Lock()
	qst.savedRecipes = append([]vault.StoredCryptoRecipe(nil), pst.savedRecipes...)
	pst.mu.Unlock()
	qst.RecipesRev.Update(func(v uint64) uint64 { return v + 1 })

	if tab != nil {
		qst.BoundTabID.Set(tab.ID)
	} else if cur := a.ActiveTab(); cur != nil && cur.Kind == TabKindSession {
		qst.BoundTabID.Set(cur.ID)
	}
	qst.InputText.Set(seedText)
	if len(steps) > 0 {
		qst.ApplyRecipeSteps(steps)
	} else {
		qst.BakeNow()
	}
	qst.StatusMsg.Set("")
	qst.Open.Set(true)
}

// LoadCryptoRecipesFromVault restores saved custom recipes from vault.Payload.
func (a *AppState) LoadCryptoRecipesFromVault(recipes []vault.StoredCryptoRecipe) {
	if a == nil {
		return
	}
	st := a.CryptoLabState()
	st.mu.Lock()
	st.savedRecipes = append([]vault.StoredCryptoRecipe(nil), recipes...)
	st.mu.Unlock()
	st.RecipesRev.Update(func(v uint64) uint64 { return v + 1 })
}

// SnapshotCryptoRecipesForVault returns a copy of user-saved Crypto Workbench recipes for vault persistence.
func (a *AppState) SnapshotCryptoRecipesForVault() []vault.StoredCryptoRecipe {
	if a == nil {
		return nil
	}
	v, ok := appCryptoLabMap.Load(a)
	if !ok {
		return nil
	}
	st := v.(*CryptoLabStudioState)
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]vault.StoredCryptoRecipe, len(st.savedRecipes))
	copy(out, st.savedRecipes)
	return out
}

func (st *CryptoLabStudioState) buildVisualStep(rs cryptolab.RecipeStep) *visualCryptoStep {
	spec, _ := cryptolab.LookupOp(rs.OpID)
	id := rs.ID
	if id == "" {
		id = fmt.Sprintf("step-%d", st.stepSeq.Add(1))
	}
	vs := &visualCryptoStep{
		ID:         id,
		OpID:       rs.OpID,
		Disabled:   ui.NewSignal(rs.Disabled),
		ParamSigs:  make(map[string]*ui.Signal[string], len(spec.Params)),
		BoolSigs:   make(map[string]*ui.Signal[bool], len(spec.Params)),
		TraceBadge: ui.NewSignal(""),
		TraceErr:   ui.NewSignal(""),
	}
	for _, p := range spec.Params {
		val := p.Default
		if rs.Params != nil {
			if override, ok := rs.Params[p.Key]; ok {
				val = override
			}
		}
		if p.Kind == cryptolab.ParamBool {
			bVal := strings.EqualFold(val, "true") || val == "1"
			vs.BoolSigs[p.Key] = ui.NewSignal(bVal)
		} else {
			vs.ParamSigs[p.Key] = ui.NewSignal(val)
		}
	}
	return vs
}

// AppendOperation appends opID with default parameters to the active pipeline and runs Auto-Run.
func (st *CryptoLabStudioState) AppendOperation(opID string) {
	if _, ok := cryptolab.LookupOp(opID); !ok {
		return
	}
	vs := st.buildVisualStep(cryptolab.RecipeStep{OpID: opID})
	st.mu.Lock()
	st.steps = append(st.steps, vs)
	st.mu.Unlock()
	st.StepsRev.Update(func(v uint64) uint64 { return v + 1 })
	if st.AutoBake.Peek() {
		st.BakeNow()
	}
}

// ApplyRecipeSteps replaces the current pipeline with steps and runs BakeNow.
func (st *CryptoLabStudioState) ApplyRecipeSteps(steps []cryptolab.RecipeStep) {
	vis := make([]*visualCryptoStep, 0, len(steps))
	for _, rs := range steps {
		if _, ok := cryptolab.LookupOp(rs.OpID); ok {
			vis = append(vis, st.buildVisualStep(rs))
		}
	}
	st.mu.Lock()
	st.steps = vis
	st.mu.Unlock()
	st.StepsRev.Update(func(v uint64) uint64 { return v + 1 })
	st.BakeNow()
}

// SnapshotRecipeSteps exports the current visual pipeline into serializable cryptolab.RecipeStep items.
func (st *CryptoLabStudioState) SnapshotRecipeSteps() []cryptolab.RecipeStep {
	st.mu.Lock()
	cur := append([]*visualCryptoStep(nil), st.steps...)
	st.mu.Unlock()

	out := make([]cryptolab.RecipeStep, 0, len(cur))
	for _, vs := range cur {
		params := make(map[string]string, len(vs.ParamSigs)+len(vs.BoolSigs))
		for k, sig := range vs.ParamSigs {
			params[k] = sig.Peek()
		}
		for k, sig := range vs.BoolSigs {
			if sig.Peek() {
				params[k] = "true"
			} else {
				params[k] = "false"
			}
		}
		out = append(out, cryptolab.RecipeStep{
			ID:       vs.ID,
			OpID:     vs.OpID,
			Params:   params,
			Disabled: vs.Disabled.Peek(),
		})
	}
	return out
}

// InvertActiveRecipe reverses the pipeline order and swaps every operation with its inverse (e.g. Encrypt <-> Decrypt).
func (st *CryptoLabStudioState) InvertActiveRecipe(app *AppState) bool {
	cur := st.SnapshotRecipeSteps()
	if len(cur) == 0 {
		return false
	}
	inv, ok := cryptolab.InvertRecipe(cur)
	if !ok {
		st.BakeErr.Set(app.TP("clab.err_not_invertible"))
		return false
	}
	st.ApplyRecipeSteps(inv)
	st.StatusMsg.Set(app.TP("clab.msg_inverted"))
	return true
}

// BakeNow executes the active recipe pipeline against InputText and updates output, hex dump, magic detector, and per-step traces.
// SetRawInputBytes sets InputText while preserving exact raw non-UTF-8 / NUL-containing binary bytes for pipeline execution.
func (st *CryptoLabStudioState) SetRawInputBytes(b []byte) {
	if len(b) == 0 {
		st.mu.Lock()
		st.rawInOverride = nil
		st.rawInDisplaySnap = ""
		st.mu.Unlock()
		st.InputText.Set("")
		st.InputStats.Set("0 B")
		return
	}
	inFmt := "utf8"
	if st.InputFormat != nil {
		inFmt = st.InputFormat.Peek()
	}
	if inFmt != "" && inFmt != "utf8" {
		formatted := FormatCryptoStudioBytes(b, inFmt)
		st.mu.Lock()
		st.rawInOverride = append([]byte(nil), b...)
		st.rawInDisplaySnap = formatted
		st.mu.Unlock()
		st.InputText.Set(formatted)
		st.InputStats.Set(fmt.Sprintf("%d B", len(b)))
		return
	}
	if !bytes.ContainsRune(b, 0) && isValidDisplayUTF8(b) {
		st.mu.Lock()
		st.rawInOverride = nil
		st.rawInDisplaySnap = ""
		st.mu.Unlock()
		st.InputText.Set(string(b))
		st.InputStats.Set(fmt.Sprintf("%d B", len(b)))
		return
	}
	disp := cryptolab.FormatBinaryTextPreview(b, 65536)
	st.mu.Lock()
	st.rawInOverride = append([]byte(nil), b...)
	st.rawInDisplaySnap = disp
	st.mu.Unlock()
	st.InputText.Set(disp)
	st.InputStats.Set(fmt.Sprintf("%d B", len(b)))
}

// DecodeCryptoStudioInput decodes text from the workbench input editor according to format.
func DecodeCryptoStudioInput(rawText string, format string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "utf8":
		return []byte(rawText), nil
	case "hex":
		if strings.TrimSpace(rawText) == "" {
			return []byte{}, nil
		}
		return cryptolab.DecodeHexMultiFormat([]byte(rawText), "raw")
	case "hexdump":
		if strings.TrimSpace(rawText) == "" {
			return []byte{}, nil
		}
		return cryptolab.DecodeHexMultiFormat([]byte(rawText), "hexdump")
	case "base64":
		cleaned := strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			default:
				return r
			}
		}, rawText)
		if cleaned == "" {
			return []byte{}, nil
		}
		if b, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
			return b, nil
		}
		if b, err := base64.RawStdEncoding.DecodeString(cleaned); err == nil {
			return b, nil
		}
		if b, err := base64.URLEncoding.DecodeString(cleaned); err == nil {
			return b, nil
		}
		return base64.RawURLEncoding.DecodeString(cleaned)
	default:
		return []byte(rawText), nil
	}
}

// FormatCryptoStudioBytes formats raw bytes into the selected display representation.
func FormatCryptoStudioBytes(raw []byte, format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "hex":
		return hex.EncodeToString(raw)
	case "base64":
		return base64.StdEncoding.EncodeToString(raw)
	case "hexdump":
		return string(cryptolab.FormatHexdump(raw, "canonical", false))
	default:
		if len(raw) == 0 {
			return ""
		}
		if !bytes.ContainsRune(raw, 0) && isValidDisplayUTF8(raw) {
			return string(raw)
		}
		return cryptolab.FormatBinaryTextPreview(raw, 65536)
	}
}

func (st *CryptoLabStudioState) updateInputStats() {
	rawText := st.InputText.Peek()
	inFmt := "utf8"
	if st.InputFormat != nil {
		inFmt = st.InputFormat.Peek()
	}
	st.mu.Lock()
	hasOverride := len(st.rawInOverride) > 0 && rawText == st.rawInDisplaySnap
	overrideLen := len(st.rawInOverride)
	st.mu.Unlock()
	if hasOverride {
		st.InputStats.Set(fmt.Sprintf("%d B", overrideLen))
		return
	}
	b, err := DecodeCryptoStudioInput(rawText, inFmt)
	if err != nil {
		st.InputStats.Set("err")
		return
	}
	st.InputStats.Set(fmt.Sprintf("%d B", len(b)))
}

func (st *CryptoLabStudioState) refreshFormattedOutput(raw []byte) {
	outFmt := "utf8"
	if st.OutputFormat != nil {
		outFmt = st.OutputFormat.Peek()
	}
	switch outFmt {
	case "hex":
		st.OutputText.Set(hex.EncodeToString(raw))
	case "base64":
		st.OutputText.Set(base64.StdEncoding.EncodeToString(raw))
	case "hexdump":
		slice := raw
		trunc := false
		if len(slice) > 32768 {
			slice = slice[:32768]
			trunc = true
		}
		hv := string(cryptolab.FormatHexdump(slice, "canonical", false))
		if trunc {
			hv += "\n... (truncated at 32 KiB in preview; use Save File to export all bytes)"
		}
		st.OutputText.Set(hv)
	default:
		st.OutputText.Set(FormatCryptoStudioBytes(raw, "utf8"))
	}
	hexSlice := raw
	hexTrunc := false
	if len(hexSlice) > 32768 {
		hexSlice = hexSlice[:32768]
		hexTrunc = true
	}
	hexView := string(cryptolab.FormatHexdump(hexSlice, "canonical", false))
	if hexTrunc {
		hexView += "\n... (truncated at 32 KiB in preview; use Save File to export all bytes)"
	}
	st.OutputHexText.Set(hexView)
}

func (st *CryptoLabStudioState) setOutputFormat(fmtID string) {
	if st.OutputFormat != nil {
		st.OutputFormat.Set(fmtID)
	}
	if st.OutputViewTab.Peek() == "trace" {
		st.OutputViewTab.Set("utf8")
	}
	st.mu.Lock()
	raw := append([]byte(nil), st.lastRawOut...)
	st.mu.Unlock()
	st.refreshFormattedOutput(raw)
}

// SwapInputAndOutput losslessly swaps raw input and output byte streams along with their selected formats.
func (st *CryptoLabStudioState) SwapInputAndOutput() {
	oldInFmt := "utf8"
	if st.InputFormat != nil {
		oldInFmt = st.InputFormat.Peek()
	}
	oldOutFmt := "utf8"
	if st.OutputFormat != nil {
		oldOutFmt = st.OutputFormat.Peek()
	}
	curInText := st.InputText.Peek()

	st.mu.Lock()
	var oldInBytes []byte
	var inErr error
	if len(st.rawInOverride) > 0 && curInText == st.rawInDisplaySnap {
		oldInBytes = append([]byte(nil), st.rawInOverride...)
	} else {
		oldInBytes, inErr = DecodeCryptoStudioInput(curInText, oldInFmt)
	}
	oldOutBytes := append([]byte(nil), st.lastRawOut...)
	st.mu.Unlock()

	if inErr != nil {
		st.BakeErr.Set(inErr.Error())
		return
	}
	if len(oldOutBytes) == 0 && st.OutputText.Peek() != "" {
		if decodedOut, err := DecodeCryptoStudioInput(st.OutputText.Peek(), oldOutFmt); err == nil {
			oldOutBytes = decodedOut
		}
	}

	newInFmt := oldOutFmt
	newOutFmt := oldInFmt
	if newInFmt == "utf8" && len(oldOutBytes) > 0 && (bytes.ContainsRune(oldOutBytes, 0) || !isValidDisplayUTF8(oldOutBytes)) {
		newInFmt = "hex"
	}

	newInText := FormatCryptoStudioBytes(oldOutBytes, newInFmt)
	st.mu.Lock()
	if newInFmt == "utf8" {
		st.rawInOverride = nil
		st.rawInDisplaySnap = ""
	} else {
		st.rawInOverride = append([]byte(nil), oldOutBytes...)
		st.rawInDisplaySnap = newInText
	}
	st.lastRawOut = append([]byte(nil), oldInBytes...)
	st.mu.Unlock()

	if st.InputFormat != nil {
		st.InputFormat.Set(newInFmt)
	}
	st.InputText.Set(newInText)
	if st.OutputFormat != nil {
		st.OutputFormat.Set(newOutFmt)
	}
	if st.OutputViewTab.Peek() == "trace" {
		st.OutputViewTab.Set("utf8")
	}
	st.refreshFormattedOutput(oldInBytes)
	st.InputStats.Set(fmt.Sprintf("%d B", len(oldOutBytes)))
	st.OutputStats.Set(fmt.Sprintf("%d B", len(oldInBytes)))
	st.BakeErr.Set("")
}

func isValidDisplayUTF8(b []byte) bool {
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return strings.ToValidUTF8(string(b), "\ufffd") == string(b)
}

func (st *CryptoLabStudioState) BakeNow() {
	curText := st.InputText.Peek()
	inFmt := "utf8"
	if st.InputFormat != nil {
		inFmt = st.InputFormat.Peek()
	}
	st.mu.Lock()
	var rawIn []byte
	var decodeErr error
	if len(st.rawInOverride) > 0 && curText == st.rawInDisplaySnap {
		rawIn = append([]byte(nil), st.rawInOverride...)
	} else {
		st.rawInOverride = nil
		st.rawInDisplaySnap = ""
		rawIn, decodeErr = DecodeCryptoStudioInput(curText, inFmt)
	}
	st.mu.Unlock()
	if decodeErr != nil {
		st.InputStats.Set("err")
		st.BakeErr.Set("input format (" + inFmt + "): " + decodeErr.Error())
		return
	}
	st.InputStats.Set(fmt.Sprintf("%d B", len(rawIn)))

	// Run non-destructive Magic format detection on raw input
	magics := cryptolab.DetectMagic(rawIn)
	st.mu.Lock()
	st.magicList = magics
	visSteps := append([]*visualCryptoStep(nil), st.steps...)
	st.mu.Unlock()
	st.MagicRev.Update(func(v uint64) uint64 { return v + 1 })

	steps := st.SnapshotRecipeSteps()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	res, err := cryptolab.Bake(ctx, rawIn, steps)
	st.mu.Lock()
	st.lastRawOut = res.Output
	st.mu.Unlock()

	for _, vs := range visSteps {
		vs.TraceBadge.Set("")
		vs.TraceErr.Set("")
	}

	var traceLines []string
	for _, tr := range res.Traces {
		if tr.StepIndex >= 0 && tr.StepIndex < len(visSteps) {
			vs := visSteps[tr.StepIndex]
			if tr.Err != "" {
				vs.TraceErr.Set(tr.Err)
			} else {
				vs.TraceBadge.Set(fmt.Sprintf("%d B · %d us", tr.OutputLen, tr.DurationMicros))
			}
		}
		line := fmt.Sprintf("#%d [%s] -> %d B (%d us)", tr.StepIndex+1, tr.OpName, tr.OutputLen, tr.DurationMicros)
		if tr.Err != "" {
			line += " ERROR: " + tr.Err
		} else if tr.OutputPreview != "" {
			preview := strings.ReplaceAll(tr.OutputPreview, "\n", "\\n")
			if len(preview) > 120 {
				preview = preview[:120] + "..."
			}
			line += "\n    " + preview
		}
		traceLines = append(traceLines, line)
	}
	st.TraceReport.Set(strings.Join(traceLines, "\n\n"))

	if err != nil {
		st.BakeErr.Set(err.Error())
		return
	}
	st.BakeErr.Set("")
	st.refreshFormattedOutput(res.Output)
	st.OutputStats.Set(fmt.Sprintf("%d B · %.2f bits/B · %d us", len(res.Output), res.EntropyBitsPerByte, res.TotalMicros))
}

func cryptoOpDisplayName(app *AppState, spec cryptolab.OpSpec) string {
	key := cryptolab.OpNameKey(spec.ID)
	t := app.T(key)
	if t != "" && t != key {
		return t
	}
	return spec.Name
}

func cryptoParamDisplayLabel(app *AppState, p cryptolab.ParamSpec) string {
	key := "clab.param." + p.Key
	t := app.T(key)
	if t != "" && t != key {
		return t
	}
	return p.Label
}

func cryptoCategoryDisplayName(app *AppState, cat cryptolab.CategoryInfo) string {
	t := app.T(cat.LabelKey)
	if t != "" && t != cat.LabelKey {
		return t
	}
	return cat.Label
}

// ============================================================================
// 1. Resizable Main-View Crypto & Encoding Workbench Tab (`TabKindCrypto`)
// ============================================================================

// RenderCryptoLabTab mounts the full-window resizable Cryptographic & Encoding Workbench inside a Center Workspace Tab or Split Pane.
func RenderCryptoLabTab(app *AppState, tab *TabSession) {
	if app == nil {
		return
	}
	st := app.CryptoLabState()
	if tab != nil && tab.CryptoState != nil {
		st = tab.CryptoState
	}

	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.MinHeight(0),
		s.Padding(10, 12),
		s.Gap(8),
		s.Background(s.Palette.Surface),
	).Children(func() {
		// Main-View Workbench Top Header Bar (with Palette Toggle, New Crypto Tab, and Keyring Bridge)
		ui.Row().Style(
			s.Justify(s.SpaceBetween),
			s.Align(s.Center),
			s.Gap(8),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
				ui.Icon(IconCrypto).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
				ui.Text(func() string { return app.T("clab.title") }).
					Style(s.FontSize(13.5), s.FontWeight(s.Bold), s.SingleLine(true))
				InfoHelpPopover(app, func() string { return app.T("clab.subtitle") })
				ui.Dynamic(func() {
					pOpen := st.PaletteOpen.Get()
					GhostPillButton(app.T("clab.toggle_palette"), app.TP("clab.toggle_palette"), pOpen, func() {
						st.PaletteOpen.Update(func(v bool) bool { return !v })
					})
				})
			})
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
				SecondaryButton(func() string { return "+ " + app.T("clab.new_tab_btn") }, func() {
					_ = app.OpenNewCryptoLabTab("")
				})
				SecondaryButton(func() string { return app.T("clab.open_keyring_btn") }, func() {
					app.OpenKeyringStudio("vaults")
				})
			})
		})

		renderCryptoWorkbenchCoreBody(app, st, nil)
	})
}

// ============================================================================
// 2. Console Terminal Selected-Fragment Quick Transform Dialog
// ============================================================================

// RenderQuickSelectionCryptoDialog mounts the resizable Quick Transform Popup for processing selected terminal fragments.
func RenderQuickSelectionCryptoDialog(app *AppState) {
	if app == nil {
		return
	}
	qst := app.QuickCryptoState()

	ui.DialogBase(qst.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "clab.quick_title", 1140, 660)

		ui.Column().Style(s.Gap(8), s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
			RenderUnifiedStudioHeader(app, IconCrypto, "clab.quick_title", "clab.quick_subtitle", func() {
				// 1-Click Recapture Selection from Bound Terminal
				SecondaryButtonSM(app.T("clab.quick_recapture"), func() {
					var target *TabSession
					if bid := qst.BoundTabID.Peek(); bid != "" {
						target = app.findTabByID(bid)
					}
					if target == nil {
						target = app.ActiveTab()
					}
					if sel := app.ResolveTerminalSelectionText(target); sel != "" {
						qst.InputText.Set(sel)
						qst.BakeNow()
						qst.StatusMsg.Set(app.TP("clab.quick_captured_ok"))
					}
				})
				// Promote current input + active recipe steps into full Main-View Workbench Tab
				ui.Button(func() string { return app.T("clab.quick_promote_main") }).
					Style(s.FontSize(11), s.Shrink(0)).
					OnClick(func() {
						inTxt := qst.InputText.Peek()
						steps := qst.SnapshotRecipeSteps()
						qst.Open.Set(false)
						mainTab := app.OpenCryptoLabTab(inTxt)
						if mainTab != nil && mainTab.CryptoState != nil && len(steps) > 0 {
							mainTab.CryptoState.ApplyRecipeSteps(steps)
						}
					})
			}, func() {
				qst.Open.Set(false)
			})

			renderCryptoWorkbenchCoreBody(app, qst, func() {
				// Extra Terminal Output Actions inside Output Pane Header
				ui.PrimaryButton(func() string { return app.T("clab.quick_send_to_term") }).
					Style(s.Height(22), s.Padding(0, 8), s.FontSize(10.5), s.Shrink(0)).
					OnClick(func() {
						outTxt := qst.OutputText.Peek()
						if outTxt == "" {
							return
						}
						var target *TabSession
						if bid := qst.BoundTabID.Peek(); bid != "" {
							target = app.findTabByID(bid)
						}
						if target == nil {
							target = app.ActiveTab()
						}
						if target == nil || target.Kind != TabKindSession {
							app.CopyTextToClipboard(outTxt)
							qst.StatusMsg.Set(app.TP("kr.msg_copied"))
							return
						}
						qst.Open.Set(false)
						app.SetActiveTab(target.ID)
						if app.InterceptOrAllowPaste(target, outTxt, false) {
							return
						}
						if target.Term != nil {
							target.Term.Paste(outTxt)
						} else {
							app.dispatchBytesWithSync(target, []byte(outTxt))
						}
					})
			})

			RenderStudioResizeCornerGrip(app, "clab.quick_title", 1140, 660)
		})
	})
}

// RenderCryptoLabStudioDialog is retained as a no-op alias so legacy callers compile cleanly;
// direct Crypto Workbench opens in Main View (`TabKindCrypto`) while terminal selection uses `RenderQuickSelectionCryptoDialog`.
func RenderCryptoLabStudioDialog(app *AppState) {
	if app == nil {
		return
	}
	ui.Show(func() bool {
		_ = app.lazyStudiosRev.Get()
		return app.HasCryptoLabState()
	}, func() {
		SyncCryptoLabTabLifecycle(app)
	})
	ui.Show(func() bool {
		_ = app.lazyStudiosRev.Get()
		return app.HasQuickCryptoState()
	}, func() {
		RenderQuickSelectionCryptoDialog(app)
	})
}

func renderCryptoWorkbenchCoreBody(app *AppState, st *CryptoLabStudioState, extraOutputActions func()) {
	// 1. Top Quick Preset, Invert, Auto-Run & Save Toolbar
	renderCryptoLabTopToolbar(app, st)

	// 2. Smart Magic Auto-Detect Suggestion Banner
	ui.Dynamic(func() {
		_ = st.MagicRev.Get()
		_ = app.Locale.Get()
		st.mu.Lock()
		magics := append([]cryptolab.MagicSuggestion(nil), st.magicList...)
		st.mu.Unlock()
		if len(magics) == 0 {
			return
		}
		ui.Row().Style(
			s.Gap(6), s.Align(s.Center), s.Wrap(true),
			s.Padding(5, 10), s.Radius(4),
			s.Background(s.RGBA(59, 130, 246, 0.12)),
			s.BorderWidth(1), s.BorderColor(s.Palette.Accent),
			s.Width(s.Fill),
		).Children(func() {
			ui.Icon(IconBolt).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
			ui.Text(app.T("clab.magic_detected")).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.Shrink(0))
			limit := len(magics)
			if limit > 3 {
				limit = 3
			}
			for i := 0; i < limit; i++ {
				m := magics[i]
				GhostPillButton(m.Label, m.Preview, true, func() {
					st.ApplyRecipeSteps(m.Steps)
				})
			}
		})
	})

	// Optional Save-Recipe Inline Bar
	ui.Show(st.ShowSaveBar, func() {
		ui.Row().Style(
			s.Gap(6), s.Align(s.Center), s.Padding(6, 10), s.Radius(4),
			s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			s.Width(s.Fill),
		).Children(func() {
			ui.TextInput(st.SaveRecipeName).Placeholder(app.TP("clab.save_recipe_ph")).Style(s.Grow(1), s.MinWidth(0))
			ui.PrimaryButton(func() string { return app.T("clab.btn_confirm_save_recipe") }).Style(s.Shrink(0)).OnClick(func() {
				name := strings.TrimSpace(st.SaveRecipeName.Peek())
				if name == "" {
					return
				}
				rec := vault.StoredCryptoRecipe{
					ID:    fmt.Sprintf("custom-%d", time.Now().UnixNano()),
					Name:  name,
					Steps: st.SnapshotRecipeSteps(),
				}
				// Persist onto primary AppState recipe list so Vault saves it across restarts
				pst := app.CryptoLabState()
				pst.mu.Lock()
				pst.savedRecipes = append(pst.savedRecipes, rec)
				pst.mu.Unlock()
				pst.RecipesRev.Update(func(v uint64) uint64 { return v + 1 })
				if st != pst {
					st.mu.Lock()
					st.savedRecipes = append(st.savedRecipes, rec)
					st.mu.Unlock()
					st.RecipesRev.Update(func(v uint64) uint64 { return v + 1 })
				}
				st.SaveRecipeName.Set("")
				st.ShowSaveBar.Set(false)
				st.StatusMsg.Set(app.TP("clab.msg_recipe_saved") + ": " + name)
				_ = app.SaveVault()
			})
			GhostPillButton(app.T("conn.cancel"), app.TP("conn.cancel"), false, func() {
				st.ShowSaveBar.Set(false)
			})
		})
	})

	// Optional Save-Output-to-Keyring Inline Bar
	ui.Show(st.SaveToKrOpen, func() {
		ui.Row().Style(
			s.Gap(6), s.Align(s.Center), s.Padding(6, 10), s.Radius(4),
			s.Background(s.Palette.Background), s.BorderWidth(1), s.BorderColor(s.Palette.Accent),
			s.Width(s.Fill),
		).Children(func() {
			ui.Icon(IconKey).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
			ui.TextInput(st.SaveToKrName).Placeholder(app.TP("kr.field_title_ph")).Style(s.Grow(1), s.MinWidth(0))
			ui.SelectNamed(st.SaveToKrKind, []string{keyring.KindPassword, keyring.KindOTP, keyring.KindSSHKey, keyring.KindAPIToken}, func(k string) string {
				return app.T("kr.kind_" + k)
			})
			ui.PrimaryButton(func() string { return app.T("kr.btn_save_entry") }).Style(s.Shrink(0)).OnClick(func() {
				outStr := strings.TrimSpace(st.OutputText.Peek())
				if outStr == "" {
					return
				}
				title := defaultNonEmpty(st.SaveToKrName.Peek(), "Crypto Workbench Output")
				saved := app.SaveQuickSecretToKeyring(title, st.SaveToKrKind.Peek(), "root", outStr, "", "", "")
				st.SaveToKrOpen.Set(false)
				st.SaveToKrName.Set("")
				st.StatusMsg.Set(app.TP("kr.msg_saved") + ": " + saved.Title)
			})
			GhostPillButton(app.T("conn.cancel"), app.TP("conn.cancel"), false, func() {
				st.SaveToKrOpen.Set(false)
			})
		})
	})

	// Error / Status Feedback Row
	ui.Dynamic(func() {
		bErr := st.BakeErr.Get()
		sMsg := st.StatusMsg.Get()
		if bErr != "" {
			ui.Row().Style(
				s.Padding(5, 10), s.Radius(4),
				s.Background(s.RGBA(239, 68, 68, 0.14)),
				s.BorderWidth(1), s.BorderColor(s.Palette.Danger),
				s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill),
			).Children(func() {
				ui.Text(bErr).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger), s.Grow(1), s.MinWidth(0))
				GhostPillButton("×", app.TP("conn.close"), false, func() { st.BakeErr.Set("") })
			})
		} else if sMsg != "" {
			ui.Row().Style(
				s.Padding(4, 10), s.Radius(4),
				s.Background(s.RGBA(16, 185, 129, 0.12)),
				s.BorderWidth(1), s.BorderColor(s.Hex("#10b981")),
				s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill),
			).Children(func() {
				ui.Text(sMsg).Style(s.FontSize(11), s.TextColor(s.Hex("#10b981")), s.Grow(1), s.MinWidth(0))
				GhostPillButton("×", app.TP("conn.close"), false, func() { st.StatusMsg.Set("") })
			})
		}
	})

	// 3. Fully Flexible Resizable 3-Column Pipeline Body (scales smoothly vertically and horizontally!)
	ui.Row().Style(
		s.Gap(10),
		s.Align(s.Stretch),
		s.Width(s.Fill),
		s.Grow(1),
		s.MinHeight(280),
	).Children(func() {
		ui.Show(st.PaletteOpen, func() {
			renderCryptoLabPaletteColumn(app, st)
		})
		renderCryptoLabRecipeColumn(app, st)
		renderCryptoLabIOColumn(app, st, extraOutputActions)
	})
}

func renderCryptoLabTopToolbar(app *AppState, st *CryptoLabStudioState) {
	ui.Row().Style(
		s.Gap(6), s.Align(s.Center), s.Wrap(true),
		s.Padding(6, 10), s.Radius(5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Width(s.Fill),
	).Children(func() {
		ui.Dynamic(func() {
			_ = st.RecipesRev.Get()
			_ = app.Locale.Get()
			builtins := cryptolab.BuiltinPresets()
			st.mu.Lock()
			customs := append([]vault.StoredCryptoRecipe(nil), st.savedRecipes...)
			st.mu.Unlock()

			opts := make([]string, 0, 1+len(builtins)+len(customs))
			labels := make(map[string]string, 1+len(builtins)+len(customs))
			opts = append(opts, "")
			labels[""] = app.T("clab.preset_placeholder")
			for _, p := range builtins {
				id := "builtin:" + p.ID
				opts = append(opts, id)
				key := "clab.preset." + p.ID
				loc := app.T(key)
				if loc == "" || loc == key {
					loc = p.Name
				}
				labels[id] = loc
			}
			for _, c := range customs {
				id := "custom:" + c.ID
				opts = append(opts, id)
				labels[id] = "* " + c.Name
			}

			ui.SelectNamed(st.PresetChoice, opts, func(v string) string {
				return labels[v]
			}).OnChange(func() {
				sel := st.PresetChoice.Peek()
				if strings.HasPrefix(sel, "builtin:") {
					pid := strings.TrimPrefix(sel, "builtin:")
					for _, p := range builtins {
						if p.ID == pid {
							if strings.TrimSpace(st.InputText.Peek()) == "" && p.SampleInput != "" {
								st.InputText.Set(p.SampleInput)
							}
							st.ApplyRecipeSteps(p.Steps)
							break
						}
					}
				} else if strings.HasPrefix(sel, "custom:") {
					cid := strings.TrimPrefix(sel, "custom:")
					for _, c := range customs {
						if c.ID == cid {
							st.ApplyRecipeSteps(c.Steps)
							break
						}
					}
				}
			}).Style(s.MinWidth(160), s.MaxWidth(240), s.Grow(1), s.Basis(175))
		})

		SecondaryButtonSM(app.T("clab.btn_invert"), func() {
			st.InvertActiveRecipe(app)
		})
		SecondaryButtonSM(app.T("clab.btn_save_recipe"), func() {
			st.ShowSaveBar.Update(func(v bool) bool { return !v })
		})
		SecondaryButtonSM(app.T("clab.btn_clear_recipe"), func() {
			st.ApplyRecipeSteps(nil)
		})

		ui.Spacer()

		ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Shrink(0)).Children(func() {
			ui.Text(func() string { return app.T("clab.auto_bake") }).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			ui.Switch(st.AutoBake, "").OnChange(func() {
				if st.AutoBake.Peek() {
					st.BakeNow()
				}
			})
		})
		SecondaryButtonSM(app.T("clab.btn_out_to_in"), func() {
			st.SwapInputAndOutput()
		})
		ui.PrimaryButton(func() string { return app.T("clab.btn_bake") }).Style(s.Shrink(0)).OnClick(func() {
			st.BakeNow()
		})
	})
}

func renderCryptoLabPaletteColumn(app *AppState, st *CryptoLabStudioState) {
	ui.Column().Style(
		s.Width(262), s.Shrink(0), s.Height(s.Fill), s.MinHeight(0),
		s.Gap(6), s.Padding(8),
		s.Radius(5), s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.TextInput(st.SearchQuery).
			Placeholder(app.TP("clab.search_ops_ph")).
			Style(s.Width(s.Fill))

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curCat := st.ActiveCategory.Get()
			cats := cryptolab.Categories()
			ui.Row().Style(s.Gap(3), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ChipButton(app.T("clab.cat_all"), app.TP("clab.cat_all"), curCat == "all", func() {
					st.ActiveCategory.Set("all")
				})
				for _, cItem := range cats {
					c := cItem
					ChipButton(cryptoCategoryDisplayName(app, c), cryptoCategoryDisplayName(app, c), curCat == string(c.ID), func() {
						st.ActiveCategory.Set(string(c.ID))
					})
				}
			})
		})

		ui.ScrollView().KeepScrollbars(true).Style(s.Grow(1), s.Width(s.Fill), s.MinHeight(0), s.PaddingRight(10)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				q := strings.ToLower(strings.TrimSpace(st.SearchQuery.Get()))
				cat := st.ActiveCategory.Get()

				var specs []cryptolab.OpSpec
				if cat == "all" || cat == "" {
					specs = cryptolab.Catalog()
				} else {
					specs = cryptolab.CatalogByCategory(cryptolab.CategoryID(cat))
				}

				ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
					shown := 0
					for _, spItem := range specs {
						sp := spItem
						locName := cryptoOpDisplayName(app, sp)
						if q != "" {
							if !strings.Contains(strings.ToLower(locName), q) &&
								!strings.Contains(strings.ToLower(sp.Name), q) &&
								!strings.Contains(strings.ToLower(sp.ID), q) &&
								!strings.Contains(strings.ToLower(sp.Summary), q) {
								continue
							}
						}
						shown++
						ui.ButtonBase().
							OnClick(func() { st.AppendOperation(sp.ID) }).
							Style(
								s.Padding(5, 8), s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Width(s.Fill), s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Column().Style(s.Gap(1), s.Width(s.Fill)).Children(func() {
									ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
										ui.Text(locName).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
										ui.Text("+").Style(s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.Shrink(0))
									})
									ui.Text(sp.Summary).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								})
							})
					}
					if shown == 0 {
						ui.Text(app.T("clab.no_ops_match")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Padding(12, 4))
					}
				})
			})
		})
	})
}

func renderCryptoLabRecipeColumn(app *AppState, st *CryptoLabStudioState) {
	ui.Column().Style(
		s.Grow(4), s.Basis(0), s.MinWidth(190), s.Height(s.Fill), s.MinHeight(0),
		s.Gap(6), s.Padding(8),
		s.Radius(5), s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Dynamic(func() {
			_ = st.StepsRev.Get()
			_ = app.Locale.Get()
			st.mu.Lock()
			n := len(st.steps)
			st.mu.Unlock()
			ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
				ui.Text(fmt.Sprintf("%s (%d)", app.T("clab.recipe_header"), n)).
					Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.SingleLine(true))
				ui.Text(app.T("clab.recipe_hint")).
					Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			})
		})

		ui.ScrollView().KeepScrollbars(true).Style(s.Grow(1), s.Width(s.Fill), s.MinHeight(0), s.PaddingRight(10)).Children(func() {
			ui.Dynamic(func() {
				_ = st.StepsRev.Get()
				st.mu.Lock()
				curSteps := append([]*visualCryptoStep(nil), st.steps...)
				st.mu.Unlock()

				if len(curSteps) == 0 {
					ui.Column().Style(s.Padding(28, 12), s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(func() string { return app.T("clab.empty_recipe") }).
							Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					})
					return
				}

				ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
					for idx, stepPtr := range curSteps {
						stepIdx := idx
						vs := stepPtr
						renderSingleCryptoStepCard(app, st, stepIdx, len(curSteps), vs)
					}
				})
			})
		})
	})
}

func renderSingleCryptoStepCard(app *AppState, st *CryptoLabStudioState, idx, total int, vs *visualCryptoStep) {
	spec, ok := cryptolab.LookupOp(vs.OpID)
	if !ok {
		return
	}

	ui.Column().Style(
		s.Padding(8, 10), s.Radius(5),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Gap(6), s.Width(s.Fill),
	).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
				ui.Text(fmt.Sprintf("#%d", idx+1)).
					Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.Shrink(0))
				ui.Text(func() string { return cryptoOpDisplayName(app, spec) }).
					Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
			})

			ui.Row().Style(s.Gap(2), s.Align(s.Center), s.Shrink(0)).Children(func() {
				if spec.ReversiblePairID != "" {
					GhostIconButton(IconSwap, app.TP("clab.swap_pair_tip"), false, func() {
						snap := st.SnapshotRecipeSteps()
						if idx < len(snap) {
							snap[idx].OpID = spec.ReversiblePairID
							st.ApplyRecipeSteps(snap)
						}
					})
				}
				if idx > 0 {
					GhostPillButton("↑", "Move Up", false, func() {
						st.mu.Lock()
						if idx < len(st.steps) {
							st.steps[idx-1], st.steps[idx] = st.steps[idx], st.steps[idx-1]
						}
						st.mu.Unlock()
						st.StepsRev.Update(func(v uint64) uint64 { return v + 1 })
						if st.AutoBake.Peek() {
							st.BakeNow()
						}
					})
				}
				if idx+1 < total {
					GhostPillButton("↓", "Move Down", false, func() {
						st.mu.Lock()
						if idx+1 < len(st.steps) {
							st.steps[idx], st.steps[idx+1] = st.steps[idx+1], st.steps[idx]
						}
						st.mu.Unlock()
						st.StepsRev.Update(func(v uint64) uint64 { return v + 1 })
						if st.AutoBake.Peek() {
							st.BakeNow()
						}
					})
				}
				GhostPillButton("×", app.TP("conn.close"), false, func() {
					st.mu.Lock()
					if idx < len(st.steps) {
						st.steps = append(st.steps[:idx], st.steps[idx+1:]...)
					}
					st.mu.Unlock()
					st.StepsRev.Update(func(v uint64) uint64 { return v + 1 })
					if st.AutoBake.Peek() {
						st.BakeNow()
					}
				})
			})
		})

		pairedFormatSpecs := make(map[string]cryptolab.ParamSpec)
		consumedFormatKeys := make(map[string]bool)
		for _, sp := range spec.Params {
			if sp.Kind == cryptolab.ParamSelect && strings.HasSuffix(sp.Key, "_format") {
				baseKey := strings.TrimSuffix(sp.Key, "_format")
				for _, other := range spec.Params {
					if other.Key == baseKey && other.Kind != cryptolab.ParamSelect && other.Kind != cryptolab.ParamBool {
						pairedFormatSpecs[baseKey] = sp
						consumedFormatKeys[sp.Key] = true
						break
					}
				}
			}
		}

		stepParamVisible := func(param cryptolab.ParamSpec) bool {
			if len(param.ShowWhen) == 0 {
				return true
			}
			vals := make(map[string]string, len(param.ShowWhen))
			for depKey := range param.ShowWhen {
				if dSig := vs.ParamSigs[depKey]; dSig != nil {
					vals[depKey] = dSig.Get()
				}
			}
			return param.VisibleFor(vals)
		}

		for _, pItem := range spec.Params {
			p := pItem
			if consumedFormatKeys[p.Key] {
				continue
			}
			renderParamControl := func() {
				switch p.Kind {
			case cryptolab.ParamSelect:
				sig := vs.ParamSigs[p.Key]
				if sig == nil {
					return
				}
				optVals := make([]string, 0, len(p.Options))
				optLabels := make(map[string]string, len(p.Options))
				for _, opt := range p.Options {
					optVals = append(optVals, opt.Value)
					optLabels[opt.Value] = opt.Label
				}
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return cryptoParamDisplayLabel(app, p) }).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Width(96), s.Shrink(0), s.SingleLine(true))
					ui.SelectNamed(sig, optVals, func(v string) string {
						optKey := "clab.opt." + p.Key + "." + v
						if loc := app.T(optKey); loc != "" && loc != optKey {
							return loc
						}
						if l, ok := optLabels[v]; ok && l != "" {
							return l
						}
						return v
					}).OnChange(func() {
						if st.AutoBake.Peek() {
							st.BakeNow()
						}
					}).Style(s.Grow(1), s.MinWidth(0))
				})

			case cryptolab.ParamBool:
				bSig := vs.BoolSigs[p.Key]
				if bSig == nil {
					return
				}
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return cryptoParamDisplayLabel(app, p) }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
					ui.Switch(bSig, "").OnChange(func() {
						if st.AutoBake.Peek() {
							st.BakeNow()
						}
					})
				})

			default:
				sig := vs.ParamSigs[p.Key]
				if sig == nil {
					return
				}
				fmtSpec, hasPairedFmt := pairedFormatSpecs[p.Key]
				isSecretOrKey := p.Kind == cryptolab.ParamSecret ||
					strings.Contains(strings.ToLower(p.Key), "key") ||
					strings.Contains(strings.ToLower(p.Key), "secret") ||
					strings.Contains(strings.ToLower(p.Key), "iv") ||
					strings.Contains(strings.ToLower(p.Key), "nonce")

				ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(func() string { return cryptoParamDisplayLabel(app, p) }).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						if isSecretOrKey {
							ui.Row().Style(s.Gap(3), s.Align(s.Center), s.Shrink(0)).Children(func() {
								GhostPillButton(app.T("clab.btn_rand_hex"), app.TP("clab.btn_rand_hex"), false, func() {
									nBytes := 32
									lk := strings.ToLower(p.Key)
									if strings.Contains(lk, "nonce") {
										nBytes = 12
									} else if strings.Contains(lk, "iv") || strings.Contains(lk, "salt") {
										nBytes = 16
									}
									buf := make([]byte, nBytes)
									_, _ = rand.Read(buf)
									sig.Set(hex.EncodeToString(buf))
									if fmtSig, hasFmt := vs.ParamSigs[p.Key+"_format"]; hasFmt {
										fmtSig.Set("hex")
									} else if fmtSig2, hasFmt2 := vs.ParamSigs["key_format"]; hasFmt2 && strings.Contains(lk, "key") {
										fmtSig2.Set("hex")
									} else if fmtSig3, hasFmt3 := vs.ParamSigs["iv_format"]; hasFmt3 && (strings.Contains(lk, "iv") || strings.Contains(lk, "nonce")) {
										fmtSig3.Set("hex")
									}
									if st.AutoBake.Peek() {
										st.BakeNow()
									}
								})

								ui.ButtonBase().
									PopoverMenuButton(func(m *ui.Menu) {
										entries := app.KeyringState().Mgr.ListAll("", "")
										if len(entries) == 0 {
											m.Item(app.TP("kr.empty_entries")).OnClick(func() {
												app.OpenKeyringStudio("vaults")
											})
											return
										}
										for _, entryItem := range entries {
											e := entryItem
											m.Item(formatKeyringOptionLabel(app, e)).OnClick(func() {
												val := e.Password
												if e.Kind == keyring.KindSSHKey && e.PrivateKeyPEM != "" {
													val = e.PrivateKeyPEM
												} else if e.Kind == keyring.KindAPIToken && e.SecretKey != "" {
													val = e.SecretKey
												} else if e.Kind == keyring.KindOTP && e.TOTPSecret != "" {
													val = e.TOTPSecret
												}
												sig.Set(val)
												if st.AutoBake.Peek() {
													st.BakeNow()
												}
											})
										}
									}).
									Style(s.Padding(1, 5), s.Radius(3), s.Cursor(s.CursorPointer)).
									Children(func() {
										ui.Text(func() string { return app.T("clab.btn_from_keyring") }).
											Style(s.FontSize(9.5), s.TextColor(s.Palette.Accent))
									})
							})
						}
					})

					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.TextInput(sig).
							Placeholder(defaultNonEmpty(p.Placeholder, p.Default)).
							OnChange(func() {
								if st.AutoBake.Peek() {
									st.BakeNow()
								}
							}).
							Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
						if hasPairedFmt {
							if fSig := vs.ParamSigs[fmtSpec.Key]; fSig != nil {
								fOpts := make([]string, 0, len(fmtSpec.Options))
								fLabels := make(map[string]string, len(fmtSpec.Options))
								for _, o := range fmtSpec.Options {
									fOpts = append(fOpts, o.Value)
									fLabels[o.Value] = o.Label
								}
								ui.SelectNamed(fSig, fOpts, func(v string) string {
									if l, ok := fLabels[v]; ok && l != "" {
										return l
									}
									return v
								}).OnChange(func() {
									if st.AutoBake.Peek() {
										st.BakeNow()
									}
								}).Style(s.Width(86), s.Shrink(0))
							}
						}
					})
				})
				}
			}
			if len(p.ShowWhen) == 0 {
				renderParamControl()
			} else {
				ui.Show(func() bool { return stepParamVisible(p) }, renderParamControl)
			}
		}

		ui.Dynamic(func() {
			tErr := vs.TraceErr.Get()
			tBadge := vs.TraceBadge.Get()
			if tErr != "" {
				ui.Text(tErr).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Danger))
			} else if tBadge != "" {
				ui.Text("[OK] " + tBadge).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
			}
		})
	})
}

func renderCryptoLabIOColumn(app *AppState, st *CryptoLabStudioState, extraOutputActions func()) {
	ui.Column().Style(
		s.Grow(5), s.Basis(0), s.MinWidth(210), s.Gap(8), s.Height(s.Fill), s.MinHeight(0),
	).Children(func() {
		// Top Pane: Input Source
		ui.Column().Style(
			s.Grow(1), s.Basis(0), s.MinHeight(0), s.Gap(5), s.Padding(8, 10),
			s.Radius(5), s.Background(s.Palette.Background),
			s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
					ui.Text(func() string { return app.T("clab.input_header") }).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.SingleLine(true))
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.SelectNamed(st.InputFormat, []string{"utf8", "hex", "base64", "hexdump"}, func(v string) string {
							return app.T("clab.fmt_" + v)
						}).OnChange(func() {
							st.mu.Lock()
							st.rawInOverride = nil
							st.rawInDisplaySnap = ""
							st.mu.Unlock()
							st.updateInputStats()
							if st.AutoBake.Peek() {
								st.BakeNow()
							}
						}).Style(s.Width(118), s.Shrink(0))
					})
					ui.Text(func() string { return st.InputStats.Get() }).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
				})
				ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
					ChipButton(app.T("clab.btn_load_file"), app.TP("clab.btn_load_file"), false, func() {
						app.OpenVisualFilePicker(PickerOpenFile, app.TP("clab.btn_load_file"), "", nil, func(picked string) {
							b, err := os.ReadFile(picked)
							if err != nil {
								st.BakeErr.Set(err.Error())
								return
							}
							if len(b) > 8*1024*1024 {
								st.BakeErr.Set("File exceeds 8 MiB interactive studio cap")
								return
							}
							st.SetRawInputBytes(b)
							st.BakeNow()
						})
					})
					ChipButton(app.T("clab.btn_paste"), app.TP("clab.btn_paste"), false, func() {
						if clip := app.ReadTextFromHostOSClipboard(); clip != "" {
							st.mu.Lock()
							st.rawInOverride = nil
							st.rawInDisplaySnap = ""
							st.mu.Unlock()
							st.InputText.Set(clip)
							st.updateInputStats()
							if st.AutoBake.Peek() {
								st.BakeNow()
							}
						}
					})
					ChipButton(app.T("clab.btn_clear"), app.TP("clab.btn_clear"), false, func() {
						st.mu.Lock()
						st.rawInOverride = nil
						st.rawInDisplaySnap = ""
						st.mu.Unlock()
						st.InputText.Set("")
						st.updateInputStats()
						if st.AutoBake.Peek() {
							st.BakeNow()
						}
					})
				})
			})

			ui.TextArea(st.InputText).
				Placeholder(app.TP("clab.input_ph")).
				OnChange(func() {
					st.updateInputStats()
					if st.AutoBake.Peek() {
						st.BakeNow()
					}
				}).
				Style(s.Font("monospace"), s.Width(s.Fill), s.Grow(1), s.MinHeight(0))
		})

		// Bottom Pane: Output & Step Trace Inspector
		ui.Column().Style(
			s.Grow(1), s.Basis(0), s.MinHeight(0), s.Gap(5), s.Padding(8, 10),
			s.Radius(5), s.Background(s.Palette.Background),
			s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return app.T("clab.output_header") }).Style(s.FontSize(11.5), s.FontWeight(s.Bold), s.SingleLine(true), s.Shrink(0))
					ui.Text(func() string { return st.OutputStats.Get() }).
						Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent), s.SingleLine(true), s.Shrink(0))
					ui.Spacer()
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.SelectNamed(st.OutputFormat, []string{"utf8", "hex", "base64", "hexdump"}, func(v string) string {
							return app.T("clab.fmt_" + v)
						}).OnChange(func() {
							st.setOutputFormat(st.OutputFormat.Peek())
						}).Style(s.Width(104), s.Shrink(0))
					})
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						isTrace := st.OutputViewTab.Get() == "trace"
						ChipButton(app.T("clab.view_trace"), app.TP("clab.view_trace"), isTrace, func() {
							if isTrace {
								st.OutputViewTab.Set("utf8")
							} else {
								st.OutputViewTab.Set("trace")
							}
						})
					})
				})

				ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Wrap(true)).Children(func() {
					ChipButton(app.T("kr.btn_copy_output"), app.TP("kr.btn_copy_output"), false, func() {
						copyVal := st.OutputText.Peek()
						switch st.OutputViewTab.Peek() {
						case "hex":
							copyVal = st.OutputHexText.Peek()
						case "trace":
							copyVal = st.TraceReport.Peek()
						}
						app.CopyTextToClipboard(copyVal)
						st.StatusMsg.Set(app.TP("kr.msg_copied"))
					})
					ChipButton(app.T("clab.btn_save_file"), app.TP("clab.btn_save_file"), false, func() {
						app.OpenVisualFilePicker(PickerSaveFile, app.TP("clab.btn_save_file"), "", nil, func(dest string) {
							st.mu.Lock()
							raw := append([]byte(nil), st.lastRawOut...)
							st.mu.Unlock()
							if len(raw) == 0 {
								raw = []byte(st.OutputText.Peek())
							}
							if err := os.WriteFile(dest, raw, 0600); err != nil {
								st.BakeErr.Set(err.Error())
								return
							}
							st.StatusMsg.Set(app.TP("clab.msg_file_saved") + ": " + dest)
						})
					})
					ChipButton(app.T("clab.btn_save_to_keyring"), app.TP("clab.btn_save_to_keyring"), true, func() {
						out := strings.TrimSpace(st.OutputText.Peek())
						if strings.Contains(out, "PRIVATE KEY-----") {
							st.SaveToKrKind.Set(keyring.KindSSHKey)
						} else if strings.HasPrefix(strings.ToLower(out), "otpauth://") {
							st.SaveToKrKind.Set(keyring.KindOTP)
						} else {
							st.SaveToKrKind.Set(keyring.KindPassword)
						}
						st.SaveToKrOpen.Update(func(v bool) bool { return !v })
					})
					if extraOutputActions != nil {
						extraOutputActions()
					}
				})
			})

			ui.Show(func() bool { return st.OutputViewTab.Get() == "utf8" }, func() {
				ui.TextArea(st.OutputText).Style(s.Font("monospace"), s.Width(s.Fill), s.Grow(1), s.MinHeight(0))
			})
			ui.Show(func() bool { return st.OutputViewTab.Get() == "hex" }, func() {
				ui.TextArea(st.OutputHexText).Style(s.Font("monospace"), s.Width(s.Fill), s.Grow(1), s.MinHeight(0))
			})
			ui.Show(func() bool { return st.OutputViewTab.Get() == "trace" }, func() {
				ui.TextArea(st.TraceReport).Style(s.Font("monospace"), s.Width(s.Fill), s.Grow(1), s.MinHeight(0))
			})
		})
	})
}
