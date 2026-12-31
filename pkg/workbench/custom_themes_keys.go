// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file custom_themes_keys.go
 * @brief Custom 16-color terminal ANSI theme JSON/TOML importer & live editor, custom keyboard shortcut mapper
 *        with duplicate-conflict detection, and zero-CGO OS Keychain master-password sync helpers.
 * @ingroup workbench
 */
package workbench

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	terminal "myterm/pkg/vtterm"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/oskeychain"
	"myterm/pkg/vault"
)

// ShortcutActionSpec defines one remappable global workbench keyboard action.
type ShortcutActionSpec struct {
	ID             string
	LabelKey       string
	DefaultBinding string
}

// RemappableShortcutActions returns all global actions customizable in Settings -> Shortcuts / Theme & Keymap Studio.
func RemappableShortcutActions() []ShortcutActionSpec {
	return []ShortcutActionSpec{
		{ID: "command_palette", LabelKey: "menu.cmd_palette", DefaultBinding: "Ctrl+K"},
		{ID: "new_connection", LabelKey: "menu.new_conn", DefaultBinding: "Ctrl+N"},
		{ID: "new_local_shell", LabelKey: "menu.new_local", DefaultBinding: "Ctrl+T"},
		{ID: "close_tab", LabelKey: "menu.close_tab", DefaultBinding: "Ctrl+W"},
		{ID: "find_in_tab", LabelKey: "menu.find", DefaultBinding: "Ctrl+F"},
		{ID: "toggle_left_dock", LabelKey: "menu.toggle_left", DefaultBinding: "Ctrl+B"},
		{ID: "toggle_right_dock", LabelKey: "menu.toggle_right", DefaultBinding: "Ctrl+Alt+B"},
		{ID: "toggle_bottom_dock", LabelKey: "menu.toggle_bottom", DefaultBinding: "Ctrl+J"},
		{ID: "split_zoom", LabelKey: "tab.zoom_pane", DefaultBinding: "Ctrl+Shift+Z"},
		{ID: "lock_workspace", LabelKey: "menu.lock_screen", DefaultBinding: "Ctrl+Shift+L"},
		{ID: "open_settings", LabelKey: "menu.settings", DefaultBinding: "Ctrl+,"},
	}
}

// CustomThemeKeybindUIState drives the Custom 16-Color ANSI Theme Importer/Editor and Keybinding Studio dialog.
type CustomThemeKeybindUIState struct {
	Open       *ui.Signal[bool]
	ActivePane *ui.Signal[string] // "themes" or "keybindings"

	// Custom 16-color ANSI theme importer & editor
	ThemeNameDraft   *ui.Signal[string]
	ThemeBgDraft     *ui.Signal[string]
	ThemeFgDraft     *ui.Signal[string]
	ThemeCursorDraft *ui.Signal[string]
	ThemeSelectDraft *ui.Signal[string]
	ThemeAnsiCSV     *ui.Signal[string] // 16 comma-separated hex colors
	ImportRawText    *ui.Signal[string]
	ThemeStatus      *ui.Signal[string]

	// Custom keybindings map (`actionID -> bindingString`)
	Bindings    map[string]*ui.Signal[string]
	KeyStatus   *ui.Signal[string]
	ConflictMsg *ui.Signal[string]
}

// NewCustomThemeKeybindUIState initializes reactive signals for custom themes and keybindings.
func NewCustomThemeKeybindUIState() *CustomThemeKeybindUIState {
	defaultPalette := []string{
		"#1e1e2e", "#f38ba8", "#a6e3a1", "#f9e2af", "#89b4fa", "#f5c2e7", "#94e2d5", "#bac2de",
		"#585b70", "#f38ba8", "#a6e3a1", "#f9e2af", "#89b4fa", "#f5c2e7", "#94e2d5", "#a6adc8",
	}
	bMap := make(map[string]*ui.Signal[string])
	for _, spec := range RemappableShortcutActions() {
		bMap[spec.ID] = ui.NewSignal(spec.DefaultBinding)
	}
	return &CustomThemeKeybindUIState{
		Open:             ui.NewSignal(false),
		ActivePane:       ui.NewSignal("themes"),
		ThemeNameDraft:   ui.NewSignal("Cyberpunk Slate"),
		ThemeBgDraft:     ui.NewSignal("#0d1117"),
		ThemeFgDraft:     ui.NewSignal("#e6edf3"),
		ThemeCursorDraft: ui.NewSignal("#38bdf8"),
		ThemeSelectDraft: ui.NewSignal("#1f3a5f"),
		ThemeAnsiCSV:     ui.NewSignal(strings.Join(defaultPalette, ", ")),
		ImportRawText:    ui.NewSignal(""),
		ThemeStatus:      ui.NewSignal(""),
		Bindings:         bMap,
		KeyStatus:        ui.NewSignal(""),
		ConflictMsg:      ui.NewSignal(""),
	}
}

// ParseCustomThemeText parses a 16-color terminal ANSI palette from either JSON or TOML (`[colors.primary]`, `[colors.normal]`, `[colors.bright]`).
func ParseCustomThemeText(raw string) (vault.CustomThemeSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return vault.CustomThemeSpec{}, errors.New("empty theme payload")
	}

	defaultAnsi := [16]string{
		"#1d2021", "#cc241d", "#98971a", "#d79921", "#458588", "#b16286", "#689d6a", "#a89984",
		"#928374", "#fb4934", "#b8bb26", "#fabd2f", "#83a598", "#d3869b", "#8ec07c", "#ebdbb2",
	}

	// 1. JSON Format (`{"name": "...", "background": "#...", "foreground": "#...", "palette": [...]}`)
	if strings.HasPrefix(trimmed, "{") {
		var rawObj struct {
			Name       string   `json:"name"`
			Background string   `json:"background"`
			Foreground string   `json:"foreground"`
			Cursor     string   `json:"cursor"`
			Selection  string   `json:"selection"`
			Palette    []string `json:"palette"`
			Colors     []string `json:"colors"`
		}
		if err := json.Unmarshal([]byte(trimmed), &rawObj); err != nil {
			return vault.CustomThemeSpec{}, fmt.Errorf("invalid theme JSON: %w", err)
		}
		spec := vault.CustomThemeSpec{
			Name:       strings.TrimSpace(rawObj.Name),
			Background: normalizeHexColor(rawObj.Background, "#0d1117"),
			Foreground: normalizeHexColor(rawObj.Foreground, "#e6edf3"),
			Cursor:     normalizeHexColor(rawObj.Cursor, ""),
			Selection:  normalizeHexColor(rawObj.Selection, ""),
			Palette:    defaultAnsi,
		}
		if spec.Name == "" {
			spec.Name = "Imported JSON Theme"
		}
		srcPal := rawObj.Palette
		if len(srcPal) == 0 {
			srcPal = rawObj.Colors
		}
		for i := 0; i < len(srcPal) && i < 16; i++ {
			spec.Palette[i] = normalizeHexColor(srcPal[i], defaultAnsi[i])
		}
		return spec, nil
	}

	// 2. TOML / Key-Value Format (`[colors.primary]`, `[colors.normal]`, `[colors.bright]`)
	spec := vault.CustomThemeSpec{
		Name:       "Imported TOML Theme",
		Background: "#0d1117",
		Foreground: "#e6edf3",
		Palette:    defaultAnsi,
	}
	ansiIdxByName := map[string]int{
		"black": 0, "red": 1, "green": 2, "yellow": 3,
		"blue": 4, "magenta": 5, "cyan": 6, "white": 7,
	}
	section := ""
	matchedFields := 0

	for _, line := range strings.Split(trimmed, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if idx := strings.Index(l, " #"); idx > 0 {
			l = strings.TrimSpace(l[:idx])
		}
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			section = strings.ToLower(strings.TrimSpace(l[1 : len(l)-1]))
			continue
		}
		eq := strings.IndexByte(l, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(l[:eq]))
		val := strings.Trim(strings.TrimSpace(l[eq+1:]), `"'`)
		if key == "name" && (section == "" || section == "metadata") {
			if val != "" {
				spec.Name = val
				matchedFields++
			}
			continue
		}
		switch {
		case key == "background" && (section == "" || strings.HasSuffix(section, "primary")):
			spec.Background = normalizeHexColor(val, spec.Background)
			matchedFields++
		case key == "foreground" && (section == "" || strings.HasSuffix(section, "primary")):
			spec.Foreground = normalizeHexColor(val, spec.Foreground)
			matchedFields++
		case (key == "cursor" || key == "text") && strings.Contains(section, "cursor"):
			if key == "cursor" {
				spec.Cursor = normalizeHexColor(val, "")
				matchedFields++
			}
		case key == "background" && strings.Contains(section, "selection"):
			spec.Selection = normalizeHexColor(val, "")
			matchedFields++
		default:
			if baseIdx, ok := ansiIdxByName[key]; ok {
				offset := 0
				if strings.Contains(section, "bright") {
					offset = 8
				}
				spec.Palette[baseIdx+offset] = normalizeHexColor(val, spec.Palette[baseIdx+offset])
				matchedFields++
			}
		}
	}
	if matchedFields == 0 {
		return vault.CustomThemeSpec{}, errors.New("unrecognized theme format (provide JSON or TOML color table)")
	}
	return spec, nil
}

func normalizeHexColor(raw, fallback string) string {
	clean := strings.TrimSpace(raw)
	clean = strings.TrimPrefix(clean, "0x")
	clean = strings.TrimPrefix(clean, "0X")
	clean = strings.TrimPrefix(clean, "#")
	if len(clean) == 6 {
		for _, r := range clean {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return fallback
			}
		}
		return "#" + strings.ToLower(clean)
	}
	return fallback
}

// BuildTerminalThemeFromSpec converts a `vault.CustomThemeSpec` into a GPU `*terminal.Theme`.
func BuildTerminalThemeFromSpec(spec vault.CustomThemeSpec) *terminal.Theme {
	base := terminal.DarkTheme()
	th := new(terminal.Theme)
	if base != nil {
		*th = *base
	}
	if bg := normalizeHexColor(spec.Background, ""); bg != "" {
		th.Background = s.Hex(bg)
	}
	if fg := normalizeHexColor(spec.Foreground, ""); fg != "" {
		th.Foreground = s.Hex(fg)
	}
	if cur := normalizeHexColor(spec.Cursor, ""); cur != "" {
		th.Cursor = s.Hex(cur)
	} else {
		th.Cursor = th.Foreground
	}
	if sel := normalizeHexColor(spec.Selection, ""); sel != "" {
		th.Selection = s.Hex(sel)
	}
	for i := 0; i < 16; i++ {
		if c := normalizeHexColor(spec.Palette[i], ""); c != "" {
			th.Palette[i] = s.Hex(c)
		}
	}
	return th
}

// SaveOrUpdateCustomTheme adds or updates `spec` in `a.CustomThemes`, applies it live, and persists to `vault.json`.
func (a *AppState) SaveOrUpdateCustomTheme(spec vault.CustomThemeSpec) {
	if a == nil || strings.TrimSpace(spec.Name) == "" {
		return
	}
	spec.Name = strings.TrimSpace(spec.Name)
	cur := append([]vault.CustomThemeSpec(nil), a.CustomThemes.Peek()...)
	replaced := false
	for i := range cur {
		if strings.EqualFold(cur[i].Name, spec.Name) {
			cur[i] = spec
			replaced = true
			break
		}
	}
	if !replaced {
		cur = append(cur, spec)
	}
	a.CustomThemes.Set(cur)
	a.setUnifiedThemeInternal(spec.Name)
	a.StatusBanner.Set("Applied custom theme: " + spec.Name)
	_ = a.SaveVault()
}

// ParseKeybindingSpec parses a human-readable shortcut like `"Ctrl+Shift+P"` or `"Alt+N"` into `(ui.Modifiers, ui.Key, bool)`.
func ParseKeybindingSpec(raw string) (ui.Modifiers, ui.Key, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return 0, 0, false
	}
	parts := strings.Split(clean, "+")
	var mods ui.Modifiers
	var keyTok string
	for i, part := range parts {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok == "" {
			continue
		}
		if i < len(parts)-1 {
			switch tok {
			case "ctrl", "control", "cmd", "command", "cmdorctrl":
				mods |= ui.Ctrl
			case "shift":
				mods |= ui.Shift
			case "alt", "opt", "option":
				mods |= ui.Alt
			default:
				return 0, 0, false
			}
		} else {
			keyTok = tok
		}
	}
	k, ok := lookupKeyByName(keyTok)
	if !ok {
		return 0, 0, false
	}
	return mods, k, true
}

func lookupKeyByName(tok string) (ui.Key, bool) {
	switch tok {
	case "a":
		return ui.KeyA, true
	case "b":
		return ui.KeyB, true
	case "c":
		return ui.KeyC, true
	case "d":
		return ui.KeyD, true
	case "e":
		return ui.KeyE, true
	case "f":
		return ui.KeyF, true
	case "g":
		return ui.KeyG, true
	case "h":
		return ui.KeyH, true
	case "i":
		return ui.KeyI, true
	case "j":
		return ui.KeyJ, true
	case "k":
		return ui.KeyK, true
	case "l":
		return ui.KeyL, true
	case "m":
		return ui.KeyM, true
	case "n":
		return ui.KeyN, true
	case "o":
		return ui.KeyO, true
	case "p":
		return ui.KeyP, true
	case "q":
		return ui.KeyQ, true
	case "r":
		return ui.KeyR, true
	case "s":
		return ui.KeyS, true
	case "t":
		return ui.KeyT, true
	case "u":
		return ui.KeyU, true
	case "v":
		return ui.KeyV, true
	case "w":
		return ui.KeyW, true
	case "x":
		return ui.KeyX, true
	case "y":
		return ui.KeyY, true
	case "z":
		return ui.KeyZ, true
	case ",", "comma":
		return ui.KeyComma, true
	case "enter", "return":
		return ui.KeyEnter, true
	case "0":
		return ui.Key0, true
	case "1":
		return ui.Key1, true
	case "2":
		return ui.Key2, true
	case "3":
		return ui.Key3, true
	case "4":
		return ui.Key4, true
	}
	return 0, false
}

// CanonicalKeybindingString normalizes a shortcut string (`"ctrl + shift + p"` -> `"Ctrl+Shift+P"`).
func CanonicalKeybindingString(raw string) (string, bool) {
	mods, k, ok := ParseKeybindingSpec(raw)
	if !ok {
		return "", false
	}
	var parts []string
	if mods&ui.Ctrl != 0 || mods&ui.Cmd != 0 {
		parts = append(parts, "Ctrl")
	}
	if mods&ui.Alt != 0 {
		parts = append(parts, "Alt")
	}
	if mods&ui.Shift != 0 {
		parts = append(parts, "Shift")
	}
	parts = append(parts, keyDisplayName(k))
	return strings.Join(parts, "+"), true
}

func keyDisplayName(k ui.Key) string {
	for _, tok := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z", "0", "1", "2", "3", "4"} {
		if got, ok := lookupKeyByName(tok); ok && got == k {
			return strings.ToUpper(tok)
		}
	}
	if k == ui.KeyComma {
		return ","
	}
	if k == ui.KeyEnter {
		return "Enter"
	}
	return "?"
}

// DetectKeybindingConflicts inspects an `actionID -> binding` map and returns human-readable conflict warnings.
func DetectKeybindingConflicts(bindings map[string]string) []string {
	byChord := make(map[string][]string)
	for actID, raw := range bindings {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		canon, ok := CanonicalKeybindingString(raw)
		if !ok {
			byChord["INVALID:"+actID] = []string{fmt.Sprintf("invalid shortcut %q for %s", raw, actID)}
			continue
		}
		byChord[canon] = append(byChord[canon], actID)
	}
	var warnings []string
	for chord, acts := range byChord {
		if strings.HasPrefix(chord, "INVALID:") {
			warnings = append(warnings, acts[0])
			continue
		}
		if len(acts) > 1 {
			sort.Strings(acts)
			warnings = append(warnings, fmt.Sprintf("%s assigned to multiple actions (%s)", chord, strings.Join(acts, ", ")))
		}
	}
	sort.Strings(warnings)
	return warnings
}

// TryDispatchCustomKeybinding checks whether `(mods, key)` matches any user-remapped shortcut and executes it.
func (a *AppState) TryDispatchCustomKeybinding(mods ui.Modifiers, key ui.Key) bool {
	if a == nil || a.CustomKeybindings == nil {
		return false
	}
	customs := a.CustomKeybindings.Peek()
	if len(customs) == 0 {
		return false
	}
	// Normalize Cmd -> Ctrl so cross-platform chords match consistently
	normMods := mods & (ui.Ctrl | ui.Alt | ui.Shift)
	if mods&ui.Cmd != 0 {
		normMods |= ui.Ctrl
	}
	if normMods == 0 {
		return false
	}

	for actID, specStr := range customs {
		wantMods, wantKey, ok := ParseKeybindingSpec(specStr)
		if !ok {
			continue
		}
		if wantMods == normMods && wantKey == key {
			return a.ExecuteShortcutActionByID(actID)
		}
	}
	return false
}

// ExecuteShortcutActionByID triggers one canonical global workbench action.
func (a *AppState) ExecuteShortcutActionByID(actionID string) bool {
	if a == nil {
		return false
	}
	switch actionID {
	case "command_palette":
		a.CommandPalette.Open.Set(true)
	case "new_connection":
		if !a.HasAnyConnectionDrivers() {
			return false
		}
		a.OpenNewConnectionDialog()
	case "new_local_shell":
		if !a.HasFeature(FeatTerm) {
			return false
		}
		a.OpenLocalShellTab(a.TP("shell.local_default"), "#10b981")
	case "close_tab":
		if id := a.ActiveTabID.Peek(); id != "" {
			a.CloseTab(id)
		}
	case "find_in_tab":
		if tab := a.ActiveTab(); tab != nil {
			tab.FindBarOpen.Update(func(v bool) bool { return !v })
		}
	case "toggle_left_dock":
		a.FocusMode.Set(false)
		a.LeftDockOpen.Update(func(v bool) bool { return !v })
	case "toggle_right_dock":
		a.ToggleRightSidebar()
	case "toggle_bottom_dock":
		a.FocusMode.Set(false)
		a.BottomDockOpen.Update(func(v bool) bool { return !v })
	case "split_zoom":
		a.ToggleSplitPaneZoom(a.ActiveTab())
	case "lock_workspace":
		a.LockWorkspaceNow()
	case "open_settings":
		a.OpenSettingsDialog("general")
	default:
		return false
	}
	return true
}

// SetCustomKeybinding updates an action's shortcut, checks for conflicts, and persists to `vault.json`.
func (a *AppState) SetCustomKeybinding(actionID, binding string) error {
	if a == nil || a.CustomKeybindings == nil {
		return errors.New("keybindings unavailable")
	}
	canon, ok := CanonicalKeybindingString(binding)
	if !ok {
		return fmt.Errorf("invalid shortcut %q (example: Ctrl+Shift+P or Alt+N)", binding)
	}
	merged := make(map[string]string)
	for _, spec := range RemappableShortcutActions() {
		merged[spec.ID] = spec.DefaultBinding
	}
	for k, v := range a.CustomKeybindings.Peek() {
		merged[k] = v
	}
	merged[actionID] = canon
	conflicts := DetectKeybindingConflicts(merged)
	if len(conflicts) > 0 {
		if a.ThemeKeyUI != nil {
			a.ThemeKeyUI.ConflictMsg.Set(strings.Join(conflicts, "; "))
		}
		return errors.New(strings.Join(conflicts, "; "))
	}

	next := make(map[string]string, len(a.CustomKeybindings.Peek())+1)
	for k, v := range a.CustomKeybindings.Peek() {
		next[k] = v
	}
	next[actionID] = canon
	a.CustomKeybindings.Set(next)
	if a.ThemeKeyUI != nil {
		if sig, exists := a.ThemeKeyUI.Bindings[actionID]; exists {
			sig.Set(canon)
		}
		a.ThemeKeyUI.ConflictMsg.Set("")
		a.ThemeKeyUI.KeyStatus.Set("Saved shortcut " + canon + " -> " + actionID)
	}
	_ = a.SaveVault()
	return nil
}

// ResetCustomKeybindings clears all custom shortcut overrides back to standard defaults.
func (a *AppState) ResetCustomKeybindings() {
	if a == nil || a.CustomKeybindings == nil {
		return
	}
	a.CustomKeybindings.Set(map[string]string{})
	if a.ThemeKeyUI != nil {
		for _, spec := range RemappableShortcutActions() {
			if sig, ok := a.ThemeKeyUI.Bindings[spec.ID]; ok {
				sig.Set(spec.DefaultBinding)
			}
		}
		a.ThemeKeyUI.ConflictMsg.Set("")
		a.ThemeKeyUI.KeyStatus.Set("Reset all keyboard shortcuts to defaults.")
	}
	_ = a.SaveVault()
}

// SyncMasterPasswordWithOSKeychain stores or deletes `a.MasterPassword` in the OS credential store
// according to `Settings.RememberMasterKeychain`.
func (a *AppState) SyncMasterPasswordWithOSKeychain() error {
	if a == nil || a.Settings == nil || a.Settings.RememberMasterKeychain == nil {
		return nil
	}
	remember := a.Settings.RememberMasterKeychain.Peek()
	if !remember || a.MasterPassword == "" {
		_ = oskeychain.Delete(oskeychain.DefaultService, a.VaultPath)
		return nil
	}
	if !oskeychain.Available() {
		return errors.New("OS keychain service unavailable on this host")
	}
	return oskeychain.Store(oskeychain.DefaultService, a.VaultPath, a.MasterPassword)
}

// OpenCustomThemeAndKeymapModal opens the Custom 16-Color ANSI Theme & Keybinding Studio modal.
func (a *AppState) OpenCustomThemeAndKeymapModal(pane string) {
	if a == nil || a.ThemeKeyUI == nil {
		return
	}
	if pane == "keybindings" || pane == "themes" {
		a.ThemeKeyUI.ActivePane.Set(pane)
	}
	// Sync binding inputs with active overrides
	merged := make(map[string]string)
	for _, spec := range RemappableShortcutActions() {
		merged[spec.ID] = spec.DefaultBinding
	}
	if a.CustomKeybindings != nil {
		for k, v := range a.CustomKeybindings.Peek() {
			merged[k] = v
		}
	}
	for k, v := range merged {
		if sig, ok := a.ThemeKeyUI.Bindings[k]; ok {
			sig.Set(v)
		}
	}
	a.ThemeKeyUI.Open.Set(true)
}

var curatedSwatchPalette = []string{
	"#0d1117", "#1e1e2e", "#282a36", "#2e3440",
	"#e6edf3", "#cdd6f4", "#f8f8f2", "#eceff4",
	"#ef4444", "#f38ba8", "#f97316", "#eab308",
	"#22c55e", "#a6e3a1", "#06b6d4", "#38bdf8",
	"#3b82f6", "#89b4fa", "#a855f7", "#f472b6",
}

var builtinCloneThemes = []struct {
	Name    string
	Bg      string
	Fg      string
	Cursor  string
	Select  string
	Palette [16]string
}{
	{
		Name: "Catppuccin Mocha", Bg: "#1e1e2e", Fg: "#cdd6f4", Cursor: "#f5e0dc", Select: "#45475a",
		Palette: [16]string{"#45475a", "#f38ba8", "#a6e3a1", "#f9e2af", "#89b4fa", "#f5c2e7", "#94e2d5", "#bac2de", "#585b70", "#f38ba8", "#a6e3a1", "#f9e2af", "#89b4fa", "#f5c2e7", "#94e2d5", "#a6adc8"},
	},
	{
		Name: "Tokyo Night", Bg: "#1a1b26", Fg: "#c0caf5", Cursor: "#c0caf5", Select: "#33467c",
		Palette: [16]string{"#15161e", "#f7768e", "#9ece6a", "#e0af68", "#7aa2f7", "#bb9af7", "#7dcfff", "#a9b1d6", "#414868", "#f7768e", "#9ece6a", "#e0af68", "#7aa2f7", "#bb9af7", "#7dcfff", "#c0caf5"},
	},
	{
		Name: "Dracula", Bg: "#282a36", Fg: "#f8f8f2", Cursor: "#f8f8f2", Select: "#44475a",
		Palette: [16]string{"#21222c", "#ff5555", "#50fa7b", "#f1fa8c", "#bd93f9", "#ff79c6", "#8be9fd", "#f8f8f2", "#6272a4", "#ff6e6e", "#69ff94", "#ffffa5", "#d6acff", "#ff92df", "#a4ffff", "#ffffff"},
	},
	{
		Name: "Nord", Bg: "#2e3440", Fg: "#d8dee9", Cursor: "#88c0d0", Select: "#434c5e",
		Palette: [16]string{"#3b4252", "#bf616a", "#a3be8c", "#ebcb8b", "#81a1c1", "#b48ead", "#88c0d0", "#e5e9f0", "#4c566a", "#bf616a", "#a3be8c", "#ebcb8b", "#81a1c1", "#b48ead", "#8fbcbb", "#eceff4"},
	},
	{
		Name: "Gruvbox Dark", Bg: "#282828", Fg: "#ebdbb2", Cursor: "#fe8019", Select: "#504945",
		Palette: [16]string{"#282828", "#cc241d", "#98971a", "#d79921", "#458588", "#b16286", "#689d6a", "#a89984", "#928374", "#fb4934", "#b8bb26", "#fabd2f", "#83a598", "#d3869b", "#8ec07c", "#ebdbb2"},
	},
}

func parseDraftAnsiPalette16(csv string) [16]string {
	var pal [16]string
	parts := strings.Split(csv, ",")
	defaults := builtinCloneThemes[0].Palette
	for i := 0; i < 16; i++ {
		if i < len(parts) && strings.TrimSpace(parts[i]) != "" {
			pal[i] = normalizeHexColor(parts[i], defaults[i])
		} else {
			pal[i] = defaults[i]
		}
	}
	return pal
}

func setDraftAnsiSlotColor(st *CustomThemeKeybindUIState, slot int, hexCol string) {
	if st == nil || slot < 0 || slot >= 16 {
		return
	}
	pal := parseDraftAnsiPalette16(st.ThemeAnsiCSV.Peek())
	pal[slot] = normalizeHexColor(hexCol, pal[slot])
	st.ThemeAnsiCSV.Set(strings.Join(pal[:], ", "))
}

// DeleteCustomTheme removes a saved user theme by name and persists Vault.
func (a *AppState) DeleteCustomTheme(name string) {
	if a == nil || a.CustomThemes == nil {
		return
	}
	cur := a.CustomThemes.Peek()
	next := make([]vault.CustomThemeSpec, 0, len(cur))
	for _, item := range cur {
		if !strings.EqualFold(strings.TrimSpace(item.Name), strings.TrimSpace(name)) {
			next = append(next, item)
		}
	}
	a.CustomThemes.Set(next)
	_ = a.SaveVault()
}

func formatKeyEventAsBinding(ev ui.KeyEvent) (string, bool) {
	var parts []string
	if ev.Mods&ui.Ctrl != 0 || ev.Mods&ui.Cmd != 0 {
		parts = append(parts, "Ctrl")
	}
	if ev.Mods&ui.Alt != 0 {
		parts = append(parts, "Alt")
	}
	if ev.Mods&ui.Shift != 0 {
		parts = append(parts, "Shift")
	}
	if len(parts) == 0 {
		return "", false
	}
	kName := keyDisplayName(ev.Key)
	if kName == "?" || kName == "" {
		return "", false
	}
	parts = append(parts, kName)
	return CanonicalKeybindingString(strings.Join(parts, "+"))
}

// RenderCustomThemesAndShortcutsDialog mounts the Zero-JSON Visual 16-Color Theme & Interactive Key-Recorder Studio.
func RenderCustomThemesAndShortcutsDialog(app *AppState) {
	if app == nil || app.ThemeKeyUI == nil {
		return
	}
	st := app.ThemeKeyUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		aux := getV220Aux(app)
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		panel.Role(ui.RoleDialog).
			OnKey(func(ev ui.KeyEvent) bool {
				recID := aux.keyRecordingID.Peek()
				if recID == "" {
					return false
				}
				if ev.Key == ui.KeyEscape {
					aux.keyRecordingID.Set("")
					return true
				}
				if chord, ok := formatKeyEventAsBinding(ev); ok {
					aux.keyRecordingID.Set("")
					_ = app.SetCustomKeybinding(recID, chord)
					return true
				}
				return true
			}).
			Style(s.MinWidth(320))
		ApplyResizableStudioPanelStyle(app, panel, "themekey.studio_title", 980, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
			RenderUnifiedStudioHeader(app, IconSettings, "themekey.studio_title", "", func() {
				GhostPillButton(app.T("header.settings"), app.TP("header.settings"), false, func() {
					st.Open.Set(false)
					app.OpenSettingsDialog("general")
				})
			}, func() {
				aux.keyRecordingID.Set("")
				st.Open.Set(false)
			})

			RenderSignalSegmentedTabBar(app, st.ActivePane, []UnifiedStudioTabItem{
				{ID: "themes", Key: "themekey.tab_themes"},
				{ID: "keybindings", Key: "themekey.tab_keys"},
			})

			ui.Show(func() bool { return st.ActivePane.Get() == "themes" }, func() {
				ui.Column().Style(s.Gap(9), s.Width(s.Fill)).Children(func() {
					// 1-Click Clone from Featured Built-In Themes (Zero Manual Hex Required)
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("themekey.clone_preset") + ":").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							for _, item := range builtinCloneThemes {
								tpl := item
								GhostPillButton(tpl.Name, tpl.Name, false, func() {
									st.ThemeNameDraft.Set(tpl.Name + " Custom")
									st.ThemeBgDraft.Set(tpl.Bg)
									st.ThemeFgDraft.Set(tpl.Fg)
									st.ThemeCursorDraft.Set(tpl.Cursor)
									st.ThemeSelectDraft.Set(tpl.Select)
									st.ThemeAnsiCSV.Set(strings.Join(tpl.Palette[:], ", "))
								})
							}
						})
					})

					// Core Surface Color Inputs with Live Color Swatch Previews
					renderColorField := func(labelKey string, sig *ui.Signal[string], fallback string, width float32) {
						ui.Column().Style(s.Gap(3), s.Width(width)).Children(func() {
							ui.Text(func() string { return app.T(labelKey) }).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.Dynamic(func() {
									hexV := normalizeHexColor(sig.Get(), fallback)
									ui.Box().Style(
										s.Width(20),
										s.Height(20),
										s.Radius(4),
										s.Background(s.Hex(hexV)),
										s.BorderWidth(1),
										s.BorderColor(s.Palette.BorderStrong),
										s.Shrink(0),
									)
								})
								ui.TextInput(sig).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
							})
						})
					}

					ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
						ui.Column().Style(s.Gap(3), s.Grow(1), s.MinWidth(140)).Children(func() {
							ui.Text(func() string { return app.T("themekey.theme_name") }).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							ui.TextInput(st.ThemeNameDraft).Style(s.Width(s.Fill))
						})
						renderColorField("themekey.bg_lbl", st.ThemeBgDraft, "#0d1117", 125)
						renderColorField("themekey.fg_lbl", st.ThemeFgDraft, "#e6edf3", 125)
						renderColorField("themekey.cursor_lbl", st.ThemeCursorDraft, "#38bdf8", 125)
						renderColorField("themekey.sel_lbl", st.ThemeSelectDraft, "#33467c", 125)
					})

					// Visual 2x8 ANSI 16-Color Swatch Grid + Quick Color Picker Strip + Live Terminal Preview
					ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
						// Left: 2x8 Interactive ANSI Swatch Grid
						ui.Column().Style(
							s.Grow(1),
							s.Padding(8, 10),
							s.Gap(6),
							s.Radius(5),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Dynamic(func() {
								_ = app.Locale.Get()
								pal := parseDraftAnsiPalette16(st.ThemeAnsiCSV.Get())
								selSlot := aux.themeSelSlot.Get()
								if selSlot < 0 || selSlot >= 16 {
									selSlot = 0
								}

								ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
									ui.Text(fmt.Sprintf("%s (ANSI %d: %s)", app.T("themekey.ansi_visual_grid"), selSlot, pal[selSlot])).
										Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
									GhostPillButton(app.T("themekey.toggle_raw_hex"), app.TP("themekey.toggle_raw_hex"), aux.themeShowRaw.Get(), func() {
										aux.themeShowRaw.Update(func(v bool) bool { return !v })
									})
								})

								for rowIdx := 0; rowIdx < 2; rowIdx++ {
									rBase := rowIdx * 8
									ui.Row().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
										for colIdx := 0; colIdx < 8; colIdx++ {
											slot := rBase + colIdx
											colHex := pal[slot]
											isSel := slot == selSlot
											bw := float32(1)
											bc := s.Palette.Border
											if isSel {
												bw = 2
												bc = s.Palette.Accent
											}
											ui.ButtonBase().
												Tooltip(fmt.Sprintf("ANSI %d (%s)", slot, colHex)).
												OnClick(func() { aux.themeSelSlot.Set(slot) }).
												Style(
													s.Grow(1),
													s.Basis(0),
													s.Height(26),
													s.Radius(4),
													s.Background(s.Hex(colHex)),
													s.BorderWidth(bw),
													s.BorderColor(bc),
													s.Cursor(s.CursorPointer),
												)
										}
									})
								}

								// Quick 1-click palette chips to paint the selected ANSI slot without typing hex
								ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
									ui.Text(app.T("themekey.pick_color") + ":").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
									for _, swItem := range curatedSwatchPalette {
										sw := swItem
										ui.ButtonBase().
											Tooltip(sw).
											OnClick(func() { setDraftAnsiSlotColor(st, selSlot, sw) }).
											Style(
												s.Width(16),
												s.Height(16),
												s.Radius(3),
												s.Background(s.Hex(sw)),
												s.BorderWidth(1),
												s.BorderColor(s.Palette.BorderStrong),
												s.Cursor(s.CursorPointer),
											)
									}
								})
							})

							ui.Show(func() bool { return aux.themeShowRaw.Get() }, func() {
								ui.TextInput(st.ThemeAnsiCSV).Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill))
							})
						})

						// Right: Live Mini Terminal Preview Box
						ui.Dynamic(func() {
							bg := normalizeHexColor(st.ThemeBgDraft.Get(), "#0d1117")
							fg := normalizeHexColor(st.ThemeFgDraft.Get(), "#e6edf3")
							cur := normalizeHexColor(st.ThemeCursorDraft.Get(), "#38bdf8")
							pal := parseDraftAnsiPalette16(st.ThemeAnsiCSV.Get())

							ui.Column().Style(
								s.Width(255),
								s.Shrink(0),
								s.Padding(10, 12),
								s.Gap(4),
								s.Radius(5),
								s.Background(s.Hex(bg)),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.BorderStrong),
							).Children(func() {
								ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
									ui.Text("ops@myterm").Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Hex(pal[2])))
									ui.Text("~/deploy").Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Hex(pal[4])))
									ui.Text("$ status").Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Hex(fg)))
								})
								ui.Text("[OK] P2P UDP 225.8 MB/s").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Hex(pal[10])))
								ui.Text("[WARN] retry=1 rtt=2.4ms").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Hex(pal[3])))
								ui.Text("[ERR] port 3306 closed").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Hex(pal[1])))
								ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
									ui.Text("$ ").Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Hex(pal[6])))
									ui.Box().Style(s.Width(8), s.Height(14), s.Background(s.Hex(cur)))
								})
							})
						})
					})

					// Saved Custom Themes Bar + 1-Click File Import / Export / Save & Apply
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Wrap(true), s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Dynamic(func() {
							customs := app.CustomThemes.Get()
							activeTheme := app.TerminalThemeName.Get()
							ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center)).Children(func() {
								for _, ctItem := range customs {
									ct := ctItem
									GhostPillButton(ct.Name, ct.Name, activeTheme == ct.Name, func() {
										st.ThemeNameDraft.Set(ct.Name)
										st.ThemeBgDraft.Set(ct.Background)
										st.ThemeFgDraft.Set(ct.Foreground)
										st.ThemeCursorDraft.Set(ct.Cursor)
										st.ThemeSelectDraft.Set(ct.Selection)
										st.ThemeAnsiCSV.Set(strings.Join(ct.Palette[:], ", "))
										app.setUnifiedThemeInternal(ct.Name)
										_ = app.SaveVault()
									})
									GhostIconButton(IconTrash, app.TP("common.delete"), false, func() {
										app.DeleteCustomTheme(ct.Name)
									})
								}
							})
						})

						ui.Dynamic(func() {
							_ = app.Locale.Get()
							ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
								ui.Button(app.T("themekey.import_file_btn")).OnClick(func() {
									app.OpenVisualFilePicker(PickerOpenFile, app.TP("themekey.import_file_btn"), "", []string{".json", ".toml"}, func(chosen string) {
										raw, err := os.ReadFile(chosen)
										if err != nil {
											st.ThemeStatus.Set(err.Error())
											return
										}
										spec, pErr := ParseCustomThemeText(string(raw))
										if pErr != nil {
											st.ThemeStatus.Set(pErr.Error())
											return
										}
										app.SaveOrUpdateCustomTheme(spec)
										st.ThemeNameDraft.Set(spec.Name)
										st.ThemeBgDraft.Set(spec.Background)
										st.ThemeFgDraft.Set(spec.Foreground)
										st.ThemeCursorDraft.Set(spec.Cursor)
										st.ThemeAnsiCSV.Set(strings.Join(spec.Palette[:], ", "))
										st.ThemeStatus.Set(app.TP("themekey.imported_ok") + ": " + spec.Name)
									})
								})
								ui.Button(app.T("themekey.export_file_btn")).OnClick(func() {
									pal := parseDraftAnsiPalette16(st.ThemeAnsiCSV.Peek())
									spec := vault.CustomThemeSpec{
										Name:       strings.TrimSpace(st.ThemeNameDraft.Peek()),
										Background: normalizeHexColor(st.ThemeBgDraft.Peek(), "#0d1117"),
										Foreground: normalizeHexColor(st.ThemeFgDraft.Peek(), "#e6edf3"),
										Cursor:     normalizeHexColor(st.ThemeCursorDraft.Peek(), "#38bdf8"),
										Selection:  normalizeHexColor(st.ThemeSelectDraft.Peek(), ""),
										Palette:    pal,
									}
									if spec.Name == "" {
										spec.Name = "myterm-theme"
									}
									defOut := filepath.Join(app.defaultExportDir(), strings.ReplaceAll(strings.ToLower(spec.Name), " ", "-")+".json")
									app.OpenVisualFilePicker(PickerSaveFile, app.TP("themekey.export_file_btn"), defOut, []string{".json"}, func(dest string) {
										rawJSON, _ := json.MarshalIndent(spec, "", "  ")
										if wErr := os.WriteFile(dest, rawJSON, 0o644); wErr == nil {
											st.ThemeStatus.Set(app.TP("themekey.exported_ok") + " -> " + dest)
										}
									})
								})
								ui.PrimaryButton(app.T("themekey.save_apply_theme")).OnClick(func() {
									pal := parseDraftAnsiPalette16(st.ThemeAnsiCSV.Peek())
									spec := vault.CustomThemeSpec{
										Name:       st.ThemeNameDraft.Peek(),
										Background: normalizeHexColor(st.ThemeBgDraft.Peek(), "#0d1117"),
										Foreground: normalizeHexColor(st.ThemeFgDraft.Peek(), "#e6edf3"),
										Cursor:     normalizeHexColor(st.ThemeCursorDraft.Peek(), "#38bdf8"),
										Selection:  normalizeHexColor(st.ThemeSelectDraft.Peek(), ""),
										Palette:    pal,
									}
									app.SaveOrUpdateCustomTheme(spec)
									st.ThemeStatus.Set(app.TP("themekey.saved_ok") + ": " + spec.Name)
								})
							})
						})
					})

					ui.Show(func() bool { return aux.themeShowRaw.Get() }, func() {
						ui.Row().Style(s.Gap(6), s.Align(s.End), s.Width(s.Fill)).Children(func() {
							ui.TextArea(st.ImportRawText).
								Placeholder("name = 'Solar Flare' ...").
								Style(s.Font("monospace"), s.Height(58), s.Grow(1))
							ui.Button(func() string { return app.T("themekey.import_btn") }).OnClick(func() {
								spec, err := ParseCustomThemeText(st.ImportRawText.Peek())
								if err != nil {
									st.ThemeStatus.Set(err.Error())
									return
								}
								app.SaveOrUpdateCustomTheme(spec)
								st.ThemeStatus.Set(app.TP("themekey.imported_ok") + ": " + spec.Name)
							})
						})
					})

					ui.Show(func() bool { return st.ThemeStatus.Get() != "" }, func() {
						ui.Text(st.ThemeStatus).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
					})
				})
			})

			ui.Show(func() bool { return st.ActivePane.Get() == "keybindings" }, func() {
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					// Status & Active Key-Recorder Banner
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						recID := aux.keyRecordingID.Get()
						conflict := st.ConflictMsg.Get()
						kStatus := st.KeyStatus.Get()
						if recID != "" {
							ui.Text(app.T("themekey.recording_hint")).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
						} else if conflict != "" {
							ui.Text(app.T("themekey.conflict_pfx") + conflict).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
						} else if kStatus != "" {
							ui.Text(kStatus).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Success))
						}
					})

					ui.ScrollView().Style(
						s.Height(305),
						s.Width(s.Fill),
						s.Padding(6, 10, 6, 6),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
							for _, specItem := range RemappableShortcutActions() {
								spec := specItem
								sig := st.Bindings[spec.ID]
								ui.Row().Style(
									s.Justify(s.SpaceBetween),
									s.Align(s.Center),
									s.Padding(5, 8),
									s.Radius(4),
									s.Background(s.Palette.Surface),
									s.Gap(6),
									s.Width(s.Fill),
								).Children(func() {
									ui.Text(func() string { return app.T(spec.LabelKey) }).Style(s.FontSize(11.5), s.Grow(1), s.MinWidth(0), s.SingleLine(true))
									ui.Dynamic(func() {
										_ = app.Locale.Get()
										isRec := aux.keyRecordingID.Get() == spec.ID
										lbl := app.T("themekey.record_btn")
										if isRec {
											lbl = app.T("themekey.press_keys")
										}
										GhostPillButton(lbl, app.TP("themekey.record_btn"), isRec, func() {
											if aux.keyRecordingID.Peek() == spec.ID {
												aux.keyRecordingID.Set("")
											} else {
												aux.keyRecordingID.Set(spec.ID)
											}
										})
									})
									ui.TextInput(sig).
										OnSubmit(func() { _ = app.SetCustomKeybinding(spec.ID, sig.Peek()) }).
										Style(s.Font("monospace"), s.Width(145))
									GhostPillButton(func() string { return app.T("conn.save") }(), spec.ID, false, func() {
										_ = app.SetCustomKeybinding(spec.ID, sig.Peek())
									})
									GhostPillButton(func() string { return app.T("themekey.row_default") }(), spec.DefaultBinding, false, func() {
										_ = app.SetCustomKeybinding(spec.ID, spec.DefaultBinding)
									})
								})
							}
						})
					})

					ui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
						DangerButton(func() string { return app.T("themekey.reset_keys") }, func() {
							aux.keyRecordingID.Set("")
							app.ResetCustomKeybindings()
						})
					})
				})
			})
		})
	})
}

// NewAppStateWithVaultPath creates an AppState bound to a custom `vaultPath` and immediately loads/auto-unlocks it.
func NewAppStateWithVaultPath(vaultPath string) *AppState {
	st := NewAppState()
	if strings.TrimSpace(vaultPath) != "" {
		st.VaultPath = vaultPath
		st.loadVaultOnStartup()
		st.SyncKnownHostsPathWithVault()
		st.RefreshVaultMetadata()
	}
	return st
}
