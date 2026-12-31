// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file builtin_theme.go
 * @brief Pure-Go Native GPU Virtual Terminal component (builtin_theme.go).
 * @ingroup vtterm
 */
package vtterm

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/scriptk1d/nothing/style"
)

// BuiltinTheme returns a theme of modern terminal by its name, as modern terminal
// theme option takes it ("Catppuccin Mocha", "Dracula", "Rose Pine
// Dawn"…): a theme file of the user's in modern terminal themes directory
// ($XDG_CONFIG_HOME/myterm/themes, ~/.config/myterm/themes by
// default, and %LOCALAPPDATA%\myterm\themes before it on Windows),
// else one of the themes modern terminal ships, which the plugin carries, of any
// case; or the theme file a path names. Each call returns
// a new Theme.
func BuiltinTheme(name string) (*Theme, error) {
	if filepath.IsAbs(name) {
		return readBuiltinTheme(name)
	}
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return nil, fmt.Errorf("terminal: %q names no built-in theme", name)
	}
	for _, dir := range builtinThemesDirs() {
		th, err := readBuiltinTheme(filepath.Join(dir, name))
		if !errors.Is(err, fs.ErrNotExist) {
			return th, err
		}
	}
	i := slices.IndexFunc(builtinThemes[:], func(t builtinTheme) bool { return t.name == name })
	if i < 0 {
		i = slices.IndexFunc(builtinThemes[:], func(t builtinTheme) bool { return strings.EqualFold(t.name, name) })
	}
	if i < 0 {
		return nil, fmt.Errorf("vtterm: unknown built-in theme %q", name)
	}
	return builtinThemes[i].theme(), nil
}

// BuiltinThemes returns the names BuiltinTheme takes, sorted: those of the
// user's theme files and of the themes modern terminal ships.
var (
	sortedBuiltinThemeNamesOnce sync.Once
	sortedBuiltinThemeNames     []string
)

func compareFoldThemeName(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		ca, cb := a[i], b[i]
		if ca >= 0x80 || cb >= 0x80 {
			if c := strings.Compare(strings.ToLower(a), strings.ToLower(b)); c != 0 {
				return c
			}
			return strings.Compare(a, b)
		}
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			if ca < cb {
				return -1
			}
			return 1
		}
	}
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func getSortedBuiltinOnlyThemeNames() []string {
	sortedBuiltinThemeNamesOnce.Do(func() {
		names := make([]string, len(builtinThemes))
		for i, t := range builtinThemes {
			names[i] = t.name
		}
		slices.SortFunc(names, compareFoldThemeName)
		sortedBuiltinThemeNames = slices.Compact(names)
	})
	return sortedBuiltinThemeNames
}

func BuiltinThemes() []string {
	base := getSortedBuiltinOnlyThemeNames()
	var custom []string
	for _, dir := range builtinThemesDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				custom = append(custom, e.Name())
			}
		}
	}
	if len(custom) == 0 {
		out := make([]string, len(base))
		copy(out, base)
		return out
	}
	names := make([]string, 0, len(base)+len(custom))
	names = append(names, base...)
	names = append(names, custom...)
	slices.SortFunc(names, compareFoldThemeName)
	return slices.Compact(names)
}

// builtinThemesDirs returns the directories of the user's themes of
// modern terminal, first to last: $XDG_CONFIG_HOME/myterm/themes when it is set,
// else ~/.config/myterm/themes, which Windows reads after
// %LOCALAPPDATA%\myterm\themes.
func builtinThemesDirs() []string {
	home, _ := os.UserHomeDir()
	return builtinThemesDirsOn(runtime.GOOS, os.Getenv, home)
}

func builtinThemesDirsOn(goos string, getenv func(string) string, home string) []string {
	var dirs []string
	if dir := getenv("XDG_CONFIG_HOME"); dir != "" {
		dirs = append(dirs, dir)
	} else {
		if dir := getenv("LOCALAPPDATA"); dir != "" && goos == "windows" {
			dirs = append(dirs, dir)
		}
		if home != "" {
			dirs = append(dirs, filepath.Join(home, ".config"))
		}
	}
	for i, dir := range dirs {
		dirs[i] = filepath.Join(dir, "myterm", "themes")
	}
	return dirs
}

func readBuiltinTheme(path string) (*Theme, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("terminal: %w", err)
	}
	th, err := ParseBuiltinTheme(data)
	if err != nil {
		return nil, fmt.Errorf("%w in %s", err, path)
	}
	return th, nil
}

// ParseBuiltinTheme reads a theme in modern terminal format, modern terminal
// configuration's lines that set colors:
//
//	palette = 0=`#45475a`
//	…
//	palette = 15=`#a6adc8`
//	background = `#1e1e2e`
//	foreground = `#cdd6f4`
//	cursor-color = `#f5e0dc`
//	cursor-text = `#1e1e2e`
//	selection-background = `#f5e0dc`
//	selection-foreground = `#1e1e2e`
//
// Colors are in hex (`#rgb`, `#rrggbb`, rrggbb…). Other lines of modern terminal
// configuration are ignored, as are the palette's colors past the 16th,
// and the colors set to cell-foreground or cell-background, which the
// terminal then picks itself (see Theme). The colors a theme leaves out
// are those of DarkTheme, or LightTheme when its background is light.
func ParseBuiltinTheme(data []byte) (*Theme, error) {
	var (
		th  Theme
		set = map[string]bool{}
	)
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("terminal: line %d of the theme sets nothing", n)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = value[1 : len(value)-1]
		}
		var dst *style.Color
		switch key {
		case "background":
			dst = &th.Background
		case "foreground":
			dst = &th.Foreground
		case "cursor-color":
			dst = &th.Cursor
		case "cursor-text":
			dst = &th.CursorText
		case "selection-background":
			dst = &th.Selection
		case "selection-foreground":
			dst = &th.SelectionText
		case "search-background":
			dst = &th.Search
		case "search-foreground":
			dst = &th.SearchText
		case "search-selected-background":
			dst = &th.SearchSelected
		case "search-selected-foreground":
			dst = &th.SearchSelectedText
		case "palette":
			i, c, ok := strings.Cut(value, "=")
			index, err := strconv.ParseUint(strings.TrimSpace(i), 0, 8)
			if !ok || err != nil {
				return nil, fmt.Errorf("terminal: line %d of the theme: %q is no palette entry, as 0=#000000", n, value)
			}
			if index >= 16 {
				continue
			}
			dst, value, key = &th.Palette[index], strings.TrimSpace(c), "palette"+strconv.Itoa(int(index))
		default:
			continue
		}
		if value == "" || value == "cell-foreground" || value == "cell-background" {
			*dst, set[key] = style.Color{}, false
			continue
		}
		c, ok := parseHexColor(value)
		if !ok {
			return nil, fmt.Errorf("terminal: line %d of the theme: %q is no color in hex", n, value)
		}
		*dst, set[key] = c, true
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	def := DarkTheme()
	if set["background"] && !th.dark() {
		def = LightTheme()
	}
	if !set["background"] {
		th.Background = def.Background
	}
	if !set["foreground"] {
		th.Foreground = def.Foreground
	}
	for i := range th.Palette {
		if !set["palette"+strconv.Itoa(i)] {
			th.Palette[i] = def.Palette[i]
		}
	}
	return &th, nil
}

// parseHexColor parses a color as modern terminal does in hex: `#rgb`, `#rrggbb`,
// `#rrrgggbbb` or `#rrrrggggbbbb`, or the first two without #.
func parseHexColor(s string) (style.Color, bool) {
	hex, ok := strings.CutPrefix(s, "#")
	if !ok && len(hex) != 3 && len(hex) != 6 {
		return style.Color{}, false
	}
	if len(hex) == 0 || len(hex)%3 != 0 || len(hex) > 12 {
		return style.Color{}, false
	}
	w := len(hex) / 3
	var rgb [3]uint8
	for i := range rgb {
		v, err := strconv.ParseUint(hex[i*w:(i+1)*w], 16, 16)
		if err != nil {
			return style.Color{}, false
		}
		rgb[i] = uint8(v * 255 / (1<<(4*w) - 1))
	}
	return style.RGB(rgb[0], rgb[1], rgb[2]), true
}

// builtinTheme is a theme modern terminal ships: the palette's 16 colors, then the
// background, the foreground, the cursor's color and text, and the
// selection's background and text, as 0xRRGGBB.
type builtinTheme struct {
	name   string
	colors [22]uint32
}

func (t *builtinTheme) theme() *Theme {
	c := func(i int) style.Color {
		v := t.colors[i]
		return style.RGB(uint8(v>>16), uint8(v>>8), uint8(v))
	}
	th := &Theme{
		Background: c(16), Foreground: c(17),
		Cursor: c(18), CursorText: c(19),
		Selection: c(20), SelectionText: c(21),
	}
	for i := range th.Palette {
		th.Palette[i] = c(i)
	}
	return th
}
