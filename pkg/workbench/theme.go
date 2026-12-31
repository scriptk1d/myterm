/**
 * @file theme.go
 * @brief Unified terminal palette to MyGo window UI theme derivation engine.
 * @ingroup workbench
 */
package workbench

import (
	"math"

	terminal "myterm/pkg/vtterm"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// FeaturedThemes returns curated popular terminal themes shown directly in quick menus
// (while all hundreds of built-in terminal themes remain accessible via Command Palette).
func FeaturedThemes() []string {
	return []string{
		"Catppuccin Mocha",
		"Dracula",
		"Tokyo Night",
		"Nord",
		"Gruvbox Dark",
		"Rose Pine",
		"One Half Dark",
		"Solarized Dark Higher Contrast",
		"Catppuccin Latte",
		"Solarized Light",
	}
}

// DeriveWorkbenchTheme synthesizes a cohesive, zero-seam *ui.Theme directly from the named
// terminal *terminal.Theme in OKLab color space.
//
// Note on Spacing: MyGo scales every widget's internal baseStyle dimensions (including built-in
// overlay, popup, menu, and palette MaxWidth/Padding) by Theme.Spacing / 4.0. Keeping Spacing at 3.5
// ensures popups, select dropdowns, and dialogs retain healthy proportions without clamping!
func DeriveWorkbenchTheme(themeName string) (*ui.Theme, *terminal.Theme) {
	termTheme, err := terminal.BuiltinTheme(themeName)
	if err != nil || termTheme == nil {
		termTheme, err = terminal.BuiltinTheme("Catppuccin Mocha")
		if err != nil || termTheme == nil {
			termTheme = terminal.DarkTheme()
		}
	}
	return DeriveWorkbenchThemeFromTerminalTheme(termTheme), termTheme
}

// DeriveWorkbenchThemeFromTerminalTheme derives a cohesive *ui.Theme in OKLab space from any *terminal.Theme.
func DeriveWorkbenchThemeFromTerminalTheme(termTheme *terminal.Theme) *ui.Theme {
	if termTheme == nil {
		termTheme = terminal.DarkTheme()
	}
	bg := termTheme.Background.SRGB()
	fg := termTheme.Foreground.SRGB()
	if !bg.IsSet() {
		bg = s.Hex("#1e1e2e")
	}
	if !fg.IsSet() {
		fg = s.Hex("#cdd6f4")
	}

	isDark := relativeLuminance(bg) < 0.48
	var out *ui.Theme
	if isDark {
		out = ui.DarkTheme()
	} else {
		out = ui.LightTheme()
	}
	out.Dark = isDark

	// Exact terminal background match eliminates any seam between Shell/VT canvas and window chrome
	out.Background = bg
	if isDark {
		out.Surface = bg.MixOklab(s.RGB(6, 7, 10), 0.22)
	} else {
		out.Surface = bg.MixOklab(s.RGB(15, 20, 30), 0.055)
	}

	out.SurfaceHover = bg.MixOklab(fg, 0.085)
	out.SurfacePressed = bg.MixOklab(fg, 0.145)
	out.Border = bg.MixOklab(fg, 0.105)
	out.BorderStrong = bg.MixOklab(fg, 0.185)
	out.Text = fg
	out.TextMuted = bg.MixOklab(fg, 0.56)

	accent := pickHarmoniousAccent(termTheme, bg, isDark)
	out.Accent = accent
	if isDark {
		out.AccentHover = accent.MixOklab(s.RGB(255, 255, 255), 0.14)
		out.AccentPressed = accent.MixOklab(s.RGB(0, 0, 0), 0.14)
	} else {
		out.AccentHover = accent.MixOklab(s.RGB(0, 0, 0), 0.12)
		out.AccentPressed = accent.MixOklab(s.RGB(0, 0, 0), 0.22)
	}
	if relativeLuminance(accent) > 0.44 {
		out.AccentText = s.RGB(17, 18, 24)
	} else {
		out.AccentText = s.RGB(250, 251, 254)
	}
	out.InactiveAccent = bg.MixOklab(accent, 0.45)

	if c := termTheme.Palette[1].SRGB(); c.IsSet() {
		out.Danger = c
	}
	if c := termTheme.Palette[2].SRGB(); c.IsSet() {
		out.Success = c
	}
	if c := termTheme.Palette[3].SRGB(); c.IsSet() {
		out.Warning = c
	}

	if sel := termTheme.Selection.SRGB(); sel.IsSet() {
		out.Selection = sel.Alpha(0.38)
	} else {
		out.Selection = accent.Alpha(0.28)
	}
	out.Focus = accent.Alpha(0.60)
	out.Scrollbar = fg.Alpha(0.34)
	out.Inverse = fg
	out.InverseText = bg

	// Crisp IDE metrics without shrinking built-in MyGo overlay widths (Spacing=3.5 => 0.875x base scale)
	out.FontSize = 12.0
	out.Spacing = 3.5
	out.Radius = 4.0
	out.ScrollbarWidth = 6.0
	out.ScrollbarStyle = ui.ScrollbarStyle{
		ThumbWidth: 6.0,
		TrackWidth: 10.0,
		MinLength:  28.0,
		Track:      fg.Alpha(0.07),
		Thumb:      fg.Alpha(0.36),
		Hover:      fg.Alpha(0.55),
		Active:     accent.Alpha(0.75),
	}
	out.FocusRingWidth = 1.0
	out.FocusRingOffset = 0.0

	return out
}

func pickHarmoniousAccent(th *terminal.Theme, bg s.Color, isDark bool) s.Color {
	candidates := []s.Color{
		th.Palette[4].SRGB(),
		th.Palette[12].SRGB(),
		th.Palette[5].SRGB(),
		th.Palette[6].SRGB(),
		th.Cursor.SRGB(),
	}
	bgLum := relativeLuminance(bg)
	for _, c := range candidates {
		if !c.IsSet() {
			continue
		}
		diff := math.Abs(relativeLuminance(c) - bgLum)
		if (isDark && diff >= 0.16) || (!isDark && diff >= 0.14) {
			return c
		}
	}
	if isDark {
		return s.Hex("#89b4fa")
	}
	return s.Hex("#1e66f5")
}

func relativeLuminance(c s.Color) float64 {
	lin := func(v uint8) float64 {
		x := float64(v) / 255.0
		if x <= 0.03928 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c.R) + 0.7152*lin(c.G) + 0.0722*lin(c.B)
}
