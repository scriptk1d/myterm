/**
 * @file appicon.go
 * @brief Embedded cross-platform application icon assets (`256x256` & `64x64` RGBA PNG + vector SVG)
 *        and runtime window/dock/taskbar icon installer for Linux (X11 + Wayland/GTK4), Windows, and macOS.
 * @ingroup app_entry
 */
package appicon

import (
	_ "embed"

	mygo "github.com/scriptk1d/nothing/desktop"
)

//go:embed icon_256.png
var embeddedPNG256 []byte

//go:embed icon_64.png
var embeddedPNG64 []byte

//go:embed icon.svg
var embeddedSVG []byte

// PNG256 returns a copy of the embedded `256x256` RGBA PNG application icon.
func PNG256() []byte {
	out := make([]byte, len(embeddedPNG256))
	copy(out, embeddedPNG256)
	return out
}

// PNG64 returns a copy of the embedded `64x64` RGBA PNG application icon.
func PNG64() []byte {
	out := make([]byte, len(embeddedPNG64))
	copy(out, embeddedPNG64)
	return out
}

// SVG returns a copy of the embedded vector SVG brand icon (`0` unsupported ops in `ui.MustParseSVG`).
func SVG() []byte {
	out := make([]byte, len(embeddedSVG))
	copy(out, embeddedSVG)
	return out
}

// BootstrapAppIcon seeds platform desktop/dock icon metadata (such as macOS Dock icon, X11 default window icon,
// and Linux Wayland/GTK4 XDG hicolor + `.desktop` launcher icon theme entries).
func BootstrapAppIcon() {
	bootstrapPlatformAppIcon()
	_ = mygo.App.Dock.SetIcon(embeddedPNG256)
}

// ApplyWindowIcon binds the embedded application icon to a newly created top-level `mygo.Window`
// across Windows (`WM_SETICON`), Linux X11 (`_NET_WM_ICON`), Linux Wayland/GTK4 (`gtk_window_set_icon_name`), and macOS.
func ApplyWindowIcon(win *mygo.Window) {
	if win == nil {
		return
	}
	_ = win.SetIcon(embeddedPNG256)
	applyPlatformWindowIcon(win)
}
