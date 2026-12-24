//go:build linux && (amd64 || arm64)

/**
 * @file appicon_linux.go
 * @brief Pure-Go (`CGO_ENABLED=0`) Linux Wayland & GTK4 `GtkIconTheme` + XDG `hicolor` / `.desktop`
 *        application icon installer so standalone `./myterm` binaries show crisp taskbar/launcher/Alt-Tab icons
 *        on KDE Plasma Wayland, GNOME Wayland, Sway/Hyprland, and X11 without requiring a `.deb`/`.rpm` install.
 * @ingroup app_entry
 */
package appicon

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/egoist/mygo"
)

const (
	linuxAppSlug      = "myterm"
	linuxAppReverseID = "io.github.scriptk1d.myterm"
)

var (
	gtkIconOnce sync.Once
	seededTheme string

	fnGdkDisplayGetDefault      func() uintptr
	fnGtkIconThemeGetForDisplay func(display uintptr) uintptr
	fnGtkIconThemeAddSearchPath func(theme uintptr, path *byte)
	fnGtkWindowSetDefaultIcon   func(name *byte)
	fnGtkWindowSetIconName      func(win uintptr, name *byte)
)

func cStr(s string) *byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return &b[0]
}

func resolveXDGDataHome() string {
	if v := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); v != "" {
		return v
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".local", "share")
	}
	return ""
}

func writeFileIfChanged(path string, data []byte, perm os.FileMode) error {
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

// SeedXDGIconAndDesktopEntry idempotently installs `myterm` (`64x64`, `256x256`, `scalable` SVG) into `dataHome/icons/hicolor`
// and writes `dataHome/applications/myterm.desktop` (`StartupWMClass=myterm`, `Icon=myterm`) so Wayland compositors and GTK4
// resolve the application icon immediately. Returns the `icons` root directory for `gtk_icon_theme_add_search_path`.
func SeedXDGIconAndDesktopEntry(dataHome, execPath string) (iconsRoot string, err error) {
	dataHome = strings.TrimSpace(dataHome)
	if dataHome == "" {
		return "", nil
	}
	iconsRoot = filepath.Join(dataHome, "icons")
	for _, appName := range []string{linuxAppSlug, linuxAppReverseID} {
		if wErr := writeFileIfChanged(filepath.Join(iconsRoot, "hicolor", "64x64", "apps", appName+".png"), embeddedPNG64, 0o644); wErr != nil {
			return "", wErr
		}
		if wErr := writeFileIfChanged(filepath.Join(iconsRoot, "hicolor", "256x256", "apps", appName+".png"), embeddedPNG256, 0o644); wErr != nil {
			return "", wErr
		}
		if wErr := writeFileIfChanged(filepath.Join(iconsRoot, "hicolor", "scalable", "apps", appName+".svg"), embeddedSVG, 0o644); wErr != nil {
			return "", wErr
		}
	}

	wmClass := linuxAppSlug
	quotedExec := linuxAppSlug
	if strings.TrimSpace(execPath) != "" {
		wmClass = filepath.Base(execPath)
		if strings.ContainsAny(execPath, " \t\"") {
			quotedExec = `"` + strings.ReplaceAll(execPath, `"`, `\"`) + `"`
		} else {
			quotedExec = execPath
		}
	}
	// If the binary was invoked under another filename (e.g. myterm-linux-amd64), seed a matching icon name too!
	if wmClass != "" && wmClass != linuxAppSlug && wmClass != linuxAppReverseID && !strings.HasSuffix(wmClass, ".test") {
		_ = writeFileIfChanged(filepath.Join(iconsRoot, "hicolor", "256x256", "apps", wmClass+".png"), embeddedPNG256, 0o644)
		_ = writeFileIfChanged(filepath.Join(iconsRoot, "hicolor", "scalable", "apps", wmClass+".svg"), embeddedSVG, 0o644)
	}

	if !strings.HasSuffix(wmClass, ".test") {
		desktopBody := strings.Join([]string{
			"[Desktop Entry]",
			"Type=Application",
			"Version=1.0",
			"Name=myterm",
			"GenericName=Multi-Protocol Terminal & Remote Control Workbench",
			"Comment=Pure-Go Multi-Protocol Terminal, MyDesk E2EE Remote Control, Wireshark PCAP, Cloudflare Tunnel & S3 Workbench",
			"Exec=" + quotedExec,
			"Icon=" + linuxAppSlug,
			"Terminal=false",
			"Categories=System;TerminalEmulator;Network;Development;",
			"StartupWMClass=" + wmClass,
			"",
		}, "\n")
		_ = writeFileIfChanged(filepath.Join(dataHome, "applications", linuxAppSlug+".desktop"), []byte(desktopBody), 0o644)
		if wmClass != "" && wmClass != linuxAppSlug {
			_ = writeFileIfChanged(filepath.Join(dataHome, "applications", wmClass+".desktop"), []byte(desktopBody), 0o644)
		}
	}
	return iconsRoot, nil
}

func ensureGTK4IconBindings() {
	gtkIconOnce.Do(func() {
		lib, err := purego.Dlopen("libgtk-4.so.1", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil || lib == 0 {
			return
		}
		bindOpt := func(fnPtr any, sym string) {
			if addr, sErr := purego.Dlsym(lib, sym); sErr == nil && addr != 0 {
				purego.RegisterFunc(fnPtr, addr)
			}
		}
		bindOpt(&fnGdkDisplayGetDefault, "gdk_display_get_default")
		bindOpt(&fnGtkIconThemeGetForDisplay, "gtk_icon_theme_get_for_display")
		bindOpt(&fnGtkIconThemeAddSearchPath, "gtk_icon_theme_add_search_path")
		bindOpt(&fnGtkWindowSetDefaultIcon, "gtk_window_set_default_icon_name")
		bindOpt(&fnGtkWindowSetIconName, "gtk_window_set_icon_name")
	})
}

func bootstrapPlatformAppIcon() {
	exe, _ := os.Executable()
	if root, err := SeedXDGIconAndDesktopEntry(resolveXDGDataHome(), exe); err == nil && root != "" {
		seededTheme = root
	} else {
		// Fallback to /tmp/myterm-icons-<uid> when $HOME is read-only
		tmpIcons := filepath.Join(os.TempDir(), "myterm-xdg-data")
		if root2, err2 := SeedXDGIconAndDesktopEntry(tmpIcons, exe); err2 == nil {
			seededTheme = root2
		}
	}

	mygo.RunOnMain(func() {
		ensureGTK4IconBindings()
		if seededTheme != "" && fnGdkDisplayGetDefault != nil && fnGtkIconThemeGetForDisplay != nil && fnGtkIconThemeAddSearchPath != nil {
			if disp := fnGdkDisplayGetDefault(); disp != 0 {
				if theme := fnGtkIconThemeGetForDisplay(disp); theme != 0 {
					p := cStr(seededTheme)
					fnGtkIconThemeAddSearchPath(theme, p)
					_ = unsafe.Pointer(p)
				}
			}
		}
		if fnGtkWindowSetDefaultIcon != nil {
			name := cStr(linuxAppSlug)
			fnGtkWindowSetDefaultIcon(name)
			_ = unsafe.Pointer(name)
		}
	})
}

func applyPlatformWindowIcon(win *mygo.Window) {
	if win == nil {
		return
	}
	mygo.RunOnMain(func() {
		ensureGTK4IconBindings()
		h := win.NativeHandle()
		if h != 0 && fnGtkWindowSetIconName != nil {
			name := cStr(linuxAppSlug)
			fnGtkWindowSetIconName(h, name)
			_ = unsafe.Pointer(name)
		}
	})
}
