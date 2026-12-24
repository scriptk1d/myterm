//go:build !windows

/**
 * @file file_clipboard_other.go
 * @brief POSIX (Linux Wayland/X11 `text/uri-list` + `x-special/gnome-copied-files` and macOS `NSPasteboard`)
 *        native OS file clipboard reader and writer for `pkg/mydesk`.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"myterm/pkg/sysfallback"
)

func hostOSClipboardSequenceNumber() (uint32, bool) {
	return 0, false
}

// SetHostOSClipboardFiles writes absolute file/folder paths onto the Linux (`wl-copy`/`xclip`) or macOS (`NSPasteboard`)
// system file clipboard so native file managers (`Nautilus`, `Dolphin`, `Thunar`, `Finder`) can paste them via `Ctrl+V`/`Cmd+V`.
func SetHostOSClipboardFiles(paths []string) error {
	var clean []string
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			clean = append(clean, abs)
		} else {
			clean = append(clean, filepath.Clean(p))
		}
	}
	if len(clean) == 0 {
		return errors.New("posix file clipboard: empty file list")
	}

	switch runtime.GOOS {
	case "darwin":
		if osaBin, err := exec.LookPath("osascript"); err == nil {
			// Pass paths strictly via argv (`on run argv`) so filenames never undergo AppleScript code interpolation!
			script := `on run argv
set fileList to {}
repeat with p in argv
set end of fileList to (POSIX file p)
end repeat
if (count of fileList) is 1 then
set the clipboard to (item 1 of fileList)
else
set the clipboard to fileList
end if
end run`
			args := append([]string{"-e", script}, clean...)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, osaBin, args...)
			sysfallback.HideSubprocessWindow(cmd)
			return cmd.Run()
		}

	case "linux":
		var uriLines []string
		gnomeLines := []string{"copy"}
		for _, p := range clean {
			u := (&url.URL{Scheme: "file", Path: filepath.ToSlash(p)}).String()
			uriLines = append(uriLines, u)
			gnomeLines = append(gnomeLines, u)
		}
		if wlPath, err := exec.LookPath("wl-copy"); err == nil && os.Getenv("WAYLAND_DISPLAY") != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			cmd := exec.CommandContext(ctx, wlPath, "--type", "text/uri-list")
			sysfallback.HideSubprocessWindow(cmd)
			cmd.Stdin = strings.NewReader(strings.Join(uriLines, "\r\n") + "\r\n")
			return cmd.Run()
		}
		if xclipPath, err := exec.LookPath("xclip"); err == nil && os.Getenv("DISPLAY") != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			defer cancel()
			cmd := exec.CommandContext(ctx, xclipPath, "-selection", "clipboard", "-t", "x-special/gnome-copied-files")
			sysfallback.HideSubprocessWindow(cmd)
			cmd.Stdin = strings.NewReader(strings.Join(gnomeLines, "\n"))
			return cmd.Run()
		}
	}
	return nil
}

// ReadHostOSClipboardFiles inspects the Linux (`wl-paste`/`xclip`) or macOS (`osascript`) system file clipboard
// and returns local absolute file/folder paths if the clipboard currently holds copied files.
func ReadHostOSClipboardFiles() ([]string, error) {
	switch runtime.GOOS {
	case "linux":
		if wlPaste, err := exec.LookPath("wl-paste"); err == nil && os.Getenv("WAYLAND_DISPLAY") != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
			tCmd := exec.CommandContext(ctx, wlPaste, "--list-types")
			sysfallback.HideSubprocessWindow(tCmd)
			typesOut, tErr := tCmd.Output()
			cancel()
			if tErr == nil {
				typesStr := string(typesOut)
				mime := ""
				if strings.Contains(typesStr, "x-special/gnome-copied-files") {
					mime = "x-special/gnome-copied-files"
				} else if strings.Contains(typesStr, "text/uri-list") {
					mime = "text/uri-list"
				}
				if mime != "" {
					ctx2, cancel2 := context.WithTimeout(context.Background(), 900*time.Millisecond)
					rCmd := exec.CommandContext(ctx2, wlPaste, "--no-newline", "--type", mime)
					sysfallback.HideSubprocessWindow(rCmd)
					raw, rErr := rCmd.Output()
					cancel2()
					if rErr == nil {
						return parseFileURIListClipboard(string(raw)), nil
					}
				}
			}
		}
		if xclipPath, err := exec.LookPath("xclip"); err == nil && os.Getenv("DISPLAY") != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
			tCmd := exec.CommandContext(ctx, xclipPath, "-selection", "clipboard", "-t", "TARGETS", "-o")
			sysfallback.HideSubprocessWindow(tCmd)
			typesOut, tErr := tCmd.Output()
			cancel()
			if tErr == nil {
				typesStr := string(typesOut)
				mime := ""
				if strings.Contains(typesStr, "x-special/gnome-copied-files") {
					mime = "x-special/gnome-copied-files"
				} else if strings.Contains(typesStr, "text/uri-list") {
					mime = "text/uri-list"
				}
				if mime != "" {
					ctx2, cancel2 := context.WithTimeout(context.Background(), 900*time.Millisecond)
					rCmd := exec.CommandContext(ctx2, xclipPath, "-selection", "clipboard", "-t", mime, "-o")
					sysfallback.HideSubprocessWindow(rCmd)
					raw, rErr := rCmd.Output()
					cancel2()
					if rErr == nil {
						return parseFileURIListClipboard(string(raw)), nil
					}
				}
			}
		}
	}
	return nil, nil
}

func parseFileURIListClipboard(raw string) []string {
	var out []string
	for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || ln == "copy" || ln == "cut" {
			continue
		}
		if strings.HasPrefix(ln, "file://") {
			if u, err := url.Parse(ln); err == nil && u.Path != "" {
				p := filepath.FromSlash(u.Path)
				if _, sErr := os.Stat(p); sErr == nil {
					out = append(out, filepath.Clean(p))
				}
			}
		}
		if len(out) >= maxClipOfferFiles {
			break
		}
	}
	return out
}
