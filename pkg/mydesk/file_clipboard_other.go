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

func defaultClipboardStageShareDir() string {
	return DefaultSandboxedShareDir()
}

// RunUserClipboardHelperCLI is a Windows-only user-session clipboard helper stub.
func RunUserClipboardHelperCLI(_ string) error {
	return nil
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
			// Note: in JXA Objective-C bridging, `clearContents()` is a method (not a @property) and MUST be called with `()`
			// before `writeObjects(arr)`, otherwise `NSPasteboard` rejects writes when owned by another app.
			jxaScript := `ObjC.import('AppKit');
function run(argv) {
  var pb = $.NSPasteboard.generalPasteboard;
  pb.clearContents();
  var arr = $.NSMutableArray.alloc.init;
  for (var i = 0; i < argv.length; i++) {
    var u = $.NSURL.fileURLWithPath($(argv[i]));
    if (u) arr.addObject(u);
  }
  pb.writeObjects(arr);
}`
			args := append([]string{"-l", "JavaScript", "-e", jxaScript}, clean...)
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
			// Write gnome-copied-files / uri-list so KDE Dolphin, GNOME Nautilus, Thunar & Nemo all accept Ctrl+V!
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

// ReadHostOSClipboardFiles inspects the Linux (`wl-paste`/`xclip`) or macOS (`NSPasteboard` via JXA) system file clipboard
// and returns local absolute file/folder paths if the clipboard currently holds copied files.
func ReadHostOSClipboardFiles() ([]string, error) {
	switch runtime.GOOS {
	case "darwin":
		if osaBin, err := exec.LookPath("osascript"); err == nil {
			jxaRead := `ObjC.import('AppKit');
var pb = $.NSPasteboard.generalPasteboard;
var out = [];
var seen = {};
function pushPath(p) {
  if (p && !seen[p]) { seen[p] = true; out.push(p); }
}
try {
  var plist = pb.propertyListForType($('NSFilenamesPboardType'));
  if (plist && !plist.isNil()) {
    var jsArr = ObjC.deepUnwrap(plist);
    if (Array.isArray(jsArr)) {
      for (var i = 0; i < jsArr.length; i++) pushPath(jsArr[i]);
    }
  }
} catch (e) {}
if (out.length === 0) {
  try {
    var urls = pb.readObjectsForClassesOptions($.NSArray.arrayWithObject($.NSURL.class()), $());
    if (urls && !urls.isNil()) {
      var n = urls.count;
      for (var j = 0; j < n; j++) {
        var u = urls.objectAtIndex(j);
        if (u && u.isFileURL) pushPath(ObjC.unwrap(u.path));
      }
    }
  } catch (e2) {}
}
if (out.length === 0) {
  try {
    var rawURL = pb.stringForType($('public.file-url'));
    if (rawURL && !rawURL.isNil()) {
      var fu = $.NSURL.URLWithString(rawURL);
      if (fu && fu.isFileURL) pushPath(ObjC.unwrap(fu.path));
    }
  } catch (e3) {}
}
out.join('\n');`
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			cmd := exec.CommandContext(ctx, osaBin, "-l", "JavaScript", "-e", jxaRead)
			sysfallback.HideSubprocessWindow(cmd)
			rawOut, rErr := cmd.Output()
			cancel()
			if rErr == nil && len(rawOut) > 0 {
				var out []string
				for _, ln := range strings.Split(strings.ReplaceAll(string(rawOut), "\r\n", "\n"), "\n") {
					p := strings.TrimSpace(ln)
					if p == "" {
						continue
					}
					if _, sErr := os.Stat(p); sErr == nil {
						out = append(out, filepath.Clean(p))
					}
					if len(out) >= maxClipOfferFiles {
						break
					}
				}
				return out, nil
			}
		}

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
