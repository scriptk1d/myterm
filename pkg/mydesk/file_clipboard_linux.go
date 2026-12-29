// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build linux

/**
 * @file file_clipboard_linux.go
 * @brief Linux Wayland (`wl-copy`/`wl-paste`) and X11 (`xclip`) `text/uri-list` &
 *        `x-special/gnome-copied-files` file clipboard reader and writer for `pkg/mydesk`.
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

// SetHostOSClipboardFiles writes absolute file/folder paths onto the Linux Wayland or X11 file clipboard
// so native file managers (`Nautilus`, `Dolphin`, `Thunar`, `Nemo`) accept `Ctrl+V` directly.
func SetHostOSClipboardFiles(paths []string) error {
	clean := normalizeLocalClipboardPaths(paths)
	if len(clean) == 0 {
		return errors.New("linux file clipboard: empty file list")
	}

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
	return nil
}

// ReadHostOSClipboardFiles inspects the Linux Wayland (`wl-paste`) or X11 (`xclip`) file clipboard
// and returns copied local absolute file/folder paths.
func ReadHostOSClipboardFiles() ([]string, error) {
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
	return nil, nil
}
