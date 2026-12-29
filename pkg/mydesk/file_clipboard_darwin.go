// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin

/**
 * @file file_clipboard_darwin.go
 * @brief macOS `NSPasteboard` native file clipboard reader and writer for `pkg/mydesk`.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"errors"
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

// SetHostOSClipboardFiles writes absolute file/folder paths onto macOS `NSPasteboard`
// so Finder accepts `Cmd+V` paste operations directly.
func SetHostOSClipboardFiles(paths []string) error {
	clean := normalizeLocalClipboardPaths(paths)
	if len(clean) == 0 {
		return errors.New("darwin file clipboard: empty file list")
	}
	osaBin, err := exec.LookPath("osascript")
	if err != nil {
		return nil
	}
	// Note: in JXA Objective-C bridging, `clearContents()` is a method and must be invoked with `()`
	// before `writeObjects(arr)`, otherwise `NSPasteboard` rejects writes when owned by another app.
	const jxaScript = `ObjC.import('AppKit');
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

// ReadHostOSClipboardFiles inspects macOS `NSPasteboard` and returns copied local absolute file/folder paths.
func ReadHostOSClipboardFiles() ([]string, error) {
	osaBin, err := exec.LookPath("osascript")
	if err != nil {
		return nil, nil
	}
	const jxaRead = `ObjC.import('AppKit');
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
	if rErr != nil || len(rawOut) == 0 {
		return nil, nil
	}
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
