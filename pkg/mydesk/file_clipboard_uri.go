// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file file_clipboard_uri.go
 * @brief Platform-independent local file path list normalizer and RFC 8089 `file://` URI-list
 *        clipboard parser shared across OS clipboard backends.
 * @ingroup mydesk
 */
package mydesk

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func normalizeLocalClipboardPaths(paths []string) []string {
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
	return clean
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
