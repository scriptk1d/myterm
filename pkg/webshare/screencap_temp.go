// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file screencap_temp.go
 * @brief Private 0700 temporary directory helper for CLI screen capture fallbacks.
 * @ingroup webshare
 */
package webshare

import (
	"os"
	"path/filepath"
)

// createPrivateCaptureTempFile creates a private 0700 temporary directory and
// returns a unique capture file path inside it along with a cleanup function
// that removes the entire temporary directory.
func createPrivateCaptureTempFile(filename string) (string, func(), error) {
	tmpDir, err := os.MkdirTemp("", "myterm-cap-*")
	if err != nil {
		return "", nil, err
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", nil, err
	}
	target := filepath.Join(tmpDir, filepath.Base(filename))
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}
	return target, cleanup, nil
}
