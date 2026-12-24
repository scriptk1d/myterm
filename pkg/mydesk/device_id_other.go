//go:build !windows

/**
 * @file device_id_other.go
 * @brief POSIX (Linux `/etc/machine-id` & macOS `IOPlatformUUID`) machine UUID reader for deterministic MyDesk Device ID.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func readPlatformMachineUUID() string {
	if id := readCommonMachineIDFiles(); id != "" {
		return runtime.GOOS + "-machine-id:" + strings.ToLower(id)
	}
	if runtime.GOOS == "darwin" {
		cfgDir, _ := os.UserConfigDir()
		cachePath := ""
		if cfgDir != "" {
			cachePath = filepath.Join(cfgDir, "myterm", "darwin-platform-uuid")
			if b, err := os.ReadFile(cachePath); err == nil {
				if s := strings.TrimSpace(string(b)); len(s) >= 8 {
					return "darwin-uuid:" + strings.ToLower(s)
				}
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, "IOPlatformUUID") {
					if idx := strings.LastIndex(line, "="); idx >= 0 {
						uuid := strings.Trim(strings.TrimSpace(line[idx+1:]), `"`)
						if len(uuid) >= 8 {
							if cachePath != "" {
								_ = os.MkdirAll(filepath.Dir(cachePath), 0o700)
								_ = os.WriteFile(cachePath, []byte(uuid+"\n"), 0o600)
							}
							return "darwin-uuid:" + strings.ToLower(uuid)
						}
					}
				}
			}
		}
	}
	return ""
}
