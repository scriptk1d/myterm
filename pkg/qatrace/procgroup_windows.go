//go:build windows

// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package qatrace

import (
	"os/exec"
	"strconv"
	"time"

	"myterm/pkg/sysfallback"
)

func configureProcessGroupCancel(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		tk := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
		sysfallback.HideSubprocessWindow(tk)
		_ = tk.Run()
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = 3 * time.Second
}
