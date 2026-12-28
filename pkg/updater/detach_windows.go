//go:build windows

// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package updater

import (
	"os/exec"

	"myterm/pkg/sysfallback"
)

func configureDetachedSession(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	sysfallback.HideSubprocessWindow(cmd)
}
