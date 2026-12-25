//go:build windows

// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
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
