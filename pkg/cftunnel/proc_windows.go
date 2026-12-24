//go:build windows

/**
 * @file proc_windows.go
 * @brief Windows console window suppression helper for background `cloudflared.exe` subprocesses.
 * @ingroup cftunnel
 */
package cftunnel

import (
	"os/exec"
	"syscall"
)

const cfWinCreateNoWindow uint32 = 0x08000000

func hideConsoleWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= cfWinCreateNoWindow
}
