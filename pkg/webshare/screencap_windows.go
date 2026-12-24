//go:build windows

/**
 * @file screencap_windows.go
 * @brief Windows subprocess attribute helper hiding background helper console windows (`HideWindow: true`).
 * @ingroup webshare
 */
package webshare

import (
	"os/exec"
	"syscall"
)

const wsWinCreateNoWindow uint32 = 0x08000000

func hideSubprocessWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= wsWinCreateNoWindow
}
