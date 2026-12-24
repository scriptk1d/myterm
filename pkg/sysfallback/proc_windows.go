//go:build windows

/**
 * @file proc_windows.go
 * @brief Windows subprocess window suppression helper applying both `HideWindow: true` (`SW_HIDE`)
 *        and `CREATE_NO_WINDOW` (`0x08000000`) so background console utilities never flash a popup window
 *        from a `-H=windowsgui` GUI process.
 * @ingroup sysfallback
 */
package sysfallback

import (
	"os/exec"
	"syscall"
)

const winCreateNoWindow uint32 = 0x08000000

// HideSubprocessWindow configures `cmd.SysProcAttr` on Windows so spawning console tools
// (`powershell.exe`, `pwsh.exe`, `cmd.exe`, `netstat.exe`, `tasklist.exe`, `dumpcap.exe`, `cloudflared.exe`, etc.)
// never creates or flashes a visible console window.
func HideSubprocessWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= winCreateNoWindow
}
