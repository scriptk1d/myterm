//go:build !windows

/**
 * @file proc_other.go
 * @brief POSIX no-op console window helper for background `cloudflared` subprocesses.
 * @ingroup cftunnel
 */
package cftunnel

import "os/exec"

func hideConsoleWindow(_ *exec.Cmd) {}
