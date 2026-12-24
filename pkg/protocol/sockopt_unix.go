//go:build !windows

/**
 * @file sockopt_unix.go
 * @brief POSIX socket reuse and keepalive low-level socket option helpers.
 * @ingroup protocol
 */
package protocol

import "syscall"

func setSockOptInt(fd uintptr, level, opt, val int) {
	_ = syscall.SetsockoptInt(int(fd), level, opt, val)
}
