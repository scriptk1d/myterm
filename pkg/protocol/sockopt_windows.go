//go:build windows

/**
 * @file sockopt_windows.go
 * @brief Windows Winsock low-level socket option helpers.
 * @ingroup protocol
 */
package protocol

import (
	"net"
	"syscall"
	"time"
)

func setSockOptInt(fd uintptr, level, opt, val int) {
	_ = syscall.SetsockoptInt(syscall.Handle(fd), level, opt, val)
}

func tunePlatformTCPDeadPeer(_ *net.TCPConn, _ time.Duration) {}
