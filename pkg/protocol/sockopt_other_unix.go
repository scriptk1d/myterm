//go:build !windows && !linux

/**
 * @file sockopt_other_unix.go
 * @brief Non-Linux POSIX TCP dead-peer socket tuning stub (Darwin / BSD).
 * @ingroup protocol
 */
package protocol

import (
	"net"
	"time"
)

func tunePlatformTCPDeadPeer(_ *net.TCPConn, _ time.Duration) {}
