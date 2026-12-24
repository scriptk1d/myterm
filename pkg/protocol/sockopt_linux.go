//go:build linux

/**
 * @file sockopt_linux.go
 * @brief Linux TCP_USER_TIMEOUT socket option helper for fast dead-peer blackhole detection.
 * @ingroup protocol
 */
package protocol

import (
	"net"
	"syscall"
	"time"
)

// tcpUserTimeoutOpt is Linux TCP_USER_TIMEOUT (18 / 0x12), specifying the maximum duration in milliseconds
// that transmitted TCP data may remain unacknowledged before the kernel forcibly aborts the connection.
const tcpUserTimeoutOpt = 0x12

func tunePlatformTCPDeadPeer(tc *net.TCPConn, userTimeout time.Duration) {
	if tc == nil || userTimeout <= 0 {
		return
	}
	ms := int(userTimeout.Milliseconds())
	if ms < 1000 {
		ms = 1000
	}
	raw, err := tc.SyscallConn()
	if err != nil || raw == nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		setSockOptInt(fd, syscall.IPPROTO_TCP, tcpUserTimeoutOpt, ms)
	})
}
