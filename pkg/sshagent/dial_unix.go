//go:build !windows

/**
 * @file dial_unix.go
 * @brief Zero-CGO Unix domain socket dialer for OpenSSH / IdentityAgent sockets on Linux and macOS.
 * @ingroup sshagent
 */
package sshagent

import (
	"net"
	"time"
)

func defaultPlatformAgentEndpoint() string {
	return ""
}

func dialPlatformAgentEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	if endpoint == "" {
		return nil, ErrAgentUnavailable
	}
	return net.DialTimeout("unix", endpoint, timeout)
}
