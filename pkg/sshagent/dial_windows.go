//go:build windows

/**
 * @file dial_windows.go
 * @brief Zero-CGO Windows Named Pipe (`openssh-ssh-agent`) and AF_UNIX dialer for SSH Agents.
 * @ingroup sshagent
 */
package sshagent

import (
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

const defaultWindowsOpenSSHPipe = `\\.\pipe\openssh-ssh-agent`

func defaultPlatformAgentEndpoint() string {
	return defaultWindowsOpenSSHPipe
}

type windowsPipeAddr string

func (a windowsPipeAddr) Network() string { return "pipe" }
func (a windowsPipeAddr) String() string  { return string(a) }

type windowsPipeConn struct {
	f    *os.File
	path string
}

func (c *windowsPipeConn) Read(b []byte) (int, error)         { return c.f.Read(b) }
func (c *windowsPipeConn) Write(b []byte) (int, error)        { return c.f.Write(b) }
func (c *windowsPipeConn) Close() error                       { return c.f.Close() }
func (c *windowsPipeConn) LocalAddr() net.Addr                { return windowsPipeAddr(c.path) }
func (c *windowsPipeConn) RemoteAddr() net.Addr               { return windowsPipeAddr(c.path) }
func (c *windowsPipeConn) SetDeadline(t time.Time) error      { return c.f.SetDeadline(t) }
func (c *windowsPipeConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *windowsPipeConn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }

func dialPlatformAgentEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	if endpoint == "" {
		return nil, ErrAgentUnavailable
	}
	if !strings.HasPrefix(endpoint, `\\.\pipe\`) && !strings.HasPrefix(endpoint, `//./pipe/`) {
		return net.DialTimeout("unix", endpoint, timeout)
	}
	pipePath := strings.ReplaceAll(endpoint, "/", `\`)
	p16, err := syscall.UTF16PtrFromString(pipePath)
	if err != nil {
		return nil, err
	}
	handle, err := syscall.CreateFile(
		p16,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(handle), pipePath)
	if f == nil {
		_ = syscall.CloseHandle(handle)
		return nil, ErrAgentUnavailable
	}
	return &windowsPipeConn{f: f, path: pipePath}, nil
}
