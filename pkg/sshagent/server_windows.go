//go:build windows

/**
 * @file server_windows.go
 * @brief Zero-CGO AF_UNIX local SSH_AUTH_SOCK listener exporting VaultAgent to local CLI tools on Windows 10/11
 *        with strict current-user NTFS DACL isolation.
 * @ingroup sshagent
 */
package sshagent

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
)

// LocalSocketServer exposes a VaultAgent over a DACL-protected local AF_UNIX socket on Windows 10/11.
type LocalSocketServer struct {
	va          *VaultAgent
	sockPath    string
	ownedDir    string
	ln          net.Listener
	doneCh      chan struct{}
	mu          sync.Mutex
	activeConns map[net.Conn]struct{}
	requireSign bool
	closed      bool
}

func restrictPathToCurrentWindowsUser(path string) error {
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)"
	if tok := windows.GetCurrentProcessToken(); tok != 0 {
		if tu, err := tok.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
			sddl = fmt.Sprintf("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;%s)", tu.User.Sid.String())
		}
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

// StartLocalSocketServer starts a DACL-restricted AF_UNIX socket listener serving va on Windows.
func (va *VaultAgent) StartLocalSocketServer(socketPath string, requireLocalApproval bool) (*LocalSocketServer, error) {
	if va == nil {
		return nil, ErrAgentUnavailable
	}
	ownedDir := ""
	var dir string
	if socketPath == "" {
		d, err := os.MkdirTemp("", "myterm-sshagent-*")
		if err != nil {
			return nil, err
		}
		dir = d
		ownedDir = d
		socketPath = filepath.Join(dir, "agent.sock")
	} else {
		dir = filepath.Dir(socketPath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if err := restrictPathToCurrentWindowsUser(dir); err != nil {
		if ownedDir != "" {
			_ = os.RemoveAll(ownedDir)
		}
		return nil, fmt.Errorf("sshagent apply Windows DACL on %s: %w", dir, err)
	}
	_ = os.Remove(socketPath)

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		if ownedDir != "" {
			_ = os.RemoveAll(ownedDir)
		}
		return nil, err
	}
	if err := restrictPathToCurrentWindowsUser(socketPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		if ownedDir != "" {
			_ = os.RemoveAll(ownedDir)
		}
		return nil, fmt.Errorf("sshagent apply Windows DACL on %s: %w", socketPath, err)
	}
	srv := &LocalSocketServer{
		va:          va,
		sockPath:    socketPath,
		ownedDir:    ownedDir,
		ln:          ln,
		doneCh:      make(chan struct{}),
		activeConns: make(map[net.Conn]struct{}),
		requireSign: requireLocalApproval,
	}
	go srv.acceptLoop()
	return srv, nil
}

// SocketPath returns the filesystem path suitable for `SSH_AUTH_SOCK`.
func (s *LocalSocketServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.sockPath
}

// SetRequireApproval toggles whether local CLI signature requests require interactive confirmation.
func (s *LocalSocketServer) SetRequireApproval(require bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.requireSign = require
	s.mu.Unlock()
}

// DisconnectActiveClients immediately closes all connected local CLI client sockets.
func (s *LocalSocketServer) DisconnectActiveClients() {
	if s == nil {
		return
	}
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// Close stops the AF_UNIX listener and unlinks the socket file.
func (s *LocalSocketServer) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	path := s.sockPath
	ownedDir := s.ownedDir
	done := s.doneCh
	s.mu.Unlock()

	err := ln.Close()
	s.DisconnectActiveClients()
	if done != nil {
		<-done
	}
	if path != "" {
		_ = os.Remove(path)
	}
	if ownedDir != "" {
		_ = os.RemoveAll(ownedDir)
	}
	return err
}

func (s *LocalSocketServer) acceptLoop() {
	defer close(s.doneCh)
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.activeConns[conn] = struct{}{}
		reqSign := s.requireSign
		s.mu.Unlock()

		go func(c net.Conn, guarded bool) {
			defer func() {
				s.mu.Lock()
				delete(s.activeConns, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			if guarded {
				_ = agent.ServeAgent(s.va.GuardedView("local-shell-cli"), c)
			} else {
				_ = agent.ServeAgent(s.va, c)
			}
		}(conn, reqSign)
	}
}
