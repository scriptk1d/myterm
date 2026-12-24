//go:build windows

/**
 * @file server_windows.go
 * @brief Zero-CGO AF_UNIX local SSH_AUTH_SOCK listener exporting VaultAgent to local CLI tools on Windows 10/11.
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
)

// LocalSocketServer exposes a VaultAgent over a local AF_UNIX socket on Windows 10/11.
type LocalSocketServer struct {
	va          *VaultAgent
	sockPath    string
	ln          net.Listener
	mu          sync.Mutex
	activeConns map[net.Conn]struct{}
	requireSign bool
	closed      bool
}

// StartLocalSocketServer starts an AF_UNIX socket listener serving va on Windows.
func (va *VaultAgent) StartLocalSocketServer(socketPath string, requireLocalApproval bool) (*LocalSocketServer, error) {
	if va == nil {
		return nil, ErrAgentUnavailable
	}
	if socketPath == "" {
		dir := filepath.Join(os.TempDir(), fmt.Sprintf("myterm-sshagent-%d", os.Getpid()))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		socketPath = filepath.Join(dir, "agent.sock")
	} else {
		if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
			return nil, err
		}
	}
	_ = os.Remove(socketPath)

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	srv := &LocalSocketServer{
		va:          va,
		sockPath:    socketPath,
		ln:          ln,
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
	s.mu.Unlock()

	err := ln.Close()
	s.DisconnectActiveClients()
	if path != "" {
		_ = os.Remove(path)
	}
	return err
}

func (s *LocalSocketServer) acceptLoop() {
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
