//go:build !windows

/**
 * @file server.go
 * @brief Zero-CGO `0600` local Unix domain socket SSH_AUTH_SOCK listener exporting VaultAgent to local CLI tools.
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

// LocalSocketServer exposes a VaultAgent over a `0600`-permissioned local Unix domain socket
// so local shell tabs (`git`, `ssh`, `scp`, `rsync`, `kubectl`, `ansible`) share unlocked in-memory keys.
type LocalSocketServer struct {
	va          *VaultAgent
	sockPath    string
	ln          net.Listener
	mu          sync.Mutex
	activeConns map[net.Conn]struct{}
	requireSign bool
	closed      bool
}

// StartLocalSocketServer starts a `0600` Unix domain socket listener serving va.
// When socketPath is empty, an isolated `0700` per-user runtime directory is created automatically.
func (va *VaultAgent) StartLocalSocketServer(socketPath string, requireLocalApproval bool) (*LocalSocketServer, error) {
	if va == nil {
		return nil, ErrAgentUnavailable
	}
	if socketPath == "" {
		dir := filepath.Join(os.TempDir(), fmt.Sprintf("myterm-sshagent-%d-%d", os.Getuid(), os.Getpid()))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("sshagent mkdir runtime dir: %w", err)
		}
		_ = os.Chmod(dir, 0o700)
		socketPath = filepath.Join(dir, "agent.sock")
	} else {
		if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
			return nil, err
		}
	}
	_ = os.Remove(socketPath)

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("sshagent listen unix %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("sshagent chmod 0600 %s: %w", socketPath, err)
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

// SetRequireApproval toggles whether local CLI signature requests over this socket require interactive user approval.
func (s *LocalSocketServer) SetRequireApproval(require bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.requireSign = require
	s.mu.Unlock()
}

// DisconnectActiveClients immediately closes all currently connected local CLI client sockets (invoked on Screen Lock).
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

// Close stops the Unix socket listener, disconnects active clients, and unlinks the socket file.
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
