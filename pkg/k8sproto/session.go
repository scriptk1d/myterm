// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file session.go
 * @brief Multi-modal Kubernetes Pod Session simultaneously implementing
 *        protocol.StreamSession (interactive Pod container PTY),
 *        protocol.VFSSession (Pod container filesystem), and
 *        protocol.TunnelSession (Pod TCP portforward dialer).
 * @ingroup k8sproto
 */
package k8sproto

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
)

// Session represents an interactive connection to a Kubernetes Pod container.
type Session struct {
	id        string
	uri       string
	cfg       EndpointConfig
	client    *Client
	ownsCli   bool
	execSt    *PodExecStream
	startedAt time.Time

	cwdMu sync.RWMutex
	cwd   string

	stateMu   sync.RWMutex
	state     protocol.SessionState
	stateSubs map[uint64]func(protocol.SessionState, error)
	nextSub   uint64

	tapMu   sync.Mutex
	taps    map[uint64]func(protocol.Frame)
	nextTap uint64

	seq     atomic.Uint64
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	rxFr    atomic.Uint64
	txFr    atomic.Uint64

	closeOnce sync.Once
}

// NewPodSession connects an interactive PTY shell and VFS session to a specific Pod container.
func NewPodSession(ctx context.Context, id, rawURI string, cfg EndpointConfig, cli *Client, ownsCli bool) (*Session, error) {
	if cli == nil {
		return nil, errors.New("k8s: nil client")
	}
	ns := strings.TrimSpace(cfg.Namespace)
	if ns == "" {
		ns = "default"
	}
	pod := strings.TrimSpace(cfg.PodName)
	if pod == "" {
		pods, err := cli.ListPods(ctx, ns)
		if err != nil {
			if ownsCli {
				_ = cli.Close()
			}
			return nil, err
		}
		if len(pods) == 0 {
			if ownsCli {
				_ = cli.Close()
			}
			return nil, fmt.Errorf("k8s: no pods found in namespace %q", ns)
		}
		pod = pods[0].Name
		if cfg.ContainerName == "" && len(pods[0].Containers) > 0 {
			cfg.ContainerName = pods[0].Containers[0]
		}
		cfg.PodName = pod
	}
	cfg.Namespace = ns

	shCmd := strings.TrimSpace(cfg.ShellCommand)
	var cmdVec []string
	if shCmd != "" {
		cmdVec = []string{shCmd}
	} else {
		cmdVec = []string{"/bin/sh", "-c", "if [ -x /bin/bash ]; then exec /bin/bash; else exec /bin/sh; fi"}
	}
	execSt, err := cli.ExecPodInteractive(ctx, ns, pod, cfg.ContainerName, cmdVec, true)
	if err != nil {
		if ownsCli {
			_ = cli.Close()
		}
		return nil, err
	}
	if id == "" {
		id = fmt.Sprintf("k8s-pod-%d", time.Now().UnixNano())
	}
	initDir := cfg.InitialDir
	if initDir == "" {
		initDir = "/"
	}
	return &Session{
		id:        id,
		uri:       rawURI,
		cfg:       cfg,
		client:    cli,
		ownsCli:   ownsCli,
		execSt:    execSt,
		startedAt: time.Now(),
		cwd:       cleanContainerPath(initDir),
		state:     protocol.StateConnected,
		stateSubs: make(map[uint64]func(protocol.SessionState, error)),
		taps:      make(map[uint64]func(protocol.Frame)),
	}, nil
}

func (s *Session) Client() *Client       { return s.client }
func (s *Session) Namespace() string     { return s.cfg.Namespace }
func (s *Session) PodName() string       { return s.cfg.PodName }
func (s *Session) ContainerName() string { return s.cfg.ContainerName }

// --- protocol.Session ---

func (s *Session) ID() string       { return s.id }
func (s *Session) Protocol() string { return "k8s" }
func (s *Session) URI() string      { return s.uri }

func (s *Session) State() protocol.SessionState {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.state
}

func (s *Session) setState(st protocol.SessionState, err error) {
	s.stateMu.Lock()
	s.state = st
	subs := make([]func(protocol.SessionState, error), 0, len(s.stateSubs))
	for _, fn := range s.stateSubs {
		subs = append(subs, fn)
	}
	s.stateMu.Unlock()
	for _, fn := range subs {
		fn(st, err)
	}
}

func (s *Session) Stats() protocol.SessionStats {
	return protocol.SessionStats{
		RXBytes:     s.rxBytes.Load(),
		TXBytes:     s.txBytes.Load(),
		RXFrames:    s.rxFr.Load(),
		TXFrames:    s.txFr.Load(),
		ActivePeers: 1,
		StartedAt:   s.startedAt,
	}
}

func (s *Session) OnStateChange(fn func(protocol.SessionState, error)) func() {
	s.stateMu.Lock()
	s.nextSub++
	id := s.nextSub
	s.stateSubs[id] = fn
	s.stateMu.Unlock()
	return func() {
		s.stateMu.Lock()
		delete(s.stateSubs, id)
		s.stateMu.Unlock()
	}
}

func (s *Session) Tap(fn func(protocol.Frame)) func() {
	s.tapMu.Lock()
	s.nextTap++
	id := s.nextTap
	s.taps[id] = fn
	s.tapMu.Unlock()
	return func() {
		s.tapMu.Lock()
		delete(s.taps, id)
		s.tapMu.Unlock()
	}
}

func (s *Session) emitTap(dir protocol.Direction, payload []byte) {
	if len(payload) == 0 {
		return
	}
	if dir == protocol.DirRX {
		s.rxBytes.Add(uint64(len(payload)))
		s.rxFr.Add(1)
	} else {
		s.txBytes.Add(uint64(len(payload)))
		s.txFr.Add(1)
	}
	s.tapMu.Lock()
	if len(s.taps) == 0 {
		s.tapMu.Unlock()
		return
	}
	subs := make([]func(protocol.Frame), 0, len(s.taps))
	for _, fn := range s.taps {
		subs = append(subs, fn)
	}
	s.tapMu.Unlock()

	cp := make([]byte, len(payload))
	copy(cp, payload)
	fr := protocol.Frame{
		Seq:        s.seq.Add(1),
		Timestamp:  time.Now(),
		Direction:  dir,
		RemoteAddr: s.cfg.Namespace + "/" + s.cfg.PodName,
		Payload:    cp,
	}
	for _, fn := range subs {
		fn(fr)
	}
}

func (s *Session) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.setState(protocol.StateClosing, nil)
		if s.execSt != nil {
			err = s.execSt.Close()
		}
		if s.ownsCli && s.client != nil {
			if cErr := s.client.Close(); cErr != nil && err == nil {
				err = cErr
			}
		}
		s.setState(protocol.StateClosed, nil)
	})
	return err
}

// --- protocol.StreamSession ---

func (s *Session) Read(p []byte) (int, error) {
	n, err := s.execSt.Read(p)
	if n > 0 {
		s.emitTap(protocol.DirRX, p[:n])
	}
	if err != nil && s.State() == protocol.StateConnected {
		if errors.Is(err, io.EOF) {
			s.setState(protocol.StateClosed, nil)
		} else {
			s.setState(protocol.StateError, err)
		}
	}
	return n, err
}

func (s *Session) Write(p []byte) (int, error) {
	n, err := s.execSt.Write(p)
	if n > 0 {
		s.emitTap(protocol.DirTX, p[:n])
	}
	return n, err
}

func (s *Session) Resize(cols, rows int) error {
	return s.execSt.Resize(cols, rows)
}

func (s *Session) SetControlLine(_ protocol.ControlLine, _ bool) error {
	return protocol.ErrUnsupportedFeature
}

func (s *Session) ControlLines() (map[protocol.ControlLine]bool, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func (s *Session) SendBreak(_ time.Duration) error {
	_, err := s.Write([]byte{0x03})
	return err
}

// --- protocol.VFSSession ---

func (s *Session) Pwd(_ context.Context) (string, error) {
	s.cwdMu.RLock()
	defer s.cwdMu.RUnlock()
	if s.cwd == "" {
		return "/", nil
	}
	return s.cwd, nil
}

func (s *Session) ReadDir(ctx context.Context, targetPath string) ([]protocol.FileEntry, error) {
	if strings.TrimSpace(targetPath) == "" {
		targetPath, _ = s.Pwd(ctx)
	}
	clean := cleanContainerPath(targetPath)
	entries, err := PodVFSReadDir(ctx, s.client, s.cfg.Namespace, s.cfg.PodName, s.cfg.ContainerName, clean)
	if err == nil {
		s.cwdMu.Lock()
		s.cwd = clean
		s.cwdMu.Unlock()
	}
	return entries, err
}

func (s *Session) Stat(ctx context.Context, targetPath string) (protocol.FileEntry, error) {
	return PodVFSStat(ctx, s.client, s.cfg.Namespace, s.cfg.PodName, s.cfg.ContainerName, targetPath)
}

func (s *Session) MkdirAll(ctx context.Context, targetPath string, perm fs.FileMode) error {
	clean := cleanContainerPath(targetPath)
	cmd := "mkdir -p " + ShellQuote(clean)
	if perm.Perm() != 0 {
		cmd += fmt.Sprintf(" && chmod %o %s", perm.Perm(), ShellQuote(clean))
	}
	out, err := s.client.ExecPodOneShot(ctx, s.cfg.Namespace, s.cfg.PodName, s.cfg.ContainerName, cmd)
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("k8s vfs: mkdir %s: %s", clean, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) OpenReader(ctx context.Context, targetPath string, offset int64) (io.ReadCloser, error) {
	return PodVFSOpenReader(ctx, s.client, s.cfg.Namespace, s.cfg.PodName, s.cfg.ContainerName, targetPath, offset)
}

func (s *Session) OpenWriter(ctx context.Context, targetPath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	return PodVFSOpenWriter(ctx, s.client, s.cfg.Namespace, s.cfg.PodName, s.cfg.ContainerName, targetPath, opts)
}

func (s *Session) Rename(ctx context.Context, oldPath, newPath string) error {
	cmd := fmt.Sprintf("mv -f %s %s", ShellQuote(cleanContainerPath(oldPath)), ShellQuote(cleanContainerPath(newPath)))
	out, err := s.client.ExecPodOneShot(ctx, s.cfg.Namespace, s.cfg.PodName, s.cfg.ContainerName, cmd)
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("k8s vfs: rename: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) Remove(ctx context.Context, targetPath string, recursive bool) error {
	clean := cleanContainerPath(targetPath)
	if clean == "/" {
		return errors.New("k8s vfs: refusing to remove container root /")
	}
	flag := "-f"
	if recursive {
		flag = "-rf"
	}
	out, err := s.client.ExecPodOneShot(ctx, s.cfg.Namespace, s.cfg.PodName, s.cfg.ContainerName, fmt.Sprintf("rm %s %s", flag, ShellQuote(clean)))
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("k8s vfs: remove %s: %s", clean, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) Chmod(ctx context.Context, targetPath string, mode fs.FileMode) error {
	clean := cleanContainerPath(targetPath)
	_, err := s.client.ExecPodOneShot(ctx, s.cfg.Namespace, s.cfg.PodName, s.cfg.ContainerName, fmt.Sprintf("chmod %o %s", mode.Perm(), ShellQuote(clean)))
	return err
}

// --- protocol.TunnelSession ---

func (s *Session) Dialer() protocol.TransportDialer {
	return &k8sPodDialer{
		cli: s.client,
		ns:  s.cfg.Namespace,
		pod: s.cfg.PodName,
	}
}

type k8sPodDialer struct {
	cli *Client
	ns  string
	pod string
}

func (d *k8sPodDialer) Name() string { return "k8s:" + d.ns + "/" + d.pod }

func (d *k8sPodDialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		portStr = strings.TrimSpace(addr)
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port <= 0 {
		return nil, fmt.Errorf("k8s: pod TCP dial requires numeric port, got %q", addr)
	}
	rwc, err := d.cli.DialPodPortStream(ctx, d.ns, d.pod, port)
	if err != nil {
		return nil, err
	}
	return &k8sStreamNetConn{
		rwc:    rwc,
		local:  k8sNetAddr("k8s-local"),
		remote: k8sNetAddr(fmt.Sprintf("%s/%s:%d", d.ns, d.pod, port)),
	}, nil
}

func (d *k8sPodDialer) ListenStream(_ context.Context, _, _ string) (net.Listener, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func (d *k8sPodDialer) ListenPacket(_ context.Context, _, _ string) (net.PacketConn, error) {
	return nil, protocol.ErrUnsupportedFeature
}

type k8sNetAddr string

func (a k8sNetAddr) Network() string { return "k8s" }
func (a k8sNetAddr) String() string  { return string(a) }

type k8sStreamNetConn struct {
	rwc    io.ReadWriteCloser
	local  net.Addr
	remote net.Addr
}

func (c *k8sStreamNetConn) Read(b []byte) (int, error)         { return c.rwc.Read(b) }
func (c *k8sStreamNetConn) Write(b []byte) (int, error)        { return c.rwc.Write(b) }
func (c *k8sStreamNetConn) Close() error                       { return c.rwc.Close() }
func (c *k8sStreamNetConn) LocalAddr() net.Addr                { return c.local }
func (c *k8sStreamNetConn) RemoteAddr() net.Addr               { return c.remote }
func (c *k8sStreamNetConn) SetDeadline(_ time.Time) error      { return nil }
func (c *k8sStreamNetConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *k8sStreamNetConn) SetWriteDeadline(_ time.Time) error { return nil }
