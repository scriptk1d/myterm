// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file session.go
 * @brief Multi-modal OpenHarmony HDC Session simultaneously implementing
 *        protocol.StreamSession, protocol.VFSSession, protocol.TunnelSession,
 *        and remotedesk.DesktopSession.
 * @ingroup hdc
 */
package hdc

import (
	"context"
	"errors"
	"fmt"
	"image"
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

// Session represents an active connection to an OpenHarmony / HarmonyOS device over HDC.
type Session struct {
	id        string
	uri       string
	cfg       EndpointConfig
	backend   TransportBackend
	shell     io.ReadWriteCloser
	screen    *ScreenController
	startedAt time.Time

	privMu   sync.RWMutex
	privMode string // "" or "root"
	cwd      string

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

// NewSession constructs a connected multi-modal HDC Session from an initialized TransportBackend.
func NewSession(ctx context.Context, id, rawURI string, cfg EndpointConfig, backend TransportBackend) (*Session, error) {
	if backend == nil {
		return nil, errors.New("hdc: nil transport backend")
	}
	sh, err := backend.OpenChannelStream(ctx, "shell")
	if err != nil {
		_ = backend.Close()
		return nil, fmt.Errorf("hdc: open interactive shell failed: %w", err)
	}
	if id == "" {
		id = fmt.Sprintf("hdc-%d", time.Now().UnixNano())
	}
	initDir := cfg.InitialDir
	if initDir == "" {
		initDir = "/data/local/tmp"
	}
	return &Session{
		id:        id,
		uri:       rawURI,
		cfg:       cfg,
		backend:   backend,
		shell:     sh,
		screen:    NewScreenController(backend, cfg.ScreenMaxFPS),
		startedAt: time.Now(),
		privMode:  cfg.PrivilegeMode,
		cwd:       cleanOHOSPath(initDir),
		state:     protocol.StateConnected,
		stateSubs: make(map[uint64]func(protocol.SessionState, error)),
		taps:      make(map[uint64]func(protocol.Frame)),
	}, nil
}

func (s *Session) Backend() TransportBackend     { return s.backend }
func (s *Session) Screen() *ScreenController     { return s.screen }
func (s *Session) ResolvedKey() string           { return s.backend.ResolvedKey() }
func (s *Session) DeviceBanner() string          { return s.backend.Banner() }

func (s *Session) PrivilegeMode() string {
	s.privMu.RLock()
	defer s.privMu.RUnlock()
	return s.privMode
}

func (s *Session) SetPrivilegeMode(mode string) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "su" {
		m = "root"
	}
	s.privMu.Lock()
	s.privMode = m
	s.privMu.Unlock()
}

// --- protocol.Session ---

func (s *Session) ID() string       { return s.id }
func (s *Session) Protocol() string { return "hdc" }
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
		RemoteAddr: s.backend.ResolvedKey(),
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
		if s.screen != nil {
			_ = s.screen.Close()
		}
		if s.shell != nil {
			err = s.shell.Close()
		}
		if bErr := s.backend.Close(); bErr != nil && err == nil {
			err = bErr
		}
		s.setState(protocol.StateClosed, nil)
	})
	return err
}

// --- protocol.StreamSession ---

func (s *Session) Read(p []byte) (int, error) {
	n, err := s.shell.Read(p)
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
	n, err := s.shell.Write(p)
	if n > 0 {
		s.emitTap(protocol.DirTX, p[:n])
	}
	return n, err
}

func (s *Session) Resize(_, _ int) error {
	return nil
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
	s.privMu.RLock()
	defer s.privMu.RUnlock()
	if s.cwd == "" {
		return "/data/local/tmp", nil
	}
	return s.cwd, nil
}

func (s *Session) ReadDir(ctx context.Context, targetPath string) ([]protocol.FileEntry, error) {
	pMode := s.PrivilegeMode()
	if strings.TrimSpace(targetPath) == "" {
		targetPath, _ = s.Pwd(ctx)
	}
	clean := cleanOHOSPath(targetPath)
	entries, err := VFSReadDir(ctx, s.backend, pMode, clean)
	if err == nil {
		s.privMu.Lock()
		s.cwd = clean
		s.privMu.Unlock()
	}
	return entries, err
}

func (s *Session) Stat(ctx context.Context, targetPath string) (protocol.FileEntry, error) {
	return VFSStat(ctx, s.backend, s.PrivilegeMode(), targetPath)
}

func (s *Session) MkdirAll(ctx context.Context, targetPath string, perm fs.FileMode) error {
	clean := cleanOHOSPath(targetPath)
	cmd := "mkdir -p " + ShellQuote(clean)
	if perm.Perm() != 0 {
		cmd += fmt.Sprintf(" && chmod %o %s", perm.Perm(), ShellQuote(clean))
	}
	out, err := s.backend.ExecCommand(ctx, s.PrivilegeMode(), cmd)
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("hdc: mkdir %s: %s", clean, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) OpenReader(ctx context.Context, targetPath string, offset int64) (io.ReadCloser, error) {
	return VFSOpenReader(ctx, s.backend, s.PrivilegeMode(), targetPath, offset)
}

func (s *Session) OpenWriter(ctx context.Context, targetPath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	return VFSOpenWriter(ctx, s.backend, s.PrivilegeMode(), targetPath, opts)
}

func (s *Session) Rename(ctx context.Context, oldPath, newPath string) error {
	cmd := fmt.Sprintf("mv -f %s %s", ShellQuote(cleanOHOSPath(oldPath)), ShellQuote(cleanOHOSPath(newPath)))
	out, err := s.backend.ExecCommand(ctx, s.PrivilegeMode(), cmd)
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("hdc: rename failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) Remove(ctx context.Context, targetPath string, recursive bool) error {
	clean := cleanOHOSPath(targetPath)
	if clean == "/" || clean == "/data" || clean == "/system" {
		return fmt.Errorf("hdc: refusing to remove protected root path %s", clean)
	}
	flag := "-f"
	if recursive {
		flag = "-rf"
	}
	out, err := s.backend.ExecCommand(ctx, s.PrivilegeMode(), fmt.Sprintf("rm %s %s", flag, ShellQuote(clean)))
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("hdc: remove %s: %s", clean, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) Chmod(ctx context.Context, targetPath string, mode fs.FileMode) error {
	clean := cleanOHOSPath(targetPath)
	out, err := s.backend.ExecCommand(ctx, s.PrivilegeMode(), fmt.Sprintf("chmod %o %s", mode.Perm(), ShellQuote(clean)))
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("hdc: chmod %s: %s", clean, strings.TrimSpace(string(out)))
	}
	return nil
}

// --- protocol.TunnelSession ---

func (s *Session) Dialer() protocol.TransportDialer {
	return &hdcDeviceDialer{backend: s.backend}
}

type hdcDeviceDialer struct {
	backend TransportBackend
}

func (d *hdcDeviceDialer) Name() string {
	return "hdc:" + d.backend.ResolvedKey()
}

func (d *hdcDeviceDialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		portStr = strings.TrimSpace(addr)
	}
	if _, pErr := strconv.Atoi(portStr); pErr != nil {
		return nil, fmt.Errorf("hdc: device TCP dial requires numeric port, got %q", addr)
	}
	rwc, err := d.backend.OpenChannelStream(ctx, "tcp:"+portStr)
	if err != nil {
		return nil, err
	}
	return &hdcStreamConn{
		rwc:    rwc,
		local:  hdcAddr("hdc-local"),
		remote: hdcAddr("tcp:" + portStr),
	}, nil
}

func (d *hdcDeviceDialer) ListenStream(_ context.Context, _, _ string) (net.Listener, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func (d *hdcDeviceDialer) ListenPacket(_ context.Context, _, _ string) (net.PacketConn, error) {
	return nil, protocol.ErrUnsupportedFeature
}

type hdcAddr string

func (a hdcAddr) Network() string { return "hdc" }
func (a hdcAddr) String() string  { return string(a) }

type hdcStreamConn struct {
	rwc    io.ReadWriteCloser
	local  net.Addr
	remote net.Addr
}

func (c *hdcStreamConn) Read(b []byte) (int, error)         { return c.rwc.Read(b) }
func (c *hdcStreamConn) Write(b []byte) (int, error)        { return c.rwc.Write(b) }
func (c *hdcStreamConn) Close() error                       { return c.rwc.Close() }
func (c *hdcStreamConn) LocalAddr() net.Addr                { return c.local }
func (c *hdcStreamConn) RemoteAddr() net.Addr               { return c.remote }
func (c *hdcStreamConn) SetDeadline(_ time.Time) error      { return nil }
func (c *hdcStreamConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *hdcStreamConn) SetWriteDeadline(_ time.Time) error { return nil }

// --- remotedesk.DesktopSession (satisfied structurally with zero UI import) ---

func (s *Session) DesktopProtocol() string {
	return "OpenHarmony Screen"
}

func (s *Session) DesktopTitle() string {
	b := strings.TrimSpace(s.backend.Banner())
	if b != "" && b != s.backend.ResolvedKey() {
		return b + " · " + s.backend.ResolvedKey()
	}
	return "OpenHarmony · " + s.backend.ResolvedKey()
}

func (s *Session) Resolution() (int, int)    { return s.screen.Resolution() }
func (s *Session) FrameSeq() uint64          { return s.screen.FrameSeq() }
func (s *Session) SnapshotRGBA() *image.RGBA { return s.screen.SnapshotRGBA() }
func (s *Session) ProtocolLogs() []string    { return s.screen.ProtocolLogs() }
func (s *Session) SendPointer(x, y int, m uint8) error {
	return s.screen.SendPointer(x, y, m)
}
func (s *Session) SendKey(keysym uint32, scancode uint16, down bool) error {
	return s.screen.SendKey(keysym, scancode, down)
}
func (s *Session) SendClipboard(text string) error {
	return s.screen.SendClipboard(text)
}
func (s *Session) SendSpecialCombo(combo string) error {
	switch strings.ToLower(strings.TrimSpace(combo)) {
	case "ctrl+alt+del", "power":
		return s.screen.SendNavAction("power")
	case "win", "super", "home":
		return s.screen.SendNavAction("home")
	case "alt+tab", "recents":
		return s.screen.SendNavAction("recents")
	default:
		return s.screen.SendNavAction(combo)
	}
}
