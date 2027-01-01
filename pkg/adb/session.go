// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file session.go
 * @brief Multi-modal ADB Session simultaneously implementing protocol.StreamSession,
 *        protocol.VFSSession, protocol.TunnelSession, and remotedesk.DesktopSession.
 * @ingroup adb
 */
package adb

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

// Session represents an active connection to an Android device over Smart-Socket (:5037),
// SSH-tunneled :5037, or pure-Go Direct Wire TCP/TLS.
type Session struct {
	id        string
	uri       string
	cfg       EndpointConfig
	backend   TransportBackend
	shell     *ShellStream
	screen    *ScreenController
	startedAt time.Time

	privMu       sync.RWMutex
	privMode     string // "", "su", "run-as"
	runAsPackage string
	cwd          string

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

// NewSession constructs a connected multi-modal ADB Session from an initialized TransportBackend.
func NewSession(ctx context.Context, id, rawURI string, cfg EndpointConfig, backend TransportBackend) (*Session, error) {
	if backend == nil {
		return nil, errors.New("adb: nil transport backend")
	}
	sh, err := OpenInteractiveShell(ctx, backend, 120, 36)
	if err != nil {
		_ = backend.Close()
		return nil, fmt.Errorf("adb: open interactive shell failed: %w", err)
	}
	if id == "" {
		id = fmt.Sprintf("adb-%d", time.Now().UnixNano())
	}
	initDir := cfg.InitialDir
	if initDir == "" {
		initDir = "/sdcard"
	}
	s := &Session{
		id:           id,
		uri:          rawURI,
		cfg:          cfg,
		backend:      backend,
		shell:        sh,
		screen:       NewScreenController(backend, cfg.ScreenMaxFPS),
		startedAt:    time.Now(),
		privMode:     cfg.PrivilegeMode,
		runAsPackage: cfg.RunAsPackage,
		cwd:          cleanAndroidPath(initDir),
		state:        protocol.StateConnected,
		stateSubs:    make(map[uint64]func(protocol.SessionState, error)),
		taps:         make(map[uint64]func(protocol.Frame)),
	}
	return s, nil
}

// Backend exposes the underlying TransportBackend for low-level service streams.
func (s *Session) Backend() TransportBackend { return s.backend }

// Screen exposes the on-demand Android remote screen & touch controller.
func (s *Session) Screen() *ScreenController { return s.screen }

// ResolvedSerial returns the bound Android device serial or direct endpoint address.
func (s *Session) ResolvedSerial() string { return s.backend.ResolvedSerial() }

// DeviceBanner returns the detected Android model or banner string.
func (s *Session) DeviceBanner() string { return s.backend.Banner() }

// PrivilegeContext returns the active VFS/Studio privilege escalation mode ("", "su", "run-as") and package.
func (s *Session) PrivilegeContext() (mode, pkg string) {
	s.privMu.RLock()
	defer s.privMu.RUnlock()
	return s.privMode, s.runAsPackage
}

// SetPrivilegeContext updates VFS/Studio privilege escalation live ("", "su", or "run-as" + package).
func (s *Session) SetPrivilegeContext(mode, pkg string) {
	s.privMu.Lock()
	s.privMode = strings.ToLower(strings.TrimSpace(mode))
	s.runAsPackage = strings.TrimSpace(pkg)
	s.privMu.Unlock()
}

// --- protocol.Session ---

func (s *Session) ID() string       { return s.id }
func (s *Session) Protocol() string { return "adb" }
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
		RemoteAddr: s.backend.ResolvedSerial(),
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

func (s *Session) Resize(cols, rows int) error {
	return s.shell.Resize(cols, rows)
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
		return "/sdcard", nil
	}
	return s.cwd, nil
}

func (s *Session) ReadDir(ctx context.Context, targetPath string) ([]protocol.FileEntry, error) {
	pMode, pkg := s.PrivilegeContext()
	if strings.TrimSpace(targetPath) == "" {
		targetPath, _ = s.Pwd(ctx)
	}
	clean := cleanAndroidPath(targetPath)
	entries, err := SyncReadDir(ctx, s.backend, pMode, pkg, clean)
	if err == nil {
		s.privMu.Lock()
		s.cwd = clean
		s.privMu.Unlock()
	}
	return entries, err
}

func (s *Session) Stat(ctx context.Context, targetPath string) (protocol.FileEntry, error) {
	pMode, pkg := s.PrivilegeContext()
	return SyncStat(ctx, s.backend, pMode, pkg, targetPath)
}

func (s *Session) MkdirAll(ctx context.Context, targetPath string, perm fs.FileMode) error {
	pMode, pkg := s.PrivilegeContext()
	clean := cleanAndroidPath(targetPath)
	cmd := "mkdir -p " + ShellQuote(clean)
	if perm.Perm() != 0 {
		cmd += fmt.Sprintf(" && chmod %o %s", perm.Perm(), ShellQuote(clean))
	}
	out, code, err := ExecShell(ctx, s.backend, pMode, pkg, cmd)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("adb: mkdir %s: %s", clean, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) OpenReader(ctx context.Context, targetPath string, offset int64) (io.ReadCloser, error) {
	pMode, pkg := s.PrivilegeContext()
	return SyncOpenReader(ctx, s.backend, pMode, pkg, targetPath, offset)
}

func (s *Session) OpenWriter(ctx context.Context, targetPath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	pMode, pkg := s.PrivilegeContext()
	return SyncOpenWriter(ctx, s.backend, pMode, pkg, targetPath, opts)
}

func (s *Session) Rename(ctx context.Context, oldPath, newPath string) error {
	pMode, pkg := s.PrivilegeContext()
	cmd := fmt.Sprintf("mv -f %s %s", ShellQuote(cleanAndroidPath(oldPath)), ShellQuote(cleanAndroidPath(newPath)))
	out, code, err := ExecShell(ctx, s.backend, pMode, pkg, cmd)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("adb: rename failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) Remove(ctx context.Context, targetPath string, recursive bool) error {
	pMode, pkg := s.PrivilegeContext()
	clean := cleanAndroidPath(targetPath)
	if clean == "/" || clean == "/sdcard" || clean == "/data" || clean == "/system" {
		return fmt.Errorf("adb: refusing to remove protected root path %s", clean)
	}
	flag := "-f"
	if recursive {
		flag = "-rf"
	}
	out, code, err := ExecShell(ctx, s.backend, pMode, pkg, fmt.Sprintf("rm %s %s", flag, ShellQuote(clean)))
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("adb: remove %s: %s", clean, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Session) Chmod(ctx context.Context, targetPath string, mode fs.FileMode) error {
	pMode, pkg := s.PrivilegeContext()
	clean := cleanAndroidPath(targetPath)
	out, code, err := ExecShell(ctx, s.backend, pMode, pkg, fmt.Sprintf("chmod %o %s", mode.Perm(), ShellQuote(clean)))
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("adb: chmod %s: %s", clean, strings.TrimSpace(string(out)))
	}
	return nil
}

// --- protocol.TunnelSession ---

func (s *Session) Dialer() protocol.TransportDialer {
	return &adbDeviceDialer{backend: s.backend}
}

type adbDeviceDialer struct {
	backend TransportBackend
}

func (d *adbDeviceDialer) Name() string {
	return "adb:" + d.backend.ResolvedSerial()
}

func (d *adbDeviceDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var service string
	switch {
	case strings.HasPrefix(network, "unix"):
		if strings.HasPrefix(addr, "@") {
			service = "localabstract:" + strings.TrimPrefix(addr, "@")
		} else {
			service = "localfilesystem:" + addr
		}
	default:
		_, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			portStr = strings.TrimSpace(addr)
		}
		if _, pErr := strconv.Atoi(portStr); pErr != nil {
			return nil, fmt.Errorf("adb: device TCP dial requires numeric port, got %q", addr)
		}
		service = "tcp:" + portStr
	}
	rwc, err := d.backend.OpenService(ctx, service)
	if err != nil {
		return nil, err
	}
	if nc, ok := rwc.(net.Conn); ok {
		return nc, nil
	}
	return &streamNetConnAdapter{
		rwc:    rwc,
		local:  adbAddr("adb-local"),
		remote: adbAddr(service),
	}, nil
}

func (d *adbDeviceDialer) ListenStream(_ context.Context, _, _ string) (net.Listener, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func (d *adbDeviceDialer) ListenPacket(_ context.Context, _, _ string) (net.PacketConn, error) {
	return nil, protocol.ErrUnsupportedFeature
}

type adbAddr string

func (a adbAddr) Network() string { return "adb" }
func (a adbAddr) String() string  { return string(a) }

type streamNetConnAdapter struct {
	rwc    io.ReadWriteCloser
	local  net.Addr
	remote net.Addr
}

func (c *streamNetConnAdapter) Read(b []byte) (int, error)         { return c.rwc.Read(b) }
func (c *streamNetConnAdapter) Write(b []byte) (int, error)        { return c.rwc.Write(b) }
func (c *streamNetConnAdapter) Close() error                       { return c.rwc.Close() }
func (c *streamNetConnAdapter) LocalAddr() net.Addr                { return c.local }
func (c *streamNetConnAdapter) RemoteAddr() net.Addr               { return c.remote }
func (c *streamNetConnAdapter) SetDeadline(_ time.Time) error      { return nil }
func (c *streamNetConnAdapter) SetReadDeadline(_ time.Time) error  { return nil }
func (c *streamNetConnAdapter) SetWriteDeadline(_ time.Time) error { return nil }

// --- remotedesk.DesktopSession (satisfied structurally with zero UI/remotedesk import) ---

func (s *Session) DesktopProtocol() string {
	return "Android Screen"
}

func (s *Session) DesktopTitle() string {
	b := strings.TrimSpace(s.backend.Banner())
	if b != "" && b != s.backend.ResolvedSerial() {
		return b + " · " + s.backend.ResolvedSerial()
	}
	return "Android · " + s.backend.ResolvedSerial()
}

func (s *Session) Resolution() (int, int)       { return s.screen.Resolution() }
func (s *Session) FrameSeq() uint64             { return s.screen.FrameSeq() }
func (s *Session) SnapshotRGBA() *image.RGBA    { return s.screen.SnapshotRGBA() }
func (s *Session) ProtocolLogs() []string       { return s.screen.ProtocolLogs() }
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

// --- Port Forward & Studio Convenience Methods on Session ---

// ListAllForwards returns combined forward (host->device) and reverse (device->host) port mappings.
func (s *Session) ListAllForwards(ctx context.Context) ([]ForwardRule, error) {
	var all []ForwardRule
	switch b := s.backend.(type) {
	case *SmartSocketBackend:
		if fwds, err := b.ListForwards(ctx); err == nil {
			all = append(all, fwds...)
		}
	case *DirectWireBackend:
		all = append(all, b.ListForwards()...)
	}
	if revs, err := ListReverseForwards(ctx, s.backend); err == nil {
		all = append(all, revs...)
	}
	return all, nil
}

// AddPortRule creates either a "forward" (host -> device) or "reverse" (device -> host) rule.
func (s *Session) AddPortRule(ctx context.Context, direction, localSpec, remoteSpec string) error {
	if strings.EqualFold(strings.TrimSpace(direction), "reverse") {
		return AddReverseForward(ctx, s.backend, remoteSpec, localSpec)
	}
	switch b := s.backend.(type) {
	case *SmartSocketBackend:
		return b.AddForward(ctx, localSpec, remoteSpec)
	case *DirectWireBackend:
		_, err := b.AddForward(localSpec, remoteSpec)
		return err
	default:
		return errors.New("adb: host port forward unsupported on custom transport backend")
	}
}

// RemovePortRule removes an active "forward" or "reverse" rule.
func (s *Session) RemovePortRule(ctx context.Context, direction, localSpec, remoteSpec string) error {
	if strings.EqualFold(strings.TrimSpace(direction), "reverse") {
		return RemoveReverseForward(ctx, s.backend, remoteSpec)
	}
	switch b := s.backend.(type) {
	case *SmartSocketBackend:
		return b.RemoveForward(ctx, localSpec)
	case *DirectWireBackend:
		return b.RemoveForward(localSpec)
	default:
		return errors.New("adb: host port forward removal unsupported on custom transport backend")
	}
}
