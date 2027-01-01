// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file channel.go
 * @brief Pure-Go OpenHarmony HDC channel protocol (:8710 Server & :55555 Direct TCP Daemon)
 *        implementing 4-byte BE packet framing, "OHOS HDC" ChannelHandShake, target discovery,
 *        interactive PTY shell channels, one-shot command execution, and fport/rport management.
 * @ingroup hdc
 */
package hdc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// HandshakeBanner is the 12-byte OpenHarmony HDC channel handshake signature ("OHOS HDC\x00\x00\x00\x00").
const HandshakeBanner = "OHOS HDC"

const (
	handshakeBannerSize = 12
	maxChannelFrameSize = 16 * 1024 * 1024
)

// DialFunc abstracts TCP/tunnel connection creation so HDC runs transparently over local TCP,
// SOCKS5 proxies, WireGuard mesh, or SSH jump hosts.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func defaultDialFunc(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	return d.DialContext(ctx, network, address)
}

// TargetInfo describes an OpenHarmony / HarmonyOS device reported by `list targets -v`.
type TargetInfo struct {
	ConnectKey string // USB serial or "ip:port"
	Transport  string // "USB" or "TCP"
	State      string // "Connected", "Offline", "Unauthorized"
	Host       string // "localhost" or server name
	Model      string
}

// DisplayLabel formats a scannable target label for device pickers.
func (t TargetInfo) DisplayLabel() string {
	st := strings.TrimSpace(t.State)
	if st == "" {
		st = "Connected"
	}
	if t.Model != "" {
		return fmt.Sprintf("%s (%s · %s)", t.Model, t.ConnectKey, st)
	}
	if t.Transport != "" {
		return fmt.Sprintf("%s [%s · %s]", t.ConnectKey, t.Transport, st)
	}
	return fmt.Sprintf("%s (%s)", t.ConnectKey, st)
}

// ForwardRule represents an OpenHarmony HDC `fport` (forward) or `rport` (reverse) port mapping.
type ForwardRule struct {
	ConnectKey string
	Local      string // e.g. "tcp:18080"
	Remote     string // e.g. "tcp:8080"
	Direction  string // "forward" or "reverse"
}

// WriteChannelFrame writes a 4-byte big-endian length-prefixed HDC channel frame.
func WriteChannelFrame(w io.Writer, payload []byte) error {
	if len(payload) > maxChannelFrameSize {
		return fmt.Errorf("hdc: channel frame too large (%d bytes)", len(payload))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if len(payload) == 0 {
		_, err := w.Write(hdr[:])
		return err
	}
	buf := make([]byte, 4+len(payload))
	copy(buf[:4], hdr[:])
	copy(buf[4:], payload)
	_, err := w.Write(buf)
	return err
}

// ReadChannelFrame reads a 4-byte big-endian length-prefixed HDC channel frame.
func ReadChannelFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	plen := binary.BigEndian.Uint32(hdr[:])
	if plen == 0 {
		return nil, nil
	}
	if plen > maxChannelFrameSize {
		return nil, fmt.Errorf("hdc: oversized channel frame (%d bytes)", plen)
	}
	buf := make([]byte, plen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// dialHDCChannel performs the 2-way "OHOS HDC" ChannelHandShake against an HDC server (:8710)
// or direct hdcd TCP socket (:55555) and binds the channel to connectKey.
func dialHDCChannel(ctx context.Context, dial DialFunc, addr, connectKey string) (net.Conn, error) {
	if dial == nil {
		dial = defaultDialFunc
	}
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	// 1. Read server ChannelHandShake ("OHOS HDC...")
	hello, err := ReadChannelFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("hdc: read handshake from %s: %w", addr, err)
	}
	if len(hello) < len(HandshakeBanner) || !bytes.HasPrefix(hello, []byte(HandshakeBanner)) {
		_ = conn.Close()
		return nil, fmt.Errorf("hdc: invalid server handshake banner from %s", addr)
	}

	// 2. Reply with client ChannelHandShake (12-byte banner + 32-byte null-padded connectKey)
	var reply [handshakeBannerSize + 32]byte
	copy(reply[:handshakeBannerSize], HandshakeBanner)
	if connectKey != "" {
		copy(reply[handshakeBannerSize:], connectKey)
	}
	var payload []byte
	if len(connectKey) >= 32 {
		ext := make([]byte, handshakeBannerSize+len(connectKey)+1)
		copy(ext[:handshakeBannerSize], HandshakeBanner)
		copy(ext[handshakeBannerSize:], connectKey)
		payload = ext
	} else {
		payload = reply[:]
	}
	if err := WriteChannelFrame(conn, payload); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("hdc: send handshake reply: %w", err)
	}
	return conn, nil
}

// RunOneShotChannel executes a single HDC command on addr (bound to connectKey) and collects all response frames until EOF.
func RunOneShotChannel(ctx context.Context, dial DialFunc, addr, connectKey, command string) ([]byte, error) {
	conn, err := dialHDCChannel(ctx, dial, addr, connectKey)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := WriteChannelFrame(conn, []byte(command)); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	for {
		frame, rErr := ReadChannelFrame(conn)
		if len(frame) > 0 {
			_, _ = out.Write(frame)
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			// If we already collected data before server closed TCP socket, treat cleanly.
			if out.Len() > 0 {
				break
			}
			return nil, rErr
		}
	}
	return out.Bytes(), nil
}

// ListTargets queries `list targets -v` on an HDC server (:8710).
func ListTargets(ctx context.Context, dial DialFunc, serverAddr string) ([]TargetInfo, error) {
	if strings.TrimSpace(serverAddr) == "" {
		serverAddr = DefaultServerAddr
	}
	raw, err := RunOneShotChannel(ctx, dial, serverAddr, "", "list targets -v")
	if err != nil {
		return nil, err
	}
	return ParseTargetsVerbose(string(raw)), nil
}

// ParseTargetsVerbose parses the output of `hdc list targets -v` (or plain `list targets`).
func ParseTargetsVerbose(body string) []TargetInfo {
	text := strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n"))
	if text == "" || strings.Contains(text, "[Empty]") {
		return nil
	}
	var out []TargetInfo
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.Contains(ln, "[Empty]") {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) == 1 {
			out = append(out, TargetInfo{
				ConnectKey: fields[0],
				State:      "Connected",
			})
			continue
		}
		// Standard verbose format: "<connectKey>\t<USB|TCP>\t<Connected|Offline>\t<host>\t[hdc]"
		info := TargetInfo{
			ConnectKey: fields[0],
			Transport:  fields[1],
			State:      "Connected",
		}
		if len(fields) >= 3 {
			info.State = fields[2]
		}
		if len(fields) >= 4 {
			info.Host = fields[3]
		}
		for _, f := range fields[2:] {
			if strings.HasPrefix(f, "model:") {
				info.Model = strings.ReplaceAll(strings.TrimPrefix(f, "model:"), "_", " ")
			}
		}
		out = append(out, info)
	}
	return out
}

// ConnectTCPTarget asks an HDC server (:8710) to attach to a TCP hdcd device (`tconn host:port`).
func ConnectTCPTarget(ctx context.Context, dial DialFunc, serverAddr, deviceAddr string) (string, error) {
	if strings.TrimSpace(serverAddr) == "" {
		serverAddr = DefaultServerAddr
	}
	deviceAddr = ensureHostPort(deviceAddr, DefaultDevicePort)
	raw, err := RunOneShotChannel(ctx, dial, serverAddr, "", "tconn "+deviceAddr)
	if err != nil {
		return "", err
	}
	msg := strings.TrimSpace(string(raw))
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "[fail]") || strings.Contains(lower, "failed") || strings.Contains(lower, "cannot connect") {
		return msg, fmt.Errorf("hdc: %s", msg)
	}
	return msg, nil
}

// TransportBackend abstracts interactive shell streams, one-shot shell commands, and port forwards
// across both :8710 HDC Server mode and :55555 Direct TCP Daemon mode.
type TransportBackend interface {
	OpenChannelStream(ctx context.Context, command string) (io.ReadWriteCloser, error)
	ExecCommand(ctx context.Context, privMode, shellCmd string) ([]byte, error)
	ListForwards(ctx context.Context) ([]ForwardRule, error)
	AddForward(ctx context.Context, direction, localSpec, remoteSpec string) error
	RemoveForward(ctx context.Context, direction, localSpec, remoteSpec string) error
	ResolvedKey() string
	Banner() string
	Close() error
}

// FramedChannelStream wraps a handshaked HDC channel net.Conn so Read/Write transparently
// unpack and pack 4-byte big-endian HDC frames (matching HdcChannel interactive shell & hilog streams).
type FramedChannelStream struct {
	conn    net.Conn
	writeMu sync.Mutex
	rxBuf   bytes.Buffer
	closed  bool
	clsOnce sync.Once
}

func newFramedChannelStream(conn net.Conn) *FramedChannelStream {
	_ = conn.SetDeadline(time.Time{})
	return &FramedChannelStream{conn: conn}
}

func (s *FramedChannelStream) Read(p []byte) (int, error) {
	if s.rxBuf.Len() > 0 {
		return s.rxBuf.Read(p)
	}
	for {
		frame, err := ReadChannelFrame(s.conn)
		if len(frame) > 0 {
			_, _ = s.rxBuf.Write(frame)
			return s.rxBuf.Read(p)
		}
		if err != nil {
			return 0, err
		}
	}
}

func (s *FramedChannelStream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	const maxChunk = 32 * 1024
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		if err := WriteChannelFrame(s.conn, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// CloseWriteAndWait sends TCP FIN on the write half and waits for remote channel completion before closing.
func (s *FramedChannelStream) CloseWriteAndWait(timeout time.Duration) error {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := s.conn.(closeWriter); ok {
		if err := cw.CloseWrite(); err == nil {
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			_ = s.conn.SetReadDeadline(time.Now().Add(timeout))
			for {
				if _, rErr := ReadChannelFrame(s.conn); rErr != nil {
					break
				}
			}
		}
	}
	return s.Close()
}

func (s *FramedChannelStream) Close() error {
	var err error
	s.clsOnce.Do(func() {
		s.closed = true
		err = s.conn.Close()
	})
	return err
}

// ChannelBackend implements TransportBackend over an HDC Server (:8710) or Direct TCP hdcd (:55555).
type ChannelBackend struct {
	dial       DialFunc
	endpoint   string
	connectKey string
	banner     string
	directMode bool

	fwdMu     sync.Mutex
	listeners map[string]directHDCForward
}

type directHDCForward struct {
	rule ForwardRule
	ln   net.Listener
}

// NewServerBackend connects to an HDC server (:8710) and resolves the target OpenHarmony device connectKey.
func NewServerBackend(ctx context.Context, dial DialFunc, serverAddr, requestedKey string) (*ChannelBackend, error) {
	if dial == nil {
		dial = defaultDialFunc
	}
	if strings.TrimSpace(serverAddr) == "" {
		serverAddr = DefaultServerAddr
	}
	targets, err := ListTargets(ctx, dial, serverAddr)
	if err != nil {
		return nil, err
	}
	req := strings.TrimSpace(requestedKey)
	var chosen *TargetInfo
	if req != "" {
		for i := range targets {
			if targets[i].ConnectKey == req {
				chosen = &targets[i]
				break
			}
		}
		if chosen == nil && hasExplicitPort(req) {
			_, _ = ConnectTCPTarget(ctx, dial, serverAddr, req)
			if targets2, err2 := ListTargets(ctx, dial, serverAddr); err2 == nil {
				for i := range targets2 {
					if targets2[i].ConnectKey == req {
						chosen = &targets2[i]
						break
					}
				}
			}
		}
		if chosen == nil {
			return nil, fmt.Errorf("hdc: target %q not found on server %s", req, serverAddr)
		}
	} else {
		for i := range targets {
			if strings.EqualFold(targets[i].State, "Connected") || targets[i].State == "" {
				chosen = &targets[i]
				break
			}
		}
		if chosen == nil {
			if len(targets) == 0 {
				return nil, fmt.Errorf("hdc: no OpenHarmony devices attached to server %s", serverAddr)
			}
			return nil, fmt.Errorf("hdc: target %s is %s", targets[0].ConnectKey, targets[0].State)
		}
	}
	if strings.EqualFold(chosen.State, "Offline") || strings.EqualFold(chosen.State, "Unauthorized") {
		return nil, fmt.Errorf("hdc: target %s is %s", chosen.ConnectKey, chosen.State)
	}

	banner := chosen.Model
	if banner == "" {
		banner = chosen.ConnectKey
	}
	return &ChannelBackend{
		dial:       dial,
		endpoint:   serverAddr,
		connectKey: chosen.ConnectKey,
		banner:     banner,
		directMode: false,
		listeners:  make(map[string]directHDCForward),
	}, nil
}

// NewDirectTCPBackend verifies direct TCP connectivity to an OpenHarmony device's hdcd port (:55555).
func NewDirectTCPBackend(ctx context.Context, dial DialFunc, deviceAddr string) (*ChannelBackend, error) {
	if dial == nil {
		dial = defaultDialFunc
	}
	deviceAddr = ensureHostPort(deviceAddr, DefaultDevicePort)
	b := &ChannelBackend{
		dial:       dial,
		endpoint:   deviceAddr,
		connectKey: deviceAddr,
		banner:     deviceAddr,
		directMode: true,
		listeners:  make(map[string]directHDCForward),
	}
	// Probe model via lightweight `shell param get const.product.model` handshake check!
	out, err := b.ExecCommand(ctx, "", "param get const.product.model")
	if err != nil {
		return nil, fmt.Errorf("hdc+tcp: handshake with %s failed: %w", deviceAddr, err)
	}
	if m := strings.TrimSpace(string(out)); m != "" && !strings.Contains(strings.ToLower(m), "fail") {
		b.banner = m
	}
	return b, nil
}

func (b *ChannelBackend) ResolvedKey() string { return b.connectKey }
func (b *ChannelBackend) Banner() string      { return b.banner }

func (b *ChannelBackend) Close() error {
	b.fwdMu.Lock()
	for k, fl := range b.listeners {
		_ = fl.ln.Close()
		delete(b.listeners, k)
	}
	b.fwdMu.Unlock()
	return nil
}

// OpenChannelStream dials a fresh framed HDC channel for long-lived commands ("shell", "hilog", "tcp:<port>").
func (b *ChannelBackend) OpenChannelStream(ctx context.Context, command string) (io.ReadWriteCloser, error) {
	ck := b.connectKey
	if b.directMode {
		ck = ""
	}
	conn, err := dialHDCChannel(ctx, b.dial, b.endpoint, ck)
	if err != nil {
		return nil, err
	}
	if err := WriteChannelFrame(conn, []byte(command)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return newFramedChannelStream(conn), nil
}

// ShellQuote safely single-quotes a POSIX shell token on OpenHarmony.
func ShellQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func wrapPrivCmd(privMode, cmd string) string {
	if strings.EqualFold(strings.TrimSpace(privMode), "root") || strings.EqualFold(strings.TrimSpace(privMode), "su") {
		// On OpenHarmony, if hdcd is already running as root (`smode`), run directly; otherwise wrap with su -c fallback.
		return fmt.Sprintf("if [ \"$(id -u 2>/dev/null)\" = \"0\" ]; then sh -c %s; else su -c %s 2>/dev/null || sh -c %s; fi",
			ShellQuote(cmd), ShellQuote(cmd), ShellQuote(cmd))
	}
	return cmd
}

// ExecCommand executes a non-interactive shell command over HDC (`shell <cmd>`).
func (b *ChannelBackend) ExecCommand(ctx context.Context, privMode, shellCmd string) ([]byte, error) {
	ck := b.connectKey
	if b.directMode {
		ck = ""
	}
	wrapped := wrapPrivCmd(privMode, shellCmd)
	return RunOneShotChannel(ctx, b.dial, b.endpoint, ck, "shell "+wrapped)
}

// ListForwards queries `fport ls` on the HDC server (or returns active local listeners in direct TCP mode).
func (b *ChannelBackend) ListForwards(ctx context.Context) ([]ForwardRule, error) {
	var out []ForwardRule
	if b.directMode {
		b.fwdMu.Lock()
		for _, fl := range b.listeners {
			out = append(out, fl.rule)
		}
		b.fwdMu.Unlock()
		return out, nil
	}
	raw, err := RunOneShotChannel(ctx, b.dial, b.endpoint, b.connectKey, "fport ls")
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n"))
	if text == "" || strings.Contains(text, "[Empty]") {
		return nil, nil
	}
	// Format: "<connectKey>    tcp:18080 tcp:8080    [Forward]" or "[Reverse]"
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.Contains(ln, "[Empty]") {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 3 {
			continue
		}
		dir := "forward"
		if strings.Contains(strings.ToLower(ln), "[reverse]") {
			dir = "reverse"
		}
		if len(fields) >= 4 && (strings.HasPrefix(fields[1], "tcp:") || strings.HasPrefix(fields[1], "local")) {
			if b.connectKey != "" && fields[0] != b.connectKey {
				continue
			}
			localSpec, remoteSpec := fields[1], fields[2]
			if dir == "reverse" {
				remoteSpec, localSpec = fields[1], fields[2]
			}
			out = append(out, ForwardRule{
				ConnectKey: fields[0],
				Local:      localSpec,
				Remote:     remoteSpec,
				Direction:  dir,
			})
		} else {
			out = append(out, ForwardRule{
				ConnectKey: b.connectKey,
				Local:      fields[0],
				Remote:     fields[1],
				Direction:  dir,
			})
		}
	}
	return out, nil
}

// AddForward registers an `fport` (forward) or `rport` (reverse) rule.
func (b *ChannelBackend) AddForward(ctx context.Context, direction, localSpec, remoteSpec string) error {
	localSpec = strings.TrimSpace(localSpec)
	remoteSpec = strings.TrimSpace(remoteSpec)
	if localSpec == "" || remoteSpec == "" {
		return errors.New("hdc: local and remote port specs are required")
	}
	isRev := strings.EqualFold(strings.TrimSpace(direction), "reverse")

	if b.directMode && !isRev {
		if !strings.HasPrefix(localSpec, "tcp:") {
			return errors.New("hdc+tcp: direct forward requires local spec 'tcp:<port>'")
		}
		portPart := strings.TrimPrefix(localSpec, "tcp:")
		ln, err := net.Listen("tcp", "127.0.0.1:"+portPart)
		if err != nil {
			return err
		}
		_, actualPort, _ := net.SplitHostPort(ln.Addr().String())
		canonLocal := "tcp:" + actualPort
		rule := ForwardRule{
			ConnectKey: b.connectKey,
			Local:      canonLocal,
			Remote:     remoteSpec,
			Direction:  "forward",
		}
		b.fwdMu.Lock()
		if old, ok := b.listeners[canonLocal]; ok {
			_ = old.ln.Close()
		}
		b.listeners[canonLocal] = directHDCForward{rule: rule, ln: ln}
		b.fwdMu.Unlock()

		go func() {
			for {
				cli, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					dCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					devSt, oErr := b.OpenChannelStream(dCtx, "tcp:"+strings.TrimPrefix(remoteSpec, "tcp:"))
					cancel()
					if oErr != nil {
						return
					}
					defer devSt.Close()
					done := make(chan struct{}, 2)
					go func() { _, _ = io.Copy(devSt, c); done <- struct{}{} }()
					go func() { _, _ = io.Copy(c, devSt); done <- struct{}{} }()
					<-done
				}(cli)
			}
		}()
		return nil
	}

	cmd := fmt.Sprintf("fport %s %s", localSpec, remoteSpec)
	if isRev {
		cmd = fmt.Sprintf("rport %s %s", remoteSpec, localSpec)
	}
	ck := b.connectKey
	if b.directMode {
		ck = ""
	}
	raw, err := RunOneShotChannel(ctx, b.dial, b.endpoint, ck, cmd)
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(string(raw))
	if strings.Contains(strings.ToLower(msg), "[fail]") || strings.Contains(strings.ToLower(msg), "failed") {
		return fmt.Errorf("hdc: %s", msg)
	}
	return nil
}

// RemoveForward deletes an active `fport` or `rport` rule (`fport rm <arg1> <arg2>`).
func (b *ChannelBackend) RemoveForward(ctx context.Context, direction, localSpec, remoteSpec string) error {
	localSpec = strings.TrimSpace(localSpec)
	remoteSpec = strings.TrimSpace(remoteSpec)
	isRev := strings.EqualFold(strings.TrimSpace(direction), "reverse")

	if b.directMode && !isRev {
		b.fwdMu.Lock()
		fl, ok := b.listeners[localSpec]
		if ok {
			delete(b.listeners, localSpec)
		}
		b.fwdMu.Unlock()
		if !ok {
			return fmt.Errorf("hdc: forward %s not found", localSpec)
		}
		return fl.ln.Close()
	}

	cmd := fmt.Sprintf("fport rm %s %s", localSpec, remoteSpec)
	if isRev {
		cmd = fmt.Sprintf("fport rm %s %s", remoteSpec, localSpec)
	}
	ck := b.connectKey
	if b.directMode {
		ck = ""
	}
	raw, err := RunOneShotChannel(ctx, b.dial, b.endpoint, ck, cmd)
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(string(raw))
	if strings.Contains(strings.ToLower(msg), "[fail]") {
		return fmt.Errorf("hdc: %s", msg)
	}
	return nil
}
