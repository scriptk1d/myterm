// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mock_daemon.go
 * @brief In-memory Mock Android device & ADB Smart-Socket (:5037) / Direct-Wire /
 *        STLS / TLS 1.3 SPAKE2+ Wireless Pairing server with reactive RGBA screen,
 *        touch/key/rotation tracking, virtual SYNC filesystem (with su & run-as
 *        protected directories), live Logcat emitter, APK package state machine,
 *        and port forward/reverse tracking for deterministic CI & GUI chaos tests.
 * @ingroup adb
 */
package adb

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math/big"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MockFile represents an in-memory file or directory on a MockDevice.
type MockFile struct {
	Path      string
	IsDir     bool
	Mode      uint32
	Data      []byte
	ModTime   time.Time
	Owner     string // "shell", "root", or package name like "com.myterm.demo"
	Protected bool   // When true, requires su or matching run-as package
}

// MockTouchEvent records a received pointer tap, long-press, or swipe gesture.
type MockTouchEvent struct {
	Kind string // "tap", "swipe"
	X0   int
	Y0   int
	X1   int
	Y1   int
	Dur  int
	At   time.Time
}

// MockDevice simulates a full Android 14 device speaking ADB services, Direct Wire (CNXN/AUTH/STLS),
// and TLS 1.3 SPAKE2+ Wireless Pairing.
type MockDevice struct {
	Serial         string
	Model          string
	Brand          string
	DeviceName     string
	AndroidVersion string
	SDKInt         int
	PairingCode    string

	mu            sync.Mutex
	files         map[string]*MockFile
	packages      map[string]PackageInfo
	logcatHistory []string
	logcatSubs    map[uint64]chan string
	nextLogSub    uint64
	forwards      map[string]ForwardRule
	reverses      map[string]ForwardRule
	pairedKeys    map[string]bool
	requireAuth   bool
	autoTrustKey  bool

	// Interactive screen & input state
	screenW          int
	screenH          int
	rotated          bool
	lastTouch        MockTouchEvent
	touchEvents      []MockTouchEvent
	keyEvents        []int
	clipboardTxt     string
	frameTick        atomic.Uint32
	ScreenrecordHook func(rwc io.ReadWriteCloser, service string)

	daemonLn  net.Listener
	directLn  net.Listener
	tlsLn     net.Listener
	pairingLn net.Listener
	identity  *Identity
	closed    atomic.Bool
}

// NewMockDevice starts an in-memory mock Android device with:
//   - Smart-Socket :5037-compatible listener (`DaemonAddr()`)
//   - Direct Wire TCP listener (`DirectTCPAddr()`)
//   - Direct Wire STLS TLS 1.3 listener (`DirectTLSAddr()`)
//   - Android 11+ TLS 1.3 SPAKE2+ Wireless Pairing listener (`PairingAddr()`, code `"654321"`)
func NewMockDevice() (*MockDevice, error) {
	id, err := DefaultIdentity()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	md := &MockDevice{
		Serial:         "PIXEL8PRO-MOCK01",
		Model:          "Pixel 8 Pro",
		Brand:          "Google",
		DeviceName:     "husky",
		AndroidVersion: "14",
		SDKInt:         34,
		PairingCode:    "654321",
		files:          make(map[string]*MockFile),
		packages:       make(map[string]PackageInfo),
		logcatSubs:     make(map[uint64]chan string),
		forwards:       make(map[string]ForwardRule),
		reverses:       make(map[string]ForwardRule),
		pairedKeys:     make(map[string]bool),
		requireAuth:    true,
		autoTrustKey:   true,
		screenW:        360,
		screenH:        720,
		identity:       id,
	}

	// Seed realistic Android filesystem including a root/run-as protected app sandbox!
	for _, dir := range []string{
		"/", "/sdcard", "/sdcard/Download", "/sdcard/DCIM",
		"/data", "/data/local", "/data/local/tmp",
		"/data/data", "/data/data/com.myterm.demo", "/data/data/com.myterm.demo/shared_prefs",
	} {
		prot := strings.HasPrefix(dir, "/data/data")
		owner := "shell"
		if strings.HasPrefix(dir, "/data/data/com.myterm.demo") {
			owner = "com.myterm.demo"
		} else if prot {
			owner = "root"
		}
		md.files[dir] = &MockFile{
			Path:      dir,
			IsDir:     true,
			Mode:      sIFDIR | 0o755,
			ModTime:   now,
			Owner:     owner,
			Protected: prot,
		}
	}
	md.files["/sdcard/Download/notes.txt"] = &MockFile{
		Path:    "/sdcard/Download/notes.txt",
		Mode:    0o100644,
		Data:    []byte("Hello from mock Android 14 device!\n"),
		ModTime: now,
		Owner:   "shell",
	}
	md.files["/sdcard/Download/app_config.json"] = &MockFile{
		Path:    "/sdcard/Download/app_config.json",
		Mode:    0o100644,
		Data:    []byte("{\n  \"env\": \"staging\",\n  \"debug\": true\n}\n"),
		ModTime: now,
		Owner:   "shell",
	}
	md.files["/data/data/com.myterm.demo/shared_prefs/prefs.xml"] = &MockFile{
		Path:      "/data/data/com.myterm.demo/shared_prefs/prefs.xml",
		Mode:      0o100600,
		Data:      []byte("<map><string name=\"token\">sandbox-secret-42</string></map>\n"),
		ModTime:   now,
		Owner:     "com.myterm.demo",
		Protected: true,
	}

	// Seed installed packages
	md.packages["com.myterm.demo"] = PackageInfo{
		PackageName: "com.myterm.demo",
		APKPath:     "/data/app/com.myterm.demo-1/base.apk",
		IsSystem:    false,
	}
	md.files["/data/app"] = &MockFile{Path: "/data/app", IsDir: true, Mode: sIFDIR | 0o755, ModTime: now, Owner: "system"}
	md.files["/data/app/com.myterm.demo-1"] = &MockFile{Path: "/data/app/com.myterm.demo-1", IsDir: true, Mode: sIFDIR | 0o755, ModTime: now, Owner: "system"}
	md.files["/data/app/com.myterm.demo-1/base.apk"] = &MockFile{
		Path:    "/data/app/com.myterm.demo-1/base.apk",
		Mode:    0o100644,
		Data:    []byte("PK\x03\x04mock-apk-payload-myterm-demo"),
		ModTime: now,
		Owner:   "system",
	}
	md.packages["com.android.settings"] = PackageInfo{
		PackageName: "com.android.settings",
		APKPath:     "/system/priv-app/Settings/Settings.apk",
		IsSystem:    true,
	}

	// Seed initial Logcat entries
	md.logcatHistory = []string{
		"01-01 01:45:00.120  1042  1088 I ActivityTaskManager: Displayed com.myterm.demo/.MainActivity: +184ms",
		"01-01 01:45:01.340  2410  2410 D MyTermDemo: Network transport initialized on Wi-Fi 6",
		"01-01 01:45:02.512  2410  2455 W MyTermDemo: Slow frame render took 24ms",
		"01-01 01:45:03.890  1305  1390 E ConnectivityService: Validation probe retry scheduled",
	}

	var err1, err2, err3, err4 error
	md.daemonLn, err1 = net.Listen("tcp", "127.0.0.1:0")
	md.directLn, err2 = net.Listen("tcp", "127.0.0.1:0")
	md.tlsLn, err3 = net.Listen("tcp", "127.0.0.1:0")
	md.pairingLn, err4 = net.Listen("tcp", "127.0.0.1:0")
	for _, e := range []error{err1, err2, err3, err4} {
		if e != nil {
			_ = md.Close()
			return nil, e
		}
	}

	go md.serveDaemon()
	go md.serveDirect(md.directLn, false)
	go md.serveDirect(md.tlsLn, true)
	go md.servePairing()
	return md, nil
}

func (m *MockDevice) DaemonAddr() string    { return m.daemonLn.Addr().String() }
func (m *MockDevice) DirectTCPAddr() string { return m.directLn.Addr().String() }
func (m *MockDevice) DirectTLSAddr() string { return m.tlsLn.Addr().String() }
func (m *MockDevice) PairingAddr() string   { return m.pairingLn.Addr().String() }

// EmitLogcat appends a live logcat line and broadcasts it to active StreamLogcat readers.
func (m *MockDevice) EmitLogcat(level, tag, message string) {
	ts := time.Now().Format("01-02 15:04:05.000")
	line := fmt.Sprintf("%s  2410  2410 %s %s: %s", ts, level, tag, message)
	m.mu.Lock()
	m.logcatHistory = append(m.logcatHistory, line)
	for _, ch := range m.logcatSubs {
		select {
		case ch <- line:
		default:
		}
	}
	m.mu.Unlock()
}

// RecordedTouches returns a snapshot of all pointer tap/swipe gestures received by the mock device.
// SetScreenSize updates the simulated physical screen dimensions on the mock device.
func (m *MockDevice) SetScreenSize(w, h int) {
	m.mu.Lock()
	m.screenW = w
	m.screenH = h
	m.mu.Unlock()
}

func (m *MockDevice) RecordedTouches() []MockTouchEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]MockTouchEvent, len(m.touchEvents))
	copy(cp, m.touchEvents)
	return cp
}

// RecordedKeys returns a snapshot of all Android KEYCODE integers received by the mock device.
func (m *MockDevice) RecordedKeys() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]int, len(m.keyEvents))
	copy(cp, m.keyEvents)
	return cp
}

// ClipboardText returns the latest text pushed via SendClipboard.
func (m *MockDevice) ClipboardText() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clipboardTxt
}

func (m *MockDevice) Close() error {
	if m.closed.Swap(true) {
		return nil
	}
	for _, ln := range []net.Listener{m.daemonLn, m.directLn, m.tlsLn, m.pairingLn} {
		if ln != nil {
			_ = ln.Close()
		}
	}
	m.mu.Lock()
	for id, ch := range m.logcatSubs {
		close(ch)
		delete(m.logcatSubs, id)
	}
	m.mu.Unlock()
	return nil
}

// --- 1. Smart-Socket (:5037) Daemon Server ---

func (m *MockDevice) serveDaemon() {
	for {
		c, err := m.daemonLn.Accept()
		if err != nil {
			return
		}
		go m.handleDaemonConn(c)
	}
}

func (m *MockDevice) handleDaemonConn(c net.Conn) {
	defer c.Close()
	cmd, err := ReadSmartString(c)
	if err != nil {
		return
	}
	switch {
	case cmd == "host:version":
		_, _ = io.WriteString(c, "OKAY")
		_ = WriteSmartRequest(c, "0029")

	case cmd == "host:devices-l" || cmd == "host:devices":
		_, _ = io.WriteString(c, "OKAY")
		line := fmt.Sprintf("%s device product:%s model:%s device:%s transport_id:1\n",
			m.Serial, m.DeviceName, strings.ReplaceAll(m.Model, " ", "_"), m.DeviceName)
		_ = WriteSmartRequest(c, line)

	case strings.HasPrefix(cmd, "host:connect:"):
		addr := strings.TrimPrefix(cmd, "host:connect:")
		_, _ = io.WriteString(c, "OKAY")
		_ = WriteSmartRequest(c, "connected to "+addr)

	case strings.HasPrefix(cmd, "host:pair:"):
		rest := strings.TrimPrefix(cmd, "host:pair:")
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) == 2 && parts[0] == m.PairingCode {
			_, _ = io.WriteString(c, "OKAY")
			_ = WriteSmartRequest(c, "Successfully paired to "+parts[1]+" [guid=adb-mock-guid]")
		} else {
			_, _ = io.WriteString(c, "FAIL")
			_ = WriteSmartRequest(c, "Failed: wrong pairing code")
		}

	case strings.HasSuffix(cmd, ":list-forward") || cmd == "host:list-forward":
		_, _ = io.WriteString(c, "OKAY")
		m.mu.Lock()
		var lines []string
		for _, r := range m.forwards {
			lines = append(lines, fmt.Sprintf("%s %s %s", r.Serial, r.Local, r.Remote))
		}
		m.mu.Unlock()
		sort.Strings(lines)
		body := strings.Join(lines, "\n")
		if body != "" {
			body += "\n"
		}
		_ = WriteSmartRequest(c, body)

	case strings.Contains(cmd, ":forward:"):
		idx := strings.Index(cmd, ":forward:")
		spec := cmd[idx+len(":forward:"):]
		parts := strings.SplitN(spec, ";", 2)
		if len(parts) == 2 {
			m.mu.Lock()
			m.forwards[parts[0]] = ForwardRule{
				Serial:    m.Serial,
				Local:     parts[0],
				Remote:    parts[1],
				Direction: "forward",
			}
			m.mu.Unlock()
			_, _ = io.WriteString(c, "OKAYOKAY")
		} else {
			_, _ = io.WriteString(c, "FAIL")
			_ = WriteSmartRequest(c, "invalid forward spec")
		}

	case strings.Contains(cmd, ":killforward:"):
		idx := strings.Index(cmd, ":killforward:")
		local := cmd[idx+len(":killforward:"):]
		m.mu.Lock()
		delete(m.forwards, local)
		m.mu.Unlock()
		_, _ = io.WriteString(c, "OKAYOKAY")

	case cmd == "host:transport-any" || strings.HasPrefix(cmd, "host:transport:"):
		reqSer := strings.TrimPrefix(cmd, "host:transport:")
		if cmd != "host:transport-any" && reqSer != m.Serial && reqSer != m.DirectTCPAddr() && reqSer != m.DirectTLSAddr() {
			_, _ = io.WriteString(c, "FAIL")
			_ = WriteSmartRequest(c, fmt.Sprintf("device '%s' not found", reqSer))
			return
		}
		_, _ = io.WriteString(c, "OKAY")
		svc, sErr := ReadSmartString(c)
		if sErr != nil {
			return
		}
		_, _ = io.WriteString(c, "OKAY")
		m.serveDeviceService(c, svc)

	default:
		_, _ = io.WriteString(c, "FAIL")
		_ = WriteSmartRequest(c, "unsupported daemon command: "+cmd)
	}
}

// --- 2. Direct Wire (CNXN / AUTH / STLS) Server ---

func (m *MockDevice) serveDirect(ln net.Listener, requireSTLS bool) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go m.handleDirectConn(c, requireSTLS)
	}
}

func (m *MockDevice) handleDirectConn(rawConn net.Conn, requireSTLS bool) {
	conn := rawConn
	defer func() { _ = conn.Close() }()

	var writeMu sync.Mutex
	sendPkt := func(p WirePacket) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return WriteWirePacket(conn, p)
	}

	// Read client CNXN
	pkt, err := ReadWirePacket(conn)
	if err != nil || pkt.Command != CmdCNXN {
		return
	}

	if requireSTLS {
		if err := sendPkt(WirePacket{Command: CmdSTLS, Arg0: ADBSTLSVersion}); err != nil {
			return
		}
		reply, rErr := ReadWirePacket(conn)
		if rErr != nil || reply.Command != CmdSTLS {
			return
		}
		tlsSrv := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{m.identity.CertTLS},
			ClientAuth:   tls.RequestClientCert,
			MinVersion:   tls.VersionTLS12,
		})
		if err := tlsSrv.Handshake(); err != nil {
			return
		}
		conn = tlsSrv
	} else if m.requireAuth {
		var token [20]byte
		_, _ = rand.Read(token[:])
		if err := sendPkt(WirePacket{Command: CmdAUTH, Arg0: AuthTypeToken, Payload: token[:]}); err != nil {
			return
		}
		authReply, rErr := ReadWirePacket(conn)
		if rErr != nil || authReply.Command != CmdAUTH {
			return
		}
		if authReply.Arg0 == AuthTypeSignature && !m.autoTrustKey {
			// Ask for public key
			if err := sendPkt(WirePacket{Command: CmdAUTH, Arg0: AuthTypeToken, Payload: token[:]}); err != nil {
				return
			}
			pkReply, pErr := ReadWirePacket(conn)
			if pErr != nil || pkReply.Command != CmdAUTH || pkReply.Arg0 != AuthTypeRSAPubKey {
				return
			}
		}
	}

	banner := fmt.Sprintf("device::ro.product.name=%s;ro.product.model=%s;ro.product.device=%s;features=shell_v2,cmd,stat_v2\x00",
		m.DeviceName, m.Model, m.DeviceName)
	if err := sendPkt(WirePacket{
		Command: CmdCNXN,
		Arg0:    ADBVersion,
		Arg1:    ADBMaxData,
		Payload: []byte(banner),
	}); err != nil {
		return
	}

	type srvStream struct {
		clientID uint32
		devID    uint32
		pw       *io.PipeWriter
		once     sync.Once
	}
	var stMu sync.Mutex
	streams := make(map[uint32]*srvStream)
	var nextDevID atomic.Uint32

	for {
		in, rErr := ReadWirePacket(conn)
		if rErr != nil {
			stMu.Lock()
			for _, s := range streams {
				_ = s.pw.Close()
			}
			stMu.Unlock()
			return
		}
		switch in.Command {
		case CmdOPEN:
			clientID := in.Arg0
			svc := string(bytes.TrimRight(in.Payload, "\x00"))
			devID := nextDevID.Add(1)
			pr, pw := io.Pipe()
			clientReader, serverWriter := io.Pipe()
			ss := &srvStream{clientID: clientID, devID: devID, pw: pw}
			stMu.Lock()
			streams[devID] = ss
			stMu.Unlock()

			_ = sendPkt(WirePacket{Command: CmdOKAY, Arg0: devID, Arg1: clientID})

			// Forward serverWriter -> CmdWRTE packets to client
			go func(cid, did uint32, r *io.PipeReader) {
				buf := make([]byte, 16*1024)
				for {
					n, err := r.Read(buf)
					if n > 0 {
						cp := make([]byte, n)
						copy(cp, buf[:n])
						if wErr := sendPkt(WirePacket{Command: CmdWRTE, Arg0: did, Arg1: cid, Payload: cp}); wErr != nil {
							return
						}
					}
					if err != nil {
						_ = sendPkt(WirePacket{Command: CmdCLSE, Arg0: did, Arg1: cid})
						stMu.Lock()
						delete(streams, did)
						stMu.Unlock()
						return
					}
				}
			}(clientID, devID, clientReader)

			// Run device service against (pr, serverWriter)
			go func(r *io.PipeReader, w *io.PipeWriter, service string) {
				rwc := &pipeRWC{r: r, w: w}
				m.serveDeviceService(rwc, service)
				_ = w.Close()
				_ = r.Close()
			}(pr, serverWriter, svc)

		case CmdWRTE:
			clientID := in.Arg0
			devID := in.Arg1
			stMu.Lock()
			ss := streams[devID]
			stMu.Unlock()
			if ss != nil {
				_, _ = ss.pw.Write(in.Payload)
				_ = sendPkt(WirePacket{Command: CmdOKAY, Arg0: devID, Arg1: clientID})
			}

		case CmdCLSE:
			devID := in.Arg1
			stMu.Lock()
			ss := streams[devID]
			delete(streams, devID)
			stMu.Unlock()
			if ss != nil {
				_ = ss.pw.Close()
			}
		}
	}
}

type pipeRWC struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func (p *pipeRWC) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeRWC) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeRWC) Close() error {
	_ = p.w.Close()
	return p.r.Close()
}

// --- 3. TLS 1.3 SPAKE2+ Wireless Pairing Server ---

func (m *MockDevice) servePairing() {
	for {
		c, err := m.pairingLn.Accept()
		if err != nil {
			return
		}
		go m.handlePairingConn(c)
	}
}

func (m *MockDevice) handlePairingConn(rawConn net.Conn) {
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	tlsSrv := tls.Server(rawConn, &tls.Config{
		Certificates: []tls.Certificate{m.identity.CertTLS},
		ClientAuth:   tls.RequestClientCert,
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
	})
	if err := tlsSrv.Handshake(); err != nil {
		return
	}
	cs := tlsSrv.ConnectionState()
	exported, expErr := (&cs).ExportKeyingMaterial(tlsExporterLabel, nil, 64)
	pwBytes := []byte(m.PairingCode)
	if expErr == nil && len(exported) > 0 {
		pwBytes = append(append([]byte{}, pwBytes...), exported...)
	}

	pktType, clientMsg, err := readPairingPacket(tlsSrv)
	if err != nil || pktType != pairingTypeSPAKE2Msg {
		return
	}

	curve := elliptic.P256()
	params := curve.Params()
	pubXx, pubXy := elliptic.Unmarshal(curve, clientMsg)
	if pubXx == nil || !curve.IsOnCurve(pubXx, pubXy) {
		return
	}

	pwHash := sha256.Sum256(pwBytes)
	wScalar := new(big.Int).SetBytes(pwHash[:])
	wScalar.Mod(wScalar, params.N)
	if wScalar.Sign() == 0 {
		wScalar.SetInt64(1)
	}

	var yBuf [32]byte
	_, _ = rand.Read(yBuf[:])
	yScalar := new(big.Int).SetBytes(yBuf[:])
	yScalar.Mod(yScalar, params.N)
	if yScalar.Sign() == 0 {
		yScalar.SetInt64(1)
	}

	// Server message Y = y*G + w*N
	yGx, yGy := curve.ScalarBaseMult(yScalar.Bytes())
	nx, ny, err := requireSPAKE2CurvePoint(curve, spake2Nx, spake2Ny, "N")
	if err != nil {
		return
	}
	wNx, wNy := curve.ScalarMult(nx, ny, wScalar.Bytes())
	pubYx, pubYy := curve.Add(yGx, yGy, wNx, wNy)
	serverMsg := elliptic.Marshal(curve, pubYx, pubYy)

	if err := writePairingPacket(tlsSrv, pairingTypeSPAKE2Msg, serverMsg); err != nil {
		return
	}

	// Shared point K = y * (X - w*M)
	mx, my, err := requireSPAKE2CurvePoint(curve, spake2Mx, spake2My, "M")
	if err != nil {
		return
	}
	wMx, wMy := curve.ScalarMult(mx, my, wScalar.Bytes())
	negWMy := new(big.Int).Sub(params.P, wMy)
	negWMy.Mod(negWMy, params.P)
	diffX, diffY := curve.Add(pubXx, pubXy, wMx, negWMy)
	kx, ky := curve.ScalarMult(diffX, diffY, yScalar.Bytes())
	sharedSecret := elliptic.Marshal(curve, kx, ky)

	aesKey := derivePairingAESKey(clientMsg, serverMsg, sharedSecret, pwHash[:])
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return
	}

	pType, cipherPeer, err := readPairingPacket(tlsSrv)
	if err != nil || pType != pairingTypePeerInfo {
		return
	}
	var rxNonce [12]byte
	peerPlain, err := aead.Open(nil, rxNonce[:], cipherPeer, nil)
	if err != nil {
		return
	}
	if len(peerPlain) > 1 {
		pubKey := string(bytes.TrimRight(peerPlain[1:], "\x00"))
		m.mu.Lock()
		m.pairedKeys[pubKey] = true
		m.mu.Unlock()
	}

	var respPlain [adbPeerInfoSize]byte
	respPlain[0] = adbPeerInfoTypeGUID
	copy(respPlain[1:], "adb-"+m.Serial+"\x00")
	var txNonce [12]byte
	respCipher := aead.Seal(nil, txNonce[:], respPlain[:], nil)
	_ = writePairingPacket(tlsSrv, pairingTypePeerInfo, respCipher)
}

// --- 4. Device Services (Shell v2, SYNC VFS, Framebuffer/Screencap, Reverse, Reboot) ---

func (m *MockDevice) serveDeviceService(rwc io.ReadWriteCloser, service string) {
	switch {
	case service == "sync:":
		m.handleSyncService(rwc)

	case service == "framebuffer:":
		m.handleFramebufferService(rwc)

	case strings.HasPrefix(service, "exec:screenrecord"):
		m.mu.Lock()
		hook := m.ScreenrecordHook
		m.mu.Unlock()
		if hook != nil {
			hook(rwc, service)
		} else {
			_, _ = io.WriteString(rwc, "sh: screenrecord: not available in mock\n")
		}

	case service == "exec:screencap" || service == "exec:screencap -p":
		m.handleScreencapExec(rwc, strings.HasSuffix(service, "-p"))

	case strings.HasPrefix(service, "exec:logcat") || strings.HasPrefix(service, "shell:logcat"):
		m.handleLogcatStream(rwc)

	case strings.HasPrefix(service, "shell,v2") && strings.Contains(service, ":"):
		idx := strings.IndexByte(service, ':')
		cmd := service[idx+1:]
		if cmd == "" {
			m.handleInteractiveShellV2(rwc)
		} else {
			out, code := m.evalShellCommand(cmd)
			writeV2Frame(rwc, shellV2Stdout, []byte(out))
			writeV2Frame(rwc, shellV2Exit, []byte{byte(code)})
		}

	case strings.HasPrefix(service, "exec:") || (strings.HasPrefix(service, "shell:") && len(service) > len("shell:")):
		var cmd string
		if strings.HasPrefix(service, "exec:") {
			cmd = strings.TrimPrefix(service, "exec:")
		} else {
			cmd = strings.TrimPrefix(service, "shell:")
		}
		out, _ := m.evalShellCommand(cmd)
		_, _ = io.WriteString(rwc, out)

	case service == "shell:":
		m.handleInteractiveShellRaw(rwc)

	case service == "reverse:list-forward":
		_, _ = io.WriteString(rwc, "OKAY")
		m.mu.Lock()
		var lines []string
		for _, r := range m.reverses {
			lines = append(lines, fmt.Sprintf("%s %s %s", m.Serial, r.Remote, r.Local))
		}
		m.mu.Unlock()
		sort.Strings(lines)
		body := strings.Join(lines, "\n")
		if body != "" {
			body += "\n"
		}
		_ = WriteSmartRequest(rwc, body)

	case strings.HasPrefix(service, "reverse:forward:"):
		spec := strings.TrimPrefix(service, "reverse:forward:")
		parts := strings.SplitN(spec, ";", 2)
		if len(parts) == 2 {
			m.mu.Lock()
			m.reverses[parts[0]] = ForwardRule{
				Serial:    m.Serial,
				Remote:    parts[0],
				Local:     parts[1],
				Direction: "reverse",
			}
			m.mu.Unlock()
			_, _ = io.WriteString(rwc, "OKAYOKAY")
		} else {
			_, _ = io.WriteString(rwc, "FAIL")
			_ = WriteSmartRequest(rwc, "invalid reverse spec")
		}

	case strings.HasPrefix(service, "reverse:killforward:"):
		rem := strings.TrimPrefix(service, "reverse:killforward:")
		m.mu.Lock()
		delete(m.reverses, rem)
		m.mu.Unlock()
		_, _ = io.WriteString(rwc, "OKAY")

	case strings.HasPrefix(service, "reboot:"):
		target := strings.TrimPrefix(service, "reboot:")
		if target == "" {
			target = "system"
		}
		m.EmitLogcat("I", "PowerManager", "Reboot requested: "+target)

	case strings.HasPrefix(service, "tcp:"):
		// Echo loop for in-device TCP tunnel tests.
		_, _ = io.Copy(rwc, rwc)
	}
}

func writeV2Frame(w io.Writer, id uint8, payload []byte) {
	var hdr [5]byte
	hdr[0] = id
	binary.LittleEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	_, _ = w.Write(hdr[:])
	if len(payload) > 0 {
		_, _ = w.Write(payload)
	}
}

func (m *MockDevice) handleInteractiveShellV2(rwc io.ReadWriteCloser) {
	writeV2Frame(rwc, shellV2Stdout, []byte("husky:/ $ "))
	var lineBuf bytes.Buffer
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(rwc, hdr[:]); err != nil {
			return
		}
		id := hdr[0]
		plen := binary.LittleEndian.Uint32(hdr[1:5])
		var data []byte
		if plen > 0 {
			data = make([]byte, plen)
			if _, err := io.ReadFull(rwc, data); err != nil {
				return
			}
		}
		switch id {
		case shellV2CloseStdin:
			writeV2Frame(rwc, shellV2Exit, []byte{0})
			return
		case shellV2WindowResize:
			// Acknowledged silently
		case shellV2Stdin:
			// Echo typed bytes and evaluate commands on newline.
			writeV2Frame(rwc, shellV2Stdout, bytes.ReplaceAll(data, []byte("\r"), []byte("\r\n")))
			for _, b := range data {
				if b == '\r' || b == '\n' {
					cmd := strings.TrimSpace(lineBuf.String())
					lineBuf.Reset()
					if cmd == "exit" {
						writeV2Frame(rwc, shellV2Exit, []byte{0})
						return
					}
					if cmd != "" {
						out, _ := m.evalShellCommand(cmd)
						if out != "" {
							writeV2Frame(rwc, shellV2Stdout, []byte(strings.ReplaceAll(out, "\n", "\r\n")))
						}
					}
					writeV2Frame(rwc, shellV2Stdout, []byte("husky:/ $ "))
				} else if b == 0x7f || b == 0x08 {
					if lineBuf.Len() > 0 {
						cur := lineBuf.Bytes()
						lineBuf.Reset()
						_, _ = lineBuf.Write(cur[:len(cur)-1])
					}
				} else {
					lineBuf.WriteByte(b)
				}
			}
		}
	}
}

func (m *MockDevice) handleInteractiveShellRaw(rwc io.ReadWriteCloser) {
	sc := bufio.NewScanner(rwc)
	for sc.Scan() {
		cmd := strings.TrimSpace(sc.Text())
		if cmd == "" {
			continue
		}
		if cmd == "exit" {
			return
		}
		out, _ := m.evalShellCommand(cmd)
		if out != "" {
			_, _ = io.WriteString(rwc, out)
		}
	}
}

func (m *MockDevice) renderScreenImage() *image.RGBA {
	tick := m.frameTick.Add(1)
	m.mu.Lock()
	w, h := m.screenW, m.screenH
	if m.rotated {
		w, h = h, w
	}
	lastT := m.lastTouch
	touchCount := len(m.touchEvents)
	keyCount := len(m.keyEvents)
	m.mu.Unlock()

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	// Modern dark slate Android home backdrop with distinct status bar, app cards, and live touch indicator.
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			r := uint8(18 + (y*22)/h)
			g := uint8(28 + (x*24)/w)
			b := uint8(48 + ((x+y)*20)/(w+h))
			if y < 32 {
				// Top Android status bar
				r, g, b = 10, 15, 28
			} else if y > h-44 {
				// Bottom gesture navigation bar
				r, g, b = 12, 18, 32
			}
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}

	// Draw 4 bright Android app tiles so screenshots clearly verify real rendered device UI.
	tileColors := []color.RGBA{
		{R: 132, G: 204, B: 22, A: 255}, // Lime
		{R: 6, G: 182, B: 212, A: 255},  // Cyan
		{R: 168, G: 85, B: 247, A: 255}, // Violet
		{R: 249, G: 115, B: 22, A: 255}, // Orange
	}
	for idx, col := range tileColors {
		tx := 36 + (idx%2)*150
		ty := 90 + (idx/2)*130
		for yy := ty; yy < ty+84 && yy < h-50; yy++ {
			for xx := tx; xx < tx+108 && xx < w-20; xx++ {
				img.SetRGBA(xx, yy, col)
			}
		}
	}

	// Bottom gesture pill
	pillW := 110
	for yy := h - 22; yy < h-16 && yy > 0; yy++ {
		for xx := (w - pillW) / 2; xx < (w+pillW)/2; xx++ {
			if xx >= 0 && xx < w {
				img.SetRGBA(xx, yy, color.RGBA{R: 226, G: 232, B: 240, A: 255})
			}
		}
	}

	// Live animated heartbeat bar + active touch marker so every tap/swipe visibly mutates pixels!
	barX := int((tick*18)%uint32(w-40)) + 20
	for yy := 44; yy < 52 && yy < h; yy++ {
		for xx := barX; xx < barX+24 && xx < w; xx++ {
			img.SetRGBA(xx, yy, color.RGBA{R: 34, G: 197, B: 94, A: 255})
		}
	}
	if touchCount > 0 || keyCount > 0 {
		cx, cy := lastT.X1, lastT.Y1
		if cx == 0 && cy == 0 {
			cx, cy = lastT.X0, lastT.Y0
		}
		if cx <= 0 || cx >= w {
			cx = w / 2
		}
		if cy <= 0 || cy >= h {
			cy = h / 2
		}
		for dy := -18; dy <= 18; dy++ {
			for dx := -18; dx <= 18; dx++ {
				if dx*dx+dy*dy <= 18*18 {
					px, py := cx+dx, cy+dy
					if px >= 0 && px < w && py >= 0 && py < h {
						img.SetRGBA(px, py, color.RGBA{R: 250, G: 204, B: 21, A: 255})
					}
				}
			}
		}
	}
	return img
}

func (m *MockDevice) handleFramebufferService(rwc io.ReadWriteCloser) {
	img := m.renderScreenImage()
	w := uint32(img.Bounds().Dx())
	h := uint32(img.Bounds().Dy())
	sz := uint32(len(img.Pix))

	// Write fbinfo v2 (4 + 52 = 56 bytes)
	var hdr [56]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 2)  // version 2
	binary.LittleEndian.PutUint32(hdr[4:8], 32) // bpp = 32
	binary.LittleEndian.PutUint32(hdr[8:12], 0) // colorSpace
	binary.LittleEndian.PutUint32(hdr[12:16], sz)
	binary.LittleEndian.PutUint32(hdr[16:20], w)
	binary.LittleEndian.PutUint32(hdr[20:24], h)
	binary.LittleEndian.PutUint32(hdr[24:28], 0)  // red_offset
	binary.LittleEndian.PutUint32(hdr[28:32], 8)  // red_length
	binary.LittleEndian.PutUint32(hdr[32:36], 16) // blue_offset
	binary.LittleEndian.PutUint32(hdr[36:40], 8)  // blue_length
	binary.LittleEndian.PutUint32(hdr[40:44], 8)  // green_offset
	binary.LittleEndian.PutUint32(hdr[44:48], 8)  // green_length
	binary.LittleEndian.PutUint32(hdr[48:52], 24) // alpha_offset
	binary.LittleEndian.PutUint32(hdr[52:56], 8)  // alpha_length

	if _, err := rwc.Write(hdr[:]); err != nil {
		return
	}
	_, _ = rwc.Write(img.Pix)
}

func (m *MockDevice) handleScreencapExec(rwc io.ReadWriteCloser, asPNG bool) {
	img := m.renderScreenImage()
	if asPNG {
		_ = png.Encode(rwc, img)
		return
	}
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(img.Bounds().Dx()))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(img.Bounds().Dy()))
	binary.LittleEndian.PutUint32(hdr[8:12], 1) // RGBA_8888
	binary.LittleEndian.PutUint32(hdr[12:16], 0)
	_, _ = rwc.Write(hdr[:])
	_, _ = rwc.Write(img.Pix)
}

func (m *MockDevice) handleLogcatStream(rwc io.ReadWriteCloser) {
	m.mu.Lock()
	hist := make([]string, len(m.logcatHistory))
	copy(hist, m.logcatHistory)
	m.nextLogSub++
	subID := m.nextLogSub
	ch := make(chan string, 64)
	m.logcatSubs[subID] = ch
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.logcatSubs, subID)
		m.mu.Unlock()
	}()

	for _, ln := range hist {
		if _, err := io.WriteString(rwc, ln+"\n"); err != nil {
			return
		}
	}
	for ln := range ch {
		if _, err := io.WriteString(rwc, ln+"\n"); err != nil {
			return
		}
	}
}

func (m *MockDevice) handleSyncService(rwc io.ReadWriteCloser) {
	for {
		var hdr [8]byte
		if _, err := io.ReadFull(rwc, hdr[:]); err != nil {
			return
		}
		id := string(hdr[0:4])
		argLen := binary.LittleEndian.Uint32(hdr[4:8])
		if id == syncIDQUIT {
			return
		}
		argBuf := make([]byte, argLen)
		if argLen > 0 {
			if _, err := io.ReadFull(rwc, argBuf); err != nil {
				return
			}
		}
		arg := string(argBuf)

		switch id {
		case syncIDSTAT:
			clean := cleanAndroidPath(arg)
			m.mu.Lock()
			f := m.files[clean]
			m.mu.Unlock()
			var resp [16]byte
			copy(resp[0:4], syncIDSTAT)
			if f != nil && !f.Protected {
				binary.LittleEndian.PutUint32(resp[4:8], f.Mode)
				binary.LittleEndian.PutUint32(resp[8:12], uint32(len(f.Data)))
				binary.LittleEndian.PutUint32(resp[12:16], uint32(f.ModTime.Unix()))
			}
			_, _ = rwc.Write(resp[:])

		case syncIDLIST:
			clean := cleanAndroidPath(strings.TrimRight(arg, "/"))
			if clean == "" {
				clean = "/"
			}
			m.mu.Lock()
			dirFile := m.files[clean]
			if dirFile != nil && dirFile.Protected {
				m.mu.Unlock()
				writeSyncFail(rwc, "Permission denied")
				continue
			}
			var children []*MockFile
			for p, f := range m.files {
				if p == clean {
					continue
				}
				if path.Dir(p) == clean {
					cp := *f
					children = append(children, &cp)
				}
			}
			m.mu.Unlock()
			sort.Slice(children, func(i, j int) bool { return children[i].Path < children[j].Path })
			for _, ch := range children {
				name := path.Base(ch.Path)
				var dent [20]byte
				copy(dent[0:4], syncIDDENT)
				binary.LittleEndian.PutUint32(dent[4:8], ch.Mode)
				binary.LittleEndian.PutUint32(dent[8:12], uint32(len(ch.Data)))
				binary.LittleEndian.PutUint32(dent[12:16], uint32(ch.ModTime.Unix()))
				binary.LittleEndian.PutUint32(dent[16:20], uint32(len(name)))
				_, _ = rwc.Write(dent[:])
				_, _ = io.WriteString(rwc, name)
			}
			var done [20]byte
			copy(done[0:4], syncIDDONE)
			_, _ = rwc.Write(done[:])

		case syncIDRECV:
			clean := cleanAndroidPath(arg)
			m.mu.Lock()
			f := m.files[clean]
			var data []byte
			var prot bool
			if f != nil {
				prot = f.Protected
				data = append([]byte{}, f.Data...)
			}
			m.mu.Unlock()
			if f == nil {
				writeSyncFail(rwc, "No such file or directory")
				continue
			}
			if prot {
				writeSyncFail(rwc, "Permission denied")
				continue
			}
			var dh [8]byte
			copy(dh[0:4], syncIDDATA)
			binary.LittleEndian.PutUint32(dh[4:8], uint32(len(data)))
			_, _ = rwc.Write(dh[:])
			if len(data) > 0 {
				_, _ = rwc.Write(data)
			}
			var done [8]byte
			copy(done[0:4], syncIDDONE)
			_, _ = rwc.Write(done[:])

		case syncIDSEND:
			targetPath := arg
			perm := uint32(0o644)
			if comma := strings.LastIndexByte(arg, ','); comma > 0 {
				targetPath = arg[:comma]
				if p, pErr := strconv.ParseUint(arg[comma+1:], 10, 32); pErr == nil && p > 0 {
					perm = uint32(p) & 0o777
				}
			}
			clean := cleanAndroidPath(targetPath)
			var recv bytes.Buffer
			var mtime int64 = time.Now().Unix()
			failed := false
			for {
				var chdr [8]byte
				if _, err := io.ReadFull(rwc, chdr[:]); err != nil {
					return
				}
				ctag := string(chdr[0:4])
				clen := binary.LittleEndian.Uint32(chdr[4:8])
				if ctag == syncIDDONE {
					if clen > 0 {
						mtime = int64(clen)
					}
					break
				}
				if ctag != syncIDDATA {
					failed = true
					break
				}
				if clen > 0 {
					if _, err := io.CopyN(&recv, rwc, int64(clen)); err != nil {
						return
					}
				}
			}
			if failed || strings.HasPrefix(clean, "/data/data/") {
				writeSyncFail(rwc, "Permission denied")
				continue
			}
			m.mu.Lock()
			m.ensureParentDirsLocked(clean)
			m.files[clean] = &MockFile{
				Path:    clean,
				Mode:    0o100000 | perm,
				Data:    recv.Bytes(),
				ModTime: time.Unix(mtime, 0),
				Owner:   "shell",
			}
			m.mu.Unlock()
			var ok [8]byte
			copy(ok[0:4], syncIDOKAY)
			_, _ = rwc.Write(ok[:])
		}
	}
}

func writeSyncFail(w io.Writer, msg string) {
	var hdr [8]byte
	copy(hdr[0:4], syncIDFAIL)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(msg)))
	_, _ = w.Write(hdr[:])
	_, _ = io.WriteString(w, msg)
}

func (m *MockDevice) ensureParentDirsLocked(p string) {
	dir := path.Dir(p)
	for dir != "/" && dir != "." && dir != "" {
		if _, ok := m.files[dir]; !ok {
			m.files[dir] = &MockFile{
				Path:    dir,
				IsDir:   true,
				Mode:    sIFDIR | 0o755,
				ModTime: time.Now(),
				Owner:   "shell",
			}
		}
		dir = path.Dir(dir)
	}
}

func (m *MockDevice) evalShellCommand(rawCmd string) (string, int) {
	priv := ""
	runAsPkg := ""
	cmd := strings.TrimSpace(rawCmd)

	if strings.HasPrefix(cmd, "su -c ") {
		priv = "su"
		cmd = unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "su -c ")))
	} else if strings.HasPrefix(cmd, "run-as ") {
		rest := strings.TrimSpace(strings.TrimPrefix(cmd, "run-as "))
		var pkg string
		if strings.HasPrefix(rest, "'") {
			end := strings.Index(rest[1:], "'")
			if end >= 0 {
				pkg = rest[1 : 1+end]
				rest = strings.TrimSpace(rest[2+end:])
			}
		} else if sp := strings.IndexByte(rest, ' '); sp > 0 {
			pkg = rest[:sp]
			rest = strings.TrimSpace(rest[sp+1:])
		}
		runAsPkg = pkg
		priv = "run-as"
		if strings.HasPrefix(rest, "sh -c ") {
			cmd = unquoteSingle(strings.TrimSpace(strings.TrimPrefix(rest, "sh -c ")))
		} else {
			cmd = rest
		}
	}

	// Handle batched QuerySystemSummary script
	if strings.Contains(cmd, "===PROPS===") {
		uidLine := "uid=2000(shell) gid=2000(shell)"
		if priv == "su" {
			uidLine = "uid=0(root) gid=0(root)"
		} else if priv == "run-as" && runAsPkg != "" {
			uidLine = "uid=10245(" + runAsPkg + ") gid=10245(" + runAsPkg + ")"
		}
		m.mu.Lock()
		res := fmt.Sprintf("%dx%d", m.screenW, m.screenH)
		if m.rotated {
			res = fmt.Sprintf("%dx%d", m.screenH, m.screenW)
		}
		m.mu.Unlock()
		return strings.Join([]string{
			"===PROPS===",
			m.Brand,
			m.Model,
			m.DeviceName,
			m.AndroidVersion,
			strconv.Itoa(m.SDKInt),
			"arm64-v8a",
			"UQ1A.240205.004",
			"===DISP===",
			"Physical size: " + res,
			"Physical density: 480",
			"===BATT===",
			"  level: 87",
			"  status: 2",
			"  temperature: 315",
			"===MEM===",
			"MemTotal:       12288000 kB",
			"MemAvailable:    7450624 kB",
			"===DF===",
			"/dev/block/dm-5 118489088 42156032 76333056 36% /data",
			"===SEC===",
			uidLine,
			"Enforcing",
			"01:45:12 up 3 days, 4:18, 0 users, load average: 0.42, 0.38, 0.31",
		}, "\n") + "\n", 0
	}

	// Privileged / shell directory read fallback
	if strings.HasPrefix(cmd, "cd ") && strings.Contains(cmd, "stat -c '%f|%s|%Y|%U|%G|%n'") {
		endQuote := strings.Index(cmd[3:], " 2>&1")
		dirArg := "/sdcard"
		if endQuote > 0 {
			dirArg = cleanAndroidPath(unquoteSingle(strings.TrimSpace(cmd[3 : 3+endQuote])))
		}
		return m.evalStatDir(dirArg, priv, runAsPkg)
	}
	if strings.HasPrefix(cmd, "stat -c '%f|%s|%Y|%U|%G' ") {
		rest := strings.TrimPrefix(cmd, "stat -c '%f|%s|%Y|%U|%G' ")
		if idx := strings.Index(rest, " 2>/dev/null"); idx > 0 {
			rest = rest[:idx]
		}
		target := cleanAndroidPath(unquoteSingle(strings.TrimSpace(rest)))
		return m.evalStatSingle(target, priv, runAsPkg)
	}
	if strings.HasPrefix(cmd, "cat ") {
		target := cleanAndroidPath(unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "cat "))))
		m.mu.Lock()
		f := m.files[target]
		m.mu.Unlock()
		if f == nil {
			return "cat: No such file or directory\n", 1
		}
		if !m.canAccessFile(f, priv, runAsPkg) {
			return "cat: Permission denied\n", 13
		}
		return string(f.Data), 0
	}
	if strings.HasPrefix(cmd, "cp ") && strings.Contains(cmd, " && chmod ") {
		// Staged privileged write: cp 'stage' 'dst' && chmod 644 'dst'
		cpPart := strings.SplitN(cmd, " && ", 2)[0]
		args := splitQuotedArgs(strings.TrimPrefix(cpPart, "cp "))
		if len(args) >= 2 {
			srcP, dstP := cleanAndroidPath(args[0]), cleanAndroidPath(args[1])
			m.mu.Lock()
			srcF := m.files[srcP]
			if srcF == nil {
				m.mu.Unlock()
				return "cp: source missing\n", 1
			}
			prot := strings.HasPrefix(dstP, "/data/data/")
			owner := "shell"
			if strings.HasPrefix(dstP, "/data/data/com.myterm.demo") {
				owner = "com.myterm.demo"
			} else if prot {
				owner = "root"
			}
			dummy := &MockFile{Path: dstP, Protected: prot, Owner: owner}
			if !m.canAccessFile(dummy, priv, runAsPkg) {
				m.mu.Unlock()
				return "cp: Permission denied\n", 13
			}
			m.ensureParentDirsLocked(dstP)
			m.files[dstP] = &MockFile{
				Path:      dstP,
				Mode:      0o100644,
				Data:      append([]byte{}, srcF.Data...),
				ModTime:   time.Now(),
				Owner:     owner,
				Protected: prot,
			}
			m.mu.Unlock()
			return "", 0
		}
	}
	if strings.HasPrefix(cmd, "mkdir -p ") {
		first := strings.SplitN(cmd, " && ", 2)[0]
		target := cleanAndroidPath(unquoteSingle(strings.TrimSpace(strings.TrimPrefix(first, "mkdir -p "))))
		m.mu.Lock()
		m.ensureParentDirsLocked(target + "/_")
		m.mu.Unlock()
		return "", 0
	}
	if strings.HasPrefix(cmd, "mv -f ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "mv -f "))
		if len(args) >= 2 {
			oldP, newP := cleanAndroidPath(args[0]), cleanAndroidPath(args[1])
			m.mu.Lock()
			if f, ok := m.files[oldP]; ok {
				if !m.canAccessFile(f, priv, runAsPkg) {
					m.mu.Unlock()
					return "mv: Permission denied\n", 13
				}
				delete(m.files, oldP)
				cp := *f
				cp.Path = newP
				m.files[newP] = &cp
			}
			m.mu.Unlock()
		}
		return "", 0
	}
	if strings.HasPrefix(cmd, "rm ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "rm "))
		if len(args) >= 1 {
			target := cleanAndroidPath(args[len(args)-1])
			m.mu.Lock()
			for p, f := range m.files {
				if p == target || strings.HasPrefix(p, target+"/") {
					if !m.canAccessFile(f, priv, runAsPkg) {
						m.mu.Unlock()
						return "rm: Permission denied\n", 13
					}
					delete(m.files, p)
				}
			}
			m.mu.Unlock()
		}
		return "", 0
	}
	if strings.HasPrefix(cmd, "chmod ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "chmod "))
		if len(args) >= 2 {
			permVal, _ := strconv.ParseUint(args[0], 8, 32)
			target := cleanAndroidPath(args[1])
			m.mu.Lock()
			if f, ok := m.files[target]; ok && permVal > 0 {
				f.Mode = (f.Mode & sIFMT) | (uint32(permVal) & 0o777)
			}
			m.mu.Unlock()
		}
		return "", 0
	}

	// Physical display size & low-latency Binder cmd input commands
	if cmd == "wm size" {
		m.mu.Lock()
		w, h := m.screenW, m.screenH
		if m.rotated {
			w, h = h, w
		}
		m.mu.Unlock()
		return fmt.Sprintf("Physical size: %dx%d\n", w, h), 0
	}
	if strings.HasPrefix(cmd, "cmd input help") {
		return "Input manager commands:\n  tap <x> <y>\n  swipe <x1> <y1> <x2> <y2> [duration(ms)]\n  keyevent <key>\n  text <string>\n", 0
	}
	if strings.HasPrefix(cmd, "cmd input ") {
		m.recordInputCommand(strings.TrimPrefix(cmd, "cmd "))
		return "", 0
	}
	// Input, clipboard & rotation commands
	if strings.HasPrefix(cmd, "input ") {
		m.recordInputCommand(cmd)
		return "", 0
	}
	if strings.Contains(cmd, "user_rotation ") {
		m.mu.Lock()
		m.rotated = !m.rotated
		m.mu.Unlock()
		return "", 0
	}
	if strings.HasPrefix(cmd, "cmd clipboard set-text ") {
		rest := strings.TrimPrefix(cmd, "cmd clipboard set-text ")
		if idx := strings.Index(rest, " 2>/dev/null"); idx > 0 {
			rest = rest[:idx]
		}
		m.mu.Lock()
		m.clipboardTxt = unquoteSingle(strings.TrimSpace(rest))
		m.mu.Unlock()
		return "", 0
	}

	// Logcat & Package Manager & Processes
	if cmd == "logcat -c" {
		m.mu.Lock()
		m.logcatHistory = nil
		m.mu.Unlock()
		return "", 0
	}
	if strings.HasPrefix(cmd, "pm list packages") {
		onlyUser := strings.Contains(cmd, "-3")
		m.mu.Lock()
		var lines []string
		for _, p := range m.packages {
			if onlyUser && p.IsSystem {
				continue
			}
			lines = append(lines, fmt.Sprintf("package:%s=%s", p.APKPath, p.PackageName))
		}
		m.mu.Unlock()
		sort.Strings(lines)
		return strings.Join(lines, "\n") + "\n", 0
	}
	if strings.HasPrefix(cmd, "pm install ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "pm install "))
		apkStage := cleanAndroidPath(args[len(args)-1])
		m.mu.Lock()
		staged := m.files[apkStage]
		if staged == nil || len(staged.Data) == 0 {
			m.mu.Unlock()
			return "Failure [INSTALL_FAILED_INVALID_APK]\n", 1
		}
		base := strings.TrimSuffix(path.Base(apkStage), ".apk")
		if strings.HasPrefix(base, "myterm_") {
			if parts := strings.SplitN(base, "_", 3); len(parts) == 3 && parts[2] != "" {
				base = parts[2]
			}
		}
		pkgName := "com.installed." + strings.ReplaceAll(strings.ToLower(base), "-", "_")
		installedPath := "/data/app/" + pkgName + "-1/base.apk"
		m.ensureParentDirsLocked(installedPath)
		m.files[installedPath] = &MockFile{
			Path:    installedPath,
			Mode:    0o100644,
			Data:    append([]byte{}, staged.Data...),
			ModTime: time.Now(),
			Owner:   "system",
		}
		m.packages[pkgName] = PackageInfo{
			PackageName: pkgName,
			APKPath:     installedPath,
			IsSystem:    false,
		}
		m.mu.Unlock()
		m.EmitLogcat("I", "PackageManager", "Installed package "+pkgName)
		return "Success\n", 0
	}
	if strings.HasPrefix(cmd, "pm uninstall ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "pm uninstall "))
		pkg := args[len(args)-1]
		m.mu.Lock()
		_, exists := m.packages[pkg]
		delete(m.packages, pkg)
		m.mu.Unlock()
		if !exists {
			return "Failure [DELETE_FAILED_INTERNAL_ERROR]\n", 1
		}
		m.EmitLogcat("I", "PackageManager", "Uninstalled package "+pkg)
		return "Success\n", 0
	}
	if strings.HasPrefix(cmd, "pm path ") {
		pkg := unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "pm path ")))
		m.mu.Lock()
		info, ok := m.packages[pkg]
		m.mu.Unlock()
		if !ok {
			return "", 1
		}
		return "package:" + info.APKPath + "\n", 0
	}
	if strings.HasPrefix(cmd, "monkey -p ") || strings.HasPrefix(cmd, "am force-stop ") || strings.HasPrefix(cmd, "pm clear ") {
		return "Success\n", 0
	}
	if strings.HasPrefix(cmd, "ps") {
		return strings.Join([]string{
			"PID USER %CPU RSS ARGS",
			"1 root 0.1 14200 /system/bin/init",
			"1042 system 2.4 312400 system_server",
			"2410 u0_a245 1.8 184200 com.myterm.demo",
		}, "\n") + "\n", 0
	}
	if cmd == "id" {
		if priv == "su" {
			return "uid=0(root) gid=0(root)\n", 0
		}
		return "uid=2000(shell) gid=2000(shell)\n", 0
	}
	if strings.HasPrefix(cmd, "echo ") {
		return unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "echo "))) + "\n", 0
	}
	return "mock-out: " + cmd + "\n", 0
}

func (m *MockDevice) canAccessFile(f *MockFile, priv, runAsPkg string) bool {
	if f == nil || !f.Protected {
		return true
	}
	if priv == "su" {
		return true
	}
	if priv == "run-as" && runAsPkg != "" && f.Owner == runAsPkg {
		return true
	}
	return false
}

func (m *MockDevice) evalStatDir(dirPath, priv, runAsPkg string) (string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dirF := m.files[dirPath]
	if dirF == nil {
		return "No such file or directory\n", 1
	}
	if !m.canAccessFile(dirF, priv, runAsPkg) {
		return "Permission denied\n", 13
	}
	var lines []string
	for p, f := range m.files {
		if p == dirPath {
			continue
		}
		if path.Dir(p) == dirPath {
			lines = append(lines, fmt.Sprintf("%x|%d|%d|%s|%s|%s",
				f.Mode, len(f.Data), f.ModTime.Unix(), f.Owner, f.Owner, path.Base(p)))
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n", 0
}

func (m *MockDevice) evalStatSingle(target, priv, runAsPkg string) (string, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[target]
	if f == nil {
		return "No such file or directory\n", 1
	}
	if !m.canAccessFile(f, priv, runAsPkg) {
		return "Permission denied\n", 13
	}
	return fmt.Sprintf("%x|%d|%d|%s|%s\n", f.Mode, len(f.Data), f.ModTime.Unix(), f.Owner, f.Owner), 0
}

func (m *MockDevice) recordInputCommand(cmd string) {
	fields := strings.Fields(cmd)
	if len(fields) < 3 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case fields[1] == "tap" && len(fields) >= 4:
		x, _ := strconv.Atoi(fields[2])
		y, _ := strconv.Atoi(fields[3])
		ev := MockTouchEvent{Kind: "tap", X0: x, Y0: y, X1: x, Y1: y, At: time.Now()}
		m.lastTouch = ev
		m.touchEvents = append(m.touchEvents, ev)
	case (fields[1] == "swipe" || (fields[1] == "touchscreen" && len(fields) >= 7 && fields[2] == "swipe")):
		off := 2
		if fields[1] == "touchscreen" {
			off = 3
		}
		if len(fields) >= off+4 {
			x0, _ := strconv.Atoi(fields[off])
			y0, _ := strconv.Atoi(fields[off+1])
			x1, _ := strconv.Atoi(fields[off+2])
			y1, _ := strconv.Atoi(fields[off+3])
			dur := 120
			if len(fields) >= off+5 {
				dur, _ = strconv.Atoi(fields[off+4])
			}
			ev := MockTouchEvent{Kind: "swipe", X0: x0, Y0: y0, X1: x1, Y1: y1, Dur: dur, At: time.Now()}
			m.lastTouch = ev
			m.touchEvents = append(m.touchEvents, ev)
		}
	case fields[1] == "keyevent" && len(fields) >= 3:
		kc, _ := strconv.Atoi(fields[2])
		m.keyEvents = append(m.keyEvents, kc)
	}
}

func unquoteSingle(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		inner := s[1 : len(s)-1]
		return strings.ReplaceAll(inner, `'\''`, `'`)
	}
	return s
}

func splitQuotedArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (ch == ' ' || ch == '\t') {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}
