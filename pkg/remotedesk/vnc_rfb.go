/**
 * @file vnc_rfb.go
 * @brief Zero-CGO RFC 6143 VNC (RFB 3.3/3.5/3.6/3.7/3.8+) graphical remote desktop client supporting None, VNC DES,
 *        VeNCrypt (TLS/X509 + None/VncAuth/Plain), and Tight security types, plus Raw, CopyRect, RRE, CoRRE,
 *        Hextile, Zlib, full ZRLE (Raw, Solid, Packed Palette 2..16, Plain RLE, Palette RLE 130..255),
 *        RichCursor, LastRect, DesktopSize encodings, and step-by-step protocol logging.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"image"
	"image/draw"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
)

const (
	rfbEncRaw         int32 = 0
	rfbEncCopyRect    int32 = 1
	rfbEncRRE         int32 = 2
	rfbEncCoRRE       int32 = 4
	rfbEncHextile     int32 = 5
	rfbEncZlib        int32 = 6
	rfbEncZRLE        int32 = 16
	rfbEncDesktopSize          int32 = -223
	rfbEncLastRect             int32 = -224
	rfbEncCursor               int32 = -239
	rfbEncQEMUExtendedKeyEvent int32 = -258

	rfbSecInvalid  uint8 = 0
	rfbSecNone     uint8 = 1
	rfbSecVNCAuth  uint8 = 2
	rfbSecTight    uint8 = 16
	rfbSecTLS      uint8 = 18
	rfbSecVeNCrypt uint8 = 19

	vencryptPlain     uint32 = 256
	vencryptTLSNone   uint32 = 257
	vencryptTLSVnc    uint32 = 258
	vencryptTLSPlain  uint32 = 259
	vencryptX509None  uint32 = 260
	vencryptX509Vnc   uint32 = 261
	vencryptX509Plain uint32 = 262
)

// VNCConfig configures a VNC (RFB) client connection.
type VNCConfig struct {
	SessionID  string
	URI        string
	Host       string
	Port       int
	User       string
	Password   string
	Shared     bool
	ViewOnly   bool
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	OnClipText func(string)
	OnLog      func(string)
}

// VNCSession implements DesktopSession over RFC 6143 RFB 3.3/3.7/3.8+.
type VNCSession struct {
	id       string
	uri      string
	conn     net.Conn
	viewOnly bool
	plog     *ProtoLogBuffer

	writeMu sync.Mutex
	fbMu    sync.RWMutex
	fb      *image.RGBA
	width   int
	height  int
	title   string
	seq     atomic.Uint64

	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	rxPkts  atomic.Uint64
	txPkts  atomic.Uint64
	started time.Time

	stateMu   sync.RWMutex
	state     protocol.SessionState
	lastErr   error
	listeners []func(protocol.SessionState, error)

	zrleReader *vncZlibStream
	zlibReader *vncZlibStream
	onClipText func(string)
	qemuExtKey atomic.Bool
	closeCh    chan struct{}
	closeOnce  sync.Once
}

// QEMUExtendedKeyActive reports whether the VNC server negotiated QEMU Extended Key Event (-258) raw scancode input.
func (s *VNCSession) QEMUExtendedKeyActive() bool {
	if s == nil {
		return false
	}
	return s.qemuExtKey.Load()
}

// XTScancodeToRFBKeycode converts an AT Set 1 scancode (0x01..0x7F, or 0xE000|code for extended 0xE0-prefixed keys)
// into the single-word RFB XT keycode defined by QEMU Extended Key Event (-258, section 7.4.12.1 of rfbproto).
func XTScancodeToRFBKeycode(sc uint16) uint32 {
	if sc == 0 {
		return 0
	}
	if (sc & 0xFF00) == 0xE000 {
		return uint32((sc & 0x7F) | 0x80)
	}
	if sc <= 0xFF {
		return uint32(sc)
	}
	return 0
}

var _ DesktopSession = (*VNCSession)(nil)

func normalizeVNCEndpoint(rawHost string, rawPort int) (string, int) {
	host, port := protocol.SplitInlineHostPort(rawHost, rawPort)
	if host == "" {
		host = "127.0.0.1"
	}
	if port <= 0 {
		port = 5900
	} else if port > 0 && port < 100 {
		port = 5900 + port
	}
	return host, port
}

func negotiateRFBMinor(verStr string) (int, error) {
	if strings.HasPrefix(verStr, "HTTP/") {
		return 0, fmt.Errorf("vnc received HTTP response %q instead of RFB handshake (check proxy or port)", strings.TrimSpace(verStr))
	}
	if !strings.HasPrefix(verStr, "RFB ") {
		return 0, fmt.Errorf("vnc invalid server banner %q", verStr)
	}
	var maj, minVer int
	if n, _ := fmt.Sscanf(verStr, "RFB %d.%d", &maj, &minVer); n == 2 {
		if maj < 3 {
			return 0, fmt.Errorf("vnc unsupported legacy RFB version %d.%d", maj, minVer)
		}
		if maj == 3 {
			switch {
			case minVer < 7:
				return 3, nil
			case minVer == 7:
				return 7, nil
			default:
				return 8, nil
			}
		}
		return 8, nil
	}
	return 8, nil
}

// DialVNC connects to a VNC server, negotiates RFB 3.3/3.7/3.8+ and security (None, VNC DES, VeNCrypt TLS/X509, Tight),
// configures 32-bit truecolor pixel format & encodings, and starts live framebuffer streaming.
func DialVNC(ctx context.Context, cfg VNCConfig) (*VNCSession, error) {
	host, port := normalizeVNCEndpoint(cfg.Host, cfg.Port)
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	logKey := cfg.URI
	if logKey == "" {
		logKey = "vnc://" + addr
	}
	plog := NewProtoLogBuffer(logKey, cfg.OnLog)
	plog.Logf("VNC: dialing TCP %s ...", addr)

	dialFn := cfg.Dial
	if dialFn == nil {
		var d net.Dialer
		dialFn = d.DialContext
	}
	conn, err := dialFn(ctx, "tcp", addr)
	if err != nil {
		plog.Logf("VNC ERROR: TCP dial %s failed: %v", addr, err)
		return nil, fmt.Errorf("vnc dial %s: %w", addr, err)
	}
	plog.Logf("VNC: TCP connected (%s -> %s)", conn.LocalAddr(), conn.RemoteAddr())

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	var verBuf [12]byte
	if _, err := io.ReadFull(conn, verBuf[:]); err != nil {
		_ = conn.Close()
		plog.Logf("VNC ERROR: reading 12-byte RFB version banner failed: %v", err)
		return nil, fmt.Errorf("vnc version read from %s: %w", addr, err)
	}
	srvBanner := strings.TrimSpace(string(verBuf[:]))
	minor, err := negotiateRFBMinor(string(verBuf[:]))
	if err != nil {
		_ = conn.Close()
		plog.Logf("VNC ERROR: %v", err)
		return nil, err
	}
	clientVer := fmt.Sprintf("RFB 003.%03d\n", minor)
	plog.Logf("VNC: server banner %q -> negotiated RFB 3.%d", srvBanner, minor)
	if _, err := conn.Write([]byte(clientVer)); err != nil {
		_ = conn.Close()
		plog.Logf("VNC ERROR: writing client version failed: %v", err)
		return nil, err
	}

	conn, err = performVNCSecurityHandshake(ctx, conn, host, minor, cfg.User, cfg.Password, plog)
	if err != nil {
		_ = conn.Close()
		plog.Logf("VNC ERROR: security handshake failed: %v", err)
		return nil, err
	}

	sharedByte := byte(1)
	if !cfg.Shared {
		sharedByte = 0
	}
	if _, err := conn.Write([]byte{sharedByte}); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var srvInit [24]byte
	if _, err := io.ReadFull(conn, srvInit[:]); err != nil {
		_ = conn.Close()
		plog.Logf("VNC ERROR: reading ServerInit failed: %v", err)
		return nil, fmt.Errorf("vnc ServerInit read: %w", err)
	}
	w := int(binary.BigEndian.Uint16(srvInit[0:2]))
	h := int(binary.BigEndian.Uint16(srvInit[2:4]))
	nameLen := binary.BigEndian.Uint32(srvInit[20:24])
	if w <= 0 || w > 16384 || h <= 0 || h > 16384 || nameLen > 65536 {
		_ = conn.Close()
		err := fmt.Errorf("vnc invalid desktop dimensions %dx%d (nameLen=%d)", w, h, nameLen)
		plog.Logf("VNC ERROR: %v", err)
		return nil, err
	}
	nameBytes := make([]byte, nameLen)
	if nameLen > 0 {
		if _, err := io.ReadFull(conn, nameBytes); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	_ = conn.SetDeadline(time.Time{})
	plog.Logf("VNC: ServerInit OK — desktop=%q resolution=%dx%d", string(nameBytes), w, h)

	sess := &VNCSession{
		id:         cfg.SessionID,
		uri:        cfg.URI,
		conn:       conn,
		viewOnly:   cfg.ViewOnly,
		plog:       plog,
		fb:         image.NewRGBA(image.Rect(0, 0, w, h)),
		width:      w,
		height:     h,
		title:      string(nameBytes),
		started:    time.Now(),
		state:      protocol.StateConnected,
		onClipText: cfg.OnClipText,
		closeCh:    make(chan struct{}),
	}

	var pfMsg [20]byte
	pfMsg[0] = 0
	pfMsg[4] = 32
	pfMsg[5] = 24
	pfMsg[6] = 0
	pfMsg[7] = 1
	binary.BigEndian.PutUint16(pfMsg[8:10], 255)
	binary.BigEndian.PutUint16(pfMsg[10:12], 255)
	binary.BigEndian.PutUint16(pfMsg[12:14], 255)
	pfMsg[14] = 16
	pfMsg[15] = 8
	pfMsg[16] = 0
	if err := sess.writeWire(pfMsg[:]); err != nil {
		_ = sess.Close()
		return nil, err
	}

	encs := []int32{
		rfbEncCopyRect,
		rfbEncZRLE,
		rfbEncHextile,
		rfbEncZlib,
		rfbEncCoRRE,
		rfbEncRRE,
		rfbEncRaw,
		rfbEncDesktopSize,
		rfbEncCursor,
		rfbEncLastRect,
		rfbEncQEMUExtendedKeyEvent,
	}
	encMsg := make([]byte, 4+4*len(encs))
	encMsg[0] = 2
	binary.BigEndian.PutUint16(encMsg[2:4], uint16(len(encs)))
	for i, e := range encs {
		binary.BigEndian.PutUint32(encMsg[4+i*4:8+i*4], uint32(e))
	}
	if err := sess.writeWire(encMsg); err != nil {
		_ = sess.Close()
		return nil, err
	}

	if err := sess.requestFramebufferUpdate(false); err != nil {
		_ = sess.Close()
		return nil, err
	}
	plog.Logf("VNC: sent SetPixelFormat(32bpp BGRX), SetEncodings(ZRLE/Hextile/Zlib/Raw), and initial FramebufferUpdateRequest")

	go sess.readLoop()
	return sess, nil
}

func performVNCSecurityHandshake(ctx context.Context, conn net.Conn, host string, minor int, user, password string, plog *ProtoLogBuffer) (net.Conn, error) {
	var chosenSec uint8
	if minor == 3 {
		var sec32 uint32
		if err := binary.Read(conn, binary.BigEndian, &sec32); err != nil {
			return conn, fmt.Errorf("vnc 3.3 security type read: %w", err)
		}
		if sec32 == 0 {
			return conn, fmt.Errorf("vnc server rejected connection: %s", readRFBReason(conn))
		}
		chosenSec = uint8(sec32)
		plog.Logf("VNC: RFB 3.3 server dictated security type %d", chosenSec)
	} else {
		var count [1]byte
		if _, err := io.ReadFull(conn, count[:]); err != nil {
			return conn, fmt.Errorf("vnc security count read: %w", err)
		}
		if count[0] == 0 {
			return conn, fmt.Errorf("vnc security failure: %s", readRFBReason(conn))
		}
		types := make([]byte, count[0])
		if _, err := io.ReadFull(conn, types); err != nil {
			return conn, err
		}
		chosenSec = chooseVNCSecurityType(types, password)
		plog.Logf("VNC: server offered security types %v -> selected %d", types, chosenSec)
		if chosenSec == rfbSecInvalid {
			return conn, fmt.Errorf("vnc server requires unsupported security types %v (supported: None=1, VNC-DES=2, Tight=16, TLS=18, VeNCrypt=19)", types)
		}
		if _, err := conn.Write([]byte{chosenSec}); err != nil {
			return conn, err
		}
	}

	checkSecurityResult := func() error {
		var secResult uint32
		if err := binary.Read(conn, binary.BigEndian, &secResult); err != nil {
			return fmt.Errorf("vnc security result: %w", err)
		}
		if secResult != 0 {
			reason := "authentication failed (check VNC password)"
			if minor >= 8 {
				if r := readRFBReason(conn); r != "" {
					reason = r
				}
			}
			return fmt.Errorf("vnc auth rejected: %s", reason)
		}
		plog.Logf("VNC: authentication accepted (SecurityResult=0)")
		return nil
	}

	runVNCChallenge := func() error {
		if password == "" {
			plog.Logf("VNC WARN: server requires VNC DES password, attempting with empty password")
		}
		var challenge [16]byte
		if _, err := io.ReadFull(conn, challenge[:]); err != nil {
			return fmt.Errorf("vnc auth challenge read: %w", err)
		}
		resp, err := VNCEncryptChallenge(challenge, password)
		if err != nil {
			return err
		}
		if _, err := conn.Write(resp[:]); err != nil {
			return err
		}
		return checkSecurityResult()
	}

	switch chosenSec {
	case rfbSecNone:
		if minor >= 8 {
			if err := checkSecurityResult(); err != nil {
				return conn, err
			}
		}
		return conn, nil

	case rfbSecVNCAuth:
		if err := runVNCChallenge(); err != nil {
			return conn, err
		}
		return conn, nil

	case rfbSecTLS:
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return conn, fmt.Errorf("vnc TLS handshake: %w", err)
		}
		plog.Logf("VNC: TLS tunnel established")
		return performVNCSecurityHandshake(ctx, tlsConn, host, minor, user, password, plog)

	case rfbSecVeNCrypt:
		var srvVer [2]byte
		if _, err := io.ReadFull(conn, srvVer[:]); err != nil {
			return conn, fmt.Errorf("vnc VeNCrypt version read: %w", err)
		}
		if _, err := conn.Write([]byte{0, 2}); err != nil {
			return conn, err
		}
		var verAck [1]byte
		if _, err := io.ReadFull(conn, verAck[:]); err != nil {
			return conn, err
		}
		if verAck[0] != 0 {
			return conn, fmt.Errorf("vnc VeNCrypt version rejected (code %d)", verAck[0])
		}
		var subCnt [1]byte
		if _, err := io.ReadFull(conn, subCnt[:]); err != nil || subCnt[0] == 0 {
			return conn, fmt.Errorf("vnc VeNCrypt empty subtype list")
		}
		subTypes := make([]uint32, int(subCnt[0]))
		for i := range subTypes {
			if err := binary.Read(conn, binary.BigEndian, &subTypes[i]); err != nil {
				return conn, err
			}
		}
		chosenSub := chooseVeNCryptSubType(subTypes, user, password)
		plog.Logf("VNC: VeNCrypt subtypes %v -> selected %d", subTypes, chosenSub)
		if chosenSub == 0 {
			return conn, fmt.Errorf("vnc VeNCrypt unsupported subtypes %v", subTypes)
		}
		var subBuf [4]byte
		binary.BigEndian.PutUint32(subBuf[:], chosenSub)
		if _, err := conn.Write(subBuf[:]); err != nil {
			return conn, err
		}
		var subAck [1]byte
		if _, err := io.ReadFull(conn, subAck[:]); err != nil {
			return conn, err
		}
		if subAck[0] == 0 {
			return conn, fmt.Errorf("vnc VeNCrypt subtype %d rejected by server", chosenSub)
		}
		if chosenSub >= vencryptTLSNone && chosenSub <= vencryptX509Plain {
			tlsConn := tls.Client(conn, &tls.Config{
				ServerName:         host,
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS12,
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return conn, fmt.Errorf("vnc VeNCrypt TLS handshake: %w", err)
			}
			plog.Logf("VNC: VeNCrypt X509/TLS handshake OK")
			conn = tlsConn
		}
		switch chosenSub {
		case uint32(rfbSecNone), vencryptTLSNone, vencryptX509None:
			if minor >= 8 {
				if err := checkSecurityResult(); err != nil {
					return conn, err
				}
			}
		case uint32(rfbSecVNCAuth), vencryptTLSVnc, vencryptX509Vnc:
			if err := runVNCChallenge(); err != nil {
				return conn, err
			}
		case vencryptPlain, vencryptTLSPlain, vencryptX509Plain:
			uBytes := []byte(user)
			pBytes := []byte(password)
			plainMsg := make([]byte, 8+len(uBytes)+len(pBytes))
			binary.BigEndian.PutUint32(plainMsg[0:4], uint32(len(uBytes)))
			binary.BigEndian.PutUint32(plainMsg[4:8], uint32(len(pBytes)))
			copy(plainMsg[8:], uBytes)
			copy(plainMsg[8+len(uBytes):], pBytes)
			if _, err := conn.Write(plainMsg); err != nil {
				return conn, err
			}
			if err := checkSecurityResult(); err != nil {
				return conn, err
			}
		}
		return conn, nil

	case rfbSecTight:
		var nTunnels uint32
		if err := binary.Read(conn, binary.BigEndian, &nTunnels); err != nil {
			return conn, err
		}
		if nTunnels > 0 {
			if nTunnels > 256 {
				return conn, fmt.Errorf("vnc tight invalid tunnel count %d", nTunnels)
			}
			discard := make([]byte, nTunnels*16)
			if _, err := io.ReadFull(conn, discard); err != nil {
				return conn, err
			}
			var noTun [4]byte
			if _, err := conn.Write(noTun[:]); err != nil {
				return conn, err
			}
		}
		var nAuth uint32
		if err := binary.Read(conn, binary.BigEndian, &nAuth); err != nil {
			return conn, err
		}
		if nAuth == 0 {
			return conn, nil
		}
		if nAuth > 256 {
			return conn, fmt.Errorf("vnc tight invalid auth count %d", nAuth)
		}
		var hasNone, hasVNC bool
		for i := uint32(0); i < nAuth; i++ {
			var capEntry [16]byte
			if _, err := io.ReadFull(conn, capEntry[:]); err != nil {
				return conn, err
			}
			code := binary.BigEndian.Uint32(capEntry[0:4])
			if code == 1 {
				hasNone = true
			} else if code == 2 {
				hasVNC = true
			}
		}
		var authCode uint32
		switch {
		case password != "" && hasVNC:
			authCode = 2
		case password == "" && hasNone:
			authCode = 1
		case hasVNC:
			authCode = 2
		case hasNone:
			authCode = 1
		default:
			return conn, fmt.Errorf("vnc tight no supported auth capability")
		}
		var acBuf [4]byte
		binary.BigEndian.PutUint32(acBuf[:], authCode)
		if _, err := conn.Write(acBuf[:]); err != nil {
			return conn, err
		}
		if authCode == 2 {
			if err := runVNCChallenge(); err != nil {
				return conn, err
			}
		} else if minor >= 8 {
			if err := checkSecurityResult(); err != nil {
				return conn, err
			}
		}
		return conn, nil

	default:
		return conn, fmt.Errorf("vnc unsupported security type %d", chosenSec)
	}
}

func chooseVNCSecurityType(types []byte, password string) uint8 {
	has := func(target uint8) bool {
		for _, t := range types {
			if t == target {
				return true
			}
		}
		return false
	}
	if password != "" {
		if has(rfbSecVNCAuth) {
			return rfbSecVNCAuth
		}
		if has(rfbSecVeNCrypt) {
			return rfbSecVeNCrypt
		}
		if has(rfbSecTight) {
			return rfbSecTight
		}
		if has(rfbSecNone) {
			return rfbSecNone
		}
	} else {
		if has(rfbSecNone) {
			return rfbSecNone
		}
		if has(rfbSecVeNCrypt) {
			return rfbSecVeNCrypt
		}
		if has(rfbSecTight) {
			return rfbSecTight
		}
		if has(rfbSecVNCAuth) {
			return rfbSecVNCAuth
		}
	}
	if has(rfbSecTLS) {
		return rfbSecTLS
	}
	return rfbSecInvalid
}

func chooseVeNCryptSubType(subTypes []uint32, user, password string) uint32 {
	has := func(target uint32) bool {
		for _, st := range subTypes {
			if st == target {
				return true
			}
		}
		return false
	}
	if password != "" {
		var order []uint32
		if user != "" {
			order = []uint32{vencryptX509Plain, vencryptX509Vnc, vencryptPlain, uint32(rfbSecVNCAuth), vencryptX509None, uint32(rfbSecNone), vencryptTLSPlain, vencryptTLSVnc}
		} else {
			order = []uint32{vencryptX509Vnc, uint32(rfbSecVNCAuth), vencryptX509Plain, vencryptPlain, vencryptX509None, uint32(rfbSecNone), vencryptTLSVnc}
		}
		for _, cand := range order {
			if has(cand) {
				return cand
			}
		}
	} else {
		for _, cand := range []uint32{vencryptX509None, uint32(rfbSecNone), vencryptX509Vnc, uint32(rfbSecVNCAuth), vencryptTLSNone} {
			if has(cand) {
				return cand
			}
		}
	}
	return 0
}

func readRFBReason(r io.Reader) string {
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil || n == 0 || n > 8192 {
		return ""
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return ""
	}
	return string(buf)
}

func (s *VNCSession) writeWire(b []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	n, err := s.conn.Write(b)
	if n > 0 {
		s.txBytes.Add(uint64(n))
		s.txPkts.Add(1)
	}
	return err
}

func (s *VNCSession) requestFramebufferUpdate(incremental bool) error {
	s.fbMu.RLock()
	w, h := s.width, s.height
	s.fbMu.RUnlock()
	var msg [10]byte
	msg[0] = 3
	if incremental {
		msg[1] = 1
	}
	binary.BigEndian.PutUint16(msg[6:8], uint16(w))
	binary.BigEndian.PutUint16(msg[8:10], uint16(h))
	return s.writeWire(msg[:])
}

func (s *VNCSession) readBytes(buf []byte) error {
	n, err := io.ReadFull(s.conn, buf)
	if n > 0 {
		s.rxBytes.Add(uint64(n))
	}
	return err
}

func (s *VNCSession) readLoop() {
	var loopErr error
	loggedFirstFrame := false
	defer func() {
		if loopErr != nil {
			s.plog.Logf("VNC DISCONNECTED with error: %v", loopErr)
		} else {
			s.plog.Logf("VNC connection closed (frames=%d rx=%dB)", s.seq.Load(), s.rxBytes.Load())
		}
		s.closeWithError(loopErr)
	}()
	var msgType [1]byte
	for {
		if err := s.readBytes(msgType[:]); err != nil {
			if err != io.EOF {
				loopErr = err
			}
			return
		}
		s.rxPkts.Add(1)
		switch msgType[0] {
		case 0: // FramebufferUpdate
			var hdr [3]byte
			if err := s.readBytes(hdr[:]); err != nil {
				loopErr = err
				return
			}
			numRects := int(binary.BigEndian.Uint16(hdr[1:3]))
			var firstEnc int32
			for i := 0; i < numRects; i++ {
				var rh [12]byte
				if err := s.readBytes(rh[:]); err != nil {
					loopErr = err
					return
				}
				rx := int(binary.BigEndian.Uint16(rh[0:2]))
				ry := int(binary.BigEndian.Uint16(rh[2:4]))
				rw := int(binary.BigEndian.Uint16(rh[4:6]))
				rhgt := int(binary.BigEndian.Uint16(rh[6:8]))
				enc := int32(binary.BigEndian.Uint32(rh[8:12]))
				if i == 0 {
					firstEnc = enc
				}
				if enc == rfbEncLastRect {
					break
				}
				if err := s.decodeRectangle(rx, ry, rw, rhgt, enc); err != nil {
					loopErr = err
					return
				}
			}
			newSeq := s.seq.Add(1)
			if !loggedFirstFrame {
				loggedFirstFrame = true
				s.plog.Logf("VNC: first FramebufferUpdate decoded OK (rects=%d encoding=%d seq=%d)", numRects, firstEnc, newSeq)
			}
			_ = s.requestFramebufferUpdate(true)

		case 1: // SetColourMapEntries
			var pad [5]byte
			if err := s.readBytes(pad[:]); err != nil {
				loopErr = err
				return
			}
			numCols := int(binary.BigEndian.Uint16(pad[3:5]))
			discard := make([]byte, numCols*6)
			if err := s.readBytes(discard); err != nil {
				loopErr = err
				return
			}

		case 2: // Bell

		case 3: // ServerCutText
			var hdr [7]byte
			if err := s.readBytes(hdr[:]); err != nil {
				loopErr = err
				return
			}
			textLen := int32(binary.BigEndian.Uint32(hdr[3:7]))
			if textLen < 0 {
				extLen64 := -int64(textLen)
				if extLen64 <= 0 || extLen64 > 8*1024*1024 {
					loopErr = fmt.Errorf("vnc extended clipboard too large: %d", extLen64)
					return
				}
				extPayload := make([]byte, int(extLen64))
				if err := s.readBytes(extPayload); err != nil {
					loopErr = err
					return
				}
				continue
			}
			if textLen > 8*1024*1024 {
				loopErr = fmt.Errorf("vnc cut text too large: %d", textLen)
				return
			}
			txt := make([]byte, textLen)
			if err := s.readBytes(txt); err != nil {
				loopErr = err
				return
			}
			if s.onClipText != nil {
				s.onClipText(string(txt))
			}

		default:
			loopErr = fmt.Errorf("vnc unexpected server message type %d", msgType[0])
			return
		}
	}
}

func (s *VNCSession) validateFramebufferRect(rw, rh int) error {
	if rw < 0 || rh < 0 {
		return fmt.Errorf("vnc negative rectangle dimensions %dx%d", rw, rh)
	}
	s.fbMu.RLock()
	fbW, fbH := s.width, s.height
	s.fbMu.RUnlock()
	if rw > fbW || rh > fbH || uint64(rw)*uint64(rh) > 16384*16384 {
		return fmt.Errorf("vnc rectangle %dx%d exceeds framebuffer %dx%d", rw, rh, fbW, fbH)
	}
	return nil
}

func (s *VNCSession) decodeRectangle(rx, ry, rw, rh int, enc int32) error {
	switch enc {
	case rfbEncQEMUExtendedKeyEvent:
		if s.qemuExtKey.CompareAndSwap(false, true) {
			s.plog.Logf("VNC: server enabled QEMU Extended Key Event (-258) raw scancode mode")
		}
		return nil

	case rfbEncDesktopSize:
		if rw > 0 && rw <= 16384 && rh > 0 && rh <= 16384 && uint64(rw)*uint64(rh) <= 8192*8192 {
			s.fbMu.Lock()
			next := image.NewRGBA(image.Rect(0, 0, rw, rh))
			draw.Draw(next, s.fb.Bounds(), s.fb, image.Point{}, draw.Src)
			s.fb = next
			s.width = rw
			s.height = rh
			s.fbMu.Unlock()
			s.plog.Logf("VNC: server resized desktop -> %dx%d", rw, rh)
		}
		return nil

	case rfbEncCursor:
		if rw <= 0 || rh <= 0 {
			return nil
		}
		const maxVNCCursorDim = 2048
		if rw > maxVNCCursorDim || rh > maxVNCCursorDim {
			return fmt.Errorf("vnc cursor rectangle %dx%d exceeds max %dx%d", rw, rh, maxVNCCursorDim, maxVNCCursorDim)
		}
		pixBytes := rw * rh * 4
		maskBytes := ((rw + 7) / 8) * rh
		discard := make([]byte, pixBytes+maskBytes)
		return s.readBytes(discard)

	case rfbEncRaw:
		if rw <= 0 || rh <= 0 {
			return nil
		}
		if err := s.validateFramebufferRect(rw, rh); err != nil {
			return err
		}
		raw := make([]byte, rw*rh*4)
		if err := s.readBytes(raw); err != nil {
			return err
		}
		s.blitBGRXLocked(rx, ry, rw, rh, raw)
		return nil

	case rfbEncCopyRect:
		var srcPt [4]byte
		if err := s.readBytes(srcPt[:]); err != nil {
			return err
		}
		if rw <= 0 || rh <= 0 {
			return nil
		}
		if err := s.validateFramebufferRect(rw, rh); err != nil {
			return err
		}
		sx := int(binary.BigEndian.Uint16(srcPt[0:2]))
		sy := int(binary.BigEndian.Uint16(srcPt[2:4]))
		s.fbMu.Lock()
		tmp := image.NewRGBA(image.Rect(0, 0, rw, rh))
		draw.Draw(tmp, tmp.Bounds(), s.fb, image.Pt(sx, sy), draw.Src)
		draw.Draw(s.fb, image.Rect(rx, ry, rx+rw, ry+rh), tmp, image.Point{}, draw.Src)
		s.fbMu.Unlock()
		return nil

	case rfbEncRRE:
		var hdr [8]byte
		if err := s.readBytes(hdr[:]); err != nil {
			return err
		}
		nSub := int(binary.BigEndian.Uint32(hdr[0:4]))
		if nSub < 0 || nSub > 4*1024*1024 {
			return fmt.Errorf("vnc rre invalid subrect count %d", nSub)
		}
		bgR, bgG, bgB := hdr[6], hdr[5], hdr[4]
		s.fillSolidLocked(rx, ry, rw, rh, bgR, bgG, bgB)
		for i := 0; i < nSub; i++ {
			var sub [12]byte
			if err := s.readBytes(sub[:]); err != nil {
				return err
			}
			sr, sg, sb := sub[2], sub[1], sub[0]
			sx := rx + int(binary.BigEndian.Uint16(sub[4:6]))
			sy := ry + int(binary.BigEndian.Uint16(sub[6:8]))
			sw := int(binary.BigEndian.Uint16(sub[8:10]))
			sh := int(binary.BigEndian.Uint16(sub[10:12]))
			s.fillSolidLocked(sx, sy, sw, sh, sr, sg, sb)
		}
		return nil

	case rfbEncCoRRE:
		var hdr [8]byte
		if err := s.readBytes(hdr[:]); err != nil {
			return err
		}
		nSub := int(binary.BigEndian.Uint32(hdr[0:4]))
		if nSub < 0 || nSub > 4*1024*1024 {
			return fmt.Errorf("vnc corre invalid subrect count %d", nSub)
		}
		bgR, bgG, bgB := hdr[6], hdr[5], hdr[4]
		s.fillSolidLocked(rx, ry, rw, rh, bgR, bgG, bgB)
		for i := 0; i < nSub; i++ {
			var sub [8]byte
			if err := s.readBytes(sub[:]); err != nil {
				return err
			}
			sr, sg, sb := sub[2], sub[1], sub[0]
			sx := rx + int(sub[4])
			sy := ry + int(sub[5])
			sw := int(sub[6])
			sh := int(sub[7])
			s.fillSolidLocked(sx, sy, sw, sh, sr, sg, sb)
		}
		return nil

	case rfbEncHextile:
		if rw <= 0 || rh <= 0 {
			return nil
		}
		if err := s.validateFramebufferRect(rw, rh); err != nil {
			return err
		}
		return s.decodeHextile(rx, ry, rw, rh)

	case rfbEncZlib:
		if err := s.validateFramebufferRect(rw, rh); err != nil {
			return err
		}
		var zlenBuf [4]byte
		if err := s.readBytes(zlenBuf[:]); err != nil {
			return err
		}
		zlen := binary.BigEndian.Uint32(zlenBuf[:])
		if zlen > 64*1024*1024 {
			return fmt.Errorf("vnc zlib chunk too large: %d", zlen)
		}
		zdata := make([]byte, zlen)
		if err := s.readBytes(zdata); err != nil {
			return err
		}
		if rw <= 0 || rh <= 0 {
			return nil
		}
		if s.zlibReader == nil {
			zr, err := newVNCZlibStream(zdata)
			if err != nil {
				return err
			}
			s.zlibReader = zr
		} else {
			s.zlibReader.Feed(zdata)
		}
		raw := make([]byte, rw*rh*4)
		if _, err := io.ReadFull(s.zlibReader, raw); err != nil {
			return err
		}
		s.blitBGRXLocked(rx, ry, rw, rh, raw)
		return nil

	case rfbEncZRLE:
		if err := s.validateFramebufferRect(rw, rh); err != nil {
			return err
		}
		var zlenBuf [4]byte
		if err := s.readBytes(zlenBuf[:]); err != nil {
			return err
		}
		zlen := binary.BigEndian.Uint32(zlenBuf[:])
		if zlen > 64*1024*1024 {
			return fmt.Errorf("vnc zrle chunk too large: %d", zlen)
		}
		zdata := make([]byte, zlen)
		if err := s.readBytes(zdata); err != nil {
			return err
		}
		if rw <= 0 || rh <= 0 {
			return nil
		}
		return s.decodeZRLEChunk(rx, ry, rw, rh, zdata)

	default:
		return fmt.Errorf("vnc unsupported encoding %d", enc)
	}
}

func (s *VNCSession) blitBGRXLocked(rx, ry, rw, rh int, raw []byte) {
	s.fbMu.Lock()
	defer s.fbMu.Unlock()
	for row := 0; row < rh; row++ {
		py := ry + row
		if py < 0 || py >= s.height {
			continue
		}
		srcRow := raw[row*rw*4 : (row+1)*rw*4]
		for col := 0; col < rw; col++ {
			px := rx + col
			if px < 0 || px >= s.width {
				continue
			}
			off := py*s.fb.Stride + px*4
			sOff := col * 4
			s.fb.Pix[off+0] = srcRow[sOff+2]
			s.fb.Pix[off+1] = srcRow[sOff+1]
			s.fb.Pix[off+2] = srcRow[sOff+0]
			s.fb.Pix[off+3] = 0xFF
		}
	}
}

func (s *VNCSession) decodeHextile(rx, ry, rw, rh int) error {
	var bgR, bgG, bgB byte
	var fgR, fgG, fgB byte
	var subenc [1]byte

	for ty := ry; ty < ry+rh; ty += 16 {
		th := min(16, ry+rh-ty)
		for tx := rx; tx < rx+rw; tx += 16 {
			tw := min(16, rx+rw-tx)
			if err := s.readBytes(subenc[:]); err != nil {
				return err
			}
			flags := subenc[0]
			if flags&0x01 != 0 {
				raw := make([]byte, tw*th*4)
				if err := s.readBytes(raw); err != nil {
					return err
				}
				s.blitBGRXLocked(tx, ty, tw, th, raw)
				continue
			}
			if flags&0x02 != 0 {
				var px [4]byte
				if err := s.readBytes(px[:]); err != nil {
					return err
				}
				bgR, bgG, bgB = px[2], px[1], px[0]
			}
			s.fillSolidLocked(tx, ty, tw, th, bgR, bgG, bgB)

			if flags&0x04 != 0 {
				var px [4]byte
				if err := s.readBytes(px[:]); err != nil {
					return err
				}
				fgR, fgG, fgB = px[2], px[1], px[0]
			}
			if flags&0x08 == 0 {
				continue
			}
			var nSubBuf [1]byte
			if err := s.readBytes(nSubBuf[:]); err != nil {
				return err
			}
			nSub := int(nSubBuf[0])
			coloured := (flags & 0x10) != 0
			for i := 0; i < nSub; i++ {
				sr, sg, sb := fgR, fgG, fgB
				if coloured {
					var px [4]byte
					if err := s.readBytes(px[:]); err != nil {
						return err
					}
					sr, sg, sb = px[2], px[1], px[0]
				}
				var geom [2]byte
				if err := s.readBytes(geom[:]); err != nil {
					return err
				}
				sx := tx + int(geom[0]>>4)
				sy := ty + int(geom[0]&0x0F)
				sw := int(geom[1]>>4) + 1
				sh := int(geom[1]&0x0F) + 1
				s.fillSolidLocked(sx, sy, sw, sh, sr, sg, sb)
			}
		}
	}
	return nil
}

type vncChunkFIFO struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
}

func (f *vncChunkFIFO) Feed(b []byte) {
	f.mu.Lock()
	f.buf.Write(b)
	f.mu.Unlock()
}

func (f *vncChunkFIFO) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.buf.Len() == 0 {
		if f.closed {
			return 0, io.EOF
		}
		return 0, io.ErrUnexpectedEOF
	}
	return f.buf.Read(p)
}

func (f *vncChunkFIFO) ReadByte() (byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.buf.Len() == 0 {
		if f.closed {
			return 0, io.EOF
		}
		return 0, io.ErrUnexpectedEOF
	}
	return f.buf.ReadByte()
}

func (f *vncChunkFIFO) Close() {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}

type vncZlibStream struct {
	fifo *vncChunkFIFO
	zr   io.ReadCloser
}

func newVNCZlibStream(initial []byte) (*vncZlibStream, error) {
	fifo := &vncChunkFIFO{}
	fifo.Feed(initial)
	zr, err := zlib.NewReader(fifo)
	if err != nil {
		return nil, err
	}
	return &vncZlibStream{fifo: fifo, zr: zr}, nil
}

func (z *vncZlibStream) Feed(b []byte) {
	z.fifo.Feed(b)
}

func (z *vncZlibStream) Read(p []byte) (int, error) {
	return z.zr.Read(p)
}

func (z *vncZlibStream) Close() error {
	z.fifo.Close()
	if z.zr != nil {
		return z.zr.Close()
	}
	return nil
}

func (s *VNCSession) decodeZRLEChunk(rx, ry, rw, rh int, zdata []byte) error {
	if s.zrleReader == nil {
		stream, err := newVNCZlibStream(zdata)
		if err != nil {
			return err
		}
		s.zrleReader = stream
	} else {
		s.zrleReader.Feed(zdata)
	}
	zr := s.zrleReader

	readCPIXEL := func() ([3]byte, error) {
		var cp [3]byte
		_, err := io.ReadFull(zr, cp[:])
		return [3]byte{cp[2], cp[1], cp[0]}, err
	}

	for ty := ry; ty < ry+rh; ty += 64 {
		th := min(64, ry+rh-ty)
		for tx := rx; tx < rx+rw; tx += 64 {
			tw := min(64, rx+rw-tx)
			var subenc [1]byte
			if _, err := io.ReadFull(zr, subenc[:]); err != nil {
				return err
			}
			se := subenc[0]
			switch {
			case se == 0:
				raw := make([]byte, tw*th*3)
				if _, err := io.ReadFull(zr, raw); err != nil {
					return err
				}
				s.fbMu.Lock()
				for r := 0; r < th; r++ {
					py := ty + r
					if py < 0 || py >= s.height {
						continue
					}
					for c := 0; c < tw; c++ {
						px := tx + c
						if px < 0 || px >= s.width {
							continue
						}
						off := py*s.fb.Stride + px*4
						si := (r*tw + c) * 3
						s.fb.Pix[off+0] = raw[si+2]
						s.fb.Pix[off+1] = raw[si+1]
						s.fb.Pix[off+2] = raw[si+0]
						s.fb.Pix[off+3] = 0xFF
					}
				}
				s.fbMu.Unlock()

			case se == 1:
				rgb, err := readCPIXEL()
				if err != nil {
					return err
				}
				s.fillSolidLocked(tx, ty, tw, th, rgb[0], rgb[1], rgb[2])

			case se >= 2 && se <= 16:
				palSize := int(se)
				var palette [16][3]byte
				for p := 0; p < palSize; p++ {
					rgb, err := readCPIXEL()
					if err != nil {
						return err
					}
					palette[p] = rgb
				}
				var bppBits int
				switch {
				case palSize == 2:
					bppBits = 1
				case palSize <= 4:
					bppBits = 2
				default:
					bppBits = 4
				}
				rowBytes := (tw*bppBits + 7) / 8
				packed := make([]byte, rowBytes*th)
				if _, err := io.ReadFull(zr, packed); err != nil {
					return err
				}
				mask := byte((1 << bppBits) - 1)
				s.fbMu.Lock()
				for r := 0; r < th; r++ {
					py := ty + r
					rowSlice := packed[r*rowBytes : (r+1)*rowBytes]
					if py < 0 || py >= s.height {
						continue
					}
					for c := 0; c < tw; c++ {
						px := tx + c
						if px < 0 || px >= s.width {
							continue
						}
						bitPos := c * bppBits
						byteIdx := bitPos / 8
						shift := 8 - bppBits - (bitPos % 8)
						pIdx := int((rowSlice[byteIdx] >> shift) & mask)
						if pIdx >= palSize {
							pIdx = 0
						}
						rgb := palette[pIdx]
						off := py*s.fb.Stride + px*4
						s.fb.Pix[off+0] = rgb[0]
						s.fb.Pix[off+1] = rgb[1]
						s.fb.Pix[off+2] = rgb[2]
						s.fb.Pix[off+3] = 0xFF
					}
				}
				s.fbMu.Unlock()

			case se == 128:
				total := tw * th
				idx := 0
				s.fbMu.Lock()
				for idx < total {
					rgb, err := readCPIXEL()
					if err != nil {
						s.fbMu.Unlock()
						return err
					}
					runLen := 1
					for {
						var lb [1]byte
						if _, err := io.ReadFull(zr, lb[:]); err != nil {
							s.fbMu.Unlock()
							return err
						}
						runLen += int(lb[0])
						if lb[0] != 255 {
							break
						}
					}
					for k := 0; k < runLen && idx < total; k++ {
						py := ty + idx/tw
						px := tx + idx%tw
						if px >= 0 && px < s.width && py >= 0 && py < s.height {
							off := py*s.fb.Stride + px*4
							s.fb.Pix[off+0] = rgb[0]
							s.fb.Pix[off+1] = rgb[1]
							s.fb.Pix[off+2] = rgb[2]
							s.fb.Pix[off+3] = 0xFF
						}
						idx++
					}
				}
				s.fbMu.Unlock()

			case se >= 130:
				palSize := int(se) - 128
				var palette [128][3]byte
				for p := 0; p < palSize; p++ {
					rgb, err := readCPIXEL()
					if err != nil {
						return err
					}
					palette[p] = rgb
				}
				total := tw * th
				idx := 0
				s.fbMu.Lock()
				for idx < total {
					var ib [1]byte
					if _, err := io.ReadFull(zr, ib[:]); err != nil {
						s.fbMu.Unlock()
						return err
					}
					pIdx := int(ib[0] & 0x7F)
					runLen := 1
					if ib[0]&0x80 != 0 {
						for {
							var lb [1]byte
							if _, err := io.ReadFull(zr, lb[:]); err != nil {
								s.fbMu.Unlock()
								return err
							}
							runLen += int(lb[0])
							if lb[0] != 255 {
								break
							}
						}
					}
					if pIdx >= palSize {
						pIdx = 0
					}
					rgb := palette[pIdx]
					for k := 0; k < runLen && idx < total; k++ {
						py := ty + idx/tw
						px := tx + idx%tw
						if px >= 0 && px < s.width && py >= 0 && py < s.height {
							off := py*s.fb.Stride + px*4
							s.fb.Pix[off+0] = rgb[0]
							s.fb.Pix[off+1] = rgb[1]
							s.fb.Pix[off+2] = rgb[2]
							s.fb.Pix[off+3] = 0xFF
						}
						idx++
					}
				}
				s.fbMu.Unlock()

			default:
				return fmt.Errorf("vnc unsupported zrle subencoding %d", se)
			}
		}
	}
	return nil
}

func (s *VNCSession) fillSolidLocked(rx, ry, rw, rh int, rCol, gCol, bCol byte) {
	s.fbMu.Lock()
	defer s.fbMu.Unlock()
	for row := 0; row < rh; row++ {
		py := ry + row
		if py < 0 || py >= s.height {
			continue
		}
		for col := 0; col < rw; col++ {
			px := rx + col
			if px < 0 || px >= s.width {
				continue
			}
			off := py*s.fb.Stride + px*4
			s.fb.Pix[off+0] = rCol
			s.fb.Pix[off+1] = gCol
			s.fb.Pix[off+2] = bCol
			s.fb.Pix[off+3] = 0xFF
		}
	}
}

func (s *VNCSession) ID() string              { return s.id }
func (s *VNCSession) Protocol() string        { return "vnc" }
func (s *VNCSession) URI() string             { return s.uri }
func (s *VNCSession) DesktopProtocol() string { return "VNC (RFB 3.8)" }
func (s *VNCSession) FrameSeq() uint64        { return s.seq.Load() }
func (s *VNCSession) ProtocolLogs() []string  { return s.plog.Lines() }

func (s *VNCSession) DesktopTitle() string {
	s.fbMu.RLock()
	defer s.fbMu.RUnlock()
	return s.title
}

func (s *VNCSession) Resolution() (int, int) {
	s.fbMu.RLock()
	defer s.fbMu.RUnlock()
	return s.width, s.height
}

func (s *VNCSession) SnapshotRGBA() *image.RGBA {
	s.fbMu.RLock()
	defer s.fbMu.RUnlock()
	cp := image.NewRGBA(s.fb.Bounds())
	copy(cp.Pix, s.fb.Pix)
	return cp
}

func (s *VNCSession) SendPointer(x, y int, buttonMask uint8) error {
	if s.viewOnly {
		return nil
	}
	s.fbMu.RLock()
	w, h := s.width, s.height
	s.fbMu.RUnlock()
	x = max(0, min(max(0, w-1), x))
	y = max(0, min(max(0, h-1), y))
	var msg [6]byte
	msg[0] = 5
	msg[1] = buttonMask
	binary.BigEndian.PutUint16(msg[2:4], uint16(x))
	binary.BigEndian.PutUint16(msg[4:6], uint16(y))
	return s.writeWire(msg[:])
}

func (s *VNCSession) SendKey(keysym uint32, scancode uint16, down bool) error {
	if s.viewOnly {
		return nil
	}
	rfbKeycode := XTScancodeToRFBKeycode(scancode)
	if s.qemuExtKey.Load() && rfbKeycode != 0 {
		var msg [12]byte
		msg[0] = 255 // QEMU Client Message
		msg[1] = 0   // Submessage 0: QEMU Extended Key Event
		if down {
			binary.BigEndian.PutUint16(msg[2:4], 1)
		}
		binary.BigEndian.PutUint32(msg[4:8], keysym)
		binary.BigEndian.PutUint32(msg[8:12], rfbKeycode)
		return s.writeWire(msg[:])
	}
	if keysym == 0 {
		return nil
	}
	var msg [8]byte
	msg[0] = 4
	if down {
		msg[1] = 1
	}
	binary.BigEndian.PutUint32(msg[4:8], keysym)
	return s.writeWire(msg[:])
}

func (s *VNCSession) SendClipboard(text string) error {
	if s.viewOnly {
		return nil
	}
	raw := []byte(text)
	msg := make([]byte, 8+len(raw))
	msg[0] = 6
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(raw)))
	copy(msg[8:], raw)
	return s.writeWire(msg)
}

func (s *VNCSession) SendSpecialCombo(combo string) error {
	if s.viewOnly {
		return nil
	}
	type comboKey struct {
		sym uint32
		sc  uint16
	}
	var seq []comboKey
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(combo)), "+", "-") {
	case "ctrl-alt-del", "ctrl-alt-delete":
		seq = []comboKey{{KeysymControlL, 0x1D}, {KeysymAltL, 0x38}, {KeysymDelete, 0xE053}}
	case "ctrl-shift-esc", "ctrl-shift-escape":
		seq = []comboKey{{KeysymControlL, 0x1D}, {KeysymShiftL, 0x2A}, {KeysymEscape, 0x01}}
	case "alt-tab":
		seq = []comboKey{{KeysymAltL, 0x38}, {KeysymTab, 0x0F}}
	case "alt-f4":
		seq = []comboKey{{KeysymAltL, 0x38}, {KeysymF4, 0x3E}}
	case "win", "super", "meta":
		seq = []comboKey{{KeysymSuperL, 0xE05B}}
	default:
		return nil
	}
	for _, k := range seq {
		if err := s.SendKey(k.sym, k.sc, true); err != nil {
			return err
		}
	}
	for i := len(seq) - 1; i >= 0; i-- {
		_ = s.SendKey(seq[i].sym, seq[i].sc, false)
	}
	return nil
}

func (s *VNCSession) State() protocol.SessionState {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.state
}

func (s *VNCSession) Stats() protocol.SessionStats {
	return protocol.SessionStats{
		RXBytes:   s.rxBytes.Load(),
		TXBytes:   s.txBytes.Load(),
		RXFrames:  s.rxPkts.Load(),
		TXFrames:  s.txPkts.Load(),
		StartedAt: s.started,
	}
}

func (s *VNCSession) OnStateChange(fn func(protocol.SessionState, error)) func() {
	s.stateMu.Lock()
	s.listeners = append(s.listeners, fn)
	curState := s.state
	curErr := s.lastErr
	s.stateMu.Unlock()
	if curState == protocol.StateClosed {
		fn(protocol.StateClosed, curErr)
	}
	return func() {}
}

func (s *VNCSession) Tap(func(protocol.Frame)) func() { return func() {} }

func (s *VNCSession) closeWithError(closeErr error) {
	s.closeOnce.Do(func() {
		close(s.closeCh)
		_ = s.conn.Close()
		if s.zrleReader != nil {
			_ = s.zrleReader.Close()
		}
		if s.zlibReader != nil {
			_ = s.zlibReader.Close()
		}
		s.stateMu.Lock()
		s.state = protocol.StateClosed
		s.lastErr = closeErr
		ls := append([]func(protocol.SessionState, error){}, s.listeners...)
		s.stateMu.Unlock()
		for _, fn := range ls {
			fn(protocol.StateClosed, closeErr)
		}
	})
}

func (s *VNCSession) Close() error {
	s.closeWithError(nil)
	return nil
}
