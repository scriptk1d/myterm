/**
 * @file vnc_server.go
 * @brief Embedded zero-CGO RFC 6143 VNC (RFB 3.8) graphical sharing server with optional DES password auth
 *        and interactive live graphical workbench desktop preview canvas.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"image"
	"image/color"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// VNCServerEvent logs remote pointer, key, or clipboard actions sent by connected VNC viewers.
type VNCServerEvent struct {
	Kind       string // "pointer", "key", "cut_text"
	X, Y       int
	ButtonMask uint8
	Keysym     uint32
	Down       bool
	Text       string
}

// VNCServerConfig configures myterm's built-in VNC Graphical Sharing Server.
type VNCServerConfig struct {
	BindAddr    string
	DesktopName string
	Password    string
	ReadOnly    bool
	FrameSource func() *image.RGBA
	OnEvent     func(VNCServerEvent)
}

// EmbeddedVNCServer serves an RFB 3.8 graphical desktop stream over TCP so external VNC viewers
// (or myterm's own `vnc://` tabs) can view or interact with the hosted screen.
type EmbeddedVNCServer struct {
	mu          sync.RWMutex
	ln          net.Listener
	cfg         VNCServerConfig
	bindAddr    string
	startedAt   time.Time
	running     atomic.Bool
	clients     map[net.Conn]struct{}
	clientCount atomic.Int32
	txBytes     atomic.Uint64

	// Interactive state for the built-in live VNC graphical preview desktop
	inputMu     sync.Mutex
	cursorX     int
	cursorY     int
	buttonMask  uint8
	clickCount  uint64
	typedBuffer string
	clipBuffer  string
	frameCount  atomic.Uint64
}

// NewEmbeddedVNCServer constructs a new stoppable VNC RFB 3.8 service.
func NewEmbeddedVNCServer() *EmbeddedVNCServer {
	return &EmbeddedVNCServer{
		clients: make(map[net.Conn]struct{}),
		cursorX: 480,
		cursorY: 270,
	}
}

// Start launches the RFB 3.8 TCP listener and returns the bound `ip:port` address.
func (s *EmbeddedVNCServer) Start(cfg VNCServerConfig) (string, error) {
	s.Stop()
	addr := cfg.BindAddr
	if addr == "" {
		addr = "127.0.0.1:5900"
	}
	if cfg.DesktopName == "" {
		cfg.DesktopName = "myterm Graphical VNC Service"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	boundAddr := ln.Addr().String()
	if cfg.FrameSource == nil {
		deskName := cfg.DesktopName
		cfg.FrameSource = func() *image.RGBA {
			return s.renderInteractiveLiveDesktop(s.Addr(), deskName, s.IsReadOnly())
		}
	}

	s.mu.Lock()
	s.ln = ln
	s.cfg = cfg
	s.bindAddr = boundAddr
	s.startedAt = time.Now()
	s.clients = make(map[net.Conn]struct{})
	s.running.Store(true)
	s.mu.Unlock()

	go s.acceptLoop(ln)
	return boundAddr, nil
}

// Stop disconnects all VNC viewers and closes the RFB listener.
func (s *EmbeddedVNCServer) Stop() {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.running.Store(false)
	conns := make([]net.Conn, 0, len(s.clients))
	for c := range s.clients {
		conns = append(conns, c)
	}
	s.clients = make(map[net.Conn]struct{})
	s.clientCount.Store(0)
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *EmbeddedVNCServer) Running() bool    { return s.running.Load() }
func (s *EmbeddedVNCServer) ClientCount() int { return int(s.clientCount.Load()) }
func (s *EmbeddedVNCServer) BytesTX() uint64  { return s.txBytes.Load() }
func (s *EmbeddedVNCServer) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bindAddr
}

// SetPassword hot-updates the VNC RFB 3.8 authentication password for subsequent client connections.
func (s *EmbeddedVNCServer) SetPassword(password string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cfg.Password = password
	s.mu.Unlock()
}

// Password returns the active VNC authentication password.
func (s *EmbeddedVNCServer) Password() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	pw := s.cfg.Password
	s.mu.RUnlock()
	return pw
}

// SetReadOnly hot-toggles Read-Only vs Read-Write input mode across both active and future VNC viewer sessions.
func (s *EmbeddedVNCServer) SetReadOnly(readOnly bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cfg.ReadOnly = readOnly
	s.mu.Unlock()
}

// IsReadOnly reports whether the embedded VNC server currently blocks remote pointer/keyboard/clipboard injection.
func (s *EmbeddedVNCServer) IsReadOnly() bool {
	if s == nil {
		return true
	}
	s.mu.RLock()
	ro := s.cfg.ReadOnly
	s.mu.RUnlock()
	return ro
}

// Rebind hot-rebinds the running VNC RFB 3.8 TCP listener to `bindAddr` while preserving live Password and ReadOnly settings.
func (s *EmbeddedVNCServer) Rebind(bindAddr string) (string, error) {
	if s == nil {
		return "", fmt.Errorf("nil vnc server")
	}
	addr := bindAddr
	if addr == "" {
		addr = "127.0.0.1:5900"
	}
	s.mu.Lock()
	if !s.running.Load() {
		s.cfg.BindAddr = addr
		s.mu.Unlock()
		return "", fmt.Errorf("vnc server is not running")
	}
	if addr == s.bindAddr && s.ln != nil {
		s.mu.Unlock()
		return s.bindAddr, nil
	}
	prevAddr := s.bindAddr
	oldLn := s.ln
	s.ln = nil
	s.mu.Unlock()

	if oldLn != nil {
		_ = oldLn.Close()
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		if prevAddr != "" {
			if rLn, rErr := net.Listen("tcp", prevAddr); rErr == nil {
				s.mu.Lock()
				if s.running.Load() {
					s.ln = rLn
					s.bindAddr = rLn.Addr().String()
					s.mu.Unlock()
					go s.acceptLoop(rLn)
				} else {
					s.mu.Unlock()
					_ = rLn.Close()
				}
			}
		}
		return "", err
	}
	boundAddr := ln.Addr().String()
	s.mu.Lock()
	if !s.running.Load() {
		s.mu.Unlock()
		_ = ln.Close()
		return "", fmt.Errorf("vnc server stopped during rebind")
	}
	s.ln = ln
	s.bindAddr = boundAddr
	s.cfg.BindAddr = boundAddr
	s.mu.Unlock()

	go s.acceptLoop(ln)
	return boundAddr, nil
}

func (s *EmbeddedVNCServer) recordInteractiveEvent(ev VNCServerEvent) {
	s.inputMu.Lock()
	defer s.inputMu.Unlock()
	switch ev.Kind {
	case "pointer":
		s.cursorX = ev.X
		s.cursorY = ev.Y
		if ev.ButtonMask != 0 && s.buttonMask == 0 {
			s.clickCount++
		}
		s.buttonMask = ev.ButtonMask
	case "key":
		if ev.Down {
			switch {
			case ev.Keysym == KeysymBackSpace:
				if len(s.typedBuffer) > 0 {
					s.typedBuffer = s.typedBuffer[:len(s.typedBuffer)-1]
				}
			case ev.Keysym == KeysymReturn:
				s.typedBuffer = ""
			case ev.Keysym >= 32 && ev.Keysym <= 126:
				s.typedBuffer += string(rune(ev.Keysym))
				if len(s.typedBuffer) > 38 {
					s.typedBuffer = s.typedBuffer[len(s.typedBuffer)-38:]
				}
			}
		}
	case "cut_text":
		s.clipBuffer = ev.Text
		if len(s.clipBuffer) > 38 {
			s.clipBuffer = s.clipBuffer[:38]
		}
	}
}

// renderInteractiveLiveDesktop renders a vivid 960x540 live graphical VNC desktop with real-time digital clock,
// host OS/telemetry cards, SMPTE color calibration bars, keyboard input echo, and a live interactive cursor crosshair.
func (s *EmbeddedVNCServer) renderInteractiveLiveDesktop(boundAddr, deskName string, readOnly bool) *image.RGBA {
	const w, h = 960, 540
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	seq := s.frameCount.Add(1)

	// Rich gradient desktop wallpaper
	for y := 0; y < h; y++ {
		r := uint8(16 + (y*18)/h)
		g := uint8(24 + (y*32)/h)
		b := uint8(46 + (y*48)/h)
		fillRectRGBA(img, 0, y, w, 1, color.RGBA{R: r, G: g, B: b, A: 255})
	}

	// Top Desktop System Bar (34px)
	fillRectRGBA(img, 0, 0, w, 34, color.RGBA{R: 15, G: 23, B: 42, A: 255})
	fillRectRGBA(img, 0, 34, w, 2, color.RGBA{R: 56, G: 189, B: 248, A: 255})

	nowStr := time.Now().Format("2006-01-02 15:04:05.0")
	drawBitmapText5x7(img, 16, 10, 2, "MYTERM VNC SERVER LIVE DESKTOP", color.RGBA{R: 56, G: 189, B: 248, A: 255})
	drawBitmapText5x7(img, w-270, 10, 2, nowStr, color.RGBA{R: 226, G: 232, B: 240, A: 255})

	// Main Application Window Card
	winX, winY, winW, winH := 64, 64, 832, 412
	fillRectRGBA(img, winX+6, winY+6, winW, winH, color.RGBA{R: 8, G: 12, B: 22, A: 255}) // drop shadow
	fillRectRGBA(img, winX, winY, winW, winH, color.RGBA{R: 30, G: 41, B: 59, A: 255})
	fillRectRGBA(img, winX, winY, winW, 34, color.RGBA{R: 51, G: 65, B: 85, A: 255})
	// Window traffic light dots
	fillRectRGBA(img, winX+14, winY+11, 12, 12, color.RGBA{R: 239, G: 68, B: 68, A: 255})
	fillRectRGBA(img, winX+32, winY+11, 12, 12, color.RGBA{R: 245, G: 158, B: 11, A: 255})
	fillRectRGBA(img, winX+50, winY+11, 12, 12, color.RGBA{R: 16, G: 185, B: 129, A: 255})
	drawBitmapText5x7(img, winX+78, winY+10, 2, "RFB 3.8 GRAPHICAL STREAMING WORKBENCH", color.RGBA{R: 248, G: 250, B: 252, A: 255})

	hostName, _ := os.Hostname()
	if hostName == "" {
		hostName = "LOCALHOST"
	} else if len(hostName) > 10 {
		hostName = hostName[:10]
	}
	s.inputMu.Lock()
	cx, cy, btn, clicks, typed, clip := s.cursorX, s.cursorY, s.buttonMask, s.clickCount, s.typedBuffer, s.clipBuffer
	s.inputMu.Unlock()

	modeStr := "RW"
	if readOnly {
		modeStr = "RO"
	}
	txKB := s.txBytes.Load() / 1024
	viewers := s.ClientCount()

	// Left Telemetry Card
	fillRectRGBA(img, winX+20, winY+52, 386, 170, color.RGBA{R: 15, G: 23, B: 42, A: 255})
	drawBitmapText5x7(img, winX+34, winY+66, 2, "ENDPOINT : "+boundAddr, color.RGBA{R: 16, G: 185, B: 129, A: 255})
	drawBitmapText5x7(img, winX+34, winY+94, 2, fmt.Sprintf("HOST OS  : %s (%s)", hostName, runtime.GOOS), color.RGBA{R: 203, G: 213, B: 225, A: 255})
	drawBitmapText5x7(img, winX+34, winY+122, 2, fmt.Sprintf("VIEWERS  : %d ONLINE [%s]", viewers, modeStr), color.RGBA{R: 56, G: 189, B: 248, A: 255})
	drawBitmapText5x7(img, winX+34, winY+150, 2, fmt.Sprintf("STREAM   : #%d (%d KB TX)", seq, txKB), color.RGBA{R: 250, G: 204, B: 21, A: 255})
	_ = deskName

	// Right Interactive Input Echo Card
	fillRectRGBA(img, winX+426, winY+52, 386, 170, color.RGBA{R: 15, G: 23, B: 42, A: 255})
	drawBitmapText5x7(img, winX+440, winY+66, 2, fmt.Sprintf("POINTER  : X=%d Y=%d BTN=%d", cx, cy, btn), color.RGBA{R: 167, G: 139, B: 250, A: 255})
	drawBitmapText5x7(img, winX+440, winY+94, 2, fmt.Sprintf("CLICKS   : %d EVENTS", clicks), color.RGBA{R: 244, G: 114, B: 182, A: 255})
	dispTyped := typed
	if dispTyped == "" {
		dispTyped = "(CLICK CANVAS & TYPE TO TEST)"
	}
	drawBitmapText5x7(img, winX+440, winY+124, 1, "KEYBOARD INPUT ECHO:", color.RGBA{R: 148, G: 163, B: 184, A: 255})
	drawBitmapText5x7(img, winX+440, winY+142, 2, dispTyped, color.RGBA{R: 74, G: 222, B: 128, A: 255})
	if clip != "" {
		drawBitmapText5x7(img, winX+440, winY+176, 1, "CLIPBOARD: "+clip, color.RGBA{R: 56, G: 189, B: 248, A: 255})
	}

	// Bottom Animated Pulse Bar + RGB Color Calibration Swatches
	fillRectRGBA(img, winX+20, winY+240, 792, 150, color.RGBA{R: 15, G: 23, B: 42, A: 255})
	drawBitmapText5x7(img, winX+34, winY+254, 2, "TRUECOLOR 32BPP CALIBRATION & LIVE HEARTBEAT", color.RGBA{R: 226, G: 232, B: 240, A: 255})
	swatches := []color.RGBA{
		{239, 68, 68, 255},
		{249, 115, 22, 255},
		{234, 179, 8, 255},
		{34, 197, 94, 255},
		{6, 182, 212, 255},
		{59, 130, 246, 255},
		{168, 85, 247, 255},
		{236, 72, 153, 255},
	}
	for i, sc := range swatches {
		fillRectRGBA(img, winX+34+i*96, winY+286, 84, 44, sc)
	}
	// Animated live scan sweep bar so continuous VNC streaming is immediately visible!
	sweepX := int((seq * 18) % 740)
	fillRectRGBA(img, winX+34, winY+348, 760, 16, color.RGBA{R: 30, G: 41, B: 59, A: 255})
	fillRectRGBA(img, winX+34+sweepX, winY+348, 54, 16, color.RGBA{R: 56, G: 189, B: 248, A: 255})

	// Draw live remote pointer crosshair + click highlight ring at (cx, cy)
	cx = max(4, min(w-5, cx))
	cy = max(4, min(h-5, cy))
	curCol := color.RGBA{R: 250, G: 204, B: 21, A: 255}
	if btn != 0 {
		curCol = color.RGBA{R: 239, G: 68, B: 68, A: 255}
		fillRectRGBA(img, cx-14, cy-14, 29, 29, color.RGBA{R: 239, G: 68, B: 68, A: 180})
	}
	fillRectRGBA(img, cx-10, cy-1, 21, 3, curCol)
	fillRectRGBA(img, cx-1, cy-10, 3, 21, curCol)

	return img
}

func (s *EmbeddedVNCServer) acceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if !s.running.Load() {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.clients[c] = struct{}{}
		s.clientCount.Add(1)
		cfg := s.cfg
		s.mu.Unlock()

		go s.serveClient(c, cfg)
	}
}

func quickFrameDigest(pix []byte) uint64 {
	h := fnv.New64a()
	step := max(4, len(pix)/512)
	for i := 0; i+4 <= len(pix); i += step {
		_, _ = h.Write(pix[i : i+4])
	}
	return h.Sum64()
}

func (s *EmbeddedVNCServer) serveClient(conn net.Conn, cfg VNCServerConfig) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		if _, ok := s.clients[conn]; ok {
			delete(s.clients, conn)
			s.clientCount.Add(-1)
		}
		s.mu.Unlock()
	}()

	writeAll := func(b []byte) error {
		n, err := conn.Write(b)
		if n > 0 {
			s.txBytes.Add(uint64(n))
		}
		return err
	}

	// 1. Version Banner
	if err := writeAll([]byte("RFB 003.008\n")); err != nil {
		return
	}
	var cliVer [12]byte
	if _, err := io.ReadFull(conn, cliVer[:]); err != nil {
		return
	}

	// 2. Security Types
	livePassword := s.Password()
	if livePassword == "" {
		if err := writeAll([]byte{1, 1}); err != nil {
			return
		}
		var picked [1]byte
		if _, err := io.ReadFull(conn, picked[:]); err != nil || picked[0] != 1 {
			return
		}
		if err := writeAll([]byte{0, 0, 0, 0}); err != nil {
			return
		}
	} else {
		if err := writeAll([]byte{1, 2}); err != nil {
			return
		}
		var picked [1]byte
		if _, err := io.ReadFull(conn, picked[:]); err != nil || picked[0] != 2 {
			return
		}
		var challenge [16]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			return
		}
		if err := writeAll(challenge[:]); err != nil {
			return
		}
		var gotResp [16]byte
		if _, err := io.ReadFull(conn, gotResp[:]); err != nil {
			return
		}
		wantResp, err := VNCEncryptChallenge(challenge, livePassword)
		if err != nil || subtle.ConstantTimeCompare(gotResp[:], wantResp[:]) != 1 {
			reason := []byte("invalid VNC password")
			failMsg := make([]byte, 8+len(reason))
			binary.BigEndian.PutUint32(failMsg[0:4], 1)
			binary.BigEndian.PutUint32(failMsg[4:8], uint32(len(reason)))
			copy(failMsg[8:], reason)
			_ = writeAll(failMsg)
			return
		}
		if err := writeAll([]byte{0, 0, 0, 0}); err != nil {
			return
		}
	}

	// 3. ClientInit & ServerInit
	var clientInit [1]byte
	if _, err := io.ReadFull(conn, clientInit[:]); err != nil {
		return
	}
	img := cfg.FrameSource()
	if img == nil {
		img = DefaultWorkbenchBannerFrame()
	}
	w, h := img.Bounds().Dx(), img.Bounds().Dy()
	nameBytes := []byte(cfg.DesktopName)
	srvInit := make([]byte, 24+len(nameBytes))
	binary.BigEndian.PutUint16(srvInit[0:2], uint16(w))
	binary.BigEndian.PutUint16(srvInit[2:4], uint16(h))
	srvInit[4] = 32 // bpp
	srvInit[5] = 24 // depth
	srvInit[6] = 0  // little-endian
	srvInit[7] = 1  // true-color
	binary.BigEndian.PutUint16(srvInit[8:10], 255)
	binary.BigEndian.PutUint16(srvInit[10:12], 255)
	binary.BigEndian.PutUint16(srvInit[12:14], 255)
	srvInit[14] = 16 // R shift
	srvInit[15] = 8  // G shift
	srvInit[16] = 0  // B shift
	binary.BigEndian.PutUint32(srvInit[20:24], uint32(len(nameBytes)))
	copy(srvInit[24:], nameBytes)
	if err := writeAll(srvInit); err != nil {
		return
	}

	var writeMu sync.Mutex
	var firstSent bool
	var lastDigest uint64

	sendFrameUpdate := func(incremental bool) error {
		if incremental && firstSent {
			// Smooth ~20fps frame pacing on continuous incremental requests
			time.Sleep(50 * time.Millisecond)
		}
		curImg := cfg.FrameSource()
		if curImg == nil {
			return nil
		}
		cw, ch := curImg.Bounds().Dx(), curImg.Bounds().Dy()
		dig := quickFrameDigest(curImg.Pix)
		if incremental && firstSent && dig == lastDigest {
			time.Sleep(40 * time.Millisecond)
			curImg = cfg.FrameSource()
			if curImg == nil {
				return nil
			}
			cw, ch = curImg.Bounds().Dx(), curImg.Bounds().Dy()
			dig = quickFrameDigest(curImg.Pix)
		}
		lastDigest = dig
		firstSent = true

		payload := make([]byte, 4+12+cw*ch*4)
		payload[0] = 0 // FramebufferUpdate
		binary.BigEndian.PutUint16(payload[2:4], 1)
		binary.BigEndian.PutUint16(payload[4:6], 0)
		binary.BigEndian.PutUint16(payload[6:8], 0)
		binary.BigEndian.PutUint16(payload[8:10], uint16(cw))
		binary.BigEndian.PutUint16(payload[10:12], uint16(ch))
		binary.BigEndian.PutUint32(payload[12:16], uint32(rfbEncRaw))

		dst := payload[16:]
		for y := 0; y < ch; y++ {
			srcRow := curImg.Pix[y*curImg.Stride:]
			dstRow := dst[y*cw*4:]
			for x := 0; x < cw; x++ {
				si := x * 4
				dstRow[si+0] = srcRow[si+2] // B
				dstRow[si+1] = srcRow[si+1] // G
				dstRow[si+2] = srcRow[si+0] // R
				dstRow[si+3] = 0xFF
			}
		}
		writeMu.Lock()
		err := writeAll(payload)
		writeMu.Unlock()
		return err
	}

	// 4. Client Message Loop
	var mtype [1]byte
	for {
		if _, err := io.ReadFull(conn, mtype[:]); err != nil {
			return
		}
		switch mtype[0] {
		case 0: // SetPixelFormat (19 bytes remaining)
			var pf [19]byte
			if _, err := io.ReadFull(conn, pf[:]); err != nil {
				return
			}
		case 2: // SetEncodings
			var hdr [3]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			nEnc := int(binary.BigEndian.Uint16(hdr[1:3]))
			buf := make([]byte, nEnc*4)
			if _, err := io.ReadFull(conn, buf); err != nil {
				return
			}
		case 3: // FramebufferUpdateRequest
			var req [9]byte
			if _, err := io.ReadFull(conn, req[:]); err != nil {
				return
			}
			inc := req[0] != 0
			if err := sendFrameUpdate(inc); err != nil {
				return
			}
		case 4: // KeyEvent
			var kev [7]byte
			if _, err := io.ReadFull(conn, kev[:]); err != nil {
				return
			}
			if !s.IsReadOnly() {
				ev := VNCServerEvent{
					Kind:   "key",
					Down:   kev[0] != 0,
					Keysym: binary.BigEndian.Uint32(kev[3:7]),
				}
				s.recordInteractiveEvent(ev)
				if cfg.OnEvent != nil {
					cfg.OnEvent(ev)
				}
			}
		case 5: // PointerEvent
			var pev [5]byte
			if _, err := io.ReadFull(conn, pev[:]); err != nil {
				return
			}
			if !s.IsReadOnly() {
				ev := VNCServerEvent{
					Kind:       "pointer",
					ButtonMask: pev[0],
					X:          int(binary.BigEndian.Uint16(pev[1:3])),
					Y:          int(binary.BigEndian.Uint16(pev[3:5])),
				}
				s.recordInteractiveEvent(ev)
				if cfg.OnEvent != nil {
					cfg.OnEvent(ev)
				}
			}
		case 6: // ClientCutText
			var hdr [7]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(hdr[3:7])
			if n > 4*1024*1024 {
				return
			}
			txt := make([]byte, n)
			if _, err := io.ReadFull(conn, txt); err != nil {
				return
			}
			if !s.IsReadOnly() {
				ev := VNCServerEvent{Kind: "cut_text", Text: string(txt)}
				s.recordInteractiveEvent(ev)
				if cfg.OnEvent != nil {
					cfg.OnEvent(ev)
				}
			}
		default:
			return
		}
	}
}

// DefaultWorkbenchBannerFrame synthesizes a clean dark desktop wallpaper frame when requested explicitly.
func DefaultWorkbenchBannerFrame() *image.RGBA {
	return WaitingDesktopPlaceholderFrame()
}
