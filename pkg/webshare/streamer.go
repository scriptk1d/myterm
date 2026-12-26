/**
 * @file streamer.go
 * @brief Zero-CGO Live Live Computer Screen & Presentation Streaming Server (`pkg/webshare`),
 *        generating a token/PIN-protected shareable LAN URL (`http://<LAN-IP>:<port>/s/<token>`) serving a
 *        self-contained HTML5 live stage and real-time HTTP MJPEG (`multipart/x-mixed-replace`) stream.
 * @ingroup webshare
 */
package webshare

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// FrameProvider supplies an RGBA screen or application frame and its source title.
type FrameProvider func() (frame *image.RGBA, sourceTitle string, err error)

// RawFrameProvider optionally supplies pre-encoded JPEG bytes directly from OS screen capture workers
// (avoiding redundant JPEG decode/re-encode overhead) or falls back to returning an `*image.RGBA`.
type RawFrameProvider func(jpegQuality int) (jpegBytes []byte, frame *image.RGBA, width, height int, sourceTitle string, err error)

// Config configures the live HTTP Web Computer Screen & Presentation Streamer.
type Config struct {
	BindAddr          string // e.g. "0.0.0.0:8788" or "127.0.0.1:0"
	AllowPortFallback bool   // Automatically bind ":0" if the requested port is busy
	FPS               int    // 1..30 (default 12)
	JPEGQuality       int    // 35..95 (default 78)
	AccessPIN         string // Optional viewer PIN/password
	Title             string // Presentation title displayed in web header
	Provider          FrameProvider
	RawProvider       RawFrameProvider
}

// StatsSnapshot provides live streaming telemetry for both the myterm UI card and web viewers.
type StatsSnapshot struct {
	Running       bool   `json:"live"`
	Paused        bool   `json:"paused"`
	Title         string `json:"title"`
	Source        string `json:"source"`
	ListenAddr    string `json:"listen_addr"`
	ShareURL      string `json:"share_url"`
	Token         string `json:"token"`
	PINProtected  bool   `json:"pin_protected"`
	Width         int    `json:"width"`
	Height        int    `json:"height"`
	FPS           int    `json:"fps"`
	ActiveViewers int32  `json:"viewers"`
	FramesSent    uint64 `json:"frames"`
}

// Streamer manages the HTTP server, frame capture loop, JPEG encoder, pause state, and MJPEG subscriber fan-out.
type Streamer struct {
	mu          sync.RWMutex
	running     bool
	paused      bool
	ln          net.Listener
	httpSrv     *http.Server
	stopCapture chan struct{}
	fpsUpdateCh chan int

	token        string
	accessPIN    string
	title        string
	fps          int
	jpegQuality  int
	listenAddr   string
	lanIP        string
	provider     FrameProvider
	rawProvider  RawFrameProvider
	latestJPEG   []byte
	latestW      int
	latestH      int
	latestSource string
	latestSeq    uint64

	subMu       sync.Mutex
	subscribers map[uint64]chan []byte
	nextSubID   uint64

	activeViewers atomic.Int32
	totalFrames   atomic.Uint64

	cookieKey  [32]byte
	pinGuardMu sync.Mutex
	pinFails   map[string][]time.Time
}

// NewStreamer constructs an idle Live Web Computer Screen Streamer.
func NewStreamer() *Streamer {
	st := &Streamer{
		token:       generateShareToken(),
		fps:         12,
		jpegQuality: 78,
		title:       "myterm Live Computer Screen Share",
		subscribers: make(map[uint64]chan []byte),
	}
	_, _ = rand.Read(st.cookieKey[:])
	return st
}

func generateShareToken() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// DetectPreferredLANIP discovers the host's primary non-loopback LAN IPv4 address (e.g. 192.168.x.x / 172.20.x.x / 10.x.x.x)
// so generated share URLs can be opened directly by teammates on the same network.
func DetectPreferredLANIP() string {
	ifaces, err := net.Interfaces()
	if err == nil {
		var fallbackIP string
		for _, ifc := range ifaces {
			if (ifc.Flags&net.FlagUp) == 0 || (ifc.Flags&net.FlagLoopback) != 0 {
				continue
			}
			lowName := strings.ToLower(ifc.Name)
			isVirtual := strings.HasPrefix(lowName, "docker") ||
				strings.HasPrefix(lowName, "br-") ||
				strings.HasPrefix(lowName, "veth") ||
				strings.HasPrefix(lowName, "virbr") ||
				strings.HasPrefix(lowName, "lo")

			addrs, aErr := ifc.Addrs()
			if aErr != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				ip4 := ip.To4()
				if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
					continue
				}
				if !isVirtual {
					return ip4.String()
				}
				if fallbackIP == "" {
					fallbackIP = ip4.String()
				}
			}
		}
		if fallbackIP != "" {
			return fallbackIP
		}
	}

	if c, dErr := net.DialTimeout("udp4", "192.0.2.1:80", 150*time.Millisecond); dErr == nil {
		defer c.Close()
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil && !ua.IP.IsLoopback() {
			if ip4 := ua.IP.To4(); ip4 != nil {
				return ip4.String()
			}
		}
	}
	return "127.0.0.1"
}

// Start launches (or restarts) the live web computer screen streaming HTTP server and returns the shareable URL.
func (s *Streamer) Start(cfg Config) (string, error) {
	s.Stop()

	bindAddr := strings.TrimSpace(cfg.BindAddr)
	if bindAddr == "" {
		bindAddr = "0.0.0.0:8788"
	}
	fps := cfg.FPS
	if fps < 1 {
		fps = 12
	} else if fps > 30 {
		fps = 30
	}
	qual := cfg.JPEGQuality
	if qual < 35 || qual > 95 {
		qual = 78
	}
	title := strings.TrimSpace(cfg.Title)
	if title == "" {
		title = "myterm 电脑屏幕实时共享"
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil && cfg.AllowPortFallback {
		host, _, splitErr := net.SplitHostPort(bindAddr)
		if splitErr != nil {
			host = "0.0.0.0"
		}
		ln, err = net.Listen("tcp", net.JoinHostPort(host, "0"))
	}
	if err != nil {
		return "", err
	}

	lanIP := DetectPreferredLANIP()
	actualAddr := ln.Addr().String()
	stopCh := make(chan struct{})
	fpsCh := make(chan int, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleHTTP)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.mu.Lock()
	if s.token == "" {
		s.token = generateShareToken()
	}
	s.running = true
	s.paused = false
	s.ln = ln
	s.httpSrv = srv
	s.stopCapture = stopCh
	s.fpsUpdateCh = fpsCh
	s.accessPIN = strings.TrimSpace(cfg.AccessPIN)
	s.title = title
	s.fps = fps
	s.jpegQuality = qual
	s.listenAddr = actualAddr
	s.lanIP = lanIP
	s.provider = cfg.Provider
	s.rawProvider = cfg.RawProvider
	s.mu.Unlock()

	// Capture an initial desktop frame immediately so the very first HTTP GET renders instantly.
	s.captureAndBroadcastOnce()

	go func() {
		_ = srv.Serve(ln)
	}()
	go s.captureLoop(stopCh, fpsCh, fps)

	return s.ShareURL(), nil
}

// Stop shuts down the HTTP streaming server and disconnects all active MJPEG viewers cleanly.
func (s *Streamer) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	s.running = false
	s.paused = false
	stopCh := s.stopCapture
	srv := s.httpSrv
	ln := s.ln
	s.stopCapture = nil
	s.fpsUpdateCh = nil
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	s.subMu.Lock()
	for id, ch := range s.subscribers {
		close(ch)
		delete(s.subscribers, id)
	}
	s.subMu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	s.activeViewers.Store(0)
}

// IsRunning reports whether the web screen sharing server is currently online.
func (s *Streamer) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

// SetPaused freezes or resumes live computer screen capture (preserving viewer connections)
// without disconnecting viewers.
func (s *Streamer) SetPaused(paused bool) {
	s.mu.Lock()
	wasPaused := s.paused
	s.paused = paused
	running := s.running
	s.mu.Unlock()
	if running && wasPaused && !paused {
		go s.captureAndBroadcastOnce()
	}
}

// IsPaused reports whether screen capture is currently frozen by the presenter.
func (s *Streamer) IsPaused() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.paused
}

func (s *Streamer) disconnectSubscribers() {
	s.subMu.Lock()
	for id, ch := range s.subscribers {
		close(ch)
		delete(s.subscribers, id)
	}
	s.subMu.Unlock()
}

// RefreshNow triggers an immediate frame capture and MJPEG broadcast when running and unpaused
// (used when the presenter hot-switches the screen/window/session capture source).
func (s *Streamer) RefreshNow() {
	if s == nil {
		return
	}
	s.mu.RLock()
	active := s.running && !s.paused
	s.mu.RUnlock()
	if active {
		go s.captureAndBroadcastOnce()
	}
}

// SetFPS dynamically adjusts the live capture frame rate (`1..30` FPS) without restarting the HTTP listener.
func (s *Streamer) SetFPS(fps int) {
	if s == nil {
		return
	}
	if fps < 1 {
		fps = 1
	} else if fps > 30 {
		fps = 30
	}
	s.mu.Lock()
	s.fps = fps
	ch := s.fpsUpdateCh
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- fps:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- fps:
			default:
			}
		}
	}
}

// SetQuality dynamically adjusts JPEG encoding quality (`35..95`) and triggers an immediate frame refresh.
func (s *Streamer) SetQuality(q int) {
	if s == nil {
		return
	}
	if q < 35 || q > 95 {
		q = 78
	}
	s.mu.Lock()
	s.jpegQuality = q
	s.mu.Unlock()
	s.RefreshNow()
}

// Rebind hot-rebinds the running HTTP Streamer listener to `bindAddr` while preserving the share token,
// PIN, pause state, frame counters, and active background screen capture loop.
func (s *Streamer) Rebind(bindAddr string, allowFallback bool) (string, error) {
	if s == nil {
		return "", fmt.Errorf("nil streamer")
	}
	bind := strings.TrimSpace(bindAddr)
	if bind == "" {
		bind = "0.0.0.0:8788"
	}

	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return "", fmt.Errorf("webshare streamer is not running")
	}
	if bind == s.listenAddr && s.ln != nil {
		s.mu.Unlock()
		return s.ShareURL(), nil
	}
	prevListen := s.listenAddr
	oldSrv := s.httpSrv
	oldLn := s.ln
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()

	s.disconnectSubscribers()
	if oldSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		_ = oldSrv.Shutdown(ctx)
		cancel()
	}
	if oldLn != nil {
		_ = oldLn.Close()
	}

	openLn := func(target string, fallback bool) (net.Listener, error) {
		ln, err := net.Listen("tcp", target)
		if err != nil && fallback {
			host, _, splitErr := net.SplitHostPort(target)
			if splitErr != nil {
				host = "0.0.0.0"
			}
			ln, err = net.Listen("tcp", net.JoinHostPort(host, "0"))
		}
		return ln, err
	}

	newHTTPServer := func() *http.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/", s.handleHTTP)
		return &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	ln, err := openLn(bind, allowFallback)
	if err != nil {
		if prevListen != "" {
			if rLn, rErr := openLn(prevListen, false); rErr == nil {
				rSrv := newHTTPServer()
				s.mu.Lock()
				if s.running {
					s.ln = rLn
					s.httpSrv = rSrv
					s.listenAddr = rLn.Addr().String()
					s.mu.Unlock()
					go func() { _ = rSrv.Serve(rLn) }()
				} else {
					s.mu.Unlock()
					_ = rLn.Close()
				}
			}
		}
		return "", err
	}

	srv := newHTTPServer()
	actualAddr := ln.Addr().String()
	lanIP := DetectPreferredLANIP()

	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		_ = ln.Close()
		return "", fmt.Errorf("webshare streamer stopped during rebind")
	}
	s.ln = ln
	s.httpSrv = srv
	s.listenAddr = actualAddr
	s.lanIP = lanIP
	s.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()
	return s.ShareURL(), nil
}

// RotateToken generates a new random share link token, immediately invalidating previously shared URLs and open MJPEG streams.
func (s *Streamer) RotateToken() string {
	nt := generateShareToken()
	s.mu.Lock()
	s.token = nt
	s.mu.Unlock()
	s.disconnectSubscribers()
	return s.ShareURL()
}

// UpdateAccessPIN updates the optional viewer PIN without restarting the listener, disconnecting unauthenticated MJPEG streams when a new PIN is enforced.
func (s *Streamer) UpdateAccessPIN(pin string) {
	clean := strings.TrimSpace(pin)
	s.mu.Lock()
	changed := s.accessPIN != clean
	s.accessPIN = clean
	s.mu.Unlock()
	if changed {
		s.pinGuardMu.Lock()
		clear(s.pinFails)
		s.pinGuardMu.Unlock()
		if clean != "" {
			s.disconnectSubscribers()
		}
	}
}

// ShareURL returns the browser-ready shareable URL (using the detected LAN IPv4 when bound to 0.0.0.0 / ::).
func (s *Streamer) ShareURL() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.running || s.listenAddr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(s.listenAddr)
	if err != nil {
		return ""
	}
	displayHost := host
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		if s.lanIP != "" {
			displayHost = s.lanIP
		} else {
			displayHost = "127.0.0.1"
		}
	}
	return fmt.Sprintf("http://%s/s/%s", net.JoinHostPort(displayHost, port), s.token)
}

// Stats returns a thread-safe snapshot of the streamer's current URL, resolution, FPS, pause state, and viewer count.
func (s *Streamer) Stats() StatsSnapshot {
	url := s.ShareURL()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return StatsSnapshot{
		Running:       s.running,
		Paused:        s.paused,
		Title:         s.title,
		Source:        s.latestSource,
		ListenAddr:    s.listenAddr,
		ShareURL:      url,
		Token:         s.token,
		PINProtected:  s.accessPIN != "",
		Width:         s.latestW,
		Height:        s.latestH,
		FPS:           s.fps,
		ActiveViewers: s.activeViewers.Load(),
		FramesSent:    s.totalFrames.Load(),
	}
}

func (s *Streamer) captureLoop(stopCh <-chan struct{}, fpsCh <-chan int, fps int) {
	interval := time.Second / time.Duration(max(1, fps))
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-stopCh:
			return
		case nextFPS := <-fpsCh:
			if nextFPS > 0 && nextFPS != fps {
				fps = nextFPS
				ticker.Reset(time.Second / time.Duration(max(1, fps)))
			}
		case <-ticker.C:
			s.captureAndBroadcastOnce()
		}
	}
}

func (s *Streamer) captureAndBroadcastOnce() {
	s.mu.RLock()
	paused := s.paused
	rawProv := s.rawProvider
	prov := s.provider
	qual := s.jpegQuality
	s.mu.RUnlock()

	if paused {
		return
	}

	var jpgBytes []byte
	var rgba *image.RGBA
	var w, h int
	sourceTitle := "当前电脑屏幕"

	if rawProv != nil {
		if rawJPG, img, rw, rh, src, err := rawProv(qual); err == nil {
			if src != "" {
				sourceTitle = src
			}
			if len(rawJPG) > 0 {
				jpgBytes = rawJPG
				w, h = rw, rh
				if (w <= 0 || h <= 0) {
					if cfg, cErr := jpeg.DecodeConfig(bytes.NewReader(rawJPG)); cErr == nil {
						w, h = cfg.Width, cfg.Height
					}
				}
			} else if img != nil && img.Bounds().Dx() > 0 && img.Bounds().Dy() > 0 {
				rgba = img
			}
		}
	}

	if len(jpgBytes) == 0 && rgba == nil && prov != nil {
		if img, src, err := prov(); err == nil && img != nil && img.Bounds().Dx() > 0 && img.Bounds().Dy() > 0 {
			rgba = img
			if src != "" {
				sourceTitle = src
			}
		}
	}

	if len(jpgBytes) == 0 {
		if rgba == nil {
			rgba = fallbackStandbyFrame()
		}
		var buf bytes.Buffer
		if err := jpeg.Encode(&buf, rgba, &jpeg.Options{Quality: qual}); err != nil {
			return
		}
		jpgBytes = buf.Bytes()
		w, h = rgba.Bounds().Dx(), rgba.Bounds().Dy()
	}

	s.mu.Lock()
	s.latestJPEG = jpgBytes
	s.latestW = w
	s.latestH = h
	s.latestSource = sourceTitle
	s.latestSeq++
	s.mu.Unlock()

	s.totalFrames.Add(1)

	s.subMu.Lock()
	for _, ch := range s.subscribers {
		select {
		case ch <- jpgBytes:
		default:
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- jpgBytes:
			default:
			}
		}
	}
	s.subMu.Unlock()
}

func fallbackStandbyFrame() *image.RGBA {
	const w, h = 960, 540
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, color.RGBA{
				R: uint8(15 + (x*14)/w),
				G: uint8(19 + (y*18)/h),
				B: uint8(32 + ((x+y)*18)/(w+h)),
				A: 255,
			})
		}
	}
	for x := 0; x < w; x++ {
		img.SetRGBA(x, 0, color.RGBA{R: 16, G: 185, B: 129, A: 255})
		img.SetRGBA(x, 1, color.RGBA{R: 16, G: 185, B: 129, A: 255})
	}
	return img
}

func (s *Streamer) signSharePINCookie(pin string) string {
	s.mu.RLock()
	key := s.cookieKey
	s.mu.RUnlock()
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("myterm-webshare:" + pin))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Streamer) isShareIPRateLimited(remoteAddr string) bool {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	if host == "" {
		return false
	}
	cutoff := time.Now().Add(-60 * time.Second)
	s.pinGuardMu.Lock()
	defer s.pinGuardMu.Unlock()
	hist := s.pinFails[host]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(s.pinFails, host)
		return false
	}
	s.pinFails[host] = kept
	return len(kept) >= 8
}

const (
	maxWebShareTrackedPINIPs  = 1024
	maxWebSharePINFailHistory = 8
	maxWebShareMJPEGViewers   = 32
)

func (s *Streamer) recordSharePINFailure(remoteAddr string) {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	if host == "" {
		return
	}
	now := time.Now()
	cutoff := now.Add(-60 * time.Second)
	s.pinGuardMu.Lock()
	defer s.pinGuardMu.Unlock()
	if s.pinFails == nil {
		s.pinFails = make(map[string][]time.Time)
	}
	if _, exists := s.pinFails[host]; !exists && len(s.pinFails) >= maxWebShareTrackedPINIPs {
		var oldestHost string
		var oldestTS time.Time
		for k, hist := range s.pinFails {
			kept := hist[:0]
			for _, ts := range hist {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			if len(kept) == 0 {
				delete(s.pinFails, k)
				continue
			}
			s.pinFails[k] = kept
			if oldestHost == "" || kept[0].Before(oldestTS) {
				oldestHost = k
				oldestTS = kept[0]
			}
		}
		if len(s.pinFails) >= maxWebShareTrackedPINIPs && oldestHost != "" {
			delete(s.pinFails, oldestHost)
		}
	}
	hist := s.pinFails[host]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= maxWebSharePINFailHistory {
		kept = kept[len(kept)-(maxWebSharePINFailHistory-1):]
	}
	s.pinFails[host] = append(kept, now)
}

func (s *Streamer) clearSharePINFailures(remoteAddr string) {
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	s.pinGuardMu.Lock()
	delete(s.pinFails, host)
	s.pinGuardMu.Unlock()
}

func (s *Streamer) checkPINAuthorized(w http.ResponseWriter, r *http.Request, expectedPIN, cookieScopePath string) bool {
	if expectedPIN == "" {
		return true
	}
	if s.isShareIPRateLimited(r.RemoteAddr) {
		return false
	}
	if cookieScopePath == "" {
		cookieScopePath = "/"
	}
	signedVal := s.signSharePINCookie(expectedPIN)
	setPinCookie := func() {
		http.SetCookie(w, &http.Cookie{
			Name:     "myterm_share_pin",
			Value:    signedVal,
			Path:     cookieScopePath,
			HttpOnly: true,
			Secure:   r.TLS != nil,
			SameSite: http.SameSiteLaxMode,
		})
	}
	if c, err := r.Cookie("myterm_share_pin"); err == nil && c != nil {
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(signedVal)) == 1 {
			return true
		}
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err == nil {
			if fPin := strings.TrimSpace(r.PostFormValue("pin")); fPin != "" {
				if subtle.ConstantTimeCompare([]byte(fPin), []byte(expectedPIN)) == 1 {
					s.clearSharePINFailures(r.RemoteAddr)
					setPinCookie()
					return true
				}
				s.recordSharePINFailure(r.RemoteAddr)
			}
		}
	}
	if qPin := strings.TrimSpace(r.URL.Query().Get("pin")); qPin != "" {
		if subtle.ConstantTimeCompare([]byte(qPin), []byte(expectedPIN)) == 1 {
			s.clearSharePINFailures(r.RemoteAddr)
			setPinCookie()
			return true
		}
		s.recordSharePINFailure(r.RemoteAddr)
	}
	return false
}

func (s *Streamer) handleHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	if s.isShareIPRateLimited(r.RemoteAddr) {
		http.Error(w, "429 Too Many Failed PIN Attempts — try again in 60 seconds", http.StatusTooManyRequests)
		return
	}

	s.mu.RLock()
	curToken := s.token
	pin := s.accessPIN
	title := s.title
	s.mu.RUnlock()

	if curToken == "" || !strings.HasPrefix(r.URL.Path, "/s/") {
		http.Error(w, "404 Share Link Invalid or Expired", http.StatusNotFound)
		return
	}
	reqTok, tail, hasSlash := strings.Cut(r.URL.Path[3:], "/")
	if subtle.ConstantTimeCompare([]byte(reqTok), []byte(curToken)) != 1 {
		http.Error(w, "404 Share Link Invalid or Expired", http.StatusNotFound)
		return
	}
	prefix := "/s/" + curToken
	subPath := ""
	if hasSlash {
		subPath = "/" + tail
	}

	if !s.checkPINAuthorized(w, r, pin, prefix) {
		if subPath == "" || subPath == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(renderPINPromptHTML(title, r.Method == http.MethodPost)))
			return
		}
		http.Error(w, "401 PIN Required", http.StatusUnauthorized)
		return
	}

	switch subPath {
	case "", "/":
		if r.Method == http.MethodPost {
			http.Redirect(w, r, prefix, http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(renderViewerHTML(title, prefix)))

	case "/frame.jpg":
		if !s.IsPaused() {
			s.captureAndBroadcastOnce()
		}
		s.mu.RLock()
		jpg := s.latestJPEG
		s.mu.RUnlock()
		if len(jpg) == 0 {
			http.Error(w, "503 Frame Initializing", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Content-Length", strconv.Itoa(len(jpg)))
		_, _ = w.Write(jpg)

	case "/stats":
		st := s.Stats()
		resp := map[string]any{
			"live":    st.Running,
			"paused":  st.Paused,
			"title":   st.Title,
			"source":  st.Source,
			"width":   st.Width,
			"height":  st.Height,
			"fps":     st.FPS,
			"viewers": st.ActiveViewers,
			"frames":  st.FramesSent,
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(resp)

	case "/stream.mjpg":
		s.serveMJPEGStream(w, r)

	default:
		http.NotFound(w, r)
	}
}

func (s *Streamer) serveMJPEGStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	ch := make(chan []byte, 2)
	s.subMu.Lock()
	if len(s.subscribers) >= maxWebShareMJPEGViewers {
		s.subMu.Unlock()
		http.Error(w, "503 Too Many Concurrent Viewers", http.StatusServiceUnavailable)
		return
	}
	s.nextSubID++
	subID := s.nextSubID
	s.subscribers[subID] = ch
	s.subMu.Unlock()

	s.activeViewers.Add(1)
	defer func() {
		s.activeViewers.Add(-1)
		s.subMu.Lock()
		delete(s.subscribers, subID)
		s.subMu.Unlock()
	}()

	w.Header().Set("Content-Type", "multipart/x-mixed-replace; boundary=mytermframe")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	writeFrame := func(jpg []byte) error {
		if len(jpg) == 0 {
			return nil
		}
		_ = rc.SetWriteDeadline(time.Now().Add(10 * time.Second))
		hdr := fmt.Sprintf("--mytermframe\r\nContent-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n", len(jpg))
		if _, err := io.WriteString(w, hdr); err != nil {
			return err
		}
		if _, err := w.Write(jpg); err != nil {
			return err
		}
		if _, err := io.WriteString(w, "\r\n"); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	s.mu.RLock()
	initJPG := s.latestJPEG
	s.mu.RUnlock()
	if err := writeFrame(initJPG); err != nil {
		return
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case jpg, open := <-ch:
			if !open {
				return
			}
			if err := writeFrame(jpg); err != nil {
				return
			}
		}
	}
}

func renderPINPromptHTML(title string, failed bool) string {
	escTitle := html.EscapeString(title)
	errHTML := ""
	if failed {
		errHTML = `<div class="err">访问口令错误，请重新输入</div>`
	}
	return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>` + escTitle + ` · 屏幕共享访问验证</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b0e14;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
  .card{width:348px;padding:24px;background:#151924;border:1px solid #283044;border-radius:8px;box-shadow:0 18px 42px rgba(0,0,0,.5)}
  h2{margin:0 0 6px;font-size:16px;color:#f8fafc}
  p{margin:0 0 16px;font-size:12.5px;color:#94a3b8}
  input{box-sizing:border-box;width:100%;padding:9px 11px;background:#0b0e14;border:1px solid #334155;border-radius:5px;color:#f8fafc;font-size:13px;margin-bottom:12px}
  button{width:100%;padding:9px 12px;background:#006eff;border:0;border-radius:5px;color:#fff;font-weight:600;font-size:13px;cursor:pointer}
  .err{margin-bottom:10px;padding:7px 10px;background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.4);border-radius:4px;color:#fca5a5;font-size:12px}
</style>
</head>
<body>
  <form class="card" method="POST">
    <h2>` + escTitle + `</h2>
    <p>主持人已开启电脑屏幕共享口令保护，请输入访问口令观看实时桌面。</p>
    ` + errHTML + `
    <input type="password" name="pin" placeholder="输入访问口令 (PIN)…" autofocus required>
    <button type="submit">加入屏幕观看</button>
  </form>
</body>
</html>`
}

func renderViewerHTML(title, basePrefix string) string {
	escTitle := html.EscapeString(title)
	escBase := html.EscapeString(basePrefix)
	return `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>` + escTitle + ` · 电脑屏幕实时共享</title>
<style>
  *{box-sizing:border-box}
  body{margin:0;height:100vh;display:flex;flex-direction:column;background:#0a0c12;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;overflow:hidden}
  header{height:44px;padding:0 16px;display:flex;align-items:center;gap:10px;background:#131722;border-bottom:1px solid #242b3d;flex-shrink:0}
  .badge{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;background:rgba(16,185,129,.16);border:1px solid rgba(16,185,129,.35);color:#34d399;font-size:11.5px;font-weight:600}
  .badge.paused{background:rgba(245,158,11,.16);border-color:rgba(245,158,11,.4);color:#fbbf24}
  .dot{width:7px;height:7px;border-radius:50%;background:#10b981;box-shadow:0 0 8px #10b981}
  .badge.paused .dot{background:#f59e0b;box-shadow:0 0 8px #f59e0b}
  .title{font-size:13px;font-weight:600;color:#f8fafc;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .meta{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11.5px;color:#94a3b8;margin-left:auto}
  .btn{padding:5px 11px;background:#1c2233;border:1px solid #323c54;border-radius:5px;color:#e2e8f0;font-size:11.5px;cursor:pointer;text-decoration:none}
  .btn:hover{background:#273049}
  main{flex:1;display:flex;align-items:center;justify-content:center;overflow:auto;padding:8px;position:relative}
  main.fit img{max-width:100%;max-height:100%;width:auto;height:auto;object-fit:contain}
  main.raw{align-items:flex-start;justify-content:flex-start}
  main.raw img{max-width:none;max-height:none}
  img#stage{display:block;border:2px solid rgba(16,185,129,.45);border-radius:4px;box-shadow:0 16px 44px rgba(0,0,0,.65);background:#0d0f17}
  .pause-pill{display:none;position:absolute;top:18px;left:50%;transform:translateX(-50%);padding:6px 16px;border-radius:999px;background:rgba(15,23,42,.88);border:1px solid rgba(245,158,11,.55);color:#fcd34d;font-size:12.5px;font-weight:600;backdrop-filter:blur(6px)}
</style>
</head>
<body>
  <header>
    <span class="badge" id="liveBadge"><span class="dot"></span><span id="liveText">正在共享电脑屏幕</span></span>
    <span class="title" id="streamTitle">` + escTitle + `</span>
    <span class="meta" id="streamMeta">连接屏幕画面中…</span>
    <button class="btn" id="fitBtn" onclick="toggleScale()">自适应屏幕</button>
    <a class="btn" href="` + escBase + `/frame.jpg" download="screen-share.jpg">保存截图</a>
    <button class="btn" onclick="toggleFullscreen()">全屏观看</button>
  </header>
  <main class="fit" id="viewport">
    <div class="pause-pill" id="pauseNotice">主持人已暂停屏幕画面更新</div>
    <img id="stage" src="` + escBase + `/stream.mjpg" alt="Live Computer Screen Stream" onerror="recoverStream()">
  </main>
<script>
  const base = "` + escBase + `";
  let fitMode = true;
  function toggleScale() {
    fitMode = !fitMode;
    document.getElementById('viewport').className = fitMode ? 'fit' : 'raw';
    document.getElementById('fitBtn').textContent = fitMode ? '自适应屏幕' : '1:1 原始分辨率';
  }
  function toggleFullscreen() {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen().catch(()=>{});
    } else {
      document.exitFullscreen().catch(()=>{});
    }
  }
  function recoverStream() {
    setTimeout(() => {
      const img = document.getElementById('stage');
      img.src = base + '/stream.mjpg?t=' + Date.now();
    }, 1200);
  }
  async function pollStats() {
    try {
      const r = await fetch(base + '/stats', {cache: 'no-store'});
      if (!r.ok) throw new Error('offline');
      const d = await r.json();
      document.getElementById('streamMeta').textContent =
        (d.source ? d.source + ' · ' : '') + d.width + '×' + d.height + ' · ' + d.fps + ' FPS · 在线观众 ' + d.viewers;
      const badge = document.getElementById('liveBadge');
      const notice = document.getElementById('pauseNotice');
      if (d.paused) {
        badge.className = 'badge paused';
        document.getElementById('liveText').textContent = '已暂停共享';
        notice.style.display = 'block';
      } else {
        badge.className = 'badge';
        document.getElementById('liveText').textContent = d.live ? '正在共享电脑屏幕' : '共享已结束';
        notice.style.display = 'none';
      }
    } catch (e) {
      document.getElementById('liveText').textContent = '重连中…';
    }
  }
  pollStats();
  setInterval(pollStats, 1800);
</script>
</body>
</html>`
}
