/**
 * @file server.go
 * @brief Zero-CGO temporary HTTP Web File Share Server (`pkg/httpfileshare`) supporting responsive browser
 *        directory browsing, multi-file drag-and-drop uploads with progress, streaming `.zip` folder downloads,
 *        CLI `curl`/`wget` (`GET` Range & `PUT` upload), optional PIN / Basic Auth, and strict path confinement.
 * @ingroup webshare
 */
package httpfileshare

import (
	"archive/zip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"

	"myterm/pkg/sysfallback"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures the embedded HTTP Temporary File Share server.
type Config struct {
	BindAddr          string
	AllowPortFallback bool
	RootDir           string
	AllowUpload       bool
	AccessPIN         string
	MaxUploadBytes    int64
}

// Snapshot reports live operational telemetry for the Workbench UI.
type Snapshot struct {
	Running         bool
	ListenAddr      string
	ShareURL        string
	RootDir         string
	AllowUpload     bool
	HasPIN          bool
	UploadedFiles   uint64
	DownloadedFiles uint64
	BytesUploaded   uint64
	BytesDownloaded uint64
	RecentLogs      []string
}

type dirItemView struct {
	Name       string
	RelHref    string
	IsDir      bool
	SizeBytes  int64
	SizeHuman  string
	ModTimeStr string
}

type pageTemplateData struct {
	RootName    string
	CurrentRel  string
	ParentHref  string
	HasParent   bool
	Breadcrumbs []crumbView
	AllowUpload bool
	HasPIN      bool
	Items       []dirItemView
	TotalFiles  int
	TotalDirs   int
	ZipHref     string
}

type crumbView struct {
	Label string
	Href  string
}

// Server implements a concurrent, path-confined HTTP temporary file download & upload service.
type Server struct {
	mu         sync.RWMutex
	httpSrv    *http.Server
	listener   net.Listener
	listenAddr string
	shareURL   string
	rootDir    string
	accessPIN  string
	cookieKey  [32]byte
	recentLogs []string
	maxUpload  int64

	running         atomic.Bool
	allowUpload     atomic.Bool
	uploadedFiles   atomic.Uint64
	downloadedFiles atomic.Uint64
	bytesUploaded   atomic.Uint64
	bytesDownloaded atomic.Uint64

	pinGuardMu sync.Mutex
	pinFails   map[string][]time.Time
}

// NewServer creates an idle HTTP temporary file share server instance.
func NewServer() *Server {
	s := &Server{
		maxUpload: 8 << 30, // 8 GiB streaming limit
	}
	_, _ = rand.Read(s.cookieKey[:])
	return s
}

// IsRunning reports whether the HTTP file share server is currently listening.
func (s *Server) IsRunning() bool {
	return s != nil && s.running.Load()
}

// SetAllowUpload dynamically enables or disables browser/CLI file uploads and folder creation without restarting.
func (s *Server) SetAllowUpload(allow bool) {
	if s != nil {
		s.allowUpload.Store(allow)
	}
}

// UpdateAccessPIN updates the optional access PIN live while the server is running.
func (s *Server) UpdateAccessPIN(pin string) {
	if s == nil {
		return
	}
	clean := strings.TrimSpace(pin)
	s.mu.Lock()
	changed := s.accessPIN != clean
	s.accessPIN = clean
	s.mu.Unlock()
	if changed {
		s.pinGuardMu.Lock()
		clear(s.pinFails)
		s.pinGuardMu.Unlock()
	}
}

// SetRootDir updates the shared directory live after verifying it exists and is a directory.
func (s *Server) SetRootDir(dir string) error {
	if s == nil {
		return fmt.Errorf("nil server")
	}
	abs, err := validateSharedRootDir(dir)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.rootDir = abs
	s.mu.Unlock()
	return nil
}

func validateSharedRootDir(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		trimmed = "."
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	realRoot, err := filepath.EvalSymlinks(abs)
	if err == nil {
		abs = realRoot
	}
	fi, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("shared path %q is not a directory", abs)
	}
	return abs, nil
}

// Start launches the HTTP file share listener and returns the LAN-accessible URL.
func (s *Server) Start(cfg Config) (string, error) {
	s.Stop()

	absRoot, err := validateSharedRootDir(cfg.RootDir)
	if err != nil {
		return "", err
	}

	bind := strings.TrimSpace(cfg.BindAddr)
	if bind == "" {
		bind = "0.0.0.0:8799"
	}
	ln, err := net.Listen("tcp", bind)
	if err != nil && cfg.AllowPortFallback {
		host, _, splitErr := net.SplitHostPort(bind)
		if splitErr != nil {
			host = "0.0.0.0"
		}
		ln, err = net.Listen("tcp", net.JoinHostPort(host, "0"))
	}
	if err != nil {
		return "", err
	}

	actualAddr := ln.Addr().String()
	shareURL := buildLANShareURL(actualAddr)

	maxUp := cfg.MaxUploadBytes
	if maxUp <= 0 {
		maxUp = 8 << 30
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/__api/login", s.handleLogin)
	mux.HandleFunc("/__api/upload", s.handleMultipartUpload)
	mux.HandleFunc("/__api/mkdir", s.handleMkdir)
	mux.HandleFunc("/", s.handleBrowseOrTransfer)

	secHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
		mux.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Handler:           secHandler,
		ReadHeaderTimeout: 15 * time.Second,
	}

	s.mu.Lock()
	_, _ = rand.Read(s.cookieKey[:])
	s.httpSrv = srv
	s.listener = ln
	s.listenAddr = actualAddr
	s.shareURL = shareURL
	s.rootDir = absRoot
	s.accessPIN = strings.TrimSpace(cfg.AccessPIN)
	s.maxUpload = maxUp
	s.recentLogs = nil
	s.mu.Unlock()

	s.allowUpload.Store(cfg.AllowUpload)
	s.uploadedFiles.Store(0)
	s.downloadedFiles.Store(0)
	s.bytesUploaded.Store(0)
	s.bytesDownloaded.Store(0)
	s.running.Store(true)

	go func() {
		_ = srv.Serve(ln)
		s.mu.Lock()
		if s.httpSrv == srv {
			s.running.Store(false)
		}
		s.mu.Unlock()
	}()

	return shareURL, nil
}

// Rebind hot-rebinds the running HTTP Temporary File Share server to a new `bindAddr`
// while preserving the shared root directory, access PIN, upload permission, session cookie key,
// transfer statistics, and recent activity logs.
func (s *Server) Rebind(bindAddr string, allowFallback bool) (string, error) {
	if s == nil {
		return "", fmt.Errorf("nil server")
	}
	bind := strings.TrimSpace(bindAddr)
	if bind == "" {
		bind = "0.0.0.0:8799"
	}

	s.mu.Lock()
	if !s.running.Load() {
		s.mu.Unlock()
		return "", fmt.Errorf("http file share server is not running")
	}
	if bind == s.listenAddr && s.listener != nil {
		url := s.shareURL
		s.mu.Unlock()
		return url, nil
	}
	prevListen := s.listenAddr
	oldSrv := s.httpSrv
	oldLn := s.listener
	s.httpSrv = nil
	s.listener = nil
	s.mu.Unlock()

	if oldLn != nil {
		_ = oldLn.Close()
	}
	if oldSrv != nil {
		_ = oldSrv.Close()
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

	buildHTTPServer := func() *http.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/__api/login", s.handleLogin)
		mux.HandleFunc("/__api/upload", s.handleMultipartUpload)
		mux.HandleFunc("/__api/mkdir", s.handleMkdir)
		mux.HandleFunc("/", s.handleBrowseOrTransfer)
		secHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
			mux.ServeHTTP(w, r)
		})
		return &http.Server{
			Handler:           secHandler,
			ReadHeaderTimeout: 15 * time.Second,
		}
	}

	ln, err := openLn(bind, allowFallback)
	if err != nil {
		if prevListen != "" {
			if rLn, rErr := openLn(prevListen, false); rErr == nil {
				rSrv := buildHTTPServer()
				rActual := rLn.Addr().String()
				s.mu.Lock()
				s.httpSrv = rSrv
				s.listener = rLn
				s.listenAddr = rActual
				s.shareURL = buildLANShareURL(rActual)
				s.running.Store(true)
				s.mu.Unlock()
				go func() {
					_ = rSrv.Serve(rLn)
					s.mu.Lock()
					if s.httpSrv == rSrv {
						s.running.Store(false)
					}
					s.mu.Unlock()
				}()
			} else {
				s.running.Store(false)
			}
		} else {
			s.running.Store(false)
		}
		return "", err
	}

	actualAddr := ln.Addr().String()
	shareURL := buildLANShareURL(actualAddr)
	srv := buildHTTPServer()

	s.mu.Lock()
	s.httpSrv = srv
	s.listener = ln
	s.listenAddr = actualAddr
	s.shareURL = shareURL
	s.running.Store(true)
	s.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
		s.mu.Lock()
		if s.httpSrv == srv {
			s.running.Store(false)
		}
		s.mu.Unlock()
	}()

	return shareURL, nil
}

// Stop shuts down the active HTTP file share listener immediately.
func (s *Server) Stop() {
	if s == nil {
		return
	}
	s.running.Store(false)
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.listener
	s.httpSrv = nil
	s.listener = nil
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	if srv != nil {
		_ = srv.Close()
	}
}

// Stats returns a thread-safe telemetry snapshot of the file share server.
func (s *Server) Stats() Snapshot {
	if s == nil {
		return Snapshot{}
	}
	s.mu.RLock()
	logsCopy := append([]string(nil), s.recentLogs...)
	snap := Snapshot{
		Running:         s.running.Load(),
		ListenAddr:      s.listenAddr,
		ShareURL:        s.shareURL,
		RootDir:         s.rootDir,
		AllowUpload:     s.allowUpload.Load(),
		HasPIN:          s.accessPIN != "",
		UploadedFiles:   s.uploadedFiles.Load(),
		DownloadedFiles: s.downloadedFiles.Load(),
		BytesUploaded:   s.bytesUploaded.Load(),
		BytesDownloaded: s.bytesDownloaded.Load(),
		RecentLogs:      logsCopy,
	}
	s.mu.RUnlock()
	return snap
}

func (s *Server) appendLog(entry string) {
	stamp := time.Now().Format("15:04:05")
	line := "[" + stamp + "] " + entry
	s.mu.Lock()
	s.recentLogs = append(s.recentLogs, line)
	if len(s.recentLogs) > 8 {
		s.recentLogs = append([]string(nil), s.recentLogs[len(s.recentLogs)-8:]...)
	}
	s.mu.Unlock()
}

func buildLANShareURL(listenAddr string) string {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "http://" + listenAddr + "/"
	}
	ip := strings.Trim(host, "[]")
	if ip == "" || ip == "0.0.0.0" || ip == "::" {
		if detected := detectPrimaryLANIP(); detected != "" {
			host = detected
		} else {
			host = "127.0.0.1"
		}
	}
	return "http://" + net.JoinHostPort(host, port) + "/"
}

func detectPrimaryLANIP() string {
	conn, err := net.DialTimeout("udp", "198.51.100.1:80", 150*time.Millisecond)
	if err == nil {
		defer conn.Close()
		if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil && !ua.IP.IsLoopback() {
			return ua.IP.String()
		}
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, aErr := iface.Addrs()
		if aErr != nil {
			continue
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP != nil && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() {
				return ipNet.IP.String()
			}
		}
	}
	return ""
}

func extractClientIPForRateLimit(remoteAddr string) string {
	if h, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr)); err == nil && h != "" {
		return h
	}
	return strings.TrimSpace(remoteAddr)
}

func (s *Server) isIPRateLimited(remoteAddr string) bool {
	ip := extractClientIPForRateLimit(remoteAddr)
	if ip == "" {
		return false
	}
	now := time.Now()
	cutoff := now.Add(-60 * time.Second)
	s.pinGuardMu.Lock()
	defer s.pinGuardMu.Unlock()
	if s.pinFails == nil {
		return false
	}
	hist := s.pinFails[ip]
	kept := hist[:0]
	for _, ts := range hist {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(s.pinFails, ip)
		return false
	}
	s.pinFails[ip] = kept
	return len(kept) >= 8
}

func (s *Server) recordPINFailure(remoteAddr string) {
	ip := extractClientIPForRateLimit(remoteAddr)
	if ip == "" {
		return
	}
	s.pinGuardMu.Lock()
	if s.pinFails == nil {
		s.pinFails = make(map[string][]time.Time)
	}
	s.pinFails[ip] = append(s.pinFails[ip], time.Now())
	s.pinGuardMu.Unlock()
}

func (s *Server) clearPINFailures(remoteAddr string) {
	ip := extractClientIPForRateLimit(remoteAddr)
	s.pinGuardMu.Lock()
	delete(s.pinFails, ip)
	s.pinGuardMu.Unlock()
}

func sanitizeLocalRedirectTarget(next string) string {
	next = strings.TrimSpace(next)
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\r\n") {
		return "/"
	}
	return next
}

func (s *Server) signPINCookie(pin string) string {
	s.mu.RLock()
	key := s.cookieKey
	s.mu.RUnlock()
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("myterm-fileshare:" + pin))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) checkAuthorized(w http.ResponseWriter, r *http.Request) bool {
	s.mu.RLock()
	pin := s.accessPIN
	s.mu.RUnlock()
	if pin == "" {
		return true
	}
	if s.isIPRateLimited(r.RemoteAddr) {
		http.Error(w, "429 Too Many Failed PIN Attempts — try again in 60 seconds", http.StatusTooManyRequests)
		return false
	}

	// 1. Check query parameter `?pin=` (sets HttpOnly session cookie; strips `?pin=` via 303 redirect for HTML browser navigations)
	if qPin := strings.TrimSpace(r.URL.Query().Get("pin")); qPin != "" {
		if subtle.ConstantTimeCompare([]byte(qPin), []byte(pin)) == 1 {
			s.clearPINFailures(r.RemoteAddr)
			http.SetCookie(w, &http.Cookie{
				Name:     "myterm_fs_auth",
				Value:    s.signPINCookie(pin),
				Path:     "/",
				HttpOnly: true,
				Secure:   r.TLS != nil,
				SameSite: http.SameSiteLaxMode,
			})
			if r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
				cleanQ := r.URL.Query()
				cleanQ.Del("pin")
				cleanTarget := sanitizeLocalRedirectTarget(r.URL.Path)
				if enc := cleanQ.Encode(); enc != "" {
					cleanTarget += "?" + enc
				}
				http.Redirect(w, r, cleanTarget, http.StatusSeeOther)
				return false
			}
			return true
		}
		s.recordPINFailure(r.RemoteAddr)
	}

	// 2. Check HttpOnly cookie
	if c, err := r.Cookie("myterm_fs_auth"); err == nil && c.Value != "" {
		expected := s.signPINCookie(pin)
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(expected)) == 1 {
			return true
		}
	}

	// 3. Check HTTP Basic Auth (so `curl -u :PIN` or `curl -u any:PIN` works seamlessly!)
	if _, pass, ok := r.BasicAuth(); ok {
		if subtle.ConstantTimeCompare([]byte(pass), []byte(pin)) == 1 {
			s.clearPINFailures(r.RemoteAddr)
			return true
		}
		s.recordPINFailure(r.RemoteAddr)
	}

	// If CLI client (`curl` / `wget`) or `PUT` request, return standard 401 Basic challenge; otherwise render sleek HTML PIN prompt
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	if r.Method != http.MethodGet || strings.Contains(ua, "curl/") || strings.Contains(ua, "wget/") {
		w.Header().Set("WWW-Authenticate", `Basic realm="myterm File Share"`)
		http.Error(w, "401 Unauthorized (PIN required)", http.StatusUnauthorized)
		return false
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, pinLoginPageHTML)
	return false
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if s.isIPRateLimited(r.RemoteAddr) {
		http.Error(w, "429 Too Many Failed PIN Attempts — try again in 60 seconds", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "413 Login Form Payload Too Large", http.StatusRequestEntityTooLarge)
		return
	}
	candidate := strings.TrimSpace(r.FormValue("pin"))
	next := sanitizeLocalRedirectTarget(r.FormValue("next"))

	s.mu.RLock()
	pin := s.accessPIN
	s.mu.RUnlock()

	if pin == "" || subtle.ConstantTimeCompare([]byte(candidate), []byte(pin)) == 1 {
		s.clearPINFailures(r.RemoteAddr)
		if pin != "" {
			http.SetCookie(w, &http.Cookie{
				Name:     "myterm_fs_auth",
				Value:    s.signPINCookie(pin),
				Path:     "/",
				HttpOnly: true,
				Secure:   r.TLS != nil,
				SameSite: http.SameSiteLaxMode,
			})
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	s.recordPINFailure(r.RemoteAddr)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = io.WriteString(w, strings.Replace(pinLoginPageHTML, "<!--ERR-->", `<div class="err">访问口令错误，请重试</div>`, 1))
}

// resolveConfinedPath safely maps a URL relative path inside rootDir, blocking all `..` and external symlink escapes.
func resolveConfinedPath(rootDir, rawURLPath string, mustExist bool) (string, string, error) {
	if strings.ContainsRune(rawURLPath, 0) {
		return "", "", fmt.Errorf("invalid path")
	}
	cleanedRel := path.Clean("/" + strings.ReplaceAll(rawURLPath, `\`, "/"))
	for _, seg := range strings.Split(strings.ReplaceAll(rawURLPath, `\`, "/"), "/") {
		if seg == ".." {
			return "", "", fmt.Errorf("path traversal rejected")
		}
	}
	relFromRoot := strings.TrimPrefix(cleanedRel, "/")
	candidate, err := sysfallback.ConfineLocalPathWithSymlinkCheck(rootDir, relFromRoot, mustExist)
	if err != nil {
		return "", "", err
	}
	return candidate, cleanedRel, nil
}

func (s *Server) currentRootAndMax() (string, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.rootDir, s.maxUpload
}

func sanitizeUploadFilename(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	return sysfallback.CoerceSafeSingleFileName(raw, "")
}

func uniqueDestFilePath(dirPath, fileName string) string {
	dst := filepath.Join(dirPath, fileName)
	if _, err := os.Stat(dst); os.IsNotExist(err) {
		return dst
	}
	ext := filepath.Ext(fileName)
	stem := strings.TrimSuffix(fileName, ext)
	for i := 1; i < 10000; i++ {
		cand := filepath.Join(dirPath, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return dst
}

func (s *Server) handleMultipartUpload(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthorized(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowUpload.Load() {
		http.Error(w, "Uploads are disabled (read-only share)", http.StatusForbidden)
		return
	}

	rootDir, maxBytes := s.currentRootAndMax()
	dirParam := r.URL.Query().Get("dir")
	targetDir, cleanRel, err := resolveConfinedPath(rootDir, dirParam, true)
	if err != nil {
		http.Error(w, "Invalid upload directory", http.StatusBadRequest)
		return
	}
	fi, err := os.Stat(targetDir)
	if err != nil || !fi.IsDir() {
		http.Error(w, "Target directory not found", http.StatusNotFound)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "Invalid multipart upload: "+err.Error(), http.StatusBadRequest)
		return
	}

	var savedNames []string
	var totalWritten uint64
	clientIP := clientHostOnly(r.RemoteAddr)

	for {
		part, pErr := mr.NextPart()
		if pErr == io.EOF {
			break
		}
		if pErr != nil {
			http.Error(w, "Upload read error: "+pErr.Error(), http.StatusBadRequest)
			return
		}
		origName := sanitizeUploadFilename(part.FileName())
		if origName == "" {
			_ = part.Close()
			continue
		}
		finalPath := uniqueDestFilePath(targetDir, origName)
		outFile, cErr := os.OpenFile(finalPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
		if cErr != nil {
			_ = part.Close()
			http.Error(w, "Cannot create file: "+cErr.Error(), http.StatusInternalServerError)
			return
		}
		n, copyErr := io.Copy(outFile, part)
		closeErr := outFile.Close()
		_ = part.Close()
		if copyErr != nil || closeErr != nil {
			_ = os.Remove(finalPath)
			http.Error(w, "Write failed", http.StatusInternalServerError)
			return
		}
		savedBase := filepath.Base(finalPath)
		savedNames = append(savedNames, savedBase)
		totalWritten += uint64(n)
		s.uploadedFiles.Add(1)
		s.bytesUploaded.Add(uint64(n))
		s.appendLog(fmt.Sprintf("↑ %s (%s) <- %s", savedBase, formatHumanBytes(n), clientIP))
	}

	if strings.Contains(r.Header.Get("Accept"), "application/json") || r.URL.Query().Get("ajax") == "1" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":    true,
			"files": savedNames,
			"bytes": totalWritten,
			"dir":   cleanRel,
		})
		return
	}
	http.Redirect(w, r, encodePathSegments(cleanRel), http.StatusSeeOther)
}

func (s *Server) handleMkdir(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthorized(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.allowUpload.Load() {
		http.Error(w, "Directory creation disabled (read-only share)", http.StatusForbidden)
		return
	}
	_ = r.ParseForm()
	rootDir, _ := s.currentRootAndMax()
	parentRel := r.FormValue("dir")
	folderName := sanitizeUploadFilename(r.FormValue("name"))
	if folderName == "" {
		http.Error(w, "Invalid folder name", http.StatusBadRequest)
		return
	}
	parentAbs, cleanParent, err := resolveConfinedPath(rootDir, parentRel, true)
	if err != nil {
		http.Error(w, "Invalid parent directory", http.StatusBadRequest)
		return
	}
	newDirAbs := filepath.Join(parentAbs, folderName)
	if err := os.MkdirAll(newDirAbs, 0o755); err != nil {
		http.Error(w, "Mkdir error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	s.appendLog(fmt.Sprintf("+ 新建目录 %s <- %s", folderName, clientHostOnly(r.RemoteAddr)))
	http.Redirect(w, r, encodePathSegments(path.Join(cleanParent, folderName)), http.StatusSeeOther)
}

func (s *Server) handleRawPutUpload(w http.ResponseWriter, r *http.Request) {
	if !s.allowUpload.Load() {
		http.Error(w, "Uploads are disabled (read-only share)", http.StatusForbidden)
		return
	}
	rootDir, maxBytes := s.currentRootAndMax()
	rawTarget := r.URL.Path
	fileName := sanitizeUploadFilename(path.Base(rawTarget))
	if fileName == "" {
		http.Error(w, "PUT path must include a target filename (e.g. curl -T file.bin http://host:port/file.bin)", http.StatusBadRequest)
		return
	}
	parentURLDir := path.Dir(rawTarget)
	parentAbs, _, err := resolveConfinedPath(rootDir, parentURLDir, true)
	if err != nil {
		http.Error(w, "Target parent directory does not exist", http.StatusBadRequest)
		return
	}
	finalPath := uniqueDestFilePath(parentAbs, fileName)
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	outFile, err := os.OpenFile(finalPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		http.Error(w, "Create failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	n, copyErr := io.Copy(outFile, r.Body)
	closeErr := outFile.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(finalPath)
		http.Error(w, "Upload write failed", http.StatusInternalServerError)
		return
	}
	savedBase := filepath.Base(finalPath)
	s.uploadedFiles.Add(1)
	s.bytesUploaded.Add(uint64(n))
	s.appendLog(fmt.Sprintf("↑ %s (%s via PUT) <- %s", savedBase, formatHumanBytes(n), clientHostOnly(r.RemoteAddr)))
	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprintf(w, "Uploaded %s (%d bytes)\n", savedBase, n)
}

func (s *Server) handleBrowseOrTransfer(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthorized(w, r) {
		return
	}
	if r.Method == http.MethodPut {
		s.handleRawPutUpload(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	rootDir, _ := s.currentRootAndMax()
	absPath, cleanRel, err := resolveConfinedPath(rootDir, r.URL.Path, true)
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	fi, err := os.Stat(absPath)
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if fi.IsDir() {
		if r.URL.Query().Get("zip") == "1" {
			s.serveDirectoryZip(w, r, rootDir, absPath, cleanRel)
			return
		}
		s.serveDirectoryHTML(w, r, rootDir, absPath, cleanRel)
		return
	}

	f, err := os.Open(absPath)
	if err != nil {
		http.Error(w, "Cannot open file", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	if r.URL.Query().Get("dl") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`,
			strings.ReplaceAll(fi.Name(), `"`, "_"), url.PathEscape(fi.Name())))
	}
	cw := &countingResponseWriter{ResponseWriter: w}
	http.ServeContent(cw, r, fi.Name(), fi.ModTime(), f)
	if r.Method == http.MethodGet && cw.bytesWritten > 0 {
		s.downloadedFiles.Add(1)
		s.bytesDownloaded.Add(uint64(cw.bytesWritten))
		s.appendLog(fmt.Sprintf("↓ %s (%s) -> %s", fi.Name(), formatHumanBytes(cw.bytesWritten), clientHostOnly(r.RemoteAddr)))
	}
}

func (s *Server) serveDirectoryZip(w http.ResponseWriter, r *http.Request, rootDir, dirAbs, cleanRel string) {
	zipBase := filepath.Base(dirAbs)
	if cleanRel == "/" || zipBase == "" || zipBase == "." {
		zipBase = filepath.Base(rootDir)
	}
	if zipBase == "" || zipBase == "." || zipBase == "/" {
		zipBase = "shared-files"
	}
	zipName := zipBase + ".zip"

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`,
		strings.ReplaceAll(zipName, `"`, "_"), url.PathEscape(zipName)))

	cw := &countingResponseWriter{ResponseWriter: w}
	zw := zip.NewWriter(cw)

	_ = filepath.WalkDir(dirAbs, func(curPath string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			realTarget, sErr := filepath.EvalSymlinks(curPath)
			if sErr != nil {
				return nil
			}
			relRoot, rErr := filepath.Rel(rootDir, realTarget)
			if rErr != nil || relRoot == ".." || strings.HasPrefix(relRoot, ".."+string(filepath.Separator)) {
				return nil
			}
		}
		relEntry, rErr := filepath.Rel(dirAbs, curPath)
		if rErr != nil {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil || !info.Mode().IsRegular() {
			return nil
		}
		hdr, hErr := zip.FileInfoHeader(info)
		if hErr != nil {
			return nil
		}
		hdr.Name = filepath.ToSlash(relEntry)
		hdr.Method = zip.Deflate
		ew, cErr := zw.CreateHeader(hdr)
		if cErr != nil {
			return cErr
		}
		inF, oErr := os.Open(curPath)
		if oErr != nil {
			return nil
		}
		_, copyErr := io.Copy(ew, inF)
		_ = inF.Close()
		return copyErr
	})
	_ = zw.Close()

	if cw.bytesWritten > 0 {
		s.downloadedFiles.Add(1)
		s.bytesDownloaded.Add(uint64(cw.bytesWritten))
		s.appendLog(fmt.Sprintf("↓ %s (%s ZIP) -> %s", zipName, formatHumanBytes(cw.bytesWritten), clientHostOnly(r.RemoteAddr)))
	}
}

func (s *Server) serveDirectoryHTML(w http.ResponseWriter, _ *http.Request, rootDir, dirAbs, cleanRel string) {
	entries, err := os.ReadDir(dirAbs)
	if err != nil {
		http.Error(w, "Cannot read directory", http.StatusInternalServerError)
		return
	}

	var items []dirItemView
	totalFiles, totalDirs := 0, 0
	for _, ent := range entries {
		name := ent.Name()
		fullEnt := filepath.Join(dirAbs, name)
		// Hide symlinks pointing outside shared root
		if ent.Type()&os.ModeSymlink != 0 {
			realT, sErr := filepath.EvalSymlinks(fullEnt)
			if sErr != nil {
				continue
			}
			relR, rErr := filepath.Rel(rootDir, realT)
			if rErr != nil || relR == ".." || strings.HasPrefix(relR, ".."+string(filepath.Separator)) {
				continue
			}
		}
		info, iErr := ent.Info()
		if iErr != nil {
			continue
		}
		isDir := info.IsDir()
		href := encodePathSegments(path.Join(cleanRel, name))
		sizeStr := "—"
		var sz int64
		if isDir {
			totalDirs++
			href += "/"
		} else {
			totalFiles++
			sz = info.Size()
			sizeStr = formatHumanBytes(sz)
		}
		items = append(items, dirItemView{
			Name:       name,
			RelHref:    href,
			IsDir:      isDir,
			SizeBytes:  sz,
			SizeHuman:  sizeStr,
			ModTimeStr: info.ModTime().Format("2006-01-02 15:04"),
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].IsDir != items[j].IsDir {
			return items[i].IsDir
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})

	crumbs := []crumbView{{Label: filepath.Base(rootDir), Href: "/"}}
	if cleanRel != "/" {
		parts := strings.Split(strings.Trim(cleanRel, "/"), "/")
		acc := ""
		for _, p := range parts {
			acc += "/" + p
			crumbs = append(crumbs, crumbView{
				Label: p,
				Href:  encodePathSegments(acc) + "/",
			})
		}
	}

	hasParent := cleanRel != "/"
	parentHref := "/"
	if hasParent {
		p := path.Dir(strings.TrimRight(cleanRel, "/"))
		if p != "/" {
			parentHref = encodePathSegments(p) + "/"
		}
	}

	zipHref := encodePathSegments(cleanRel)
	if !strings.HasSuffix(zipHref, "/") {
		zipHref += "/"
	}
	zipHref += "?zip=1"

	s.mu.RLock()
	hasPIN := s.accessPIN != ""
	s.mu.RUnlock()

	data := pageTemplateData{
		RootName:    filepath.Base(rootDir),
		CurrentRel:  cleanRel,
		ParentHref:  parentHref,
		HasParent:   hasParent,
		Breadcrumbs: crumbs,
		AllowUpload: s.allowUpload.Load(),
		HasPIN:      hasPIN,
		Items:       items,
		TotalFiles:  totalFiles,
		TotalDirs:   totalDirs,
		ZipHref:     zipHref,
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = dirBrowseTmpl.Execute(w, data)
}

type countingResponseWriter struct {
	http.ResponseWriter
	bytesWritten int64
}

func (c *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.bytesWritten += int64(n)
	return n, err
}

func clientHostOnly(remoteAddr string) string {
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil && h != "" {
		return h
	}
	return remoteAddr
}

func encodePathSegments(cleanSlashPath string) string {
	if cleanSlashPath == "" || cleanSlashPath == "/" {
		return "/"
	}
	segs := strings.Split(strings.TrimPrefix(cleanSlashPath, "/"), "/")
	for i, sg := range segs {
		segs[i] = url.PathEscape(sg)
	}
	return "/" + strings.Join(segs, "/")
}

func formatHumanBytes(n int64) string {
	if n < 1024 {
		return strconv.FormatInt(n, 10) + " B"
	}
	units := []string{"KB", "MB", "GB", "TB"}
	val := float64(n)
	uIdx := -1
	for val >= 1024 && uIdx+1 < len(units) {
		val /= 1024
		uIdx++
	}
	return fmt.Sprintf("%.1f %s", val, units[uIdx])
}

const pinLoginPageHTML = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>myterm HTTP 文件共享 — 访问口令验证</title>
<style>
  body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f111a;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif}
  .card{width:360px;max-width:90vw;background:#181b28;border:1px solid #2d334a;border-radius:10px;padding:24px;box-shadow:0 16px 40px rgba(0,0,0,.45)}
  h2{margin:0 0 8px;font-size:18px}
  p{margin:0 0 16px;font-size:13px;color:#94a3b8}
  input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:6px;border:1px solid #334155;background:#0f111a;color:#f8fafc;font-size:14px;margin-bottom:12px}
  button{width:100%;padding:10px;border:0;border-radius:6px;background:#06b6d4;color:#081018;font-weight:600;font-size:14px;cursor:pointer}
  .err{background:#3b1822;border:1px solid #ef4444;color:#fca5a5;padding:8px 10px;border-radius:6px;font-size:12.5px;margin-bottom:12px}
</style>
</head>
<body>
  <form class="card" method="POST" action="/__api/login">
    <h2>myterm 文件共享验证</h2>
    <p>当前文件共享已开启访问保护，请输入访问口令继续。</p>
    <!--ERR-->
    <input type="password" name="pin" placeholder="输入访问口令…" autofocus required>
    <button type="submit">验证并进入</button>
  </form>
</body>
</html>`

var dirBrowseTmpl = template.Must(template.New("fileshare").Parse(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>myterm 文件共享 — {{.RootName}}</title>
<style>
  :root{--bg:#0f111a;--panel:#171a27;--hover:#1f2436;--border:#2a3045;--accent:#06b6d4;--ok:#10b981;--text:#e2e8f0;--muted:#94a3b8}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:20px 14px}
  .wrap{max-width:1040px;margin:0 auto;display:flex;flex-direction:column;gap:14px}
  .top{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:14px 18px}
  .brand{display:flex;align-items:center;gap:10px}
  .badge{font-size:11.5px;padding:3px 8px;border-radius:99px;font-weight:600;background:rgba(16,185,129,.15);color:var(--ok);border:1px solid rgba(16,185,129,.35)}
  .badge.ro{background:rgba(148,163,184,.15);color:var(--muted);border-color:rgba(148,163,184,.3)}
  .crumbs{display:flex;flex-wrap:wrap;gap:6px;align-items:center;font-family:ui-monospace,monospace;font-size:13px}
  .crumbs a{color:var(--accent);text-decoration:none}
  .crumbs a:hover{text-decoration:underline}
  .toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
  input[type="text"]{background:var(--bg);border:1px solid var(--border);color:var(--text);padding:7px 11px;border-radius:6px;font-size:13px;outline:none}
  input[type="text"]:focus{border-color:var(--accent)}
  .btn{display:inline-flex;align-items:center;gap:5px;padding:7px 12px;border-radius:6px;border:1px solid var(--border);background:var(--hover);color:var(--text);font-size:12.5px;font-weight:500;text-decoration:none;cursor:pointer}
  .btn:hover{border-color:var(--accent);color:#fff}
  .btn.pri{background:var(--accent);color:#06121a;border-color:var(--accent);font-weight:600}
  .dropzone{background:var(--panel);border:1.5px dashed var(--border);border-radius:10px;padding:16px 18px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;transition:.15s}
  .dropzone.over{border-color:var(--accent);background:rgba(6,182,212,.08)}
  .prog{width:100%;display:none;flex-direction:column;gap:5px}
  .bar-bg{width:100%;height:7px;background:var(--bg);border-radius:4px;overflow:hidden}
  .bar-fg{height:100%;width:0%;background:var(--accent);transition:width .1s}
  table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:10px;overflow:hidden}
  th,td{padding:10px 14px;text-align:left;border-bottom:1px solid var(--border);font-size:13.5px}
  th{font-size:12px;color:var(--muted);font-weight:600;background:rgba(0,0,0,.18)}
  tr:last-child td{border-bottom:0}
  tr:hover td{background:var(--hover)}
  .name-link{color:var(--text);text-decoration:none;font-weight:500;word-break:break-all}
  .name-link.dir{color:var(--accent)}
  .name-link:hover{text-decoration:underline}
  .mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12.5px;color:var(--muted)}
  .actions{display:flex;gap:6px;justify-content:flex-end;white-space:nowrap}
  .toast{position:fixed;bottom:18px;right:18px;background:#10b981;color:#04130d;font-weight:600;padding:8px 14px;border-radius:7px;font-size:13px;display:none}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <div class="brand">
        <strong style="font-size:16px">myterm 临时文件共享</strong>
        {{if .AllowUpload}}<span class="badge">可下载 / 可上传</span>{{else}}<span class="badge ro">只读下载模式</span>{{end}}
      </div>
      <div class="crumbs" style="margin-top:6px">
        {{range $i, $c := .Breadcrumbs}}{{if $i}}<span>/</span>{{end}}<a href="{{$c.Href}}">{{$c.Label}}</a>{{end}}
        <span class="mono" style="margin-left:8px">({{.TotalDirs}} 个目录 · {{.TotalFiles}} 个文件)</span>
      </div>
    </div>
    <div class="toolbar">
      <input type="text" id="q" placeholder="筛选当前目录文件名…" oninput="filterRows()">
      <a class="btn" href="{{.ZipHref}}">打包下载 (.zip)</a>
    </div>
  </div>

  {{if .AllowUpload}}
  <div class="dropzone" id="dz">
    <div>
      <div style="font-size:13.5px;font-weight:600">拖拽一个或多个文件到此处直接上传，或点击右侧按钮选择文件</div>
      <div class="mono" style="margin-top:3px">命令行上传: <code id="cliHint"></code></div>
    </div>
    <div class="toolbar">
      <input type="file" id="fileInp" multiple style="display:none" onchange="uploadFiles(this.files)">
      <button type="button" class="btn pri" onclick="document.getElementById('fileInp').click()">选择文件上传</button>
      <form method="POST" action="/__api/mkdir" style="display:flex;gap:5px;margin:0">
        <input type="hidden" name="dir" value="{{.CurrentRel}}">
        <input type="text" name="name" placeholder="新建文件夹名…" style="width:135px" required>
        <button type="submit" class="btn">新建目录</button>
      </form>
    </div>
    <div class="prog" id="progBox">
      <div style="display:flex;justify-content:space-between;font-size:12px" class="mono">
        <span id="progText">正在上传…</span><span id="progPct">0%</span>
      </div>
      <div class="bar-bg"><div class="bar-fg" id="progBar"></div></div>
    </div>
  </div>
  {{end}}

  <table>
    <thead>
      <tr>
        <th>名称</th>
        <th style="width:110px;text-align:right">大小</th>
        <th style="width:155px">修改时间</th>
        <th style="width:155px;text-align:right">操作</th>
      </tr>
    </thead>
    <tbody id="tbody">
      {{if .HasParent}}
      <tr>
        <td colspan="4"><a class="name-link dir" href="{{.ParentHref}}">▸ .. (返回上级目录)</a></td>
      </tr>
      {{end}}
      {{range .Items}}
      <tr class="frow" data-name="{{.Name}}">
        <td>
          {{if .IsDir}}
            <a class="name-link dir" href="{{.RelHref}}">▸ {{.Name}}/</a>
          {{else}}
            <a class="name-link" href="{{.RelHref}}?dl=1">{{.Name}}</a>
          {{end}}
        </td>
        <td class="mono" style="text-align:right">{{.SizeHuman}}</td>
        <td class="mono">{{.ModTimeStr}}</td>
        <td>
          <div class="actions">
            {{if .IsDir}}
              <a class="btn" href="{{.RelHref}}?zip=1">ZIP</a>
            {{else}}
              <a class="btn" href="{{.RelHref}}?dl=1">下载</a>
              <button type="button" class="btn" onclick="copyCurl('{{.RelHref}}','{{.Name}}')">curl</button>
            {{end}}
          </div>
        </td>
      </tr>
      {{end}}
      {{if and (not .Items) (not .HasParent)}}
      <tr><td colspan="4" class="mono" style="text-align:center;padding:28px">当前共享目录为空</td></tr>
      {{end}}
    </tbody>
  </table>
</div>
<div class="toast" id="toast">已复制到剪贴板</div>
<script>
const curRel = {{.CurrentRel}};
const hintEl = document.getElementById('cliHint');
if (hintEl) {
  const base = location.origin + (curRel.endsWith('/') ? curRel : curRel + '/');
  hintEl.textContent = 'curl -T local.bin "' + base + 'local.bin"';
}
function filterRows(){
  const q = document.getElementById('q').value.toLowerCase();
  document.querySelectorAll('.frow').forEach(tr => {
    const n = (tr.getAttribute('data-name')||'').toLowerCase();
    tr.style.display = (!q || n.includes(q)) ? '' : 'none';
  });
}
function showToast(msg){
  const t = document.getElementById('toast');
  t.textContent = msg; t.style.display = 'block';
  setTimeout(()=>{ t.style.display = 'none'; }, 1800);
}
function copyCurl(relHref, name){
  const cmd = 'curl -fL "' + location.origin + relHref + '?dl=1" -o "' + name.replace(/"/g,'_') + '"';
  if (navigator.clipboard) {
    navigator.clipboard.writeText(cmd).then(()=>showToast('已复制 curl 下载命令'));
  } else {
    prompt('复制 curl 命令:', cmd);
  }
}
const dz = document.getElementById('dz');
if (dz) {
  ['dragenter','dragover'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.add('over'); }));
  ['dragleave','drop'].forEach(ev => dz.addEventListener(ev, e => { e.preventDefault(); dz.classList.remove('over'); }));
  dz.addEventListener('drop', e => {
    if (e.dataTransfer && e.dataTransfer.files.length) uploadFiles(e.dataTransfer.files);
  });
}
function uploadFiles(files){
  if (!files || !files.length) return;
  const fd = new FormData();
  for (let i = 0; i < files.length; i++) fd.append('files', files[i]);
  const box = document.getElementById('progBox');
  const bar = document.getElementById('progBar');
  const pctEl = document.getElementById('progPct');
  const txtEl = document.getElementById('progText');
  box.style.display = 'flex';
  const t0 = Date.now();
  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/__api/upload?ajax=1&dir=' + encodeURIComponent(curRel));
  xhr.upload.onprogress = e => {
    if (e.lengthComputable) {
      const pct = Math.round((e.loaded / e.total) * 100);
      const sec = Math.max(0.1, (Date.now() - t0) / 1000);
      const mbps = (e.loaded / 1048576 / sec).toFixed(1);
      bar.style.width = pct + '%';
      pctEl.textContent = pct + '% (' + mbps + ' MB/s)';
      txtEl.textContent = '正在上传 ' + files.length + ' 个文件…';
    }
  };
  xhr.onload = () => {
    if (xhr.status >= 200 && xhr.status < 300) location.reload();
    else { alert('上传失败: ' + xhr.responseText); box.style.display = 'none'; }
  };
  xhr.onerror = () => { alert('网络上传中断'); box.style.display = 'none'; };
  xhr.send(fd);
}
</script>
</body>
</html>`))
