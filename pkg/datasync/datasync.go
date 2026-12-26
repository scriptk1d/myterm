/**
 * @file datasync.go
 * @brief Peer IP HTTP(S) workspace data sync client, embedded LAN sync server, and zero-CGO Aliyun OSS / AWS S3 SigV4 cloud backup.
 * @ingroup datasync
 */
package datasync

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/vault"
)

const (
	DefaultPeerSyncPort = 9760
	DefaultPeerSyncPath = "/api/v1/myterm/sync"
	maxSyncBundleBytes  = 32 * 1024 * 1024
)

// SyncMode selects how myterm synchronizes or backs up workspace data.
type SyncMode string

const (
	ModePeerIP SyncMode = "peer_ip"
	ModeOSS    SyncMode = "oss"
)

// PeerSyncConfig configures pulling/pushing encrypted workspace data from a Peer IP or HTTP(S) sync server.
type PeerSyncConfig struct {
	Endpoint          string // e.g. "192.168.1.50", "192.168.1.50:9760", or "https://sync.internal/api/v1/myterm/sync"
	Token             string // Shared authentication secret (sent via replay-protected HMAC over HTTP, or Bearer over HTTPS)
	Passphrase        string // Client-side AES-256-GCM encryption passphrase
	AllowInsecureHTTP bool   // Explicit opt-in to send legacy cleartext headers or unencrypted bundles over non-loopback HTTP
}

func isLoopbackSyncHost(host string) bool {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func computeSyncAuthMAC(token, method, urlPath, ts, nonce, bodySHA256 string) string {
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write([]byte("myterm-sync-v2\n" + strings.ToUpper(method) + "\n" + urlPath + "\n" + ts + "\n" + nonce + "\n" + strings.ToLower(bodySHA256)))
	return hex.EncodeToString(mac.Sum(nil))
}

func attachPeerSyncAuthHeaders(req *http.Request, u *url.URL, cfg PeerSyncConfig, bodySHA256 string) error {
	tok := strings.TrimSpace(cfg.Token)
	if tok == "" {
		return nil
	}
	var nonceBuf [16]byte
	_, _ = rand.Read(nonceBuf[:])
	nonce := hex.EncodeToString(nonceBuf[:])
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	pathOnly := u.Path
	if pathOnly == "" {
		pathOnly = DefaultPeerSyncPath
	}
	req.Header.Set("X-Myterm-Timestamp", ts)
	req.Header.Set("X-Myterm-Nonce", nonce)
	req.Header.Set("X-Myterm-Auth-MAC", computeSyncAuthMAC(tok, req.Method, pathOnly, ts, nonce, bodySHA256))

	// Never transmit raw shared bearer token in cleartext over non-loopback HTTP unless explicitly opted in.
	if strings.EqualFold(u.Scheme, "https") || isLoopbackSyncHost(u.Hostname()) || cfg.AllowInsecureHTTP {
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("X-Myterm-Token", tok)
	}
	return nil
}

// OSSConfig configures zero-CGO Object Storage backup & restore (Aliyun OSS, AWS S3, MinIO, Tencent COS, R2).
type OSSConfig struct {
	Endpoint   string // e.g. "oss-cn-hangzhou.aliyuncs.com", "s3.ap-southeast-1.amazonaws.com", or "http://127.0.0.1:9000"
	Region     string // e.g. "ap-southeast-1" or "cn-hangzhou"
	Bucket     string // e.g. "myterm-backups"
	ObjectKey  string // e.g. "workstation/myterm-sync.mytermvault"
	AccessKey  string
	SecretKey  string
	AuthStyle  string // "aliyun" (OSS HMAC-SHA1) or "s3v4" (AWS4-HMAC-SHA256, default)
	PathStyle  bool   // true -> http(s)://endpoint/bucket/key (ideal for IP/MinIO); false -> http(s)://bucket.endpoint/key
	Passphrase string // Client-side AES-256-GCM envelope passphrase
}

// SyncResult reports telemetry from a pull or push operation.
type SyncResult struct {
	Direction   string
	EndpointURL string
	Bytes       int
	SHA256Short string
	Encrypted   bool
	Timestamp   string
}

// NormalizePeerSyncURL accepts a user-friendly bare IP ("10.0.0.12"), IP:Port ("10.0.0.12:9760"),
// or full HTTP(S) URL and returns a canonical sync endpoint URL.
func NormalizePeerSyncURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("datasync: peer IP or URL cannot be empty")
	}
	if !strings.Contains(s, "://") {
		// Bare IPv6, IPv4, or hostname without port -> attach DefaultPeerSyncPort
		if _, _, err := net.SplitHostPort(s); err != nil {
			if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
				s = net.JoinHostPort(strings.Trim(s, "[]"), fmt.Sprintf("%d", DefaultPeerSyncPort))
			} else if !strings.Contains(s, "/") && !strings.Contains(s, ":") {
				s = fmt.Sprintf("%s:%d", s, DefaultPeerSyncPort)
			}
		}
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("datasync: invalid peer endpoint %q", raw)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = DefaultPeerSyncPath
	}
	return u.String(), nil
}

// PullFromPeer fetches and decrypts a workspace Payload from a Peer IP / HTTP(S) sync server.
func PullFromPeer(ctx context.Context, cfg PeerSyncConfig, httpClient *http.Client) (vault.Payload, SyncResult, error) {
	fullURL, err := NormalizePeerSyncURL(cfg.Endpoint)
	if err != nil {
		return vault.Payload{}, SyncResult{}, err
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 12 * time.Second}
	}
	parsedU, _ := url.Parse(fullURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return vault.Payload{}, SyncResult{}, err
	}
	req.Header.Set("Accept", "application/octet-stream, application/json")
	if err := attachPeerSyncAuthHeaders(req, parsedU, cfg, ""); err != nil {
		return vault.Payload{}, SyncResult{}, err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return vault.Payload{}, SyncResult{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSyncBundleBytes))
	if err != nil {
		return vault.Payload{}, SyncResult{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return vault.Payload{}, SyncResult{}, fmt.Errorf("peer sync GET %s returned HTTP %d: %s", fullURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	payload, _, err := vault.ImportPortableBundle(body, cfg.Passphrase)
	if err != nil {
		return vault.Payload{}, SyncResult{}, fmt.Errorf("peer sync bundle decrypt failed: %w", err)
	}
	sum := sha256.Sum256(body)
	return payload, SyncResult{
		Direction:   "pull",
		EndpointURL: fullURL,
		Bytes:       len(body),
		SHA256Short: hex.EncodeToString(sum[:8]),
		Encrypted:   cfg.Passphrase != "",
		Timestamp:   time.Now().Format("15:04:05"),
	}, nil
}

// PushToPeer seals a workspace Payload into an encrypted portable bundle and uploads it to a Peer IP / HTTP(S) sync server.
func PushToPeer(ctx context.Context, cfg PeerSyncConfig, payload vault.Payload, httpClient *http.Client) (SyncResult, error) {
	fullURL, err := NormalizePeerSyncURL(cfg.Endpoint)
	if err != nil {
		return SyncResult{}, err
	}
	bundle, err := vault.ExportPortableBundle(payload, cfg.Passphrase, false)
	if err != nil {
		return SyncResult{}, err
	}
	sum := sha256.Sum256(bundle)
	sumHex := hex.EncodeToString(sum[:])

	if httpClient == nil {
		httpClient = &http.Client{Timeout: 12 * time.Second}
	}
	parsedU, _ := url.Parse(fullURL)
	if parsedU != nil && strings.EqualFold(parsedU.Scheme, "http") && !isLoopbackSyncHost(parsedU.Hostname()) && strings.TrimSpace(cfg.Passphrase) == "" && !cfg.AllowInsecureHTTP {
		return SyncResult{}, errors.New("datasync: refusing to push unencrypted vault bundle over plaintext non-loopback HTTP (set sync passphrase or HTTPS)")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fullURL, bytes.NewReader(bundle))
	if err != nil {
		return SyncResult{}, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Myterm-SHA256", sumHex)
	if err := attachPeerSyncAuthHeaders(req, parsedU, cfg, sumHex); err != nil {
		return SyncResult{}, err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return SyncResult{}, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SyncResult{}, fmt.Errorf("peer sync PUT %s returned HTTP %d: %s", fullURL, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return SyncResult{
		Direction:   "push",
		EndpointURL: fullURL,
		Bytes:       len(bundle),
		SHA256Short: sumHex[:16],
		Encrypted:   cfg.Passphrase != "",
		Timestamp:   time.Now().Format("15:04:05"),
	}, nil
}

// PeerSyncServer is an embeddable LAN HTTP sync daemon allowing peer workstations to pull/push `.mytermvault` snapshots by IP.
type PeerSyncServer struct {
	mu       sync.RWMutex
	ln       net.Listener
	srv      *http.Server
	bindAddr string
	token    string
	running  atomic.Bool

	replayMu    sync.Mutex
	seenNonces  map[string]int64

	pullCount atomic.Uint64
	pushCount atomic.Uint64

	exportFn func() ([]byte, error)
	importFn func([]byte) error
}

// NewPeerSyncServer constructs an embeddable LAN sync server.
func NewPeerSyncServer(exportFn func() ([]byte, error), importFn func([]byte) error) *PeerSyncServer {
	return &PeerSyncServer{
		seenNonces: make(map[string]int64),
		exportFn:   exportFn,
		importFn:   importFn,
	}
}

func (s *PeerSyncServer) checkAndRecordReplayNonce(tsStr, nonce string) bool {
	if len(nonce) < 16 || len(nonce) > 128 {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	now := time.Now().Unix()
	const maxSkewSec = 300
	if ts < now-maxSkewSec || ts > now+maxSkewSec {
		return false
	}
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	if s.seenNonces == nil {
		s.seenNonces = make(map[string]int64)
	}
	for k, exp := range s.seenNonces {
		if exp < now-maxSkewSec {
			delete(s.seenNonces, k)
		}
	}
	if _, dup := s.seenNonces[nonce]; dup {
		return false
	}
	if len(s.seenNonces) >= 4096 {
		return false
	}
	s.seenNonces[nonce] = ts
	return true
}

// Start binds the LAN sync HTTP daemon on bindAddr (defaulting to "127.0.0.1:9760").
// Non-loopback bindings strictly require a non-empty sharedToken.
func (s *PeerSyncServer) Start(bindAddr, sharedToken string) (string, error) {
	return s.StartWithOptionalTLS(bindAddr, sharedToken, "", "")
}

// StartWithOptionalTLS binds the sync server on bindAddr with optional TLS certificate/key files.
func (s *PeerSyncServer) StartWithOptionalTLS(bindAddr, sharedToken, certFile, keyFile string) (string, error) {
	s.Stop()
	if strings.TrimSpace(bindAddr) == "" {
		bindAddr = fmt.Sprintf("127.0.0.1:%d", DefaultPeerSyncPort)
	}
	host, _, splitErr := net.SplitHostPort(bindAddr)
	if splitErr != nil {
		return "", fmt.Errorf("datasync: invalid bind address %q: %w", bindAddr, splitErr)
	}
	if !isLoopbackSyncHost(host) && strings.TrimSpace(sharedToken) == "" {
		return "", errors.New("datasync: refusing to expose unauthenticated sync server on non-loopback address (configure a shared token)")
	}
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return "", err
	}

	mux := http.NewServeMux()
	handler := func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		expectedTok := strings.TrimSpace(s.token)
		expFn := s.exportFn
		impFn := s.importFn
		s.mu.RUnlock()

		var preReadBody []byte
		var bodyReadDone bool
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			var rErr error
			preReadBody, rErr = io.ReadAll(io.LimitReader(r.Body, maxSyncBundleBytes+1))
			if rErr != nil || len(preReadBody) == 0 || len(preReadBody) > maxSyncBundleBytes {
				http.Error(w, "invalid sync payload", http.StatusBadRequest)
				return
			}
			bodyReadDone = true
		}

		if expectedTok != "" {
			authOK := false
			gotMAC := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Myterm-Auth-MAC")))
			tsStr := strings.TrimSpace(r.Header.Get("X-Myterm-Timestamp"))
			nonce := strings.TrimSpace(r.Header.Get("X-Myterm-Nonce"))
			if gotMAC != "" && tsStr != "" && nonce != "" {
				bodyHex := ""
				if bodyReadDone {
					bs := sha256.Sum256(preReadBody)
					bodyHex = hex.EncodeToString(bs[:])
				}
				wantMAC := computeSyncAuthMAC(expectedTok, r.Method, r.URL.Path, tsStr, nonce, bodyHex)
				if subtle.ConstantTimeCompare([]byte(gotMAC), []byte(wantMAC)) == 1 && s.checkAndRecordReplayNonce(tsStr, nonce) {
					authOK = true
				}
			} else {
				got := strings.TrimSpace(r.Header.Get("X-Myterm-Token"))
				if got == "" {
					auth := strings.TrimSpace(r.Header.Get("Authorization"))
					if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
						got = strings.TrimSpace(auth[7:])
					}
				}
				hGot := sha256.Sum256([]byte(got))
				hWant := sha256.Sum256([]byte(expectedTok))
				if got != "" && subtle.ConstantTimeCompare(hGot[:], hWant[:]) == 1 {
					authOK = true
				}
			}
			if !authOK {
				http.Error(w, "unauthorized sync token", http.StatusUnauthorized)
				return
			}
		}

		switch r.Method {
		case http.MethodGet, http.MethodHead:
			if expFn == nil {
				http.Error(w, "export handler not configured", http.StatusServiceUnavailable)
				return
			}
			blob, err := expFn()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			sum := sha256.Sum256(blob)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Myterm-SHA256", hex.EncodeToString(sum[:]))
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			s.pullCount.Add(1)
			_, _ = w.Write(blob)

		case http.MethodPut, http.MethodPost:
			if impFn == nil {
				http.Error(w, "push import disabled on this host", http.StatusForbidden)
				return
			}
			raw := preReadBody
			if wantSHA := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Myterm-SHA256"))); wantSHA != "" {
				gotSum := sha256.Sum256(raw)
				gotHex := hex.EncodeToString(gotSum[:])
				if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantSHA)) != 1 {
					http.Error(w, "X-Myterm-SHA256 integrity check failed", http.StatusBadRequest)
					return
				}
			}
			if err := impFn(raw); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.pushCount.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
	mux.HandleFunc(DefaultPeerSyncPath, handler)
	mux.HandleFunc("/sync", handler)

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.mu.Lock()
	s.ln = ln
	s.srv = httpSrv
	s.bindAddr = ln.Addr().String()
	s.token = sharedToken
	s.running.Store(true)
	s.mu.Unlock()

	useTLS := strings.TrimSpace(certFile) != "" && strings.TrimSpace(keyFile) != ""
	go func() {
		if useTLS {
			_ = httpSrv.ServeTLS(ln, certFile, keyFile)
		} else {
			_ = httpSrv.Serve(ln)
		}
		s.running.Store(false)
	}()
	return ln.Addr().String(), nil
}

// Stop shuts down the LAN sync HTTP daemon cleanly.
func (s *PeerSyncServer) Stop() {
	s.mu.Lock()
	srv := s.srv
	ln := s.ln
	s.srv = nil
	s.ln = nil
	s.running.Store(false)
	s.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

// Running reports whether the embedded LAN sync server is active.
func (s *PeerSyncServer) Running() bool { return s.running.Load() }

// Addr returns the bound `ip:port` of the active LAN sync server.
func (s *PeerSyncServer) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.bindAddr
}

// Stats returns total pull and push requests served.
func (s *PeerSyncServer) Stats() (pulls, pushes uint64) {
	return s.pullCount.Load(), s.pushCount.Load()
}

// ============================================================================
// Zero-CGO Aliyun OSS (HMAC-SHA1) & AWS S3 Signature V4 Cloud Backup Client
// ============================================================================

func buildOSSObjectURL(cfg OSSConfig) (*url.URL, string, error) {
	ep := strings.TrimSpace(cfg.Endpoint)
	bucket := strings.TrimSpace(cfg.Bucket)
	objKey := strings.TrimLeft(strings.TrimSpace(cfg.ObjectKey), "/")
	if ep == "" || bucket == "" {
		return nil, "", fmt.Errorf("oss: endpoint and bucket are required")
	}
	if objKey == "" {
		objKey = "myterm/workspace-sync.mytermvault"
	}
	if !strings.Contains(ep, "://") {
		hostOnly := ep
		if h, _, err := net.SplitHostPort(ep); err == nil {
			hostOnly = h
		}
		if ip := net.ParseIP(strings.Trim(hostOnly, "[]")); ip != nil || hostOnly == "localhost" {
			ep = "http://" + ep
		} else {
			ep = "https://" + ep
		}
	}
	u, err := url.Parse(ep)
	if err != nil || u.Host == "" {
		return nil, "", fmt.Errorf("oss: invalid endpoint %q", cfg.Endpoint)
	}

	// Auto-force path-style when endpoint host is a raw IP or localhost
	hostNoPort := u.Hostname()
	usePathStyle := cfg.PathStyle || net.ParseIP(hostNoPort) != nil || hostNoPort == "localhost"
	if usePathStyle {
		u.Path = "/" + bucket + "/" + objKey
	} else {
		if !strings.HasPrefix(strings.ToLower(u.Host), strings.ToLower(bucket)+".") {
			u.Host = bucket + "." + u.Host
		}
		u.Path = "/" + objKey
	}
	canonicalResource := "/" + bucket + "/" + objKey
	return u, canonicalResource, nil
}

func signAliyunOSSRequest(req *http.Request, cfg OSSConfig, canonicalResource string, body []byte, now time.Time) {
	dateStr := now.UTC().Format(http.TimeFormat)
	contentType := req.Header.Get("Content-Type")
	contentMD5 := ""
	if len(body) > 0 {
		// Content-MD5 is optional in OSS V1; leave empty unless explicitly set
		contentMD5 = req.Header.Get("Content-MD5")
	}
	req.Header.Set("Date", dateStr)
	// StringToSign = VERB + "\n" + Content-MD5 + "\n" + Content-Type + "\n" + Date + "\n" + CanonicalizedOSSHeaders + CanonicalizedResource
	var ossHeaders []string
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-oss-") && len(vals) > 0 {
			ossHeaders = append(ossHeaders, lk+":"+strings.TrimSpace(vals[0]))
		}
	}
	sort.Strings(ossHeaders)
	canonOSS := ""
	if len(ossHeaders) > 0 {
		canonOSS = strings.Join(ossHeaders, "\n") + "\n"
	}
	stringToSign := strings.Join([]string{
		req.Method,
		contentMD5,
		contentType,
		dateStr,
		canonOSS + canonicalResource,
	}, "\n")

	mac := hmac.New(sha1.New, []byte(cfg.SecretKey))
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	req.Header.Set("Authorization", fmt.Sprintf("OSS %s:%s", strings.TrimSpace(cfg.AccessKey), sig))
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func signS3V4Request(req *http.Request, cfg OSSConfig, body []byte, now time.Time) {
	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	dateStamp := utc.Format("20060102")
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}

	payloadSum := sha256.Sum256(body)
	payloadHex := hex.EncodeToString(payloadSum[:])

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHex)

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		req.URL.Host, payloadHex, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHex,
	}, "\n")

	canonReqHash := sha256.Sum256([]byte(canonicalReq))
	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(canonReqHash[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+cfg.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sigHex := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authVal := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		strings.TrimSpace(cfg.AccessKey), credentialScope, signedHeaders, sigHex)
	req.Header.Set("Authorization", authVal)
}

// PushToOSS encrypts payload into a `.mytermvault` bundle and uploads it via PUT to Aliyun OSS / S3-compatible object storage.
func PushToOSS(ctx context.Context, cfg OSSConfig, payload vault.Payload, httpClient *http.Client) (SyncResult, error) {
	u, canonRes, err := buildOSSObjectURL(cfg)
	if err != nil {
		return SyncResult{}, err
	}
	bundle, err := vault.ExportPortableBundle(payload, cfg.Passphrase, false)
	if err != nil {
		return SyncResult{}, err
	}
	sum := sha256.Sum256(bundle)

	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u.String(), bytes.NewReader(bundle))
	if err != nil {
		return SyncResult{}, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	now := time.Now()
	if strings.EqualFold(cfg.AuthStyle, "aliyun") || strings.Contains(strings.ToLower(cfg.Endpoint), "aliyuncs.com") && cfg.AuthStyle == "" {
		signAliyunOSSRequest(req, cfg, canonRes, bundle, now)
	} else {
		signS3V4Request(req, cfg, bundle, now)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return SyncResult{}, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SyncResult{}, fmt.Errorf("OSS PUT %s returned HTTP %d: %s", u.String(), resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return SyncResult{
		Direction:   "oss_push",
		EndpointURL: u.String(),
		Bytes:       len(bundle),
		SHA256Short: hex.EncodeToString(sum[:8]),
		Encrypted:   cfg.Passphrase != "",
		Timestamp:   now.Format("15:04:05"),
	}, nil
}

// PullFromOSS downloads and decrypts a `.mytermvault` backup object from Aliyun OSS / S3-compatible object storage.
func PullFromOSS(ctx context.Context, cfg OSSConfig, httpClient *http.Client) (vault.Payload, SyncResult, error) {
	u, canonRes, err := buildOSSObjectURL(cfg)
	if err != nil {
		return vault.Payload{}, SyncResult{}, err
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return vault.Payload{}, SyncResult{}, err
	}

	now := time.Now()
	if strings.EqualFold(cfg.AuthStyle, "aliyun") || (strings.Contains(strings.ToLower(cfg.Endpoint), "aliyuncs.com") && cfg.AuthStyle == "") {
		signAliyunOSSRequest(req, cfg, canonRes, nil, now)
	} else {
		signS3V4Request(req, cfg, nil, now)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return vault.Payload{}, SyncResult{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSyncBundleBytes))
	if err != nil {
		return vault.Payload{}, SyncResult{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return vault.Payload{}, SyncResult{}, fmt.Errorf("OSS GET %s returned HTTP %d: %s", u.String(), resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	payload, _, err := vault.ImportPortableBundle(raw, cfg.Passphrase)
	if err != nil {
		return vault.Payload{}, SyncResult{}, fmt.Errorf("OSS bundle decrypt failed: %w", err)
	}
	sum := sha256.Sum256(raw)
	return payload, SyncResult{
		Direction:   "oss_pull",
		EndpointURL: u.String(),
		Bytes:       len(raw),
		SHA256Short: hex.EncodeToString(sum[:8]),
		Encrypted:   cfg.Passphrase != "",
		Timestamp:   now.Format("15:04:05"),
	}, nil
}
