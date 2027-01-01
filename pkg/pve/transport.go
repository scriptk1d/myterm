// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pve

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Transport abstracts how Proxmox VE API requests are delivered:
// direct HTTPS, in-memory SSH-tunneled HTTPS, or SSH pvesh JSON commands.
type Transport interface {
	Do(ctx context.Context, method, path string, params map[string]string, out any) error
	Mode() string
	Close() error
}

// HTTPTransport communicates with Proxmox VE's /api2/json REST API over HTTPS
// (either directly or through an injected DialContext such as an SSH tunnel).
type HTTPTransport struct {
	cfg        ConnectionConfig
	baseURL    string
	httpClient *http.Client
	mode       string

	authMu      sync.Mutex
	ticket      string
	csrfToken   string
	ticketObtAt time.Time
}

// NewHTTPTransport builds an HTTPS transport for Direct or SSH-tunneled PVE access.
func NewHTTPTransport(cfg ConnectionConfig) (*HTTPTransport, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, errors.New("pve: host is required")
	}
	baseURL := fmt.Sprintf("%s://%s:%d/api2/json", cfg.EffectiveScheme(), formatHostForURL(host), cfg.EffectivePort())
	tlsCfg := buildTLSConfig(cfg)

	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		MaxIdleConns:          8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: cfg.EffectiveTimeout(),
	}
	mode := "https"
	if cfg.DialContext != nil {
		tr.DialContext = cfg.DialContext
		mode = "ssh-tunnel"
	}

	return &HTTPTransport{
		cfg:     cfg,
		baseURL: baseURL,
		mode:    mode,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   cfg.EffectiveTimeout(),
		},
	}, nil
}

func formatHostForURL(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func buildTLSConfig(cfg ConnectionConfig) *tls.Config {
	pinned := NormalizeFingerprint(cfg.PinnedFingerprintSHA256)
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if pinned != "" {
		// Verify exact leaf certificate SHA-256 fingerprint (TOFU pinning).
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("pve: server presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			observed := strings.ToUpper(hex.EncodeToString(sum[:]))
			if observed != pinned {
				var subj string
				var notAfter time.Time
				if cert, err := x509.ParseCertificate(rawCerts[0]); err == nil {
					subj = cert.Subject.CommonName
					notAfter = cert.NotAfter
				}
				return &FingerprintMismatchError{
					Host:     cfg.Host,
					Expected: pinned,
					Observed: observed,
					Subject:  subj,
					NotAfter: notAfter,
				}
			}
			return nil
		}
		return tlsCfg
	}
	if cfg.InsecureSkipVerify {
		tlsCfg.InsecureSkipVerify = true
	}
	return tlsCfg
}

// Mode returns "https" or "ssh-tunnel".
func (t *HTTPTransport) Mode() string { return t.mode }

// HTTPClient exposes the configured underlying http.Client (used by WebSocket dialers).
func (t *HTTPTransport) HTTPClient() *http.Client { return t.httpClient }

// AuthHeaders returns the HTTP headers required to authenticate an HTTP or WebSocket upgrade request.
func (t *HTTPTransport) AuthHeaders(ctx context.Context) (http.Header, error) {
	h := make(http.Header)
	switch t.cfg.AuthMode {
	case AuthAPIToken:
		if strings.TrimSpace(t.cfg.TokenID) == "" || strings.TrimSpace(t.cfg.TokenSecret) == "" {
			return nil, errors.New("pve: API token ID and secret are required")
		}
		h.Set("Authorization", fmt.Sprintf("PVEAPIToken=%s=%s", strings.TrimSpace(t.cfg.TokenID), strings.TrimSpace(t.cfg.TokenSecret)))
	case AuthPassword, "":
		ticket, csrf, err := t.ensureTicket(ctx, false)
		if err != nil {
			return nil, err
		}
		h.Set("Cookie", "PVEAuthCookie="+ticket)
		if csrf != "" {
			h.Set("CSRFPreventionToken", csrf)
		}
	default:
		return nil, fmt.Errorf("pve: unsupported HTTP auth mode %q", t.cfg.AuthMode)
	}
	return h, nil
}

// Do executes a PVE /api2/json request and decodes the "data" envelope into out.
func (t *HTTPTransport) Do(ctx context.Context, method, path string, params map[string]string, out any) error {
	err := t.doOnce(ctx, method, path, params, out, false)
	if err != nil && t.cfg.AuthMode == AuthPassword {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
			return t.doOnce(ctx, method, path, params, out, true)
		}
	}
	return err
}

func (t *HTTPTransport) doOnce(ctx context.Context, method, path string, params map[string]string, out any, forceRefresh bool) error {
	cleanPath := "/" + strings.TrimPrefix(strings.TrimSpace(path), "/")
	endpoint := t.baseURL + cleanPath

	var body io.Reader
	var contentType string
	method = strings.ToUpper(strings.TrimSpace(method))

	if len(params) > 0 {
		form := url.Values{}
		for k, v := range params {
			form.Set(k, v)
		}
		if method == http.MethodGet || method == http.MethodDelete {
			if strings.Contains(endpoint, "?") {
				endpoint += "&" + form.Encode()
			} else {
				endpoint += "?" + form.Encode()
			}
		} else {
			body = strings.NewReader(form.Encode())
			contentType = "application/x-www-form-urlencoded"
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	if t.cfg.AuthMode == AuthAPIToken {
		if strings.TrimSpace(t.cfg.TokenID) == "" || strings.TrimSpace(t.cfg.TokenSecret) == "" {
			return errors.New("pve: API token ID and secret are required")
		}
		req.Header.Set("Authorization", fmt.Sprintf("PVEAPIToken=%s=%s", strings.TrimSpace(t.cfg.TokenID), strings.TrimSpace(t.cfg.TokenSecret)))
	} else {
		ticket, csrf, tErr := t.ensureTicket(ctx, forceRefresh)
		if tErr != nil {
			return tErr
		}
		req.Header.Set("Cookie", "PVEAuthCookie="+ticket)
		if method != http.MethodGet && csrf != "" {
			req.Header.Set("CSRFPreventionToken", csrf)
		}
	}

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(resp.Status)
		var errEnv struct {
			Message string            `json:"message"`
			Errors  map[string]string `json:"errors"`
		}
		if json.Unmarshal(rawBody, &errEnv) == nil {
			if errEnv.Message != "" {
				msg = strings.TrimSpace(errEnv.Message)
			} else if len(errEnv.Errors) > 0 {
				parts := make([]string, 0, len(errEnv.Errors))
				for k, v := range errEnv.Errors {
					parts = append(parts, k+": "+v)
				}
				sort.Strings(parts)
				msg = strings.Join(parts, "; ")
			}
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Method:     method,
			Path:       cleanPath,
			Message:    msg,
		}
	}

	if out == nil || len(rawBody) == 0 {
		return nil
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rawBody, &envelope); err != nil {
		return fmt.Errorf("pve: decode envelope for %s %s: %w", method, cleanPath, err)
	}
	if len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return fmt.Errorf("pve: decode data for %s %s: %w", method, cleanPath, err)
	}
	return nil
}

func (t *HTTPTransport) ensureTicket(ctx context.Context, forceRefresh bool) (string, string, error) {
	t.authMu.Lock()
	defer t.authMu.Unlock()

	if !forceRefresh && t.ticket != "" && time.Since(t.ticketObtAt) < 90*time.Minute {
		return t.ticket, t.csrfToken, nil
	}
	if strings.TrimSpace(t.cfg.Username) == "" || t.cfg.Password == "" {
		return "", "", errors.New("pve: username and password are required for ticket auth")
	}

	form := url.Values{}
	form.Set("username", strings.TrimSpace(t.cfg.Username))
	form.Set("password", t.cfg.Password)
	if strings.TrimSpace(t.cfg.OTP) != "" {
		form.Set("otp", strings.TrimSpace(t.cfg.OTP))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.baseURL+"/access/ticket", strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", &APIError{
			StatusCode: resp.StatusCode,
			Method:     http.MethodPost,
			Path:       "/access/ticket",
			Message:    strings.TrimSpace(resp.Status),
		}
	}

	var env struct {
		Data struct {
			Ticket              string `json:"ticket"`
			CSRFPreventionToken string `json:"CSRFPreventionToken"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawBody, &env); err != nil {
		return "", "", fmt.Errorf("pve: decode ticket response: %w", err)
	}
	if env.Data.Ticket == "" {
		return "", "", errors.New("pve: authentication succeeded but ticket was empty")
	}
	t.ticket = env.Data.Ticket
	t.csrfToken = env.Data.CSRFPreventionToken
	t.ticketObtAt = time.Now()
	return t.ticket, t.csrfToken, nil
}

// Close closes idle HTTP connections.
func (t *HTTPTransport) Close() error {
	if t.httpClient != nil {
		t.httpClient.CloseIdleConnections()
	}
	return nil
}

// PVEShellTransport executes Proxmox VE API calls over an existing SSH session
// using "pvesh <verb> <path> --output-format json", requiring no API token or
// port 8006 exposure.
type PVEShellTransport struct {
	cfg            ConnectionConfig
	mu             sync.Mutex
	autoSudoNoPass bool
}

// NewPVEShellTransport constructs an SSH pvesh transport.
func NewPVEShellTransport(cfg ConnectionConfig) (*PVEShellTransport, error) {
	if cfg.SSHExec == nil && cfg.SSHExecWithStdin == nil {
		return nil, errors.New("pve: SSH exec callback is required for ssh-pvesh mode")
	}
	return &PVEShellTransport{cfg: cfg}, nil
}

// Mode returns "ssh-pvesh".
func (t *PVEShellTransport) Mode() string { return "ssh-pvesh" }

func isPVEElevationError(text string) bool {
	lower := strings.ToLower(text)
	for _, kw := range []string{
		"ipcc_send_rec",
		"permission denied",
		"permission check failed",
		"operation not permitted",
		"must be root",
		"not root",
		"root privileges",
		"requires root",
		"a password is required",
		"a terminal is required to read the password",
		"unable to load access control list",
		"not in the sudoers",
		"sudo: a password is required",
		"sudo: a terminal is required",
		"403 permission check failed",
		"401 authentication failure",
		"401 permission denied",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func (t *PVEShellTransport) runOnce(ctx context.Context, verb, cleanPath string, params map[string]string, useSudo bool, sudoPass string) (string, error) {
	var parts []string
	if useSudo {
		if sudoPass != "" && t.cfg.SSHExecWithStdin != nil {
			parts = append(parts, "sudo", "-S", "-p", "''")
		} else {
			parts = append(parts, "sudo", "-n")
		}
	} else {
		parts = append(parts, "LC_ALL=C")
	}
	parts = append(parts, "pvesh", verb, shellQuote(cleanPath), "--output-format", "json")

	if len(params) > 0 {
		keys := make([]string, 0, len(params))
		for k := range params {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !isSafeParamKey(k) {
				return "", fmt.Errorf("pve: invalid parameter key %q", k)
			}
			parts = append(parts, "--"+k, shellQuote(params[k]))
		}
	}

	cmd := strings.Join(parts, " ")
	if useSudo && sudoPass != "" && t.cfg.SSHExecWithStdin != nil {
		if t.cfg.ElevationMode == "su" {
			acct := strings.TrimSpace(t.cfg.SuAccount)
			if acct == "" {
				acct = "root"
			}
			// Build plain pvesh command without sudo prefix for su execution
			rawCmd := strings.Join(parts[4:], " ")
			inner := fmt.Sprintf("su - %s -s /bin/sh -c %s", shellQuote(acct), shellQuote("LC_ALL=C "+rawCmd))
			cmd = fmt.Sprintf(`if command -v script >/dev/null 2>&1; then script -qec %s /dev/null; else %s; fi`, shellQuote(inner), inner)
		}
		return t.cfg.SSHExecWithStdin(ctx, cmd, sudoPass+"\n")
	}
	if t.cfg.SSHExec != nil {
		return t.cfg.SSHExec(ctx, cmd)
	}
	return t.cfg.SSHExecWithStdin(ctx, cmd, "")
}

// Do maps an HTTP-style API call onto "pvesh <get|create|set|delete> <path> --output-format json".
// When a non-root SSH user encounters a Proxmox privilege error (such as ipcc_send_rec or
// permission denied), Do automatically attempts passwordless "sudo -n" once before returning
// ErrElevationRequired so the UI can prompt for a sudo password.
func (t *PVEShellTransport) Do(ctx context.Context, method, path string, params map[string]string, out any) error {
	verb, err := httpMethodToPveshVerb(method)
	if err != nil {
		return err
	}
	cleanPath := "/" + strings.TrimPrefix(strings.TrimSpace(path), "/")

	t.mu.Lock()
	useSudo := t.cfg.UseSudo || t.autoSudoNoPass
	sudoPass := t.cfg.SudoPassword
	t.mu.Unlock()

	rawOut, err := t.runOnce(ctx, verb, cleanPath, params, useSudo, sudoPass)

	needsElev := false
	if err != nil && isPVEElevationError(err.Error()+" "+rawOut) {
		needsElev = true
	} else if err == nil && out != nil && isPVEElevationError(rawOut) {
		// Non-root pvesh may print ipcc_send_rec/permission errors before exiting.
		if decErr := decodeFirstJSONValue(rawOut, out); decErr != nil {
			needsElev = true
		}
	}

	if needsElev && !useSudo {
		// Never auto-retry mutating verbs (POST/create, PUT/set, DELETE/delete) without explicit user elevation.
		if verb != "get" {
			msg := truncateForError(rawOut, 180)
			if err != nil && strings.TrimSpace(err.Error()) != "" {
				msg = strings.TrimSpace(err.Error())
			}
			return fmt.Errorf("%w: %s", ErrElevationRequired, msg)
		}
		// Transparently try passwordless sudo (-n) once on idempotent GET requests before prompting the user.
		sudoOut, sudoErr := t.runOnce(ctx, verb, cleanPath, params, true, "")
		if sudoErr == nil && (out == nil || decodeFirstJSONValue(sudoOut, out) == nil) {
			t.mu.Lock()
			t.autoSudoNoPass = true
			t.mu.Unlock()
			return nil
		}
		msg := truncateForError(rawOut, 180)
		if err != nil {
			msg = strings.TrimSpace(err.Error())
		}
		if sudoErr != nil && strings.TrimSpace(sudoErr.Error()) != "" {
			msg = strings.TrimSpace(sudoErr.Error())
		}
		return fmt.Errorf("%w: %s", ErrElevationRequired, msg)
	}

	if err != nil {
		if isPVEElevationError(err.Error() + " " + rawOut) {
			return fmt.Errorf("%w: %v", ErrElevationRequired, err)
		}
		return &APIError{
			Method:  method,
			Path:    cleanPath,
			Message: strings.TrimSpace(err.Error()),
		}
	}

	if out == nil {
		return nil
	}
	if err := decodeFirstJSONValue(rawOut, out); err != nil {
		if isPVEElevationError(rawOut) {
			return fmt.Errorf("%w: %s", ErrElevationRequired, truncateForError(rawOut, 180))
		}
		// pvesh create/delete may return a bare UPID string without JSON quotes.
		if sp, ok := out.(*string); ok {
			*sp = strings.TrimSpace(rawOut)
			return nil
		}
		return fmt.Errorf("pve: decode pvesh output for %s %s: %w (raw=%q)", method, cleanPath, err, truncateForError(rawOut, 180))
	}
	return nil
}

// Close is a no-op because PVEShellTransport borrows the caller's SSH session.
func (t *PVEShellTransport) Close() error { return nil }

// DetectPVEOverSSH probes whether a remote SSH host is a Proxmox VE node.
// It returns (true, versionString) when /usr/bin/pvesh and /etc/pve exist.
func DetectPVEOverSSH(ctx context.Context, execFn func(context.Context, string) (string, error)) (bool, string) {
	if execFn == nil {
		return false, ""
	}
	out, err := execFn(ctx, `if [ -x /usr/bin/pvesh ] && [ -d /etc/pve ]; then if command -v pveversion >/dev/null 2>&1; then pveversion 2>/dev/null; else echo "pve-detected"; fi; fi`)
	if err != nil {
		return false, ""
	}
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return false, ""
	}
	return true, trimmed
}

func httpMethodToPveshVerb(method string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet:
		return "get", nil
	case http.MethodPost:
		return "create", nil
	case http.MethodPut:
		return "set", nil
	case http.MethodDelete:
		return "delete", nil
	default:
		return "", fmt.Errorf("pve: unsupported pvesh method %q", method)
	}
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isSafeParamKey(k string) bool {
	if k == "" {
		return false
	}
	for _, r := range k {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// extractJSONPayload trims non-JSON preamble lines (such as MOTD or sudo prompts)
// before the first JSON value token.
var ansiEscapeRE = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

func stripANSI(s string) string {
	return ansiEscapeRE.ReplaceAllString(s, "")
}

func truncateForError(s string, maxLen int) string {
	s = strings.TrimSpace(stripANSI(s))
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func extractJSONPayload(raw string) string {
	s := strings.TrimSpace(stripANSI(raw))
	if s == "" {
		return ""
	}
	if s[0] == '{' || s[0] == '[' || s[0] == '"' {
		return s
	}
	idxObj := strings.IndexByte(s, '{')
	idxArr := strings.IndexByte(s, '[')
	start := -1
	if idxObj >= 0 && (idxArr < 0 || idxObj < idxArr) {
		start = idxObj
	} else if idxArr >= 0 {
		start = idxArr
	}
	if start >= 0 {
		return strings.TrimSpace(s[start:])
	}
	return s
}

// decodeFirstJSONValue decodes the first valid top-level JSON value from raw
// while safely ignoring non-JSON preamble lines (MOTD, sudo prompts) and any
// trailing informational lines (such as "info: ..." or "200 OK") emitted by pvesh.
func decodeFirstJSONValue(raw string, out any) error {
	trimmed := extractJSONPayload(raw)
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	err := dec.Decode(out)
	if err == nil {
		return nil
	}
	// Retry at most 16 subsequent line-leading or token-start '{' / '[' offsets in linear time.
	const maxFallbackAttempts = 16
	attempts := 0
	atLineLead := false
	for offset := 1; offset < len(trimmed) && attempts < maxFallbackAttempts; offset++ {
		ch := trimmed[offset]
		if trimmed[offset-1] == '\n' || trimmed[offset-1] == '\r' {
			atLineLead = true
		}
		if atLineLead && (ch == ' ' || ch == '\t') {
			continue
		}
		if ch == '{' || ch == '[' {
			if atLineLead || attempts < 4 {
				attempts++
				subDec := json.NewDecoder(strings.NewReader(trimmed[offset:]))
				if subErr := subDec.Decode(out); subErr == nil {
					return nil
				}
			}
		}
		atLineLead = false
	}
	return err
}
