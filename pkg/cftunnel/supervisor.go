/**
 * @file supervisor.go
 * @brief Lightweight multi-instance `cloudflared` penetration tunnel supervisor supporting zero-account
 *        Quick Tunnels (`https://<subdomain>.trycloudflare.com`), lightweight Connector Token Tunnels
 *        (`TUNNEL_TOKEN` env isolation), and live Prometheus `/metrics` HA/edge telemetry scraping.
 * @ingroup cftunnel
 */
package cftunnel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TunnelMode selects how `cloudflared` establishes its outbound edge connection to Cloudflare.
type TunnelMode string

const (
	ModeQuick TunnelMode = "quick" // Zero-account instant tunnel (`*.trycloudflare.com`)
	ModeToken TunnelMode = "token" // Connector token (`TUNNEL_TOKEN` env isolation)
)

// TunnelConfig specifies parameters for launching one `cloudflared` origin penetration tunnel.
type TunnelConfig struct {
	ID             string
	Name           string
	Mode           TunnelMode
	BinaryPath     string
	OriginURL      string // For ModeQuick, e.g. "http://127.0.0.1:8799", "tcp://127.0.0.1:22"
	TunnelToken    string // For ModeToken (passed via TUNNEL_TOKEN env var, never argv!)
	Protocol       string // "auto", "quic", "http2"
	EdgeIPVersion  string // "auto", "4", "6" (`--edge-ip-version`)
	PostQuantum    bool   // `--post-quantum` ML-KEM post-quantum edge encryption
	NoTLSVerify    bool   // `--no-tls-verify` for local self-signed HTTPS origins
	HTTPHostHeader string // `--http-host-header` override
	AllowedMail    string // Optional comma-separated emails/wildcards for Quick Tunnel OTP auth (`--allowed-mail`)
	MetricsAddr    string // Optional explicit metrics bind; defaults to an ephemeral `127.0.0.1:<port>`
}

// MetricsSummary holds parsed live connector health from `cloudflared`'s Prometheus `/metrics` endpoint.
type MetricsSummary struct {
	HAConnections int
	EdgeLocations []string
	TotalRequests uint64
	ActiveStreams int
	RequestErrors uint64
}

// TunnelSnapshot provides an immutable UI-safe status snapshot of a managed `cloudflared` tunnel.
type TunnelSnapshot struct {
	ID            string
	Name          string
	Mode          TunnelMode
	OriginURL     string
	PublicURL     string
	Status        string // "starting", "online", "degraded", "error", "stopped"
	MetricsAddr   string
	HAConnections int
	EdgeLocations []string
	TotalRequests uint64
	ActiveStreams int
	RequestErrors uint64
	StartedAt     time.Time
	LastError     string
	RecentLogs    []string
}

var (
	quickTunnelURLRe = regexp.MustCompile(`https://[a-zA-Z0-9-]+\.trycloudflare\.com`)
	edgeLocationRe   = regexp.MustCompile(`^cloudflared_tunnel_server_locations\{[^}]*edge_location="([^"]+)"[^}]*\}\s+([0-9.]+)`)
)

// ExtractCleanTunnelToken strips surrounding quotes or CLI command prefixes (such as
// `cloudflared tunnel run --token <eyJ...>` or `service install <eyJ...>`) from a pasted token string.
func ExtractCleanTunnelToken(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, "--token"); idx >= 0 {
		after := strings.TrimSpace(s[idx+len("--token"):])
		after = strings.TrimLeft(after, "=")
		after = strings.TrimSpace(after)
		if fields := strings.Fields(after); len(fields) > 0 {
			s = fields[0]
		}
	} else if strings.Contains(s, " ") {
		fields := strings.Fields(s)
		if len(fields) > 0 {
			s = fields[len(fields)-1]
		}
	}
	return strings.TrimSpace(strings.Trim(s, `"'`))
}

// ParseQuickTunnelURL extracts a `https://<words>.trycloudflare.com` public URL from a `cloudflared` log line
// (explicitly ignoring `https://api.trycloudflare.com`).
func ParseQuickTunnelURL(line string) string {
	for _, m := range quickTunnelURLRe.FindAllString(line, -1) {
		low := strings.ToLower(m)
		if low == "https://api.trycloudflare.com" {
			continue
		}
		return m
	}
	return ""
}

// ParsePrometheusMetrics parses `cloudflared` Prometheus text exposition format for HA connections, edge colos, and request counters.
func ParsePrometheusMetrics(body string) MetricsSummary {
	var sum MetricsSummary
	locSet := make(map[string]bool)
	var activeStreams float64
	var activeTCP float64

	for _, rawLine := range strings.Split(body, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := edgeLocationRe.FindStringSubmatch(line); len(m) == 3 {
			val, _ := strconv.ParseFloat(m[2], 64)
			if val >= 1.0 && m[1] != "" {
				locSet[m[1]] = true
			}
			continue
		}
		metricName, valStr := splitMetricLine(line)
		if metricName == "" || valStr == "" {
			continue
		}
		val, err := strconv.ParseFloat(valStr, 64)
		if err != nil {
			continue
		}
		switch metricName {
		case "cloudflared_tunnel_ha_connections":
			sum.HAConnections = int(val)
		case "cloudflared_tunnel_total_requests":
			if val > 0 {
				sum.TotalRequests = uint64(val)
			}
		case "cloudflared_tunnel_request_errors":
			if val > 0 {
				sum.RequestErrors = uint64(val)
			}
		case "cloudflared_tunnel_concurrent_requests_per_tunnel":
			if val > 0 {
				activeStreams += val
			}
		case "cloudflared_tcp_active_sessions":
			if val > 0 {
				activeTCP += val
			}
		}
	}

	sum.ActiveStreams = int(activeStreams + activeTCP)
	for k := range locSet {
		sum.EdgeLocations = append(sum.EdgeLocations, k)
	}
	sort.Strings(sum.EdgeLocations)
	return sum
}

func splitMetricLine(line string) (name string, value string) {
	if braceIdx := strings.IndexByte(line, '{'); braceIdx >= 0 {
		endBrace := strings.LastIndexByte(line, '}')
		if endBrace < braceIdx {
			return "", ""
		}
		return strings.TrimSpace(line[:braceIdx]), strings.TrimSpace(line[endBrace+1:])
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", ""
	}
	return fields[0], fields[1]
}

type managedTunnel struct {
	cfg         TunnelConfig
	cmd         *exec.Cmd
	cancel      context.CancelFunc
	metricsAddr string

	mu        sync.RWMutex
	publicURL string
	status    string
	metrics   MetricsSummary
	startedAt time.Time
	lastErr   string
	logs      []string
}

func (t *managedTunnel) appendLog(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	if rawTok := strings.TrimSpace(t.cfg.TunnelToken); len(rawTok) >= 8 {
		if strings.Contains(line, rawTok) {
			line = strings.ReplaceAll(line, rawTok, "[REDACTED-TUNNEL-TOKEN]")
		}
		if cleanTok := ExtractCleanTunnelToken(rawTok); len(cleanTok) >= 8 && strings.Contains(line, cleanTok) {
			line = strings.ReplaceAll(line, cleanTok, "[REDACTED-TUNNEL-TOKEN]")
		}
	}

	t.mu.Lock()
	if u := ParseQuickTunnelURL(line); u != "" && t.publicURL == "" {
		t.publicURL = u
		if t.status == "starting" {
			t.status = "online"
		}
	}
	if strings.Contains(line, "Registered tunnel connection") && t.status == "starting" {
		t.status = "online"
	}
	if len(t.logs) >= 120 {
		t.logs = append([]string{}, t.logs[len(t.logs)-119:]...)
	}
	t.logs = append(t.logs, line)
	t.mu.Unlock()
}

func (t *managedTunnel) snapshot() TunnelSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	logsCopy := make([]string, len(t.logs))
	copy(logsCopy, t.logs)
	locsCopy := make([]string, len(t.metrics.EdgeLocations))
	copy(locsCopy, t.metrics.EdgeLocations)
	return TunnelSnapshot{
		ID:            t.cfg.ID,
		Name:          t.cfg.Name,
		Mode:          t.cfg.Mode,
		OriginURL:     t.cfg.OriginURL,
		PublicURL:     t.publicURL,
		Status:        t.status,
		MetricsAddr:   t.metricsAddr,
		HAConnections: t.metrics.HAConnections,
		EdgeLocations: locsCopy,
		TotalRequests: t.metrics.TotalRequests,
		ActiveStreams: t.metrics.ActiveStreams,
		RequestErrors: t.metrics.RequestErrors,
		StartedAt:     t.startedAt,
		LastError:     t.lastErr,
		RecentLogs:    logsCopy,
	}
}

// Manager supervises concurrent `cloudflared` origin penetration tunnels and client-side Cloudflare Access WebSocket bridges.
type Manager struct {
	mu       sync.RWMutex
	tunnels  map[string]*managedTunnel
	bridges  map[string]*accessBridge
	seq      atomic.Uint64
	onChange func()
}

// NewManager creates a thread-safe Cloudflare Tunnel & Access Bridge supervisor.
func NewManager(onChange func()) *Manager {
	return &Manager{
		tunnels:  make(map[string]*managedTunnel),
		bridges:  make(map[string]*accessBridge),
		onChange: onChange,
	}
}

func (m *Manager) notify() {
	if m != nil && m.onChange != nil {
		m.onChange()
	}
}

func allocateLocalMetricsAddr() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "127.0.0.1:20249"
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// BuildTunnelCommandArgs constructs the CLI argument list and extra environment variables for `cloudflared`.
// Secret Zero-Trust tokens are passed via `TUNNEL_TOKEN` in `extraEnv` so they never appear in OS process command-line listings.
func BuildTunnelCommandArgs(cfg TunnelConfig, metricsAddr string) (args []string, extraEnv []string, err error) {
	args = []string{"tunnel", "--no-autoupdate"}
	if metricsAddr != "" {
		args = append(args, "--metrics", metricsAddr)
	}
	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto == "quic" || proto == "http2" || proto == "auto" {
		args = append(args, "--protocol", proto)
	}
	edgeIP := strings.ToLower(strings.TrimSpace(cfg.EdgeIPVersion))
	if edgeIP == "4" || edgeIP == "6" {
		args = append(args, "--edge-ip-version", edgeIP)
	}
	if cfg.PostQuantum {
		args = append(args, "--post-quantum")
	}

	mode := cfg.Mode
	if mode == "" {
		mode = ModeQuick
	}

	switch mode {
	case ModeQuick:
		origin := strings.TrimSpace(cfg.OriginURL)
		if origin == "" {
			return nil, nil, errors.New("cftunnel: local origin URL is required for Quick Tunnel (e.g. http://127.0.0.1:8799)")
		}
		if !strings.Contains(origin, "://") {
			origin = "http://" + origin
		}
		if cfg.NoTLSVerify {
			args = append(args, "--no-tls-verify")
		}
		if hdr := strings.TrimSpace(cfg.HTTPHostHeader); hdr != "" {
			args = append(args, "--http-host-header", hdr)
		}
		for _, mail := range strings.Split(cfg.AllowedMail, ",") {
			mail = strings.TrimSpace(mail)
			if mail != "" {
				args = append(args, "--allowed-mail", mail)
			}
		}
		args = append(args, "--url", origin)
		return args, extraEnv, nil

	case ModeToken:
		tok := ExtractCleanTunnelToken(cfg.TunnelToken)
		if tok == "" {
			return nil, nil, errors.New("cftunnel: tunnel token is required for Token Tunnel mode")
		}
		args = append(args, "run")
		extraEnv = append(extraEnv, "TUNNEL_TOKEN="+tok)
		return args, extraEnv, nil

	default:
		return nil, nil, fmt.Errorf("cftunnel: unknown tunnel mode %q", mode)
	}
}

// StartTunnel launches and supervises a `cloudflared` penetration tunnel, returning its assigned tunnel ID.
func (m *Manager) StartTunnel(cfg TunnelConfig) (string, error) {
	binInfo := DetectBinary(cfg.BinaryPath)
	if !binInfo.Found {
		return "", errors.New("cftunnel: cloudflared binary not found; click 'Auto-Install' or specify binary path")
	}

	if strings.TrimSpace(cfg.ID) == "" {
		cfg.ID = fmt.Sprintf("cf-%d", m.seq.Add(1))
	}
	if cfg.Mode == "" {
		cfg.Mode = ModeQuick
	}
	if strings.TrimSpace(cfg.OriginURL) != "" && !strings.Contains(cfg.OriginURL, "://") {
		cfg.OriginURL = "http://" + strings.TrimSpace(cfg.OriginURL)
	}
	if strings.TrimSpace(cfg.Name) == "" {
		switch cfg.Mode {
		case ModeToken:
			cfg.Name = "Zero-Trust Token Tunnel"
		default:
			cfg.Name = "Quick · " + cfg.OriginURL
		}
	}

	m.StopTunnel(cfg.ID)

	metricsAddr := strings.TrimSpace(cfg.MetricsAddr)
	if metricsAddr == "" {
		metricsAddr = allocateLocalMetricsAddr()
	}

	args, extraEnv, err := BuildTunnelCommandArgs(cfg, metricsAddr)
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, binInfo.Path, args...)
	hideConsoleWindow(cmd)
	cmd.Env = append(os.Environ(), extraEnv...)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return "", err
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return "", err
	}

	if err := cmd.Start(); err != nil {
		cancel()
		return "", err
	}

	mt := &managedTunnel{
		cfg:         cfg,
		cmd:         cmd,
		cancel:      cancel,
		metricsAddr: metricsAddr,
		status:      "starting",
		startedAt:   time.Now(),
	}

	m.mu.Lock()
	m.tunnels[cfg.ID] = mt
	m.mu.Unlock()
	m.notify()

	scanPipe := func(r io.Reader) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 16*1024), 256*1024)
		for sc.Scan() {
			mt.appendLog(sc.Text())
			m.notify()
		}
	}
	go scanPipe(stdoutPipe)
	go scanPipe(stderrPipe)
	go m.pollMetricsLoop(ctx, mt)

	go func() {
		waitErr := cmd.Wait()
		cancel()
		mt.mu.Lock()
		if ctx.Err() == nil && waitErr != nil {
			mt.status = "error"
			mt.lastErr = waitErr.Error()
		} else if mt.status != "error" {
			mt.status = "stopped"
		}
		mt.mu.Unlock()
		m.notify()
	}()

	return cfg.ID, nil
}

func (m *Manager) pollMetricsLoop(ctx context.Context, mt *managedTunnel) {
	cli := &http.Client{Timeout: 1200 * time.Millisecond}
	ticker := time.NewTicker(1200 * time.Millisecond)
	defer ticker.Stop()

	metricsURL := "http://" + mt.metricsAddr + "/metrics"
	userHostURL := "http://" + mt.metricsAddr + "/quicktunnel"

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL, nil)
		if err == nil {
			if resp, rErr := cli.Do(req); rErr == nil {
				raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK && len(raw) > 0 {
					parsed := ParsePrometheusMetrics(string(raw))
					mt.mu.Lock()
					mt.metrics = parsed
					if parsed.HAConnections > 0 && (mt.status == "starting" || mt.status == "degraded") {
						if mt.cfg.Mode != ModeQuick || mt.publicURL != "" {
							mt.status = "online"
						}
					}
					mt.mu.Unlock()
					m.notify()
				}
			}
		}

		mt.mu.RLock()
		needQuickURL := mt.cfg.Mode == ModeQuick && mt.publicURL == ""
		mt.mu.RUnlock()
		if needQuickURL {
			if qReq, qErr := http.NewRequestWithContext(ctx, http.MethodGet, userHostURL, nil); qErr == nil {
				if qResp, dErr := cli.Do(qReq); dErr == nil {
					qRaw, _ := io.ReadAll(io.LimitReader(qResp.Body, 8192))
					_ = qResp.Body.Close()
					if u := ParseQuickTunnelURL(string(qRaw)); u != "" {
						mt.mu.Lock()
						if mt.publicURL == "" {
							mt.publicURL = u
							mt.status = "online"
						}
						mt.mu.Unlock()
						m.notify()
					}
				}
			}
		}
	}
}

// StopTunnel terminates a running `cloudflared` tunnel by ID and removes it from active tracking.
func (m *Manager) StopTunnel(id string) {
	m.mu.Lock()
	mt, ok := m.tunnels[id]
	if ok {
		delete(m.tunnels, id)
	}
	m.mu.Unlock()
	if ok && mt != nil {
		mt.cancel()
		if mt.cmd != nil && mt.cmd.Process != nil {
			_ = mt.cmd.Process.Kill()
		}
		m.notify()
	}
}

// StopAll terminates all active `cloudflared` origin tunnels and client-side Cloudflare Access bridges.
func (m *Manager) StopAll() {
	m.mu.Lock()
	tList := make([]*managedTunnel, 0, len(m.tunnels))
	for _, mt := range m.tunnels {
		tList = append(tList, mt)
	}
	m.tunnels = make(map[string]*managedTunnel)

	bList := make([]*accessBridge, 0, len(m.bridges))
	for _, ab := range m.bridges {
		bList = append(bList, ab)
	}
	m.bridges = make(map[string]*accessBridge)
	m.mu.Unlock()

	for _, mt := range tList {
		mt.cancel()
		if mt.cmd != nil && mt.cmd.Process != nil {
			_ = mt.cmd.Process.Kill()
		}
	}
	for _, ab := range bList {
		ab.stop()
	}
	m.notify()
}

// Snapshots returns sorted snapshots of all managed `cloudflared` origin tunnels.
func (m *Manager) Snapshots() []TunnelSnapshot {
	m.mu.RLock()
	out := make([]TunnelSnapshot, 0, len(m.tunnels))
	for _, mt := range m.tunnels {
		out = append(out, mt.snapshot())
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt.Before(out[j].StartedAt)
	})
	return out
}

// SnapshotByID retrieves a single tunnel snapshot by ID.
func (m *Manager) SnapshotByID(id string) (TunnelSnapshot, bool) {
	m.mu.RLock()
	mt, ok := m.tunnels[id]
	m.mu.RUnlock()
	if !ok || mt == nil {
		return TunnelSnapshot{}, false
	}
	return mt.snapshot(), true
}
