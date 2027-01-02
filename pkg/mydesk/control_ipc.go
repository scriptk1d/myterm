// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	controlIPCMaxFrameBytes = 64 * 1024
	controlIPCDefaultWait   = 5 * time.Second
)

// ErrControlPeerUnauthorized is returned when a local IPC client fails UID / SID identity verification.
var ErrControlPeerUnauthorized = errors.New("mydesk control ipc: unauthorized peer identity")

// ServiceHealthItem describes one subsystem dimension (`capture`, `input`, `approval`, `relay`).
type ServiceHealthItem struct {
	State      string `json:"state"`
	Backend    string `json:"backend,omitempty"`
	ReasonCode string `json:"reason_code,omitempty"`
	Detail     string `json:"detail,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

// ServiceStatusSnapshot is the domain-level status record exchanged over the local authenticated IPC control plane.
// Secrets (`AccessPassword`, `RelayToken`, `WaylandRestoreToken`) are strictly excluded.
type ServiceStatusSnapshot struct {
	SchemaVersion    int                          `json:"schema_version"`
	ServiceID        string                       `json:"service_id"`
	AppID            string                       `json:"app_id"`
	Mode             string                       `json:"mode"`
	OwnerKind        string                       `json:"owner_kind,omitempty"`
	OwnerPID         int                          `json:"owner_pid,omitempty"`
	SessionType      string                       `json:"session_type,omitempty"`
	SessionTarget    string                       `json:"session_target,omitempty"`
	Phase            string                       `json:"phase"`
	Controllable     bool                         `json:"controllable"`
	ViewOnly         bool                         `json:"view_only"`
	DeviceID         string                       `json:"device_id,omitempty"`
	ListenAddr       string                       `json:"listen_addr,omitempty"`
	DirectURI        string                       `json:"direct_uri,omitempty"`
	RelayURI         string                       `json:"relay_uri,omitempty"`
	RelayConnected   bool                         `json:"relay_connected,omitempty"`
	RelayError       string                       `json:"relay_error,omitempty"`
	ProcessElevated  bool                         `json:"process_elevated,omitempty"`
	UACHelperActive  bool                         `json:"uac_helper_active,omitempty"`
	ActiveViewers    int64                        `json:"active_viewers"`
	PendingApprovals int                          `json:"pending_approvals"`
	ReasonCode       string                       `json:"reason_code,omitempty"`
	Detail           string                       `json:"detail,omitempty"`
	Health           map[string]ServiceHealthItem `json:"health,omitempty"`
	UpdatedAt        string                       `json:"updated_at"`
}

// ControlIPCRequest is a single allowlisted command sent over the authenticated local Unix/AF_UNIX socket.
type ControlIPCRequest struct {
	Method        string `json:"method"`
	WaitTimeoutMs int64  `json:"wait_timeout_ms,omitempty"`
	TargetDisplay string `json:"target_display,omitempty"`
	ViewerID      uint64 `json:"viewer_id,omitempty"`
}

// ControlIPCResponse is returned by `ControlIPCServer` for allowlisted requests.
type ControlIPCResponse struct {
	OK               bool                  `json:"ok"`
	ExitCode         int                   `json:"exit_code"`
	ReasonCode       string                `json:"reason_code,omitempty"`
	Error            string                `json:"error,omitempty"`
	Status           ServiceStatusSnapshot `json:"status"`
	Viewers          []ViewerSnapshot      `json:"viewers,omitempty"`
	PendingApprovals []PendingApproval     `json:"pending_approvals,omitempty"`
}

// ControlIPCHandler services authenticated local control-plane requests.
type ControlIPCHandler interface {
	HandleControlIPC(ctx context.Context, req ControlIPCRequest) ControlIPCResponse
}

// ControlIPCServer hosts an authenticated local Unix domain (`AF_UNIX`) control socket with `0700` dir / `0600` file
// permissions and kernel peer credential verification (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS, NTFS SID DACL on Windows).
type ControlIPCServer struct {
	sockPath string
	handler  ControlIPCHandler
	ln       net.Listener

	mu               sync.Mutex
	closed           bool
	conns            map[net.Conn]struct{}
	expectedUIDForUT *uint32 // Optional unit-test override to verify cross-UID rejection deterministically
}

// DefaultUserControlSocketPath resolves the per-user control socket path for `appID`.
func DefaultUserControlSocketPath(appID string) string {
	if env := strings.TrimSpace(os.Getenv("MYTERM_SERVICE_SOCK")); env != "" {
		return filepath.Clean(env)
	}
	ns := strings.ToLower(strings.TrimSpace(appID))
	if ns == "" {
		ns = "myterm"
	}
	switch runtime.GOOS {
	case "windows":
		base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if base == "" {
			if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
				base = cfg
			} else {
				base = os.TempDir()
			}
		}
		return filepath.Join(base, ns, "run", "service.sock")
	case "darwin":
		if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
			return filepath.Join(cfg, ns, "run", "service.sock")
		}
		return filepath.Join(os.TempDir(), fmt.Sprintf("%s-%d", ns, os.Getuid()), "service.sock")
	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
			return filepath.Join(xdg, ns, "service.sock")
		}
		return filepath.Join(os.TempDir(), fmt.Sprintf("%s-%d", ns, os.Getuid()), "service.sock")
	}
}

// DefaultSystemWorkerControlSocketPath returns the Windows `LocalSystem` `--mydesk-session-host` control socket path
// under `%ProgramData%\myterm\run\service.sock` (or empty on non-Windows platforms unless overridden in tests).
func DefaultSystemWorkerControlSocketPath() string {
	if env := strings.TrimSpace(os.Getenv("MYTERM_WIN_WORKER_SOCK")); env != "" {
		return filepath.Clean(env)
	}
	if runtime.GOOS != "windows" {
		return ""
	}
	progData := strings.TrimSpace(os.Getenv("ProgramData"))
	if progData == "" {
		progData = `C:\ProgramData`
	}
	return filepath.Join(progData, "myterm", "run", "service.sock")
}

// CandidateControlSocketPaths returns ordered local control socket paths to probe (`user` socket first, then Windows SCM worker socket).
func CandidateControlSocketPaths(primarySockPath, appID string) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(p string) {
		c := strings.TrimSpace(p)
		if c == "" {
			return
		}
		c = filepath.Clean(c)
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if strings.TrimSpace(primarySockPath) != "" {
		add(primarySockPath)
	} else {
		add(DefaultUserControlSocketPath(appID))
	}
	if sysSock := DefaultSystemWorkerControlSocketPath(); sysSock != "" {
		add(sysSock)
	}
	return out
}

// StartControlIPCServer binds `sockPath` after verifying that no live owner is already serving it,
// enforcing `0700` parent directory ownership and `0600` / DACL socket permissions.
func StartControlIPCServer(sockPath string, handler ControlIPCHandler) (*ControlIPCServer, error) {
	if handler == nil {
		return nil, errors.New("mydesk control ipc: nil handler")
	}
	cleanSock := filepath.Clean(strings.TrimSpace(sockPath))
	if cleanSock == "" || cleanSock == "." {
		cleanSock = DefaultUserControlSocketPath("myterm")
	}

	// Refuse to clobber an active owner socket.
	if resp, err := CallControlIPC(context.Background(), cleanSock, ControlIPCRequest{Method: "status"}); err == nil && resp.Status.OwnerPID > 0 && resp.Status.OwnerPID != os.Getpid() {
		return nil, &HostStartError{
			ExitCode:   12,
			ReasonCode: "ERR_OWNER_CONFLICT_EMBEDDED",
			Message:    fmt.Sprintf("another MyDesk owner (%s, pid=%d) is already active on %s", resp.Status.OwnerKind, resp.Status.OwnerPID, cleanSock),
		}
	}

	dir := filepath.Dir(cleanSock)
	if err := prepareSecureControlDir(dir); err != nil {
		return nil, err
	}
	if st, err := os.Lstat(cleanSock); err == nil {
		if st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("mydesk control ipc: refusing symlink or directory socket %q", cleanSock)
		}
		_ = os.Remove(cleanSock)
	}

	ln, err := listenSecureControlSocket(cleanSock)
	if err != nil {
		return nil, err
	}

	srv := &ControlIPCServer{
		sockPath: cleanSock,
		handler:  handler,
		ln:       ln,
		conns:    make(map[net.Conn]struct{}),
	}
	go srv.acceptLoop()
	return srv, nil
}

// SocketPath returns the bound filesystem path of the local IPC control socket.
func (s *ControlIPCServer) SocketPath() string {
	if s == nil {
		return ""
	}
	return s.sockPath
}

// Close stops accepting control connections, closes active sockets, and unlinks the socket file.
func (s *ControlIPCServer) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.conns = nil
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range active {
		_ = c.Close()
	}
	if s.sockPath != "" {
		_ = os.Remove(s.sockPath)
	}
	return nil
}

func (s *ControlIPCServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		overrideUID := s.expectedUIDForUT
		s.mu.Unlock()

		go s.serveConn(conn, overrideUID)
	}
}

func (s *ControlIPCServer) serveConn(conn net.Conn, overrideUID *uint32) {
	defer func() {
		_ = conn.Close()
		s.mu.Lock()
		if s.conns != nil {
			delete(s.conns, conn)
		}
		s.mu.Unlock()
	}()

	if err := verifyControlPeerIdentity(conn, overrideUID); err != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = json.NewEncoder(conn).Encode(ControlIPCResponse{
			OK:         false,
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Error:      err.Error(),
		})
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	lr := io.LimitReader(conn, controlIPCMaxFrameBytes)
	scanner := bufio.NewScanner(lr)
	scanner.Buffer(make([]byte, 4096), controlIPCMaxFrameBytes)
	if !scanner.Scan() {
		return
	}
	var req ControlIPCRequest
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = json.NewEncoder(conn).Encode(ControlIPCResponse{
			OK:         false,
			ExitCode:   2,
			ReasonCode: "ERR_INVALID_ARGS",
			Error:      "malformed control request JSON",
		})
		return
	}

	method := strings.ToLower(strings.TrimSpace(req.Method))
	switch method {
	case "status", "start", "stop", "restart", "kick_viewer", "disconnect_all", "reload_config":
		req.Method = method
	default:
		// Strictly block generic command execution, viewer-approval bypass ("approve_viewer"), or unknown RPCs.
		_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = json.NewEncoder(conn).Encode(ControlIPCResponse{
			OK:         false,
			ExitCode:   11,
			ReasonCode: "ERR_FORBIDDEN_METHOD",
			Error:      fmt.Sprintf("control method %q is forbidden on local service IPC", req.Method),
		})
		return
	}

	callTimeout := 15 * time.Second
	if req.WaitTimeoutMs > 0 {
		callTimeout = time.Duration(req.WaitTimeoutMs)*time.Millisecond + 5*time.Second
	} else if method == "start" || method == "restart" {
		callTimeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	resp := s.handler.HandleControlIPC(ctx, req)
	cancel()

	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = json.NewEncoder(conn).Encode(resp)
}

// CallControlIPC dials a single local Unix/AF_UNIX control socket and executes one allowlisted RPC request.
func CallControlIPC(ctx context.Context, sockPath string, req ControlIPCRequest) (ControlIPCResponse, error) {
	clean := filepath.Clean(strings.TrimSpace(sockPath))
	if clean == "" || clean == "." {
		return ControlIPCResponse{}, errors.New("empty control socket path")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dialTimeout := 1500 * time.Millisecond
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < dialTimeout {
			dialTimeout = rem
		}
	}
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "unix", clean)
	if err != nil {
		return ControlIPCResponse{}, err
	}
	defer func() { _ = conn.Close() }()

	deadline := time.Now().Add(controlIPCDefaultWait)
	if req.WaitTimeoutMs > 0 {
		deadline = time.Now().Add(time.Duration(req.WaitTimeoutMs)*time.Millisecond + 5*time.Second)
	} else if strings.EqualFold(req.Method, "start") || strings.EqualFold(req.Method, "restart") {
		deadline = time.Now().Add(25 * time.Second)
	}
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	rawReq, err := json.Marshal(req)
	if err != nil {
		return ControlIPCResponse{}, err
	}
	rawReq = append(rawReq, '\n')
	if _, err := conn.Write(rawReq); err != nil {
		return ControlIPCResponse{}, err
	}

	lr := io.LimitReader(conn, controlIPCMaxFrameBytes)
	var resp ControlIPCResponse
	if err := json.NewDecoder(lr).Decode(&resp); err != nil {
		return ControlIPCResponse{}, err
	}
	return resp, nil
}

// ProbeActiveOwnerIPC checks candidate local control sockets in priority order and returns the live owner response if reachable.
func ProbeActiveOwnerIPC(ctx context.Context, primarySockPath, appID string) (resp ControlIPCResponse, sockUsed string, ok bool) {
	for _, cand := range CandidateControlSocketPaths(primarySockPath, appID) {
		r, err := CallControlIPC(ctx, cand, ControlIPCRequest{Method: "status"})
		if err == nil && r.Status.ServiceID != "" {
			return r, cand, true
		}
	}
	return ControlIPCResponse{}, "", false
}

// SanitizeStatusURI strips embedded passwords and authentication query tokens from a `mydesk://` URI
// before it is serialized into local IPC responses or `service status/start/list --json` outputs.
func SanitizeStatusURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	u.User = nil
	if u.RawQuery != "" {
		q := u.Query()
		q.Del("token")
		q.Del("relay_token")
		q.Del("password")
		q.Del("pw")
		u.RawQuery = q.Encode()
	}
	return u.String()
}
