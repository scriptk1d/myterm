// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file client.go
 * @brief Pure-Go Libvirt XDR RPC client, VIR_NET_STREAM bidirectional serial console stream,
 *        Unix/SSH-streamlocal auto-discovery, and sudo -S stdio socket relay fallback.
 * @ingroup libvirt
 */
package libvirt

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DialUnixFunc connects to a local or SSH-tunneled Unix domain socket.
type DialUnixFunc func(ctx context.Context, socketPath string) (net.Conn, error)

// DialTCPFunc connects to a local or SSH-tunneled TCP endpoint (e.g. 127.0.0.1:16509).
type DialTCPFunc func(ctx context.Context, addr string) (net.Conn, error)

// ExecFunc executes a short non-interactive shell command on the target host.
type ExecFunc func(ctx context.Context, command string) (string, error)

// StreamExecFunc executes a command with raw binary stdin/stdout/stderr piping (used for sudo -S socket relay).
type StreamExecFunc func(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error

// PermissionDeniedError indicates libvirt socket access failed due to OS permissions (missing libvirt group / root),
// allowing the workbench UI to prompt for Sudo elevation or offer 1-click libvirt group membership.
type PermissionDeniedError struct {
	SocketPath        string
	URI               string
	Detail            string
	SuggestedGroupCmd string
}

func (e *PermissionDeniedError) Error() string {
	sock := e.SocketPath
	if sock == "" {
		sock = "/var/run/libvirt/libvirt-sock"
	}
	return fmt.Sprintf("permission denied accessing libvirt socket (%s): sudo privilege escalation or libvirt group required", sock)
}

// AsPermissionDenied extracts *PermissionDeniedError when present in err's chain.
func AsPermissionDenied(err error) (*PermissionDeniedError, bool) {
	var pe *PermissionDeniedError
	if errors.As(err, &pe) {
		return pe, true
	}
	return nil, false
}

// IsPermissionDeniedText detects local or OpenSSH streamlocal socket permission errors.
func IsPermissionDeniedText(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "eacces") ||
		strings.Contains(lower, "eperm") ||
		strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "access denied") ||
		strings.Contains(lower, "authentication unavailable") ||
		strings.Contains(lower, "polkit")
}

// ConnectOptions configures how Connect establishes a pure-Go Libvirt RPC session.
type ConnectOptions struct {
	URI          string // Default "qemu:///system" (or "qemu:///session")
	SocketPath   string // Optional explicit Unix socket path override
	TCPAddr      string // Optional TCP endpoint (e.g. "127.0.0.1:16509")
	ReadOnly     bool
	UseSudo      bool
	SudoPassword string

	DialUnix   DialUnixFunc
	DialTCP    DialTCPFunc
	Exec       ExecFunc
	StreamExec StreamExecFunc
}

// NodeInfo describes hypervisor hardware resources returned by REMOTE_PROC_NODE_GET_INFO.
type NodeInfo struct {
	Model     string
	MemoryKiB uint64
	CPUs      int32
	MHz       int32
	Nodes     int32
	Sockets   int32
	Cores     int32
	Threads   int32
}

// DomainInfo describes runtime state and resource counters returned by REMOTE_PROC_DOMAIN_GET_INFO.
type DomainInfo struct {
	State         DomainState
	MaxMemKiB     uint64
	MemoryKiB     uint64
	NrVirtCPU     uint32
	CPUTimeNanos  uint64
}

// DomainSummary combines DomainRef, DomainInfo, Autostart, Guest IPs, and parsed DomainConfig for UI views.
type DomainSummary struct {
	Ref              DomainRef
	UUIDString       string
	Info             DomainInfo
	Autostart        bool
	HasManagedSave   bool
	GuestIPs         []string
	NICIPs           map[string][]string
	Config           DomainConfig
	InactiveConfig   DomainConfig
	RawXML           string
	InactiveXML      string
	SocketPath       string
	ConnectURI       string
}

// StoragePoolSummary describes a libvirt storage pool and its capacity metrics.
type StoragePoolSummary struct {
	Ref        StoragePoolRef
	UUIDString string
	State      uint32
	CapacityB  uint64
	AllocB     uint64
	AvailB     uint64
	TargetPath string
	RawXML     string
}

// StorageVolSummary describes a virtual disk or ISO volume inside a storage pool.
type StorageVolSummary struct {
	Ref       StorageVolRef
	Type      int32
	CapacityB uint64
	AllocB    uint64
	Path      string
	Format    string
}

type pendingReply struct {
	hdr  MessageHeader
	body []byte
	err  error
}

// Client is a concurrency-safe, multiplexed pure-Go Libvirt XDR RPC client.
type Client struct {
	conn       net.Conn
	socketPath string
	uri        string
	execFn     ExecFunc

	writeMu    sync.Mutex
	nextSerial atomic.Uint32

	mu      sync.Mutex
	pending map[uint32]chan pendingReply
	streams map[uint32]*ConsoleStream
	closed  bool
	closeCh chan struct{}
	readErr error
}

// DefaultSocketCandidates returns candidate Unix domain socket paths for system or session mode.
func DefaultSocketCandidates(uri string, explicitSocket string) []string {
	if s := strings.TrimSpace(strings.TrimPrefix(explicitSocket, "unix://")); s != "" {
		return []string{s}
	}
	lower := strings.ToLower(strings.TrimSpace(uri))
	if strings.Contains(lower, "/session") {
		var out []string
		if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
			out = append(out,
				filepath.Join(xdg, "libvirt", "virtqemud-sock"),
				filepath.Join(xdg, "libvirt", "libvirt-sock"),
			)
		}
		out = append(out,
			"/run/user/1000/libvirt/virtqemud-sock",
			"/run/user/1000/libvirt/libvirt-sock",
			"/run/user/0/libvirt/virtqemud-sock",
		)
		return out
	}
	return []string{
		"/var/run/libvirt/libvirt-sock",
		"/run/libvirt/libvirt-sock",
		"/var/run/libvirt/virtqemud-sock",
		"/run/libvirt/virtqemud-sock",
	}
}

const sudoRelayReadyMagic = "__MYTERM_LIBVIRT_READY__\n"
const (
	sudoRelayReadyPrefix    = "__MYTERM_LIBVIRT_READY__|"
	sudoRelayPromptSentinel = "__MYTERM_SUDO_PROMPT__"
	maxLibvirtXDRListCap    = 4096
	maxConsoleRingBytes     = 1 << 20
)

type stdioRelayConn struct {
	r       io.Reader
	w       io.WriteCloser
	cancel  context.CancelFunc
	closed  atomic.Bool
	dummyLA net.Addr
	dummyRA net.Addr
}

type staticSocketAddr string

func (s staticSocketAddr) Network() string { return "unix" }
func (s staticSocketAddr) String() string  { return string(s) }

func (c *stdioRelayConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *stdioRelayConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *stdioRelayConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		_ = c.w.Close()
		if c.cancel != nil {
			c.cancel()
		}
	}
	return nil
}
func (c *stdioRelayConn) LocalAddr() net.Addr                { return c.dummyLA }
func (c *stdioRelayConn) RemoteAddr() net.Addr               { return c.dummyRA }
func (c *stdioRelayConn) SetDeadline(_ time.Time) error      { return nil }
func (c *stdioRelayConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *stdioRelayConn) SetWriteDeadline(_ time.Time) error { return nil }

// IsSudoAuthRequiredText detects sudo password prompts, missing tty, or rejected sudo credentials.
func IsSudoAuthRequiredText(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "a password is required") ||
		strings.Contains(lower, "sudo: a terminal is required") ||
		strings.Contains(lower, "no tty present") ||
		strings.Contains(lower, "sorry, try again") ||
		strings.Contains(lower, "incorrect password") ||
		strings.Contains(lower, "sudo_password_required") ||
		IsPermissionDeniedText(msg)
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func isDefaultSystemOrSessionSocket(cands []string) bool {
	for _, sc := range cands {
		if sc == "/var/run/libvirt/libvirt-sock" ||
			sc == "/run/libvirt/libvirt-sock" ||
			sc == "/var/run/libvirt/virtqemud-sock" ||
			sc == "/run/libvirt/virtqemud-sock" {
			return true
		}
	}
	return false
}

func isSafeRelayHostnameOrIP(host string) bool {
	if host == "" || len(host) > 253 || strings.HasPrefix(host, "-") {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	for i := 0; i < len(host); i++ {
		b := host[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '.' || b == '_') {
			return false
		}
	}
	return true
}

func buildUnixStreamRelayCommand(uri string, socketCandidates []string, sudoPrefix string, allowVirtSSHHelper bool) string {
	var shellCands []string
	for _, sc := range socketCandidates {
		cleanSC := strings.TrimSpace(sc)
		if cleanSC == "" || strings.ContainsAny(cleanSC, "\x00\r\n") {
			continue
		}
		shellCands = append(shellCands, posixSingleQuote(cleanSC))
	}
	pyArgvTail := posixSingleQuote(uri)
	if len(shellCands) > 0 {
		pyArgvTail += " " + strings.Join(shellCands, " ")
	}

	// Static Python script receiving dynamic `uri` and `socketCandidates` strictly via `sys.argv` (zero source interpolation).
	const relayPyTemplate = `import os,sys,socket,threading
uri=sys.argv[1] if len(sys.argv)>1 else ""
cands=list(sys.argv[2:])
xdg=os.environ.get("XDG_RUNTIME_DIR","").strip()
if xdg and "/session" in uri:
    cands=[os.path.join(xdg,"libvirt","virtqemud-sock"),os.path.join(xdg,"libvirt","libvirt-sock")]+cands
sock_path=""
for p in cands:
    if os.path.exists(p):
        sock_path=p
        break
if not sock_path:
    sys.stderr.write("NO_LIBVIRT_SOCKET\n")
    sys.exit(44)
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
try:
    s.connect(sock_path)
except PermissionError as e:
    sys.stderr.write("permission denied: "+sock_path+": "+str(e)+"\n")
    sys.exit(13)
except OSError as e:
    sys.stderr.write("connect failed: "+sock_path+": "+str(e)+"\n")
    sys.exit(1)
sys.stdout.buffer.write(b"%s" + sock_path.encode("utf-8") + b"\n")
sys.stdout.buffer.flush()
def pump_in():
    try:
        while True:
            d=os.read(0,65536)
            if not d:
                try: s.shutdown(socket.SHUT_WR)
                except Exception: pass
                break
            s.sendall(d)
    except Exception:
        pass
t=threading.Thread(target=pump_in,daemon=True)
t.start()
try:
    while True:
        d=s.recv(65536)
        if not d:
            break
        os.write(1,d)
except Exception:
    pass
`
	relayPy := fmt.Sprintf(relayPyTemplate, sudoRelayReadyPrefix)

	var helperBlock string
	if allowVirtSSHHelper && uri != "" && !strings.HasPrefix(uri, "-") && !strings.ContainsAny(uri, "\x00\r\n") {
		helperBlock = fmt.Sprintf(
			`if command -v virt-ssh-helper >/dev/null 2>&1; then printf '%s%%s\n' %s; exec virt-ssh-helper -- %s; fi; `,
			sudoRelayReadyPrefix,
			posixSingleQuote("virt-ssh-helper:"+uri),
			posixSingleQuote(uri),
		)
	}

	if sudoPrefix != "" && !allowVirtSSHHelper {
		return fmt.Sprintf("%spython3 -u -c %s %s", sudoPrefix, posixSingleQuote(relayPy), pyArgvTail)
	}

	shBody := fmt.Sprintf(
		`%sSOCK=""; for p in %s; do if [ -S "$p" ] || [ -e "$p" ]; then SOCK="$p"; break; fi; done; `+
			`if [ -z "$SOCK" ] && [ -n "${XDG_RUNTIME_DIR:-}" ]; then for p in "$XDG_RUNTIME_DIR/libvirt/virtqemud-sock" "$XDG_RUNTIME_DIR/libvirt/libvirt-sock"; do if [ -S "$p" ] || [ -e "$p" ]; then SOCK="$p"; break; fi; done; fi; `+
			`if [ -z "$SOCK" ]; then echo "NO_LIBVIRT_SOCKET" >&2; exit 44; fi; `+
			`if [ ! -r "$SOCK" ] || [ ! -w "$SOCK" ]; then echo "permission denied: $SOCK" >&2; exit 13; fi; `+
			`if command -v python3 >/dev/null 2>&1; then exec python3 -u -c %s %s; fi; `+
			`case "$SOCK" in -*|*,*|*\"*) ;; *) if command -v socat >/dev/null 2>&1; then printf '%s%%s\n' "$SOCK"; exec socat STDIO UNIX-CONNECT:"$SOCK"; fi ;; esac; `+
			`case "$SOCK" in -*) ;; *) if command -v ncat >/dev/null 2>&1; then printf '%s%%s\n' "$SOCK"; exec ncat -U -- "$SOCK"; fi ;; esac; `+
			`case "$SOCK" in -*) ;; *) if command -v nc >/dev/null 2>&1 && nc -h 2>&1 | grep -q -- '-U'; then printf '%s%%s\n' "$SOCK"; exec nc -U "$SOCK"; fi ;; esac; `+
			`echo "NO_UNIX_BRIDGE_TOOL" >&2; exit 127`,
		helperBlock,
		strings.Join(shellCands, " "),
		posixSingleQuote(relayPy),
		pyArgvTail,
		sudoRelayReadyPrefix,
		sudoRelayReadyPrefix,
		sudoRelayReadyPrefix,
	)
	return fmt.Sprintf("%ssh -c %s", sudoPrefix, posixSingleQuote(shBody))
}

func runSentinelStreamRelay(ctx context.Context, streamExec StreamExecFunc, fullCmd string, sudoPassword string, label string, timeout time.Duration) (net.Conn, string, error) {
	if streamExec == nil {
		return nil, "", errors.New("stream relay unavailable")
	}
	streamCtx, cancel := context.WithCancel(context.Background())
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var stderrBuf bytes.Buffer
	var errMu sync.Mutex
	var sudoSentOnce sync.Once
	sendSudoPw := func() {
		if sudoPassword == "" {
			return
		}
		sudoSentOnce.Do(func() {
			go func() {
				if _, err := io.WriteString(inW, sudoPassword+"\n"); err != nil {
					_ = inW.Close()
					cancel()
				}
			}()
		})
	}
	safeStderr := writerFunc(func(p []byte) (int, error) {
		errMu.Lock()
		n, err := stderrBuf.Write(p)
		curErr := stderrBuf.String()
		errMu.Unlock()
		if sudoPassword != "" && strings.Contains(curErr, sudoRelayPromptSentinel) {
			sendSudoPw()
		}
		return n, err
	})

	go func() {
		rErr := streamExec(streamCtx, fullCmd, inR, outW, safeStderr)
		if rErr != nil {
			errMu.Lock()
			if stderrBuf.Len() == 0 {
				_, _ = stderrBuf.WriteString(rErr.Error())
			}
			errMu.Unlock()
		}
		_ = outW.Close()
		_ = inR.Close()
	}()

	br := bufio.NewReaderSize(outR, 32768)
	type readyRes struct {
		sock string
		err  error
	}
	readyCh := make(chan readyRes, 1)
	go func() {
		for {
			line, rErr := br.ReadString('\n')
			if sudoPassword != "" && strings.Contains(line, sudoRelayPromptSentinel) {
				sendSudoPw()
			}
			if idx := strings.Index(line, sudoRelayReadyPrefix); idx >= 0 {
				chosen := strings.TrimSpace(line[idx+len(sudoRelayReadyPrefix):])
				readyCh <- readyRes{sock: chosen}
				return
			}
			if rErr != nil {
				errMu.Lock()
				se := strings.TrimSpace(strings.ReplaceAll(stderrBuf.String(), sudoRelayPromptSentinel, ""))
				errMu.Unlock()
				if se != "" {
					readyCh <- readyRes{err: errors.New(se)}
				} else {
					readyCh <- readyRes{err: rErr}
				}
				return
			}
		}
	}()

	waitDur := timeout
	if waitDur <= 0 {
		waitDur = 6 * time.Second
	}
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < waitDur {
			waitDur = rem
		}
	}
	select {
	case <-ctx.Done():
		_ = inW.Close()
		cancel()
		return nil, "", ctx.Err()
	case <-time.After(waitDur):
		_ = inW.Close()
		cancel()
		return nil, "", fmt.Errorf("timed out waiting for %s bridge", label)
	case res := <-readyCh:
		if res.err != nil {
			_ = inW.Close()
			cancel()
			return nil, "", res.err
		}
		return &stdioRelayConn{
			r:       br,
			w:       inW,
			cancel:  cancel,
			dummyLA: staticSocketAddr(label),
			dummyRA: staticSocketAddr(res.sock),
		}, res.sock, nil
	}
}

func dialUnixViaStreamRelay(ctx context.Context, streamExec StreamExecFunc, uri string, socketCandidates []string, sudoPrefix string, sudoPassword string) (net.Conn, string, error) {
	if streamExec == nil || len(socketCandidates) == 0 {
		return nil, "", errors.New("stream relay unavailable")
	}
	allowHelper := isDefaultSystemOrSessionSocket(socketCandidates)
	fullCmd := buildUnixStreamRelayCommand(uri, socketCandidates, sudoPrefix, allowHelper)
	label := "ssh-stdio"
	if sudoPrefix != "" {
		label = "sudo-stdio"
	}
	return runSentinelStreamRelay(ctx, streamExec, fullCmd, sudoPassword, label, 6*time.Second)
}

// DialTCPViaStreamExec opens a remote TCP connection over SSH StreamExec using sentinel-framed
// python3, socat, ncat, or nc fallback when sshd disables AllowTcpForwarding / DisableForwarding.
func DialTCPViaStreamExec(ctx context.Context, streamExec StreamExecFunc, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return nil, fmt.Errorf("invalid TCP target %q: %w", addr, err)
	}
	if host == "" {
		host = "127.0.0.1"
	}
	if !isSafeRelayHostnameOrIP(host) {
		return nil, fmt.Errorf("unsafe TCP relay target host %q", host)
	}
	portNum, pErr := strconv.Atoi(portStr)
	if pErr != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid TCP relay target port %q", portStr)
	}
	cleanPortStr := strconv.Itoa(portNum)
	cleanAddr := net.JoinHostPort(host, cleanPortStr)
	socatHost := host
	if strings.Contains(host, ":") {
		socatHost = "[" + host + "]"
	}

	const tcpPyTemplate = `import os,sys,socket,threading
s=socket.create_connection((sys.argv[1],int(sys.argv[2])),timeout=5)
s.settimeout(None)
sys.stdout.buffer.write(b"%s" + sys.argv[3].encode("utf-8") + b"\n")
sys.stdout.buffer.flush()
def pump_in():
    try:
        while True:
            d=os.read(0,65536)
            if not d:
                try: s.shutdown(socket.SHUT_WR)
                except Exception: pass
                break
            s.sendall(d)
    except Exception:
        pass
t=threading.Thread(target=pump_in,daemon=True)
t.start()
try:
    while True:
        d=s.recv(65536)
        if not d:
            break
        os.write(1,d)
except Exception:
    pass
`
	tcpPy := fmt.Sprintf(tcpPyTemplate, sudoRelayReadyPrefix)
	pyArgs := fmt.Sprintf("%s %s %s", posixSingleQuote(host), posixSingleQuote(cleanPortStr), posixSingleQuote(cleanAddr))

	shBody := fmt.Sprintf(
		`if command -v python3 >/dev/null 2>&1; then exec python3 -u -c %s %s; fi; `+
			`if command -v socat >/dev/null 2>&1; then printf '%s%%s\n' %s; exec socat STDIO TCP:%s:%s; fi; `+
			`if command -v ncat >/dev/null 2>&1; then printf '%s%%s\n' %s; exec ncat -- %s %s; fi; `+
			`if command -v nc >/dev/null 2>&1; then printf '%s%%s\n' %s; exec nc %s %s; fi; `+
			`echo "NO_TCP_BRIDGE_TOOL" >&2; exit 127`,
		posixSingleQuote(tcpPy), pyArgs,
		sudoRelayReadyPrefix, posixSingleQuote(cleanAddr), posixSingleQuote(socatHost), posixSingleQuote(cleanPortStr),
		sudoRelayReadyPrefix, posixSingleQuote(cleanAddr), posixSingleQuote(host), posixSingleQuote(cleanPortStr),
		sudoRelayReadyPrefix, posixSingleQuote(cleanAddr), posixSingleQuote(host), posixSingleQuote(cleanPortStr),
	)
	conn, _, dErr := runSentinelStreamRelay(ctx, streamExec, "sh -c "+posixSingleQuote(shBody), "", "tcp-stdio", 6*time.Second)
	return conn, dErr
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Connect establishes and authenticates a pure-Go Libvirt XDR RPC client over Unix socket, SSH streamlocal,
// sentinel-framed SSH StreamExec relay (direct -> sudo -n -> sudo -S), or TCP.
func Connect(ctx context.Context, opts ConnectOptions) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	uri := strings.TrimSpace(opts.URI)
	if uri == "" {
		uri = "qemu:///system"
	}

	var conn net.Conn
	var chosenSock string
	var lastErr error
	var sawPermErr bool
	var permSock string

	if strings.TrimSpace(opts.TCPAddr) != "" {
		dialTCP := opts.DialTCP
		if dialTCP == nil {
			dialTCP = func(c context.Context, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(c, "tcp", addr)
			}
		}
		c, err := dialTCP(ctx, strings.TrimSpace(opts.TCPAddr))
		if err != nil && opts.StreamExec != nil {
			if sc, sErr := DialTCPViaStreamExec(ctx, opts.StreamExec, strings.TrimSpace(opts.TCPAddr)); sErr == nil {
				c = sc
				err = nil
			}
		}
		if err != nil {
			return nil, err
		}
		conn = c
		chosenSock = opts.TCPAddr
	} else {
		dialUnix := opts.DialUnix
		if dialUnix == nil {
			dialUnix = func(c context.Context, sock string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(c, "unix", sock)
			}
		}
		cands := DefaultSocketCandidates(uri, opts.SocketPath)
		if !opts.UseSudo {
			for _, cand := range cands {
				c, err := dialUnix(ctx, cand)
				if err == nil {
					conn = c
					chosenSock = cand
					break
				}
				lastErr = err
				if IsPermissionDeniedText(err.Error()) {
					sawPermErr = true
					if permSock == "" {
						permSock = cand
					}
				}
			}
		}

		// Automatic 4-tier SSH StreamExec fallback when DialUnix fails for ANY reason
		// (including OpenSSH "open failed", AllowStreamLocalForwarding no, DisableForwarding yes,
		// missing socket, or permission denied) or when sudo elevation is explicitly requested.
		if conn == nil && opts.StreamExec != nil {
			if opts.UseSudo || opts.SudoPassword != "" {
				sudoPrefix := "sudo -n "
				if opts.SudoPassword != "" {
					sudoPrefix = "sudo -S -p '" + sudoRelayPromptSentinel + "\n' "
				}
				sc, sockUsed, sErr := dialUnixViaStreamRelay(ctx, opts.StreamExec, uri, cands, sudoPrefix, opts.SudoPassword)
				if sErr == nil {
					conn = sc
					chosenSock = sockUsed
				} else {
					lastErr = sErr
					if IsSudoAuthRequiredText(sErr.Error()) || strings.Contains(strings.ToLower(sErr.Error()), "password") {
						if permSock == "" && len(cands) > 0 {
							permSock = cands[0]
						}
						return nil, &PermissionDeniedError{
							SocketPath:        permSock,
							URI:               uri,
							Detail:            sErr.Error(),
							SuggestedGroupCmd: "sudo usermod -aG libvirt $USER",
						}
					}
				}
			} else {
				// Tier 1: direct non-sudo StreamExec (virt-ssh-helper -> python3/socat/ncat/nc AF_UNIX bridge).
				sc, sockUsed, t1Err := dialUnixViaStreamRelay(ctx, opts.StreamExec, uri, cands, "", "")
				if t1Err == nil {
					conn = sc
					chosenSock = sockUsed
				} else {
					// Tier 2: passwordless sudo -n StreamExec bridge.
					sc2, sockUsed2, t2Err := dialUnixViaStreamRelay(ctx, opts.StreamExec, uri, cands, "sudo -n ", "")
					if t2Err == nil {
						conn = sc2
						chosenSock = sockUsed2
					} else {
						// Surface PermissionDeniedError if direct or sudo -n failed due to permissions/sudo auth
						// so KVM Studio displays the Sudo Password input bar instead of a dead "open failed" error.
						if sawPermErr || IsSudoAuthRequiredText(t1Err.Error()) || IsSudoAuthRequiredText(t2Err.Error()) {
							if permSock == "" && len(cands) > 0 {
								permSock = cands[0]
							}
							detail := t2Err.Error()
							if detail == "" {
								detail = t1Err.Error()
							}
							return nil, &PermissionDeniedError{
								SocketPath:        permSock,
								URI:               uri,
								Detail:            detail,
								SuggestedGroupCmd: "sudo usermod -aG libvirt $USER",
							}
						}
						lastErr = fmt.Errorf("direct dial: %v; stream relay: %v; sudo -n relay: %v", lastErr, t1Err, t2Err)
					}
				}
			}
		}

		if conn == nil {
			if sawPermErr {
				return nil, &PermissionDeniedError{
					SocketPath:        permSock,
					URI:               uri,
					Detail:            lastErr.Error(),
					SuggestedGroupCmd: "sudo usermod -aG libvirt $USER",
				}
			}
			if lastErr != nil {
				return nil, fmt.Errorf("connect libvirt socket (%s): %w", strings.Join(cands, ", "), lastErr)
			}
			return nil, errors.New("no libvirt socket candidates configured")
		}
	}

	cli, err := NewClientFromConn(ctx, conn, uri, opts.ReadOnly)
	if err != nil {
		_ = conn.Close()
		if IsPermissionDeniedText(err.Error()) {
			return nil, &PermissionDeniedError{
				SocketPath:        chosenSock,
				URI:               uri,
				Detail:            err.Error(),
				SuggestedGroupCmd: "sudo usermod -aG libvirt $USER",
			}
		}
		return nil, err
	}
	cli.socketPath = chosenSock
	cli.execFn = opts.Exec
	return cli, nil
}

// NewClientFromConn wraps an already-connected net.Conn, starts the XDR demux loop, and performs AUTH_LIST + CONNECT_OPEN.
func NewClientFromConn(ctx context.Context, conn net.Conn, uri string, readOnly bool) (*Client, error) {
	if conn == nil {
		return nil, errors.New("nil libvirt connection")
	}
	if strings.TrimSpace(uri) == "" {
		uri = "qemu:///system"
	}
	c := &Client{
		conn:       conn,
		uri:        uri,
		socketPath: conn.RemoteAddr().String(),
		pending:    make(map[uint32]chan pendingReply),
		streams:    make(map[uint32]*ConsoleStream),
		closeCh:    make(chan struct{}),
	}
	go c.readLoop()

	if err := c.authenticateAndOpen(ctx, uri, readOnly); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Client) SocketPath() string { return c.socketPath }
func (c *Client) URI() string        { return c.uri }

// Close gracefully sends REMOTE_PROC_CONNECT_CLOSE and tears down the underlying transport.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closeCh)
	streams := make([]*ConsoleStream, 0, len(c.streams))
	for _, st := range c.streams {
		streams = append(streams, st)
	}
	c.streams = make(map[uint32]*ConsoleStream)
	c.mu.Unlock()

	for _, st := range streams {
		st.abortFromServer(io.EOF)
	}
	return c.conn.Close()
}

func (c *Client) readLoop() {
	for {
		hdr, body, err := ReadFrame(c.conn)
		if err != nil {
			c.failAll(err)
			return
		}
		switch hdr.Type {
		case MsgReply, MsgReplyWithFDs:
			c.mu.Lock()
			ch, ok := c.pending[hdr.Serial]
			if ok {
				delete(c.pending, hdr.Serial)
			}
			c.mu.Unlock()
			if ok {
				var rErr error
				if hdr.Status == StatusError {
					rErr = DecodeRemoteError(body)
				}
				ch <- pendingReply{hdr: hdr, body: body, err: rErr}
			}
		case MsgStream, MsgStreamHole:
			c.mu.Lock()
			st := c.streams[hdr.Serial]
			c.mu.Unlock()
			if st != nil {
				st.handleIncomingFrame(hdr, body)
			}
		case MsgMessage:
			// Asynchronous daemon event notification; ignored safely.
		}
	}
}

func (c *Client) failAll(err error) {
	if err == nil {
		err = io.EOF
	}
	c.mu.Lock()
	c.readErr = err
	if !c.closed {
		c.closed = true
		close(c.closeCh)
	}
	pending := c.pending
	c.pending = make(map[uint32]chan pendingReply)
	streams := c.streams
	c.streams = make(map[uint32]*ConsoleStream)
	c.mu.Unlock()

	for _, ch := range pending {
		ch <- pendingReply{err: err}
	}
	for _, st := range streams {
		st.abortFromServer(err)
	}
	_ = c.conn.Close()
}

func (c *Client) sendRawFrame(frame []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(frame)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

// Call invokes a synchronous XDR RPC procedure on libvirtd/virtqemud and returns the reply XDR Decoder.
func (c *Client) Call(ctx context.Context, proc int32, reqPayload []byte) (*Decoder, uint32, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	serial := c.nextSerial.Add(1)
	replyCh := make(chan pendingReply, 1)

	c.mu.Lock()
	if c.closed {
		rErr := c.readErr
		c.mu.Unlock()
		if rErr == nil {
			rErr = net.ErrClosed
		}
		return nil, serial, rErr
	}
	c.pending[serial] = replyCh
	c.mu.Unlock()

	frame := EncodeFrame(MessageHeader{
		Program: RemoteProgram,
		Version: RemoteProtocolVersion,
		Proc:    proc,
		Type:    MsgCall,
		Serial:  serial,
		Status:  StatusOK,
	}, reqPayload)

	if err := c.sendRawFrame(frame); err != nil {
		c.mu.Lock()
		delete(c.pending, serial)
		c.mu.Unlock()
		return nil, serial, err
	}

	select {
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, serial)
		c.mu.Unlock()
		return nil, serial, ctx.Err()
	case <-c.closeCh:
		select {
		case rep := <-replyCh:
			if rep.err != nil {
				return nil, serial, rep.err
			}
			return NewDecoder(rep.body), serial, nil
		default:
			c.mu.Lock()
			rErr := c.readErr
			c.mu.Unlock()
			if rErr == nil {
				rErr = net.ErrClosed
			}
			return nil, serial, rErr
		}
	case rep := <-replyCh:
		if rep.err != nil {
			return nil, serial, rep.err
		}
		return NewDecoder(rep.body), serial, nil
	}
}

func (c *Client) authenticateAndOpen(ctx context.Context, uri string, readOnly bool) error {
	dec, _, err := c.Call(ctx, ProcAuthList, nil)
	if err != nil {
		return fmt.Errorf("libvirt AUTH_LIST: %w", err)
	}
	count, err := dec.ReadUint32()
	if err != nil {
		return fmt.Errorf("libvirt AUTH_LIST decode: %w", err)
	}
	hasNone := count == 0
	hasPolkit := false
	for i := uint32(0); i < count; i++ {
		at, rErr := dec.ReadInt32()
		if rErr != nil {
			return rErr
		}
		if AuthType(at) == AuthNone {
			hasNone = true
		} else if AuthType(at) == AuthPolkit {
			hasPolkit = true
		}
	}
	if !hasNone && hasPolkit {
		if _, _, pErr := c.Call(ctx, ProcAuthPolkit, nil); pErr != nil {
			return fmt.Errorf("libvirt polkit auth denied: %w", pErr)
		}
	}

	enc := NewEncoder(64)
	enc.WriteOptString(&uri)
	var flags uint32
	if readOnly {
		flags = 1 // VIR_CONNECT_RO
	}
	enc.WriteUint32(flags)
	if _, _, err := c.Call(ctx, ProcConnectOpen, enc.Bytes()); err != nil {
		return fmt.Errorf("libvirt CONNECT_OPEN(%s): %w", uri, err)
	}
	return nil
}

// GetHostname calls REMOTE_PROC_CONNECT_GET_HOSTNAME (59).
func (c *Client) GetHostname(ctx context.Context) (string, error) {
	dec, _, err := c.Call(ctx, ProcConnectGetHostname, nil)
	if err != nil {
		return "", err
	}
	return dec.ReadString()
}

// GetVersion calls REMOTE_PROC_CONNECT_GET_VERSION (4).
func (c *Client) GetVersion(ctx context.Context) (uint64, error) {
	dec, _, err := c.Call(ctx, ProcConnectGetVersion, nil)
	if err != nil {
		return 0, err
	}
	return dec.ReadUint64()
}

// GetLibVersion calls REMOTE_PROC_CONNECT_GET_LIB_VERSION (157).
func (c *Client) GetLibVersion(ctx context.Context) (uint64, error) {
	dec, _, err := c.Call(ctx, ProcConnectGetLibVersion, nil)
	if err != nil {
		return 0, err
	}
	return dec.ReadUint64()
}

// GetNodeInfo calls REMOTE_PROC_NODE_GET_INFO (6).
// In upstream Libvirt remote_protocol.x, remote_node_get_info_ret declares
// `char model[32];` which SunRPC rpcgen encodes via xdr_vector of 32 4-byte
// xdr_char ints (128 bytes total), followed by uint64 memory (8B) and 6 int32s
// (24B) = 160 bytes total. Compact 64-byte payloads (opaque model[32]) are also
// accepted as a fallback.
func (c *Client) GetNodeInfo(ctx context.Context) (NodeInfo, error) {
	dec, _, err := c.Call(ctx, ProcNodeGetInfo, nil)
	if err != nil {
		return NodeInfo{}, err
	}
	var modelBytes []byte
	if dec.Remaining() >= 128+8+24 {
		modelBytes = make([]byte, 0, 32)
		ended := false
		for i := 0; i < 32; i++ {
			ch, rErr := dec.ReadUint32()
			if rErr != nil {
				return NodeInfo{}, rErr
			}
			b := byte(ch & 0xff)
			if b == 0 {
				ended = true
			} else if !ended {
				modelBytes = append(modelBytes, b)
			}
		}
	} else {
		raw, rErr := dec.ReadFixedBytes(32)
		if rErr != nil {
			return NodeInfo{}, rErr
		}
		if nul := bytes.IndexByte(raw, 0); nul >= 0 {
			raw = raw[:nul]
		}
		modelBytes = raw
	}
	mem, err := dec.ReadUint64()
	if err != nil {
		return NodeInfo{}, err
	}
	cpus, _ := dec.ReadInt32()
	mhz, _ := dec.ReadInt32()
	nodes, _ := dec.ReadInt32()
	sockets, _ := dec.ReadInt32()
	cores, _ := dec.ReadInt32()
	threads, err := dec.ReadInt32()
	if err != nil {
		return NodeInfo{}, err
	}
	if cpus <= 0 && nodes > 0 && sockets > 0 && cores > 0 && threads > 0 {
		cpus = nodes * sockets * cores * threads
	}
	return NodeInfo{
		Model:     strings.TrimSpace(string(modelBytes)),
		MemoryKiB: mem,
		CPUs:      cpus,
		MHz:       mhz,
		Nodes:     nodes,
		Sockets:   sockets,
		Cores:     cores,
		Threads:   threads,
	}, nil
}

// GetCapabilities calls REMOTE_PROC_CONNECT_GET_CAPABILITIES (7).
func (c *Client) GetCapabilities(ctx context.Context) (string, error) {
	dec, _, err := c.Call(ctx, ProcConnectGetCapabilities, nil)
	if err != nil {
		return "", err
	}
	return dec.ReadString()
}

// ListAllDomains calls REMOTE_PROC_CONNECT_LIST_ALL_DOMAINS (273).
func (c *Client) ListAllDomains(ctx context.Context, flags uint32) ([]DomainRef, error) {
	enc := NewEncoder(16)
	enc.WriteInt32(1) // need_results = 1
	enc.WriteUint32(flags)
	dec, _, err := c.Call(ctx, ProcConnectListAllDomains, enc.Bytes())
	if err != nil {
		return nil, err
	}
	n, err := dec.ReadUint32()
	if err != nil {
		return nil, err
	}
	if n > 65536 || int(n)*4 > dec.Remaining() {
		return nil, fmt.Errorf("libvirt: invalid domain count %d (remaining=%d)", n, dec.Remaining())
	}
	out := make([]DomainRef, 0, min(int(n), maxLibvirtXDRListCap))
	for i := uint32(0); i < n; i++ {
		ref, rErr := dec.ReadDomainRef()
		if rErr != nil {
			return nil, rErr
		}
		out = append(out, ref)
	}
	_, _ = dec.ReadUint32() // ret count
	return out, nil
}

// LookupDomainByName calls REMOTE_PROC_DOMAIN_LOOKUP_BY_NAME (23).
func (c *Client) LookupDomainByName(ctx context.Context, name string) (DomainRef, error) {
	enc := NewEncoder(64)
	enc.WriteString(name)
	dec, _, err := c.Call(ctx, ProcDomainLookupByName, enc.Bytes())
	if err != nil {
		return DomainRef{}, err
	}
	return dec.ReadDomainRef()
}

// LookupDomainByUUID calls REMOTE_PROC_DOMAIN_LOOKUP_BY_UUID (24).
func (c *Client) LookupDomainByUUID(ctx context.Context, uuid [VirUUIDBufLen]byte) (DomainRef, error) {
	enc := NewEncoder(32)
	enc.WriteFixedBytes(uuid[:])
	dec, _, err := c.Call(ctx, ProcDomainLookupByUUID, enc.Bytes())
	if err != nil {
		return DomainRef{}, err
	}
	return dec.ReadDomainRef()
}

// GetDomainInfo calls REMOTE_PROC_DOMAIN_GET_INFO (16).
func (c *Client) GetDomainInfo(ctx context.Context, dom DomainRef) (DomainInfo, error) {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	dec, _, err := c.Call(ctx, ProcDomainGetInfo, enc.Bytes())
	if err != nil {
		return DomainInfo{}, err
	}
	st, err := dec.ReadUint32()
	if err != nil {
		return DomainInfo{}, err
	}
	maxMem, err := dec.ReadUint64()
	if err != nil {
		return DomainInfo{}, err
	}
	mem, err := dec.ReadUint64()
	if err != nil {
		return DomainInfo{}, err
	}
	vcpu, err := dec.ReadUint32()
	if err != nil {
		return DomainInfo{}, err
	}
	cpuTime, err := dec.ReadUint64()
	if err != nil {
		return DomainInfo{}, err
	}
	return DomainInfo{
		State:        DomainState(st),
		MaxMemKiB:    maxMem,
		MemoryKiB:    mem,
		NrVirtCPU:    vcpu,
		CPUTimeNanos: cpuTime,
	}, nil
}

// GetDomainXMLDesc calls REMOTE_PROC_DOMAIN_GET_XML_DESC (14).
func (c *Client) GetDomainXMLDesc(ctx context.Context, dom DomainRef, flags uint32) (string, error) {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(flags)
	dec, _, err := c.Call(ctx, ProcDomainGetXMLDesc, enc.Bytes())
	if err != nil {
		if flags&DomainXMLSecure != 0 {
			// Fall back without DomainXMLSecure on read-only / unprivileged connections.
			enc2 := NewEncoder(64)
			enc2.WriteDomainRef(dom)
			enc2.WriteUint32(flags &^ DomainXMLSecure)
			if dec2, _, err2 := c.Call(ctx, ProcDomainGetXMLDesc, enc2.Bytes()); err2 == nil {
				return dec2.ReadString()
			}
		}
		return "", err
	}
	return dec.ReadString()
}

// GetDomainAutostart calls REMOTE_PROC_DOMAIN_GET_AUTOSTART (15).
func (c *Client) GetDomainAutostart(ctx context.Context, dom DomainRef) (bool, error) {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	dec, _, err := c.Call(ctx, ProcDomainGetAutostart, enc.Bytes())
	if err != nil {
		return false, err
	}
	v, err := dec.ReadInt32()
	return v != 0, err
}

// SetDomainAutostart calls REMOTE_PROC_DOMAIN_SET_AUTOSTART (29).
func (c *Client) SetDomainAutostart(ctx context.Context, dom DomainRef, autostart bool) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	if autostart {
		enc.WriteInt32(1)
	} else {
		enc.WriteInt32(0)
	}
	_, _, err := c.Call(ctx, ProcDomainSetAutostart, enc.Bytes())
	return err
}

// StartDomain starts an inactive domain via DOMAIN_CREATE_WITH_FLAGS (196) or DOMAIN_CREATE (9).
func (c *Client) StartDomain(ctx context.Context, dom DomainRef) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(0)
	if _, _, err := c.Call(ctx, ProcDomainCreateWithFlags, enc.Bytes()); err == nil {
		return nil
	}
	enc2 := NewEncoder(64)
	enc2.WriteDomainRef(dom)
	_, _, err := c.Call(ctx, ProcDomainCreate, enc2.Bytes())
	return err
}

// ShutdownDomain requests a graceful ACPI/Guest-Agent shutdown.
func (c *Client) ShutdownDomain(ctx context.Context, dom DomainRef) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(0)
	if _, _, err := c.Call(ctx, ProcDomainShutdownFlags, enc.Bytes()); err == nil {
		return nil
	}
	enc2 := NewEncoder(64)
	enc2.WriteDomainRef(dom)
	_, _, err := c.Call(ctx, ProcDomainShutdown, enc2.Bytes())
	return err
}

// DestroyDomain forcefully powers off a running domain (equivalent to pulling the power cord).
func (c *Client) DestroyDomain(ctx context.Context, dom DomainRef) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(0)
	if _, _, err := c.Call(ctx, ProcDomainDestroyFlags, enc.Bytes()); err == nil {
		return nil
	}
	enc2 := NewEncoder(64)
	enc2.WriteDomainRef(dom)
	_, _, err := c.Call(ctx, ProcDomainDestroy, enc2.Bytes())
	return err
}

// RebootDomain requests an ACPI/Guest-Agent reboot.
func (c *Client) RebootDomain(ctx context.Context, dom DomainRef) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(0)
	_, _, err := c.Call(ctx, ProcDomainReboot, enc.Bytes())
	return err
}

// ResetDomain performs an immediate hardware reset on the domain.
func (c *Client) ResetDomain(ctx context.Context, dom DomainRef) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(0)
	_, _, err := c.Call(ctx, ProcDomainReset, enc.Bytes())
	return err
}

// SuspendDomain pauses guest vCPU execution in RAM.
func (c *Client) SuspendDomain(ctx context.Context, dom DomainRef) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	_, _, err := c.Call(ctx, ProcDomainSuspend, enc.Bytes())
	return err
}

// ResumeDomain unpauses a suspended domain.
func (c *Client) ResumeDomain(ctx context.Context, dom DomainRef) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	_, _, err := c.Call(ctx, ProcDomainResume, enc.Bytes())
	return err
}

// ManagedSaveDomain hibernates the running domain's RAM state to disk and stops it cleanly.
func (c *Client) ManagedSaveDomain(ctx context.Context, dom DomainRef) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(0)
	_, _, err := c.Call(ctx, ProcDomainManagedSave, enc.Bytes())
	return err
}

// HasManagedSaveImage reports whether a domain has a hibernated managed-save image on disk.
func (c *Client) HasManagedSaveImage(ctx context.Context, dom DomainRef) (bool, error) {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(0)
	dec, _, err := c.Call(ctx, ProcDomainHasManagedSaveImage, enc.Bytes())
	if err != nil {
		return false, err
	}
	v, err := dec.ReadInt32()
	return v != 0, err
}

// DefineDomainXML creates or updates a persistent domain configuration from XML.
func (c *Client) DefineDomainXML(ctx context.Context, domainXML string) (DomainRef, error) {
	enc := NewEncoder(len(domainXML) + 32)
	enc.WriteString(domainXML)
	enc.WriteUint32(0)
	if dec, _, err := c.Call(ctx, ProcDomainDefineXMLFlags, enc.Bytes()); err == nil {
		return dec.ReadDomainRef()
	}
	enc2 := NewEncoder(len(domainXML) + 32)
	enc2.WriteString(domainXML)
	dec, _, err := c.Call(ctx, ProcDomainDefineXML, enc2.Bytes())
	if err != nil {
		return DomainRef{}, err
	}
	return dec.ReadDomainRef()
}

// UndefineDomain removes a persistent domain definition (cleaning NVRAM/snapshot metadata safely).
func (c *Client) UndefineDomain(ctx context.Context, dom DomainRef) error {
	flags := UndefineManagedSave | UndefineSnapshotsMetadata | UndefineNVRAM
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(flags)
	if _, _, err := c.Call(ctx, ProcDomainUndefineFlags, enc.Bytes()); err == nil {
		return nil
	}
	enc2 := NewEncoder(64)
	enc2.WriteDomainRef(dom)
	_, _, err := c.Call(ctx, ProcDomainUndefine, enc2.Bytes())
	return err
}

// UpdateDomainDevice hot-updates a live/persistent device (such as CD-ROM ISO swap/eject or NIC link state).
func (c *Client) UpdateDomainDevice(ctx context.Context, dom DomainRef, deviceXML string, flags uint32) error {
	enc := NewEncoder(len(deviceXML) + 64)
	enc.WriteDomainRef(dom)
	enc.WriteString(deviceXML)
	enc.WriteUint32(flags)
	_, _, err := c.Call(ctx, ProcDomainUpdateDeviceFlags, enc.Bytes())
	return err
}

// AttachDomainDevice hot-attaches a device XML fragment (such as a virtual NIC or disk) to a running or persistent domain.
func (c *Client) AttachDomainDevice(ctx context.Context, dom DomainRef, deviceXML string, flags uint32) error {
	enc := NewEncoder(len(deviceXML) + 64)
	enc.WriteDomainRef(dom)
	enc.WriteString(deviceXML)
	enc.WriteUint32(flags)
	if _, _, err := c.Call(ctx, ProcDomainAttachDeviceFlags, enc.Bytes()); err == nil {
		return nil
	} else if flags != 0 {
		return err
	}
	enc2 := NewEncoder(len(deviceXML) + 64)
	enc2.WriteDomainRef(dom)
	enc2.WriteString(deviceXML)
	_, _, err := c.Call(ctx, ProcDomainAttachDevice, enc2.Bytes())
	return err
}

// DetachDomainDevice hot-detaches a device XML fragment (such as a virtual NIC or disk) from a running or persistent domain.
func (c *Client) DetachDomainDevice(ctx context.Context, dom DomainRef, deviceXML string, flags uint32) error {
	enc := NewEncoder(len(deviceXML) + 64)
	enc.WriteDomainRef(dom)
	enc.WriteString(deviceXML)
	enc.WriteUint32(flags)
	if _, _, err := c.Call(ctx, ProcDomainDetachDeviceFlags, enc.Bytes()); err == nil {
		return nil
	} else if flags != 0 {
		return err
	}
	enc2 := NewEncoder(len(deviceXML) + 64)
	enc2.WriteDomainRef(dom)
	enc2.WriteString(deviceXML)
	_, _, err := c.Call(ctx, ProcDomainDetachDevice, enc2.Bytes())
	return err
}

// SetDomainVCPUs updates live or config vCPU count via REMOTE_PROC_DOMAIN_SET_VCPUS_FLAGS (199).
func (c *Client) SetDomainVCPUs(ctx context.Context, dom DomainRef, nvcpus uint32, flags uint32) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(nvcpus)
	enc.WriteUint32(flags)
	_, _, err := c.Call(ctx, ProcDomainSetVcpusFlags, enc.Bytes())
	return err
}

// SetDomainMemory updates live or config memory allocation (in KiB) via REMOTE_PROC_DOMAIN_SET_MEMORY_FLAGS (204).
func (c *Client) SetDomainMemory(ctx context.Context, dom DomainRef, memoryKiB uint64, flags uint32) error {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint64(memoryKiB)
	enc.WriteUint32(flags)
	_, _, err := c.Call(ctx, ProcDomainSetMemoryFlags, enc.Bytes())
	return err
}

// QueryInterfaceAddresses calls REMOTE_PROC_DOMAIN_INTERFACE_ADDRESSES (353) for a specific source (Lease/Agent/ARP).
func (c *Client) QueryInterfaceAddresses(ctx context.Context, dom DomainRef, source uint32) ([]string, error) {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteUint32(source)
	enc.WriteUint32(0)
	dec, _, err := c.Call(ctx, ProcDomainInterfaceAddresses, enc.Bytes())
	if err != nil {
		return nil, err
	}
	nIfaces, err := dec.ReadUint32()
	if err != nil {
		return nil, err
	}
	var ips []string
	seen := make(map[string]bool)
	for i := uint32(0); i < nIfaces; i++ {
		if _, err := dec.ReadString(); err != nil { // name
			return ips, err
		}
		if _, err := dec.ReadOptString(); err != nil { // hwaddr
			return ips, err
		}
		nAddrs, err := dec.ReadUint32()
		if err != nil {
			return ips, err
		}
		for j := uint32(0); j < nAddrs; j++ {
			_, _ = dec.ReadInt32() // type (0=IPv4, 1=IPv6)
			addr, aErr := dec.ReadString()
			if aErr != nil {
				return ips, aErr
			}
			_, _ = dec.ReadUint32() // prefix
			addr = strings.TrimSpace(addr)
			if addr == "" || addr == "127.0.0.1" || addr == "::1" || strings.HasPrefix(addr, "fe80:") {
				continue
			}
			if !seen[addr] {
				seen[addr] = true
				ips = append(ips, addr)
			}
		}
	}
	return ips, nil
}

// QueryInterfaceAddressMap maps lowercase MAC addresses to discovered guest IPv4/IPv6 addresses across Lease/Agent/ARP sources.
func (c *Client) QueryInterfaceAddressMap(ctx context.Context, dom DomainRef) map[string][]string {
	out := make(map[string][]string)
	for _, src := range []uint32{IfaceAddrSrcLease, IfaceAddrSrcAgent, IfaceAddrSrcARP} {
		enc := NewEncoder(64)
		enc.WriteDomainRef(dom)
		enc.WriteUint32(src)
		enc.WriteUint32(0)
		dec, _, err := c.Call(ctx, ProcDomainInterfaceAddresses, enc.Bytes())
		if err != nil {
			continue
		}
		nIfaces, err := dec.ReadUint32()
		if err != nil || nIfaces > 1024 {
			continue
		}
		for i := uint32(0); i < nIfaces; i++ {
			if _, err := dec.ReadString(); err != nil {
				break
			}
			hwOpt, err := dec.ReadOptString()
			if err != nil {
				break
			}
			macKey := ""
			if hwOpt != nil {
				macKey = strings.ToLower(strings.TrimSpace(*hwOpt))
			}
			nAddrs, err := dec.ReadUint32()
			if err != nil || nAddrs > 1024 {
				break
			}
			for j := uint32(0); j < nAddrs; j++ {
				_, _ = dec.ReadInt32()
				addr, aErr := dec.ReadString()
				if aErr != nil {
					break
				}
				_, _ = dec.ReadUint32()
				addr = strings.TrimSpace(addr)
				if addr == "" || addr == "127.0.0.1" || addr == "::1" || strings.HasPrefix(addr, "fe80:") || macKey == "" {
					continue
				}
				dup := false
				for _, ex := range out[macKey] {
					if ex == addr {
						dup = true
						break
					}
				}
				if !dup {
					out[macKey] = append(out[macKey], addr)
				}
			}
		}
	}
	return out
}

// ResolveDomainIPs discovers guest IP addresses using a 3-tier cascade:
// 1. DHCP dnsmasq leases (zero guest agent needed)
// 2. QEMU Guest Agent (exact inside-guest IPs)
// 3. Libvirt ARP cache + optional host /proc/net/arp MAC lookup.
func (c *Client) ResolveDomainIPs(ctx context.Context, dom DomainRef, macHints []string) []string {
	seen := make(map[string]bool)
	var out []string
	addIPs := func(list []string) {
		for _, ip := range list {
			ip = strings.TrimSpace(ip)
			if ip != "" && !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}

	for _, src := range []uint32{IfaceAddrSrcLease, IfaceAddrSrcAgent, IfaceAddrSrcARP} {
		if ips, err := c.QueryInterfaceAddresses(ctx, dom, src); err == nil {
			addIPs(ips)
		}
	}
	if len(out) == 0 && c.execFn != nil && len(macHints) > 0 {
		if arpOut, err := c.execFn(ctx, "cat /proc/net/arp 2>/dev/null"); err == nil {
			macSet := make(map[string]bool, len(macHints))
			for _, m := range macHints {
				if m != "" {
					macSet[strings.ToLower(strings.TrimSpace(m))] = true
				}
			}
			for _, line := range strings.Split(arpOut, "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 4 && macSet[strings.ToLower(fields[3])] && fields[2] != "0x0" {
					addIPs([]string{fields[0]})
				}
			}
		}
	}
	// Sort IPv4 before IPv6 for predictable SSH/RDP jump targeting.
	sort.SliceStable(out, func(i, j int) bool {
		i4 := !strings.Contains(out[i], ":")
		j4 := !strings.Contains(out[j], ":")
		if i4 != j4 {
			return i4
		}
		return out[i] < out[j]
	})
	return out
}

// ListDomainSummaries enumerates all active and inactive domains and enriches each with state, XML hardware config, autostart, and guest IPs.
func (c *Client) ListDomainSummaries(ctx context.Context) ([]DomainSummary, error) {
	refs, err := c.ListAllDomains(ctx, 0)
	if err != nil {
		return nil, err
	}
	sort.Slice(refs, func(i, j int) bool {
		return strings.ToLower(refs[i].Name) < strings.ToLower(refs[j].Name)
	})
	out := make([]DomainSummary, 0, len(refs))
	for _, ref := range refs {
		sum := DomainSummary{
			Ref:        ref,
			UUIDString: FormatUUID(ref.UUID),
			SocketPath: c.socketPath,
			ConnectURI: c.uri,
		}
		if info, iErr := c.GetDomainInfo(ctx, ref); iErr == nil {
			sum.Info = info
		}
		if auto, aErr := c.GetDomainAutostart(ctx, ref); aErr == nil {
			sum.Autostart = auto
		}
		if hs, hErr := c.HasManagedSaveImage(ctx, ref); hErr == nil {
			sum.HasManagedSave = hs
		}
		if xmlStr, xErr := c.GetDomainXMLDesc(ctx, ref, DomainXMLSecure); xErr == nil {
			sum.RawXML = xmlStr
			if parsed, pErr := ParseDomainXML(xmlStr); pErr == nil {
				sum.Config = parsed
			}
		}
		if sum.Info.State.IsActive() {
			if inact, ixErr := c.GetDomainXMLDesc(ctx, ref, DomainXMLInactive); ixErr == nil {
				sum.InactiveXML = inact
				if parsedInact, pErr := ParseDomainXML(inact); pErr == nil {
					sum.InactiveConfig = parsedInact
				}
			} else {
				sum.InactiveConfig = sum.Config
			}
			var macs []string
			for _, nic := range sum.Config.Interfaces {
				if nic.MAC != "" {
					macs = append(macs, nic.MAC)
				}
			}
			sum.GuestIPs = c.ResolveDomainIPs(ctx, ref, macs)
			sum.NICIPs = c.QueryInterfaceAddressMap(ctx, ref)
		} else {
			sum.InactiveXML = sum.RawXML
			sum.InactiveConfig = sum.Config
		}
		out = append(out, sum)
	}
	return out, nil
}

// ListSnapshots enumerates all snapshots of dom and parses their XML metadata into chronological order.
func (c *Client) ListSnapshots(ctx context.Context, dom DomainRef) ([]SnapshotInfo, error) {
	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	enc.WriteInt32(1)
	enc.WriteUint32(0)
	dec, _, err := c.Call(ctx, ProcDomainListAllSnapshots, enc.Bytes())
	if err != nil {
		return nil, err
	}
	n, err := dec.ReadUint32()
	if err != nil {
		return nil, err
	}
	if n > 65536 || int(n)*4 > dec.Remaining() {
		return nil, fmt.Errorf("libvirt: invalid snapshot count %d (remaining=%d)", n, dec.Remaining())
	}
	refs := make([]SnapshotRef, 0, min(int(n), maxLibvirtXDRListCap))
	for i := uint32(0); i < n; i++ {
		sr, rErr := dec.ReadSnapshotRef()
		if rErr != nil {
			return nil, rErr
		}
		refs = append(refs, sr)
	}
	_, _ = dec.ReadInt32()

	out := make([]SnapshotInfo, 0, len(refs))
	for _, sr := range refs {
		xEnc := NewEncoder(64)
		xEnc.WriteSnapshotRef(sr)
		xEnc.WriteUint32(0)
		info := SnapshotInfo{Name: sr.Name}
		if xDec, _, xErr := c.Call(ctx, ProcDomainSnapshotGetXMLDesc, xEnc.Bytes()); xErr == nil {
			if xmlStr, sErr := xDec.ReadString(); sErr == nil {
				parsed := ParseSnapshotXML(xmlStr)
				if parsed.Name != "" {
					info = parsed
				}
			}
		}
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreationTime != out[j].CreationTime {
			return out[i].CreationTime < out[j].CreationTime
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// CreateSnapshot creates a new domain snapshot via REMOTE_PROC_DOMAIN_SNAPSHOT_CREATE_XML (185).
func (c *Client) CreateSnapshot(ctx context.Context, dom DomainRef, name, description string) (SnapshotRef, error) {
	xmlStr := BuildSnapshotCreateXML(name, description)
	enc := NewEncoder(len(xmlStr) + 64)
	enc.WriteDomainRef(dom)
	enc.WriteString(xmlStr)
	enc.WriteUint32(0)
	dec, _, err := c.Call(ctx, ProcDomainSnapshotCreateXML, enc.Bytes())
	if err != nil {
		return SnapshotRef{}, err
	}
	return dec.ReadSnapshotRef()
}

// RevertToSnapshot reverts dom to snapshotName via REMOTE_PROC_DOMAIN_REVERT_TO_SNAPSHOT (192).
func (c *Client) RevertToSnapshot(ctx context.Context, dom DomainRef, snapshotName string, force bool) error {
	enc := NewEncoder(64)
	enc.WriteSnapshotRef(SnapshotRef{Name: snapshotName, Domain: dom})
	var flags uint32
	if force {
		flags = 4 // VIR_DOMAIN_SNAPSHOT_REVERT_FORCE
	}
	enc.WriteUint32(flags)
	_, _, err := c.Call(ctx, ProcDomainRevertToSnapshot, enc.Bytes())
	return err
}

// DeleteSnapshot deletes snapshotName via REMOTE_PROC_DOMAIN_SNAPSHOT_DELETE (193).
func (c *Client) DeleteSnapshot(ctx context.Context, dom DomainRef, snapshotName string, flags uint32) error {
	enc := NewEncoder(64)
	enc.WriteSnapshotRef(SnapshotRef{Name: snapshotName, Domain: dom})
	enc.WriteUint32(flags)
	_, _, err := c.Call(ctx, ProcDomainSnapshotDelete, enc.Bytes())
	return err
}

// ListStoragePools lists all storage pools on the hypervisor with capacity and target path details.
func (c *Client) ListStoragePools(ctx context.Context) ([]StoragePoolSummary, error) {
	enc := NewEncoder(16)
	enc.WriteInt32(1)
	enc.WriteUint32(0)
	dec, _, err := c.Call(ctx, ProcConnectListAllStoragePools, enc.Bytes())
	if err != nil {
		return nil, err
	}
	n, err := dec.ReadUint32()
	if err != nil {
		return nil, err
	}
	if n > 65536 || int(n)*4 > dec.Remaining() {
		return nil, fmt.Errorf("libvirt: invalid storage pool count %d (remaining=%d)", n, dec.Remaining())
	}
	refs := make([]StoragePoolRef, 0, min(int(n), maxLibvirtXDRListCap))
	for i := uint32(0); i < n; i++ {
		pr, rErr := dec.ReadStoragePoolRef()
		if rErr != nil {
			return nil, rErr
		}
		refs = append(refs, pr)
	}
	_, _ = dec.ReadUint32()

	out := make([]StoragePoolSummary, 0, len(refs))
	for _, pr := range refs {
		sp := StoragePoolSummary{
			Ref:        pr,
			UUIDString: FormatUUID(pr.UUID),
		}
		iEnc := NewEncoder(48)
		iEnc.WriteStoragePoolRef(pr)
		if iDec, _, iErr := c.Call(ctx, ProcStoragePoolGetInfo, iEnc.Bytes()); iErr == nil {
			sp.State, _ = iDec.ReadUint32()
			sp.CapacityB, _ = iDec.ReadUint64()
			sp.AllocB, _ = iDec.ReadUint64()
			sp.AvailB, _ = iDec.ReadUint64()
		}
		xEnc := NewEncoder(48)
		xEnc.WriteStoragePoolRef(pr)
		xEnc.WriteUint32(0)
		if xDec, _, xErr := c.Call(ctx, ProcStoragePoolGetXMLDesc, xEnc.Bytes()); xErr == nil {
			if xmlStr, sErr := xDec.ReadString(); sErr == nil {
				sp.RawXML = xmlStr
				sp.TargetPath = ParseStoragePoolTargetPath(xmlStr)
			}
		}
		out = append(out, sp)
	}
	return out, nil
}

// ListStorageVolumes lists all volumes inside pool.
func (c *Client) ListStorageVolumes(ctx context.Context, pool StoragePoolRef) ([]StorageVolSummary, error) {
	enc := NewEncoder(48)
	enc.WriteStoragePoolRef(pool)
	enc.WriteInt32(1)
	enc.WriteUint32(0)
	dec, _, err := c.Call(ctx, ProcStoragePoolListAllVolumes, enc.Bytes())
	if err != nil {
		return nil, err
	}
	n, err := dec.ReadUint32()
	if err != nil {
		return nil, err
	}
	if n > 65536 || int(n)*4 > dec.Remaining() {
		return nil, fmt.Errorf("libvirt: invalid storage volume count %d (remaining=%d)", n, dec.Remaining())
	}
	refs := make([]StorageVolRef, 0, min(int(n), maxLibvirtXDRListCap))
	for i := uint32(0); i < n; i++ {
		vr, rErr := dec.ReadStorageVolRef()
		if rErr != nil {
			return nil, rErr
		}
		refs = append(refs, vr)
	}
	_, _ = dec.ReadUint32()

	out := make([]StorageVolSummary, 0, len(refs))
	for _, vr := range refs {
		sv := StorageVolSummary{Ref: vr, Path: vr.Key}
		iEnc := NewEncoder(64)
		iEnc.WriteStorageVolRef(vr)
		if iDec, _, iErr := c.Call(ctx, ProcStorageVolGetInfo, iEnc.Bytes()); iErr == nil {
			sv.Type, _ = iDec.ReadInt32()
			sv.CapacityB, _ = iDec.ReadUint64()
			sv.AllocB, _ = iDec.ReadUint64()
		}
		xEnc := NewEncoder(64)
		xEnc.WriteStorageVolRef(vr)
		xEnc.WriteUint32(0)
		if xDec, _, xErr := c.Call(ctx, ProcStorageVolGetXMLDesc, xEnc.Bytes()); xErr == nil {
			if xmlStr, sErr := xDec.ReadString(); sErr == nil {
				p, f := ParseStorageVolTargetPath(xmlStr)
				if p != "" {
					sv.Path = p
				}
				sv.Format = f
			}
		}
		out = append(out, sv)
	}
	return out, nil
}

// CreateStorageVolume allocates a new qcow2/raw disk volume in pool and returns its host filesystem path.
func (c *Client) CreateStorageVolume(ctx context.Context, pool StoragePoolRef, volName string, sizeGB uint64, format string) (StorageVolRef, string, error) {
	volXML := BuildStorageVolCreateXML(volName, sizeGB, format)
	enc := NewEncoder(len(volXML) + 64)
	enc.WriteStoragePoolRef(pool)
	enc.WriteString(volXML)
	enc.WriteUint32(0)
	dec, _, err := c.Call(ctx, ProcStorageVolCreateXML, enc.Bytes())
	if err != nil {
		return StorageVolRef{}, "", err
	}
	vr, err := dec.ReadStorageVolRef()
	if err != nil {
		return StorageVolRef{}, "", err
	}
	hostPath := vr.Key
	xEnc := NewEncoder(64)
	xEnc.WriteStorageVolRef(vr)
	xEnc.WriteUint32(0)
	if xDec, _, xErr := c.Call(ctx, ProcStorageVolGetXMLDesc, xEnc.Bytes()); xErr == nil {
		if xmlStr, sErr := xDec.ReadString(); sErr == nil {
			if p, _ := ParseStorageVolTargetPath(xmlStr); p != "" {
				hostPath = p
			}
		}
	}
	return vr, hostPath, nil
}

// ListNetworks returns virtual network names defined on the hypervisor (e.g. "default").
func (c *Client) ListNetworks(ctx context.Context) ([]NetworkRef, error) {
	enc := NewEncoder(16)
	enc.WriteInt32(1)
	enc.WriteUint32(0)
	dec, _, err := c.Call(ctx, ProcConnectListAllNetworks, enc.Bytes())
	if err != nil {
		return nil, err
	}
	n, err := dec.ReadUint32()
	if err != nil {
		return nil, err
	}
	if n > 65536 || int(n)*4 > dec.Remaining() {
		return nil, fmt.Errorf("libvirt: invalid network count %d (remaining=%d)", n, dec.Remaining())
	}
	out := make([]NetworkRef, 0, min(int(n), maxLibvirtXDRListCap))
	for i := uint32(0); i < n; i++ {
		nr, rErr := dec.ReadNetworkRef()
		if rErr != nil {
			return nil, rErr
		}
		out = append(out, nr)
	}
	_, _ = dec.ReadUint32()
	return out, nil
}

// GetNetworkXMLDesc fetches the XML configuration for a virtual network via REMOTE_PROC_NETWORK_GET_XML_DESC (43).
func (c *Client) GetNetworkXMLDesc(ctx context.Context, netRef NetworkRef, flags uint32) (string, error) {
	enc := NewEncoder(64)
	enc.WriteNetworkRef(netRef)
	enc.WriteUint32(flags)
	dec, _, err := c.Call(ctx, ProcNetworkGetXMLDesc, enc.Bytes())
	if err != nil {
		return "", err
	}
	return dec.ReadString()
}

// IsNetworkActive reports whether netRef is currently active on the hypervisor via REMOTE_PROC_NETWORK_IS_ACTIVE (152).
func (c *Client) IsNetworkActive(ctx context.Context, netRef NetworkRef) (bool, error) {
	enc := NewEncoder(64)
	enc.WriteNetworkRef(netRef)
	dec, _, err := c.Call(ctx, ProcNetworkIsActive, enc.Bytes())
	if err != nil {
		return false, err
	}
	v, err := dec.ReadInt32()
	return v != 0, err
}

// ListNetworkSummaries enumerates all virtual networks together with their forward mode (NAT/Route/Bridge/Isolated), bridge device, and subnet.
func (c *Client) ListNetworkSummaries(ctx context.Context) ([]NetworkSummary, error) {
	refs, err := c.ListNetworks(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]NetworkSummary, 0, len(refs))
	for _, nr := range refs {
		sum := NetworkSummary{
			Ref:         nr,
			Active:      true,
			ForwardMode: "nat",
		}
		if act, aErr := c.IsNetworkActive(ctx, nr); aErr == nil {
			sum.Active = act
		}
		if xmlStr, xErr := c.GetNetworkXMLDesc(ctx, nr, 0); xErr == nil && xmlStr != "" {
			parsed := ParseNetworkXML(xmlStr)
			sum.Bridge = parsed.Bridge
			if parsed.ForwardMode != "" {
				sum.ForwardMode = parsed.ForwardMode
			}
			sum.ForwardDev = parsed.ForwardDev
			sum.IPv4Address = parsed.IPv4Address
			sum.IPv4Prefix = parsed.IPv4Prefix
		}
		out = append(out, sum)
	}
	return out, nil
}

// ============================================================================
// Bidirectional VIR_NET_STREAM Out-of-Band Serial / Virtio Console
// ============================================================================

// ConsoleStream implements io.ReadWriteCloser over libvirt's VIR_NET_STREAM protocol (REMOTE_PROC_DOMAIN_OPEN_CONSOLE = 201).
type ConsoleStream struct {
	client *Client
	serial uint32
	proc   int32

	rxMu   sync.Mutex
	rxCond *sync.Cond
	rxBuf  bytes.Buffer
	rxDone bool
	rxErr  error
	closed atomic.Bool
}

// OpenDomainConsole opens an out-of-band serial or virtio console stream to dom.
func (c *Client) OpenDomainConsole(ctx context.Context, dom DomainRef, devName string, force bool) (*ConsoleStream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	serial := c.nextSerial.Add(1)
	replyCh := make(chan pendingReply, 1)
	st := &ConsoleStream{
		client: c,
		serial: serial,
		proc:   ProcDomainOpenConsole,
	}
	st.rxCond = sync.NewCond(&st.rxMu)

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	c.pending[serial] = replyCh
	c.streams[serial] = st
	c.mu.Unlock()

	enc := NewEncoder(64)
	enc.WriteDomainRef(dom)
	if strings.TrimSpace(devName) == "" {
		enc.WriteOptString(nil)
	} else {
		dn := strings.TrimSpace(devName)
		enc.WriteOptString(&dn)
	}
	var flags uint32
	if force {
		flags |= ConsoleForce
	}
	enc.WriteUint32(flags)

	frame := EncodeFrame(MessageHeader{
		Program: RemoteProgram,
		Version: RemoteProtocolVersion,
		Proc:    ProcDomainOpenConsole,
		Type:    MsgCall,
		Serial:  serial,
		Status:  StatusOK,
	}, enc.Bytes())

	if err := c.sendRawFrame(frame); err != nil {
		c.unregisterStream(serial)
		return nil, err
	}

	select {
	case <-ctx.Done():
		c.unregisterStream(serial)
		return nil, ctx.Err()
	case rep := <-replyCh:
		if rep.err != nil {
			c.unregisterStream(serial)
			return nil, rep.err
		}
		return st, nil
	}
}

func (c *Client) unregisterStream(serial uint32) {
	c.mu.Lock()
	delete(c.pending, serial)
	delete(c.streams, serial)
	c.mu.Unlock()
}

func (s *ConsoleStream) handleIncomingFrame(hdr MessageHeader, body []byte) {
	if hdr.Type == MsgStreamHole {
		return
	}
	switch hdr.Status {
	case StatusContinue:
		if len(body) == 0 {
			s.abortFromServer(io.EOF)
			return
		}
		s.rxMu.Lock()
		if !s.rxDone {
			chunk := body
			if len(chunk) > maxConsoleRingBytes {
				chunk = chunk[len(chunk)-maxConsoleRingBytes:]
			}
			if overflow := s.rxBuf.Len() + len(chunk) - maxConsoleRingBytes; overflow > 0 {
				_ = s.rxBuf.Next(overflow)
			}
			_, _ = s.rxBuf.Write(chunk)
			if s.rxCond != nil {
				s.rxCond.Broadcast()
			}
		}
		s.rxMu.Unlock()
	case StatusOK:
		s.abortFromServer(io.EOF)
	case StatusError:
		s.abortFromServer(DecodeRemoteError(body))
	}
}

func (s *ConsoleStream) abortFromServer(err error) {
	if s.closed.CompareAndSwap(false, true) {
		s.client.unregisterStream(s.serial)
	}
	if err == nil {
		err = io.EOF
	}
	s.rxMu.Lock()
	if !s.rxDone {
		s.rxDone = true
		s.rxErr = err
		if s.rxCond != nil {
			s.rxCond.Broadcast()
		}
	}
	s.rxMu.Unlock()
}

// Read reads raw terminal output bytes emitted by the guest serial console.
func (s *ConsoleStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if s.rxCond == nil {
		s.rxCond = sync.NewCond(&s.rxMu)
	}
	for s.rxBuf.Len() == 0 && !s.rxDone {
		s.rxCond.Wait()
	}
	if s.rxBuf.Len() > 0 {
		return s.rxBuf.Read(p)
	}
	if s.rxErr != nil {
		return 0, s.rxErr
	}
	return 0, io.EOF
}

// Write transmits raw terminal input bytes to the guest serial console in VIR_NET_STREAM chunks.
func (s *ConsoleStream) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	const maxChunk = 65536
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxChunk {
			chunk = p[:maxChunk]
		}
		frame := EncodeFrame(MessageHeader{
			Program: RemoteProgram,
			Version: RemoteProtocolVersion,
			Proc:    s.proc,
			Type:    MsgStream,
			Serial:  s.serial,
			Status:  StatusContinue,
		}, chunk)
		if err := s.client.sendRawFrame(frame); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// Close sends a clean VIR_NET_STREAM StatusOK EOF packet to libvirtd and closes the local pipe.
func (s *ConsoleStream) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		s.client.unregisterStream(s.serial)
		eofFrame := EncodeFrame(MessageHeader{
			Program: RemoteProgram,
			Version: RemoteProtocolVersion,
			Proc:    s.proc,
			Type:    MsgStream,
			Serial:  s.serial,
			Status:  StatusOK,
		}, nil)
		_ = s.client.sendRawFrame(eofFrame)
		s.rxMu.Lock()
		if !s.rxDone {
			s.rxDone = true
			s.rxErr = io.ErrClosedPipe
			if s.rxCond != nil {
				s.rxCond.Broadcast()
			}
		}
		s.rxMu.Unlock()
	}
	return nil
}
