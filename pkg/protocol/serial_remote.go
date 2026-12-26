/**
 * @file serial_remote.go
 * @brief Remote SSH Target Serial / UART bridge (`serial-ssh://`) powered by the fileless `memfd`
 *        multi-architecture native Go agent (`pkg/remoteagent`, supporting Linux `termios2`/`BOTHER`
 *        arbitrary baud rates and live in-band `ioctl` DTR/RTS/CTS/DSR/DCD/RI/Break control on the open fd),
 *        with a pure POSIX `stty` emergency fallback for non-ELF targets (zero Python dependency).
 * @ingroup protocol
 */
package protocol

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/remoteagent"
)

type boundSSHContextKey struct{}

// ContextWithBoundSSHSession attaches an already-connected *SSHSession to ctx so Opening a `serial-ssh://`
// session multiplexes directly over the existing SSH connection and shares its persistent in-memory `memfd` agent.
func ContextWithBoundSSHSession(ctx context.Context, sshSess *SSHSession) context.Context {
	if sshSess == nil {
		return ctx
	}
	return context.WithValue(ctx, boundSSHContextKey{}, sshSess)
}

// BoundSSHSessionFromContext retrieves an attached *SSHSession from ctx if present and still connected.
func BoundSSHSessionFromContext(ctx context.Context) *SSHSession {
	if ctx == nil {
		return nil
	}
	if s, ok := ctx.Value(boundSSHContextKey{}).(*SSHSession); ok && s != nil && s.State() == StateConnected {
		return s
	}
	return nil
}

// RemoteSerialExecBridge abstracts the remote SSH host's command & streaming channel capabilities
// (implemented natively by *SSHSession and easily mockable in deterministic unit tests).
type RemoteSerialExecBridge interface {
	ExecCommand(ctx context.Context, command string) (string, error)
	ExecStream(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error
	Close() error
}

// IsWindowsSerialPortPath reports whether devPath names a Windows COM serial port (`COM1`..`COM999`, `/COM3`, or `\\.\COM12`).
func IsWindowsSerialPortPath(devPath string) bool {
	s := strings.TrimSpace(devPath)
	s = strings.TrimPrefix(s, "/")
	upper := strings.ToUpper(s)
	upper = strings.TrimPrefix(upper, `\\.\`)
	if !strings.HasPrefix(upper, "COM") || len(upper) < 4 {
		return false
	}
	for i := 3; i < len(upper); i++ {
		if upper[i] < '0' || upper[i] > '9' {
			return false
		}
	}
	return true
}

// BuildWindowsRemoteSerialBridgeCommand constructs a shell-agnostic PowerShell `-EncodedCommand` raw binary stdio bridge
// opening a Windows `COM` port via `.NET` `System.IO.Ports.SerialPort` over SSH `ExecStream`.
func BuildWindowsRemoteSerialBridgeCommand(devPath string, baud, dataBits int, parity, stopBits string, dtr, rts bool) string {
	com := strings.ToUpper(strings.TrimPrefix(strings.TrimSpace(devPath), "/"))
	com = strings.TrimPrefix(com, `\\.\`)
	if baud <= 0 {
		baud = 115200
	}
	if dataBits < 5 || dataBits > 8 {
		dataBits = 8
	}
	psParity := "None"
	switch strings.ToLower(strings.TrimSpace(parity)) {
	case "even", "e":
		psParity = "Even"
	case "odd", "o":
		psParity = "Odd"
	case "mark", "m":
		psParity = "Mark"
	case "space", "s":
		psParity = "Space"
	}
	psStop := "One"
	switch strings.TrimSpace(stopBits) {
	case "2":
		psStop = "Two"
	case "1.5":
		psStop = "OnePointFive"
	}
	dtrVal := "$false"
	if dtr {
		dtrVal = "$true"
	}
	rtsVal := "$false"
	if rts {
		rtsVal = "$true"
	}
	script := fmt.Sprintf(`$ErrorActionPreference = 'Stop'
$sp = New-Object System.IO.Ports.SerialPort '%s', %d, ([System.IO.Ports.Parity]::%s), %d, ([System.IO.Ports.StopBits]::%s)
$sp.DtrEnable = %s
$sp.RtsEnable = %s
$sp.ReadTimeout = 50
$sp.Open()
$stdin = [Console]::OpenStandardInput()
$stdout = [Console]::OpenStandardOutput()
$rxBuf = New-Object byte[] 4096
$txTask = [System.Threading.Tasks.Task]::Run([Action]{
    $b = New-Object byte[] 1024
    try {
        while ($sp.IsOpen) {
            $n = $stdin.Read($b, 0, $b.Length)
            if ($n -le 0) { break }
            $sp.BaseStream.Write($b, 0, $n)
            $sp.BaseStream.Flush()
        }
    } catch {}
    try { $sp.Close() } catch {}
})
try {
    while ($sp.IsOpen -and -not $txTask.IsCompleted) {
        try {
            $r = $sp.BaseStream.Read($rxBuf, 0, $rxBuf.Length)
            if ($r -gt 0) {
                $stdout.Write($rxBuf, 0, $r)
                $stdout.Flush()
            }
        } catch [TimeoutException] {}
    }
} finally {
    try { $sp.Close() } catch {}
}`, strings.ReplaceAll(com, "'", ""), baud, psParity, dataBits, psStop, dtrVal, rtsVal)
	return "powershell.exe -NoProfile -NonInteractive -EncodedCommand " + encodePowerShellBase64UTF16LE(script)
}

// BuildRemoteSerialBridgeCommand constructs a minimal POSIX `stty` + `cat` fallback command used ONLY when
// a remote appliance cannot execute ELF binaries (zero Python scripts).
func BuildRemoteSerialBridgeCommand(devPath string, baud, dataBits int, parity, stopBits string, _, _, useSudo bool) string {
	qDev := "'" + strings.ReplaceAll(devPath, "'", `'\''`) + "'"
	if baud <= 0 {
		baud = 115200
	}
	if dataBits < 5 || dataBits > 8 {
		dataBits = 8
	}
	sudoPfx := ""
	if useSudo {
		sudoPfx = "sudo -n "
	}

	csFlag := fmt.Sprintf("cs%d", dataBits)
	parFlag := "-parenb"
	switch strings.ToLower(parity) {
	case "even":
		parFlag = "parenb -parodd"
	case "odd":
		parFlag = "parenb parodd"
	}
	stopFlag := "-cstopb"
	if stopBits == "2" || stopBits == "1.5" {
		stopFlag = "cstopb"
	}

	return strings.Join([]string{
		fmt.Sprintf(`if [ ! -e %s ]; then printf 'remote serial device not found: %%s\n' %s >&2; exit 1; fi`, qDev, qDev),
		fmt.Sprintf(`(%sstty -F %s %d %s %s %s raw -echo -echoe -echok -icanon -isig -ixon -ixoff -icrnl -opost 2>/dev/null || %sstty -f %s %d %s %s %s raw -echo 2>/dev/null) || true`,
			sudoPfx, qDev, baud, csFlag, parFlag, stopFlag, sudoPfx, qDev, baud, csFlag, parFlag, stopFlag),
		fmt.Sprintf(`%scat %s & RPID=$!; trap "kill $RPID 2>/dev/null" EXIT INT TERM; %scat > %s`, sudoPfx, qDev, sudoPfx, qDev),
	}, "\n")
}

// RemoteSSHSerialSession implements StreamSession and PacketSession over a serial UART attached to a remote SSH server.
type RemoteSSHSerialSession struct {
	core       *sessionCore
	bridge     RemoteSerialExecBridge
	ownsBridge bool
	hostAddr   string
	devName    string
	useSudo    bool

	// Fileless in-memory `memfd` agent multiplexed UART stream (primary zero-Python path)
	agentClient *remoteagent.Client
	ownsAgent   bool
	agentStream *remoteagent.RemoteSerialStream

	// Fallback POSIX pipe I/O when agentStream is nil
	txWriter io.WriteCloser
	rxReader io.ReadCloser
	cancelFn context.CancelFunc

	pinMu    sync.Mutex
	dtrState bool
	rtsState bool
	writeMu  sync.Mutex
	splitter FrameSplitter

	streamActive atomic.Bool
	streamCond   *sync.Cond
	streamBuf    bytes.Buffer
	streamClosed bool

	closeOnce sync.Once
	closeCh   chan struct{}
}

var (
	_ StreamSession = (*RemoteSSHSerialSession)(nil)
	_ PacketSession = (*RemoteSSHSerialSession)(nil)
)

// OpenRemoteSSHSerial opens a bidirectional binary UART stream on a remote SSH host via the fileless `memfd`
// multi-arch agent (falling back to POSIX `stty` only if the target cannot bootstrap native binaries).
func OpenRemoteSSHSerial(ctx context.Context, req OpenRequest, bridge RemoteSerialExecBridge, ownsBridge bool) (*RemoteSSHSerialSession, error) {
	dev := strings.TrimSpace(req.Config.String("path"))
	if strings.HasPrefix(strings.ToUpper(dev), "/COM") && len(dev) >= 5 {
		dev = strings.TrimPrefix(dev, "/")
	}
	if dev == "" {
		return nil, fmt.Errorf("remote serial: missing remote serial port path (e.g. /dev/ttyUSB0)")
	}

	host := strings.TrimSpace(req.Config.String("host"))
	port := req.Config.Int("port")
	if port <= 0 {
		port = 22
	}

	if bridge == nil {
		if bound := BoundSSHSessionFromContext(ctx); bound != nil {
			bridge = bound
			ownsBridge = false
			if host == "" {
				_, bCfg, _ := ParseURI(bound.URI())
				host = bCfg.String("host")
			}
		} else {
			if host == "" {
				return nil, fmt.Errorf("remote serial: missing remote SSH host")
			}
			kPath := defaultIfEmpty(req.Config.String("key_path"), req.Config.String("key_file"))
			pemInline := strings.TrimSpace(req.Config.String("private_key_pem"))
			sshCfg := ConfigMap{
				"host":        host,
				"port":        port,
				"user":        defaultIfEmpty(req.Config.String("user"), "root"),
				"password":    req.Config.String("password"),
				"key_path":    kPath,
				"passphrase":  req.Config.String("passphrase"),
				"totp_secret": req.Config.String("totp_secret"),
			}
			authMethod := "auto"
			if kPath != "" || pemInline != "" {
				authMethod = "key"
			} else if sshCfg.String("password") != "" {
				authMethod = "password"
			}
			sshCfg["auth_method"] = authMethod

			sshDrv := NewSSHDriver()
			normSSH, vErr := sshDrv.Schema().ValidateAndNormalize(sshCfg)
			if vErr != nil {
				return nil, fmt.Errorf("remote serial ssh config: %w", vErr)
			}
			if pemInline != "" {
				normSSH["private_key_pem"] = pemInline
			}
			rawSess, oErr := sshDrv.Open(ctx, OpenRequest{
				SessionID:  req.SessionID + "-ssh",
				Scheme:     "ssh",
				URI:        fmt.Sprintf("ssh://%s@%s:%d", normSSH.String("user"), host, port),
				Config:     normSSH,
				Transport:  req.Transport,
				AuthPrompt: req.AuthPrompt,
			})
			if oErr != nil {
				return nil, fmt.Errorf("remote serial ssh connect %s:%d: %w", host, port, oErr)
			}
			sshSess, ok := rawSess.(*SSHSession)
			if !ok {
				_ = rawSess.Close()
				return nil, fmt.Errorf("remote serial: unexpected SSH session type")
			}
			bridge = sshSess
			ownsBridge = true
		}
	}

	baud := req.Config.Int("baud")
	if baud <= 0 {
		baud = 115200
	}
	dataBits, _ := strconv.Atoi(req.Config.String("databits"))
	if dataBits < 5 || dataBits > 8 {
		dataBits = 8
	}
	parity := defaultIfEmpty(req.Config.String("parity"), "none")
	stopBits := defaultIfEmpty(req.Config.String("stopbits"), "1")
	initDTR := req.Config.Bool("dtr")
	initRTS := req.Config.Bool("rts")
	useSudo := req.Config.Bool("sudo")

	isWinCOM := IsWindowsSerialPortPath(dev)

	// Primary Path (Experimental ON, non-Windows targets): Fileless in-memory `memfd` native Go agent (`pkg/remoteagent`)
	var agentCli *remoteagent.Client
	var ownsAgent bool
	if !isWinCOM && ExperimentalRemoteAgentEnabled() {
		if provider, ok := bridge.(RemoteAgentProvider); ok {
		if cli, aErr := provider.EnsureRemoteAgent(ctx, useSudo); aErr == nil {
			agentCli = cli
			ownsAgent = false
		}
		} else {
			if cli, aErr := remoteagent.Bootstrap(ctx, bridge, remoteagent.BootstrapOptions{UseSudo: useSudo}); aErr == nil {
				agentCli = cli
				ownsAgent = true
			}
		}
	}

	if agentCli != nil {
		st, oErr := agentCli.OpenSerialStream(ctx, remoteagent.SerialOpenParams{
			Path:     dev,
			Baud:     baud,
			DataBits: dataBits,
			Parity:   parity,
			StopBits: stopBits,
			DTR:      initDTR,
			RTS:      initRTS,
		})
		if oErr != nil {
			if ownsAgent {
				_ = agentCli.Close()
			}
			if ownsBridge {
				_ = bridge.Close()
			}
			return nil, fmt.Errorf("remote serial agent open %s on %s: %w", dev, host, oErr)
		}

		sess := &RemoteSSHSerialSession{
			core:        newSessionCore(req.SessionID, "serial", req.URI, 4096),
			bridge:      bridge,
			ownsBridge:  ownsBridge,
			hostAddr:    host,
			devName:     host + ":" + dev,
			useSudo:     useSudo,
			agentClient: agentCli,
			ownsAgent:   ownsAgent,
			agentStream: st,
			txWriter:    st,
			rxReader:    st,
			dtrState:    initDTR,
			rtsState:    initRTS,
			splitter:    req.Splitter,
			streamCond:  sync.NewCond(&sync.Mutex{}),
			closeCh:     make(chan struct{}),
		}
		if sess.splitter == nil {
			sess.splitter = PassthroughSplitter{}
		}
		if asyncSp, ok := sess.splitter.(AsyncFrameSplitter); ok {
			asyncSp.SetAsyncEmit(func(raw []byte) {
				sess.deliverRX(raw)
			})
		}
		sess.core.setState(StateConnected, nil)
		go sess.readLoop()
		return sess, nil
	}

	// Stream Bridge Path: native `.NET SerialPort` binary stdio pump on Windows SSH targets, or POSIX `stty` + `cat` fallback
	var bridgeCmd string
	if isWinCOM {
		bridgeCmd = BuildWindowsRemoteSerialBridgeCommand(dev, baud, dataBits, parity, stopBits, initDTR, initRTS)
	} else {
		bridgeCmd = BuildRemoteSerialBridgeCommand(dev, baud, dataBits, parity, stopBits, initDTR, initRTS, useSudo)
	}

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	var stderrBuf syncByteBuffer

	streamCtx, cancel := context.WithCancel(context.Background())

	sess := &RemoteSSHSerialSession{
		core:       newSessionCore(req.SessionID, "serial", req.URI, 4096),
		bridge:     bridge,
		ownsBridge: ownsBridge,
		hostAddr:   host,
		devName:    host + ":" + dev,
		useSudo:    useSudo,
		txWriter:   stdinW,
		rxReader:   stdoutR,
		cancelFn:   cancel,
		dtrState:   initDTR,
		rtsState:   initRTS,
		splitter:   req.Splitter,
		streamCond: sync.NewCond(&sync.Mutex{}),
		closeCh:    make(chan struct{}),
	}
	if sess.splitter == nil {
		sess.splitter = PassthroughSplitter{}
	}
	if asyncSp, ok := sess.splitter.(AsyncFrameSplitter); ok {
		asyncSp.SetAsyncEmit(func(raw []byte) {
			sess.deliverRX(raw)
		})
	}

	earlyErrCh := make(chan error, 1)
	go func() {
		err := bridge.ExecStream(streamCtx, bridgeCmd, stdinR, stdoutW, &stderrBuf)
		_ = stdoutW.Close()
		_ = stdinR.Close()
		if err != nil {
			msg := strings.TrimSpace(stderrBuf.String())
			if msg != "" {
				err = fmt.Errorf("%w (%s)", err, msg)
			}
			select {
			case earlyErrCh <- err:
			default:
			}
			sess.core.setState(StateError, err)
		}
		_ = sess.Close()
	}()

	select {
	case err := <-earlyErrCh:
		_ = sess.Close()
		return nil, fmt.Errorf("remote serial open %s on %s: %w", dev, host, err)
	case <-time.After(35 * time.Millisecond):
	}

	sess.core.setState(StateConnected, nil)
	go sess.readLoop()
	return sess, nil
}

// AgentBadge returns the active fileless agent descriptor (e.g. `memfd-perl · linux/arm64`), or `"posix-stty"` on fallback.
func (s *RemoteSSHSerialSession) AgentBadge() string {
	if s != nil && s.agentClient != nil {
		return s.agentClient.SummaryBadge()
	}
	return "posix-stty"
}

// AgentExePath returns the remote `/proc/self/exe` link reported by the in-memory agent (e.g. `/memfd:myterm (deleted)`).
func (s *RemoteSSHSerialSession) AgentExePath() string {
	if s != nil && s.agentClient != nil {
		return s.agentClient.Hello().ExePath
	}
	return ""
}

type syncByteBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncByteBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncByteBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func defaultIfEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return strings.TrimSpace(v)
}

func (s *RemoteSSHSerialSession) ID() string          { return s.core.ID() }
func (s *RemoteSSHSerialSession) Protocol() string    { return s.core.Protocol() }
func (s *RemoteSSHSerialSession) URI() string         { return s.core.URI() }
func (s *RemoteSSHSerialSession) State() SessionState { return s.core.State() }
func (s *RemoteSSHSerialSession) Stats() SessionStats { return s.core.statsSnapshot(1) }
func (s *RemoteSSHSerialSession) OnStateChange(fn func(SessionState, error)) func() {
	return s.core.OnStateChange(fn)
}
func (s *RemoteSSHSerialSession) Tap(fn func(Frame)) func() { return s.core.Tap(fn) }

func (s *RemoteSSHSerialSession) deliverRX(raw []byte) {
	if post, ok := s.splitter.(FramePostProcessor); ok {
		payload, meta, keep := post.ProcessRX(raw)
		if !keep {
			s.core.dropped.Add(1)
			return
		}
		s.core.emitFrame(DirRX, "remote-uart", s.devName, s.devName, payload, meta)
		return
	}
	s.core.emitFrame(DirRX, "remote-uart", s.devName, s.devName, raw, nil)
}

func (s *RemoteSSHSerialSession) readLoop() {
	buf := make([]byte, 4096)
	defer func() {
		for _, rem := range s.splitter.Flush() {
			if len(rem) > 0 {
				s.deliverRX(rem)
			}
		}
		_ = s.Close()
	}()
	for {
		n, err := s.rxReader.Read(buf)
		if n > 0 {
			chunk := make([]byte, n)
			copy(chunk, buf[:n])

			s.streamCond.L.Lock()
			if s.streamActive.Load() {
				for s.streamBuf.Len() >= maxStreamBacklog && !s.streamClosed {
					s.streamCond.Wait()
				}
				if !s.streamClosed {
					_, _ = s.streamBuf.Write(chunk)
					s.streamCond.Broadcast()
				}
			} else if !s.streamClosed {
				if overflow := s.streamBuf.Len() + len(chunk) - maxStreamBacklog; overflow > 0 {
					_ = s.streamBuf.Next(overflow)
				}
				_, _ = s.streamBuf.Write(chunk)
				s.streamCond.Broadcast()
			}
			s.streamCond.L.Unlock()

			for _, f := range s.splitter.Feed(chunk) {
				s.deliverRX(f)
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *RemoteSSHSerialSession) Read(p []byte) (int, error) {
	s.streamActive.Store(true)
	s.streamCond.L.Lock()
	defer s.streamCond.L.Unlock()
	for s.streamBuf.Len() == 0 && !s.streamClosed {
		s.streamCond.Wait()
	}
	if s.streamBuf.Len() > 0 {
		n, err := s.streamBuf.Read(p)
		s.streamCond.Broadcast()
		return n, err
	}
	return 0, io.EOF
}

func (s *RemoteSSHSerialSession) Write(p []byte) (int, error) {
	if err := s.SendFrame(context.Background(), p, SendOptions{}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *RemoteSSHSerialSession) Resize(_, _ int) error { return nil }

// SetControlLine toggles DTR or RTS in-band via `TIOCMBIS`/`TIOCMBIC` on the open UART fd inside the fileless `memfd` agent.
func (s *RemoteSSHSerialSession) SetControlLine(line ControlLine, active bool) error {
	if line != LineDTR && line != LineRTS {
		return ErrUnsupportedFeature
	}

	if s.agentStream != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var dtrPtr, rtsPtr *bool
		v := active
		if line == LineDTR {
			dtrPtr = &v
		} else {
			rtsPtr = &v
		}
		pins, err := s.agentStream.SetPins(ctx, dtrPtr, rtsPtr)
		if err != nil {
			return err
		}
		s.pinMu.Lock()
		s.dtrState = pins.DTR
		s.rtsState = pins.RTS
		s.pinMu.Unlock()
		return nil
	}

	s.pinMu.Lock()
	if line == LineDTR {
		s.dtrState = active
	} else {
		s.rtsState = active
	}
	s.pinMu.Unlock()
	return nil
}

// ControlLines reads live hardware modem lines (`DTR`, `RTS`, `CTS`, `DSR`, `DCD`, `RI`) via `TIOCMGET` when backed by `memfd` agent.
func (s *RemoteSSHSerialSession) ControlLines() (map[ControlLine]bool, error) {
	if s.agentStream != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if pins, err := s.agentStream.GetPins(ctx); err == nil {
			s.pinMu.Lock()
			s.dtrState = pins.DTR
			s.rtsState = pins.RTS
			s.pinMu.Unlock()
			return map[ControlLine]bool{
				LineDTR: pins.DTR,
				LineRTS: pins.RTS,
				LineCTS: pins.CTS,
				LineDSR: pins.DSR,
				LineDCD: pins.DCD,
				LineRI:  pins.RI,
			}, nil
		}
	}

	s.pinMu.Lock()
	dtr, rts := s.dtrState, s.rtsState
	s.pinMu.Unlock()
	return map[ControlLine]bool{
		LineDTR: dtr,
		LineRTS: rts,
	}, nil
}

// SendBreak transmits a hardware UART Break signal (`TIOCSBRK`/`TCSBRKP`) directly on the open fd inside the `memfd` agent.
func (s *RemoteSSHSerialSession) SendBreak(dur time.Duration) error {
	if s.agentStream != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return s.agentStream.SendBreak(ctx, dur)
	}
	return nil
}

// ReconfigureUART dynamically updates baud rate (including arbitrary non-standard `termios2`/`BOTHER` rates),
// data bits, parity, and stop bits on the open UART file descriptor without closing or resetting the port.
func (s *RemoteSSHSerialSession) ReconfigureUART(baud, dataBits int, parity, stopBits string) error {
	if s.agentStream == nil {
		return ErrUnsupportedFeature
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.agentStream.Reconfigure(ctx, remoteagent.SerialOpenParams{
		Baud:     baud,
		DataBits: dataBits,
		Parity:   parity,
		StopBits: stopBits,
	})
}

func (s *RemoteSSHSerialSession) SendFrame(_ context.Context, payload []byte, opts SendOptions) error {
	select {
	case <-s.closeCh:
		return ErrSessionClosed
	default:
	}
	wire := payload
	if !opts.RawBypassCRC && s.splitter != nil {
		if post, ok := s.splitter.(FramePostProcessor); ok {
			wire = post.PrepareTX(payload)
		}
	}
	s.writeMu.Lock()
	n, err := s.txWriter.Write(wire)
	s.writeMu.Unlock()
	if err != nil {
		return err
	}
	s.core.emitFrame(DirTX, "remote-uart", s.devName, s.devName, wire[:n], opts.Meta)
	return nil
}

func (s *RemoteSSHSerialSession) RecvFrame(ctx context.Context) (Frame, error) {
	return s.core.dequeueRing(ctx)
}

func (s *RemoteSSHSerialSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		close(s.closeCh)
		if s.cancelFn != nil {
			s.cancelFn()
		}
		if asyncSp, ok := s.splitter.(AsyncFrameSplitter); ok {
			_ = asyncSp.Close()
		}
		s.streamCond.L.Lock()
		s.streamClosed = true
		s.streamCond.Broadcast()
		s.streamCond.L.Unlock()
		s.core.closeRing()
		s.core.setState(StateClosed, nil)

		agStream := s.agentStream
		txW := s.txWriter
		rxR := s.rxReader
		ownsAg := s.ownsAgent
		agCli := s.agentClient
		ownsBr := s.ownsBridge
		br := s.bridge
		go func() {
			if agStream != nil {
				_ = agStream.Close()
			} else {
				if txW != nil {
					_ = txW.Close()
				}
				if rxR != nil {
					_ = rxR.Close()
				}
			}
			if ownsAg && agCli != nil {
				_ = agCli.Close()
			}
			if ownsBr && br != nil {
				_ = br.Close()
			}
		}()
	})
	return nil
}
