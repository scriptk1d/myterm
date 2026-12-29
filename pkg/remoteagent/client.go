// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file client.go
 * @brief Persistent fileless memfd MYAG v1 multiplexed RPC and full-duplex UART stream client over SSH.
 * @ingroup remoteagent
 */
package remoteagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ExecBridge matches *protocol.SSHSession and protocol.RemoteSerialExecBridge without cyclic imports.
type ExecBridge interface {
	ExecCommand(ctx context.Context, command string) (string, error)
	ExecStream(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error
}

// BootstrapOptions customizes how Bootstrap launches the remote in-memory agent.
type BootstrapOptions struct {
	UseSudo  bool
	Supplier *Supplier
}

type rpcReply struct {
	op      uint8
	payload []byte
}

// Client manages a persistent, multiplexed in-memory myterm-agent running over a single SSH exec stream.
type Client struct {
	hello        HelloInfo
	probe        TargetProbeResult
	supplyOrigin string

	stdinW   *io.PipeWriter
	stdoutR  *io.PipeReader
	cancelFn context.CancelFunc

	writeMu sync.Mutex
	nextID  atomic.Uint32

	pendMu  sync.Mutex
	pending map[uint16]chan rpcReply

	streamMu sync.Mutex
	streams  map[uint16]*RemoteSerialStream

	closed    atomic.Bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

// Bootstrap fingerprints the remote SSH host, resolves the matching architecture's compressed static binary,
// injects it filelessly via memfd_create (with automatic fallback to RAM tmpfs --self-unlink if memfd_create is blocked by seccomp),
// and completes the MYAG v1 OpHelloResp handshake.
func Bootstrap(ctx context.Context, bridge ExecBridge, opts BootstrapOptions) (*Client, error) {
	if bridge == nil {
		return nil, fmt.Errorf("remoteagent: nil SSH exec bridge")
	}
	supplier := opts.Supplier
	if supplier == nil {
		supplier = DefaultSupplier()
	}

	probeCtx, cancelProbe := context.WithTimeout(ctx, 5*time.Second)
	rawProbe, err := bridge.ExecCommand(probeCtx, BuildTargetProbeCommand())
	cancelProbe()
	if err != nil && strings.TrimSpace(rawProbe) == "" {
		return nil, fmt.Errorf("remoteagent probe: %w", err)
	}

	probe, err := ParseTargetProbeOutput(rawProbe)
	if err != nil {
		return nil, err
	}

	payload, err := supplier.Resolve(ctx, probe.Target)
	if err != nil {
		return nil, err
	}

	// Build candidate loader cascade (e.g. memfd-perl -> memfd-python -> tmpfs-self-unlink)
	loaders := candidateLoaders(probe)
	var lastErr error
	for _, loader := range loaders {
		attemptProbe := probe
		attemptProbe.BestLoader = loader
		cli, bErr := launchWithLoader(ctx, bridge, attemptProbe, payload, opts.UseSudo)
		if bErr == nil {
			return cli, nil
		}
		lastErr = bErr
	}
	return nil, fmt.Errorf("remoteagent bootstrap (%s): %w", probe.Target.Key(), lastErr)
}

func candidateLoaders(p TargetProbeResult) []LoaderKind {
	var out []LoaderKind
	seen := make(map[LoaderKind]bool)
	add := func(k LoaderKind) {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	add(p.BestLoader)
	if p.MemfdCapable && p.HasPerl && p.HasGzip {
		add(LoaderMemfdPerl)
	}
	if p.MemfdCapable && p.HasPython3 {
		add(LoaderMemfdPython)
	}
	if p.CanStageTmpfs() {
		add(LoaderTmpfsSelfUnlink)
	}
	return out
}

func launchWithLoader(
	ctx context.Context,
	bridge ExecBridge,
	probe TargetProbeResult,
	payload PayloadResult,
	useSudo bool,
) (*Client, error) {
	bootCmd, err := BuildFilelessBootstrapCommand(probe, len(payload.GzipData), useSudo)
	if err != nil {
		return nil, err
	}

	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	var stderrBuf lockedByteBuf

	streamCtx, cancelStream := context.WithCancel(context.Background())
	cli := &Client{
		probe:        probe,
		supplyOrigin: payload.Origin,
		stdinW:       stdinW,
		stdoutR:      stdoutR,
		cancelFn:     cancelStream,
		pending:      make(map[uint16]chan rpcReply),
		streams:      make(map[uint16]*RemoteSerialStream),
		doneCh:       make(chan struct{}),
	}

	streamErrCh := make(chan error, 1)
	go func() {
		sErr := bridge.ExecStream(streamCtx, bootCmd, stdinR, stdoutW, &stderrBuf)
		_ = stdoutW.Close()
		_ = stdinR.Close()
		if sErr != nil {
			select {
			case streamErrCh <- sErr:
			default:
			}
		}
		_ = cli.Close()
	}()

	// Stream exact compressed binary payload bytes into the remote fileless loader
	writeDone := make(chan error, 1)
	go func() {
		written := 0
		data := payload.GzipData
		for written < len(data) {
			n, wErr := stdinW.Write(data[written:])
			if wErr != nil {
				writeDone <- wErr
				return
			}
			written += n
		}
		writeDone <- nil
	}()

	type helloRes struct {
		info HelloInfo
		err  error
	}
	helloCh := make(chan helloRes, 1)
	go func() {
		f, rErr := ReadFrame(stdoutR)
		if rErr != nil {
			helloCh <- helloRes{err: rErr}
			return
		}
		if f.Op != OpHelloResp {
			helloCh <- helloRes{err: fmt.Errorf("unexpected handshake opcode 0x%02x", f.Op)}
			return
		}
		var info HelloInfo
		if uErr := json.Unmarshal(f.Payload, &info); uErr != nil {
			helloCh <- helloRes{err: fmt.Errorf("invalid hello payload: %w", uErr)}
			return
		}
		helloCh <- helloRes{info: info}
	}()

	handshakeTimer := time.NewTimer(6 * time.Second)
	defer handshakeTimer.Stop()

	select {
	case <-ctx.Done():
		_ = cli.Close()
		return nil, ctx.Err()
	case <-handshakeTimer.C:
		_ = cli.Close()
		return nil, fmt.Errorf("agent handshake timeout (%s, stderr=%s)", probe.BestLoader, stderrBuf.String())
	case sErr := <-streamErrCh:
		_ = cli.Close()
		return nil, fmt.Errorf("%w (%s)", sErr, stderrBuf.String())
	case hr := <-helloCh:
		if hr.err != nil {
			_ = cli.Close()
			msg := stderrBuf.String()
			if msg != "" {
				return nil, fmt.Errorf("%w (%s)", hr.err, msg)
			}
			return nil, hr.err
		}
		if wErr := <-writeDone; wErr != nil {
			_ = cli.Close()
			return nil, wErr
		}
		cli.hello = hr.info
	}

	go cli.readLoop()
	return cli, nil
}

// Hello returns the running in-memory agent's identity (including /memfd:myterm (deleted) ExePath and ExecMode).
func (c *Client) Hello() HelloInfo {
	return c.hello
}

// SupplyOrigin returns how the multi-arch agent binary was supplied ("embedded", "disk-cache", "local-go-synth", or "remote-mirror").
func (c *Client) SupplyOrigin() string {
	return c.supplyOrigin
}

// Alive returns true while the persistent multiplexed agent channel remains connected.
func (c *Client) Alive() bool {
	return c != nil && !c.closed.Load()
}

// SummaryBadge formats a compact status string (e.g. memfd-perl · linux/arm64).
func (c *Client) SummaryBadge() string {
	if c == nil {
		return ""
	}
	return fmt.Sprintf("%s · %s/%s", c.hello.ExecMode, c.hello.GOOS, c.hello.GOARCH)
}

func (c *Client) allocID() uint16 {
	for {
		v := uint16(c.nextID.Add(1) & 0xFFFF)
		if v != 0 {
			return v
		}
	}
}

func (c *Client) sendFrame(op uint8, streamID uint16, payload []byte) error {
	if c.closed.Load() {
		return io.ErrClosedPipe
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return WriteFrame(c.stdinW, op, streamID, payload)
}

func (c *Client) callRPC(ctx context.Context, reqOp uint8, streamID uint16, payload []byte) (rpcReply, error) {
	if c.closed.Load() {
		return rpcReply{}, io.ErrClosedPipe
	}
	if streamID == 0 {
		streamID = c.allocID()
	}
	ch := make(chan rpcReply, 1)
	c.pendMu.Lock()
	c.pending[streamID] = ch
	c.pendMu.Unlock()

	defer func() {
		c.pendMu.Lock()
		delete(c.pending, streamID)
		c.pendMu.Unlock()
	}()

	if err := c.sendFrame(reqOp, streamID, payload); err != nil {
		return rpcReply{}, err
	}

	select {
	case <-ctx.Done():
		return rpcReply{}, ctx.Err()
	case <-c.doneCh:
		return rpcReply{}, io.EOF
	case rep := <-ch:
		if rep.op == OpRespError {
			return rpcReply{}, fmt.Errorf("%s", string(rep.payload))
		}
		return rep, nil
	}
}

func (c *Client) readLoop() {
	defer func() { _ = c.Close() }()
	for {
		f, err := ReadFrame(c.stdoutR)
		if err != nil {
			return
		}
		switch f.Op {
		case OpSerialData:
			c.streamMu.Lock()
			st := c.streams[f.StreamID]
			c.streamMu.Unlock()
			if st != nil {
				st.pushRX(f.Payload)
			}
		case OpSerialClose:
			c.streamMu.Lock()
			st, ok := c.streams[f.StreamID]
			if ok {
				delete(c.streams, f.StreamID)
			}
			c.streamMu.Unlock()
			if st != nil {
				st.markRemoteClosed()
			}
			// Wake up any in-flight serial control RPC on this stream immediately instead of waiting for timeout.
			c.pendMu.Lock()
			ch := c.pending[f.StreamID]
			c.pendMu.Unlock()
			if ch != nil {
				select {
				case ch <- rpcReply{op: OpRespError, payload: []byte("serial stream closed")}:
				default:
				}
			}
		default:
			c.pendMu.Lock()
			ch := c.pending[f.StreamID]
			c.pendMu.Unlock()
			if ch != nil {
				select {
				case ch <- rpcReply{op: f.Op, payload: f.Payload}:
				default:
				}
			}
		}
	}
}

// Ping verifies live bidirectional responsiveness of the in-memory agent.
func (c *Client) Ping(ctx context.Context) error {
	_, err := c.callRPC(ctx, OpPing, 0, []byte("ping"))
	return err
}

// EnumerateSerialPorts discovers physical and USB serial ports on the remote host in <1ms with zero shell forks.
func (c *Client) EnumerateSerialPorts(ctx context.Context) ([]SerialPortRecord, error) {
	rep, err := c.callRPC(ctx, OpEnumSerialReq, 0, nil)
	if err != nil {
		return nil, err
	}
	var ports []SerialPortRecord
	if err := json.Unmarshal(rep.payload, &ports); err != nil {
		return nil, err
	}
	return ports, nil
}

// CollectHostTelemetry fetches CPU, RAM, Disk Statfs/Getfsstat, and NIC counters via native syscalls with zero shell forks.
func (c *Client) CollectHostTelemetry(ctx context.Context) (*HostTelemetryRecord, error) {
	rep, err := c.callRPC(ctx, OpHostInfoReq, 0, nil)
	if err != nil {
		return nil, err
	}
	var rec HostTelemetryRecord
	if err := json.Unmarshal(rep.payload, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// OpenSerialStream opens a physical/USB UART inside the in-memory agent with arbitrary baudrate support
// and returns a multiplexed full-duplex stream supporting live in-band DTR/RTS/CTS/DSR/Break ioctl operations.
func (c *Client) OpenSerialStream(ctx context.Context, params SerialOpenParams) (*RemoteSerialStream, error) {
	streamID := c.allocID()
	st := newRemoteSerialStream(c, streamID)

	c.streamMu.Lock()
	c.streams[streamID] = st
	c.streamMu.Unlock()

	rawReq, err := json.Marshal(params)
	if err != nil {
		c.removeStream(streamID)
		return nil, err
	}

	rep, err := c.callRPC(ctx, OpSerialOpenReq, streamID, rawReq)
	if err != nil {
		c.removeStream(streamID)
		return nil, err
	}
	var pins SerialPinState
	_ = json.Unmarshal(rep.payload, &pins)
	st.setCachedPins(pins)
	return st, nil
}

func (c *Client) removeStream(streamID uint16) {
	c.streamMu.Lock()
	delete(c.streams, streamID)
	c.streamMu.Unlock()
}

// Close terminates the remote in-memory agent and all multiplexed UART streams.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.doneCh)
		if c.cancelFn != nil {
			c.cancelFn()
		}
		if c.stdinW != nil {
			_ = c.stdinW.Close()
		}
		if c.stdoutR != nil {
			_ = c.stdoutR.Close()
		}
		c.streamMu.Lock()
		list := make([]*RemoteSerialStream, 0, len(c.streams))
		for _, st := range c.streams {
			list = append(list, st)
		}
		c.streams = make(map[uint16]*RemoteSerialStream)
		c.streamMu.Unlock()
		for _, st := range list {
			st.markRemoteClosed()
		}
	})
	return nil
}

// RemoteSerialStream represents one open UART port multiplexed over a persistent remoteagent.Client.
type RemoteSerialStream struct {
	client   *Client
	streamID uint16

	cond   *sync.Cond
	rxBuf  bytes.Buffer
	closed bool

	ctrlMu     sync.Mutex
	pinMu      sync.Mutex
	cachedPins SerialPinState
}

const maxAgentSerialBacklog = 2 << 20

func newRemoteSerialStream(c *Client, id uint16) *RemoteSerialStream {
	return &RemoteSerialStream{
		client:   c,
		streamID: id,
		cond:     sync.NewCond(&sync.Mutex{}),
	}
}

func (s *RemoteSerialStream) setCachedPins(p SerialPinState) {
	s.pinMu.Lock()
	s.cachedPins = p
	s.pinMu.Unlock()
}

func (s *RemoteSerialStream) pushRX(data []byte) {
	if len(data) == 0 {
		return
	}
	s.cond.L.Lock()
	if !s.closed {
		if overflow := s.rxBuf.Len() + len(data) - maxAgentSerialBacklog; overflow > 0 {
			_ = s.rxBuf.Next(overflow)
		}
		_, _ = s.rxBuf.Write(data)
		s.cond.Broadcast()
	}
	s.cond.L.Unlock()
}

func (s *RemoteSerialStream) markRemoteClosed() {
	s.cond.L.Lock()
	if !s.closed {
		s.closed = true
		s.cond.Broadcast()
	}
	s.cond.L.Unlock()
}

func (s *RemoteSerialStream) Read(p []byte) (int, error) {
	s.cond.L.Lock()
	defer s.cond.L.Unlock()
	for s.rxBuf.Len() == 0 && !s.closed {
		s.cond.Wait()
	}
	if s.rxBuf.Len() > 0 {
		return s.rxBuf.Read(p)
	}
	return 0, io.EOF
}

func (s *RemoteSerialStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	s.cond.L.Lock()
	closed := s.closed
	s.cond.L.Unlock()
	if closed {
		return 0, io.ErrClosedPipe
	}
	const chunkLim = 16384
	sent := 0
	for sent < len(p) {
		end := sent + chunkLim
		if end > len(p) {
			end = len(p)
		}
		if err := s.client.sendFrame(OpSerialData, s.streamID, p[sent:end]); err != nil {
			return sent, err
		}
		sent = end
	}
	return sent, nil
}

// SetPins toggles DTR and/or RTS in-band via TIOCMBIS/TIOCMBIC on the already-open UART fd (zero device re-open).
func (s *RemoteSerialStream) SetPins(ctx context.Context, dtr, rts *bool) (SerialPinState, error) {
	s.ctrlMu.Lock()
	defer s.ctrlMu.Unlock()
	raw, _ := json.Marshal(SerialCtrlParams{
		Action: "set_pins",
		DTR:    dtr,
		RTS:    rts,
	})
	rep, err := s.client.callRPC(ctx, OpSerialCtrlReq, s.streamID, raw)
	if err != nil {
		return SerialPinState{}, err
	}
	var pins SerialPinState
	_ = json.Unmarshal(rep.payload, &pins)
	s.setCachedPins(pins)
	return pins, nil
}

// GetPins reads live hardware modem lines (DTR, RTS, CTS, DSR, DCD, RI) via TIOCMGET on the open fd.
func (s *RemoteSerialStream) GetPins(ctx context.Context) (SerialPinState, error) {
	s.ctrlMu.Lock()
	defer s.ctrlMu.Unlock()
	raw, _ := json.Marshal(SerialCtrlParams{Action: "get_pins"})
	rep, err := s.client.callRPC(ctx, OpSerialCtrlReq, s.streamID, raw)
	if err != nil {
		s.pinMu.Lock()
		cached := s.cachedPins
		s.pinMu.Unlock()
		return cached, err
	}
	var pins SerialPinState
	_ = json.Unmarshal(rep.payload, &pins)
	s.setCachedPins(pins)
	return pins, nil
}

// SendBreak transmits a true hardware UART Break (TIOCSBRK/TCSBRKP) on the open fd.
func (s *RemoteSerialStream) SendBreak(ctx context.Context, dur time.Duration) error {
	s.ctrlMu.Lock()
	defer s.ctrlMu.Unlock()
	ms := int(dur.Milliseconds())
	if ms <= 0 {
		ms = 250
	}
	raw, _ := json.Marshal(SerialCtrlParams{
		Action:     "break",
		DurationMs: ms,
	})
	_, err := s.client.callRPC(ctx, OpSerialCtrlReq, s.streamID, raw)
	return err
}

// Reconfigure mutates baud rate, data bits, parity, or stop bits live on the open UART fd without closing it.
func (s *RemoteSerialStream) Reconfigure(ctx context.Context, params SerialOpenParams) error {
	s.ctrlMu.Lock()
	defer s.ctrlMu.Unlock()
	raw, _ := json.Marshal(SerialCtrlParams{
		Action:   "reconfig",
		Reconfig: &params,
	})
	_, err := s.client.callRPC(ctx, OpSerialCtrlReq, s.streamID, raw)
	return err
}

func (s *RemoteSerialStream) Close() error {
	s.cond.L.Lock()
	already := s.closed
	s.closed = true
	s.cond.Broadcast()
	s.cond.L.Unlock()
	if !already {
		s.client.removeStream(s.streamID)
		_ = s.client.sendFrame(OpSerialClose, s.streamID, nil)
	}
	return nil
}

type lockedByteBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedByteBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedByteBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}
