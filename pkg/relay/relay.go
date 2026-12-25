/**
 * @file relay.go
 * @brief Multi-protocol bidirectional stream/packet bridge and ChainService supervisor.
 * @ingroup relay
 */
// Package relay implements a modular multi-protocol tunnel, multi-hop forwarding chain,
// dual-stack SOCKS5/HTTP proxy service, and bidirectional URI<->URI stream/packet bridge engine
// built on top of pkg/protocol and pkg/framer.
package relay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/framer"
	"myterm/pkg/protocol"
)

// DirectionMode controls whether a stream/packet bridge forwards full-duplex or simplex.
type DirectionMode string

const (
	DirBidirectional DirectionMode = "bi"     // A <-> B full-duplex
	DirAToB          DirectionMode = "a_to_b" // A ->  B simplex
	DirBToA          DirectionMode = "b_to_a" // A <-  B reverse simplex
)

// RelayState describes the live operational lifecycle of a Pipe or ChainService.
type RelayState string

const (
	StateStopped      RelayState = "stopped"
	StateConnecting   RelayState = "connecting"
	StateRunning      RelayState = "running"
	StatePaused       RelayState = "paused"
	StateReconnecting RelayState = "reconnecting"
	StateError        RelayState = "error"
)

// EndpointSpec configures one side (Left/A or Right/B) of a cross-protocol bridge pipe.
type EndpointSpec struct {
	URI         string
	FramerCfg   protocol.ConfigMap
	Middlewares []protocol.TransportMiddleware
}

// DefaultMaxReconnectAttempts caps consecutive automatic pipe reconnect retries so broken endpoints
// stop looping endlessly after 3 failed retries and wait for manual restart.
const DefaultMaxReconnectAttempts = 3

// PipeConfig defines a cross-protocol bridge pipeline between Left (Endpoint A) and Right (Endpoint B).
type PipeConfig struct {
	ID                   string
	Name                 string
	Left                 EndpointSpec
	Right                EndpointSpec
	Direction            DirectionMode
	BroadcastPeers       bool          // Fan out forwarded frames to all connected clients on ServerSession endpoints
	AutoReconnect        bool          // Automatically reconnect (up to MaxReconnectAttempts) if either endpoint disconnects
	MaxReconnectAttempts int           // Maximum consecutive failed reconnect attempts (defaults to 3)
	ReconnectDelay       time.Duration // Delay between reconnect attempts (defaults to 800ms)
	DialTimeout          time.Duration // Per-endpoint connection timeout (defaults to 12s)
}

// RelayEvent records a single forwarded packet/frame for live Hex/Telemetry tap inspection.
type RelayEvent struct {
	PipeID    string
	Timestamp time.Time
	Flow      string // "A->B" or "B->A"
	SrcURI    string
	DstURI    string
	SrcPeer   string
	Payload   []byte
}

// PipeSnapshot is an immutable status and telemetry readout safe for UI rendering.
type PipeSnapshot struct {
	ID              string
	Name            string
	LeftURI         string
	RightURI        string
	LeftActualAddr  string
	RightActualAddr string
	Direction       DirectionMode
	BroadcastPeers  bool
	AutoReconnect   bool
	State           RelayState
	LastError       string
	AToBBytes       uint64
	BToABytes       uint64
	AToBFrames      uint64
	BToAFrames      uint64
	StartedAt       time.Time
}

// FormatBridgeTopology formats a clean, self-branded route topology string for cross-protocol stream bridges.
func FormatBridgeTopology(leftURI, rightURI string, dir DirectionMode, autoReconnect bool) string {
	arrow := "◀──▶"
	switch dir {
	case DirAToB:
		arrow = "──▶"
	case DirBToA:
		arrow = "◀──"
	}
	l := redactURIUserinfo(strings.TrimSpace(leftURI))
	r := redactURIUserinfo(strings.TrimSpace(rightURI))
	if l == "" {
		l = "(Endpoint A)"
	}
	if r == "" {
		r = "(Endpoint B)"
	}
	suffix := ""
	if autoReconnect {
		suffix = "  [auto-heal]"
	}
	return fmt.Sprintf("[Endpoint A] %s  %s  [Endpoint B] %s%s", l, arrow, r, suffix)
}

// Pipe is an active or configured cross-protocol stream/packet bridge instance.
type Pipe struct {
	reg *protocol.ProtocolRegistry
	cfg PipeConfig

	mu              sync.RWMutex
	state           RelayState
	lastErr         string
	startedAt       time.Time
	leftActualAddr  string
	rightActualAddr string
	cancelFn        context.CancelFunc
	doneCh          chan struct{}
	onUpdate        func()
	onTap           func(RelayEvent)

	paused     atomic.Bool
	aToBBytes  atomic.Uint64
	bToABytes  atomic.Uint64
	aToBFrames atomic.Uint64
	bToAFrames atomic.Uint64
}

// NewPipe constructs a managed cross-protocol bridge Pipe bound to reg.
func NewPipe(reg *protocol.ProtocolRegistry, cfg PipeConfig, onUpdate func(), onTap func(RelayEvent)) *Pipe {
	if cfg.Direction == "" {
		cfg.Direction = DirBidirectional
	}
	if cfg.ReconnectDelay <= 0 {
		cfg.ReconnectDelay = 800 * time.Millisecond
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 12 * time.Second
	}
	if strings.TrimSpace(cfg.Name) == "" {
		arrow := "↔"
		switch cfg.Direction {
		case DirAToB:
			arrow = "→"
		case DirBToA:
			arrow = "←"
		}
		cfg.Name = fmt.Sprintf("%s %s %s", cfg.Left.URI, arrow, cfg.Right.URI)
	}
	return &Pipe{
		reg:      reg,
		cfg:      cfg,
		state:    StateStopped,
		onUpdate: onUpdate,
		onTap:    onTap,
	}
}

func (p *Pipe) ID() string         { return p.cfg.ID }
func (p *Pipe) Config() PipeConfig { return p.cfg }
func (p *Pipe) IsPaused() bool     { return p.paused.Load() }

// SetPaused temporarily suspends or resumes packet forwarding without tearing down underlying sockets.
func (p *Pipe) SetPaused(paused bool) {
	p.paused.Store(paused)
	p.mu.Lock()
	if p.cancelFn != nil {
		if paused && p.state == StateRunning {
			p.state = StatePaused
		} else if !paused && p.state == StatePaused {
			p.state = StateRunning
		}
	}
	p.mu.Unlock()
	p.notify()
}

// Snapshot returns a thread-safe point-in-time telemetry snapshot.
func (p *Pipe) Snapshot() PipeSnapshot {
	p.mu.RLock()
	st := p.state
	lastErr := p.lastErr
	started := p.startedAt
	lAddr := p.leftActualAddr
	rAddr := p.rightActualAddr
	p.mu.RUnlock()

	return PipeSnapshot{
		ID:              p.cfg.ID,
		Name:            p.cfg.Name,
		LeftURI:         p.cfg.Left.URI,
		RightURI:        p.cfg.Right.URI,
		LeftActualAddr:  lAddr,
		RightActualAddr: rAddr,
		Direction:       p.cfg.Direction,
		BroadcastPeers:  p.cfg.BroadcastPeers,
		AutoReconnect:   p.cfg.AutoReconnect,
		State:           st,
		LastError:       lastErr,
		AToBBytes:       p.aToBBytes.Load(),
		BToABytes:       p.bToABytes.Load(),
		AToBFrames:      p.aToBFrames.Load(),
		BToAFrames:      p.bToAFrames.Load(),
		StartedAt:       started,
	}
}

// Start opens both protocol endpoints and launches the bidirectional/simplex pump goroutines.
func (p *Pipe) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.cancelFn != nil {
		p.mu.Unlock()
		return nil
	}
	if strings.TrimSpace(p.cfg.Left.URI) == "" || strings.TrimSpace(p.cfg.Right.URI) == "" {
		p.mu.Unlock()
		return errors.New("relay: both Endpoint A and Endpoint B URIs are required")
	}

	runCtx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan struct{})
	p.cancelFn = cancel
	p.doneCh = doneCh
	p.paused.Store(false)
	p.state = StateConnecting
	p.lastErr = ""
	p.startedAt = time.Now()
	p.mu.Unlock()
	p.notify()

	readyCh := make(chan error, 1)
	go p.supervisorLoop(runCtx, doneCh, readyCh)

	select {
	case err := <-readyCh:
		if err != nil && !p.cfg.AutoReconnect {
			p.Stop()
			return err
		}
		return err
	case <-ctx.Done():
		p.Stop()
		return ctx.Err()
	}
}

// Stop cleanly closes both protocol endpoints and waits for all pump goroutines to exit.
func (p *Pipe) Stop() {
	p.mu.Lock()
	cancel := p.cancelFn
	done := p.doneCh
	p.cancelFn = nil
	p.doneCh = nil
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}

	p.mu.Lock()
	p.state = StateStopped
	p.leftActualAddr = ""
	p.rightActualAddr = ""
	p.mu.Unlock()
	p.notify()
}

func (p *Pipe) supervisorLoop(ctx context.Context, doneCh chan struct{}, firstReady chan<- error) {
	defer close(doneCh)
	firstAttempt := true
	maxRetries := p.cfg.MaxReconnectAttempts
	if maxRetries <= 0 {
		maxRetries = DefaultMaxReconnectAttempts
	}
	failedRetries := 0

	for {
		if ctx.Err() != nil {
			if firstAttempt {
				firstReady <- ctx.Err()
			}
			return
		}

		leftSess, rightSess, err := p.openEndpoints(ctx)
		if err != nil {
			if firstAttempt {
				firstAttempt = false
				p.setState(StateError, err.Error())
				firstReady <- err
				if !p.cfg.AutoReconnect {
					return
				}
			} else {
				failedRetries++
				if !p.cfg.AutoReconnect || failedRetries >= maxRetries {
					p.setState(StateError, fmt.Sprintf("auto-reconnect stopped after %d attempts: %v", failedRetries, err))
					return
				}
			}
			p.setState(StateReconnecting, err.Error())
			if !sleepContext(ctx, p.cfg.ReconnectDelay) {
				return
			}
			continue
		}
		failedRetries = 0

		lActual := resolveActualEndpointAddr(leftSess)
		rActual := resolveActualEndpointAddr(rightSess)
		p.mu.Lock()
		p.leftActualAddr = lActual
		p.rightActualAddr = rActual
		if p.paused.Load() {
			p.state = StatePaused
		} else {
			p.state = StateRunning
		}
		p.lastErr = ""
		p.mu.Unlock()
		p.notify()

		if firstAttempt {
			firstAttempt = false
			firstReady <- nil
		}

		pumpErr := p.runPumpCycle(ctx, leftSess, rightSess)
		_ = leftSess.Close()
		_ = rightSess.Close()

		if ctx.Err() != nil {
			return
		}
		if !p.cfg.AutoReconnect {
			if pumpErr != nil {
				p.setState(StateError, pumpErr.Error())
			} else {
				p.setState(StateStopped, "")
			}
			return
		}
		errMsg := "endpoint disconnected"
		if pumpErr != nil {
			errMsg = pumpErr.Error()
		}
		p.setState(StateReconnecting, errMsg)
		if !sleepContext(ctx, p.cfg.ReconnectDelay) {
			return
		}
	}
}

func resolveActualEndpointAddr(sess protocol.Session) string {
	if srv, ok := sess.(protocol.ServerSession); ok && srv.ListenAddr() != "" {
		return srv.ListenAddr()
	}
	return sess.URI()
}

func (p *Pipe) openEndpoints(parentCtx context.Context) (protocol.PacketSession, protocol.PacketSession, error) {
	leftSess, err := p.openSingleEndpoint(parentCtx, p.cfg.Left)
	if err != nil {
		return nil, nil, fmt.Errorf("endpoint A (%s): %w", p.cfg.Left.URI, err)
	}
	rightSess, err := p.openSingleEndpoint(parentCtx, p.cfg.Right)
	if err != nil {
		_ = leftSess.Close()
		return nil, nil, fmt.Errorf("endpoint B (%s): %w", p.cfg.Right.URI, err)
	}
	return leftSess, rightSess, nil
}

func (p *Pipe) openSingleEndpoint(parentCtx context.Context, spec EndpointSpec) (protocol.PacketSession, error) {
	dialCtx, cancel := context.WithTimeout(parentCtx, p.cfg.DialTimeout)
	defer cancel()

	var opts []protocol.OpenOption
	var pipe *framer.Pipeline
	if len(spec.FramerCfg) > 0 {
		fp, err := framer.BuildFromConfig(spec.FramerCfg)
		if err != nil {
			return nil, fmt.Errorf("framer config: %w", err)
		}
		pipe = fp
		opts = append(opts, protocol.WithFrameSplitter(fp))
	}
	if len(spec.Middlewares) > 0 {
		opts = append(opts, protocol.WithMiddlewares(spec.Middlewares...))
	}

	sess, err := p.reg.OpenURI(dialCtx, spec.URI, opts...)
	if err != nil {
		return nil, err
	}
	if pipe != nil && sess.Protocol() == "raw-udp" {
		if pkt, ok := sess.(protocol.PacketSession); ok {
			sess = framer.WrapPacketSession(pkt, pipe)
		}
	}

	pktSess, ok := sess.(protocol.PacketSession)
	if !ok {
		_ = sess.Close()
		return nil, fmt.Errorf("protocol %q is VFS-only and cannot carry byte/packet streams", sess.Protocol())
	}
	return pktSess, nil
}

type peerTracker struct {
	mu         sync.RWMutex
	lastPeerID string
	lastRemote string
}

func (pt *peerTracker) record(f protocol.Frame) {
	if f.PeerID == "" && f.RemoteAddr == "" {
		return
	}
	pt.mu.Lock()
	if f.PeerID != "" {
		pt.lastPeerID = f.PeerID
	}
	if f.RemoteAddr != "" {
		pt.lastRemote = f.RemoteAddr
	}
	pt.mu.Unlock()
}

func isListenerSession(sess protocol.Session) bool {
	scheme, _, _ := strings.Cut(strings.ToLower(sess.URI()), "://")
	return strings.HasSuffix(scheme, "-listen")
}

func (pt *peerTracker) buildSendOptions(dst protocol.PacketSession, broadcastAll bool) (protocol.SendOptions, bool) {
	srv, isServer := dst.(protocol.ServerSession)
	if !isServer || !isListenerSession(dst) {
		return protocol.SendOptions{}, true
	}
	peers := srv.Peers()
	if len(peers) == 0 {
		return protocol.SendOptions{}, false
	}
	if broadcastAll {
		return protocol.SendOptions{Broadcast: true}, true
	}

	pt.mu.RLock()
	wantPeer := pt.lastPeerID
	pt.mu.RUnlock()

	if wantPeer != "" {
		for _, pr := range peers {
			if pr.ID == wantPeer {
				return protocol.SendOptions{TargetPeerID: wantPeer}, true
			}
		}
	}
	latest := peers[len(peers)-1]
	return protocol.SendOptions{TargetPeerID: latest.ID}, true
}

func (p *Pipe) runPumpCycle(parentCtx context.Context, left, right protocol.PacketSession) error {
	cycleCtx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	var leftTracker, rightTracker peerTracker
	errCh := make(chan error, 2)
	var wg sync.WaitGroup

	wg.Add(2)
	go func() {
		defer wg.Done()
		forward := p.cfg.Direction == DirBidirectional || p.cfg.Direction == DirAToB
		errCh <- p.pumpOneWay(cycleCtx, "A->B", left, right, &leftTracker, &rightTracker, forward, &p.aToBBytes, &p.aToBFrames)
		cancel()
	}()
	go func() {
		defer wg.Done()
		forward := p.cfg.Direction == DirBidirectional || p.cfg.Direction == DirBToA
		errCh <- p.pumpOneWay(cycleCtx, "B->A", right, left, &rightTracker, &leftTracker, forward, &p.bToABytes, &p.bToAFrames)
		cancel()
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
	}
	return nil
}

func (p *Pipe) pumpOneWay(
	ctx context.Context,
	flow string,
	src, dst protocol.PacketSession,
	srcTracker, dstTracker *peerTracker,
	enableForward bool,
	byteCounter, frameCounter *atomic.Uint64,
) error {
	for {
		frame, err := src.RecvFrame(ctx)
		if err != nil {
			return err
		}
		if frame.Direction != protocol.DirRX || len(frame.Payload) == 0 {
			continue
		}
		srcTracker.record(frame)

		if !enableForward || p.paused.Load() {
			continue
		}

		sendOpts, hasPeer := dstTracker.buildSendOptions(dst, p.cfg.BroadcastPeers)
		if !hasPeer {
			continue
		}

		sendCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		sErr := dst.SendFrame(sendCtx, frame.Payload, sendOpts)
		cancel()
		if sErr != nil {
			if errors.Is(sErr, protocol.ErrPeerNotFound) || errors.Is(sErr, protocol.ErrNoTargetAddress) {
				continue
			}
			return sErr
		}

		byteCounter.Add(uint64(len(frame.Payload)))
		frameCounter.Add(1)

		if p.onTap != nil {
			cp := make([]byte, len(frame.Payload))
			copy(cp, frame.Payload)
			peerLabel := frame.RemoteAddr
			if peerLabel == "" {
				peerLabel = frame.PeerID
			}
			p.onTap(RelayEvent{
				PipeID:    p.cfg.ID,
				Timestamp: frame.Timestamp,
				Flow:      flow,
				SrcURI:    src.URI(),
				DstURI:    dst.URI(),
				SrcPeer:   peerLabel,
				Payload:   cp,
			})
		}
		p.notify()
	}
}

func (p *Pipe) setState(st RelayState, errMsg string) {
	p.mu.Lock()
	p.state = st
	p.lastErr = errMsg
	p.mu.Unlock()
	p.notify()
}

func (p *Pipe) notify() {
	if p.onUpdate != nil {
		p.onUpdate()
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Manager coordinates concurrent ChainServices (Proxy / Multi-Node Port Forwarder / Multi-Hop Chains)
// and cross-protocol URI<->URI bridge Pipes for the workbench.
type Manager struct {
	reg        *protocol.ProtocolRegistry
	mu         sync.RWMutex
	order      []string
	pipes      map[string]*Pipe
	chainOrder []string
	chains     map[string]*ChainService
	seq        atomic.Uint64
	onUpdate   func()
	onTap      func(RelayEvent)
}

// NewManager creates a thread-safe multi-protocol tunnel, chain service, and bridge supervisor.
func NewManager(reg *protocol.ProtocolRegistry, onUpdate func(), onTap func(RelayEvent)) *Manager {
	return &Manager{
		reg:      reg,
		pipes:    make(map[string]*Pipe),
		chains:   make(map[string]*ChainService),
		onUpdate: onUpdate,
		onTap:    onTap,
	}
}

// AddPipe registers a new PipeConfig (generating an ID if empty) without starting it yet.
func (m *Manager) AddPipe(cfg PipeConfig) *Pipe {
	if cfg.ID == "" {
		cfg.ID = fmt.Sprintf("relay-%d", m.seq.Add(1))
	}
	pipe := NewPipe(m.reg, cfg, m.onUpdate, m.onTap)
	m.mu.Lock()
	if old, exists := m.pipes[cfg.ID]; exists {
		m.mu.Unlock()
		old.Stop()
		m.mu.Lock()
		m.pipes[cfg.ID] = pipe
	} else {
		m.order = append(m.order, cfg.ID)
		m.pipes[cfg.ID] = pipe
	}
	m.mu.Unlock()
	if m.onUpdate != nil {
		m.onUpdate()
	}
	return pipe
}

// AddAndStart registers and immediately starts a cross-protocol bridge Pipe.
func (m *Manager) AddAndStart(ctx context.Context, cfg PipeConfig) (*Pipe, error) {
	pipe := m.AddPipe(cfg)
	err := pipe.Start(ctx)
	return pipe, err
}

// Get looks up a managed Pipe by ID.
func (m *Manager) Get(id string) (*Pipe, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.pipes[id]
	return p, ok
}

// Remove stops and deletes a managed Pipe by ID.
func (m *Manager) Remove(id string) {
	m.mu.Lock()
	p, ok := m.pipes[id]
	if ok {
		delete(m.pipes, id)
		next := make([]string, 0, len(m.order))
		for _, item := range m.order {
			if item != id {
				next = append(next, item)
			}
		}
		m.order = next
	}
	m.mu.Unlock()
	if ok && p != nil {
		p.Stop()
	}
	if m.onUpdate != nil {
		m.onUpdate()
	}
}

// Snapshots returns ordered status snapshots for all configured bridge Pipes.
func (m *Manager) Snapshots() []PipeSnapshot {
	m.mu.RLock()
	list := make([]*Pipe, 0, len(m.order))
	for _, id := range m.order {
		if p, ok := m.pipes[id]; ok {
			list = append(list, p)
		}
	}
	m.mu.RUnlock()

	out := make([]PipeSnapshot, 0, len(list))
	for _, p := range list {
		out = append(out, p.Snapshot())
	}
	return out
}

// AddChainService registers a modular Service + Forwarder + Multi-Hop Chain without starting it yet.
func (m *Manager) AddChainService(cfg ChainServiceConfig) *ChainService {
	if cfg.ID == "" {
		cfg.ID = fmt.Sprintf("chain-%d", m.seq.Add(1))
	}
	svc := NewChainService(cfg, m.onUpdate)
	m.mu.Lock()
	if old, exists := m.chains[cfg.ID]; exists {
		m.mu.Unlock()
		old.Stop()
		m.mu.Lock()
		m.chains[cfg.ID] = svc
	} else {
		m.chainOrder = append(m.chainOrder, cfg.ID)
		m.chains[cfg.ID] = svc
	}
	m.mu.Unlock()
	if m.onUpdate != nil {
		m.onUpdate()
	}
	return svc
}

// AddAndStartChainService registers and immediately starts a ChainService.
func (m *Manager) AddAndStartChainService(ctx context.Context, cfg ChainServiceConfig) (*ChainService, error) {
	svc := m.AddChainService(cfg)
	err := svc.Start(ctx)
	return svc, err
}

// GetChainService looks up a managed ChainService by ID.
func (m *Manager) GetChainService(id string) (*ChainService, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cs, ok := m.chains[id]
	return cs, ok
}

// RemoveChainService stops and removes a ChainService by ID.
func (m *Manager) RemoveChainService(id string) {
	m.mu.Lock()
	cs, ok := m.chains[id]
	if ok {
		delete(m.chains, id)
		next := make([]string, 0, len(m.chainOrder))
		for _, item := range m.chainOrder {
			if item != id {
				next = append(next, item)
			}
		}
		m.chainOrder = next
	}
	m.mu.Unlock()
	if ok && cs != nil {
		cs.Stop()
	}
	if m.onUpdate != nil {
		m.onUpdate()
	}
}

// ChainServiceSnapshots returns ordered snapshots for all configured ChainServices.
func (m *Manager) ChainServiceSnapshots() []ChainServiceSnapshot {
	m.mu.RLock()
	list := make([]*ChainService, 0, len(m.chainOrder))
	for _, id := range m.chainOrder {
		if cs, ok := m.chains[id]; ok {
			list = append(list, cs)
		}
	}
	m.mu.RUnlock()

	out := make([]ChainServiceSnapshot, 0, len(list))
	for _, cs := range list {
		out = append(out, cs.Snapshot())
	}
	return out
}

// StopAll cleanly halts all active bridge Pipes and ChainServices on application shutdown.
func (m *Manager) StopAll() {
	m.mu.RLock()
	pipes := make([]*Pipe, 0, len(m.pipes))
	for _, p := range m.pipes {
		pipes = append(pipes, p)
	}
	chains := make([]*ChainService, 0, len(m.chains))
	for _, cs := range m.chains {
		chains = append(chains, cs)
	}
	m.mu.RUnlock()

	for _, p := range pipes {
		p.Stop()
	}
	for _, cs := range chains {
		cs.Stop()
	}
}
