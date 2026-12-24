/**
 * @file types.go
 * @brief Core Session, StreamSession, PacketSession, VFSSession, TunnelSession, and lock-free FrameTap interfaces.
 * @ingroup protocol
 */
package protocol

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"sync"
	"sync/atomic"
	"time"
)

// Common protocol errors.
var (
	ErrSessionClosed      = errors.New("protocol: session closed")
	ErrUnsupportedFeature = errors.New("protocol: unsupported feature for this driver")
	ErrPeerNotFound       = errors.New("protocol: target peer not found")
	ErrNoTargetAddress    = errors.New("protocol: no target address specified")
	ErrMaxPeersReached    = errors.New("protocol: maximum concurrent peers reached")
)

// CapabilityMask is a bitmask advertising what interfaces a protocol Driver supports.
type CapabilityMask uint32

const (
	CapStream CapabilityMask = 1 << iota // Supports StreamSession (VT terminal compatible)
	CapPacket                            // Supports PacketSession (Hex/Frame inspector compatible)
	CapVFS                               // Supports VFSSession (Filer panel compatible)
	CapServer                            // Supports ServerSession (Listen / Multi-client server mode)
	CapTunnel                            // Supports TunnelSession (Can act as upstream TransportDialer)
)

// Has reports whether mask contains all bits in target.
func (m CapabilityMask) Has(target CapabilityMask) bool {
	return m&target == target
}

// SessionState represents the lifecycle status of a session.
type SessionState string

const (
	StateConnecting SessionState = "connecting"
	StateConnected  SessionState = "connected"
	StateListening  SessionState = "listening"
	StateClosing    SessionState = "closing"
	StateClosed     SessionState = "closed"
	StateError      SessionState = "error"
)

// Direction indicates whether a captured Frame was received, transmitted, or system-generated.
type Direction string

const (
	DirRX     Direction = "RX"
	DirTX     Direction = "TX"
	DirSystem Direction = "SYS"
)

// ControlLine identifies hardware modem/serial control signals (e.g., UART, RS-485, RFC 2217).
type ControlLine string

const (
	LineDTR ControlLine = "DTR"
	LineRTS ControlLine = "RTS"
	LineCTS ControlLine = "CTS"
	LineDSR ControlLine = "DSR"
	LineDCD ControlLine = "DCD"
	LineRI  ControlLine = "RI"
)

// Frame represents a single discrete packet, datagram, or framed byte chunk with timing metadata.
type Frame struct {
	Seq        uint64
	Timestamp  time.Time
	Delta      time.Duration
	Direction  Direction
	PeerID     string
	LocalAddr  string
	RemoteAddr string
	Payload    []byte
	Meta       map[string]string
}

// Clone returns a deep copy of Frame safe for asynchronous UI consumption.
func (f Frame) Clone() Frame {
	cp := f
	if len(f.Payload) > 0 {
		cp.Payload = make([]byte, len(f.Payload))
		copy(cp.Payload, f.Payload)
	}
	if len(f.Meta) > 0 {
		cp.Meta = make(map[string]string, len(f.Meta))
		for k, v := range f.Meta {
			cp.Meta[k] = v
		}
	}
	return cp
}

// FrameSplitter slices continuous byte streams (like Raw TCP or Serial)
// into discrete business frames before emitting them to PacketSession.RecvFrame.
type FrameSplitter interface {
	// Feed consumes incoming stream bytes and returns zero or more complete frames.
	Feed(chunk []byte) [][]byte
	// Flush emits any remaining buffered partial frame upon stream EOF or close.
	Flush() [][]byte
}

// CloneableSplitter creates an independent stateful splitter per connected client peer in Server mode.
type CloneableSplitter interface {
	FrameSplitter
	CloneSplitter() FrameSplitter
}

// AsyncFrameSplitter extends FrameSplitter for time-driven framers (such as UART
// idle-timeout silence detectors) that emit frames asynchronously when a silence timer expires.
type AsyncFrameSplitter interface {
	FrameSplitter
	SetAsyncEmit(fn func(frame []byte))
	Close() error
}

// FramePostProcessor optionally inspects/transforms each extracted RX frame (e.g. verifying CRC
// and populating Frame.Meta annotations) and prepares outgoing TX payloads (e.g. appending CRC).
type FramePostProcessor interface {
	ProcessRX(rawFrame []byte) (payload []byte, meta map[string]string, keep bool)
	PrepareTX(payload []byte) []byte
}

// PassthroughSplitter treats each socket read chunk as an immediate Frame.
type PassthroughSplitter struct{}

func (PassthroughSplitter) Feed(chunk []byte) [][]byte {
	if len(chunk) == 0 {
		return nil
	}
	cp := make([]byte, len(chunk))
	copy(cp, chunk)
	return [][]byte{cp}
}

func (PassthroughSplitter) Flush() [][]byte              { return nil }
func (p PassthroughSplitter) CloneSplitter() FrameSplitter { return p }

// SendOptions parameterizes outgoing frame transmission in PacketSession.
type SendOptions struct {
	TargetPeerID string
	RemoteAddr   string
	Broadcast    bool
	RawBypassCRC bool // When true, skips automatic TX CRC/checksum appending
	Meta         map[string]string
}

// PeerInfo describes a connected remote endpoint in Server or multi-peer UDP sessions.
type PeerInfo struct {
	ID          string
	RemoteAddr  string
	LocalAddr   string
	ConnectedAt time.Time
	LastActive  time.Time
	RXBytes     uint64
	TXBytes     uint64
}

// SessionStats provides atomic counters for status bar telemetry.
type SessionStats struct {
	RXBytes       uint64
	TXBytes       uint64
	RXFrames      uint64
	TXFrames      uint64
	DroppedFrames uint64
	ActivePeers   int
	StartedAt     time.Time
}

// Session is the base lifecycle interface implemented by every protocol connection.
type Session interface {
	ID() string
	Protocol() string
	URI() string
	State() SessionState
	Stats() SessionStats
	OnStateChange(fn func(state SessionState, err error)) (unsubscribe func())
	Tap(fn func(frame Frame)) (unsubscribe func())
	Close() error
}

// StreamSession represents a continuous character/byte stream.
// Directly satisfies myterm/pkg/vtterm Options.Conn.
type StreamSession interface {
	Session
	io.ReadWriteCloser
	Resize(cols, rows int) error
	SetControlLine(line ControlLine, active bool) error
	ControlLines() (map[ControlLine]bool, error)
	SendBreak(duration time.Duration) error
}

// PacketSession represents frame- or datagram-oriented communication.
type PacketSession interface {
	Session
	SendFrame(ctx context.Context, payload []byte, opts SendOptions) error
	RecvFrame(ctx context.Context) (Frame, error)
}

// ServerSession extends Session for listener/server roles managing multiple remote clients.
type ServerSession interface {
	Session
	ListenAddr() string
	Peers() []PeerInfo
	DisconnectPeer(peerID string) error
}

// FileEntry represents a unified directory item across SFTP, FTP, TFTP, SMB, WebDAV, and S3.
type FileEntry struct {
	Name    string
	Path    string
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
	IsDir   bool
	Symlink string
	Owner   string
	Group   string
}

// WriteOptions controls file upload/creation semantics in VFSSession.
type WriteOptions struct {
	Perm      fs.FileMode
	Append    bool
	Overwrite bool
	TotalSize int64
}

// VFSSession drives the multi-protocol Filer panel and remote editor integration.
type VFSSession interface {
	Session
	Pwd(ctx context.Context) (string, error)
	ReadDir(ctx context.Context, path string) ([]FileEntry, error)
	Stat(ctx context.Context, path string) (FileEntry, error)
	MkdirAll(ctx context.Context, path string, perm fs.FileMode) error
	OpenReader(ctx context.Context, path string, offset int64) (io.ReadCloser, error)
	OpenWriter(ctx context.Context, path string, opts WriteOptions) (io.WriteCloser, error)
	Rename(ctx context.Context, oldPath, newPath string) error
	Remove(ctx context.Context, path string, recursive bool) error
	Chmod(ctx context.Context, path string, mode fs.FileMode) error
}

// TunnelSession is implemented by sessions that can carry nested protocols.
type TunnelSession interface {
	Session
	Dialer() TransportDialer
}

type sessionCore struct {
	id        string
	proto     string
	uri       string
	startedAt time.Time

	stateMu      sync.RWMutex
	state        SessionState
	stateSubs    map[uint64]func(SessionState, error)
	nextStateSub uint64

	tapMu      sync.Mutex
	taps       map[uint64]func(Frame)
	tapSnap    atomic.Pointer[[]func(Frame)]
	nextTapSub uint64

	seq           atomic.Uint64
	rxBytes       atomic.Uint64
	txBytes       atomic.Uint64
	rxFrames      atomic.Uint64
	txFrames      atomic.Uint64
	dropped       atomic.Uint64
	lastFrameNano atomic.Int64

	ringMu     sync.Mutex
	ring       []Frame
	ringHead   int
	ringCount  int
	ringCap    int
	ringNotify chan struct{}
	ringClosed bool
}

func newSessionCore(id, proto, uri string, frameRingCap int) *sessionCore {
	if frameRingCap <= 0 {
		frameRingCap = 4096
	}
	return &sessionCore{
		id:         id,
		proto:      proto,
		uri:        uri,
		startedAt:  time.Now(),
		state:      StateConnecting,
		stateSubs:  make(map[uint64]func(SessionState, error)),
		taps:       make(map[uint64]func(Frame)),
		ring:       make([]Frame, frameRingCap),
		ringCap:    frameRingCap,
		ringNotify: make(chan struct{}, 1),
	}
}

func (c *sessionCore) ID() string       { return c.id }
func (c *sessionCore) Protocol() string { return c.proto }
func (c *sessionCore) URI() string      { return c.uri }

func (c *sessionCore) State() SessionState {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()
	return c.state
}

func (c *sessionCore) setState(st SessionState, err error) {
	c.stateMu.Lock()
	c.state = st
	subs := make([]func(SessionState, error), 0, len(c.stateSubs))
	for _, fn := range c.stateSubs {
		subs = append(subs, fn)
	}
	c.stateMu.Unlock()

	for _, fn := range subs {
		fn(st, err)
	}
}

func (c *sessionCore) OnStateChange(fn func(SessionState, error)) func() {
	c.stateMu.Lock()
	c.nextStateSub++
	id := c.nextStateSub
	c.stateSubs[id] = fn
	c.stateMu.Unlock()

	return func() {
		c.stateMu.Lock()
		delete(c.stateSubs, id)
		c.stateMu.Unlock()
	}
}

func (c *sessionCore) rebuildTapSnapshotLocked() {
	if len(c.taps) == 0 {
		c.tapSnap.Store(nil)
		return
	}
	snap := make([]func(Frame), 0, len(c.taps))
	for _, fn := range c.taps {
		snap = append(snap, fn)
	}
	c.tapSnap.Store(&snap)
}

func (c *sessionCore) Tap(fn func(Frame)) func() {
	c.tapMu.Lock()
	c.nextTapSub++
	id := c.nextTapSub
	c.taps[id] = fn
	c.rebuildTapSnapshotLocked()
	c.tapMu.Unlock()

	return func() {
		c.tapMu.Lock()
		delete(c.taps, id)
		c.rebuildTapSnapshotLocked()
		c.tapMu.Unlock()
	}
}

func (c *sessionCore) statsSnapshot(activePeers int) SessionStats {
	return SessionStats{
		RXBytes:       c.rxBytes.Load(),
		TXBytes:       c.txBytes.Load(),
		RXFrames:      c.rxFrames.Load(),
		TXFrames:      c.txFrames.Load(),
		DroppedFrames: c.dropped.Load(),
		ActivePeers:   activePeers,
		StartedAt:     c.startedAt,
	}
}

func (c *sessionCore) emitFrame(dir Direction, peerID, localAddr, remoteAddr string, payload []byte, meta map[string]string) Frame {
	now := time.Now()
	nowNano := now.UnixNano()
	prevNano := c.lastFrameNano.Swap(nowNano)
	var delta time.Duration
	if prevNano > 0 && nowNano > prevNano {
		delta = time.Duration(nowNano - prevNano)
	}

	cp := make([]byte, len(payload))
	copy(cp, payload)

	switch dir {
	case DirRX:
		c.rxBytes.Add(uint64(len(cp)))
		c.rxFrames.Add(1)
	case DirTX:
		c.txBytes.Add(uint64(len(cp)))
		c.txFrames.Add(1)
	}

	frame := Frame{
		Seq:        c.seq.Add(1),
		Timestamp:  now,
		Delta:      delta,
		Direction:  dir,
		PeerID:     peerID,
		LocalAddr:  localAddr,
		RemoteAddr: remoteAddr,
		Payload:    cp,
		Meta:       meta,
	}

	if dir != DirTX {
		c.enqueueRing(frame)
	}

	if snapPtr := c.tapSnap.Load(); snapPtr != nil {
		taps := *snapPtr
		if len(taps) == 1 && dir == DirTX && len(meta) == 0 {
			taps[0](frame)
		} else {
			for _, fn := range taps {
				fn(frame.Clone())
			}
		}
	}
	return frame
}

func (c *sessionCore) enqueueRing(f Frame) {
	c.ringMu.Lock()
	if c.ringClosed {
		c.ringMu.Unlock()
		return
	}
	if c.ringCount == c.ringCap {
		c.ring[c.ringHead] = f
		c.ringHead = (c.ringHead + 1) % c.ringCap
		c.dropped.Add(1)
	} else {
		idx := (c.ringHead + c.ringCount) % c.ringCap
		c.ring[idx] = f
		c.ringCount++
	}
	select {
	case c.ringNotify <- struct{}{}:
	default:
	}
	c.ringMu.Unlock()
}

func (c *sessionCore) dequeueRing(ctx context.Context) (Frame, error) {
	for {
		c.ringMu.Lock()
		if c.ringCount > 0 {
			f := c.ring[c.ringHead]
			c.ring[c.ringHead] = Frame{}
			c.ringHead = (c.ringHead + 1) % c.ringCap
			c.ringCount--
			c.ringMu.Unlock()
			return f, nil
		}
		closed := c.ringClosed
		c.ringMu.Unlock()

		if closed {
			return Frame{}, io.EOF
		}

		select {
		case <-ctx.Done():
			return Frame{}, ctx.Err()
		case <-c.ringNotify:
		}
	}
}

func (c *sessionCore) closeRing() {
	c.ringMu.Lock()
	if !c.ringClosed {
		c.ringClosed = true
		close(c.ringNotify)
	}
	c.ringMu.Unlock()
}
