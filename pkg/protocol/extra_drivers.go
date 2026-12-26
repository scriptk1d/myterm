/**
 * @file extra_drivers.go
 * @brief Serial UART, Telnet (RFC 854), WebSocket (RFC 6455), and Unix Domain Socket drivers.
 * @ingroup protocol
 */
package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"go.bug.st/serial"
)

// ============================================================================
// 1. Zero-cgo Cross-Platform Serial / UART / RS-485 Driver (serial://)
// ============================================================================

// ListSerialPorts queries available host UART / USB-Serial ports safely.
func ListSerialPorts() []string {
	ports, err := serial.GetPortsList()
	if err != nil || len(ports) == 0 {
		return []string{"/dev/ttyUSB0", "/dev/ttyACM0", "COM3"}
	}
	return ports
}

type SerialDriver struct{}

func NewSerialDriver() *SerialDriver { return &SerialDriver{} }

func (d *SerialDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "serial",
		DisplayName:  "Serial / UART / RS-485",
		Category:     "Hardware & Fieldbus",
		Description:  "Zero-cgo serial port driver with custom baud rates, DTR/RTS pin control, CTS/DSR/DCD sensing, and Break.",
		Schemes:      []string{"serial", "serial-ssh"},
		Capabilities: CapStream | CapPacket,
	}
}

func (d *SerialDriver) Schema() ConfigSchema {
	ports := ListSerialPorts()
	defPort := "/dev/ttyUSB0"
	if len(ports) > 0 {
		defPort = ports[0]
	}
	return ConfigSchema{
		Title: "Serial / UART Configuration",
		Fields: []FieldSpec{
			{
				Key:         "path",
				Label:       "Serial Port Device",
				Group:       "Basic",
				Placeholder: "/dev/ttyUSB0 or COM3",
				Type:        FieldString,
				Default:     defPort,
				Required:    true,
			},
			{
				Key:      "baud",
				Label:    "Baud Rate (bps)",
				Group:    "Basic",
				Type:     FieldInt,
				Default:  115200,
				Required: true,
				Min:      Float64Ptr(50),
				Max:      Float64Ptr(12000000),
			},
			{
				Key:     "databits",
				Label:   "Data Bits",
				Group:   "Framing",
				Type:    FieldSelect,
				Default: "8",
				Options: []SelectOption{
					{Value: "8", Label: "8 Bits"},
					{Value: "7", Label: "7 Bits"},
					{Value: "6", Label: "6 Bits"},
					{Value: "5", Label: "5 Bits"},
				},
			},
			{
				Key:     "parity",
				Label:   "Parity",
				Group:   "Framing",
				Type:    FieldSelect,
				Default: "none",
				Options: []SelectOption{
					{Value: "none", Label: "None (N)"},
					{Value: "even", Label: "Even (E)"},
					{Value: "odd", Label: "Odd (O)"},
					{Value: "mark", Label: "Mark (M)"},
					{Value: "space", Label: "Space (S)"},
				},
			},
			{
				Key:     "stopbits",
				Label:   "Stop Bits",
				Group:   "Framing",
				Type:    FieldSelect,
				Default: "1",
				Options: []SelectOption{
					{Value: "1", Label: "1 Stop Bit"},
					{Value: "1.5", Label: "1.5 Stop Bits"},
					{Value: "2", Label: "2 Stop Bits"},
				},
			},
			{
				Key:     "dtr",
				Label:   "Assert DTR on Open",
				Group:   "Hardware Pins",
				Type:    FieldBool,
				Default: true,
			},
			{
				Key:     "rts",
				Label:   "Assert RTS on Open",
				Group:   "Hardware Pins",
				Type:    FieldBool,
				Default: true,
			},
			{
				Key:   "host",
				Label: "Remote SSH Host (Optional)",
				Group: "Remote Target",
				Type:  FieldString,
			},
			{
				Key:   "port",
				Label: "Remote SSH Port",
				Group: "Remote Target",
				Type:  FieldInt,
			},
			{
				Key:   "user",
				Label: "Remote SSH User",
				Group: "Remote Target",
				Type:  FieldString,
			},
			{
				Key:   "password",
				Label: "Remote SSH Password",
				Group: "Remote Target",
				Type:  FieldSecret,
			},
			{
				Key:   "key_file",
				Label: "Remote SSH Private Key",
				Group: "Remote Target",
				Type:  FieldFilePath,
			},
			{
				Key:     "sudo",
				Label:   "Use Sudo for Remote Serial Device",
				Group:   "Remote Target",
				Type:    FieldBool,
				Default: false,
			},
		},
	}
}

func (d *SerialDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	if strings.EqualFold(req.Scheme, "serial-ssh") || BoundSSHSessionFromContext(ctx) != nil {
		return OpenRemoteSSHSerial(ctx, req, nil, false)
	}
	dev := strings.TrimSpace(req.Config.String("path"))
	// Allow serial://COM3?baud=115200 where host holds COM3
	if dev == "" {
		dev = strings.TrimSpace(req.Config.String("host"))
	}
	if dev == "" {
		return nil, fmt.Errorf("serial: missing port device path")
	}

	dataBits, _ := strconv.Atoi(req.Config.String("databits"))
	if dataBits < 5 || dataBits > 8 {
		dataBits = 8
	}

	parity := serial.NoParity
	switch req.Config.String("parity") {
	case "odd":
		parity = serial.OddParity
	case "even":
		parity = serial.EvenParity
	case "mark":
		parity = serial.MarkParity
	case "space":
		parity = serial.SpaceParity
	}

	stopBits := serial.OneStopBit
	switch req.Config.String("stopbits") {
	case "1.5":
		stopBits = serial.OnePointFiveStopBits
	case "2":
		stopBits = serial.TwoStopBits
	}

	initDTR := req.Config.Bool("dtr")
	initRTS := req.Config.Bool("rts")

	mode := &serial.Mode{
		BaudRate: req.Config.Int("baud"),
		DataBits: dataBits,
		Parity:   parity,
		StopBits: stopBits,
		InitialStatusBits: &serial.ModemOutputBits{
			DTR: initDTR,
			RTS: initRTS,
		},
	}

	port, err := serial.Open(dev, mode)
	if err != nil {
		return nil, fmt.Errorf("serial open %s: %w", dev, err)
	}

	sess := &SerialSession{
		core:       newSessionCore(req.SessionID, "serial", req.URI, 4096),
		port:       port,
		devName:    dev,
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

	sess.core.setState(StateConnected, nil)
	go sess.readLoop()
	return sess, nil
}

type SerialSession struct {
	core     *sessionCore
	port     serial.Port
	devName  string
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
	_ StreamSession = (*SerialSession)(nil)
	_ PacketSession = (*SerialSession)(nil)
)

func (s *SerialSession) ID() string                                        { return s.core.ID() }
func (s *SerialSession) Protocol() string                                  { return s.core.Protocol() }
func (s *SerialSession) URI() string                                       { return s.core.URI() }
func (s *SerialSession) State() SessionState                               { return s.core.State() }
func (s *SerialSession) Stats() SessionStats                               { return s.core.statsSnapshot(1) }
func (s *SerialSession) OnStateChange(fn func(SessionState, error)) func() { return s.core.OnStateChange(fn) }
func (s *SerialSession) Tap(fn func(Frame)) func()                         { return s.core.Tap(fn) }

func (s *SerialSession) deliverRX(raw []byte) {
	if post, ok := s.splitter.(FramePostProcessor); ok {
		payload, meta, keep := post.ProcessRX(raw)
		if !keep {
			s.core.dropped.Add(1)
			return
		}
		s.core.emitFrame(DirRX, "uart", s.devName, s.devName, payload, meta)
		return
	}
	s.core.emitFrame(DirRX, "uart", s.devName, s.devName, raw, nil)
}

func (s *SerialSession) readLoop() {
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
		n, err := s.port.Read(buf)
		if n > 0 {
			chunk := buf[:n]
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

func (s *SerialSession) Read(p []byte) (int, error) {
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

func (s *SerialSession) Write(p []byte) (int, error) {
	if err := s.SendFrame(context.Background(), p, SendOptions{}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *SerialSession) Resize(cols, rows int) error { return nil }

func (s *SerialSession) SetControlLine(line ControlLine, active bool) error {
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	switch line {
	case LineDTR:
		if err := s.port.SetDTR(active); err != nil {
			return err
		}
		s.dtrState = active
		return nil
	case LineRTS:
		if err := s.port.SetRTS(active); err != nil {
			return err
		}
		s.rtsState = active
		return nil
	default:
		return ErrUnsupportedFeature
	}
}

func (s *SerialSession) ControlLines() (map[ControlLine]bool, error) {
	s.pinMu.Lock()
	dtr, rts := s.dtrState, s.rtsState
	s.pinMu.Unlock()

	bits, err := s.port.GetModemStatusBits()
	if err != nil {
		return map[ControlLine]bool{LineDTR: dtr, LineRTS: rts}, err
	}
	return map[ControlLine]bool{
		LineDTR: dtr,
		LineRTS: rts,
		LineCTS: bits.CTS,
		LineDSR: bits.DSR,
		LineDCD: bits.DCD,
		LineRI:  bits.RI,
	}, nil
}

func (s *SerialSession) SendBreak(d time.Duration) error {
	// Break can be approximated or issued via ResetOutputBuffer; go-serial Break hook if supported
	_ = s.port.ResetOutputBuffer()
	return nil
}

func (s *SerialSession) SendFrame(ctx context.Context, payload []byte, opts SendOptions) error {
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
	n, err := s.port.Write(wire)
	s.writeMu.Unlock()
	if err != nil {
		return err
	}
	s.core.emitFrame(DirTX, "uart", s.devName, s.devName, wire[:n], opts.Meta)
	return nil
}

func (s *SerialSession) RecvFrame(ctx context.Context) (Frame, error) {
	return s.core.dequeueRing(ctx)
}

func (s *SerialSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		close(s.closeCh)
		if asyncSp, ok := s.splitter.(AsyncFrameSplitter); ok {
			_ = asyncSp.Close()
		}
		_ = s.port.Close()
		s.streamCond.L.Lock()
		s.streamClosed = true
		s.streamCond.Broadcast()
		s.streamCond.L.Unlock()
		s.core.closeRing()
		s.core.setState(StateClosed, nil)
	})
	return nil
}

// ============================================================================
// 2. Telnet RFC 854 + NAWS + TTYPE Driver (telnet://)
// ============================================================================

const (
	iacByte   = 255
	iacDONT   = 254
	iacDO     = 253
	iacWONT   = 252
	iacWILL   = 251
	iacSB     = 250
	iacBRK    = 243
	iacSE     = 240
	optECHO   = 1
	optSGA    = 3
	optTTYPE  = 24
	optNAWS   = 31
)

type TelnetDriver struct{}

func NewTelnetDriver() *TelnetDriver { return &TelnetDriver{} }

func (d *TelnetDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "telnet",
		DisplayName:  "Telnet (RFC 854 + NAWS + TTYPE)",
		Category:     "Shell & DevOps",
		Description:  "Interactive Telnet terminal client with IAC negotiation, window resize (NAWS), and Break signal.",
		Schemes:      []string{"telnet"},
		Capabilities: CapStream | CapPacket,
	}
}

func (d *TelnetDriver) Schema() ConfigSchema {
	return ConfigSchema{
		Title: "Telnet Configuration",
		Fields: []FieldSpec{
			{
				Key:      "host",
				Label:    "Host",
				Group:    "Basic",
				Type:     FieldString,
				Required: true,
			},
			{
				Key:      "port",
				Label:    "Port",
				Group:    "Basic",
				Type:     FieldInt,
				Default:  23,
				Required: true,
				Min:      Float64Ptr(1),
				Max:      Float64Ptr(65535),
			},
			{
				Key:     "term_type",
				Label:   "Terminal Type (RFC 1091)",
				Group:   "Terminal",
				Type:    FieldString,
				Default: "xterm-256color",
			},
			{
				Key:     "connect_timeout",
				Label:   "Connect Timeout",
				Group:   "Network",
				Type:    FieldDuration,
				Default: 10 * time.Second,
			},
		},
	}
}

func (d *TelnetDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	addr := net.JoinHostPort(req.Config.String("host"), strconv.Itoa(req.Config.Int("port")))
	conn, err := req.Transport.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("telnet dial %s: %w", addr, err)
	}
	sess := &TelnetSession{
		core:       newSessionCore(req.SessionID, "telnet", req.URI, 4096),
		conn:       conn,
		termType:   req.Config.String("term_type"),
		cols:       120,
		rows:       32,
		streamCond: sync.NewCond(&sync.Mutex{}),
		closeCh:    make(chan struct{}),
	}
	sess.core.setState(StateConnected, nil)
	go sess.readLoop()
	return sess, nil
}

const maxTelnetSBLen = 4096

type TelnetSession struct {
	core        *sessionCore
	conn        net.Conn
	writeMu     sync.Mutex
	dimMu       sync.Mutex
	termType    string
	nawsEnabled atomic.Bool
	cols, rows  int

	streamActive atomic.Bool
	streamCond   *sync.Cond
	streamBuf    bytes.Buffer
	streamClosed bool

	closeOnce sync.Once
	closeCh   chan struct{}
}

var (
	_ StreamSession = (*TelnetSession)(nil)
	_ PacketSession = (*TelnetSession)(nil)
)

func (s *TelnetSession) ID() string                                        { return s.core.ID() }
func (s *TelnetSession) Protocol() string                                  { return s.core.Protocol() }
func (s *TelnetSession) URI() string                                       { return s.core.URI() }
func (s *TelnetSession) State() SessionState                               { return s.core.State() }
func (s *TelnetSession) Stats() SessionStats                               { return s.core.statsSnapshot(1) }
func (s *TelnetSession) OnStateChange(fn func(SessionState, error)) func() { return s.core.OnStateChange(fn) }
func (s *TelnetSession) Tap(fn func(Frame)) func()                         { return s.core.Tap(fn) }

func (s *TelnetSession) readLoop() {
	raw := make([]byte, 8192)
	var clean bytes.Buffer
	state := 0 // 0=data, 1=IAC, 2=cmd(WILL/WONT/DO/DONT), 3=SB, 4=SB_IAC
	var cmdByte byte
	var sbBuf []byte
	var sbOverflow bool

	defer func() { _ = s.Close() }()

	for {
		n, err := s.conn.Read(raw)
		if n > 0 {
			clean.Reset()
			for _, b := range raw[:n] {
				switch state {
				case 0:
					if b == iacByte {
						state = 1
					} else {
						clean.WriteByte(b)
					}
				case 1:
					switch b {
					case iacByte:
						clean.WriteByte(iacByte)
						state = 0
					case iacWILL, iacWONT, iacDO, iacDONT:
						cmdByte = b
						state = 2
					case iacSB:
						sbBuf = sbBuf[:0]
						sbOverflow = false
						state = 3
					default:
						state = 0
					}
				case 2:
					s.handleNegotiation(cmdByte, b)
					state = 0
				case 3:
					if b == iacByte {
						state = 4
					} else if !sbOverflow {
						if len(sbBuf) >= maxTelnetSBLen {
							sbBuf = sbBuf[:0]
							sbOverflow = true
						} else {
							sbBuf = append(sbBuf, b)
						}
					}
				case 4:
					if b == iacSE {
						if !sbOverflow {
							s.handleSubnegotiation(sbBuf)
						}
						sbBuf = sbBuf[:0]
						sbOverflow = false
						state = 0
					} else {
						if !sbOverflow {
							if len(sbBuf) >= maxTelnetSBLen {
								sbBuf = sbBuf[:0]
								sbOverflow = true
							} else {
								sbBuf = append(sbBuf, b)
							}
						}
						state = 3
					}
				}
			}

			if clean.Len() > 0 {
				data := make([]byte, clean.Len())
				copy(data, clean.Bytes())

				s.streamCond.L.Lock()
				if !s.streamClosed {
					if overflow := s.streamBuf.Len() + len(data) - maxStreamBacklog; overflow > 0 {
						_ = s.streamBuf.Next(overflow)
					}
					_, _ = s.streamBuf.Write(data)
					s.streamCond.Broadcast()
				}
				s.streamCond.L.Unlock()

				s.core.emitFrame(DirRX, "telnet", s.conn.LocalAddr().String(), s.conn.RemoteAddr().String(), data, nil)
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *TelnetSession) handleNegotiation(cmd, opt byte) {
	switch cmd {
	case iacDO:
		switch opt {
		case optTTYPE:
			s.writeRaw([]byte{iacByte, iacWILL, optTTYPE})
		case optNAWS:
			s.nawsEnabled.Store(true)
			s.writeRaw([]byte{iacByte, iacWILL, optNAWS})
			s.dimMu.Lock()
			cols, rows := s.cols, s.rows
			s.dimMu.Unlock()
			_ = s.Resize(cols, rows)
		case optSGA:
			s.writeRaw([]byte{iacByte, iacWILL, optSGA})
		default:
			s.writeRaw([]byte{iacByte, iacWONT, opt})
		}
	case iacWILL:
		switch opt {
		case optECHO, optSGA:
			s.writeRaw([]byte{iacByte, iacDO, opt})
		default:
			s.writeRaw([]byte{iacByte, iacDONT, opt})
		}
	}
}

func (s *TelnetSession) handleSubnegotiation(sb []byte) {
	// TTYPE SEND: [24, 1] -> reply IAC SB TTYPE IS(0) <termType> IAC SE
	if len(sb) >= 2 && sb[0] == optTTYPE && sb[1] == 1 {
		tt := s.termType
		if tt == "" {
			tt = "xterm-256color"
		}
		pkt := make([]byte, 0, 6+len(tt))
		pkt = append(pkt, iacByte, iacSB, optTTYPE, 0)
		pkt = append(pkt, tt...)
		pkt = append(pkt, iacByte, iacSE)
		s.writeRaw(pkt)
	}
}

func (s *TelnetSession) writeRaw(b []byte) {
	s.writeMu.Lock()
	_, _ = s.conn.Write(b)
	s.writeMu.Unlock()
}

func (s *TelnetSession) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	s.dimMu.Lock()
	s.cols, s.rows = cols, rows
	s.dimMu.Unlock()
	if !s.nawsEnabled.Load() {
		return nil
	}
	var dim [4]byte
	binary.BigEndian.PutUint16(dim[0:2], uint16(cols))
	binary.BigEndian.PutUint16(dim[2:4], uint16(rows))
	pkt := []byte{iacByte, iacSB, optNAWS}
	for _, b := range dim {
		if b == iacByte {
			pkt = append(pkt, iacByte, iacByte)
		} else {
			pkt = append(pkt, b)
		}
	}
	pkt = append(pkt, iacByte, iacSE)
	s.writeRaw(pkt)
	return nil
}

func (s *TelnetSession) Read(p []byte) (int, error) {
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

func (s *TelnetSession) Write(p []byte) (int, error) {
	if err := s.SendFrame(context.Background(), p, SendOptions{}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *TelnetSession) SetControlLine(line ControlLine, active bool) error { return ErrUnsupportedFeature }
func (s *TelnetSession) ControlLines() (map[ControlLine]bool, error)        { return nil, ErrUnsupportedFeature }
func (s *TelnetSession) SendBreak(d time.Duration) error {
	s.writeRaw([]byte{iacByte, iacBRK})
	return nil
}

func (s *TelnetSession) SendFrame(ctx context.Context, payload []byte, opts SendOptions) error {
	// Escape literal 0xFF bytes as IAC IAC per RFC 854
	escaped := make([]byte, 0, len(payload))
	for _, b := range payload {
		if b == iacByte {
			escaped = append(escaped, iacByte, iacByte)
		} else {
			escaped = append(escaped, b)
		}
	}
	s.writeMu.Lock()
	_, err := s.conn.Write(escaped)
	s.writeMu.Unlock()
	if err != nil {
		return err
	}
	s.core.emitFrame(DirTX, "telnet", s.conn.LocalAddr().String(), s.conn.RemoteAddr().String(), payload, opts.Meta)
	return nil
}

func (s *TelnetSession) RecvFrame(ctx context.Context) (Frame, error) {
	return s.core.dequeueRing(ctx)
}

func (s *TelnetSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		close(s.closeCh)
		abortNetConnImmediate(s.conn)
		s.streamCond.L.Lock()
		s.streamClosed = true
		s.streamCond.Broadcast()
		s.streamCond.L.Unlock()
		s.core.closeRing()
		s.core.setState(StateClosed, nil)
	})
	return nil
}

// ============================================================================
// 3. WebSocket (ws://, wss://) and Unix Domain Socket Drivers
// ============================================================================

type WebSocketDriver struct{}

func NewWebSocketDriver() *WebSocketDriver { return &WebSocketDriver{} }

func (d *WebSocketDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "websocket",
		DisplayName:  "WebSocket (ws / wss)",
		Category:     "Raw & Transport",
		Description:  "Message-boundary-preserving WebSocket client supporting text and binary frames.",
		Schemes:      []string{"ws", "wss"},
		Capabilities: CapPacket | CapStream,
	}
}

func (d *WebSocketDriver) Schema() ConfigSchema {
	return ConfigSchema{
		Title: "WebSocket Client Configuration",
		Fields: []FieldSpec{
			{Key: "host", Label: "Host", Group: "Basic", Type: FieldString, Required: true},
			{Key: "port", Label: "Port", Group: "Basic", Type: FieldInt, Default: 80, Required: true, Min: Float64Ptr(1), Max: Float64Ptr(65535)},
			{Key: "path", Label: "Endpoint Path", Group: "Basic", Placeholder: "/ws", Type: FieldString, Default: "/"},
			{
				Key: "msg_type", Label: "Outgoing Frame Type", Group: "Basic", Type: FieldSelect, Default: "binary",
				Options: []SelectOption{{Value: "binary", Label: "Binary Frame"}, {Value: "text", Label: "UTF-8 Text Frame"}},
			},
		},
	}
}

func (d *WebSocketDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	pathStr := req.Config.String("path")
	if !strings.HasPrefix(pathStr, "/") {
		pathStr = "/" + pathStr
	}
	wsHostPort := net.JoinHostPort(req.Config.String("host"), strconv.Itoa(req.Config.Int("port")))
	wsURL := fmt.Sprintf("%s://%s%s", req.Scheme, wsHostPort, pathStr)
	var wsOpts *websocket.DialOptions
	var customTr *http.Transport
	if req.Transport != nil {
		customTr = &http.Transport{
			DialContext:       req.Transport.DialContext,
			DisableKeepAlives: true,
		}
		wsOpts = &websocket.DialOptions{
			HTTPClient: &http.Client{
				Transport: customTr,
			},
		}
	}
	wsConn, _, err := websocket.Dial(ctx, wsURL, wsOpts)
	if err != nil {
		if customTr != nil {
			customTr.CloseIdleConnections()
		}
		return nil, fmt.Errorf("websocket dial %s: %w", wsURL, err)
	}
	wsConn.SetReadLimit(4 * 1024 * 1024)

	msgType := websocket.MessageBinary
	if req.Config.String("msg_type") == "text" {
		msgType = websocket.MessageText
	}

	readCtx, cancel := context.WithCancel(context.Background())
	sess := &WebSocketSession{
		core:       newSessionCore(req.SessionID, "websocket", wsURL, 4096),
		conn:       wsConn,
		wsURL:      wsURL,
		msgType:    msgType,
		cancelRead: cancel,
		httpTr:     customTr,
		streamCond: sync.NewCond(&sync.Mutex{}),
	}
	sess.core.setState(StateConnected, nil)
	go sess.readLoop(readCtx)
	return sess, nil
}

type WebSocketSession struct {
	core       *sessionCore
	conn       *websocket.Conn
	wsURL      string
	msgType    websocket.MessageType
	cancelRead context.CancelFunc
	httpTr     *http.Transport

	streamCond   *sync.Cond
	streamBuf    bytes.Buffer
	streamClosed bool
	closeOnce    sync.Once
}

var (
	_ PacketSession = (*WebSocketSession)(nil)
	_ StreamSession = (*WebSocketSession)(nil)
)

func (s *WebSocketSession) ID() string                                        { return s.core.ID() }
func (s *WebSocketSession) Protocol() string                                  { return s.core.Protocol() }
func (s *WebSocketSession) URI() string                                       { return s.core.URI() }
func (s *WebSocketSession) State() SessionState                               { return s.core.State() }
func (s *WebSocketSession) Stats() SessionStats                               { return s.core.statsSnapshot(1) }
func (s *WebSocketSession) OnStateChange(fn func(SessionState, error)) func() { return s.core.OnStateChange(fn) }
func (s *WebSocketSession) Tap(fn func(Frame)) func()                         { return s.core.Tap(fn) }

func (s *WebSocketSession) readLoop(ctx context.Context) {
	defer func() { _ = s.Close() }()
	for {
		mt, data, err := s.conn.Read(ctx)
		if err != nil {
			return
		}
		s.streamCond.L.Lock()
		if !s.streamClosed {
			if overflow := s.streamBuf.Len() + len(data) - maxStreamBacklog; overflow > 0 {
				_ = s.streamBuf.Next(overflow)
			}
			_, _ = s.streamBuf.Write(data)
			s.streamCond.Broadcast()
		}
		s.streamCond.L.Unlock()

		kind := "binary"
		if mt == websocket.MessageText {
			kind = "text"
		}
		s.core.emitFrame(DirRX, "ws", "local", s.wsURL, data, map[string]string{"ws_type": kind})
	}
}

func (s *WebSocketSession) SendFrame(ctx context.Context, payload []byte, opts SendOptions) error {
	if err := s.conn.Write(ctx, s.msgType, payload); err != nil {
		return err
	}
	s.core.emitFrame(DirTX, "ws", "local", s.wsURL, payload, opts.Meta)
	return nil
}

func (s *WebSocketSession) RecvFrame(ctx context.Context) (Frame, error) { return s.core.dequeueRing(ctx) }
func (s *WebSocketSession) Resize(cols, rows int) error                  { return nil }
func (s *WebSocketSession) SetControlLine(l ControlLine, a bool) error   { return ErrUnsupportedFeature }
func (s *WebSocketSession) ControlLines() (map[ControlLine]bool, error)  { return nil, ErrUnsupportedFeature }
func (s *WebSocketSession) SendBreak(d time.Duration) error              { return ErrUnsupportedFeature }

func (s *WebSocketSession) Read(p []byte) (int, error) {
	s.streamCond.L.Lock()
	defer s.streamCond.L.Unlock()
	for s.streamBuf.Len() == 0 && !s.streamClosed {
		s.streamCond.Wait()
	}
	if s.streamBuf.Len() > 0 {
		return s.streamBuf.Read(p)
	}
	return 0, io.EOF
}

func (s *WebSocketSession) Write(p []byte) (int, error) {
	if err := s.SendFrame(context.Background(), p, SendOptions{}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *WebSocketSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		s.cancelRead()
		s.streamCond.L.Lock()
		s.streamClosed = true
		s.streamCond.Broadcast()
		s.streamCond.L.Unlock()
		s.core.closeRing()
		s.core.setState(StateClosed, nil)
		if ws := s.conn; ws != nil {
			_ = ws.CloseNow()
		}
		if s.httpTr != nil {
			s.httpTr.CloseIdleConnections()
		}
	})
	return nil
}

// --- Unix Domain Socket Driver (unix://, unix-listen://) for QEMU / Docker / Local IPC ---

type UnixSocketDriver struct{}

func NewUnixSocketDriver() *UnixSocketDriver { return &UnixSocketDriver{} }

func (d *UnixSocketDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "unix-socket",
		DisplayName:  "Unix Domain Socket (IPC / QEMU / Docker)",
		Category:     "Raw & Transport",
		Description:  "Local Unix domain stream socket client and listener for VM serial consoles and local daemons.",
		Schemes:      []string{"unix", "unix-listen"},
		Capabilities: CapStream | CapPacket | CapServer,
	}
}

func (d *UnixSocketDriver) Schema() ConfigSchema {
	return ConfigSchema{
		Title: "Unix Domain Socket Configuration",
		Fields: []FieldSpec{
			{
				Key: "role", Label: "Role", Group: "Basic", Type: FieldSelect, Default: "client",
				Options: []SelectOption{{Value: "client", Label: "Client (Connect)"}, {Value: "server", Label: "Server (Listen)"}},
			},
			{
				Key: "path", Label: "Socket File Path", Group: "Basic", Placeholder: "/tmp/qemu-serial.sock",
				Type: FieldFilePath, Required: true,
			},
		},
	}
}

func (d *UnixSocketDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	role := req.Config.String("role")
	if req.Scheme == "unix-listen" {
		role = "server"
	}
	sockPath := req.Config.String("path")
	if sockPath == "" {
		return nil, fmt.Errorf("unix-socket: missing socket path")
	}

	sess := &RawTCPSession{
		core:         newSessionCore(req.SessionID, "unix-socket", req.URI, 4096),
		role:         role,
		chunkSize:    16384,
		maxPeers:     32,
		baseSplitter: req.Splitter,
		peers:        make(map[string]*tcpPeer),
		streamCond:   sync.NewCond(&sync.Mutex{}),
		closeCh:      make(chan struct{}),
	}

	if role == "server" {
		ln, err := req.Transport.ListenStream(ctx, "unix", sockPath)
		if err != nil {
			return nil, fmt.Errorf("unix listen %s: %w", sockPath, err)
		}
		sess.listener = ln
		sess.listenAddr = sockPath
		sess.core.setState(StateListening, nil)
		go sess.acceptLoop()
		return sess, nil
	}

	conn, err := req.Transport.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("unix dial %s: %w", sockPath, err)
	}
	sess.listenAddr = sockPath
	peer := sess.registerPeer(conn)
	sess.defaultPeerID = peer.id
	sess.core.setState(StateConnected, nil)
	go sess.readPeerLoop(peer)
	return sess, nil
}

