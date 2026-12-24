//go:build myterm_agent_standalone

package main

import (
	"encoding/binary"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	wireMagic0      byte = 'M'
	wireMagic1      byte = 'A'
	protocolVersion      = 1
	frameHeaderSize      = 9
	maxFramePayload      = 1 << 20

	opHelloResp      uint8 = 0x01
	opPing           uint8 = 0x02
	opPong           uint8 = 0x03
	opEnumSerialReq  uint8 = 0x10
	opEnumSerialResp uint8 = 0x11
	opHostInfoReq    uint8 = 0x12
	opHostInfoResp   uint8 = 0x13

	opSerialOpenReq  uint8 = 0x20
	opSerialOpenResp uint8 = 0x21
	opSerialData     uint8 = 0x22
	opSerialCtrlReq  uint8 = 0x23
	opSerialCtrlResp uint8 = 0x24
	opSerialClose    uint8 = 0x25

	opRespError uint8 = 0x7F
)

type helloInfo struct {
	Protocol int
	Version  string
	GOOS     string
	GOARCH   string
	PID      int
	UID      int
	ExePath  string
	ExecMode string
	Hostname string
	Kernel   string
}

type serialOpenParams struct {
	Path      string
	Baud      int
	DataBits  int
	Parity    string
	StopBits  string
	DTR       bool
	RTS       bool
	Exclusive bool
}

type serialCtrlParams struct {
	Action     string
	DTR        *bool
	RTS        *bool
	DurationMs int
	Reconfig   *serialOpenParams
}

type serialPinState struct {
	DTR bool
	RTS bool
	CTS bool
	DSR bool
	DCD bool
	RI  bool
}

type serialPortRecord struct {
	Path         string
	Name         string
	Manufacturer string
	Product      string
	VIDPID       string
	SerialNumber string
	Driver       string
	ByIDPath     string
}

type hostDiskRecord struct {
	Filesystem string
	Mount      string
	TotalBytes uint64
	UsedBytes  uint64
	AvailBytes uint64
}

type hostNetRecord struct {
	Name    string
	State   string
	Addrs   []string
	RXBytes uint64
	TXBytes uint64
}

type hostTelemetryRecord struct {
	Hostname       string
	OSRelease      string
	KernelArch     string
	UptimeSec      uint64
	LoadAvg        string
	CPUCores       int
	CPUTotalJiff   uint64
	CPUIdleJiff    uint64
	MemTotalBytes  uint64
	MemAvailBytes  uint64
	SwapTotalBytes uint64
	SwapFreeBytes  uint64
	Disks          []hostDiskRecord
	Nets           []hostNetRecord
}

type openUARTPort struct {
	streamID uint16
	path     string
	fd       int
	writeMu  sync.Mutex
	closed   bool
	closeMu  sync.Mutex
}

type agentServer struct {
	outMu sync.Mutex
	out   io.Writer

	portsMu sync.Mutex
	ports   map[uint16]*openUARTPort
}

func (s *agentServer) sendFrame(op uint8, streamID uint16, payload []byte) error {
	if len(payload) > maxFramePayload {
		payload = payload[:maxFramePayload]
	}
	buf := make([]byte, frameHeaderSize+len(payload))
	buf[0] = wireMagic0
	buf[1] = wireMagic1
	buf[2] = op
	binary.BigEndian.PutUint16(buf[3:5], streamID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[frameHeaderSize:], payload)

	s.outMu.Lock()
	defer s.outMu.Unlock()
	written := 0
	for written < len(buf) {
		n, err := s.out.Write(buf[written:])
		if n > 0 {
			written += n
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func (s *agentServer) sendError(streamID uint16, msg string) error {
	return s.sendFrame(opRespError, streamID, []byte(msg))
}

func (s *agentServer) closeAllPorts() {
	s.portsMu.Lock()
	list := make([]*openUARTPort, 0, len(s.ports))
	for _, p := range s.ports {
		list = append(list, p)
	}
	s.ports = make(map[uint16]*openUARTPort)
	s.portsMu.Unlock()

	for _, p := range list {
		p.closeFD()
	}
}

func (p *openUARTPort) closeFD() {
	p.closeMu.Lock()
	if !p.closed {
		p.closed = true
		_ = syscall.Close(p.fd)
	}
	p.closeMu.Unlock()
}

func (s *agentServer) handleSerialOpen(streamID uint16, payload []byte) {
	req, ok := decodeSerialOpenJSON(payload)
	if !ok || strings.TrimSpace(req.Path) == "" {
		_ = s.sendError(streamID, "invalid serial open payload")
		return
	}
	if req.Baud <= 0 {
		req.Baud = 115200
	}
	if req.DataBits < 5 || req.DataBits > 8 {
		req.DataBits = 8
	}

	fd, err := openAndConfigureUART(req)
	if err != nil {
		_ = s.sendError(streamID, "open "+req.Path+": "+err.Error())
		return
	}

	port := &openUARTPort{
		streamID: streamID,
		path:     req.Path,
		fd:       fd,
	}

	s.portsMu.Lock()
	if old, exists := s.ports[streamID]; exists {
		old.closeFD()
	}
	s.ports[streamID] = port
	s.portsMu.Unlock()

	pins, _ := getUARTModemPins(fd)
	_ = s.sendFrame(opSerialOpenResp, streamID, encodePinsJSON(pins))

	go func() {
		buf := make([]byte, 4096)
		for {
			n, rErr := syscall.Read(fd, buf)
			if n > 0 {
				if wErr := s.sendFrame(opSerialData, streamID, buf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				if rErr == syscall.EINTR || rErr == syscall.EAGAIN {
					time.Sleep(2 * time.Millisecond)
					continue
				}
				break
			}
			if n == 0 {
				break
			}
		}
		s.portsMu.Lock()
		if cur, exists := s.ports[streamID]; exists && cur == port {
			delete(s.ports, streamID)
		}
		s.portsMu.Unlock()
		port.closeFD()
		_ = s.sendFrame(opSerialClose, streamID, nil)
	}()
}

func (s *agentServer) handleSerialData(streamID uint16, payload []byte) {
	if len(payload) == 0 {
		return
	}
	s.portsMu.Lock()
	port := s.ports[streamID]
	s.portsMu.Unlock()
	if port == nil {
		return
	}
	port.writeMu.Lock()
	defer port.writeMu.Unlock()

	written := 0
	for written < len(payload) {
		n, err := syscall.Write(port.fd, payload[written:])
		if n > 0 {
			written += n
		}
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			if err == syscall.EAGAIN {
				time.Sleep(time.Millisecond)
				continue
			}
			return
		}
		if n == 0 {
			return
		}
	}
}

func (s *agentServer) handleSerialCtrl(streamID uint16, payload []byte) {
	req, ok := decodeSerialCtrlJSON(payload)
	if !ok {
		_ = s.sendError(streamID, "invalid serial ctrl payload")
		return
	}
	s.portsMu.Lock()
	port := s.ports[streamID]
	s.portsMu.Unlock()
	if port == nil {
		_ = s.sendError(streamID, "serial stream not open")
		return
	}

	switch req.Action {
	case "set_pins":
		if err := setUARTModemPins(port.fd, req.DTR, req.RTS); err != nil {
			_ = s.sendError(streamID, err.Error())
			return
		}
		pins, _ := getUARTModemPins(port.fd)
		_ = s.sendFrame(opSerialCtrlResp, streamID, encodePinsJSON(pins))

	case "get_pins":
		pins, err := getUARTModemPins(port.fd)
		if err != nil {
			_ = s.sendError(streamID, err.Error())
			return
		}
		_ = s.sendFrame(opSerialCtrlResp, streamID, encodePinsJSON(pins))

	case "break":
		dur := time.Duration(req.DurationMs) * time.Millisecond
		if dur <= 0 {
			dur = 250 * time.Millisecond
		}
		if err := sendUARTBreak(port.fd, dur); err != nil {
			_ = s.sendError(streamID, err.Error())
			return
		}
		pins, _ := getUARTModemPins(port.fd)
		_ = s.sendFrame(opSerialCtrlResp, streamID, encodePinsJSON(pins))

	case "reconfig":
		if req.Reconfig == nil {
			_ = s.sendError(streamID, "missing reconfig params")
			return
		}
		if err := configureOpenUARTFD(port.fd, *req.Reconfig); err != nil {
			_ = s.sendError(streamID, err.Error())
			return
		}
		pins, _ := getUARTModemPins(port.fd)
		_ = s.sendFrame(opSerialCtrlResp, streamID, encodePinsJSON(pins))

	default:
		_ = s.sendError(streamID, "unknown serial ctrl action: "+req.Action)
	}
}

func (s *agentServer) handleSerialClose(streamID uint16) {
	s.portsMu.Lock()
	port, ok := s.ports[streamID]
	if ok {
		delete(s.ports, streamID)
	}
	s.portsMu.Unlock()
	if ok && port != nil {
		port.closeFD()
	}
}

func closeInheritedFDs() {
	for fd := 3; fd < 64; fd++ {
		_ = syscall.Close(fd)
	}
}

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "--probe" {
			os.Exit(0)
		}
		if arg == "--self-unlink" {
			_ = os.Remove(os.Args[0])
		}
	}
	closeInheritedFDs()

	exePath, _ := os.Readlink("/proc/self/exe")
	if exePath == "" {
		exePath = os.Args[0]
	}
	mode := os.Getenv("MYTERM_EXEC_MODE")
	if mode == "" {
		if strings.Contains(exePath, "memfd") {
			mode = "memfd"
		} else {
			mode = "direct"
		}
	}
	host, _ := os.Hostname()

	srv := &agentServer{
		out:   os.Stdout,
		ports: make(map[uint16]*openUARTPort),
	}
	defer srv.closeAllPorts()

	hello := helloInfo{
		Protocol: protocolVersion,
		Version:  "1.15.0",
		GOOS:     runtime.GOOS,
		GOARCH:   runtime.GOARCH,
		PID:      os.Getpid(),
		UID:      os.Getuid(),
		ExePath:  exePath,
		ExecMode: mode,
		Hostname: host,
		Kernel:   detectKernelRelease(),
	}
	if err := srv.sendFrame(opHelloResp, 0, encodeHelloJSON(hello)); err != nil {
		os.Exit(1)
	}

	var hdr [frameHeaderSize]byte
	for {
		if _, err := io.ReadFull(os.Stdin, hdr[:]); err != nil {
			return
		}
		if hdr[0] != wireMagic0 || hdr[1] != wireMagic1 {
			return
		}
		op := hdr[2]
		streamID := binary.BigEndian.Uint16(hdr[3:5])
		length := binary.BigEndian.Uint32(hdr[5:9])
		if length > maxFramePayload {
			return
		}
		var payload []byte
		if length > 0 {
			payload = make([]byte, length)
			if _, err := io.ReadFull(os.Stdin, payload); err != nil {
				return
			}
		}

		switch op {
		case opPing:
			_ = srv.sendFrame(opPong, streamID, payload)
		case opEnumSerialReq:
			go func(id uint16) {
				ports := enumerateSerialPorts()
				_ = srv.sendFrame(opEnumSerialResp, id, encodeSerialPortsJSON(ports))
			}(streamID)
		case opHostInfoReq:
			go func(id uint16) {
				snap := collectHostTelemetry()
				_ = srv.sendFrame(opHostInfoResp, id, encodeHostTelemetryJSON(snap))
			}(streamID)
		case opSerialOpenReq:
			go srv.handleSerialOpen(streamID, payload)
		case opSerialData:
			srv.handleSerialData(streamID, payload)
		case opSerialCtrlReq:
			go srv.handleSerialCtrl(streamID, payload)
		case opSerialClose:
			srv.handleSerialClose(streamID)
		}
	}
}
