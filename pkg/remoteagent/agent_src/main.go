// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone

package main

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	agentVersion            = "2.4.0"
	wireMagic0         byte = 'M'
	wireMagic1         byte = 'A'
	protocolVersion         = 1
	frameHeaderSize         = 9
	maxFramePayload         = 1 << 20
	maxRetainedOutBuf       = 64 << 10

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
	fdMu     sync.RWMutex
	writeMu  sync.Mutex
	closed   bool
}

type agentServer struct {
	outMu    sync.Mutex
	out      io.Writer
	writeBuf []byte

	portsMu sync.Mutex
	ports   map[uint16]*openUARTPort
}

func (s *agentServer) sendFrame(op uint8, streamID uint16, payload []byte) error {
	if len(payload) > maxFramePayload {
		payload = payload[:maxFramePayload]
	}
	need := frameHeaderSize + len(payload)

	s.outMu.Lock()
	defer s.outMu.Unlock()

	if cap(s.writeBuf) < need {
		s.writeBuf = make([]byte, need)
	}
	buf := s.writeBuf[:need]
	buf[0] = wireMagic0
	buf[1] = wireMagic1
	buf[2] = op
	putBE16(buf[3:5], streamID)
	putBE32(buf[5:9], uint32(len(payload)))
	copy(buf[frameHeaderSize:], payload)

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
	if cap(s.writeBuf) > maxRetainedOutBuf {
		s.writeBuf = make([]byte, 0, 8192)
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

func safeGo(fn func()) {
	go func() {
		defer func() { _ = recover() }()
		fn()
	}()
}

func isAllowedSerialDevicePrefix(p string, allowByID bool) bool {
	if !strings.HasPrefix(p, "/dev/") {
		return false
	}
	if allowByID && (strings.HasPrefix(p, "/dev/serial/by-id/") || strings.HasPrefix(p, "/dev/serial/by-path/")) {
		return len(p) > len("/dev/serial/by-id/")
	}
	if strings.HasPrefix(p, "/dev/tty") {
		return len(p) > len("/dev/tty")
	}
	for _, pfx := range []string{"/dev/cu.", "/dev/cua", "/dev/pts/", "/dev/rfcomm", "/dev/usb/tts/", "/dev/mxc", "/dev/AMA"} {
		if strings.HasPrefix(p, pfx) && len(p) > len(pfx) {
			return true
		}
	}
	return false
}

func openValidatedSerialFD(rawPath string) (int, error) {
	cleaned := filepath.Clean(strings.TrimSpace(rawPath))
	if !isAllowedSerialDevicePrefix(cleaned, true) {
		return -1, errors.New("serial device path not in /dev serial allowlist")
	}
	resolved, err := filepath.EvalSymlinks(cleaned)
	if err != nil {
		return -1, err
	}
	resolved = filepath.Clean(resolved)
	if !isAllowedSerialDevicePrefix(resolved, false) {
		return -1, errors.New("resolved serial target is not an allowed /dev tty device")
	}
	fd, err := syscall.Open(resolved, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return -1, err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	if (uint32(st.Mode) & uint32(syscall.S_IFMT)) != uint32(syscall.S_IFCHR) {
		_ = syscall.Close(fd)
		return -1, syscall.ENOTTY
	}
	return fd, nil
}

func (p *openUARTPort) isClosed() bool {
	p.fdMu.RLock()
	c := p.closed
	p.fdMu.RUnlock()
	return c
}

func (p *openUARTPort) withFD(fn func(fd int) error) error {
	p.fdMu.RLock()
	defer p.fdMu.RUnlock()
	if p.closed || p.fd < 0 {
		return syscall.EBADF
	}
	return fn(p.fd)
}

func (p *openUARTPort) closeFD() {
	p.fdMu.Lock()
	if !p.closed {
		p.closed = true
		if p.fd >= 0 {
			_ = syscall.Close(p.fd)
			p.fd = -1
		}
	}
	p.fdMu.Unlock()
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
	readFD, err := syscall.Dup(fd)
	if err != nil {
		_ = syscall.Close(fd)
		_ = s.sendError(streamID, "dup "+req.Path+": "+err.Error())
		return
	}

	port := &openUARTPort{
		streamID: streamID,
		path:     req.Path,
		fd:       fd,
	}

	s.portsMu.Lock()
	old := s.ports[streamID]
	s.ports[streamID] = port
	s.portsMu.Unlock()
	if old != nil {
		old.closeFD()
	}

	var pins serialPinState
	_ = port.withFD(func(rawFD int) error {
		pins, _ = getUARTModemPins(rawFD)
		return nil
	})
	_ = s.sendFrame(opSerialOpenResp, streamID, encodePinsJSON(pins))

	safeGo(func() {
		defer func() { _ = syscall.Close(readFD) }()
		buf := make([]byte, 4096)
		fastZeroReads := 0
		for !port.isClosed() {
			t0 := time.Now()
			n, rErr := syscall.Read(readFD, buf)
			if n > 0 {
				fastZeroReads = 0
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
				if port.isClosed() {
					break
				}
				// With VMIN=0, VTIME=1 (100ms), idle ports block ~100ms per zero-byte read.
				// Immediate zero-byte returns (<10ms) repeated across backoff intervals indicate USB hangup / peer EOF.
				if time.Since(t0) < 10*time.Millisecond {
					fastZeroReads++
					if fastZeroReads >= 8 {
						break
					}
					time.Sleep(5 * time.Millisecond)
				} else {
					fastZeroReads = 0
				}
			}
		}
		s.portsMu.Lock()
		if cur, exists := s.ports[streamID]; exists && cur == port {
			delete(s.ports, streamID)
		}
		s.portsMu.Unlock()
		port.closeFD()
		_ = s.sendFrame(opSerialClose, streamID, nil)
	})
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

	_ = port.withFD(func(fd int) error {
		written := 0
		for written < len(payload) {
			n, err := syscall.Write(fd, payload[written:])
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
				return err
			}
			if n == 0 {
				return io.ErrShortWrite
			}
		}
		return nil
	})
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
		var pins serialPinState
		err := port.withFD(func(fd int) error {
			if e := setUARTModemPins(fd, req.DTR, req.RTS); e != nil {
				return e
			}
			pins, _ = getUARTModemPins(fd)
			return nil
		})
		if err != nil {
			_ = s.sendError(streamID, err.Error())
			return
		}
		_ = s.sendFrame(opSerialCtrlResp, streamID, encodePinsJSON(pins))

	case "get_pins":
		var pins serialPinState
		err := port.withFD(func(fd int) error {
			var e error
			pins, e = getUARTModemPins(fd)
			return e
		})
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
		if dur > 5*time.Second {
			dur = 5 * time.Second
		}
		var pins serialPinState
		err := port.withFD(func(fd int) error {
			if e := sendUARTBreak(fd, dur); e != nil {
				return e
			}
			pins, _ = getUARTModemPins(fd)
			return nil
		})
		if err != nil {
			_ = s.sendError(streamID, err.Error())
			return
		}
		_ = s.sendFrame(opSerialCtrlResp, streamID, encodePinsJSON(pins))

	case "reconfig":
		if req.Reconfig == nil {
			_ = s.sendError(streamID, "missing reconfig params")
			return
		}
		rc := *req.Reconfig
		if rc.Baud <= 0 {
			rc.Baud = 115200
		}
		if rc.DataBits < 5 || rc.DataBits > 8 {
			rc.DataBits = 8
		}
		var pins serialPinState
		err := port.withFD(func(fd int) error {
			if e := configureOpenUARTFD(fd, rc); e != nil {
				return e
			}
			pins, _ = getUARTModemPins(fd)
			return nil
		})
		if err != nil {
			_ = s.sendError(streamID, err.Error())
			return
		}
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
	selfUnlinked := false
	for _, arg := range os.Args[1:] {
		if arg == "--probe" {
			os.Exit(0)
		}
		if arg == "--self-unlink" {
			if err := os.Remove(os.Args[0]); err == nil {
				selfUnlinked = true
			}
			if d := os.Getenv("MYTERM_SELF_RMDIR"); d != "" {
				_ = syscall.Rmdir(d)
			}
		}
	}
	closeInheritedFDs()

	exePath, _ := os.Readlink("/proc/self/exe")
	if exePath == "" {
		exePath = os.Args[0]
		if selfUnlinked && !strings.Contains(exePath, "(deleted)") {
			exePath += " (deleted)"
		}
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
		out:      os.Stdout,
		writeBuf: make([]byte, 0, 8192),
		ports:    make(map[uint16]*openUARTPort),
	}
	defer srv.closeAllPorts()

	hello := helloInfo{
		Protocol: protocolVersion,
		Version:  agentVersion,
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
		streamID := getBE16(hdr[3:5])
		length := getBE32(hdr[5:9])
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
			id := streamID
			safeGo(func() {
				ports := enumerateSerialPorts()
				_ = srv.sendFrame(opEnumSerialResp, id, encodeSerialPortsJSON(ports))
			})
		case opHostInfoReq:
			id := streamID
			safeGo(func() {
				snap := collectHostTelemetry()
				_ = srv.sendFrame(opHostInfoResp, id, encodeHostTelemetryJSON(snap))
			})
		case opSerialOpenReq:
			id, pl := streamID, payload
			safeGo(func() { srv.handleSerialOpen(id, pl) })
		case opSerialData:
			srv.handleSerialData(streamID, payload)
		case opSerialCtrlReq:
			id, pl := streamID, payload
			safeGo(func() { srv.handleSerialCtrl(id, pl) })
		case opSerialClose:
			srv.handleSerialClose(streamID)
		}
	}
}
