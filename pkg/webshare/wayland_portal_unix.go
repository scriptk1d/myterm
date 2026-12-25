//go:build !windows

/**
 * @file wayland_portal_unix.go
 * @brief Zero-CGO Pure-Go Wayland `xdg-desktop-portal` (`org.freedesktop.portal.ScreenCast`) D-Bus Permission
 *        Negotiator (`CreateSession` -> `SelectSources` -> `Start` -> `OpenPipeWireRemote` via `SCM_RIGHTS`)
 *        and continuous PipeWire MJPEG desktop video stream reader (`pipewiresrc` / `ffmpeg`).
 * @ingroup webshare
 */
package webshare

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// IsWaylandSession reports whether the current Linux/Unix desktop session is running under Wayland.
func IsWaylandSession() bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("XDG_SESSION_TYPE")), "wayland") {
		return true
	}
	return strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""
}

// ============================================================================
// Pure-Go D-Bus Little-Endian Wire Protocol Client (with SCM_RIGHTS Unix FDs)
// ============================================================================

const (
	dbusMsgMethodCall   byte = 1
	dbusMsgMethodReturn byte = 2
	dbusMsgError        byte = 3
	dbusMsgSignal       byte = 4

	dbusHdrPath        byte = 1
	dbusHdrInterface   byte = 2
	dbusHdrMember      byte = 3
	dbusHdrErrorName   byte = 4
	dbusHdrReplySerial byte = 5
	dbusHdrDestination byte = 6
	dbusHdrSender      byte = 7
	dbusHdrSignature   byte = 8
	dbusHdrUnixFDs     byte = 9
)

type dbusVariant struct {
	sig string
	val any
}

type dbusObjectPath string

type dbusMessage struct {
	msgType     byte
	serial      uint32
	replySerial uint32
	path        string
	iface       string
	member      string
	errName     string
	signature   string
	body        []byte
	fds         []int
}

type dbusEncoder struct {
	buf []byte
}

func (e *dbusEncoder) align(n int) {
	if n <= 1 {
		return
	}
	rem := len(e.buf) % n
	if rem != 0 {
		pad := n - rem
		for i := 0; i < pad; i++ {
			e.buf = append(e.buf, 0)
		}
	}
}

func (e *dbusEncoder) writeByte(b byte) {
	e.buf = append(e.buf, b)
}

func (e *dbusEncoder) writeUint32(v uint32) {
	e.align(4)
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	e.buf = append(e.buf, tmp[:]...)
}

func (e *dbusEncoder) writeBool(v bool) {
	if v {
		e.writeUint32(1)
	} else {
		e.writeUint32(0)
	}
}

func (e *dbusEncoder) writeString(s string) {
	e.writeUint32(uint32(len(s)))
	e.buf = append(e.buf, s...)
	e.buf = append(e.buf, 0)
}

func (e *dbusEncoder) writeSignature(sig string) {
	e.writeByte(byte(len(sig)))
	e.buf = append(e.buf, sig...)
	e.buf = append(e.buf, 0)
}

func (e *dbusEncoder) writeVariant(v dbusVariant) {
	e.writeSignature(v.sig)
	switch v.sig {
	case "s":
		s, _ := v.val.(string)
		e.writeString(s)
	case "o":
		switch sv := v.val.(type) {
		case dbusObjectPath:
			e.writeString(string(sv))
		case string:
			e.writeString(sv)
		}
	case "g":
		s, _ := v.val.(string)
		e.writeSignature(s)
	case "u":
		u, _ := v.val.(uint32)
		e.writeUint32(u)
	case "b":
		b, _ := v.val.(bool)
		e.writeBool(b)
	}
}

func (e *dbusEncoder) writeVarDict(dict map[string]dbusVariant) {
	e.align(4)
	lenPos := len(e.buf)
	e.buf = append(e.buf, 0, 0, 0, 0)
	// Array of `{sv}` dict entries: element alignment is 8 even if empty!
	e.align(8)
	start := len(e.buf)
	for k, v := range dict {
		e.align(8)
		e.writeString(k)
		e.writeVariant(v)
	}
	arrLen := uint32(len(e.buf) - start)
	binary.LittleEndian.PutUint32(e.buf[lenPos:lenPos+4], arrLen)
}

type dbusDecoder struct {
	data   []byte
	pos    int
	bigEnd bool
}

func (d *dbusDecoder) u32(b []byte) uint32 {
	if d.bigEnd {
		return binary.BigEndian.Uint32(b)
	}
	return binary.LittleEndian.Uint32(b)
}

func (d *dbusDecoder) i32(b []byte) int32 {
	return int32(d.u32(b))
}

func (d *dbusDecoder) align(n int) error {
	if n <= 1 {
		return nil
	}
	rem := d.pos % n
	if rem != 0 {
		d.pos += n - rem
	}
	if d.pos > len(d.data) {
		return io.ErrUnexpectedEOF
	}
	return nil
}

func (d *dbusDecoder) readByte() (byte, error) {
	if d.pos >= len(d.data) {
		return 0, io.ErrUnexpectedEOF
	}
	b := d.data[d.pos]
	d.pos++
	return b, nil
}

func (d *dbusDecoder) readUint32() (uint32, error) {
	if err := d.align(4); err != nil {
		return 0, err
	}
	if d.pos+4 > len(d.data) {
		return 0, io.ErrUnexpectedEOF
	}
	v := d.u32(d.data[d.pos : d.pos+4])
	d.pos += 4
	return v, nil
}

func (d *dbusDecoder) readInt32() (int32, error) {
	u, err := d.readUint32()
	return int32(u), err
}

func (d *dbusDecoder) readString() (string, error) {
	n, err := d.readUint32()
	if err != nil {
		return "", err
	}
	if int(n) < 0 || d.pos+int(n)+1 > len(d.data) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(d.data[d.pos : d.pos+int(n)])
	d.pos += int(n) + 1
	return s, nil
}

func (d *dbusDecoder) readSignature() (string, error) {
	n, err := d.readByte()
	if err != nil {
		return "", err
	}
	if d.pos+int(n)+1 > len(d.data) {
		return "", io.ErrUnexpectedEOF
	}
	s := string(d.data[d.pos : d.pos+int(n)])
	d.pos += int(n) + 1
	return s, nil
}

func dbusTypeAlign(sig string) int {
	if sig == "" {
		return 1
	}
	switch sig[0] {
	case 'y', 'g', 'v':
		return 1
	case 'n', 'q':
		return 2
	case 'b', 'i', 'u', 's', 'o', 'h', 'a':
		return 4
	case 'x', 't', 'd', '(', '{':
		return 8
	default:
		return 1
	}
}

func splitSingleDBusType(sig string) (first, rest string) {
	if sig == "" {
		return "", ""
	}
	switch sig[0] {
	case 'a':
		elem, rem := splitSingleDBusType(sig[1:])
		return "a" + elem, rem
	case '(':
		depth := 0
		for i := 0; i < len(sig); i++ {
			if sig[i] == '(' {
				depth++
			} else if sig[i] == ')' {
				depth--
				if depth == 0 {
					return sig[:i+1], sig[i+1:]
				}
			}
		}
		return sig, ""
	case '{':
		depth := 0
		for i := 0; i < len(sig); i++ {
			if sig[i] == '{' {
				depth++
			} else if sig[i] == '}' {
				depth--
				if depth == 0 {
					return sig[:i+1], sig[i+1:]
				}
			}
		}
		return sig, ""
	default:
		return sig[:1], sig[1:]
	}
}

type portalStreamDesc struct {
	NodeID uint32
	PosX   int
	PosY   int
	HasPos bool
	Width  int
	Height int
}

func (d *dbusDecoder) readValue(sig string) (any, error) {
	switch {
	case sig == "y":
		return d.readByte()
	case sig == "b":
		u, err := d.readUint32()
		return u != 0, err
	case sig == "u", sig == "h":
		return d.readUint32()
	case sig == "i":
		return d.readInt32()
	case sig == "n", sig == "q":
		if err := d.align(2); err != nil {
			return nil, err
		}
		if d.pos+2 > len(d.data) {
			return nil, io.ErrUnexpectedEOF
		}
		d.pos += 2
		return uint16(0), nil
	case sig == "x", sig == "t", sig == "d":
		if err := d.align(8); err != nil {
			return nil, err
		}
		if d.pos+8 > len(d.data) {
			return nil, io.ErrUnexpectedEOF
		}
		d.pos += 8
		return uint64(0), nil
	case sig == "s", sig == "o":
		return d.readString()
	case sig == "g":
		return d.readSignature()
	case sig == "v":
		vsig, err := d.readSignature()
		if err != nil {
			return nil, err
		}
		return d.readValue(vsig)
	case sig == "(ii)":
		if err := d.align(8); err != nil {
			return nil, err
		}
		w, err := d.readInt32()
		if err != nil {
			return nil, err
		}
		h, err := d.readInt32()
		if err != nil {
			return nil, err
		}
		return [2]int{int(w), int(h)}, nil
	case sig == "a{sv}":
		arrBytes, err := d.readUint32()
		if err != nil {
			return nil, err
		}
		if err := d.align(8); err != nil {
			return nil, err
		}
		end := d.pos + int(arrBytes)
		if end > len(d.data) {
			return nil, io.ErrUnexpectedEOF
		}
		out := make(map[string]any)
		for d.pos < end {
			if err := d.align(8); err != nil {
				return nil, err
			}
			k, err := d.readString()
			if err != nil {
				return nil, err
			}
			val, err := d.readValue("v")
			if err != nil {
				return nil, err
			}
			out[k] = val
		}
		d.pos = end
		return out, nil
	case sig == "a(ua{sv})":
		arrBytes, err := d.readUint32()
		if err != nil {
			return nil, err
		}
		if err := d.align(8); err != nil {
			return nil, err
		}
		end := d.pos + int(arrBytes)
		if end > len(d.data) {
			return nil, io.ErrUnexpectedEOF
		}
		var streams []portalStreamDesc
		for d.pos < end {
			if err := d.align(8); err != nil {
				return nil, err
			}
			nodeID, err := d.readUint32()
			if err != nil {
				return nil, err
			}
			propsRaw, err := d.readValue("a{sv}")
			if err != nil {
				return nil, err
			}
			desc := portalStreamDesc{NodeID: nodeID}
			if props, ok := propsRaw.(map[string]any); ok {
				if sz, ok := props["size"].([2]int); ok {
					desc.Width = sz[0]
					desc.Height = sz[1]
				}
				if pos, ok := props["position"].([2]int); ok {
					desc.PosX = pos[0]
					desc.PosY = pos[1]
					desc.HasPos = true
				}
			}
			streams = append(streams, desc)
		}
		d.pos = end
		return streams, nil
	case strings.HasPrefix(sig, "a"):
		elemSig := sig[1:]
		arrBytes, err := d.readUint32()
		if err != nil {
			return nil, err
		}
		if err := d.align(dbusTypeAlign(elemSig)); err != nil {
			return nil, err
		}
		end := d.pos + int(arrBytes)
		if end > len(d.data) {
			return nil, io.ErrUnexpectedEOF
		}
		d.pos = end
		return nil, nil
	case strings.HasPrefix(sig, "(") && strings.HasSuffix(sig, ")"):
		if err := d.align(8); err != nil {
			return nil, err
		}
		inner := sig[1 : len(sig)-1]
		for inner != "" {
			var fieldSig string
			fieldSig, inner = splitSingleDBusType(inner)
			if _, err := d.readValue(fieldSig); err != nil {
				return nil, err
			}
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("unsupported dbus signature %q", sig)
	}
}

type portalDBusConn struct {
	conn       *net.UnixConn
	nextSerial atomic.Uint32
	uniqueName string

	readBuf []byte
	fdQueue []int
}

func resolveSessionDBusAddress() (network, addr string, err error) {
	raw := strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS"))
	if raw != "" {
		// Multiple addresses may be separated by ';'
		for _, entry := range strings.Split(raw, ";") {
			entry = strings.TrimSpace(entry)
			if !strings.HasPrefix(entry, "unix:") {
				continue
			}
			kvPart := strings.TrimPrefix(entry, "unix:")
			for _, kv := range strings.Split(kvPart, ",") {
				k, v, ok := strings.Cut(kv, "=")
				if !ok {
					continue
				}
				v, _ = url.PathUnescape(v)
				switch strings.TrimSpace(k) {
				case "path":
					if v != "" {
						return "unix", v, nil
					}
				case "abstract":
					if v != "" {
						return "unix", "@" + v, nil
					}
				}
			}
		}
	}
	fallback := fmt.Sprintf("/run/user/%d/bus", os.Getuid())
	if _, sErr := os.Stat(fallback); sErr == nil {
		return "unix", fallback, nil
	}
	return "", "", fmt.Errorf("DBUS_SESSION_BUS_ADDRESS not set and %s unavailable", fallback)
}

func dialPortalDBus(ctx context.Context) (*portalDBusConn, error) {
	netw, addr, err := resolveSessionDBusAddress()
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	nc, err := d.DialContext(ctx, netw, addr)
	if err != nil {
		return nil, err
	}
	uc, ok := nc.(*net.UnixConn)
	if !ok {
		_ = nc.Close()
		return nil, fmt.Errorf("expected UnixConn for D-Bus address %s", addr)
	}

	c := &portalDBusConn{conn: uc}
	if dl, ok := ctx.Deadline(); ok {
		_ = uc.SetDeadline(dl)
	} else {
		_ = uc.SetDeadline(time.Now().Add(5 * time.Second))
	}

	uidHex := hex.EncodeToString([]byte(strconv.Itoa(os.Getuid())))
	if _, err := uc.Write([]byte("\x00AUTH EXTERNAL " + uidHex + "\r\n")); err != nil {
		_ = uc.Close()
		return nil, err
	}
	line, err := c.readSASLLine()
	if err != nil || !strings.HasPrefix(line, "OK ") {
		_ = uc.Close()
		return nil, fmt.Errorf("dbus AUTH EXTERNAL rejected: %q (%v)", line, err)
	}
	if _, err := uc.Write([]byte("NEGOTIATE_UNIX_FD\r\n")); err != nil {
		_ = uc.Close()
		return nil, err
	}
	fdLine, err := c.readSASLLine()
	if err != nil || !strings.HasPrefix(fdLine, "AGREE_UNIX_FD") {
		_ = uc.Close()
		return nil, fmt.Errorf("dbus NEGOTIATE_UNIX_FD rejected: %q (%v)", fdLine, err)
	}
	if _, err := uc.Write([]byte("BEGIN\r\n")); err != nil {
		_ = uc.Close()
		return nil, err
	}

	// org.freedesktop.DBus.Hello()
	helloSerial, err := c.sendCall("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", nil)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}
	reply, err := c.waitReply(ctx, helloSerial)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}
	dec := &dbusDecoder{data: reply.body}
	uname, err := dec.readString()
	if err != nil || uname == "" {
		_ = uc.Close()
		return nil, fmt.Errorf("dbus Hello parse failed: %v", err)
	}
	c.uniqueName = uname

	// Subscribe to org.freedesktop.portal.Request.Response signals
	var matchEnc dbusEncoder
	matchEnc.writeString("type='signal',interface='org.freedesktop.portal.Request',member='Response'")
	addSerial, err := c.sendCall("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s", matchEnc.buf)
	if err != nil {
		_ = uc.Close()
		return nil, err
	}
	if _, err := c.waitReply(ctx, addSerial); err != nil {
		_ = uc.Close()
		return nil, err
	}
	_ = uc.SetDeadline(time.Time{})
	return c, nil
}

func (c *portalDBusConn) Close() {
	if c == nil {
		return
	}
	for _, fd := range c.fdQueue {
		_ = syscall.Close(fd)
	}
	c.fdQueue = nil
	if c.conn != nil {
		_ = c.conn.Close()
	}
}

func (c *portalDBusConn) senderToken() string {
	s := strings.TrimPrefix(c.uniqueName, ":")
	return strings.ReplaceAll(s, ".", "_")
}

func (c *portalDBusConn) readSASLLine() (string, error) {
	for {
		if idx := bytes.Index(c.readBuf, []byte("\r\n")); idx >= 0 {
			line := string(c.readBuf[:idx])
			c.readBuf = c.readBuf[idx+2:]
			return line, nil
		}
		if err := c.fillChunk(); err != nil {
			return "", err
		}
	}
}

func (c *portalDBusConn) fillChunk() error {
	var buf [8192]byte
	var oob [256]byte
	n, oobn, _, _, err := c.conn.ReadMsgUnix(buf[:], oob[:])
	if oobn > 0 {
		if scms, pErr := syscall.ParseSocketControlMessage(oob[:oobn]); pErr == nil {
			for _, scm := range scms {
				if fds, fErr := syscall.ParseUnixRights(&scm); fErr == nil {
					c.fdQueue = append(c.fdQueue, fds...)
				}
			}
		}
	}
	if n > 0 {
		c.readBuf = append(c.readBuf, buf[:n]...)
		return nil
	}
	if err != nil {
		return err
	}
	return io.EOF
}

func (c *portalDBusConn) ensureBytes(need int) error {
	for len(c.readBuf) < need {
		if err := c.fillChunk(); err != nil {
			return err
		}
	}
	return nil
}

func (c *portalDBusConn) sendCall(dest, objPath, iface, member, sig string, body []byte) (uint32, error) {
	serial := c.nextSerial.Add(1)

	var msg dbusEncoder
	msg.writeByte('l')
	msg.writeByte(dbusMsgMethodCall)
	msg.writeByte(0)
	msg.writeByte(1)
	msg.writeUint32(uint32(len(body)))
	msg.writeUint32(serial)

	lenPos := len(msg.buf)
	msg.buf = append(msg.buf, 0, 0, 0, 0)
	hdrStart := len(msg.buf)

	writeHdrField := func(code byte, v dbusVariant) {
		msg.align(8)
		msg.writeByte(code)
		msg.writeVariant(v)
	}
	if objPath != "" {
		writeHdrField(dbusHdrPath, dbusVariant{sig: "o", val: objPath})
	}
	if iface != "" {
		writeHdrField(dbusHdrInterface, dbusVariant{sig: "s", val: iface})
	}
	if member != "" {
		writeHdrField(dbusHdrMember, dbusVariant{sig: "s", val: member})
	}
	if dest != "" {
		writeHdrField(dbusHdrDestination, dbusVariant{sig: "s", val: dest})
	}
	if sig != "" {
		writeHdrField(dbusHdrSignature, dbusVariant{sig: "g", val: sig})
	}

	hdrLen := uint32(len(msg.buf) - hdrStart)
	binary.LittleEndian.PutUint32(msg.buf[lenPos:lenPos+4], hdrLen)
	msg.align(8)
	msg.buf = append(msg.buf, body...)

	_, err := c.conn.Write(msg.buf)
	return serial, err
}

func (c *portalDBusConn) readMessage(ctx context.Context) (*dbusMessage, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.conn.SetReadDeadline(dl)
	} else {
		_ = c.conn.SetReadDeadline(time.Time{})
	}
	if err := c.ensureBytes(16); err != nil {
		return nil, err
	}
	bigEnd := c.readBuf[0] == 'B'
	u32 := func(b []byte) uint32 {
		if bigEnd {
			return binary.BigEndian.Uint32(b)
		}
		return binary.LittleEndian.Uint32(b)
	}
	mType := c.readBuf[1]
	bodyLen := int(u32(c.readBuf[4:8]))
	serial := u32(c.readBuf[8:12])
	hdrArrLen := int(u32(c.readBuf[12:16]))
	hdrTotal := 16 + hdrArrLen
	if rem := hdrTotal % 8; rem != 0 {
		hdrTotal += 8 - rem
	}
	totalLen := hdrTotal + bodyLen
	if totalLen < 16 || totalLen > 16*1024*1024 {
		return nil, fmt.Errorf("invalid dbus message size %d", totalLen)
	}
	if err := c.ensureBytes(totalLen); err != nil {
		return nil, err
	}
	frame := append([]byte(nil), c.readBuf[:totalLen]...)
	c.readBuf = c.readBuf[totalLen:]

	msg := &dbusMessage{
		msgType: mType,
		serial:  serial,
		body:    frame[hdrTotal:totalLen],
	}

	// Decode header fields array in frame[16 : 16+hdrArrLen]
	dec := &dbusDecoder{data: frame[:16+hdrArrLen], pos: 16, bigEnd: bigEnd}
	var unixFDCount uint32
	for dec.pos < 16+hdrArrLen {
		if err := dec.align(8); err != nil {
			break
		}
		if dec.pos >= 16+hdrArrLen {
			break
		}
		code, err := dec.readByte()
		if err != nil {
			break
		}
		val, err := dec.readValue("v")
		if err != nil {
			break
		}
		switch code {
		case dbusHdrPath:
			msg.path, _ = val.(string)
		case dbusHdrInterface:
			msg.iface, _ = val.(string)
		case dbusHdrMember:
			msg.member, _ = val.(string)
		case dbusHdrErrorName:
			msg.errName, _ = val.(string)
		case dbusHdrReplySerial:
			msg.replySerial, _ = val.(uint32)
		case dbusHdrSignature:
			msg.signature, _ = val.(string)
		case dbusHdrUnixFDs:
			unixFDCount, _ = val.(uint32)
		}
	}
	if unixFDCount > 0 && len(c.fdQueue) >= int(unixFDCount) {
		msg.fds = append([]int(nil), c.fdQueue[:unixFDCount]...)
		c.fdQueue = c.fdQueue[unixFDCount:]
	}
	return msg, nil
}

func (c *portalDBusConn) waitReply(ctx context.Context, callSerial uint32) (*dbusMessage, error) {
	for {
		msg, err := c.readMessage(ctx)
		if err != nil {
			return nil, err
		}
		if msg.replySerial == callSerial {
			if msg.msgType == dbusMsgError {
				dec := &dbusDecoder{data: msg.body}
				detail, _ := dec.readString()
				for _, fd := range msg.fds {
					_ = syscall.Close(fd)
				}
				return nil, fmt.Errorf("dbus %s: %s", msg.errName, detail)
			}
			if msg.msgType == dbusMsgMethodReturn {
				return msg, nil
			}
		}
		for _, fd := range msg.fds {
			_ = syscall.Close(fd)
		}
	}
}

func (c *portalDBusConn) callPortalRequest(ctx context.Context, member, sig string, body []byte, predictedReqPath string) (uint32, map[string]any, error) {
	serial, err := c.sendCall(
		"org.freedesktop.portal.Desktop",
		"/org/freedesktop/portal/desktop",
		"org.freedesktop.portal.ScreenCast",
		member,
		sig,
		body,
	)
	if err != nil {
		return 2, nil, err
	}
	actualReqPath := predictedReqPath
	var gotReturn bool

	for {
		msg, err := c.readMessage(ctx)
		if err != nil {
			return 2, nil, err
		}
		for _, fd := range msg.fds {
			_ = syscall.Close(fd)
		}
		if !gotReturn && msg.replySerial == serial {
			if msg.msgType == dbusMsgError {
				dec := &dbusDecoder{data: msg.body}
				detail, _ := dec.readString()
				return 2, nil, fmt.Errorf("portal %s error (%s): %s", member, msg.errName, detail)
			}
			if msg.msgType == dbusMsgMethodReturn {
				gotReturn = true
				dec := &dbusDecoder{data: msg.body}
				if rp, pErr := dec.readString(); pErr == nil && rp != "" {
					actualReqPath = rp
				}
				continue
			}
		}
		if msg.msgType == dbusMsgSignal &&
			msg.iface == "org.freedesktop.portal.Request" &&
			msg.member == "Response" &&
			(msg.path == actualReqPath || msg.path == predictedReqPath) {
			dec := &dbusDecoder{data: msg.body}
			respCode, err := dec.readUint32()
			if err != nil {
				return 2, nil, err
			}
			resultsRaw, err := dec.readValue("a{sv}")
			if err != nil {
				return respCode, nil, err
			}
			results, _ := resultsRaw.(map[string]any)
			return respCode, results, nil
		}
	}
}

// ============================================================================
// Wayland Portal ScreenCast + PipeWire Continuous MJPEG Stream Manager
// ============================================================================

type waylandPortalCapturer struct {
	mu           sync.Mutex
	dbusConn     *portalDBusConn
	sessionPath  string
	restoreToken string
	pwFD         int
	nodeID       uint32
	pipelineName string
	authorized   atomic.Bool

	nativeStop func()
	proc       *exec.Cmd
	procCancel context.CancelFunc

	frameMu      sync.RWMutex
	streamPosX   int
	streamPosY   int
	streamHasPos bool
	streamWidth  int
	streamHeight int
	latestJPG    []byte
	latestW      int
	latestH      int
	frameSeq     uint64
}

func (w *waylandPortalCapturer) IsAuthorized() bool {
	return w.authorized.Load()
}

func (w *waylandPortalCapturer) ResetSelection() {
	w.mu.Lock()
	w.restoreToken = ""
	w.closeLocked()
	w.mu.Unlock()
}

func (w *waylandPortalCapturer) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closeLocked()
}

func (w *waylandPortalCapturer) closeLocked() {
	if w.nativeStop != nil {
		stop := w.nativeStop
		w.nativeStop = nil
		stop()
	}
	if w.procCancel != nil {
		w.procCancel()
		w.procCancel = nil
	}
	if w.proc != nil && w.proc.Process != nil {
		_ = w.proc.Process.Kill()
		_ = w.proc.Wait()
	}
	w.proc = nil

	if w.pwFD > 0 {
		_ = syscall.Close(w.pwFD)
		w.pwFD = 0
	}
	if w.dbusConn != nil {
		if w.sessionPath != "" {
			_, _ = w.dbusConn.sendCall(
				"org.freedesktop.portal.Desktop",
				w.sessionPath,
				"org.freedesktop.portal.Session",
				"Close",
				"",
				nil,
			)
		}
		w.dbusConn.Close()
		w.dbusConn = nil
	}
	w.authorized.Store(false)
	w.sessionPath = ""
	w.nodeID = 0
	w.pipelineName = ""

	w.frameMu.Lock()
	w.streamPosX = 0
	w.streamPosY = 0
	w.streamHasPos = false
	w.streamWidth = 0
	w.streamHeight = 0
	w.latestJPG = nil
	w.latestW = 0
	w.latestH = 0
	w.frameMu.Unlock()
}

// AuthorizeAndStart negotiates Wayland ScreenCast permission via `xdg-desktop-portal` (triggering the OS screen picker
// dialog if not already authorized) and starts the continuous background PipeWire -> MJPEG stream.
func (w *waylandPortalCapturer) AuthorizeAndStart(ctx context.Context, jpegQuality int) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.dbusConn != nil && w.nodeID != 0 && (w.nativeStop != nil || w.proc != nil) {
		return nil
	}
	w.closeLocked()
	if jpegQuality < 35 || jpegQuality > 95 {
		jpegQuality = 78
	}

	initCtx, initCancel := context.WithTimeout(ctx, 8*time.Second)
	dbc, err := dialPortalDBus(initCtx)
	initCancel()
	if err != nil {
		return fmt.Errorf("无法连接 Wayland D-Bus 会话总线: %w", err)
	}

	stamp := strconv.FormatInt(time.Now().UnixNano()%1_000_000, 10)
	sender := dbc.senderToken()

	// 1. CreateSession
	csTok := "myterm_cs_" + stamp
	sessTok := "myterm_sess_" + stamp
	var csBody dbusEncoder
	csBody.writeVarDict(map[string]dbusVariant{
		"handle_token":         {sig: "s", val: csTok},
		"session_handle_token": {sig: "s", val: sessTok},
	})
	csCtx, csCancel := context.WithTimeout(ctx, 10*time.Second)
	code, csRes, err := dbc.callPortalRequest(
		csCtx,
		"CreateSession",
		"a{sv}",
		csBody.buf,
		"/org/freedesktop/portal/desktop/request/"+sender+"/"+csTok,
	)
	csCancel()
	if err != nil || code != 0 {
		dbc.Close()
		return fmt.Errorf("Wayland ScreenCast CreateSession 失败 (code=%d): %v", code, err)
	}
	sessHandle, _ := csRes["session_handle"].(string)
	if sessHandle == "" {
		sessHandle = "/org/freedesktop/portal/desktop/session/" + sender + "/" + sessTok
	}

	// 2. SelectSources (types=1|2 Monitor+Window, cursor_mode=2 Embedded Cursor, persist_mode=2)
	ssTok := "myterm_ss_" + stamp
	ssOpts := map[string]dbusVariant{
		"handle_token": {sig: "s", val: ssTok},
		"types":        {sig: "u", val: uint32(1 | 2)},
		"multiple":     {sig: "b", val: false},
		"cursor_mode":  {sig: "u", val: uint32(2)},
		"persist_mode": {sig: "u", val: uint32(2)},
	}
	if w.restoreToken != "" {
		ssOpts["restore_token"] = dbusVariant{sig: "s", val: w.restoreToken}
	}
	var ssBody dbusEncoder
	ssBody.writeString(sessHandle)
	ssBody.writeVarDict(ssOpts)

	ssCtx, ssCancel := context.WithTimeout(ctx, 10*time.Second)
	code, _, err = dbc.callPortalRequest(
		ssCtx,
		"SelectSources",
		"oa{sv}",
		ssBody.buf,
		"/org/freedesktop/portal/desktop/request/"+sender+"/"+ssTok,
	)
	ssCancel()
	if err != nil || code != 0 {
		// Retry without persist_mode / cursor_mode=2 for older xdg-desktop-portal versions
		var ssFallback dbusEncoder
		ssFallback.writeString(sessHandle)
		ssFallback.writeVarDict(map[string]dbusVariant{
			"handle_token": {sig: "s", val: ssTok + "_fb"},
			"types":        {sig: "u", val: uint32(1 | 2)},
			"multiple":     {sig: "b", val: false},
		})
		ssCtx2, ssCancel2 := context.WithTimeout(ctx, 10*time.Second)
		code, _, err = dbc.callPortalRequest(
			ssCtx2,
			"SelectSources",
			"oa{sv}",
			ssFallback.buf,
			"/org/freedesktop/portal/desktop/request/"+sender+"/"+ssTok+"_fb",
		)
		ssCancel2()
		if err != nil || code != 0 {
			dbc.Close()
			return fmt.Errorf("Wayland ScreenCast SelectSources 失败 (code=%d): %v", code, err)
		}
	}

	// 3. Start -> Triggers native Wayland OS Screen Recording Permission & Monitor Selection Dialog!
	stTok := "myterm_st_" + stamp
	var stBody dbusEncoder
	stBody.writeString(sessHandle)
	stBody.writeString("") // parent_window
	stBody.writeVarDict(map[string]dbusVariant{
		"handle_token": {sig: "s", val: stTok},
	})
	// Allow up to 90s for user to choose screen/window and click "Share" in the system dialog
	stCtx, stCancel := context.WithTimeout(ctx, 90*time.Second)
	code, stRes, err := dbc.callPortalRequest(
		stCtx,
		"Start",
		"osa{sv}",
		stBody.buf,
		"/org/freedesktop/portal/desktop/request/"+sender+"/"+stTok,
	)
	stCancel()
	if err != nil {
		dbc.Close()
		return fmt.Errorf("Wayland 系统录屏授权请求失败: %w", err)
	}
	if code == 1 {
		dbc.Close()
		return fmt.Errorf("已在系统弹窗中取消 Wayland 屏幕共享授权")
	}
	if code != 0 {
		dbc.Close()
		return fmt.Errorf("Wayland 系统拒绝了屏幕共享请求 (code=%d)", code)
	}

	if tok, ok := stRes["restore_token"].(string); ok && tok != "" {
		w.restoreToken = tok
	}
	streams, _ := stRes["streams"].([]portalStreamDesc)
	if len(streams) == 0 || streams[0].NodeID == 0 {
		dbc.Close()
		return fmt.Errorf("Wayland Portal 未返回有效的 PipeWire 视频流节点")
	}
	chosen := streams[0]

	// 4. OpenPipeWireRemote -> Receives authorized PipeWire Unix socket FD via SCM_RIGHTS
	var pwBody dbusEncoder
	pwBody.writeString(sessHandle)
	pwBody.writeVarDict(nil)

	pwCtx, pwCancel := context.WithTimeout(ctx, 10*time.Second)
	pwSerial, err := dbc.sendCall(
		"org.freedesktop.portal.Desktop",
		"/org/freedesktop/portal/desktop",
		"org.freedesktop.portal.ScreenCast",
		"OpenPipeWireRemote",
		"oa{sv}",
		pwBody.buf,
	)
	if err != nil {
		pwCancel()
		dbc.Close()
		return err
	}
	pwReply, err := dbc.waitReply(pwCtx, pwSerial)
	pwCancel()
	if err != nil || len(pwReply.fds) == 0 {
		dbc.Close()
		return fmt.Errorf("Wayland OpenPipeWireRemote 未返回 PipeWire 句柄: %v", err)
	}
	pwFD := pwReply.fds[0]
	for _, extraFD := range pwReply.fds[1:] {
		_ = syscall.Close(extraFD)
	}

	w.dbusConn = dbc
	w.sessionPath = sessHandle
	w.pwFD = pwFD
	w.nodeID = chosen.NodeID
	w.frameMu.Lock()
	w.streamPosX = chosen.PosX
	w.streamPosY = chosen.PosY
	w.streamHasPos = chosen.HasPos
	w.streamWidth = chosen.Width
	w.streamHeight = chosen.Height
	w.frameMu.Unlock()

	// 5. Launch continuous PipeWire -> MJPEG video stream reader BEFORE starting background D-Bus drain
	//    so fallback engines can request a fresh `OpenPipeWireRemote` socket FD if an earlier tier closed its remote.
	if err := w.startPipeWirePipelineLocked(jpegQuality); err != nil {
		w.closeLocked()
		return err
	}
	w.authorized.Store(true)

	// Keep D-Bus socket drained in background so xdg-desktop-portal keeps the PipeWire stream alive!
	go func(conn *portalDBusConn) {
		var tmp [2048]byte
		for {
			_ = conn.conn.SetReadDeadline(time.Time{})
			if _, rErr := conn.conn.Read(tmp[:]); rErr != nil {
				return
			}
		}
	}(dbc)
	return nil
}

type pipewireCmdCandidate struct {
	name   string
	bin    string
	args   []string
	useFD3 bool
}

const pyGstPipewireMJPEGWorker = `
import sys, gi
gi.require_version('Gst', '1.0')
from gi.repository import Gst, GLib

fd_num, node_id, qual = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
Gst.init(None)
pipe_str = f"pipewiresrc fd={fd_num} path={node_id} do-timestamp=true ! videoconvert ! jpegenc quality={qual} ! appsink name=sink emit-signals=true max-buffers=2 drop=true"
pipeline = Gst.parse_launch(pipe_str)
sink = pipeline.get_by_name("sink")
out = sys.stdout.buffer
loop = GLib.MainLoop()

def on_sample(s):
    sample = s.emit("pull-sample")
    if sample:
        buf = sample.get_buffer()
        ok, mapinfo = buf.map(Gst.MapFlags.READ)
        if ok:
            out.write(mapinfo.data)
            out.flush()
            buf.unmap(mapinfo)
    return Gst.FlowReturn.OK

sink.connect("new-sample", on_sample)
bus = pipeline.get_bus()
bus.add_signal_watch()
bus.connect("message::error", lambda *_: loop.quit())
bus.connect("message::eos", lambda *_: loop.quit())
pipeline.set_state(Gst.State.PLAYING)
try:
    loop.run()
finally:
    pipeline.set_state(Gst.State.NULL)
`

func (w *waylandPortalCapturer) buildPipeWireCandidates(quality int) []pipewireCmdCandidate {
	nodeStr := strconv.FormatUint(uint64(w.nodeID), 10)
	qualStr := strconv.Itoa(quality)
	var cands []pipewireCmdCandidate

	if gstPath, err := exec.LookPath("gst-launch-1.0"); err == nil {
		cands = append(cands,
			pipewireCmdCandidate{
				name: "GStreamer pipewiresrc (fd)",
				bin:  gstPath,
				args: []string{
					"-q",
					"pipewiresrc", "fd=3", "path=" + nodeStr, "do-timestamp=true",
					"!", "videoconvert",
					"!", "videorate", "drop-only=true", "max-rate=15",
					"!", "jpegenc", "quality=" + qualStr,
					"!", "fdsink", "fd=1",
				},
				useFD3: true,
			},
			pipewireCmdCandidate{
				name: "GStreamer pipewiresrc",
				bin:  gstPath,
				args: []string{
					"-q",
					"pipewiresrc", "fd=3", "path=" + nodeStr,
					"!", "videoconvert",
					"!", "jpegenc", "quality=" + qualStr,
					"!", "fdsink", "fd=1",
				},
				useFD3: true,
			},
		)
	}
	if pyPath, err := exec.LookPath("python3"); err == nil && pythonHasGstPipeWire(pyPath) {
		cands = append(cands, pipewireCmdCandidate{
			name:   "PyGObject GStreamer pipewiresrc",
			bin:    pyPath,
			args:   []string{"-u", "-c", pyGstPipewireMJPEGWorker, "3", nodeStr, qualStr},
			useFD3: true,
		})
	}
	if ffPath, err := exec.LookPath("ffmpeg"); err == nil && ffmpegHasPipeWireDemuxer(ffPath) {
		cands = append(cands,
			pipewireCmdCandidate{
				name:   "FFmpeg pipewire (fd)",
				bin:    ffPath,
				args:   []string{"-nostdin", "-loglevel", "error", "-f", "pipewire", "-fd", "3", "-i", nodeStr, "-r", "15", "-f", "image2pipe", "-vcodec", "mjpeg", "-q:v", "5", "-"},
				useFD3: true,
			},
			pipewireCmdCandidate{
				name:   "FFmpeg pipewire",
				bin:    ffPath,
				args:   []string{"-nostdin", "-loglevel", "error", "-f", "pipewire", "-i", nodeStr, "-r", "15", "-f", "image2pipe", "-vcodec", "mjpeg", "-q:v", "5", "-"},
				useFD3: false,
			},
		)
	}
	return cands
}

func pythonHasGstPipeWire(pyPath string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	err := exec.CommandContext(ctx, pyPath, "-c", "import gi; gi.require_version('Gst','1.0'); from gi.repository import Gst; Gst.init(None); assert Gst.ElementFactory.find('pipewiresrc') is not None").Run()
	return err == nil
}

// ParseFFmpegHasPipeWireInputDemuxer checks `ffmpeg -devices` / `-demuxers` output and returns true ONLY when
// `pipewire` has the leading `D` (Demuxing/Input supported) capability flag — NEVER matching `E  pipewire`
// (FFmpeg 7.x's audio-only output device muxer, which fails with `Unknown input format: 'pipewire'`).
func ParseFFmpegHasPipeWireInputDemuxer(output []byte) bool {
	for _, rawLine := range bytes.Split(output, []byte{'\n'}) {
		line := strings.TrimRight(string(rawLine), "\r\t ")
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" || strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "Devices:") || strings.HasPrefix(trimmed, "Demuxers:") || strings.HasPrefix(trimmed, "File formats:") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		flags, nameField := fields[0], fields[1]
		if !strings.Contains(flags, "D") {
			continue
		}
		for _, name := range strings.Split(nameField, ",") {
			if strings.TrimSpace(name) == "pipewire" {
				return true
			}
		}
	}
	return false
}

func ffmpegHasPipeWireDemuxer(ffPath string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	if out, err := exec.CommandContext(ctx, ffPath, "-hide_banner", "-demuxers").CombinedOutput(); err == nil && ParseFFmpegHasPipeWireInputDemuxer(out) {
		return true
	}
	if out2, err2 := exec.CommandContext(ctx, ffPath, "-hide_banner", "-devices").CombinedOutput(); err2 == nil && ParseFFmpegHasPipeWireInputDemuxer(out2) {
		return true
	}
	return false
}

func (w *waylandPortalCapturer) refreshPipeWireFDLocked() {
	if w.dbusConn == nil || w.sessionPath == "" {
		return
	}
	var pwBody dbusEncoder
	pwBody.writeString(w.sessionPath)
	pwBody.writeVarDict(nil)

	pwCtx, pwCancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer pwCancel()
	serial, err := w.dbusConn.sendCall(
		"org.freedesktop.portal.Desktop",
		"/org/freedesktop/portal/desktop",
		"org.freedesktop.portal.ScreenCast",
		"OpenPipeWireRemote",
		"oa{sv}",
		pwBody.buf,
	)
	if err != nil {
		return
	}
	reply, err := w.dbusConn.waitReply(pwCtx, serial)
	if err != nil || len(reply.fds) == 0 {
		return
	}
	newFD := reply.fds[0]
	for _, extra := range reply.fds[1:] {
		_ = syscall.Close(extra)
	}
	if w.pwFD > 0 {
		_ = syscall.Close(w.pwFD)
	}
	w.pwFD = newFD
}

func (w *waylandPortalCapturer) startPipeWirePipelineLocked(quality int) error {
	var diagErrs []string

	// Tier 1 (Primary Zero-CLI Engine): direct purego FFI against system `libpipewire-0.3.so.0`
	// with `pw_registry` `object.serial` -> `target.object` resolution (WirePlumber 0.5+ / 0.4 / media-session)!
	stopFn, nativeErr := startNativePipeWireCapturer(w, w.pwFD, w.nodeID, quality)
	if nativeErr == nil && stopFn != nil {
		w.nativeStop = stopFn
		w.pipelineName = "libpipewire-0.3 (native purego)"
		return nil
	}
	if nativeErr != nil {
		diagErrs = append(diagErrs, nativeErr.Error())
	}

	// Request a brand-new `OpenPipeWireRemote` socket FD before trying Tier 2 / Tier 3 because `pw_core_disconnect`
	// shuts down the previous remote Unix stream socket at the kernel level.
	w.refreshPipeWireFDLocked()

	// Tier 2 (Isolated CLI Subprocess Engine): prefer out-of-process `gst-launch-1.0` / `python3` / `ffmpeg`
	// over in-process `dlopen(libgstreamer-1.0.so.0)` so GStreamer's VA-API / GLib state never collides with
	// or deadlocks GTK4's main loop inside the GUI host process.
	cands := w.buildPipeWireCandidates(quality)
	for idx, cand := range cands {
		if idx > 0 && cand.useFD3 {
			w.refreshPipeWireFDLocked()
		}
		pCtx, pCancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(pCtx, cand.bin, cand.args...)
		cmd.Env = append(os.Environ(), "LIBVA_MESSAGING_LEVEL=0")
		var dupFile *os.File
		if cand.useFD3 {
			dupFD, err := syscall.Dup(w.pwFD)
			if err != nil {
				pCancel()
				diagErrs = append(diagErrs, cand.name+": "+err.Error())
				continue
			}
			dupFile = os.NewFile(uintptr(dupFD), "pipewire-remote")
			cmd.ExtraFiles = []*os.File{dupFile}
		}

		stdout, err := cmd.StdoutPipe()
		if err != nil {
			if dupFile != nil {
				_ = dupFile.Close()
			}
			pCancel()
			diagErrs = append(diagErrs, cand.name+": "+err.Error())
			continue
		}
		var stderrBuf bytes.Buffer
		cmd.Stderr = &stderrBuf

		if err := cmd.Start(); err != nil {
			if dupFile != nil {
				_ = dupFile.Close()
			}
			pCancel()
			diagErrs = append(diagErrs, cand.name+": "+err.Error())
			continue
		}
		if dupFile != nil {
			// Parent closes its extra dup copy after child inherited fd=3
			_ = dupFile.Close()
		}

		firstFrameCh := make(chan bool, 1)
		go w.pumpMJPEGStream(stdout, firstFrameCh)

		select {
		case ok := <-firstFrameCh:
			if ok {
				w.proc = cmd
				w.procCancel = pCancel
				w.pipelineName = cand.name
				return nil
			}
			pCancel()
			_ = cmd.Wait()
			errMsg := strings.TrimSpace(stderrBuf.String())
			if errMsg != "" {
				diagErrs = append(diagErrs, cand.name+": "+errMsg)
			}
		case <-time.After(3200 * time.Millisecond):
			pCancel()
			_ = cmd.Wait()
			errMsg := strings.TrimSpace(stderrBuf.String())
			if errMsg != "" {
				diagErrs = append(diagErrs, cand.name+" timeout: "+errMsg)
			} else {
				diagErrs = append(diagErrs, cand.name+" timed out waiting for first PipeWire frame")
			}
		}
	}

	// Tier 3 (In-Process Zero-CLI GStreamer Fallback): only used when no CLI GStreamer/FFmpeg binary is installed.
	if len(cands) > 0 {
		w.refreshPipeWireFDLocked()
	}
	gstStopFn, gstErr := startNativeGStreamerPipeWireCapturer(w, w.pwFD, w.nodeID, quality)
	if gstErr == nil && gstStopFn != nil {
		w.nativeStop = gstStopFn
		w.pipelineName = "libgstreamer-1.0 (native purego)"
		return nil
	}
	if gstErr != nil && !strings.Contains(gstErr.Error(), "dlopen ") {
		diagErrs = append(diagErrs, gstErr.Error())
	}

	if len(diagErrs) == 0 {
		diagErrs = append(diagErrs, "未能从 PipeWire 读取视频帧")
	}
	return fmt.Errorf("Wayland PipeWire 视频流启动失败 (Node #%d): %s", w.nodeID, strings.Join(diagErrs, " | "))
}

// ExtractNextJPEGFrame scans raw MJPEG stream bytes for a complete JPEG frame (`FF D8 ... FF D9`),
// returning `(frame, remainingBuffer, true)` when a complete JPEG image is found.
func ExtractNextJPEGFrame(buf []byte) (frame []byte, rest []byte, ok bool) {
	soi := bytes.Index(buf, []byte{0xFF, 0xD8})
	if soi < 0 {
		if len(buf) > 1 && buf[len(buf)-1] == 0xFF {
			return nil, buf[len(buf)-1:], false
		}
		return nil, nil, false
	}
	if soi > 0 {
		buf = buf[soi:]
	}
	if len(buf) < 4 {
		return nil, buf, false
	}
	// Scan past SOI for EOI (0xFF 0xD9)
	searchFrom := 2
	for {
		rel := bytes.Index(buf[searchFrom:], []byte{0xFF, 0xD9})
		if rel < 0 {
			return nil, buf, false
		}
		endIdx := searchFrom + rel + 2
		candidate := buf[:endIdx]
		if cfg, err := jpeg.DecodeConfig(bytes.NewReader(candidate)); err == nil && cfg.Width > 0 && cfg.Height > 0 {
			cp := make([]byte, len(candidate))
			copy(cp, candidate)
			return cp, buf[endIdx:], true
		}
		searchFrom = endIdx
	}
}

func (w *waylandPortalCapturer) pumpMJPEGStream(r io.ReadCloser, firstFrameCh chan<- bool) {
	defer r.Close()
	sentFirst := false
	var accum []byte
	tmp := make([]byte, 64*1024)

	for {
		n, err := r.Read(tmp)
		if n > 0 {
			accum = append(accum, tmp[:n]...)
			if len(accum) > 16*1024*1024 {
				accum = accum[len(accum)-4*1024*1024:]
			}
			for {
				jpg, rem, ok := ExtractNextJPEGFrame(accum)
				if !ok {
					accum = rem
					break
				}
				accum = rem
				w.frameMu.RLock()
				fw, fh := w.streamWidth, w.streamHeight
				w.frameMu.RUnlock()
				if cfg, cErr := jpeg.DecodeConfig(bytes.NewReader(jpg)); cErr == nil {
					fw, fh = cfg.Width, cfg.Height
				}
				w.frameMu.Lock()
				w.latestJPG = jpg
				w.latestW = fw
				w.latestH = fh
				w.frameSeq++
				w.frameMu.Unlock()

				if !sentFirst {
					sentFirst = true
					select {
					case firstFrameCh <- true:
					default:
					}
				}
			}
		}
		if err != nil {
			if !sentFirst {
				select {
				case firstFrameCh <- false:
				default:
				}
			}
			return
		}
	}
}

func (w *waylandPortalCapturer) LatestFrame() ([]byte, int, int, string, error) {
	w.frameMu.RLock()
	jpg := w.latestJPG
	fw := w.latestW
	fh := w.latestH
	w.frameMu.RUnlock()

	if len(jpg) == 0 {
		return nil, 0, 0, "", fmt.Errorf("Wayland PipeWire 屏幕共享尚未就绪")
	}
	return jpg, fw, fh, fmt.Sprintf("Wayland 电脑屏幕 (%d×%d)", fw, fh), nil
}

// LatestFrameGeometry returns the compositor-reported logical bounds (`position` + `size`)
// of the active Wayland ScreenCast Portal stream when advertised by the compositor.
func (w *waylandPortalCapturer) LatestFrameGeometry() (image.Rectangle, bool) {
	w.frameMu.RLock()
	posX, posY, sw, sh := w.streamPosX, w.streamPosY, w.streamWidth, w.streamHeight
	w.frameMu.RUnlock()
	if sw > 0 && sh > 0 {
		return image.Rect(posX, posY, posX+sw, posY+sh), true
	}
	return image.Rectangle{}, false
}
