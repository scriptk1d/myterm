// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build !windows && !darwin

/**
 * @file wayland_portal_test.go
 * @brief Race-tested unit & wire-protocol verification for Pure-Go Wayland `xdg-desktop-portal`
 *        (`org.freedesktop.portal.ScreenCast`) D-Bus SASL, `NEGOTIATE_UNIX_FD`, `CreateSession`,
 *        `SelectSources`, `Start`, `Request.Response` signals, `OpenPipeWireRemote` (`SCM_RIGHTS`),
 *        and MJPEG stream frame extraction.
 */
package webshare

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func buildTestDBusMsg(msgType byte, serial uint32, replySerial uint32, path, iface, member, sig string, unixFDs uint32, body []byte) []byte {
	var enc dbusEncoder
	enc.writeByte('l')
	enc.writeByte(msgType)
	enc.writeByte(0)
	enc.writeByte(1)
	enc.writeUint32(uint32(len(body)))
	enc.writeUint32(serial)

	lenPos := len(enc.buf)
	enc.buf = append(enc.buf, 0, 0, 0, 0)
	hdrStart := len(enc.buf)

	addField := func(code byte, v dbusVariant) {
		enc.align(8)
		enc.writeByte(code)
		enc.writeVariant(v)
	}
	if path != "" {
		addField(dbusHdrPath, dbusVariant{sig: "o", val: path})
	}
	if iface != "" {
		addField(dbusHdrInterface, dbusVariant{sig: "s", val: iface})
	}
	if member != "" {
		addField(dbusHdrMember, dbusVariant{sig: "s", val: member})
	}
	if replySerial != 0 {
		addField(dbusHdrReplySerial, dbusVariant{sig: "u", val: replySerial})
	}
	if sig != "" {
		addField(dbusHdrSignature, dbusVariant{sig: "g", val: sig})
	}
	if unixFDs > 0 {
		addField(dbusHdrUnixFDs, dbusVariant{sig: "u", val: unixFDs})
	}
	hdrLen := uint32(len(enc.buf) - hdrStart)
	binary.LittleEndian.PutUint32(enc.buf[lenPos:lenPos+4], hdrLen)
	enc.align(8)
	enc.buf = append(enc.buf, body...)
	return enc.buf
}

func TestWaylandPortalDBusScreenCastHandshakeAndSCMRights(t *testing.T) {
	// Use short /tmp socket path so sun_path (<108 bytes) never overflows
	sockDir, err := os.MkdirTemp("/tmp", "mt-dbus-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "bus")

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()

	// Create a pipe whose read-end FD we will pass over SCM_RIGHTS as the simulated PipeWire remote FD!
	pwR, pwW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pwR.Close()
	defer pwW.Close()
	_, _ = pwW.Write([]byte("PIPEWIRE_REMOTE_FD_OK"))
	rawReadFD := int(pwR.Fd())

	serverDone := make(chan struct{})
	defer func() { <-serverDone }()
	serverErr := make(chan error, 1)
	go func() {
		defer close(serverDone)
		uc, aErr := ln.AcceptUnix()
		if aErr != nil {
			serverErr <- aErr
			return
		}
		defer uc.Close()

		srv := &portalDBusConn{conn: uc}
		// Read initial NUL + AUTH EXTERNAL
		authLine, rErr := srv.readSASLLine()
		if rErr != nil || !strings.Contains(authLine, "AUTH EXTERNAL") {
			serverErr <- rErr
			return
		}
		_, _ = uc.Write([]byte("OK 0123456789abcdef0123456789abcdef\r\n"))
		fdLine, rErr := srv.readSASLLine()
		if rErr != nil || fdLine != "NEGOTIATE_UNIX_FD" {
			serverErr <- rErr
			return
		}
		_, _ = uc.Write([]byte("AGREE_UNIX_FD\r\n"))
		beginLine, rErr := srv.readSASLLine()
		if rErr != nil || beginLine != "BEGIN" {
			serverErr <- rErr
			return
		}

		ctx := context.Background()
		var srvSerial uint32 = 100
		nextSerial := func() uint32 {
			srvSerial++
			return srvSerial
		}

		for {
			msg, mErr := srv.readMessage(ctx)
			if mErr != nil {
				return
			}
			switch msg.member {
			case "Hello":
				var b dbusEncoder
				b.writeString(":1.77")
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "s", 0, b.buf))

			case "AddMatch":
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "", 0, nil))

			case "CreateSession":
				dec := &dbusDecoder{data: msg.body}
				optsRaw, _ := dec.readValue("a{sv}")
				opts, _ := optsRaw.(map[string]any)
				tok, _ := opts["handle_token"].(string)
				sessTok, _ := opts["session_handle_token"].(string)
				reqPath := "/org/freedesktop/portal/desktop/request/1_77/" + tok
				sessPath := "/org/freedesktop/portal/desktop/session/1_77/" + sessTok

				var ret dbusEncoder
				ret.writeString(reqPath)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "o", 0, ret.buf))

				var sigBody dbusEncoder
				sigBody.writeUint32(0)
				sigBody.writeVarDict(map[string]dbusVariant{
					"session_handle": {sig: "s", val: sessPath},
				})
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgSignal, nextSerial(), 0, reqPath, "org.freedesktop.portal.Request", "Response", "ua{sv}", 0, sigBody.buf))

			case "SelectSources":
				dec := &dbusDecoder{data: msg.body}
				_, _ = dec.readString()
				optsRaw, _ := dec.readValue("a{sv}")
				opts, _ := optsRaw.(map[string]any)
				tok, _ := opts["handle_token"].(string)
				reqPath := "/org/freedesktop/portal/desktop/request/1_77/" + tok

				var ret dbusEncoder
				ret.writeString(reqPath)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "o", 0, ret.buf))

				var sigBody dbusEncoder
				sigBody.writeUint32(0)
				sigBody.writeVarDict(nil)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgSignal, nextSerial(), 0, reqPath, "org.freedesktop.portal.Request", "Response", "ua{sv}", 0, sigBody.buf))

			case "Start":
				dec := &dbusDecoder{data: msg.body}
				_, _ = dec.readString()
				_, _ = dec.readString()
				optsRaw, _ := dec.readValue("a{sv}")
				opts, _ := optsRaw.(map[string]any)
				tok, _ := opts["handle_token"].(string)
				reqPath := "/org/freedesktop/portal/desktop/request/1_77/" + tok

				var ret dbusEncoder
				ret.writeString(reqPath)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "o", 0, ret.buf))

				// Build Response(0, {"restore_token": s("tok-wl"), "streams": a(ua{sv})[(58, {"size": (ii)(2560, 1440)})]})
				var sigBody dbusEncoder
				sigBody.writeUint32(0)
				sigBody.align(4)
				dictLenPos := len(sigBody.buf)
				sigBody.buf = append(sigBody.buf, 0, 0, 0, 0)
				sigBody.align(8)
				dictStart := len(sigBody.buf)

				// Entry 1: restore_token
				sigBody.align(8)
				sigBody.writeString("restore_token")
				sigBody.writeVariant(dbusVariant{sig: "s", val: "tok-wayland-ok"})

				// Entry 2: streams -> variant a(ua{sv})
				sigBody.align(8)
				sigBody.writeString("streams")
				sigBody.writeSignature("a(ua{sv})")
				sigBody.align(4)
				stArrLenPos := len(sigBody.buf)
				sigBody.buf = append(sigBody.buf, 0, 0, 0, 0)
				sigBody.align(8)
				stArrStart := len(sigBody.buf)

				// Tuple (uint32(58), a{sv}{"size": (ii)(2560, 1440)})
				sigBody.align(8)
				sigBody.writeUint32(58)
				sigBody.align(4)
				propLenPos := len(sigBody.buf)
				sigBody.buf = append(sigBody.buf, 0, 0, 0, 0)
				sigBody.align(8)
				propStart := len(sigBody.buf)
				sigBody.align(8)
				sigBody.writeString("size")
				sigBody.writeSignature("(ii)")
				sigBody.align(8)
				sigBody.writeUint32(2560)
				sigBody.writeUint32(1440)
				binary.LittleEndian.PutUint32(sigBody.buf[propLenPos:propLenPos+4], uint32(len(sigBody.buf)-propStart))

				binary.LittleEndian.PutUint32(sigBody.buf[stArrLenPos:stArrLenPos+4], uint32(len(sigBody.buf)-stArrStart))
				binary.LittleEndian.PutUint32(sigBody.buf[dictLenPos:dictLenPos+4], uint32(len(sigBody.buf)-dictStart))

				_, _ = uc.Write(buildTestDBusMsg(dbusMsgSignal, nextSerial(), 0, reqPath, "org.freedesktop.portal.Request", "Response", "ua{sv}", 0, sigBody.buf))

			case "OpenPipeWireRemote":
				var ret dbusEncoder
				ret.writeUint32(0) // index 0 in SCM_RIGHTS fd array
				pkt := buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "h", 1, ret.buf)
				rights := syscall.UnixRights(rawReadFD)
				_, _, _ = uc.WriteMsgUnix(pkt, rights, nil)
			}
		}
	}()

	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+sockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dbc, err := dialPortalDBus(ctx)
	if err != nil {
		t.Fatalf("dialPortalDBus failed: %v", err)
	}


	if dbc.senderToken() != "1_77" {
		t.Fatalf("expected senderToken 1_77, got %q", dbc.senderToken())
	}

	// 1. CreateSession
	var cs dbusEncoder
	cs.writeVarDict(map[string]dbusVariant{"handle_token": {sig: "s", val: "cs1"}, "session_handle_token": {sig: "s", val: "s1"}})
	code, csRes, err := dbc.callPortalRequest(ctx, "CreateSession", "a{sv}", cs.buf, "/org/freedesktop/portal/desktop/request/1_77/cs1")
	if err != nil || code != 0 {
		t.Fatalf("CreateSession failed: code=%d err=%v", code, err)
	}
	sessHandle, _ := csRes["session_handle"].(string)
	if !strings.HasSuffix(sessHandle, "/s1") {
		t.Fatalf("unexpected session_handle %q", sessHandle)
	}

	// 2. SelectSources
	var ss dbusEncoder
	ss.writeString(sessHandle)
	ss.writeVarDict(map[string]dbusVariant{"handle_token": {sig: "s", val: "ss1"}, "types": {sig: "u", val: uint32(3)}})
	code, _, err = dbc.callPortalRequest(ctx, "SelectSources", "oa{sv}", ss.buf, "/org/freedesktop/portal/desktop/request/1_77/ss1")
	if err != nil || code != 0 {
		t.Fatalf("SelectSources failed: code=%d err=%v", code, err)
	}

	// 3. Start -> verify streams [(58, 2560x1440)] & restore_token
	var st dbusEncoder
	st.writeString(sessHandle)
	st.writeString("")
	st.writeVarDict(map[string]dbusVariant{"handle_token": {sig: "s", val: "st1"}})
	code, stRes, err := dbc.callPortalRequest(ctx, "Start", "osa{sv}", st.buf, "/org/freedesktop/portal/desktop/request/1_77/st1")
	if err != nil || code != 0 {
		t.Fatalf("Start failed: code=%d err=%v", code, err)
	}
	streams, _ := stRes["streams"].([]portalStreamDesc)
	if len(streams) != 1 || streams[0].NodeID != 58 || streams[0].Width != 2560 || streams[0].Height != 1440 {
		t.Fatalf("unexpected portal streams: %+v", streams)
	}
	if stRes["restore_token"] != "tok-wayland-ok" {
		t.Fatalf("unexpected restore_token: %v", stRes["restore_token"])
	}

	// 4. OpenPipeWireRemote -> verify SCM_RIGHTS FD passing!
	var opw dbusEncoder
	opw.writeString(sessHandle)
	opw.writeVarDict(nil)
	callSer, err := dbc.sendCall("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.ScreenCast", "OpenPipeWireRemote", "oa{sv}", opw.buf)
	if err != nil {
		t.Fatalf("OpenPipeWireRemote sendCall: %v", err)
	}
	rep, err := dbc.waitReply(ctx, callSer)
	if err != nil || len(rep.fds) != 1 {
		t.Fatalf("OpenPipeWireRemote waitReply: fds=%v err=%v", rep, err)
	}
	gotFD := rep.fds[0]
	defer syscall.Close(gotFD)

	var probe [21]byte
	n, err := syscall.Read(gotFD, probe[:])
	if err != nil || string(probe[:n]) != "PIPEWIRE_REMOTE_FD_OK" {
		t.Fatalf("SCM_RIGHTS FD read mismatch: got %q (%v)", string(probe[:n]), err)
	}
	dbc.Close()
}

func TestExtractNextJPEGFrameStreamScanner(t *testing.T) {
	makeJPEG := func(w, h int, col color.RGBA) []byte {
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				img.SetRGBA(x, y, col)
			}
		}
		var b bytes.Buffer
		if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 75}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}

	f1 := makeJPEG(64, 48, color.RGBA{R: 20, G: 180, B: 90, A: 255})
	f2 := makeJPEG(80, 60, color.RGBA{R: 200, G: 60, B: 40, A: 255})

	var stream []byte
	stream = append(stream, []byte("noise")...)
	stream = append(stream, f1...)
	stream = append(stream, f2...)

	got1, rem1, ok1 := ExtractNextJPEGFrame(stream)
	if !ok1 || !bytes.Equal(got1, f1) {
		t.Fatalf("frame 1 mismatch: ok=%v len=%d want=%d", ok1, len(got1), len(f1))
	}
	got2, rem2, ok2 := ExtractNextJPEGFrame(rem1)
	if !ok2 || !bytes.Equal(got2, f2) || len(rem2) != 0 {
		t.Fatalf("frame 2 mismatch: ok=%v len=%d rem=%d", ok2, len(got2), len(rem2))
	}
}

func TestWaylandPortalStreamPositionAndGeometry(t *testing.T) {
	// Encode a(ua{sv}) with 1 stream: nodeID=42, position=(1920, 120), size=(2194, 1234)
	var enc dbusEncoder
	lenPos := len(enc.buf)
	enc.buf = append(enc.buf, 0, 0, 0, 0)
	enc.align(8)
	start := len(enc.buf)

	enc.align(8)
	enc.writeUint32(42)

	dictLenPos := len(enc.buf)
	enc.buf = append(enc.buf, 0, 0, 0, 0)
	enc.align(8)
	dictStart := len(enc.buf)

	// "position": (ii)(1920, 120)
	enc.align(8)
	enc.writeString("position")
	enc.writeSignature("(ii)")
	enc.align(8)
	enc.writeUint32(1920)
	enc.writeUint32(120)

	// "size": (ii)(2194, 1234)
	enc.align(8)
	enc.writeString("size")
	enc.writeSignature("(ii)")
	enc.align(8)
	enc.writeUint32(2194)
	enc.writeUint32(1234)

	binary.LittleEndian.PutUint32(enc.buf[dictLenPos:dictLenPos+4], uint32(len(enc.buf)-dictStart))
	binary.LittleEndian.PutUint32(enc.buf[lenPos:lenPos+4], uint32(len(enc.buf)-start))

	dec := &dbusDecoder{data: enc.buf}
	raw, err := dec.readValue("a(ua{sv})")
	if err != nil {
		t.Fatalf("readValue a(ua{sv}): %v", err)
	}
	streams, ok := raw.([]portalStreamDesc)
	if !ok || len(streams) != 1 {
		t.Fatalf("unexpected streams: %#v", raw)
	}
	s := streams[0]
	if s.NodeID != 42 || !s.HasPos || s.PosX != 1920 || s.PosY != 120 || s.Width != 2194 || s.Height != 1234 {
		t.Fatalf("parsed stream mismatch: %+v", s)
	}

	cap := &waylandPortalCapturer{
		streamPosX:   s.PosX,
		streamPosY:   s.PosY,
		streamHasPos: s.HasPos,
		streamWidth:  s.Width,
		streamHeight: s.Height,
	}
	got, has := cap.LatestFrameGeometry()
	want := image.Rect(1920, 120, 1920+2194, 120+1234)
	if !has || got != want {
		t.Fatalf("LatestFrameGeometry mismatch: got (%v, %v), want (%v, true)", got, has, want)
	}

	// Verify 175% Wayland fractional scaling + 2560px PipeWire cap -> stream logical space mapping
	lx, ly := MapFramePixelToWaylandStreamLogical(1280, 720, 2560, 1440, 2194, 1234)
	if lx < 1096.5 || lx > 1098.0 || ly < 616.5 || ly > 618.0 {
		t.Fatalf("MapFramePixelToWaylandStreamLogical mismatch: got (%.2f, %.2f), want ~(1097.4, 617.4)", lx, ly)
	}
}

func TestWaylandPortalRemoteDesktopNotifyWireAndInstantClose(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "mt-rddbus-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	sockPath := filepath.Join(sockDir, "bus")

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()

	type notifyEvent struct {
		member string
		stream uint32
		x, y   float64
		iArg   int32
		uArg   uint32
	}
	eventsCh := make(chan notifyEvent, 16)

	go func() {
		uc, aErr := ln.AcceptUnix()
		if aErr != nil {
			return
		}
		defer uc.Close()
		srv := &portalDBusConn{conn: uc}
		for {
			msg, mErr := srv.readMessage(context.Background())
			if mErr != nil {
				return
			}
			dec := &dbusDecoder{data: msg.body}
			switch msg.member {
			case "NotifyPointerMotionAbsolute":
				_, _ = dec.readString()
				_, _ = dec.readValue("a{sv}")
				st, _ := dec.readUint32()
				xv, _ := dec.readValue("d")
				yv, _ := dec.readValue("d")
				xf, _ := xv.(float64)
				yf, _ := yv.(float64)
				eventsCh <- notifyEvent{member: msg.member, stream: st, x: xf, y: yf}
			case "NotifyPointerButton", "NotifyKeyboardKeysym":
				_, _ = dec.readString()
				_, _ = dec.readValue("a{sv}")
				iv, _ := dec.readInt32()
				uv, _ := dec.readUint32()
				eventsCh <- notifyEvent{member: msg.member, iArg: iv, uArg: uv}
			}
		}
	}()

	cliConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix: %v", err)
	}
	dbc := &portalDBusConn{conn: cliConn}
	defer dbc.Close()

	var cap waylandPortalCapturer
	cap.streamWidth = 2194
	cap.streamHeight = 1234
	cap.authorized.Store(true)
	cap.activeInput.Store(&portalRemoteInputTarget{
		dbc:         dbc,
		sessionPath: "/org/freedesktop/portal/desktop/session/1_99/test",
		nodeID:      77,
		devices:     3,
	})

	if !cap.InjectPointer(1280, 720, 2560, 1440, 1) {
		t.Fatal("InjectPointer returned false")
	}
	if !cap.InjectKey(0xff0d, true) {
		t.Fatal("InjectKey returned false")
	}

	ev1 := <-eventsCh
	if ev1.member != "NotifyPointerMotionAbsolute" || ev1.stream != 77 || ev1.x < 1096 || ev1.x > 1099 || ev1.y < 616 || ev1.y > 619 {
		t.Fatalf("unexpected motion event: %+v", ev1)
	}
	ev2 := <-eventsCh
	if ev2.member != "NotifyPointerButton" || ev2.iArg != 0x110 || ev2.uArg != 1 {
		t.Fatalf("unexpected button event: %+v", ev2)
	}
	ev3 := <-eventsCh
	if ev3.member != "NotifyKeyboardKeysym" || ev3.iArg != 0xff0d || ev3.uArg != 1 {
		t.Fatalf("unexpected key event: %+v", ev3)
	}

	// Verify Close() immediately cancels an in-flight auth context without stalling
	slowCtx, slowCancel := context.WithCancel(context.Background())
	cap.setActiveAuthCancel(slowCancel)
	t0 := time.Now()
	cap.Close()
	if slowCtx.Err() == nil {
		t.Fatal("expected Close() to cancel active auth context immediately")
	}
	if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
		t.Fatalf("Close() took too long: %v", elapsed)
	}
}
