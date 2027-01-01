// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows && !darwin

package webshare

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestWaylandPortalRemoteDesktopRestoreTokenRotationAndSessionClosedRevocation(t *testing.T) {
	sockDir, err := os.MkdirTemp("/tmp", "mt-rd-rev-*")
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

	pwR, pwW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pwR.Close()
	defer pwW.Close()
	rawReadFD := int(pwR.Fd())

	var sawConsumedToken atomic.Value
	emitRevokeCh := make(chan struct{})
	serverDone := make(chan struct{})

	go func() {
		defer close(serverDone)
		uc, aErr := ln.AcceptUnix()
		if aErr != nil {
			return
		}
		defer uc.Close()

		srv := &portalDBusConn{conn: uc}
		if _, err := srv.readSASLLine(); err != nil {
			return
		}
		_, _ = uc.Write([]byte("OK 0123456789abcdef0123456789abcdef\r\n"))
		if _, err := srv.readSASLLine(); err != nil {
			return
		}
		_, _ = uc.Write([]byte("AGREE_UNIX_FD\r\n"))
		if _, err := srv.readSASLLine(); err != nil {
			return
		}

		ctx := context.Background()
		var srvSerial uint32 = 200
		nextSerial := func() uint32 {
			srvSerial++
			return srvSerial
		}
		var activeSessionPath string

		for {
			msg, mErr := srv.readMessage(ctx)
			if mErr != nil {
				return
			}
			switch msg.member {
			case "Hello":
				var b dbusEncoder
				b.writeString(":1.88")
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "s", 0, b.buf))

			case "AddMatch":
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "", 0, nil))

			case "CreateSession":
				dec := &dbusDecoder{data: msg.body}
				optsRaw, _ := dec.readValue("a{sv}")
				opts, _ := optsRaw.(map[string]any)
				tok, _ := opts["handle_token"].(string)
				sessTok, _ := opts["session_handle_token"].(string)
				reqPath := "/org/freedesktop/portal/desktop/request/1_88/" + tok
				activeSessionPath = "/org/freedesktop/portal/desktop/session/1_88/" + sessTok

				var ret dbusEncoder
				ret.writeString(reqPath)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "o", 0, ret.buf))

				var sigBody dbusEncoder
				sigBody.writeUint32(0)
				sigBody.writeVarDict(map[string]dbusVariant{
					"session_handle": {sig: "s", val: activeSessionPath},
				})
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgSignal, nextSerial(), 0, reqPath, "org.freedesktop.portal.Request", "Response", "ua{sv}", 0, sigBody.buf))

			case "SelectDevices":
				dec := &dbusDecoder{data: msg.body}
				_, _ = dec.readString()
				optsRaw, _ := dec.readValue("a{sv}")
				opts, _ := optsRaw.(map[string]any)
				if rt, ok := opts["restore_token"].(string); ok {
					sawConsumedToken.Store(rt)
				}
				tok, _ := opts["handle_token"].(string)
				reqPath := "/org/freedesktop/portal/desktop/request/1_88/" + tok

				var ret dbusEncoder
				ret.writeString(reqPath)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "o", 0, ret.buf))

				var sigBody dbusEncoder
				sigBody.writeUint32(0)
				sigBody.writeVarDict(nil)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgSignal, nextSerial(), 0, reqPath, "org.freedesktop.portal.Request", "Response", "ua{sv}", 0, sigBody.buf))

			case "SelectSources":
				dec := &dbusDecoder{data: msg.body}
				_, _ = dec.readString()
				optsRaw, _ := dec.readValue("a{sv}")
				opts, _ := optsRaw.(map[string]any)
				tok, _ := opts["handle_token"].(string)
				reqPath := "/org/freedesktop/portal/desktop/request/1_88/" + tok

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
				reqPath := "/org/freedesktop/portal/desktop/request/1_88/" + tok

				var ret dbusEncoder
				ret.writeString(reqPath)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "o", 0, ret.buf))

				// Build RemoteDesktop.Start Response with streams=[(node 77, {})], devices=3 (Keyboard|Pointer), restore_token="tok-next-2"
				var streamsEnc dbusEncoder
				streamsEnc.writeByte(0) // placeholder; encode `a(ua{sv})` cleanly inside results dict
				var resEnc dbusEncoder
				resEnc.writeUint32(0) // response code = 0 (Success)

				var arrBody dbusEncoder
				arrBody.align(8)
				arrBody.writeUint32(77) // PipeWire node ID
				arrBody.writeVarDict(nil)

				var dictItems dbusEncoder
				// entry 1: "devices" -> u(3)
				dictItems.align(8)
				dictItems.writeString("devices")
				dictItems.writeVariant(dbusVariant{sig: "u", val: uint32(3)})
				// entry 2: "restore_token" -> s("tok-rotated-v2")
				dictItems.align(8)
				dictItems.writeString("restore_token")
				dictItems.writeVariant(dbusVariant{sig: "s", val: "tok-rotated-v2"})
				// entry 3: "streams" -> variant `a(ua{sv})`
				dictItems.align(8)
				dictItems.writeString("streams")
				dictItems.writeSignature("a(ua{sv})")
				dictItems.writeUint32(uint32(len(arrBody.buf)))
				dictItems.align(8)
				dictItems.buf = append(dictItems.buf, arrBody.buf...)

				resEnc.writeUint32(uint32(len(dictItems.buf)))
				resEnc.align(8)
				resEnc.buf = append(resEnc.buf, dictItems.buf...)

				_, _ = uc.Write(buildTestDBusMsg(dbusMsgSignal, nextSerial(), 0, reqPath, "org.freedesktop.portal.Request", "Response", "ua{sv}", 0, resEnc.buf))

			case "OpenPipeWireRemote":
				var body dbusEncoder
				body.writeUint32(0)
				rawMsg := buildTestDBusMsg(dbusMsgMethodReturn, nextSerial(), msg.serial, "", "", "", "h", 1, body.buf)
				rights := syscall.UnixRights(rawReadFD)
				_, _, _ = uc.WriteMsgUnix(rawMsg, rights, nil)

				// Wait for test trigger, then emit org.freedesktop.portal.Session::Closed!
				<-emitRevokeCh
				var emptyDict dbusEncoder
				emptyDict.writeVarDict(nil)
				_, _ = uc.Write(buildTestDBusMsg(dbusMsgSignal, nextSerial(), 0, activeSessionPath, "org.freedesktop.portal.Session", "Closed", "a{sv}", 0, emptyDict.buf))
				time.Sleep(100 * time.Millisecond)
				return
			}
		}
	}()

	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+sockPath)
	var cap waylandPortalCapturer
	cap.SetRestoreTokenRD("tok-initial-v1")

	rotatedCh := make(chan string, 1)
	revokedCh := make(chan struct{}, 1)
	cap.SetOnRestoreToken(func(tok string) {
		select {
		case rotatedCh <- tok:
		default:
		}
	})
	cap.SetOnSessionClosed(func() {
		select {
		case revokedCh <- struct{}{}:
		default:
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dbc, sessHandle, stream, grantedDevs, canceled, err := cap.tryNegotiateRemoteDesktopLocked(ctx)
	if err != nil || canceled {
		t.Fatalf("tryNegotiateRemoteDesktopLocked: err=%v canceled=%v", err, canceled)
	}
	if stream.NodeID != 77 || grantedDevs != 3 {
		t.Fatalf("unexpected stream/devices: node=%d devs=%d", stream.NodeID, grantedDevs)
	}
	if gotInit, _ := sawConsumedToken.Load().(string); gotInit != "tok-initial-v1" {
		t.Fatalf("expected portal SelectDevices to present tok-initial-v1, got %q", gotInit)
	}
	select {
	case rot := <-rotatedCh:
		if rot != "tok-rotated-v2" {
			t.Fatalf("expected rotated token tok-rotated-v2, got %q", rot)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for rotated restore_token callback")
	}

	// Complete OpenPipeWireRemote and attach background Session::Closed watcher.
	var pwBody dbusEncoder
	pwBody.writeString(sessHandle)
	pwBody.writeVarDict(nil)
	pwSerial, err := dbc.sendCall("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.ScreenCast", "OpenPipeWireRemote", "oa{sv}", pwBody.buf)
	if err != nil {
		t.Fatal(err)
	}
	pwReply, err := dbc.waitReply(ctx, pwSerial)
	if err != nil || len(pwReply.fds) == 0 {
		t.Fatalf("OpenPipeWireRemote: err=%v fds=%d", err, len(pwReply.fds))
	}
	for _, fd := range pwReply.fds {
		_ = syscall.Close(fd)
	}

	cap.dbusConn = dbc
	cap.sessionPath = sessHandle
	cap.grantedDevices.Store(grantedDevs)
	cap.activeInput.Store(&portalRemoteInputTarget{dbc: dbc, sessionPath: sessHandle, nodeID: stream.NodeID, devices: grantedDevs})
	cap.authorized.Store(true)

	go func(conn *portalDBusConn, expectedSession string) {
		for {
			msg, rErr := conn.readMessage(context.Background())
			if rErr != nil {
				return
			}
			if msg.msgType == dbusMsgSignal && msg.iface == "org.freedesktop.portal.Session" && msg.member == "Closed" && msg.path == expectedSession {
				cap.handlePortalSessionRevoked(conn)
				return
			}
		}
	}(dbc, sessHandle)

	if !cap.IsAuthorized() || !cap.HasRemoteInput() {
		t.Fatal("expected authorized RemoteDesktop session before revocation")
	}

	close(emitRevokeCh)
	select {
	case <-revokedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Session::Closed revocation callback")
	}
	if cap.IsAuthorized() || cap.HasRemoteInput() || cap.GrantedDevices() != 0 {
		t.Fatalf("expected revocation to clear authorized/input/devices immediately, got auth=%v inp=%v devs=%d",
			cap.IsAuthorized(), cap.HasRemoteInput(), cap.GrantedDevices())
	}
	<-serverDone
}
