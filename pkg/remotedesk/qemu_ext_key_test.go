// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package remotedesk

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type recordedQEMUExtKey struct {
	isExt   bool
	down    bool
	keysym  uint32
	keycode uint32
}

func TestVNCQEMUExtendedKeyEventHandshakeAndScancodes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var (
		mu             sync.Mutex
		sawExtEncoding bool
		keyEvents      []recordedQEMUExtKey
	)

	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()

		// 1. RFB 3.8 handshake (Security None)
		_, _ = conn.Write([]byte("RFB 003.008\n"))
		var cliVer [12]byte
		if _, err := io.ReadFull(conn, cliVer[:]); err != nil {
			return
		}
		_, _ = conn.Write([]byte{1, 1}) // 1 security type: None (1)
		var chosen [1]byte
		if _, err := io.ReadFull(conn, chosen[:]); err != nil {
			return
		}
		var secOK [4]byte
		_, _ = conn.Write(secOK[:])
		var shared [1]byte
		if _, err := io.ReadFull(conn, shared[:]); err != nil {
			return
		}

		// ServerInit: 640x480 32bpp
		var initMsg [24 + 8]byte
		binary.BigEndian.PutUint16(initMsg[0:2], 640)
		binary.BigEndian.PutUint16(initMsg[2:4], 480)
		initMsg[4] = 32
		initMsg[5] = 24
		initMsg[7] = 1
		binary.BigEndian.PutUint16(initMsg[8:10], 255)
		binary.BigEndian.PutUint16(initMsg[10:12], 255)
		binary.BigEndian.PutUint16(initMsg[12:14], 255)
		initMsg[14] = 16
		initMsg[15] = 8
		binary.BigEndian.PutUint32(initMsg[20:24], 8)
		copy(initMsg[24:], "QEMU-KVM")
		_, _ = conn.Write(initMsg[:])

		sentExtAck := false
		var msgType [1]byte
		for {
			if _, err := io.ReadFull(conn, msgType[:]); err != nil {
				return
			}
			switch msgType[0] {
			case 0: // SetPixelFormat
				var discard [19]byte
				_, _ = io.ReadFull(conn, discard[:])
			case 2: // SetEncodings
				var hdr [3]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(hdr[1:3]))
				buf := make([]byte, n*4)
				if _, err := io.ReadFull(conn, buf); err != nil {
					return
				}
				for i := 0; i < n; i++ {
					enc := int32(binary.BigEndian.Uint32(buf[i*4 : i*4+4]))
					if enc == rfbEncQEMUExtendedKeyEvent {
						mu.Lock()
						sawExtEncoding = true
						mu.Unlock()
					}
				}
			case 3: // FramebufferUpdateRequest
				var req [9]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				if !sentExtAck {
					sentExtAck = true
					// Send FramebufferUpdate with 1 pseudo-rectangle: encoding = -258 (0xFFFFFEFE), 0 payload bytes.
					var fb [16]byte
					fb[0] = 0
					binary.BigEndian.PutUint16(fb[2:4], 1)
					extEnc := rfbEncQEMUExtendedKeyEvent
					binary.BigEndian.PutUint32(fb[12:16], uint32(extEnc))
					_, _ = conn.Write(fb[:])
				}
			case 4: // Legacy KeyEvent
				var body [7]byte
				if _, err := io.ReadFull(conn, body[:]); err != nil {
					return
				}
				mu.Lock()
				keyEvents = append(keyEvents, recordedQEMUExtKey{
					isExt:  false,
					down:   body[0] != 0,
					keysym: binary.BigEndian.Uint32(body[3:7]),
				})
				mu.Unlock()
			case 255: // QEMU Client Message
				var body [11]byte
				if _, err := io.ReadFull(conn, body[:]); err != nil {
					return
				}
				if body[0] == 0 {
					mu.Lock()
					keyEvents = append(keyEvents, recordedQEMUExtKey{
						isExt:   true,
						down:    binary.BigEndian.Uint16(body[1:3]) != 0,
						keysym:  binary.BigEndian.Uint32(body[3:7]),
						keycode: binary.BigEndian.Uint32(body[7:11]),
					})
					mu.Unlock()
				}
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	sess, err := DialVNC(ctx, VNCConfig{
		SessionID: "test-qemu-ext-key",
		Host:      host,
		Port:      port,
		Shared:    true,
	})
	if err != nil {
		t.Fatalf("DialVNC: %v", err)
	}
	defer sess.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.QEMUExtendedKeyActive() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !sess.QEMUExtendedKeyActive() {
		t.Fatal("expected VNCSession to activate QEMUExtendedKeyActive after -258 pseudo-encoding confirmation")
	}

	// 1. Standard 1-byte XT scancode ('a', 0x1E -> RFB 0x1E)
	if err := sess.SendKey('a', 0x1E, true); err != nil {
		t.Fatalf("SendKey a down: %v", err)
	}
	// 2. Extended 2-byte XT scancode (Right Arrow, 0xE04D -> RFB 0xCD)
	if err := sess.SendKey(KeysymRight, 0xE04D, true); err != nil {
		t.Fatalf("SendKey Right down: %v", err)
	}
	// 3. JIS/ISO international key (IntlRo, 0x73 -> RFB 0x73; IntlYen, 0x7D -> RFB 0x7D)
	_ = sess.SendKey('\\', 0x73, true)
	_ = sess.SendKey('|', 0x7D, false)
	// 4. Unknown scancode (0) must fall back cleanly to RFC 6143 KeyEvent (type=4) per rfbproto 7.4.12.1
	_ = sess.SendKey('Z', 0, true)
	// 5. Special combo Ctrl+Alt+Del must transmit QEMU Extended Key Events with scancodes 0x1D, 0x38, 0xD3
	_ = sess.SendSpecialCombo("ctrl-alt-del")

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(keyEvents)
		mu.Unlock()
		if n >= 11 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if !sawExtEncoding {
		t.Fatal("expected SetEncodings to advertise rfbEncQEMUExtendedKeyEvent (-258)")
	}
	if len(keyEvents) < 11 {
		t.Fatalf("expected >= 11 recorded key events, got %d: %+v", len(keyEvents), keyEvents)
	}
	if !keyEvents[0].isExt || !keyEvents[0].down || keyEvents[0].keysym != 'a' || keyEvents[0].keycode != 0x1E {
		t.Fatalf("event[0] mismatch: %+v", keyEvents[0])
	}
	if !keyEvents[1].isExt || !keyEvents[1].down || keyEvents[1].keysym != KeysymRight || keyEvents[1].keycode != 0xCD {
		t.Fatalf("event[1] Right Arrow RFB keycode mismatch (want 0xCD): %+v", keyEvents[1])
	}
	if !keyEvents[2].isExt || keyEvents[2].keycode != 0x73 || !keyEvents[3].isExt || keyEvents[3].keycode != 0x7D {
		t.Fatalf("JIS IntlRo/IntlYen keycode mismatch: %+v / %+v", keyEvents[2], keyEvents[3])
	}
	if keyEvents[4].isExt || keyEvents[4].keysym != 'Z' {
		t.Fatalf("scancode=0 fallback should use legacy KeyEvent, got: %+v", keyEvents[4])
	}
	if !keyEvents[5].isExt || keyEvents[5].keycode != 0x1D || !keyEvents[6].isExt || keyEvents[6].keycode != 0x38 || !keyEvents[7].isExt || keyEvents[7].keycode != 0xD3 {
		t.Fatalf("ctrl-alt-del extended scancodes mismatch: %+v", keyEvents[5:8])
	}
}
