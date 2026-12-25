// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file wire_security_test.go
 * @brief Adversarial wire-frame boundary, 32-bit integer overflow, and fuzz tests for VNC RFB, RDP PDU, and RDPDR VFS handlers.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestVNCRFBServerCutTextMinInt32NoPanic(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	sess := &VNCSession{
		id:      "sec-vnc",
		uri:     "vnc://127.0.0.1:5900",
		conn:    c1,
		plog:    NewProtoLogBuffer("sec-test", nil),
		closeCh: make(chan struct{}),
	}

	// Craft adversarial ServerCutText message (type 3 + 3 padding bytes + uint32(0x80000000) == math.MinInt32 when cast to int32)
	go func() {
		var pkt [8]byte
		pkt[0] = 3 // ServerCutText
		binary.BigEndian.PutUint32(pkt[4:8], 0x80000000)
		_ = c2.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = c2.Write(pkt[:])
		_ = c2.Close()
	}()

	// readLoop must reject 0x80000000 cleanly without -math.MinInt32 negative make([]byte) panic
	sess.readLoop()
}

func TestRDPDRDriveWriteAndReadOverflowGuards(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() { _, _ = io.Copy(io.Discard, c2) }()

	tmpRoot := t.TempDir()
	fPath := filepath.Join(tmpRoot, "sample.bin")
	if err := os.WriteFile(fPath, []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	fh, err := os.OpenFile(fPath, os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()

	sess := &RDPSession{
		id:      "sec-rdp",
		uri:     "rdp://127.0.0.1:3389",
		conn:    c1,
		plog:    NewProtoLogBuffer("sec-test", nil),
		closeCh: make(chan struct{}),
	}
	sess.drive.rootDir = tmpRoot
	sess.drive.handles = map[uint32]*rdpdrOpenHandle{
		99: {file: fh},
	}

	// Adversarial Write IRP with writeLen = 0xFFFFFFFF leaving insufficient payload bytes
	var writeBody bytes.Buffer
	_ = binary.Write(&writeBody, binary.LittleEndian, uint32(0xFFFFFFFF)) // Length
	_ = binary.Write(&writeBody, binary.LittleEndian, int64(0))           // Offset
	writeBody.Write(make([]byte, 20))                                     // Padding
	writeBody.WriteString("short")

	// Must not wrap 32+writeLen on 32-bit or panic
	sess.irpDriveWrite(1, 99, 777, writeBody.Bytes())

	// Adversarial Write IRP with negative offset
	var negOffBody bytes.Buffer
	_ = binary.Write(&negOffBody, binary.LittleEndian, uint32(4))
	_ = binary.Write(&negOffBody, binary.LittleEndian, int64(-128))
	negOffBody.Write(make([]byte, 20))
	negOffBody.WriteString("abcd")
	sess.irpDriveWrite(1, 99, 778, negOffBody.Bytes())

	// Adversarial Read IRP with huge length & negative offset
	var readBody bytes.Buffer
	_ = binary.Write(&readBody, binary.LittleEndian, uint32(0xFFFFFFFF))
	_ = binary.Write(&readBody, binary.LittleEndian, int64(-1))
	sess.irpDriveRead(1, 99, 779, readBody.Bytes())
}

func FuzzVNCRFBReadLoopBoundary(f *testing.F) {
	f.Add([]byte{3, 0, 0, 0, 0, 0, 0, 4, 't', 'e', 's', 't'})
	f.Add([]byte{3, 0, 0, 0, 0x80, 0x00, 0x00, 0x00})
	f.Add([]byte{3, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Add([]byte{2}) // Bell

	f.Fuzz(func(t *testing.T, data []byte) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		sess := &VNCSession{
			id:      "fuzz-vnc",
			uri:     "vnc://127.0.0.1:5900",
			conn:    c1,
			plog:    NewProtoLogBuffer("sec-test", nil),
			closeCh: make(chan struct{}),
		}
		go func() {
			_ = c2.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_, _ = c2.Write(data)
			_ = c2.Close()
		}()
		_ = c1.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		sess.readLoop()
	})
}
