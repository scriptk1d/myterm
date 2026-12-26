// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package libvirt

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func runSingleNodeInfoServer(t *testing.T, sConn net.Conn, payload []byte) {
	t.Helper()
	buf := make([]byte, 4096)
	for {
		var lenBuf [4]byte
		if _, err := io.ReadFull(sConn, lenBuf[:]); err != nil {
			return
		}
		totalLen := binary.BigEndian.Uint32(lenBuf[:])
		if totalLen < 28 || int(totalLen) > len(buf) {
			return
		}
		if _, err := io.ReadFull(sConn, buf[:totalLen-4]); err != nil {
			return
		}
		hdr, err := NewDecoder(buf[:totalLen-4]).ReadHeader()
		if err != nil {
			return
		}
		var replyPayload []byte
		switch hdr.Proc {
		case ProcAuthList:
			enc := NewEncoder(16)
			enc.WriteUint32(1)
			enc.WriteUint32(uint32(AuthNone))
			replyPayload = enc.Bytes()
		case ProcConnectOpen:
			replyPayload = nil
		case ProcNodeGetInfo:
			replyPayload = payload
		}
		replyHdr := MessageHeader{
			Program: RemoteProgram,
			Version: RemoteProtocolVersion,
			Proc:    hdr.Proc,
			Type:    MsgReply,
			Serial:  hdr.Serial,
			Status:  StatusOK,
		}
		_, _ = sConn.Write(EncodeFrame(replyHdr, replyPayload))
	}
}

func TestPhase89_W1_GetNodeInfoReal160ByteXDRCharArray(t *testing.T) {
	enc := NewEncoder(160)
	var model [32]byte
	copy(model[:], "x86_64")
	for _, b := range model {
		enc.WriteUint32(uint32(b))
	}
	enc.WriteUint64(16384000)
	enc.WriteInt32(8)
	enc.WriteInt32(3200)
	enc.WriteInt32(1)
	enc.WriteInt32(1)
	enc.WriteInt32(4)
	enc.WriteInt32(2)
	payload := enc.Bytes()
	if len(payload) != 160 {
		t.Fatalf("expected 160-byte wire payload, got %d", len(payload))
	}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()
	go runSingleNodeInfoServer(t, sConn, payload)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cli, err := NewClientFromConn(ctx, cConn, "qemu:///system", false)
	if err != nil {
		t.Fatalf("NewClientFromConn failed: %v", err)
	}
	defer cli.Close()

	ni, err := cli.GetNodeInfo(ctx)
	if err != nil {
		t.Fatalf("GetNodeInfo failed: %v", err)
	}
	if ni.Model != "x86_64" {
		t.Fatalf("expected Model=x86_64, got %q", ni.Model)
	}
	if ni.MemoryKiB != 16384000 {
		t.Fatalf("expected MemoryKiB=16384000, got %d", ni.MemoryKiB)
	}
	if ni.CPUs != 8 || ni.MHz != 3200 || ni.Nodes != 1 || ni.Sockets != 1 || ni.Cores != 4 || ni.Threads != 2 {
		t.Fatalf("unexpected NodeInfo topology: %+v", ni)
	}
}

func TestPhase89_W1_GetNodeInfoCompact64ByteFallback(t *testing.T) {
	enc := NewEncoder(64)
	var model [32]byte
	copy(model[:], "aarch64")
	enc.WriteFixedBytes(model[:])
	enc.WriteUint64(32768000)
	enc.WriteInt32(0) // topology fallback: 1*2*4*1 = 8
	enc.WriteInt32(2800)
	enc.WriteInt32(1)
	enc.WriteInt32(2)
	enc.WriteInt32(4)
	enc.WriteInt32(1)
	payload := enc.Bytes()
	if len(payload) != 64 {
		t.Fatalf("expected 64-byte compact payload, got %d", len(payload))
	}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()
	go runSingleNodeInfoServer(t, sConn, payload)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cli, err := NewClientFromConn(ctx, cConn, "qemu:///system", false)
	if err != nil {
		t.Fatalf("NewClientFromConn failed: %v", err)
	}
	defer cli.Close()

	ni, err := cli.GetNodeInfo(ctx)
	if err != nil {
		t.Fatalf("GetNodeInfo compact fallback failed: %v", err)
	}
	if ni.Model != "aarch64" || ni.MemoryKiB != 32768000 || ni.CPUs != 8 {
		t.Fatalf("unexpected fallback NodeInfo: %+v", ni)
	}
}
