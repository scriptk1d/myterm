package framer_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"myterm/pkg/framer"
	"myterm/pkg/protocol"
)

func TestCRC16ModbusAndCCITTVectors(t *testing.T) {
	// Standard Modbus RTU request: Slave=0x01, Func=0x03, Addr=0x0000, Count=0x000A -> CRC16-Modbus = 0xCDC5 (LE: C5 CD)
	modbusCodec, err := framer.NewChecksumCodec(framer.ChecksumOptions{Algo: framer.AlgoCRC16Modbus})
	if err != nil {
		t.Fatal(err)
	}
	req := []byte{0x01, 0x03, 0x00, 0x00, 0x00, 0x0A}
	framed := modbusCodec.Append(req)
	wantTrailer := []byte{0xC5, 0xCD}
	if !bytes.Equal(framed[len(req):], wantTrailer) {
		t.Fatalf("CRC16-Modbus got %X, want %X", framed[len(req):], wantTrailer)
	}
	res := modbusCodec.Verify(framed)
	if !res.Valid || !bytes.Equal(res.Payload, req) {
		t.Fatalf("CRC16-Modbus Verify failed: %+v", res)
	}

	// Corrupt 1 bit and verify mismatch detection.
	framed[2] ^= 0x01
	if modbusCodec.Verify(framed).Valid {
		t.Fatal("expected corrupted Modbus frame to fail CRC verification")
	}

	// Standard ASCII "123456789" check: CRC-16/CCITT-FALSE = 0x29B1 (BE: 29 B1)
	ccittCodec, err := framer.NewChecksumCodec(framer.ChecksumOptions{Algo: framer.AlgoCRC16CCITT})
	if err != nil {
		t.Fatal(err)
	}
	sum := ccittCodec.Compute([]byte("123456789"))
	if !bytes.Equal(sum, []byte{0x29, 0xB1}) {
		t.Fatalf("CRC16-CCITT-FALSE(123456789) got %X, want 29B1", sum)
	}
}

func TestLengthFieldSplitterWithMagicResyncAndEndianness(t *testing.T) {
	// Frame layout: [0xAA, 0x55] (2B magic) + [Cmd 1B] + [PayloadLen 2B Little-Endian] + [Payload N] + [CRC16 2B]
	// LengthFieldOffset = 3, LengthFieldBytes = 2, LengthAdjustment = +2 (for trailing 2-byte CRC).
	sp, err := framer.NewLengthFieldSplitter(framer.LengthFieldConfig{
		MagicHeader:       []byte{0xAA, 0x55},
		LengthFieldOffset: 3,
		LengthFieldBytes:  2,
		ByteOrder:         binary.LittleEndian,
		LengthAdjustment:  2,
	})
	if err != nil {
		t.Fatal(err)
	}

	crc, _ := framer.NewChecksumCodec(framer.ChecksumOptions{Algo: framer.AlgoCRC16Modbus})
	buildPacket := func(cmd byte, body []byte) []byte {
		hdr := make([]byte, 5+len(body))
		hdr[0], hdr[1], hdr[2] = 0xAA, 0x55, cmd
		binary.LittleEndian.PutUint16(hdr[3:5], uint16(len(body)))
		copy(hdr[5:], body)
		return crc.Append(hdr)
	}

	pkt1 := buildPacket(0x10, []byte("FPGA-REG-READ"))
	pkt2 := buildPacket(0x20, []byte{0xDE, 0xAD, 0xBE, 0xEF})

	// Inject 3 bytes of line noise before pkt1, then split across arbitrary 4-byte TCP/UART fragments!
	stream := append([]byte{0xFF, 0x00, 0xAA}, pkt1...)
	stream = append(stream, pkt2...)

	var got [][]byte
	for i := 0; i < len(stream); i += 4 {
		end := i + 4
		if end > len(stream) {
			end = len(stream)
		}
		got = append(got, sp.Feed(stream[i:end])...)
	}

	if len(got) != 2 {
		t.Fatalf("expected 2 reassembled frames, got %d", len(got))
	}
	if !bytes.Equal(got[0], pkt1) || !bytes.Equal(got[1], pkt2) {
		t.Fatalf("reassembled frames mismatch")
	}
	if sp.ResyncDroppedBytes() != 3 {
		t.Fatalf("expected 3 resync dropped noise bytes, got %d", sp.ResyncDroppedBytes())
	}
}

func TestDelimiterAndSLIPSplitters(t *testing.T) {
	delimSp, err := framer.NewDelimiterSplitter(framer.DelimiterConfig{
		Delimiter: []byte("\r\n"),
		DropEmpty: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	chunks := delimSp.Feed([]byte("AT+GMR\r"))
	if len(chunks) != 0 {
		t.Fatalf("premature emit before full CRLF: %v", chunks)
	}
	chunks = delimSp.Feed([]byte("\n\r\nOK\r\n"))
	if len(chunks) != 2 || string(chunks[0]) != "AT+GMR" || string(chunks[1]) != "OK" {
		t.Fatalf("unexpected delimiter frames: %q", chunks)
	}

	// SLIP roundtrip with embedded 0xC0 and 0xDB bytes.
	raw := []byte{0x01, 0xC0, 0x02, 0xDB, 0x03}
	wire := framer.EncodeSLIP(raw)
	slipSp := framer.NewSLIPSplitter(1024)
	decoded := slipSp.Feed(wire)
	if len(decoded) != 1 || !bytes.Equal(decoded[0], raw) {
		t.Fatalf("SLIP roundtrip failed: got %X, want %X", decoded, raw)
	}
}

func TestEndToEndRawTCPWithIdleTimeoutAndCRC32Pipeline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Build Pipeline declaratively via BuildFromConfig: 25ms IdleTimeout + CRC32-IEEE auto-append & strip.
	pipe, err := framer.BuildFromConfig(protocol.ConfigMap{
		"framer_mode":    "idle_timeout",
		"idle_timeout":   "25ms",
		"crc_algo":       "crc32-ieee",
		"auto_append_tx": true,
		"verify_rx":      true,
		"strip_crc_rx":   true,
	})
	if err != nil {
		t.Fatalf("BuildFromConfig failed: %v", err)
	}

	reg := protocol.NewDefaultRegistry()
	srvSess, err := reg.OpenURI(ctx, "tcp-listen://127.0.0.1:0", protocol.WithFrameSplitter(pipe))
	if err != nil {
		t.Fatalf("open server failed: %v", err)
	}
	defer srvSess.Close()

	listenAddr := srvSess.(protocol.ServerSession).ListenAddr()
	cliSess, err := reg.OpenURI(ctx, "tcp://"+listenAddr, protocol.WithFrameSplitter(pipe))
	if err != nil {
		t.Fatalf("open client failed: %v", err)
	}
	defer cliSess.Close()

	// Client sends raw payload; Pipeline automatically appends 4-byte CRC32-IEEE on wire.
	payload := []byte("MODBUS-IDLE-FRAME-PAYLOAD")
	if err := cliSess.(protocol.PacketSession).SendFrame(ctx, payload, protocol.SendOptions{}); err != nil {
		t.Fatalf("client SendFrame failed: %v", err)
	}

	// Server waits for 25ms silence gap, asynchronously emits frame, verifies CRC32, and strips trailer!
	srvPkt := srvSess.(protocol.PacketSession)
	for {
		f, err := srvPkt.RecvFrame(ctx)
		if err != nil {
			t.Fatalf("server RecvFrame failed: %v", err)
		}
		if f.Direction == protocol.DirRX {
			if f.Meta["crc_status"] != "ok" || f.Meta["crc_algo"] != "crc32-ieee" {
				t.Fatalf("expected verified crc32-ieee meta, got %+v", f.Meta)
			}
			if !bytes.Equal(f.Payload, payload) {
				t.Fatalf("payload mismatch after CRC strip: got %q, want %q", f.Payload, payload)
			}
			break
		}
	}
}
