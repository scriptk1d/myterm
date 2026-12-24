package transfer_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"myterm/pkg/transfer"
)

func TestZModemMultiFileSendAndReceiveWithEscapedControlBytes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Build binary payload exercising every tricky ZMODEM control byte: ZDLE(0x18), XON(0x11), XOFF(0x13), CR(0x0D), 0x7F, 0xFF, and "**\x18B00"
	tricky := make([]byte, 19500)
	for i := range tricky {
		tricky[i] = byte((i * 37) & 0xff)
	}
	copy(tricky[100:], []byte("**\x18B00\x18\x11\x13\x91\x93\x0d\x8d\x7f\xff"))

	emptyPayload := []byte{}

	srcDir := t.TempDir()
	dstDir := t.TempDir()

	f1Path := filepath.Join(srcDir, "firmware-edge.bin")
	f2Path := filepath.Join(srcDir, "empty-marker.txt")
	if err := os.WriteFile(f1Path, tricky, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2Path, emptyPayload, 0644); err != nil {
		t.Fatal(err)
	}

	uploadFiles, err := transfer.OpenZModemUploadFiles([]string{f1Path, f2Path})
	if err != nil {
		t.Fatalf("OpenZModemUploadFiles: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accCh := make(chan net.Conn, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr == nil {
			accCh <- c
		}
	}()
	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c2 := <-accCh
	defer c1.Close()
	defer c2.Close()
	go func() {
		<-ctx.Done()
		_ = c1.Close()
		_ = c2.Close()
	}()

	sendErrCh := make(chan error, 1)
	go func() {
		err := transfer.SendZModem(ctx, c1, uploadFiles, false, 0, nil)
		_ = c1.Close()
		sendErrCh <- err
	}()

	saved, rxErr := transfer.ReceiveZModem(ctx, c2, dstDir, false, nil)
	if rxErr != nil {
		t.Fatalf("ReceiveZModem failed: %v", rxErr)
	}
	if sErr := <-sendErrCh; sErr != nil {
		t.Fatalf("SendZModem failed: %v", sErr)
	}

	if len(saved) != 2 {
		t.Fatalf("expected 2 received files, got %d: %v", len(saved), saved)
	}

	got1, err := os.ReadFile(filepath.Join(dstDir, "firmware-edge.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got1, tricky) {
		t.Fatalf("firmware-edge.bin payload mismatch (len got=%d want=%d)", len(got1), len(tricky))
	}

	got2, err := os.ReadFile(filepath.Join(dstDir, "empty-marker.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got2) != 0 {
		t.Fatalf("expected 0-byte empty-marker.txt, got %d bytes", len(got2))
	}
}
