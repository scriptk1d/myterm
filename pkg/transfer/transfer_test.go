package transfer_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/transfer"
	"myterm/pkg/vault"
)

func TestYModemFirmwareTransferHandshake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Create bidirectional in-memory serial pipe between sender and simulated YModem bootloader receiver
	senderConn, receiverConn := net.Pipe()
	defer senderConn.Close()
	defer receiverConn.Close()

	firmware := bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF, 0x42}, 300) // 1500 bytes (2 x 1024B YModem STX blocks)
	rxDone := make(chan []byte, 1)

	go func() {
		// Simulated YModem receiver:
		// 1. Send 'C' -> read Block 0 (133 bytes) -> send ACK + 'C'
		_, _ = receiverConn.Write([]byte{'C'})
		blk0 := make([]byte, 133)
		if _, err := io.ReadFull(receiverConn, blk0); err != nil {
			return
		}
		_, _ = receiverConn.Write([]byte{0x06, 'C'})

		var assembled []byte
		buf := make([]byte, 1029)
		for {
			var hdr [1]byte
			if _, err := io.ReadFull(receiverConn, hdr[:]); err != nil {
				return
			}
			if hdr[0] == 0x04 { // EOT
				_, _ = receiverConn.Write([]byte{0x06, 'C'})
				// Read final empty Block 0
				_, _ = io.ReadFull(receiverConn, blk0)
				_, _ = receiverConn.Write([]byte{0x06})
				rxDone <- assembled[:len(firmware)]
				return
			}
			// STX (0x02) -> remaining 1028 bytes (seq, ~seq, 1024 data, 2B CRC)
			if _, err := io.ReadFull(receiverConn, buf[:1028]); err != nil {
				return
			}
			assembled = append(assembled, buf[2:1026]...)
			_, _ = receiverConn.Write([]byte{0x06})
		}
	}()

	err := transfer.SendXYModem(ctx, senderConn, transfer.VariantYModem, "afdx_core.bit", firmware, nil)
	if err != nil {
		t.Fatalf("SendXYModem failed: %v", err)
	}

	got := <-rxDone
	if !bytes.Equal(got, firmware) {
		t.Fatalf("YModem received payload mismatch: len=%d vs %d", len(got), len(firmware))
	}
}

func TestEmbeddedTFTPServerAndTFTPClientDriver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rootDir := t.TempDir()
	wantData := []byte("UBOOT-KERNEL-IMAGE-PAYLOAD-2026")
	if err := os.WriteFile(filepath.Join(rootDir, "uImage"), wantData, 0644); err != nil {
		t.Fatal(err)
	}

	// Pick free UDP port
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	srv := transfer.NewEmbeddedTFTPServer(nil)
	if err := srv.Start(addr, rootDir, true); err != nil {
		t.Fatalf("EmbeddedTFTPServer.Start failed: %v", err)
	}
	defer srv.Stop()

	reg := protocol.NewDefaultRegistry()
	sess, err := reg.OpenURI(ctx, "tftp://"+addr)
	if err != nil {
		t.Fatalf("open tftp driver failed: %v", err)
	}
	defer sess.Close()
	vfs := sess.(protocol.VFSSession)

	// 1. TFTP RRQ Download
	rc, err := vfs.OpenReader(ctx, "/uImage", 0)
	if err != nil {
		t.Fatalf("tftp OpenReader: %v", err)
	}
	downloaded, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(downloaded, wantData) {
		t.Fatalf("tftp download mismatch: got %q (err=%v)", downloaded, err)
	}

	// 2. TFTP WRQ Upload
	uploadBytes := []byte("FPGA-BITSTREAM-UPLOAD-OK")
	wc, err := vfs.OpenWriter(ctx, "/top.bit", protocol.WriteOptions{TotalSize: int64(len(uploadBytes))})
	if err != nil {
		t.Fatalf("tftp OpenWriter: %v", err)
	}
	if _, err := wc.Write(uploadBytes); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}

	onDisk, err := os.ReadFile(filepath.Join(rootDir, "top.bit"))
	if err != nil || !bytes.Equal(onDisk, uploadBytes) {
		t.Fatalf("tftp uploaded file mismatch: got %q (err=%v)", onDisk, err)
	}
}

func TestVaultAES256GCMRoundtrip(t *testing.T) {
	vPath := filepath.Join(t.TempDir(), "vault.json")
	orig := vault.Payload{
		ThemeName: "Dracula",
		Bookmarks: []vault.StoredBookmark{
			{ID: "1", Name: "Prod", URI: "ssh://root:s3cr3t@10.0.0.5:22"},
		},
		QuickCommands: []vault.QuickCommand{
			{ID: "q1", Label: "Ping", Payload: "01 03", IsHex: true},
		},
	}

	if err := vault.Save(vPath, "MasterKey#2026", orig); err != nil {
		t.Fatalf("vault.Save failed: %v", err)
	}

	// Wrong password must fail with ErrPasswordRequired
	if _, enc, err := vault.Load(vPath, "wrong-pass"); !enc || err == nil {
		t.Fatal("expected AES-GCM decryption failure with wrong password")
	}

	// Correct password restores full payload
	loaded, enc, err := vault.Load(vPath, "MasterKey#2026")
	if err != nil || !enc {
		t.Fatalf("vault.Load failed: %v", err)
	}
	if loaded.ThemeName != "Dracula" || len(loaded.Bookmarks) != 1 || loaded.Bookmarks[0].URI != orig.Bookmarks[0].URI {
		t.Fatalf("loaded vault mismatch: %+v", loaded)
	}
}
