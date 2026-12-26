// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

package transfer

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pin/tftp/v3"
)

func pickFreeUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	return addr
}

func TestEmbeddedTFTPReadOnlyAndTraversalGuard(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("tftp-payload-p89"), 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}

	srv := NewEmbeddedTFTPServer(nil)
	listenAddr := pickFreeUDPAddr(t)
	if err := srv.Start(listenAddr, root, false); err != nil {
		t.Fatalf("start tftp: %v", err)
	}
	defer srv.Stop()

	running, addr, gotRoot := srv.Status()
	if !running || gotRoot == "" || addr == "" {
		t.Fatalf("unexpected status: running=%v addr=%q root=%q", running, addr, gotRoot)
	}

	cli, err := tftp.NewClient(addr)
	if err != nil {
		t.Fatalf("tftp client: %v", err)
	}
	cli.SetTimeout(2 * time.Second)

	// 1. Valid RRQ download succeeds.
	wt, err := cli.Receive("hello.txt", "octet")
	if err != nil {
		t.Fatalf("receive hello.txt: %v", err)
	}
	var out bytes.Buffer
	if _, err := wt.WriteTo(&out); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	if out.String() != "tftp-payload-p89" {
		t.Fatalf("unexpected payload: %q", out.String())
	}

	// 2. Traversal RRQ must fail.
	if _, err := cli.Receive("../../etc/passwd", "octet"); err == nil {
		t.Fatalf("expected path traversal RRQ to be rejected")
	}

	// 3. Read-only mode must reject WRQ.
	if rf, err := cli.Send("new.txt", "octet"); err == nil {
		if _, wErr := rf.ReadFrom(bytes.NewReader([]byte("nope"))); wErr == nil {
			t.Fatalf("expected WRQ in read-only mode to be rejected")
		}
	}
}
