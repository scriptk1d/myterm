package sshagent_test

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/crypto/ssh/agent"

	"myterm/pkg/sshagent"
)

func TestVaultAgentLocalSocketServerPermissionsAndSign(t *testing.T) {
	va := sshagent.NewVaultAgent()
	pemBytes, pub := generateTestEd25519PEM(t, "")
	if _, err := va.LoadPrivateKeyPEM("local-cli-key", pemBytes, nil, nil); err != nil {
		t.Fatalf("LoadPrivateKeyPEM: %v", err)
	}

	sockPath := filepath.Join(t.TempDir(), "myterm-local-agent.sock")
	srv, err := va.StartLocalSocketServer(sockPath, false)
	if err != nil {
		t.Skipf("local unix socket unavailable: %v", err)
	}
	defer srv.Close()

	if runtime.GOOS != "windows" {
		st, err := os.Stat(sockPath)
		if err != nil {
			t.Fatalf("Stat(%s): %v", sockPath, err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected strict 0600 socket permissions, got %o", perm)
		}
	}

	conn, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatalf("Dial(%s): %v", srv.SocketPath(), err)
	}
	defer conn.Close()

	cli := agent.NewClient(conn)
	keys, err := cli.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("agent client List failed: len=%d err=%v", len(keys), err)
	}
	sig, err := cli.Sign(pub, []byte("git-push-auth-challenge"))
	if err != nil {
		t.Fatalf("agent client Sign failed: %v", err)
	}
	if err := pub.Verify([]byte("git-push-auth-challenge"), sig); err != nil {
		t.Fatalf("Verify signature failed: %v", err)
	}

	// Purging VaultAgent and disconnecting active clients must immediately prevent further key access
	_ = va.PurgeAll()
	srv.DisconnectActiveClients()

	conn2, err := net.Dial("unix", srv.SocketPath())
	if err != nil {
		t.Fatalf("Dial after purge: %v", err)
	}
	defer conn2.Close()
	keysAfter, err := agent.NewClient(conn2).List()
	if err != nil || len(keysAfter) != 0 {
		t.Fatalf("expected 0 keys after PurgeAll, got %d (err=%v)", len(keysAfter), err)
	}
}
