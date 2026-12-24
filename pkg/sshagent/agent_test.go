package sshagent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"myterm/pkg/sshagent"
)

func generateTestEd25519PEM(t *testing.T, passphrase string) ([]byte, ssh.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var blk *pem.Block
	if passphrase != "" {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "ops@myterm", []byte(passphrase))
	} else {
		blk, err = ssh.MarshalPrivateKey(priv, "ops@myterm")
	}
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	return pem.EncodeToMemory(blk), signer.PublicKey()
}

func TestVaultAgentLoadPurgeAndGuardedForwardApproval(t *testing.T) {
	va := sshagent.NewVaultAgent()
	pemBytes, pub := generateTestEd25519PEM(t, "vault-secret-123")

	fp, err := va.LoadPrivateKeyPEM("prod-bastion-key", pemBytes, []byte("vault-secret-123"), nil)
	if err != nil {
		t.Fatalf("LoadPrivateKeyPEM failed: %v", err)
	}
	if fp != ssh.FingerprintSHA256(pub) {
		t.Fatalf("unexpected fingerprint: got %s want %s", fp, ssh.FingerprintSHA256(pub))
	}
	if va.Count() != 1 {
		t.Fatalf("expected 1 loaded key, got %d", va.Count())
	}

	// Direct local Signers() works without prompting
	signers, err := va.Signers()
	if err != nil || len(signers) != 1 {
		t.Fatalf("local Signers failed: %v (len=%d)", err, len(signers))
	}

	// GuardedView denies remote signature when no approval callback or user rejects
	guarded := va.GuardedView("jump.corp.example:22")
	if _, err := guarded.Sign(pub, []byte("challenge-payload")); err == nil {
		t.Fatal("expected unapproved forwarded Sign to be rejected")
	}

	var capturedReq sshagent.SignApprovalRequest
	va.SetSignApprovalCallback(func(_ context.Context, req sshagent.SignApprovalRequest) (bool, error) {
		capturedReq = req
		return true, nil
	})
	sig, err := guarded.Sign(pub, []byte("challenge-payload"))
	if err != nil {
		t.Fatalf("expected approved forwarded Sign to succeed: %v", err)
	}
	if err := pub.Verify([]byte("challenge-payload"), sig); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
	if capturedReq.RemoteTarget != "jump.corp.example:22" || capturedReq.KeyFingerprint != fp {
		t.Fatalf("unexpected approval request metadata: %+v", capturedReq)
	}

	// GuardedView blocks remote key mutation attempts
	if err := guarded.RemoveAll(); err == nil {
		t.Fatal("expected remote RemoveAll over GuardedView to be prohibited")
	}
	if va.Count() != 1 {
		t.Fatal("key must remain intact after blocked remote RemoveAll")
	}

	// Workspace lock PurgeAll wipes all keys
	if err := va.PurgeAll(); err != nil {
		t.Fatalf("PurgeAll: %v", err)
	}
	if va.Count() != 0 {
		t.Fatalf("expected 0 keys after PurgeAll, got %d", va.Count())
	}
}

func TestExternalIdentityAgentDialAndFIDO2Detection(t *testing.T) {
	if !sshagent.IsHardwareSecurityKeyType("sk-ssh-ed25519@openssh.com") ||
		!sshagent.IsHardwareSecurityKeyType("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com") {
		t.Fatal("expected FIDO2 sk-* key types to be recognized")
	}
	if sshagent.IsHardwareSecurityKeyType("ssh-ed25519") {
		t.Fatal("standard ssh-ed25519 must not be flagged as hardware SK")
	}

	sockPath := filepath.Join(t.TempDir(), "custom-id-agent.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Skipf("unix socket listen unavailable: %v", err)
	}
	defer ln.Close()

	kr := agent.NewKeyring()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = kr.Add(agent.AddedKey{PrivateKey: priv, Comment: "ext-agent-key"})

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = agent.ServeAgent(kr, conn)
			}(c)
		}
	}()

	va := sshagent.NewVaultAgent()
	signers, closer := sshagent.CollectSigners(va, sockPath)
	defer closer.Close()
	if len(signers) != 1 {
		t.Fatalf("expected 1 signer from external IdentityAgent socket, got %d", len(signers))
	}
}
