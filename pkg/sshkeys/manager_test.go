package sshkeys_test

import (
	"os"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/sshkeys"
)

func TestGenerateScanAndAuthorizedKeysDeployCommand(t *testing.T) {
	dir := t.TempDir()

	// 1. Generate unencrypted Ed25519 key pair
	k1, err := sshkeys.GenerateKeyPair(dir, "id_ed25519_ops", sshkeys.AlgoEd25519, "ops@myterm", "", false)
	if err != nil {
		t.Fatalf("GenerateKeyPair ed25519: %v", err)
	}
	if k1.ShortAlgo != "ED25519" || !strings.HasPrefix(k1.Fingerprint, "SHA256:") || k1.Encrypted {
		t.Fatalf("unexpected ed25519 KeyInfo: %+v", k1)
	}

	// 2. Generate passphrase-protected ECDSA P-256 key pair
	k2, err := sshkeys.GenerateKeyPair(dir, "id_ecdsa_prod", sshkeys.AlgoECDSAP256, "prod@myterm", "s3cr3t-pass!", false)
	if err != nil {
		t.Fatalf("GenerateKeyPair ecdsa-p256: %v", err)
	}
	if !k2.Encrypted {
		t.Fatal("expected passphrase-protected key to report Encrypted=true")
	}
	rawPEM, err := os.ReadFile(k2.PrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, pErr := ssh.ParsePrivateKeyWithPassphrase(rawPEM, []byte("s3cr3t-pass!")); pErr != nil {
		t.Fatalf("ParsePrivateKeyWithPassphrase failed: %v", pErr)
	}

	// 3. ScanDir discovers both keys cleanly and ignores known_hosts / config
	_ = os.WriteFile(dir+"/known_hosts", []byte("localhost ssh-ed25519 AAAAC3...\n"), 0644)
	found, err := sshkeys.ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(found) != 2 {
		t.Fatalf("expected 2 discovered keys, got %d: %+v", len(found), found)
	}

	// 4. BuildAuthorizedKeysDeployCommand validates and base64-armors public key
	deployCmd, err := sshkeys.BuildAuthorizedKeysDeployCommand(k1.AuthorizedLine)
	if err != nil {
		t.Fatalf("BuildAuthorizedKeysDeployCommand: %v", err)
	}
	if !strings.Contains(deployCmd, "chmod 700 ~/.ssh") || !strings.Contains(deployCmd, "chmod 600 ~/.ssh/authorized_keys") {
		t.Fatalf("unexpected deploy command: %s", deployCmd)
	}
}
