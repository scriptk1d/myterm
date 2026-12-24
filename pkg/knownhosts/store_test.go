package knownhosts_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/knownhosts"
)

func genSSHPubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestKnownHostsTOFUInterceptsMITMAndSupportsTrustReplacement(t *testing.T) {
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	store := knownhosts.NewStore(khPath, knownhosts.PolicyTOFU)

	keyA := genSSHPubKey(t)
	keyB := genSSHPubKey(t)

	// 1. First connection to 10.0.0.9:2222 -> trusted via TOFU and saved to disk
	if err := store.Verify("10.0.0.9:2222", keyA); err != nil {
		t.Fatalf("first-use TOFU Verify failed: %v", err)
	}
	// Repeat connection with same key -> succeeds cleanly
	if err := store.Verify("10.0.0.9:2222", keyA); err != nil {
		t.Fatalf("repeat Verify with keyA failed: %v", err)
	}

	// 2. Host presents DIFFERENT keyB -> MUST block with *KeyMismatchError!
	err := store.Verify("10.0.0.9:2222", keyB)
	var mismatch *knownhosts.KeyMismatchError
	if !errors.As(err, &mismatch) || mismatch.IsUnknownHost {
		t.Fatalf("expected KeyMismatchError on key rotation/MITM, got %v", err)
	}

	// 3. User reviews fingerprints and explicitly calls TrustAndReplaceKey -> keyB now succeeds!
	if err := store.TrustAndReplaceKey(mismatch.NormalizedHost, mismatch.PresentedAuthorized); err != nil {
		t.Fatalf("TrustAndReplaceKey failed: %v", err)
	}
	if err := store.Verify("10.0.0.9:2222", keyB); err != nil {
		t.Fatalf("Verify after TrustAndReplaceKey failed: %v", err)
	}

	entries, err := store.List()
	if err != nil || len(entries) != 1 || entries[0].HostPattern != "[10.0.0.9]:2222" {
		t.Fatalf("unexpected List entries: err=%v entries=%+v", err, entries)
	}
}
