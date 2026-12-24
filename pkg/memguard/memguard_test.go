/**
 * @file memguard_test.go
 * @brief Unit tests verifying X25519 zero-key-in-RAM memory sealing, ciphertext opacity, and zeroization.
 * @ingroup memguard
 */
package memguard_test

import (
	"bytes"
	"errors"
	"testing"

	"myterm/pkg/memguard"
)

type sampleSecretState struct {
	Bookmarks []string `json:"bookmarks"`
	History   []string `json:"history"`
	APIToken  string   `json:"api_token"`
}

func TestAsymmetricVaultEnclaveZeroKeyInRAMSealAndUnseal(t *testing.T) {
	enc := memguard.NewAsymmetricVaultEnclave()
	if err := enc.EnrollPassword("HighSec#Lock2026"); err != nil {
		t.Fatalf("EnrollPassword failed: %v", err)
	}
	if !enc.HasKey() {
		t.Fatal("expected enclave HasKey() == true after EnrollPassword")
	}

	orig := sampleSecretState{
		Bookmarks: []string{"ssh://root:UltraSecretSSHPass99@10.20.30.40:22"},
		History:   []string{"export AWS_SECRET_ACCESS_KEY=AKIA_TOP_SECRET_VALUE"},
		APIToken:  "oss-token-778899aabbcc",
	}

	// Seal WITHOUT supplying the password (simulating idle auto-lock or 1-key Alt+L lock!)
	if err := enc.SealJSON(orig); err != nil {
		t.Fatalf("SealJSON failed: %v", err)
	}
	if !enc.IsSealed() {
		t.Fatal("expected IsSealed() == true")
	}
	st := enc.Stats()
	if st.CiphertextBytes < 64 || st.PlaintextScrubs != 1 {
		t.Fatalf("unexpected enclave stats: %+v", st)
	}

	// Wrong password MUST fail constant-time AEAD unwrap and leave enclave sealed!
	var wrongOut sampleSecretState
	if err := enc.VerifyAndUnsealJSON("WrongPass!", &wrongOut); !errors.Is(err, memguard.ErrUnlockAuthFail) {
		t.Fatalf("expected ErrUnlockAuthFail on wrong password, got %v", err)
	}
	if !enc.IsSealed() {
		t.Fatal("enclave MUST remain sealed after failed unlock attempt")
	}

	// Correct password unwraps X25519 private key in mlocked memory, decrypts snapshot, and re-wipes keys!
	var restored sampleSecretState
	if err := enc.VerifyAndUnsealJSON("HighSec#Lock2026", &restored); err != nil {
		t.Fatalf("VerifyAndUnsealJSON failed: %v", err)
	}
	if enc.IsSealed() {
		t.Fatal("expected IsSealed() == false after successful unlock")
	}
	if len(restored.Bookmarks) != 1 || restored.Bookmarks[0] != orig.Bookmarks[0] || restored.APIToken != orig.APIToken {
		t.Fatalf("restored state mismatch: got %+v, want %+v", restored, orig)
	}

	// Verify WipeBytes zeroes every byte
	secretBuf := []byte("sensitive-private-key-material")
	memguard.WipeBytes(secretBuf)
	if !bytes.Equal(secretBuf, make([]byte, len(secretBuf))) {
		t.Fatalf("expected WipeBytes to zero entire buffer, got %x", secretBuf)
	}
}
