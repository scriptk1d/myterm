/**
 * @file keyring_test.go
 * @brief Unit tests for keyring generators, KeePass round-trip conversion, and multi-source Manager.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keyring

import (
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/keepass"
)

func TestGeneratePassword(t *testing.T) {
	pw, entropy, err := GeneratePassword(PasswordGenOptions{
		Length:           24,
		UseUpper:         true,
		UseLower:         true,
		UseDigits:        true,
		UseSymbols:       true,
		ExcludeAmbiguous: true,
	})
	if err != nil {
		t.Fatalf("GeneratePassword failed: %v", err)
	}
	if len(pw) != 24 {
		t.Fatalf("expected length 24, got %d", len(pw))
	}
	if entropy < 100 {
		t.Fatalf("expected high entropy, got %.2f", entropy)
	}
	for _, bad := range ambiguousChars {
		if strings.ContainsRune(pw, bad) {
			t.Fatalf("generated password contains ambiguous char %q: %s", bad, pw)
		}
	}
	rep := EvaluatePasswordStrength(pw)
	if rep.Tier != "excellent" {
		t.Fatalf("expected excellent tier for 24-char mixed password, got %q (%.1f bits)", rep.Tier, rep.Bits)
	}

	if _, _, err := GeneratePassword(PasswordGenOptions{Length: 4}); err == nil {
		t.Fatal("expected error for length < 6")
	}
}

func TestGeneratePassphrase(t *testing.T) {
	if len(passphraseWordlist) < 512 {
		t.Fatalf("expected at least 512 words in wordlist, got %d", len(passphraseWordlist))
	}
	seen := make(map[string]bool, len(passphraseWordlist))
	for _, w := range passphraseWordlist {
		if seen[w] {
			t.Fatalf("duplicate word in passphraseWordlist: %q", w)
		}
		seen[w] = true
	}

	phrase, entropy, err := GeneratePassphrase(PassphraseOptions{
		Words:       6,
		Separator:   "-",
		TitleCase:   true,
		AppendDigit: true,
	})
	if err != nil {
		t.Fatalf("GeneratePassphrase failed: %v", err)
	}
	parts := strings.Split(phrase, "-")
	if len(parts) != 6 {
		t.Fatalf("expected 6 words, got %d in %q", len(parts), phrase)
	}
	if entropy < 50 {
		t.Fatalf("expected >=50 bits entropy, got %.2f", entropy)
	}
}

func TestGenerateSSHKeyEntryAllAlgorithms(t *testing.T) {
	algos := []struct {
		algo      string
		wantShort string
	}{
		{"ed25519", "ED25519"},
		{"ecdsa-p256", "ECDSA"},
		{"ecdsa-p384", "ECDSA"},
		{"rsa-2048", "RSA"},
	}
	for _, tc := range algos {
		t.Run(tc.algo, func(t *testing.T) {
			priv, pub, fp, short, err := GenerateSSHKeyEntry(tc.algo, "ops@myterm", "passphrase123")
			if err != nil {
				t.Fatalf("GenerateSSHKeyEntry(%s) failed: %v", tc.algo, err)
			}
			if !strings.Contains(priv, "OPENSSH PRIVATE KEY") {
				t.Fatalf("unexpected private PEM for %s", tc.algo)
			}
			if !strings.HasSuffix(pub, "ops@myterm") {
				t.Fatalf("unexpected public key comment: %q", pub)
			}
			if !strings.HasPrefix(fp, "SHA256:") {
				t.Fatalf("unexpected fingerprint: %q", fp)
			}
			if short != tc.wantShort {
				t.Fatalf("unexpected shortAlgo: got %q, want %q", short, tc.wantShort)
			}
		})
	}
}

func TestGenerateAPITokenAndTOTP(t *testing.T) {
	hexTok, err := GenerateAPIToken("mt_", 16, "hex")
	if err != nil || !strings.HasPrefix(hexTok, "mt_") || len(hexTok) != 3+32 {
		t.Fatalf("hex token invalid: err=%v tok=%q", err, hexTok)
	}
	b64Tok, err := GenerateAPIToken("tok_", 24, "base64url")
	if err != nil || !strings.HasPrefix(b64Tok, "tok_") {
		t.Fatalf("base64url token invalid: err=%v tok=%q", err, b64Tok)
	}
	secret, uri, err := GenerateTOTPSecret("myterm", "admin@example.com")
	if err != nil {
		t.Fatalf("GenerateTOTPSecret failed: %v", err)
	}
	if len(secret) < 20 || !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("invalid TOTP output: secret=%q uri=%q", secret, uri)
	}
}

func TestManagerKDBXRoundTripAndMatching(t *testing.T) {
	dir := t.TempDir()
	kdbxPath := filepath.Join(dir, "exported.kdbx")

	mgr := NewManager()
	privPEM, pubLine, fp, _, err := GenerateSSHKeyEntry("ed25519", "prod@myterm", "")
	if err != nil {
		t.Fatalf("GenerateSSHKeyEntry: %v", err)
	}

	sshEnt := mgr.UpsertBuiltin(Entry{
		Folder:         "Production/SSH",
		Title:          "prod-bastion",
		Kind:           KindSSHKey,
		Username:       "ops",
		PrivateKeyPEM:  privPEM,
		PublicKeyLine:  pubLine,
		KeyFingerprint: fp,
		TOTPSecret:     "JBSWY3DPEHPK3PXP",
		HostPattern:    "ssh://bastion.prod.example:22",
		Tags:           []string{"prod", "ssh"},
	})
	mgr.UpsertBuiltin(Entry{
		Folder:      "Cloud/API",
		Title:       "s3-writer",
		Kind:        KindAPIToken,
		AccessKeyID: "AKIA123456",
		SecretKey:   "secret-key-xyz",
		Tags:        []string{"s3"},
	})

	opts := keepass.SaveOptions{
		Cipher:         keepass.CipherChaCha20,
		KDF:            keepass.KDFArgon2d,
		Compression:    true,
		InnerStreamID:  keepass.InnerStreamChaCha20,
		Argon2Memory:   64 * 1024,
		Argon2Iters:    2,
		Argon2Parallel: 2,
	}
	creds := keepass.NewPasswordCredentials("vault-export-pass")
	if err := mgr.ExportBuiltinToKDBX(kdbxPath, "myterm-export", creds, opts); err != nil {
		t.Fatalf("ExportBuiltinToKDBX failed: %v", err)
	}

	mgr2 := NewManager()
	src, err := mgr2.MountKDBX("ext1", "", kdbxPath)
	if err != nil {
		t.Fatalf("MountKDBX failed: %v", err)
	}
	if src.Unlocked {
		t.Fatal("newly mounted vault must start locked")
	}
	if src.KDF != string(keepass.KDFArgon2d) || src.Cipher != string(keepass.CipherChaCha20) {
		t.Fatalf("unexpected header metadata: %+v", src)
	}

	unlocked, err := mgr2.UnlockKDBX("ext1", creds)
	if err != nil {
		t.Fatalf("UnlockKDBX failed: %v", err)
	}
	if !unlocked.Unlocked || unlocked.EntryCount != 2 {
		t.Fatalf("unexpected unlocked state: %+v", unlocked)
	}

	got, ok := mgr2.Lookup(sshEnt.ID)
	if !ok {
		t.Fatalf("Lookup failed for exported entry ID %s", sshEnt.ID)
	}
	if strings.TrimSpace(got.PrivateKeyPEM) != strings.TrimSpace(privPEM) || got.TOTPSecret != "JBSWY3DPEHPK3PXP" || got.Folder != "Production/SSH" {
		t.Fatalf("round-trip entry mismatch: %+v", got)
	}
	if got.CreatedAt.Year() < 2020 {
		t.Fatalf("round-trip CreatedAt overflowed: %v", got.CreatedAt)
	}

	matches := mgr2.MatchForHost("bastion.prod.example", "ops", "ssh")
	if len(matches) != 1 || matches[0].ID != sshEnt.ID {
		t.Fatalf("MatchForHost returned unexpected results: %+v", matches)
	}

	if err := mgr2.LockKDBX("ext1"); err != nil {
		t.Fatalf("LockKDBX failed: %v", err)
	}
	if _, ok := mgr2.Lookup(sshEnt.ID); ok {
		t.Fatal("locked vault entries must not be returned by Lookup")
	}

	imported, err := mgr2.ImportKDBXIntoBuiltin(kdbxPath, creds)
	if err != nil || imported != 2 {
		t.Fatalf("ImportKDBXIntoBuiltin failed: count=%d err=%v", imported, err)
	}
	if gotBuiltin := mgr2.ListAll("bastion", KindSSHKey); len(gotBuiltin) != 1 {
		t.Fatalf("expected 1 imported SSH entry, got %d", len(gotBuiltin))
	}
}
