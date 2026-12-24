package vault_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/vault"
)

func TestVaultV2AuthenticatedEncryptionInspectAndSecureWipe(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "vault.json")
	maskTrue := true
	payload := vault.Payload{
		Bookmarks: []vault.StoredBookmark{
			{
				ID:          "bm-1",
				Name:        "Prod Bastion",
				Group:       "SSH",
				URI:         "ssh://ops:TopSecretPass@10.20.30.40:22",
				DefaultMode: "vt",
			},
		},
		CommandHistory: []string{"kubectl get nodes"},
		ThemeName:      "Dracula",
		Language:       "zh-CN",
		Settings: &vault.AppSettings{
			KDFProfile:          "paranoid",
			MaskCredentialsInUI: &maskTrue,
			AutoLockMinutes:     15,
		},
	}

	if err := vault.Save(tmp, "Master#Key!2026", payload); err != nil {
		t.Fatalf("vault.Save failed: %v", err)
	}

	meta, err := vault.InspectFile(tmp)
	if err != nil {
		t.Fatalf("InspectFile failed: %v", err)
	}
	if !meta.Exists || !meta.Encrypted || meta.Version != 2 || meta.KDFIters != vault.KDFParanoidIterations || len(meta.SHA256Short) != 16 {
		t.Fatalf("unexpected vault file metadata: %+v", meta)
	}

	// Ensure raw file on disk contains zero plaintext secrets
	rawDisk, _ := os.ReadFile(tmp)
	if strings.Contains(string(rawDisk), "TopSecretPass") || strings.Contains(string(rawDisk), "Prod Bastion") {
		t.Fatal("plaintext leaked onto encrypted vault.json disk file!")
	}

	// Wrong or empty password must fail with ErrPasswordRequired
	if _, _, err := vault.Load(tmp, ""); !errors.Is(err, vault.ErrPasswordRequired) {
		t.Fatalf("expected ErrPasswordRequired on empty password, got %v", err)
	}
	if _, _, err := vault.Load(tmp, "wrong-password"); !errors.Is(err, vault.ErrPasswordRequired) {
		t.Fatalf("expected ErrPasswordRequired on wrong password, got %v", err)
	}

	// Correct password decrypts cleanly
	got, enc, err := vault.Load(tmp, "Master#Key!2026")
	if err != nil || !enc {
		t.Fatalf("vault.Load failed: enc=%v err=%v", enc, err)
	}
	if len(got.Bookmarks) != 1 || got.Bookmarks[0].URI != "ssh://ops:TopSecretPass@10.20.30.40:22" {
		t.Fatalf("decrypted bookmark mismatch: %+v", got.Bookmarks)
	}
	if got.Settings == nil || got.Settings.AutoLockMinutes != 15 {
		t.Fatalf("decrypted settings mismatch: %+v", got.Settings)
	}

	// Export sanitized team-share bundle (stripSecrets = true)
	bundleBytes, err := vault.ExportPortableBundle(payload, "TeamSharePass", true)
	if err != nil {
		t.Fatalf("ExportPortableBundle failed: %v", err)
	}
	imported, sanitized, err := vault.ImportPortableBundle(bundleBytes, "TeamSharePass")
	if err != nil || !sanitized {
		t.Fatalf("ImportPortableBundle failed: sanitized=%v err=%v", sanitized, err)
	}
	if strings.Contains(imported.Bookmarks[0].URI, "TopSecretPass") {
		t.Fatalf("sanitized bundle leaked URI password: %s", imported.Bookmarks[0].URI)
	}
	if len(imported.CommandHistory) != 0 {
		t.Fatalf("sanitized bundle should omit CommandHistory, got %+v", imported.CommandHistory)
	}

	// Secure cryptographic shred removes file from disk
	if err := vault.SecureWipeFile(tmp); err != nil {
		t.Fatalf("SecureWipeFile failed: %v", err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatalf("expected wiped vault file to be unlinked, stat err=%v", err)
	}
}
