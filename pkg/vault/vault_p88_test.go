// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/expectrule"
	"myterm/pkg/keyring"
	"myterm/pkg/wireguard"
)

func TestVaultDefaultPathAndKDFProfiles(t *testing.T) {
	if got := ResolveKDFIterations("standard"); got != KDFStandardIterations {
		t.Fatalf("standard = %d, want %d", got, KDFStandardIterations)
	}
	if got := ResolveKDFIterations("paranoid"); got != KDFParanoidIterations {
		t.Fatalf("paranoid = %d, want %d", got, KDFParanoidIterations)
	}
	if p := DefaultPath(); p == "" {
		t.Fatal("DefaultPath returned empty string")
	}
	// Exercise explicit XDG_CONFIG_HOME branch
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmp)
	if p := DefaultPath(); !strings.HasPrefix(p, tmp) && !strings.Contains(p, "myterm") {
		t.Fatalf("unexpected DefaultPath with XDG_CONFIG_HOME=%q: %q", tmp, p)
	}
}

func TestVaultEncryptedAndPlainEnvelopeTamperRejection(t *testing.T) {
	dir := t.TempDir()
	encPath := filepath.Join(dir, "enc.json")
	plainPath := filepath.Join(dir, "plain.json")
	payload := Payload{
		ThemeName: "nord",
		Bookmarks: []StoredBookmark{{ID: "b1", Name: "prod", URI: "ssh://ops:pw@10.0.0.1:22"}},
	}

	// Encrypted save/load
	if err := Save(encPath, "strong-pass-123!", payload); err != nil {
		t.Fatalf("Save encrypted: %v", err)
	}
	if _, _, err := Load(encPath, "wrong-password"); err != ErrPasswordRequired {
		t.Fatalf("wrong password err = %v, want ErrPasswordRequired", err)
	}
	if _, _, err := Load(encPath, ""); err != ErrPasswordRequired {
		t.Fatalf("empty password err = %v, want ErrPasswordRequired", err)
	}

	// Tamper AES-GCM ciphertext bit-flip
	raw, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatal(err)
	}
	var env diskEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	ct, err := base64.StdEncoding.DecodeString(env.DataB64)
	if err != nil {
		t.Fatal(err)
	}
	ct[len(ct)/2] ^= 0x01
	envCT := env
	envCT.DataB64 = base64.StdEncoding.EncodeToString(ct)
	badCT, _ := json.Marshal(envCT)
	if _, _, err := openEnvelope(badCT, "strong-pass-123!"); err != ErrPasswordRequired {
		t.Fatalf("ciphertext bit-flip err = %v, want ErrPasswordRequired", err)
	}

	// Tamper AES-GCM AAD field (version / kdf_iters mismatch)
	envAAD := env
	envAAD.Magic = "tampered-magic"
	badAAD, _ := json.Marshal(envAAD)
	if _, _, err := openEnvelope(badAAD, "strong-pass-123!"); err != ErrPasswordRequired {
		t.Fatalf("AAD tamper err = %v, want ErrPasswordRequired", err)
	}

	// Corrupt JSON and bad base64
	if _, _, err := openEnvelope([]byte("{corrupt"), "pw"); err == nil {
		t.Fatal("expected error for corrupt JSON")
	}
	if _, _, err := openEnvelope([]byte(`{"encrypted":false,"data_b64":"!!!"}`), ""); err == nil {
		t.Fatal("expected error for bad base64")
	}
	// Missing file Load
	if _, _, err := Load(filepath.Join(dir, "nope.json"), "pw"); err == nil {
		t.Fatal("expected error for missing file")
	}

	// Plain (unencrypted) envelope round-trip
	if err := Save(plainPath, "", payload); err != nil {
		t.Fatalf("Save plain: %v", err)
	}
	got, enc, err := Load(plainPath, "")
	if err != nil || enc || got.ThemeName != "nord" {
		t.Fatalf("Load plain failed: got=%+v enc=%v err=%v", got, enc, err)
	}

	// InspectFile across missing, encrypted, plain, and corrupt files
	if meta, err := InspectFile(filepath.Join(dir, "missing.json")); err != nil || meta.Exists {
		t.Fatalf("InspectFile missing: meta=%+v err=%v", meta, err)
	}
	if meta, err := InspectFile(encPath); err != nil || !meta.Exists || !meta.Encrypted || meta.KDFIters != KDFStandardIterations {
		t.Fatalf("InspectFile encrypted: meta=%+v err=%v", meta, err)
	}
	if meta, err := InspectFile(plainPath); err != nil || !meta.Exists || meta.Encrypted {
		t.Fatalf("InspectFile plain: meta=%+v err=%v", meta, err)
	}
	corruptPath := filepath.Join(dir, "corrupt.json")
	_ = os.WriteFile(corruptPath, []byte("not-json"), 0600)
	if meta, err := InspectFile(corruptPath); err == nil || !meta.Exists || meta.SHA256Short == "" {
		t.Fatalf("InspectFile corrupt: meta=%+v err=%v", meta, err)
	}
}

func TestSanitizePayloadForShareAndPortableBundle(t *testing.T) {
	full := Payload{
		ThemeName:        "dracula",
		CommandHistory:   []string{"ssh root@prod"},
		PacketHistory:    []string{"deadbeef"},
		MountedKDBXPaths: []string{"/home/u/creds.kdbx"},
		KeyringEntries:   []keyring.Entry{{ID: "k1", Title: "ssh"}},
		Bookmarks: []StoredBookmark{
			{ID: "b1", Name: "DB", URI: "postgres://admin:bmSecret@db:5432/app?token=bmTok", Notes: "PASSWORD=bmNoteSecret"},
		},
		TargetNotes: map[string]string{
			"ssh://ops:tnKeySecret@host:22": "token=tnValSecret",
		},
		RelayRules: []StoredRelayRule{
			{ID: "r1", LeftURI: "tcp://u:rlLeft@1.2.3.4:10", RightURI: "tcp://u:rlRight@5.6.7.8:20"},
		},
		ChainServiceRules: []StoredChainServiceRule{
			{
				ID:       "c1",
				AuthUser: "svc",
				AuthPass: "chainPassSecret",
				Hops:     []StoredChainHop{{Name: "h1", Nodes: []string{"socks5://u:hopSecret@10.0.0.2:1080"}}},
			},
		},
		WorkspaceProfiles: []StoredWorkspaceProfile{
			{ID: "w1", Name: "ops", Tabs: []StoredProfileTab{{SlotID: "s1", URI: "ssh://u:tabSecret@host:22"}}},
		},
		ExpectRules: []expectrule.Rule{
			{Name: "secret-rule", SendResponse: "myExpectSecret", Secret: true},
			{Name: "public-rule", SendResponse: "ls", Secret: false},
		},
		MyDesk: &StoredMyDeskConfig{
			AccessPassword: "mdAccessSecret",
			RelayToken:     "mdRelaySecret",
			HubToken:       "mdHubSecret",
			RelayServers:   []StoredMyDeskRelayServer{{ID: "rs1", Addr: "relay:9000", Token: "rsTokSecret"}},
		},
		Cloudflare: &StoredCloudflareConfig{
			TunnelToken:       "cfTunnelSecret",
			AccessTokenSecret: "cfAccessSecret",
		},
		RsyncDaemon: &StoredRsyncDaemonConfig{
			AuthUser: "sync",
			AuthPass: "rsyncPassSecret",
		},
		WireGuard: &WireGuardVaultSection{
			Server: wireguard.ServerConfig{
				PrivateKey: "wgSrvPrivSecret",
				Tenants:    []wireguard.TenantConfig{{ID: "t1", PrivateKey: "wgTenPrivSecret", PresharedKey: "wgTenPSKSecret"}},
			},
			ClientProfiles: []wireguard.ClientProfileConfig{
				{ID: "cp1", PrivateKey: "wgCliPrivSecret", PresharedKey: "wgCliPSKSecret"},
			},
		},
	}

	san := SanitizePayloadForShare(full)
	rawSan, err := json.Marshal(san)
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{
		"bmSecret", "bmTok", "bmNoteSecret", "tnKeySecret", "tnValSecret",
		"rlLeft", "rlRight", "chainPassSecret", "hopSecret", "tabSecret",
		"myExpectSecret", "mdAccessSecret", "mdRelaySecret", "mdHubSecret",
		"rsTokSecret", "cfTunnelSecret", "cfAccessSecret", "rsyncPassSecret",
		"wgSrvPrivSecret", "wgTenPrivSecret", "wgTenPSKSecret",
		"wgCliPrivSecret", "wgCliPSKSecret", "ssh root@prod", "creds.kdbx",
	}
	for _, s := range secrets {
		if bytes.Contains(rawSan, []byte(s)) {
			t.Fatalf("SanitizePayloadForShare leaked secret %q", s)
		}
	}
	if len(san.ExpectRules) != 1 || san.ExpectRules[0].Name != "public-rule" {
		t.Fatalf("expected only non-secret expect rule to remain, got %+v", san.ExpectRules)
	}

	// Export/Import portable bundle with stripSecrets=true and false
	bundleSan, err := ExportPortableBundle(full, "bundle-pw", true)
	if err != nil {
		t.Fatalf("ExportPortableBundle sanitized: %v", err)
	}
	gotSan, wasSan, err := ImportPortableBundle(bundleSan, "bundle-pw")
	if err != nil || !wasSan || len(gotSan.KeyringEntries) != 0 {
		t.Fatalf("ImportPortableBundle sanitized failed: wasSan=%v err=%v", wasSan, err)
	}

	bundleFull, err := ExportPortableBundle(full, "bundle-pw", false)
	if err != nil {
		t.Fatalf("ExportPortableBundle full: %v", err)
	}
	gotFull, wasSan2, err := ImportPortableBundle(bundleFull, "bundle-pw")
	if err != nil || wasSan2 || gotFull.RsyncDaemon.AuthPass != "rsyncPassSecret" {
		t.Fatalf("ImportPortableBundle full failed: wasSan=%v err=%v", wasSan2, err)
	}
}

func TestSecureWipeFileVariants(t *testing.T) {
	dir := t.TempDir()
	// Missing file is a clean no-op
	if err := SecureWipeFile(filepath.Join(dir, "missing.bin")); err != nil {
		t.Fatalf("SecureWipeFile missing: %v", err)
	}
	// Empty file
	empty := filepath.Join(dir, "empty.bin")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := SecureWipeFile(empty); err != nil {
		t.Fatalf("SecureWipeFile empty: %v", err)
	}
	if _, err := os.Stat(empty); !os.IsNotExist(err) {
		t.Fatal("empty file should be removed")
	}
	// Multi-KB file
	big := filepath.Join(dir, "secret.bin")
	if err := os.WriteFile(big, bytes.Repeat([]byte("S"), 16*1024), 0600); err != nil {
		t.Fatal(err)
	}
	if err := SecureWipeFile(big); err != nil {
		t.Fatalf("SecureWipeFile multi-KB: %v", err)
	}
	if _, err := os.Stat(big); !os.IsNotExist(err) {
		t.Fatal("multi-KB file should be removed")
	}
}
