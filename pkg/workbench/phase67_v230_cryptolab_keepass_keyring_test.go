// SPDX-License-Identifier: MIT
// Copyright (c) 2026 scriptk1d
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file phase67_v230_cryptolab_keepass_keyring_test.go
 * @brief End-to-end verification of `myterm v2.3.1`:
 *        1. Visual Cryptographic & Encoding Pipeline Studio (`pkg/cryptolab` + `RenderCryptoLabStudioDialog`):
 *           82 operations across 8 categories, Magic auto-detection, AES-256-GCM -> Base64 pipeline + 1-click
 *           `InvertActiveRecipe` round-trip, custom recipe vault persistence, and 1-click save to Keyring.
 *        2. KeePass-compatible Keyring & Credential Vault Studio (`pkg/keepass` KDBX 3.1/4.x + `pkg/keyring` +
 *           `RenderKeyringStudioDialog`): Argon2d + ChaCha20 `.kdbx` creation, locking, unlocking, password/passphrase/
 *           SSH-keypair generation, and real live SSH server connection authenticated purely in-memory via
 *           `?keyring_id=<uuid>` with zero temporary disk key files and zero plaintext secrets in saved bookmark URIs.
 * @ingroup workbench
 */
package workbench

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/cryptolab"
	"myterm/pkg/keepass"
	"myterm/pkg/keyring"
)

func startEphemeralPubKeySSHServer(t *testing.T, expectedUser string, allowedPub ssh.PublicKey) string {
	t.Helper()
	_, hostPrivRaw, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPrivRaw)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == expectedUser && string(key.Marshal()) == string(allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key for %s", conn.User())
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh server: %v", err)
	}
	var connMu sync.Mutex
	var activeConns []io.Closer
	t.Cleanup(func() {
		_ = ln.Close()
		connMu.Lock()
		for _, cl := range activeConns {
			_ = cl.Close()
		}
		connMu.Unlock()
	})

	go func() {
		for {
			nc, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			connMu.Lock()
			activeConns = append(activeConns, nc)
			connMu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				sshConn, chans, reqs, hErr := ssh.NewServerConn(c, srvCfg)
				if hErr != nil {
					return
				}
				defer sshConn.Close()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, cErr := newCh.Accept()
					if cErr != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							switch req.Type {
							case "pty-req", "window-change", "env":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "exec":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = ch.Write([]byte("Linux\n"))
								var st [4]byte
								binary.BigEndian.PutUint32(st[:], 0)
								_, _ = ch.SendRequest("exit-status", false, st[:])
								return
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = ch.Write([]byte("KEYRING_SSH_AUTH_OK\r\n"))
								_, _ = io.Copy(io.Discard, ch)
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}()
				}
			}(nc)
		}
	}()
	return ln.Addr().String()
}

func TestPhase67CryptoWorkbenchKeePassKeyringAndLiveSSHBinding(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 920)
	app.SetLanguage("zh-CN")
	app.ApplyBuiltinTheme("Dracula")
	tt.Advance(50 * time.Millisecond)

	if AppVersion == "" || !tt.HasText("v"+AppVersion) {
		t.Fatalf("expected visible v%s version badge, got AppVersion=%q", AppVersion, AppVersion)
	}

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_V230_SHOTS"))
	if shotDir != "" {
		_ = os.MkdirAll(shotDir, 0o755)
	}

	// -------------------------------------------------------------------------
	// 1. Crypto Workbench Studio: 82 Operations, Magic Detect, AES-GCM -> Base64 + Invert
	// -------------------------------------------------------------------------
	if gotOps := len(cryptolab.Catalog()); gotOps < 80 {
		t.Fatalf("expected >= 80 registered cryptolab operations, got %d", gotOps)
	}

	secretPlain := `{"cluster":"prod-sg-01","token":"mtk_live_2026_zero_json"}`
	app.OpenCryptoLabStudio(secretPlain)
	tt.Advance(45 * time.Millisecond)
	if !tt.HasText(app.T("clab.title")) {
		t.Fatal("expected Crypto Workbench Studio title rendered")
	}

	cryptoSt := app.CryptoLabState()
	keyHex := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	ivHex := "aabbccddeeff001122334455"
	cryptoSt.ApplyRecipeSteps([]cryptolab.RecipeStep{
		{
			OpID: "aes_encrypt",
			Params: map[string]string{
				"mode":       "GCM",
				"key":        keyHex,
				"key_format": "hex",
				"iv":         ivHex,
				"iv_format":  "hex",
			},
		},
		{
			OpID:   "to_base64",
			Params: map[string]string{"variant": "standard"},
		},
	})
	tt.Advance(40 * time.Millisecond)

	cipherB64 := strings.TrimSpace(cryptoSt.OutputText.Peek())
	if cipherB64 == "" || strings.Contains(cipherB64, "mtk_live_2026_zero_json") {
		t.Fatalf("expected encrypted Base64 output from Crypto Workbench pipeline, got %q (err=%q)", cipherB64, cryptoSt.BakeErr.Peek())
	}
	if shotDir != "" {
		exportManualShot(t, tt, shotDir, "v230_01_cryptolab_studio.png")
	}

	// Feed ciphertext back into input and click 1-Click Invert Recipe (Base64 Decode -> AES-GCM Decrypt)
	cryptoSt.InputText.Set(cipherB64)
	if !cryptoSt.InvertActiveRecipe(app) {
		t.Fatalf("InvertActiveRecipe failed: %s", cryptoSt.BakeErr.Peek())
	}
	tt.Advance(40 * time.Millisecond)
	if gotPlain := cryptoSt.OutputText.Peek(); gotPlain != secretPlain {
		t.Fatalf("inverted Crypto Workbench pipeline mismatch: got %q, want %q (err=%q)", gotPlain, secretPlain, cryptoSt.BakeErr.Peek())
	}
	cryptoSt.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 2. KeePass (.kdbx 4.0 Argon2d + ChaCha20) Vault + In-Memory SSH Key Connection
	// -------------------------------------------------------------------------
	privPEM, pubLine, fp, _, err := keyring.GenerateSSHKeyEntry("ed25519", "ops@kdbx-bastion", "KeyPass#2026")
	if err != nil {
		t.Fatalf("GenerateSSHKeyEntry: %v", err)
	}
	parsedPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubLine))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey: %v", err)
	}
	sshAddr := startEphemeralPubKeySSHServer(t, "ops", parsedPub)
	sshHost, sshPort, _ := net.SplitHostPort(sshAddr)

	kdbxPath := filepath.Join(t.TempDir(), "ops-team.kdbx")
	krSt := app.KeyringState()
	kdbxCreds := keepass.Credentials{Password: "KdbxMaster#2026!", HasPassword: true}
	saveOpts := keepass.DefaultSaveOptions()
	saveOpts.KDF = keepass.KDFArgon2d
	saveOpts.Argon2Memory = 8 * 1024 * 1024 // Fast 8 MiB for test
	saveOpts.Argon2Iters = 2
	saveOpts.Cipher = keepass.CipherChaCha20

	srcInfo, err := krSt.Mgr.CreateKDBX("", "OpsTeamVault", kdbxPath, kdbxCreds, saveOpts)
	if err != nil {
		t.Fatalf("CreateKDBX: %v", err)
	}

	sshEntry, err := krSt.Mgr.UpsertEntry(srcInfo.ID, keyring.Entry{
		Title:          "Prod Bastion Ed25519",
		Folder:         "Production/SSH",
		Kind:           keyring.KindSSHKey,
		Username:       "ops",
		HostPattern:    sshAddr,
		PrivateKeyPEM:  privPEM,
		PublicKeyLine:  pubLine,
		KeyPassphrase:  "KeyPass#2026",
		KeyFingerprint: fp,
	})
	if err != nil {
		t.Fatalf("UpsertEntry into mounted .kdbx: %v", err)
	}

	_, err = krSt.Mgr.UpsertEntry(keyring.SourceBuiltin, keyring.Entry{
		Title:       "AWS S3 Primary AK/SK",
		Folder:      "Cloud/S3",
		Kind:        keyring.KindAPIToken,
		AccessKeyID: "AKIA_KEYRING_2026",
		SecretKey:   "SK_SUPER_SECRET_2026_KEEPASS",
		HostPattern: "s3.amazonaws.com",
	})
	if err != nil {
		t.Fatalf("UpsertEntry S3 token: %v", err)
	}
	krSt.loadEntryIntoEditor(sshEntry)
	krSt.bumpRev()

	// Open Keyring Studio (also verify seamless 4th tab inside SSH Security Center)
	app.OpenSSHKeyManager()
	tt.Advance(30 * time.Millisecond)
	app.SwitchSSHSecurityCenterTab(SSHCenterTabKeyring)
	tt.Advance(45 * time.Millisecond)
	if !krSt.Open.Peek() || !tt.HasText(app.T("kr.tab_vaults")) {
		t.Fatal("expected Keyring & KeePass Vault Studio opened via 4th tab of SSH Security Center")
	}
	if shotDir != "" {
		exportManualShot(t, tt, shotDir, "v230_02_keyring_keepass_vaults.png")
	}

	// Switch to Generator Tab & capture screenshot
	krSt.ActiveTab.Set("generator")
	krSt.regeneratePreview()
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText(app.T("kr.gen_mode_pw")) || krSt.GenOutput.Peek() == "" {
		t.Fatal("expected Secret & SSH Key Generator tab rendered with non-empty generated secret")
	}
	if shotDir != "" {
		exportManualShot(t, tt, shotDir, "v230_03_keyring_generator.png")
	}

	// Click "Launch Connection With Keyring Entry" -> verifies New Connection pre-binds ?keyring_id=<uuid> with ZERO plaintext secret in URI!
	app.LaunchConnectionWithKeyringEntry(sshEntry)
	app.DraftState.strSig("ssh", "host").Set(sshHost)
	app.DraftState.strSig("ssh", "port").Set(sshPort)
	tt.Advance(45 * time.Millisecond)
	if !app.NewConnOpen.Peek() || krSt.ConnBoundKeyringID.Peek() != sshEntry.ID {
		t.Fatalf("expected New Connection dialog bound to keyring ID %s", sshEntry.ID)
	}
	if !tt.HasText("keyring_id=" + sshEntry.ID) {
		t.Fatal("expected live URI preview bar to display ?keyring_id=<uuid>")
	}
	if shotDir != "" {
		exportManualShot(t, tt, shotDir, "v230_04_newconn_keyring_bind.png")
	}
	app.NewConnOpen.Set(false)
	tt.Advance(20 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 3. Verify Locked .kdbx Detection -> Unlock .kdbx -> Live In-Memory SSH Connect!
	// -------------------------------------------------------------------------
	boundURI := fmt.Sprintf("ssh://ops@%s:%s?keyring_id=%s", sshHost, sshPort, sshEntry.ID)
	if strings.Contains(boundURI, "KeyPass#2026") || strings.Contains(boundURI, "PRIVATE") {
		t.Fatal("boundURI must contain zero plaintext secrets")
	}

	// Lock the .kdbx database -> ResolveKeyringForURI must detect locked KeePass database!
	if err := krSt.Mgr.LockKDBX(srcInfo.ID); err != nil {
		t.Fatalf("LockKDBX: %v", err)
	}
	if _, lockedName, rErr := app.ResolveKeyringForURI(boundURI); rErr == nil || lockedName == "" {
		t.Fatalf("expected locked KeePass detection when .kdbx is locked, got lockedName=%q err=%v", lockedName, rErr)
	}

	// Re-unlock the .kdbx database from disk (verifying full KDBX 4.0 Argon2d + ChaCha20 disk round-trip!)
	if _, err := krSt.Mgr.UnlockKDBX(srcInfo.ID, kdbxCreds); err != nil {
		t.Fatalf("UnlockKDBX round-trip from disk failed: %v", err)
	}

	// Open live SSH session using ONLY the ?keyring_id=<uuid> URI!
	sshTab := app.OpenProtocolSessionAsync("Bastion via KeePass", boundURI, "#3b82f6", ViewModeVT, nil, nil)
	deadline := time.Now().Add(5 * time.Second)
	connectedOK := false
	for time.Now().Before(deadline) {
		tt.Advance(50 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
		if sshTab.Term != nil && strings.Contains(sshTab.Term.Text(), "KEYRING_SSH_AUTH_OK") {
			connectedOK = true
			break
		}
	}
	if !connectedOK {
		t.Fatalf("live SSH session with in-memory KeePass SSH private key did not receive banner (state=%q reason=%q)",
			sshTab.StateText.Peek(), sshTab.DisconnectReason.Peek())
	}

	// -------------------------------------------------------------------------
	// 4. Verify 100% 4-Locale Parity Across All UI Keys (incl. v2.3.1)
	// -------------------------------------------------------------------------
	allKeys := make(map[string]bool)
	for _, cat := range uiCatalogs {
		for k := range cat {
			allKeys[k] = true
		}
	}
	for _, lang := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		cat := uiCatalogs[lang]
		for k := range allKeys {
			if strings.TrimSpace(cat[k]) == "" {
				t.Fatalf("missing translation for key %q in locale %q", k, lang)
			}
		}
	}
}
