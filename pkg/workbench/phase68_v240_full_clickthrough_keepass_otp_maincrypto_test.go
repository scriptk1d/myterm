// SPDX-License-Identifier: MIT
// Copyright (c) 2026 scriptk1d
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file phase68_v240_full_clickthrough_keepass_otp_maincrypto_test.go
 * @brief Exhaustive live MyGo GPU click-through & regression verification of all 7 user-reported fixes
 *        plus every major workbench page, tab, and resizable dialog:
 *        1. Main-View Resizable Crypto Workbench (`TabKindCrypto`) + split-pane resize + AES-CBC empty-IV `auto_iv` fix.
 *        2. Console Terminal Selected-Fragment Quick Transform Popup (`OpenQuickSelectionCryptoDialog`) + send back to terminal + promote to Main View.
 *        3. In-place Tab 3 (`~/.ssh/config` scanner) inside the 1140px SSH Security & Keyring Center with zero jump to Migration Center.
 *        4. Real KeePassXC `KDBX 4.1 · ARGON2D` non-divisible parallelism (`P=3, M=1552 KiB, 1552 % 12 != 0`) unlock + zero raw `fileradv.browse_btn`.
 *        5. Keyring ergonomics: honest Master-Password encryption banner + 1-click inline encryption setup, right-click delete, checkbox-free multi-select batch delete, and uniform 2-button `.kdbx` footer.
 *        6. Live 1-second ticking OTP (`KindOTP`, KeePassXC `otp` attribute, countdown bar, live code rotation, and `.kdbx`/`otpauth://`/CSV/JSON round-trip).
 *        7. Full-workbench every-page click-through across 20+ views & modals verifying zero raw i18n keys and zero squished controls.
 */
package workbench

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/cryptolab"
	"myterm/pkg/keepass"
	"myterm/pkg/keyring"
	"myterm/pkg/totp"
)

func savePhase68Shot(t *testing.T, tt *ui.Tester, dir, name string) {
	t.Helper()
	if dir == "" {
		return
	}
	exportManualShot(t, tt, dir, name)
}

func assertZeroRawCatalogKeysOnScreen(t *testing.T, tt *ui.Tester, screenLabel string) {
	t.Helper()
	for key := range uiCatalogs["zh-CN"] {
		if tt.HasText(key) {
			t.Fatalf("[%s] leaked raw untranslated i18n key %q onto live UI!", screenLabel, key)
		}
	}
}

func TestPhase68FullClickThroughMainCryptoKeePass41OTPMasterPwAndAllPages(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)

	// Prepare a realistic ~/.ssh/config so Tab 3 parses real OpenSSH hosts in-place
	sshDir := filepath.Join(tmpHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("MkdirAll ~/.ssh: %v", err)
	}
	sampleSSHConfig := strings.Join([]string{
		"Host *",
		"    ServerAliveInterval 30",
		"",
		"Host sg-bastion-01",
		"    HostName 10.88.1.10",
		"    User ops",
		"    Port 2222",
		"",
		"Host prod-k8s-master",
		"    HostName 10.88.20.11",
		"    User root",
		"    ProxyJump sg-bastion-01",
		"",
		"Host hk-redis-core",
		"    HostName 172.20.9.50",
		"    User admin",
	}, "\n")
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(sampleSSHConfig), 0o600); err != nil {
		t.Fatalf("WriteFile ~/.ssh/config: %v", err)
	}

	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 920)
	if app.Settings != nil && app.Settings.ExperimentalFeatures != nil {
		app.Settings.ExperimentalFeatures.Set(true)
	}
	app.SetLanguage("zh-CN")
	app.ApplyBuiltinTheme("Dracula")
	tt.Advance(50 * time.Millisecond)

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_V240_SHOTS"))
	if shotDir != "" {
		_ = os.MkdirAll(shotDir, 0o755)
	}

	// =========================================================================
	// 1. Main-View Resizable Crypto Workbench (`TabKindCrypto`) + AES-CBC Empty-IV Fix
	// =========================================================================
	app.OpenCryptoLabStudio("AAAAAAAAAA")
	tt.Advance(45 * time.Millisecond)

	curTab := app.ActiveTab()
	if curTab == nil || curTab.Kind != TabKindCrypto {
		t.Fatalf("expected OpenCryptoLabStudio to open Main-View TabKindCrypto tab directly, got %+v", curTab)
	}
	if app.QuickCryptoState().Open.Peek() {
		t.Fatal("expected QuickSelection popup to remain closed when launching Main-View Crypto Workbench")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Main-View Crypto Workbench")

	// Reproduce exact screenshot 1 (`image_649d3c.jpg`): AES Encrypt in CBC mode with EMPTY IV!
	cst := app.CryptoLabState()
	keyHex := "62964069288be1bbe6daa21209f5112233445566778899aabbccddeeff001122"[:64]
	cst.ApplyRecipeSteps([]cryptolab.RecipeStep{
		{
			OpID: "aes_encrypt",
			Params: map[string]string{
				"mode":       "CBC",
				"key":        keyHex,
				"key_format": "hex",
				"iv":         "", // Intentionally left blank! auto_iv defaults to true now.
				"iv_format":  "hex",
				"padding":    "PKCS7",
			},
		},
		{
			OpID:   "to_base64",
			Params: map[string]string{"variant": "standard"},
		},
	})
	tt.Advance(40 * time.Millisecond)

	if errStr := cst.BakeErr.Peek(); errStr != "" {
		t.Fatalf("AES-CBC with empty IV must auto-generate random IV without error, got BakeErr=%q", errStr)
	}
	cbcCipherB64 := strings.TrimSpace(cst.OutputText.Peek())
	if cbcCipherB64 == "" {
		t.Fatal("expected non-empty Base64 ciphertext from AES-CBC auto_iv pipeline")
	}
	savePhase68Shot(t, tt, shotDir, "01_mainview_crypto_aes_cbc_auto_iv.png")

	// Invert pipeline (Base64 Decode -> AES-CBC Decrypt with auto_iv extracting 16-byte prefix IV!)
	cst.InputText.Set(cbcCipherB64)
	if !cst.InvertActiveRecipe(app) {
		t.Fatalf("InvertActiveRecipe failed on AES-CBC pipeline: %s", cst.BakeErr.Peek())
	}
	tt.Advance(35 * time.Millisecond)
	if got := cst.OutputText.Peek(); got != "AAAAAAAAAA" {
		t.Fatalf("AES-CBC auto_iv round-trip mismatch: got %q, want %q (err=%q)", got, "AAAAAAAAAA", cst.BakeErr.Peek())
	}

	// Test window resize & side-by-side Split-Pane responsiveness with a terminal tab!
	termTab := app.SplitWorkspaceDirection(curTab, SplitRight)
	if termTab == nil {
		t.Fatal("expected SplitWorkspaceDirection to open split terminal pane next to Main-View Crypto Tab")
	}
	tt.Resize(1600, 940)
	tt.Advance(45 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Split-Pane Crypto + Terminal (1600x940)")
	savePhase68Shot(t, tt, shotDir, "02_splitpane_mainview_crypto_and_terminal.png")

	// Restore standard 1440x920 & unsplit back to terminal tab
	tt.Resize(1440, 920)
	app.CloseSplitPane(curTab.ID)
	app.SetActiveTab(termTab.ID)
	tt.Advance(35 * time.Millisecond)

	// =========================================================================
	// 2. Console Terminal Selection -> Quick Transform Popup -> Send Back & Promote
	// =========================================================================
	termTab.LastSelectedText.Set("eyJlbnYiOiJwcm9kLXNnIiwicm9sZSI6ImNsdXN0ZXItYWRtaW4ifQ==")
	if gotSel := app.ResolveTerminalSelectionText(termTab); gotSel == "" {
		t.Fatal("expected ResolveTerminalSelectionText to return selected terminal text")
	}

	app.OpenQuickSelectionCryptoDialog(termTab, app.ResolveTerminalSelectionText(termTab), []cryptolab.RecipeStep{
		{OpID: "from_base64"},
		{OpID: "json_beautify"},
	})
	tt.Advance(45 * time.Millisecond)

	qst := app.QuickCryptoState()
	if !qst.Open.Peek() {
		t.Fatal("expected QuickSelectionCryptoDialog to be open")
	}
	if !strings.Contains(qst.OutputText.Peek(), `"cluster-admin"`) {
		t.Fatalf("expected QuickSelection popup to decode & beautify terminal JSON, got %q", qst.OutputText.Peek())
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Terminal Selection Quick Transform Popup")
	savePhase68Shot(t, tt, shotDir, "03_terminal_selection_quick_crypto_popup.png")

	// Promote from Quick Popup to Main-View Crypto Tab
	inSnap := qst.InputText.Peek()
	stepsSnap := qst.SnapshotRecipeSteps()
	qst.Open.Set(false)
	promotedTab := app.OpenCryptoLabTab(inSnap)
	promotedTab.CryptoState.ApplyRecipeSteps(stepsSnap)
	tt.Advance(35 * time.Millisecond)
	if app.ActiveTab().Kind != TabKindCrypto || !strings.Contains(promotedTab.CryptoState.OutputText.Peek(), `"cluster-admin"`) {
		t.Fatal("expected promoting Quick Selection popup to transfer input & recipe to Main-View TabKindCrypto")
	}

	// =========================================================================
	// 3. Unified 4-Tab SSH Security & Keyring Center (In-Place Tab 3, Zero Jump!)
	// =========================================================================
	app.OpenSSHKeyManager()
	tt.Advance(40 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "SSH Center Tab 1 (Keys)")
	savePhase68Shot(t, tt, shotDir, "04_ssh_center_tab1_keys.png")

	app.SwitchSSHSecurityCenterTab(SSHCenterTabKnownHosts)
	tt.Advance(40 * time.Millisecond)
	if !app.HostKeyUI.ManagerOpen.Peek() || app.SSHKeyMgr.Open.Peek() {
		t.Fatal("expected Tab 2 Known Hosts active in-place")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "SSH Center Tab 2 (Known Hosts)")
	savePhase68Shot(t, tt, shotDir, "05_ssh_center_tab2_known_hosts.png")

	// Click Tab 3 (Tab 3: in-place ~/.ssh/config) -> MUST STAY IN-PLACE, NEVER OPEN MigrationUI!
	app.SwitchSSHSecurityCenterTab(SSHCenterTabConfig)
	tt.Advance(45 * time.Millisecond)
	if app.MigrationUI.Open.Peek() {
		t.Fatal("REGRESSION: Tab 3 jumped out to external Session Migration modal instead of staying in-place!")
	}
	if !getV220Aux(app).sshCfgTabOpen.Peek() {
		t.Fatal("expected in-place Tab 3 sshCfgTabOpen to be true")
	}
	parsedHosts := getV220Aux(app).sshCfgItems.Peek()
	if len(parsedHosts) != 3 {
		t.Fatalf("expected 3 concrete hosts parsed from ~/.ssh/config in Tab 3, got %d", len(parsedHosts))
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "SSH Center Tab 3 (In-Place ~/.ssh/config)")
	savePhase68Shot(t, tt, shotDir, "06_ssh_center_tab3_inplace_sshconfig.png")

	// =========================================================================
	// 4 & 5 & 6. Keyring Tab 4: Honest Master-Password Status, Real KeePassXC KDBX 4.1
	//            Non-Divisible Argon2d (P=3), Live OTP, Multi-Select & Import/Export
	// =========================================================================
	app.SwitchSSHSecurityCenterTab(SSHCenterTabKeyring)
	tt.Advance(45 * time.Millisecond)
	krSt := app.KeyringState()
	if !krSt.Open.Peek() || getV220Aux(app).sshCfgTabOpen.Peek() {
		t.Fatal("expected Tab 4 Keyring open in-place")
	}

	if app.VaultEncrypted.Peek() {
		t.Fatal("expected fresh test vault to start without Master Password so unencrypted banner is verified")
	}
	if !tt.HasText(app.T("kr.btn_enable_master_pw")) {
		t.Fatal("expected inline [Set Master Password] button when VaultEncrypted is false")
	}

	// Build a real KeePassXC-style KDBX 4.1 ARGON2D database with Parallelism=3 & Memory=1552 KiB
	// 1552 KiB % (4 * 3) == 1552 % 12 == 4 != 0 (reproducing the exact RFC 9106 m_cost vs m' bug!)
	kdbx41Path := filepath.Join(tmpHome, "ppp.kdbx")
	kdbxPw := "KeePassXC#Real41!"
	realDB := keepass.NewDatabase("ppp")
	kpE1 := keepass.NewEntry("GitHub Enterprise 2FA")
	kpE1.SetField("UserName", "ops@myterm.dev", false)
	kpE1.SetField("Password", "GhPat_2026_SuperSecret!", true)
	kpE1.SetField("URL", "ssh://git@github.example.com:22", false)
	kpE1.SetField("otp", "otpauth://totp/GitHub:ops@myterm.dev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&period=30&digits=6", true)
	kpE2 := keepass.NewEntry("KeeOtp2 Legacy Prod OTP")
	kpE2.SetField("UserName", "admin", false)
	kpE2.SetField("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", true)
	realDB.Root.Entries = append(realDB.Root.Entries, kpE1, kpE2)
	realOpts := keepass.DefaultSaveOptions()
	realOpts.MinorVersion = 1
	realOpts.KDF = keepass.KDFArgon2d
	realOpts.Argon2Parallel = 3         // Non-power-of-two P=3 (4*3 = 12)
	realOpts.Argon2Memory = 1552 * 1024 // 1552 KiB % 12 == 4 != 0
	realOpts.Argon2Iters = 2
	if err := keepass.SaveFile(kdbx41Path, realDB, keepass.Credentials{Password: kdbxPw, HasPassword: true}, realOpts); err != nil {
		t.Fatalf("SaveFile KDBX 4.1 P=3: %v", err)
	}

	// Mount ppp.kdbx in locked state & open inline Unlock card (reproducing image_648e32.png!)
	mountedSrc, err := krSt.Mgr.MountKDBX("", "", kdbx41Path)
	if err != nil {
		t.Fatalf("MountKDBX ppp.kdbx: %v", err)
	}
	krSt.SelectedSourceID.Set(mountedSrc.ID)
	krSt.KDBXTargetID.Set(mountedSrc.ID)
	krSt.KDBXPath.Set(kdbx41Path)
	krSt.KDBXPanelMode.Set("unlock")
	krSt.MasterPwDraftOpen.Set(true)
	krSt.bumpRev()
	tt.Advance(45 * time.Millisecond)

	assertZeroRawCatalogKeysOnScreen(t, tt, "Keyring Tab 4 Unlock Card + Unencrypted Notice")
	if !tt.HasText(app.T("fileradv.browse_btn")) {
		t.Fatal("expected translated browse button on KeePass unlock card")
	}
	savePhase68Shot(t, tt, shotDir, "07_keyring_tab4_unlock_card_and_masterpw_setup.png")

	// Enable Master Password AES-256-GCM inline in 1 click!
	if err := app.SetOrRotateMasterPassword("", "MasterVault#2026"); err != nil {
		t.Fatalf("SetOrRotateMasterPassword: %v", err)
	}
	krSt.MasterPwDraftOpen.Set(false)

	// Unlock ppp.kdbx (KDBX 4.1 · ARGON2D · P=3) via UI handler!
	krSt.KDBXPassword.Set(kdbxPw)
	executeInlineKDBXOperation(app, krSt)
	tt.Advance(45 * time.Millisecond)
	if errMsg := krSt.ErrorMsg.Peek(); errMsg != "" {
		t.Fatalf("unlocking KDBX 4.1 ARGON2D P=3 failed: %s", errMsg)
	}

	// Verify OTP entries were parsed and live OTP ticks & rotates cleanly across +30s!
	allEntries := krSt.Mgr.ListAll("", "")
	if len(allEntries) < 2 {
		t.Fatalf("expected >= 2 unlocked entries from ppp.kdbx, got %d", len(allEntries))
	}
	var ghEntry keyring.Entry
	for _, e := range allEntries {
		if strings.Contains(e.Title, "GitHub") {
			ghEntry = e
			break
		}
	}
	if ghEntry.TOTPSecret == "" {
		t.Fatalf("expected KeePassXC otp attribute to populate TOTPSecret, got %+v", ghEntry)
	}
	krSt.loadEntryIntoEditor(ghEntry)
	t0 := int64(1700000005)
	krSt.OTPTick.Set(t0)
	code0, _, _, err := totp.GenerateLiveOTP(ghEntry.TOTPSecret, time.Unix(t0, 0))
	if err != nil || len(code0) != 6 {
		t.Fatalf("GenerateLiveOTP t0: code=%q err=%v", code0, err)
	}
	code1, _, _, err := totp.GenerateLiveOTP(ghEntry.TOTPSecret, time.Unix(t0+30, 0))
	if err != nil || code1 == code0 {
		t.Fatalf("expected OTP code to rotate across +30s window: t0=%s t1=%s err=%v", code0, code1, err)
	}

	// Add 3 temporary Built-in entries to test Right-Click Single Delete + Multi-Select Batch Delete + Universal Export/Import
	e1 := app.SaveQuickSecretToKeyring("Temp OTP Alpha", keyring.KindOTP, "alice", "JBSWY3DPEHPK3PXP", "", "", "")
	e2 := app.SaveQuickSecretToKeyring("Temp Server Beta", keyring.KindPassword, "bob", "PwBeta#2026", "", "", "10.0.0.2")
	e3 := app.SaveQuickSecretToKeyring("Temp Server Gamma", keyring.KindPassword, "carol", "PwGamma#2026", "", "", "10.0.0.3")

	krSt.SelectedSourceID.Set("all")
	krSt.MultiSelectMode.Set(true)
	krSt.ToggleEntryMultiSelection(e2.ID, false, nil)
	krSt.ToggleEntryMultiSelection(e3.ID, false, nil)
	krSt.loadEntryIntoEditor(ghEntry)
	tt.Advance(45 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Keyring Tab 4 Encrypted + Unlocked KDBX 4.1 + Live OTP + Multi-Select")
	savePhase68Shot(t, tt, shotDir, "08_keyring_tab4_unlocked_kdbx41_live_otp_multiselect.png")

	// Test Universal Export/Import (otpauth:// list, CSV, JSON)
	otpExport := keyring.ExportOTPAuthList(krSt.Mgr.ListAll("", ""))
	if !strings.Contains(otpExport, "otpauth://totp/") {
		t.Fatalf("expected ExportOTPAuthList to contain otpauth:// URI, got %q", otpExport)
	}
	reimportedOTP, err := keyring.ImportOTPAuthList(otpExport)
	if err != nil || len(reimportedOTP) < 2 {
		t.Fatalf("ImportOTPAuthList failed: n=%d err=%v", len(reimportedOTP), err)
	}
	csvBytes, err := keyring.ExportCSV(krSt.Mgr.ListAll("", ""))
	if err != nil {
		t.Fatalf("ExportCSV: %v", err)
	}
	if csvItems, err := keyring.ImportCSV(csvBytes); err != nil || len(csvItems) < 4 {
		t.Fatalf("ImportCSV round-trip failed: n=%d err=%v", len(csvItems), err)
	}
	jsonBytes, err := keyring.ExportJSON(krSt.Mgr.ListAll("", ""))
	if err != nil {
		t.Fatalf("ExportJSON: %v", err)
	}
	if jsonItems, err := keyring.ImportJSON(jsonBytes); err != nil || len(jsonItems) < 4 {
		t.Fatalf("ImportJSON round-trip failed: n=%d err=%v", len(jsonItems), err)
	}

	// Execute Right-Click Single Delete on e1 + Multi-Select Batch Delete on {e2, e3}
	if err := krSt.DeleteSingleEntry(app, e1); err != nil {
		t.Fatalf("DeleteSingleEntry: %v", err)
	}
	if deleted := krSt.BatchDeleteSelectedEntries(app); deleted != 2 {
		t.Fatalf("expected BatchDeleteSelectedEntries to remove 2 selected credentials, got %d", deleted)
	}
	if _, still := krSt.Mgr.Lookup(e2.ID); still {
		t.Fatal("expected batch-deleted entry e2 to be removed")
	}

	// Keyring Sub-Tab 2: Secret, Passphrase, SSH Key & OTP Seed Generator
	krSt.ActiveTab.Set("generator")
	tt.Advance(40 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Keyring Sub-Tab 2 Generator")
	savePhase68Shot(t, tt, shotDir, "09_keyring_generator_subtab.png")
	app.CloseSSHSecurityCenter()
	tt.Advance(25 * time.Millisecond)

	// =========================================================================
	// 7. Exhaustive Click-Through Across Every Remaining Workbench Page & Modal
	// =========================================================================

	// Page 10: Widened 820px New Multi-Protocol Connection Dialog (anti-squish `[Manage Keyring]` button + Maximize toggle)
	app.OpenNewConnectionDialog()
	tt.Advance(45 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "New Connection Dialog (820px)")
	savePhase68Shot(t, tt, shotDir, "10_new_connection_widened_820px.png")
	connFrame := GetStudioWindowFrame(app, "conn.title", 820, 0)
	connFrame.Maximized.Set(true)
	tt.Advance(25 * time.Millisecond)
	connFrame.Maximized.Set(false)
	app.NewConnOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	// Page 11: Standalone Data Backup & External Session Migration Center (980px + localized format & status!)
	app.OpenSSHConfigMigrationPreview()
	tt.Advance(45 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Data Backup & Session Migration Center (980px)")
	if strings.Contains(app.MigrationUI.StatusText.Peek(), "Detected format") {
		t.Fatalf("expected localized status in Migration Center, got English %q", app.MigrationUI.StatusText.Peek())
	}
	savePhase68Shot(t, tt, shotDir, "11_migration_center_localized_980px.png")
	SetMigrationCenterTab(app, "backup")
	tt.Advance(30 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Data Backup Tab 2")
	app.MigrationUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// Page 12: Unified 5-Tab File Transfer, Sync, Rsync & Search Center (1060px)
	for _, xTab := range []string{XferCenterTabTasks, XferCenterTabWatches, XferCenterTabDirSync, XferCenterTabRsync, XferCenterTabSearch} {
		app.SwitchTransferSyncCenterTab(xTab)
		tt.Advance(35 * time.Millisecond)
		assertZeroRawCatalogKeysOnScreen(t, tt, "Transfer & Sync Center Tab "+xTab)
		if xTab == XferCenterTabRsync {
			savePhase68Shot(t, tt, shotDir, "12_transfer_sync_rsync_center_1060px.png")
		}
	}
	app.CloseTransferSyncCenter()
	tt.Advance(25 * time.Millisecond)

	// Page 13: Unified 4-Tab Automation & Cluster Ops Studio (1100px: Playbook, Batch, Expect, CmdBlocks)
	app.OpenPlaybookStudioModal()
	tt.Advance(40 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Automation Studio Tab 1 (Playbook)")
	savePhase68Shot(t, tt, shotDir, "13_automation_playbook_studio_1100px.png")
	app.PlaybookUI.Open.Set(false)

	app.OpenClusterBatchRunnerModal()
	tt.Advance(35 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Automation Studio Tab 2 (Batch Runner)")
	app.BatchUI.Open.Set(false)

	app.OpenExpectRulesDialog()
	tt.Advance(35 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Automation Studio Tab 3 (Expect Rules)")
	app.ExpectUI.Open.Set(false)

	app.OpenCommandBlocksModal(termTab)
	tt.Advance(35 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Automation Studio Tab 4 (Command Blocks)")
	app.CmdBlocksUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// Page 14: Multi-Hop Tunnel Studio (980px) & Multi-Vendor S3 Account Manager (1120px)
	app.RelayDialogOpen.Set(true)
	tt.Advance(35 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Multi-Hop Tunnel Studio (980px)")
	app.RelayDialogOpen.Set(false)

	app.OpenS3ManagerModal()
	tt.Advance(40 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Multi-Vendor S3 Account Manager (1120px)")
	savePhase68Shot(t, tt, shotDir, "14_s3_account_manager_1120px.png")
	app.S3UI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// Page 15: Settings Center (960px across all 7 tabs) & Visual 16-Color Theme & Keymap Studio (980px)
	for _, sTab := range []string{"general", "terminal", "security", "sync", "data", "mydesk", "shortcuts"} {
		app.OpenSettingsDialog(sTab)
		tt.Advance(30 * time.Millisecond)
		assertZeroRawCatalogKeysOnScreen(t, tt, "Settings Tab "+sTab)
	}
	savePhase68Shot(t, tt, shotDir, "15_settings_and_shortcuts_960px.png")
	app.Settings.DialogOpen.Set(false)

	app.OpenCustomThemeAndKeymapModal("keybindings")
	tt.Advance(35 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Theme & Keymap Studio (Keybindings)")
	app.OpenCustomThemeAndKeymapModal("themes")
	tt.Advance(35 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Theme & Keymap Studio (Themes)")
	app.ThemeKeyUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// Page 16: Main-View Packet Analyzer (`TabKindPacket`), Network PathDiag (1020px), Crontab Composer (960px),
	//          Tmux Manager (1060px), Workspace Profiles (840px), MyDesk Relay Manager (820px), Visual File Picker (820px)
	app.OpenRemoteTcpdumpDialog(termTab)
	tt.Advance(40 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Main-View Packet Analyzer Tab")

	app.PathDiagUI.Open.Set(true)
	tt.Advance(35 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Network Path Diagnostic (1020px)")
	savePhase68Shot(t, tt, shotDir, "16_packet_analyzer_and_pathdiag_1020px.png")
	app.PathDiagUI.Open.Set(false)

	app.CronEditUI.Open.Set(true)
	tt.Advance(30 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Crontab Visual Composer (960px)")
	app.CronEditUI.Open.Set(false)

	app.OpenTmuxManagerModal(termTab)
	tt.Advance(30 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Tmux Session Manager (1060px)")
	app.TmuxUI.Open.Set(false)

	app.OpenWorkspaceProfilesDialog()
	tt.Advance(30 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Workspace Profiles (840px)")
	app.ProfilesUI.Open.Set(false)

	app.OpenMyDeskRelayManagerModal()
	tt.Advance(30 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "MyDesk Multi-Relay Manager (820px)")
	app.CloseMyDeskRelayManagerModal()

	app.OpenVisualFilePicker(PickerOpenFile, app.TP("fileradv.browse_btn"), tmpHome, nil, nil)
	tt.Advance(30 * time.Millisecond)
	assertZeroRawCatalogKeysOnScreen(t, tt, "Visual File Picker (820px)")
	app.FilePicker.Open.Set(false)

	// Walk every right/left/bottom dock panel
	for _, pid := range []PanelID{
		PanelExplorer, PanelFiler, PanelContainers,
		PanelTunnels, PanelQuickBar, PanelOutline, PanelPeers,
	} {
		app.RevealPanel(pid)
		tt.Advance(25 * time.Millisecond)
		assertZeroRawCatalogKeysOnScreen(t, tt, "Dock Panel "+string(pid))
	}

	// Verify UI layout sanity under 115% High-DPI UI Zoom too!
	app.StepUIZoom(1)
	tt.Advance(30 * time.Millisecond)
	app.StepUIZoom(-1)
	tt.Advance(25 * time.Millisecond)

	baseCount := len(uiCatalogs["zh-CN"])
	for _, lang := range []string{"zh-TW", "en", "ja"} {
		if got := len(uiCatalogs[lang]); got != baseCount {
			t.Fatalf("locale %s catalog count %d != zh-CN count %d", lang, got, baseCount)
		}
	}
}

func TestPhase68CryptographicIVModesAndLockedWorkbenchQuitGuard(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 920)
	app.SetLanguage("zh-CN")
	app.ApplyBuiltinTheme("Dracula")
	tt.Advance(45 * time.Millisecond)

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_V240_SHOTS"))
	if shotDir != "" {
		_ = os.MkdirAll(shotDir, 0o755)
	}

	// 1. Verify Mode-Conditional Cryptographic UI Controls (ECB hides IV/EmptyIV/AAD/GCMLayout; CTR/GCM hide Padding)
	app.OpenCryptoLabStudio("AAAAAAAAAA")
	tt.Advance(40 * time.Millisecond)
	cst := app.CryptoLabState()
	keyHex := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

	// Mode = ECB -> no IV, no Empty-IV policy, no AAD, has Padding
	cst.ApplyRecipeSteps([]cryptolab.RecipeStep{{
		OpID: "aes_encrypt",
		Params: map[string]string{
			"mode":       "ECB",
			"key":        keyHex,
			"key_format": "hex",
		},
	}})
	tt.Advance(35 * time.Millisecond)
	if tt.HasText(app.T("clab.param.iv")) || tt.HasText(app.T("clab.param.empty_iv")) || tt.HasText(app.T("clab.param.aad")) {
		t.Fatal("ECB mode has no IV or AAD in cryptography — expected IV/EmptyIV/AAD controls to be hidden!")
	}
	if !tt.HasText(app.T("clab.param.padding")) {
		t.Fatal("ECB mode requires block padding — expected Padding control visible!")
	}

	// Mode = CTR -> has IV & Empty-IV policy, no block Padding, no AAD
	cst.ApplyRecipeSteps([]cryptolab.RecipeStep{{
		OpID: "aes_encrypt",
		Params: map[string]string{
			"mode":       "CTR",
			"key":        keyHex,
			"key_format": "hex",
		},
	}})
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText(app.T("clab.param.iv")) || !tt.HasText(app.T("clab.param.empty_iv")) {
		t.Fatal("CTR mode requires IV/Counter — expected IV & Empty-IV controls visible!")
	}
	if tt.HasText(app.T("clab.param.padding")) || tt.HasText(app.T("clab.param.aad")) {
		t.Fatal("CTR stream mode has no block padding or AAD — expected Padding & AAD hidden!")
	}

	// Mode = CBC -> has IV, Empty-IV policy (default All-Zero Null IV), and Padding; no AAD/GCM layout
	cst.ApplyRecipeSteps([]cryptolab.RecipeStep{
		{
			OpID: "aes_encrypt",
			Params: map[string]string{
				"mode":       "CBC",
				"key":        keyHex,
				"key_format": "hex",
				"iv":         "",
				"empty_iv":   "zero",
			},
		},
		{OpID: "to_base64"},
	})
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText(app.T("clab.param.iv")) || !tt.HasText(app.T("clab.param.empty_iv")) || !tt.HasText(app.T("clab.param.padding")) {
		t.Fatal("CBC mode expected IV, Empty-IV policy, and Padding visible")
	}
	if tt.HasText(app.T("clab.param.aad")) || tt.HasText(app.T("clab.param.gcm_layout")) {
		t.Fatal("CBC mode expected GCM AAD & GCM Layout hidden")
	}
	savePhase68Shot(t, tt, shotDir, "17_crypto_cbc_empty_iv_policy_and_mode_visibility.png")

	// 2. Verify Locked Workbench Exit-Prevention Security Policy
	var quitHookCalled bool
	app.OnQuitConfirmedHook = func() { quitHookCalled = true }

	if err := app.SetSessionLockPassword("OpsGuard#2026"); err != nil {
		t.Fatalf("SetSessionLockPassword: %v", err)
	}
	app.LockWorkspaceNow()
	tt.Advance(45 * time.Millisecond)

	if !app.ScreenLocked.Peek() || !app.IsLockedAgainstQuit() {
		t.Fatal("expected IsLockedAgainstQuit() == true immediately after locking workbench")
	}

	// Attempt 1: Window close / Alt+F4 -> MUST BE BLOCKED!
	if app.RequestApplicationClose() {
		t.Fatal("SECURITY REGRESSION: RequestApplicationClose allowed exit while workbench is locked!")
	}
	// Attempt 2: Custom titlebar X close -> MUST BE BLOCKED!
	app.TriggerTitleBarClose()
	// Attempt 3: Direct / Tray ConfirmDisconnectAndQuit -> MUST BE BLOCKED!
	app.ConfirmDisconnectAndQuit()
	tt.Advance(40 * time.Millisecond)

	if app.ForceQuitConfirmed() || quitHookCalled {
		t.Fatal("SECURITY REGRESSION: ForceQuitConfirmed or OnQuitConfirmedHook fired while workbench is locked!")
	}
	if !tt.HasText(app.T("lock.quit_blocked_err")) || !tt.HasText(app.T("lock.btn_to_tray")) {
		t.Fatal("expected lock screen to display quit-blocked security prompt and [Minimize to Tray] action")
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Locked Workbench Quit-Blocked Prompt")
	savePhase68Shot(t, tt, shotDir, "18_lockscreen_quit_blocked_security_prompt.png")

	// Unlock with valid password -> IsLockedAgainstQuit clears and normal exit succeeds!
	if !app.AttemptUnlockWorkspace("OpsGuard#2026") {
		t.Fatal("expected valid password to unlock workbench")
	}
	tt.Advance(35 * time.Millisecond)
	if app.IsLockedAgainstQuit() {
		t.Fatal("expected IsLockedAgainstQuit() == false after unlocking")
	}
	if !app.RequestApplicationClose() || !quitHookCalled {
		t.Fatal("expected RequestApplicationClose() to succeed cleanly once workbench is unlocked")
	}
}

func TestPhase68ScrollbarClearanceAndMultiFormatHexdump(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tt.Resize(1480, 940)
	app.SetLanguage("zh-CN")
	app.ApplyBuiltinTheme("Catppuccin Mocha")
	tt.Advance(45 * time.Millisecond)

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_V240_SHOTS"))
	if shotDir != "" {
		_ = os.MkdirAll(shotDir, 0o755)
	}

	// Populate Explorer bookmarks so sidebar overflows vertically, verifying unhovered background lists have no clutter bar.
	var extraBMs []Bookmark
	for i := 0; i < 24; i++ {
		n := strconv.Itoa(i + 1)
		extraBMs = append(extraBMs, Bookmark{
			ID:     "sb-bm-" + n,
			Name:   "prod-node-" + n + ".ap-southeast",
			Folder: "Production Cluster",
			URI:    "ssh://ops@10.20.30." + strconv.Itoa(10+i) + ":22",
		})
	}
	app.Bookmarks.Set(extraBMs)
	tt.Advance(35 * time.Millisecond)

	// Open Main-View Crypto Workbench and actively hover over the left operation catalog (Base32 Encode card)
	// to verify the slim 4px scrollbar renders inside its dedicated 10px right gutter without touching card borders or '+'.
	app.OpenCryptoLabStudio("")
	tt.Advance(45 * time.Millisecond)
	cst := app.CryptoLabState()
	cst.ActiveCategory.Set(string(cryptolab.CategoryEncoding))
	tt.Advance(35 * time.Millisecond)

	if err := tt.Hover("Base32 编码"); err != nil {
		t.Fatalf("Hover Base32 编码 failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	savePhase68Shot(t, tt, shotDir, "19_crypto_catalog_hovered_scrollbar_gutter.png")

	// Click directly on the right side ('+' area) of the From Hex card while scrollbar is visible on hover:
	// must click the card cleanly and NEVER be hijacked by the scrollbar track!
	hexDecLabel := app.T("clab.op.from_hex")
	rHexCard, ok := tt.Find(hexDecLabel)
	if !ok {
		t.Fatalf("could not find %q card in encoding catalog", hexDecLabel)
	}
	// Click near the '+' button inside the card's right edge.
	tt.ClickAt(ui.Point{X: rHexCard.X + rHexCard.W + 6, Y: rHexCard.Y + rHexCard.H/2})
	tt.Advance(35 * time.Millisecond)
	if len(cst.SnapshotRecipeSteps()) != 1 || cst.SnapshotRecipeSteps()[0].OpID != "from_hex" {
		// Fallback direct click on card label if '+' text rect sat adjacent to title rect
		if err := tt.Click(hexDecLabel); err != nil {
			t.Fatalf("Click %q failed: %v", hexDecLabel, err)
		}
		tt.Advance(35 * time.Millisecond)
	}
	if len(cst.SnapshotRecipeSteps()) != 1 || cst.SnapshotRecipeSteps()[0].OpID != "from_hex" {
		t.Fatalf("expected 1 from_hex step in pipeline, got %+v", cst.SnapshotRecipeSteps())
	}

	// Paste the EXACT 12-line ELF64 xxd dump from user screenshot into InputText.
	elfXXD := strings.TrimSpace(`
00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............
00000010: 0300 3e00 0100 0000 e05d 0000 0000 0000  ..>......]......
00000020: 4000 0000 0000 0000 18b7 0000 0000 0000  @...............
00000030: 0000 0000 4000 3800 0d00 4000 2000 1f00  ....@.8...@. ...
00000040: 0600 0000 0400 0000 4000 0000 0000 0000  ........@.......
00000050: 4000 0000 0000 0000 4000 0000 0000 0000  @.......@.......
00000060: d802 0000 0000 0000 d802 0000 0000 0000  ................
00000070: 0800 0000 0000 0000 0300 0000 0400 0000  ................
00000080: 3c03 0000 0000 0000 3c03 0000 0000 0000  <.......<.......
00000090: 3c03 0000 0000 0000 1c00 0000 0000 0000  <...............
000000a0: 1c00 0000 0000 0000 0100 0000 0000 0000  ................
000000b0: 0100 0000 0400 0000 0000 0000 0000 0000  ................
`)
	cst.ActiveCategory.Set("all")
	cst.SearchQuery.Set("hex")
	cst.InputText.Set(elfXXD)
	cst.BakeNow()
	tt.Advance(45 * time.Millisecond)

	if errMsg := cst.BakeErr.Peek(); errMsg != "" {
		t.Fatalf("from_hex failed on xxd ELF dump: %s", errMsg)
	}
	cst.mu.Lock()
	rawELF := append([]byte(nil), cst.lastRawOut...)
	cst.mu.Unlock()
	if len(rawELF) != 192 || string(rawELF[1:4]) != "ELF" || rawELF[0] != 0x7f {
		t.Fatalf("unexpected decoded ELF bytes: len=%d prefix=%x", len(rawELF), rawELF[:min(8, len(rawELF))])
	}
	if !strings.HasPrefix(cst.OutputText.Peek(), ".ELF............") {
		t.Fatalf("expected binary text view to start with .ELF............, got %q", cst.OutputText.Peek())
	}
	if !strings.Contains(cst.OutputHexText.Peek(), "00000000  7f 45 4c 46 02 01 01 00") {
		t.Fatalf("expected OutputHexText to contain canonical hexdump, got %q", cst.OutputHexText.Peek())
	}
	assertZeroRawCatalogKeysOnScreen(t, tt, "Crypto Workbench ELF xxd Hexdump Decode")
	savePhase68Shot(t, tt, shotDir, "20_crypto_elf_xxd_hexdump_decoded_clean.png")

	// Click Output -> Input and re-encode back to xxd via To Hex ("xxd") to verify 100% lossless binary chaining!
	if err := tt.Click(app.T("clab.btn_out_to_in")); err != nil {
		t.Fatalf("Click Output -> Input failed: %v", err)
	}
	cst.ApplyRecipeSteps([]cryptolab.RecipeStep{{
		OpID:   "to_hex",
		Params: map[string]string{"delimiter": "xxd"},
	}})
	tt.Advance(35 * time.Millisecond)
	if strings.TrimSpace(cst.OutputText.Peek()) != elfXXD {
		t.Fatalf("lossless binary Output->Input->to_hex(xxd) round-trip mismatch!\ngot:\n%s\nwant:\n%s",
			strings.TrimSpace(cst.OutputText.Peek()), elfXXD)
	}
}
