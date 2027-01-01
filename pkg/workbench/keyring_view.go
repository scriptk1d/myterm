// SPDX-License-Identifier: MIT
// Copyright (c) 2026 scriptk1d
// MIT AND LicenseRef-MITNC-1.0

/**
 * @file keyring_view.go
 * @brief Unified Keyring & KeePass (.kdbx 3.1 / 4.x / 4.1) Credential Vault Studio with live 1-second OTP codes,
 *        universal multi-format Import/Export (.kdbx, otpauth://, CSV, JSON), right-click ContextMenu & multi-select
 *        batch deletion, transparent Master-Password AES-256-GCM encryption status & inline 1-click setup,
 *        secret/OpenSSH keypair generator, and live connection credential binding (`?keyring_id=<uuid>`).
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/keepass"
	"myterm/pkg/keyring"
	"myterm/pkg/protocol"
	"myterm/pkg/sshagent"
	"myterm/pkg/sshkeys"
	"myterm/pkg/totp"
)

// KeyringStudioState holds per-AppState reactive UI signals and the thread-safe multi-source keyring.Manager.
type KeyringStudioState struct {
	Mgr *keyring.Manager

	Open      *ui.Signal[bool]
	ActiveTab *ui.Signal[string] // "vaults" | "generator"
	Rev       *ui.Signal[uint64]
	OTPTick   *ui.Signal[int64]
	StatusMsg *ui.Signal[string]
	ErrorMsg  *ui.Signal[string]

	// Source, Entry Filtering & Checkbox-Free Multi-Select Batch Operations
	SelectedSourceID   *ui.Signal[string] // "all" | "builtin" | mounted vault ID
	SearchQuery        *ui.Signal[string]
	FilterKind         *ui.Signal[string] // "" | "password" | "otp" | "ssh_key" | "api_token"
	SelectedEntryID    *ui.Signal[string]
	MultiSelectMode    *ui.Signal[bool]
	MultiSelectedMap   *ui.Signal[map[string]bool]
	BatchDeleteConfirm *ui.Signal[bool]
	LastClickedID      string

	// Inline Built-in Keyring Master Password Encryption Setup
	MasterPwDraftOpen *ui.Signal[bool]
	MasterPwInput     *ui.Signal[string]

	// Entry Inspector / Editor Draft
	EditID            *ui.Signal[string]
	EditSourceID      *ui.Signal[string]
	EditTitle         *ui.Signal[string]
	EditFolder        *ui.Signal[string]
	EditKind          *ui.Signal[string]
	EditHostPattern   *ui.Signal[string]
	EditUsername      *ui.Signal[string]
	EditPassword      *ui.Signal[string]
	RevealPassword    *ui.Signal[bool]
	EditTOTPSecret    *ui.Signal[string]
	RevealTOTPSecret  *ui.Signal[bool]
	EditPrivateKeyPEM *ui.Signal[string]
	EditPublicKeyLine *ui.Signal[string]
	EditKeyPassphrase *ui.Signal[string]
	EditKeyFP         *ui.Signal[string]
	EditSSHAlgo       *ui.Signal[string]
	EditAccessKeyID   *ui.Signal[string]
	EditSecretKey     *ui.Signal[string]
	EditNotes         *ui.Signal[string]

	// Inline KeePass (.kdbx) Unlock / Create / Import / Export Sub-Panel
	KDBXPanelMode   *ui.Signal[string] // "" | "unlock" | "create" | "import" | "export"
	KDBXTargetID    *ui.Signal[string]
	KDBXPath        *ui.Signal[string]
	KDBXName        *ui.Signal[string]
	KDBXPassword    *ui.Signal[string]
	KDBXKeyFilePath *ui.Signal[string]
	KDBXKDF         *ui.Signal[string] // "argon2d" | "argon2id" | "aes-kdf"
	KDBXCipher      *ui.Signal[string] // "chacha20" | "aes256-cbc" | "twofish-cbc"

	// Secret & Keypair Generator Tab
	GenMode        *ui.Signal[string] // "password" | "passphrase" | "ssh_key" | "token"
	GenLength      *ui.Signal[int]
	GenUpper       *ui.Signal[bool]
	GenLower       *ui.Signal[bool]
	GenDigits      *ui.Signal[bool]
	GenSymbols     *ui.Signal[bool]
	GenNoAmbiguous *ui.Signal[bool]
	GenWords       *ui.Signal[int]
	GenSeparator   *ui.Signal[string]
	GenTitleCase   *ui.Signal[bool]
	GenAppendDigit *ui.Signal[bool]
	GenSSHAlgo     *ui.Signal[string]
	GenSSHComment  *ui.Signal[string]
	GenSSHPass     *ui.Signal[string]
	GenTokenPrefix *ui.Signal[string]
	GenTokenFormat *ui.Signal[string] // "base64url" | "hex" | "totp"
	GenOutput      *ui.Signal[string]
	GenOutputPub   *ui.Signal[string]
	GenOutputFP    *ui.Signal[string]
	GenEntropyBits *ui.Signal[float64]
	GenSaveTitle   *ui.Signal[string]

	// New Connection Dialog Credential Binding per AppState
	ConnBoundKeyringID *ui.Signal[string]
	AuthPromptPickID   *ui.Signal[string]
	S3PickID           *ui.Signal[string]
	ProxyPickID        *ui.Signal[string]
}

var appKeyringMap sync.Map // map[*AppState]*KeyringStudioState

func newKeyringStudioState() *KeyringStudioState {
	initPW, initBits, _ := keyring.GeneratePassword(keyring.PasswordGenOptions{
		Length:           24,
		UseUpper:         true,
		UseLower:         true,
		UseDigits:        true,
		UseSymbols:       true,
		ExcludeAmbiguous: true,
	})
	st := &KeyringStudioState{
		Mgr:                keyring.NewManager(),
		Open:               ui.NewSignal(false),
		ActiveTab:          ui.NewSignal("vaults"),
		Rev:                ui.NewSignal[uint64](1),
		OTPTick:            ui.NewSignal(time.Now().Unix()),
		StatusMsg:          ui.NewSignal(""),
		ErrorMsg:           ui.NewSignal(""),
		SelectedSourceID:   ui.NewSignal("all"),
		SearchQuery:        ui.NewSignal(""),
		FilterKind:         ui.NewSignal(""),
		SelectedEntryID:    ui.NewSignal(""),
		MultiSelectMode:    ui.NewSignal(false),
		MultiSelectedMap:   ui.NewSignalFunc(map[string]bool{}, nil),
		BatchDeleteConfirm: ui.NewSignal(false),
		MasterPwDraftOpen:  ui.NewSignal(false),
		MasterPwInput:      ui.NewSignal(""),
		EditID:             ui.NewSignal(""),
		EditSourceID:       ui.NewSignal(keyring.SourceBuiltin),
		EditTitle:          ui.NewSignal(""),
		EditFolder:         ui.NewSignal("SSH"),
		EditKind:           ui.NewSignal(keyring.KindPassword),
		EditHostPattern:    ui.NewSignal(""),
		EditUsername:       ui.NewSignal("root"),
		EditPassword:       ui.NewSignal(""),
		RevealPassword:     ui.NewSignal(false),
		EditTOTPSecret:     ui.NewSignal(""),
		RevealTOTPSecret:   ui.NewSignal(false),
		EditPrivateKeyPEM:  ui.NewSignal(""),
		EditPublicKeyLine:  ui.NewSignal(""),
		EditKeyPassphrase:  ui.NewSignal(""),
		EditKeyFP:          ui.NewSignal(""),
		EditSSHAlgo:        ui.NewSignal("ed25519"),
		EditAccessKeyID:    ui.NewSignal(""),
		EditSecretKey:      ui.NewSignal(""),
		EditNotes:          ui.NewSignal(""),
		KDBXPanelMode:      ui.NewSignal(""),
		KDBXTargetID:       ui.NewSignal(""),
		KDBXPath:           ui.NewSignal(""),
		KDBXName:           ui.NewSignal("myterm-credentials"),
		KDBXPassword:       ui.NewSignal(""),
		KDBXKeyFilePath:    ui.NewSignal(""),
		KDBXKDF:            ui.NewSignal("argon2d"),
		KDBXCipher:         ui.NewSignal("chacha20"),
		GenMode:            ui.NewSignal("password"),
		GenLength:          ui.NewSignal(24),
		GenUpper:           ui.NewSignal(true),
		GenLower:           ui.NewSignal(true),
		GenDigits:          ui.NewSignal(true),
		GenSymbols:         ui.NewSignal(true),
		GenNoAmbiguous:     ui.NewSignal(true),
		GenWords:           ui.NewSignal(5),
		GenSeparator:       ui.NewSignal("-"),
		GenTitleCase:       ui.NewSignal(true),
		GenAppendDigit:     ui.NewSignal(true),
		GenSSHAlgo:         ui.NewSignal("ed25519"),
		GenSSHComment:      ui.NewSignal("ops@myterm"),
		GenSSHPass:         ui.NewSignal(""),
		GenTokenPrefix:     ui.NewSignal("mtk_"),
		GenTokenFormat:     ui.NewSignal("base64url"),
		GenOutput:          ui.NewSignal(initPW),
		GenOutputPub:       ui.NewSignal(""),
		GenOutputFP:        ui.NewSignal(""),
		GenEntropyBits:     ui.NewSignal(initBits),
		GenSaveTitle:       ui.NewSignal(""),
		ConnBoundKeyringID: ui.NewSignal(""),
		AuthPromptPickID:   ui.NewSignal(""),
		S3PickID:           ui.NewSignal(""),
		ProxyPickID:        ui.NewSignal(""),
	}
	return st
}

// HasKeyringState reports whether KeyringStudioState has been initialized for app without allocating it.
func (a *AppState) HasKeyringState() bool {
	if a == nil {
		return false
	}
	_, ok := appKeyringMap.Load(a)
	return ok
}

// IsKeyringOpenPeek reports whether the Keyring Studio dialog is currently open without allocating state.
func (a *AppState) IsKeyringOpenPeek() bool {
	if a == nil {
		return false
	}
	if v, ok := appKeyringMap.Load(a); ok {
		return v.(*KeyringStudioState).Open.Peek()
	}
	return false
}

// KeyringState returns the initialized KeyringStudioState for app.
func (a *AppState) KeyringState() *KeyringStudioState {
	if a == nil {
		return newKeyringStudioState()
	}
	if v, ok := appKeyringMap.Load(a); ok {
		return v.(*KeyringStudioState)
	}
	created := newKeyringStudioState()
	actual, loaded := appKeyringMap.LoadOrStore(a, created)
	if !loaded {
		a.bumpLazyStudiosRev()
	}
	return actual.(*KeyringStudioState)
}

func (st *KeyringStudioState) bumpRev() {
	st.Rev.Update(func(v uint64) uint64 { return v + 1 })
}

func (st *KeyringStudioState) clearKDBXTransientSecrets() {
	st.KDBXPassword.Set("")
	st.KDBXKeyFilePath.Set("")
}

// ToggleEntryMultiSelection toggles id inside MultiSelectedMap (supporting Shift-range when rangeOrder is provided).
func (st *KeyringStudioState) ToggleEntryMultiSelection(id string, shiftRange bool, visibleList []keyring.Entry) {
	if id == "" {
		return
	}
	cur := st.MultiSelectedMap.Peek()
	next := make(map[string]bool, len(cur)+4)
	for k, v := range cur {
		if v {
			next[k] = true
		}
	}
	if shiftRange && st.LastClickedID != "" && len(visibleList) > 0 {
		iA, iB := -1, -1
		for idx, item := range visibleList {
			if item.ID == st.LastClickedID {
				iA = idx
			}
			if item.ID == id {
				iB = idx
			}
		}
		if iA >= 0 && iB >= 0 {
			if iA > iB {
				iA, iB = iB, iA
			}
			for i := iA; i <= iB; i++ {
				next[visibleList[i].ID] = true
			}
			st.LastClickedID = id
			st.BatchDeleteConfirm.Set(false)
			st.MultiSelectedMap.Set(next)
			return
		}
	}

	if next[id] {
		delete(next, id)
	} else {
		next[id] = true
	}
	st.LastClickedID = id
	st.BatchDeleteConfirm.Set(false)
	st.MultiSelectedMap.Set(next)
}

// ClearMultiSelection clears all multi-selected credential IDs.
func (st *KeyringStudioState) ClearMultiSelection() {
	st.MultiSelectedMap.Set(map[string]bool{})
	st.BatchDeleteConfirm.Set(false)
}

// SelectedEntries returns the currently multi-selected keyring entries (or the single active entry if none multi-selected).
func (st *KeyringStudioState) SelectedEntries() []keyring.Entry {
	selMap := st.MultiSelectedMap.Peek()
	all := st.Mgr.ListAll("", "")
	var out []keyring.Entry
	if len(selMap) > 0 {
		for _, e := range all {
			if selMap[e.ID] {
				out = append(out, e)
			}
		}
	}
	if len(out) == 0 {
		if curID := st.SelectedEntryID.Peek(); curID != "" {
			if e, ok := st.Mgr.Lookup(curID); ok {
				out = append(out, e)
			}
		}
	}
	return out
}

// DeleteSingleEntry deletes a single credential entry from its owning source (Built-in or unlocked .kdbx) and persists Vault.
func (st *KeyringStudioState) DeleteSingleEntry(app *AppState, e keyring.Entry) error {
	src := e.SourceID
	if src == "" {
		src = keyring.SourceBuiltin
	}
	if err := st.Mgr.DeleteEntry(src, e.ID); err != nil {
		st.ErrorMsg.Set(err.Error())
		return err
	}
	selMap := st.MultiSelectedMap.Peek()
	if selMap[e.ID] {
		next := make(map[string]bool, len(selMap))
		for k, v := range selMap {
			if v && k != e.ID {
				next[k] = true
			}
		}
		st.MultiSelectedMap.Set(next)
	}
	if st.EditID.Peek() == e.ID || st.SelectedEntryID.Peek() == e.ID {
		remaining := st.Mgr.ListAll("", "")
		if len(remaining) > 0 {
			st.loadEntryIntoEditor(remaining[0])
		} else {
			st.resetEditorForNew()
		}
	}
	st.StatusMsg.Set(app.TP("kr.msg_deleted") + ": " + e.Title)
	st.ErrorMsg.Set("")
	st.bumpRev()
	app.SaveVaultOrWarn()
	return nil
}

// BatchDeleteSelectedEntries deletes all entries currently marked in MultiSelectedMap across Built-in and unlocked .kdbx stores.
func (st *KeyringStudioState) BatchDeleteSelectedEntries(app *AppState) int {
	selMap := st.MultiSelectedMap.Peek()
	if len(selMap) == 0 {
		return 0
	}
	all := st.Mgr.ListAll("", "")
	deleted := 0
	for _, e := range all {
		if !selMap[e.ID] {
			continue
		}
		src := e.SourceID
		if src == "" {
			src = keyring.SourceBuiltin
		}
		if err := st.Mgr.DeleteEntry(src, e.ID); err == nil {
			deleted++
		} else {
			st.ErrorMsg.Set(err.Error())
		}
	}
	st.ClearMultiSelection()
	remaining := st.Mgr.ListAll("", "")
	if len(remaining) > 0 {
		st.loadEntryIntoEditor(remaining[0])
	} else {
		st.resetEditorForNew()
	}
	if deleted > 0 {
		st.StatusMsg.Set(fmt.Sprintf(app.TP("kr.msg_batch_deleted_fmt"), deleted))
		st.bumpRev()
		app.SaveVaultOrWarn()
	}
	return deleted
}

// OpenKeyringStudio opens the Keyring & KeePass Vault Studio on the requested tab ("vaults" or "generator").
func (a *AppState) OpenKeyringStudio(tab string) {
	if a == nil {
		return
	}
	// Close sibling SSH Center tabs so switching or opening stays unified
	if a.SSHKeyMgr != nil {
		a.SSHKeyMgr.Open.Set(false)
	}
	if a.HostKeyUI != nil {
		a.HostKeyUI.ManagerOpen.Set(false)
	}
	getV220Aux(a).sshCfgTabOpen.Set(false)

	st := a.KeyringState()
	if tab == "generator" || tab == "vaults" {
		st.ActiveTab.Set(tab)
	}
	st.ErrorMsg.Set("")
	st.OTPTick.Set(time.Now().Unix())
	if st.SelectedEntryID.Peek() == "" {
		entries := st.Mgr.ListAll("", "")
		if len(entries) > 0 {
			st.loadEntryIntoEditor(entries[0])
		}
	}
	st.Open.Set(true)
}

// LockAllKeyringVaults locks all mounted external KeePass .kdbx databases in memory when workspace privacy lock engages.
func (a *AppState) LockAllKeyringVaults() {
	if a == nil {
		return
	}
	st := a.KeyringState()
	st.Mgr.LockAllKDBX()
	st.clearKDBXTransientSecrets()
	st.bumpRev()
}

// LoadKeyringFromVaultPayload restores built-in keyring entries and re-mounts saved .kdbx paths (in locked state).
func (a *AppState) LoadKeyringFromVaultPayload(entries []keyring.Entry, kdbxPaths []string) {
	if a == nil {
		return
	}
	st := a.KeyringState()
	st.Mgr.ResetBuiltin(entries)
	existingPaths := make(map[string]bool)
	for _, p := range st.Mgr.MountedKDBXPaths() {
		existingPaths[p] = true
	}
	for _, rawPath := range kdbxPaths {
		clean := strings.TrimSpace(rawPath)
		if clean == "" || existingPaths[clean] {
			continue
		}
		if info, err := os.Stat(clean); err == nil && !info.IsDir() {
			_, _ = st.Mgr.MountKDBX("", "", clean)
			existingPaths[clean] = true
		}
	}
	if list := st.Mgr.ListAll("", ""); len(list) > 0 && st.EditID.Peek() == "" {
		st.loadEntryIntoEditor(list[0])
	}
	st.bumpRev()
}

// SaveQuickSecretToKeyring creates a new built-in keyring entry from external studios (such as Crypto Workbench or S3 Manager).
func (a *AppState) SaveQuickSecretToKeyring(title, kind, user, secret, pubLine, accessKey, hostHint string) keyring.Entry {
	st := a.KeyringState()
	if strings.TrimSpace(title) == "" {
		title = "Saved Credential"
	}
	e := keyring.Entry{
		Title:       strings.TrimSpace(title),
		Folder:      "General",
		Kind:        kind,
		Username:    strings.TrimSpace(user),
		HostPattern: strings.TrimSpace(hostHint),
	}
	switch kind {
	case keyring.KindSSHKey:
		e.Folder = "SSH"
		e.PrivateKeyPEM = secret
		e.PublicKeyLine = pubLine
	case keyring.KindAPIToken:
		e.Folder = "API"
		e.AccessKeyID = strings.TrimSpace(accessKey)
		e.SecretKey = secret
		if e.AccessKeyID == "" {
			e.Password = secret
		}
	case keyring.KindOTP:
		e.Folder = "2FA"
		e.TOTPSecret = strings.TrimSpace(secret)
	default:
		e.Kind = keyring.KindPassword
		e.Password = secret
	}
	saved := st.Mgr.UpsertBuiltin(e)
	st.loadEntryIntoEditor(saved)
	st.bumpRev()
	a.SaveVaultOrWarn()
	return saved
}

func (st *KeyringStudioState) resetEditorForNew() {
	targetSrc := st.SelectedSourceID.Peek()
	if targetSrc == "" || targetSrc == "all" {
		targetSrc = keyring.SourceBuiltin
	} else if info, ok := st.Mgr.SourceByID(targetSrc); !ok || !info.Unlocked {
		targetSrc = keyring.SourceBuiltin
	}
	st.SelectedEntryID.Set("")
	st.EditID.Set("")
	st.EditSourceID.Set(targetSrc)
	st.EditTitle.Set("")
	st.EditFolder.Set("SSH")
	if fk := st.FilterKind.Peek(); fk != "" {
		st.EditKind.Set(fk)
		if fk == keyring.KindOTP {
			st.EditFolder.Set("2FA")
		}
	} else {
		st.EditKind.Set(keyring.KindPassword)
	}
	st.EditHostPattern.Set("")
	st.EditUsername.Set("root")
	st.EditPassword.Set("")
	st.RevealPassword.Set(false)
	st.EditTOTPSecret.Set("")
	st.RevealTOTPSecret.Set(false)
	st.EditPrivateKeyPEM.Set("")
	st.EditPublicKeyLine.Set("")
	st.EditKeyPassphrase.Set("")
	st.EditKeyFP.Set("")
	st.EditAccessKeyID.Set("")
	st.EditSecretKey.Set("")
	st.EditNotes.Set("")
	st.ErrorMsg.Set("")
}

func (st *KeyringStudioState) loadEntryIntoEditor(e keyring.Entry) {
	st.SelectedEntryID.Set(e.ID)
	st.EditID.Set(e.ID)
	src := e.SourceID
	if src == "" {
		src = keyring.SourceBuiltin
	}
	st.EditSourceID.Set(src)
	st.EditTitle.Set(e.Title)
	st.EditFolder.Set(e.Folder)
	if e.Kind == "" {
		st.EditKind.Set(keyring.KindPassword)
	} else {
		st.EditKind.Set(e.Kind)
	}
	st.EditHostPattern.Set(e.HostPattern)
	st.EditUsername.Set(e.Username)
	st.EditPassword.Set(e.Password)
	st.RevealPassword.Set(false)
	st.EditTOTPSecret.Set(e.TOTPSecret)
	st.RevealTOTPSecret.Set(false)
	st.EditPrivateKeyPEM.Set(e.PrivateKeyPEM)
	st.EditPublicKeyLine.Set(e.PublicKeyLine)
	st.EditKeyPassphrase.Set(e.KeyPassphrase)
	st.EditKeyFP.Set(e.KeyFingerprint)
	st.EditAccessKeyID.Set(e.AccessKeyID)
	st.EditSecretKey.Set(e.SecretKey)
	st.EditNotes.Set(e.Notes)
	st.ErrorMsg.Set("")
}

func (st *KeyringStudioState) saveEditorEntry(app *AppState) {
	title := strings.TrimSpace(st.EditTitle.Peek())
	// Allow pasting a full otpauth:// URI directly into EditTOTPSecret to auto-fill empty title/username
	rawOTP := strings.TrimSpace(st.EditTOTPSecret.Peek())
	if title == "" && strings.HasPrefix(strings.ToLower(rawOTP), "otpauth://") {
		if cfg, err := totp.Parse(rawOTP); err == nil {
			switch {
			case cfg.Issuer != "" && cfg.Account != "":
				title = cfg.Issuer + " (" + cfg.Account + ")"
			case cfg.Issuer != "":
				title = cfg.Issuer
			case cfg.Account != "":
				title = cfg.Account
			}
			if st.EditUsername.Peek() == "" || st.EditUsername.Peek() == "root" {
				if cfg.Account != "" {
					st.EditUsername.Set(cfg.Account)
				}
			}
			st.EditTitle.Set(title)
		}
	}
	if title == "" {
		st.ErrorMsg.Set(app.TP("kr.err_title_required"))
		return
	}
	if st.EditKind.Peek() == keyring.KindOTP && rawOTP == "" {
		st.ErrorMsg.Set(app.TP("kr.err_otp_required"))
		return
	}
	src := strings.TrimSpace(st.EditSourceID.Peek())
	if src == "" {
		src = keyring.SourceBuiltin
	}
	entry := keyring.Entry{
		ID:             strings.TrimSpace(st.EditID.Peek()),
		SourceID:       src,
		Title:          title,
		Folder:         strings.TrimSpace(st.EditFolder.Peek()),
		Kind:           st.EditKind.Peek(),
		HostPattern:    strings.TrimSpace(st.EditHostPattern.Peek()),
		Username:       strings.TrimSpace(st.EditUsername.Peek()),
		Password:       st.EditPassword.Peek(),
		TOTPSecret:     rawOTP,
		PrivateKeyPEM:  strings.TrimSpace(st.EditPrivateKeyPEM.Peek()),
		PublicKeyLine:  strings.TrimSpace(st.EditPublicKeyLine.Peek()),
		KeyPassphrase:  st.EditKeyPassphrase.Peek(),
		KeyFingerprint: strings.TrimSpace(st.EditKeyFP.Peek()),
		AccessKeyID:    strings.TrimSpace(st.EditAccessKeyID.Peek()),
		SecretKey:      st.EditSecretKey.Peek(),
		Notes:          st.EditNotes.Peek(),
	}
	saved, err := st.Mgr.UpsertEntry(src, entry)
	if err != nil {
		st.ErrorMsg.Set(err.Error())
		return
	}
	st.loadEntryIntoEditor(saved)
	st.StatusMsg.Set(app.TP("kr.msg_saved") + ": " + saved.Title)
	st.ErrorMsg.Set("")
	st.bumpRev()
	app.SaveVaultOrWarn()
}

func (st *KeyringStudioState) regeneratePreview() {
	mode := st.GenMode.Peek()
	switch mode {
	case "passphrase":
		out, bits, err := keyring.GeneratePassphrase(keyring.PassphraseOptions{
			Words:       st.GenWords.Peek(),
			Separator:   st.GenSeparator.Peek(),
			TitleCase:   st.GenTitleCase.Peek(),
			AppendDigit: st.GenAppendDigit.Peek(),
		})
		if err == nil {
			st.GenOutput.Set(out)
			st.GenOutputPub.Set("")
			st.GenOutputFP.Set("")
			st.GenEntropyBits.Set(bits)
		}
	case "ssh_key":
		priv, pub, fp, _, err := keyring.GenerateSSHKeyEntry(
			st.GenSSHAlgo.Peek(),
			st.GenSSHComment.Peek(),
			st.GenSSHPass.Peek(),
		)
		if err == nil {
			st.GenOutput.Set(priv)
			st.GenOutputPub.Set(pub)
			st.GenOutputFP.Set(fp)
			bits := 256.0
			switch st.GenSSHAlgo.Peek() {
			case "ecdsa-p384":
				bits = 384
			case "rsa-2048":
				bits = 112
			case "rsa-4096":
				bits = 140
			}
			st.GenEntropyBits.Set(bits)
		}
	case "token":
		if st.GenTokenFormat.Peek() == "totp" {
			sec, uri, err := keyring.GenerateTOTPSecret("myterm", st.GenSSHComment.Peek())
			if err == nil {
				st.GenOutput.Set(sec)
				st.GenOutputPub.Set(uri)
				st.GenOutputFP.Set("RFC 6238 SHA1 6-Digit / 30s")
				st.GenEntropyBits.Set(160)
			}
		} else {
			tok, err := keyring.GenerateAPIToken(st.GenTokenPrefix.Peek(), 32, st.GenTokenFormat.Peek())
			if err == nil {
				st.GenOutput.Set(tok)
				st.GenOutputPub.Set("")
				st.GenOutputFP.Set("")
				st.GenEntropyBits.Set(256)
			}
		}
	default:
		pw, bits, err := keyring.GeneratePassword(keyring.PasswordGenOptions{
			Length:           st.GenLength.Peek(),
			UseUpper:         st.GenUpper.Peek(),
			UseLower:         st.GenLower.Peek(),
			UseDigits:        st.GenDigits.Peek(),
			UseSymbols:       st.GenSymbols.Peek(),
			ExcludeAmbiguous: st.GenNoAmbiguous.Peek(),
		})
		if err == nil {
			st.GenOutput.Set(pw)
			st.GenOutputPub.Set("")
			st.GenOutputFP.Set("")
			st.GenEntropyBits.Set(bits)
		}
	}
}

func (st *KeyringStudioState) buildKDBXCreds() (keepass.Credentials, error) {
	pw := st.KDBXPassword.Peek()
	kfPath := strings.TrimSpace(st.KDBXKeyFilePath.Peek())
	var kfBytes []byte
	if kfPath != "" {
		b, err := os.ReadFile(kfPath)
		if err != nil {
			return keepass.Credentials{}, err
		}
		kfBytes = b
	}
	hasPw := pw != "" || len(kfBytes) == 0
	return keepass.Credentials{
		Password:    pw,
		HasPassword: hasPw,
		KeyFileData: kfBytes,
	}, nil
}

func (st *KeyringStudioState) buildKDBXSaveOptions() keepass.SaveOptions {
	opts := keepass.DefaultSaveOptions()
	switch st.KDBXKDF.Peek() {
	case "argon2id":
		opts.KDF = keepass.KDFArgon2id
	case "aes-kdf":
		opts.KDF = keepass.KDFAES
	default:
		opts.KDF = keepass.KDFArgon2d
	}
	switch st.KDBXCipher.Peek() {
	case "aes256-cbc":
		opts.Cipher = keepass.CipherAES256
	case "twofish-cbc":
		opts.Cipher = keepass.CipherTwofish
	default:
		opts.Cipher = keepass.CipherChaCha20
	}
	return opts
}

func formatGroupedOTPCode(code string) string {
	n := len(code)
	switch {
	case n == 6:
		return code[:3] + " " + code[3:]
	case n == 8:
		return code[:4] + " " + code[4:]
	case n == 7:
		return code[:3] + " " + code[3:]
	default:
		return code
	}
}

// ============================================================================
// Runtime Connection Credential Resolution (`?keyring_id=<uuid>`)
// ============================================================================

// ResolveKeyringForURI inspects rawURI for `keyring_id` and produces an in-memory ConfigMap override
// carrying live password, private_key_pem, passphrase, totp_secret, or S3 access keys without modifying saved URIs.
func (a *AppState) ResolveKeyringForURI(rawURI string) (protocol.ConfigMap, string, error) {
	if a == nil || strings.TrimSpace(rawURI) == "" {
		return nil, "", nil
	}
	_, parsed, err := protocol.ParseURI(rawURI)
	if err != nil {
		return nil, "", nil
	}
	krID := strings.TrimSpace(parsed.String("keyring_id"))
	if krID == "" {
		return nil, "", nil
	}
	st := a.KeyringState()
	entry, ok := st.Mgr.Lookup(krID)
	if !ok {
		if st.Mgr.HasLockedVaults() {
			lockedName := "KeePass (.kdbx)"
			for _, src := range st.Mgr.Sources() {
				if src.ID != keyring.SourceBuiltin && !src.Unlocked {
					lockedName = src.Name
					st.KDBXPanelMode.Set("unlock")
					st.KDBXTargetID.Set(src.ID)
					st.KDBXPath.Set(src.Path)
					st.clearKDBXTransientSecrets()
					break
				}
			}
			return nil, lockedName, fmt.Errorf("keyring credential %s resides in locked KeePass database %q", krID, lockedName)
		}
		return nil, "", fmt.Errorf("keyring credential %q not found", krID)
	}

	overrides := protocol.ConfigMap{}
	if strings.TrimSpace(parsed.String("user")) == "" && strings.TrimSpace(entry.Username) != "" {
		overrides["user"] = strings.TrimSpace(entry.Username)
	}
	if entry.TOTPSecret != "" && strings.TrimSpace(parsed.String("totp_secret")) == "" {
		overrides["totp_secret"] = entry.TOTPSecret
	}
	switch entry.Kind {
	case keyring.KindSSHKey:
		if strings.TrimSpace(entry.PrivateKeyPEM) != "" {
			overrides["private_key_pem"] = entry.PrivateKeyPEM
			if entry.KeyPassphrase != "" {
				overrides["passphrase"] = entry.KeyPassphrase
			}
			curAuth := strings.TrimSpace(parsed.String("auth_method"))
			if curAuth == "" || curAuth == "auto" || curAuth == "password" {
				overrides["auth_method"] = "key"
			}
		}
		if entry.Password != "" && strings.TrimSpace(parsed.String("password")) == "" {
			overrides["password"] = entry.Password
		}
	case keyring.KindAPIToken:
		if entry.AccessKeyID != "" {
			overrides["access_key_id"] = entry.AccessKeyID
			overrides["user"] = entry.AccessKeyID
		}
		if entry.SecretKey != "" {
			overrides["secret_access_key"] = entry.SecretKey
			overrides["password"] = entry.SecretKey
			overrides["relay_token"] = entry.SecretKey
		} else if entry.Password != "" {
			overrides["secret_access_key"] = entry.Password
			overrides["password"] = entry.Password
		}
	default:
		if entry.Password != "" {
			overrides["password"] = entry.Password
		}
		if strings.TrimSpace(entry.PrivateKeyPEM) != "" {
			overrides["private_key_pem"] = entry.PrivateKeyPEM
			if entry.KeyPassphrase != "" {
				overrides["passphrase"] = entry.KeyPassphrase
			}
		}
	}
	return overrides, "", nil
}

// LaunchConnectionWithKeyringEntry opens the New Connection dialog pre-bound to entry.
func (a *AppState) LaunchConnectionWithKeyringEntry(e keyring.Entry) {
	if a == nil || a.DraftState == nil {
		return
	}
	d := a.DraftState
	st := a.KeyringState()
	st.Open.Set(false)
	a.CloseSSHSecurityCenter()

	drvName := "ssh"
	scheme := "ssh"
	host := strings.TrimSpace(e.HostPattern)
	port := ""
	if strings.Contains(host, "://") {
		if u, err := url.Parse(host); err == nil && u.Scheme != "" {
			if drv, ok := d.Reg.DriverByScheme(u.Scheme); ok {
				drvName = drv.Meta().Name
				scheme = u.Scheme
			}
			host = u.Hostname()
			port = u.Port()
		}
	} else if h, p := splitHostAndOptionalPort(host); h != "" && p > 0 {
		host = h
		port = strconv.Itoa(p)
	}
	if e.Kind == keyring.KindAPIToken && (e.AccessKeyID != "" || strings.Contains(strings.ToLower(e.HostPattern), "s3")) {
		drvName = "s3"
		scheme = "s3s"
	}

	fam := FamilyForDriver(drvName)
	d.SelectCategory(fam)
	d.SelectedDriver.Set(drvName)
	d.SelectedScheme.Set(scheme)
	d.EditingBookmarkID.Set("")
	d.SessionTitle.Set("")
	st.ConnBoundKeyringID.Set(e.ID)
	a.ApplyKeyringEntryToNewConnDraft(d, drvName, e, true)
	if host != "" {
		if drvName == "mydesk" && len(mydeskNormalizeDigitsOnly(host)) == 9 {
			d.strSig("mydesk", "device_id").Set(host)
		} else {
			d.strSig(drvName, "host").Set(host)
		}
	}
	if port != "" {
		d.strSig(drvName, "port").Set(port)
	}
	a.NewConnOpen.Set(true)
}

func mydeskNormalizeDigitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ApplyKeyringEntryToNewConnDraft populates username and auth fields on NewConnDialogState from e.
func (a *AppState) ApplyKeyringEntryToNewConnDraft(d *NewConnDialogState, drvName string, e keyring.Entry, bindDynamic bool) {
	if a == nil || d == nil {
		return
	}
	if drvName == "ipmi" {
		ipSt := a.ensureIPMINewConnUI()
		if e.Username != "" {
			ipSt.Username.Set(e.Username)
		}
		if e.Password != "" {
			ipSt.Password.Set(e.Password)
		}
	}
	if e.Username != "" {
		d.strSig(drvName, "user").Set(e.Username)
	}
	if e.Kind == keyring.KindAPIToken && drvName == "s3" {
		if e.AccessKeyID != "" {
			d.strSig("s3", "access_key_id").Set(e.AccessKeyID)
		}
		if !bindDynamic && e.SecretKey != "" {
			d.strSig("s3", "secret_access_key").Set(e.SecretKey)
		}
		return
	}
	if e.Kind == keyring.KindSSHKey && (drvName == "ssh" || drvName == "sftp") {
		d.strSig(drvName, "auth_method").Set("key")
	}
	if !bindDynamic {
		if e.Password != "" {
			d.strSig(drvName, "password").Set(e.Password)
		}
		if e.TOTPSecret != "" && (drvName == "ssh" || drvName == "sftp") {
			d.strSig(drvName, "totp_secret").Set(e.TOTPSecret)
		}
		if e.KeyPassphrase != "" && (drvName == "ssh" || drvName == "sftp") {
			d.strSig(drvName, "passphrase").Set(e.KeyPassphrase)
		}
	} else {
		d.strSig(drvName, "password").Set("")
	}
}

// ============================================================================
// Embedded Credential Pickers Across New Connection, SOCKS5, SSH Auth & S3
// ============================================================================

// DriverSupportsKeyringCredentials reports whether drvName accepts user/password/key/token credentials.
func DriverSupportsKeyringCredentials(drvName string) bool {
	switch drvName {
	case "ssh", "sftp", "mydesk", "rdp", "vnc", "libvirt", "ftp", "s3", "ipmi":
		return true
	default:
		return false
	}
}

// RenderNewConnKeyringBar renders the anti-squish 1-row Keyring / KeePass credential selector inside New Connection.
func RenderNewConnKeyringBar(app *AppState, d *NewConnDialogState, drvName string) {
	if app == nil || d == nil || !DriverSupportsKeyringCredentials(drvName) {
		return
	}
	st := app.KeyringState()
	ui.Dynamic(func() {
		_ = st.Rev.Get()
		_ = app.Locale.Get()
		hostHint := strings.TrimSpace(d.strSig(drvName, "host").Get())
		if drvName == "mydesk" && hostHint == "" {
			hostHint = strings.TrimSpace(d.strSig("mydesk", "device_id").Get())
		}
		all := st.Mgr.ListAll("", "")
		matched := st.Mgr.MatchForHost(hostHint, "", drvName)
		matchSet := make(map[string]bool, len(matched))

		opts := make([]string, 0, len(all)+1)
		labels := make(map[string]string, len(all)+1)
		opts = append(opts, "")
		labels[""] = app.T("kr.conn_manual_opt")

		for _, m := range matched {
			matchSet[m.ID] = true
			opts = append(opts, m.ID)
			labels[m.ID] = "* " + formatKeyringOptionLabel(app, m)
		}
		for _, e := range all {
			if matchSet[e.ID] {
				continue
			}
			opts = append(opts, e.ID)
			labels[e.ID] = formatKeyringOptionLabel(app, e)
		}

		ui.Row().Style(
			s.Gap(8),
			s.Align(s.Center),
			s.Padding(6, 10),
			s.Radius(5),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Width(s.Fill),
		).Children(func() {
			ui.Icon(IconKey).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
			ui.Text(app.T("kr.conn_bar_label")).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.Shrink(0), s.SingleLine(true))
			ui.SelectNamed(st.ConnBoundKeyringID, opts, func(id string) string {
				if l, ok := labels[id]; ok {
					return l
				}
				return id
			}).OnChange(func() {
				selID := st.ConnBoundKeyringID.Peek()
				if selID == "" {
					return
				}
				if entry, ok := st.Mgr.Lookup(selID); ok {
					app.ApplyKeyringEntryToNewConnDraft(d, drvName, entry, true)
				}
			}).Style(s.Grow(1), s.MinWidth(180))

			if boundID := st.ConnBoundKeyringID.Get(); boundID != "" {
				ui.Button(app.T("kr.conn_fill_once")).
					Style(s.Shrink(0), s.FontSize(11)).
					OnClick(func() {
						if entry, ok := st.Mgr.Lookup(boundID); ok {
							st.ConnBoundKeyringID.Set("")
							app.ApplyKeyringEntryToNewConnDraft(d, drvName, entry, false)
						}
					})
				ui.Button(app.T("kr.conn_unbind")).
					Style(s.Shrink(0), s.FontSize(11)).
					OnClick(func() {
						st.ConnBoundKeyringID.Set("")
					})
			}
			if st.Mgr.HasLockedVaults() {
				ui.Button(app.T("kr.unlock_kdbx_short")).
					Style(s.Shrink(0), s.FontSize(11)).
					OnClick(func() {
						app.OpenKeyringStudio("vaults")
					})
			}
			ui.Button(app.T("kr.manage_short")).
				Style(s.Shrink(0), s.FontSize(11)).
				OnClick(func() {
					app.OpenKeyringStudio("vaults")
				})
		})
		if st.ConnBoundKeyringID.Get() != "" {
			ui.Text("[OK] "+app.T("kr.conn_bound_hint")).
				Style(s.FontSize(10), s.TextColor(s.Hex("#10b981")), s.Padding(1, 4))
		}
	})
}

func formatKeyringOptionLabel(app *AppState, e keyring.Entry) string {
	kindTag := app.T("kr.kind_short_" + e.Kind)
	if kindTag == "" || strings.HasPrefix(kindTag, "kr.") {
		kindTag = e.Kind
	}
	srcTag := ""
	if e.SourceID != "" && e.SourceID != keyring.SourceBuiltin {
		srcTag = " [KeePass]"
	}
	if e.Username != "" {
		return fmt.Sprintf("%s (%s · %s)%s", e.Title, e.Username, kindTag, srcTag)
	}
	return fmt.Sprintf("%s (%s)%s", e.Title, kindTag, srcTag)
}

// RenderSOCKS5KeyringPicker renders a 1-click Keyring fill selector inside New Connection -> Proxy & TLS.
func RenderSOCKS5KeyringPicker(app *AppState, d *NewConnDialogState) {
	if app == nil || d == nil {
		return
	}
	st := app.KeyringState()
	ui.Dynamic(func() {
		_ = st.Rev.Get()
		_ = app.Locale.Get()
		entries := st.Mgr.ListAll("", keyring.KindPassword)
		if len(entries) == 0 {
			return
		}
		opts := []string{""}
		labels := map[string]string{"": app.T("kr.proxy_fill_ph")}
		for _, e := range entries {
			opts = append(opts, e.ID)
			labels[e.ID] = formatKeyringOptionLabel(app, e)
		}
		ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Icon(IconKey).Style(s.Width(12), s.Height(12), s.TextColor(s.Palette.Accent), s.Shrink(0))
			ui.SelectNamed(st.ProxyPickID, opts, func(id string) string {
				return labels[id]
			}).OnChange(func() {
				if entry, ok := st.Mgr.Lookup(st.ProxyPickID.Peek()); ok {
					if entry.Username != "" {
						d.SOCKS5User.Set(entry.Username)
					}
					if entry.Password != "" {
						d.SOCKS5Pass.Set(entry.Password)
					}
					st.ProxyPickID.Set("")
				}
			}).Style(s.Grow(1), s.MinWidth(0))
		})
	})
}

// RenderSSHAuthPromptKeyringBar renders an inline Keyring / KeePass credential filler inside the interactive SSH Auth Prompt dialog.
func RenderSSHAuthPromptKeyringBar(app *AppState, target, user, kind string) {
	if app == nil || app.SSHAuthUI == nil {
		return
	}
	st := app.KeyringState()
	ui.Dynamic(func() {
		_ = st.Rev.Get()
		_ = app.Locale.Get()
		hostOnly, _ := splitHostAndOptionalPort(target)
		matched := st.Mgr.MatchForHost(hostOnly, user, "ssh")
		all := st.Mgr.ListAll("", "")
		seen := make(map[string]bool)
		opts := []string{""}
		labels := map[string]string{"": app.T("kr.sshauth_pick_ph")}
		for _, m := range matched {
			seen[m.ID] = true
			opts = append(opts, m.ID)
			labels[m.ID] = "* " + formatKeyringOptionLabel(app, m)
		}
		for _, e := range all {
			if !seen[e.ID] {
				opts = append(opts, e.ID)
				labels[e.ID] = formatKeyringOptionLabel(app, e)
			}
		}
		ui.Row().Style(
			s.Gap(6),
			s.Align(s.Center),
			s.Padding(6, 8),
			s.Radius(5),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Width(s.Fill),
		).Children(func() {
			ui.Icon(IconKey).Style(s.Width(12.5), s.Height(12.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
			ui.SelectNamed(st.AuthPromptPickID, opts, func(id string) string {
				return labels[id]
			}).OnChange(func() {
				entry, ok := st.Mgr.Lookup(st.AuthPromptPickID.Peek())
				st.AuthPromptPickID.Set("")
				if !ok {
					return
				}
				if entry.TOTPSecret != "" {
					app.SSHAuthUI.TOTPSecret.Set(entry.TOTPSecret)
				}
				if len(app.SSHAuthUI.AnswerSigs) > 0 {
					if kind == "passphrase" && entry.KeyPassphrase != "" {
						app.SSHAuthUI.AnswerSigs[0].Set(entry.KeyPassphrase)
					} else if entry.Password != "" {
						app.SSHAuthUI.AnswerSigs[0].Set(entry.Password)
					} else if entry.TOTPSecret != "" {
						app.FillTOTPIntoSSHAuthPrompt()
					}
				}
			}).Style(s.Grow(1), s.MinWidth(0))
			ui.Button(app.T("kr.manage_short")).Style(s.Shrink(0), s.FontSize(11)).OnClick(func() {
				app.OpenKeyringStudio("vaults")
			})
		})
	})
}

// RenderS3KeyringBar renders 1-click Keyring AK/SK fill & save actions inside S3 Account Manager.
func RenderS3KeyringBar(app *AppState) {
	if app == nil || app.S3UI == nil {
		return
	}
	st := app.KeyringState()
	s3st := app.S3UI
	ui.Dynamic(func() {
		_ = st.Rev.Get()
		_ = app.Locale.Get()
		tokens := st.Mgr.ListAll("", keyring.KindAPIToken)
		opts := []string{""}
		labels := map[string]string{"": app.T("kr.s3_pick_ph")}
		for _, e := range tokens {
			opts = append(opts, e.ID)
			labels[e.ID] = formatKeyringOptionLabel(app, e)
		}
		ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Icon(IconKey).Style(s.Width(12.5), s.Height(12.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
			ui.SelectNamed(st.S3PickID, opts, func(id string) string {
				return labels[id]
			}).OnChange(func() {
				entry, ok := st.Mgr.Lookup(st.S3PickID.Peek())
				st.S3PickID.Set("")
				if !ok {
					return
				}
				if entry.AccessKeyID != "" {
					s3st.AccessKeyID.Set(entry.AccessKeyID)
				} else if entry.Username != "" {
					s3st.AccessKeyID.Set(entry.Username)
				}
				if entry.SecretKey != "" {
					s3st.SecretAccessKey.Set(entry.SecretKey)
				} else if entry.Password != "" {
					s3st.SecretAccessKey.Set(entry.Password)
				}
			}).Style(s.Grow(1), s.MinWidth(0))

			ui.Button(app.T("kr.s3_save_btn")).Style(s.Shrink(0), s.FontSize(11)).OnClick(func() {
				ak := strings.TrimSpace(s3st.AccessKeyID.Peek())
				sk := strings.TrimSpace(s3st.SecretAccessKey.Peek())
				if ak == "" || sk == "" {
					s3st.ErrorMsg.Set(app.TP("kr.s3_need_aksk"))
					return
				}
				host := strings.TrimSpace(s3st.Host.Peek())
				title := "S3 · " + ak
				if host != "" {
					title = "S3 · " + host + " (" + ak + ")"
				}
				app.SaveQuickSecretToKeyring(title, keyring.KindAPIToken, ak, sk, "", ak, host)
				s3st.StatusMsg.Set(app.TP("kr.msg_saved") + ": " + title)
			})
			ui.Button(app.T("kr.manage_short")).Style(s.Shrink(0), s.FontSize(11)).OnClick(func() {
				app.OpenKeyringStudio("vaults")
			})
		})
	})
}

// ============================================================================
// Unified Keyring & KeePass (.kdbx) Vault Studio Modal (1140px Shared Frame)
// ============================================================================

// RenderKeyringStudioDialog mounts Tab 4 of the unified 1140px resizable SSH Security & Keyring Center.
func RenderKeyringStudioDialog(app *AppState) {
	if app == nil {
		return
	}
	st := app.KeyringState()

	// Live 1-second OTP ticker active only while Keyring Studio is open
	ui.Effect(func() {
		if !st.Open.Get() {
			return
		}
		stopCh := make(chan struct{})
		go func() {
			tk := time.NewTicker(1 * time.Second)
			defer tk.Stop()
			for {
				select {
				case <-stopCh:
					return
				case now := <-tk.C:
					app.PostUI(func() {
						st.OTPTick.Set(now.Unix())
					})
				}
			}
		}()
		ui.OnCleanup(func() {
			close(stopCh)
		})
	})

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "sshcenter.title", 1140, 0)

		ui.Column().Style(s.Gap(8), s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
			// Integrated 4-tab SSH Security & Keyring Center Header with Universal Import/Export Menu
			RenderSSHSecurityCenterHeaderWithExtra(app, SSHCenterTabKeyring, func() {
				renderKeyringUniversalImportExportMenu(app, st)
			}, func() {
				st.Open.Set(false)
			})

			// Level-2 Sub-Tab Pills (visually distinct from the Level-1 SSH Security Center bar above)
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				_ = st.Rev.Get()
				curSub := st.ActiveTab.Get()
				vaultLbl := fmt.Sprintf("%s (%d)", app.T("kr.tab_vaults"), len(st.Mgr.ListAll("", "")))
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ChipButton(vaultLbl, vaultLbl, curSub == "vaults", func() { st.ActiveTab.Set("vaults") })
					ChipButton(app.T("kr.tab_generator"), app.TP("kr.tab_generator"), curSub == "generator", func() { st.ActiveTab.Set("generator") })
				})
			})

			// Built-in Keyring Master-Password Encryption Transparency & 1-Click Inline Setup Banner
			renderBuiltinKeyringEncryptionBanner(app, st)

			// Status / Error Banner
			ui.Dynamic(func() {
				errTxt := st.ErrorMsg.Get()
				okTxt := st.StatusMsg.Get()
				if errTxt != "" {
					ui.Row().Style(
						s.Padding(5, 10), s.Radius(4),
						s.Background(s.RGBA(239, 68, 68, 0.14)),
						s.BorderWidth(1), s.BorderColor(s.Palette.Danger),
						s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill),
					).Children(func() {
						ui.Text(errTxt).Style(s.FontSize(11), s.TextColor(s.Palette.Danger), s.Grow(1), s.MinWidth(0))
						GhostPillButton("×", app.TP("conn.close"), false, func() { st.ErrorMsg.Set("") })
					})
				} else if okTxt != "" {
					ui.Row().Style(
						s.Padding(5, 10), s.Radius(4),
						s.Background(s.RGBA(16, 185, 129, 0.12)),
						s.BorderWidth(1), s.BorderColor(s.Hex("#10b981")),
						s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill),
					).Children(func() {
						ui.Text(okTxt).Style(s.FontSize(11), s.TextColor(s.Hex("#10b981")), s.Grow(1), s.MinWidth(0))
						GhostPillButton("×", app.TP("conn.close"), false, func() { st.StatusMsg.Set("") })
					})
				}
			})

			ui.Show(func() bool { return st.ActiveTab.Get() == "vaults" }, func() {
				renderKeyringVaultsThreeColumnBody(app, st)
			})
			ui.Show(func() bool { return st.ActiveTab.Get() == "generator" }, func() {
				renderKeyringGeneratorBody(app, st)
			})

			ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Width(s.Fill), s.Shrink(0)).Children(func() {
				SecondaryButton(func() string { return app.T("conn.close") }, func() {
					st.Open.Set(false)
				})
			})
			RenderStudioResizeCornerGrip(app, "sshcenter.title", 1140, 0)
		})
	})
}

func renderBuiltinKeyringEncryptionBanner(app *AppState, st *KeyringStudioState) {
	if app == nil || app.VaultEncrypted == nil {
		return
	}
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		isEnc := app.VaultEncrypted.Get()
		if isEnc {
			return
		}
		draftOpen := st.MasterPwDraftOpen.Get()
		ui.Column().Style(
			s.Gap(6),
			s.Padding(7, 10),
			s.Radius(5),
			s.Background(s.RGBA(245, 158, 11, 0.12)),
			s.BorderWidth(1),
			s.BorderColor(s.Hex("#f59e0b")),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Icon(IconShield).Style(s.Width(13), s.Height(13), s.TextColor(s.Hex("#f59e0b")), s.Shrink(0))
					ui.Text(app.T("kr.vault_unenc_notice")).
						Style(s.FontSize(11), s.TextColor(s.Hex("#f59e0b")), s.Grow(1), s.MinWidth(0))
				})
				if !draftOpen {
					ui.Button(app.T("kr.btn_enable_master_pw")).
						Style(s.Shrink(0), s.FontSize(10.5)).
						OnClick(func() {
							st.MasterPwInput.Set("")
							st.MasterPwDraftOpen.Set(true)
						})
				}
			})

			if draftOpen {
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					PasswordInputWithEye(app, st.MasterPwInput, PasswordInputOptions{
						Placeholder: app.TP("kr.master_pw_setup_ph"),
						OuterStyle:  []s.Attr{s.Grow(1), s.MinWidth(0)},
					})
					ui.PrimaryButton(app.T("kr.btn_confirm_master_pw")).
						Style(s.Shrink(0), s.FontSize(11)).
						OnClick(func() {
							pw := strings.TrimSpace(st.MasterPwInput.Peek())
							if len(pw) < 4 {
								st.ErrorMsg.Set(app.TP("kr.err_master_pw_short"))
								return
							}
							if err := app.SetOrRotateMasterPassword("", pw); err != nil {
								st.ErrorMsg.Set(err.Error())
								return
							}
							st.MasterPwInput.Set("")
							st.MasterPwDraftOpen.Set(false)
							st.StatusMsg.Set(app.TP("kr.msg_master_pw_enabled"))
							st.bumpRev()
						})
					GhostPillButton(app.T("conn.cancel"), app.TP("conn.cancel"), false, func() {
						st.MasterPwDraftOpen.Set(false)
					})
				})
			}
		})
	})
}

func renderKeyringUniversalImportExportMenu(app *AppState, st *KeyringStudioState) {
	ui.ButtonBase().
		PopoverMenuButton(func(m *ui.Menu) {
			// 1. KeePass (.kdbx) Import / Export
			m.Item(app.TP("kr.btn_import_kdbx")).OnClick(func() {
				st.clearKDBXTransientSecrets()
				st.KDBXPanelMode.Set("import")
			})
			m.Item(app.TP("kr.btn_export_kdbx")).OnClick(func() {
				st.clearKDBXTransientSecrets()
				st.KDBXPanelMode.Set("export")
				if st.KDBXPath.Peek() == "" {
					if home, err := os.UserHomeDir(); err == nil {
						st.KDBXPath.Set(filepath.Join(home, "myterm-export.kdbx"))
					}
				}
			})
			m.Separator()

			// 2. OTP (`otpauth://` URI list) Import / Export
			m.Item(app.TP("kr.menu_import_otp")).OnClick(func() {
				app.OpenVisualFilePicker(PickerOpenFile, app.TP("kr.menu_import_otp"), "", []string{".txt", ".otp", ".uri"}, func(picked string) {
					raw, err := os.ReadFile(picked)
					if err != nil {
						st.ErrorMsg.Set(err.Error())
						return
					}
					items, iErr := keyring.ImportOTPAuthList(string(raw))
					if iErr != nil {
						st.ErrorMsg.Set(iErr.Error())
						return
					}
					n := st.bulkUpsertImported(items)
					st.StatusMsg.Set(fmt.Sprintf(app.TP("kr.msg_imported_otp_fmt"), n))
					st.bumpRev()
					_ = app.SaveVault()
				})
			})
			m.Item(app.TP("kr.menu_export_otp")).OnClick(func() {
				entries := st.entriesForExport()
				payload := keyring.ExportOTPAuthList(entries)
				if strings.TrimSpace(payload) == "" {
					st.ErrorMsg.Set(app.TP("kr.err_no_otp_to_export"))
					return
				}
				defPath := filepath.Join(app.defaultExportDir(), "myterm-otpauth.txt")
				app.OpenVisualFilePicker(PickerSaveFile, app.TP("kr.menu_export_otp"), defPath, []string{".txt"}, func(dest string) {
					if err := os.WriteFile(dest, []byte(payload), 0600); err != nil {
						st.ErrorMsg.Set(err.Error())
						return
					}
					st.StatusMsg.Set(app.TP("kr.msg_exported_file") + ": " + dest)
				})
			})
			m.Separator()

			// 3. Universal CSV (KeePassXC / Chrome / Bitwarden) Import / Export
			m.Item(app.TP("kr.menu_import_csv")).OnClick(func() {
				app.OpenVisualFilePicker(PickerOpenFile, app.TP("kr.menu_import_csv"), "", []string{".csv"}, func(picked string) {
					raw, err := os.ReadFile(picked)
					if err != nil {
						st.ErrorMsg.Set(err.Error())
						return
					}
					items, iErr := keyring.ImportCSV(raw)
					if iErr != nil {
						st.ErrorMsg.Set(iErr.Error())
						return
					}
					n := st.bulkUpsertImported(items)
					st.StatusMsg.Set(fmt.Sprintf(app.TP("kr.msg_imported_generic_fmt"), n))
					st.bumpRev()
					_ = app.SaveVault()
				})
			})
			m.Item(app.TP("kr.menu_export_csv")).OnClick(func() {
				raw, err := keyring.ExportCSV(st.entriesForExport())
				if err != nil {
					st.ErrorMsg.Set(err.Error())
					return
				}
				defPath := filepath.Join(app.defaultExportDir(), "myterm-credentials.csv")
				app.OpenVisualFilePicker(PickerSaveFile, app.TP("kr.menu_export_csv"), defPath, []string{".csv"}, func(dest string) {
					if err := os.WriteFile(dest, raw, 0600); err != nil {
						st.ErrorMsg.Set(err.Error())
						return
					}
					st.StatusMsg.Set(app.TP("kr.msg_exported_file") + ": " + dest)
				})
			})
			m.Separator()

			// 4. Structured JSON Archive Import / Export
			m.Item(app.TP("kr.menu_import_json")).OnClick(func() {
				app.OpenVisualFilePicker(PickerOpenFile, app.TP("kr.menu_import_json"), "", []string{".json"}, func(picked string) {
					raw, err := os.ReadFile(picked)
					if err != nil {
						st.ErrorMsg.Set(err.Error())
						return
					}
					items, iErr := keyring.ImportJSON(raw)
					if iErr != nil {
						st.ErrorMsg.Set(iErr.Error())
						return
					}
					n := st.bulkUpsertImported(items)
					st.StatusMsg.Set(fmt.Sprintf(app.TP("kr.msg_imported_generic_fmt"), n))
					st.bumpRev()
					_ = app.SaveVault()
				})
			})
			m.Item(app.TP("kr.menu_export_json")).OnClick(func() {
				raw, err := keyring.ExportJSON(st.entriesForExport())
				if err != nil {
					st.ErrorMsg.Set(err.Error())
					return
				}
				defPath := filepath.Join(app.defaultExportDir(), "myterm-credentials.json")
				app.OpenVisualFilePicker(PickerSaveFile, app.TP("kr.menu_export_json"), defPath, []string{".json"}, func(dest string) {
					if err := os.WriteFile(dest, raw, 0600); err != nil {
						st.ErrorMsg.Set(err.Error())
						return
					}
					st.StatusMsg.Set(app.TP("kr.msg_exported_file") + ": " + dest)
				})
			})
		}).
		Style(
			s.Padding(4, 10),
			s.Radius(4),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Text(func() string { return app.T("kr.btn_import_export_menu") }).
				Style(s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true))
		})
}

func (st *KeyringStudioState) bulkUpsertImported(items []keyring.Entry) int {
	destSrc := st.activeWritableSourceID()
	n := 0
	for _, it := range items {
		it.ID = ""
		it.SourceID = destSrc
		if saved, err := st.Mgr.UpsertEntry(destSrc, it); err == nil {
			n++
			if n == 1 {
				st.loadEntryIntoEditor(saved)
			}
		}
	}
	return n
}

func (st *KeyringStudioState) activeWritableSourceID() string {
	src := st.SelectedSourceID.Peek()
	if src == "" || src == "all" {
		return keyring.SourceBuiltin
	}
	if info, ok := st.Mgr.SourceByID(src); ok && info.Unlocked {
		return src
	}
	return keyring.SourceBuiltin
}

func (st *KeyringStudioState) entriesForExport() []keyring.Entry {
	selMap := st.MultiSelectedMap.Peek()
	all := st.Mgr.ListAll("", "")
	if len(selMap) > 0 {
		var picked []keyring.Entry
		for _, e := range all {
			if selMap[e.ID] {
				picked = append(picked, e)
			}
		}
		if len(picked) > 0 {
			return picked
		}
	}
	src := st.SelectedSourceID.Peek()
	if src != "" && src != "all" {
		var bySrc []keyring.Entry
		for _, e := range all {
			if e.SourceID == src {
				bySrc = append(bySrc, e)
			}
		}
		return bySrc
	}
	return all
}

func renderKeyringVaultsThreeColumnBody(app *AppState, st *KeyringStudioState) {
	ui.Column().Style(s.Gap(8), s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
		// Collapsible Inline KeePass (.kdbx) Action Card (Unlock / Create / Import / Export)
		ui.Show(func() bool { return st.KDBXPanelMode.Get() != "" }, func() {
			renderInlineKDBXOperationCard(app, st)
		})

		ui.Row().Style(s.Gap(8), s.Align(s.Stretch), s.Width(s.Fill), s.Grow(1), s.Shrink(1), s.MinHeight(0)).Children(func() {
			// 1. Left Column (220px, elastic shrink on compact viewports): Built-in Vault & Mounted KeePass (.kdbx) Databases
			ui.Column().Style(
				s.Width(220), s.Shrink(1), s.MinWidth(135), s.MinHeight(0), s.Gap(6), s.Padding(8),
				s.Radius(5), s.Background(s.Palette.Background),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Text(func() string { return app.T("kr.sources_header") }).
					Style(s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Palette.TextMuted), s.Shrink(0))

				ui.ScrollView().Style(s.Grow(1), s.Shrink(1), s.Width(s.Fill), s.MinHeight(0), s.PaddingRight(8)).Children(func() {
					ui.Dynamic(func() {
						_ = st.Rev.Get()
						_ = app.Locale.Get()
						vaultEnc := app.VaultEncrypted != nil && app.VaultEncrypted.Get()
						curSrc := st.SelectedSourceID.Get()
						sources := st.Mgr.Sources()

						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							renderSourceRowCard(
								curSrc == "all",
								app.T("kr.source_all"),
								fmt.Sprintf("%d %s", len(st.Mgr.ListAll("", "")), app.T("kr.entries_unit")),
								s.Hex("#10b981"),
								func() { st.SelectedSourceID.Set("all") },
								nil,
							)

							for _, srcItem := range sources {
								src := srcItem
								dispName := src.Name
								dotColor := s.Hex("#10b981")
								sub := ""
								if src.ID == keyring.SourceBuiltin {
									dispName = app.T("kr.source_builtin")
									if vaultEnc {
										sub = fmt.Sprintf("%s · %d", app.T("kr.builtin_enc_tag"), src.EntryCount)
									} else {
										dotColor = s.Hex("#f59e0b")
										sub = fmt.Sprintf("%s · %d", app.T("kr.builtin_plain_tag"), src.EntryCount)
									}
								} else {
									fmtTag := src.Format
									if fmtTag == "" {
										fmtTag = "KDBX"
									} else if !strings.HasPrefix(strings.ToUpper(fmtTag), "KDBX") {
										fmtTag = "KDBX " + fmtTag
									}
									kdfTag := strings.ToUpper(src.KDF)
									if src.Unlocked {
										sub = fmt.Sprintf("%s · %s · %d", fmtTag, kdfTag, src.EntryCount)
									} else {
										dotColor = s.Palette.TextMuted
										sub = fmt.Sprintf("%s · %s (%s)", fmtTag, kdfTag, app.T("kr.locked_badge"))
									}
								}
								renderSourceRowCard(
									curSrc == src.ID,
									dispName,
									sub,
									dotColor,
									func() {
										st.SelectedSourceID.Set(src.ID)
										if !src.Unlocked {
											st.clearKDBXTransientSecrets()
											st.KDBXPanelMode.Set("unlock")
											st.KDBXTargetID.Set(src.ID)
											st.KDBXPath.Set(src.Path)
										}
									},
									func() {
										if src.ID == keyring.SourceBuiltin {
											if !vaultEnc {
												GhostPillButton(app.T("kr.btn_set_pw_short"), app.TP("kr.btn_enable_master_pw"), true, func() {
													st.MasterPwInput.Set("")
													st.MasterPwDraftOpen.Set(true)
												})
											}
											return
										}
										if src.Unlocked {
											GhostPillButton(app.T("kr.btn_lock"), app.TP("kr.btn_lock"), false, func() {
												_ = st.Mgr.LockKDBX(src.ID)
												st.StatusMsg.Set(app.TP("kr.msg_locked") + ": " + src.Name)
												st.bumpRev()
											})
										} else {
											GhostPillButton(app.T("kr.btn_unlock"), app.TP("kr.btn_unlock"), true, func() {
												st.clearKDBXTransientSecrets()
												st.KDBXPanelMode.Set("unlock")
												st.KDBXTargetID.Set(src.ID)
												st.KDBXPath.Set(src.Path)
											})
										}
										GhostPillButton("×", app.TP("kr.btn_unmount"), false, func() {
											st.Mgr.UnmountKDBX(src.ID)
											if st.SelectedSourceID.Peek() == src.ID {
												st.SelectedSourceID.Set("all")
											}
											st.bumpRev()
											_ = app.SaveVault()
										})
									},
								)
							}
						})
					})
				})

				ui.Divider()
				// Clean Uniform 2-Button KeePass (.kdbx) Footer (Import/Export moved to top unified menu!)
				ui.Row().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
					ui.Button(func() string { return app.T("kr.btn_mount_kdbx") }).
						Style(s.Grow(1), s.Basis(0), s.FontSize(11)).
						OnClick(func() {
							app.OpenVisualFilePicker(PickerOpenFile, app.TP("kr.btn_mount_kdbx"), "", []string{".kdbx"}, func(picked string) {
								src, err := st.Mgr.MountKDBX("", "", picked)
								if err != nil {
									st.ErrorMsg.Set(err.Error())
									return
								}
								st.SelectedSourceID.Set(src.ID)
								st.KDBXTargetID.Set(src.ID)
								st.KDBXPath.Set(picked)
								st.clearKDBXTransientSecrets()
								st.KDBXPanelMode.Set("unlock")
								st.bumpRev()
								_ = app.SaveVault()
							})
						})
					ui.Button(func() string { return app.T("kr.btn_new_kdbx") }).
						Style(s.Grow(1), s.Basis(0), s.FontSize(11)).
						OnClick(func() {
							st.clearKDBXTransientSecrets()
							st.KDBXPanelMode.Set("create")
							if st.KDBXPath.Peek() == "" {
								if home, err := os.UserHomeDir(); err == nil {
									st.KDBXPath.Set(filepath.Join(home, "myterm-credentials.kdbx"))
								}
							}
						})
				})
			})

			// 2. Center Column (280px, elastic shrink on compact viewports): Search, Multi-Select Batch Bar, Kind Filters & Credential List
			ui.Column().Style(
				s.Width(280), s.Shrink(1), s.MinWidth(170), s.MinHeight(0), s.Gap(6), s.Padding(8),
				s.Radius(5), s.Background(s.Palette.Background),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.TextInput(st.SearchQuery).
						Placeholder(app.TP("kr.search_ph")).
						Style(s.Grow(1), s.MinWidth(0))
					ui.Dynamic(func() {
						mm := st.MultiSelectMode.Get()
						GhostPillButton(app.T("kr.btn_multiselect"), app.TP("kr.multiselect_tip"), mm, func() {
							next := !st.MultiSelectMode.Peek()
							st.MultiSelectMode.Set(next)
							if !next {
								st.ClearMultiSelection()
							}
						})
					})
					SecondaryButtonSM(func() string { return "+ " + app.T("kr.btn_new_entry") }, func() {
						st.resetEditorForNew()
					})
				})

				// Kind Filter Pills (All | Password | OTP | SSH Key | API/S3)
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					fk := st.FilterKind.Get()
					ui.Row().Style(s.Gap(3), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						for _, item := range []struct{ id, key string }{
							{"", "kr.filter_all"},
							{keyring.KindPassword, "kr.kind_short_password"},
							{keyring.KindOTP, "kr.kind_short_otp"},
							{keyring.KindSSHKey, "kr.kind_short_ssh_key"},
							{keyring.KindAPIToken, "kr.kind_short_api_token"},
						} {
							it := item
							GhostPillButton(app.T(it.key), app.TP(it.key), fk == it.id, func() {
								st.FilterKind.Set(it.id)
							})
						}
					})
				})

				// Multi-Select Batch Action Toolbar (shown whenever MultiSelectMode is active or >= 1 rows selected)
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					mm := st.MultiSelectMode.Get()
					selMap := st.MultiSelectedMap.Get()
					selCount := len(selMap)
					confirming := st.BatchDeleteConfirm.Get()
					if !mm && selCount == 0 {
						return
					}
					ui.Row().Style(
						s.Gap(4), s.Align(s.Center), s.Wrap(true),
						s.Padding(5, 8), s.Radius(4),
						s.Background(s.Palette.Surface),
						s.BorderWidth(1), s.BorderColor(s.Palette.Accent),
						s.Width(s.Fill),
					).Children(func() {
						ui.Text(fmt.Sprintf(app.T("kr.selected_count_fmt"), selCount)).
							Style(s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))
						GhostPillButton(app.T("kr.btn_select_all"), app.TP("kr.btn_select_all"), false, func() {
							q := st.SearchQuery.Peek()
							fk := st.FilterKind.Peek()
							srcFilter := st.SelectedSourceID.Peek()
							next := make(map[string]bool)
							for _, e := range st.Mgr.ListAll(q, fk) {
								if srcFilter != "" && srcFilter != "all" && e.SourceID != srcFilter {
									continue
								}
								if fk == keyring.KindOTP || e.Kind == fk || fk == "" {
									next[e.ID] = true
								}
							}
							// Also include password entries carrying TOTPSecret when filtering by KindOTP
							if fk == keyring.KindOTP {
								for _, e := range st.Mgr.ListAll(q, "") {
									if srcFilter != "" && srcFilter != "all" && e.SourceID != srcFilter {
										continue
									}
									if strings.TrimSpace(e.TOTPSecret) != "" {
										next[e.ID] = true
									}
								}
							}
							st.MultiSelectedMap.Set(next)
							st.BatchDeleteConfirm.Set(false)
						})
						if selCount > 0 {
							GhostPillButton(app.T("clab.btn_clear"), app.TP("clab.btn_clear"), false, func() {
								st.ClearMultiSelection()
							})
							ui.Spacer()
							if !confirming {
								GhostPillButton(fmt.Sprintf("%s (%d)", app.T("kr.btn_batch_delete"), selCount), app.TP("kr.btn_batch_delete"), true, func() {
									st.BatchDeleteConfirm.Set(true)
								})
							} else {
								ui.Button(app.T("kr.btn_confirm_batch_del")).
									Style(s.FontSize(10.5), s.TextColor(s.Palette.Danger)).
									OnClick(func() {
										st.BatchDeleteSelectedEntries(app)
									})
							}
						}
					})
				})

				// Scrollable Credential List with Right-Click ContextMenu, Ctrl/Shift Multi-Select & Live OTP Row Badges
				ui.ScrollView().Style(s.Grow(1), s.Shrink(1), s.Width(s.Fill), s.MinHeight(0), s.PaddingRight(8)).Children(func() {
					ui.Dynamic(func() {
						_ = st.Rev.Get()
						_ = app.Locale.Get()
						q := st.SearchQuery.Get()
						fk := st.FilterKind.Get()
						srcFilter := st.SelectedSourceID.Get()
						selID := st.SelectedEntryID.Get()
						mm := st.MultiSelectMode.Get()
						selMap := st.MultiSelectedMap.Get()

						var baseList []keyring.Entry
						if fk == keyring.KindOTP {
							// Show both dedicated KindOTP entries AND password entries that carry a live TOTPSecret
							for _, e := range st.Mgr.ListAll(q, "") {
								if e.Kind == keyring.KindOTP || strings.TrimSpace(e.TOTPSecret) != "" {
									baseList = append(baseList, e)
								}
							}
						} else {
							baseList = st.Mgr.ListAll(q, fk)
						}

						filtered := make([]keyring.Entry, 0, len(baseList))
						for _, e := range baseList {
							if srcFilter != "" && srcFilter != "all" && e.SourceID != srcFilter {
								continue
							}
							filtered = append(filtered, e)
						}

						if len(filtered) == 0 {
							ui.Column().Style(s.Padding(18, 8), s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.Text(app.T("kr.empty_entries")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
								GhostPillButton(app.T("kr.btn_scan_local_ssh"), app.TP("kr.btn_scan_local_ssh"), true, func() {
									importLocalSSHKeysIntoKeyring(app, st)
								})
							})
							return
						}

						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							for _, item := range filtered {
								e := item
								isMultiPicked := selMap[e.ID]
								isSel := selID == e.ID
								bg := s.Palette.Surface
								borderCol := s.Palette.Border
								if isMultiPicked {
									bg = s.RGBA(139, 92, 246, 0.16)
									borderCol = s.Palette.Accent
								} else if isSel {
									bg = s.Palette.SurfaceHover
									borderCol = s.Palette.Accent
								}

								rowBtn := ui.ButtonBase().
									OnClick(func() {
										var curMods ui.Modifiers
										if cur := ui.Current(); cur != nil {
											curMods = cur.Modifiers()
										}
										ctrlHeld := (curMods&ui.Ctrl) != 0 || (curMods&ui.Cmd) != 0
										shiftHeld := (curMods & ui.Shift) != 0
										if mm || ctrlHeld || shiftHeld {
											st.ToggleEntryMultiSelection(e.ID, shiftHeld, filtered)
											st.loadEntryIntoEditor(e)
											return
										}
										st.LastClickedID = e.ID
										st.loadEntryIntoEditor(e)
									}).
									ContextMenu(func(m *ui.Menu) {
										if app.HasAnyConnectionDrivers() {
											m.Item(app.TP("kr.btn_connect_now")).OnClick(func() {
												app.LaunchConnectionWithKeyringEntry(e)
											})
										}
										if e.Username != "" {
											m.Item(app.TP("kr.ctx_copy_user") + " (" + e.Username + ")").OnClick(func() {
												app.CopyTextToClipboard(e.Username)
												st.StatusMsg.Set(app.TP("kr.msg_copied") + ": " + e.Username)
											})
										}
										if e.Password != "" || e.PrivateKeyPEM != "" || e.SecretKey != "" {
											m.Item(app.TP("kr.btn_copy_pw")).OnClick(func() {
												sec := e.Password
												if sec == "" && e.SecretKey != "" {
													sec = e.SecretKey
												} else if sec == "" && e.PrivateKeyPEM != "" {
													sec = e.PrivateKeyPEM
												}
												app.CopyTextToClipboard(sec)
												app.ScheduleClipboardAutoClear()
												st.StatusMsg.Set(app.TP("kr.msg_copied"))
											})
										}
										if strings.TrimSpace(e.TOTPSecret) != "" {
											m.Item(app.TP("kr.btn_copy_totp")).OnClick(func() {
												if code, _, _, err := keyring.GenerateLiveOTP(e.TOTPSecret, time.Now()); err == nil {
													app.CopyTextToClipboard(code)
													st.StatusMsg.Set(app.TP("kr.msg_copied") + ": OTP " + code)
												}
											})
										}
										m.Separator()
										m.Item(app.TP("kr.ctx_toggle_select")).Checked(selMap[e.ID]).OnClick(func() {
											st.ToggleEntryMultiSelection(e.ID, false, filtered)
										})
										m.Separator()
										m.Item(app.TP("kr.btn_delete_entry") + " (" + e.Title + ")").Danger().OnClick(func() {
											_ = st.DeleteSingleEntry(app, e)
										})
									}).
									Style(
										s.Padding(6, 8), s.Radius(4),
										s.Background(bg),
										s.BorderWidth(1), s.BorderColor(borderCol),
										s.Width(s.Fill), s.Cursor(s.CursorPointer),
									)

								rowBtn.Children(func() {
									ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
										ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
											if isMultiPicked {
												ui.Text("["+app.T("kr.tag_selected")+"]").
													Style(s.FontSize(9.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.Shrink(0))
											}
											ui.Text(e.Title).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
											badge := app.T("kr.kind_short_" + e.Kind)
											ui.Text(badge).Style(s.FontSize(9.5), s.TextColor(s.Palette.Accent), s.Shrink(0))
										})
										sub := e.Username
										if e.HostPattern != "" {
											if sub != "" {
												sub += " @ " + e.HostPattern
											} else {
												sub = e.HostPattern
											}
										}
										if e.Folder != "" {
											sub = "[" + e.Folder + "] " + sub
										}
										if sub != "" {
											ui.Text(sub).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
										}
										// Live Ticking OTP Chip directly inside Credential Row!
										if strings.TrimSpace(e.TOTPSecret) != "" {
											ui.Dynamic(func() {
												nowUnix := st.OTPTick.Get()
												code, rem, period, err := keyring.GenerateLiveOTP(e.TOTPSecret, time.Unix(nowUnix, 0))
												if err != nil {
													return
												}
												otpCol := s.Hex("#10b981")
												if rem > 0 && rem <= 5 {
													otpCol = s.Hex("#f59e0b")
												}
												timeLabel := "HOTP"
												if period > 0 {
													timeLabel = fmt.Sprintf("%ds/%ds", rem, period)
												}
												ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
													ui.Text("OTP "+formatGroupedOTPCode(code)).
														Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(otpCol))
													ui.Text(timeLabel).
														Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(otpCol))
												})
											})
										}
									})
								})
							}
						})
					})
				})

				ui.Divider()
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					GhostPillButton(app.T("kr.btn_scan_local_ssh"), app.TP("kr.btn_scan_local_ssh"), false, func() {
						importLocalSSHKeysIntoKeyring(app, st)
					})
					ui.Text(func() string { return app.T("kr.right_click_hint") }).
						Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				})
			})

			// 3. Right Column (Grow): Visual Credential Inspector, Live OTP Display & Editor
			renderKeyringEntryEditorColumn(app, st)
		})
	})
}

func renderSourceRowCard(active bool, title, subtitle string, dotCol s.Color, onSelect func(), actions func()) {
	bg := s.Palette.Surface
	bc := s.Palette.Border
	if active {
		bg = s.Palette.SurfaceHover
		bc = s.Palette.Accent
	}
	ui.Column().Style(
		s.Padding(6, 8), s.Radius(4),
		s.Background(bg), s.BorderWidth(1), s.BorderColor(bc),
		s.Gap(3), s.Width(s.Fill),
	).Children(func() {
		ui.ButtonBase().
			OnClick(onSelect).
			Style(s.Width(s.Fill), s.Cursor(s.CursorPointer)).
			Children(func() {
				ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text("●").Style(s.FontSize(9), s.TextColor(dotCol), s.Shrink(0))
						ui.Text(title).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
					})
					ui.Text(subtitle).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				})
			})
		if actions != nil {
			ui.Row().Style(s.Gap(4), s.Justify(s.End), s.Width(s.Fill)).Children(actions)
		}
	})
}

func renderInlineKDBXOperationCard(app *AppState, st *KeyringStudioState) {
	ui.Column().Style(
		s.Padding(10, 12), s.Radius(5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Palette.Accent),
		s.Gap(7), s.Width(s.Fill),
	).Children(func() {
		ui.Dynamic(func() {
			mode := st.KDBXPanelMode.Get()
			titleKey := "kr.kdbx_unlock_title"
			switch mode {
			case "create":
				titleKey = "kr.kdbx_create_title"
			case "import":
				titleKey = "kr.kdbx_import_title"
			case "export":
				titleKey = "kr.kdbx_export_title"
			}
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T(titleKey)).Style(s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))
				GhostPillButton(app.T("conn.cancel"), app.TP("conn.cancel"), false, func() {
					st.clearKDBXTransientSecrets()
					st.KDBXPanelMode.Set("")
				})
			})
		})

		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.TextInput(st.KDBXPath).Placeholder("/path/to/database.kdbx").Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
			ui.Button(func() string { return app.T("fileradv.browse_btn") }).Style(s.Shrink(0)).OnClick(func() {
				mode := PickerOpenFile
				if m := st.KDBXPanelMode.Peek(); m == "create" || m == "export" {
					mode = PickerSaveFile
				}
				app.OpenVisualFilePicker(mode, "KeePass (.kdbx)", st.KDBXPath.Peek(), []string{".kdbx"}, func(p string) {
					if !strings.HasSuffix(strings.ToLower(p), ".kdbx") {
						p += ".kdbx"
					}
					st.KDBXPath.Set(p)
				})
			})
		})

		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			PasswordInputWithEye(app, st.KDBXPassword, PasswordInputOptions{
				Placeholder: app.TP("kr.kdbx_master_pw_ph"),
				OnSubmit:    func() { executeInlineKDBXOperation(app, st) },
				OuterStyle:  []s.Attr{s.Grow(1), s.Basis(0)},
			})
			ui.TextInput(st.KDBXKeyFilePath).
				Placeholder(app.TP("kr.kdbx_keyfile_ph")).
				Style(s.Font("monospace"), s.Grow(1), s.Basis(0))
			ui.Button(func() string { return app.T("kr.kdbx_pick_keyfile") }).Style(s.Shrink(0)).OnClick(func() {
				app.OpenVisualFilePicker(PickerOpenFile, app.TP("kr.kdbx_pick_keyfile"), "", nil, func(p string) {
					st.KDBXKeyFilePath.Set(p)
				})
			})
		})

		ui.Show(func() bool {
			m := st.KDBXPanelMode.Get()
			return m == "create" || m == "export"
		}, func() {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(func() string { return app.T("kr.kdbx_crypto_label") }).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
				ui.SelectNamed(st.KDBXKDF, []string{"argon2d", "argon2id", "aes-kdf"}, func(v string) string {
					switch v {
					case "argon2id":
						return "Argon2id (KDBX 4)"
					case "aes-kdf":
						return "AES-KDF (KDBX 4)"
					default:
						return "Argon2d (KDBX 4 Default)"
					}
				})
				ui.SelectNamed(st.KDBXCipher, []string{"chacha20", "aes256-cbc", "twofish-cbc"}, func(v string) string {
					switch v {
					case "aes256-cbc":
						return "AES-256-CBC"
					case "twofish-cbc":
						return "Twofish-256-CBC"
					default:
						return "ChaCha20 (256-bit)"
					}
				})
				ui.Spacer()
				ui.PrimaryButton(func() string { return app.T("kr.kdbx_confirm_btn") }).Style(s.Shrink(0)).OnClick(func() {
					executeInlineKDBXOperation(app, st)
				})
			})
		})

		ui.Show(func() bool {
			m := st.KDBXPanelMode.Get()
			return m == "unlock" || m == "import"
		}, func() {
			ui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
				ui.PrimaryButton(func() string { return app.T("kr.kdbx_confirm_btn") }).Style(s.Shrink(0)).OnClick(func() {
					executeInlineKDBXOperation(app, st)
				})
			})
		})
	})
}

func executeInlineKDBXOperation(app *AppState, st *KeyringStudioState) {
	mode := st.KDBXPanelMode.Peek()
	path := strings.TrimSpace(st.KDBXPath.Peek())
	if path == "" {
		st.ErrorMsg.Set(app.TP("kr.err_kdbx_path"))
		return
	}
	creds, err := st.buildKDBXCreds()
	if err != nil {
		st.ErrorMsg.Set(err.Error())
		return
	}
	switch mode {
	case "unlock":
		targetID := st.KDBXTargetID.Peek()
		if targetID == "" {
			src, mErr := st.Mgr.MountKDBX("", "", path)
			if mErr != nil {
				st.ErrorMsg.Set(mErr.Error())
				return
			}
			targetID = src.ID
		}
		info, uErr := st.Mgr.UnlockKDBX(targetID, creds)
		if uErr != nil {
			st.ErrorMsg.Set(uErr.Error())
			return
		}
		st.SelectedSourceID.Set(info.ID)
		st.KDBXPanelMode.Set("")
		st.clearKDBXTransientSecrets()
		st.ErrorMsg.Set("")
		st.StatusMsg.Set(fmt.Sprintf("%s: %s (%d)", app.TP("kr.msg_unlocked"), info.Name, info.EntryCount))
		if list := st.Mgr.ListAll("", ""); len(list) > 0 && st.EditID.Peek() == "" {
			st.loadEntryIntoEditor(list[0])
		}
		st.bumpRev()
		_ = app.SaveVault()
	case "create":
		info, cErr := st.Mgr.CreateKDBX("", st.KDBXName.Peek(), path, creds, st.buildKDBXSaveOptions())
		if cErr != nil {
			st.ErrorMsg.Set(cErr.Error())
			return
		}
		st.SelectedSourceID.Set(info.ID)
		st.EditSourceID.Set(info.ID)
		st.KDBXPanelMode.Set("")
		st.clearKDBXTransientSecrets()
		st.ErrorMsg.Set("")
		st.StatusMsg.Set(app.TP("kr.msg_created_kdbx") + ": " + path)
		st.bumpRev()
		_ = app.SaveVault()
	case "import":
		n, iErr := st.Mgr.ImportKDBXIntoBuiltin(path, creds)
		if iErr != nil {
			st.ErrorMsg.Set(iErr.Error())
			return
		}
		st.SelectedSourceID.Set(keyring.SourceBuiltin)
		st.KDBXPanelMode.Set("")
		st.clearKDBXTransientSecrets()
		st.ErrorMsg.Set("")
		st.StatusMsg.Set(fmt.Sprintf("%s (%d)", app.TP("kr.msg_imported_kdbx"), n))
		st.bumpRev()
		_ = app.SaveVault()
	case "export":
		eErr := st.Mgr.ExportBuiltinToKDBX(path, "myterm Keyring Export", creds, st.buildKDBXSaveOptions())
		if eErr != nil {
			st.ErrorMsg.Set(eErr.Error())
			return
		}
		st.KDBXPanelMode.Set("")
		st.clearKDBXTransientSecrets()
		st.ErrorMsg.Set("")
		st.StatusMsg.Set(app.TP("kr.msg_exported_kdbx") + ": " + path)
	}
}

func renderLiveOTPInspectorCard(app *AppState, st *KeyringStudioState) {
	ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Text(func() string { return app.T("kr.field_totp") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
			GhostPillButton(app.T("kr.btn_gen_otp_seed"), app.TP("kr.btn_gen_otp_seed"), false, func() {
				account := defaultNonEmpty(st.EditUsername.Peek(), "ops@myterm")
				issuer := defaultNonEmpty(st.EditTitle.Peek(), "myterm")
				if _, uri, err := keyring.GenerateTOTPSecret(issuer, account); err == nil {
					st.EditTOTPSecret.Set(uri)
				}
			})
		})

		ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			PasswordInputWithEye(app, st.EditTOTPSecret, PasswordInputOptions{
				Placeholder: "Base32 TOTP / otpauth://totp/...",
				Font:        "monospace",
				RevealSig:   st.RevealTOTPSecret,
				OuterStyle:  []s.Attr{s.Grow(1), s.MinWidth(0)},
			})
		})

		// Live 1-Second Ticking OTP Code Card with Countdown Progress Bar & otpauth:// Copy
		ui.Dynamic(func() {
			sec := strings.TrimSpace(st.EditTOTPSecret.Get())
			if sec == "" {
				return
			}
			nowUnix := st.OTPTick.Get()
			code, rem, period, err := totp.GenerateLiveOTP(sec, time.Unix(nowUnix, 0))
			if err != nil {
				ui.Text(err.Error()).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger))
				return
			}
			barCol := s.Hex("#10b981")
			if period > 0 && rem <= 5 {
				barCol = s.Hex("#f59e0b")
			}
			pct := float32(100)
			if period > 0 {
				pct = float32(rem) * 100.0 / float32(period)
			}

			ui.Column().Style(
				s.Gap(5), s.Padding(8, 10), s.Radius(5),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Width(s.Fill),
			).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
						ui.Text(formatGroupedOTPCode(code)).
							Style(s.Font("monospace"), s.FontSize(18), s.FontWeight(s.Bold), s.TextColor(barCol))
						if period > 0 {
							ui.Text(fmt.Sprintf("%ds / %ds", rem, period)).
								Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						} else {
							ui.Text("HOTP").
								Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						}
					})
					ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
						ui.PrimaryButton(app.T("kr.btn_copy_totp_short")).
							Style(s.FontSize(10.5), s.Shrink(0)).
							OnClick(func() {
								app.CopyTextToClipboard(code)
								st.StatusMsg.Set(app.TP("kr.msg_copied") + ": " + code)
							})
						GhostPillButton("otpauth://", app.TP("kr.btn_copy_otpauth"), false, func() {
							cfg, pErr := totp.Parse(sec)
							if pErr == nil {
								if cfg.Issuer == "" {
									cfg.Issuer = defaultNonEmpty(st.EditTitle.Peek(), "myterm")
								}
								if cfg.Account == "" {
									cfg.Account = defaultNonEmpty(st.EditUsername.Peek(), "user")
								}
								app.CopyTextToClipboard(cfg.FormatURI())
								st.StatusMsg.Set(app.TP("kr.msg_copied") + ": otpauth://")
							}
						})
					})
				})

				if period > 0 {
					ui.Box().Style(
						s.Width(s.Fill), s.Height(4), s.Radius(2),
						s.Background(s.Palette.Background),
					).Children(func() {
						ui.Box().Style(
							s.Width(s.Percent(pct)), s.Height(4), s.Radius(2),
							s.Background(barCol),
						)
					})
				}
			})
		})
	})
}

func renderKeyringEntryEditorColumn(app *AppState, st *KeyringStudioState) {
	ui.Column().Style(
		s.Grow(1), s.Shrink(1), s.MinWidth(210), s.MinHeight(0), s.Gap(8), s.Padding(10, 12),
		s.Radius(5), s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Overflow(s.Clip),
	).Children(func() {
		ui.ScrollView().Style(s.Grow(1), s.Shrink(1), s.MinHeight(0), s.Width(s.Fill), s.PaddingRight(8)).Children(func() {
			ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				// Row 1: Target Vault Store + Credential Kind
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(func() string { return app.T("kr.field_store") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.Dynamic(func() {
							_ = st.Rev.Get()
							_ = app.Locale.Get()
							opts := []string{}
							labels := map[string]string{}
							for _, src := range st.Mgr.Sources() {
								if !src.Unlocked {
									continue
								}
								opts = append(opts, src.ID)
								if src.ID == keyring.SourceBuiltin {
									labels[src.ID] = app.T("kr.source_builtin")
								} else {
									labels[src.ID] = src.Name + " (.kdbx)"
								}
							}
							ui.SelectNamed(st.EditSourceID, opts, func(id string) string {
								return labels[id]
							}).Style(s.Width(s.Fill))
						})
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(func() string { return app.T("kr.field_kind") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							kinds := []string{keyring.KindPassword, keyring.KindOTP, keyring.KindSSHKey, keyring.KindAPIToken}
							ui.SelectNamed(st.EditKind, kinds, func(k string) string {
								return app.T("kr.kind_" + k)
							}).Style(s.Width(s.Fill))
						})
					})
				})

				// Row 2: Title + Folder
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(func() string { return app.T("kr.field_title") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.EditTitle).Placeholder(app.TP("kr.field_title_ph")).Style(s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Width(145), s.Shrink(0)).Children(func() {
						ui.Text(func() string { return app.T("kr.field_folder") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.EditFolder).Placeholder("Prod/SSH").Style(s.Width(s.Fill))
					})
				})

				// Row 3: Username + Host/URL Match Pattern
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Width(155), s.Shrink(0)).Children(func() {
						ui.Text(func() string { return app.T("kr.field_username") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.EditUsername).Placeholder("root / ops").Style(s.Font("monospace"), s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(func() string { return app.T("kr.field_host") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.EditHostPattern).Placeholder("10.20.30.40:22 / ssh://bastion.example.com").Style(s.Font("monospace"), s.Width(s.Fill))
					})
				})

				// Kind-Specific Visual Fields
				// A1. Password + TOTP Mode
				ui.Show(func() bool { return st.EditKind.Get() == keyring.KindPassword }, func() {
					ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(func() string { return app.T("kr.field_password") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							ui.Dynamic(func() {
								pw := st.EditPassword.Get()
								if pw == "" {
									return
								}
								rep := keyring.EvaluatePasswordStrength(pw)
								ui.Text(fmt.Sprintf("%.0f bits · %s", rep.Bits, strings.ToUpper(rep.Tier))).
									Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent))
							})
						})
						ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							PasswordInputWithEye(app, st.EditPassword, PasswordInputOptions{
								Placeholder: "••••••••••••",
								Font:        "monospace",
								RevealSig:   st.RevealPassword,
								OuterStyle:  []s.Attr{s.Grow(1), s.MinWidth(0)},
							})
							GhostPillButton(app.T("kr.btn_gen_quick"), app.TP("kr.btn_gen_quick"), true, func() {
								pw, _, err := keyring.GeneratePassword(keyring.PasswordGenOptions{
									Length: 24, UseUpper: true, UseLower: true, UseDigits: true, UseSymbols: true, ExcludeAmbiguous: true,
								})
								if err == nil {
									st.EditPassword.Set(pw)
								}
							})
							GhostIconButton(IconCopy, app.TP("kr.btn_copy_pw"), false, func() {
								app.CopyTextToClipboard(st.EditPassword.Peek())
								app.ScheduleClipboardAutoClear()
								st.StatusMsg.Set(app.TP("kr.msg_copied"))
							})
						})

						renderLiveOTPInspectorCard(app, st)
					})
				})

				// A2. Dedicated OTP (TOTP / HOTP 2FA) Mode
				ui.Show(func() bool { return st.EditKind.Get() == keyring.KindOTP }, func() {
					renderLiveOTPInspectorCard(app, st)
				})

				// B. SSH Key Mode (In-Memory OpenSSH Keypair Generation, File Load, & Vault SSH Agent Push)
				ui.Show(func() bool { return st.EditKind.Get() == keyring.KindSSHKey }, func() {
					ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
							ui.SelectNamed(st.EditSSHAlgo, []string{"ed25519", "ecdsa-p256", "ecdsa-p384", "rsa-4096", "rsa-2048"}, func(a string) string {
								return strings.ToUpper(a)
							})
							GhostPillButton(app.T("kr.btn_gen_sshpair"), app.TP("kr.btn_gen_sshpair"), true, func() {
								comment := strings.TrimSpace(st.EditTitle.Peek())
								if comment == "" {
									comment = "ops@myterm"
								}
								priv, pub, fp, _, err := keyring.GenerateSSHKeyEntry(st.EditSSHAlgo.Peek(), comment, st.EditKeyPassphrase.Peek())
								if err != nil {
									st.ErrorMsg.Set(err.Error())
									return
								}
								st.EditPrivateKeyPEM.Set(priv)
								st.EditPublicKeyLine.Set(pub)
								st.EditKeyFP.Set(fp)
								st.StatusMsg.Set(app.TP("kr.msg_ssh_generated") + " (" + fp + ")")
							})
							GhostPillButton(app.T("kr.btn_load_keyfile"), app.TP("kr.btn_load_keyfile"), false, func() {
								app.OpenVisualFilePicker(PickerOpenFile, app.TP("kr.btn_load_keyfile"), sshkeys.DefaultSSHDir(), nil, func(picked string) {
									b, err := os.ReadFile(picked)
									if err != nil {
										st.ErrorMsg.Set(err.Error())
										return
									}
									st.EditPrivateKeyPEM.Set(string(b))
									if pubB, pErr := os.ReadFile(picked + ".pub"); pErr == nil {
										st.EditPublicKeyLine.Set(strings.TrimSpace(string(pubB)))
									}
									if st.EditTitle.Peek() == "" {
										st.EditTitle.Set(filepath.Base(picked))
									}
								})
							})
							GhostPillButton(app.T("kr.btn_push_agent"), app.TP("kr.btn_push_agent"), false, func() {
								pemStr := strings.TrimSpace(st.EditPrivateKeyPEM.Peek())
								if pemStr == "" {
									st.ErrorMsg.Set(app.TP("kr.err_no_ssh_pem"))
									return
								}
								fp, err := sshagent.DefaultVaultAgent().LoadPrivateKeyPEM(
									defaultNonEmpty(st.EditTitle.Peek(), "keyring-ssh"),
									[]byte(pemStr),
									[]byte(st.EditKeyPassphrase.Peek()),
									nil,
								)
								if err != nil {
									st.ErrorMsg.Set(err.Error())
									return
								}
								st.EditKeyFP.Set(fp)
								st.StatusMsg.Set(app.TP("kr.msg_pushed_agent") + ": " + fp)
							})
						})

						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(func() string { return app.T("kr.field_key_pass_label") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							ui.Dynamic(func() {
								fp := st.EditKeyFP.Get()
								if fp != "" {
									ui.Text(fp).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
								}
							})
						})
						PasswordInputWithEye(app, st.EditKeyPassphrase, PasswordInputOptions{
							Placeholder: app.TP("kr.field_key_pass_ph"),
							Font:        "monospace",
							OuterStyle:  []s.Attr{s.Width(s.Fill)},
						})

						ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(func() string { return app.T("kr.field_priv_pem_label") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
							RenderPopupEditPillButton(app, app.TP("kr.field_priv_pem_label"), st.EditPrivateKeyPEM, false, nil)
						})
						ui.TextArea(st.EditPrivateKeyPEM).
							Placeholder("-----BEGIN OPENSSH PRIVATE KEY----- ...").
							Style(s.Font("monospace"), s.Width(s.Fill), s.Height(72))

						ui.Text(func() string { return app.T("kr.field_pub_line_label") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.EditPublicKeyLine).Placeholder("ssh-ed25519 AAAA... comment").Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
							GhostIconButton(IconCopy, app.TP("kr.btn_copy_pub"), false, func() {
								app.CopyTextToClipboard(st.EditPublicKeyLine.Peek())
								st.StatusMsg.Set(app.TP("kr.msg_copied"))
							})
						})
					})
				})

				// C. API / S3 Token Mode
				ui.Show(func() bool { return st.EditKind.Get() == keyring.KindAPIToken }, func() {
					ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						ui.Text(func() string { return app.T("kr.field_ak") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(st.EditAccessKeyID).Placeholder("AKIA... / Access Key ID / Token ID").Style(s.Font("monospace"), s.Width(s.Fill))
						ui.Text(func() string { return app.T("kr.field_sk") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							PasswordInputWithEye(app, st.EditSecretKey, PasswordInputOptions{
								Placeholder: "Secret Access Key / Bearer Token",
								Font:        "monospace",
								OuterStyle:  []s.Attr{s.Grow(1), s.MinWidth(0)},
							})
							GhostPillButton(app.T("kr.btn_gen_quick"), app.TP("kr.btn_gen_quick"), true, func() {
								if tok, err := keyring.GenerateAPIToken("", 32, "base64url"); err == nil {
									st.EditSecretKey.Set(tok)
								}
							})
							GhostIconButton(IconCopy, app.TP("kr.btn_copy_pw"), false, func() {
								app.CopyTextToClipboard(st.EditSecretKey.Peek())
								app.ScheduleClipboardAutoClear()
								st.StatusMsg.Set(app.TP("kr.msg_copied"))
							})
						})
					})
				})

				// Notes
				ui.Column().Style(s.Gap(3), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(func() string { return app.T("kr.field_notes") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						RenderPopupEditPillButton(app, app.TP("kr.field_notes"), st.EditNotes, false, nil)
					})
					ui.TextArea(st.EditNotes).Placeholder(app.TP("kr.field_notes_ph")).Style(s.Width(s.Fill), s.Height(46))
				})
			})
		})

		ui.Divider()
		// Action Footer: Save | Connect Directly With This Credential | Delete
		ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Shrink(0), s.Width(s.Fill)).Children(func() {
			ui.PrimaryButton(func() string { return app.T("kr.btn_save_entry") }).Style(s.Shrink(0)).OnClick(func() {
				st.saveEditorEntry(app)
			})
			if app.HasAnyConnectionDrivers() {
				ui.Button(func() string { return app.T("kr.btn_connect_now") }).Style(s.Shrink(0)).OnClick(func() {
					st.saveEditorEntry(app)
					if id := st.EditID.Peek(); id != "" {
						if e, ok := st.Mgr.Lookup(id); ok {
							app.LaunchConnectionWithKeyringEntry(e)
						}
					}
				})
			}
			ui.Spacer()
			ui.Dynamic(func() {
				id := st.EditID.Get()
				if id == "" {
					return
				}
				DangerButtonSM(app.T("kr.btn_delete_entry"), func() {
					if e, ok := st.Mgr.Lookup(id); ok {
						_ = st.DeleteSingleEntry(app, e)
					}
				})
			})
		})
	})
}

func renderKeyringGeneratorBody(app *AppState, st *KeyringStudioState) {
	ui.Column().Style(
		s.Gap(10), s.Padding(12, 14), s.Radius(5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Width(s.Fill),
	).Children(func() {
		RenderSignalSegmentedTabBar(app, st.GenMode, []UnifiedStudioTabItem{
			{ID: "password", Key: "kr.gen_mode_pw"},
			{ID: "passphrase", Key: "kr.gen_mode_phrase"},
			{ID: "ssh_key", Key: "kr.gen_mode_ssh"},
			{ID: "token", Key: "kr.gen_mode_token"},
		})

		ui.Show(func() bool { return st.GenMode.Get() == "password" }, func() {
			ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					curLen := st.GenLength.Get()
					ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text(fmt.Sprintf("%s: %d", app.T("kr.gen_length"), curLen)).Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
						for _, l := range []int{12, 16, 20, 24, 32, 48, 64} {
							lv := l
							GhostPillButton(strconv.Itoa(lv), strconv.Itoa(lv), curLen == lv, func() {
								st.GenLength.Set(lv)
								st.regeneratePreview()
							})
						}
					})
				})
				ui.Row().Style(s.Gap(14), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
						ui.Text("A-Z").Style(s.FontSize(11.5))
						ui.Switch(st.GenUpper, "").OnChange(func() { st.regeneratePreview() })
					})
					ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
						ui.Text("a-z").Style(s.FontSize(11.5))
						ui.Switch(st.GenLower, "").OnChange(func() { st.regeneratePreview() })
					})
					ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
						ui.Text("0-9").Style(s.FontSize(11.5))
						ui.Switch(st.GenDigits, "").OnChange(func() { st.regeneratePreview() })
					})
					ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
						ui.Text("!@#$%").Style(s.FontSize(11.5))
						ui.Switch(st.GenSymbols, "").OnChange(func() { st.regeneratePreview() })
					})
					ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
						ui.Text(func() string { return app.T("kr.gen_no_ambig") }).Style(s.FontSize(11.5))
						ui.Switch(st.GenNoAmbiguous, "").OnChange(func() { st.regeneratePreview() })
					})
				})
			})
		})

		ui.Show(func() bool { return st.GenMode.Get() == "passphrase" }, func() {
			ui.Row().Style(s.Gap(12), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					cw := st.GenWords.Get()
					ui.Row().Style(s.Gap(4), s.Align(s.Center)).Children(func() {
						ui.Text(fmt.Sprintf("%s: %d", app.T("kr.gen_words"), cw)).Style(s.FontSize(11.5), s.FontWeight(s.Semibold))
						for _, w := range []int{4, 5, 6, 8} {
							wv := w
							GhostPillButton(strconv.Itoa(wv), strconv.Itoa(wv), cw == wv, func() {
								st.GenWords.Set(wv)
								st.regeneratePreview()
							})
						}
					})
				})
				ui.SelectNamed(st.GenSeparator, []string{"-", ".", "_", " "}, func(sep string) string {
					if sep == " " {
						return "Space"
					}
					return "Sep: " + sep
				}).OnChange(func() { st.regeneratePreview() })
				ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
					ui.Text("TitleCase").Style(s.FontSize(11.5))
					ui.Switch(st.GenTitleCase, "").OnChange(func() { st.regeneratePreview() })
				})
				ui.Row().Style(s.Gap(5), s.Align(s.Center)).Children(func() {
					ui.Text("+0-9").Style(s.FontSize(11.5))
					ui.Switch(st.GenAppendDigit, "").OnChange(func() { st.regeneratePreview() })
				})
			})
		})

		ui.Show(func() bool { return st.GenMode.Get() == "ssh_key" }, func() {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.SelectNamed(st.GenSSHAlgo, []string{"ed25519", "ecdsa-p256", "ecdsa-p384", "rsa-4096", "rsa-2048"}, func(v string) string {
					return strings.ToUpper(v)
				}).OnChange(func() { st.regeneratePreview() })
				ui.TextInput(st.GenSSHComment).Placeholder("Comment (ops@myterm)").Style(s.Font("monospace"), s.Width(180))
				PasswordInputWithEye(app, st.GenSSHPass, PasswordInputOptions{
					Placeholder: app.TP("kr.field_key_pass_ph"),
					Font:        "monospace",
					OuterStyle:  []s.Attr{s.Grow(1)},
				})
			})
		})

		ui.Show(func() bool { return st.GenMode.Get() == "token" }, func() {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.SelectNamed(st.GenTokenFormat, []string{"base64url", "hex", "totp"}, func(v string) string {
					switch v {
					case "hex":
						return "256-bit Hex API Key"
					case "totp":
						return "RFC 6238 TOTP Seed (Base32 + otpauth://)"
					default:
						return "256-bit Base64URL Bearer Token"
					}
				}).OnChange(func() { st.regeneratePreview() })
				ui.TextInput(st.GenTokenPrefix).Placeholder("Prefix (e.g. mtk_)").Style(s.Font("monospace"), s.Width(150))
			})
		})

		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Dynamic(func() {
				bits := st.GenEntropyBits.Get()
				fp := st.GenOutputFP.Get()
				txt := fmt.Sprintf("%s: %.1f bits", app.T("kr.gen_entropy"), bits)
				if fp != "" {
					txt += "  ·  " + fp
				}
				ui.Text(txt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent))
			})
			ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
				ui.Button(func() string { return app.T("kr.btn_regenerate") }).OnClick(func() {
					st.regeneratePreview()
				})
				ui.Button(func() string { return app.T("kr.btn_copy_output") }).OnClick(func() {
					app.CopyTextToClipboard(st.GenOutput.Peek())
					app.ScheduleClipboardAutoClear()
					st.StatusMsg.Set(app.TP("kr.msg_copied"))
				})
			})
		})

		ui.TextArea(st.GenOutput).Style(s.Font("monospace"), s.Width(s.Fill), s.Height(115))

		ui.Show(func() bool { return st.GenOutputPub.Get() != "" }, func() {
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(st.GenOutputPub).Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
				GhostIconButton(IconCopy, app.TP("kr.btn_copy_pub"), false, func() {
					app.CopyTextToClipboard(st.GenOutputPub.Peek())
					st.StatusMsg.Set(app.TP("kr.msg_copied"))
				})
			})
		})

		ui.Divider()
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.TextInput(st.GenSaveTitle).Placeholder(app.TP("kr.gen_save_title_ph")).Style(s.Grow(1), s.MinWidth(0))
			ui.PrimaryButton(func() string { return app.T("kr.btn_save_generated") }).Style(s.Shrink(0)).OnClick(func() {
				if st.GenOutput.Peek() == "" {
					st.regeneratePreview()
				}
				title := strings.TrimSpace(st.GenSaveTitle.Peek())
				if title == "" {
					title = "Generated " + strings.ToUpper(st.GenMode.Peek())
				}
				kind := keyring.KindPassword
				pub := ""
				secretVal := st.GenOutput.Peek()
				switch st.GenMode.Peek() {
				case "ssh_key":
					kind = keyring.KindSSHKey
					pub = st.GenOutputPub.Peek()
				case "token":
					if st.GenTokenFormat.Peek() == "totp" {
						kind = keyring.KindOTP
						if uri := strings.TrimSpace(st.GenOutputPub.Peek()); uri != "" {
							secretVal = uri
						}
					} else {
						kind = keyring.KindAPIToken
					}
				}
				saved := app.SaveQuickSecretToKeyring(title, kind, "root", secretVal, pub, "", "")
				st.GenSaveTitle.Set("")
				st.loadEntryIntoEditor(saved)
				st.ActiveTab.Set("vaults")
				st.StatusMsg.Set(app.TP("kr.msg_saved") + ": " + saved.Title)
			})
		})
	})
}

func importLocalSSHKeysIntoKeyring(app *AppState, st *KeyringStudioState) {
	found, err := sshkeys.ScanDir(sshkeys.DefaultSSHDir())
	if err != nil {
		st.ErrorMsg.Set(err.Error())
		return
	}
	imported := 0
	for _, k := range found {
		rawPEM, rErr := os.ReadFile(k.PrivatePath)
		if rErr != nil {
			continue
		}
		st.Mgr.UpsertBuiltin(keyring.Entry{
			Title:          "SSH · " + k.Name,
			Folder:         "SSH",
			Kind:           keyring.KindSSHKey,
			PrivateKeyPEM:  string(rawPEM),
			PublicKeyLine:  k.AuthorizedLine,
			KeyFingerprint: k.Fingerprint,
			Notes:          "Imported from " + k.PrivatePath,
		})
		imported++
	}
	if imported == 0 {
		st.StatusMsg.Set(app.TP("kr.msg_no_local_ssh"))
		return
	}
	st.StatusMsg.Set(fmt.Sprintf("%s (%d)", app.TP("kr.msg_imported_ssh"), imported))
	st.bumpRev()
	_ = app.SaveVault()
}

func defaultNonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}
