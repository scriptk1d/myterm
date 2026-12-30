// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file data_export.go
 * @brief CSV/JSONL/HexDump/VT session exporters, Vault snapshot builder, and encrypted .mytermvault backup bundles.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"myterm/pkg/dataprotect"
	"myterm/pkg/expectrule"
	"myterm/pkg/playbook"
	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/keyring"
	"myterm/pkg/vault"
)

// ExportFormat identifies a structured or raw session data export target.
type ExportFormat string

const (
	ExportCSV     ExportFormat = "csv"
	ExportJSONL   ExportFormat = "jsonl"
	ExportHexDump ExportFormat = "hexdump"
	ExportRawBin  ExportFormat = "bin"
	ExportVTText  ExportFormat = "vt"
)

type jsonlFrameRecord struct {
	SessionURI string `json:"session_uri"`
	Seq        uint64 `json:"seq"`
	Timestamp  string `json:"timestamp"`
	Delta      string `json:"delta"`
	Direction  string `json:"direction"`
	Peer       string `json:"peer,omitempty"`
	Length     int    `json:"length"`
	Hex        string `json:"hex"`
	ASCII      string `json:"ascii"`
	CRCStatus  string `json:"crc_status,omitempty"`
	CRCDetail  string `json:"crc_detail,omitempty"`
}

func prepareExportPayload(raw []byte, redact bool) ([]byte, string, string) {
	out := raw
	if redact && len(out) > 0 {
		out = dataprotect.RedactSensitiveBytes(out)
	}
	hexFull := strings.ToUpper(hex.EncodeToString(out))
	asciiText := dataprotect.RedactSensitiveText(string(out))
	if !redact {
		asciiText = string(out)
	}
	// Replace control characters with '.' for single-line readable ASCII field
	var cleanASCII strings.Builder
	cleanASCII.Grow(len(asciiText))
	for i := 0; i < len(asciiText); i++ {
		b := asciiText[i]
		if b >= 0x20 && b <= 0x7E {
			cleanASCII.WriteByte(b)
		} else {
			cleanASCII.WriteByte('.')
		}
	}
	return out, hexFull, cleanASCII.String()
}

// FormatFramesAsCSV serializes captured packet frames into RFC 4180 CSV with optional DLP secret redaction.
func FormatFramesAsCSV(rows []FrameRow, redact bool) []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"Seq", "Timestamp", "Delta", "Direction", "Peer", "Length", "HexPayload", "ASCII", "CRCStatus", "CRCDetail",
	})
	for _, r := range rows {
		rawOut, hexFull, cleanASCII := prepareExportPayload(r.Raw, redact)
		peer := r.PeerAddr
		if redact {
			peer = dataprotect.RedactURI(peer)
		}
		_ = w.Write([]string{
			strconv.FormatUint(r.Seq, 10),
			r.TimeText,
			r.DeltaText,
			string(r.Direction),
			peer,
			strconv.Itoa(len(rawOut)),
			hexFull,
			cleanASCII,
			r.CRCStatus,
			r.CRCDetail,
		})
	}
	w.Flush()
	return buf.Bytes()
}

// FormatFramesAsJSONL serializes captured packet frames into structured JSON Lines with optional DLP redaction.
func FormatFramesAsJSONL(rows []FrameRow, sessionURI string, redact bool) []byte {
	safeURI := sessionURI
	if redact {
		safeURI = dataprotect.RedactURI(sessionURI)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	for _, r := range rows {
		rawOut, hexFull, cleanASCII := prepareExportPayload(r.Raw, redact)
		peer := r.PeerAddr
		if redact {
			peer = dataprotect.RedactURI(peer)
		}
		_ = enc.Encode(jsonlFrameRecord{
			SessionURI: safeURI,
			Seq:        r.Seq,
			Timestamp:  r.TimeText,
			Delta:      r.DeltaText,
			Direction:  string(r.Direction),
			Peer:       peer,
			Length:     len(rawOut),
			Hex:        hexFull,
			ASCII:      cleanASCII,
			CRCStatus:  r.CRCStatus,
			CRCDetail:  r.CRCDetail,
		})
	}
	return buf.Bytes()
}

// FormatFramesAsHexDump formats captured frames into Wireshark/xxd-style 16-byte offset hex+ASCII blocks.
func FormatFramesAsHexDump(rows []FrameRow, sessionURI string, redact bool) []byte {
	safeURI := sessionURI
	if redact {
		safeURI = dataprotect.RedactURI(sessionURI)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# myterm Packet Capture HexDump — %s\n", safeURI))
	sb.WriteString(fmt.Sprintf("# Exported At: %s · Total Frames: %d · DLP Redaction: %v\n\n",
		time.Now().Format(time.RFC3339), len(rows), redact))
	for _, r := range rows {
		rawOut, _, _ := prepareExportPayload(r.Raw, redact)
		peerStr := r.PeerAddr
		if redact {
			peerStr = dataprotect.RedactURI(dataprotect.RedactSensitiveText(peerStr))
		}
		sb.WriteString(fmt.Sprintf("=== Frame #%d | %s (%s) | %s | Peer: %s | %d B",
			r.Seq, r.TimeText, r.DeltaText, r.Direction, peerStr, len(rawOut)))
		if r.CRCDetail != "" {
			sb.WriteString(" | " + r.CRCDetail)
		}
		sb.WriteString(" ===\n")
		sb.WriteString(FormatHexDumpBlock(rawOut))
		sb.WriteString("\n\n")
	}
	return []byte(sb.String())
}

// FormatFramesAsRawBinary concatenates RX/TX frame payloads into a binary stream.
func FormatFramesAsRawBinary(rows []FrameRow, redact bool) []byte {
	var buf bytes.Buffer
	for _, r := range rows {
		if r.Direction != protocol.DirRX && r.Direction != protocol.DirTX {
			continue
		}
		out := r.Raw
		if redact && len(out) > 0 {
			out = dataprotect.RedactSensitiveBytes(out)
		}
		buf.Write(out)
	}
	return buf.Bytes()
}

func (a *AppState) defaultExportDir() string {
	if a.Settings != nil {
		if d := strings.TrimSpace(a.Settings.DefaultLogDir.Peek()); d != "" {
			return d
		}
	}
	return filepath.Join(os.TempDir(), "myterm-logs")
}

// ExportTabDataToFile exports captured packet frames or terminal scrollback text from tab to disk (0600 permissions).
func (a *AppState) ExportTabDataToFile(tab *TabSession, format ExportFormat, outPath string) (string, int, error) {
	if tab == nil || tab.Kind != TabKindSession {
		return "", 0, fmt.Errorf("select an active session tab to export")
	}
	redact := true
	if a.Settings != nil {
		redact = a.Settings.RedactSecretsInLogs.Peek()
	}

	ext := string(format)
	switch format {
	case ExportHexDump:
		ext = "hexdump.txt"
	case ExportVTText:
		ext = "vt.txt"
	}

	if strings.TrimSpace(outPath) == "" {
		dir := a.defaultExportDir()
		ts := time.Now().Format("20060102-150405")
		outPath = filepath.Join(dir, fmt.Sprintf("%s-%s.%s", tab.ID, ts, ext))
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0700); err != nil {
		return "", 0, err
	}

	var data []byte
	var itemCount int

	switch format {
	case ExportVTText:
		if tab.Term == nil {
			return "", 0, fmt.Errorf("active session does not have a VT terminal buffer")
		}
		txt := tab.Term.Text()
		if redact {
			txt = dataprotect.RedactSensitiveText(txt)
		}
		data = []byte(txt)
		itemCount = len(data)
	case ExportCSV:
		rows := tab.Frames.Peek()
		data = FormatFramesAsCSV(rows, redact)
		itemCount = len(rows)
	case ExportJSONL:
		rows := tab.Frames.Peek()
		data = FormatFramesAsJSONL(rows, tab.RawURI, redact)
		itemCount = len(rows)
	case ExportHexDump:
		rows := tab.Frames.Peek()
		data = FormatFramesAsHexDump(rows, tab.RawURI, redact)
		itemCount = len(rows)
	case ExportRawBin:
		rows := tab.Frames.Peek()
		data = FormatFramesAsRawBinary(rows, redact)
		itemCount = len(rows)
	default:
		return "", 0, fmt.Errorf("unsupported export format: %s", format)
	}

	if err := os.WriteFile(outPath, data, 0600); err != nil {
		return "", 0, err
	}
	a.StatusBanner.Set(fmt.Sprintf("Exported %s (%s) -> %s", strings.ToUpper(string(format)), formatByteCount(uint64(len(data))), outPath))
	return outPath, itemCount, nil
}

// BuildVaultPayloadSnapshot constructs the full current Vault Payload from AppState.
func (a *AppState) BuildVaultPayloadSnapshot() vault.Payload {
	bms := a.Bookmarks.Peek()
	stored := make([]vault.StoredBookmark, 0, len(bms))
	for _, b := range bms {
		caps := CapabilitiesForURI(b.URI)
		stored = append(stored, vault.StoredBookmark{
			ID:          b.ID,
			Name:        b.Name,
			Folder:      NormalizeFolderPath(b.Folder),
			Group:       b.Group,
			URI:         b.URI,
			BadgeHex:    b.BadgeHex,
			DefaultMode: string(caps.SanitizeView(b.DefaultMode)),
			FramerCfg:   b.FramerCfg,
			Notes:       b.Notes,
			Forwards:    append([]vault.StoredPortForwardSpec(nil), b.Forwards...),
		})
	}
	pz := make(map[string]string, len(AllPanelIDs))
	for k, v := range a.PanelZones.Peek() {
		pz[string(k)] = string(v)
	}
	az := make(map[string]string, len(AllVisibleZones))
	for k, v := range a.ActiveZoneTab.Peek() {
		az[string(k)] = string(v)
	}
	cz := make(map[string]bool)
	if a.ZoneCollapsed != nil {
		for k, v := range a.ZoneCollapsed.Peek() {
			if v {
				cz[string(k)] = true
			}
		}
	}
	leftOpen := a.LeftDockOpen.Peek()
	rightOpen := a.RightDockOpen.Peek()
	botOpen := a.BottomDockOpen.Peek()
	compactHdr := a.CompactHeaderMode.Peek()
	showHidden := a.FilerShowHidden.Peek()
	hostAuto := a.HostAutoRefresh.Peek()

	var appCfg *vault.AppSettings
	if a.Settings != nil {
		appCfg = a.Settings.ToVaultSettings()
		if a.DataSync != nil {
			a.DataSync.SyncIntoVaultSettings(appCfg)
		}
	}

	cmdHist := a.CommandHistory.Peek()
	pktHist := a.PacketHistory.Peek()
	if a.Settings != nil && !a.Settings.RecordHistory.Peek() {
		cmdHist = nil
		pktHist = nil
	}

	return vault.Payload{
		Bookmarks:         stored,
		BookmarkFolders:   a.AllBookmarkFoldersPeek(),
		BookmarkFolderProtoSpecs: func() map[string]vault.ExplorerFolderProtoSpec {
			src := a.ExplorerFolderProtoSpecsSignal().Peek()
			if len(src) == 0 {
				return nil
			}
			cp := make(map[string]vault.ExplorerFolderProtoSpec, len(src))
			for k, v := range src {
				v.Families = append([]string(nil), v.Families...)
				cp[k] = v
			}
			return cp
		}(),
		FilerBookmarks:    a.FilerBookmarksPeek(),
		QuickCommands:            a.QuickCommands.Peek(),
		SnippetFolders:           a.AllSnippetFoldersPeek(),
		SnippetCustomFolderOrder: func() *bool { v := a.SnippetCustomFolderOrderSignal().Peek(); return &v }(),
		SnippetSubscriptions: func() []vault.SnippetSubscription { if a.SnippetSubscriptions != nil { return a.SnippetSubscriptions.Peek() }; return nil }(),
		RelayRules:           a.SavedRelays.Peek(),
		ChainServiceRules:    func() []vault.StoredChainServiceRule { if a.SavedChainServices != nil { return a.SavedChainServices.Peek() }; return nil }(),
		WorkspaceProfiles:    func() []vault.StoredWorkspaceProfile { if a.WorkspaceProfiles != nil { return a.WorkspaceProfiles.Peek() }; return nil }(),
		ExpectRules:          func() []expectrule.Rule { if a.ExpectRules != nil { return a.ExpectRules.Peek() }; return nil }(),
		TargetNotes: func() map[string]string {
			if a.TargetNotes == nil {
				return nil
			}
			src := a.TargetNotes.Peek()
			if len(src) == 0 {
				return nil
			}
			cp := make(map[string]string, len(src))
			for k, v := range src {
				cp[k] = v
			}
			return cp
		}(),
		StandaloneNotes: func() []vault.StoredStandaloneNote {
			if a.StandaloneNotes == nil {
				return nil
			}
			src := a.StandaloneNotes.Peek()
			if len(src) == 0 {
				return nil
			}
			return append([]vault.StoredStandaloneNote(nil), src...)
		}(),
		CustomThemes: func() []vault.CustomThemeSpec {
			if a.CustomThemes != nil {
				return append([]vault.CustomThemeSpec(nil), a.CustomThemes.Peek()...)
			}
			return nil
		}(),
		Playbooks: func() []playbook.Spec {
			if a.UserPlaybooks != nil {
				return append([]playbook.Spec(nil), a.UserPlaybooks.Peek()...)
			}
			return nil
		}(),
		CommandHistory:    cmdHist,
		PacketHistory:     pktHist,
		ShowHiddenFiles:   &showHidden,
		HostAutoRefresh:   &hostAuto,
		ThemeName:         a.TerminalThemeName.Peek(),
		Language:          a.Locale.Peek(),
		PanelZones:        pz,
		ActiveZonePanel:   az,
		CollapsedZones:    cz,
		LeftDockOpen:      &leftOpen,
		RightDockOpen:     &rightOpen,
		BottomDockOpen:    &botOpen,
		CompactHeaderMode: &compactHdr,
		MyDesk: func() *vault.StoredMyDeskConfig {
			if a.MyDeskUI != nil {
				return a.MyDeskUI.ToStoredMyDeskConfig()
			}
			return nil
		}(),
		Cloudflare: func() *vault.StoredCloudflareConfig {
			if a.CFTunnelUI != nil {
				return a.CFTunnelUI.ToStoredCloudflareConfig()
			}
			return nil
		}(),
		RsyncDaemon: func() *vault.StoredRsyncDaemonConfig {
			if a.RsyncDaemonUI != nil {
				return a.RsyncDaemonUI.ToStoredRsyncDaemonConfig()
			}
			return nil
		}(),
		WireGuard: func() *vault.WireGuardVaultSection {
			if wg := PeekWireGuardState(a); wg != nil {
				return wg.ToStoredWireGuardSection()
			}
			return nil
		}(),
		KeyringEntries: func() []keyring.Entry {
			if v, ok := appKeyringMap.Load(a); ok {
				return v.(*KeyringStudioState).Mgr.BuiltinEntries()
			}
			return nil
		}(),
		MountedKDBXPaths: func() []string {
			if v, ok := appKeyringMap.Load(a); ok {
				return v.(*KeyringStudioState).Mgr.MountedKDBXPaths()
			}
			return nil
		}(),
		CryptoRecipes: a.SnapshotCryptoRecipesForVault(),
		Settings: func() *vault.AppSettings {
			if appCfg != nil && a.CustomKeybindings != nil && len(a.CustomKeybindings.Peek()) > 0 {
				cpK := make(map[string]string, len(a.CustomKeybindings.Peek()))
				for k, v := range a.CustomKeybindings.Peek() {
					cpK[k] = v
				}
				appCfg.CustomKeybindings = cpK
			}
			return appCfg
		}(),
	}
}

// ExportVaultBackupToFile writes an encrypted or team-sanitized `.mytermvault` portable backup bundle to disk.
func (a *AppState) ExportVaultBackupToFile(outPath, passphrase string, stripSecrets bool) (string, error) {
	outPath = strings.TrimSpace(outPath)
	if outPath == "" {
		suffix := "backup.mytermvault"
		if stripSecrets {
			suffix = "team-share.mytermvault"
		}
		outPath = filepath.Join(a.defaultExportDir(), fmt.Sprintf("myterm-%s-%s", time.Now().Format("20060102-150405"), suffix))
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0700); err != nil {
		return "", err
	}
	snap := a.BuildVaultPayloadSnapshot()
	blob, err := vault.ExportPortableBundle(snap, passphrase, stripSecrets)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(outPath, blob, 0600); err != nil {
		return "", err
	}
	modeTag := "Plain"
	if passphrase != "" {
		modeTag = "AES-256-GCM"
	}
	if stripSecrets {
		modeTag += " · Sanitized"
	}
	a.StatusBanner.Set(fmt.Sprintf("Exported backup (%s) -> %s", modeTag, outPath))
	return outPath, nil
}

// ImportVaultBackupFromFile reads, decrypts, and merges (or replaces) a `.mytermvault` backup bundle into AppState.
func (a *AppState) ImportVaultBackupFromFile(inPath, passphrase string, mergeMode bool) (int, bool, error) {
	inPath = strings.TrimSpace(inPath)
	if inPath == "" {
		return 0, false, fmt.Errorf("specify a backup file path to import")
	}
	raw, err := os.ReadFile(inPath)
	if err != nil {
		return 0, false, err
	}
	incoming, wasSanitized, err := vault.ImportPortableBundle(raw, passphrase)
	if err != nil {
		return 0, wasSanitized, err
	}

	if !mergeMode {
		a.RelayMgr.StopAll()
		a.applyVaultPayload(incoming)
		_ = a.SaveVault()
		total := len(incoming.Bookmarks) + len(incoming.QuickCommands) + len(incoming.RelayRules)
		a.StatusBanner.Set(fmt.Sprintf("Restored %d items from backup %s", total, filepath.Base(inPath)))
		return total, wasSanitized, nil
	}

	added := 0

	// 1. Merge Bookmarks (deduplicate by ID or Name+URI)
	curBMs := a.Bookmarks.Peek()
	seenBM := make(map[string]bool, len(curBMs)*2)
	mergedBMs := make([]Bookmark, 0, len(curBMs)+len(incoming.Bookmarks))
	for _, b := range curBMs {
		mergedBMs = append(mergedBMs, b)
		seenBM["id:"+b.ID] = true
		seenBM["uri:"+b.Name+"|"+b.URI] = true
	}
	for _, sb := range incoming.Bookmarks {
		if seenBM["id:"+sb.ID] || seenBM["uri:"+sb.Name+"|"+sb.URI] {
			continue
		}
		caps := CapabilitiesForURI(sb.URI)
		mode := caps.DefaultView
		if sb.DefaultMode != "" {
			mode = caps.SanitizeView(ViewMode(sb.DefaultMode))
		}
		id := sb.ID
		if id == "" || seenBM["id:"+id] {
			id = fmt.Sprintf("bm-imp-%d", len(mergedBMs)+1)
		}
		mergedBMs = append(mergedBMs, Bookmark{
			ID:          id,
			Name:        sb.Name,
			Folder:      NormalizeFolderPath(sb.Folder),
			Group:       sb.Group,
			URI:         sb.URI,
			BadgeHex:    sb.BadgeHex,
			DefaultMode: mode,
			FramerCfg:   protocol.ConfigMap(sb.FramerCfg),
		})
		seenBM["id:"+id] = true
		seenBM["uri:"+sb.Name+"|"+sb.URI] = true
		added++
	}
	a.Bookmarks.Set(mergedBMs)
	for _, f := range incoming.BookmarkFolders {
		if nf := NormalizeFolderPath(f); nf != "" {
			a.CreateBookmarkFolder(nf)
		}
	}

	// 2. Merge QuickBar Macros
	curQCs := a.QuickCommands.Peek()
	seenQC := make(map[string]bool, len(curQCs))
	mergedQCs := make([]vault.QuickCommand, 0, len(curQCs)+len(incoming.QuickCommands))
	for _, q := range curQCs {
		mergedQCs = append(mergedQCs, q)
		seenQC[q.Label+"|"+q.Payload] = true
	}
	for _, q := range incoming.QuickCommands {
		key := q.Label + "|" + q.Payload
		if seenQC[key] {
			continue
		}
		if q.ID == "" {
			q.ID = fmt.Sprintf("qc-imp-%d", len(mergedQCs)+1)
		}
		mergedQCs = append(mergedQCs, q)
		seenQC[key] = true
		added++
	}
	a.QuickCommands.Set(mergedQCs)
	for _, sf := range incoming.SnippetFolders {
		if nsf := NormalizeFolderPath(sf); nsf != "" {
			a.CreateSnippetFolder(nsf)
		}
	}

	// 3. Merge Stream Bridge & Forwarding Chain Rules
	curRelays := a.SavedRelays.Peek()
	seenRelay := make(map[string]bool, len(curRelays))
	mergedRelays := make([]vault.StoredRelayRule, 0, len(curRelays)+len(incoming.RelayRules))
	for _, r := range curRelays {
		mergedRelays = append(mergedRelays, r)
		seenRelay[r.LeftURI+"|"+r.RightURI+"|"+r.Direction] = true
	}
	for _, sr := range incoming.RelayRules {
		rKey := sr.LeftURI + "|" + sr.RightURI + "|" + sr.Direction
		if seenRelay[rKey] {
			continue
		}
		pipe := a.RelayMgr.AddPipe(relay.PipeConfig{
			Name: sr.Name,
			Left: relay.EndpointSpec{
				URI:       sr.LeftURI,
				FramerCfg: protocol.ConfigMap(sr.LeftFramerCfg),
			},
			Right: relay.EndpointSpec{
				URI:       sr.RightURI,
				FramerCfg: protocol.ConfigMap(sr.RightFramerCfg),
			},
			Direction:      relay.DirectionMode(sr.Direction),
			BroadcastPeers: sr.BroadcastPeers,
			AutoReconnect:  sr.AutoReconnect,
		})
		sr.ID = pipe.ID()
		mergedRelays = append(mergedRelays, sr)
		seenRelay[rKey] = true
		added++
	}
	a.SavedRelays.Set(mergedRelays)

	_ = a.SaveVault()
	a.StatusBanner.Set(fmt.Sprintf("Merged %d new items from %s", added, filepath.Base(inPath)))
	return added, wasSanitized, nil
}

// EmergencyShredAndResetVault cryptographically overwrites vault.json on disk, clears secrets & histories,
// and resets workspace settings to clean defaults.
func (a *AppState) EmergencyShredAndResetVault() error {
	if err := vault.SecureWipeFile(a.VaultPath); err != nil {
		return err
	}
	a.RelayMgr.StopAll()
	a.StopAllTabBridges()
	a.MasterPassword = ""
	a.VaultEncrypted.Set(false)
	a.Bookmarks.Set(defaultBookmarks())
	a.BookmarkFolders.Set([]string{})
	if a.FilerBookmarks != nil {
		a.FilerBookmarks.Set([]string{})
	}
	a.QuickCommands.Set(RichDefaultQuickCommands())
	a.SnippetFolders.Set([]string{})
	a.SavedRelays.Set([]vault.StoredRelayRule{})
	if a.SavedChainServices != nil {
		a.SavedChainServices.Set([]vault.StoredChainServiceRule{})
	}
	a.CommandHistory.Set([]string{})
	a.PacketHistory.Set([]string{})
	a.FilerShowHidden.Set(false)
	if a.Settings != nil {
		a.Settings.ResetToDefaults()
		a.ApplyTerminalSettingsLive()
		a.RefreshVaultMetadata()
	}
	a.StatusBanner.Set("Vault cryptographically shredded & reset to factory defaults")
	return nil
}
