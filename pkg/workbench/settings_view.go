/**
 * @file settings_view.go
 * @brief Five-tab Settings, Data Protection, AES-256-GCM Master Key, Backup, and Paste Firewall center.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	terminal "myterm/pkg/vtterm"
	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/autostart"
	"myterm/pkg/dataprotect"
	"myterm/pkg/geoip"
	"myterm/pkg/updater"
	"myterm/pkg/vault"
)

// WorkbenchSettings holds reactive signals for the 4-Tab Settings, Data & Data Protection Center,
// plus live terminal options, idle auto-lock, clipboard hygiene, and the Paste Safety Firewall modal.
type WorkbenchSettings struct {
	DialogOpen *ui.Signal[bool]
	ActiveTab  *ui.Signal[string] // "general", "terminal", "security", "data"
	Feedback   *ui.Signal[string]
	FeedbackOK *ui.Signal[bool]

	// Tab 1: General & Appearance
	UIZoomStr            *ui.Signal[string] // "85", "95", "100", "110", "125"
	StartupLocalShell    *ui.Signal[bool]
	LaunchAtLogin        *ui.Signal[bool]
	HostRefreshStr       *ui.Signal[string] // "2", "3", "5", "10"
	DefaultLogDir         *ui.Signal[string]
	ExperimentalFeatures  *ui.Signal[bool]
	ShowStatusBarServices    *ui.Signal[bool]
	ShowGeoIPBadges          *ui.Signal[bool]
	GeoIPSourceURL           *ui.Signal[string]
	UpdateChannel            *ui.Signal[string] // "stable" or "prerelease"
	WinFirewallAuthorizedExe *ui.Signal[string]

	// Tab 2: Terminal & Protocol
	FontFamily       *ui.Signal[string]
	FontSizeStr      *ui.Signal[string] // "11" .. "20"
	LineHeightStr    *ui.Signal[string] // "1.10" .. "1.35"
	CursorShape      *ui.Signal[string] // "block", "bar", "underline"
	CursorBlink      *ui.Signal[bool]
	CursorSmoothAnim *ui.Signal[bool]
	CopyOnSelect     *ui.Signal[bool]
	RightClickAction *ui.Signal[string] // "menu", "copy_or_paste", "paste", "copy"
	MinContrastStr   *ui.Signal[string] // "1.0", "3.0", "4.5", "7.0"
	ConnTimeoutStr   *ui.Signal[string] // "5", "10", "15", "30"
	MaxFramesStr     *ui.Signal[string] // "2000", "10000", "50000"
	AutoStartDiskLog      *ui.Signal[bool]
	LiveTypingSuggestions *ui.Signal[bool]
	AutoZModem            *ui.Signal[bool]
	ZModemDownloadDir     *ui.Signal[string]
	KeywordHighlight      *ui.Signal[bool]
	HighlightCustomWords  *ui.Signal[string]
	AntiIdleSecStr        *ui.Signal[string]
	AutoReconnect         *ui.Signal[bool]
	ExternalEditorCmd     *ui.Signal[string]
	FilerFollowTerminal   *ui.Signal[bool]
	SnippetBilingual      *ui.Signal[bool]
	SnippetOSFilter       *ui.Signal[bool]
	LogLineTimestamps     *ui.Signal[bool]
	LogRotateMaxMBStr     *ui.Signal[string]

	// Tab 3: Data Protection & Security
	VaultMeta             *ui.Signal[vault.VaultFileMetadata]
	KDFProfile            *ui.Signal[string] // "standard" (120k) or "paranoid" (600k)
	CurrentMasterPw       *ui.Signal[string]
	NewMasterPw           *ui.Signal[string]
	MaskCredentialsInUI   *ui.Signal[bool]
	RedactSecretsInLogs   *ui.Signal[bool]
	RecordHistory         *ui.Signal[bool]
	ConfirmMultilinePaste *ui.Signal[bool]
	GuardDangerousPaste   *ui.Signal[bool]
	AllowOSC52Write       *ui.Signal[bool]
	AutoLockMinStr        *ui.Signal[string] // "0", "5", "15", "30"
	ClipboardClearStr     *ui.Signal[string] // "0", "15", "30", "60"
	HostKeyPolicy          *ui.Signal[string] // "tofu", "strict", "accept-any"
	RememberMasterKeychain *ui.Signal[bool]

	// Tab 4: Data Management & Backup
	BackupFilePath  *ui.Signal[string]
	BackupPassInput *ui.Signal[string]
	BackupStripSec  *ui.Signal[bool]
	BackupMergeMode *ui.Signal[bool]
	ShredArmed      *ui.Signal[bool]

	// Terminal Paste Safety Firewall Modal State
	PasteGuardOpen     *ui.Signal[bool]
	PasteGuardText     *ui.Signal[string]
	PasteGuardHazards  *ui.Signal[[]string]
	PasteGuardLines    *ui.Signal[int]
	PasteGuardMulti    *ui.Signal[bool]
	pasteGuardTabID    string
	pasteGuardAppendNL bool

	lastActivityUnixNano atomic.Int64
	clipClearGen         atomic.Uint64
}

func NewWorkbenchSettings() *WorkbenchSettings {
	defaultLogDir := filepath.Join(os.TempDir(), "myterm-logs")
	defaultBackupPath := filepath.Join(defaultLogDir, "workspace-backup.mytermvault")

	ws := &WorkbenchSettings{
		DialogOpen: ui.NewSignal(false),
		ActiveTab:  ui.NewSignal("security"),
		Feedback:   ui.NewSignal(""),
		FeedbackOK: ui.NewSignal(true),

		UIZoomStr:            ui.NewSignal("100"),
		StartupLocalShell:    ui.NewSignal(true),
		LaunchAtLogin:        ui.NewSignal(false),
		HostRefreshStr:       ui.NewSignal("3"),
		DefaultLogDir:         ui.NewSignal(defaultLogDir),
		ExperimentalFeatures:  ui.NewSignal(false),
		ShowStatusBarServices:    ui.NewSignal(true),
		ShowGeoIPBadges:          ui.NewSignal(true),
		GeoIPSourceURL:           ui.NewSignal(geoip.DefaultLoyalsoldierDownloadURL),
		UpdateChannel:            ui.NewSignal("stable"),
		WinFirewallAuthorizedExe: ui.NewSignal(""),

		FontFamily:       ui.NewSignal("JetBrains Mono"),
		FontSizeStr:      ui.NewSignal("13.5"),
		LineHeightStr:    ui.NewSignal("1.18"),
		CursorShape:      ui.NewSignal("block"),
		CursorBlink:      ui.NewSignal(true),
		CursorSmoothAnim: ui.NewSignal(true),
		CopyOnSelect:     ui.NewSignal(true),
		RightClickAction: ui.NewSignal("menu"),
		MinContrastStr:   ui.NewSignal("1.0"),
		ConnTimeoutStr:   ui.NewSignal("15"),
		MaxFramesStr:     ui.NewSignal("10000"),
		AutoStartDiskLog:      ui.NewSignal(false),
		LiveTypingSuggestions: ui.NewSignal(true),
		AutoZModem:            ui.NewSignal(true),
		ZModemDownloadDir:     ui.NewSignal(""),
		KeywordHighlight:      ui.NewSignal(true),
		HighlightCustomWords:  ui.NewSignal(""),
		AntiIdleSecStr:        ui.NewSignal("60"),
		AutoReconnect:         ui.NewSignal(true),
		ExternalEditorCmd:     ui.NewSignal(""),
		FilerFollowTerminal:   ui.NewSignal(true),
		SnippetBilingual:      ui.NewSignal(true),
		SnippetOSFilter:       ui.NewSignal(true),
		LogLineTimestamps:     ui.NewSignal(true),
		LogRotateMaxMBStr:     ui.NewSignal("0"),

		VaultMeta:             ui.NewSignalFunc(vault.VaultFileMetadata{}, nil),
		KDFProfile:            ui.NewSignal("standard"),
		CurrentMasterPw:       ui.NewSignal(""),
		NewMasterPw:           ui.NewSignal(""),
		MaskCredentialsInUI:   ui.NewSignal(true),
		RedactSecretsInLogs:   ui.NewSignal(true),
		RecordHistory:         ui.NewSignal(true),
		ConfirmMultilinePaste: ui.NewSignal(true),
		GuardDangerousPaste:   ui.NewSignal(true),
		AllowOSC52Write:       ui.NewSignal(false),
		AutoLockMinStr:        ui.NewSignal("0"),
		ClipboardClearStr:     ui.NewSignal("0"),
		HostKeyPolicy:          ui.NewSignal("tofu"),
		RememberMasterKeychain: ui.NewSignal(false),

		BackupFilePath:  ui.NewSignal(defaultBackupPath),
		BackupPassInput: ui.NewSignal(""),
		BackupStripSec:  ui.NewSignal(false),
		BackupMergeMode: ui.NewSignal(true),
		ShredArmed:      ui.NewSignal(false),

		PasteGuardOpen:    ui.NewSignal(false),
		PasteGuardText:    ui.NewSignal(""),
		PasteGuardHazards: ui.NewSignalFunc([]string{}, nil),
		PasteGuardLines:   ui.NewSignal(1),
		PasteGuardMulti:   ui.NewSignal(false),
	}
	ws.lastActivityUnixNano.Store(time.Now().UnixNano())
	return ws
}

func (ws *WorkbenchSettings) ResetToDefaults() {
	ws.UIZoomStr.Set("100")
	ws.StartupLocalShell.Set(true)
	ws.LaunchAtLogin.Set(false)
	ws.HostRefreshStr.Set("3")
	ws.ExperimentalFeatures.Set(false)
	ws.ShowStatusBarServices.Set(true)
	ws.ShowGeoIPBadges.Set(true)
	ws.GeoIPSourceURL.Set(geoip.DefaultLoyalsoldierDownloadURL)
	ws.UpdateChannel.Set("stable")
	ws.FontFamily.Set("JetBrains Mono")
	ws.FontSizeStr.Set("13.5")
	ws.LineHeightStr.Set("1.18")
	ws.CursorShape.Set("block")
	ws.CursorBlink.Set(true)
	ws.CursorSmoothAnim.Set(true)
	ws.CopyOnSelect.Set(true)
	ws.RightClickAction.Set("menu")
	ws.MinContrastStr.Set("1.0")
	ws.ConnTimeoutStr.Set("15")
	ws.MaxFramesStr.Set("10000")
	ws.AutoStartDiskLog.Set(false)
	ws.LiveTypingSuggestions.Set(true)
	ws.AutoZModem.Set(true)
	ws.ZModemDownloadDir.Set("")
	ws.KeywordHighlight.Set(true)
	ws.HighlightCustomWords.Set("")
	ws.AntiIdleSecStr.Set("60")
	ws.AutoReconnect.Set(true)
	ws.ExternalEditorCmd.Set("")
	ws.FilerFollowTerminal.Set(true)
	ws.SnippetBilingual.Set(true)
	ws.SnippetOSFilter.Set(true)
	ws.LogLineTimestamps.Set(true)
	ws.LogRotateMaxMBStr.Set("0")
	ws.RememberMasterKeychain.Set(false)
	ws.HostKeyPolicy.Set("tofu")
	ws.KDFProfile.Set("standard")
	ws.MaskCredentialsInUI.Set(true)
	ws.RedactSecretsInLogs.Set(true)
	ws.RecordHistory.Set(true)
	ws.ConfirmMultilinePaste.Set(true)
	ws.GuardDangerousPaste.Set(true)
	ws.AllowOSC52Write.Set(false)
	ws.AutoLockMinStr.Set("0")
	ws.ClipboardClearStr.Set("0")
	ws.ShredArmed.Set(false)
}

func (ws *WorkbenchSettings) ToVaultSettings() *vault.AppSettings {
	zoom := ParseUIZoomPct(ws.UIZoomStr.Peek())
	hostSec, _ := strconv.Atoi(ws.HostRefreshStr.Peek())
	if hostSec < 1 {
		hostSec = 3
	}
	fontSz, _ := strconv.ParseFloat(ws.FontSizeStr.Peek(), 64)
	if fontSz < 9 || fontSz > 32 {
		fontSz = 13.5
	}
	lineH, _ := strconv.ParseFloat(ws.LineHeightStr.Peek(), 64)
	if lineH < 0.9 || lineH > 2.0 {
		lineH = 1.18
	}
	minC, _ := strconv.ParseFloat(ws.MinContrastStr.Peek(), 64)
	if minC < 1.0 || minC > 21.0 {
		minC = 1.0
	}
	connT, _ := strconv.Atoi(ws.ConnTimeoutStr.Peek())
	if connT < 2 {
		connT = 15
	}
	maxF, _ := strconv.Atoi(ws.MaxFramesStr.Peek())
	if maxF < 200 {
		maxF = 10000
	}
	autoLock, _ := strconv.Atoi(ws.AutoLockMinStr.Peek())
	clipClr, _ := strconv.Atoi(ws.ClipboardClearStr.Peek())

	startupShell := ws.StartupLocalShell.Peek()
	launchLogin := ws.LaunchAtLogin.Peek()
	blink := ws.CursorBlink.Peek()
	smoothCur := ws.CursorSmoothAnim.Peek()
	copySel := ws.CopyOnSelect.Peek()
	autoLog := ws.AutoStartDiskLog.Peek()
	liveHints := ws.LiveTypingSuggestions.Peek()
	autoZM := ws.AutoZModem.Peek()
	kwHL := ws.KeywordHighlight.Peek()
	antiIdle, _ := strconv.Atoi(ws.AntiIdleSecStr.Peek())
	if antiIdle < 0 {
		antiIdle = 0
	}
	autoReconn := ws.AutoReconnect.Peek()
	followTerm := ws.FilerFollowTerminal.Peek()
	snipBi := ws.SnippetBilingual.Peek()
	maskURI := ws.MaskCredentialsInUI.Peek()
	redactLog := ws.RedactSecretsInLogs.Peek()
	recHist := ws.RecordHistory.Peek()
	confMulti := ws.ConfirmMultilinePaste.Peek()
	guardDanger := ws.GuardDangerousPaste.Peek()
	osc52 := ws.AllowOSC52Write.Peek()
	expFeat := ws.ExperimentalFeatures.Peek()
	showSvc := ws.ShowStatusBarServices.Peek()
	showGeoIP := ws.ShowGeoIPBadges.Peek()
	remKC := ws.RememberMasterKeychain.Peek()
	logTS := ws.LogLineTimestamps.Peek()
	rotMB, _ := strconv.Atoi(strings.TrimSpace(ws.LogRotateMaxMBStr.Peek()))

	return &vault.AppSettings{
		UIZoomPct:             zoom,
		StartupLocalShell:     &startupShell,
		LaunchAtLogin:         &launchLogin,
		HostRefreshSec:        hostSec,
		DefaultLogDir:         strings.TrimSpace(ws.DefaultLogDir.Peek()),
		ExperimentalFeatures:  &expFeat,
		ShowStatusBarServices:    &showSvc,
		ShowGeoIPBadges:          &showGeoIP,
		GeoIPSourceURL:           strings.TrimSpace(ws.GeoIPSourceURL.Peek()),
		UpdateChannel:            strings.TrimSpace(ws.UpdateChannel.Peek()),
		WinFirewallAuthorizedExe: strings.TrimSpace(ws.WinFirewallAuthorizedExe.Peek()),
		FontFamily:            ws.FontFamily.Peek(),
		FontSize:              fontSz,
		LineHeight:            lineH,
		CursorShape:           ws.CursorShape.Peek(),
		CursorBlink:           &blink,
		CursorSmoothAnim:      &smoothCur,
		CopyOnSelect:          &copySel,
		RightClickAction:      ws.RightClickAction.Peek(),
		MinContrast:           minC,
		ConnectTimeoutSec:     connT,
		MaxFramesPerTab:       maxF,
		AutoStartDiskLog:      &autoLog,
		LiveTypingSuggestions: &liveHints,
		AutoZModem:            &autoZM,
		ZModemDownloadDir:     strings.TrimSpace(ws.ZModemDownloadDir.Peek()),
		KeywordHighlight:      &kwHL,
		HighlightCustomWords:  strings.TrimSpace(ws.HighlightCustomWords.Peek()),
		AntiIdleSec:           &antiIdle,
		AutoReconnect:         &autoReconn,
		ExternalEditorCmd:     strings.TrimSpace(ws.ExternalEditorCmd.Peek()),
		FilerFollowTerminal:   &followTerm,
		SnippetBilingual:      &snipBi,
		KDFProfile:            ws.KDFProfile.Peek(),
		MaskCredentialsInUI:   &maskURI,
		RedactSecretsInLogs:   &redactLog,
		RecordHistory:         &recHist,
		ConfirmMultilinePaste: &confMulti,
		GuardDangerousPaste:   &guardDanger,
		AllowOSC52Write:       &osc52,
		AutoLockMinutes:       autoLock,
		ClipboardClearSec:     clipClr,
		HostKeyPolicy:          strings.TrimSpace(ws.HostKeyPolicy.Peek()),
		RememberMasterKeychain: &remKC,
		LogLineTimestamps:      &logTS,
		LogRotateMaxMB:         rotMB,
	}
}

func (ws *WorkbenchSettings) ApplyFromVaultSettings(vs *vault.AppSettings) {
	if vs == nil {
		return
	}
	if vs.UIZoomPct >= MinUIZoomPct && vs.UIZoomPct <= MaxUIZoomPct {
		ws.UIZoomStr.Set(strconv.Itoa(vs.UIZoomPct))
	}
	if vs.StartupLocalShell != nil {
		ws.StartupLocalShell.Set(*vs.StartupLocalShell)
	}
	if vs.LaunchAtLogin != nil {
		ws.LaunchAtLogin.Set(*vs.LaunchAtLogin)
	}
	if vs.HostRefreshSec >= 1 && vs.HostRefreshSec <= 60 {
		ws.HostRefreshStr.Set(strconv.Itoa(vs.HostRefreshSec))
	}
	if vs.DefaultLogDir != "" {
		ws.DefaultLogDir.Set(vs.DefaultLogDir)
	}
	if vs.ExperimentalFeatures != nil {
		ws.ExperimentalFeatures.Set(*vs.ExperimentalFeatures)
	} else {
		ws.ExperimentalFeatures.Set(false)
	}
	if vs.ShowStatusBarServices != nil {
		ws.ShowStatusBarServices.Set(*vs.ShowStatusBarServices)
	} else {
		ws.ShowStatusBarServices.Set(true)
	}
	if vs.ShowGeoIPBadges != nil {
		ws.ShowGeoIPBadges.Set(*vs.ShowGeoIPBadges)
	} else {
		ws.ShowGeoIPBadges.Set(true)
	}
	if strings.TrimSpace(vs.GeoIPSourceURL) != "" {
		ws.GeoIPSourceURL.Set(strings.TrimSpace(vs.GeoIPSourceURL))
	} else {
		ws.GeoIPSourceURL.Set(geoip.DefaultLoyalsoldierDownloadURL)
	}
	if strings.TrimSpace(vs.UpdateChannel) != "" {
		ws.UpdateChannel.Set(string(updater.NormalizeChannel(vs.UpdateChannel)))
	} else {
		ws.UpdateChannel.Set("stable")
	}
	if strings.TrimSpace(vs.WinFirewallAuthorizedExe) != "" {
		ws.WinFirewallAuthorizedExe.Set(strings.TrimSpace(vs.WinFirewallAuthorizedExe))
	}
	if vs.FontFamily != "" {
		ws.FontFamily.Set(vs.FontFamily)
	}
	if vs.FontSize >= 9 && vs.FontSize <= 32 {
		ws.FontSizeStr.Set(strconv.FormatFloat(vs.FontSize, 'f', -1, 64))
	}
	if vs.LineHeight >= 0.9 && vs.LineHeight <= 2.0 {
		ws.LineHeightStr.Set(strconv.FormatFloat(vs.LineHeight, 'f', 2, 64))
	}
	if vs.CursorShape != "" {
		ws.CursorShape.Set(vs.CursorShape)
	}
	if vs.CursorBlink != nil {
		ws.CursorBlink.Set(*vs.CursorBlink)
	}
	if vs.CursorSmoothAnim != nil {
		ws.CursorSmoothAnim.Set(*vs.CursorSmoothAnim)
	} else {
		ws.CursorSmoothAnim.Set(true)
	}
	if vs.CopyOnSelect != nil {
		ws.CopyOnSelect.Set(*vs.CopyOnSelect)
	}
	if vs.RightClickAction != "" {
		ws.RightClickAction.Set(vs.RightClickAction)
	}
	if vs.MinContrast >= 1.0 && vs.MinContrast <= 21.0 {
		ws.MinContrastStr.Set(strconv.FormatFloat(vs.MinContrast, 'f', 1, 64))
	}
	if vs.ConnectTimeoutSec >= 2 {
		ws.ConnTimeoutStr.Set(strconv.Itoa(vs.ConnectTimeoutSec))
	}
	if vs.MaxFramesPerTab >= 200 {
		ws.MaxFramesStr.Set(strconv.Itoa(vs.MaxFramesPerTab))
	}
	if vs.AutoStartDiskLog != nil {
		ws.AutoStartDiskLog.Set(*vs.AutoStartDiskLog)
	}
	if vs.LiveTypingSuggestions != nil {
		ws.LiveTypingSuggestions.Set(*vs.LiveTypingSuggestions)
	}
	if vs.AutoZModem != nil {
		ws.AutoZModem.Set(*vs.AutoZModem)
	}
	if vs.ZModemDownloadDir != "" {
		ws.ZModemDownloadDir.Set(vs.ZModemDownloadDir)
	}
	if vs.KeywordHighlight != nil {
		ws.KeywordHighlight.Set(*vs.KeywordHighlight)
	}
	if vs.HighlightCustomWords != "" {
		ws.HighlightCustomWords.Set(vs.HighlightCustomWords)
	}
	if vs.AntiIdleSec != nil && *vs.AntiIdleSec >= 0 {
		ws.AntiIdleSecStr.Set(strconv.Itoa(*vs.AntiIdleSec))
	}
	if vs.AutoReconnect != nil {
		ws.AutoReconnect.Set(*vs.AutoReconnect)
	}
	if vs.FilerFollowTerminal != nil {
		ws.FilerFollowTerminal.Set(*vs.FilerFollowTerminal)
	}
	if vs.SnippetBilingual != nil {
		ws.SnippetBilingual.Set(*vs.SnippetBilingual)
	}
	if vs.ExternalEditorCmd != "" {
		ws.ExternalEditorCmd.Set(vs.ExternalEditorCmd)
	}
	if vs.HostKeyPolicy == "tofu" || vs.HostKeyPolicy == "strict" || vs.HostKeyPolicy == "accept-any" {
		ws.HostKeyPolicy.Set(vs.HostKeyPolicy)
	}
	if vs.RememberMasterKeychain != nil {
		ws.RememberMasterKeychain.Set(*vs.RememberMasterKeychain)
	}
	if vs.LogLineTimestamps != nil {
		ws.LogLineTimestamps.Set(*vs.LogLineTimestamps)
	}
	if vs.LogRotateMaxMB >= 0 {
		ws.LogRotateMaxMBStr.Set(strconv.Itoa(vs.LogRotateMaxMB))
	}
	if vs.KDFProfile == "paranoid" || vs.KDFProfile == "standard" {
		ws.KDFProfile.Set(vs.KDFProfile)
	}
	if vs.MaskCredentialsInUI != nil {
		ws.MaskCredentialsInUI.Set(*vs.MaskCredentialsInUI)
	}
	if vs.RedactSecretsInLogs != nil {
		ws.RedactSecretsInLogs.Set(*vs.RedactSecretsInLogs)
	}
	if vs.RecordHistory != nil {
		ws.RecordHistory.Set(*vs.RecordHistory)
	}
	if vs.ConfirmMultilinePaste != nil {
		ws.ConfirmMultilinePaste.Set(*vs.ConfirmMultilinePaste)
	}
	if vs.GuardDangerousPaste != nil {
		ws.GuardDangerousPaste.Set(*vs.GuardDangerousPaste)
	}
	if vs.AllowOSC52Write != nil {
		ws.AllowOSC52Write.Set(*vs.AllowOSC52Write)
	}
	if vs.AutoLockMinutes >= 0 {
		ws.AutoLockMinStr.Set(strconv.Itoa(vs.AutoLockMinutes))
	}
	if vs.ClipboardClearSec >= 0 {
		ws.ClipboardClearStr.Set(strconv.Itoa(vs.ClipboardClearSec))
	}
}

// ResolvedAntiIdleSec returns the configured anti-idle session heartbeat interval in seconds (0 = off).
func (ws *WorkbenchSettings) ResolvedAntiIdleSec() int {
	if ws == nil || ws.AntiIdleSecStr == nil {
		return 60
	}
	v, err := strconv.Atoi(strings.TrimSpace(ws.AntiIdleSecStr.Peek()))
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func (ws *WorkbenchSettings) ResolvedTerminalFont() terminal.Font {
	fam := ws.FontFamily.Peek()
	if fam == "" {
		fam = "JetBrains Mono"
	}
	fullFamily := fam + ", JetBrains Mono, Menlo, Consolas, monospace"
	sz, err := strconv.ParseFloat(ws.FontSizeStr.Peek(), 32)
	if err != nil || sz < 9 || sz > 32 {
		sz = 13.5
	}
	lh, err := strconv.ParseFloat(ws.LineHeightStr.Peek(), 32)
	if err != nil || lh < 0.9 || lh > 2.0 {
		lh = 1.18
	}
	return terminal.Font{
		Family:     fullFamily,
		Size:       float32(sz),
		LineHeight: float32(lh),
	}
}

func (ws *WorkbenchSettings) ResolvedCursorStyle() terminal.CursorStyle {
	switch ws.CursorShape.Peek() {
	case "bar":
		return terminal.CursorBar
	case "underline":
		return terminal.CursorUnderline
	default:
		return terminal.CursorBlock
	}
}

func (ws *WorkbenchSettings) ResolvedCopyOnSelect() terminal.CopyOnSelect {
	if ws.CopyOnSelect.Peek() {
		return terminal.CopyOnSelectClipboard
	}
	return terminal.CopyOnSelectNone
}

func (ws *WorkbenchSettings) ResolvedRightClickAction() terminal.RightClickAction {
	switch ws.RightClickAction.Peek() {
	case "copy_or_paste":
		return terminal.RightClickCopyOrPaste
	case "paste":
		return terminal.RightClickPaste
	case "copy":
		return terminal.RightClickCopy
	default:
		return terminal.RightClickContextMenu
	}
}

func (ws *WorkbenchSettings) ResolvedMinContrast() float32 {
	v, err := strconv.ParseFloat(ws.MinContrastStr.Peek(), 32)
	if err != nil || v <= 1.01 {
		return 0
	}
	return float32(min(21.0, v))
}

func (ws *WorkbenchSettings) ResolvedConnectTimeout() time.Duration {
	sec, err := strconv.Atoi(ws.ConnTimeoutStr.Peek())
	if err != nil || sec < 2 {
		sec = 15
	}
	return time.Duration(sec) * time.Second
}

func (ws *WorkbenchSettings) ResolvedMaxFrames() int {
	n, err := strconv.Atoi(ws.MaxFramesStr.Peek())
	if err != nil || n < 200 {
		return maxUIFramesPerTab
	}
	return n
}

func (ws *WorkbenchSettings) ResolvedLogRotateMaxMB() int {
	if ws == nil || ws.LogRotateMaxMBStr == nil {
		return 0
	}
	v, err := strconv.Atoi(strings.TrimSpace(ws.LogRotateMaxMBStr.Peek()))
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func (ws *WorkbenchSettings) ResolvedHostRefreshDuration() time.Duration {
	sec, err := strconv.Atoi(ws.HostRefreshStr.Peek())
	if err != nil || sec < 1 {
		sec = 3
	}
	return time.Duration(sec) * time.Second
}

// OpenSettingsDialog opens the 4-Tab Preferences, Data & Security Center on tabKey ("general", "terminal", "security", "data").
func (a *AppState) OpenSettingsDialog(tabKey string) {
	if a.Settings == nil {
		return
	}
	if tabKey != "" {
		a.Settings.ActiveTab.Set(tabKey)
	}
	a.Settings.Feedback.Set("")
	a.Settings.ShredArmed.Set(false)
	a.RefreshVaultMetadata()
	a.Settings.DialogOpen.Set(true)
}

// DisplayURI masks passwords and tokens in rawURI reactively when MaskCredentialsInUI is enabled.
func (a *AppState) DisplayURI(rawURI string) string {
	if a != nil && a.Settings != nil && a.Settings.MaskCredentialsInUI.Get() {
		return dataprotect.RedactURI(rawURI)
	}
	return rawURI
}

// DisplayURIPeek masks passwords and tokens in rawURI without subscribing a reactive dependency.
func (a *AppState) DisplayURIPeek(rawURI string) string {
	if a != nil && a.Settings != nil && a.Settings.MaskCredentialsInUI.Peek() {
		return dataprotect.RedactURI(rawURI)
	}
	return rawURI
}

// RefreshVaultMetadata inspects on-disk vault.json header & SHA-256 integrity status.
func (a *AppState) RefreshVaultMetadata() {
	if a.Settings == nil {
		return
	}
	meta, err := vault.InspectFile(a.VaultPath)
	if err == nil {
		a.Settings.VaultMeta.Set(meta)
		a.VaultEncrypted.Set(meta.Encrypted || a.MasterPassword != "")
	} else {
		a.VaultEncrypted.Set(a.MasterPassword != "")
	}
}

// ApplyTerminalSettingsLive pushes font, copy-on-select, right-click, WCAG minimum contrast,
// UI zoom, and DLP logger redaction live across all open tabs without disconnecting sessions.
func (a *AppState) ApplyTerminalSettingsLive() {
	if a.Settings == nil {
		return
	}
	font := a.Settings.ResolvedTerminalFont()
	copySel := a.Settings.ResolvedCopyOnSelect()
	rightClick := a.Settings.ResolvedRightClickAction()
	minContrast := a.Settings.ResolvedMinContrast()
	cursorStyle := a.Settings.ResolvedCursorStyle()
	cursorBlink := a.Settings.CursorBlink.Peek()
	redactLogs := a.Settings.RedactSecretsInLogs.Peek()

	for _, tab := range a.Tabs.Peek() {
		if tab.Term != nil {
			tab.Term.SetFont(font)
			tab.Term.SetCopyOnSelect(copySel)
			tab.Term.SetRightClick(rightClick)
			tab.Term.SetMinimumContrast(minContrast)
			tab.Term.SetCursor(cursorStyle, cursorBlink)
		}
		tab.loggerMu.Lock()
		if tab.diskLogger != nil {
			if redactLogs {
				tab.diskLogger.SetRedactor(dataprotect.RedactSensitiveBytes)
			} else {
				tab.diskLogger.SetRedactor(nil)
			}
		}
		tab.loggerMu.Unlock()
	}

	zoomPct := ParseUIZoomPct(a.Settings.UIZoomStr.Peek())
	a.postMu.RLock()
	c := a.uiCtx
	a.postMu.RUnlock()
	if c != nil {
		c.SetZoom(float32(zoomPct) / 100.0)
	}
}

// AutostartConfig builds the active cross-platform autostart.Config (honoring AutostartBaseDir in isolated unit tests).
func (a *AppState) AutostartConfig() autostart.Config {
	if a == nil {
		return autostart.Config{}
	}
	return autostart.Config{
		BaseDir: strings.TrimSpace(a.AutostartBaseDir),
	}
}

// SyncLaunchAtLoginStateFromOS synchronizes Settings.LaunchAtLogin with the live OS startup entry (or refreshes its executable path).
func (a *AppState) SyncLaunchAtLoginStateFromOS() {
	if a == nil || a.Settings == nil {
		return
	}
	cfg := a.AutostartConfig()
	if on, err := autostart.IsEnabledWithConfig(cfg); err == nil {
		a.Settings.LaunchAtLogin.Set(on)
		if on {
			// Refresh executable path in case portable binary or .app moved since registration
			_ = autostart.SetEnabledWithConfig(true, cfg)
		}
	}
}

// SetLaunchAtLogin registers or unregisters OS login autostart across Windows, macOS, and Linux and persists the preference.
func (a *AppState) SetLaunchAtLogin(enable bool) error {
	if a == nil || a.Settings == nil {
		return nil
	}
	if err := autostart.SetEnabledWithConfig(enable, a.AutostartConfig()); err != nil {
		return err
	}
	a.Settings.LaunchAtLogin.Set(enable)
	return a.SaveVault()
}

// SetOrRotateMasterPassword enables AES-256-GCM Vault encryption or rotates an existing Master Password.
func (a *AppState) SetOrRotateMasterPassword(currentPw, newPw string) error {
	newPw = strings.TrimSpace(newPw)
	if len(newPw) < 4 {
		return fmt.Errorf("new master password must be at least 4 characters")
	}
	if a.MasterPassword != "" && currentPw != a.MasterPassword {
		return fmt.Errorf("current master password does not match")
	}
	a.MasterPassword = newPw
	_ = a.EnrollLockEnclavePassword(newPw)
	if err := a.SaveVault(); err != nil {
		return err
	}
	_ = a.SyncMasterPasswordWithOSKeychain()
	a.VaultEncrypted.Set(true)
	a.RefreshVaultMetadata()
	a.StatusBanner.Set("AES-256-GCM Vault encryption updated")
	return nil
}

// RemoveMasterPasswordEncryption decrypts vault.json back to unencrypted storage after verifying currentPw.
func (a *AppState) RemoveMasterPasswordEncryption(currentPw string) error {
	if a.MasterPassword == "" {
		return nil
	}
	if currentPw != a.MasterPassword {
		return fmt.Errorf("current master password does not match")
	}
	a.MasterPassword = ""
	if err := a.SaveVault(); err != nil {
		return err
	}
	_ = a.SyncMasterPasswordWithOSKeychain()
	a.VaultEncrypted.Set(false)
	a.RefreshVaultMetadata()
	a.StatusBanner.Set("Removed master password encryption from vault")
	return nil
}

// WipeSystemClipboard immediately clears sensitive data from the system clipboard and in-memory echo guards.
func (a *AppState) WipeSystemClipboard() {
	if a == nil {
		return
	}
	a.clipGuard.mu.Lock()
	a.clipGuard.lastRemoteText = ""
	a.clipGuard.lastRemoteFilesSig = ""
	a.clipGuard.mu.Unlock()

	wipedAny := false
	if mygo.App.IsReady() {
		mygo.Clipboard.WriteText("")
		wipedAny = true
	}
	a.postMu.RLock()
	c := a.uiCtx
	a.postMu.RUnlock()
	if c != nil {
		c.WriteClipboard("")
		wipedAny = true
	}
	if wipedAny {
		a.StatusBanner.Set("System clipboard wiped")
	} else {
		a.StatusBanner.Set("Clipboard wipe skipped: native clipboard backend not bound")
	}
}

// ScheduleClipboardAutoClear schedules an automatic clipboard wipe when ClipboardClearStr > 0.
func (a *AppState) ScheduleClipboardAutoClear() {
	if a == nil || a.Settings == nil {
		return
	}
	sec, err := strconv.Atoi(a.Settings.ClipboardClearStr.Peek())
	if err != nil || sec <= 0 {
		return
	}
	gen := a.Settings.clipClearGen.Add(1)
	a.SafeGo("clipboard-auto-clear", func(ctx context.Context) {
		tmr := time.NewTimer(time.Duration(sec) * time.Second)
		defer tmr.Stop()
		select {
		case <-ctx.Done():
			return
		case <-tmr.C:
		}
		if a.Settings.clipClearGen.Load() == gen {
			a.PostUI(func() {
				a.WipeSystemClipboard()
			})
		}
	})
}

// RecordUserActivity updates the idle watchdog timestamp used by Auto-Lock.
func (a *AppState) RecordUserActivity() {
	if a != nil && a.Settings != nil {
		a.Settings.lastActivityUnixNano.Store(time.Now().UnixNano())
	}
}

// CheckIdleAutoLock locks the screen when AutoLockMinStr > 0 and user inactivity exceeds the threshold.
func (a *AppState) CheckIdleAutoLock(now time.Time) bool {
	if a == nil || a.Settings == nil || a.ScreenLocked.Peek() {
		return false
	}
	mins, err := strconv.Atoi(a.Settings.AutoLockMinStr.Peek())
	if err != nil || mins <= 0 {
		return false
	}
	last := time.Unix(0, a.Settings.lastActivityUnixNano.Load())
	if now.Sub(last) >= time.Duration(mins)*time.Minute {
		a.LockWorkspaceNow()
		a.StatusBanner.Set("Workspace auto-locked due to inactivity")
		return true
	}
	return false
}

// InterceptOrAllowPaste checks text against the Terminal Paste Safety Firewall.
// When risky, opens RenderPasteGuardDialog and returns true (caller must not inject text immediately).
func (a *AppState) InterceptOrAllowPaste(tab *TabSession, text string, appendNL bool) bool {
	a.RecordUserActivity()
	if a.Settings == nil || tab == nil || text == "" {
		return false
	}
	// When the active terminal is inside an Alternate-Screen full-screen TUI editor (vim, nvim, nano, emacs -nw),
	// pasted text enters the editor buffer rather than executing directly at a shell command prompt.
	if !appendNL && tab.Term != nil && tab.Term.Viewport().Alt {
		return false
	}
	confirmMulti := a.Settings.ConfirmMultilinePaste.Peek()
	guardDanger := a.Settings.GuardDangerousPaste.Peek()
	if !confirmMulti && !guardDanger {
		return false
	}
	checkText := text
	if appendNL {
		// Local > composer appends '\n' on submit; evaluate hazards on the command body itself
		// while still honoring multi-line check if user pasted multi-line commands into the line box.
		checkText = text
	}
	assess := dataprotect.AnalyzePasteSafety(checkText, confirmMulti, guardDanger)
	if !assess.NeedsConfirm {
		return false
	}

	a.Settings.pasteGuardTabID = tab.ID
	a.Settings.pasteGuardAppendNL = appendNL
	a.Settings.PasteGuardText.Set(text)
	a.Settings.PasteGuardHazards.Set(assess.MatchedHazards)
	a.Settings.PasteGuardLines.Set(assess.LineCount)
	a.Settings.PasteGuardMulti.Set(assess.IsMultiLine)
	a.Settings.PasteGuardOpen.Set(true)
	return true
}

func (a *AppState) confirmPendingPaste() {
	if a.Settings == nil {
		return
	}
	payloadText := a.Settings.PasteGuardText.Peek()
	targetID := a.Settings.pasteGuardTabID
	appendNL := a.Settings.pasteGuardAppendNL
	a.Settings.PasteGuardOpen.Set(false)
	if payloadText == "" {
		return
	}

	var targetTab *TabSession
	for _, t := range a.Tabs.Peek() {
		if t.ID == targetID {
			targetTab = t
			break
		}
	}
	if targetTab == nil {
		return
	}

	if appendNL {
		a.RecordCommandHistory(strings.TrimSpace(payloadText))
		a.DispatchShellCommandExecute(targetTab, payloadText, "\n", IsTabWindowsTarget(targetTab))
		targetTab.LocalCmdDraft.Set("")
		a.FocusTabTerminal(targetTab)
		return
	}
	if targetTab.Term != nil {
		targetTab.Term.Paste(payloadText)
	} else {
		a.dispatchBytesWithSync(targetTab, []byte(payloadText))
	}
	a.FocusTabTerminal(targetTab)
}

// RenderPasteGuardDialog mounts the interactive Multi-Line & Destructive Command Paste Firewall modal.
func RenderPasteGuardDialog(app *AppState) {
	ws := app.Settings
	if ws == nil {
		return
	}

	ui.DialogBase(ws.PasteGuardOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyCompactDialogPanelStyle(panel, 580)
		panel.Style(s.BorderWidth(1.5), s.BorderColor(s.Palette.Warning))

		ui.Column().Style(s.Gap(11), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Icon(IconShield).Style(s.Width(16), s.Height(16), s.TextColor(s.Palette.Warning))
					ui.Text(func() string { return app.T("paste.title") }).
						Style(s.FontSize(15.5), s.FontWeight(s.Bold))
				})
				GhostIconButton(IconClose, app.TP("conn.cancel"), false, func() {
					ws.PasteGuardOpen.Set(false)
				})
			})
			ui.Text(func() string { return app.T("paste.subtitle") }).
				Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))

			// Hazard Warning Badges
			ui.Dynamic(func() {
				isMulti := ws.PasteGuardMulti.Get()
				lines := ws.PasteGuardLines.Get()
				hazards := ws.PasteGuardHazards.Get()

				ui.Column().Style(
					s.Padding(8, 10),
					s.Radius(4),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Warning),
					s.Gap(4),
					s.Width(s.Fill),
				).Children(func() {
					if isMulti {
						ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
							ui.Icon(IconWarning).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Warning), s.Shrink(0))
							ui.Text(fmt.Sprintf("%s (%d lines)", app.T("paste.multiline_warn"), lines)).
								Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Warning))
						})
					}
					for _, hz := range hazards {
						ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
							ui.Icon(IconShield).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Danger), s.Shrink(0))
							ui.Text(app.T("paste.danger_warn") + ": " + hz).
								Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Danger))
						})
					}
				})
			})

			// Editable Payload Preview
			ui.TextArea(ws.PasteGuardText).
				Label("Pending Paste Payload").
				Style(
					s.Font("monospace"),
					s.FontSize(12),
					s.Height(115),
					s.Width(s.Fill),
				)

			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(10), s.Width(s.Fill)).Children(func() {
				SecondaryButton(app.T("paste.strip_nl"), func() {
					cur := ws.PasteGuardText.Peek()
					ws.PasteGuardText.Set(strings.TrimRight(cur, "\r\n"))
					ws.PasteGuardMulti.Set(strings.Contains(ws.PasteGuardText.Peek(), "\n"))
				})

				ui.Row().Style(s.Gap(8)).Children(func() {
					DangerButton(app.T("paste.confirm"), func() {
						app.confirmPendingPaste()
					})
					ui.PrimaryButton(app.T("conn.cancel")).OnClick(func() {
						ws.PasteGuardOpen.Set(false)
					})
				})
			})
		})
	})
}

// RenderSettingsDialog mounts the spacious 760px 4-Tab Settings, Data Management & Data Protection Center.
func RenderSettingsDialog(app *AppState) {
	ws := app.Settings
	if ws == nil {
		return
	}

	// Periodic 15-second background check for Idle Workspace Auto-Lock
	c := ui.Current()
	var scheduleIdleCheck func()
	var cancelIdle func()
	scheduleIdleCheck = func() {
		cancelIdle = c.After(15*time.Second, func() {
			app.CheckIdleAutoLock(time.Now())
			scheduleIdleCheck()
		})
	}
	scheduleIdleCheck()
	ui.OnCleanup(func() {
		if cancelIdle != nil {
			cancelIdle()
		}
	})

	ui.DialogBase(ws.DialogOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(20),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "settings.title", 1060, 0)

		ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
			RenderUnifiedStudioHeader(app, IconSettings, "settings.title", "settings.subtitle", nil, func() {
				ws.Feedback.Set("")
				ws.DialogOpen.Set(false)
			})

			hasTermTab := app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) || app.HasFeature(FeatSerialPkt)
			tabs := []UnifiedStudioTabItem{
				{ID: "general", Key: "settings.tab_general"},
			}
			if hasTermTab {
				tabs = append(tabs, UnifiedStudioTabItem{ID: "terminal", Key: "settings.tab_terminal"})
			}
			tabs = append(tabs,
				UnifiedStudioTabItem{ID: "security", Key: "settings.tab_security"},
				UnifiedStudioTabItem{ID: "sync", Key: "settings.tab_sync"},
				UnifiedStudioTabItem{ID: "data", Key: "settings.tab_data"},
				UnifiedStudioTabItem{ID: "shortcuts", Key: "settings.tab_shortcuts"},
				UnifiedStudioTabItem{ID: "about", Key: "settings.tab_about"},
			)
			RenderSignalSegmentedTabBar(app, ws.ActiveTab, tabs)

			// Scrollable Active Tab Content (flex-shrinkable so footer never clips on compact screens or 150% DPI zoom)
			ui.ScrollView().KeepScrollbars(true).Style(s.Grow(1), s.Shrink(1), s.MinHeight(0), s.MaxHeight(620), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(12), s.Padding(2, 12, 24, 2), s.Width(s.Fill)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						switch ws.ActiveTab.Get() {
						case "general":
							renderSettingsGeneralTab(app, ws)
						case "terminal":
							if hasTermTab {
								renderSettingsTerminalTab(app, ws)
							} else {
								renderSettingsGeneralTab(app, ws)
							}
						case "sync":
							RenderSettingsDataSyncTab(app)
						case "data":
							renderSettingsDataAndBackupTab(app, ws)
						case "shortcuts":
							renderSettingsShortcutsTab(app)
						case "about":
							RenderAboutInfoContent(app)
						default:
							renderSettingsSecurityTab(app, ws)
						}
					})
				})
			})

			// Live Feedback Banner
			ui.Show(func() bool { return ws.Feedback.Get() != "" }, func() {
				ui.Dynamic(func() {
					col := s.Palette.Success
					if !ws.FeedbackOK.Get() {
						col = s.Palette.Danger
					}
					ui.Text(ws.Feedback).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(col))
				})
			})

			ui.Divider()

			// Footer
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Shrink(0)).Children(func() {
				ui.Text(func() string { return app.T("settings.apply_live") }).
					Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))

				SecondaryButton(func() string { return app.T("conn.close") }, func() {
					app.ApplyTerminalSettingsLive()
					_ = app.SaveVault()
					ws.DialogOpen.Set(false)
				})
			})
		})
	})
}

func saveAndApplyLive(app *AppState) {
	app.ApplyTerminalSettingsLive()
	_ = app.SaveVault()
	app.RefreshVaultMetadata()
}

func renderSettingsSectionCard(title string, body func()) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(10, 12),
		s.Radius(4),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(9),
	).Children(func() {
		ui.Text(title).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
		body()
	})
}

func renderSettingToggleRow(sig *ui.Signal[bool], label string, onChanged func()) {
	ui.Row().Style(
		s.Justify(s.SpaceBetween),
		s.Align(s.Center),
		s.Gap(12),
		s.Width(s.Fill),
	).Children(func() {
		ui.Box().
			OnClick(func() {
				sig.Update(func(v bool) bool { return !v })
				if onChanged != nil {
					onChanged()
				}
			}).
			Style(s.Grow(1), s.MinWidth(0), s.Cursor(s.CursorPointer)).
			Children(func() {
				ui.Text(label).Style(s.FontSize(12))
			})
		ui.Switch(sig, "").Label(label).OnChange(func() {
			if onChanged != nil {
				onChanged()
			}
		})
	})
}

func renderSettingsGeneralTab(app *AppState, ws *WorkbenchSettings) {
	renderSettingsSectionCard(app.T("settings.sec_appearance"), func() {
		langTags := SupportedLanguageTags()
		themes := terminal.BuiltinThemes()
		if len(themes) == 0 {
			themes = FeaturedThemes()
		}

		ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
			flexField(app.T("settings.ui_lang"), func() {
				ui.Dynamic(func() {
					curLang := NormalizeSupportedLanguage(app.Locale.Get())
					langSig := ui.NewSignal(curLang)
					ui.SelectNamed(langSig, langTags, LanguageNativeDisplayName).OnChange(func() {
						app.SetLanguage(langSig.Peek())
					}).Style(s.Width(s.Fill))
				})
			})
			flexField(app.T("settings.ui_theme"), func() {
				ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					thSig := ui.NewSignal(app.TerminalThemeName.Peek())
					ui.Select(thSig, themes).OnChange(func() {
						app.ApplyBuiltinTheme(thSig.Peek())
					}).Style(s.Grow(1), s.MinWidth(0))
					ChipButton(app.T("themekey.open_btn_short"), app.TP("themekey.menu"), false, func() {
						ws.DialogOpen.Set(false)
						app.OpenCustomThemeAndKeymapModal("themes")
					})
				})
			})
			flexField(app.T("zoom.settings_label"), func() {
				ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					GhostPillButton("−", app.TP("zoom.out"), false, func() {
						app.StepUIZoom(-1)
					})
					ui.Dynamic(func() {
						opts := UIZoomPresetStrings(ws.UIZoomStr.Get())
						ui.SelectNamed(ws.UIZoomStr, opts, func(v string) string {
							return FormatUIZoomMultiplier(ParseUIZoomPct(v))
						}).OnChange(func() {
							saveAndApplyLive(app)
						}).Style(s.Grow(1), s.MinWidth(0))
					})
					GhostPillButton("+", app.TP("zoom.in"), false, func() {
						app.StepUIZoom(1)
					})
					GhostPillButton("1.0×", app.TP("zoom.reset"), false, func() {
						app.ResetUIZoom()
					})
				})
			})
		})

		renderSettingToggleRow(app.CompactHeaderMode, app.T("settings.compact_hdr"), func() {
			_ = app.SaveVault()
		})
		if app.IsPanelModuleEnabled(PanelTunnels) {
			renderSettingToggleRow(ws.ShowStatusBarServices, app.T("settings.statusbar_services"), func() {
				_ = app.SaveVault()
			})
		}
	})

	renderSettingsSectionCard(app.T("settings.sec_workspace"), func() {
		launchLbl := app.T("settings.launch_at_login")
		if app.IsModularSubset() {
			launchLbl = strings.ReplaceAll(launchLbl, "myterm", app.BrandTitle())
		}
		renderSettingToggleRow(ws.LaunchAtLogin, launchLbl, func() {
			next := ws.LaunchAtLogin.Peek()
			if err := app.SetLaunchAtLogin(next); err != nil {
				ws.LaunchAtLogin.Set(!next)
				ws.FeedbackOK.Set(false)
				ws.Feedback.Set(err.Error())
				return
			}
			ws.FeedbackOK.Set(true)
			if next {
				ws.Feedback.Set(app.TP("settings.autostart_enabled_msg"))
			} else {
				ws.Feedback.Set(app.TP("settings.autostart_disabled_msg"))
			}
		})
		if app.HasFeature(FeatTerm) {
			renderSettingToggleRow(ws.StartupLocalShell, app.T("settings.startup_shell"), func() {
				_ = app.SaveVault()
			})
		}
		ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(10), s.Width(s.Fill), s.Wrap(true)).Children(func() {
			ui.Text(func() string { return app.T("upd.channel_setting_label") }).
				Style(s.FontSize(12), s.TextColor(s.Palette.Text))
			renderUpdateChannelSegmentedToggle(app, false)
		})
		if app.HasFeature(FeatFiler) {
			renderSettingToggleRow(app.FilerShowHidden, app.T("settings.show_hidden"), func() {
				_ = app.SaveVault()
			})
		}

		hasHostRefresh := app.HasFeature(FeatOpsMon)
		hasLogDir := app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) || app.HasFeature(FeatSerialPkt)
		if hasHostRefresh || hasLogDir {
			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				if hasHostRefresh {
					ui.Column().Style(s.Gap(4), s.Width(240), s.Shrink(0)).Children(func() {
						ui.Text(app.T("settings.host_refresh_sec")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						ui.Select(ws.HostRefreshStr, []string{"2", "3", "5", "10", "15"}).OnChange(func() {
							_ = app.SaveVault()
						}).Style(s.Width(s.Fill))
					})
				}
				if hasLogDir {
					ui.Column().Style(s.Gap(4), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Text(app.T("settings.default_log_dir")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						RenderFileDropAndBrowseField(app, ws.DefaultLogDir, PickerOpenDir, "", nil, nil, func(_ string) {
							_ = app.SaveVault()
						})
					})
				}
			})
		}
	})

	if app.HasFeature(FeatSerialPkt) || app.HasFeature(FeatTunnels) || app.HasFeature(FeatRemote) {
		renderSettingsSectionCard(app.T("settings.sec_experimental"), func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Text(app.T("settings.exp_toggle")).Style(s.FontSize(12))
					InfoHelpPopover(app, func() string { return app.T("settings.exp_desc") })
				})
				ui.Switch(ws.ExperimentalFeatures, "").Label(app.T("settings.exp_toggle")).OnChange(func() {
					app.ApplyExperimentalGateSideEffects(ws.ExperimentalFeatures.Peek())
					_ = app.SaveVault()
				})
			})
		})
	}

	if app.HasFeature(FeatNetTopo) || app.HasFeature(FeatRemote) || app.HasFeature(FeatOpsMon) {
		renderGeoIPSettingsSection(app, ws)
	}
}

func renderSettingsTerminalTab(app *AppState, ws *WorkbenchSettings) {
	renderSettingsSectionCard(app.T("settings.sec_typography"), func() {
		ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
			flexField(app.T("settings.font_family"), func() {
				ui.Select(ws.FontFamily, []string{
					"JetBrains Mono",
					"Fira Code",
					"Cascadia Mono",
					"Menlo",
					"Consolas",
					"Source Code Pro",
				}).OnChange(func() {
					saveAndApplyLive(app)
				}).Style(s.Width(s.Fill))
			})
			flexField(app.T("settings.font_size"), func() {
				ui.Select(ws.FontSizeStr, []string{"11", "12", "13", "13.5", "14", "15", "16", "18", "20"}).OnChange(func() {
					saveAndApplyLive(app)
				}).Style(s.Width(s.Fill))
			})
			flexField(app.T("settings.line_height"), func() {
				ui.Select(ws.LineHeightStr, []string{"1.05", "1.12", "1.18", "1.25", "1.35"}).OnChange(func() {
					saveAndApplyLive(app)
				}).Style(s.Width(s.Fill))
			})
		})

		ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
			flexField(app.T("settings.cursor_shape"), func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.SelectNamed(ws.CursorShape, []string{"block", "bar", "underline"}, func(v string) string {
						switch v {
						case "bar":
							return app.T("settings.cursor_bar")
						case "underline":
							return app.T("settings.cursor_underline")
						default:
							return app.T("settings.cursor_block")
						}
					}).OnChange(func() {
						saveAndApplyLive(app)
					}).Style(s.Width(s.Fill))
				})
			})
			flexField(app.T("settings.min_contrast"), func() {
				ui.Select(ws.MinContrastStr, []string{"1.0", "3.0", "4.5", "7.0"}).OnChange(func() {
					saveAndApplyLive(app)
				}).Style(s.Width(s.Fill))
			})
		})

		renderSettingToggleRow(ws.CursorBlink, app.T("settings.cursor_blink"), func() {
			saveAndApplyLive(app)
		})
		renderSettingToggleRow(ws.CursorSmoothAnim, app.T("settings.cursor_smooth_anim"), func() {
			saveAndApplyLive(app)
		})
	})

	renderSettingsSectionCard(app.T("settings.sec_interaction"), func() {
		renderSettingToggleRow(ws.LiveTypingSuggestions, app.T("settings.live_typing_hints"), func() {
			if !ws.LiveTypingSuggestions.Peek() {
				for _, t := range app.Tabs.Peek() {
					t.TermSuggestions.Set(nil)
				}
			}
			_ = app.SaveVault()
		})
		renderSettingToggleRow(ws.CopyOnSelect, app.T("settings.copy_on_select"), func() {
			saveAndApplyLive(app)
		})
		renderSettingToggleRow(ws.AutoStartDiskLog, app.T("settings.auto_disk_log"), func() {
			_ = app.SaveVault()
		})

		ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
			flexField(app.T("settings.right_click"), func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.SelectNamed(ws.RightClickAction, []string{"menu", "copy_or_paste", "paste", "copy"}, func(v string) string {
						switch v {
						case "copy_or_paste":
							return app.T("settings.rc_copy_or_paste")
						case "paste":
							return app.T("settings.rc_paste")
						case "copy":
							return app.T("settings.rc_copy")
						default:
							return app.T("settings.rc_menu")
						}
					}).OnChange(func() {
						saveAndApplyLive(app)
					}).Style(s.Width(s.Fill))
				})
			})
			flexField(app.T("settings.conn_timeout"), func() {
				ui.Select(ws.ConnTimeoutStr, []string{"5", "10", "15", "30", "60"}).OnChange(func() {
					_ = app.SaveVault()
				}).Style(s.Width(s.Fill))
			})
			flexField(app.T("settings.max_frames"), func() {
				ui.Select(ws.MaxFramesStr, []string{"2000", "10000", "25000", "50000"}).OnChange(func() {
					_ = app.SaveVault()
				}).Style(s.Width(s.Fill))
			})
		})
	})

	renderSettingsSectionCard(app.T("settings.sec_zmodem_hl"), func() {
		renderSettingToggleRow(ws.AutoZModem, app.T("settings.auto_zmodem"), func() {
			_ = app.SaveVault()
		})
		renderSettingToggleRow(ws.KeywordHighlight, app.T("settings.keyword_hl"), func() {
			app.SyncAllTabHighlighters()
			_ = app.SaveVault()
		})
		renderSettingToggleRow(ws.AutoReconnect, app.T("settings.auto_reconnect"), func() {
			_ = app.SaveVault()
		})
		ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
			flexField(app.T("settings.zmodem_dl_dir"), func() {
				RenderFileDropAndBrowseField(app, ws.ZModemDownloadDir, PickerOpenDir, app.ResolvedZModemDownloadDir(), nil, nil, func(_ string) {
					_ = app.SaveVault()
				})
			})
			flexField(app.T("settings.hl_custom_words"), func() {
				ui.TextInput(ws.HighlightCustomWords).
					Placeholder("OOM, DEPLOY_OK, K8S_ERR").
					OnChange(func() {
						app.SyncAllTabHighlighters()
						_ = app.SaveVault()
					}).
					Style(s.Width(s.Fill))
			})
			ui.Column().Style(s.Gap(4), s.Width(145), s.Shrink(0)).Children(func() {
				ui.Text(app.T("settings.anti_idle_sec")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.Select(ws.AntiIdleSecStr, []string{"0", "30", "60", "120"}).OnChange(func() {
					_ = app.SaveVault()
				}).Style(s.Width(s.Fill))
			})
		})
		renderSettingToggleRow(ws.LogLineTimestamps, app.T("term.log_line_timestamps"), func() {
			_ = app.SaveVault()
		})
		ui.Row().Style(s.Gap(10), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			flexField(app.T("term.log_rotate_mb"), func() {
				ui.Select(ws.LogRotateMaxMBStr, []string{"0", "5", "20", "50", "100"}).OnChange(func() {
					_ = app.SaveVault()
				}).Style(s.Width(s.Fill))
			})
		})
		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("settings.ext_editor")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			ui.TextInput(ws.ExternalEditorCmd).
				Placeholder("code -w / zed / subl (empty = OS default)").
				OnChange(func() { _ = app.SaveVault() }).
				Style(s.Font("monospace"), s.Width(s.Fill))
			ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
				for _, ed := range []struct{ lbl, cmd string }{
					{"VS Code", "code -w"},
					{"Zed", "zed --wait"},
					{"Sublime Text", "subl -w"},
					{"Cursor", "cursor -w"},
				} {
					eItem := ed
					GhostPillButton(eItem.lbl, eItem.cmd, false, func() {
						ws.ExternalEditorCmd.Set(eItem.cmd)
						_ = app.SaveVault()
					})
				}
			})
		})
	})
}

func renderSettingsSecurityTab(app *AppState, ws *WorkbenchSettings) {
	// Card 1: AES-256-GCM Vault Status, Fingerprint, KDF Hardening & Master Password Rotation
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		isEnc := app.VaultEncrypted.Get()

		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(10, 12),
			s.Radius(4),
			s.Background(s.Palette.Background),
			s.BorderWidth(1.5),
			s.Dynamic(func() s.Attr {
				if app.VaultEncrypted.Get() || ws.VaultMeta.Get().Encrypted {
					return s.BorderColor(s.Palette.Success)
				}
				return s.BorderColor(s.Palette.Warning)
			}),
			s.Gap(8),
		).Children(func() {
			_ = isEnc
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				meta := ws.VaultMeta.Get()
				encNow := app.VaultEncrypted.Get() || meta.Encrypted
				statusColor := s.Palette.Warning
				headline := app.T("settings.vault_plain_title")
				if encNow {
					statusColor = s.Palette.Success
					headline = app.T("settings.vault_enc_title")
				}
				ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center)).Children(func() {
							ui.Icon(IconShield).Style(s.Width(15), s.Height(15), s.TextColor(statusColor))
							ui.Text(headline).Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(statusColor))
						})
						GhostPillButton(app.T("settings.btn_lock_now"), "Cmd+Shift+L", false, func() {
							ws.DialogOpen.Set(false)
							app.LockWorkspaceNow()
						})
					})
					if meta.Exists {
						infoLine := fmt.Sprintf("File: %s · %s · Envelope v%d · SHA-256: %s",
							app.VaultPath, formatByteCount(uint64(max(int64(0), meta.SizeBytes))), meta.Version, meta.SHA256Short)
						if meta.Encrypted {
							infoLine += fmt.Sprintf(" · PBKDF2 %dk iters", meta.KDFIters/1000)
						}
						ui.Text(infoLine).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
				})
			})

			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				flexField(app.T("settings.kdf_profile"), func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.SelectNamed(ws.KDFProfile, []string{"standard", "paranoid"}, func(v string) string {
							if v == "paranoid" {
								return app.T("settings.kdf_paranoid")
							}
							return app.T("settings.kdf_standard")
						}).OnChange(func() {
							_ = app.SaveVault()
							app.RefreshVaultMetadata()
						}).Style(s.Width(s.Fill))
					})
				})
				if app.MasterPassword != "" {
					flexField(app.T("settings.cur_master_pw"), func() {
						PasswordInputWithEye(app, ws.CurrentMasterPw, PasswordInputOptions{
							Placeholder: "••••••••",
							OuterStyle:  []s.Attr{s.Width(s.Fill)},
						})
					})
				}
				flexField(app.T("settings.new_master_pw"), func() {
					PasswordInputWithEye(app, ws.NewMasterPw, PasswordInputOptions{
						Placeholder: "Min 4 chars (14+ recommended)",
						OuterStyle:  []s.Attr{s.Width(s.Fill)},
					})
				})
			})

			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(10), s.Width(s.Fill)).Children(func() {
				ui.Dynamic(func() {
					st := dataprotect.EvaluatePasswordStrength(ws.NewMasterPw.Get())
					stCol := s.Palette.TextMuted
					switch st.Score {
					case 1:
						stCol = s.Palette.Danger
					case 2:
						stCol = s.Palette.Warning
					case 3, 4:
						stCol = s.Palette.Success
					}
					ui.Text(fmt.Sprintf("%s: %s (%d/4)", app.T("settings.pw_strength"), strings.ToUpper(st.Label), st.Score)).
						Style(s.Font("monospace"), s.FontSize(11), s.TextColor(stCol))
				})

				ui.Row().Style(s.Gap(8)).Children(func() {
					if app.MasterPassword != "" {
						DangerButton(app.T("settings.btn_remove_pw"), func() {
							if err := app.RemoveMasterPasswordEncryption(ws.CurrentMasterPw.Peek()); err != nil {
								ws.FeedbackOK.Set(false)
								ws.Feedback.Set(err.Error())
								return
							}
							ws.CurrentMasterPw.Set("")
							ws.NewMasterPw.Set("")
							ws.FeedbackOK.Set(true)
							ws.Feedback.Set("Master password removed; vault stored unencrypted.")
						})
					}
					ui.PrimaryButton(app.T("settings.btn_apply_pw")).OnClick(func() {
						if err := app.SetOrRotateMasterPassword(ws.CurrentMasterPw.Peek(), ws.NewMasterPw.Peek()); err != nil {
							ws.FeedbackOK.Set(false)
							ws.Feedback.Set(err.Error())
							return
						}
						ws.CurrentMasterPw.Set("")
						ws.NewMasterPw.Set("")
						ws.FeedbackOK.Set(true)
						ws.Feedback.Set("AES-256-GCM Master Key applied & vault re-encrypted on disk!")
					})
				})
			})
		})
	})

	renderSettingsSectionCard(app.T("settings.sec_keychain"), func() {
		renderSettingToggleRow(ws.RememberMasterKeychain, app.T("sec.remember_keychain"), func() {
			if err := app.SyncMasterPasswordWithOSKeychain(); err != nil {
				ws.FeedbackOK.Set(false)
				ws.Feedback.Set(err.Error())
			}
			_ = app.SaveVault()
		})
	})

	// Card 2: Screen-Share Credential Masking & DLP Log/Export Redaction
	renderSettingsSectionCard(app.T("settings.sec_privacy"), func() {
		renderSettingToggleRow(ws.MaskCredentialsInUI, app.T("settings.mask_uris"), func() {
			_ = app.SaveVault()
		})
		renderSettingToggleRow(ws.RedactSecretsInLogs, app.T("settings.redact_logs"), func() {
			saveAndApplyLive(app)
		})
		renderSettingToggleRow(ws.RecordHistory, app.T("settings.record_history"), func() {
			_ = app.SaveVault()
		})
	})

	// Card 3: Paste Safety Firewall, OSC 52 Clipboard Firewall, Idle Auto-Lock & Clipboard Hygiene
	renderSettingsSectionCard(app.T("settings.sec_firewall"), func() {
		if app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) || app.HasFeature(FeatSerialPkt) {
			renderSettingToggleRow(ws.ConfirmMultilinePaste, app.T("settings.confirm_multiline"), func() {
				_ = app.SaveVault()
			})
			renderSettingToggleRow(ws.GuardDangerousPaste, app.T("settings.guard_dangerous"), func() {
				_ = app.SaveVault()
			})
			renderSettingToggleRow(ws.AllowOSC52Write, app.T("settings.allow_osc52"), func() {
				_ = app.SaveVault()
			})
		}

		ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
			flexField(app.T("settings.autolock_min"), func() {
				ui.Select(ws.AutoLockMinStr, []string{"0", "5", "15", "30", "60"}).OnChange(func() {
					_ = app.SaveVault()
				}).Style(s.Width(s.Fill))
			})
			flexField(app.T("settings.clip_clear_sec"), func() {
				ui.Select(ws.ClipboardClearStr, []string{"0", "15", "30", "60"}).OnChange(func() {
					_ = app.SaveVault()
				}).Style(s.Width(s.Fill))
			})
			DangerButton(app.T("settings.btn_wipe_clip"), func() {
				app.WipeSystemClipboard()
				ws.FeedbackOK.Set(true)
				ws.Feedback.Set("System clipboard cleared.")
			})
		})

		if app.HasFeature(FeatRemote) {
			ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
				flexField(app.T("settings.hostkey_policy"), func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.SelectNamed(ws.HostKeyPolicy, []string{"tofu", "strict", "accept-any"}, func(v string) string {
							switch v {
							case "strict":
								return app.T("settings.hk_strict")
							case "accept-any":
								return app.T("settings.hk_accept_any")
							default:
								return app.T("settings.hk_tofu")
							}
						}).OnChange(func() {
							app.SyncKnownHostsPathWithVault()
							_ = app.SaveVault()
						}).Style(s.Width(s.Fill))
					})
				})
				ui.Button(app.T("menu.known_hosts")).OnClick(func() {
					ws.DialogOpen.Set(false)
					app.OpenKnownHostsManager()
				})
			})
		}
	})
}

func renderSettingsDataAndBackupTab(app *AppState, ws *WorkbenchSettings) {
	// Card 1: Live Workspace Data Asset Inventory
	renderSettingsSectionCard(app.T("settings.sec_inventory"), func() {
		ui.Dynamic(func() {
			bmCount := len(app.Bookmarks.Get())
			qcCount := len(app.QuickCommands.Get())
			rlCount := len(app.SavedRelays.Get())
			histCount := len(app.CommandHistory.Get()) + len(app.PacketHistory.Get())
			frameCount := 0
			if tab := app.ActiveTab(); tab != nil && tab.Kind == TabKindSession {
				frameCount = len(tab.Frames.Get())
			}

			ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				renderInventoryMetricBox(app.T("settings.inv_bookmarks"), strconv.Itoa(bmCount))
				renderInventoryMetricBox(app.T("settings.inv_macros"), strconv.Itoa(qcCount))
				renderInventoryMetricBox(app.T("settings.inv_relays"), strconv.Itoa(rlCount))
				renderInventoryMetricBox(app.T("settings.inv_history"), strconv.Itoa(histCount))
				renderInventoryMetricBox(app.T("settings.inv_frames"), strconv.Itoa(frameCount))
			})
		})
	})

	// Card 2: Portable Encrypted Backup & Team-Share Sanitized Export/Import
	renderSettingsSectionCard(app.T("settings.sec_backup"), func() {
		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("settings.backup_path")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			RenderFileDropAndBrowseField(app, ws.BackupFilePath, PickerOpenFile, "", []string{".mytermvault"}, nil, nil)
		})
		ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("settings.backup_pass")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			PasswordInputWithEye(app, ws.BackupPassInput, PasswordInputOptions{
				Placeholder: "AES-256-GCM passphrase (optional)",
				OuterStyle:  []s.Attr{s.Width(s.Fill)},
			})
		})

		ui.Row().Style(s.Gap(16), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			ui.Checkbox(ws.BackupStripSec, app.T("settings.strip_secrets"))
			ui.Checkbox(ws.BackupMergeMode, app.T("settings.merge_import"))
		})

		ui.Row().Style(s.Gap(8), s.Justify(s.End), s.Width(s.Fill)).Children(func() {
			ui.Button(app.T("settings.btn_import_bundle")).OnClick(func() {
				cnt, sanitized, err := app.ImportVaultBackupFromFile(
					ws.BackupFilePath.Peek(),
					ws.BackupPassInput.Peek(),
					ws.BackupMergeMode.Peek(),
				)
				if err != nil {
					ws.FeedbackOK.Set(false)
					ws.Feedback.Set("Import failed: " + err.Error())
					return
				}
				ws.FeedbackOK.Set(true)
				tag := ""
				if sanitized {
					tag = " (team-sanitized bundle)"
				}
				ws.Feedback.Set(fmt.Sprintf("Imported %d items successfully%s!", cnt, tag))
			})

			ui.PrimaryButton(app.T("settings.btn_export_bundle")).OnClick(func() {
				out, err := app.ExportVaultBackupToFile(
					ws.BackupFilePath.Peek(),
					ws.BackupPassInput.Peek(),
					ws.BackupStripSec.Peek(),
				)
				if err != nil {
					ws.FeedbackOK.Set(false)
					ws.Feedback.Set("Export failed: " + err.Error())
					return
				}
				ws.FeedbackOK.Set(true)
				ws.Feedback.Set("Backup bundle written to " + out)
			})
		})
	})

	// Card 3: Active Session Packet & Terminal Data Export (CSV / JSONL / HexDump / Raw .bin / VT Snapshot)
	if app.HasFeature(FeatTerm) || app.HasFeature(FeatRemote) || app.HasFeature(FeatSerialPkt) {
		renderSettingsSectionCard(app.T("settings.sec_session_export"), func() {
		ui.Row().Style(s.Gap(6), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			for _, spec := range []struct {
				fmtKey ExportFormat
				lblKey string
			}{
				{ExportCSV, "export.csv"},
				{ExportJSONL, "export.jsonl"},
				{ExportHexDump, "export.hexdump"},
				{ExportRawBin, "export.bin"},
				{ExportVTText, "export.vt"},
			} {
				sp := spec
				ui.Button(app.T(sp.lblKey)).OnClick(func() {
					out, _, err := app.ExportTabDataToFile(app.ActiveTab(), sp.fmtKey, "")
					if err != nil {
						ws.FeedbackOK.Set(false)
						ws.Feedback.Set(err.Error())
						return
					}
					ws.FeedbackOK.Set(true)
					ws.Feedback.Set("Exported -> " + out)
				})
			}
		})
		})
	}

	// Card 4: Data Sanitization & 2-Step Cryptographic Shred
	renderSettingsSectionCard(app.T("settings.sec_danger"), func() {
		ui.Row().Style(s.Gap(8), s.Wrap(true), s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Gap(8)).Children(func() {
				ui.Button(app.T("settings.btn_clear_history")).OnClick(func() {
					app.CommandHistory.Set([]string{})
					app.PacketHistory.Set([]string{})
					_ = app.SaveVault()
					ws.FeedbackOK.Set(true)
					ws.Feedback.Set("Cleared all command & packet autocomplete history.")
				})
				ui.Button(app.T("settings.btn_clear_captures")).OnClick(func() {
					if tab := app.ActiveTab(); tab != nil && tab.Kind == TabKindSession {
						tab.Frames.Set([]FrameRow{})
						tab.SelectedSeq.Set(0)
						tab.OutlineItems.Set([]OutlineItem{})
						if tab.Term != nil {
							tab.Term.ClearScrollback()
						}
					}
					ws.FeedbackOK.Set(true)
					ws.Feedback.Set("Cleared active session packet buffer & terminal scrollback.")
				})
			})

			ui.Dynamic(func() {
				if !ws.ShredArmed.Get() {
					ui.Button(app.T("settings.btn_shred_vault")).OnClick(func() {
						ws.ShredArmed.Set(true)
					})
					return
				}
				ui.PrimaryButton(app.T("settings.btn_shred_confirm")).OnClick(func() {
					ws.ShredArmed.Set(false)
					if err := app.EmergencyShredAndResetVault(); err != nil {
						ws.FeedbackOK.Set(false)
						ws.Feedback.Set("Shred error: " + err.Error())
						return
					}
					ws.FeedbackOK.Set(true)
					ws.Feedback.Set("Vault cryptographically shredded (CSPRNG + Zero overwrite) & reset.")
				})
			})
		})
	})
}

func renderInventoryMetricBox(label, countText string) {
	ui.Column().Style(
		s.Grow(1),
		s.Basis(0),
		s.Padding(7, 8),
		s.Radius(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Align(s.Center),
		s.Gap(2),
	).Children(func() {
		ui.Text(countText).Style(s.Font("monospace"), s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))
		ui.Text(label).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
	})
}

func renderSettingsShortcutsTab(app *AppState) {
	ui.Row().Style(
		s.Width(s.Fill),
		s.Justify(s.SpaceBetween),
		s.Align(s.Center),
		s.Padding(8, 12),
		s.Radius(5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(app.T("themekey.customize_keys_hint")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
		ui.PrimaryButton(app.T("themekey.customize_keys_btn")).OnClick(func() {
			if app.Settings != nil {
				app.Settings.DialogOpen.Set(false)
			}
			app.OpenCustomThemeAndKeymapModal("keybindings")
		})
	})

	renderShortcutRow := func(keys, actionDesc string) {
		ui.Row().Style(
			s.Width(s.Fill),
			s.Justify(s.SpaceBetween),
			s.Align(s.Center),
			s.Padding(4, 8),
			s.Radius(3),
			s.Background(s.Palette.Surface),
		).Children(func() {
			ui.Text(actionDesc).Style(s.FontSize(11.5))
			ui.Text(keys).Style(
				s.Font("monospace"),
				s.FontSize(11),
				s.FontWeight(s.Semibold),
				s.TextColor(s.Palette.Accent),
			)
		})
	}

	renderSettingsSectionCard(app.T("shortcuts.sec_session"), func() {
		renderShortcutRow("Enter (Disconnected) / Alt+R", app.T("menu.reconnect"))
		renderShortcutRow("Ctrl+Shift+D", app.T("menu.clone_target"))
		renderShortcutRow("Ctrl+Shift+E / Alt+Shift+D", app.T("menu.split_right_target"))
		renderShortcutRow("Ctrl+Shift+O / Alt+Shift+S", app.T("menu.split_down_target"))
		renderShortcutRow("Alt+Shift+N", app.T("menu.new_win_target"))
		renderShortcutRow("Alt+Shift+W", app.T("menu.close_split"))
		renderShortcutRow("Ctrl+Shift+N", app.T("menu.new_conn"))
		renderShortcutRow("Ctrl+Shift+T", app.T("menu.new_shell"))
		renderShortcutRow("Ctrl+Shift+W", app.T("menu.close_tab"))
	})

	renderSettingsSectionCard(app.T("shortcuts.sec_nav"), func() {
		renderShortcutRow("Alt+Enter / Ctrl+Space", app.T("history.click_complete"))
		renderShortcutRow("Ctrl+Shift+H", app.T("menu.live_typing_hints"))
		renderShortcutRow("Ctrl+1 .. Ctrl+4", app.T("shortcuts.complete_nth"))
		renderShortcutRow("Ctrl+Tab / Ctrl+Shift+Tab", app.T("shortcuts.cycle_tab"))
		renderShortcutRow("Alt+1 .. Alt+9", app.T("shortcuts.jump_tab"))
		renderShortcutRow("Alt+`", app.T("shortcuts.focus_pane"))
		renderShortcutRow("Ctrl+Shift+F", app.T("menu.find"))
		renderShortcutRow("Ctrl+Shift+M", app.T("menu.local_composer"))
	})

	renderSettingsSectionCard(app.T("shortcuts.sec_workbench"), func() {
		renderShortcutRow("Ctrl+Shift+C / Ctrl+Shift+V", app.T("term.ctx_copy")+" / "+app.T("term.ctx_paste"))
		renderShortcutRow("Ctrl+= / Ctrl+- / Ctrl+0 / Ctrl+Wheel", app.T("zoom.menu"))
		renderShortcutRow("Ctrl+Shift+P / Cmd+K", app.T("menu.cmd_palette"))
		renderShortcutRow("Ctrl+, / Cmd+,", app.T("menu.settings"))
		renderShortcutRow("Ctrl+Shift+I", app.T("menu.host_info"))
		renderShortcutRow("Ctrl+Shift+R", app.T("menu.tunnel_chain"))
		renderShortcutRow("Ctrl+Shift+B / Ctrl+Shift+J", app.T("menu.left_dock")+" / "+app.T("menu.bottom_dock"))
		renderShortcutRow("F11", app.T("menu.focus_mode"))
		renderShortcutRow("Alt+L / Ctrl+Shift+L", app.T("menu.lock_screen"))
	})
}
