// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file snippets_builtins.go
 * @brief Quick-command bilingual metadata formatter, cross-language search indexer, target-OS folder classifier,
 *        and Official Repository Subscription constants. Built-in shell/PowerShell command payloads are intentionally
 *        NOT compiled into the binary (eliminating heuristic AV false positives) and are instead fetched on demand
 *        via URL subscription (`OfficialQuickCommandsSubscriptionURL`).
 * @ingroup workbench
 */
package workbench

import (
	"runtime"
	"strings"
	"sync"

	"myterm/pkg/opsprobe"
	"myterm/pkg/vault"
)

const (
	// OfficialQuickCommandsSubscriptionName is the display title for the repository-hosted quick-command feed.
	OfficialQuickCommandsSubscriptionName = "myterm Official Quick Commands"
	// OfficialQuickCommandsSubscriptionURL points to the repository-hosted quick-command JSON bundle.
	OfficialQuickCommandsSubscriptionURL = "https://raw.githubusercontent.com/scriptk1d/myterm/main/snippets/quick-commands.json"
)

// BuiltInSnippetEntry defines bilingual quick-command metadata for catalog interchange.
type BuiltInSnippetEntry struct {
	ID         string
	FolderZH   string
	FolderEN   string
	LabelZH    string
	LabelEN    string
	Trigger    string
	DescZH     string
	DescEN     string
	Payload    string
	LineEnding string // "lf", "crlf", "cr", "none"
	AutoSend   bool
}

const (
	catSysZH, catSysEN           = "01 · 系统与性能排障", "01 · System & Performance"
	catNetZH, catNetEN           = "02 · 网络、端口与连通性", "02 · Network & Connectivity"
	catSecZH, catSecEN           = "03 · 防火墙、安全与审计", "03 · Security, Firewall & Audit"
	catLogZH, catLogEN           = "04 · 日志、服务与证书", "04 · Logs, Systemd & TLS"
	catProcZH, catProcEN         = "05 · 进程、内核与调优", "05 · Process, Sysctl & Tuning"
	catFileZH, catFileEN         = "06 · 文件检索与归档传输", "06 · Files, Disk & Archiving"
	catContZH, catContEN         = "07 · 容器、Docker 与 Podman", "07 · Containers (Docker & Podman)"
	catK8sZH, catK8sEN           = "08 · Kubernetes 集群排障", "08 · Kubernetes Operations"
	catWebZH, catWebEN           = "09 · Web 网关与反向代理", "09 · Web Servers & Reverse Proxy"
	catDevZH, catDevEN           = "10 · Git、终端复用与开发", "10 · Git, Multiplexer & Dev"
	catWinZH, catWinEN           = "11 · Windows PowerShell 运维", "11 · Windows PowerShell Admin"
	catEmbZH, catEmbEN           = "12 · 串口、U-Boot 与嵌入式", "12 · Serial, U-Boot & Embedded"
	catWinAuditZH, catWinAuditEN = "13 · Windows 安全与提权巡检", "13 · Windows Security & Baseline Audit"
	catLinAuditZH, catLinAuditEN = "14 · Linux 安全与提权巡检", "14 · Linux Security & Baseline Audit"
)

// BuiltInSnippetEntries returns an empty slice by default because quick-command packs are externalized
// to repository URL subscriptions (`snippets/quick-commands.json`) rather than embedded in the binary.
func BuiltInSnippetEntries() []BuiltInSnippetEntry {
	return nil
}

var (
	builtInIndexOnce     sync.Once
	builtInByIDMap       map[string]BuiltInSnippetEntry
	builtInFolderZH2EN   map[string]string
	builtInFolderEN2ZH   map[string]string
	legacyBuiltInFolders map[string]string
)

func ensureBuiltInSnippetIndex() {
	builtInIndexOnce.Do(func() {
		builtInByIDMap = make(map[string]BuiltInSnippetEntry)
		pairs := [][2]string{
			{catSysZH, catSysEN},
			{catNetZH, catNetEN},
			{catSecZH, catSecEN},
			{catLogZH, catLogEN},
			{catProcZH, catProcEN},
			{catFileZH, catFileEN},
			{catContZH, catContEN},
			{catK8sZH, catK8sEN},
			{catWebZH, catWebEN},
			{catDevZH, catDevEN},
			{catWinZH, catWinEN},
			{catEmbZH, catEmbEN},
			{catWinAuditZH, catWinAuditEN},
			{catLinAuditZH, catLinAuditEN},
		}
		builtInFolderZH2EN = make(map[string]string, len(pairs))
		builtInFolderEN2ZH = make(map[string]string, len(pairs))
		for _, p := range pairs {
			builtInFolderZH2EN[p[0]] = p[1]
			builtInFolderEN2ZH[p[1]] = p[0]
		}
		legacyBuiltInFolders = map[string]string{
			"系统与网络诊断":                          catSysZH,
			"系统与性能排障":                          catSysZH,
			"网络、端口与连通性":                        catNetZH,
			"日志、服务与证书":                         catLogZH,
			"文件检索与归档传输":                        catFileZH,
			"容器与虚拟化":                           catContZH,
			"容器与 K8s 运维":                       catContZH,
			"Windows PowerShell 运维":            catWinZH,
			"Git 与开发调试":                        catDevZH,
			"串口与嵌入式调试":                         catEmbZH,
			"串口、嵌入式与工业总线":                      catEmbZH,
			"13 · 多云与边缘运维":                     catContZH,
			"14 · 企业与开发者云":                     catDevZH,
			"14 · 企业与开发者云 (Azure · 阿里云 · 腾讯云)": catDevZH,
		}
	})
}

// IsBuiltInSnippetFolder reports whether folderPath belongs to one of the standard official categories.
func IsBuiltInSnippetFolder(folderPath string) bool {
	ensureBuiltInSnippetIndex()
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return false
	}
	root := norm
	if slash := strings.IndexByte(norm, '/'); slash >= 0 {
		root = norm[:slash]
	}
	if _, ok := builtInFolderZH2EN[root]; ok {
		return true
	}
	if _, ok := builtInFolderEN2ZH[root]; ok {
		return true
	}
	if _, ok := legacyBuiltInFolders[root]; ok {
		return true
	}
	if strings.HasPrefix(root, "13 · ") || strings.HasPrefix(root, "14 · ") {
		return true
	}
	return false
}

// DefaultCollapsedBuiltInSnippetFolders returns the initial collapsed-folder map keeping custom user folders
// and Category 01 open at first glance while keeping secondary official categories neatly folded until clicked or searched.
func DefaultCollapsedBuiltInSnippetFolders() map[string]bool {
	return map[string]bool{
		catNetZH:      true,
		catSecZH:      true,
		catLogZH:      true,
		catProcZH:     true,
		catFileZH:     true,
		catContZH:     true,
		catK8sZH:      true,
		catWebZH:      true,
		catDevZH:      true,
		catWinZH:      true,
		catEmbZH:      true,
		catWinAuditZH: true,
		catLinAuditZH: true,
	}
}

// LookupBuiltInSnippet checks whether an in-memory built-in entry exists (empty when externalized to subscriptions).
func LookupBuiltInSnippet(id string) (BuiltInSnippetEntry, bool) {
	ensureBuiltInSnippetIndex()
	e, ok := builtInByIDMap[id]
	return e, ok
}

// BuiltInQuickCommandCatalog returns an empty slice by default so fresh installations contain zero embedded shell scripts.
func BuiltInQuickCommandCatalog() []vault.QuickCommand {
	return []vault.QuickCommand{}
}

func stripCategoryNumberPrefix(s string) string {
	if idx := strings.Index(s, " · "); idx >= 0 && idx <= 4 {
		return s[idx+len(" · "):]
	}
	return s
}

// SnippetDisplayFolder formats a snippet folder path in Bilingual ("ZH + EN"), English, or Chinese mode
// while leaving user-created custom folder names untouched.
func SnippetDisplayFolder(folderPath, locale string, bilingual bool) string {
	ensureBuiltInSnippetIndex()
	norm := NormalizeFolderPath(folderPath)
	if norm == "" {
		return ""
	}
	parts := strings.Split(norm, "/")
	for i, seg := range parts {
		if migrated, isLegacy := legacyBuiltInFolders[seg]; isLegacy {
			seg = migrated
		}
		if en, ok := builtInFolderZH2EN[seg]; ok {
			if bilingual {
				parts[i] = seg + " · " + stripCategoryNumberPrefix(en)
			} else if strings.HasPrefix(strings.ToLower(locale), "en") {
				parts[i] = en
			} else {
				parts[i] = seg
			}
		} else if zh, ok := builtInFolderEN2ZH[seg]; ok {
			if bilingual {
				parts[i] = zh + " · " + stripCategoryNumberPrefix(seg)
			} else if strings.HasPrefix(strings.ToLower(locale), "en") {
				parts[i] = seg
			} else {
				parts[i] = zh
			}
		}
	}
	return strings.Join(parts, "/")
}

// SnippetDisplayLabel formats a snippet's display title in Bilingual ("ZH + EN"), English, or Chinese mode,
// using `qc.LabelEN` from subscribed bundles while preserving any custom single-field user rename.
func SnippetDisplayLabel(qc vault.QuickCommand, locale string, bilingual bool) string {
	lbl := strings.TrimSpace(qc.Label)
	lblEN := strings.TrimSpace(qc.LabelEN)
	if lblEN != "" && lbl != "" && lbl != lblEN {
		if bilingual {
			return lbl + " · " + lblEN
		}
		if strings.HasPrefix(strings.ToLower(locale), "en") {
			return lblEN
		}
		return lbl
	}
	if lbl == "" && lblEN != "" {
		return lblEN
	}
	return qc.Label
}

// SnippetDisplayDescription formats a snippet's description in Bilingual, English, or Chinese mode,
// using `qc.DescriptionEN` from subscribed bundles while preserving custom user edits.
func SnippetDisplayDescription(qc vault.QuickCommand, locale string, bilingual bool) string {
	desc := strings.TrimSpace(qc.Description)
	descEN := strings.TrimSpace(qc.DescriptionEN)
	if descEN != "" && desc != "" && desc != descEN {
		if bilingual {
			return desc + " | " + descEN
		}
		if strings.HasPrefix(strings.ToLower(locale), "en") {
			return descEN
		}
		return desc
	}
	if desc == "" && descEN != "" {
		return descEN
	}
	return qc.Description
}

// SnippetMatchesBilingualQuery performs cross-language matching across Chinese and English labels,
// descriptions, folder names, `/trigger` aliases, and command payloads regardless of current UI language.
func SnippetMatchesBilingualQuery(qc vault.QuickCommand, rawQuery string) bool {
	q := strings.ToLower(strings.TrimSpace(rawQuery))
	if q == "" {
		return true
	}
	qTrig := strings.TrimPrefix(q, "/")
	if strings.Contains(strings.ToLower(qc.Label), q) ||
		strings.Contains(strings.ToLower(qc.LabelEN), q) ||
		strings.Contains(strings.ToLower(qc.Payload), q) ||
		strings.Contains(strings.ToLower(qc.Description), q) ||
		strings.Contains(strings.ToLower(qc.DescriptionEN), q) ||
		strings.Contains(strings.ToLower(qc.Folder), q) ||
		strings.Contains(strings.ToLower(qc.FolderEN), q) ||
		(qc.Trigger != "" && strings.Contains(strings.ToLower(qc.Trigger), qTrig)) {
		return true
	}
	ensureBuiltInSnippetIndex()
	normF := NormalizeFolderPath(qc.Folder)
	if migrated, isLeg := legacyBuiltInFolders[normF]; isLeg {
		normF = migrated
	}
	if enF, ok := builtInFolderZH2EN[normF]; ok && strings.Contains(strings.ToLower(enF), q) {
		return true
	}
	if zhF, ok := builtInFolderEN2ZH[normF]; ok && strings.Contains(strings.ToLower(zhF), q) {
		return true
	}
	return false
}

// IsSnippetBilingualEnabled reports reactively whether side-by-side Chinese+English snippet display is enabled.
func (a *AppState) IsSnippetBilingualEnabled() bool {
	if a == nil || a.Settings == nil || a.Settings.SnippetBilingual == nil {
		return true
	}
	return a.Settings.SnippetBilingual.Get()
}

// IsSnippetBilingualEnabledPeek is the non-tracking variant of IsSnippetBilingualEnabled.
func (a *AppState) IsSnippetBilingualEnabledPeek() bool {
	if a == nil || a.Settings == nil || a.Settings.SnippetBilingual == nil {
		return true
	}
	return a.Settings.SnippetBilingual.Peek()
}

// ToggleSnippetBilingualMode switches between side-by-side Chinese+English display (`ZH/EN`) and single-language mode.
func (a *AppState) ToggleSnippetBilingualMode() {
	if a == nil || a.Settings == nil || a.Settings.SnippetBilingual == nil {
		return
	}
	a.Settings.SnippetBilingual.Update(func(v bool) bool { return !v })
	_ = a.SaveVault()
}

// FormatSnippetFolderDisplay formats a folder path reactively according to active UI locale and bilingual mode.
func (a *AppState) FormatSnippetFolderDisplay(folderPath string) string {
	if a == nil {
		return SnippetDisplayFolder(folderPath, "zh-CN", true)
	}
	return SnippetDisplayFolder(folderPath, a.Locale.Get(), a.IsSnippetBilingualEnabled())
}

// FormatSnippetFolderDisplayPeek is the non-tracking variant of FormatSnippetFolderDisplay.
func (a *AppState) FormatSnippetFolderDisplayPeek(folderPath string) string {
	if a == nil {
		return SnippetDisplayFolder(folderPath, "zh-CN", true)
	}
	return SnippetDisplayFolder(folderPath, a.Locale.Peek(), a.IsSnippetBilingualEnabledPeek())
}

// FormatSnippetLabelDisplay formats a snippet label reactively according to active UI locale and bilingual mode.
func (a *AppState) FormatSnippetLabelDisplay(qc vault.QuickCommand) string {
	if a == nil {
		return SnippetDisplayLabel(qc, "zh-CN", true)
	}
	return SnippetDisplayLabel(qc, a.Locale.Get(), a.IsSnippetBilingualEnabled())
}

// FormatSnippetLabelDisplayPeek is the non-tracking variant of FormatSnippetLabelDisplay.
func (a *AppState) FormatSnippetLabelDisplayPeek(qc vault.QuickCommand) string {
	if a == nil {
		return SnippetDisplayLabel(qc, "zh-CN", true)
	}
	return SnippetDisplayLabel(qc, a.Locale.Peek(), a.IsSnippetBilingualEnabledPeek())
}

// FormatSnippetDescDisplay formats a snippet description reactively according to active UI locale and bilingual mode.
func (a *AppState) FormatSnippetDescDisplay(qc vault.QuickCommand) string {
	if a == nil {
		return SnippetDisplayDescription(qc, "zh-CN", true)
	}
	return SnippetDisplayDescription(qc, a.Locale.Get(), a.IsSnippetBilingualEnabled())
}

// FormatSnippetDescDisplayPeek is the non-tracking variant of FormatSnippetDescDisplay.
func (a *AppState) FormatSnippetDescDisplayPeek(qc vault.QuickCommand) string {
	if a == nil {
		return SnippetDisplayDescription(qc, "zh-CN", true)
	}
	return SnippetDisplayDescription(qc, a.Locale.Peek(), a.IsSnippetBilingualEnabledPeek())
}

// MergeBuiltInQuickCommands normalizes legacy folder names on persisted Vault snippets without injecting
// any built-in shell commands (all official command packs are now fetched via repository subscription).
func MergeBuiltInQuickCommands(existing []vault.QuickCommand) []vault.QuickCommand {
	ensureBuiltInSnippetIndex()
	if len(existing) == 0 {
		return []vault.QuickCommand{}
	}
	out := make([]vault.QuickCommand, 0, len(existing))
	for _, item := range existing {
		if item.ID == "qc-8" || item.ID == "qc-9" {
			continue
		}
		if migrated, wasLegacy := legacyBuiltInFolders[strings.TrimSpace(item.Folder)]; wasLegacy {
			item.Folder = migrated
		}
		out = append(out, item)
	}
	return out
}

// RestoreMissingBuiltInQuickCommands opens or refreshes the Official Repository Quick-Command Subscription
// instead of injecting embedded commands from the binary.
func (a *AppState) RestoreMissingBuiltInQuickCommands() int {
	if a == nil {
		return 0
	}
	a.SyncOrOpenOfficialQuickCommandsSubscription()
	return 0
}

// SnippetFolderOSAffinity classifies a snippet category folder as `"windows"`, `"posix"`, or `"any"` (cross-platform).
func SnippetFolderOSAffinity(folder string) string {
	ensureBuiltInSnippetIndex()
	norm := strings.TrimSpace(folder)
	if migrated, isLeg := legacyBuiltInFolders[norm]; isLeg {
		norm = migrated
	}
	switch norm {
	case catWinZH, catWinEN, catWinAuditZH, catWinAuditEN:
		return "windows"
	case catEmbZH, catEmbEN, catContZH, catContEN, catK8sZH, catK8sEN, catDevZH, catDevEN:
		return "any"
	case catSysZH, catSysEN, catNetZH, catNetEN, catSecZH, catSecEN, catLogZH, catLogEN, catProcZH, catProcEN, catFileZH, catFileEN, catWebZH, catWebEN, catLinAuditZH, catLinAuditEN:
		return "posix"
	}
	low := strings.ToLower(norm)
	if strings.HasPrefix(norm, "11 · ") || strings.HasPrefix(norm, "13 · ") || strings.Contains(low, "windows") || strings.Contains(low, "powershell") {
		return "windows"
	}
	if strings.HasPrefix(norm, "14 · ") || strings.Contains(low, "linux") || strings.Contains(low, "systemd") {
		return "posix"
	}
	return "any"
}

// SnippetOSCompatibility returns `"windows"`, `"posix"`, or `"any"` for a QuickCommand.
// Custom user-authored snippets in non-OS-tagged folders and raw Hex frames always return `"any"`.
func SnippetOSCompatibility(qc vault.QuickCommand) string {
	if qc.IsHex {
		return "any"
	}
	fAff := SnippetFolderOSAffinity(qc.Folder)
	if fAff == "any" && qc.FolderEN != "" {
		fAff = SnippetFolderOSAffinity(qc.FolderEN)
	}
	if fAff == "windows" || fAff == "posix" {
		return fAff
	}
	if !IsBuiltInSnippetFolder(qc.Folder) && !IsBuiltInSnippetFolder(qc.FolderEN) {
		return "any"
	}
	pay := qc.Payload
	for _, posixTok := range []string{
		"sh -c ", "/bin/sh", "awk ", "sudo ", "systemctl ",
		"tmux ", "screen ", "tr ':'", "command -v ", "2>/dev/null",
	} {
		if strings.Contains(pay, posixTok) {
			return "posix"
		}
	}
	return "any"
}

// IsSnippetCompatibleWithTargetOS reports whether `qc` is compatible with `targetOS` (`"windows"`, `"darwin"`, `"linux"`).
func IsSnippetCompatibleWithTargetOS(qc vault.QuickCommand, targetOS string) bool {
	normOS := opsprobe.NormalizeTargetOS(targetOS)
	if normOS == "" {
		return true
	}
	if normOS == "darwin" {
		return IsSnippetCompatibleWithDarwin(qc)
	}
	compat := SnippetOSCompatibility(qc)
	switch compat {
	case "windows":
		return normOS == "windows"
	case "posix":
		return normOS != "windows"
	default:
		return true
	}
}

// IsSnippetOSFilterEnabled reports reactively whether Smart TargetOS filtering & folder pinning is enabled.
func (a *AppState) IsSnippetOSFilterEnabled() bool {
	if a == nil || a.Settings == nil || a.Settings.SnippetOSFilter == nil {
		return true
	}
	return a.Settings.SnippetOSFilter.Get()
}

// IsSnippetOSFilterEnabledPeek is the non-tracking variant of IsSnippetOSFilterEnabled.
func (a *AppState) IsSnippetOSFilterEnabledPeek() bool {
	if a == nil || a.Settings == nil || a.Settings.SnippetOSFilter == nil {
		return true
	}
	return a.Settings.SnippetOSFilter.Peek()
}

// ToggleSnippetOSFilterMode toggles between Smart TargetOS filtering (`WIN`/`LNX`/`MAC`) and showing all commands (`ALL`).
func (a *AppState) ToggleSnippetOSFilterMode() {
	if a == nil || a.Settings == nil || a.Settings.SnippetOSFilter == nil {
		return
	}
	next := !a.Settings.SnippetOSFilter.Peek()
	a.Settings.SnippetOSFilter.Set(next)
	if a.SnippetTargetMode != nil {
		if next {
			a.SnippetTargetMode.Set("auto")
		} else {
			a.SnippetTargetMode.Set("all")
		}
	}
}

// SetSnippetTargetFilterMode switches the flexible QuickBar target selector ("auto", "all", "linux", "windows", "darwin", "embedded").
func (a *AppState) SetSnippetTargetFilterMode(mode string) {
	if a == nil {
		return
	}
	m := strings.ToLower(strings.TrimSpace(mode))
	switch m {
	case "auto", "all", "linux", "windows", "darwin", "embedded":
	default:
		m = "auto"
	}
	if a.SnippetTargetMode != nil {
		a.SnippetTargetMode.Set(m)
	}
	if a.Settings != nil && a.Settings.SnippetOSFilter != nil {
		a.Settings.SnippetOSFilter.Set(m != "all")
	}
}

// MatchesSnippetTargetFilter reports whether `qc` matches the active flexible `targetMode` (`"auto"`, `"all"`, `"linux"`, `"windows"`, `"darwin"`, `"embedded"`).
func MatchesSnippetTargetFilter(qc vault.QuickCommand, targetMode, activeTabOS string) bool {
	m := strings.ToLower(strings.TrimSpace(targetMode))
	switch m {
	case "", "auto":
		if strings.EqualFold(activeTabOS, "embedded") {
			nf := strings.TrimSpace(qc.Folder)
			return nf == catEmbZH || nf == catEmbEN || qc.IsHex || !IsBuiltInSnippetFolder(nf)
		}
		return IsSnippetCompatibleWithTargetOS(qc, activeTabOS)
	case "all":
		return true
	case "windows":
		return IsSnippetCompatibleWithTargetOS(qc, "windows")
	case "linux":
		return IsSnippetCompatibleWithTargetOS(qc, "linux")
	case "darwin":
		return IsSnippetCompatibleWithTargetOS(qc, "darwin")
	case "embedded":
		nf := strings.TrimSpace(qc.Folder)
		return nf == catEmbZH || nf == catEmbEN || qc.IsHex || !IsBuiltInSnippetFolder(nf)
	default:
		return true
	}
}

// ActiveSnippetTargetOS reactively resolves the active session tab's normalized TargetOS (`"windows"`, `"darwin"`, `"linux"`).
func (a *AppState) ActiveSnippetTargetOS() string {
	if a != nil {
		_ = a.ActiveTabID.Get()
		if tab := a.ActiveTab(); tab != nil {
			if osName := ResolveTabTargetOS(tab); osName != "" {
				return osName
			}
		}
	}
	if norm := opsprobe.NormalizeTargetOS(runtime.GOOS); norm != "" {
		return norm
	}
	return "linux"
}

// ActiveSnippetTargetOSPeek resolves the active session tab's normalized TargetOS without signal subscriptions.
func (a *AppState) ActiveSnippetTargetOSPeek() string {
	if a != nil {
		if tab := a.ActiveTabPeek(); tab != nil {
			if osName := PeekTabTargetOS(tab); osName != "" {
				return osName
			}
		}
	}
	if norm := opsprobe.NormalizeTargetOS(runtime.GOOS); norm != "" {
		return norm
	}
	return "linux"
}
