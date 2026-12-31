// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
	"golang.org/x/crypto/pbkdf2"

	"myterm/pkg/vault"
	terminal "myterm/pkg/vtterm"
)

const (
	scopedVaultMagic   = "MYWB1"
	scopedSaltBytes    = 16
	scopedNonceBytes   = 12
	scopedPBKDF2Rounds = 120000
)

var safeModuleIDRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// ScopedStore manages isolated, optionally AES-256-GCM encrypted persistence
// namespaces for each mounted feature module.
type ScopedStore struct {
	mu             sync.RWMutex
	rootDir        string
	masterPassword string
	memFallback    map[string][]byte
}

// NewScopedStore initializes a ScopedStore rooted at rootDir. When rootDir is
// empty, state is kept purely in memory (useful for ephemeral or headless runs).
func NewScopedStore(rootDir, masterPassword string) *ScopedStore {
	return &ScopedStore{
		rootDir:        strings.TrimSpace(rootDir),
		masterPassword: masterPassword,
		memFallback:    make(map[string][]byte),
	}
}

func sanitizeNamespace(moduleID string) string {
	cleaned := safeModuleIDRe.ReplaceAllString(strings.TrimSpace(moduleID), "_")
	if cleaned == "" {
		return "default"
	}
	return cleaned
}

func (st *ScopedStore) filePath(moduleID string) string {
	if st.rootDir == "" {
		return ""
	}
	return filepath.Join(st.rootDir, "modules", sanitizeNamespace(moduleID)+".wbvault")
}

// SaveJSON marshals src and persists it atomically under moduleID's isolated
// namespace (encrypting with AES-256-GCM + PBKDF2-SHA256 when a master password
// is configured).
func (st *ScopedStore) SaveJSON(moduleID string, src any) error {
	raw, err := json.MarshalIndent(src, "", "  ")
	if err != nil {
		return fmt.Errorf("wb store marshal %s: %w", moduleID, err)
	}
	defer vault.WipeBytes(raw)

	st.mu.Lock()
	defer st.mu.Unlock()

	payload, err := encodeScopedPayload(moduleID, raw, st.masterPassword)
	if err != nil {
		return err
	}
	if st.rootDir == "" {
		cp := make([]byte, len(payload))
		copy(cp, payload)
		st.memFallback[sanitizeNamespace(moduleID)] = cp
		return nil
	}

	target := st.filePath(moduleID)
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("wb store mkdir: %w", err)
	}
	tmp := fmt.Sprintf("%s.tmp.%d", target, os.Getpid())
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return fmt.Errorf("wb store write tmp: %w", err)
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("wb store commit: %w", err)
	}
	return nil
}

// LoadJSON reads and unmarshals moduleID's persisted JSON state into dst.
// Returns (false, nil) when no state has been saved yet for moduleID.
func (st *ScopedStore) LoadJSON(moduleID string, dst any) (bool, error) {
	st.mu.RLock()
	var rawFile []byte
	if st.rootDir == "" {
		if b, ok := st.memFallback[sanitizeNamespace(moduleID)]; ok {
			rawFile = append([]byte(nil), b...)
		}
	} else {
		p := st.filePath(moduleID)
		b, err := os.ReadFile(p)
		if err != nil {
			st.mu.RUnlock()
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
		rawFile = b
	}
	pw := st.masterPassword
	st.mu.RUnlock()

	if len(rawFile) == 0 {
		return false, nil
	}
	plain, err := decodeScopedPayload(moduleID, rawFile, pw)
	if err != nil {
		return false, err
	}
	defer vault.WipeBytes(plain)
	if err := json.Unmarshal(plain, dst); err != nil {
		return false, fmt.Errorf("wb store decode %s: %w", moduleID, err)
	}
	return true, nil
}

func encodeScopedPayload(moduleID string, plain []byte, password string) ([]byte, error) {
	if password == "" {
		out := make([]byte, len(plain))
		copy(out, plain)
		return out, nil
	}
	salt := make([]byte, scopedSaltBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	key := pbkdf2.Key([]byte(password), salt, scopedPBKDF2Rounds, 32, sha256.New)
	defer vault.WipeBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, scopedNonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := []byte("myterm-wb:" + sanitizeNamespace(moduleID))
	ct := gcm.Seal(nil, nonce, plain, aad)

	var buf bytes.Buffer
	buf.WriteString(scopedVaultMagic)
	buf.Write(salt)
	buf.Write(nonce)
	buf.Write(ct)
	return buf.Bytes(), nil
}

func decodeScopedPayload(moduleID string, data []byte, password string) ([]byte, error) {
	if !bytes.HasPrefix(data, []byte(scopedVaultMagic)) {
		out := make([]byte, len(data))
		copy(out, data)
		return out, nil
	}
	if password == "" {
		return nil, vault.ErrPasswordRequired
	}
	headerLen := len(scopedVaultMagic) + scopedSaltBytes + scopedNonceBytes
	if len(data) < headerLen+16 {
		return nil, errors.New("wb store: truncated encrypted payload")
	}
	off := len(scopedVaultMagic)
	salt := data[off : off+scopedSaltBytes]
	off += scopedSaltBytes
	nonce := data[off : off+scopedNonceBytes]
	ct := data[off+scopedNonceBytes:]

	key := pbkdf2.Key([]byte(password), salt, scopedPBKDF2Rounds, 32, sha256.New)
	defer vault.WipeBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := []byte("myterm-wb:" + sanitizeNamespace(moduleID))
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, vault.ErrPasswordRequired
	}
	return plain, nil
}

// SupportedLocales returns the four first-class workbench locales.
func SupportedLocales() []string {
	return []string{"en", "zh-CN", "zh-TW", "ja"}
}

func defaultKernelCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"wb.palette":         "Commands",
			"wb.settings":        "Settings",
			"wb.split":           "Split",
			"wb.unsplit":         "Single",
			"wb.left_dock":       "Left Panel",
			"wb.right_dock":      "Right Panel",
			"wb.bottom_dock":     "Bottom Dock",
			"wb.welcome_title":   "Composable Workbench Ready",
			"wb.welcome_sub":     "Launch any assembled capability below or press Ctrl+K to open the Command Palette.",
			"wb.general":         "Workbench General",
			"wb.locale":          "Interface Language",
			"wb.theme":           "Color Theme",
			"wb.zoom":            "Interface Zoom",
			"wb.close":           "Close",
			"wb.cancel":          "Cancel",
			"wb.force_close":     "Force Close",
			"wb.close_guard":     "Active Session Guard",
			"wb.search_commands": "Type a command or capability name...",
			"wb.modules_loaded":  "Modules",
			"wb.tasks_active":    "Tasks",
			"wb.all_tools":       "All Tools",
		},
		"zh-CN": {
			"wb.palette":         "命令面板",
			"wb.settings":        "设置",
			"wb.split":           "分屏",
			"wb.unsplit":         "单栏",
			"wb.left_dock":       "左侧栏",
			"wb.right_dock":      "右侧栏",
			"wb.bottom_dock":     "底栏",
			"wb.welcome_title":   "模块化工作台已就绪",
			"wb.welcome_sub":     "点击下方已装载的功能模块立即开始，或按 Ctrl+K 呼出全局命令面板。",
			"wb.general":         "主骨架常规设置",
			"wb.locale":          "界面语言",
			"wb.theme":           "配色主题",
			"wb.zoom":            "界面缩放",
			"wb.close":           "关闭",
			"wb.cancel":          "取消",
			"wb.force_close":     "强制关闭",
			"wb.close_guard":     "活跃任务与连接保护",
			"wb.search_commands": "输入命令或功能名称快速检索...",
			"wb.modules_loaded":  "已挂载模块",
			"wb.tasks_active":    "后台任务",
			"wb.all_tools":       "全部功能",
		},
		"zh-TW": {
			"wb.palette":         "命令面板",
			"wb.settings":        "設定",
			"wb.split":           "分割畫面",
			"wb.unsplit":         "單欄",
			"wb.left_dock":       "左側欄",
			"wb.right_dock":      "右側欄",
			"wb.bottom_dock":     "底欄",
			"wb.welcome_title":   "模組化工作台已就緒",
			"wb.welcome_sub":     "點擊下方已裝載的功能模組開始使用，或按 Ctrl+K 開啟命令面板。",
			"wb.general":         "主骨架一般設定",
			"wb.locale":          "介面語言",
			"wb.theme":           "配色主題",
			"wb.zoom":            "介面縮放",
			"wb.close":           "關閉",
			"wb.cancel":          "取消",
			"wb.force_close":     "強制關閉",
			"wb.close_guard":     "活躍工作與連線保護",
			"wb.search_commands": "輸入命令或功能名稱檢索...",
			"wb.modules_loaded":  "已掛載模組",
			"wb.tasks_active":    "背景工作",
			"wb.all_tools":       "全部功能",
		},
		"ja": {
			"wb.palette":         "コマンド",
			"wb.settings":        "設定",
			"wb.split":           "分割",
			"wb.unsplit":         "単一",
			"wb.left_dock":       "左パネル",
			"wb.right_dock":      "右パネル",
			"wb.bottom_dock":     "下部ドック",
			"wb.welcome_title":   "モジュラーワークベンチ準備完了",
			"wb.welcome_sub":     "下の機能モジュールを起動するか、Ctrl+K でコマンドパレットを開きます。",
			"wb.general":         "一般設定",
			"wb.locale":          "表示言語",
			"wb.theme":           "カラーテーマ",
			"wb.zoom":            "表示ズーム",
			"wb.close":           "閉じる",
			"wb.cancel":          "キャンセル",
			"wb.force_close":     "強制終了",
			"wb.close_guard":     "アクティブセッション保護",
			"wb.search_commands": "コマンドまたは機能名を検索...",
			"wb.modules_loaded":  "モジュール",
			"wb.tasks_active":    "タスク",
			"wb.all_tools":       "全ツール",
		},
	}
}

// DeriveThemeFromTerminal synthesizes a cohesive MyGo *ui.Theme and matching
// *terminal.Theme so terminal panes and surrounding workbench chrome share an
// exact zero-seam background.
func DeriveThemeFromTerminal(themeName string) (*ui.Theme, *terminal.Theme) {
	termTheme, err := terminal.BuiltinTheme(themeName)
	if err != nil || termTheme == nil {
		termTheme, err = terminal.BuiltinTheme("Catppuccin Mocha")
		if err != nil || termTheme == nil {
			termTheme = terminal.DarkTheme()
		}
	}
	bg := termTheme.Background.SRGB()
	fg := termTheme.Foreground.SRGB()
	if !bg.IsSet() {
		bg = s.Hex("#1e1e2e")
	}
	if !fg.IsSet() {
		fg = s.Hex("#cdd6f4")
	}
	lum := srgbRelativeLuminance(bg)
	isDark := lum < 0.48
	var out *ui.Theme
	if isDark {
		out = ui.DarkTheme()
	} else {
		out = ui.LightTheme()
	}
	out.Dark = isDark
	out.Spacing = 3.5
	out.Background = bg
	out.Text = fg
	return out, termTheme
}

func srgbRelativeLuminance(c s.Color) float64 {
	lin := func(v uint8) float64 {
		x := float64(v) / 255.0
		if x <= 0.04045 {
			return x / 12.92
		}
		return math.Pow((x+0.055)/1.055, 2.4)
	}
	return 0.2126*lin(c.R) + 0.7152*lin(c.G) + 0.0722*lin(c.B)
}
