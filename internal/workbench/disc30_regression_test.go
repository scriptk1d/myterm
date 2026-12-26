// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/vault"
	"myterm/pkg/wireguard"
	"time"
	"unicode"

	"github.com/egoist/mygo/ui"

	"myterm/pkg/expectrule"
)

func hasCJKRunes(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func saveDisc30Shot(t *testing.T, tt *ui.Tester, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	p := filepath.Join(dir, name)
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create %s: %v", p, err)
	}
	defer f.Close()
	if err := png.Encode(f, tt.Image()); err != nil {
		t.Fatalf("encode png %s: %v", p, err)
	}
	return p
}

func TestDisc30ExpectSeedRulesNoCJKInEnglish(t *testing.T) {
	seeds := expectrule.DefaultSeedRules()
	if len(seeds) == 0 {
		t.Fatal("expected non-empty default seed rules")
	}
	for _, r := range seeds {
		if hasCJKRunes(r.Name) {
			t.Errorf("DefaultSeedRules rule %q contains CJK runes in Name: %q", r.ID, r.Name)
		}
	}

	app := NewAppState()
	app.SetLanguage("en")
	for _, r := range seeds {
		loc := localizedExpectRuleName(app, r)
		if hasCJKRunes(loc) {
			t.Errorf("en locale Expect rule %q rendered CJK runes: %q", r.ID, loc)
		}
	}

	app.SetLanguage("zh-CN")
	for _, r := range seeds {
		loc := localizedExpectRuleName(app, r)
		if loc == "" {
			t.Errorf("zh-CN locale Expect rule %q rendered empty name", r.ID)
		}
	}
}

func TestDisc30HexFrameMetaNoDoubleSeparator(t *testing.T) {
	cases := []struct {
		seq    uint64
		dir    string
		ts     string
		nbytes int
		want   string
	}{
		{1, "", "", 41, "Frame #1 · 41 bytes"},
		{2, "RX", "   ", 16, "Frame #2 · RX · 16 bytes"},
		{3, "TX", "12:00:01.250", 64, "Frame #3 · TX · 12:00:01.250 · 64 bytes"},
	}
	for _, tc := range cases {
		got := formatHexFrameMeta(tc.seq, tc.dir, tc.ts, tc.nbytes)
		if got != tc.want {
			t.Errorf("formatHexFrameMeta(%d, %q, %q, %d) = %q, want %q", tc.seq, tc.dir, tc.ts, tc.nbytes, got, tc.want)
		}
		if strings.Contains(got, "·  ·") {
			t.Errorf("formatHexFrameMeta emitted empty middle-dot segment: %q", got)
		}
	}
}

// extractBalancedCallBody returns the full call slice `prefix(...)` starting at `pos` with balanced parentheses.
func extractBalancedCallBody(src string, pos int, prefixLen int) (string, int) {
	depth := 0
	for k := pos + prefixLen - 1; k < len(src); k++ {
		switch src[k] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return src[pos : k+1], k + 1
			}
		}
	}
	return src[pos:], len(src)
}

func TestDisc30StaticDesignSystemHygiene(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	const prefix = "backdrop.Style("
	totalBackdrops := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		src := string(raw)

		if name != "components_buttons.go" {
			idx := 0
			for {
				pos := strings.Index(src[idx:], prefix)
				if pos < 0 {
					break
				}
				abs := idx + pos
				callBody, nextIdx := extractBalancedCallBody(src, abs, len(prefix))
				totalBackdrops++
				if strings.Contains(callBody, "s.RGBA(") || !strings.Contains(callBody, "StudioModalBackdropColor()") {
					lineNo := strings.Count(src[:abs], "\n") + 1
					t.Errorf("%s:%d uses non-standard modal backdrop instead of StudioModalBackdropColor(): %s", name, lineNo, callBody)
				}
				idx = nextIdx
			}
		}

		if name != "i18n.go" && !strings.HasPrefix(name, "i18n_") && name != "host_monitor.go" && name != "dock.go" {
			if strings.Contains(src, `"host.refresh"`) {
				t.Errorf("%s misborrows host.refresh instead of ui.refresh", name)
			}
		}
	}
	if totalBackdrops < 55 {
		t.Errorf("expected >= 55 verified backdrop.Style(...) calls, scanned only %d", totalBackdrops)
	}
}

func TestDisc30StatusBarNoDuplicateLanguageBanner(t *testing.T) {
	app := NewAppState()
	app.StatusBanner.Set("")
	app.SetLanguage("en")
	if strings.Contains(app.StatusBanner.Peek(), "English") {
		t.Errorf("SetLanguage(en) should not duplicate language name in StatusBanner, got %q", app.StatusBanner.Peek())
	}
	app.SetLanguage("zh-CN")
	if strings.Contains(app.StatusBanner.Peek(), "简体中文") {
		t.Errorf("SetLanguage(zh-CN) should not duplicate language name in StatusBanner, got %q", app.StatusBanner.Peek())
	}
}

func TestDisc30GUIWalkthroughScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_DISC30_SHOTS_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("en")
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-1", Name: "prod-web-01", URI: "ssh://ops@10.0.1.10:22"},
		{ID: "bm-2", Name: "prod-db-01", URI: "ssh://dba@10.0.1.20:22"},
		{ID: "bm-3", Name: "staging-api", URI: "ssh://dev@10.0.2.15:22"},
		{ID: "bm-4", Name: "edge-router", URI: "telnet://admin@10.0.0.1:23"},
		{ID: "bm-5", Name: "s3-archive", URI: "s3://backup@s3.example.com/archive"},
	})
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "01_welcome_en.png")

	// Settings Center -> Data Protection tab
	app.Settings.ActiveTab.Set("security")
	app.Settings.DialogOpen.Set(true)
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "02_settings_dataprotect_en.png")
	app.Settings.DialogOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// New Connection Dialog (zh-CN)
	app.SetLanguage("zh-CN")
	app.OpenNewConnectionDialog()
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "02c_newconn_zh.png")
	app.NewConnOpen.Set(false)
	app.SetLanguage("en")
	tt.Advance(30 * time.Millisecond)

	// WireGuard Studio (bordered Userspace Inbound Policy chips)
	wg := WireGuardState(app)
	wg.StudioOpen.Set(true)
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "03_wireguard_en.png")
	wg.StudioOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Expect Rules Dialog
	app.OpenExpectRulesDialog()
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "04_expect_rules_en.png")
	app.ExpectUI.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	// MITM Host Key Alert
	hk := app.HostKeyUI
	hk.AlertHostToken.Set("prod-gateway.internal:22")
	hk.AlertExpectedType.Set("ssh-ed25519")
	hk.AlertPresentedType.Set("ssh-ed25519")
	hk.AlertExpectedFP.Set("SHA256:oldKeyFingerprintExample000000000000000000")
	hk.AlertPresentedFP.Set("SHA256:newKeyFingerprintExample999999999999999999")
	hk.AlertOpen.Set(true)
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "05_mitm_alert_en.png")
	hk.AlertOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Paste Firewall Alert
	app.Settings.PasteGuardText.Set("rm -rf /tmp/old_cache && sudo systemctl restart nginx\n")
	app.Settings.PasteGuardHazards.Set([]string{"rm -rf", "sudo"})
	app.Settings.PasteGuardLines.Set(2)
	app.Settings.PasteGuardMulti.Set(true)
	app.Settings.PasteGuardOpen.Set(true)
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "06_paste_firewall_en.png")
	app.Settings.PasteGuardOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Close Guard Modal
	app.CloseGuardUI.ActiveCount.Set(2)
	app.CloseGuardUI.Open.Set(true)
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "07_close_guard_en.png")
	app.CloseGuardUI.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Lockscreen Setup -> cleanly tear down ALL lockscreen state afterward
	app.LockWorkspaceNow()
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "08_lockscreen_en.png")
	app.LockState.WorkspaceLockEngaged.Set(false)
	app.LockState.Stage.Set("locked")
	app.LockState.QuitBlockedPrompt.Set(false)
	app.ScreenLocked.Set(false)
	tt.Advance(30 * time.Millisecond)

	// CryptoLab Tab
	app.OpenCryptoLabTab("hello world")
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "09_cryptolab_en.png")

	// Quick Encode & Crypto Modal
	app.QuickCryptoState().InputText.Set("hello world")
	app.QuickCryptoState().Open.Set(true)
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "10_quick_crypto_en.png")
	app.QuickCryptoState().Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Modify & Replay Packet Modal
	app.HexReplayModal.SourceMeta.Set(formatHexFrameMeta(1, "", "", 6))
	app.HexReplayModal.PayloadInput.Set("01 03 00 00 00 02")
	app.HexReplayModal.Open.Set(true)
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "11_hex_replay_en.png")
	app.HexReplayModal.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	// KVM Studio Tab
	app.OpenKVMWorkbenchTab("qemu:///system", nil, "")
	tt.Advance(60 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "12_kvm_studio_en.png")
}

func TestDisc30TopologyAndCrontabScreenshots(t *testing.T) {
	shotDir := strings.TrimSpace(os.Getenv("MYTERM_DISC30_SHOTS_DIR"))
	if shotDir == "" {
		t.Skip("set MYTERM_DISC30_SHOTS_DIR to render Topology and Crontab screenshots")
	}

	app, tt := newIsolatedTestApp(t)
	tt.Resize(1440, 900)
	app.SetLanguage("zh-CN")

	// 1. Crontab Visual Builder (zh-CN) - verify 5 cron selects + command input do not overlap
	app.CronEditUI.Draft.Set("# min hour dom mon dow command\n*/15 * * * * /usr/local/bin/healthcheck.sh\n")
	app.CronEditUI.Open.Set(true)
	tt.Advance(80 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "13_crontab_zh.png")
	app.CronEditUI.Open.Set(false)
	tt.Advance(40 * time.Millisecond)

	// 2. Unified Network Topology (zh-CN) - exact 6-node / 5-edge layout
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-mydesk", Name: "10.66.66.4", URI: "mydesk://:1234567890@10.66.66.4?proxy=wg://wg-tunnel-1"},
	})
	if wireguard.DefaultManager != nil {
		wireguard.DefaultManager.UpsertProfile(wireguard.ClientProfileConfig{
			ID:      "wg-tunnel-1",
			Name:    "wg-tunnel-1",
			InterfaceAddress: "10.66.66.2/32",
			Scope:   wireguard.ScopeApp,
		})
		t.Cleanup(func() {
			wireguard.DefaultManager.RemoveProfile("wg-tunnel-1")
		})
	}
	if app.MyDeskUI != nil {
		if app.MyDeskUI.HubListenAddr != nil {
			app.MyDeskUI.HubListenAddr.Set("0.0.0.0:21118")
		}
		if app.MyDeskUI.DeviceID != nil {
			app.MyDeskUI.DeviceID.Set("108-243-131")
		}
		if app.MyDeskUI.RelayMgr != nil && app.MyDeskUI.RelayMgr.Servers != nil {
			app.MyDeskUI.RelayMgr.Servers.Set([]vault.StoredMyDeskRelayServer{
				{
					ID:   "local-hub",
					Name: "Local Hub",
					Addr: "127.0.0.1:21118",
				},
			})
		}
	}
	app.OpenNetworkTopology(TopoScopeAll)
	tt.Advance(80 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "14_topology_edges_zh.png")

	// Select WireGuard node to verify incident edge highlight & unrelated edge dimming
	TopologyState(app).SelectedNodeID.Set("wg:client:wg-tunnel-1")
	tt.Advance(80 * time.Millisecond)
	saveDisc30Shot(t, tt, shotDir, "15_topology_edges_sel_wg.png")
}
