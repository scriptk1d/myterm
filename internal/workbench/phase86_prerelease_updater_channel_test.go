// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package workbench

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/updater"
	"myterm/pkg/vault"
)

func buildTestTarGzBinary(t *testing.T, content string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	raw := append([]byte(content), bytes.Repeat([]byte("#"), 2048)...)
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg,
		Name:     "myterm-beta/myterm",
		Mode:     0o755,
		Size:     int64(len(raw)),
	}); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(raw); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	_ = tw.Close()
	_ = gw.Close()
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestPhase86_UpdaterChannelSwitchAndInstallPrerelease(t *testing.T) {
	origAppVer := AppVersion
	AppVersion = "2.3.3"
	defer func() { AppVersion = origAppVer }()

	betaBytes, betaHash := buildTestTarGzBinary(t, "#!/bin/sh\necho myterm-9.9.0-beta.1\n")
	stableBytes, stableHash := buildTestTarGzBinary(t, "#!/bin/sh\necho myterm-2.3.3-stable\n")

	const betaTarName = "myterm-v9.9.0-beta.1-linux-amd64-standalone.tar.gz"
	const stableTarName = "myterm-v2.3.3-linux-amd64-standalone.tar.gz"

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `[
				{
					"tag_name": "v9.9.0-beta.1",
					"name": "myterm v9.9.0-beta.1",
					"body": "- **Pre-release Rsync v27**: Pure-Go delta engine.\n- **Repo Quick Commands**: Zero AV false positives.",
					"html_url": "%s/tag/v9.9.0-beta.1",
					"published_at": "2026-12-26T01:00:00Z",
					"draft": false,
					"prerelease": true,
					"assets": [
						{"name": "SHA256SUMS.txt", "browser_download_url": "%s/dl/beta/SHA256SUMS.txt", "size": 128},
						{"name": %q, "browser_download_url": "%s/dl/beta/%s", "size": %d}
					]
				},
				{
					"tag_name": "v2.3.3",
					"name": "myterm v2.3.3",
					"body": "- **Stable KVM Suite**: Pure-Go Libvirt XDR RPC.",
					"html_url": "%s/tag/v2.3.3",
					"published_at": "2026-12-25T12:00:00Z",
					"draft": false,
					"prerelease": false,
					"assets": [
						{"name": "SHA256SUMS.txt", "browser_download_url": "%s/dl/stable/SHA256SUMS.txt", "size": 128},
						{"name": %q, "browser_download_url": "%s/dl/stable/%s", "size": %d}
					]
				}
			]`, srvURL, srvURL, betaTarName, srvURL, betaTarName, len(betaBytes),
				srvURL, srvURL, stableTarName, srvURL, stableTarName, len(stableBytes))
		case "/dl/beta/SHA256SUMS.txt":
			_, _ = fmt.Fprintf(w, "%s  %s\n", betaHash, betaTarName)
		case "/dl/beta/" + betaTarName:
			_, _ = w.Write(betaBytes)
		case "/dl/stable/SHA256SUMS.txt":
			_, _ = fmt.Fprintf(w, "%s  %s\n", stableHash, stableTarName)
		case "/dl/stable/" + stableTarName:
			_, _ = w.Write(stableBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	// 1. Verify 4-locale i18n parity for all new Phase 86 pre-release updater keys
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()

	newKeys := []string{
		"upd.menu_check_beta",
		"upd.channel_label",
		"upd.channel_setting_label",
		"upd.channel_stable",
		"upd.channel_stable_tip",
		"upd.channel_prerelease",
		"upd.channel_prerelease_tip",
		"upd.badge_prerelease",
		"upd.available_beta_fmt",
		"upd.rollback_stable_fmt",
		"upd.up_to_date_beta",
		"upd.alt_beta_hint_fmt",
		"upd.btn_switch_to_beta",
		"upd.btn_install_prerelease",
		"upd.btn_switch_to_stable",
	}
	for _, loc := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		app.SetLanguage(loc)
		for _, k := range newKeys {
			val := app.T(k)
			if val == "" || val == k {
				t.Fatalf("missing translation for %q in locale %q", k, loc)
			}
		}
	}
	app.SetLanguage("zh-CN")
	tt.Advance(15 * time.Millisecond)

	portableDir := t.TempDir()
	portableExe := filepath.Join(portableDir, "myterm")
	if err := os.WriteFile(portableExe, []byte("old-2.3.3"), 0o755); err != nil {
		t.Fatalf("write portableExe: %v", err)
	}

	upd := app.UpdaterState()
	upd.CheckConfigOverride = &updater.Config{
		APIReleasesURL: srv.URL + "/releases",
		Client:         srv.Client(),
		EnvOverride: &updater.RuntimeEnv{
			GOOS:           "linux",
			GOARCH:         "amd64",
			ExecutablePath: portableExe,
			TargetDir:      portableDir,
			Method:         updater.InstallPortable,
			DirWritable:    true,
		},
	}

	var relaunched atomic.Value
	var quitCalled atomic.Bool
	upd.RelaunchOverride = func(binPath string, _ []string) error {
		relaunched.Store(binPath)
		return nil
	}
	app.OnQuitConfirmedHook = func() {
		quitCalled.Store(true)
	}

	// 2. Default channel is Stable: checking on v2.3.3 shows UpToDate AND surfaces the 9.9.0-beta.1 pre-release callout!
	if gotCh := app.EffectiveUpdateChannel(); gotCh != updater.ChannelStable {
		t.Fatalf("expected default EffectiveUpdateChannel=stable, got %q", gotCh)
	}
	app.CheckForUpdatesAsync(true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if upd.Result.Peek().Status == updater.StatusUpToDate {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if upd.Result.Peek().Status != updater.StatusUpToDate || upd.Result.Peek().AltPrereleaseVersion != "9.9.0-beta.1" {
		t.Fatalf("expected Stable UpToDate with AltPrereleaseVersion=9.9.0-beta.1, got %+v", upd.Result.Peek())
	}
	if !tt.HasText(app.T("upd.btn_switch_to_beta")) {
		t.Fatalf("expected 1-click %q button in Stable card when newer Beta exists", app.T("upd.btn_switch_to_beta"))
	}

	// 3. Click [Switch to Beta] -> persists update_channel="prerelease" in vault.json & auto-fetches v9.9.0-beta.1!
	if err := tt.Click(app.T("upd.btn_switch_to_beta")); err != nil {
		t.Fatalf("click %q failed: %v", app.T("upd.btn_switch_to_beta"), err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		res := upd.Result.Peek()
		if res.Status == updater.StatusUpdateAvailable && res.Prerelease && res.LatestVersion == "9.9.0-beta.1" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	resBeta := upd.Result.Peek()
	if resBeta.Status != updater.StatusUpdateAvailable || !resBeta.Prerelease || resBeta.LatestVersion != "9.9.0-beta.1" {
		t.Fatalf("expected Pre-release v9.9.0-beta.1 available after channel switch, got %+v", resBeta)
	}
	loadedVault, _, vErr := vault.Load(app.VaultPath, "")
	if vErr != nil || loadedVault.Settings == nil || loadedVault.Settings.UpdateChannel != "prerelease" {
		t.Fatalf("expected update_channel=prerelease persisted in vault.json, err=%v settings=%+v", vErr, loadedVault.Settings)
	}

	// 4. Click [Download & Install Beta] -> verifies SHA-256, opens Restart modal, and installs v9.9.0-beta.1 in-place!
	if err := tt.Click(app.T("upd.btn_install_prerelease")); err != nil {
		t.Fatalf("click %q failed: %v", app.T("upd.btn_install_prerelease"), err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if upd.RestartModalOpen.Peek() && upd.Downloaded.Peek() != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if dl := upd.Downloaded.Peek(); dl == nil || !dl.SHA256Verified || dl.Version != "9.9.0-beta.1" {
		t.Fatalf("expected SHA-256 verified 9.9.0-beta.1 download, got %+v", dl)
	}
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(app.T("upd.btn_restart_now")); err != nil {
		t.Fatalf("click %q failed: %v", app.T("upd.btn_restart_now"), err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if quitCalled.Load() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !quitCalled.Load() || relaunched.Load() != portableExe {
		t.Fatalf("expected portable beta install & relaunch of %q, quit=%v relaunch=%v", portableExe, quitCalled.Load(), relaunched.Load())
	}

	// 5. Simulate running v9.9.0-beta.1 and clicking the [Stable] pill to switch back to Stable v2.3.3!
	AppVersion = "9.9.0-beta.1"
	upd.RestartModalOpen.Set(false)
	tt.Advance(20 * time.Millisecond)
	if err := tt.Click(app.T("upd.channel_stable")); err != nil {
		t.Fatalf("click %q channel pill failed: %v", app.T("upd.channel_stable"), err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		res := upd.Result.Peek()
		if res.Status == updater.StatusUpdateAvailable && res.IsChannelRollback && res.LatestVersion == "2.3.3" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	resBack := upd.Result.Peek()
	if !resBack.IsChannelRollback || resBack.LatestVersion != "2.3.3" || !tt.HasText(app.T("upd.btn_switch_to_stable")) {
		t.Fatalf("expected bidirectional switch back to Stable v2.3.3 button %q, got %+v", app.T("upd.btn_switch_to_stable"), resBack)
	}
}
