// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file phase83_updater_relaunch_and_winsvc_test.go
 * @brief Regression verification for self-updater single-instance PID-exit relaunch barrier,
 *        Linux RPM/DEB /usr/bin/myterm priority & "(deleted)" stripping, Windows original install
 *        directory preservation & user-selectable directory / Setup Wizard mode, myterm-mydesk-svc
 *        automatic pre-stop before ApplyUpdate, pre-rename myterm.exe -> myterm.exe.old, and NSIS hooks.
 */
package workbench

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/updater"
)

func buildPhase83Zip(t *testing.T, entryName string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(entryName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPhase83UpdaterPIDExitRelaunchLinuxBinPriorityWindowsDirChoiceAndServiceStop(t *testing.T) {
	// 1. Verify Linux RPM/DEB relaunch binary priority (/usr/bin/myterm > /opt/myterm/myterm > prevExe) & "(deleted)" stripping
	if got := updater.CleanExecutablePath("/opt/myterm/myterm (deleted)"); got != "/opt/myterm/myterm" {
		t.Fatalf("CleanExecutablePath failed to strip (deleted): got %q", got)
	}
	chosenSys := updater.ResolveLinuxSystemPackageBinaryWithStat("/usr/local/bin/myterm (deleted)", func(p string) bool {
		return p == "/usr/bin/myterm" || p == "/usr/local/bin/myterm"
	})
	if chosenSys != "/usr/bin/myterm" {
		t.Fatalf("expected /usr/bin/myterm to take precedence over /usr/local/bin/myterm after RPM/DEB upgrade, got %q", chosenSys)
	}
	chosenOpt := updater.ResolveLinuxSystemPackageBinaryWithStat("/home/ops/Downloads/myterm", func(p string) bool {
		return p == "/opt/myterm/myterm" || p == "/home/ops/Downloads/myterm"
	})
	if chosenOpt != "/opt/myterm/myterm" {
		t.Fatalf("expected /opt/myterm/myterm to take precedence over ~/Downloads/myterm, got %q", chosenOpt)
	}

	// 2. Verify live multi-process SpawnDetachedRelaunchAfterPIDExit waits for outgoing PID to exit before launching new binary
	if runtime.GOOS != "windows" {
		tmpDir := t.TempDir()
		markerFile := filepath.Join(tmpDir, "relaunch_result.txt")
		probeScript := filepath.Join(tmpDir, "fake_new_myterm.sh")
		scriptBody := "#!/bin/sh\n" +
			"OLD_PID=\"$1\"\n" +
			"if kill -0 \"$OLD_PID\" 2>/dev/null; then\n" +
			"  echo \"RACE_OLD_STILL_ALIVE\" > " + markerFile + "\n" +
			"else\n" +
			"  echo \"CLEAN_AFTER_EXIT:$2\" > " + markerFile + "\n" +
			"fi\n"
		if err := os.WriteFile(probeScript, []byte(scriptBody), 0o755); err != nil {
			t.Fatal(err)
		}

		outgoing := exec.Command("sh", "-c", "sleep 0.25")
		if err := outgoing.Start(); err != nil {
			t.Fatalf("start outgoing sleeper: %v", err)
		}
		oldPID := outgoing.Process.Pid
		go func() { _ = outgoing.Wait() }()

		if err := updater.SpawnDetachedRelaunchAfterPIDExit(oldPID, probeScript, []string{fmt.Sprintf("%d", oldPID), "v2.3.4-ok"}); err != nil {
			t.Fatalf("SpawnDetachedRelaunchAfterPIDExit: %v", err)
		}

		var result string
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if b, rErr := os.ReadFile(markerFile); rErr == nil && len(bytes.TrimSpace(b)) > 0 {
				result = strings.TrimSpace(string(b))
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		if result != "CLEAN_AFTER_EXIT:v2.3.4-ok" {
			t.Fatalf("expected relaunched binary to start ONLY after old PID %d exited, got %q", oldPID, result)
		}
	}

	// 3. Verify Windows directory preservation (never forcing %LOCALAPPDATA%\Programs\myterm), unquoted /D=,
	//    pre-rename myterm.exe -> myterm.exe.old, UAC fallback, and Interactive Setup Wizard mode (no /S).
	origDl := updater.DownloadedUpdate{
		Format: updater.FormatWinSetup,
		Env: updater.RuntimeEnv{
			GOOS:           "windows",
			GOARCH:         "amd64",
			ExecutablePath: `D:\My Custom Apps\myterm\myterm.exe`,
			TargetDir:      `D:\My Custom Apps\myterm\`,
		},
	}
	if eff := updater.ResolveEffectiveInstallDir(origDl, updater.ApplyOptions{}); eff != `D:\My Custom Apps\myterm` {
		t.Fatalf("expected original Windows directory to be preserved without trailing slash, got %q", eff)
	}
	if effCustom := updater.ResolveEffectiveInstallDir(origDl, updater.ApplyOptions{TargetInstallDir: `E:/Tools/myterm/`}); effCustom != `E:\Tools\myterm` {
		t.Fatalf("expected user-selected custom Windows directory to be normalized, got %q", effCustom)
	}

	psDirect := updater.BuildWindowsInstallerPowerShell(
		4242,
		updater.FormatWinSetup,
		`C:\Temp\myterm-setup-2.3.4-amd64.exe`,
		`D:\My Custom Apps\myterm`,
		false,
		`D:\My Custom Apps\myterm\myterm.exe`,
	)
	for _, mustContain := range []string{
		"Get-Process -Id 4242",
		"$targetDir = 'D:\\My Custom Apps\\myterm'",
		"Stop-Service -Name 'myterm-mydesk-svc'",
		"Move-Item -LiteralPath $expectedExe -Destination $oldExe",
		"'/S /D=' + $targetDir",
		"-Verb RunAs",
		"--mydesk-service-install",
		"Start-Process -FilePath $finalExe",
	} {
		if !strings.Contains(psDirect, mustContain) {
			t.Fatalf("BuildWindowsInstallerPowerShell (direct) missing %q:\n%s", mustContain, psDirect)
		}
	}

	psWizard := updater.BuildWindowsInstallerPowerShell(
		4242,
		updater.FormatWinSetup,
		`C:\Temp\myterm-setup-2.3.4-amd64.exe`,
		`D:\My Custom Apps\myterm`,
		true,
		`D:\My Custom Apps\myterm\myterm.exe`,
	)
	if strings.Contains(psWizard, "'/S") {
		t.Fatalf("Interactive Setup Wizard script must NOT pass /S silent flag:\n%s", psWizard)
	}
	if !strings.Contains(psWizard, "'/D=' + $targetDir") {
		t.Fatalf("Interactive Setup Wizard script must pre-fill NSIS directory page via unquoted '/D=' + $targetDir:\n%s", psWizard)
	}

	// Verify Portable .zip update respects custom user-selected TargetInstallDir
	customZipDir := filepath.Join(t.TempDir(), "chosen-folder")
	origZipDir := t.TempDir()
	origZipExe := filepath.Join(origZipDir, "myterm.exe")
	if err := os.WriteFile(origZipExe, []byte("OLD_ZIP_EXE"), 0o755); err != nil {
		t.Fatal(err)
	}
	newZipPayload := bytes.Repeat([]byte("UPDATED_PORTABLE_EXE_"), 120)
	zipFile := filepath.Join(t.TempDir(), "myterm-2.3.4-windows-amd64.zip")
	if err := os.WriteFile(zipFile, buildPhase83Zip(t, "myterm.exe", newZipPayload), 0o644); err != nil {
		t.Fatal(err)
	}
	zipRes, err := updater.ApplyUpdate(context.Background(), updater.DownloadedUpdate{
		Version:   "2.3.4",
		Format:    updater.FormatPortableZip,
		LocalPath: zipFile,
		Env: updater.RuntimeEnv{
			GOOS:           "windows",
			GOARCH:         "amd64",
			ExecutablePath: origZipExe,
			TargetDir:      origZipDir,
		},
	}, updater.ApplyOptions{TargetInstallDir: customZipDir})
	if err != nil {
		t.Fatalf("ApplyUpdate portable zip into custom chosen directory: %v", err)
	}
	wantCustomExe := filepath.Join(customZipDir, "myterm.exe")
	if zipRes.RelaunchBin != wantCustomExe {
		t.Fatalf("expected RelaunchBin=%q, got %q", wantCustomExe, zipRes.RelaunchBin)
	}
	gotCustomBytes, err := os.ReadFile(wantCustomExe)
	if err != nil || !bytes.Equal(gotCustomBytes, newZipPayload) {
		t.Fatalf("expected updated binary written to user-selected directory %s", wantCustomExe)
	}

	// 4. Verify mygo.json declares windows.installerInclude -> scripts/windows_installer_hooks.nsh with original-dir detection & service hooks
	mygoBytes, err := os.ReadFile("../../mygo.json")
	if err != nil {
		t.Fatalf("read mygo.json: %v", err)
	}
	var cfg struct {
		Windows struct {
			InstallerInclude string `json:"installerInclude"`
		} `json:"windows"`
	}
	if err := json.Unmarshal(mygoBytes, &cfg); err != nil {
		t.Fatalf("unmarshal mygo.json: %v", err)
	}
	if cfg.Windows.InstallerInclude != "scripts/windows_installer_hooks.nsh" {
		t.Fatalf("expected windows.installerInclude='scripts/windows_installer_hooks.nsh', got %q", cfg.Windows.InstallerInclude)
	}
	nshBytes, err := os.ReadFile(filepath.Join("../..", cfg.Windows.InstallerInclude))
	if err != nil {
		t.Fatalf("read %s: %v", cfg.Windows.InstallerInclude, err)
	}
	nshStr := string(nshBytes)
	for _, macro := range []string{
		"!macro customInit",
		"!macro customInstall",
		"!macro customUnInstallBefore",
		`SYSTEM\CurrentControlSet\Services\myterm-mydesk-svc`,
		"myterm-mydesk-svc",
		"myterm.exe.old",
		"--mydesk-service-install",
		"--mydesk-service-uninstall",
	} {
		if !strings.Contains(nshStr, macro) {
			t.Fatalf("windows_installer_hooks.nsh missing %q", macro)
		}
	}

	// 5. End-to-end UI flow: Windows update modal defaults to original directory, supports editing/Setup Wizard,
	//    has 100% 4-locale i18n coverage, and stops running myterm-mydesk-svc BEFORE ApplyUpdate runs.
	setupDummy := bytes.Repeat([]byte("MZ_FAKE_NSIS_SETUP_234_"), 128)
	sum := sha256.Sum256(setupDummy)
	sumHex := hex.EncodeToString(sum[:])

	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "v9.9.9",
				"name":     "myterm v9.9.9",
				"assets": []map[string]any{
					{"name": "SHA256SUMS.txt", "browser_download_url": srvURL + "/sums", "size": 96},
					{"name": "myterm-setup-9.9.9-amd64.exe", "browser_download_url": srvURL + "/setup", "size": len(setupDummy)},
				},
			})
		case "/sums":
			_, _ = fmt.Fprintf(w, "%s  myterm-setup-9.9.9-amd64.exe\n", sumHex)
		case "/setup":
			_, _ = w.Write(setupDummy)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()

	// Verify 4-locale translations exist for all new Windows directory / wizard i18n keys (zero raw keys)
	for _, loc := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		app.SetLanguage(loc)
		tt.Advance(10 * time.Millisecond)
		for _, k := range []string{
			"upd.win_dir_label",
			"upd.win_dir_ph",
			"upd.win_dir_hint",
			"upd.btn_browse_dir",
			"upd.btn_orig_dir",
			"upd.btn_open_wizard",
		} {
			val := app.TP(k)
			if val == "" || val == k {
				t.Fatalf("missing i18n translation for key %q in locale %q (got %q)", k, loc, val)
			}
		}
	}
	app.SetLanguage("en")
	tt.Advance(10 * time.Millisecond)

	svcMock := &mockWinServiceController{installed: true, running: true}
	app.WinServiceOps = svcMock
	app.RefreshMyDeskWindowsServiceStatus()

	upd := app.UpdaterState()
	upd.CheckConfigOverride = &updater.Config{
		APILatestURL: srv.URL + "/latest",
		Client:       srv.Client(),
		EnvOverride: &updater.RuntimeEnv{
			GOOS:           "windows",
			GOARCH:         "amd64",
			ExecutablePath: `E:\OriginalFolder\myterm\myterm.exe`,
			TargetDir:      `E:\OriginalFolder\myterm`,
			Method:         updater.InstallWinSetup,
			DirWritable:    true,
		},
	}

	var svcStoppedBeforeApply atomic.Bool
	var capturedDir atomic.Value
	var capturedInteractive atomic.Bool
	var quitDone atomic.Bool

	upd.ApplyUpdateOverride = func(_ context.Context, _ updater.DownloadedUpdate, opts updater.ApplyOptions) (updater.ApplyResult, error) {
		if !svcMock.QueryStatus().Running {
			svcStoppedBeforeApply.Store(true)
		}
		capturedDir.Store(opts.TargetInstallDir)
		capturedInteractive.Store(opts.InteractiveSetup)
		return updater.ApplyResult{ExternalAsync: true, Summary: "ok"}, nil
	}
	app.OnQuitConfirmedHook = func() { quitDone.Store(true) }

	app.CheckForUpdatesAsync(true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if upd.Result.Peek().Status == updater.StatusUpdateAvailable {
			break
		}
	}
	if gotOrig := upd.TargetInstallDir.Peek(); gotOrig != `E:\OriginalFolder\myterm` {
		t.Fatalf("expected TargetInstallDir to default strictly to original directory E:\\OriginalFolder\\myterm, got %q", gotOrig)
	}

	app.TriggerInAppUpdateDownload()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if upd.Downloaded.Peek() != nil && upd.RestartModalOpen.Peek() {
			break
		}
	}
	tt.Advance(25 * time.Millisecond)

	// Verify the Restart Modal renders the Windows directory controls & Setup Wizard button
	if !tt.HasText("Setup Wizard...") || !tt.HasText("Browse...") {
		t.Fatalf("expected Restart Modal on Windows Setup to render Browse... and Setup Wizard... controls")
	}

	// Simulate user choosing a custom directory and clicking "Setup Wizard..."
	upd.TargetInstallDir.Set(`F:\UserSelected\myterm`)
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click("Setup Wizard..."); err != nil {
		t.Fatalf("click Setup Wizard... failed: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if quitDone.Load() {
			break
		}
	}
	if !svcStoppedBeforeApply.Load() {
		t.Fatal("expected ExecuteInstallAndRestartUpdateWithMode to stop myterm-mydesk-svc BEFORE invoking ApplyUpdate")
	}
	if gotDir, _ := capturedDir.Load().(string); gotDir != `F:\UserSelected\myterm` {
		t.Fatalf("expected ApplyUpdate to receive user-selected directory F:\\UserSelected\\myterm, got %q", gotDir)
	}
	if !capturedInteractive.Load() {
		t.Fatal("expected clicking Setup Wizard... to pass InteractiveSetup=true")
	}
}
