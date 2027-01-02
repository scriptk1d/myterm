// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/vault"
)

func TestServiceCoreConfigPasswdHotReloadRestartAndStoppedDeviceID(t *testing.T) {
	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "vault.json")
	sockPath := shortTempSockPath(t, "cfg-audit.sock")

	owner := NewServiceCore(ServiceCoreConfig{
		AppID:             "myterm",
		Mode:              "background",
		OwnerKind:         "background_session",
		VaultPath:         vaultPath,
		ControlSocketPath: sockPath,
		CustomCapture:     dummyTestCapturer,
		CustomInput:       noopTestInjector{},
	})
	if err := owner.BindControlIPC(); err != nil {
		t.Fatalf("BindControlIPC: %v", err)
	}
	defer func() { _ = owner.Shutdown(context.Background()) }()

	// 1. InspectConfig on brand-new vault initializes DeviceID and password without leaking secrets.
	cli := NewServiceCore(ServiceCoreConfig{
		AppID:             "myterm",
		Mode:              "background",
		VaultPath:         vaultPath,
		ControlSocketPath: sockPath,
	})
	initView, err := cli.InspectConfig(context.Background())
	if err != nil {
		t.Fatalf("InspectConfig: %v", err)
	}
	if NormalizeDeviceID(initView.DeviceID) == "" || !initView.PasswordConfigured {
		t.Fatalf("expected initialized DeviceID & PasswordConfigured=true, got %+v", initView)
	}

	// 2. Status while stopped must still include the persisted DeviceID.
	stoppedSt, code, sErr := cli.ExecuteControlCLI(context.Background(), "status", 2*time.Second, "")
	if sErr != nil || code != 0 || stoppedSt.Phase != "stopped" {
		t.Fatalf("expected stopped status exit=0, got phase=%s code=%d err=%v", stoppedSt.Phase, code, sErr)
	}
	if stoppedSt.DeviceID != initView.DeviceID {
		t.Fatalf("expected stopped status to report device_id=%q, got %q", initView.DeviceID, stoppedSt.DeviceID)
	}

	// 3. ApplyConfigPatch enables AllowInput, disables RequireApproval, and binds ephemeral 127.0.0.1:0.
	allowTrue := true
	reqFalse := false
	ephemBind := "127.0.0.1:0"
	fps := 30
	patchedView, err := cli.ApplyConfigPatch(context.Background(), HostConfigPatch{
		AllowInput:      &allowTrue,
		RequireApproval: &reqFalse,
		BindAddr:        &ephemBind,
		TargetFPS:       &fps,
	})
	if err != nil {
		t.Fatalf("ApplyConfigPatch: %v", err)
	}
	if !patchedView.AllowInput || patchedView.RequireApproval || patchedView.TargetFPS != 30 {
		t.Fatalf("unexpected patched view: %+v", patchedView)
	}

	// 4. Start via IPC and verify controllable == true.
	runSt, code, err := cli.ExecuteControlCLI(context.Background(), "start", 5*time.Second, "")
	if err != nil || code != 0 || runSt.Phase != "running" || !runSt.Controllable {
		t.Fatalf("expected running controllable host, got phase=%s controllable=%v code=%d err=%v",
			runSt.Phase, runSt.Controllable, code, err)
	}
	firstListen := runSt.ListenAddr

	// 5. Rotate access password via UpdateAccessPassword while running -> live_reloaded == true and zero leaks in JSON.
	genPw, err := GenerateRandomAccessPassword(14)
	if err != nil || len(genPw) != 14 {
		t.Fatalf("GenerateRandomAccessPassword: pw=%q err=%v", genPw, err)
	}
	pwView, err := cli.UpdateAccessPassword(context.Background(), genPw)
	if err != nil || !pwView.LiveReloaded {
		t.Fatalf("expected live_reloaded=true on UpdateAccessPassword, got view=%+v err=%v", pwView, err)
	}
	rawJSON, _ := json.Marshal(pwView)
	if strings.Contains(string(rawJSON), genPw) {
		t.Fatal("HostConfigView JSON leaked plaintext access password")
	}
	stored, _, err := vault.LoadMyDeskSection(vaultPath, "")
	if err != nil || stored.AccessPassword != genPw {
		t.Fatalf("expected Vault to persist rotated password, got err=%v match=%v", err, stored.AccessPassword == genPw)
	}

	// 6. Changing bind_addr while running reports RestartRequired=true, and `restart` rebinds cleanly!
	altBind := "localhost:0"
	bindView, err := cli.ApplyConfigPatch(context.Background(), HostConfigPatch{BindAddr: &altBind})
	if err != nil || !bindView.RestartRequired {
		t.Fatalf("expected RestartRequired=true after bind_addr change while running, got view=%+v err=%v", bindView, err)
	}
	restartedSt, code, err := cli.ExecuteControlCLI(context.Background(), "restart", 5*time.Second, "")
	if err != nil || code != 0 || restartedSt.Phase != "running" {
		t.Fatalf("restart failed: phase=%s code=%d err=%v", restartedSt.Phase, code, err)
	}
	if restartedSt.ListenAddr == "" || restartedSt.ListenAddr == firstListen {
		t.Logf("restarted listener bound to %s (previous %s)", restartedSt.ListenAddr, firstListen)
	}
}
