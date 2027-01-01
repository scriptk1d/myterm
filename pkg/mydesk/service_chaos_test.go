// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"encoding/json"
	"errors"
	"image"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/vault"
)

func dummyTestCapturer() (*image.RGBA, []byte, int, int, error) {
	img := image.NewRGBA(image.Rect(0, 0, 64, 64))
	return img, nil, 64, 64, nil
}

type noopTestInjector struct{}

func (noopTestInjector) MoveAndButton(int, int, uint8) error { return nil }
func (noopTestInjector) Key(uint32, uint16, bool) error      { return nil }
func (noopTestInjector) SpecialCombo(string) error           { return nil }
func (noopTestInjector) SetClipboard(string) error           { return nil }
func (noopTestInjector) GetClipboard() (string, error)       { return "", nil }
func (noopTestInjector) Close() error                        { return nil }

func shortTempSockPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "mt-ipc-*")
	if err != nil {
		dir = t.TempDir()
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, name)
}

func TestServiceCoreIdleStandbyZeroImplicitListeningAndZeroSecretLeakage(t *testing.T) {
	vp := filepath.Join(t.TempDir(), "vault.json")
	allowIn := true
	_, err := vault.UpdateMyDeskSection(vp, "", func(cur *vault.StoredMyDeskConfig) error {
		cur.BindAddr = "127.0.0.1:0"
		cur.AccessPassword = "super-secret-pass-9911"
		cur.RelayToken = "super-secret-relay-tok-8822"
		cur.WaylandRestoreToken = "super-secret-wayland-tok-7733"
		cur.AllowInput = &allowIn
		return nil
	})
	if err != nil {
		t.Fatalf("seed vault: %v", err)
	}

	sock := shortTempSockPath(t, "idle.sock")
	core := NewServiceCore(ServiceCoreConfig{
		AppID:             "myterm",
		Mode:              "background",
		OwnerKind:         "background_session",
		VaultPath:         vp,
		ControlSocketPath: sock,
		CustomCapture:     dummyTestCapturer,
		CustomInput:       noopTestInjector{},
	})
	if err := core.BindControlIPC(); err != nil {
		t.Fatalf("BindControlIPC: %v", err)
	}
	defer func() { _ = core.Shutdown(context.Background()) }()

	// Idle `--background` assembly must stay in `stopped` without opening any HostServer listener.
	resp, err := CallControlIPC(context.Background(), sock, ControlIPCRequest{Method: "status"})
	if err != nil {
		t.Fatalf("CallControlIPC(status): %v", err)
	}
	if resp.Status.Phase != "stopped" || resp.Status.Controllable || core.Host().IsRunning() {
		t.Fatalf("expected idle stopped state with zero listener, got %+v running=%v", resp.Status, core.Host().IsRunning())
	}

	// Start via IPC and verify zero secrets ever appear in serialized JSON status/IPC responses.
	startResp, err := CallControlIPC(context.Background(), sock, ControlIPCRequest{Method: "start", WaitTimeoutMs: 5000})
	if err != nil || !startResp.OK {
		t.Fatalf("CallControlIPC(start): err=%v resp=%+v", err, startResp)
	}
	if startResp.Status.Phase != "running" || !startResp.Status.Controllable || startResp.Status.ViewOnly {
		t.Fatalf("expected running controllable host, got %+v", startResp.Status)
	}
	rawJSON, _ := json.Marshal(startResp)
	jsonStr := string(rawJSON)
	for _, secret := range []string{"super-secret-pass-9911", "super-secret-relay-tok-8822", "super-secret-wayland-tok-7733"} {
		if strings.Contains(jsonStr, secret) {
			t.Fatalf("SECURITY VIOLATION: secret %q leaked into ControlIPC JSON payload: %s", secret, jsonStr)
		}
	}
}

func TestServiceCoreChaosOutOfOrderAuthorizingTimeoutConcurrentBurstAndMidFlightStop(t *testing.T) {
	vp := filepath.Join(t.TempDir(), "vault.json")
	allowIn := true
	_, _ = vault.UpdateMyDeskSection(vp, "", func(cur *vault.StoredMyDeskConfig) error {
		cur.BindAddr = "127.0.0.1:0"
		cur.AllowInput = &allowIn
		return nil
	})

	gateCh := make(chan struct{})
	var prepCalls atomic.Int32

	core := NewServiceCore(ServiceCoreConfig{
		AppID:             "myterm",
		Mode:              "background",
		VaultPath:         vp,
		ControlSocketPath: shortTempSockPath(t, "chaos.sock"),
		CustomCapture:     dummyTestCapturer,
		CustomInput:       noopTestInjector{},
		CustomPrepareHook: func(ctx context.Context) error {
			prepCalls.Add(1)
			select {
			case <-gateCh:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	defer func() { _ = core.Shutdown(context.Background()) }()

	// 1. Start with short waitTimeout while OS/Portal authorization dialog is open -> ExitCode=10, phase=authorizing, 0 listeners open.
	st, err := core.Start(context.Background(), 60*time.Millisecond, "")
	var hse *HostStartError
	if !errors.As(err, &hse) || hse.ExitCode != 10 || hse.ReasonCode != "ERR_AUTHORIZING_PENDING" {
		t.Fatalf("expected ExitCode=10 ERR_AUTHORIZING_PENDING, got err=%v st=%+v", err, st)
	}
	if st.Phase != "authorizing" || st.Controllable || core.Host().IsRunning() {
		t.Fatalf("expected phase=authorizing with 0 network listeners before grant, got st=%+v running=%v", st, core.Host().IsRunning())
	}

	// 2. Fire 8 concurrent Start + Status calls while still authorizing -> must coalesce onto single prepare call.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_, _ = core.Start(context.Background(), 20*time.Millisecond, "")
			} else {
				_ = core.Status()
			}
		}(i)
	}
	wg.Wait()
	if got := prepCalls.Load(); got != 1 {
		t.Fatalf("expected concurrent Start bursts to coalesce into 1 prepare call, got %d", got)
	}

	// 3. Out-of-order mid-flight Stop() while authorizing dialog is still open -> must cancel immediately (<250ms) and settle in stopped!
	stopT0 := time.Now()
	stoppedSt, stopErr := core.Stop(context.Background())
	if stopErr != nil || stoppedSt.Phase != "stopped" || core.Host().IsRunning() {
		t.Fatalf("mid-flight Stop failed: err=%v st=%+v", stopErr, stoppedSt)
	}
	if elapsed := time.Since(stopT0); elapsed > 500*time.Millisecond {
		t.Fatalf("mid-flight Stop took too long (%v); CancelPendingPrepare did not abort promptly", elapsed)
	}

	// 4. Subsequent Start after mid-flight cancel must recover cleanly once portal grant succeeds.
	close(gateCh)
	runSt, runErr := core.Start(context.Background(), 3*time.Second, "")
	if runErr != nil || runSt.Phase != "running" || !runSt.Controllable {
		t.Fatalf("recovery Start after mid-flight Stop failed: err=%v st=%+v", runErr, runSt)
	}

	// 5. Idempotent duplicate Start and duplicate Stop.
	addr1 := runSt.ListenAddr
	runSt2, runErr2 := core.Start(context.Background(), time.Second, "")
	if runErr2 != nil || runSt2.ListenAddr != addr1 {
		t.Fatalf("duplicate Start was not idempotent: addr1=%s addr2=%s err=%v", addr1, runSt2.ListenAddr, runErr2)
	}
	_, _ = core.Stop(context.Background())
	stAfter2ndStop, err2ndStop := core.Stop(context.Background())
	if err2ndStop != nil || stAfter2ndStop.Phase != "stopped" {
		t.Fatalf("duplicate Stop was not idempotent: st=%+v err=%v", stAfter2ndStop, err2ndStop)
	}
}

func TestControlIPCSecurityPeerUIDAllowlistAndOwnerConflict(t *testing.T) {
	vp := filepath.Join(t.TempDir(), "vault.json")
	sock := shortTempSockPath(t, "sec.sock")
	core := NewServiceCore(ServiceCoreConfig{
		AppID:             "myterm",
		VaultPath:         vp,
		ControlSocketPath: sock,
		CustomCapture:     dummyTestCapturer,
		CustomInput:       noopTestInjector{},
	})
	if err := core.BindControlIPC(); err != nil {
		t.Fatalf("BindControlIPC: %v", err)
	}
	defer func() { _ = core.Shutdown(context.Background()) }()

	// Verify 0600 socket permissions on Unix.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(sock)
		if err != nil {
			t.Fatalf("stat control socket: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 control socket permissions, got %04o", perm)
		}
	}

	// Verify forbidden methods ("approve_viewer", "exec", "shell") are rejected over local IPC.
	for _, badMethod := range []string{"approve_viewer", "exec", "shell", "eval"} {
		resp, err := CallControlIPC(context.Background(), sock, ControlIPCRequest{Method: badMethod})
		if err != nil {
			t.Fatalf("CallControlIPC(%s): %v", badMethod, err)
		}
		if resp.OK || resp.ReasonCode != "ERR_FORBIDDEN_METHOD" || resp.ExitCode != 11 {
			t.Fatalf("expected ERR_FORBIDDEN_METHOD exit 11 for %q, got %+v", badMethod, resp)
		}
	}

	// Verify cross-UID peer credential rejection via SO_PEERCRED / LOCAL_PEERCRED.
	core.mu.Lock()
	ipcSrv := core.ipcSrv
	core.mu.Unlock()
	foreignUID := uint32(os.Getuid() + 9999)
	ipcSrv.mu.Lock()
	ipcSrv.expectedUIDForUT = &foreignUID
	ipcSrv.mu.Unlock()

	unauthResp, err := CallControlIPC(context.Background(), sock, ControlIPCRequest{Method: "status"})
	if err != nil {
		t.Fatalf("CallControlIPC cross-UID test: %v", err)
	}
	if unauthResp.OK || unauthResp.ExitCode != 11 || unauthResp.ReasonCode != "ERR_PERMISSION_DENIED" {
		t.Fatalf("expected cross-UID peer to be rejected with ERR_PERMISSION_DENIED (11), got %+v", unauthResp)
	}

	ipcSrv.mu.Lock()
	ipcSrv.expectedUIDForUT = nil
	ipcSrv.mu.Unlock()
}

func TestServiceCorePolicyGatesLockedVaultBindConflictBlockRecoveryAndRevocation(t *testing.T) {
	// 1. Locked Encrypted Vault -> ExitCode 13 ERR_VAULT_LOCKED before opening any port.
	lockedVault := filepath.Join(t.TempDir(), "locked_vault.json")
	if err := vault.SaveWithOptions(lockedVault, "correct-horse-battery", 10_000, vault.Payload{
		MyDesk: &vault.StoredMyDeskConfig{BindAddr: "127.0.0.1:0", AccessPassword: "pw1"},
	}); err != nil {
		t.Fatalf("Save encrypted vault: %v", err)
	}
	lockedCore := NewServiceCore(ServiceCoreConfig{
		VaultPath:         lockedVault,
		ControlSocketPath: shortTempSockPath(t, "locked.sock"),
		CustomCapture:     dummyTestCapturer,
		CustomInput:       noopTestInjector{},
	})
	stLocked, errLocked := lockedCore.Start(context.Background(), 3*time.Second, "")
	var hse *HostStartError
	if !errors.As(errLocked, &hse) || hse.ExitCode != 13 || stLocked.ReasonCode != "ERR_VAULT_LOCKED" {
		t.Fatalf("expected ExitCode=13 ERR_VAULT_LOCKED, got err=%v st=%+v", errLocked, stLocked)
	}

	// 2. TCP Bind Collision -> ExitCode 12 ERR_BIND_CONFLICT with clean rollback.
	occupiedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupiedLn.Close()

	conflictVault := filepath.Join(t.TempDir(), "conflict_vault.json")
	_, _ = vault.UpdateMyDeskSection(conflictVault, "", func(cur *vault.StoredMyDeskConfig) error {
		cur.BindAddr = occupiedLn.Addr().String()
		return nil
	})
	conflictCore := NewServiceCore(ServiceCoreConfig{
		VaultPath:         conflictVault,
		ControlSocketPath: shortTempSockPath(t, "conflict.sock"),
		CustomCapture:     dummyTestCapturer,
		CustomInput:       noopTestInjector{},
	})
	stConf, errConf := conflictCore.Start(context.Background(), 3*time.Second, "")
	if !errors.As(errConf, &hse) || hse.ExitCode != 12 || stConf.ReasonCode != "ERR_BIND_CONFLICT" || stConf.Phase != "failed" {
		t.Fatalf("expected ExitCode=12 ERR_BIND_CONFLICT phase=failed, got err=%v st=%+v", errConf, stConf)
	}

	// 3. View-Only vs Controllable + Live Lock-Screen Block/Unblock + Portal Revocation.
	dynVault := filepath.Join(t.TempDir(), "dyn_vault.json")
	allowIn := false
	_, _ = vault.UpdateMyDeskSection(dynVault, "", func(cur *vault.StoredMyDeskConfig) error {
		cur.BindAddr = "127.0.0.1:0"
		cur.AllowInput = &allowIn
		return nil
	})
	var screenLocked atomic.Bool
	dynCore := NewServiceCore(ServiceCoreConfig{
		VaultPath:         dynVault,
		ControlSocketPath: shortTempSockPath(t, "dyn.sock"),
		CustomCapture:     dummyTestCapturer,
		CustomInput:       noopTestInjector{},
		CustomSessionHealthProbe: func(_ PlatformSessionInfo) (bool, string, string) {
			if screenLocked.Load() {
				return true, "MACOS_SCREEN_LOCKED", "screen locked"
			}
			return false, "", ""
		},
	})
	defer func() { _ = dynCore.Shutdown(context.Background()) }()

	stVO, errVO := dynCore.Start(context.Background(), 3*time.Second, "")
	if errVO != nil || stVO.Phase != "running" || !stVO.ViewOnly || stVO.Controllable {
		t.Fatalf("view-only session must report phase=running view_only=true controllable=false, got %+v err=%v", stVO, errVO)
	}

	// Enable input live, then simulate screen lock -> must transition to `blocked` (`controllable=false`), then unlock -> `running` (`controllable=true`).
	dynCore.Host().SetAllowInput(true)
	if stCtrl := dynCore.Status(); !stCtrl.Controllable || stCtrl.ViewOnly {
		t.Fatalf("expected controllable=true after SetAllowInput(true), got %+v", stCtrl)
	}

	screenLocked.Store(true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if dynCore.Status().Phase == "blocked" {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if stBlk := dynCore.Status(); stBlk.Phase != "blocked" || stBlk.Controllable || stBlk.ReasonCode != "MACOS_SCREEN_LOCKED" {
		t.Fatalf("expected blocked MACOS_SCREEN_LOCKED controllable=false, got %+v", stBlk)
	}

	screenLocked.Store(false)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if dynCore.Status().Phase == "running" {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if stUnblk := dynCore.Status(); stUnblk.Phase != "running" || !stUnblk.Controllable {
		t.Fatalf("expected automatic recovery to running controllable=true on unlock, got %+v", stUnblk)
	}

	// Simulate Wayland compositor Session::Closed revocation -> must immediately stop listener and report ERR_SESSION_REVOKED.
	dynCore.Host().handleOSPortalRevocation()
	stRev := dynCore.Status()
	if stRev.Phase != "blocked" || stRev.Controllable || stRev.ReasonCode != "ERR_SESSION_REVOKED" || dynCore.Host().IsRunning() {
		t.Fatalf("expected immediate stop and ERR_SESSION_REVOKED on portal revocation, got st=%+v running=%v", stRev, dynCore.Host().IsRunning())
	}
}

func TestSealedServiceHostFileConfigZeroPlaintextSecretsAndLegacyMigration(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "mydesk_service.json")
	orig := ServiceHostFileConfig{
		BindAddr:               "0.0.0.0:21119",
		DeviceID:               "321-654-987",
		AccessPassword:         "ultra-secret-svc-pw-4455",
		RelayAddr:              "relay.example.com:21118",
		RelayToken:             "ultra-secret-svc-tok-6677",
		AllowInput:             true,
		RequireApproval:        true,
		AllowViewOnlyDowngrade: false,
		PreferUDPP2P:           true,
		TargetFPS:              60,
	}
	if err := SaveMyDeskServiceConfigFile(cfgPath, orig); err != nil {
		t.Fatalf("SaveMyDeskServiceConfigFile: %v", err)
	}

	rawBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	rawDisk := string(rawBytes)
	if strings.Contains(rawDisk, "ultra-secret-svc-pw-4455") || strings.Contains(rawDisk, "ultra-secret-svc-tok-6677") {
		t.Fatalf("SECURITY VIOLATION: plaintext secret persisted in mydesk_service.json:\n%s", rawDisk)
	}

	loaded, err := LoadMyDeskServiceConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadMyDeskServiceConfigFile: %v", err)
	}
	if loaded.AccessPassword != "ultra-secret-svc-pw-4455" || loaded.RelayToken != "ultra-secret-svc-tok-6677" {
		t.Fatalf("unsealed fields mismatch: pw=%q tok=%q", loaded.AccessPassword, loaded.RelayToken)
	}

	// Verify legacy plaintext migration re-seals on load.
	legacyPath := filepath.Join(t.TempDir(), "legacy_service.json")
	legacyJSON := `{"bind_addr":"0.0.0.0:21119","device_id":"111-222-333","access_password":"legacy-plain-pw","relay_token":"legacy-plain-tok"}`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	migrated, err := LoadMyDeskServiceConfigFile(legacyPath)
	if err != nil || migrated.AccessPassword != "legacy-plain-pw" {
		t.Fatalf("legacy load failed: err=%v pw=%q", err, migrated.AccessPassword)
	}
	afterDisk, _ := os.ReadFile(legacyPath)
	if strings.Contains(string(afterDisk), "legacy-plain-pw") || strings.Contains(string(afterDisk), "legacy-plain-tok") {
		t.Fatalf("expected legacy plaintext config to be rewritten sealed on load, got:\n%s", string(afterDisk))
	}
}

func TestLinuxWaylandSilentFallbackBlockedAndSessionDiscoveryGuards(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-specific Wayland/X11 session & input fallback tests")
	}

	// 1. Block silent fallback to XWayland XTEST or ydotool/xdotool/wtype under native Wayland when portal input is ungranted.
	t.Setenv("XDG_SESSION_TYPE", "wayland")
	t.Setenv("WAYLAND_DISPLAY", "wayland-test-0")
	inj := NewOSInputInjector("")
	defer func() { _ = inj.Close() }()

	if err := inj.MoveAndButton(100, 100, 1); !errors.Is(err, ErrWaylandInputNotGranted) {
		t.Fatalf("expected MoveAndButton to block silent XWayland/uinput fallback with ErrWaylandInputNotGranted, got %v", err)
	}
	if err := inj.Key(0x61, 30, true); !errors.Is(err, ErrWaylandInputNotGranted) {
		t.Fatalf("expected Key to block silent XWayland/uinput fallback with ErrWaylandInputNotGranted, got %v", err)
	}

	// 2. Root execution guard (`euid == 0`).
	t.Setenv("MYTERM_TEST_FORCE_EUID_ZERO", "1")
	_, rootErr := ResolveTargetGraphicalSession("")
	var hse *HostStartError
	if !errors.As(rootErr, &hse) || hse.ExitCode != 11 || hse.ReasonCode != "ERR_ROOT_FORBIDDEN" {
		t.Fatalf("expected ERR_ROOT_FORBIDDEN (11), got %v", rootErr)
	}
	t.Setenv("MYTERM_TEST_FORCE_EUID_ZERO", "")

	// 3. Multi-X11 session parsing for loginctl ambiguity check.
	listOut := "2 1000 alice seat0 tty2\n5 1000 alice seat1 tty5\n9 1001 bob seat0 tty9\n"
	props := map[string]string{
		"2": "Type=x11\nState=active\nActive=yes\nDisplay=:0\nDesktop=XFCE\n",
		"5": "Type=x11\nState=active\nActive=yes\nDisplay=:1\nDesktop=KDE\n",
		"9": "Type=x11\nState=active\nActive=yes\nDisplay=:2\nDesktop=GNOME\n",
	}
	parsed := ParseLoginctlSessionsForTest(1000, listOut, props)
	if len(parsed) != 2 || parsed[0].Display != ":0" || parsed[1].Display != ":1" {
		t.Fatalf("unexpected parsed loginctl sessions: %+v", parsed)
	}
}
