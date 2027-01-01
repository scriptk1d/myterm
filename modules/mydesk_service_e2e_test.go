// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package modules_test

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"myterm/modules/mydesk"
	"myterm/modules/term"
	md "myterm/pkg/mydesk"
	"myterm/pkg/sysfallback"
	"myterm/pkg/vault"
	"myterm/pkg/wb"
)

func synthGreenDesktopFrame() (*image.RGBA, []byte, int, int, error) {
	img := image.NewRGBA(image.Rect(0, 0, 160, 120))
	for y := 0; y < 120; y++ {
		for x := 0; x < 160; x++ {
			img.SetRGBA(x, y, color.RGBA{R: 16, G: 185, B: 129, A: 255})
		}
	}
	return img, nil, 160, 120, nil
}

type noopE2EInjector struct{}

func (noopE2EInjector) MoveAndButton(int, int, uint8) error { return nil }
func (noopE2EInjector) Key(uint32, uint16, bool) error      { return nil }
func (noopE2EInjector) SpecialCombo(string) error           { return nil }
func (noopE2EInjector) SetClipboard(string) error           { return nil }
func (noopE2EInjector) GetClipboard() (string, error)       { return "", nil }
func (noopE2EInjector) Close() error                        { return nil }

func buildServiceTestAppSpec(storeDir string) wb.AppSpec {
	return wb.AppSpec{
		ID:       "myterm",
		Title:    "myterm",
		StoreDir: storeDir,
		Modules: []wb.Module{
			term.New(),
			mydesk.New(mydesk.WithCustomHostIO(synthGreenDesktopFrame, noopE2EInjector{})),
		},
	}
}

// TestHelperBackgroundProcess runs a real detached OS child process when `MYTERM_E2E_CHILD_MODE` is set.
func TestHelperBackgroundProcess(t *testing.T) {
	mode := os.Getenv("MYTERM_E2E_CHILD_MODE")
	if mode == "" {
		return
	}
	storeDir := os.Getenv("MYTERM_E2E_STORE_DIR")
	spec := buildServiceTestAppSpec(storeDir)
	switch mode {
	case "background_daemon":
		var out, errBuf bytes.Buffer
		_, code := wb.TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"--background", "--module", "mydesk"}, &out, &errBuf)
		os.Exit(code)
	case "service_run":
		var out, errBuf bytes.Buffer
		_, code := wb.TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "run", "mydesk", "--mode", "background"}, &out, &errBuf)
		os.Exit(code)
	}
}

func TestMyDeskIndependentServiceMultiProcessCLIGUIAttachAndCloseSurvivalE2E(t *testing.T) {
	tmpDir, err := os.MkdirTemp("/tmp", "mt-mp-e2e-*")
	if err != nil {
		tmpDir = t.TempDir()
	}
	defer os.RemoveAll(tmpDir)

	vaultPath := filepath.Join(tmpDir, "vault.json")
	sockPath := filepath.Join(tmpDir, "service.sock")
	t.Setenv("MYTERM_VAULT_PATH", vaultPath)
	t.Setenv("MYTERM_SERVICE_SOCK", sockPath)
	t.Setenv("MYTERM_HEADLESS_SERVICE_LOOP", "1")

	allowIn := true
	reqApproval := false
	const testPassword = "e2ee-multiprocess-pass-2027"
	_, err = vault.UpdateMyDeskSection(vaultPath, "", func(cur *vault.StoredMyDeskConfig) error {
		cur.BindAddr = "127.0.0.1:0"
		cur.AccessPassword = testPassword
		cur.AllowInput = &allowIn
		cur.RequireApproval = &reqApproval
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateMyDeskSection: %v", err)
	}

	// 1. Spawn a REAL separate OS process (`OwnerPID != os.Getpid()`) running `--background --module mydesk`.
	bgCmd := exec.Command(os.Args[0], "-test.run=^TestHelperBackgroundProcess$")
	sysfallback.HideSubprocessWindow(bgCmd)
	bgCmd.Env = append(os.Environ(),
		"MYTERM_E2E_CHILD_MODE=background_daemon",
		"MYTERM_E2E_STORE_DIR="+tmpDir,
		"MYTERM_VAULT_PATH="+vaultPath,
		"MYTERM_SERVICE_SOCK="+sockPath,
		"MYTERM_HEADLESS_SERVICE_LOOP=1",
	)
	if err := bgCmd.Start(); err != nil {
		t.Fatalf("start child background process: %v", err)
	}
	defer func() {
		if bgCmd.Process != nil {
			_ = bgCmd.Process.Kill()
			_ = bgCmd.Wait()
		}
	}()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			break
		}
		time.Sleep(35 * time.Millisecond)
	}

	spec := buildServiceTestAppSpec(tmpDir)

	// 2. Verify `--background` child process has distinct PID and starts in `stopped` phase (zero implicit listening).
	var out, errBuf bytes.Buffer
	_, code := wb.TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "status", "mydesk", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("service status failed (code=%d): %s", code, errBuf.String())
	}
	var st wb.ServiceStatus
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.Phase != wb.ServicePhaseStopped || st.Controllable || st.OwnerPID == os.Getpid() || st.OwnerPID != bgCmd.Process.Pid {
		t.Fatalf("expected stopped phase owned by child pid %d, got %+v", bgCmd.Process.Pid, st)
	}

	// 3. Start independent Host via `service start mydesk --json` -> child process transitions to `running` (`controllable=true`).
	out.Reset()
	errBuf.Reset()
	_, code = wb.TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "start", "mydesk", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("service start failed (code=%d): stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal start status: %v", err)
	}
	if st.Phase != wb.ServicePhaseRunning || !st.Controllable || st.ListenAddr == "" || st.OwnerPID != bgCmd.Process.Pid {
		t.Fatalf("expected running controllable status in child process, got %+v", st)
	}
	listenAddr := st.ListenAddr

	// 4. Boot full Workbench GUI Kernel in parent process:
	//    must attach to child process over authenticated local IPC without binding a second in-process listener!
	guiKernel, err := wb.NewKernel(spec)
	if err != nil {
		t.Fatalf("NewKernel: %v", err)
	}
	app := guiKernel.App
	if app.MyDeskUI == nil || !app.MyDeskUI.AttachedOwner.Peek() || !app.MyDeskUI.Running.Peek() {
		t.Fatalf("expected Workbench GUI to attach automatically to external Background child owner: attached=%v running=%v",
			app.MyDeskUI.AttachedOwner.Peek(), app.MyDeskUI.Running.Peek())
	}
	if app.MyDeskHost != nil && app.MyDeskHost.IsRunning() {
		t.Fatal("expected Workbench GUI NOT to start a duplicate embedded HostServer while attached to independent Background owner")
	}

	// 5. Connect real E2EE MyDesk Viewer client (`MRDP v1` X25519 + ChaCha20-Poly1305) to the child background owner!
	hostStr, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%s): %v", listenAddr, err)
	}
	portNum, _ := strconv.Atoi(portStr)
	cli, err := md.DialClient(context.Background(), md.ClientConfig{
		Host:      hostStr,
		Port:      portNum,
		Password:  testPassword,
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("mydesk.DialClient against child Background Host failed: %v", err)
	}
	defer func() { _ = cli.Close() }()

	gotFrame := false
	fDeadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(fDeadline) {
		w, h := cli.Resolution()
		if cli.FrameSeq() > 0 && w == 160 && h == 120 {
			gotFrame = true
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !gotFrame {
		t.Fatal("timed out waiting for E2EE desktop frame from child Background Host")
	}

	// 6. Close/shutdown the Workbench GUI (`guiKernel.Shutdown()`):
	//    Child Background Host OS process MUST remain alive and controllable!
	guiKernel.Shutdown()

	out.Reset()
	errBuf.Reset()
	_, code = wb.TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "status", "mydesk", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("service status after GUI close failed (code=%d): %s", code, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Phase != wb.ServicePhaseRunning || !st.Controllable || st.ListenAddr != listenAddr || st.OwnerPID != bgCmd.Process.Pid {
		t.Fatalf("expected child Background Host to survive Workbench GUI shutdown, got %+v", st)
	}

	// 7. Explicit `service stop mydesk --json` stops remote control cleanly without crashing child daemon.
	_ = cli.Close()
	out.Reset()
	errBuf.Reset()
	_, code = wb.TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "stop", "mydesk", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("service stop failed (code=%d): %s", code, errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Phase != wb.ServicePhaseStopped || st.Controllable {
		t.Fatalf("expected stopped phase after service stop, got %+v", st)
	}
}
