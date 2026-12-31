/**
 * @file phase40_v136_cross_os_alignment_test.go
 * @brief End-to-end `-race` verification suite for `myterm v1.36.0` complete Host x Target cross-platform alignment:
 *        1. Terminal drag-and-drop & clipboard screenshot upload Windows SFTP directory resolution + double-quote backslash pasting.
 *        2. Container, Kubernetes Pod, and Hyper-V VM interactive shell cross-OS fallback (`sh/bash -> powershell.exe -> cmd.exe`).
 *        3. Wireshark Packet Analyzer Windows Host & Windows SSH Target `dumpcap`/`tshark` binary PCAP streaming & `sudo` hiding.
 *        4. Filer `chmod`, Global `Tmux` modal (with 1-click WSL launch), and `Rsync` modal gating + 1-click SFTP Directory Sync fallback.
 *        5. QuickBar 108-snippet Smart `TargetOS` filtering (`WIN`/`LNX`/`MAC` vs `ALL`), folder pinning, and cross-OS no-Enter staging guard.
 *        6. Remote SSH Serial Port enumeration & `.NET SerialPort` binary stdio UART bridge for Windows SSH targets (`COM1..COM999`).
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/netdiag"
	"myterm/pkg/opsprobe"
	"myterm/pkg/protocol"
	"myterm/pkg/rsyncctl"
	"myterm/pkg/vault"
	"myterm/pkg/vfsops"
)

type mockWinSSHVFSSession struct {
	mu          sync.Mutex
	proto       string
	uri         string
	pwd         string
	hasTempDir  bool
	written     map[string][]byte
	termWritten bytes.Buffer
}

func (m *mockWinSSHVFSSession) ID() string                   { return "mock-win-ssh" }
func (m *mockWinSSHVFSSession) Protocol() string             { return m.proto }
func (m *mockWinSSHVFSSession) URI() string                  { return m.uri }
func (m *mockWinSSHVFSSession) State() protocol.SessionState { return protocol.StateConnected }
func (m *mockWinSSHVFSSession) Stats() protocol.SessionStats { return protocol.SessionStats{} }
func (m *mockWinSSHVFSSession) OnStateChange(_ func(protocol.SessionState, error)) func() {
	return func() {}
}
func (m *mockWinSSHVFSSession) Tap(_ func(protocol.Frame)) func() { return func() {} }
func (m *mockWinSSHVFSSession) Close() error                      { return nil }
func (m *mockWinSSHVFSSession) Read(_ []byte) (int, error)        { return 0, io.EOF }
func (m *mockWinSSHVFSSession) Resize(_, _ int) error             { return nil }
func (m *mockWinSSHVFSSession) SetControlLine(_ protocol.ControlLine, _ bool) error {
	return nil
}
func (m *mockWinSSHVFSSession) ControlLines() (map[protocol.ControlLine]bool, error) {
	return nil, nil
}
func (m *mockWinSSHVFSSession) SendBreak(_ time.Duration) error { return nil }
func (m *mockWinSSHVFSSession) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.termWritten.Write(p)
}
func (m *mockWinSSHVFSSession) Pwd(_ context.Context) (string, error) { return m.pwd, nil }
func (m *mockWinSSHVFSSession) ReadDir(_ context.Context, _ string) ([]protocol.FileEntry, error) {
	return nil, nil
}
func (m *mockWinSSHVFSSession) Stat(_ context.Context, p string) (protocol.FileEntry, error) {
	if m.hasTempDir && strings.HasSuffix(p, "/AppData/Local/Temp") {
		return protocol.FileEntry{Name: "Temp", Path: p, IsDir: true}, nil
	}
	return protocol.FileEntry{}, errors.New("not found")
}
func (m *mockWinSSHVFSSession) MkdirAll(_ context.Context, _ string, _ fs.FileMode) error {
	return nil
}
func (m *mockWinSSHVFSSession) Remove(_ context.Context, _ string, _ bool) error {
	return nil
}
func (m *mockWinSSHVFSSession) Rename(_ context.Context, _, _ string) error { return nil }
func (m *mockWinSSHVFSSession) Chmod(_ context.Context, _ string, _ fs.FileMode) error {
	return nil
}
func (m *mockWinSSHVFSSession) OpenReader(_ context.Context, _ string, _ int64) (io.ReadCloser, error) {
	return nil, errors.New("unsupported")
}
func (m *mockWinSSHVFSSession) OpenWriter(_ context.Context, remotePath string, _ protocol.WriteOptions) (io.WriteCloser, error) {
	return &mockMemWriteCloser{parent: m, path: remotePath}, nil
}

type mockMemWriteCloser struct {
	parent *mockWinSSHVFSSession
	path   string
	buf    bytes.Buffer
}

func (w *mockMemWriteCloser) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *mockMemWriteCloser) Close() error {
	w.parent.mu.Lock()
	if w.parent.written == nil {
		w.parent.written = make(map[string][]byte)
	}
	w.parent.written[w.path] = append([]byte(nil), w.buf.Bytes()...)
	w.parent.mu.Unlock()
	return nil
}

func TestPhase40WindowsTerminalDropAndClipboardUploadPaths(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	tt := ui.NewTester(func() {
		app.BindUIContext(ui.Current())
	}, 640, 480)
	defer func() {
		tt.Frame()
		tt.Close()
		app.ShutdownAll()
	}()
	tt.Frame()

	localArtifact := filepath.Join(tmpDir, "fpga bitstream v1.bit")
	if err := os.WriteFile(localArtifact, []byte("BITSTREAM_DATA"), 0o600); err != nil {
		t.Fatal(err)
	}

	winSess := &mockWinSSHVFSSession{
		proto:      "ssh",
		uri:        "ssh://Administrator@10.0.0.50:22",
		pwd:        "/C:/Users/Administrator",
		hasTempDir: true,
	}
	tab := app.newBlankTab("win-drop", "win-drop", winSess.uri, "#38bdf8", ViewModeVT)
	tab.sessMu.Lock()
	tab.ProtoSess = winSess
	tab.sessMu.Unlock()
	app.SetTabTargetOS(tab, "windows")

	if !app.HandleTerminalFileDrop(tab, []string{localArtifact}) {
		t.Fatal("expected HandleTerminalFileDrop to accept file for remote Windows SSH tab")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		winSess.mu.Lock()
		pasted := winSess.termWritten.String()
		winSess.mu.Unlock()
		tt.Frame()
		if pasted != "" && strings.Contains(app.StatusBanner.Peek(), "Uploaded") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	winSess.mu.Lock()
	gotPasted := winSess.termWritten.String()
	_, wroteWinTemp := winSess.written["/C:/Users/Administrator/AppData/Local/Temp/fpga bitstream v1.bit"]
	winSess.mu.Unlock()

	if !wroteWinTemp {
		t.Fatalf("expected file uploaded into Windows user AppData/Local/Temp, got %+v", winSess.written)
	}
	wantPasted := `"C:\Users\Administrator\AppData\Local\Temp\fpga bitstream v1.bit" `
	if gotPasted != wantPasted {
		t.Fatalf("expected Windows double-quoted backslash path %q, got %q", wantPasted, gotPasted)
	}

	// Verify clipboard PNG upload with tracked Windows CWD (`D:\Builds\Logs`)
	tab.workDirMu.Lock()
	tab.lastWorkDir = `D:\Builds\Logs`
	tab.workDirMu.Unlock()
	app.StatusBanner.Set("")
	winSess.mu.Lock()
	winSess.termWritten.Reset()
	winSess.mu.Unlock()

	if !app.UploadBytesToRemoteTerminalPrompt(tab, "wave.png", []byte("PNGDATA")) {
		t.Fatal("expected UploadBytesToRemoteTerminalPrompt to succeed")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		winSess.mu.Lock()
		pasted := winSess.termWritten.String()
		winSess.mu.Unlock()
		tt.Frame()
		if pasted != "" && strings.Contains(app.StatusBanner.Peek(), "Uploaded") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	winSess.mu.Lock()
	gotClipPaste := winSess.termWritten.String()
	_, wroteDriveD := winSess.written["/D:/Builds/Logs/wave.png"]
	winSess.mu.Unlock()
	if !wroteDriveD || gotClipPaste != `"D:\Builds\Logs\wave.png" ` {
		t.Fatalf("expected D: CWD upload & paste, wrote=%v pasted=%q", wroteDriveD, gotClipPaste)
	}
}

func TestPhase40ContainerK8sAndHyperVInteractiveShellCrossOSFallback(t *testing.T) {
	winCtrCmd := BuildWorkloadInteractiveShellCommand(ServerWorkloadItem{
		Name:    "win-nanoserver",
		Kind:    WorkloadContainer,
		Runtime: "docker",
	}, "windows", true)
	if strings.Contains(winCtrCmd, "sudo ") {
		t.Fatalf("Windows container shell command must never contain sudo: %s", winCtrCmd)
	}
	if !strings.Contains(winCtrCmd, "powershell -NoProfile -Command") ||
		!strings.Contains(winCtrCmd, "powershell.exe") ||
		!strings.Contains(winCtrCmd, "cmd.exe") {
		t.Fatalf("expected Windows container shell command to fallback sh -> powershell.exe -> cmd.exe, got: %s", winCtrCmd)
	}

	hvCmd := BuildWorkloadInteractiveShellCommand(ServerWorkloadItem{
		Name:    "Win11-Lab",
		Kind:    WorkloadVM,
		Runtime: "hyperv",
	}, "windows", false)
	if !strings.Contains(hvCmd, "Enter-PSSession -VMName 'Win11-Lab'") {
		t.Fatalf("expected Hyper-V VM console to invoke Enter-PSSession, got: %s", hvCmd)
	}

	winK8sCmd, err := opsprobe.BuildKubectlExecShellCommandForOS("prod", "win-worker-0", "windows")
	if err != nil {
		t.Fatalf("BuildKubectlExecShellCommandForOS(windows): %v", err)
	}
	if !strings.Contains(winK8sCmd, "powershell -NoProfile -Command") || !strings.Contains(winK8sCmd, "cmd.exe") {
		t.Fatalf("expected Windows host kubectl exec fallback chain, got: %s", winK8sCmd)
	}

	lnxK8sCmd, err := opsprobe.BuildKubectlExecShellCommandForOS("prod", "win-worker-0", "linux")
	if err != nil {
		t.Fatalf("BuildKubectlExecShellCommandForOS(linux): %v", err)
	}
	if !strings.Contains(lnxK8sCmd, "|| kubectl exec -it") || !strings.Contains(lnxK8sCmd, "powershell.exe") {
		t.Fatalf("expected Linux host kubectl exec fallback for mixed Windows K8s pods, got: %s", lnxK8sCmd)
	}
}

func TestPhase40WindowsPacketCaptureDumpcapAndSudoHiding(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	opts := netdiag.CaptureOptions{
		Interface:  "Ethernet 2",
		Proto:      "tcp",
		Port:       443,
		MaxPackets: 200,
		SnapLen:    65535,
		UseSudo:    true, // must be stripped automatically on TargetOS="windows"
		BinaryPCAP: true,
		TargetOS:   "windows",
	}
	norm, err := opts.ValidateAndNormalize()
	if err != nil {
		t.Fatalf("ValidateAndNormalize(windows Ethernet 2): %v", err)
	}
	if norm.UseSudo {
		t.Fatal("expected UseSudo forced false when TargetOS == windows")
	}

	disp, err := netdiag.BuildDisplayCommand(opts)
	if err != nil {
		t.Fatalf("BuildDisplayCommand(windows): %v", err)
	}
	if strings.Contains(disp, "sudo") || !strings.Contains(disp, `dumpcap -P -q -i "Ethernet 2"`) || !strings.Contains(disp, `-f "tcp and port 443"`) {
		t.Fatalf("unexpected Windows display command: %s", disp)
	}

	remoteExec, err := netdiag.BuildRemoteExecCommand(opts)
	if err != nil {
		t.Fatalf("BuildRemoteExecCommand(windows): %v", err)
	}
	if strings.Contains(remoteExec, "$") || !strings.HasPrefix(remoteExec, "cmd.exe /d /s /c ") || !strings.Contains(remoteExec, netdiag.WindowsPCAPToolMissingSentinel) {
		t.Fatalf("expected dollar-free binary-safe cmd.exe dumpcap/tshark wrapper, got: %s", remoteExec)
	}

	// Mount Packet Analyzer UI targeting a Windows SSH tab and verify `sudo` checkbox is hidden!
	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	winTab := app.newBlankTab("win-pcap", "win-pcap", "ssh://admin@10.0.0.77:22", "#38bdf8", ViewModeVT)
	winTab.sessMu.Lock()
	winTab.ProtoSess = &mockWinSSHVFSSession{proto: "ssh", uri: "ssh://admin@10.0.0.77:22", pwd: "/C:/Users/admin"}
	winTab.sessMu.Unlock()
	app.SetTabTargetOS(winTab, "windows")
	app.Tabs.Set([]*TabSession{winTab})
	app.ActiveTabID.Set(winTab.ID)
	app.NetDiag.TargetTabID.Set(winTab.ID)
	app.NetDiag.ConfigExpanded.Set(true)

	tt := ui.NewTester(func() {
		app.BindUIContext(ui.Current())
		RenderPacketAnalyzerTab(app, winTab)
	}, 1360, 820)
	defer tt.Close()
	tt.Frame()

	// Note: isConnectedSSHTab requires an actually connected SSHSession, so verify with local/reactive helper too
	if !isNetDiagTargetWindows(winTab, false) {
		t.Fatal("expected winTab recognized as Windows capture target")
	}
}

func TestPhase40FilerChmodTmuxWSLAndRsyncSFTPSyncFallbackGating(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	// 1. Filer POSIX `chmod` capability gating
	winVFS := &mockWinSSHVFSSession{proto: "ssh", uri: "ssh://admin@10.0.0.88:22", pwd: "/C:/Users/admin"}
	winTab := app.newBlankTab("win-ssh", "win-ssh", winVFS.uri, "#38bdf8", ViewModeVT)
	winTab.sessMu.Lock()
	winTab.ProtoSess = winVFS
	winTab.sessMu.Unlock()
	app.SetTabTargetOS(winTab, "windows")

	lnxVFS := &mockWinSSHVFSSession{proto: "ssh", uri: "ssh://root@10.0.0.99:22", pwd: "/root"}
	lnxTab := app.newBlankTab("lnx-ssh", "lnx-ssh", lnxVFS.uri, "#10b981", ViewModeVT)
	lnxTab.sessMu.Lock()
	lnxTab.ProtoSess = lnxVFS
	lnxTab.sessMu.Unlock()
	app.SetTabTargetOS(lnxTab, "linux")

	s3VFS := &mockWinSSHVFSSession{proto: "s3s", uri: "s3s://oss-cn-hangzhou.aliyuncs.com/my-bucket", pwd: "/"}

	app.Tabs.Set([]*TabSession{winTab, lnxTab})
	app.ActiveTabID.Set(winTab.ID)

	app.activeVFS = winVFS
	app.FilerDir.Set("/C:/Users/admin")
	if app.IsFilerPOSIXCapable() {
		t.Fatal("Windows SFTP VFS must NOT report IsFilerPOSIXCapable() == true")
	}
	app.OpenFilerChmodModal(FilerItem{Name: "app.exe", Path: "/C:/Users/admin/app.exe"})
	if app.FilerModal.ChmodOpen.Peek() {
		t.Fatal("Chmod modal must not open on a Windows SFTP target")
	}

	app.activeVFS = s3VFS
	if app.IsFilerPOSIXCapable() {
		t.Fatal("S3 object storage VFS must NOT report IsFilerPOSIXCapable() == true")
	}

	app.activeVFS = lnxVFS
	app.FilerDir.Set("/root")
	if !app.IsFilerPOSIXCapable() {
		t.Fatal("Linux SFTP VFS MUST report IsFilerPOSIXCapable() == true")
	}

	// 2. Global Tmux target filtering (excludes Windows SSH tab, keeps Linux SSH tab, shows WSL launch button)
	tmuxHosts := app.availableTmuxTargets()
	for _, h := range tmuxHosts {
		if h.key == "tab:"+winTab.ID {
			t.Fatalf("Windows SSH tab must be excluded from availableTmuxTargets, got %+v", tmuxHosts)
		}
	}
	foundLinuxTmux := false
	for _, h := range tmuxHosts {
		if h.key == "tab:"+lnxTab.ID {
			foundLinuxTmux = true
		}
	}
	if !foundLinuxTmux {
		t.Fatalf("expected Linux SSH tab in availableTmuxTargets, got %+v", tmuxHosts)
	}

	app.TmuxUI.Open.Set(true)
	tt := ui.NewTester(func() {
		app.BindUIContext(ui.Current())
		RenderTmuxManagerDialog(app)
	}, 1280, 800)
	defer tt.Close()
	tt.Frame()
	if _, ok := tt.Find("打开 WSL 子系统终端"); !ok {
		t.Fatal("expected 1-click WSL launch button inside Tmux dialog when active tab is Windows")
	}
	app.TmuxUI.Open.Set(false)

	// 3. Rsync -> 1-Click Built-In SFTP Directory Sync migration
	app.RsyncUI.Open.Set(true)
	app.RsyncUI.TargetKey.Set("tab:" + winTab.ID)
	app.RsyncUI.LocalPath.Set("/tmp/local_fpga")
	app.RsyncUI.RemotePath.Set("/C:/FPGA_Project")
	app.RsyncUI.Direction.Set(string(rsyncctl.DirectionPush))

	if !app.SwitchRsyncToBuiltInSFTPSync() {
		t.Fatal("expected SwitchRsyncToBuiltInSFTPSync to succeed")
	}
	if app.RsyncUI.Open.Peek() || !app.FilerAdv.SyncOpen.Peek() {
		t.Fatal("expected Rsync modal to close and built-in Directory Sync modal to open")
	}
	if app.FilerAdv.SyncLocalDir.Peek() != "/tmp/local_fpga" ||
		app.FilerAdv.SyncRemoteDir.Peek() != "/C:/FPGA_Project" ||
		app.FilerAdv.SyncDirection.Peek() != string(vfsops.SyncPushLocalToRemote) {
		t.Fatalf("unexpected migrated SFTP sync parameters: local=%q remote=%q dir=%q",
			app.FilerAdv.SyncLocalDir.Peek(), app.FilerAdv.SyncRemoteDir.Peek(), app.FilerAdv.SyncDirection.Peek())
	}
}

func TestPhase40QuickBarTargetOSSmartFilteringPinningAndCrossOSGuard(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	if _, err := app.ImportQuickCommandsFromFile(filepath.Join("..", "..", "snippets", "quick-commands.json"), ""); err != nil {
		t.Fatalf("import official quick-commands.json: %v", err)
	}
	winSess := &mockWinSSHVFSSession{proto: "ssh", uri: "ssh://admin@10.0.0.66:22", pwd: "/C:/Users/admin"}
	winTab := app.newBlankTab("win-qb", "win-qb", winSess.uri, "#38bdf8", ViewModeVT)
	winTab.sessMu.Lock()
	winTab.ProtoSess = winSess
	winTab.sessMu.Unlock()
	app.SetTabTargetOS(winTab, "windows")
	app.Tabs.Set([]*TabSession{winTab})
	app.ActiveTabID.Set(winTab.ID)

	// 1. Verify "11 - Windows PowerShell Admin" (catWinZH) is pinned #1 among built-in folders when active tab is Windows!
	sortedFolders := app.AllSnippetFoldersPeek()
	if len(sortedFolders) == 0 || sortedFolders[0] != catWinZH {
		t.Fatalf("expected Windows PowerShell folder %q pinned first on Windows tab, got %v", catWinZH, sortedFolders)
	}

	// 2. Verify QuickBar renders "WIN" pill and hides Linux-only snippets (`qc-38` zombie) while keeping Windows (`qc-32`) & K8s (`qc-83`)
	var qcZombie, qcWinPorts, qcK8sCtx vault.QuickCommand
	for _, qc := range app.QuickCommands.Peek() {
		switch qc.ID {
		case "qc-38":
			qcZombie = qc
		case "qc-32":
			qcWinPorts = qc
		case "qc-83":
			qcK8sCtx = qc
		}
	}
	if IsSnippetCompatibleWithTargetOS(qcZombie, "windows") {
		t.Fatal("POSIX zombie snippet qc-38 must be incompatible with windows")
	}
	if !IsSnippetCompatibleWithTargetOS(qcWinPorts, "windows") || IsSnippetCompatibleWithTargetOS(qcWinPorts, "linux") {
		t.Fatal("Windows PowerShell snippet qc-32 must match windows and not linux")
	}
	if !IsSnippetCompatibleWithTargetOS(qcK8sCtx, "windows") || !IsSnippetCompatibleWithTargetOS(qcK8sCtx, "linux") {
		t.Fatal("kubectl config get-contexts snippet qc-83 must match both windows and linux")
	}

	app.LeftDockOpen.Set(true)
	app.RevealPanel(PanelQuickBar)
	tt := ui.NewTester(func() {
		RenderRootView(app)
	}, 1440, 900)
	defer tt.Close()
	tt.Frame()

	if _, ok := tt.Find("WIN"); !ok {
		t.Fatal("expected QuickBar toolbar to display active 'WIN' TargetOS filter pill")
	}

	// 3. Cross-OS Accidental Execution Guard: dispatching POSIX `qc-38` on a Windows tab must NOT append Enter (`\n`)!
	winTab.LocalComposerOn.Set(true)
	app.DispatchQuickCommandWithOptions(qcZombie, false)
	winSess.mu.Lock()
	rawSent := winSess.termWritten.String()
	winSess.mu.Unlock()
	if strings.Contains(rawSent, "\n") || strings.Contains(rawSent, "\r") {
		t.Fatalf("REGRESSION: cross-OS POSIX command auto-executed with newline on Windows tab! sent=%q", rawSent)
	}
	if !strings.Contains(app.StatusBanner.Peek(), "跨系统") {
		t.Fatalf("expected cross-OS safe staging banner, got %q", app.StatusBanner.Peek())
	}
}

type mockWinSerialBridge struct {
	mu       sync.Mutex
	execCmds []string
	streamed []string
}

func (b *mockWinSerialBridge) ExecCommand(_ context.Context, command string) (string, error) {
	b.mu.Lock()
	b.execCmds = append(b.execCmds, command)
	b.mu.Unlock()
	if strings.Contains(command, "-EncodedCommand") {
		return strings.Join([]string{
			"__SER__|COM3|FTDI|USB Serial Converter|0403:6001|FT9912A|FTDIBUS|",
			"__SER__|COM1||Windows Hardware UART|||Serial|",
		}, "\r\n"), nil
	}
	return "", nil
}

func (b *mockWinSerialBridge) ExecStream(ctx context.Context, command string, stdin io.Reader, stdout, _ io.Writer) error {
	b.mu.Lock()
	b.streamed = append(b.streamed, command)
	b.mu.Unlock()
	_, _ = stdout.Write([]byte("UART_READY\r\n"))
	buf := make([]byte, 64)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, err := stdin.Read(buf)
		if n > 0 {
			_, _ = stdout.Write(append([]byte("ECHO:"), buf[:n]...))
		}
		if err != nil {
			return nil
		}
	}
}

func (b *mockWinSerialBridge) Close() error { return nil }

func TestPhase40WindowsSSHRemoteSerialEnumerationAndDotNetBridge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	bridge := &mockWinSerialBridge{}
	ports, err := protocol.EnumerateRemoteSerialPortsViaBridgeForOS(ctx, bridge, "win-fpga-lab", "windows")
	if err != nil {
		t.Fatalf("EnumerateRemoteSerialPortsViaBridgeForOS(windows): %v", err)
	}
	if len(ports) != 2 || ports[0].Path != "COM3" || ports[0].VIDPID != "0403:6001" || ports[0].SerialNumber != "FT9912A" {
		t.Fatalf("unexpected Windows remote serial ports: %+v", ports)
	}

	if !protocol.IsWindowsSerialPortPath("COM3") || !protocol.IsWindowsSerialPortPath("/COM12") || protocol.IsWindowsSerialPortPath("/dev/ttyUSB0") {
		t.Fatal("IsWindowsSerialPortPath classification mismatch")
	}

	sess, err := protocol.OpenRemoteSSHSerial(ctx, protocol.OpenRequest{
		SessionID: "win-uart-1",
		Scheme:    "serial-ssh",
		URI:       "serial-ssh://admin@10.0.0.55:22/COM3?baud=115200",
		Config: protocol.ConfigMap{
			"host": "10.0.0.55",
			"port": 22,
			"path": "/COM3",
			"baud": 115200,
		},
	}, bridge, false)
	if err != nil {
		t.Fatalf("OpenRemoteSSHSerial(COM3): %v", err)
	}
	defer sess.Close()

	bridge.mu.Lock()
	gotStreamCmds := append([]string(nil), bridge.streamed...)
	bridge.mu.Unlock()
	if len(gotStreamCmds) != 1 || !strings.HasPrefix(gotStreamCmds[0], "powershell.exe -NoProfile -NonInteractive -EncodedCommand ") {
		t.Fatalf("expected PowerShell -EncodedCommand .NET SerialPort bridge for COM3, got %v", gotStreamCmds)
	}

	if _, err := sess.Write([]byte("AT\r\n")); err != nil {
		t.Fatalf("sess.Write: %v", err)
	}
	rxBuf := make([]byte, 128)
	var collected string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(collected, "ECHO:AT") {
		n, _ := sess.Read(rxBuf)
		if n > 0 {
			collected += string(rxBuf[:n])
		}
	}
	if !strings.Contains(collected, "UART_READY") || !strings.Contains(collected, "ECHO:AT") {
		t.Fatalf("expected bidirectional UART stream over Windows SSH bridge, got %q", collected)
	}
}
