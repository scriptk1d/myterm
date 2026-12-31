/**
 * @file phase19_test.go
 * @brief Headless MyGo UI (`ui.NewTester`) & visual screenshot tests verifying Phase 19:
 *        1. Live Host Computer Screen Web Sharing (`SourceMode == "screen:primary"`, multi-monitor selector, Pause/Resume),
 *        2. 100% Native Bidirectional Host OS File Clipboard (`transfer.FileData` / `CF_HDROP` <-> `[MS-RDPECLIP]`) for BOTH
 *           Remote -> Local (Remote-to-Local OS clipboard transfer + anti-echo protection) and Local -> Remote (Local-to-Remote OS clipboard transfer on Ctrl+C -> RDP Ctrl+V),
 *        3. 1-Click RDP Interactive PowerShell VT Split (`[Left: RDP Desktop | Right: PowerShell VT]`) & Remote Command Execution.
 */
package workbench_test

import (
	"context"
	"image"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mygotransfer "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/workbench"
	"myterm/pkg/protocol"
	"myterm/pkg/webshare"
)

type mockPhase19RDPSession struct {
	*mockInteractiveRDPSession
	cbMu        sync.Mutex
	onText      func(string)
	onFiles     func([]string)
	remoteTop   []string
	batchSeq    uint64
	psPipes     []io.Closer
}

func newMockPhase19RDPSession(sharedDir string) *mockPhase19RDPSession {
	return &mockPhase19RDPSession{
		mockInteractiveRDPSession: newMockInteractiveRDPSession(sharedDir),
	}
}

func (m *mockPhase19RDPSession) RemoteClipboardTopFiles() []string {
	m.cbMu.Lock()
	defer m.cbMu.Unlock()
	return append([]string(nil), m.remoteTop...)
}

func (m *mockPhase19RDPSession) RemoteClipboardBatchSeq() uint64 {
	m.cbMu.Lock()
	defer m.cbMu.Unlock()
	return m.batchSeq
}

func (m *mockPhase19RDPSession) SetRemoteClipboardCallbacks(onText func(string), onFiles func([]string)) {
	m.cbMu.Lock()
	m.onText = onText
	m.onFiles = onFiles
	m.cbMu.Unlock()
}

func (m *mockPhase19RDPSession) SimulateRemoteWindowsFileCopy(topPaths []string) {
	m.cbMu.Lock()
	m.remoteTop = append([]string(nil), topPaths...)
	m.batchSeq++
	fn := m.onFiles
	m.cbMu.Unlock()
	if fn != nil {
		fn(topPaths)
	}
}

type mockPSVTStream struct {
	pr      *io.PipeReader
	pw      *io.PipeWriter
	closeCh chan struct{}
	once    sync.Once
}

func newMockPSVTStream() *mockPSVTStream {
	pr, pw := io.Pipe()
	s := &mockPSVTStream{pr: pr, pw: pw, closeCh: make(chan struct{})}
	go func() {
		_, _ = io.WriteString(pw, "\x1b[1;36mWindows PowerShell VT\x1b[0m \x1b[90m(myterm RDP Virtual-Channel Stream · zhb@DESKTOP-03T88H7 · PS 5.1.26100)\x1b[0m\r\n")
		_, _ = io.WriteString(pw, "\x1b[1;32mPS C:\\Users\\zhb>\x1b[0m ipconfig\r\n\r\n")
		_, _ = io.WriteString(pw, "Windows IP Configuration\r\n\r\nEthernet adapter Ethernet0:\r\n   IPv4 Address. . . . . . . . . . . : \x1b[1;33m172.21.5.228\x1b[0m\r\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n   Default Gateway . . . . . . . . . : 172.21.5.1\r\n\r\n\x1b[1;32mPS C:\\Users\\zhb>\x1b[0m ")
	}()
	return s
}

func (s *mockPSVTStream) ID() string                                              { return "mock-psvt-1" }
func (s *mockPSVTStream) Protocol() string                                        { return "rdp-ps" }
func (s *mockPSVTStream) URI() string                                             { return "rdp-ps://zhb@172.21.5.228:3389" }
func (s *mockPSVTStream) State() protocol.SessionState                            { return protocol.StateConnected }
func (s *mockPSVTStream) Stats() protocol.SessionStats                            { return protocol.SessionStats{} }
func (s *mockPSVTStream) OnStateChange(func(protocol.SessionState, error)) func() { return func() {} }
func (s *mockPSVTStream) Tap(func(protocol.Frame)) func()                         { return func() {} }
func (s *mockPSVTStream) Read(p []byte) (int, error)                              { return s.pr.Read(p) }
func (s *mockPSVTStream) Write(p []byte) (int, error)                             { return len(p), nil }
func (s *mockPSVTStream) Resize(_, _ int) error                                   { return nil }
func (s *mockPSVTStream) SetControlLine(protocol.ControlLine, bool) error         { return protocol.ErrUnsupportedFeature }
func (s *mockPSVTStream) ControlLines() (map[protocol.ControlLine]bool, error)    { return nil, protocol.ErrUnsupportedFeature }
func (s *mockPSVTStream) SendBreak(time.Duration) error                           { return nil }
func (s *mockPSVTStream) Close() error {
	s.once.Do(func() {
		close(s.closeCh)
		_ = s.pw.Close()
		_ = s.pr.Close()
	})
	return nil
}

func (m *mockPhase19RDPSession) OpenPowerShellVT(_ context.Context, _, _ uint16) (protocol.StreamSession, error) {
	st := newMockPSVTStream()
	m.cbMu.Lock()
	m.psPipes = append(m.psPipes, st)
	m.cbMu.Unlock()
	return st, nil
}

func (m *mockPhase19RDPSession) ExecPowerShellCommand(_ context.Context, command string) (string, error) {
	return "DESKTOP-03T88H7\\zhb\r\nExecuted: " + command, nil
}

func TestPhase19NativeBidirectionalFileClipboardHostScreenShareAndPowerShellVTSplit(t *testing.T) {
	tmpDir := t.TempDir()
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	// Verify WebShare defaults to Host Computer Primary Screen ("screen:primary") by default!
	if gotMode := app.WebShareUI.SourceMode.Peek(); gotMode != "screen:primary" {
		t.Fatalf("expected default WebShare SourceMode == 'screen:primary' (Host OS Computer Screen), got %q", gotMode)
	}
	app.WebShareUI.Monitors.Set([]webshare.HostDisplay{
		{ID: "screen:0", Index: 0, Name: "eDP-1", Bounds: image.Rect(0, 0, 1920, 1080), Primary: true},
		{ID: "screen:1", Index: 1, Name: "DP-1", Bounds: image.Rect(1920, 0, 4480, 1440), Primary: false},
	})

	sharedDir := filepath.Join(tmpDir, "rdp-share")
	mockSess := newMockPhase19RDPSession(sharedDir)
	app.Registry.ReplaceDriver(&mockInteractiveRDPDriver{sess: mockSess})

	var boundCtx *ui.Context
	tt := ui.NewTester(func() {
		boundCtx = ui.Current()
		workbench.RenderRootView(app)
	}, 1480, 880)
	defer tt.Close()

	rdpTab := app.OpenProtocolSessionAsync("172.21.5.228", "rdp://zhb:secret123@172.21.5.228:3389?color_depth=24&resolution=1280x720", workbench.FamilyBadgeHex(workbench.FamilyDesktop), workbench.ViewModeDesktop, nil, nil)
	deadline := time.Now().Add(3 * time.Second)
	for rdpTab.Session() == nil && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if rdpTab.Session() == nil {
		t.Fatal("RDP session did not attach")
	}
	tt.Advance(50 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 1. Test Remote -> Local (Remote-to-Local): Remote Windows copies file + folder -> Host OS File Clipboard!
	// -------------------------------------------------------------------------
	remoteStage := filepath.Join(sharedDir, "RemoteClipboard", ".stage_0001")
	remoteFileOut := filepath.Join(remoteStage, "架构设计方案.pdf")
	remoteDirOut := filepath.Join(remoteStage, "LogsBundle")
	_ = os.MkdirAll(remoteDirOut, 0o755)
	_ = os.WriteFile(remoteFileOut, []byte("%PDF-REMOTE-EXPORT"), 0o644)
	_ = os.WriteFile(filepath.Join(remoteDirOut, "sys.log"), []byte("ok"), 0o644)

	mockSess.SimulateRemoteWindowsFileCopy([]string{remoteFileOut, remoteDirOut})
	time.Sleep(40 * time.Millisecond)
	tt.Advance(50 * time.Millisecond)

	// Verify Host OS Clipboard (`transfer.FileList` / `transfer.URIList`) now holds the exact remote files for local Ctrl+V!
	osClipFiles, err := boundCtx.Clipboard().Data(mygotransfer.FileList, mygotransfer.URIList).Files()
	if err != nil || len(osClipFiles) != 2 {
		t.Fatalf("expected 2 remote-copied items placed onto Host OS File Clipboard, got files=%v err=%v", osClipFiles, err)
	}
	if filepath.Base(osClipFiles[0]) != "架构设计方案.pdf" || filepath.Base(osClipFiles[1]) != "LogsBundle" {
		t.Fatalf("unexpected Host OS File Clipboard items: %v", osClipFiles)
	}

	// Verify Anti-Echo Guard: clicking the RDP canvas while those remote-pulled files are on the local OS clipboard
	// MUST NOT re-push them back into `SendClipboardFiles`!
	canvasRect, ok := tt.Find("Remote Desktop Canvas")
	if !ok {
		t.Fatal("Remote Desktop Canvas not found")
	}
	center := ui.Point{X: canvasRect.X + canvasRect.W*0.5, Y: canvasRect.Y + canvasRect.H*0.5}
	tt.ClickAt(center)
	mockSess.mu.Lock()
	echoedCount := len(mockSess.stagedFiles)
	mockSess.mu.Unlock()
	if echoedCount != 0 {
		t.Fatalf("anti-echo guard failed: remote-pulled files were re-staged back to remote (%v)", mockSess.stagedFiles)
	}

	// -------------------------------------------------------------------------
	// 2. Test Seamless Local -> Remote (Local-to-Remote): Local OS Ctrl+C file -> RDP Canvas click / Ctrl+V!
	// -------------------------------------------------------------------------
	localPCFile := filepath.Join(tmpDir, "local_release_v2.tar.gz")
	_ = os.WriteFile(localPCFile, []byte("LOCAL-OS-CLIPBOARD-FILE-BYTES"), 0o644)
	fd, err := mygotransfer.FileData(localPCFile)
	if err != nil {
		t.Fatal(err)
	}
	boundCtx.Clipboard().SetData(fd)

	// Clicking into the RDP canvas (or pressing Ctrl+V) automatically stages the local OS clipboard file!
	tt.ClickAt(center)
	tt.Advance(40 * time.Millisecond)

	mockSess.mu.Lock()
	stagedCopy := append([]string(nil), mockSess.stagedFiles...)
	mockSess.mu.Unlock()
	if len(stagedCopy) != 1 || filepath.Base(stagedCopy[0]) != "local_release_v2.tar.gz" {
		t.Fatalf("expected local OS clipboard file auto-staged to RDP on canvas interaction, got %v", stagedCopy)
	}

	// -------------------------------------------------------------------------
	// 3. Test Live Computer Screen Web Share + Pause / Resume
	// -------------------------------------------------------------------------
	app.WebShareUI.BindAddr.Set("127.0.0.1:0")
	shareURL, err := app.StartWebScreenShare()
	if err != nil || shareURL == "" {
		t.Fatalf("StartWebScreenShare failed: %v", err)
	}
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelTunnels)
	if !app.TogglePauseWebScreenShare() || !app.WebShareUI.Paused.Peek() {
		t.Fatal("expected TogglePauseWebScreenShare to pause screen capture")
	}
	if app.TogglePauseWebScreenShare() || app.WebShareUI.Paused.Peek() {
		t.Fatal("expected second TogglePauseWebScreenShare to resume screen capture")
	}

	// -------------------------------------------------------------------------
	// 4. Test RDP Remote Command Execution & 1-Click Split PowerShell VT (Split PowerShell VT)!
	// -------------------------------------------------------------------------
	var gotCmdOut string
	app.ExecRDPCommandAsync(rdpTab, "whoami /all", func(output string, execErr error) {
		if execErr == nil {
			gotCmdOut = output
		}
	})
	deadline = time.Now().Add(2 * time.Second)
	for gotCmdOut == "" && time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(gotCmdOut, "DESKTOP-03T88H7\\zhb") {
		t.Fatalf("expected remote PowerShell Exec output, got %q", gotCmdOut)
	}

	// Open the Remote Terminal dropdown pill and click Split VT right in the RDP top control bar to split [Left: RDP Desktop | Right: PowerShell VT]!
	if err := tt.Click("远程终端"); err != nil {
		t.Fatalf("Click('远程终端') failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if err := tt.Click("分屏VT"); err != nil {
		t.Fatalf("Click('分屏VT') failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for len(app.Tabs.Peek()) < 2 && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(20 * time.Millisecond)
	}
	for i := 0; i < 12; i++ {
		time.Sleep(25 * time.Millisecond)
		tt.Advance(40 * time.Millisecond)
	}
	if !app.IsWorkspaceSplit() {
		t.Fatal("expected workspace to be split horizontally with RDP Desktop on left and PowerShell VT on right")
	}

	shot := savePreviewPNG(t, tt, "phase19_rdp_powershell_vt_split_and_screen_share.png")
	t.Logf("Saved Phase 19 RDP + PowerShell VT Split + Host Screen Share Preview -> %s", shot)
}
