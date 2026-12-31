/**
 * @file phase18_test.go
 * @brief Headless MyGo UI (`ui.NewTester`) & visual screenshot tests verifying:
 *        1. Remote Desktop right-click (`Button == 1`), hover, scroll-wheel, and file-drop forwarding (zero local context menu hijack),
 *        2. Full in-place editing of saved sessions in Session Explorer via right-click context menu (Edit Connection...) and Save-Only / Save-&-Connect,
 *        3. RDP `VFSSession` Filer integration & `StageLocalFilesForRDPDesktop`,
 *        4. Live Web Screen / Presentation Streaming Share service (`http://<LAN-IP>:<port>/s/<token>`).
 */
package workbench_test

import (
	"context"
	"fmt"
	"image"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/workbench"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

type mockInteractiveRDPSession struct {
	mu          sync.Mutex
	fb          *image.RGBA
	sharedDir   string
	ptrEvents   []uint8
	stagedFiles []string
}

func newMockInteractiveRDPSession(sharedDir string) *mockInteractiveRDPSession {
	_ = os.MkdirAll(filepath.Join(sharedDir, "RemoteClipboard"), 0o755)
	return &mockInteractiveRDPSession{
		fb:        remotedesk.DefaultWorkbenchBannerFrame(),
		sharedDir: sharedDir,
	}
}

func (m *mockInteractiveRDPSession) ID() string                                              { return "mock-rdp-1" }
func (m *mockInteractiveRDPSession) Protocol() string                                        { return "rdp" }
func (m *mockInteractiveRDPSession) URI() string                                             { return "rdp://zhb@172.21.5.228:3389" }
func (m *mockInteractiveRDPSession) State() protocol.SessionState                            { return protocol.StateConnected }
func (m *mockInteractiveRDPSession) Stats() protocol.SessionStats                            { return protocol.SessionStats{} }
func (m *mockInteractiveRDPSession) OnStateChange(func(protocol.SessionState, error)) func() { return func() {} }
func (m *mockInteractiveRDPSession) Tap(func(protocol.Frame)) func()                         { return func() {} }
func (m *mockInteractiveRDPSession) Close() error                                            { return nil }
func (m *mockInteractiveRDPSession) DesktopProtocol() string                                 { return "RDP (NLA/CredSSP)" }
func (m *mockInteractiveRDPSession) DesktopTitle() string                                    { return "RDP zhb@172.21.5.228:3389" }
func (m *mockInteractiveRDPSession) Resolution() (int, int)                                  { return m.fb.Bounds().Dx(), m.fb.Bounds().Dy() }
func (m *mockInteractiveRDPSession) FrameSeq() uint64                                        { return 1 }
func (m *mockInteractiveRDPSession) SnapshotRGBA() *image.RGBA                               { return m.fb }
func (m *mockInteractiveRDPSession) ProtocolLogs() []string {
	return []string{
		"[13:34:08.363] CredSSP: NTLMv2 mutual authentication & TSCredentials transfer SUCCEEDED",
		"[13:34:08.412] CLIPRDR: clipboard channel ready (text + Explorer Ctrl+C/Ctrl+V file copy/paste enabled)",
		"[13:34:08.445] RDPDR: Windows mounted \\\\tsclient\\myterm (DeviceId=1) SUCCEEDED",
	}
}
func (m *mockInteractiveRDPSession) SendPointer(_, _ int, mask uint8) error {
	m.mu.Lock()
	m.ptrEvents = append(m.ptrEvents, mask)
	m.mu.Unlock()
	return nil
}
func (m *mockInteractiveRDPSession) SendKey(uint32, uint16, bool) error { return nil }
func (m *mockInteractiveRDPSession) SendClipboard(string) error         { return nil }
func (m *mockInteractiveRDPSession) SendSpecialCombo(string) error      { return nil }
func (m *mockInteractiveRDPSession) SendClipboardFiles(paths []string) (int, error) {
	m.mu.Lock()
	m.stagedFiles = append(m.stagedFiles, paths...)
	m.mu.Unlock()
	return len(paths), nil
}
func (m *mockInteractiveRDPSession) RemoteClipboardText() string                              { return "" }
func (m *mockInteractiveRDPSession) RemoteClipboardFiles() []string                           { return nil }
func (m *mockInteractiveRDPSession) RemoteClipboardTopFiles() []string                        { return nil }
func (m *mockInteractiveRDPSession) RemoteClipboardBatchSeq() uint64                          { return 0 }
func (m *mockInteractiveRDPSession) SetRemoteClipboardCallbacks(func(string), func([]string)) {}
func (m *mockInteractiveRDPSession) SharedDriveDir() string                                   { return m.sharedDir }
func (m *mockInteractiveRDPSession) SetSharedDriveDir(d string) error { m.sharedDir = d; return nil }

type mockInteractiveRDPDriver struct {
	sess protocol.Session
}

func (d *mockInteractiveRDPDriver) Meta() protocol.DriverMeta {
	return remotedesk.NewRDPDriver().Meta()
}
func (d *mockInteractiveRDPDriver) Schema() protocol.ConfigSchema {
	return remotedesk.NewRDPDriver().Schema()
}
func (d *mockInteractiveRDPDriver) Open(_ context.Context, _ protocol.OpenRequest) (protocol.Session, error) {
	return d.sess, nil
}

func TestPhase18RemoteDesktopRightClickFileDropAndWebShare(t *testing.T) {
	tmpDir := t.TempDir()
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	sharedDir := filepath.Join(tmpDir, "rdp-share")
	mockSess := newMockInteractiveRDPSession(sharedDir)
	app.Registry.ReplaceDriver(&mockInteractiveRDPDriver{sess: mockSess})

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	tab := app.OpenProtocolSessionAsync("172.21.5.228", "rdp://zhb:secret123@172.21.5.228:3389?color_depth=24&resolution=1280x720", workbench.FamilyBadgeHex(workbench.FamilyDesktop), workbench.ViewModeDesktop, nil, nil)
	deadline := time.Now().Add(3 * time.Second)
	for tab.Session() == nil && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if tab.Session() == nil {
		t.Fatal("mock RDP tab did not attach session")
	}
	if tab.DesktopView != nil {
		tab.DesktopView.LogBarOpen.Set(true)
	}

	// Start Live Web Screen Share and reveal Tunnels & Services panel
	app.WebShareUI.BindAddr.Set("127.0.0.1:0")
	shareURL, err := app.StartWebScreenShare()
	if err != nil {
		t.Fatalf("StartWebScreenShare failed: %v", err)
	}
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelTunnels)
	time.Sleep(60 * time.Millisecond)
	tt.Advance(60 * time.Millisecond)

	canvasRect, ok := tt.Find("Remote Desktop Canvas")
	if !ok {
		t.Fatal("Remote Desktop Canvas not found")
	}
	center := ui.Point{X: canvasRect.X + canvasRect.W*0.5, Y: canvasRect.Y + canvasRect.H*0.5}

	// 1. Click-to-Capture: unpressed hover BEFORE clicking MUST NOT capture or forward mouse coordinates;
	//    clicking the canvas once activates capture so subsequent hover moves forward cleanly!
	tt.MoveTo(center)
	mockSess.mu.Lock()
	preClickHoverCount := len(mockSess.ptrEvents)
	mockSess.mu.Unlock()
	if preClickHoverCount != 0 {
		t.Fatalf("expected unpressed hover BEFORE clicking canvas NOT to capture mouse, got %d events", preClickHoverCount)
	}
	tt.ClickAt(center)
	tt.MoveTo(ui.Point{X: center.X + 12, Y: center.Y + 8})
	mockSess.mu.Lock()
	hoverCount := len(mockSess.ptrEvents)
	mockSess.mu.Unlock()
	if hoverCount == 0 {
		t.Fatal("expected MoveTo after clicking Remote Desktop Canvas to forward coordinates to target")
	}

	// 2. Right-click inside Remote Desktop Canvas MUST go directly to target machine and MUST NOT open a local myterm popup menu!
	tt.RightClickAt(center)
	if _, popped := tt.Find("原地重新连接当前会话"); popped {
		t.Fatal("REGRESSION: right-click on Remote Desktop Canvas opened in-window myterm context menu!")
	}
	if openMenu := tt.Menu(); len(openMenu) > 0 {
		t.Fatalf("REGRESSION: right-click on Remote Desktop Canvas opened native context menu %v!", openMenu)
	}
	mockSess.mu.Lock()
	evCopy := append([]uint8{}, mockSess.ptrEvents...)
	mockSess.mu.Unlock()

	sawRightDown := false
	for _, mask := range evCopy {
		if (mask & remotedesk.ButtonRight) != 0 {
			sawRightDown = true
			break
		}
	}
	if !sawRightDown {
		t.Fatalf("expected Remote Desktop Canvas right-click to forward remotedesk.ButtonRight to target, got masks=%v", evCopy)
	}

	// 3. Scroll wheel inside Remote Desktop Canvas forwards ButtonWheelDown / ButtonWheelUp
	tt.SendScroll(center, ui.ScrollEvent{DY: 40})
	mockSess.mu.Lock()
	evCopy = append([]uint8{}, mockSess.ptrEvents...)
	mockSess.mu.Unlock()
	sawWheel := false
	for _, mask := range evCopy {
		if (mask & remotedesk.ButtonWheelDown) != 0 {
			sawWheel = true
			break
		}
	}
	if !sawWheel {
		t.Fatalf("expected scroll gesture on Remote Desktop Canvas to forward ButtonWheelDown, got %v", evCopy)
	}

	// 4. Dragging & dropping a local file onto the RDP canvas stages it to RDP clipboard AND copies into SharedDriveDir
	dropFile := filepath.Join(tmpDir, "demo_patch.zip")
	_ = os.WriteFile(dropFile, []byte("PK-DEMO-CONTENT"), 0o644)
	if !tt.DropFiles(center, dropFile) {
		t.Fatal("expected Remote Desktop Canvas OnFileDrop to accept dropped file")
	}
	mockSess.mu.Lock()
	stagedN := len(mockSess.stagedFiles)
	mockSess.mu.Unlock()
	if stagedN != 1 {
		t.Fatalf("expected 1 file staged into RDP clipboard, got %d", stagedN)
	}
	if _, err := os.Stat(filepath.Join(sharedDir, "demo_patch.zip")); err != nil {
		t.Fatalf("expected dropped file mirrored into \\\\tsclient\\myterm shared folder: %v", err)
	}

	// 5. Verify Web Share URL serves live presentation viewer & JPEG frame
	resp, err := http.Get(shareURL + "/frame.jpg")
	if err != nil {
		t.Fatalf("GET %s/frame.jpg failed: %v", shareURL, err)
	}
	frameBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(frameBytes) < 128 {
		t.Fatalf("unexpected web share frame response: status=%d bytes=%d", resp.StatusCode, len(frameBytes))
	}

	shot := savePreviewPNG(t, tt, "phase18_rdp_desktop_and_webshare.png")
	t.Logf("Saved Phase 18 RDP Desktop + Web Share UI Preview -> %s", shot)
}

func TestPhase18EditSavedBookmarkFromSidebarInPlace(t *testing.T) {
	tmpDir := t.TempDir()
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	origBM := workbench.Bookmark{
		ID:          "bm-rdp-win10",
		Name:        "rdp://172.21.5.228",
		Folder:      "",
		Group:       "Graphical Desktop",
		URI:         "rdp://zhb:OldPass123@172.21.5.228:3389?color_depth=24&nla=true&resolution=1280x720&tls=true",
		BadgeHex:    workbench.FamilyBadgeHex(workbench.FamilyDesktop),
		DefaultMode: workbench.ViewModeDesktop,
	}
	app.Bookmarks.Set([]workbench.Bookmark{origBM})

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	// Right-click the saved bookmark in left Session Explorer sidebar and click the in-window Edit Connection item!
	if err := tt.RightClick("rdp://172.21.5.228"); err != nil {
		t.Fatalf("RightClick saved bookmark failed: %v", err)
	}
	if _, ok := tt.Find("编辑连接配置…"); !ok {
		t.Fatal("expected '编辑连接配置…' in rendered bookmark context menu")
	}
	shotMenu := savePreviewPNG(t, tt, "phase18_bookmark_context_menu.png")
	t.Logf("Saved Phase 18 Bookmark Context Menu UI Preview -> %s", shotMenu)

	if err := tt.Click("编辑连接配置…"); err != nil {
		t.Fatalf("Click('编辑连接配置…') failed: %v", err)
	}
	tt.Frame()

	if !app.NewConnOpen.Peek() || app.DraftState.EditingBookmarkID.Peek() != "bm-rdp-win10" {
		t.Fatalf("expected dialog in edit mode for bm-rdp-win10, got open=%v id=%q", app.NewConnOpen.Peek(), app.DraftState.EditingBookmarkID.Peek())
	}

	shotEdit := savePreviewPNG(t, tt, "phase18_edit_connection_dialog.png")
	t.Logf("Saved Phase 18 Edit Connection Dialog UI Preview -> %s", shotEdit)

	// Verify saved host/port/user/password were populated into schema snapshot
	rdpSchema := remotedesk.NewRDPDriver().Schema()
	snap := app.DraftState.SnapshotConfig("rdp", rdpSchema)
	if fmt.Sprint(snap["host"]) != "172.21.5.228" || fmt.Sprint(snap["user"]) != "zhb" || fmt.Sprint(snap["password"]) != "OldPass123" {
		t.Fatalf("expected host/user/password pre-filled in edit dialog, got %+v", snap)
	}

	// Update display name and click "Save Changes" button right in the UI!
	app.DraftState.SessionTitle.Set("Windows 11 研发桌面")
	app.DraftState.TargetFolder.Set("研发环境")
	if err := tt.Click("保存修改"); err != nil {
		t.Fatalf("Click('保存修改') failed: %v", err)
	}
	tt.Frame()

	if app.NewConnOpen.Peek() {
		t.Fatal("expected dialog to close after clicking '保存修改'")
	}
	if app.DraftState.EditingBookmarkID.Peek() != "" {
		t.Fatalf("expected EditingBookmarkID cleared after dialog close, got %q", app.DraftState.EditingBookmarkID.Peek())
	}

	bms := app.Bookmarks.Peek()
	if len(bms) != 1 || bms[0].ID != "bm-rdp-win10" || bms[0].Name != "Windows 11 研发桌面" || bms[0].Folder != "研发环境" {
		t.Fatalf("unexpected updated bookmark after Save Changes: %+v", bms)
	}
	if !strings.Contains(bms[0].URI, "zhb:OldPass123@172.21.5.228:3389") {
		t.Fatalf("expected saved password preserved after edit: %q", bms[0].URI)
	}
}
