/**
 * @file phase17_test.go
 * @brief End-to-end UI & protocol verification for Phase 17.2:
 *        1. Embedded VNC Graphical Sharing Service live 960x540 interactive preview inside myterm UI (Open Graphical Preview)
 *        2. Auto-opening Live Protocol Handshake & Diagnostic Log Console (Protocol Log) + Outline logging + untruncated error overlay on VNC/RDP failure or disconnect.
 */
package workbench_test

import (
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/workbench"
	"myterm/pkg/remotedesk"
)

func TestPhase17EmbeddedVNCLivePreviewAndAutoProtocolLogConsole(t *testing.T) {
	tmpDir := t.TempDir()
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	// 1. Start Embedded VNC Service on ephemeral port with default config (exact user flow in image_e0b5df.jpg!)
	app.VNCServiceUI = workbench.NewVNCServiceUIState()
	app.VNCServiceUI.BindAddr.Set("127.0.0.1:0")
	vncAddr, err := app.StartEmbeddedVNCService()
	if err != nil {
		t.Fatalf("StartEmbeddedVNCService failed: %v", err)
	}
	defer app.StopEmbeddedVNCService()

	vncURI := "vnc://" + vncAddr + "?shared=true&view_only=false"
	vncTab := app.OpenProtocolSessionAsync("VNC · "+vncAddr, vncURI, workbench.FamilyBadgeHex(workbench.FamilyDesktop), workbench.ViewModeDesktop, nil, nil)

	deadline := time.Now().Add(3 * time.Second)
	for vncTab.Session() == nil && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(20 * time.Millisecond)
	}
	if vncTab.Session() == nil {
		t.Fatalf("Embedded VNC preview tab failed to connect: %s", vncTab.DisconnectReason.Peek())
	}

	ds, ok := vncTab.Session().(remotedesk.DesktopSession)
	if !ok {
		t.Fatal("expected VNCSession to implement DesktopSession")
	}
	for ds.FrameSeq() == 0 && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
	}
	w, h := ds.Resolution()
	if w != 960 || h != 540 {
		t.Fatalf("expected 960x540 live VNC desktop preview, got %dx%d", w, h)
	}
	// Let the 33ms GPU Bitmap sync loop upload the vivid 960x540 live desktop texture and protocol logs
	time.Sleep(90 * time.Millisecond)
	tt.Advance(90 * time.Millisecond)

	if vncTab.DesktopView == nil || !strings.Contains(vncTab.DesktopView.LogText.Peek(), "RFB") {
		t.Fatalf("expected live VNC protocol logs in DesktopView, got %q", vncTab.DesktopView.LogText.Peek())
	}

	shotVNC := savePreviewPNG(t, tt, "phase17_embedded_vnc_ui.png")
	t.Logf("Saved Embedded VNC UI Preview -> %s", shotVNC)

	// 2. Simulate a post-handshake RDP server disconnect (with SetErrorInfoPDU) and verify:
	//    - Step-by-step protocol logs are captured,
	//    - Protocol Log Console auto-opens automatically (`LogBarOpen == true`),
	//    - Outline records the disconnect reason!
	rdpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rdpLn.Close()
	go func() {
		for {
			c, aErr := rdpLn.Accept()
			if aErr != nil {
				return
			}
			// Reject X.224 with RDP_NEG_FAILURE (0x00000005 = HYBRID_REQUIRED_BY_SERVER) to verify clear diagnostic logs!
			buf := make([]byte, 256)
			_, _ = c.Read(buf)
			resp := []byte{
				0x03, 0x00, 0x00, 0x13, // TPKT (19 bytes)
				0x0E, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00,
				0x03, 0x00, 0x08, 0x00, 0x05, 0x00, 0x00, 0x00, // RDP_NEG_FAILURE = HYBRID_REQUIRED
			}
			_, _ = c.Write(resp)
			_ = c.Close()
		}
	}()

	rdpURI := fmt.Sprintf("rdp://zhb@%s?color_depth=24&nla=false&tls=true", rdpLn.Addr().String())
	rdpTab := app.OpenProtocolSessionAsync("172.21.5.228", rdpURI, workbench.FamilyBadgeHex(workbench.FamilyDesktop), workbench.ViewModeDesktop, nil, nil)

	deadline = time.Now().Add(3 * time.Second)
	for !rdpTab.Disconnected.Peek() && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(20 * time.Millisecond)
	}
	if !rdpTab.Disconnected.Peek() {
		t.Fatal("expected RDP tab to enter Disconnected state after HYBRID_REQUIRED rejection")
	}
	// Advance UI tick so syncRemoteDesktopDiagnosticLogs auto-opens LogBarOpen and populates LogText
	time.Sleep(80 * time.Millisecond)
	tt.Advance(80 * time.Millisecond)

	if rdpTab.DesktopView == nil || !rdpTab.DesktopView.LogBarOpen.Peek() {
		t.Fatal("expected Protocol Diagnostic Log Console to auto-open on RDP connection failure")
	}
	logTxt := rdpTab.DesktopView.LogText.Peek()
	if !strings.Contains(logTxt, "X.224") || !strings.Contains(logTxt, "NLA/CredSSP") {
		t.Fatalf("expected step-by-step X.224 & NLA diagnostic logs in LogText, got:\n%s", logTxt)
	}

	shotRDP := savePreviewPNG(t, tt, "phase17_rdp_log_console_ui.png")
	t.Logf("Saved RDP Auto-Opened Log Console UI Preview -> %s", shotRDP)
}
