package workbench

import (
	"context"
	"image"
	"image/color"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	transfer "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
)

func TestPhase73SixUXUpgradesAndMyDeskFilePasteEndToEnd(t *testing.T) {
	// Prevent headless Linux test runs from invoking real Wayland D-Bus portal prompts on developer machines.
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("XDG_SESSION_TYPE", "")

	app, tt := newIsolatedTestApp(t)
	defer func() {
		app.StopAllCloudflareTunnels()
		app.StopHTTPFileShare()
		app.StopWebScreenShare()
		app.StopMyDeskHostAndRelay()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
		tt.Close()
	}()

	app.SetLanguage("zh-CN")
	tt.Advance(50 * time.Millisecond)

	// =========================================================================
	// Req 5: 5-Category Protocol Split (Serial UART separated into FamilySerial)
	// =========================================================================
	visFams := app.VisibleConnFamiliesPeek()
	if len(visFams) != 7 {
		t.Fatalf("expected 7 protocol families (shell, serial, device, desktop, virt, vfs, raw), got %d: %v", len(visFams), visFams)
	}
	if visFams[0] != FamilyShell || visFams[1] != FamilySerial || visFams[2] != FamilyDevice || visFams[3] != FamilyDesktop || visFams[4] != FamilyVirt || visFams[5] != FamilyVFS || visFams[6] != FamilyRaw {
		t.Fatalf("unexpected protocol family ordering: %v", visFams)
	}
	if FamilyForDriver("serial") != FamilySerial || FamilyForScheme("serial") != FamilySerial || FamilyForScheme("serial-ssh") != FamilySerial {
		t.Fatalf("expected serial driver & schemes mapped to FamilySerial, got driver=%s scheme=%s", FamilyForDriver("serial"), FamilyForScheme("serial"))
	}

	// Open New Multi-Protocol Connection dialog and verify Serial category tile selects serial driver
	app.OpenNewConnectionDialog()
	tt.Advance(45 * time.Millisecond)
	if err := tt.Click(app.T("cat.serial_short")); err != nil {
		t.Fatalf("click Serial category in New Connection dialog failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if gotCat, gotDrv := app.DraftState.SelectedCategory.Peek(), app.DraftState.SelectedDriver.Peek(); gotCat != string(FamilySerial) || gotDrv != "serial" {
		t.Fatalf("expected DraftState SelectedCategory='serial' & SelectedDriver='serial', got cat=%q drv=%q", gotCat, gotDrv)
	}
	app.NewConnOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Verify Explorer folder filter also shows Serial as an independent category
	expFams := app.VisibleExplorerFilterFamilies()
	hasSerialFilter := false
	for _, ef := range expFams {
		if ef == FamilySerial {
			hasSerialFilter = true
			break
		}
	}
	if !hasSerialFilter {
		t.Fatalf("expected FamilySerial in VisibleExplorerFilterFamiliesPeek, got %v", expFams)
	}

	// =========================================================================
	// Req 3 & Req 4: Password Eye Toggle + Compact Toolkit Collapsed Rows + Hideable Bottom-Bar Service Status
	// =========================================================================
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	app.TunnelsPanelFilter.Set("all")
	for _, secKey := range []string{
		"mydesk", "mydesk_hub", "fileshare", "webshare",
		"cftunnel", "port_tunnel", "relay_chain",
		"keyring", "tftp", "vncsrv",
	} {
		app.SetToolkitSectionExpanded(secKey, false)
	}
	tt.Advance(50 * time.Millisecond)

	// Measure collapsed Toolkit item row height -> must match compact Explorer / Filer / QuickBar rows (~26px)
	rFSRow, okFSRow := tt.Find(app.T("fileshare.title"))
	if !okFSRow {
		t.Fatalf("expected collapsed Toolkit section header %q", app.T("fileshare.title"))
	}
	if rFSRow.H > 30 || rFSRow.H < 20 {
		t.Fatalf("expected compact collapsed Toolkit row height ~26px (20..30px), got %.1fpx", rFSRow.H)
	}

	// Expand MyDesk section and test right-side Password Show/Hide Eye toggle inside E2EE Access Password box
	app.SetToolkitSectionExpanded("mydesk", true)
	app.MyDeskUI.AccessPassword.Set("EyeToggle#2026")
	tt.Advance(45 * time.Millisecond)
	eyeTip := app.TP("pw.toggle_eye")
	if _, okEye := tt.Find(eyeTip); !okEye {
		t.Fatalf("expected right-side password eye button %q inside E2EE Access Password input", eyeTip)
	}
	if err := tt.Click(eyeTip); err != nil {
		t.Fatalf("click password eye button failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if gotPW := app.MyDeskUI.AccessPassword.Peek(); gotPW != "EyeToggle#2026" {
		t.Fatalf("toggling password eye altered password signal: got %q", gotPW)
	}

	// Start HTTP File Share -> verify active status pill appears in BOTTOM status bar (not top header) and can be hidden!
	shareTmp := t.TempDir()
	app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
	app.HTTPFileShareUI.RootDir.Set(shareTmp)
	if err := app.StartHTTPFileShare(); err != nil {
		t.Fatalf("StartHTTPFileShare: %v", err)
	}
	tt.Advance(45 * time.Millisecond)

	fsLiveText := app.T("header.fileshare_live")
	rPill, okPill := tt.Find(fsLiveText)
	if !okPill {
		t.Fatalf("expected %q status pill visible when HTTP File Share is running", fsLiveText)
	}
	if rPill.Y < 840 {
		t.Fatalf("expected %q pill in bottom status bar (Y >= 840 in 1440x900 window), got Y=%.1f", fsLiveText, rPill.Y)
	}

	// Hide bottom-bar service status via 1-click hide button
	if err := tt.Click(app.TP("status.hide_services")); err != nil {
		t.Fatalf("click status.hide_services failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if app.Settings.ShowStatusBarServices.Peek() {
		t.Fatal("expected ShowStatusBarServices == false after clicking hide button")
	}
	if _, stillVisible := tt.Find(fsLiveText); stillVisible {
		t.Fatalf("expected %q pill hidden from bottom status bar when ShowStatusBarServices=false", fsLiveText)
	}
	// Re-enable bottom-bar service status -> pill reappears immediately
	app.Settings.ShowStatusBarServices.Set(true)
	tt.Advance(35 * time.Millisecond)
	if _, reappeared := tt.Find(fsLiveText); !reappeared {
		t.Fatalf("expected %q pill to reappear when ShowStatusBarServices=true", fsLiveText)
	}
	app.StopHTTPFileShare()

	// =========================================================================
	// Req 1 & Req 6: Global Incoming Approval Popup + MyDesk File Copy/Paste & Remote Terminal File Paste
	// =========================================================================
	// Close Right Dock completely so Toolkit panel is NOT visible on screen!
	app.RightDockOpen.Set(false)
	tt.Advance(40 * time.Millisecond)

	app.MyDeskUI.HubBindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.HubToken.Set("hub-p73-secret")
	hubAddr, err := app.StartMyDeskRelayHub()
	if err != nil {
		t.Fatalf("StartMyDeskRelayHub: %v", err)
	}

	hostShareDir := t.TempDir()
	var clipMu sync.Mutex
	var hostClipboardPaths []string

	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.DiscoveryPort = -1
	app.MyDeskUI.DeviceID.Set("842-519-307")
	app.MyDeskUI.AccessPassword.Set("Desk#P73!")
	app.MyDeskUI.AllowInput.Set(true)
	app.MyDeskUI.AllowFiles.Set(true)
	app.MyDeskUI.AllowShell.Set(true)
	app.MyDeskUI.RequireApproval.Set(true)
	app.MyDeskUI.SharedRootDir.Set(hostShareDir)
	app.MyDeskUI.RelayAddr.Set(hubAddr)
	app.MyDeskUI.RelayToken.Set("hub-p73-secret")

	if err := app.StartMyDeskHost(); err != nil {
		t.Fatalf("StartMyDeskHost: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !app.MyDeskHost.Snapshot().RelayConnected {
		tt.Advance(30 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if !app.MyDeskHost.Snapshot().RelayConnected {
		t.Fatal("expected MyDeskHost connected to RelayHub")
	}

	// Dial client -> must pop up global approval modal even while RightDockOpen == false!
	app.MyDeskUI.RemoteTarget.Set("842-519-307")
	app.MyDeskUI.RemotePassword.Set("Desk#P73!")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick: %v", err)
	}

	modalTitle := app.T("mydesk.approval_modal_title")
	approveFilesBtn := app.T("mydesk.btn_approve_files")
	modalShown := false
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if rModal, ok := tt.Find(modalTitle); ok && rModal.W > 100 {
			modalShown = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !modalShown {
		t.Fatalf("Req 1 failed: expected global incoming approval popup %q even when Toolkit side panel is closed", modalTitle)
	}

	// Approve directly via the global modal button!
	if err := tt.Click(approveFilesBtn); err != nil {
		t.Fatalf("click %q in global approval modal failed: %v", approveFilesBtn, err)
	}

	var mdSess *mydesk.ClientSession
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if s, ok := deskTab.Session().(*mydesk.ClientSession); ok && s != nil && s.AllowFiles() && s.AllowShell() {
			mdSess = s
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if mdSess == nil {
		t.Fatal("expected authenticated MyDesk ClientSession after clicking global modal Approve button")
	}

	// Req 6A: Test MyDesk Desktop File + Folder Clipboard Sync with `MsgClipFilesReady` (`WaitLatestClipFilesReady`)
	srcClipDir := t.TempDir()
	clipFile1 := filepath.Join(srcClipDir, "deploy_note.txt")
	clipSubFolder := filepath.Join(srcClipDir, "configs")
	if err := os.MkdirAll(clipSubFolder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clipFile1, []byte("DESKTOP-CLIP-FILE-1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clipSubFolder, "app.yaml"), []byte("port: 8080\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify standalone Host+Client `CustomFileClipboardSetter` -> `MsgClipFilesReady` barrier
	clipHost := mydesk.NewHostServer()
	clipListenAddr, err := clipHost.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "111-222-333",
		AccessPassword:      "Clip#Test1",
		AllowInput:          true,
		AllowFiles:          true,
		AllowShell:          true,
		RequireApproval:     false,
		DisableUDP:          true,
		DisableLANDiscovery: true,
		DiscoveryPort:       -1,
		SharedRootDir:       hostShareDir,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 160, 120))
			img.SetRGBA(5, 5, color.RGBA{R: 30, G: 120, B: 80, A: 255})
			return img, nil, 160, 120, nil
		},
		CustomFileClipboardSetter: func(localPaths []string) error {
			clipMu.Lock()
			hostClipboardPaths = append([]string(nil), localPaths...)
			clipMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("clipHost.Start: %v", err)
	}
	defer clipHost.Stop()

	_, clipPortStr, _ := net.SplitHostPort(clipListenAddr)
	clipPort, _ := strconv.Atoi(clipPortStr)

	ctxClip, cancelClip := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelClip()
	clipCli, err := mydesk.DialClient(ctxClip, mydesk.ClientConfig{
		Host:      "127.0.0.1",
		Port:      clipPort,
		Password:  "Clip#Test1",
		Transport: "tcp",
	})
	if err != nil {
		t.Fatalf("mydesk.DialClient clipHost: %v", err)
	}
	defer clipCli.Close()

	if _, err := clipCli.SendClipboardFiles([]string{clipFile1, clipSubFolder}); err != nil {
		t.Fatalf("SendClipboardFiles: %v", err)
	}
	if !clipCli.WaitLatestClipFilesReady(ctxClip) {
		t.Fatal("Req 6A failed: expected WaitLatestClipFilesReady to receive MsgClipFilesReady from HostServer")
	}
	clipMu.Lock()
	gotHostClip := append([]string(nil), hostClipboardPaths...)
	clipMu.Unlock()
	if len(gotHostClip) != 2 {
		t.Fatalf("expected 2 top-level staged paths (file + folder) on Host OS clipboard, got %v", gotHostClip)
	}
	stagedYaml, err := os.ReadFile(filepath.Join(gotHostClip[1], "app.yaml"))
	if err != nil || string(stagedYaml) != "port: 8080\n" {
		t.Fatalf("expected recursive folder file configs/app.yaml staged on Host clipboard, got %q err=%v", string(stagedYaml), err)
	}

	// Req 6B: Open MyDesk Remote Terminal (`mydesk-sh://`) and paste local file + folder -> uploads to Host & inserts Host OS shell path!
	shTab := app.OpenRDPPowerShellVTTab(deskTab, false)
	if shTab == nil || !strings.HasPrefix(shTab.RawURI, "mydesk-sh://") {
		t.Fatalf("expected mydesk-sh:// child terminal tab, got %+v", shTab)
	}
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if shTab.Term != nil && !shTab.Connecting.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if shTab.Term == nil {
		t.Fatal("expected attached terminal on mydesk-sh:// tab")
	}

	termPasteSrc := t.TempDir()
	termFile := filepath.Join(termPasteSrc, "script_p73.sh")
	termSubDir := filepath.Join(termPasteSrc, "bundle_dir")
	if err := os.MkdirAll(termSubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(termFile, []byte("#!/bin/sh\necho P73_OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(termSubDir, "inner.txt"), []byte("INNER-PAYLOAD"), 0o644); err != nil {
		t.Fatal(err)
	}

	fd, err := transfer.FileData(termFile, termSubDir)
	if err != nil {
		t.Fatalf("transfer.FileData: %v", err)
	}
	if !app.HandleTerminalRichPaste(shTab, fd) {
		t.Fatal("Req 6B failed: expected HandleTerminalRichPaste on mydesk-sh:// tab to accept pasted files/folder")
	}

	wantHostFile := filepath.Join(hostShareDir, "script_p73.sh")
	wantHostNested := filepath.Join(hostShareDir, "bundle_dir", "inner.txt")
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		_, e1 := os.Stat(wantHostFile)
		_, e2 := os.Stat(wantHostNested)
		if e1 == nil && e2 == nil && strings.Contains(app.StatusBanner.Peek(), hostShareDir) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	b1, err1 := os.ReadFile(wantHostFile)
	b2, err2 := os.ReadFile(wantHostNested)
	if err1 != nil || string(b1) != "#!/bin/sh\necho P73_OK\n" {
		t.Fatalf("expected script_p73.sh uploaded to Host SharedRootDir, got %q err=%v", string(b1), err1)
	}
	if err2 != nil || string(b2) != "INNER-PAYLOAD" {
		t.Fatalf("expected bundle_dir/inner.txt uploaded to Host SharedRootDir, got %q err=%v", string(b2), err2)
	}
	if !strings.Contains(app.StatusBanner.Peek(), hostShareDir) {
		t.Fatalf("expected StatusBanner to confirm resolved Host shell directory %q, got %q", hostShareDir, app.StatusBanner.Peek())
	}

	// =========================================================================
	// Req 2: QuickBar Buttons ([Edit Before Send], [Send Without Enter]) & Double-Click Execute with Enter
	// =========================================================================
	// Clear the pasted path line from Req 6B so the PTY shell prompt is fresh
	if ss := shTab.Session(); ss != nil {
		if st, ok := ss.(interface{ Write([]byte) (int, error) }); ok {
			_, _ = st.Write([]byte{0x15, '\r'})
		}
	}
	time.Sleep(60 * time.Millisecond)

	app.RevealPanel(PanelQuickBar)
	app.QuickCommands.Set([]vault.QuickCommand{
		{
			ID:         "qc-p73-1",
			Label:      "P73 Echo Marker",
			Payload:    "echo P73_QUICK_EXEC_99",
			LineEnding: "none",
			AppendLF:   false, // Even when AppendLF is false, double-click must send + execute with Enter!
		},
	})
	app.ActiveTabID.Set(shTab.ID)
	tt.Advance(50 * time.Millisecond)

	// 2A. Single-click selects row ONLY and does NOT execute command
	if err := tt.Click("P73 Echo Marker"); err != nil {
		t.Fatalf("single-click QuickCommand failed: %v", err)
	}
	tt.Advance(60 * time.Millisecond)
	if strings.Contains(shTab.Term.Text(), "P73_QUICK_EXEC_99") {
		t.Fatalf("Req 2 regression: single-clicking QuickCommand must NOT execute it! Term=%q", shTab.Term.Text())
	}

	// 2B. Click [Stage] ("Send No Enter qc-p73-1") -> stages command onto terminal prompt WITHOUT pressing Enter
	if err := tt.Click("Send No Enter qc-p73-1"); err != nil {
		t.Fatalf("click 'Send No Enter qc-p73-1' failed: %v", err)
	}
	tt.Advance(45 * time.Millisecond)
	if gotBanner := app.StatusBanner.Peek(); gotBanner != app.TP("snippet.staged_no_enter_msg") {
		t.Fatalf("expected snippet.staged_no_enter_msg banner after Send No Enter, got %q", gotBanner)
	}
	// Clear staged prompt line via Ctrl+U before testing Edit Before Send & Double-Click
	if ss := shTab.Session(); ss != nil {
		if st, ok := ss.(interface{ Write([]byte) (int, error) }); ok {
			_, _ = st.Write([]byte{0x15}) // Ctrl+U
		}
	}
	time.Sleep(50 * time.Millisecond)

	// 2C. Click [Edit] ("Edit Before Send qc-p73-1") -> opens Edit Before Send modal, edit & execute with Enter
	if err := tt.Click("Edit Before Send qc-p73-1"); err != nil {
		t.Fatalf("click 'Edit Before Send qc-p73-1' failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if !app.SnippetDialog.EditSendOpen.Peek() {
		t.Fatal("expected Edit Before Send modal (EditSendOpen) to open")
	}
	app.SnippetDialog.EditSendPayload.Set("echo P73_EDITED_EXEC_77")
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(app.T("snippet.btn_send_exec")); err != nil {
		t.Fatalf("click snippet.btn_send_exec failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if strings.Contains(shTab.Term.Text(), "P73_EDITED_EXEC_77") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(shTab.Term.Text(), "P73_EDITED_EXEC_77") {
		t.Fatalf("expected edited QuickCommand to execute with Enter on terminal, got %q", shTab.Term.Text())
	}

	// 2D. Double-click QuickCommand row -> sends & executes with Enter immediately!
	rQC, okQC := tt.Find("P73 Echo Marker")
	if !okQC {
		t.Fatal("expected 'P73 Echo Marker' visible in QuickBar")
	}
	ptQC := ui.Point{X: rQC.X + 12, Y: rQC.Y + rQC.H/2}
	tt.ClickCount(ptQC, 1)
	tt.ClickCount(ptQC, 2)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if strings.Contains(shTab.Term.Text(), "P73_QUICK_EXEC_99") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(shTab.Term.Text(), "P73_QUICK_EXEC_99") {
		t.Fatalf("Req 2 failed: expected double-clicking QuickCommand row to send & execute with Enter, got %q", shTab.Term.Text())
	}

	assertZeroRawCatalogKeysOnScreen(t, tt, "Phase 73 Six UX Upgrades & MyDesk File Paste")
}
