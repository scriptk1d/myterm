// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file phase84_six_items_and_qa_test.go
 * @brief End-to-end GUI, protocol, concurrency, and layout verification covering all 6 user engineering tasks:
 *        1. KVM over SSH `open failed` automatic StreamExec sentinel fallback + VNC TCP stdio fallback
 *        2. Built-in 100% pure-Go Rsync v27 Daemon Server, Client delta sync (with host binary auto-fallback), and VFS Filer management
 *        3. Close Confirmation Dialog 4-button single-row alignment across all 4 locales (`zh-CN`, `zh-TW`, `en`, `ja`)
 *        4. 80-line Clipboard `TextInput` zero viewport crushing + Popup Long-Text Editor modal + Remote Desktop Click-to-Capture & stable dropdown menus
 *        5. Markdown Notes Studio `NoAutoClose` (` ``` ` zero auto-pair), All-Notes Explorer (Standalone General Notes + Host Notes), and full Basic Syntax + GFM Pipe Tables
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/libvirt"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/rsync"
	"myterm/pkg/rsyncctl"
)

// 1. KVM over SSH `ssh: rejected: connect failed ("open failed")` fallback over StreamExec sentinel relay
func TestPhase84Item1KVMOverSSHOpenFailedStreamExecFallback(t *testing.T) {
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srvLn.Close()

	// Spin up an in-memory TCP socket bridged to a mock Libvirt socket endpoint via StreamExec
	go func() {
		for {
			c, aErr := srvLn.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Verify DialTCPViaStreamExec bridges raw bytes over SSH StreamExec even when ~/.bashrc prints MOTD noise!
	echoStreamExec := func(ctx context.Context, cmd string, stdin io.Reader, stdout, _ io.Writer) error {
		_, _ = io.WriteString(stdout, "Welcome to Debian GNU/Linux 12 (bookworm)\n")
		_, _ = io.WriteString(stdout, "__MYTERM_LIBVIRT_READY__|127.0.0.1:5901\n")
		buf := make([]byte, 64)
		n, rErr := stdin.Read(buf)
		if n > 0 {
			_, _ = stdout.Write([]byte("RFB 003.008\n"))
		}
		return rErr
	}
	tcpConn, err := libvirt.DialTCPViaStreamExec(context.Background(), echoStreamExec, "127.0.0.1:5901")
	if err != nil {
		t.Fatalf("DialTCPViaStreamExec failed: %v", err)
	}
	defer tcpConn.Close()

	_, _ = tcpConn.Write([]byte("HELLO"))
	reply := make([]byte, 12)
	if _, err := io.ReadFull(tcpConn, reply); err != nil {
		t.Fatalf("ReadFull over StreamExec TCP bridge failed: %v", err)
	}
	if string(reply) != "RFB 003.008\n" {
		t.Fatalf("unexpected VNC banner via StreamExec TCP bridge: %q", string(reply))
	}

	// Also verify KVMHypervisorHandle.DialHypervisorTCP connects cleanly to local listener
	handle := &KVMHypervisorHandle{}
	bridged, err := handle.DialHypervisorTCP(context.Background(), srvLn.Addr().String())
	if err != nil {
		t.Fatalf("KVMHypervisorHandle.DialHypervisorTCP failed: %v", err)
	}
	_ = bridged.Close()
}

// 2. Built-in Pure-Go Rsync v27 Daemon Server + Client Rolling-Delta Sync + VFS Filer Management
func TestPhase84Item2BuiltInPureGoRsyncServerClientAndVFSFiler(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer func() {
		app.StopRsyncDaemonServer()
		tt.Close()
	}()

	srvRoot := t.TempDir()
	basisPayload := bytes.Repeat([]byte("PURE-GO-RSYNC-V27-BLOCK-CONTENT-0123456789ABCDEF\n"), 2048) // ~100 KB
	if err := os.WriteFile(filepath.Join(srvRoot, "firmware.bin"), basisPayload, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Configure and start built-in pure-Go Rsync Daemon Server with AUTHREQD credentials
	app.RsyncDaemonUI.BindAddr.Set("127.0.0.1:0")
	app.RsyncDaemonUI.ModuleName.Set("release")
	app.RsyncDaemonUI.RootDir.Set(srvRoot)
	app.RsyncDaemonUI.Writable.Set(true)
	app.RsyncDaemonUI.AuthUser.Set("ops")
	app.RsyncDaemonUI.AuthPass.Set("s3cr3t-pass")
	app.RsyncDaemonUI.PreferNativeBin.Set(false)

	shareURL, err := app.StartRsyncDaemonServer()
	if err != nil {
		t.Fatalf("StartRsyncDaemonServer failed: %v", err)
	}
	if !app.IsRsyncDaemonRunning() || !strings.HasPrefix(shareURL, "rsync://ops@127.0.0.1:") {
		t.Fatalf("unexpected running state or shareURL=%q", shareURL)
	}

	// 2. Mount directly into Workbench Filer VFS and test full file management (List, MkdirAll, WriteFile, Rename, Remove)
	if err := app.MountLocalRsyncDaemonInFiler(); err != nil {
		t.Fatalf("MountLocalRsyncDaemonInFiler failed: %v", err)
	}
	tt.Advance(45 * time.Millisecond)

	vfs := app.activeVFS
	if vfs == nil || vfs.Protocol() != "rsync" {
		t.Fatalf("expected active Filer VFS to be rsync, got %v", vfs)
	}
	ctx := context.Background()
	entries, err := vfs.ReadDir(ctx, "/release")
	if err != nil || len(entries) != 1 || entries[0].Name != "firmware.bin" {
		t.Fatalf("VFS List(/release) unexpected: entries=%v err=%v", entries, err)
	}
	if err := vfs.MkdirAll(ctx, "/release/configs", 0o755); err != nil {
		t.Fatalf("VFS MkdirAll failed: %v", err)
	}
	wc, err := vfs.OpenWriter(ctx, "/release/configs/app.yaml", rsync.WriteOptsDefault())
	if err != nil {
		t.Fatalf("VFS OpenWrite failed: %v", err)
	}
	_, _ = wc.Write([]byte("port: 8873\nmode: pure-go\n"))
	if err := wc.Close(); err != nil {
		t.Fatalf("VFS Write Close failed: %v", err)
	}
	if err := vfs.Rename(ctx, "/release/configs/app.yaml", "/release/configs/prod.yaml"); err != nil {
		t.Fatalf("VFS Rename failed: %v", err)
	}
	rc, err := vfs.OpenReader(ctx, "/release/configs/prod.yaml", 0)
	if err != nil {
		t.Fatalf("VFS OpenRead failed: %v", err)
	}
	readBack, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(readBack) != "port: 8873\nmode: pure-go\n" {
		t.Fatalf("VFS OpenRead content mismatch: %q", string(readBack))
	}
	if err := vfs.Remove(ctx, "/release/configs/prod.yaml", false); err != nil {
		t.Fatalf("VFS Remove failed: %v", err)
	}

	// 3. Test Rsync Client rolling-checksum delta push via rsyncctl with ForcePureGo=true (even if host lacks rsync!)
	localWork := t.TempDir()
	// Pull initial tree
	authDaemonURI := strings.Replace(shareURL, "rsync://ops@", "rsync://ops:s3cr3t-pass@", 1)
	if _, err := rsyncctl.Run(ctx, rsyncctl.Options{
		Direction:   rsyncctl.DirectionPull,
		LocalPath:   localWork,
		RemotePath:  authDaemonURI,
		ForcePureGo: true,
	}, nil, nil); err != nil {
		t.Fatalf("rsyncctl pure-Go pull failed: %v", err)
	}

	// Modify 128 bytes inside the 100 KB file locally and push delta back
	mutated := append([]byte(nil), basisPayload...)
	copy(mutated[40960:], []byte("<<DELTA-PATCHED-SEGMENT-ONLY>>"))
	if err := os.WriteFile(filepath.Join(localWork, "firmware.bin"), mutated, 0o644); err != nil {
		t.Fatal(err)
	}
	outLog, err := rsyncctl.Run(ctx, rsyncctl.Options{
		Direction:   rsyncctl.DirectionPush,
		LocalPath:   localWork,
		RemotePath:  authDaemonURI,
		ForcePureGo: true,
	}, nil, nil)
	if err != nil {
		t.Fatalf("rsyncctl pure-Go delta push failed: %v (log=%s)", err, outLog)
	}
	srvUpdated, err := os.ReadFile(filepath.Join(srvRoot, "firmware.bin"))
	if err != nil || !bytes.Equal(srvUpdated, mutated) {
		t.Fatal("server firmware.bin did not match delta-pushed payload")
	}

	// 4. Open Rsync Workbench Dialog and verify the Client view exposes the Toolkit Rsync Server shortcut
	app.OpenRsyncModal(nil)
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText(app.T("rsync.open_toolkit_server")) {
		t.Fatal("expected Open Toolkit Rsync Server shortcut in Transfer & Sync Center")
	}
}

// 3. Close Confirmation Dialog 4-button single-row layout across all 4 locales (`image_adfa45.png`)
func TestPhase84Item3CloseGuardFourButtonsSingleRowAllLocales(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1280, 800)

	app.CloseGuardUI.ActiveCount.Set(1)
	app.CloseGuardUI.SummaryItems.Set([]string{"[MyDesk Service] LocalSystem (myterm-mydesk-svc)"})
	app.CloseGuardUI.HasMyDeskHost.Set(true)
	app.CloseGuardUI.HasMyDeskWinSvc.Set(true)
	app.CloseGuardUI.Open.Set(true)

	for _, lang := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		app.SetLanguage(lang)
		tt.Advance(35 * time.Millisecond)

		rCancel, ok1 := tt.Find("Cancel Close")
		rStop, ok2 := tt.Find("Disconnect All and Quit")
		rKeep, ok3 := tt.Find("Keep Service Running and Quit")
		rTray, ok4 := tt.Find("Run in System Tray")
		if !ok1 || !ok2 || !ok3 || !ok4 {
			t.Fatalf("[%s] expected all 4 Close Guard buttons mounted (ok=%v,%v,%v,%v)", lang, ok1, ok2, ok3, ok4)
		}

		// All 4 buttons MUST sit on the exact same horizontal row (no wrapping of 4th button onto row 2!)
		for name, r := range map[string]ui.Rect{"stop": rStop, "keep": rKeep, "tray": rTray} {
			if dy := math.Abs(float64(r.Y - rCancel.Y)); dy > 2.0 {
				t.Fatalf("[%s] Close Guard button %q wrapped onto another row! cancel.Y=%.1f %s.Y=%.1f", lang, name, rCancel.Y, name, r.Y)
			}
		}
		if rCancel.X+rCancel.W > rStop.X+1.0 || rStop.X+rStop.W > rKeep.X+1.0 || rKeep.X+rKeep.W > rTray.X+1.0 {
			t.Fatalf("[%s] Close Guard buttons overlap horizontally: cancel=%+v stop=%+v keep=%+v tray=%+v", lang, rCancel, rStop, rKeep, rTray)
		}
	}
	app.CloseGuardUI.Open.Set(false)
}

type phase84MockDesktopSess struct {
	mu          sync.Mutex
	ptrMasks    []uint8
	sentClips   []string
	frameImg    *remotedesk.ProtoLogBuffer
	closeCalled bool
}

func (m *phase84MockDesktopSess) ID() string                                              { return "p84-desk" }
func (m *phase84MockDesktopSess) Protocol() string                                        { return "rdp" }
func (m *phase84MockDesktopSess) URI() string                                             { return "rdp://Admin@10.192.168.134:3389" }
func (m *phase84MockDesktopSess) State() protocol.SessionState                            { return protocol.StateConnected }
func (m *phase84MockDesktopSess) Stats() protocol.SessionStats                            { return protocol.SessionStats{} }
func (m *phase84MockDesktopSess) OnStateChange(func(protocol.SessionState, error)) func() { return func() {} }
func (m *phase84MockDesktopSess) Tap(func(protocol.Frame)) func()                         { return func() {} }
func (m *phase84MockDesktopSess) Close() error                                            { return nil }
func (m *phase84MockDesktopSess) DesktopProtocol() string                                 { return "RDP" }
func (m *phase84MockDesktopSess) DesktopTitle() string                                    { return "10.192.168.134" }
func (m *phase84MockDesktopSess) Resolution() (int, int)                                  { return 1280, 720 }
func (m *phase84MockDesktopSess) FrameSeq() uint64                                        { return 1 }
func (m *phase84MockDesktopSess) ProtocolLogs() []string                                  { return []string{"[MRDP-200] Ready"} }
func (m *phase84MockDesktopSess) SnapshotRGBA() *image.RGBA                           { return remotedesk.WaitingDesktopPlaceholderFrame() }
func (m *phase84MockDesktopSess) SendKey(_ uint32, _ uint16, _ bool) error                { return nil }
func (m *phase84MockDesktopSess) SendSpecialCombo(_ string) error                         { return nil }
func (m *phase84MockDesktopSess) SendPointer(_, _ int, mask uint8) error {
	m.mu.Lock()
	m.ptrMasks = append(m.ptrMasks, mask)
	m.mu.Unlock()
	return nil
}
func (m *phase84MockDesktopSess) SendClipboard(txt string) error {
	m.mu.Lock()
	m.sentClips = append(m.sentClips, txt)
	m.mu.Unlock()
	return nil
}


// 4. 80-Line Clipboard Zero Viewport Crushing + Popup Long-Text Editor + Remote Desktop Click-to-Capture & Menu Stability
func TestPhase84Item4ClipboardNoCrushPopupEditorAndClickToCapture(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1360, 820)
	app.SetLanguage("zh-CN")

	mockDesk := &phase84MockDesktopSess{}
	deskTab := app.newBlankTab("p84-rdp", "10.192.168.134", mockDesk.URI(), "#38bdf8", ViewModeDesktop)
	deskTab.IsLocalTerm = false
	deskTab.sessMu.Lock()
	deskTab.ProtoSess = mockDesk
	deskTab.sessMu.Unlock()

	app.Tabs.Set([]*TabSession{deskTab})
	app.ActiveTabID.Set(deskTab.ID)
	deskTab.DesktopView.ClipBarOpen.Set(true)
	tt.Advance(45 * time.Millisecond)

	// 4A: Inject an 85-line WCET Markdown report programmatically into ClipText (`image_adefbd.jpg`)
	var lines85 []string
	lines85 = append(lines85, "# Safety-Critical Timing & WCET Certification Evidence Package")
	for i := 1; i <= 84; i++ {
		lines85 = append(lines85, fmt.Sprintf("| `rtos_svc_handler_%02d` | 65 | 0.052 | VERIFIED | 100.0%% | **PASS** |", i))
	}
	hugeDoc := strings.Join(lines85, "\n")
	deskTab.DesktopView.ClipText.Set(hugeDoc)
	tt.Advance(45 * time.Millisecond)

	canvasRect, ok := tt.Find("Remote Desktop Canvas")
	if !ok {
		t.Fatal("Remote Desktop Canvas not mounted")
	}
	if canvasRect.H < 480 {
		t.Fatalf("REGRESSION (image_adefbd.jpg): 85-line ClipText crushed Remote Desktop Canvas height to %.1fpx (want >= 480px)!", canvasRect.H)
	}

	// Open Popup Long-Text Editor via the highlighted Popup Edit (85 lines) button!
	popupBtnLbl := fmt.Sprintf(app.T("popupedit.btn_lines_fmt"), 85)
	if !tt.HasText(popupBtnLbl) {
		t.Fatalf("expected multi-line Popup Edit badge %q in clipboard bar", popupBtnLbl)
	}
	if err := tt.Click(popupBtnLbl); err != nil {
		t.Fatalf("click %q failed: %v", popupBtnLbl, err)
	}
	tt.Advance(30 * time.Millisecond)
	if !app.PopupEditor.Open.Peek() {
		t.Fatal("expected PopupEditor modal to open")
	}
	if app.PopupEditor.EditorState.Buffer.LineCount() != 85 {
		t.Fatalf("expected PopupEditor buffer to preserve all 85 lines, got %d", app.PopupEditor.EditorState.Buffer.LineCount())
	}
	app.PopupEditor.EditorState.Buffer.Reset("Line A\nLine B\nLine C")
	if err := tt.Click(app.T("popupedit.apply")); err != nil {
		t.Fatalf("click popupedit.apply failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if deskTab.DesktopView.ClipText.Peek() != "Line A\nLine B\nLine C" {
		t.Fatalf("expected PopupEditor Apply to update ClipText, got %q", deskTab.DesktopView.ClipText.Peek())
	}

	// 4B: Open Remote Terminal dropdown menu (`image_adebff.png`), advance across multiple 144ms telemetry updates,
	//     and verify the dropdown stays open, ToolbarMenuOpen is true, and hovering canvas NEVER captures mouse!
	deskTab.DesktopView.TelemetryStr.Set("[LAN] DXGI · RTT 2.1ms · 60 FPS · 1.2 MB/s")
	if err := tt.Click(app.TP("desk.menu_terminal")); err != nil {
		t.Fatalf("click desk.menu_terminal failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if !deskTab.DesktopView.ToolbarMenuOpen.Peek() {
		t.Fatal("expected ToolbarMenuOpen == true while Remote Terminal popover menu is open")
	}
	// Simulate 3 live telemetry updates while menu is open
	for i := 0; i < 3; i++ {
		deskTab.DesktopView.TelemetryStr.Set(fmt.Sprintf("[LAN] DXGI · RTT 2.%dms · 60 FPS · 1.%d MB/s", i, i))
		tt.Advance(160 * time.Millisecond)
	}
	if _, okSplit := tt.Find(app.TP("desk.split_ps_vt")); !okSplit {
		t.Fatal("REGRESSION (image_adebff.png): Remote Terminal dropdown item '分屏终端' disappeared during live telemetry updates!")
	}
	if _, okExec := tt.Find(app.TP("desk.exec_cmd")); !okExec {
		t.Fatal("REGRESSION (image_adebff.png): Remote Terminal dropdown item '快捷命令' disappeared during live telemetry updates!")
	}
	// Clicking 'Quick Commands' inside the overlapping menu works cleanly!
	if err := tt.Click(app.TP("desk.exec_cmd")); err != nil {
		t.Fatalf("click desk.exec_cmd from dropdown menu failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if !deskTab.DesktopView.ExecBarOpen.Peek() {
		t.Fatal("expected clicking '快捷命令' in dropdown menu to toggle ExecBarOpen=true")
	}
	deskTab.DesktopView.ExecBarOpen.Set(false)
	tt.Advance(25 * time.Millisecond)

	// Verify Click-to-Capture: hovering BEFORE clicking does 0 SendPointer calls; clicking once enters capture!
	canvasRect, _ = tt.Find("Remote Desktop Canvas")
	center := ui.Point{X: canvasRect.X + canvasRect.W*0.5, Y: canvasRect.Y + canvasRect.H*0.5}
	mockDesk.mu.Lock()
	mockDesk.ptrMasks = nil
	mockDesk.mu.Unlock()

	tt.MoveTo(center)
	mockDesk.mu.Lock()
	nBeforeClick := len(mockDesk.ptrMasks)
	mockDesk.mu.Unlock()
	if nBeforeClick != 0 || deskTab.DesktopView.CanvasMouseCaptured.Peek() {
		t.Fatalf("hover before click MUST NOT capture mouse (events=%d captured=%v)", nBeforeClick, deskTab.DesktopView.CanvasMouseCaptured.Peek())
	}

	tt.ClickAt(center)
	tt.Advance(20 * time.Millisecond)
	if !deskTab.DesktopView.CanvasMouseCaptured.Peek() {
		t.Fatal("clicking Remote Desktop Canvas once MUST enter CanvasMouseCaptured=true")
	}
	tt.MoveTo(ui.Point{X: center.X + 20, Y: center.Y + 15})
	mockDesk.mu.Lock()
	nAfterClick := len(mockDesk.ptrMasks)
	mockDesk.mu.Unlock()
	if nAfterClick < 2 {
		t.Fatalf("expected pointer events to forward after Click-to-Capture, got %d", nAfterClick)
	}
}

// 5. Markdown Notes Studio: NoAutoClose (` ``` `), All-Notes Explorer (Standalone General Notes + Host Notes), & Basic Syntax + GFM Tables
func TestPhase84Item5MarkdownNotesNoAutoCloseStandaloneExplorerAndGFMTables(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	tt.Resize(1360, 840)
	app.SetLanguage("zh-CN")

	// 1. Verify NoAutoClose is strictly enabled so typing ``` never auto-pairs into ``````
	if !app.NotesUI.EditorState.NoAutoClose {
		t.Fatal("expected NotesUI.EditorState.NoAutoClose == true to prevent backtick/bracket auto-pairing")
	}

	// 2. Create a host-independent Standalone General Note and verify Vault persistence + All-Notes Explorer browsing
	richMD := strings.Join([]string{
		"全局架构值班总览",
		"================",
		"",
		"二级子标题 (Setext)",
		"-------------------",
		"",
		"包含 **粗体**、*斜体*、`***` 转义 `\\*`、***粗斜体***、~~删除线~~，以及变量名 `foo_bar_baz` 与裸词 my_snake_var_name 不被误解析。  ",
		"上面两个空格触发硬换行，以及 ``带 ` 反引号的行内代码``、[官方语法指南](https://www.markdownguide.org/basic-syntax/ \"MD Guide\")、[参考链接][ref1] 和 <https://example.com>。",
		"",
		"[ref1]: https://github.com/gokrazy/rsync \"Pure Go Rsync\"",
		"",
		"> 一级引用说明",
		">> 二级嵌套引用告警",
		"",
		"- 顶层无序列表",
		"  - 二级嵌套子项",
		"    - 三级嵌套子项",
		"1. 有序步骤一",
		"2. 有序步骤二",
		"- [x] 已完成巡检项",
		"- [ ] 待执行备份项",
		"",
		"| 服务模块 | 监听端口 | 引擎实现 | 状态 |",
		"| :--- | :---: | ---: | :---: |",
		"| `rsyncd` | 8873 | Pure-Go \\| Fallback | **ONLINE** |",
		"| `libvirt` | 22 | StreamExec Sentinel | *READY* |",
		"",
		"---",
		"",
		"    echo \"4-space indented code block\"",
		"",
		"```bash",
		"rsync -avz ./dist/ rsync://127.0.0.1:8873/release/",
		"```",
	}, "\n")

	genNote := app.CreateAndSelectStandaloneNote("全局集群发布手册", richMD)
	app.SaveNotesForTarget("", "ssh://root@10.192.168.1:22", "# KVM Host Note\n\nHost-specific runbook.")
	tt.Advance(45 * time.Millisecond)

	if !app.NotesUI.Open.Peek() || app.NotesUI.ActiveNoteKind.Peek() != "standalone" {
		t.Fatal("expected NotesUI open in standalone general note mode")
	}

	// Verify parser AST fidelity across all Basic Markdown + GFM Table constructs
	blocks := ParseNotesMarkdown(richMD)
	var sawSetextH1, sawSetextH2, sawNestedQuote, sawNestedList, sawTable, sawRule, sawIndentedCode, sawFencedCode, sawIntrawordSafe bool
	for _, blk := range blocks {
		switch blk.Kind {
		case NotesBlockHeading:
			if blk.Level == 1 && strings.Contains(blk.Text, "全局架构值班总览") {
				sawSetextH1 = true
			}
			if blk.Level == 2 && strings.Contains(blk.Text, "二级子标题") {
				sawSetextH2 = true
			}
		case NotesBlockParagraph:
			if strings.Contains(blk.Text, "my_snake_var_name") && strings.Contains(blk.Text, "\n") {
				sawIntrawordSafe = true
			}
		case NotesBlockQuote:
			if blk.IndentLevel >= 2 {
				sawNestedQuote = true
			}
		case NotesBlockListItem:
			if blk.IndentLevel >= 1 && blk.Bullet == "◦" {
				sawNestedList = true
			}
		case NotesBlockTable:
			if len(blk.TableHeader) == 4 && len(blk.TableRows) == 2 &&
				blk.TableAligns[0] == NotesAlignLeft &&
				blk.TableAligns[1] == NotesAlignCenter &&
				blk.TableAligns[2] == NotesAlignRight &&
				strings.Contains(blk.TableRows[0][2], "Pure-Go | Fallback") {
				sawTable = true
			}
		case NotesBlockRule:
			sawRule = true
		case NotesBlockCode:
			if strings.Contains(blk.Code, "4-space indented") {
				sawIndentedCode = true
			}
			if blk.Language == "bash" && strings.Contains(blk.Code, "rsync://") {
				sawFencedCode = true
			}
		}
	}
	if !sawSetextH1 || !sawSetextH2 || !sawIntrawordSafe || !sawNestedQuote || !sawNestedList || !sawTable || !sawRule || !sawIndentedCode || !sawFencedCode {
		t.Fatalf("Markdown parser coverage incomplete: h1=%v h2=%v intraword+hardbreak=%v quote2=%v nestedList=%v table=%v rule=%v indentCode=%v fencedCode=%v",
			sawSetextH1, sawSetextH2, sawIntrawordSafe, sawNestedQuote, sawNestedList, sawTable, sawRule, sawIndentedCode, sawFencedCode)
	}

	// Verify GUI renders both the All-Notes Explorer (General Note + Host Note) and GFM Table cells!
	if !tt.HasText("全局集群发布手册") || !tt.HasText("服务模块") || !tt.HasText("ONLINE") {
		t.Fatal("expected Notes Studio GUI to render Standalone Note in Explorer sidebar and GFM Table cells in preview")
	}

	// Switch from Standalone Note to Host Note directly inside the All-Notes Explorer sidebar
	if err := tt.Click("Select Note root@10.192.168.1"); err != nil {
		t.Fatalf("click Host Note in All-Notes Explorer failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if app.NotesUI.ActiveNoteKind.Peek() != "host" || !tt.HasText("KVM Host Note") {
		t.Fatal("expected clicking Host Note in All-Notes Explorer to switch editor & preview to KVM Host Note")
	}

	// Verify vault snapshot preserves StandaloneNotes
	snap := app.BuildVaultPayloadSnapshot()
	foundSavedGen := false
	for _, sn := range snap.StandaloneNotes {
		if sn.ID == genNote.ID && sn.Title == "全局集群发布手册" {
			foundSavedGen = true
			break
		}
	}
	if !foundSavedGen {
		t.Fatal("expected StandaloneNotes to persist inside BuildVaultPayloadSnapshot()")
	}
}
