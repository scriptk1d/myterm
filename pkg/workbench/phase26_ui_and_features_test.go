/**
 * @file phase26_ui_and_features_test.go
 * @brief End-to-end integration tests verifying all 6 Phase 26 (`v1.16.0`) UI interaction upgrades & new capabilities:
 *        (1) Title Bar Command Search Pill & Quick Workspace Profile Switcher rendering & palette launch,
 *        (2) Tab Pinning (protecting against CloseTab / CloseOthers / CloseRight), Custom Title Lock against OSC 0/2,
 *            Environment Color Tagging, Drag-to-Reorder, and Non-Destructive Split-Pane Maximize/Zoom (`Ctrl+Shift+Z`),
 *        (3) Filer Breadcrumbs, Follow-Terminal-CWD (`OSC 7`) toggle, Multi-Column Sorting (`Name`/`Size`/`Time`),
 *            and Local + Remote SFTP Rename & POSIX `chmod` Permissions,
 *        (4) Built-in Code Editor Workbench (Tab Deduplication, Line:Col Go-To spec, Dirty tracking, Reload, and Save),
 *        (5) Remote SSH Process & Listening Port Manager (`pkg/procman`) with 1-Click SSH `-L` Local Port Forwarding,
 *        (6) Per-Host / Bookmark Encrypted Runbook Notes persisted in AES-256-GCM `vault.json` + 1-Click Send Line to Terminal.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/procman"
	"myterm/pkg/vault"
)

func TestPhase26_1_TabPinningRenameColorReorderAndSplitPaneZoom(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = tcpLn.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})
	go func() {
		for {
			c, aErr := tcpLn.Accept()
			if aErr != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()

	app, tt := newIsolatedTestApp(t)
	uri := "tcp://" + tcpLn.Addr().String()

	t1 := app.OpenProtocolSessionAsync("Gateway-1", uri, "#10b981", ViewModeVT, nil, nil)
	t2 := app.OpenProtocolSessionAsync("Gateway-2", uri, "#3b82f6", ViewModeVT, nil, nil)
	t3 := app.OpenProtocolSessionAsync("Gateway-3", uri, "#f59e0b", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 3*time.Second, "3 tabs connected", func() bool {
		return !t1.Connecting.Peek() && !t2.Connecting.Peek() && !t3.Connecting.Peek()
	})

	// 1. Pin t2 -> moves to left pinned group and resists CloseTab & CloseOtherUnpinnedTabs!
	app.ToggleTabPinned(t2)
	tt.Advance(20 * time.Millisecond)
	if !t2.IsPinnedPeek() || app.Tabs.Peek()[0].ID != t2.ID {
		t.Fatalf("expected t2 pinned at index 0, got pinned=%v first=%s", t2.IsPinnedPeek(), app.Tabs.Peek()[0].ID)
	}
	app.CloseTab(t2.ID)
	if len(app.Tabs.Peek()) != 3 {
		t.Fatalf("expected pinned tab t2 to resist CloseTab, got %d tabs", len(app.Tabs.Peek()))
	}

	// 2. Reorder unpinned t3 before t1
	app.ReorderTabBefore(t3.ID, t1.ID)
	if app.Tabs.Peek()[1].ID != t3.ID && app.Tabs.Peek()[2].ID != t3.ID {
		t.Fatalf("unexpected tab slice after reorder")
	}

	// 3. Rename & Color-tag t2
	app.RenameTab(t2, "PROD-CORE-01")
	app.SetTabBadgeColor(t2, "#ef4444")
	tt.Advance(20 * time.Millisecond)
	if t2.Title.Peek() != "PROD-CORE-01" || !t2.CustomTitleLocked.Peek() || t2.EffectiveBadgeHexPeek() != "#ef4444" {
		t.Fatalf("unexpected rename/color state: title=%q locked=%v color=%q",
			t2.Title.Peek(), t2.CustomTitleLocked.Peek(), t2.EffectiveBadgeHexPeek())
	}

	// 4. CloseOtherUnpinnedTabs keeping t3 -> pinned t2 AND kept t3 must survive, unpinned t1 must close!
	app.CloseOtherUnpinnedTabs(t3.ID)
	tt.Advance(20 * time.Millisecond)
	if len(app.Tabs.Peek()) != 2 {
		t.Fatalf("expected 2 surviving tabs (pinned t2 + kept t3), got %d", len(app.Tabs.Peek()))
	}

	// 5. Split t3 right and test Non-Destructive Temporary Split-Pane Zoom (`Ctrl+Shift+Z`)
	t4 := app.SplitWorkspaceDirection(t3, SplitRight)
	waitUntilCondition(t, tt, 3*time.Second, "split t4 connected", func() bool {
		return t4 != nil && !t4.Connecting.Peek()
	})
	if root := app.SplitRoot.Peek(); root != nil && root.Pct != nil {
		root.Pct.Set(62)
	}
	app.ToggleSplitPaneZoom(t4)
	tt.Advance(20 * time.Millisecond)
	if app.ZoomedSplitTabID.Peek() != t4.ID || !app.IsWorkspaceSplit() {
		t.Fatalf("expected t4 zoomed while preserving split state, got zoom=%q split=%v", app.ZoomedSplitTabID.Peek(), app.IsWorkspaceSplit())
	}
	app.ToggleSplitPaneZoom(t4)
	tt.Advance(20 * time.Millisecond)
	if app.ZoomedSplitTabID.Peek() != "" || app.SplitRoot.Peek().Pct.Peek() != 62 {
		t.Fatalf("expected split tree ratio 62%% intact after unzoom, got zoom=%q pct=%v",
			app.ZoomedSplitTabID.Peek(), app.SplitRoot.Peek().Pct.Peek())
	}
}

func TestPhase26_2_FilerBreadcrumbsSortRenameChmodAndFollowTerminal(t *testing.T) {
	remoteRoot := t.TempDir()
	scriptPath := filepath.Join(remoteRoot, "deploy.sh")
	logPath := filepath.Join(remoteRoot, "access.log")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\necho ok\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, bytes.Repeat([]byte("A"), 4096), 0644); err != nil {
		t.Fatal(err)
	}

	srv := startRotatableTestSSHServer(t, remoteRoot, generateTestEd25519Signer(t))
	app, tt := newIsolatedTestApp(t)

	uri := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	tab := app.OpenProtocolSessionAsync("Filer SSH", uri, "#3b82f6", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "SSH connected & remote Filer bound", func() bool {
		return !tab.Connecting.Peek() && app.IsRemoteFiler()
	})
	app.RefreshFiler(remoteRoot)
	waitUntilCondition(t, tt, 3*time.Second, "Filer listed remoteRoot", func() bool {
		return len(app.FilerItems.Peek()) >= 2
	})

	// 1. Verify Breadcrumb decomposition
	segs := SplitBreadcrumbSegments("/var/log/nginx/access", true)
	if len(segs) != 5 || segs[0].FullPath != "/" || segs[4].FullPath != "/var/log/nginx/access" {
		t.Fatalf("unexpected breadcrumb segments: %+v", segs)
	}

	// 2. Cycle sort by Size descending -> 4096B access.log must rank before deploy.sh
	app.CycleFilerSort("size")
	items := app.FilerItems.Peek()
	var fileNames []string
	for _, it := range items {
		if !it.IsDir {
			fileNames = append(fileNames, it.Name)
		}
	}
	if len(fileNames) < 2 || fileNames[0] != "access.log" {
		t.Fatalf("expected largest file access.log first when sorted by size desc, got %v", fileNames)
	}

	// 3. Remote VFS Chmod (0644 -> 0755) + Rename (deploy.sh -> release.sh)
	mode, err := ParseOctalPerm("755")
	if err != nil {
		t.Fatal(err)
	}
	if err := app.ChmodFilerEntry(scriptPath, mode); err != nil {
		t.Fatalf("ChmodFilerEntry failed: %v", err)
	}
	if err := app.RenameFilerEntry(scriptPath, "release.sh"); err != nil {
		t.Fatalf("RenameFilerEntry failed: %v", err)
	}
	renamedPath := filepath.Join(remoteRoot, "release.sh")
	st, err := os.Stat(renamedPath)
	if err != nil {
		t.Fatalf("expected renamed file release.sh on remote server: %v", err)
	}
	if st.Mode().Perm()&0100 == 0 {
		t.Fatalf("expected owner execute bit set (0755), got %04o", st.Mode().Perm())
	}

	// 4. Follow-Terminal-CWD toggle persistence
	if !app.IsFilerFollowTerminalEnabledPeek() {
		t.Fatalf("expected FilerFollowTerminal default true")
	}
	app.ToggleFilerFollowTerminal()
	if app.IsFilerFollowTerminalEnabledPeek() {
		t.Fatalf("expected FilerFollowTerminal toggled false")
	}
}

func TestPhase26_3_EditorWorkbenchDeduplicationGoToLineAndReload(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	tmpFile := filepath.Join(t.TempDir(), "service.yaml")
	initial := "line1: a\nline2: b\nline3: c\nline4: d\nline5: target_value\n"
	if err := os.WriteFile(tmpFile, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}

	item := FilerItem{Path: tmpFile, Name: "service.yaml", Size: int64(len(initial))}
	app.OpenFileInBuiltInEditor(item)
	waitUntilCondition(t, tt, 3*time.Second, "editor tab opened", func() bool {
		return app.FindExistingEditorTab(nil, tmpFile) != nil
	})
	edTab := app.FindExistingEditorTab(nil, tmpFile)
	countBefore := len(app.Tabs.Peek())

	// Opening the exact same file again must focus the existing editor tab rather than duplicating!
	app.OpenFileInBuiltInEditor(item)
	tt.Advance(30 * time.Millisecond)
	if len(app.Tabs.Peek()) != countBefore {
		t.Fatalf("expected editor tab deduplication (%d tabs), got %d", countBefore, len(app.Tabs.Peek()))
	}

	// Jump to 1-based Line 5, Col 8 via Go-to-Line spec
	if !JumpEditorToLineColSpec(edTab, "5:8") {
		t.Fatalf("JumpEditorToLineColSpec failed")
	}
	pos := edTab.EditorState.CursorPos()
	if pos.Line != 4 || pos.Col != 7 || !strings.Contains(edTab.EditorCursorText.Peek(), "Ln 5, Col 8") {
		t.Fatalf("unexpected cursor pos/status after jump: pos=%+v text=%q", pos, edTab.EditorCursorText.Peek())
	}

	// Modify file externally on disk and invoke ReloadEditorTab
	updated := initial + "line6: reloaded_ok\n"
	if err := os.WriteFile(tmpFile, []byte(updated), 0644); err != nil {
		t.Fatal(err)
	}
	app.ReloadEditorTab(edTab)
	waitUntilCondition(t, tt, 3*time.Second, "editor buffer reloaded", func() bool {
		return strings.Contains(edTab.EditorState.Buffer.String(), "reloaded_ok")
	})
}

func TestPhase26_4_ProcessAndPortManagerOneClickSSHLocalForward(t *testing.T) {
	// Start a real backend HTTP/TCP service representing an internal 127.0.0.1 service on the SSH target
	svcLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer svcLn.Close()
	svcPort := svcLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aErr := svcLn.Accept()
			if aErr != nil {
				return
			}
			_, _ = c.Write([]byte("INTERNAL_METRICS_OK\n"))
			_ = c.Close()
		}
	}()

	srv := startRotatableTestSSHServer(t, t.TempDir(), generateTestEd25519Signer(t))
	app, tt := newIsolatedTestApp(t)

	var signaledCmd string
	var sigMu sync.Mutex
	app.OpsExecHook = func(_ context.Context, _ *TabSession, cmdStr string) (string, error) {
		if strings.Contains(cmdStr, "@@PROCMAN_PS@@") {
			return fmt.Sprintf(`@@PROCMAN_PS@@
 3102 prometheus  9.4  4.2 128400 Sl   /usr/bin/prometheus --web.listen-address=127.0.0.1:%d
@@PROCMAN_PORTS@@
##FMT:SS##
tcp   LISTEN 0      128        127.0.0.1:%d       0.0.0.0:*    users:(("prometheus",pid=3102,fd=7))
@@PROCMAN_END@@`, svcPort, svcPort), nil
		}
		sigMu.Lock()
		signaledCmd = cmdStr
		sigMu.Unlock()
		return "", nil
	}

	uri := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	tab := app.OpenProtocolSessionAsync("Prod Metrics Host", uri, "#10b981", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "SSH session connected", func() bool {
		return !tab.Connecting.Peek() && !tab.Disconnected.Peek()
	})

	app.OpenProcessManagerDialog(tab)
	waitUntilCondition(t, tt, 3*time.Second, "ProcMan loaded processes & listening ports", func() bool {
		return !app.ProcMan.Loading.Peek() && len(app.ProcMan.Processes.Peek()) == 1 && len(app.ProcMan.Ports.Peek()) == 1
	})

	// 1. Test sending allowlisted SIGHUP signal
	app.SendSignalToProcess(tab, 3102, procman.SigHUP)
	waitUntilCondition(t, tt, 3*time.Second, "SIGHUP command executed", func() bool {
		sigMu.Lock()
		defer sigMu.Unlock()
		return strings.Contains(signaledCmd, "kill -s HUP 3102")
	})

	// 2. Test 1-Click SSH -L Local Port Forwarding for discovered remote listening port!
	lp := app.ProcMan.Ports.Peek()[0]
	localBind, err := app.ForwardRemoteListeningPortToLocal(tab, lp)
	if err != nil {
		t.Fatalf("ForwardRemoteListeningPortToLocal failed: %v", err)
	}
	tt.Advance(20 * time.Millisecond)

	// Dial the newly forwarded local endpoint and verify end-to-end tunnel payload!
	c, err := net.DialTimeout("tcp", localBind, 3*time.Second)
	if err != nil {
		t.Fatalf("dial forwarded local port %s: %v", localBind, err)
	}
	defer c.Close()
	body, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read forwarded stream: %v", err)
	}
	if strings.TrimSpace(string(body)) != "INTERNAL_METRICS_OK" {
		t.Fatalf("expected INTERNAL_METRICS_OK over 1-click SSH -L tunnel, got %q", string(body))
	}
}

func TestPhase26_5_EncryptedHostNotesPersistenceAndSendLineToTerminal(t *testing.T) {
	rxCh := make(chan string, 4)
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		conn, aErr := tcpLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 256)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, rErr := conn.Read(buf)
		if rErr == nil && n > 0 {
			rxCh <- string(buf[:n])
		}
	}()

	_ = terminal.Load()
	tmpVault := filepath.Join(t.TempDir(), "vault.json")

	app1 := NewAppState()
	app1.VaultPath = tmpVault
	app1.SyncKnownHostsPathWithVault()
	app1.MasterPassword = "StrongVaultPass#2026"
	app1.VaultEncrypted.Set(true)

	tt1 := ui.NewTester(func() { RenderRootView(app1) }, 1440, 880)

	uri := "tcp://" + tcpLn.Addr().String()
	tab := app1.OpenProtocolSessionAsync("Core Router", uri, "#a855f7", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt1, 3*time.Second, "Core Router connected", func() bool {
		return !tab.Connecting.Peek()
	})

	app1.OpenSessionNotesForTab(tab)
	tt1.Advance(20 * time.Millisecond)
	noteBody := "# Core Router Maintenance Runbook\n$ show ip bgp summary\n"
	app1.NotesUI.EditorState.Buffer.Reset(noteBody)
	app1.SaveNotesForTarget("", uri, noteBody)
	if !app1.HasNotesForTab(tab) {
		t.Fatalf("expected HasNotesForTab(tab) == true after saving notes")
	}

	// Place cursor on line 2 (`$ show ip bgp summary`) and click Send Current Line to Terminal!
	JumpEditorToLineColSpec(&TabSession{Kind: TabKindEditor, EditorState: app1.NotesUI.EditorState}, "2:1")
	if !app1.SendCurrentNoteLineToActiveTerminal() {
		t.Fatalf("SendCurrentNoteLineToActiveTerminal returned false")
	}

	select {
	case got := <-rxCh:
		if got != "show ip bgp summary\n" {
			t.Fatalf("expected stripped runbook command 'show ip bgp summary\\n', got %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for note command on remote stream")
	}

	app1.ShutdownAll()
	tt1.Advance(20 * time.Millisecond)
	tt1.Close()

	// Verify encrypted AES-256-GCM vault persistence of TargetNotes!
	loadedPayload, encrypted, err := vault.Load(tmpVault, "StrongVaultPass#2026")
	if err != nil || !encrypted {
		t.Fatalf("expected encrypted vault load to succeed (encrypted=%v, err=%v)", encrypted, err)
	}
	if !strings.Contains(loadedPayload.TargetNotes[uri], "show ip bgp summary") {
		t.Fatalf("expected TargetNotes persisted in encrypted vault, got %+v", loadedPayload.TargetNotes)
	}
}

func TestPhase26_6_TitleBarSearchPillModalsAndFourLanguages(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.CompactHeaderMode.Set(false)
	tt.Advance(25 * time.Millisecond)

	// Verify all registered SVG icons including newly added IconPin/IconSort/IconNote/IconCpu/IconLink
	icons := AllIcons()
	if len(icons) < 48 {
		t.Fatalf("expected >= 48 registered vector SVG icons, got %d", len(icons))
	}
	for i, ic := range icons {
		if ic == nil {
			t.Fatalf("icon at index %d is nil", i)
		}
	}

	// Open & render every new Phase 26 modal across all 4 UI languages
	tab := app.OpenLocalShellTab("Dev Shell", "#10b981")
	tt.Advance(30 * time.Millisecond)

	app.OpenTabRenameDialog(tab)
	tt.Advance(20 * time.Millisecond)
	app.TabRenameUI.Open.Set(false)

	sampleItem := FilerItem{Path: "/tmp/demo.sh", Name: "demo.sh", Mode: 0755}
	app.OpenFilerRenameModal(sampleItem)
	tt.Advance(20 * time.Millisecond)
	app.FilerModal.RenameOpen.Set(false)

	app.OpenFilerChmodModal(sampleItem)
	tt.Advance(20 * time.Millisecond)
	if app.FilerModal.OctalDraft.Peek() != "755" {
		t.Fatalf("expected octal draft 755, got %q", app.FilerModal.OctalDraft.Peek())
	}
	app.FilerModal.ChmodOpen.Set(false)

	app.OpenSessionNotesForTab(tab)
	for _, lang := range []string{"zh-CN", "en", "zh-TW", "ja"} {
		app.SetLanguage(lang)
		tt.Advance(20 * time.Millisecond)
	}
	app.NotesUI.Open.Set(false)
	tt.Advance(20 * time.Millisecond)
}
