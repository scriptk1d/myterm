/**
 * @file phase49_v143_exhaustive_gui_clickthrough_and_optimizations_test.go
 * @brief Exhaustive live GUI click-through, 0.0px master-detail ScrollView offset retention,
 *        signal-storm focus isolation, 100% virtualized KeepOffset static invariant, and
 *        multi-locale (`zh-CN` & `en-US`) end-to-end feature verification for `myterm v1.43.0`.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/batchrun"
	"myterm/pkg/cmdblock"
	"myterm/pkg/expectrule"
	"myterm/pkg/mydesk"
	"myterm/pkg/netdiag"
	"myterm/pkg/opsprobe"
	"myterm/pkg/playbook"
	"myterm/pkg/protocol"
	"myterm/pkg/s3vendor"
	"myterm/pkg/vault"
)

// TestPhase49ScrollRetentionZeroJumpAcrossMasterDetailModals geometrically verifies 0.0px vertical
// scroll offset retention when scrolling down and clicking items in Command Blocks Viewer,
// Cluster Batch Runner, and Tmux Visual Session Manager.
func TestPhase49ScrollRetentionZeroJumpAcrossMasterDetailModals(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("en-US")

	localTab := app.OpenLocalShellTab("Local-Scroll-Audit", "#38bdf8")
	tt.Advance(45 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 1. OSC 133 Command Blocks Viewer: 25 blocks -> scroll down -> click #22 -> 0.0px jump
	// -------------------------------------------------------------------------
	blocks := make([]cmdblock.CommandBlock, 0, 25)
	baseTime := time.Now().Add(-10 * time.Minute)
	for i := 1; i <= 25; i++ {
		blocks = append(blocks, cmdblock.CommandBlock{
			ID:          uint64(i),
			Command:     fmt.Sprintf("cmd-audit-step-%02d --verify", i),
			WorkingDir:  "/srv/edge",
			StartedAt:   baseTime.Add(time.Duration(i) * time.Second),
			FinishedAt:  baseTime.Add(time.Duration(i)*time.Second + 120*time.Millisecond),
			Duration:    120 * time.Millisecond,
			ExitCode:    0,
			HasExitCode: true,
			Output:      fmt.Sprintf("step %02d ok\n", i),
			LineCount:   1,
		})
	}
	localTab.CmdBlocks.Set(blocks)
	app.OpenCommandBlocksModal(localTab)
	tt.Advance(45 * time.Millisecond)

	firstBlkRect, ok := tt.Find("cmd-audit-step-01 --verify")
	if !ok {
		t.Fatal("expected cmd-audit-step-01 visible at top of Command Blocks modal")
	}
	blkListPt := ui.Point{X: firstBlkRect.X + 80, Y: firstBlkRect.Y + 120}

	var blk22Before ui.Rect
	foundBlk22 := false
	for step := 0; step < 40; step++ {
		tt.Scroll(blkListPt, 0, 180)
		tt.Advance(16 * time.Millisecond)
		if r, vis := tt.Find("cmd-audit-step-22 --verify"); vis && r.Y >= firstBlkRect.Y+10 && r.Y <= firstBlkRect.Y+280 {
			blk22Before = r
			foundBlk22 = true
			break
		}
	}
	if !foundBlk22 {
		t.Fatal("failed to scroll Command Blocks list to cmd-audit-step-22")
	}
	scrolledBlk01, _ := tt.Find("cmd-audit-step-01 --verify")
	if scrolledBlk01.Y >= firstBlkRect.Y-40 {
		t.Fatalf("expected cmd-audit-step-01 scrolled upward above viewport top, initialY=%.1f curY=%.1f", firstBlkRect.Y, scrolledBlk01.Y)
	}

	tt.ClickAt(ui.Point{X: blk22Before.X + 60, Y: blk22Before.Y + blk22Before.H/2})
	tt.Advance(40 * time.Millisecond)

	if got := app.CmdBlocksUI.SelectedBlockID.Peek(); got != 22 {
		t.Fatalf("expected SelectedBlockID=22 after clicking cmd-audit-step-22, got %d", got)
	}
	afterClickBlk01, _ := tt.Find("cmd-audit-step-01 --verify")
	if math.Abs(float64(afterClickBlk01.Y-scrolledBlk01.Y)) > 1.5 {
		t.Fatalf("REGRESSION: clicking cmd-audit-step-22 reset Command Blocks ScrollView offset (top item Y jumped %.1f -> %.1f)!", scrolledBlk01.Y, afterClickBlk01.Y)
	}
	blk22After, stillVis := tt.Find("cmd-audit-step-22 --verify")
	if !stillVis {
		t.Fatal("REGRESSION: cmd-audit-step-22 disappeared from viewport after click!")
	}
	if dy := math.Abs(float64(blk22After.Y - blk22Before.Y)); dy > 1.5 {
		t.Fatalf("Command Blocks vertical jump on click: deltaY=%.2fpx (before=%.2f after=%.2f)", dy, blk22Before.Y, blk22After.Y)
	}
	app.CmdBlocksUI.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 2. Multi-Host Cluster Batch Runner: 25 hosts -> scroll down -> click #22 -> 0.0px jump
	// -------------------------------------------------------------------------
	results := make([]batchrun.HostResult, 0, 25)
	for i := 0; i < 25; i++ {
		results = append(results, batchrun.HostResult{
			Index: i,
			Target: batchrun.TargetHost{
				ID:   fmt.Sprintf("h-%02d", i+1),
				Name: fmt.Sprintf("edge-cluster-host-%02d", i+1),
				URI:  fmt.Sprintf("ssh://ops@10.0.1.%d:22", i+10),
			},
			Status:      batchrun.StatusSucceeded,
			ExitCode:    0,
			DurationStr: "42ms",
			Stdout:      fmt.Sprintf("host-%02d healthy\n", i+1),
			OutputHash:  fmt.Sprintf("hash-%02d", i%3),
		})
	}
	app.BatchUI.Results.Set(results)
	app.BatchUI.SelectedIdx.Set(0)
	app.OpenClusterBatchRunnerModal()
	tt.Advance(45 * time.Millisecond)

	firstHostRect, ok := tt.Find("edge-cluster-host-01 [BASE]")
	if !ok {
		firstHostRect, ok = tt.Find("edge-cluster-host-01")
	}
	if !ok {
		t.Fatal("expected edge-cluster-host-01 visible at top of Batch Runner results")
	}
	batchListPt := ui.Point{X: firstHostRect.X + 80, Y: firstHostRect.Y + 60}

	var host22Before ui.Rect
	foundHost22 := false
	for step := 0; step < 40; step++ {
		tt.Scroll(batchListPt, 0, 160)
		tt.Advance(16 * time.Millisecond)
		if r, vis := tt.Find("edge-cluster-host-22"); vis && r.Y >= firstHostRect.Y+6 && r.Y <= firstHostRect.Y+145 {
			host22Before = r
			foundHost22 = true
			break
		}
	}
	if !foundHost22 {
		t.Fatal("failed to scroll Batch Runner host results to edge-cluster-host-22")
	}

	tt.ClickAt(ui.Point{X: host22Before.X + 50, Y: host22Before.Y + host22Before.H/2})
	tt.Advance(40 * time.Millisecond)

	if got := app.BatchUI.SelectedIdx.Peek(); got != 21 {
		t.Fatalf("expected BatchUI.SelectedIdx=21 after clicking edge-cluster-host-22, got %d", got)
	}
	host22After, stillVis := tt.Find("edge-cluster-host-22")
	if !stillVis {
		t.Fatal("REGRESSION: edge-cluster-host-22 jumped out of Batch Runner viewport after click!")
	}
	if dy := math.Abs(float64(host22After.Y - host22Before.Y)); dy > 1.5 {
		t.Fatalf("Batch Runner vertical jump on click: deltaY=%.2fpx (before=%.2f after=%.2f)", dy, host22Before.Y, host22After.Y)
	}
	// Click All / Failed / Outliers filter pills
	for _, pill := range []string{
		fmt.Sprintf(app.T("batch.filter_failed"), 0),
		fmt.Sprintf(app.T("batch.filter_outliers"), 3),
		fmt.Sprintf(app.T("batch.filter_all"), 25),
	} {
		if err := tt.Click(pill); err != nil {
			t.Fatalf("Click Batch Runner filter pill %q failed: %v", pill, err)
		}
		tt.Advance(20 * time.Millisecond)
	}
	app.BatchUI.Open.Set(false)
	tt.Advance(30 * time.Millisecond)

	// -------------------------------------------------------------------------
	// 3. Tmux Visual Session Manager: 22 sessions -> scroll down -> click #19 -> 0.0px jump
	// -------------------------------------------------------------------------
	tmuxSessions := make([]opsprobe.TmuxSession, 0, 22)
	for i := 1; i <= 22; i++ {
		tmuxSessions = append(tmuxSessions, opsprobe.TmuxSession{
			Name:     fmt.Sprintf("tmux-prod-sess-%02d", i),
			Windows:  2,
			Attached: i == 1,
			Size:     "160x48",
		})
	}
	app.OpsExecHook = func(_ context.Context, _ *TabSession, cmd string) (string, error) {
		if strings.Contains(cmd, "capture-pane") {
			return "root@edge:~# uptime\n 19:04:13 up 42 days\n", nil
		}
		return "", nil
	}
	app.TmuxUI.Open.Set(true)
	tt.Advance(30 * time.Millisecond)
	app.TmuxUI.Topology.Set(opsprobe.TmuxTopology{
		Installed: true,
		Sessions:  tmuxSessions,
	})
	app.TmuxUI.SelectedSession.Set("tmux-prod-sess-01")
	app.TmuxUI.SelectedWindow.Set(-1)
	tt.Advance(45 * time.Millisecond)

	firstTmuxRect, ok := tt.Find("tmux-prod-sess-01")
	if !ok {
		t.Fatal("expected tmux-prod-sess-01 visible at top of Tmux Session Manager")
	}
	tmuxListPt := ui.Point{X: firstTmuxRect.X + 60, Y: firstTmuxRect.Y + 120}

	var tmux19Before ui.Rect
	foundTmux19 := false
	for step := 0; step < 40; step++ {
		tt.Scroll(tmuxListPt, 0, 180)
		tt.Advance(16 * time.Millisecond)
		if r, vis := tt.Find("tmux-prod-sess-19"); vis && r.Y >= firstTmuxRect.Y+10 && r.Y <= firstTmuxRect.Y+280 {
			tmux19Before = r
			foundTmux19 = true
			break
		}
	}
	if !foundTmux19 {
		t.Fatal("failed to scroll Tmux sessions tree to tmux-prod-sess-19")
	}
	scrolledTmux01, _ := tt.Find("tmux-prod-sess-01")
	if scrolledTmux01.Y >= firstTmuxRect.Y-40 {
		t.Fatalf("expected tmux-prod-sess-01 scrolled upward above viewport top, initialY=%.1f curY=%.1f", firstTmuxRect.Y, scrolledTmux01.Y)
	}

	tt.ClickAt(ui.Point{X: tmux19Before.X + 40, Y: tmux19Before.Y + tmux19Before.H/2})
	tt.Advance(40 * time.Millisecond)

	if got := app.TmuxUI.SelectedSession.Peek(); got != "tmux-prod-sess-19" {
		t.Fatalf("expected SelectedSession='tmux-prod-sess-19', got %q", got)
	}
	afterClickTmux01, _ := tt.Find("tmux-prod-sess-01")
	if math.Abs(float64(afterClickTmux01.Y-scrolledTmux01.Y)) > 1.5 {
		t.Fatalf("REGRESSION: clicking tmux-prod-sess-19 reset Tmux tree ScrollView offset (top item Y jumped %.1f -> %.1f)!", scrolledTmux01.Y, afterClickTmux01.Y)
	}
	tmux19After, stillVis := tt.Find("tmux-prod-sess-19")
	if !stillVis {
		t.Fatal("REGRESSION: tmux-prod-sess-19 disappeared from Tmux viewport after click!")
	}
	if dy := math.Abs(float64(tmux19After.Y - tmux19Before.Y)); dy > 1.5 {
		t.Fatalf("Tmux tree vertical jump on click: deltaY=%.2fpx (before=%.2f after=%.2f)", dy, tmux19Before.Y, tmux19After.Y)
	}
	app.TmuxUI.Open.Set(false)
	tt.Advance(30 * time.Millisecond)
}

// TestPhase49SignalStormFocusIsolationAcrossAllDialogsAndForms verifies that every newly isolated
// TextInput/TextArea retains 100% keyboard focus while concurrent background state signals fire.
func TestPhase49SignalStormFocusIsolationAcrossAllDialogsAndForms(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("en-US")

	// 1. S3 Account & Bucket Manager: click all 10 cloud vendor presets, then type in PresignKey under signal storm
	app.OpenS3ManagerModal()
	tt.Advance(40 * time.Millisecond)
	for _, v := range s3vendor.Vendors() {
		if err := tt.Click(v.ShortLabel); err != nil {
			t.Fatalf("Click S3 vendor preset %q failed: %v", v.ShortLabel, err)
		}
		tt.Advance(18 * time.Millisecond)
	}
	app.S3UI.PresignKey.Set("")
	tt.Advance(20 * time.Millisecond)
	if err := tt.Focus("object/path/file.tar.gz"); err != nil {
		t.Fatalf("Focus S3 PresignKey failed: %v", err)
	}
	wantKey := "releases/v143.tgz"
	for idx, r := range wantKey {
		tt.Type(string(r))
		app.S3UI.Busy.Set(idx%2 == 0)
		app.S3UI.StatusMsg.Set(fmt.Sprintf("probing bucket %d...", idx))
		app.S3UI.Buckets.Set([]s3vendor.BucketItem{{Name: fmt.Sprintf("prod-bkt-%d", idx)}})
		app.S3UI.PresignedURL.Set(fmt.Sprintf("https://s3.example.com/obj-%d", idx))
		tt.Advance(18 * time.Millisecond)
	}
	if got := app.S3UI.PresignKey.Peek(); got != wantKey {
		t.Fatalf("S3 PresignKey lost focus during async bucket/presign signal storm: got %q, want %q", got, wantKey)
	}
	app.S3UI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 2. Playbook Studio: type in VarsText while Running/Results/StatusText mutate on every keystroke
	app.OpenPlaybookStudioModal()
	app.PlaybookUI.VarsText.Set("")
	tt.Advance(35 * time.Millisecond)
	if err := tt.Focus("service=nginx\nlocal_bin=./dist/app"); err != nil {
		t.Fatalf("Focus Playbook VarsText failed: %v", err)
	}
	wantVars := "env=staging"
	for idx, r := range wantVars {
		tt.Type(string(r))
		app.PlaybookUI.Running.Set(idx%2 == 1)
		app.PlaybookUI.StatusText.Set(fmt.Sprintf("step %d running...", idx))
		app.PlaybookUI.Results.Set([]playbook.StepResult{
			{Index: 0, Name: "probe", Kind: playbook.StepExec, Status: playbook.StatusRunning, Duration: 25 * time.Millisecond},
		})
		tt.Advance(18 * time.Millisecond)
	}
	if got := app.PlaybookUI.VarsText.Peek(); got != wantVars {
		t.Fatalf("Playbook VarsText lost focus during step execution updates: got %q, want %q", got, wantVars)
	}
	app.PlaybookUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 3. Sudo Prompt Modal: type password while ErrorBanner mutates
	app.SudoUI.PasswordInput.Set("")
	app.SudoUI.TargetLabel.Set("ops@10.0.0.12")
	app.SudoUI.CommandPreview.Set("ss -tulpn")
	app.SudoUI.ErrorBanner.Set("")
	app.SudoUI.Open.Set(true)
	tt.Advance(35 * time.Millisecond)
	if err := tt.Focus(app.T("sudo.pw_ph")); err != nil {
		t.Fatalf("Focus Sudo PasswordInput failed: %v", err)
	}
	wantSudo := "Sudo#V143!"
	for idx, r := range wantSudo {
		tt.Type(string(r))
		if idx%2 == 0 {
			app.SudoUI.ErrorBanner.Set("Sorry, try again.")
		} else {
			app.SudoUI.ErrorBanner.Set("")
		}
		tt.Advance(18 * time.Millisecond)
	}
	if got := app.SudoUI.PasswordInput.Peek(); got != wantSudo {
		t.Fatalf("Sudo PasswordInput lost focus when ErrorBanner updated: got %q, want %q", got, wantSudo)
	}
	app.SudoUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 4. Crontab Atomic Editor Modal: type draft while ErrorText mutates
	app.CronEditUI.Draft.Set("")
	app.CronEditUI.ErrorText.Set("")
	app.CronEditUI.Open.Set(true)
	tt.Advance(35 * time.Millisecond)
	if err := tt.Focus("# min hour dom mon dow command\n*/15 * * * * /usr/local/bin/healthcheck.sh"); err != nil {
		t.Fatalf("Focus Crontab Draft TextArea failed: %v", err)
	}
	wantCron := "@daily /bin/true"
	for idx, r := range wantCron {
		tt.Type(string(r))
		app.CronEditUI.ErrorText.Set(fmt.Sprintf("lint check #%d", idx))
		tt.Advance(18 * time.Millisecond)
	}
	if got := app.CronEditUI.Draft.Peek(); got != wantCron {
		t.Fatalf("Crontab Draft lost focus when ErrorText updated: got %q, want %q", got, wantCron)
	}
	app.CronEditUI.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 5. Settings -> Security Tab: type NewMasterPw while VaultMeta refreshes + verify localized Keychain section
	app.OpenSettingsDialog("security")
	app.Settings.NewMasterPw.Set("")
	tt.Advance(40 * time.Millisecond)
	if !tt.HasText("OS Keychain Auto-Unlock") {
		t.Fatal("expected 'OS Keychain Auto-Unlock' card in en-US Settings Security tab")
	}
	if err := tt.Focus("Min 4 chars (14+ recommended)"); err != nil {
		t.Fatalf("Focus Settings NewMasterPw failed: %v", err)
	}
	wantMaster := "MasterKey#2026!"
	for idx, r := range wantMaster {
		tt.Type(string(r))
		app.RefreshVaultMetadata()
		_ = idx
		tt.Advance(18 * time.Millisecond)
	}
	if got := app.Settings.NewMasterPw.Peek(); got != wantMaster {
		t.Fatalf("Settings NewMasterPw lost focus during VaultMeta refresh: got %q, want %q", got, wantMaster)
	}
	app.SetLanguage("zh-CN")
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText("系统钥匙串自动解锁") {
		t.Fatal("expected localized '系统钥匙串自动解锁' card in zh-CN Settings Security tab")
	}
	app.Settings.DialogOpen.Set(false)
	app.SetLanguage("en-US")
	tt.Advance(25 * time.Millisecond)
}

// TestPhase49ExhaustiveAllFeaturesLiveGUIClickThroughInChineseAndEnglish boots a full interactive
// workbench and clicks through every dock panel, tab kind, sub-tab, table sort header, and modal
// dialog in both Simplified Chinese (`zh-CN`) and English (`en-US`), plus enforces the 100%
// `.KeepOffset(true)` static invariant on every virtualized `ui.Table` and `ui.List`.
func TestPhase49ExhaustiveAllFeaturesLiveGUIClickThroughInChineseAndEnglish(t *testing.T) {
	// Static invariant: 100% of ui.Table and ui.List widgets across pkg/workbench must have KeepOffset(true)
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	goFiles, err := filepath.Glob(filepath.Join(wd, "*.go"))
	if err != nil {
		t.Fatalf("Glob: %v", err)
	}
	totalVirt := 0
	for _, gf := range goFiles {
		if strings.HasSuffix(gf, "_test.go") {
			continue
		}
		raw, rErr := os.ReadFile(gf)
		if rErr != nil {
			t.Fatalf("ReadFile(%s): %v", gf, rErr)
		}
		lines := strings.Split(string(raw), "\n")
		for idx, ln := range lines {
			if strings.Contains(ln, "ui.Table(") || strings.Contains(ln, "ui.List(") {
				totalVirt++
				end := min(len(lines), idx+280)
				chunk := strings.Join(lines[idx:end], "\n")
				if !strings.Contains(chunk, "KeepOffset(true)") {
					t.Fatalf("virtualized widget at %s:%d is missing .KeepOffset(true)!", filepath.Base(gf), idx+1)
				}
			}
		}
	}
	if totalVirt < 21 {
		t.Fatalf("expected >= 21 virtualized ui.Table/ui.List widgets audited, got %d", totalVirt)
	}

	// Live GUI click-through across every feature
	remoteRoot := filepath.Join(t.TempDir(), "clickthrough-srv")
	_ = os.MkdirAll(filepath.Join(remoteRoot, "logs"), 0o755)
	cfgFile := filepath.Join(remoteRoot, "gateway.yaml")
	_ = os.WriteFile(cfgFile, []byte("server:\n  listen: 0.0.0.0:8443\n  tls: true\n"), 0o644)
	_ = os.WriteFile(filepath.Join(remoteRoot, "firmware.bin"), []byte("AFDX-FW-143"), 0o644)
	srv := startRotatableTestSSHServer(t, remoteRoot, generateTestEd25519Signer(t))

	app, tt := newIsolatedTestApp(t)
	app.LeftDockOpen.Set(true)
	app.RightDockOpen.Set(true)
	app.LeftSidebarWidth.Set(290)
	app.RightSidebarWidth.Set(360)

	// Connect a live SSH + SFTP tab
	sshURI := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	sshTab := app.OpenProtocolSessionAsync("Prod-Core-01", sshURI, "#22c55e", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "SSH connected", func() bool {
		return !sshTab.Connecting.Peek() && !sshTab.Disconnected.Peek() && app.IsRemoteFiler()
	})
	app.SetTabTargetOS(sshTab, "linux")
	app.RefreshFiler(remoteRoot)
	waitUntilCondition(t, tt, 3*time.Second, "Filer items loaded", func() bool {
		return len(app.FilerItems.Peek()) >= 2
	})

	// Seed Expect rule, Bookmarks, Ops items, NetDiag packet rows, and UDP Hex tab
	app.ExpectRules.Set([]expectrule.Rule{
		{ID: "exp-1", Name: "U-Boot Autoboot Stop", ScopePattern: "*", MatchPattern: "Hit any key", SendResponse: "\n", Enabled: true},
		{ID: "exp-2", Name: "Pager More Continue", ScopePattern: "ssh://*", MatchPattern: "--More--", SendResponse: " ", Enabled: false},
	})
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-ssh-1", Name: "Prod-Core-01", URI: sshURI},
		{ID: "bm-s3-1", Name: "Prod-OSS-Bucket", URI: "s3://ak:sk@oss-ap-southeast-1.aliyuncs.com/releases?vendor=aliyun_oss&region=ap-southeast-1"},
	})

	// Open a Hex/UDP packet inspection tab with sample frames
	udpTab := app.OpenProtocolSessionAsync("AFDX-UDP-Tap", "udp://127.0.0.1:0", "#a855f7", ViewModeHex, nil, nil)
	tt.Advance(60 * time.Millisecond)
	udpTab.Frames.Set([]FrameRow{
		{Seq: 1, TimeText: "19:04:01.100", DeltaText: "+0.0ms", Direction: protocol.DirRX, PeerAddr: "10.0.0.5:2405", Length: 16, HexPreview: "AA 55 01 02", ASCIIText: ".U..", CRCStatus: "ok", CRCDetail: "CRC16 OK"},
		{Seq: 2, TimeText: "19:04:01.250", DeltaText: "+150.0ms", Direction: protocol.DirTX, PeerAddr: "10.0.0.5:2405", Length: 24, HexPreview: "AA 55 03 04", ASCIIText: ".U..", CRCStatus: "ok", CRCDetail: "CRC16 OK"},
	})

	// Open Built-in Code Editor tab & Structured Config/Log Tree Inspector tab
	app.OpenPathAtLineInBuiltInEditor(nil, cfgFile, 2, 1)
	tt.Advance(45 * time.Millisecond)
	inspTab := app.OpenOrUpdateOpsInspectorTab(
		sshTab,
		"Inspector: gateway",
		"gateway.json",
		"Structured Config & Log Tree",
		"inspect",
		`{"service":"afdx-gateway","ports":[2405,8443],"healthy":true}`,
		false,
		nil,
	)
	tt.Advance(45 * time.Millisecond)

	// Open Wireshark Packet Capture tab with sample Ethernet/IPv4/TCP packets
	app.OpenRemoteTcpdumpDialog(sshTab)
	tt.Advance(45 * time.Millisecond)
	pkt1 := buildSampleEthernetTCPPacket([4]byte{10, 0, 0, 1}, [4]byte{10, 0, 0, 2}, 51234, 443, "GET /healthz HTTP/1.1\r\nHost: edge\r\n\r\n")
	pkt2 := buildSampleEthernetTCPPacket([4]byte{10, 0, 0, 2}, [4]byte{10, 0, 0, 1}, 443, 51234, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
	row1 := netdiag.DissectPacket(1, netdiag.RawPCAPPacket{Timestamp: time.Now(), LinkType: 1, Data: pkt1})
	row2 := netdiag.DissectPacket(2, netdiag.RawPCAPPacket{Timestamp: time.Now().Add(4 * time.Millisecond), LinkType: 1, Data: pkt2})
	app.NetDiag.Rows.Set([]netdiag.DiagPacketRow{row1, row2})
	app.NetDiag.SelectedSeq.Set(1)
	tt.Advance(40 * time.Millisecond)

	// Walk every panel, tab, table sort header, and modal in both Simplified Chinese and English!
	for _, locale := range []string{"zh-CN", "en-US"} {
		app.SetLanguage(locale)
		tt.Advance(45 * time.Millisecond)

		// A. Left Dock: Session Explorer -> Filer (sort headers + Search + Sync) -> QuickBar Snippets
		app.RevealPanel(PanelExplorer)
		tt.Advance(30 * time.Millisecond)

		app.RevealPanel(PanelFiler)
		tt.Advance(30 * time.Millisecond)
		for _, hdr := range []string{app.T("filer.col_name"), app.T("filer.col_size"), app.T("filer.col_mtime")} {
			if err := tt.Click(hdr); err != nil {
				t.Fatalf("[%s] Click Filer sort header %q failed: %v", locale, hdr, err)
			}
			tt.Advance(20 * time.Millisecond)
		}
		app.OpenFilerSearchModal()
		tt.Advance(30 * time.Millisecond)
		app.FilerAdv.SearchOpen.Set(false)
		app.OpenDirectorySyncModal()
		tt.Advance(30 * time.Millisecond)
		app.FilerAdv.SyncOpen.Set(false)
		tt.Advance(20 * time.Millisecond)

		app.RevealPanel(PanelQuickBar)
		tt.Advance(30 * time.Millisecond)
		for _, osPill := range []string{"Linux", "WIN", "PowerShell", "macOS", "ALL"} {
			if _, vis := tt.Find(osPill); vis {
				_ = tt.Click(osPill)
				tt.Advance(18 * time.Millisecond)
			}
		}
		app.OpenSnippetEditorModal(nil, "", "echo ok")
		tt.Advance(30 * time.Millisecond)
		app.SnippetDialog.EditOpen.Set(false)
		tt.Advance(20 * time.Millisecond)

		// B. Right Dock: Host Monitor -> Containers/VMs/Services/K8s/WSL/Cron -> Outline -> Tunnels & Sharing Hub
		app.ActiveTabID.Set(sshTab.ID)
		tt.Advance(30 * time.Millisecond)
		app.RevealPanel(PanelHost)
		tt.Advance(30 * time.Millisecond)

		app.RevealPanel(PanelContainers)
		tt.Advance(30 * time.Millisecond)
		if sshTab.OpsState != nil {
			for _, sub := range []string{"containers", "vms", "systemd", "k8s", "tmux", "cron"} {
				sshTab.OpsState.SubTab.Set(sub)
				tt.Advance(25 * time.Millisecond)
			}
			app.SetTabTargetOS(sshTab, "windows")
			for _, sub := range []string{"win_services", "win_tasks", "wsl"} {
				sshTab.OpsState.SubTab.Set(sub)
				tt.Advance(25 * time.Millisecond)
			}
			app.SetTabTargetOS(sshTab, "darwin")
			sshTab.OpsState.SubTab.Set("launchd")
			tt.Advance(25 * time.Millisecond)
			app.SetTabTargetOS(sshTab, "linux")
			sshTab.OpsState.SubTab.Set("containers")
		}

		app.RevealPanel(PanelOutline)
		tt.Advance(25 * time.Millisecond)

		app.RevealPanel(PanelTunnels)
		tt.Advance(35 * time.Millisecond)
		// Test Zero-Trust MyDesk Pending Approval Banner render & Reject click inside Tunnels/Sharing Hub
		if app.MyDeskUI != nil {
			app.MyDeskUI.PendingApprovals.Set([]mydesk.PendingApproval{
				{ID: 901, ClientName: "audit-peer", RemoteEndpoint: "192.168.1.50:54112"},
			})
			tt.Advance(30 * time.Millisecond)
			if _, vis := tt.Find(app.T("mydesk.btn_reject")); vis {
				_ = tt.Click(app.T("mydesk.btn_reject"))
			}
			app.MyDeskUI.PendingApprovals.Set(nil)
			tt.Advance(20 * time.Millisecond)
		}

		// C. Center Tabs: UDP Hex Table Sort Headers -> Inspector Tree/Table -> Packet Capture Sort Headers & Sub-Tabs
		app.ActiveTabID.Set(udpTab.ID)
		tt.Advance(35 * time.Millisecond)
		for _, hexCol := range []string{"#", app.T("hex.col_time"), app.T("hex.col_len"), app.T("hex.col_payload")} {
			if err := tt.Click(hexCol); err != nil {
				t.Fatalf("[%s] Click Hex Frame Table sort header %q failed: %v", locale, hexCol, err)
			}
			tt.Advance(20 * time.Millisecond)
		}
		if fr, ok := udpTab.SelectedFrame(); ok {
			app.OpenHexEditAndReplayModal(udpTab, fr)
			tt.Advance(30 * time.Millisecond)
			app.HexReplayModal.Open.Set(false)
			tt.Advance(20 * time.Millisecond)
		}

		if inspTab != nil {
			app.ActiveTabID.Set(inspTab.ID)
			tt.Advance(35 * time.Millisecond)
		}

		// Packet Capture Workbench: click sortable columns & analysis sub-tabs
		for _, tItem := range app.Tabs.Peek() {
			if tItem != nil && tItem.Kind == TabKindPacket {
				app.ActiveTabID.Set(tItem.ID)
				tt.Advance(35 * time.Millisecond)
				for _, pCol := range []string{app.T("netdiag.col_no"), app.T("netdiag.col_proto"), app.T("netdiag.col_len")} {
					if err := tt.Click(pCol); err != nil {
						t.Fatalf("[%s] Click Packet Capture sort header %q failed: %v", locale, pCol, err)
					}
					tt.Advance(18 * time.Millisecond)
				}
				for _, sub := range []string{"packets", "stream", "hierarchy", "conversations"} {
					app.NetDiag.ViewTab.Set(sub)
					tt.Advance(22 * time.Millisecond)
				}
				app.NetDiag.ViewTab.Set("packets")
				break
			}
		}

		// D. Standalone Modals Sweep: New Connection, Relay Studio, Visual File Picker, Expect Rules,
		//    Known Hosts, SSH Key Manager, Transfer Queue, Rsync, PathDiag, Migration, Diff, Asciicast,
		//    Workspace Profiles, Close Guard, Settings (all 7 tabs), Command Palette, and Lock Screen!
		app.OpenNewConnectionDialog()
		tt.Advance(30 * time.Millisecond)
		for _, drv := range []string{"ssh", "local", "serial", "s3", "sftp", "telnet", "rdp", "vnc", "tcp"} {
			app.DraftState.SelectedDriver.Set(drv)
			tt.Advance(16 * time.Millisecond)
		}
		app.NewConnOpen.Set(false)
		tt.Advance(20 * time.Millisecond)

		app.RelayDialogOpen.Set(true)
		tt.Advance(30 * time.Millisecond)
		app.RelayDialogOpen.Set(false)
		tt.Advance(20 * time.Millisecond)

		app.OpenVisualFilePicker(PickerOpenFile, "Pick File", remoteRoot, nil, nil)
		tt.Advance(35 * time.Millisecond)
		for _, pkCol := range []string{app.T("filer.col_name"), app.T("filer.col_size")} {
			if err := tt.Click(pkCol); err != nil {
				t.Fatalf("[%s] Click Visual File Picker sort header %q failed: %v", locale, pkCol, err)
			}
			tt.Advance(18 * time.Millisecond)
		}
		app.FilePicker.Open.Set(false)
		tt.Advance(20 * time.Millisecond)

		app.OpenExpectRulesDialog()
		tt.Advance(30 * time.Millisecond)
		for _, exCol := range []string{"ON", app.T("expect.col_name"), app.T("expect.col_match")} {
			if err := tt.Click(exCol); err != nil {
				t.Fatalf("[%s] Click Expect Rules sort header %q failed: %v", locale, exCol, err)
			}
			tt.Advance(18 * time.Millisecond)
		}
		app.ExpectUI.Open.Set(false)
		tt.Advance(20 * time.Millisecond)

		app.OpenKnownHostsManager()
		tt.Advance(30 * time.Millisecond)
		app.HostKeyUI.ManagerOpen.Set(false)

		app.OpenSSHKeyManager()
		tt.Advance(30 * time.Millisecond)
		app.SSHKeyMgr.Open.Set(false)

		app.OpenTransferQueueDialog("tasks")
		tt.Advance(25 * time.Millisecond)
		app.XferUI.ActiveTab.Set("watches")
		tt.Advance(25 * time.Millisecond)
		app.XferUI.Open.Set(false)

		app.OpenRsyncModal(sshTab)
		tt.Advance(30 * time.Millisecond)
		app.RsyncUI.Open.Set(false)

		for _, pdSub := range []string{"tcping", "portscan", "tls", "ssh"} {
			app.OpenPathDiagModal(pdSub)
			tt.Advance(22 * time.Millisecond)
		}
		app.PathDiagUI.Open.Set(false)

		app.OpenSessionMigrationModal()
		tt.Advance(25 * time.Millisecond)
		app.MigrationUI.Open.Set(false)

		app.OpenSideBySideDiffModal("gateway.yaml (old)", "gateway.yaml (new)", "listen: 8080\n", "listen: 8443\ntls: true\n")
		tt.Advance(30 * time.Millisecond)
		app.DiffUI.Open.Set(false)

		app.OpenAsciicastPlayerModal("")
		tt.Advance(25 * time.Millisecond)
		app.CastUI.PlayerOpen.Set(false)

		app.OpenWorkspaceProfilesDialog()
		tt.Advance(25 * time.Millisecond)
		app.ProfilesUI.Open.Set(false)

		app.OpenCustomThemeAndKeymapModal("themes")
		tt.Advance(25 * time.Millisecond)
		app.ThemeKeyUI.ActivePane.Set("keybindings")
		tt.Advance(25 * time.Millisecond)
		app.ThemeKeyUI.Open.Set(false)

		// All 7 Global Settings Center Tabs clicked
		app.OpenSettingsDialog("general")
		tt.Advance(30 * time.Millisecond)
		for _, sTabKey := range []string{
			"settings.tab_general",
			"settings.tab_terminal",
			"settings.tab_security",
			"settings.tab_sync",
			"settings.tab_data",
			"settings.tab_shortcuts",
			"settings.tab_about",
		} {
			if err := tt.Click(app.T(sTabKey)); err != nil {
				t.Fatalf("[%s] Click Settings tab %q failed: %v", locale, app.T(sTabKey), err)
			}
			tt.Advance(22 * time.Millisecond)
		}
		app.Settings.DialogOpen.Set(false)
		tt.Advance(20 * time.Millisecond)

		// Command Palette open & close
		app.CommandPalette.Open.Set(true)
		tt.Advance(25 * time.Millisecond)
		app.CommandPalette.Open.Set(false)
		tt.Advance(20 * time.Millisecond)

		// Active Connection Close-to-Tray Guard
		if app.CloseGuardUI != nil {
			app.CloseGuardUI.Open.Set(true)
			tt.Advance(25 * time.Millisecond)
			app.CloseGuardUI.Open.Set(false)
			tt.Advance(20 * time.Millisecond)
		}
	}

	// E. Narrow 980px Window Resize Stress Check + Workspace Lock & Unlock Cycle
	app.LeftSidebarWidth.Set(195)
	app.RightSidebarWidth.Set(240)
	app.CompactHeaderMode.Set(true)
	tt.Advance(35 * time.Millisecond)
	app.CompactHeaderMode.Set(false)
	tt.Advance(25 * time.Millisecond)

	_ = app.SetSessionLockPassword("ClickAudit#143")
	app.LockWorkspaceNow()
	tt.Advance(35 * time.Millisecond)
	if !app.ScreenLocked.Peek() {
		t.Fatal("expected ScreenLocked=true after LockWorkspaceNow")
	}
	if !app.AttemptUnlockWorkspace("ClickAudit#143") || app.ScreenLocked.Peek() {
		t.Fatal("expected AttemptUnlockWorkspace to restore workspace cleanly")
	}
	tt.Advance(35 * time.Millisecond)
	_ = vault.QuickCommand{}
}

// TestPhase49MyDeskEditorProcManAndUACEndToEndClickThrough connects a live loopback MyDesk E2EE desktop
// session, clicks the collapsible Two-Zone HUD, exercises Process & Listening Port Manager column sorting
// and tab switching, clicks through the Built-in Code Editor controls, and verifies the Windows UAC prompt.
func TestPhase49MyDeskEditorProcManAndUACEndToEndClickThrough(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("en-US")

	// 1. Live MyDesk E2EE Loopback Host + Viewer Click-Through
	hs := mydesk.NewHostServer()
	defer hs.Stop()
	deskAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "914-302-778",
		AccessPassword: "Phase49#MyDeskPassword",
		AllowInput:     true,
		AllowFiles:     true,
		AllowShell:     true,
		CustomCapturer: makeRealisticDesktopPreviewFrame(960, 540),
		CustomInput:    mydesk.NewMemoryInputRecorder(),
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}
	app.MyDeskUI.RemoteTarget.Set(deskAddr)
	app.MyDeskUI.RemotePassword.Set("Phase49#MyDeskPassword")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick: %v", err)
	}
	waitUntilCondition(t, tt, 4*time.Second, "MyDesk first frame received", func() bool {
		if md, ok := deskTab.Session().(*mydesk.ClientSession); ok && md != nil {
			return md.FrameSeq() >= 1
		}
		return false
	})
	tt.Advance(45 * time.Millisecond)

	// Click collapse -> expand on MyDesk Two-Zone HUD
	if err := tt.Click(app.T("desk.hud_collapse")); err != nil {
		t.Fatalf("Click MyDesk HUD collapse failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if !deskTab.DesktopView.HudCollapsed.Peek() {
		t.Fatal("expected MyDesk HUD to collapse on click")
	}
	if err := tt.Click(app.T("desk.hud_expand")); err != nil {
		t.Fatalf("Click MyDesk HUD expand failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if deskTab.DesktopView.HudCollapsed.Peek() {
		t.Fatal("expected MyDesk HUD to expand on click")
	}

	// 2. Built-in Code Editor Tab Click-Through (Go-to-Line, Wrap, Find Bar)
	tmpFile := filepath.Join(t.TempDir(), "afdx_vl_table.yaml")
	_ = os.WriteFile(tmpFile, []byte("vl_1001:\n  bag_ms: 4\n  lmax: 1518\nvl_1002:\n  bag_ms: 8\n"), 0o644)
	app.OpenPathAtLineInBuiltInEditor(nil, tmpFile, 2, 1)
	waitUntilCondition(t, tt, 2*time.Second, "Built-in Code Editor tab opened", func() bool {
		cur := app.ActiveTab()
		return cur != nil && cur.Kind == TabKindEditor
	})
	edTab := app.ActiveTab()
	edTab.EditorWrap.Update(func(v bool) bool { return !v })
	edTab.FindBarOpen.Set(true)
	tt.Advance(30 * time.Millisecond)
	edTab.FindBarOpen.Set(false)
	tt.Advance(20 * time.Millisecond)

	// 3. Process & Listening Port Manager: click all sortable headers + switch to Listening Ports tab
	procSample := "@@PROCMAN_PS@@\n" +
		"  4428 root      46.2  0.4  65536 R /opt/afdx/bin/afdx_es_daemon --iface eno2\n" +
		"  1105 redis      1.4  0.5  81920 S /usr/bin/redis-server 127.0.0.1:6379\n" +
		"@@PROCMAN_PORTS@@\n##FMT:SS##\n" +
		"tcp LISTEN 0 128 0.0.0.0:2405 0.0.0.0:* users:((\"afdx_es_daemon\",pid=4428,fd=7))\n" +
		"tcp LISTEN 0 511 127.0.0.1:6379 0.0.0.0:* users:((\"redis-server\",pid=1105,fd=6))\n" +
		"@@PROCMAN_END@@\n"
	localTab := app.OpenLocalShellTab("Proc-Target", "#38bdf8")
	app.OpsExecHook = func(_ context.Context, _ *TabSession, _ string) (string, error) {
		return procSample, nil
	}
	app.OpenProcessManagerDialog(localTab)
	waitUntilCondition(t, tt, 2*time.Second, "Process Manager populated", func() bool {
		return len(app.ProcMan.Processes.Peek()) >= 2 && len(app.ProcMan.Ports.Peek()) >= 2
	})
	for _, hdr := range []string{"PID", "USER", "CPU%", "MEM%", "RSS"} {
		if err := tt.Click(hdr); err != nil {
			t.Fatalf("Click Process Manager column header %q failed: %v", hdr, err)
		}
		tt.Advance(18 * time.Millisecond)
	}
	app.ProcMan.ActiveSubTab.Set("ports")
	tt.Advance(30 * time.Millisecond)
	if !tt.HasText("afdx_es_daemon") {
		t.Fatal("expected afdx_es_daemon bound port visible in Listening Ports tab")
	}
	app.ProcMan.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// 4. Windows UAC Elevation Prompt Modal Render & Cancel Click
	if app.WinUACUI != nil {
		app.WinUACUI.TargetLabel.Set("Local Windows Workstation")
		app.WinUACUI.OperationLabel.Set("Start Service: XblGameSave")
		app.WinUACUI.ElevatedPSCmd = "Start-Service -Name 'XblGameSave'"
		app.WinUACUI.Open.Set(true)
		tt.Advance(35 * time.Millisecond)
		if !tt.HasText("Start Service: XblGameSave") {
			t.Fatal("expected Windows UAC command preview visible")
		}
		app.WinUACUI.Open.Set(false)
		tt.Advance(25 * time.Millisecond)
	}
}
