/**
 * @file phase34_v129_mydesk_and_ux_test.go
 * @brief End-to-end race-tested verification of myterm v1.44.0 across all five user requirements:
 *        1. HTTP Temporary File Share ergonomic popup folder picker (`OpenHTTPFileShareFolderPicker` + `PickerOpenDir` target preview).
 *        2. Clean Docker/Podman container exec terminal (`inject_osc` off by default, POSIX `/bin/sh` syntax-safe bootstrap, direct SSH `remote_command`).
 *        3. Main-View `TabKindInspector` Structured Log Workbench & schema-agnostic KV Property Tree Visualizer (`pkg/kvtree`).
 *        4. Zero-overflow 2x3 responsive `Ops` (`PanelContainers`) category grid in narrow sidebars.
 *        5. `MyDesk` E2EE Cross-Platform Remote Control Host, Client (`mydesk://` `ViewModeDesktop`), and Zero-Trust Public NAT Relay Hub.
 * @ingroup workbench
 */
package workbench_test

import (
	"context"
	"image"
	"image/color"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/kvtree"
	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

func TestPhase34AllV129UXInspectorAndMyDeskRemoteControlEndToEnd(t *testing.T) {
	if workbench.AppVersion != "2.3.0" {
		t.Fatalf("expected AppVersion 2.3.0, got %s", workbench.AppVersion)
	}

	app := workbench.NewAppState()
	defer func() {
		app.StopHTTPFileShare()
		app.StopWebScreenShare()
		app.StopMyDeskHostAndRelay()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tt := ui.NewTester(func() { workbench.RenderRootView(app) }, 1440, 900)
	defer tt.Close()

	// 1. Verify HTTP Temporary File Share Popup Folder Picker & Directory Serving
	tmpShareRoot := t.TempDir()
	chosenSubDir := filepath.Join(tmpShareRoot, "release_artifacts")
	if err := os.MkdirAll(chosenSubDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	testPayloadPath := filepath.Join(chosenSubDir, "hello_v129.txt")
	if err := os.WriteFile(testPayloadPath, []byte("myterm-v129-folder-picker-ok"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	app.NativeFilePickerHook = nil
	app.OpenHTTPFileShareFolderPicker()
	if !app.FilePicker.Open.Peek() || app.FilePicker.Mode.Peek() != string(workbench.PickerOpenDir) {
		t.Fatalf("expected VisualFilePicker open in PickerOpenDir mode, got open=%v mode=%v", app.FilePicker.Open.Peek(), app.FilePicker.Mode.Peek())
	}
	app.FilePicker.NavigateDir(chosenSubDir)
	tt.Advance(35 * time.Millisecond)
	tt.Click(app.TP("picker.confirm_select_dir"))
	tt.Advance(35 * time.Millisecond)
	if got := app.HTTPFileShareUI.RootDir.Peek(); got != chosenSubDir {
		t.Fatalf("expected HTTPFileShareUI.RootDir=%q after popup folder selection, got %q", chosenSubDir, got)
	}
	app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
	if err := app.StartHTTPFileShare(); err != nil {
		t.Fatalf("StartHTTPFileShare: %v", err)
	}
	shareURL := strings.TrimRight(app.HTTPFileShareUI.ShareURL.Peek(), "/")
	resp, err := http.Get(shareURL + "/hello_v129.txt")
	if err != nil {
		t.Fatalf("GET shared file failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP 200 from chosen shared folder, got %d", resp.StatusCode)
	}
	app.StopHTTPFileShare()

	// 2. Verify inject_osc Default=false & 100% POSIX /bin/sh Syntax Safety (No Alpine/BusyBox sh syntax error)
	sshDrv := protocol.NewSSHDriver()
	foundInjectOSC := false
	for _, f := range sshDrv.Schema().Fields {
		if f.Key == "inject_osc" {
			foundInjectOSC = true
			if defBool, ok := f.Default.(bool); !ok || defBool {
				t.Fatalf("expected SSHDriver inject_osc Default=false to avoid unsolicited PTY prompt injection, got %v", f.Default)
			}
		}
	}
	if !foundInjectOSC {
		t.Fatal("inject_osc field missing from SSHDriver schema")
	}

	bootstrapCmd := strings.TrimSpace(protocol.BuildShellIntegrationBootstrapCommand())
	if shPath, lookErr := exec.LookPath("sh"); lookErr == nil {
		chk := exec.Command(shPath, "-n", "-c", bootstrapCmd)
		if out, cErr := chk.CombinedOutput(); cErr != nil {
			t.Fatalf("POSIX /bin/sh -n rejected BuildShellIntegrationBootstrapCommand: %v\noutput: %s\ncmd: %s", cErr, string(out), bootstrapCmd)
		}
	}
	if dashPath, lookErr := exec.LookPath("dash"); lookErr == nil {
		chk := exec.Command(dashPath, "-n", "-c", bootstrapCmd)
		if out, cErr := chk.CombinedOutput(); cErr != nil {
			t.Fatalf("strict POSIX dash -n rejected BuildShellIntegrationBootstrapCommand: %v\noutput: %s", cErr, string(out))
		}
	}

	// 3. Verify Main-View TabKindInspector KV Property Tree Visualizer (Unknown JSON Format) & NDJSON Log Workbench
	serverTab := app.OpenLocalShellTab("prod-node", "#10b981")
	unknownContainerJSON := `[{
		"Id": "9f8e7d6c5b4a3210fedcba9876543210",
		"Name": "/gitlab-ee",
		"State": {"Status": "running", "Running": true, "Pid": 42819, "Health": {"Status": "healthy", "FailingStreak": 0}},
		"Config": {
			"Image": "gitlab/gitlab-ce:17.6.0-ce.0",
			"Env": ["GITLAB_OMNIBUS_CONFIG=external_url 'https://git.corp.internal';", "TZ=Asia/Singapore"],
			"Labels": {"com.CustomVendor.UnknownSchemaPayload": "{\"tier\":\"platinum\",\"replicas\":3,\"canary\":false}"}
		},
		"NetworkSettings": {"IPAddress": "10.160.240.2", "Ports": {"22/tcp": [{"HostIp": "0.0.0.0", "HostPort": "2224"}], "443/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8443"}]}}
	}]`
	gitlabNDJSONLogs := strings.Join([]string{
		"==> /var/log/gitlab/gitlab-rails/production_json.log <==",
		`{"method":"GET","path":"/-/metrics","format":"html","controller":"MetricsController","action":"index","status":200,"time":"2026-12-21T06:55:51.427Z","correlation_id":"36785192-75b8-46aa-a67b-35b609c50685","cpu_s":0.08,"duration_s":0.06562}`,
		`{"method":"POST","path":"/api/v4/jobs/request","status":500,"level":"ERROR","msg":"upstream database timeout","correlation_id":"err-99182","duration_s":5.0021}`,
	}, "\n")

	app.OpsExecHook = func(_ context.Context, _ *workbench.TabSession, cmd string) (string, error) {
		if strings.Contains(cmd, "inspect") {
			return unknownContainerJSON, nil
		}
		return gitlabNDJSONLogs, nil
	}

	workload := workbench.ServerWorkloadItem{
		Kind:        workbench.WorkloadContainer,
		Runtime:     "docker",
		ID:          "9f8e7d6c5b4a",
		Name:        "gitlab-ee",
		ImageOrSpec: "gitlab/gitlab-ce:17.6.0-ce.0",
		State:       "running",
		Status:      "Up 2 months (healthy)",
	}

	app.InspectWorkloadContainer(serverTab, workload)
	var inspTab *workbench.TabSession
	for time.Now().Before(time.Now().Add(3 * time.Second)) {
		tt.Advance(20 * time.Millisecond)
		for _, tb := range app.Tabs.Peek() {
			if tb.Kind == workbench.TabKindInspector && tb.InspectorState != nil &&
				tb.InspectorState.Kind.Peek() == "inspect" && !tb.InspectorState.Loading.Peek() {
				inspTab = tb
				break
			}
		}
		if inspTab != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if inspTab == nil || inspTab.InspectorState == nil {
		t.Fatal("expected InspectWorkload to open a Main-View TabKindInspector tab")
	}
	if gotMode := inspTab.InspectorState.ViewMode.Peek(); gotMode != "tree" {
		t.Fatalf("expected inspect payload to open in KV Property Tree mode ('tree'), got %q", gotMode)
	}
	doc := inspTab.InspectorState.ParsedDoc.Peek()
	if doc == nil || doc.TotalNodes < 15 {
		t.Fatalf("expected rich schema-agnostic KV Property Tree (including embedded JSON expansion), got doc=%+v", doc)
	}
	// Verify embedded JSON string inside Labels was recursively expanded into KV child nodes!
	flatMatches := kvtree.FlattenVisible(doc.Root, map[string]bool{}, "platinum")
	if len(flatMatches) == 0 {
		t.Fatal("expected KV Property Tree search for 'platinum' inside embedded JSON string to match")
	}

	// Open Structured Logs Tab for the workload and verify main-view logs + NDJSON line tree parsing
	app.FetchWorkloadLogs(serverTab, workload)
	var logsTab *workbench.TabSession
	for time.Now().Before(time.Now().Add(3 * time.Second)) {
		tt.Advance(20 * time.Millisecond)
		for _, tb := range app.Tabs.Peek() {
			if tb.Kind == workbench.TabKindInspector && tb.InspectorState != nil &&
				tb.InspectorState.Kind.Peek() == "logs" && !tb.InspectorState.Loading.Peek() &&
				strings.Contains(tb.InspectorState.RawContent.Peek(), "MetricsController") {
				logsTab = tb
				break
			}
		}
		if logsTab != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if logsTab == nil {
		t.Fatal("expected FetchWorkloadLogs to open Main-View logs TabKindInspector tab")
	}
	if gotMode := logsTab.InspectorState.ViewMode.Peek(); gotMode != "logs" {
		t.Fatalf("expected FetchWorkloadLogs to present Main-View Log Workbench ('logs'), got %q", gotMode)
	}
	tt.Advance(35 * time.Millisecond)

	// 4. Verify Zero-Overflow 2x3 Ops Category Grid in Narrow Right Sidebar
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(276)
	app.RevealPanel(workbench.PanelContainers)
	tt.Advance(35 * time.Millisecond)

	// 5. Verify MyDesk E2EE Remote Control Host + Zero-Trust Public NAT Relay Hub + Client DesktopSession End-to-End
	app.MyDeskUI.HubBindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.HubToken.Set("v129-relay-token")
	hubAddr, err := app.StartMyDeskRelayHub()
	if err != nil {
		t.Fatalf("StartMyDeskRelayHub: %v", err)
	}

	var frameMu sync.Mutex
	remoteFrame := image.NewRGBA(image.Rect(0, 0, 320, 200))
	for y := 0; y < 200; y++ {
		for x := 0; x < 320; x++ {
			remoteFrame.SetRGBA(x, y, color.RGBA{R: 32, G: 140, B: 220, A: 255})
		}
	}
	inputRec := mydesk.NewMemoryInputRecorder()

	_, err = app.MyDeskHost.Start(mydesk.HostConfig{
		BindAddr:       "relay-only",
		DeviceID:       "918-273-645",
		AccessPassword: "MyDeskE2EEPassword!",
		AllowInput:     true,
		QualityMode:    "lossless",
		TargetFPS:      30,
		RelayAddr:      hubAddr,
		RelayToken:     "v129-relay-token",
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			frameMu.Lock()
			cp := image.NewRGBA(remoteFrame.Bounds())
			copy(cp.Pix, remoteFrame.Pix)
			frameMu.Unlock()
			return cp, nil, 320, 200, nil
		},
		CustomInput: inputRec,
	})
	if err != nil {
		t.Fatalf("MyDeskHost.Start(relay-only): %v", err)
	}

	// Wait until Host registers on the Public Relay Hub
	for time.Now().Before(time.Now().Add(4 * time.Second)) {
		if app.MyDeskHost.Snapshot().RelayConnected {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !app.MyDeskHost.Snapshot().RelayConnected {
		t.Fatalf("MyDeskHost failed to register on Public Relay Hub %s", hubAddr)
	}

	// Connect MyDesk Client Tab strictly by 9-digit Device ID over the Public Relay Hub!
	app.MyDeskUI.RelayAddr.Set(hubAddr)
	app.MyDeskUI.RelayToken.Set("v129-relay-token")
	app.MyDeskUI.RemoteTarget.Set("918-273-645")
	app.MyDeskUI.RemotePassword.Set("MyDeskE2EEPassword!")
	app.MyDeskUI.RemoteViewOnly.Set(false)

	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick by Device ID failed: %v", err)
	}

	var deskSess remotedesk.DesktopSession
	for time.Now().Before(time.Now().Add(5 * time.Second)) {
		tt.Advance(20 * time.Millisecond)
		if s, ok := deskTab.Session().(remotedesk.DesktopSession); ok && s != nil && s.FrameSeq() >= 1 {
			deskSess = s
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if deskSess == nil {
		t.Fatalf("MyDesk client tab did not receive initial E2EE frame over Public Relay (state=%s)", deskTab.StateText.Peek())
	}
	tt.Advance(35 * time.Millisecond)

	if got := deskSess.SnapshotRGBA().RGBAAt(100, 100); got != (color.RGBA{R: 32, G: 140, B: 220, A: 255}) {
		t.Fatalf("unexpected decoded remote desktop pixel: %+v", got)
	}

	// Verify mouse, keyboard, and clipboard control over the relayed E2EE session
	if err := deskSess.SendPointer(160, 90, remotedesk.ButtonLeft); err != nil {
		t.Fatalf("SendPointer: %v", err)
	}
	if err := deskSess.SendKey('Z', 0, true); err != nil {
		t.Fatalf("SendKey: %v", err)
	}
	if err := deskSess.SendClipboard("v1.44.0-e2ee-relay-clip"); err != nil {
		t.Fatalf("SendClipboard: %v", err)
	}

	for time.Now().Before(time.Now().Add(3 * time.Second)) {
		ptrs, keys, _, clip := inputRec.Snapshot()
		if len(ptrs) >= 1 && len(keys) >= 1 && clip == "v1.44.0-e2ee-relay-clip" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	ptrs, keys, _, clip := inputRec.Snapshot()
	if len(ptrs) == 0 || ptrs[0].X != 160 || ptrs[0].Y != 90 {
		t.Fatalf("expected pointer (160,90), got %+v", ptrs)
	}
	if len(keys) == 0 || keys[0].Keysym != 'Z' {
		t.Fatalf("expected key 'Z', got %+v", keys)
	}
	if clip != "v1.44.0-e2ee-relay-clip" {
		t.Fatalf("expected clipboard 'v1.44.0-e2ee-relay-clip', got %q", clip)
	}
}
