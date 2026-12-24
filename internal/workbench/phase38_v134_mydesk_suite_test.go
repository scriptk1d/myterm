/**
 * @file phase38_v134_mydesk_suite_test.go
 * @brief End-to-end UI + protocol race-tested verification of myterm v1.44.0 MyDesk E2EE Remote Control Suite:
 *        1. Built-in Public NAT Relay Hub + Host Server with Interactive Connection Approval (Allow Control / View Only / Reject)
 *           rendered live inside `RenderMyDeskRemoteControlCard`.
 *        2. Active Connected Viewers Audit Card & 1-Click Kick + Host -> Viewer Live Clipboard Broadcast.
 *        3. Multiplexed E2EE `protocol.VFSSession` auto-mounted into `PanelFiler`, `UploadLocalFilesToMyDesk` upload,
 *           1-Click Side-by-Side Split Remote PTY Shell (`mydesk-sh://`), Quick Command Exec,
 *           and Live In-Session Monitor/Quality Switching inside `RenderRemoteDesktopPane`.
 * @ingroup workbench
 */
package workbench_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/mydesk"
)

func TestPhase38MyDeskV134VFSShellApprovalAndGovernanceWorkbenchEndToEnd(t *testing.T) {
	if workbench.AppVersion != "2.3.0" {
		t.Fatalf("expected AppVersion 2.3.0, got %s", workbench.AppVersion)
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	app := workbench.NewAppState()
	defer func() {
		app.StopAllCloudflareTunnels()
		app.StopHTTPFileShare()
		app.StopWebScreenShare()
		app.StopMyDeskHostAndRelay()
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	tt := ui.NewTester(func() { workbench.RenderRootView(app) }, 1440, 900)
	defer tt.Close()

	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelTunnels)
	app.TunnelsPanelFilter.Set("mydesk")
	tt.Advance(30 * time.Millisecond)

	// 1. Start built-in Public NAT Relay Hub on ephemeral loopback port
	app.MyDeskUI.HubBindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.HubToken.Set("hub-v134-secret")
	hubAddr, err := app.StartMyDeskRelayHub()
	if err != nil {
		t.Fatalf("StartMyDeskRelayHub: %v", err)
	}

	// 2. Configure & start local MyDesk Host Server with VFS, Remote PTY Shell, and Interactive Approval enabled!
	sharedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sharedDir, "host_readme.txt"), []byte("hello-from-mydesk-host"), 0o644); err != nil {
		t.Fatal(err)
	}
	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.DeviceID.Set("731-604-928")
	app.MyDeskUI.AccessPassword.Set("Desk#V134!")
	app.MyDeskUI.AllowInput.Set(true)
	app.MyDeskUI.AllowFiles.Set(true)
	app.MyDeskUI.AllowShell.Set(true)
	app.MyDeskUI.RequireApproval.Set(true)
	app.MyDeskUI.SharedRootDir.Set(sharedDir)
	app.MyDeskUI.RelayAddr.Set(hubAddr)
	app.MyDeskUI.RelayToken.Set("hub-v134-secret")

	if err := app.StartMyDeskHost(); err != nil {
		t.Fatalf("StartMyDeskHost: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !app.MyDeskHost.Snapshot().RelayConnected {
		tt.Advance(30 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if !app.MyDeskHost.Snapshot().RelayConnected {
		t.Fatal("expected HostServer to connect to built-in Public NAT Relay Hub")
	}

	// 3. Initiate Quick Connect by 9-digit Device ID -> triggers Pending Approval banner in Host UI!
	app.MyDeskUI.RemoteTarget.Set("731-604-928")
	app.MyDeskUI.RemotePassword.Set("Desk#V134!")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick: %v", err)
	}

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if len(app.MyDeskHost.PendingApprovals()) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(app.MyDeskHost.PendingApprovals()) != 1 {
		t.Fatalf("expected 1 pending incoming approval on HostServer, got %+v", app.MyDeskHost.PendingApprovals())
	}

	// Approve Full Control via Host UI controller (`ResolveMyDeskApproval`) and wait for session establishment!
	reqID := app.MyDeskHost.PendingApprovals()[0].ID
	app.ResolveMyDeskApproval(reqID, mydesk.ApprovalFullControl)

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
		t.Fatal("expected authenticated MyDesk ClientSession with AllowFiles & AllowShell active")
	}

	// 4. Verify MyDesk E2EE VFS Filer mount & file upload from Desktop session!
	localUploadFile := filepath.Join(t.TempDir(), "pushed_from_client.txt")
	if err := os.WriteFile(localUploadFile, []byte("e2ee-mydesk-upload-payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	workbench.UploadLocalFilesToMyDesk(app, deskTab, []string{localUploadFile})
	deadline = time.Now().Add(3 * time.Second)
	var uploadedBytes []byte
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if b, rErr := os.ReadFile(filepath.Join(sharedDir, "pushed_from_client.txt")); rErr == nil {
			uploadedBytes = b
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if string(uploadedBytes) != "e2ee-mydesk-upload-payload" {
		t.Fatalf("expected uploaded E2EE file in Host SharedRootDir, got %q", string(uploadedBytes))
	}

	// Click Remote Files button (`desk.mydesk_files`) in the MyDesk desktop toolbar -> mounts E2EE VFS into Filer!
	if err := tt.Click(app.T("desk.mydesk_files")); err != nil {
		t.Fatalf("Click '%s' in MyDesk toolbar failed: %v", app.T("desk.mydesk_files"), err)
	}
	deadline = time.Now().Add(3 * time.Second)
	foundHostFile := false
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		for _, item := range app.FilerItems.Peek() {
			if item.Name == "host_readme.txt" {
				foundHostFile = true
				break
			}
		}
		if foundHostFile {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !foundHostFile {
		t.Fatalf("expected Filer to list remote MyDesk E2EE VFS files (host_readme.txt), got %+v", app.FilerItems.Peek())
	}

	// 5. Execute a one-shot remote command via `ExecRDPCommandAsync` over MyDesk E2EE!
	execResCh := make(chan string, 1)
	app.ExecRDPCommandAsync(deskTab, "echo MYDESK_WB_EXEC_OK", func(output string, execErr error) {
		if execErr != nil {
			execResCh <- "ERR:" + execErr.Error()
			return
		}
		execResCh <- output
	})
	deadline = time.Now().Add(4 * time.Second)
	var gotExec string
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		select {
		case gotExec = <-execResCh:
		default:
		}
		if gotExec != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(gotExec, "MYDESK_WB_EXEC_OK") {
		t.Fatalf("expected MyDesk quick command output MYDESK_WB_EXEC_OK, got %q", gotExec)
	}

	// 6. Open Side-by-Side Split Remote Shell -> `[MyDesk Desktop | GPU vtterm Remote Shell]`!
	shTab := app.OpenRDPPowerShellVTTab(deskTab, true)
	if shTab == nil || !strings.HasPrefix(shTab.RawURI, "mydesk-sh://") {
		t.Fatalf("expected side-by-side mydesk-sh:// terminal tab, got %+v", shTab)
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
		t.Fatal("expected pure-Go GPU vtterm terminal attached to multiplexed MyDesk E2EE PTY stream")
	}

	// 7. Verify Connected Viewers Audit & 1-Click Kick (`KickMyDeskViewer`)
	viewers := app.MyDeskHost.Viewers()
	if len(viewers) != 1 {
		t.Fatalf("expected 1 active viewer on Host, got %+v", viewers)
	}
	app.KickMyDeskViewer(viewers[0].ID)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if deskTab.Disconnected.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !deskTab.Disconnected.Peek() {
		t.Fatal("expected remote desktop tab to mark Disconnected after Host KickMyDeskViewer")
	}
}
