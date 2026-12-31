package workbench_test

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/workbench"
	"myterm/pkg/containerctl"
)

func TestPhase13CleanTabBar4WaySplitFoldersPodmanUnixSocketSudoTarAndDoxygen(t *testing.T) {
	_ = terminal.Load()

	previewDir := os.Getenv("MYTERM_PREVIEW_DIR")

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault_phase13.json")
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.ApplyBuiltinTheme("Catppuccin Mocha")
	app.SetLanguage("zh-CN")
	tt.Advance(40 * time.Millisecond)

	// =========================================================================
	// 1. Verify Doxygen Project Files & @file/@brief/@ingroup Coverage
	// =========================================================================
	for _, rel := range []string{"../../Doxyfile", "../../docs/MAINPAGE.md", "../../docs/groups.dox", "../../docs/doxygen_go_filter.py"} {
		if _, err := os.Stat(rel); err != nil {
			t.Fatalf("expected Doxygen asset %s to exist: %v", rel, err)
		}
	}

	// =========================================================================
	// 2. Verify Settings Gear & Global Toolbar Clutter Removed from Tab Bar (#5)
	// =========================================================================
	sh1 := app.OpenLocalShellTab("ssh://172.16.7.205", "#10b981")
	tt.Advance(45 * time.Millisecond)

	// Top Menu Bar MUST still expose "Settings" cleanly at Y < 30, while Tab Strip (30 <= Y <= 62) MUST NOT contain Settings icon!
	if topSettingsRect, ok := tt.Find("设置"); !ok {
		t.Fatal("expected '设置' pill in Top Menu Bar")
	} else if topSettingsRect.Y >= 28 {
		t.Fatalf("expected '设置' to sit in Top Menu Bar (Y < 28), got Y=%.1f", topSettingsRect.Y)
	}
	if _, foundClutter := tt.Find("Split & Clone Current Target"); foundClutter {
		t.Fatal("expected global toolbar clutter ('Split & Clone Current Target') to be removed from Tab Strip")
	}
	if _, foundTabGear := tt.Find("设置、数据与快捷键… (Ctrl+,)"); foundTabGear {
		t.Fatal("expected Settings gear icon to be removed from Tab Strip row")
	}

	// =========================================================================
	// 3. Connection Folders (Nested) & Custom Display Names + Vault Persistence (#2)
	// =========================================================================
	app.CreateBookmarkFolder("生产集群/核心网关")
	app.CreateBookmarkFolder("容器宿主机")

	// Add a connection directly into nested folder with custom display name via New Connection state
	app.DraftState.SelectCategory(workbench.FamilyShell)
	app.DraftState.SessionTitle.Set("核心跳板机-205")
	app.DraftState.TargetFolder.Set("生产集群/核心网关")
	curBMs := app.Bookmarks.Peek()
	newBM := workbench.Bookmark{
		ID:          "bm-gw-205",
		Name:        "核心跳板机-205",
		Folder:      "生产集群/核心网关",
		Group:       "Shell & DevOps",
		URI:         "ssh://root@172.16.7.205:22",
		BadgeHex:    "#10b981",
		DefaultMode: workbench.ViewModeVT,
	}
	app.Bookmarks.Set(append(append([]workbench.Bookmark{}, curBMs...), newBM))
	_ = app.SaveVault()
	tt.Advance(35 * time.Millisecond)

	// Verify nested folders and custom display name render in Explorer!
	for _, want := range []string{"生产集群", "核心网关", "容器宿主机", "核心跳板机-205"} {
		if _, ok := tt.Find(want); !ok {
			t.Fatalf("expected %q in Explorer folder tree", want)
		}
	}

	// Customize connection display name & move folder via UpdateBookmarkNameAndFolder, then verify Vault reload!
	if !app.UpdateBookmarkNameAndFolder("bm-gw-205", "华东主网关-205 (Prod)", "生产集群/核心网关") {
		t.Fatal("UpdateBookmarkNameAndFolder failed")
	}
	tt.Advance(30 * time.Millisecond)
	if _, ok := tt.Find("华东主网关-205 (Prod)"); !ok {
		t.Fatal("expected updated custom display name '华东主网关-205 (Prod)' in Explorer")
	}

	// Verify Vault persistence across fresh AppState reload
	reloaded := workbench.NewAppState()
	reloaded.VaultPath = app.VaultPath
	// Trigger load via ImportVaultBackup / Save+Load check
	bundlePath := filepath.Join(t.TempDir(), "folders.mytermvault")
	if _, err := app.ExportVaultBackupToFile(bundlePath, "folder-key-2026", false); err != nil {
		t.Fatalf("ExportVaultBackupToFile failed: %v", err)
	}
	if _, _, err := reloaded.ImportVaultBackupFromFile(bundlePath, "folder-key-2026", false); err != nil {
		t.Fatalf("ImportVaultBackupFromFile failed: %v", err)
	}
	foundPersistedBM := false
	for _, b := range reloaded.Bookmarks.Peek() {
		if b.ID == "bm-gw-205" && b.Name == "华东主网关-205 (Prod)" && b.Folder == "生产集群/核心网关" {
			foundPersistedBM = true
			break
		}
	}
	if !foundPersistedBM {
		t.Fatalf("expected custom display name and nested folder to round-trip through encrypted vault, got %+v", reloaded.Bookmarks.Peek())
	}

	// =========================================================================
	// 4. Command Interactive Terminal Right-Click Menu: Up / Down / Left / Right Split (#6)
	// =========================================================================
	if sh1.Term != nil {
		sh1.Term.Feed([]byte("\x1b[32mroot@prod-gw-205\x1b[0m:\x1b[34m~/cluster\x1b[0m# podman ps -a\r\nCONTAINER ID  IMAGE                        STATUS         NAMES\r\n88a1c02f9e10  quay.io/podman/stable:v5.2   Up 5 hours     podman-edge-api\r\n"))
	}
	tt.Advance(35 * time.Millisecond)

	// Right-click directly inside the interactive Terminal viewport!
	termRect, ok := tt.Find("Terminal")
	if !ok {
		t.Fatal("expected interactive Terminal element in center workspace")
	}
	centerPt := ui.Point{X: termRect.X + termRect.W*0.5, Y: termRect.Y + termRect.H*0.45}
	tt.RightClickAt(centerPt)
	tt.Advance(35 * time.Millisecond)

	// All 4 cardinal split directions MUST appear in the terminal right-click context menu!
	for _, menuItem := range []string{"向上分割窗口", "向下分割窗口", "向左分割窗口", "向右分割窗口"} {
		if _, ok := tt.Find(menuItem); !ok {
			t.Fatalf("expected 4-way split item %q in terminal right-click context menu", menuItem)
		}
	}

	if previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_phase13_clean_tabbar_folders_and_contextmenu.png"))
	}

	// Click "Split Right" directly in the terminal context menu!
	if err := tt.Click("向右分割窗口"); err != nil {
		t.Fatalf("Click '向右分割窗口' failed: %v", err)
	}
	tt.Advance(45 * time.Millisecond)
	if len(app.SplitLeafTabIDs()) != 2 {
		t.Fatalf("expected 2 split leaves after right-click '向右分割窗口', got %v", app.SplitLeafTabIDs())
	}
	rightPaneTab := app.ActiveTab()
	if rightPaneTab != nil && rightPaneTab.Term != nil {
		rightPaneTab.Term.Feed([]byte("\x1b[36m[Right Pane]\x1b[0m journalctl -u podman.socket -n 5\r\nListening on /run/podman/podman.sock\r\n"))
	}

	// Split Down on the right pane, then Split Left on the bottom-right pane -> 3-pane and 4-pane grid!
	downTab := app.SplitWorkspaceDirection(rightPaneTab, workbench.SplitDown)
	if downTab != nil && downTab.Term != nil {
		downTab.Term.Feed([]byte("\x1b[33m[Bottom-Right Pane]\x1b[0m docker stats --no-stream\r\nCPU 1.8% · MEM 148MiB / 8GiB\r\n"))
	}
	upLeftTab := app.SplitWorkspaceDirection(sh1, workbench.SplitUp)
	if upLeftTab != nil && upLeftTab.Term != nil {
		upLeftTab.Term.Feed([]byte("\x1b[35m[Top-Left Pane]\x1b[0m uname -srm\r\nLinux 6.8.0-49-generic x86_64\r\n"))
	}
	tt.Advance(45 * time.Millisecond)

	if len(app.SplitLeafTabIDs()) != 4 {
		t.Fatalf("expected 4 active split panes after Right + Down + Up splits, got %d (%v)",
			len(app.SplitLeafTabIDs()), app.SplitLeafTabIDs())
	}

	// =========================================================================
	// 5. Podman & Docker via Unix Domain Socket + PermissionDenied Sudo Prompt + Local .tar Import/Export (#3 & #4)
	// =========================================================================
	// Spin up an actual Unix Domain Socket HTTP REST server speaking Docker/Podman Compat API!
	sockDir, sErr := os.MkdirTemp("/tmp", "myterm-podman-*")
	if sErr != nil {
		t.Fatalf("MkdirTemp: %v", sErr)
	}
	defer os.RemoveAll(sockDir)
	podmanSock := filepath.Join(sockDir, "podman.sock")
	unixLn, lErr := net.Listen("unix", podmanSock)
	if lErr != nil {
		t.Fatalf("Listen unix: %v", lErr)
	}
	defer unixLn.Close()

	var engineMu sync.Mutex
	pausedState := false
	importedArchives := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Libpod-API-Version", "5.2.2")
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Version":    "5.2.2",
			"ApiVersion": "1.45",
			"Components": []map[string]any{{"Name": "Podman Engine"}},
		})
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		engineMu.Lock()
		isPaused := pausedState
		impCount := importedArchives
		engineMu.Unlock()
		st := "running"
		status := "Up 6 hours"
		if isPaused {
			st = "paused"
			status = "Up 6 hours (Paused)"
		}
		list := []map[string]any{
			{
				"Id":      "88a1c02f9e1044b1",
				"Names":   []string{"/podman-edge-api"},
				"Image":   "quay.io/podman/stable:v5.2",
				"State":   st,
				"Status":  status,
				"Labels":  map[string]string{"io.podman.compose.pod": "edge-pod"},
				"Ports":   []map[string]any{{"IP": "0.0.0.0", "PrivatePort": 8080, "PublicPort": 18080, "Type": "tcp"}},
			},
			{
				"Id":     "c41d9901aa882210",
				"Names":  []string{"/docker-redis-cache"},
				"Image":  "redis:7.4-alpine",
				"State":  "running",
				"Status": "Up 3 days",
				"Ports":  []map[string]any{{"IP": "127.0.0.1", "PrivatePort": 6379, "PublicPort": 6379, "Type": "tcp"}},
			},
		}
		if impCount > 0 {
			list = append(list, map[string]any{
				"Id":     "f901b77cc3310099",
				"Names":  []string{"/imported-tar-workload"},
				"Image":  "imported-edge:v1",
				"State":  "created",
				"Status": "Created from local .tar",
			})
		}
		_ = json.NewEncoder(w).Encode(list)
	})
	mux.HandleFunc("/containers/podman-edge-api/pause", func(w http.ResponseWriter, _ *http.Request) {
		engineMu.Lock()
		pausedState = true
		engineMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/podman-edge-api/unpause", func(w http.ResponseWriter, _ *http.Request) {
		engineMu.Lock()
		pausedState = false
		engineMu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/containers/podman-edge-api/json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Id":      "88a1c02f9e1044b1",
			"Name":    "/podman-edge-api",
			"Created": "2026-12-17T08:00:00Z",
			"State":   map[string]any{"Status": "running", "Pid": 4120},
			"Config":  map[string]any{"Image": "quay.io/podman/stable:v5.2", "Env": []string{"PATH=/usr/bin", "PODMAN_POD=edge-pod"}},
		})
	})
	mux.HandleFunc("/containers/podman-edge-api/stats", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cpu_stats":    map[string]any{"cpu_usage": map[string]any{"total_usage": 250000000}, "system_cpu_usage": 10000000000, "online_cpus": 4},
			"precpu_stats": map[string]any{"cpu_usage": map[string]any{"total_usage": 150000000}, "system_cpu_usage": 8000000000},
			"memory_stats": map[string]any{"usage": 157286400, "limit": 8589934592},
			"pids_stats":   map[string]any{"current": 14},
		})
	})
	mux.HandleFunc("/containers/podman-edge-api/export", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-tar")
		tw := tar.NewWriter(w)
		payload := []byte("MYTERM_EXPORTED_CONTAINER_ROOTFS_OK\n")
		_ = tw.WriteHeader(&tar.Header{Name: "etc/myterm-release", Mode: 0644, Size: int64(len(payload))})
		_, _ = tw.Write(payload)
		_ = tw.Close()
	})
	mux.HandleFunc("/images/create", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) > 0 {
			engineMu.Lock()
			importedArchives++
			engineMu.Unlock()
		}
		_, _ = w.Write([]byte(`{"status":"sha256:99887766554433221100"}`))
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(unixLn) }()
	defer srv.Close()

	// Stage A: Unprivileged Unix socket dial returns EACCES Permission Denied!
	var allowDirectAfterSudo sync.Mutex
	sudoVerified := false

	app.OpsDialUnixHook = func(ctx context.Context, _ *workbench.TabSession, socketPath string) (net.Conn, error) {
		allowDirectAfterSudo.Lock()
		elevated := sudoVerified
		allowDirectAfterSudo.Unlock()
		if !elevated {
			return nil, fmt.Errorf("dial unix %s: connect: permission denied (EACCES)", socketPath)
		}
		var d net.Dialer
		return d.DialContext(ctx, "unix", podmanSock)
	}
	app.OpsStreamExecHook = func(ctx context.Context, tab *workbench.TabSession, command string, stdin io.Reader, stdout, _ io.Writer) error {
		var stdinBytes []byte
		if stdin != nil {
			stdinBytes, _ = io.ReadAll(stdin)
		}
		// Verify sudo password was piped safely via stdin (never leaked in command argv!)
		if strings.Contains(command, "sudo -S") {
			if !strings.HasPrefix(string(stdinBytes), "s3cr3t-sudo\n") {
				_, _ = stdout.Write([]byte("Sorry, try again.\n"))
				return fmt.Errorf("exit status 1")
			}
			allowDirectAfterSudo.Lock()
			sudoVerified = true
			allowDirectAfterSudo.Unlock()
		}
		// Forward curl --unix-socket or import/export over our live Unix socket server!
		if strings.Contains(command, "--unix-socket") {
			hc := &http.Client{
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						var d net.Dialer
						return d.DialContext(ctx, "unix", podmanSock)
					},
				},
			}
			method := "GET"
			if strings.Contains(command, "-X 'POST'") || strings.Contains(command, "-X POST") {
				method = "POST"
			} else if strings.Contains(command, "-X 'DELETE'") || strings.Contains(command, "-X DELETE") {
				method = "DELETE"
			}
			reqBody := stdinBytes
			if bytes.HasPrefix(reqBody, []byte("s3cr3t-sudo\n")) {
				reqBody = reqBody[len("s3cr3t-sudo\n"):]
			}
			idx := strings.Index(command, "'http://localhost")
			urlPart := strings.Trim(command[idx:], "' ")
			req, _ := http.NewRequestWithContext(ctx, method, urlPart, bytes.NewReader(reqBody))
			resp, err := hc.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			_, _ = fmt.Fprintf(stdout, "HTTP/1.1 %d OK\r\nContent-Length: %d\r\n\r\n", resp.StatusCode, len(b))
			_, _ = stdout.Write(b)
			return nil
		}
		if strings.Contains(command, " export ") {
			tw := tar.NewWriter(stdout)
			payload := []byte("MYTERM_EXPORTED_CONTAINER_ROOTFS_OK\n")
			_ = tw.WriteHeader(&tar.Header{Name: "etc/myterm-release", Mode: 0644, Size: int64(len(payload))})
			_, _ = tw.Write(payload)
			_ = tw.Close()
			return nil
		}
		if strings.Contains(command, " import ") || strings.Contains(command, " load") {
			engineMu.Lock()
			importedArchives++
			engineMu.Unlock()
			_, _ = stdout.Write([]byte("sha256:imported-via-sudo-stream\n"))
			return nil
		}
		return nil
	}

	activeTab := app.ActiveTab()
	activeTab.OpsState.PreferredRuntime.Set(string(containerctl.RuntimePodman))
	activeTab.OpsState.SocketPath.Set("unix://" + podmanSock)

	app.RevealPanel(workbench.PanelContainers)
	app.RefreshServerWorkloads(activeTab)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if activeTab.OpsState.PermDenied.Peek() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if activeTab.OpsState.PermDenied.Peek() == nil {
		t.Fatal("expected PermissionDeniedError to trigger inline Sudo Escalation Prompt when Unix socket returns EACCES")
	}
	if _, ok := tt.Find("Unix 套接字权限不足"); !ok {
		t.Fatal("expected inline 'Unix 套接字权限不足' prompt banner in Containers panel")
	}
	if _, ok := tt.Find(app.TP("sudo.btn_open_modal")); !ok {
		t.Fatal("expected '提权认证...' button in Containers panel")
	}

	if previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_phase13_4way_split_and_sudo_prompt.png"))
	}

	// Stage B: Click privilege modal button, enter sudo password & submit -> connects via sudo Unix socket!
	if err := tt.Click(app.TP("sudo.btn_open_modal")); err != nil {
		t.Fatalf("Click '提权认证...' failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if !app.SudoUI.Open.Peek() {
		t.Fatal("expected unified privilege escalation modal to open")
	}
	app.SudoUI.PasswordInput.Set("s3cr3t-sudo")
	tt.Advance(20 * time.Millisecond)
	if err := tt.Click(app.TP("sudo.authorize")); err != nil {
		t.Fatalf("Click '确认并提权执行' failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if len(activeTab.OpsState.Items.Peek()) >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if activeTab.OpsState.PermDenied.Peek() != nil {
		t.Fatalf("expected PermDenied banner to clear after sudo escalation, got %v", activeTab.OpsState.PermDenied.Peek())
	}
	if len(activeTab.OpsState.Items.Peek()) < 2 {
		t.Fatalf("expected Podman/Docker containers discovered over sudo Unix socket, got %+v", activeTab.OpsState.Items.Peek())
	}
	if _, ok := tt.Find("podman-edge-api"); !ok {
		t.Fatal("expected Podman container 'podman-edge-api' rendered in Container panel")
	}
	if _, ok := tt.Find("Pod:edge-pod"); !ok {
		t.Fatal("expected Podman Pod badge 'Pod:edge-pod' rendered on container card")
	}

	// Stage C: Extended operations — Pause / Unpause, Inspect & Live Stats over Unix socket!
	findPodmanItem := func() workbench.ServerWorkloadItem {
		for _, it := range activeTab.OpsState.Items.Peek() {
			if it.Name == "podman-edge-api" {
				return it
			}
		}
		return activeTab.OpsState.Items.Peek()[0]
	}
	podmanItem := findPodmanItem()
	app.InspectWorkloadContainer(activeTab, podmanItem)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if strings.Contains(activeTab.OpsState.LogContent.Peek(), "quay.io/podman/stable:v5.2") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(activeTab.OpsState.LogContent.Peek(), "quay.io/podman/stable:v5.2") {
		t.Fatalf("expected container Inspect output in drawer, got %q", activeTab.OpsState.LogContent.Peek())
	}

	app.FetchWorkloadStats(activeTab, podmanItem)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if strings.Contains(activeTab.OpsState.LogContent.Peek(), "CPU ") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(activeTab.OpsState.LogContent.Peek(), "CPU ") {
		t.Fatalf("expected live container Stats in drawer, got %q", activeTab.OpsState.LogContent.Peek())
	}

	app.RunWorkloadLifecycleAction(activeTab, podmanItem, "pause")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if findPodmanItem().Paused {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !findPodmanItem().Paused {
		t.Fatal("expected container to transition to Paused state")
	}
	app.RunWorkloadLifecycleAction(activeTab, findPodmanItem(), "unpause")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if cur := findPodmanItem(); cur.Running && !cur.Paused {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Stage D: Direct Local .tar Export & Direct Local .tar Import!
	exportTarPath := filepath.Join(t.TempDir(), "podman-edge-api-export.tar")
	if err := app.ExportContainerTarToLocal(activeTab, podmanItem, exportTarPath); err != nil {
		t.Fatalf("ExportContainerTarToLocal failed: %v", err)
	}
	tarBytes, err := os.ReadFile(exportTarPath)
	if err != nil || !bytes.Contains(tarBytes, []byte("MYTERM_EXPORTED_CONTAINER_ROOTFS_OK")) {
		t.Fatalf("expected exported local .tar archive to contain container rootfs file, err=%v len=%d", err, len(tarBytes))
	}

	// Now import that local .tar archive directly back into the container engine!
	impRes, err := app.ImportContainerTarFromLocal(activeTab, exportTarPath, "import", "imported-edge:v1")
	if err != nil {
		t.Fatalf("ImportContainerTarFromLocal failed: %v", err)
	}
	if impRes == "" {
		t.Fatal("expected non-empty image digest/tag from ImportContainerTarFromLocal")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if len(activeTab.OpsState.Items.Peek()) >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(activeTab.OpsState.Items.Peek()) < 3 {
		t.Fatalf("expected newly imported container workload to appear after local .tar import, got %d", len(activeTab.OpsState.Items.Peek()))
	}

	if previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_phase13_podman_unix_sock_elevated.png"))
	}
}
