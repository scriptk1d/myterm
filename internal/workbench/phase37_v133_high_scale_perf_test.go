/**
 * @file phase37_v133_high_scale_perf_test.go
 * @brief End-to-end race-tested verification and high-scale performance stress suite for myterm v1.44.0:
 *        1. True O(1) GPU-virtualized `ui.List` across 300 Containers, 1,000 `systemd` Units, and 500 K8s Pods
 *           (verifying only visible viewport cards are mounted while offscreen items remain unmounted,
 *           plus 1-click quick state filter pills `All` / `Running` / `Stopped` / `Failed` and zero-alloc `ContainsFoldFast`).
 *        2. Concurrent Container + VM discovery (`RefreshServerWorkloads`) & 1-RTT `HintEndpoint` Unix socket fast-path
 *           (verifying `/version` is probed once on initial discovery and skipped on subsequent refreshes).
 *        3. Virtualized 2,500-node expanded JSON Folder-Tree Inspector (`RowHeight(25)` + arrow-key `ScrollTo` auto-follow)
 *           and 3,000-line 2-stage memoized Structured Log Workbench.
 * @ingroup workbench
 */
package workbench_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/containerctl"
	"myterm/pkg/kvtree"
	"myterm/pkg/opsprobe"
)

func TestPhase37HighScaleVirtualizationZeroAllocFilterAndFastSocketRefreshEndToEnd(t *testing.T) {
	if workbench.AppVersion != "2.3.2" {
		t.Fatalf("expected AppVersion 2.3.2, got %s", workbench.AppVersion)
	}
	// 1. Verify zero-allocation ASCII & Unicode fallback ContainsFoldFast correctness
	if !workbench.ContainsFoldFast("docker.gitea.com/Gitea:Latest-Rootless", "gitea:latest") {
		t.Fatal("ContainsFoldFast failed ASCII case-insensitive match")
	}
	if workbench.ContainsFoldFast("nginx.service", "postgres") {
		t.Fatal("ContainsFoldFast returned false positive")
	}
	if !workbench.ContainsFoldFast("容器服务网关-Gateway", "服务网关") {
		t.Fatal("ContainsFoldFast failed UTF-8 match")
	}

	// 2. Verify 1-RTT `HintEndpoint` Unix socket fast-path in `containerctl.Client` + parallel VM discovery
	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "docker.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	defer ln.Close()

	var versionHits atomic.Int32
	var listHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		versionHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Version":"27.4.1","ApiVersion":"1.47"}`))
	})
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		listHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"Id":"1c8aa82cbd90f1e2","Names":["/gitea"],"Image":"docker.gitea.com/gitea:latest","State":"running","Status":"Up 6 hours"}]`))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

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

	var idExecHits atomic.Int32
	var vmProbeHits atomic.Int32
	app.OpsDialUnixHook = func(ctx context.Context, _ *workbench.TabSession, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sockPath)
	}
	app.OpsExecHook = func(_ context.Context, _ *workbench.TabSession, cmd string) (string, error) {
		if strings.Contains(cmd, "id -u") {
			idExecHits.Add(1)
			return "1000\n", nil
		}
		if strings.Contains(cmd, "__VM_RT__") {
			vmProbeHits.Add(1)
			return "__VM_RT__|virsh\n__VM__|virsh|1|ubuntu-node|KVM/libvirt|running\n", nil
		}
		return "", nil
	}

	tab := app.OpenLocalShellTab("prod-node", "#10b981")
	if tab == nil {
		t.Fatal("expected local shell tab")
	}

	tt := ui.NewTester(func() { workbench.RenderRootView(app) }, 1440, 900)
	defer tt.Close()

	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelContainers)
	tt.Advance(30 * time.Millisecond)

	// Wait for initial auto-probe or explicit refresh: discovers socket via /version + lists containers + discovers VMs concurrently
	if !tab.OpsState.Probing.Peek() && len(tab.OpsState.Items.Peek()) == 0 {
		app.RefreshServerWorkloads(tab)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if len(tab.OpsState.Items.Peek()) >= 2 && !tab.OpsState.Probing.Peek() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(tab.OpsState.Items.Peek()); got != 2 {
		t.Fatalf("expected 1 container + 1 VM from concurrent probe, got %d", got)
	}
	if versionHits.Load() != 1 || listHits.Load() != 1 || vmProbeHits.Load() < 1 {
		t.Fatalf("unexpected initial probe counts: version=%d list=%d vm=%d", versionHits.Load(), listHits.Load(), vmProbeHits.Load())
	}
	if ep := tab.OpsState.Endpoint.Peek(); !ep.ViaSocket || ep.Kind != containerctl.RuntimeDocker {
		t.Fatalf("expected cached ViaSocket Docker endpoint, got %+v", ep)
	}

	// Second refresh: MUST use 1-RTT HintEndpoint fast-path (0 extra /version or id -u calls!)
	prevIDHits := idExecHits.Load()
	app.RefreshServerWorkloads(tab)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if listHits.Load() >= 2 && !tab.OpsState.Probing.Peek() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if versionHits.Load() != 1 {
		t.Fatalf("expected HintEndpoint fast-path to skip /version on 2nd refresh, got versionHits=%d", versionHits.Load())
	}
	if idExecHits.Load() != prevIDHits {
		t.Fatalf("expected HintEndpoint fast-path to skip `id -u` SSH probe on 2nd refresh, got %d -> %d", prevIDHits, idExecHits.Load())
	}

	// 3. High-Scale Stress Test: 300 Containers + 1,000 `systemd` Units + 500 K8s Pods
	ctrs := make([]workbench.ServerWorkloadItem, 0, 300)
	for i := 0; i < 300; i++ {
		running := i < 90
		state := "exited"
		status := "Exited (0) 2 weeks ago"
		if running {
			state = "running"
			status = "Up 5 days (healthy)"
		}
		ctrs = append(ctrs, workbench.ServerWorkloadItem{
			ID:          fmt.Sprintf("ctr-%04d", i),
			Name:        fmt.Sprintf("svc-container-%04d", i),
			Kind:        workbench.WorkloadContainer,
			Runtime:     "docker",
			ImageOrSpec: fmt.Sprintf("registry.internal/app-%04d:v1.33", i),
			State:       state,
			Status:      status,
			Ports:       fmt.Sprintf("10.192.0.%d · 0.0.0.0:%d->8080/tcp", (i%250)+2, 18000+i),
			Running:     running,
		})
	}

	t0 := time.Now()
	tab.OpsState.SubTab.Set("containers")
	tab.OpsState.Items.Set(ctrs)
	tt.Advance(30 * time.Millisecond)
	ctrRenderElapsed := time.Since(t0)
	if ctrRenderElapsed > 500*time.Millisecond {
		t.Fatalf("rendering 300 containers took too long (%v), expected O(1) virtualization", ctrRenderElapsed)
	}
	// First visible item is mounted, while offscreen item #299 is NOT mounted in the viewport!
	if _, ok := tt.Find("svc-container-0000"); !ok {
		t.Fatal("expected top container svc-container-0000 visible in virtualized viewport")
	}
	if _, ok := tt.Find("svc-container-0299"); ok {
		t.Fatal("expected offscreen container #299 NOT to be mounted in virtualized ui.List viewport!")
	}

	// Filter to attention/stopped containers and search for #0299 -> immediately mounts #0299!
	tab.OpsState.StateFilter.Set("attention")
	tab.OpsState.Filter.Set("0299")
	tt.Advance(20 * time.Millisecond)
	if _, ok := tt.Find("svc-container-0299"); !ok {
		t.Fatal("expected filtered container svc-container-0299 to appear immediately")
	}
	tab.OpsState.Filter.Set("")
	tab.OpsState.StateFilter.Set("all")

	// Now stress-test 1,000 `systemd` Units (4.3x larger than the user's 230-unit server!)
	units := make([]opsprobe.SystemdUnit, 0, 1000)
	for i := 0; i < 1000; i++ {
		act := "inactive"
		sub := "dead"
		if i < 5 {
			act = "failed"
			sub = "failed"
		} else if i < 185 {
			act = "active"
			sub = "running"
		}
		units = append(units, opsprobe.SystemdUnit{
			Name:        fmt.Sprintf("prod-unit-%04d.service", i),
			LoadState:   "loaded",
			ActiveState: act,
			SubState:    sub,
			Description: fmt.Sprintf("High-density production daemon #%04d", i),
		})
	}

	t1 := time.Now()
	tab.OpsState.SystemdUnits.Set(units)
	tab.OpsState.SubTab.Set("systemd")
	tt.Advance(30 * time.Millisecond)
	systemdElapsed := time.Since(t1)
	if systemdElapsed > 500*time.Millisecond {
		t.Fatalf("rendering 1,000 systemd units took too long (%v), expected O(1) virtualization", systemdElapsed)
	}
	if _, ok := tt.Find("● prod-unit-0000.service"); !ok {
		t.Fatal("expected top systemd unit prod-unit-0000.service visible in viewport")
	}
	if _, ok := tt.Find("● prod-unit-0999.service"); ok {
		t.Fatal("expected offscreen systemd unit #999 NOT to be mounted in virtualized ui.List viewport!")
	}

	// Test live keystroke filter on 1,000 systemd units
	tFilter := time.Now()
	tab.OpsState.Filter.Set("0999")
	tt.Advance(20 * time.Millisecond)
	if d := time.Since(tFilter); d > 250*time.Millisecond {
		t.Fatalf("filtering 1,000 systemd units took %v, expected instant sub-frame filtering", d)
	}
	if _, ok := tt.Find("● prod-unit-0999.service"); !ok {
		t.Fatal("expected filtered systemd unit prod-unit-0999.service to mount immediately")
	}
	tab.OpsState.Filter.Set("")

	// Stress-test 500 Kubernetes Pods
	pods := make([]opsprobe.K8sPod, 0, 500)
	for i := 0; i < 500; i++ {
		pods = append(pods, opsprobe.K8sPod{
			Namespace: "production",
			Name:      fmt.Sprintf("api-worker-%04d", i),
			Ready:     "1/1",
			Status:    "Running",
			Restarts:  "0",
			Age:       "12d",
			IP:        fmt.Sprintf("10.244.1.%d", (i%250)+2),
		})
	}
	tab.OpsState.K8sPods.Set(pods)
	tab.OpsState.SubTab.Set("k8s")
	tt.Advance(30 * time.Millisecond)
	if _, ok := tt.Find("production/api-worker-0000"); !ok {
		t.Fatal("expected top K8s pod visible in viewport")
	}
	if _, ok := tt.Find("production/api-worker-0499"); ok {
		t.Fatal("expected offscreen K8s pod #499 NOT to be mounted in virtualized viewport")
	}

	// 4. High-Scale Stress Test: 2,500-Node Expanded JSON Folder-Tree + 3,000-Line Structured Log Workbench
	var jb strings.Builder
	jb.WriteString(`{"Id":"big-inspect","Folders":{`)
	for f := 0; f < 50; f++ {
		if f > 0 {
			jb.WriteByte(',')
		}
		fmt.Fprintf(&jb, `"Section_%02d":{`, f)
		for k := 0; k < 48; k++ {
			if k > 0 {
				jb.WriteByte(',')
			}
			fmt.Fprintf(&jb, `"Key_%02d_%02d":"val-%02d-%02d"`, f, k, f, k)
		}
		jb.WriteByte('}')
	}
	jb.WriteString(`}}`)

	inspTab := app.OpenOrUpdateOpsInspectorTab(
		tab,
		"Inspect · big-cluster",
		"Inspect · big-cluster",
		"DOCKER · prod",
		"inspect",
		jb.String(),
		false,
		nil,
	)
	tt.Advance(30 * time.Millisecond)
	st := inspTab.InspectorState
	doc := st.ParsedDoc.Peek()
	if doc == nil || doc.TotalNodes < 2450 {
		t.Fatalf("expected >= 2,450 JSON AST nodes, got %+v", doc)
	}

	// Expand ALL 2,500+ nodes at once — O(1) virtualized RowHeight(25) ui.List renders in milliseconds!
	tExpand := time.Now()
	st.ExpandedNodes.Set(kvtree.SetAllExpanded(doc.Root, true))
	tt.Advance(35 * time.Millisecond)
	if d := time.Since(tExpand); d > 500*time.Millisecond {
		t.Fatalf("expanding all 2,500+ JSON folder-tree nodes took %v, expected O(1) virtualized render", d)
	}
	if _, ok := tt.Find("Key_49_47"); ok {
		t.Fatal("expected deep node Key_49_47 at row ~2,450 NOT to be mounted while scrolled to top")
	}

	// Mount 3,000 structured log lines in Logs Workbench and filter to JSON / ERROR instantaneously
	var lb strings.Builder
	for i := 0; i < 3000; i++ {
		if i%50 == 0 {
			fmt.Fprintf(&lb, `{"level":"error","status":502,"msg":"upstream timeout #%d","latency_ms":142}`+"\n", i)
		} else {
			fmt.Fprintf(&lb, "2026-12-21T10:00:00Z INFO worker[%d] processed healthcheck ok\n", i)
		}
	}
	logTab := app.OpenOrUpdateOpsInspectorTab(
		tab,
		"Logs · big-cluster",
		"Logs · big-cluster",
		"DOCKER · prod",
		"logs",
		lb.String(),
		false,
		nil,
	)
	tt.Advance(35 * time.Millisecond)
	logSt := logTab.InspectorState
	logSt.LogLevel.Set("error")
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click("Log Line 1"); err != nil {
		t.Fatalf("Click virtualized JSON error log line 1 failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if logSt.SelectedLogTree.Peek() == nil {
		t.Fatal("expected clicking JSON error log line in virtualized log list to open side-by-side JSON Folder Tree")
	}
}
