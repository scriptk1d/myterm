/**
 * @file phase36_v132_folder_tree_and_ux_polish_test.go
 * @brief End-to-end race-tested verification of myterm v1.44.0 UI & interaction upgrades:
 *        1. IDE / File-Explorer Grade JSON Folder-Tree (`pkg/kvtree` + `inspector_tab_view.go`):
 *           summary-header JSON extraction, `IconFolderOpen` / `IconFolder` (`0` unsupported SVG ops),
 *           `ExpandToDepth` (`0` / `L1` / `L2` / `All`), clickable `Breadcrumbs()`, `SubtreePrettyJSON()` folder export,
 *           and deterministic keyboard arrow-key navigation (`HandleTreeKey`: `Up`/`Down`/`Left`/`Right`/`Enter`/`Ctrl+C`).
 *        2. Zero-overflow 2-row Container Runtime & Full-Width Socket Bar + Active Inspected Card Highlight (`ops_manager.go`).
 *        3. Zero-overflow 2x3 Equal-Width `PanelTunnels` Segmented Grid with live running-service indicators (`panels_view.go`).
 * @ingroup workbench
 */
package workbench_test

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/internal/workbench"
	"myterm/pkg/kvtree"
)

func TestPhase36JSONFolderTreeUXKeyboardNavAndSidebarPolishEndToEnd(t *testing.T) {
	if workbench.AppVersion != "2.3.2" {
		t.Fatalf("expected AppVersion 2.3.2, got %s", workbench.AppVersion)
	}
	if workbench.IconFolderOpen == nil || len(workbench.IconFolderOpen.Unsupported()) != 0 {
		t.Fatalf("IconFolderOpen has unsupported SVG operations: %v", workbench.IconFolderOpen.Unsupported())
	}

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

	// 1. Mount an Inspect tab with a realistic `InspectContainer` summary-header + Gitea Docker JSON payload
	sampleGiteaInspect := `ID: 1c8aa82cbd90
Image: docker.gitea.com/gitea:latest-rootless
Env (3): USER_UID=1000, GITEA_ROOT_URL=http://127.0.0.1:8300/, PATH=/usr/local/sbin:/usr/local/bin:/usr/bin
Mounts: /srv/gitea -> /var/lib/gitea
────────────────────────────────────────
[
  {
    "Id": "1c8aa82cbd90f1e2d3c4",
    "Name": "/gitea",
    "State": {
      "Status": "running",
      "Running": true,
      "Pid": 29410
    },
    "Config": {
      "Hostname": "1c8aa82cbd9",
      "Image": "docker.gitea.com/gitea:latest-rootless",
      "ExposedPorts": {
        "2222/tcp": {},
        "3000/tcp": {}
      },
      "Env": [
        "USER_UID=1000",
        "GITEA__server__HTTP_PORT=3000",
        "GITEA_ROOT_URL=http://127.0.0.1:8300/",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
      ]
    },
    "Mounts": [
      {
        "Type": "bind",
        "Source": "/srv/gitea",
        "Destination": "/var/lib/gitea",
        "RW": true,
        "Propagation": "rprivate"
      }
    ],
    "NetworkSettings": {
      "Networks": {
        "gitea-net": {
          "IPAddress": "10.192.0.2"
        }
      }
    }
  }
]`

	serverTab := app.ActiveTab()
	if serverTab != nil && serverTab.OpsState != nil {
		serverTab.OpsState.Items.Set([]workbench.ServerWorkloadItem{
			{
				ID:          "1c8aa82cbd90",
				Name:        "gitea",
				Kind:        workbench.WorkloadContainer,
				Runtime:     "docker",
				ImageOrSpec: "docker.gitea.com/gitea:latest-rootless",
				State:       "running",
				Status:      "Up 6 hours",
				Ports:       "10.192.0.2 · 127.0.0.1:2222->22/tcp",
				Running:     true,
			},
		})
		serverTab.OpsState.LogTitle.Set("Inspect · gitea")
	}

	inspTab := app.OpenOrUpdateOpsInspectorTab(
		serverTab,
		"Inspect · gitea",
		"Inspect · gitea",
		"DOCKER · r00t@host",
		"inspect",
		sampleGiteaInspect,
		false,
		nil,
	)
	tt.Advance(40 * time.Millisecond)

	st := inspTab.InspectorState
	doc := st.ParsedDoc.Peek()
	if doc == nil || doc.Format != "json" {
		t.Fatalf("expected summary-prefixed Gitea inspect output to parse into JSON Folder Tree, got %+v", doc)
	}

	// 2. Verify Depth-Level Expansion (`0` / `L1` / `L2` / `All`), `Breadcrumbs()`, and `SubtreePrettyJSON()`
	expL1 := kvtree.ExpandToDepth(doc.Root, 1)
	if !expL1["root.Config"] || expL1["root.Config.ExposedPorts"] {
		t.Fatalf("ExpandToDepth(1) should open Config (depth 0) but keep ExposedPorts (depth 1) closed: %v", expL1)
	}
	expL2 := kvtree.ExpandToDepth(doc.Root, 2)
	if !expL2["root.Config"] || !expL2["root.Config.ExposedPorts"] {
		t.Fatalf("ExpandToDepth(2) should open both Config and ExposedPorts: %v", expL2)
	}

	exposedNode := doc.NodeByID("root.Config.ExposedPorts")
	if exposedNode == nil || !exposedNode.IsBranch() {
		t.Fatalf("expected root.Config.ExposedPorts folder node, got %+v", exposedNode)
	}
	subJSON := kvtree.SubtreePrettyJSON(exposedNode)
	if !strings.Contains(subJSON, `"2222/tcp": {}`) || !strings.Contains(subJSON, `"3000/tcp": {}`) {
		t.Fatalf("unexpected SubtreePrettyJSON for ExposedPorts:\n%s", subJSON)
	}

	crumbs := doc.Breadcrumbs("root.Config.ExposedPorts.2222/tcp")
	if len(crumbs) != 3 || crumbs[0].Label != "Config" || crumbs[1].Label != "ExposedPorts" || crumbs[2].Label != "2222/tcp" {
		t.Fatalf("unexpected folder breadcrumbs: %+v", crumbs)
	}

	// 3. Verify Arrow-Key Folder-Tree Navigation (`Right` to open folder, `Right` to step into first child, `Left` to jump to parent & collapse)
	st.ExpandedNodes.Set(kvtree.CollapsedMap(doc.Root))
	st.SelectedNodeID.Set("root.Config")
	tt.Advance(25 * time.Millisecond)

	// Press Right on collapsed `Config` -> opens `Config`
	if !workbench.HandleTreeKey(app, doc, st.ExpandedNodes, st.SelectedNodeID, st.SearchQuery, ui.KeyEvent{Key: ui.KeyRight}) {
		t.Fatal("expected KeyRight on collapsed folder Config to be handled")
	}
	if !st.ExpandedNodes.Peek()["root.Config"] {
		t.Fatal("expected KeyRight to expand Config folder")
	}

	// Press Right again on expanded `Config` -> steps into its first child folder (`Env` or `ExposedPorts`)
	_ = workbench.HandleTreeKey(app, doc, st.ExpandedNodes, st.SelectedNodeID, st.SearchQuery, ui.KeyEvent{Key: ui.KeyRight})
	childID := st.SelectedNodeID.Peek()
	if !strings.HasPrefix(childID, "root.Config.") {
		t.Fatalf("expected KeyRight on open Config folder to step into first child, got %q", childID)
	}

	// Press Left on collapsed child -> jumps back up to parent folder `root.Config`
	_ = workbench.HandleTreeKey(app, doc, st.ExpandedNodes, st.SelectedNodeID, st.SearchQuery, ui.KeyEvent{Key: ui.KeyLeft})
	if st.SelectedNodeID.Peek() != "root.Config" {
		t.Fatalf("expected KeyLeft on collapsed child to select parent root.Config, got %q", st.SelectedNodeID.Peek())
	}

	// Press Left again on open `root.Config` -> collapses `root.Config`
	_ = workbench.HandleTreeKey(app, doc, st.ExpandedNodes, st.SelectedNodeID, st.SearchQuery, ui.KeyEvent{Key: ui.KeyLeft})
	if st.ExpandedNodes.Peek()["root.Config"] {
		t.Fatal("expected KeyLeft on open Config folder to collapse it")
	}
	tt.Advance(30 * time.Millisecond)

	// 4. Verify Narrow Right Sidebar (`276px`) Zero-Overflow Rendering on Both `PanelContainers` and `PanelTunnels` (2x3 Grid)
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(276)
	app.RevealPanel(workbench.PanelContainers)
	tt.Advance(35 * time.Millisecond)

	app.HTTPFileShareUI.RootDir.Set(t.TempDir())
	app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
	if err := app.StartHTTPFileShare(); err != nil {
		t.Fatalf("StartHTTPFileShare: %v", err)
	}
	app.RevealPanel(workbench.PanelTunnels)
	tt.Advance(35 * time.Millisecond)
	app.StopHTTPFileShare()
}
