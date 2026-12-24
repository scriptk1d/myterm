/**
 * @file kvtree_test.go
 * @brief Unit tests for schema-agnostic JSON/Docker-Inspect/Embedded-JSON/NDJSON/KV folder-tree parsing,
 *        summary-prefixed `InspectContainer` JSON extraction, and search filtering.
 * @ingroup kvtree
 */
package kvtree

import (
	"strings"
	"testing"
)

func TestParseStructuredDockerInspectEmbeddedJSONAndSearch(t *testing.T) {
	// Include the exact plain-text summary header prepended by `containerctl.InspectContainer`
	// to verify that `ParseStructured` extracts the full JSON AST and NEVER degrades into flat colon-splitting!
	dockerInspectWithSummaryHeader := `ID: 9f8e7d6c5b4a3210
Image: docker.gitea.com/gitea:latest-rootless
Env (3): USER_UID=1000, GITEA_ROOT_URL=http://127.0.0.1:8300/, PATH=/usr/local/sbin:/usr/local/bin:/usr/bin
Mounts: /srv/gitea -> /data
────────────────────────────────────────
[
	{
		"Id": "9f8e7d6c5b4a3210",
		"Name": "/gitea",
		"State": {
			"Status": "running",
			"Pid": 18422,
			"Health": {"Status": "healthy"}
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
				"GITEA_ROOT_URL=http://127.0.0.1:8300/",
				"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
				"TZ=Asia/Singapore"
			],
			"Labels": {
				"com.example.nested_meta": "{\"team\":\"platform\",\"tier\":1}"
			}
		},
		"NetworkSettings": {
			"Networks": {
				"prod-net": {"IPAddress": "10.160.240.2"}
			}
		},
		"Mounts": [
			{"Source": "/srv/gitea", "Destination": "/data", "RW": true, "Propagation": "rprivate"}
		]
	}
]`

	doc, ok := ParseStructured(dockerInspectWithSummaryHeader)
	if !ok || doc == nil || doc.Format != "json" {
		t.Fatalf("expected valid parsed JSON folder tree even with summary header prefix, got ok=%v doc=%+v", ok, doc)
	}
	if len(doc.Highlights) < 4 {
		t.Fatalf("expected dynamic summary highlights (Name, Status, Image, IP...), got %+v", doc.Highlights)
	}

	// Default folder-tree view keeps Config/Mounts/NetworkSettings as clean collapsed top-level folders
	defExp := DefaultExpandedMap(doc.Root)
	for _, ch := range doc.Root.Children {
		if ch.Key == "Config" && defExp[ch.ID] {
			t.Fatal("expected Config folder to start collapsed in default folder-tree view")
		}
	}

	// CollapseAll collapses every subfolder
	collapsedRows := FlattenVisible(doc.Root, SetAllExpanded(doc.Root, false), "")
	for _, r := range collapsedRows {
		if r.Node.Depth != 0 {
			t.Fatalf("expected only depth-0 folders/files when collapsed, got depth=%d key=%s", r.Node.Depth, r.Node.Key)
		}
	}

	// ExpandAll exposes ExposedPorts -> 2222/tcp, Env -> GITEA_ROOT_URL / PATH / TZ (with intact colons!), and embedded JSON
	rows := FlattenVisible(doc.Root, SetAllExpanded(doc.Root, true), "")
	var foundExposedFolder, foundPort2222, foundRootURL, foundPath, foundTZ, foundEmbeddedTeam bool
	for _, r := range rows {
		if r.Node.Key == "ExposedPorts" && r.Node.IsBranch() && r.Node.Depth == 1 {
			foundExposedFolder = true
		}
		if r.Node.Key == "2222/tcp" && r.Node.ValueText == "{}" && r.Node.Depth == 2 {
			foundPort2222 = true
		}
		if r.Node.Key == "GITEA_ROOT_URL" && r.Node.ValueText == "http://127.0.0.1:8300/" {
			foundRootURL = true
		}
		if r.Node.Key == "PATH" && r.Node.ValueText == "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin" {
			foundPath = true
		}
		if r.Node.Key == "TZ" && r.Node.ValueText == "Asia/Singapore" {
			foundTZ = true
		}
		if r.Node.Key == "team" && r.Node.ValueText == "platform" {
			foundEmbeddedTeam = true
		}
	}
	if !foundExposedFolder || !foundPort2222 {
		t.Fatalf("expected ExposedPorts folder (depth 1) containing 2222/tcp leaf (depth 2): folder=%v port=%v", foundExposedFolder, foundPort2222)
	}
	if !foundRootURL || !foundPath || !foundTZ {
		t.Fatalf("expected Config.Env items with intact URL/PATH colons: url=%v path=%v tz=%v", foundRootURL, foundPath, foundTZ)
	}
	if !foundEmbeddedTeam {
		t.Fatal("expected embedded JSON string inside Labels to auto-parse into expandable folder subtree")
	}

	// Verify truncated/broken JSON never degrades into flat colon-split `"ExposedPorts" -> "{"` lines
	truncatedBrokenJSON := `"ExposedPorts": {
  "2222/tcp": {},
  "3000/tcp": {}
},
"Env": [
  "USER_UID=1000"
]`
	if badDoc, badOK := ParseStructured(truncatedBrokenJSON); badOK || badDoc != nil {
		t.Fatalf("expected broken JSON snippet NOT to fall back to flat colon splitting, got %+v", badDoc)
	}

	// Search filter auto-expands matching ancestor folder chain
	filtered := FlattenVisible(doc.Root, CollapsedMap(doc.Root), "10.160.240.2")
	if len(filtered) == 0 {
		t.Fatal("expected search for 10.160.240.2 to return ancestor folder chain + IPAddress leaf")
	}
	last := filtered[len(filtered)-1]
	if last.Node.Key != "IPAddress" || last.Node.ValueText != "10.160.240.2" {
		t.Fatalf("unexpected search leaf: %+v", last.Node)
	}

	// NDJSON log line extraction (e.g. GitLab production_json.log)
	logLine := `2026-12-21T06:55:51.427Z {"method":"GET","path":"/-/metrics","status":200,"duration_s":0.06562}`
	logDoc, logOK := TryParseJSONLogLine(logLine)
	if !logOK || logDoc == nil {
		t.Fatal("expected TryParseJSONLogLine to parse JSON object inside log line")
	}

	// Fallback Key: Value text (e.g. virsh dominfo)
	virshOut := "Id:             2\nName:           ubuntu-vm\nState:          running\nCPU(s):         4\nMax memory:     8388608 KiB\n"
	kvDoc, kvOK := ParseStructured(virshOut)
	if !kvOK || kvDoc.Format != "kv" || len(kvDoc.Root.Children) != 5 {
		t.Fatalf("expected Key: Value fallback tree with 5 properties, got ok=%v doc=%+v", kvOK, kvDoc)
	}
	if !strings.Contains(PrettyJSON(dockerInspectWithSummaryHeader), "\"ExposedPorts\"") {
		t.Fatal("PrettyJSON extraction mismatch")
	}
}
