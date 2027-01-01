package workbench

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/migration"
	"myterm/pkg/protocol"
)

func TestSSHConfigDestructive_CyclicBookmarkFallbackAndReimportRefresh(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	app := NewAppState()
	RegisterWorkbenchProxyMiddlewares(app)

	// 1. P0 Destructive: Cyclic ssh:// bookmark aliases (bmA <-> bmB) must NOT stack-overflow!
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-a", Name: "cycle-a", Folder: "SSH Config", URI: "ssh://u1@10.0.0.1:2201?proxy_url=ssh%3A%2F%2Fcycle-b"},
		{ID: "bm-b", Name: "cycle-b", Folder: "SSH Config", URI: "ssh://u2@10.0.0.2:2202?proxy_url=ssh%3A%2F%2Fcycle-a"},
		{ID: "bm-self", Name: "cycle-self", Folder: "SSH Config", URI: "ssh://u3@10.0.0.3:2203?proxy_url=ssh%3A%2F%2Fcycle-self"},
	})
	for _, probe := range []string{"ssh://cycle-a", "ssh://cycle-b", "ssh://cycle-self"} {
		mw, err := protocol.ProxyURIMiddleware(probe)
		// ProxyURIMiddleware must terminate cleanly without stack overflow (either fallback or error).
		if err == nil && mw == nil {
			t.Fatalf("unexpected nil middleware and nil error for %s", probe)
		}
	}

	// 2. Multi-hop bookmark fallback when ~/.ssh/config is completely absent (e.g. imported from custom file)
	app.Bookmarks.Set([]Bookmark{
		{ID: "bm-h1", Name: "zhao-lab-aio", Folder: "SSH Config", URI: "ssh://zhaou@203.0.113.55:35502?auth_method=key&key_path=%2Ftmp%2Fid_zhao"},
		{ID: "bm-h2", Name: "mid-relay", Folder: "SSH Config", URI: "ssh://midu@192.168.9.2:2222?proxy_url=ssh%3A%2F%2Fzhao-lab-aio"},
	})
	mwChain, err := protocol.ProxyURIMiddleware("ssh://mid-relay")
	if err != nil {
		t.Fatalf("multi-hop bookmark fallback failed: %v", err)
	}
	txName := mwChain(&protocol.DirectTransport{}).Name()
	if !strings.Contains(txName, "203.0.113.55:35502") || !strings.Contains(txName, "192.168.9.2:2222") {
		t.Fatalf("multi-hop bookmark fallback did not chain both hops with custom ports: %q", txName)
	}

	// 3. Re-import stale bookmark refresh + idempotency across BOTH ImportOpenSSHConfigFile and importSingleSSHConfigItem
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config")
	cfgV1 := "\uFEFFHost zhao-lab-aio\r\nHostName 203.0.113.55\r\nPort 35502\r\nUser zhaou\r\n\r\nHost lan2-mba\r\nHostName 192.168.9.6\r\nUser wuser\r\nProxyJump zhao-lab-aio\r\n"
	if err := os.WriteFile(cfgPath, []byte(cfgV1), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed stale legacy bookmark with unresolved jump_host=zhao-lab-aio
	app.Bookmarks.Set([]Bookmark{
		{ID: "legacy-id-mba", Name: "lan2-mba", Folder: "SSH Config", URI: "ssh://wuser@192.168.9.6:22?auth_method=auto&jump_host=zhao-lab-aio"},
	})

	added, total, err := app.ImportOpenSSHConfigFile(cfgPath, "SSH Config")
	if err != nil {
		t.Fatalf("ImportOpenSSHConfigFile failed: %v", err)
	}
	if total != 2 || added != 2 {
		t.Fatalf("expected total=2 added/updated=2, got total=%d added=%d", total, added)
	}
	bms := app.Bookmarks.Peek()
	if len(bms) != 2 {
		t.Fatalf("re-import must update stale bookmark in-place without duplicates, got %d bookmarks", len(bms))
	}
	var mba Bookmark
	for _, b := range bms {
		if b.Name == "lan2-mba" {
			mba = b
		}
	}
	if mba.ID != "legacy-id-mba" {
		t.Fatalf("in-place update should preserve bookmark ID, got %q", mba.ID)
	}
	if !strings.Contains(mba.URI, "203.0.113.55%3A35502") {
		t.Fatalf("stale bookmark URI was not refreshed with resolved host:port: %q", mba.URI)
	}

	// Re-import 3 times with unchanged config -> must be 100% idempotent (added == 0)
	for i := 0; i < 3; i++ {
		a2, _, err := app.ImportOpenSSHConfigFile(cfgPath, "SSH Config")
		if err != nil || a2 != 0 {
			t.Fatalf("repeat import #%d not idempotent: added=%d err=%v", i+1, a2, err)
		}
	}

	// Update config Port 35502 -> 45502 and re-import via Tab 3 importSingleSSHConfigItem
	cfgV2 := strings.ReplaceAll(cfgV1, "35502", "45502")
	if err := os.WriteFile(cfgPath, []byte(cfgV2), 0o600); err != nil {
		t.Fatal(err)
	}
	_, list, err := migration.ImportFile(cfgPath, migration.FormatOpenSSH)
	if err != nil || len(list) != 2 {
		t.Fatalf("migration.ImportFile failed: len=%d err=%v", len(list), err)
	}
	for _, it := range list {
		it.Folder = "SSH Config"
		if !importSingleSSHConfigItem(app, it) {
			t.Fatalf("Tab 3 importSingleSSHConfigItem failed to refresh updated host %q", it.Name)
		}
	}
	for _, b := range app.Bookmarks.Peek() {
		if b.Name == "lan2-mba" && !strings.Contains(b.URI, "45502") {
			t.Fatalf("Tab 3 refresh did not update port to 45502: %q", b.URI)
		}
	}
}
