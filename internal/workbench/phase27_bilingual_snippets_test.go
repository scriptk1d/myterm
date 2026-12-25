/**
 * @file phase27_bilingual_snippets_test.go
 * @brief End-to-end verification of the 108-item, 12-category Bilingual (Chinese & English) Quick Command catalog,
 *        `ZH/EN` live display mode switching, cross-language ZH<->EN search, terminal `/keyword` LSP slash completion,
 *        and non-destructive legacy Vault upgrade merging.
 * @ingroup workbench
 */
package workbench

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/vault"
)

func TestPhase27_1_Catalog108BilingualCompletenessAndUniqueness(t *testing.T) {
	// Default binary catalog must be empty (0 embedded command strings); official pack lives in snippets/quick-commands.json
	if entries := BuiltInSnippetEntries(); len(entries) != 0 {
		t.Fatalf("expected 0 embedded built-in snippets in binary, got %d", len(entries))
	}
	app := NewAppState()
	defer app.ShutdownAll()
	if _, err := app.ImportQuickCommandsFromFile(filepath.Join("..", "..", "snippets", "quick-commands.json"), ""); err != nil {
		t.Fatalf("import official quick-commands.json failed: %v", err)
	}
	cmds := app.QuickCommands.Peek()
	if len(cmds) != 130 {
		t.Fatalf("expected 130 official bilingual snippets in quick-commands.json, got %d", len(cmds))
	}

	seenID := make(map[string]bool, len(cmds))
	seenTrigger := make(map[string]bool, len(cmds))
	foldersZH := make(map[string]bool, 16)
	foldersEN := make(map[string]bool, 16)

	for _, e := range cmds {
		if e.ID == "" || e.Folder == "" || e.FolderEN == "" || e.Label == "" || e.LabelEN == "" || e.Description == "" || e.DescriptionEN == "" || e.Payload == "" || e.Trigger == "" {
			t.Fatalf("incomplete bilingual metadata on official snippet %+v", e)
		}
		if e.Label == e.LabelEN || e.Folder == e.FolderEN {
			t.Fatalf("expected distinct Chinese and English labels/folders on %s: %+v", e.ID, e)
		}
		if seenID[e.ID] {
			t.Fatalf("duplicate official snippet ID %q", e.ID)
		}
		seenID[e.ID] = true

		trig := strings.ToLower(e.Trigger)
		if seenTrigger[trig] {
			t.Fatalf("duplicate official snippet trigger %q on %s", e.Trigger, e.ID)
		}
		seenTrigger[trig] = true

		foldersZH[e.Folder] = true
		foldersEN[e.FolderEN] = true
	}

	if len(foldersZH) != 14 || len(foldersEN) != 14 {
		t.Fatalf("expected 14 distinct ZH & EN categories, got zh=%d en=%d", len(foldersZH), len(foldersEN))
	}
}

func TestPhase27_2_BilingualDisplaySwitchCrossLanguageSearchAndLSP(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	if _, err := app.ImportQuickCommandsFromFile(filepath.Join("..", "..", "snippets", "quick-commands.json"), ""); err != nil {
		t.Fatalf("import official snippets: %v", err)
	}
	app.RevealPanel(PanelQuickBar)
	tt.Advance(25 * time.Millisecond)

	cmds := app.QuickCommands.Peek()
	if len(cmds) < 108 {
		t.Fatalf("expected >= 108 default quick commands loaded, got %d", len(cmds))
	}

	var zombieQC vault.QuickCommand
	foundZombie := false
	for _, qc := range cmds {
		if qc.ID == "qc-38" {
			zombieQC = qc
			foundZombie = true
			break
		}
	}
	if !foundZombie {
		t.Fatalf("expected qc-38 zombie process snippet in catalog")
	}

	// 1. Default Bilingual Mode ON (`ZH/EN`): displays BOTH Chinese and English side by side!
	if !app.IsSnippetBilingualEnabledPeek() {
		t.Fatalf("expected SnippetBilingual default ON")
	}
	biLbl := app.FormatSnippetLabelDisplayPeek(zombieQC)
	if !strings.Contains(biLbl, "僵尸进程") || !strings.Contains(biLbl, "Zombie Processes") {
		t.Fatalf("expected bilingual label containing both Chinese and English, got %q", biLbl)
	}
	biFolder := app.FormatSnippetFolderDisplayPeek(zombieQC.Folder)
	if !strings.Contains(biFolder, "系统与性能排障") || !strings.Contains(biFolder, "System & Performance") {
		t.Fatalf("expected bilingual folder display, got %q", biFolder)
	}

	// 2. Toggle Bilingual OFF -> follows UI Locale ("en" -> English only; "zh-CN" -> Chinese only)
	app.ToggleSnippetBilingualMode()
	app.SetLanguage("en")
	tt.Advance(20 * time.Millisecond)
	enLbl := app.FormatSnippetLabelDisplayPeek(zombieQC)
	if enLbl != "Locate Zombie Processes & Parents" {
		t.Fatalf("expected pure English label when bilingual=false & locale=en, got %q", enLbl)
	}
	enFolder := app.FormatSnippetFolderDisplayPeek(zombieQC.Folder)
	if enFolder != "01 · System & Performance" {
		t.Fatalf("expected pure English folder when bilingual=false & locale=en, got %q", enFolder)
	}

	app.SetLanguage("zh-CN")
	tt.Advance(20 * time.Millisecond)
	zhLbl := app.FormatSnippetLabelDisplayPeek(zombieQC)
	if zhLbl != "僵尸进程与父进程定位" {
		t.Fatalf("expected pure Chinese label when bilingual=false & locale=zh-CN, got %q", zhLbl)
	}

	// 3. Custom user rename is strictly preserved across all language/bilingual modes!
	edited := zombieQC
	edited.Label = "My Custom Zombie Check"
	edited.LabelEN = ""
	app.ToggleSnippetBilingualMode() // back to bilingual ON
	if got := app.FormatSnippetLabelDisplayPeek(edited); got != "My Custom Zombie Check" {
		t.Fatalf("expected custom user label preserved, got %q", got)
	}

	// 4. Cross-Language Search (`SnippetMatchesBilingualQuery`) works in BOTH directions!
	for _, query := range []string{"zombie", "僵尸", "defunct", "system & performance"} {
		if !SnippetMatchesBilingualQuery(zombieQC, query) {
			t.Fatalf("expected qc-38 to match cross-language query %q", query)
		}
	}

	// Filter UI in QuickBar with English query while in Chinese UI, then Chinese query while in English UI
	app.SnippetFilter.Set("world-writable")
	tt.Advance(25 * time.Millisecond)
	app.SetLanguage("en")
	app.SnippetFilter.Set("幽灵文件")
	tt.Advance(25 * time.Millisecond)
	app.SnippetFilter.Set("")
	tt.Advance(20 * time.Millisecond)

	// 5. Terminal `/` Bilingual Slash-Query LSP Completion (`BuildLSPCompletions`)
	itemsEN := BuildLSPCompletions(nil, cmds, "/zombie", 6)
	if len(itemsEN) == 0 || itemsEN[0].Trigger != "zombies" {
		t.Fatalf("expected `/zombie` terminal completion to match zombies trigger, got %+v", itemsEN)
	}
	itemsZH := BuildLSPCompletions(nil, cmds, "/僵尸", 6)
	if len(itemsZH) == 0 || itemsZH[0].Snippet == nil || itemsZH[0].Snippet.ID != "qc-38" {
		t.Fatalf("expected `/僵尸` terminal bilingual slash completion to match qc-38, got %+v", itemsZH)
	}

	// 6. Non-destructive upgrade from legacy 2-snippet vault
	legacy := []vault.QuickCommand{
		{ID: "qc-31", Label: "K8s 异常 Pod 全集群巡检", Folder: "容器与 K8s 运维", Trigger: "kpods-bad", Payload: "kubectl get pods -A"},
		{ID: "qc-my-team", Label: "团队专属发布脚本", Folder: "团队目录", Trigger: "deploy-team", Payload: "./deploy.sh"},
	}
	merged := MergeBuiltInQuickCommands(legacy)
	if len(merged) != 2 {
		t.Fatalf("expected 2 legacy user snippets preserved without embedded built-ins, got %d", len(merged))
	}
	for _, m := range merged {
		if m.ID == "qc-31" && m.Folder != catContZH {
			t.Fatalf("expected legacy folder migrated to %q, got %q", catContZH, m.Folder)
		}
		if m.ID == "qc-my-team" && m.Folder != "团队目录" {
			t.Fatalf("expected custom user folder preserved, got %q", m.Folder)
		}
	}
}

func TestQuickBarSearchDedicatedRowBelowToolbar(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("en")
	app.RevealPanel(PanelQuickBar)
	tt.Advance(30 * time.Millisecond)

	// Default collapsed state: secondary pills hidden, search bar & '...' overflow menu compact on Row 1
	if _, okBiCollapsed := tt.Find(app.T("snip.bilingual_pill")); okBiCollapsed {
		t.Fatal("expected secondary bilingual pill collapsed by default until filter strip is expanded")
	}
	searchRect, okSearch := tt.Find(app.TP("snippet.filter_ph"))
	if !okSearch {
		t.Fatalf("expected to locate QuickBar filter input placeholder %q", app.TP("snippet.filter_ph"))
	}
	if searchRect.W < 90 {
		t.Fatalf("expected QuickBar search input to remain spacious (>= 90px), got width %.1fpx", searchRect.W)
	}

	// Click OS badge to expand collapsible secondary filter & options strip
	if err := tt.Click("LNX"); err != nil {
		t.Fatalf("expected to click OS filter badge to expand secondary QuickBar strip: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if _, okBi := tt.Find(app.T("snip.bilingual_pill")); !okBi {
		t.Fatal("expected to locate QuickBar '中/EN' bilingual pill button after expanding filter strip")
	}
	if _, okNew := tt.Find("+ " + app.TP("snippet.new_item")); !okNew {
		t.Fatal("expected to locate QuickBar '+ New Snippet' button after expanding filter strip")
	}

	// Verify typing shows clear button and clearing resets filter
	app.SnippetFilter.Set("zombie")
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(app.TP("filer.clear_filter")); err != nil {
		t.Fatalf("expected to click QuickBar clear filter button: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if got := app.SnippetFilter.Peek(); got != "" {
		t.Fatalf("expected QuickBar clear filter button to reset query, got %q", got)
	}
}
