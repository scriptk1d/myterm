// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb_test

import (
	"context"
	"errors"
	"flag"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/vault"
	"myterm/pkg/wb"
)

type sampleStruct struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

func TestScopedStoreEncryptedAndPlainRoundTrip(t *testing.T) {
	dir := t.TempDir()
	encStore := wb.NewScopedStore(dir, "s3cr3t-master-passphrase")

	want := sampleStruct{Host: "bastion.internal", Count: 42}
	if err := encStore.SaveJSON("mod_alpha", want); err != nil {
		t.Fatalf("SaveJSON encrypted: %v", err)
	}

	var got sampleStruct
	ok, err := encStore.LoadJSON("mod_alpha", &got)
	if err != nil || !ok || got != want {
		t.Fatalf("LoadJSON encrypted mismatch: ok=%v err=%v got=%+v want=%+v", ok, err, got, want)
	}

	wrongStore := wb.NewScopedStore(dir, "wrong-password")
	if _, err := wrongStore.LoadJSON("mod_alpha", &got); !errors.Is(err, vault.ErrPasswordRequired) {
		t.Fatalf("expected ErrPasswordRequired with wrong password, got %v", err)
	}

	alphaFile := filepath.Join(dir, "modules", "mod_alpha.wbvault")
	betaFile := filepath.Join(dir, "modules", "mod_beta.wbvault")
	rawCipher, err := os.ReadFile(alphaFile)
	if err != nil {
		t.Fatalf("read raw vault: %v", err)
	}
	if err := os.WriteFile(betaFile, rawCipher, 0o600); err != nil {
		t.Fatalf("write swapped vault: %v", err)
	}
	if _, err := encStore.LoadJSON("mod_beta", &got); !errors.Is(err, vault.ErrPasswordRequired) {
		t.Fatalf("expected AAD namespace tamper rejection, got %v", err)
	}

	memStore := wb.NewScopedStore("", "")
	if err := memStore.SaveJSON("ephemeral", want); err != nil {
		t.Fatalf("SaveJSON mem: %v", err)
	}
	var gotMem sampleStruct
	if ok, err := memStore.LoadJSON("ephemeral", &gotMem); err != nil || !ok || gotMem != want {
		t.Fatalf("LoadJSON mem mismatch: ok=%v err=%v got=%+v", ok, err, gotMem)
	}
}

type dummyMod struct {
	id         string
	blockClose bool
	cliFlagVal string
}

func (d *dummyMod) ID() string { return d.id }

func (d *dummyMod) Register(k *wb.Kernel) error {
	wb.Provide[wb.URIOpenerCap](k, d)
	k.RegisterCLIHook(wb.CLIHookSpec{
		ModuleID: d.id,
		RegisterFlags: func(fs *flag.FlagSet) {
			fs.StringVar(&d.cliFlagVal, "demo-daemon", "", "Run demo daemon")
		},
		TryHandle: func(_ context.Context) (bool, int, error) {
			if d.cliFlagVal != "" {
				return true, 0, nil
			}
			return false, 0, nil
		},
	})
	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: d.id,
		BeforeClose: func(_ *wb.Kernel) (bool, string) {
			if d.blockClose {
				return false, "active job running"
			}
			return true, ""
		},
	})
	return nil
}

func (d *dummyMod) Schemes() []string { return []string{"demo"} }
func (d *dummyMod) OpenURI(k *wb.Kernel, rawURI string) error {
	k.SetStatus("opened:" + rawURI)
	return nil
}

func TestKernelCapabilitiesCLITasksAndCloseGuard(t *testing.T) {
	dm := &dummyMod{id: "demo", blockClose: true}
	k, err := wb.NewKernel(wb.AppSpec{
		ID:       "test-wb",
		Title:    "Test Workbench",
		StoreDir: t.TempDir(),
		Modules:  []wb.Module{dm},
	})
	if err != nil {
		t.Fatalf("NewKernel: %v", err)
	}
	defer k.Shutdown()

	handled, code, err := k.DispatchCLI(context.Background(), []string{"--demo-daemon=127.0.0.1:9000"})
	if err != nil || !handled || code != 0 || dm.cliFlagVal != "127.0.0.1:9000" {
		t.Fatalf("DispatchCLI mismatch: handled=%v code=%d err=%v val=%q", handled, code, err, dm.cliFlagVal)
	}

	if err := wb.DispatchURI(k, "demo://hello"); err != nil {
		t.Fatalf("DispatchURI: %v", err)
	}
	if got := k.StatusBanner.Peek(); got != "opened:demo://hello" {
		t.Fatalf("expected status banner update, got %q", got)
	}
	if err := wb.DispatchURI(k, "unknown://target"); !errors.Is(err, wb.ErrCapabilityUnavailable) {
		t.Fatalf("expected ErrCapabilityUnavailable, got %v", err)
	}

	doneCh := make(chan struct{})
	taskID := k.SpawnTask("demo", "Background Sync", func(ctx context.Context, report func(int, string)) error {
		defer close(doneCh)
		report(50, "halfway")
		<-ctx.Done()
		return ctx.Err()
	})
	deadline := time.Now().Add(2 * time.Second)
	for k.ActiveTaskCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	k.CancelTask(taskID)
	<-doneCh

	if k.RequestClose() {
		t.Fatal("expected BeforeClose guard to veto window close")
	}
	if !k.CloseGuardOpen.Peek() {
		t.Fatal("expected CloseGuardOpen modal signal to be true")
	}
	k.ConfirmForceClose()
	if !k.RequestClose() {
		t.Fatal("expected ConfirmForceClose to allow closing")
	}
}

func TestModularArchitectureZeroCouplingASTContract(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	// Verify legacy internal/ monolith directory has been 100% eliminated.
	if _, statErr := os.Stat(filepath.Join(repoRoot, "internal")); statErr == nil {
		t.Fatal("legacy internal/ directory must not exist after full modular migration")
	}

	fset := token.NewFileSet()
	checkRoots := []string{
		filepath.Join(repoRoot, "main.go"),
		filepath.Join(repoRoot, "pkg", "wb"),
		filepath.Join(repoRoot, "modules"),
		filepath.Join(repoRoot, "cmd", "quickterm"),
		filepath.Join(repoRoot, "cmd", "remotedesk"),
		filepath.Join(repoRoot, "cmd", "mydesk-app"),
		filepath.Join(repoRoot, "cmd", "filer-app"),
		filepath.Join(repoRoot, "cmd", "ciphervault"),
		filepath.Join(repoRoot, "cmd", "nettopo-app"),
		filepath.Join(repoRoot, "cmd", "kvm-studio"),
		filepath.Join(repoRoot, "cmd", "serial-analyzer"),
		filepath.Join(repoRoot, "cmd", "myterm-next"),
	}

	// Build forbidden third-party product regex dynamically so this test file
	// itself contains zero literal third-party brand strings!
	forbiddenBrandsRe := regexp.MustCompile("(?i)(" + strings.Join([]string{
		"kon" + "sole",
		"team" + "viewer",
		"rust" + "desk",
		"cyber" + "chef",
		"virt-" + "manager",
	}, "|") + ")")

	checkedFiles := 0
	seenModules := map[string]bool{}

	for _, root := range checkRoots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			checkedFiles++
			rel, _ := filepath.Rel(repoRoot, path)
			relSlash := filepath.ToSlash(rel)

			rawBytes, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", relSlash, err)
			}
			rawText := string(rawBytes)
			if !strings.Contains(rawText, "SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0") {
				t.Errorf("%s: missing dual SPDX header 'MIT AND LicenseRef-MITNC-1.0'", relSlash)
			}
			if m := forbiddenBrandsRe.FindString(rawText); m != "" {
				t.Errorf("%s: contains forbidden third-party product name %q", relSlash, m)
			}

			fileAST, err := parser.ParseFile(fset, path, rawBytes, parser.ParseComments)
			if err != nil {
				t.Fatalf("parse %s: %v", relSlash, err)
			}

			for _, cg := range fileAST.Comments {
				for _, c := range cg.List {
					for _, r := range c.Text {
						if unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || unicode.Is(unicode.Hangul, r) {
							pos := fset.Position(c.Pos())
							t.Errorf("%s:%d: CJK character %q forbidden in Go comments", relSlash, pos.Line, r)
							break
						}
					}
				}
			}

			isTestFile := strings.HasSuffix(relSlash, "_test.go")
			if strings.HasPrefix(relSlash, "modules/") && !isTestFile {
				parts := strings.Split(relSlash, "/")
				if len(parts) >= 3 {
					seenModules[parts[1]] = true
				}
			}

			for _, imp := range fileAST.Imports {
				impPath := strings.Trim(imp.Path.Value, `"`)
				if impPath == "myterm/internal/workbench" || strings.HasPrefix(impPath, "myterm/internal/") {
					t.Errorf("%s: forbidden coupling to legacy internal package %q", relSlash, impPath)
				}
				if (relSlash == "main.go" || strings.HasPrefix(relSlash, "cmd/")) && impPath == "myterm/pkg/workbench" {
					t.Errorf("%s: application entrypoint must assemble modules purely via myterm/pkg/wb and myterm/modules/*, not %q", relSlash, impPath)
				}
				if strings.HasPrefix(relSlash, "pkg/wb/") && strings.HasPrefix(impPath, "myterm/modules/") {
					t.Errorf("%s: kernel pkg/wb must not import feature module %q", relSlash, impPath)
				}
				if strings.HasPrefix(relSlash, "modules/") && !isTestFile {
					parts := strings.Split(relSlash, "/")
					if len(parts) >= 3 {
						ownModPkg := "myterm/modules/" + parts[1]
						if strings.HasPrefix(impPath, "myterm/modules/") && impPath != ownModPkg && !strings.HasPrefix(impPath, ownModPkg+"/") {
							t.Errorf("%s: zero-coupling violation: module %q imports sibling module %q", relSlash, ownModPkg, impPath)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}

	if len(seenModules) < 16 {
		t.Fatalf("expected all 16 migrated feature modules under modules/*, found %d: %v", len(seenModules), seenModules)
	}

	// Repository-wide scan ensuring forbidden third-party brand names do not appear anywhere in Go or Markdown files!
	_ = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == ".git" || base == "qa-artifacts" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".go" && ext != ".md" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if m := forbiddenBrandsRe.FindString(string(data)); m != "" {
			rel, _ := filepath.Rel(repoRoot, path)
			t.Errorf("%s: repository brand hygiene violation: contains forbidden third-party brand %q", filepath.ToSlash(rel), m)
		}
		return nil
	})
}


type signalCaptureMod struct {
	id         string
	locale     *ui.Signal[string]
	status     *ui.Signal[string]
	activeTab  *ui.Signal[string]
	leftOpen   *ui.Signal[bool]
	rightOpen  *ui.Signal[bool]
	bottomOpen *ui.Signal[bool]
}

func (m *signalCaptureMod) ID() string { return m.id }

func (m *signalCaptureMod) Register(k *wb.Kernel) error {
	m.locale = k.Locale
	m.status = k.StatusBanner
	m.activeTab = k.ActiveTabID
	m.leftOpen = k.LeftOpen
	m.rightOpen = k.RightOpen
	m.bottomOpen = k.BottomOpen
	k.RegisterPanel(wb.PanelSpec{
		ID:            "cap_left",
		ModuleID:      m.id,
		FallbackTitle: "Left",
		Slot:          wb.SlotLeft,
		DefaultOpen:   true,
	})
	return nil
}

func TestKernelSignalPointerStabilityAndSlotDefaults(t *testing.T) {
	mod := &signalCaptureMod{id: "sigcap"}
	k, err := wb.NewKernel(wb.AppSpec{
		ID:             "test-sigcap",
		Title:          "Signal Stability",
		EphemeralVault: true,
		Modules:        []wb.Module{mod},
	})
	if err != nil {
		t.Fatalf("NewKernel: %v", err)
	}
	defer k.Shutdown()

	if mod.locale != k.Locale || k.Locale != k.App.Locale {
		t.Fatal("Locale signal pointer mismatch after NewKernel")
	}
	if mod.status != k.StatusBanner || k.StatusBanner != k.App.StatusBanner {
		t.Fatal("StatusBanner signal pointer mismatch after NewKernel")
	}
	if mod.activeTab != k.ActiveTabID || k.ActiveTabID != k.App.ActiveTabID {
		t.Fatal("ActiveTabID signal pointer mismatch after NewKernel")
	}
	if mod.leftOpen != k.LeftOpen || k.LeftOpen != k.App.LeftDockOpen {
		t.Fatal("LeftOpen signal pointer mismatch after NewKernel")
	}
	if mod.rightOpen != k.RightOpen || k.RightOpen != k.App.RightDockOpen {
		t.Fatal("RightOpen signal pointer mismatch after NewKernel")
	}
	if mod.bottomOpen != k.BottomOpen || k.BottomOpen != k.App.BottomDockOpen {
		t.Fatal("BottomOpen signal pointer mismatch after NewKernel")
	}
	if !k.App.LeftDockOpen.Peek() {
		t.Fatal("expected finalizeSlotDefaults DefaultOpen=true to propagate to k.App.LeftDockOpen")
	}

	mod.status.Set("live-update")
	if k.App.StatusBanner.Peek() != "live-update" {
		t.Fatalf("expected live propagation via captured signal, got %q", k.App.StatusBanner.Peek())
	}
}

func TestKernelOpenTabDedupAndSingleOnClose(t *testing.T) {
	k, err := wb.NewKernel(wb.AppSpec{
		ID:             "test-tab-lifecycle",
		Title:          "Tab Lifecycle",
		EphemeralVault: true,
	})
	if err != nil {
		t.Fatalf("NewKernel: %v", err)
	}

	var closeCount int
	id1 := k.OpenTab(&wb.TabSpec{
		ID:       "studio-a",
		Kind:     "demo.studio",
		ModuleID: "demo",
		Closable: true,
		OnClose: func() bool {
			closeCount++
			return true
		},
	})
	id2 := k.OpenTab(&wb.TabSpec{
		ID:       "studio-b",
		Kind:     "demo.studio",
		ModuleID: "demo",
		Closable: true,
		OnClose: func() bool {
			closeCount++
			return true
		},
	})
	if id1 != id2 {
		t.Fatalf("expected deduplicated tab ID %q, got %q", id1, id2)
	}
	if got := len(k.Tabs.Peek()); got != 1 {
		t.Fatalf("expected len(k.Tabs)==1 after duplicate OpenTab, got %d", got)
	}

	k.App.CloseTab(id1)
	if got := len(k.Tabs.Peek()); got != 0 {
		t.Fatalf("expected len(k.Tabs)==0 after GUI close, got %d", got)
	}
	k.Shutdown()
	if closeCount != 1 {
		t.Fatalf("expected OnClose to run strictly once, got %d", closeCount)
	}
}
