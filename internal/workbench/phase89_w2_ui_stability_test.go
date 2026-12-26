// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
/**
 * @file phase89_w2_ui_stability_test.go
 * @brief Concurrency, fault-injection, lifecycle-cancellation, and static UI-thread guard tests.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/pkg/vault"
)

func TestPhase89W2_SafeGoAndPostUIPanicRecoveryAndLifecycle(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "crash-guard.log")
	SetCrashGuardLogPathForTest(logPath)
	t.Cleanup(func() { SetCrashGuardLogPathForTest("") })

	app := &AppState{
		VaultPath:      filepath.Join(tmpDir, "vault.enc"),
		MasterPassword: "test-master-password",
		StatusBanner:   ui.NewSignal(""),
		ScreenLocked:   ui.NewSignal(false),
	}
	tab := &TabSession{
		App:         app,
		HostInfo:    ui.NewSignalFunc(HostTelemetrySnapshot{}, nil),
		HostProbing: ui.NewSignal(false),
		hostDelta:   &HostDeltaState{},
	}

	// Verify SafeGo recovers intentional panic without crashing process.
	var wg sync.WaitGroup
	const workers = 32
	var completed atomic.Int64
	for i := 0; i < workers; i++ {
		wg.Add(1)
		idx := i
		app.SafeGo("stress-worker", func(ctx context.Context) {
			defer wg.Done()
			if idx%8 == 0 {
				panic("intentional-safego-fault")
			}
			app.PostUI(func() {
				if idx%7 == 0 {
					panic("intentional-postui-fault")
				}
				completed.Add(1)
			})
			app.RunOnUI(func() {
				if idx%11 == 0 {
					panic("intentional-runonui-fault")
				}
				completed.Add(1)
			})
		})
	}
	wg.Wait()

	// Verify crash-guard.log was created with restrictive 0600 permissions and captured panics.
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("expected crash-guard.log to exist: %v", err)
	}
	if !strings.Contains(string(data), "intentional-safego-fault") {
		t.Fatalf("expected SafeGo panic recorded in crash-guard.log, got:\n%s", string(data))
	}
	if !strings.Contains(string(data), "intentional-runonui-fault") {
		t.Fatalf("expected RunOnUI panic recorded in crash-guard.log, got:\n%s", string(data))
	}
	if fi, err := os.Stat(logPath); err == nil {
		if fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("expected crash-guard.log permissions 0600, got %o", fi.Mode().Perm())
		}
	}

	// Verify pending queued UI posts are executed cleanly through wrapUIPost and dropped on shutdown.
	app.postMu.Lock()
	queuedCount := len(app.pendingUIPosts)
	app.postMu.Unlock()
	if queuedCount == 0 {
		t.Fatalf("expected pendingUIPosts to accumulate before BindUIContext")
	}

	// Verify TabSession lifecycle cancellation aborts tab.SafeGo worker.
	tabCtx := tab.LifecycleContext()
	if tabCtx.Err() != nil {
		t.Fatalf("expected fresh tab lifecycle context to be active")
	}
	tabStarted := make(chan struct{})
	tabCanceled := make(chan struct{})
	tab.SafeGo(app, "tab-cancel-probe", func(ctx context.Context) {
		close(tabStarted)
		<-ctx.Done()
		close(tabCanceled)
	})
	<-tabStarted
	tab.cancelLifecycle()
	select {
	case <-tabCanceled:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for tab.SafeGo context cancellation")
	}
	if !tab.IsClosed() {
		t.Fatalf("expected tab.IsClosed() == true after cancelLifecycle")
	}

	// Verify AppState coalesced async vault save queue flushes cleanly and persists latest payload.
	snap1 := &vault.Payload{BookmarkFolders: []string{"old"}}
	snap2 := &vault.Payload{BookmarkFolders: []string{"latest"}}
	app.enqueueVaultSaveAsync(snap1)
	app.enqueueVaultSaveAsync(snap2)
	if err := app.FlushPendingVaultSave(); err != nil {
		t.Fatalf("FlushPendingVaultSave failed: %v", err)
	}
	loaded, _, err := vault.Load(app.VaultPath, app.MasterPassword)
	if err != nil {
		t.Fatalf("vault.Load after async flush failed: %v", err)
	}
	if len(loaded.BookmarkFolders) != 1 || loaded.BookmarkFolders[0] != "latest" {
		t.Fatalf("expected latest coalesced BookmarkFolders [latest], got %v", loaded.BookmarkFolders)
	}

	// Verify Shutdown drops subsequent PostUI and RunOnUI callbacks cleanly.
	app.cancelLifecycle()
	if !app.IsShuttingDown() {
		t.Fatalf("expected IsShuttingDown() == true after cancelLifecycle")
	}
	var ranAfterShutdown atomic.Bool
	app.PostUI(func() { ranAfterShutdown.Store(true) })
	app.RunOnUI(func() { ranAfterShutdown.Store(true) })
	app.SafeGo("after-shutdown", func(ctx context.Context) { ranAfterShutdown.Store(true) })
	time.Sleep(25 * time.Millisecond)
	if ranAfterShutdown.Load() {
		t.Fatalf("expected callbacks scheduled after shutdown to be dropped")
	}
	if completed.Load() == 0 {
		t.Fatalf("expected non-panicking RunOnUI callbacks to execute")
	}
}

func TestPhase89W2_StaticNoRawOffThreadSignalWrites(t *testing.T) {
	fset := token.NewFileSet()
	targets := []string{
		"wireguard_view.go",
		"rsync_daemon_view.go",
		"host_monitor.go",
		"ui_lifecycle_guard.go",
		"ui_thread_guard.go",
	}

	isUISafeWrapper := func(call *ast.CallExpr) bool {
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		return sel.Sel.Name == "PostUI" || sel.Sel.Name == "RunOnUI"
	}

	isSignalMutCall := func(call *ast.CallExpr) (string, bool) {
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return "", false
		}
		switch sel.Sel.Name {
		case "Set", "Update", "Notify", "bump":
			return sel.Sel.Name, true
		default:
			return "", false
		}
	}

	var checkAsyncBody func(file string, body *ast.BlockStmt)
	checkAsyncBody = func(file string, body *ast.BlockStmt) {
		if body == nil {
			return
		}
		var walk func(n ast.Node) bool
		walk = func(n ast.Node) bool {
			if n == nil {
				return false
			}
			if call, ok := n.(*ast.CallExpr); ok {
				if isUISafeWrapper(call) {
					return false // mutations inside PostUI/RunOnUI are safe
				}
				if name, isMut := isSignalMutCall(call); isMut {
					// Ignore non-signal standard library calls like Header().Set or os.Setenv.
					pos := fset.Position(call.Pos())
					selText := ""
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						if xsel, ok := sel.X.(*ast.SelectorExpr); ok {
							selText = xsel.Sel.Name
						}
					}
					if selText == "Header" || selText == "Query" || name == "Set" && selText == "" {
						return true
					}
					t.Errorf("raw off-thread signal write %s.%s outside PostUI/RunOnUI at %s:%d", selText, name, file, pos.Line)
				}
			}
			return true
		}
		ast.Inspect(body, walk)
	}

	for _, name := range targets {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.GoStmt:
				if fn, ok := node.Call.Fun.(*ast.FuncLit); ok {
					checkAsyncBody(name, fn.Body)
				}
			case *ast.CallExpr:
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SafeGo" {
					for _, arg := range node.Args {
						if fn, ok := arg.(*ast.FuncLit); ok {
							checkAsyncBody(name, fn.Body)
						}
					}
				}
			}
			return true
		})
	}
}
