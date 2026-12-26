// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
/**
 * @file ui_lifecycle_guard.go
 * @brief Panic-recovery boundaries, lifecycle contexts, SafeGo workers, and coalesced async Vault persistence.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/vault"
)

const (
	crashGuardLogFileName = "crash-guard.log"
	crashGuardMaxLogBytes = 2 << 20 // 2 MiB cap before truncating oldest log
	crashGuardMaxStackLen = 16 << 10
)

var (
	crashGuardMu       sync.Mutex
	crashGuardOverride atomic.Value // optional string path used by tests
)

// SetCrashGuardLogPathForTest overrides the crash-guard log destination in tests.
// Passing an empty string restores the default config directory path.
func SetCrashGuardLogPathForTest(path string) {
	crashGuardOverride.Store(strings.TrimSpace(path))
}

func crashGuardLogPath() string {
	if v, ok := crashGuardOverride.Load().(string); ok && v != "" {
		return v
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "myterm", crashGuardLogFileName)
	}
	return filepath.Join(os.TempDir(), "myterm-"+crashGuardLogFileName)
}

func recordCrashGuardPanic(scope string, rec any, stack []byte) string {
	logPath := crashGuardLogPath()
	if len(stack) > crashGuardMaxStackLen {
		stack = stack[:crashGuardMaxStackLen]
	}
	entry := fmt.Sprintf(
		"[%s] scope=%s panic=%v\n%s\n---\n",
		time.Now().Format(time.RFC3339Nano),
		strings.TrimSpace(scope),
		rec,
		string(stack),
	)

	crashGuardMu.Lock()
	defer crashGuardMu.Unlock()

	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return logPath
	}
	if fi, err := os.Stat(logPath); err == nil && fi.Size() > crashGuardMaxLogBytes {
		_ = os.WriteFile(logPath, []byte(entry), 0o600)
		return logPath
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return logPath
	}
	_, _ = f.WriteString(entry)
	_ = f.Close()
	return logPath
}

// RecoverUIPanic recovers a panic from a UI callback or background worker, writes
// diagnostics to crash-guard.log, and posts a non-fatal notice to StatusBanner.
func RecoverUIPanic(a *AppState, scope string) {
	rec := recover()
	if rec == nil {
		return
	}
	stack := debug.Stack()
	logPath := recordCrashGuardPanic(scope, rec, stack)
	if a == nil || a.IsShuttingDown() || a.StatusBanner == nil {
		return
	}
	msg := fmt.Sprintf("Recovered error in %s: %v (details: %s)", scope, rec, filepath.Base(logPath))
	if a.IsUIThread() {
		a.StatusBanner.Set(msg)
		return
	}
	a.postMu.RLock()
	c := a.uiCtx
	a.postMu.RUnlock()
	if c == nil {
		return
	}
	c.Post(func() {
		defer func() { _ = recover() }()
		if a.IsShuttingDown() || a.StatusBanner == nil {
			return
		}
		a.StatusBanner.Set(msg)
	})
}

// RecoverFatalMainPanic is a last-resort top-level panic recorder for main.go.
func RecoverFatalMainPanic() {
	rec := recover()
	if rec == nil {
		return
	}
	recordCrashGuardPanic("main", rec, debug.Stack())
}

func (a *AppState) initLifecycle() {
	if a == nil {
		return
	}
	a.lifecycleMu.Lock()
	if a.lifecycleCtx == nil {
		a.lifecycleCtx, a.lifecycleCancel = context.WithCancel(context.Background())
		if a.shuttingDown.Load() {
			a.lifecycleCancel()
		}
	}
	a.lifecycleMu.Unlock()
}

// LifecycleContext returns the root cancellation context tied to AppState lifetime.
func (a *AppState) LifecycleContext() context.Context {
	if a == nil {
		return context.Background()
	}
	a.initLifecycle()
	a.lifecycleMu.Lock()
	ctx := a.lifecycleCtx
	a.lifecycleMu.Unlock()
	return ctx
}

// IsShuttingDown reports whether AppState.ShutdownAll has been initiated.
func (a *AppState) IsShuttingDown() bool {
	if a == nil {
		return true
	}
	return a.shuttingDown.Load()
}

func (a *AppState) cancelLifecycle() {
	if a == nil {
		return
	}
	a.shuttingDown.Store(true)
	a.lifecycleMu.Lock()
	cancel := a.lifecycleCancel
	if a.lifecycleCtx == nil {
		ctx, c := context.WithCancel(context.Background())
		c()
		a.lifecycleCtx = ctx
		a.lifecycleCancel = c
		cancel = nil
	}
	a.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.postMu.Lock()
	a.pendingUIPosts = nil
	a.postMu.Unlock()
}

func (a *AppState) wrapUIPost(scope string, fn func()) func() {
	return func() {
		if a == nil || a.IsShuttingDown() {
			return
		}
		defer RecoverUIPanic(a, scope)
		fn()
	}
}

// SafeGo launches a background goroutine bound to AppState's lifecycle context
// and protected by RecoverUIPanic so worker panics never terminate the process.
func (a *AppState) SafeGo(label string, fn func(ctx context.Context)) {
	if fn == nil {
		return
	}
	if a == nil {
		go func() {
			defer RecoverUIPanic(nil, label)
			fn(context.Background())
		}()
		return
	}
	if a.IsShuttingDown() {
		return
	}
	ctx := a.LifecycleContext()
	go func() {
		defer RecoverUIPanic(a, label)
		fn(ctx)
	}()
}

func (t *TabSession) initLifecycle() {
	if t == nil {
		return
	}
	t.lifecycleMu.Lock()
	if t.lifecycleCtx == nil {
		base := context.Background()
		if t.App != nil {
			base = t.App.LifecycleContext()
		}
		t.lifecycleCtx, t.lifecycleCancel = context.WithCancel(base)
		if t.tabClosed.Load() {
			t.lifecycleCancel()
		}
	}
	t.lifecycleMu.Unlock()
}

// LifecycleContext returns a context canceled when the tab shuts down or the app exits.
func (t *TabSession) LifecycleContext() context.Context {
	if t == nil {
		return context.Background()
	}
	t.initLifecycle()
	t.lifecycleMu.Lock()
	ctx := t.lifecycleCtx
	t.lifecycleMu.Unlock()
	return ctx
}

// IsClosed reports whether this tab has begun shutting down.
func (t *TabSession) IsClosed() bool {
	if t == nil {
		return true
	}
	return t.tabClosed.Load() || t.userClosing.Load()
}

func (t *TabSession) cancelLifecycle() {
	if t == nil {
		return
	}
	t.tabClosed.Store(true)
	t.lifecycleMu.Lock()
	cancel := t.lifecycleCancel
	if t.lifecycleCtx == nil {
		ctx, c := context.WithCancel(context.Background())
		c()
		t.lifecycleCtx = ctx
		t.lifecycleCancel = c
		cancel = nil
	}
	t.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// SafeGo launches a background goroutine bound to the tab's lifecycle context
// and protected by RecoverUIPanic.
func (t *TabSession) SafeGo(a *AppState, label string, fn func(ctx context.Context)) {
	if fn == nil {
		return
	}
	if t == nil {
		a.SafeGo(label, fn)
		return
	}
	if a == nil {
		a = t.App
	}
	if t.IsClosed() || (a != nil && a.IsShuttingDown()) {
		return
	}
	ctx := t.LifecycleContext()
	go func() {
		defer RecoverUIPanic(a, label)
		fn(ctx)
	}()
}

// saveVaultSnapshotToDisk writes a vault payload snapshot to disk and updates UI metadata safely.
func (a *AppState) saveVaultSnapshotToDisk(snap *vault.Payload) error {
	if a == nil || snap == nil {
		return nil
	}
	err := vault.Save(a.VaultPath, a.MasterPassword, *snap)
	if err != nil {
		a.RunOnUI(func() {
			if a.StatusBanner != nil {
				a.StatusBanner.Set("Vault save error: " + err.Error())
			}
		})
		return err
	}
	a.RunOnUI(func() {
		a.RefreshVaultMetadata()
	})
	return nil
}

// enqueueVaultSaveAsync coalesces vault snapshots onto a single background writer
// so PBKDF2-SHA256 encryption and disk I/O never stall the Main UI Thread.
func (a *AppState) enqueueVaultSaveAsync(snap *vault.Payload) {
	if a == nil || snap == nil {
		return
	}
	a.vaultSaveMu.Lock()
	a.vaultSavePending = snap
	if a.vaultSaveActive {
		a.vaultSaveMu.Unlock()
		return
	}
	a.vaultSaveActive = true
	done := make(chan struct{})
	a.vaultSaveDone = done
	a.vaultSaveMu.Unlock()

	go func() {
		defer RecoverUIPanic(a, "vault-save-worker")
		defer func() {
			a.vaultSaveMu.Lock()
			a.vaultSaveActive = false
			close(done)
			a.vaultSaveDone = nil
			a.vaultSaveMu.Unlock()
		}()
		for {
			a.vaultSaveMu.Lock()
			next := a.vaultSavePending
			a.vaultSavePending = nil
			a.vaultSaveMu.Unlock()
			if next == nil {
				return
			}
			_ = a.saveVaultSnapshotToDisk(next)
		}
	}()
}

// FlushPendingVaultSave waits for any in-flight async vault write and persists
// any queued snapshot synchronously. Safe to call during ShutdownAll.
func (a *AppState) FlushPendingVaultSave() error {
	if a == nil {
		return nil
	}
	for {
		a.vaultSaveMu.Lock()
		done := a.vaultSaveDone
		pending := a.vaultSavePending
		if done != nil {
			a.vaultSaveMu.Unlock()
			<-done
			continue
		}
		if pending == nil {
			a.vaultSaveMu.Unlock()
			return nil
		}
		a.vaultSavePending = nil
		a.vaultSaveMu.Unlock()
		return a.saveVaultSnapshotToDisk(pending)
	}
}
