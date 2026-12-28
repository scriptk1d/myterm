/**
 * @file ui_thread_guard.go
 * @brief Main-UI-Thread identity tracking and off-UI reactive signal isolation helpers.
 * @ingroup workbench
 */
package workbench

import (
	"runtime"
)

// currentGoroutineID parses the active numeric goroutine ID from the 32-byte runtime.Stack header
// ("goroutine <id> ...") in ~250ns with zero heap allocations.
func currentGoroutineID() uint64 {
	var buf [32]byte
	n := runtime.Stack(buf[:], false)
	const prefix = "goroutine "
	if n <= len(prefix) {
		return 0
	}
	var id uint64
	found := false
	for i := len(prefix); i < n; i++ {
		ch := buf[i]
		if ch >= '0' && ch <= '9' {
			id = id*10 + uint64(ch-'0')
			found = true
		} else {
			break
		}
	}
	if !found {
		return 0
	}
	return id
}

// IsUIThread reports whether the caller is currently executing on the bound Main UI Thread.
func (a *AppState) IsUIThread() bool {
	if a == nil {
		return false
	}
	gid := a.uiGoroutineID.Load()
	return gid != 0 && gid == currentGoroutineID()
}

// RunOnUI executes fn directly when already on the Main UI Thread (or in headless unit tests with no bound ui.Context),
// and otherwise posts fn onto the Main UI Thread via ui.Context.Post so mygo's single-threaded reactive graph is never mutated concurrently.
func (a *AppState) RunOnUI(fn func()) {
	if fn == nil {
		return
	}
	if a == nil {
		defer RecoverUIPanic(nil, "RunOnUI")
		fn()
		return
	}
	if a.IsShuttingDown() {
		return
	}
	a.postMu.RLock()
	c := a.uiCtx
	a.postMu.RUnlock()
	if c == nil || a.IsUIThread() {
		defer RecoverUIPanic(a, "RunOnUI")
		fn()
		return
	}
	c.Post(a.wrapUIPost("RunOnUI", fn))
}

