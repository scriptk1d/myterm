// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"os"
	"strings"
	"testing"
)

func TestWinIndicatorLifecycleAndShutdownDispatch(t *testing.T) {
	// Context cancellation (WM_APP_SHUTDOWN) must route through DestroyWindow even while viewers are active.
	if got := resolveWinIndicatorLifecycleAction(winIndWMAppShutdown, 2); got != winIndActionDestroyWindow {
		t.Fatalf("WM_APP_SHUTDOWN with active viewers: got %v, want DestroyWindow", got)
	}
	if got := resolveWinIndicatorLifecycleAction(winIndWMAppShutdown, 0); got != winIndActionDestroyWindow {
		t.Fatalf("WM_APP_SHUTDOWN with 0 viewers: got %v, want DestroyWindow", got)
	}
	// User-initiated WM_CLOSE collapses while viewers are connected, and destroys when idle.
	if got := resolveWinIndicatorLifecycleAction(winIndWMClose, 1); got != winIndActionCollapse {
		t.Fatalf("WM_CLOSE with active viewers: got %v, want Collapse", got)
	}
	if got := resolveWinIndicatorLifecycleAction(winIndWMClose, 0); got != winIndActionDestroyWindow {
		t.Fatalf("WM_CLOSE with 0 viewers: got %v, want DestroyWindow", got)
	}
	// WM_DESTROY sent internally by DestroyWindow posts WM_QUIT.
	if got := resolveWinIndicatorLifecycleAction(winIndWMDestroy, 0); got != winIndActionPostQuit {
		t.Fatalf("WM_DESTROY: got %v, want PostQuit", got)
	}

	// Verify win_indicator_windows.go contract:
	// 1. Context cancel posts winWM_APP_SHUTDOWN (never winWM_DESTROY).
	// 2. CreateSolidBrush is allocated once inside winIndClassOnce.Do into package-level winIndBgBrush.
	raw, err := os.ReadFile("win_indicator_windows.go")
	if err != nil {
		t.Fatalf("read win_indicator_windows.go: %v", err)
	}
	src := string(raw)
	if strings.Contains(src, "procIndPostMessageW.Call(hwnd, winWM_DESTROY") {
		t.Fatalf("win_indicator_windows.go must not post WM_DESTROY cross-thread")
	}
	if !strings.Contains(src, "procIndPostMessageW.Call(hwnd, winWM_APP_SHUTDOWN") {
		t.Fatalf("win_indicator_windows.go must post winWM_APP_SHUTDOWN on ctx.Done()")
	}
	onceIdx := strings.Index(src, "winIndClassOnce.Do(")
	brushIdx := strings.Index(src, "procIndCreateSolidBrush.Call(")
	if onceIdx < 0 || brushIdx < 0 || brushIdx < onceIdx {
		t.Fatalf("CreateSolidBrush must be invoked once inside winIndClassOnce.Do (onceIdx=%d brushIdx=%d)", onceIdx, brushIdx)
	}
	if strings.Count(src, "procIndCreateSolidBrush.Call(") != 1 {
		t.Fatalf("expected exactly 1 CreateSolidBrush call inside winIndClassOnce.Do")
	}
}
