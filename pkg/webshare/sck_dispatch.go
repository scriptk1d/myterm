// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file sck_dispatch.go
 * @brief Platform-independent async callback dispatch barrier and thread-pinned Objective-C
 *        autorelease-pool phase coordinator for macOS `ScreenCaptureKit` completion handlers.
 * @ingroup webshare
 */
package webshare

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type sckAsyncCall struct {
	done    chan struct{}
	claimed atomic.Bool
	result  uintptr
}

type sckCallbackSlot struct {
	mu           sync.Mutex
	active       *sckAsyncCall
	inflight     bool
	releaseStale func(uintptr)
}

func newSCKCallbackSlot(releaseStale func(uintptr)) *sckCallbackSlot {
	return &sckCallbackSlot{releaseStale: releaseStale}
}

// TryBegin registers a new async ScreenCaptureKit call only when no previous call is still in flight.
// Returning (nil, false) signals the caller to fall back cleanly to CoreGraphics instead of aliasing
// an outstanding Objective-C completion callback.
func (s *sckCallbackSlot) TryBegin() (*sckAsyncCall, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight || s.active != nil {
		return nil, false
	}
	call := &sckAsyncCall{done: make(chan struct{})}
	s.active = call
	s.inflight = true
	return call, true
}

// Wait blocks until the active call completes or timeout elapses.
// On timeout, inflight remains true until the delayed completion callback arrives and clears the slot.
func (s *sckCallbackSlot) Wait(call *sckAsyncCall, timeout time.Duration) (uintptr, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-call.done:
		return call.result, true
	case <-timer.C:
		s.mu.Lock()
		wonTimeout := call.claimed.CompareAndSwap(false, true)
		s.mu.Unlock()
		if wonTimeout {
			return 0, false
		}
		<-call.done
		return call.result, true
	}
}

// Complete delivers a completion callback result for the current in-flight call.
// If the call already timed out or no call is active, releaseStale is invoked strictly once for non-zero results.
func (s *sckCallbackSlot) Complete(result uintptr) {
	s.mu.Lock()
	call := s.active
	release := s.releaseStale
	s.active = nil
	s.inflight = false
	if call == nil {
		s.mu.Unlock()
		if result != 0 && release != nil {
			release(result)
		}
		return
	}
	if !call.claimed.CompareAndSwap(false, true) {
		s.mu.Unlock()
		if result != 0 && release != nil {
			release(result)
		}
		return
	}
	call.result = result
	close(call.done)
	s.mu.Unlock()
}

// Inflight reports whether a ScreenCaptureKit callback is currently outstanding.
func (s *sckCallbackSlot) Inflight() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inflight
}

// sckObjCPoolHooks binds OS thread-pinning and `objc_autoreleasePoolPush`/`Pop` primitives.
//
// CRITICAL INVARIANT (macOS `libobjc.A.dylib` `AutoreleasePoolPage`):
// Every `AutoreleasePoolPage` records `pthread_t const thread = pthread_self()` at push time
// and unconditionally aborts the process via `_objc_fatal` (`SIGABRT` / `EXC_BREAKPOINT`) if
// `objc_autoreleasePoolPop` (or `[NSAutoreleasePool drain]`) executes on a different pthread.
// Therefore:
//  1. `LockThread` (`runtime.LockOSThread`) MUST execute strictly before `PushPool`.
//  2. `PopPool` MUST execute strictly before `UnlockThread` (`runtime.UnlockOSThread`).
//  3. Blocking Go channel waits (`sckCallbackSlot.Wait`) MUST NEVER execute inside an open pool scope.
type sckObjCPoolHooks struct {
	LockThread   func()
	UnlockThread func()
	PushPool     func() uintptr
	PopPool      func(uintptr)
}

func defaultSCKObjCPoolHooks(pushFn func() uintptr, popFn func(uintptr)) sckObjCPoolHooks {
	return sckObjCPoolHooks{
		LockThread:   runtime.LockOSThread,
		UnlockThread: runtime.UnlockOSThread,
		PushPool:     pushFn,
		PopPool:      popFn,
	}
}

// runThreadPinnedObjCScope pins the calling goroutine to its current OS pthread, pushes a local
// Objective-C autorelease pool for synchronous message sends, and guarantees LIFO pop + thread unlock
// before returning (including on panic).
func runThreadPinnedObjCScope(hooks sckObjCPoolHooks, fn func()) (panicked bool) {
	if hooks.LockThread != nil {
		hooks.LockThread()
	}
	var pool uintptr
	if hooks.PushPool != nil && hooks.PopPool != nil {
		pool = hooks.PushPool()
	}
	defer func() {
		if recover() != nil {
			panicked = true
		}
		if pool != 0 && hooks.PopPool != nil {
			func() {
				defer func() { _ = recover() }()
				hooks.PopPool(pool)
			}()
		}
		if hooks.UnlockThread != nil {
			hooks.UnlockThread()
		}
	}()
	if fn != nil {
		fn()
	}
	return false
}

// sckPhasedCaptureOps defines the isolated non-blocking Objective-C phases of a `ScreenCaptureKit` frame grab.
type sckPhasedCaptureOps struct {
	Hooks        sckObjCPoolHooks
	ShareSlot    *sckCallbackSlot
	CapSlot      *sckCallbackSlot
	ShareTimeout time.Duration
	CapTimeout   time.Duration

	// FilterCached reports whether the cached SCContentFilter + SCStreamConfiguration already match.
	FilterCached func() bool
	// ReleaseFilter releases any cached SCContentFilter + SCStreamConfiguration inside a pinned pool scope.
	ReleaseFilter func()
	// DispatchShareable triggers async SCShareableContent query inside a pinned pool scope.
	DispatchShareable func() bool
	// BuildFilter consumes the retained SCShareableContent (+1) inside a pinned pool scope, releases it,
	// and populates the cached SCContentFilter + SCStreamConfiguration.
	BuildFilter func(shareableContent uintptr) bool
	// DispatchCapture triggers async SCScreenshotManager capture inside a pinned pool scope.
	DispatchCapture func() bool
}

// sckExecutePhasedCapture runs ScreenCaptureKit filter setup and frame capture while guaranteeing
// that zero Objective-C autorelease pool is ever held open across any Go channel wait.
func sckExecutePhasedCapture(ops sckPhasedCaptureOps) (cgImg uintptr, ok bool) {
	if ops.ShareSlot == nil || ops.CapSlot == nil {
		return 0, false
	}
	shareTimeout := ops.ShareTimeout
	if shareTimeout <= 0 {
		shareTimeout = 350 * time.Millisecond
	}
	capTimeout := ops.CapTimeout
	if capTimeout <= 0 {
		capTimeout = 280 * time.Millisecond
	}

	alreadyCached := false
	if ops.FilterCached != nil {
		alreadyCached = ops.FilterCached()
	}

	if !alreadyCached {
		var shareCall *sckAsyncCall
		var dispatched bool
		panicked := runThreadPinnedObjCScope(ops.Hooks, func() {
			if ops.ReleaseFilter != nil {
				ops.ReleaseFilter()
			}
			c, slotOK := ops.ShareSlot.TryBegin()
			if !slotOK {
				return
			}
			if ops.DispatchShareable != nil && ops.DispatchShareable() {
				shareCall = c
				dispatched = true
			} else {
				ops.ShareSlot.Complete(0)
			}
		})
		if panicked || !dispatched || shareCall == nil {
			return 0, false
		}

		// Wait on pure Go channel with ZERO open autorelease pool on any OS pthread.
		shareRes, shareOK := ops.ShareSlot.Wait(shareCall, shareTimeout)
		if !shareOK || shareRes == 0 {
			return 0, false
		}

		built := false
		panicked = runThreadPinnedObjCScope(ops.Hooks, func() {
			if ops.BuildFilter != nil {
				built = ops.BuildFilter(shareRes)
			}
		})
		if panicked || !built {
			return 0, false
		}
	}

	var capCall *sckAsyncCall
	var capDispatched bool
	panicked := runThreadPinnedObjCScope(ops.Hooks, func() {
		c, slotOK := ops.CapSlot.TryBegin()
		if !slotOK {
			return
		}
		if ops.DispatchCapture != nil && ops.DispatchCapture() {
			capCall = c
			capDispatched = true
		} else {
			ops.CapSlot.Complete(0)
		}
	})
	if panicked || !capDispatched || capCall == nil {
		return 0, false
	}

	// Wait on pure Go channel with ZERO open autorelease pool on any OS pthread.
	imgRes, capOK := ops.CapSlot.Wait(capCall, capTimeout)
	if !capOK || imgRes == 0 {
		_ = runThreadPinnedObjCScope(ops.Hooks, func() {
			if ops.ReleaseFilter != nil {
				ops.ReleaseFilter()
			}
		})
		return 0, false
	}
	return imgRes, true
}
