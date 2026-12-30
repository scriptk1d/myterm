// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package webshare

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSCKCallbackSlotTimeoutBlocksAliasingAndReleasesStaleOnce(t *testing.T) {
	var releasedMu sync.Mutex
	var released []uintptr
	slot := newSCKCallbackSlot(func(ptr uintptr) {
		releasedMu.Lock()
		released = append(released, ptr)
		releasedMu.Unlock()
	})

	// Call #1 starts and times out before its Objective-C callback arrives.
	call1, ok := slot.TryBegin()
	if !ok || call1 == nil {
		t.Fatal("expected Call #1 TryBegin to succeed")
	}
	res1, ok1 := slot.Wait(call1, 15*time.Millisecond)
	if ok1 || res1 != 0 {
		t.Fatalf("expected Call #1 timeout, got ok=%v res=%d", ok1, res1)
	}
	if !slot.Inflight() {
		t.Fatal("expected slot to stay inflight after Call #1 timeout")
	}

	// Call #2 must be rejected immediately so caller falls back to CoreGraphics.
	call2, ok2 := slot.TryBegin()
	if ok2 || call2 != nil {
		t.Fatalf("expected Call #2 TryBegin to be rejected while Call #1 is inflight, got ok=%v", ok2)
	}

	// Delayed Call #1 callback fires: must release stale resource strictly once and clear inflight.
	const staleHandle uintptr = 0x1111
	slot.Complete(staleHandle)
	if slot.Inflight() {
		t.Fatal("expected slot inflight to clear after delayed Call #1 callback")
	}
	releasedMu.Lock()
	if len(released) != 1 || released[0] != staleHandle {
		releasedMu.Unlock()
		t.Fatalf("expected stale handle 0x%x released strictly once, got %v", staleHandle, released)
	}
	releasedMu.Unlock()

	// Call #3 starts and receives ONLY Call #3's result.
	call3, ok3 := slot.TryBegin()
	if !ok3 || call3 == nil {
		t.Fatal("expected Call #3 TryBegin to succeed after Call #1 cleared")
	}
	const freshHandle uintptr = 0x3333
	go func() {
		time.Sleep(5 * time.Millisecond)
		slot.Complete(freshHandle)
	}()
	res3, ok3Wait := slot.Wait(call3, 200*time.Millisecond)
	if !ok3Wait || res3 != freshHandle {
		t.Fatalf("expected Call #3 result 0x%x, got ok=%v res=0x%x", freshHandle, ok3Wait, res3)
	}
	if slot.Inflight() {
		t.Fatal("expected slot inflight to clear after Call #3 completed")
	}

	releasedMu.Lock()
	defer releasedMu.Unlock()
	if len(released) != 1 {
		t.Fatalf("expected total stale releases == 1, got %d (%v)", len(released), released)
	}
}

func TestSCKCallbackSlotConcurrentRaceSafety(t *testing.T) {
	var staleReleased atomic.Int64
	slot := newSCKCallbackSlot(func(_ uintptr) {
		staleReleased.Add(1)
	})

	call, ok := slot.TryBegin()
	if !ok {
		t.Fatal("expected TryBegin to succeed")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	var waitOK atomic.Bool
	go func() {
		defer wg.Done()
		_, ok := slot.Wait(call, 1*time.Millisecond)
		waitOK.Store(ok)
	}()
	go func() {
		defer wg.Done()
		time.Sleep(1 * time.Millisecond)
		slot.Complete(0x4242)
	}()
	wg.Wait()

	if !waitOK.Load() && staleReleased.Load() != 1 {
		t.Fatalf("expected stale release on timeout race, got staleReleased=%d", staleReleased.Load())
	}
	if waitOK.Load() && staleReleased.Load() != 0 {
		t.Fatalf("expected zero stale releases when Wait succeeded, got staleReleased=%d", staleReleased.Load())
	}
	if slot.Inflight() {
		t.Fatal("expected slot to be idle after both Wait and Complete finished")
	}
}

// TestSCKExecutePhasedCaptureNeverHoldsAutoreleasePoolAcrossChannelWaits verifies the exact fix
// for the macOS `libobjc.A.dylib` `AutoreleasePoolPage::pop` (`page->thread != pthread_self()`)
// fatal process abort when Go parks a goroutine on `sckShareSlot.Wait` / `sckCapSlot.Wait` and
// resumes it on a different OS pthread.
func TestSCKExecutePhasedCaptureNeverHoldsAutoreleasePoolAcrossChannelWaits(t *testing.T) {
	var mu sync.Mutex
	var currentThreadID uint64 = 100
	var lockedThreadID uint64
	var lockDepth int
	var openPools = map[uintptr]uint64{} // poolToken -> threadID that pushed it
	var nextToken uintptr = 0x7000

	hooks := sckObjCPoolHooks{
		LockThread: func() {
			mu.Lock()
			defer mu.Unlock()
			lockDepth++
			if lockDepth == 1 {
				currentThreadID++
				lockedThreadID = currentThreadID
			}
		},
		UnlockThread: func() {
			mu.Lock()
			defer mu.Unlock()
			if lockDepth <= 0 {
				t.Errorf("UnlockThread called without matching LockThread")
				return
			}
			for tok, tid := range openPools {
				if tid == lockedThreadID {
					t.Errorf("UnlockThread while autorelease pool 0x%x still open on thread %d", tok, tid)
				}
			}
			lockDepth--
			if lockDepth == 0 {
				// Simulate Go scheduler migrating the unpinned goroutine to a different OS pthread!
				lockedThreadID = 0
				currentThreadID += 17
			}
		},
		PushPool: func() uintptr {
			mu.Lock()
			defer mu.Unlock()
			if lockDepth <= 0 || lockedThreadID == 0 {
				t.Errorf("objc_autoreleasePoolPush called without runtime.LockOSThread()")
			}
			nextToken++
			tok := nextToken
			openPools[tok] = lockedThreadID
			return tok
		},
		PopPool: func(tok uintptr) {
			mu.Lock()
			defer mu.Unlock()
			if lockDepth <= 0 || lockedThreadID == 0 {
				t.Errorf("objc_autoreleasePoolPop(0x%x) called after UnlockOSThread", tok)
			}
			ownerTID, exists := openPools[tok]
			if !exists {
				t.Errorf("double or unknown objc_autoreleasePoolPop(0x%x)", tok)
				return
			}
			if ownerTID != lockedThreadID {
				t.Errorf("FATAL libobjc AutoreleasePoolPage crash simulation: pool 0x%x pushed on pthread %d but popped on pthread %d", tok, ownerTID, lockedThreadID)
			}
			delete(openPools, tok)
		},
	}

	assertZeroOpenPoolsInFlight := func(stage string) {
		mu.Lock()
		defer mu.Unlock()
		if len(openPools) != 0 {
			t.Errorf("%s: expected 0 open autorelease pools during async wait, found %v", stage, openPools)
		}
		if lockDepth != 0 {
			t.Errorf("%s: expected 0 OS thread locks held during async channel wait, got %d", stage, lockDepth)
		}
	}

	shareSlot := newSCKCallbackSlot(nil)
	capSlot := newSCKCallbackSlot(nil)
	cached := false
	builtContent := uintptr(0)

	shareDispatched := make(chan struct{})
	capDispatched := make(chan struct{})

	go func() {
		<-shareDispatched
		time.Sleep(5 * time.Millisecond)
		assertZeroOpenPoolsInFlight("during SCShareableContent GCD callback")
		shareSlot.Complete(0xABCD)

		<-capDispatched
		time.Sleep(5 * time.Millisecond)
		assertZeroOpenPoolsInFlight("during SCScreenshotManager GCD callback")
		capSlot.Complete(0xCAFE)
	}()

	img, ok := sckExecutePhasedCapture(sckPhasedCaptureOps{
		Hooks:        hooks,
		ShareSlot:    shareSlot,
		CapSlot:      capSlot,
		ShareTimeout: 250 * time.Millisecond,
		CapTimeout:   250 * time.Millisecond,
		FilterCached: func() bool { return cached },
		ReleaseFilter: func() {
			cached = false
		},
		DispatchShareable: func() bool {
			close(shareDispatched)
			return true
		},
		BuildFilter: func(shareableContent uintptr) bool {
			builtContent = shareableContent
			cached = true
			return true
		},
		DispatchCapture: func() bool {
			close(capDispatched)
			return true
		},
	})

	if !ok || img != 0xCAFE {
		t.Fatalf("expected sckExecutePhasedCapture to succeed with 0xCAFE, got ok=%v img=0x%x", ok, img)
	}
	if builtContent != 0xABCD || !cached {
		t.Fatalf("expected BuildFilter to receive 0xABCD and cache filter, got content=0x%x cached=%v", builtContent, cached)
	}
	assertZeroOpenPoolsInFlight("after sckExecutePhasedCapture return")
}

func TestSCKExecutePhasedCaptureRecoversPanicAndBalancesPoolAndLock(t *testing.T) {
	var locks, unlocks, pushes, pops int
	hooks := sckObjCPoolHooks{
		LockThread:   func() { locks++ },
		UnlockThread: func() { unlocks++ },
		PushPool:     func() uintptr { pushes++; return 0x99 },
		PopPool:      func(tok uintptr) { if tok == 0x99 { pops++ } },
	}
	shareSlot := newSCKCallbackSlot(nil)
	capSlot := newSCKCallbackSlot(nil)

	img, ok := sckExecutePhasedCapture(sckPhasedCaptureOps{
		Hooks:     hooks,
		ShareSlot: shareSlot,
		CapSlot:   capSlot,
		FilterCached: func() bool {
			return true
		},
		DispatchCapture: func() bool {
			panic("simulated purego/objc pointPixelScale exception")
		},
	})
	if ok || img != 0 {
		t.Fatalf("expected clean fallback (0, false) on panic, got (0x%x, %v)", img, ok)
	}
	if locks != 1 || unlocks != 1 || pushes != 1 || pops != 1 {
		t.Fatalf("expected balanced lock/unlock/push/pop (1/1/1/1), got %d/%d/%d/%d", locks, unlocks, pushes, pops)
	}
}
