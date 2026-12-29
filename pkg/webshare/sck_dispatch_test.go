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
