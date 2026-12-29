// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file sck_dispatch.go
 * @brief Platform-independent async callback dispatch barrier for `ScreenCaptureKit` completion handlers.
 * @ingroup webshare
 */
package webshare

import (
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
