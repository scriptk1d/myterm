// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"
)

func TestHandleViewerElevationReqMacPermissionAuth(t *testing.T) {
	var calls atomic.Int64
	doneCh := make(chan string, 4)

	s := NewHostServer()
	s.cfg.CustomMacPermissionAction = func(action string) error {
		calls.Add(1)
		doneCh <- action
		return nil
	}

	viewOnly := &hostViewer{}
	viewOnly.viewOnly.Store(true)

	reqPrompt, _ := json.Marshal(ElevationReqPayload{Action: "mac_request_permissions"})
	reqReset, _ := json.Marshal(ElevationReqPayload{Action: "mac_reset_tcc"})

	// 1. View-only viewer (PermView only) must be rejected for both actions.
	s.handleViewerElevationReq(viewOnly, reqPrompt)
	s.handleViewerElevationReq(viewOnly, reqReset)
	time.Sleep(30 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("expected 0 calls for view-only viewer, got %d", calls.Load())
	}

	// 2. Input-only viewer may request permissions, but NOT reset TCC without AllowRemoteAdminActions or shell.
	inputViewer := &hostViewer{}
	inputViewer.hasExplicitGrant.Store(true)
	inputViewer.explicitPermMask.Store(uint32(ServerInfoFlagInput))

	s.handleViewerElevationReq(inputViewer, reqReset)
	time.Sleep(30 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("expected 0 calls for input-only viewer on mac_reset_tcc, got %d", calls.Load())
	}

	s.handleViewerElevationReq(inputViewer, reqPrompt)
	select {
	case act := <-doneCh:
		if act != "mac_request_permissions" {
			t.Fatalf("unexpected action: %q", act)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for mac_request_permissions")
	}

	// 3. Viewer with PermShell may invoke mac_reset_tcc.
	s.lastMacPermReqUnix.Store(0)
	s.allowShell.Store(true)
	shellViewer := &hostViewer{}
	shellViewer.hasExplicitGrant.Store(true)
	shellViewer.explicitPermMask.Store(uint32(ServerInfoFlagShell))

	s.handleViewerElevationReq(shellViewer, reqReset)
	select {
	case act := <-doneCh:
		if act != "mac_reset_tcc" {
			t.Fatalf("unexpected action: %q", act)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for mac_reset_tcc with shell permission")
	}

	// 4. AllowRemoteAdminActions permits mac_reset_tcc even when AllowShell is false.
	s.lastMacPermReqUnix.Store(0)
	s.allowShell.Store(false)
	s.cfg.AllowRemoteAdminActions = true
	s.handleViewerElevationReq(inputViewer, reqReset)
	select {
	case act := <-doneCh:
		if act != "mac_reset_tcc" {
			t.Fatalf("unexpected action: %q", act)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for mac_reset_tcc with AllowRemoteAdminActions=true")
	}
}
