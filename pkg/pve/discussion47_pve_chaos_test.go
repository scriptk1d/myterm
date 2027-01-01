// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pve

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestDiscussion47_Finding19_NoMutatingDoubleExecOnFalsePositive401 verifies non-elevation
// errors containing "401"/"403" do not trigger sudo -n retries, and real elevation errors
// on mutating POST/PUT/DELETE verbs never auto-execute twice without user confirmation.
func TestDiscussion47_Finding19_NoMutatingDoubleExecOnFalsePositive401(t *testing.T) {
	var calls atomic.Int32
	tr, err := NewPVEShellTransport(ConnectionConfig{
		AuthMode: AuthSSHPvesh,
		SSHExec: func(_ context.Context, cmd string) (string, error) {
			calls.Add(1)
			return "", errors.New("VM 10401 cannot stop: lock timeout after 4032ms")
		},
	})
	if err != nil {
		t.Fatalf("NewPVEShellTransport: %v", err)
	}

	err = tr.Do(context.Background(), http.MethodPost, "/nodes/pve1/qemu/10401/status/stop", nil, nil)
	if err == nil || errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected plain APIError (not ErrElevationRequired), got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 pvesh invocation on false-positive 401/403 digits, got %d", calls.Load())
	}

	// Now simulate real "permission denied" on mutating POST: must return ErrElevationRequired WITHOUT running sudo -n automatically!
	calls.Store(0)
	trMut, _ := NewPVEShellTransport(ConnectionConfig{
		AuthMode: AuthSSHPvesh,
		SSHExec: func(_ context.Context, _ string) (string, error) {
			calls.Add(1)
			return "ipcc_send_rec[1] failed: Permission denied", errors.New("exit status 13")
		},
	})
	errMut := trMut.Do(context.Background(), http.MethodPost, "/nodes/pve1/qemu/100/status/stop", nil, nil)
	if !errors.Is(errMut, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired on real ipcc_send_rec permission denied, got %v", errMut)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected mutating POST never to auto-retry with sudo -n (want 1 call, got %d)", calls.Load())
	}
}

// TestDiscussion47_Finding20_PVEClientCloseTearsDownVNCWebSocket verifies Client.Close()
// promptly unblocks an active VNC WebSocket NetConn.Read.
func TestDiscussion47_Finding20_PVEClientCloseTearsDownVNCWebSocket(t *testing.T) {
	mock := NewMockServer()
	defer mock.Close()

	cli, err := NewClient(mock.TokenConfig())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ticket, err := cli.CreateVNCProxy(context.Background(), "pve-node1", GuestQEMU, 100, true)
	if err != nil {
		t.Fatalf("CreateVNCProxy: %v", err)
	}
	nc, err := cli.DialVNCWebSocket(context.Background(), "pve-node1", GuestQEMU, 100, ticket)
	if err != nil {
		t.Fatalf("DialVNCWebSocket: %v", err)
	}
	defer nc.Close()

	// Drain initial RFB banner ("RFB 003.008\n") then block waiting for next frame while calling cli.Close().
	banner := make([]byte, 12)
	_, _ = nc.Read(banner)

	readErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, rErr := nc.Read(buf)
		readErrCh <- rErr
	}()

	time.Sleep(25 * time.Millisecond)
	_ = cli.Close()

	select {
	case rErr := <-readErrCh:
		if rErr == nil {
			t.Fatal("expected VNC WebSocket Read to fail promptly after Client.Close()")
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("VNC WebSocket Read stayed open after Client.Close()")
	}
}

// TestDiscussion47_Finding27_DecodeFirstJSONValueLinearMalformed verifies 256 KiB of malformed
// "{invalid" lines fails fast in linear time instead of quadratic decoder retries.
func TestDiscussion47_Finding27_DecodeFirstJSONValueLinearMalformed(t *testing.T) {
	payload := strings.Repeat("{invalid\n", 32*1024) // ~288 KiB
	t0 := time.Now()
	var out map[string]any
	err := decodeFirstJSONValue(payload, &out)
	elapsed := time.Since(t0)
	if err == nil {
		t.Fatal("expected decode error on malformed JSON")
	}
	if elapsed > 80*time.Millisecond {
		t.Fatalf("expected linear fast-fail < 80ms on 288 KiB malformed payload, took %v", elapsed)
	}
}
