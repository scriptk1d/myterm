// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"errors"
	"strings"
	"testing"
)

func TestRunMacRelaunchSequenceRunsShutdownStrictlyBeforeExit(t *testing.T) {
	var order []string
	err := runMacRelaunchSequence(
		func() error {
			order = append(order, "spawn")
			return nil
		},
		func() {
			order = append(order, "shutdown")
		},
		func(code int) {
			if code != 0 {
				t.Errorf("expected exit code 0, got %d", code)
			}
			order = append(order, "exit")
		},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "spawn,shutdown,exit"
	if got := strings.Join(order, ","); got != want {
		t.Fatalf("expected order %q, got %q", want, got)
	}
}

func TestRunMacRelaunchSequenceSkipsShutdownAndExitOnSpawnError(t *testing.T) {
	spawnErr := errors.New("spawn failed")
	shutdownCalled := false
	exitCalled := false
	err := runMacRelaunchSequence(
		func() error { return spawnErr },
		func() { shutdownCalled = true },
		func(_ int) { exitCalled = true },
	)
	if !errors.Is(err, spawnErr) {
		t.Fatalf("expected %v, got %v", spawnErr, err)
	}
	if shutdownCalled || exitCalled {
		t.Fatalf("expected no shutdown/exit on spawn failure (shutdown=%v exit=%v)", shutdownCalled, exitCalled)
	}
}

func TestValidateAndResetMacTCCRejectsStandaloneBinaryWithoutCallingTccutil(t *testing.T) {
	calls := 0
	err := validateAndResetMacTCC(false, true, true, DefaultMacAppBundleID, func(_, _ string) error {
		calls++
		return nil
	})
	if err == nil {
		t.Fatal("expected explicit non-bundle error when inBundle == false")
	}
	if calls != 0 {
		t.Fatalf("expected 0 tccutil invocations, got %d", calls)
	}
	if !strings.Contains(err.Error(), "standalone CLI binary") || !strings.Contains(err.Error(), ".app bundle") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestValidateAndResetMacTCCInvokesRequestedServicesInBundle(t *testing.T) {
	var services []string
	err := validateAndResetMacTCC(true, true, true, DefaultMacAppBundleID, func(service, bundleID string) error {
		if bundleID != DefaultMacAppBundleID {
			t.Errorf("unexpected bundleID: %q", bundleID)
		}
		services = append(services, service)
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := strings.Join(services, ","); got != "ScreenCapture,Accessibility" {
		t.Fatalf("expected ScreenCapture,Accessibility, got %q", got)
	}
}
