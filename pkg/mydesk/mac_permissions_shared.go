// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mac_permissions_shared.go
 * @brief Platform-independent macOS TCC permission types, relaunch shutdown hook registry, and
 *        testable core helpers for `RelaunchMacAppBundle` and `ResetMacTCCPermissions`.
 * @ingroup mydesk
 */
package mydesk

import (
	"errors"
	"fmt"
	"sync"
)

// DefaultMacAppBundleID is the canonical macOS bundle identifier declared in `mygo.json`.
const DefaultMacAppBundleID = "io.github.scriptk1d.myterm"

// MacPermissionStatus summarizes the live in-process macOS TCC authorization state of the running binary.
type MacPermissionStatus struct {
	Supported              bool
	ScreenRecordingGranted bool
	AccessibilityGranted   bool
	HasRedactedPeerWindows bool
	InAppBundle            bool
	BundleID               string
	AppBundlePath          string
}

var (
	macRelaunchShutdownMu   sync.RWMutex
	macRelaunchShutdownHook func()
)

// RegisterMacRelaunchShutdownHook registers a thread-safe cleanup callback invoked strictly before
// `RelaunchMacAppBundle` terminates the current process with `os.Exit(0)`.
func RegisterMacRelaunchShutdownHook(fn func()) {
	macRelaunchShutdownMu.Lock()
	macRelaunchShutdownHook = fn
	macRelaunchShutdownMu.Unlock()
}

func getMacRelaunchShutdownHook() func() {
	macRelaunchShutdownMu.RLock()
	fn := macRelaunchShutdownHook
	macRelaunchShutdownMu.RUnlock()
	return fn
}

func runMacRelaunchSequence(spawnHelper func() error, onShutdown func(), exitFn func(int)) error {
	if spawnHelper == nil {
		return errors.New("mac relaunch: missing spawn helper")
	}
	if err := spawnHelper(); err != nil {
		return err
	}
	if onShutdown != nil {
		onShutdown()
	}
	if exitFn != nil {
		exitFn(0)
	}
	return nil
}

func validateAndResetMacTCC(
	inBundle bool,
	resetScreen bool,
	resetAccess bool,
	bundleID string,
	runTccutil func(service, bundleID string) error,
) error {
	if !inBundle {
		return fmt.Errorf(
			"cannot reset macOS TCC permissions for %s: myterm is running as a standalone CLI binary outside a .app bundle (macOS attributes TCC grants to the parent terminal app)",
			bundleID,
		)
	}
	if runTccutil == nil {
		return errors.New("mac tcc reset: missing tccutil runner")
	}
	var firstErr error
	if resetScreen {
		if err := runTccutil("ScreenCapture", bundleID); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if resetAccess {
		if err := runTccutil("Accessibility", bundleID); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
