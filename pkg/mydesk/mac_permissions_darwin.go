// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin

/**
 * @file mac_permissions_darwin.go
 * @brief In-process macOS TCC (`Screen Recording` + `Accessibility` / `PostEvent`) live authorization
 *        diagnostics, `System Settings` deep-linking, non-root `tccutil reset` stale-CDHash self-healing,
 *        and graceful `.app` bundle relaunch helpers for `pkg/mydesk`.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"

	"myterm/pkg/webshare"
)

const (
	macPrivacyScreenCaptureURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
	macPrivacyAccessibilityURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
)

var (
	macAXInitOnce sync.Once
	axIsTrusted   func() bool
	axIsTrustedEx func(options uintptr) bool
	axPromptKey   uintptr

	cfDictCreate       func(allocator uintptr, keys *uintptr, values *uintptr, numValues uintptr, keyCB uintptr, valCB uintptr) uintptr
	cfBoolTrue         uintptr
	cfTypeDictKeyCB    uintptr
	cfTypeDictValCB    uintptr
	axCFRelease        func(cf uintptr)
	macAutoRegHostOnce sync.Once
)

func ensureMacAXLoaded() {
	macAXInitOnce.Do(func() {
		_ = ensureMacHIDLoaded()
		appSvc, err := purego.Dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		defer func() { _ = recover() }()

		if addr, sErr := purego.Dlsym(appSvc, "AXIsProcessTrusted"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&axIsTrusted, addr)
		}
		if addr, sErr := purego.Dlsym(appSvc, "AXIsProcessTrustedWithOptions"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&axIsTrustedEx, addr)
		}
		if addr, sErr := purego.Dlsym(appSvc, "kAXTrustedCheckOptionPrompt"); sErr == nil && addr != 0 {
			axPromptKey = **(**uintptr)(unsafe.Pointer(&addr))
		}
		if addr, sErr := purego.Dlsym(cfLib, "CFDictionaryCreate"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cfDictCreate, addr)
		}
		if addr, sErr := purego.Dlsym(cfLib, "CFRelease"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&axCFRelease, addr)
		}
		if addr, sErr := purego.Dlsym(cfLib, "kCFBooleanTrue"); sErr == nil && addr != 0 {
			cfBoolTrue = **(**uintptr)(unsafe.Pointer(&addr))
		}
		if addr, sErr := purego.Dlsym(cfLib, "kCFTypeDictionaryKeyCallBacks"); sErr == nil {
			cfTypeDictKeyCB = addr
		}
		if addr, sErr := purego.Dlsym(cfLib, "kCFTypeDictionaryValueCallBacks"); sErr == nil {
			cfTypeDictValCB = addr
		}
	})
}

func resolveCurrentMacAppBundlePath() (string, bool) {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "", false
	}
	if realExe, rErr := filepath.EvalSymlinks(exe); rErr == nil && realExe != "" {
		exe = realExe
	}
	clean := filepath.Clean(exe)
	const marker = ".app/Contents/MacOS/"
	if idx := strings.Index(clean, marker); idx > 0 {
		return clean[:idx+4], true
	}
	return "", false
}

// MacAccessibilityGranted checks live in-process Accessibility / CGEventPost TCC permission via
// `AXIsProcessTrusted()` (with `CGPreflightPostEventAccess()` fallback).
func MacAccessibilityGranted() (granted bool) {
	ensureMacAXLoaded()
	defer func() {
		if recover() != nil {
			granted = false
		}
	}()
	if axIsTrusted != nil {
		return axIsTrusted()
	}
	if cgPreflightPostEventAccess != nil {
		return cgPreflightPostEventAccess()
	}
	return true
}

// PromptMacAccessibilityDialog invokes `AXIsProcessTrustedWithOptions({kAXTrustedCheckOptionPrompt: kCFBooleanTrue})`
// so macOS registers the running binary in `System Settings -> Privacy & Security -> Accessibility` and prompts the user.
func PromptMacAccessibilityDialog() (trustedOut bool) {
	ensureMacAXLoaded()
	defer func() {
		if recover() != nil {
			trustedOut = false
		}
	}()
	if axIsTrustedEx != nil && cfDictCreate != nil && axCFRelease != nil &&
		axPromptKey != 0 && cfBoolTrue != 0 && cfTypeDictKeyCB != 0 && cfTypeDictValCB != 0 {
		k := axPromptKey
		v := cfBoolTrue
		dict := cfDictCreate(0, &k, &v, 1, cfTypeDictKeyCB, cfTypeDictValCB)
		if dict != 0 {
			trusted := axIsTrustedEx(dict)
			axCFRelease(dict)
			return trusted
		}
	}
	if cgRequestPostEventAccess != nil {
		return cgRequestPostEventAccess()
	}
	return MacAccessibilityGranted()
}

// QueryMacPermissionStatus inspects live in-process macOS TCC Screen Recording and Accessibility states.
func QueryMacPermissionStatus() MacPermissionStatus {
	bundlePath, inBundle := resolveCurrentMacAppBundlePath()
	screenOK := webshare.MacScreenRecordingGranted()
	accessOK := MacAccessibilityGranted()
	redacted := false
	if !screenOK {
		redacted = webshare.MacHasRedactedPeerWindows()
	}
	return MacPermissionStatus{
		Supported:              true,
		ScreenRecordingGranted: screenOK,
		AccessibilityGranted:   accessOK,
		HasRedactedPeerWindows: redacted,
		InAppBundle:            inBundle,
		BundleID:               DefaultMacAppBundleID,
		AppBundlePath:          bundlePath,
	}
}

// EnsureMacHostPermissionsRegisteredOnce registers `myterm` in macOS Screen Recording and Accessibility lists
// at most once when MyDesk Host starts while either permission is missing.
func EnsureMacHostPermissionsRegisteredOnce(needInput bool) {
	macAutoRegHostOnce.Do(func() {
		if !webshare.MacScreenRecordingGranted() {
			_ = webshare.RequestMacScreenRecordingAccess()
		}
		if needInput && !MacAccessibilityGranted() {
			_ = PromptMacAccessibilityDialog()
		}
	})
}

// OpenMacPrivacySettings launches macOS `System Settings` directly on the `"screen"` or `"accessibility"` pane.
func OpenMacPrivacySettings(pane string) error {
	targetURL := macPrivacyScreenCaptureURL
	switch strings.ToLower(strings.TrimSpace(pane)) {
	case "accessibility", "ax", "input":
		targetURL = macPrivacyAccessibilityURL
	case "screen", "screencapture", "screen_recording":
		targetURL = macPrivacyScreenCaptureURL
	}
	return exec.Command("open", targetURL).Start()
}

// RequestMacScreenRecordingPermission triggers `CGRequestScreenCaptureAccess()` and opens System Settings -> Screen Recording.
func RequestMacScreenRecordingPermission() bool {
	ok := webshare.RequestMacScreenRecordingAccess()
	if !ok {
		_ = OpenMacPrivacySettings("screen")
	}
	return ok
}

// RequestMacAccessibilityPermission triggers `AXIsProcessTrustedWithOptions(prompt=true)` and opens System Settings -> Accessibility.
func RequestMacAccessibilityPermission() bool {
	ok := PromptMacAccessibilityDialog()
	if !ok {
		_ = OpenMacPrivacySettings("accessibility")
	}
	return ok
}

// ResetMacTCCPermissions clears stale ad-hoc CDHash rows in the macOS TCC database (non-root via `tccutil reset`)
// when running inside a `.app` bundle, and immediately re-registers the active binary.
func ResetMacTCCPermissions(resetScreen, resetAccess bool) error {
	_, inBundle := resolveCurrentMacAppBundlePath()
	bundleID := DefaultMacAppBundleID
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := validateAndResetMacTCC(inBundle, resetScreen, resetAccess, bundleID, func(service, id string) error {
		out, cmdErr := exec.CommandContext(ctx, "tccutil", "reset", service, id).CombinedOutput()
		if cmdErr != nil {
			return fmt.Errorf("tccutil reset %s: %w (%s)", service, cmdErr, strings.TrimSpace(string(out)))
		}
		return nil
	})
	if !inBundle {
		return err
	}
	if resetScreen {
		_ = webshare.RequestMacScreenRecordingAccess()
	}
	if resetAccess {
		_ = PromptMacAccessibilityDialog()
	}
	if resetScreen {
		_ = OpenMacPrivacySettings("screen")
	} else if resetAccess {
		_ = OpenMacPrivacySettings("accessibility")
	}
	return err
}

// RelaunchMacAppBundle spawns a detached `open -n <myterm.app>` helper (or direct executable fallback),
// runs registered graceful shutdown hooks, and exits the current process so newly granted TCC tokens apply.
func RelaunchMacAppBundle() error {
	return runMacRelaunchSequence(func() error {
		if bundlePath, ok := resolveCurrentMacAppBundlePath(); ok && bundlePath != "" {
			cmd := exec.Command("/bin/sh", "-c", `sleep 0.45; open -n "$1"`, "_", bundlePath)
			return cmd.Start()
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		cmd := exec.Command("/bin/sh", "-c", `sleep 0.45; "$1" >/dev/null 2>&1 &`, "_", exe)
		return cmd.Start()
	}, getMacRelaunchShutdownHook(), os.Exit)
}
