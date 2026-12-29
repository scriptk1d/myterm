// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin

/**
 * @file mac_permissions_darwin.go
 * @brief In-process macOS TCC (`Screen Recording` + `Accessibility` / `PostEvent`) live authorization
 *        diagnostics, `System Settings` deep-linking, non-root `tccutil reset` stale-CDHash self-healing,
 *        and `.app` bundle relaunch helpers for `pkg/mydesk`.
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
	// DefaultMacAppBundleID is the canonical macOS bundle identifier declared in `mygo.json`.
	DefaultMacAppBundleID = "io.github.scriptk1d.myterm"

	macPrivacyScreenCaptureURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
	macPrivacyAccessibilityURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
)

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
			axPromptKey = *(*uintptr)(unsafe.Pointer(addr))
		}
		if addr, sErr := purego.Dlsym(cfLib, "CFDictionaryCreate"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&cfDictCreate, addr)
		}
		if addr, sErr := purego.Dlsym(cfLib, "CFRelease"); sErr == nil && addr != 0 {
			purego.RegisterFunc(&axCFRelease, addr)
		}
		if addr, sErr := purego.Dlsym(cfLib, "kCFBooleanTrue"); sErr == nil && addr != 0 {
			cfBoolTrue = *(*uintptr)(unsafe.Pointer(addr))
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
func MacAccessibilityGranted() bool {
	ensureMacAXLoaded()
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
func PromptMacAccessibilityDialog() bool {
	ensureMacAXLoaded()
	if axIsTrustedEx != nil && cfDictCreate != nil && axCFRelease != nil && axPromptKey != 0 && cfBoolTrue != 0 {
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
// and immediately re-registers the running binary so System Settings binds to the active executable.
func ResetMacTCCPermissions(resetScreen, resetAccess bool) error {
	bundleID := DefaultMacAppBundleID
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var firstErr error
	if resetScreen {
		if out, err := exec.CommandContext(ctx, "tccutil", "reset", "ScreenCapture", bundleID).CombinedOutput(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("tccutil reset ScreenCapture: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		_ = webshare.RequestMacScreenRecordingAccess()
	}
	if resetAccess {
		if out, err := exec.CommandContext(ctx, "tccutil", "reset", "Accessibility", bundleID).CombinedOutput(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("tccutil reset Accessibility: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		_ = PromptMacAccessibilityDialog()
	}
	if resetScreen {
		_ = OpenMacPrivacySettings("screen")
	} else if resetAccess {
		_ = OpenMacPrivacySettings("accessibility")
	}
	return firstErr
}

// RelaunchMacAppBundle spawns a detached `open -n <myterm.app>` helper (or direct executable fallback) and exits
// the current process so newly granted macOS TCC Screen Recording / Accessibility tokens take effect immediately.
func RelaunchMacAppBundle() error {
	if bundlePath, ok := resolveCurrentMacAppBundlePath(); ok && bundlePath != "" {
		cmd := exec.Command("/bin/sh", "-c", `sleep 0.45; open -n "$1"`, "_", bundlePath)
		if err := cmd.Start(); err != nil {
			return err
		}
		os.Exit(0)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command("/bin/sh", "-c", `sleep 0.45; "$1" >/dev/null 2>&1 &`, "_", exe)
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
