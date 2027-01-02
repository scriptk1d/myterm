// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build darwin

package mydesk

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"

	"myterm/pkg/sysfallback"
)

const kCFStringEncodingUTF8 = 0x08000100

var (
	macSessOnce                 sync.Once
	cgSessionCopyCurrentDict    func() uintptr
	cgMainDisplayID             func() uint32
	cgDisplayIsAsleep           func(display uint32) bool
	cfStringCreateWithCString   func(alloc uintptr, cStr *byte, encoding uint32) uintptr
	cfDictionaryGetValuePresent func(dict uintptr, key uintptr, value *uintptr) bool
	cfBooleanGetValue           func(boolean uintptr) bool
	macSessCFRelease            func(cf uintptr)
)

func configureDetachedSessionCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
}

func ensureMacSessionProbesLoaded() {
	macSessOnce.Do(func() {
		cgLib, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_LAZY|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		defer func() { _ = recover() }()

		if addr, e := purego.Dlsym(cgLib, "CGSessionCopyCurrentDictionary"); e == nil && addr != 0 {
			purego.RegisterFunc(&cgSessionCopyCurrentDict, addr)
		}
		if addr, e := purego.Dlsym(cgLib, "CGMainDisplayID"); e == nil && addr != 0 {
			purego.RegisterFunc(&cgMainDisplayID, addr)
		}
		if addr, e := purego.Dlsym(cgLib, "CGDisplayIsAsleep"); e == nil && addr != 0 {
			purego.RegisterFunc(&cgDisplayIsAsleep, addr)
		}
		if addr, e := purego.Dlsym(cfLib, "CFStringCreateWithCString"); e == nil && addr != 0 {
			purego.RegisterFunc(&cfStringCreateWithCString, addr)
		}
		if addr, e := purego.Dlsym(cfLib, "CFDictionaryGetValueIfPresent"); e == nil && addr != 0 {
			purego.RegisterFunc(&cfDictionaryGetValuePresent, addr)
		}
		if addr, e := purego.Dlsym(cfLib, "CFBooleanGetValue"); e == nil && addr != 0 {
			purego.RegisterFunc(&cfBooleanGetValue, addr)
		}
		if addr, e := purego.Dlsym(cfLib, "CFRelease"); e == nil && addr != 0 {
			purego.RegisterFunc(&macSessCFRelease, addr)
		}
	})
}

func probeMacCGSessionFlags() (hasSession bool, onConsole bool, screenLocked bool, displayAsleep bool) {
	ensureMacSessionProbesLoaded()
	defer func() {
		if recover() != nil {
			hasSession = false
		}
	}()
	if cgMainDisplayID != nil && cgDisplayIsAsleep != nil {
		if mainID := cgMainDisplayID(); mainID != 0 {
			displayAsleep = cgDisplayIsAsleep(mainID)
		}
	}
	if cgSessionCopyCurrentDict == nil || cfStringCreateWithCString == nil || cfDictionaryGetValuePresent == nil || cfBooleanGetValue == nil || macSessCFRelease == nil {
		return true, true, false, displayAsleep
	}
	dict := cgSessionCopyCurrentDict()
	if dict == 0 {
		return false, false, false, displayAsleep
	}
	defer macSessCFRelease(dict)

	lookupBool := func(key string, defaultVal bool) bool {
		cBytes := append([]byte(key), 0)
		cfKey := cfStringCreateWithCString(0, &cBytes[0], kCFStringEncodingUTF8)
		if cfKey == 0 {
			return defaultVal
		}
		defer macSessCFRelease(cfKey)
		var val uintptr
		if !cfDictionaryGetValuePresent(dict, cfKey, (*uintptr)(unsafe.Pointer(&val))) || val == 0 {
			return defaultVal
		}
		return cfBooleanGetValue(val)
	}

	onConsole = lookupBool("kCGSSessionOnConsoleKey", true)
	screenLocked = lookupBool("CGSSessionScreenIsLocked", false)
	return true, onConsole, screenLocked, displayAsleep
}

// ResolveTargetGraphicalSession verifies that a logged-in macOS Aqua user GUI session is active on the console.
func ResolveTargetGraphicalSession(_ string) (PlatformSessionInfo, error) {
	if os.Geteuid() == 0 {
		return PlatformSessionInfo{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_ROOT_FORBIDDEN",
			Message:    "MyDesk macOS Host must run as the logged-in Aqua user (never as root or LaunchDaemon)",
		}
	}
	hasSession, onConsole, locked, asleep := probeMacCGSessionFlags()
	if !hasSession || !onConsole {
		return PlatformSessionInfo{}, &HostStartError{
			ExitCode:   3,
			ReasonCode: "ERR_NO_TARGET_SESSION",
			Message:    "no active macOS Aqua console session found for current user (logged out, off-console, or at FileVault pre-boot)",
		}
	}
	info := PlatformSessionInfo{
		SessionType:   "macos-aqua",
		SessionTarget: "Aqua",
		Compositor:    "Aqua",
	}
	if locked {
		info.Blocked = true
		info.BlockReason = "MACOS_SCREEN_LOCKED"
		info.BlockDetail = "macOS screen is currently locked"
	} else if asleep {
		info.Blocked = true
		info.BlockReason = "MACOS_DISPLAY_ASLEEP"
		info.BlockDetail = "macOS display is currently asleep"
	}
	return info, nil
}

// ProbeLivePlatformSessionHealth inspects live macOS console, lock-screen, and display-sleep state.
func ProbeLivePlatformSessionHealth(_ PlatformSessionInfo) (blocked bool, reasonCode, detail string) {
	hasSession, onConsole, locked, asleep := probeMacCGSessionFlags()
	if !hasSession || !onConsole {
		return true, "ERR_NO_TARGET_SESSION", "macOS Aqua user session is off-console or logged out"
	}
	if locked {
		return true, "MACOS_SCREEN_LOCKED", "macOS screen is locked; remote control resumes once unlocked locally"
	}
	if asleep {
		return true, "MACOS_DISPLAY_ASLEEP", "macOS display is asleep"
	}
	return false, "", ""
}

// RenderMacLaunchAgentPlist generates a user `LaunchAgents` plist strictly scoped to `LimitLoadToSessionType = Aqua`
// targeting the signed `.app/Contents/MacOS/<binary>` executable so TCC Bundle ID and Designated Requirement remain intact.
func RenderMacLaunchAgentPlist(appExecutablePath, appID string) string {
	return RenderMacLaunchAgentPlistWithOptions(appExecutablePath, appID, false)
}

// RenderMacLaunchAgentPlistWithOptions generates a user `LaunchAgents` plist with optional `RunAtLoad` login autostart.
func RenderMacLaunchAgentPlistWithOptions(appExecutablePath, appID string, runAtLoad bool) string {
	ns := strings.ToLower(strings.TrimSpace(appID))
	if ns == "" {
		ns = "myterm"
	}
	label := fmt.Sprintf("io.github.scriptk1d.%s.mydesk", ns)
	runTag := "<false/>"
	if runAtLoad {
		runTag = "<true/>"
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<key>RunAtLoad</key>
	%s
	<key>KeepAlive</key>
	<false/>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>service</string>
		<string>run</string>
		<string>mydesk</string>
		<string>--mode</string>
		<string>background</string>
	</array>
</dict>
</plist>
`, label, runTag, appExecutablePath)
}

func defaultMacLaunchAgentPlistPath(appID string) (label, plistPath string) {
	ns := strings.ToLower(strings.TrimSpace(appID))
	if ns == "" {
		ns = "myterm"
	}
	label = fmt.Sprintf("io.github.scriptk1d.%s.mydesk", ns)
	if customDir := strings.TrimSpace(os.Getenv("MYTERM_LAUNCHAGENTS_DIR")); customDir != "" {
		return label, filepath.Join(customDir, label+".plist")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return label, filepath.Join(home, "Library", "LaunchAgents", label+".plist")
	}
	return label, filepath.Join(os.TempDir(), label+".plist")
}

func resolveMacLaunchAgentPlist(appID string) (label, plistPath string, exists bool) {
	label, p := defaultMacLaunchAgentPlistPath(appID)
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return label, p, true
	}
	return label, "", false
}

// InspectPlatformSessionLauncher inspects the user's macOS Aqua `LaunchAgent` plist registration.
func InspectPlatformSessionLauncher(appID string) PlatformLauncherStatus {
	label, foundPath, exists := resolveMacLaunchAgentPlist(appID)
	if !exists {
		_, defPath := defaultMacLaunchAgentPlistPath(appID)
		return PlatformLauncherStatus{
			Supported:  true,
			Configured: false,
			Enabled:    false,
			Kind:       "macos-launchagent",
			Path:       defPath,
			UnitOrName: label,
			Detail:     "macOS Aqua LaunchAgent plist not installed",
		}
	}
	enabled := false
	if raw, err := os.ReadFile(foundPath); err == nil {
		text := string(raw)
		if idx := strings.Index(text, "<key>RunAtLoad</key>"); idx >= 0 {
			rest := text[idx:]
			if tIdx := strings.Index(rest, "<true/>"); tIdx >= 0 && (strings.Index(rest, "<false/>") < 0 || tIdx < strings.Index(rest, "<false/>")) {
				enabled = true
			}
		}
	}
	return PlatformLauncherStatus{
		Supported:  true,
		Configured: true,
		Enabled:    enabled,
		Kind:       "macos-launchagent",
		Path:       foundPath,
		UnitOrName: label,
	}
}

// InstallPlatformSessionLauncher writes the user's macOS Aqua `LaunchAgent` plist pointing to the running `.app` binary.
func InstallPlatformSessionLauncher(_ context.Context, appID string, enableNow bool, _ HostConfig) (PlatformLauncherStatus, error) {
	if os.Geteuid() == 0 {
		return PlatformLauncherStatus{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_ROOT_FORBIDDEN",
			Message:    "refusing to install a root LaunchDaemon; run as your normal macOS desktop user",
		}
	}
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return PlatformLauncherStatus{}, &HostStartError{
			ExitCode:   14,
			ReasonCode: "ERR_BACKEND_UNAVAILABLE",
			Message:    "unable to resolve running executable path",
		}
	}
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil && strings.TrimSpace(resolved) != "" {
		exePath = resolved
	}
	label, plistPath := defaultMacLaunchAgentPlistPath(appID)
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return PlatformLauncherStatus{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    fmt.Sprintf("failed to create LaunchAgents directory: %v", err),
		}
	}
	content := RenderMacLaunchAgentPlistWithOptions(exePath, appID, enableNow)
	if err := os.WriteFile(plistPath, []byte(content), 0o644); err != nil {
		return PlatformLauncherStatus{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    fmt.Sprintf("failed to write LaunchAgent plist %s: %v", plistPath, err),
		}
	}
	return PlatformLauncherStatus{
		Supported:  true,
		Configured: true,
		Enabled:    enableNow,
		Kind:       "macos-launchagent",
		Path:       plistPath,
		UnitOrName: label,
	}, nil
}

// UninstallPlatformSessionLauncher unloads and deletes the user's macOS Aqua `LaunchAgent` plist.
func UninstallPlatformSessionLauncher(ctx context.Context, appID string) (PlatformLauncherStatus, error) {
	label, plistPath := defaultMacLaunchAgentPlistPath(appID)
	domain := "gui/" + strconv.Itoa(os.Getuid())
	sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	bootoutCmd := exec.CommandContext(sCtx, "launchctl", "bootout", domain+"/"+label)
	sysfallback.HideSubprocessWindow(bootoutCmd)
	_ = bootoutCmd.Run()
	_ = os.Remove(plistPath)
	return PlatformLauncherStatus{
		Supported:  true,
		Configured: false,
		Enabled:    false,
		Kind:       "macos-launchagent",
		Path:       plistPath,
		UnitOrName: label,
		Detail:     "macOS Aqua LaunchAgent removed",
	}, nil
}

// TriggerConfiguredPlatformSessionLauncher starts the signed `.app` Background Host inside the user's `gui/<uid>` Aqua domain
// via an explicitly configured `LaunchAgent` (never a `LaunchDaemon` or raw SSH child process).
func TriggerConfiguredPlatformSessionLauncher(ctx context.Context, appID, targetDisplay string) error {
	if handled, err := runTestLauncherHookIfConfigured(ctx, appID, targetDisplay); handled {
		return err
	}
	uid := os.Getuid()
	domain := "gui/" + strconv.Itoa(uid)

	// Verify that the gui/<uid> Aqua launchd domain exists (i.e. desktop user is logged into macOS GUI).
	sCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	printCmd := exec.CommandContext(sCtx, "launchctl", "print", domain)
	sysfallback.HideSubprocessWindow(printCmd)
	if err := printCmd.Run(); err != nil {
		return &HostStartError{
			ExitCode:   3,
			ReasonCode: "ERR_NO_TARGET_SESSION",
			Message:    fmt.Sprintf("macOS Aqua launchd domain %s is not active (user is not logged into the graphical console)", domain),
		}
	}

	binName := strings.TrimSpace(appID)
	if binName == "" {
		binName = "myterm"
	}
	label, plistPath, exists := resolveMacLaunchAgentPlist(appID)
	if !exists {
		return &HostStartError{
			ExitCode:   4,
			ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
			Message: fmt.Sprintf(
				"macOS Aqua LaunchAgent %s.plist is not configured under ~/Library/LaunchAgents; run `%s service install mydesk` once, pass `--spawn`, or run `%s --background --module mydesk --start`",
				label, binName, binName,
			),
		}
	}

	bootCmd := exec.CommandContext(sCtx, "launchctl", "bootstrap", domain, plistPath)
	sysfallback.HideSubprocessWindow(bootCmd)
	_ = bootCmd.Run()

	kickCmd := exec.CommandContext(sCtx, "launchctl", "kickstart", "-k", domain+"/"+label)
	sysfallback.HideSubprocessWindow(kickCmd)
	if out, err := kickCmd.CombinedOutput(); err != nil {
		return &HostStartError{
			ExitCode:   4,
			ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
			Message:    fmt.Sprintf("launchctl kickstart %s/%s failed: %s (%v)", domain, label, strings.TrimSpace(string(out)), err),
		}
	}
	return nil
}
