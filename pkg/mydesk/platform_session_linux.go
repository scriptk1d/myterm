// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package mydesk

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"myterm/pkg/sysfallback"
)

type linuxLoginctlSession struct {
	ID      string
	Type    string
	State   string
	Active  bool
	Display string
	Desktop string
}

func configureDetachedSessionCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
}

func probeExistingLocalX11Socket(display string) string {
	d := strings.TrimSpace(display)
	if d == "" {
		return ""
	}
	d = strings.TrimPrefix(d, "unix")
	if !strings.HasPrefix(d, ":") {
		return ""
	}
	numPart := strings.TrimPrefix(d, ":")
	if dot := strings.IndexByte(numPart, '.'); dot >= 0 {
		numPart = numPart[:dot]
	}
	n, err := strconv.Atoi(numPart)
	if err != nil || n < 0 {
		return ""
	}
	sock := filepath.Join("/tmp/.X11-unix", fmt.Sprintf("X%d", n))
	if st, err := os.Lstat(sock); err == nil && st.Mode()&os.ModeSocket != 0 {
		return sock
	}
	return ""
}

// ResolveTargetGraphicalSession discovers and validates the current non-root user's active Linux X11 or Wayland session.
// It rejects root execution (`euid == 0`), refuses to guess `:0`, never calls `xhost +`, verifies `.Xauthority` UID ownership,
// and fails with `ERR_AMBIGUOUS_SESSION` (exit 3) when multiple X11 displays exist without an explicit `targetDisplay`.
func ResolveTargetGraphicalSession(targetDisplay string) (PlatformSessionInfo, error) {
	if os.Geteuid() == 0 || strings.TrimSpace(os.Getenv("MYTERM_TEST_FORCE_EUID_ZERO")) == "1" {
		return PlatformSessionInfo{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_ROOT_FORBIDDEN",
			Message:    "MyDesk desktop Host refuses to run as root on Linux; run inside a non-root user graphical session",
		}
	}

	explicitDisp := strings.TrimSpace(targetDisplay)
	envWayland := strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY"))
	envDisplay := strings.TrimSpace(os.Getenv("DISPLAY"))
	envXAuth := strings.TrimSpace(os.Getenv("XAUTHORITY"))
	envSessType := strings.ToLower(strings.TrimSpace(os.Getenv("XDG_SESSION_TYPE")))
	envDesktop := strings.TrimSpace(os.Getenv("XDG_CURRENT_DESKTOP"))

	// If current process environment lacks graphical variables (e.g. launched via SSH or minimal systemd unit),
	// merge environment variables exported into `systemd --user`.
	if envWayland == "" && envDisplay == "" && explicitDisp == "" {
		sysEnv := querySystemdUserEnvironment()
		if envWayland == "" {
			envWayland = strings.TrimSpace(sysEnv["WAYLAND_DISPLAY"])
		}
		if envDisplay == "" {
			envDisplay = strings.TrimSpace(sysEnv["DISPLAY"])
		}
		if envXAuth == "" {
			envXAuth = strings.TrimSpace(sysEnv["XAUTHORITY"])
		}
		if envSessType == "" {
			envSessType = strings.ToLower(strings.TrimSpace(sysEnv["XDG_SESSION_TYPE"]))
		}
		if envDesktop == "" {
			envDesktop = strings.TrimSpace(sysEnv["XDG_CURRENT_DESKTOP"])
		}
	}

	loginSessions := queryCurrentUserGraphicalSessions()

	// Explicit --target-display selection:
	if explicitDisp != "" {
		if strings.HasPrefix(explicitDisp, "wayland-") {
			return validateWaylandSessionInfo(explicitDisp, envDesktop)
		}
		xauth, err := verifyOwnedXAuthority(envXAuth)
		if err != nil {
			return PlatformSessionInfo{}, err
		}
		if envXAuth == "" && xauth != "" {
			_ = os.Setenv("XAUTHORITY", xauth)
		}
		return PlatformSessionInfo{
			SessionType:   "linux-x11",
			SessionTarget: explicitDisp,
			Compositor:    normalizeLinuxDesktopName(envDesktop, "X11"),
			X11Display:    explicitDisp,
			X11SocketPath: probeExistingLocalX11Socket(explicitDisp),
			XAuthority:    xauth,
		}, nil
	}

	// Native Wayland preference when active in session environment.
	if envWayland != "" && (envSessType == "wayland" || envSessType == "") {
		return validateWaylandSessionInfo(envWayland, envDesktop)
	}

	// Check active loginctl sessions when direct environment lacked WAYLAND_DISPLAY / DISPLAY.
	if envDisplay == "" && envWayland == "" && len(loginSessions) > 0 {
		var x11Displays []string
		x11Seen := make(map[string]bool)
		var waylandDesktop string
		hasWayland := false

		for _, ls := range loginSessions {
			switch ls.Type {
			case "wayland":
				hasWayland = true
				if waylandDesktop == "" && ls.Desktop != "" {
					waylandDesktop = ls.Desktop
				}
			case "x11":
				if ls.Display != "" && !x11Seen[ls.Display] {
					x11Seen[ls.Display] = true
					x11Displays = append(x11Displays, ls.Display)
				}
			}
		}
		sort.Strings(x11Displays)

		if len(x11Displays) > 1 {
			return PlatformSessionInfo{}, &HostStartError{
				ExitCode:   3,
				ReasonCode: "ERR_AMBIGUOUS_SESSION",
				Message:    fmt.Sprintf("multiple X11 sessions active for current user (%s); pass --target-display explicitly", strings.Join(x11Displays, ", ")),
			}
		}
		if hasWayland && len(x11Displays) == 0 {
			wlSock := discoverOwnedWaylandSocketName()
			if wlSock != "" {
				_ = os.Setenv("WAYLAND_DISPLAY", wlSock)
				return validateWaylandSessionInfo(wlSock, firstNonEmptyString(envDesktop, waylandDesktop))
			}
		}
		if len(x11Displays) == 1 {
			envDisplay = x11Displays[0]
			_ = os.Setenv("DISPLAY", envDisplay)
		}
	}

	// Also check multi-X11 ambiguity even when DISPLAY is set if loginctl reports >1 distinct active X11 displays.
	if envDisplay != "" {
		var activeX11 []string
		seen := make(map[string]bool)
		for _, ls := range loginSessions {
			if ls.Type == "x11" && ls.Active && ls.Display != "" && !seen[ls.Display] {
				seen[ls.Display] = true
				activeX11 = append(activeX11, ls.Display)
			}
		}
		if len(activeX11) > 1 {
			sort.Strings(activeX11)
			return PlatformSessionInfo{}, &HostStartError{
				ExitCode:   3,
				ReasonCode: "ERR_AMBIGUOUS_SESSION",
				Message:    fmt.Sprintf("multiple active X11 displays detected (%s); specify --target-display", strings.Join(activeX11, ", ")),
			}
		}

		xauth, err := verifyOwnedXAuthority(envXAuth)
		if err != nil {
			return PlatformSessionInfo{}, err
		}
		return PlatformSessionInfo{
			SessionType:   "linux-x11",
			SessionTarget: envDisplay,
			Compositor:    normalizeLinuxDesktopName(envDesktop, "X11"),
			X11Display:    envDisplay,
			X11SocketPath: probeExistingLocalX11Socket(envDisplay),
			XAuthority:    xauth,
		}, nil
	}

	return PlatformSessionInfo{}, &HostStartError{
		ExitCode:   3,
		ReasonCode: "ERR_NO_TARGET_SESSION",
		Message:    "no active Linux X11 or Wayland graphical session found for current user (refusing to guess :0)",
	}
}

func validateWaylandSessionInfo(waylandDisp, desktopEnv string) (PlatformSessionInfo, error) {
	xdgRun := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if xdgRun == "" {
		xdgRun = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	sockPath := waylandDisp
	if !filepath.IsAbs(sockPath) {
		sockPath = filepath.Join(xdgRun, waylandDisp)
	}
	st, err := os.Lstat(sockPath)
	if err != nil {
		return PlatformSessionInfo{}, &HostStartError{
			ExitCode:   3,
			ReasonCode: "ERR_NO_TARGET_SESSION",
			Message:    fmt.Sprintf("Wayland socket %q is not reachable: %v", sockPath, err),
		}
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return PlatformSessionInfo{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    fmt.Sprintf("Wayland socket %q is owned by uid %d (expected %d)", sockPath, sys.Uid, os.Getuid()),
		}
	}
	if strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")) == "" {
		busPath := filepath.Join(xdgRun, "bus")
		if _, bErr := os.Stat(busPath); bErr == nil {
			_ = os.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+busPath)
		} else {
			return PlatformSessionInfo{}, &HostStartError{
				ExitCode:   14,
				ReasonCode: "ERR_BACKEND_UNAVAILABLE",
				Message:    "Wayland D-Bus user session bus unavailable (xdg-desktop-portal cannot be reached)",
			}
		}
	}
	comp := normalizeLinuxDesktopName(desktopEnv, "Wayland")
	target := waylandDisp
	if comp != "" && comp != "Wayland" {
		target = fmt.Sprintf("%s (%s)", waylandDisp, comp)
	}
	return PlatformSessionInfo{
		SessionType:    "linux-wayland",
		SessionTarget:  target,
		Compositor:     comp,
		WaylandDisplay: waylandDisp,
	}, nil
}

func verifyOwnedXAuthority(envXAuth string) (string, error) {
	cand := strings.TrimSpace(envXAuth)
	if cand == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			defAuth := filepath.Join(home, ".Xauthority")
			if _, sErr := os.Lstat(defAuth); sErr == nil {
				cand = defAuth
			}
		}
	}
	if cand == "" {
		return "", nil
	}
	st, err := os.Lstat(cand)
	if err != nil {
		if os.IsNotExist(err) && envXAuth == "" {
			return "", nil
		}
		return "", &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    fmt.Sprintf("XAUTHORITY file %q is inaccessible: %v", cand, err),
		}
	}
	if st.Mode()&os.ModeSymlink != 0 || st.IsDir() {
		return "", &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    fmt.Sprintf("XAUTHORITY path %q must be a regular file", cand),
		}
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) != os.Getuid() {
		return "", &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    fmt.Sprintf("refusing foreign XAUTHORITY %q owned by uid %d (current uid %d)", cand, sys.Uid, os.Getuid()),
		}
	}
	return cand, nil
}

func discoverOwnedWaylandSocketName() string {
	xdgRun := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if xdgRun == "" {
		xdgRun = fmt.Sprintf("/run/user/%d", os.Getuid())
	}
	entries, err := os.ReadDir(xdgRun)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "wayland-") || strings.HasSuffix(name, ".lock") {
			continue
		}
		full := filepath.Join(xdgRun, name)
		st, sErr := os.Lstat(full)
		if sErr != nil || st.Mode()&os.ModeSocket == 0 {
			continue
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && int(sys.Uid) == os.Getuid() {
			return name
		}
	}
	return ""
}

func normalizeLinuxDesktopName(raw, fallback string) string {
	up := strings.ToUpper(strings.TrimSpace(raw))
	switch {
	case strings.Contains(up, "GNOME"):
		return "GNOME"
	case strings.Contains(up, "KDE") || strings.Contains(up, "PLASMA"):
		return "KDE Plasma"
	case strings.Contains(up, "SWAY"):
		return "Sway"
	case strings.Contains(up, "HYPRLAND"):
		return "Hyprland"
	case strings.Contains(up, "XFCE"):
		return "XFCE"
	case strings.TrimSpace(raw) != "":
		return strings.TrimSpace(raw)
	default:
		return fallback
	}
}

func querySystemdUserEnvironment() map[string]string {
	out := make(map[string]string)
	p, err := exec.LookPath("systemctl")
	if err != nil {
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, p, "--user", "show-environment")
	sysfallback.HideSubprocessWindow(cmd)
	raw, err := cmd.Output()
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.IndexByte(line, '='); idx > 0 {
			out[line[:idx]] = line[idx+1:]
		}
	}
	return out
}

// ParseLoginctlSessionsForTest parses `loginctl` list & show outputs for unit testing multi-session ambiguity gates.
func ParseLoginctlSessionsForTest(currentUID int, listOut string, propsByID map[string]string) []linuxLoginctlSession {
	uidStr := strconv.Itoa(currentUID)
	var sessions []linuxLoginctlSession
	for _, rawLine := range strings.Split(listOut, "\n") {
		fields := strings.Fields(strings.TrimSpace(rawLine))
		if len(fields) < 2 {
			continue
		}
		sid := fields[0]
		if fields[1] != uidStr {
			continue
		}
		propsRaw, ok := propsByID[sid]
		if !ok {
			continue
		}
		ls := parseSingleLoginctlShow(sid, propsRaw)
		if (ls.Type == "x11" || ls.Type == "wayland") && (ls.State == "active" || ls.State == "online") {
			sessions = append(sessions, ls)
		}
	}
	return sessions
}

func parseSingleLoginctlShow(sid, raw string) linuxLoginctlSession {
	ls := linuxLoginctlSession{ID: sid}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "Type":
			ls.Type = strings.ToLower(strings.TrimSpace(v))
		case "State":
			ls.State = strings.ToLower(strings.TrimSpace(v))
		case "Active":
			ls.Active = strings.EqualFold(strings.TrimSpace(v), "yes")
		case "Display":
			ls.Display = strings.TrimSpace(v)
		case "Desktop":
			ls.Desktop = strings.TrimSpace(v)
		}
	}
	return ls
}

func queryCurrentUserGraphicalSessions() []linuxLoginctlSession {
	p, err := exec.LookPath("loginctl")
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	listCmd := exec.CommandContext(ctx, p, "list-sessions", "--no-legend", "--no-pager")
	sysfallback.HideSubprocessWindow(listCmd)
	listRaw, err := listCmd.Output()
	if err != nil {
		return nil
	}
	uidStr := strconv.Itoa(os.Getuid())
	props := make(map[string]string)
	for _, line := range strings.Split(string(listRaw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 || fields[1] != uidStr {
			continue
		}
		sid := fields[0]
		showCmd := exec.CommandContext(ctx, p, "show-session", sid, "-p", "Type", "-p", "State", "-p", "Active", "-p", "Display", "-p", "Desktop")
		sysfallback.HideSubprocessWindow(showCmd)
		if showRaw, sErr := showCmd.Output(); sErr == nil {
			props[sid] = string(showRaw)
		}
	}
	return ParseLoginctlSessionsForTest(os.Getuid(), string(listRaw), props)
}

// ProbeLivePlatformSessionHealth verifies that the active Linux X11 or Wayland session socket has not disappeared on logout.
func ProbeLivePlatformSessionHealth(cur PlatformSessionInfo) (blocked bool, reasonCode, detail string) {
	if cur.SessionType == "linux-wayland" && cur.WaylandDisplay != "" {
		xdgRun := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
		if xdgRun == "" {
			xdgRun = fmt.Sprintf("/run/user/%d", os.Getuid())
		}
		sock := cur.WaylandDisplay
		if !filepath.IsAbs(sock) {
			sock = filepath.Join(xdgRun, sock)
		}
		if _, err := os.Stat(sock); err != nil {
			return true, "ERR_SESSION_REVOKED", "Wayland display socket disappeared (user session ended)"
		}
	}
	if cur.SessionType == "linux-x11" && cur.X11SocketPath != "" {
		if _, err := os.Stat(cur.X11SocketPath); err != nil {
			return true, "ERR_SESSION_REVOKED", "X11 display socket disappeared (user session ended)"
		}
	}
	return false, "", ""
}

// RenderSystemdUserUnitTemplate formats an explicit `systemd --user` service unit bound to `graphical-session.target`.
// It is never auto-installed or auto-enabled without explicit user action.
func RenderSystemdUserUnitTemplate(exePath, appID string) string {
	ns := strings.ToLower(strings.TrimSpace(appID))
	if ns == "" {
		ns = "myterm"
	}
	return fmt.Sprintf(`[Unit]
Description=%s MyDesk Independent Session Host
Documentation=https://github.com/scriptk1d/myterm
PartOf=graphical-session.target
After=graphical-session.target

[Service]
Type=simple
ExecStart=%q service run mydesk --mode background
Restart=on-failure
RestartSec=2

[Install]
WantedBy=graphical-session.target
`, ns, exePath)
}

func defaultSystemdUserUnitPath(appID string) (unitName, targetPath string) {
	ns := strings.ToLower(strings.TrimSpace(appID))
	if ns == "" {
		ns = "myterm"
	}
	unitName = ns + "-mydesk.service"
	if customDir := strings.TrimSpace(os.Getenv("MYTERM_SYSTEMD_USER_DIR")); customDir != "" {
		return unitName, filepath.Join(customDir, unitName)
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return unitName, filepath.Join(cfgDir, "systemd", "user", unitName)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return unitName, filepath.Join(home, ".config", "systemd", "user", unitName)
	}
	return unitName, filepath.Join(os.TempDir(), unitName)
}

func resolveConfiguredSystemdUserUnit(appID string) (unitName, foundPath string, exists bool) {
	ns := strings.ToLower(strings.TrimSpace(appID))
	if ns == "" {
		ns = "myterm"
	}
	unitName = ns + "-mydesk.service"
	var dirs []string
	if customDir := strings.TrimSpace(os.Getenv("MYTERM_SYSTEMD_USER_DIR")); customDir != "" {
		dirs = append(dirs, customDir)
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		dirs = append(dirs, filepath.Join(cfgDir, "systemd", "user"))
	}
	dirs = append(dirs, "/etc/systemd/user", "/usr/lib/systemd/user", "/lib/systemd/user")
	for _, d := range dirs {
		cand := filepath.Join(d, unitName)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return unitName, cand, true
		}
	}
	return unitName, "", false
}

// InspectPlatformSessionLauncher checks whether a `systemd --user` unit is installed for `appID`.
func InspectPlatformSessionLauncher(appID string) PlatformLauncherStatus {
	unitName, foundPath, exists := resolveConfiguredSystemdUserUnit(appID)
	if !exists {
		_, defPath := defaultSystemdUserUnitPath(appID)
		return PlatformLauncherStatus{
			Supported:  true,
			Configured: false,
			Enabled:    false,
			Kind:       "systemd-user",
			Path:       defPath,
			UnitOrName: unitName,
			Detail:     "systemd --user unit not installed",
		}
	}
	enabled := false
	if systemctlBin, err := exec.LookPath("systemctl"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		cmd := exec.CommandContext(ctx, systemctlBin, "--user", "is-enabled", unitName)
		sysfallback.HideSubprocessWindow(cmd)
		if out, cErr := cmd.Output(); cErr == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "enabled") {
			enabled = true
		}
	}
	return PlatformLauncherStatus{
		Supported:  true,
		Configured: true,
		Enabled:    enabled,
		Kind:       "systemd-user",
		Path:       foundPath,
		UnitOrName: unitName,
	}
}

// InstallPlatformSessionLauncher writes the `systemd --user` unit file for `appID` under `~/.config/systemd/user/`
// (or `$MYTERM_SYSTEMD_USER_DIR`), reloads the user daemon, and enables graphical-session autostart only when `enableNow == true`.
func InstallPlatformSessionLauncher(ctx context.Context, appID string, enableNow bool, _ HostConfig) (PlatformLauncherStatus, error) {
	if os.Geteuid() == 0 || strings.TrimSpace(os.Getenv("MYTERM_TEST_FORCE_EUID_ZERO")) == "1" {
		return PlatformLauncherStatus{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_ROOT_FORBIDDEN",
			Message:    "refusing to install a root systemd --user unit; run as your normal desktop user",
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
	unitName, unitPath := defaultSystemdUserUnitPath(appID)
	if err := os.MkdirAll(filepath.Dir(unitPath), 0o755); err != nil {
		return PlatformLauncherStatus{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    fmt.Sprintf("failed to create systemd user directory: %v", err),
		}
	}
	body := RenderSystemdUserUnitTemplate(exePath, appID)
	if err := os.WriteFile(unitPath, []byte(body), 0o644); err != nil {
		return PlatformLauncherStatus{}, &HostStartError{
			ExitCode:   11,
			ReasonCode: "ERR_PERMISSION_DENIED",
			Message:    fmt.Sprintf("failed to write %s: %v", unitPath, err),
		}
	}
	var detail string
	if systemctlBin, lErr := exec.LookPath("systemctl"); lErr == nil {
		sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		reloadCmd := exec.CommandContext(sCtx, systemctlBin, "--user", "daemon-reload")
		sysfallback.HideSubprocessWindow(reloadCmd)
		_ = reloadCmd.Run()
		if enableNow {
			enCmd := exec.CommandContext(sCtx, systemctlBin, "--user", "enable", unitName)
			sysfallback.HideSubprocessWindow(enCmd)
			if out, eErr := enCmd.CombinedOutput(); eErr != nil {
				detail = fmt.Sprintf("unit written, but `systemctl --user enable %s` reported: %s", unitName, strings.TrimSpace(string(out)))
			}
		}
	}
	st := InspectPlatformSessionLauncher(appID)
	st.Configured = true
	st.Path = unitPath
	st.UnitOrName = unitName
	if enableNow && !st.Enabled && detail == "" {
		st.Enabled = true
	}
	if detail != "" {
		st.Detail = detail
	}
	return st, nil
}

// UninstallPlatformSessionLauncher disables and removes the user's `systemd --user` unit file for `appID`.
func UninstallPlatformSessionLauncher(ctx context.Context, appID string) (PlatformLauncherStatus, error) {
	unitName, unitPath := defaultSystemdUserUnitPath(appID)
	if systemctlBin, lErr := exec.LookPath("systemctl"); lErr == nil {
		sCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		disCmd := exec.CommandContext(sCtx, systemctlBin, "--user", "disable", "--now", unitName)
		sysfallback.HideSubprocessWindow(disCmd)
		_ = disCmd.Run()
	}
	if _, foundPath, exists := resolveConfiguredSystemdUserUnit(appID); exists && strings.HasPrefix(foundPath, filepath.Dir(unitPath)) {
		_ = os.Remove(foundPath)
	}
	_ = os.Remove(unitPath)
	if systemctlBin, lErr := exec.LookPath("systemctl"); lErr == nil {
		sCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		reloadCmd := exec.CommandContext(sCtx, systemctlBin, "--user", "daemon-reload")
		sysfallback.HideSubprocessWindow(reloadCmd)
		_ = reloadCmd.Run()
	}
	return PlatformLauncherStatus{
		Supported:  true,
		Configured: false,
		Enabled:    false,
		Kind:       "systemd-user",
		Path:       unitPath,
		UnitOrName: unitName,
		Detail:     "systemd --user unit removed",
	}, nil
}

// TriggerConfiguredPlatformSessionLauncher starts the independent Background Host strictly via an already-configured
// `systemd --user` unit after validating that an unambiguous non-root graphical session exists.
func TriggerConfiguredPlatformSessionLauncher(ctx context.Context, appID, targetDisplay string) error {
	if _, err := ResolveTargetGraphicalSession(targetDisplay); err != nil {
		return err
	}
	if handled, err := runTestLauncherHookIfConfigured(ctx, appID, targetDisplay); handled {
		return err
	}
	binName := firstNonEmptyString(appID, "myterm")
	unitName, _, exists := resolveConfiguredSystemdUserUnit(appID)
	if !exists {
		return &HostStartError{
			ExitCode:   4,
			ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
			Message: fmt.Sprintf(
				"systemd --user unit %q is not installed; run `%s service install mydesk` once, pass `--spawn` (`%s service start mydesk --spawn`), or run `%s --background --module mydesk --start` inside your desktop session",
				unitName, binName, binName, binName,
			),
		}
	}
	systemctlBin, err := exec.LookPath("systemctl")
	if err != nil {
		return &HostStartError{
			ExitCode:   4,
			ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
			Message:    "systemctl is unavailable to start user session unit " + unitName + "; use `" + binName + " service start mydesk --spawn` instead",
		}
	}
	sCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if strings.TrimSpace(targetDisplay) != "" {
		envCmd := exec.CommandContext(sCtx, systemctlBin, "--user", "set-environment", "DISPLAY="+strings.TrimSpace(targetDisplay))
		sysfallback.HideSubprocessWindow(envCmd)
		_ = envCmd.Run()
	}
	cmd := exec.CommandContext(sCtx, systemctlBin, "--user", "start", unitName)
	sysfallback.HideSubprocessWindow(cmd)
	if out, cErr := cmd.CombinedOutput(); cErr != nil {
		return &HostStartError{
			ExitCode:   4,
			ReasonCode: "ERR_LAUNCHER_NOT_CONFIGURED",
			Message:    fmt.Sprintf("systemctl --user start %s failed: %s (%v)", unitName, strings.TrimSpace(string(out)), cErr),
		}
	}
	return nil
}

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
