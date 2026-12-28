// Copyright (c) 2026 scriptk1d. MIT AND LicenseRef-MITNC-1.0.

package autostart

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type memWinRegistry struct {
	vals map[string]string
}

func (m *memWinRegistry) GetRunValue(name string) (string, bool, error) {
	v, ok := m.vals[name]
	return v, ok, nil
}

func (m *memWinRegistry) SetRunValue(name string, command string) error {
	if m.vals == nil {
		m.vals = make(map[string]string)
	}
	m.vals[name] = command
	return nil
}

func (m *memWinRegistry) DeleteRunValue(name string) error {
	delete(m.vals, name)
	return nil
}

func TestCrossPlatformAutostartWindowsMacOSAndLinux(t *testing.T) {
	// 1. Linux XDG Autostart (.desktop)
	linuxDir := t.TempDir()
	linuxCfg := Config{
		GOOS:           "linux",
		ExecutablePath: "/opt/my term/myterm",
		BaseDir:        linuxDir,
	}
	if on, err := IsEnabledWithConfig(linuxCfg); err != nil || on {
		t.Fatalf("expected Linux autostart initially false, got on=%v err=%v", on, err)
	}
	if err := SetEnabledWithConfig(true, linuxCfg); err != nil {
		t.Fatalf("SetEnabledWithConfig Linux true: %v", err)
	}
	if on, err := IsEnabledWithConfig(linuxCfg); err != nil || !on {
		t.Fatalf("expected Linux autostart enabled, got on=%v err=%v", on, err)
	}
	desktopBytes, err := os.ReadFile(filepath.Join(linuxDir, LinuxDesktopFile))
	if err != nil {
		t.Fatalf("read myterm.desktop: %v", err)
	}
	desktopStr := string(desktopBytes)
	if !strings.Contains(desktopStr, `Exec="/opt/my term/myterm" --autostart`) || !strings.Contains(desktopStr, "X-GNOME-Autostart-enabled=true") {
		t.Fatalf("unexpected Linux desktop file:\n%s", desktopStr)
	}
	if err := SetEnabledWithConfig(false, linuxCfg); err != nil {
		t.Fatalf("SetEnabledWithConfig Linux false: %v", err)
	}
	if on, _ := IsEnabledWithConfig(linuxCfg); on {
		t.Fatal("expected Linux autostart disabled after removal")
	}

	// 2. macOS LaunchAgent (.plist)
	macDir := t.TempDir()
	macCfg := Config{
		GOOS:           "darwin",
		ExecutablePath: "/Applications/myterm.app/Contents/MacOS/myterm",
		BaseDir:        macDir,
	}
	if err := SetEnabledWithConfig(true, macCfg); err != nil {
		t.Fatalf("SetEnabledWithConfig macOS true: %v", err)
	}
	if on, err := IsEnabledWithConfig(macCfg); err != nil || !on {
		t.Fatalf("expected macOS autostart enabled, got on=%v err=%v", on, err)
	}
	plistBytes, err := os.ReadFile(filepath.Join(macDir, MacOSPlistFile))
	if err != nil {
		t.Fatalf("read macOS plist: %v", err)
	}
	plistStr := string(plistBytes)
	if !strings.Contains(plistStr, "<string>com.scriptk1d.myterm</string>") ||
		!strings.Contains(plistStr, "<string>/Applications/myterm.app/Contents/MacOS/myterm</string>") ||
		!strings.Contains(plistStr, "<key>RunAtLoad</key>") {
		t.Fatalf("unexpected macOS LaunchAgent plist:\n%s", plistStr)
	}
	if err := SetEnabledWithConfig(false, macCfg); err != nil {
		t.Fatalf("SetEnabledWithConfig macOS false: %v", err)
	}
	if on, _ := IsEnabledWithConfig(macCfg); on {
		t.Fatal("expected macOS autostart disabled after removal")
	}

	// 3. Windows HKCU\Software\Microsoft\Windows\CurrentVersion\Run
	winReg := &memWinRegistry{}
	winCfg := Config{
		GOOS:           "windows",
		ExecutablePath: `C:\Program Files\myterm\myterm.exe`,
		WinRegistry:    winReg,
	}
	if on, err := IsEnabledWithConfig(winCfg); err != nil || on {
		t.Fatalf("expected Windows autostart initially false, got on=%v err=%v", on, err)
	}
	if err := SetEnabledWithConfig(true, winCfg); err != nil {
		t.Fatalf("SetEnabledWithConfig Windows true: %v", err)
	}
	if on, err := IsEnabledWithConfig(winCfg); err != nil || !on {
		t.Fatalf("expected Windows autostart enabled, got on=%v err=%v", on, err)
	}
	if gotCmd := winReg.vals[WindowsRunValue]; gotCmd != `"C:\Program Files\myterm\myterm.exe" --autostart` {
		t.Fatalf("unexpected Windows Run value: %q", gotCmd)
	}
	if err := SetEnabledWithConfig(false, winCfg); err != nil {
		t.Fatalf("SetEnabledWithConfig Windows false: %v", err)
	}
	if on, _ := IsEnabledWithConfig(winCfg); on {
		t.Fatal("expected Windows autostart disabled after DeleteRunValue")
	}
}
