// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file device_studio_adapter.go
 * @brief Shared multi-protocol Device Workbench adapter unifying Android ADB (*adb.Session)
 *        and OpenHarmony HDC (*hdc.Session) across Remote Screen Control, Privileged VFS
 *        File Management, System Telemetry, Live Logcat/HiLog Streaming, APK/HAP App
 *        Management, and Port Forwarding / Process Inspection.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"io"

	"myterm/pkg/adb"
	"myterm/pkg/hdc"
	"myterm/pkg/protocol"
)

// isDeviceURI reports whether rawURI belongs to any FamilyDevice protocol (Android ADB or OpenHarmony HDC).
func isDeviceURI(rawURI string) bool {
	return adb.IsADBURI(rawURI) || hdc.IsHDCURI(rawURI)
}

// isHDCTab reports whether tab targets an OpenHarmony HDC endpoint.
func isHDCTab(tab *TabSession) bool {
	if tab == nil {
		return false
	}
	if hdc.IsHDCURI(tab.RawURI) {
		return true
	}
	_, ok := tab.Session().(*hdc.Session)
	return ok
}

// deviceAccentHexForTab returns Lime (#84cc16) for Android ADB and Sky Blue (#0ea5e9) for OpenHarmony HDC.
func deviceAccentHexForTab(tab *TabSession) string {
	if isHDCTab(tab) {
		return hdcAccentHex
	}
	return adbAccentHex
}

// deviceWorkbenchAdapter abstracts protocol-specific device control, telemetry, log streaming,
// package installation, and port forwarding across Android ADB and OpenHarmony HDC.
type deviceWorkbenchAdapter interface {
	SessionID() string
	IsHDC() bool
	IsConnected() bool
	DeviceDisplayID() string
	VFSSession() protocol.VFSSession
	DefaultDropDir() string
	SupportsRunAs() bool

	// Screen Control
	SetScreenActive(on bool)
	SendNavAction(action string) error
	CaptureSinglePNG(ctx context.Context) ([]byte, error)
	ScreenTargetFPS() int
	SetScreenTargetFPS(fps int)
	ScreenQuality() string
	SetScreenQuality(quality string)
	ScreenLiveStats() (fps float64, kbps float64)

	// Privilege Context
	PrivilegeContext() (mode, pkg string)
	SetPrivilegeContext(mode, pkg string)

	// Studio Telemetry & Power
	QuerySummary(ctx context.Context) (adb.SystemSummary, error)
	Reboot(ctx context.Context, mode string) error

	// Live Device Log Stream (Logcat / HiLog)
	StreamLogs(ctx context.Context, onEntry func(adb.LogcatEntry)) error
	ClearDeviceLogs(ctx context.Context) error

	// Apps (APK / HAP)
	ListApps(ctx context.Context, includeSystem bool) ([]adb.PackageInfo, error)
	InstallPackage(ctx context.Context, r io.Reader, fileName string, grantPerms bool) (string, error)
	StartApp(ctx context.Context, pkg string) error
	ForceStopApp(ctx context.Context, pkg string) error
	ClearAppData(ctx context.Context, pkg string) error
	UninstallApp(ctx context.Context, pkg string) error
	OpenAppReadStream(ctx context.Context, pkg string) (io.ReadCloser, error)

	// Port Rules & Processes
	ListForwards(ctx context.Context) ([]adb.ForwardRule, error)
	AddForward(ctx context.Context, direction, localSpec, remoteSpec string) error
	RemoveForward(ctx context.Context, direction, localSpec, remoteSpec string) error
	ListProcesses(ctx context.Context) ([]adb.ProcessEntry, error)
}

func activeDeviceAdapterForTab(tab *TabSession) deviceWorkbenchAdapter {
	if tab == nil {
		return nil
	}
	switch s := tab.Session().(type) {
	case *adb.Session:
		if s != nil {
			return &adbWorkbenchAdapter{sess: s}
		}
	case *hdc.Session:
		if s != nil {
			return &hdcWorkbenchAdapter{sess: s}
		}
	}
	return nil
}

// --- 1. Android ADB Adapter ---

type adbWorkbenchAdapter struct {
	sess *adb.Session
}

func (a *adbWorkbenchAdapter) SessionID() string               { return a.sess.ID() }
func (a *adbWorkbenchAdapter) IsHDC() bool                     { return false }
func (a *adbWorkbenchAdapter) IsConnected() bool               { return a.sess.State() == protocol.StateConnected }
func (a *adbWorkbenchAdapter) DeviceDisplayID() string         { return a.sess.ResolvedSerial() }
func (a *adbWorkbenchAdapter) VFSSession() protocol.VFSSession { return a.sess }
func (a *adbWorkbenchAdapter) DefaultDropDir() string          { return "/sdcard/Download" }
func (a *adbWorkbenchAdapter) SupportsRunAs() bool             { return true }

func (a *adbWorkbenchAdapter) SetScreenActive(on bool) {
	a.sess.Screen().SetActive(on)
}

func (a *adbWorkbenchAdapter) SendNavAction(action string) error {
	return a.sess.Screen().SendNavAction(action)
}

func (a *adbWorkbenchAdapter) CaptureSinglePNG(ctx context.Context) ([]byte, error) {
	return a.sess.Screen().CaptureSinglePNG(ctx)
}

func (a *adbWorkbenchAdapter) ScreenTargetFPS() int {
	return a.sess.Screen().TargetFPS()
}

func (a *adbWorkbenchAdapter) SetScreenTargetFPS(fps int) {
	a.sess.Screen().SetTargetFPS(fps)
}

func (a *adbWorkbenchAdapter) ScreenQuality() string {
	return a.sess.Screen().Quality()
}

func (a *adbWorkbenchAdapter) SetScreenQuality(quality string) {
	a.sess.Screen().SetQuality(quality)
}

func (a *adbWorkbenchAdapter) ScreenLiveStats() (float64, float64) {
	sc := a.sess.Screen()
	return sc.LiveFPS(), sc.LiveKBps()
}

func (a *adbWorkbenchAdapter) PrivilegeContext() (string, string) {
	return a.sess.PrivilegeContext()
}

func (a *adbWorkbenchAdapter) SetPrivilegeContext(mode, pkg string) {
	a.sess.SetPrivilegeContext(mode, pkg)
}

func (a *adbWorkbenchAdapter) QuerySummary(ctx context.Context) (adb.SystemSummary, error) {
	pMode, rPkg := a.sess.PrivilegeContext()
	return adb.QuerySystemSummary(ctx, a.sess.Backend(), pMode, rPkg)
}

func (a *adbWorkbenchAdapter) Reboot(ctx context.Context, mode string) error {
	return adb.RebootDevice(ctx, a.sess.Backend(), mode)
}

func (a *adbWorkbenchAdapter) StreamLogs(ctx context.Context, onEntry func(adb.LogcatEntry)) error {
	return adb.StreamLogcat(ctx, a.sess.Backend(), "", onEntry)
}

func (a *adbWorkbenchAdapter) ClearDeviceLogs(ctx context.Context) error {
	return adb.ClearLogcat(ctx, a.sess.Backend())
}

func (a *adbWorkbenchAdapter) ListApps(ctx context.Context, includeSystem bool) ([]adb.PackageInfo, error) {
	return adb.ListPackages(ctx, a.sess.Backend(), includeSystem)
}

func (a *adbWorkbenchAdapter) InstallPackage(ctx context.Context, r io.Reader, fileName string, grantPerms bool) (string, error) {
	return adb.InstallAPK(ctx, a.sess.Backend(), r, fileName, grantPerms)
}

func (a *adbWorkbenchAdapter) StartApp(ctx context.Context, pkg string) error {
	return adb.StartPackage(ctx, a.sess.Backend(), pkg)
}

func (a *adbWorkbenchAdapter) ForceStopApp(ctx context.Context, pkg string) error {
	return adb.ForceStopPackage(ctx, a.sess.Backend(), pkg)
}

func (a *adbWorkbenchAdapter) ClearAppData(ctx context.Context, pkg string) error {
	return adb.ClearPackageData(ctx, a.sess.Backend(), pkg)
}

func (a *adbWorkbenchAdapter) UninstallApp(ctx context.Context, pkg string) error {
	return adb.UninstallPackage(ctx, a.sess.Backend(), pkg, false)
}

func (a *adbWorkbenchAdapter) OpenAppReadStream(ctx context.Context, pkg string) (io.ReadCloser, error) {
	remotePath, err := adb.ResolvePackageAPKPath(ctx, a.sess.Backend(), pkg)
	if err != nil {
		return nil, err
	}
	return adb.SyncOpenReader(ctx, a.sess.Backend(), "", "", remotePath, 0)
}

func (a *adbWorkbenchAdapter) ListForwards(ctx context.Context) ([]adb.ForwardRule, error) {
	return a.sess.ListAllForwards(ctx)
}

func (a *adbWorkbenchAdapter) AddForward(ctx context.Context, direction, localSpec, remoteSpec string) error {
	return a.sess.AddPortRule(ctx, direction, localSpec, remoteSpec)
}

func (a *adbWorkbenchAdapter) RemoveForward(ctx context.Context, direction, localSpec, remoteSpec string) error {
	return a.sess.RemovePortRule(ctx, direction, localSpec, remoteSpec)
}

func (a *adbWorkbenchAdapter) ListProcesses(ctx context.Context) ([]adb.ProcessEntry, error) {
	pMode, rPkg := a.sess.PrivilegeContext()
	return adb.ListProcesses(ctx, a.sess.Backend(), pMode, rPkg)
}

// --- 2. OpenHarmony HDC Adapter ---

type hdcWorkbenchAdapter struct {
	sess *hdc.Session
}

func (h *hdcWorkbenchAdapter) SessionID() string               { return h.sess.ID() }
func (h *hdcWorkbenchAdapter) IsHDC() bool                     { return true }
func (h *hdcWorkbenchAdapter) IsConnected() bool               { return h.sess.State() == protocol.StateConnected }
func (h *hdcWorkbenchAdapter) DeviceDisplayID() string         { return h.sess.ResolvedKey() }
func (h *hdcWorkbenchAdapter) VFSSession() protocol.VFSSession { return h.sess }
func (h *hdcWorkbenchAdapter) DefaultDropDir() string          { return "/data/local/tmp" }
func (h *hdcWorkbenchAdapter) SupportsRunAs() bool             { return false }

func (h *hdcWorkbenchAdapter) SetScreenActive(on bool) {
	h.sess.Screen().SetActive(on)
}

func (h *hdcWorkbenchAdapter) SendNavAction(action string) error {
	return h.sess.Screen().SendNavAction(action)
}

func (h *hdcWorkbenchAdapter) CaptureSinglePNG(ctx context.Context) ([]byte, error) {
	return h.sess.Screen().CaptureSinglePNG(ctx)
}

func (h *hdcWorkbenchAdapter) ScreenTargetFPS() int {
	return h.sess.Screen().TargetFPS()
}

func (h *hdcWorkbenchAdapter) SetScreenTargetFPS(fps int) {
	h.sess.Screen().SetTargetFPS(fps)
}

func (h *hdcWorkbenchAdapter) ScreenQuality() string {
	return ""
}

func (h *hdcWorkbenchAdapter) SetScreenQuality(_ string) {}

func (h *hdcWorkbenchAdapter) ScreenLiveStats() (float64, float64) {
	sc := h.sess.Screen()
	return sc.LiveFPS(), sc.LiveKBps()
}

func (h *hdcWorkbenchAdapter) PrivilegeContext() (string, string) {
	if h.sess.PrivilegeMode() == "root" {
		return "root", ""
	}
	return "", ""
}

func (h *hdcWorkbenchAdapter) SetPrivilegeContext(mode, _ string) {
	if mode == "su" || mode == "root" {
		h.sess.SetPrivilegeMode("root")
	} else {
		h.sess.SetPrivilegeMode("")
	}
}

func (h *hdcWorkbenchAdapter) QuerySummary(ctx context.Context) (adb.SystemSummary, error) {
	sum, err := hdc.QuerySystemSummary(ctx, h.sess.Backend(), h.sess.PrivilegeMode())
	if err != nil {
		return adb.SystemSummary{}, err
	}
	verStr := sum.OSFullName
	if sum.APIVersion > 0 && verStr != "" {
		verStr = fmt.Sprintf("%s (API %d)", sum.OSFullName, sum.APIVersion)
	}
	return adb.SystemSummary{
		Serial:         sum.ConnectKey,
		Brand:          sum.Brand,
		Model:          sum.Model,
		DeviceName:     sum.DeviceName,
		AndroidRelease: verStr,
		SDKInt:         0, // formatted directly inside AndroidRelease for OpenHarmony OSFullName
		ABI:            sum.ABI,
		BuildID:        sum.BuildVersion,
		Resolution:     sum.Resolution,
		BatteryLevel:   sum.BatteryLevel,
		BatteryStatus:  sum.BatteryStatus,
		BatteryTempC:   sum.BatteryTempC,
		MemTotalMB:     sum.MemTotalMB,
		MemAvailableMB: sum.MemAvailableMB,
		DataTotalMB:    sum.DataTotalMB,
		DataUsedMB:     sum.DataUsedMB,
		CurrentUID:     sum.CurrentUID,
		SELinuxMode:    sum.SELinuxMode,
		UptimeText:     sum.UptimeText,
		SampledAt:      sum.SampledAt,
	}, nil
}

func (h *hdcWorkbenchAdapter) Reboot(ctx context.Context, mode string) error {
	return hdc.RebootTarget(ctx, h.sess.Backend(), mode)
}

func (h *hdcWorkbenchAdapter) StreamLogs(ctx context.Context, onEntry func(adb.LogcatEntry)) error {
	return hdc.StreamHiLog(ctx, h.sess.Backend(), func(e hdc.HiLogEntry) {
		if onEntry != nil {
			onEntry(adb.LogcatEntry{
				Seq:       e.Seq,
				Timestamp: e.Timestamp,
				PID:       e.PID,
				TID:       e.TID,
				Level:     e.Level,
				Tag:       e.Tag,
				Message:   e.Message,
				Raw:       e.Raw,
			})
		}
	})
}

func (h *hdcWorkbenchAdapter) ClearDeviceLogs(ctx context.Context) error {
	return hdc.ClearHiLog(ctx, h.sess.Backend())
}

func (h *hdcWorkbenchAdapter) ListApps(ctx context.Context, includeSystem bool) ([]adb.PackageInfo, error) {
	bundles, err := hdc.ListBundles(ctx, h.sess.Backend(), includeSystem)
	if err != nil {
		return nil, err
	}
	out := make([]adb.PackageInfo, len(bundles))
	for i, b := range bundles {
		out[i] = adb.PackageInfo{
			PackageName: b.BundleName,
			APKPath:     b.HAPPath,
			IsSystem:    b.IsSystem,
		}
	}
	return out, nil
}

func (h *hdcWorkbenchAdapter) InstallPackage(ctx context.Context, r io.Reader, fileName string, _ bool) (string, error) {
	return hdc.InstallHAP(ctx, h.sess.Backend(), r, fileName)
}

func (h *hdcWorkbenchAdapter) StartApp(ctx context.Context, pkg string) error {
	return hdc.StartBundle(ctx, h.sess.Backend(), pkg)
}

func (h *hdcWorkbenchAdapter) ForceStopApp(ctx context.Context, pkg string) error {
	return hdc.ForceStopBundle(ctx, h.sess.Backend(), pkg)
}

func (h *hdcWorkbenchAdapter) ClearAppData(ctx context.Context, pkg string) error {
	return hdc.ClearBundleData(ctx, h.sess.Backend(), pkg)
}

func (h *hdcWorkbenchAdapter) UninstallApp(ctx context.Context, pkg string) error {
	return hdc.UninstallBundle(ctx, h.sess.Backend(), pkg)
}

func (h *hdcWorkbenchAdapter) OpenAppReadStream(ctx context.Context, pkg string) (io.ReadCloser, error) {
	hapPath, err := hdc.ResolveBundleHAPPath(ctx, h.sess.Backend(), pkg)
	if err != nil {
		return nil, err
	}
	return hdc.VFSOpenReader(ctx, h.sess.Backend(), h.sess.PrivilegeMode(), hapPath, 0)
}

func (h *hdcWorkbenchAdapter) ListForwards(ctx context.Context) ([]adb.ForwardRule, error) {
	rules, err := h.sess.Backend().ListForwards(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]adb.ForwardRule, len(rules))
	for i, r := range rules {
		out[i] = adb.ForwardRule{
			Serial:    r.ConnectKey,
			Local:     r.Local,
			Remote:    r.Remote,
			Direction: r.Direction,
		}
	}
	return out, nil
}

func (h *hdcWorkbenchAdapter) AddForward(ctx context.Context, direction, localSpec, remoteSpec string) error {
	return h.sess.Backend().AddForward(ctx, direction, localSpec, remoteSpec)
}

func (h *hdcWorkbenchAdapter) RemoveForward(ctx context.Context, direction, localSpec, remoteSpec string) error {
	return h.sess.Backend().RemoveForward(ctx, direction, localSpec, remoteSpec)
}

func (h *hdcWorkbenchAdapter) ListProcesses(ctx context.Context) ([]adb.ProcessEntry, error) {
	procs, err := hdc.ListProcesses(ctx, h.sess.Backend(), h.sess.PrivilegeMode())
	if err != nil {
		return nil, err
	}
	out := make([]adb.ProcessEntry, len(procs))
	for i, p := range procs {
		out[i] = adb.ProcessEntry{
			PID:     p.PID,
			User:    p.User,
			CPUPct:  p.CPUPct,
			MemKib:  p.MemKib,
			Command: p.Command,
		}
	}
	return out, nil
}
