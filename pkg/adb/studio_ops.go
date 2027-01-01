// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file studio_ops.go
 * @brief Structured Android device telemetry, live Logcat threadtime streaming,
 *        APK package installation/extraction/lifecycle management, reverse port
 *        forwards, process inspection, and reboot control for ADB Device Studio.
 * @ingroup adb
 */
package adb

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"myterm/pkg/protocol"
)

// SystemSummary captures live hardware, OS, battery, memory, storage, and privilege status of an Android device.
type SystemSummary struct {
	Serial         string
	Brand          string
	Model          string
	DeviceName     string
	AndroidRelease string
	SDKInt         int
	ABI            string
	BuildID        string
	Resolution     string
	Density        string
	BatteryLevel   int
	BatteryStatus  string
	BatteryTempC   float64
	MemTotalMB     int64
	MemAvailableMB int64
	DataTotalMB    int64
	DataUsedMB     int64
	CurrentUID     string
	SELinuxMode    string
	UptimeText     string
	SampledAt      time.Time
}

// LogcatEntry represents a parsed threadtime logcat event ("MM-DD HH:MM:SS.mmm PID TID LEVEL TAG: MSG").
type LogcatEntry struct {
	Seq       uint64
	Timestamp string
	PID       string
	TID       string
	Level     string // "V", "D", "I", "W", "E", "F"
	Tag       string
	Message   string
	Raw       string
}

// PackageInfo describes an installed Android application package.
type PackageInfo struct {
	PackageName string
	APKPath     string
	IsSystem    bool
}

// ProcessEntry describes a running Android process.
type ProcessEntry struct {
	PID     int
	User    string
	CPUPct  string
	MemKib  int64
	Command string
}

// QuerySystemSummary collects device properties, battery health, RAM, storage, display, and SELinux state
// in a single batched shell invocation so background auto-refresh causes minimal device overhead.
func QuerySystemSummary(ctx context.Context, backend TransportBackend, privMode, runAsPkg string) (SystemSummary, error) {
	script := strings.Join([]string{
		"echo '===PROPS==='",
		"getprop ro.product.brand",
		"getprop ro.product.model",
		"getprop ro.product.device",
		"getprop ro.build.version.release",
		"getprop ro.build.version.sdk",
		"getprop ro.product.cpu.abi",
		"getprop ro.build.display.id",
		"echo '===DISP==='",
		"wm size 2>/dev/null | tail -n 1",
		"wm density 2>/dev/null | tail -n 1",
		"echo '===BATT==='",
		"dumpsys battery 2>/dev/null",
		"echo '===MEM==='",
		"grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null",
		"echo '===DF==='",
		"df -k /data 2>/dev/null | tail -n 1",
		"echo '===SEC==='",
		"id 2>/dev/null",
		"getenforce 2>/dev/null",
		"uptime 2>/dev/null",
	}, "; ")

	out, _, err := ExecShell(ctx, backend, privMode, runAsPkg, script)
	if err != nil {
		return SystemSummary{}, err
	}

	sum := SystemSummary{
		Serial:    backend.ResolvedSerial(),
		SampledAt: time.Now(),
	}

	section := ""
	propIdx := 0
	dispIdx := 0
	secIdx := 0

	for _, rawLn := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		ln := strings.TrimSpace(rawLn)
		switch ln {
		case "===PROPS===":
			section = "props"
			propIdx = 0
			continue
		case "===DISP===":
			section = "disp"
			dispIdx = 0
			continue
		case "===BATT===":
			section = "batt"
			continue
		case "===MEM===":
			section = "mem"
			continue
		case "===DF===":
			section = "df"
			continue
		case "===SEC===":
			section = "sec"
			secIdx = 0
			continue
		}

		switch section {
		case "props":
			switch propIdx {
			case 0:
				sum.Brand = ln
			case 1:
				sum.Model = ln
			case 2:
				sum.DeviceName = ln
			case 3:
				sum.AndroidRelease = ln
			case 4:
				sum.SDKInt, _ = strconv.Atoi(ln)
			case 5:
				sum.ABI = ln
			case 6:
				sum.BuildID = ln
			}
			propIdx++

		case "disp":
			if dispIdx == 0 && ln != "" {
				if idx := strings.LastIndex(ln, ":"); idx >= 0 {
					sum.Resolution = strings.TrimSpace(ln[idx+1:])
				} else {
					sum.Resolution = ln
				}
			} else if dispIdx == 1 && ln != "" {
				if idx := strings.LastIndex(ln, ":"); idx >= 0 {
					sum.Density = strings.TrimSpace(ln[idx+1:]) + " dpi"
				} else {
					sum.Density = ln
				}
			}
			dispIdx++

		case "batt":
			if idx := strings.IndexByte(ln, ':'); idx > 0 {
				k := strings.ToLower(strings.TrimSpace(ln[:idx]))
				v := strings.TrimSpace(ln[idx+1:])
				switch k {
				case "level":
					sum.BatteryLevel, _ = strconv.Atoi(v)
				case "temperature":
					if t10, tErr := strconv.Atoi(v); tErr == nil {
						sum.BatteryTempC = float64(t10) / 10.0
					}
				case "status":
					switch v {
					case "2":
						sum.BatteryStatus = "Charging"
					case "3":
						sum.BatteryStatus = "Discharging"
					case "4":
						sum.BatteryStatus = "Not charging"
					case "5":
						sum.BatteryStatus = "Full"
					default:
						sum.BatteryStatus = v
					}
				}
			}

		case "mem":
			fields := strings.Fields(ln)
			if len(fields) >= 2 {
				kb, _ := strconv.ParseInt(fields[1], 10, 64)
				if strings.HasPrefix(fields[0], "MemTotal") {
					sum.MemTotalMB = kb / 1024
				} else if strings.HasPrefix(fields[0], "MemAvailable") {
					sum.MemAvailableMB = kb / 1024
				}
			}

		case "df":
			fields := strings.Fields(ln)
			if len(fields) >= 4 {
				// Filesystem 1K-blocks Used Available Use% Mounted
				totKB, _ := strconv.ParseInt(fields[1], 10, 64)
				usedKB, _ := strconv.ParseInt(fields[2], 10, 64)
				if totKB > 0 {
					sum.DataTotalMB = totKB / 1024
					sum.DataUsedMB = usedKB / 1024
				}
			}

		case "sec":
			switch secIdx {
			case 0:
				sum.CurrentUID = ln
			case 1:
				sum.SELinuxMode = ln
			case 2:
				sum.UptimeText = ln
			}
			secIdx++
		}
	}
	return sum, nil
}

// StreamLogcat opens a continuous logcat -v threadtime stream and emits parsed LogcatEntry records until ctx is canceled.
func StreamLogcat(ctx context.Context, backend TransportBackend, bufferName string, onEntry func(LogcatEntry)) error {
	cmd := "logcat -v threadtime"
	if b := strings.TrimSpace(bufferName); b != "" && b != "default" {
		cmd += " -b " + ShellQuote(b)
	}
	st, err := backend.OpenService(ctx, "exec:"+cmd)
	if err != nil {
		st, err = backend.OpenService(ctx, "shell:"+cmd)
		if err != nil {
			return err
		}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = st.Close()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		_ = st.Close()
	}()

	var seq uint64
	sc := bufio.NewScanner(st)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "--------- beginning of ") {
			continue
		}
		seq++
		ent := ParseLogcatThreadtimeLine(seq, line)
		if onEntry != nil {
			onEntry(ent)
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return sc.Err()
}

// ParseLogcatThreadtimeLine parses "MM-DD HH:MM:SS.mmm  PID  TID L TAG: MESSAGE".
func ParseLogcatThreadtimeLine(seq uint64, line string) LogcatEntry {
	ent := LogcatEntry{
		Seq:   seq,
		Level: "I",
		Raw:   line,
	}
	fields := strings.Fields(line)
	if len(fields) >= 6 && len(fields[0]) == 5 && fields[0][2] == '-' && len(fields[4]) == 1 {
		lvl := fields[4]
		switch lvl {
		case "V", "D", "I", "W", "E", "F", "S":
			ent.Timestamp = fields[0] + " " + fields[1]
			ent.PID = fields[2]
			ent.TID = fields[3]
			ent.Level = lvl
			// Locate level token after TID to preserve whitespace inside Tag & Message.
			rest := line
			for tokIdx := 0; tokIdx < 5; tokIdx++ {
				rest = strings.TrimLeft(rest, " \t")
				sp := strings.IndexAny(rest, " \t")
				if sp < 0 {
					rest = ""
					break
				}
				rest = rest[sp:]
			}
			rest = strings.TrimLeft(rest, " \t")
			if colon := strings.IndexByte(rest, ':'); colon >= 0 {
				ent.Tag = strings.TrimSpace(rest[:colon])
				ent.Message = strings.TrimPrefix(rest[colon+1:], " ")
			} else {
				ent.Message = rest
			}
			return ent
		}
	}
	ent.Message = line
	return ent
}

// ClearLogcat clears the device logcat ring buffers (logcat -c).
func ClearLogcat(ctx context.Context, backend TransportBackend) error {
	_, _, err := ExecShell(ctx, backend, "", "", "logcat -c")
	return err
}

// ListPackages enumerates installed Android packages (user-only by default, or all when includeSystem is true).
func ListPackages(ctx context.Context, backend TransportBackend, includeSystem bool) ([]PackageInfo, error) {
	// Query third-party first so we accurately mark IsSystem when includeSystem is true.
	out3, _, err := ExecShell(ctx, backend, "", "", "pm list packages -f -3")
	if err != nil {
		return nil, err
	}
	userPkgs := parsePackageLines(string(out3), false)
	if !includeSystem {
		sort.Slice(userPkgs, func(i, j int) bool { return userPkgs[i].PackageName < userPkgs[j].PackageName })
		return userPkgs, nil
	}
	userSet := make(map[string]bool, len(userPkgs))
	for _, p := range userPkgs {
		userSet[p.PackageName] = true
	}
	outAll, _, err := ExecShell(ctx, backend, "", "", "pm list packages -f")
	if err != nil {
		return userPkgs, nil
	}
	allPkgs := parsePackageLines(string(outAll), true)
	for i := range allPkgs {
		if userSet[allPkgs[i].PackageName] {
			allPkgs[i].IsSystem = false
		}
	}
	sort.Slice(allPkgs, func(i, j int) bool { return allPkgs[i].PackageName < allPkgs[j].PackageName })
	return allPkgs, nil
}

func parsePackageLines(raw string, defaultSystem bool) []PackageInfo {
	var list []PackageInfo
	for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		if !strings.HasPrefix(ln, "package:") {
			continue
		}
		body := strings.TrimPrefix(ln, "package:")
		// Format: /data/app/.../base.apk=com.example.app  OR  com.example.app
		if eq := strings.LastIndexByte(body, '='); eq > 0 {
			list = append(list, PackageInfo{
				PackageName: strings.TrimSpace(body[eq+1:]),
				APKPath:     strings.TrimSpace(body[:eq]),
				IsSystem:    defaultSystem,
			})
		} else if body != "" {
			list = append(list, PackageInfo{
				PackageName: body,
				IsSystem:    defaultSystem,
			})
		}
	}
	return list
}

// InstallAPK uploads an APK via ADB SYNC to /data/local/tmp and installs it via pm install -r [-g],
// removing the temporary staged file automatically.
func InstallAPK(ctx context.Context, backend TransportBackend, r io.Reader, fileName string, grantPerms bool) (string, error) {
	base := path.Base(strings.ReplaceAll(fileName, "\\", "/"))
	if base == "" || base == "." || base == "/" {
		base = "install.apk"
	}
	var safe strings.Builder
	for _, ch := range base {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			safe.WriteRune(ch)
		} else {
			safe.WriteByte('_')
		}
	}
	stagePath := fmt.Sprintf("/data/local/tmp/myterm_%d_%s", time.Now().UnixNano(), safe.String())

	w, err := SyncOpenWriter(ctx, backend, "", "", stagePath, protocol.WriteOptions{Perm: 0o644, Overwrite: true})
	if err != nil {
		return "", fmt.Errorf("adb: stage APK upload failed: %w", err)
	}
	if _, err := io.Copy(w, r); err != nil {
		_ = w.Close()
		_, _, _ = ExecShell(context.Background(), backend, "", "", "rm -f "+ShellQuote(stagePath))
		return "", fmt.Errorf("adb: write APK stream failed: %w", err)
	}
	if err := w.Close(); err != nil {
		_, _, _ = ExecShell(context.Background(), backend, "", "", "rm -f "+ShellQuote(stagePath))
		return "", fmt.Errorf("adb: commit staged APK failed: %w", err)
	}
	defer func() {
		_, _, _ = ExecShell(context.Background(), backend, "", "", "rm -f "+ShellQuote(stagePath))
	}()

	flags := "-r"
	if grantPerms {
		flags = "-r -g"
	}
	out, code, err := ExecShell(ctx, backend, "", "", fmt.Sprintf("pm install %s %s", flags, ShellQuote(stagePath)))
	msg := strings.TrimSpace(string(out))
	if err != nil {
		return msg, err
	}
	if code != 0 || (!strings.Contains(strings.ToLower(msg), "success") && strings.Contains(strings.ToLower(msg), "failure")) {
		if msg == "" {
			msg = fmt.Sprintf("pm install exited with %d", code)
		}
		return msg, fmt.Errorf("adb: %s", msg)
	}
	return msg, nil
}

// UninstallPackage removes an installed Android package (optionally retaining app data with -k).
func UninstallPackage(ctx context.Context, backend TransportBackend, pkg string, keepData bool) error {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return errors.New("adb: package name is required")
	}
	cmd := "pm uninstall "
	if keepData {
		cmd += "-k "
	}
	cmd += ShellQuote(pkg)
	out, code, err := ExecShell(ctx, backend, "", "", cmd)
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(string(out))
	if code != 0 || strings.Contains(strings.ToLower(msg), "failure") {
		return fmt.Errorf("adb: uninstall %s: %s", pkg, msg)
	}
	return nil
}

// StartPackage launches the main launcher activity of pkg.
func StartPackage(ctx context.Context, backend TransportBackend, pkg string) error {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return errors.New("adb: package name is required")
	}
	cmd := fmt.Sprintf("monkey -p %s -c android.intent.category.LAUNCHER 1", ShellQuote(pkg))
	out, code, err := ExecShell(ctx, backend, "", "", cmd)
	if err != nil {
		return err
	}
	if code != 0 || strings.Contains(strings.ToLower(string(out)), "no activities found") {
		return fmt.Errorf("adb: launch %s failed: %s", pkg, strings.TrimSpace(string(out)))
	}
	return nil
}

// ForceStopPackage terminates all processes belonging to pkg (am force-stop).
func ForceStopPackage(ctx context.Context, backend TransportBackend, pkg string) error {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return errors.New("adb: package name is required")
	}
	out, code, err := ExecShell(ctx, backend, "", "", "am force-stop "+ShellQuote(pkg))
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("adb: force-stop %s: %s", pkg, strings.TrimSpace(string(out)))
	}
	return nil
}

// ClearPackageData wipes user data and caches of pkg (pm clear).
func ClearPackageData(ctx context.Context, backend TransportBackend, pkg string) error {
	pkg = strings.TrimSpace(pkg)
	if pkg == "" {
		return errors.New("adb: package name is required")
	}
	out, code, err := ExecShell(ctx, backend, "", "", "pm clear "+ShellQuote(pkg))
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(string(out))
	if code != 0 || !strings.Contains(strings.ToLower(msg), "success") {
		return fmt.Errorf("adb: clear %s: %s", pkg, msg)
	}
	return nil
}

// ResolvePackageAPKPath queries `pm path <pkg>` and returns the primary base.apk path on device.
func ResolvePackageAPKPath(ctx context.Context, backend TransportBackend, pkg string) (string, error) {
	out, _, err := ExecShell(ctx, backend, "", "", "pm path "+ShellQuote(strings.TrimSpace(pkg)))
	if err != nil {
		return "", err
	}
	for _, ln := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "package:") {
			p := strings.TrimSpace(strings.TrimPrefix(ln, "package:"))
			if p != "" {
				return p, nil
			}
		}
	}
	return "", fmt.Errorf("adb: APK path not found for %s", pkg)
}

// ListReverseForwards lists active device->host reverse rules via the adbd reverse:list-forward service.
func ListReverseForwards(ctx context.Context, backend TransportBackend) ([]ForwardRule, error) {
	st, err := backend.OpenService(ctx, "reverse:list-forward")
	if err != nil {
		return nil, err
	}
	defer st.Close()
	if err := ReadSmartStatus(st); err != nil {
		return nil, err
	}
	body, err := ReadSmartString(st)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var out []ForwardRule
	for _, ln := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		fields := strings.Fields(strings.TrimSpace(ln))
		if len(fields) >= 3 {
			out = append(out, ForwardRule{
				Serial:    backend.ResolvedSerial(),
				Remote:    fields[1],
				Local:     fields[2],
				Direction: "reverse",
			})
		}
	}
	return out, nil
}

// AddReverseForward configures a device->host reverse port forward rule (`reverse:forward:<remote>;<local>`).
func AddReverseForward(ctx context.Context, backend TransportBackend, remoteSpec, localSpec string) error {
	svc := fmt.Sprintf("reverse:forward:%s;%s", strings.TrimSpace(remoteSpec), strings.TrimSpace(localSpec))
	st, err := backend.OpenService(ctx, svc)
	if err != nil {
		return err
	}
	defer st.Close()
	return ReadSmartStatus(st)
}

// RemoveReverseForward deletes a device->host reverse port forward rule (`reverse:killforward:<remote>`).
func RemoveReverseForward(ctx context.Context, backend TransportBackend, remoteSpec string) error {
	svc := "reverse:killforward:" + strings.TrimSpace(remoteSpec)
	st, err := backend.OpenService(ctx, svc)
	if err != nil {
		return err
	}
	defer st.Close()
	return ReadSmartStatus(st)
}

// ListProcesses queries running processes on the Android device.
func ListProcesses(ctx context.Context, backend TransportBackend, privMode, runAsPkg string) ([]ProcessEntry, error) {
	out, _, err := ExecShell(ctx, backend, privMode, runAsPkg, "ps -A -o PID,USER,%CPU,RSS,ARGS 2>/dev/null || ps")
	if err != nil {
		return nil, err
	}
	var list []ProcessEntry
	lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	for i, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || (i == 0 && strings.Contains(strings.ToUpper(ln), "PID")) {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 4 {
			continue
		}
		pid, pErr := strconv.Atoi(fields[0])
		if pErr != nil {
			// Legacy Android ps: USER PID PPID VSIZE RSS WCHAN PC NAME
			if len(fields) >= 8 {
				if pid2, pErr2 := strconv.Atoi(fields[1]); pErr2 == nil {
					rss, _ := strconv.ParseInt(fields[4], 10, 64)
					list = append(list, ProcessEntry{
						PID:     pid2,
						User:    fields[0],
						CPUPct:  "-",
						MemKib:  rss,
						Command: strings.Join(fields[7:], " "),
					})
				}
			}
			continue
		}
		rss, _ := strconv.ParseInt(fields[3], 10, 64)
		cmd := fields[len(fields)-1]
		if len(fields) >= 5 {
			cmd = strings.Join(fields[4:], " ")
		}
		list = append(list, ProcessEntry{
			PID:     pid,
			User:    fields[1],
			CPUPct:  fields[2],
			MemKib:  rss,
			Command: cmd,
		})
	}
	return list, nil
}

// RebootDevice triggers an Android device reboot into "", "recovery", or "bootloader".
func RebootDevice(ctx context.Context, backend TransportBackend, target string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "system" || target == "normal" {
		target = ""
	}
	st, err := backend.OpenService(ctx, "reboot:"+target)
	if err != nil {
		return err
	}
	_ = st.Close()
	return nil
}
