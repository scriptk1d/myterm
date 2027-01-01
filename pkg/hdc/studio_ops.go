// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file studio_ops.go
 * @brief Structured OpenHarmony / HarmonyOS device telemetry (param get / hidumper),
 *        live HiLog streaming, HAP/HSP bundle installation & lifecycle management (bm / aa),
 *        process inspection, and target boot mode control for the shared Device Studio.
 * @ingroup hdc
 */
package hdc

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

// SystemSummary captures hardware, OpenHarmony OS/API version, battery, RAM, storage, and security context.
type SystemSummary struct {
	ConnectKey     string
	Brand          string
	Model          string
	DeviceName     string
	OSFullName     string
	APIVersion     int
	ABI            string
	BuildVersion   string
	Resolution     string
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

// HiLogEntry represents a parsed OpenHarmony hilog line ("MM-DD HH:MM:SS.mmm PID TID LEVEL DOMAIN/TAG: MSG").
type HiLogEntry struct {
	Seq       uint64
	Timestamp string
	PID       string
	TID       string
	Level     string // "D", "I", "W", "E", "F"
	Tag       string // e.g. "C01300/AbilityMgr" or "A00010/OHOSDemo"
	Message   string
	Raw       string
}

// BundleInfo describes an installed OpenHarmony application bundle (.hap).
type BundleInfo struct {
	BundleName  string
	HAPPath     string
	MainAbility string
	IsSystem    bool
}

// ProcessEntry describes a running OpenHarmony process.
type ProcessEntry struct {
	PID     int
	User    string
	CPUPct  string
	MemKib  int64
	Command string
}

// QuerySystemSummary collects OpenHarmony system parameters, battery, RAM, /data storage, and identity in one batched command.
func QuerySystemSummary(ctx context.Context, backend TransportBackend, privMode string) (SystemSummary, error) {
	script := strings.Join([]string{
		"echo '===OHPROPS==='",
		"param get const.product.brand 2>/dev/null",
		"param get const.product.model 2>/dev/null",
		"param get const.product.name 2>/dev/null",
		"param get const.ohos.fullname 2>/dev/null",
		"param get const.ohos.apiversion 2>/dev/null",
		"param get const.product.cpu.abilist 2>/dev/null",
		"param get const.product.software.version 2>/dev/null",
		"echo '===OHDISP==='",
		"hidumper -s RenderService -a screen 2>/dev/null | grep -iE 'physical|activeMode|size' | head -n 1",
		"echo '===OHBATT==='",
		"hidumper -s 3302 -a -i 2>/dev/null || cat /sys/class/power_supply/*/capacity 2>/dev/null",
		"echo '===OHMEM==='",
		"grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null",
		"echo '===OHDF==='",
		"df -k /data 2>/dev/null | tail -n 1",
		"echo '===OHSEC==='",
		"id 2>/dev/null",
		"getenforce 2>/dev/null",
		"uptime 2>/dev/null",
	}, "; ")

	out, err := backend.ExecCommand(ctx, privMode, script)
	if err != nil {
		return SystemSummary{}, err
	}

	sum := SystemSummary{
		ConnectKey: backend.ResolvedKey(),
		SampledAt:  time.Now(),
	}

	section := ""
	propIdx := 0
	secIdx := 0
	cleanParam := func(s string) string {
		s = strings.TrimSpace(s)
		if strings.Contains(strings.ToLower(s), "get param") && strings.Contains(strings.ToLower(s), "fail") {
			return ""
		}
		return s
	}

	for _, rawLn := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		ln := strings.TrimSpace(rawLn)
		switch ln {
		case "===OHPROPS===":
			section, propIdx = "props", 0
			continue
		case "===OHDISP===":
			section = "disp"
			continue
		case "===OHBATT===":
			section = "batt"
			continue
		case "===OHMEM===":
			section = "mem"
			continue
		case "===OHDF===":
			section = "df"
			continue
		case "===OHSEC===":
			section, secIdx = "sec", 0
			continue
		}

		switch section {
		case "props":
			val := cleanParam(ln)
			switch propIdx {
			case 0:
				sum.Brand = val
			case 1:
				sum.Model = val
			case 2:
				sum.DeviceName = val
			case 3:
				sum.OSFullName = val
			case 4:
				sum.APIVersion, _ = strconv.Atoi(val)
			case 5:
				sum.ABI = val
			case 6:
				sum.BuildVersion = val
			}
			propIdx++

		case "disp":
			if ln != "" && sum.Resolution == "" {
				if idx := strings.LastIndex(ln, ":"); idx >= 0 {
					sum.Resolution = strings.TrimSpace(ln[idx+1:])
				} else {
					sum.Resolution = ln
				}
			}

		case "batt":
			if idx := strings.IndexByte(ln, ':'); idx > 0 {
				k := strings.ToLower(strings.TrimSpace(ln[:idx]))
				v := strings.TrimSpace(ln[idx+1:])
				switch k {
				case "capacity", "level":
					sum.BatteryLevel, _ = strconv.Atoi(v)
				case "temperature":
					if t10, tErr := strconv.Atoi(v); tErr == nil {
						if t10 > 100 {
							sum.BatteryTempC = float64(t10) / 10.0
						} else {
							sum.BatteryTempC = float64(t10)
						}
					}
				case "charging status", "status":
					sum.BatteryStatus = v
				}
			} else if n, nErr := strconv.Atoi(ln); nErr == nil && n >= 0 && n <= 100 && sum.BatteryLevel == 0 {
				sum.BatteryLevel = n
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

// StreamHiLog opens a continuous `hilog` channel and emits parsed HiLogEntry records until ctx is canceled.
func StreamHiLog(ctx context.Context, backend TransportBackend, onEntry func(HiLogEntry)) error {
	st, err := backend.OpenChannelStream(ctx, "hilog")
	if err != nil {
		st, err = backend.OpenChannelStream(ctx, "shell hilog")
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
		if strings.TrimSpace(line) == "" {
			continue
		}
		seq++
		if onEntry != nil {
			onEntry(ParseHiLogLine(seq, line))
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return sc.Err()
}

// ParseHiLogLine parses "MM-DD HH:MM:SS.mmm  PID  TID L DOMAIN/TAG: MESSAGE".
func ParseHiLogLine(seq uint64, line string) HiLogEntry {
	ent := HiLogEntry{
		Seq:   seq,
		Level: "I",
		Raw:   line,
	}
	fields := strings.Fields(line)
	if len(fields) >= 6 && len(fields[0]) == 5 && fields[0][2] == '-' && len(fields[4]) == 1 {
		lvl := fields[4]
		switch lvl {
		case "D", "I", "W", "E", "F":
			ent.Timestamp = fields[0] + " " + fields[1]
			ent.PID = fields[2]
			ent.TID = fields[3]
			ent.Level = lvl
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

// ClearHiLog clears the OpenHarmony device hilog ring buffer (`hilog -r`).
func ClearHiLog(ctx context.Context, backend TransportBackend) error {
	_, err := backend.ExecCommand(ctx, "", "hilog -r")
	return err
}

// ListBundles queries installed OpenHarmony application bundles via `bm dump -a`.
func ListBundles(ctx context.Context, backend TransportBackend, includeSystem bool) ([]BundleInfo, error) {
	out, err := backend.ExecCommand(ctx, "", "bm dump -a")
	if err != nil {
		return nil, err
	}
	var list []BundleInfo
	for _, rawLn := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		ln := strings.TrimSpace(rawLn)
		if ln == "" || strings.HasSuffix(ln, ":") || strings.HasPrefix(strings.ToLower(ln), "id:") {
			continue
		}
		// Lines may be "com.ohos.demo" or "\tcom.ohos.demo|/data/app/.../entry.hap|user"
		parts := strings.Split(ln, "|")
		bName := strings.TrimSpace(parts[0])
		if bName == "" || strings.ContainsAny(bName, " \t") {
			continue
		}
		isSys := strings.HasPrefix(bName, "com.ohos.") && !strings.HasSuffix(bName, ".demo")
		hapPath := ""
		ability := "EntryAbility"
		if len(parts) >= 2 {
			hapPath = strings.TrimSpace(parts[1])
		}
		if len(parts) >= 3 {
			isSys = strings.EqualFold(strings.TrimSpace(parts[2]), "system")
		}
		if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
			ability = strings.TrimSpace(parts[3])
		}
		if !includeSystem && isSys {
			continue
		}
		list = append(list, BundleInfo{
			BundleName:  bName,
			HAPPath:     hapPath,
			MainAbility: ability,
			IsSystem:    isSys,
		})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].BundleName < list[j].BundleName })
	return list, nil
}

// InstallHAP uploads a .hap or .hsp bundle to /data/local/tmp and installs it via `bm install -p <path> -r`.
func InstallHAP(ctx context.Context, backend TransportBackend, r io.Reader, fileName string) (string, error) {
	base := path.Base(strings.ReplaceAll(fileName, "\\", "/"))
	if base == "" || base == "." || base == "/" {
		base = "entry.hap"
	}
	var safe strings.Builder
	for _, ch := range base {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-' {
			safe.WriteRune(ch)
		} else {
			safe.WriteByte('_')
		}
	}
	stageDir := fmt.Sprintf("/data/local/tmp/myterm_hap_%d", time.Now().UnixNano())
	stagePath := path.Join(stageDir, safe.String())

	w, err := VFSOpenWriter(ctx, backend, "", stagePath, protocol.WriteOptions{Perm: 0o644, Overwrite: true})
	if err != nil {
		return "", fmt.Errorf("hdc: stage HAP upload failed: %w", err)
	}
	if _, err := io.Copy(w, r); err != nil {
		_ = w.Close()
		_, _ = backend.ExecCommand(context.Background(), "", "rm -rf "+ShellQuote(stageDir))
		return "", fmt.Errorf("hdc: write HAP stream failed: %w", err)
	}
	if err := w.Close(); err != nil {
		_, _ = backend.ExecCommand(context.Background(), "", "rm -rf "+ShellQuote(stageDir))
		return "", fmt.Errorf("hdc: commit staged HAP failed: %w", err)
	}
	defer func() {
		_, _ = backend.ExecCommand(context.Background(), "", "rm -rf "+ShellQuote(stageDir))
	}()

	out, err := backend.ExecCommand(ctx, "", fmt.Sprintf("bm install -p %s -r", ShellQuote(stagePath)))
	msg := strings.TrimSpace(string(out))
	if err != nil {
		return msg, err
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "error:") || strings.Contains(lower, "fail") {
		return msg, fmt.Errorf("hdc: %s", msg)
	}
	return msg, nil
}

// UninstallBundle removes an OpenHarmony bundle via `bm uninstall -n <bundleName>`.
func UninstallBundle(ctx context.Context, backend TransportBackend, bundleName string) error {
	bundleName = strings.TrimSpace(bundleName)
	if bundleName == "" {
		return errors.New("hdc: bundle name is required")
	}
	out, err := backend.ExecCommand(ctx, "", "bm uninstall -n "+ShellQuote(bundleName))
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(string(out))
	if strings.Contains(strings.ToLower(msg), "error:") || strings.Contains(strings.ToLower(msg), "fail") {
		return fmt.Errorf("hdc: uninstall %s: %s", bundleName, msg)
	}
	return nil
}

// StartBundle launches the default EntryAbility of bundleName via `aa start -b <bundle> -a EntryAbility`.
func StartBundle(ctx context.Context, backend TransportBackend, bundleName string) error {
	bundleName = strings.TrimSpace(bundleName)
	if bundleName == "" {
		return errors.New("hdc: bundle name is required")
	}
	cmd := fmt.Sprintf("aa start -b %s -a EntryAbility", ShellQuote(bundleName))
	out, err := backend.ExecCommand(ctx, "", cmd)
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(string(out))
	if strings.Contains(strings.ToLower(msg), "error:") || strings.Contains(strings.ToLower(msg), "failed") {
		return fmt.Errorf("hdc: start %s: %s", bundleName, msg)
	}
	return nil
}

// ForceStopBundle stops all processes of bundleName (`aa force-stop <bundle>`).
func ForceStopBundle(ctx context.Context, backend TransportBackend, bundleName string) error {
	bundleName = strings.TrimSpace(bundleName)
	if bundleName == "" {
		return errors.New("hdc: bundle name is required")
	}
	out, err := backend.ExecCommand(ctx, "", "aa force-stop "+ShellQuote(bundleName))
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(string(out))
	if strings.Contains(strings.ToLower(msg), "error:") || strings.Contains(strings.ToLower(msg), "failed") {
		return fmt.Errorf("hdc: force-stop %s: %s", bundleName, msg)
	}
	return nil
}

// ClearBundleData wipes cache and user data of bundleName (`bm clean -n <bundle> -c` & `-d`).
func ClearBundleData(ctx context.Context, backend TransportBackend, bundleName string) error {
	bundleName = strings.TrimSpace(bundleName)
	if bundleName == "" {
		return errors.New("hdc: bundle name is required")
	}
	cmd := fmt.Sprintf("bm clean -n %s -c && bm clean -n %s -d", ShellQuote(bundleName), ShellQuote(bundleName))
	out, err := backend.ExecCommand(ctx, "", cmd)
	if err != nil {
		return err
	}
	msg := strings.TrimSpace(string(out))
	if strings.Contains(strings.ToLower(msg), "error:") || strings.Contains(strings.ToLower(msg), "fail") {
		return fmt.Errorf("hdc: clean %s: %s", bundleName, msg)
	}
	return nil
}

// ResolveBundleHAPPath inspects `bm dump -n <bundle>` to find the installed .hap path on device.
func ResolveBundleHAPPath(ctx context.Context, backend TransportBackend, bundleName string) (string, error) {
	out, err := backend.ExecCommand(ctx, "", "bm dump -n "+ShellQuote(strings.TrimSpace(bundleName)))
	if err != nil {
		return "", err
	}
	for _, rawLn := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		ln := strings.TrimSpace(rawLn)
		if strings.Contains(ln, ".hap") {
			// Extract path token containing ".hap" (JSON `"hapPath": "/data/app/.../entry.hap"` or key:value)
			for _, tok := range strings.FieldsFunc(ln, func(r rune) bool {
				return r == '"' || r == ',' || r == ' ' || r == '\t'
			}) {
				if strings.HasPrefix(tok, "/") && strings.HasSuffix(tok, ".hap") {
					return tok, nil
				}
			}
		}
	}
	return "", fmt.Errorf("hdc: HAP path not found for %s", bundleName)
}

// ListProcesses enumerates running processes on the OpenHarmony device.
func ListProcesses(ctx context.Context, backend TransportBackend, privMode string) ([]ProcessEntry, error) {
	out, err := backend.ExecCommand(ctx, privMode, "ps -A -o PID,USER,%CPU,RSS,ARGS 2>/dev/null || ps -ef")
	if err != nil {
		return nil, err
	}
	var list []ProcessEntry
	for i, rawLn := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		ln := strings.TrimSpace(rawLn)
		if ln == "" || (i == 0 && strings.Contains(strings.ToUpper(ln), "PID")) {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 4 {
			continue
		}
		pid, pErr := strconv.Atoi(fields[0])
		if pErr != nil {
			if len(fields) >= 8 {
				if pid2, pErr2 := strconv.Atoi(fields[1]); pErr2 == nil {
					list = append(list, ProcessEntry{
						PID:     pid2,
						User:    fields[0],
						CPUPct:  "-",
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

// RebootTarget reboots the OpenHarmony device into normal system, "-recovery", or "-bootloader".
func RebootTarget(ctx context.Context, backend TransportBackend, mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	var cmd string
	switch mode {
	case "recovery", "-recovery":
		cmd = "target boot -recovery"
	case "bootloader", "fastboot", "-bootloader":
		cmd = "target boot -bootloader"
	default:
		cmd = "target boot"
	}
	st, err := backend.OpenChannelStream(ctx, cmd)
	if err != nil {
		_, err = backend.ExecCommand(ctx, "root", "reboot "+mode)
		return err
	}
	_ = st.Close()
	return nil
}
