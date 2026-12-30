// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

/**
 * @file ops_local_windows.go
 * @brief Zero-PowerShell native Win32 SCM (`EnumServicesStatusExW` / `QueryServiceConfigW`) and direct CLI
 *        local Windows workload probes (`wsl.exe`, `kubectl.exe`, `schtasks.exe`, `VBoxManage.exe`).
 *        Eliminates background `powershell.exe -EncodedCommand` spawns during Windows startup that trigger
 *        antivirus / AMSI / EDR behavioral false positives.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"myterm/pkg/opsprobe"
	"myterm/pkg/sysfallback"
)

var (
	opsAdvapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	procOpsOpenSCManagerW        = opsAdvapi32.NewProc("OpenSCManagerW")
	procOpsCloseServiceHandle    = opsAdvapi32.NewProc("CloseServiceHandle")
	procOpsEnumServicesStatusExW = opsAdvapi32.NewProc("EnumServicesStatusExW")
	procOpsOpenServiceW          = opsAdvapi32.NewProc("OpenServiceW")
	procOpsQueryServiceConfigW   = opsAdvapi32.NewProc("QueryServiceConfigW")
)

const (
	opsSCManagerEnumerateService = 0x0004
	opsSCEnuProcessInfo          = 0
	opsServiceWin32              = 0x00000030
	opsServiceStateAll           = 0x00000003
	opsServiceQueryConfig        = 0x0001
)

type winServiceStatusProcess struct {
	dwServiceType             uint32
	dwCurrentState            uint32
	dwControlsAccepted        uint32
	dwWin32ExitCode           uint32
	dwServiceSpecificExitCode uint32
	dwCheckPoint              uint32
	dwWaitHint                uint32
	dwProcessId               uint32
	dwServiceFlags            uint32
}

type winEnumServiceStatusProcessW struct {
	lpServiceName        *uint16
	lpDisplayName        *uint16
	ServiceStatusProcess winServiceStatusProcess
}

type winQueryServiceConfigW struct {
	dwServiceType      uint32
	dwStartType        uint32
	dwErrorControl     uint32
	lpBinaryPathName   *uint16
	lpLoadOrderGroup   *uint16
	dwTagId            uint32
	lpDependencies     *uint16
	lpServiceStartName *uint16
	lpDisplayName      *uint16
}

func utf16PtrToGoString(p *uint16) string {
	if p == nil {
		return ""
	}
	return windows.UTF16PtrToString(p)
}

func formatWin32ServiceState(state uint32) string {
	switch state {
	case 4: // SERVICE_RUNNING
		return "Running"
	case 7: // SERVICE_PAUSED
		return "Paused"
	case 2, 3, 5, 6: // PENDING
		return "Pending"
	default:
		return "Stopped"
	}
}

func queryWin32ServiceStartType(scm uintptr, namePtr *uint16) string {
	if scm == 0 || namePtr == nil {
		return "Manual"
	}
	hSvc, _, _ := procOpsOpenServiceW.Call(scm, uintptr(unsafe.Pointer(namePtr)), opsServiceQueryConfig)
	if hSvc == 0 {
		return "Manual"
	}
	defer procOpsCloseServiceHandle.Call(hSvc)

	var needed uint32
	procOpsQueryServiceConfigW.Call(hSvc, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if needed == 0 || needed > 32768 {
		return "Manual"
	}
	buf := make([]byte, needed)
	r, _, _ := procOpsQueryServiceConfigW.Call(
		hSvc,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(needed),
		uintptr(unsafe.Pointer(&needed)),
	)
	if r == 0 {
		return "Manual"
	}
	cfg := (*winQueryServiceConfigW)(unsafe.Pointer(&buf[0]))
	switch cfg.dwStartType {
	case 0, 1, 2: // BOOT, SYSTEM, AUTO_START
		return "Automatic"
	case 4: // DISABLED
		return "Disabled"
	default:
		return "Manual"
	}
}

func probeLocalWindowsServicesNative() ([]opsprobe.WindowsService, bool) {
	scm, _, _ := procOpsOpenSCManagerW.Call(0, 0, opsSCManagerEnumerateService)
	if scm == 0 {
		return nil, false
	}
	defer procOpsCloseServiceHandle.Call(scm)

	var bytesNeeded, servicesReturned, resumeHandle uint32
	procOpsEnumServicesStatusExW.Call(
		scm,
		opsSCEnuProcessInfo,
		opsServiceWin32,
		opsServiceStateAll,
		0,
		0,
		uintptr(unsafe.Pointer(&bytesNeeded)),
		uintptr(unsafe.Pointer(&servicesReturned)),
		uintptr(unsafe.Pointer(&resumeHandle)),
		0,
	)
	if bytesNeeded == 0 || bytesNeeded > 8*1024*1024 {
		return nil, false
	}
	buf := make([]byte, bytesNeeded+4096)
	resumeHandle = 0
	r, _, _ := procOpsEnumServicesStatusExW.Call(
		scm,
		opsSCEnuProcessInfo,
		opsServiceWin32,
		opsServiceStateAll,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&bytesNeeded)),
		uintptr(unsafe.Pointer(&servicesReturned)),
		uintptr(unsafe.Pointer(&resumeHandle)),
		0,
	)
	if r == 0 || servicesReturned == 0 {
		return nil, false
	}

	if !validateWin32FixedRecordSliceBounds(len(buf), servicesReturned, unsafe.Sizeof(winEnumServiceStatusProcessW{})) {
		return nil, false
	}
	entries := unsafe.Slice((*winEnumServiceStatusProcessW)(unsafe.Pointer(&buf[0])), int(servicesReturned))
	out := make([]opsprobe.WindowsService, 0, int(servicesReturned))
	for i := range entries {
		e := &entries[i]
		name := strings.TrimSpace(utf16PtrToGoString(e.lpServiceName))
		if name == "" {
			continue
		}
		disp := strings.TrimSpace(utf16PtrToGoString(e.lpDisplayName))
		if disp == "" {
			disp = name
		}
		out = append(out, opsprobe.WindowsService{
			Name:        name,
			DisplayName: disp,
			Status:      formatWin32ServiceState(e.ServiceStatusProcess.dwCurrentState),
			StartType:   queryWin32ServiceStartType(scm, e.lpServiceName),
		})
	}
	return out, true
}

func runDirectWindowsCLI(ctx context.Context, bin string, args ...string) (string, error) {
	path, err := exec.LookPath(bin)
	if err != nil || strings.TrimSpace(path) == "" {
		if sysRoot := strings.TrimSpace(os.Getenv("SystemRoot")); sysRoot != "" {
			cand := filepath.Join(sysRoot, "System32", bin)
			if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
				path = cand
			}
		}
	}
	if path == "" {
		return "", syscall.ENOENT
	}
	cmd := exec.CommandContext(ctx, path, args...)
	sysfallback.HideSubprocessWindow(cmd)
	out, err := cmd.CombinedOutput()
	return sysfallback.NormalizeWindowsCommandOutput(out), err
}

func probeLocalWindowsSecondaryDirect(ctx context.Context, k8sNamespace string) (
	svcs []opsprobe.WindowsService,
	pods []opsprobe.K8sPod,
	wsls []opsprobe.WSLDistro,
	tasks []opsprobe.WindowsScheduledTask,
	handled bool,
) {
	svcs, _ = probeLocalWindowsServicesNative()

	if kPath, err := exec.LookPath("kubectl.exe"); err == nil && kPath != "" {
		ns := strings.TrimSpace(k8sNamespace)
		args := []string{"get", "pods", "-o", "wide", "--no-headers", "--request-timeout=2s"}
		if ns == "" || strings.EqualFold(ns, "all") || ns == "*" {
			args = append(args, "-A")
		} else {
			args = append(args, "-n", ns)
		}
		if raw, kErr := runDirectWindowsCLI(ctx, kPath, args...); kErr == nil || strings.TrimSpace(raw) != "" {
			pods, _ = opsprobe.ParseKubectlPodsWide(raw, ns)
		}
	}

	if rawWSL, wErr := runDirectWindowsCLI(ctx, "wsl.exe", "--list", "--verbose"); wErr == nil || strings.TrimSpace(rawWSL) != "" {
		wsls, _ = opsprobe.ParseWSLDistros(rawWSL)
	}

	if rawTasks, tErr := runDirectWindowsCLI(ctx, "schtasks.exe", "/Query", "/FO", "CSV", "/V"); tErr == nil && strings.TrimSpace(rawTasks) != "" {
		tasks, _ = opsprobe.ParseWindowsScheduledTasks(rawTasks)
	}

	return svcs, pods, wsls, tasks, true
}

func probeLocalWindowsVMsDirect(ctx context.Context) (string, bool) {
	vboxPath, err := exec.LookPath("VBoxManage.exe")
	if err != nil || vboxPath == "" {
		for _, pfKey := range []string{"ProgramFiles", "ProgramW6432"} {
			if pf := strings.TrimSpace(os.Getenv(pfKey)); pf != "" {
				cand := filepath.Join(pf, "Oracle", "VirtualBox", "VBoxManage.exe")
				if st, sErr := os.Stat(cand); sErr == nil && !st.IsDir() {
					vboxPath = cand
					break
				}
			}
		}
	}
	if vboxPath == "" {
		return "", true
	}
	allOut, err := runDirectWindowsCLI(ctx, vboxPath, "list", "vms")
	if err != nil && strings.TrimSpace(allOut) == "" {
		return "", true
	}
	runOut, _ := runDirectWindowsCLI(ctx, vboxPath, "list", "runningvms")
	var sb bytes.Buffer
	sb.WriteString("__VM_RT__|vbox\n")
	for _, line := range strings.Split(strings.ReplaceAll(allOut, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, `"`) {
			continue
		}
		qEnd := strings.LastIndex(line, `" {`)
		bEnd := strings.LastIndex(line, `}`)
		if qEnd <= 1 || bEnd <= qEnd+3 {
			continue
		}
		nm := line[1:qEnd]
		id := line[qEnd+3 : bEnd]
		st := "powered off"
		if strings.Contains(runOut, "{"+id+"}") {
			st = "running"
		}
		sb.WriteString("__VM__|vbox|" + id + "|" + nm + "|VirtualBox|" + st + "\n")
	}
	return sb.String(), true
}
