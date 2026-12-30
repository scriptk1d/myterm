//go:build windows

/**
 * @file host_monitor_native_windows.go
 * @brief Zero-subprocess, Zero-CGO native Win32 local host telemetry collector (`RtlGetVersion`, `GetTickCount64`,
 *        `GetSystemTimes`, `GlobalMemoryStatusEx`, `GetLogicalDriveStringsW` / `GetDiskFreeSpaceExW` / `GetVolumeInformationW`,
 *        `iphlpapi.dll` `GetIfEntry2Ex` + `net.Interfaces()`), completely eliminating `powershell.exe` popup windows,
 *        WMI latency, and CP936/GBK adapter-name mojibake on local Windows Hosts.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	winHostKernel32          = windows.NewLazySystemDLL("kernel32.dll")
	procWinGlobalMemStatusEx = winHostKernel32.NewProc("GlobalMemoryStatusEx")
	procWinGetSystemTimes    = winHostKernel32.NewProc("GetSystemTimes")
	procWinGetTickCount64    = winHostKernel32.NewProc("GetTickCount64")

	winCPUNameOnce sync.Once
	cachedWinCPU   string
)

type winHostMemStatusEx struct {
	dwLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

func lookupWindowsProcessorName() string {
	winCPUNameOnce.Do(func() {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE)
		if err == nil {
			if s, _, vErr := k.GetStringValue("ProcessorNameString"); vErr == nil {
				cachedWinCPU = strings.TrimSpace(s)
			}
			_ = k.Close()
		}
		if cachedWinCPU == "" {
			cachedWinCPU = "Windows Processor"
		}
	})
	return cachedWinCPU
}

func detectWindowsEditionCaption() string {
	v := windows.RtlGetVersion()
	if v == nil {
		return "Microsoft Windows"
	}
	name := "Microsoft Windows"
	if v.MajorVersion == 10 && v.BuildNumber >= 22000 {
		name = "Microsoft Windows 11"
	} else if v.MajorVersion == 10 {
		name = "Microsoft Windows 10"
	} else if v.MajorVersion > 0 {
		name = fmt.Sprintf("Microsoft Windows %d.%d", v.MajorVersion, v.MinorVersion)
	}
	// ProductType != VER_NT_WORKSTATION (1) indicates Windows Server
	if v.ProductType != 1 && v.MajorVersion >= 10 {
		switch {
		case v.BuildNumber >= 26100:
			name = "Microsoft Windows Server 2025"
		case v.BuildNumber >= 20348:
			name = "Microsoft Windows Server 2022"
		case v.BuildNumber >= 17763:
			name = "Microsoft Windows Server 2019"
		default:
			name = "Microsoft Windows Server"
		}
	}
	return fmt.Sprintf("%s (%d.%d.%d)", name, v.MajorVersion, v.MinorVersion, v.BuildNumber)
}

func collectLocalWindowsHostTelemetryNative(delta *HostDeltaState, now time.Time) (HostTelemetrySnapshot, bool) {
	var snap HostTelemetrySnapshot
	snap.UpdatedAt = now.Format("15:04:05")
	snap.Hostname, _ = os.Hostname()
	snap.OSRelease = detectWindowsEditionCaption()
	snap.KernelArch = "windows/" + runtime.GOARCH
	snap.CPUCores = runtime.NumCPU()
	snap.LoadAvg = lookupWindowsProcessorName()

	// 1. Uptime via GetTickCount64 (milliseconds since boot)
	if procWinGetTickCount64.Find() == nil {
		ms, _, _ := procWinGetTickCount64.Call()
		if ms > 0 {
			snap.UptimeText = formatWindowsUptimeSeconds(int64(uint64(ms) / 1000))
		}
	}

	// 2. Real-time CPU Usage % via GetSystemTimes delta (note kernelTime includes idleTime on Win32)
	if procWinGetSystemTimes.Find() == nil {
		var idleFT, kernelFT, userFT syscall.Filetime
		r, _, _ := procWinGetSystemTimes.Call(
			uintptr(unsafe.Pointer(&idleFT)),
			uintptr(unsafe.Pointer(&kernelFT)),
			uintptr(unsafe.Pointer(&userFT)),
		)
		if r != 0 {
			idle := uint64(idleFT.HighDateTime)<<32 | uint64(idleFT.LowDateTime)
			kernel := uint64(kernelFT.HighDateTime)<<32 | uint64(kernelFT.LowDateTime)
			user := uint64(userFT.HighDateTime)<<32 | uint64(userFT.LowDateTime)
			total := kernel + user
			if delta != nil {
				delta.mu.Lock()
				if delta.prevCPUTot > 0 && total > delta.prevCPUTot {
					dTot := float64(total - delta.prevCPUTot)
					dIdle := float64(0)
					if idle >= delta.prevCPUIdle {
						dIdle = float64(idle - delta.prevCPUIdle)
					}
					snap.CPUUsagePct = clampPct((1.0 - dIdle/dTot) * 100.0)
					snap.HasCPUPct = true
				}
				delta.prevCPUTot = total
				delta.prevCPUIdle = idle
				delta.mu.Unlock()
			}
		}
	}

	// 3. Physical RAM & Commit/Pagefile via GlobalMemoryStatusEx
	var memSt winHostMemStatusEx
	memSt.dwLength = uint32(unsafe.Sizeof(memSt))
	if procWinGlobalMemStatusEx.Find() == nil {
		if r, _, _ := procWinGlobalMemStatusEx.Call(uintptr(unsafe.Pointer(&memSt))); r != 0 && memSt.ullTotalPhys > 0 {
		snap.MemTotalBytes = memSt.ullTotalPhys
		snap.MemAvailBytes = min(memSt.ullTotalPhys, memSt.ullAvailPhys)
		snap.MemUsedBytes = snap.MemTotalBytes - snap.MemAvailBytes
		snap.MemUsedPct = clampPct(float64(snap.MemUsedBytes) * 100.0 / float64(snap.MemTotalBytes))

		if memSt.ullTotalPageFile > memSt.ullTotalPhys {
			swTot := memSt.ullTotalPageFile - memSt.ullTotalPhys
			var swFree uint64
			if memSt.ullAvailPageFile > memSt.ullAvailPhys {
				swFree = min(swTot, memSt.ullAvailPageFile-memSt.ullAvailPhys)
			}
			snap.SwapTotalBytes = swTot
			snap.SwapUsedBytes = swTot - swFree
				if swTot > 0 {
					snap.SwapUsedPct = clampPct(float64(snap.SwapUsedBytes) * 100.0 / float64(swTot))
				}
			}
		}
	}

	// 4. Mounted Fixed Logical Drives via GetLogicalDriveStringsW + GetDriveTypeW + GetDiskFreeSpaceExW
	var driveBuf [512]uint16
	if n, err := windows.GetLogicalDriveStrings(uint32(len(driveBuf)-1), &driveBuf[0]); err == nil && n > 0 {
		start := 0
		for i := 0; i <= int(n); i++ {
			if driveBuf[i] == 0 {
				if i > start {
					rootUTF16 := driveBuf[start : i+1]
					dtype := windows.GetDriveType(&rootUTF16[0])
					if dtype == windows.DRIVE_FIXED {
						var freeAvail, totalBytes, totalFree uint64
						if dErr := windows.GetDiskFreeSpaceEx(&rootUTF16[0], &freeAvail, &totalBytes, &totalFree); dErr == nil && totalBytes > 0 {
							var fsNameBuf [64]uint16
							fsName := "NTFS"
							if vErr := windows.GetVolumeInformation(&rootUTF16[0], nil, 0, nil, nil, nil, &fsNameBuf[0], uint32(len(fsNameBuf))); vErr == nil {
								if parsedFS := windows.UTF16ToString(fsNameBuf[:]); parsedFS != "" {
									fsName = parsedFS
								}
							}
							mountName := strings.TrimRight(windows.UTF16ToString(rootUTF16), `\`)
							usedBytes := uint64(0)
							if totalBytes >= totalFree {
								usedBytes = totalBytes - totalFree
							}
							snap.Disks = append(snap.Disks, HostDiskInfo{
								Mount:      mountName,
								Filesystem: fsName,
								TotalBytes: totalBytes,
								UsedBytes:  usedBytes,
								AvailBytes: freeAvail,
								UsedPct:    clampPct(float64(usedBytes) * 100.0 / float64(totalBytes)),
							})
						}
					}
				}
				start = i + 1
			}
		}
	}
	sort.SliceStable(snap.Disks, func(i, j int) bool {
		return snap.Disks[i].Mount < snap.Disks[j].Mount
	})

	// 5. Network Interfaces with native UTF-16 Unicode friendly names + 64-bit MIB_IF_ROW2 counters
	if ifaces, err := net.Interfaces(); err == nil {
		netSamples := make(map[string][2]uint64, len(ifaces))
		for _, ifc := range ifaces {
			isUp := ifc.Flags&net.FlagUp != 0
			isLoop := ifc.Flags&net.FlagLoopback != 0
			if isLoop {
				continue
			}
			addrs, _ := ifc.Addrs()
			var ips []string
			for _, a := range addrs {
				s := a.String()
				if strings.HasPrefix(strings.ToLower(s), "fe80:") {
					continue
				}
				ips = append(ips, s)
			}

			var row windows.MibIfRow2
			row.InterfaceIndex = uint32(ifc.Index)
			var rxB, txB uint64
			var speedText, descStr, hwHint string
			if ifc.Index > 0 && windows.GetIfEntry2Ex(windows.MibIfTableNormal, &row) == nil {
				rxB = row.InOctets
				txB = row.OutOctets
				descStr = strings.TrimSpace(windows.UTF16ToString(row.Description[:]))
				// Bit 0 of InterfaceAndOperStatusFlags is HardwareInterface
				if row.InterfaceAndOperStatusFlags&0x01 != 0 {
					hwHint = NICCategoryPhysical
				}
				if row.TransmitLinkSpeed >= 1_000_000_000 && row.TransmitLinkSpeed < ^uint64(0) {
					gbps := float64(row.TransmitLinkSpeed) / 1e9
					if gbps == float64(int(gbps)) {
						speedText = fmt.Sprintf("%d Gbps", int(gbps))
					} else {
						speedText = fmt.Sprintf("%.1f Gbps", gbps)
					}
				} else if row.TransmitLinkSpeed >= 1_000_000 && row.TransmitLinkSpeed < ^uint64(0) {
					speedText = fmt.Sprintf("%d Mbps", row.TransmitLinkSpeed/1_000_000)
				}
				// OperStatus == IfOperStatusUp (1)
				if row.OperStatus == 1 {
					isUp = true
				}
			}

			if !isUp && len(ips) == 0 && rxB == 0 && txB == 0 {
				continue
			}
			st := "IDLE"
			if isUp {
				st = "UP"
			}
			netSamples[ifc.Name] = [2]uint64{rxB, txB}
			snap.Nets = append(snap.Nets, HostNetInterface{
				Name:        ifc.Name,
				Kind:        ClassifyNetInterfaceKind(ifc.Name, hwHint, descStr),
				MAC:         ifc.HardwareAddr.String(),
				SpeedText:   speedText,
				State:       st,
				Addrs:       ips,
				RXBytes:     rxB,
				TXBytes:     txB,
				CanBlinkLED: false,
			})
		}

		if delta != nil && len(netSamples) > 0 {
			delta.mu.Lock()
			if !delta.prevSampleT.IsZero() && delta.prevNetRX != nil && delta.prevNetTX != nil {
				dt := now.Sub(delta.prevSampleT).Seconds()
				if dt >= 0.2 {
					for i := range snap.Nets {
						nm := snap.Nets[i].Name
						if prevRX, ok := delta.prevNetRX[nm]; ok && snap.Nets[i].RXBytes >= prevRX {
							snap.Nets[i].RXRateBps = float64(snap.Nets[i].RXBytes-prevRX) / dt
						}
						if prevTX, ok := delta.prevNetTX[nm]; ok && snap.Nets[i].TXBytes >= prevTX {
							snap.Nets[i].TXRateBps = float64(snap.Nets[i].TXBytes-prevTX) / dt
						}
					}
				}
			}
			if delta.prevNetRX == nil {
				delta.prevNetRX = make(map[string]uint64)
			}
			if delta.prevNetTX == nil {
				delta.prevNetTX = make(map[string]uint64)
			}
			for nm, pair := range netSamples {
				delta.prevNetRX[nm] = pair[0]
				delta.prevNetTX[nm] = pair[1]
			}
			delta.prevSampleT = now
			delta.mu.Unlock()
		}
	}

	return snap, snap.MemTotalBytes > 0 || len(snap.Disks) > 0
}
