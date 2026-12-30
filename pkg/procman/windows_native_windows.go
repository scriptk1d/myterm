//go:build windows

/**
 * @file windows_native_windows.go
 * @brief Zero-subprocess, Zero-CGO native Win32 process & listening TCP/UDP socket collector
 *        (`CreateToolhelp32Snapshot`, `QueryFullProcessImageNameW`, `K32GetProcessMemoryInfo`, `GetProcessTimes`,
 *        `GetExtendedTcpTable`, `GetExtendedUdpTable`) with real-time per-PID CPU% delta sampling (`0..100%`)
 *        and zero `powershell.exe` / `cmd.exe` spawns on Windows Hosts.
 * @ingroup procman
 */
package procman

import (
	"fmt"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winAFInet                 uintptr = 2
	winAFInet6                uintptr = 23
	winTCPTableOwnerPIDListen uintptr = 3 // TCP_TABLE_OWNER_PID_LISTENER
	winUDPTableOwnerPID       uintptr = 1 // UDP_TABLE_OWNER_PID
	winErrorInsufficientBuf   uintptr = 122
)

var (
	winProcKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	winProcPsapi    = windows.NewLazySystemDLL("psapi.dll")
	winProcIphlpapi = windows.NewLazySystemDLL("iphlpapi.dll")

	procGlobalMemoryStatusEx  = winProcKernel32.NewProc("GlobalMemoryStatusEx")
	procK32GetProcessMemInfo  = winProcKernel32.NewProc("K32GetProcessMemoryInfo")
	procPsapiGetProcessMemInf = winProcPsapi.NewProc("GetProcessMemoryInfo")
	procGetExtendedTcpTable   = winProcIphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable   = winProcIphlpapi.NewProc("GetExtendedUdpTable")

	winProcCPUMu       sync.Mutex
	winProcBootstrapMu sync.Mutex
	prevWinCPUTicks map[int]uint64
	prevWinCPUAt    time.Time
)

type winMemoryStatusEx struct {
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

type winProcessMemoryCounters struct {
	cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PagefileUsage              uintptr
	PeakPagefileUsage          uintptr
}

type mibTCPRowOwnerPID struct {
	dwState      uint32
	dwLocalAddr  uint32
	dwLocalPort  uint32
	dwRemoteAddr uint32
	dwRemotePort uint32
	dwOwningPid  uint32
}

type mibTCP6RowOwnerPID struct {
	ucLocalAddr     [16]byte
	dwLocalScopeId  uint32
	dwLocalPort     uint32
	ucRemoteAddr    [16]byte
	dwRemoteScopeId uint32
	dwRemotePort    uint32
	dwState         uint32
	dwOwningPid     uint32
}

type mibUDPRowOwnerPID struct {
	dwLocalAddr uint32
	dwLocalPort uint32
	dwOwningPid uint32
}

type mibUDP6RowOwnerPID struct {
	ucLocalAddr    [16]byte
	dwLocalScopeId uint32
	dwLocalPort    uint32
	dwOwningPid    uint32
}

func sampleWinProcessTicksOnly() (map[int]uint64, time.Time) {
	ticks := make(map[int]uint64, 256)
	at := time.Now()
	th, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ticks, at
	}
	defer windows.CloseHandle(th)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(th, &pe); err != nil {
		return ticks, at
	}
	for {
		pid := int(pe.ProcessID)
		if pid > 0 {
			if hProc, oErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID); oErr == nil && hProc != 0 {
				var cTime, eTime, kTime, uTime syscall.Filetime
				if tErr := syscall.GetProcessTimes(syscall.Handle(hProc), &cTime, &eTime, &kTime, &uTime); tErr == nil {
					kTicks := uint64(kTime.HighDateTime)<<32 | uint64(kTime.LowDateTime)
					uTicks := uint64(uTime.HighDateTime)<<32 | uint64(uTime.LowDateTime)
					ticks[pid] = kTicks + uTicks
				}
				_ = windows.CloseHandle(hProc)
			}
		}
		pe.Size = uint32(unsafe.Sizeof(pe))
		if err := windows.Process32Next(th, &pe); err != nil {
			break
		}
	}
	return ticks, at
}

// CollectLocalWindowsNativeSnapshot inspects all running Windows processes and listening TCP/UDP sockets
// directly via Win32 kernel32/iphlpapi DLL calls without spawning any `powershell.exe` or `cmd.exe` subprocess.
func CollectLocalWindowsNativeSnapshot() (Snapshot, error) {
	var snap Snapshot

	// Serialize cold-start 80ms CPU delta bootstrap under winProcBootstrapMu so concurrent callers do not duplicate sleeps.
	winProcBootstrapMu.Lock()
	winProcCPUMu.Lock()
	needBootstrap := len(prevWinCPUTicks) == 0 || prevWinCPUAt.IsZero() || time.Since(prevWinCPUAt) > 30*time.Second
	winProcCPUMu.Unlock()
	if needBootstrap {
		baseTicks, baseAt := sampleWinProcessTicksOnly()
		winProcCPUMu.Lock()
		prevWinCPUTicks = baseTicks
		prevWinCPUAt = baseAt
		winProcCPUMu.Unlock()
		time.Sleep(80 * time.Millisecond)
	}
	winProcBootstrapMu.Unlock()

	var memSt winMemoryStatusEx
	memSt.dwLength = uint32(unsafe.Sizeof(memSt))
	totalPhysKB := float64(16 * 1024 * 1024)
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&memSt))); r != 0 && memSt.ullTotalPhys > 0 {
		totalPhysKB = float64(memSt.ullTotalPhys) / 1024.0
	}

	th, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return snap, fmt.Errorf("procman: CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(th)

	nowAt := time.Now()
	winProcCPUMu.Lock()
	lastTicksMap := prevWinCPUTicks
	lastAt := prevWinCPUAt
	winProcCPUMu.Unlock()

	// FILETIME intervals are 100 nanoseconds each
	wallTicks := float64(nowAt.Sub(lastAt).Nanoseconds()) / 100.0
	numCPU := float64(max(1, runtime.NumCPU()))
	curTicksMap := make(map[int]uint64, 256)

	pidNames := make(map[int]string, 256)
	pidExes := make(map[int]string, 256)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(th, &pe); err != nil {
		return snap, fmt.Errorf("procman: Process32First: %w", err)
	}

	// Hoist DLL export lookup outside the per-process loop
	var resolvedMemProc *windows.LazyProc
	if procK32GetProcessMemInfo.Find() == nil {
		resolvedMemProc = procK32GetProcessMemInfo
	} else if procPsapiGetProcessMemInf.Find() == nil {
		resolvedMemProc = procPsapiGetProcessMemInf
	}

	resolveProcessOwner := func(hProc windows.Handle) string {
		var hTok windows.Token
		if err := windows.OpenProcessToken(hProc, windows.TOKEN_QUERY, &hTok); err != nil {
			return ""
		}
		defer hTok.Close()
		tu, err := hTok.GetTokenUser()
		if err != nil || tu == nil || tu.User.Sid == nil {
			return ""
		}
		acct, _, _, lErr := tu.User.Sid.LookupAccount("")
		if lErr == nil && acct != "" {
			return acct
		}
		return ""
	}

	var pathBuf [1024]uint16
	for {
		pid := int(pe.ProcessID)
		exeBase := windows.UTF16ToString(pe.ExeFile[:])
		if pid > 0 && exeBase != "" {
			shortName := strings.TrimSuffix(exeBase, filepath.Ext(exeBase))
			if shortName == "" {
				shortName = exeBase
			}
			fullPath := ""
			ownerName := ""
			var rssKB int64
			var cpuPct float64

			hProc, oErr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID)
			if oErr == nil && hProc != 0 {
				sz := uint32(len(pathBuf))
				if qErr := windows.QueryFullProcessImageName(hProc, 0, &pathBuf[0], &sz); qErr == nil && sz > 0 {
					fullPath = windows.UTF16ToString(pathBuf[:sz])
				}
				ownerName = resolveProcessOwner(hProc)
				if resolvedMemProc != nil {
					var pmc winProcessMemoryCounters
					pmc.cb = uint32(unsafe.Sizeof(pmc))
					if okR, _, _ := resolvedMemProc.Call(uintptr(hProc), uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb)); okR != 0 {
						rssKB = int64(pmc.WorkingSetSize / 1024)
					}
				}
				var cTime, eTime, kTime, uTime syscall.Filetime
				if tErr := syscall.GetProcessTimes(syscall.Handle(hProc), &cTime, &eTime, &kTime, &uTime); tErr == nil {
					kTicks := uint64(kTime.HighDateTime)<<32 | uint64(kTime.LowDateTime)
					uTicks := uint64(uTime.HighDateTime)<<32 | uint64(uTime.LowDateTime)
					totTicks := kTicks + uTicks
					curTicksMap[pid] = totTicks
					if prevT, ok := lastTicksMap[pid]; ok && totTicks >= prevT && wallTicks > 1000 {
						rawPct := (float64(totTicks-prevT) / wallTicks) * 100.0 / numCPU
						if rawPct > 100.0 {
							rawPct = 100.0
						} else if rawPct < 0 {
							rawPct = 0
						}
						cpuPct = float64(int(rawPct*10.0+0.5)) / 10.0
					}
				}
				_ = windows.CloseHandle(hProc)
			}

			memPct := 0.0
			if totalPhysKB > 0 && rssKB > 0 {
				memPct = float64(int((float64(rssKB)/totalPhysKB)*1000.0+0.5)) / 10.0
			}

			cmdDisplay := fullPath
			if cmdDisplay == "" {
				cmdDisplay = exeBase
			}
			pidNames[pid] = shortName
			if fullPath != "" {
				pidExes[pid] = fullPath
			}
			if ownerName == "" {
				ownerName = shortName
			}
			snap.Processes = append(snap.Processes, ProcessEntry{
				PID:     pid,
				User:    ownerName,
				CPUPct:  cpuPct,
				MemPct:  memPct,
				RSSKB:   rssKB,
				State:   "RUN",
				Command: cmdDisplay,
				ExePath: fullPath,
			})
		}

		pe.Size = uint32(unsafe.Sizeof(pe))
		if err := windows.Process32Next(th, &pe); err != nil {
			break
		}
	}

	winProcCPUMu.Lock()
	prevWinCPUTicks = curTicksMap
	prevWinCPUAt = nowAt
	winProcCPUMu.Unlock()

	snap.Ports = append(snap.Ports, collectWinTCPListenersV4(pidNames, pidExes)...)
	snap.Ports = append(snap.Ports, collectWinTCPListenersV6(pidNames, pidExes)...)
	snap.Ports = append(snap.Ports, collectWinUDPEndpointsV4(pidNames, pidExes)...)
	snap.Ports = append(snap.Ports, collectWinUDPEndpointsV6(pidNames, pidExes)...)

	snap.Ports = deduplicatePorts(snap.Ports)
	SortProcesses(snap.Processes, "cpu", true)
	SortListeningPorts(snap.Ports)
	return snap, nil
}

func winNetPortToHost(raw uint32) int {
	return int(byte(raw))<<8 | int(byte(raw>>8))
}

func winAddr4ToString(raw uint32) string {
	ip := net.IPv4(byte(raw), byte(raw>>8), byte(raw>>16), byte(raw>>24))
	return ip.String()
}

func queryExtendedSocketTable(proc *windows.LazyProc, af uintptr, tableClass uintptr) []byte {
	if proc.Find() != nil {
		return nil
	}
	var size uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, af, tableClass, 0)
	if r != winErrorInsufficientBuf || size == 0 || size > 64*1024*1024 {
		return nil
	}
	buf := make([]byte, size+1024)
	bufSize := uint32(len(buf))
	r2, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bufSize)), 0, af, tableClass, 0)
	if r2 != 0 || bufSize < 4 {
		return nil
	}
	return buf[:bufSize]
}

func collectWinTCPListenersV4(pidNames, pidExes map[int]string) []ListeningPort {
	buf := queryExtendedSocketTable(procGetExtendedTcpTable, winAFInet, winTCPTableOwnerPIDListen)
	if len(buf) < 4 {
		return nil
	}
	count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
	var out []ListeningPort
	offset := 4
	for i := 0; i < count && offset+rowSize <= len(buf); i++ {
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[offset]))
		offset += rowSize
		port := winNetPortToHost(row.dwLocalPort)
		if port <= 0 {
			continue
		}
		pid := int(row.dwOwningPid)
		out = append(out, ListeningPort{
			Proto:    "tcp",
			BindAddr: winAddr4ToString(row.dwLocalAddr),
			Port:     port,
			PID:      pid,
			Process:  pidNames[pid],
			ExePath:  pidExes[pid],
		})
	}
	return out
}

func collectWinTCPListenersV6(pidNames, pidExes map[int]string) []ListeningPort {
	buf := queryExtendedSocketTable(procGetExtendedTcpTable, winAFInet6, winTCPTableOwnerPIDListen)
	if len(buf) < 4 {
		return nil
	}
	count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	var out []ListeningPort
	offset := 4
	for i := 0; i < count && offset+rowSize <= len(buf); i++ {
		row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[offset]))
		offset += rowSize
		port := winNetPortToHost(row.dwLocalPort)
		if port <= 0 {
			continue
		}
		pid := int(row.dwOwningPid)
		ipStr := net.IP(row.ucLocalAddr[:]).String()
		out = append(out, ListeningPort{
			Proto:    "tcp6",
			BindAddr: ipStr,
			Port:     port,
			PID:      pid,
			Process:  pidNames[pid],
			ExePath:  pidExes[pid],
		})
	}
	return out
}

func collectWinUDPEndpointsV4(pidNames, pidExes map[int]string) []ListeningPort {
	buf := queryExtendedSocketTable(procGetExtendedUdpTable, winAFInet, winUDPTableOwnerPID)
	if len(buf) < 4 {
		return nil
	}
	count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	rowSize := int(unsafe.Sizeof(mibUDPRowOwnerPID{}))
	var out []ListeningPort
	offset := 4
	for i := 0; i < count && offset+rowSize <= len(buf); i++ {
		row := (*mibUDPRowOwnerPID)(unsafe.Pointer(&buf[offset]))
		offset += rowSize
		port := winNetPortToHost(row.dwLocalPort)
		if port <= 0 {
			continue
		}
		pid := int(row.dwOwningPid)
		out = append(out, ListeningPort{
			Proto:    "udp",
			BindAddr: winAddr4ToString(row.dwLocalAddr),
			Port:     port,
			PID:      pid,
			Process:  pidNames[pid],
			ExePath:  pidExes[pid],
		})
	}
	return out
}

func collectWinUDPEndpointsV6(pidNames, pidExes map[int]string) []ListeningPort {
	buf := queryExtendedSocketTable(procGetExtendedUdpTable, winAFInet6, winUDPTableOwnerPID)
	if len(buf) < 4 {
		return nil
	}
	count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	rowSize := int(unsafe.Sizeof(mibUDP6RowOwnerPID{}))
	var out []ListeningPort
	offset := 4
	for i := 0; i < count && offset+rowSize <= len(buf); i++ {
		row := (*mibUDP6RowOwnerPID)(unsafe.Pointer(&buf[offset]))
		offset += rowSize
		port := winNetPortToHost(row.dwLocalPort)
		if port <= 0 {
			continue
		}
		pid := int(row.dwOwningPid)
		ipStr := net.IP(row.ucLocalAddr[:]).String()
		out = append(out, ListeningPort{
			Proto:    "udp6",
			BindAddr: ipStr,
			Port:     port,
			PID:      pid,
			Process:  pidNames[pid],
			ExePath:  pidExes[pid],
		})
	}
	return out
}
