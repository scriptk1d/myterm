// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone && freebsd

package main

import (
	"os"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const freebsdMNTNowait = 2

func detectKernelRelease() string {
	if rel, err := syscall.Sysctl("kern.osrelease"); err == nil && strings.TrimSpace(rel) != "" {
		return "freebsd " + strings.TrimSpace(rel) + " (" + runtime.GOARCH + ")"
	}
	return "freebsd/" + runtime.GOARCH
}

func detectFreeBSDOSRelease() string {
	if pretty := parseOSReleasePrettyName("/etc/os-release"); pretty != "" {
		return pretty
	}
	if rel, err := syscall.Sysctl("kern.osrelease"); err == nil && strings.TrimSpace(rel) != "" {
		return "FreeBSD " + strings.TrimSpace(rel)
	}
	return "FreeBSD"
}

// enumerateSerialPorts discovers FreeBSD USB (/dev/cuaU*) and hardware (/dev/cuau*) callout UARTs with zero forks.
func enumerateSerialPorts() []serialPortRecord {
	var out []serialPortRecord
	entries, err := os.ReadDir("/dev")
	if err != nil {
		return out
	}
	for _, e := range entries {
		bn := e.Name()
		if strings.HasSuffix(bn, ".init") || strings.HasSuffix(bn, ".lock") {
			continue
		}
		isUSB := strings.HasPrefix(bn, "cuaU")
		isHW := strings.HasPrefix(bn, "cuau")
		if !isUSB && !isHW {
			continue
		}
		desc := "FreeBSD Hardware UART"
		if isUSB {
			desc = "FreeBSD USB UART"
		}
		devPath := "/dev/" + bn
		out = append(out, serialPortRecord{
			Path:    devPath,
			Name:    bn,
			Product: desc,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// collectHostTelemetry gathers FreeBSD uptime, loadavg, kern.cp_time CPU jiffies, VM pages, ZFS/UFS mounts, and 64-bit NIC counters.
func collectHostTelemetry() hostTelemetryRecord {
	var rec hostTelemetryRecord
	rec.Hostname, _ = os.Hostname()
	rec.CPUCores = runtime.NumCPU()
	rec.KernelArch = detectKernelRelease()
	rec.OSRelease = detectFreeBSDOSRelease()

	// kern.boottime -> struct timeval { int64 tv_sec; int64 tv_usec } (16 bytes on LP64 FreeBSD)
	if raw, err := syscall.Sysctl("kern.boottime"); err == nil {
		if b, ok := padSysctlBytes(raw, 16); ok {
			bootSec := int64(getLE64(b[0:8]))
			nowSec := time.Now().Unix()
			if bootSec > 0 && nowSec > bootSec {
				rec.UptimeSec = uint64(nowSec - bootSec)
			}
		}
	}

	// vm.loadavg -> struct loadavg { uint32 ldavg[3]; uint32 pad; int64 fscale } (24 bytes on LP64 FreeBSD)
	if raw, err := syscall.Sysctl("vm.loadavg"); err == nil {
		if b, ok := padSysctlBytes(raw, 24); ok {
			l0 := uint64(getLE32(b[0:4]))
			l1 := uint64(getLE32(b[4:8]))
			l2 := uint64(getLE32(b[8:12]))
			fscale := getLE64(b[16:24])
			if fscale > 0 {
				rec.LoadAvg = formatLoadTriplet(
					formatLoadFixed(l0, fscale),
					formatLoadFixed(l1, fscale),
					formatLoadFixed(l2, fscale),
				)
			}
		}
	}

	// kern.cp_time -> long cp_time[5] { CP_USER, CP_NICE, CP_SYS, CP_INTR, CP_IDLE } (40 bytes on LP64 FreeBSD)
	if raw, err := syscall.Sysctl("kern.cp_time"); err == nil {
		if b, ok := padSysctlBytes(raw, 40); ok {
			var total uint64
			for i := 0; i < 5; i++ {
				total += getLE64(b[i*8 : (i+1)*8])
			}
			rec.CPUTotalJiff = total
			rec.CPUIdleJiff = getLE64(b[32:40])
		} else if b32, ok32 := padSysctlBytes(raw, 20); ok32 {
			var total uint64
			for i := 0; i < 5; i++ {
				total += uint64(getLE32(b32[i*4 : (i+1)*4]))
			}
			rec.CPUTotalJiff = total
			rec.CPUIdleJiff = uint64(getLE32(b32[16:20]))
		}
	}

	if raw, err := syscall.Sysctl("hw.physmem"); err == nil {
		if b, ok := padSysctlBytes(raw, 8); ok {
			rec.MemTotalBytes = getLE64(b)
		}
	}

	pageSize := uint64(syscall.Getpagesize())
	if ps, err := syscall.SysctlUint32("vm.stats.vm.v_page_size"); err == nil && ps > 0 {
		pageSize = uint64(ps)
	}
	if pageSize == 0 {
		pageSize = 4096
	}
	freePages, _ := syscall.SysctlUint32("vm.stats.vm.v_free_count")
	inactPages, _ := syscall.SysctlUint32("vm.stats.vm.v_inactive_count")
	cachePages, _ := syscall.SysctlUint32("vm.stats.vm.v_cache_count")
	availBytes := (uint64(freePages) + uint64(inactPages) + uint64(cachePages)) * pageSize
	if rec.MemTotalBytes > 0 && availBytes > rec.MemTotalBytes {
		availBytes = rec.MemTotalBytes
	}
	rec.MemAvailBytes = availBytes

	if total, free, ok := collectFreeBSDSwap(pageSize); ok {
		rec.SwapTotalBytes = total
		rec.SwapFreeBytes = free
	} else if raw, err := syscall.Sysctl("vm.swap_total"); err == nil {
		if b, ok := padSysctlBytes(raw, 8); ok {
			// Live swap usage is unavailable; leave SwapFreeBytes unset rather than reporting 100% free.
			rec.SwapTotalBytes = getLE64(b)
		}
	}

	rec.Disks = collectFreeBSDDisks()
	rec.Nets = collectFreeBSDNets()
	return rec
}

func collectFreeBSDDisks() []hostDiskRecord {
	n, err := syscall.Getfsstat(nil, freebsdMNTNowait)
	if err != nil || n <= 0 {
		return nil
	}
	buf := make([]syscall.Statfs_t, n+4)
	n, err = syscall.Getfsstat(buf, freebsdMNTNowait)
	if err != nil || n <= 0 {
		return nil
	}
	if n > len(buf) {
		n = len(buf)
	}
	skipFS := map[string]bool{
		"devfs": true, "procfs": true, "linprocfs": true, "linsysfs": true,
		"fdescfs": true, "tmpfs": true, "autofs": true, "nullfs": true,
		"nfs": true, "smbfs": true, "ctldir": true,
	}
	seenMounts := make(map[string]bool)
	var out []hostDiskRecord
	for i := 0; i < n; i++ {
		st := &buf[i]
		fstype := strings.ToLower(int8SliceToString(st.Fstypename[:]))
		mnt := int8SliceToString(st.Mntonname[:])
		dev := int8SliceToString(st.Mntfromname[:])
		if mnt == "" || skipFS[fstype] || seenMounts[mnt] {
			continue
		}
		if strings.HasPrefix(mnt, "/dev") || strings.HasPrefix(mnt, "/proc") || strings.HasPrefix(mnt, "/compat/linux/proc") {
			continue
		}
		bsize := st.Bsize
		if bsize == 0 {
			continue
		}
		total := st.Blocks * bsize
		if total == 0 {
			continue
		}
		availBlocks := st.Bavail
		if availBlocks < 0 {
			availBlocks = 0
		}
		avail := uint64(availBlocks) * bsize
		free := st.Bfree * bsize
		used := uint64(0)
		if total > free {
			used = total - free
		}
		seenMounts[mnt] = true
		out = append(out, hostDiskRecord{
			Filesystem: dev,
			Mount:      mnt,
			TotalBytes: total,
			UsedBytes:  used,
			AvailBytes: avail,
		})
	}
	return out
}

func collectFreeBSDNets() []hostNetRecord {
	rib, err := syscall.RouteRIB(syscall.NET_RT_IFLIST, 0)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseRoutingMessage(rib)
	if err != nil {
		return nil
	}

	type ifaceAcc struct {
		rec   hostNetRecord
		valid bool
	}
	byIdx := make(map[uint16]*ifaceAcc)
	var order []uint16

	for _, msg := range msgs {
		switch m := msg.(type) {
		case *syscall.InterfaceMessage:
			if (m.Header.Flags & syscall.IFF_LOOPBACK) != 0 {
				continue
			}
			sas, sErr := syscall.ParseRoutingSockaddr(m)
			if sErr != nil {
				continue
			}
			var ifName string
			for _, sa := range sas {
				if sdl, ok := sa.(*syscall.SockaddrDatalink); ok && sdl.Nlen > 0 {
					nlen := int(sdl.Nlen)
					if nlen > len(sdl.Data) {
						nlen = len(sdl.Data)
					}
					ifName = int8SliceToString(sdl.Data[:nlen])
					break
				}
			}
			if ifName == "" || ifName == "lo0" {
				continue
			}
			state := "DOWN"
			if (m.Header.Flags & syscall.IFF_UP) != 0 {
				state = "UP"
			}
			if _, exists := byIdx[m.Header.Index]; !exists {
				order = append(order, m.Header.Index)
			}
			byIdx[m.Header.Index] = &ifaceAcc{
				valid: true,
				rec: hostNetRecord{
					Name:    ifName,
					State:   state,
					RXBytes: m.Header.Data.Ibytes,
					TXBytes: m.Header.Data.Obytes,
				},
			}

		case *syscall.InterfaceAddrMessage:
			acc := byIdx[m.Header.Index]
			if acc == nil || !acc.valid {
				continue
			}
			sas, sErr := syscall.ParseRoutingSockaddr(m)
			if sErr != nil || len(sas) <= syscall.RTAX_IFA || sas[syscall.RTAX_IFA] == nil {
				continue
			}
			switch addrSA := sas[syscall.RTAX_IFA].(type) {
			case *syscall.SockaddrInet4:
				if addrSA.Addr[0] == 127 {
					continue
				}
				pfx := 32
				if len(sas) > syscall.RTAX_NETMASK {
					if maskSA, ok := sas[syscall.RTAX_NETMASK].(*syscall.SockaddrInet4); ok {
						pfx = maskBytesPrefixLen(maskSA.Addr[:], 32)
					}
				}
				acc.rec.Addrs = appendUniqueStr(acc.rec.Addrs, formatIPv4CIDR(addrSA.Addr, pfx))
			case *syscall.SockaddrInet6:
				ip6 := addrSA.Addr
				if isIPv6LoopbackOrUnspecified(ip6) {
					continue
				}
				if ip6[0] == 0xfe && (ip6[1]&0xc0) == 0x80 {
					ip6[2], ip6[3] = 0, 0
				}
				pfx := 128
				if len(sas) > syscall.RTAX_NETMASK {
					if maskSA, ok := sas[syscall.RTAX_NETMASK].(*syscall.SockaddrInet6); ok {
						pfx = maskBytesPrefixLen(maskSA.Addr[:], 128)
					}
				}
				acc.rec.Addrs = appendUniqueStr(acc.rec.Addrs, formatIPv6CIDR(ip6, pfx))
			}
		}
	}

	out := make([]hostNetRecord, 0, len(order))
	for _, idx := range order {
		if acc := byIdx[idx]; acc != nil && acc.valid {
			out = append(out, acc.rec)
		}
	}
	return out
}

// parseFreeBSDXswdev decodes a FreeBSD struct xswdev returned by vm.swap_info.
// Supports both version 2 (64-bit dev_t, FreeBSD 12+) and version 1 (32-bit dev_t).
func parseFreeBSDXswdev(b []byte, pageSize uint64) (totalBytes, usedBytes uint64, ok bool) {
	if len(b) < 20 || pageSize == 0 {
		return 0, 0, false
	}
	ver := getLE32(b[0:4])
	var nblks, used int32
	switch {
	case ver >= 2 && len(b) >= 28:
		nblks = int32(getLE32(b[20:24]))
		used = int32(getLE32(b[24:28]))
	case ver == 1 && len(b) >= 20:
		nblks = int32(getLE32(b[12:16]))
		used = int32(getLE32(b[16:20]))
	default:
		return 0, 0, false
	}
	if nblks < 0 || used < 0 {
		return 0, 0, false
	}
	return uint64(nblks) * pageSize, uint64(used) * pageSize, true
}

func sysctlNameToMIB(name string) ([]int32, error) {
	// FreeBSD CTL_UNSPEC (0), CTL_NAME2OID (3).
	oid := [2]int32{0, 3}
	nameBytes := []byte(name)
	var mib [16]int32
	mibLen := uintptr(len(mib) * 4)
	_, _, errno := syscall.Syscall6(
		syscall.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&oid[0])),
		2,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(unsafe.Pointer(&mibLen)),
		uintptr(unsafe.Pointer(&nameBytes[0])),
		uintptr(len(nameBytes)),
	)
	if errno != 0 {
		return nil, errno
	}
	count := int(mibLen / 4)
	if count <= 0 || count > len(mib) {
		return nil, syscall.EINVAL
	}
	out := make([]int32, count)
	copy(out, mib[:count])
	return out, nil
}

func collectFreeBSDSwap(pageSize uint64) (totalBytes, freeBytes uint64, ok bool) {
	baseMIB, err := sysctlNameToMIB("vm.swap_info")
	if err != nil {
		return 0, 0, false
	}
	mib := make([]int32, len(baseMIB)+1)
	copy(mib, baseMIB)

	var total, used uint64
	var seen int
	var buf [64]byte
	for idx := int32(0); idx < 64; idx++ {
		mib[len(baseMIB)] = idx
		n := uintptr(len(buf))
		_, _, errno := syscall.Syscall6(
			syscall.SYS___SYSCTL,
			uintptr(unsafe.Pointer(&mib[0])),
			uintptr(len(mib)),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&n)),
			0,
			0,
		)
		if errno != 0 {
			break
		}
		devTotal, devUsed, valid := parseFreeBSDXswdev(buf[:n], pageSize)
		if !valid {
			continue
		}
		total += devTotal
		used += devUsed
		seen++
	}
	if seen == 0 {
		return 0, 0, false
	}
	if used > total {
		used = total
	}
	return total, total - used, true
}
