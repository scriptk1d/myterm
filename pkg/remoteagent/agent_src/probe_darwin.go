// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone && darwin

package main

import (
	"os"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

const darwinMNTNowait = 2

func detectKernelRelease() string {
	if rel, err := syscall.Sysctl("kern.osrelease"); err == nil && strings.TrimSpace(rel) != "" {
		return "darwin " + strings.TrimSpace(rel) + " (" + runtime.GOARCH + ")"
	}
	return "darwin/" + runtime.GOARCH
}

func detectDarwinOSRelease() string {
	if ver, err := syscall.Sysctl("kern.osproductversion"); err == nil && strings.TrimSpace(ver) != "" {
		return "macOS " + strings.TrimSpace(ver)
	}
	if raw, err := os.ReadFile("/System/Library/CoreServices/SystemVersion.plist"); err == nil {
		s := string(raw)
		name := extractPlistStringValue(s, "ProductName")
		ver := extractPlistStringValue(s, "ProductUserVisibleVersion")
		if ver == "" {
			ver = extractPlistStringValue(s, "ProductVersion")
		}
		if name != "" && ver != "" {
			return name + " " + ver
		}
		if ver != "" {
			return "macOS " + ver
		}
	}
	return "macOS"
}

func extractPlistStringValue(plist, key string) string {
	needle := "<key>" + key + "</key>"
	idx := strings.Index(plist, needle)
	if idx < 0 {
		return ""
	}
	rest := plist[idx+len(needle):]
	openIdx := strings.Index(rest, "<string>")
	if openIdx < 0 {
		return ""
	}
	rest = rest[openIdx+len("<string>"):]
	closeIdx := strings.Index(rest, "</string>")
	if closeIdx < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:closeIdx])
}

// enumerateSerialPorts scans /dev/cu.* hardware and USB callout UARTs on macOS without spawning subprocesses.
func enumerateSerialPorts() []serialPortRecord {
	var out []serialPortRecord
	entries, err := os.ReadDir("/dev")
	if err != nil {
		return out
	}
	prefixes := []string{
		"cu.usb", "cu.SLAB", "cu.wch", "cu.URT", "cu.FTDI",
		"cu.modem", "cu.serial", "cu.debug",
	}
	for _, e := range entries {
		bn := e.Name()
		if !strings.HasPrefix(bn, "cu.") || strings.Contains(bn, "Bluetooth") {
			continue
		}
		matched := false
		for _, pfx := range prefixes {
			if strings.HasPrefix(bn, pfx) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		devPath := "/dev/" + bn
		out = append(out, serialPortRecord{
			Path:    devPath,
			Name:    bn,
			Product: "macOS USB/Hardware UART",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// collectHostTelemetry gathers macOS uptime, loadavg, RAM, swap, APFS/volume capacities, and 64-bit NIC counters via XNU syscalls.
func collectHostTelemetry() hostTelemetryRecord {
	var rec hostTelemetryRecord
	rec.Hostname, _ = os.Hostname()
	rec.CPUCores = runtime.NumCPU()
	rec.KernelArch = detectKernelRelease()
	rec.OSRelease = detectDarwinOSRelease()

	// kern.boottime -> struct timeval { int64 tv_sec; int32 tv_usec; int32 pad } (16 bytes on LP64 Darwin)
	if raw, err := syscall.Sysctl("kern.boottime"); err == nil {
		if b, ok := padSysctlBytes(raw, 16); ok {
			bootSec := int64(getLE64(b[0:8]))
			nowSec := time.Now().Unix()
			if bootSec > 0 && nowSec > bootSec {
				rec.UptimeSec = uint64(nowSec - bootSec)
			}
		}
	}

	// vm.loadavg -> struct loadavg { uint32 ldavg[3]; uint32 pad; int64 fscale } (24 bytes on LP64 Darwin)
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

	// hw.memsize -> uint64 physical RAM bytes
	if raw, err := syscall.Sysctl("hw.memsize"); err == nil {
		if b, ok := padSysctlBytes(raw, 8); ok {
			rec.MemTotalBytes = getLE64(b)
		}
	}

	pageSize := uint64(syscall.Getpagesize())
	if pageSize == 0 {
		pageSize = 4096
	}
	freePages, _ := syscall.SysctlUint32("vm.page_free_count")
	specPages, _ := syscall.SysctlUint32("vm.page_speculative_count")
	purgePages, _ := syscall.SysctlUint32("vm.page_purgeable_count")
	availBytes := (uint64(freePages) + uint64(specPages) + uint64(purgePages)) * pageSize
	if memLevel, err := syscall.SysctlUint32("kern.memorystatus_level"); err == nil && memLevel > 0 && memLevel <= 100 && rec.MemTotalBytes > 0 {
		levelAvail := (rec.MemTotalBytes * uint64(memLevel)) / 100
		if levelAvail > availBytes {
			availBytes = levelAvail
		}
	}
	if rec.MemTotalBytes > 0 && availBytes > rec.MemTotalBytes {
		availBytes = rec.MemTotalBytes
	}
	rec.MemAvailBytes = availBytes

	// vm.swapusage -> struct xsw_usage { uint64 total, avail, used; uint32 pagesize; bool encrypted } (32 bytes)
	if raw, err := syscall.Sysctl("vm.swapusage"); err == nil {
		if b, ok := padSysctlBytes(raw, 32); ok {
			rec.SwapTotalBytes = getLE64(b[0:8])
			rec.SwapFreeBytes = getLE64(b[8:16])
		}
	}

	rec.Disks = collectDarwinDisks()
	rec.Nets = collectDarwinNets()
	return rec
}

func collectDarwinDisks() []hostDiskRecord {
	n, err := syscall.Getfsstat(nil, darwinMNTNowait)
	if err != nil || n <= 0 {
		return nil
	}
	buf := make([]syscall.Statfs_t, n+4)
	n, err = syscall.Getfsstat(buf, darwinMNTNowait)
	if err != nil || n <= 0 {
		return nil
	}
	if n > len(buf) {
		n = len(buf)
	}
	skipFS := map[string]bool{
		"devfs": true, "autofs": true, "nfs": true, "smbfs": true,
		"webdav": true, "mtmfs": true, "procfs": true, "fdesc": true,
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
		if strings.HasPrefix(mnt, "/dev") || strings.HasPrefix(mnt, "/System/Volumes/") ||
			strings.HasPrefix(mnt, "/private/var/vm") {
			continue
		}
		bsize := uint64(st.Bsize)
		if bsize == 0 {
			continue
		}
		total := st.Blocks * bsize
		if total == 0 {
			continue
		}
		avail := st.Bavail * bsize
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

func collectDarwinIfData64Counters() map[uint16][2]uint64 {
	counters := make(map[uint16][2]uint64)
	rib2, err := syscall.RouteRIB(syscall.NET_RT_IFLIST2, 0)
	if err != nil {
		return counters
	}
	const sizeofIfMsghdr2 = 0xa0 // 160 bytes: header(32) + if_data64(128)
	for len(rib2) >= 4 {
		msgLen := int(getLE16(rib2[0:2]))
		if msgLen < 4 || msgLen > len(rib2) {
			break
		}
		msgType := rib2[3]
		if msgType == syscall.RTM_IFINFO2 && msgLen >= sizeofIfMsghdr2 {
			ifIndex := getLE16(rib2[12:14])
			ibytes := getLE64(rib2[96:104])
			obytes := getLE64(rib2[104:112])
			counters[ifIndex] = [2]uint64{ibytes, obytes}
		}
		rib2 = rib2[msgLen:]
	}
	return counters
}

func collectDarwinNets() []hostNetRecord {
	rib, err := syscall.RouteRIB(syscall.NET_RT_IFLIST, 0)
	if err != nil {
		return nil
	}
	msgs, err := syscall.ParseRoutingMessage(rib)
	if err != nil {
		return nil
	}
	counters64 := collectDarwinIfData64Counters()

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
			rx := uint64(m.Header.Data.Ibytes)
			tx := uint64(m.Header.Data.Obytes)
			if c64, ok := counters64[m.Header.Index]; ok {
				rx, tx = c64[0], c64[1]
			}
			if _, exists := byIdx[m.Header.Index]; !exists {
				order = append(order, m.Header.Index)
			}
			byIdx[m.Header.Index] = &ifaceAcc{
				valid: true,
				rec: hostNetRecord{
					Name:    ifName,
					State:   state,
					RXBytes: rx,
					TXBytes: tx,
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
				// Strip KAME embedded interface scope index from link-local fe80::/10 addresses.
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
