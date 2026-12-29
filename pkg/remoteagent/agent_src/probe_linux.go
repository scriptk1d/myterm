// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone && linux

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

func detectKernelRelease() string {
	if s := readTrim("/proc/sys/kernel/osrelease"); s != "" {
		return "linux " + s + " (" + runtime.GOARCH + ")"
	}
	return "linux/" + runtime.GOARCH
}

// enumerateSerialPorts discovers Linux hardware and USB UART ports via /sys/class/tty and /dev/serial/by-id with zero forks.
func enumerateSerialPorts() []serialPortRecord {
	var out []serialPortRecord
	seen := make(map[string]bool)

	byIDMap := make(map[string]string)
	if entries, err := os.ReadDir("/dev/serial/by-id"); err == nil {
		for _, e := range entries {
			full := filepath.Join("/dev/serial/by-id", e.Name())
			if tgt, rErr := filepath.EvalSymlinks(full); rErr == nil && tgt != "" {
				byIDMap[tgt] = full
			}
		}
	}

	if entries, err := os.ReadDir("/sys/class/tty"); err == nil {
		prefixes := []string{
			"ttyUSB", "ttyACM", "ttyAMA", "ttyPS", "ttyUL", "ttyTHS",
			"ttyCH34", "ttyXRUSB", "rfcomm", "ttyMSM", "ttyLP", "ttyO",
			"ttymxc", "ttyAML", "ttyRK", "ttyS",
		}
		for _, e := range entries {
			bn := e.Name()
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
			if _, stErr := os.Stat(devPath); stErr != nil {
				continue
			}
			sysDir := filepath.Join("/sys/class/tty", bn)
			if strings.HasPrefix(bn, "ttyS") {
				ut := readTrim(filepath.Join(sysDir, "type"))
				if ut == "" || ut == "0" {
					continue
				}
			}
			var drv, mfg, prod, vid, pid, sn string
			if dLink, lErr := os.Readlink(filepath.Join(sysDir, "device", "driver")); lErr == nil {
				drv = filepath.Base(dLink)
			}
			if devReal, rErr := filepath.EvalSymlinks(filepath.Join(sysDir, "device")); rErr == nil {
				cur := devReal
				for step := 0; step < 6 && cur != "" && cur != "/"; step++ {
					if vid == "" {
						vid = readTrim(filepath.Join(cur, "idVendor"))
					}
					if pid == "" {
						pid = readTrim(filepath.Join(cur, "idProduct"))
					}
					if prod == "" {
						prod = readTrim(filepath.Join(cur, "product"))
					}
					if mfg == "" {
						mfg = readTrim(filepath.Join(cur, "manufacturer"))
					}
					if sn == "" {
						sn = readTrim(filepath.Join(cur, "serial"))
					}
					cur = filepath.Dir(cur)
				}
			}
			vidpid := ""
			if vid != "" && pid != "" {
				vidpid = strings.ToLower(vid + ":" + pid)
			}
			seen[devPath] = true
			out = append(out, serialPortRecord{
				Path:         devPath,
				Name:         bn,
				Manufacturer: mfg,
				Product:      prod,
				VIDPID:       vidpid,
				SerialNumber: sn,
				Driver:       drv,
				ByIDPath:     byIDMap[devPath],
			})
		}
	}

	if ttsEntries, err := os.ReadDir("/dev/usb/tts"); err == nil {
		for _, e := range ttsEntries {
			devPath := "/dev/usb/tts/" + e.Name()
			if seen[devPath] {
				continue
			}
			seen[devPath] = true
			out = append(out, serialPortRecord{
				Path:    devPath,
				Name:    "usb/tts/" + e.Name(),
				Product: "Embedded USB UART",
			})
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// collectHostTelemetry gathers Linux CPU, RAM, Disk Statfs, and Netlink RIB NIC snapshots with zero forks.
func collectHostTelemetry() hostTelemetryRecord {
	var rec hostTelemetryRecord
	rec.Hostname, _ = os.Hostname()
	rec.CPUCores = runtime.NumCPU()
	rec.KernelArch = detectKernelRelease()
	rec.OSRelease = parseOSReleasePrettyName("/etc/os-release")
	if rec.OSRelease == "" {
		rec.OSRelease = "Linux"
	}

	if upRaw := readTrim("/proc/uptime"); upRaw != "" {
		fields := strings.Fields(upRaw)
		if len(fields) > 0 {
			if dot := strings.IndexByte(fields[0], '.'); dot >= 0 {
				fields[0] = fields[0][:dot]
			}
			rec.UptimeSec, _ = strconv.ParseUint(fields[0], 10, 64)
		}
	}

	if laRaw := readTrim("/proc/loadavg"); laRaw != "" {
		fields := strings.Fields(laRaw)
		if len(fields) >= 3 {
			rec.LoadAvg = formatLoadTriplet(fields[0], fields[1], fields[2])
		}
	}

	if stRaw, err := os.ReadFile("/proc/stat"); err == nil {
		firstLine, _, _ := strings.Cut(string(stRaw), "\n")
		fields := strings.Fields(firstLine)
		if len(fields) >= 5 && fields[0] == "cpu" {
			var total, idle uint64
			for i := 1; i < len(fields); i++ {
				v, _ := strconv.ParseUint(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 {
					idle += v
				}
			}
			rec.CPUTotalJiff = total
			rec.CPUIdleJiff = idle
		}
	}

	if memRaw, err := os.ReadFile("/proc/meminfo"); err == nil {
		vals := make(map[string]uint64)
		for _, line := range strings.Split(string(memRaw), "\n") {
			k, rest, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				if v, pErr := strconv.ParseUint(fields[0], 10, 64); pErr == nil {
					vals[strings.TrimSpace(k)] = v * 1024
				}
			}
		}
		rec.MemTotalBytes = vals["MemTotal"]
		if avail, ok := vals["MemAvailable"]; ok && avail > 0 {
			rec.MemAvailBytes = avail
		} else {
			rec.MemAvailBytes = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
		}
		rec.SwapTotalBytes = vals["SwapTotal"]
		rec.SwapFreeBytes = vals["SwapFree"]
	}

	// Kernel syscall.Sysinfo fallback for chroot/container environments with restricted /proc.
	if rec.UptimeSec == 0 || rec.MemTotalBytes == 0 || rec.LoadAvg == "" {
		var si syscall.Sysinfo_t
		if err := syscall.Sysinfo(&si); err == nil {
			if rec.UptimeSec == 0 && si.Uptime > 0 {
				rec.UptimeSec = uint64(si.Uptime)
			}
			if rec.LoadAvg == "" {
				const linuxLoadShift = 65536
				rec.LoadAvg = formatLoadTriplet(
					formatLoadFixed(uint64(si.Loads[0]), linuxLoadShift),
					formatLoadFixed(uint64(si.Loads[1]), linuxLoadShift),
					formatLoadFixed(uint64(si.Loads[2]), linuxLoadShift),
				)
			}
			if rec.MemTotalBytes == 0 {
				unit := uint64(si.Unit)
				if unit == 0 {
					unit = 1
				}
				rec.MemTotalBytes = uint64(si.Totalram) * unit
				rec.MemAvailBytes = (uint64(si.Freeram) + uint64(si.Bufferram)) * unit
				rec.SwapTotalBytes = uint64(si.Totalswap) * unit
				rec.SwapFreeBytes = uint64(si.Freeswap) * unit
			}
		}
	}

	rec.Disks = collectLinuxDisks()
	rec.Nets = collectLinuxNets()
	return rec
}

func collectLinuxDisks() []hostDiskRecord {
	skipFS := map[string]bool{
		"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "tmpfs": true,
		"cgroup": true, "cgroup2": true, "pstore": true, "bpf": true, "tracefs": true,
		"debugfs": true, "securityfs": true, "hugetlbfs": true, "mqueue": true,
		"fusectl": true, "configfs": true, "autofs": true, "squashfs": true, "overlay": true,
		"nfs": true, "nfs4": true, "cifs": true, "smbfs": true, "nsfs": true, "ramfs": true,
	}
	mntRaw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}
	var out []hostDiskRecord
	seenMounts := make(map[string]bool)
	for _, line := range strings.Split(string(mntRaw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		dev := unescapeOctalMountField(fields[0])
		mnt := unescapeOctalMountField(fields[1])
		fstype := fields[2]
		if skipFS[fstype] || seenMounts[mnt] {
			continue
		}
		if strings.HasPrefix(mnt, "/proc") || strings.HasPrefix(mnt, "/sys") ||
			strings.HasPrefix(mnt, "/dev") || strings.HasPrefix(mnt, "/snap") ||
			strings.HasPrefix(mnt, "/run") {
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(mnt, &st); err != nil {
			continue
		}
		bsize := uint64(0)
		if st.Frsize > 0 {
			bsize = uint64(st.Frsize)
		} else if st.Bsize > 0 {
			bsize = uint64(st.Bsize)
		}
		if bsize == 0 {
			continue
		}
		total := uint64(st.Blocks) * bsize
		if total == 0 {
			continue
		}
		avail := uint64(st.Bavail) * bsize
		free := uint64(st.Bfree) * bsize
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

type linuxLinkMeta struct {
	name    string
	up      bool
	loop    bool
	rxBytes uint64
	txBytes uint64
	hasStat bool
}

func collectLinuxNetlinkAddrsAndLinks() (map[string][]string, map[string]linuxLinkMeta, []string) {
	addrsByName := make(map[string][]string)
	metaByName := make(map[string]linuxLinkMeta)
	nameByIndex := make(map[uint32]string)
	var orderedNames []string

	const iflaStats64 = 0x17

	if linkRIB, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC); err == nil {
		if msgs, pErr := syscall.ParseNetlinkMessage(linkRIB); pErr == nil {
			for i := range msgs {
				m := &msgs[i]
				if m.Header.Type != syscall.RTM_NEWLINK || len(m.Data) < syscall.SizeofIfInfomsg {
					continue
				}
				ifIndex := linuxNativeU32(m.Data[4:8])
				flags := linuxNativeU32(m.Data[8:12])
				attrs, aErr := syscall.ParseNetlinkRouteAttr(m)
				if aErr != nil {
					continue
				}
				var ifName string
				var rx, tx uint64
				var hasStat bool
				for _, a := range attrs {
					switch a.Attr.Type {
					case syscall.IFLA_IFNAME:
						ifName = cBytesToString(a.Value)
					case iflaStats64:
						if len(a.Value) >= 40 {
							rx = linuxNativeU64(a.Value[16:24])
							tx = linuxNativeU64(a.Value[24:32])
							hasStat = true
						}
					}
				}
				if ifName == "" {
					continue
				}
				isLoop := (flags&uint32(syscall.IFF_LOOPBACK) != 0) || ifName == "lo"
				nameByIndex[ifIndex] = ifName
				if isLoop {
					continue
				}
				if _, exists := metaByName[ifName]; !exists {
					orderedNames = append(orderedNames, ifName)
				}
				metaByName[ifName] = linuxLinkMeta{
					name:    ifName,
					up:      (flags & uint32(syscall.IFF_UP)) != 0,
					loop:    false,
					rxBytes: rx,
					txBytes: tx,
					hasStat: hasStat,
				}
			}
		}
	}

	if len(nameByIndex) > 0 {
		if addrRIB, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_UNSPEC); err == nil {
			if msgs, pErr := syscall.ParseNetlinkMessage(addrRIB); pErr == nil {
				for i := range msgs {
					m := &msgs[i]
					if m.Header.Type != syscall.RTM_NEWADDR || len(m.Data) < syscall.SizeofIfAddrmsg {
						continue
					}
					family := m.Data[0]
					prefixLen := int(m.Data[1])
					ifIndex := linuxNativeU32(m.Data[4:8])
					ifName := nameByIndex[ifIndex]
					if ifName == "" || ifName == "lo" {
						continue
					}
					attrs, aErr := syscall.ParseNetlinkRouteAttr(m)
					if aErr != nil {
						continue
					}
					switch family {
					case syscall.AF_INET:
						var localIP, addrIP [4]byte
						var hasLocal, hasAddr bool
						for _, a := range attrs {
							if a.Attr.Type == syscall.IFA_LOCAL && len(a.Value) >= 4 {
								copy(localIP[:], a.Value[:4])
								hasLocal = true
							} else if a.Attr.Type == syscall.IFA_ADDRESS && len(a.Value) >= 4 {
								copy(addrIP[:], a.Value[:4])
								hasAddr = true
							}
						}
						chosen := addrIP
						if hasLocal {
							chosen = localIP
						} else if !hasAddr {
							continue
						}
						if chosen[0] == 127 {
							continue
						}
						addrsByName[ifName] = appendUniqueStr(addrsByName[ifName], formatIPv4CIDR(chosen, prefixLen))
					case syscall.AF_INET6:
						for _, a := range attrs {
							if a.Attr.Type == syscall.IFA_ADDRESS && len(a.Value) >= 16 {
								var ip6 [16]byte
								copy(ip6[:], a.Value[:16])
								if isIPv6LoopbackOrUnspecified(ip6) {
									continue
								}
								addrsByName[ifName] = appendUniqueStr(addrsByName[ifName], formatIPv6CIDR(ip6, prefixLen))
							}
						}
					}
				}
			}
		}
	}

	return addrsByName, metaByName, orderedNames
}

func collectLinuxNets() []hostNetRecord {
	nlAddrs, nlMeta, nlOrder := collectLinuxNetlinkAddrsAndLinks()

	// Fallback /proc address parsing only when AF_NETLINK is blocked by strict container seccomp.
	if len(nlAddrs) == 0 {
		for k, list := range parseProcIPv4AddrsFallback() {
			for _, a := range list {
				nlAddrs[k] = appendUniqueStr(nlAddrs[k], a)
			}
		}
		if inet6Raw, err := os.ReadFile("/proc/net/if_inet6"); err == nil {
			for _, line := range strings.Split(string(inet6Raw), "\n") {
				f := strings.Fields(line)
				if len(f) >= 6 && len(f[0]) == 32 && f[5] != "lo" {
					if ip6, ok := decodeHexIPv6(f[0]); ok && !isIPv6LoopbackOrUnspecified(ip6) {
						pfx, _ := strconv.ParseUint(f[2], 16, 8)
						nlAddrs[f[5]] = appendUniqueStr(nlAddrs[f[5]], formatIPv6CIDR(ip6, int(pfx)))
					}
				}
			}
		}
	}

	var out []hostNetRecord
	if ndRaw, err := os.ReadFile("/proc/net/dev"); err == nil {
		for _, line := range strings.Split(string(ndRaw), "\n") {
			namePart, rest, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			ifName := strings.TrimSpace(namePart)
			if ifName == "" || ifName == "lo" {
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) < 9 {
				continue
			}
			rx, _ := strconv.ParseUint(fields[0], 10, 64)
			tx, _ := strconv.ParseUint(fields[8], 10, 64)
			state := "DOWN"
			oper := strings.ToUpper(readTrim(filepath.Join("/sys/class/net", ifName, "operstate")))
			if oper == "UP" || oper == "UNKNOWN" {
				state = "UP"
			} else if oper == "" {
				if m, ok := nlMeta[ifName]; ok && m.up {
					state = "UP"
				}
			}
			out = append(out, hostNetRecord{
				Name:    ifName,
				State:   state,
				Addrs:   nlAddrs[ifName],
				RXBytes: rx,
				TXBytes: tx,
			})
		}
		return out
	}

	// Pure Netlink fallback when /proc/net/dev is unmounted.
	for _, ifName := range nlOrder {
		m := nlMeta[ifName]
		state := "DOWN"
		if m.up {
			state = "UP"
		}
		out = append(out, hostNetRecord{
			Name:    ifName,
			State:   state,
			Addrs:   nlAddrs[ifName],
			RXBytes: m.rxBytes,
			TXBytes: m.txBytes,
		})
	}
	return out
}

func decodeHexIPv6(hex32 string) ([16]byte, bool) {
	var out [16]byte
	if len(hex32) != 32 {
		return out, false
	}
	for i := 0; i < 16; i++ {
		v, err := strconv.ParseUint(hex32[i*2:i*2+2], 16, 8)
		if err != nil {
			return out, false
		}
		out[i] = byte(v)
	}
	return out, true
}

func parseProcIPv4AddrsFallback() map[string][]string {
	out := make(map[string][]string)
	type routeSub struct {
		iface string
		dest  uint32
		mask  uint32
	}
	var subs []routeSub
	if rRaw, err := os.ReadFile("/proc/net/route"); err == nil {
		for idx, line := range strings.Split(string(rRaw), "\n") {
			if idx == 0 {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 8 || f[0] == "lo" {
				continue
			}
			d64, err1 := strconv.ParseUint(f[1], 16, 32)
			m64, err2 := strconv.ParseUint(f[7], 16, 32)
			if err1 == nil && err2 == nil && m64 != 0 {
				subs = append(subs, routeSub{iface: f[0], dest: uint32(d64), mask: uint32(m64)})
			}
		}
	}
	if ftRaw, err := os.ReadFile("/proc/net/fib_trie"); err == nil {
		lines := strings.Split(string(ftRaw), "\n")
		seenIP := make(map[string]bool)
		for i := 1; i < len(lines); i++ {
			if !strings.Contains(lines[i], "/32 host LOCAL") {
				continue
			}
			prev := strings.TrimSpace(lines[i-1])
			prev = strings.TrimPrefix(prev, "|-- ")
			prev = strings.TrimPrefix(prev, "+-- ")
			ipStr := strings.TrimSpace(prev)
			if ipStr == "" || strings.HasPrefix(ipStr, "127.") || seenIP[ipStr] {
				continue
			}
			ipLE, ok := parseIPv4LE(ipStr)
			if !ok {
				continue
			}
			seenIP[ipStr] = true
			for _, sub := range subs {
				if (ipLE & sub.mask) == (sub.dest & sub.mask) {
					out[sub.iface] = append(out[sub.iface], ipStr)
					break
				}
			}
		}
	}
	return out
}

func parseIPv4LE(s string) (uint32, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return 0, false
	}
	var b [4]uint32
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(parts[i], 10, 8)
		if err != nil {
			return 0, false
		}
		b[i] = uint32(v)
	}
	return b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24), true
}

func isLinuxBigEndian() bool {
	switch runtime.GOARCH {
	case "mips", "mips64", "ppc64", "s390x":
		return true
	default:
		return false
	}
}

func linuxNativeU32(b []byte) uint32 {
	if isLinuxBigEndian() {
		return getBE32(b)
	}
	return getLE32(b)
}

func linuxNativeU64(b []byte) uint64 {
	if isLinuxBigEndian() {
		return getBE64(b)
	}
	return getLE64(b)
}
