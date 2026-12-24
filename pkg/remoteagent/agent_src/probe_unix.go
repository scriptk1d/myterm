//go:build myterm_agent_standalone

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

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func detectKernelRelease() string {
	if s := readTrim("/proc/sys/kernel/osrelease"); s != "" {
		return runtime.GOOS + " " + s + " (" + runtime.GOARCH + ")"
	}
	return runtime.GOOS + "/" + runtime.GOARCH
}

// enumerateSerialPorts scans `/sys/class/tty` (Linux), `/dev/cu.*` (macOS), or `/dev/cua*` (FreeBSD)
// purely in native Go syscalls without spawning any external processes.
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
			"ttyCH34", "ttyXRUSB", "rfcomm", "ttyMSM", "ttyLP", "ttyS",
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

	if devEntries, err := os.ReadDir("/dev"); err == nil {
		for _, e := range devEntries {
			bn := e.Name()
			isMac := strings.HasPrefix(bn, "cu.usb") || strings.HasPrefix(bn, "cu.SLAB") || strings.HasPrefix(bn, "cu.wch") || strings.HasPrefix(bn, "cu.debug")
			isBSD := strings.HasPrefix(bn, "cuaU") || (strings.HasPrefix(bn, "cuau") && !strings.HasSuffix(bn, ".init") && !strings.HasSuffix(bn, ".lock"))
			if !isMac && !isBSD {
				continue
			}
			devPath := "/dev/" + bn
			if seen[devPath] {
				continue
			}
			seen[devPath] = true
			desc := "Hardware UART"
			if isMac {
				desc = "macOS USB UART"
			} else if strings.HasPrefix(bn, "cuaU") {
				desc = "FreeBSD USB UART"
			}
			out = append(out, serialPortRecord{
				Path:    devPath,
				Name:    bn,
				Product: desc,
			})
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// collectHostTelemetry reads `/proc`, `/sys/class/net`, and `syscall.Statfs` directly without importing `net` or spawning subprocesses.
func collectHostTelemetry() hostTelemetryRecord {
	var rec hostTelemetryRecord
	rec.Hostname, _ = os.Hostname()
	rec.CPUCores = runtime.NumCPU()
	rec.KernelArch = detectKernelRelease()

	if osRel, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(osRel), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				rec.OSRelease = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"' `)
				break
			}
		}
	}
	if rec.OSRelease == "" {
		rec.OSRelease = runtime.GOOS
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
			rec.LoadAvg = fields[0] + " · " + fields[1] + " · " + fields[2]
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

	skipFS := map[string]bool{
		"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "tmpfs": true,
		"cgroup": true, "cgroup2": true, "pstore": true, "bpf": true, "tracefs": true,
		"debugfs": true, "securityfs": true, "hugetlbfs": true, "mqueue": true,
		"fusectl": true, "configfs": true, "autofs": true, "squashfs": true, "overlay": true,
		"nfs": true, "nfs4": true, "cifs": true, "smbfs": true,
	}
	seenMounts := make(map[string]bool)
	if mntRaw, err := os.ReadFile("/proc/mounts"); err == nil {
		for _, line := range strings.Split(string(mntRaw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			dev, mnt, fstype := fields[0], fields[1], fields[2]
			if skipFS[fstype] || seenMounts[mnt] {
				continue
			}
			if strings.HasPrefix(mnt, "/proc") || strings.HasPrefix(mnt, "/sys") || strings.HasPrefix(mnt, "/dev") || strings.HasPrefix(mnt, "/snap") {
				continue
			}
			var st syscall.Statfs_t
			if err := syscall.Statfs(mnt, &st); err != nil {
				continue
			}
			bsize := uint64(st.Bsize)
			total := uint64(st.Blocks) * bsize
			if total == 0 {
				continue
			}
			availBlocks := int64(st.Bavail)
			if availBlocks < 0 {
				availBlocks = 0
			}
			avail := uint64(availBlocks) * bsize
			free := uint64(st.Bfree) * bsize
			used := uint64(0)
			if total > free {
				used = total - free
			}
			seenMounts[mnt] = true
			rec.Disks = append(rec.Disks, hostDiskRecord{
				Filesystem: dev,
				Mount:      mnt,
				TotalBytes: total,
				UsedBytes:  used,
				AvailBytes: avail,
			})
		}
	}

	// Parse `/proc/net/if_inet6` for IPv6 addresses per interface without importing `net`
	v6Addrs := make(map[string][]string)
	if inet6Raw, err := os.ReadFile("/proc/net/if_inet6"); err == nil {
		for _, line := range strings.Split(string(inet6Raw), "\n") {
			f := strings.Fields(line)
			if len(f) >= 6 && len(f[0]) == 32 {
				ifName := f[5]
				if ifName == "lo" {
					continue
				}
				v6 := formatHexIPv6(f[0]) + "/" + strconv.FormatUint(parseHexU64(f[2]), 10)
				v6Addrs[ifName] = append(v6Addrs[ifName], v6)
			}
		}
	}

	// Parse `/proc/net/fib_trie` local host IPv4 addresses or `/proc/net/route` interface mapping
	v4ByIface := parseProcIPv4Addrs()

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
			oper := strings.ToUpper(readTrim(filepath.Join("/sys/class/net", ifName, "operstate")))
			state := "DOWN"
			if oper == "UP" || oper == "UNKNOWN" {
				state = "UP"
			}
			var addrs []string
			addrs = append(addrs, v4ByIface[ifName]...)
			addrs = append(addrs, v6Addrs[ifName]...)
			rec.Nets = append(rec.Nets, hostNetRecord{
				Name:    ifName,
				State:   state,
				Addrs:   addrs,
				RXBytes: rx,
				TXBytes: tx,
			})
		}
	}

	return rec
}

func parseHexU64(h string) uint64 {
	v, _ := strconv.ParseUint(h, 16, 64)
	return v
}

func formatHexIPv6(hex32 string) string {
	var groups [8]string
	for i := 0; i < 8; i++ {
		g := strings.TrimLeft(hex32[i*4:(i+1)*4], "0")
		if g == "" {
			g = "0"
		}
		groups[i] = g
	}
	return strings.Join(groups[:], ":")
}

// parseProcIPv4Addrs extracts interface IPv4 addresses via SIOCGIFCONF ioctl on an AF_INET UDP socket (zero `net` package overhead!).
func parseProcIPv4Addrs() map[string][]string {
	out := make(map[string][]string)
	// Fallback/lightweight `/proc/net/route` + `/proc/net/fib_trie` correlation:
	// Collect local `/32 host LOCAL` IPs from `/proc/net/fib_trie` and match subnet routes in `/proc/net/route`.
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
