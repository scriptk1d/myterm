/**
 * @file serial_enum.go
 * @brief Local and remote SSH serial port enumeration with associated USB/PCI/ACPI hardware device metadata.
 * @ingroup protocol
 */
package protocol

import (
	"myterm/pkg/remoteagent"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"go.bug.st/serial"
	"myterm/pkg/sysfallback"
)

// SerialPortDetail describes a discovered local or remote serial port alongside its associated hardware device.
type SerialPortDetail struct {
	Path         string // Device path, e.g. "/dev/ttyACM0", "/dev/ttyUSB0", "COM3"
	Name         string // Short port name, e.g. "ttyACM0", "COM3"
	Description  string // Associated hardware model/product, e.g. "Digilent USB-JTAG/UART" or "CP2102N USB to UART Bridge"
	Manufacturer string // Hardware vendor, e.g. "FTDI", "Silicon Labs", "Xilinx"
	VIDPID       string // USB Vendor:Product hex pair, e.g. "0403:6010"
	SerialNumber string // USB iSerial or board serial number
	Driver       string // Kernel/OS driver, e.g. "ftdi_sio", "cp210x", "cdc_acm", "ch341", "uart8250"
	ByIDPath     string // Persistent Linux /dev/serial/by-id/... symlink if present
	Transport    string // "USB", "ACM", "UART", "Bluetooth", "PTY"
	IsRemote     bool   // True when enumerated from a remote SSH target host
	HostLabel    string // "Local" or remote SSH target host
}

// SummaryLine formats a concise, human-friendly associated hardware summary for UI display.
func (d SerialPortDetail) SummaryLine() string {
	var parts []string
	desc := strings.TrimSpace(d.Description)
	mfg := strings.TrimSpace(d.Manufacturer)
	if mfg != "" && desc != "" && !strings.Contains(strings.ToLower(desc), strings.ToLower(mfg)) {
		parts = append(parts, mfg+" "+desc)
	} else if desc != "" {
		parts = append(parts, desc)
	} else if mfg != "" {
		parts = append(parts, mfg)
	}
	if d.VIDPID != "" {
		parts = append(parts, "USB "+strings.ToLower(d.VIDPID))
	}
	if d.SerialNumber != "" {
		parts = append(parts, "SN:"+d.SerialNumber)
	}
	if d.Driver != "" {
		parts = append(parts, d.Driver)
	}
	if len(parts) == 0 {
		if d.Transport != "" {
			return d.Transport + " Serial Port"
		}
		return "Hardware UART / Serial Port"
	}
	return strings.Join(parts, " · ")
}

// Well-known USB Serial Vendor IDs for friendly fallback naming when sysfs product strings are omitted.
var knownUSBSerialVendors = map[string]string{
	"0403": "FTDI",
	"10c4": "Silicon Labs (CP210x)",
	"1a86": "QinHeng (CH340/CH341)",
	"067b": "Prolific (PL2303)",
	"2341": "Arduino",
	"2e8a": "Raspberry Pi Pico",
	"303a": "Espressif ESP32",
	"0483": "STMicroelectronics STM32",
	"0d28": "ARM DAPLink / CMSIS-DAP",
	"1366": "SEGGER J-Link",
	"03fd": "Xilinx / AMD FPGA",
	"1443": "Digilent FPGA",
}

func readTrimmedFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// walkLinuxSysfsUSB walks up from `/sys/class/tty/<name>/device` to locate USB idVendor, idProduct, product, manufacturer, and serial.
func walkLinuxSysfsUSB(sysTTYDir string) (mfg, prod, vidpid, sn, drv string) {
	devLink := filepath.Join(sysTTYDir, "device")
	realDev, err := filepath.EvalSymlinks(devLink)
	if err != nil || realDev == "" {
		return "", "", "", "", ""
	}
	if drvTarget, dErr := filepath.EvalSymlinks(filepath.Join(realDev, "driver")); dErr == nil && drvTarget != "" {
		drv = filepath.Base(drvTarget)
	}

	cur := realDev
	for depth := 0; depth < 6 && cur != "/" && cur != "."; depth++ {
		vid := readTrimmedFile(filepath.Join(cur, "idVendor"))
		pid := readTrimmedFile(filepath.Join(cur, "idProduct"))
		if vid != "" && pid != "" && vidpid == "" {
			vidpid = strings.ToLower(vid) + ":" + strings.ToLower(pid)
		}
		if prod == "" {
			prod = readTrimmedFile(filepath.Join(cur, "product"))
		}
		if mfg == "" {
			mfg = readTrimmedFile(filepath.Join(cur, "manufacturer"))
		}
		if sn == "" {
			sn = readTrimmedFile(filepath.Join(cur, "serial"))
		}
		if drv == "" {
			if dt, dErr := filepath.EvalSymlinks(filepath.Join(cur, "driver")); dErr == nil && dt != "" {
				drv = filepath.Base(dt)
			}
		}
		if vidpid != "" && (prod != "" || mfg != "") {
			break
		}
		cur = filepath.Dir(cur)
	}
	if mfg == "" && len(vidpid) >= 4 {
		if known, ok := knownUSBSerialVendors[vidpid[:4]]; ok {
			mfg = known
		}
	}
	return mfg, prod, vidpid, sn, drv
}

func classifySerialTransport(devName, vidpid, drv string) string {
	lower := strings.ToLower(devName)
	switch {
	case strings.Contains(lower, "ttyacm") || drv == "cdc_acm":
		return "USB-ACM"
	case strings.Contains(lower, "ttyusb") || vidpid != "":
		return "USB-UART"
	case strings.Contains(lower, "rfcomm") || strings.Contains(lower, "bluetooth"):
		return "Bluetooth"
	case strings.Contains(lower, "pts/") || strings.Contains(lower, "vtty"):
		return "PTY"
	default:
		return "UART"
	}
}

// EnumerateLocalSerialPorts discovers available local serial ports along with their associated hardware devices.
func EnumerateLocalSerialPorts() []SerialPortDetail {
	seen := make(map[string]int)
	var out []SerialPortDetail

	upsert := func(item SerialPortDetail) {
		if item.Path == "" {
			return
		}
		if item.Name == "" {
			item.Name = filepath.Base(item.Path)
		}
		if item.HostLabel == "" {
			item.HostLabel = "Local"
		}
		if idx, exists := seen[item.Path]; exists {
			cur := out[idx]
			if cur.Description == "" && item.Description != "" {
				cur.Description = item.Description
			}
			if cur.Manufacturer == "" && item.Manufacturer != "" {
				cur.Manufacturer = item.Manufacturer
			}
			if cur.VIDPID == "" && item.VIDPID != "" {
				cur.VIDPID = item.VIDPID
			}
			if cur.ByIDPath == "" && item.ByIDPath != "" {
				cur.ByIDPath = item.ByIDPath
			}
			if cur.Driver == "" && item.Driver != "" {
				cur.Driver = item.Driver
			}
			out[idx] = cur
			return
		}
		seen[item.Path] = len(out)
		out = append(out, item)
	}

	switch runtime.GOOS {
	case "linux":
		// Map persistent /dev/serial/by-id/* symlinks to their canonical /dev/tty* targets
		byIDMap := make(map[string]string)
		if entries, err := os.ReadDir("/dev/serial/by-id"); err == nil {
			for _, e := range entries {
				fullLink := filepath.Join("/dev/serial/by-id", e.Name())
				if target, tErr := filepath.EvalSymlinks(fullLink); tErr == nil && target != "" {
					byIDMap[target] = fullLink
				}
			}
		}

		// Scan /sys/class/tty for physical & USB UARTs
		if ttys, err := os.ReadDir("/sys/class/tty"); err == nil {
			for _, e := range ttys {
				name := e.Name()
				isCandidate := strings.HasPrefix(name, "ttyUSB") ||
					strings.HasPrefix(name, "ttyACM") ||
					strings.HasPrefix(name, "ttyAMA") ||
					strings.HasPrefix(name, "ttyTHS") ||
					strings.HasPrefix(name, "ttyCH34") ||
					strings.HasPrefix(name, "ttyXRUSB") ||
					strings.HasPrefix(name, "rfcomm")

				sysDir := filepath.Join("/sys/class/tty", name)
				if !isCandidate && strings.HasPrefix(name, "ttyS") {
					// Include onboard 8250/16550 UARTs only if actually populated (type != "0" and != "")
					uartType := readTrimmedFile(filepath.Join(sysDir, "type"))
					if uartType != "" && uartType != "0" {
						isCandidate = true
					}
				}
				if !isCandidate {
					continue
				}
				devPath := filepath.Join("/dev", name)
				if _, stErr := os.Stat(devPath); stErr != nil {
					continue
				}
				mfg, prod, vidpid, sn, drv := walkLinuxSysfsUSB(sysDir)
				byID := byIDMap[devPath]
				if prod == "" && byID != "" {
					prod = strings.TrimPrefix(filepath.Base(byID), "usb-")
				}
				if prod == "" && strings.HasPrefix(name, "ttyS") {
					prod = "Onboard 16550A/ACPI Hardware UART"
				}
				upsert(SerialPortDetail{
					Path:         devPath,
					Name:         name,
					Description:  prod,
					Manufacturer: mfg,
					VIDPID:       vidpid,
					SerialNumber: sn,
					Driver:       drv,
					ByIDPath:     byID,
					Transport:    classifySerialTransport(name, vidpid, drv),
					HostLabel:    "Local",
				})
			}
		}

	case "windows":
		ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
		outStr, err := sysfallback.ExecHostWindowsPowerShellWithFallback(
			ctx,
			`Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match '\(COM\d+\)' } | ForEach-Object { "$($_.Name)|$($_.Manufacturer)|$($_.PNPDeviceID)" }`,
			`reg query HKLM\HARDWARE\DEVICEMAP\SERIALCOMM`,
			nil,
		)
		cancel()
		if err == nil || strings.TrimSpace(outStr) != "" {
			for _, line := range strings.Split(outStr, "\n") {
				if strings.Contains(line, "REG_SZ") {
					fields := strings.Fields(line)
					if len(fields) >= 3 && strings.HasPrefix(strings.ToUpper(fields[len(fields)-1]), "COM") {
						comPort := strings.ToUpper(fields[len(fields)-1])
						upsert(SerialPortDetail{
							Path:        comPort,
							Name:        comPort,
							Description: "Windows Hardware UART",
							Transport:   classifySerialTransport(comPort, "", ""),
							HostLabel:   "Local",
						})
					}
					continue
				}
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				parts := strings.Split(line, "|")
				friendly := parts[0]
				var mfg, pnp string
				if len(parts) > 1 {
					mfg = strings.TrimSpace(parts[1])
				}
				if len(parts) > 2 {
					pnp = strings.TrimSpace(parts[2])
				}
				comIdx := strings.LastIndex(friendly, "(COM")
				if comIdx >= 0 {
					endIdx := strings.IndexByte(friendly[comIdx:], ')')
					if endIdx > 4 {
						comPort := friendly[comIdx+1 : comIdx+endIdx]
						desc := strings.TrimSpace(friendly[:comIdx])
						var vidpid string
						uPnP := strings.ToUpper(pnp)
						if vIdx := strings.Index(uPnP, "VID_"); vIdx >= 0 && len(uPnP) >= vIdx+17 && strings.Contains(uPnP[vIdx:], "PID_") {
							pIdx := strings.Index(uPnP[vIdx:], "PID_")
							if pIdx >= 0 && len(uPnP[vIdx+pIdx:]) >= 8 {
								vidpid = strings.ToLower(uPnP[vIdx+4:vIdx+8] + ":" + uPnP[vIdx+pIdx+4:vIdx+pIdx+8])
							}
						}
						upsert(SerialPortDetail{
							Path:         comPort,
							Name:         comPort,
							Description:  desc,
							Manufacturer: mfg,
							VIDPID:       vidpid,
							Transport:    classifySerialTransport(comPort, vidpid, ""),
							HostLabel:    "Local",
						})
					}
				}
			}
		}
	}

	// Merge any additional ports discovered by go.bug.st/serial
	if ports, err := serial.GetPortsList(); err == nil {
		for _, p := range ports {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if runtime.GOOS == "linux" && strings.HasPrefix(filepath.Base(p), "ttyS") {
				// Skip phantom unpopulated /dev/ttyS4..31 if sysfs says type == 0
				sysType := readTrimmedFile(filepath.Join("/sys/class/tty", filepath.Base(p), "type"))
				if sysType == "0" {
					continue
				}
			}
			upsert(SerialPortDetail{
				Path:      p,
				Name:      filepath.Base(p),
				Transport: classifySerialTransport(p, "", ""),
				HostLabel: "Local",
			})
		}
	}

	sortSerialPortDetails(out)
	return out
}

func sortSerialPortDetails(list []SerialPortDetail) {
	rank := func(d SerialPortDetail) int {
		if d.VIDPID != "" || strings.HasPrefix(d.Transport, "USB") {
			return 0
		}
		if d.Description != "" {
			return 1
		}
		return 2
	}
	sort.SliceStable(list, func(i, j int) bool {
		ri, rj := rank(list[i]), rank(list[j])
		if ri != rj {
			return ri < rj
		}
		return list[i].Path < list[j].Path
	})
}

// BuildRemoteSerialProbeScript returns a single-roundtrip POSIX shell script that enumerates physical & USB serial ports
// and their associated sysfs hardware metadata (`__SER__|path|mfg|prod|vidpid|serial|driver|byid`) on a remote SSH host.
func BuildRemoteSerialProbeScript() string {
	return strings.Join([]string{
		`# __CTR_RT__ remote serial hardware probe`,
		sysfallback.StandardPOSIXPathExport,
		sysfallback.PortablePOSIXRealpathSnippet,
		`for sysd in /sys/class/tty/ttyUSB* /sys/class/tty/ttyACM* /sys/class/tty/ttyAMA* /sys/class/tty/ttyTHS* /sys/class/tty/ttyCH34* /sys/class/tty/ttyXRUSB* /sys/class/tty/rfcomm* /sys/class/tty/ttyS*; do`,
		`  [ -e "$sysd" ] || continue`,
		`  bn=$(basename "$sysd")`,
		`  dev="/dev/$bn"`,
		`  [ -e "$dev" ] || continue`,
		`  case "$bn" in ttyS*)`,
		`    ut=$(cat "$sysd/type" 2>/dev/null || echo "0")`,
		`    [ "$ut" = "0" ] || [ -z "$ut" ] && continue`,
		`    ;;`,
		`  esac`,
		`  drv=""`,
		`  [ -L "$sysd/device/driver" ] && drv=$(basename "$(readlink "$sysd/device/driver" 2>/dev/null)" 2>/dev/null)`,
		`  mfg=""; prod=""; vid=""; pid=""; sn=""`,
		`  cur=$(_myterm_realpath "$sysd/device" 2>/dev/null || echo "")`,
		`  for _step in 1 2 3 4 5; do`,
		`    [ -z "$cur" ] || [ "$cur" = "/" ] && break`,
		`    [ -z "$vid" ] && [ -f "$cur/idVendor" ] && vid=$(cat "$cur/idVendor" 2>/dev/null)`,
		`    [ -z "$pid" ] && [ -f "$cur/idProduct" ] && pid=$(cat "$cur/idProduct" 2>/dev/null)`,
		`    [ -z "$prod" ] && [ -f "$cur/product" ] && prod=$(cat "$cur/product" 2>/dev/null)`,
		`    [ -z "$mfg" ] && [ -f "$cur/manufacturer" ] && mfg=$(cat "$cur/manufacturer" 2>/dev/null)`,
		`    [ -z "$sn" ] && [ -f "$cur/serial" ] && sn=$(cat "$cur/serial" 2>/dev/null)`,
		`    cur=$(dirname "$cur")`,
		`  done`,
		`  vidpid=""`,
		`  [ -n "$vid" ] && [ -n "$pid" ] && vidpid="${vid}:${pid}"`,
		`  byid=""`,
		`  if [ -d /dev/serial/by-id ]; then`,
		`    for lnk in /dev/serial/by-id/*; do`,
		`      [ -L "$lnk" ] || continue`,
		`      tgt=$(_myterm_realpath "$lnk" 2>/dev/null || echo "")`,
		`      if [ "$tgt" = "$dev" ]; then byid="$lnk"; break; fi`,
		`    done`,
		`  fi`,
		`  printf '__SER__|%s|%s|%s|%s|%s|%s|%s\n' "$dev" "$mfg" "$prod" "$vidpid" "$sn" "$drv" "$byid"`,
		`done`,
		`for macdev in /dev/cu.usb* /dev/cu.SLAB* /dev/cu.wch*; do`,
		`  [ -e "$macdev" ] || continue`,
		`  printf '__SER__|%s||macOS USB UART||||\n' "$macdev"`,
		`done`,
		`true`,
	}, "\n")
}

// ParseRemoteSerialProbeOutput parses `__SER__|...` records emitted by BuildRemoteSerialProbeScript.
func ParseRemoteSerialProbeOutput(raw string, hostLabel string) []SerialPortDetail {
	if hostLabel == "" {
		hostLabel = "Remote SSH"
	}
	var out []SerialPortDetail
	seen := make(map[string]bool)

	raw = sysfallback.NormalizeWindowsText(raw)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if strings.Contains(line, "REG_SZ") {
			fields := strings.Fields(line)
			if len(fields) >= 3 && strings.HasPrefix(strings.ToUpper(fields[len(fields)-1]), "COM") {
				com := strings.ToUpper(fields[len(fields)-1])
				if !seen[com] {
					seen[com] = true
					out = append(out, SerialPortDetail{
						Path:        com,
						Name:        com,
						Description: "Windows Hardware UART",
						Transport:   classifySerialTransport(com, "", ""),
						HostLabel:   hostLabel,
					})
				}
			}
			continue
		}
		if !strings.HasPrefix(line, "__SER__|") {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) < 8 {
			continue
		}
		devPath := strings.TrimSpace(parts[1])
		if devPath == "" || seen[devPath] {
			continue
		}
		seen[devPath] = true
		mfg := strings.TrimSpace(parts[2])
		prod := strings.TrimSpace(parts[3])
		vidpid := strings.ToLower(strings.TrimSpace(parts[4]))
		if vidpid == "0000:0000" {
			vidpid = ""
		}
		sn := strings.TrimSpace(parts[5])
		drv := strings.TrimSpace(parts[6])
		byID := strings.TrimSpace(parts[7])

		if mfg == "" && len(vidpid) >= 4 {
			if known, ok := knownUSBSerialVendors[vidpid[:4]]; ok {
				mfg = known
			}
		}
		name := filepath.Base(devPath)
		if prod == "" && byID != "" {
			prod = strings.TrimPrefix(filepath.Base(byID), "usb-")
		}
		if prod == "" && strings.HasPrefix(name, "ttyS") {
			prod = "Remote 16550A Hardware UART"
		}

		out = append(out, SerialPortDetail{
			Path:         devPath,
			Name:         name,
			Description:  prod,
			Manufacturer: mfg,
			VIDPID:       vidpid,
			SerialNumber: sn,
			Driver:       drv,
			ByIDPath:     byID,
			Transport:    classifySerialTransport(name, vidpid, drv),
			IsRemote:     true,
			HostLabel:    hostLabel,
		})
	}
	sortSerialPortDetails(out)
	return out
}

// EnumerateRemoteSerialPorts discovers serial ports and their associated hardware devices on a remote SSH host.
func EnumerateRemoteSerialPorts(
	ctx context.Context,
	execFn func(ctx context.Context, command string) (string, error),
	hostLabel string,
) ([]SerialPortDetail, error) {
	if execFn == nil {
		return nil, fmt.Errorf("remote command execution hook is nil")
	}
	raw, err := execFn(ctx, BuildRemoteSerialProbeScript())
	parsed := ParseRemoteSerialProbeOutput(raw, hostLabel)
	if err != nil && len(parsed) == 0 {
		return nil, err
	}
	return parsed, nil
}

// ConvertAgentSerialRecords maps native `remoteagent.SerialPortRecord` entries into rich UI `SerialPortDetail` items.
func ConvertAgentSerialRecords(records []remoteagent.SerialPortRecord, hostLabel string) []SerialPortDetail {
	if hostLabel == "" {
		hostLabel = "Remote SSH"
	}
	out := make([]SerialPortDetail, 0, len(records))
	for _, r := range records {
		mfg := strings.TrimSpace(r.Manufacturer)
		prod := strings.TrimSpace(r.Product)
		vidpid := strings.ToLower(strings.TrimSpace(r.VIDPID))
		if vidpid == "0000:0000" {
			vidpid = ""
		}
		if mfg == "" && len(vidpid) >= 4 {
			if known, ok := knownUSBSerialVendors[vidpid[:4]]; ok {
				mfg = known
			}
		}
		name := r.Name
		if name == "" {
			name = filepath.Base(r.Path)
		}
		if prod == "" && r.ByIDPath != "" {
			prod = strings.TrimPrefix(filepath.Base(r.ByIDPath), "usb-")
		}
		if prod == "" && strings.HasPrefix(name, "ttyS") {
			prod = "Remote 16550A Hardware UART"
		}
		out = append(out, SerialPortDetail{
			Path:         r.Path,
			Name:         name,
			Description:  prod,
			Manufacturer: mfg,
			VIDPID:       vidpid,
			SerialNumber: strings.TrimSpace(r.SerialNumber),
			Driver:       strings.TrimSpace(r.Driver),
			ByIDPath:     strings.TrimSpace(r.ByIDPath),
			Transport:    classifySerialTransport(name, vidpid, r.Driver),
			IsRemote:     true,
			HostLabel:    hostLabel,
		})
	}
	sortSerialPortDetails(out)
	return out
}

func encodePowerShellBase64UTF16LE(script string) string {
	utf16Buf := make([]byte, 0, len(script)*2)
	for _, r := range script {
		if r <= 0xFFFF {
			utf16Buf = append(utf16Buf, byte(r), byte(r>>8))
		} else {
			r -= 0x10000
			hi := 0xD800 + ((r >> 10) & 0x3FF)
			lo := 0xDC00 + (r & 0x3FF)
			utf16Buf = append(utf16Buf, byte(hi), byte(hi>>8), byte(lo), byte(lo>>8))
		}
	}
	return base64.StdEncoding.EncodeToString(utf16Buf)
}

// WindowsRemoteSerialProbePSScript returns the PowerShell script used to enumerate `COM` ports and USB VID:PID/serial
// hardware metadata (`__SER__|COMx|mfg|desc|vid:pid|serial|usbser|`) on a remote Windows OpenSSH server.
func WindowsRemoteSerialProbePSScript() string {
	return `$ErrorActionPreference = 'SilentlyContinue'
$seen = @{}
Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match '\((COM\d+)\)' } | ForEach-Object {
    $com = $Matches[1].ToUpper()
    $seen[$com] = $true
    $desc = ($_.Name -replace '\s*\(COM\d+\)\s*', '').Trim()
    if (-not $desc) { $desc = 'Windows Serial Port' }
    $mfg = ([string]$_.Manufacturer).Replace('|', ' ').Trim()
    $pnp = [string]$_.PNPDeviceID
    $vp = ''
    if ($pnp -match 'VID_([0-9A-Fa-f]{4}).*PID_([0-9A-Fa-f]{4})') {
        $vp = ($Matches[1] + ':' + $Matches[2]).ToLower()
    }
    $sn = ''
    if ($pnp -match '\([^\]+)$') {
        $sn = $Matches[1].Replace('|', '').Trim()
    }
    $drv = ([string]$_.Service).Replace('|', '').Trim()
    if (-not $drv) { $drv = 'usbser' }
    Write-Output ("__SER__|$com|$mfg|$desc|$vp|$sn|$drv|")
}
[System.IO.Ports.SerialPort]::GetPortNames() | ForEach-Object {
    $c = ([string]$_).Trim().ToUpper()
    if ($c -and -not $seen.ContainsKey($c)) {
        $seen[$c] = $true
        Write-Output ("__SER__|$c||Windows Hardware UART|||Serial|")
    }
}`
}

// BuildWindowsRemoteSerialProbeCommand returns a shell-agnostic (`cmd.exe` & `PowerShell` safe) `-EncodedCommand`
// invocation that enumerates physical & USB `COM` ports on a remote Windows SSH host.
func BuildWindowsRemoteSerialProbeCommand() string {
	return sysfallback.BuildRemoteWindowsPowerShellWithCmdFallback(
		WindowsRemoteSerialProbePSScript(),
		`reg query HKLM\HARDWARE\DEVICEMAP\SERIALCOMM`,
	)
}

// EnumerateWindowsRemoteSerialPorts discovers `COM` serial ports and associated PnP USB hardware details on a remote Windows SSH host.
func EnumerateWindowsRemoteSerialPorts(
	ctx context.Context,
	execFn func(ctx context.Context, command string) (string, error),
	hostLabel string,
) ([]SerialPortDetail, error) {
	if execFn == nil {
		return nil, fmt.Errorf("remote command execution hook is nil")
	}
	raw, err := sysfallback.ExecRemoteWindowsWithFallback(
		ctx,
		execFn,
		WindowsRemoteSerialProbePSScript(),
		`reg query HKLM\HARDWARE\DEVICEMAP\SERIALCOMM`,
		"",
	)
	parsed := ParseRemoteSerialProbeOutput(raw, hostLabel)
	if err != nil && len(parsed) == 0 {
		return nil, err
	}
	return parsed, nil
}

// EnumerateRemoteSerialPortsViaBridge discovers serial hardware on a remote SSH host when targetOS is unspecified,
// using the fileless `memfd` agent or POSIX sysfs probe first and automatically falling back to Windows WMI/SerialPort probing.
func EnumerateRemoteSerialPortsViaBridge(
	ctx context.Context,
	bridge RemoteSerialExecBridge,
	hostLabel string,
) ([]SerialPortDetail, error) {
	return EnumerateRemoteSerialPortsViaBridgeForOS(ctx, bridge, hostLabel, "")
}

// EnumerateRemoteSerialPortsViaBridgeForOS discovers serial hardware on a remote SSH host tailored to `targetOS`
// (`"windows"` skips ELF/POSIX probes and runs PowerShell PnP/COM enumeration directly).
func EnumerateRemoteSerialPortsViaBridgeForOS(
	ctx context.Context,
	bridge RemoteSerialExecBridge,
	hostLabel string,
	targetOS string,
) ([]SerialPortDetail, error) {
	if bridge == nil {
		return nil, fmt.Errorf("remote SSH bridge is nil")
	}
	normOS := strings.ToLower(strings.TrimSpace(targetOS))
	if strings.Contains(normOS, "win") {
		return EnumerateWindowsRemoteSerialPorts(ctx, bridge.ExecCommand, hostLabel)
	}
	if provider, ok := bridge.(RemoteAgentProvider); ok {
		if cli, err := provider.EnsureRemoteAgent(ctx, false); err == nil {
			if recs, eErr := cli.EnumerateSerialPorts(ctx); eErr == nil {
				return ConvertAgentSerialRecords(recs, hostLabel), nil
			}
		}
	}
	ports, pErr := EnumerateRemoteSerialPorts(ctx, bridge.ExecCommand, hostLabel)
	if len(ports) > 0 || normOS == "linux" || normOS == "darwin" {
		return ports, pErr
	}
	// Unknown targetOS with 0 POSIX `/dev/tty*` matches (e.g. unprobed Windows SSH bookmark): try Windows COM enumeration!
	if winPorts, wErr := EnumerateWindowsRemoteSerialPorts(ctx, bridge.ExecCommand, hostLabel); len(winPorts) > 0 || pErr != nil && wErr == nil {
		return winPorts, nil
	}
	return ports, pErr
}
