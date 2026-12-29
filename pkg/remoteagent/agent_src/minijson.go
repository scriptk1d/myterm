// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone

package main

import (
	"strconv"
	"strings"
)

// Zero-reflection RFC 8259 JSON serializer and flat-object parser so myterm-agent avoids importing
// encoding/json, reflect, and fmt (shrinking every cross-compiled static binary by >1.5 MB).

func jsonEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 {
				b.WriteString(`\u00`)
				const hex = "0123456789abcdef"
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0xf])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func jsonBool(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func encodeHelloJSON(h helloInfo) []byte {
	var b strings.Builder
	b.Grow(256)
	b.WriteString(`{"protocol":`)
	b.WriteString(strconv.Itoa(h.Protocol))
	b.WriteString(`,"version":`)
	b.WriteString(jsonEscape(h.Version))
	b.WriteString(`,"goos":`)
	b.WriteString(jsonEscape(h.GOOS))
	b.WriteString(`,"goarch":`)
	b.WriteString(jsonEscape(h.GOARCH))
	b.WriteString(`,"pid":`)
	b.WriteString(strconv.Itoa(h.PID))
	b.WriteString(`,"uid":`)
	b.WriteString(strconv.Itoa(h.UID))
	b.WriteString(`,"exe_path":`)
	b.WriteString(jsonEscape(h.ExePath))
	b.WriteString(`,"exec_mode":`)
	b.WriteString(jsonEscape(h.ExecMode))
	b.WriteString(`,"hostname":`)
	b.WriteString(jsonEscape(h.Hostname))
	b.WriteString(`,"kernel":`)
	b.WriteString(jsonEscape(h.Kernel))
	b.WriteByte('}')
	return []byte(b.String())
}

func encodePinsJSON(p serialPinState) []byte {
	var b strings.Builder
	b.Grow(96)
	b.WriteString(`{"dtr":`)
	b.WriteString(jsonBool(p.DTR))
	b.WriteString(`,"rts":`)
	b.WriteString(jsonBool(p.RTS))
	b.WriteString(`,"cts":`)
	b.WriteString(jsonBool(p.CTS))
	b.WriteString(`,"dsr":`)
	b.WriteString(jsonBool(p.DSR))
	b.WriteString(`,"dcd":`)
	b.WriteString(jsonBool(p.DCD))
	b.WriteString(`,"ri":`)
	b.WriteString(jsonBool(p.RI))
	b.WriteByte('}')
	return []byte(b.String())
}

func encodeSerialPortsJSON(list []serialPortRecord) []byte {
	var b strings.Builder
	b.WriteByte('[')
	for i, p := range list {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"path":`)
		b.WriteString(jsonEscape(p.Path))
		b.WriteString(`,"name":`)
		b.WriteString(jsonEscape(p.Name))
		if p.Manufacturer != "" {
			b.WriteString(`,"manufacturer":`)
			b.WriteString(jsonEscape(p.Manufacturer))
		}
		if p.Product != "" {
			b.WriteString(`,"product":`)
			b.WriteString(jsonEscape(p.Product))
		}
		if p.VIDPID != "" {
			b.WriteString(`,"vid_pid":`)
			b.WriteString(jsonEscape(p.VIDPID))
		}
		if p.SerialNumber != "" {
			b.WriteString(`,"serial_number":`)
			b.WriteString(jsonEscape(p.SerialNumber))
		}
		if p.Driver != "" {
			b.WriteString(`,"driver":`)
			b.WriteString(jsonEscape(p.Driver))
		}
		if p.ByIDPath != "" {
			b.WriteString(`,"by_id_path":`)
			b.WriteString(jsonEscape(p.ByIDPath))
		}
		b.WriteByte('}')
	}
	b.WriteByte(']')
	return []byte(b.String())
}

func encodeHostTelemetryJSON(r hostTelemetryRecord) []byte {
	var b strings.Builder
	b.Grow(1024)
	b.WriteString(`{"hostname":`)
	b.WriteString(jsonEscape(r.Hostname))
	b.WriteString(`,"os_release":`)
	b.WriteString(jsonEscape(r.OSRelease))
	b.WriteString(`,"kernel_arch":`)
	b.WriteString(jsonEscape(r.KernelArch))
	b.WriteString(`,"uptime_sec":`)
	b.WriteString(strconv.FormatUint(r.UptimeSec, 10))
	b.WriteString(`,"load_avg":`)
	b.WriteString(jsonEscape(r.LoadAvg))
	b.WriteString(`,"cpu_cores":`)
	b.WriteString(strconv.Itoa(r.CPUCores))
	b.WriteString(`,"cpu_total_jiff":`)
	b.WriteString(strconv.FormatUint(r.CPUTotalJiff, 10))
	b.WriteString(`,"cpu_idle_jiff":`)
	b.WriteString(strconv.FormatUint(r.CPUIdleJiff, 10))
	b.WriteString(`,"mem_total_bytes":`)
	b.WriteString(strconv.FormatUint(r.MemTotalBytes, 10))
	b.WriteString(`,"mem_avail_bytes":`)
	b.WriteString(strconv.FormatUint(r.MemAvailBytes, 10))
	b.WriteString(`,"swap_total_bytes":`)
	b.WriteString(strconv.FormatUint(r.SwapTotalBytes, 10))
	b.WriteString(`,"swap_free_bytes":`)
	b.WriteString(strconv.FormatUint(r.SwapFreeBytes, 10))
	b.WriteString(`,"disks":[`)
	for i, d := range r.Disks {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"filesystem":`)
		b.WriteString(jsonEscape(d.Filesystem))
		b.WriteString(`,"mount":`)
		b.WriteString(jsonEscape(d.Mount))
		b.WriteString(`,"total_bytes":`)
		b.WriteString(strconv.FormatUint(d.TotalBytes, 10))
		b.WriteString(`,"used_bytes":`)
		b.WriteString(strconv.FormatUint(d.UsedBytes, 10))
		b.WriteString(`,"avail_bytes":`)
		b.WriteString(strconv.FormatUint(d.AvailBytes, 10))
		b.WriteByte('}')
	}
	b.WriteString(`],"nets":[`)
	for i, n := range r.Nets {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"name":`)
		b.WriteString(jsonEscape(n.Name))
		b.WriteString(`,"state":`)
		b.WriteString(jsonEscape(n.State))
		b.WriteString(`,"addrs":[`)
		for j, a := range n.Addrs {
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteString(jsonEscape(a))
		}
		b.WriteString(`],"rx_bytes":`)
		b.WriteString(strconv.FormatUint(n.RXBytes, 10))
		b.WriteString(`,"tx_bytes":`)
		b.WriteString(strconv.FormatUint(n.TXBytes, 10))
		b.WriteByte('}')
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

// parseFlatJSONMap extracts top-level "key": value pairs (including nested {...} raw object slices) without reflect.
func parseFlatJSONMap(raw string) map[string]string {
	out := make(map[string]string)
	s := strings.TrimSpace(raw)
	if len(s) < 2 || s[0] != '{' {
		return out
	}
	i := 1
	n := len(s)
	skipWS := func() {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' || s[i] == ',') {
			i++
		}
	}
	readStr := func() (string, bool) {
		if i >= n || s[i] != '"' {
			return "", false
		}
		i++
		var sb strings.Builder
		for i < n {
			c := s[i]
			i++
			if c == '"' {
				return sb.String(), true
			}
			if c == '\\' {
				if i >= n {
					return "", false
				}
				esc := s[i]
				i++
				switch esc {
				case '"', '\\', '/':
					sb.WriteByte(esc)
				case 'n':
					sb.WriteByte('\n')
				case 'r':
					sb.WriteByte('\r')
				case 't':
					sb.WriteByte('\t')
				default:
					sb.WriteByte(esc)
				}
				continue
			}
			sb.WriteByte(c)
		}
		return "", false
	}

	for i < n {
		skipWS()
		if i >= n || s[i] == '}' {
			break
		}
		key, ok := readStr()
		if !ok {
			break
		}
		skipWS()
		if i >= n || s[i] != ':' {
			break
		}
		i++
		skipWS()
		if i >= n {
			break
		}
		switch s[i] {
		case '"':
			val, ok := readStr()
			if !ok {
				return out
			}
			out[key] = val
		case '{':
			start := i
			depth := 0
			inStr := false
			for i < n {
				c := s[i]
				if inStr {
					if c == '\\' {
						if i+2 > n {
							return nil
						}
						i += 2
						continue
					}
					if c == '"' {
						inStr = false
					}
				} else {
					if c == '"' {
						inStr = true
					} else if c == '{' {
						depth++
					} else if c == '}' {
						depth--
						if depth == 0 {
							i++
							break
						}
					}
				}
				i++
			}
			if depth != 0 || inStr || i > n {
				return nil
			}
			out[key] = s[start:i]
		default:
			start := i
			for i < n && s[i] != ',' && s[i] != '}' && s[i] != ' ' && s[i] != '\n' && s[i] != '\r' && s[i] != '\t' {
				i++
			}
			out[key] = s[start:i]
		}
	}
	return out
}

func decodeSerialOpenJSON(data []byte) (serialOpenParams, bool) {
	m := parseFlatJSONMap(string(data))
	if len(m) == 0 {
		return serialOpenParams{}, false
	}
	baud, _ := strconv.Atoi(m["baud"])
	dbits, _ := strconv.Atoi(m["data_bits"])
	return serialOpenParams{
		Path:      m["path"],
		Baud:      baud,
		DataBits:  dbits,
		Parity:    m["parity"],
		StopBits:  m["stop_bits"],
		DTR:       m["dtr"] == "true",
		RTS:       m["rts"] == "true",
		Exclusive: m["exclusive"] == "true",
	}, true
}

func decodeSerialCtrlJSON(data []byte) (serialCtrlParams, bool) {
	m := parseFlatJSONMap(string(data))
	if len(m) == 0 {
		return serialCtrlParams{}, false
	}
	var res serialCtrlParams
	res.Action = m["action"]
	if v, ok := m["dtr"]; ok && v != "null" {
		b := v == "true"
		res.DTR = &b
	}
	if v, ok := m["rts"]; ok && v != "null" {
		b := v == "true"
		res.RTS = &b
	}
	if v, ok := m["duration_ms"]; ok {
		res.DurationMs, _ = strconv.Atoi(v)
	}
	if v, ok := m["reconfig"]; ok && strings.HasPrefix(v, "{") {
		if rc, ok2 := decodeSerialOpenJSON([]byte(v)); ok2 {
			res.Reconfig = &rc
		}
	}
	return res, true
}
