// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone

package main

import (
	"os"
	"strconv"
	"strings"
)

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func cBytesToString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func int8SliceToString(s []int8) string {
	buf := make([]byte, 0, len(s))
	for _, v := range s {
		if v == 0 {
			break
		}
		buf = append(buf, byte(v))
	}
	return string(buf)
}

func appendUniqueStr(list []string, val string) []string {
	if val == "" {
		return list
	}
	for _, existing := range list {
		if existing == val {
			return list
		}
	}
	return append(list, val)
}

// padSysctlBytes reconstructs fixed-width binary structs returned by Go's syscall.Sysctl,
// which strips at most one trailing NUL byte from the raw kernel buffer.
func padSysctlBytes(raw string, want int) ([]byte, bool) {
	if want <= 0 {
		return nil, false
	}
	if len(raw) != want && len(raw) != want-1 {
		return nil, false
	}
	out := make([]byte, want)
	copy(out, raw)
	return out, true
}

func formatLoadFixed(scaled, scale uint64) string {
	if scale == 0 {
		return "0.00"
	}
	hundredths := (scaled*100 + scale/2) / scale
	whole := hundredths / 100
	frac := hundredths % 100
	var b strings.Builder
	b.Grow(8)
	b.WriteString(strconv.FormatUint(whole, 10))
	b.WriteByte('.')
	if frac < 10 {
		b.WriteByte('0')
	}
	b.WriteString(strconv.FormatUint(frac, 10))
	return b.String()
}

func formatLoadTriplet(l0, l1, l2 string) string {
	return l0 + " · " + l1 + " · " + l2
}

func maskBytesPrefixLen(mask []byte, maxBits int) int {
	bits := 0
	for _, c := range mask {
		if c == 0xff {
			bits += 8
			continue
		}
		for shift := 7; shift >= 0; shift-- {
			if (c & (1 << uint(shift))) != 0 {
				bits++
			} else {
				if bits > maxBits {
					return maxBits
				}
				return bits
			}
		}
		break
	}
	if bits > maxBits {
		return maxBits
	}
	return bits
}

func formatIPv4Plain(addr [4]byte) string {
	var b strings.Builder
	b.Grow(15)
	for i := 0; i < 4; i++ {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(addr[i]), 10))
	}
	return b.String()
}

func formatIPv4CIDR(addr [4]byte, prefixLen int) string {
	ip := formatIPv4Plain(addr)
	if prefixLen < 0 || prefixLen > 32 {
		return ip
	}
	return ip + "/" + strconv.Itoa(prefixLen)
}

// formatIPv6Plain formats a 16-byte IPv6 address with RFC 5952 zero-run compression without importing net.
func formatIPv6Plain(addr [16]byte) string {
	var words [8]uint16
	for i := 0; i < 8; i++ {
		words[i] = (uint16(addr[i*2]) << 8) | uint16(addr[i*2+1])
	}

	bestStart, bestLen := -1, 0
	curStart, curLen := -1, 0
	for i := 0; i < 8; i++ {
		if words[i] == 0 {
			if curStart < 0 {
				curStart = i
				curLen = 1
			} else {
				curLen++
			}
			if curLen >= 2 && curLen > bestLen {
				bestStart = curStart
				bestLen = curLen
			}
		} else {
			curStart = -1
			curLen = 0
		}
	}

	var b strings.Builder
	b.Grow(39)
	for i := 0; i < 8; {
		if i == bestStart {
			b.WriteString("::")
			i += bestLen
			continue
		}
		if i > 0 && (bestStart < 0 || i != bestStart+bestLen) {
			b.WriteByte(':')
		}
		b.WriteString(strconv.FormatUint(uint64(words[i]), 16))
		i++
	}
	return b.String()
}

func formatIPv6CIDR(addr [16]byte, prefixLen int) string {
	ip := formatIPv6Plain(addr)
	if prefixLen < 0 || prefixLen > 128 {
		return ip
	}
	return ip + "/" + strconv.Itoa(prefixLen)
}

func isIPv6LoopbackOrUnspecified(addr [16]byte) bool {
	for i := 0; i < 15; i++ {
		if addr[i] != 0 {
			return false
		}
	}
	return addr[15] == 0 || addr[15] == 1
}

// unescapeOctalMountField decodes octal escape sequences (\040 space, \011 tab, \012 newline, \134 backslash) in /proc/mounts.
func unescapeOctalMountField(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) &&
			s[i+1] >= '0' && s[i+1] <= '3' &&
			s[i+2] >= '0' && s[i+2] <= '7' &&
			s[i+3] >= '0' && s[i+3] <= '7' {
			val := (s[i+1]-'0')*64 + (s[i+2]-'0')*8 + (s[i+3] - '0')
			b.WriteByte(val)
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func parseOSReleasePrettyName(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"' `)
		}
	}
	return ""
}

func getBE16(b []byte) uint16 {
	_ = b[1]
	return (uint16(b[0]) << 8) | uint16(b[1])
}

func getBE32(b []byte) uint32 {
	_ = b[3]
	return (uint32(b[0]) << 24) | (uint32(b[1]) << 16) | (uint32(b[2]) << 8) | uint32(b[3])
}

func putBE16(b []byte, v uint16) {
	_ = b[1]
	b[0] = byte(v >> 8)
	b[1] = byte(v)
}

func putBE32(b []byte, v uint32) {
	_ = b[3]
	b[0] = byte(v >> 24)
	b[1] = byte(v >> 16)
	b[2] = byte(v >> 8)
	b[3] = byte(v)
}

func getLE16(b []byte) uint16 {
	_ = b[1]
	return uint16(b[0]) | (uint16(b[1]) << 8)
}

func getLE32(b []byte) uint32 {
	_ = b[3]
	return uint32(b[0]) | (uint32(b[1]) << 8) | (uint32(b[2]) << 16) | (uint32(b[3]) << 24)
}

func getLE64(b []byte) uint64 {
	_ = b[7]
	return uint64(b[0]) | (uint64(b[1]) << 8) | (uint64(b[2]) << 16) | (uint64(b[3]) << 24) |
		(uint64(b[4]) << 32) | (uint64(b[5]) << 40) | (uint64(b[6]) << 48) | (uint64(b[7]) << 56)
}

func getBE64(b []byte) uint64 {
	_ = b[7]
	return (uint64(b[0]) << 56) | (uint64(b[1]) << 48) | (uint64(b[2]) << 40) | (uint64(b[3]) << 32) |
		(uint64(b[4]) << 24) | (uint64(b[5]) << 16) | (uint64(b[6]) << 8) | uint64(b[7])
}
