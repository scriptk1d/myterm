/**
 * @file device_id.go
 * @brief Deterministic hardware-bound 9-digit MyDesk Device ID derivation (`XXX-XXX-XXX`) and strict IPv4-safe Device ID validation across Linux, Windows, and macOS.
 * @ingroup mydesk
 */
package mydesk

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

var (
	hwDeviceIDOnce sync.Once
	hwDeviceIDVal  string
)

// DeriveDeviceIDFromSeed maps any non-empty hardware or machine identifier string deterministically
// into a canonical 9-digit formatted MyDesk Device ID (`XXX-XXX-XXX`, first digit `1..9`).
func DeriveDeviceIDFromSeed(seed string) string {
	clean := strings.TrimSpace(seed)
	if clean == "" {
		clean = "myterm-fallback-machine-seed"
	}
	sum := sha256.Sum256([]byte("myterm-mydesk-device-id-v1:" + strings.ToLower(clean)))
	num := binary.BigEndian.Uint64(sum[:8])
	nineDigit := (num % 900_000_000) + 100_000_000
	raw := fmt.Sprintf("%09d", nineDigit)
	return fmt.Sprintf("%s-%s-%s", raw[0:3], raw[3:6], raw[6:9])
}

// IsNineDigitDeviceID reports whether `s` is an authentic 9-digit numeric MyDesk Device ID
// (e.g. `842-195-637`, `842 195 637`, or `842195637`) and NEVER an IPv4 address (such as `172.20.5.150`),
// IPv6 literal, `host:port` endpoint, or DNS hostname.
func IsNineDigitDeviceID(s string) bool {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return false
	}
	if strings.ContainsAny(raw, ".:/@[]") {
		return false
	}
	if net.ParseIP(raw) != nil {
		return false
	}
	digits := 0
	for _, r := range raw {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '-' || r == ' ' || r == '_':
			continue
		default:
			return false
		}
	}
	return digits == 9
}

// IsValidFormattedDeviceID reports whether `id` is a valid non-zero-leading 9-digit numeric Device ID
// (never matching dotted IPv4 addresses or hostnames).
func IsValidFormattedDeviceID(id string) bool {
	if !IsNineDigitDeviceID(id) {
		return false
	}
	norm := NormalizeDeviceID(id)
	return len(norm) == 9 && norm[0] >= '1' && norm[0] <= '9'
}

// FormatCanonicalDeviceID formats a 9-digit normalized or dashed Device ID as `XXX-XXX-XXX`.
func FormatCanonicalDeviceID(id string) string {
	if IsNineDigitDeviceID(id) {
		norm := NormalizeDeviceID(id)
		if len(norm) == 9 {
			return fmt.Sprintf("%s-%s-%s", norm[0:3], norm[3:6], norm[6:9])
		}
	}
	return strings.TrimSpace(id)
}

// HardwareBoundDeviceID returns a fixed, deterministic 9-digit Device ID (`XXX-XXX-XXX`) bound to the underlying
// physical or virtual machine (`MachineGuid` on Windows, `/etc/machine-id` on Linux, `IOPlatformUUID` / hardware seed on macOS),
// falling back to a persistent per-machine seed stored under the user configuration directory.
func HardwareBoundDeviceID() string {
	hwDeviceIDOnce.Do(func() {
		seed := readPlatformMachineUUID()
		if seed == "" {
			seed = readOrPersistFallbackMachineSeed()
		}
		hwDeviceIDVal = DeriveDeviceIDFromSeed(seed)
	})
	return hwDeviceIDVal
}

func readCommonMachineIDFiles() string {
	for _, p := range []string{
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
		"/sys/class/dmi/id/product_uuid",
	} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); len(s) >= 8 {
				return s
			}
		}
	}
	return ""
}

func stableMACAddressSeed() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var macs []string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagLoopback != 0 || len(ifc.HardwareAddr) < 6 {
			continue
		}
		macs = append(macs, strings.ToLower(ifc.HardwareAddr.String()))
	}
	sort.Strings(macs)
	if len(macs) == 0 {
		return ""
	}
	return runtime.GOOS + ":" + strings.Join(macs, ",")
}

func readOrPersistFallbackMachineSeed() string {
	if macSeed := stableMACAddressSeed(); macSeed != "" {
		return macSeed
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		cfgDir = os.TempDir()
	}
	seedFile := filepath.Join(cfgDir, "myterm", "mydesk_device_seed")
	if b, rErr := os.ReadFile(seedFile); rErr == nil {
		if s := strings.TrimSpace(string(b)); len(s) >= 8 {
			return s
		}
	}
	var rnd [16]byte
	_, _ = rand.Read(rnd[:])
	generated := hex.EncodeToString(rnd[:])
	_ = os.MkdirAll(filepath.Dir(seedFile), 0700)
	_ = os.WriteFile(seedFile, []byte(generated+"\n"), 0600)
	return generated
}
