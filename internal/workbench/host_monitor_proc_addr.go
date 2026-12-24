/**
 * @file host_monitor_proc_addr.go
 * @brief Pure-Go Linux `/proc/net/{if_inet6,fib_trie,route}` interface IPv4/IPv6 CIDR recovery
 *        (zero `ip` / zero `ifconfig` fallback) and `ProbeSingleflight` concurrent refresh deduplicator.
 * @ingroup workbench
 */
package workbench

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/bits"
	"net"
	"strconv"
	"strings"
	"sync"
)

type procIPv4RouteSubnet struct {
	iface     string
	dest      uint32
	mask      uint32
	prefixLen int
}

// ParseProcNetAddrFallback recovers per-interface IPv4 & IPv6 CIDR addresses and UP/LOOPBACK states
// purely from `/proc/net/if_inet6`, `/proc/net/route`, and `/proc/net/fib_trie` when neither `ip` nor `ifconfig` is installed.
func ParseProcNetAddrFallback(inet6Lines, routeLines, fibTrieLines []string) (map[string][]string, map[string]string) {
	ips := make(map[string][]string)
	states := make(map[string]string)

	// 1. Parse IPv6 interface addresses from /proc/net/if_inet6
	for _, ln := range inet6Lines {
		f := strings.Fields(ln)
		if len(f) < 6 || len(f[0]) != 32 {
			continue
		}
		rawIP, err := hex.DecodeString(f[0])
		if err != nil || len(rawIP) != 16 {
			continue
		}
		pfxLen, err := strconv.ParseUint(f[2], 16, 8)
		if err != nil {
			pfxLen = 64
		}
		ifName := strings.TrimSpace(f[5])
		ipStr := net.IP(rawIP).String()
		if strings.HasPrefix(strings.ToLower(ipStr), "fe80:") {
			continue
		}
		cidr := fmt.Sprintf("%s/%d", ipStr, pfxLen)
		ips[ifName] = appendUniqueStr(ips[ifName], cidr)
		if ifName == "lo" {
			states[ifName] = "LOOPBACK"
		} else {
			states[ifName] = "UP"
		}
	}

	// 2. Parse directly connected IPv4 subnets from /proc/net/route (little-endian hex on standard Linux)
	var subnets []procIPv4RouteSubnet
	for _, ln := range routeLines {
		f := strings.Fields(ln)
		if len(f) < 8 || strings.EqualFold(f[0], "Iface") {
			continue
		}
		ifName := f[0]
		destLE, err1 := strconv.ParseUint(f[1], 16, 32)
		gwLE, err2 := strconv.ParseUint(f[2], 16, 32)
		maskLE, err3 := strconv.ParseUint(f[7], 16, 32)
		if err1 != nil || err2 != nil || err3 != nil || gwLE != 0 || maskLE == 0 {
			continue
		}
		var db, mb [4]byte
		binary.LittleEndian.PutUint32(db[:], uint32(destLE))
		binary.LittleEndian.PutUint32(mb[:], uint32(maskLE))
		destBE := binary.BigEndian.Uint32(db[:])
		maskBE := binary.BigEndian.Uint32(mb[:])
		ones := bits.OnesCount32(maskBE)
		subnets = append(subnets, procIPv4RouteSubnet{
			iface:     ifName,
			dest:      destBE,
			mask:      maskBE,
			prefixLen: ones,
		})
	}
	// Prefer most specific subnet match (longest prefix first)
	for i := 0; i < len(subnets); i++ {
		for j := i + 1; j < len(subnets); j++ {
			if subnets[j].prefixLen > subnets[i].prefixLen {
				subnets[i], subnets[j] = subnets[j], subnets[i]
			}
		}
	}

	// 3. Extract `/32 host LOCAL` unicast IPv4 addresses from /proc/net/fib_trie
	var candidateIP string
	inLocalTable := false
	seenV4 := make(map[string]bool)
	for _, ln := range fibTrieLines {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "Local:" {
			inLocalTable = true
			continue
		}
		if strings.HasSuffix(trimmed, ":") && trimmed != "Local:" && !strings.Contains(trimmed, " ") {
			if inLocalTable {
				break
			}
		}
		if idx := strings.Index(trimmed, "|-- "); idx >= 0 {
			candidateIP = strings.TrimSpace(trimmed[idx+4:])
			continue
		}
		if candidateIP != "" && strings.Contains(trimmed, "/32 host LOCAL") {
			if !seenV4[candidateIP] {
				ip := net.ParseIP(candidateIP).To4()
				if ip != nil && !ip.IsMulticast() && !ip.IsUnspecified() && ip[3] != 255 {
					seenV4[candidateIP] = true
					ipBE := binary.BigEndian.Uint32(ip)
					if ip[0] == 127 {
						ips["lo"] = appendUniqueStr(ips["lo"], candidateIP+"/8")
						states["lo"] = "LOOPBACK"
					} else {
						matched := false
						for _, sn := range subnets {
							if (ipBE & sn.mask) == (sn.dest & sn.mask) {
								// Skip subnet network address and broadcast address for prefixes < 31
								if sn.prefixLen < 31 && (ipBE == sn.dest || ipBE == (sn.dest|^sn.mask)) {
									continue
								}
								ips[sn.iface] = appendUniqueStr(ips[sn.iface], fmt.Sprintf("%s/%d", candidateIP, sn.prefixLen))
								states[sn.iface] = "UP"
								matched = true
								break
							}
						}
						if !matched {
							ips["eth0"] = appendUniqueStr(ips["eth0"], candidateIP+"/32")
						}
					}
				}
			}
			candidateIP = ""
		}
	}
	return ips, states
}

// ProbeSingleflight deduplicates concurrent identical asynchronous probe invocations (such as rapid
// Refresh clicks or tab-switch storms) so at most 1 SSH/local probe runs per key at any instant.
type ProbeSingleflight struct {
	mu       sync.Mutex
	inFlight map[string]struct{}
}

// NewProbeSingleflight constructs an empty ProbeSingleflight coordinator.
func NewProbeSingleflight() *ProbeSingleflight {
	return &ProbeSingleflight{
		inFlight: make(map[string]struct{}),
	}
}

// TryAcquire marks `key` as running and returns `(releaseFn, true)` if no probe for `key` is active,
// or `(nil, false)` when an identical probe is already in flight.
func (p *ProbeSingleflight) TryAcquire(key string) (func(), bool) {
	if p == nil {
		return func() {}, true
	}
	p.mu.Lock()
	if _, busy := p.inFlight[key]; busy {
		p.mu.Unlock()
		return nil, false
	}
	p.inFlight[key] = struct{}{}
	p.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			delete(p.inFlight, key)
			p.mu.Unlock()
		})
	}, true
}
