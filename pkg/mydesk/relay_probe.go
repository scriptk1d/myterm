/**
 * @file relay_probe.go
 * @brief Authenticated MyDesk Public Relay Server probing (`MRLY v1` role `0x08` online Device-ID discovery,
 *        HMAC-SHA256 token verification, round-trip latency measurement, and UDP STUN P2P readiness check).
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	relayProbeSTUNTimeout = 350 * time.Millisecond
	relayProbeReadTimeout = 5 * time.Second
)

// RelayProbeResult summarizes TCP relay authentication, latency, target/online device discovery,
// and best-effort UDP STUN reachability for a configured MyDesk Relay Server.
type RelayProbeResult struct {
	RelayAddr         string
	AuthOK            bool
	RTTMillis         float64
	UDPAvailable      bool
	STUNReflexiveAddr string
	TargetDeviceID    string
	TargetOnline      bool
	OnlineDevices     []string
	OnlineCount       int
}

// NormalizeRelayAddr trims whitespace, strips accidental URL scheme prefixes and trailing paths,
// and appends DefaultRelayPort (21118) when no explicit port is provided.
func NormalizeRelayAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"http://", "https://", "tcp://", "mydesk://"} {
		if strings.HasPrefix(lower, prefix) {
			s = s[len(prefix):]
			break
		}
	}
	if atIdx := strings.LastIndexByte(s, '@'); atIdx >= 0 {
		s = s[atIdx+1:]
	}
	if idx := strings.IndexAny(s, "/?"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	defPort := strconv.Itoa(DefaultRelayPort)
	if host, port, err := net.SplitHostPort(s); err == nil {
		host = strings.TrimSpace(host)
		port = strings.TrimSpace(port)
		if host == "" {
			return ""
		}
		if port == "" {
			return net.JoinHostPort(host, defPort)
		}
		return net.JoinHostPort(host, port)
	}

	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return ""
		}
		return net.JoinHostPort(inner, defPort)
	}
	return net.JoinHostPort(s, defPort)
}

// ProbeRelayServer authenticates against relayAddr using MRLY v1 role 0x08, discovers online registered
// devices (and optional presence for checkDeviceID), measures TCP RTT, and runs a non-fatal UDP STUN probe.
func ProbeRelayServer(ctx context.Context, relayAddr, relayToken, checkDeviceID string) (RelayProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	normAddr := NormalizeRelayAddr(relayAddr)
	if normAddr == "" {
		detail := "mydesk relay: relay server address is required"
		return RelayProbeResult{}, NewProtocolError(StatusBadTarget, "relay", relayAddr, detail, errors.New(detail))
	}

	normDeviceID := NormalizeDeviceID(checkDeviceID)
	wireID := normDeviceID
	if wireID == "" {
		wireID = "*"
	}

	res := RelayProbeResult{
		RelayAddr: normAddr,
	}
	if normDeviceID != "" {
		res.TargetDeviceID = formatPrettyDeviceID(normDeviceID)
	}

	t0 := time.Now()
	conn, err := performRelayHandshake(ctx, nil, normAddr, relayToken, relayRoleQueryDevices, wireID)
	if err != nil {
		return res, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
	} else {
		_ = conn.SetReadDeadline(time.Now().Add(relayProbeReadTimeout))
	}

	var qResp RelayQueryResponse
	if err := readLenPrefixedJSON(conn, &qResp); err != nil {
		detail := fmt.Sprintf("mydesk relay: malformed device discovery response from %s (%v)", normAddr, err)
		return res, NewProtocolError(StatusRelayProtocolMismatch, "relay", normAddr, detail, err)
	}

	res.RTTMillis = float64(time.Since(t0).Microseconds()) / 1000.0
	res.AuthOK = qResp.OK
	res.TargetOnline = qResp.TargetOnline
	res.OnlineDevices = qResp.OnlineDevices
	res.OnlineCount = qResp.OnlineCount

	// Non-fatal UDP STUN reachability check on the same relay host:port
	stunCtx, stunCancel := context.WithTimeout(ctx, relayProbeSTUNTimeout)
	defer stunCancel()
	if localUDP, udpErr := net.ListenPacket("udp", ""); udpErr == nil {
		defer localUDP.Close()
		if extAddr, stunErr := DiscoverSTUNReflexiveEndpoint(stunCtx, localUDP, normAddr); stunErr == nil {
			extAddr = strings.TrimSpace(extAddr)
			if extAddr != "" {
				res.UDPAvailable = true
				res.STUNReflexiveAddr = extAddr
			}
		}
	}

	return res, nil
}
