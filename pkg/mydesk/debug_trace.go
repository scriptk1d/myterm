// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file debug_trace.go
 * @brief OpenSSH-style (`ssh -v` / `-vv` / `-vvv`) hierarchical verbose protocol trace engine (`debug1:`, `debug2:`, `debug3:`),
 *        SHA-256 secret fingerprint redaction, wire opcode humanizers, and foreign protocol banner detectors for `pkg/mydesk`.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"myterm/pkg/remotedesk"
)

var (
	globalDebugLevel atomic.Int32
	globalSinkMu     sync.RWMutex
	globalDebugSink  func(level int, line string)
	logStderrOnCLI   atomic.Bool
)

func init() {
	if raw := strings.TrimSpace(os.Getenv("MYDESK_DEBUG")); raw != "" {
		lvl := ParseDebugLevel(raw)
		if lvl > 0 {
			globalDebugLevel.Store(int32(lvl))
			logStderrOnCLI.Store(true)
		}
	}
}

// ParseDebugLevel parses an integer ("0".."3"), OpenSSH verbosity flag ("-v", "-vv", "-vvv", "v", "vv", "vvv"),
// or debug level label ("debug1", "debug2", "debug3", "on", "true", "off", "false") into [0..3].
func ParseDebugLevel(raw string) int {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "0", "off", "false", "no", "none":
		return 0
	case "1", "v", "-v", "debug1", "on", "true", "yes", "verbose":
		return 1
	case "2", "vv", "-vv", "debug2":
		return 2
	case "3", "vvv", "-vvv", "debug3", "trace", "max":
		return 3
	default:
		if strings.HasPrefix(s, "-") && strings.Trim(s[1:], "v") == "" && len(s) > 1 {
			return clampDebugLevel(len(s) - 1)
		}
		if strings.Trim(s, "v") == "" {
			return clampDebugLevel(len(s))
		}
		if n, err := strconv.Atoi(s); err == nil {
			return clampDebugLevel(n)
		}
		return 0
	}
}

func clampDebugLevel(level int) int {
	if level < 0 {
		return 0
	}
	if level > 3 {
		return 3
	}
	return level
}

// SetGlobalDebugLevel sets the process-wide MyDesk protocol debug verbosity level ([0..3]).
// Live sessions dynamically observe changes immediately without requiring reconnection.
func SetGlobalDebugLevel(level int) {
	globalDebugLevel.Store(int32(clampDebugLevel(level)))
}

// GlobalDebugLevel returns the current process-wide MyDesk protocol debug verbosity level ([0..3]).
func GlobalDebugLevel() int {
	return int(globalDebugLevel.Load())
}

// SetCLIDebugStderrLogging enables or disables mirroring `debug1..3:` lines to standard logger output
// when running headless relay or host daemon modes.
func SetCLIDebugStderrLogging(enabled bool) {
	logStderrOnCLI.Store(enabled)
}

// SetGlobalDebugSink installs an optional observer callback invoked for every emitted `debug1..3:` line.
func SetGlobalDebugSink(fn func(level int, line string)) {
	globalSinkMu.Lock()
	globalDebugSink = fn
	globalSinkMu.Unlock()
}

// RedactSecretTag formats a password or relay token into a non-reversible diagnostic fingerprint tag
// (`"<none>"` or `"<set:len=N,fp=XXXXXXXX>"`) so `debug1..3:` logs never expose raw credentials.
func RedactSecretTag(secret string) string {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return "<none>"
	}
	sum := sha256.Sum256([]byte(trimmed))
	return fmt.Sprintf("<set:len=%d,fp=%02x%02x%02x%02x>", len(trimmed), sum[0], sum[1], sum[2], sum[3])
}

// HexPrefix formats up to `maxBytes` of `data` as lowercase hex (appending `"..."` if truncated).
func HexPrefix(data []byte, maxBytes int) string {
	if len(data) == 0 {
		return "<empty>"
	}
	if maxBytes <= 0 || len(data) <= maxBytes {
		return hex.EncodeToString(data)
	}
	return hex.EncodeToString(data[:maxBytes]) + "..."
}

// ProtoTracer emits `ssh -v` style `debug1:`, `debug2:`, and `debug3:` lines into a session's `ProtoLogBuffer`
// and any registered global/CLI sink.
type ProtoTracer struct {
	plog          *remotedesk.ProtoLogBuffer
	explicitLevel int
}

type protoTracerCtxKey struct{}

// NewProtoTracer constructs a `ProtoTracer` writing to `plog` with optional per-session `explicitLevel` ([0..3]).
// Effective verbosity is `max(explicitLevel, GlobalDebugLevel())`, allowing live runtime toggling in the GUI.
func NewProtoTracer(plog *remotedesk.ProtoLogBuffer, explicitLevel int) *ProtoTracer {
	return &ProtoTracer{
		plog:          plog,
		explicitLevel: clampDebugLevel(explicitLevel),
	}
}

// WithDebugTracer attaches `tr` to `ctx` so lower-level dial, STUN, UDP P2P, and MRLY handshake helpers emit
// structured `debug1..3:` traces into the active session's diagnostic buffer.
func WithDebugTracer(ctx context.Context, tr *ProtoTracer) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if tr == nil {
		return ctx
	}
	return context.WithValue(ctx, protoTracerCtxKey{}, tr)
}

// TracerFromContext retrieves the active `*ProtoTracer` from `ctx`, or returns a lightweight global-level tracer.
func TracerFromContext(ctx context.Context) *ProtoTracer {
	if ctx != nil {
		if tr, ok := ctx.Value(protoTracerCtxKey{}).(*ProtoTracer); ok && tr != nil {
			return tr
		}
	}
	if GlobalDebugLevel() <= 0 {
		return nil
	}
	return &ProtoTracer{}
}

// EffectiveLevel returns `max(explicitLevel, GlobalDebugLevel())` in [0..3].
func (t *ProtoTracer) EffectiveLevel() int {
	g := GlobalDebugLevel()
	if t == nil {
		return g
	}
	if t.explicitLevel > g {
		return t.explicitLevel
	}
	return g
}

// Enabled reports whether messages at `level` (1..3) are currently active.
func (t *ProtoTracer) Enabled(level int) bool {
	if level < 1 {
		return true
	}
	return level <= t.EffectiveLevel()
}

// Debugf emits a formatted `debugN: [component] ...` trace line if `level <= EffectiveLevel()`.
func (t *ProtoTracer) Debugf(level int, component, format string, args ...any) {
	if level < 1 {
		level = 1
	}
	if level > 3 {
		level = 3
	}
	eff := GlobalDebugLevel()
	if t != nil && t.explicitLevel > eff {
		eff = t.explicitLevel
	}
	if level > eff {
		return
	}
	comp := strings.TrimSpace(component)
	if comp == "" {
		comp = "mydesk"
	}
	msg := strings.TrimSpace(fmt.Sprintf(format, args...))
	line := fmt.Sprintf("debug%d: [%s] %s", level, comp, msg)

	if t != nil && t.plog != nil {
		t.plog.Logf("%s", line)
	} else if logStderrOnCLI.Load() {
		log.Printf("[mydesk] %s", line)
	}

	globalSinkMu.RLock()
	sink := globalDebugSink
	globalSinkMu.RUnlock()
	if sink != nil {
		sink(level, line)
	}
}

// RelayRoleName returns a human-readable wire identifier for an MRLY v1 role byte.
func RelayRoleName(role uint8) string {
	switch role {
	case relayRoleRegisterHost:
		return "REGISTER_HOST(0x01)"
	case relayRoleAcceptSession:
		return "ACCEPT_SESSION(0x02)"
	case relayRoleConnectClient:
		return "CONNECT_CLIENT(0x03)"
	case relayRoleConnectP2P:
		return "CONNECT_P2P(0x04)"
	case relayRoleAcceptP2P:
		return "ACCEPT_P2P(0x05)"
	case relayRoleRegisterPortTunnel:
		return "REGISTER_PORT_TUNNEL(0x06)"
	case relayRoleAcceptPortStream:
		return "ACCEPT_PORT_STREAM(0x07)"
	case relayRoleQueryDevices:
		return "QUERY_DEVICES(0x08)"
	default:
		return fmt.Sprintf("UNKNOWN_ROLE(0x%02x)", role)
	}
}

// RelayWireStatusName returns a human-readable wire identifier for an MRLY v1 status byte.
func RelayWireStatusName(status uint8) string {
	switch status {
	case relayStatusOK:
		return "OK(0x01)"
	case relayStatusUnauthorized:
		return "UNAUTHORIZED(0x02)"
	case relayStatusHostOffline:
		return "HOST_OFFLINE(0x03)"
	case relayStatusTimeout:
		return "TIMEOUT(0x04)"
	case relayStatusBadRequest:
		return "BAD_REQUEST(0x05)"
	case relayStatusSessionLimit:
		return "SESSION_LIMIT(0x06)"
	case relayStatusDeviceConflict:
		return "DEVICE_CONFLICT(0x07)"
	case relayStatusSessionGone:
		return "SESSION_GONE(0x08)"
	case relayStatusFeatureDisabled:
		return "FEATURE_DISABLED(0x09)"
	default:
		return fmt.Sprintf("UNKNOWN_STATUS(0x%02x)", status)
	}
}

// MRDPWireStatusName returns a human-readable wire identifier for an MRDP v1 handshake status byte.
func MRDPWireStatusName(status uint8) string {
	switch status {
	case wireStatusAuthFailed:
		return "AUTH_FAIL(0x00)"
	case wireStatusOK:
		return "OK(0x01)"
	case wireStatusRateLimited:
		return "RATE_LIMITED(0x02)"
	case wireStatusRejected:
		return "REJECTED(0x03)"
	case wireStatusHostBusy:
		return "HOST_BUSY(0x04)"
	case wireStatusApprovalTimeout:
		return "APPROVAL_TIMEOUT(0x05)"
	case wireStatusApprovalPending:
		return "APPROVAL_PENDING(0x10)"
	default:
		return fmt.Sprintf("UNKNOWN_STATUS(0x%02x)", status)
	}
}

// MRDPMsgTypeName returns a human-readable wire identifier for an encrypted MRDP v1 record opcode.
func MRDPMsgTypeName(msgType uint8) string {
	switch msgType & 0x7F {
	case MsgFramePatch:
		return "FRAME_PATCH(0x01)"
	case MsgFrameAck:
		return "FRAME_ACK(0x02)"
	case MsgPointer:
		return "POINTER(0x03)"
	case MsgKey:
		return "KEY(0x04)"
	case MsgClipboard:
		return "CLIPBOARD(0x05)"
	case MsgSpecialKey:
		return "SPECIAL_KEY(0x06)"
	case MsgPing:
		return "PING(0x07)"
	case MsgPong:
		return "PONG(0x08)"
	case MsgForceKey:
		return "FORCE_KEY(0x09)"
	case MsgServerInfo:
		return "SERVER_INFO(0x0A)"
	case MsgDisplayList:
		return "DISPLAY_LIST(0x0B)"
	case MsgControlUpdate:
		return "CONTROL_UPDATE(0x0C)"
	case MsgCursorPos:
		return "CURSOR_POS(0x0D)"
	case MsgCursorShape:
		return "CURSOR_SHAPE(0x0E)"
	case MsgVFSReq:
		return "VFS_REQ(0x10)"
	case MsgVFSResp:
		return "VFS_RESP(0x11)"
	case MsgShellOpen:
		return "SHELL_OPEN(0x20)"
	case MsgShellData:
		return "SHELL_DATA(0x21)"
	case MsgShellResize:
		return "SHELL_RESIZE(0x22)"
	case MsgShellClose:
		return "SHELL_CLOSE(0x23)"
	case MsgShellExecReq:
		return "SHELL_EXEC_REQ(0x24)"
	case MsgShellExecResp:
		return "SHELL_EXEC_RESP(0x25)"
	case MsgClipFilesOffer:
		return "CLIP_FILES_OFFER(0x30)"
	case MsgClipFilePullReq:
		return "CLIP_FILE_PULL_REQ(0x31)"
	case MsgClipFilePullResp:
		return "CLIP_FILE_PULL_RESP(0x32)"
	case MsgClipFilesReady:
		return "CLIP_FILES_READY(0x33)"
	case MsgHostStatus:
		return "HOST_STATUS(0x34)"
	case MsgElevationReq:
		return "ELEVATION_REQ(0x35)"
	case MsgDisconnect:
		return "DISCONNECT(0x36)"
	default:
		return fmt.Sprintf("UNKNOWN_MSG(0x%02x)", msgType)
	}
}

// FormatProtoCaps formats a negotiated or advertised `ProtoCaps` bitmask into human-readable capability names.
func FormatProtoCaps(caps uint32) string {
	if caps == 0 {
		return "0x0(base-v1)"
	}
	var names []string
	if (caps & ProtoCapCopyRect) != 0 {
		names = append(names, "CopyRect")
	}
	if (caps & ProtoCapOOBCursor) != 0 {
		names = append(names, "OOBCursor")
	}
	if (caps & ProtoCapStatusV2) != 0 {
		names = append(names, "StatusV2")
	}
	if (caps & ProtoCapZstdRecord) != 0 {
		names = append(names, "ZstdRecord")
	}
	if (caps & ProtoCapAES256GCM) != 0 {
		names = append(names, "AES256GCM")
	}
	if (caps & ProtoCapBinaryVFS) != 0 {
		names = append(names, "BinaryVFS")
	}
	if (caps & ProtoCapEncBanner) != 0 {
		names = append(names, "EncBanner")
	}
	if (caps & ProtoCapMediaDatagramV2) != 0 {
		names = append(names, "MediaDatagramV2")
	}
	if (caps & ProtoCapH264YUV) != 0 {
		names = append(names, "H264YUV")
	}
	if len(names) == 0 {
		return fmt.Sprintf("0x%x", caps)
	}
	return fmt.Sprintf("0x%x(%s)", caps, strings.Join(names, "|"))
}

// DetectForeignWireBanner inspects a 6-byte wire prefix and identifies common wrong-port or foreign protocol banners.
// Uses >=5-byte signatures when `expectMRLY == true` so random 16-byte CSPRNG challenges cannot false-trigger (`<= 2^-38`).
func DetectForeignWireBanner(prefix []byte, expectMRLY bool) (string, bool) {
	if len(prefix) < 4 {
		return "", false
	}
	s := string(prefix)
	if expectMRLY && len(prefix) >= 6 && s[:6] == mrdpWireMagic {
		return "connected to MyDesk Host Direct port (MRDP v1, default 21119) instead of Public Relay port (MRLY v1, default 21118)", true
	}
	if !expectMRLY && len(prefix) >= 6 && s[:6] == relayWireMagic {
		return "connected to Public Relay Hub port (MRLY v1, default 21118) instead of MyDesk Host Direct port (MRDP v1, default 21119)", true
	}
	if len(prefix) >= 6 && (strings.HasPrefix(s, "SSH-2.") || strings.HasPrefix(s, "SSH-1.")) {
		return "target port is running an SSH server instead of MyDesk", true
	}
	if len(prefix) >= 6 && strings.HasPrefix(s, "RFB 00") {
		return "target port is running a VNC/RFB server instead of MyDesk", true
	}
	if len(prefix) >= 6 && (strings.HasPrefix(s, "HTTP/1") || strings.HasPrefix(s, "HTTP/2")) {
		return "target port is running an HTTP server instead of MyDesk", true
	}
	if !expectMRLY && (strings.HasPrefix(s, "GET ") || strings.HasPrefix(s, "POST") || strings.HasPrefix(s, "HEAD") || strings.HasPrefix(s, "PUT ")) {
		return "peer sent an HTTP request instead of MyDesk protocol", true
	}
	if len(prefix) >= 5 && (prefix[0] == 0x15 || prefix[0] == 0x16) && prefix[1] == 0x03 && prefix[2] <= 0x04 && prefix[3] == 0x00 {
		return "target port expects TLS/HTTPS instead of raw MyDesk E2EE framing", true
	}
	if !expectMRLY && len(prefix) >= 4 && prefix[0] == 0x03 && prefix[1] == 0x00 && prefix[2] == 0x00 {
		return "target port is running RDP/TPKT (3389) instead of MyDesk", true
	}
	return "", false
}
