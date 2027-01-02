// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file status_codes.go
 * @brief Canonical protocol status code registry (`MRDP-1xx/2xx/4xx/5xx` and `MRLY-4xx/5xx`),
 *        structured `ProtocolError` wrapping, wire capability flags (`ProtoCaps`), and deterministic
 *        network/transport/AEAD/DNS/session error classification for `MyDesk` E2EE Remote Desktop sessions.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"

	"myterm/pkg/protocol"
)

// StatusCode identifies a standardized machine-and-human-readable MyDesk (`MRDP-*`) or Public Relay (`MRLY-*`) protocol status.
type StatusCode string

const (
	// 1xx Informational / Handshake Progress
	StatusDialing         StatusCode = "MRDP-100" // Transport dial or LAN UDP broadcast discovery in progress
	StatusHandshaking     StatusCode = "MRDP-101" // Transport connected; running X25519 + Mutual HMAC-SHA256 handshake
	StatusApprovalPending StatusCode = "MRDP-102" // E2EE password verified; waiting for remote host operator approval
	StatusConsoleHandoff  StatusCode = "MRDP-103" // Disconnected Windows RDP 3389 session auto-handed off to local console

	// 2xx Success
	StatusOK StatusCode = "MRDP-200" // Mutual E2EE session established and active

	// 4xx Client, Authentication, Policy & Target Configuration Errors
	StatusBadTarget         StatusCode = "MRDP-400" // Malformed URI or missing target IP / Device ID
	StatusAuthFailed        StatusCode = "MRDP-401" // Missing or incorrect E2EE Access Password
	StatusRejected          StatusCode = "MRDP-403" // Remote host user explicitly clicked Reject
	StatusLANDeviceNotFound StatusCode = "MRDP-404" // Device ID not found on local LAN and no Public Relay configured
	StatusApprovalTimeout   StatusCode = "MRDP-408" // Remote host user did not respond within 30s approval window
	StatusHostBusy          StatusCode = "MRDP-409" // Remote host busy (single-viewer exclusive mode active)
	StatusSessionClosed     StatusCode = "MRDP-410" // Active session gracefully closed by remote host or operator
	StatusDeviceIDMismatch  StatusCode = "MRDP-422" // Authenticated host Device ID does not match requested ID
	StatusProtocolMismatch  StatusCode = "MRDP-426" // Target port does not speak MRDP v1 or failed mutual server MAC
	StatusRateLimited       StatusCode = "MRDP-429" // Too many failed password attempts from client IP (30s cooldown)

	// 5xx Network, DNS, Transport & Encrypted Record Failures
	StatusDNSFailed              StatusCode = "MRDP-501" // Target host hostname DNS resolution failed
	StatusConnRefused            StatusCode = "MRDP-502" // Connection refused (host MyDesk service stopped or firewall blocked)
	StatusNetUnreachable         StatusCode = "MRDP-503" // Host/network unreachable or connection reset/EOF during handshake
	StatusTimeout                StatusCode = "MRDP-504" // Transport dial or handshake timed out
	StatusDesktopDisconnected    StatusCode = "MRDP-505" // Remote Windows RDP 3389 disconnected without active console display surface
	StatusDesktopLockedNoService StatusCode = "MRDP-506" // Remote Windows on Winlogon lock/UAC secure desktop without LocalSystem service
	StatusAEADIntegrity          StatusCode = "MRDP-507" // AEAD authentication tag mismatch or corrupted record frame
	StatusHeartbeatTimeout       StatusCode = "MRDP-508" // Active E2EE session keepalive watchdog timed out (>4.5s without peer response)

	// Public NAT Relay Hub (`MRLY-*`) Status Codes
	StatusRelayBadRequest       StatusCode = "MRLY-400" // Malformed MRLY handshake request, unknown role, or invalid Device/Session ID
	StatusRelayUnauthorized     StatusCode = "MRLY-401" // Relay Server Auth Token mismatch
	StatusRelayFeatureDisabled  StatusCode = "MRLY-403" // Requested Relay capability (e.g. raw port penetration) disabled by server policy
	StatusRelayHostOffline      StatusCode = "MRLY-404" // Target Device ID is offline / not registered on Relay Hub
	StatusRelayDeviceConflict   StatusCode = "MRLY-409" // Device ID already actively registered or Ed25519-key-pinned on Relay Hub
	StatusRelaySessionGone      StatusCode = "MRLY-410" // Relay rendezvous session nonce expired or cancelled before pairing completed
	StatusRelayProtocolMismatch StatusCode = "MRLY-426" // Relay address points to a non-MRLY port (e.g. MRDP 21119, SSH, HTTP, or TLS)
	StatusRelayDNSFailed        StatusCode = "MRLY-501" // Public Relay Server hostname DNS resolution failed
	StatusRelayUnreachable      StatusCode = "MRLY-502" // Cannot reach or connect to Public Relay Hub
	StatusRelaySessionLimit     StatusCode = "MRLY-503" // Public Relay Hub reached its configured --max-sessions concurrency limit
	StatusRelayTimeout          StatusCode = "MRLY-504" // Relay sent wake signal, but remote host data tunnel timed out
)

// AllDiagnosticStatusCodes returns the complete ordered set of terminal/diagnostic `MRDP-4xx/5xx` and `MRLY-4xx/5xx` codes
// surfaced in UI error overlays, recovery banners, and 4-locale i18n troubleshooting tables.
func AllDiagnosticStatusCodes() []StatusCode {
	return []StatusCode{
		StatusBadTarget,
		StatusAuthFailed,
		StatusRejected,
		StatusLANDeviceNotFound,
		StatusApprovalTimeout,
		StatusHostBusy,
		StatusSessionClosed,
		StatusDeviceIDMismatch,
		StatusProtocolMismatch,
		StatusRateLimited,
		StatusDNSFailed,
		StatusConnRefused,
		StatusNetUnreachable,
		StatusTimeout,
		StatusDesktopDisconnected,
		StatusDesktopLockedNoService,
		StatusAEADIntegrity,
		StatusHeartbeatTimeout,
		StatusRelayBadRequest,
		StatusRelayUnauthorized,
		StatusRelayFeatureDisabled,
		StatusRelayHostOffline,
		StatusRelayDeviceConflict,
		StatusRelaySessionGone,
		StatusRelayProtocolMismatch,
		StatusRelayDNSFailed,
		StatusRelayUnreachable,
		StatusRelaySessionLimit,
		StatusRelayTimeout,
	}
}

// Wire status bytes exchanged after ClientAuth during the MRDP v1 handshake.
const (
	wireStatusAuthFailed      uint8 = 0x00 // MRDP-401
	wireStatusOK              uint8 = 0x01 // MRDP-200
	wireStatusRateLimited     uint8 = 0x02 // MRDP-429
	wireStatusRejected        uint8 = 0x03 // MRDP-403
	wireStatusHostBusy        uint8 = 0x04 // MRDP-409
	wireStatusApprovalTimeout uint8 = 0x05 // MRDP-408 (v1.48+ ProtoCapStatusV2)
	wireStatusApprovalPending uint8 = 0x10 // MRDP-102 pre-final heartbeat indicating password passed & awaiting approval
)

// Negotiable MRDP v1 wire extension capability bitmask advertised in `ServerBanner.ProtoCaps` and `ClientBanner.ProtoCaps`.
// Omitted (`0`) on pre-v1.48 peers so mixed-version connections downgrade cleanly without unknown-opcode frame drops.
const (
	ProtoCapCopyRect   uint32 = 1 << 0 // Supports `tileEncCopyRect = 0x04` translational motion-vector delta bands
	ProtoCapOOBCursor  uint32 = 1 << 1 // Supports `MsgCursorPos = 0x0D` and `MsgCursorShape = 0x0E` hardware cursor channel
	ProtoCapStatusV2   uint32 = 1 << 2 // Supports `0x10` (`MRDP-102`) pre-approval progress byte and `0x05` (`MRDP-408`) timeout byte
	ProtoCapZstdRecord uint32 = 1 << 3 // Supports adaptive Zstandard record-layer compression (`msgType | 0x80`)
	ProtoCapAES256GCM  uint32 = 1 << 4 // Supports hardware-accelerated `AES-256-GCM` AEAD record cipher when both CPUs have AES/CLMUL
	ProtoCapBinaryVFS  uint32 = 1 << 5 // Supports zero-Base64 compact binary envelope (`0x00` prefix) for VFS & File Clipboard chunks
	ProtoCapEncBanner       uint32 = 1 << 6 // Supports AEAD-encrypted `ClientBanner` (`ENC1` envelope) during MRDP handshake
	ProtoCapMediaDatagramV2 uint32 = 1 << 7 // Supports MRDP v2 explicit-nonce UDP media datagram plane (`udpPktMEDIA = 0x07`)
	ProtoCapH264YUV         uint32 = 1 << 8 // Supports zero-B-frame H.264 Access Units (`frameFlagH264AU`) + direct NV12 YUV rendering

	ProtoCapsCurrent uint32 = ProtoCapCopyRect | ProtoCapOOBCursor | ProtoCapStatusV2 |
		ProtoCapZstdRecord | ProtoCapBinaryVFS | ProtoCapEncBanner | ProtoCapMediaDatagramV2
)

// ErrApprovalTimeout indicates that password verification succeeded, but the remote Host operator did not click Approve within 30s.
var ErrApprovalTimeout = errors.New("mydesk: remote host user did not respond to connection approval within 30s")

// ErrSessionClosedByHost indicates that the remote Host or operator explicitly closed an active E2EE session via MsgDisconnect (0x36).
var ErrSessionClosedByHost = errors.New("mydesk: remote host closed session")

// ErrAEADIntegrity indicates that AEAD record authentication, decompression, or framing failed mid-stream.
var ErrAEADIntegrity = errors.New("mydesk: encrypted stream AEAD authentication failed")

// ErrHeartbeatTimeout indicates that an active session stopped receiving frames or keepalive responses beyond the watchdog threshold.
var ErrHeartbeatTimeout = errors.New("mydesk: remote host heartbeat timeout (server disconnected)")

// ProtocolError wraps a MyDesk or Relay failure with its canonical `StatusCode`, stage, target endpoint, and underlying cause.
type ProtocolError struct {
	Code   StatusCode
	Stage  string
	Target string
	Detail string
	Err    error
}

// NewProtocolError constructs a structured `*ProtocolError` preserving `errors.Is` compatibility with `cause`.
func NewProtocolError(code StatusCode, stage, target, detail string, cause error) *ProtocolError {
	return &ProtocolError{
		Code:   code,
		Stage:  stage,
		Target: strings.TrimSpace(target),
		Detail: strings.TrimSpace(detail),
		Err:    cause,
	}
}

// Error formats the protocol error with a leading `[MRDP-xxx]` or `[MRLY-xxx]` status code badge.
func (e *ProtocolError) Error() string {
	if e == nil {
		return ""
	}
	msg := e.Detail
	if msg == "" && e.Err != nil {
		msg = e.Err.Error()
	}
	msg = stripLeadingStatusBadge(strings.TrimSpace(msg))
	if msg == "" {
		msg = "mydesk protocol failure"
	}
	if e.Code == "" {
		return msg
	}
	return fmt.Sprintf("[%s] %s", e.Code, msg)
}

// Unwrap exposes the underlying sentinel or OS network error for `errors.Is` / `errors.As`.
func (e *ProtocolError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func stripLeadingStatusBadge(s string) string {
	if len(s) >= 10 && s[0] == '[' && (strings.HasPrefix(s[1:], "MRDP-") || strings.HasPrefix(s[1:], "MRLY-")) {
		if idx := strings.IndexByte(s, ']'); idx > 0 && idx <= 12 {
			return strings.TrimSpace(s[idx+1:])
		}
	}
	return s
}

// StatusTitleEN returns a concise English summary title for `code`.
func StatusTitleEN(code StatusCode) string {
	switch code {
	case StatusDialing:
		return "Connecting to Remote Host"
	case StatusHandshaking:
		return "Performing E2EE Mutual Handshake"
	case StatusApprovalPending:
		return "Waiting for Remote Host Approval"
	case StatusConsoleHandoff:
		return "Transferring Remote Session to Console"
	case StatusOK:
		return "Session Connected"
	case StatusBadTarget:
		return "Invalid Target Address or URI"
	case StatusAuthFailed:
		return "Access Password Authentication Failed"
	case StatusRejected:
		return "Connection Rejected by Remote Host"
	case StatusLANDeviceNotFound:
		return "Device ID Not Found on Local LAN"
	case StatusApprovalTimeout:
		return "Remote Host Approval Timed Out (30s)"
	case StatusHostBusy:
		return "Remote Host Busy (Single-Viewer Mode)"
	case StatusSessionClosed:
		return "Session Closed by Remote Host"
	case StatusDeviceIDMismatch:
		return "Remote Device ID Mismatch Blocked"
	case StatusProtocolMismatch:
		return "Incompatible Protocol on Target Port"
	case StatusRateLimited:
		return "Too Many Failed Password Attempts (Cooldown)"
	case StatusDNSFailed:
		return "Target Host DNS Resolution Failed"
	case StatusConnRefused:
		return "Connection Refused by Remote Host"
	case StatusNetUnreachable:
		return "Remote Network Unreachable or Connection Reset"
	case StatusTimeout:
		return "Connection Timed Out"
	case StatusDesktopDisconnected:
		return "Remote Desktop Display Surface Disconnected"
	case StatusDesktopLockedNoService:
		return "Remote Secure Desktop Requires LocalSystem Service"
	case StatusAEADIntegrity:
		return "Encrypted Stream Integrity Check Failed"
	case StatusHeartbeatTimeout:
		return "Session Keepalive Heartbeat Timed Out"
	case StatusRelayBadRequest:
		return "Malformed Public Relay Handshake Request"
	case StatusRelayUnauthorized:
		return "Relay Server Auth Token Rejected"
	case StatusRelayFeatureDisabled:
		return "Relay Port Penetration Disabled by Server Policy"
	case StatusRelayHostOffline:
		return "Target Device Offline on Relay Server"
	case StatusRelayDeviceConflict:
		return "Device ID Already Registered on Relay Server"
	case StatusRelaySessionGone:
		return "Relay Rendezvous Session Expired"
	case StatusRelayProtocolMismatch:
		return "Incompatible Protocol on Relay Port"
	case StatusRelayDNSFailed:
		return "Public Relay DNS Resolution Failed"
	case StatusRelayUnreachable:
		return "Public Relay Server Unreachable"
	case StatusRelaySessionLimit:
		return "Public Relay Server at Maximum Session Capacity"
	case StatusRelayTimeout:
		return "Relay Wake Timed Out Waiting for Host"
	default:
		return "Remote Desktop Connection Failed"
	}
}

func isDNSResolutionError(err error, low string) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr != nil && !dnsErr.IsTimeout {
		return true
	}
	return strings.Contains(low, "no such host") ||
		strings.Contains(low, "nxdomain") ||
		strings.Contains(low, "name or service not known") ||
		strings.Contains(low, "nodename nor servname provided") ||
		strings.Contains(low, "temporary failure in name resolution") ||
		(strings.Contains(low, "lookup ") && strings.Contains(low, "server misbehaving"))
}

// ClassifyProtocolError maps any raw handshake, relay, URI, AEAD, DNS, or OS socket error into a canonical `*ProtocolError`.
func ClassifyProtocolError(err error, stage, target string, viaRelay bool) error {
	if err == nil {
		return nil
	}
	var existing *ProtocolError
	if errors.As(err, &existing) && existing != nil {
		if existing.Target == "" && target != "" {
			cp := *existing
			cp.Target = target
			return &cp
		}
		return existing
	}

	switch {
	case errors.Is(err, ErrAuthenticationFailed):
		return NewProtocolError(StatusAuthFailed, stage, target, err.Error(), err)
	case errors.Is(err, ErrRateLimited):
		return NewProtocolError(StatusRateLimited, stage, target, err.Error(), err)
	case errors.Is(err, ErrApprovalTimeout):
		return NewProtocolError(StatusApprovalTimeout, stage, target, err.Error(), err)
	case errors.Is(err, ErrConnectionRejected):
		return NewProtocolError(StatusRejected, stage, target, err.Error(), err)
	case errors.Is(err, ErrHostBusySingleSession):
		return NewProtocolError(StatusHostBusy, stage, target, err.Error(), err)
	case errors.Is(err, ErrSessionClosedByHost):
		return NewProtocolError(StatusSessionClosed, stage, target, err.Error(), err)
	case errors.Is(err, ErrAEADIntegrity):
		return NewProtocolError(StatusAEADIntegrity, stage, target, err.Error(), err)
	case errors.Is(err, ErrHeartbeatTimeout):
		return NewProtocolError(StatusHeartbeatTimeout, stage, target, err.Error(), err)
	case errors.Is(err, protocol.ErrNoTargetAddress):
		return NewProtocolError(StatusBadTarget, stage, target, err.Error(), err)
	}

	raw := err.Error()
	low := strings.ToLower(raw)

	// Preserve explicit badge if err came from a formatted string carrying `[MRDP-xxx]` or `[MRLY-xxx]`.
	if explicit := extractLeadingBadgeCode(raw); explicit != "" {
		return NewProtocolError(explicit, stage, target, raw, err)
	}

	switch {
	case strings.Contains(low, "invalid relay server token"):
		return NewProtocolError(StatusRelayUnauthorized, "relay", target, raw, err)
	case strings.Contains(low, "is not online on relay"):
		return NewProtocolError(StatusRelayHostOffline, "relay", target, raw, err)
	case strings.Contains(low, "relay server at maximum session capacity") || strings.Contains(low, "session limit"):
		return NewProtocolError(StatusRelaySessionLimit, "relay", target, raw, err)
	case strings.Contains(low, "device id conflict") || strings.Contains(low, "already registered on relay") || strings.Contains(low, "key-pinned on relay"):
		return NewProtocolError(StatusRelayDeviceConflict, "relay", target, raw, err)
	case strings.Contains(low, "rendezvous session expired") || strings.Contains(low, "session gone"):
		return NewProtocolError(StatusRelaySessionGone, "relay", target, raw, err)
	case strings.Contains(low, "port tunnels disabled") || strings.Contains(low, "feature disabled on relay"):
		return NewProtocolError(StatusRelayFeatureDisabled, "relay", target, raw, err)
	case strings.Contains(low, "malformed relay") || strings.Contains(low, "invalid device/session identifier"):
		return NewProtocolError(StatusRelayBadRequest, "relay", target, raw, err)
	case strings.Contains(low, "not an mrly v1") || strings.Contains(low, "instead of public relay port"):
		return NewProtocolError(StatusRelayProtocolMismatch, "relay", target, raw, err)
	case strings.Contains(low, "timed out waiting for remote host"):
		return NewProtocolError(StatusRelayTimeout, "relay", target, raw, err)
	case strings.Contains(low, "target device_id is required") || strings.Contains(low, "relay server address is required") || strings.Contains(low, "missing scheme") || strings.Contains(low, "protocol uri:"):
		return NewProtocolError(StatusBadTarget, stage, target, raw, err)
	case strings.Contains(low, "not found on local lan"):
		return NewProtocolError(StatusLANDeviceNotFound, "lan-discovery", target, raw, err)
	case strings.Contains(low, "does not match requested") || strings.Contains(low, "spoofing blocked"):
		return NewProtocolError(StatusDeviceIDMismatch, "handshake", target, raw, err)
	case strings.Contains(low, "aead authentication failed") ||
		strings.Contains(low, "message authentication failed") ||
		strings.Contains(low, "invalid record length") ||
		strings.Contains(low, "zstd record") ||
		(strings.Contains(low, "payload length") && strings.Contains(low, "exceeds limit")):
		return NewProtocolError(StatusAEADIntegrity, "stream", target, raw, err)
	case strings.Contains(low, "heartbeat timeout"):
		return NewProtocolError(StatusHeartbeatTimeout, "keepalive", target, raw, err)
	case strings.Contains(low, "remote host stopped") ||
		strings.Contains(low, "remote host service stopped") ||
		strings.Contains(low, "remote server closed session") ||
		strings.Contains(low, "disconnected by operator") ||
		strings.Contains(low, "disconnected by host") ||
		strings.Contains(low, "session closed by remote"):
		return NewProtocolError(StatusSessionClosed, "session", target, raw, err)
	case strings.Contains(low, "unrecognized protocol magic") ||
		strings.Contains(low, "mutual server authentication failed") ||
		strings.Contains(low, "invalid server banner") ||
		strings.Contains(low, "invalid client banner") ||
		strings.Contains(low, "invalid server x25519 key") ||
		strings.Contains(low, "invalid client x25519 key"):
		return NewProtocolError(StatusProtocolMismatch, "handshake", target, raw, err)
	}

	if isDNSResolutionError(err, low) {
		if viaRelay && stage == "relay" {
			return NewProtocolError(StatusRelayDNSFailed, stage, target, raw, err)
		}
		return NewProtocolError(StatusDNSFailed, stage, target, raw, err)
	}

	if errors.Is(err, syscall.ECONNREFUSED) ||
		strings.Contains(low, "connection refused") ||
		strings.Contains(low, "actively refused") {
		if viaRelay && stage == "relay" {
			return NewProtocolError(StatusRelayUnreachable, stage, target, raw, err)
		}
		return NewProtocolError(StatusConnRefused, stage, target, raw, err)
	}

	var netErr net.Error
	isTimeout := errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &netErr) && netErr.Timeout()) ||
		strings.Contains(low, "i/o timeout") ||
		strings.Contains(low, "timed out") ||
		strings.Contains(low, "deadline exceeded")
	if isTimeout {
		if stage == "keepalive" {
			return NewProtocolError(StatusHeartbeatTimeout, stage, target, raw, err)
		}
		if stage == "approval" {
			return NewProtocolError(StatusApprovalTimeout, stage, target, raw, err)
		}
		if viaRelay && stage == "relay" {
			return NewProtocolError(StatusRelayTimeout, stage, target, raw, err)
		}
		return NewProtocolError(StatusTimeout, stage, target, raw, err)
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		detail := raw
		if detail == "EOF" || detail == "unexpected EOF" {
			if stage == "handshake" {
				detail = fmt.Sprintf("mydesk: remote peer %s closed connection unexpectedly during handshake (%s)", target, raw)
			} else if stage == "approval" {
				return NewProtocolError(StatusApprovalTimeout, stage, target, "mydesk: remote peer closed connection while waiting for interactive approval", err)
			} else if viaRelay && stage == "relay" {
				detail = fmt.Sprintf("mydesk relay: relay connection %s closed unexpectedly (%s)", target, raw)
			} else if stage == "stream" {
				detail = fmt.Sprintf("mydesk: encrypted stream to %s closed unexpectedly (%s)", target, raw)
			}
		}
		if viaRelay && stage == "relay" {
			return NewProtocolError(StatusRelayUnreachable, stage, target, detail, err)
		}
		return NewProtocolError(StatusNetUnreachable, stage, target, detail, err)
	}

	if viaRelay && stage == "relay" {
		return NewProtocolError(StatusRelayUnreachable, stage, target, raw, err)
	}
	return NewProtocolError(StatusNetUnreachable, stage, target, raw, err)
}

func extractLeadingBadgeCode(trimmed string) StatusCode {
	for _, prefix := range []string{"[MRDP-", "[MRLY-"} {
		if idx := strings.Index(trimmed, prefix); idx >= 0 {
			rest := trimmed[idx+1:]
			if end := strings.IndexByte(rest, ']'); end >= 7 && end <= 10 {
				return StatusCode(rest[:end])
			}
		}
	}
	return ""
}

// ExtractStatusCode extracts an explicit `[MRDP-xxx]` or `[MRLY-xxx]` status code from `text`,
// or classifies legacy unbadged error text into its matching `StatusCode`.
func ExtractStatusCode(text string) StatusCode {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return ""
	}
	if code := extractLeadingBadgeCode(trimmed); code != "" {
		return code
	}
	low := strings.ToLower(trimmed)
	switch {
	case strings.Contains(low, "waiting for remote host") || strings.Contains(low, "awaiting remote approval"):
		return StatusApprovalPending
	case strings.Contains(low, "protocol uri:") || strings.Contains(low, "target device_id is required") || strings.Contains(low, "relay server address is required") || strings.Contains(low, "missing scheme"):
		return StatusBadTarget
	case strings.Contains(low, "aead authentication failed") || strings.Contains(low, "message authentication failed") || strings.Contains(low, "invalid record length") || strings.Contains(low, "zstd record"):
		return StatusAEADIntegrity
	case strings.Contains(low, "mutual server authentication failed") || strings.Contains(low, "unrecognized protocol magic"):
		return StatusProtocolMismatch
	case strings.Contains(low, "authentication failed") || strings.Contains(low, "invalid access password") || strings.Contains(low, "empty access password"):
		return StatusAuthFailed
	case strings.Contains(low, "too many failed authentication") || strings.Contains(low, "cooldown active"):
		return StatusRateLimited
	case strings.Contains(low, "did not respond to connection approval") || strings.Contains(low, "approval timed out"):
		return StatusApprovalTimeout
	case strings.Contains(low, "connection rejected by remote"):
		return StatusRejected
	case strings.Contains(low, "already has an active session") || strings.Contains(low, "multiple simultaneous connections are disabled"):
		return StatusHostBusy
	case strings.Contains(low, "remote host stopped") || strings.Contains(low, "remote host service stopped") || strings.Contains(low, "remote server closed session") || strings.Contains(low, "disconnected by operator") || strings.Contains(low, "disconnected by host") || strings.Contains(low, "session closed by remote"):
		return StatusSessionClosed
	case strings.Contains(low, "invalid relay server token"):
		return StatusRelayUnauthorized
	case strings.Contains(low, "is not online on relay"):
		return StatusRelayHostOffline
	case strings.Contains(low, "maximum session capacity") || strings.Contains(low, "session limit"):
		return StatusRelaySessionLimit
	case strings.Contains(low, "device id conflict") || strings.Contains(low, "already registered on relay") || strings.Contains(low, "key-pinned on relay"):
		return StatusRelayDeviceConflict
	case strings.Contains(low, "rendezvous session expired") || strings.Contains(low, "session gone"):
		return StatusRelaySessionGone
	case strings.Contains(low, "port tunnels disabled") || strings.Contains(low, "feature disabled on relay"):
		return StatusRelayFeatureDisabled
	case strings.Contains(low, "malformed relay") || strings.Contains(low, "invalid device/session identifier"):
		return StatusRelayBadRequest
	case strings.Contains(low, "not an mrly v1") || strings.Contains(low, "instead of public relay port"):
		return StatusRelayProtocolMismatch
	case strings.Contains(low, "timed out waiting for remote host"):
		return StatusRelayTimeout
	case strings.Contains(low, "not found on local lan"):
		return StatusLANDeviceNotFound
	case strings.Contains(low, "does not match requested") || strings.Contains(low, "spoofing blocked"):
		return StatusDeviceIDMismatch
	case strings.Contains(low, "heartbeat timeout"):
		return StatusHeartbeatTimeout
	case strings.Contains(low, "no such host") || strings.Contains(low, "nxdomain") || strings.Contains(low, "name or service not known") || strings.Contains(low, "temporary failure in name resolution"):
		if strings.Contains(low, "relay") {
			return StatusRelayDNSFailed
		}
		return StatusDNSFailed
	case strings.Contains(low, "connection refused") || strings.Contains(low, "actively refused"):
		if strings.Contains(low, "mydesk relay:") {
			return StatusRelayUnreachable
		}
		return StatusConnRefused
	case strings.Contains(low, "i/o timeout") || strings.Contains(low, "timed out") || strings.Contains(low, "deadline exceeded"):
		return StatusTimeout
	case strings.Contains(low, "no route to host") || strings.Contains(low, "network is unreachable") || strings.Contains(low, "connection reset") || low == "eof" || strings.Contains(low, "unexpected eof") || strings.Contains(low, "remote server closed connection"):
		return StatusNetUnreachable
	default:
		return ""
	}
}

// StripStatusCodePrefix returns `text` without a leading `[MRDP-xxx]` or `[MRLY-xxx]` prefix.
func StripStatusCodePrefix(text string) string {
	return stripLeadingStatusBadge(strings.TrimSpace(text))
}

// IsPermanentFailureCode reports whether `code` represents an authentication, policy, graceful operator disconnect,
// or configuration error that requires user action and MUST NOT be retried blindly by automatic background reconnect timers.
func IsPermanentFailureCode(code StatusCode) bool {
	switch code {
	case StatusBadTarget,
		StatusAuthFailed,
		StatusRejected,
		StatusLANDeviceNotFound,
		StatusApprovalTimeout,
		StatusHostBusy,
		StatusSessionClosed,
		StatusDeviceIDMismatch,
		StatusProtocolMismatch,
		StatusRateLimited,
		StatusRelayBadRequest,
		StatusRelayUnauthorized,
		StatusRelayFeatureDisabled,
		StatusRelayHostOffline,
		StatusRelayDeviceConflict,
		StatusRelayProtocolMismatch:
		return true
	default:
		return false
	}
}
