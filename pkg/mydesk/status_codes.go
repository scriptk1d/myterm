/**
 * @file status_codes.go
 * @brief Canonical protocol status code registry (`MRDP-1xx/2xx/4xx/5xx` and `MRLY-4xx/5xx`),
 *        structured `ProtocolError` wrapping, wire capability flags (`ProtoCaps`), and deterministic
 *        network/transport error classification for `MyDesk` E2EE Remote Desktop sessions.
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
	StatusDeviceIDMismatch  StatusCode = "MRDP-422" // Authenticated host Device ID does not match requested ID
	StatusProtocolMismatch  StatusCode = "MRDP-426" // Target port does not speak MRDP v1 or failed mutual server MAC
	StatusRateLimited       StatusCode = "MRDP-429" // Too many failed password attempts from client IP (30s cooldown)

	// 5xx Network & Transport Failures
	StatusConnRefused    StatusCode = "MRDP-502" // Connection refused (host MyDesk service stopped or firewall blocked)
	StatusNetUnreachable StatusCode = "MRDP-503" // Host/network unreachable or connection reset/EOF during handshake
	StatusTimeout                StatusCode = "MRDP-504" // Transport dial or handshake timed out
	StatusDesktopDisconnected    StatusCode = "MRDP-505" // Remote Windows RDP 3389 disconnected without active console display surface
	StatusDesktopLockedNoService StatusCode = "MRDP-506" // Remote Windows on Winlogon lock/UAC secure desktop without LocalSystem service

	// Public NAT Relay Hub (`MRLY-*`) Status Codes
	StatusRelayUnauthorized StatusCode = "MRLY-401" // Relay Server Auth Token mismatch
	StatusRelayHostOffline  StatusCode = "MRLY-404" // Target Device ID is offline / not registered on Relay Hub
	StatusRelayUnreachable  StatusCode = "MRLY-502" // Cannot reach or connect to Public Relay Hub
	StatusRelayTimeout      StatusCode = "MRLY-504" // Relay sent wake signal, but remote host tunnel timed out
)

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
	ProtoCapCopyRect  uint32 = 1 << 0 // Supports `tileEncCopyRect = 0x04` translational motion-vector delta bands
	ProtoCapOOBCursor uint32 = 1 << 1 // Supports `MsgCursorPos = 0x0D` and `MsgCursorShape = 0x0E` hardware cursor channel
	ProtoCapStatusV2  uint32 = 1 << 2 // Supports `0x10` (`MRDP-102`) pre-approval progress byte and `0x05` (`MRDP-408`) timeout byte

	ProtoCapsCurrent uint32 = ProtoCapCopyRect | ProtoCapOOBCursor | ProtoCapStatusV2
)

// ErrApprovalTimeout indicates that password verification succeeded, but the remote Host operator did not click Approve within 30s.
var ErrApprovalTimeout = errors.New("mydesk: remote host user did not respond to connection approval within 30s")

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
	case StatusDeviceIDMismatch:
		return "Remote Device ID Mismatch Blocked"
	case StatusProtocolMismatch:
		return "Incompatible Protocol on Target Port"
	case StatusRateLimited:
		return "Too Many Failed Password Attempts (Cooldown)"
	case StatusConnRefused:
		return "Connection Refused by Remote Host"
	case StatusNetUnreachable:
		return "Remote Network Unreachable or Connection Reset"
	case StatusTimeout:
		return "Connection Timed Out"
	case StatusRelayUnauthorized:
		return "Relay Server Auth Token Rejected"
	case StatusRelayHostOffline:
		return "Target Device Offline on Relay Server"
	case StatusRelayUnreachable:
		return "Public Relay Server Unreachable"
	case StatusRelayTimeout:
		return "Relay Wake Timed Out Waiting for Host"
	default:
		return "Remote Desktop Connection Failed"
	}
}

// ClassifyProtocolError maps any raw handshake, relay, URI, or OS socket error into a canonical `*ProtocolError`.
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
	case errors.Is(err, protocol.ErrNoTargetAddress):
		return NewProtocolError(StatusBadTarget, stage, target, err.Error(), err)
	}

	raw := err.Error()
	low := strings.ToLower(raw)

	switch {
	case strings.Contains(low, "invalid relay server token"):
		return NewProtocolError(StatusRelayUnauthorized, "relay", target, raw, err)
	case strings.Contains(low, "is not online on relay"):
		return NewProtocolError(StatusRelayHostOffline, "relay", target, raw, err)
	case strings.Contains(low, "timed out waiting for remote host tunnel"):
		return NewProtocolError(StatusRelayTimeout, "relay", target, raw, err)
	case strings.Contains(low, "target device_id is required") || strings.Contains(low, "missing scheme"):
		return NewProtocolError(StatusBadTarget, stage, target, raw, err)
	case strings.Contains(low, "not found on local lan"):
		return NewProtocolError(StatusLANDeviceNotFound, "lan-discovery", target, raw, err)
	case strings.Contains(low, "does not match requested") || strings.Contains(low, "spoofing blocked"):
		return NewProtocolError(StatusDeviceIDMismatch, "handshake", target, raw, err)
	case strings.Contains(low, "unrecognized protocol magic") ||
		strings.Contains(low, "mutual server authentication failed") ||
		strings.Contains(low, "invalid server banner") ||
		strings.Contains(low, "invalid server x25519 key"):
		return NewProtocolError(StatusProtocolMismatch, "handshake", target, raw, err)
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
			} else if viaRelay {
				detail = fmt.Sprintf("mydesk relay: relay connection %s closed unexpectedly (%s)", target, raw)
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

// ExtractStatusCode extracts an explicit `[MRDP-xxx]` or `[MRLY-xxx]` status code from `text`,
// or classifies legacy unbadged error text into its matching `StatusCode`.
func ExtractStatusCode(text string) StatusCode {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return ""
	}
	for _, prefix := range []string{"[MRDP-", "[MRLY-"} {
		if idx := strings.Index(trimmed, prefix); idx >= 0 {
			rest := trimmed[idx+1:]
			if end := strings.IndexByte(rest, ']'); end >= 7 && end <= 10 {
				return StatusCode(rest[:end])
			}
		}
	}
	low := strings.ToLower(trimmed)
	switch {
	case strings.Contains(low, "waiting for remote host") || strings.Contains(low, "awaiting remote approval"):
		return StatusApprovalPending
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
	case strings.Contains(low, "invalid relay server token"):
		return StatusRelayUnauthorized
	case strings.Contains(low, "is not online on relay"):
		return StatusRelayHostOffline
	case strings.Contains(low, "timed out waiting for remote host tunnel"):
		return StatusRelayTimeout
	case strings.Contains(low, "not found on local lan"):
		return StatusLANDeviceNotFound
	case strings.Contains(low, "does not match requested") || strings.Contains(low, "spoofing blocked"):
		return StatusDeviceIDMismatch
	case strings.Contains(low, "unrecognized protocol magic") || strings.Contains(low, "mutual server authentication failed"):
		return StatusProtocolMismatch
	case strings.Contains(low, "connection refused") || strings.Contains(low, "actively refused"):
		return StatusConnRefused
	case strings.Contains(low, "i/o timeout") || strings.Contains(low, "timed out") || strings.Contains(low, "deadline exceeded"):
		return StatusTimeout
	case strings.Contains(low, "no route to host") || strings.Contains(low, "network is unreachable") || strings.Contains(low, "connection reset") || low == "eof" || strings.Contains(low, "unexpected eof"):
		return StatusNetUnreachable
	default:
		return ""
	}
}

// StripStatusCodePrefix returns `text` without a leading `[MRDP-xxx]` or `[MRLY-xxx]` prefix.
func StripStatusCodePrefix(text string) string {
	return stripLeadingStatusBadge(strings.TrimSpace(text))
}

// IsPermanentFailureCode reports whether `code` represents an authentication, policy, or configuration error
// that requires user action and MUST NOT be retried blindly by automatic background reconnect timers.
func IsPermanentFailureCode(code StatusCode) bool {
	switch code {
	case StatusBadTarget,
		StatusAuthFailed,
		StatusRejected,
		StatusLANDeviceNotFound,
		StatusApprovalTimeout,
		StatusHostBusy,
		StatusDeviceIDMismatch,
		StatusProtocolMismatch,
		StatusRateLimited,
		StatusRelayUnauthorized,
		StatusRelayHostOffline:
		return true
	default:
		return false
	}
}
