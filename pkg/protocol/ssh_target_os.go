/**
 * @file ssh_target_os.go
 * @brief Zero-RTT SSH server banner OS classification (`OpenSSH_for_Windows`, `Ubuntu`/`Debian`/`FreeBSD`, `Apple`)
 *        and per-session cached TargetOS hints on `SSHSession`.
 * @ingroup protocol
 */
package protocol

import "strings"

// ClassifySSHServerBannerOS inspects an RFC 4253 SSH server identification string
// (such as `SSH-2.0-OpenSSH_for_Windows_8.1` or `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13`)
// and returns `"windows"`, `"darwin"`, `"linux"`, or `""` when the banner is OS-neutral.
func ClassifySSHServerBannerOS(banner string) string {
	low := strings.ToLower(strings.TrimSpace(banner))
	if low == "" {
		return ""
	}
	switch {
	case strings.Contains(low, "windows"),
		strings.Contains(low, "winsshd"),
		strings.Contains(low, "bitvise"),
		strings.Contains(low, "freesshd"),
		strings.Contains(low, "weonlydo"),
		strings.Contains(low, "pragma"):
		return "windows"
	case strings.Contains(low, "apple"),
		strings.Contains(low, "darwin"),
		strings.Contains(low, "macos"):
		return "darwin"
	case strings.Contains(low, "ubuntu"),
		strings.Contains(low, "debian"),
		strings.Contains(low, "raspbian"),
		strings.Contains(low, "centos"),
		strings.Contains(low, "fedora"),
		strings.Contains(low, "redhat"),
		strings.Contains(low, "alpine"),
		strings.Contains(low, "freebsd"),
		strings.Contains(low, "openbsd"),
		strings.Contains(low, "netbsd"),
		strings.Contains(low, "dropbear"):
		return "linux"
	default:
		return ""
	}
}

// ServerVersion returns the remote SSH server's identification banner string (e.g. `SSH-2.0-OpenSSH_for_Windows_8.1`).
func (s *SSHSession) ServerVersion() string {
	if s == nil || s.client == nil {
		return ""
	}
	return string(s.client.ServerVersion())
}

// DetectedServerOS classifies the remote operating system immediately from the SSH handshake banner
// (zero extra round-trips) when the server banner identifies the host OS.
func (s *SSHSession) DetectedServerOS() string {
	if s == nil {
		return ""
	}
	if osHint := ClassifySSHServerBannerOS(s.ServerVersion()); osHint != "" {
		return osHint
	}
	return ""
}
