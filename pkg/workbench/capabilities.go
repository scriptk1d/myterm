/**
 * @file capabilities.go
 * @brief Strict per-protocol capability matrix governing views, panels, framing, tunnels, and tools.
 * @ingroup workbench
 */
package workbench

import (
	"strings"
)

// SessionCapabilities defines the strict, deterministic matrix of allowed ViewModes
// and interactive features for a given protocol scheme / session role.
type SessionCapabilities struct {
	Scheme          string
	DefaultView     ViewMode
	AllowedViews    []ViewMode
	IsPureVFS       bool
	IsGraphicalDesk bool // VNC (RFB 3.8) & RDP (X.224/MCS) interactive Graphical Remote Desktop
	AllowVT         bool
	AllowHex        bool
	AllowSplit      bool
	AllowVFSFiler   bool // Graphical Filer (Local, SSH/SFTP, Multi-Vendor S3, SFTP/FTP/TFTP/WebDAV, or Serial MYTP-1 VFS)
	AllowSerialVFS  bool // Framed MYTP-1 Graphical Serial File Browser & Chunked UART File Transfer
	AllowHostInfo   bool // Remote SSH multiplexed exec or Local host OS/CPU/RAM/Disk/Net monitor
	AllowOpsManager bool // Graphical Server Containers (Docker/Podman) & Virtual Machines (KVM/PVE/VBox) manager
	AllowGUIForward bool // SSH X11 (RFC 4254) & Wayland (OpenSSH streamlocal) graphical display forwarding
	AllowSSHTunnel  bool // SSH -L / -R / -D SOCKS5 port forwarding & jump-host tunneling
	AllowNetForward bool // Network forwarding & sharing services (Tunnel Chains / HTTP File Share / TFTP / VNC)
	AllowSerialPin  bool // UART DTR / RTS / Break / CTS / DSR / DCD hardware control lines
	AllowXYModem    bool // XModem / XModem-1K / YModem firmware transfer (UART / Serial)
	AllowPeers      bool // Multi-client listener peer list & targeted peer send/disconnect
	AllowBroadcast  bool // Broadcast payload across all connected listener peers
	AllowPacketTx   bool // Hex / UTF-8 structured frame composer, periodic timer, auto-reply trigger
	AllowLocalBar   bool // Local line-composer bar (with live command history autocomplete)
	AllowSyncInput  bool // Broadcast keyboard/line input across Sync channels 1..4
	AllowDiskLog    bool // Record RX/TX session stream to disk
	AllowBridge     bool // Participate as a raw stream/packet endpoint URI in cross-protocol bridging
	AllowFraming    bool // Custom Framer & CRC16/32 pipeline configuration in New Connection dialog
	AllowFind       bool // Terminal scrollback search bar
}

// SupportsView reports whether mode is valid for this capability profile.
func (c SessionCapabilities) SupportsView(mode ViewMode) bool {
	for _, v := range c.AllowedViews {
		if v == mode {
			return true
		}
	}
	return false
}

// SanitizeView coerces any empty or unsupported ViewMode to this profile's DefaultView.
func (c SessionCapabilities) SanitizeView(requested ViewMode) ViewMode {
	if requested != "" && c.SupportsView(requested) {
		return requested
	}
	if c.DefaultView != "" {
		return c.DefaultView
	}
	return ViewModeVT
}

// AllowedViewStrings returns AllowedViews converted to string options for ui.Select.
func (c SessionCapabilities) AllowedViewStrings() []string {
	out := make([]string, len(c.AllowedViews))
	for i, v := range c.AllowedViews {
		out[i] = string(v)
	}
	return out
}

// ExtractURIScheme extracts the lowercase protocol scheme from a URI (e.g. "ssh://..." -> "ssh").
func ExtractURIScheme(rawURI string) string {
	rawURI = strings.TrimSpace(rawURI)
	if idx := strings.Index(rawURI, "://"); idx > 0 {
		return strings.ToLower(strings.TrimSpace(rawURI[:idx]))
	}
	return strings.ToLower(rawURI)
}

// CapabilitiesForURI returns the deterministic capability profile for a full connection URI.
func CapabilitiesForURI(rawURI string) SessionCapabilities {
	return CapabilitiesForScheme(ExtractURIScheme(rawURI))
}

// CapabilitiesForDriver resolves the capability profile for a driver name and selected URI scheme.
func CapabilitiesForDriver(driverName, scheme string) SessionCapabilities {
	s := strings.ToLower(strings.TrimSpace(scheme))
	if s != "" {
		return CapabilitiesForScheme(s)
	}
	switch strings.ToLower(strings.TrimSpace(driverName)) {
	case "ssh":
		return CapabilitiesForScheme("ssh")
	case "vnc":
		return CapabilitiesForScheme("vnc")
	case "rdp":
		return CapabilitiesForScheme("rdp")
	case "mydesk":
		return CapabilitiesForScheme("mydesk")
	case "libvirt":
		return CapabilitiesForScheme("libvirt")
	case "pve":
		return CapabilitiesForScheme("pve")
	case "vsphere", "esxi":
		return CapabilitiesForScheme("vsphere")
	case "k8s":
		return CapabilitiesForScheme("k8s")
	case "ipmi":
		return CapabilitiesForScheme("ipmi")
	case "sftp", "s3", "ftp", "tftp", "webdav", "rsync":
		return CapabilitiesForScheme("sftp")
	case "serial":
		return CapabilitiesForScheme("serial")
	case "adb", "hdc":
		return CapabilitiesForScheme("adb")
	case "telnet":
		return CapabilitiesForScheme("telnet")
	case "websocket":
		return CapabilitiesForScheme("ws")
	case "unix-socket":
		return CapabilitiesForScheme("unix")
	case "raw-udp":
		return CapabilitiesForScheme("udp")
	default:
		return CapabilitiesForScheme("tcp")
	}
}

// CapabilitiesForScheme defines the authoritative capability matrix for every supported URI scheme.
func CapabilitiesForScheme(scheme string) SessionCapabilities {
	s := strings.ToLower(strings.TrimSpace(scheme))

	switch s {
	case "shell", "local":
		return SessionCapabilities{
			Scheme:          "shell",
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT},
			AllowVT:         true,
			AllowVFSFiler:   true,
			AllowHostInfo:   true,
			AllowOpsManager: true,
			AllowNetForward: true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowFind:       true,
		}

	case "ssh":
		return SessionCapabilities{
			Scheme:          "ssh",
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT},
			AllowVT:         true,
			AllowVFSFiler:   true,
			AllowHostInfo:   true,
			AllowOpsManager: true,
			AllowGUIForward: true,
			AllowSSHTunnel:  true,
			AllowNetForward: true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowDiskLog:    true,
			AllowFind:       true,
		}

	case "rdp-ps", "mydesk-sh":
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT},
			AllowVT:         true,
			AllowVFSFiler:   true,
			AllowNetForward: true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowDiskLog:    true,
			AllowFind:       true,
		}

	case "adb", "adb+tcp", "adb+tls", "adb+ssh", "hdc", "hdc+tcp", "hdc+ssh":
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT, ViewModeDesktop, ViewModeVFS, ViewModeDevice},
			AllowVT:         true,
			AllowVFSFiler:   true,
			AllowNetForward: true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowDiskLog:    true,
			AllowFind:       true,
		}

	case "k8s", "k8s+ssh":
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT, ViewModeVFS},
			AllowVT:         true,
			AllowVFSFiler:   true,
			AllowNetForward: true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowDiskLog:    true,
			AllowFind:       true,
		}

	case "ipmi", "redfish", "redfish+ssh":
		return SessionCapabilities{
			Scheme:         s,
			DefaultView:    ViewModeVT,
			AllowedViews:   []ViewMode{ViewModeVT},
			AllowVT:        true,
			AllowLocalBar:  true,
			AllowSyncInput: true,
			AllowDiskLog:   true,
			AllowFind:      true,
		}

	case "pve", "proxmox", "pve+ssh", "proxmox+ssh", "vsphere", "esxi":
		return SessionCapabilities{
			Scheme:      s,
			DefaultView: ViewModeVT,
			AllowedViews: []ViewMode{ViewModeVT},
		}

	case "libvirt", "libvirt+ssh":
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeDesktop,
			AllowedViews:    []ViewMode{ViewModeDesktop, ViewModeVT},
			IsGraphicalDesk: true,
			AllowVT:         true,
			AllowVFSFiler:   true,
			AllowHostInfo:   true,
			AllowSSHTunnel:  true,
			AllowNetForward: true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowDiskLog:    true,
			AllowFind:       true,
		}

	case "vnc", "vncs", "rdp", "rdps", "mydesk":
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeDesktop,
			AllowedViews:    []ViewMode{ViewModeDesktop},
			IsGraphicalDesk: true,
			AllowVFSFiler:   true,
			AllowNetForward: true,
		}

	case "sftp", "ftp", "ftps", "tftp", "s3", "s3s", "webdav", "webdavs", "rsync", "rsync+ssh":
		return SessionCapabilities{
			Scheme:        s,
			DefaultView:   ViewModeVFS,
			AllowedViews:  []ViewMode{ViewModeVFS},
			IsPureVFS:     true,
			AllowVFSFiler: true,
		}

	case "telnet", "telnets":
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT, ViewModeSplit, ViewModeHex},
			AllowVT:         true,
			AllowSplit:      true,
			AllowHex:        true,
			AllowVFSFiler:   true,
			AllowNetForward: true,
			AllowPacketTx:   true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowDiskLog:    true,
			AllowBridge:     true,
			AllowFind:       true,
		}

	case "serial", "serial-ssh":
		return SessionCapabilities{
			Scheme:         s,
			DefaultView:    ViewModeVT,
			AllowedViews:   []ViewMode{ViewModeVT, ViewModeSplit, ViewModeHex},
			AllowVT:        true,
			AllowSplit:     true,
			AllowHex:       true,
			AllowVFSFiler:  true,
			AllowSerialVFS: true,
			AllowSerialPin: true,
			AllowXYModem:   true,
			AllowPacketTx:  true,
			AllowLocalBar:  true,
			AllowSyncInput: true,
			AllowDiskLog:   true,
			AllowBridge:    true,
			AllowFraming:   true,
			AllowFind:      true,
		}

	case "tcp-listen", "tls-listen", "udp-listen", "unix-listen":
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT, ViewModeSplit, ViewModeHex},
			AllowVT:         true,
			AllowSplit:      true,
			AllowHex:        true,
			AllowVFSFiler:   true,
			AllowNetForward: true,
			AllowPeers:      true,
			AllowBroadcast:  true,
			AllowPacketTx:   true,
			AllowLocalBar:   true,
			AllowDiskLog:    true,
			AllowBridge:     true,
			AllowFraming:    true,
			AllowFind:       true,
		}

	case "ws", "wss":
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT, ViewModeSplit, ViewModeHex},
			AllowVT:         true,
			AllowSplit:      true,
			AllowHex:        true,
			AllowVFSFiler:   true,
			AllowNetForward: true,
			AllowPacketTx:   true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowDiskLog:    true,
			AllowBridge:     true,
			AllowFind:       true,
		}

	default:
		return SessionCapabilities{
			Scheme:          s,
			DefaultView:     ViewModeVT,
			AllowedViews:    []ViewMode{ViewModeVT, ViewModeSplit, ViewModeHex},
			AllowVT:         true,
			AllowSplit:      true,
			AllowHex:        true,
			AllowVFSFiler:   true,
			AllowNetForward: true,
			AllowPacketTx:   true,
			AllowLocalBar:   true,
			AllowSyncInput:  true,
			AllowDiskLog:    true,
			AllowBridge:     true,
			AllowFraming:    true,
			AllowFind:       true,
		}
	}
}

// Capabilities returns the active TabSession's deterministic capability profile.
func (t *TabSession) Capabilities() SessionCapabilities {
	if t == nil || t.Kind == TabKindEditor {
		return SessionCapabilities{Scheme: "editor", AllowVFSFiler: true, AllowFind: true}
	}
	if t.Kind == TabKindPacket {
		hasSrv := t.BoundServerTabID != ""
		return SessionCapabilities{Scheme: "packet", AllowVFSFiler: true, AllowFind: true, AllowOpsManager: hasSrv, AllowHostInfo: hasSrv}
	}
	if t.Kind == TabKindInspector {
		hasSrv := t.BoundServerTabID != ""
		return SessionCapabilities{Scheme: "inspector", AllowVFSFiler: true, AllowFind: true, AllowOpsManager: hasSrv, AllowHostInfo: hasSrv}
	}
	if t.Kind == TabKindCrypto {
		return SessionCapabilities{Scheme: "crypto", AllowVFSFiler: true, AllowFind: false}
	}
	if t.Kind == TabKindTopology {
		return SessionCapabilities{Scheme: "topology", AllowVFSFiler: true, AllowFind: false}
	}
	if t.Kind == TabKindRemoteTopo {
		hasSrv := t.BoundServerTabID != ""
		return SessionCapabilities{Scheme: "remote_topo", AllowVFSFiler: true, AllowFind: false, AllowOpsManager: hasSrv, AllowHostInfo: hasSrv}
	}
	if t.Kind == TabKindRemoteTopo {
		hasSrv := t.BoundServerTabID != ""
		return SessionCapabilities{Scheme: "remote_topo", AllowVFSFiler: true, AllowFind: false, AllowOpsManager: hasSrv, AllowHostInfo: hasSrv}
	}
	if t.SessionRev != nil {
		_ = t.SessionRev.Get()
	}
	exp := t.App != nil && t.App.ExperimentalEnabled()
	if t.IsLocalTerm {
		return FilterCapabilitiesForMode(CapabilitiesForScheme("shell"), exp)
	}
	if t.RawURI != "" {
		return FilterCapabilitiesForMode(CapabilitiesForURI(t.RawURI), exp)
	}
	if ps := t.Session(); ps != nil {
		return FilterCapabilitiesForMode(CapabilitiesForURI(ps.URI()), exp)
	}
	return FilterCapabilitiesForMode(CapabilitiesForScheme("shell"), exp)
}

// CapabilitiesPeek is the non-reactive snapshot variant of Capabilities.
func (t *TabSession) CapabilitiesPeek() SessionCapabilities {
	if t == nil || t.Kind == TabKindEditor {
		return SessionCapabilities{Scheme: "editor", AllowVFSFiler: true, AllowFind: true}
	}
	if t.Kind == TabKindPacket {
		hasSrv := t.BoundServerTabID != ""
		return SessionCapabilities{Scheme: "packet", AllowVFSFiler: true, AllowFind: true, AllowOpsManager: hasSrv, AllowHostInfo: hasSrv}
	}
	if t.Kind == TabKindInspector {
		hasSrv := t.BoundServerTabID != ""
		return SessionCapabilities{Scheme: "inspector", AllowVFSFiler: true, AllowFind: true, AllowOpsManager: hasSrv, AllowHostInfo: hasSrv}
	}
	if t.Kind == TabKindCrypto {
		return SessionCapabilities{Scheme: "crypto", AllowVFSFiler: true, AllowFind: false}
	}
	if t.Kind == TabKindTopology {
		return SessionCapabilities{Scheme: "topology", AllowVFSFiler: true, AllowFind: false}
	}
	exp := t.App != nil && t.App.ExperimentalEnabledPeek()
	if t.IsLocalTerm {
		return FilterCapabilitiesForMode(CapabilitiesForScheme("shell"), exp)
	}
	if t.RawURI != "" {
		return FilterCapabilitiesForMode(CapabilitiesForURI(t.RawURI), exp)
	}
	if ps := t.Session(); ps != nil {
		return FilterCapabilitiesForMode(CapabilitiesForURI(ps.URI()), exp)
	}
	return FilterCapabilitiesForMode(CapabilitiesForScheme("shell"), exp)
}
