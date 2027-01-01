/**
 * @file conn_categories.go
 * @brief Four-family protocol categorization separating Remote Shells, Graphical Desktop (MyDesk / RDP / VNC),
 *        VFS File Transfer (SFTP / Multi-Vendor S3 / FTP / TFTP / WebDAV), and Raw Sockets, plus distinct
 *        per-protocol vector icons, badges, and color accents.
 * @ingroup workbench
 */
package workbench

import (
	"strings"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
)

// ConnFamily defines the 4 clean, non-overlapping connection categories across New Connection & Explorer
// so Remote Shells/Serial, Graphical Remote Desktop (MyDesk/RDP/VNC), File Transfer & S3 Object Storage,
// and Raw Sockets are neatly organized.
type ConnFamily string

const (
	FamilyAll     ConnFamily = "all"
	FamilyShell   ConnFamily = "shell"   // SSH, Telnet, Local Shell
	FamilySerial  ConnFamily = "serial"  // Hardware UART / RS-232 / RS-485 / COM / ttyUSB / Serial-over-SSH
	FamilyDevice  ConnFamily = "device"  // Android ADB & Smart Device Debugging (Shell / Screen / Files / Studio)
	FamilyDesktop ConnFamily = "desktop" // MyDesk (MRDP E2EE), RDP (X.224/MCS), VNC (RFB 3.8)
	FamilyVirt    ConnFamily = "virt"    // Proxmox VE (PVE), KVM / Libvirt Virtualization
	FamilyVFS     ConnFamily = "vfs"     // SFTP, Multi-Vendor S3, FTP/FTPS, TFTP, WebDAV
	FamilyRaw     ConnFamily = "raw"     // Raw TCP, Raw UDP, WebSocket, Unix Domain Socket
)

// AllConnFamilies lists the 5 primary connection families in display order.
var AllConnFamilies = []ConnFamily{
	FamilyShell,
	FamilySerial,
	FamilyDevice,
	FamilyDesktop,
	FamilyVirt,
	FamilyVFS,
	FamilyRaw,
}

// ExplorerFilterFamilies lists the compact filter tabs at the top of Explorer.
var ExplorerFilterFamilies = []ConnFamily{
	FamilyAll,
	FamilyShell,
	FamilySerial,
	FamilyDevice,
	FamilyDesktop,
	FamilyVirt,
	FamilyVFS,
	FamilyRaw,
}

// FamilyTitleKey returns the full localized title key for a ConnFamily (used in New Connection & Explorer section headers).
func FamilyTitleKey(f ConnFamily) string {
	switch f {
	case FamilyShell:
		return "cat.shell_full"
	case FamilySerial:
		return "cat.serial_full"
	case FamilyDevice:
		return "cat.device_full"
	case FamilyDesktop:
		return "cat.desk_full"
	case FamilyVirt:
		return "cat.virt_full"
	case FamilyVFS:
		return "cat.vfs_full"
	case FamilyRaw:
		return "cat.raw_full"
	default:
		return "cat.all_short"
	}
}

// FamilyShortKey returns the compact pill key for Explorer's filter strip & New Connection category tabs.
func FamilyShortKey(f ConnFamily) string {
	switch f {
	case FamilyShell:
		return "cat.shell_short"
	case FamilySerial:
		return "cat.serial_short"
	case FamilyDevice:
		return "cat.device_short"
	case FamilyDesktop:
		return "cat.desk_short"
	case FamilyVirt:
		return "cat.virt_short"
	case FamilyVFS:
		return "cat.vfs_short"
	case FamilyRaw:
		return "cat.raw_short"
	default:
		return "cat.all_short"
	}
}

// FamilyBadgeHex returns the signature accent color for each connection family.
func FamilyBadgeHex(f ConnFamily) string {
	switch f {
	case FamilyShell:
		return "#10b981" // Emerald
	case FamilySerial:
		return "#a855f7" // Violet Hardware UART / Serial
	case FamilyDevice:
		return "#84cc16" // Lime Smart Device Debugging
	case FamilyDesktop:
		return "#06b6d4" // Cyan Graphical Desktop
	case FamilyVirt:
		return "#f97316" // Virtualization Orange
	case FamilyVFS:
		return "#f59e0b" // Amber
	case FamilyRaw:
		return "#3b82f6" // Packet Blue
	default:
		return "#06b6d4"
	}
}

// FamilyForDriver maps any registered driver name to its authoritative ConnFamily.
func FamilyForDriver(driverName string) ConnFamily {
	switch strings.ToLower(strings.TrimSpace(driverName)) {
	case "ssh", "telnet", "shell", "local":
		return FamilyShell
	case "serial":
		return FamilySerial
	case "adb", "hdc":
		return FamilyDevice
	case "mydesk", "vnc", "rdp":
		return FamilyDesktop
	case "pve", "vsphere", "libvirt", "k8s", "ipmi":
		return FamilyVirt
	case "sftp", "s3", "ftp", "tftp", "webdav", "rsync":
		return FamilyVFS
	default:
		return FamilyRaw
	}
}

// FamilyForScheme maps any URI scheme to its authoritative ConnFamily.
func FamilyForScheme(scheme string) ConnFamily {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "ssh", "telnet", "telnets", "shell", "local":
		return FamilyShell
	case "serial", "serial-ssh":
		return FamilySerial
	case "adb", "adb+tcp", "adb+tls", "adb+ssh", "hdc", "hdc+tcp", "hdc+ssh":
		return FamilyDevice
	case "mydesk", "vnc", "vncs", "rdp", "rdps":
		return FamilyDesktop
	case "pve", "proxmox", "pve+ssh", "proxmox+ssh", "vsphere", "esxi", "libvirt", "libvirt+ssh", "k8s", "k8s+ssh", "ipmi", "redfish", "redfish+ssh":
		return FamilyVirt
	case "sftp", "s3", "s3s", "ftp", "ftps", "tftp", "webdav", "webdavs", "rsync", "rsync+ssh":
		return FamilyVFS
	default:
		return FamilyRaw
	}
}

// FamilyForURI resolves the ConnFamily for any full connection URI.
func FamilyForURI(rawURI string) ConnFamily {
	return FamilyForScheme(ExtractURIScheme(rawURI))
}

// DriversInFamily returns the ordered list of registered driver names belonging to fam.
func DriversInFamily(reg *protocol.ProtocolRegistry, fam ConnFamily) []string {
	preferred := map[ConnFamily][]string{
		FamilyShell:   {"ssh", "telnet"},
		FamilySerial:  {"serial"},
		FamilyDevice:  {"adb", "hdc"},
		FamilyDesktop: {"mydesk", "rdp", "vnc"},
		FamilyVirt:    {"pve", "vsphere", "libvirt", "k8s", "ipmi"},
		FamilyVFS:     {"sftp", "rsync", "s3", "ftp", "tftp", "webdav"},
		FamilyRaw:     {"raw-tcp", "raw-udp", "websocket", "unix-socket"},
	}

	var out []string
	seen := make(map[string]bool)
	for _, name := range preferred[fam] {
		if _, ok := reg.DriverByName(name); ok {
			out = append(out, name)
			seen[name] = true
		}
	}
	for _, meta := range reg.List() {
		if !seen[meta.Name] && FamilyForDriver(meta.Name) == fam {
			out = append(out, meta.Name)
		}
	}
	return out
}

// DriverHumanLabel returns a concise, scannable display label for a driver option in the New Connection dialog.
func DriverHumanLabel(driverName string) string {
	switch strings.ToLower(strings.TrimSpace(driverName)) {
	case "ssh":
		return "ssh (SSH v2 / X11 / Wayland)"
	case "serial":
		return "serial (UART / RS-232 / RS-485)"
	case "adb":
		return "adb (Android Shell / Screen Control / Files / Studio)"
	case "hdc":
		return "hdc (OpenHarmony Shell / Screen Control / Files / Studio)"
	case "telnet":
		return "telnet (RFC 854 Telnet)"
	case "mydesk":
		return "mydesk (MyDesk Zero-Trust E2EE 60fps Remote Desktop)"
	case "vnc":
		return "vnc (RFB 3.8 Graphical Desktop)"
	case "rdp":
		return "rdp (Windows / Xrdp Remote Desktop)"
	case "libvirt":
		return "libvirt (KVM / QEMU Virtual Machine & Studio)"
	case "pve":
		return "pve (Proxmox VE Cluster Manager)"
	case "vsphere":
		return "vsphere (VMware vSphere / ESXi Manager)"
	case "k8s":
		return "k8s (Kubernetes Cluster Manager / Pod Exec / Logs)"
	case "ipmi":
		return "ipmi (Server BMC / IPMI v2.0 SOL / Redfish)"
	case "sftp":
		return "sftp (SSH File Transfer)"
	case "rsync":
		return "rsync (Pure-Go Rsync v27 Sync & VFS)"
	case "s3":
		return "s3 (Multi-Vendor S3: AWS / R2 / OSS / COS / GCS / Spaces / MinIO)"
	case "webdav":
		return "webdav (HTTP / HTTPS WebDAV)"
	case "ftp":
		return "ftp (FTP / FTPS)"
	case "tftp":
		return "tftp (UDP TFTP)"
	case "raw-tcp":
		return "raw-tcp (Raw TCP / TLS)"
	case "raw-udp":
		return "raw-udp (Raw UDP / Multicast)"
	case "websocket":
		return "websocket (WS / WSS)"
	case "unix-socket":
		return "unix-socket (Unix IPC)"
	default:
		return driverName
	}
}

// ProtocolShortBadgeForURI returns a crisp 2-6 char protocol tag (e.g. "MYDESK", "RDP", "VNC", "SSH", "UART", "SFTP", "S3").
func ProtocolShortBadgeForURI(rawURI string) string {
	switch ExtractURIScheme(rawURI) {
	case "mydesk":
		return "MYDESK"
	case "ssh":
		return "SSH"
	case "shell", "local":
		return "SHELL"
	case "vnc", "vncs":
		return "VNC"
	case "rdp", "rdps":
		return "RDP"
	case "libvirt", "libvirt+ssh":
		return "KVM"
	case "pve", "proxmox", "pve+ssh", "proxmox+ssh":
		return "PVE"
	case "vsphere":
		return "VSPHERE"
	case "esxi":
		return "ESXI"
	case "k8s", "k8s+ssh":
		return "K8S"
	case "ipmi":
		return "IPMI"
	case "redfish", "redfish+ssh":
		return "REDFISH"
	case "adb", "adb+tcp", "adb+tls", "adb+ssh":
		return "ADB"
	case "hdc", "hdc+tcp", "hdc+ssh":
		return "HDC"
	case "serial":
		return "UART"
	case "serial-ssh":
		return "R-UART"
	case "telnet", "telnets":
		return "TELNET"
	case "sftp":
		return "SFTP"
	case "rsync", "rsync+ssh":
		return "RSYNC"
	case "s3", "s3s":
		return "S3"
	case "webdav", "webdavs":
		return "DAV"
	case "ftp", "ftps":
		return "FTP"
	case "tftp":
		return "TFTP"
	case "ws", "wss":
		return "WS"
	case "unix", "unix-listen":
		return "UNIX"
	case "udp", "udp-listen", "udp-mcast":
		return "UDP"
	default:
		return "TCP"
	}
}

// ProtocolAccentHexForURI returns a distinct signature color per protocol so sibling protocols within the same
// family (such as MyDesk vs RDP vs VNC, or SSH vs Serial vs Telnet, or SFTP vs S3) are immediately distinguishable.
func ProtocolAccentHexForURI(rawURI string) string {
	switch ExtractURIScheme(rawURI) {
	case "mydesk":
		return "#a855f7" // MyDesk Electric Purple
	case "rdp", "rdps":
		return "#38bdf8" // Windows RDP Sky Blue
	case "vnc", "vncs":
		return "#06b6d4" // VNC Cyan
	case "libvirt", "libvirt+ssh":
		return "#8b5cf6" // KVM Virtualization Violet
	case "pve", "proxmox", "pve+ssh", "proxmox+ssh":
		return "#f97316" // Proxmox VE Orange
	case "vsphere", "esxi":
		return "#0284c7" // VMware vSphere Blue
	case "k8s", "k8s+ssh":
		return "#326ce5" // Kubernetes Royal Blue
	case "ipmi", "redfish", "redfish+ssh":
		return "#e11d48" // Out-of-Band Server BMC Crimson
	case "ssh":
		return "#10b981" // SSH Emerald
	case "shell", "local":
		return "#22c55e" // Local Shell Green
	case "adb", "adb+tcp", "adb+tls", "adb+ssh":
		return "#84cc16" // Android ADB Lime
	case "hdc", "hdc+tcp", "hdc+ssh":
		return "#0ea5e9" // OpenHarmony HDC Sky Blue
	case "serial", "serial-ssh":
		return "#eab308" // Hardware UART Gold
	case "telnet", "telnets":
		return "#14b8a6" // Telnet Teal
	case "sftp":
		return "#f59e0b" // SFTP Amber
	case "rsync", "rsync+ssh":
		return "#0ea5e9" // Rsync Delta Sky
	case "s3", "s3s":
		return "#f97316" // Object Storage Orange
	case "webdav", "webdavs":
		return "#fb923c" // WebDAV Warm Orange
	case "ftp", "ftps", "tftp":
		return "#d97706" // FTP/TFTP Deep Amber
	case "ws", "wss":
		return "#6366f1" // WebSocket Indigo
	case "unix", "unix-listen":
		return "#ec4899" // Unix IPC Pink
	case "udp", "udp-listen", "udp-mcast":
		return "#8b5cf6" // UDP Violet
	default:
		return "#3b82f6" // Raw TCP Packet Blue
	}
}

// ProtocolIconForURI returns the dedicated vector SVG icon identifying the exact protocol of rawURI.
func ProtocolIconForURI(rawURI string) *ui.SVG {
	switch ExtractURIScheme(rawURI) {
	case "mydesk":
		return IconProtoMyDesk
	case "rdp", "rdps":
		return IconProtoRDP
	case "vnc", "vncs":
		return IconProtoVNC
	case "libvirt", "libvirt+ssh", "pve", "proxmox", "pve+ssh", "proxmox+ssh", "vsphere", "esxi", "k8s", "k8s+ssh", "ipmi", "redfish", "redfish+ssh":
		return IconServer
	case "ssh":
		return IconTerminal
	case "shell", "local":
		return IconAppBrand
	case "adb", "adb+tcp", "adb+tls", "adb+ssh", "hdc", "hdc+tcp", "hdc+ssh":
		return IconDeviceMobile
	case "serial", "serial-ssh":
		return IconCpu
	case "telnet", "telnets":
		return IconCommand
	case "sftp", "rsync", "rsync+ssh":
		return IconFolder
	case "s3", "s3s":
		return IconDatabase
	case "ftp", "ftps", "tftp", "webdav", "webdavs":
		return IconGlobe
	case "ws", "wss":
		return IconShare
	case "unix", "unix-listen":
		return IconLink
	case "udp", "udp-listen", "udp-mcast":
		return IconBolt
	default:
		return IconRelay
	}
}

// BookmarkEffectiveAccentHex resolves the visual accent color for bm: preserves explicit custom user colors while
// upgrading legacy generic family defaults (e.g. `#06b6d4` on all Desktop bookmarks) to protocol-specific accents.
func BookmarkEffectiveAccentHex(bm Bookmark) string {
	protoHex := ProtocolAccentHexForURI(bm.URI)
	raw := strings.TrimSpace(bm.BadgeHex)
	if raw == "" {
		return protoHex
	}
	famDefault := FamilyBadgeHex(FamilyForURI(bm.URI))
	if strings.EqualFold(raw, famDefault) {
		return protoHex
	}
	return raw
}

// CleanBookmarkDisplayName removes redundant auto-generated leading `scheme://` prefixes (e.g. `mydesk://172.21.5.228` -> `172.21.5.228`)
// because the protocol icon and `[MYDESK]` / `[VNC]` / `[RDP]` badge already identify the protocol clearly.
func CleanBookmarkDisplayName(bm Bookmark) string {
	name := strings.TrimSpace(bm.Name)
	if name == "" {
		return CompactEndpoint(bm.URI)
	}
	sch := ExtractURIScheme(bm.URI)
	if sch != "" {
		prefix := sch + "://"
		if len(name) > len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
			stripped := strings.TrimSpace(name[len(prefix):])
			if stripped != "" {
				return stripped
			}
		}
	}
	return name
}

// TabProtocolIcon returns the appropriate 16x16 vector icon for an open center workspace tab.
func TabProtocolIcon(tab *TabSession) *ui.SVG {
	if tab == nil {
		return IconTerminal
	}
	switch tab.Kind {
	case TabKindEditor:
		return IconEdit
	case TabKindPacket:
		return IconBolt
	case TabKindInspector:
		return IconCpu
	case TabKindCrypto:
		return IconCrypto
	case TabKindPVE, TabKindVSphere, TabKindKVM, TabKindK8s, TabKindBMC:
		return IconServer
	case TabKindTopology, TabKindRemoteTopo:
		return IconRelay
	default:
		if tab.IsLocalTerm {
			return IconAppBrand
		}
		return ProtocolIconForURI(tab.RawURI)
	}
}

// FamilyMiniKey returns a 2-char ultra-compact label so all Explorer filter pills fit cleanly in a narrow sidebar.
func FamilyMiniKey(f ConnFamily) string {
	switch f {
	case FamilyShell:
		return "cat.shell_mini"
	case FamilySerial:
		return "cat.serial_mini"
	case FamilyDevice:
		return "cat.device_mini"
	case FamilyDesktop:
		return "cat.desk_mini"
	case FamilyVirt:
		return "cat.virt_mini"
	case FamilyVFS:
		return "cat.vfs_mini"
	case FamilyRaw:
		return "cat.raw_mini"
	default:
		return "cat.all_short"
	}
}
