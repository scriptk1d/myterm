// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file types.go
 * @brief Data structures for SSH Remote Host Live NIC, Route-Gateway, Socket Connection,
 *        Listening Port Topology, and Remote Packet Capture Privilege Matrix.
 * @ingroup nettopo
 */
package nettopo

import "time"

// NICType categorizes remote host network interfaces for semantic coloring and grouping.
type NICType string

const (
	NICTypeWAN       NICType = "wan"
	NICTypeLAN       NICType = "lan"
	NICTypeWireGuard NICType = "wireguard"
	NICTypeBridge    NICType = "bridge"
	NICTypeTunnel    NICType = "tunnel"
	NICTypeLoopback  NICType = "loopback"
	NICTypeOther     NICType = "other"
)

// HopKind classifies the Level-2 routing hop node under a NIC.
type HopKind string

const (
	HopKindGateway  HopKind = "gateway"
	HopKindOnLink   HopKind = "onlink"
	HopKindWGTunnel HopKind = "wg_tunnel"
	HopKindBridge   HopKind = "bridge"
)

// ConnDirection classifies active socket traffic direction.
type ConnDirection string

const (
	DirOutbound  ConnDirection = "outbound"
	DirInbound   ConnDirection = "inbound"
	DirListening ConnDirection = "listening"
)

// ExposureScope classifies listener network reachability.
type ExposureScope string

const (
	ExposurePublic   ExposureScope = "public"
	ExposureLAN      ExposureScope = "lan"
	ExposureLoopback ExposureScope = "loopback"
)

// CaptureMode represents the 8-case privilege & capability decision matrix for remote tcpdump.
type CaptureMode string

const (
	CaptureModeUnknown             CaptureMode = "unknown"
	CaptureModeDirectRoot          CaptureMode = "direct_root"
	CaptureModeDirectCap           CaptureMode = "direct_cap"
	CaptureModeDirectSudoNOPASSWD  CaptureMode = "direct_sudo_nopasswd"
	CaptureModeNeedsSudoPassword   CaptureMode = "needs_sudo_password"
	CaptureModeUnsupportedNoTool   CaptureMode = "unsupported_no_tool"
	CaptureModeUnsupportedNoSudo   CaptureMode = "unsupported_no_sudo"
	CaptureModeUnsupportedNoPrivs  CaptureMode = "unsupported_no_privs"
)

// IsSupported reports whether remote capture can be started (directly or after sudo elevation).
func (m CaptureMode) IsSupported() bool {
	switch m {
	case CaptureModeDirectRoot, CaptureModeDirectCap, CaptureModeDirectSudoNOPASSWD, CaptureModeNeedsSudoPassword:
		return true
	default:
		return false
	}
}

// IsDirect reports whether remote capture can start without prompting for a sudo password.
func (m CaptureMode) IsDirect() bool {
	switch m {
	case CaptureModeDirectRoot, CaptureModeDirectCap, CaptureModeDirectSudoNOPASSWD:
		return true
	default:
		return false
	}
}

// CaptureCapability holds the parsed result of the read-only SSH capture pre-flight check.
type CaptureCapability struct {
	Mode           CaptureMode
	TcpdumpPath    string
	TcpdumpVersion string
	UID            int
	Username       string
	HasCapNetRaw   bool
	InCaptureGroup bool
	HasSudo        bool
	SudoNOPASSWD   bool
	NoNewPrivs     bool
	DistroID       string
	InstallHint    string
	Reason         string
}

// NICInfo describes one remote host network interface.
type NICInfo struct {
	Name      string
	Type      NICType
	State     string // "UP", "DOWN", "UNKNOWN"
	MAC       string
	MTU       int
	IPv4s     []string // CIDR strings e.g. "203.0.113.18/24"
	IPv6s     []string
	RxBytes   uint64
	TxBytes   uint64
	RxRateBps float64
	TxRateBps float64
}

// PrimaryCIDR returns the first IPv4 CIDR (or IPv6 if no IPv4) assigned to the NIC.
func (n NICInfo) PrimaryCIDR() string {
	if len(n.IPv4s) > 0 {
		return n.IPv4s[0]
	}
	if len(n.IPv6s) > 0 {
		return n.IPv6s[0]
	}
	return ""
}

// RouteEntry represents one parsed kernel routing table entry.
type RouteEntry struct {
	Dst      string // "default" or CIDR
	Gateway  string
	Dev      string
	Protocol string
	Scope    string
	Metric   int
	Table    string
	PrefSrc  string
	IsIPv6   bool
	RawLine  string
}

// NeighborEntry represents one ARP/NDP neighbor cache entry.
type NeighborEntry struct {
	Dst    string
	Dev    string
	LLAddr string
	State  string
}

// SocketConn represents one active TCP/UDP connection attributed to a NIC and next-hop.
type SocketConn struct {
	Proto      string // "tcp", "udp"
	Direction  ConnDirection
	LocalIP    string
	LocalPort  int
	RemoteIP   string
	RemotePort int
	State      string
	PID        int
	Process    string
	L7Proto    string // "HTTPS", "SSH", "DNS", "PostgreSQL", "Redis", "gRPC", etc.
	PeerHint   string // optional short service/role hint

	// Resolved routing metadata
	OutNIC     string
	HopKind    HopKind
	GatewayIP  string
	GatewayMAC string
	RouteCIDR  string
	RouteRaw   string
	RouteMetric int
}

// SocketListener represents one listening TCP/UDP socket on the remote host.
type SocketListener struct {
	Proto    string // "tcp", "udp"
	BindIP   string
	Port     int
	NIC      string // resolved NIC name or "wildcard"
	Exposure ExposureScope
	PID      int
	Process  string
	L7Proto  string
}

// HostTopologySnapshot is the complete parsed snapshot of a remote SSH host's network stack.
type HostTopologySnapshot struct {
	Hostname         string
	Username         string
	HostAddr         string
	SSHClientIP      string
	SSHPort          int
	OSFamily         string // "linux", "darwin", "freebsd", "unknown"
	PartialTelemetry bool
	CollectedAt      time.Time

	NICs        []NICInfo
	Routes      []RouteEntry
	Neighbors   []NeighborEntry
	Connections []SocketConn
	Listeners   []SocketListener
	Capture     CaptureCapability
}

// TreeNodeKind identifies the 4-level hierarchical node types rendered on the topology canvas.
type TreeNodeKind string

const (
	NodeKindHost     TreeNodeKind = "host"
	NodeKindNIC      TreeNodeKind = "nic"
	NodeKindGateway  TreeNodeKind = "gateway"
	NodeKindListener TreeNodeKind = "listener"
	NodeKindPeer     TreeNodeKind = "peer"
)

// TreeNode is one laid-out visual node in the 4-column collapsible remote host topology tree.
type TreeNode struct {
	ID       string
	ParentID string
	Level    int // 0=Host, 1=NIC, 2=Gateway/Hop/Listener, 3=Remote Peer IP
	Kind     TreeNodeKind

	Title       string
	Subtitle    string
	MetaLine    string
	Badge       string
	AccentKind  string // "host", "wan", "lan", "wireguard", "bridge", "loopback", "gateway", "onlink", "listener", "outbound", "inbound"
	Dashed      bool   // true for LISTEN nodes

	// Tree collapse state
	Collapsible    bool
	Collapsed      bool
	HiddenChildren int // aggregate count shown on "+N" badge when collapsed

	// Domain references for Inspector & Scoped Packet Capture
	NICName    string
	GatewayIP  string
	GatewayMAC string
	RouteCIDR  string
	RouteRaw   string
	HopKind    HopKind
	PeerIP     string
	Direction  ConnDirection
	Proto      string
	Port       int
	PID        int
	Process    string
	L7Proto    string
	Exposure   ExposureScope
	NICRef     *NICInfo
	GroupedListeners []SocketListener
	Conns      []SocketConn
	Listener   *SocketListener

	// Computed canvas coordinates (logical pixels)
	X float32
	Y float32
	W float32
	H float32
}

// TreeEdge is a directed edge connecting two visible TreeNodes on the canvas.
type TreeEdge struct {
	ID        string
	FromID    string
	ToID      string
	Label     string // e.g. "HTTPS :443", "SSH :22"
	Direction ConnDirection
	Dashed    bool
	Accent    string
}

// TreeFilterOptions controls direction, protocol, search, collapse, and focus isolation.
type TreeFilterOptions struct {
	Direction       string          // "all", "outbound", "inbound", "listening"
	Protocol        string          // "all" or L7/L4 protocol name (case-insensitive)
	SearchQuery     string          // matches NIC, IP, CIDR, gateway, port, process, L7
	Collapsed       map[string]bool // node IDs explicitly collapsed
	FocusNIC        string          // isolate single NIC subtree
	FocusListenOnly bool            // isolate Host -> NICs -> Listening Ports only
	FocusRemoteIP   string          // isolate exact route path to one Remote IP
}

// TreeGraph is the filtered, laid-out visual graph ready for MyGo canvas rendering.
type TreeGraph struct {
	Nodes          []*TreeNode
	Edges          []TreeEdge
	CanvasW        float32
	CanvasH        float32
	CountAll       int
	CountOutbound  int
	CountInbound   int
	CountListening int
	NICCount       int
	GatewayCount   int
	ActiveConnCnt  int
	ListenerCount  int
	Protocols      []string
}

// CaptureSpec holds the validated remote tcpdump parameters and preview command for a selected node.
type CaptureSpec struct {
	Interface         string
	BPF               string
	ExcludeSSHGuard   bool
	SSHClientIP       string
	SSHPort           int
	DirectCmd         string
	SudoOneShotCmd    string
	SetcapCmd         string
	TargetDescription string
}
