/**
 * @file drivers.go
 * @brief ProtocolRegistry Driver implementations for VNC (`vnc://`) and RDP (`rdp://`) graphical remote desktop sessions.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"context"
	"strconv"
	"strings"

	"myterm/pkg/protocol"
)

// RegisterDesktopDrivers registers VNC (`vnc://`) and RDP (`rdp://`) graphical remote desktop drivers
// into reg so they participate natively in URI parsing, SOCKS5/SSH-Jump tunneling, and Bookmark Vault storage.
func RegisterDesktopDrivers(reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	_ = reg.Register(NewVNCDriver())
	_ = reg.Register(NewRDPDriver())
}

// VNCDriver implements protocol.Driver for RFC 6143 VNC (`vnc://`).
type VNCDriver struct{}

func NewVNCDriver() *VNCDriver { return &VNCDriver{} }

func (d *VNCDriver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:        "vnc",
		DisplayName: "VNC Graphical Desktop (RFB 3.8)",
		Category:    "Graphical Desktop",
		Description: "Zero-CGO VNC graphical remote desktop client supporting None/VNC-DES/VeNCrypt/Tight auth, ZRLE/Hextile/Zlib/CopyRect/RRE/Raw, and SSH tunneling.",
		Schemes:     []string{"vnc"},
	}
}

func (d *VNCDriver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "VNC Remote Desktop Configuration",
		Fields: append([]protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "VNC Host / IP",
				Group:       "Basic",
				Placeholder: "91.80.173.80 or 192.168.1.100:5900",
				Type:        protocol.FieldString,
				Required:    true,
			},
			{
				Key:      "port",
				Label:    "VNC Port (5900 + Display)",
				Group:    "Basic",
				Type:     protocol.FieldInt,
				Default:  5900,
				Required: true,
				Min:      protocol.Float64Ptr(0),
				Max:      protocol.Float64Ptr(65535),
			},
			{
				Key:         "user",
				Label:       "Username (Optional, VeNCrypt Plain)",
				Group:       "Authentication",
				Placeholder: "Optional for VeNCrypt / Apple VNC",
				Type:        protocol.FieldString,
			},
			{
				Key:         "password",
				Label:       "VNC Password (Optional)",
				Group:       "Authentication",
				Placeholder: "Leave empty for No-Auth VNC",
				Type:        protocol.FieldSecret,
			},
			{
				Key:     "shared",
				Label:   "Shared Desktop Session (Keep Other Viewers Connected)",
				Group:   "Display",
				Type:    protocol.FieldBool,
				Default: true,
			},
			{
				Key:     "view_only",
				Label:   "View-Only Mode (Disable Mouse/Keyboard Input)",
				Group:   "Display",
				Type:    protocol.FieldBool,
				Default: false,
			},
		}, protocol.CommonNetworkPreConnectFields()...),
	}
}

func (d *VNCDriver) Open(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	host, port := normalizeVNCEndpoint(req.Config.String("host"), req.Config.Int("port"))
	cfg := VNCConfig{
		SessionID: req.SessionID,
		URI:       req.URI,
		Host:      host,
		Port:      port,
		User:      req.Config.String("user"),
		Password:  req.Config.String("password"),
		Shared:    req.Config.Bool("shared"),
		ViewOnly:  req.Config.Bool("view_only"),
	}
	if req.Transport != nil {
		cfg.Dial = req.Transport.DialContext
	}
	return DialVNC(ctx, cfg)
}

// RDPDriver implements protocol.Driver for Microsoft RDP (`rdp://`).
type RDPDriver struct{}

func NewRDPDriver() *RDPDriver { return &RDPDriver{} }

func (d *RDPDriver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:         "rdp",
		DisplayName:  "RDP Remote Desktop (NLA / TLS / CLIPRDR / RDPDR)",
		Category:     "Graphical Desktop",
		Description:  "Zero-CGO RDP graphical remote desktop client supporting NLA/CredSSP (NTLMv2), TLS, RLE & RDP6 Planar bitmaps, Ctrl+C/Ctrl+V File Clipboard, and \\\\tsclient\\myterm Drive Redirection.",
		Schemes:      []string{"rdp"},
		Capabilities: protocol.CapVFS,
	}
}

func (d *RDPDriver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "RDP Remote Desktop Configuration",
		Fields: append([]protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "RDP Server Host / IP",
				Group:       "Basic",
				Placeholder: "172.21.5.228 or 192.168.1.200:3389",
				Type:        protocol.FieldString,
				Required:    true,
			},
			{
				Key:      "port",
				Label:    "RDP Port",
				Group:    "Basic",
				Type:     protocol.FieldInt,
				Default:  3389,
				Required: true,
				Min:      protocol.Float64Ptr(1),
				Max:      protocol.Float64Ptr(65535),
			},
			{
				Key:         "user",
				Label:       "Username",
				Group:       "Authentication",
				Placeholder: "Administrator (leave password empty for graphical login screen)",
				Type:        protocol.FieldString,
				Default:     "Administrator",
			},
			{
				Key:   "password",
				Label: "Password",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:         "domain",
				Label:       "Windows Domain (Optional)",
				Group:       "Authentication",
				Placeholder: "WORKGROUP",
				Type:        protocol.FieldString,
			},
			{
				Key:     "resolution",
				Label:   "Desktop Resolution",
				Group:   "Display",
				Type:    protocol.FieldSelect,
				Default: "1280x720",
				Options: []protocol.SelectOption{
					{Value: "1920x1080", Label: "1920 × 1080 (Full HD)"},
					{Value: "1440x900", Label: "1440 × 900 (WXGA+)"},
					{Value: "1280x720", Label: "1280 × 720 (HD 720p)"},
					{Value: "1024x768", Label: "1024 × 768 (XGA)"},
				},
			},
			{
				Key:     "color_depth",
				Label:   "Color Depth",
				Group:   "Display",
				Type:    protocol.FieldSelect,
				Default: "24",
				Options: []protocol.SelectOption{
					{Value: "32", Label: "32-bit TrueColor (RDP6 Planar)"},
					{Value: "24", Label: "24-bit HighColor (Interleaved RLE)"},
					{Value: "16", Label: "16-bit Fast Bandwidth (RLE)"},
				},
			},
			{
				Key:         "shared_dir",
				Label:       "Shared Folder (\\\\tsclient\\myterm & Filer, Optional)",
				Group:       "Files",
				Placeholder: "Default: ~/.myterm/rdp-drives/<host>",
				Type:        protocol.FieldFilePath,
			},
			{
				Key:     "tls",
				Label:   "Negotiate NLA / TLS Security (CredSSP / PROTOCOL_SSL)",
				Group:   "Security",
				Type:    protocol.FieldBool,
				Default: true,
			},
			{
				Key:     "nla",
				Label:   "Enable Network Level Authentication (NLA / CredSSP when password set)",
				Group:   "Security",
				Type:    protocol.FieldBool,
				Default: true,
			},
			{
				Key:     "insecure_skip_verify",
				Label:   "Allow Untrusted / Self-Signed RDP TLS Certificate",
				Group:   "Security",
				Type:    protocol.FieldBool,
				Default: false,
			},
			{
				Key:         "cert_sha256",
				Label:       "Pinned Server Certificate SHA-256 Fingerprint (Optional)",
				Group:       "Security",
				Placeholder: "64-hex SHA-256 leaf certificate fingerprint",
				Type:        protocol.FieldString,
			},
			{
				Key:     "view_only",
				Label:   "View-Only Mode",
				Group:   "Display",
				Type:    protocol.FieldBool,
				Default: false,
			},
		}, protocol.CommonNetworkPreConnectFields()...),
	}
}

func parseResolution(res string) (int, int) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(res)), "x")
	if len(parts) == 2 {
		w, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		h, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if e1 == nil && e2 == nil && w >= 160 && h >= 120 {
			return w, h
		}
	}
	return 1280, 720
}

func (d *RDPDriver) Open(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	w, h := parseResolution(req.Config.String("resolution"))
	if cw := req.Config.Int("width"); cw >= 160 {
		w = cw
	}
	if ch := req.Config.Int("height"); ch >= 120 {
		h = ch
	}
	depth, _ := strconv.Atoi(req.Config.String("color_depth"))
	if depth <= 0 {
		depth = 24
	}
	host, port := normalizeRDPEndpoint(req.Config.String("host"), req.Config.Int("port"))
	useTLS := true
	if _, exists := req.Config["tls"]; exists {
		useTLS = req.Config.Bool("tls")
	}
	enableNLA := true
	if _, exists := req.Config["nla"]; exists {
		enableNLA = req.Config.Bool("nla")
	}
	cfg := RDPConfig{
		SessionID:          req.SessionID,
		URI:                req.URI,
		Host:               host,
		Port:               port,
		Domain:             req.Config.String("domain"),
		User:               req.Config.String("user"),
		Password:           req.Config.String("password"),
		SharedDir:          req.Config.String("shared_dir"),
		Width:              w,
		Height:             h,
		ColorDepth:         depth,
		UseTLS:             useTLS,
		EnableNLA:          enableNLA && req.Config.String("password") != "",
		InsecureSkipVerify: req.Config.Bool("insecure_skip_verify"),
		CertSHA256:         req.Config.String("cert_sha256"),
		ViewOnly:           req.Config.Bool("view_only"),
	}
	if req.Transport != nil {
		cfg.Dial = req.Transport.DialContext
	}
	return DialRDP(ctx, cfg)
}
