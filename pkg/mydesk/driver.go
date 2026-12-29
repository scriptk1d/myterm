// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file driver.go
 * @brief `protocol.Driver` registration for `mydesk://` E2EE Remote Desktop Control sessions,
 *        supporting direct LAN/VPN endpoints, Public NAT Relay Device-ID traversal, and interactive password prompts.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"net"
	"strconv"
	"strings"

	"myterm/pkg/protocol"
)

// RegisterMyDeskDriver registers the `mydesk://` remote control driver into `reg`.
func RegisterMyDeskDriver(reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	_ = reg.Register(NewDriver())
}

// MyDeskDriver implements `protocol.Driver` for `mydesk://` (`MRDP v1` E2EE Remote Desktop).
type MyDeskDriver struct{}

// NewDriver constructs a new `MyDeskDriver`.
func NewDriver() *MyDeskDriver { return &MyDeskDriver{} }

// Meta returns protocol discovery metadata for `mydesk://`.
func (d *MyDeskDriver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:        "mydesk",
		DisplayName: "MyDesk E2EE Remote Control (Direct & Public NAT Relay)",
		Category:    "Graphical Desktop",
		Description: "High-efficiency Zero-CGO cross-platform remote control protocol featuring X25519 + ChaCha20-Poly1305 E2EE, 64x64 dirty-tile Zstd/JPEG hybrid delta streaming, and zero-trust Public NAT Relay traversal by Device ID.",
		Schemes:     []string{"mydesk"},
	}
}

// Schema returns the connection dialog field specification for `mydesk://`.
func (d *MyDeskDriver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "MyDesk E2EE Remote Control Configuration",
		Fields: append([]protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "Target Host IP (Direct) or Public Relay Host",
				Group:       "Basic",
				Placeholder: "e.g. 172.20.5.150 (leave empty when connecting by Device ID)",
				Type:        protocol.FieldString,
				Required:    false,
			},
			{
				Key:      "port",
				Label:    "TCP Port (21119 Direct / 21118 Public Relay)",
				Group:    "Basic",
				Type:     protocol.FieldInt,
				Default:  DefaultDirectPort,
				Required: true,
				Min:      protocol.Float64Ptr(1),
				Max:      protocol.Float64Ptr(65535),
			},
			{
				Key:         "device_id",
				Label:       "Remote Device ID (For Public NAT Relay, Optional on LAN)",
				Group:       "Basic",
				Placeholder: "e.g. 842-195-637 (leave empty for direct IP connection)",
				Type:        protocol.FieldString,
			},
			{
				Key:         "password",
				Label:       "Access Password (E2EE)",
				Group:       "Authentication",
				Placeholder: "10-character Host Access Password",
				Type:        protocol.FieldSecret,
			},
			{
				Key:         "relay",
				Label:       "Explicit Public Relay Override (host:21118, Optional)",
				Group:       "Relay",
				Placeholder: "relay.example.com:21118",
				Type:        protocol.FieldString,
			},
			{
				Key:         "relay_token",
				Label:       "Relay Server Auth Token (Optional)",
				Group:       "Relay",
				Placeholder: "Optional private relay token",
				Type:        protocol.FieldSecret,
			},
			{
				Key:     "transport",
				Label:   "Network Transport & P2P NAT Traversal",
				Group:   "Relay",
				Type:    protocol.FieldSelect,
				Default: "auto",
				Options: []protocol.SelectOption{
					{Value: "auto", Label: "Auto (Prefer UDP P2P / Direct UDP, Fallback TCP Relay)"},
					{Value: "udp", Label: "Direct / P2P Low-Latency UDP"},
					{Value: "tcp", Label: "TCP Only (Force Direct TCP or TCP Relay)"},
				},
			},
			{
				Key:     "resolution",
				Label:   "Remote Desktop Resolution",
				Group:   "Display",
				Type:    protocol.FieldSelect,
				Default: "native",
				Options: []protocol.SelectOption{
					{Value: "native", Label: "Native / Original Monitor Resolution (100%)"},
					{Value: "fit", Label: "Fit Viewer Window (Dynamic Auto-Scale)"},
					{Value: "3840x2160", Label: "3840 x 2160 (4K UHD)"},
					{Value: "2560x1440", Label: "2560 x 1440 (2K QHD)"},
					{Value: "1920x1080", Label: "1920 x 1080 (1080p FHD)"},
					{Value: "1600x900", Label: "1600 x 900 (HD+)"},
					{Value: "1366x768", Label: "1366 x 768 (WXGA)"},
					{Value: "1280x720", Label: "1280 x 720 (720p HD)"},
					{Value: "1024x768", Label: "1024 x 768 (XGA)"},
				},
			},
			{
				Key:     "quality_mode",
				Label:   "Codec Quality Profile",
				Group:   "Display",
				Type:    protocol.FieldSelect,
				Default: "auto",
				Options: []protocol.SelectOption{
					{Value: "auto", Label: "Adaptive Hybrid (Lossless Zstd Text + JPEG Motion)"},
					{Value: "lossless", Label: "100% Lossless Zstandard RGB (Sharpest UI / Code)"},
					{Value: "balanced", Label: "Balanced High-FPS Hybrid"},
					{Value: "low_bandwidth", Label: "Low-Bandwidth WAN / Public Relay JPEG"},
				},
			},
			{
				Key:     "max_fps",
				Label:   "Target Frame Rate (FPS)",
				Group:   "Display",
				Type:    protocol.FieldInt,
				Default: 60,
				Min:     protocol.Float64Ptr(5),
				Max:     protocol.Float64Ptr(60),
			},
			{
				Key:     "view_only",
				Label:   "View-Only Mode (Disable Mouse/Keyboard Control)",
				Group:   "Display",
				Type:    protocol.FieldBool,
				Default: false,
			},
			{
				Key:     "debug_level",
				Label:   "Protocol Diagnostic Verbosity (ssh -v style)",
				Group:   "Advanced",
				Type:    protocol.FieldSelect,
				Default: "0",
				Options: []protocol.SelectOption{
					{Value: "0", Label: "Standard (Status Codes & Milestones Only)"},
					{Value: "1", Label: "Debug 1 (-v): Handshake States, Wire Codes & Capabilities"},
					{Value: "2", Label: "Debug 2 (-vv): Challenges, P2P Candidates & Multiplexed RPCs"},
					{Value: "3", Label: "Debug 3 (-vvv): Full Keepalive Heartbeats, STUN & AEAD Frames"},
				},
			},
			{
				Key:   "path",
				Label: "URI Path",
				Group: "Advanced",
				Type:  protocol.FieldString,
			},
		}, protocol.CommonNetworkPreConnectFields()...),
	}
}

// Open connects to a direct or Public-Relay-mediated MyDesk HostServer, prompting interactively if the password was omitted.
func (d *MyDeskDriver) Open(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	host, port := splitHostPortDefault(req.Config.String("host"), req.Config.Int("port"))
	devID := strings.TrimSpace(req.Config.String("device_id"))
	if devID == "" {
		if rawPath := strings.Trim(strings.TrimSpace(req.Config.String("path")), "/"); rawPath != "" {
			devID = rawPath
		}
	}
	relayOverride := strings.TrimSpace(req.Config.String("relay"))
	// Support `mydesk://:pw@842-195-637` (LAN broadcast Device-ID discovery) and `?relay=relay.example.com:21118` shorthand
	if devID == "" && looksLikeDeviceID(host) {
		devID = host
		host = "lan"
	}
	if strings.TrimSpace(host) == "" && devID != "" {
		host = "lan"
	}

	pw := strings.TrimSpace(req.Config.String("password"))
	if pw == "" && req.AuthPrompt != nil {
		targetLabel := host
		if devID != "" {
			targetLabel = devID + " @ " + host
		}
		answers, pErr := req.AuthPrompt(ctx, protocol.AuthPromptRequest{
			Kind:        "password",
			Target:      targetLabel,
			Instruction: "Enter MyDesk E2EE Access Password for " + targetLabel,
			Questions: []protocol.AuthPromptQuestion{
				{Prompt: "MyDesk Access Password:", Echo: false},
			},
		})
		if pErr != nil {
			return nil, pErr
		}
		if len(answers) > 0 {
			pw = strings.TrimSpace(answers[0])
		}
	}

	rawDebug := strings.TrimSpace(req.Config.String("debug"))
	if rawDebug == "" {
		rawDebug = strings.TrimSpace(req.Config.String("debug_level"))
	}
	if rawDebug == "" {
		rawDebug = strings.TrimSpace(req.Config.String("verbose"))
	}

	cfg := ClientConfig{
		SessionID:   req.SessionID,
		URI:         req.URI,
		Host:        host,
		Port:        port,
		DeviceID:    devID,
		RelayAddr:   relayOverride,
		RelayToken:  req.Config.String("relay_token"),
		Password:    pw,
		ViewOnly:    req.Config.Bool("view_only"),
		QualityMode: req.Config.String("quality_mode"),
		Resolution:  req.Config.String("resolution"),
		MaxFPS:      req.Config.Int("max_fps"),
		Transport:   req.Config.String("transport"),
		DisableP2P:  strings.EqualFold(strings.TrimSpace(req.Config.String("p2p")), "off") || strings.EqualFold(strings.TrimSpace(req.Config.String("transport")), "tcp"),
		DebugLevel:  ParseDebugLevel(rawDebug),
	}
	if req.Transport != nil {
		if !protocol.IsDirectTransport(req.Transport) {
			cfg.Dial = req.Transport.DialContext
			cfg.IsTunneled = true
			cfg.DisableP2P = true
		} else if strings.TrimSpace(req.Config.String("local_addr")) != "" {
			cfg.Dial = req.Transport.DialContext
		}
	}
	return DialClient(ctx, cfg)
}

func splitHostPortDefault(rawHost string, fallbackPort int) (string, int) {
	rawHost = strings.TrimSpace(rawHost)
	if h, pStr, err := net.SplitHostPort(rawHost); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			return h, p
		}
	}
	if fallbackPort <= 0 {
		fallbackPort = DefaultDirectPort
	}
	return rawHost, fallbackPort
}

func looksLikeDeviceID(s string) bool {
	return IsNineDigitDeviceID(s)
}
