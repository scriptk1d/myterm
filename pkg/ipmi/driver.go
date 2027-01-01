// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file driver.go
 * @brief ProtocolDriver registration for Out-of-Band Bare-Metal Server BMC
 *        (ipmi://, redfish://, redfish+ssh://) under the Virtualization family.
 * @ingroup ipmi
 */
package ipmi

import (
	"context"
	"strings"

	"myterm/pkg/protocol"
)

// Driver implements protocol.Driver for IPMI v2.0 RMCP+ SOL & DMTF Redfish BMC management.
type Driver struct{}

// NewDriver constructs a standalone IPMI / Redfish protocol driver.
func NewDriver() *Driver {
	return &Driver{}
}

func (d *Driver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:         "ipmi",
		DisplayName:  "IPMI v2.0 SOL & Redfish (Out-of-Band Server BMC Manager)",
		Category:     "Virtualization",
		Description:  "Out-of-Band Bare-Metal Server BMC Manager supporting IPMI v2.0 RMCP+ Serial-Over-LAN (SOL) console, DMTF Redfish chassis power control, BIOS/PXE boot override, thermal/fan/PSU sensors, Virtual Media ISO mount, and System Event Log.",
		Schemes:      []string{"redfish", "ipmi", "redfish+ssh"},
		Capabilities: protocol.CapStream,
	}
}

func (d *Driver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "Out-of-Band Server BMC (IPMI v2.0 SOL & Redfish)",
		Fields: []protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "BMC IP / Hostname",
				Group:       "Basic",
				Placeholder: "10.0.100.50",
				Type:        protocol.FieldString,
			},
			{
				Key:     "port",
				Label:   "Redfish HTTPS Port",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 443,
			},
			{
				Key:     "ipmi_port",
				Label:   "IPMI v2.0 RMCP+ UDP Port",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 623,
			},
			{
				Key:         "user",
				Label:       "BMC Username",
				Group:       "Authentication",
				Placeholder: "ADMIN",
				Type:        protocol.FieldString,
				Default:     "ADMIN",
			},
			{
				Key:   "password",
				Label: "BMC Password",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:     "insecure",
				Label:   "Skip TLS Certificate Verification",
				Group:   "Security",
				Type:    protocol.FieldBool,
				Default: true,
			},
		},
	}
}

func (d *Driver) Open(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	rawURI := strings.TrimSpace(req.URI)
	if rawURI == "" {
		sc := req.Scheme
		if sc == "" {
			sc = "ipmi"
		}
		schema := d.Schema()
		rawURI = protocol.FormatURI(sc, req.Config, true, &schema)
	}
	cfg, err := ParseURI(rawURI)
	if err != nil {
		return nil, err
	}
	if req.Config != nil {
		if v := strings.TrimSpace(req.Config.String("user")); v != "" && cfg.Username == "" {
			cfg.Username = v
		}
		if v := req.Config.String("password"); v != "" && cfg.Password == "" {
			cfg.Password = v
		}
		if v := req.Config.Int("ipmi_port"); v > 0 && cfg.IPMIPort == DefaultIPMIPort {
			cfg.IPMIPort = v
		}
	}
	return NewSOLSession(ctx, req.SessionID, cfg.FormatURI(), cfg)
}
