// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package nettopo provides a decoupled Network Topology, GeoIP MMDB region
// badge, and TCP/TLS Endpoint Diagnostics Studio module for the composable
// workbench kernel. It mounts the production pkg/workbench proportional-zoom
// Host & Network Topology canvas (scaling node dimensions, typography, and
// GeoIP badges strictly 1:1 from 45% to 180% with zero overlap).
package nettopo

import (
	"time"

	"myterm/pkg/geoip"
	nt "myterm/pkg/nettopo"
	"myterm/pkg/wb"
	"myterm/pkg/workbench"
)

const ModuleID = "nettopo"

// Config controls startup behavior for the Network Topology module.
type Config struct {
	AutoOpenTab   bool
	UseSampleInit bool
	GeoIPDBPath   string
}

// Option customizes a Network Topology Module instance.
type Option func(*Config)

// WithAutoOpenTab mounts the Host & Network Topology tab automatically on startup.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

// WithSampleSnapshot boots directly with a rich multi-NIC/Gateway/Peer topology snapshot.
func WithSampleSnapshot(sample bool) Option {
	return func(c *Config) { c.UseSampleInit = sample }
}

// WithGeoIPPath overrides the on-disk Country.mmdb file location.
func WithGeoIPPath(dbPath string) Option {
	return func(c *Config) { c.GeoIPDBPath = dbPath }
}

// Module implements wb.Module for visual network topology and GeoIP inspection.
type Module struct {
	cfg Config
}

// New constructs a decoupled Network Topology & GeoIP Studio module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{cfg: cfg}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.EnableFeature(workbench.FeatNetTopo)

	if m.cfg.GeoIPDBPath != "" {
		dbPath := m.cfg.GeoIPDBPath
		k.RegisterPostInit(func(app *workbench.AppState) {
			if app.GeoIP != nil {
				app.GeoIP.Manager = geoip.NewManager(dbPath)
			}
		})
	}

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if kern.App == nil {
				return
			}
			if m.cfg.AutoOpenTab {
				kern.App.OpenRemoteHostTopology(nil)
			}
			if m.cfg.UseSampleInit {
				applySampleSnapshot(kern.App)
			}
		},
	})
	return nil
}

func applySampleSnapshot(app *workbench.AppState) {
	st := workbench.RemoteTopoState(app)
	st.AutoPoll.Set(false)
	st.Loading.Set(false)
	snap := buildSampleHostTopologySnapshot()
	st.Snapshot.Set(&snap)
	st.Revision.Update(func(v int) int { return v + 1 })
}

func buildSampleHostTopologySnapshot() nt.HostTopologySnapshot {
	return nt.HostTopologySnapshot{
		Hostname:    "edge-gateway-01",
		Username:    "ops",
		HostAddr:    "172.20.5.150",
		OSFamily:    "linux",
		CollectedAt: time.Now(),
		NICs: []nt.NICInfo{
			{
				Name:      "enp0s13f0u1",
				Type:      nt.NICTypeWAN,
				State:     "UP",
				IPv4s:     []string{"172.20.5.150/24"},
				RxBytes:   4281900,
				TxBytes:   1920400,
				RxRateBps: 4200,
				TxRateBps: 1850,
			},
			{
				Name:      "wg0",
				Type:      nt.NICTypeWireGuard,
				State:     "UP",
				IPv4s:     []string{"10.66.0.2/24"},
				RxBytes:   910200,
				TxBytes:   640100,
				RxRateBps: 1280,
				TxRateBps: 940,
			},
		},
		Routes: []nt.RouteEntry{
			{Dst: "default", Gateway: "172.20.0.1", Dev: "enp0s13f0u1"},
		},
		Connections: []nt.SocketConn{
			{Proto: "tcp", Direction: nt.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 51422, RemoteIP: "47.131.225.10", RemotePort: 443, State: "ESTAB", Process: "https-agent", PID: 4601, L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nt.HopKindGateway, GatewayIP: "172.20.0.1"},
			{Proto: "tcp", Direction: nt.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 51480, RemoteIP: "142.250.69.196", RemotePort: 443, State: "ESTAB", Process: "sync-worker", PID: 4602, L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nt.HopKindGateway, GatewayIP: "172.20.0.1"},
			{Proto: "tcp", Direction: nt.DirOutbound, LocalIP: "172.20.5.150", LocalPort: 51510, RemoteIP: "162.125.34.129", RemotePort: 443, State: "ESTAB", Process: "cloud-backup", PID: 4603, L7Proto: "HTTPS", OutNIC: "enp0s13f0u1", HopKind: nt.HopKindGateway, GatewayIP: "172.20.0.1"},
			{Proto: "udp", Direction: nt.DirOutbound, LocalIP: "10.66.0.2", LocalPort: 51820, RemoteIP: "198.51.100.42", RemotePort: 51820, State: "ESTAB", Process: "wg-mesh", PID: 1120, L7Proto: "WireGuard", OutNIC: "wg0", HopKind: nt.HopKindWGTunnel},
		},
	}
}
