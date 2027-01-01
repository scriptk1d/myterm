// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"testing"

	"myterm/pkg/vault"
)

func TestBuildHostConfigFromStoredEnforcesZeroTrustDefaults(t *testing.T) {
	cfg, norm, mutated := BuildHostConfigFromStored(vault.StoredMyDeskConfig{})
	if !mutated {
		t.Fatal("expected empty StoredMyDeskConfig to populate DeviceID and AccessPassword with mutated=true")
	}
	if NormalizeDeviceID(cfg.DeviceID) == "" || cfg.AccessPassword == "" {
		t.Fatalf("expected non-empty DeviceID and AccessPassword, got id=%q pw=%q", cfg.DeviceID, cfg.AccessPassword)
	}
	if cfg.AllowInput || cfg.AllowFiles || cfg.AllowShell || cfg.AllowViewOnlyDowngrade || cfg.AllowMultipleViewers {
		t.Fatalf("expected Zero-Trust false defaults for input/files/shell/downgrade/multi, got %+v", cfg)
	}
	if !cfg.RequireApproval {
		t.Fatal("expected RequireApproval=true by default")
	}
	if cfg.DisableUDP {
		t.Fatal("expected PreferUDPP2P=true (DisableUDP=false) by default")
	}
	if cfg.TargetFPS != 60 || cfg.QualityMode != "auto" || cfg.SourceDisplay != "screen:primary" {
		t.Fatalf("unexpected stream defaults: fps=%d qual=%s disp=%s", cfg.TargetFPS, cfg.QualityMode, cfg.SourceDisplay)
	}

	// Second call on normalized stored config must be idempotent (mutated=false).
	cfg2, _, mutated2 := BuildHostConfigFromStored(norm)
	if mutated2 {
		t.Fatal("expected second BuildHostConfigFromStored on normalized config to report mutated=false")
	}
	if cfg2.DeviceID != cfg.DeviceID || cfg2.AccessPassword != cfg.AccessPassword {
		t.Fatal("expected DeviceID and AccessPassword to remain stable")
	}

	// ActiveHostRelayID resolution must select matching RelayServer entry.
	norm.ActiveHostRelayID = "hk-1"
	norm.RelayServers = []vault.StoredMyDeskRelayServer{
		{ID: "sg-1", Name: "SG", Addr: "sg.example.com:21118", Token: "tok-sg"},
		{ID: "hk-1", Name: "HK", Addr: "hk.example.com:21118", Token: "tok-hk"},
	}
	cfg3, _, _ := BuildHostConfigFromStored(norm)
	if cfg3.RelayAddr != "hk.example.com:21118" || cfg3.RelayToken != "tok-hk" {
		t.Fatalf("expected ActiveHostRelayID to resolve hk-1, got addr=%q tok=%q", cfg3.RelayAddr, cfg3.RelayToken)
	}
}
