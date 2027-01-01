// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package ipmi

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func TestIPMIAndRedfishURIRoundTrip(t *testing.T) {
	cases := []struct {
		raw        string
		wantScheme string
		wantHost   string
		wantSOL    bool
	}{
		{"redfish://ADMIN:sec@10.0.100.50:443", "redfish", "10.0.100.50", false},
		{"ipmi://ADMIN:sec@10.0.100.50:623?sol=1", "ipmi", "10.0.100.50", true},
		{"redfish+ssh://ops@10.0.0.1:22?bmc=10.0.100.50:443&user=ADMIN", "redfish+ssh", "10.0.100.50", false},
	}
	for _, tc := range cases {
		cfg, err := ParseURI(tc.raw)
		if err != nil {
			t.Fatalf("ParseURI(%q): %v", tc.raw, err)
		}
		if cfg.Scheme != tc.wantScheme || cfg.Host != tc.wantHost || cfg.OpenSOL != tc.wantSOL {
			t.Fatalf("ParseURI(%q) mismatch: %+v", tc.raw, cfg)
		}
		u2 := cfg.FormatURI()
		cfg2, err := ParseURI(u2)
		if err != nil {
			t.Fatalf("re-parse %q: %v", u2, err)
		}
		if cfg2.Scheme != cfg.Scheme || cfg2.Host != cfg.Host || cfg2.OpenSOL != cfg.OpenSOL {
			t.Fatalf("round-trip mismatch: %+v vs %+v", cfg, cfg2)
		}
	}
}

func TestPureGoIPMIRMCPPlusSOLAndRedfishDualStack(t *testing.T) {
	bmc, err := NewMockBMCServer()
	if err != nil {
		t.Fatalf("NewMockBMCServer: %v", err)
	}
	defer bmc.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Verify wrong password rejected in IPMI v2.0 RAKP Message 2 HMAC-SHA1 verification!
	if _, badErr := DialRMCPPlus(ctx, bmc.Host(), bmc.IPMIPort(), bmc.ValidUser, "wrong-pass"); badErr == nil {
		t.Fatal("expected RAKP-HMAC-SHA1 handshake to reject wrong BMC password")
	}

	// 2. Authenticate IPMI v2.0 RMCP+ Cipher Suite 3, check Chassis Status, open SOL StreamSession & assert Serial Break!
	drv := NewDriver()
	solURI := fmt.Sprintf("ipmi://%s:%s@%s:%d?sol=1", bmc.ValidUser, bmc.ValidPass, bmc.Host(), bmc.IPMIPort())
	rawSess, err := drv.Open(ctx, protocol.OpenRequest{URI: solURI})
	if err != nil {
		t.Fatalf("Driver.Open(%q): %v", solURI, err)
	}
	solSess := rawSess.(*Session)
	defer solSess.Close()

	st, err := solSess.RMCP().GetChassisStatus(ctx)
	if err != nil || !st.PowerOn {
		t.Fatalf("GetChassisStatus mismatch: %+v err=%v", st, err)
	}

	_, _ = solSess.Write([]byte("uname -a\r"))
	var solAcc strings.Builder
	buf := make([]byte, 512)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !strings.Contains(solAcc.String(), "6.12.6-amd64") {
		n, rErr := solSess.Read(buf)
		if n > 0 {
			solAcc.Write(buf[:n])
		}
		if rErr != nil {
			break
		}
	}
	if !strings.Contains(solAcc.String(), "6.12.6-amd64") {
		t.Fatalf("expected SOL console output '6.12.6-amd64', got %q", solAcc.String())
	}

	if err := solSess.SendBreak(250 * time.Millisecond); err != nil {
		t.Fatalf("SendBreak: %v", err)
	}
	brkDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(brkDeadline) && bmc.BreakCount() == 0 {
		time.Sleep(25 * time.Millisecond)
	}
	if bmc.BreakCount() == 0 {
		t.Fatal("expected SOL hardware Break (SysRq) to be recorded on MockBMCServer")
	}

	// 3. Verify Redfish v1 Session Auth, Summary, Power Reset, Boot Override, VirtualMedia ISO, and SEL!
	badRF, _ := NewRedfishClient(EndpointConfig{
		Host:        bmc.Host(),
		RedfishPort: bmc.RedfishPort(),
		Username:    bmc.ValidUser,
		Password:    "wrong",
		InsecureTLS: true,
	}, nil)
	if bErr := badRF.Login(ctx); bErr == nil {
		t.Fatal("expected Redfish Login with wrong password to fail with 401")
	}

	rf, err := NewRedfishClient(EndpointConfig{
		Host:        bmc.Host(),
		RedfishPort: bmc.RedfishPort(),
		Username:    bmc.ValidUser,
		Password:    bmc.ValidPass,
		InsecureTLS: true,
	}, nil)
	if err != nil {
		t.Fatalf("NewRedfishClient: %v", err)
	}
	defer func() { _ = rf.Close(ctx) }()

	if err := rf.Login(ctx); err != nil {
		t.Fatalf("Redfish Login: %v", err)
	}
	sum, err := rf.FetchSummary(ctx)
	if err != nil || sum.PowerState != "On" || len(sum.Temperatures) != 4 || len(sum.Fans) != 4 {
		t.Fatalf("FetchSummary mismatch: %+v err=%v", sum, err)
	}
	if err := rf.SetBootOverride(ctx, "Pxe", "Once"); err != nil {
		t.Fatalf("SetBootOverride: %v", err)
	}
	if err := rf.InsertVirtualMedia(ctx, "https://images.internal/debian-12-netinst.iso"); err != nil {
		t.Fatalf("InsertVirtualMedia: %v", err)
	}
	if err := rf.ResetSystem(ctx, "ForceOff"); err != nil {
		t.Fatalf("ResetSystem ForceOff: %v", err)
	}
	sum2, err := rf.FetchSummary(ctx)
	if err != nil || sum2.PowerState != "Off" || sum2.BootTarget != "Pxe" || !sum2.VirtualMedia.Inserted {
		t.Fatalf("post-mutation summary mismatch: %+v err=%v", sum2, err)
	}
	if err := rf.EjectVirtualMedia(ctx); err != nil {
		t.Fatalf("EjectVirtualMedia: %v", err)
	}
	if err := rf.ClearSEL(ctx); err != nil {
		t.Fatalf("ClearSEL: %v", err)
	}
}
