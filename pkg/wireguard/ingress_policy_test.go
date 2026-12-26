// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file ingress_policy_test.go
 * @brief Unit and live 3-node userspace WireGuard mesh tests for 4-mode IngressMode hot-switching,
 *        built-in service port isolation, and custom L4 port/target remapping without OS TUN.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseIngressRules_AllFormsAndValidation(t *testing.T) {
	rules, err := ParseIngressRules("22, 3389/tcp; 53/udp\n8080->3000, 3306->192.168.1.50:3306, 5353/udp->10.0.0.2:53")
	if err != nil {
		t.Fatalf("ParseIngressRules failed: %v", err)
	}
	if len(rules) != 6 {
		t.Fatalf("expected 6 parsed rules, got %d: %+v", len(rules), rules)
	}
	if rules[0].ListenPort != 22 || rules[0].TargetPort != 22 || rules[0].Proto != "both" {
		t.Fatalf("rule[0] mismatch: %+v", rules[0])
	}
	if rules[1].ListenPort != 3389 || rules[1].Proto != "tcp" {
		t.Fatalf("rule[1] mismatch: %+v", rules[1])
	}
	if rules[3].ListenPort != 8080 || rules[3].TargetPort != 3000 || rules[3].TargetHost != "" {
		t.Fatalf("rule[3] local port remap mismatch: %+v", rules[3])
	}
	if rules[4].ListenPort != 3306 || rules[4].TargetHost != "192.168.1.50" || rules[4].TargetPort != 3306 {
		t.Fatalf("rule[4] LAN host:port remap mismatch: %+v", rules[4])
	}

	for _, bad := range []string{"0", "70000", "22/icmp", "8080->", "8080->badhost", "80->169.254.169.254:80", "80->0.0.0.0:80"} {
		if _, err := ParseIngressRules(bad); err == nil {
			t.Fatalf("expected ParseIngressRules(%q) to fail", bad)
		}
	}
}

func startTaggedLocalTCPServer(t *testing.T, banner string) (int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte(banner))
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
}

func dialBannerOverTunnel(tun *ClientTunnel, addr string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := tun.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	b, err := io.ReadAll(c)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func TestUserspaceIngressPolicies_LiveHotSwitchIsolationAndPortRemap(t *testing.T) {
	mydeskPort, stopMyDesk := startTaggedLocalTCPServer(t, "MYDESK-BUILTIN-OK")
	defer stopMyDesk()
	redisPort, stopRedis := startTaggedLocalTCPServer(t, "REDIS-PRIVATE-LOOPBACK")
	defer stopRedis()
	webBackendPort, stopWeb := startTaggedLocalTCPServer(t, "REMAPPED-WEB-3000-OK")
	defer stopWeb()

	RegisterBuiltinService("test-mydesk", "MyDesk", "both", mydeskPort)
	defer UnregisterBuiltinService("test-mydesk")

	srvCfg := DefaultServerConfig()
	srvCfg.ListenIP = "127.0.0.1"
	srvCfg.ListenPort = 0
	srvCfg.SubnetCIDR = "10.66.88.1/24"
	tA, _ := NewTenantConfig(srvCfg, "node-a", false)
	srvCfg.Tenants = append(srvCfg.Tenants, tA)
	tB, _ := NewTenantConfig(srvCfg, "node-b", false)
	srvCfg.Tenants = append(srvCfg.Tenants, tB)

	srv := NewServer(srvCfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Stop()
	srvCfg.Endpoint = fmt.Sprintf("127.0.0.1:%d", srv.ActualPort())

	confA, _ := ParseClientConf(RenderTenantClientConf(srvCfg, tA))
	confA.ID = "node-a"
	confB, _ := ParseClientConf(RenderTenantClientConf(srvCfg, tB))
	confB.ID = "node-b"
	// Start node-b in hardened Built-in Services Only mode!
	confB.IngressMode = IngressModeBuiltin

	tunA := NewClientTunnel(confA)
	tunB := NewClientTunnel(confB)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := tunA.Start(ctx); err != nil {
		t.Fatalf("tunA.Start: %v", err)
	}
	defer tunA.Stop()
	if err := tunB.Start(ctx); err != nil {
		t.Fatalf("tunB.Start: %v", err)
	}
	defer tunB.Stop()

	if _, err := tunA.Ping(ctx, "10.66.88.1"); err != nil {
		t.Fatalf("tunA.Ping(gateway): %v", err)
	}
	if _, err := tunB.Ping(ctx, "10.66.88.1"); err != nil {
		t.Fatalf("tunB.Ping(gateway): %v", err)
	}
	nodeBIP := "10.66.88.3"
	if _, err := tunA.Ping(ctx, nodeBIP); err != nil {
		t.Fatalf("tunA.Ping(node-b): %v", err)
	}

	// 1. Mode = builtin: registered MyDesk port succeeds with 0 manual port config, while private Redis port is isolated!
	got, err := dialBannerOverTunnel(tunA, fmt.Sprintf("%s:%d", nodeBIP, mydeskPort), 3*time.Second)
	if err != nil || got != "MYDESK-BUILTIN-OK" {
		t.Fatalf("expected built-in MyDesk port %d to be reachable in builtin mode, got %q err=%v", mydeskPort, got, err)
	}
	if _, err := dialBannerOverTunnel(tunA, fmt.Sprintf("%s:%d", nodeBIP, redisPort), 500*time.Millisecond); err == nil {
		t.Fatalf("expected unexposed localhost Redis port %d to be blocked in builtin mode!", redisPort)
	}

	// 2. Hot-switch node-b to Custom mode: allow virtual port 18080 -> 127.0.0.1:<webBackendPort> (0 tunnel restart!).
	ruleSpec := fmt.Sprintf("18080->127.0.0.1:%d", webBackendPort)
	if err := tunB.UpdateIngressPolicy(IngressModeCustom, ruleSpec); err != nil {
		t.Fatalf("UpdateIngressPolicy(custom): %v", err)
	}
	gotRemap, err := dialBannerOverTunnel(tunA, fmt.Sprintf("%s:18080", nodeBIP), 3*time.Second)
	if err != nil || gotRemap != "REMAPPED-WEB-3000-OK" {
		t.Fatalf("expected custom L4 remap 18080->%d to succeed, got %q err=%v", webBackendPort, gotRemap, err)
	}
	// Strict Custom mode isolates unlisted built-in ports unless "+builtin" / "builtin" is included in rules.
	if _, err := dialBannerOverTunnel(tunA, fmt.Sprintf("%s:%d", nodeBIP, mydeskPort), 500*time.Millisecond); err == nil {
		t.Fatalf("expected unlisted built-in port %d to be isolated in strict custom mode", mydeskPort)
	}
	if err := tunB.UpdateIngressPolicy(IngressModeCustom, "builtin, "+ruleSpec); err != nil {
		t.Fatalf("UpdateIngressPolicy(custom+builtin): %v", err)
	}
	if gotMD, err := dialBannerOverTunnel(tunA, fmt.Sprintf("%s:%d", nodeBIP, mydeskPort), 3*time.Second); err != nil || gotMD != "MYDESK-BUILTIN-OK" {
		t.Fatalf("expected built-in MyDesk port to be reachable when 'builtin' token is included, got %q err=%v", gotMD, err)
	}

	// 3. Hot-switch node-b to Off (Outbound Bastion Only): inbound TCP is blocked, ICMP Ping & outbound still work!
	if err := tunB.UpdateIngressPolicy(IngressModeOff, ""); err != nil {
		t.Fatalf("UpdateIngressPolicy(off): %v", err)
	}
	if _, err := dialBannerOverTunnel(tunA, fmt.Sprintf("%s:%d", nodeBIP, mydeskPort), 500*time.Millisecond); err == nil {
		t.Fatal("expected inbound MyDesk port to be rejected in IngressModeOff")
	}
	if _, err := tunA.Ping(ctx, nodeBIP); err != nil {
		t.Fatalf("expected ICMP Ping to remain reachable in IngressModeOff: %v", err)
	}

	// 4. Hot-switch node-b to AllLocal: Redis port becomes reachable with 0 manual port list.
	if err := tunB.UpdateIngressPolicy(IngressModeAllLocal, ""); err != nil {
		t.Fatalf("UpdateIngressPolicy(all_local): %v", err)
	}
	gotRedis, err := dialBannerOverTunnel(tunA, fmt.Sprintf("%s:%d", nodeBIP, redisPort), 3*time.Second)
	if err != nil || gotRedis != "REDIS-PRIVATE-LOOPBACK" {
		t.Fatalf("expected AllLocal mode to bridge port %d, got %q err=%v", redisPort, gotRedis, err)
	}
}
