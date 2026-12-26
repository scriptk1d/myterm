// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file phase90_w3_route_ux_test.go
 * @brief Tests verifying scheme-independent tunnel preservation across protocol tabs,
 *        bookmark edit round-tripping, hidden duplicate schema keys, and 4-locale i18n parity.
 * @ingroup workbench
 */
package workbench

import (
	"strings"
	"testing"

	"myterm/pkg/protocol"
)

func TestUnifiedRoute_PreservedAcrossProtocolTabSwitches(t *testing.T) {
	app := NewAppState()
	d := app.DraftState
	if d == nil {
		t.Fatal("expected initialized DraftState")
	}

	// Simulate clicking "New Connection via Tunnel" for wgc-89994.
	d.SetWireGuardRoute("wgc-89994")

	schemes := []string{"ssh", "rdp", "mydesk", "vnc", "s3"}
	for _, sc := range schemes {
		d.SelectedScheme.Set(sc)
		got := d.BuildUnifiedProxyURL()
		if got != "wg://wgc-89994" {
			t.Fatalf("switching to scheme %q dropped WireGuard route: got %q", sc, got)
		}
		cfg := protocol.ConfigMap{"host": "10.66.66.4"}
		d.ApplyUnifiedRouteToConfig(sc, cfg, false)
		if cfg.String("proxy_url") != "wg://wgc-89994" {
			t.Fatalf("ApplyUnifiedRouteToConfig(%q) lost proxy_url: got %q", sc, cfg.String("proxy_url"))
		}
		uri := protocol.FormatURI(sc, cfg, false, nil)
		if !strings.Contains(uri, "proxy_url=wg%3A%2F%2Fwgc-89994") {
			t.Fatalf("formatted URI for %q missing encoded proxy_url: %s", sc, uri)
		}
	}
}

func TestUnifiedRoute_EditRoundTripAndMultiHop(t *testing.T) {
	reg := protocol.NewDefaultRegistry()
	d := NewConnDialogStateFor(reg)

	// 1. WireGuard single hop
	d.ParseRouteFromConfig(protocol.ConfigMap{
		"proxy_url": "wg://wgc-89994",
	})
	if d.RouteMode.Peek() != RouteModeWireGuard || d.RouteWGProfileID.Peek() != "wgc-89994" {
		t.Fatalf("wg round-trip failed: mode=%q id=%q", d.RouteMode.Peek(), d.RouteWGProfileID.Peek())
	}

	// 2. SOCKS5 with credentials
	d.ParseRouteFromConfig(protocol.ConfigMap{
		"proxy_url": "socks5://alice:s3cr3t@127.0.0.1:1080",
	})
	if d.RouteMode.Peek() != RouteModeProxy || d.RouteProxyProto.Peek() != "socks5" ||
		d.RouteProxyHost.Peek() != "127.0.0.1" || d.RouteProxyPort.Peek() != "1080" ||
		d.RouteProxyUser.Peek() != "alice" || d.RouteProxyPass.Peek() != "s3cr3t" {
		t.Fatalf("socks5 round-trip mismatch: mode=%q proto=%q host=%q port=%q user=%q",
			d.RouteMode.Peek(), d.RouteProxyProto.Peek(), d.RouteProxyHost.Peek(), d.RouteProxyPort.Peek(), d.RouteProxyUser.Peek())
	}
	if !d.RouteProxyAuthOpen.Peek() {
		t.Fatal("expected RouteProxyAuthOpen to auto-expand when proxy credentials are present")
	}

	// 3. Multi-hop wg:// -> ssh://
	d.ParseRouteFromConfig(protocol.ConfigMap{
		"proxy_url": "wg://office,ssh://root@10.66.66.2:22",
	})
	if d.RouteMode.Peek() != RouteModeWireGuard || !d.RouteSecondaryOpen.Peek() {
		t.Fatalf("multi-hop round-trip failed: mode=%q secOpen=%v", d.RouteMode.Peek(), d.RouteSecondaryOpen.Peek())
	}
	if rebuilt := d.BuildUnifiedProxyURL(); rebuilt != "wg://office,ssh://root@10.66.66.2:22" {
		t.Fatalf("rebuilt multi-hop proxy_url mismatch: got %q", rebuilt)
	}

	// 4. SSH jump_host fallback
	d.ParseRouteFromConfig(protocol.ConfigMap{
		"jump_host": "ops@bastion.corp:2222",
	})
	if d.RouteMode.Peek() != RouteModeSSHJump || d.RouteSSHJumpSpec.Peek() != "ops@bastion.corp:2222" {
		t.Fatalf("jump_host round-trip failed: mode=%q spec=%q", d.RouteMode.Peek(), d.RouteSSHJumpSpec.Peek())
	}

	// 5. Hidden raw schema keys
	for _, k := range []string{"proxy_url", "wol_mac", "wol_bcast", "port_knock"} {
		if !isHiddenRouteSchemaKey(k) {
			t.Fatalf("expected %q to be hidden from raw schema grid", k)
		}
	}
}

func TestRouteI18n_FourLocaleParity(t *testing.T) {
	keys := []string{
		"route.card_title", "route.mode_direct", "route.mode_wireguard",
		"route.mode_ssh_jump", "route.mode_chain", "route.mode_proxy",
		"route.wg_online", "route.wg_autostart", "route.wg_manage",
		"route.secondary_add", "route.adv_title", "route.summary_fmt",
	}
	locales := []string{"zh-CN", "zh-TW", "en", "ja"}
	for _, loc := range locales {
		cat := uiCatalogs[loc]
		for _, k := range keys {
			if strings.TrimSpace(cat[k]) == "" {
				t.Fatalf("missing i18n key %q for locale %q", k, loc)
			}
		}
	}
}
