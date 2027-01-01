// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file conn_route_state.go
 * @brief Scheme-independent Network Route & Tunnel state, 1-click deselection/clear UX, URI round-tripping,
 *        custom proxy middleware hooks (ssh-bm://, chain://), and single-card progressive disclosure UI
 *        shared across both New Multi-Protocol Connection and Edit Multi-Protocol Connection dialogs.
 * @ingroup workbench
 */
package workbench

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/wireguard"
)

const (
	RouteModeDirect    = "direct"
	RouteModeWireGuard = "wireguard"
	RouteModeSSHJump   = "ssh_jump"
	RouteModeChain     = "chain"
	RouteModeProxy     = "proxy"
	RouteModeSSHTab    = "ssh_tab"
)

// hiddenSchemaKeys lists per-protocol schema fields replaced by the unified route and advanced section.
var hiddenSchemaKeys = map[string]bool{
	"proxy_url":  true,
	"jump_host":  true,
	"wol_mac":    true,
	"wol_bcast":  true,
	"port_knock": true,
}

func isHiddenRouteSchemaKey(key string) bool {
	return hiddenSchemaKeys[strings.ToLower(strings.TrimSpace(key))]
}

func schemeSupportsNetworkRoute(scheme string) bool {
	sc := strings.ToLower(strings.TrimSpace(scheme))
	switch sc {
	case "serial", "serial-ssh", "shell", "unix", "unix-listen":
		return false
	default:
		return true
	}
}

func (d *NewConnDialogState) initRouteSignals() {
	d.RouteMode = ui.NewSignal(RouteModeDirect)
	d.RouteWGProfileID = ui.NewSignal("")
	d.RouteSSHBookmarkID = ui.NewSignal("")
	d.RouteSSHJumpSpec = ui.NewSignal("")
	d.RouteChainID = ui.NewSignal("")
	d.RouteProxyProto = ui.NewSignal("socks5")
	d.RouteProxyHost = ui.NewSignal("127.0.0.1")
	d.RouteProxyPort = ui.NewSignal("1080")
	d.RouteProxyUser = ui.NewSignal("")
	d.RouteProxyPass = ui.NewSignal("")
	d.RouteProxyAuthOpen = ui.NewSignal(false)
	d.RouteSecondaryOpen = ui.NewSignal(false)
	d.RouteSecondaryMode = ui.NewSignal("ssh_jump")
	d.RouteSecondarySpec = ui.NewSignal("")
	d.AdvancedOpen = ui.NewSignal(false)
	d.PreConnectWOLMAC = ui.NewSignal("")
	d.PreConnectWOLBcast = ui.NewSignal("")
	d.PreConnectPortKnock = ui.NewSignal("")
}

// ClearNetworkRoute immediately clears any selected WireGuard tunnel, SSH jump host, forwarding chain,
// SOCKS5/HTTP proxy, and secondary hop, restoring pure Direct mode without touching pre-connect/TLS fields.
func (d *NewConnDialogState) ClearNetworkRoute() {
	if d == nil || d.RouteMode == nil {
		return
	}
	d.RouteMode.Set(RouteModeDirect)
	d.RouteWGProfileID.Set("")
	d.RouteSSHBookmarkID.Set("")
	d.RouteSSHJumpSpec.Set("")
	d.RouteChainID.Set("")
	d.RouteProxyProto.Set("socks5")
	d.RouteProxyHost.Set("127.0.0.1")
	d.RouteProxyPort.Set("1080")
	d.RouteProxyUser.Set("")
	d.RouteProxyPass.Set("")
	d.RouteProxyAuthOpen.Set(false)
	d.RouteSecondaryOpen.Set(false)
	d.RouteSecondaryMode.Set("ssh_jump")
	d.RouteSecondarySpec.Set("")
	d.ProxyMode.Set("direct")
	for k, sig := range d.strSignals {
		if strings.HasSuffix(k, ".proxy_url") || strings.HasSuffix(k, ".jump_host") {
			sig.Set("")
		}
	}
}

// ResetRouteState restores all scheme-independent route and pre-connect signals to clean Direct defaults.
func (d *NewConnDialogState) ResetRouteState() {
	if d == nil || d.RouteMode == nil {
		return
	}
	d.ClearNetworkRoute()
	d.AdvancedOpen.Set(false)
	d.PreConnectWOLMAC.Set("")
	d.PreConnectWOLBcast.Set("")
	d.PreConnectPortKnock.Set("")
}

// SetWireGuardRoute binds a WireGuard tunnel profile across ALL protocol tabs until explicitly cleared.
// Passing an empty idOrName clears the tunnel and restores Direct mode.
func (d *NewConnDialogState) SetWireGuardRoute(idOrName string) {
	if d == nil || d.RouteMode == nil {
		return
	}
	clean := strings.TrimSpace(idOrName)
	if clean == "" {
		d.ClearNetworkRoute()
		return
	}
	d.RouteMode.Set(RouteModeWireGuard)
	d.RouteWGProfileID.Set(clean)
	d.ProxyMode.Set("direct")
}

// ToggleWireGuardRoute unselects idOrName back to Direct mode if it is already active,
// or selects it as the active WireGuard tunnel otherwise.
func (d *NewConnDialogState) ToggleWireGuardRoute(idOrName string) {
	if d == nil || d.RouteMode == nil {
		return
	}
	clean := strings.TrimSpace(idOrName)
	if clean == "" {
		d.ClearNetworkRoute()
		return
	}
	curMode := strings.TrimSpace(d.RouteMode.Peek())
	curWG := strings.TrimSpace(d.RouteWGProfileID.Peek())
	if curMode == RouteModeWireGuard && strings.EqualFold(curWG, clean) {
		d.ClearNetworkRoute()
		return
	}
	// Also check if curWG was stored by Name while clean is ID (or vice versa).
	if curMode == RouteModeWireGuard && curWG != "" {
		for _, p := range wireguard.DefaultManager.Profiles() {
			if (strings.EqualFold(p.ID, clean) || strings.EqualFold(p.Name, clean)) &&
				(strings.EqualFold(p.ID, curWG) || strings.EqualFold(p.Name, curWG)) {
				d.ClearNetworkRoute()
				return
			}
		}
	}
	d.SetWireGuardRoute(clean)
}

// HumanRouteSummary formats a credential-redacted friendly label for the active route (e.g. "peer-2 (wg://wgc-477303)").
func (d *NewConnDialogState) HumanRouteSummary() string {
	if d != nil && d.App != nil {
		_ = WireGuardState(d.App).Revision.Get()
	}
	raw := d.BuildUnifiedProxyURL()
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(raw), "wg://") && !strings.ContainsAny(raw, ",|") {
		wgID := strings.TrimSpace(raw[len("wg://"):])
		for _, p := range wireguard.DefaultManager.Profiles() {
			if strings.EqualFold(p.ID, wgID) || strings.EqualFold(p.Name, wgID) {
				if p.Name != "" && !strings.EqualFold(p.Name, wgID) {
					return fmt.Sprintf("%s (%s)", p.Name, raw)
				}
				break
			}
		}
	}
	return protocol.RedactProxyChainSecrets(raw)
}

// BuildUnifiedProxyURL synthesizes the canonical proxy_url string (including optional secondary hop)
// from the scheme-independent route signals. Returns "" when Direct mode is selected.
func (d *NewConnDialogState) BuildUnifiedProxyURL() string {
	if d == nil || d.RouteMode == nil {
		return ""
	}
	primary := d.buildPrimaryProxyURL(false)
	secondary := d.buildSecondaryProxyURL(false)
	if primary != "" && secondary != "" {
		return primary + "," + secondary
	}
	if primary != "" {
		return primary
	}
	return secondary
}

func (d *NewConnDialogState) buildPrimaryProxyURL(peek bool) string {
	getStr := func(sig *ui.Signal[string]) string {
		if sig == nil {
			return ""
		}
		if peek {
			return strings.TrimSpace(sig.Peek())
		}
		return strings.TrimSpace(sig.Get())
	}
	mode := getStr(d.RouteMode)
	switch mode {
	case RouteModeWireGuard:
		if id := getStr(d.RouteWGProfileID); id != "" {
			return "wg://" + id
		}
	case RouteModeSSHJump:
		if bmID := getStr(d.RouteSSHBookmarkID); bmID != "" {
			return "ssh-bm://" + bmID
		}
		if spec := getStr(d.RouteSSHJumpSpec); spec != "" {
			if strings.Contains(spec, "://") {
				return spec
			}
			return "ssh://" + spec
		}
	case RouteModeChain:
		if cid := getStr(d.RouteChainID); cid != "" {
			return "chain://" + cid
		}
	case RouteModeProxy:
		proto := strings.ToLower(getStr(d.RouteProxyProto))
		if proto != "http" {
			proto = "socks5"
		}
		host := getStr(d.RouteProxyHost)
		if host == "" {
			return ""
		}
		port := getStr(d.RouteProxyPort)
		if port == "" {
			if proto == "http" {
				port = "8080"
			} else {
				port = "1080"
			}
		}
		u := &url.URL{
			Scheme: proto,
			Host:   net.JoinHostPort(host, port),
		}
		user := getStr(d.RouteProxyUser)
		pass := getStr(d.RouteProxyPass)
		if user != "" || pass != "" {
			u.User = url.UserPassword(user, pass)
		}
		return u.String()
	}
	return ""
}

func (d *NewConnDialogState) buildSecondaryProxyURL(peek bool) string {
	if d.RouteSecondaryOpen == nil {
		return ""
	}
	open := false
	if peek {
		open = d.RouteSecondaryOpen.Peek()
	} else {
		open = d.RouteSecondaryOpen.Get()
	}
	if !open {
		return ""
	}
	getStr := func(sig *ui.Signal[string]) string {
		if sig == nil {
			return ""
		}
		if peek {
			return strings.TrimSpace(sig.Peek())
		}
		return strings.TrimSpace(sig.Get())
	}
	spec := getStr(d.RouteSecondarySpec)
	if spec == "" {
		return ""
	}
	if strings.Contains(spec, "://") {
		return spec
	}
	secMode := getStr(d.RouteSecondaryMode)
	switch secMode {
	case "proxy":
		return "socks5://" + spec
	case "ssh_bm":
		return "ssh-bm://" + spec
	default:
		return "ssh://" + spec
	}
}

// ApplyUnifiedRouteToConfig writes the scheme-independent route and pre-connect fields into cfg.
func (d *NewConnDialogState) ApplyUnifiedRouteToConfig(scheme string, cfg protocol.ConfigMap, peek bool) {
	if d == nil || cfg == nil || d.RouteMode == nil {
		return
	}
	if !schemeSupportsNetworkRoute(scheme) {
		return
	}
	getStr := func(sig *ui.Signal[string]) string {
		if sig == nil {
			return ""
		}
		if peek {
			return strings.TrimSpace(sig.Peek())
		}
		return strings.TrimSpace(sig.Get())
	}

	var proxyURL string
	if peek {
		primary := d.buildPrimaryProxyURL(true)
		secondary := d.buildSecondaryProxyURL(true)
		if primary != "" && secondary != "" {
			proxyURL = primary + "," + secondary
		} else if primary != "" {
			proxyURL = primary
		} else {
			proxyURL = secondary
		}
	} else {
		proxyURL = d.BuildUnifiedProxyURL()
	}
	if proxyURL != "" {
		cfg["proxy_url"] = proxyURL
	} else {
		delete(cfg, "proxy_url")
	}
	delete(cfg, "jump_host")

	if mac := getStr(d.PreConnectWOLMAC); mac != "" {
		cfg["wol_mac"] = mac
	} else {
		delete(cfg, "wol_mac")
	}
	if bcast := getStr(d.PreConnectWOLBcast); bcast != "" {
		cfg["wol_bcast"] = bcast
	} else {
		delete(cfg, "wol_bcast")
	}
	if knock := getStr(d.PreConnectPortKnock); knock != "" {
		cfg["port_knock"] = knock
	} else {
		delete(cfg, "port_knock")
	}
}

// ParseRouteFromConfig populates the scheme-independent route and pre-connect signals from a parsed URI ConfigMap.
func (d *NewConnDialogState) ParseRouteFromConfig(cfg protocol.ConfigMap) {
	if d == nil || d.RouteMode == nil {
		return
	}
	d.ResetRouteState()
	if cfg == nil {
		return
	}

	wolMAC := strings.TrimSpace(cfg.String("wol_mac"))
	wolBcast := strings.TrimSpace(cfg.String("wol_bcast"))
	knock := strings.TrimSpace(cfg.String("port_knock"))
	d.PreConnectWOLMAC.Set(wolMAC)
	d.PreConnectWOLBcast.Set(wolBcast)
	d.PreConnectPortKnock.Set(knock)
	if wolMAC != "" || wolBcast != "" || knock != "" {
		d.AdvancedOpen.Set(true)
	}

	rawProxy := strings.TrimSpace(cfg.String("proxy_url"))
	if rawProxy != "" {
		parts := splitUnifiedRouteChain(rawProxy)
		if len(parts) == 0 {
			return
		}
		d.parseSinglePrimaryRoute(parts[0])
		if len(parts) == 2 {
			second := parts[1]
			d.RouteSecondaryOpen.Set(true)
			low := strings.ToLower(second)
			if strings.HasPrefix(low, "ssh-bm://") {
				d.RouteSecondaryMode.Set("ssh_bm")
				d.RouteSecondarySpec.Set(strings.TrimPrefix(second, "ssh-bm://"))
			} else if strings.HasPrefix(low, "socks5://") || strings.HasPrefix(low, "http://") {
				d.RouteSecondaryMode.Set("proxy")
				d.RouteSecondarySpec.Set(second)
			} else {
				d.RouteSecondaryMode.Set("ssh_jump")
				d.RouteSecondarySpec.Set(second)
			}
		} else if len(parts) > 2 {
			// Preserve all downstream hops 2..N verbatim without truncation (#29.16).
			normalizedTail := make([]string, 0, len(parts)-1)
			for _, p := range parts[1:] {
				if strings.Contains(p, "://") {
					normalizedTail = append(normalizedTail, p)
				} else {
					normalizedTail = append(normalizedTail, "ssh://"+p)
				}
			}
			d.RouteSecondaryOpen.Set(true)
			d.RouteSecondaryMode.Set("ssh_jump")
			d.RouteSecondarySpec.Set(strings.Join(normalizedTail, ","))
		}
		return
	}

	if jh := strings.TrimSpace(cfg.String("jump_host")); jh != "" {
		d.RouteMode.Set(RouteModeSSHJump)
		d.RouteSSHJumpSpec.Set(jh)
	}
}

func (d *NewConnDialogState) parseSinglePrimaryRoute(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "direct") || strings.EqualFold(trimmed, "none") {
		d.RouteMode.Set(RouteModeDirect)
		return
	}
	low := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(low, "wg://"):
		d.RouteMode.Set(RouteModeWireGuard)
		d.RouteWGProfileID.Set(strings.TrimSpace(trimmed[len("wg://"):]))
		return
	case strings.HasPrefix(low, "wireguard://"):
		d.RouteMode.Set(RouteModeWireGuard)
		d.RouteWGProfileID.Set(strings.TrimSpace(trimmed[len("wireguard://"):]))
		return
	case strings.HasPrefix(low, "ssh-bm://"):
		d.RouteMode.Set(RouteModeSSHJump)
		d.RouteSSHBookmarkID.Set(strings.TrimSpace(trimmed[len("ssh-bm://"):]))
		return
	case strings.HasPrefix(low, "chain://"):
		d.RouteMode.Set(RouteModeChain)
		d.RouteChainID.Set(strings.TrimSpace(trimmed[len("chain://"):]))
		return
	case strings.HasPrefix(low, "ssh://"):
		d.RouteMode.Set(RouteModeSSHJump)
		d.RouteSSHJumpSpec.Set(trimmed)
		return
	}

	if !strings.Contains(trimmed, "://") {
		trimmed = "socks5://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return
	}
	sc := strings.ToLower(u.Scheme)
	if sc == "http" || sc == "http-connect" {
		d.RouteProxyProto.Set("http")
	} else {
		d.RouteProxyProto.Set("socks5")
	}
	d.RouteMode.Set(RouteModeProxy)
	d.RouteProxyHost.Set(u.Hostname())
	port := u.Port()
	if port == "" {
		if sc == "http" || sc == "http-connect" {
			port = "8080"
		} else {
			port = "1080"
		}
	}
	d.RouteProxyPort.Set(port)
	if u.User != nil {
		d.RouteProxyUser.Set(u.User.Username())
		if pw, ok := u.User.Password(); ok {
			d.RouteProxyPass.Set(pw)
		}
		if u.User.Username() != "" {
			d.RouteProxyAuthOpen.Set(true)
		}
	}
}

// RegisterWorkbenchProxyMiddlewares wires ssh-bm:// and chain:// custom proxy middleware resolvers
// against live AppState bookmarks and saved forwarding chains.
func RegisterWorkbenchProxyMiddlewares(app *AppState) {
	if app == nil {
		return
	}
	var resolveSSHBM func(bmID string, depth int, visiting map[string]bool) (protocol.TransportMiddleware, error)
	resolveSSHBM = func(bmID string, depth int, visiting map[string]bool) (protocol.TransportMiddleware, error) {
		if depth > 8 {
			return nil, fmt.Errorf("ssh-bm cyclic bookmark jump chain detected at %q", bmID)
		}
		bms := app.Bookmarks.Peek()
		hasBookmark := func(idOrName string) bool {
			for _, candidate := range bms {
				if candidate.ID == idOrName || strings.EqualFold(candidate.Name, idOrName) {
					return true
				}
			}
			return false
		}
		for _, bm := range bms {
			if bm.ID == bmID || strings.EqualFold(bm.Name, bmID) {
				vKey := strings.ToLower(strings.TrimSpace(bm.ID))
				if vKey == "" {
					vKey = strings.ToLower(strings.TrimSpace(bm.Name))
				}
				if visiting[vKey] {
					return nil, fmt.Errorf("ssh-bm cyclic bookmark jump chain detected at %q", bmID)
				}
				visiting[vKey] = true
				defer delete(visiting, vKey)

				var upstreamMws []protocol.TransportMiddleware
				hopURI := bm.URI
				if sc, bmCfg, pErr := protocol.ParseURI(bm.URI); pErr == nil && strings.EqualFold(sc, "ssh") {
					upstreamSpec := strings.TrimSpace(bmCfg.String("proxy_url"))
					if upstreamSpec == "" {
						upstreamSpec = strings.TrimSpace(bmCfg.String("jump_host"))
						if upstreamSpec != "" && !strings.Contains(upstreamSpec, "://") {
							upstreamSpec = "ssh://" + upstreamSpec
						}
					}
					if upstreamSpec != "" && !strings.EqualFold(upstreamSpec, "direct") && !strings.EqualFold(upstreamSpec, "none") {
						for _, upHop := range splitUnifiedRouteChain(upstreamSpec) {
							lowHop := strings.ToLower(upHop)
							if strings.HasPrefix(lowHop, "ssh-bm://") {
								subID := strings.TrimSpace(upHop[len("ssh-bm://"):])
								subMW, subErr := resolveSSHBM(subID, depth+1, visiting)
								if subErr != nil {
									return nil, subErr
								}
								if subMW != nil {
									upstreamMws = append(upstreamMws, subMW)
								}
							} else if strings.HasPrefix(lowHop, "ssh://") {
								if uUp, uErr := url.Parse(upHop); uErr == nil && uUp.Hostname() != "" && net.ParseIP(uUp.Hostname()) == nil && hasBookmark(uUp.Hostname()) {
									subMW, subErr := resolveSSHBM(uUp.Hostname(), depth+1, visiting)
									if subErr != nil {
										return nil, subErr
									}
									if subMW != nil {
										upstreamMws = append(upstreamMws, subMW)
									}
									continue
								}
								subMW, subErr := protocol.ProxyURIMiddlewareDirect(upHop)
								if subErr != nil {
									return nil, subErr
								}
								if subMW != nil {
									upstreamMws = append(upstreamMws, subMW)
								}
							} else {
								subMW, subErr := protocol.ProxyURIMiddleware(upHop)
								if subErr != nil {
									return nil, subErr
								}
								if subMW != nil {
									upstreamMws = append(upstreamMws, subMW)
								}
							}
						}
					}
					// Strip proxy_url/jump_host from the hop URI itself so sshProxyTransport only receives clean SSH hop config.
					if uHop, uErr := url.Parse(hopURI); uErr == nil {
						q := uHop.Query()
						q.Del("proxy_url")
						q.Del("jump_host")
						uHop.RawQuery = q.Encode()
						hopURI = uHop.String()
					}
				}
				selfMW, sErr := protocol.ProxyURIMiddlewareDirect(hopURI)
				if sErr != nil {
					return nil, sErr
				}
				if len(upstreamMws) == 0 {
					return selfMW, nil
				}
				return func(base protocol.TransportDialer) protocol.TransportDialer {
					cur := base
					for _, mw := range upstreamMws {
						cur = mw(cur)
					}
					if selfMW != nil {
						cur = selfMW(cur)
					}
					return cur
				}, nil
			}
		}
		return nil, fmt.Errorf("ssh-bm bookmark %q not found", bmID)
	}

	protocol.RegisterCustomProxyMiddleware("ssh-bm", func(rawURI string) (protocol.TransportMiddleware, error) {
		bmID := strings.TrimSpace(strings.TrimPrefix(rawURI, "ssh-bm://"))
		if bmID == "" {
			return nil, fmt.Errorf("ssh-bm proxy URI missing bookmark id")
		}
		return resolveSSHBM(bmID, 0, make(map[string]bool))
	})
	protocol.RegisterCustomProxyMiddleware("chain", func(rawURI string) (protocol.TransportMiddleware, error) {
		chainID := strings.TrimSpace(strings.TrimPrefix(rawURI, "chain://"))
		if chainID == "" {
			return nil, fmt.Errorf("chain proxy URI missing chain id")
		}
		if app.ChainSnapshots != nil {
			for _, snap := range app.ChainSnapshots.Peek() {
				if snap.ID == chainID || strings.EqualFold(snap.Name, chainID) {
					if snap.ActualAddr != "" {
						return protocol.ProxyURIMiddleware("socks5://" + snap.ActualAddr)
					}
				}
			}
		}
		if app.SavedChainServices != nil {
			for _, cr := range app.SavedChainServices.Peek() {
				if cr.ID == chainID || strings.EqualFold(cr.Name, chainID) {
					if strings.TrimSpace(cr.ListenAddr) != "" {
						return protocol.ProxyURIMiddleware("socks5://" + strings.TrimSpace(cr.ListenAddr))
					}
				}
			}
		}
		return nil, fmt.Errorf("forwarding chain %q not found", chainID)
	})
}


// ShortRouteBadge returns a concise name for tab badges (e.g. "peer-2", "SOCKS5", "SSH").
func splitUnifiedRouteChain(raw string) []string {
	var out []string
	var cur strings.Builder
	for _, r := range raw {
		if r == ',' || r == '|' {
			if tok := strings.TrimSpace(cur.String()); tok != "" {
				out = append(out, tok)
			}
			cur.Reset()
			continue
		}
		cur.WriteRune(r)
	}
	if tok := strings.TrimSpace(cur.String()); tok != "" {
		out = append(out, tok)
	}
	return out
}

func (d *NewConnDialogState) ShortRouteBadge() string {
	if d != nil && d.App != nil {
		_ = WireGuardState(d.App).Revision.Get()
	}
	raw := d.BuildUnifiedProxyURL()
	if raw == "" {
		return ""
	}
	parts := splitUnifiedRouteChain(raw)
	if len(parts) == 0 {
		return ""
	}
	first := parts[0]
	low := strings.ToLower(first)
	switch {
	case strings.HasPrefix(low, "wg://"):
		wgID := strings.TrimSpace(first[len("wg://"):])
		for _, p := range wireguard.DefaultManager.Profiles() {
			if strings.EqualFold(p.ID, wgID) || strings.EqualFold(p.Name, wgID) {
				if p.Name != "" {
					return p.Name
				}
			}
		}
		return wgID
	case strings.HasPrefix(low, "ssh-bm://"), strings.HasPrefix(low, "ssh://"):
		return "SSH"
	case strings.HasPrefix(low, "chain://"):
		return "Chain"
	case strings.HasPrefix(low, "http://"):
		return "HTTP"
	default:
		return "SOCKS5"
	}
}

// RenderPinnedActiveRouteBanner renders an above-the-fold 1-line active tunnel status bar
// whenever a non-Direct route is selected, allowing 1-click deselection without scrolling or switching tabs.
func RenderPinnedActiveRouteBanner(app *AppState, d *NewConnDialogState) {
	if app == nil || d == nil || d.RouteMode == nil {
		return
	}
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		_ = WireGuardState(app).Revision.Get()
		caps := d.activeCapabilities()
		if !schemeSupportsNetworkRoute(caps.Scheme) {
			return
		}
		summary := d.HumanRouteSummary()
		if summary == "" {
			return
		}
		if d.ActiveSection.Get() == "proxy" {
			return
		}
		ui.Row().Style(
			s.Justify(s.SpaceBetween),
			s.Align(s.Center),
			s.Gap(8),
			s.Padding(5, 10),
			s.Radius(5),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Accent),
			s.Background(s.Palette.Surface),
			s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.MinWidth(0), s.Grow(1)).Children(func() {
				ui.Icon(IconShield).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Accent), s.Shrink(0))
				ui.Text(fmt.Sprintf(app.T("route.banner_active_fmt"), summary)).
					Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent), s.SingleLine(true))
			})
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
				GhostPillButton(app.T("route.banner_change"), app.TP("route.card_title"), false, func() {
					d.ActiveSection.Set("proxy")
				})
				GhostPillButton("x "+app.T("route.clear_to_direct"), app.TP("route.clear_tip"), false, func() {
					d.ClearNetworkRoute()
				})
			})
		})
	})
}

// RenderUnifiedNetworkRouteCard renders the single progressive-disclosure "Network Route & Tunnel"
// card shared across New Multi-Protocol Connection and Edit Multi-Protocol Connection.
func RenderUnifiedNetworkRouteCard(app *AppState, d *NewConnDialogState) {
	if app == nil || d == nil || d.RouteMode == nil {
		return
	}
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		mode := d.RouteMode.Get()
		advOpen := d.AdvancedOpen.Get()
		activeSummary := d.HumanRouteSummary()

		borderCol := s.Palette.Border
		if activeSummary != "" {
			borderCol = s.Palette.Accent
		}

		ui.Column().Style(
			s.Gap(8),
			s.Width(s.Fill),
			s.Padding(9, 11),
			s.Radius(5),
			s.BorderWidth(1),
			s.BorderColor(borderCol),
			s.Background(s.Palette.Surface),
		).Children(func() {
			// Card Header: Title + Active Route Summary + 1-Click Clear Tunnel + Collapsible Advanced Toggle
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center), s.MinWidth(0)).Children(func() {
					ui.Text(app.T("route.card_title")).
						Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
					if activeSummary != "" {
						ui.Text(fmt.Sprintf(app.T("route.summary_fmt"), activeSummary)).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					}
				})
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
					if mode != RouteModeDirect || activeSummary != "" {
						GhostPillButton("x "+app.T("route.clear_to_direct"), app.TP("route.clear_tip"), false, func() {
							d.ClearNetworkRoute()
						})
					}
					advPrefix := "+ "
					if advOpen {
						advPrefix = "- "
					}
					GhostPillButton(advPrefix+app.T("route.adv_title"), app.TP("route.adv_title"), advOpen, func() {
						d.AdvancedOpen.Update(func(v bool) bool { return !v })
					})
				})
			})

			// Segmented Route Mode Pills
			ui.Row().Style(s.Gap(5), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				modes := []struct {
					id    string
					label string
				}{
					{RouteModeDirect, app.T("route.mode_direct")},
					{RouteModeWireGuard, app.T("route.mode_wireguard")},
					{RouteModeSSHJump, app.T("route.mode_ssh_jump")},
					{RouteModeChain, app.T("route.mode_chain")},
					{RouteModeProxy, app.T("route.mode_proxy")},
				}
				for _, item := range modes {
					m := item
					GhostPillButton(m.label, m.label, mode == m.id, func() {
						if m.id == RouteModeDirect {
							d.ClearNetworkRoute()
							return
						}
						// Re-clicking an active non-Direct mode tab (when user wants to toggle it off quickly)
						// stays open for editing unless they click Direct/None/Clear or re-click the tunnel pill;
						// when switching INTO WireGuard or Chain with an empty selection, auto-pick first available profile.
						d.RouteMode.Set(m.id)
						if m.id == RouteModeWireGuard && strings.TrimSpace(d.RouteWGProfileID.Peek()) == "" {
							profiles := wireguard.DefaultManager.Profiles()
							if len(profiles) > 0 {
								pick := profiles[0].ID
								for _, p := range profiles {
									if wireguard.DefaultManager.Status(p.ID).Running {
										pick = p.ID
										break
									}
								}
								d.RouteWGProfileID.Set(pick)
							}
						} else if m.id == RouteModeChain && strings.TrimSpace(d.RouteChainID.Peek()) == "" && app.SavedChainServices != nil {
							chains := app.SavedChainServices.Peek()
							if len(chains) > 0 {
								d.RouteChainID.Set(chains[0].ID)
							}
						}
					})
				}
			})

			// Direct mode renders ZERO extra route inputs.
			switch mode {
			case RouteModeWireGuard:
				renderRouteWireGuardSection(app, d)
			case RouteModeSSHJump:
				renderRouteSSHJumpSection(app, d)
			case RouteModeChain:
				renderRouteChainSection(app, d)
			case RouteModeProxy:
				renderRouteProxySection(app, d)
			}

			// Optional secondary hop toggle for power users.
			if mode != RouteModeDirect {
				if d.RouteSecondaryOpen.Get() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.SelectNamed(d.RouteSecondaryMode, []string{"ssh_jump", "ssh_bm", "proxy"}, func(v string) string {
							switch v {
							case "ssh_bm":
								return "SSH Bookmark"
							case "proxy":
								return "SOCKS5"
							default:
								return "SSH Jump"
							}
						}).Style(s.Width(120))
						ui.TextInput(d.RouteSecondarySpec).
							Placeholder(app.TP("route.secondary_spec_ph")).
							Style(s.Grow(1), s.MinWidth(0))
						GhostPillButton(app.T("route.secondary_remove"), app.TP("route.secondary_remove"), false, func() {
							d.RouteSecondaryOpen.Set(false)
							d.RouteSecondarySpec.Set("")
						})
					})
				} else {
					ui.Row().Style(s.Justify(s.Start), s.Width(s.Fill)).Children(func() {
						GhostPillButton(app.T("route.secondary_add"), app.TP("route.secondary_add"), false, func() {
							d.RouteSecondaryOpen.Set(true)
						})
					})
				}
			}

			// Integrated collapsible Advanced & Pre-Connect (WoL, Port Knocking, TLS Wrapper) section
			if advOpen {
				ui.Box().Style(s.Width(s.Fill), s.Height(1), s.Background(s.Palette.Border))
				renderAdvancedPreConnectFields(app, d)
			}
		})
	})
}

func renderRouteWireGuardSection(app *AppState, d *NewConnDialogState) {
	st := WireGuardState(app)
	_ = st.Revision.Get()
	profiles := wireguard.DefaultManager.Profiles()
	curWG := strings.TrimSpace(d.RouteWGProfileID.Get())
	ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(6), s.Wrap(true), s.Grow(1)).Children(func() {
			// Explicit "None (Direct)" pill so deselecting is always visibly obvious.
			GhostPillButton(app.T("route.wg_none_direct"), app.TP("route.clear_tip"), curWG == "", func() {
				d.ClearNetworkRoute()
			})
			if len(profiles) == 0 {
				ui.Text(app.T("route.wg_empty")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
			} else {
				for _, p := range profiles {
					prof := p
					status := app.T("route.wg_autostart")
					if cs := wireguard.DefaultManager.Status(prof.ID); cs.Running {
						status = app.T("route.wg_online")
					}
					selected := strings.EqualFold(curWG, prof.ID) || strings.EqualFold(curWG, prof.Name)
					lbl := fmt.Sprintf("%s · %s (%s)", prof.Name, prof.InterfaceAddress, status)
					GhostPillButton(lbl, app.TP("route.wg_toggle_tip"), selected, func() {
						d.ToggleWireGuardRoute(prof.ID)
					})
				}
			}
		})
		GhostPillButton(app.T("route.wg_manage"), app.TP("wg.title"), false, func() {
			st.ActiveTab.Set("client")
			st.StudioOpen.Set(true)
		})
	})
}

func renderRouteSSHJumpSection(app *AppState, d *NewConnDialogState) {
	var sshBMs []Bookmark
	for _, bm := range app.Bookmarks.Get() {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(bm.URI)), "ssh://") {
			sshBMs = append(sshBMs, bm)
		}
	}
	ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
		if len(sshBMs) > 0 {
			ids := []string{""}
			labelByID := map[string]string{"": app.T("route.ssh_saved_label")}
			for _, bm := range sshBMs {
				ids = append(ids, bm.ID)
				labelByID[bm.ID] = bm.Name
			}
			ui.SelectNamed(d.RouteSSHBookmarkID, ids, func(id string) string {
				if lbl, ok := labelByID[id]; ok {
					return lbl
				}
				return id
			}).Style(s.Width(s.Fill))
		} else {
			ui.Text(app.T("route.ssh_empty")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
		}
		ui.TextInput(d.RouteSSHJumpSpec).
			Placeholder(app.TP("route.ssh_custom_ph")).
			Style(s.Width(s.Fill))
	})
}

func renderRouteChainSection(app *AppState, d *NewConnDialogState) {
	var chainIDs []string
	labels := map[string]string{}
	if app.SavedChainServices != nil {
		for _, cr := range app.SavedChainServices.Get() {
			chainIDs = append(chainIDs, cr.ID)
			labels[cr.ID] = cr.Name + " (" + cr.ListenAddr + ")"
		}
	}
	ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
		if len(chainIDs) == 0 {
			ui.Text(app.T("route.chain_empty")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Grow(1))
		} else {
			ui.SelectNamed(d.RouteChainID, chainIDs, func(id string) string {
				if lbl, ok := labels[id]; ok {
					return lbl
				}
				return id
			}).Style(s.Grow(1))
		}
		GhostPillButton(app.T("route.chain_manage"), app.TP("route.chain_manage"), false, func() {
			app.RelayDialogOpen.Set(true)
		})
	})
}

func renderRouteProxySection(app *AppState, d *NewConnDialogState) {
	ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Row().Style(s.Gap(4), s.Shrink(0)).Children(func() {
				GhostPillButton("SOCKS5", "SOCKS5", d.RouteProxyProto.Get() != "http", func() {
					d.RouteProxyProto.Set("socks5")
					if d.RouteProxyPort.Peek() == "8080" {
						d.RouteProxyPort.Set("1080")
					}
				})
				GhostPillButton("HTTP", "HTTP CONNECT", d.RouteProxyProto.Get() == "http", func() {
					d.RouteProxyProto.Set("http")
					if d.RouteProxyPort.Peek() == "1080" {
						d.RouteProxyPort.Set("8080")
					}
				})
			})
			ui.TextInput(d.RouteProxyHost).Placeholder(app.TP("route.proxy_host")).Style(s.Grow(1), s.MinWidth(0))
			ui.TextInput(d.RouteProxyPort).Placeholder(app.TP("route.proxy_port")).Style(s.Width(82))
		})
		if d.RouteProxyAuthOpen.Get() {
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(d.RouteProxyUser).Placeholder(app.TP("route.proxy_user")).Style(s.Grow(1))
				PasswordInputWithEye(app, d.RouteProxyPass, PasswordInputOptions{
					Placeholder: app.TP("route.proxy_pass"),
					Height:      28,
					OuterStyle:  []s.Attr{s.Grow(1)},
				})
			})
		} else {
			ui.Row().Style(s.Justify(s.Start), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("route.proxy_auth_toggle"), app.TP("route.proxy_auth_toggle"), false, func() {
					d.RouteProxyAuthOpen.Set(true)
				})
			})
		}
	})
}

func renderAdvancedPreConnectFields(app *AppState, d *NewConnDialogState) {
	ui.Column().Style(s.Gap(7), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
			flexField(app.T("route.adv_wol_mac"), func() {
				ui.TextInput(d.PreConnectWOLMAC).Placeholder("AA:BB:CC:DD:EE:FF").Style(s.Width(s.Fill))
			})
			flexField(app.T("route.adv_wol_bcast"), func() {
				ui.TextInput(d.PreConnectWOLBcast).Placeholder("255.255.255.255:9").Style(s.Width(s.Fill))
			})
		})
		flexField(app.T("route.adv_port_knock"), func() {
			ui.TextInput(d.PreConnectPortKnock).Placeholder("7000,8000:udp,9000:tcp").Style(s.Width(s.Fill))
		})
		ui.Row().Style(s.Gap(18), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			ui.Checkbox(d.WrapTLS, app.T("conn.wrap_tls"))
			ui.Show(d.WrapTLS, func() {
				ui.Checkbox(d.TLSSkipVerify, app.T("conn.tls_skip_verify"))
			})
		})
	})
}

// RenderAdvancedPreConnectCard is retained as a no-op compatibility shim because Advanced & Pre-Connect
// is now integrated directly into RenderUnifiedNetworkRouteCard as a single clean progressive-disclosure card.
func RenderAdvancedPreConnectCard(_ *AppState, _ *NewConnDialogState) {}

func (d *NewConnDialogState) buildLegacyTLSMiddleware() []protocol.TransportMiddleware {
	if !d.WrapTLS.Peek() {
		return nil
	}
	return []protocol.TransportMiddleware{
		protocol.TLSMiddleware(&tls.Config{
			InsecureSkipVerify: d.TLSSkipVerify.Peek(),
			MinVersion:         tls.VersionTLS12,
		}),
	}
}
