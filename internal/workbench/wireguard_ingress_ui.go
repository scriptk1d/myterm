// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file wireguard_ingress_ui.go
 * @brief Userspace WireGuard 4-mode inbound exposure policy UI card and thread-safe live
 *        built-in myterm service port provider (MyDesk Host, MyDesk Relay, Rsync, HTTP Share, Web Screen Share).
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/wireguard"
)

// RegisterWorkbenchBuiltinServicesProvider hooks AppState's active built-in services into
// wireguard.SetBuiltinServicesProvider using strictly non-tracking .Peek() / mutex-guarded reads.
func RegisterWorkbenchBuiltinServicesProvider(app *AppState) {
	if app == nil {
		return
	}
	wireguard.SetBuiltinServicesProvider(func() []wireguard.BuiltinServiceEntry {
		return SnapshotAppBuiltinServices(app)
	})
}

// SnapshotAppBuiltinServices returns all ports currently listened on by active myterm built-in services.
// Safe to call from any goroutine (never invokes reactive Signal.Get()).
func SnapshotAppBuiltinServices(app *AppState) []wireguard.BuiltinServiceEntry {
	if app == nil {
		return nil
	}
	var out []wireguard.BuiltinServiceEntry

	// 1. MyDesk Host Server (TCP + UDP)
	if app.MyDeskHost != nil && app.MyDeskHost.IsRunning() {
		if p := extractPortFromAddrOrURL(app.MyDeskHost.ListenAddr()); p > 0 {
			out = append(out, wireguard.BuiltinServiceEntry{
				Tag:   "mydesk-host",
				Label: "MyDesk",
				Proto: "both",
				Port:  uint16(p),
			})
		}
	}

	// 2. MyDesk Self-Hosted Public NAT Relay Hub (TCP + UDP)
	if app.MyDeskRelay != nil && app.MyDeskRelay.IsRunning() {
		if p := extractPortFromAddrOrURL(app.MyDeskRelay.Snapshot().ListenAddr); p > 0 {
			out = append(out, wireguard.BuiltinServiceEntry{
				Tag:   "mydesk-relay",
				Label: "MyDesk Relay",
				Proto: "both",
				Port:  uint16(p),
			})
		}
	}

	// 3. Built-in Rsync Server (TCP)
	if r := app.RsyncDaemonUI; r != nil && r.Running != nil && r.Running.Peek() {
		p := 0
		if r.ShareURL != nil {
			p = extractPortFromAddrOrURL(r.ShareURL.Peek())
		}
		if p == 0 && r.BindAddr != nil {
			p = extractPortFromAddrOrURL(r.BindAddr.Peek())
		}
		if p == 0 && r.BindPort != nil {
			p, _ = strconv.Atoi(strings.TrimSpace(r.BindPort.Peek()))
		}
		if p > 0 && p <= 65535 {
			out = append(out, wireguard.BuiltinServiceEntry{
				Tag:   "rsync-server",
				Label: "Rsync",
				Proto: "tcp",
				Port:  uint16(p),
			})
		}
	}

	// 4. HTTP Temporary File Share (TCP)
	if h := app.HTTPFileShareUI; h != nil && h.Running != nil && h.Running.Peek() {
		p := 0
		if h.ShareURL != nil {
			p = extractPortFromAddrOrURL(h.ShareURL.Peek())
		}
		if p == 0 && h.BindAddr != nil {
			p = extractPortFromAddrOrURL(h.BindAddr.Peek())
		}
		if p > 0 && p <= 65535 {
			out = append(out, wireguard.BuiltinServiceEntry{
				Tag:   "http-share",
				Label: "HTTP Share",
				Proto: "tcp",
				Port:  uint16(p),
			})
		}
	}

	// 5. Web Screen Share (TCP)
	if w := app.WebShareUI; w != nil && w.Running != nil && w.Running.Peek() {
		p := 0
		if w.ShareURL != nil {
			p = extractPortFromAddrOrURL(w.ShareURL.Peek())
		}
		if p == 0 && w.BindAddr != nil {
			p = extractPortFromAddrOrURL(w.BindAddr.Peek())
		}
		if p > 0 && p <= 65535 {
			out = append(out, wireguard.BuiltinServiceEntry{
				Tag:   "web-screen-share",
				Label: "Web Screen Share",
				Proto: "tcp",
				Port:  uint16(p),
			})
		}
	}

	return out
}

func extractPortFromAddrOrURL(raw string) int {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return 0
	}
	if strings.Contains(clean, "://") {
		if u, err := url.Parse(clean); err == nil && u.Host != "" {
			clean = u.Host
		}
	}
	if idx := strings.IndexByte(clean, '/'); idx >= 0 {
		clean = clean[:idx]
	}
	if _, portStr, err := net.SplitHostPort(clean); err == nil {
		if p, pErr := strconv.Atoi(portStr); pErr == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	if strings.HasPrefix(clean, ":") {
		if p, pErr := strconv.Atoi(strings.TrimPrefix(clean, ":")); pErr == nil && p > 0 && p <= 65535 {
			return p
		}
	}
	return 0
}

func formatActiveBuiltinServicesSummary(entries []wireguard.BuiltinServiceEntry) string {
	if len(entries) == 0 {
		return ""
	}
	parts := make([]string, 0, len(entries))
	for _, e := range entries {
		parts = append(parts, fmt.Sprintf("%s (:%d)", e.Label, e.Port))
	}
	return strings.Join(parts, ", ")
}

// RenderWireGuardIngressPolicyCard renders the 4-mode Userspace Inbound Policy selector
// (All Local Ports, myterm Services Only, Custom Ports & Mapping, Outbound Bastion Only).
func RenderWireGuardIngressPolicyCard(
	app *AppState,
	st *WireGuardUIState,
	modeSig *ui.Signal[string],
	rulesSig *ui.Signal[string],
	autoApplyOnModeClick bool,
	onApply func(mode, rules string),
) {
	if app == nil || modeSig == nil || rulesSig == nil {
		return
	}
	mode := wireguard.NormalizeIngressMode(modeSig.Get(), nil)
	activeBuiltins := wireguard.SnapshotBuiltinServices()

	ui.Column().Style(
		s.Gap(6),
		s.Width(s.Fill),
		s.Padding(8, 10),
		s.Radius(5),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(app.T("wg.ingress_title")).
			Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))

		ui.Row().Style(s.Gap(5), s.Wrap(true), s.Width(s.Fill)).Children(func() {
			items := []struct {
				id    string
				label string
			}{
				{wireguard.IngressModeAllLocal, app.T("wg.ingress_all_local")},
				{wireguard.IngressModeBuiltin, app.T("wg.ingress_builtin")},
				{wireguard.IngressModeCustom, app.T("wg.ingress_custom")},
				{wireguard.IngressModeOff, app.T("wg.ingress_off")},
			}
			for _, it := range items {
				item := it
				GhostPillButton(item.label, item.label, mode == item.id, func() {
					modeSig.Set(item.id)
					if autoApplyOnModeClick && onApply != nil {
						onApply(item.id, strings.TrimSpace(rulesSig.Peek()))
					}
					if st != nil {
						st.bump()
					}
				})
			}
		})

		switch mode {
		case wireguard.IngressModeAllLocal:
			ui.Text(app.T("wg.ingress_all_local_note")).
				Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

		case wireguard.IngressModeBuiltin:
			if summary := formatActiveBuiltinServicesSummary(activeBuiltins); summary != "" {
				ui.Text(fmt.Sprintf(app.T("wg.ingress_builtin_active_fmt"), summary)).
					Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Success), s.Width(s.Fill))
			} else {
				ui.Text(app.T("wg.ingress_builtin_none")).
					Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
			}

		case wireguard.IngressModeCustom:
			if summary := formatActiveBuiltinServicesSummary(activeBuiltins); summary != "" {
				ui.Text(fmt.Sprintf(app.T("wg.ingress_builtin_active_fmt"), summary)).
					Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Success), s.Width(s.Fill))
			}
			ui.Text(app.T("wg.ingress_rules_lbl")).
				Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.TextInput(rulesSig).
					Placeholder(app.T("wg.ingress_rules_ph")).
					OnSubmit(func() {
						if onApply != nil {
							onApply(wireguard.IngressModeCustom, strings.TrimSpace(rulesSig.Peek()))
						}
					}).
					Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))
				if autoApplyOnModeClick && onApply != nil {
					GhostPillButton(app.T("wg.ingress_apply_rules"), app.TP("wg.ingress_apply_rules"), true, func() {
						onApply(wireguard.IngressModeCustom, strings.TrimSpace(rulesSig.Peek()))
					})
				}
			})

		case wireguard.IngressModeOff:
			ui.Text(app.T("wg.ingress_off_note")).
				Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
		}
	})
}
