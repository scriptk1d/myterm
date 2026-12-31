// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file host_net_tree.go
 * @brief Network interface hardware/bridge/virtual classifier, clipboard formatter, target-aware physical NIC
 *        port LED identification (`ethtool -p` with `SudoUI` privilege escalation), collapsible Host Monitor
 *        section cards, and categorized tree-view NIC renderer.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/procman"
	"myterm/pkg/protocol"
	"myterm/pkg/sysfallback"
	"io"
)

const (
	NICCategoryPhysical = "physical"
	NICCategoryBridge   = "bridge"
	NICCategoryVirtual  = "virtual"
)

func isValidLinuxIfaceName(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// ClassifyNetInterfaceKind classifies a network interface into `"physical"`, `"bridge"`, or `"virtual"`
// across Linux (`/sys/class/net`), Windows (`Get-NetAdapter`), and macOS/BSD naming & hardware hints.
func ClassifyNetInterfaceKind(ifName, sysKindHint, desc string) string {
	hint := strings.ToLower(strings.TrimSpace(sysKindHint))
	switch hint {
	case NICCategoryBridge:
		return NICCategoryBridge
	case NICCategoryPhysical:
		return NICCategoryPhysical
	case NICCategoryVirtual, "loopback":
		return NICCategoryVirtual
	}

	low := strings.ToLower(strings.TrimSpace(ifName))
	lowDesc := strings.ToLower(strings.TrimSpace(desc))

	if low == "" || low == "lo" || strings.HasPrefix(low, "lo0") || strings.Contains(lowDesc, "loopback") {
		return NICCategoryVirtual
	}

	// 1. Bridge interfaces (Linux br-*, docker0, virbr*, cni*, podman*, Proxmox vmbr*, OVS, macOS bridge*, Windows Bridge)
	for _, pfx := range []string{
		"br-", "br0", "br1", "br2", "br3", "docker", "virbr", "cni", "cbr",
		"lxcbr", "podman", "bridge", "vmbr", "ovs-", "xenbr",
	} {
		if strings.HasPrefix(low, pfx) {
			return NICCategoryBridge
		}
	}
	if strings.Contains(lowDesc, "bridge") || strings.Contains(lowDesc, "vethernet") || strings.Contains(lowDesc, "hyper-v virtual ethernet") {
		return NICCategoryBridge
	}

	// 2. Virtual, Tunnel, Overlay, VPN & Container veth interfaces
	for _, pfx := range []string{
		"veth", "tun", "tap", "utun", "wg", "tailscale", "flannel", "calico",
		"cali", "cilium", "awdl", "llw", "gif", "stf", "anpi", "sit", "ip6tnl",
		"gre", "erspan", "vxlan", "geneve", "dummy", "vnet", "vmnet", "vboxnet",
		"zt", "nebula", "zerotier", "ipsec", "ppp", "tunl", "macvtap", "macvlan",
	} {
		if strings.HasPrefix(low, pfx) {
			return NICCategoryVirtual
		}
	}
	for _, kw := range []string{"virtual", "wireguard", "wintun", "tap-windows", "tunnel", "wan miniport", "teredo", "isatap", "vmware", "virtualbox"} {
		if strings.Contains(lowDesc, kw) {
			return NICCategoryVirtual
		}
	}

	// 3. Default / Hardware NICs (eth*, enp*, eno*, ens*, enx*, wlan*, wlp*, en0..9, Ethernet, Wi-Fi)
	return NICCategoryPhysical
}

// FormatNetInterfaceSummary formats a complete multi-field text block for 1-click clipboard copy on any NIC row.
func FormatNetInterfaceSummary(nic HostNetInterface) string {
	var b strings.Builder
	kindLabel := strings.ToUpper(nic.Kind)
	if kindLabel == "" {
		kindLabel = strings.ToUpper(ClassifyNetInterfaceKind(nic.Name, "", ""))
	}
	fmt.Fprintf(&b, "Interface: %s (%s, %s)\n", nic.Name, kindLabel, nic.State)
	if nic.MAC != "" {
		fmt.Fprintf(&b, "MAC:       %s\n", nic.MAC)
	}
	if nic.SpeedText != "" {
		fmt.Fprintf(&b, "Speed:     %s\n", nic.SpeedText)
	}
	if len(nic.Addrs) > 0 {
		fmt.Fprintf(&b, "Addresses: %s\n", strings.Join(nic.Addrs, ", "))
	}
	fmt.Fprintf(&b, "Traffic:   RX %s / TX %s", formatByteCount(nic.RXBytes), formatByteCount(nic.TXBytes))
	if nic.RXRateBps > 1 || nic.TXRateBps > 1 {
		fmt.Fprintf(&b, " (RX %s/s, TX %s/s)", formatByteCount(uint64(nic.RXRateBps)), formatByteCount(uint64(nic.TXRateBps)))
	}
	return b.String()
}

// CanBlinkPhysicalNICPort reports whether physical RJ45/SFP port LED identification (`ethtool -p`)
// is supported for `nic` on `tab` (`TargetOS == "linux"` + `Kind == "physical"` + `ethtool` detected).
func CanBlinkPhysicalNICPort(tab *TabSession, snap HostTelemetrySnapshot, nic HostNetInterface) bool {
	kind := nic.Kind
	if kind == "" {
		kind = ClassifyNetInterfaceKind(nic.Name, "", "")
	}
	if kind != NICCategoryPhysical {
		return false
	}
	targetOS := ResolveTabTargetOS(tab)
	if targetOS != "linux" {
		return false
	}
	return nic.CanBlinkLED || snap.HasEthtool
}

// BuildEthtoolBlinkCommand builds a strictly validated `ethtool -p <iface> <seconds>` command
// with optional `sudo -n` or `sudo -S -p ''` privilege elevation.
func BuildEthtoolBlinkCommand(ifaceName string, seconds int, useSudo, hasStdinPass bool) (string, error) {
	clean := strings.TrimSpace(ifaceName)
	if !isValidLinuxIfaceName(clean) {
		return "", fmt.Errorf("invalid network interface name %q", ifaceName)
	}
	if seconds <= 0 || seconds > 60 {
		seconds = 10
	}
	pathExport := `PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; `
	base := fmt.Sprintf("ethtool -p '%s' %d", clean, seconds)
	if !useSudo {
		return pathExport + base, nil
	}
	if hasStdinPass {
		return fmt.Sprintf(
			`%sif [ "$(id -u 2>/dev/null)" = "0" ]; then %s; elif command -v sudo >/dev/null 2>&1; then sudo -S -p '' %s; elif command -v doas >/dev/null 2>&1; then doas %s; else su root -c "%s"; fi`,
			pathExport, base, base, base, base,
		), nil
	}
	return fmt.Sprintf(
		`%sif [ "$(id -u 2>/dev/null)" = "0" ]; then %s; elif command -v sudo >/dev/null 2>&1; then sudo -n %s; elif command -v doas >/dev/null 2>&1; then doas -n %s; else echo "[sudo] password required" >&2; exit 1; fi`,
		pathExport, base, base, base,
	), nil
}

// IsNICCurrentlyBlinking reports reactively whether `ifaceName` on `tab` has an active port-LED blink timer.
func (a *AppState) IsNICCurrentlyBlinking(tab *TabSession, ifaceName string) bool {
	if a == nil || a.HostBlinkingNICs == nil {
		return false
	}
	tabID := ""
	if tab != nil {
		tabID = tab.ID
	}
	key := tabID + "|" + ifaceName
	until, ok := a.HostBlinkingNICs.Get()[key]
	return ok && time.Now().Before(until)
}

func (a *AppState) setNICBlinkingState(tab *TabSession, ifaceName string, until time.Time) {
	if a == nil || a.HostBlinkingNICs == nil {
		return
	}
	tabID := ""
	if tab != nil {
		tabID = tab.ID
	}
	key := tabID + "|" + ifaceName
	prev := a.HostBlinkingNICs.Peek()
	next := make(map[string]time.Time, len(prev)+1)
	now := time.Now()
	for k, v := range prev {
		if now.Before(v) {
			next[k] = v
		}
	}
	if now.Before(until) {
		next[key] = until
	} else {
		delete(next, key)
	}
	a.HostBlinkingNICs.Set(next)
}

// BlinkPhysicalNICPortLED triggers a hardware RJ45/SFP port LED blink (`ethtool -p <iface> <seconds>`)
// on a physical Linux network interface, automatically elevating via `sudo` (`SudoUI` modal) if non-root.
func (a *AppState) BlinkPhysicalNICPortLED(tab *TabSession, ifaceName string, seconds int) {
	a.blinkPhysicalNICWithPass(tab, ifaceName, seconds, false, "")
}

func (a *AppState) blinkPhysicalNICWithPass(tab *TabSession, ifaceName string, seconds int, forceSudo bool, sudoPwOverride string) {
	if a == nil {
		return
	}
	if tab == nil {
		tab = a.ActiveTab()
	}
	if PeekTabTargetOS(tab) != "linux" {
		a.StatusBanner.Set(a.TP("host.blink_unsupported_msg"))
		return
	}
	if seconds <= 0 || seconds > 60 {
		seconds = 10
	}
	sudoPW := sudoPwOverride
	if sudoPW == "" && forceSudo {
		sudoPW = a.CachedSessionSudoPassword(tab)
	}
	useSudo := forceSudo || sudoPW != ""
	cmdStr, err := BuildEthtoolBlinkCommand(ifaceName, seconds, useSudo, sudoPW != "")
	if err != nil {
		a.StatusBanner.Set(err.Error())
		return
	}

	until := time.Now().Add(time.Duration(seconds) * time.Second)
	a.setNICBlinkingState(tab, ifaceName, until)
	a.StatusBanner.Set(fmt.Sprintf(a.TP("host.blink_started_msg"), ifaceName, seconds))

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds+6)*time.Second)
		defer cancel()

		stdin := ""
		if useSudo && sudoPW != "" {
			stdin = sudoPW + "\n"
		}

		var out string
		var execErr error
		if a.OpsStreamExecHook != nil && stdin != "" {
			var ob, eb bytes.Buffer
			execErr = a.OpsStreamExecHook(ctx, tab, cmdStr, strings.NewReader(stdin), &ob, &eb)
			out = strings.TrimSpace(ob.String() + " " + eb.String())
		} else if a.OpsExecHook != nil && stdin == "" {
			out, execErr = a.OpsExecHook(ctx, tab, cmdStr)
		} else if tab != nil && !tab.IsLocalTerm {
			if ps := tab.Session(); ps != nil {
				if sshSess, ok := ps.(*protocol.SSHSession); ok && sshSess != nil {
					var ob, eb bytes.Buffer
					execErr = sshSess.ExecStream(ctx, cmdStr, strings.NewReader(stdin), &ob, &eb)
					out = strings.TrimSpace(ob.String() + " " + eb.String())
				}
			}
		} else if runtime.GOOS == "linux" {
			var rdr io.Reader
			if stdin != "" {
				rdr = strings.NewReader(stdin)
			}
			rawStr, cErr := sysfallback.ExecHostShCommand(ctx, cmdStr, rdr)
			out = strings.TrimSpace(rawStr)
			execErr = cErr
		}

		a.PostUI(func() {
			a.setNICBlinkingState(tab, ifaceName, time.Time{})
			if execErr == nil {
				return
			}
			combined := strings.TrimSpace(out + " " + execErr.Error())
			if !useSudo && (IsSudoPasswordRequiredError(combined) || procman.IsPrivilegeOrSudoError(combined) || strings.Contains(strings.ToLower(combined), "permission denied")) {
				// Retry once via non-interactive sudo (or cached session sudo password) before prompting modal
				if cached := a.CachedSessionSudoPassword(tab); cached != "" {
					a.blinkPhysicalNICWithPass(tab, ifaceName, seconds, true, cached)
					return
				}
				a.RequestSudoPasswordModal(tab, fmt.Sprintf("sudo ethtool -p %s %d", ifaceName, seconds), combined, func(pw string) {
					a.SetCachedSessionSudoPassword(tab, pw)
					a.blinkPhysicalNICWithPass(tab, ifaceName, seconds, true, pw)
				})
				return
			}
			if useSudo && (IsSudoPasswordRequiredError(combined) || procman.IsPrivilegeOrSudoError(combined)) {
				a.SetCachedSessionSudoPassword(tab, "")
				a.RequestSudoPasswordModal(tab, fmt.Sprintf("sudo ethtool -p %s %d", ifaceName, seconds), combined, func(pw string) {
					a.SetCachedSessionSudoPassword(tab, pw)
					a.blinkPhysicalNICWithPass(tab, ifaceName, seconds, true, pw)
				})
				return
			}
			a.StatusBanner.Set("ethtool -p " + ifaceName + ": " + combined)
		})
	}()
}

// ToggleHostSectionCollapsed toggles collapsed/expanded state for a Host Monitor section key
// (`"system"`, `"resources"`, `"disks"`, `"network"`, `"nic_physical"`, `"nic_bridge"`, `"nic_virtual"`).
func (a *AppState) ToggleHostSectionCollapsed(secKey string, defaultCollapsed bool) {
	if a == nil || a.HostSectionCollapsed == nil {
		return
	}
	prev := a.HostSectionCollapsed.Peek()
	curVal, exists := prev[secKey]
	if !exists {
		curVal = defaultCollapsed
	}
	next := make(map[string]bool, len(prev)+1)
	for k, v := range prev {
		next[k] = v
	}
	next[secKey] = !curVal
	a.HostSectionCollapsed.Set(next)
}

func (a *AppState) isHostSectionCollapsed(secKey string, defaultCollapsed bool) bool {
	if a == nil || a.HostSectionCollapsed == nil {
		return defaultCollapsed
	}
	val, exists := a.HostSectionCollapsed.Get()[secKey]
	if !exists {
		return defaultCollapsed
	}
	return val
}

func renderCollapsibleHostSectionCard(app *AppState, secKey, title, summaryBadge string, defaultCollapsed bool, body func()) {
	collapsed := app.isHostSectionCollapsed(secKey, defaultCollapsed)
	ui.Column().Style(
		s.Width(s.Fill),
		s.Padding(6, 8),
		s.Radius(4),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.Gap(5),
	).Children(func() {
		ui.Row().
			OnClick(func() {
				app.ToggleHostSectionCollapsed(secKey, defaultCollapsed)
			}).
			Style(
				s.Justify(s.SpaceBetween),
				s.Align(s.Center),
				s.Gap(6),
				s.Width(s.Fill),
				s.Padding(1, 0),
				s.Radius(3),
				s.Hover(s.Background(s.Palette.SurfaceHover)),
				s.Cursor(s.CursorPointer),
			).
			Children(func() {
				ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
					chev := IconChevronDown
					if collapsed {
						chev = IconChevronRight
					}
					ui.Icon(chev).Style(s.Width(10), s.Height(10), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(title).Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.SingleLine(true))
				})
				if summaryBadge != "" {
					ui.Text(summaryBadge).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.TextColor(s.Palette.TextMuted),
						s.SingleLine(true),
						s.Shrink(0),
					)
				}
			})

		if !collapsed {
			body()
		}
	})
}

func renderCategorizedNetworkTree(app *AppState, tab *TabSession, snap HostTelemetrySnapshot) {
	if len(snap.Nets) == 0 {
		ui.Text(app.T("host.no_nets")).
			Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
		return
	}

	var physList, bridgeList, virtList []HostNetInterface
	for _, item := range snap.Nets {
		nic := item
		if nic.Kind == "" {
			nic.Kind = ClassifyNetInterfaceKind(nic.Name, "", "")
		}
		switch nic.Kind {
		case NICCategoryBridge:
			bridgeList = append(bridgeList, nic)
		case NICCategoryVirtual:
			virtList = append(virtList, nic)
		default:
			physList = append(physList, nic)
		}
	}

	hasPhysical := len(physList) > 0
	type nicGroup struct {
		key        string
		title      string
		items      []HostNetInterface
		defFold    bool
		accentCol  s.Color
	}
	groups := []nicGroup{
		{"nic_physical", app.T("host.nic_cat_physical"), physList, false, s.Palette.Success},
		{"nic_bridge", app.T("host.nic_cat_bridge"), bridgeList, hasPhysical, s.Palette.Accent},
		{"nic_virtual", app.T("host.nic_cat_virtual"), virtList, hasPhysical, s.Palette.TextMuted},
	}

	ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
		for _, grp := range groups {
			g := grp
			if len(g.items) == 0 {
				continue
			}
			isFolded := app.isHostSectionCollapsed(g.key, g.defFold)
			upCount := 0
			for _, it := range g.items {
				if it.State == "UP" {
					upCount++
				}
			}

			// Tree Folder Header Row
			ui.Row().
				OnClick(func() {
					app.ToggleHostSectionCollapsed(g.key, g.defFold)
				}).
				Style(
					s.Width(s.Fill),
					s.Padding(4, 6),
					s.Gap(5),
					s.Align(s.Center),
					s.Radius(4),
					s.Background(s.Palette.Surface),
					s.Hover(s.Background(s.Palette.SurfaceHover)),
					s.Cursor(s.CursorPointer),
				).
				Children(func() {
					chev := IconChevronDown
					foldIc := IconFolderOpen
					if isFolded {
						chev = IconChevronRight
						foldIc = IconFolder
					}
					ui.Icon(chev).Style(s.Width(9.5), s.Height(9.5), s.TextColor(g.accentCol), s.Shrink(0))
					ui.Icon(foldIc).Style(s.Width(11.5), s.Height(11.5), s.TextColor(g.accentCol), s.Shrink(0))
					ui.Text(g.title).Style(
						s.FontSize(10.5),
						s.FontWeight(s.Semibold),
						s.TextColor(s.Palette.Text),
						s.SingleLine(true),
						s.Grow(1),
					)
					ui.Text(fmt.Sprintf("%d UP / %d", upCount, len(g.items))).Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.TextColor(s.Palette.TextMuted),
						s.Shrink(0),
					)
				})

			if isFolded {
				continue
			}

			// Tree Children with Continuous Dashed Parent-Child Guide Rails (`| ->`)
			ui.Column().Style(s.Gap(0), s.Width(s.Fill), s.Padding(0, 0, 2, 0)).Children(func() {
				for idx, elem := range g.items {
					nic := elem
					isLast := idx == len(g.items)-1
					railMeta := TreeRailMeta{Depth: 1, IsLastSibling: isLast}
					canBlink := CanBlinkPhysicalNICPort(tab, snap, nic)
					blinking := canBlink && app.IsNICCurrentlyBlinking(tab, nic.Name)

					ui.Box().
						DrawOver(func(p *ui.Painter, rct ui.Rect) {
							PaintDashedTreeRails(p, rct, railMeta)
						}).
						Style(s.Width(s.Fill), s.Padding(1.5, 0, 1.5, TreeIndentStep)).
						Children(func() {

						ui.Column().Style(
							s.Padding(4, 6),
							s.Radius(3),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Gap(2),
							s.Grow(1),
							s.MinWidth(0),
						).Children(func() {
							ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
								ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
									ui.Text(nic.Name).Style(
										s.Font("monospace"),
										s.FontSize(11),
										s.FontWeight(s.Semibold),
										s.TextColor(s.Palette.Accent),
										s.SingleLine(true),
									)
									if nic.SpeedText != "" {
										ui.Text(nic.SpeedText).Style(
											s.Font("monospace"),
											s.FontSize(9),
											s.TextColor(s.Palette.TextMuted),
											s.SingleLine(true),
										)
									}
								})

								ui.Row().Style(s.Gap(2), s.Align(s.Center), s.Shrink(0)).Children(func() {
									if canBlink {
										blinkTip := app.TP("host.blink_btn_tip")
										if blinking {
											blinkTip = app.TP("host.blinking_active")
										}
										GhostIconButton(IconLedBlink, blinkTip, blinking, func() {
											if !app.IsNICCurrentlyBlinking(tab, nic.Name) {
												app.BlinkPhysicalNICPortLED(tab, nic.Name, 10)
											}
										})
									}
									GhostIconButton(IconClone, app.TP("host.copy_nic_tip"), false, func() {
										summary := FormatNetInterfaceSummary(nic)
										app.CopyTextToClipboard(summary)
										app.StatusBanner.Set(app.TP("webshare.copied") + ": " + nic.Name)
									})
									stColor := s.Palette.Success
									if nic.State == "LOOPBACK" || nic.State == "IDLE" || nic.State == "DOWN" {
										stColor = s.Palette.TextMuted
									}
									ui.Text(nic.State).Style(
										s.Font("monospace"),
										s.FontSize(9.5),
										s.FontWeight(s.Bold),
										s.TextColor(stColor),
									)
								})
							})

							if nic.MAC != "" && nic.MAC != "00:00:00:00:00:00" {
								ui.Text("MAC " + nic.MAC).Style(
									s.Font("monospace"),
									s.FontSize(9.5),
									s.TextColor(s.Palette.TextMuted),
									s.SingleLine(true),
								)
							}
							for _, ip := range nic.Addrs {
								ui.Text(ip).Style(s.Font("monospace"), s.FontSize(10), s.SingleLine(true))
							}
							trafficLine := fmt.Sprintf("RX %s · TX %s", formatByteCount(nic.RXBytes), formatByteCount(nic.TXBytes))
							ui.Text(trafficLine).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							if nic.RXRateBps > 1 || nic.TXRateBps > 1 {
								ui.Text(fmt.Sprintf("↓ %s/s · ↑ %s/s",
									formatByteCount(uint64(nic.RXRateBps)),
									formatByteCount(uint64(nic.TXRateBps)),
								)).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Success), s.SingleLine(true))
							}
						})
					})
				}
			})
		}
	})
}
