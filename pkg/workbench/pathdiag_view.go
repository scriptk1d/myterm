/**
 * @file pathdiag_view.go
 * @brief Active Network Path (`tcping` RTT/jitter), Port Reachability Matrix, TLS X.509 Certificate Expiry,
 *        and SSHv2 Cryptographic Algorithm Security Auditor modal dialog.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/pathdiag"
	"myterm/pkg/protocol"
)

// PathDiagUIState holds reactive state for the Network, TLS & SSH Crypto Security Auditor dialog.
type PathDiagUIState struct {
	Open        *ui.Signal[bool]
	SubTab      *ui.Signal[string] // "tcping", "ports", "tls", "ssh"
	Target      *ui.Signal[string]
	SNI         *ui.Signal[string]
	PortsCSV    *ui.Signal[string]
	PingCount   *ui.Signal[string]
	ProxyURL    *ui.Signal[string]
	Busy        *ui.Signal[bool]
	ErrorText   *ui.Signal[string]
	PingRep     *ui.Signal[*pathdiag.TCPingReport]
	PortResults *ui.Signal[[]pathdiag.PortProbeResult]
	TLSRep      *ui.Signal[*pathdiag.TLSReport]
	SSHRep      *ui.Signal[*pathdiag.SSHCryptoReport]
}

// NewPathDiagUIState initializes reactive state for the Network, TLS & SSH Crypto Security Auditor.
func NewPathDiagUIState() *PathDiagUIState {
	return &PathDiagUIState{
		Open:        ui.NewSignal(false),
		SubTab:      ui.NewSignal("tcping"),
		Target:      ui.NewSignal("127.0.0.1:22"),
		SNI:         ui.NewSignal(""),
		PortsCSV:    ui.NewSignal("22,80,443,3306,5432,6379,8080,9000"),
		PingCount:   ui.NewSignal("5"),
		ProxyURL:    ui.NewSignal(""),
		Busy:        ui.NewSignal(false),
		ErrorText:   ui.NewSignal(""),
		PingRep:     ui.NewSignalFunc[*pathdiag.TCPingReport](nil, nil),
		PortResults: ui.NewSignalFunc([]pathdiag.PortProbeResult{}, nil),
		TLSRep:      ui.NewSignalFunc[*pathdiag.TLSReport](nil, nil),
		SSHRep:      ui.NewSignalFunc[*pathdiag.SSHCryptoReport](nil, nil),
	}
}

// OpenPathDiagModal seeds the target host:port from the active tab (if remote) and opens the auditor modal.
func (a *AppState) OpenPathDiagModal(subTab string) {
	if a == nil || a.PathDiagUI == nil {
		return
	}
	if subTab != "" {
		a.PathDiagUI.SubTab.Set(subTab)
	}
	if cur := a.ActiveTab(); cur != nil && !cur.IsLocalTerm && strings.Contains(cur.RawURI, "://") {
		if u, err := url.Parse(cur.RawURI); err == nil && u.Host != "" {
			a.PathDiagUI.Target.Set(u.Host)
		}
	}
	a.PathDiagUI.ErrorText.Set("")
	a.PathDiagUI.Open.Set(true)
}

// RunPathDiagActiveProbe executes the currently selected audit tab (`tcping`, `ports`, `tls`, or `ssh`).
func (a *AppState) RunPathDiagActiveProbe() {
	if a == nil || a.PathDiagUI == nil || a.PathDiagUI.Busy.Peek() {
		return
	}
	st := a.PathDiagUI
	mode := st.SubTab.Peek()
	target := strings.TrimSpace(st.Target.Peek())
	sni := strings.TrimSpace(st.SNI.Peek())
	portsSpec := strings.TrimSpace(st.PortsCSV.Peek())
	pCount, _ := strconv.Atoi(strings.TrimSpace(st.PingCount.Peek()))
	if pCount <= 0 {
		pCount = 5
	}
	proxySpec := strings.TrimSpace(st.ProxyURL.Peek())

	var dialer protocol.TransportDialer = protocol.NewDirectTransport(protocol.DirectOptions{Timeout: 5 * time.Second})
	if proxySpec != "" {
		mw, err := protocol.ProxyURIMiddleware(proxySpec)
		if err != nil {
			st.ErrorText.Set("Invalid proxy URL: " + err.Error())
			return
		}
		if mw != nil {
			dialer = protocol.ChainTransport(dialer, mw)
		}
	}

	st.Busy.Set(true)
	st.ErrorText.Set("")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		switch mode {
		case "tcping":
			rep, err := pathdiag.RunTCPing(ctx, dialer, target, pCount, 120*time.Millisecond, 3*time.Second, nil)
			a.PostUI(func() {
				st.Busy.Set(false)
				if err != nil {
					st.ErrorText.Set(err.Error())
					return
				}
				st.PingRep.Set(&rep)
			})
		case "ports":
			ports, err := pathdiag.ParsePortsCSV(portsSpec)
			if err != nil {
				a.PostUI(func() {
					st.Busy.Set(false)
					st.ErrorText.Set(err.Error())
				})
				return
			}
			hostOnly := target
			if h, _, sErr := net.SplitHostPort(target); sErr == nil {
				hostOnly = h
			}
			res := pathdiag.ScanPorts(ctx, dialer, hostOnly, ports, 2500*time.Millisecond)
			a.PostUI(func() {
				st.Busy.Set(false)
				st.PortResults.Set(res)
			})
		case "tls":
			rep, err := pathdiag.InspectTLS(ctx, dialer, target, sni)
			a.PostUI(func() {
				st.Busy.Set(false)
				if err != nil {
					st.ErrorText.Set(err.Error())
					return
				}
				st.TLSRep.Set(&rep)
			})
		case "ssh":
			rep, err := pathdiag.AuditSSHCrypto(ctx, dialer, target)
			a.PostUI(func() {
				st.Busy.Set(false)
				if err != nil {
					st.ErrorText.Set(err.Error())
					return
				}
				st.SSHRep.Set(&rep)
			})
		default:
			a.PostUI(func() { st.Busy.Set(false) })
		}
	}()
}

// RenderPathDiagDialog mounts the Active Network Path, TLS X.509 Expiry & SSH Crypto Security Auditor modal.
func RenderPathDiagDialog(app *AppState) {
	if app == nil || app.PathDiagUI == nil {
		return
	}
	st := app.PathDiagUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(s.Align(s.Center), s.Justify(s.Center), s.Padding(16), s.Background(StudioModalBackdropColor()))
		ApplyResizableStudioPanelStyle(app, panel, "pdiag.title", 1020, 0)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			sub := st.SubTab.Get()

			ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
				RenderUnifiedStudioHeader(app, IconSearch, "pdiag.title", "", func() {
					GhostPillButton(app.T("pdiag.open_pcap_btn"), app.TP("menu.remote_tcpdump"), false, func() {
						st.Open.Set(false)
						app.OpenRemoteTcpdumpDialog(app.ActiveTab())
					})
				}, func() {
					st.Open.Set(false)
				})

				RenderSignalSegmentedTabBar(app, st.SubTab, []UnifiedStudioTabItem{
					{ID: "tcping", Key: "pdiag.tab_tcping"},
					{ID: "ports", Key: "pdiag.tab_ports"},
					{ID: "tls", Key: "pdiag.tab_tls"},
					{ID: "ssh", Key: "pdiag.tab_ssh"},
				})

				// Target + 1-Click Bookmark/Tab Picker + Mode Inputs + Proxy Picker + Run Button
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.TextInput(st.Target).
						Placeholder("host:port (e.g. prod.example.com:443 or 10.0.0.10:22)").
						OnSubmit(func() { app.RunPathDiagActiveProbe() }).
						Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0))

					ui.ButtonBase().
						Label(app.TP("relay.pick_from")).
						PopoverMenuButton(func(m *ui.Menu) {
							for _, bm := range app.Bookmarks.Peek() {
								b := bm
								ep := strings.TrimSpace(CompactEndpoint(b.URI))
								if ep == "" {
									continue
								}
								if idx := strings.Index(ep, "@"); idx >= 0 {
									ep = ep[idx+1:]
								}
								m.Item(b.Name).Subtitle(ep).OnClick(func() {
									st.Target.Set(ep)
								})
							}
						}).
						Style(s.Height(28), s.Padding(0, 8), s.Radius(4), s.Align(s.Center), s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Accent), s.Cursor(s.CursorPointer)).
						Children(func() {
							ui.Text(app.T("relay.pick_from")).Style(s.FontSize(11), s.SingleLine(true))
						})

					switch sub {
					case "tcping":
						ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Shrink(0)).Children(func() {
							ui.Text(app.T("pathdiag.probes_lbl") + ":").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.Select(st.PingCount, []string{"4", "5", "10", "20"}).Style(s.Width(64), s.MinWidth(0))
						})
					case "ports":
						ui.TextInput(st.PortsCSV).Placeholder("22,80,443,8000-8005").Style(s.Font("monospace"), s.Width(180))
					case "tls":
						ui.TextInput(st.SNI).Placeholder("SNI").Style(s.Font("monospace"), s.Width(150))
					}

					ui.TextInput(st.ProxyURL).Placeholder("socks5://...").Style(s.Font("monospace"), s.Width(145))
					ui.Dynamic(func() {
						ui.PrimaryButton(app.T("pdiag.run_btn")).Disabled(st.Busy.Get()).OnClick(func() { app.RunPathDiagActiveProbe() })
					})
				})

				if sub == "ports" {
					ui.Row().Style(s.Gap(5), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						for _, pr := range []struct{ lbl, csv string }{
							{"Web (80,443,8080,8443)", "80,443,8080,8443"},
							{"Remote (22,3389,5900,21119)", "22,3389,5900,21119"},
							{"DB (3306,5432,6379,27017)", "3306,5432,6379,27017"},
						} {
							p := pr
							GhostPillButton(p.lbl, p.csv, false, func() { st.PortsCSV.Set(p.csv) })
						}
					})
				}

				ui.Show(func() bool { return st.ErrorText.Get() != "" }, func() {
					ui.Text(st.ErrorText).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Danger))
				})

				// Results Viewport (isolated in inner ui.Dynamic so live probe updates never unmount Target/Ports TextInputs!)
				ui.ScrollView().Style(
					s.Height(350),
					s.Width(s.Fill),
					s.Padding(10),
					s.Radius(5),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Dynamic(func() {
					switch sub {
					case "tcping":
						rep := st.PingRep.Get()
						if rep == nil {
							ui.Text("Enter a target host:port and click Run Audit to measure TCP handshake RTT, P95, jitter, and packet loss.").
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							return
						}
						ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
							summary := fmt.Sprintf("Target: %s  |  Sent: %d  Received: %d  Loss: %.1f%%  |  Min: %s  Avg: %s  P95: %s  Max: %s  Jitter: %s",
								rep.Target, rep.Sent, rep.Received, rep.LossPct,
								rep.MinRTT.Round(100*time.Microsecond),
								rep.AvgRTT.Round(100*time.Microsecond),
								rep.P95RTT.Round(100*time.Microsecond),
								rep.MaxRTT.Round(100*time.Microsecond),
								rep.Jitter.Round(100*time.Microsecond),
							)
							ui.Text(summary).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
							for _, smp := range rep.Samples {
								line := fmt.Sprintf("#%02d  OPEN   rtt=%s", smp.Seq, smp.RTT.Round(100*time.Microsecond))
								col := s.Palette.Success
								if !smp.Connected {
									line = fmt.Sprintf("#%02d  FAIL   (%s)  %s", smp.Seq, smp.RTT.Round(time.Millisecond), smp.Error)
									col = s.Palette.Danger
								}
								ui.Text(line).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(col))
							}
						})

					case "ports":
						rows := st.PortResults.Get()
						if len(rows) == 0 {
							ui.Text("Enter a host and comma/range port list to probe concurrent service reachability and banners.").
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							return
						}
						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							for _, pr := range rows {
								stateStr := "CLOSED"
								col := s.Palette.TextMuted
								detail := pr.Error
								if pr.Open {
									stateStr = "OPEN  "
									col = s.Palette.Success
									detail = pr.RTT.Round(100 * time.Microsecond).String()
									if pr.Banner != "" {
										detail += "  |  " + pr.Banner
									}
								}
								ui.Text(fmt.Sprintf(":%-5d  %-10s  %s  %s", pr.Port, pr.Service, stateStr, detail)).
									Style(s.Font("monospace"), s.FontSize(11), s.TextColor(col))
							}
						})

					case "tls":
						rep := st.TLSRep.Get()
						if rep == nil {
							ui.Text("Enter an HTTPS/TLS endpoint (e.g. example.com:443) to inspect X.509 certificate chain and remaining validity days.").
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							return
						}
						ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
							trustLabel := "TRUSTED SYSTEM CHAIN"
							trustCol := s.Palette.Success
							if !rep.VerifiedChain {
								trustLabel = "UNTRUSTED / SELF-SIGNED: " + rep.VerifyWarning
								trustCol = s.Palette.Warning
							}
							ui.Text(fmt.Sprintf("%s · %s · RTT %s", rep.TLSVersion, rep.CipherSuite, rep.HandshakeRTT.Round(time.Millisecond))).
								Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent))
							ui.Text(trustLabel).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(trustCol))

							for idx, c := range rep.Certificates {
								expBadge := fmt.Sprintf("%d days remaining (expires %s)", c.DaysRemaining, c.NotAfter.Format("2006-01-02"))
								expCol := s.Palette.Success
								if c.Expired {
									expBadge = "EXPIRED on " + c.NotAfter.Format("2006-01-02")
									expCol = s.Palette.Danger
								} else if c.ExpiringSoon {
									expBadge = "EXPIRING SOON: " + expBadge
									expCol = s.Palette.Warning
								}
								ui.Column().Style(
									s.Width(s.Fill),
									s.Padding(8, 10),
									s.Gap(3),
									s.Radius(4),
									s.Background(s.Palette.Surface),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text(fmt.Sprintf("[#%d] Subject: %s", idx+1, c.Subject)).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold))
									ui.Text("Issuer:  " + c.Issuer).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
									ui.Text(expBadge).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(expCol))
									if len(c.DNSNames) > 0 {
										ui.Text("SAN DNS: " + strings.Join(c.DNSNames, ", ")).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
									}
									ui.Text("SHA256:  " + c.SHA256Fingerprint).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
								})
							}
						})

					case "ssh":
						rep := st.SSHRep.Get()
						if rep == nil {
							ui.Text("Enter an SSH endpoint (e.g. 10.0.0.10:22) to audit SSH_MSG_KEXINIT algorithms and cryptographic grade.").
								Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							return
						}
						gradeCol := s.Palette.Success
						if rep.Grade == "B" || rep.Grade == "C" {
							gradeCol = s.Palette.Warning
						}
						ui.Column().Style(s.Gap(7), s.Width(s.Fill)).Children(func() {
							ui.Text(fmt.Sprintf("Security Grade: %s   |   Banner: %s   |   RTT: %s", rep.Grade, rep.ServerBanner, rep.HandshakeRTT.Round(time.Millisecond))).
								Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(gradeCol))
							for _, hi := range rep.ModernHighlights {
								ui.Text("[OK] " + hi).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Success))
							}
							for _, wk := range rep.WeakAlgorithms {
								ui.Text("[!] " + wk).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Danger))
							}
							ui.Text("KEX:      " + strings.Join(rep.KexAlgorithms, ", ")).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
							ui.Text("HostKeys: " + strings.Join(rep.HostKeyAlgorithms, ", ")).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
							ui.Text("Ciphers:  " + strings.Join(rep.CiphersServerClient, ", ")).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
							ui.Text("MACs:     " + strings.Join(rep.MACsServerClient, ", ")).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.TextMuted))
						})
					}
					})
				})
			})
		})
	})
}
