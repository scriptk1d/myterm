/**
 * @file serial_picker.go
 * @brief Interactive local and remote SSH serial port hardware enumeration picker displaying associated USB/UART devices.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"strings"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
)

// SerialEnumRunner allows deterministic hardware serial device injection in headless UI tests or custom hardware probes.
type SerialEnumRunner func(ctx context.Context, targetMode string, sshTab *TabSession, sshCfg protocol.ConfigMap) ([]protocol.SerialPortDetail, error)

// SerialPickerState holds reactive state inside NewConnDialogState for enumerating & selecting local or remote SSH serial ports.
type SerialPickerState struct {
	TargetMode     *ui.Signal[string] // "local", "ssh-tab:<tabID>", "ssh-bm:<bmID>", "custom-ssh"
	Ports          *ui.Signal[[]protocol.SerialPortDetail]
	Probing        *ui.Signal[bool]
	ManualPathOpen *ui.Signal[bool]
	UseSudo        *ui.Signal[bool]
	RemoteHost     *ui.Signal[string]
	RemotePort     *ui.Signal[string]
	RemoteUser     *ui.Signal[string]
	RemotePass     *ui.Signal[string]
	RemoteKeyFile  *ui.Signal[string]
	LastProbeTarget string
}

// NewSerialPickerState constructs reactive state for the Serial Hardware Picker.
func NewSerialPickerState() *SerialPickerState {
	return &SerialPickerState{
		TargetMode:     ui.NewSignal("local"),
		Ports:          ui.NewSignalFunc([]protocol.SerialPortDetail{}, nil),
		Probing:        ui.NewSignal(false),
		ManualPathOpen: ui.NewSignal(false),
		UseSudo:        ui.NewSignal(false),
		RemoteHost:     ui.NewSignal(""),
		RemotePort:     ui.NewSignal("22"),
		RemoteUser:     ui.NewSignal("root"),
		RemotePass:     ui.NewSignal(""),
		RemoteKeyFile:  ui.NewSignal(""),
	}
}

// ResolveSerialRemoteSSHConfig extracts the remote SSH connection config & bound live *protocol.SSHSession (if any)
// for the currently selected Serial Target Host mode.
func (a *AppState) ResolveSerialRemoteSSHConfig(sp *SerialPickerState) (isRemote bool, liveSSH *protocol.SSHSession, sshTab *TabSession, cfg protocol.ConfigMap, hostLabel string) {
	if sp == nil {
		return false, nil, nil, nil, "Local"
	}
	mode := strings.TrimSpace(sp.TargetMode.Peek())
	if mode == "" || mode == "local" {
		return false, nil, nil, nil, "Local"
	}

	if strings.HasPrefix(mode, "ssh-tab:") {
		tabID := strings.TrimPrefix(mode, "ssh-tab:")
		if t := a.findTabByIDPeek(tabID); t != nil {
			_, parsed, _ := protocol.ParseURI(t.RawURI)
			if parsed == nil {
				parsed = make(protocol.ConfigMap)
			}
			h := parsed.String("host")
			if h == "" {
				h = t.Title.Peek()
			}
			if ps, ok := t.Session().(*protocol.SSHSession); ok && ps != nil {
				return true, ps, t, parsed, h
			}
			return true, nil, t, parsed, h
		}
	}

	if strings.HasPrefix(mode, "ssh-bm:") {
		bmID := strings.TrimPrefix(mode, "ssh-bm:")
		for _, bm := range a.Bookmarks.Peek() {
			if bm.ID == bmID {
				_, parsed, _ := protocol.ParseURI(bm.URI)
				if parsed == nil {
					parsed = make(protocol.ConfigMap)
				}
				h := parsed.String("host")
				if h == "" {
					h = bm.Name
				}
				return true, nil, nil, parsed, h
			}
		}
	}

	// Custom SSH host entry
	port := 22
	if pStr := strings.TrimSpace(sp.RemotePort.Peek()); pStr != "" {
		fmt.Sscanf(pStr, "%d", &port)
		if port <= 0 {
			port = 22
		}
	}
	host := strings.TrimSpace(sp.RemoteHost.Peek())
	cfg = protocol.ConfigMap{
		"host":     host,
		"port":     port,
		"user":     strings.TrimSpace(sp.RemoteUser.Peek()),
		"password": sp.RemotePass.Peek(),
		"key_file": strings.TrimSpace(sp.RemoteKeyFile.Peek()),
	}
	return true, nil, nil, cfg, host
}

// RefreshSerialHardwareDevices enumerates physical & USB serial ports (plus associated hardware device info)
// on either the Local Workstation or the selected Remote SSH Target Host!
func (a *AppState) RefreshSerialHardwareDevices() {
	if a == nil || a.DraftState == nil || a.DraftState.SerialPicker == nil {
		return
	}
	d := a.DraftState
	sp := d.SerialPicker
	if sp.Probing.Peek() {
		return
	}

	targetMode := sp.TargetMode.Peek()
	isRemote, liveSSH, sshTab, sshCfg, hostLabel := a.ResolveSerialRemoteSSHConfig(sp)
	sp.Probing.Set(true)
	sp.LastProbeTarget = targetMode

	// Sync SelectedScheme automatically ("serial" vs "serial-ssh")
	if isRemote {
		d.SelectedScheme.Set("serial-ssh")
	} else {
		d.SelectedScheme.Set("serial")
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		var discovered []protocol.SerialPortDetail
		var probeErr error

		if a.SerialEnumHook != nil {
			discovered, probeErr = a.SerialEnumHook(ctx, targetMode, sshTab, sshCfg)
		} else if !isRemote {
			discovered = protocol.EnumerateLocalSerialPorts()
		} else if liveSSH != nil {
			discovered, probeErr = protocol.EnumerateRemoteSerialPortsViaBridgeForOS(ctx, liveSSH, hostLabel, PeekTabTargetOS(sshTab))
		} else if sshCfg.String("host") != "" {
			// Ephemeral SSH probe for saved SSH bookmarks or custom SSH hosts not yet opened in a tab!
			sshDrv := protocol.NewSSHDriver()
			probeCfg := protocol.ConfigMap{
				"host":     sshCfg.String("host"),
				"port":     max(1, sshCfg.Int("port")),
				"user":     defaultStr(sshCfg.String("user"), "root"),
				"password": sshCfg.String("password"),
				"key_file": sshCfg.String("key_file"),
			}
			if probeCfg.String("key_file") != "" {
				probeCfg["auth_method"] = "key"
			} else {
				probeCfg["auth_method"] = "password"
			}
			if norm, vErr := sshDrv.Schema().ValidateAndNormalize(probeCfg); vErr == nil {
				if rawSess, oErr := sshDrv.Open(ctx, protocol.OpenRequest{
					SessionID: "serial-probe",
					Scheme:    "ssh",
					URI:       fmt.Sprintf("ssh://%s@%s:%d", norm.String("user"), norm.String("host"), norm.Int("port")),
					Config:    norm,
				}); oErr == nil {
					if tempSSH, ok := rawSess.(*protocol.SSHSession); ok {
						discovered, probeErr = protocol.EnumerateRemoteSerialPortsViaBridge(ctx, tempSSH, hostLabel)
					}
					_ = rawSess.Close()
				} else {
					probeErr = oErr
				}
			} else {
				probeErr = vErr
			}
		}

		a.PostUI(func() {
			sp.Probing.Set(false)
			sp.Ports.Set(discovered)
			if probeErr != nil && len(discovered) == 0 {
				a.StatusBanner.Set("Serial probe: " + probeErr.Error())
				return
			}
			// Auto-select the first discovered hardware port if current path is empty or not in the new target's list!
			pathSig := d.strSig("serial", "path")
			curPath := strings.TrimSpace(pathSig.Peek())
			if len(discovered) > 0 {
				matched := false
				for _, p := range discovered {
					if p.Path == curPath {
						matched = true
						break
					}
				}
				if !matched || curPath == "" {
					pathSig.Set(discovered[0].Path)
				}
			}
		})
	}()
}

func defaultStr(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return strings.TrimSpace(v)
}

// OpenRemoteSerialForSSHTab opens the New Connection dialog pre-selected on Serial and bound to sshTab,
// immediately enumerating all physical & USB serial ports on that remote SSH host!
func (a *AppState) OpenRemoteSerialForSSHTab(sshTab *TabSession) {
	if a == nil || a.DraftState == nil || sshTab == nil {
		return
	}
	d := a.DraftState
	d.ResetForNewConnection("")
	d.SelectCategory(FamilyShell)
	d.SelectedDriver.Set("serial")
	d.SelectedScheme.Set("serial-ssh")
	d.ActiveSection.Set("basic")
	d.SerialPicker.TargetMode.Set("ssh-tab:" + sshTab.ID)
	d.SessionTitle.Set("")
	a.NewConnOpen.Set(true)
	a.RefreshSerialHardwareDevices()
}

// OpenRemoteSerialForBookmark opens the New Connection dialog pre-selected on Serial and bound to a saved SSH Bookmark!
func (a *AppState) OpenRemoteSerialForBookmark(bm Bookmark) {
	if a == nil || a.DraftState == nil {
		return
	}
	d := a.DraftState
	d.ResetForNewConnection("")
	d.SelectCategory(FamilyShell)
	d.SelectedDriver.Set("serial")
	d.SelectedScheme.Set("serial-ssh")
	d.ActiveSection.Set("basic")
	d.SerialPicker.TargetMode.Set("ssh-bm:" + bm.ID)
	d.SessionTitle.Set("")
	a.NewConnOpen.Set(true)
	a.RefreshSerialHardwareDevices()
}

// SyncSerialRemoteConfigIntoSnapshot copies remote SSH target settings into rawCfg when opening or previewing `serial-ssh://`.
func (a *AppState) SyncSerialRemoteConfigIntoSnapshot(d *NewConnDialogState, cfg protocol.ConfigMap) (scheme string, liveSSH *protocol.SSHSession) {
	sp := d.SerialPicker
	isRemote, boundSSH, _, sshCfg, _ := a.ResolveSerialRemoteSSHConfig(sp)
	if !isRemote {
		delete(cfg, "host")
		delete(cfg, "port")
		delete(cfg, "user")
		delete(cfg, "password")
		delete(cfg, "key_file")
		delete(cfg, "sudo")
		return "serial", nil
	}
	cfg["host"] = sshCfg.String("host")
	if p := sshCfg.Int("port"); p > 0 {
		cfg["port"] = p
	} else {
		cfg["port"] = 22
	}
	if u := sshCfg.String("user"); u != "" {
		cfg["user"] = u
	}
	if pw := sshCfg.String("password"); pw != "" {
		cfg["password"] = pw
	}
	if kf := sshCfg.String("key_file"); kf != "" {
		cfg["key_file"] = kf
	}
	cfg["sudo"] = sp.UseSudo.Peek()
	return "serial-ssh", boundSSH
}

// RenderSerialHardwarePickerSection renders the interactive Target Host selector + Enumerated Serial Hardware Device Cards
// + UART Framing/Pin parameters inside the New Connection dialog when `SelectedDriver == "serial"`.
func RenderSerialHardwarePickerSection(app *AppState, d *NewConnDialogState, lang string) {
	sp := d.SerialPicker
	if sp == nil {
		return
	}

	if !app.ExperimentalEnabledPeek() && sp.TargetMode.Peek() != "local" {
		sp.TargetMode.Set("local")
		d.SelectedScheme.Set("serial")
	}

	// Trigger initial enumeration automatically when Serial is opened for the first time
	if sp.LastProbeTarget == "" && !sp.Probing.Peek() {
		app.RefreshSerialHardwareDevices()
	}

	ui.Column().Style(s.Gap(9), s.Width(s.Fill)).Children(func() {
		// Standard Mode: compact local port refresh bar without remote SSH serial target selector
		ui.Show(func() bool { return !app.ExperimentalEnabled() }, func() {
			ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("serial.refresh_ports"), app.TP("serial.refresh_ports"), true, func() {
					app.RefreshSerialHardwareDevices()
				})
			})
		})

		// 1. Experimental Remote Target Host Selector (Local Workstation | Active SSH Tabs | Saved SSH Bookmarks | Custom Remote SSH)
		ui.Show(func() bool { return app.ExperimentalEnabled() }, func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curMode := sp.TargetMode.Get()

			type targetOption struct {
				val   string
				label string
			}
			opts := []targetOption{
				{val: "local", label: app.T("serial.target_local")},
			}
			for _, tab := range app.Tabs.Get() {
				if tab.Kind == TabKindSession && ExtractURIScheme(tab.RawURI) == "ssh" {
					opts = append(opts, targetOption{
						val:   "ssh-tab:" + tab.ID,
						label: app.T("serial.ssh_online_prefix") + app.CompactTabLabelReactive(tab),
					})
				}
			}
			for _, bm := range app.Bookmarks.Get() {
				if ExtractURIScheme(bm.URI) == "ssh" {
					opts = append(opts, targetOption{
						val:   "ssh-bm:" + bm.ID,
						label: app.T("serial.ssh_bm_prefix") + bm.Name + " (" + CompactEndpoint(bm.URI) + ")",
					})
				}
			}
			opts = append(opts, targetOption{
				val:   "custom-ssh",
				label: app.T("serial.target_custom_ssh"),
			})

			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(app.T("serial.target_host")).
						Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
					GhostPillButton(app.T("serial.refresh_ports"), app.TP("serial.refresh_ports"), true, func() {
						app.RefreshSerialHardwareDevices()
					})
				})

				// Clean Target Host Pill Selector for rapid 1-click switching between Local & Remote SSH targets
				ui.Row().Style(s.Gap(5), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					for _, item := range opts {
						opt := item
						active := curMode == opt.val
						GhostPillButton(opt.label, opt.label, active, func() {
							sp.TargetMode.Set(opt.val)
							app.RefreshSerialHardwareDevices()
						})
					}
				})
			})
		})

		// Optional Custom Remote SSH Host Credentials (only shown when "custom-ssh" is chosen)
		ui.Show(func() bool { return sp.TargetMode.Get() == "custom-ssh" }, func() {
			ui.Column().Style(
				s.Gap(7),
				s.Padding(8, 10),
				s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.Width(s.Fill),
			).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(2), s.Basis(0)).Children(func() {
						ui.Text(func() string { return app.T("serial.remote_ssh_host") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(sp.RemoteHost).Placeholder("172.16.7.205").OnSubmit(func() { app.RefreshSerialHardwareDevices() }).Style(s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Width(82), s.Shrink(0)).Children(func() {
						ui.Text(func() string { return app.T("serial.remote_ssh_port") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(sp.RemotePort).Keyboard(ui.KeyboardNumber).Style(s.Width(s.Fill))
					})
				})
				ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(func() string { return app.T("serial.remote_ssh_user") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						ui.TextInput(sp.RemoteUser).Placeholder("root").Style(s.Width(s.Fill))
					})
					ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0)).Children(func() {
						ui.Text(func() string { return app.T("serial.remote_ssh_pass") }).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						PasswordInputWithEye(app, sp.RemotePass, PasswordInputOptions{
							Height:     28,
							OnSubmit:   func() { app.RefreshSerialHardwareDevices() },
							OuterStyle: []s.Attr{s.Width(s.Fill)},
						})
					})
				})
			})
		})

		// Optional sudo toggle for remote POSIX SSH serial ports (hidden automatically for Windows SSH targets / COM ports)
		ui.Show(func() bool {
			tm := sp.TargetMode.Get()
			if tm == "local" {
				return false
			}
			if strings.HasPrefix(tm, "ssh-tab:") {
				if t := app.findTabByID(strings.TrimPrefix(tm, "ssh-tab:")); t != nil && ResolveTabTargetOS(t) == "windows" {
					return false
				}
			}
			for _, p := range sp.Ports.Get() {
				if protocol.IsWindowsSerialPortPath(p.Path) {
					return false
				}
			}
			return true
		}, func() {
			ui.Checkbox(sp.UseSudo, app.T("serial.use_sudo"))
		})
		})

		// 2. Enumerated Serial Port & Associated Hardware Device Picker Cards (Zero manual string typing required!)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			probing := sp.Probing.Get()
			ports := sp.Ports.Get()
			pathSig := d.strSig("serial", "path")
			selectedPath := strings.TrimSpace(pathSig.Get())

			ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("serial.hw_list_title")).
					Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))

				if probing {
					ui.Box().Style(
						s.Width(s.Fill),
						s.Padding(10, 12),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("serial.probing_ports")).
							Style(s.FontSize(11.5), s.TextColor(s.Palette.Accent))
					})
					return
				}

				if len(ports) == 0 {
					ui.Box().Style(
						s.Width(s.Fill),
						s.Padding(9, 12),
						s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("serial.no_ports_found")).
							Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					})
					return
				}

				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, elem := range ports {
						portInfo := elem
						isSel := selectedPath == portInfo.Path
						borderCol := s.Palette.Border
						bgCol := s.Palette.Background
						hoverCol := s.Palette.SurfaceHover
						if isSel {
							borderCol = s.Palette.Accent
							bgCol = s.Palette.SurfaceHover
						}

						ui.Column().
							OnClick(func() {
								pathSig.Set(portInfo.Path)
								if strings.TrimSpace(d.SessionTitle.Peek()) == "" && portInfo.Description != "" {
									d.SessionTitle.Set(portInfo.Name + " · " + portInfo.Description)
								}
							}).
							Style(
								s.Width(s.Fill),
								s.Padding(6, 10),
								s.Gap(2),
								s.Radius(4),
								s.Background(bgCol),
								s.BorderWidth(func() float32 {
									if isSel {
										return 1.5
									}
									return 1
								}()),
								s.BorderColor(borderCol),
								s.Hover(s.Background(hoverCol)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
									ui.Row().Style(s.Gap(6), s.Align(s.Center), s.MinWidth(0)).Children(func() {
										ui.Text(portInfo.Path).Style(
											s.Font("monospace"),
											s.FontSize(12),
											s.FontWeight(s.Bold),
											s.TextColor(s.Palette.Text),
											s.SingleLine(true),
										)
										if portInfo.Transport != "" {
											ui.Text(portInfo.Transport).Style(
												s.Font("monospace"),
												s.FontSize(9.5),
												s.FontWeight(s.Bold),
												s.TextColor(s.Palette.Accent),
											)
										}
										if portInfo.IsRemote {
											ui.Text("@" + portInfo.HostLabel).Style(
												s.Font("monospace"),
												s.FontSize(9.5),
												s.TextColor(s.Palette.Success),
												s.SingleLine(true),
											)
										}
									})
									if isSel {
										ui.Text(app.T("serial.selected_badge")).Style(
											s.Font("monospace"),
											s.FontSize(9.5),
											s.FontWeight(s.Bold),
											s.TextColor(s.Palette.Accent),
											s.Shrink(0),
										)
									}
								})

								// Associated Hardware Device Summary (Chipset, Manufacturer, VID:PID, Serial, Driver)
								ui.Text(portInfo.SummaryLine()).Style(
									s.FontSize(11),
									s.TextColor(s.Palette.TextMuted),
									s.SingleLine(true),
								)
								if portInfo.ByIDPath != "" {
									ui.Text(portInfo.ByIDPath).Style(
										s.Font("monospace"),
										s.FontSize(9.5),
										s.TextColor(s.Palette.TextMuted),
										s.SingleLine(true),
									)
								}
							})
					}
				})
			})
		})

		// Collapsible Custom/Virtual PTY Path override (kept tucked away so users pick from the list by default!)
		ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
			GhostPillButton(app.T("serial.manual_toggle"), app.TP("serial.manual_ph"), sp.ManualPathOpen.Get(), func() {
				sp.ManualPathOpen.Update(func(v bool) bool { return !v })
			})
			ui.Text(d.strSig("serial", "path")).
				Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
		})
		ui.Show(sp.ManualPathOpen, func() {
			ui.TextInput(d.strSig("serial", "path")).
				Placeholder(app.TP("serial.manual_ph")).
				Style(s.Font("monospace"), s.Width(s.Fill))
		})

		// 3. Standard Serial Baud Rate, Framing (8N1) & Hardware DTR/RTS Controls
		if drv, ok := d.Reg.DriverByName("serial"); ok {
			fullSchema := drv.Schema()
			filtered := protocol.ConfigSchema{Title: fullSchema.Title}
			for _, f := range fullSchema.Fields {
				if f.Key == "path" || f.Group == "Remote Target" {
					continue
				}
				filtered.Fields = append(filtered.Fields, f)
			}
			snap := d.SnapshotConfig("serial", filtered)
			renderSchemaSectionResponsive(d, "serial", filtered, snap, lang)
		}
	})
}
