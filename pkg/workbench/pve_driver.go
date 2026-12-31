// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file pve_driver.go
 * @brief Proxmox VE protocol driver for New Connection (Virtualization category),
 *        Vault bookmark persistence (Direct HTTPS / Saved SSH / New SSH),
 *        background SSH auto-dial for pve+ssh:// bookmarks, and post-connect
 *        SSH PVE auto-detection.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/pve"
)

// RegisterPVEDriver registers the lightweight Proxmox VE protocol driver so it
// appears under New Connection -> Virtualization and supports Vault bookmark persistence.
func RegisterPVEDriver(app *AppState, reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	_ = reg.Register(&PVEProtocolDriver{App: app})
}

// PVEProtocolDriver exposes Proxmox VE connection schema for New Connection & Bookmarks.
type PVEProtocolDriver struct {
	App *AppState
}

func (d *PVEProtocolDriver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:        "pve",
		DisplayName: "Proxmox VE (PVE Cluster Manager)",
		Category:    "Virtualization",
		Description: "Lightweight Proxmox VE cluster manager supporting Direct HTTPS API (API Token or Ticket/CSRF), existing/new SSH tunnel, and SSH pvesh mode.",
		Schemes:     []string{"pve", "pve+ssh", "proxmox"},
	}
}

func (d *PVEProtocolDriver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "Proxmox VE (PVE) Cluster Connection",
		Fields: []protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "PVE Host / IP",
				Group:       "Basic",
				Placeholder: "192.168.1.10",
				Type:        protocol.FieldString,
				Required:    true,
			},
			{
				Key:     "port",
				Label:   "Port (8006 HTTPS / 22 SSH)",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 8006,
			},
			{
				Key:         "token_id",
				Label:       "API Token ID (e.g. root@pam!myterm)",
				Group:       "Authentication",
				Placeholder: "root@pam!myterm",
				Type:        protocol.FieldString,
			},
			{
				Key:   "token_secret",
				Label: "API Token Secret",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:         "user",
				Label:       "Username",
				Group:       "Authentication",
				Placeholder: "root@pam",
				Type:        protocol.FieldString,
			},
			{
				Key:   "password",
				Label: "Password",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:         "ssh_bookmark",
				Label:       "Saved SSH Bookmark ID",
				Group:       "SSH",
				Type:        protocol.FieldString,
			},
			{
				Key:   "mode",
				Label: "SSH Transport Mode",
				Group: "SSH",
				Type:  protocol.FieldString,
			},
			{
				Key:         "fp",
				Label:       "Pinned TLS SHA-256 Fingerprint (Optional)",
				Group:       "Security",
				Placeholder: "Optional hex SHA-256",
				Type:        protocol.FieldString,
			},
			{
				Key:     "insecure",
				Label:   "Skip Self-Signed TLS Verification",
				Group:   "Security",
				Type:    protocol.FieldBool,
				Default: false,
			},
		},
	}
}

func (d *PVEProtocolDriver) Open(_ context.Context, _ protocol.OpenRequest) (protocol.Session, error) {
	return nil, errors.New("pve: open via PVE Cluster Studio tab")
}

// PVENewConnUIState holds reactive state for the Proxmox VE section inside the
// New Connection -> Virtualization dialog.
type PVENewConnUIState struct {
	ConnMode     *ui.Signal[string] // "https", "saved_ssh", "new_ssh"
	AuthMode     *ui.Signal[string] // "token", "password"
	SSHSubMode   *ui.Signal[string] // "tunnel", "pvesh"
	Host         *ui.Signal[string]
	Port         *ui.Signal[string]
	TokenID      *ui.Signal[string]
	TokenSecret  *ui.Signal[string]
	Username     *ui.Signal[string]
	Password     *ui.Signal[string]
	FP           *ui.Signal[string]
	Insecure     *ui.Signal[bool]
	SavedSSHID   *ui.Signal[string] // Vault SSH bookmark ID or "tab:<tabID>"
	SSHHost      *ui.Signal[string]
	SSHPort      *ui.Signal[string]
	SSHUser      *ui.Signal[string]
	SSHPass      *ui.Signal[string]
}

var pveNewConnUIStore sync.Map // map[*AppState]*PVENewConnUIState

func (a *AppState) ensurePVENewConnUI() *PVENewConnUIState {
	if a == nil {
		return newPVENewConnUIState()
	}
	if v, ok := pveNewConnUIStore.Load(a); ok {
		return v.(*PVENewConnUIState)
	}
	st := newPVENewConnUIState()
	actual, _ := pveNewConnUIStore.LoadOrStore(a, st)
	return actual.(*PVENewConnUIState)
}

func newPVENewConnUIState() *PVENewConnUIState {
	return &PVENewConnUIState{
		ConnMode:    ui.NewSignal("https"),
		AuthMode:    ui.NewSignal("token"),
		SSHSubMode:  ui.NewSignal("tunnel"),
		Host:        ui.NewSignal(""),
		Port:        ui.NewSignal("8006"),
		TokenID:     ui.NewSignal(""),
		TokenSecret: ui.NewSignal(""),
		Username:    ui.NewSignal("root@pam"),
		Password:    ui.NewSignal(""),
		FP:          ui.NewSignal(""),
		Insecure:    ui.NewSignal(false),
		SavedSSHID:  ui.NewSignal(""),
		SSHHost:     ui.NewSignal(""),
		SSHPort:     ui.NewSignal("22"),
		SSHUser:     ui.NewSignal("root"),
		SSHPass:     ui.NewSignal(""),
	}
}

func (a *AppState) resetPVENewConnUI() {
	uiSt := a.ensurePVENewConnUI()
	uiSt.ConnMode.Set("https")
	uiSt.AuthMode.Set("token")
	uiSt.SSHSubMode.Set("tunnel")
	uiSt.Host.Set("")
	uiSt.Port.Set("8006")
	uiSt.TokenID.Set("")
	uiSt.TokenSecret.Set("")
	uiSt.Username.Set("root@pam")
	uiSt.Password.Set("")
	uiSt.FP.Set("")
	uiSt.Insecure.Set(false)
	uiSt.SavedSSHID.Set("")
	uiSt.SSHHost.Set("")
	uiSt.SSHPort.Set("22")
	uiSt.SSHUser.Set("root")
	uiSt.SSHPass.Set("")
}

// pveSSHOption represents either a saved SSH bookmark or an active SSH tab
// that can be referenced by a PVE connection.
type pveSSHOption struct {
	ID    string
	Label string
	Host  string
	Port  int
	User  string
}

func (a *AppState) collectPVESSHOptions() []pveSSHOption {
	var opts []pveSSHOption
	if a == nil {
		return opts
	}
	for _, bm := range a.Bookmarks.Peek() {
		if ExtractURIScheme(bm.URI) != "ssh" {
			continue
		}
		host, port, user := "", 22, ""
		if _, parsed, err := protocol.ParseURI(bm.URI); err == nil {
			host = parsed.String("host")
			if p := parsed.Int("port"); p > 0 {
				port = p
			}
			user = parsed.String("user")
		}
		lbl := CleanBookmarkDisplayName(bm)
		if host != "" && !strings.Contains(lbl, host) {
			lbl = fmt.Sprintf("%s (%s)", lbl, host)
		}
		opts = append(opts, pveSSHOption{
			ID:    bm.ID,
			Label: "[SSH] " + lbl,
			Host:  host,
			Port:  port,
			User:  user,
		})
	}
	for _, tab := range a.Tabs.Peek() {
		if tab == nil || tab.Kind != TabKindSession {
			continue
		}
		if _, ok := tab.Session().(*protocol.SSHSession); !ok {
			continue
		}
		host, port, user := "", 22, ""
		if _, parsed, err := protocol.ParseURI(tab.RawURI); err == nil {
			host = parsed.String("host")
			if p := parsed.Int("port"); p > 0 {
				port = p
			}
			user = parsed.String("user")
		}
		lbl := strings.TrimSpace(tab.Title.Peek())
		if lbl == "" {
			lbl = host
		}
		opts = append(opts, pveSSHOption{
			ID:    "tab:" + tab.ID,
			Label: "[Live SSH] " + lbl,
			Host:  host,
			Port:  port,
			User:  user,
		})
	}
	return opts
}

// RenderNewConnPVESection renders the native Proxmox VE connection form inside
// the New Connection -> Virtualization dialog.
func RenderNewConnPVESection(app *AppState, d *NewConnDialogState) {
	uiSt := app.ensurePVENewConnUI()

	ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
		// 3-Mode Segmented Switcher: Direct HTTPS | Use Saved SSH | New SSH Host
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curMode := uiSt.ConnMode.Get()
			modes := []struct {
				id  string
				key string
			}{
				{"https", "pve.conn_mode_https"},
				{"saved_ssh", "pve.conn_mode_saved_ssh"},
				{"new_ssh", "pve.conn_mode_new_ssh"},
			}
			ui.Row().Style(
				s.Gap(4),
				s.Padding(3),
				s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
				s.Width(s.Fill),
			).Children(func() {
				for _, m := range modes {
					modeID := m.id
					active := curMode == modeID
					bg := s.Transparent
					fg := s.Palette.TextMuted
					w := s.Regular
					if active {
						bg = s.Hex("#f97316")
						fg = s.Hex("#ffffff")
						w = s.Semibold
					}
					lbl := app.T(m.key)
					ui.ButtonBase().Label(lbl).OnClick(func() {
						uiSt.ConnMode.Set(modeID)
						if modeID == "https" {
							d.SelectedScheme.Set("pve")
						} else {
							d.SelectedScheme.Set("pve+ssh")
						}
					}).Style(
						s.Grow(1), s.Basis(0), s.Height(26), s.Padding(0, 8),
						s.Align(s.Center), s.Justify(s.Center), s.Radius(3),
						s.Background(bg), s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(lbl).Style(s.FontSize(11), s.FontWeight(w), s.TextColor(fg), s.SingleLine(true))
					})
				}
			})
		})

		// Mode-specific form body
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			mode := uiSt.ConnMode.Get()
			switch mode {
			case "saved_ssh":
				opts := app.collectPVESSHOptions()
				if len(opts) == 0 {
					ui.Column().Style(
						s.Padding(10, 12), s.Radius(6),
						s.Background(s.Palette.Background),
						s.BorderWidth(1), s.BorderColor(s.Palette.Border),
						s.Gap(6), s.Width(s.Fill),
					).Children(func() {
						ui.Text(app.T("pve.no_saved_ssh")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						GhostPillButton(app.T("pve.conn_mode_new_ssh"), app.TP("pve.conn_mode_new_ssh"), true, func() {
							uiSt.ConnMode.Set("new_ssh")
							d.SelectedScheme.Set("pve+ssh")
						})
					})
					return
				}
				ids := make([]string, len(opts))
				labelMap := make(map[string]string, len(opts))
				curSel := uiSt.SavedSSHID.Peek()
				found := false
				for i, o := range opts {
					ids[i] = o.ID
					labelMap[o.ID] = o.Label
					if o.ID == curSel {
						found = true
					}
				}
				if !found {
					uiSt.SavedSSHID.Set(opts[0].ID)
				}
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("pve.ssh_bookmark_lbl")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						ui.SelectNamed(uiSt.SavedSSHID, ids, func(id string) string {
							if lbl, ok := labelMap[id]; ok {
								return lbl
							}
							return id
						}).Style(s.Width(s.Fill))
					})
					renderPVESSHSubModeFields(app, uiSt)
				})

			case "new_ssh":
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Column().Style(s.Gap(4), s.Grow(3), s.Basis(0), s.MinWidth(0)).Children(func() {
							ui.Text(app.T("pve.ssh_host_ph")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(uiSt.SSHHost).Placeholder("192.168.1.10").Style(s.Width(s.Fill))
						})
						ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
							ui.Text("SSH Port").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(uiSt.SSHPort).Placeholder("22").Style(s.Width(s.Fill))
						})
					})
					ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
							ui.Text(app.T("pve.ssh_user_ph")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(uiSt.SSHUser).Placeholder("root").Style(s.Width(s.Fill))
						})
						ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
							ui.Text(app.T("pve.ssh_pass_ph")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(uiSt.SSHPass).Password(true).Placeholder(app.T("pve.pass_ph")).Style(s.Width(s.Fill))
						})
					})
					renderPVESSHSubModeFields(app, uiSt)
				})

			default: // "https"
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Column().Style(s.Gap(4), s.Grow(3), s.Basis(0), s.MinWidth(0)).Children(func() {
							ui.Text(app.T("pve.host_ph")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(uiSt.Host).Placeholder("192.168.1.10").Style(s.Width(s.Fill))
						})
						ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
							ui.Text("HTTPS Port").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(uiSt.Port).Placeholder("8006").Style(s.Width(s.Fill))
						})
					})
					renderPVEAPIAuthFields(app, uiSt)
					ui.Row().Style(s.Gap(10), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
							ui.Text("TLS SHA-256 Fingerprint (TOFU)").Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.TextInput(uiSt.FP).Placeholder("Optional hex SHA-256").Style(s.Width(s.Fill))
						})
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Padding(16, 0, 0, 0), s.Shrink(0)).Children(func() {
							ui.Checkbox(uiSt.Insecure, app.T("pve.skip_tls_verify"))
						})
					})
				})
			}
		})
	})
}

func renderPVESSHSubModeFields(app *AppState, uiSt *PVENewConnUIState) {
	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("pve.ssh_transport")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
			ui.SelectNamed(uiSt.SSHSubMode, []string{"tunnel", "pvesh"}, func(v string) string {
				if v == "pvesh" {
					return app.T("pve.mode_ssh_pvesh")
				}
				return app.T("pve.mode_ssh_tunnel")
			}).Style(s.Grow(1))
		})
		ui.Dynamic(func() {
			if uiSt.SSHSubMode.Get() == "tunnel" {
				renderPVEAPIAuthFields(app, uiSt)
			}
		})
	})
}

func renderPVEAPIAuthFields(app *AppState, uiSt *PVENewConnUIState) {
	ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.SelectNamed(uiSt.AuthMode, []string{"token", "password"}, func(v string) string {
				if v == "password" {
					return app.T("pve.auth_password")
				}
				return app.T("pve.auth_token")
			}).Style(s.Width(160))
		})
		ui.Dynamic(func() {
			if uiSt.AuthMode.Get() == "password" {
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.TextInput(uiSt.Username).Placeholder(app.T("pve.user_ph")).Style(s.Grow(1), s.Basis(0), s.MinWidth(0))
					ui.TextInput(uiSt.Password).Password(true).Placeholder(app.T("pve.pass_ph")).Style(s.Grow(1), s.Basis(0), s.MinWidth(0))
				})
			} else {
				ui.Row().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.TextInput(uiSt.TokenID).Placeholder(app.T("pve.token_id_ph")).Style(s.Grow(1), s.Basis(0), s.MinWidth(0))
					ui.TextInput(uiSt.TokenSecret).Password(true).Placeholder(app.T("pve.token_secret_ph")).Style(s.Grow(1), s.Basis(0), s.MinWidth(0))
				})
			}
		})
	})
}

// SyncPVENewConnIntoSnapshot synchronizes PVENewConnUIState into d's ConfigMap
// snapshot and returns (scheme, canonicalURI, boundSSHTab).
func (a *AppState) SyncPVENewConnIntoSnapshot(d *NewConnDialogState, snap protocol.ConfigMap) (string, string, *TabSession) {
	uiSt := a.ensurePVENewConnUI()
	mode := uiSt.ConnMode.Peek()
	auth := uiSt.AuthMode.Peek()
	subMode := uiSt.SSHSubMode.Peek()
	if subMode != "pvesh" {
		subMode = "tunnel"
	}

	var boundTab *TabSession
	switch mode {
	case "saved_ssh":
		selID := strings.TrimSpace(uiSt.SavedSSHID.Peek())
		opts := a.collectPVESSHOptions()
		var chosen *pveSSHOption
		for i := range opts {
			if opts[i].ID == selID {
				chosen = &opts[i]
				break
			}
		}
		if chosen == nil && len(opts) > 0 {
			chosen = &opts[0]
		}
		host, portStr, user := "", "22", ""
		sshBmID := ""
		if chosen != nil {
			host = chosen.Host
			portStr = strconv.Itoa(max(1, chosen.Port))
			user = chosen.User
			if strings.HasPrefix(chosen.ID, "tab:") {
				tabID := strings.TrimPrefix(chosen.ID, "tab:")
				for _, t := range a.Tabs.Peek() {
					if t != nil && t.ID == tabID {
						boundTab = t
						break
					}
				}
			} else {
				sshBmID = chosen.ID
			}
		}
		snap["host"] = host
		snap["port"] = portStr
		snap["user"] = user
		snap["ssh_bookmark"] = sshBmID
		snap["mode"] = subMode
		uri := BuildCanonicalPVEURIWithSSHBookmark(
			"ssh-"+subMode, auth, host, portStr,
			uiSt.TokenID.Peek(), uiSt.TokenSecret.Peek(),
			user, "", uiSt.FP.Peek(), true, sshBmID,
		)
		return "pve+ssh", uri, boundTab

	case "new_ssh":
		host := strings.TrimSpace(uiSt.SSHHost.Peek())
		portStr := strings.TrimSpace(uiSt.SSHPort.Peek())
		if portStr == "" {
			portStr = "22"
		}
		user := strings.TrimSpace(uiSt.SSHUser.Peek())
		pass := uiSt.SSHPass.Peek()
		snap["host"] = host
		snap["port"] = portStr
		snap["user"] = user
		if pass != "" {
			snap["password"] = pass
		}
		snap["mode"] = subMode
		uri := BuildCanonicalPVEURIWithSSHBookmark(
			"ssh-"+subMode, auth, host, portStr,
			uiSt.TokenID.Peek(), uiSt.TokenSecret.Peek(),
			user, pass, uiSt.FP.Peek(), true, "",
		)
		return "pve+ssh", uri, nil

	default: // "https"
		host := strings.TrimSpace(uiSt.Host.Peek())
		portStr := strings.TrimSpace(uiSt.Port.Peek())
		if portStr == "" {
			portStr = "8006"
		}
		snap["host"] = host
		snap["port"] = portStr
		snap["token_id"] = strings.TrimSpace(uiSt.TokenID.Peek())
		snap["token_secret"] = strings.TrimSpace(uiSt.TokenSecret.Peek())
		snap["user"] = strings.TrimSpace(uiSt.Username.Peek())
		snap["password"] = uiSt.Password.Peek()
		snap["fp"] = strings.TrimSpace(uiSt.FP.Peek())
		snap["insecure"] = uiSt.Insecure.Peek()
		uri := BuildCanonicalPVEURIWithSSHBookmark(
			"https", auth, host, portStr,
			uiSt.TokenID.Peek(), uiSt.TokenSecret.Peek(),
			uiSt.Username.Peek(), uiSt.Password.Peek(),
			uiSt.FP.Peek(), uiSt.Insecure.Peek(), "",
		)
		return "pve", uri, nil
	}
}

// LoadPVEBookmarkIntoDialog populates PVENewConnUIState when editing an existing PVE bookmark.
func (a *AppState) LoadPVEBookmarkIntoDialog(bm Bookmark) bool {
	parsed, err := pve.ParseURI(bm.URI)
	if err != nil {
		return false
	}
	a.resetPVENewConnUI()
	uiSt := a.ensurePVENewConnUI()
	if parsed.Scheme == "pve+ssh" {
		if parsed.SSHMode == "pvesh" {
			uiSt.SSHSubMode.Set("pvesh")
		} else {
			uiSt.SSHSubMode.Set("tunnel")
		}
		if parsed.SSHBookmarkID != "" {
			uiSt.ConnMode.Set("saved_ssh")
			uiSt.SavedSSHID.Set(parsed.SSHBookmarkID)
		} else {
			uiSt.ConnMode.Set("new_ssh")
			uiSt.SSHHost.Set(parsed.Host)
			uiSt.SSHPort.Set(strconv.Itoa(parsed.Port))
			uiSt.SSHUser.Set(parsed.Username)
			uiSt.SSHPass.Set(parsed.Password)
		}
		if parsed.TokenID != "" {
			uiSt.AuthMode.Set("token")
			uiSt.TokenID.Set(parsed.TokenID)
			uiSt.TokenSecret.Set(parsed.TokenSecret)
		}
	} else {
		uiSt.ConnMode.Set("https")
		uiSt.Host.Set(parsed.Host)
		uiSt.Port.Set(strconv.Itoa(parsed.Port))
		if parsed.TokenID != "" {
			uiSt.AuthMode.Set("token")
			uiSt.TokenID.Set(parsed.TokenID)
			uiSt.TokenSecret.Set(parsed.TokenSecret)
		} else {
			uiSt.AuthMode.Set("password")
			uiSt.Username.Set(parsed.Username)
			uiSt.Password.Set(parsed.Password)
		}
		uiSt.FP.Set(parsed.PinnedFingerprintSHA256)
		uiSt.Insecure.Set(parsed.InsecureSkipVerify)
	}
	return true
}

// IsPVEScheme reports whether rawURI targets a Proxmox VE endpoint.
func IsPVEScheme(rawURI string) bool {
	sch := ExtractURIScheme(rawURI)
	return sch == "pve" || sch == "proxmox" || sch == "pve+ssh" || sch == "proxmox+ssh"
}

// BuildCanonicalPVEURI constructs a clean pve:// or pve+ssh:// URI suitable for Vault bookmarks.
func BuildCanonicalPVEURI(mode, auth, host, portStr, tokenID, tokenSecret, user, pass, fp string, insecure bool) string {
	return BuildCanonicalPVEURIWithSSHBookmark(mode, auth, host, portStr, tokenID, tokenSecret, user, pass, fp, insecure, "")
}

// BuildCanonicalPVEURIWithSSHBookmark constructs a canonical pve:// or pve+ssh:// URI
// with optional ssh_bookmark reference for saved SSH connections.
func BuildCanonicalPVEURIWithSSHBookmark(mode, auth, host, portStr, tokenID, tokenSecret, user, pass, fp string, insecure bool, sshBookmarkID string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	port, _ := strconv.Atoi(strings.TrimSpace(portStr))
	scheme := "pve"
	if mode == "ssh-pvesh" || mode == "ssh-tunnel" {
		scheme = "pve+ssh"
		if port <= 0 {
			port = 22
		}
	} else if port <= 0 {
		port = 8006
	}

	hostPort := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostPort = "[" + host + "]"
	}
	hostPort = fmt.Sprintf("%s:%d", hostPort, port)

	var userInfo string
	q := url.Values{}
	if scheme == "pve" {
		if auth == "password" && strings.TrimSpace(user) != "" {
			userInfo = url.QueryEscape(strings.TrimSpace(user))
			if pass != "" {
				userInfo += ":" + url.QueryEscape(pass)
			}
		} else if strings.TrimSpace(tokenID) != "" {
			userInfo = url.QueryEscape(strings.TrimSpace(tokenID))
			if strings.TrimSpace(tokenSecret) != "" {
				userInfo += ":" + url.QueryEscape(strings.TrimSpace(tokenSecret))
			}
		}
	} else {
		if strings.TrimSpace(user) != "" {
			userInfo = url.QueryEscape(strings.TrimSpace(user))
			if pass != "" {
				userInfo += ":" + url.QueryEscape(pass)
			}
		}
		if strings.TrimSpace(tokenID) != "" {
			q.Set("token_id", strings.TrimSpace(tokenID))
		}
		if strings.TrimSpace(tokenSecret) != "" {
			q.Set("token_secret", strings.TrimSpace(tokenSecret))
		}
		if strings.TrimSpace(sshBookmarkID) != "" {
			q.Set("ssh_bookmark", strings.TrimSpace(sshBookmarkID))
		}
	}

	if fpNorm := pve.NormalizeFingerprint(fp); fpNorm != "" {
		q.Set("fp", fpNorm)
	}
	if insecure {
		q.Set("insecure", "1")
	}
	if mode == "ssh-pvesh" {
		q.Set("mode", "pvesh")
	} else if mode == "ssh-tunnel" {
		q.Set("mode", "tunnel")
	}

	uri := scheme + "://"
	if userInfo != "" {
		uri += userInfo + "@"
	}
	uri += hostPort
	if enc := q.Encode(); enc != "" {
		uri += "?" + enc
	}
	return uri
}

// ResolveOrDialSSHForPVE locates an existing active SSH session matching parsed
// (or its referenced ssh_bookmark), or dials a dedicated background SSH session
// so saved pve+ssh:// bookmarks connect in a single click.
// The second return value (owned) is true when the caller owns the SSHSession
// and must close it when disconnecting.
func (a *AppState) ResolveOrDialSSHForPVE(ctx context.Context, parsed pve.ParsedURI) (*protocol.SSHSession, bool, error) {
	if a == nil {
		return nil, false, errors.New("pve: app state unavailable")
	}

	// 1. Resolve referenced Vault SSH bookmark URI if provided.
	var targetSSHURI string
	if parsed.SSHBookmarkID != "" {
		for _, bm := range a.Bookmarks.Peek() {
			if bm.ID == parsed.SSHBookmarkID && ExtractURIScheme(bm.URI) == "ssh" {
				targetSSHURI = bm.URI
				break
			}
		}
	}

	// 2. Check if an active SSH tab already matches targetSSHURI or host:port.
	for _, t := range a.Tabs.Peek() {
		if t == nil || t.Kind != TabKindSession {
			continue
		}
		sshSess, ok := t.Session().(*protocol.SSHSession)
		if !ok || sshSess == nil {
			continue
		}
		if targetSSHURI != "" && strings.EqualFold(strings.TrimSpace(t.RawURI), strings.TrimSpace(targetSSHURI)) {
			return sshSess, false, nil
		}
		if parsed.Host != "" {
			if _, pCfg, err := protocol.ParseURI(t.RawURI); err == nil {
				if strings.EqualFold(pCfg.String("host"), parsed.Host) {
					return sshSess, false, nil
				}
			}
		}
	}

	// 3. Dial a fresh background SSH session using targetSSHURI or inline pve+ssh:// host/user/pass.
	if targetSSHURI == "" {
		if parsed.Host == "" {
			return nil, false, errors.New("pve: no SSH host or saved SSH bookmark available")
		}
		port := parsed.Port
		if port <= 0 {
			port = 22
		}
		u := url.URL{
			Scheme: "ssh",
			Host:   fmt.Sprintf("%s:%d", parsed.Host, port),
		}
		if parsed.Username != "" {
			if parsed.Password != "" {
				u.User = url.UserPassword(parsed.Username, parsed.Password)
			} else {
				u.User = url.User(parsed.Username)
			}
		}
		targetSSHURI = u.String()
	}

	if a.Registry == nil {
		return nil, false, errors.New("pve: protocol registry unavailable")
	}
	sess, err := a.Registry.OpenURI(ctx, targetSSHURI)
	if err != nil {
		return nil, false, fmt.Errorf("pve: auto-dial SSH failed: %w", err)
	}
	sshSess, ok := sess.(*protocol.SSHSession)
	if !ok {
		_ = sess.Close()
		return nil, false, errors.New("pve: dialed session is not SSH")
	}
	return sshSess, true, nil
}

// SavePVEStudioAsBookmark saves or updates the current PVE Studio connection in the Vault bookmarks list.
func (a *AppState) SavePVEStudioAsBookmark(st *PVEStudioState) (Bookmark, error) {
	if a == nil || st == nil {
		return Bookmark{}, errors.New("pve: studio state unavailable")
	}
	host := strings.TrimSpace(st.Host.Peek())
	if host == "" {
		return Bookmark{}, errors.New("pve: host is required to save bookmark")
	}
	uri := BuildCanonicalPVEURIWithSSHBookmark(
		st.TransportMode.Peek(),
		st.AuthMode.Peek(),
		host,
		st.Port.Peek(),
		st.TokenID.Peek(),
		st.TokenSecret.Peek(),
		st.Username.Peek(),
		st.Password.Peek(),
		st.PinnedFP.Peek(),
		st.InsecureSkipVerify.Peek(),
		st.SSHBookmarkID.Peek(),
	)
	if uri == "" {
		return Bookmark{}, errors.New("pve: invalid connection parameters")
	}

	name := "PVE · " + host
	bms := a.Bookmarks.Peek()
	next := make([]Bookmark, 0, len(bms)+1)
	updated := false
	var saved Bookmark
	for _, bm := range bms {
		if IsPVEScheme(bm.URI) {
			if p, err := pve.ParseURI(bm.URI); err == nil && strings.EqualFold(p.Host, host) {
				bm.URI = uri
				bm.BadgeHex = "#f97316"
				bm.Group = "Virtualization"
				saved = bm
				updated = true
			}
		}
		next = append(next, bm)
	}
	if !updated {
		saved = Bookmark{
			ID:          fmt.Sprintf("bm-pve-%d", time.Now().UnixNano()),
			Name:        name,
			Group:       "Virtualization",
			URI:         uri,
			BadgeHex:    "#f97316",
			DefaultMode: ViewModeVT,
		}
		next = append(next, saved)
	}
	a.Bookmarks.Set(next)
	_ = a.SaveVault()
	st.TargetURI.Set(uri)
	st.StatusText.Set(a.TP("pve.bookmark_saved") + " (" + saved.Name + ")")
	return saved, nil
}

// ProbeTabPVEAsync checks in the background whether a freshly connected Linux SSH tab
// is a Proxmox VE host (/usr/bin/pvesh + /etc/pve). If detected, it populates
// tab.DetectedPVEVersion so the active SSH tab surfaces a one-click PVE entry.
func (a *AppState) ProbeTabPVEAsync(tab *TabSession, sshSess *protocol.SSHSession) {
	if a == nil || tab == nil || sshSess == nil || tab.DetectedPVEVersion == nil {
		return
	}
	// Proxmox VE only runs on Debian Linux; never emit POSIX probe commands to Windows or macOS SSH hosts.
	if osHint := strings.ToLower(strings.TrimSpace(sshSess.DetectedServerOS())); osHint == "windows" || osHint == "darwin" {
		return
	}
	if tabOS := strings.ToLower(strings.TrimSpace(PeekTabTargetOS(tab))); tabOS == "windows" || tabOS == "darwin" {
		return
	}
	gen := tab.connGen.Load()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		ok, rawVer := pve.DetectPVEOverSSH(ctx, sshSess.ExecCommand)
		if !ok {
			return
		}
		shortVer := parseShortPVEVersion(rawVer)
		a.PostUI(func() {
			if tab.connGen.Load() != gen {
				return
			}
			tab.DetectedPVEVersion.Set(shortVer)
		})
	}()
}

// parseShortPVEVersion extracts "8.3.2" from "pve-manager/8.3.2/3e76eec21c4a14a7".
func parseShortPVEVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(s), "pve-manager/") {
		parts := strings.Split(s, "/")
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			return strings.TrimSpace(parts[1])
		}
	}
	if s == "" || s == "pve-detected" {
		return "PVE"
	}
	if len(s) > 16 {
		return s[:16]
	}
	return s
}
