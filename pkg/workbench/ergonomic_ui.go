/**
 * @file ergonomic_ui.go
 * @brief ISO 9241-115:2024 human-centered interaction primitives: progressive-disclosure info popovers
 *        (eliminating permanent distracting text walls), 1-click/Esc clearable search & text inputs,
 *        viewport-safe zero-overflow modal sizing, and smart CLI/URI connection omnibox parser.
 * @ingroup workbench
 */
package workbench

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

// InfoHelpPopover renders an unobtrusive 18x18 `?`/`i` vector icon button implementing ISO 9241-115:2024
// progressive disclosure: contextual background explanations remain out of the operator's primary visual field
// until hovered (tooltip) or clicked (bounded popover card).
func InfoHelpPopover(app *AppState, helpTextFn func() string) ui.Element {
	openSig := ui.NewSignal(false)
	btn := ui.ButtonBase().
		Label("Info").
		Tooltip(func() string {
			if helpTextFn == nil {
				return ""
			}
			return helpTextFn()
		}).
		OnClick(func() {
			openSig.Update(func(v bool) bool { return !v })
		}).
		Style(
			s.Width(18),
			s.Height(18),
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Radius(9),
			s.TextColor(s.Palette.TextMuted),
			s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Accent)),
			s.Cursor(s.CursorPointer),
			s.Shrink(0),
		).
		Children(func() {
			ui.Icon(IconInfo).Style(s.Width(12), s.Height(12))
		})

	ui.Popover(btn, openSig, func(panel ui.Element) {
		panel.Style(
			s.MaxWidth(320),
			s.Padding(10, 12),
			s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.BorderStrong),
			s.Shadow(s.BoxShadow{Y: 8, Blur: 24, Color: s.RGBA(0, 0, 0, 0.35)}),
		)
		ui.Column().Style(s.Gap(6), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
			if app != nil {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return app.T("ui.more_info") }).
						Style(s.FontSize(11), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Accent))
					GhostIconButton(IconClose, app.TP("about.close"), false, func() {
						openSig.Set(false)
					})
				})
			}
			ui.Text(func() string {
				if helpTextFn == nil {
					return ""
				}
				return helpTextFn()
			}).Style(s.FontSize(11), s.TextColor(s.Palette.Text), s.Width(s.Fill))
		})
	})
	return btn
}

// ErgonomicSearchInput renders a low-friction search/filter input with a leading search icon,
// keyboard `Escape`-to-clear and `Enter`-to-submit bindings, and an automatic 1-click `×` clear button
// whenever text is non-empty (ISO 9241-115:2024 user-system interaction & input error recovery).
func ErgonomicSearchInput(
	app *AppState,
	querySig *ui.Signal[string],
	placeholderFn func() string,
	onSubmit func(),
	trailingExtra func(),
) ui.Element {
	return ui.Row().Style(
		s.Gap(4),
		s.Align(s.Center),
		s.Width(s.Fill),
		s.MinWidth(0),
	).Children(func() {
		ui.Row().Style(
			s.Grow(1),
			s.Basis(0),
			s.MinWidth(0),
			s.Height(26),
			s.Padding(0, 4, 0, 7),
			s.Gap(5),
			s.Align(s.Center),
			s.Radius(5),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Icon(IconSearch).Style(s.Width(11.5), s.Height(11.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
			inp := ui.TextInput(querySig).
				Placeholder(func() string {
					if placeholderFn == nil {
						return ""
					}
					return placeholderFn()
				}).
				OnTextKey(func(tk ui.TextKey) bool {
					if tk.Key == ui.KeyEscape && querySig.Peek() != "" {
						tk.SetText("")
						querySig.Set("")
						return true
					}
					return false
				})
			if onSubmit != nil {
				inp.OnSubmit(onSubmit)
			}
			inp.Style(
				s.Grow(1),
				s.Basis(0),
				s.MinWidth(0),
				s.FontSize(11),
				s.BorderWidth(0),
				s.Background(s.Transparent),
				s.Padding(0),
			)
			ui.Show(func() bool { return querySig.Get() != "" }, func() {
				clearTip := "Clear (Esc)"
				if app != nil {
					clearTip = app.TP("filer.clear_filter")
				}
				GhostIconButton(IconClose, clearTip, false, func() {
					querySig.Set("")
				})
			})
		})

		if trailingExtra != nil {
			trailingExtra()
		}
	})
}

// PasswordInputOptions customizes a password/secret input field rendered with an inline right-side Show/Hide eye toggle.
type PasswordInputOptions struct {
	Placeholder string
	Font        string
	FontSize    float32
	Height      float32
	AutoFocus   bool
	RevealSig   *ui.Signal[bool]
	OnChange    func()
	OnSubmit    func()
	OuterStyle  []s.Attr
}

// PasswordInputWithEye renders a password/token/PIN edit box with a sleek open/closed eye toggle button
// (`IconEyeOff` / `IconEye`) embedded inside the right edge of the input border.
func PasswordInputWithEye(app *AppState, sig *ui.Signal[string], opts PasswordInputOptions) ui.Element {
	revealSig := opts.RevealSig
	if revealSig == nil {
		revealSig = ui.NewSignal(false)
	}
	h := opts.Height
	if h <= 0 {
		h = 28
	}
	fs := opts.FontSize
	if fs <= 0 {
		fs = 11
	}

	boxAttrs := []s.Attr{
		s.Height(h),
		s.Padding(0, 3, 0, 8),
		s.Gap(3),
		s.Align(s.Center),
		s.Radius(4),
		s.Background(s.Palette.Background),
		s.BorderWidth(1),
		s.BorderColor(s.Palette.Border),
		s.FocusWithin(s.BorderColor(s.Palette.Accent)),
		s.MinWidth(0),
	}
	boxAttrs = append(boxAttrs, opts.OuterStyle...)

	return ui.Row().Style(boxAttrs...).Children(func() {
		inp := ui.TextInput(sig).Password(func() bool { return !revealSig.Get() })
		if opts.Placeholder != "" {
			inp.Placeholder(opts.Placeholder)
		}
		if opts.OnChange != nil {
			inp.OnChange(opts.OnChange)
		}
		if opts.OnSubmit != nil {
			inp.OnSubmit(opts.OnSubmit)
		}
		inAttrs := []s.Attr{
			s.Grow(1),
			s.Basis(0),
			s.MinWidth(0),
			s.FontSize(fs),
			s.BorderWidth(0),
			s.Background(s.Transparent),
			s.Padding(0),
		}
		if opts.Font != "" {
			inAttrs = append(inAttrs, s.Font(opts.Font))
		}
		inp.Style(inAttrs...)
		inp.FocusRing(false)
		if opts.AutoFocus {
			inp.Focus()
		}

		tip := "Show / Hide Password"
		if app != nil {
			tip = app.TP("pw.toggle_eye")
		}
		ui.Dynamic(func() {
			reveal := revealSig.Get()
			ic := IconEyeOff
			if reveal {
				ic = IconEye
			}
			ui.ButtonBase().
				Label(tip).
				Tooltip(tip).
				OnClick(func() {
					revealSig.Update(func(v bool) bool { return !v })
				}).
				Style(
					s.Width(21),
					s.Height(max(18, h-6)),
					s.Align(s.Center),
					s.Justify(s.Center),
					s.Radius(3),
					s.TextColor(func() s.Color {
						if reveal {
							return s.Palette.Accent
						}
						return s.Palette.TextMuted
					}()),
					s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
					s.Cursor(s.CursorPointer),
					s.Shrink(0),
				).
				Children(func() {
					ui.Icon(ic).Style(s.Width(12), s.Height(12))
				})
		})
	})
}

// SmartConnectionSpec holds connection parameters extracted from a pasted CLI command, URI, or endpoint shorthand.
type SmartConnectionSpec struct {
	Driver     string // e.g. "ssh", "sftp", "ftp", "rdp", "vnc", "mydesk", "telnet", "raw-tcp", "raw-udp", "serial"
	Scheme     string // e.g. "ssh", "sftp", "rdp", "vnc", "mydesk", "telnet", "tcp", "udp", "serial"
	Host       string
	Port       int
	User       string
	Password   string
	KeyPath    string
	JumpHost   string
	RemotePath string
	DeviceID   string
}

func tokenizeCLIRespectingQuotes(raw string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func splitHostAndOptionalPort(raw string) (host string, port int) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0
	}
	if strings.HasPrefix(s, "[") {
		if h, pStr, err := net.SplitHostPort(s); err == nil {
			p, _ := strconv.Atoi(pStr)
			return h, p
		}
		return strings.Trim(s, "[]"), 0
	}
	if strings.Count(s, ":") == 1 {
		if h, pStr, err := net.SplitHostPort(s); err == nil {
			if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
				return h, p
			}
		}
	}
	return s, 0
}

func isConnectableHostToken(h string) bool {
	if h == "" || strings.ContainsAny(h, " \t/\\") {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	return strings.Contains(h, ".") && len(h) >= 4
}

// ParseSmartConnectionInput parses pasted `ssh ...` / `sftp ...` CLI commands, `scheme://...` URIs,
// `user@host:port` shorthands, IPv4/IPv6 `host:port`, or 9-digit MyDesk Device IDs into a SmartConnectionSpec.
// Plain single-word search queries (like `"prod"` or `"nginx"`) return `(_, false)` so search filtering is unaffected.
func ParseSmartConnectionInput(raw string) (SmartConnectionSpec, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return SmartConnectionSpec{}, false
	}

	// 1. Numeric 9-10 digit MyDesk Device ID (e.g. "123 456 789" or "123-456-789")
	digitsOnly := strings.NewReplacer(" ", "", "-", "").Replace(trimmed)
	if len(digitsOnly) >= 9 && len(digitsOnly) <= 11 {
		allDigits := true
		for i := 0; i < len(digitsOnly); i++ {
			if digitsOnly[i] < '0' || digitsOnly[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return SmartConnectionSpec{
				Driver:   "mydesk",
				Scheme:   "mydesk",
				DeviceID: digitsOnly,
			}, true
		}
	}

	// 2. Full `adb ...`, `hdc ...`, `ssh ...`, or `sftp ...` CLI command line
	tokens := tokenizeCLIRespectingQuotes(trimmed)
	if len(tokens) == 1 {
		c0 := strings.ToLower(tokens[0])
		if c0 == "adb" || c0 == "adb.exe" {
			return SmartConnectionSpec{Driver: "adb", Scheme: "adb", Host: "usb"}, true
		}
		if c0 == "hdc" || c0 == "hdc.exe" {
			return SmartConnectionSpec{Driver: "hdc", Scheme: "hdc", Host: "usb"}, true
		}
	}
	if len(tokens) >= 2 {
		c0 := strings.ToLower(tokens[0])
		if c0 == "adb" || c0 == "adb.exe" {
			if strings.EqualFold(tokens[1], "shell") || strings.EqualFold(tokens[1], "usb") || tokens[1] == "-d" {
				return SmartConnectionSpec{Driver: "adb", Scheme: "adb", Host: "usb"}, true
			}
			if tokens[1] == "-s" && len(tokens) >= 3 {
				return SmartConnectionSpec{Driver: "adb", Scheme: "adb", Host: tokens[2]}, true
			}
		}
		if c0 == "hdc" || c0 == "hdc.exe" {
			if strings.EqualFold(tokens[1], "shell") || strings.EqualFold(tokens[1], "usb") {
				return SmartConnectionSpec{Driver: "hdc", Scheme: "hdc", Host: "usb"}, true
			}
			if tokens[1] == "-t" && len(tokens) >= 3 {
				return SmartConnectionSpec{Driver: "hdc", Scheme: "hdc", Host: tokens[2]}, true
			}
		}
		cmd0 := strings.ToLower(tokens[0])
		if (cmd0 == "hdc" || cmd0 == "hdc.exe") && len(tokens) >= 3 && strings.EqualFold(tokens[1], "tconn") {
			h, p := splitHostAndOptionalPort(tokens[2])
			if h != "" {
				if p <= 0 {
					p = 55555
				}
				return SmartConnectionSpec{
					Driver: "hdc",
					Scheme: "hdc+tcp",
					Host:   h,
					Port:   p,
				}, true
			}
		}
		if (cmd0 == "adb" || cmd0 == "adb.exe") && len(tokens) >= 3 && strings.EqualFold(tokens[1], "connect") {
			h, p := splitHostAndOptionalPort(tokens[2])
			if h != "" {
				if p <= 0 {
					p = 5555
				}
				return SmartConnectionSpec{
					Driver: "adb",
					Scheme: "adb+tcp",
					Host:   h,
					Port:   p,
				}, true
			}
		}
		if cmd0 == "ssh" || cmd0 == "ssh.exe" || cmd0 == "sftp" || cmd0 == "sftp.exe" {
			spec := SmartConnectionSpec{
				Driver: "ssh",
				Scheme: "ssh",
				Port:   22,
			}
			if strings.HasPrefix(cmd0, "sftp") {
				spec.Driver = "sftp"
				spec.Scheme = "sftp"
			}
			for i := 1; i < len(tokens); i++ {
				tk := tokens[i]
				switch {
				case (tk == "-p" || tk == "-P") && i+1 < len(tokens):
					i++
					if p, err := strconv.Atoi(tokens[i]); err == nil && p > 0 && p <= 65535 {
						spec.Port = p
					}
				case strings.HasPrefix(tk, "-p") && len(tk) > 2:
					if p, err := strconv.Atoi(tk[2:]); err == nil && p > 0 && p <= 65535 {
						spec.Port = p
					}
				case tk == "-l" && i+1 < len(tokens):
					i++
					spec.User = tokens[i]
				case tk == "-i" && i+1 < len(tokens):
					i++
					spec.KeyPath = tokens[i]
				case tk == "-J" && i+1 < len(tokens):
					i++
					spec.JumpHost = tokens[i]
				case (tk == "-o" || tk == "-L" || tk == "-R" || tk == "-D" || tk == "-b" || tk == "-c" || tk == "-m" || tk == "-F") && i+1 < len(tokens):
					i++
				case strings.HasPrefix(tk, "-"):
					// Ignore boolean flags like -A, -v, -N, -T, -4, -6
				default:
					if spec.Host != "" {
						continue
					}
					target := tk
					if at := strings.LastIndexByte(target, '@'); at > 0 {
						spec.User = target[:at]
						target = target[at+1:]
					}
					// Handle `sftp user@host:/remote/dir`
					if spec.Driver == "sftp" && !strings.HasPrefix(target, "[") {
						if colon := strings.IndexByte(target, ':'); colon > 0 {
							rem := target[colon+1:]
							if strings.HasPrefix(rem, "/") || strings.HasPrefix(rem, "~") {
								spec.RemotePath = rem
								target = target[:colon]
							}
						}
					}
					h, p := splitHostAndOptionalPort(target)
					spec.Host = h
					if p > 0 {
						spec.Port = p
					}
				}
			}
			if spec.Host != "" {
				return spec, true
			}
		}
	}

	// 3. Explicit Protocol URI (`ssh://`, `sftp://`, `ftp://`, `rdp://`, `vnc://`, `mydesk://`, `telnet://`, `tcp://`, `udp://`, `serial://`)
	if strings.Contains(trimmed, "://") && !strings.ContainsAny(trimmed, " \t") {
		if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" {
			sc := strings.ToLower(u.Scheme)
			spec := SmartConnectionSpec{Scheme: sc}
			if u.User != nil {
				spec.User = u.User.Username()
				if pw, ok := u.User.Password(); ok {
					spec.Password = pw
				}
			}
			spec.Host = u.Hostname()
			if pStr := u.Port(); pStr != "" {
				if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 && p <= 65535 {
					spec.Port = p
				}
			}
			if u.Path != "" && u.Path != "/" {
				spec.RemotePath = u.Path
			}
			switch sc {
			case "ssh":
				spec.Driver = "ssh"
				if spec.Port == 0 {
					spec.Port = 22
				}
			case "sftp":
				spec.Driver = "sftp"
				if spec.Port == 0 {
					spec.Port = 22
				}
			case "ftp", "ftps":
				spec.Driver = "ftp"
				if spec.Port == 0 {
					spec.Port = 21
				}
			case "rdp":
				spec.Driver = "rdp"
				if spec.Port == 0 {
					spec.Port = 3389
				}
			case "vnc":
				spec.Driver = "vnc"
				if spec.Port == 0 {
					spec.Port = 5900
				}
			case "mydesk":
				spec.Driver = "mydesk"
				if spec.Port == 0 && net.ParseIP(spec.Host) == nil && !strings.Contains(spec.Host, ".") {
					spec.DeviceID = spec.Host
					spec.Host = ""
				}
			case "telnet":
				spec.Driver = "telnet"
				if spec.Port == 0 {
					spec.Port = 23
				}
			case "tcp":
				spec.Driver = "raw-tcp"
			case "udp":
				spec.Driver = "raw-udp"
			case "serial":
				spec.Driver = "serial"
			case "adb", "adb+tcp", "adb+tls", "adb+ssh":
				spec.Driver = "adb"
			case "hdc", "hdc+tcp", "hdc+ssh":
				spec.Driver = "hdc"
			case "k8s", "k8s+ssh":
				spec.Driver = "k8s"
			case "ipmi", "redfish", "redfish+ssh":
				spec.Driver = "ipmi"
			default:
				return SmartConnectionSpec{}, false
			}
			if spec.Host != "" || spec.DeviceID != "" || spec.RemotePath != "" {
				return spec, true
			}
		}
	}

	// 4. Shorthand `user@host[:port]` or `host:port` or bare IP address
	if !strings.ContainsAny(trimmed, " \t/\\") {
		hasAt := strings.LastIndexByte(trimmed, '@')
		target := trimmed
		user := ""
		if hasAt > 0 {
			user = trimmed[:hasAt]
			target = trimmed[hasAt+1:]
		}
		h, p := splitHostAndOptionalPort(target)
		if h != "" && (hasAt > 0 || p > 0 || net.ParseIP(h) != nil) && isConnectableHostToken(h) {
			if p == 0 {
				p = 22
			}
			drv := "ssh"
			sc := "ssh"
			if user == "" && p == 3389 {
				drv, sc = "rdp", "rdp"
			} else if user == "" && (p == 5900 || p == 5901) {
				drv, sc = "vnc", "vnc"
			} else if user == "" && p == 23 {
				drv, sc = "telnet", "telnet"
			} else if user == "" && p == 5555 {
				drv, sc = "adb", "adb+tcp"
			} else if user == "" && p == 55555 {
				drv, sc = "hdc", "hdc+tcp"
			} else if user == "" && p == 6443 {
				drv, sc = "k8s", "k8s"
			} else if p == 623 {
				drv, sc = "ipmi", "ipmi"
			}
			return SmartConnectionSpec{
				Driver: drv,
				Scheme: sc,
				Host:   h,
				Port:   p,
				User:   user,
			}, true
		}
	}

	return SmartConnectionSpec{}, false
}

// ApplySmartConnectionToDraft populates `NewConnDialogState` fields from a parsed SmartConnectionSpec.
func ApplySmartConnectionToDraft(d *NewConnDialogState, raw string) bool {
	if d == nil || d.Reg == nil {
		return false
	}
	spec, ok := ParseSmartConnectionInput(raw)
	if !ok {
		return false
	}
	if _, exists := d.Reg.DriverByName(spec.Driver); !exists {
		return false
	}
	fam := FamilyForDriver(spec.Driver)
	d.SelectedCategory.Set(string(fam))
	d.SelectedDriver.Set(spec.Driver)
	d.SelectedScheme.Set(spec.Scheme)
	caps := CapabilitiesForDriver(spec.Driver, spec.Scheme)
	d.InitialView.Set(string(caps.DefaultView))
	d.ValidationErr.Set("")

	if spec.Driver == "ipmi" && d.App != nil {
		st := d.App.ensureIPMINewConnUI()
		st.Host.Set(spec.Host)
		if spec.User != "" {
			st.Username.Set(spec.User)
		}
		if spec.Scheme == "ipmi" {
			st.ConnMode.Set("sol")
			if spec.Port > 0 {
				st.IPMIPort.Set(strconv.Itoa(spec.Port))
			}
		} else if spec.Scheme == "redfish+ssh" {
			st.ConnMode.Set("ssh")
			st.SSHSourceMode.Set("custom")
			st.SSHHost.Set(spec.Host)
		} else {
			st.ConnMode.Set("bmc")
			if spec.Port > 0 {
				st.RedfishPort.Set(strconv.Itoa(spec.Port))
			}
		}
	}
	if spec.Driver == "k8s" && d.App != nil {
		st := d.App.ensureK8sNewConnUI()
		if spec.Scheme == "k8s+ssh" {
			st.ConnMode.Set("ssh")
			st.SSHSourceMode.Set("custom")
			st.SSHHost.Set(spec.Host)
			if spec.Port > 0 {
				st.SSHPort.Set(strconv.Itoa(spec.Port))
			}
		} else {
			st.ConnMode.Set("token")
			st.Host.Set(spec.Host)
			if spec.Port > 0 {
				st.Port.Set(strconv.Itoa(spec.Port))
			}
		}
	}
	if spec.Driver == "hdc" && d.App != nil {
		st := d.App.ensureHDCNewConnUI()
		switch spec.Scheme {
		case "hdc+tcp":
			st.TransportMode.Set("direct")
			st.DirectHost.Set(spec.Host)
			if spec.Port > 0 {
				st.DirectPort.Set(strconv.Itoa(spec.Port))
			}
		case "hdc+ssh":
			st.TransportMode.Set("ssh")
			st.SSHSourceMode.Set("custom")
			st.SSHHost.Set(spec.Host)
			if spec.Port > 0 {
				st.SSHPort.Set(strconv.Itoa(spec.Port))
			}
			if spec.User != "" {
				st.SSHUser.Set(spec.User)
			}
		default:
			st.TransportMode.Set("server")
			if spec.Host != "" && spec.Host != "localhost" && spec.Host != "127.0.0.1" && !strings.EqualFold(spec.Host, "usb") {
				st.SelectedKey.Set(spec.Host)
			} else {
				st.SelectedKey.Set("")
			}
		}
	}
	if spec.Driver == "adb" && d.App != nil {
		st := d.App.ensureADBNewConnUI()
		switch spec.Scheme {
		case "adb+tcp", "adb+tls":
			st.TransportMode.Set("direct")
			st.DirectUseTLS.Set(spec.Scheme == "adb+tls")
			st.DirectHost.Set(spec.Host)
			if spec.Port > 0 {
				st.DirectPort.Set(strconv.Itoa(spec.Port))
			}
		case "adb+ssh":
			st.TransportMode.Set("ssh")
			st.SSHSourceMode.Set("custom")
			st.SSHHost.Set(spec.Host)
			if spec.Port > 0 {
				st.SSHPort.Set(strconv.Itoa(spec.Port))
			}
			if spec.User != "" {
				st.SSHUser.Set(spec.User)
			}
		default:
			st.TransportMode.Set("daemon")
			if spec.Host != "" && spec.Host != "localhost" && spec.Host != "127.0.0.1" && !strings.EqualFold(spec.Host, "usb") {
				st.SelectedSerial.Set(spec.Host)
			} else {
				st.SelectedSerial.Set("")
			}
		}
	}
	ns := spec.Driver
	if spec.Host != "" {
		d.strSig(ns, "host").Set(spec.Host)
	}
	if spec.Port > 0 {
		d.strSig(ns, "port").Set(strconv.Itoa(spec.Port))
	}
	if spec.User != "" {
		d.strSig(ns, "user").Set(spec.User)
	}
	if spec.Password != "" {
		d.strSig(ns, "password").Set(spec.Password)
	}
	if spec.KeyPath != "" {
		d.strSig(ns, "key_path").Set(spec.KeyPath)
		if ns == "ssh" {
			d.strSig(ns, "auth_method").Set("publickey")
		}
	}
	if spec.JumpHost != "" && ns == "ssh" {
		d.strSig(ns, "jump_host").Set(spec.JumpHost)
		if d.RouteMode != nil && d.RouteSSHJumpSpec != nil {
			d.RouteMode.Set(RouteModeSSHJump)
			d.RouteSSHJumpSpec.Set(spec.JumpHost)
		}
	}
	if spec.RemotePath != "" {
		d.strSig(ns, "path").Set(spec.RemotePath)
	}
	if spec.DeviceID != "" && ns == "mydesk" {
		d.strSig(ns, "device_id").Set(spec.DeviceID)
	}
	if strings.TrimSpace(d.SessionTitle.Peek()) == "" {
		switch {
		case spec.User != "" && spec.Host != "":
			d.SessionTitle.Set(fmt.Sprintf("%s@%s", spec.User, spec.Host))
		case spec.Host != "":
			d.SessionTitle.Set(spec.Host)
		case spec.DeviceID != "":
			d.SessionTitle.Set("MyDesk " + spec.DeviceID)
		}
	}
	return true
}

// QuickConnectFromOmnibox parses `raw` and immediately opens a live protocol session tab (or opens a single matching bookmark).
func (a *AppState) QuickConnectFromOmnibox(raw string) bool {
	if a == nil {
		return false
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	if a.DraftState != nil {
		// Check if input is a connectable smart endpoint/CLI command
		if _, ok := ParseSmartConnectionInput(trimmed); ok {
			a.DraftState.ResetForNewConnection("")
			if ApplySmartConnectionToDraft(a.DraftState, trimmed) {
				a.DraftState.SaveBookmark.Set(false)
				submitNewConnection(a, a.DraftState)
				return true
			}
		}
	}
	// Otherwise, if the filter uniquely matches exactly 1 visible bookmark, open it on Enter!
	q := strings.ToLower(trimmed)
	var matched []Bookmark
	for _, bm := range a.Bookmarks.Peek() {
		if !a.IsBookmarkVisible(bm) {
			continue
		}
		if strings.Contains(strings.ToLower(bm.Name), q) ||
			strings.Contains(strings.ToLower(bm.URI), q) {
			matched = append(matched, bm)
		}
	}
	if len(matched) == 1 {
		a.OpenBookmark(matched[0])
		return true
	}
	return false
}
