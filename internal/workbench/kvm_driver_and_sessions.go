// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file kvm_driver_and_sessions.go
 * @brief ProtocolRegistry driver for libvirt:// and libvirt+ssh://, hypervisor SSH/Unix socket connector,
 *        VIR_NET_STREAM serial console StreamSession, SSH-tunneled embedded VNC & Guest SSH ProxyJump,
 *        and ephemeral SPICE loopback tunnel + local virt-viewer/remote-viewer launcher.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/libvirt"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/sysfallback"
)

// TabKindKVM identifies the dedicated center-workspace KVM Virtualization Workbench tab (virtualization studio).
const TabKindKVM TabKind = "kvm"

// RegisterLibvirtDriver registers the pure-Go KVM/Libvirt driver ("libvirt", schemes "libvirt" & "libvirt+ssh").
func RegisterLibvirtDriver(app *AppState, reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	_ = reg.Register(&LibvirtProtocolDriver{App: app})
}

// LibvirtProtocolDriver implements protocol.Driver for libvirt:// and libvirt+ssh:// URIs.
type LibvirtProtocolDriver struct {
	App *AppState
}

func (d *LibvirtProtocolDriver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:        "libvirt",
		DisplayName: "KVM / Libvirt Virtual Machine (XDR RPC over Local / SSH Tunnel)",
		Category:    "Graphical Desktop",
		Description: "Zero-CGO pure-Go Libvirt XDR RPC client connecting directly to local or SSH-tunneled libvirtd/virtqemud sockets for embedded VNC graphics, VIR_NET_STREAM serial console, Guest SSH jump, and VM lifecycle/hardware management.",
		Schemes:     []string{"libvirt", "libvirt+ssh"},
	}
}

func (d *LibvirtProtocolDriver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "KVM / Libvirt Hypervisor & Virtual Machine Connection",
		Fields: []protocol.FieldSpec{
			{
				Key:         "host",
				Label:       "Hypervisor Host ('local' or SSH Host/IP)",
				Group:       "Basic",
				Placeholder: "local or 192.168.1.50",
				Type:        protocol.FieldString,
				Default:     "local",
			},
			{
				Key:     "port",
				Label:   "SSH Port",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 22,
			},
			{
				Key:         "user",
				Label:       "SSH Username",
				Group:       "Authentication",
				Placeholder: "root",
				Type:        protocol.FieldString,
			},
			{
				Key:         "password",
				Label:       "SSH Password",
				Group:       "Authentication",
				Type:        protocol.FieldSecret,
			},
			{
				Key:     "path",
				Label:   "Libvirt Mode (/system or /session)",
				Group:   "Basic",
				Type:    protocol.FieldString,
				Default: "/system",
			},
			{
				Key:         "vm",
				Label:       "Target Virtual Machine Name (Empty = Whole-Host KVM Studio)",
				Group:       "Virtual Machine",
				Placeholder: "ubuntu-2404",
				Type:        protocol.FieldString,
			},
			{
				Key:     "view",
				Label:   "Entry View (auto / vnc / console / ssh / studio)",
				Group:   "Virtual Machine",
				Type:    protocol.FieldString,
				Default: "auto",
			},
			{
				Key:     "autostart",
				Label:   "Auto-start VM if shut off",
				Group:   "Virtual Machine",
				Type:    protocol.FieldBool,
				Default: true,
			},
			{
				Key:         "ssh_bookmark",
				Label:       "Saved SSH Bookmark ID",
				Group:       "Authentication",
				Type:        protocol.FieldString,
			},
			{
				Key:         "guest_user",
				Label:       "Guest SSH Username",
				Group:       "Virtual Machine",
				Placeholder: "root",
				Type:        protocol.FieldString,
			},
			{
				Key:         "dev",
				Label:       "Console Port Alias (e.g. serial0, serial1, console0)",
				Group:       "Virtual Machine",
				Placeholder: "serial0",
				Type:        protocol.FieldString,
			},
			{
				Key:         "socket",
				Label:       "Custom Libvirt Unix Socket Path",
				Group:       "Advanced",
				Placeholder: "/var/run/libvirt/libvirt-sock",
				Type:        protocol.FieldString,
			},
		},
	}
}

// Open connects directly to a target KVM Virtual Machine (returning a VNCSession, KVMSerialConsoleSession, or Guest SSHSession).
func (d *LibvirtProtocolDriver) Open(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	if d.App == nil {
		return nil, errors.New("workbench state unavailable for libvirt driver")
	}
	return d.App.openLibvirtVMSessionBlocking(ctx, req)
}

// ParsedLibvirtURI holds normalized hypervisor and target VM parameters parsed from a libvirt:// or libvirt+ssh:// URI.
type ParsedLibvirtURI struct {
	RawURI        string
	Scheme        string // "libvirt" or "libvirt+ssh"
	IsSSH         bool
	SSHHost       string
	SSHPort       int
	SSHUser       string
	SSHPassword   string
	SSHBookmarkID string
	KeyringID     string
	DriverMode    string // "system" or "session"
	LibvirtURI    string // "qemu:///system" or "qemu:///session"
	CustomSocket  string
	TCPAddr       string
	VMName        string
	View          string // "auto", "vnc", "console", "ssh", "studio"
	ConsoleDev    string // optional console alias ("serial0", "serial1", "console0")
	AutoStartVM   bool
	GuestUser     string
	GuestPassword string
	GuestPort     int
	HostKeyPolicy string
	InjectOSC     string
}

// ParseLibvirtConnectionURI parses any libvirt:// or libvirt+ssh:// URI into structured parameters.
func ParseLibvirtConnectionURI(rawURI string) (ParsedLibvirtURI, error) {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return ParsedLibvirtURI{}, err
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	q := u.Query()
	host := strings.TrimSpace(u.Hostname())
	port := 22
	if pStr := u.Port(); pStr != "" {
		if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
			port = p
		}
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if qPass := q.Get("password"); qPass != "" && pass == "" {
		pass = qPass
	}

	sshBM := strings.TrimSpace(q.Get("ssh_bookmark"))
	isSSH := scheme == "libvirt+ssh" || sshBM != "" || (host != "" && !strings.EqualFold(host, "local") && host != "localhost" && host != "127.0.0.1")
	if strings.EqualFold(q.Get("transport"), "tcp") {
		isSSH = false
	}

	mode := "system"
	cleanPath := strings.Trim(strings.ToLower(strings.TrimSpace(u.Path)), "/")
	if cleanPath == "session" || strings.EqualFold(q.Get("mode"), "session") {
		mode = "session"
	}
	lvURI := "qemu:///" + mode

	view := strings.ToLower(strings.TrimSpace(q.Get("view")))
	if view == "" {
		view = "auto"
	}
	autoStart := true
	if as := strings.ToLower(strings.TrimSpace(q.Get("autostart"))); as == "0" || as == "false" || as == "no" {
		autoStart = false
	}
	gPort := 22
	if gp, gpErr := strconv.Atoi(strings.TrimSpace(q.Get("guest_port"))); gpErr == nil && gp > 0 {
		gPort = gp
	}
	tcpAddr := ""
	if strings.EqualFold(q.Get("transport"), "tcp") && host != "" {
		tp := port
		if u.Port() == "" {
			tp = 16509
		}
		tcpAddr = net.JoinHostPort(host, strconv.Itoa(tp))
	}

	return ParsedLibvirtURI{
		RawURI:        rawURI,
		Scheme:        scheme,
		IsSSH:         isSSH,
		SSHHost:       host,
		SSHPort:       port,
		SSHUser:       user,
		SSHPassword:   pass,
		SSHBookmarkID: sshBM,
		KeyringID:     strings.TrimSpace(q.Get("keyring_id")),
		DriverMode:    mode,
		LibvirtURI:    lvURI,
		CustomSocket:  strings.TrimSpace(q.Get("socket")),
		TCPAddr:       tcpAddr,
		VMName:        strings.TrimSpace(q.Get("vm")),
		View:          view,
		ConsoleDev:    strings.TrimSpace(q.Get("dev")),
		AutoStartVM:   autoStart,
		GuestUser:     strings.TrimSpace(q.Get("guest_user")),
		GuestPassword: q.Get("guest_password"),
		GuestPort:     gPort,
		HostKeyPolicy: strings.TrimSpace(q.Get("host_key_policy")),
		InjectOSC:     strings.TrimSpace(q.Get("inject_osc")),
	}, nil
}

// IsLibvirtWholeHostStudioURI reports whether rawURI targets the full-host KVM Virtualization Studio rather than a single VM session.
func IsLibvirtWholeHostStudioURI(rawURI string) bool {
	sch := ExtractURIScheme(rawURI)
	if sch != "libvirt" && sch != "libvirt+ssh" {
		return false
	}
	parsed, err := ParseLibvirtConnectionURI(rawURI)
	if err != nil {
		return false
	}
	return parsed.VMName == "" || parsed.View == "studio"
}

// BuildCanonicalLibvirtURI formats a clean libvirt:// or libvirt+ssh:// URI from structured parameters.
func BuildCanonicalLibvirtURI(p ParsedLibvirtURI) string {
	scheme := "libvirt"
	hostPart := "local"
	var userInfo *url.Userinfo
	if p.IsSSH {
		scheme = "libvirt+ssh"
		h := strings.TrimSpace(p.SSHHost)
		if h == "" || strings.EqualFold(h, "local") {
			h = "ssh-bookmark"
		}
		port := p.SSHPort
		if port <= 0 {
			port = 22
		}
		if port != 22 && h != "ssh-bookmark" {
			hostPart = net.JoinHostPort(h, strconv.Itoa(port))
		} else {
			hostPart = h
		}
		if strings.TrimSpace(p.SSHUser) != "" {
			if p.SSHPassword != "" && p.KeyringID == "" {
				userInfo = url.UserPassword(strings.TrimSpace(p.SSHUser), p.SSHPassword)
			} else {
				userInfo = url.User(strings.TrimSpace(p.SSHUser))
			}
		}
	}
	mode := p.DriverMode
	if mode != "session" {
		mode = "system"
	}
	q := url.Values{}
	if p.VMName != "" {
		q.Set("vm", p.VMName)
		view := p.View
		if view == "" {
			view = "auto"
		}
		q.Set("view", view)
		if strings.TrimSpace(p.ConsoleDev) != "" {
			q.Set("dev", strings.TrimSpace(p.ConsoleDev))
		}
		if !p.AutoStartVM {
			q.Set("autostart", "0")
		}
	}
	if p.SSHBookmarkID != "" {
		q.Set("ssh_bookmark", p.SSHBookmarkID)
	}
	if p.KeyringID != "" {
		q.Set("keyring_id", p.KeyringID)
	}
	if p.CustomSocket != "" {
		q.Set("socket", p.CustomSocket)
	}
	if p.GuestUser != "" {
		q.Set("guest_user", p.GuestUser)
	}
	if p.GuestPassword != "" {
		q.Set("guest_password", p.GuestPassword)
	}
	if p.GuestPort > 0 && p.GuestPort != 22 {
		q.Set("guest_port", strconv.Itoa(p.GuestPort))
	}
	if p.HostKeyPolicy != "" {
		q.Set("host_key_policy", p.HostKeyPolicy)
	}
	if p.InjectOSC != "" {
		q.Set("inject_osc", p.InjectOSC)
	}
	u := url.URL{
		Scheme:   scheme,
		User:     userInfo,
		Host:     hostPart,
		Path:     "/" + mode,
		RawQuery: q.Encode(),
	}
	return u.String()
}

// KVMHypervisorHandle bundles an active *libvirt.Client together with its optional backing *protocol.SSHSession
// so VNC/SPICE socket dialing, Guest SSH jump, and SFTP file browsing reuse the exact same authenticated tunnel.
type KVMHypervisorHandle struct {
	Parsed   ParsedLibvirtURI
	Client   *libvirt.Client
	SSHSess   *protocol.SSHSession
	Transport protocol.TransportDialer
	OwnsSSH   bool
	HostName string
}

func (h *KVMHypervisorHandle) Close() error {
	var err error
	if h == nil {
		return nil
	}
	if h.Client != nil {
		err = h.Client.Close()
	}
	if h.OwnsSSH && h.SSHSess != nil {
		_ = h.SSHSess.Close()
	}
	return err
}

// DialHypervisorUnix opens a Unix domain socket on the hypervisor (locally or over SSH streamlocal).
func (h *KVMHypervisorHandle) DialHypervisorUnix(ctx context.Context, sockPath string) (net.Conn, error) {
	if h.SSHSess != nil {
		return h.SSHSess.DialUnix(ctx, sockPath)
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", sockPath)
}

// DialHypervisorTCP opens a TCP stream on the hypervisor (locally or over SSH direct-tcpip).
func (h *KVMHypervisorHandle) DialHypervisorTCP(ctx context.Context, addr string) (net.Conn, error) {
	if h.SSHSess != nil {
		c, err := h.SSHSess.Dialer().DialContext(ctx, "tcp", addr)
		if err == nil {
			return c, nil
		}
		return libvirt.DialTCPViaStreamExec(ctx, h.SSHSess.ExecStream, addr)
	}
	if h.Transport != nil {
		return h.Transport.DialContext(ctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

// ConnectKVMHypervisor establishes a pure-Go Libvirt RPC connection to a local or SSH-tunneled hypervisor.
func (a *AppState) ConnectKVMHypervisor(
	ctx context.Context,
	rawURI string,
	boundTab *TabSession,
	boundSSH *protocol.SSHSession,
	extraOverrides protocol.ConfigMap,
	useSudo bool,
	sudoPassword string,
) (*KVMHypervisorHandle, error) {
	parsed, err := ParseLibvirtConnectionURI(rawURI)
	if err != nil {
		return nil, err
	}

	var sshSess *protocol.SSHSession
	var routedTransport protocol.TransportDialer
	ownsSSH := false

	// 1. Reuse explicitly bound SSHSession or active SSH tab if matching!
	if boundSSH != nil {
		sshSess = boundSSH
	} else if boundTab != nil {
		if s, ok := boundTab.Session().(*protocol.SSHSession); ok && s != nil {
			sshSess = s
		}
	}

	// 2. Dial SSH hypervisor via Registry (inheriting Saved SSH Bookmark, Keyring, HostKey & MultiplexPool!)
	if parsed.IsSSH && sshSess == nil {
		sshURI := ""
		if parsed.SSHBookmarkID != "" {
			for _, bm := range a.Bookmarks.Peek() {
				if bm.ID == parsed.SSHBookmarkID && ExtractURIScheme(bm.URI) == "ssh" {
					sshURI = bm.URI
					break
				}
			}
		}
		if sshURI == "" {
			host := strings.TrimSpace(parsed.SSHHost)
			if host == "" || host == "ssh-bookmark" {
				return nil, errors.New("missing SSH hypervisor host address")
			}
			port := parsed.SSHPort
			if port <= 0 {
				port = 22
			}
			user := strings.TrimSpace(parsed.SSHUser)
			if user == "" {
				user = "root"
			}
			var uiPart *url.Userinfo
			if parsed.SSHPassword != "" {
				uiPart = url.UserPassword(user, parsed.SSHPassword)
			} else {
				uiPart = url.User(user)
			}
			q := url.Values{}
			if parsed.KeyringID != "" {
				q.Set("keyring_id", parsed.KeyringID)
			}
			su := url.URL{
				Scheme:   "ssh",
				User:     uiPart,
				Host:     net.JoinHostPort(host, strconv.Itoa(port)),
				RawQuery: q.Encode(),
			}
			sshURI = su.String()
		}

		// Reuse an already-open healthy SSH tab matching the exact URI or canonical (user, host, port).
		wantHost := strings.ToLower(strings.TrimSpace(parsed.SSHHost))
		wantPort := parsed.SSHPort
		if wantPort <= 0 {
			wantPort = 22
		}
		wantUser := strings.TrimSpace(parsed.SSHUser)
		if sshURI != "" && (wantHost == "" || wantHost == "ssh-bookmark") {
			if _, scfg, sErr := protocol.ParseURI(sshURI); sErr == nil {
				wantHost = strings.ToLower(strings.TrimSpace(scfg.String("host")))
				if p := scfg.Int("port"); p > 0 {
					wantPort = p
				}
				if u := strings.TrimSpace(scfg.String("user")); u != "" {
					wantUser = u
				}
			}
		}
		for _, t := range a.Tabs.Peek() {
			if t == nil || t.Disconnected.Peek() {
				continue
			}
			s, ok := t.Session().(*protocol.SSHSession)
			if !ok || s == nil {
				continue
			}
			matched := t.RawURI == sshURI
			if !matched && wantHost != "" && wantHost != "ssh-bookmark" && ExtractURIScheme(t.RawURI) == "ssh" {
				if _, tcfg, tErr := protocol.ParseURI(t.RawURI); tErr == nil {
					tHost := strings.ToLower(strings.TrimSpace(tcfg.String("host")))
					tPort := tcfg.Int("port")
					if tPort <= 0 {
						tPort = 22
					}
					tUser := strings.TrimSpace(tcfg.String("user"))
					if tHost == wantHost && tPort == wantPort && (wantUser == "" || tUser == "" || tUser == wantUser) {
						matched = true
					}
				}
			}
			if matched {
				sshSess = s
				if boundTab == nil {
					boundTab = t
				}
				if sudoPassword == "" {
					sudoPassword = a.CachedSessionSudoPassword(t)
					if sudoPassword != "" {
						useSudo = true
					}
				}
				break
			}
		}

		if sshSess == nil {
			var opts []protocol.OpenOption
			if hk := a.HostKeyCallbackForConnect(); hk != nil {
				opts = append(opts, protocol.WithHostKeyCallback(hk))
			}
			opts = append(opts, protocol.WithAuthPromptCallback(a.PromptSSHAuthChallenge))
			mergedOverrides := make(protocol.ConfigMap)
			if krOv, _, krErr := a.ResolveKeyringForURI(sshURI); krErr == nil && len(krOv) > 0 {
				for k, v := range krOv {
					mergedOverrides[k] = v
				}
			}
			if parsed.KeyringID != "" && len(mergedOverrides) == 0 {
				if krOv, _, krErr := a.ResolveKeyringForURI(rawURI); krErr == nil {
					for k, v := range krOv {
						mergedOverrides[k] = v
					}
				}
			}
			if uRaw, uErr := url.Parse(rawURI); uErr == nil {
				for _, qk := range []string{"proxy_url", "jump_host"} {
					if qv := strings.TrimSpace(uRaw.Query().Get(qk)); qv != "" {
						mergedOverrides[qk] = qv
					}
				}
			}
			for k, v := range extraOverrides {
				if (k == "password" || k == "proxy_url" || k == "jump_host") && v != "" {
					mergedOverrides[k] = v
				}
			}
			if len(mergedOverrides) > 0 {
				opts = append(opts, protocol.WithConfigOverrides(mergedOverrides))
			}
			rawS, oErr := a.Registry.OpenURI(ctx, sshURI, opts...)
			if oErr != nil {
				return nil, fmt.Errorf("SSH tunnel to KVM host failed: %w", oErr)
			}
			castSSH, ok := rawS.(*protocol.SSHSession)
			if !ok || castSSH == nil {
				_ = rawS.Close()
				return nil, errors.New("unexpected non-SSH session for KVM tunnel")
			}
			sshSess = castSSH
			ownsSSH = true
		}
	}

	if boundTab != nil && sudoPassword == "" {
		if pw := a.CachedSessionSudoPassword(boundTab); pw != "" {
			sudoPassword = pw
			useSudo = true
		} else if boundTab.OpsState != nil && (boundTab.OpsState.UseSudo.Peek() || boundTab.OpsState.SudoPassword.Peek() != "") {
			sudoPassword = boundTab.OpsState.SudoPassword.Peek()
			useSudo = boundTab.OpsState.UseSudo.Peek() || sudoPassword != ""
		}
	}

	connOpts := libvirt.ConnectOptions{
		URI:          parsed.LibvirtURI,
		SocketPath:   parsed.CustomSocket,
		TCPAddr:      parsed.TCPAddr,
		UseSudo:      useSudo,
		SudoPassword: sudoPassword,
	}

	if a.OpsDialUnixHook != nil && sshSess == nil && !parsed.IsSSH {
		connOpts.DialUnix = func(c context.Context, sock string) (net.Conn, error) {
			return a.OpsDialUnixHook(c, boundTab, sock)
		}
	} else if sshSess != nil {
		connOpts.DialUnix = sshSess.DialUnix
		connOpts.DialTCP = func(c context.Context, addr string) (net.Conn, error) {
			conn, err := sshSess.Dialer().DialContext(c, "tcp", addr)
			if err == nil {
				return conn, nil
			}
			return libvirt.DialTCPViaStreamExec(c, sshSess.ExecStream, addr)
		}
		connOpts.Exec = sshSess.ExecCommand
		connOpts.StreamExec = sshSess.ExecStream
	} else {
		proxySpec := ""
		if uRaw, uErr := url.Parse(rawURI); uErr == nil {
			proxySpec = strings.TrimSpace(uRaw.Query().Get("proxy_url"))
		}
		if extraOverrides != nil && strings.TrimSpace(extraOverrides.String("proxy_url")) != "" {
			proxySpec = strings.TrimSpace(extraOverrides.String("proxy_url"))
		}
		if proxySpec != "" && !strings.EqualFold(proxySpec, "direct") && !strings.EqualFold(proxySpec, "none") {
			mws, mwErr := protocol.ChainProxyMiddlewares(proxySpec)
			if mwErr != nil {
				return nil, fmt.Errorf("KVM proxy route %q failed: %w", proxySpec, mwErr)
			}
			if len(mws) == 0 {
				return nil, fmt.Errorf("KVM proxy route %q resolved to zero hops", proxySpec)
			}
			tx := protocol.ChainTransport(nil, mws...)
			routedTransport = tx
			connOpts.DialTCP = func(c context.Context, addr string) (net.Conn, error) {
				return tx.DialContext(c, "tcp", addr)
			}
		}
		connOpts.Exec = func(c context.Context, cmd string) (string, error) {
			if a.OpsExecHook != nil {
				return a.OpsExecHook(c, boundTab, cmd)
			}
			return sysfallback.ExecHostShCommand(c, cmd, nil)
		}
		connOpts.StreamExec = func(c context.Context, cmd string, stdin io.Reader, stdout, stderr io.Writer) error {
			if a.OpsStreamExecHook != nil {
				return a.OpsStreamExecHook(c, boundTab, cmd, stdin, stdout, stderr)
			}
			if runtime.GOOS == "windows" {
				return errors.New("local libvirt unix socket unavailable on Windows; use libvirt+ssh:// to connect to a Linux KVM host")
			}
			ec := exec.CommandContext(c, "sh", "-c", cmd)
			sysfallback.HideSubprocessWindow(ec)
			ec.Stdin = stdin
			ec.Stdout = stdout
			ec.Stderr = stderr
			return ec.Run()
		}
	}

	lvCli, err := libvirt.Connect(ctx, connOpts)
	if err != nil && !useSudo && sudoPassword == "" && parsed.SSHPassword != "" {
		if _, isPerm := libvirt.AsPermissionDenied(err); isPerm {
			connOpts.UseSudo = true
			connOpts.SudoPassword = parsed.SSHPassword
			lvCli, err = libvirt.Connect(ctx, connOpts)
		}
	}
	if err != nil {
		if ownsSSH && sshSess != nil {
			_ = sshSess.Close()
		}
		return nil, err
	}

	hn, _ := lvCli.GetHostname(ctx)
	if hn == "" {
		if parsed.IsSSH && parsed.SSHHost != "" {
			hn = parsed.SSHHost
		} else {
			hn = "localhost"
		}
	}

	return &KVMHypervisorHandle{
		Parsed:    parsed,
		Client:    lvCli,
		SSHSess:   sshSess,
		Transport: routedTransport,
		OwnsSSH:   ownsSSH,
		HostName:  hn,
	}, nil
}

// openLibvirtVMSessionBlocking implements LibvirtProtocolDriver.Open for direct VM connections (VNC / Serial Console / Guest SSH).
func (a *AppState) openLibvirtVMSessionBlocking(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	boundSSH := protocol.BoundSSHSessionFromContext(ctx)
	hostTab, resolvedSSH, useSudo, sudoPW := a.resolveHypervisorContextByURI(req.URI)
	if boundSSH == nil {
		boundSSH = resolvedSSH
	}
	handle, err := a.ConnectKVMHypervisor(ctx, req.URI, hostTab, boundSSH, req.Config, useSudo, sudoPW)
	if err != nil {
		return nil, err
	}

	vmName := strings.TrimSpace(handle.Parsed.VMName)
	if vmName == "" {
		vmName = strings.TrimSpace(req.Config.String("vm"))
	}
	if vmName == "" {
		_ = handle.Close()
		return nil, errors.New("no virtual machine name specified in libvirt URI")
	}

	domRef, err := handle.Client.LookupDomainByName(ctx, vmName)
	if err != nil {
		if u, uErr := libvirt.ParseUUID(vmName); uErr == nil {
			domRef, err = handle.Client.LookupDomainByUUID(ctx, u)
		}
		if err != nil {
			_ = handle.Close()
			return nil, fmt.Errorf("lookup VM %q: %w", vmName, err)
		}
	}

	info, err := handle.Client.GetDomainInfo(ctx, domRef)
	if err != nil {
		_ = handle.Close()
		return nil, err
	}

	// Auto-start VM if shut off and autostart-on-connect is enabled (and not recently shut down intentionally).
	if !info.State.IsActive() {
		suppressed := a.IsKVMVMAutoStartSuppressed(handle.HostName, domRef.Name) ||
			a.IsKVMVMAutoStartSuppressed(handle.Parsed.SSHHost, domRef.Name)
		if handle.Parsed.AutoStartVM && !suppressed {
			if sErr := handle.Client.StartDomain(ctx, domRef); sErr != nil {
				_ = handle.Close()
				return nil, fmt.Errorf("auto-start VM %q failed: %w", domRef.Name, sErr)
			}
			deadline := time.Now().Add(4 * time.Second)
			for time.Now().Before(deadline) {
				if inf, iErr := handle.Client.GetDomainInfo(ctx, domRef); iErr == nil && inf.State.IsActive() {
					info = inf
					break
				}
				time.Sleep(120 * time.Millisecond)
			}
			// Re-lookup so active domain ID (> 0) is populated.
			if refreshed, lErr := handle.Client.LookupDomainByName(ctx, domRef.Name); lErr == nil {
				domRef = refreshed
			}
		} else {
			_ = handle.Close()
			return nil, fmt.Errorf("virtual machine %q is currently %s (enable auto-start or boot it in KVM Studio)", domRef.Name, info.State.String())
		}
	}

	xmlStr, err := handle.Client.GetDomainXMLDesc(ctx, domRef, libvirt.DomainXMLSecure)
	if err != nil {
		_ = handle.Close()
		return nil, err
	}
	domCfg, _ := libvirt.ParseDomainXML(xmlStr)

	view := handle.Parsed.View
	if view == "" {
		view = "auto"
	}

	tryVNC := func() (protocol.Session, error) {
		vncGfx, ok := domCfg.PreferredVNC()
		if !ok {
			return nil, errors.New("no VNC graphics device configured on VM")
		}
		if vncGfx.Socket == "" && vncGfx.Port <= 0 {
			return nil, errors.New("VNC port is not yet assigned by hypervisor")
		}
		listenHost := strings.TrimSpace(vncGfx.Listen)
		if listenHost == "" || listenHost == "0.0.0.0" || listenHost == "::" {
			listenHost = "127.0.0.1"
		}
		vncSess, vErr := remotedesk.DialVNC(ctx, remotedesk.VNCConfig{
			SessionID: fmt.Sprintf("kvm-vnc-%s-%d", domRef.Name, time.Now().UnixNano()),
			URI:       req.URI,
			Host:      listenHost,
			Port:      max(5900, vncGfx.Port),
			Password:  vncGfx.Passwd,
			Shared:    true,
			Dial: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				if vncGfx.Socket != "" {
					if c, uErr := handle.DialHypervisorUnix(dCtx, vncGfx.Socket); uErr == nil {
						return c, nil
					}
				}
				return handle.DialHypervisorTCP(dCtx, net.JoinHostPort(listenHost, strconv.Itoa(vncGfx.Port)))
			},
		})
		if vErr != nil {
			return nil, vErr
		}
		return &kvmVNCWrappedSession{
			VNCSession: vncSess,
			handle:     handle,
			vmName:     domRef.Name,
			rawURI:     req.URI,
			consoles:   append([]libvirt.DomainConsoleDevice(nil), domCfg.Consoles...),
		}, nil
	}

	tryGuestSSH := func() (protocol.Session, error) {
		var macs []string
		for _, nic := range domCfg.Interfaces {
			if nic.MAC != "" {
				macs = append(macs, nic.MAC)
			}
		}
		ips := handle.Client.ResolveDomainIPs(ctx, domRef, macs)
		if len(ips) == 0 {
			return nil, fmt.Errorf("guest IP not yet discovered for VM %q (check DHCP lease or qemu-guest-agent)", domRef.Name)
		}
		guestIP := ips[0]
		gUser := handle.Parsed.GuestUser
		if gUser == "" {
			gUser = handle.Parsed.SSHUser
		}
		if gUser == "" {
			gUser = "root"
		}
		gPort := handle.Parsed.GuestPort
		if gPort <= 0 {
			gPort = 22
		}
		gQuery := url.Values{}
		if rawU, uErr := url.Parse(req.URI); uErr == nil {
			if hkp := strings.TrimSpace(rawU.Query().Get("host_key_policy")); hkp != "" {
				gQuery.Set("host_key_policy", hkp)
			}
			if ioFlag := strings.TrimSpace(rawU.Query().Get("inject_osc")); ioFlag != "" {
				gQuery.Set("inject_osc", ioFlag)
			}
		}
		var gUserInfo *url.Userinfo
		if gPass := strings.TrimSpace(req.Config.String("guest_password")); gPass != "" {
			gUserInfo = url.UserPassword(gUser, gPass)
		} else if rawU, uErr := url.Parse(req.URI); uErr == nil && rawU.Query().Get("guest_password") != "" {
			gUserInfo = url.UserPassword(gUser, rawU.Query().Get("guest_password"))
		} else {
			gUserInfo = url.User(gUser)
		}
		guestURI := (&url.URL{
			Scheme:   "ssh",
			User:     gUserInfo,
			Host:     net.JoinHostPort(guestIP, strconv.Itoa(gPort)),
			RawQuery: gQuery.Encode(),
		}).String()

		var opts []protocol.OpenOption
		if gQuery.Get("host_key_policy") != "insecure" {
			if hk := a.HostKeyCallbackForConnect(); hk != nil {
				opts = append(opts, protocol.WithHostKeyCallback(hk))
			}
		}
		opts = append(opts, protocol.WithAuthPromptCallback(a.PromptSSHAuthChallenge))
		if handle.SSHSess != nil {
			hostDialer := handle.SSHSess.Dialer()
			opts = append(opts, protocol.WithMiddlewares(func(_ protocol.TransportDialer) protocol.TransportDialer {
				return hostDialer
			}))
		}
		gSess, gErr := a.Registry.OpenURI(ctx, guestURI, opts...)
		if gErr != nil {
			return nil, gErr
		}
		// Keep handle SSH alive if owned; close only the short-lived XDR RPC channel.
		_ = handle.Client.Close()
		return gSess, nil
	}

	tryConsole := func() (protocol.Session, error) {
		consoleDev := strings.TrimSpace(handle.Parsed.ConsoleDev)
		if consoleDev == "" {
			consoleDev = strings.TrimSpace(req.Config.String("dev"))
		}
		cStream, cErr := handle.Client.OpenDomainConsole(ctx, domRef, consoleDev, true)
		if cErr != nil {
			return nil, cErr
		}
		activeDev := consoleDev
		if activeDev == "" {
			if len(domCfg.Consoles) > 0 && domCfg.Consoles[0].DevName != "" {
				activeDev = domCfg.Consoles[0].DevName
			} else {
				activeDev = "serial0"
			}
		}
		sess := newKVMSerialConsoleSession(req.URI, domRef.Name, handle, cStream)
		sess.activeDev = activeDev
		sess.consoles = append([]libvirt.DomainConsoleDevice(nil), domCfg.Consoles...)
		return sess, nil
	}

	notifySPICECompatIfOnlySPICE := func() {
		_, hasVNC := domCfg.PreferredVNC()
		spiceGfx, hasSPICE := domCfg.PreferredSPICE()
		if !hasVNC && hasSPICE {
			rawCopy := req.URI
			vmCopy := domRef.Name
			preservedSSH := boundSSH
			if preservedSSH == nil && handle != nil && !handle.OwnsSSH {
				preservedSSH = handle.SSHSess
			}
			a.PostUI(func() {
				a.OpenKVMSPICECompatModalWithContext(nil, nil, preservedSSH, rawCopy, vmCopy, spiceGfx)
			})
		}
	}

	switch view {
	case "vnc":
		sess, vErr := tryVNC()
		if vErr != nil {
			notifySPICECompatIfOnlySPICE()
			_ = handle.Close()
			return nil, vErr
		}
		return sess, nil

	case "ssh":
		sess, sErr := tryGuestSSH()
		if sErr != nil {
			_ = handle.Close()
			return nil, sErr
		}
		return sess, nil

	case "console":
		sess, cErr := tryConsole()
		if cErr != nil {
			_ = handle.Close()
			return nil, cErr
		}
		return sess, nil

	default: // "auto": Embedded VNC -> (SPICE prompt + Guest SSH / Serial Console fallback)
		if sess, vErr := tryVNC(); vErr == nil {
			return sess, nil
		}
		notifySPICECompatIfOnlySPICE()
		if sess, sErr := tryGuestSSH(); sErr == nil {
			return sess, nil
		}
		if sess, cErr := tryConsole(); cErr == nil {
			return sess, nil
		}
		_ = handle.Close()
		return nil, fmt.Errorf("unable to connect to VM %q via VNC, Guest SSH, or Serial Console", domRef.Name)
	}
}

type kvmConsoleInventoryProvider interface {
	AvailableConsoles() []libvirt.DomainConsoleDevice
	ActiveConsoleDev() string
}

// kvmVNCWrappedSession wraps *remotedesk.VNCSession so closing the VM desktop tab also cleans up the KVMHypervisorHandle cleanly.
type kvmVNCWrappedSession struct {
	*remotedesk.VNCSession
	handle    *KVMHypervisorHandle
	vmName    string
	rawURI    string
	consoles  []libvirt.DomainConsoleDevice
	closeOnce sync.Once
}

func (w *kvmVNCWrappedSession) Protocol() string     { return "libvirt-vnc" }
func (w *kvmVNCWrappedSession) URI() string          { return w.rawURI }
func (w *kvmVNCWrappedSession) DesktopTitle() string { return "KVM · " + w.vmName }

func (w *kvmVNCWrappedSession) AvailableConsoles() []libvirt.DomainConsoleDevice {
	if w == nil {
		return nil
	}
	return append([]libvirt.DomainConsoleDevice(nil), w.consoles...)
}

func (w *kvmVNCWrappedSession) ActiveConsoleDev() string { return "" }

// KVMHandle exposes the underlying hypervisor handle and VM domain name for Host Info telemetry.
func (w *kvmVNCWrappedSession) KVMHandle() (*KVMHypervisorHandle, string) {
	if w == nil {
		return nil, ""
	}
	return w.handle, w.vmName
}

func (w *kvmVNCWrappedSession) Close() error {
	err := w.VNCSession.Close()
	w.closeOnce.Do(func() {
		if w.handle != nil {
			_ = w.handle.Close()
		}
	})
	return err
}

// ============================================================================
// KVMSerialConsoleSession — protocol.StreamSession over VIR_NET_STREAM
// ============================================================================

type KVMSerialConsoleSession struct {
	id        string
	rawURI    string
	vmName    string
	activeDev string
	consoles  []libvirt.DomainConsoleDevice
	handle    *KVMHypervisorHandle
	stream    *libvirt.ConsoleStream
	startedAt time.Time

	rxBytes  atomic.Uint64
	txBytes  atomic.Uint64
	rxFrames atomic.Uint64
	txFrames atomic.Uint64

	mu       sync.RWMutex
	state    protocol.SessionState
	taps     map[int]func(protocol.Frame)
	stateCBs map[int]func(protocol.SessionState, error)
	nextCB   int
	closed   atomic.Bool
}

var _ protocol.StreamSession = (*KVMSerialConsoleSession)(nil)

func newKVMSerialConsoleSession(rawURI, vmName string, handle *KVMHypervisorHandle, stream *libvirt.ConsoleStream) *KVMSerialConsoleSession {
	return &KVMSerialConsoleSession{
		id:        fmt.Sprintf("kvm-console-%s-%d", vmName, time.Now().UnixNano()),
		rawURI:    rawURI,
		vmName:    vmName,
		handle:    handle,
		stream:    stream,
		startedAt: time.Now(),
		state:     protocol.StateConnected,
		taps:      make(map[int]func(protocol.Frame)),
		stateCBs:  make(map[int]func(protocol.SessionState, error)),
	}
}

func (s *KVMSerialConsoleSession) ID() string       { return s.id }
func (s *KVMSerialConsoleSession) Protocol() string { return "libvirt-console" }
func (s *KVMSerialConsoleSession) URI() string      { return s.rawURI }

func (s *KVMSerialConsoleSession) AvailableConsoles() []libvirt.DomainConsoleDevice {
	if s == nil {
		return nil
	}
	return append([]libvirt.DomainConsoleDevice(nil), s.consoles...)
}

func (s *KVMSerialConsoleSession) ActiveConsoleDev() string {
	if s == nil {
		return ""
	}
	return s.activeDev
}

// KVMHandle exposes the underlying hypervisor handle and VM domain name for Host Info telemetry.
func (s *KVMSerialConsoleSession) KVMHandle() (*KVMHypervisorHandle, string) {
	if s == nil {
		return nil, ""
	}
	return s.handle, s.vmName
}
func (s *KVMSerialConsoleSession) Stats() protocol.SessionStats {
	return protocol.SessionStats{
		RXBytes:   s.rxBytes.Load(),
		TXBytes:   s.txBytes.Load(),
		RXFrames:  s.rxFrames.Load(),
		TXFrames:  s.txFrames.Load(),
		StartedAt: s.startedAt,
	}
}
func (s *KVMSerialConsoleSession) Resize(_, _ int) error                                { return nil }
func (s *KVMSerialConsoleSession) SetControlLine(_ protocol.ControlLine, _ bool) error  { return nil }
func (s *KVMSerialConsoleSession) ControlLines() (map[protocol.ControlLine]bool, error) { return nil, nil }
func (s *KVMSerialConsoleSession) SendBreak(_ time.Duration) error                      { return nil }

func (s *KVMSerialConsoleSession) State() protocol.SessionState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state
}

func (s *KVMSerialConsoleSession) Tap(fn func(protocol.Frame)) func() {
	s.mu.Lock()
	id := s.nextCB
	s.nextCB++
	s.taps[id] = fn
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.taps, id)
		s.mu.Unlock()
	}
}

func (s *KVMSerialConsoleSession) OnStateChange(fn func(protocol.SessionState, error)) func() {
	s.mu.Lock()
	id := s.nextCB
	s.nextCB++
	s.stateCBs[id] = fn
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.stateCBs, id)
		s.mu.Unlock()
	}
}

func (s *KVMSerialConsoleSession) emitFrame(dir protocol.Direction, data []byte) {
	s.mu.RLock()
	cbs := make([]func(protocol.Frame), 0, len(s.taps))
	for _, fn := range s.taps {
		cbs = append(cbs, fn)
	}
	s.mu.RUnlock()
	if len(cbs) == 0 {
		return
	}
	cp := append([]byte(nil), data...)
	f := protocol.Frame{
		Timestamp: time.Now(),
		Direction: dir,
		Payload:   cp,
	}
	for _, fn := range cbs {
		fn(f)
	}
}

func (s *KVMSerialConsoleSession) setState(next protocol.SessionState, err error) {
	s.mu.Lock()
	s.state = next
	cbs := make([]func(protocol.SessionState, error), 0, len(s.stateCBs))
	for _, fn := range s.stateCBs {
		cbs = append(cbs, fn)
	}
	s.mu.Unlock()
	for _, fn := range cbs {
		fn(next, err)
	}
}

func (s *KVMSerialConsoleSession) Read(p []byte) (int, error) {
	n, err := s.stream.Read(p)
	if n > 0 {
		s.rxBytes.Add(uint64(n))
		s.rxFrames.Add(1)
		s.emitFrame(protocol.DirRX, p[:n])
	}
	if err != nil && !s.closed.Load() {
		if errors.Is(err, io.EOF) {
			s.setState(protocol.StateClosed, nil)
		} else {
			s.setState(protocol.StateError, err)
		}
	}
	return n, err
}

func (s *KVMSerialConsoleSession) Write(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	n, err := s.stream.Write(p)
	if n > 0 {
		s.txBytes.Add(uint64(n))
		s.txFrames.Add(1)
		s.emitFrame(protocol.DirTX, p[:n])
	}
	return n, err
}

func (s *KVMSerialConsoleSession) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		_ = s.stream.Close()
		if s.handle != nil {
			_ = s.handle.Close()
		}
		s.setState(protocol.StateClosed, nil)
	}
	return nil
}

// ============================================================================
// Ephemeral Loopback SPICE Tunnel + Local virt-viewer / remote-viewer Launcher
// ============================================================================

// LaunchSPICEExternalViewerViaTunnel creates a local 127.0.0.1:0 loopback forwarder tunneling to the hypervisor's
// private SPICE TCP port or Unix domain socket, copies the spice://127.0.0.1:<port> URL to clipboard,
// and launches local remote-viewer / virt-viewer asynchronously without blocking the Main UI Thread.
func (a *AppState) LaunchSPICEExternalViewerViaTunnel(rawHypervisorURI, vmName string, spiceGfx libvirt.DomainGraphics) {
	hostTab, boundSSH, useSudo, sudoPW := a.resolveHypervisorContextByURI(rawHypervisorURI)
	a.LaunchSPICEExternalViewerViaTunnelWithContext(rawHypervisorURI, hostTab, boundSSH, useSudo, sudoPW, vmName, spiceGfx)
}

// LaunchSPICEExternalViewerViaTunnelWithContext preserves bound SSH session and sudo elevation when dialing the hypervisor SPICE endpoint.
func (a *AppState) LaunchSPICEExternalViewerViaTunnelWithContext(
	rawHypervisorURI string,
	hostTab *TabSession,
	boundSSH *protocol.SSHSession,
	useSudo bool,
	sudoPW string,
	vmName string,
	spiceGfx libvirt.DomainGraphics,
) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		handle, err := a.ConnectKVMHypervisor(ctx, rawHypervisorURI, hostTab, boundSSH, nil, useSudo, sudoPW)
		cancel()
		if err != nil {
			a.PostUI(func() {
				a.StatusBanner.Set("SPICE tunnel failed: " + err.Error())
			})
			return
		}

		// Re-fetch live SPICE port/socket in case VM just booted
		rCtx, rCancel := context.WithTimeout(context.Background(), 5*time.Second)
		if ref, lErr := handle.Client.LookupDomainByName(rCtx, vmName); lErr == nil {
			if xmlStr, xErr := handle.Client.GetDomainXMLDesc(rCtx, ref, libvirt.DomainXMLSecure); xErr == nil {
				if cfg, pErr := libvirt.ParseDomainXML(xmlStr); pErr == nil {
					if g, ok := cfg.PreferredSPICE(); ok {
						spiceGfx = g
					}
				}
			}
		}
		rCancel()
		// Close RPC client; keep SSH tunnel handle open for port forwarding!
		_ = handle.Client.Close()
		handle.Client = nil

		if spiceGfx.Socket == "" && spiceGfx.Port <= 0 {
			_ = handle.Close()
			a.PostUI(func() {
				a.StatusBanner.Set("SPICE port is not active (ensure VM is running)")
			})
			return
		}

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			_ = handle.Close()
			a.PostUI(func() {
				a.StatusBanner.Set("Local SPICE listener error: " + err.Error())
			})
			return
		}

		localAddr := ln.Addr().String()
		spiceURL := "spice://" + localAddr
		if spiceGfx.Passwd != "" {
			spiceURL += "?password=" + url.QueryEscape(spiceGfx.Passwd)
		}

		listenHost := strings.TrimSpace(spiceGfx.Listen)
		if listenHost == "" || listenHost == "0.0.0.0" || listenHost == "::" {
			listenHost = "127.0.0.1"
		}

		// Auto-expire idle ephemeral listener after 30 minutes or when viewer disconnects.
		appCtx := a.LifecycleContext()
		a.SafeGo("kvm-spice-tunnel", func(_ context.Context) {
			listenerDone := make(chan struct{})
			defer func() {
				close(listenerDone)
				_ = ln.Close()
				_ = handle.Close()
			}()
			var activeConns atomic.Int32
			var hadClient atomic.Bool
			a.SafeGo("kvm-spice-idle-expiry", func(_ context.Context) {
				tmr := time.NewTimer(30 * time.Minute)
				defer tmr.Stop()
				select {
				case <-listenerDone:
					return
				case <-appCtx.Done():
					_ = ln.Close()
					return
				case <-tmr.C:
					if activeConns.Load() == 0 {
						_ = ln.Close()
					}
				}
			})
			for {
				clientConn, aErr := ln.Accept()
				if aErr != nil {
					return
				}
				hadClient.Store(true)
				activeConns.Add(1)
				a.SafeGo("kvm-spice-client", func(_ context.Context) {
					cc := clientConn
					defer func() {
						_ = cc.Close()
						if activeConns.Add(-1) == 0 && hadClient.Load() {
							// Keep listener alive briefly for SPICE multi-channel connections (display/inputs/cursor/main)!
							tmr := time.NewTimer(45 * time.Second)
							defer tmr.Stop()
							select {
							case <-listenerDone:
							case <-appCtx.Done():
								_ = ln.Close()
							case <-tmr.C:
								if activeConns.Load() == 0 {
									_ = ln.Close()
								}
							}
						}
					}()
					dCtx, dCancel := context.WithTimeout(appCtx, 8*time.Second)
					var remoteConn net.Conn
					var dErr error
					if spiceGfx.Socket != "" {
						remoteConn, dErr = handle.DialHypervisorUnix(dCtx, spiceGfx.Socket)
					} else {
						remoteConn, dErr = handle.DialHypervisorTCP(dCtx, net.JoinHostPort(listenHost, strconv.Itoa(spiceGfx.Port)))
					}
					dCancel()
					if dErr != nil {
						return
					}
					defer remoteConn.Close()
					done := make(chan struct{}, 2)
					go func() { _, _ = io.Copy(remoteConn, cc); done <- struct{}{} }()
					go func() { _, _ = io.Copy(cc, remoteConn); done <- struct{}{} }()
					<-done
				})
			}
		})

		// Launch local remote-viewer / virt-viewer if available, else fall back to OS URI handler.
		launched := false
		for _, binName := range []string{"remote-viewer", "virt-viewer"} {
			if binPath, lErr := exec.LookPath(binName); lErr == nil && binPath != "" {
				cmd := exec.Command(binPath, "--title", "myterm SPICE · "+vmName, "spice://"+localAddr)
				sysfallback.HideSubprocessWindow(cmd)
				if sErr := cmd.Start(); sErr == nil {
					launched = true
					a.SafeGo("kvm-spice-viewer-wait", func(_ context.Context) { _ = cmd.Wait() })
					break
				}
			}
		}
		if !launched {
			_ = sysfallback.OpenHostURLOrFile(spiceURL)
		}

		safeSpiceEndpoint := "spice://" + localAddr
		a.PostUI(func() {
			a.CopyTextToClipboard(safeSpiceEndpoint)
			a.StatusBanner.Set(fmt.Sprintf(a.TP("kvm.spice_tunnel_ok"), safeSpiceEndpoint))
		})
	}()
}

const kvmAutoStartSuppressionTTL = 120 * time.Second

type kvmSuppressionKey struct {
	app  *AppState
	host string
	vm   string
}

var (
	kvmAutoStartSuppressMu    sync.Mutex
	kvmAutoStartSuppressUntil = map[kvmSuppressionKey]time.Time{}
)

func normalizeKVMSuppressionHost(hostHint string) string {
	h := strings.TrimSpace(hostHint)
	if h == "" {
		return "local"
	}
	if strings.Contains(h, "://") {
		if parsed, err := ParseLibvirtConnectionURI(h); err == nil {
			h = strings.TrimSpace(parsed.SSHHost)
		} else if u, uErr := url.Parse(h); uErr == nil {
			h = strings.TrimSpace(u.Hostname())
		}
	}
	low := strings.ToLower(h)
	if low == "" || low == "local" || low == "localhost" || low == "127.0.0.1" {
		return "local"
	}
	return low
}

func normalizeKVMSuppressionVM(vmName string) string {
	return strings.ToLower(strings.TrimSpace(vmName))
}

func forceLibvirtURIAutoStartFalse(rawURI string) string {
	sch := ExtractURIScheme(rawURI)
	if sch != "libvirt" && sch != "libvirt+ssh" {
		return rawURI
	}
	parsed, err := ParseLibvirtConnectionURI(rawURI)
	if err != nil {
		return rawURI
	}
	parsed.AutoStartVM = false
	return BuildCanonicalLibvirtURI(parsed)
}

// NotifyKVMVMIntentionalPowerDown records a 120-second auto-start suppression lease for vmName,
// disables AutoStartVM on handle when non-nil, and pauses auto-reconnect / strips autostart on
// any open tab targeting that VM so shutting down a VM never silently boots it back on.
func (a *AppState) NotifyKVMVMIntentionalPowerDown(handle *KVMHypervisorHandle, hostHint, vmName string) {
	vmKey := normalizeKVMSuppressionVM(vmName)
	if vmKey == "" {
		return
	}
	if handle != nil {
		handle.Parsed.AutoStartVM = false
		if strings.TrimSpace(hostHint) == "" {
			hostHint = handle.Parsed.SSHHost
			if hostHint == "" {
				hostHint = handle.HostName
			}
		}
	}
	hostKey := normalizeKVMSuppressionHost(hostHint)
	exp := time.Now().Add(kvmAutoStartSuppressionTTL)

	kvmAutoStartSuppressMu.Lock()
	kvmAutoStartSuppressUntil[kvmSuppressionKey{app: a, host: hostKey, vm: vmKey}] = exp
	if handle != nil && handle.HostName != "" {
		altHost := normalizeKVMSuppressionHost(handle.HostName)
		if altHost != hostKey {
			kvmAutoStartSuppressUntil[kvmSuppressionKey{app: a, host: altHost, vm: vmKey}] = exp
		}
	}
	kvmAutoStartSuppressMu.Unlock()

	if a == nil || a.Tabs == nil {
		return
	}
	var matchedTabs []*TabSession
	for _, tab := range a.Tabs.Peek() {
		if tab == nil || tab.Kind != TabKindSession {
			continue
		}
		sch := ExtractURIScheme(tab.RawURI)
		if sch != "libvirt" && sch != "libvirt+ssh" {
			continue
		}
		parsed, err := ParseLibvirtConnectionURI(tab.RawURI)
		if err != nil || normalizeKVMSuppressionVM(parsed.VMName) != vmKey {
			continue
		}
		tabHost := normalizeKVMSuppressionHost(parsed.SSHHost)
		if hostKey != "local" && tabHost != hostKey {
			continue
		}
		tab.RawURI = forceLibvirtURIAutoStartFalse(tab.RawURI)
		tab.autoReconnTimerGen.Add(1)
		matchedTabs = append(matchedTabs, tab)
	}
	if len(matchedTabs) > 0 {
		a.RunOnUI(func() {
			for _, tab := range matchedTabs {
				if tab.AutoReconnectPaused != nil {
					tab.AutoReconnectPaused.Set(true)
				}
				if tab.AutoReconnectStatus != nil {
					tab.AutoReconnectStatus.Set("")
				}
			}
		})
	}
}

// ClearKVMVMIntentionalPowerDown clears any active auto-start suppression lease for vmName
// when the user explicitly starts, reboots, resets, or resumes the virtual machine.
func (a *AppState) ClearKVMVMIntentionalPowerDown(hostHint, vmName string) {
	vmKey := normalizeKVMSuppressionVM(vmName)
	if vmKey == "" {
		return
	}
	hostKey := normalizeKVMSuppressionHost(hostHint)
	kvmAutoStartSuppressMu.Lock()
	delete(kvmAutoStartSuppressUntil, kvmSuppressionKey{app: a, host: hostKey, vm: vmKey})
	// Also clear matching entries for the same (app, vm) when hostHint is empty.
	if strings.TrimSpace(hostHint) == "" {
		for k := range kvmAutoStartSuppressUntil {
			if k.app == a && k.vm == vmKey {
				delete(kvmAutoStartSuppressUntil, k)
			}
		}
	}
	kvmAutoStartSuppressMu.Unlock()
}

// IsKVMVMAutoStartSuppressed reports whether an unexpired intentional power-down lease exists for vmName.
func (a *AppState) IsKVMVMAutoStartSuppressed(hostHint, vmName string) bool {
	vmKey := normalizeKVMSuppressionVM(vmName)
	if vmKey == "" {
		return false
	}
	hostKey := normalizeKVMSuppressionHost(hostHint)
	now := time.Now()
	kvmAutoStartSuppressMu.Lock()
	defer kvmAutoStartSuppressMu.Unlock()
	key := kvmSuppressionKey{app: a, host: hostKey, vm: vmKey}
	exp, ok := kvmAutoStartSuppressUntil[key]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(kvmAutoStartSuppressUntil, key)
		return false
	}
	return true
}


// ============================================================================
// KVM Console Port Context Preservation, In-Place Serial Switching & Host Net Inventory
// ============================================================================

// ExtractKVMTabHostContext recovers the bound SSH hypervisor tab and live *protocol.SSHSession for an open KVM tab
// so switching between VNC, Serial Console, Guest SSH, and KVM Studio never drops active SSH/sudo context.
func (a *AppState) ExtractKVMTabHostContext(tab *TabSession) (*TabSession, *protocol.SSHSession) {
	if a == nil || tab == nil {
		return nil, nil
	}
	hostTab, boundSSH, _, _ := a.resolveHypervisorContextByURI(tab.RawURI)
	if boundSSH == nil && tab.BoundRemoteSSH != nil {
		boundSSH = tab.BoundRemoteSSH
	}
	if boundSSH == nil {
		if sess := tab.Session(); sess != nil {
			type handleGetter interface {
				KVMHandle() (*KVMHypervisorHandle, string)
			}
			if hg, ok := sess.(handleGetter); ok {
				if h, _ := hg.KVMHandle(); h != nil && !h.OwnsSSH && h.SSHSess != nil {
					boundSSH = h.SSHSess
				}
			}
		}
	}
	return hostTab, boundSSH
}

// LookupKVMTabConsoles returns all discovered <serial> and <console> devices for vmName on tab (or cached KVM Studio state).
func (a *AppState) LookupKVMTabConsoles(tab *TabSession, vmName string) []libvirt.DomainConsoleDevice {
	if tab != nil {
		if sess := tab.Session(); sess != nil {
			if prov, ok := sess.(kvmConsoleInventoryProvider); ok {
				if list := prov.AvailableConsoles(); len(list) > 0 {
					return list
				}
			}
		}
	}
	if a != nil && vmName != "" {
		wantKey := ""
		if tab != nil {
			wantKey = canonicalLibvirtHostDedupKey(tab.RawURI)
		}
		for _, tb := range a.Tabs.Peek() {
			if tb != nil && tb.Kind == TabKindKVM {
				st := getKVMStudioForTab(tb)
				if wantKey != "" && canonicalLibvirtHostDedupKey(st.TargetURI.Peek()) != wantKey {
					continue
				}
				for _, dm := range st.Domains.Peek() {
					if dm.Ref.Name == vmName && len(dm.Config.Consoles) > 0 {
						return append([]libvirt.DomainConsoleDevice(nil), dm.Config.Consoles...)
					}
				}
			}
		}
	}
	return nil
}

// LookupKVMTabActiveConsoleDev returns the currently connected console device alias (e.g. "serial0") for tab.
func (a *AppState) LookupKVMTabActiveConsoleDev(tab *TabSession) string {
	if tab == nil {
		return "serial0"
	}
	if sess := tab.Session(); sess != nil {
		if prov, ok := sess.(kvmConsoleInventoryProvider); ok {
			if dev := strings.TrimSpace(prov.ActiveConsoleDev()); dev != "" {
				return dev
			}
		}
	}
	if parsed, err := ParseLibvirtConnectionURI(tab.RawURI); err == nil && parsed.ConsoleDev != "" {
		return parsed.ConsoleDev
	}
	return "serial0"
}

// SwitchKVMSerialConsoleDevice switches an open KVM Serial Console tab in-place to target console alias devName (e.g. "serial1", "console0").
func (a *AppState) SwitchKVMSerialConsoleDevice(tab *TabSession, devName string) {
	if a == nil || tab == nil {
		return
	}
	parsed, err := ParseLibvirtConnectionURI(tab.RawURI)
	if err != nil || parsed.VMName == "" {
		return
	}
	_, boundSSH := a.ExtractKVMTabHostContext(tab)
	if boundSSH != nil && tab.BoundRemoteSSH == nil {
		tab.BoundRemoteSSH = boundSSH
	}
	devName = strings.TrimSpace(devName)
	parsed.View = "console"
	parsed.ConsoleDev = devName
	tab.RawURI = BuildCanonicalLibvirtURI(parsed)
	if tab.Subtitle != nil {
		tab.Subtitle.Set(tab.RawURI)
	}
	if tab.CustomTitleLocked == nil || !tab.CustomTitleLocked.Peek() {
		newTitle := "TTY · " + parsed.VMName
		if devName != "" {
			newTitle += " (" + devName + ")"
		}
		tab.Title.Set(newTitle)
	}
	if tab.Term != nil && devName != "" {
		tab.Term.Feed([]byte(fmt.Sprintf("\r\n\x1b[90m─── Switching VM console stream -> %s ───\x1b[0m\r\n", devName)))
	}
	a.ReconnectTab(tab)
}

// SwitchSerialHardwareTabInPlace switches an active local or SSH-tunneled hardware UART tab (serial://) to a different port or baud rate in-place.
func (a *AppState) SwitchSerialHardwareTabInPlace(tab *TabSession, newPortPath string, newBaud int) {
	if a == nil || tab == nil {
		return
	}
	sch := ExtractURIScheme(tab.RawURI)
	if sch != "serial" && sch != "serial-ssh" {
		return
	}
	drv, ok := a.Registry.DriverByName("serial")
	if !ok {
		return
	}
	schema := drv.Schema()
	_, cfg, err := protocol.ParseURI(tab.RawURI)
	if err != nil {
		return
	}
	if strings.TrimSpace(newPortPath) != "" {
		cfg["path"] = strings.TrimSpace(newPortPath)
	}
	if newBaud > 0 {
		cfg["baud"] = newBaud
	}
	nextURI := protocol.FormatURI(sch, cfg, true, &schema)
	tab.RawURI = nextURI
	if tab.Subtitle != nil {
		tab.Subtitle.Set(CompactEndpoint(nextURI))
	}
	if (tab.CustomTitleLocked == nil || !tab.CustomTitleLocked.Peek()) && strings.TrimSpace(newPortPath) != "" {
		tab.Title.Set(strings.TrimSpace(newPortPath))
	}
	a.ReconnectTab(tab)
}

// KVMHostNetInventory aggregates virtual networks, host Linux bridges, and physical NICs discovered on a hypervisor.
type KVMHostNetInventory struct {
	VirtualNetworks  []libvirt.NetworkSummary
	HostBridges      []string
	HostPhysicalNICs []string
}

func isEphemeralHypervisorNetDev(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "lo" || strings.HasPrefix(low, "lo") && len(low) <= 3 {
		return true
	}
	for _, pfx := range []string{"vnet", "veth", "tap", "macvtap", "macvlan", "docker", "cni", "flannel", "cali", "virbr"} {
		if strings.HasPrefix(low, pfx) && strings.HasSuffix(low, "-nic") {
			return true
		}
		if pfx != "virbr" && pfx != "docker" && strings.HasPrefix(low, pfx) {
			return true
		}
	}
	return false
}

// DiscoverHypervisorNetInventory inspects libvirt virtual networks plus real host bridge and physical NIC devices.
func DiscoverHypervisorNetInventory(ctx context.Context, handle *KVMHypervisorHandle) KVMHostNetInventory {
	var inv KVMHostNetInventory
	if handle == nil {
		return inv
	}
	if handle.Client != nil {
		if nets, err := handle.Client.ListNetworkSummaries(ctx); err == nil {
			inv.VirtualNetworks = nets
		}
	}
	seenBr := make(map[string]bool)
	seenPhys := make(map[string]bool)
	addBr := func(nm string) {
		nm = strings.TrimSpace(nm)
		if nm == "" || seenBr[nm] || strings.HasSuffix(nm, "-nic") {
			return
		}
		seenBr[nm] = true
		inv.HostBridges = append(inv.HostBridges, nm)
	}
	addPhys := func(nm string) {
		nm = strings.TrimSpace(nm)
		if nm == "" || seenPhys[nm] || seenBr[nm] || isEphemeralHypervisorNetDev(nm) || strings.HasPrefix(nm, "virbr") {
			return
		}
		seenPhys[nm] = true
		inv.HostPhysicalNICs = append(inv.HostPhysicalNICs, nm)
	}

	// Probe /sys/class/net over SSH when connected to a remote Linux KVM host, or locally on Linux.
	const sysfsNetProbeCmd = `for d in /sys/class/net/*; do [ -e "$d" ] || continue; n="${d##*/}"; if [ -d "$d/bridge" ]; then echo "B:$n"; else echo "I:$n"; fi; done`
	probedSysfs := false
	if handle.SSHSess != nil {
		pCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		out, err := handle.SSHSess.ExecCommand(pCtx, sysfsNetProbeCmd)
		cancel()
		if err == nil && strings.TrimSpace(out) != "" {
			probedSysfs = true
			var physCandidates []string
			for _, ln := range strings.Split(out, "\n") {
				ln = strings.TrimSpace(ln)
				if strings.HasPrefix(ln, "B:") {
					addBr(strings.TrimPrefix(ln, "B:"))
				} else if strings.HasPrefix(ln, "I:") {
					physCandidates = append(physCandidates, strings.TrimPrefix(ln, "I:"))
				}
			}
			for _, pc := range physCandidates {
				addPhys(pc)
			}
		}
	} else if runtime.GOOS == "linux" {
		if ents, err := os.ReadDir("/sys/class/net"); err == nil && len(ents) > 0 {
			probedSysfs = true
			var physCandidates []string
			for _, ent := range ents {
				nm := ent.Name()
				if st, sErr := os.Stat("/sys/class/net/" + nm + "/bridge"); sErr == nil && st.IsDir() {
					addBr(nm)
				} else {
					physCandidates = append(physCandidates, nm)
				}
			}
			for _, pc := range physCandidates {
				addPhys(pc)
			}
		}
	}
	if !probedSysfs && !handle.Parsed.IsSSH {
		if ifaces, err := net.Interfaces(); err == nil {
			for _, ifc := range ifaces {
				if ifc.Flags&net.FlagLoopback != 0 {
					continue
				}
				if strings.HasPrefix(ifc.Name, "br") || strings.HasPrefix(ifc.Name, "bridge") {
					addBr(ifc.Name)
				} else {
					addPhys(ifc.Name)
				}
			}
		}
	}
	// Also record bridges explicitly referenced by virtual networks so bridge mode can see them if needed.
	for _, vn := range inv.VirtualNetworks {
		if vn.Bridge != "" && vn.ForwardMode == "bridge" {
			addBr(vn.Bridge)
		}
	}
	sort.Strings(inv.HostBridges)
	sort.Strings(inv.HostPhysicalNICs)
	return inv
}
