// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file k8s_studio_view.go
 * @brief Kubernetes Cluster & Pod Manager (TabKindK8s) under the Virtualization family
 *        (FamilyVirt), supporting multiple concurrent cluster tabs, Kubeconfig multi-context
 *        loading, Bearer Token & SSH Jump Host transport, 4-KPI Cluster & Node management
 *        (Cordon / Uncordon), Workload Scaling & Rollout Restart, 1-Click Pod Terminal
 *        (vtterm PTY) & Container VFS File Browser tabs, Live Pod Log streaming, inline
 *        Manifest JSON editing, and Local-to-Pod TCP Port-Forwarding.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/nothing/dialog"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/k8sproto"
	"myterm/pkg/protocol"
)

// TabKindK8s identifies a Main-View Kubernetes Cluster Manager tab.
const TabKindK8s TabKind = "k8s"

const k8sAccentHex = "#326ce5" // Signature Kubernetes Royal Blue

// RegisterK8sDriver registers the Kubernetes protocol driver with SSH jump-host bridging.
func RegisterK8sDriver(app *AppState, reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	drv := k8sproto.NewDriver()
	if app != nil {
		drv.SSHResolver = app.resolveK8sSSHTransport
	}
	_ = reg.Register(drv)
}

func (a *AppState) resolveK8sSSHTransport(ctx context.Context, cfg k8sproto.EndpointConfig) (protocol.TransportDialer, error) {
	if a == nil {
		return nil, errors.New("k8s: workbench app state unavailable")
	}
	bmID := strings.TrimSpace(cfg.SSHBookmarkID)
	if strings.HasPrefix(bmID, "tab:") {
		tabID := strings.TrimPrefix(bmID, "tab:")
		for _, t := range a.Tabs.Peek() {
			if t != nil && t.ID == tabID {
				if sshSess, ok := t.Session().(*protocol.SSHSession); ok && sshSess != nil && sshSess.State() == protocol.StateConnected {
					return sshSess.Dialer(), nil
				}
			}
		}
	}

	targetSSHURI := ""
	if bmID != "" && !strings.HasPrefix(bmID, "tab:") {
		for _, bm := range a.Bookmarks.Peek() {
			if bm.ID == bmID && ExtractURIScheme(bm.URI) == "ssh" {
				targetSSHURI = bm.URI
				break
			}
		}
	}
	if targetSSHURI == "" {
		for _, t := range a.Tabs.Peek() {
			if t == nil || t.Kind != TabKindSession {
				continue
			}
			sshSess, ok := t.Session().(*protocol.SSHSession)
			if !ok || sshSess == nil || sshSess.State() != protocol.StateConnected {
				continue
			}
			if _, pCfg, pErr := protocol.ParseURI(t.RawURI); pErr == nil {
				p := pCfg.Int("port")
				if p <= 0 {
					p = 22
				}
				wantP := cfg.SSHPort
				if wantP <= 0 {
					wantP = 22
				}
				if strings.EqualFold(pCfg.String("host"), cfg.SSHHost) && p == wantP {
					if cfg.SSHUser == "" || strings.EqualFold(pCfg.String("user"), cfg.SSHUser) {
						return sshSess.Dialer(), nil
					}
				}
			}
		}
		if strings.TrimSpace(cfg.SSHHost) == "" {
			return nil, errors.New("k8s+ssh: missing SSH jump host")
		}
		port := cfg.SSHPort
		if port <= 0 {
			port = 22
		}
		u := &url.URL{
			Scheme: "ssh",
			Host:   net.JoinHostPort(cfg.SSHHost, strconv.Itoa(port)),
		}
		if cfg.SSHUser != "" {
			u.User = url.User(cfg.SSHUser)
		}
		targetSSHURI = u.String()
	}

	if a.Registry == nil {
		return nil, errors.New("k8s+ssh: protocol registry unavailable")
	}
	sess, err := a.Registry.OpenURI(ctx, targetSSHURI, protocol.WithAuthPromptCallback(a.PromptSSHAuthChallenge))
	if err != nil {
		return nil, err
	}
	sshSess, ok := sess.(*protocol.SSHSession)
	if !ok || sshSess == nil {
		_ = sess.Close()
		return nil, errors.New("k8s+ssh: target session is not SSH")
	}
	return sshSess.Dialer(), nil
}

// --- New Connection -> Virtualization -> Kubernetes Form State ---

type K8sNewConnUIState struct {
	ConnMode       *ui.Signal[string] // "token", "kubeconfig", "ssh"
	Host           *ui.Signal[string]
	Port           *ui.Signal[string]
	Token          *ui.Signal[string]
	KubeconfigPath *ui.Signal[string]
	ContextName    *ui.Signal[string]
	ContextOptions *ui.Signal[[]string]
	Namespace      *ui.Signal[string]
	Insecure       *ui.Signal[bool]

	SSHSourceMode *ui.Signal[string] // "saved" or "custom"
	SavedSSHID    *ui.Signal[string]
	SSHHost       *ui.Signal[string]
	SSHPort       *ui.Signal[string]
	SSHUser       *ui.Signal[string]
}

var k8sNewConnUIStore sync.Map // map[*AppState]*K8sNewConnUIState

func (a *AppState) ensureK8sNewConnUI() *K8sNewConnUIState {
	if a == nil {
		return newK8sNewConnUIState()
	}
	if v, ok := k8sNewConnUIStore.Load(a); ok {
		return v.(*K8sNewConnUIState)
	}
	st := newK8sNewConnUIState()
	actual, _ := k8sNewConnUIStore.LoadOrStore(a, st)
	return actual.(*K8sNewConnUIState)
}

func newK8sNewConnUIState() *K8sNewConnUIState {
	defKC := k8sproto.DefaultKubeconfigPath()
	return &K8sNewConnUIState{
		ConnMode:       ui.NewSignal("token"),
		Host:           ui.NewSignal(""),
		Port:           ui.NewSignal("6443"),
		Token:          ui.NewSignal(""),
		KubeconfigPath: ui.NewSignal(defKC),
		ContextName:    ui.NewSignal(""),
		ContextOptions: ui.NewSignalFunc([]string{}, nil),
		Namespace:      ui.NewSignal("default"),
		Insecure:       ui.NewSignal(true),
		SSHSourceMode:  ui.NewSignal("saved"),
		SavedSSHID:     ui.NewSignal(""),
		SSHHost:        ui.NewSignal(""),
		SSHPort:        ui.NewSignal("22"),
		SSHUser:        ui.NewSignal("root"),
	}
}

func (a *AppState) resetK8sNewConnUI() {
	// Keep user's last kubeconfig path intact while clearing transient secrets
	st := a.ensureK8sNewConnUI()
	st.Token.Set("")
}

func (a *AppState) loadKubeconfigContextsIntoSignal(kcPath string, optsSig *ui.Signal[[]string], selSig *ui.Signal[string]) {
	a.loadKubeconfigContextsInternal(kcPath, optsSig, selSig, nil, false)
}

func (a *AppState) loadKubeconfigContextsInternal(kcPath string, optsSig *ui.Signal[[]string], selSig *ui.Signal[string], nsSig *ui.Signal[string], silent bool) {
	cleanPath := strings.TrimSpace(kcPath)
	if cleanPath == "" {
		if !silent && a != nil {
			a.ToastError("Kubeconfig", a.TP("k8s.err_target_required"))
		}
		return
	}
	kc, err := k8sproto.LoadKubeconfigFile(cleanPath)
	if err != nil {
		if !silent && a != nil {
			a.ToastError("Kubeconfig", err.Error())
		}
		return
	}
	var names []string
	for name := range kc.Contexts {
		names = append(names, name)
	}
	sort.Strings(names)
	optsSig.Set(names)
	curSel := strings.TrimSpace(selSig.Peek())
	found := false
	for _, n := range names {
		if n == curSel {
			found = true
			break
		}
	}
	if !found {
		if kc.CurrentContext != "" {
			curSel = kc.CurrentContext
			selSig.Set(curSel)
		} else if len(names) > 0 {
			curSel = names[0]
			selSig.Set(curSel)
		}
	}
	if nsSig != nil && curSel != "" {
		if ctxEntry, ok := kc.Contexts[curSel]; ok && strings.TrimSpace(ctxEntry.Namespace) != "" {
			nsSig.Set(strings.TrimSpace(ctxEntry.Namespace))
		}
	}
}

// SyncK8sNewConnIntoSnapshot projects K8sNewConnUIState into protocol.ConfigMap and returns (scheme, canonicalURI).
func (a *AppState) SyncK8sNewConnIntoSnapshot(d *NewConnDialogState, snap protocol.ConfigMap) (string, string) {
	st := a.ensureK8sNewConnUI()
	mode := st.ConnMode.Peek()
	ns := strings.TrimSpace(st.Namespace.Peek())
	if ns == "" {
		ns = "default"
	}
	p, err := strconv.Atoi(strings.TrimSpace(st.Port.Peek()))
	if err != nil || p <= 0 {
		p = k8sproto.DefaultAPIPort
	}

	cfg := k8sproto.EndpointConfig{
		Namespace:   ns,
		BearerToken: strings.TrimSpace(st.Token.Peek()),
		InsecureTLS: st.Insecure.Peek(),
	}

	switch mode {
	case "kubeconfig":
		cfg.Scheme = "k8s"
		cfg.Mode = k8sproto.ModeAPIServer
		cfg.KubeconfigPath = strings.TrimSpace(st.KubeconfigPath.Peek())
		cfg.ContextName = strings.TrimSpace(st.ContextName.Peek())
		snap["kubeconfig"] = cfg.KubeconfigPath
		snap["context"] = cfg.ContextName
		snap["host"] = "kubeconfig"
		snap["port"] = p

	case "ssh":
		cfg.Scheme = "k8s+ssh"
		cfg.Mode = k8sproto.ModeSSHTunnel
		host := strings.TrimSpace(st.Host.Peek())
		if host == "" {
			host = "127.0.0.1"
		}
		cfg.Host = host
		cfg.Port = p
		cfg.APIServerURL = "https://" + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(p))
		if st.SSHSourceMode.Peek() == "saved" {
			selID := strings.TrimSpace(st.SavedSSHID.Peek())
			cfg.SSHBookmarkID = selID
			for _, bm := range a.Bookmarks.Peek() {
				if bm.ID == selID {
					if _, pCfg, pErr := protocol.ParseURI(bm.URI); pErr == nil {
						cfg.SSHHost = pCfg.String("host")
						cfg.SSHPort = pCfg.Int("port")
						cfg.SSHUser = pCfg.String("user")
					}
				}
			}
		} else {
			cfg.SSHHost = strings.TrimSpace(st.SSHHost.Peek())
			sp, _ := strconv.Atoi(strings.TrimSpace(st.SSHPort.Peek()))
			if sp <= 0 {
				sp = 22
			}
			cfg.SSHPort = sp
			cfg.SSHUser = strings.TrimSpace(st.SSHUser.Peek())
		}
		if cfg.SSHHost == "" {
			cfg.SSHHost = "localhost"
		}
		snap["host"] = cfg.SSHHost
		snap["port"] = p

	default: // "token"
		cfg.Scheme = "k8s"
		cfg.Mode = k8sproto.ModeAPIServer
		cfg.Host = strings.TrimSpace(st.Host.Peek())
		cfg.Port = p
		snap["host"] = cfg.Host
		snap["port"] = p
	}

	snap["token"] = cfg.BearerToken
	snap["ns"] = cfg.Namespace
	snap["insecure"] = cfg.InsecureTLS
	return cfg.Scheme, cfg.FormatURI()
}

// LoadK8sBookmarkIntoDialog hydrates K8sNewConnUIState from a saved Bookmark for editing.
func (a *AppState) LoadK8sBookmarkIntoDialog(bm Bookmark) bool {
	if a == nil || !k8sproto.IsK8sURI(bm.URI) {
		return false
	}
	cfg, err := k8sproto.ParseURI(bm.URI)
	if err != nil {
		return false
	}
	st := a.ensureK8sNewConnUI()
	st.Token.Set(cfg.BearerToken)
	st.Insecure.Set(cfg.InsecureTLS)
	if cfg.Namespace != "" {
		st.Namespace.Set(cfg.Namespace)
	}
	if cfg.Port > 0 {
		st.Port.Set(strconv.Itoa(cfg.Port))
	}

	switch {
	case cfg.Mode == k8sproto.ModeSSHTunnel:
		st.ConnMode.Set("ssh")
		st.Host.Set(cfg.Host)
		if cfg.SSHBookmarkID != "" {
			st.SSHSourceMode.Set("saved")
			st.SavedSSHID.Set(cfg.SSHBookmarkID)
		} else {
			st.SSHSourceMode.Set("custom")
			st.SSHHost.Set(cfg.SSHHost)
			sp := cfg.SSHPort
			if sp <= 0 {
				sp = 22
			}
			st.SSHPort.Set(strconv.Itoa(sp))
			st.SSHUser.Set(cfg.SSHUser)
		}
	case cfg.KubeconfigPath != "" && cfg.Host == "":
		st.ConnMode.Set("kubeconfig")
		st.KubeconfigPath.Set(cfg.KubeconfigPath)
		st.ContextName.Set(cfg.ContextName)
		a.loadKubeconfigContextsInternal(cfg.KubeconfigPath, st.ContextOptions, st.ContextName, nil, true)
	default:
		st.ConnMode.Set("token")
		st.Host.Set(cfg.Host)
	}
	return true
}

func labeledFullWidthControl(label func() string, control func()) {
	ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
		ui.Text(label).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		control()
	})
}

// RenderNewConnK8sSection renders the Kubernetes connection form inside New Connection -> Virtualization.
func RenderNewConnK8sSection(app *AppState, d *NewConnDialogState) {
	st := app.ensureK8sNewConnUI()

	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curMode := st.ConnMode.Get()
			modes := []struct {
				id  string
				key string
			}{
				{"token", "k8s.mode_token"},
				{"kubeconfig", "k8s.mode_kubeconfig"},
				{"ssh", "k8s.mode_ssh"},
			}
			ui.Row().Style(
				s.Gap(4), s.Padding(3), s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Wrap(true), s.Width(s.Fill),
			).Children(func() {
				for _, m := range modes {
					mID := m.id
					active := curMode == mID
					bg := s.Transparent
					fg := s.Palette.TextMuted
					w := s.Regular
					if active {
						bg = s.Hex(k8sAccentHex)
						fg = s.ContrastText(bg)
						w = s.Semibold
					}
					lbl := app.T(m.key)
					ui.ButtonBase().Label(lbl).OnClick(func() {
						st.ConnMode.Set(mID)
						d.ValidationErr.Set("")
						if mID == "kubeconfig" && len(st.ContextOptions.Peek()) == 0 {
							app.loadKubeconfigContextsInternal(st.KubeconfigPath.Peek(), st.ContextOptions, st.ContextName, st.Namespace, true)
						}
					}).Style(
						s.Grow(1), s.Basis(0), s.MinWidth(110), s.Height(26), s.Padding(0, 8),
						s.Align(s.Center), s.Justify(s.Center), s.Radius(3),
						s.Background(bg), s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(lbl).Style(s.FontSize(11), s.FontWeight(w), s.TextColor(fg), s.SingleLine(true))
					})
				}
			})
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			switch st.ConnMode.Get() {
			case "kubeconfig":
				if len(st.ContextOptions.Peek()) == 0 && strings.TrimSpace(st.KubeconfigPath.Peek()) != "" {
					app.loadKubeconfigContextsInternal(st.KubeconfigPath.Peek(), st.ContextOptions, st.ContextName, st.Namespace, true)
				}
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
						labeledFlexControl(func() string { return app.T("k8s.kubeconfig_path") + " *" }, func() {
							ui.TextInput(st.KubeconfigPath).Placeholder("~/.kube/config").OnSubmit(func() {
								app.loadKubeconfigContextsInternal(st.KubeconfigPath.Peek(), st.ContextOptions, st.ContextName, st.Namespace, false)
							}).Label("K8s Kubeconfig Path").Style(s.Width(s.Fill))
						})
						SecondaryButtonSM(app.T("k8s.btn_browse_kc"), func() {
							app.OpenVisualFilePicker(PickerOpenFile, app.TP("k8s.kubeconfig_path"), st.KubeconfigPath.Peek(), []string{".yaml", ".yml", ".conf"}, func(chosen string) {
								st.KubeconfigPath.Set(chosen)
								app.loadKubeconfigContextsInternal(chosen, st.ContextOptions, st.ContextName, st.Namespace, false)
							})
						})
						SecondaryButtonSM(app.T("k8s.btn_load_ctx"), func() {
							app.loadKubeconfigContextsInternal(st.KubeconfigPath.Peek(), st.ContextOptions, st.ContextName, st.Namespace, false)
						})
					})
					ui.Dynamic(func() {
						ctxs := st.ContextOptions.Get()
						labeledFullWidthControl(func() string { return app.T("k8s.kubeconfig_ctx") }, func() {
							if len(ctxs) > 0 {
								ui.Select(st.ContextName, ctxs).OnChange(func() {
									app.loadKubeconfigContextsInternal(st.KubeconfigPath.Peek(), st.ContextOptions, st.ContextName, st.Namespace, true)
								}).Style(s.Width(s.Fill))
							} else {
								ui.TextInput(st.ContextName).Placeholder("current-context").Label("K8s Context").Style(s.Width(s.Fill))
							}
						})
					})
				})

			case "ssh":
				opts := app.collectPVESSHOptions()
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
						labeledFlexControl(func() string { return app.T("adb.ssh_source") }, func() {
							ui.SelectNamed(st.SSHSourceMode, []string{"saved", "custom"}, func(v string) string {
								if v == "custom" {
									return app.T("adb.ssh_custom")
								}
								return app.T("adb.ssh_saved")
							}).Style(s.Width(s.Fill))
						})
						labeledFlexControl(func() string { return app.T("k8s.api_host") }, func() {
							ui.TextInput(st.Host).Placeholder("127.0.0.1").Label("K8s SSH Remote API Host").Style(s.Width(s.Fill))
						})
						labeledFlexControl(func() string { return app.T("k8s.api_port") }, func() {
							ui.TextInput(st.Port).Placeholder("6443").Keyboard(ui.KeyboardNumber).Label("K8s SSH Remote API Port").Style(s.Width(s.Fill))
						})
					})
					if st.SSHSourceMode.Get() == "saved" && len(opts) > 0 {
						ids := make([]string, len(opts))
						lbls := make(map[string]string, len(opts))
						for i, o := range opts {
							ids[i] = o.ID
							lbls[o.ID] = o.Label
						}
						if st.SavedSSHID.Peek() == "" && len(ids) > 0 {
							st.SavedSSHID.Set(ids[0])
						}
						labeledFullWidthControl(func() string { return app.T("adb.ssh_target") }, func() {
							ui.SelectNamed(st.SavedSSHID, ids, func(id string) string { return lbls[id] }).Style(s.Width(s.Fill))
						})
					} else {
						ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
							labeledFlexControl(func() string { return app.T("device.ssh_host") + " *" }, func() {
								ui.TextInput(st.SSHHost).Placeholder("10.0.0.10").Label("K8s SSH Host").Style(s.Width(s.Fill))
							})
							labeledFlexControl(func() string { return app.T("device.ssh_port") }, func() {
								ui.TextInput(st.SSHPort).Placeholder("22").Keyboard(ui.KeyboardNumber).Label("K8s SSH Port").Style(s.Width(s.Fill))
							})
							labeledFlexControl(func() string { return app.T("device.ssh_user") }, func() {
								ui.TextInput(st.SSHUser).Placeholder("root").Label("K8s SSH User").Style(s.Width(s.Fill))
							})
						})
					}
					labeledFullWidthControl(func() string { return app.T("k8s.bearer_token") }, func() {
						ui.TextInput(st.Token).Password(true).Placeholder("eyJhbGciOiJSUzI1NiIs...").Label("K8s SSH Bearer Token").Style(s.Width(s.Fill))
					})
				})

			default: // "token"
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
						labeledFlexControl(func() string { return app.T("k8s.api_host") + " *" }, func() {
							ui.TextInput(st.Host).Placeholder("10.0.0.20").Label("K8s API Host").Style(s.Width(s.Fill))
						})
						labeledFlexControl(func() string { return app.T("k8s.api_port") }, func() {
							ui.TextInput(st.Port).Placeholder("6443").Keyboard(ui.KeyboardNumber).Label("K8s API Port").Style(s.Width(s.Fill))
						})
					})
					labeledFullWidthControl(func() string { return app.T("k8s.bearer_token") }, func() {
						ui.TextInput(st.Token).Password(true).Placeholder("eyJhbGciOiJSUzI1NiIs...").Label("K8s Bearer Token").Style(s.Width(s.Fill))
					})
				})
			}
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curNS := strings.TrimSpace(st.Namespace.Get())
			ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
					labeledFlexControl(func() string { return app.T("k8s.default_ns") }, func() {
						ui.TextInput(st.Namespace).Placeholder("default").Label("K8s Default Namespace").Style(s.Width(s.Fill))
					})
					ui.Row().Style(
						s.Grow(1), s.Basis(0), s.Height(30), s.Padding(0, 10),
						s.Align(s.Center), s.Justify(s.SpaceBetween),
						s.Radius(4), s.Background(s.Palette.Background),
						s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("k8s.skip_tls")).Style(s.FontSize(11.5), s.SingleLine(true))
						ui.Switch(st.Insecure, "").Label("K8s Skip TLS")
					})
				})
				ui.Row().Style(s.Gap(5), s.Wrap(true)).Children(func() {
					for _, nsPreset := range []string{"default", "kube-system"} {
						nsVal := nsPreset
						GhostPillButton(nsVal, nsVal, curNS == nsVal, func() {
							st.Namespace.Set(nsVal)
						})
					}
				})
			})
		})
	})
}

// --- TabKindK8s Main-View Kubernetes Cluster Studio ---

type K8sStudioState struct {
	mu     sync.Mutex
	client *k8sproto.Client
	cfg    k8sproto.EndpointConfig

	ConnExpanded   *ui.Signal[bool]
	Mode           *ui.Signal[string] // "token" or "kubeconfig"
	Host           *ui.Signal[string]
	Port           *ui.Signal[string]
	Token          *ui.Signal[string]
	KubeconfigPath *ui.Signal[string]
	ContextName    *ui.Signal[string]
	ContextOptions *ui.Signal[[]string]
	Insecure       *ui.Signal[bool]

	Connected   *ui.Signal[bool]
	Connecting  *ui.Signal[bool]
	ErrorText   *ui.Signal[string]
	ClusterInfo *ui.Signal[string]

	ActiveTab   *ui.Signal[string] // "overview", "workloads", "pods", "network"
	Namespace   *ui.Signal[string] // "all" or specific namespace
	SearchQuery *ui.Signal[string]
	Inventory   *ui.Signal[*k8sproto.ClusterInventory]

	// Workloads
	SelectedWorkloadKey *ui.Signal[string] // "Kind/Namespace/Name"
	ScaleInput          *ui.Signal[string]

	// Pods & Live Logs / Manifest Inspector
	SelectedPodKey    *ui.Signal[string] // "Namespace/Name"
	SelectedContainer *ui.Signal[string]
	PodDetailMode     *ui.Signal[string] // "logs" or "manifest"
	PodLogs           *ui.Signal[[]string]
	PodLogPaused      *ui.Signal[bool]
	PodLogFilter      *ui.Signal[string]
	ManifestText      *ui.Signal[string]
	logMu             sync.Mutex
	logCancel         context.CancelFunc
	logBoundTarget    string

	// Port-Forward
	PFPodKey     *ui.Signal[string]
	PFLocalPort  *ui.Signal[string]
	PFRemotePort *ui.Signal[string]

	// Non-jumping background auto-refresh
	AutoRefresh    *ui.Signal[bool]
	pollBurst      AdaptivePollBurst
	inFlight       atomic.Bool
	pendingRefresh atomic.Bool
}

var k8sStudioStore sync.Map // map[*TabSession]*K8sStudioState

func getK8sStudioForTab(tab *TabSession) *K8sStudioState {
	if tab == nil {
		return nil
	}
	if v, ok := k8sStudioStore.Load(tab); ok {
		return v.(*K8sStudioState)
	}
	st := &K8sStudioState{
		ConnExpanded:        ui.NewSignal(true),
		Mode:                ui.NewSignal("token"),
		Host:                ui.NewSignal(""),
		Port:                ui.NewSignal("6443"),
		Token:               ui.NewSignal(""),
		KubeconfigPath:      ui.NewSignal(k8sproto.DefaultKubeconfigPath()),
		ContextName:         ui.NewSignal(""),
		ContextOptions:      ui.NewSignalFunc([]string{}, nil),
		Insecure:            ui.NewSignal(true),
		Connected:           ui.NewSignal(false),
		Connecting:          ui.NewSignal(false),
		ErrorText:           ui.NewSignal(""),
		ClusterInfo:         ui.NewSignal(""),
		ActiveTab:           ui.NewSignal("overview"),
		Namespace:           ui.NewSignal("all"),
		SearchQuery:         ui.NewSignal(""),
		Inventory:           ui.NewSignal(&k8sproto.ClusterInventory{}),
		SelectedWorkloadKey: ui.NewSignal(""),
		ScaleInput:          ui.NewSignal("2"),
		SelectedPodKey:      ui.NewSignal(""),
		SelectedContainer:   ui.NewSignal(""),
		PodDetailMode:       ui.NewSignal("logs"),
		PodLogs:             ui.NewSignalFunc([]string{}, nil),
		PodLogPaused:        ui.NewSignal(false),
		PodLogFilter:        ui.NewSignal(""),
		ManifestText:        ui.NewSignal(""),
		PFPodKey:            ui.NewSignal(""),
		PFLocalPort:         ui.NewSignal("0"),
		PFRemotePort:        ui.NewSignal("8080"),
		AutoRefresh:         ui.NewSignal(true),
	}
	actual, _ := k8sStudioStore.LoadOrStore(tab, st)
	return actual.(*K8sStudioState)
}

func cleanupK8sStudioForTab(tab *TabSession) {
	if tab == nil {
		return
	}
	if v, ok := k8sStudioStore.LoadAndDelete(tab); ok {
		st := v.(*K8sStudioState)
		st.stopPodLogStream()
		st.mu.Lock()
		cli := st.client
		st.client = nil
		st.mu.Unlock()
		if cli != nil {
			_ = cli.Close()
		}
	}
}

func (st *K8sStudioState) stopPodLogStream() {
	st.logMu.Lock()
	cancel := st.logCancel
	st.logCancel = nil
	st.logBoundTarget = ""
	st.logMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// OpenK8sWorkbenchTab opens or activates a Main-View TabKindK8s Kubernetes Cluster Studio tab.
func (a *AppState) OpenK8sWorkbenchTab(rawURI string) *TabSession {
	if a == nil {
		return nil
	}
	rawURI = strings.TrimSpace(rawURI)
	var parsed k8sproto.EndpointConfig
	hasTarget := false
	if rawURI != "" {
		if p, err := k8sproto.ParseURI(rawURI); err == nil && (p.Host != "" || p.KubeconfigPath != "" || p.APIServerURL != "") {
			parsed = p
			hasTarget = true
		}
	}

	if hasTarget {
		key := parsed.FormatURI()
		for _, existing := range a.Tabs.Peek() {
			if existing != nil && existing.Kind == TabKindK8s && existing.RawURI == key {
				a.ActiveTabID.Set(existing.ID)
				return existing
			}
		}
	} else {
		for _, existing := range a.Tabs.Peek() {
			if existing != nil && existing.Kind == TabKindK8s && strings.TrimSpace(existing.RawURI) == "" {
				a.ActiveTabID.Set(existing.ID)
				return existing
			}
		}
	}

	title := "Kubernetes"
	sub := "Kubernetes Cluster"
	if hasTarget {
		if parsed.ContextName != "" {
			title = "K8s · " + parsed.ContextName
			sub = parsed.ContextName
		} else if parsed.Host != "" {
			title = "K8s · " + parsed.Host
			sub = fmt.Sprintf("%s:%d", parsed.Host, parsed.Port)
		} else if parsed.KubeconfigPath != "" {
			title = "K8s · Kubeconfig"
			sub = parsed.KubeconfigPath
		}
	}

	tab := a.newBlankTab(title, sub, rawURI, k8sAccentHex, ViewModeVT)
	tab.Kind = TabKindK8s
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")

	st := getK8sStudioForTab(tab)
	if hasTarget {
		st.cfg = parsed
		if parsed.KubeconfigPath != "" && parsed.Host == "" {
			st.Mode.Set("kubeconfig")
			st.KubeconfigPath.Set(parsed.KubeconfigPath)
			st.ContextName.Set(parsed.ContextName)
		} else {
			st.Mode.Set("token")
			st.Host.Set(parsed.Host)
			if parsed.Port > 0 {
				st.Port.Set(strconv.Itoa(parsed.Port))
			}
			st.Token.Set(parsed.BearerToken)
		}
		st.Insecure.Set(parsed.InsecureTLS)
		if parsed.Namespace != "" && parsed.Namespace != "default" {
			st.Namespace.Set(parsed.Namespace)
		}
	}

	a.mountTab(tab)
	if hasTarget {
		connectK8sStudioAsync(a, tab, st)
	}
	return tab
}

func buildStudioEndpointConfig(st *K8sStudioState) (k8sproto.EndpointConfig, error) {
	cfg := st.cfg
	if st.Mode.Peek() == "kubeconfig" {
		kcPath := strings.TrimSpace(st.KubeconfigPath.Peek())
		if kcPath == "" {
			return k8sproto.EndpointConfig{}, errors.New("kubeconfig path is empty")
		}
		cfg.Scheme = "k8s"
		cfg.Mode = k8sproto.ModeAPIServer
		cfg.KubeconfigPath = kcPath
		cfg.ContextName = strings.TrimSpace(st.ContextName.Peek())
		cfg.Host = ""
		cfg.APIServerURL = ""
	} else if cfg.Mode != k8sproto.ModeSSHTunnel {
		host := strings.TrimSpace(st.Host.Peek())
		if host == "" {
			return k8sproto.EndpointConfig{}, errors.New("API server host is empty")
		}
		p, err := strconv.Atoi(strings.TrimSpace(st.Port.Peek()))
		if err != nil || p <= 0 {
			p = k8sproto.DefaultAPIPort
		}
		cfg.Scheme = "k8s"
		cfg.Mode = k8sproto.ModeAPIServer
		cfg.Host = host
		cfg.Port = p
		cfg.APIServerURL = "https://" + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(p))
		cfg.BearerToken = strings.TrimSpace(st.Token.Peek())
		cfg.KubeconfigPath = ""
	}
	cfg.InsecureTLS = st.Insecure.Peek()
	return cfg, nil
}

func connectK8sStudioAsync(app *AppState, tab *TabSession, st *K8sStudioState) {
	if app == nil || tab == nil || st == nil || st.Connecting.Peek() {
		return
	}
	cfg, err := buildStudioEndpointConfig(st)
	if err != nil {
		st.ErrorText.Set(app.TP("k8s.err_target_required"))
		return
	}
	st.Connecting.Set(true)
	st.ErrorText.Set("")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		var dial k8sproto.DialFunc
		if cfg.Mode == k8sproto.ModeSSHTunnel {
			tr, sErr := app.resolveK8sSSHTransport(ctx, cfg)
			if sErr != nil {
				app.PostUI(func() {
					st.Connecting.Set(false)
					st.Connected.Set(false)
					st.ErrorText.Set(sErr.Error())
					app.ToastError("Kubernetes", sErr.Error())
				})
				return
			}
			dial = func(dCtx context.Context, network, addr string) (net.Conn, error) {
				return tr.DialContext(dCtx, network, addr)
			}
		}

		cli, cErr := k8sproto.NewClient(cfg, dial)
		var inv *k8sproto.ClusterInventory
		if cErr == nil {
			inv, cErr = cli.FetchInventory(ctx, "")
		}
		app.PostUI(func() {
			st.Connecting.Set(false)
			if cErr != nil {
				if cli != nil {
					_ = cli.Close()
				}
				st.Connected.Set(false)
				st.ErrorText.Set(cErr.Error())
				app.ToastError("Kubernetes", cErr.Error())
				return
			}
			st.mu.Lock()
			old := st.client
			st.client = cli
			st.cfg = cli.Config()
			st.mu.Unlock()
			if old != nil {
				_ = old.Close()
			}

			tab.RawURI = st.cfg.FormatURI()
			if st.cfg.ContextName != "" {
				tab.Title.Set("K8s · " + st.cfg.ContextName)
			} else if st.cfg.Host != "" {
				tab.Title.Set("K8s · " + st.cfg.Host)
			}
			st.Connected.Set(true)
			st.ConnExpanded.Set(false)
			st.ErrorText.Set("")
			st.ClusterInfo.Set(fmt.Sprintf("%s (%s) · %s", inv.ClusterVersion, inv.Platform, cli.BaseURL()))
			applyK8sInventoryWithoutJump(app, st, inv)
		})
	}()
}

// RefreshK8sStudioSilent polls the Kubernetes API server in the background with pendingRefresh
// coalescing so scroll positions, selections, and form inputs never jump or reset.
func RefreshK8sStudioSilent(app *AppState, st *K8sStudioState) {
	if app == nil || st == nil || !st.Connected.Peek() {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	if !st.inFlight.CompareAndSwap(false, true) {
		st.pendingRefresh.Store(true)
		return
	}
	ns := st.Namespace.Peek()
	if ns == "all" {
		ns = ""
	}

	go func() {
		defer func() {
			st.inFlight.Store(false)
			if st.pendingRefresh.Swap(false) {
				RefreshK8sStudioSilent(app, st)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		inv, err := cli.FetchInventory(ctx, ns)
		app.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			st.ErrorText.Set("")
			applyK8sInventoryWithoutJump(app, st, inv)
		})
	}()
}

func applyK8sInventoryWithoutJump(app *AppState, st *K8sStudioState, inv *k8sproto.ClusterInventory) {
	if inv == nil {
		return
	}
	st.Inventory.Set(inv)

	// Preserve SelectedWorkloadKey if still present
	curWL := st.SelectedWorkloadKey.Peek()
	foundWL := false
	for _, w := range inv.Workloads {
		if w.Kind+"/"+w.Namespace+"/"+w.Name == curWL {
			foundWL = true
			break
		}
	}
	if !foundWL && len(inv.Workloads) > 0 {
		w0 := inv.Workloads[0]
		st.SelectedWorkloadKey.Set(w0.Kind + "/" + w0.Namespace + "/" + w0.Name)
		st.ScaleInput.Set(strconv.Itoa(w0.DesiredReplicas))
	}

	// Preserve SelectedPodKey & SelectedContainer if still present
	curPod := st.SelectedPodKey.Peek()
	var matchedPod *k8sproto.PodSummary
	for i := range inv.Pods {
		p := &inv.Pods[i]
		if p.Namespace+"/"+p.Name == curPod {
			matchedPod = p
			break
		}
	}
	if matchedPod == nil && len(inv.Pods) > 0 {
		matchedPod = &inv.Pods[0]
		st.SelectedPodKey.Set(matchedPod.Namespace + "/" + matchedPod.Name)
	}
	if matchedPod != nil {
		curCtr := st.SelectedContainer.Peek()
		hasCtr := false
		for _, cName := range matchedPod.Containers {
			if cName == curCtr {
				hasCtr = true
				break
			}
		}
		if !hasCtr && len(matchedPod.Containers) > 0 {
			st.SelectedContainer.Set(matchedPod.Containers[0])
		}
		if st.PFPodKey.Peek() == "" {
			st.PFPodKey.Set(matchedPod.Namespace + "/" + matchedPod.Name)
		}
		if st.ActiveTab.Peek() == "pods" && st.PodDetailMode.Peek() == "logs" {
			ensureK8sPodLogStream(app, st)
		}
	}
}

func ensureK8sPodLogStream(app *AppState, st *K8sStudioState) {
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if app == nil || cli == nil {
		return
	}
	podKey := strings.TrimSpace(st.SelectedPodKey.Peek())
	ctr := strings.TrimSpace(st.SelectedContainer.Peek())
	parts := strings.SplitN(podKey, "/", 2)
	if len(parts) != 2 {
		return
	}
	ns, podName := parts[0], parts[1]
	targetSig := ns + "/" + podName + "/" + ctr

	st.logMu.Lock()
	if st.logBoundTarget == targetSig && st.logCancel != nil {
		st.logMu.Unlock()
		return
	}
	if st.logCancel != nil {
		st.logCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	st.logCancel = cancel
	st.logBoundTarget = targetSig
	st.logMu.Unlock()

	st.PodLogs.Set(nil)
	go func() {
		_ = cli.StreamPodLogs(ctx, ns, podName, ctr, 200, true, func(line string) {
			if st.PodLogPaused.Peek() {
				return
			}
			app.PostUI(func() {
				cur := st.PodLogs.Peek()
				next := append(make([]string, 0, len(cur)+1), cur...)
				next = append(next, line)
				if len(next) > 800 {
					next = next[len(next)-800:]
				}
				st.PodLogs.Set(next)
			})
		})
	}()
}

// buildPodSessionURIFromStudio builds a direct Pod container URI inheriting the cluster tab's credentials.
func buildPodSessionURIFromStudio(st *K8sStudioState, ns, podName, container string) string {
	st.mu.Lock()
	cfg := st.cfg
	st.mu.Unlock()
	cfg.Namespace = ns
	cfg.PodName = podName
	cfg.ContainerName = container
	return cfg.FormatURI()
}

// RenderK8sStudioTab mounts the Main-View Kubernetes Cluster & Pod Studio.
func RenderK8sStudioTab(app *AppState, tab *TabSession) {
	st := getK8sStudioForTab(tab)
	if st == nil {
		return
	}

	MountAdaptiveAutoRefresh(
		&st.pollBurst,
		5*time.Second,
		1500*time.Millisecond,
		func() bool {
			return st.AutoRefresh.Peek() &&
				st.Connected.Peek() &&
				app.IsTabCurrentlyVisiblePeek(tab) &&
				!app.HasBlockingModalOpenPeek()
		},
		func() {
			RefreshK8sStudioSilent(app, st)
		},
	)

	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill), s.Grow(1),
		s.Background(s.Palette.Background),
	).Children(func() {
		// 1. Top Studio Header Bar (Cluster status, Subtab pills, Namespace selector, Search, Auto-Refresh)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			connected := st.Connected.Get()
			curTab := st.ActiveTab.Get()
			inv := st.Inventory.Get()

			ui.Row().Style(
				s.Width(s.Fill), s.MinHeight(36),
				s.Padding(4, 12), s.Gap(8),
				s.Align(s.Center), s.Wrap(true),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Icon(IconServer).Style(s.Width(15), s.Height(15), s.TextColor(s.Hex(k8sAccentHex)), s.Shrink(0))
				tabs := []struct {
					id  string
					key string
				}{
					{"overview", "k8s.tab_overview"},
					{"workloads", "k8s.tab_workloads"},
					{"pods", "k8s.tab_pods"},
					{"network", "k8s.tab_network"},
				}
				for _, tb := range tabs {
					tid := tb.id
					lbl := app.T(tb.key)
					GhostPillButton(lbl, lbl, curTab == tid, func() {
						st.ActiveTab.Set(tid)
						if tid == "pods" && st.PodDetailMode.Peek() == "logs" {
							ensureK8sPodLogStream(app, st)
						}
					})
				}

				if connected && inv != nil {
					nsOpts := []string{"all"}
					nsOpts = append(nsOpts, inv.Namespaces...)
					ui.SelectNamed(st.Namespace, nsOpts, func(v string) string {
						if v == "all" {
							return app.T("k8s.all_namespaces")
						}
						return "ns: " + v
					}).OnChange(func() {
						RefreshK8sStudioSilent(app, st)
					}).Style(s.Width(165))
				}

				ui.Spacer()
				GhostPillButton("Conn", st.ClusterInfo.Get(), st.ConnExpanded.Get(), func() {
					st.ConnExpanded.Update(func(v bool) bool { return !v })
				})
				RenderVirtAutoRefreshToggle(app, st.AutoRefresh, s.Hex(k8sAccentHex), func() {
					RefreshK8sStudioSilent(app, st)
				})
				SecondaryButtonSM(app.T("adb.btn_refresh"), func() {
					st.pollBurst.Trigger(10 * time.Second)
					RefreshK8sStudioSilent(app, st)
				})
			})
		})

		// 2. Collapsible Inline Connection & Kubeconfig Bar
		ui.Show(func() bool { return st.ConnExpanded.Get() || !st.Connected.Get() }, func() {
			renderK8sInlineConnCard(app, tab, st)
		})

		// 3. Error Banner
		ui.Show(func() bool { return st.ErrorText.Get() != "" }, func() {
			ui.Row().Style(
				s.Width(s.Fill), s.Padding(6, 12),
				s.Background(s.RGBA(239, 68, 68, 0.14)),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Danger),
			).Children(func() {
				ui.Text(st.ErrorText).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
			})
		})

		// 4. Persistent Resource Filter Bar (mounted outside Inventory.Get()!)
		ui.Show(func() bool { return st.Connected.Get() }, func() {
			ui.Row().Style(
				s.Width(s.Fill), s.Padding(6, 12), s.Gap(8),
				s.Align(s.Center), s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.TextInput(st.SearchQuery).
						Placeholder(app.T("k8s.search_ph")).
						Label("K8s Resource Filter").
						Style(s.Grow(1))
				})
				ui.Dynamic(func() {
					info := st.ClusterInfo.Get()
					if info != "" {
						ui.Text(info).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					}
				})
			})
		})

		// 5. Subtab Viewports
		ui.Show(func() bool { return st.Connected.Get() && st.ActiveTab.Get() == "overview" }, func() {
			renderK8sOverviewSubtab(app, st)
		})
		ui.Show(func() bool { return st.Connected.Get() && st.ActiveTab.Get() == "workloads" }, func() {
			renderK8sWorkloadsSubtab(app, st)
		})
		ui.Show(func() bool { return st.Connected.Get() && st.ActiveTab.Get() == "pods" }, func() {
			renderK8sPodsSubtab(app, st)
		})
		ui.Show(func() bool { return st.Connected.Get() && st.ActiveTab.Get() == "network" }, func() {
			renderK8sNetworkSubtab(app, st)
		})
	})
}

func renderK8sInlineConnCard(app *AppState, tab *TabSession, st *K8sStudioState) {
	ui.Column().Style(
		s.Width(s.Fill), s.Padding(10, 14), s.Gap(8),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curM := st.Mode.Get()
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("k8s.mode_token"), "", curM == "token", func() { st.Mode.Set("token") })
				GhostPillButton(app.T("k8s.mode_kubeconfig"), "", curM == "kubeconfig", func() { st.Mode.Set("kubeconfig") })
				ui.Checkbox(st.Insecure, app.T("k8s.skip_tls"))
				ui.Spacer()
				if st.Connected.Get() {
					SecondaryButtonSM(app.T("k8s.btn_disconnect"), func() {
						st.stopPodLogStream()
						st.mu.Lock()
						cli := st.client
						st.client = nil
						st.mu.Unlock()
						if cli != nil {
							_ = cli.Close()
						}
						st.Connected.Set(false)
					})
				}
				ui.PrimaryButton(app.T("k8s.btn_connect")).Disabled(st.Connecting.Get()).OnClick(func() {
					connectK8sStudioAsync(app, tab, st)
				})
			})
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			if st.Mode.Get() == "kubeconfig" {
				if len(st.ContextOptions.Peek()) == 0 && strings.TrimSpace(st.KubeconfigPath.Peek()) != "" {
					app.loadKubeconfigContextsInternal(st.KubeconfigPath.Peek(), st.ContextOptions, st.ContextName, nil, true)
				}
				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
					labeledFlexControl(func() string { return app.T("k8s.kubeconfig_path") }, func() {
						ui.TextInput(st.KubeconfigPath).Placeholder("~/.kube/config").Label("Studio Kubeconfig Path").Style(s.Width(s.Fill))
					})
					SecondaryButtonSM(app.T("k8s.btn_browse_kc"), func() {
						app.OpenVisualFilePicker(PickerOpenFile, app.TP("k8s.kubeconfig_path"), st.KubeconfigPath.Peek(), []string{".yaml", ".yml", ".conf"}, func(chosen string) {
							st.KubeconfigPath.Set(chosen)
							app.loadKubeconfigContextsIntoSignal(chosen, st.ContextOptions, st.ContextName)
						})
					})
					SecondaryButtonSM(app.T("k8s.btn_load_ctx"), func() {
						app.loadKubeconfigContextsIntoSignal(st.KubeconfigPath.Peek(), st.ContextOptions, st.ContextName)
					})
					labeledFlexControl(func() string { return app.T("k8s.kubeconfig_ctx") }, func() {
						ctxs := st.ContextOptions.Get()
						if len(ctxs) > 0 {
							ui.Select(st.ContextName, ctxs).Style(s.Width(s.Fill))
						} else {
							ui.TextInput(st.ContextName).Placeholder("current-context").Label("Studio K8s Context").Style(s.Width(s.Fill))
						}
					})
				})
				return
			}
			ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
				labeledFlexControl(func() string { return app.T("k8s.api_host") }, func() {
					ui.TextInput(st.Host).Placeholder("10.0.0.20").Label("Studio K8s Host").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("k8s.api_port") }, func() {
					ui.TextInput(st.Port).Placeholder("6443").Keyboard(ui.KeyboardNumber).Label("Studio K8s Port").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("k8s.bearer_token") }, func() {
					ui.TextInput(st.Token).Password(true).Placeholder("Bearer Token").Label("Studio K8s Token").Style(s.Width(s.Fill))
				})
			})
		})
	})
}

func renderK8sOverviewSubtab(app *AppState, st *K8sStudioState) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			inv := st.Inventory.Get()
			if inv == nil {
				return
			}
			q := strings.ToLower(strings.TrimSpace(st.SearchQuery.Get()))

			readyNodes := 0
			for _, n := range inv.Nodes {
				if n.Ready {
					readyNodes++
				}
			}
			readyWL := 0
			for _, w := range inv.Workloads {
				if w.ReadyReplicas >= w.DesiredReplicas && w.DesiredReplicas > 0 {
					readyWL++
				}
			}
			runningPods := 0
			for _, p := range inv.Pods {
				if p.Phase == "Running" {
					runningPods++
				}
			}

			ui.Column().Style(s.Padding(14, 16), s.Gap(12), s.Width(s.Fill)).Children(func() {
				// 4-KPI Summary Cards
				ui.Row().Style(s.Gap(10), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					renderK8sKPICard(app.T("k8s.kpi_nodes"), fmt.Sprintf("%d / %d", readyNodes, len(inv.Nodes)), inv.ClusterVersion)
					renderK8sKPICard(app.T("k8s.kpi_workloads"), fmt.Sprintf("%d / %d", readyWL, len(inv.Workloads)), fmt.Sprintf("%d namespaces", len(inv.Namespaces)))
					renderK8sKPICard(app.T("k8s.kpi_pods"), fmt.Sprintf("%d / %d", runningPods, len(inv.Pods)), "Pod Containers")
					renderK8sKPICard(app.T("k8s.kpi_services"), fmt.Sprintf("%d / %d", len(inv.Services), len(inv.PortForwards)), "Services / Local Forwards")
				})

				// Nodes Table Card
				ui.Column().Style(
					s.Padding(12, 14), s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Gap(6), s.Width(s.Fill),
				).Children(func() {
					ui.Text(app.T("k8s.sec_nodes")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(k8sAccentHex)))
					for _, nItem := range inv.Nodes {
						n := nItem
						if q != "" && !strings.Contains(strings.ToLower(n.Name), q) && !strings.Contains(strings.ToLower(n.InternalIP), q) {
							continue
						}
						stTxt := app.T("k8s.node_ready")
						stCol := "#22c55e"
						if !n.Ready {
							stTxt = app.T("k8s.node_not_ready")
							stCol = "#ef4444"
						} else if n.Unschedulable {
							stTxt += " · " + app.T("k8s.node_cordoned")
							stCol = "#f59e0b"
						}
						ui.Row().Style(
							s.Padding(7, 10), s.Radius(4), s.Gap(10),
							s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Width(s.Fill),
						).Children(func() {
							ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
								ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
									ui.Text(n.Name).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold))
									ui.Text("["+n.Roles+"]").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
									ui.Text(stTxt).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Hex(stCol)))
								})
								ui.Text(fmt.Sprintf("%s · CPU %s · RAM %s · %s (%s)", n.InternalIP, n.CPUCapacity, n.MemCapacity, n.Version, n.OSImage)).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							})
							btnLbl := app.T("k8s.btn_cordon")
							nextSched := false
							if n.Unschedulable {
								btnLbl = app.T("k8s.btn_uncordon")
								nextSched = true
							}
							SecondaryButtonSM(btnLbl, func() {
								st.mu.Lock()
								cli := st.client
								st.mu.Unlock()
								if cli == nil {
									return
								}
								go func() {
									ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
									defer cancel()
									err := cli.SetNodeSchedulable(ctx, n.Name, nextSched)
									app.PostUI(func() {
										if err != nil {
											app.ToastError(n.Name, err.Error())
											return
										}
										app.ToastSuccess(n.Name, btnLbl)
										st.pollBurst.Trigger(10 * time.Second)
										RefreshK8sStudioSilent(app, st)
									})
								}()
							})
						})
					}
				})

				// Cluster Events Card
				ui.Column().Style(
					s.Padding(12, 14), s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Gap(4), s.Width(s.Fill),
				).Children(func() {
					ui.Text(app.T("k8s.sec_events")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(k8sAccentHex)))
					for _, ev := range inv.Events {
						col := "#22c55e"
						if strings.EqualFold(ev.Type, "Warning") {
							col = "#f59e0b"
						}
						ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Padding(4, 6), s.Width(s.Fill)).Children(func() {
							ui.Text(ev.Type).Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Hex(col)), s.Shrink(0))
							ui.Text(ev.Namespace+"/"+ev.InvolvedObject).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							ui.Text(ev.Reason+": "+ev.Message).Style(s.Font("monospace"), s.FontSize(10.5), s.SingleLine(true))
						})
					}
				})
			})
		})
	})
}

func renderK8sKPICard(title, value, sub string) {
	ui.Column().Style(
		s.Grow(1), s.Basis(0), s.MinWidth(180),
		s.Padding(10, 14), s.Radius(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Gap(3),
	).Children(func() {
		ui.Text(title).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
		ui.Text(value).Style(s.Font("monospace"), s.FontSize(18), s.FontWeight(s.Bold), s.TextColor(s.Hex(k8sAccentHex)))
		ui.Text(sub).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
	})
}

func renderK8sWorkloadsSubtab(app *AppState, st *K8sStudioState) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		// Selected Workload Scale & Rollout Restart Toolbar (Scale TextInput permanently mounted!)
		ui.Row().Style(
			s.Width(s.Fill), s.Padding(6, 12), s.Gap(8),
			s.Align(s.Center), s.Wrap(true),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Dynamic(func() {
				sel := st.SelectedWorkloadKey.Get()
				if sel == "" {
					ui.Text("-").Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
					return
				}
				ui.Text(sel).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(k8sAccentHex)))
			})
			ui.Spacer()

			triggerScale := func(targetReplicas int) {
				parts := strings.SplitN(st.SelectedWorkloadKey.Peek(), "/", 3)
				if len(parts) != 3 {
					return
				}
				kd, ns, name := parts[0], parts[1], parts[2]
				if targetReplicas < 0 {
					targetReplicas = 0
				}
				st.ScaleInput.Set(strconv.Itoa(targetReplicas))
				st.mu.Lock()
				cli := st.client
				st.mu.Unlock()
				if cli == nil {
					return
				}
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
					defer cancel()
					err := cli.ScaleWorkload(ctx, kd, ns, name, targetReplicas)
					app.PostUI(func() {
						if err != nil {
							app.ToastError(name, err.Error())
							return
						}
						app.ToastSuccess(app.TP("k8s.scale_ok"), fmt.Sprintf("%s/%s -> %d", ns, name, targetReplicas))
						st.pollBurst.Trigger(10 * time.Second)
						RefreshK8sStudioSilent(app, st)
					})
				}()
			}

			SecondaryButtonSM(app.T("k8s.btn_scale_down"), func() {
				cur, _ := strconv.Atoi(strings.TrimSpace(st.ScaleInput.Peek()))
				triggerScale(cur - 1)
			})
			ui.TextInput(st.ScaleInput).Keyboard(ui.KeyboardNumber).Label("K8s Replica Count").Style(s.Width(64))
			SecondaryButtonSM(app.T("k8s.btn_scale_up"), func() {
				cur, _ := strconv.Atoi(strings.TrimSpace(st.ScaleInput.Peek()))
				triggerScale(cur + 1)
			})
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.PrimaryButton(app.T("k8s.btn_scale_apply")).OnClick(func() {
					n, err := strconv.Atoi(strings.TrimSpace(st.ScaleInput.Peek()))
					if err != nil || n < 0 {
						app.ToastError("Scale", "Replica count must be a non-negative integer")
						return
					}
					triggerScale(n)
				})
				SecondaryButtonSM(app.T("k8s.btn_rollout_restart"), func() {
					parts := strings.SplitN(st.SelectedWorkloadKey.Peek(), "/", 3)
					if len(parts) != 3 {
						return
					}
					kd, ns, name := parts[0], parts[1], parts[2]
					st.mu.Lock()
					cli := st.client
					st.mu.Unlock()
					if cli == nil {
						return
					}
					go func() {
						ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
						defer cancel()
						err := cli.RolloutRestartWorkload(ctx, kd, ns, name)
						app.PostUI(func() {
							if err != nil {
								app.ToastError(name, err.Error())
								return
							}
							app.ToastSuccess(app.TP("k8s.restart_ok"), ns+"/"+name)
							st.pollBurst.Trigger(10 * time.Second)
							RefreshK8sStudioSilent(app, st)
						})
					}()
				})
			})
		})

		ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
			ui.Dynamic(func() {
				inv := st.Inventory.Get()
				if inv == nil {
					return
				}
				q := strings.ToLower(strings.TrimSpace(st.SearchQuery.Get()))
				sel := st.SelectedWorkloadKey.Get()

				ui.Column().Style(s.Padding(10, 14), s.Gap(6), s.Width(s.Fill)).Children(func() {
					for _, wItem := range inv.Workloads {
						w := wItem
						if q != "" &&
							!strings.Contains(strings.ToLower(w.Name), q) &&
							!strings.Contains(strings.ToLower(w.Namespace), q) &&
							!strings.Contains(strings.ToLower(w.Images), q) {
							continue
						}
						wKey := w.Kind + "/" + w.Namespace + "/" + w.Name
						border := s.Palette.Border
						if sel == wKey {
							border = s.Hex(k8sAccentHex)
						}
						ui.Row().
							Label("K8s Workload: "+wKey).
							OnClick(func() {
								st.SelectedWorkloadKey.Set(wKey)
								st.ScaleInput.Set(strconv.Itoa(w.DesiredReplicas))
							}).
							Style(
								s.Padding(8, 12), s.Radius(4), s.Gap(10),
								s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1), s.BorderColor(border),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer), s.Width(s.Fill),
							).
							Children(func() {
								ui.Column().Style(s.Gap(2), s.Grow(1), s.MinWidth(0)).Children(func() {
									ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
										ui.Text("["+w.Kind+"]").Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Hex(k8sAccentHex)))
										ui.Text(w.Namespace+"/"+w.Name).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Semibold))
									})
									ui.Text(w.Images).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								})
								repCol := "#22c55e"
								if w.ReadyReplicas < w.DesiredReplicas {
									repCol = "#f59e0b"
								}
								ui.Text(fmt.Sprintf("%d/%d ready · %s", w.ReadyReplicas, w.DesiredReplicas, w.Age)).
									Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Bold), s.TextColor(s.Hex(repCol)), s.Shrink(0))
							})
					}
				})
			})
		})
	})
}

func renderK8sPodsSubtab(app *AppState, st *K8sStudioState) {
	ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		// 1. Selected Pod Action Toolbar (1-Click Open Terminal | Browse Files | Live Logs | Manifest JSON | Delete)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			inv := st.Inventory.Get()
			selPod := st.SelectedPodKey.Get()
			curDetail := st.PodDetailMode.Get()
			var containers []string
			if inv != nil {
				for _, p := range inv.Pods {
					if p.Namespace+"/"+p.Name == selPod {
						containers = p.Containers
						break
					}
				}
			}

			ui.Row().Style(
				s.Width(s.Fill), s.Padding(6, 12), s.Gap(6),
				s.Align(s.Center), s.Wrap(true),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Box().Style(s.MinWidth(0), s.Shrink(1)).Children(func() {
					ui.Text(selPod).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(k8sAccentHex)), s.SingleLine(true))
				})
				if len(containers) > 0 {
					ui.Select(st.SelectedContainer, containers).OnChange(func() {
						if st.PodDetailMode.Peek() == "logs" {
							ensureK8sPodLogStream(app, st)
						}
					}).Style(s.Width(96))
				}
				ui.Spacer()

				openPodTab := func(mode ViewMode) {
					parts := strings.SplitN(st.SelectedPodKey.Peek(), "/", 2)
					if len(parts) != 2 {
						return
					}
					ns, podName := parts[0], parts[1]
					ctr := st.SelectedContainer.Peek()
					u := buildPodSessionURIFromStudio(st, ns, podName, ctr)
					title := "Pod · " + podName
					if ctr != "" {
						title += " (" + ctr + ")"
					}
					app.OpenProtocolSessionAsync(title, u, k8sAccentHex, mode, nil, nil)
				}

				ui.PrimaryButton(app.T("k8s.btn_pod_shell")).Disabled(selPod == "").OnClick(func() {
					openPodTab(ViewModeVT)
				})
				SecondaryButtonSM(app.T("k8s.btn_pod_files"), func() {
					openPodTab(ViewModeVFS)
				})
				SecondaryButtonSM(app.T("k8s.btn_pod_pf"), func() {
					pKey := strings.TrimSpace(st.SelectedPodKey.Peek())
					parts := strings.SplitN(pKey, "/", 2)
					if len(parts) != 2 {
						return
					}
					targetPort := resolvePodDefaultPort(st.Inventory.Peek(), parts[0], parts[1])
					st.PFPodKey.Set(pKey)
					st.PFLocalPort.Set("0")
					st.PFRemotePort.Set(strconv.Itoa(targetPort))
					startK8sQuickPortForwardAsync(app, st, parts[0], parts[1], 0, targetPort)
				})
				GhostPillButton(app.T("k8s.btn_pod_logs"), "", curDetail == "logs", func() {
					st.PodDetailMode.Set("logs")
					ensureK8sPodLogStream(app, st)
				})
				GhostPillButton(app.T("k8s.btn_pod_manifest"), "", curDetail == "manifest", func() {
					st.PodDetailMode.Set("manifest")
					parts := strings.SplitN(st.SelectedPodKey.Peek(), "/", 2)
					st.mu.Lock()
					cli := st.client
					st.mu.Unlock()
					if len(parts) == 2 && cli != nil {
						go func() {
							ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
							defer cancel()
							txt, err := cli.GetPodManifestJSON(ctx, parts[0], parts[1])
							app.PostUI(func() {
								if err != nil {
									app.ToastError("Manifest", err.Error())
									return
								}
								st.ManifestText.Set(txt)
							})
						}()
					}
				})
				SecondaryButtonSM(app.T("k8s.btn_pod_delete"), func() {
					parts := strings.SplitN(st.SelectedPodKey.Peek(), "/", 2)
					if len(parts) != 2 {
						return
					}
					ns, podName := parts[0], parts[1]
					app.RequestConfirmDialog(ConfirmRequest{
						Title:        app.TP("k8s.pod_del_title"),
						Message:      fmt.Sprintf(app.TP("k8s.pod_del_msg_fmt"), ns, podName),
						Severity:     dialog.SeverityDanger,
						ConfirmLabel: app.TP("k8s.btn_pod_delete"),
						OnConfirm: func() {
							st.mu.Lock()
							cli := st.client
							st.mu.Unlock()
							if cli == nil {
								return
							}
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
								defer cancel()
								err := cli.DeletePod(ctx, ns, podName, false)
								app.PostUI(func() {
									if err != nil {
										app.ToastError(podName, err.Error())
										return
									}
									app.ToastSuccess(app.TP("k8s.pod_deleted"), ns+"/"+podName)
									st.pollBurst.Trigger(10 * time.Second)
									RefreshK8sStudioSilent(app, st)
								})
							}()
						},
					})
				})
			})
		})

		// 2. Top Half: Pod Table ScrollView
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(210), s.Shrink(0), s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border)).Children(func() {
			ui.Dynamic(func() {
				inv := st.Inventory.Get()
				if inv == nil {
					return
				}
				q := strings.ToLower(strings.TrimSpace(st.SearchQuery.Get()))
				sel := st.SelectedPodKey.Get()

				ui.Column().Style(s.Padding(8, 12), s.Gap(4), s.Width(s.Fill)).Children(func() {
					for _, pItem := range inv.Pods {
						p := pItem
						if q != "" &&
							!strings.Contains(strings.ToLower(p.Name), q) &&
							!strings.Contains(strings.ToLower(p.Namespace), q) &&
							!strings.Contains(strings.ToLower(p.PodIP), q) &&
							!strings.Contains(strings.ToLower(p.NodeName), q) {
							continue
						}
						pKey := p.Namespace + "/" + p.Name
						border := s.Palette.Border
						if sel == pKey {
							border = s.Hex(k8sAccentHex)
						}
						ui.Row().
							Label("K8s Pod: "+pKey).
							OnClick(func() {
								st.SelectedPodKey.Set(pKey)
								if len(p.Containers) > 0 {
									st.SelectedContainer.Set(p.Containers[0])
								}
								if st.PodDetailMode.Peek() == "logs" {
									ensureK8sPodLogStream(app, st)
								}
							}).
							Style(
								s.Padding(6, 10), s.Radius(4), s.Gap(10),
								s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1), s.BorderColor(border),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer), s.Width(s.Fill),
							).
							Children(func() {
								ui.Row().Style(s.Gap(8), s.Align(s.Center), s.MinWidth(0), s.Grow(1)).Children(func() {
									ui.Text(p.Namespace).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
									ui.Text(p.Name).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
								})
								phaseCol := "#22c55e"
								if p.Phase != "Running" {
									phaseCol = "#f59e0b"
								}
								ui.Text(fmt.Sprintf("%s · %s · R:%d · %s · %s", p.Phase, p.ReadyText, p.Restarts, p.PodIP, p.NodeName)).
									Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Hex(phaseCol)), s.Shrink(0))
							})
					}
				})
			})
		})

		// 3. Bottom Half: Live Container Logs OR Manifest JSON Editor
		ui.Show(func() bool { return st.PodDetailMode.Get() == "logs" }, func() {
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
				ui.Row().Style(s.Width(s.Fill), s.Padding(4, 12), s.Gap(6), s.Align(s.Center), s.Background(s.Palette.Surface)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.TextInput(st.PodLogFilter).Placeholder(app.T("k8s.log_filter_ph")).Label("K8s Pod Log Filter").Style(s.Grow(1))
					})
					ui.Dynamic(func() {
						paused := st.PodLogPaused.Get()
						lbl := app.T("adb.log_pause")
						if paused {
							lbl = app.T("adb.log_resume")
						}
						GhostPillButton(lbl, lbl, paused, func() {
							st.PodLogPaused.Update(func(v bool) bool { return !v })
						})
					})
					SecondaryButtonSM(app.T("adb.log_clear_view"), func() {
						st.PodLogs.Set(nil)
					})
				})
				ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
					ui.Dynamic(func() {
						lines := st.PodLogs.Get()
						fq := strings.ToLower(strings.TrimSpace(st.PodLogFilter.Get()))
						if len(lines) == 0 {
							ui.Box().Style(s.Padding(16)).Children(func() {
								ui.Text(app.T("k8s.logs_empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							})
							return
						}
						ui.Column().Style(s.Padding(6, 12), s.Gap(2), s.Width(s.Fill)).Children(func() {
							for _, ln := range lines {
								if fq != "" && !strings.Contains(strings.ToLower(ln), fq) {
									continue
								}
								ui.Text(ln).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
							}
						})
					})
				})
			})
		})

		ui.Show(func() bool { return st.PodDetailMode.Get() == "manifest" }, func() {
			ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1), s.Padding(8, 12), s.Gap(6)).Children(func() {
				ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.PrimaryButton(app.T("k8s.manifest_apply")).OnClick(func() {
						parts := strings.SplitN(st.SelectedPodKey.Peek(), "/", 2)
						st.mu.Lock()
						cli := st.client
						st.mu.Unlock()
						if len(parts) != 2 || cli == nil {
							return
						}
						body := st.ManifestText.Peek()
						go func() {
							ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
							defer cancel()
							err := cli.ApplyPodManifestJSON(ctx, parts[0], parts[1], body)
							app.PostUI(func() {
								if err != nil {
									app.ToastError("Manifest", err.Error())
									return
								}
								app.ToastSuccess(app.TP("k8s.manifest_applied"), parts[0]+"/"+parts[1])
								RefreshK8sStudioSilent(app, st)
							})
						}()
					})
				})
				ui.TextArea(st.ManifestText).Label("K8s Manifest JSON").Style(s.Font("monospace"), s.Width(s.Fill), s.Height(s.Fill), s.Grow(1))
			})
		})
	})
}

func resolvePodDetectedPorts(inv *k8sproto.ClusterInventory, ns, podName string) []int {
	if inv == nil {
		return nil
	}
	for _, p := range inv.Pods {
		if p.Namespace == ns && p.Name == podName {
			return p.ContainerPorts
		}
	}
	return nil
}

func resolvePodDefaultPort(inv *k8sproto.ClusterInventory, ns, podName string) int {
	if ports := resolvePodDetectedPorts(inv, ns, podName); len(ports) > 0 && ports[0] > 0 {
		return ports[0]
	}
	return 8080
}

func resolveBackingPodForService(inv *k8sproto.ClusterInventory, sv k8sproto.ServiceSummary) (podName string, targetPort int) {
	if inv == nil {
		return "", 0
	}
	// 1. Exact Kubernetes label selector match
	if len(sv.Selector) > 0 {
		for _, p := range inv.Pods {
			if p.Namespace != sv.Namespace || p.Phase != "Running" {
				continue
			}
			matched := true
			for k, v := range sv.Selector {
				if p.Labels[k] != v {
					matched = false
					break
				}
			}
			if matched {
				port := sv.TargetPort
				if port <= 0 && len(p.ContainerPorts) > 0 {
					port = p.ContainerPorts[0]
				}
				if port <= 0 {
					port = parseFirstPortNumber(sv.Ports)
				}
				return p.Name, port
			}
		}
	}
	// 2. Ergonomic name-stem fallback when selector is omitted
	stem := sv.Name
	for _, suf := range []string{"-svc", "-service", "-headless", "-lb", "-internal"} {
		stem = strings.TrimSuffix(stem, suf)
	}
	for _, p := range inv.Pods {
		if p.Namespace != sv.Namespace {
			continue
		}
		if strings.HasPrefix(p.Name, stem) || strings.HasPrefix(p.Name, sv.Name) {
			port := sv.TargetPort
			if len(p.ContainerPorts) > 0 && (port <= 0 || port == 443 || port == 80) {
				port = p.ContainerPorts[0]
			}
			if port <= 0 {
				port = parseFirstPortNumber(sv.Ports)
			}
			if port <= 0 {
				port = 8080
			}
			return p.Name, port
		}
	}
	return "", 0
}

func parseFirstPortNumber(portsText string) int {
	tok := strings.TrimSpace(portsText)
	for i, r := range tok {
		if r < '0' || r > '9' {
			tok = tok[:i]
			break
		}
	}
	p, _ := strconv.Atoi(tok)
	return p
}

func startK8sQuickPortForwardAsync(app *AppState, st *K8sStudioState, ns, podName string, localPort, remotePort int) {
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	if remotePort <= 0 {
		remotePort = 8080
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		info, err := cli.StartPortForward(ctx, ns, podName, localPort, remotePort)
		app.PostUI(func() {
			if err != nil {
				app.ToastError("Port-Forward", err.Error())
				return
			}
			app.ToastSuccess("Port-Forward", fmt.Sprintf("%s -> %s:%d", info.LocalAddr, info.PodName, info.RemotePort))
			st.pollBurst.Trigger(10 * time.Second)
			RefreshK8sStudioSilent(app, st)
		})
	}()
}

func renderK8sNetworkSubtab(app *AppState, st *K8sStudioState) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(12, 14), s.Gap(12), s.Width(s.Fill)).Children(func() {
			// 1. Local-to-Pod TCP Port-Forward Card
			ui.Column().Style(
				s.Padding(10, 12), s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Text(func() string { return app.T("k8s.pf_title") }).
					Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(k8sAccentHex)))

				ui.Row().Style(s.Gap(8), s.Align(s.End), s.Wrap(true), s.Width(s.Fill)).Children(func() {
					ui.Dynamic(func() {
						inv := st.Inventory.Get()
						var podKeys []string
						if inv != nil {
							for _, p := range inv.Pods {
								podKeys = append(podKeys, p.Namespace+"/"+p.Name)
							}
						}
						if len(podKeys) > 0 && strings.TrimSpace(st.PFPodKey.Peek()) == "" {
							st.PFPodKey.Set(podKeys[0])
							if parts := strings.SplitN(podKeys[0], "/", 2); len(parts) == 2 {
								if dp := resolvePodDefaultPort(inv, parts[0], parts[1]); dp > 0 {
									st.PFRemotePort.Set(strconv.Itoa(dp))
								}
							}
						}
						labeledFlexControl(func() string { return app.T("k8s.pf_pod") }, func() {
							if len(podKeys) > 0 {
								ui.Select(st.PFPodKey, podKeys).OnChange(func() {
									if parts := strings.SplitN(strings.TrimSpace(st.PFPodKey.Peek()), "/", 2); len(parts) == 2 {
										if dp := resolvePodDefaultPort(st.Inventory.Peek(), parts[0], parts[1]); dp > 0 {
											st.PFRemotePort.Set(strconv.Itoa(dp))
										}
									}
								}).Style(s.Width(s.Fill))
							} else {
								ui.TextInput(st.PFPodKey).Placeholder("default/pod-name").Label("K8s PF Pod").Style(s.Width(s.Fill))
							}
						})
					})
					labeledFlexControl(func() string { return app.T("k8s.pf_local_port") }, func() {
						ui.TextInput(st.PFLocalPort).Placeholder("0").Keyboard(ui.KeyboardNumber).Label("K8s PF Local Port").Style(s.Width(s.Fill))
					})
					labeledFlexControl(func() string { return app.T("k8s.pf_remote_port") }, func() {
						ui.TextInput(st.PFRemotePort).Placeholder("8080").Keyboard(ui.KeyboardNumber).Label("K8s PF Remote Port").Style(s.Width(s.Fill))
					})
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						ui.PrimaryButton(app.T("k8s.pf_start_btn")).OnClick(func() {
							parts := strings.SplitN(strings.TrimSpace(st.PFPodKey.Peek()), "/", 2)
							if len(parts) != 2 {
								app.ToastError("Port-Forward", "Please select a valid Pod target")
								return
							}
							lp, _ := strconv.Atoi(strings.TrimSpace(st.PFLocalPort.Peek()))
							rp, _ := strconv.Atoi(strings.TrimSpace(st.PFRemotePort.Peek()))
							startK8sQuickPortForwardAsync(app, st, parts[0], parts[1], lp, rp)
						})
					})
				})

				// Detected Container Ports Quick-Pick Pills for Selected Pod
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					inv := st.Inventory.Get()
					pKey := strings.TrimSpace(st.PFPodKey.Get())
					curRP := strings.TrimSpace(st.PFRemotePort.Get())
					parts := strings.SplitN(pKey, "/", 2)
					var ports []int
					if len(parts) == 2 {
						ports = resolvePodDetectedPorts(inv, parts[0], parts[1])
					}
					if len(ports) == 0 {
						ports = []int{8080, 80, 443, 3000, 6379, 5432}
					}
					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("k8s.pf_detected_ports")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						for _, pNum := range ports {
							pStr := strconv.Itoa(pNum)
							GhostPillButton(pStr, "Port "+pStr, curRP == pStr, func() {
								st.PFRemotePort.Set(pStr)
							})
						}
					})
				})

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					inv := st.Inventory.Get()
					if inv == nil || len(inv.PortForwards) == 0 {
						ui.Text(app.T("k8s.pf_empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						return
					}
					ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
						for _, pfItem := range inv.PortForwards {
							pf := pfItem
							ui.Row().Style(
								s.Padding(6, 10), s.Radius(4),
								s.Align(s.Center), s.Justify(s.SpaceBetween),
								s.Background(s.Palette.Background),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Width(s.Fill),
							).Children(func() {
								ui.Text(fmt.Sprintf("%s -> %s/%s:%d", pf.LocalAddr, pf.Namespace, pf.PodName, pf.RemotePort)).
									Style(s.Font("monospace"), s.FontSize(11.5))
								ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
									GhostPillButton(app.T("k8s.pf_copy_addr"), pf.LocalAddr, false, func() {
										app.CopyTextToClipboard(pf.LocalAddr)
										app.ToastSuccess(app.TP("k8s.pf_copy_addr"), pf.LocalAddr)
									})
									SecondaryButtonSM(app.T("k8s.pf_stop_btn"), func() {
										st.mu.Lock()
										cli := st.client
										st.mu.Unlock()
										if cli != nil {
											_ = cli.StopPortForward(pf.ID)
											RefreshK8sStudioSilent(app, st)
										}
									})
								})
							})
						}
					})
				})
			})

			// 2. Cluster Services Table Card with 1-Click Local Port-Forward
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				inv := st.Inventory.Get()
				if inv == nil {
					return
				}
				q := strings.ToLower(strings.TrimSpace(st.SearchQuery.Get()))
				ui.Column().Style(
					s.Padding(10, 12), s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Gap(6), s.Width(s.Fill),
				).Children(func() {
					ui.Text(app.T("k8s.sec_services")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(k8sAccentHex)))
					for _, svItem := range inv.Services {
						sv := svItem
						if q != "" && !strings.Contains(strings.ToLower(sv.Name), q) && !strings.Contains(strings.ToLower(sv.ClusterIP), q) {
							continue
						}
						ui.Row().Style(
							s.Padding(6, 10), s.Radius(4), s.Gap(10),
							s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Width(s.Fill),
						).Children(func() {
							ui.Column().Style(s.Gap(2), s.MinWidth(0), s.Grow(1)).Children(func() {
								ui.Text(fmt.Sprintf("[%s] %s/%s", sv.Type, sv.Namespace, sv.Name)).
									Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
								ui.Text(fmt.Sprintf("ClusterIP: %s · Ext: %s · %s", sv.ClusterIP, sv.ExternalIP, sv.Ports)).
									Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							})
							SecondaryButtonSM(app.T("k8s.btn_svc_pf"), func() {
								podName, targetPort := resolveBackingPodForService(st.Inventory.Peek(), sv)
								if podName == "" {
									app.ToastWarn(sv.Name, fmt.Sprintf(app.TP("k8s.err_svc_no_pod"), sv.Namespace))
									return
								}
								st.PFPodKey.Set(sv.Namespace + "/" + podName)
								st.PFLocalPort.Set("0")
								st.PFRemotePort.Set(strconv.Itoa(targetPort))
								startK8sQuickPortForwardAsync(app, st, sv.Namespace, podName, 0, targetPort)
							})
						})
					}
				})
			})
		})
	})
}
