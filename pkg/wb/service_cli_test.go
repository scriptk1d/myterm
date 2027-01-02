// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

type stubNonServiceModule struct {
	id         string
	registered atomic.Bool
}

func (m *stubNonServiceModule) ID() string { return m.id }
func (m *stubNonServiceModule) Register(k *Kernel) error {
	m.registered.Store(true)
	return nil
}

type stubServiceModule struct {
	id         string
	registered atomic.Bool
	svc        ModuleService
}

func (m *stubServiceModule) ID() string { return m.id }
func (m *stubServiceModule) Register(k *Kernel) error {
	m.registered.Store(true)
	return nil
}
func (m *stubServiceModule) NewService(env ServiceEnv) (ModuleService, error) {
	if s, ok := m.svc.(*stubModuleService); ok {
		s.env = env
	}
	if es, ok := m.svc.(*stubExtendedModuleService); ok {
		es.env = env
	}
	return m.svc, nil
}

// stubModuleService intentionally implements ONLY the base `ModuleService` interface
// to verify backward compatibility for services that do not implement `ExtendedModuleService`.
type stubModuleService struct {
	id            string
	env           ServiceEnv
	fgAutoStarted atomic.Bool
	fgCalls       atomic.Int32
	lastAction    string
	lastOpts      ServiceStartOptions
	statusToRet   ServiceStatus
	codeToRet     int
	errToRet      error
}

func (s *stubModuleService) ServiceID() string { return s.id }
func (s *stubModuleService) Start(ctx context.Context, opts ServiceStartOptions) (ServiceStatus, error) {
	return s.statusToRet, s.errToRet
}
func (s *stubModuleService) Stop(ctx context.Context) (ServiceStatus, error) {
	return s.statusToRet, s.errToRet
}
func (s *stubModuleService) Status(ctx context.Context) (ServiceStatus, error) {
	return s.statusToRet, s.errToRet
}
func (s *stubModuleService) RunForeground(ctx context.Context, autoStart bool, opts ServiceStartOptions) error {
	s.fgCalls.Add(1)
	s.fgAutoStarted.Store(autoStart)
	s.lastOpts = opts
	return s.errToRet
}
func (s *stubModuleService) ControlCLI(ctx context.Context, action string, opts ServiceStartOptions) (ServiceStatus, int, error) {
	s.lastAction = action
	s.lastOpts = opts
	return s.statusToRet, s.codeToRet, s.errToRet
}
func (s *stubModuleService) Shutdown(ctx context.Context) error { return nil }

type stubExtendedModuleService struct {
	stubModuleService
	cfgView           ServiceConfigView
	lastPatch         ServiceConfigPatch
	lastPassword      string
	generatedPw       string
	launcherInstalled bool
	lastDiscViewer    uint64
	lastDiscAll       bool
}

func (s *stubExtendedModuleService) InspectConfig(_ context.Context) (ServiceConfigView, error) {
	return s.cfgView, nil
}

func (s *stubExtendedModuleService) ApplyConfigPatch(_ context.Context, patch ServiceConfigPatch) (ServiceConfigView, error) {
	s.lastPatch = patch
	if patch.AllowInput != nil {
		s.cfgView.AllowInput = *patch.AllowInput
	}
	if patch.RequireApproval != nil {
		s.cfgView.RequireApproval = *patch.RequireApproval
	}
	if patch.BindAddr != nil {
		s.cfgView.BindAddr = *patch.BindAddr
	}
	if patch.TargetFPS != nil {
		s.cfgView.TargetFPS = *patch.TargetFPS
	}
	if patch.RelayToken != nil {
		s.cfgView.RelayTokenConfigured = *patch.RelayToken != ""
	}
	return s.cfgView, nil
}

func (s *stubExtendedModuleService) GenerateAccessPassword(length int) (string, error) {
	if s.generatedPw != "" {
		return s.generatedPw, nil
	}
	return strings.Repeat("A", length), nil
}

func (s *stubExtendedModuleService) UpdateAccessPassword(_ context.Context, newPassword string) (ServiceConfigView, error) {
	s.lastPassword = newPassword
	s.cfgView.PasswordConfigured = true
	return s.cfgView, nil
}

func (s *stubExtendedModuleService) InstallLauncher(_ context.Context, enableNow bool) (ServiceLauncherInfo, error) {
	s.launcherInstalled = true
	return ServiceLauncherInfo{
		Supported:  true,
		Configured: true,
		Enabled:    enableNow,
		Kind:       "test-launcher",
		Path:       "/tmp/myterm-mydesk.service",
	}, nil
}

func (s *stubExtendedModuleService) UninstallLauncher(_ context.Context) (ServiceLauncherInfo, error) {
	s.launcherInstalled = false
	return ServiceLauncherInfo{
		Supported:  true,
		Configured: false,
		Kind:       "test-launcher",
		Path:       "/tmp/myterm-mydesk.service",
	}, nil
}

func (s *stubExtendedModuleService) DisconnectViewers(_ context.Context, viewerID uint64, disconnectAll bool) (ServiceStatus, int, error) {
	s.lastDiscViewer = viewerID
	s.lastDiscAll = disconnectAll
	return s.statusToRet, 0, nil
}

func TestPreKernelServiceCLIRouterZeroKernelCouplingAndSemantics(t *testing.T) {
	uiOnly := &stubNonServiceModule{id: "term"}
	svcImpl := &stubModuleService{
		id: "mydesk",
		statusToRet: ServiceStatus{
			SchemaVersion: ServiceSchemaVersion,
			ServiceID:     "mydesk",
			Mode:          RuntimeModeBackground,
			OwnerKind:     "background_session",
			OwnerPID:      4242,
			Phase:         ServicePhaseRunning,
			Controllable:  true,
			ViewOnly:      false,
			DeviceID:      "987-654-321",
			Health: map[string]HealthDimension{
				"capture":  {State: DimensionReady, Backend: "x11"},
				"input":    {State: DimensionReady, Backend: "xtest"},
				"approval": {State: DimensionReady},
				"relay":    {State: DimensionDisabled},
			},
		},
	}
	bgMod := &stubServiceModule{id: "mydesk", svc: svcImpl}

	spec := AppSpec{
		ID:      "myterm-test",
		Title:   "MyTerm Test",
		Modules: []Module{uiOnly, bgMod},
	}

	// 1. Normal GUI args must not be intercepted.
	if handled, _ := TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"ssh://root@127.0.0.1"}, nil, nil); handled {
		t.Fatal("expected normal GUI URI arg not to be intercepted by service CLI")
	}

	// 2. `--background --module mydesk` must run foreground with autoStart=false and zero Kernel.Register calls.
	var out, errBuf bytes.Buffer
	handled, code := TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"--background", "--module", "mydesk"}, &out, &errBuf)
	if !handled || code != ServiceExitOK {
		t.Fatalf("expected --background handled with exit 0, got handled=%v code=%d stderr=%s", handled, code, errBuf.String())
	}
	if svcImpl.fgCalls.Load() != 1 || svcImpl.fgAutoStarted.Load() {
		t.Fatalf("expected RunForeground(autoStart=false), got calls=%d autoStart=%v", svcImpl.fgCalls.Load(), svcImpl.fgAutoStarted.Load())
	}
	if uiOnly.registered.Load() || bgMod.registered.Load() {
		t.Fatal("expected zero Kernel UI module Register() calls in background service mode")
	}

	// 2b. `--background --module mydesk --start` must set autoStart=true.
	out.Reset()
	errBuf.Reset()
	handled, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"--background", "--module", "mydesk", "--start", "--quiet"}, &out, &errBuf)
	if !handled || code != ServiceExitOK || !svcImpl.fgAutoStarted.Load() || !svcImpl.lastOpts.Quiet {
		t.Fatalf("expected --background --start autoStart=true quiet=true exit=0, got handled=%v code=%d autoStart=%v", handled, code, svcImpl.fgAutoStarted.Load())
	}

	// 3. `service run mydesk --mode background` must set autoStart=true.
	out.Reset()
	errBuf.Reset()
	handled, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "run", "mydesk", "--mode", "background"}, &out, &errBuf)
	if !handled || code != ServiceExitOK || !svcImpl.fgAutoStarted.Load() {
		t.Fatalf("expected service run autoStart=true exit=0, got handled=%v code=%d autoStart=%v", handled, code, svcImpl.fgAutoStarted.Load())
	}

	// 4. `service list --json` and `service status mydesk --json` must emit schema_version=1 JSON.
	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "list", "--json"}, &out, &errBuf)
	if code != ServiceExitOK {
		t.Fatalf("service list --json failed: code=%d stderr=%s", code, errBuf.String())
	}
	var listResp ServiceListResponse
	if err := json.Unmarshal(out.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal ServiceListResponse: %v (raw=%s)", err, out.String())
	}
	if listResp.SchemaVersion != 1 || len(listResp.Services) != 1 || listResp.Services[0].ServiceID != "mydesk" {
		t.Fatalf("unexpected ServiceListResponse: %+v", listResp)
	}

	// 5. `service start mydesk --json` returning AuthorizingPending (exit 10).
	svcImpl.statusToRet.Phase = ServicePhaseAuthorizing
	svcImpl.statusToRet.Controllable = false
	svcImpl.statusToRet.ReasonCode = ReasonAuthorizingPending
	svcImpl.codeToRet = ServiceExitAuthorizingPending
	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "start", "mydesk", "--json", "--wait-timeout", "50ms"}, &out, &errBuf)
	if code != ServiceExitAuthorizingPending {
		t.Fatalf("expected exit 10 for authorizing, got %d", code)
	}
	var stResp ServiceStatus
	if err := json.Unmarshal(out.Bytes(), &stResp); err != nil {
		t.Fatalf("unmarshal ServiceStatus: %v", err)
	}
	if stResp.Phase != ServicePhaseAuthorizing || stResp.ReasonCode != ReasonAuthorizingPending {
		t.Fatalf("unexpected authorizing JSON: %+v", stResp)
	}

	// 6. Unknown or non-service `--module term` must fail with exit code 2.
	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"--background", "--module", "term", "--json"}, &out, &errBuf)
	if code != ServiceExitInvalidArgs || !strings.Contains(out.String(), ReasonUnknownService) {
		t.Fatalf("expected exit 2 ERR_UNKNOWN_SERVICE for non-service module, got code=%d out=%s", code, out.String())
	}
}

func TestExtendedServiceCLIConfigPasswdInstallAndHierarchicalHelp(t *testing.T) {
	uiOnly := &stubNonServiceModule{id: "term"}
	extSvc := &stubExtendedModuleService{
		stubModuleService: stubModuleService{
			id: "mydesk",
			statusToRet: ServiceStatus{
				SchemaVersion: ServiceSchemaVersion,
				ServiceID:     "mydesk",
				Phase:         ServicePhaseRunning,
				Controllable:  true,
				DeviceID:      "842-195-637",
			},
		},
		cfgView: ServiceConfigView{
			SchemaVersion:      ServiceSchemaVersion,
			ServiceID:          "mydesk",
			AppID:              "myterm-test",
			DeviceID:           "842-195-637",
			PasswordConfigured: true,
			BindAddr:           "0.0.0.0:21119",
			QualityMode:        "auto",
			TargetFPS:          60,
			RequireApproval:    true,
		},
		generatedPw: "GenPass987654",
	}
	bgMod := &stubServiceModule{id: "mydesk", svc: extSvc}
	spec := AppSpec{
		ID:      "myterm-test",
		Title:   "MyTerm Test",
		Version: "2.4.3-test",
		Modules: []Module{uiOnly, bgMod},
	}

	// 1. Hierarchical help topics must succeed with exit 0, zero Kernel calls, and zero internal UAC flags.
	var out, errBuf bytes.Buffer
	handled, code := TryRunTopLevelHelpOrVersionCLI(spec, []string{"--help"}, &out, &errBuf)
	if !handled || code != ServiceExitOK {
		t.Fatalf("top-level --help failed: handled=%v code=%d", handled, code)
	}
	if !strings.Contains(out.String(), "service passwd") || !strings.Contains(out.String(), "service config") || strings.Contains(out.String(), "mydesk-uac-token") {
		t.Fatalf("unexpected top-level --help output:\n%s", out.String())
	}
	if uiOnly.registered.Load() || bgMod.registered.Load() {
		t.Fatal("expected zero Kernel module registrations on --help")
	}

	for _, helpArgs := range [][]string{
		{"--background", "--help"},
		{"service", "--help"},
		{"service", "config", "--help"},
		{"service", "passwd", "--help"},
		{"service", "start", "--help"},
		{"service", "install", "--help"},
		{"service", "disconnect", "--help"},
	} {
		out.Reset()
		errBuf.Reset()
		h, c := TryRunServiceOrBackgroundCLI(context.Background(), spec, helpArgs, &out, &errBuf)
		if !h || c != ServiceExitOK || out.Len() < 120 {
			t.Fatalf("help args %v failed: handled=%v code=%d len=%d stderr=%s", helpArgs, h, c, out.Len(), errBuf.String())
		}
	}

	// 2. `service config mydesk set` mutates fields and pipes relay token via --relay-token-stdin.
	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLIWithStdin(
		context.Background(),
		spec,
		[]string{"service", "config", "mydesk", "set", "--allow-input", "--no-require-approval", "--bind", "127.0.0.1:21119", "--fps", "30", "--relay-token-stdin", "--json"},
		strings.NewReader("RelaySecretToken123\n"),
		&out,
		&errBuf,
	)
	if code != ServiceExitOK {
		t.Fatalf("service config set failed: code=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	var gotCfg ServiceConfigView
	if err := json.Unmarshal(out.Bytes(), &gotCfg); err != nil {
		t.Fatalf("unmarshal ServiceConfigView: %v", err)
	}
	if !gotCfg.AllowInput || gotCfg.RequireApproval || gotCfg.BindAddr != "127.0.0.1:21119" || gotCfg.TargetFPS != 30 || !gotCfg.RelayTokenConfigured {
		t.Fatalf("unexpected updated ServiceConfigView: %+v", gotCfg)
	}
	if strings.Contains(out.String(), "RelaySecretToken123") {
		t.Fatal("ServiceConfigView JSON must never leak plaintext RelayToken")
	}

	// 3. Reject plaintext secrets on argv for both `config` and `passwd`.
	for _, badArgs := range [][]string{
		{"service", "config", "mydesk", "set", "--password", "PlainLeak123"},
		{"service", "config", "mydesk", "set", "--relay-token", "PlainLeak123"},
		{"service", "passwd", "mydesk", "--password", "PlainLeak123"},
		{"service", "passwd", "mydesk", "PlainLeak123"},
	} {
		out.Reset()
		errBuf.Reset()
		_, c := TryRunServiceOrBackgroundCLI(context.Background(), spec, badArgs, &out, &errBuf)
		if c != ServiceExitInvalidArgs {
			t.Fatalf("expected argv secret rejection (exit 2) for %v, got %d", badArgs, c)
		}
	}

	// 4. `service passwd mydesk --stdin` reads password safely from stdin.
	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLIWithStdin(
		context.Background(),
		spec,
		[]string{"service", "passwd", "mydesk", "--stdin", "--json"},
		strings.NewReader("SafePipePass2026!\n"),
		&out,
		&errBuf,
	)
	if code != ServiceExitOK || extSvc.lastPassword != "SafePipePass2026!" {
		t.Fatalf("service passwd --stdin failed: code=%d pw=%q stderr=%s", code, extSvc.lastPassword, errBuf.String())
	}
	if strings.Contains(out.String(), "SafePipePass2026!") {
		t.Fatal("service passwd --stdin JSON must not echo the user-supplied password")
	}

	// 5. `service passwd mydesk --generate` prints the generated password once.
	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "passwd", "mydesk", "--generate", "--length", "13", "--json"}, &out, &errBuf)
	if code != ServiceExitOK {
		t.Fatalf("service passwd --generate failed: code=%d stderr=%s", code, errBuf.String())
	}
	var pwRes ServicePasswordResult
	if err := json.Unmarshal(out.Bytes(), &pwRes); err != nil {
		t.Fatalf("unmarshal ServicePasswordResult: %v", err)
	}
	if !pwRes.PasswordUpdated || pwRes.GeneratedPassword != "GenPass987654" {
		t.Fatalf("unexpected ServicePasswordResult: %+v", pwRes)
	}

	// 6. `service install`, `service start --spawn`, `service disconnect --all`, and `service uninstall`.
	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "install", "mydesk", "--enable", "--json"}, &out, &errBuf)
	if code != ServiceExitOK || !extSvc.launcherInstalled {
		t.Fatalf("service install failed: code=%d installed=%v", code, extSvc.launcherInstalled)
	}

	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "start", "mydesk", "--spawn", "--json"}, &out, &errBuf)
	if code != ServiceExitOK || !extSvc.lastOpts.SpawnDetached {
		t.Fatalf("service start --spawn did not propagate SpawnDetached: code=%d opts=%+v", code, extSvc.lastOpts)
	}

	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "disconnect", "mydesk", "--viewer", "7", "--json"}, &out, &errBuf)
	if code != ServiceExitOK || extSvc.lastDiscViewer != 7 || extSvc.lastDiscAll {
		t.Fatalf("service disconnect --viewer 7 failed: code=%d viewer=%d all=%v", code, extSvc.lastDiscViewer, extSvc.lastDiscAll)
	}

	out.Reset()
	errBuf.Reset()
	_, code = TryRunServiceOrBackgroundCLI(context.Background(), spec, []string{"service", "uninstall", "mydesk", "--json"}, &out, &errBuf)
	if code != ServiceExitOK || extSvc.launcherInstalled {
		t.Fatalf("service uninstall failed: code=%d installed=%v", code, extSvc.launcherInstalled)
	}
}
