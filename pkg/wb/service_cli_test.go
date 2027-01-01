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
	svc        *stubModuleService
}

func (m *stubServiceModule) ID() string { return m.id }
func (m *stubServiceModule) Register(k *Kernel) error {
	m.registered.Store(true)
	return nil
}
func (m *stubServiceModule) NewService(env ServiceEnv) (ModuleService, error) {
	m.svc.env = env
	return m.svc, nil
}

type stubModuleService struct {
	id            string
	env           ServiceEnv
	fgAutoStarted atomic.Bool
	fgCalls       atomic.Int32
	lastAction    string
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
	return s.errToRet
}
func (s *stubModuleService) ControlCLI(ctx context.Context, action string, opts ServiceStartOptions) (ServiceStatus, int, error) {
	s.lastAction = action
	return s.statusToRet, s.codeToRet, s.errToRet
}
func (s *stubModuleService) Shutdown(ctx context.Context) error { return nil }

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
