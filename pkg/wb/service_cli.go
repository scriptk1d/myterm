// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"myterm/pkg/vault"
	"myterm/pkg/workbench"
)

// ServiceRuntime manages selectively assembled `ModuleService` instances without constructing `Kernel` or `workbench.AppState`.
type ServiceRuntime struct {
	Env      ServiceEnv
	services map[string]ModuleService
	order    []string
}

// ResolveAppVaultPath resolves StoreDir and VaultPath for `spec` identically to `NewKernel` and `ModularProfile`,
// honoring `MYTERM_VAULT_PATH` when set in the environment.
func ResolveAppVaultPath(spec AppSpec) (storeDir, vaultPath string) {
	if envVault := strings.TrimSpace(os.Getenv("MYTERM_VAULT_PATH")); envVault != "" {
		clean := filepath.Clean(envVault)
		return filepath.Dir(clean), clean
	}
	if spec.EphemeralVault {
		return "", ""
	}
	storeDir = strings.TrimSpace(spec.StoreDir)
	if storeDir != "" {
		return storeDir, filepath.Join(storeDir, "vault.json")
	}
	appID := strings.TrimSpace(spec.ID)
	if appID == "" || strings.EqualFold(appID, "myterm") {
		vp := vault.DefaultPath()
		if vp != "" {
			return filepath.Dir(vp), vp
		}
		return "", ""
	}
	if cfgBase, err := os.UserConfigDir(); err == nil && cfgBase != "" {
		dir := filepath.Join(cfgBase, sanitizeNamespace(appID))
		return dir, filepath.Join(dir, "vault.json")
	}
	return "", ""
}

// ResolveServiceControlSocketPath returns the platform-appropriate local authenticated IPC socket path for `appID`,
// honoring `MYTERM_SERVICE_SOCK` when set for isolated testing.
func ResolveServiceControlSocketPath(appID string) string {
	if envSock := strings.TrimSpace(os.Getenv("MYTERM_SERVICE_SOCK")); envSock != "" {
		return filepath.Clean(envSock)
	}
	ns := sanitizeNamespace(strings.TrimSpace(appID))
	if ns == "" {
		ns = "myterm"
	}
	switch runtime.GOOS {
	case "windows":
		base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
		if base == "" {
			if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
				base = cfg
			} else {
				base = os.TempDir()
			}
		}
		return filepath.Join(base, ns, "run", "service.sock")
	case "darwin":
		if cfg, err := os.UserConfigDir(); err == nil && cfg != "" {
			return filepath.Join(cfg, ns, "run", "service.sock")
		}
		return filepath.Join(os.TempDir(), fmt.Sprintf("%s-%d", ns, os.Getuid()), "service.sock")
	default:
		if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
			return filepath.Join(xdg, ns, "service.sock")
		}
		return filepath.Join(os.TempDir(), fmt.Sprintf("%s-%d", ns, os.Getuid()), "service.sock")
	}
}

// NewServiceRuntime builds a lightweight UI-free `ServiceRuntime` from `spec`.
// If `filterModuleID` is non-empty, only that module is instantiated; if it does not exist or does not implement
// `BackgroundServiceModule`, an error with `ServiceExitInvalidArgs` is returned.
func NewServiceRuntime(spec AppSpec, mode RuntimeMode, filterModuleID string) (*ServiceRuntime, error) {
	appID := strings.TrimSpace(spec.ID)
	if appID == "" {
		appID = "myterm"
	}
	title := strings.TrimSpace(spec.Title)
	if title == "" {
		title = appID
	}
	ver := strings.TrimSpace(spec.Version)
	if ver == "" {
		ver = workbench.AppVersion
	}
	storeDir, vaultPath := ResolveAppVaultPath(spec)
	env := ServiceEnv{
		AppID:             appID,
		AppTitle:          title,
		Version:           ver,
		Mode:              mode,
		StoreDir:          storeDir,
		VaultPath:         vaultPath,
		MasterPassword:    spec.MasterPassword,
		ControlSocketPath: ResolveServiceControlSocketPath(appID),
	}

	rt := &ServiceRuntime{
		Env:      env,
		services: make(map[string]ModuleService),
	}
	target := strings.ToLower(strings.TrimSpace(filterModuleID))
	foundModule := false

	for _, mod := range spec.Modules {
		if mod == nil {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(mod.ID()))
		if id == "" {
			continue
		}
		if target != "" && id != target {
			continue
		}
		if target != "" {
			foundModule = true
		}
		bgMod, ok := mod.(BackgroundServiceModule)
		if !ok {
			if target != "" {
				return nil, NewServiceError(ServiceExitInvalidArgs, ReasonUnknownService, fmt.Sprintf("module %q does not provide a background service", target))
			}
			continue
		}
		svc, err := bgMod.NewService(env)
		if err != nil {
			return nil, err
		}
		if svc == nil {
			continue
		}
		sid := strings.ToLower(strings.TrimSpace(svc.ServiceID()))
		if sid == "" {
			sid = id
		}
		if _, dup := rt.services[sid]; dup {
			return nil, fmt.Errorf("wb: duplicate background service ID %q", sid)
		}
		rt.services[sid] = svc
		rt.order = append(rt.order, sid)
	}

	if target != "" && !foundModule {
		return nil, NewServiceError(ServiceExitInvalidArgs, ReasonUnknownService, fmt.Sprintf("unknown service module %q", target))
	}
	sort.Strings(rt.order)
	return rt, nil
}

// Service returns the assembled `ModuleService` by ID.
func (rt *ServiceRuntime) Service(id string) (ModuleService, bool) {
	if rt == nil {
		return nil, false
	}
	svc, ok := rt.services[strings.ToLower(strings.TrimSpace(id))]
	return svc, ok
}

// ServiceIDs returns all registered background service IDs in deterministic sorted order.
func (rt *ServiceRuntime) ServiceIDs() []string {
	if rt == nil {
		return nil
	}
	return append([]string(nil), rt.order...)
}

// Shutdown tears down all assembled services cleanly.
func (rt *ServiceRuntime) Shutdown(ctx context.Context) error {
	if rt == nil {
		return nil
	}
	var firstErr error
	for _, id := range rt.order {
		if svc := rt.services[id]; svc != nil {
			if err := svc.Shutdown(ctx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// IsServiceOrBackgroundInvocation quickly checks whether CLI args target `--background` or the `service` subcommand
// without instantiating `Kernel` or `workbench.AppState`.
func IsServiceOrBackgroundInvocation(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "service" {
		return true
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--background" || a == "-background" || strings.HasPrefix(a, "--background=") {
			return true
		}
	}
	return false
}

// TryRunServiceOrBackgroundCLI intercepts `--background` and `service <run|list|status|start|stop>` before `NewKernel`.
func TryRunServiceOrBackgroundCLI(ctx context.Context, spec AppSpec, args []string, stdout, stderr io.Writer) (handled bool, exitCode int) {
	if !IsServiceOrBackgroundInvocation(args) {
		return false, 0
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	if len(args) > 0 && args[0] == "service" {
		code := runServiceSubcommandCLI(ctx, spec, args[1:], stdout, stderr)
		return true, code
	}
	code := runBackgroundFlagCLI(ctx, spec, args, stdout, stderr)
	return true, code
}

func runBackgroundFlagCLI(ctx context.Context, spec AppSpec, args []string, stdout, stderr io.Writer) int {
	var moduleID string
	var targetDisp string
	jsonOut := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--background" || a == "-background":
		case strings.HasPrefix(a, "--background="):
			val := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--background=")))
			if val == "false" || val == "0" {
				return writeCLIError(stdout, stderr, jsonOut, "", spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, "--background=false is invalid in background mode")
			}
		case a == "--module" || a == "-module":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, "", spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --module")
			}
			i++
			moduleID = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "--module="):
			moduleID = strings.TrimSpace(strings.TrimPrefix(a, "--module="))
		case a == "--target-display":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --target-display")
			}
			i++
			targetDisp = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "--target-display="):
			targetDisp = strings.TrimSpace(strings.TrimPrefix(a, "--target-display="))
		case a == "--json":
			jsonOut = true
		default:
			return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unsupported flag %q with --background", a))
		}
	}

	rt, err := NewServiceRuntime(spec, RuntimeModeBackground, moduleID)
	if err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, moduleID, spec.ID, err)
	}
	defer func() { _ = rt.Shutdown(context.Background()) }()

	ids := rt.ServiceIDs()
	if len(ids) == 0 {
		return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonUnknownService, "no background-capable service modules mounted")
	}
	chosenID := moduleID
	if chosenID == "" {
		if len(ids) == 1 {
			chosenID = ids[0]
		} else {
			return writeCLIError(stdout, stderr, jsonOut, "", spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("--module is required when multiple background services exist (%s)", strings.Join(ids, ", ")))
		}
	}
	svc, ok := rt.Service(chosenID)
	if !ok {
		return writeCLIError(stdout, stderr, jsonOut, chosenID, spec.ID, ServiceExitInvalidArgs, ReasonUnknownService, fmt.Sprintf("unknown service %q", chosenID))
	}

	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	// Requirement: `--background --module <id>` selects runtime environment and module assembly ONLY;
	// it does NOT implicitly turn on remote control listening (`autoStart = false`).
	if err := svc.RunForeground(sigCtx, false, ServiceStartOptions{TargetDisplay: targetDisp}); err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, chosenID, spec.ID, err)
	}
	return ServiceExitOK
}

func runServiceSubcommandCLI(ctx context.Context, spec AppSpec, args []string, stdout, stderr io.Writer) int {
	appID := strings.TrimSpace(spec.ID)
	if appID == "" {
		appID = "myterm"
	}
	if len(args) == 0 {
		return writeCLIError(stdout, stderr, false, "", appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "usage: service <list|status|start|stop|run> [service_id] [--json]")
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	var (
		serviceID   string
		modeStr     = string(RuntimeModeBackground)
		jsonOut     bool
		waitTimeout = 15 * time.Second
		targetDisp  string
		viaLauncher bool
	)

	for i := 0; i < len(rest); i++ {
		tok := rest[i]
		switch {
		case tok == "--json" || tok == "-json":
			jsonOut = true
		case tok == "--mode" || tok == "-mode":
			if i+1 >= len(rest) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --mode")
			}
			i++
			modeStr = strings.ToLower(strings.TrimSpace(rest[i]))
		case strings.HasPrefix(tok, "--mode="):
			modeStr = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(tok, "--mode=")))
		case tok == "--wait-timeout":
			if i+1 >= len(rest) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --wait-timeout")
			}
			i++
			dur, err := time.ParseDuration(strings.TrimSpace(rest[i]))
			if err != nil || dur < 0 {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --wait-timeout %q", rest[i]))
			}
			waitTimeout = dur
		case strings.HasPrefix(tok, "--wait-timeout="):
			rawDur := strings.TrimSpace(strings.TrimPrefix(tok, "--wait-timeout="))
			dur, err := time.ParseDuration(rawDur)
			if err != nil || dur < 0 {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --wait-timeout %q", rawDur))
			}
			waitTimeout = dur
		case tok == "--target-display":
			if i+1 >= len(rest) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --target-display")
			}
			i++
			targetDisp = strings.TrimSpace(rest[i])
		case strings.HasPrefix(tok, "--target-display="):
			targetDisp = strings.TrimSpace(strings.TrimPrefix(tok, "--target-display="))
		case tok == "--via-session-launcher":
			viaLauncher = true
		case strings.HasPrefix(tok, "-"):
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown flag %q", tok))
		default:
			if serviceID != "" {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unexpected extra argument %q", tok))
			}
			serviceID = strings.ToLower(strings.TrimSpace(tok))
		}
	}

	switch action {
	case "list":
		if serviceID != "" {
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "service list does not accept a positional service_id")
		}
		rt, err := NewServiceRuntime(spec, RuntimeModeBackground, "")
		if err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, "", appID, err)
		}
		defer func() { _ = rt.Shutdown(context.Background()) }()

		resp := ServiceListResponse{
			SchemaVersion: ServiceSchemaVersion,
			AppID:         rt.Env.AppID,
			Services:      make([]ServiceStatus, 0, len(rt.order)),
		}
		for _, id := range rt.order {
			svc, _ := rt.Service(id)
			st, _, _ := svc.ControlCLI(ctx, "status", ServiceStartOptions{})
			if st.SchemaVersion == 0 {
				st.SchemaVersion = ServiceSchemaVersion
			}
			if st.ServiceID == "" {
				st.ServiceID = id
			}
			if st.AppID == "" {
				st.AppID = rt.Env.AppID
			}
			resp.Services = append(resp.Services, st)
		}
		if jsonOut {
			writeJSONLine(stdout, resp)
		} else {
			for _, st := range resp.Services {
				fmt.Fprintf(stdout, "%s\tphase=%s\tcontrollable=%t\tmode=%s\towner=%s\n", st.ServiceID, st.Phase, st.Controllable, st.Mode, st.OwnerKind)
			}
		}
		return ServiceExitOK

	case "run":
		if serviceID == "" {
			return writeCLIError(stdout, stderr, jsonOut, "", appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "service run requires a <service_id>")
		}
		if modeStr != string(RuntimeModeBackground) {
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unsupported --mode %q (expected \"background\")", modeStr))
		}
		rt, err := NewServiceRuntime(spec, RuntimeModeBackground, serviceID)
		if err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
		}
		defer func() { _ = rt.Shutdown(context.Background()) }()

		svc, _ := rt.Service(serviceID)
		sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stopSig()
		err = svc.RunForeground(sigCtx, true, ServiceStartOptions{
			WaitTimeout:        waitTimeout,
			TargetDisplay:      targetDisp,
			ViaSessionLauncher: viaLauncher,
		})
		if err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
		}
		return ServiceExitOK

	case "status", "start", "stop":
		rt, err := NewServiceRuntime(spec, RuntimeModeBackground, serviceID)
		if err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
		}
		defer func() { _ = rt.Shutdown(context.Background()) }()

		targetID := serviceID
		if targetID == "" {
			if action != "status" {
				return writeCLIError(stdout, stderr, jsonOut, "", appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("service %s requires a <service_id>", action))
			}
			ids := rt.ServiceIDs()
			if len(ids) == 1 {
				targetID = ids[0]
			} else {
				return writeCLIError(stdout, stderr, jsonOut, "", appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "service status requires a <service_id>")
			}
		}
		svc, ok := rt.Service(targetID)
		if !ok {
			return writeCLIError(stdout, stderr, jsonOut, targetID, appID, ServiceExitInvalidArgs, ReasonUnknownService, fmt.Sprintf("unknown service %q", targetID))
		}
		st, code, cErr := svc.ControlCLI(ctx, action, ServiceStartOptions{
			WaitTimeout:        waitTimeout,
			TargetDisplay:      targetDisp,
			ViaSessionLauncher: viaLauncher,
		})
		if st.SchemaVersion == 0 {
			st.SchemaVersion = ServiceSchemaVersion
		}
		if st.ServiceID == "" {
			st.ServiceID = targetID
		}
		if st.AppID == "" {
			st.AppID = rt.Env.AppID
		}
		if st.UpdatedAt == "" {
			st.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		}
		if cErr != nil {
			var se *ServiceError
			if errors.As(cErr, &se) {
				if code == 0 {
					code = se.ExitCode
				}
				if st.ReasonCode == "" {
					st.ReasonCode = se.ReasonCode
				}
				if st.Detail == "" {
					st.Detail = se.Message
				}
			} else {
				if code == 0 {
					code = 1
				}
				if st.Detail == "" {
					st.Detail = cErr.Error()
				}
			}
		}
		if jsonOut {
			writeJSONLine(stdout, st)
		} else {
			writeHumanStatus(stdout, stderr, st, code)
		}
		return code

	default:
		return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown service subcommand %q", action))
	}
}

func handleRuntimeBuildError(stdout, stderr io.Writer, jsonOut bool, serviceID, appID string, err error) int {
	var se *ServiceError
	if errors.As(err, &se) {
		code := se.ExitCode
		if code == 0 {
			code = 1
		}
		return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, code, se.ReasonCode, se.Message)
	}
	return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, 1, ReasonBackendUnavailable, err.Error())
}

func writeCLIError(stdout, stderr io.Writer, jsonOut bool, serviceID, appID string, exitCode int, reasonCode, msg string) int {
	if strings.TrimSpace(appID) == "" {
		appID = "myterm"
	}
	st := ServiceStatus{
		SchemaVersion: ServiceSchemaVersion,
		ServiceID:     serviceID,
		AppID:         appID,
		Mode:          RuntimeModeBackground,
		Phase:         ServicePhaseFailed,
		Controllable:  false,
		ReasonCode:    reasonCode,
		Detail:        msg,
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if exitCode == ServiceExitAuthorizingPending {
		st.Phase = ServicePhaseAuthorizing
	}
	if jsonOut {
		writeJSONLine(stdout, st)
	} else {
		fmt.Fprintf(stderr, "service error (%s): %s\n", reasonCode, msg)
	}
	return exitCode
}

func writeJSONLine(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeHumanStatus(stdout, stderr io.Writer, st ServiceStatus, exitCode int) {
	out := stdout
	if exitCode != 0 && exitCode != ServiceExitAuthorizingPending {
		out = stderr
	}
	fmt.Fprintf(out, "service=%s phase=%s controllable=%t view_only=%t mode=%s", st.ServiceID, st.Phase, st.Controllable, st.ViewOnly, st.Mode)
	if st.OwnerKind != "" {
		fmt.Fprintf(out, " owner=%s(pid=%d)", st.OwnerKind, st.OwnerPID)
	}
	if st.ListenAddr != "" {
		fmt.Fprintf(out, " listen=%s", st.ListenAddr)
	}
	if st.DeviceID != "" {
		fmt.Fprintf(out, " device_id=%s", st.DeviceID)
	}
	if st.ReasonCode != "" {
		fmt.Fprintf(out, " reason=%s", st.ReasonCode)
	}
	if st.Detail != "" {
		fmt.Fprintf(out, " detail=%q", st.Detail)
	}
	fmt.Fprintln(out)
}
