// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"bufio"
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
	"strconv"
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

// TryRunServiceOrBackgroundCLI intercepts `--background` and `service <subcommand>` before `NewKernel`.
func TryRunServiceOrBackgroundCLI(ctx context.Context, spec AppSpec, args []string, stdout, stderr io.Writer) (handled bool, exitCode int) {
	return TryRunServiceOrBackgroundCLIWithStdin(ctx, spec, args, os.Stdin, stdout, stderr)
}

// TryRunServiceOrBackgroundCLIWithStdin is identical to `TryRunServiceOrBackgroundCLI` with an explicit `stdin` reader
// so `--stdin`, `--relay-token-stdin`, and `--vault-password-stdin` can be tested deterministically without mutating `os.Stdin`.
func TryRunServiceOrBackgroundCLIWithStdin(ctx context.Context, spec AppSpec, args []string, stdin io.Reader, stdout, stderr io.Writer) (handled bool, exitCode int) {
	if !IsServiceOrBackgroundInvocation(args) {
		return false, 0
	}
	if stdin == nil {
		stdin = os.Stdin
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	if len(args) > 0 && args[0] == "service" {
		code := runServiceSubcommandCLI(ctx, spec, args[1:], stdin, stdout, stderr)
		return true, code
	}
	code := runBackgroundFlagCLI(ctx, spec, args, stdin, stdout, stderr)
	return true, code
}

func readVaultMasterPasswordIfRequested(spec *AppSpec, sharedStdin *bufio.Reader, rawIn io.Reader, stderr io.Writer) error {
	if f, ok := rawIn.(*os.File); ok && isTerminalFD(f.Fd()) {
		pw, err := PromptSecretNoEcho(f, stderr, "Vault master password: ")
		if err != nil {
			return err
		}
		spec.MasterPassword = pw
		return nil
	}
	pw, err := readLineFromBufferedReader(sharedStdin)
	if err != nil {
		return NewServiceError(ServiceExitInvalidArgs, ReasonInvalidArgs, "failed to read --vault-password-stdin: "+err.Error())
	}
	spec.MasterPassword = pw
	return nil
}

func readLineFromBufferedReader(br *bufio.Reader) (string, error) {
	if br == nil {
		return "", errors.New("nil reader")
	}
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if len(line) > maxSecretLineBytes {
		return "", errors.New("input line exceeds maximum secret length")
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" && errors.Is(err, io.EOF) {
		return "", errors.New("empty line on standard input")
	}
	return line, nil
}

func runBackgroundFlagCLI(ctx context.Context, spec AppSpec, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if hasHelpFlagInArgs(args) {
		writeBackgroundHelp(spec, stdout)
		return ServiceExitOK
	}

	var (
		moduleID     string
		targetDisp   string
		autoStart    bool
		quiet        bool
		vaultPwStdin bool
		waitTimeout  = 15 * time.Second
		jsonOut      bool
	)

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
		case a == "--start" || a == "-start":
			autoStart = true
		case strings.HasPrefix(a, "--start="):
			b, ok := parseFlexibleBool(strings.TrimPrefix(a, "--start="))
			if !ok {
				return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid boolean value in %q", a))
			}
			autoStart = b
		case a == "--quiet" || a == "-q":
			quiet = true
		case a == "--vault-password-stdin":
			vaultPwStdin = true
		case a == "--target-display":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --target-display")
			}
			i++
			targetDisp = strings.TrimSpace(args[i])
		case strings.HasPrefix(a, "--target-display="):
			targetDisp = strings.TrimSpace(strings.TrimPrefix(a, "--target-display="))
		case a == "--wait-timeout":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --wait-timeout")
			}
			i++
			dur, err := time.ParseDuration(strings.TrimSpace(args[i]))
			if err != nil || dur < 0 {
				return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --wait-timeout %q", args[i]))
			}
			waitTimeout = dur
		case strings.HasPrefix(a, "--wait-timeout="):
			rawDur := strings.TrimSpace(strings.TrimPrefix(a, "--wait-timeout="))
			dur, err := time.ParseDuration(rawDur)
			if err != nil || dur < 0 {
				return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --wait-timeout %q", rawDur))
			}
			waitTimeout = dur
		case a == "--json":
			jsonOut = true
		default:
			return writeCLIError(stdout, stderr, jsonOut, moduleID, spec.ID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unsupported flag %q with --background (run `--background --help`)", a))
		}
	}

	if vaultPwStdin {
		br := bufio.NewReader(stdin)
		if err := readVaultMasterPasswordIfRequested(&spec, br, stdin, stderr); err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, moduleID, spec.ID, err)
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

	// Requirement: bare `--background --module <id>` keeps `autoStart = false`;
	// explicit `--start` sets `autoStart = true` for one-step CLI startup without GUI.
	err = svc.RunForeground(sigCtx, autoStart, ServiceStartOptions{
		WaitTimeout:   waitTimeout,
		TargetDisplay: targetDisp,
		Quiet:         quiet,
	})
	if err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, chosenID, spec.ID, err)
	}
	return ServiceExitOK
}

func runServiceSubcommandCLI(ctx context.Context, spec AppSpec, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	appID := strings.TrimSpace(spec.ID)
	if appID == "" {
		appID = "myterm"
	}
	if len(args) == 0 {
		writeServiceOverviewHelp(spec, stderr)
		return ServiceExitInvalidArgs
	}
	action := strings.ToLower(strings.TrimSpace(args[0]))
	if action == "-h" || action == "--help" || action == "-help" {
		writeServiceOverviewHelp(spec, stdout)
		return ServiceExitOK
	}
	if action == "help" {
		sub := ""
		if len(args) > 1 {
			sub = args[1]
		}
		return writeServiceSubcommandHelp(spec, sub, stdout, stderr)
	}

	rest := args[1:]
	if hasHelpFlagInArgs(rest) {
		return writeServiceSubcommandHelp(spec, action, stdout, stderr)
	}

	// Dispatch specialized subcommands with rich per-command flag grammars first.
	switch action {
	case "config":
		return runServiceConfigSubcommand(ctx, spec, rest, stdin, stdout, stderr)
	case "passwd", "password":
		return runServicePasswdSubcommand(ctx, spec, rest, stdin, stdout, stderr)
	case "install":
		return runServiceInstallSubcommand(ctx, spec, rest, stdin, stdout, stderr)
	case "uninstall":
		return runServiceUninstallSubcommand(ctx, spec, rest, stdout, stderr)
	case "disconnect":
		return runServiceDisconnectSubcommand(ctx, spec, rest, stdout, stderr)
	}

	var (
		serviceID     string
		modeStr       = string(RuntimeModeBackground)
		jsonOut       bool
		waitTimeout   = 15 * time.Second
		targetDisp    string
		viaLauncher   bool
		spawnDetached bool
		quiet         bool
		vaultPwStdin  bool
	)

	for i := 0; i < len(rest); i++ {
		tok := rest[i]
		switch {
		case tok == "--json" || tok == "-json":
			jsonOut = true
		case tok == "--spawn":
			spawnDetached = true
		case tok == "--quiet" || tok == "-q":
			quiet = true
		case tok == "--vault-password-stdin":
			vaultPwStdin = true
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
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown flag %q (run `service %s --help`)", tok, action))
		default:
			if serviceID != "" {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unexpected extra argument %q", tok))
			}
			serviceID = strings.ToLower(strings.TrimSpace(tok))
		}
	}

	if vaultPwStdin {
		br := bufio.NewReader(stdin)
		if err := readVaultMasterPasswordIfRequested(&spec, br, stdin, stderr); err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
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
				fmt.Fprintf(stdout, "%s\tphase=%s\tcontrollable=%t\tdevice_id=%s\tmode=%s\towner=%s\n", st.ServiceID, st.Phase, st.Controllable, st.DeviceID, st.Mode, st.OwnerKind)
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
			Quiet:              quiet,
		})
		if err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
		}
		return ServiceExitOK

	case "status", "start", "stop", "restart":
		rt, err := NewServiceRuntime(spec, RuntimeModeBackground, serviceID)
		if err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
		}
		defer func() { _ = rt.Shutdown(context.Background()) }()

		targetID := serviceID
		if targetID == "" {
			if action != "status" {
				return writeCLIError(stdout, stderr, jsonOut, "", appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("service %s requires a <service_id> (e.g. `service %s mydesk`)", action, action))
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
			SpawnDetached:      spawnDetached,
		})
		return finalizeStatusOutput(rt.Env.AppID, targetID, st, code, cErr, jsonOut, stdout, stderr)

	default:
		return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown service subcommand %q (run `service --help`)", action))
	}
}

func resolveExtendedService(spec AppSpec, requestedID string) (*ServiceRuntime, string, ExtendedModuleService, error) {
	rt, err := NewServiceRuntime(spec, RuntimeModeBackground, requestedID)
	if err != nil {
		return nil, requestedID, nil, err
	}
	targetID := requestedID
	if targetID == "" {
		ids := rt.ServiceIDs()
		if len(ids) == 1 {
			targetID = ids[0]
		} else {
			_ = rt.Shutdown(context.Background())
			return nil, "", nil, NewServiceError(ServiceExitInvalidArgs, ReasonInvalidArgs, "a <service_id> is required (e.g. mydesk)")
		}
	}
	svc, ok := rt.Service(targetID)
	if !ok {
		_ = rt.Shutdown(context.Background())
		return nil, targetID, nil, NewServiceError(ServiceExitInvalidArgs, ReasonUnknownService, fmt.Sprintf("unknown service %q", targetID))
	}
	ext, ok := svc.(ExtendedModuleService)
	if !ok {
		_ = rt.Shutdown(context.Background())
		return nil, targetID, nil, NewServiceError(ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("service %q does not support CLI configuration/credential operations", targetID))
	}
	return rt, targetID, ext, nil
}

func runServiceConfigSubcommand(ctx context.Context, spec AppSpec, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	appID := firstAppID(spec)
	var (
		serviceID       string
		subOp           string // "", "show", "set"
		patch           ServiceConfigPatch
		relayTokenStdin bool
		vaultPwStdin    bool
		jsonOut         bool
	)

	assignBoolFlag := func(dst **bool, val bool) {
		b := val
		*dst = &b
	}

	for i := 0; i < len(args); i++ {
		tok := args[i]
		switch {
		case tok == "--json" || tok == "-json":
			jsonOut = true
		case tok == "--vault-password-stdin":
			vaultPwStdin = true
		case tok == "--regenerate-device-id":
			patch.RegenerateDeviceID = true
		case tok == "--relay-token-stdin":
			relayTokenStdin = true
		case tok == "--clear-relay-token":
			patch.ClearRelayToken = true
		case tok == "--password" || strings.HasPrefix(tok, "--password=") || tok == "--access-password" || strings.HasPrefix(tok, "--access-password="):
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs,
				"passing secrets on command-line arguments is forbidden; use `service passwd mydesk` (interactive TTY, --stdin, or --generate)")
		case tok == "--relay-token" || strings.HasPrefix(tok, "--relay-token="):
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs,
				"passing --relay-token on command-line arguments is forbidden; pipe it via `--relay-token-stdin`")
		case tok == "--device-id":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --device-id")
			}
			i++
			v := strings.TrimSpace(args[i])
			patch.DeviceID = &v
		case strings.HasPrefix(tok, "--device-id="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--device-id="))
			patch.DeviceID = &v
		case tok == "--bind" || tok == "--bind-addr":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --bind")
			}
			i++
			v := strings.TrimSpace(args[i])
			patch.BindAddr = &v
		case strings.HasPrefix(tok, "--bind="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--bind="))
			patch.BindAddr = &v
		case strings.HasPrefix(tok, "--bind-addr="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--bind-addr="))
			patch.BindAddr = &v
		case tok == "--display" || tok == "--source-display":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --display")
			}
			i++
			v := strings.TrimSpace(args[i])
			patch.SourceDisplay = &v
		case strings.HasPrefix(tok, "--display="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--display="))
			patch.SourceDisplay = &v
		case strings.HasPrefix(tok, "--source-display="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--source-display="))
			patch.SourceDisplay = &v
		case tok == "--quality" || tok == "--quality-mode":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --quality")
			}
			i++
			v := strings.TrimSpace(args[i])
			patch.QualityMode = &v
		case strings.HasPrefix(tok, "--quality="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--quality="))
			patch.QualityMode = &v
		case strings.HasPrefix(tok, "--quality-mode="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--quality-mode="))
			patch.QualityMode = &v
		case tok == "--fps" || tok == "--target-fps":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --fps")
			}
			i++
			n, err := strconv.Atoi(strings.TrimSpace(args[i]))
			if err != nil {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --fps integer %q", args[i]))
			}
			patch.TargetFPS = &n
		case strings.HasPrefix(tok, "--fps="):
			raw := strings.TrimSpace(strings.TrimPrefix(tok, "--fps="))
			n, err := strconv.Atoi(raw)
			if err != nil {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --fps integer %q", raw))
			}
			patch.TargetFPS = &n
		case strings.HasPrefix(tok, "--target-fps="):
			raw := strings.TrimSpace(strings.TrimPrefix(tok, "--target-fps="))
			n, err := strconv.Atoi(raw)
			if err != nil {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --target-fps integer %q", raw))
			}
			patch.TargetFPS = &n
		case tok == "--shared-dir" || tok == "--shared-root-dir":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --shared-dir")
			}
			i++
			v := strings.TrimSpace(args[i])
			patch.SharedRootDir = &v
		case strings.HasPrefix(tok, "--shared-dir="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--shared-dir="))
			patch.SharedRootDir = &v
		case strings.HasPrefix(tok, "--shared-root-dir="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--shared-root-dir="))
			patch.SharedRootDir = &v
		case tok == "--relay" || tok == "--relay-addr":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --relay")
			}
			i++
			v := strings.TrimSpace(args[i])
			patch.RelayAddr = &v
		case strings.HasPrefix(tok, "--relay="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--relay="))
			patch.RelayAddr = &v
		case strings.HasPrefix(tok, "--relay-addr="):
			v := strings.TrimSpace(strings.TrimPrefix(tok, "--relay-addr="))
			patch.RelayAddr = &v
		case tok == "--clear-relay":
			empty := ""
			patch.RelayAddr = &empty
		default:
			if matched, ok := tryParseNamedBoolOption(tok, args, &i, map[string]**bool{
				"allow-input":               &patch.AllowInput,
				"allow-files":               &patch.AllowFiles,
				"allow-shell":               &patch.AllowShell,
				"require-approval":          &patch.RequireApproval,
				"allow-multi-viewers":       &patch.AllowMultipleViewers,
				"allow-multiple-viewers":    &patch.AllowMultipleViewers,
				"allow-view-only-downgrade": &patch.AllowViewOnlyDowngrade,
				"prefer-udp":                &patch.PreferUDPP2P,
				"prefer-udp-p2p":            &patch.PreferUDPP2P,
				"auto-console-handoff":      &patch.AutoConsoleHandoff,
			}, assignBoolFlag); matched {
				if !ok {
					return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid boolean flag value in %q", tok))
				}
				continue
			}
			if strings.HasPrefix(tok, "-") {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown config flag %q (run `service config --help`)", tok))
			}
			low := strings.ToLower(strings.TrimSpace(tok))
			if (low == "show" || low == "get" || low == "set") && subOp == "" {
				if low == "get" {
					low = "show"
				}
				subOp = low
			} else if serviceID == "" {
				serviceID = low
			} else {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unexpected extra argument %q", tok))
			}
		}
	}

	var sharedStdin *bufio.Reader
	if vaultPwStdin || relayTokenStdin {
		sharedStdin = bufio.NewReader(stdin)
	}
	if vaultPwStdin {
		if err := readVaultMasterPasswordIfRequested(&spec, sharedStdin, stdin, stderr); err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
		}
	}
	if relayTokenStdin {
		tokVal, err := readLineFromBufferedReader(sharedStdin)
		if err != nil {
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "failed reading --relay-token-stdin: "+err.Error())
		}
		trimmed := strings.TrimSpace(tokVal)
		patch.RelayToken = &trimmed
	}

	if subOp == "show" && patch.HasMutations() {
		return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "`service config show` cannot be combined with mutation flags; use `service config mydesk set ...`")
	}
	if subOp == "set" && !patch.HasMutations() {
		return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "`service config set` requires at least one configuration flag (run `service config --help`)")
	}

	rt, targetID, ext, err := resolveExtendedService(spec, serviceID)
	if err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
	}
	defer func() { _ = rt.Shutdown(context.Background()) }()

	var view ServiceConfigView
	if patch.HasMutations() {
		view, err = ext.ApplyConfigPatch(ctx, patch)
	} else {
		view, err = ext.InspectConfig(ctx)
	}
	if err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, err)
	}

	if jsonOut {
		writeJSONLine(stdout, view)
	} else {
		writeHumanConfigView(stdout, view, patch.HasMutations(), resolveCLIBinaryName(spec))
	}
	return ServiceExitOK
}

func runServicePasswdSubcommand(ctx context.Context, spec AppSpec, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	appID := firstAppID(spec)
	var (
		serviceID    string
		fromStdin    bool
		generate     bool
		genLen       = 12
		vaultPwStdin bool
		jsonOut      bool
	)

	for i := 0; i < len(args); i++ {
		tok := args[i]
		switch {
		case tok == "--json" || tok == "-json":
			jsonOut = true
		case tok == "--stdin":
			fromStdin = true
		case tok == "--generate" || tok == "--gen":
			generate = true
		case tok == "--vault-password-stdin":
			vaultPwStdin = true
		case tok == "--length" || tok == "-l":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing value for --length")
			}
			i++
			n, err := strconv.Atoi(strings.TrimSpace(args[i]))
			if err != nil {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --length %q", args[i]))
			}
			genLen = n
		case strings.HasPrefix(tok, "--length="):
			raw := strings.TrimSpace(strings.TrimPrefix(tok, "--length="))
			n, err := strconv.Atoi(raw)
			if err != nil {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --length %q", raw))
			}
			genLen = n
		case tok == "--password" || tok == "-p" || strings.HasPrefix(tok, "--password="):
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs,
				"passing plaintext passwords on argv is forbidden (visible in ps / /proc); run without flags for a hidden prompt, pipe via `--stdin`, or pass `--generate`")
		case strings.HasPrefix(tok, "-"):
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown passwd flag %q (run `service passwd --help`)", tok))
		default:
			if serviceID != "" {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs,
					"passing a positional password on argv is forbidden; omit the password for an interactive hidden prompt, or use `--stdin` / `--generate`")
			}
			serviceID = strings.ToLower(strings.TrimSpace(tok))
		}
	}

	if fromStdin && generate {
		return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "--stdin and --generate are mutually exclusive")
	}

	var sharedStdin *bufio.Reader
	if vaultPwStdin || fromStdin {
		sharedStdin = bufio.NewReader(stdin)
	}
	if vaultPwStdin {
		if err := readVaultMasterPasswordIfRequested(&spec, sharedStdin, stdin, stderr); err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
		}
	}

	rt, targetID, ext, err := resolveExtendedService(spec, serviceID)
	if err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
	}
	defer func() { _ = rt.Shutdown(context.Background()) }()

	var newPw string
	var generatedPw string

	if generate {
		pw, gErr := ext.GenerateAccessPassword(genLen)
		if gErr != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, gErr)
		}
		newPw = pw
		generatedPw = pw
	} else if fromStdin {
		pw, rErr := readLineFromBufferedReader(sharedStdin)
		if rErr != nil {
			return writeCLIError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, ServiceExitInvalidArgs, ReasonInvalidArgs, "failed to read password from --stdin: "+rErr.Error())
		}
		newPw = pw
	} else {
		pw1, pErr := PromptSecretNoEcho(stdin, stderr, "New MyDesk access password (min 6 chars): ")
		if pErr != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, pErr)
		}
		pw2, pErr2 := PromptSecretNoEcho(stdin, stderr, "Confirm MyDesk access password: ")
		if pErr2 != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, pErr2)
		}
		if pw1 != pw2 {
			return writeCLIError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, ServiceExitInvalidArgs, ReasonInvalidArgs, "passwords do not match")
		}
		newPw = pw1
	}

	view, uErr := ext.UpdateAccessPassword(ctx, newPw)
	if uErr != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, uErr)
	}

	res := ServicePasswordResult{
		SchemaVersion:     ServiceSchemaVersion,
		ServiceID:         targetID,
		AppID:             rt.Env.AppID,
		DeviceID:          view.DeviceID,
		PasswordUpdated:   true,
		GeneratedPassword: generatedPw,
		LiveReloaded:      view.LiveReloaded,
		ActiveOwnerPhase:  view.ActiveOwnerPhase,
		UpdatedAt:         view.UpdatedAt,
	}
	if jsonOut {
		writeJSONLine(stdout, res)
	} else {
		fmt.Fprintf(stdout, "MyDesk access password updated (device_id=%s, live_reloaded=%t)\n", res.DeviceID, res.LiveReloaded)
		if generatedPw != "" {
			fmt.Fprintf(stdout, "Generated access password (shown once): %s\n", generatedPw)
		}
	}
	return ServiceExitOK
}

func runServiceInstallSubcommand(ctx context.Context, spec AppSpec, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	appID := firstAppID(spec)
	var (
		serviceID    string
		enableNow    bool
		vaultPwStdin bool
		jsonOut      bool
	)

	for i := 0; i < len(args); i++ {
		tok := args[i]
		switch {
		case tok == "--json" || tok == "-json":
			jsonOut = true
		case tok == "--enable":
			enableNow = true
		case strings.HasPrefix(tok, "--enable="):
			b, ok := parseFlexibleBool(strings.TrimPrefix(tok, "--enable="))
			if !ok {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid boolean in %q", tok))
			}
			enableNow = b
		case tok == "--vault-password-stdin":
			vaultPwStdin = true
		case strings.HasPrefix(tok, "-"):
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown install flag %q (run `service install --help`)", tok))
		default:
			if serviceID != "" {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unexpected extra argument %q", tok))
			}
			serviceID = strings.ToLower(strings.TrimSpace(tok))
		}
	}

	if vaultPwStdin {
		br := bufio.NewReader(stdin)
		if err := readVaultMasterPasswordIfRequested(&spec, br, stdin, stderr); err != nil {
			return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
		}
	}

	rt, targetID, ext, err := resolveExtendedService(spec, serviceID)
	if err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
	}
	defer func() { _ = rt.Shutdown(context.Background()) }()

	info, iErr := ext.InstallLauncher(ctx, enableNow)
	if iErr != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, iErr)
	}
	info.SchemaVersion = ServiceSchemaVersion
	info.ServiceID = targetID
	info.AppID = rt.Env.AppID

	if jsonOut {
		writeJSONLine(stdout, info)
	} else {
		bin := resolveCLIBinaryName(spec)
		fmt.Fprintf(stdout, "Installed %s launcher for %s: %s (autostart_enabled=%t)\n", info.Kind, targetID, info.Path, info.Enabled)
		if info.Detail != "" {
			fmt.Fprintf(stdout, "Detail: %s\n", info.Detail)
		}
		fmt.Fprintf(stdout, "Start anytime with: %s service start %s\n", bin, targetID)
	}
	return ServiceExitOK
}

func runServiceUninstallSubcommand(ctx context.Context, spec AppSpec, args []string, stdout, stderr io.Writer) int {
	appID := firstAppID(spec)
	var (
		serviceID string
		jsonOut   bool
	)
	for _, tok := range args {
		switch {
		case tok == "--json" || tok == "-json":
			jsonOut = true
		case strings.HasPrefix(tok, "-"):
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown uninstall flag %q (run `service uninstall --help`)", tok))
		default:
			if serviceID != "" {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unexpected extra argument %q", tok))
			}
			serviceID = strings.ToLower(strings.TrimSpace(tok))
		}
	}

	rt, targetID, ext, err := resolveExtendedService(spec, serviceID)
	if err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
	}
	defer func() { _ = rt.Shutdown(context.Background()) }()

	info, uErr := ext.UninstallLauncher(ctx)
	if uErr != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, targetID, rt.Env.AppID, uErr)
	}
	info.SchemaVersion = ServiceSchemaVersion
	info.ServiceID = targetID
	info.AppID = rt.Env.AppID

	if jsonOut {
		writeJSONLine(stdout, info)
	} else {
		fmt.Fprintf(stdout, "Uninstalled %s launcher for %s (%s)\n", info.Kind, targetID, info.Path)
	}
	return ServiceExitOK
}

func runServiceDisconnectSubcommand(ctx context.Context, spec AppSpec, args []string, stdout, stderr io.Writer) int {
	appID := firstAppID(spec)
	var (
		serviceID     string
		disconnectAll bool
		viewerID      uint64
		jsonOut       bool
	)
	for i := 0; i < len(args); i++ {
		tok := args[i]
		switch {
		case tok == "--json" || tok == "-json":
			jsonOut = true
		case tok == "--all":
			disconnectAll = true
		case tok == "--viewer":
			if i+1 >= len(args) {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "missing numeric ID for --viewer")
			}
			i++
			id, err := strconv.ParseUint(strings.TrimSpace(args[i]), 10, 64)
			if err != nil || id == 0 {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --viewer ID %q", args[i]))
			}
			viewerID = id
		case strings.HasPrefix(tok, "--viewer="):
			raw := strings.TrimSpace(strings.TrimPrefix(tok, "--viewer="))
			id, err := strconv.ParseUint(raw, 10, 64)
			if err != nil || id == 0 {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("invalid --viewer ID %q", raw))
			}
			viewerID = id
		case strings.HasPrefix(tok, "-"):
			return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unknown disconnect flag %q (run `service disconnect --help`)", tok))
		default:
			if serviceID != "" {
				return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, fmt.Sprintf("unexpected extra argument %q", tok))
			}
			serviceID = strings.ToLower(strings.TrimSpace(tok))
		}
	}
	if !disconnectAll && viewerID == 0 {
		return writeCLIError(stdout, stderr, jsonOut, serviceID, appID, ServiceExitInvalidArgs, ReasonInvalidArgs, "specify --all or --viewer <id>")
	}

	rt, targetID, ext, err := resolveExtendedService(spec, serviceID)
	if err != nil {
		return handleRuntimeBuildError(stdout, stderr, jsonOut, serviceID, appID, err)
	}
	defer func() { _ = rt.Shutdown(context.Background()) }()

	st, code, dErr := ext.DisconnectViewers(ctx, viewerID, disconnectAll)
	return finalizeStatusOutput(rt.Env.AppID, targetID, st, code, dErr, jsonOut, stdout, stderr)
}

func finalizeStatusOutput(appID, targetID string, st ServiceStatus, code int, cErr error, jsonOut bool, stdout, stderr io.Writer) int {
	if st.SchemaVersion == 0 {
		st.SchemaVersion = ServiceSchemaVersion
	}
	if st.ServiceID == "" {
		st.ServiceID = targetID
	}
	if st.AppID == "" {
		st.AppID = appID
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
}

func tryParseNamedBoolOption(tok string, args []string, idx *int, targets map[string]**bool, assign func(**bool, bool)) (matched bool, valid bool) {
	if !strings.HasPrefix(tok, "--") {
		return false, false
	}
	body := strings.TrimPrefix(tok, "--")
	if strings.HasPrefix(body, "no-") {
		key := strings.TrimPrefix(body, "no-")
		if dst, ok := targets[key]; ok {
			assign(dst, false)
			return true, true
		}
	}
	if eq := strings.IndexByte(body, '='); eq > 0 {
		key := body[:eq]
		rawVal := body[eq+1:]
		if dst, ok := targets[key]; ok {
			b, okBool := parseFlexibleBool(rawVal)
			if !okBool {
				return true, false
			}
			assign(dst, b)
			return true, true
		}
		return false, false
	}
	if dst, ok := targets[body]; ok {
		if *idx+1 < len(args) {
			if b, okBool := parseFlexibleBool(args[*idx+1]); okBool {
				*idx++
				assign(dst, b)
				return true, true
			}
		}
		assign(dst, true)
		return true, true
	}
	return false, false
}

func parseFlexibleBool(raw string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "true", "1", "yes", "on":
		return true, true
	case "false", "0", "no", "off":
		return false, true
	default:
		return false, false
	}
}

func firstAppID(spec AppSpec) string {
	if id := strings.TrimSpace(spec.ID); id != "" {
		return id
	}
	return "myterm"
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
	if st.SessionTarget != "" {
		fmt.Fprintf(out, " session=%s", st.SessionTarget)
	}
	if st.ListenAddr != "" {
		fmt.Fprintf(out, " listen=%s", st.ListenAddr)
	}
	if st.DeviceID != "" {
		fmt.Fprintf(out, " device_id=%s", st.DeviceID)
	}
	if st.ActiveViewers > 0 || st.PendingApprovals > 0 {
		fmt.Fprintf(out, " viewers=%d pending_approvals=%d", st.ActiveViewers, st.PendingApprovals)
	}
	if st.ReasonCode != "" {
		fmt.Fprintf(out, " reason=%s", st.ReasonCode)
	}
	if st.Detail != "" {
		fmt.Fprintf(out, " detail=%q", st.Detail)
	}
	fmt.Fprintln(out)
	if st.DirectURI != "" {
		fmt.Fprintf(out, "  direct_uri : %s\n", st.DirectURI)
	}
	if st.RelayURI != "" {
		fmt.Fprintf(out, "  relay_uri  : %s\n", st.RelayURI)
	}
}

func writeHumanConfigView(stdout io.Writer, v ServiceConfigView, updated bool, binName string) {
	header := "MyDesk Host Configuration"
	if updated {
		header = "MyDesk Host Configuration Updated"
	}
	pwLabel := "not set"
	if v.PasswordConfigured {
		pwLabel = "configured (hidden; rotate with `" + binName + " service passwd " + v.ServiceID + "`)"
	}
	relayLabel := "(disabled)"
	if strings.TrimSpace(v.RelayAddr) != "" {
		tokTag := "no token"
		if v.RelayTokenConfigured {
			tokTag = "token configured"
		}
		relayLabel = fmt.Sprintf("%s (%s)", v.RelayAddr, tokTag)
	}
	fmt.Fprintf(stdout, "%s (%s):\n", header, v.ServiceID)
	fmt.Fprintf(stdout, "  device_id                : %s\n", v.DeviceID)
	fmt.Fprintf(stdout, "  access_password          : %s\n", pwLabel)
	fmt.Fprintf(stdout, "  bind_addr                : %s\n", v.BindAddr)
	fmt.Fprintf(stdout, "  source_display           : %s\n", v.SourceDisplay)
	fmt.Fprintf(stdout, "  quality / target_fps     : %s / %d FPS\n", v.QualityMode, v.TargetFPS)
	fmt.Fprintf(stdout, "  allow_input              : %t\n", v.AllowInput)
	fmt.Fprintf(stdout, "  require_approval         : %t\n", v.RequireApproval)
	fmt.Fprintf(stdout, "  allow_files              : %t (shared_dir=%s)\n", v.AllowFiles, v.SharedRootDir)
	fmt.Fprintf(stdout, "  allow_shell              : %t\n", v.AllowShell)
	fmt.Fprintf(stdout, "  allow_multiple_viewers   : %t\n", v.AllowMultipleViewers)
	fmt.Fprintf(stdout, "  allow_view_only_downgrade: %t\n", v.AllowViewOnlyDowngrade)
	fmt.Fprintf(stdout, "  prefer_udp_p2p           : %t\n", v.PreferUDPP2P)
	fmt.Fprintf(stdout, "  relay_server             : %s\n", relayLabel)
	fmt.Fprintf(stdout, "  session_launcher         : %s (configured=%t, autostart=%t, path=%s)\n",
		v.Launcher.Kind, v.Launcher.Configured, v.Launcher.Enabled, v.Launcher.Path)
	if v.VaultPath != "" {
		fmt.Fprintf(stdout, "  vault_path               : %s (encrypted=%t)\n", v.VaultPath, v.VaultEncrypted)
	}
	if v.ActiveOwnerPhase != "" {
		fmt.Fprintf(stdout, "  active_owner             : %s (phase=%s, live_reloaded=%t)\n", v.ActiveOwnerKind, v.ActiveOwnerPhase, v.LiveReloaded)
	}
	if v.RestartRequired {
		fmt.Fprintf(stdout, "  note                     : bind_addr changed while running; run `%s service restart %s` to rebind listener\n", binName, v.ServiceID)
	}
}
