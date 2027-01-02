// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import (
	"context"
	"errors"
	"runtime"

	md "myterm/pkg/mydesk"
	"myterm/pkg/wb"
)

var (
	_ wb.BackgroundServiceModule = (*Module)(nil)
	_ wb.ExtendedModuleService   = (*moduleServiceAdapter)(nil)
)

type moduleServiceAdapter struct {
	core *md.ServiceCore
}

// NewService constructs a UI-independent `wb.ModuleService` for MyDesk without allocating `wb.Kernel` or `workbench.AppState`.
func (m *Module) NewService(env wb.ServiceEnv) (wb.ModuleService, error) {
	var ind md.LocalIndicatorDriver
	if runtime.GOOS != "windows" && m.cfg.CustomCapture == nil {
		ind = newAccessoryIndicatorDriver(env.AppTitle)
	}
	core := md.NewServiceCore(md.ServiceCoreConfig{
		AppID:             env.AppID,
		AppTitle:          env.AppTitle,
		Version:           env.Version,
		Mode:              string(env.Mode),
		OwnerKind:         "background_session",
		VaultPath:         env.VaultPath,
		MasterPassword:    env.MasterPassword,
		ControlSocketPath: env.ControlSocketPath,
		Indicator:         ind,
		CustomCapture:     m.cfg.CustomCapture,
		CustomInput:       m.cfg.CustomInput,
	})
	return &moduleServiceAdapter{core: core}, nil
}

func (a *moduleServiceAdapter) ServiceID() string { return ModuleID }

func (a *moduleServiceAdapter) Start(ctx context.Context, opts wb.ServiceStartOptions) (wb.ServiceStatus, error) {
	st, err := a.core.Start(ctx, opts.WaitTimeout, opts.TargetDisplay)
	return mapStatusToWB(st), mapErrorToWB(err)
}

func (a *moduleServiceAdapter) Stop(ctx context.Context) (wb.ServiceStatus, error) {
	st, err := a.core.Stop(ctx)
	return mapStatusToWB(st), mapErrorToWB(err)
}

func (a *moduleServiceAdapter) Status(_ context.Context) (wb.ServiceStatus, error) {
	return mapStatusToWB(a.core.Status()), nil
}

func (a *moduleServiceAdapter) RunForeground(ctx context.Context, autoStart bool, opts wb.ServiceStartOptions) error {
	a.core.SetQuietStandbyBanner(opts.Quiet)
	return mapErrorToWB(a.core.RunForeground(ctx, autoStart, opts.WaitTimeout, opts.TargetDisplay))
}

func (a *moduleServiceAdapter) ControlCLI(ctx context.Context, action string, opts wb.ServiceStartOptions) (wb.ServiceStatus, int, error) {
	st, code, err := a.core.ExecuteControlCLIWithOptions(ctx, action, opts.WaitTimeout, opts.TargetDisplay, opts.SpawnDetached)
	return mapStatusToWB(st), code, mapErrorToWB(err)
}

func (a *moduleServiceAdapter) InspectConfig(ctx context.Context) (wb.ServiceConfigView, error) {
	v, err := a.core.InspectConfig(ctx)
	return mapConfigViewToWB(v), mapErrorToWB(err)
}

func (a *moduleServiceAdapter) ApplyConfigPatch(ctx context.Context, patch wb.ServiceConfigPatch) (wb.ServiceConfigView, error) {
	v, err := a.core.ApplyConfigPatch(ctx, md.HostConfigPatch{
		DeviceID:               patch.DeviceID,
		RegenerateDeviceID:     patch.RegenerateDeviceID,
		BindAddr:               patch.BindAddr,
		SourceDisplay:          patch.SourceDisplay,
		QualityMode:            patch.QualityMode,
		TargetFPS:              patch.TargetFPS,
		AllowInput:             patch.AllowInput,
		AllowFiles:             patch.AllowFiles,
		AllowShell:             patch.AllowShell,
		RequireApproval:        patch.RequireApproval,
		AllowMultipleViewers:   patch.AllowMultipleViewers,
		AllowViewOnlyDowngrade: patch.AllowViewOnlyDowngrade,
		PreferUDPP2P:           patch.PreferUDPP2P,
		AutoConsoleHandoff:     patch.AutoConsoleHandoff,
		SharedRootDir:          patch.SharedRootDir,
		RelayAddr:              patch.RelayAddr,
		RelayToken:             patch.RelayToken,
		ClearRelayToken:        patch.ClearRelayToken,
	})
	return mapConfigViewToWB(v), mapErrorToWB(err)
}

func (a *moduleServiceAdapter) GenerateAccessPassword(length int) (string, error) {
	pw, err := md.GenerateRandomAccessPassword(length)
	return pw, mapErrorToWB(err)
}

func (a *moduleServiceAdapter) UpdateAccessPassword(ctx context.Context, newPassword string) (wb.ServiceConfigView, error) {
	v, err := a.core.UpdateAccessPassword(ctx, newPassword)
	return mapConfigViewToWB(v), mapErrorToWB(err)
}

func (a *moduleServiceAdapter) InstallLauncher(ctx context.Context, enableNow bool) (wb.ServiceLauncherInfo, error) {
	st, err := a.core.InstallLauncher(ctx, enableNow)
	return mapLauncherToWB(st), mapErrorToWB(err)
}

func (a *moduleServiceAdapter) UninstallLauncher(ctx context.Context) (wb.ServiceLauncherInfo, error) {
	st, err := a.core.UninstallLauncher(ctx)
	return mapLauncherToWB(st), mapErrorToWB(err)
}

func (a *moduleServiceAdapter) DisconnectViewers(ctx context.Context, viewerID uint64, disconnectAll bool) (wb.ServiceStatus, int, error) {
	st, code, err := a.core.DisconnectViewersCLI(ctx, viewerID, disconnectAll)
	return mapStatusToWB(st), code, mapErrorToWB(err)
}

func (a *moduleServiceAdapter) Shutdown(ctx context.Context) error {
	return mapErrorToWB(a.core.Shutdown(ctx))
}

func mapLauncherToWB(in md.PlatformLauncherStatus) wb.ServiceLauncherInfo {
	return wb.ServiceLauncherInfo{
		SchemaVersion: wb.ServiceSchemaVersion,
		ServiceID:     ModuleID,
		Supported:     in.Supported,
		Configured:    in.Configured,
		Enabled:       in.Enabled,
		Kind:          in.Kind,
		Path:          in.Path,
		UnitOrName:    in.UnitOrName,
		Detail:        in.Detail,
	}
}

func mapConfigViewToWB(in md.HostConfigView) wb.ServiceConfigView {
	schema := in.SchemaVersion
	if schema == 0 {
		schema = wb.ServiceSchemaVersion
	}
	return wb.ServiceConfigView{
		SchemaVersion:          schema,
		ServiceID:              in.ServiceID,
		AppID:                  in.AppID,
		VaultPath:              in.VaultPath,
		VaultEncrypted:         in.VaultEncrypted,
		DeviceID:               in.DeviceID,
		PasswordConfigured:     in.PasswordConfigured,
		BindAddr:               in.BindAddr,
		SourceDisplay:          in.SourceDisplay,
		QualityMode:            in.QualityMode,
		TargetFPS:              in.TargetFPS,
		AllowInput:             in.AllowInput,
		AllowFiles:             in.AllowFiles,
		AllowShell:             in.AllowShell,
		RequireApproval:        in.RequireApproval,
		AllowMultipleViewers:   in.AllowMultipleViewers,
		AllowViewOnlyDowngrade: in.AllowViewOnlyDowngrade,
		PreferUDPP2P:           in.PreferUDPP2P,
		AutoConsoleHandoff:     in.AutoConsoleHandoff,
		SharedRootDir:          in.SharedRootDir,
		RelayAddr:              in.RelayAddr,
		RelayTokenConfigured:   in.RelayTokenConfigured,
		Launcher:               mapLauncherToWB(in.Launcher),
		ActiveOwnerPhase:       in.ActiveOwnerPhase,
		ActiveOwnerKind:        in.ActiveOwnerKind,
		LiveReloaded:           in.LiveReloaded,
		RestartRequired:        in.RestartRequired,
		UpdatedAt:              in.UpdatedAt,
	}
}

func mapStatusToWB(in md.ServiceStatusSnapshot) wb.ServiceStatus {
	out := wb.ServiceStatus{
		SchemaVersion:    in.SchemaVersion,
		ServiceID:        in.ServiceID,
		AppID:            in.AppID,
		Mode:             wb.RuntimeMode(in.Mode),
		OwnerKind:        in.OwnerKind,
		OwnerPID:         in.OwnerPID,
		SessionType:      in.SessionType,
		SessionTarget:    in.SessionTarget,
		Phase:            wb.ServicePhase(in.Phase),
		Controllable:     in.Controllable,
		ViewOnly:         in.ViewOnly,
		DeviceID:         in.DeviceID,
		ListenAddr:       in.ListenAddr,
		DirectURI:        in.DirectURI,
		RelayURI:         in.RelayURI,
		ActiveViewers:    in.ActiveViewers,
		PendingApprovals: in.PendingApprovals,
		ReasonCode:       in.ReasonCode,
		Detail:           in.Detail,
		UpdatedAt:        in.UpdatedAt,
	}
	if out.SchemaVersion == 0 {
		out.SchemaVersion = wb.ServiceSchemaVersion
	}
	if len(in.Health) > 0 {
		out.Health = make(map[string]wb.HealthDimension, len(in.Health))
		for k, v := range in.Health {
			out.Health[k] = wb.HealthDimension{
				State:      wb.DimensionState(v.State),
				Backend:    v.Backend,
				ReasonCode: v.ReasonCode,
				Detail:     v.Detail,
				UpdatedAt:  v.UpdatedAt,
			}
		}
	}
	return out
}

func mapErrorToWB(err error) error {
	if err == nil {
		return nil
	}
	var hse *md.HostStartError
	if errors.As(err, &hse) {
		return wb.NewServiceError(hse.ExitCode, hse.ReasonCode, hse.Message)
	}
	return err
}
