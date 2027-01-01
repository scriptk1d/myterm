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

var _ wb.BackgroundServiceModule = (*Module)(nil)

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
	return mapErrorToWB(a.core.RunForeground(ctx, autoStart, opts.WaitTimeout, opts.TargetDisplay))
}

func (a *moduleServiceAdapter) ControlCLI(ctx context.Context, action string, opts wb.ServiceStartOptions) (wb.ServiceStatus, int, error) {
	st, code, err := a.core.ExecuteControlCLI(ctx, action, opts.WaitTimeout, opts.TargetDisplay)
	return mapStatusToWB(st), code, mapErrorToWB(err)
}

func (a *moduleServiceAdapter) Shutdown(ctx context.Context) error {
	return mapErrorToWB(a.core.Shutdown(ctx))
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
