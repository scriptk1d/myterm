// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"context"
	"fmt"
	"time"
)

// ServiceSchemaVersion identifies the versioned JSON contract returned by `service` CLI commands.
const ServiceSchemaVersion = 1

// RuntimeMode distinguishes full interactive GUI, independent session Background Host, and non-graphical Headless daemons.
type RuntimeMode string

const (
	RuntimeModeGUI        RuntimeMode = "gui"
	RuntimeModeBackground RuntimeMode = "background"
	RuntimeModeHeadless   RuntimeMode = "headless"
)

// ServicePhase represents the lifecycle state of a module background service.
type ServicePhase string

const (
	ServicePhaseStopped     ServicePhase = "stopped"
	ServicePhaseStarting    ServicePhase = "starting"
	ServicePhaseAuthorizing ServicePhase = "authorizing"
	ServicePhaseRunning     ServicePhase = "running"
	ServicePhaseBlocked     ServicePhase = "blocked"
	ServicePhaseStopping    ServicePhase = "stopping"
	ServicePhaseFailed      ServicePhase = "failed"
)

// DimensionState reports the readiness of an individual subsystem dimension (`capture`, `input`, `approval`, `relay`).
type DimensionState string

const (
	DimensionReady       DimensionState = "ready"
	DimensionAuthorizing DimensionState = "authorizing"
	DimensionDegraded    DimensionState = "degraded"
	DimensionBlocked     DimensionState = "blocked"
	DimensionDisabled    DimensionState = "disabled"
	DimensionError       DimensionState = "error"
)

// Deterministic CLI exit codes for `myterm service` commands.
const (
	ServiceExitOK                    = 0
	ServiceExitInvalidArgs           = 2
	ServiceExitNoTargetSession       = 3
	ServiceExitLauncherNotConfigured = 4
	ServiceExitAuthorizingPending    = 10
	ServiceExitPermissionDenied      = 11
	ServiceExitOwnerConflict         = 12
	ServiceExitVaultLocked           = 13
	ServiceExitBackendUnavailable    = 14
)

// Stable machine-readable reason codes reported in ServiceStatus and ServiceError.
const (
	ReasonOK                       = ""
	ReasonInvalidArgs              = "ERR_INVALID_ARGS"
	ReasonUnknownService           = "ERR_UNKNOWN_SERVICE"
	ReasonNoTargetSession          = "ERR_NO_TARGET_SESSION"
	ReasonAmbiguousSession         = "ERR_AMBIGUOUS_SESSION"
	ReasonSSHDetachedNoLauncher    = "ERR_SSH_DETACHED_NO_LAUNCHER"
	ReasonLauncherNotConfigured    = "ERR_LAUNCHER_NOT_CONFIGURED"
	ReasonAuthorizingPending       = "ERR_AUTHORIZING_PENDING"
	ReasonPermissionDenied         = "ERR_PERMISSION_DENIED"
	ReasonRootForbidden            = "ERR_ROOT_FORBIDDEN"
	ReasonCaptureOnlyForbidden     = "ERR_CAPTURE_ONLY_FORBIDDEN"
	ReasonTCCScreenDenied          = "ERR_TCC_SCREEN_DENIED"
	ReasonTCCAccessibilityDenied   = "ERR_TCC_ACCESSIBILITY_DENIED"
	ReasonMacScreenLocked          = "MACOS_SCREEN_LOCKED"
	ReasonMacDisplayAsleep         = "MACOS_DISPLAY_ASLEEP"
	ReasonWinDesktopUnavailable    = "WIN_DESKTOP_UNAVAILABLE"
	ReasonSessionRevoked           = "ERR_SESSION_REVOKED"
	ReasonOwnerConflictEmbedded    = "ERR_OWNER_CONFLICT_EMBEDDED"
	ReasonBindConflict             = "ERR_BIND_CONFLICT"
	ReasonVaultLocked              = "ERR_VAULT_LOCKED"
	ReasonBackendUnavailable       = "ERR_BACKEND_UNAVAILABLE"
)

// HealthDimension captures health telemetry for one service subsystem (`capture`, `input`, `approval`, `relay`).
type HealthDimension struct {
	State      DimensionState `json:"state"`
	Backend    string         `json:"backend,omitempty"`
	ReasonCode string         `json:"reason_code,omitempty"`
	Detail     string         `json:"detail,omitempty"`
	UpdatedAt  string         `json:"updated_at,omitempty"`
}

// ServiceStatus is the versioned (`schema_version: 1`) status payload returned by local IPC and `service` CLI commands.
// Sensitive credentials (`AccessPassword`, `RelayToken`, `WaylandRestoreToken`, `MasterPassword`) never appear here.
type ServiceStatus struct {
	SchemaVersion    int                        `json:"schema_version"`
	ServiceID        string                     `json:"service_id"`
	AppID            string                     `json:"app_id"`
	Mode             RuntimeMode                `json:"mode"`
	OwnerKind        string                     `json:"owner_kind,omitempty"`
	OwnerPID         int                        `json:"owner_pid,omitempty"`
	SessionType      string                     `json:"session_type,omitempty"`
	SessionTarget    string                     `json:"session_target,omitempty"`
	Phase            ServicePhase               `json:"phase"`
	Controllable     bool                       `json:"controllable"`
	ViewOnly         bool                       `json:"view_only"`
	DeviceID         string                     `json:"device_id,omitempty"`
	ListenAddr       string                     `json:"listen_addr,omitempty"`
	DirectURI        string                     `json:"direct_uri,omitempty"`
	RelayURI         string                     `json:"relay_uri,omitempty"`
	ActiveViewers    int64                      `json:"active_viewers"`
	PendingApprovals int                        `json:"pending_approvals"`
	ReasonCode       string                     `json:"reason_code,omitempty"`
	Detail           string                     `json:"detail,omitempty"`
	Health           map[string]HealthDimension `json:"health,omitempty"`
	UpdatedAt        string                     `json:"updated_at"`
}

// ServiceListResponse wraps multiple `ServiceStatus` items for `service list --json`.
type ServiceListResponse struct {
	SchemaVersion int             `json:"schema_version"`
	AppID         string          `json:"app_id"`
	Services      []ServiceStatus `json:"services"`
}

// ServiceStartOptions carries optional runtime parameters for `Start` and `ControlCLI`.
type ServiceStartOptions struct {
	WaitTimeout        time.Duration
	TargetDisplay      string
	ViaSessionLauncher bool
}

// ServiceEnv supplies UI-free runtime configuration to a BackgroundServiceModule.
type ServiceEnv struct {
	AppID             string
	AppTitle          string
	Version           string
	Mode              RuntimeMode
	StoreDir          string
	VaultPath         string
	MasterPassword    string
	ControlSocketPath string
}

// ServiceError binds a deterministic CLI exit code and stable machine-readable reason code to an error.
type ServiceError struct {
	ExitCode   int
	ReasonCode string
	Message    string
}

func (e *ServiceError) Error() string {
	if e == nil {
		return ""
	}
	if e.ReasonCode != "" && e.Message != "" {
		return fmt.Sprintf("%s: %s", e.ReasonCode, e.Message)
	}
	if e.Message != "" {
		return e.Message
	}
	return e.ReasonCode
}

// NewServiceError constructs a typed `*ServiceError`.
func NewServiceError(exitCode int, reasonCode, msg string) *ServiceError {
	return &ServiceError{
		ExitCode:   exitCode,
		ReasonCode: reasonCode,
		Message:    msg,
	}
}

// ModuleService defines the UI-independent background service lifecycle implemented by service-capable modules.
type ModuleService interface {
	ServiceID() string
	Start(ctx context.Context, opts ServiceStartOptions) (ServiceStatus, error)
	Stop(ctx context.Context) (ServiceStatus, error)
	Status(ctx context.Context) (ServiceStatus, error)
	RunForeground(ctx context.Context, autoStart bool, opts ServiceStartOptions) error
	ControlCLI(ctx context.Context, action string, opts ServiceStartOptions) (ServiceStatus, int, error)
	Shutdown(ctx context.Context) error
}

// BackgroundServiceModule is an optional capability interface implemented by `wb.Module` types
// that support running as an independent background service without `workbench.AppState` or `ui.Signal`.
type BackgroundServiceModule interface {
	Module
	NewService(env ServiceEnv) (ModuleService, error)
}
