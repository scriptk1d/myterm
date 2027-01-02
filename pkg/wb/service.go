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
	ReasonOK                     = ""
	ReasonInvalidArgs            = "ERR_INVALID_ARGS"
	ReasonUnknownService         = "ERR_UNKNOWN_SERVICE"
	ReasonNoTargetSession        = "ERR_NO_TARGET_SESSION"
	ReasonAmbiguousSession       = "ERR_AMBIGUOUS_SESSION"
	ReasonSSHDetachedNoLauncher  = "ERR_SSH_DETACHED_NO_LAUNCHER"
	ReasonLauncherNotConfigured  = "ERR_LAUNCHER_NOT_CONFIGURED"
	ReasonAuthorizingPending     = "ERR_AUTHORIZING_PENDING"
	ReasonPermissionDenied       = "ERR_PERMISSION_DENIED"
	ReasonRootForbidden          = "ERR_ROOT_FORBIDDEN"
	ReasonCaptureOnlyForbidden   = "ERR_CAPTURE_ONLY_FORBIDDEN"
	ReasonTCCScreenDenied        = "ERR_TCC_SCREEN_DENIED"
	ReasonTCCAccessibilityDenied = "ERR_TCC_ACCESSIBILITY_DENIED"
	ReasonMacScreenLocked        = "MACOS_SCREEN_LOCKED"
	ReasonMacDisplayAsleep       = "MACOS_DISPLAY_ASLEEP"
	ReasonWinDesktopUnavailable  = "WIN_DESKTOP_UNAVAILABLE"
	ReasonSessionRevoked         = "ERR_SESSION_REVOKED"
	ReasonOwnerConflictEmbedded  = "ERR_OWNER_CONFLICT_EMBEDDED"
	ReasonBindConflict           = "ERR_BIND_CONFLICT"
	ReasonVaultLocked            = "ERR_VAULT_LOCKED"
	ReasonBackendUnavailable     = "ERR_BACKEND_UNAVAILABLE"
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

// ServiceLauncherInfo describes the OS session launcher (`systemd --user`, macOS `LaunchAgent`, or Windows SCM) registration state.
type ServiceLauncherInfo struct {
	SchemaVersion int    `json:"schema_version,omitempty"`
	ServiceID     string `json:"service_id,omitempty"`
	AppID         string `json:"app_id,omitempty"`
	Supported     bool   `json:"supported"`
	Configured    bool   `json:"configured"`
	Enabled       bool   `json:"enabled"`
	Kind          string `json:"kind"`
	Path          string `json:"path,omitempty"`
	UnitOrName    string `json:"unit_or_name,omitempty"`
	Detail        string `json:"detail,omitempty"`
}

// ServiceConfigView is the versioned (`schema_version: 1`) credential-free view returned by `service config <id> [show|set]`.
type ServiceConfigView struct {
	SchemaVersion          int                 `json:"schema_version"`
	ServiceID              string              `json:"service_id"`
	AppID                  string              `json:"app_id"`
	VaultPath              string              `json:"vault_path,omitempty"`
	VaultEncrypted         bool                `json:"vault_encrypted"`
	DeviceID               string              `json:"device_id"`
	PasswordConfigured     bool                `json:"password_configured"`
	BindAddr               string              `json:"bind_addr"`
	SourceDisplay          string              `json:"source_display"`
	QualityMode            string              `json:"quality_mode"`
	TargetFPS              int                 `json:"target_fps"`
	AllowInput             bool                `json:"allow_input"`
	AllowFiles             bool                `json:"allow_files"`
	AllowShell             bool                `json:"allow_shell"`
	RequireApproval        bool                `json:"require_approval"`
	AllowMultipleViewers   bool                `json:"allow_multiple_viewers"`
	AllowViewOnlyDowngrade bool                `json:"allow_view_only_downgrade"`
	PreferUDPP2P           bool                `json:"prefer_udp_p2p"`
	AutoConsoleHandoff     bool                `json:"auto_console_handoff"`
	SharedRootDir          string              `json:"shared_root_dir"`
	RelayAddr              string              `json:"relay_addr,omitempty"`
	RelayTokenConfigured   bool                `json:"relay_token_configured"`
	Launcher               ServiceLauncherInfo `json:"launcher"`
	ActiveOwnerPhase       string              `json:"active_owner_phase,omitempty"`
	ActiveOwnerKind        string              `json:"active_owner_kind,omitempty"`
	LiveReloaded           bool                `json:"live_reloaded,omitempty"`
	RestartRequired        bool                `json:"restart_required,omitempty"`
	UpdatedAt              string              `json:"updated_at"`
}

// ServiceConfigPatch carries selective CLI mutations for `service config <id> [set]`.
type ServiceConfigPatch struct {
	DeviceID               *string
	RegenerateDeviceID     bool
	BindAddr               *string
	SourceDisplay          *string
	QualityMode            *string
	TargetFPS              *int
	AllowInput             *bool
	AllowFiles             *bool
	AllowShell             *bool
	RequireApproval        *bool
	AllowMultipleViewers   *bool
	AllowViewOnlyDowngrade *bool
	PreferUDPP2P           *bool
	AutoConsoleHandoff     *bool
	SharedRootDir          *string
	RelayAddr              *string
	RelayToken             *string
	ClearRelayToken        bool
}

// HasMutations reports whether at least one setting is modified by `p`.
func (p ServiceConfigPatch) HasMutations() bool {
	return p.DeviceID != nil ||
		p.RegenerateDeviceID ||
		p.BindAddr != nil ||
		p.SourceDisplay != nil ||
		p.QualityMode != nil ||
		p.TargetFPS != nil ||
		p.AllowInput != nil ||
		p.AllowFiles != nil ||
		p.AllowShell != nil ||
		p.RequireApproval != nil ||
		p.AllowMultipleViewers != nil ||
		p.AllowViewOnlyDowngrade != nil ||
		p.PreferUDPP2P != nil ||
		p.AutoConsoleHandoff != nil ||
		p.SharedRootDir != nil ||
		p.RelayAddr != nil ||
		p.RelayToken != nil ||
		p.ClearRelayToken
}

// ServicePasswordResult is returned by `service passwd <id>`.
// `GeneratedPassword` is populated strictly on explicit `--generate` invocations and omitted everywhere else.
type ServicePasswordResult struct {
	SchemaVersion     int    `json:"schema_version"`
	ServiceID         string `json:"service_id"`
	AppID             string `json:"app_id"`
	DeviceID          string `json:"device_id"`
	PasswordUpdated   bool   `json:"password_updated"`
	GeneratedPassword string `json:"generated_password,omitempty"`
	LiveReloaded      bool   `json:"live_reloaded,omitempty"`
	ActiveOwnerPhase  string `json:"active_owner_phase,omitempty"`
	UpdatedAt         string `json:"updated_at"`
}

// ServiceStartOptions carries optional runtime parameters for `Start`, `RunForeground`, and `ControlCLI`.
type ServiceStartOptions struct {
	WaitTimeout        time.Duration
	TargetDisplay      string
	ViaSessionLauncher bool
	SpawnDetached      bool
	Quiet              bool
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

// ExtendedModuleService is an optional capability interface implemented by `ModuleService` providers
// that support CLI configuration management, zero-argv credential rotation, OS session launcher setup,
// and active viewer disconnection without starting the GUI.
type ExtendedModuleService interface {
	ModuleService
	InspectConfig(ctx context.Context) (ServiceConfigView, error)
	ApplyConfigPatch(ctx context.Context, patch ServiceConfigPatch) (ServiceConfigView, error)
	GenerateAccessPassword(length int) (string, error)
	UpdateAccessPassword(ctx context.Context, newPassword string) (ServiceConfigView, error)
	InstallLauncher(ctx context.Context, enableNow bool) (ServiceLauncherInfo, error)
	UninstallLauncher(ctx context.Context) (ServiceLauncherInfo, error)
	DisconnectViewers(ctx context.Context, viewerID uint64, disconnectAll bool) (ServiceStatus, int, error)
}

// BackgroundServiceModule is an optional capability interface implemented by `wb.Module` types
// that support running as an independent background service without `workbench.AppState` or `ui.Signal`.
type BackgroundServiceModule interface {
	Module
	NewService(env ServiceEnv) (ModuleService, error)
}
