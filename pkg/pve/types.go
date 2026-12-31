// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package pve provides a lightweight, zero-CGO Proxmox VE (PVE) API and SSH
// management client built on Go's standard library net/http and coder/websocket.
// It supports three unified transports behind a single domain model:
//   - Direct HTTPS against /api2/json (API Token or Ticket/CSRF auth)
//   - In-memory SSH-tunneled HTTPS to 127.0.0.1:8006 (zero local port binding)
//   - Passwordless SSH command execution via pvesh --output-format json (with optional sudo)
package pve

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"
)

// AuthMode selects how the PVE client authenticates and transports API requests.
type AuthMode string

const (
	// AuthAPIToken authenticates over HTTPS using "Authorization: PVEAPIToken=<id>=<secret>".
	AuthAPIToken AuthMode = "token"
	// AuthPassword authenticates over HTTPS via POST /access/ticket (cookie + CSRF token).
	AuthPassword AuthMode = "password"
	// AuthSSHPvesh executes pvesh --output-format json over an SSH session without API credentials.
	AuthSSHPvesh AuthMode = "ssh-pvesh"
)

// GuestType identifies the Proxmox VE virtualization runtime for a guest.
type GuestType string

const (
	GuestQEMU GuestType = "qemu"
	GuestLXC  GuestType = "lxc"
)

// PowerAction represents a lifecycle control verb supported by PVE guests.
type PowerAction string

const (
	PowerStart    PowerAction = "start"
	PowerStop     PowerAction = "stop"
	PowerShutdown PowerAction = "shutdown"
	PowerReboot   PowerAction = "reboot"
	PowerReset    PowerAction = "reset"
	PowerSuspend  PowerAction = "suspend"
	PowerResume   PowerAction = "resume"
)

// ErrElevationRequired indicates that an SSH pvesh command failed due to
// insufficient privileges (e.g. non-root user) and requires sudo elevation.
var ErrElevationRequired = errors.New("pve: root or sudo privileges required for pvesh")

// FingerprintMismatchError is returned when the server's TLS leaf certificate
// SHA-256 fingerprint does not match the pinned fingerprint or has not yet been
// trusted via TOFU (Trust On First Use).
type FingerprintMismatchError struct {
	Host        string
	Expected    string
	Observed    string
	Subject     string
	NotAfter    time.Time
}

func (e *FingerprintMismatchError) Error() string {
	if e.Expected == "" {
		return fmt.Sprintf("pve: untrusted TLS certificate for %s (SHA-256 %s)", e.Host, e.Observed)
	}
	return fmt.Sprintf("pve: TLS certificate fingerprint mismatch for %s (expected %s, got %s)", e.Host, e.Expected, e.Observed)
}

// APIError represents a non-2xx HTTP or pvesh response from Proxmox VE.
type APIError struct {
	StatusCode int
	Method     string
	Path       string
	Message    string
}

func (e *APIError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("pve: %s %s failed (HTTP %d): %s", e.Method, e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("pve: %s %s failed: %s", e.Method, e.Path, e.Message)
}

// ConnectionConfig describes how to reach and authenticate with a Proxmox VE host or cluster.
type ConnectionConfig struct {
	Host                    string
	Port                    int
	Scheme                  string
	AuthMode                AuthMode
	Username                string
	Password                string
	OTP                     string
	TokenID                 string
	TokenSecret             string
	InsecureSkipVerify      bool
	PinnedFingerprintSHA256 string
	Timeout                 time.Duration

	// DialContext optionally overrides TCP dialing (for example, an in-memory SSH tunnel).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	// SSHExec runs a single remote command over an active SSH session (used by AuthSSHPvesh).
	SSHExec func(ctx context.Context, cmd string) (string, error)
	// SSHExecWithStdin runs a remote command with stdin input (used for sudo -S pvesh).
	SSHExecWithStdin func(ctx context.Context, cmd string, stdin string) (string, error)
	UseSudo          bool
	SudoPassword     string
	ElevationMode    string // "sudo" (default) or "su"
	SuAccount        string // target account for su mode (default "root")
}

// EffectivePort returns the configured port or 8006 by default.
func (c ConnectionConfig) EffectivePort() int {
	if c.Port > 0 {
		return c.Port
	}
	return 8006
}

// EffectiveScheme returns the configured URL scheme or "https" by default.
func (c ConnectionConfig) EffectiveScheme() string {
	if c.Scheme != "" {
		return c.Scheme
	}
	return "https"
}

// EffectiveTimeout returns the configured request timeout or 15 seconds by default.
func (c ConnectionConfig) EffectiveTimeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 15 * time.Second
}

// VersionInfo is returned by GET /api2/json/version.
type VersionInfo struct {
	Version string `json:"version"`
	Release string `json:"release"`
	RepoID  string `json:"repoid"`
}

// ClusterResource represents a single row from GET /api2/json/cluster/resources.
type ClusterResource struct {
	ID         string  `json:"id"`
	Type       string  `json:"type"` // "node", "qemu", "lxc", "storage", "pool", "sdn"
	Node       string  `json:"node"`
	VMID       int     `json:"vmid,omitempty"`
	Name       string  `json:"name,omitempty"`
	Status     string  `json:"status,omitempty"`
	Template   int     `json:"template,omitempty"`
	CPU        float64 `json:"cpu,omitempty"`
	MaxCPU     int     `json:"maxcpu,omitempty"`
	Mem        int64   `json:"mem,omitempty"`
	MaxMem     int64   `json:"maxmem,omitempty"`
	Disk       int64   `json:"disk,omitempty"`
	MaxDisk    int64   `json:"maxdisk,omitempty"`
	NetIn      int64   `json:"netin,omitempty"`
	NetOut     int64   `json:"netout,omitempty"`
	DiskRead   int64   `json:"diskread,omitempty"`
	DiskWrite  int64   `json:"diskwrite,omitempty"`
	Uptime     int64   `json:"uptime,omitempty"`
	Pool       string  `json:"pool,omitempty"`
	Tags       string  `json:"tags,omitempty"`
	Storage    string  `json:"storage,omitempty"`
	PluginType string  `json:"plugintype,omitempty"`
	Content    string  `json:"content,omitempty"`
	Shared     int     `json:"shared,omitempty"`
}

// IsGuest reports whether this cluster resource is a QEMU VM or LXC container.
func (r ClusterResource) IsGuest() bool {
	return r.Type == string(GuestQEMU) || r.Type == string(GuestLXC)
}

// DisplayName returns the guest/node/storage name, falling back to its ID.
func (r ClusterResource) DisplayName() string {
	if r.Name != "" {
		return r.Name
	}
	if r.Type == "node" && r.Node != "" {
		return r.Node
	}
	if r.Type == "storage" && r.Storage != "" {
		return r.Storage
	}
	if r.VMID > 0 {
		return fmt.Sprintf("VM %d", r.VMID)
	}
	return r.ID
}

// NodeCPUInfo describes CPU hardware reported by GET /nodes/{node}/status.
type NodeCPUInfo struct {
	CPUs    int    `json:"cpus"`
	Cores   int    `json:"cores"`
	Sockets int    `json:"sockets"`
	Model   string `json:"model"`
}

// NodeMemoryInfo describes memory usage reported by GET /nodes/{node}/status.
type NodeMemoryInfo struct {
	Total int64 `json:"total"`
	Used  int64 `json:"used"`
	Free  int64 `json:"free"`
}

// NodeStatus represents GET /nodes/{node}/status.
type NodeStatus struct {
	CPU           float64        `json:"cpu"`
	Uptime        int64          `json:"uptime"`
	PVEVersion    string         `json:"pveversion"`
	KernelVersion string         `json:"kversion"`
	LoadAvg       []string       `json:"loadavg"`
	CPUInfo       NodeCPUInfo    `json:"cpuinfo"`
	Memory        NodeMemoryInfo `json:"memory"`
	RootFS        NodeMemoryInfo `json:"rootfs"`
}

// GuestConfig holds common fields from GET /nodes/{node}/{qemu|lxc}/{vmid}/config.
type GuestConfig struct {
	Name        string         `json:"name,omitempty"`
	Hostname    string         `json:"hostname,omitempty"`
	OSType      string         `json:"ostype,omitempty"`
	Cores       int            `json:"cores,omitempty"`
	Sockets     int            `json:"sockets,omitempty"`
	Memory      int64          `json:"memory,omitempty"`
	Swap        int64          `json:"swap,omitempty"`
	Boot        string         `json:"boot,omitempty"`
	OnBoot      int            `json:"onboot,omitempty"`
	Protection  int            `json:"protection,omitempty"`
	Description string         `json:"description,omitempty"`
	Tags        string         `json:"tags,omitempty"`
	Agent       string         `json:"agent,omitempty"`
	Raw         map[string]any `json:"-"`
}

// Snapshot represents an entry from GET /nodes/{node}/{qemu|lxc}/{vmid}/snapshot.
type Snapshot struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	SnapTime    int64  `json:"snaptime,omitempty"`
	Parent      string `json:"parent,omitempty"`
	VMState     int    `json:"vmstate,omitempty"`
}

// StorageContent represents an ISO, template, disk image, or backup volume.
type StorageContent struct {
	VolID   string `json:"volid"`
	Format  string `json:"format,omitempty"`
	Size    int64  `json:"size,omitempty"`
	Content string `json:"content,omitempty"`
	VMID    int    `json:"vmid,omitempty"`
	Notes   string `json:"notes,omitempty"`
	CTime   int64  `json:"ctime,omitempty"`
}

// TaskSummary represents a row from GET /nodes/{node}/tasks.
type TaskSummary struct {
	UPID      string `json:"upid"`
	Node      string `json:"node"`
	Type      string `json:"type"`
	ID        string `json:"id"`
	User      string `json:"user"`
	Status    string `json:"status"`
	StartTime int64  `json:"starttime"`
	EndTime   int64  `json:"endtime"`
}

// TaskStatus represents GET /nodes/{node}/tasks/{upid}/status.
type TaskStatus struct {
	UPID       string `json:"upid"`
	Node       string `json:"node"`
	Type       string `json:"type"`
	ID         string `json:"id"`
	User       string `json:"user"`
	Status     string `json:"status"`     // "running" or "stopped"
	ExitStatus string `json:"exitstatus"` // "OK" or error string
	PID        int    `json:"pid"`
}

// TaskLogLine represents a line from GET /nodes/{node}/tasks/{upid}/log.
type TaskLogLine struct {
	N int    `json:"n"`
	T string `json:"t"`
}

// VNCProxyTicket is returned by POST /nodes/{node}/{qemu|lxc}/{vmid}/vncproxy.
type VNCProxyTicket struct {
	Ticket string `json:"ticket"`
	Port   string `json:"port"`
	User   string `json:"user"`
	Cert   string `json:"cert"`
	UPID   string `json:"upid"`
}

// TermProxyTicket is returned by POST /nodes/{node}/termproxy or guest termproxy.
type TermProxyTicket struct {
	Ticket string `json:"ticket"`
	Port   string `json:"port"`
	User   string `json:"user"`
	UPID   string `json:"upid"`
}

// RRDPoint represents a single telemetry sample from /nodes/{node}/rrddata.
type RRDPoint struct {
	Time      int64   `json:"time"`
	CPU       float64 `json:"cpu"`
	MaxCPU    float64 `json:"maxcpu"`
	MemUsed   float64 `json:"memused"`
	MemTotal  float64 `json:"memtotal"`
	NetIn     float64 `json:"netin"`
	NetOut    float64 `json:"netout"`
	DiskRead  float64 `json:"diskread"`
	DiskWrite float64 `json:"diskwrite"`
}

// NodeService represents a system daemon returned by GET /nodes/{node}/services.
type NodeService struct {
	Service     string `json:"service"`
	Name        string `json:"name,omitempty"`
	Desc        string `json:"desc,omitempty"`
	State       string `json:"state,omitempty"`
	ActiveState string `json:"active-state,omitempty"`
	UnitState   string `json:"unit-state,omitempty"`
}
