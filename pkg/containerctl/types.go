/**
 * @file types.go
 * @brief Multi-runtime container management data types, Unix socket transport hooks, and privilege escalation errors.
 * @ingroup containerctl
 */
package containerctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

// RuntimeKind identifies a supported container engine runtime.
type RuntimeKind string

const (
	RuntimeAuto    RuntimeKind = "auto"
	RuntimeDocker  RuntimeKind = "docker"  // Docker Engine (/var/run/docker.sock)
	RuntimePodman  RuntimeKind = "podman"  // Podman Libpod / Compat (/run/user/$UID/podman/podman.sock, /run/podman/podman.sock)
	RuntimeNerdctl RuntimeKind = "nerdctl" // containerd / nerdctl
	RuntimeCRICtl  RuntimeKind = "crictl"  // Kubernetes CRI (containerd / CRI-O)
	RuntimeIncus   RuntimeKind = "incus"   // Incus system/app containers (/var/lib/incus/unix.socket)
	RuntimeLXC     RuntimeKind = "lxc"     // LXC / LXD containers
)

// AllRuntimeOptions lists selectable container runtime modes in UI order.
var AllRuntimeOptions = []RuntimeKind{
	RuntimeAuto,
	RuntimeDocker,
	RuntimePodman,
	RuntimeNerdctl,
	RuntimeCRICtl,
	RuntimeIncus,
	RuntimeLXC,
}

// DialUnixFunc dials a Unix domain socket on the target host (locally via net.Dial or remotely via SSH direct-streamlocal).
type DialUnixFunc func(ctx context.Context, socketPath string) (net.Conn, error)

// ExecFunc executes a short non-interactive command on the target host and returns combined output.
type ExecFunc func(ctx context.Context, command string) (string, error)

// StreamExecFunc executes a command on the target host with full binary stdin/stdout/stderr streaming
// (used for sudo -S password piping and zero-temp-file .tar container import/export).
type StreamExecFunc func(ctx context.Context, command string, stdin io.Reader, stdout, stderr io.Writer) error

// ProgressFunc reports streaming byte progress during local container/image tar import or export.
type ProgressFunc func(doneBytes, totalBytes int64)

// PermissionDeniedError indicates that connecting to the container engine Unix socket or CLI
// failed due to insufficient OS permissions (EACCES / EPERM / missing docker or podman group),
// prompting the UI to offer Sudo / Privilege Escalation.
type PermissionDeniedError struct {
	Runtime           RuntimeKind
	SocketPath        string
	Detail            string
	SuggestedGroupCmd string
}

func (e *PermissionDeniedError) Error() string {
	sock := e.SocketPath
	if sock == "" {
		sock = "/var/run/docker.sock"
	}
	return fmt.Sprintf("permission denied accessing %s socket (%s): privilege escalation (sudo) required", e.Runtime, sock)
}

// AsPermissionDenied extracts a *PermissionDeniedError if err wraps one.
func AsPermissionDenied(err error) (*PermissionDeniedError, bool) {
	var pe *PermissionDeniedError
	if errors.As(err, &pe) {
		return pe, true
	}
	return nil, false
}

// IsPermissionDeniedText detects Unix socket / daemon permission-denied messages across Linux/macOS/SSH.
func IsPermissionDeniedText(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "eacces") ||
		strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "access denied") ||
		strings.Contains(lower, "dial unix") && strings.Contains(lower, "denied")
}

// IsSudoAuthFailure detects wrong or missing sudo password prompts.
func IsSudoAuthFailure(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "sorry, try again") ||
		strings.Contains(lower, "incorrect password") ||
		strings.Contains(lower, "a password is required") ||
		strings.Contains(lower, "sudo: no tty present")
}

// RuntimeEndpoint describes a discovered or configured container runtime endpoint on the host.
type RuntimeEndpoint struct {
	Kind       RuntimeKind
	SocketPath string // e.g. "/var/run/docker.sock" or "/run/user/1000/podman/podman.sock"
	ViaSocket  bool   // True when connected directly over Unix Domain Socket HTTP REST API
	ViaSudo    bool   // True when elevated via sudo
	Version    string // Engine version e.g. "Docker 27.3.1 (API 1.47)" or "Podman 5.2.2"
}

// ContainerInfo holds rich normalized metadata for one container across Docker, Podman, nerdctl, crictl, and LXC/Incus.
type ContainerInfo struct {
	ID         string
	Name       string
	Runtime    RuntimeKind
	SocketPath string
	Image      string
	PodName    string // Populated for Podman pods / CRI pods
	State      string // "running", "exited", "paused", "created", "restarting"
	Status     string // Human status e.g. "Up 3 days (healthy)"
	Ports      string // Formatted port mappings
	IPAddress  string
	Command    string
	CreatedStr string
	Running    bool
	Paused     bool
}

// ContainerStats holds live resource consumption sampled from the container engine.
type ContainerStats struct {
	ID          string
	Name        string
	CPUPercent  float64
	MemUsed     uint64
	MemLimit    uint64
	MemPercent  float64
	NetRXBytes  uint64
	NetTXBytes  uint64
	BlockRead   uint64
	BlockWrite  uint64
	PIDs        uint64
	SummaryLine string
}

// ClientOptions configures a multi-runtime container Client for a local workstation or remote SSH server.
type ClientOptions struct {
	TargetOS         string          // Optional normalized target OS ("windows", "darwin", "linux")
	PreferredRuntime RuntimeKind     // "auto", "docker", "podman", "nerdctl", "crictl", "incus", "lxc"
	CustomSocketPath string          // Optional explicit Unix socket path (e.g. "/var/run/docker.sock")
	HintEndpoint     RuntimeEndpoint // Optional previously verified Unix socket endpoint for 1-RTT fast-path refresh
	UseSudo          bool            // Elevate socket/CLI operations via sudo -S
	SudoPassword     string          // Optional sudo password piped strictly via stdin (never in argv)
	DialUnix         DialUnixFunc
	Exec             ExecFunc
	StreamExec       StreamExecFunc
}
