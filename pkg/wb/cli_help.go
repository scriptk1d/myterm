// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"myterm/pkg/workbench"
)

func resolveCLIBinaryName(spec AppSpec) string {
	if len(os.Args) > 0 {
		base := strings.TrimSpace(filepath.Base(os.Args[0]))
		if base != "" && base != "." && !strings.HasSuffix(base, ".test") && !strings.HasSuffix(base, ".test.exe") {
			return base
		}
	}
	if id := strings.TrimSpace(spec.ID); id != "" {
		return id
	}
	return "myterm"
}

func resolveCLIVersion(spec AppSpec) string {
	if v := strings.TrimSpace(spec.Version); v != "" {
		return v
	}
	return workbench.AppVersion
}

func hasHelpFlagInArgs(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		switch a {
		case "-h", "--help", "-help":
			return true
		}
	}
	return false
}

// TryRunTopLevelHelpOrVersionCLI intercepts top-level `--help` / `-h` / `help [topic...]` requests
// before `NewKernel` or GUI initialization so CLI manual pages render instantaneously with zero side effects.
func TryRunTopLevelHelpOrVersionCLI(spec AppSpec, args []string, stdout, stderr io.Writer) (handled bool, exitCode int) {
	if len(args) == 0 {
		return false, 0
	}
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}

	// Delegate `service ...` and `--background ...` (including their `--help` flags) to TryRunServiceOrBackgroundCLI.
	if IsServiceOrBackgroundInvocation(args) {
		return false, 0
	}

	first := strings.TrimSpace(args[0])
	if first == "help" {
		code := writeHelpTopic(spec, args[1:], stdout, stderr)
		return true, code
	}

	if hasHelpFlagInArgs(args) {
		for _, a := range args {
			if a == "--mydesk-relay" || strings.HasPrefix(a, "--mydesk-relay=") {
				writeRelayHelp(spec, stdout)
				return true, ServiceExitOK
			}
		}
		writeTopLevelHelp(spec, stdout)
		return true, ServiceExitOK
	}

	return false, 0
}

func writeHelpTopic(spec AppSpec, topicArgs []string, stdout, stderr io.Writer) int {
	if len(topicArgs) == 0 {
		writeTopLevelHelp(spec, stdout)
		return ServiceExitOK
	}
	t0 := strings.ToLower(strings.TrimSpace(topicArgs[0]))
	t0 = strings.TrimLeft(t0, "-")
	switch t0 {
	case "background", "bg":
		writeBackgroundHelp(spec, stdout)
		return ServiceExitOK
	case "service", "svc":
		if len(topicArgs) > 1 {
			return writeServiceSubcommandHelp(spec, topicArgs[1], stdout, stderr)
		}
		writeServiceOverviewHelp(spec, stdout)
		return ServiceExitOK
	case "list", "status", "start", "stop", "restart", "run", "config", "passwd", "password", "install", "uninstall", "disconnect":
		return writeServiceSubcommandHelp(spec, t0, stdout, stderr)
	case "relay", "mydesk-relay":
		writeRelayHelp(spec, stdout)
		return ServiceExitOK
	case "exit-codes", "exitcodes", "codes", "reasons":
		writeExitCodesHelp(spec, stdout)
		return ServiceExitOK
	default:
		bin := resolveCLIBinaryName(spec)
		fmt.Fprintf(stderr, "unknown help topic %q\nRun `%s --help` or `%s service --help` for available topics.\n", topicArgs[0], bin, bin)
		return ServiceExitInvalidArgs
	}
}

func writeServiceSubcommandHelp(spec AppSpec, sub string, stdout, stderr io.Writer) int {
	bin := resolveCLIBinaryName(spec)
	clean := strings.ToLower(strings.TrimSpace(strings.TrimLeft(sub, "-")))
	switch clean {
	case "", "overview", "all":
		writeServiceOverviewHelp(spec, stdout)
		return ServiceExitOK
	case "list":
		fmt.Fprintf(stdout, `%s service list - List registered background-capable module services

USAGE:
  %s service list [--json]

DESCRIPTION:
  Enumerates all service-capable modules assembled in this binary and queries each
  service's live local authenticated IPC owner status without opening a GUI window.

OPTIONS:
  --json    Emit machine-readable JSON (schema_version: 1, ServiceListResponse)
  -h, --help
            Show this help message

EXAMPLES:
  %s service list
  %s service list --json
`, bin, bin, bin, bin)
		return ServiceExitOK

	case "status":
		fmt.Fprintf(stdout, `%s service status - Query live status and 4-dimension health telemetry

USAGE:
  %s service status [service_id] [--json]

DESCRIPTION:
  Inspects the active MyDesk owner (background_session, windows_scm, or gui_embedded)
  over the local authenticated control socket. Reports lifecycle phase, Device ID,
  listener address, sanitized connection URIs, viewer count, pending local approvals,
  and independent subsystem health (capture, input, approval, relay).
  Secrets (access password, relay token, restore token) are never included.

OPTIONS:
  --json    Emit machine-readable JSON (schema_version: 1, ServiceStatus)
  -h, --help
            Show this help message

PHASES:
  stopped       No remote listener is open (background owner may still be in standby)
  starting      Validating target graphical session and loading Vault settings
  authorizing   Waiting for desktop user to approve OS/Portal screen & input prompt
  running       Actively listening; check controllable=true vs view_only=true
  blocked       Listener alive, but desktop temporarily unavailable (locked/asleep/UIPI)
  stopping      Tearing down active viewers and releasing OS capture/input handles
  failed        Last start operation failed (inspect reason_code and detail)

EXAMPLES:
  %s service status mydesk
  %s service status mydesk --json
`, bin, bin, bin, bin)
		return ServiceExitOK

	case "start":
		fmt.Fprintf(stdout, `%s service start - Start remote desktop service via active owner, launcher, or session spawn

USAGE:
  %s service start <service_id> [options]

DESCRIPTION:
  Starts the specified background service using deterministic single-owner rules:
    1. If a local owner (background_session, windows_scm, or gui_embedded) is already
       reachable on local IPC, reuses it idempotently and triggers two-phase startup.
    2. Otherwise, triggers the installed OS session launcher (systemd --user unit on
       Linux, Aqua LaunchAgent on macOS, or myterm-mydesk-svc SCM service on Windows).
    3. When --spawn is passed inside an active desktop terminal, spawns a detached
       background session owner directly without requiring a pre-installed unit file.

  Two-phase startup completes OS graphical session & permission preflight BEFORE
  opening network port 21119. If an interactive OS prompt (such as Wayland desktop
  portal consent) is still awaiting local user clicks when --wait-timeout expires,
  the command exits with code 10 (ERR_AUTHORIZING_PENDING) while authorization
  continues in the background.

OPTIONS:
  --spawn                   Spawn a detached background session owner directly if no
                            owner is running and no OS session unit is installed
  --target-display <disp>   Explicit display when multiple Linux X11 sessions exist
                            (for example :1 or wayland-0; never defaults to :0)
  --wait-timeout <dur>      Maximum wait for running state (default: 15s; e.g. 5s, 30s)
  --vault-password-stdin    Read encrypted Vault master password from stdin (1 line)
  --json                    Emit machine-readable JSON (schema_version: 1)
  -h, --help                Show this help message

EXAMPLES:
  # Install user session launcher once, then start anytime:
  %s service install mydesk
  %s service start mydesk

  # Or spawn directly inside an active graphical desktop session without installing:
  %s service start mydesk --spawn

  # Select an explicit X11 display and return JSON:
  %s service start mydesk --target-display :1 --wait-timeout 20s --json
`, bin, bin, bin, bin, bin, bin)
		return ServiceExitOK

	case "stop":
		fmt.Fprintf(stdout, `%s service stop - Stop remote listening and cancel pending OS authorization

USAGE:
  %s service stop <service_id> [--json]

DESCRIPTION:
  Idempotently stops active remote desktop listening on the current owner, immediately
  cancels any pending Wayland/OS authorization dialog, disconnects active viewers cleanly,
  and releases screen capture and input handles. Returns exit code 0 if already stopped.

OPTIONS:
  --json    Emit machine-readable JSON (schema_version: 1)
  -h, --help
            Show this help message

EXAMPLES:
  %s service stop mydesk
  %s service stop mydesk --json
`, bin, bin, bin, bin)
		return ServiceExitOK

	case "restart":
		fmt.Fprintf(stdout, `%s service restart - Restart remote desktop listener to apply bind/session changes

USAGE:
  %s service restart <service_id> [options]

DESCRIPTION:
  Stops and restarts the active MyDesk Host session in place (or starts a new owner if
  currently stopped), reloading all persisted Vault settings including updated --bind
  addresses and Relay Hub endpoints.

OPTIONS:
  --spawn                   Spawn a detached background session owner if none is active
  --target-display <disp>   Explicit Linux display target (e.g. :1 or wayland-0)
  --wait-timeout <dur>      Maximum wait for running state (default: 15s)
  --vault-password-stdin    Read encrypted Vault master password from stdin
  --json                    Emit machine-readable JSON (schema_version: 1)
  -h, --help                Show this help message

EXAMPLES:
  %s service restart mydesk
  %s service restart mydesk --spawn --json
`, bin, bin, bin, bin)
		return ServiceExitOK

	case "run":
		fmt.Fprintf(stdout, `%s service run - Foreground supervisor entrypoint for OS session managers

USAGE:
  %s service run <service_id> --mode background [options]

DESCRIPTION:
  Runs the background session owner in the foreground, binds the authenticated local
  IPC control socket, mounts the minimal desktop status/approval indicator without
  creating the Workbench main window, and starts the Host immediately.
  Intended as ExecStart for systemd --user, ProgramArguments for macOS LaunchAgents,
  or interactive foreground supervision.

OPTIONS:
  --mode background         Required runtime mode selector ("background")
  --target-display <disp>   Explicit Linux display target (e.g. :1 or wayland-0)
  --wait-timeout <dur>      Initial startup wait window (default: 15s)
  --vault-password-stdin    Read encrypted Vault master password from stdin
  --quiet                   Suppress stderr informational messages
  --json                    Format startup errors as JSON
  -h, --help                Show this help message

EXAMPLES:
  %s service run mydesk --mode background
`, bin, bin, bin)
		return ServiceExitOK

	case "config":
		fmt.Fprintf(stdout, `%s service config - Inspect or modify MyDesk Host configuration from CLI

USAGE:
  %s service config <service_id> [show] [--json]
  %s service config <service_id> [set] <flags...> [--json]

DESCRIPTION:
  Reads or atomically updates MyDesk Host settings in the Single-Writer Vault without
  opening the GUI. When an active Host owner is running, changes are hot-reloaded
  immediately over authenticated local IPC (changes to --bind while already listening
  set restart_required=true; run '%s service restart mydesk' to rebind the port).

  For security, access passwords are managed via '%s service passwd mydesk', and Relay
  tokens must be piped via --relay-token-stdin rather than passed on the command line.

PERMISSION & POLICY FLAGS (accept --flag, --flag=true|false, or --no-flag):
  --allow-input / --no-allow-input
        Allow remote mouse, keyboard, and clipboard control (default: false / view-only)
  --require-approval / --no-require-approval
        Require local desktop user confirmation before a session starts (default: true)
  --allow-files / --no-allow-files
        Allow E2EE virtual file browser & file transfer in shared root (default: false)
  --allow-shell / --no-allow-shell
        Allow remote interactive terminal / command execution over E2EE (default: false)
  --allow-multi-viewers / --no-allow-multi-viewers
        Allow 2+ simultaneous viewers instead of exclusive single viewer (default: false)
  --allow-view-only-downgrade / --no-allow-view-only-downgrade
        Permit view-only startup when OS grants capture without input (default: false)

NETWORK, CAPTURE & IDENTITY FLAGS:
  --bind <addr>             Direct TCP/UDP listen address (default: 0.0.0.0:21119),
                            127.0.0.1:21119, or "relay-only" (requires --relay)
  --display <source>        Monitor source: screen:primary, screen:all, screen:0, ...
  --quality <mode>          Stream profile: auto, lossless, balanced, low_bandwidth
  --fps <4..60>             Target frame rate cap (default: 60)
  --shared-dir <path>       Confined directory exposed when --allow-files is enabled
  --prefer-udp / --no-prefer-udp
                            Enable direct UDP & P2P hole-punching (default: true)
  --auto-console-handoff / --no-auto-console-handoff
                            Windows disconnected RDP console handoff (default: true)
  --relay <host:port>       Outbound Public NAT Relay Hub address ("" to disable)
  --relay-token-stdin       Read Relay Hub authentication token from stdin (1 line)
  --clear-relay-token       Clear stored Relay Hub authentication token
  --device-id <9-digits>    Set explicit 9-digit Device ID (e.g. 842-195-637)
  --regenerate-device-id    Generate a fresh random 9-digit Device ID

GENERAL FLAGS:
  --vault-password-stdin    Read encrypted Vault master password from stdin
  --json                    Emit machine-readable JSON (schema_version: 1)
  -h, --help                Show this help message

EXAMPLES:
  # View current configuration (never prints plaintext secrets):
  %s service config mydesk
  %s service config mydesk show --json

  # Enable remote keyboard/mouse input and unattended password-authenticated access:
  %s service config mydesk set --allow-input --no-require-approval

  # Configure LAN bind port, quality, FPS, and outbound NAT Relay Hub:
  %s service config mydesk set --bind 0.0.0.0:21119 --quality balanced --fps 60 --relay relay.example.com:21118

  # Pipe a Relay Hub token safely without exposing it in process listings:
  printf '%%s\n' "$MYDESK_RELAY_TOKEN" | %s service config mydesk set --relay-token-stdin
`, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin)
		return ServiceExitOK

	case "passwd", "password":
		fmt.Fprintf(stdout, `%s service passwd - Set or generate the MyDesk E2EE access password safely

USAGE:
  %s service passwd <service_id> [--vault-password-stdin] [--json]
  %s service passwd <service_id> --stdin [--json]
  %s service passwd <service_id> --generate [--length 8..32] [--json]

DESCRIPTION:
  Updates the E2EE access password stored in Vault (and DPAPI-sealed service config on
  Windows) and hot-reloads any active MyDesk Host immediately over local IPC.

  SECURITY RULE: Plaintext passwords on command-line flags (such as --password <secret>)
  are strictly rejected because process arguments are world-readable via ps / /proc.
  Use one of the three safe modes below:
    1. Interactive terminal (default): prompts twice with terminal echo disabled.
    2. --stdin: reads a single line from standard input (for scripts, pipes, or SSH).
    3. --generate: generates a cryptographically random password via crypto/rand, saves
       it to Vault, and prints it once so you can copy it to your client.

PASSWORD CONSTRAINTS:
  6 to 128 characters, no whitespace or ASCII control characters.

OPTIONS:
  --stdin                   Read new access password from standard input (1 line)
  --generate                Generate and save a random alphanumeric access password
  --length <8..32>          Character length for --generate (default: 12)
  --vault-password-stdin    Read encrypted Vault master password from stdin first
                            (line 1 = Vault master password, line 2 = new access password
                            when combined with --stdin)
  --json                    Emit machine-readable JSON (schema_version: 1)
  -h, --help                Show this help message

EXAMPLES:
  # Interactive hidden-input prompt in a terminal or SSH session:
  %s service passwd mydesk

  # Generate a strong 16-character random password and print it once:
  %s service passwd mydesk --generate --length 16

  # Non-interactive pipe from a secret file or environment variable:
  printf '%%s\n' "$MYDESK_PW" | %s service passwd mydesk --stdin
`, bin, bin, bin, bin, bin, bin, bin)
		return ServiceExitOK

	case "install":
		fmt.Fprintf(stdout, `%s service install - Install OS-native user session launcher for 'service start'

USAGE:
  %s service install <service_id> [--enable] [--vault-password-stdin] [--json]

DESCRIPTION:
  Installs the platform-appropriate session launcher so '%s service start mydesk'
  can start the independent Background Host cleanly from any terminal or SSH session:
    - Linux   : Writes ~/.config/systemd/user/<app>-mydesk.service and reloads systemd --user.
    - macOS   : Writes ~/Library/LaunchAgents/io.github.scriptk1d.<app>.mydesk.plist (Aqua).
    - Windows : Registers myterm-mydesk-svc with DPAPI-sealed config (requires an elevated
                Administrator terminal; never triggers an implicit UAC popup on CLI).

  By default, installing the launcher does NOT enable automatic startup at login and
  does NOT open remote control listening until you run '%s service start mydesk'
  or pass --enable.

OPTIONS:
  --enable                  Enable automatic background service startup on graphical login
  --vault-password-stdin    Read encrypted Vault master password from stdin
  --json                    Emit machine-readable JSON (schema_version: 1)
  -h, --help                Show this help message

EXAMPLES:
  %s service install mydesk
  %s service install mydesk --enable
`, bin, bin, bin, bin, bin, bin)
		return ServiceExitOK

	case "uninstall":
		fmt.Fprintf(stdout, `%s service uninstall - Stop service and remove OS-native session launcher

USAGE:
  %s service uninstall <service_id> [--json]

DESCRIPTION:
  Stops any running MyDesk owner and removes the user's systemd --user unit (Linux),
  Aqua LaunchAgent plist (macOS), or myterm-mydesk-svc registration (elevated Windows).
  Persisted Vault credentials and bookmarks are preserved.

OPTIONS:
  --json    Emit machine-readable JSON (schema_version: 1)
  -h, --help
            Show this help message

EXAMPLES:
  %s service uninstall mydesk
`, bin, bin, bin)
		return ServiceExitOK

	case "disconnect":
		fmt.Fprintf(stdout, `%s service disconnect - Kick one viewer or disconnect all active remote viewers

USAGE:
  %s service disconnect <service_id> --all [--json]
  %s service disconnect <service_id> --viewer <id> [--json]

DESCRIPTION:
  Disconnects one active remote viewer session (by numeric viewer ID) or terminates all
  connected remote sessions while keeping the Host listener online.

OPTIONS:
  --all             Disconnect all currently connected remote viewers
  --viewer <id>     Disconnect a single connected viewer by numeric ID
  --json            Emit machine-readable JSON (schema_version: 1)
  -h, --help        Show this help message

EXAMPLES:
  %s service disconnect mydesk --all
  %s service disconnect mydesk --viewer 1
`, bin, bin, bin, bin, bin)
		return ServiceExitOK

	default:
		fmt.Fprintf(stderr, "unknown service subcommand %q\nRun `%s service --help` for available commands.\n", sub, bin)
		return ServiceExitInvalidArgs
	}
}

func writeBackgroundHelp(spec AppSpec, stdout io.Writer) {
	bin := resolveCLIBinaryName(spec)
	fmt.Fprintf(stdout, `%s --background - Run independent graphical-session Background Host without main GUI

USAGE:
  %s --background --module mydesk [options]

DESCRIPTION:
  Assembles only the requested background-capable module inside the current user's
  graphical desktop session without creating the Workbench main window or loading
  unrelated terminal/editor UI modules.

  STANDBY vs IMMEDIATE START:
    - Without --start: binds the local authenticated IPC control socket and enters
      standby (phase=stopped) until started via '%s service start mydesk' or the
      local tray/menu-bar indicator.
    - With --start   : immediately runs two-phase OS preflight and starts remote
      desktop listening (equivalent to '%s service run mydesk --mode background').

OPTIONS:
  --module <service_id>     Target service module to mount (e.g. mydesk)
  --start                   Start remote desktop listening immediately on launch
  --target-display <disp>   Explicit Linux display when multiple X11 sessions exist
                            (for example :1 or wayland-0; never guesses :0)
  --wait-timeout <dur>      Startup wait window when --start is set (default: 15s)
  --vault-password-stdin    Read encrypted Vault master password from stdin (1 line)
  --quiet                   Suppress stderr standby readiness banner
  --json                    Format CLI errors as machine-readable JSON
  -h, --help                Show this help message

COMPLETE HEADLESS-SETUP & START WORKFLOW (NO WORKBENCH GUI NEEDED):
  1. Set access password   : %s service passwd mydesk
  2. Configure permissions : %s service config mydesk set --allow-input --require-approval
  3. Launch & start Host   : %s --background --module mydesk --start
  4. Check live status/ID  : %s service status mydesk
  5. Stop anytime          : %s service stop mydesk
`, bin, bin, bin, bin, bin, bin, bin, bin, bin)
}

func writeServiceOverviewHelp(spec AppSpec, stdout io.Writer) {
	bin := resolveCLIBinaryName(spec)
	sock := ResolveServiceControlSocketPath(spec.ID)
	fmt.Fprintf(stdout, `%s service - Unified CLI control plane for independent background services

USAGE:
  %s service <command> [service_id] [options]
  %s service <command> --help

LIFECYCLE & CONTROL COMMANDS:
  list                      List all background-capable services and live status
  status     [service_id]   Inspect phase, Device ID, URIs, viewers, and 4D health
  start      <service_id>   Start service (reuses active owner, OS launcher, or --spawn)
  stop       <service_id>   Stop listening and cancel pending OS authorization dialogs
  restart    <service_id>   Restart active service session to apply bind/network changes
  run        <service_id>   Foreground supervisor entrypoint (--mode background)
  disconnect <service_id>   Disconnect one (--viewer <id>) or --all active viewers

CONFIGURATION, CREDENTIAL & LAUNCHER COMMANDS (NO GUI REQUIRED):
  config     <service_id>   Show or update Host permissions, bind port, FPS, and Relay
  passwd     <service_id>   Set or --generate E2EE access password (TTY / --stdin)
  install    <service_id>   Install OS user session launcher (systemd / LaunchAgent / SCM)
  uninstall  <service_id>   Stop service and remove OS user session launcher

SINGLE-OWNER & SECURITY MODEL:
  - Local control endpoint : %s (0700 dir / 0600 socket, kernel UID/SID verified).
  - No network admin port  : Control IPC never listens on TCP and rejects generic exec
                             or remote viewer-approval bypass methods.
  - Zero secrets on argv   : Passwords and tokens are read interactively (no echo),
                             piped via --stdin, or generated via --generate, and are
                             never printed in 'status', 'list', or 'config show'.

QUICK-START EXAMPLES:
  %s service passwd mydesk --generate
  %s service config mydesk set --allow-input --no-require-approval
  %s service install mydesk
  %s service start mydesk
  %s service status mydesk

Run '%s service <command> --help' or '%s help exit-codes' for detailed reference.
`, bin, bin, bin, sock, bin, bin, bin, bin, bin, bin, bin)
}

func writeRelayHelp(spec AppSpec, stdout io.Writer) {
	bin := resolveCLIBinaryName(spec)
	fmt.Fprintf(stdout, `%s --mydesk-relay - Run headless Zero-Trust Public NAT Relay Hub

USAGE:
  %s --mydesk-relay <bind_host:port> [--mydesk-debug <0..3|v|vv|vvv>]

DESCRIPTION:
  Runs a pure network-only (Headless) MyDesk NAT Relay Hub without accessing any
  graphical display, Vault, or desktop session. Relayed sessions remain end-to-end
  encrypted (X25519 + ChaCha20-Poly1305) between Host and Viewer; the Relay Hub never
  possesses session decryption keys.

AUTHENTICATION:
  Set environment variable MYDESK_RELAY_TOKEN=<secret> to require token authentication
  from registering Hosts and dialing Clients.

OPTIONS:
  --mydesk-relay <addr>     TCP/UDP bind address (default port: 21118, e.g. 0.0.0.0:21118)
  --mydesk-debug <level>    Protocol debug verbosity (0..3 or v, vv, vvv)

EXAMPLES:
  MYDESK_RELAY_TOKEN="your-relay-secret" %s --mydesk-relay 0.0.0.0:21118
`, bin, bin, bin)
}

func writeExitCodesHelp(spec AppSpec, stdout io.Writer) {
	bin := resolveCLIBinaryName(spec)
	fmt.Fprintf(stdout, `%s service - Deterministic Exit Codes & Machine-Readable Reason Codes

EXIT CODES:
  0    OK                          Command succeeded (for start: Host is listening)
  2    ERR_INVALID_ARGS            Invalid CLI flag, value, or unknown service ID
  3    ERR_NO_TARGET_SESSION       No active graphical user session, or ambiguous X11 displays
  4    ERR_LAUNCHER_NOT_CONFIGURED No live owner and OS session launcher is not installed
  10   ERR_AUTHORIZING_PENDING     Awaiting local desktop user click on OS/Portal consent dialog
  11   ERR_PERMISSION_DENIED       OS/TCC/Portal denied, root forbidden, or peer unauthorized
  12   ERR_BIND_CONFLICT           Port in use or conflicting embedded GUI Host session target
  13   ERR_VAULT_LOCKED            Encrypted Vault requires --vault-password-stdin or Keychain
  14   ERR_BACKEND_UNAVAILABLE     Capture/Portal/D-Bus/PipeWire backend or Vault I/O failure

STABLE REASON CODES (JSON "reason_code"):
  ERR_INVALID_ARGS             ERR_UNKNOWN_SERVICE           ERR_NO_TARGET_SESSION
  ERR_AMBIGUOUS_SESSION        ERR_LAUNCHER_NOT_CONFIGURED   ERR_AUTHORIZING_PENDING
  ERR_PERMISSION_DENIED        ERR_FORBIDDEN_METHOD          ERR_ROOT_FORBIDDEN
  ERR_CAPTURE_ONLY_FORBIDDEN   ERR_TCC_SCREEN_DENIED         ERR_TCC_ACCESSIBILITY_DENIED
  ERR_SESSION_REVOKED          ERR_OWNER_CONFLICT_EMBEDDED   ERR_BIND_CONFLICT
  ERR_VAULT_LOCKED             ERR_BACKEND_UNAVAILABLE       VIEW_ONLY_DOWNGRADE
  MACOS_SCREEN_LOCKED          MACOS_DISPLAY_ASLEEP          WIN_DESKTOP_UNAVAILABLE
  WIN_UIPI_BLOCKED             ERR_APPROVAL_UI_UNAVAILABLE
`, bin)
}

func writeTopLevelHelp(spec AppSpec, stdout io.Writer) {
	bin := resolveCLIBinaryName(spec)
	ver := resolveCLIVersion(spec)
	title := strings.TrimSpace(spec.Title)
	if title == "" {
		title = bin
	}
	fmt.Fprintf(stdout, `%s v%s - Multi-Protocol Terminal, Device Studio & Zero-Trust Remote Desktop

USAGE:
  %s [gui-options] [<protocol-uri>]
  %s --background --module mydesk [--start] [options]
  %s service <command> [service_id] [options]
  %s --mydesk-relay <host:port>

1. DESKTOP WORKBENCH (GUI MODE):
  <protocol-uri>            Open and connect immediately (ssh://, sftp://, mydesk://,
                            adb://, hdc://, rdp://, vnc://, serial://, telnet://, ...)
  --connect <uri>           Explicit target URI to open on window launch
  --mode <view>             Initial viewport for --connect: vt, split, hex, vfs, desktop
  --workdir <dir>           Initial working directory for the local shell tab
  --zoom <pct|mult>         Initial UI scale (for example 125%% or 1.25x)
  --experimental            Enable experimental extended features
  --devtools                Enable UI inspector
  --version                 Print version, mounted modules, and license report

2. INDEPENDENT BACKGROUND SERVICE RUNTIME (NO WORKBENCH MAIN WINDOW):
  --background --module mydesk [--start] [--target-display <disp>] [--quiet]
      Runs the MyDesk Host inside the current user's graphical session without opening
      the Workbench window. Pass --start to begin listening immediately, or omit --start
      to enter standby and control via '%s service start/stop mydesk'.

3. SERVICE CONTROL PLANE & CLI CONFIGURATION ('%s service <command> --help'):
  service list              [--json]
  service status   mydesk   [--json]
  service start    mydesk   [--spawn] [--target-display <disp>] [--wait-timeout <dur>] [--json]
  service stop     mydesk   [--json]
  service restart  mydesk   [--spawn] [--target-display <disp>] [--wait-timeout <dur>] [--json]
  service run      mydesk   --mode background [--target-display <disp>]
  service config   mydesk   [show | set --allow-input --no-require-approval --bind ...] [--json]
  service passwd   mydesk   [--stdin | --generate [--length 12]] [--json]
  service install  mydesk   [--enable] [--json]
  service uninstall mydesk  [--json]
  service disconnect mydesk [--all | --viewer <id>] [--json]

4. HEADLESS PUBLIC NAT RELAY HUB:
  --mydesk-relay <addr>     Run pure network E2EE NAT Relay Hub (e.g. 0.0.0.0:21118)
  --mydesk-debug <level>    Protocol debug verbosity (0..3 or v, vv, vvv)

QUICK-START: CONFIGURE & START REMOTE DESKTOP PURELY FROM CLI:
  %s service passwd mydesk --generate
  %s service config mydesk set --allow-input --require-approval
  %s --background --module mydesk --start
  # (Or install user launcher once: '%s service install mydesk && %s service start mydesk')

ENVIRONMENT VARIABLES:
  MYTERM_VAULT_PATH         Override path to vault.json configuration store
  MYTERM_SERVICE_SOCK       Override path to local authenticated service control socket
  MYDESK_RELAY_TOKEN        Authentication token for --mydesk-relay
  MYDESK_DEBUG              Protocol debug verbosity (0..3)
  MYTERM_LANG               Override UI locale (en, zh-CN, zh-TW, ja)

MORE HELP:
  %s --background --help
  %s service --help
  %s service config --help
  %s service passwd --help
  %s service start --help
  %s help relay
  %s help exit-codes
`, title, ver, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin, bin)
}
