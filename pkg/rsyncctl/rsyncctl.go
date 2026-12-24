/**
 * @file rsyncctl.go
 * @brief Pure-Go Rsync incremental transfer command builder, live progress parser, and PTY-backed interactive SSH/sudo runner (zero `sshpass` required).
 * @ingroup rsyncctl
 */
package rsyncctl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/sysfallback"
	"myterm/pkg/vtterm/pty"
)

// Direction specifies whether rsync pushes local files to a remote SSH host or pulls remote files locally.
type Direction string

const (
	DirectionPush Direction = "push" // Local -> Remote SSH
	DirectionPull Direction = "pull" // Remote SSH -> Local
	DirectionLocal Direction = "local" // Local -> Local
)

// Options configures an incremental rsync execution.
type Options struct {
	Direction    Direction
	LocalPath    string
	RemotePath   string
	SSHHost      string
	SSHPort      int
	SSHUser      string
	SSHPassword  string // Fed strictly via PTY prompt interception, never placed on argv
	SSHKeyPath   string
	SSHAuthSock  string // Optional Vault SSH_AUTH_SOCK path
	JumpHost     string // Optional ProxyJump user@host:port
	Archive      bool   // -a
	Compress     bool   // -z
	PartialProg  bool   // -P (--partial --progress)
	DeleteExtraneous bool // --delete
	Checksum     bool   // -c
	DryRun       bool   // -n (--dry-run)
	Verbose      bool   // -v
	RemoteSudo   bool   // --rsync-path="sudo rsync"
	SudoPassword string // Fed strictly via stdin/PTY if remote sudo prompts, never placed on argv
	BWLimitKBps  int    // --bwlimit=<KB/s> when > 0
	Excludes     []string
}

// ProgressSnapshot represents a parsed live rsync progress update.
type ProgressSnapshot struct {
	BytesTransferred string
	Percentage       int
	Speed            string
	ETA              string
	CurrentFile      string
	RawLine          string
}

var progressPctRe = regexp.MustCompile(`([0-9][0-9,]*)\s+([0-9]{1,3})%\s+([0-9.]+[a-zA-Z]+/s)\s+([0-9]+:[0-9]{2}:[0-9]{2})`)

// IsInstalled reports whether the `rsync` executable is available in the local system PATH.
func IsInstalled() (string, bool) {
	p, err := exec.LookPath("rsync")
	return p, err == nil && p != ""
}

func shellQuoteDisplay(arg string) string {
	if arg == "" {
		return "''"
	}
	safe := true
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("-_./:@=,", rune(c))) {
			safe = false
			break
		}
	}
	if safe {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}

// BuildSSHTransportCommand builds the `-e` SSH transport command string for rsync.
func BuildSSHTransportCommand(opts Options) string {
	port := opts.SSHPort
	if port <= 0 {
		port = 22
	}
	parts := []string{
		"ssh",
		"-p", strconv.Itoa(port),
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ServerAliveInterval=20",
	}
	if kp := strings.TrimSpace(opts.SSHKeyPath); kp != "" {
		parts = append(parts, "-i", shellQuoteDisplay(kp))
	}
	if jh := strings.TrimSpace(opts.JumpHost); jh != "" {
		parts = append(parts, "-J", shellQuoteDisplay(jh))
	}
	return strings.Join(parts, " ")
}

// BuildArgs validates opts and constructs the exact `rsync` argv slice (never exposing passwords in argv).
func BuildArgs(opts Options) ([]string, error) {
	loc := strings.TrimSpace(opts.LocalPath)
	if loc == "" {
		return nil, errors.New("rsync: local path is required")
	}
	dir := opts.Direction
	if dir == "" {
		dir = DirectionPush
	}

	var remoteSpec string
	if dir != DirectionLocal {
		host := strings.TrimSpace(opts.SSHHost)
		rem := strings.TrimSpace(opts.RemotePath)
		if host == "" {
			return nil, errors.New("rsync: remote SSH host is required")
		}
		if rem == "" {
			return nil, errors.New("rsync: remote path is required")
		}
		hostExpr := host
		if strings.Contains(hostExpr, ":") && !strings.HasPrefix(hostExpr, "[") {
			hostExpr = "[" + hostExpr + "]"
		}
		if u := strings.TrimSpace(opts.SSHUser); u != "" {
			remoteSpec = u + "@" + hostExpr + ":" + rem
		} else {
			remoteSpec = hostExpr + ":" + rem
		}
	} else {
		rem := strings.TrimSpace(opts.RemotePath)
		if rem == "" {
			return nil, errors.New("rsync: destination local path is required")
		}
		remoteSpec = rem
	}

	var args []string
	var shortFlags strings.Builder
	shortFlags.WriteByte('-')
	if opts.Archive {
		shortFlags.WriteByte('a')
	}
	if opts.Verbose {
		shortFlags.WriteByte('v')
	}
	if opts.Compress {
		shortFlags.WriteByte('z')
	}
	if opts.Checksum {
		shortFlags.WriteByte('c')
	}
	if opts.PartialProg {
		shortFlags.WriteByte('P')
	}
	if opts.DryRun {
		shortFlags.WriteByte('n')
	}
	if shortFlags.Len() > 1 {
		args = append(args, shortFlags.String())
	}
	args = append(args, "--human-readable")
	if opts.DeleteExtraneous {
		args = append(args, "--delete")
	}
	if opts.BWLimitKBps > 0 {
		args = append(args, fmt.Sprintf("--bwlimit=%d", opts.BWLimitKBps))
	}
	for _, ex := range opts.Excludes {
		trimmed := strings.TrimSpace(ex)
		if trimmed != "" {
			args = append(args, "--exclude="+trimmed)
		}
	}
	if dir != DirectionLocal {
		if opts.RemoteSudo {
			if strings.TrimSpace(opts.SudoPassword) != "" {
				args = append(args, "--rsync-path=sudo -S -p '[MYTERM_SUDO_PW] ' rsync")
			} else {
				args = append(args, "--rsync-path=sudo -n rsync")
			}
		}
		args = append(args, "-e", BuildSSHTransportCommand(opts))
	}

	if dir == DirectionPull {
		args = append(args, remoteSpec, loc)
	} else {
		args = append(args, loc, remoteSpec)
	}
	return args, nil
}

// BuildDisplayCommand returns a human-readable shell preview of the configured rsync invocation.
func BuildDisplayCommand(opts Options) (string, error) {
	args, err := BuildArgs(opts)
	if err != nil {
		return "", err
	}
	quoted := make([]string, 0, len(args)+1)
	quoted = append(quoted, "rsync")
	for _, a := range args {
		if strings.HasPrefix(a, "--rsync-path=sudo") {
			quoted = append(quoted, "'--rsync-path=sudo rsync'")
		} else {
			quoted = append(quoted, shellQuoteDisplay(a))
		}
	}
	return strings.Join(quoted, " "), nil
}

// ParseProgressLine extracts percentage, transfer rate, ETA, or active filename from a single rsync output line.
func ParseProgressLine(line string) (ProgressSnapshot, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return ProgressSnapshot{}, false
	}
	if m := progressPctRe.FindStringSubmatch(trimmed); len(m) == 5 {
		pct, _ := strconv.Atoi(m[2])
		return ProgressSnapshot{
			BytesTransferred: m[1],
			Percentage:       min(100, max(0, pct)),
			Speed:            m[3],
			ETA:              m[4],
			RawLine:          trimmed,
		}, true
	}
	// Detect active file transfer lines (ignoring summary/header lines)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "sending incremental") &&
		!strings.HasPrefix(lower, "receiving incremental") &&
		!strings.HasPrefix(lower, "sent ") &&
		!strings.HasPrefix(lower, "total size is") &&
		!strings.HasPrefix(lower, "rsync error:") &&
		!strings.Contains(lower, "password") {
		return ProgressSnapshot{
			Percentage:  -1,
			CurrentFile: trimmed,
			RawLine:     trimmed,
		}, true
	}
	return ProgressSnapshot{}, false
}

// IsSudoPasswordRequired reports whether rsync/remote command output failed due to missing or rejected sudo credentials.
func IsSudoPasswordRequired(output string) bool {
	low := strings.ToLower(output)
	return strings.Contains(low, "sudo: a password is required") ||
		strings.Contains(low, "sudo: a terminal is required") ||
		strings.Contains(low, "sudo: no tty present") ||
		strings.Contains(low, "[sudo] password") ||
		strings.Contains(low, "[myterm_sudo_pw]") ||
		strings.Contains(low, "sorry, try again")
}

// Run executes rsync under ctx, automatically spawning inside a pure-Go PTY when SSHPassword or SudoPassword is provided
// so interactive SSH/sudo prompts are answered cleanly without `sshpass` or exposing secrets on argv.
func Run(ctx context.Context, opts Options, onLine func(line string), onProgress func(ProgressSnapshot)) (fullOutput string, err error) {
	binPath, ok := IsInstalled()
	if !ok {
		return "", errors.New("local `rsync` executable was not found in PATH (install rsync or use Filer Directory Sync)")
	}
	args, err := BuildArgs(opts)
	if err != nil {
		return "", err
	}

	env := os.Environ()
	if sock := strings.TrimSpace(opts.SSHAuthSock); sock != "" {
		filtered := make([]string, 0, len(env)+1)
		for _, kv := range env {
			if !strings.HasPrefix(kv, "SSH_AUTH_SOCK=") {
				filtered = append(filtered, kv)
			}
		}
		env = append(filtered, "SSH_AUTH_SOCK="+sock)
	}

	var outBuf bytes.Buffer
	var outMu sync.Mutex
	var lineCarry string

	processChunk := func(chunk []byte, ptyWriter io.Writer) {
		outMu.Lock()
		outBuf.Write(chunk)
		tail := outBuf.Bytes()
		if len(tail) > 256 {
			tail = tail[len(tail)-256:]
		}
		tailLower := strings.ToLower(string(tail))
		outMu.Unlock()

		if ptyWriter != nil {
			if opts.SudoPassword != "" && (strings.Contains(tailLower, "[myterm_sudo_pw]") || strings.Contains(tailLower, "[sudo] password")) {
				_, _ = io.WriteString(ptyWriter, opts.SudoPassword+"\n")
				opts.SudoPassword = "" // send at most once per run to avoid loops on wrong password
			} else if opts.SSHPassword != "" && strings.HasSuffix(strings.TrimSpace(tailLower), "password:") {
				_, _ = io.WriteString(ptyWriter, opts.SSHPassword+"\n")
				opts.SSHPassword = ""
			}
		}

		norm := strings.ReplaceAll(string(chunk), "\r\n", "\n")
		norm = strings.ReplaceAll(norm, "\r", "\n")
		combined := lineCarry + norm
		parts := strings.Split(combined, "\n")
		lineCarry = parts[len(parts)-1]
		for _, ln := range parts[:len(parts)-1] {
			cleanLn := strings.TrimSpace(strings.ReplaceAll(ln, "[MYTERM_SUDO_PW]", ""))
			if cleanLn == "" {
				continue
			}
			if onLine != nil {
				onLine(cleanLn)
			}
			if snap, hasSnap := ParseProgressLine(cleanLn); hasSnap && onProgress != nil {
				onProgress(snap)
			}
		}
	}

	// Prefer pure-Go PTY when interactive SSH/sudo password feeding may be needed
	if opts.SSHPassword != "" || opts.SudoPassword != "" {
		ptyProc, pErr := pty.Start(pty.Options{
			Path: binPath,
			Args: append([]string{binPath}, args...),
			Env:  env,
			Cols: 120,
			Rows: 32,
		})
		if pErr == nil {
			doneCh := make(chan struct{})
			go func() {
				select {
				case <-ctx.Done():
					_ = ptyProc.Kill()
					_ = ptyProc.Close()
				case <-doneCh:
				}
			}()
			buf := make([]byte, 4096)
			for {
				n, rErr := ptyProc.Read(buf)
				if n > 0 {
					processChunk(buf[:n], ptyProc)
				}
				if rErr != nil {
					break
				}
			}
			code, wErr := ptyProc.Wait()
			close(doneCh)
			_ = ptyProc.Close()
			if strings.TrimSpace(lineCarry) != "" && onLine != nil {
				onLine(strings.TrimSpace(lineCarry))
			}
			outMu.Lock()
			finalStr := outBuf.String()
			outMu.Unlock()
			if ctx.Err() != nil {
				return finalStr, ctx.Err()
			}
			if wErr != nil {
				return finalStr, wErr
			}
			if code != 0 {
				return finalStr, fmt.Errorf("rsync exited with code %d", code)
			}
			return finalStr, nil
		}
	}

	// Standard non-PTY execution path
	cmd := exec.CommandContext(ctx, binPath, args...)
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Env = env
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return "", err
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 4096)
		for {
			n, rErr := pr.Read(buf)
			if n > 0 {
				processChunk(buf[:n], nil)
			}
			if rErr != nil {
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	_ = pw.Close()
	select {
	case <-readDone:
	case <-time.After(500 * time.Millisecond):
	}
	_ = pr.Close()
	if strings.TrimSpace(lineCarry) != "" && onLine != nil {
		onLine(strings.TrimSpace(lineCarry))
	}
	outMu.Lock()
	finalStr := outBuf.String()
	outMu.Unlock()
	return finalStr, waitErr
}
