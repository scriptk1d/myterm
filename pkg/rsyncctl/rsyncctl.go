// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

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
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/rsync"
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
	ForcePureGo  bool   // Force built-in pure-Go pkg/rsync engine even if native rsync exists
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
	remRaw := strings.TrimSpace(opts.RemotePath)
	isDaemonURL := strings.HasPrefix(strings.ToLower(remRaw), "rsync://")
	if isDaemonURL {
		u, uErr := url.Parse(remRaw)
		if uErr != nil || u.Host == "" {
			return nil, errors.New("rsync: invalid rsync:// daemon URL")
		}
		cleanU := *u
		if u.User != nil {
			if uname := u.User.Username(); uname != "" {
				cleanU.User = url.User(uname)
			} else {
				cleanU.User = nil
			}
		} else if uname := strings.TrimSpace(opts.SSHUser); uname != "" {
			cleanU.User = url.User(uname)
		}
		remoteSpec = cleanU.String()
	} else if dir != DirectionLocal {
		host := strings.TrimSpace(opts.SSHHost)
		if host == "" {
			return nil, errors.New("rsync: remote SSH host is required")
		}
		if strings.HasPrefix(host, "-") {
			return nil, errors.New("rsync: remote SSH host must not start with '-'")
		}
		if u := strings.TrimSpace(opts.SSHUser); strings.HasPrefix(u, "-") {
			return nil, errors.New("rsync: remote SSH user must not start with '-'")
		}
		if remRaw == "" {
			return nil, errors.New("rsync: remote path is required")
		}
		hostExpr := host
		if strings.Contains(hostExpr, ":") && !strings.HasPrefix(hostExpr, "[") {
			hostExpr = "[" + hostExpr + "]"
		}
		if u := strings.TrimSpace(opts.SSHUser); u != "" {
			remoteSpec = u + "@" + hostExpr + ":" + remRaw
		} else {
			remoteSpec = hostExpr + ":" + remRaw
		}
	} else {
		if remRaw == "" {
			return nil, errors.New("rsync: destination local path is required")
		}
		remoteSpec = remRaw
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
	if dir != DirectionLocal && !isDaemonURL {
		if opts.RemoteSudo {
			if strings.TrimSpace(opts.SudoPassword) != "" {
				args = append(args, "--rsync-path=sudo -S -p '[MYTERM_SUDO_PW] ' rsync")
			} else {
				args = append(args, "--rsync-path=sudo -n rsync")
			}
		}
		args = append(args, "-e", BuildSSHTransportCommand(opts))
	}

	if strings.HasPrefix(loc, "-") {
		loc = "./" + loc
	}
	if dir == DirectionLocal && strings.HasPrefix(remoteSpec, "-") {
		remoteSpec = "./" + remoteSpec
	}
	args = append(args, "--")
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
	if opts.ForcePureGo || !ok {
		return runPureGoFallback(ctx, opts, onLine, onProgress)
	}
	args, err := BuildArgs(opts)
	if err != nil {
		return "", err
	}

	isDaemon := strings.HasPrefix(strings.ToLower(strings.TrimSpace(opts.RemotePath)), "rsync://")
	// Built-in pure-Go protocol v27 handles rsync:// daemon URLs directly across rsync 2.x/3.x/openrsync without version mismatch.
	if isDaemon {
		return runPureGoFallback(ctx, opts, onLine, onProgress)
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

func runPureGoFallback(ctx context.Context, opts Options, onLine func(line string), onProgress func(ProgressSnapshot)) (string, error) {
	var logBuf strings.Builder
	emitLine := func(ln string) {
		logBuf.WriteString(ln)
		logBuf.WriteByte('\n')
		if onLine != nil {
			onLine(ln)
		}
	}
	emitProg := func(done, total int, curFile string, totalBytes, litBytes int64) {
		pct := 0
		if total > 0 {
			pct = (done * 100) / total
		}
		line := fmt.Sprintf("%s (%d/%d, %d bytes, delta %d bytes)", curFile, done, total, totalBytes, litBytes)
		emitLine(line)
		if onProgress != nil {
			onProgress(ProgressSnapshot{
				BytesTransferred: strconv.FormatInt(litBytes, 10),
				Percentage:       min(100, max(0, pct)),
				CurrentFile:      curFile,
				RawLine:          line,
			})
		}
	}

	if opts.Direction == DirectionLocal {
		emitLine("using built-in pure-Go rsync delta engine (local)")
		res, err := rsync.SyncLocal(ctx, opts.LocalPath, opts.RemotePath, rsync.TransferOptions{
			DryRun:     opts.DryRun,
			Delete:     opts.DeleteExtraneous,
			OnLine:     emitLine,
			OnProgress: emitProg,
		})
		if err != nil {
			return logBuf.String(), err
		}
		emitLine(fmt.Sprintf("sent %d literal bytes (total %d bytes, %d files)", res.LiteralBytes, res.TotalBytes, res.FilesTransferred))
		return logBuf.String(), nil
	}

	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(opts.RemotePath)), "rsync://") {
		target, err := rsync.ParseTarget(opts.RemotePath)
		if err != nil {
			return "", err
		}
		if opts.SSHUser != "" && target.Username == "" {
			target.Username = opts.SSHUser
		}
		if opts.SSHPassword != "" && target.Password == "" {
			target.Password = opts.SSHPassword
		}
		cli := rsync.NewClient()
		tOpts := rsync.TransferOptions{
			Target:     target,
			LocalPath:  opts.LocalPath,
			DryRun:     opts.DryRun,
			Delete:     opts.DeleteExtraneous,
			OnLine:     emitLine,
			OnProgress: emitProg,
		}
		var res rsync.TransferResult
		if opts.Direction == DirectionPull {
			emitLine("using built-in pure-Go rsync daemon client (pull)")
			res, err = cli.Pull(ctx, tOpts)
		} else {
			emitLine("using built-in pure-Go rsync daemon client (push)")
			res, err = cli.Push(ctx, tOpts)
		}
		if err != nil {
			return logBuf.String(), err
		}
		emitLine(fmt.Sprintf("transferred %d literal bytes (total %d bytes, %d files)", res.LiteralBytes, res.TotalBytes, res.FilesTransferred))
		return logBuf.String(), nil
	}

	emitLine("using built-in pure-Go rsync SSH delta engine")
	res, err := rsync.SyncSSH(ctx, rsync.SSHSyncOptions{
		Push:             opts.Direction != DirectionPull,
		LocalPath:        opts.LocalPath,
		RemotePath:       opts.RemotePath,
		SSHHost:          opts.SSHHost,
		SSHPort:          opts.SSHPort,
		SSHUser:          opts.SSHUser,
		SSHPassword:      opts.SSHPassword,
		SSHKeyPath:       opts.SSHKeyPath,
		SSHAuthSock:      opts.SSHAuthSock,
		Checksum:         opts.Checksum,
		DryRun:           opts.DryRun,
		DeleteExtraneous: opts.DeleteExtraneous,
		Excludes:         opts.Excludes,
		OnLine:           emitLine,
		OnProgress:       emitProg,
	})
	if err != nil {
		return logBuf.String(), err
	}
	emitLine(fmt.Sprintf("transferred %d literal bytes (total %d bytes, %d files)", res.LiteralBytes, res.TotalBytes, res.FilesTransferred))
	return logBuf.String(), nil
}

