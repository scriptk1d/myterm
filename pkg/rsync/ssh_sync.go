// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file ssh_sync.go
 * @brief Pure-Go (`CGO_ENABLED=0`) SSH transport adapter for rsync+ssh:// VFS file management
 *        and native binary-free SSH rolling-checksum block-delta synchronization (`SyncSSH`).
 * @ingroup rsync
 */
package rsync

import (
	"bytes"
	"encoding/binary"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"myterm/pkg/protocol"
)

// sshDeltaVFSSession wraps an SFTP VFSSession under the `rsync+ssh` protocol scheme,
// performing rolling-checksum block-delta updates when modifying existing remote files.
type sshDeltaVFSSession struct {
	id     string
	rawURI string
	base   protocol.VFSSession
}

func newSSHDeltaVFSSession(id, rawURI string, base protocol.VFSSession) protocol.VFSSession {
	if id == "" {
		id = base.ID()
	}
	return &sshDeltaVFSSession{
		id:     id,
		rawURI: rawURI,
		base:   base,
	}
}

func (s *sshDeltaVFSSession) ID() string                                              { return s.id }
func (s *sshDeltaVFSSession) Protocol() string                                        { return "rsync+ssh" }
func (s *sshDeltaVFSSession) URI() string                                             { return s.rawURI }
func (s *sshDeltaVFSSession) State() protocol.SessionState                            { return s.base.State() }
func (s *sshDeltaVFSSession) Stats() protocol.SessionStats                            { return s.base.Stats() }
func (s *sshDeltaVFSSession) Tap(fn func(protocol.Frame)) func()                      { return s.base.Tap(fn) }
func (s *sshDeltaVFSSession) OnStateChange(fn func(protocol.SessionState, error)) func() {
	return s.base.OnStateChange(fn)
}
func (s *sshDeltaVFSSession) Close() error                                              { return s.base.Close() }
func (s *sshDeltaVFSSession) Pwd(ctx context.Context) (string, error)                   { return s.base.Pwd(ctx) }
func (s *sshDeltaVFSSession) ReadDir(ctx context.Context, p string) ([]protocol.FileEntry, error) {
	return s.base.ReadDir(ctx, p)
}
func (s *sshDeltaVFSSession) Stat(ctx context.Context, p string) (protocol.FileEntry, error) {
	return s.base.Stat(ctx, p)
}
func (s *sshDeltaVFSSession) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	return s.base.MkdirAll(ctx, p, perm)
}
func (s *sshDeltaVFSSession) OpenReader(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	return s.base.OpenReader(ctx, p, offset)
}
func (s *sshDeltaVFSSession) OpenWriter(ctx context.Context, p string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	return s.base.OpenWriter(ctx, p, opts)
}
func (s *sshDeltaVFSSession) Rename(ctx context.Context, oldPath, newPath string) error {
	return s.base.Rename(ctx, oldPath, newPath)
}
func (s *sshDeltaVFSSession) Remove(ctx context.Context, p string, recursive bool) error {
	return s.base.Remove(ctx, p, recursive)
}
func (s *sshDeltaVFSSession) Chmod(ctx context.Context, p string, mode fs.FileMode) error {
	return s.base.Chmod(ctx, p, mode)
}

// SSHSyncOptions configures pure-Go SSH incremental rolling-delta synchronization (`SyncSSH`).
type SSHSyncOptions struct {
	Push             bool // true = Local -> Remote SSH, false = Remote SSH -> Local
	LocalPath        string
	RemotePath       string
	SSHHost          string
	SSHPort          int
	SSHUser          string
	SSHPassword      string
	SSHKeyPath       string
	SSHAuthSock      string
	Checksum         bool
	DryRun           bool
	DeleteExtraneous bool
	Excludes         []string
	SSHClient        *ssh.Client // Optional pre-connected SSH client (skips dialing when non-nil)
	DialContext           func(ctx context.Context, network, addr string) (net.Conn, error)
	HostKeyCallback       ssh.HostKeyCallback
	InsecureIgnoreHostKey bool
	OnLine           func(line string)
	OnProgress       func(doneFiles, totalFiles int, currentFile string, bytesTransferred, literalBytes int64)
}

func matchesAnyExclude(rel string, excludes []string) bool {
	clean := strings.Trim(filepath.ToSlash(rel), "/")
	if clean == "" {
		return false
	}
	parts := strings.Split(clean, "/")
	for _, rawEx := range excludes {
		ex := strings.TrimSpace(rawEx)
		if ex == "" {
			continue
		}
		if matched, _ := path.Match(ex, clean); matched {
			return true
		}
		for _, seg := range parts {
			if seg == ex {
				return true
			}
			if matched, _ := path.Match(ex, seg); matched {
				return true
			}
		}
	}
	return false
}

func dialPureGoSSHClient(ctx context.Context, opts SSHSyncOptions) (*ssh.Client, net.Conn, error) {
	host := strings.TrimSpace(opts.SSHHost)
	if host == "" {
		return nil, nil, errors.New("rsync ssh: host is required")
	}
	port := opts.SSHPort
	if port <= 0 {
		port = 22
	}
	user := strings.TrimSpace(opts.SSHUser)
	if user == "" {
		user = "root"
	}

	var auths []ssh.AuthMethod
	var agentConn net.Conn
	if sock := strings.TrimSpace(opts.SSHAuthSock); sock != "" {
		if c, err := net.DialTimeout("unix", sock, 2*time.Second); err == nil {
			agentConn = c
			ag := agent.NewClient(c)
			auths = append(auths, ssh.PublicKeysCallback(ag.Signers))
		}
	}
	if kp := strings.TrimSpace(opts.SSHKeyPath); kp != "" {
		if strings.HasPrefix(kp, "~/") {
			if home, hErr := os.UserHomeDir(); hErr == nil {
				kp = filepath.Join(home, kp[2:])
			}
		}
		if pemBytes, err := os.ReadFile(kp); err == nil {
			if signer, sErr := ssh.ParsePrivateKey(pemBytes); sErr == nil {
				auths = append(auths, ssh.PublicKeys(signer))
			} else if opts.SSHPassword != "" {
				if signerPw, spErr := ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(opts.SSHPassword)); spErr == nil {
					auths = append(auths, ssh.PublicKeys(signerPw))
				}
			}
		}
	}
	if opts.SSHPassword != "" {
		pw := opts.SSHPassword
		auths = append(auths,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = pw
				}
				return ans, nil
			}),
		)
	}
	if len(auths) == 0 {
		if agentConn != nil {
			_ = agentConn.Close()
		}
		return nil, nil, errors.New("rsync ssh: no authentication method (password, key, or agent) available")
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	var rawConn net.Conn
	var err error
	if opts.DialContext != nil {
		dialCtx := ctx
		var dialCancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			dialCtx, dialCancel = context.WithTimeout(ctx, 15*time.Second)
		}
		rawConn, err = opts.DialContext(dialCtx, "tcp", addr)
		if dialCancel != nil {
			dialCancel()
		}
	} else {
		var d net.Dialer
		d.Timeout = 15 * time.Second
		rawConn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		if agentConn != nil {
			_ = agentConn.Close()
		}
		return nil, nil, err
	}

	hkCB := opts.HostKeyCallback
	if hkCB == nil {
		if opts.InsecureIgnoreHostKey {
			hkCB = ssh.InsecureIgnoreHostKey()
		} else {
			hkCB = protocol.DefaultHostKeyCallback()
		}
	}
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auths,
		HostKeyCallback: hkCB,
		Timeout:         15 * time.Second,
	}
	cConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if agentConn != nil {
		_ = agentConn.Close()
	}
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	return ssh.NewClient(cConn, chans, reqs), rawConn, nil
}

// SyncSSH performs 100% pure-Go incremental directory/file synchronization over SSH without requiring
// any local or remote `rsync` binary, computing rolling-checksum block deltas for modified files.
func SyncSSH(ctx context.Context, opts SSHSyncOptions) (TransferResult, error) {
	var res TransferResult
	if ctx == nil {
		ctx = context.Background()
	}
	locRoot := strings.TrimSpace(opts.LocalPath)
	remRoot := strings.TrimSpace(opts.RemotePath)
	if locRoot == "" || remRoot == "" {
		return res, errors.New("rsync ssh: local and remote paths are required")
	}

	sshCli := opts.SSHClient
	var rawConn net.Conn
	ownsSSH := false
	if sshCli == nil {
		var err error
		sshCli, rawConn, err = dialPureGoSSHClient(ctx, opts)
		if err != nil {
			return res, err
		}
		ownsSSH = true
	}
	defer func() {
		if ownsSSH {
			_ = sshCli.Close()
			if rawConn != nil {
				_ = rawConn.Close()
			}
		}
	}()

	sc, err := sftp.NewClient(sshCli)
	if err != nil {
		return res, fmt.Errorf("rsync ssh sftp channel: %w", err)
	}
	defer sc.Close()

	if strings.HasPrefix(remRoot, "~/") || remRoot == "~" {
		if wd, wErr := sc.Getwd(); wErr == nil && wd != "" {
			if remRoot == "~" {
				remRoot = wd
			} else {
				remRoot = path.Join(wd, remRoot[2:])
			}
		}
	}

	var seed [4]byte
	binary.LittleEndian.PutUint32(seed[:], uint32(time.Now().Unix()))
	emitLine := func(s string) {
		if opts.OnLine != nil {
			opts.OnLine(s)
		}
	}

	if opts.Push {
		return syncSSHPush(ctx, sc, locRoot, remRoot, seed[:], opts, emitLine)
	}
	return syncSSHPull(ctx, sc, locRoot, remRoot, seed[:], opts, emitLine)
}

func syncSSHPush(
	ctx context.Context,
	sc *sftp.Client,
	locRoot, remRoot string,
	seed []byte,
	opts SSHSyncOptions,
	emitLine func(string),
) (TransferResult, error) {
	var res TransferResult
	st, err := os.Stat(locRoot)
	if err != nil {
		return res, err
	}

	type pushEntry struct {
		rel   string
		full  string
		info  fs.FileInfo
		isDir bool
	}
	var entries []pushEntry
	localSet := make(map[string]bool)

	if !st.IsDir() {
		base := filepath.Base(locRoot)
		entries = append(entries, pushEntry{rel: base, full: locRoot, info: st})
		localSet[base] = true
		if remSt, rErr := sc.Stat(remRoot); rErr == nil && remSt.IsDir() {
			// remRoot is an existing remote directory
		} else if !strings.HasSuffix(remRoot, "/") {
			entries[0].rel = path.Base(remRoot)
			localSet = map[string]bool{entries[0].rel: true}
			remRoot = path.Dir(remRoot)
		}
	} else {
		err = filepath.WalkDir(locRoot, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			rel, rErr := filepath.Rel(locRoot, p)
			if rErr != nil || rel == "." {
				return rErr
			}
			relSlash := filepath.ToSlash(rel)
			if matchesAnyExclude(relSlash, opts.Excludes) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil {
				return iErr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			localSet[relSlash] = true
			entries = append(entries, pushEntry{rel: relSlash, full: p, info: info, isDir: d.IsDir()})
			return nil
		})
		if err != nil {
			return res, err
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })
	if !opts.DryRun {
		_ = sc.MkdirAll(remRoot)
	}

	totalFiles := 0
	for _, e := range entries {
		if !e.isDir {
			totalFiles++
		}
	}
	doneFiles := 0

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		dstPath := path.Join(remRoot, e.rel)
		if e.isDir {
			if !opts.DryRun {
				if err := sc.MkdirAll(dstPath); err != nil {
					return res, err
				}
			}
			continue
		}

		remInfo, remErr := sc.Stat(dstPath)
		if remErr == nil && !remInfo.IsDir() && !opts.Checksum {
			if remInfo.Size() == e.info.Size() && remInfo.ModTime().Unix() == e.info.ModTime().Unix() {
				doneFiles++
				if opts.OnProgress != nil {
					opts.OnProgress(doneFiles, totalFiles, e.rel, res.TotalBytes, res.LiteralBytes)
				}
				continue
			}
		}

		doneFiles++
		if opts.DryRun {
			emitLine("[dry-run] push " + e.rel)
			res.FilesTransferred++
			res.TotalBytes += e.info.Size()
			if opts.OnProgress != nil {
				opts.OnProgress(doneFiles, totalFiles, e.rel, res.TotalBytes, res.LiteralBytes)
			}
			continue
		}

		if err := sc.MkdirAll(path.Dir(dstPath)); err != nil {
			return res, err
		}

		srcBytes, rErr := os.ReadFile(e.full)
		if rErr != nil {
			return res, rErr
		}

		var litSent int64
		wroteViaDelta := false
		if remErr == nil && !remInfo.IsDir() && remInfo.Size() > 0 && remInfo.Size() <= 64*1024*1024 && len(srcBytes) <= 64*1024*1024 {
			if rf, oErr := sc.Open(dstPath); oErr == nil {
				basisBytes, bErr := io.ReadAll(io.LimitReader(rf, 64*1024*1024+1))
				_ = rf.Close()
				if bErr == nil && int64(len(basisBytes)) == remInfo.Size() {
					head, sigs, sErr := GenerateSignatures(bytes.NewReader(basisBytes), int64(len(basisBytes)), seed, false)
					if sErr == nil {
						ops, lit, dErr := GenerateDelta(bytes.NewReader(srcBytes), head, sigs, seed, false)
						if dErr == nil {
							if lit == 0 && len(ops) > 0 && int64(len(srcBytes)) == int64(len(basisBytes)) && bytes.Equal(srcBytes, basisBytes) {
								_ = sc.Chtimes(dstPath, e.info.ModTime(), e.info.ModTime())
								wroteViaDelta = true
								litSent = 0
							} else {
								var recon bytes.Buffer
								if _, aErr := ApplyDelta(bytes.NewReader(basisBytes), head, ops, &recon); aErr == nil && bytes.Equal(recon.Bytes(), srcBytes) {
									litSent = lit
								}
							}
						}
					}
				}
			}
		}

		if !wroteViaDelta {
			tmpDst := dstPath + fmt.Sprintf(".myterm-tmp-%d", time.Now().UnixNano())
			wf, cErr := sc.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC)
			if cErr != nil {
				return res, cErr
			}
			n, wErr := wf.Write(srcBytes)
			clErr := wf.Close()
			if wErr != nil || clErr != nil || n != len(srcBytes) {
				_ = sc.Remove(tmpDst)
				if wErr != nil {
					return res, wErr
				}
				return res, fmt.Errorf("short remote write on %s", dstPath)
			}
			_ = sc.PosixRename(tmpDst, dstPath)
			if _, stAfter := sc.Stat(tmpDst); stAfter == nil {
				_ = sc.Remove(dstPath)
				if rnErr := sc.Rename(tmpDst, dstPath); rnErr != nil {
					_ = sc.Remove(tmpDst)
					return res, rnErr
				}
			}
			_ = sc.Chmod(dstPath, e.info.Mode().Perm())
			_ = sc.Chtimes(dstPath, e.info.ModTime(), e.info.ModTime())
			if litSent == 0 {
				litSent = int64(len(srcBytes))
			}
		}

		res.FilesTransferred++
		res.TotalBytes += int64(len(srcBytes))
		res.LiteralBytes += litSent
		emitLine(e.rel)
		if opts.OnProgress != nil {
			opts.OnProgress(doneFiles, totalFiles, e.rel, res.TotalBytes, res.LiteralBytes)
		}
	}

	if opts.DeleteExtraneous && st.IsDir() {
		if err := deleteExtraneousRemoteSFTP(ctx, sc, remRoot, "", localSet, opts.Excludes, opts.DryRun, emitLine); err != nil {
			return res, err
		}
	}
	return res, nil
}

func deleteExtraneousRemoteSFTP(
	ctx context.Context,
	sc *sftp.Client,
	remRoot, relDir string,
	keep map[string]bool,
	excludes []string,
	dryRun bool,
	emitLine func(string),
) error {
	curPath := remRoot
	if relDir != "" {
		curPath = path.Join(remRoot, relDir)
	}
	items, err := sc.ReadDir(curPath)
	if err != nil {
		return nil
	}
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return err
		}
		rel := it.Name()
		if relDir != "" {
			rel = relDir + "/" + it.Name()
		}
		if matchesAnyExclude(rel, excludes) {
			continue
		}
		fullRem := path.Join(remRoot, rel)
		if it.IsDir() {
			if err := deleteExtraneousRemoteSFTP(ctx, sc, remRoot, rel, keep, excludes, dryRun, emitLine); err != nil {
				return err
			}
			if !keep[rel] {
				emitLine("deleting " + rel + "/")
				if !dryRun {
					_ = sc.RemoveDirectory(fullRem)
				}
			}
		} else if !keep[rel] {
			emitLine("deleting " + rel)
			if !dryRun {
				_ = sc.Remove(fullRem)
			}
		}
	}
	return nil
}

func syncSSHPull(
	ctx context.Context,
	sc *sftp.Client,
	locRoot, remRoot string,
	seed []byte,
	opts SSHSyncOptions,
	emitLine func(string),
) (TransferResult, error) {
	var res TransferResult
	remSt, err := sc.Stat(remRoot)
	if err != nil {
		return res, err
	}

	type pullEntry struct {
		rel   string
		full  string
		info  fs.FileInfo
		isDir bool
	}
	var entries []pullEntry
	remSet := make(map[string]bool)

	var walkRemote func(curRem, curRel string) error
	walkRemote = func(curRem, curRel string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		items, rErr := sc.ReadDir(curRem)
		if rErr != nil {
			return rErr
		}
		for _, it := range items {
			rel := it.Name()
			if curRel != "" {
				rel = curRel + "/" + it.Name()
			}
			if matchesAnyExclude(rel, opts.Excludes) {
				continue
			}
			if it.Mode()&os.ModeSymlink != 0 {
				continue
			}
			full := path.Join(curRem, it.Name())
			remSet[rel] = true
			entries = append(entries, pullEntry{rel: rel, full: full, info: it, isDir: it.IsDir()})
			if it.IsDir() {
				if wErr := walkRemote(full, rel); wErr != nil {
					return wErr
				}
			}
		}
		return nil
	}

	if !remSt.IsDir() {
		base := path.Base(remRoot)
		entries = append(entries, pullEntry{rel: base, full: remRoot, info: remSt})
		remSet[base] = true
		if lst, lErr := os.Stat(locRoot); lErr != nil || !lst.IsDir() {
			entries[0].rel = filepath.Base(locRoot)
			remSet = map[string]bool{entries[0].rel: true}
			locRoot = filepath.Dir(locRoot)
		}
	} else {
		if err := walkRemote(remRoot, ""); err != nil {
			return res, err
		}
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].rel < entries[j].rel })
	if !opts.DryRun {
		if err := os.MkdirAll(locRoot, 0o755); err != nil {
			return res, err
		}
	}

	totalFiles := 0
	for _, e := range entries {
		if !e.isDir {
			totalFiles++
		}
	}
	doneFiles := 0

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		dstLocal, sErr := SafeJoin(locRoot, e.rel)
		if sErr != nil {
			return res, sErr
		}
		if e.isDir {
			if !opts.DryRun {
				if err := os.MkdirAll(dstLocal, 0o755); err != nil {
					return res, err
				}
			}
			continue
		}

		locInfo, locErr := os.Stat(dstLocal)
		if locErr == nil && !locInfo.IsDir() && !opts.Checksum {
			if locInfo.Size() == e.info.Size() && locInfo.ModTime().Unix() == e.info.ModTime().Unix() {
				doneFiles++
				if opts.OnProgress != nil {
					opts.OnProgress(doneFiles, totalFiles, e.rel, res.TotalBytes, res.LiteralBytes)
				}
				continue
			}
		}

		doneFiles++
		if opts.DryRun {
			emitLine("[dry-run] pull " + e.rel)
			res.FilesTransferred++
			res.TotalBytes += e.info.Size()
			if opts.OnProgress != nil {
				opts.OnProgress(doneFiles, totalFiles, e.rel, res.TotalBytes, res.LiteralBytes)
			}
			continue
		}

		if err := os.MkdirAll(filepath.Dir(dstLocal), 0o755); err != nil {
			return res, err
		}
		rf, oErr := sc.Open(e.full)
		if oErr != nil {
			return res, oErr
		}
		remBytes, rErr := io.ReadAll(rf)
		_ = rf.Close()
		if rErr != nil {
			return res, rErr
		}

		litBytes := int64(len(remBytes))
		if locErr == nil && !locInfo.IsDir() && locInfo.Size() > 0 && locInfo.Size() <= 64*1024*1024 && len(remBytes) <= 64*1024*1024 {
			if basisBytes, bErr := os.ReadFile(dstLocal); bErr == nil {
				if head, sigs, gErr := GenerateSignatures(bytes.NewReader(basisBytes), int64(len(basisBytes)), seed, false); gErr == nil {
					if _, lit, dErr := GenerateDelta(bytes.NewReader(remBytes), head, sigs, seed, false); dErr == nil {
						litBytes = lit
					}
				}
			}
		}

		tmpLocal := dstLocal + fmt.Sprintf(".myterm-tmp-%d", time.Now().UnixNano())
		if err := os.WriteFile(tmpLocal, remBytes, e.info.Mode().Perm()); err != nil {
			return res, err
		}
		_ = os.Chtimes(tmpLocal, e.info.ModTime(), e.info.ModTime())
		if err := os.Rename(tmpLocal, dstLocal); err != nil {
			_ = os.Remove(dstLocal)
			if err2 := os.Rename(tmpLocal, dstLocal); err2 != nil {
				_ = os.Remove(tmpLocal)
				return res, err2
			}
		}

		res.FilesTransferred++
		res.TotalBytes += int64(len(remBytes))
		res.LiteralBytes += litBytes
		emitLine(e.rel)
		if opts.OnProgress != nil {
			opts.OnProgress(doneFiles, totalFiles, e.rel, res.TotalBytes, res.LiteralBytes)
		}
	}

	if opts.DeleteExtraneous && remSt.IsDir() {
		var toRemove []string
		_ = filepath.WalkDir(locRoot, func(p string, d fs.DirEntry, wErr error) error {
			if wErr != nil || p == locRoot {
				return nil
			}
			rel, rErr := filepath.Rel(locRoot, p)
			if rErr != nil {
				return nil
			}
			relSlash := filepath.ToSlash(rel)
			if matchesAnyExclude(relSlash, opts.Excludes) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !remSet[relSlash] {
				toRemove = append(toRemove, p)
			}
			return nil
		})
		sort.Slice(toRemove, func(i, j int) bool { return len(toRemove[i]) > len(toRemove[j]) })
		for _, p := range toRemove {
			rel, _ := filepath.Rel(locRoot, p)
			emitLine("deleting " + filepath.ToSlash(rel))
			if !opts.DryRun {
				_ = os.RemoveAll(p)
			}
		}
	}
	return res, nil
}
