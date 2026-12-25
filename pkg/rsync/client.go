// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file client.go
 * @brief Pure-Go Rsync v27 client supporting @RSYNCD: TCP daemon (#list, AUTHREQD, Pull/Push delta sync), local-to-local delta sync, and SSH StreamExec transport.
 * @ingroup rsync
 */
package rsync

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// ModuleInfo describes a module returned by an rsync daemon #list query.
type ModuleInfo struct {
	Name    string
	Comment string
}

// Target specifies a parsed rsync://host[:port]/module/path destination.
type Target struct {
	Host     string
	Port     string
	Module   string
	Path     string
	Username string
	Password string
}

// ParseTarget parses an rsync:// URL into a Target struct.
func ParseTarget(raw string) (Target, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return Target{}, err
	}
	if u.Scheme != "rsync" && u.Scheme != "rsync+ssh" {
		return Target{}, fmt.Errorf("rsync: unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "rsync+ssh" {
			port = "22"
		} else {
			port = "873"
		}
	}
	trimmed := strings.TrimPrefix(path.Clean("/"+u.Path), "/")
	var mod, sub string
	if trimmed != "" {
		parts := strings.SplitN(trimmed, "/", 2)
		mod = parts[0]
		if len(parts) == 2 {
			sub = parts[1]
		}
	}
	var user, pw string
	if u.User != nil {
		user = u.User.Username()
		pw, _ = u.User.Password()
	}
	return Target{
		Host:     host,
		Port:     port,
		Module:   mod,
		Path:     sub,
		Username: user,
		Password: pw,
	}, nil
}

// Addr returns host:port for TCP dialing.
func (t Target) Addr() string {
	p := t.Port
	if p == "" {
		p = "873"
	}
	return net.JoinHostPort(t.Host, p)
}

// TransferOptions controls Pull, Push, and SyncLocal executions.
type TransferOptions struct {
	Target     Target
	LocalPath  string
	DryRun     bool
	Delete     bool
	OnLine     func(line string)
	OnProgress func(doneFiles, totalFiles int, currentFile string, bytesTransferred, literalBytes int64)
}

// TransferResult summarizes a completed rsync operation.
type TransferResult struct {
	FilesTransferred int
	TotalBytes       int64
	LiteralBytes     int64
}

// Client connects to pure-Go or native Rsync v27 daemons.
type Client struct {
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewClient constructs a default Client.
func NewClient() *Client {
	return &Client{}
}

func (c *Client) dial(ctx context.Context, addr string) (net.Conn, error) {
	if c != nil && c.DialContext != nil {
		return c.DialContext(ctx, "tcp", addr)
	}
	var d net.Dialer
	d.Timeout = 10 * time.Second
	return d.DialContext(ctx, "tcp", addr)
}

func (c *Client) handshake(ctx context.Context, t Target, args []string) (net.Conn, *bufio.Reader, error) {
	conn, err := c.dial(ctx, t.Addr())
	if err != nil {
		return nil, nil, err
	}
	br := bufio.NewReaderSize(conn, 65536)

	greet, err := ReadLine(br)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if !strings.HasPrefix(greet, "@RSYNCD:") {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("rsync: unexpected server greeting %q", greet)
	}

	if _, err := fmt.Fprintf(conn, "@RSYNCD: %d.0\n", ProtocolVersion); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}

	mod := t.Module
	if mod == "" {
		mod = "#list"
	}
	if _, err := fmt.Fprintf(conn, "%s\n", mod); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	if mod == "#list" {
		return conn, br, nil
	}

	for {
		line, err := ReadLine(br)
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		if strings.HasPrefix(line, "@ERROR:") {
			_ = conn.Close()
			return nil, nil, errors.New(strings.TrimSpace(strings.TrimPrefix(line, "@ERROR:")))
		}
		if strings.HasPrefix(line, "@RSYNCD: AUTHREQD ") {
			challenge := strings.TrimSpace(strings.TrimPrefix(line, "@RSYNCD: AUTHREQD "))
			user := t.Username
			if user == "" {
				user = "anonymous"
			}
			digest := ComputeDaemonAuthResponse(t.Password, challenge, false)
			if _, err := fmt.Fprintf(conn, "%s %s\n", user, digest); err != nil {
				_ = conn.Close()
				return nil, nil, err
			}
			continue
		}
		if line == "@RSYNCD: OK" {
			break
		}
		if line == "@RSYNCD: EXIT" {
			_ = conn.Close()
			return nil, nil, errors.New("rsync: server closed session")
		}
	}

	for _, a := range args {
		if _, err := fmt.Fprintf(conn, "%s\n", a); err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
	}
	if _, err := io.WriteString(conn, "\n"); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, br, nil
}

// ListModules queries an rsync daemon with #list.
func (c *Client) ListModules(ctx context.Context, addr string) ([]ModuleInfo, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
		port = "873"
	}
	conn, br, err := c.handshake(ctx, Target{Host: host, Port: port, Module: "#list"}, nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	var out []ModuleInfo
	for {
		line, err := ReadLine(br)
		if err != nil {
			break
		}
		if line == "@RSYNCD: EXIT" || line == "" {
			if line == "@RSYNCD: EXIT" {
				break
			}
			continue
		}
		if strings.HasPrefix(line, "@ERROR:") {
			return nil, errors.New(strings.TrimSpace(strings.TrimPrefix(line, "@ERROR:")))
		}
		parts := strings.SplitN(line, "\t", 2)
		mi := ModuleInfo{Name: strings.TrimSpace(parts[0])}
		if len(parts) == 2 {
			mi.Comment = strings.TrimSpace(parts[1])
		}
		if mi.Name != "" {
			out = append(out, mi)
		}
	}
	return out, nil
}

// ListDir returns non-recursive file entries for target.
func (c *Client) ListDir(ctx context.Context, t Target) ([]FileItem, error) {
	remPath := t.Module
	if t.Path != "" && t.Path != "." {
		remPath = path.Join(t.Module, t.Path)
	}
	args := []string{"--server", "--sender", "--list-only", "-logDtpr", ".", remPath}
	conn, br, err := c.handshake(ctx, t, args)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if _, err := ReadInt32(br); err != nil {
		return nil, err
	}
	var srvErr string
	muxR := NewMuxReader(br, func(tag byte, text string) {
		if tag == MsgError {
			srvErr = text
		}
	})
	items, err := ReadFileList(muxR)
	if err != nil {
		if srvErr != "" {
			return nil, errors.New(srvErr)
		}
		return nil, err
	}
	return items, nil
}

// Pull downloads a file or directory from the daemon into opts.LocalPath using block-delta sync.
func (c *Client) Pull(ctx context.Context, opts TransferOptions) (TransferResult, error) {
	remPath := opts.Target.Module
	if opts.Target.Path != "" && opts.Target.Path != "." {
		remPath = path.Join(opts.Target.Module, opts.Target.Path)
	}
	args := []string{"--server", "--sender", "-logDtpr", ".", remPath}
	conn, br, err := c.handshake(ctx, opts.Target, args)
	if err != nil {
		return TransferResult{}, err
	}
	defer conn.Close()

	seedVal, err := ReadInt32(br)
	if err != nil {
		return TransferResult{}, err
	}
	var seed [4]byte
	binary.LittleEndian.PutUint32(seed[:], uint32(seedVal))

	var srvErr string
	muxR := NewMuxReader(br, func(tag byte, text string) {
		if tag == MsgError {
			srvErr = text
		}
		if opts.OnLine != nil && text != "" {
			opts.OnLine(text)
		}
	})
	muxW := NewMuxWriter(conn)

	items, err := ReadFileList(muxR)
	if err != nil {
		if srvErr != "" {
			return TransferResult{}, errors.New(srvErr)
		}
		return TransferResult{}, err
	}

	var res TransferResult
	if err := os.MkdirAll(opts.LocalPath, 0o755); err != nil {
		return res, err
	}
	for _, it := range items {
		if it.IsDir {
			dst, jErr := SafeJoin(opts.LocalPath, it.Path)
			if jErr != nil {
				return res, jErr
			}
			if !opts.DryRun {
				_ = os.MkdirAll(dst, 0o755)
			}
		}
	}

	totalFiles := 0
	for _, it := range items {
		if !it.IsDir {
			totalFiles++
		}
	}
	doneFiles := 0
	for idx, it := range items {
		if it.IsDir {
			continue
		}
		if err := ctx.Err(); err != nil {
			return res, err
		}
		dst, jErr := SafeJoin(opts.LocalPath, it.Path)
		if jErr != nil {
			return res, jErr
		}
		if opts.DryRun {
			doneFiles++
			if opts.OnLine != nil {
				opts.OnLine("would pull " + it.Path)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return res, err
		}
		var head SumHead
		var sigs []BlockSig
		var basis *os.File
		if st, sErr := os.Stat(dst); sErr == nil && !st.IsDir() {
			if bf, oErr := os.Open(dst); oErr == nil {
				basis = bf
				head, sigs, _ = GenerateSignatures(bf, st.Size(), seed[:], false)
			}
		}
		if err := WriteInt32(muxW, int32(idx)); err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return res, err
		}
		if err := writeSignaturesWire(muxW, head, sigs); err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return res, err
		}
		if _, err := ReadInt32(muxR); err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			if srvErr != "" {
				return res, errors.New(srvErr)
			}
			return res, err
		}
		ops, litBytes, err := ReadDeltaStream(muxR)
		if err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return res, err
		}
		tmpFile, err := os.CreateTemp(filepath.Dir(dst), ".myterm-rsync-*")
		if err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return res, err
		}
		tmpPath := tmpFile.Name()
		written, aErr := ApplyDelta(basis, head, ops, tmpFile)
		if basis != nil {
			_ = basis.Close()
		}
		_ = tmpFile.Close()
		if aErr != nil {
			_ = os.Remove(tmpPath)
			return res, aErr
		}
		if err := os.Rename(tmpPath, dst); err != nil {
			_ = os.Remove(tmpPath)
			return res, err
		}
		if !it.ModTime.IsZero() {
			_ = os.Chtimes(dst, it.ModTime, it.ModTime)
		}
		doneFiles++
		res.FilesTransferred++
		res.TotalBytes += written
		res.LiteralBytes += litBytes
		if opts.OnLine != nil {
			opts.OnLine(it.Path)
		}
		if opts.OnProgress != nil {
			opts.OnProgress(doneFiles, totalFiles, it.Path, res.TotalBytes, res.LiteralBytes)
		}
	}
	_ = WriteInt32(muxW, -1)
	return res, nil
}

// Push uploads a local file or directory to a writable daemon module using block-delta sync.
func (c *Client) Push(ctx context.Context, opts TransferOptions) (TransferResult, error) {
	remPath := opts.Target.Module
	if opts.Target.Path != "" && opts.Target.Path != "." {
		remPath = path.Join(opts.Target.Module, opts.Target.Path)
	}
	args := []string{"--server", "-logDtpr", ".", remPath}
	conn, br, err := c.handshake(ctx, opts.Target, args)
	if err != nil {
		return TransferResult{}, err
	}
	defer conn.Close()

	seedVal, err := ReadInt32(br)
	if err != nil {
		return TransferResult{}, err
	}
	var seed [4]byte
	binary.LittleEndian.PutUint32(seed[:], uint32(seedVal))

	var srvErr string
	muxR := NewMuxReader(br, func(tag byte, text string) {
		if tag == MsgError {
			srvErr = text
		}
		if opts.OnLine != nil && text != "" {
			opts.OnLine(text)
		}
	})
	muxW := NewMuxWriter(conn)

	items, baseDir, err := walkLocalItems(ctx, opts.LocalPath)
	if err != nil {
		return TransferResult{}, err
	}
	if err := WriteFileList(muxW, items); err != nil {
		return TransferResult{}, err
	}

	var res TransferResult
	totalFiles := 0
	for _, it := range items {
		if !it.IsDir {
			totalFiles++
		}
	}
	doneFiles := 0
	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		idx, err := ReadInt32(muxR)
		if err != nil {
			if srvErr != "" {
				return res, errors.New(srvErr)
			}
			return res, err
		}
		if idx < 0 {
			break
		}
		if int(idx) >= len(items) {
			return res, errors.New("rsync: server requested out-of-range file index")
		}
		it := items[idx]
		head, sigs, err := readSignaturesWire(muxR)
		if err != nil {
			return res, err
		}
		full := filepath.Join(baseDir, filepath.FromSlash(it.Path))
		f, err := os.Open(full)
		if err != nil {
			return res, err
		}
		ops, litBytes, dErr := GenerateDelta(f, head, sigs, seed[:], false)
		_ = f.Close()
		if dErr != nil {
			return res, dErr
		}
		if err := WriteInt32(muxW, idx); err != nil {
			return res, err
		}
		if err := WriteDeltaStream(muxW, ops); err != nil {
			return res, err
		}
		doneFiles++
		res.FilesTransferred++
		res.TotalBytes += it.Size
		res.LiteralBytes += litBytes
		if opts.OnLine != nil {
			opts.OnLine(it.Path)
		}
		if opts.OnProgress != nil {
			opts.OnProgress(doneFiles, totalFiles, it.Path, res.TotalBytes, res.LiteralBytes)
		}
	}
	return res, nil
}

// VFSOp sends a lightweight VFS metadata command (mkdir, remove, rename) to a pure-Go rsync daemon.
func (c *Client) VFSOp(ctx context.Context, t Target, op, arg string) error {
	remPath := t.Module
	if t.Path != "" && t.Path != "." {
		remPath = path.Join(t.Module, t.Path)
	}
	args := []string{"--server", "--myterm-vfs=" + op, ".", remPath}
	conn, br, err := c.handshake(ctx, t, args)
	if err != nil {
		return err
	}
	defer conn.Close()
	if arg != "" {
		if _, err := fmt.Fprintf(conn, "%s\n", arg); err != nil {
			return err
		}
	}
	resp, err := ReadLine(br)
	if err != nil {
		return err
	}
	if strings.HasPrefix(resp, "@ERROR:") {
		return errors.New(strings.TrimSpace(strings.TrimPrefix(resp, "@ERROR:")))
	}
	return nil
}

// SyncLocal performs a pure-Go block-delta sync between two local paths (used when local rsync binary is missing).
func SyncLocal(ctx context.Context, srcPath, dstPath string, opts TransferOptions) (TransferResult, error) {
	items, baseDir, err := walkLocalItems(ctx, srcPath)
	if err != nil {
		return TransferResult{}, err
	}
	if !opts.DryRun {
		if err := os.MkdirAll(dstPath, 0o755); err != nil {
			return TransferResult{}, err
		}
	}
	seed := []byte{0x4c, 0x4f, 0x43, 0x4c}
	var res TransferResult
	totalFiles := 0
	for _, it := range items {
		if !it.IsDir {
			totalFiles++
		}
	}
	doneFiles := 0
	for _, it := range items {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		dst, jErr := SafeJoin(dstPath, it.Path)
		if jErr != nil {
			return res, jErr
		}
		if it.IsDir {
			if !opts.DryRun {
				_ = os.MkdirAll(dst, 0o755)
			}
			continue
		}
		if opts.DryRun {
			doneFiles++
			if opts.OnLine != nil {
				opts.OnLine("would sync " + it.Path)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return res, err
		}
		src := filepath.Join(baseDir, filepath.FromSlash(it.Path))
		var head SumHead
		var sigs []BlockSig
		var basis *os.File
		if st, sErr := os.Stat(dst); sErr == nil && !st.IsDir() {
			if bf, oErr := os.Open(dst); oErr == nil {
				basis = bf
				head, sigs, _ = GenerateSignatures(bf, st.Size(), seed, false)
			}
		}
		sf, err := os.Open(src)
		if err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return res, err
		}
		ops, litBytes, dErr := GenerateDelta(sf, head, sigs, seed, false)
		_ = sf.Close()
		if dErr != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return res, dErr
		}
		tmpFile, tErr := os.CreateTemp(filepath.Dir(dst), ".myterm-rsync-*")
		if tErr != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return res, tErr
		}
		tmpPath := tmpFile.Name()
		written, aErr := ApplyDelta(basis, head, ops, tmpFile)
		if basis != nil {
			_ = basis.Close()
		}
		_ = tmpFile.Close()
		if aErr != nil {
			_ = os.Remove(tmpPath)
			return res, aErr
		}
		if err := os.Rename(tmpPath, dst); err != nil {
			_ = os.Remove(tmpPath)
			return res, err
		}
		if !it.ModTime.IsZero() {
			_ = os.Chtimes(dst, it.ModTime, it.ModTime)
		}
		doneFiles++
		res.FilesTransferred++
		res.TotalBytes += written
		res.LiteralBytes += litBytes
		if opts.OnLine != nil {
			opts.OnLine(it.Path)
		}
		if opts.OnProgress != nil {
			opts.OnProgress(doneFiles, totalFiles, it.Path, res.TotalBytes, res.LiteralBytes)
		}
	}
	if opts.Delete {
		keep := make(map[string]bool, len(items))
		for _, it := range items {
			keep[it.Path] = true
		}
		if dstItems, _, dWalkErr := walkLocalItems(ctx, dstPath); dWalkErr == nil {
			for i := len(dstItems) - 1; i >= 0; i-- {
				if err := ctx.Err(); err != nil {
					return res, err
				}
				di := dstItems[i]
				if di.Path == "" || di.Path == "." || keep[di.Path] {
					continue
				}
				if opts.DryRun {
					if opts.OnLine != nil {
						opts.OnLine("deleting " + di.Path)
					}
					continue
				}
				if fullDst, jErr := SafeJoin(dstPath, di.Path); jErr == nil {
					_ = os.RemoveAll(fullDst)
					if opts.OnLine != nil {
						opts.OnLine("deleting " + di.Path)
					}
				}
			}
		}
	}
	return res, nil
}

func walkLocalItems(ctx context.Context, localPath string) ([]FileItem, string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
	}
	st, err := os.Stat(localPath)
	if err != nil {
		return nil, "", err
	}
	if !st.IsDir() {
		return []FileItem{{
			Path:    filepath.Base(localPath),
			Size:    st.Size(),
			Mode:    fileModeToUnix(st.Mode()),
			ModTime: st.ModTime(),
		}}, filepath.Dir(localPath), nil
	}
	var items []FileItem
	err = filepath.WalkDir(localPath, func(p string, d fs.DirEntry, wErr error) error {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if wErr != nil {
			return wErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, rErr := filepath.Rel(localPath, p)
		if rErr != nil {
			return rErr
		}
		if rel == "." {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil {
			return nil
		}
		items = append(items, FileItem{
			Path:    filepath.ToSlash(rel),
			Size:    info.Size(),
			Mode:    fileModeToUnix(info.Mode()),
			ModTime: info.ModTime(),
			IsDir:   d.IsDir(),
		})
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	SortFileItems(items)
	return items, localPath, nil
}
