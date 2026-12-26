// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file vfs.go
 * @brief protocol.VFSSession and protocol.Driver implementation for rsync:// daemon and rsync+ssh:// endpoints,
 *        including virtual root module browsing (#list) and block-delta file reads/writes.
 * @ingroup rsync
 */
package rsync

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/protocol"
)

type ephemeralCredEntry struct {
	password  string
	expiresAt time.Time
}

var (
	ephemeralCredMu  sync.Mutex
	ephemeralCredMap = make(map[string]ephemeralCredEntry)
)

// RegisterEphemeralPassword registers a short-lived in-memory password reference (60s TTL, consumed on Open)
// so internal VFS openers never embed plaintext passwords inside `rsync://` or `rsync+ssh://` URI strings.
func RegisterEphemeralPassword(pw string) string {
	if pw == "" {
		return ""
	}
	var rnd [16]byte
	_, _ = rand.Read(rnd[:])
	id := hex.EncodeToString(rnd[:])
	now := time.Now()
	ephemeralCredMu.Lock()
	for k, v := range ephemeralCredMap {
		if now.After(v.expiresAt) {
			delete(ephemeralCredMap, k)
		}
	}
	ephemeralCredMap[id] = ephemeralCredEntry{
		password:  pw,
		expiresAt: now.Add(60 * time.Second),
	}
	ephemeralCredMu.Unlock()
	return id
}

func consumeEphemeralPassword(id string) (string, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return "", false
	}
	ephemeralCredMu.Lock()
	ent, ok := ephemeralCredMap[id]
	delete(ephemeralCredMap, id)
	ephemeralCredMu.Unlock()
	if !ok || time.Now().After(ent.expiresAt) {
		return "", false
	}
	return ent.password, true
}

func resolveAndStripCredRefURI(rawURI string) (cleanURI string, password string, hasPassword bool) {
	u, err := url.Parse(rawURI)
	if err != nil || u.RawQuery == "" {
		return rawURI, "", false
	}
	q := u.Query()
	ref := q.Get("cred_ref")
	if ref == "" {
		return rawURI, "", false
	}
	q.Del("cred_ref")
	u.RawQuery = q.Encode()
	pw, ok := consumeEphemeralPassword(ref)
	return u.String(), pw, ok
}

// WriteOptsDefault returns default overwrite WriteOptions for convenience.
func WriteOptsDefault() protocol.WriteOptions {
	return protocol.WriteOptions{Perm: 0o644, Overwrite: true}
}

// Driver implements protocol.Driver for both `rsync://` (daemon TCP) and `rsync+ssh://` (SSH transport) URIs.
type Driver struct {
	Client *Client
}

// NewDriver returns a protocol.Driver supporting `rsync://` and `rsync+ssh://` VFS & delta-transfer sessions.
func NewDriver() *Driver {
	return &Driver{Client: NewClient()}
}

func (d *Driver) Meta() protocol.DriverMeta {
	return protocol.DriverMeta{
		Name:         "rsync",
		DisplayName:  "Rsync (Pure-Go Rolling-Delta File Sync & VFS)",
		Category:     "File System",
		Description:  "100% pure-Go Rsync daemon (rsync://) and SSH (rsync+ssh://) file management & rolling-checksum block-delta transfer protocol.",
		Schemes:      []string{"rsync", "rsync+ssh"},
		Capabilities: protocol.CapVFS,
	}
}

func (d *Driver) Schema() protocol.ConfigSchema {
	return protocol.ConfigSchema{
		Title: "Rsync File System & Incremental Delta Connection",
		Fields: []protocol.FieldSpec{
			{
				Key:         "scheme",
				Label:       "Transport Mode (rsync or rsync+ssh)",
				Group:       "Basic",
				Placeholder: "rsync or rsync+ssh",
				Type:        protocol.FieldString,
				Default:     "rsync",
			},
			{
				Key:         "host",
				Label:       "Server Host / IP",
				Group:       "Basic",
				Placeholder: "192.168.1.10",
				Type:        protocol.FieldString,
			},
			{
				Key:     "port",
				Label:   "Port (873 for rsync://, 22 for rsync+ssh://)",
				Group:   "Basic",
				Type:    protocol.FieldInt,
				Default: 873,
			},
			{
				Key:         "path",
				Label:       "Module / Remote Directory (e.g. /share or /var/www)",
				Group:       "Basic",
				Placeholder: "/share",
				Type:        protocol.FieldString,
				Default:     "/",
			},
			{
				Key:         "user",
				Label:       "Username (Optional for daemon, SSH user for rsync+ssh)",
				Group:       "Authentication",
				Placeholder: "anonymous or root",
				Type:        protocol.FieldString,
			},
			{
				Key:   "password",
				Label: "Password",
				Group: "Authentication",
				Type:  protocol.FieldSecret,
			},
			{
				Key:         "key_path",
				Label:       "SSH Private Key Path (for rsync+ssh://)",
				Group:       "Authentication",
				Placeholder: "~/.ssh/id_ed25519",
				Type:        protocol.FieldString,
			},
		},
	}
}

func (d *Driver) Open(ctx context.Context, req protocol.OpenRequest) (protocol.Session, error) {
	rawURI, ephPW, hasEphPW := resolveAndStripCredRefURI(strings.TrimSpace(req.URI))
	scheme := "rsync"
	if parsedU, err := url.Parse(rawURI); err == nil && parsedU.Scheme != "" {
		scheme = strings.ToLower(parsedU.Scheme)
	} else if cfgScheme := strings.ToLower(strings.TrimSpace(req.Config.String("scheme"))); cfgScheme != "" {
		scheme = cfgScheme
	}

	if scheme == "rsync+ssh" {
		sftpReq := req
		sftpReq.URI = rawURI
		if strings.HasPrefix(strings.ToLower(sftpReq.URI), "rsync+ssh://") {
			sftpReq.URI = "sftp://" + sftpReq.URI[len("rsync+ssh://"):]
		}
		if hasEphPW {
			clonedCfg := make(protocol.ConfigMap, len(sftpReq.Config)+1)
			for k, v := range sftpReq.Config {
				clonedCfg[k] = v
			}
			clonedCfg["password"] = ephPW
			sftpReq.Config = clonedCfg
		}
		baseSess, err := protocol.NewSFTPDriver().Open(ctx, sftpReq)
		if err != nil {
			return nil, fmt.Errorf("rsync+ssh init: %w", err)
		}
		vfsBase, ok := baseSess.(protocol.VFSSession)
		if !ok {
			_ = baseSess.Close()
			return nil, fmt.Errorf("rsync+ssh: underlying session does not implement VFSSession")
		}
		return newSSHDeltaVFSSession(req.SessionID, rawURI, vfsBase), nil
	}

	// Build canonical rsync:// URI if config fields were supplied via Connection Dialog
	if rawURI == "" || !strings.Contains(rawURI, "://") {
		host := strings.TrimSpace(req.Config.String("host"))
		if host == "" {
			return nil, protocol.ErrNoTargetAddress
		}
		port := req.Config.Int("port")
		if port <= 0 {
			port = 873
		}
		p := strings.TrimSpace(req.Config.String("path"))
		if p == "" {
			p = "/"
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		u := &url.URL{
			Scheme: "rsync",
			Host:   net.JoinHostPort(host, strconv.Itoa(port)),
			Path:   p,
		}
		user := strings.TrimSpace(req.Config.String("user"))
		pw := req.Config.String("password")
		if user != "" || pw != "" {
			u.User = url.UserPassword(user, pw)
		}
		rawURI = u.String()
	}

	cli := d.Client
	if cli == nil {
		cli = NewClient()
	}
	if req.Transport != nil {
		baseCli := *cli
		baseCli.DialContext = req.Transport.DialContext
		cli = &baseCli
	}
	sess, err := NewVFSSession(rawURI, cli)
	if err != nil {
		return nil, err
	}
	if hasEphPW && sess.target.Password == "" {
		sess.target.Password = ephPW
	}
	if req.SessionID != "" {
		sess.id = req.SessionID
	}
	// Verify reachability on Open so bad hosts/credentials surface immediately!
	if sess.rootMode {
		if _, err := sess.client.ListModules(ctx, sess.target.Addr()); err != nil {
			return nil, err
		}
	} else {
		if _, err := sess.client.ListDir(ctx, sess.target); err != nil {
			return nil, err
		}
	}
	return sess, nil
}

// VFSSession implements protocol.VFSSession over a pure-Go Rsync v27 daemon connection.
// When opened without a module in the URI (`rsync://host:port/`), `rootMode` is active so `/`
// lists all exported daemon modules (`#list`) and `/<module>/<subpath>` routes into `<module>`.
type VFSSession struct {
	id       string
	rawURI   string
	target   Target
	rootMode bool
	client   *Client
	mu       sync.Mutex
	cwd      string
	state    protocol.SessionState
	closed   bool
	subs     []func(protocol.SessionState, error)
}

// NewVFSSession creates a protocol.VFSSession bound to rawURI (rsync://host[:port][/module[/path]]).
func NewVFSSession(rawURI string, client *Client) (*VFSSession, error) {
	cleanURI, ephPW, hasEphPW := resolveAndStripCredRefURI(rawURI)
	rawURI = cleanURI
	t, err := ParseTarget(rawURI)
	if err != nil {
		return nil, err
	}
	if hasEphPW && t.Password == "" {
		t.Password = ephPW
	}
	if u, uErr := url.Parse(rawURI); uErr == nil && u.User != nil {
		if t.Username == "" {
			t.Username = u.User.Username()
		}
		if pw, ok := u.User.Password(); ok && t.Password == "" {
			t.Password = pw
		}
	}
	if client == nil {
		client = NewClient()
	}
	rootMode := strings.TrimSpace(t.Module) == ""
	cwd := "/"
	if !rootMode && t.Path != "" {
		cwd = "/" + strings.Trim(t.Path, "/")
	}
	return &VFSSession{
		id:       fmt.Sprintf("rsync-%d", time.Now().UnixNano()),
		rawURI:   rawURI,
		target:   t,
		rootMode: rootMode,
		client:   client,
		cwd:      cwd,
		state:    protocol.StateConnected,
	}, nil
}

func (s *VFSSession) ID() string                   { return s.id }
func (s *VFSSession) Protocol() string             { return "rsync" }
func (s *VFSSession) URI() string                  { return s.rawURI }
func (s *VFSSession) State() protocol.SessionState { s.mu.Lock(); defer s.mu.Unlock(); return s.state }
func (s *VFSSession) Stats() protocol.SessionStats { return protocol.SessionStats{} }
func (s *VFSSession) Tap(_ func(protocol.Frame)) func() {
	return func() {}
}

func (s *VFSSession) OnStateChange(fn func(protocol.SessionState, error)) func() {
	s.mu.Lock()
	s.subs = append(s.subs, fn)
	s.mu.Unlock()
	return func() {}
}

func (s *VFSSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.state = protocol.StateClosed
	subs := append([]func(protocol.SessionState, error){}, s.subs...)
	s.mu.Unlock()
	for _, fn := range subs {
		if fn != nil {
			fn(protocol.StateClosed, nil)
		}
	}
	return nil
}

func (s *VFSSession) Pwd(_ context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cwd, nil
}

func (s *VFSSession) resolveTarget(p string) (t Target, virtualRoot bool, prefix string, err error) {
	t = s.target
	clean := strings.TrimPrefix(path.Clean("/"+p), "/")
	if clean == "." {
		clean = ""
	}
	if !s.rootMode {
		t.Path = clean
		return t, false, "/", nil
	}
	if clean == "" {
		return t, true, "/", nil
	}
	parts := strings.SplitN(clean, "/", 2)
	t.Module = parts[0]
	if len(parts) == 2 {
		t.Path = parts[1]
	} else {
		t.Path = ""
	}
	return t, false, "/" + parts[0], nil
}

func (s *VFSSession) ReadDir(ctx context.Context, p string) ([]protocol.FileEntry, error) {
	sub, isVirtRoot, modPrefix, err := s.resolveTarget(p)
	if err != nil {
		return nil, err
	}
	if isVirtRoot {
		mods, err := s.client.ListModules(ctx, s.target.Addr())
		if err != nil {
			return nil, err
		}
		out := make([]protocol.FileEntry, 0, len(mods))
		now := time.Now()
		for _, m := range mods {
			out = append(out, protocol.FileEntry{
				Name:    m.Name,
				Path:    "/" + m.Name,
				Mode:    fs.ModeDir | 0o755,
				ModTime: now,
				IsDir:   true,
			})
		}
		return out, nil
	}
	items, err := s.client.ListDir(ctx, sub)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.FileEntry, 0, len(items))
	for _, it := range items {
		fullVPath := path.Join(modPrefix, strings.TrimPrefix(it.Path, "/"))
		if !strings.HasPrefix(fullVPath, "/") {
			fullVPath = "/" + fullVPath
		}
		out = append(out, protocol.FileEntry{
			Name:    path.Base(it.Path),
			Path:    fullVPath,
			Size:    it.Size,
			Mode:    it.ToFileMode(),
			ModTime: it.ModTime,
			IsDir:   it.IsDir,
		})
	}
	return out, nil
}

func (s *VFSSession) Stat(ctx context.Context, p string) (protocol.FileEntry, error) {
	clean := strings.TrimPrefix(path.Clean("/"+p), "/")
	if clean == "" || clean == "." {
		rootName := s.target.Module
		if rootName == "" {
			rootName = s.target.Host
		}
		return protocol.FileEntry{Name: rootName, Path: "/", IsDir: true, Mode: fs.ModeDir | 0o755}, nil
	}
	if s.rootMode && !strings.Contains(clean, "/") {
		return protocol.FileEntry{Name: clean, Path: "/" + clean, IsDir: true, Mode: fs.ModeDir | 0o755}, nil
	}
	dir := path.Dir(clean)
	if dir == "." {
		dir = "/"
	} else {
		dir = "/" + dir
	}
	entries, err := s.ReadDir(ctx, dir)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	want := path.Base(clean)
	for _, e := range entries {
		if e.Name == want {
			return e, nil
		}
	}
	return protocol.FileEntry{}, os.ErrNotExist
}

func (s *VFSSession) MkdirAll(ctx context.Context, p string, _ fs.FileMode) error {
	sub, isVirtRoot, _, err := s.resolveTarget(p)
	if err != nil {
		return err
	}
	if isVirtRoot || sub.Path == "" {
		return protocol.ErrUnsupportedFeature
	}
	return s.client.VFSOp(ctx, sub, "mkdir", "")
}

func (s *VFSSession) OpenReader(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	sub, isVirtRoot, _, err := s.resolveTarget(p)
	if err != nil {
		return nil, err
	}
	if isVirtRoot || sub.Module == "" {
		return nil, os.ErrInvalid
	}
	tmpDir, err := os.MkdirTemp("", "myterm-rsync-get-*")
	if err != nil {
		return nil, err
	}
	_, err = s.client.Pull(ctx, TransferOptions{
		Target:    sub,
		LocalPath: tmpDir,
	})
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	full, err := SafeJoin(tmpDir, sub.Path)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if st, sErr := os.Stat(full); sErr != nil || st.IsDir() {
		alt, aErr := SafeJoin(tmpDir, path.Base(sub.Path))
		if aErr == nil {
			if ast, asErr := os.Stat(alt); asErr == nil && !ast.IsDir() {
				full = alt
			}
		}
	}
	f, err := os.Open(full)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			_ = f.Close()
			_ = os.RemoveAll(tmpDir)
			return nil, err
		}
	}
	return &tempFileReadCloser{File: f, dir: tmpDir}, nil
}

type tempFileReadCloser struct {
	*os.File
	dir       string
	closeOnce sync.Once
	closeErr  error
}

func (r *tempFileReadCloser) Close() error {
	r.closeOnce.Do(func() {
		r.closeErr = r.File.Close()
		_ = os.RemoveAll(r.dir)
	})
	return r.closeErr
}

func (s *VFSSession) OpenWriter(ctx context.Context, p string, _ protocol.WriteOptions) (io.WriteCloser, error) {
	sub, isVirtRoot, _, err := s.resolveTarget(p)
	if err != nil {
		return nil, err
	}
	if isVirtRoot || sub.Module == "" || sub.Path == "" {
		return nil, os.ErrInvalid
	}
	tmpDir, err := os.MkdirTemp("", "myterm-rsync-put-*")
	if err != nil {
		return nil, err
	}
	name := path.Base(sub.Path)
	localFile := filepath.Join(tmpDir, name)
	f, err := os.Create(localFile)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	remDir := path.Dir(sub.Path)
	if remDir == "." {
		remDir = ""
	}
	pushTarget := sub
	pushTarget.Path = remDir
	return &tempFileWriteCloser{
		File:       f,
		dir:        tmpDir,
		path:       localFile,
		ctx:        ctx,
		sess:       s,
		pushTarget: pushTarget,
	}, nil
}

type tempFileWriteCloser struct {
	*os.File
	dir        string
	path       string
	ctx        context.Context
	sess       *VFSSession
	pushTarget Target
	closeOnce  sync.Once
	closeErr   error
}

func (w *tempFileWriteCloser) Close() error {
	w.closeOnce.Do(func() {
		defer os.RemoveAll(w.dir)
		if err := w.File.Close(); err != nil {
			w.closeErr = err
			return
		}
		_, w.closeErr = w.sess.client.Push(w.ctx, TransferOptions{
			Target:    w.pushTarget,
			LocalPath: w.path,
		})
	})
	return w.closeErr
}

func (s *VFSSession) Rename(ctx context.Context, oldPath, newPath string) error {
	oldSub, isVirtOld, _, err := s.resolveTarget(oldPath)
	if err != nil {
		return err
	}
	newSub, isVirtNew, _, err := s.resolveTarget(newPath)
	if err != nil {
		return err
	}
	if isVirtOld || isVirtNew || oldSub.Module != newSub.Module || oldSub.Path == "" || newSub.Path == "" {
		return protocol.ErrUnsupportedFeature
	}
	return s.client.VFSOp(ctx, oldSub, "rename", newSub.Path)
}

func (s *VFSSession) Remove(ctx context.Context, p string, _ bool) error {
	sub, isVirtRoot, _, err := s.resolveTarget(p)
	if err != nil {
		return err
	}
	if isVirtRoot || sub.Path == "" {
		return protocol.ErrUnsupportedFeature
	}
	return s.client.VFSOp(ctx, sub, "remove", "")
}

func (s *VFSSession) Chmod(_ context.Context, _ string, _ fs.FileMode) error {
	return protocol.ErrUnsupportedFeature
}
