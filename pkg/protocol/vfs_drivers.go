/**
 * @file vfs_drivers.go
 * @brief Standalone SFTP, FTP/FTPS, and TFTP remote virtual file system drivers.
 * @ingroup protocol
 */
package protocol

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"io/fs"
	"net"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/pin/tftp/v3"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// ============================================================================
// 1. Standalone SFTP VFS Driver (sftp://)
// ============================================================================

type SFTPDriver struct{}

func NewSFTPDriver() *SFTPDriver { return &SFTPDriver{} }

func (d *SFTPDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "sftp",
		DisplayName:  "SFTP (SSH File Transfer Protocol)",
		Category:     "File System",
		Description:  "Dedicated SFTP remote file manager session supporting resume, atomic rename, and chmod.",
		Schemes:      []string{"sftp"},
		Capabilities: CapVFS,
	}
}

func (d *SFTPDriver) Schema() ConfigSchema {
	sshSchema := NewSSHDriver().Schema()
	sshSchema.Title = "SFTP File System Connection"
	filtered := make([]FieldSpec, 0, len(sshSchema.Fields))
	for _, f := range sshSchema.Fields {
		if f.Group == "Terminal" {
			continue
		}
		filtered = append(filtered, f)
	}
	filtered = append(filtered, FieldSpec{
		Key:         "path",
		Label:       "Initial Remote Directory",
		Group:       "Basic",
		Placeholder: "/var/log or /home/user",
		Type:        FieldString,
	})
	sshSchema.Fields = filtered
	return sshSchema
}

func (d *SFTPDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	lease, err := acquireSSHMaster(ctx, req)
	if err != nil {
		return nil, err
	}
	sshCli := lease.Client()
	rawConn := lease.RawConn()

	sc, err := runBoundedWithClose(
		ctx,
		lease.Done(),
		defaultSSHMetadataOpTimeout,
		func(late *sftp.Client) {
			if late != nil {
				_ = late.Close()
			}
		},
		func() (*sftp.Client, error) {
			return sftp.NewClient(sshCli)
		},
	)
	if err != nil {
		if isTimeoutOrClosedError(err) && ctx.Err() == nil {
			lease.ForceEvictAndAbort()
		} else {
			lease.Release()
		}
		return nil, fmt.Errorf("sftp init: %w", err)
	}
	initDir := req.Config.String("path")
	if initDir == "" {
		wd, _ := runBoundedWithClose(ctx, lease.Done(), defaultSSHMetadataOpTimeout, nil, func() (string, error) {
			return sc.Getwd()
		})
		initDir = wd
	}
	initDir = normalizeSFTPPath(initDir)
	sess := &SFTPSession{
		core:     newSessionCore(req.SessionID, "sftp", req.URI, 256),
		sshCli:   sshCli,
		rawConn:  rawConn,
		muxLease: lease,
		sc:       sc,
		cwd:      initDir,
		closeCh:  make(chan struct{}),
	}
	sess.core.setState(StateConnected, nil)
	return sess, nil
}

type SFTPSession struct {
	core      *sessionCore
	sshCli    *ssh.Client
	rawConn   net.Conn
	muxLease  *sshMuxLease
	sc        *sftp.Client
	cwd       string
	closeCh   chan struct{}
	closeOnce sync.Once
}

// IsMultiplexed reports whether this SFTPSession reuses an existing pooled SSHv2 master connection.
func (s *SFTPSession) IsMultiplexed() bool { return s != nil && s.muxLease != nil && s.muxLease.IsShared() }

var _ VFSSession = (*SFTPSession)(nil)

func (s *SFTPSession) ID() string                                         { return s.core.ID() }
func (s *SFTPSession) Protocol() string                                   { return s.core.Protocol() }
func (s *SFTPSession) URI() string                                        { return s.core.URI() }
func (s *SFTPSession) State() SessionState                                { return s.core.State() }
func (s *SFTPSession) Stats() SessionStats                                { return s.core.statsSnapshot(1) }
func (s *SFTPSession) OnStateChange(fn func(SessionState, error)) func()  { return s.core.OnStateChange(fn) }
func (s *SFTPSession) Tap(fn func(Frame)) func()                          { return s.core.Tap(fn) }

func (s *SFTPSession) Pwd(ctx context.Context) (string, error) {
	if s.cwd != "" {
		return s.cwd, nil
	}
	return runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() (string, error) {
		return s.sc.Getwd()
	})
}

func (s *SFTPSession) ReadDir(ctx context.Context, p string) ([]FileEntry, error) {
	if p == "" {
		p = s.cwd
	}
	return runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() ([]FileEntry, error) {
		return sftpReadDir(s.sc, p)
	})
}

func (s *SFTPSession) Stat(ctx context.Context, p string) (FileEntry, error) {
	return runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() (FileEntry, error) {
		return sftpStat(s.sc, p)
	})
}

func (s *SFTPSession) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	_, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() (struct{}, error) {
		return struct{}{}, s.sc.MkdirAll(p)
	})
	return err
}

func (s *SFTPSession) OpenReader(ctx context.Context, p string, off int64) (io.ReadCloser, error) {
	return runBoundedWithClose(
		ctx,
		s.closeCh,
		defaultSSHMetadataOpTimeout,
		func(rc io.ReadCloser) {
			if rc != nil {
				_ = rc.Close()
			}
		},
		func() (io.ReadCloser, error) {
			return sftpOpenReader(s.sc, p, off)
		},
	)
}

func (s *SFTPSession) OpenWriter(ctx context.Context, p string, opts WriteOptions) (io.WriteCloser, error) {
	return runBoundedWithClose(
		ctx,
		s.closeCh,
		defaultSSHMetadataOpTimeout,
		func(wc io.WriteCloser) {
			if wc != nil {
				_ = wc.Close()
			}
		},
		func() (io.WriteCloser, error) {
			return sftpOpenWriter(s.sc, p, opts)
		},
	)
}

func (s *SFTPSession) Rename(ctx context.Context, oldP, newP string) error {
	_, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() (struct{}, error) {
		return struct{}{}, s.sc.PosixRename(oldP, newP)
	})
	return err
}

func (s *SFTPSession) Remove(ctx context.Context, p string, rec bool) error {
	_, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() (struct{}, error) {
		return struct{}{}, sftpRemove(s.sc, p, rec)
	})
	return err
}

func (s *SFTPSession) Chmod(ctx context.Context, p string, m fs.FileMode) error {
	_, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() (struct{}, error) {
		return struct{}{}, s.sc.Chmod(p, m)
	})
	return err
}

func (s *SFTPSession) CreateSymlink(ctx context.Context, targetP, linkP string) error {
	_, err := runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() (struct{}, error) {
		return struct{}{}, s.sc.Symlink(normalizeSFTPPath(targetP), normalizeSFTPPath(linkP))
	})
	return err
}

func (s *SFTPSession) ReadLink(ctx context.Context, linkP string) (string, error) {
	return runBoundedWithClose(ctx, s.closeCh, defaultSSHMetadataOpTimeout, nil, func() (string, error) {
		return s.sc.ReadLink(normalizeSFTPPath(linkP))
	})
}

func (s *SFTPSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		close(s.closeCh)
		s.core.closeRing()
		if s.muxLease != nil {
			s.muxLease.Release()
		} else {
			abortNetConnImmediate(s.rawConn)
		}
		s.core.setState(StateClosed, nil)

		sc := s.sc
		hasLease := s.muxLease != nil
		cli := s.sshCli
		go func() {
			if sc != nil {
				_ = sc.Close()
			}
			if !hasLease && cli != nil {
				_ = cli.Close()
			}
		}()
	})
	return nil
}

// ============================================================================
// 2. Pure-Go FTP & FTPS VFS Driver (ftp://, ftps://)
// ============================================================================

type FTPDriver struct{}

func NewFTPDriver() *FTPDriver { return &FTPDriver{} }

func (d *FTPDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "ftp",
		DisplayName:  "FTP / FTPS (File Transfer Protocol)",
		Category:     "File System",
		Description:  "Pure-Go RFC 959 FTP and Explicit/Implicit FTPS client compatible with proxy/tunnel chaining.",
		Schemes:      []string{"ftp", "ftps"},
		Capabilities: CapVFS,
	}
}

func (d *FTPDriver) Schema() ConfigSchema {
	return ConfigSchema{
		Title: "FTP / FTPS Configuration",
		Fields: []FieldSpec{
			{
				Key:      "host",
				Label:    "FTP Server Host",
				Group:    "Basic",
				Type:     FieldString,
				Required: true,
			},
			{
				Key:      "port",
				Label:    "Port",
				Group:    "Basic",
				Type:     FieldInt,
				Default:  21,
				Required: true,
				Min:      Float64Ptr(1),
				Max:      Float64Ptr(65535),
			},
			{
				Key:     "user",
				Label:   "Username",
				Group:   "Authentication",
				Type:    FieldString,
				Default: "anonymous",
			},
			{
				Key:     "password",
				Label:   "Password",
				Group:   "Authentication",
				Type:    FieldSecret,
				Default: "anonymous",
			},
			{
				Key:     "tls_mode",
				Label:   "TLS Security Mode",
				Group:   "Security",
				Type:    FieldSelect,
				Default: "none",
				Options: []SelectOption{
					{Value: "none", Label: "Plain FTP"},
					{Value: "explicit", Label: "Explicit FTPS (AUTH TLS)"},
					{Value: "implicit", Label: "Implicit FTPS (Port 990)"},
				},
			},
			{
				Key:     "insecure_skip_verify",
				Label:   "Allow Self-Signed TLS Certificate",
				Group:   "Security",
				Type:    FieldBool,
				Default: false,
				VisibleWhen: &Condition{
					Field: "tls_mode",
					In:    []any{"explicit", "implicit"},
				},
			},
			{
				Key:         "path",
				Label:       "Initial Directory",
				Group:       "Basic",
				Placeholder: "/",
				Type:        FieldString,
				Default:     "/",
			},
			{
				Key:     "connect_timeout",
				Label:   "Connect Timeout",
				Group:   "Network",
				Type:    FieldDuration,
				Default: 10 * time.Second,
			},
		},
	}
}

func (d *FTPDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	addr := net.JoinHostPort(req.Config.String("host"), strconv.Itoa(req.Config.Int("port")))
	tlsMode := req.Config.String("tls_mode")
	if req.Scheme == "ftps" && tlsMode == "none" {
		tlsMode = "explicit"
	}

	var rawConnsMu sync.Mutex
	var rawConns []net.Conn
	dialOpts := []ftp.DialOption{
		ftp.DialWithContext(ctx),
		ftp.DialWithTimeout(req.Config.Duration("connect_timeout")),
		ftp.DialWithDialFunc(func(network, address string) (net.Conn, error) {
			c, dErr := req.Transport.DialContext(ctx, network, address)
			if dErr == nil && c != nil {
				rawConnsMu.Lock()
				rawConns = append(rawConns, c)
				rawConnsMu.Unlock()
			}
			return c, dErr
		}),
	}

	abortRawConns := func() {
		rawConnsMu.Lock()
		conns := append([]net.Conn(nil), rawConns...)
		rawConns = nil
		rawConnsMu.Unlock()
		for _, c := range conns {
			abortNetConnImmediate(c)
		}
	}

	tlsCfg := &tls.Config{
		ServerName:         req.Config.String("host"),
		InsecureSkipVerify: req.Config.Bool("insecure_skip_verify"),
		MinVersion:         tls.VersionTLS12,
	}
	switch tlsMode {
	case "explicit":
		dialOpts = append(dialOpts, ftp.DialWithExplicitTLS(tlsCfg))
	case "implicit":
		dialOpts = append(dialOpts, ftp.DialWithTLS(tlsCfg))
	}

	conn, err := ftp.Dial(addr, dialOpts...)
	if err != nil {
		abortRawConns()
		return nil, fmt.Errorf("ftp dial %s: %w", addr, err)
	}

	user := req.Config.String("user")
	if user == "" {
		user = "anonymous"
	}
	if err := conn.Login(user, req.Config.String("password")); err != nil {
		abortRawConns()
		_ = conn.Quit()
		return nil, fmt.Errorf("ftp login: %w", err)
	}

	if initDir := req.Config.String("path"); initDir != "" && initDir != "/" {
		_ = conn.ChangeDir(initDir)
	}

	sess := &FTPSession{
		core:       newSessionCore(req.SessionID, "ftp", req.URI, 256),
		conn:       conn,
		rawConnsMu: &rawConnsMu,
		rawConns:   &rawConns,
		closeCh:    make(chan struct{}),
	}
	sess.core.setState(StateConnected, nil)
	return sess, nil
}

type FTPSession struct {
	core       *sessionCore
	mu         sync.Mutex // FTP control channel is single-command serialized
	conn       *ftp.ServerConn
	rawConnsMu *sync.Mutex
	rawConns   *[]net.Conn
	closeCh    chan struct{}
	closeOnce  sync.Once
}

var _ VFSSession = (*FTPSession)(nil)

func (s *FTPSession) ID() string                                        { return s.core.ID() }
func (s *FTPSession) Protocol() string                                  { return s.core.Protocol() }
func (s *FTPSession) URI() string                                       { return s.core.URI() }
func (s *FTPSession) State() SessionState                               { return s.core.State() }
func (s *FTPSession) Stats() SessionStats                               { return s.core.statsSnapshot(1) }
func (s *FTPSession) OnStateChange(fn func(SessionState, error)) func() { return s.core.OnStateChange(fn) }
func (s *FTPSession) Tap(fn func(Frame)) func()                         { return s.core.Tap(fn) }

func (s *FTPSession) Pwd(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn.CurrentDir()
}

func (s *FTPSession) ReadDir(ctx context.Context, p string) ([]FileEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == "" {
		var err error
		p, err = s.conn.CurrentDir()
		if err != nil {
			p = "/"
		}
	}
	entries, err := s.conn.List(p)
	if err != nil {
		return nil, err
	}
	out := make([]FileEntry, 0, len(entries))
	for _, e := range entries {
		if e.Name == "." || e.Name == ".." {
			continue
		}
		isDir := e.Type == ftp.EntryTypeFolder
		mode := fs.FileMode(0644)
		if isDir {
			mode = fs.ModeDir | 0755
		}
		out = append(out, FileEntry{
			Name:    e.Name,
			Path:    path.Join(p, e.Name),
			Size:    int64(e.Size),
			Mode:    mode,
			ModTime: e.Time,
			IsDir:   isDir,
			Symlink: e.Target,
		})
	}
	return out, nil
}

func (s *FTPSession) Stat(ctx context.Context, p string) (FileEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sz, err := s.conn.FileSize(p)
	if err != nil {
		return FileEntry{}, err
	}
	return FileEntry{
		Name: path.Base(p),
		Path: p,
		Size: sz,
		Mode: 0644,
	}, nil
}

func (s *FTPSession) MkdirAll(ctx context.Context, p string, perm fs.FileMode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	parts := strings.Split(strings.Trim(p, "/"), "/")
	cur := ""
	if strings.HasPrefix(p, "/") {
		cur = "/"
	}
	for _, seg := range parts {
		if seg == "" {
			continue
		}
		cur = path.Join(cur, seg)
		_ = s.conn.MakeDir(cur)
	}
	return nil
}

func (s *FTPSession) OpenReader(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	s.mu.Lock()
	resp, err := s.conn.RetrFrom(p, uint64(max(int64(0), offset)))
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	return &lockedReadCloser{rc: resp, unlock: s.mu.Unlock}, nil
}

type lockedReadCloser struct {
	rc     io.ReadCloser
	once   sync.Once
	unlock func()
}

func (l *lockedReadCloser) Read(p []byte) (int, error) { return l.rc.Read(p) }
func (l *lockedReadCloser) Close() error {
	var err error
	l.once.Do(func() {
		err = l.rc.Close()
		l.unlock()
	})
	return err
}

func (s *FTPSession) OpenWriter(ctx context.Context, p string, opts WriteOptions) (io.WriteCloser, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closeCh:
		return nil, net.ErrClosed
	default:
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		select {
		case <-ctx.Done():
			err := ctx.Err()
			_ = pr.CloseWithError(err)
			done <- err
			return
		case <-s.closeCh:
			_ = pr.CloseWithError(net.ErrClosed)
			done <- net.ErrClosed
			return
		default:
		}
		var err error
		if opts.Append {
			err = s.conn.Append(p, pr)
		} else {
			err = s.conn.Stor(p, pr)
		}
		_ = pr.CloseWithError(err)
		done <- err
	}()
	return &pipeUploadWriter{pw: pw, pr: pr, done: done, ctx: ctx, closeCh: s.closeCh}, nil
}

type pipeUploadWriter struct {
	pw      *io.PipeWriter
	pr      *io.PipeReader
	done    <-chan error
	ctx     context.Context
	closeCh <-chan struct{}
}

func (w *pipeUploadWriter) ctxDone() <-chan struct{} {
	if w.ctx != nil {
		return w.ctx.Done()
	}
	return nil
}

func (w *pipeUploadWriter) abortReader(err error) {
	if w.pr != nil {
		_ = w.pr.CloseWithError(err)
	}
}

func (w *pipeUploadWriter) Write(p []byte) (int, error) {
	select {
	case <-w.ctxDone():
		w.abortReader(w.ctx.Err())
		return 0, w.ctx.Err()
	case <-w.closeCh:
		w.abortReader(net.ErrClosed)
		return 0, net.ErrClosed
	default:
	}
	return w.pw.Write(p)
}

func (w *pipeUploadWriter) Close() error {
	_ = w.pw.Close()
	select {
	case err := <-w.done:
		return err
	case <-w.ctxDone():
		w.abortReader(w.ctx.Err())
		return w.ctx.Err()
	case <-w.closeCh:
		w.abortReader(net.ErrClosed)
		return net.ErrClosed
	}
}

func (s *FTPSession) Rename(ctx context.Context, oldP, newP string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn.Rename(oldP, newP)
}

func (s *FTPSession) Remove(ctx context.Context, p string, recursive bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.conn.Delete(p); err == nil {
		return nil
	}
	if recursive {
		return s.conn.RemoveDirRecur(p)
	}
	return s.conn.RemoveDir(p)
}

func (s *FTPSession) Chmod(ctx context.Context, p string, mode fs.FileMode) error {
	return ErrUnsupportedFeature
}

func (s *FTPSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.setState(StateClosing, nil)
		close(s.closeCh)
		if s.rawConnsMu != nil && s.rawConns != nil {
			s.rawConnsMu.Lock()
			conns := append([]net.Conn(nil), (*s.rawConns)...)
			*s.rawConns = nil
			s.rawConnsMu.Unlock()
			for _, c := range conns {
				abortNetConnImmediate(c)
			}
		}
		s.core.closeRing()
		s.core.setState(StateClosed, nil)
		conn := s.conn
		if conn != nil {
			go func() {
				_ = conn.Quit()
			}()
		}
	})
	return nil
}

// ============================================================================
// 3. TFTP Client VFS Driver (tftp://) + One-Click Embedded TFTP Daemon
// ============================================================================

type TFTPDriver struct{}

func NewTFTPDriver() *TFTPDriver { return &TFTPDriver{} }

func (d *TFTPDriver) Meta() DriverMeta {
	return DriverMeta{
		Name:         "tftp",
		DisplayName:  "TFTP (Trivial File Transfer / Bootloader)",
		Category:     "File System",
		Description:  "RFC 1350/2347/2348 TFTP client for U-Boot, FPGA bitstream, and PXE firmware transfer.",
		Schemes:      []string{"tftp"},
		Capabilities: CapVFS,
	}
}

func (d *TFTPDriver) Schema() ConfigSchema {
	return ConfigSchema{
		Title: "TFTP Client Configuration",
		Fields: []FieldSpec{
			{
				Key:      "host",
				Label:    "TFTP Host",
				Group:    "Basic",
				Type:     FieldString,
				Required: true,
			},
			{
				Key:      "port",
				Label:    "UDP Port",
				Group:    "Basic",
				Type:     FieldInt,
				Default:  69,
				Required: true,
				Min:      Float64Ptr(1),
				Max:      Float64Ptr(65535),
			},
			{
				Key:     "mode",
				Label:   "Transfer Mode",
				Group:   "Basic",
				Type:    FieldSelect,
				Default: "octet",
				Options: []SelectOption{
					{Value: "octet", Label: "Octet (Binary Firmware)"},
					{Value: "netascii", Label: "NetASCII"},
				},
			},
			{
				Key:     "timeout",
				Label:   "Packet Retransmit Timeout",
				Group:   "Network",
				Type:    FieldDuration,
				Default: 5 * time.Second,
			},
		},
	}
}

func (d *TFTPDriver) Open(ctx context.Context, req OpenRequest) (Session, error) {
	addr := net.JoinHostPort(req.Config.String("host"), strconv.Itoa(req.Config.Int("port")))
	cli, err := tftp.NewClient(addr)
	if err != nil {
		return nil, fmt.Errorf("tftp client %s: %w", addr, err)
	}
	cli.SetTimeout(req.Config.Duration("timeout"))

	sess := &TFTPSession{
		core:     newSessionCore(req.SessionID, "tftp", req.URI, 128),
		cli:      cli,
		xferMode: req.Config.String("mode"),
	}
	sess.core.setState(StateConnected, nil)
	return sess, nil
}

type TFTPSession struct {
	core      *sessionCore
	cli       *tftp.Client
	xferMode  string
	mu        sync.Mutex
	known     []FileEntry // TFTP has no LIST verb in RFC 1350; tracks transferred files
	closeOnce sync.Once
}

var _ VFSSession = (*TFTPSession)(nil)

func (s *TFTPSession) ID() string                                        { return s.core.ID() }
func (s *TFTPSession) Protocol() string                                  { return s.core.Protocol() }
func (s *TFTPSession) URI() string                                       { return s.core.URI() }
func (s *TFTPSession) State() SessionState                               { return s.core.State() }
func (s *TFTPSession) Stats() SessionStats                               { return s.core.statsSnapshot(1) }
func (s *TFTPSession) OnStateChange(fn func(SessionState, error)) func() { return s.core.OnStateChange(fn) }
func (s *TFTPSession) Tap(fn func(Frame)) func()                         { return s.core.Tap(fn) }

func (s *TFTPSession) Pwd(ctx context.Context) (string, error) { return "/", nil }
func (s *TFTPSession) ReadDir(ctx context.Context, p string) ([]FileEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]FileEntry, len(s.known))
	copy(out, s.known)
	return out, nil
}
func (s *TFTPSession) Stat(ctx context.Context, p string) (FileEntry, error)          { return FileEntry{Name: path.Base(p), Path: p}, nil }
func (s *TFTPSession) MkdirAll(ctx context.Context, p string, m fs.FileMode) error    { return ErrUnsupportedFeature }
func (s *TFTPSession) Rename(ctx context.Context, o, n string) error                  { return ErrUnsupportedFeature }
func (s *TFTPSession) Remove(ctx context.Context, p string, r bool) error             { return ErrUnsupportedFeature }
func (s *TFTPSession) Chmod(ctx context.Context, p string, m fs.FileMode) error       { return ErrUnsupportedFeature }

func (s *TFTPSession) OpenReader(ctx context.Context, p string, offset int64) (io.ReadCloser, error) {
	clean := strings.TrimPrefix(p, "/")
	wt, err := s.cli.Receive(clean, s.xferMode)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		n, wErr := wt.WriteTo(pw)
		if wErr == nil {
			s.recordKnown(clean, n)
		}
		_ = pw.CloseWithError(wErr)
	}()
	return pr, nil
}

func (s *TFTPSession) OpenWriter(ctx context.Context, p string, opts WriteOptions) (io.WriteCloser, error) {
	clean := strings.TrimPrefix(p, "/")
	rf, err := s.cli.Send(clean, s.xferMode)
	if err != nil {
		return nil, err
	}
	if opts.TotalSize > 0 {
		if ot, ok := rf.(tftp.OutgoingTransfer); ok {
			ot.SetSize(opts.TotalSize)
		}
	}
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		n, rErr := rf.ReadFrom(pr)
		if rErr == nil {
			s.recordKnown(clean, n)
		}
		_ = pr.CloseWithError(rErr)
		done <- rErr
	}()
	return &pipeUploadWriter{pw: pw, pr: pr, done: done, ctx: ctx}, nil
}

func (s *TFTPSession) recordKnown(name string, sz int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.known {
		if s.known[i].Name == name {
			s.known[i].Size = sz
			s.known[i].ModTime = time.Now()
			return
		}
	}
	s.known = append(s.known, FileEntry{
		Name:    name,
		Path:    "/" + name,
		Size:    sz,
		Mode:    0644,
		ModTime: time.Now(),
	})
}

func (s *TFTPSession) Close() error {
	s.closeOnce.Do(func() {
		s.core.closeRing()
		s.core.setState(StateClosed, nil)
	})
	return nil
}
