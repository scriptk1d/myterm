// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file server.go
 * @brief Pure-Go Rsync Daemon Server (Protocol v27, @RSYNCD: 27.0 / 31.0 negotiation, #list, AUTHREQD auth, block-delta push/pull, optional native rsync daemon wrapper).
 * @ingroup rsync
 */
package rsync

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/sysfallback"
)

// Module configures an exported directory module on the pure-Go Rsync Daemon.
type Module struct {
	Name     string
	Path     string
	Comment  string
	Writable bool
	Users    map[string]string // Optional username -> password map; empty allows anonymous access.
}

// TransferEvent reports live daemon/session activity to UI views.
type TransferEvent struct {
	Timestamp   time.Time
	RemoteAddr  string
	Module      string
	Action      string // "list", "pull", "push", "auth_fail", "mkdir", "remove", "rename"
	Path        string
	Bytes       int64
	LiteralSent int64
	Err         string
}

// ServerConfig configures Server behavior.
type ServerConfig struct {
	ListenAddr  string // e.g. "0.0.0.0:8873" or "127.0.0.1:0"
	Modules     []Module
	OnEvent     func(TransferEvent)
	UseNative   bool // Optional: use host `rsync --daemon --no-detach` when installed.
}

// Server is a concurrency-safe pure-Go Rsync protocol v27 daemon.
type Server struct {
	mu          sync.RWMutex
	cfg         ServerConfig
	modules     map[string]Module
	ln          net.Listener
	nativeCmd   *exec.Cmd
	nativeConf  string
	closed      atomic.Bool
	activeConns atomic.Int64
	wg          sync.WaitGroup
}

// NewServer creates an unstarted Rsync daemon server.
func NewServer(cfg ServerConfig) *Server {
	mods := make(map[string]Module, len(cfg.Modules))
	for _, m := range cfg.Modules {
		nm := strings.TrimSpace(m.Name)
		if nm != "" {
			m.Name = nm
			mods[nm] = m
		}
	}
	return &Server{
		cfg:     cfg,
		modules: mods,
	}
}

// Start begins listening on cfg.ListenAddr and returns the bound address.
func (s *Server) Start(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	addr := strings.TrimSpace(s.cfg.ListenAddr)
	if addr == "" {
		addr = "0.0.0.0:8873"
	}

	if s.cfg.UseNative {
		if bin, err := exec.LookPath("rsync"); err == nil && bin != "" {
			if bound, nErr := s.startNative(ctx, bin, addr); nErr == nil {
				return bound, nil
			}
		}
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	s.closed.Store(false)

	s.wg.Add(1)
	go s.acceptLoop(ctx, ln)
	return ln.Addr().String(), nil
}

func (s *Server) startNative(ctx context.Context, bin, addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(host, "\r\n\x00") || strings.ContainsAny(port, "\r\n\x00") {
		return "", errors.New("rsync: invalid control character in bind address")
	}
	var conf strings.Builder
	fmt.Fprintf(&conf, "address = %s\nport = %s\nuse chroot = no\n", host, port)
	s.mu.RLock()
	for _, m := range s.cfg.Modules {
		if strings.TrimSpace(m.Name) == "" || strings.ContainsAny(m.Name, "\r\n\x00[]") {
			s.mu.RUnlock()
			return "", fmt.Errorf("rsync: invalid module name %q", m.Name)
		}
		if strings.TrimSpace(m.Path) == "" || strings.ContainsAny(m.Path, "\r\n\x00") {
			s.mu.RUnlock()
			return "", fmt.Errorf("rsync: invalid module path for %q", m.Name)
		}
		if strings.ContainsAny(m.Comment, "\r\n\x00") {
			s.mu.RUnlock()
			return "", fmt.Errorf("rsync: invalid control character in module comment for %q", m.Name)
		}
		ro := "yes"
		if m.Writable {
			ro = "no"
		}
		fmt.Fprintf(&conf, "[%s]\n  path = %s\n  comment = %s\n  read only = %s\n  list = yes\n", m.Name, m.Path, m.Comment, ro)
	}
	s.mu.RUnlock()

	tmpFile, err := os.CreateTemp("", "myterm-rsyncd-*.conf")
	if err != nil {
		return "", err
	}
	if _, err := tmpFile.WriteString(conf.String()); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpFile.Name())
		return "", err
	}
	_ = tmpFile.Close()

	cmd := exec.CommandContext(ctx, bin, "--daemon", "--no-detach", "--config="+tmpFile.Name())
	sysfallback.HideSubprocessWindow(cmd)
	if err := cmd.Start(); err != nil {
		_ = os.Remove(tmpFile.Name())
		return "", err
	}
	s.mu.Lock()
	s.nativeCmd = cmd
	s.nativeConf = tmpFile.Name()
	s.mu.Unlock()
	return addr, nil
}

// Addr returns the listening TCP address or empty string if stopped.
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return ""
}

// ActiveSessions returns the number of currently connected client sessions.
func (s *Server) ActiveSessions() int {
	return int(s.activeConns.Load())
}

// Close stops accepting new connections and waits for active handlers to finish.
func (s *Server) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	nc := s.nativeCmd
	s.nativeCmd = nil
	conf := s.nativeConf
	s.nativeConf = ""
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	if nc != nil && nc.Process != nil {
		_ = nc.Process.Kill()
		_ = nc.Wait()
	}
	if conf != "" {
		_ = os.Remove(conf)
	}
	s.wg.Wait()
	return err
}

func (s *Server) emit(ev TransferEvent) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now()
	}
	if s.cfg.OnEvent != nil {
		s.cfg.OnEvent(ev)
	}
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		s.wg.Add(1)
		s.activeConns.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.activeConns.Add(-1)
			defer c.Close()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	remote := conn.RemoteAddr().String()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	br := bufio.NewReaderSize(conn, 65536)

	// 1. Send server greeting (protocol v27).
	if _, err := fmt.Fprintf(conn, "@RSYNCD: %d.0\n", ProtocolVersion); err != nil {
		return
	}
	clientGreet, err := ReadLine(br)
	if err != nil || !strings.HasPrefix(clientGreet, "@RSYNCD:") {
		_, _ = io.WriteString(conn, "@ERROR: protocol startup error\n")
		return
	}

	// 2. Read requested module or #list.
	reqMod, err := ReadLine(br)
	if err != nil {
		return
	}
	reqMod = strings.Trim(strings.TrimSpace(reqMod), "/")
	if reqMod == "" || reqMod == "#list" {
		s.mu.RLock()
		for _, m := range s.cfg.Modules {
			if m.Comment != "" {
				_, _ = fmt.Fprintf(conn, "%-16s\t%s\n", m.Name, m.Comment)
			} else {
				_, _ = fmt.Fprintf(conn, "%s\n", m.Name)
			}
		}
		s.mu.RUnlock()
		_, _ = io.WriteString(conn, "@RSYNCD: EXIT\n")
		s.emit(TransferEvent{RemoteAddr: remote, Action: "list"})
		return
	}

	s.mu.RLock()
	mod, ok := s.modules[reqMod]
	s.mu.RUnlock()
	if !ok {
		_, _ = fmt.Fprintf(conn, "@ERROR: Unknown module '%s'\n", reqMod)
		return
	}

	// 3. Optional AUTHREQD challenge-response.
	if len(mod.Users) > 0 {
		var rnd [16]byte
		_, _ = rand.Read(rnd[:])
		challenge := base64.RawStdEncoding.EncodeToString(rnd[:])
		if _, err := fmt.Fprintf(conn, "@RSYNCD: AUTHREQD %s\n", challenge); err != nil {
			return
		}
		authLine, err := ReadLine(br)
		if err != nil {
			return
		}
		fields := strings.SplitN(strings.TrimSpace(authLine), " ", 2)
		if len(fields) != 2 {
			_, _ = io.WriteString(conn, "@ERROR: auth failed on module\n")
			s.emit(TransferEvent{RemoteAddr: remote, Module: mod.Name, Action: "auth_fail"})
			return
		}
		user, resp := fields[0], fields[1]
		pw, userOK := mod.Users[user]
		expected := ComputeDaemonAuthResponse(pw, challenge, false)
		if !userOK || subtle.ConstantTimeCompare([]byte(resp), []byte(expected)) != 1 {
			_, _ = fmt.Fprintf(conn, "@ERROR: auth failed on module %s\n", mod.Name)
			s.emit(TransferEvent{RemoteAddr: remote, Module: mod.Name, Action: "auth_fail", Err: "invalid credentials"})
			return
		}
	}

	if _, err := io.WriteString(conn, "@RSYNCD: OK\n"); err != nil {
		return
	}

	// 4. Read server command arguments terminated by empty line.
	var args []string
	for {
		line, err := ReadLine(br)
		if err != nil {
			return
		}
		if line == "" {
			break
		}
		args = append(args, line)
	}

	isSender := false
	isListOnly := false
	isVFS := false
	vfsOp := ""
	targetPath := ""
	for _, a := range args {
		switch {
		case a == "--sender":
			isSender = true
		case a == "--list-only":
			isListOnly = true
		case strings.HasPrefix(a, "--myterm-vfs="):
			isVFS = true
			vfsOp = strings.TrimPrefix(a, "--myterm-vfs=")
		case a == "--server" || a == "." || strings.HasPrefix(a, "-"):
			continue
		default:
			targetPath = a
		}
	}

	// Strip leading module prefix if present (e.g. "backup/sub/file").
	relTarget := strings.TrimPrefix(targetPath, mod.Name)
	relTarget = strings.TrimPrefix(relTarget, "/")
	if relTarget == "" {
		relTarget = "."
	}

	// Handle lightweight VFS extension operations for myterm Filer.
	if isVFS {
		s.handleVFSOp(conn, br, remote, mod, vfsOp, relTarget)
		return
	}

	// Handle protocol v27 binary session (using fixed checksum seed = 0x52534e43).
	seed := []byte{0x43, 0x4e, 0x53, 0x52}
	if err := WriteInt32(conn, 0x52534e43); err != nil {
		return
	}

	muxW := NewMuxWriter(conn)
	muxR := NewMuxReader(br, nil)

	if isSender || isListOnly {
		s.handleSend(ctx, muxR, muxW, remote, mod, relTarget, seed, isListOnly)
		return
	}
	if !mod.Writable {
		_ = muxW.WriteFrame(MsgError, []byte("module is read-only\n"))
		return
	}
	s.handleRecv(muxR, muxW, remote, mod, relTarget, seed)
}

func (s *Server) handleVFSOp(conn net.Conn, br *bufio.Reader, remote string, mod Module, op, relTarget string) {
	full, err := SafeJoin(mod.Path, relTarget)
	if err != nil {
		_, _ = fmt.Fprintf(conn, "@ERROR: %v\n", err)
		return
	}
	switch op {
	case "mkdir":
		if !mod.Writable {
			_, _ = io.WriteString(conn, "@ERROR: read-only module\n")
			return
		}
		if err := os.MkdirAll(full, 0o755); err != nil {
			_, _ = fmt.Fprintf(conn, "@ERROR: %v\n", err)
			return
		}
		_, _ = io.WriteString(conn, "OK\n")
		s.emit(TransferEvent{RemoteAddr: remote, Module: mod.Name, Action: "mkdir", Path: relTarget})
	case "remove":
		if !mod.Writable {
			_, _ = io.WriteString(conn, "@ERROR: read-only module\n")
			return
		}
		if err := os.RemoveAll(full); err != nil {
			_, _ = fmt.Fprintf(conn, "@ERROR: %v\n", err)
			return
		}
		_, _ = io.WriteString(conn, "OK\n")
		s.emit(TransferEvent{RemoteAddr: remote, Module: mod.Name, Action: "remove", Path: relTarget})
	case "rename":
		if !mod.Writable {
			_, _ = io.WriteString(conn, "@ERROR: read-only module\n")
			return
		}
		newRel, rErr := ReadLine(br)
		if rErr != nil {
			return
		}
		newRel = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(newRel), mod.Name), "/")
		newFull, jErr := SafeJoin(mod.Path, newRel)
		if jErr != nil {
			_, _ = fmt.Fprintf(conn, "@ERROR: %v\n", jErr)
			return
		}
		if err := os.Rename(full, newFull); err != nil {
			_, _ = fmt.Fprintf(conn, "@ERROR: %v\n", err)
			return
		}
		_, _ = io.WriteString(conn, "OK\n")
		s.emit(TransferEvent{RemoteAddr: remote, Module: mod.Name, Action: "rename", Path: relTarget + " -> " + newRel})
	default:
		_, _ = fmt.Fprintf(conn, "@ERROR: unknown vfs op %s\n", op)
	}
}

func (s *Server) collectItems(ctx context.Context, modRoot, relTarget string, listOnly bool) ([]FileItem, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	full, err := SafeJoin(modRoot, relTarget)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(full)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []FileItem{{
			Path:    filepath.ToSlash(relTarget),
			Size:    st.Size(),
			Mode:    fileModeToUnix(st.Mode()),
			ModTime: st.ModTime(),
			IsDir:   false,
		}}, nil
	}
	if listOnly {
		entries, err := os.ReadDir(full)
		if err != nil {
			return nil, err
		}
		items := make([]FileItem, 0, len(entries))
		for _, e := range entries {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			info, iErr := e.Info()
			if iErr != nil {
				continue
			}
			rel := e.Name()
			if relTarget != "." && relTarget != "" {
				rel = path.Join(filepath.ToSlash(relTarget), e.Name())
			}
			items = append(items, FileItem{
				Path:    rel,
				Size:    info.Size(),
				Mode:    fileModeToUnix(info.Mode()),
				ModTime: info.ModTime(),
				IsDir:   e.IsDir(),
			})
		}
		SortFileItems(items)
		return items, nil
	}

	var items []FileItem
	err = filepath.WalkDir(full, func(p string, d fs.DirEntry, wErr error) error {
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
		rel, rErr := filepath.Rel(modRoot, p)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == "." {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil {
			return nil
		}
		items = append(items, FileItem{
			Path:    relSlash,
			Size:    info.Size(),
			Mode:    fileModeToUnix(info.Mode()),
			ModTime: info.ModTime(),
			IsDir:   d.IsDir(),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	SortFileItems(items)
	return items, nil
}

func (s *Server) handleSend(ctx context.Context, r io.Reader, w *MuxWriter, remote string, mod Module, relTarget string, seed []byte, listOnly bool) {
	items, err := s.collectItems(ctx, mod.Path, relTarget, listOnly)
	if err != nil {
		_ = w.WriteFrame(MsgError, []byte(err.Error()+"\n"))
		return
	}
	if err := WriteFileList(w, items); err != nil {
		return
	}
	if listOnly {
		s.emit(TransferEvent{RemoteAddr: remote, Module: mod.Name, Action: "list", Path: relTarget})
		return
	}

	for {
		idx, err := ReadInt32(r)
		if err != nil || idx < 0 {
			break
		}
		if int(idx) >= len(items) {
			_ = w.WriteFrame(MsgError, []byte("invalid file index\n"))
			return
		}
		it := items[idx]
		if it.IsDir {
			continue
		}
		full, jErr := SafeJoin(mod.Path, it.Path)
		if jErr != nil {
			_ = w.WriteFrame(MsgError, []byte(jErr.Error()+"\n"))
			return
		}
		head, sigs, err := readSignaturesWire(r)
		if err != nil {
			return
		}
		f, err := os.Open(full)
		if err != nil {
			_ = w.WriteFrame(MsgError, []byte(err.Error()+"\n"))
			return
		}
		ops, litBytes, dErr := GenerateDelta(f, head, sigs, seed, false)
		_ = f.Close()
		if dErr != nil {
			_ = w.WriteFrame(MsgError, []byte(dErr.Error()+"\n"))
			return
		}
		if err := WriteInt32(w, idx); err != nil {
			return
		}
		if err := WriteDeltaStream(w, ops); err != nil {
			return
		}
		s.emit(TransferEvent{
			RemoteAddr:  remote,
			Module:      mod.Name,
			Action:      "pull",
			Path:        it.Path,
			Bytes:       it.Size,
			LiteralSent: litBytes,
		})
	}
	_ = WriteInt32(w, -1)
}

func (s *Server) handleRecv(r io.Reader, w *MuxWriter, remote string, mod Module, relTarget string, seed []byte) {
	items, err := ReadFileList(r)
	if err != nil {
		_ = w.WriteFrame(MsgError, []byte(err.Error()+"\n"))
		return
	}
	// Pre-create directories safely.
	for _, it := range items {
		rel := it.Path
		if relTarget != "." && relTarget != "" {
			rel = path.Join(relTarget, it.Path)
		}
		full, jErr := SafeJoin(mod.Path, rel)
		if jErr != nil {
			_ = w.WriteFrame(MsgError, []byte(jErr.Error()+"\n"))
			return
		}
		if it.IsDir {
			if err := os.MkdirAll(full, 0o755); err != nil {
				_ = w.WriteFrame(MsgError, []byte(err.Error()+"\n"))
				return
			}
		}
	}

	// Request each regular file with basis block signatures.
	for idx, it := range items {
		if it.IsDir {
			continue
		}
		rel := it.Path
		if relTarget != "." && relTarget != "" {
			rel = path.Join(relTarget, it.Path)
		}
		full, jErr := SafeJoin(mod.Path, rel)
		if jErr != nil {
			_ = w.WriteFrame(MsgError, []byte(jErr.Error()+"\n"))
			return
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			_ = w.WriteFrame(MsgError, []byte(err.Error()+"\n"))
			return
		}
		var head SumHead
		var sigs []BlockSig
		var basis *os.File
		if st, sErr := os.Stat(full); sErr == nil && !st.IsDir() {
			if bf, oErr := os.Open(full); oErr == nil {
				basis = bf
				head, sigs, _ = GenerateSignatures(bf, st.Size(), seed, false)
			}
		}
		if err := WriteInt32(w, int32(idx)); err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return
		}
		if err := writeSignaturesWire(w, head, sigs); err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return
		}

		// Receive sender ack + delta stream.
		_, err := ReadInt32(r)
		if err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return
		}
		ops, litBytes, err := ReadDeltaStream(r)
		if err != nil {
			if basis != nil {
				_ = basis.Close()
			}
			return
		}
		tmpFile, tErr := os.CreateTemp(filepath.Dir(full), ".myterm-rsync-*")
		if tErr != nil {
			if basis != nil {
				_ = basis.Close()
			}
			_ = w.WriteFrame(MsgError, []byte(tErr.Error()+"\n"))
			return
		}
		tmpPath := tmpFile.Name()
		written, aErr := ApplyDelta(basis, head, ops, tmpFile)
		if basis != nil {
			_ = basis.Close()
		}
		_ = tmpFile.Close()
		if aErr != nil {
			_ = os.Remove(tmpPath)
			_ = w.WriteFrame(MsgError, []byte(aErr.Error()+"\n"))
			return
		}
		if err := os.Rename(tmpPath, full); err != nil {
			_ = os.Remove(tmpPath)
			_ = w.WriteFrame(MsgError, []byte(err.Error()+"\n"))
			return
		}
		if !it.ModTime.IsZero() {
			_ = os.Chtimes(full, it.ModTime, it.ModTime)
		}
		s.emit(TransferEvent{
			RemoteAddr:  remote,
			Module:      mod.Name,
			Action:      "push",
			Path:        rel,
			Bytes:       written,
			LiteralSent: litBytes,
		})
	}
	_ = WriteInt32(w, -1)
}

func writeSignaturesWire(w io.Writer, head SumHead, sigs []BlockSig) error {
	if err := WriteInt32(w, head.Count); err != nil {
		return err
	}
	if err := WriteInt32(w, head.BlockLen); err != nil {
		return err
	}
	if err := WriteInt32(w, head.SumLen); err != nil {
		return err
	}
	if err := WriteInt32(w, head.Remainder); err != nil {
		return err
	}
	for _, sig := range sigs {
		if err := WriteInt32(w, int32(sig.Weak)); err != nil {
			return err
		}
		if _, err := w.Write(sig.Strong); err != nil {
			return err
		}
	}
	return nil
}

func readSignaturesWire(r io.Reader) (SumHead, []BlockSig, error) {
	count, err := ReadInt32(r)
	if err != nil {
		return SumHead{}, nil, err
	}
	bl, err := ReadInt32(r)
	if err != nil {
		return SumHead{}, nil, err
	}
	sumLen, err := ReadInt32(r)
	if err != nil {
		return SumHead{}, nil, err
	}
	rem, err := ReadInt32(r)
	if err != nil {
		return SumHead{}, nil, err
	}
	const (
		maxSignatureBlocks = 1 << 20 // 1,048,576 blocks max
		maxBlockLenBytes   = 16 << 20
	)
	if count < 0 || count > maxSignatureBlocks {
		return SumHead{}, nil, fmt.Errorf("rsync: signature block count %d out of bounds", count)
	}
	if bl < 0 || bl > maxBlockLenBytes || rem < 0 || rem > maxBlockLenBytes {
		return SumHead{}, nil, fmt.Errorf("rsync: signature block length (%d / %d) out of bounds", bl, rem)
	}
	head := SumHead{Count: count, BlockLen: bl, SumLen: sumLen, Remainder: rem}
	if count == 0 {
		return head, nil, nil
	}
	if bl == 0 && rem == 0 {
		return SumHead{}, nil, errors.New("rsync: zero signature block length with positive count")
	}
	if sumLen <= 0 || sumLen > 32 {
		return SumHead{}, nil, errors.New("rsync: invalid strong checksum length")
	}
	prealloc := int(count)
	if prealloc > 4096 {
		prealloc = 4096
	}
	sigs := make([]BlockSig, 0, prealloc)
	var offset int64
	for i := int32(0); i < count; i++ {
		wk, err := ReadInt32(r)
		if err != nil {
			return SumHead{}, nil, err
		}
		st := make([]byte, sumLen)
		if _, err := io.ReadFull(r, st); err != nil {
			return SumHead{}, nil, err
		}
		segLen := bl
		if i == count-1 && rem > 0 {
			segLen = rem
		}
		sigs = append(sigs, BlockSig{
			Index:  i,
			Offset: offset,
			Length: segLen,
			Weak:   uint32(wk),
			Strong: st,
		})
		offset += int64(segLen)
	}
	return head, sigs, nil
}

func fileModeToUnix(m fs.FileMode) uint32 {
	out := uint32(m.Perm())
	if m.IsDir() {
		out |= 0040000
	} else if m&fs.ModeSymlink != 0 {
		out |= 0120000
	} else {
		out |= 0100000
	}
	return out
}
