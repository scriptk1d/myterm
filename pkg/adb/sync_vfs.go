// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file sync_vfs.go
 * @brief Pure-Go ADB SYNC (LIST, STAT, RECV, SEND, QUIT) filesystem client driving
 *        Filer directory browsing, Transfer Queue, and built-in Editor Ctrl+S saves,
 *        with privileged su / run-as fallback for protected app/system directories.
 * @ingroup adb
 */
package adb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/protocol"
)

const (
	syncIDSTAT = "STAT"
	syncIDLIST = "LIST"
	syncIDDENT = "DENT"
	syncIDSEND = "SEND"
	syncIDRECV = "RECV"
	syncIDDATA = "DATA"
	syncIDDONE = "DONE"
	syncIDOKAY = "OKAY"
	syncIDFAIL = "FAIL"
	syncIDQUIT = "QUIT"

	syncMaxChunk = 64 * 1024

	// Linux S_IFMT bits returned by Android adbd SYNC STAT/DENT.
	sIFMT  uint32 = 0o170000
	sIFDIR uint32 = 0o040000
	sIFLNK uint32 = 0o120000
)

func androidModeToFSMode(raw uint32) (fs.FileMode, bool) {
	perm := fs.FileMode(raw & 0o777)
	ft := raw & sIFMT
	isDir := ft == sIFDIR
	if isDir {
		perm |= fs.ModeDir
	}
	if ft == sIFLNK {
		perm |= fs.ModeSymlink
	}
	return perm, isDir
}

func cleanAndroidPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if p == "" {
		return "/sdcard"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if cleaned == "." {
		return "/"
	}
	return cleaned
}

func openSyncStream(ctx context.Context, backend TransportBackend) (io.ReadWriteCloser, error) {
	return backend.OpenService(ctx, "sync:")
}

func writeSyncReq(w io.Writer, id string, arg string) error {
	var hdr [8]byte
	copy(hdr[0:4], id)
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(arg)))
	buf := make([]byte, 8+len(arg))
	copy(buf[:8], hdr[:])
	copy(buf[8:], arg)
	_, err := w.Write(buf)
	return err
}

func closeSyncStream(s io.ReadWriteCloser) {
	if s == nil {
		return
	}
	var quit [8]byte
	copy(quit[0:4], syncIDQUIT)
	_, _ = s.Write(quit[:])
	_ = s.Close()
}

// SyncStat queries file metadata via ADB SYNC STAT, falling back to privileged shell stat when needed.
func SyncStat(ctx context.Context, backend TransportBackend, privMode, runAsPkg, targetPath string) (protocol.FileEntry, error) {
	targetPath = cleanAndroidPath(targetPath)
	if privMode == "" {
		if ent, err := syncStatDirect(ctx, backend, targetPath); err == nil {
			return ent, nil
		}
	}
	return shellStatFallback(ctx, backend, privMode, runAsPkg, targetPath)
}

func syncStatDirect(ctx context.Context, backend TransportBackend, targetPath string) (protocol.FileEntry, error) {
	st, err := openSyncStream(ctx, backend)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	defer closeSyncStream(st)

	if err := writeSyncReq(st, syncIDSTAT, targetPath); err != nil {
		return protocol.FileEntry{}, err
	}
	var resp [16]byte
	if _, err := io.ReadFull(st, resp[:]); err != nil {
		return protocol.FileEntry{}, err
	}
	if string(resp[0:4]) != syncIDSTAT {
		return protocol.FileEntry{}, fmt.Errorf("adb: unexpected STAT response %q", string(resp[0:4]))
	}
	rawMode := binary.LittleEndian.Uint32(resp[4:8])
	rawSize := binary.LittleEndian.Uint32(resp[8:12])
	rawTime := binary.LittleEndian.Uint32(resp[12:16])
	if rawMode == 0 && rawSize == 0 && rawTime == 0 {
		return protocol.FileEntry{}, fs.ErrNotExist
	}
	mode, isDir := androidModeToFSMode(rawMode)
	name := path.Base(targetPath)
	if targetPath == "/" {
		name = "/"
	}
	return protocol.FileEntry{
		Name:    name,
		Path:    targetPath,
		Size:    int64(rawSize),
		Mode:    mode,
		ModTime: time.Unix(int64(rawTime), 0),
		IsDir:   isDir,
	}, nil
}

// SyncReadDir lists entries inside dirPath via ADB SYNC LIST, with privileged shell ls fallback
// for symlink roots like /sdcard or root/run-as protected directories like /data/data/<pkg>.
func SyncReadDir(ctx context.Context, backend TransportBackend, privMode, runAsPkg, dirPath string) ([]protocol.FileEntry, error) {
	dirPath = cleanAndroidPath(dirPath)
	if privMode == "" {
		entries, err := syncListDirect(ctx, backend, dirPath)
		if err == nil && len(entries) > 0 {
			return entries, nil
		}
		// Note: ADB SYNC LIST returns 0 entries without FAIL if dirPath is a symlink without trailing slash (e.g. "/sdcard")
		// or when adbd lacks DAC permission; retry with trailing slash before falling back to shell!
		if err == nil && dirPath != "/" {
			if entriesSlash, err2 := syncListDirect(ctx, backend, dirPath+"/"); err2 == nil && len(entriesSlash) > 0 {
				for i := range entriesSlash {
					entriesSlash[i].Path = path.Join(dirPath, entriesSlash[i].Name)
				}
				return entriesSlash, nil
			}
		}
	}
	return shellReadDirFallback(ctx, backend, privMode, runAsPkg, dirPath)
}

func syncListDirect(ctx context.Context, backend TransportBackend, dirPath string) ([]protocol.FileEntry, error) {
	st, err := openSyncStream(ctx, backend)
	if err != nil {
		return nil, err
	}
	defer closeSyncStream(st)

	if err := writeSyncReq(st, syncIDLIST, dirPath); err != nil {
		return nil, err
	}
	baseClean := cleanAndroidPath(dirPath)
	var out []protocol.FileEntry
	for {
		var hdr [20]byte
		if _, err := io.ReadFull(st, hdr[0:4]); err != nil {
			return nil, err
		}
		tag := string(hdr[0:4])
		switch tag {
		case syncIDDONE:
			// Consume remaining 16 zero bytes of DONE dent header.
			_, _ = io.ReadFull(st, hdr[4:20])
			return out, nil
		case syncIDFAIL:
			_, _ = io.ReadFull(st, hdr[4:8])
			mlen := binary.LittleEndian.Uint32(hdr[4:8])
			msg := make([]byte, mlen)
			_, _ = io.ReadFull(st, msg)
			return nil, fmt.Errorf("adb: sync LIST %s: %s", dirPath, string(msg))
		case syncIDDENT:
			if _, err := io.ReadFull(st, hdr[4:20]); err != nil {
				return nil, err
			}
			rawMode := binary.LittleEndian.Uint32(hdr[4:8])
			rawSize := binary.LittleEndian.Uint32(hdr[8:12])
			rawTime := binary.LittleEndian.Uint32(hdr[12:16])
			nameLen := binary.LittleEndian.Uint32(hdr[16:20])
			if nameLen > 4096 {
				return nil, fmt.Errorf("adb: invalid DENT name length %d", nameLen)
			}
			nameBuf := make([]byte, nameLen)
			if _, err := io.ReadFull(st, nameBuf); err != nil {
				return nil, err
			}
			name := string(nameBuf)
			if name == "." || name == ".." || name == "" {
				continue
			}
			mode, isDir := androidModeToFSMode(rawMode)
			out = append(out, protocol.FileEntry{
				Name:    name,
				Path:    path.Join(baseClean, name),
				Size:    int64(rawSize),
				Mode:    mode,
				ModTime: time.Unix(int64(rawTime), 0),
				IsDir:   isDir,
			})
		default:
			return nil, fmt.Errorf("adb: unexpected SYNC LIST tag %q", tag)
		}
	}
}

func shellStatFallback(ctx context.Context, backend TransportBackend, privMode, runAsPkg, targetPath string) (protocol.FileEntry, error) {
	// Toybox/Android stat format: "%f|%s|%Y|%U|%G" -> hex-raw-mode | size | mtime | user | group
	cmd := fmt.Sprintf("stat -c '%%f|%%s|%%Y|%%U|%%G' %s 2>/dev/null || ls -ld %s", ShellQuote(targetPath), ShellQuote(targetPath))
	out, code, err := ExecShell(ctx, backend, privMode, runAsPkg, cmd)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	line := strings.TrimSpace(string(out))
	if code != 0 || line == "" || strings.Contains(strings.ToLower(line), "no such file") {
		if strings.Contains(strings.ToLower(line), "permission denied") {
			return protocol.FileEntry{}, fmt.Errorf("permission denied: %s", targetPath)
		}
		return protocol.FileEntry{}, fs.ErrNotExist
	}
	parts := strings.Split(strings.Split(line, "\n")[0], "|")
	if len(parts) >= 3 {
		rawHex, _ := strconv.ParseUint(strings.TrimSpace(parts[0]), 16, 32)
		sz, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		mt, _ := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		mode, isDir := androidModeToFSMode(uint32(rawHex))
		owner, group := "", ""
		if len(parts) >= 5 {
			owner = strings.TrimSpace(parts[3])
			group = strings.TrimSpace(parts[4])
		}
		name := path.Base(targetPath)
		if targetPath == "/" {
			name = "/"
		}
		return protocol.FileEntry{
			Name:    name,
			Path:    targetPath,
			Size:    sz,
			Mode:    mode,
			ModTime: time.Unix(mt, 0),
			IsDir:   isDir,
			Owner:   owner,
			Group:   group,
		}, nil
	}
	isDir := strings.HasPrefix(line, "d")
	mode := fs.FileMode(0o644)
	if isDir {
		mode = fs.ModeDir | 0o755
	}
	return protocol.FileEntry{
		Name:    path.Base(targetPath),
		Path:    targetPath,
		Mode:    mode,
		ModTime: time.Now(),
		IsDir:   isDir,
	}, nil
}

func shellReadDirFallback(ctx context.Context, backend TransportBackend, privMode, runAsPkg, dirPath string) ([]protocol.FileEntry, error) {
	// Follow symlink directory target using trailing "/." and emit structured stat rows.
	target := dirPath
	if target != "/" {
		target = strings.TrimRight(target, "/")
	}
	script := fmt.Sprintf(
		"cd %s 2>&1 && for f in .* *; do [ \"$f\" = \".\" ] || [ \"$f\" = \"..\" ] || [ ! -e \"$f\" -a ! -L \"$f\" ] && continue; stat -c '%%f|%%s|%%Y|%%U|%%G|%%n' \"$f\" 2>/dev/null; done",
		ShellQuote(target),
	)
	out, code, err := ExecShell(ctx, backend, privMode, runAsPkg, script)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(out))
	lower := strings.ToLower(text)
	if strings.Contains(lower, "permission denied") {
		return nil, fmt.Errorf("permission denied accessing %s", dirPath)
	}
	if code != 0 && strings.Contains(lower, "no such file") {
		return nil, fs.ErrNotExist
	}
	if text == "" {
		return []protocol.FileEntry{}, nil
	}

	var entries []protocol.FileEntry
	for _, ln := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		parts := strings.SplitN(ln, "|", 6)
		if len(parts) < 6 {
			continue
		}
		name := parts[5]
		if name == "." || name == ".." || name == "" {
			continue
		}
		rawHex, _ := strconv.ParseUint(parts[0], 16, 32)
		sz, _ := strconv.ParseInt(parts[1], 10, 64)
		mt, _ := strconv.ParseInt(parts[2], 10, 64)
		mode, isDir := androidModeToFSMode(uint32(rawHex))
		// If entry is a symlink pointing to a directory (e.g. /sdcard -> /storage/emulated/0), treat smoothly.
		entries = append(entries, protocol.FileEntry{
			Name:    name,
			Path:    path.Join(dirPath, name),
			Size:    sz,
			Mode:    mode,
			ModTime: time.Unix(mt, 0),
			IsDir:   isDir,
			Owner:   parts[3],
			Group:   parts[4],
		})
	}
	return entries, nil
}

// SyncOpenReader streams a remote file via ADB SYNC RECV (with privileged shell cat fallback).
func SyncOpenReader(ctx context.Context, backend TransportBackend, privMode, runAsPkg, filePath string, offset int64) (io.ReadCloser, error) {
	filePath = cleanAndroidPath(filePath)
	if privMode != "" {
		return openPrivilegedShellReader(ctx, backend, privMode, runAsPkg, filePath, offset)
	}
	st, err := openSyncStream(ctx, backend)
	if err != nil {
		return nil, err
	}
	if err := writeSyncReq(st, syncIDRECV, filePath); err != nil {
		_ = st.Close()
		return nil, err
	}
	r := &syncRecvReader{stream: st}
	// Peek first chunk header synchronously so permission/not-found errors trigger immediately or allow privileged fallback.
	if err := r.fillNextChunk(); err != nil && !errors.Is(err, io.EOF) {
		_ = r.Close()
		return nil, err
	}
	if offset > 0 {
		if _, err := io.CopyN(io.Discard, r, offset); err != nil && !errors.Is(err, io.EOF) {
			_ = r.Close()
			return nil, err
		}
	}
	return r, nil
}

func openPrivilegedShellReader(ctx context.Context, backend TransportBackend, privMode, runAsPkg, filePath string, offset int64) (io.ReadCloser, error) {
	cmd := "cat " + ShellQuote(filePath)
	if offset > 0 {
		cmd = fmt.Sprintf("tail -c +%d %s", offset+1, ShellQuote(filePath))
	}
	data, code, err := ExecShell(ctx, backend, privMode, runAsPkg, cmd)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		msg := strings.TrimSpace(string(data))
		if msg == "" {
			msg = fmt.Sprintf("adb: read %s exited with %d", filePath, code)
		}
		return nil, errors.New(msg)
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

type syncRecvReader struct {
	stream io.ReadWriteCloser
	buf    bytes.Buffer
	eof    bool
	closed bool
}

func (r *syncRecvReader) fillNextChunk() error {
	if r.eof {
		return io.EOF
	}
	var hdr [8]byte
	if _, err := io.ReadFull(r.stream, hdr[:]); err != nil {
		return err
	}
	tag := string(hdr[0:4])
	clen := binary.LittleEndian.Uint32(hdr[4:8])
	switch tag {
	case syncIDDONE:
		r.eof = true
		return io.EOF
	case syncIDFAIL:
		msg := make([]byte, clen)
		_, _ = io.ReadFull(r.stream, msg)
		r.eof = true
		return fmt.Errorf("adb: %s", string(msg))
	case syncIDDATA:
		if clen > 4*1024*1024 {
			return fmt.Errorf("adb: SYNC DATA chunk oversized (%d bytes)", clen)
		}
		if clen > 0 {
			if _, err := io.CopyN(&r.buf, r.stream, int64(clen)); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("adb: unexpected SYNC RECV tag %q", tag)
	}
}

func (r *syncRecvReader) Read(p []byte) (int, error) {
	for r.buf.Len() == 0 {
		if err := r.fillNextChunk(); err != nil {
			return 0, err
		}
	}
	return r.buf.Read(p)
}

func (r *syncRecvReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	closeSyncStream(r.stream)
	return nil
}

// SyncOpenWriter opens an io.WriteCloser that uploads data via ADB SYNC SEND (or via /data/local/tmp staging when privMode != "").
func SyncOpenWriter(ctx context.Context, backend TransportBackend, privMode, runAsPkg, filePath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	filePath = cleanAndroidPath(filePath)
	perm := opts.Perm.Perm()
	if perm == 0 {
		perm = 0o644
	}

	// If append mode is requested, read existing content first or stage properly.
	var existingPrefix []byte
	if opts.Append {
		if rc, rErr := SyncOpenReader(ctx, backend, privMode, runAsPkg, filePath, 0); rErr == nil {
			existingPrefix, _ = io.ReadAll(rc)
			_ = rc.Close()
		}
	}

	if privMode != "" {
		// Stage via /data/local/tmp via SYNC SEND, then move/copy into protected path with su / run-as!
		stagePath := fmt.Sprintf("/data/local/tmp/.myterm_stage_%d", time.Now().UnixNano())
		w, err := openDirectSyncWriter(ctx, backend, stagePath, 0o600, func() error {
			cpCmd := fmt.Sprintf("cp %s %s && chmod %o %s", ShellQuote(stagePath), ShellQuote(filePath), perm, ShellQuote(filePath))
			out, code, cErr := ExecShell(context.Background(), backend, privMode, runAsPkg, cpCmd)
			_, _, _ = ExecShell(context.Background(), backend, "", "", "rm -f "+ShellQuote(stagePath))
			if cErr != nil {
				return cErr
			}
			if code != 0 {
				return fmt.Errorf("adb: privileged write %s failed: %s", filePath, strings.TrimSpace(string(out)))
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(existingPrefix) > 0 {
			if _, wErr := w.Write(existingPrefix); wErr != nil {
				_ = w.Close()
				return nil, wErr
			}
		}
		return w, nil
	}

	w, err := openDirectSyncWriter(ctx, backend, filePath, perm, nil)
	if err != nil {
		return nil, err
	}
	if len(existingPrefix) > 0 {
		if _, wErr := w.Write(existingPrefix); wErr != nil {
			_ = w.Close()
			return nil, wErr
		}
	}
	return w, nil
}

func openDirectSyncWriter(ctx context.Context, backend TransportBackend, filePath string, perm fs.FileMode, postCommit func() error) (io.WriteCloser, error) {
	st, err := openSyncStream(ctx, backend)
	if err != nil {
		return nil, err
	}
	spec := fmt.Sprintf("%s,%d", filePath, uint32(perm.Perm()))
	if err := writeSyncReq(st, syncIDSEND, spec); err != nil {
		_ = st.Close()
		return nil, err
	}
	return &syncSendWriter{
		stream:     st,
		postCommit: postCommit,
	}, nil
}

type syncSendWriter struct {
	mu         sync.Mutex
	stream     io.ReadWriteCloser
	postCommit func() error
	closed     bool
}

func (w *syncSendWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > syncMaxChunk {
			chunk = p[:syncMaxChunk]
		}
		var hdr [8]byte
		copy(hdr[0:4], syncIDDATA)
		binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(chunk)))
		if _, err := w.stream.Write(hdr[:]); err != nil {
			return total, err
		}
		if _, err := w.stream.Write(chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (w *syncSendWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	defer closeSyncStream(w.stream)

	var done [8]byte
	copy(done[0:4], syncIDDONE)
	binary.LittleEndian.PutUint32(done[4:8], uint32(time.Now().Unix()))
	if _, err := w.stream.Write(done[:]); err != nil {
		return err
	}

	var resp [8]byte
	if _, err := io.ReadFull(w.stream, resp[:]); err != nil {
		return err
	}
	tag := string(resp[0:4])
	clen := binary.LittleEndian.Uint32(resp[4:8])
	switch tag {
	case syncIDOKAY:
		if w.postCommit != nil {
			return w.postCommit()
		}
		return nil
	case syncIDFAIL:
		msg := make([]byte, clen)
		_, _ = io.ReadFull(w.stream, msg)
		return fmt.Errorf("adb: %s", string(msg))
	default:
		return fmt.Errorf("adb: unexpected SYNC SEND status %q", tag)
	}
}
