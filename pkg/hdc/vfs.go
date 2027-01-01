// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file vfs.go
 * @brief Pure-Go OpenHarmony HDC filesystem engine (streaming file push / file pull channels +
 *        exit-verified chunked shell fallback + Toybox stat directory traversal) satisfying
 *        pkg/protocol.VFSSession for Filer and built-in Editor Ctrl+S saves.
 * @ingroup hdc
 */
package hdc

import (
	"bytes"
	"context"
	"encoding/base64"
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
	sIFMT  uint32 = 0o170000
	sIFDIR uint32 = 0o040000
	sIFLNK uint32 = 0o120000

	hdcWriteChunkBytes = 24 * 1024
	hdcRCExitSentinel  = "__MYTERM_RC="
)

func ohosModeToFSMode(raw uint32) (fs.FileMode, bool) {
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

func cleanOHOSPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if p == "" {
		return "/data/local/tmp"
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

// VFSStat queries metadata of a file or directory on an OpenHarmony device.
func VFSStat(ctx context.Context, backend TransportBackend, privMode, targetPath string) (protocol.FileEntry, error) {
	targetPath = cleanOHOSPath(targetPath)
	cmd := fmt.Sprintf("stat -c '%%f|%%s|%%Y|%%U|%%G' %s 2>&1", ShellQuote(targetPath))
	out, err := backend.ExecCommand(ctx, privMode, cmd)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	line := strings.TrimSpace(string(out))
	lower := strings.ToLower(line)
	if strings.Contains(lower, "permission denied") {
		return protocol.FileEntry{}, fmt.Errorf("permission denied: %s", targetPath)
	}
	if line == "" || strings.Contains(lower, "no such file") {
		return protocol.FileEntry{}, fs.ErrNotExist
	}
	parts := strings.Split(strings.Split(line, "\n")[0], "|")
	if len(parts) < 3 {
		return protocol.FileEntry{}, fs.ErrNotExist
	}
	rawHex, _ := strconv.ParseUint(strings.TrimSpace(parts[0]), 16, 32)
	sz, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	mt, _ := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
	mode, isDir := ohosModeToFSMode(uint32(rawHex))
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

// VFSReadDir lists directory entries on an OpenHarmony device.
func VFSReadDir(ctx context.Context, backend TransportBackend, privMode, dirPath string) ([]protocol.FileEntry, error) {
	dirPath = cleanOHOSPath(dirPath)
	target := dirPath
	if target != "/" {
		target = strings.TrimRight(target, "/")
	}
	script := fmt.Sprintf(
		"cd %s 2>&1 && for f in .* *; do [ \"$f\" = \".\" ] || [ \"$f\" = \"..\" ] || [ ! -e \"$f\" -a ! -L \"$f\" ] && continue; stat -c '%%f|%%s|%%Y|%%U|%%G|%%n' \"$f\" 2>/dev/null; done",
		ShellQuote(target),
	)
	out, err := backend.ExecCommand(ctx, privMode, script)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(out))
	lower := strings.ToLower(text)
	if strings.Contains(lower, "permission denied") {
		return nil, fmt.Errorf("permission denied accessing %s", dirPath)
	}
	if strings.Contains(lower, "no such file") {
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
		mode, isDir := ohosModeToFSMode(uint32(rawHex))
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

// VFSOpenReader opens a file for reading via HDC `file pull` raw channel or clean binary `cat` stream.
func VFSOpenReader(ctx context.Context, backend TransportBackend, privMode, filePath string, offset int64) (io.ReadCloser, error) {
	filePath = cleanOHOSPath(filePath)
	if _, err := VFSStat(ctx, backend, privMode, filePath); err != nil {
		return nil, err
	}
	if privMode == "" {
		if st, err := backend.OpenChannelStream(ctx, "file pull "+filePath); err == nil {
			if offset > 0 {
				if _, cErr := io.CopyN(io.Discard, st, offset); cErr != nil && !errors.Is(cErr, io.EOF) {
					_ = st.Close()
					return nil, cErr
				}
			}
			return st, nil
		}
	}

	cmd := "cat " + ShellQuote(filePath)
	if offset > 0 {
		cmd = fmt.Sprintf("tail -c +%d %s", offset+1, ShellQuote(filePath))
	}
	data, err := backend.ExecCommand(ctx, privMode, cmd)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// VFSOpenWriter opens a bounded-memory streaming io.WriteCloser that commits binary-safe payloads
// via native HDC `file push` channel or exit-verified 24 KiB chunked shell writes.
func VFSOpenWriter(ctx context.Context, backend TransportBackend, privMode, filePath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	filePath = cleanOHOSPath(filePath)
	perm := opts.Perm.Perm()
	if perm == 0 {
		perm = 0o644
	}
	if privMode == "" && !opts.Append && !strings.HasPrefix(filePath, "/data/app/") {
		if st, err := backend.OpenChannelStream(ctx, fmt.Sprintf("file push %s,%o", filePath, perm)); err == nil && st != nil {
			return &hdcFileWriter{
				backend:    backend,
				privMode:   privMode,
				path:       filePath,
				perm:       perm,
				appendMode: false,
				pushStream: st,
			}, nil
		}
	}
	return &hdcFileWriter{
		backend:    backend,
		privMode:   privMode,
		path:       filePath,
		perm:       perm,
		appendMode: opts.Append,
	}, nil
}

func checkHDCShellWriteOutput(targetPath string, out []byte) error {
	raw := string(out)
	lower := strings.ToLower(raw)
	for _, fatalPhrase := range []string{
		"permission denied",
		"no space left on device",
		"disk quota exceeded",
		"read-only file system",
		"input/output error",
		"is a directory",
		"not found",
		"cannot create",
	} {
		if strings.Contains(lower, fatalPhrase) {
			return fmt.Errorf("hdc: write %s failed: %s", targetPath, strings.TrimSpace(strings.Split(raw, hdcRCExitSentinel)[0]))
		}
	}
	if idx := strings.LastIndex(raw, hdcRCExitSentinel); idx >= 0 {
		tail := strings.TrimSpace(raw[idx+len(hdcRCExitSentinel):])
		if fields := strings.Fields(tail); len(fields) > 0 {
			if rc, err := strconv.Atoi(fields[0]); err == nil && rc != 0 {
				msg := strings.TrimSpace(raw[:idx])
				if msg == "" {
					msg = fmt.Sprintf("remote shell exited with status %d", rc)
				}
				return fmt.Errorf("hdc: write %s failed: %s", targetPath, msg)
			}
		}
	}
	return nil
}

type hdcFileWriter struct {
	mu          sync.Mutex
	backend     TransportBackend
	privMode    string
	path        string
	perm        fs.FileMode
	appendMode  bool
	pushStream  io.ReadWriteCloser
	initialized bool
	pending     []byte
	writeErr    error
	closed      bool
}

func (w *hdcFileWriter) ensureShellInitializedLocked() error {
	if w.initialized {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := path.Dir(w.path)
	var initCmd string
	if w.appendMode {
		initCmd = fmt.Sprintf("mkdir -p %s && touch %s; printf '\\n%s%%d\\n' $?", ShellQuote(dir), ShellQuote(w.path), hdcRCExitSentinel)
	} else {
		initCmd = fmt.Sprintf("mkdir -p %s && : > %s; printf '\\n%s%%d\\n' $?", ShellQuote(dir), ShellQuote(w.path), hdcRCExitSentinel)
	}
	out, err := w.backend.ExecCommand(ctx, w.privMode, initCmd)
	if err != nil {
		return err
	}
	if cErr := checkHDCShellWriteOutput(w.path, out); cErr != nil {
		return cErr
	}
	w.initialized = true
	return nil
}

func (w *hdcFileWriter) flushShellChunkLocked(chunk []byte) error {
	if err := w.ensureShellInitializedLocked(); err != nil {
		return err
	}
	if len(chunk) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	b64 := base64.StdEncoding.EncodeToString(chunk)
	appendCmd := fmt.Sprintf("printf '%%s' %s | base64 -d >> %s; printf '\\n%s%%d\\n' $?", ShellQuote(b64), ShellQuote(w.path), hdcRCExitSentinel)
	out, err := w.backend.ExecCommand(ctx, w.privMode, appendCmd)
	if err != nil {
		return err
	}
	return checkHDCShellWriteOutput(w.path, out)
}

func (w *hdcFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	if w.pushStream != nil {
		n, err := w.pushStream.Write(p)
		if err != nil {
			w.writeErr = err
		}
		return n, err
	}

	w.pending = append(w.pending, p...)
	for len(w.pending) >= hdcWriteChunkBytes {
		chunk := w.pending[:hdcWriteChunkBytes]
		if err := w.flushShellChunkLocked(chunk); err != nil {
			w.writeErr = err
			return 0, err
		}
		copy(w.pending, w.pending[hdcWriteChunkBytes:])
		w.pending = w.pending[:len(w.pending)-hdcWriteChunkBytes]
	}
	return len(p), nil
}

func (w *hdcFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.writeErr
	}
	w.closed = true

	if w.pushStream != nil {
		var cErr error
		if fcs, ok := w.pushStream.(*FramedChannelStream); ok {
			cErr = fcs.CloseWriteAndWait(5 * time.Second)
		} else {
			cErr = w.pushStream.Close()
		}
		w.pushStream = nil
		if w.writeErr != nil {
			return w.writeErr
		}
		return cErr
	}

	if w.writeErr != nil {
		w.pending = nil
		return w.writeErr
	}
	if err := w.ensureShellInitializedLocked(); err != nil {
		w.writeErr = err
		w.pending = nil
		return err
	}
	if len(w.pending) > 0 {
		if err := w.flushShellChunkLocked(w.pending); err != nil {
			w.writeErr = err
			w.pending = nil
			return err
		}
		w.pending = nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	chmodCmd := fmt.Sprintf("chmod %o %s; printf '\\n%s%%d\\n' $?", w.perm, ShellQuote(w.path), hdcRCExitSentinel)
	out, err := w.backend.ExecCommand(ctx, w.privMode, chmodCmd)
	if err != nil {
		w.writeErr = err
		return err
	}
	if cErr := checkHDCShellWriteOutput(w.path, out); cErr != nil {
		w.writeErr = cErr
		return cErr
	}
	return nil
}
