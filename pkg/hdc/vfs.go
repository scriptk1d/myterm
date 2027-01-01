// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file vfs.go
 * @brief Pure-Go OpenHarmony HDC filesystem engine (file recv / file send channels +
 *        Toybox stat directory traversal) satisfying pkg/protocol.VFSSession for Filer
 *        and built-in Editor Ctrl+S saves.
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
	// First verify existence and permission via VFSStat so errors surface cleanly without partial stderr bytes.
	if _, err := VFSStat(ctx, backend, privMode, filePath); err != nil {
		return nil, err
	}
	// Try native HDC binary `file pull <path>` channel when unprivileged, falling back to binary-safe shell stream.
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

// VFSOpenWriter opens a buffered/chunked io.WriteCloser that commits binary-safe payloads to filePath on the OpenHarmony device.
func VFSOpenWriter(ctx context.Context, backend TransportBackend, privMode, filePath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	filePath = cleanOHOSPath(filePath)
	perm := opts.Perm.Perm()
	if perm == 0 {
		perm = 0o644
	}
	var prefix []byte
	if opts.Append {
		if rc, err := VFSOpenReader(ctx, backend, privMode, filePath, 0); err == nil {
			prefix, _ = io.ReadAll(rc)
			_ = rc.Close()
		}
	}
	w := &hdcFileWriter{
		backend:  backend,
		privMode: privMode,
		path:     filePath,
		perm:     perm,
	}
	if len(prefix) > 0 {
		_, _ = w.buf.Write(prefix)
	}
	return w, nil
}

type hdcFileWriter struct {
	mu       sync.Mutex
	backend  TransportBackend
	privMode string
	path     string
	perm     fs.FileMode
	buf      bytes.Buffer
	closed   bool
}

func (w *hdcFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	return w.buf.Write(p)
}

func (w *hdcFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	data := w.buf.Bytes()

	// 1. Try native HDC `file push <path>,<octalPerm>` framed binary channel when unprivileged!
	if w.privMode == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		st, err := w.backend.OpenChannelStream(ctx, fmt.Sprintf("file push %s,%o", w.path, w.perm))
		if err == nil {
			_, wErr := st.Write(data)
			cErr := st.Close()
			cancel()
			if wErr == nil && cErr == nil {
				return nil
			}
		} else {
			cancel()
		}
	}

	// 2. Universal binary-safe chunked Base64 shell commit (works over any HDC server/hdcd build + root escalation!).
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := path.Dir(w.path)
	initCmd := fmt.Sprintf("mkdir -p %s && : > %s", ShellQuote(dir), ShellQuote(w.path))
	if out, err := w.backend.ExecCommand(ctx, w.privMode, initCmd); err != nil {
		return err
	} else if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("permission denied writing %s", w.path)
	}

	const rawChunk = 24 * 1024
	for off := 0; off < len(data); off += rawChunk {
		end := off + rawChunk
		if end > len(data) {
			end = len(data)
		}
		b64 := base64.StdEncoding.EncodeToString(data[off:end])
		appendCmd := fmt.Sprintf("printf '%%s' %s | base64 -d >> %s", ShellQuote(b64), ShellQuote(w.path))
		out, err := w.backend.ExecCommand(ctx, w.privMode, appendCmd)
		if err != nil {
			return err
		}
		if strings.Contains(strings.ToLower(string(out)), "permission denied") {
			return fmt.Errorf("permission denied writing %s", w.path)
		}
	}
	_, _ = w.backend.ExecCommand(ctx, w.privMode, fmt.Sprintf("chmod %o %s", w.perm, ShellQuote(w.path)))
	return nil
}
