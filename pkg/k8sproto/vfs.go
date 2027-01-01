// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file vfs.go
 * @brief Pod container Virtual File System (VFSSession) operating over multiplexed
 *        Kubernetes Pod Exec channels without requiring tar/scp inside minimal images.
 * @ingroup k8sproto
 */
package k8sproto

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
)

const (
	posixIFMT  = 0o170000
	posixIFDIR = 0o040000
	posixIFLNK = 0o120000
)

// ShellQuote wraps s in POSIX single quotes safe for `/bin/sh -c`.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func cleanContainerPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func parseLinuxHexMode(hexMode string) (fs.FileMode, bool) {
	raw, err := strconv.ParseUint(strings.TrimSpace(hexMode), 16, 32)
	if err != nil {
		return 0o644, false
	}
	perm := fs.FileMode(raw & 0o777)
	kind := raw & posixIFMT
	isDir := kind == posixIFDIR
	if isDir {
		perm |= fs.ModeDir
	}
	if kind == posixIFLNK {
		perm |= fs.ModeSymlink
	}
	return perm, isDir
}

// PodVFSStat inspects a single file or directory inside a running Kubernetes Pod container.
func PodVFSStat(ctx context.Context, cli *Client, ns, pod, container, targetPath string) (protocol.FileEntry, error) {
	clean := cleanContainerPath(targetPath)
	cmd := fmt.Sprintf("stat -c '%%f|%%s|%%Y|%%U|%%G' %s 2>&1", ShellQuote(clean))
	out, err := cli.ExecPodOneShot(ctx, ns, pod, container, cmd)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	line := strings.TrimSpace(string(out))
	lower := strings.ToLower(line)
	if strings.Contains(lower, "no such file") || strings.Contains(lower, "cannot stat") {
		return protocol.FileEntry{}, fs.ErrNotExist
	}
	if strings.Contains(lower, "permission denied") {
		return protocol.FileEntry{}, fs.ErrPermission
	}
	parts := strings.Split(line, "|")
	if len(parts) < 5 {
		return protocol.FileEntry{}, fmt.Errorf("k8s vfs: unexpected stat output for %s: %q", clean, line)
	}
	fMode, isDir := parseLinuxHexMode(parts[0])
	sz, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
	mt, _ := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
	name := path.Base(clean)
	if clean == "/" {
		name = "/"
	}
	return protocol.FileEntry{
		Name:    name,
		Path:    clean,
		Size:    sz,
		Mode:    fMode,
		ModTime: time.Unix(mt, 0),
		IsDir:   isDir,
		Owner:   strings.TrimSpace(parts[3]),
		Group:   strings.TrimSpace(parts[4]),
	}, nil
}

// PodVFSReadDir lists directory entries inside a Kubernetes Pod container.
func PodVFSReadDir(ctx context.Context, cli *Client, ns, pod, container, dirPath string) ([]protocol.FileEntry, error) {
	clean := cleanContainerPath(dirPath)
	cmd := fmt.Sprintf(
		"cd %s 2>&1 && for f in * .[!.]* ..?*; do [ -e \"$f\" ] || [ -L \"$f\" ] || continue; stat -c '%%f|%%s|%%Y|%%U|%%G|%%n' \"$f\" 2>/dev/null; done",
		ShellQuote(clean),
	)
	out, err := cli.ExecPodOneShot(ctx, ns, pod, container, cmd)
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(strings.ReplaceAll(string(out), "\r\n", "\n"))
	lower := strings.ToLower(text)
	if strings.Contains(lower, "permission denied") {
		return nil, fmt.Errorf("k8s vfs: %s: permission denied", clean)
	}
	if strings.Contains(lower, "no such file") || strings.Contains(lower, "can't cd") {
		return nil, fmt.Errorf("k8s vfs: %s: %w", clean, fs.ErrNotExist)
	}
	if text == "" {
		return nil, nil
	}

	var entries []protocol.FileEntry
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		parts := strings.SplitN(ln, "|", 6)
		if len(parts) < 6 {
			continue
		}
		name := strings.TrimSpace(parts[5])
		if name == "" || name == "." || name == ".." {
			continue
		}
		fMode, isDir := parseLinuxHexMode(parts[0])
		sz, _ := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		mt, _ := strconv.ParseInt(strings.TrimSpace(parts[2]), 10, 64)
		entries = append(entries, protocol.FileEntry{
			Name:    name,
			Path:    path.Join(clean, name),
			Size:    sz,
			Mode:    fMode,
			ModTime: time.Unix(mt, 0),
			IsDir:   isDir,
			Owner:   strings.TrimSpace(parts[3]),
			Group:   strings.TrimSpace(parts[4]),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries, nil
}

// PodVFSOpenReader streams a file from a Kubernetes Pod container over a single exec WebSocket stream without full-file buffering.
func PodVFSOpenReader(ctx context.Context, cli *Client, ns, pod, container, targetPath string, offset int64) (io.ReadCloser, error) {
	clean := cleanContainerPath(targetPath)
	st, err := PodVFSStat(ctx, cli, ns, pod, container, clean)
	if err != nil {
		return nil, err
	}
	if st.IsDir {
		return nil, fmt.Errorf("k8s vfs: %s is a directory", clean)
	}
	cmd := "cat " + ShellQuote(clean)
	if offset > 0 {
		cmd = fmt.Sprintf("tail -c +%d %s", offset+1, ShellQuote(clean))
	}
	execSt, err := cli.ExecPodInteractive(ctx, ns, pod, container, []string{"/bin/sh", "-c", cmd}, false)
	if err != nil {
		return nil, err
	}
	return &podStreamReader{ctx: ctx, st: execSt}, nil
}

type podStreamReader struct {
	ctx        context.Context
	st         *PodExecStream
	closeOnce  sync.Once
	closedFlag atomic.Bool
}

func (r *podStreamReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		_ = r.Close()
		return 0, err
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-r.ctx.Done():
			_ = r.Close()
		case <-done:
		}
	}()
	n, err := r.st.Read(p)
	if r.ctx.Err() != nil && err != nil {
		return n, r.ctx.Err()
	}
	return n, err
}

func (r *podStreamReader) Close() error {
	var err error
	r.closeOnce.Do(func() {
		r.closedFlag.Store(true)
		err = r.st.Close()
	})
	return err
}

const podVFSStreamChunkBytes = 24 * 1024

// PodVFSOpenWriter uploads or overwrites a file inside a Kubernetes Pod container over a single
// interactive non-TTY `/bin/sh` WebSocket channel using bounded 24 KiB chunks and exit verification.
func PodVFSOpenWriter(ctx context.Context, cli *Client, ns, pod, container, targetPath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	clean := cleanContainerPath(targetPath)
	perm := opts.Perm.Perm()
	if perm == 0 {
		perm = 0o644
	}
	execSt, err := cli.ExecPodInteractive(ctx, ns, pod, container, []string{"/bin/sh"}, false)
	if err != nil {
		return nil, err
	}
	w := &podFileWriter{
		ctx:       ctx,
		cli:       cli,
		st:        execSt,
		cleanPath: clean,
		perm:      perm,
		appendMod: opts.Append,
	}
	parent := path.Dir(clean)
	initOp := fmt.Sprintf("mkdir -p %s", ShellQuote(parent))
	if !opts.Append {
		initOp += " && : > " + ShellQuote(clean)
	}
	if err := w.execCheckedStep(initOp, "__MYTERM_VFS_INIT_OK__", "__MYTERM_VFS_INIT_ERR__"); err != nil {
		_ = execSt.Close()
		return nil, err
	}
	return w, nil
}

type podFileWriter struct {
	mu        sync.Mutex
	ctx       context.Context
	cli       *Client
	st        *PodExecStream
	cleanPath string
	perm      fs.FileMode
	appendMod bool
	buf       bytes.Buffer
	wsticky   error
	closed    bool
}

func (w *podFileWriter) execCheckedStep(cmd, okToken, errToken string) error {
	if err := w.ctx.Err(); err != nil {
		_ = w.st.Close()
		return err
	}
	line := fmt.Sprintf("{ %s; } && echo %s || echo %s\n", cmd, okToken, errToken)
	if _, err := io.WriteString(w.st, line); err != nil {
		return err
	}
	var out bytes.Buffer
	tmp := make([]byte, 1024)
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-w.ctx.Done():
			_ = w.st.Close()
		case <-done:
		}
	}()
	for {
		n, err := w.st.Read(tmp)
		if n > 0 {
			out.Write(tmp[:n])
			s := out.String()
			if strings.Contains(s, errToken) || strings.Contains(strings.ToLower(s), "permission denied") || strings.Contains(strings.ToLower(s), "no space left") {
				msg := strings.TrimSpace(strings.ReplaceAll(s, errToken, ""))
				if msg == "" {
					msg = "remote write command failed"
				}
				return fmt.Errorf("k8s vfs: %s: %s", w.cleanPath, msg)
			}
			if strings.Contains(s, okToken) {
				return nil
			}
		}
		if err != nil {
			if cErr := w.ctx.Err(); cErr != nil {
				return cErr
			}
			return fmt.Errorf("k8s vfs: stream terminated before %s confirmation: %w", w.cleanPath, err)
		}
	}
}

func (w *podFileWriter) flushChunkLocked(chunk []byte) error {
	if len(chunk) == 0 {
		return nil
	}
	b64 := base64.StdEncoding.EncodeToString(chunk)
	chunkCmd := fmt.Sprintf("printf '%%s' '%s' | base64 -d >> %s", b64, ShellQuote(w.cleanPath))
	return w.execCheckedStep(chunkCmd, "__MYTERM_VFS_CHK_OK__", "__MYTERM_VFS_CHK_ERR__")
}

func (w *podFileWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if w.wsticky != nil {
		return 0, w.wsticky
	}
	if err := w.ctx.Err(); err != nil {
		w.wsticky = err
		_ = w.st.Close()
		return 0, err
	}
	written := 0
	for len(p) > 0 {
		space := podVFSStreamChunkBytes - w.buf.Len()
		take := len(p)
		if take > space {
			take = space
		}
		_, _ = w.buf.Write(p[:take])
		p = p[take:]
		written += take
		if w.buf.Len() >= podVFSStreamChunkBytes {
			if err := w.flushChunkLocked(w.buf.Bytes()); err != nil {
				w.wsticky = err
				_ = w.st.Close()
				return written, err
			}
			w.buf.Reset()
		}
	}
	return written, nil
}

func (w *podFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.wsticky
	}
	w.closed = true
	defer w.st.Close()

	if w.wsticky != nil {
		return w.wsticky
	}
	if err := w.ctx.Err(); err != nil {
		w.wsticky = err
		return err
	}
	if w.buf.Len() > 0 {
		if err := w.flushChunkLocked(w.buf.Bytes()); err != nil {
			w.wsticky = err
			return err
		}
		w.buf.Reset()
	}
	chmodCmd := fmt.Sprintf("chmod %o %s", w.perm, ShellQuote(w.cleanPath))
	if err := w.execCheckedStep(chmodCmd, "__MYTERM_VFS_END_OK__", "__MYTERM_VFS_END_ERR__"); err != nil {
		w.wsticky = err
		return err
	}
	_, _ = io.WriteString(w.st, "exit\n")
	return nil
}
