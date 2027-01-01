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

// PodVFSOpenReader downloads a file from a Kubernetes Pod container.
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
	raw, err := cli.ExecPodOneShot(ctx, ns, pod, container, cmd)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

// PodVFSOpenWriter uploads or overwrites a file inside a Kubernetes Pod container using chunked Base64 framing.
func PodVFSOpenWriter(ctx context.Context, cli *Client, ns, pod, container, targetPath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	clean := cleanContainerPath(targetPath)
	perm := opts.Perm.Perm()
	if perm == 0 {
		perm = 0o644
	}
	return &podFileWriter{
		ctx:       ctx,
		cli:       cli,
		ns:        ns,
		pod:       pod,
		container: container,
		cleanPath: clean,
		perm:      perm,
		appendMod: opts.Append,
	}, nil
}

type podFileWriter struct {
	ctx       context.Context
	cli       *Client
	ns        string
	pod       string
	container string
	cleanPath string
	perm      fs.FileMode
	appendMod bool
	buf       bytes.Buffer
	closed    bool
}

func (w *podFileWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	return w.buf.Write(p)
}

func (w *podFileWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	data := w.buf.Bytes()

	parent := path.Dir(w.cleanPath)
	initOp := fmt.Sprintf("mkdir -p %s", ShellQuote(parent))
	if !w.appendMod {
		initOp += " && : > " + ShellQuote(w.cleanPath)
	}
	out, err := w.cli.ExecPodOneShot(w.ctx, w.ns, w.pod, w.container, initOp)
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToLower(string(out)), "permission denied") {
		return fmt.Errorf("k8s vfs: write %s: %s", w.cleanPath, strings.TrimSpace(string(out)))
	}

	const chunkBytes = 24 * 1024
	for off := 0; off < len(data); off += chunkBytes {
		end := off + chunkBytes
		if end > len(data) {
			end = len(data)
		}
		b64 := base64.StdEncoding.EncodeToString(data[off:end])
		chunkCmd := fmt.Sprintf("printf '%%s' '%s' | base64 -d >> %s", b64, ShellQuote(w.cleanPath))
		cOut, cErr := w.cli.ExecPodOneShot(w.ctx, w.ns, w.pod, w.container, chunkCmd)
		if cErr != nil {
			return cErr
		}
		if strings.Contains(strings.ToLower(string(cOut)), "permission denied") {
			return fmt.Errorf("k8s vfs: write chunk %s: %s", w.cleanPath, strings.TrimSpace(string(cOut)))
		}
	}
	_, _ = w.cli.ExecPodOneShot(w.ctx, w.ns, w.pod, w.container, fmt.Sprintf("chmod %o %s", w.perm, ShellQuote(w.cleanPath)))
	return nil
}
