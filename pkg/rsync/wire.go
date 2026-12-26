// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file wire.go
 * @brief Rsync protocol v27 multiplex framing (MPLEX_BASE=7, ignoring MSG_SUCCESS=100), XMIT_* file-list codec, and strict root containment guard.
 * @ingroup rsync
 */
package rsync

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// ProtocolVersion is the standard wire version negotiated with @RSYNCD: 27.0 / 31.0 servers.
	ProtocolVersion = 27

	// Multiplex framing tags (rsync io.c).
	MplexBase  = 7
	MsgData    = 0
	MsgError   = 1
	MsgInfo    = 2
	MsgSuccess = 100 // macOS openrsync emits MSG_SUCCESS; safely ignored.

	// XMIT_* file list flags (rsync flist.h).
	XmitTopDir     = 1 << 0
	XmitSameMode   = 1 << 1
	XmitExtended   = 1 << 2
	XmitSameUID    = 1 << 3
	XmitSameGID    = 1 << 4
	XmitSameName   = 1 << 5
	XmitLongName   = 1 << 6
	XmitSameTime   = 1 << 7
	XmitSameRdev   = 1 << 8
	XmitHardLink   = 1 << 9
	XmitNoContent  = 1 << 10
	XmitSameDevice = 1 << 11
)

// ErrPathTraversal indicates an attempt to escape the allowed module or destination root directory.
var ErrPathTraversal = errors.New("rsync: path traversal rejected")

// SafeJoin resolves rel inside root using filepath.Clean and rejects absolute paths, NUL bytes,
// Windows drive prefixes, or any .. escape outside root.
func SafeJoin(root, rel string) (string, error) {
	if strings.ContainsRune(rel, 0) {
		return "", ErrPathTraversal
	}
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return "", err
	}
	norm := strings.ReplaceAll(rel, "\\", "/")
	if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
		return "", ErrPathTraversal
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", ErrPathTraversal
		}
	}
	cleaned := path.Clean("/" + norm)
	trimmed := strings.TrimPrefix(cleaned, "/")
	if trimmed == "" || trimmed == "." {
		return absRoot, nil
	}
	joined := filepath.Join(absRoot, filepath.FromSlash(trimmed))
	relCheck, err := filepath.Rel(absRoot, joined)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", ErrPathTraversal
	}

	// Enforce canonical symlink confinement against the resolved root (blocking both active and dangling symlink escapes).
	realRoot := absRoot
	if resolvedRoot, rErr := filepath.EvalSymlinks(absRoot); rErr == nil && resolvedRoot != "" {
		realRoot = resolvedRoot
	}
	withinRealRoot := func(cand string) bool {
		rc, rErr := filepath.Rel(realRoot, cand)
		return rErr == nil && rc != ".." && !strings.HasPrefix(rc, ".."+string(filepath.Separator))
	}
	probe := joined
	for {
		fi, lErr := os.Lstat(probe)
		if lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				resolved, sErr := filepath.EvalSymlinks(probe)
				if sErr != nil || !withinRealRoot(resolved) {
					return "", ErrPathTraversal
				}
			} else if resolved, sErr := filepath.EvalSymlinks(probe); sErr == nil {
				if !withinRealRoot(resolved) {
					return "", ErrPathTraversal
				}
			}
			break
		}
		if probe == absRoot {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	return joined, nil
}

// MuxReader unwraps rsync multiplexed frames (MPLEX_BASE=7), forwarding MSG_DATA and safely
// discarding MSG_SUCCESS=100 while optionally invoking onMsg for MSG_INFO / MSG_ERROR.
type MuxReader struct {
	r     io.Reader
	buf   []byte
	onMsg func(tag byte, text string)
}

// NewMuxReader creates a MuxReader over r.
func NewMuxReader(r io.Reader, onMsg func(tag byte, text string)) *MuxReader {
	return &MuxReader{r: r, onMsg: onMsg}
}

func (m *MuxReader) Read(p []byte) (int, error) {
	for len(m.buf) == 0 {
		var hdr [4]byte
		if _, err := io.ReadFull(m.r, hdr[:]); err != nil {
			return 0, err
		}
		raw := binary.LittleEndian.Uint32(hdr[:])
		length := int(raw & 0xffffff)
		tag := int(raw >> 24)
		if tag < MplexBase {
			return 0, fmt.Errorf("rsync: invalid multiplex tag %d", tag)
		}
		code := byte(tag - MplexBase)
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(m.r, payload); err != nil {
				return 0, err
			}
		}
		switch code {
		case MsgData:
			m.buf = payload
		case MsgSuccess:
			// Explicitly ignored for macOS openrsync compatibility.
			continue
		case MsgInfo, MsgError:
			if m.onMsg != nil {
				m.onMsg(code, strings.TrimSpace(string(payload)))
			}
			continue
		default:
			continue
		}
	}
	n := copy(p, m.buf)
	m.buf = m.buf[n:]
	return n, nil
}

// MuxWriter wraps writes into rsync multiplexed MSG_DATA frames (MPLEX_BASE=7).
type MuxWriter struct {
	w io.Writer
}

// NewMuxWriter creates a MuxWriter over w.
func NewMuxWriter(w io.Writer) *MuxWriter {
	return &MuxWriter{w: w}
}

func (m *MuxWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > 0x3fffff {
			chunk = chunk[:0x3fffff]
		}
		if err := m.WriteFrame(MsgData, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

// WriteFrame sends a single multiplexed frame with tag code (e.g. MsgData, MsgInfo, MsgError).
func (m *MuxWriter) WriteFrame(code byte, payload []byte) error {
	var hdr [4]byte
	val := (uint32(MplexBase+code) << 24) | (uint32(len(payload)) & 0xffffff)
	binary.LittleEndian.PutUint32(hdr[:], val)
	if _, err := m.w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		_, err := m.w.Write(payload)
		return err
	}
	return nil
}

// WriteInt32 writes a little-endian 32-bit integer.
func WriteInt32(w io.Writer, v int32) error {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], uint32(v))
	_, err := w.Write(b[:])
	return err
}

// ReadInt32 reads a little-endian 32-bit integer.
func ReadInt32(r io.Reader) (int32, error) {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return int32(binary.LittleEndian.Uint32(b[:])), nil
}

// WriteLongInt writes rsync protocol v27 variable-width 64-bit integer.
func WriteLongInt(w io.Writer, v int64) error {
	if v >= 0 && v <= 0x7fffffff {
		return WriteInt32(w, int32(v))
	}
	if err := WriteInt32(w, -1); err != nil {
		return err
	}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(v))
	_, err := w.Write(b[:])
	return err
}

// ReadLongInt reads rsync protocol v27 variable-width 64-bit integer.
func ReadLongInt(r io.Reader) (int64, error) {
	v, err := ReadInt32(r)
	if err != nil {
		return 0, err
	}
	if v != -1 {
		return int64(v), nil
	}
	var b [8]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return int64(binary.LittleEndian.Uint64(b[:])), nil
}

// ReadLine reads a single LF-terminated line (stripping CR/LF).
func ReadLine(br *bufio.Reader) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// FileItem represents a single entry in an rsync XMIT_* file list.
type FileItem struct {
	Path    string
	Size    int64
	Mode    uint32
	ModTime time.Time
	IsDir   bool
	Link    string
}

// ToFileMode converts Unix/rsync mode bits to Go fs.FileMode.
func (fi FileItem) ToFileMode() fs.FileMode {
	perm := fs.FileMode(fi.Mode & 0777)
	if fi.IsDir || (fi.Mode&0040000) != 0 {
		return fs.ModeDir | perm
	}
	if (fi.Mode & 0120000) == 0120000 {
		return fs.ModeSymlink | perm
	}
	return perm
}

// SortFileItems sorts items identically on sender and receiver.
func SortFileItems(items []FileItem) {
	sort.Slice(items, func(i, j int) bool {
		return items[i].Path < items[j].Path
	})
}

func commonPrefixLen(a, b string) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	i := 0
	for i < n && a[i] == b[i] {
		i++
	}
	if i > 255 {
		return 255
	}
	return i
}

// WriteFileList encodes items in rsync v27 XMIT_* compressed prefix format terminated by a zero byte.
func WriteFileList(w io.Writer, items []FileItem) error {
	SortFileItems(items)
	var lastName string
	var lastMode uint32
	var lastTime int32
	for _, it := range items {
		normPath := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(it.Path, "\\", "/")), "/")
		if normPath == "" {
			normPath = "."
		}
		var flags byte
		sameLen := commonPrefixLen(lastName, normPath)
		if sameLen > 0 {
			flags |= XmitSameName
		}
		suffix := normPath[sameLen:]
		if len(suffix) > 255 {
			flags |= XmitLongName
		}
		mode := it.Mode
		if mode == 0 {
			if it.IsDir {
				mode = 0040755
			} else {
				mode = 0100644
			}
		}
		if mode == lastMode && lastName != "" {
			flags |= XmitSameMode
		}
		mt := int32(it.ModTime.Unix())
		if mt == lastTime && lastName != "" {
			flags |= XmitSameTime
		}
		if flags == 0 {
			flags = XmitExtended
		}
		if _, err := w.Write([]byte{flags}); err != nil {
			return err
		}
		if flags&XmitSameName != 0 {
			if _, err := w.Write([]byte{byte(sameLen)}); err != nil {
				return err
			}
		}
		if flags&XmitLongName != 0 {
			if err := WriteInt32(w, int32(len(suffix))); err != nil {
				return err
			}
		} else {
			if _, err := w.Write([]byte{byte(len(suffix))}); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, suffix); err != nil {
			return err
		}
		if err := WriteLongInt(w, it.Size); err != nil {
			return err
		}
		if flags&XmitSameTime == 0 {
			if err := WriteInt32(w, mt); err != nil {
				return err
			}
			lastTime = mt
		}
		if flags&XmitSameMode == 0 {
			if err := WriteInt32(w, int32(mode)); err != nil {
				return err
			}
			lastMode = mode
		}
		lastName = normPath
	}
	_, err := w.Write([]byte{0})
	return err
}

// ReadFileList decodes an rsync v27 XMIT_* compressed prefix file list.
func ReadFileList(r io.Reader) ([]FileItem, error) {
	var out []FileItem
	var lastName string
	var lastMode uint32
	var lastTime int32
	var fb [1]byte
	for {
		if _, err := io.ReadFull(r, fb[:]); err != nil {
			return nil, err
		}
		flags := fb[0]
		if flags == 0 {
			break
		}
		var sameLen int
		if flags&XmitSameName != 0 {
			if _, err := io.ReadFull(r, fb[:]); err != nil {
				return nil, err
			}
			sameLen = int(fb[0])
		}
		var suffixLen int
		if flags&XmitLongName != 0 {
			l, err := ReadInt32(r)
			if err != nil {
				return nil, err
			}
			suffixLen = int(l)
		} else {
			if _, err := io.ReadFull(r, fb[:]); err != nil {
				return nil, err
			}
			suffixLen = int(fb[0])
		}
		if suffixLen < 0 || suffixLen > 65536 {
			return nil, errors.New("rsync: invalid filename length in file list")
		}
		sb := make([]byte, suffixLen)
		if suffixLen > 0 {
			if _, err := io.ReadFull(r, sb); err != nil {
				return nil, err
			}
		}
		if sameLen > len(lastName) {
			return nil, errors.New("rsync: invalid XMIT_SAME_NAME prefix length")
		}
		fullName := lastName[:sameLen] + string(sb)
		size, err := ReadLongInt(r)
		if err != nil {
			return nil, err
		}
		mt := lastTime
		if flags&XmitSameTime == 0 {
			mt, err = ReadInt32(r)
			if err != nil {
				return nil, err
			}
			lastTime = mt
		}
		mode := lastMode
		if flags&XmitSameMode == 0 {
			mv, err := ReadInt32(r)
			if err != nil {
				return nil, err
			}
			mode = uint32(mv)
			lastMode = mode
		}
		lastName = fullName
		out = append(out, FileItem{
			Path:    fullName,
			Size:    size,
			Mode:    mode,
			ModTime: time.Unix(int64(mt), 0),
			IsDir:   (mode & 0040000) != 0,
		})
	}
	return out, nil
}
