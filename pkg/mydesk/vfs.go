// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file vfs.go
 * @brief End-to-end encrypted multiplexed Remote File System (`protocol.VFSSession`) over `MRDP v1`
 *        (`AES-256-GCM` / `ChaCha20-Poly1305` + adaptive SIMD Zstandard record compression), featuring
 *        zero-Base64 compact binary chunk framing (`ProtoCapBinaryVFS`), `4 x 256 KiB` (`1 MiB`) sliding
 *        read/write prefetch pipelines, full authorized host filesystem browsing when `SharedRootDir` is empty,
 *        and strict chroot-style `SharedRootDir` confinement when configured.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"myterm/pkg/protocol"
)

const (
	mydeskVFSChunkSize       = 128 * 1024
	mydeskVFSBinaryChunkSize = 256 * 1024
	mydeskVFSMaxChunkSize    = 512 * 1024
	mydeskVFSPrefetchWindow  = 4
)

// ErrVFSDisabled indicates that file transfer is disabled on the remote MyDesk Host or restricted by View-Only mode.
var ErrVFSDisabled = errors.New("mydesk vfs: file transfer is disabled by remote host")

type vfsRPCRequest struct {
	ReqID     uint64 `json:"req_id"`
	Op        string `json:"op"` // "pwd", "readdir", "stat", "mkdir", "read", "write", "rename", "remove", "chmod"
	Path      string `json:"path,omitempty"`
	NewPath   string `json:"new_path,omitempty"`
	Offset    int64  `json:"offset,omitempty"`
	Length    int    `json:"length,omitempty"`
	Mode      uint32 `json:"mode,omitempty"`
	Truncate  bool   `json:"truncate,omitempty"`
	Append    bool   `json:"append,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
	DataB64   string `json:"data,omitempty"`
	RawData   []byte `json:"-"`
}

type vfsWireEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	ModUnix int64  `json:"mod_unix"`
	IsDir   bool   `json:"is_dir"`
}

type vfsRPCResponse struct {
	ReqID    uint64         `json:"req_id"`
	Err      string         `json:"err,omitempty"`
	Pwd      string         `json:"pwd,omitempty"`
	HostPath string         `json:"host_path,omitempty"`
	Entry    *vfsWireEntry  `json:"entry,omitempty"`
	Entries  []vfsWireEntry `json:"entries,omitempty"`
	DataB64  string         `json:"data,omitempty"`
	RawData  []byte         `json:"-"`
	EOF      bool           `json:"eof,omitempty"`
	Written  int            `json:"written,omitempty"`
}

var _ protocol.VFSSession = (*ClientSession)(nil)

func isASCIIAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func normalizeVirtualPath(p string) string {
	s := strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if s == "" || s == "." {
		return "/"
	}
	if len(s) >= 2 && isASCIIAlpha(s[0]) && s[1] == ':' && (len(s) == 2 || s[2] == '/') {
		s = "/" + strings.ToUpper(s[:1]) + s[1:]
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	cleaned := path.Clean(s)
	if cleaned == "." || cleaned == "" {
		return "/"
	}
	if len(cleaned) >= 3 && cleaned[0] == '/' && isASCIIAlpha(cleaned[1]) && cleaned[2] == ':' && (len(cleaned) == 3 || cleaned[3] == '/') {
		cleaned = "/" + strings.ToUpper(cleaned[1:2]) + cleaned[2:]
	}
	return cleaned
}

// CanonicalHostPathToVirtual converts a host OS filesystem path (`C:\Users\alice` or `/home/alice`)
// into a normalized forward-slash MyDesk VFS path (`"/C:/Users/alice"` or `"/home/alice"`).
func CanonicalHostPathToVirtual(hostPath string, goos string) string {
	clean := strings.TrimSpace(strings.ReplaceAll(hostPath, "\\", "/"))
	if clean == "" {
		return "/"
	}
	if goos == "windows" || (len(clean) >= 2 && isASCIIAlpha(clean[0]) && clean[1] == ':') {
		clean = strings.TrimPrefix(clean, "/")
		if len(clean) >= 2 && isASCIIAlpha(clean[0]) && clean[1] == ':' {
			drive := strings.ToUpper(clean[:1])
			rest := strings.TrimPrefix(clean[2:], "/")
			if rest == "" {
				return "/" + drive + ":"
			}
			return path.Clean("/" + drive + ":/" + rest)
		}
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	return path.Clean(clean)
}

// resolveSandboxedHostPath maps a virtual VFS path (`"/"`, `"/docs/a.txt"`) strictly inside non-empty `sharedRoot`,
// preventing `..` or symlink escapes outside `sharedRoot`.
func resolveSandboxedHostPath(sharedRoot, reqVirtualPath string) (hostPath string, canonicalVirt string, err error) {
	root := strings.TrimSpace(sharedRoot)
	if root == "" {
		root = DefaultSandboxedShareDir()
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", "", err
	}
	if evalRoot, eErr := filepath.EvalSymlinks(absRoot); eErr == nil {
		absRoot = evalRoot
	}

	canonicalVirt = normalizeVirtualPath(reqVirtualPath)
	rel := strings.TrimPrefix(canonicalVirt, "/")
	var candidate string
	if rel == "" {
		candidate = absRoot
	} else {
		candidate = filepath.Join(absRoot, filepath.FromSlash(rel))
	}
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return "", "", err
	}
	relCheck, err := filepath.Rel(absRoot, absCand)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", "", errors.New("mydesk vfs: path escapes authorized shared root directory")
	}

	// Verify existing ancestor symlinks do not escape absRoot.
	probe := absCand
	for {
		if _, stErr := os.Lstat(probe); stErr == nil {
			resolvedProbe, symErr := filepath.EvalSymlinks(probe)
			if symErr == nil {
				symRel, rErr := filepath.Rel(absRoot, resolvedProbe)
				if rErr != nil || symRel == ".." || strings.HasPrefix(symRel, ".."+string(filepath.Separator)) {
					return "", "", errors.New("mydesk vfs: symlink target escapes authorized shared root directory")
				}
			}
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	return absCand, canonicalVirt, nil
}

// resolveHostVFSPath resolves `reqVirtualPath` either inside `sharedRoot` (when `sharedRoot != ""`)
// or across the authorized host OS filesystem (when `sharedRoot == ""` and `AllowFiles` was explicitly granted).
func resolveHostVFSPath(sharedRoot, reqVirtualPath, goos string) (hostPath string, canonicalVirt string, isWinDriveRoot bool, err error) {
	if strings.ContainsRune(reqVirtualPath, 0) {
		return "", "", false, errors.New("mydesk vfs: invalid NUL byte in path")
	}
	if strings.TrimSpace(sharedRoot) != "" {
		hp, vp, sErr := resolveSandboxedHostPath(sharedRoot, reqVirtualPath)
		return hp, vp, false, sErr
	}

	trimmed := strings.TrimSpace(reqVirtualPath)
	if trimmed == "" || trimmed == "~" {
		if home, hErr := os.UserHomeDir(); hErr == nil && strings.TrimSpace(home) != "" {
			return filepath.Clean(home), CanonicalHostPathToVirtual(home, goos), false, nil
		}
	}

	vp := normalizeVirtualPath(reqVirtualPath)
	if goos == "windows" {
		if vp == "/" {
			return "", "/", true, nil
		}
		if len(vp) >= 3 && vp[0] == '/' && isASCIIAlpha(vp[1]) && vp[2] == ':' && (len(vp) == 3 || vp[3] == '/') {
			drive := strings.ToUpper(vp[1:2])
			rest := ""
			if len(vp) > 4 {
				rest = vp[4:]
			}
			if rest == "" {
				return drive + `:\`, "/" + drive + ":", false, nil
			}
			winRest := strings.ReplaceAll(rest, "/", `\`)
			return drive + `:\` + winRest, "/" + drive + ":/" + rest, false, nil
		}
		// Map bare POSIX-style subpath (e.g. "/Desktop") under Windows UserHomeDir
		if home, hErr := os.UserHomeDir(); hErr == nil && strings.TrimSpace(home) != "" {
			joined := filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(vp, "/")))
			return joined, CanonicalHostPathToVirtual(joined, "windows"), false, nil
		}
		return `C:\` + strings.ReplaceAll(strings.TrimPrefix(vp, "/"), "/", `\`), "/C:" + vp, false, nil
	}

	hp := filepath.Clean(filepath.FromSlash(vp))
	if !strings.HasPrefix(hp, string(filepath.Separator)) {
		hp = string(filepath.Separator) + hp
	}
	return hp, vp, false, nil
}

func enumerateWindowsLogicalDriveEntries() []vfsWireEntry {
	now := time.Now().Unix()
	entries := make([]vfsWireEntry, 0, 8)
	for ch := byte('A'); ch <= byte('Z'); ch++ {
		root := string(ch) + `:\`
		fi, err := os.Stat(root)
		if err != nil {
			continue
		}
		modUnix := now
		mode := uint32(fs.ModeDir | 0o755)
		if fi != nil {
			if !fi.ModTime().IsZero() {
				modUnix = fi.ModTime().Unix()
			}
			mode = uint32(fi.Mode() | fs.ModeDir)
		}
		driveName := string(ch) + ":"
		entries = append(entries, vfsWireEntry{
			Name:    driveName,
			Path:    "/" + driveName,
			Size:    0,
			Mode:    mode,
			ModUnix: modUnix,
			IsDir:   true,
		})
	}
	return entries
}

func fileInfoToWireEntry(fi fs.FileInfo, virtPath string) vfsWireEntry {
	return vfsWireEntry{
		Name:    fi.Name(),
		Path:    virtPath,
		Size:    fi.Size(),
		Mode:    uint32(fi.Mode()),
		ModUnix: fi.ModTime().Unix(),
		IsDir:   fi.IsDir(),
	}
}

func wireEntryToProtocol(w vfsWireEntry) protocol.FileEntry {
	var mt time.Time
	if w.ModUnix > 0 {
		mt = time.Unix(w.ModUnix, 0)
	}
	return protocol.FileEntry{
		Name:    w.Name,
		Path:    w.Path,
		Size:    w.Size,
		Mode:    fs.FileMode(w.Mode),
		ModTime: mt,
		IsDir:   w.IsDir,
	}
}

func (s *HostServer) defaultVirtualPwd() string {
	rootDir := s.SharedRootDir()
	if strings.TrimSpace(rootDir) != "" {
		return "/"
	}
	if home := strings.TrimSpace(EffectiveInteractiveUserHomeDir()); home != "" {
		return CanonicalHostPathToVirtual(home, runtime.GOOS)
	}
	return "/"
}

func (s *HostServer) handleVFSRequest(v *hostViewer, payload []byte) {
	if err := RunAsInteractiveDesktopUser(func() {
		s.handleVFSRequestInUserContext(v, payload)
	}); err != nil {
		var req vfsRPCRequest
		if _, _, uErr := decodeBinaryOrJSONEnvelope(payload, &req); uErr == nil && req.ReqID != 0 {
			raw, mErr := json.Marshal(vfsRPCResponse{ReqID: req.ReqID, Err: err.Error()})
			if mErr == nil {
				_ = v.encConn.WriteMessage(MsgVFSResp, raw)
			}
		}
	}
}

func (s *HostServer) handleVFSRequestInUserContext(v *hostViewer, payload []byte) {
	var req vfsRPCRequest
	rawBin, isBinReq, err := decodeBinaryOrJSONEnvelope(payload, &req)
	if err != nil {
		return
	}
	if isBinReq {
		req.RawData = rawBin
	}
	useBinaryResp := isBinReq || (v != nil && (v.protoCaps&ProtoCapBinaryVFS) != 0)

	resp := vfsRPCResponse{ReqID: req.ReqID}
	sendResp := func() {
		var raw []byte
		var mErr error
		if useBinaryResp && len(resp.RawData) > 0 {
			raw, mErr = encodeBinaryEnvelope(resp, resp.RawData)
		} else {
			if len(resp.RawData) > 0 && resp.DataB64 == "" {
				resp.DataB64 = base64.StdEncoding.EncodeToString(resp.RawData)
			}
			raw, mErr = json.Marshal(resp)
		}
		if mErr == nil {
			_ = v.encConn.WriteMessage(MsgVFSResp, raw)
		}
	}

	if !s.viewerCanFiles(v) {
		resp.Err = ErrVFSDisabled.Error()
		sendResp()
		return
	}

	rootDir := s.SharedRootDir()

	switch req.Op {
	case "pwd":
		resp.Pwd = s.defaultVirtualPwd()
		resp.HostPath = s.ShellWorkingDir()
		sendResp()

	case "stat":
		hp, vp, isWinRoot, err := resolveHostVFSPath(rootDir, req.Path, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if isWinRoot {
			resp.Entry = &vfsWireEntry{
				Name:    "/",
				Path:    "/",
				Mode:    uint32(fs.ModeDir | 0o755),
				ModUnix: time.Now().Unix(),
				IsDir:   true,
			}
			sendResp()
			return
		}
		fi, err := os.Stat(hp)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		resp.HostPath = hp
		we := fileInfoToWireEntry(fi, vp)
		if vp == "/" {
			we.Name = "/"
		} else if len(vp) == 3 && vp[0] == '/' && isASCIIAlpha(vp[1]) && vp[2] == ':' {
			we.Name = vp[1:]
		}
		resp.Entry = &we
		sendResp()

	case "readdir":
		hp, vp, isWinRoot, err := resolveHostVFSPath(rootDir, req.Path, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if isWinRoot {
			resp.Entries = enumerateWindowsLogicalDriveEntries()
			sendResp()
			return
		}
		list, err := os.ReadDir(hp)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		entries := make([]vfsWireEntry, 0, len(list))
		for _, de := range list {
			fi, iErr := de.Info()
			if iErr != nil {
				// On Windows, locked system entries like pagefile.sys may fail os.Stat/Info() while DirEntry still knows IsDir!
				childVirt := path.Join(vp, de.Name())
				entries = append(entries, vfsWireEntry{
					Name:  de.Name(),
					Path:  childVirt,
					Mode:  uint32(de.Type()),
					IsDir: de.IsDir(),
				})
				continue
			}
			childVirt := path.Join(vp, de.Name())
			entries = append(entries, fileInfoToWireEntry(fi, childVirt))
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].IsDir != entries[j].IsDir {
				return entries[i].IsDir
			}
			return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
		})
		resp.Entries = entries
		sendResp()

	case "mkdir":
		hp, _, isWinRoot, err := resolveHostVFSPath(rootDir, req.Path, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if isWinRoot {
			resp.Err = "mydesk vfs: cannot create directory directly in virtual drive root"
			sendResp()
			return
		}
		perm := fs.FileMode(req.Mode)
		if perm == 0 {
			perm = 0o755
		}
		if err := os.MkdirAll(hp, perm); err != nil {
			resp.Err = err.Error()
		}
		sendResp()

	case "read":
		hp, _, isWinRoot, err := resolveHostVFSPath(rootDir, req.Path, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if isWinRoot {
			resp.Err = "mydesk vfs: cannot read virtual drive root as file"
			sendResp()
			return
		}
		f, err := os.Open(hp)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		defer f.Close()
		defaultChunk := mydeskVFSChunkSize
		if useBinaryResp {
			defaultChunk = mydeskVFSBinaryChunkSize
		}
		chunkLen := req.Length
		if chunkLen <= 0 || chunkLen > mydeskVFSMaxChunkSize {
			chunkLen = defaultChunk
		}
		buf := make([]byte, chunkLen)
		n, rErr := f.ReadAt(buf, max(int64(0), req.Offset))
		if n > 0 {
			if useBinaryResp {
				resp.RawData = buf[:n]
			} else {
				resp.DataB64 = base64.StdEncoding.EncodeToString(buf[:n])
			}
		}
		if errors.Is(rErr, io.EOF) || n < chunkLen {
			resp.EOF = true
		} else if rErr != nil {
			resp.Err = rErr.Error()
		}
		sendResp()

	case "write":
		hp, vp, isWinRoot, err := resolveHostVFSPath(rootDir, req.Path, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if vp == "/" || isWinRoot {
			resp.Err = "mydesk vfs: cannot overwrite root directory"
			sendResp()
			return
		}
		rawData := req.RawData
		if len(rawData) == 0 && req.DataB64 != "" {
			rawData, err = base64.StdEncoding.DecodeString(req.DataB64)
			if err != nil {
				resp.Err = err.Error()
				sendResp()
				return
			}
		}
		if err := os.MkdirAll(filepath.Dir(hp), 0o755); err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		perm := fs.FileMode(req.Mode)
		if perm == 0 {
			perm = 0o644
		}
		flags := os.O_CREATE | os.O_WRONLY
		if req.Truncate {
			flags |= os.O_TRUNC
		} else if req.Append {
			flags |= os.O_APPEND
		}
		f, err := os.OpenFile(hp, flags, perm)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		defer f.Close()
		var n int
		if !req.Append && !req.Truncate && req.Offset > 0 {
			n, err = f.WriteAt(rawData, req.Offset)
		} else {
			n, err = f.Write(rawData)
		}
		if err != nil {
			resp.Err = err.Error()
		}
		resp.Written = n
		sendResp()

	case "rename":
		oldHP, oldVP, oldRoot, err := resolveHostVFSPath(rootDir, req.Path, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		newHP, newVP, newRoot, err := resolveHostVFSPath(rootDir, req.NewPath, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if oldVP == "/" || newVP == "/" || oldRoot || newRoot {
			resp.Err = "mydesk vfs: cannot rename root directory"
			sendResp()
			return
		}
		if err := os.MkdirAll(filepath.Dir(newHP), 0o755); err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if err := os.Rename(oldHP, newHP); err != nil {
			resp.Err = err.Error()
		}
		sendResp()

	case "remove":
		hp, vp, isWinRoot, err := resolveHostVFSPath(rootDir, req.Path, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if vp == "/" || isWinRoot || (len(vp) == 3 && vp[0] == '/' && isASCIIAlpha(vp[1]) && vp[2] == ':') {
			resp.Err = "mydesk vfs: refusing to delete root or drive directory"
			sendResp()
			return
		}
		if req.Recursive {
			err = os.RemoveAll(hp)
		} else {
			err = os.Remove(hp)
		}
		if err != nil {
			resp.Err = err.Error()
		}
		sendResp()

	case "chmod":
		hp, _, isWinRoot, err := resolveHostVFSPath(rootDir, req.Path, runtime.GOOS)
		if err != nil {
			resp.Err = err.Error()
			sendResp()
			return
		}
		if isWinRoot {
			resp.Err = "mydesk vfs: cannot chmod virtual drive root"
			sendResp()
			return
		}
		if err := os.Chmod(hp, fs.FileMode(req.Mode)); err != nil {
			resp.Err = err.Error()
		}
		sendResp()

	default:
		resp.Err = "mydesk vfs: unknown operation " + req.Op
		sendResp()
	}
}

// ResolveHostShellPath resolves a virtual MyDesk VFS path (such as `"/report.pdf"` inside a sandboxed `SharedRootDir`
// or `"/Users/alice/report.pdf"`) into the exact Host OS filesystem path seen by remote PTY shells.
func (c *ClientSession) ResolveHostShellPath(ctx context.Context, virtPath string) (string, error) {
	if c == nil {
		return virtPath, errors.New("nil mydesk client session")
	}
	resp, err := c.callVFS(ctx, vfsRPCRequest{
		Op:   "stat",
		Path: normalizeVirtualPath(virtPath),
	})
	if err != nil {
		return virtPath, err
	}
	if strings.TrimSpace(resp.HostPath) != "" {
		return resp.HostPath, nil
	}
	return virtPath, nil
}

func (c *ClientSession) waitForInitialFilesPermission(ctx context.Context) bool {
	if c.AllowFiles() {
		return true
	}
	if c.viewOnly || time.Since(c.started) > 400*time.Millisecond {
		return c.AllowFiles()
	}
	deadline := time.Now().Add(240 * time.Millisecond)
	for time.Now().Before(deadline) {
		if c.AllowFiles() {
			return true
		}
		select {
		case <-ctx.Done():
			return c.AllowFiles()
		case <-c.closeCh:
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
	return c.AllowFiles()
}

func (c *ClientSession) supportsBinaryVFS() bool {
	return c != nil && (c.negotiatedCaps&ProtoCapBinaryVFS) != 0
}

func (c *ClientSession) effectiveVFSChunkSize() int {
	if c.supportsBinaryVFS() {
		return mydeskVFSBinaryChunkSize
	}
	return mydeskVFSChunkSize
}

func (c *ClientSession) callVFS(ctx context.Context, req vfsRPCRequest) (vfsRPCResponse, error) {
	if !c.waitForInitialFilesPermission(ctx) {
		return vfsRPCResponse{}, ErrVFSDisabled
	}
	reqID := c.nextRPCID.Add(1)
	req.ReqID = reqID
	ch := make(chan vfsRPCResponse, 1)

	c.vfsMu.Lock()
	if c.vfsPending == nil {
		c.vfsPending = make(map[uint64]chan vfsRPCResponse)
	}
	c.vfsPending[reqID] = ch
	c.vfsMu.Unlock()

	defer func() {
		c.vfsMu.Lock()
		delete(c.vfsPending, reqID)
		c.vfsMu.Unlock()
	}()

	var raw []byte
	var err error
	if c.supportsBinaryVFS() && len(req.RawData) > 0 {
		rawPayload := req.RawData
		req.RawData = nil
		req.DataB64 = ""
		raw, err = encodeBinaryEnvelope(req, rawPayload)
	} else {
		if len(req.RawData) > 0 && req.DataB64 == "" {
			req.DataB64 = base64.StdEncoding.EncodeToString(req.RawData)
		}
		req.RawData = nil
		raw, err = json.Marshal(req)
	}
	if err != nil {
		return vfsRPCResponse{}, err
	}
	if err := c.sendEncrypted(MsgVFSReq, raw); err != nil {
		return vfsRPCResponse{}, err
	}

	select {
	case <-ctx.Done():
		return vfsRPCResponse{}, ctx.Err()
	case <-c.closeCh:
		return vfsRPCResponse{}, errors.New("mydesk vfs: session closed")
	case resp := <-ch:
		if resp.Err != "" {
			return resp, errors.New(resp.Err)
		}
		return resp, nil
	}
}

func (c *ClientSession) deliverVFSResponse(payload []byte) {
	var resp vfsRPCResponse
	rawBin, isBin, err := decodeBinaryOrJSONEnvelope(payload, &resp)
	if err != nil {
		return
	}
	if isBin && len(rawBin) > 0 {
		cp := make([]byte, len(rawBin))
		copy(cp, rawBin)
		resp.RawData = cp
	}
	c.vfsMu.Lock()
	ch, ok := c.vfsPending[resp.ReqID]
	c.vfsMu.Unlock()
	if ok {
		select {
		case ch <- resp:
		default:
		}
	}
}

func extractVFSResponseBytes(resp vfsRPCResponse) ([]byte, error) {
	if len(resp.RawData) > 0 {
		return resp.RawData, nil
	}
	if resp.DataB64 != "" {
		return base64.StdEncoding.DecodeString(resp.DataB64)
	}
	return nil, nil
}

// Pwd returns the default virtual working directory (`"/home/user"`, `"/C:/Users/user"`, or `"/"` when sandboxed).
func (c *ClientSession) Pwd(ctx context.Context) (string, error) {
	resp, err := c.callVFS(ctx, vfsRPCRequest{Op: "pwd"})
	if err != nil {
		return "", err
	}
	if resp.Pwd == "" {
		return "/", nil
	}
	return resp.Pwd, nil
}

// ReadDir lists directory entries at `dirPath` (or the remote default home directory when `dirPath` is empty) over E2EE.
func (c *ClientSession) ReadDir(ctx context.Context, dirPath string) ([]protocol.FileEntry, error) {
	p := strings.TrimSpace(dirPath)
	if p != "" {
		p = normalizeVirtualPath(p)
	}
	resp, err := c.callVFS(ctx, vfsRPCRequest{Op: "readdir", Path: p})
	if err != nil {
		return nil, err
	}
	out := make([]protocol.FileEntry, 0, len(resp.Entries))
	for _, we := range resp.Entries {
		out = append(out, wireEntryToProtocol(we))
	}
	return out, nil
}

// Stat queries metadata for `targetPath` over the E2EE MyDesk channel.
func (c *ClientSession) Stat(ctx context.Context, targetPath string) (protocol.FileEntry, error) {
	p := strings.TrimSpace(targetPath)
	if p != "" {
		p = normalizeVirtualPath(p)
	}
	resp, err := c.callVFS(ctx, vfsRPCRequest{Op: "stat", Path: p})
	if err != nil {
		return protocol.FileEntry{}, err
	}
	if resp.Entry == nil {
		return protocol.FileEntry{}, os.ErrNotExist
	}
	return wireEntryToProtocol(*resp.Entry), nil
}

// MkdirAll creates `dirPath` (and parents) on the remote Host.
func (c *ClientSession) MkdirAll(ctx context.Context, dirPath string, perm fs.FileMode) error {
	_, err := c.callVFS(ctx, vfsRPCRequest{
		Op:   "mkdir",
		Path: normalizeVirtualPath(dirPath),
		Mode: uint32(perm),
	})
	return err
}

// Rename moves or renames `oldPath` to `newPath` on the remote Host.
func (c *ClientSession) Rename(ctx context.Context, oldPath, newPath string) error {
	_, err := c.callVFS(ctx, vfsRPCRequest{
		Op:      "rename",
		Path:    normalizeVirtualPath(oldPath),
		NewPath: normalizeVirtualPath(newPath),
	})
	return err
}

// Remove deletes a file or directory on the remote Host.
func (c *ClientSession) Remove(ctx context.Context, targetPath string, recursive bool) error {
	_, err := c.callVFS(ctx, vfsRPCRequest{
		Op:        "remove",
		Path:      normalizeVirtualPath(targetPath),
		Recursive: recursive,
	})
	return err
}

// Chmod updates POSIX permission bits on `targetPath` on the remote Host.
func (c *ClientSession) Chmod(ctx context.Context, targetPath string, mode fs.FileMode) error {
	_, err := c.callVFS(ctx, vfsRPCRequest{
		Op:   "chmod",
		Path: normalizeVirtualPath(targetPath),
		Mode: uint32(mode),
	})
	return err
}

type vfsReadFuture struct {
	offset int64
	reqLen int
	done   chan struct{}
	data   []byte
	eof    bool
	err    error
}

type mydeskVFSReader struct {
	ctx             context.Context
	cancel          context.CancelFunc
	sess            *ClientSession
	vpath           string
	fileSize        int64
	chunkSize       int
	usePipeline     bool
	offset          int64
	nextDispatchOff int64
	inflight        []*vfsReadFuture
	dispatchStopped bool
	buf             []byte
	eof             bool
}

func (r *mydeskVFSReader) fillPrefetchWindow() {
	for !r.dispatchStopped && !r.eof && len(r.inflight) < mydeskVFSPrefetchWindow {
		if r.fileSize > 0 && len(r.inflight) > 0 && r.nextDispatchOff >= r.fileSize {
			break
		}
		fut := &vfsReadFuture{
			offset: r.nextDispatchOff,
			reqLen: r.chunkSize,
			done:   make(chan struct{}),
		}
		r.nextDispatchOff += int64(r.chunkSize)
		r.inflight = append(r.inflight, fut)

		go func(f *vfsReadFuture, reqCtx context.Context, sess *ClientSession, vp string) {
			defer close(f.done)
			cCtx, cancel := context.WithTimeout(reqCtx, 25*time.Second)
			resp, err := sess.callVFS(cCtx, vfsRPCRequest{
				Op:     "read",
				Path:   vp,
				Offset: f.offset,
				Length: f.reqLen,
			})
			cancel()
			if err != nil {
				f.err = err
				return
			}
			chunk, dErr := extractVFSResponseBytes(resp)
			if dErr != nil {
				f.err = dErr
				return
			}
			f.data = chunk
			f.eof = resp.EOF || len(chunk) < f.reqLen
		}(fut, r.ctx, r.sess, r.vpath)
	}
}

func (r *mydeskVFSReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		if !r.usePipeline {
			cCtx, cancel := context.WithTimeout(r.ctx, 25*time.Second)
			resp, err := r.sess.callVFS(cCtx, vfsRPCRequest{
				Op:     "read",
				Path:   r.vpath,
				Offset: r.offset,
				Length: r.chunkSize,
			})
			cancel()
			if err != nil {
				return 0, err
			}
			chunk, dErr := extractVFSResponseBytes(resp)
			if dErr != nil {
				return 0, dErr
			}
			if len(chunk) > 0 {
				r.buf = chunk
				r.offset += int64(len(chunk))
			}
			if resp.EOF || len(r.buf) == 0 {
				r.eof = true
			}
			if len(r.buf) == 0 {
				return 0, io.EOF
			}
		} else {
			r.fillPrefetchWindow()
			if len(r.inflight) == 0 {
				r.eof = true
				return 0, io.EOF
			}
			head := r.inflight[0]
			select {
			case <-head.done:
			case <-r.ctx.Done():
				return 0, r.ctx.Err()
			}
			r.inflight = r.inflight[1:]
			if head.err != nil {
				r.dispatchStopped = true
				return 0, head.err
			}
			if len(head.data) > 0 {
				r.buf = head.data
				r.offset = head.offset + int64(len(head.data))
			}
			if head.eof || len(head.data) == 0 {
				r.eof = true
				r.dispatchStopped = true
				r.inflight = nil
			} else if len(head.data) < head.reqLen {
				// Defensive resync if an underlying FS ever returned a partial non-EOF read.
				r.inflight = nil
				r.nextDispatchOff = r.offset
			}
			r.fillPrefetchWindow()
			if len(r.buf) == 0 {
				return 0, io.EOF
			}
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *mydeskVFSReader) Close() error {
	if r.cancel != nil {
		r.cancel()
	}
	r.inflight = nil
	r.buf = nil
	r.eof = true
	return nil
}

// OpenReader opens a chunked E2EE stream reader for `targetPath` starting at `offset`.
func (c *ClientSession) OpenReader(ctx context.Context, targetPath string, offset int64) (io.ReadCloser, error) {
	vp := normalizeVirtualPath(targetPath)
	st, err := c.Stat(ctx, vp)
	if err != nil {
		return nil, err
	}
	if st.IsDir {
		return nil, errors.New("mydesk vfs: cannot open directory for reading")
	}
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	rCtx, rCancel := context.WithCancel(baseCtx)
	startOff := max(int64(0), offset)
	cSize := c.effectiveVFSChunkSize()
	return &mydeskVFSReader{
		ctx:             rCtx,
		cancel:          rCancel,
		sess:            c,
		vpath:           vp,
		fileSize:        st.Size,
		chunkSize:       cSize,
		usePipeline:     c.supportsBinaryVFS() && (st.Size-startOff > int64(cSize)),
		offset:          startOff,
		nextDispatchOff: startOff,
	}, nil
}

type vfsWriteFuture struct {
	done chan struct{}
	err  error
}

type mydeskVFSWriter struct {
	ctx       context.Context
	cancel    context.CancelFunc
	sess      *ClientSession
	vpath     string
	opts      protocol.WriteOptions
	chunkSize int
	stageBuf  []byte
	inflight  []*vfsWriteFuture
	offset    int64
	first     bool
	closed    bool
	stickyErr error
	mu        sync.Mutex
}

func (w *mydeskVFSWriter) buildWriteRPC(chunk []byte, off int64, trunc bool) vfsRPCRequest {
	req := vfsRPCRequest{
		Op:       "write",
		Path:     w.vpath,
		Offset:   off,
		Mode:     uint32(w.opts.Perm),
		Truncate: trunc,
		Append:   w.opts.Append,
	}
	if len(chunk) > 0 {
		if w.sess.supportsBinaryVFS() {
			cp := make([]byte, len(chunk))
			copy(cp, chunk)
			req.RawData = cp
		} else {
			req.DataB64 = base64.StdEncoding.EncodeToString(chunk)
		}
	}
	return req
}

func (w *mydeskVFSWriter) drainOldestInflightLocked() error {
	if len(w.inflight) == 0 {
		return nil
	}
	head := w.inflight[0]
	w.inflight = w.inflight[1:]
	<-head.done
	if head.err != nil && w.stickyErr == nil {
		w.stickyErr = head.err
	}
	return w.stickyErr
}

func (w *mydeskVFSWriter) drainAllInflightLocked() error {
	for len(w.inflight) > 0 {
		_ = w.drainOldestInflightLocked()
	}
	return w.stickyErr
}

func (w *mydeskVFSWriter) flushChunkLocked(chunk []byte, asyncAllowed bool) error {
	if w.stickyErr != nil {
		return w.stickyErr
	}
	off := w.offset
	trunc := w.first && !w.opts.Append
	req := w.buildWriteRPC(chunk, off, trunc)
	w.first = false
	w.offset += int64(len(chunk))

	// First chunk (directory creation + O_TRUNC) and O_APPEND streams always execute synchronously in strict order.
	if !asyncAllowed || trunc || w.opts.Append || !w.sess.supportsBinaryVFS() {
		if err := w.drainAllInflightLocked(); err != nil {
			return err
		}
		cCtx, cancel := context.WithTimeout(w.ctx, 25*time.Second)
		_, err := w.sess.callVFS(cCtx, req)
		cancel()
		if err != nil {
			w.stickyErr = err
		}
		return w.stickyErr
	}

	if len(w.inflight) >= mydeskVFSPrefetchWindow {
		if err := w.drainOldestInflightLocked(); err != nil {
			return err
		}
	}
	fut := &vfsWriteFuture{done: make(chan struct{})}
	w.inflight = append(w.inflight, fut)
	go func(f *vfsWriteFuture, reqCtx context.Context, sess *ClientSession, r vfsRPCRequest) {
		defer close(f.done)
		cCtx, cancel := context.WithTimeout(reqCtx, 25*time.Second)
		_, f.err = sess.callVFS(cCtx, r)
		cancel()
	}(fut, w.ctx, w.sess, req)
	return nil
}

func (w *mydeskVFSWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if w.stickyErr != nil {
		return 0, w.stickyErr
	}
	total := 0
	for len(p) > 0 {
		space := w.chunkSize - len(w.stageBuf)
		take := min(space, len(p))
		w.stageBuf = append(w.stageBuf, p[:take]...)
		p = p[take:]
		total += take

		if len(w.stageBuf) == w.chunkSize {
			wasFirst := w.first
			if err := w.flushChunkLocked(w.stageBuf, !wasFirst); err != nil {
				w.stageBuf = w.stageBuf[:0]
				return total, err
			}
			w.stageBuf = w.stageBuf[:0]
		}
	}
	return total, nil
}

func (w *mydeskVFSWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.stickyErr
	}
	w.closed = true
	defer func() {
		w.stageBuf = nil
		if w.cancel != nil {
			w.cancel()
		}
	}()

	if len(w.stageBuf) > 0 {
		_ = w.flushChunkLocked(w.stageBuf, false)
		w.stageBuf = w.stageBuf[:0]
	} else if w.first && !w.opts.Append {
		_ = w.flushChunkLocked(nil, false)
	}
	return w.drainAllInflightLocked()
}

// OpenWriter opens a chunked E2EE stream writer for `targetPath` on the remote Host.
func (c *ClientSession) OpenWriter(ctx context.Context, targetPath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	if !c.waitForInitialFilesPermission(ctx) {
		return nil, ErrVFSDisabled
	}
	if opts.Perm == 0 {
		opts.Perm = 0o644
	}
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	wCtx, wCancel := context.WithCancel(baseCtx)
	cSize := c.effectiveVFSChunkSize()
	return &mydeskVFSWriter{
		ctx:       wCtx,
		cancel:    wCancel,
		sess:      c,
		vpath:     normalizeVirtualPath(targetPath),
		opts:      opts,
		chunkSize: cSize,
		stageBuf:  make([]byte, 0, min(cSize, 64*1024)),
		first:     true,
	}, nil
}

// UploadLocalFiles recursively uploads one or more local files or directories into `remoteTargetDir`
// (defaulting to remote `Pwd()` when empty) over the active E2EE MyDesk connection.
func (c *ClientSession) UploadLocalFiles(ctx context.Context, localPaths []string, remoteTargetDir string) (int, error) {
	if !c.waitForInitialFilesPermission(ctx) {
		return 0, ErrVFSDisabled
	}
	dstTrim := strings.TrimSpace(remoteTargetDir)
	if dstTrim == "" {
		if pwd, err := c.Pwd(ctx); err == nil && pwd != "" {
			dstTrim = pwd
		}
	}
	dstBase := normalizeVirtualPath(dstTrim)
	uploaded := 0

	var uploadOne func(localSrc, virtDst string) error
	uploadOne = func(localSrc, virtDst string) error {
		fi, err := os.Stat(localSrc)
		if err != nil {
			return err
		}
		if fi.IsDir() {
			if err := c.MkdirAll(ctx, virtDst, 0o755); err != nil {
				return err
			}
			uploaded++
			entries, err := os.ReadDir(localSrc)
			if err != nil {
				return err
			}
			for _, de := range entries {
				if err := uploadOne(filepath.Join(localSrc, de.Name()), path.Join(virtDst, de.Name())); err != nil {
					return err
				}
			}
			return nil
		}
		inF, err := os.Open(localSrc)
		if err != nil {
			return err
		}
		defer inF.Close()

		perm := fi.Mode().Perm()
		if perm == 0 {
			perm = 0o644
		}
		wr, err := c.OpenWriter(ctx, virtDst, protocol.WriteOptions{
			Perm:      perm,
			Overwrite: true,
			TotalSize: fi.Size(),
		})
		if err != nil {
			return err
		}
		if _, err := io.Copy(wr, inF); err != nil {
			_ = wr.Close()
			return err
		}
		if err := wr.Close(); err != nil {
			return err
		}
		uploaded++
		return nil
	}

	for _, lp := range localPaths {
		cleanLocal := strings.TrimSpace(lp)
		if cleanLocal == "" {
			continue
		}
		baseName := filepath.Base(cleanLocal)
		if baseName == "" || baseName == "." || baseName == string(filepath.Separator) {
			continue
		}
		if err := uploadOne(cleanLocal, path.Join(dstBase, baseName)); err != nil {
			return uploaded, err
		}
	}
	return uploaded, nil
}
