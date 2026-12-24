/**
 * @file rdp_remote_vfs.go
 * @brief Full Remote Windows Machine Filesystem Management (`protocol.VFSSession` for Filer) over RDP:
 *        1. Fast automatic OpenSSH SFTP (`:22`) upgrade (`C:/Users/...`, `/C:/`, `/D:/`) when reachable with RDP credentials.
 *        2. Pure-3389 `[MS-RDPEFS]` (`\\tsclient\myterm\.myterm_psvt`) remote PowerShell VFS RPC (`pwd`, `readdir` with
 *           all Windows drives `C:`, `D:`, `stat`, `mkdir`, `remove`, `rename`, streaming `read` & `write`) when `:22` is closed.
 *        3. Seamless local `\\tsclient\myterm` shared-drive fallback (`/RemoteClipboard`, `/SharedDrive`) when offline.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"myterm/pkg/protocol"
)

// RemoteFilesystemCapable is implemented by graphical remote desktop sessions (`*RDPSession`)
// that support browsing the remote Windows host's physical disks (`C:\`, `D:\`, `Desktop`, `Downloads`).
type RemoteFilesystemCapable interface {
	protocol.VFSSession
	HasLiveRemoteFilesystem() bool
	RemoteFilesystemLabel() string
	ConnectRemoteFilesystem(ctx context.Context) (string, error)
}

var _ RemoteFilesystemCapable = (*RDPSession)(nil)

type rdpPSVTVFSRequest struct {
	Op      string `json:"op"`                // "pwd", "readdir", "stat", "mkdir", "remove", "rename", "read", "write"
	Path    string `json:"path,omitempty"`    // "/C:/Users/ZHB" or "/"
	NewPath string `json:"new_path,omitempty"`
	Recurse bool   `json:"recurse,omitempty"`
	Blob    string `json:"blob,omitempty"`    // Filename inside `.myterm_psvt/jobs/` for read/write file payloads
}

type rdpPSVTVFSItem struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	IsDir   bool   `json:"is_dir"`
	ModUnix int64  `json:"mod_unix"`
}

type rdpPSVTVFSResponse struct {
	OK      bool             `json:"ok"`
	Error   string           `json:"error,omitempty"`
	Pwd     string           `json:"pwd,omitempty"`
	Home    string           `json:"home,omitempty"`
	Desktop string           `json:"desktop,omitempty"`
	Entries []rdpPSVTVFSItem `json:"entries,omitempty"`
	Stat    *rdpPSVTVFSItem  `json:"stat,omitempty"`
}

// normalizeRemoteWinVFSPath converts Windows paths (`C:\Users\ZHB` or `C:/Users/ZHB`) into canonical
// slash-prefixed VFS paths (`/C:/Users/ZHB`, `/C:/`, or `/`) so myterm's Filer `..` navigation works uniformly.
func normalizeRemoteWinVFSPath(p string) string {
	s := strings.TrimSpace(strings.ReplaceAll(p, `\`, "/"))
	if s == "" || s == "/" || s == "." {
		return "/"
	}
	if len(s) >= 2 && s[1] == ':' {
		s = "/" + s
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	cleaned := path.Clean(s)
	// Preserve `/C:/` root clarity when path is `/C:`
	if len(cleaned) == 3 && cleaned[0] == '/' && cleaned[2] == ':' {
		return cleaned
	}
	return cleaned
}

// vfsPathToWindowsNative converts `/C:/Users/ZHB/Desktop` or `/C:` into `C:\Users\ZHB\Desktop` or `C:\`.
func vfsPathToWindowsNative(vfsPath string) string {
	vp := normalizeRemoteWinVFSPath(vfsPath)
	if vp == "/" {
		return ""
	}
	trimmed := strings.TrimPrefix(vp, "/")
	if len(trimmed) == 2 && trimmed[1] == ':' {
		return trimmed + `\`
	}
	return filepath.FromSlash(trimmed)
}

func (s *RDPSession) tryEnsureRemoteSFTPVFS(ctx context.Context) protocol.VFSSession {
	s.psMu.Lock()
	if s.remoteSFTPVFS != nil {
		v := s.remoteSFTPVFS
		s.psMu.Unlock()
		return v
	}
	if s.remoteSFTPChecked || s.disableAutoSSH || s.psBootstrapHook != nil ||
		s.cfg.Host == "" || s.cfg.User == "" || s.cfg.Password == "" {
		s.psMu.Unlock()
		return nil
	}
	s.remoteSFTPChecked = true
	s.psMu.Unlock()

	sshAddr := net.JoinHostPort(s.cfg.Host, "22")
	probeCtx, cancel := context.WithTimeout(ctx, 380*time.Millisecond)
	defer cancel()

	dialFn := s.cfg.Dial
	if dialFn == nil {
		var d net.Dialer
		dialFn = d.DialContext
	}
	probeConn, err := dialFn(probeCtx, "tcp", sshAddr)
	if err != nil {
		return nil
	}
	_ = probeConn.Close()

	sshUser := s.cfg.User
	if s.cfg.Domain != "" && !strings.Contains(sshUser, `\`) && !strings.Contains(sshUser, "@") {
		sshUser = s.cfg.Domain + `\` + sshUser
	}
	u := &url.URL{
		Scheme: "sftp",
		User:   url.UserPassword(sshUser, s.cfg.Password),
		Host:   sshAddr,
	}
	q := u.Query()
	q.Set("connect_timeout", "3s")
	u.RawQuery = q.Encode()

	reg := protocol.NewDefaultRegistry()
	openCtx, openCancel := context.WithTimeout(ctx, 3*time.Second)
	defer openCancel()
	sess, err := reg.OpenURI(openCtx, u.String())
	if err != nil {
		return nil
	}
	vfsSess, ok := sess.(protocol.VFSSession)
	if !ok {
		_ = sess.Close()
		return nil
	}

	s.psMu.Lock()
	if s.remoteSFTPVFS == nil {
		s.remoteSFTPVFS = vfsSess
	} else {
		_ = vfsSess.Close()
		vfsSess = s.remoteSFTPVFS
	}
	s.psMu.Unlock()
	s.plog.Logf("RDP-VFS: attached remote Windows SFTP filesystem (:22) for %s", s.cfg.Host)
	return vfsSess
}

// HasLiveRemoteFilesystem reports whether this RDP session is actively backed by remote Windows SFTP or `.myterm_psvt` VFS.
func (s *RDPSession) HasLiveRemoteFilesystem() bool {
	s.psMu.Lock()
	hasSFTP := s.remoteSFTPVFS != nil
	s.psMu.Unlock()
	if hasSFTP {
		return true
	}
	psvtRoot := filepath.Join(s.SharedDriveDir(), ".myterm_psvt")
	return isPSVTDaemonAlive(psvtRoot)
}

// RemoteFilesystemLabel returns a concise human-readable status label for the left Filer header.
func (s *RDPSession) RemoteFilesystemLabel() string {
	s.psMu.Lock()
	hasSFTP := s.remoteSFTPVFS != nil
	s.psMu.Unlock()
	if hasSFTP {
		return fmt.Sprintf("远端 Windows 磁盘 (%s · SFTP)", s.cfg.Host)
	}
	psvtRoot := filepath.Join(s.SharedDriveDir(), ".myterm_psvt")
	if isPSVTDaemonAlive(psvtRoot) {
		return fmt.Sprintf("远端 Windows 磁盘 (%s · RDP 通道)", s.cfg.Host)
	}
	return fmt.Sprintf("RDP 共享缓存 (%s)", s.cfg.Host)
}

// ConnectRemoteFilesystem explicitly connects to the remote Windows host's disks (`C:\`, `D:\`, `$HOME`),
// trying SFTP `:22` first and automatically bootstrapping the pure-3389 `.myterm_psvt` agent if `:22` is closed.
func (s *RDPSession) ConnectRemoteFilesystem(ctx context.Context) (string, error) {
	if sftpVFS := s.tryEnsureRemoteSFTPVFS(ctx); sftpVFS != nil {
		pwd, err := sftpVFS.Pwd(ctx)
		if err == nil && pwd != "" {
			return normalizeRemoteWinVFSPath(pwd), nil
		}
		return "/", nil
	}
	if s.viewOnly {
		return "", fmt.Errorf("当前 RDP 会话处于只读观看模式，无法在远端启动文件管理代理")
	}
	if _, err := s.ensurePSVTDispatcherBootstrapped(); err != nil {
		return "", err
	}
	resp, err := s.callPSVTVFS(ctx, rdpPSVTVFSRequest{Op: "pwd"})
	if err != nil {
		return "", err
	}
	if resp.Home != "" {
		return normalizeRemoteWinVFSPath(resp.Home), nil
	}
	if resp.Pwd != "" {
		return normalizeRemoteWinVFSPath(resp.Pwd), nil
	}
	return "/", nil
}

func (s *RDPSession) callPSVTVFS(ctx context.Context, req rdpPSVTVFSRequest) (*rdpPSVTVFSResponse, error) {
	psvtRoot := filepath.Join(s.SharedDriveDir(), ".myterm_psvt")
	if !isPSVTDaemonAlive(psvtRoot) {
		return nil, fmt.Errorf("remote psvt daemon not active")
	}

	seq := s.psSeq.Add(1)
	jobID := fmt.Sprintf("vfs_%04d_%d", seq, time.Now().UnixMilli()%100000)
	respFile := filepath.Join(psvtRoot, "jobs", jobID+".json")
	doneFile := filepath.Join(psvtRoot, "jobs", jobID+".done")
	reqTmp := filepath.Join(psvtRoot, "queue", jobID+".tmp")
	reqFile := filepath.Join(psvtRoot, "queue", jobID+".vfs")

	rawJSON, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(reqTmp, rawJSON, 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(reqTmp, reqFile); err != nil {
		return nil, err
	}

	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.closeCh:
			return nil, fmt.Errorf("rdp session closed")
		case <-ticker.C:
			if _, sErr := os.Stat(doneFile); sErr == nil {
				rawResp, _ := os.ReadFile(respFile)
				_ = os.Remove(respFile)
				_ = os.Remove(doneFile)
				rawResp = bytes.TrimPrefix(rawResp, []byte{0xEF, 0xBB, 0xBF})
				var parsed rdpPSVTVFSResponse
				if uErr := json.Unmarshal(rawResp, &parsed); uErr != nil {
					return nil, fmt.Errorf("invalid remote vfs response: %w", uErr)
				}
				if !parsed.OK {
					if parsed.Error == "" {
						parsed.Error = "remote windows filesystem operation failed"
					}
					return nil, fmt.Errorf("%s", parsed.Error)
				}
				return &parsed, nil
			}
		}
	}
}

func (s *RDPSession) isLocalSharedBridgePath(vp string) bool {
	if vp == "/RemoteClipboard" || strings.HasPrefix(vp, "/RemoteClipboard/") ||
		vp == "/SharedDrive" || strings.HasPrefix(vp, "/SharedDrive/") {
		return true
	}
	return false
}

func (s *RDPSession) mapSharedBridgeSubpath(vp string) string {
	if vp == "/SharedDrive" {
		return "/"
	}
	if strings.HasPrefix(vp, "/SharedDrive/") {
		return strings.TrimPrefix(vp, "/SharedDrive")
	}
	return vp
}

func convertPSVTEntries(items []rdpPSVTVFSItem) []protocol.FileEntry {
	out := make([]protocol.FileEntry, 0, len(items))
	for _, it := range items {
		mode := fs.FileMode(0o644)
		if it.IsDir {
			mode = fs.ModeDir | 0o755
		}
		var mt time.Time
		if it.ModUnix > 0 {
			mt = time.Unix(it.ModUnix, 0)
		}
		out = append(out, protocol.FileEntry{
			Name:    it.Name,
			Path:    normalizeRemoteWinVFSPath(it.Path),
			Size:    it.Size,
			Mode:    mode,
			ModTime: mt,
			IsDir:   it.IsDir,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

type psvtTempReadCloser struct {
	*os.File
	cleanupPath string
}

func (r *psvtTempReadCloser) Close() error {
	err := r.File.Close()
	if r.cleanupPath != "" {
		_ = os.Remove(r.cleanupPath)
	}
	return err
}

type psvtRemoteWriteCloser struct {
	sess       *RDPSession
	remotePath string
	blobName   string
	localPath  string
	file       *os.File
	closed     bool
}

func (w *psvtRemoteWriteCloser) Write(p []byte) (int, error) {
	return w.file.Write(p)
}

func (w *psvtRemoteWriteCloser) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	err := w.file.Close()
	defer os.Remove(w.localPath)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, cErr := w.sess.callPSVTVFS(ctx, rdpPSVTVFSRequest{
		Op:   "write",
		Path: vfsPathToWindowsNative(w.remotePath),
		Blob: w.blobName,
	})
	return cErr
}
