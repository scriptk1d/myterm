/**
 * @file terminal_drop_upload.go
 * @brief TargetOS-aware terminal drag-and-drop (`OnDrop`) and clipboard file/screenshot (`OnPaste`) auto-uploader
 *        to remote SFTP/VFS (supporting both POSIX `/tmp` + single-quote escaping and Windows OpenSSH `AppData/Local/Temp`
 *        + Windows drive-path double-quote escaping), plus local `SSH_AUTH_SOCK` Vault Agent socket exporter.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	mygotransfer "github.com/egoist/mygo/transfer"

	"myterm/pkg/protocol"
	"myterm/pkg/sshagent"
	"myterm/pkg/sysfallback"
)

const clipboardPNGFormat = mygotransfer.Format("image/png")

// posixQuoteRemotePath quotes a remote POSIX path safely for pasting directly onto an interactive POSIX shell prompt,
// stripping any terminal control or newline characters first.
func posixQuoteRemotePath(p string) string {
	clean := sysfallback.SanitizePeerDisplayString(p, 4096)
	return "'" + strings.ReplaceAll(clean, "'", `'\''`) + "'"
}

// isWindowsDriveStylePath reports whether p looks like a Windows drive path (`C:\...`, `C:/...`, or SFTP `/C:/...`).
func isWindowsDriveStylePath(p string) bool {
	s := strings.TrimSpace(p)
	if strings.HasPrefix(s, "/") && len(s) >= 4 && s[2] == ':' && (s[3] == '/' || s[3] == '\\') {
		ch := s[1]
		return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
	}
	if len(s) >= 3 && s[1] == ':' && (s[2] == '/' || s[2] == '\\') {
		ch := s[0]
		return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
	}
	if len(s) == 2 && s[1] == ':' {
		ch := s[0]
		return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
	}
	return false
}

// normalizeWindowsSFTPDir converts a Windows directory path (`C:\Users\Admin` or `C:/Users/Admin` or `/C:/Users/Admin`)
// into a forward-slash SFTP directory path matching OpenSSH for Windows (`sftp-server.exe`) conventions.
func normalizeWindowsSFTPDir(raw string, preferLeadingSlash bool) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	s = strings.TrimRight(s, "/")
	if s == "" {
		return ""
	}
	if len(s) >= 2 && s[1] == ':' {
		if preferLeadingSlash {
			return "/" + s
		}
		return s
	}
	if strings.HasPrefix(s, "/") && len(s) >= 3 && s[2] == ':' {
		if !preferLeadingSlash {
			return s[1:]
		}
		return s
	}
	return s
}

// sftpPathToWindowsShellPath converts an SFTP path on a Windows OpenSSH target (e.g. `/C:/Users/Admin/AppData/Local/Temp/a.png`
// or `C:/Users/Admin/a.png`) into native Windows backslash syntax (`C:\Users\Admin\AppData\Local\Temp\a.png`).
func sftpPathToWindowsShellPath(remoteSFTPPath string) string {
	s := strings.TrimSpace(remoteSFTPPath)
	if strings.HasPrefix(s, "/") && len(s) >= 3 && s[2] == ':' {
		s = s[1:]
	}
	return strings.ReplaceAll(s, "/", "\\")
}

// windowsQuoteRemotePath formats and quotes a remote SFTP path on a Windows target, neutralizing control characters
// and using single-quoted literal syntax whenever PowerShell/cmd expansion metacharacters (`$`, `` ` ``, `%`, `!`) appear.
func windowsQuoteRemotePath(remoteSFTPPath string) string {
	winPath := sysfallback.SanitizePeerDisplayString(sftpPathToWindowsShellPath(remoteSFTPPath), 4096)
	winPath = strings.ReplaceAll(winPath, `"`, "")
	if strings.ContainsAny(winPath, "$`%!") {
		return "'" + strings.ReplaceAll(winPath, "'", "''") + "'"
	}
	return `"` + winPath + `"`
}

// formatRemotePathForShellPaste quotes `remoteSFTPPath` according to the session's detected `targetOS`
// (`"windows"` vs POSIX `"linux"`/`"darwin"`).
func formatRemotePathForShellPaste(remoteSFTPPath, targetOS string) string {
	if targetOS == "windows" || isWindowsDriveStylePath(remoteSFTPPath) {
		return windowsQuoteRemotePath(remoteSFTPPath)
	}
	return posixQuoteRemotePath(remoteSFTPPath)
}

// resolveRemoteTerminalUploadDir determines the safest writable SFTP upload directory and effective TargetOS
// for dropped files and pasted clipboard screenshots.
func resolveRemoteTerminalUploadDir(ctx context.Context, tab *TabSession, vfs protocol.VFSSession) (remoteDir string, effectiveOS string) {
	effectiveOS = PeekTabTargetOS(tab)
	var vfsPwd string
	if vfs != nil {
		if pwd, err := vfs.Pwd(ctx); err == nil {
			vfsPwd = strings.TrimSpace(pwd)
			if isWindowsDriveStylePath(vfsPwd) {
				effectiveOS = "windows"
			}
		}
	}

	if effectiveOS == "windows" {
		preferSlash := strings.HasPrefix(vfsPwd, "/") || vfsPwd == ""
		if tab != nil {
			if cwd := strings.TrimSpace(tab.CurrentWorkDir()); isWindowsDriveStylePath(cwd) {
				return normalizeWindowsSFTPDir(cwd, preferSlash), "windows"
			}
			if tab.CmdTracker != nil {
				if oscDir := strings.TrimSpace(tab.CmdTracker.CurrentWorkingDir()); isWindowsDriveStylePath(oscDir) {
					return normalizeWindowsSFTPDir(oscDir, preferSlash), "windows"
				}
			}
		}
		if vfsPwd != "" {
			normHome := normalizeWindowsSFTPDir(vfsPwd, preferSlash)
			// Prefer the user's Windows temp folder (`<Home>/AppData/Local/Temp`) when present on SFTP, else `<Home>`.
			candTemp := path.Join(normHome, "AppData/Local/Temp")
			if vfs != nil {
				if fi, err := vfs.Stat(ctx, candTemp); err == nil && fi.IsDir {
					return candTemp, "windows"
				}
			}
			return normHome, "windows"
		}
		if tab != nil {
			if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil {
				if out, err := sshSess.ExecCommand(ctx, "cmd.exe /d /c echo %TEMP%"); err == nil {
					if tp := strings.TrimSpace(out); isWindowsDriveStylePath(tp) {
						return normalizeWindowsSFTPDir(tp, preferSlash), "windows"
					}
				}
			}
		}
		return "/C:/Windows/Temp", "windows"
	}

	if tab != nil {
		if cwd := strings.TrimSpace(tab.CurrentWorkDir()); strings.HasPrefix(cwd, "/") {
			return cwd, effectiveOS
		}
		if tab.CmdTracker != nil {
			if oscDir := strings.TrimSpace(tab.CmdTracker.CurrentWorkingDir()); strings.HasPrefix(oscDir, "/") {
				return oscDir, effectiveOS
			}
		}
	}
	if strings.HasPrefix(vfsPwd, "/") {
		return vfsPwd, effectiveOS
	}
	if tab != nil {
		if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil {
			if out, err := sshSess.ExecCommand(ctx, sysfallback.POSIXWritableTempDirProbeCommand()); err == nil {
				if td := strings.TrimSpace(out); strings.HasPrefix(td, "/") {
					return td, effectiveOS
				}
			}
		}
	}
	if vfs != nil {
		for _, cand := range []string{"/tmp", "/var/tmp", "/dev/shm", "/data/local/tmp"} {
			if fi, err := vfs.Stat(ctx, cand); err == nil && fi.IsDir {
				return cand, effectiveOS
			}
		}
	}
	return "/tmp", effectiveOS
}

// HandleTerminalFileDrop intercepts OS file drag-and-drop events on a terminal tab:
//   - On remote VFS-capable tabs (such as SSH), uploads the dropped local files into the active remote working directory
//     and pastes their TargetOS-quoted remote paths onto the terminal prompt.
//   - On local shell tabs, returns false so the native terminal pastes local shell-escaped paths directly.
func (a *AppState) HandleTerminalFileDrop(tab *TabSession, localPaths []string) bool {
	if a == nil || tab == nil || tab.IsLocalTerm || len(localPaths) == 0 {
		return false
	}
	var vfs protocol.VFSSession
	if sess := tab.Session(); sess != nil {
		vfs, _ = sess.(protocol.VFSSession)
	}
	if vfs == nil {
		return false
	}

	var validFiles []string
	for _, lp := range localPaths {
		clean := strings.TrimSpace(lp)
		if clean == "" {
			continue
		}
		if st, err := os.Stat(clean); err == nil && !st.IsDir() {
			validFiles = append(validFiles, clean)
		}
	}
	if len(validFiles) == 0 {
		return false
	}

	a.StatusBanner.Set(fmt.Sprintf("Uploading %d dropped file(s) to remote terminal CWD…", len(validFiles)))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		remoteDir, targetOS := resolveRemoteTerminalUploadDir(ctx, tab, vfs)
		if targetOS == "windows" {
			a.PostUI(func() { a.SetTabTargetOS(tab, "windows") })
		}

		tabProg := TabTransferProgressState(tab)
		var totalBatchBytes int64
		for _, lf := range validFiles {
			if fi, sErr := os.Stat(lf); sErr == nil {
				totalBatchBytes += max(int64(0), fi.Size())
			}
		}
		var cumulativeDone int64
		var uploadedRemotePaths []string
		for idx, localFile := range validFiles {
			f, err := os.Open(localFile)
			if err != nil {
				continue
			}
			st, _ := f.Stat()
			var sz int64
			if st != nil {
				sz = st.Size()
			}
			baseName := filepath.Base(localFile)
			remoteDest := path.Join(remoteDir, baseName)
			wc, err := vfs.OpenWriter(ctx, remoteDest, protocol.WriteOptions{Overwrite: true, TotalSize: sz})
			if err != nil {
				_ = f.Close()
				continue
			}
			lbl := fmt.Sprintf("SFTP ↑ %s (%d/%d)", baseName, idx+1, len(validFiles))
			nCopied, cErr := CopyStreamWithProgress(ctx, wc, f, cumulativeDone, totalBatchBytes, func(done, tot, bps int64) {
				a.UpdateLiveTransferProgress(lbl, done, tot, bps, tabProg)
			})
			cumulativeDone += nCopied
			_ = f.Close()
			wErr := wc.Close()
			if cErr == nil && wErr == nil {
				uploadedRemotePaths = append(uploadedRemotePaths, remoteDest)
			}
		}
		if len(uploadedRemotePaths) > 0 {
			a.CompleteLiveTransferProgress(fmt.Sprintf("SFTP ↑ %d file(s)", len(uploadedRemotePaths)), cumulativeDone, nil, tabProg)
		} else {
			a.CompleteLiveTransferProgress("SFTP ↑ Drop Upload", cumulativeDone, fmt.Errorf("upload failed"), tabProg)
		}

		if len(uploadedRemotePaths) == 0 {
			a.PostUI(func() {
				a.StatusBanner.Set("Remote terminal drop upload failed.")
			})
			return
		}

		var quoted []string
		for _, rp := range uploadedRemotePaths {
			quoted = append(quoted, formatRemotePathForShellPaste(rp, targetOS))
		}
		pastePayload := strings.Join(quoted, " ") + " "
		if tab.StreamFilter != nil {
			_, _ = tab.StreamFilter.Write([]byte(pastePayload))
		} else if ss, ok := tab.Session().(protocol.StreamSession); ok && ss != nil {
			_, _ = ss.Write([]byte(pastePayload))
		}

		dispDir := remoteDir
		if targetOS == "windows" {
			dispDir = sftpPathToWindowsShellPath(remoteDir)
		}
		a.PostUI(func() {
			a.StatusBanner.Set(fmt.Sprintf("Uploaded & inserted %d remote path(s) -> %s", len(uploadedRemotePaths), dispDir))
		})
	}()
	return true
}

// HandleTerminalRichPaste intercepts file-clipboard and PNG-screenshot pastes on remote SSH terminals,
// uploading them automatically over multiplexed SFTP and pasting the resulting remote path onto the shell prompt.
func (a *AppState) HandleTerminalRichPaste(tab *TabSession, d mygotransfer.Data) bool {
	if a == nil || tab == nil {
		return false
	}
	if !tab.IsLocalTerm {
		// 1. Copied OS files in clipboard -> upload to remote CWD
		if files, err := d.Files(); err == nil && len(files) > 0 {
			if a.HandleTerminalFileDrop(tab, files) {
				return true
			}
		}
		// 2. Pure screenshot PNG in clipboard (when no plain text representation is present) -> upload PNG to remote CWD
		if _, txtErr := d.Read(mygotransfer.Text); txtErr != nil {
			if pngBytes, pngErr := d.Read(clipboardPNGFormat); pngErr == nil && len(pngBytes) > 0 {
				if a.UploadBytesToRemoteTerminalPrompt(tab, fmt.Sprintf("clipboard-%s.png", time.Now().Format("20060102-150405")), pngBytes) {
					return true
				}
			}
		}
	}

	if b, pErr := d.Read(mygotransfer.Text); pErr == nil && len(b) > 0 {
		if a.InterceptOrAllowPaste(tab, string(b), false) {
			return true
		}
	}
	return false
}

// UploadBytesToRemoteTerminalPrompt streams an in-memory artifact (such as a clipboard PNG screenshot)
// to the active remote terminal's working directory and writes its TargetOS-quoted path onto the prompt.
func (a *AppState) UploadBytesToRemoteTerminalPrompt(tab *TabSession, filename string, payload []byte) bool {
	if a == nil || tab == nil || tab.IsLocalTerm || len(payload) == 0 {
		return false
	}
	var vfs protocol.VFSSession
	if sess := tab.Session(); sess != nil {
		vfs, _ = sess.(protocol.VFSSession)
	}
	if vfs == nil {
		return false
	}

	cleanName := filepath.Base(strings.TrimSpace(filename))
	if cleanName == "" || cleanName == "." {
		cleanName = "paste.bin"
	}
	dataCopy := append([]byte(nil), payload...)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		remoteDir, targetOS := resolveRemoteTerminalUploadDir(ctx, tab, vfs)
		if targetOS == "windows" {
			a.PostUI(func() { a.SetTabTargetOS(tab, "windows") })
		}
		remoteDest := path.Join(remoteDir, cleanName)

		tabProg := TabTransferProgressState(tab)
		totSz := int64(len(dataCopy))
		wc, err := vfs.OpenWriter(ctx, remoteDest, protocol.WriteOptions{Overwrite: true, TotalSize: totSz})
		if err != nil {
			a.CompleteLiveTransferProgress("CLIP ↑ "+cleanName, totSz, err, tabProg)
			a.PostUI(func() { a.StatusBanner.Set("Clipboard upload error: " + err.Error()) })
			return
		}
		_, cErr := CopyStreamWithProgress(ctx, wc, bytes.NewReader(dataCopy), 0, totSz, func(done, tot, bps int64) {
			a.UpdateLiveTransferProgress("CLIP ↑ "+cleanName, done, tot, bps, tabProg)
		})
		wErr := wc.Close()
		if cErr != nil || wErr != nil {
			errOut := cErr
			if errOut == nil {
				errOut = wErr
			}
			a.CompleteLiveTransferProgress("CLIP ↑ "+cleanName, totSz, errOut, tabProg)
			a.PostUI(func() { a.StatusBanner.Set("Clipboard upload write failed") })
			return
		}
		a.CompleteLiveTransferProgress("CLIP ↑ "+cleanName, totSz, nil, tabProg)

		quoted := formatRemotePathForShellPaste(remoteDest, targetOS) + " "
		if tab.StreamFilter != nil {
			_, _ = tab.StreamFilter.Write([]byte(quoted))
		} else if ss, ok := tab.Session().(protocol.StreamSession); ok && ss != nil {
			_, _ = ss.Write([]byte(quoted))
		}
		dispDest := remoteDest
		if targetOS == "windows" {
			dispDest = sftpPathToWindowsShellPath(remoteDest)
		}
		a.PostUI(func() {
			a.StatusBanner.Set("Uploaded clipboard image -> " + dispDest)
		})
	}()
	return true
}

// --- Local `SSH_AUTH_SOCK` Vault Agent Socket Exporter ---

// EnsureLocalAgentSocketServer starts (if not already running) the local `0600` Unix domain socket listener
// exporting `sshagent.DefaultVaultAgent()` to local shell tabs via `SSH_AUTH_SOCK`.
func (a *AppState) EnsureLocalAgentSocketServer() string {
	if a == nil {
		return ""
	}
	if a.ExportLocalAgentSock != nil && !a.ExportLocalAgentSock.Peek() {
		return ""
	}
	a.agentSockMu.Lock()
	defer a.agentSockMu.Unlock()
	if a.localAgentSrv != nil {
		return a.localAgentSrv.SocketPath()
	}
	srv, err := sshagent.DefaultVaultAgent().StartLocalSocketServer("", false)
	if err != nil {
		return ""
	}
	a.localAgentSrv = srv
	return srv.SocketPath()
}

// DisconnectLocalAgentSocketClients severs active local CLI agent socket connections during workspace lock.
func (a *AppState) DisconnectLocalAgentSocketClients() {
	if a == nil {
		return
	}
	a.agentSockMu.Lock()
	srv := a.localAgentSrv
	a.agentSockMu.Unlock()
	if srv != nil {
		srv.DisconnectActiveClients()
	}
}

// StopLocalAgentSocketServer shuts down and unlinks the local `SSH_AUTH_SOCK` listener.
func (a *AppState) StopLocalAgentSocketServer() {
	if a == nil {
		return
	}
	a.agentSockMu.Lock()
	srv := a.localAgentSrv
	a.localAgentSrv = nil
	a.agentSockMu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

// LocalShellExtraEnv returns environment variables injected into local login shell tabs (including `SSH_AUTH_SOCK`).
func (a *AppState) LocalShellExtraEnv() []string {
	if a == nil {
		return nil
	}
	sock := a.EnsureLocalAgentSocketServer()
	if sock == "" {
		return nil
	}
	return []string{"SSH_AUTH_SOCK=" + sock}
}
