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
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	mygotransfer "github.com/scriptk1d/nothing/desktop"

	"myterm/pkg/mydesk"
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
// and using single-quoted literal PowerShell syntax whenever shell/expansion metacharacters (`$`, `` ` ``, `%`, `!`, `&`, `|`, `<`, `>`, `^`, `;`, `(`, `)`) appear.
func windowsQuoteRemotePath(remoteSFTPPath string) string {
	return windowsQuoteRemotePathForShell(remoteSFTPPath, false)
}

func windowsQuoteRemotePathForShell(remoteSFTPPath string, isCmdExe bool) string {
	winPath := sysfallback.SanitizePeerDisplayString(sftpPathToWindowsShellPath(remoteSFTPPath), 4096)
	winPath = strings.ReplaceAll(winPath, `"`, "")
	if isCmdExe {
		// In cmd.exe, single quotes are not literal delimiters; double-quote and double '%' to suppress %VAR% expansion.
		safeCmd := strings.ReplaceAll(winPath, "%", "%%")
		safeCmd = strings.ReplaceAll(safeCmd, "!", "^!")
		return `"` + safeCmd + `"`
	}
	if strings.ContainsAny(winPath, "$`%!&|<>^;()'") {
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

// HandleTerminalFileDrop intercepts OS file/folder drag-and-drop and clipboard file paste events on a terminal tab:
//   - On remote VFS-capable tabs (SSH, MyDesk Remote Terminal `mydesk-sh://`, RDP PowerShell `rdp-ps://`, etc.),
//     uploads the local files/folders into the active remote working directory and pastes their TargetOS-quoted
//     remote Host OS paths onto the terminal prompt.
//   - On local shell tabs, returns false so the native terminal pastes local shell-escaped paths directly.
func (a *AppState) HandleTerminalFileDrop(tab *TabSession, localPaths []string) bool {
	if a == nil || tab == nil || tab.IsLocalTerm || len(localPaths) == 0 {
		return false
	}
	vfs := a.ResolveTabRemoteVFS(tab)
	if vfs == nil {
		return false
	}
	mdCli := a.ResolveTabMyDeskClient(tab)
	if mdCli != nil && !mdCli.AllowFiles() {
		a.StatusBanner.Set(a.TP("mydesk.err_files_disabled"))
		return true
	}

	var validItems []string
	for _, lp := range localPaths {
		clean := strings.TrimSpace(lp)
		if clean == "" {
			continue
		}
		if _, err := os.Stat(clean); err == nil {
			validItems = append(validItems, clean)
		}
	}
	if len(validItems) == 0 {
		return false
	}

	a.StatusBanner.Set(fmt.Sprintf("Uploading %d item(s) to remote terminal CWD…", len(validItems)))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		remoteDir, targetOS := resolveRemoteTerminalUploadDir(ctx, tab, vfs)
		if mdCli != nil {
			if ro := mdCli.RemoteOSName(); ro != "" {
				targetOS = ro
			}
			// For MyDesk PTY shells, use `vfs.Pwd(ctx)` (which maps to `ShellWorkingDir()`, e.g. Home or SharedRootDir)
			// unless the terminal's OSC working directory is explicitly tracked.
			if tab.CurrentWorkDir() == "" && (tab.CmdTracker == nil || tab.CmdTracker.CurrentWorkingDir() == "") {
				if pwd, pErr := vfs.Pwd(ctx); pErr == nil && strings.TrimSpace(pwd) != "" {
					remoteDir = strings.TrimSpace(pwd)
				}
			}
		}
		if targetOS == "windows" {
			a.PostUI(func() { a.SetTabTargetOS(tab, "windows") })
		}

		type uploadFileJob struct {
			localPath  string
			remotePath string
			size       int64
			modTime    time.Time
			topIdx     int // >= 0 when this file itself is a top-level dropped file
		}
		var jobs []uploadFileJob
		var dirsToCreate []string
		var topRemotePaths []string
		var totalBatchBytes int64

		for _, itemPath := range validItems {
			st, err := os.Lstat(itemPath)
			if err != nil || (st.Mode()&os.ModeSymlink != 0) {
				continue
			}
			baseName := sysfallback.CoerceSafeSingleFileName(filepath.Base(itemPath), "")
			if baseName == "" {
				continue
			}
			topRemote := path.Join(remoteDir, baseName)
			if !st.IsDir() {
				topIdx := len(topRemotePaths)
				topRemotePaths = append(topRemotePaths, topRemote)
				jobs = append(jobs, uploadFileJob{
					localPath:  itemPath,
					remotePath: topRemote,
					size:       max(int64(0), st.Size()),
					modTime:    st.ModTime(),
					topIdx:     topIdx,
				})
				totalBatchBytes += max(int64(0), st.Size())
				continue
			}
			dirsToCreate = append(dirsToCreate, topRemote)
			topRemotePaths = append(topRemotePaths, topRemote)
			_ = filepath.WalkDir(itemPath, func(cur string, d fs.DirEntry, wErr error) error {
				if wErr != nil || cur == itemPath {
					return nil
				}
				if d.Type()&os.ModeSymlink != 0 {
					if d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				rel, rErr := filepath.Rel(itemPath, cur)
				if rErr != nil {
					return nil
				}
				rDest := path.Join(topRemote, filepath.ToSlash(rel))
				if d.IsDir() {
					dirsToCreate = append(dirsToCreate, rDest)
					return nil
				}
				info, iErr := d.Info()
				if iErr != nil {
					return nil
				}
				sz := max(int64(0), info.Size())
				jobs = append(jobs, uploadFileJob{
					localPath:  cur,
					remotePath: rDest,
					size:       sz,
					modTime:    info.ModTime(),
					topIdx:     -1,
				})
				totalBatchBytes += sz
				return nil
			})
		}

		for _, rDir := range dirsToCreate {
			_ = vfs.MkdirAll(ctx, rDir, 0o755)
		}

		tabProg := TabTransferProgressState(tab)
		var cumulativeDone int64
		succeededFiles := 0
		skippedTop := make(map[int]bool)
		userSkippedOrCancelled := false
		batch := NewBatchConflictSession()
		isBatch := len(jobs) > 1
		targetLbl := strings.ToUpper(vfs.Protocol()) + ":" + CompactEndpoint(tab.RawURI)
		var lastErr error
		for idx, job := range jobs {
			res, cErr := a.ResolveTransferFileConflict(
				ctx, vfs, targetLbl, path.Dir(job.remotePath), path.Base(job.remotePath),
				SourceFileMeta{Name: path.Base(job.remotePath), Size: job.size, ModTime: job.modTime},
				isBatch, batch,
			)
			if cErr != nil {
				if errors.Is(cErr, ErrTransferCancelledByUser) {
					userSkippedOrCancelled = true
					for k := idx; k < len(jobs); k++ {
						if jobs[k].topIdx >= 0 {
							skippedTop[jobs[k].topIdx] = true
						}
					}
					break
				}
				lastErr = cErr
				continue
			}
			if !res.Proceed {
				userSkippedOrCancelled = true
				if job.topIdx >= 0 {
					skippedTop[job.topIdx] = true
				}
				continue
			}
			job.remotePath = res.FinalPath
			if job.topIdx >= 0 && job.topIdx < len(topRemotePaths) {
				topRemotePaths[job.topIdx] = res.FinalPath
			}

			f, err := os.Open(job.localPath)
			if err != nil {
				lastErr = err
				continue
			}
			baseName := res.FinalName
			wc, err := vfs.OpenWriter(ctx, job.remotePath, protocol.WriteOptions{Overwrite: true, TotalSize: job.size})
			if err != nil {
				lastErr = err
				_ = f.Close()
				continue
			}
			lbl := fmt.Sprintf("VFS ↑ %s (%d/%d)", baseName, idx+1, len(jobs))
			nCopied, cErr := CopyStreamWithProgress(ctx, wc, f, cumulativeDone, totalBatchBytes, func(done, tot, bps int64) {
				a.UpdateLiveTransferProgress(lbl, done, tot, bps, tabProg)
			})
			cumulativeDone += nCopied
			_ = f.Close()
			wErr := wc.Close()
			if cErr == nil && wErr == nil {
				succeededFiles++
			} else if cErr != nil {
				lastErr = cErr
			} else {
				lastErr = wErr
			}
		}

		var activeTopPaths []string
		for i, rp := range topRemotePaths {
			if !skippedTop[i] {
				activeTopPaths = append(activeTopPaths, rp)
			}
		}

		if len(activeTopPaths) == 0 || (len(jobs) > 0 && succeededFiles == 0) {
			if userSkippedOrCancelled && lastErr == nil {
				a.CompleteLiveTransferProgress("VFS ↑ Cancelled", cumulativeDone, nil, tabProg)
				return
			}
			a.CompleteLiveTransferProgress("VFS ↑ Upload", cumulativeDone, fmt.Errorf("upload failed"), tabProg)
			a.PostUI(func() {
				if errors.Is(lastErr, mydesk.ErrVFSDisabled) {
					a.StatusBanner.Set(a.TP("mydesk.err_files_disabled"))
				} else if lastErr != nil {
					a.StatusBanner.Set("Remote terminal file upload failed: " + lastErr.Error())
				} else {
					a.StatusBanner.Set("Remote terminal file upload failed.")
				}
			})
			return
		}
		a.CompleteLiveTransferProgress(fmt.Sprintf("VFS ↑ %d item(s)", len(activeTopPaths)), cumulativeDone, nil, tabProg)

		var quoted []string
		for _, rp := range activeTopPaths {
			shellPath := rp
			if mdCli != nil {
				if resolvedHP, hErr := mdCli.ResolveHostShellPath(ctx, rp); hErr == nil && strings.TrimSpace(resolvedHP) != "" {
					shellPath = resolvedHP
				}
			}
			quoted = append(quoted, formatRemotePathForShellPaste(shellPath, targetOS))
		}
		pastePayload := strings.Join(quoted, " ") + " "
		if tab.StreamFilter != nil {
			_, _ = tab.StreamFilter.Write([]byte(pastePayload))
		} else if ss, ok := tab.Session().(protocol.StreamSession); ok && ss != nil {
			_, _ = ss.Write([]byte(pastePayload))
		}

		dispDir := remoteDir
		if mdCli != nil {
			if resolvedDir, dErr := mdCli.ResolveHostShellPath(ctx, remoteDir); dErr == nil && strings.TrimSpace(resolvedDir) != "" {
				dispDir = resolvedDir
			}
		} else if targetOS == "windows" {
			dispDir = sftpPathToWindowsShellPath(remoteDir)
		}
		a.PostUI(func() {
			a.StatusBanner.Set(fmt.Sprintf("Uploaded & inserted %d remote path(s) -> %s", len(activeTopPaths), dispDir))
		})
	}()
	return true
}

func extractLocalFileURIsFromPasteText(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.Contains(trimmed, "file://") {
		return nil
	}
	var out []string
	for _, ln := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || ln == "copy" || ln == "cut" || strings.HasPrefix(ln, "#") {
			continue
		}
		if !strings.HasPrefix(ln, "file://") {
			return nil
		}
		u, err := url.Parse(ln)
		if err != nil || u.Path == "" {
			return nil
		}
		p := filepath.FromSlash(u.Path)
		if _, sErr := os.Stat(p); sErr == nil {
			out = append(out, filepath.Clean(p))
		}
	}
	return out
}

func clipboardTextMatchesCopiedFileNames(rawTxt string, files []string) bool {
	trimmed := strings.TrimSpace(rawTxt)
	if trimmed == "" {
		return true
	}
	if len(extractLocalFileURIsFromPasteText(trimmed)) > 0 {
		return true
	}
	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	if len(lines) != len(files) {
		return false
	}
	baseSet := make(map[string]bool, len(files)*2)
	for _, f := range files {
		baseSet[filepath.Base(f)] = true
		baseSet[filepath.Clean(f)] = true
	}
	for _, ln := range lines {
		s := strings.TrimSpace(ln)
		if !baseSet[s] {
			return false
		}
	}
	return true
}

// HandleTerminalRichPaste intercepts file-clipboard and PNG-screenshot pastes on remote terminals
// (SSH, MyDesk Remote Terminal `mydesk-sh://`, RDP PowerShell `rdp-ps://`), uploading them automatically
// over multiplexed VFS and pasting the resulting remote path onto the shell prompt.
func (a *AppState) HandleTerminalRichPaste(tab *TabSession, d mygotransfer.Data) bool {
	if a == nil || tab == nil {
		return false
	}
	rawTxtBytes, txtErr := d.Read(mygotransfer.Text)
	rawTxt := string(rawTxtBytes)

	if !tab.IsLocalTerm {
		// 1. Copied OS files/folders in clipboard -> upload to remote CWD (including MyDesk parent VFS!)
		if files, err := d.Files(); err == nil && len(files) > 0 {
			if a.HandleTerminalFileDrop(tab, files) {
				return true
			}
		}
		if uriFiles := extractLocalFileURIsFromPasteText(rawTxt); len(uriFiles) > 0 {
			if a.HandleTerminalFileDrop(tab, uriFiles) {
				return true
			}
		}
		if mygo.App.IsReady() {
			if osFiles := a.ReadFilesFromHostOSClipboard(); len(osFiles) > 0 && (txtErr != nil || clipboardTextMatchesCopiedFileNames(rawTxt, osFiles)) {
				if a.HandleTerminalFileDrop(tab, osFiles) {
					return true
				}
			}
		}
		// 2. Pure screenshot PNG in clipboard (when no plain text representation is present) -> upload PNG to remote CWD
		if txtErr != nil || len(rawTxtBytes) == 0 {
			if pngBytes, pngErr := d.Read(clipboardPNGFormat); pngErr == nil && len(pngBytes) > 0 {
				if a.UploadBytesToRemoteTerminalPrompt(tab, fmt.Sprintf("clipboard-%s.png", time.Now().Format("20060102-150405")), pngBytes) {
					return true
				}
			}
		}
	} else if (txtErr != nil || len(rawTxtBytes) == 0) && tab.Term != nil {
		// Local terminal tab: if OS clipboard holds copied files without plain text (e.g. Windows CF_HDROP), paste escaped local paths!
		if files, err := d.Files(); err == nil && len(files) > 0 {
			var quoted []string
			for _, fp := range files {
				quoted = append(quoted, formatRemotePathForShellPaste(fp, PeekTabTargetOS(tab)))
			}
			tab.Term.Paste(strings.Join(quoted, " ") + " ")
			return true
		}
	}

	if txtErr == nil && len(rawTxtBytes) > 0 {
		if a.InterceptOrAllowPaste(tab, rawTxt, false) {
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
	vfs := a.ResolveTabRemoteVFS(tab)
	if vfs == nil {
		return false
	}
	mdCli := a.ResolveTabMyDeskClient(tab)
	if mdCli != nil && !mdCli.AllowFiles() {
		a.StatusBanner.Set(a.TP("mydesk.err_files_disabled"))
		return true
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
		if mdCli != nil {
			if ro := mdCli.RemoteOSName(); ro != "" {
				targetOS = ro
			}
			if tab.CurrentWorkDir() == "" && (tab.CmdTracker == nil || tab.CmdTracker.CurrentWorkingDir() == "") {
				if pwd, pErr := vfs.Pwd(ctx); pErr == nil && strings.TrimSpace(pwd) != "" {
					remoteDir = strings.TrimSpace(pwd)
				}
			}
		}
		if targetOS == "windows" {
			a.PostUI(func() { a.SetTabTargetOS(tab, "windows") })
		}
		totSz := int64(len(dataCopy))
		targetLbl := strings.ToUpper(vfs.Protocol()) + ":" + CompactEndpoint(tab.RawURI)
		res, cErr := a.ResolveTransferFileConflict(
			ctx, vfs, targetLbl, remoteDir, cleanName,
			SourceFileMeta{Name: cleanName, Size: totSz, ModTime: time.Now()},
			false, nil,
		)
		if cErr != nil || !res.Proceed {
			if cErr != nil && !errors.Is(cErr, ErrTransferCancelledByUser) {
				a.PostUI(func() { a.StatusBanner.Set("Clipboard upload error: " + cErr.Error()) })
			}
			return
		}
		remoteDest := res.FinalPath
		cleanName = res.FinalName

		tabProg := TabTransferProgressState(tab)
		wc, err := vfs.OpenWriter(ctx, remoteDest, protocol.WriteOptions{Overwrite: true, TotalSize: totSz})
		if err != nil {
			a.CompleteLiveTransferProgress("CLIP ↑ "+cleanName, totSz, err, tabProg)
			a.PostUI(func() { a.StatusBanner.Set("Clipboard upload error: " + err.Error()) })
			return
		}
		_, cErr = CopyStreamWithProgress(ctx, wc, bytes.NewReader(dataCopy), 0, totSz, func(done, tot, bps int64) {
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

		shellPath := remoteDest
		if mdCli != nil {
			if resolvedHP, hErr := mdCli.ResolveHostShellPath(ctx, remoteDest); hErr == nil && strings.TrimSpace(resolvedHP) != "" {
				shellPath = resolvedHP
			}
		}
		quoted := formatRemotePathForShellPaste(shellPath, targetOS) + " "
		if tab.StreamFilter != nil {
			_, _ = tab.StreamFilter.Write([]byte(quoted))
		} else if ss, ok := tab.Session().(protocol.StreamSession); ok && ss != nil {
			_, _ = ss.Write([]byte(quoted))
		}
		dispDest := shellPath
		if mdCli == nil && targetOS == "windows" {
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
