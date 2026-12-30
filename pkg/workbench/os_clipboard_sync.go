// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file os_clipboard_sync.go
 * @brief Native Bidirectional Host OS File & Text Clipboard Synchronization (`CF_HDROP` / `NSPasteboard` /
 *        `x-special/gnome-copied-files` + `text/uri-list` <-> `[MS-RDPECLIP]`), plus Interactive PowerShell VT
 *        (`pure-Go vtterm`) tab/split launcher and remote command execution controller for RDP sessions.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"
	terminal "myterm/pkg/vtterm"
	mygotransfer "github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/sysfallback"
)

// osClipboardGuard tracks the most recent remote-to-local file/text writes so Host OS clipboard change watchers
// never echo remote-pulled items back to the remote RDP desktop.
type osClipboardGuard struct {
	mu                     sync.Mutex
	lastRemoteFilesSig     string
	lastRemoteFilesPaths   []string
	lastRemoteText         string
	watcherStarted         bool
	unwatchFn              func()
}

func canonicalFileListSignature(paths []string) (string, []string) {
	var clean []string
	seen := make(map[string]bool, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		} else {
			p = filepath.Clean(p)
		}
		key := p
		if runtime.GOOS == "windows" {
			key = strings.ToLower(p)
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		clean = append(clean, p)
	}
	if len(clean) == 0 {
		return "", nil
	}
	sorted := append([]string(nil), clean...)
	sort.Strings(sorted)
	var b strings.Builder
	for i, p := range sorted {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(p)
		if fi, err := os.Stat(p); err == nil {
			fmt.Fprintf(&b, ":%d:%d", fi.Size(), fi.ModTime().Unix())
		}
	}
	return b.String(), clean
}

// RecordLocalTextFromRemoteOrApp records text written to the local OS clipboard by myterm itself
// so automatic clipboard sync does not redundantly re-push it to the remote desktop.
func (a *AppState) RecordLocalTextFromRemoteOrApp(text string) {
	if a == nil || text == "" {
		return
	}
	a.clipGuard.mu.Lock()
	a.clipGuard.lastRemoteText = text
	a.clipGuard.mu.Unlock()
}

func (a *AppState) writePathsToOSClipboardCore(cleanPaths []string) error {
	fileData, fErr := mygotransfer.FileData(cleanPaths...)

	if mygo.App.IsReady() {
		if osWriteErr := mygo.Clipboard.WriteFiles(cleanPaths...); osWriteErr != nil {
			pathsCopy := append([]string(nil), cleanPaths...)
			go writeOSFileClipboardFallback(pathsCopy)
		}
		return fErr
	}

	// Headless / ui.Tester path: update bound UI Context clipboard synchronously without overwriting real OS twice.
	a.postMu.RLock()
	ctx := a.uiCtx
	a.postMu.RUnlock()
	if ctx != nil && fErr == nil {
		if a.IsUIThread() {
			ctx.Clipboard().SetData(fileData)
		} else {
			a.RunOnUI(func() {
				ctx.Clipboard().SetData(fileData)
			})
		}
	} else {
		writeOSFileClipboardFallback(cleanPaths)
	}
	return fErr
}

// WriteFilesToHostOSClipboard writes local absolute file/folder paths (pulled from remote Host Ctrl+C)
// directly onto the Host OS Native File Clipboard (`CF_HDROP` on Windows, `NSPasteboard` file URLs on macOS,
// `x-special/gnome-copied-files` / `text/uri-list` on Linux) so pressing `Ctrl+V` or Right-Click -> Paste
// on the user's local Desktop or File Explorer pastes the remote files natively like `mstsc.exe`.
func (a *AppState) WriteFilesToHostOSClipboard(paths []string) error {
	if a == nil || len(paths) == 0 {
		return nil
	}
	sig, cleanPaths := canonicalFileListSignature(paths)
	if len(cleanPaths) == 0 {
		return nil
	}

	a.clipGuard.mu.Lock()
	a.clipGuard.lastRemoteFilesSig = sig
	a.clipGuard.lastRemoteFilesPaths = append([]string(nil), cleanPaths...)
	a.clipGuard.mu.Unlock()

	return a.writePathsToOSClipboardCore(cleanPaths)
}

// WriteLocalStagedFilesToOSClipboard mirrors locally dropped or explicitly staged file/folder paths
// onto the local OS clipboard without tagging them as remote-originated, preventing stale local clipboard
// contents from overwriting freshly dropped files when the user clicks or pastes on the remote desktop canvas.
func (a *AppState) WriteLocalStagedFilesToOSClipboard(paths []string) error {
	if a == nil || len(paths) == 0 {
		return nil
	}
	_, cleanPaths := canonicalFileListSignature(paths)
	if len(cleanPaths) == 0 {
		return nil
	}
	return a.writePathsToOSClipboardCore(cleanPaths)
}

func writeOSFileClipboardFallback(absPaths []string) {
	if len(absPaths) == 0 {
		return
	}
	switch runtime.GOOS {
	case "windows":
		var quoted []string
		for _, p := range absPaths {
			escaped := strings.ReplaceAll(p, "'", "''")
			quoted = append(quoted, "'"+escaped+"'")
		}
		script := "Set-Clipboard -LiteralPath @(" + strings.Join(quoted, ",") + ")"
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if psBin, ok := sysfallback.ResolveHostPowerShell(); ok {
			cmd := exec.CommandContext(ctx, psBin, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
			sysfallback.HideSubprocessWindow(cmd)
			_ = cmd.Run()
		}

	case "darwin":
		_ = mydesk.SetHostOSClipboardFiles(absPaths)

	case "linux":
		var uriLines []string
		var gnomeLines = []string{"copy"}
		for _, p := range absPaths {
			u := (&url.URL{Scheme: "file", Path: filepath.ToSlash(p)}).String()
			uriLines = append(uriLines, u)
			gnomeLines = append(gnomeLines, u)
		}
		if wlPath, err := exec.LookPath("wl-copy"); err == nil && os.Getenv("WAYLAND_DISPLAY") != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			cmd := exec.CommandContext(ctx, wlPath, "--type", "text/uri-list")
			cmd.Stdin = strings.NewReader(strings.Join(uriLines, "\r\n") + "\r\n")
			_ = cmd.Run()
			cancel()
		} else if xclipPath, err := exec.LookPath("xclip"); err == nil && os.Getenv("DISPLAY") != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			cmd := exec.CommandContext(ctx, xclipPath, "-selection", "clipboard", "-t", "x-special/gnome-copied-files")
			cmd.Stdin = strings.NewReader(strings.Join(gnomeLines, "\n"))
			_ = cmd.Run()
			cancel()
		} else if xselPath, err := exec.LookPath("xsel"); err == nil && os.Getenv("DISPLAY") != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
			cmd := exec.CommandContext(ctx, xselPath, "--clipboard", "--input")
			cmd.Stdin = strings.NewReader(strings.Join(absPaths, "\n"))
			_ = cmd.Run()
			cancel()
		}
	}
}

// ReadFilesFromHostOSClipboard reads local file/folder paths currently copied on the Host OS System Clipboard
// (e.g., when the user pressed `Ctrl+C` or Right-Click -> Copy on files in local Windows Explorer / macOS Finder / Linux Files).
func (a *AppState) ReadFilesFromHostOSClipboard() []string {
	if a == nil {
		return nil
	}
	var rawPaths []string
	if mygo.App.IsReady() {
		if files, err := mygo.Clipboard.ReadFiles(); err == nil && len(files) > 0 {
			rawPaths = files
		}
	}
	if len(rawPaths) == 0 && (!mygo.App.IsReady() || a.IsUIThread()) {
		a.postMu.RLock()
		ctx := a.uiCtx
		a.postMu.RUnlock()
		if ctx != nil {
			d := ctx.Clipboard().Data(mygotransfer.FileList, mygotransfer.URIList)
			if files, err := d.Files(); err == nil && len(files) > 0 {
				rawPaths = files
			}
		}
	}
	if len(rawPaths) == 0 && mygo.App.IsReady() && runtime.GOOS != "darwin" {
		if files, err := mydesk.ReadHostOSClipboardFiles(); err == nil && len(files) > 0 {
			rawPaths = files
		}
	}
	if len(rawPaths) == 0 {
		if uriFiles := extractLocalFileURIsFromPasteText(a.ReadTextFromHostOSClipboard()); len(uriFiles) > 0 {
			rawPaths = uriFiles
		}
	}

	var existing []string
	for _, p := range rawPaths {
		clean := filepath.Clean(strings.TrimSpace(p))
		if clean == "" {
			continue
		}
		if _, err := os.Stat(clean); err == nil {
			existing = append(existing, clean)
		}
	}
	return existing
}

// ReadTextFromHostOSClipboard reads plain Unicode text from the Host OS System Clipboard.
func (a *AppState) ReadTextFromHostOSClipboard() string {
	if a == nil {
		return ""
	}
	if mygo.App.IsReady() {
		if txt := mygo.Clipboard.ReadText(); txt != "" {
			return txt
		}
	}
	if !mygo.App.IsReady() || a.IsUIThread() {
		a.postMu.RLock()
		ctx := a.uiCtx
		a.postMu.RUnlock()
		if ctx != nil {
			return ctx.Clipboard().Text()
		}
	}
	return ""
}

// EnsureHostOSClipboardWatcher subscribes to native Host OS clipboard change events (`mygo.Clipboard.OnChanged`)
// so copying files or text on the local computer automatically stages them into the active RDP/VNC session!
func (a *AppState) EnsureHostOSClipboardWatcher() {
	if a == nil || !mygo.App.IsReady() {
		return
	}
	a.clipGuard.mu.Lock()
	if a.clipGuard.watcherStarted {
		a.clipGuard.mu.Unlock()
		return
	}
	a.clipGuard.watcherStarted = true
	a.clipGuard.mu.Unlock()

	off := mygo.Clipboard.OnChanged(func() {
		a.PostUI(func() {
			if tab := a.ActiveTab(); tab != nil && tab.CapabilitiesPeek().IsGraphicalDesk {
				a.SyncLocalOSClipboardToDesktopTab(tab, false)
			}
		})
	})

	a.clipGuard.mu.Lock()
	a.clipGuard.unwatchFn = off
	a.clipGuard.mu.Unlock()
}

// BindDesktopClipboardCallbacks wires immediate Remote -> Local native Host OS File/Text Clipboard callbacks
// onto an active `DesktopFileClipboardSession` (`*RDPSession`).
func (a *AppState) BindDesktopClipboardCallbacks(tab *TabSession, dv *RemoteDesktopViewState) {
	if a == nil || tab == nil || dv == nil {
		return
	}
	sess := tab.Session()
	if sess == nil || dv.BoundCallbackSessID == sess.ID() {
		return
	}
	fcs, ok := sess.(remotedesk.DesktopFileClipboardSession)
	if !ok || fcs == nil {
		return
	}
	dv.BoundCallbackSessID = sess.ID()

	fcs.SetRemoteClipboardCallbacks(
		func(remoteTxt string) {
			if remoteTxt == "" {
				return
			}
			a.PostUI(func() {
				dv.clipMu.Lock()
				dv.LastRemoteClip = remoteTxt
				dv.clipMu.Unlock()
				dv.ClipText.Set(remoteTxt)
				a.CopyTextToClipboard(remoteTxt)
			})
		},
		func(topPaths []string) {
			if len(topPaths) == 0 {
				return
			}
			_ = a.WriteFilesToHostOSClipboard(topPaths)
			a.PostUI(func() {
				dv.clipMu.Lock()
				dv.LastRemoteBatchSeq = fcs.RemoteClipboardBatchSeq()
				dv.LastRemoteFilesN = len(fcs.RemoteClipboardFiles())
				dv.clipMu.Unlock()
				firstBase := filepath.Base(topPaths[0])
				a.StatusBanner.Set(fmt.Sprintf(a.TP("clip.remote_to_local_fmt"), len(topPaths), firstBase))
				if vfs, isVFS := tab.Session().(protocol.VFSSession); isVFS && a.activeVFS == vfs {
					a.RefreshFiler(a.FilerDir.Peek())
				}
			})
		},
	)
}

// SyncLocalOSClipboardToDesktopTab inspects the Host OS System Clipboard for newly copied local files (or text)
// and transparently pushes them to the remote RDP/VNC desktop (`[MS-RDPECLIP]`) when changed.
func (a *AppState) SyncLocalOSClipboardToDesktopTab(tab *TabSession, force bool) bool {
	if a == nil || tab == nil || tab.Disconnected.Peek() {
		return false
	}
	if tab.DesktopView == nil {
		tab.DesktopView = NewRemoteDesktopViewState()
	}
	dv := tab.DesktopView
	if dv.ViewOnly.Peek() {
		return false
	}

	// 1. Native File List Clipboard (`CF_HDROP` / `NSPasteboard` / `text/uri-list`) -> RDP `[MS-RDPECLIP]`
	if fcs, ok := tab.Session().(remotedesk.DesktopFileClipboardSession); ok && fcs != nil {
		localFiles := a.ReadFilesFromHostOSClipboard()
		if len(localFiles) > 0 {
			sig, cleanFiles := canonicalFileListSignature(localFiles)
			a.clipGuard.mu.Lock()
			isRemoteEcho := (sig != "" && sig == a.clipGuard.lastRemoteFilesSig)
			a.clipGuard.mu.Unlock()

			// Also guard against paths residing inside this session's own RemoteClipboard staging directory
			if !isRemoteEcho {
				remoteClipDir := filepath.Clean(filepath.Join(fcs.SharedDriveDir(), "RemoteClipboard"))
				allInsideRemoteClip := true
				for _, p := range cleanFiles {
					rel, err := filepath.Rel(remoteClipDir, filepath.Clean(p))
					if err != nil || strings.HasPrefix(rel, "..") {
						allInsideRemoteClip = false
						break
					}
				}
				if allInsideRemoteClip {
					isRemoteEcho = true
				}
			}

			dv.clipMu.Lock()
			if !force && dv.IgnoredPreDropFilesSig != "" {
				if sig == dv.IgnoredPreDropFilesSig {
					dv.clipMu.Unlock()
					return false
				}
				dv.IgnoredPreDropFilesSig = ""
			}
			lastFilesSig := dv.LastPushedLocalFilesSig
			dv.clipMu.Unlock()

			if !isRemoteEcho && sig != "" && (force || sig != lastFilesSig) {
				if mdSess, isMD := tab.Session().(*mydesk.ClientSession); isMD && mdSess != nil && !mdSess.AllowFiles() {
					a.RunOnUI(func() {
						a.StatusBanner.Set(a.TP("mydesk.err_files_disabled"))
					})
					return false
				}
				curTextSnap := a.ReadTextFromHostOSClipboard()
				if !a.IsUIThread() {
					if cnt, err := fcs.SendClipboardFiles(cleanFiles); err == nil && cnt > 0 {
						a.RunOnUI(func() {
							dv.clipMu.Lock()
							dv.LastPushedLocalFilesSig = sig
							dv.LastPushedLocalText = curTextSnap
							dv.IgnoredPreDropText = curTextSnap
							dv.HasStagedRemoteFiles = true
							dv.clipMu.Unlock()
							a.StatusBanner.Set(fmt.Sprintf(a.TP("clip.local_to_remote_fmt"), filepath.Base(cleanFiles[0]), len(cleanFiles)))
						})
						return true
					}
					return false
				}
				dv.clipMu.Lock()
				prevSig := dv.LastPushedLocalFilesSig
				dv.LastPushedLocalFilesSig = sig
				dv.LastPushedLocalText = curTextSnap
				dv.IgnoredPreDropText = curTextSnap
				dv.HasStagedRemoteFiles = true
				dv.clipMu.Unlock()
				filesCopy := append([]string(nil), cleanFiles...)
				clipDone := make(chan struct{})
				a.SafeGo("sync-clip-files", func(_ context.Context) {
					defer close(clipDone)
					if cnt, err := fcs.SendClipboardFiles(filesCopy); err == nil && cnt > 0 {
						a.PostUI(func() {
							a.StatusBanner.Set(fmt.Sprintf(a.TP("clip.local_to_remote_fmt"), filepath.Base(filesCopy[0]), len(filesCopy)))
						})
					} else {
						a.PostUI(func() {
							dv.clipMu.Lock()
							if dv.LastPushedLocalFilesSig == sig {
								dv.LastPushedLocalFilesSig = prevSig
							}
							dv.clipMu.Unlock()
						})
					}
				})
				select {
				case <-clipDone:
				case <-time.After(30 * time.Millisecond):
				}
				return true
			}
			return false
		}
	}

	// 2. Native Text Clipboard -> RDP / VNC text clipboard
	if ds, ok := tab.Session().(remotedesk.DesktopSession); ok && ds != nil {
		localTxt := a.ReadTextFromHostOSClipboard()
		if localTxt != "" {
			dv.clipMu.Lock()
			ignoreStaged := !force && dv.HasStagedRemoteFiles && localTxt == dv.IgnoredPreDropText
			lastPushedTxt := dv.LastPushedLocalText
			dv.clipMu.Unlock()
			if ignoreStaged {
				return false
			}
			a.clipGuard.mu.Lock()
			isEcho := (localTxt == a.clipGuard.lastRemoteText)
			a.clipGuard.mu.Unlock()
			if !isEcho && (force || localTxt != lastPushedTxt) {
				if !a.IsUIThread() {
					if err := ds.SendClipboard(localTxt); err == nil {
						a.RunOnUI(func() {
							dv.clipMu.Lock()
							dv.LastPushedLocalText = localTxt
							dv.LastPushedLocalFilesSig = ""
							dv.IgnoredPreDropFilesSig = ""
							dv.IgnoredPreDropText = ""
							dv.HasStagedRemoteFiles = false
							dv.clipMu.Unlock()
							dv.ClipText.Set(localTxt)
						})
						return true
					}
					return false
				}
				dv.clipMu.Lock()
				prevTxt := dv.LastPushedLocalText
				dv.LastPushedLocalText = localTxt
				dv.LastPushedLocalFilesSig = ""
				dv.IgnoredPreDropFilesSig = ""
				dv.IgnoredPreDropText = ""
				dv.HasStagedRemoteFiles = false
				dv.clipMu.Unlock()
				dv.ClipText.Set(localTxt)
				a.SafeGo("sync-clip-text", func(_ context.Context) {
					if err := ds.SendClipboard(localTxt); err != nil {
						a.PostUI(func() {
							dv.clipMu.Lock()
							if dv.LastPushedLocalText == localTxt {
								dv.LastPushedLocalText = prevTxt
							}
							dv.clipMu.Unlock()
						})
					}
				})
				return true
			}
		}
	}
	return false
}

// OpenRDPPowerShellVTTab spawns an interactive GPU-accelerated `pure-Go vtterm` PowerShell VT terminal tab
// bound to `rdpTab` (via automatic OpenSSH `:22` ConPTY or Pure-3389 `\\tsclient\myterm\.myterm_psvt` virtual channel).
// When `splitRight` is true, it splits the workspace horizontally `[Left: RDP Desktop | Right: PowerShell VT]`.
func (a *AppState) OpenRDPPowerShellVTTab(rdpTab *TabSession, splitRight bool) *TabSession {
	if a == nil || rdpTab == nil {
		return nil
	}
	psHost, ok := rdpTab.Session().(remotedesk.DesktopPowerShellSession)
	if !ok || psHost == nil {
		a.StatusBanner.Set("Active remote desktop session is not connected or does not support PowerShell VT")
		return nil
	}

	vtURI := "rdp-ps://" + strings.TrimPrefix(strings.TrimPrefix(rdpTab.RawURI, "rdps://"), "rdp://")
	title := "PS · " + rdpTab.Title.Peek()
	if ExtractURIScheme(rdpTab.RawURI) == "mydesk" {
		vtURI = "mydesk-sh://" + strings.TrimPrefix(rdpTab.RawURI, "mydesk://")
		title = "SH · " + rdpTab.Title.Peek()
	}
	vtTab := a.newBlankTab(title, vtURI, vtURI, "#38bdf8", ViewModeVT)
	vtTab.BoundParentTabID = rdpTab.ID
	vtTab.Connecting.Set(true)
	gen := vtTab.connGen.Add(1)

	a.mountTab(vtTab)

	if splitRight && rdpTab.ID != vtTab.ID {
		a.placeTabInSplitBeside(rdpTab.ID, vtTab.ID, SplitRight)
	}

	a.StatusBanner.Set("Opening Interactive PowerShell VT for " + rdpTab.Title.Peek() + " …")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		streamSess, err := psHost.OpenPowerShellVT(ctx, 110, 32)
		if err != nil {
			a.PostUI(func() {
				if vtTab.connGen.Load() != gen {
					return
				}
				vtTab.Connecting.Set(false)
				vtTab.Disconnected.Set(true)
				vtTab.DisconnectReason.Set(err.Error())
				vtTab.StateText.Set("error")
				vtTab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
				a.StatusBanner.Set("PowerShell VT failed: " + err.Error())
			})
			return
		}

		if vtTab.connGen.Load() != gen {
			_ = streamSess.Close()
			return
		}

		term, tErr := terminal.New(a.buildTerminalOptionsForTab(vtTab, gen, streamSess, ""))
		unsubTap := streamSess.Tap(func(f protocol.Frame) {
			a.onSessionFrame(vtTab, f)
		})
		unsubState := streamSess.OnStateChange(func(st protocol.SessionState, stErr error) {
			a.PostUI(func() {
				if vtTab.connGen.Load() != gen {
					return
				}
				vtTab.StateText.Set(string(st))
				if st == protocol.StateClosed || st == protocol.StateError {
					reason := string(st)
					if stErr != nil {
						reason = stErr.Error()
					}
					a.markTabDisconnected(vtTab, gen, reason)
				}
			})
		})

		vtTab.sessMu.Lock()
		vtTab.unsubTap = unsubTap
		vtTab.unsubState = unsubState
		vtTab.sessMu.Unlock()

		a.PostUI(func() {
			if vtTab.connGen.Load() != gen {
				unsubTap()
				unsubState()
				if term != nil {
					_ = term.Close()
				}
				_ = streamSess.Close()
				return
			}
			if tErr != nil {
				vtTab.Connecting.Set(false)
				vtTab.Disconnected.Set(true)
				vtTab.DisconnectReason.Set(tErr.Error())
				vtTab.StateText.Set("error")
				return
			}
			vtTab.sessMu.Lock()
			vtTab.ProtoSess = streamSess
			vtTab.Term = term
			vtTab.sessMu.Unlock()

			vtTab.Connecting.Set(false)
			vtTab.Disconnected.Set(false)
			vtTab.DisconnectReason.Set("")
			vtTab.StateText.Set("connected")
			vtTab.SessionRev.Update(func(v uint64) uint64 { return v + 1 })
			a.StatusBanner.Set("PowerShell VT Interactive Terminal active (" + streamSess.Protocol() + ")")
		})
	}()

	return vtTab
}

func (a *AppState) placeTabInSplitBeside(targetTabID, newTabID string, dir SplitDirection) {
	if a == nil || a.SplitRoot == nil || targetTabID == "" || newTabID == "" || targetTabID == newTabID {
		return
	}
	root := a.SplitRoot.Peek()
	if root == nil || root.isLeaf() {
		base := newSplitLeaf(targetTabID)
		nextRoot, _ := replaceLeafWithSplit(base, targetTabID, newTabID, dir, a.WorkspaceSplitPct)
		a.SplitRoot.Set(nextRoot)
	} else {
		nextRoot, ok := replaceLeafWithSplit(cloneSplitTree(root), targetTabID, newTabID, dir, nil)
		if !ok {
			nextRoot = &SplitNode{
				ID:     fmt.Sprintf("sp-branch-%d", splitNodeSeq.Add(1)),
				Axis:   "horizontal",
				Pct:    ui.NewSignal[float32](50),
				First:  cloneSplitTree(root),
				Second: newSplitLeaf(newTabID),
			}
		}
		a.SplitRoot.Set(nextRoot)
	}
	a.ActiveTabID.Set(newTabID)
	a.syncLegacySplitSignals()
}

// OpenBookmarkWithPowerShellVTSplit connects an `rdp://` bookmark and automatically opens a side-by-side
// interactive PowerShell VT terminal as soon as the RDP session connects!
func (a *AppState) OpenBookmarkWithPowerShellVTSplit(bm Bookmark) *TabSession {
	a.OpenBookmark(bm)
	rdpTab := a.ActiveTab()
	if rdpTab == nil {
		return nil
	}
	go func() {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if rdpTab.Disconnected.Peek() {
				return
			}
			if _, ok := rdpTab.Session().(remotedesk.DesktopPowerShellSession); ok {
				a.PostUI(func() {
					a.OpenRDPPowerShellVTTab(rdpTab, true)
				})
				return
			}
			time.Sleep(80 * time.Millisecond)
		}
	}()
	return rdpTab
}

// ExecRDPCommandAsync runs a one-shot PowerShell command on `rdpTab` over the RDP virtual channel
// and delivers the result back on the UI thread.
func (a *AppState) ExecRDPCommandAsync(rdpTab *TabSession, command string, onDone func(output string, err error)) {
	if a == nil || rdpTab == nil {
		return
	}
	cmdText := strings.TrimSpace(command)
	if cmdText == "" {
		return
	}
	psHost, ok := rdpTab.Session().(remotedesk.DesktopPowerShellSession)
	if !ok || psHost == nil {
		if onDone != nil {
			onDone("", fmt.Errorf("active session does not support RDP PowerShell execution"))
		}
		return
	}
	a.RecordCommandHistory(cmdText)
	a.StatusBanner.Set("Executing remote PowerShell command over RDP: " + cmdText)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := psHost.ExecPowerShellCommand(ctx, cmdText)
		a.PostUI(func() {
			if err != nil {
				a.StatusBanner.Set("RDP PowerShell command error: " + err.Error())
			} else {
				a.StatusBanner.Set("RDP PowerShell command completed")
			}
			if onDone != nil {
				onDone(out, err)
			}
		})
	}()
}
