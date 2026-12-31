/**
 * @file term_smart_link.go
 * @brief Terminal `Ctrl+Click` (`Cmd+Click` on macOS) Smart URL & Remote/Local `File:Line:Col` Jump
 *        opening remote SSH/SFTP or local files directly in the built-in Code Editor positioned at `(line, col)`.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/scriptk1d/nothing/ui"
	editor "github.com/scriptk1d/nothing/code"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
)

// ParseTerminalSmartTarget classifies a `Ctrl+Click` link emitted by MyGo's terminal link detector
// into either `"url"` (web/mailto URI) or `"file"` (local/remote file path with optional 1-based `:line` or `:line:col`).
func ParseTerminalSmartTarget(rawLink, baseWorkDir string, isRemotePOSIX bool) (kind string, resolvedPath string, line1 int, col1 int) {
	link := strings.TrimSpace(rawLink)
	if link == "" {
		return "", "", 0, 0
	}
	low := strings.ToLower(link)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "mailto:") {
		return "url", link, 0, 0
	}
	if strings.HasPrefix(low, "file://") {
		if u, err := url.Parse(link); err == nil && u.Path != "" {
			link = u.Path
		} else {
			link = strings.TrimPrefix(link, "file://")
		}
	}

	// Strip surrounding quotes/brackets if present
	link = strings.Trim(link, "\"'`<>()[]")
	filePath, ln, cl := splitTrailingLineAndCol(link)
	if filePath == "" {
		return "", "", 0, 0
	}

	if isRemotePOSIX {
		p := strings.ReplaceAll(filePath, `\`, "/")
		if strings.HasPrefix(p, "~/") {
			if strings.HasPrefix(baseWorkDir, "/home/") || strings.HasPrefix(baseWorkDir, "/root") {
				// Leave ~/ relative to baseWorkDir fallback if home unknown, or resolve if baseWorkDir known
				if baseWorkDir != "" {
					// Check if baseWorkDir starts with /root or /home/<user>
					parts := strings.Split(strings.Trim(baseWorkDir, "/"), "/")
					if len(parts) >= 1 && parts[0] == "root" {
						p = path.Join("/root", strings.TrimPrefix(p, "~/"))
					} else if len(parts) >= 2 && parts[0] == "home" {
						p = path.Join("/home", parts[1], strings.TrimPrefix(p, "~/"))
					}
				}
			}
		} else if !strings.HasPrefix(p, "/") {
			if baseWorkDir != "" {
				p = path.Join(baseWorkDir, p)
			} else {
				p = path.Clean(p)
			}
		} else {
			p = path.Clean(p)
		}
		return "file", p, ln, cl
	}

	// Local OS path resolution
	if strings.HasPrefix(filePath, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			filePath = filepath.Join(home, strings.TrimPrefix(filePath, "~/"))
		}
	} else if !filepath.IsAbs(filePath) {
		if baseWorkDir != "" {
			filePath = filepath.Join(baseWorkDir, filePath)
		} else if abs, err := filepath.Abs(filePath); err == nil {
			filePath = abs
		}
	}
	return "file", filepath.Clean(filePath), ln, cl
}

func splitTrailingLineAndCol(s string) (cleanPath string, line1 int, col1 int) {
	// Handle `path:line:col` or `path:line` while preserving Windows drive letters like `C:\foo\bar.go:12:4`
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon <= 1 {
		return s, 0, 0
	}
	tail1 := s[lastColon+1:]
	n1, err1 := strconv.Atoi(tail1)
	if err1 != nil || n1 < 1 {
		return s, 0, 0
	}
	prefix1 := s[:lastColon]
	prevColon := strings.LastIndexByte(prefix1, ':')
	if prevColon > 1 {
		if n0, err0 := strconv.Atoi(prefix1[prevColon+1:]); err0 == nil && n0 >= 1 {
			return prefix1[:prevColon], n0, n1
		}
	}
	return prefix1, n1, 1
}

// ResolveTabRemoteVFS returns any VFSSession attached to `tab` (multiplexed SSH SFTP, standalone SFTP/FTP,
// mounted Serial VFS, or parent MyDesk / RDP session VFS when `tab` is a child remote terminal tab).
func (a *AppState) ResolveTabRemoteVFS(tab *TabSession) protocol.VFSSession {
	if tab == nil {
		return nil
	}
	tab.sessMu.RLock()
	sb := tab.SerialBridge
	ps := tab.ProtoSess
	parentID := tab.BoundParentTabID
	tab.sessMu.RUnlock()

	if sb != nil && tab.SerialVFSMounted != nil && tab.SerialVFSMounted.Peek() {
		return sb
	}
	if ps != nil {
		if vfs, ok := ps.(protocol.VFSSession); ok {
			return vfs
		}
	}
	if a != nil && parentID != "" {
		for _, pTab := range a.Tabs.Peek() {
			if pTab != nil && pTab.ID == parentID && pTab.ID != tab.ID {
				pTab.sessMu.RLock()
				pSess := pTab.ProtoSess
				pTab.sessMu.RUnlock()
				if pSess != nil {
					if vfs, ok := pSess.(protocol.VFSSession); ok {
						return vfs
					}
				}
				break
			}
		}
	}
	return nil
}

// ResolveTabMyDeskClient returns the backing `*mydesk.ClientSession` for either a MyDesk Desktop tab
// or a MyDesk Remote Terminal (`mydesk-sh://`) tab bound via `BoundParentTabID`.
func (a *AppState) ResolveTabMyDeskClient(tab *TabSession) *mydesk.ClientSession {
	if tab == nil {
		return nil
	}
	tab.sessMu.RLock()
	ps := tab.ProtoSess
	parentID := tab.BoundParentTabID
	tab.sessMu.RUnlock()
	if md, ok := ps.(*mydesk.ClientSession); ok && md != nil {
		return md
	}
	if a != nil && parentID != "" {
		for _, pTab := range a.Tabs.Peek() {
			if pTab != nil && pTab.ID == parentID {
				pTab.sessMu.RLock()
				pSess := pTab.ProtoSess
				pTab.sessMu.RUnlock()
				if md, ok := pSess.(*mydesk.ClientSession); ok && md != nil {
					return md
				}
				break
			}
		}
	}
	return nil
}

// HandleTerminalOpenLink handles `Ctrl+Click` (`Cmd+Click` on macOS) inside a terminal tab:
//   - Web URLs open in the OS browser (`OpenExternalURL`).
//   - Printed file paths (e.g. `/etc/nginx/nginx.conf:42` or `./internal/app.go:18:5`) open directly in myterm's
//     built-in Code Editor over multiplexed SFTP (or local disk) and jump the cursor & viewport to `(line, col)`!
func (a *AppState) HandleTerminalOpenLink(tab *TabSession, rawLink string) bool {
	if a == nil || strings.TrimSpace(rawLink) == "" {
		return false
	}
	var vfs protocol.VFSSession
	baseDir := ""
	isRemote := false
	if tab != nil {
		baseDir = tab.CurrentWorkDir()
		if !tab.IsLocalTerm {
			vfs = a.ResolveTabRemoteVFS(tab)
			isRemote = vfs != nil
			if baseDir == "" && isRemote && a.activeVFS == vfs {
				baseDir = a.FilerDir.Peek()
			}
		}
	}

	kind, targetPath, line1, col1 := ParseTerminalSmartTarget(rawLink, baseDir, isRemote)
	switch kind {
	case "url":
		a.OpenExternalURL(targetPath)
		return true
	case "file":
		if tab != nil && !tab.IsLocalTerm && vfs == nil {
			a.StatusBanner.Set("Remote session has no VFS channel to open " + targetPath)
			return true
		}
		a.OpenPathAtLineInBuiltInEditor(vfs, targetPath, line1, col1)
		return true
	default:
		return false
	}
}

// OpenPathAtLineInBuiltInEditor loads `targetPath` from `vfs` (or local disk when `vfs == nil`) into a built-in
// Code Editor tab (reusing any already-open editor tab for the same path) and positions caret & viewport at `(line1, col1)`.
func (a *AppState) OpenPathAtLineInBuiltInEditor(vfs protocol.VFSSession, targetPath string, line1, col1 int) {
	if a == nil || strings.TrimSpace(targetPath) == "" {
		return
	}

	// Reuse existing open editor tab if editing the exact same local/remote file
	if existing := a.FindExistingEditorTab(vfs, targetPath); existing != nil && existing.EditorState != nil {
		a.SetActiveTab(existing.ID)
		positionEditorAtLineCol(existing.EditorState, line1, col1)
		SyncEditorTelemetrySignals(existing)
		a.StatusBanner.Set(formatEditorJumpStatus(targetPath, line1, col1))
		return
	}

	connTimeout := a.Settings.ResolvedConnectTimeout()
	a.SafeGo("smart-link-open-editor", func(appCtx context.Context) {
		const maxEditBytes = 4 * 1024 * 1024
		var content []byte
		var err error

		if vfs == nil {
			fi, sErr := os.Stat(targetPath)
			if sErr != nil {
				err = sErr
			} else if fi.IsDir() {
				a.PostUI(func() {
					a.BindFilerToLocal(targetPath)
					a.StatusBanner.Set("Opened directory in Filer: " + targetPath)
				})
				return
			} else if !fi.Mode().IsRegular() {
				err = fmt.Errorf("refusing to open non-regular file %q in built-in editor", targetPath)
			} else if fi.Size() > maxEditBytes {
				err = fmt.Errorf("file exceeds 4 MB built-in editor safety limit")
			} else if f, oErr := os.Open(targetPath); oErr != nil {
				err = oErr
			} else {
				content, err = io.ReadAll(io.LimitReader(f, maxEditBytes+1))
				_ = f.Close()
				if err == nil && len(content) > maxEditBytes {
					content = nil
					err = fmt.Errorf("file exceeds 4 MB built-in editor safety limit")
				}
			}
		} else {
			ctx, cancel := context.WithTimeout(appCtx, connTimeout)
			defer cancel()
			if st, sErr := vfs.Stat(ctx, targetPath); sErr == nil {
				if st.IsDir {
					a.PostUI(func() {
						a.BindFilerToVFS(vfs, targetPath)
						a.RevealPanel(PanelFiler)
						a.StatusBanner.Set("Opened remote directory in Filer: " + targetPath)
					})
					return
				}
				if st.Size > maxEditBytes {
					a.PostUI(func() { a.StatusBanner.Set("File exceeds 4 MB built-in editor safety limit; use Transfer Queue Download.") })
					return
				}
			}
			rc, oErr := vfs.OpenReader(ctx, targetPath, 0)
			if oErr != nil {
				err = oErr
			} else {
				content, err = io.ReadAll(io.LimitReader(rc, maxEditBytes+1))
				_ = rc.Close()
				if err == nil && len(content) > maxEditBytes {
					err = fmt.Errorf("file exceeds 4 MB built-in editor safety limit")
				}
			}
		}

		if err != nil {
			a.PostUI(func() {
				a.StatusBanner.Set("Ctrl+Click open failed (" + targetPath + "): " + err.Error())
			})
			return
		}

		baseName := filepath.Base(targetPath)
		if vfs != nil {
			baseName = path.Base(targetPath)
		}

		a.PostUI(func() {
			buf := editor.NewBuffer(string(content))
			if lang := editor.LanguageFor(baseName); lang != nil {
				buf.SetLanguage(lang)
			}
			edState := &editor.State{
				Buffer:     buf,
				LineHeight: 1.35,
				TabSize:    4,
			}
			positionEditorAtLineCol(edState, line1, col1)

			scope := "local"
			if vfs != nil {
				scope = vfs.Protocol()
			}
			edTab := a.newBlankTab(baseName, scope+" › "+targetPath, "", "#f97316", ViewModeVT)
			edTab.Kind = TabKindEditor
			edTab.EditorState = edState
			edTab.EditorPath = targetPath
			edTab.EditorRemote = vfs
			edTab.EditorDirty = ui.NewSignal(false)
			edTab.StateText.Set("editor")
			SyncEditorTelemetrySignals(edTab)
			a.mountTab(edTab)
			a.StatusBanner.Set(formatEditorJumpStatus(targetPath, line1, col1))
		})
	})
}

func positionEditorAtLineCol(st *editor.State, line1, col1 int) {
	if st == nil || st.Buffer == nil || line1 <= 0 {
		return
	}
	totalLines := max(1, st.Buffer.LineCount())
	line0 := max(0, min(line1-1, totalLines-1))
	col0 := max(0, col1-1)
	lineLen := len(st.Buffer.Line(line0))
	if col0 > lineLen {
		col0 = lineLen
	}
	st.GoTo(editor.Pos{Line: line0, Col: col0})
	st.ScrollTo(max(0, line0-3))
}

func formatEditorJumpStatus(targetPath string, line1, col1 int) string {
	if line1 > 0 {
		if col1 > 1 {
			return fmt.Sprintf("Opened %s:%d:%d", targetPath, line1, col1)
		}
		return fmt.Sprintf("Opened %s:%d", targetPath, line1)
	}
	return "Opened " + targetPath
}
