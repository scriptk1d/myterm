// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file remote_desktop_view.go
 * @brief Interactive GPU-accelerated VNC (RFB 3.8) & RDP (NLA/TLS/MCS + CLIPRDR + RDPDR + PowerShell VT) graphical remote desktop tab canvas
 *        with direct right-click/hover/scroll forwarding, 100% native bidirectional Host OS File Clipboard (`CF_HDROP` <-> `[MS-RDPECLIP]`),
 *        1-click Interactive PowerShell VT (`pure-Go vtterm`) tab/split & quick command execution, `\\tsclient\myterm` VFS Filer,
 *        Live Protocol Diagnostic Console, and Embedded VNC Service UI card.
 * @ingroup workbench
 */
package workbench

import (
	"errors"
	"fmt"
	"image/png"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	mygo "github.com/scriptk1d/nothing/desktop"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"context"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/webshare"
)

// RemoteDesktopViewState holds GPU Bitmap, interactive input state, native OS clipboard sync tracking,
// remote PowerShell quick-exec state, and live protocol diagnostic logs for a VNC/RDP tab.
type RemoteDesktopViewState struct {
	Bitmap                  *ui.Bitmap
	CursorBitmap            *ui.Bitmap
	LastCursorSeq           uint64
	LastCursorShapeID       uint64
	ScaleToFit              *ui.Signal[bool]
	ViewOnly                *ui.Signal[bool]
	ClipText                *ui.Signal[string]
	ClipBarOpen             *ui.Signal[bool]
	ExecBarOpen             *ui.Signal[bool]
	ExecCmdInput            *ui.Signal[string]
	ExecRunning             *ui.Signal[bool]
	ExecOutput              *ui.Signal[string]
	LogBarOpen              *ui.Signal[bool]
	LogText                 *ui.Signal[string]
	LogCount                *ui.Signal[int]
	LogScroll               *ui.ScrollState
	LogFollowBottom         bool
	ResolutionStr           *ui.Signal[string]
	TelemetryStr            *ui.Signal[string]
	MyDeskDisplay           *ui.Signal[string]
	MyDeskDisplays          *ui.Signal[[]string]
	MyDeskQuality           *ui.Signal[string]
	MyDeskFPS               *ui.Signal[string]
	MyDeskResolution        *ui.Signal[string]
	LastLocalCtrlChangeAt   time.Time
	HudCollapsed            *ui.Signal[bool]
	UIPIBlocked             *ui.Signal[bool]
	UIPIWindow              *ui.Signal[string]
	HostElevatedReady       *ui.Signal[bool]
	DesktopUnavailable      *ui.Signal[bool]
	DesktopIssueCode        *ui.Signal[string]
	DesktopIssueDetail      *ui.Signal[string]
	CanHandoffConsole       *ui.Signal[bool]
	HostServiceRunning      *ui.Signal[bool]
	MacScreenRecDenied      *ui.Signal[bool]
	MacAccessibilityDenied  *ui.Signal[bool]
	FileClipReady           *ui.Signal[bool]
	InteractiveAllowed      *ui.Signal[bool]
	CanvasMouseCaptured     *ui.Signal[bool]
	ToolbarMenuOpen         *ui.Signal[bool]
	PanX                    float32
	PanY                    float32
	CanvasDeviceScale       float32
	LastModeError           string
	LastLocalResChangeAt    time.Time
	LastFitPushW            int
	LastFitPushH            int
	clipMu                  sync.Mutex
	LastSyncedSeq           uint64
	LastRemoteClip          string
	LastRemoteFilesN        int
	LastRemoteBatchSeq      uint64
	BoundCallbackSessID     string
	LastPushedLocalFilesSig string
	LastPushedLocalText     string
	IgnoredPreDropFilesSig  string
	IgnoredPreDropText      string
	HasStagedRemoteFiles    bool
	ClearedLogCount         int
	AutoOpenedOnErr         bool
}

// NewRemoteDesktopViewState initializes reactive graphical remote desktop state with a blueprint waiting viewport frame.
func NewRemoteDesktopViewState() *RemoteDesktopViewState {
	initImg := remotedesk.SharedWaitingDesktopPlaceholderFrame()
	return &RemoteDesktopViewState{
		Bitmap:                 ui.NewBitmap(initImg),
		CursorBitmap:           ui.NewBitmap(mydesk.DefaultCursorPlaceholderRGBA()),
		ScaleToFit:             ui.NewSignal(true),
		ViewOnly:               ui.NewSignal(false),
		ClipText:               ui.NewSignal(""),
		ClipBarOpen:            ui.NewSignal(false),
		ExecBarOpen:            ui.NewSignal(false),
		ExecCmdInput:           ui.NewSignal(""),
		ExecRunning:            ui.NewSignal(false),
		ExecOutput:             ui.NewSignal(""),
		LogBarOpen:             ui.NewSignal(false),
		LogText:                ui.NewSignal(""),
		LogCount:               ui.NewSignal(0),
		LogScroll:              ui.NewScrollState(),
		LogFollowBottom:        true,
		ResolutionStr:          ui.NewSignal(fmt.Sprintf("%d×%d", initImg.Bounds().Dx(), initImg.Bounds().Dy())),
		TelemetryStr:           ui.NewSignal(""),
		MyDeskDisplay:          ui.NewSignal("screen:primary"),
		MyDeskDisplays:         ui.NewSignalFunc([]string{"screen:primary", "screen:all"}, nil),
		MyDeskQuality:          ui.NewSignal("auto"),
		MyDeskFPS:              ui.NewSignal("60 FPS"),
		MyDeskResolution:       ui.NewSignal("native"),
		HudCollapsed:           ui.NewSignal(false),
		UIPIBlocked:            ui.NewSignal(false),
		UIPIWindow:             ui.NewSignal(""),
		HostElevatedReady:      ui.NewSignal(false),
		DesktopUnavailable:     ui.NewSignal(false),
		DesktopIssueCode:       ui.NewSignal(""),
		DesktopIssueDetail:     ui.NewSignal(""),
		CanHandoffConsole:      ui.NewSignal(false),
		HostServiceRunning:     ui.NewSignal(false),
		MacScreenRecDenied:     ui.NewSignal(false),
		MacAccessibilityDenied: ui.NewSignal(false),
		FileClipReady:          ui.NewSignal(false),
		InteractiveAllowed:     ui.NewSignal(true),
		CanvasMouseCaptured:    ui.NewSignal(false),
		ToolbarMenuOpen:        ui.NewSignal(false),
		CanvasDeviceScale:      1.0,
	}
}

func syncRemoteDesktopDiagnosticLogs(app *AppState, tab *TabSession, dv *RemoteDesktopViewState) {
	if tab == nil || dv == nil {
		return
	}
	if app != nil {
		app.BindDesktopClipboardCallbacks(tab, dv)
	}

	var rawLines []string
	if ds, ok := tab.Session().(remotedesk.DesktopSession); ok && ds != nil {
		rawLines = ds.ProtocolLogs()
	}
	if len(rawLines) == 0 && tab.RawURI != "" {
		rawLines = remotedesk.RecentProtocolLogs(tab.RawURI)
	}
	isDisc := tab.Disconnected.Peek()
	reason := strings.TrimSpace(tab.DisconnectReason.Peek())
	if isDisc && reason != "" {
		found := false
		for _, ln := range rawLines {
			if strings.Contains(ln, reason) {
				found = true
				break
			}
		}
		if !found {
			rawLines = append(append([]string{}, rawLines...), fmt.Sprintf("[%s] DISCONNECTED: %s", time.Now().Format("15:04:05.000"), reason))
		}
		if !dv.AutoOpenedOnErr {
			dv.AutoOpenedOnErr = true
			dv.LogBarOpen.Set(true)
		}
	}

	if dv.ClearedLogCount > len(rawLines) {
		dv.ClearedLogCount = 0
	}
	visible := rawLines
	if dv.ClearedLogCount > 0 && dv.ClearedLogCount <= len(rawLines) {
		visible = rawLines[dv.ClearedLogCount:]
	}

	joined := strings.Join(visible, "\n")
	if dv.LogText.Peek() != joined {
		dv.LogText.Set(joined)
		dv.LogCount.Set(len(visible))
	}
	if isDisc {
		if dv.TelemetryStr.Peek() != "" {
			dv.TelemetryStr.Set("")
		}
		return
	}

	// Belt-and-suspenders synchronization of incoming remote clipboard text & copied remote files -> Host OS Native Clipboard!
	if fcs, ok := tab.Session().(remotedesk.DesktopFileClipboardSession); ok && fcs != nil {
		rtxt := fcs.RemoteClipboardText()
		dv.clipMu.Lock()
		rtxtChanged := rtxt != "" && rtxt != dv.LastRemoteClip
		if rtxtChanged {
			dv.LastRemoteClip = rtxt
		}
		batchSeq := fcs.RemoteClipboardBatchSeq()
		batchChanged := batchSeq != dv.LastRemoteBatchSeq
		if batchChanged {
			dv.LastRemoteBatchSeq = batchSeq
			dv.LastRemoteFilesN = len(fcs.RemoteClipboardFiles())
		}
		dv.clipMu.Unlock()
		if rtxtChanged {
			dv.ClipText.Set(rtxt)
			if app != nil {
				app.CopyTextToClipboard(rtxt)
			}
		}
		if batchChanged {
			topFiles := fcs.RemoteClipboardTopFiles()
			if len(topFiles) == 0 {
				topFiles = fcs.RemoteClipboardFiles()
			}
			if len(topFiles) > 0 && app != nil {
				_ = app.WriteFilesToHostOSClipboard(topFiles)
				firstBase := filepath.Base(topFiles[0])
				app.StatusBanner.Set(fmt.Sprintf(app.TP("clip.remote_to_local_fmt"), len(topFiles), firstBase))
				if vfs, isVFS := tab.Session().(protocol.VFSSession); isVFS && app.activeVFS == vfs {
					app.RefreshFiler(app.FilerDir.Peek())
				}
			}
		}
	}

	if mdSess, isMD := tab.Session().(*mydesk.ClientSession); isMD && mdSess != nil {
		rtxt := mdSess.LastRemoteClipboard()
		dv.clipMu.Lock()
		rtxtChanged := rtxt != "" && rtxt != dv.LastRemoteClip
		if rtxtChanged {
			dv.LastRemoteClip = rtxt
		}
		dv.clipMu.Unlock()
		if rtxtChanged {
			dv.ClipText.Set(rtxt)
			if app != nil {
				app.CopyTextToClipboard(rtxt)
			}
		}
		tel := mdSess.LiveTelemetry()
		trMode := tel.TransportMode
		if trMode == "" {
			trMode = mdSess.TransportMode()
		}
		backTag := ""
		if tel.CaptureBackend != "" && tel.CaptureBackend != "fallback" {
			backTag = strings.ToUpper(tel.CaptureBackend) + " · "
		}
		tLine := fmt.Sprintf("[%s] %sRTT %.1fms · %.0f FPS · %s/s", trMode, backTag, tel.RTTMillis, tel.FPS, formatCompactBytes(tel.BitrateBps))
		if dv.TelemetryStr.Peek() != tLine {
			dv.TelemetryStr.Set(tLine)
		}
		if rw, rh := mdSess.Resolution(); rw > 0 && rh > 0 && dv.LastSyncedSeq > 0 {
			rLine := FormatMyDeskHUDResolutionString(mdSess.DesktopProtocol(), rw, rh, tel)
			if dv.ResolutionStr.Peek() != rLine {
				dv.ResolutionStr.Set(rLine)
			}
		}
		if len(tel.Displays) > 0 {
			ids := normalizeMyDeskToolbarDisplayIDs(tel.Displays, dv.MyDeskDisplay.Peek())
			curIDs := dv.MyDeskDisplays.Peek()
			same := len(ids) == len(curIDs)
			if same {
				for i := range ids {
					if ids[i] != curIDs[i] {
						same = false
						break
					}
				}
			}
			if !same {
				dv.MyDeskDisplays.Set(ids)
			}
		}
		if ro := mdSess.RemoteOSName(); ro != "" && PeekTabTargetOS(tab) != ro {
			if app != nil {
				app.SetTabTargetOS(tab, ro)
			} else if tab.TargetOS != nil {
				tab.TargetOS.Set(ro)
			}
		}
		if tel.StreamResolution != "" && dv.MyDeskResolution.Peek() != "fit" && dv.MyDeskResolution.Peek() != tel.StreamResolution {
			if time.Since(dv.LastLocalResChangeAt) > 1200*time.Millisecond {
				dv.MyDeskResolution.Set(tel.StreamResolution)
			}
		}
		if time.Since(dv.LastLocalCtrlChangeAt) > 1200*time.Millisecond {
			if tel.QualityMode != "" && dv.MyDeskQuality.Peek() != tel.QualityMode {
				dv.MyDeskQuality.Set(tel.QualityMode)
			}
			if tel.MaxFPS > 0 {
				fpsLbl := fmt.Sprintf("%d FPS", tel.MaxFPS)
				switch {
				case tel.MaxFPS >= 55:
					fpsLbl = "60 FPS"
				case tel.MaxFPS >= 40:
					fpsLbl = "45 FPS"
				case tel.MaxFPS >= 24:
					fpsLbl = "30 FPS"
				default:
					fpsLbl = "15 FPS"
				}
				if dv.MyDeskFPS.Peek() != fpsLbl {
					dv.MyDeskFPS.Set(fpsLbl)
				}
			}
		}
		if tel.LastModeError != "" && tel.LastModeError != dv.LastModeError {
			dv.LastModeError = tel.LastModeError
			if app != nil && app.StatusBanner != nil {
				app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.mydesk_host_res_err"), tel.LastModeError))
			}
		} else if tel.LastModeError == "" {
			dv.LastModeError = ""
		}
		if dv.UIPIBlocked.Peek() != tel.HostUIPIBlocked {
			dv.UIPIBlocked.Set(tel.HostUIPIBlocked)
		}
		if dv.UIPIWindow.Peek() != tel.HostUIPIWindow {
			dv.UIPIWindow.Set(tel.HostUIPIWindow)
		}
		elevReady := tel.HostElevated || tel.HostUACHelper || tel.HostLocalSystem
		if dv.HostElevatedReady.Peek() != elevReady {
			dv.HostElevatedReady.Set(elevReady)
		}
		if dv.DesktopUnavailable.Peek() != tel.HostDesktopUnavailable {
			dv.DesktopUnavailable.Set(tel.HostDesktopUnavailable)
		}
		if dv.DesktopIssueCode.Peek() != tel.HostDesktopIssueCode {
			dv.DesktopIssueCode.Set(tel.HostDesktopIssueCode)
		}
		if dv.DesktopIssueDetail.Peek() != tel.HostDesktopDetail {
			dv.DesktopIssueDetail.Set(tel.HostDesktopDetail)
		}
		if dv.CanHandoffConsole.Peek() != tel.HostCanHandoffConsole {
			dv.CanHandoffConsole.Set(tel.HostCanHandoffConsole)
		}
		if dv.HostServiceRunning.Peek() != tel.HostServiceRunning {
			dv.HostServiceRunning.Set(tel.HostServiceRunning)
		}
		if dv.MacScreenRecDenied.Peek() != tel.HostMacScreenRecDenied {
			dv.MacScreenRecDenied.Set(tel.HostMacScreenRecDenied)
		}
		if dv.MacAccessibilityDenied.Peek() != tel.HostMacAccessibilityDenied {
			dv.MacAccessibilityDenied.Set(tel.HostMacAccessibilityDenied)
		}
		prevFiles := dv.FileClipReady.Peek()
		if prevFiles != tel.AllowFiles {
			dv.FileClipReady.Set(tel.AllowFiles)
			// When Host enables AllowFiles (either on handshake MsgServerInfo or live checkbox toggle),
			// automatically refresh Filer so remote files appear immediately without a blank void!
			if tel.AllowFiles && app != nil && (app.activeVFS == mdSess || (app.activeVFS == nil && app.ActiveTabID.Peek() == tab.ID)) {
				app.BindFilerToVFS(mdSess, "")
			}
		}
		canInteract := tel.AllowInput && !dv.ViewOnly.Peek()
		if dv.InteractiveAllowed.Peek() != canInteract {
			dv.InteractiveAllowed.Set(canInteract)
		}
	} else if _, isFCS := tab.Session().(remotedesk.DesktopFileClipboardSession); isFCS {
		if !dv.FileClipReady.Peek() {
			dv.FileClipReady.Set(true)
		}
		canInteract := !dv.ViewOnly.Peek()
		if dv.InteractiveAllowed.Peek() != canInteract {
			dv.InteractiveAllowed.Set(canInteract)
		}
	}

	if isDisc {
		if !dv.AutoOpenedOnErr {
			dv.AutoOpenedOnErr = true
			dv.LogBarOpen.Set(true)
		}
	} else {
		dv.AutoOpenedOnErr = false
	}
}

// StageLocalFilesForRDPDesktop stages one or more local files/folders onto the remote desktop OS clipboard
// (MyDesk E2EE native file clipboard or RDP `[MS-RDPECLIP]`) so `Ctrl+V` / `Cmd+V` or Right-Click -> Paste works
// immediately in remote Windows Explorer / Finder / Files, while shielding freshly dropped files from being
// clobbered by pre-existing stale local clipboard contents.
func StageLocalFilesForRDPDesktop(app *AppState, tab *TabSession, localPaths []string) {
	if app == nil || tab == nil || len(localPaths) == 0 {
		return
	}
	if isDeviceURI(tab.RawURI) {
		handleADBFileDrop(app, tab, localPaths)
		return
	}
	fcs, ok := tab.Session().(remotedesk.DesktopFileClipboardSession)
	if !ok || fcs == nil {
		app.StatusBanner.Set("Active desktop protocol does not support file clipboard redirection")
		return
	}
	if mdSess, isMD := tab.Session().(*mydesk.ClientSession); isMD && mdSess != nil && !mdSess.AllowFiles() {
		app.StatusBanner.Set(app.TP("mydesk.err_files_disabled"))
		return
	}

	sig, cleanPaths := canonicalFileListSignature(localPaths)
	if len(cleanPaths) == 0 {
		cleanPaths = localPaths
	}

	if tab.DesktopView == nil {
		tab.DesktopView = NewRemoteDesktopViewState()
	}
	dv := tab.DesktopView
	preFilesSig, _ := canonicalFileListSignature(app.ReadFilesFromHostOSClipboard())
	preText := app.ReadTextFromHostOSClipboard()
	dv.clipMu.Lock()
	if preFilesSig != "" && preFilesSig != sig {
		dv.IgnoredPreDropFilesSig = preFilesSig
	} else {
		dv.IgnoredPreDropFilesSig = ""
	}
	dv.LastPushedLocalFilesSig = sig
	dv.IgnoredPreDropText = preText
	dv.LastPushedLocalText = preText
	dv.HasStagedRemoteFiles = true
	dv.clipMu.Unlock()

	// Mirror dropped/staged files onto the local OS clipboard too so subsequent clicks or Cmd+V/Ctrl+V stay 100% consistent.
	_ = app.WriteLocalStagedFilesToOSClipboard(cleanPaths)

	firstBase := filepath.Base(cleanPaths[0])
	isMyDesk := ExtractURIScheme(tab.RawURI) == "mydesk"

	type sendOutcome struct {
		count int
		err   error
	}
	resCh := make(chan sendOutcome, 1)
	go func(paths []string) {
		cnt, sErr := fcs.SendClipboardFiles(paths)
		resCh <- sendOutcome{count: cnt, err: sErr}
	}(append([]string(nil), cleanPaths...))

	finishUI := func(out sendOutcome) {
		if out.err != nil {
			dv.clipMu.Lock()
			dv.HasStagedRemoteFiles = false
			dv.clipMu.Unlock()
			app.StatusBanner.Set("Remote file clipboard error: " + out.err.Error())
			return
		}
		sharedRoot := fcs.SharedDriveDir()
		// Only mirror standalone files into SharedDriveDir for RDP (`\\tsclient\myterm`);
		// for MyDesk, `SendClipboardFiles` already transfers files/folders over E2EE directly to the remote Host OS clipboard!
		if sharedRoot != "" && !isMyDesk {
			deskProg := DesktopTransferProgressState(tab.DesktopView)
			for _, srcPath := range cleanPaths {
				fi, sErr := os.Stat(srcPath)
				if sErr != nil || fi.IsDir() || fi.Size() > 64*1024*1024 {
					continue
				}
				baseName := filepath.Base(srcPath)
				dstPath := filepath.Join(sharedRoot, baseName)
				if filepath.Clean(srcPath) == filepath.Clean(dstPath) {
					continue
				}
				if inF, oErr := os.Open(srcPath); oErr == nil {
					if outF, cErr := os.Create(dstPath); cErr == nil {
						_, cpErr := CopyStreamWithProgress(context.Background(), outF, inF, 0, fi.Size(), func(done, tot, bps int64) {
							app.UpdateLiveTransferProgress("Desktop Clip ↑ "+baseName, done, tot, bps, deskProg)
						})
						_ = outF.Close()
						app.CompleteLiveTransferProgress("Desktop Clip ↑ "+baseName, fi.Size(), cpErr, deskProg)
					}
					_ = inF.Close()
				}
			}
			if vfs, isVFS := tab.Session().(protocol.VFSSession); isVFS && app.activeVFS == vfs {
				app.RefreshFiler(app.FilerDir.Peek())
			}
		}

		if isMyDesk {
			if mdSess, okMD := tab.Session().(*mydesk.ClientSession); okMD && mdSess != nil && mdSess.HasPendingLocalClipFilesSync() {
				app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.file_clip_staged_fmt"), out.count, firstBase))
				go func(cli *mydesk.ClientSession, cnt int, base string) {
					waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					ready := cli.WaitLatestClipFilesReady(waitCtx)
					cancel()
					if ready {
						app.PostUI(func() {
							app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.file_clip_staged_fmt"), cnt, base))
						})
					}
				}(mdSess, out.count, firstBase)
				return
			}
			app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.file_clip_staged_fmt"), out.count, firstBase))
		} else {
			app.StatusBanner.Set(fmt.Sprintf(app.TP("clip.rdp_staged_fmt"), out.count, firstBase))
		}
	}

	select {
	case out := <-resCh:
		finishUI(out)
	case <-time.After(45 * time.Millisecond):
		go func() {
			out := <-resCh
			app.PostUI(func() { finishUI(out) })
		}()
	}
}

func promptAndStageFilesForRDP(app *AppState, tab *TabSession) {
	win := app.Window()
	if win == nil {
		app.OpenVisualFilePicker(PickerOpenFile, app.TP("desk.send_files_clip"), "", nil, func(chosen string) {
			StageLocalFilesForRDPDesktop(app, tab, []string{chosen})
		})
		return
	}
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:      win,
			Title:       app.TP("desk.send_files_clip"),
			ButtonLabel: "Copy to Remote",
			Multiple:    true,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		app.PostUI(func() {
			StageLocalFilesForRDPDesktop(app, tab, paths)
		})
	}()
}

// UploadLocalFilesToMyDesk uploads one or more local files or folders over the multiplexed E2EE MyDesk VFS channel.
func UploadLocalFilesToMyDesk(app *AppState, tab *TabSession, localPaths []string) {
	if app == nil || tab == nil || len(localPaths) == 0 {
		return
	}
	mdSess, ok := tab.Session().(*mydesk.ClientSession)
	if !ok || mdSess == nil {
		app.StatusBanner.Set("MyDesk session is not connected")
		return
	}
	if !mdSess.AllowFiles() {
		app.StatusBanner.Set(mydesk.ErrVFSDisabled.Error())
		return
	}
	targetDir := "/"
	if app.activeVFS == mdSess {
		if cur := strings.TrimSpace(app.FilerDir.Peek()); cur != "" {
			targetDir = cur
		}
	}
	firstBase := filepath.Base(localPaths[0])
	app.StatusBanner.Set("Uploading " + firstBase + " over MyDesk E2EE VFS …")

	deskProg := DesktopTransferProgressState(tab.DesktopView)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()

		type mydeskUploadItem struct {
			localPath string
			destDir   string
			baseName  string
			size      int64
			modTime   time.Time
		}
		var items []mydeskUploadItem
		var dirsToMk []string
		var totalBytes int64

		for _, lp := range localPaths {
			clean := filepath.Clean(strings.TrimSpace(lp))
			fi, sErr := os.Stat(clean)
			if sErr != nil {
				continue
			}
			base := filepath.Base(clean)
			if !fi.IsDir() {
				items = append(items, mydeskUploadItem{
					localPath: clean,
					destDir:   targetDir,
					baseName:  base,
					size:      max(int64(0), fi.Size()),
					modTime:   fi.ModTime(),
				})
				totalBytes += max(int64(0), fi.Size())
				continue
			}
			rootDst := path.Join(targetDir, base)
			dirsToMk = append(dirsToMk, rootDst)
			_ = filepath.WalkDir(clean, func(cur string, d os.DirEntry, wErr error) error {
				if wErr != nil || cur == clean {
					return nil
				}
				if d.Type()&os.ModeSymlink != 0 {
					return nil
				}
				rel, rErr := filepath.Rel(clean, cur)
				if rErr != nil {
					return nil
				}
				relSlash := filepath.ToSlash(rel)
				if d.IsDir() {
					dirsToMk = append(dirsToMk, path.Join(rootDst, relSlash))
					return nil
				}
				info, iErr := d.Info()
				if iErr != nil {
					return nil
				}
				parentDir := rootDst
				if pRel := path.Dir(relSlash); pRel != "." && pRel != "" && pRel != "/" {
					parentDir = path.Join(rootDst, pRel)
				}
				items = append(items, mydeskUploadItem{
					localPath: cur,
					destDir:   parentDir,
					baseName:  filepath.Base(cur),
					size:      max(int64(0), info.Size()),
					modTime:   info.ModTime(),
				})
				totalBytes += max(int64(0), info.Size())
				return nil
			})
		}

		for _, d := range dirsToMk {
			_ = mdSess.MkdirAll(ctx, d, 0o755)
		}

		batch := NewBatchConflictSession()
		isBatch := len(items) > 1
		targetLbl := "MyDesk:" + CompactEndpoint(tab.RawURI)
		started := time.Now()
		var cumDone int64
		cnt := 0
		var err error

		for idx, it := range items {
			res, cErr := app.ResolveTransferFileConflict(
				ctx, mdSess, targetLbl, it.destDir, it.baseName,
				SourceFileMeta{Name: it.baseName, Size: it.size, ModTime: it.modTime},
				isBatch, batch,
			)
			if cErr != nil {
				if errors.Is(cErr, ErrTransferCancelledByUser) {
					break
				}
				err = cErr
				break
			}
			if !res.Proceed {
				continue
			}
			inF, oErr := os.Open(it.localPath)
			if oErr != nil {
				err = oErr
				break
			}
			wc, wErr := mdSess.OpenWriter(ctx, res.FinalPath, protocol.WriteOptions{
				Perm:      0o644,
				Overwrite: true,
				TotalSize: it.size,
			})
			if wErr != nil {
				_ = inF.Close()
				err = wErr
				break
			}
			lbl := "MyDesk ↑ " + res.FinalName
			if len(items) > 1 {
				lbl = fmt.Sprintf("MyDesk ↑ %s (%d/%d)", res.FinalName, idx+1, len(items))
			}
			nCopied, cpErr := CopyStreamWithProgress(ctx, wc, inF, cumDone, totalBytes, func(done, tot, _ int64) {
				var bps int64
				if el := time.Since(started).Seconds(); el >= 0.02 && done > 0 {
					bps = int64(float64(done) / el)
				}
				app.UpdateLiveTransferProgress(lbl, done, tot, bps, deskProg)
				if app.activeVFS == mdSess {
					pct, det := FormatTransferProgressSummary(done, tot, bps)
					app.PostUI(func() {
						app.FilerTransferPct.Set(pct)
						app.FilerTransferText.Set(lbl + " · " + det)
					})
				}
			})
			cumDone += nCopied
			_ = inF.Close()
			clErr := wc.Close()
			if cpErr != nil {
				err = cpErr
				break
			}
			if clErr != nil {
				err = clErr
				break
			}
			cnt++
		}

		app.CompleteLiveTransferProgress("MyDesk ↑ "+firstBase, max(totalBytes, cumDone), err, deskProg)
		app.PostUI(func() {
			if err != nil {
				app.StatusBanner.Set("MyDesk VFS upload failed: " + err.Error())
				return
			}
			if cnt > 0 {
				app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.mydesk_uploaded_msg"), cnt, firstBase))
			}
			if app.activeVFS == mdSess {
				app.FilerTransferPct.Set(100)
				app.FilerTransferText.Set("[OK] MyDesk ↑ " + firstBase + " · 100%")
				app.RefreshFiler(app.FilerDir.Peek())
			}
		})
	}()
}

func promptAndUploadFilesForMyDesk(app *AppState, tab *TabSession) {
	win := app.Window()
	if win == nil {
		app.OpenVisualFilePicker(PickerOpenFile, app.TP("desk.mydesk_upload"), "", nil, func(chosen string) {
			UploadLocalFilesToMyDesk(app, tab, []string{chosen})
		})
		return
	}
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Parent:      win,
			Title:       app.TP("desk.mydesk_upload"),
			ButtonLabel: "Upload (E2EE)",
			Multiple:    true,
		})
		if err != nil || len(paths) == 0 {
			return
		}
		app.PostUI(func() {
			UploadLocalFilesToMyDesk(app, tab, paths)
		})
	}()
}

func mapModifierKeyCodeToKeysym(code ui.KeyCode) uint32 {
	switch code {
	case ui.CodeShiftLeft:
		return remotedesk.KeysymShiftL
	case ui.CodeShiftRight:
		return 0xffe2
	case ui.CodeControlLeft:
		return remotedesk.KeysymControlL
	case ui.CodeControlRight:
		return 0xffe4
	case ui.CodeAltLeft:
		return remotedesk.KeysymAltL
	case ui.CodeAltRight:
		return 0xffea
	case ui.CodeSuperLeft:
		return remotedesk.KeysymSuperL
	case ui.CodeSuperRight:
		return 0xffec
	default:
		return 0
	}
}

// mapMyGoKeyCodeToXTScancode translates a layout-independent USB HID keyboard usage code (ui.KeyCode)
// into a PC AT Set 1 XT make scancode (0x01..0x7F for 1-byte scancodes, or 0xE000|code for 0xE0-prefixed extended keys).
// Both QEMU Extended Key Event (-258) in VNC and fast-path KBDFLAGS_EXTENDED scancodes in RDP consume this representation.
func mapMyGoKeyCodeToXTScancode(code ui.KeyCode) uint16 {
	switch code {
	case ui.CodeEscape:
		return 0x01
	case ui.CodeDigit1:
		return 0x02
	case ui.CodeDigit2:
		return 0x03
	case ui.CodeDigit3:
		return 0x04
	case ui.CodeDigit4:
		return 0x05
	case ui.CodeDigit5:
		return 0x06
	case ui.CodeDigit6:
		return 0x07
	case ui.CodeDigit7:
		return 0x08
	case ui.CodeDigit8:
		return 0x09
	case ui.CodeDigit9:
		return 0x0A
	case ui.CodeDigit0:
		return 0x0B
	case ui.CodeMinus:
		return 0x0C
	case ui.CodeEqual:
		return 0x0D
	case ui.CodeBackspace:
		return 0x0E
	case ui.CodeTab:
		return 0x0F
	case ui.CodeKeyQ:
		return 0x10
	case ui.CodeKeyW:
		return 0x11
	case ui.CodeKeyE:
		return 0x12
	case ui.CodeKeyR:
		return 0x13
	case ui.CodeKeyT:
		return 0x14
	case ui.CodeKeyY:
		return 0x15
	case ui.CodeKeyU:
		return 0x16
	case ui.CodeKeyI:
		return 0x17
	case ui.CodeKeyO:
		return 0x18
	case ui.CodeKeyP:
		return 0x19
	case ui.CodeBracketLeft:
		return 0x1A
	case ui.CodeBracketRight:
		return 0x1B
	case ui.CodeEnter:
		return 0x1C
	case ui.CodeControlLeft:
		return 0x1D
	case ui.CodeKeyA:
		return 0x1E
	case ui.CodeKeyS:
		return 0x1F
	case ui.CodeKeyD:
		return 0x20
	case ui.CodeKeyF:
		return 0x21
	case ui.CodeKeyG:
		return 0x22
	case ui.CodeKeyH:
		return 0x23
	case ui.CodeKeyJ:
		return 0x24
	case ui.CodeKeyK:
		return 0x25
	case ui.CodeKeyL:
		return 0x26
	case ui.CodeSemicolon:
		return 0x27
	case ui.CodeQuote:
		return 0x28
	case ui.CodeBackquote:
		return 0x29
	case ui.CodeShiftLeft:
		return 0x2A
	case ui.CodeBackslash:
		return 0x2B
	case ui.CodeKeyZ:
		return 0x2C
	case ui.CodeKeyX:
		return 0x2D
	case ui.CodeKeyC:
		return 0x2E
	case ui.CodeKeyV:
		return 0x2F
	case ui.CodeKeyB:
		return 0x30
	case ui.CodeKeyN:
		return 0x31
	case ui.CodeKeyM:
		return 0x32
	case ui.CodeComma:
		return 0x33
	case ui.CodePeriod:
		return 0x34
	case ui.CodeSlash:
		return 0x35
	case ui.CodeShiftRight:
		return 0x36
	case ui.CodeNumpadMultiply:
		return 0x37
	case ui.CodeAltLeft:
		return 0x38
	case ui.CodeSpace:
		return 0x39
	case ui.CodeCapsLock:
		return 0x3A
	case ui.CodeF1:
		return 0x3B
	case ui.CodeF2:
		return 0x3C
	case ui.CodeF3:
		return 0x3D
	case ui.CodeF4:
		return 0x3E
	case ui.CodeF5:
		return 0x3F
	case ui.CodeF6:
		return 0x40
	case ui.CodeF7:
		return 0x41
	case ui.CodeF8:
		return 0x42
	case ui.CodeF9:
		return 0x43
	case ui.CodeF10:
		return 0x44
	case ui.CodeNumLock:
		return 0x45
	case ui.CodeScrollLock:
		return 0x46
	case ui.CodeNumpad7:
		return 0x47
	case ui.CodeNumpad8:
		return 0x48
	case ui.CodeNumpad9:
		return 0x49
	case ui.CodeNumpadSubtract:
		return 0x4A
	case ui.CodeNumpad4:
		return 0x4B
	case ui.CodeNumpad5:
		return 0x4C
	case ui.CodeNumpad6:
		return 0x4D
	case ui.CodeNumpadAdd:
		return 0x4E
	case ui.CodeNumpad1:
		return 0x4F
	case ui.CodeNumpad2:
		return 0x50
	case ui.CodeNumpad3:
		return 0x51
	case ui.CodeNumpad0:
		return 0x52
	case ui.CodeNumpadDecimal:
		return 0x53
	case ui.CodeIntlBackslash:
		return 0x56
	case ui.CodeF11:
		return 0x57
	case ui.CodeF12:
		return 0x58
	case ui.CodeNumpadEqual:
		return 0x59
	case ui.CodeF13:
		return 0x64
	case ui.CodeF14:
		return 0x65
	case ui.CodeF15:
		return 0x66
	case ui.CodeF16:
		return 0x67
	case ui.CodeF17:
		return 0x68
	case ui.CodeF18:
		return 0x69
	case ui.CodeF19:
		return 0x6A
	case ui.CodeF20:
		return 0x6B
	case ui.CodeF21:
		return 0x6C
	case ui.CodeF22:
		return 0x6D
	case ui.CodeF23:
		return 0x6E
	case ui.CodeF24:
		return 0x76
	case ui.CodeKanaMode, ui.CodeLang2:
		return 0x70
	case ui.CodeIntlRo:
		return 0x73
	case ui.CodeConvert:
		return 0x79
	case ui.CodeNonConvert:
		return 0x7B
	case ui.CodeIntlYen:
		return 0x7D
	case ui.CodeNumpadComma:
		return 0x7E
	case ui.CodeNumpadEnter:
		return 0xE01C
	case ui.CodeControlRight:
		return 0xE01D
	case ui.CodeNumpadDivide:
		return 0xE035
	case ui.CodePrintScreen:
		return 0xE037
	case ui.CodeAltRight:
		return 0xE038
	case ui.CodePause:
		return 0xE046
	case ui.CodeHome:
		return 0xE047
	case ui.CodeArrowUp:
		return 0xE048
	case ui.CodePageUp:
		return 0xE049
	case ui.CodeArrowLeft:
		return 0xE04B
	case ui.CodeArrowRight:
		return 0xE04D
	case ui.CodeEnd:
		return 0xE04F
	case ui.CodeArrowDown:
		return 0xE050
	case ui.CodePageDown:
		return 0xE051
	case ui.CodeInsert:
		return 0xE052
	case ui.CodeDelete:
		return 0xE053
	case ui.CodeSuperLeft:
		return 0xE05B
	case ui.CodeSuperRight:
		return 0xE05C
	case ui.CodeContextMenu:
		return 0xE05D
	default:
		return 0
	}
}

func mapMyGoKeyToKeysym(ke ui.KeyEvent) uint32 {
	if modSym := mapModifierKeyCodeToKeysym(ke.Code); modSym != 0 {
		return modSym
	}
	shifted := ke.Mods&ui.Shift != 0
	switch ke.Key {
	case ui.KeyEnter:
		return remotedesk.KeysymReturn
	case ui.KeyBackspace:
		return remotedesk.KeysymBackSpace
	case ui.KeyTab:
		return remotedesk.KeysymTab
	case ui.KeyEscape:
		return remotedesk.KeysymEscape
	case ui.KeyInsert:
		return remotedesk.KeysymInsert
	case ui.KeyDelete:
		return remotedesk.KeysymDelete
	case ui.KeyHome:
		return remotedesk.KeysymHome
	case ui.KeyEnd:
		return remotedesk.KeysymEnd
	case ui.KeyPageUp:
		return remotedesk.KeysymPageUp
	case ui.KeyPageDown:
		return remotedesk.KeysymPageDown
	case ui.KeyUp:
		return remotedesk.KeysymUp
	case ui.KeyDown:
		return remotedesk.KeysymDown
	case ui.KeyLeft:
		return remotedesk.KeysymLeft
	case ui.KeyRight:
		return remotedesk.KeysymRight
	case ui.KeyF1:
		return remotedesk.KeysymF1
	case ui.KeyF2:
		return remotedesk.KeysymF2
	case ui.KeyF3:
		return remotedesk.KeysymF3
	case ui.KeyF4:
		return remotedesk.KeysymF4
	case ui.KeyF5:
		return remotedesk.KeysymF5
	case ui.KeyF6:
		return remotedesk.KeysymF6
	case ui.KeyF7:
		return remotedesk.KeysymF7
	case ui.KeyF8:
		return remotedesk.KeysymF8
	case ui.KeyF9:
		return remotedesk.KeysymF9
	case ui.KeyF10:
		return remotedesk.KeysymF10
	case ui.KeyF11:
		return remotedesk.KeysymF11
	case ui.KeyF12:
		return remotedesk.KeysymF12
	case ui.KeySpace:
		return ' '
	case ui.KeyMinus:
		if shifted {
			return '_'
		}
		return '-'
	case ui.KeyEqual:
		if shifted {
			return '+'
		}
		return '='
	case ui.KeyComma:
		if shifted {
			return '<'
		}
		return ','
	case ui.KeyPeriod:
		if shifted {
			return '>'
		}
		return '.'
	case ui.KeySlash:
		if shifted {
			return '?'
		}
		return '/'
	case ui.KeySemicolon:
		if shifted {
			return ':'
		}
		return ';'
	case ui.KeyQuote:
		if shifted {
			return '"'
		}
		return 0x27
	case ui.KeyBracketLeft:
		if shifted {
			return '{'
		}
		return '['
	case ui.KeyBracketRight:
		if shifted {
			return '}'
		}
		return ']'
	case ui.KeyBackslash:
		if shifted {
			return '|'
		}
		return 0x5C
	case ui.KeyBackquote:
		if shifted {
			return '~'
		}
		return '`'
	}
	if ke.Key >= ui.KeyA && ke.Key <= ui.KeyZ {
		base := uint32('a') + uint32(ke.Key-ui.KeyA)
		if shifted {
			base = uint32('A') + uint32(ke.Key-ui.KeyA)
		}
		return base
	}
	if ke.Key >= ui.Key0 && ke.Key <= ui.Key9 {
		idx := int(ke.Key - ui.Key0)
		if shifted {
			shiftedDigits := [10]uint32{')', '!', '@', '#', '$', '%', '^', '&', '*', '('}
			return shiftedDigits[idx]
		}
		return uint32('0') + uint32(idx)
	}
	if ke.Key == ui.KeyContextMenu {
		return 0xff67
	}
	// Fallback by physical USB HID KeyCode for lock keys, keypad, PrintScreen/Pause, and ISO/JIS international keys.
	switch ke.Code {
	case ui.CodeCapsLock:
		return 0xffe5
	case ui.CodeNumLock:
		return 0xff7f
	case ui.CodeScrollLock:
		return 0xff14
	case ui.CodePrintScreen:
		return 0xff61
	case ui.CodePause:
		return 0xff13
	case ui.CodeContextMenu:
		return 0xff67
	case ui.CodeNumpad0:
		return 0xffb0
	case ui.CodeNumpad1:
		return 0xffb1
	case ui.CodeNumpad2:
		return 0xffb2
	case ui.CodeNumpad3:
		return 0xffb3
	case ui.CodeNumpad4:
		return 0xffb4
	case ui.CodeNumpad5:
		return 0xffb5
	case ui.CodeNumpad6:
		return 0xffb6
	case ui.CodeNumpad7:
		return 0xffb7
	case ui.CodeNumpad8:
		return 0xffb8
	case ui.CodeNumpad9:
		return 0xffb9
	case ui.CodeNumpadDecimal:
		return 0xffae
	case ui.CodeNumpadDivide:
		return 0xffaf
	case ui.CodeNumpadMultiply:
		return 0xffaa
	case ui.CodeNumpadSubtract:
		return 0xffad
	case ui.CodeNumpadAdd:
		return 0xffab
	case ui.CodeNumpadEnter:
		return 0xff8d
	case ui.CodeNumpadEqual:
		return 0xffbd
	case ui.CodeNumpadComma:
		return 0xffac
	case ui.CodeIntlBackslash:
		if shifted {
			return '>'
		}
		return '<'
	case ui.CodeIntlRo:
		if shifted {
			return '_'
		}
		return 0x5C
	case ui.CodeIntlYen:
		if shifted {
			return '|'
		}
		return 0x5C
	case ui.CodeKanaMode:
		return 0xff2d
	case ui.CodeConvert:
		return 0xff23
	case ui.CodeNonConvert:
		return 0xff22
	}
	return 0
}

// RenderRemoteDesktopPane renders the interactive VNC / RDP graphical remote desktop workspace inside a tab.
// Note: No local `.ContextMenu` is attached to `canvasEl` so right-click (`pe.Button == 1`), hover moves,
// and scroll-wheel gestures pass directly to the remote target machine!
func RenderRemoteDesktopPane(app *AppState, tab *TabSession) {
	if tab.DesktopView == nil {
		tab.DesktopView = NewRemoteDesktopViewState()
	}
	dv := tab.DesktopView
	c := ui.Current()

	var canvasEl ui.Element
	var canvasReady bool

	syncFrameOnce := func() {
		if ds, ok := tab.Session().(remotedesk.DesktopSession); ok && ds != nil {
			needRepaint := false
			seq := ds.FrameSeq()
			if seq != dv.LastSyncedSeq {
				dv.LastSyncedSeq = seq
				if mdSess, isMD := ds.(*mydesk.ClientSession); isMD && mdSess != nil {
					if yuv := mdSess.SnapshotYUV(); yuv != nil && yuv.Width > 0 && yuv.Height > 0 {
						fmtYUV := ui.NV12
						if yuv.Format == mydesk.YUVFormatI420 {
							fmtYUV = ui.I420
						}
						matYUV := ui.BT709
						if yuv.Matrix == mydesk.YUVMatrixBT601 {
							matYUV = ui.BT601
						} else if yuv.Matrix == mydesk.YUVMatrixBT2020 {
							matYUV = ui.BT2020
						}
						dv.Bitmap.UpdateYUV(&ui.YUVImage{
							Format:    fmtYUV,
							Width:     yuv.Width,
							Height:    yuv.Height,
							Planes:    yuv.Planes,
							Strides:   yuv.Strides,
							Matrix:    matYUV,
							FullRange: yuv.FullRange,
						})
						dv.ResolutionStr.Set(FormatMyDeskHUDResolutionString(ds.DesktopProtocol(), yuv.Width, yuv.Height, mdSess.LiveTelemetry()))
						needRepaint = true
					}
				}
				if !needRepaint {
					if rgba := ds.SnapshotRGBA(); rgba != nil {
						dv.Bitmap.Update(rgba)
						w, h := ds.Resolution()
						resLine := fmt.Sprintf("%s · %d×%d", ds.DesktopProtocol(), w, h)
						if mdSess, isMD := ds.(*mydesk.ClientSession); isMD && mdSess != nil {
							resLine = FormatMyDeskHUDResolutionString(ds.DesktopProtocol(), w, h, mdSess.LiveTelemetry())
						}
						dv.ResolutionStr.Set(resLine)
						needRepaint = true
					}
				}
			}
			// Out-of-band cursor updates repaint only the 32x32 GPU cursor sprite without re-uploading the 11 MB desktop texture!
			if mdSess, isMD := ds.(*mydesk.ClientSession); isMD && mdSess != nil {
				cSeq := mdSess.CursorSeq()
				if cSeq != dv.LastCursorSeq {
					dv.LastCursorSeq = cSeq
					cur := mdSess.RemoteCursor()
					if cur.Visible && cur.RGBA != nil && cur.ShapeID != dv.LastCursorShapeID {
						dv.LastCursorShapeID = cur.ShapeID
						if dv.CursorBitmap != nil {
							dv.CursorBitmap.Update(cur.RGBA)
						}
					}
					needRepaint = true
				}
			}
			if needRepaint && canvasReady {
				canvasEl.Repaint()
			}
		}
	}

	// Event-driven coalesced wakeup: repaint immediately when ClientSession finishes decoding
	// a frame or cursor update, eliminating 6 ms timer phase-beating against VSync.
	var uiWakePending atomic.Bool
	var hookedMD *mydesk.ClientSession
	if ds, ok := tab.Session().(*mydesk.ClientSession); ok && ds != nil {
		hookedMD = ds
		ds.SetOnFrameReady(func() {
			if uiWakePending.CompareAndSwap(false, true) {
				app.PostUI(func() {
					uiWakePending.Store(false)
					syncFrameOnce()
				})
			}
		})
	}

	var diagTick uint32
	var tick func()
	var stopTick func()
	tick = func() {
		stopTick = c.After(24*time.Millisecond, func() {
			syncFrameOnce()
			diagTick++
			if diagTick%6 == 1 {
				syncRemoteDesktopDiagnosticLogs(app, tab, dv)
			}
			tick()
		})
	}
	tick()
	ui.OnCleanup(func() {
		if hookedMD != nil {
			hookedMD.SetOnFrameReady(nil)
		}
		if stopTick != nil {
			stopTick()
		}
	})

	syncFrameOnce()

	ui.Column().
		OnFileDrop(func(files []string) {
			StageLocalFilesForRDPDesktop(app, tab, files)
		}).
		Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
			s.Background(s.Palette.Background),
		).Children(func() {
		// 1. Collapsible Two-Zone Remote Desktop HUD (Zone 1: Read-Only Telemetry Strip | Zone 2: Categorized Action Bar)
		ui.Show(func() bool { return !app.RemoteFullscreen.Get() }, func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				_ = tab.SessionRev.Get()
				collapsed := dv.HudCollapsed != nil && dv.HudCollapsed.Get()
				scheme := ExtractURIScheme(tab.RawURI)
				canInteract := dv.InteractiveAllowed.Get() && !dv.ViewOnly.Get()
				fileClipOn := dv.FileClipReady.Get()
				elevReady := dv.HostElevatedReady.Get()

				// Zone 1: Dedicated Read-Only Status & Telemetry Strip (always visible unless in Fullscreen; holds Collapse/Expand toggle)
				ui.Row().Style(
					s.Width(s.Fill),
					s.Height(24),
					s.Padding(0, 8),
					s.Gap(6),
					s.Wrap(false),
					s.Align(s.Center),
					s.Overflow(s.Clip),
					s.Background(s.Palette.Background),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					isDisc := tab.Disconnected.Get()
					dotColor := "#22c55e"
					if isDisc {
						dotColor = "#ef4444"
					} else if !canInteract {
						dotColor = "#f59e0b"
					}
					ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(s.Hex(dotColor)), s.Shrink(0))
					// Leaf ui.Dynamic isolates high-frequency ResolutionStr / TelemetryStr ticks so Zone 2 dropdown menus never tear down!
					ui.Dynamic(func() {
						resTxt := dv.ResolutionStr.Get()
						ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Shrink(1), s.MinWidth(60)).Children(func() {
							ui.Text(resTxt).Style(
								s.Font("monospace"),
								s.FontSize(10.5),
								s.FontWeight(s.Bold),
								s.TextColor(s.Palette.Accent),
								s.SingleLine(true),
								s.Shrink(1),
							)
							if scheme == "mydesk" {
								if rawTel := dv.TelemetryStr.Get(); rawTel != "" {
									dispTel := rawTel
									if lb := strings.IndexByte(dispTel, '['); lb == 0 {
										if rb := strings.Index(dispTel, "] "); rb > 1 {
											tag := dispTel[1:rb]
											if strings.Contains(resTxt, tag) {
												dispTel = strings.TrimSpace(dispTel[rb+2:])
											}
										}
									}
									telFg := s.Palette.Success
									if isDisc {
										telFg = s.Palette.Danger
									}
									ui.Text("· "+dispTel).Style(
										s.Font("monospace"),
										s.FontSize(10),
										s.TextColor(telFg),
										s.SingleLine(true),
										s.Shrink(0),
									)
								}
							}
						})
					})
					modeTxt := app.T("desk.status_controllable")
					modeFg := s.Palette.Success
					if isDisc {
						modeTxt = app.T("desk.hud_disconnected")
						modeFg = s.Palette.Danger
					} else if !canInteract {
						modeTxt = app.T("desk.status_viewonly")
						modeFg = s.Palette.Warning
					}
					ui.Text("["+modeTxt+"]").Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.FontWeight(s.Semibold),
						s.TextColor(modeFg),
						s.SingleLine(true),
						s.Shrink(0),
					)
					if isDisc {
						GhostPillButton(app.T("session.reconnect_btn"), app.TP("session.reconnect_btn"), true, func() {
							app.ReconnectTab(tab)
						})
					}
					if scheme == "mydesk" && elevReady {
						ui.Text("· UAC").
							Tooltip(app.TP("desk.uac_ready_badge")).
							Style(
								s.Font("monospace"),
								s.FontSize(9.5),
								s.TextColor(s.Palette.Accent),
								s.SingleLine(true),
								s.Shrink(0),
							)
					}
					_ = fileClipOn
					if !isDisc && canInteract {
						ui.Dynamic(func() {
							captured := dv.CanvasMouseCaptured.Get()
							if captured {
								ui.Row().Style(s.Align(s.Center), s.Gap(4), s.Shrink(0)).Children(func() {
									ui.Text("· "+app.T("desk.captured_badge")).Style(
										s.Font("monospace"),
										s.FontSize(9.5),
										s.TextColor(s.Palette.Accent),
										s.SingleLine(true),
									)
									GhostPillButton(app.T("desk.release_capture"), app.TP("desk.captured_badge"), false, func() {
										dv.CanvasMouseCaptured.Set(false)
									})
								})
							} else {
								ui.Text("· "+app.T("desk.capture_click_hint")).Style(
									s.Font("monospace"),
									s.FontSize(9.5),
									s.TextColor(s.Palette.TextMuted),
									s.SingleLine(true),
									s.Shrink(0),
								)
							}
						})
					}

					ui.Spacer()

					if collapsed {
						GhostPillButton(app.T("desk.fullscreen"), app.TP("menu.remote_fullscreen")+" (Ctrl+Alt+Enter)", false, func() {
							app.ToggleRemoteFullscreen()
						})
					}
					toggleLbl := app.T("desk.hud_collapse")
					toggleTip := app.TP("desk.hud_collapse_tip")
					toggleIcon := IconChevronUp
					if collapsed {
						toggleLbl = app.T("desk.hud_expand")
						toggleTip = app.TP("desk.hud_expand_tip")
						toggleIcon = IconChevronDown
					}
					ui.ButtonBase().
						Label(toggleLbl).
						Tooltip(toggleTip).
						OnClick(func() {
							dv.HudCollapsed.Update(func(v bool) bool { return !v })
						}).
						Style(
							s.Height(20),
							s.Padding(0, 7),
							s.Gap(3),
							s.Shrink(0),
							s.Align(s.Center),
							s.Radius(4),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Hover(s.Background(s.Palette.SurfaceHover)),
							s.Cursor(s.CursorPointer),
						).
						Children(func() {
							ui.Text(toggleLbl).Style(s.FontSize(10), s.TextColor(s.Palette.Text), s.SingleLine(true))
							ui.Icon(toggleIcon).Style(s.Width(10), s.Height(10), s.TextColor(s.Palette.TextMuted))
						})
				})

				// Live Remote Desktop File Upload & Bidirectional File Clipboard Progress Bar
				RenderInlineTransferProgressBar(DesktopTransferProgressState(dv))

				// Zone 2: Unified 24px Compact Toolbar (100% consistent height, border, radius & baseline — zero stagger on wrap!)
				if !collapsed {
					var menuOpenSigs []*ui.Signal[bool]
					deskPill := func(ariaLbl, text, tip string, icon *ui.SVG, active bool, onClick func()) ui.Element {
						bg := s.Palette.Background
						fg := s.Palette.Text
						bd := s.Palette.Border
						iconCol := s.Palette.Accent
						if active {
							bg = s.Palette.SurfaceHover
							fg = s.Palette.Accent
							bd = s.Palette.Accent
						}
						btn := ui.ButtonBase().
							Label(ariaLbl).
							Tooltip(tip).
							Style(
								s.Height(24),
								s.Padding(0, 8),
								s.Gap(4),
								s.Radius(4),
								s.Shrink(0),
								s.Align(s.Center),
								s.Justify(s.Center),
								s.Background(bg),
								s.BorderWidth(1),
								s.BorderColor(bd),
								s.TextColor(fg),
								s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong)),
								s.Cursor(s.CursorPointer),
							)
						if onClick != nil {
							btn = btn.OnClick(func() {
								dv.CanvasMouseCaptured.Set(false)
								onClick()
							})
						}
						return btn.Children(func() {
							if icon != nil {
								ui.Icon(icon).Style(s.Width(11), s.Height(11), s.TextColor(iconCol), s.Shrink(0))
							}
							ui.Text(text).Style(s.FontSize(11), s.TextColor(fg), s.SingleLine(true))
						})
					}

					deskMenuPill := func(ariaLbl, text, tip string, icon *ui.SVG, active bool, buildMenu func(*ui.Menu), extraStyles ...s.Attr) ui.Element {
						bg := s.Palette.Background
						fg := s.Palette.Text
						bd := s.Palette.Border
						if active {
							bg = s.Palette.SurfaceHover
							fg = s.Palette.Accent
							bd = s.Palette.Accent
						}
						attrs := []s.Attr{
							s.Height(24),
							s.Padding(0, 8),
							s.Gap(4),
							s.Radius(4),
							s.Shrink(0),
							s.Align(s.Center),
							s.Justify(s.SpaceBetween),
							s.Background(bg),
							s.BorderWidth(1),
							s.BorderColor(bd),
							s.TextColor(fg),
							s.Hover(s.Background(s.Palette.SurfaceHover), s.BorderColor(s.Palette.BorderStrong)),
							s.Cursor(s.CursorPointer),
						}
						attrs = append(attrs, extraStyles...)
						menuSig := ui.NewSignal(false)
						menuOpenSigs = append(menuOpenSigs, menuSig)
						return ui.ButtonBase().
							Label(ariaLbl).
							Tooltip(tip).
							PopoverMenuButton(buildMenu, ui.PopoverMenuButtonOptions{Open: menuSig}).
							Style(attrs...).
							Children(func() {
								if icon != nil {
									ui.Icon(icon).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Accent), s.Shrink(0))
								}
								ui.Text(text).Style(s.FontSize(11), s.TextColor(fg), s.SingleLine(true))
								ui.Icon(IconChevronDown).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							})
					}

					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(4, 8),
						s.Gap(5),
						s.Wrap(true),
						s.Align(s.Center),
						s.Background(s.Palette.Surface),
						s.BorderWidth(0, 0, 1, 0),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						// 1. Unified 24px Segmented Scale Capsule: [Fit | 1:1]
						fit := dv.ScaleToFit.Get()
						ui.Row().Style(
							s.Height(24),
							s.Radius(4),
							s.Shrink(0),
							s.Align(s.Center),
							s.Overflow(s.Clip),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							segItem := func(lbl, tip string, isAct bool, fn func()) {
								bg := s.Transparent
								fg := s.Palette.TextMuted
								fw := s.Regular
								if isAct {
									bg = s.Palette.SurfaceHover
									fg = s.Palette.Accent
									fw = s.Semibold
								}
								ui.ButtonBase().
									Label(lbl).
									Tooltip(tip).
									OnClick(fn).
									Style(
										s.Height(22),
										s.Padding(0, 8),
										s.Align(s.Center),
										s.Justify(s.Center),
										s.Background(bg),
										s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
										s.Cursor(s.CursorPointer),
									).
									Children(func() {
										ui.Text(lbl).Style(s.FontSize(11), s.FontWeight(fw), s.TextColor(fg), s.SingleLine(true))
									})
							}
							segItem(app.T("desk.scale_fit"), app.TP("desk.scale_fit"), fit, func() {
								dv.PanX, dv.PanY = 0, 0
								dv.ScaleToFit.Set(true)
								if canvasReady {
									canvasEl.Repaint()
								}
							})
							ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
							segItem(app.T("desk.scale_1to1"), app.TP("desk.scale_1to1"), !fit, func() {
								dv.PanX, dv.PanY = 0, 0
								dv.ScaleToFit.Set(false)
								if canvasReady {
									canvasEl.Repaint()
								}
							})
						})

						// 2a. KVM Virtual Machine Quick Actions (Serial Console / Multi-Port Menu, Guest SSH Jump, Live ISO, Power & Config)
						if scheme == "libvirt" || scheme == "libvirt+ssh" {
							if parsedLV, pErr := ParseLibvirtConnectionURI(tab.RawURI); pErr == nil && parsedLV.VMName != "" {
								vmName := parsedLV.VMName
								consoles := app.LookupKVMTabConsoles(tab, vmName)
								if len(consoles) > 1 {
									deskMenuPill("KVM Serial Console", app.T("kvm.btn_console"), app.TP("kvm.btn_console"), IconTerminal, false, func(m *ui.Menu) {
										for _, cDev := range consoles {
											cd := cDev
											m.Item(cd.DisplayLabel()).OnClick(func() {
												ht, bs := app.ExtractKVMTabHostContext(tab)
												app.OpenKVMDirectVMConsolePort(tab.RawURI, ht, bs, vmName, cd.DevName)
											})
										}
									})
								} else {
									deskPill("KVM Serial Console", app.T("kvm.btn_console"), app.TP("kvm.btn_console"), IconTerminal, false, func() {
										ht, bs := app.ExtractKVMTabHostContext(tab)
										devName := ""
										if len(consoles) == 1 {
											devName = consoles[0].DevName
										}
										app.OpenKVMDirectVMConsolePort(tab.RawURI, ht, bs, vmName, devName)
									})
								}
								deskPill("KVM Guest SSH", app.T("kvm.btn_guest_ssh"), app.TP("kvm.btn_guest_ssh"), IconGlobe, false, func() {
									ht, bs := app.ExtractKVMTabHostContext(tab)
									app.OpenKVMDirectVMViewWithSSH(tab.RawURI, ht, bs, vmName, "ssh", "")
								})
								deskPill("KVM Config", app.T("kvm.btn_config_snap"), app.TP("kvm.btn_config_snap"), IconSettings, false, func() {
									ht, _ := app.ExtractKVMTabHostContext(tab)
									stTab := app.OpenKVMWorkbenchTab(tab.RawURI, ht, vmName)
									if stTab != nil {
										getKVMStudioForTab(stTab).InspectorTab.Set("storage")
									}
								})
								deskMenuPill("KVM Power", app.T("kvm.btn_power_menu"), app.TP("kvm.btn_power_menu"), IconServer, false, func(m *ui.Menu) {
									m.Item(app.TP("kvm.act_shutdown")).OnClick(func() {
										ht, _ := app.ExtractKVMTabHostContext(tab)
										app.ExecuteKVMLifecycleAction(nil, nil, tab.RawURI, ht, vmName, "shutdown")
									})
									m.Item(app.TP("kvm.act_reboot")).OnClick(func() {
										ht, _ := app.ExtractKVMTabHostContext(tab)
										app.ExecuteKVMLifecycleAction(nil, nil, tab.RawURI, ht, vmName, "reboot")
									})
									m.Item(app.TP("kvm.act_reset")).OnClick(func() {
										ht, _ := app.ExtractKVMTabHostContext(tab)
										app.ExecuteKVMLifecycleAction(nil, nil, tab.RawURI, ht, vmName, "reset")
									})
									m.Item(app.TP("kvm.act_pause")).OnClick(func() {
										ht, _ := app.ExtractKVMTabHostContext(tab)
										app.ExecuteKVMLifecycleAction(nil, nil, tab.RawURI, ht, vmName, "pause")
									})
									m.Item(app.TP("kvm.act_resume")).OnClick(func() {
										ht, _ := app.ExtractKVMTabHostContext(tab)
										app.ExecuteKVMLifecycleAction(nil, nil, tab.RawURI, ht, vmName, "resume")
									})
									m.Separator()
									m.Item(app.TP("kvm.act_destroy")).OnClick(func() {
										ht, _ := app.ExtractKVMTabHostContext(tab)
										app.ExecuteKVMLifecycleAction(nil, nil, tab.RawURI, ht, vmName, "destroy")
									})
								})
							}
						}

						// 2. MyDesk Display, Resolution & Quality/FPS Menus (all uniform 24px pills!)
						if scheme == "mydesk" {
							dispOpts := dv.MyDeskDisplays.Get()
							curDisp := dv.MyDeskDisplay.Get()
							if len(dispOpts) > 0 {
								deskMenuPill(
									"MyDesk HUD Display",
									formatMyDeskDisplayOptionLabel(app, curDisp),
									formatMyDeskDisplayOptionLabel(app, curDisp),
									nil,
									false,
									func(m *ui.Menu) {
										for _, optVal := range dispOpts {
											ov := optVal
											m.Item(formatMyDeskDisplayOptionLabel(app, ov)).Checked(curDisp == ov).OnClick(func() {
												dv.MyDeskDisplay.Set(ov)
												if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
													_ = mdSess.UpdateSessionControls(ov, dv.MyDeskQuality.Peek(), 0)
												}
											})
										}
									},
								)
							}

							curRes := dv.MyDeskResolution.Get()
							resBadge := curRes
							switch curRes {
							case "", "native":
								resBadge = app.T("desk.mydesk_res_native_short")
							case "fit":
								resBadge = app.T("desk.mydesk_res_fit_short")
							default:
								resBadge = strings.ReplaceAll(curRes, "x", "×")
							}
							deskMenuPill(
								"MyDesk Resolution",
								resBadge,
								app.TP("desk.mydesk_res_tip"),
								IconDisplay,
								curRes != "" && curRes != "native",
								func(m *ui.Menu) {
									applyStreamRes := func(spec string) {
										dv.LastLocalResChangeAt = time.Now()
										dv.MyDeskResolution.Set(spec)
										dv.PanX, dv.PanY = 0, 0
										dv.LastFitPushW = 0
										dv.LastFitPushH = 0
										if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
											if spec == "fit" && canvasReady {
												_ = mdSess.SetStreamResolution("fit")
												canvasEl.Repaint()
											} else {
												_ = mdSess.SetStreamResolution(spec)
											}
										}
										lbl := spec
										if spec == "native" {
											lbl = app.TP("desk.mydesk_res_native")
										} else if spec == "fit" {
											lbl = app.TP("desk.mydesk_res_fit")
										}
										app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.mydesk_res_applied"), lbl))
									}
									mark := func(val string) string {
										if curRes == val || (curRes == "" && val == "native") {
											return "* "
										}
										return "  "
									}
									if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil && mdSess.AllowInput() {
										m.Item(app.TP("desk.mydesk_res_host_header")).Disabled(true)
										tel := mdSess.LiveTelemetry()
										modes := tel.HostModes
										if len(modes) == 0 {
											modes = []mydesk.ResolutionMode{
												{Width: 2560, Height: 1440},
												{Width: 1920, Height: 1080},
												{Width: 1600, Height: 900},
												{Width: 1366, Height: 768},
												{Width: 1280, Height: 720},
												{Width: 1024, Height: 768},
											}
										}
										for _, hmItem := range modes {
											hm := hmItem
											modeText := fmt.Sprintf("%d × %d", hm.Width, hm.Height)
											if strings.TrimSpace(hm.Label) != "" {
												modeText = strings.TrimSpace(hm.Label)
											}
											hostMark := "  "
											isActiveHostMode := (hm.PixelWidth > 0 && hm.PixelHeight > 0 &&
												tel.PhysicalWidth == hm.PixelWidth && tel.PhysicalHeight == hm.PixelHeight &&
												(tel.LogicalWidth == 0 || (tel.LogicalWidth == hm.Width && tel.LogicalHeight == hm.Height))) ||
												(hm.PixelWidth == 0 && tel.PhysicalWidth == hm.Width && tel.PhysicalHeight == hm.Height)
											if (curRes == "" || curRes == "native") && isActiveHostMode {
												hostMark = "* "
											}
											m.Item(hostMark + modeText + " (OS)").OnClick(func() {
												dv.LastLocalResChangeAt = time.Now()
												dv.LastModeError = ""
												dv.PanX, dv.PanY = 0, 0
												dv.MyDeskResolution.Set("native")
												_ = mdSess.SetRemoteHostResolution(hm.Width, hm.Height)
												app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.mydesk_host_res_applied"), modeText))
											})
										}
										m.Separator()
									}
									m.Item(app.TP("desk.mydesk_res_stream_header")).Disabled(true)
									var hostPhysW, hostPhysH, hostLogW, hostLogH int
									var hostScale float64
									if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
										tel := mdSess.LiveTelemetry()
										hostPhysW, hostPhysH = tel.PhysicalWidth, tel.PhysicalHeight
										hostLogW, hostLogH = tel.LogicalWidth, tel.LogicalHeight
										hostScale = tel.ScaleFactor
									}
									nativeLbl := app.TP("desk.mydesk_res_native")
									if sTag := webshare.FormatHiDPIScaleTag(hostScale); sTag != "" && hostPhysW > 0 && hostPhysH > 0 {
										nativeLbl = fmt.Sprintf("%s · %d×%d HiDPI %s", nativeLbl, hostPhysW, hostPhysH, sTag)
									}
									m.Item(mark("native") + nativeLbl).OnClick(func() { applyStreamRes("native") })
									m.Item(mark("fit") + app.TP("desk.mydesk_res_fit")).OnClick(func() { applyStreamRes("fit") })
									if webshare.FormatHiDPIScaleTag(hostScale) != "" && hostLogW >= 320 && hostLogH >= 200 &&
										(hostLogW != hostPhysW || hostLogH != hostPhysH) {
										logSpec := fmt.Sprintf("%dx%d", hostLogW, hostLogH)
										logDesc := fmt.Sprintf(app.TP("desk.mydesk_res_logical_1x_fmt"), hostLogW, hostLogH)
										m.Item(mark(logSpec) + logDesc).OnClick(func() { applyStreamRes(logSpec) })
									}
									for _, presetItem := range []struct {
										key, desc string
										w, h      int
									}{
										{"3840x2160", "3840 × 2160 (4K UHD)", 3840, 2160},
										{"2560x1440", "2560 × 1440 (2K QHD)", 2560, 1440},
										{"1920x1080", "1920 × 1080 (1080p FHD)", 1920, 1080},
										{"1600x900", "1600 × 900 (HD+)", 1600, 900},
										{"1366x768", "1366 × 768 (WXGA)", 1366, 768},
										{"1280x720", "1280 × 720 (720p HD)", 1280, 720},
										{"1024x768", "1024 × 768 (XGA)", 1024, 768},
									} {
										if hostPhysW > 0 && hostPhysH > 0 && presetItem.w > hostPhysW && presetItem.h > hostPhysH {
											continue
										}
										pr := presetItem
										m.Item(mark(pr.key) + pr.desc).OnClick(func() { applyStreamRes(pr.key) })
									}
								},
							)

							parseToolbarFPS := func(lbl string) int {
								switch strings.TrimSpace(lbl) {
								case "15 FPS":
									return 15
								case "30 FPS":
									return 30
								case "45 FPS":
									return 45
								default:
									return 60
								}
							}
							qualLabelOf := func(v string) string {
								switch v {
								case "balanced":
									return app.T("desk.qual_balanced")
								case "low_bandwidth":
									return app.T("desk.qual_low")
								case "lossless":
									return app.T("desk.qual_lossless")
								default:
									return app.T("desk.qual_auto")
								}
							}
							curQual := dv.MyDeskQuality.Get()
							curFPS := dv.MyDeskFPS.Get()
							deskMenuPill(
								"MyDesk Stream Quality & FPS",
								qualLabelOf(curQual)+" · "+curFPS,
								app.TP("desk.menu_quality_hdr")+" / "+app.TP("desk.menu_fps_hdr"),
								nil,
								false,
								func(m *ui.Menu) {
									m.Item(app.TP("desk.menu_quality_hdr")).Disabled(true)
									for _, qKey := range []string{"auto", "balanced", "low_bandwidth", "lossless"} {
										qk := qKey
										m.Item(qualLabelOf(qk)).Checked(curQual == qk).OnClick(func() {
											dv.LastLocalCtrlChangeAt = time.Now()
											dv.MyDeskQuality.Set(qk)
											if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
												_ = mdSess.UpdateSessionControls(dv.MyDeskDisplay.Peek(), qk, parseToolbarFPS(dv.MyDeskFPS.Peek()))
											}
										})
									}
									m.Separator()
									m.Item(app.TP("desk.menu_fps_hdr")).Disabled(true)
									for _, fOpt := range []string{"60 FPS", "45 FPS", "30 FPS", "15 FPS"} {
										fo := fOpt
										m.Item(fo).Checked(curFPS == fo).OnClick(func() {
											dv.LastLocalCtrlChangeAt = time.Now()
											dv.MyDeskFPS.Set(fo)
											if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
												_ = mdSess.UpdateSessionControls(dv.MyDeskDisplay.Peek(), dv.MyDeskQuality.Peek(), parseToolbarFPS(fo))
											}
										})
									}
									m.Separator()
									m.Item(app.TP("desk.mydesk_refresh_frame")).OnClick(func() {
										if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
											_ = mdSess.RequestKeyframe()
										}
									})
								},
							)
						}

						// 3. Files & Clipboard (concise 1-click Filer button + unified Transfer/Clipboard menu)
						if scheme == "mydesk" {
							deskPill(app.T("desk.mydesk_files"), app.T("desk.mydesk_files"), "Mount MyDesk E2EE VFS in Filer", IconFolder, false, func() {
								if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
									app.LeftDockOpen.Set(true)
									app.RevealPanel(PanelFiler)
									app.BindFilerToVFS(mdSess, "")
								}
							})
							deskMenuPill(
								app.TP("desk.menu_transfer"),
								app.T("desk.menu_transfer"),
								app.TP("desk.menu_transfer_tip"),
								nil,
								dv.ClipBarOpen.Get(),
								func(m *ui.Menu) {
									m.Item(app.TP("desk.file_clip_stage_btn")).OnClick(func() {
										promptAndStageFilesForRDP(app, tab)
									})
									m.Item(app.TP("desk.mydesk_upload")).OnClick(func() {
										promptAndUploadFilesForMyDesk(app, tab)
									})
									m.Separator()
									m.Item(app.TP("desk.sync_clip")).Checked(dv.ClipBarOpen.Peek()).OnClick(func() {
										dv.ClipBarOpen.Update(func(v bool) bool { return !v })
									})
								},
							)
						} else if scheme == "rdp" || scheme == "rdps" {
							deskMenuPill(
								app.TP("desk.menu_transfer"),
								app.T("desk.menu_transfer"),
								app.TP("desk.menu_transfer_tip"),
								IconFolder,
								dv.ClipBarOpen.Get(),
								func(m *ui.Menu) {
									m.Item(app.TP("desk.send_files_clip")).OnClick(func() {
										promptAndStageFilesForRDP(app, tab)
									})
									m.Separator()
									m.Item(app.TP("desk.sync_clip")).Checked(dv.ClipBarOpen.Peek()).OnClick(func() {
										dv.ClipBarOpen.Update(func(v bool) bool { return !v })
									})
								},
							)
						} else {
							deskPill(app.T("desk.sync_clip"), app.T("desk.sync_clip"), app.TP("desk.sync_clip"), nil, dv.ClipBarOpen.Get(), func() {
								dv.ClipBarOpen.Update(func(v bool) bool { return !v })
							})
						}

						// 4. Remote Terminal Menu & System Keys Menu
						if scheme == "mydesk" {
							deskMenuPill(
								app.TP("desk.menu_terminal"),
								app.T("desk.menu_terminal"),
								app.TP("desk.menu_terminal_tip"),
								IconTerminal,
								dv.ExecBarOpen.Get(),
								func(m *ui.Menu) {
									m.Item(app.TP("desk.mydesk_shell")).OnClick(func() {
										app.OpenRDPPowerShellVTTab(tab, false)
									})
									m.Item(app.TP("desk.mydesk_split_shell")).OnClick(func() {
										app.OpenRDPPowerShellVTTab(tab, true)
									})
									m.Separator()
									m.Item(app.TP("desk.mydesk_exec")).Checked(dv.ExecBarOpen.Peek()).OnClick(func() {
										dv.ExecBarOpen.Update(func(v bool) bool { return !v })
									})
								},
							)
						} else if scheme == "rdp" || scheme == "rdps" {
							deskMenuPill(
								app.TP("desk.menu_terminal"),
								app.T("desk.menu_terminal"),
								app.TP("desk.menu_terminal_tip"),
								IconTerminal,
								dv.ExecBarOpen.Get(),
								func(m *ui.Menu) {
									m.Item(app.TP("desk.open_ps_vt")).OnClick(func() {
										app.OpenRDPPowerShellVTTab(tab, false)
									})
									m.Item(app.TP("desk.split_ps_vt")).OnClick(func() {
										app.OpenRDPPowerShellVTTab(tab, true)
									})
									m.Separator()
									m.Item(app.TP("desk.exec_cmd")).Checked(dv.ExecBarOpen.Peek()).OnClick(func() {
										dv.ExecBarOpen.Update(func(v bool) bool { return !v })
									})
								},
							)
						}

						deskMenuPill(
							app.TP("desk.menu_syskeys"),
							app.T("desk.menu_syskeys"),
							app.TP("desk.menu_syskeys_tip"),
							IconCommand,
							false,
							func(m *ui.Menu) {
								sendCombo := func(cName string) {
									if ds, ok := tab.Session().(remotedesk.DesktopSession); ok && ds != nil && !dv.ViewOnly.Peek() {
										_ = ds.SendSpecialCombo(cName)
										app.StatusBanner.Set("Sent " + cName + " -> " + ds.DesktopTitle())
									}
								}
								m.Item(app.TP("desk.send_cad") + " (Ctrl+Alt+Del)").OnClick(func() { sendCombo("ctrl-alt-del") })
								m.Item(app.TP("desk.send_taskmgr") + " (Ctrl+Shift+Esc)").OnClick(func() {
									sendCombo("ctrl-shift-esc")
									if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil && mdSess.RemoteOSName() == "windows" {
										tel := mdSess.LiveTelemetry()
										if !tel.HostElevated && !tel.HostUACHelper {
											dv.UIPIBlocked.Set(true)
											dv.UIPIWindow.Set("Task Manager")
										}
									}
								})
								m.Item(app.TP("desk.send_win") + " (Win / Super)").OnClick(func() { sendCombo("win") })
								m.Item(app.TP("desk.send_alttab") + " (Alt+Tab)").OnClick(func() { sendCombo("alt-tab") })
								m.Separator()
								m.Item(app.TP("desk.release_mods")).OnClick(func() {
									if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
										_ = mdSess.ReleaseRemoteModifiers()
									} else {
										sendCombo("release-modifiers")
									}
								})
								if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil && mdSess.RemoteOSName() == "windows" && mdSess.AllowInput() {
									m.Item(app.TP("desk.req_remote_uac")).OnClick(func() {
										_ = mdSess.RequestRemoteUACElevation()
										app.StatusBanner.Set(app.TP("desk.req_remote_uac"))
									})
								}
							},
						)

						// 5. Compact Session Actions: Fullscreen, Read-Only, Screenshot, Log & Reconnect
						deskPill(app.T("desk.fullscreen"), app.T("desk.fullscreen"), app.TP("menu.remote_fullscreen")+" (Ctrl+Alt+Enter)", nil, app.RemoteFullscreen.Get(), func() {
							app.ToggleRemoteFullscreen()
						})
						ro := dv.ViewOnly.Get()
						deskPill(app.T("desk.view_only"), app.T("desk.view_only"), app.TP("desk.view_only"), nil, ro, func() {
							dv.ViewOnly.Set(!ro)
						})
						deskPill(app.T("desk.screenshot"), app.T("desk.screenshot"), "PNG", nil, false, func() {
							defaultPNG := filepath.Join(os.TempDir(), "remote-desktop.png")
							app.OpenVisualFilePicker(PickerSaveFile, app.TP("desk.screenshot"), defaultPNG, []string{".png"}, func(savePath string) {
								if ds, ok := tab.Session().(remotedesk.DesktopSession); ok && ds != nil {
									if f, err := os.Create(savePath); err == nil {
										_ = png.Encode(f, ds.SnapshotRGBA())
										_ = f.Close()
										app.StatusBanner.Set("Saved desktop screenshot -> " + savePath)
									}
								}
							})
						})
						ui.Dynamic(func() {
							open := dv.LogBarOpen.Get()
							cnt := dv.LogCount.Get()
							logLabel := app.T("desk.proto_log")
							if cnt > 0 {
								logLabel = fmt.Sprintf("%s (%d)", logLabel, cnt)
							}
							deskPill(logLabel, logLabel, app.TP("desk.proto_log_title"), nil, open, func() {
								dv.LogBarOpen.Set(!open)
							})
						})
						deskPill(app.T("desk.reconnect_btn"), app.T("desk.reconnect_btn"), app.TP("menu.reconnect"), nil, false, func() {
							app.ReconnectTab(tab)
						})
					})
					ui.Effect(func() {
						anyOpen := false
						for _, ms := range menuOpenSigs {
							if ms.Get() {
								anyOpen = true
							}
						}
						if dv.ToolbarMenuOpen.Peek() != anyOpen {
							dv.ToolbarMenuOpen.Set(anyOpen)
						}
						if anyOpen && dv.CanvasMouseCaptured.Peek() {
							dv.CanvasMouseCaptured.Set(false)
						}
					})
				} else if dv.ToolbarMenuOpen.Peek() {
					dv.ToolbarMenuOpen.Set(false)
				}

				// Conditional Zone 3A: Disconnected RDP 3389 (`[MRDP-505]`) or Winlogon Lock Screen (`[MRDP-506]`) Diagnostic & 1-Click Recovery Banner
				if scheme == "mydesk" && dv.DesktopUnavailable.Get() {
					issueCode := strings.TrimSpace(dv.DesktopIssueCode.Get())
					bannerTxt := app.T("desk.headless_505_banner")
					if issueCode == string(mydesk.StatusDesktopLockedNoService) {
						bannerTxt = app.T("desk.headless_506_banner")
					}
					canHandoff := dv.CanHandoffConsole.Get()
					svcRunning := dv.HostServiceRunning.Get()
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(6, 10),
						s.Gap(8),
						s.Wrap(true),
						s.Align(s.Center),
						s.Background(s.Palette.Background),
						s.BorderWidth(0, 0, 1.5, 0),
						s.BorderColor(s.Palette.Warning),
					).Children(func() {
						ui.Icon(IconDisplay).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Warning), s.Shrink(0))
						ui.Text(bannerTxt).
							Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Warning), s.Grow(1), s.MinWidth(200))
						if canHandoff {
							GhostPillButton(app.T("desk.btn_remote_handoff_console"), app.TP("mydesk.handoff_console_tip"), true, func() {
								if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
									_ = mdSess.RequestRemoteConsoleHandoff()
									app.StatusBanner.Set(app.TP("desk.remote_handoff_sent"))
								}
							})
						}
						if !svcRunning {
							GhostPillButton(app.T("desk.btn_remote_install_service"), app.TP("mydesk.svc_install_btn"), issueCode == string(mydesk.StatusDesktopLockedNoService), func() {
								if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
									_ = mdSess.RequestRemoteServiceInstall()
									app.StatusBanner.Set(app.TP("desk.remote_svc_install_sent"))
								}
							})
						}
						if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil && mdSess.AllowShell() {
							GhostPillButton(app.T("desk.btn_open_remote_shell"), app.TP("desk.btn_open_remote_shell"), false, func() {
								app.OpenRDPPowerShellVTTab(tab, false)
							})
						}
					})
				}

				// Conditional Zone 3B: Windows UIPI Elevated Foreground Window Alert (Task Manager / Admin Window Lockout Remediation)
				if scheme == "mydesk" && dv.UIPIBlocked.Get() && !elevReady {
					winTitle := strings.TrimSpace(dv.UIPIWindow.Get())
					if winTitle == "" {
						winTitle = "Taskmgr.exe"
					}
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(5, 10),
						s.Gap(8),
						s.Wrap(true),
						s.Align(s.Center),
						s.Background(s.Palette.Background),
						s.BorderWidth(0, 0, 1, 0),
						s.BorderColor(s.Palette.Warning),
					).Children(func() {
						ui.Icon(IconShield).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Warning), s.Shrink(0))
						ui.Text(fmt.Sprintf(app.T("desk.uipi_alert_banner"), winTitle)).
							Style(s.FontSize(10.5), s.TextColor(s.Palette.Warning), s.Grow(1), s.MinWidth(180))
						GhostPillButton(app.T("desk.uipi_btn_elevate"), app.TP("desk.req_remote_uac"), true, func() {
							if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
								_ = mdSess.RequestRemoteUACElevation()
								app.StatusBanner.Set(app.TP("desk.req_remote_uac"))
							}
						})
						GhostPillButton(app.T("desk.uipi_btn_rel_mods"), app.TP("desk.release_mods"), false, func() {
							if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
								_ = mdSess.ReleaseRemoteModifiers()
							}
							dv.UIPIBlocked.Set(false)
						})
					})
				}

				// Conditional Zone 3C: Remote macOS TCC Screen Recording / Accessibility Authorization Alert & 1-Click Self-Heal
				macScDenied := dv.MacScreenRecDenied.Get()
				macAxDenied := dv.MacAccessibilityDenied.Get()
				if scheme == "mydesk" && (macScDenied || macAxDenied) {
					macWarn := app.T("desk.mac_hud_both_denied")
					if macScDenied && !macAxDenied {
						macWarn = app.T("desk.mac_hud_screen_denied")
					} else if !macScDenied && macAxDenied {
						macWarn = app.T("desk.mac_hud_access_denied")
					}
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(5, 10),
						s.Gap(8),
						s.Wrap(true),
						s.Align(s.Center),
						s.Background(s.Palette.Background),
						s.BorderWidth(0, 0, 1, 0),
						s.BorderColor(s.Palette.Warning),
					).Children(func() {
						ui.Icon(IconShield).Style(s.Width(13), s.Height(13), s.TextColor(s.Palette.Warning), s.Shrink(0))
						ui.Text(macWarn).
							Style(s.FontSize(10.5), s.TextColor(s.Palette.Warning), s.Grow(1), s.MinWidth(200))
						BorderedPillButton(app.T("desk.mac_btn_remote_prompt"), app.TP("desk.mac_btn_remote_prompt"), true, func() {
							if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
								_ = mdSess.RequestRemoteMacPermissions()
								app.StatusBanner.Set(app.TP("desk.mac_remote_req_sent"))
							}
						})
						BorderedPillButton(app.T("desk.mac_btn_remote_reset_tcc"), app.TP("mydesk.mac_perm_stale_hint"), false, func() {
							if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
								_ = mdSess.RequestRemoteMacTCCReset()
								app.StatusBanner.Set(app.TP("desk.mac_remote_req_sent"))
							}
						})
					})
				}
			})
		})

		// Optional Quick Remote PowerShell Command Execution Bar over RDP (`\\tsclient\myterm\.myterm_psvt`)
		ui.Show(dv.ExecBarOpen, func() {
			runRemoteCmd := func() {
				cmdStr := strings.TrimSpace(dv.ExecCmdInput.Peek())
				if cmdStr == "" || dv.ExecRunning.Peek() {
					return
				}
				dv.ExecRunning.Set(true)
				app.ExecRDPCommandAsync(tab, cmdStr, func(out string, err error) {
					dv.ExecRunning.Set(false)
					if err != nil {
						dv.ExecOutput.Set("ERROR: " + err.Error())
					} else if strings.TrimSpace(out) == "" {
						dv.ExecOutput.Set("(command completed with empty output)")
					} else {
						dv.ExecOutput.Set(strings.TrimRight(out, "\r\n"))
					}
				})
			}

			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(5, 10),
				s.Gap(5),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				execPreviewSig, onExecInline := NewSingleLineSafeProxySignal(dv.ExecCmdInput)
				ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center), s.MinWidth(0)).Children(func() {
					ui.TextInput(execPreviewSig).
						Placeholder(app.TP("desk.exec_placeholder")).
						OnChange(onExecInline).
						OnSubmit(runRemoteCmd).
						OnFocus(func(f bool) {
							if f {
								dv.CanvasMouseCaptured.Set(false)
							}
						}).
						Style(s.Font("monospace"), s.Grow(1), s.MinWidth(0), s.Height(26), s.MaxHeight(28), s.Overflow(s.Clip))
					RenderPopupEditPillButton(app, app.TP("desk.exec_cmd"), dv.ExecCmdInput, false, nil)
					ui.Dynamic(func() {
						busy := dv.ExecRunning.Get()
						lbl := app.T("desk.exec_run_btn")
						if busy {
							lbl = "Running…"
						}
						GhostPillButton(lbl, "Execute PowerShell Command", !busy, runRemoteCmd)
					})
					GhostPillButton(app.T("desk.split_ps_vt"), "Open Full Interactive PowerShell VT Split", false, func() {
						dv.ExecBarOpen.Set(false)
						app.OpenRDPPowerShellVTTab(tab, true)
					})
					GhostPillButton("×", "Close", false, func() {
						dv.ExecBarOpen.Set(false)
					})
				})

				ui.Show(func() bool { return dv.ExecOutput.Get() != "" }, func() {
					ui.ScrollView().Style(s.Width(s.Fill), s.MaxHeight(110), s.PaddingRight(10)).Children(func() {
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(5, 8),
							s.Radius(3),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Justify(s.SpaceBetween),
							s.Align(s.Start),
							s.Gap(6),
						).Children(func() {
							ui.Text(dv.ExecOutput).Style(
								s.Font("monospace"),
								s.FontSize(10.5),
								s.TextColor(s.Palette.Text),
								s.Grow(1),
							)
							GhostPillButton(app.T("desk.copy_log"), "Copy Output", false, func() {
								app.CopyTextToClipboard(dv.ExecOutput.Peek())
							})
						})
					})
				})
			})
		})

		// Optional Remote Clipboard Text & Shared Folder Bar
		ui.Show(dv.ClipBarOpen, func() {
			pushClip := func() {
				txt := dv.ClipText.Peek()
				if ds, ok := tab.Session().(remotedesk.DesktopSession); ok && ds != nil && !dv.ViewOnly.Peek() {
					_ = ds.SendClipboard(txt)
					dv.clipMu.Lock()
					dv.LastPushedLocalText = txt
					dv.clipMu.Unlock()
					app.StatusBanner.Set("Synced text clipboard to remote desktop")
				}
				dv.ClipBarOpen.Set(false)
			}
			clipPreviewSig, onClipInline := NewSingleLineSafeProxySignal(dv.ClipText)
			ui.Row().Style(
				s.Width(s.Fill),
				s.MaxHeight(36),
				s.Padding(4, 10),
				s.Gap(6),
				s.Align(s.Center),
				s.MinWidth(0),
				s.Overflow(s.Clip),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.TextInput(clipPreviewSig).
					Placeholder(app.T("desk.clip_bar_ph")).
					OnChange(onClipInline).
					OnSubmit(pushClip).
					OnFocus(func(f bool) {
						if f {
							dv.CanvasMouseCaptured.Set(false)
						}
					}).
					Style(s.Grow(1), s.MinWidth(0), s.Height(26), s.MaxHeight(28), s.Overflow(s.Clip))
				RenderPopupEditPillButton(app, app.TP("desk.sync_clip"), dv.ClipText, false, func(_ string) {
					pushClip()
				})
				GhostPillButton(app.T("desk.sync_clip"), "CLIPRDR / CutText", true, pushClip)
				if fcs, ok := tab.Session().(remotedesk.DesktopFileClipboardSession); ok && fcs != nil {
					GhostPillButton(app.T("desk.change_shared_dir"), fcs.SharedDriveDir(), false, func() {
						app.OpenVisualFilePicker(PickerOpenDir, app.TP("desk.change_shared_dir"), fcs.SharedDriveDir(), nil, func(dirPath string) {
							if err := fcs.SetSharedDriveDir(dirPath); err == nil {
								if vfs, isVFS := tab.Session().(protocol.VFSSession); isVFS {
									app.BindFilerToVFS(vfs, "/")
								}
								app.StatusBanner.Set("Mapped \\\\tsclient\\myterm -> " + dirPath)
							}
						})
					})
				}
			})
		})

		// 2. Interactive Hardware-Accelerated Framebuffer Viewport + Scoped Disconnected Overlay
		ui.ZStack().Style(
			s.Width(s.Fill),
			s.Height(s.Fill),
			s.Grow(1),
		).Children(func() {
			var viewportRect ui.Rect
			var activeButtons uint8
			var deferredRightClickPending bool
			type heldRemoteKey struct {
				keysym   uint32
				scancode uint16
			}
			heldByCode := make(map[ui.KeyCode]heldRemoteKey)
			heldKeys := make(map[uint32]uint16)
			var synthCtrl, synthAlt, synthShift bool

			releaseAllHeldKeys := func() {
				ds, ok := tab.Session().(remotedesk.DesktopSession)
				if ok && ds != nil {
					for _, hk := range heldByCode {
						delete(heldKeys, hk.keysym)
						_ = ds.SendKey(hk.keysym, hk.scancode, false)
					}
					for sym, sc := range heldKeys {
						_ = ds.SendKey(sym, sc, false)
					}
					if synthShift {
						_ = ds.SendKey(remotedesk.KeysymShiftL, 0x2A, false)
					}
					if synthAlt {
						_ = ds.SendKey(remotedesk.KeysymAltL, 0x38, false)
					}
					if synthCtrl {
						_ = ds.SendKey(remotedesk.KeysymControlL, 0x1D, false)
					}
				}
				clear(heldByCode)
				clear(heldKeys)
				synthCtrl, synthAlt, synthShift = false, false, false
			}

			mapLocalToRemote := func(lx, ly float32, ds remotedesk.DesktopSession, allowAutoPan bool) (int, int, bool) {
				fbW, fbH := ds.Resolution()
				bw, bh := 0, 0
				if dv.LastSyncedSeq > 0 {
					bw, bh = dv.Bitmap.Size()
				}
				rx, ry, nextPanX, nextPanY, valid := MapDesktopCanvasPointerWithScale(
					lx, ly,
					viewportRect.W, viewportRect.H,
					bw, bh, fbW, fbH,
					dv.ScaleToFit.Peek(),
					dv.PanX, dv.PanY,
					dv.CanvasDeviceScale,
					allowAutoPan,
				)
				if valid && (nextPanX != dv.PanX || nextPanY != dv.PanY) {
					dv.PanX, dv.PanY = nextPanX, nextPanY
					if canvasReady {
						canvasEl.Repaint()
					}
				}
				return rx, ry, valid
			}

			canvasEl = ui.Box().
				Label("Remote Desktop Canvas").
				Focusable().
				OnFileDrop(func(files []string) {
					StageLocalFilesForRDPDesktop(app, tab, files)
				}).
				Draw(func(p *ui.Painter, r ui.Rect) {
					viewportRect = r
					dpr := p.Scale()
					if dpr < 1 {
						dpr = 1
					}
					dv.CanvasDeviceScale = dpr
					if dv.MyDeskResolution.Peek() == "fit" && r.W >= 320 && r.H >= 200 {
						vw := int(math.Round(float64(r.W * dpr)))
						vh := int(math.Round(float64(r.H * dpr)))
						dw := vw - dv.LastFitPushW
						if dw < 0 {
							dw = -dw
						}
						dh := vh - dv.LastFitPushH
						if dh < 0 {
							dh = -dh
						}
						if dw >= 32 || dh >= 32 {
							dv.LastFitPushW = vw
							dv.LastFitPushH = vh
							if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
								_ = mdSess.SetStreamFitDimensions(vw, vh)
							}
						}
					}
					p.Fill(r, s.RGB(13, 15, 23), 0)
					bw, bh := dv.Bitmap.Size()
					if bw <= 0 || bh <= 0 {
						return
					}
					fit := dv.ScaleToFit.Peek()
					srcRect, dstRect, cPanX, cPanY := ComputeDesktopDrawAndSourceRectWithScale(r, float32(bw), float32(bh), fit, dv.PanX, dv.PanY, dpr)
					dv.PanX, dv.PanY = cPanX, cPanY
					if fit {
						p.Image(dv.Bitmap, dstRect, ui.FillBox)
					} else {
						p.ImageRegion(dv.Bitmap, srcRect, dstRect)
					}
					if mdSess, isMD := tab.Session().(*mydesk.ClientSession); isMD && mdSess != nil && dv.CursorBitmap != nil {
						cur := mdSess.RemoteCursor()
						if cur.Visible && cur.Width > 0 && cur.Height > 0 {
							tel := mdSess.LiveTelemetry()
							curScale := float32(1)
							if tel.ScaleFactor > 1.05 && cur.Width <= 28 {
								curScale = float32(tel.ScaleFactor)
							}
							hotX := float32(cur.HotX) * curScale
							hotY := float32(cur.HotY) * curScale
							curW := float32(cur.Width) * curScale
							curH := float32(cur.Height) * curScale
							var cx, cy, cw, ch float32
							if fit {
								scaleX := dstRect.W / float32(bw)
								scaleY := dstRect.H / float32(bh)
								cx = dstRect.X + (float32(cur.X)-hotX)*scaleX
								cy = dstRect.Y + (float32(cur.Y)-hotY)*scaleY
								cw = max(10, curW*scaleX)
								ch = max(10, curH*scaleY)
							} else {
								cx = dstRect.X + ((float32(cur.X)-hotX)-srcRect.X)/dpr
								cy = dstRect.Y + ((float32(cur.Y)-hotY)-srcRect.Y)/dpr
								cw = max(10, curW/dpr)
								ch = max(10, curH/dpr)
							}
							p.Clip(dstRect, 0, func() {
								p.Image(dv.CursorBitmap, ui.Rect{X: cx, Y: cy, W: cw, H: ch}, ui.FillBox)
							})
						}
					}
					p.Border(dstRect, s.RGBA(56, 189, 248, 0.35), 1, 0)
				}).
				OnPointerMove(func(px, py float32) {
					if !dv.CanvasMouseCaptured.Peek() || dv.ToolbarMenuOpen.Peek() || dv.ViewOnly.Peek() || tab.Disconnected.Peek() {
						return
					}
					ds, ok := tab.Session().(remotedesk.DesktopSession)
					if !ok || ds == nil {
						return
					}
					if rx, ry, valid := mapLocalToRemote(px, py, ds, true); valid {
						_ = ds.SendPointer(rx, ry, activeButtons)
					}
				}).
				OnPointer(func(pe ui.PointerEvent) {
					if dv.ToolbarMenuOpen.Peek() {
						dv.CanvasMouseCaptured.Set(false)
						return
					}
					if pe.Kind == ui.PointerPress {
						canvasEl.Focus()
						// Sync any newly copied local OS files/text right before right-click Paste or interaction!
						if app != nil {
							app.SyncLocalOSClipboardToDesktopTab(tab, false)
						}
						if !dv.CanvasMouseCaptured.Peek() {
							dv.CanvasMouseCaptured.Set(true)
							if pe.Button == 0 && !isDeviceURI(tab.RawURI) {
								if !dv.ViewOnly.Peek() && !tab.Disconnected.Peek() {
									if ds, ok := tab.Session().(remotedesk.DesktopSession); ok && ds != nil {
										if rx, ry, valid := mapLocalToRemote(pe.X, pe.Y, ds, false); valid {
											_ = ds.SendPointer(rx, ry, 0)
										}
									}
								}
								return
							}
						}
					}
					if !dv.CanvasMouseCaptured.Peek() || dv.ViewOnly.Peek() || tab.Disconnected.Peek() {
						return
					}
					ds, ok := tab.Session().(remotedesk.DesktopSession)
					if !ok || ds == nil {
						return
					}
					rx, ry, valid := mapLocalToRemote(pe.X, pe.Y, ds, false)
					if !valid {
						return
					}

					// If the user right-clicks on the remote desktop while a freshly dragged/copied file batch
					// is still streaming to the Host's OS clipboard, wait for `MsgClipFilesReady` before opening
					// the remote context menu so "Paste" is active instead of greyed out!
					if pe.Button == 1 {
						if mdSess, isMD := tab.Session().(*mydesk.ClientSession); isMD && mdSess != nil {
							if pe.Kind == ui.PointerPress && mdSess.HasPendingLocalClipFilesSync() {
								deferredRightClickPending = true
								return
							}
							if (pe.Kind == ui.PointerRelease || pe.Kind == ui.PointerCancel) && deferredRightClickPending {
								deferredRightClickPending = false
								if pe.Kind == ui.PointerRelease {
									curBtns := activeButtons &^ remotedesk.ButtonRight
									go func(cli *mydesk.ClientSession, tx, ty int, baseBtns uint8) {
										waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
										_ = cli.WaitLatestClipFilesReady(waitCtx)
										cancel()
										_ = cli.SendPointer(tx, ty, baseBtns|remotedesk.ButtonRight)
										time.Sleep(22 * time.Millisecond)
										_ = cli.SendPointer(tx, ty, baseBtns)
									}(mdSess, rx, ry, curBtns)
								}
								return
							}
						}
					}

					var btnBit uint8
					switch pe.Button {
					case 0:
						btnBit = remotedesk.ButtonLeft
					case 1:
						btnBit = remotedesk.ButtonRight
					case 2:
						btnBit = remotedesk.ButtonMiddle
					}
					switch pe.Kind {
					case ui.PointerPress:
						activeButtons |= btnBit
					case ui.PointerRelease, ui.PointerCancel:
						activeButtons &^= btnBit
					}
					_ = ds.SendPointer(rx, ry, activeButtons)
				}).
				OnScroll(func(se ui.ScrollEvent) bool {
					if !dv.CanvasMouseCaptured.Peek() || dv.ToolbarMenuOpen.Peek() {
						return false
					}
					if !dv.ScaleToFit.Peek() && (se.DX != 0 || (se.Mods&ui.Shift != 0 && se.DY != 0)) {
						bw, bh := dv.Bitmap.Size()
						dpr := max(float32(1), dv.CanvasDeviceScale)
						if float32(bw)/dpr > viewportRect.W || float32(bh)/dpr > viewportRect.H {
							dx := se.DX * dpr
							dy := float32(0)
							if se.Mods&ui.Shift != 0 && dx == 0 {
								dx = se.DY * dpr
							} else {
								dy = se.DY * dpr
							}
							_, _, cpx, cpy := ComputeDesktopDrawAndSourceRectWithScale(viewportRect, float32(bw), float32(bh), false, dv.PanX+dx, dv.PanY+dy, dpr)
							if cpx != dv.PanX || cpy != dv.PanY {
								dv.PanX, dv.PanY = cpx, cpy
								if canvasReady {
									canvasEl.Repaint()
								}
								return true
							}
						}
					}
					if dv.ViewOnly.Peek() || tab.Disconnected.Peek() || se.DY == 0 {
						return false
					}
					ds, ok := tab.Session().(remotedesk.DesktopSession)
					if !ok || ds == nil {
						return false
					}
					rx, ry, valid := mapLocalToRemote(se.X, se.Y, ds, false)
					if !valid {
						return false
					}
					wheelBit := remotedesk.ButtonWheelDown
					if se.DY < 0 {
						wheelBit = remotedesk.ButtonWheelUp
					}
					_ = ds.SendPointer(rx, ry, activeButtons|wheelBit)
					_ = ds.SendPointer(rx, ry, activeButtons)
					return true
				}).
				OnFocus(func(focused bool) {
					if !focused {
						dv.CanvasMouseCaptured.Set(false)
						releaseAllHeldKeys()
					}
				}).
				OnKey(func(ke ui.KeyEvent) bool {
					if (ke.Mods == (ui.Ctrl|ui.Alt) || ke.Mods == (ui.Cmd|ui.Alt)) && ke.Key == ui.KeyEscape {
						releaseAllHeldKeys()
						dv.CanvasMouseCaptured.Set(false)
						return true
					}
					if (ke.Mods == (ui.Ctrl|ui.Alt) || ke.Mods == (ui.Cmd|ui.Alt)) && ke.Key == ui.KeyEnter && app != nil {
						releaseAllHeldKeys()
						app.ToggleRemoteFullscreen()
						return true
					}
					if tab.Disconnected.Peek() {
						if ke.Key == ui.KeyEnter {
							app.ReconnectTab(tab)
							return true
						}
						return false
					}
					if dv.ViewOnly.Peek() {
						return false
					}
					if (ke.Mods&ui.Ctrl != 0 || ke.Mods&ui.Cmd != 0) && ke.Key == ui.KeyV && app != nil {
						app.SyncLocalOSClipboardToDesktopTab(tab, false)
						if mdSess, isMD := tab.Session().(*mydesk.ClientSession); isMD && mdSess != nil {
							dv.clipMu.Lock()
							hasStaged := dv.HasStagedRemoteFiles
							dv.clipMu.Unlock()
							hasLocalFiles := hasStaged || len(app.ReadFilesFromHostOSClipboard()) > 0
							// When pasting copied or dragged local files onto a MyDesk Host (or using Cmd+V from macOS),
							// wait until the Host confirms `MsgClipFilesReady` before injecting the remote OS's native paste shortcut!
							if hasLocalFiles && !mdSess.AllowFiles() {
								app.StatusBanner.Set(app.TP("mydesk.err_files_disabled"))
								return true
							}
							needMacCmdToRemoteCtrl := (ke.Mods&ui.Cmd != 0) && mdSess.RemoteOSName() != "darwin"
							if mdSess.HasPendingLocalClipFilesSync() || needMacCmdToRemoteCtrl {
								releaseAllHeldKeys()
								go func(cli *mydesk.ClientSession) {
									waitCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
									okReady := cli.WaitLatestClipFilesReady(waitCtx)
									cancel()
									if !okReady {
										return
									}
									modKey := uint32(remotedesk.KeysymControlL)
									if cli.RemoteOSName() == "darwin" {
										modKey = remotedesk.KeysymSuperL
									}
									_ = cli.SendKey(modKey, 0, true)
									_ = cli.SendKey('v', 0, true)
									time.Sleep(18 * time.Millisecond)
									_ = cli.SendKey('v', 0, false)
									_ = cli.SendKey(modKey, 0, false)
								}(mdSess)
								return true
							}
						}
					}
					ds, ok := tab.Session().(remotedesk.DesktopSession)
					if !ok || ds == nil {
						return false
					}
					sc := mapMyGoKeyCodeToXTScancode(ke.Code)
					ks := mapMyGoKeyToKeysym(ke)
					if ks == 0 && sc == 0 {
						return false
					}
					hasModHeld := func(leftSym, rightSym uint32, leftCode, rightCode ui.KeyCode) bool {
						_, hl := heldKeys[leftSym]
						_, hr := heldKeys[rightSym]
						_, cl := heldByCode[leftCode]
						_, cr := heldByCode[rightCode]
						return hl || hr || cl || cr
					}
					isMod := mapModifierKeyCodeToKeysym(ke.Code) != 0
					if !isMod {
						if ke.Mods&ui.Ctrl != 0 && !hasModHeld(remotedesk.KeysymControlL, 0xffe4, ui.CodeControlLeft, ui.CodeControlRight) && !synthCtrl {
							synthCtrl = true
							_ = ds.SendKey(remotedesk.KeysymControlL, 0x1D, true)
						}
						if ke.Mods&ui.Alt != 0 && !hasModHeld(remotedesk.KeysymAltL, 0xffea, ui.CodeAltLeft, ui.CodeAltRight) && !synthAlt {
							synthAlt = true
							_ = ds.SendKey(remotedesk.KeysymAltL, 0x38, true)
						}
						if ke.Mods&ui.Shift != 0 && !hasModHeld(remotedesk.KeysymShiftL, 0xffe2, ui.CodeShiftLeft, ui.CodeShiftRight) && !synthShift {
							synthShift = true
							_ = ds.SendKey(remotedesk.KeysymShiftL, 0x2A, true)
						}
					}
					if ke.Code != ui.CodeUnknown {
						if prev, alreadyDown := heldByCode[ke.Code]; alreadyDown {
							_ = ds.SendKey(prev.keysym, prev.scancode, true)
							return true
						}
						heldByCode[ke.Code] = heldRemoteKey{keysym: ks, scancode: sc}
					}
					if ks != 0 {
						heldKeys[ks] = sc
					}
					_ = ds.SendKey(ks, sc, true)
					return true
				}).
				OnKeyUp(func(ke ui.KeyEvent) bool {
					if dv.ViewOnly.Peek() || tab.Disconnected.Peek() {
						return false
					}
					ds, ok := tab.Session().(remotedesk.DesktopSession)
					if !ok || ds == nil {
						return false
					}
					var relSym uint32
					var relSc uint16
					if ke.Code != ui.CodeUnknown {
						if prev, found := heldByCode[ke.Code]; found {
							delete(heldByCode, ke.Code)
							if prev.keysym != 0 {
								delete(heldKeys, prev.keysym)
							}
							relSym = prev.keysym
							relSc = prev.scancode
						}
					}
					if relSym == 0 && relSc == 0 {
						relSc = mapMyGoKeyCodeToXTScancode(ke.Code)
						relSym = mapMyGoKeyToKeysym(ke)
						if relSym == 0 && relSc == 0 {
							return false
						}
						delete(heldKeys, relSym)
					}
					_ = ds.SendKey(relSym, relSc, false)
					if mapModifierKeyCodeToKeysym(ke.Code) == 0 {
						if synthShift {
							synthShift = false
							_ = ds.SendKey(remotedesk.KeysymShiftL, 0x2A, false)
						}
						if synthAlt {
							synthAlt = false
							_ = ds.SendKey(remotedesk.KeysymAltL, 0x38, false)
						}
						if synthCtrl {
							synthCtrl = false
							_ = ds.SendKey(remotedesk.KeysymControlL, 0x1D, false)
						}
					}
					return true
				}).
				Style(
					s.Width(s.Fill),
					s.Height(s.Fill),
					s.Grow(1),
					s.Cursor(s.CursorDefault),
				)
			canvasReady = true

			// Disconnected / Connection Error Card Overlay scoped strictly inside the canvas viewport!
			RenderDisconnectedOverlay(app, tab)
		})

		// 3. Collapsible Live Protocol Handshake & Diagnostic Log Console (below canvas, never covered by overlay!)
		ui.Show(dv.LogBarOpen, func() {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Height(158),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1, 0, 0, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Row().Style(
					s.Width(s.Fill),
					s.Height(26),
					s.Padding(0, 10),
					s.Gap(8),
					s.Align(s.Center),
					s.BorderWidth(0, 0, 1, 0),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Text(func() string {
						if ExtractURIScheme(tab.RawURI) == "mydesk" {
							return app.T("desk.mydesk_proto_log_title")
						}
						return app.T("desk.proto_log_title")
					}).Style(
						s.FontSize(10.5),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.Accent),
					)
					ui.Text(func() string { return CompactEndpoint(tab.RawURI) }).Style(
						s.Font("monospace"),
						s.FontSize(10),
						s.TextColor(s.Palette.TextMuted),
						s.SingleLine(true),
						s.Grow(1),
						s.MinWidth(0),
					)
					if ExtractURIScheme(tab.RawURI) == "mydesk" {
						ui.Dynamic(func() {
							dbgLvl := app.MyDeskDebugLevel()
							GhostPillButton(app.MyDeskDebugPillLabel(dbgLvl), app.TP("desk.debug_tip"), dbgLvl > 0, func() {
								next := app.CycleMyDeskDebugLevel()
								flagName := "OFF"
								switch next {
								case 1:
									flagName = "-v (debug1)"
								case 2:
									flagName = "-vv (debug1..2)"
								case 3:
									flagName = "-vvv (debug1..3)"
								}
								app.StatusBanner.Set("MyDesk protocol trace verbosity: " + flagName)
								if next > 0 && dv.LogScroll != nil {
									dv.LogFollowBottom = true
									dv.LogScroll.ScrollTo(0, math.MaxFloat32)
								}
							})
						})
					}
					GhostPillButton(app.T("desk.copy_log"), "Clipboard", false, func() {
						body := dv.LogText.Peek()
						hdr := "Target: " + app.DisplayURIPeek(tab.RawURI)
						if ExtractURIScheme(tab.RawURI) == "mydesk" {
							hdr += fmt.Sprintf(" (debug=%d)", mydesk.GlobalDebugLevel())
						}
						if reason := strings.TrimSpace(tab.DisconnectReason.Peek()); reason != "" {
							hdr += "\nLastStatus: " + reason
						}
						if body == "" {
							body = hdr
						} else {
							body = hdr + "\n" + body
						}
						app.CopyTextToClipboard(body)
						app.StatusBanner.Set("Copied protocol diagnostic logs to clipboard")
					})
					GhostPillButton(app.T("desk.clear_log"), "Clear", false, func() {
						dv.ClearedLogCount += dv.LogCount.Peek()
						dv.LogText.Set("")
						dv.LogCount.Set(0)
					})
					GhostPillButton("×", "Hide", false, func() {
						dv.LogBarOpen.Set(false)
					})
				})

				if dv.LogScroll != nil {
					ui.Effect(func() {
						y := dv.LogScroll.Y()
						maxY := dv.LogScroll.MaxY()
						_, _, targeting := dv.LogScroll.Target()
						if !targeting && maxY > 0 {
							dv.LogFollowBottom = (maxY - y) <= 28
						}
					})
					ui.Effect(func() {
						open := dv.LogBarOpen.Get()
						count := dv.LogCount.Get()
						if open && count > 0 && dv.LogFollowBottom {
							dv.LogScroll.ScrollTo(0, math.MaxFloat32)
						}
					})
				}

				ui.ScrollView().
					TrackScroll(dv.LogScroll).
					Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).
					Children(func() {
						ui.Column().Style(
							s.Width(s.Fill),
							s.Padding(6, 10, 14, 10),
							s.Gap(2),
						).Children(func() {
							ui.Dynamic(func() {
								rawText := dv.LogText.Get()
								if strings.TrimSpace(rawText) == "" {
									ui.Text(app.T("desk.log_empty")).Style(
										s.Font("monospace"),
										s.FontSize(10.5),
										s.TextColor(s.Palette.TextMuted),
									)
									return
								}
								for _, ln := range strings.Split(rawText, "\n") {
									col := s.Palette.Text
									lower := strings.ToLower(ln)
									if strings.Contains(ln, "[MRDP-410]") {
										col = s.Palette.Warning
									} else if strings.Contains(ln, "[MRDP-4") || strings.Contains(ln, "[MRDP-5") || strings.Contains(ln, "[MRLY-4") || strings.Contains(ln, "[MRLY-5") {
										col = s.Palette.Danger
									} else if strings.Contains(ln, "[MRDP-102]") || strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "disconnected") {
										col = s.Palette.Warning
									} else if strings.Contains(ln, "[MRDP-200]") || strings.Contains(ln, "[MRLY-200]") || strings.Contains(lower, "mutual e2ee verified") || strings.Contains(lower, "succeeded") || strings.Contains(lower, "first graphical frame") || strings.Contains(lower, "confirmactivepdu") || strings.Contains(lower, "mounted") || strings.Contains(lower, "ready") || strings.Contains(lower, "placed") {
										col = s.Palette.Success
									} else if strings.Contains(ln, "debug1:") {
										col = s.Palette.Accent
									} else if strings.Contains(ln, "debug3:") {
										col = s.Palette.TextMuted
									}
									ui.Text(ln).Style(
										s.Font("monospace"),
										s.FontSize(10.5),
										s.TextColor(col),
									)
								}
							})
							ui.Box().Style(s.Height(8), s.Shrink(0))
						})
					})
			})
		})
	})
}

// ComputeDesktopDrawAndSourceRect computes both the source bitmap region `srcRect` and destination canvas box `dstRect`
// for remote desktop rendering. In `ScaleToFit` mode it preserves exact aspect ratio; in `1:1` (`!scaleToFit`) mode it
// renders true 1:1 unscaled pixels via `ImageRegion` with clamped `(panX, panY)` instead of squashing `fbW x fbH` into `outer`.
// FormatMyDeskHUDResolutionString formats the active stream resolution and Host Retina HiDPI backing metadata
// for Zone 1 of the Remote Desktop HUD.
func FormatMyDeskHUDResolutionString(proto string, streamW, streamH int, tel mydesk.ClientTelemetry) string {
	scaleTag := webshare.FormatHiDPIScaleTag(tel.ScaleFactor)
	if scaleTag != "" {
		if tel.PhysicalWidth > 0 && tel.PhysicalHeight > 0 && (tel.PhysicalWidth != streamW || tel.PhysicalHeight != streamH) {
			return fmt.Sprintf("%s · %d×%d (Host %d×%d · HiDPI %s)", proto, streamW, streamH, tel.PhysicalWidth, tel.PhysicalHeight, scaleTag)
		}
		if tel.LogicalWidth > 0 && tel.LogicalHeight > 0 && (tel.LogicalWidth != streamW || tel.LogicalHeight != streamH) {
			return fmt.Sprintf("%s · %d×%d (HiDPI %s · %d×%d pt)", proto, streamW, streamH, scaleTag, tel.LogicalWidth, tel.LogicalHeight)
		}
		return fmt.Sprintf("%s · %d×%d (HiDPI %s)", proto, streamW, streamH, scaleTag)
	}
	if tel.PhysicalWidth > 0 && tel.PhysicalHeight > 0 && (tel.PhysicalWidth != streamW || tel.PhysicalHeight != streamH) {
		return fmt.Sprintf("%s · %d×%d (Host %d×%d)", proto, streamW, streamH, tel.PhysicalWidth, tel.PhysicalHeight)
	}
	return fmt.Sprintf("%s · %d×%d", proto, streamW, streamH)
}

func ComputeDesktopDrawAndSourceRect(outer ui.Rect, fbW, fbH float32, scaleToFit bool, panX, panY float32) (srcRect, dstRect ui.Rect, clampedPanX, clampedPanY float32) {
	return ComputeDesktopDrawAndSourceRectWithScale(outer, fbW, fbH, scaleToFit, panX, panY, 1.0)
}

// ComputeDesktopDrawAndSourceRectWithScale computes the source framebuffer region `srcRect` (in remote backing pixels)
// and destination canvas box `dstRect` (in local logical DIPs) given the viewer window's HiDPI `deviceScale` (`p.Scale()`).
// In `1:1` (`!scaleToFit`) mode, `1` remote backing pixel maps 1-to-1 onto `1` physical viewer screen pixel (`1/deviceScale` DIPs),
// so Retina/HiDPI streams render razor-sharp without 200% zoom blow-up or resampling blur.
func ComputeDesktopDrawAndSourceRectWithScale(outer ui.Rect, fbW, fbH float32, scaleToFit bool, panX, panY, deviceScale float32) (srcRect, dstRect ui.Rect, clampedPanX, clampedPanY float32) {
	if fbW <= 0 || fbH <= 0 || outer.W <= 0 || outer.H <= 0 {
		return ui.Rect{}, ui.Rect{}, 0, 0
	}
	if deviceScale < 1 {
		deviceScale = 1
	}
	if !scaleToFit {
		fbDipW := fbW / deviceScale
		fbDipH := fbH / deviceScale
		visDipW := min(outer.W, fbDipW)
		visDipH := min(outer.H, fbDipH)
		visSrcW := min(fbW, visDipW*deviceScale)
		visSrcH := min(fbH, visDipH*deviceScale)
		maxPanX := max(float32(0), fbW-visSrcW)
		maxPanY := max(float32(0), fbH-visSrcH)
		clampedPanX = max(float32(0), min(maxPanX, panX))
		clampedPanY = max(float32(0), min(maxPanY, panY))
		dx := outer.X + max(float32(0), (outer.W-fbDipW)*0.5)
		dy := outer.Y + max(float32(0), (outer.H-fbDipH)*0.5)
		srcRect = ui.Rect{X: clampedPanX, Y: clampedPanY, W: visSrcW, H: visSrcH}
		dstRect = ui.Rect{X: dx, Y: dy, W: visDipW, H: visDipH}
		return srcRect, dstRect, clampedPanX, clampedPanY
	}
	pad := float32(2)
	if outer.W <= 200 || outer.H <= 140 {
		pad = 0
	}
	availW := max(float32(32), outer.W-pad*2)
	availH := max(float32(32), outer.H-pad*2)
	scale := min(availW/fbW, availH/fbH)
	drawW := fbW * scale
	drawH := fbH * scale
	srcRect = ui.Rect{X: 0, Y: 0, W: fbW, H: fbH}
	dstRect = ui.Rect{
		X: outer.X + (outer.W-drawW)*0.5,
		Y: outer.Y + (outer.H-drawH)*0.5,
		W: drawW,
		H: drawH,
	}
	return srcRect, dstRect, 0, 0
}

func computeDesktopViewportRect(outer ui.Rect, fbW, fbH float32, scaleToFit bool) ui.Rect {
	_, dst, _, _ := ComputeDesktopDrawAndSourceRect(outer, fbW, fbH, scaleToFit, 0, 0)
	return dst
}

// MapDesktopCanvasPointer maps an element-local pointer `(lx, ly)` inside a 1x DIP canvas onto `[0..sessionW-1, 0..sessionH-1]`.
func MapDesktopCanvasPointer(
	lx, ly float32,
	canvasW, canvasH float32,
	bitmapW, bitmapH int,
	sessionW, sessionH int,
	scaleToFit bool,
	panX, panY float32,
	allowAutoPan bool,
) (rx, ry int, nextPanX, nextPanY float32, ok bool) {
	return MapDesktopCanvasPointerWithScale(lx, ly, canvasW, canvasH, bitmapW, bitmapH, sessionW, sessionH, scaleToFit, panX, panY, 1.0, allowAutoPan)
}

// MapDesktopCanvasPointerWithScale maps an element-local pointer `(lx, ly)` (in logical DIPs) inside a canvas of size `(canvasW, canvasH)`
// onto the exact remote framebuffer pixel `[0..sessionW-1, 0..sessionH-1]`, accounting for `deviceScale` (`p.Scale()`) in `1:1` mode.
func MapDesktopCanvasPointerWithScale(
	lx, ly float32,
	canvasW, canvasH float32,
	bitmapW, bitmapH int,
	sessionW, sessionH int,
	scaleToFit bool,
	panX, panY float32,
	deviceScale float32,
	allowAutoPan bool,
) (rx, ry int, nextPanX, nextPanY float32, ok bool) {
	if sessionW <= 0 || sessionH <= 0 || canvasW <= 0 || canvasH <= 0 {
		return 0, 0, panX, panY, false
	}
	if deviceScale < 1 {
		deviceScale = 1
	}
	bw, bh := bitmapW, bitmapH
	if bw <= 0 || bh <= 0 {
		bw, bh = sessionW, sessionH
	}
	localBox := ui.Rect{X: 0, Y: 0, W: canvasW, H: canvasH}
	if !scaleToFit && allowAutoPan {
		const edgeZone = float32(28)
		maxPanX := max(float32(0), float32(bw)-canvasW*deviceScale)
		maxPanY := max(float32(0), float32(bh)-canvasH*deviceScale)
		if maxPanX > 0 {
			if lx < edgeZone {
				panX = max(0, panX-(edgeZone-max(0, lx))*0.65*deviceScale)
			} else if lx > canvasW-edgeZone {
				panX = min(maxPanX, panX+(min(canvasW, lx)-(canvasW-edgeZone))*0.65*deviceScale)
			}
		}
		if maxPanY > 0 {
			if ly < edgeZone {
				panY = max(0, panY-(edgeZone-max(0, ly))*0.65*deviceScale)
			} else if ly > canvasH-edgeZone {
				panY = min(maxPanY, panY+(min(canvasH, ly)-(canvasH-edgeZone))*0.65*deviceScale)
			}
		}
	}
	srcRect, dstRect, cPanX, cPanY := ComputeDesktopDrawAndSourceRectWithScale(localBox, float32(bw), float32(bh), scaleToFit, panX, panY, deviceScale)
	if dstRect.W <= 0 || dstRect.H <= 0 {
		return 0, 0, cPanX, cPanY, false
	}
	bx := srcRect.X + ((lx-dstRect.X)/dstRect.W)*srcRect.W
	by := srcRect.Y + ((ly-dstRect.Y)/dstRect.H)*srcRect.H
	if bw != sessionW {
		bx = bx * float32(sessionW) / float32(bw)
	}
	if bh != sessionH {
		by = by * float32(sessionH) / float32(bh)
	}
	rx = int(bx)
	ry = int(by)
	if rx < 0 {
		rx = 0
	} else if rx >= sessionW {
		rx = sessionW - 1
	}
	if ry < 0 {
		ry = 0
	} else if ry >= sessionH {
		ry = sessionH - 1
	}
	return rx, ry, cPanX, cPanY, true
}

// ============================================================================
// Embedded VNC Graphical Sharing Service Controller & UI Card
// ============================================================================

// VNCServiceUIState holds reactive controls for myterm's built-in VNC RFB 3.8 Sharing Server.
type VNCServiceUIState struct {
	BindAddr *ui.Signal[string]
	Password *ui.Signal[string]
	ReadOnly *ui.Signal[bool]
	Running  *ui.Signal[bool]
	Status   *ui.Signal[string]
}

// NewVNCServiceUIState creates default controls for the embedded VNC graphical sharing daemon.
func NewVNCServiceUIState() *VNCServiceUIState {
	return &VNCServiceUIState{
		BindAddr: ui.NewSignal("127.0.0.1:5900"),
		Password: ui.NewSignal(""),
		ReadOnly: ui.NewSignal(false),
		Running:  ui.NewSignal(false),
		Status:   ui.NewSignal(""),
	}
}

// StartEmbeddedVNCService launches myterm's built-in RFB 3.8 VNC Server.
func (a *AppState) StartEmbeddedVNCService() (string, error) {
	if a.VNCServer == nil {
		a.VNCServer = remotedesk.NewEmbeddedVNCServer()
	}
	if a.VNCServiceUI == nil {
		a.VNCServiceUI = NewVNCServiceUIState()
	}
	vs := a.VNCServiceUI
	addr, err := a.VNCServer.Start(remotedesk.VNCServerConfig{
		BindAddr:    strings.TrimSpace(vs.BindAddr.Peek()),
		DesktopName: "myterm Graphical VNC Service",
		Password:    vs.Password.Peek(),
		ReadOnly:    vs.ReadOnly.Peek(),
	})
	if err != nil {
		vs.Status.Set("VNC error: " + err.Error())
		a.StatusBanner.Set("VNC Service error: " + err.Error())
		return "", err
	}
	vs.Running.Set(true)
	vs.BindAddr.Set(addr)
	vs.Status.Set("vnc://" + addr + " (RFB 3.8 Online)")
	a.StatusBanner.Set("Started Embedded VNC Service on " + addr)
	return addr, nil
}

// RebindEmbeddedVNCServiceLive hot-rebinds the running RFB 3.8 VNC Server listener while keeping live Password and ReadOnly settings.
func (a *AppState) RebindEmbeddedVNCServiceLive() error {
	if a == nil || a.VNCServer == nil || !a.VNCServer.Running() {
		return nil
	}
	if a.VNCServiceUI == nil {
		a.VNCServiceUI = NewVNCServiceUIState()
	}
	vs := a.VNCServiceUI
	addr, err := a.VNCServer.Rebind(strings.TrimSpace(vs.BindAddr.Peek()))
	if err != nil {
		vs.Status.Set("VNC error: " + err.Error())
		if a.StatusBanner != nil {
			a.StatusBanner.Set("VNC Service error: " + err.Error())
		}
		return err
	}
	vs.Status.Set("vnc://" + addr + " (RFB 3.8 Online)")
	return nil
}

// StopEmbeddedVNCService stops the built-in RFB 3.8 VNC Server.
func (a *AppState) StopEmbeddedVNCService() {
	if a.VNCServer != nil {
		a.VNCServer.Stop()
	}
	if a.VNCServiceUI != nil {
		a.VNCServiceUI.Running.Set(false)
		a.VNCServiceUI.Status.Set("")
	}
}

func normalizeMyDeskToolbarDisplayIDs(displays []mydesk.DisplayOption, currentID string) []string {
	physCount := 0
	var allIDs []string
	for _, d := range displays {
		if d.ID == "" {
			continue
		}
		allIDs = append(allIDs, d.ID)
		if d.ID != "screen:primary" && d.ID != "screen:all" {
			physCount++
		}
	}
	if len(allIDs) == 0 {
		return []string{"screen:primary"}
	}
	if physCount <= 1 {
		if currentID != "" && currentID != "screen:primary" {
			return []string{"screen:primary", currentID}
		}
		return []string{"screen:primary"}
	}
	return allIDs
}

func formatMyDeskDisplayOptionLabel(app *AppState, id string) string {
	trimmed := strings.TrimSpace(id)
	switch trimmed {
	case "", "screen:primary":
		return app.T("desk.disp_primary")
	case "screen:all":
		return app.T("desk.disp_all")
	default:
		if strings.HasPrefix(trimmed, "screen:") {
			idxStr := strings.TrimPrefix(trimmed, "screen:")
			if idx, err := strconv.Atoi(idxStr); err == nil && idx >= 0 {
				return fmt.Sprintf(app.T("desk.disp_index_fmt"), idx+1)
			}
		}
		return trimmed
	}
}

// RenderEmbeddedVNCServiceCard renders the collapsible built-in VNC Graphical Sharing Service card inside `Toolkit` (`Toolkit`).
func RenderEmbeddedVNCServiceCard(app *AppState) {
	if app.VNCServiceUI == nil {
		app.VNCServiceUI = NewVNCServiceUIState()
	}
	vs := app.VNCServiceUI
	c := ui.Current()
	var cancelBindDebounce func()
	ui.OnCleanup(func() {
		if cancelBindDebounce != nil {
			cancelBindDebounce()
		}
	})

	RenderToolkitCollapsibleSection(
		app,
		"vncsrv",
		IconDisplay,
		func() string { return app.T("vncsrv.title") },
		func() bool { return vs.Running.Get() },
		func() {
			running := vs.Running.Get()
			lbl := app.T("vncsrv.start")
			if running {
				lbl = app.T("vncsrv.stop")
			}
			RenderToolkitServiceSwitch(lbl, running, false, func(next bool) {
				if next {
					_, _ = app.StartEmbeddedVNCService()
				} else {
					app.StopEmbeddedVNCService()
				}
			})
		},
		nil,
		func() {
			ui.Row().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
				ui.TextInput(vs.BindAddr).
					Placeholder("127.0.0.1:5900").
					OnChange(func() {
						if cancelBindDebounce != nil {
							cancelBindDebounce()
							cancelBindDebounce = nil
						}
						if vs.Running.Peek() && isValidDebouncedBindAddr(vs.BindAddr.Peek()) {
							cancelBindDebounce = c.After(550*time.Millisecond, func() {
								cancelBindDebounce = nil
								if vs.Running.Peek() {
									_ = app.RebindEmbeddedVNCServiceLive()
								}
							})
						}
					}).
					OnSubmit(func() {
						if cancelBindDebounce != nil {
							cancelBindDebounce()
							cancelBindDebounce = nil
						}
						if vs.Running.Peek() {
							_ = app.RebindEmbeddedVNCServiceLive()
						}
					}).
					Style(s.Font("monospace"), s.Grow(1))
				PasswordInputWithEye(app, vs.Password, PasswordInputOptions{
					Placeholder: app.T("vncsrv.password_ph"),
					Font:        "monospace",
					FontSize:    11,
					Height:      28,
					OnChange: func() {
						if app.VNCServer != nil {
							app.VNCServer.SetPassword(vs.Password.Peek())
						}
					},
					OnSubmit: func() {
						if app.VNCServer != nil {
							app.VNCServer.SetPassword(vs.Password.Peek())
						}
					},
					OuterStyle: []s.Attr{s.Width(140), s.Shrink(0)},
				})
			})

			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Checkbox(vs.ReadOnly, app.T("vncsrv.readonly")).
					OnChange(func() {
						if app.VNCServer != nil {
							app.VNCServer.SetReadOnly(vs.ReadOnly.Peek())
						}
					})
				ui.Show(vs.Running, func() {
					GhostPillButton(app.T("vncsrv.open_local"), "vnc://...", true, func() {
						addr := strings.TrimSpace(vs.BindAddr.Peek())
						if app.VNCServer != nil && app.VNCServer.Addr() != "" {
							addr = app.VNCServer.Addr()
						}
						pw := vs.Password.Peek()
						uri := "vnc://" + addr
						if pw != "" {
							uri = fmt.Sprintf("vnc://:%s@%s", pw, addr)
						}
						app.OpenProtocolSessionAsync("VNC · "+addr, uri, FamilyBadgeHex(FamilyDesktop), ViewModeDesktop, nil, nil)
					})
				})
			})

			ui.Show(func() bool { return vs.Status.Get() != "" }, func() {
				ui.Text(vs.Status).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Success))
			})
		},
	)
}

// RenderRemoteFullscreenHUD renders a sleek, collapsible top-center floating control bar (mstsc / Remmina style)
// whenever `app.RemoteFullscreen` is active, letting the user control scaling, send Ctrl+Alt+Del, collapse the bar
// to a tiny micro-pill, or exit fullscreen (`Ctrl+Alt+Enter`) with 1 click.
func RenderRemoteFullscreenHUD(app *AppState) {
	ui.Show(app.RemoteFullscreen, func() {
		ui.Box().
			PassThrough(true).
			Style(
				s.Width(s.Fill),
				s.Height(s.Fill),
				s.Align(s.Center),
				s.Justify(s.Start),
			).
			Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					tab := app.ActiveTab()
					collapsed := app.FullscreenHudCollapsed != nil && app.FullscreenHudCollapsed.Get()

					if collapsed {
						ui.Row().Style(
							s.Padding(2, 10),
							s.Gap(6),
							s.Align(s.Center),
							s.Radius(0, 0, 6, 6),
							s.Background(s.Palette.Surface),
							s.BorderWidth(0, 1, 1, 1),
							s.BorderColor(s.Palette.BorderStrong),
							s.Shadow(s.BoxShadow{Y: 4, Blur: 14, Color: s.RGBA(0, 0, 0, 0.45)}),
						).Children(func() {
							GhostPillButton("▾", "Expand Fullscreen Toolbar", false, func() {
								app.FullscreenHudCollapsed.Set(false)
							})
							GhostPillButton(app.T("desk.exit_fullscreen"), "Ctrl+Alt+Enter", true, func() {
								app.SetRemoteFullscreen(false)
							})
						})
						return
					}

					ui.Row().Style(
						s.Padding(4, 12),
						s.Gap(6),
						s.Align(s.Center),
						s.Radius(0, 0, 6, 6),
						s.Background(s.Palette.Surface),
						s.BorderWidth(0, 1, 1, 1),
						s.BorderColor(s.Palette.BorderStrong),
						s.Shadow(s.BoxShadow{Y: 6, Blur: 18, Color: s.RGBA(0, 0, 0, 0.48)}),
					).Children(func() {
						if tab != nil {
							titleTxt := tab.Title.Get()
							if tab.DesktopView != nil {
								titleTxt = tab.DesktopView.ResolutionStr.Get() + " · " + titleTxt
							}
							ui.Text(titleTxt).Style(
								s.Font("monospace"),
								s.FontSize(10.5),
								s.FontWeight(s.Semibold),
								s.TextColor(s.Palette.Accent),
								s.SingleLine(true),
							)
							ui.Box().Style(s.Width(1), s.Height(13), s.Background(s.Palette.Border))
						}
						if tab != nil && tab.DesktopView != nil && tab.Capabilities().IsGraphicalDesk {
							dv := tab.DesktopView
							fit := dv.ScaleToFit.Get()
							GhostPillButton(app.T("desk.scale_fit"), app.TP("desk.scale_fit"), fit, func() {
								dv.ScaleToFit.Set(true)
							})
							GhostPillButton(app.T("desk.scale_1to1"), app.TP("desk.scale_1to1"), !fit, func() {
								dv.ScaleToFit.Set(false)
							})
							GhostPillButton(app.T("desk.send_cad"), "Ctrl+Alt+Del", false, func() {
								if ds, ok := tab.Session().(remotedesk.DesktopSession); ok && ds != nil && !dv.ViewOnly.Peek() {
									_ = ds.SendSpecialCombo("ctrl-alt-del")
								}
							})
						}
						GhostPillButton(app.T("desk.exit_fullscreen")+" (Ctrl+Alt+Enter)", "Ctrl+Alt+Enter", true, func() {
							app.SetRemoteFullscreen(false)
						})
						GhostPillButton("▴", "Minimize Toolbar", false, func() {
							if app.FullscreenHudCollapsed != nil {
								app.FullscreenHudCollapsed.Set(true)
							}
						})
					})
				})
			})
	})
}
