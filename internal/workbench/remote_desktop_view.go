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
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"context"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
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
	FileClipReady           *ui.Signal[bool]
	InteractiveAllowed      *ui.Signal[bool]
	PanX                    float32
	PanY                    float32
	LastModeError           string
	LastLocalResChangeAt    time.Time
	LastFitPushW            int
	LastFitPushH            int
	LastSyncedSeq           uint64
	LastRemoteClip          string
	LastRemoteFilesN        int
	LastRemoteBatchSeq      uint64
	BoundCallbackSessID     string
	LastPushedLocalFilesSig string
	LastPushedLocalText     string
	ClearedLogCount         int
	AutoOpenedOnErr         bool
}

// NewRemoteDesktopViewState initializes reactive graphical remote desktop state with a blueprint waiting viewport frame.
func NewRemoteDesktopViewState() *RemoteDesktopViewState {
	initImg := remotedesk.WaitingDesktopPlaceholderFrame()
	return &RemoteDesktopViewState{
		Bitmap:        ui.NewBitmap(initImg),
		CursorBitmap:  ui.NewBitmap(mydesk.DefaultCursorPlaceholderRGBA()),
		ScaleToFit:    ui.NewSignal(true),
		ViewOnly:      ui.NewSignal(false),
		ClipText:      ui.NewSignal(""),
		ClipBarOpen:   ui.NewSignal(false),
		ExecBarOpen:   ui.NewSignal(false),
		ExecCmdInput:  ui.NewSignal(""),
		ExecRunning:   ui.NewSignal(false),
		ExecOutput:    ui.NewSignal(""),
		LogBarOpen:    ui.NewSignal(false),
		LogText:       ui.NewSignal(""),
		LogCount:       ui.NewSignal(0),
		ResolutionStr:  ui.NewSignal(fmt.Sprintf("%d×%d", initImg.Bounds().Dx(), initImg.Bounds().Dy())),
		TelemetryStr:   ui.NewSignal(""),
		MyDeskDisplay:  ui.NewSignal("screen:primary"),
		MyDeskDisplays:     ui.NewSignalFunc([]string{"screen:primary", "screen:all"}, nil),
		MyDeskQuality:      ui.NewSignal("auto"),
		MyDeskFPS:          ui.NewSignal("60 FPS"),
		MyDeskResolution:   ui.NewSignal("native"),
		HudCollapsed:       ui.NewSignal(false),
		UIPIBlocked:        ui.NewSignal(false),
		UIPIWindow:         ui.NewSignal(""),
		HostElevatedReady:  ui.NewSignal(false),
		DesktopUnavailable: ui.NewSignal(false),
		DesktopIssueCode:   ui.NewSignal(""),
		DesktopIssueDetail: ui.NewSignal(""),
		CanHandoffConsole:  ui.NewSignal(false),
		HostServiceRunning: ui.NewSignal(false),
		FileClipReady:      ui.NewSignal(false),
		InteractiveAllowed: ui.NewSignal(true),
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
		if rtxt := fcs.RemoteClipboardText(); rtxt != "" && rtxt != dv.LastRemoteClip {
			dv.LastRemoteClip = rtxt
			dv.ClipText.Set(rtxt)
			if app != nil {
				app.CopyTextToClipboard(rtxt)
			}
		}
		batchSeq := fcs.RemoteClipboardBatchSeq()
		if batchSeq != dv.LastRemoteBatchSeq {
			dv.LastRemoteBatchSeq = batchSeq
			topFiles := fcs.RemoteClipboardTopFiles()
			if len(topFiles) == 0 {
				topFiles = fcs.RemoteClipboardFiles()
			}
			dv.LastRemoteFilesN = len(fcs.RemoteClipboardFiles())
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
		if rtxt := mdSess.LastRemoteClipboard(); rtxt != "" && rtxt != dv.LastRemoteClip {
			dv.LastRemoteClip = rtxt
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
		if ro := mdSess.RemoteOSName(); ro != "" && tab.TargetOS != nil && tab.TargetOS.Peek() != ro {
			tab.TargetOS.Set(ro)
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
		if cp := mdSess.ClipTransferProgress(); cp.Active {
			deskProg := DesktopTransferProgressState(dv)
			arrow := "↓"
			if cp.Direction == "push" {
				arrow = "↑"
			}
			lbl := "MyDesk Clip " + arrow + " " + cp.CurrentFile
			if cp.FilesTotal > 1 {
				lbl = fmt.Sprintf("MyDesk Clip %s %s (%d/%d)", arrow, cp.CurrentFile, min(cp.FilesTotal, cp.FilesDone+1), cp.FilesTotal)
			}
			if app != nil {
				app.UpdateLiveTransferProgress(lbl, cp.BytesDone, cp.BytesTotal, 0, deskProg)
			}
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

// StageLocalFilesForRDPDesktop stages one or more local files/folders onto the RDP [MS-RDPECLIP] clipboard
// (so Ctrl+V or right-click -> Paste works immediately in remote Windows Explorer) AND copies standalone files
// into the redirected `\\tsclient\myterm` shared directory when located outside it.
func StageLocalFilesForRDPDesktop(app *AppState, tab *TabSession, localPaths []string) {
	if app == nil || tab == nil || len(localPaths) == 0 {
		return
	}
	fcs, ok := tab.Session().(remotedesk.DesktopFileClipboardSession)
	if !ok || fcs == nil {
		app.StatusBanner.Set("Active desktop protocol does not support file clipboard redirection")
		return
	}
	count, err := fcs.SendClipboardFiles(localPaths)
	if err != nil {
		app.StatusBanner.Set("RDP file clipboard error: " + err.Error())
		return
	}
	if tab.DesktopView != nil {
		sig, _ := canonicalFileListSignature(localPaths)
		tab.DesktopView.LastPushedLocalFilesSig = sig
	}

	sharedRoot := fcs.SharedDriveDir()
	if sharedRoot != "" {
		deskProg := DesktopTransferProgressState(tab.DesktopView)
		for _, srcPath := range localPaths {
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

	firstBase := filepath.Base(localPaths[0])
	if ExtractURIScheme(tab.RawURI) == "mydesk" {
		app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.file_clip_staged_fmt"), count, firstBase))
	} else {
		app.StatusBanner.Set(fmt.Sprintf(app.TP("clip.rdp_staged_fmt"), count, firstBase))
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
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		var lastTotal int64
		started := time.Now()
		cnt, err := mdSess.UploadLocalFilesWithProgress(ctx, localPaths, targetDir, func(fileName string, doneBytes, totalBytes int64, doneFiles, totalFiles int) {
			lastTotal = totalBytes
			var bps int64
			if el := time.Since(started).Seconds(); el >= 0.02 && doneBytes > 0 {
				bps = int64(float64(doneBytes) / el)
			}
			lbl := "MyDesk ↑ " + fileName
			if totalFiles > 1 {
				lbl = fmt.Sprintf("MyDesk ↑ %s (%d/%d)", fileName, min(totalFiles, doneFiles+1), totalFiles)
			}
			app.UpdateLiveTransferProgress(lbl, doneBytes, totalBytes, bps, deskProg)
			if app.activeVFS == mdSess {
				pct, det := FormatTransferProgressSummary(doneBytes, totalBytes, bps)
				app.PostUI(func() {
					app.FilerTransferPct.Set(pct)
					app.FilerTransferText.Set(lbl + " · " + det)
				})
			}
		})
		app.CompleteLiveTransferProgress("MyDesk ↑ "+firstBase, lastTotal, err, deskProg)
		app.PostUI(func() {
			if err != nil {
				app.StatusBanner.Set("MyDesk VFS upload failed: " + err.Error())
				return
			}
			app.StatusBanner.Set(fmt.Sprintf(app.TP("desk.mydesk_uploaded_msg"), cnt, firstBase))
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
				if rgba := ds.SnapshotRGBA(); rgba != nil {
					dv.Bitmap.Update(rgba)
					w, h := ds.Resolution()
					resLine := fmt.Sprintf("%s · %d×%d", ds.DesktopProtocol(), w, h)
					if mdSess, isMD := ds.(*mydesk.ClientSession); isMD && mdSess != nil {
						tel := mdSess.LiveTelemetry()
						if tel.PhysicalWidth > 0 && tel.PhysicalHeight > 0 && (tel.PhysicalWidth != w || tel.PhysicalHeight != h) {
							resLine = fmt.Sprintf("%s · %d×%d (Host %d×%d)", ds.DesktopProtocol(), w, h, tel.PhysicalWidth, tel.PhysicalHeight)
						}
					}
					dv.ResolutionStr.Set(resLine)
					needRepaint = true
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

	var diagTick uint32
	var tick func()
	var stopTick func()
	tick = func() {
		stopTick = c.After(12*time.Millisecond, func() {
			syncFrameOnce()
			diagTick++
			if diagTick%12 == 1 {
				syncRemoteDesktopDiagnosticLogs(app, tab, dv)
			}
			tick()
		})
	}
	tick()
	ui.OnCleanup(func() {
		if stopTick != nil {
			stopTick()
		}
	})

	syncFrameOnce()

	ui.Column().Style(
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
					s.MinHeight(25),
					s.Padding(2, 8),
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
					ui.Text(dv.ResolutionStr).Style(
						s.Font("monospace"),
						s.FontSize(10.5),
						s.FontWeight(s.Bold),
						s.TextColor(s.Palette.Accent),
						s.SingleLine(true),
					)
					if scheme == "mydesk" {
						ui.Show(func() bool { return dv.TelemetryStr.Get() != "" }, func() {
							telFg := s.Palette.Success
							if tab.Disconnected.Get() {
								telFg = s.Palette.Danger
							}
							ui.Text(dv.TelemetryStr).Style(
								s.Font("monospace"),
								s.FontSize(10),
								s.TextColor(telFg),
								s.SingleLine(true),
							)
						})
					}
					modeTxt := app.T("desk.status_controllable")
					modeFg := s.Palette.Success
					if isDisc {
						modeTxt = app.T("desk.hud_disconnected")
						modeFg = s.Palette.Danger
					} else if !canInteract {
						modeTxt = app.T("desk.status_viewonly")
						modeFg = s.Palette.Warning
					}
					ui.Text("[" + modeTxt + "]").Style(
						s.Font("monospace"),
						s.FontSize(9.5),
						s.FontWeight(s.Semibold),
						s.TextColor(modeFg),
						s.SingleLine(true),
					)
					if isDisc {
						GhostPillButton(app.T("session.reconnect_btn"), app.TP("session.reconnect_btn"), true, func() {
							app.ReconnectTab(tab)
						})
					}
					if fileClipOn {
						ui.Text("· " + app.T("desk.status_fileclip_on")).Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.TextColor(s.Palette.TextMuted),
							s.SingleLine(true),
						)
					}
					if scheme == "mydesk" && elevReady {
						ui.Text("· " + app.T("desk.uac_ready_badge")).Style(
							s.Font("monospace"),
							s.FontSize(9.5),
							s.TextColor(s.Palette.Accent),
							s.SingleLine(true),
						)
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

				// Zone 2: Categorized Action Bar (completely hidden when collapsed so remote desktop gets maximum screen height!)
				if !collapsed {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(4, 8),
						s.Gap(4),
						s.Wrap(true),
						s.Align(s.Center),
						s.Background(s.Palette.Surface),
						s.BorderWidth(0, 0, 1, 0),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						// Group A: Display & Viewport Scaling
						fit := dv.ScaleToFit.Get()
						GhostPillButton(app.T("desk.scale_fit"), app.TP("desk.scale_fit"), fit, func() {
							dv.PanX, dv.PanY = 0, 0
							dv.ScaleToFit.Set(true)
							if canvasReady {
								canvasEl.Repaint()
							}
						})
						GhostPillButton(app.T("desk.scale_1to1"), app.TP("desk.scale_1to1"), !fit, func() {
							dv.PanX, dv.PanY = 0, 0
							dv.ScaleToFit.Set(false)
							if canvasReady {
								canvasEl.Repaint()
							}
						})

						if scheme == "mydesk" {
							dispOpts := dv.MyDeskDisplays.Get()
							if len(dispOpts) > 0 {
								ui.SelectNamed(dv.MyDeskDisplay, dispOpts, func(v string) string {
									return formatMyDeskDisplayOptionLabel(app, v)
								}).Label("MyDesk HUD Display").OnChange(func() {
									if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
										_ = mdSess.UpdateSessionControls(dv.MyDeskDisplay.Peek(), dv.MyDeskQuality.Peek(), 0)
									}
								}).Style(s.MinWidth(104))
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
							ui.ButtonBase().
								Label("MyDesk Resolution").
								Tooltip(app.TP("desk.mydesk_res_tip")).
								PopoverMenuButton(func(m *ui.Menu) {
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
											hostMark := "  "
											if (curRes == "" || curRes == "native") && tel.PhysicalWidth == hm.Width && tel.PhysicalHeight == hm.Height {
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
									m.Item(mark("native") + app.TP("desk.mydesk_res_native")).OnClick(func() { applyStreamRes("native") })
									m.Item(mark("fit") + app.TP("desk.mydesk_res_fit")).OnClick(func() { applyStreamRes("fit") })
									var hostPhysW, hostPhysH int
									if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
										tel := mdSess.LiveTelemetry()
										hostPhysW, hostPhysH = tel.PhysicalWidth, tel.PhysicalHeight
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
								}).
								Style(
									s.Height(22),
									s.Padding(0, 7),
									s.Radius(4),
									s.Align(s.Center),
									s.Justify(s.Center),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.TextColor(s.Palette.Text),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Row().Style(s.Align(s.Center), s.Gap(4)).Children(func() {
										ui.Icon(IconDisplay).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Accent))
										ui.Text(app.T("desk.mydesk_res_prefix") + resBadge).Style(s.Font("monospace"), s.FontSize(10.5), s.SingleLine(true))
										ui.Icon(IconChevronDown).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Palette.TextMuted))
									})
								})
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
							ui.SelectNamed(dv.MyDeskQuality, []string{"auto", "balanced", "low_bandwidth", "lossless"}, func(v string) string {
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
							}).OnChange(func() {
								dv.LastLocalCtrlChangeAt = time.Now()
								if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
									_ = mdSess.UpdateSessionControls(dv.MyDeskDisplay.Peek(), dv.MyDeskQuality.Peek(), parseToolbarFPS(dv.MyDeskFPS.Peek()))
								}
							}).Style(s.MinWidth(92))
							ui.Select(dv.MyDeskFPS, []string{"60 FPS", "45 FPS", "30 FPS", "15 FPS"}).OnChange(func() {
								dv.LastLocalCtrlChangeAt = time.Now()
								if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
									_ = mdSess.UpdateSessionControls(dv.MyDeskDisplay.Peek(), dv.MyDeskQuality.Peek(), parseToolbarFPS(dv.MyDeskFPS.Peek()))
								}
							}).Style(s.MinWidth(88))
						}

						GhostPillButton(app.T("desk.fullscreen"), app.TP("menu.remote_fullscreen")+" (Ctrl+Alt+Enter)", app.RemoteFullscreen.Get(), func() {
							app.ToggleRemoteFullscreen()
						})

						// Group B: Files & Clipboard Operations
						ui.Box().Style(s.Width(1), s.Height(14), s.Margin(0, 2), s.Background(s.Palette.Border))
						if scheme == "mydesk" {
							GhostPillButton(app.T("desk.mydesk_files"), "Mount MyDesk E2EE VFS in Filer", false, func() {
								if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
									app.LeftDockOpen.Set(true)
									app.RevealPanel(PanelFiler)
									app.BindFilerToVFS(mdSess, "")
								}
							})
							GhostPillButton(app.T("desk.file_clip_stage_btn"), "Stage local files onto remote OS clipboard (Ctrl+V)", false, func() {
								promptAndStageFilesForRDP(app, tab)
							})
							GhostPillButton(app.T("desk.mydesk_upload"), "Upload files/folders over E2EE VFS", false, func() {
								promptAndUploadFilesForMyDesk(app, tab)
							})
						} else if scheme == "rdp" || scheme == "rdps" {
							GhostPillButton(app.T("desk.send_files_clip"), "MS-RDPECLIP Native File Copy/Paste", false, func() {
								promptAndStageFilesForRDP(app, tab)
							})
						}
						GhostPillButton(app.T("desk.sync_clip"), app.TP("desk.sync_clip"), dv.ClipBarOpen.Get(), func() {
							dv.ClipBarOpen.Update(func(v bool) bool { return !v })
						})

						// Group C: Remote Terminal Menu + System Keys Menu
						ui.Box().Style(s.Width(1), s.Height(14), s.Margin(0, 2), s.Background(s.Palette.Border))
						if scheme == "mydesk" {
							ui.ButtonBase().
								Label(app.TP("desk.menu_terminal")).
								Tooltip(app.TP("desk.menu_terminal_tip")).
								PopoverMenuButton(func(m *ui.Menu) {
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
								}).
								Style(
									s.Height(22),
									s.Padding(0, 8),
									s.Gap(4),
									s.Radius(4),
									s.Align(s.Center),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
									s.Hover(s.Background(s.Palette.SurfaceHover)),
									s.Cursor(s.CursorPointer),
								).
								Children(func() {
									ui.Icon(IconTerminal).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Accent))
									ui.Text(app.T("desk.menu_terminal")).Style(s.FontSize(10.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
									ui.Icon(IconChevronDown).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Palette.TextMuted))
								})
						} else if scheme == "rdp" || scheme == "rdps" {
							GhostPillButton(app.T("desk.open_ps_vt"), app.TP("desk.open_ps_vt"), false, func() {
								app.OpenRDPPowerShellVTTab(tab, false)
							})
							GhostPillButton(app.T("desk.split_ps_vt"), app.TP("desk.split_ps_vt"), false, func() {
								app.OpenRDPPowerShellVTTab(tab, true)
							})
							GhostPillButton(app.T("desk.exec_cmd"), app.TP("desk.exec_cmd"), dv.ExecBarOpen.Get(), func() {
								dv.ExecBarOpen.Update(func(v bool) bool { return !v })
							})
						}

						ui.ButtonBase().
							Label(app.TP("desk.menu_syskeys")).
							Tooltip(app.TP("desk.menu_syskeys_tip")).
							PopoverMenuButton(func(m *ui.Menu) {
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
							}).
							Style(
								s.Height(22),
								s.Padding(0, 8),
								s.Gap(4),
								s.Radius(4),
								s.Align(s.Center),
								s.Background(s.Palette.Background),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Border),
								s.Hover(s.Background(s.Palette.SurfaceHover)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Icon(IconCommand).Style(s.Width(11), s.Height(11), s.TextColor(s.Palette.Accent))
								ui.Text(app.T("desk.menu_syskeys")).Style(s.FontSize(10.5), s.TextColor(s.Palette.Text), s.SingleLine(true))
								ui.Icon(IconChevronDown).Style(s.Width(9.5), s.Height(9.5), s.TextColor(s.Palette.TextMuted))
							})

						ui.Spacer()

						// Group D: Session Refresh, Read-Only, Screenshot, Protocol Log & Reconnect
						if scheme == "mydesk" {
							GhostPillButton(app.T("desk.mydesk_refresh_frame"), "Request immediate E2EE keyframe", false, func() {
								if mdSess, ok := tab.Session().(*mydesk.ClientSession); ok && mdSess != nil {
									_ = mdSess.RequestKeyframe()
								}
							})
						}
						ro := dv.ViewOnly.Get()
						GhostPillButton(app.T("desk.view_only"), app.TP("desk.view_only"), ro, func() {
							dv.ViewOnly.Set(!ro)
						})
						GhostPillButton(app.T("desk.screenshot"), "PNG", false, func() {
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
						open := dv.LogBarOpen.Get()
						cnt := dv.LogCount.Get()
						logLabel := app.T("desk.proto_log")
						if cnt > 0 {
							logLabel = fmt.Sprintf("%s (%d)", logLabel, cnt)
						}
						GhostPillButton(logLabel, app.TP("desk.proto_log_title"), open, func() {
							dv.LogBarOpen.Set(!open)
						})
						GhostPillButton(app.T("desk.reconnect_btn"), app.TP("menu.reconnect"), false, func() {
							app.ReconnectTab(tab)
						})
					})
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
				ui.Row().Style(s.Width(s.Fill), s.Gap(6), s.Align(s.Center)).Children(func() {
					ui.TextInput(dv.ExecCmdInput).
						Placeholder(app.TP("desk.exec_placeholder")).
						OnSubmit(runRemoteCmd).
						Style(s.Font("monospace"), s.Grow(1))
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
					dv.LastPushedLocalText = txt
					app.StatusBanner.Set("Synced text clipboard to remote desktop")
				}
				dv.ClipBarOpen.Set(false)
			}
			ui.Row().Style(
				s.Width(s.Fill),
				s.Padding(4, 10),
				s.Gap(6),
				s.Align(s.Center),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.TextInput(dv.ClipText).Placeholder(app.T("desk.clip_bar_ph")).OnSubmit(pushClip).Style(s.Grow(1))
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
			heldKeys := make(map[uint32]bool)
			var synthCtrl, synthAlt, synthShift bool

			releaseAllHeldKeys := func() {
				ds, ok := tab.Session().(remotedesk.DesktopSession)
				if ok && ds != nil {
					for sym := range heldKeys {
						_ = ds.SendKey(sym, 0, false)
					}
					if synthShift {
						_ = ds.SendKey(remotedesk.KeysymShiftL, 0, false)
					}
					if synthAlt {
						_ = ds.SendKey(remotedesk.KeysymAltL, 0, false)
					}
					if synthCtrl {
						_ = ds.SendKey(remotedesk.KeysymControlL, 0, false)
					}
				}
				clear(heldKeys)
				synthCtrl, synthAlt, synthShift = false, false, false
			}

			mapLocalToRemote := func(lx, ly float32, ds remotedesk.DesktopSession, allowAutoPan bool) (int, int, bool) {
				fbW, fbH := ds.Resolution()
				bw, bh := 0, 0
				if dv.LastSyncedSeq > 0 {
					bw, bh = dv.Bitmap.Size()
				}
				rx, ry, nextPanX, nextPanY, valid := MapDesktopCanvasPointer(
					lx, ly,
					viewportRect.W, viewportRect.H,
					bw, bh, fbW, fbH,
					dv.ScaleToFit.Peek(),
					dv.PanX, dv.PanY,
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
					if dv.MyDeskResolution.Peek() == "fit" && r.W >= 320 && r.H >= 200 {
						vw, vh := int(r.W), int(r.H)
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
					srcRect, dstRect, cPanX, cPanY := ComputeDesktopDrawAndSourceRect(r, float32(bw), float32(bh), fit, dv.PanX, dv.PanY)
					dv.PanX, dv.PanY = cPanX, cPanY
					if fit {
						p.Image(dv.Bitmap, dstRect, ui.FillBox)
					} else {
						p.ImageRegion(dv.Bitmap, srcRect, dstRect)
					}
					if mdSess, isMD := tab.Session().(*mydesk.ClientSession); isMD && mdSess != nil && dv.CursorBitmap != nil {
						cur := mdSess.RemoteCursor()
						if cur.Visible && cur.Width > 0 && cur.Height > 0 {
							var cx, cy, cw, ch float32
							if fit {
								scaleX := dstRect.W / float32(bw)
								scaleY := dstRect.H / float32(bh)
								cx = dstRect.X + float32(cur.X-cur.HotX)*scaleX
								cy = dstRect.Y + float32(cur.Y-cur.HotY)*scaleY
								cw = max(10, float32(cur.Width)*scaleX)
								ch = max(10, float32(cur.Height)*scaleY)
							} else {
								cx = dstRect.X + (float32(cur.X-cur.HotX) - srcRect.X)
								cy = dstRect.Y + (float32(cur.Y-cur.HotY) - srcRect.Y)
								cw = float32(cur.Width)
								ch = float32(cur.Height)
							}
							p.Clip(dstRect, 0, func() {
								p.Image(dv.CursorBitmap, ui.Rect{X: cx, Y: cy, W: cw, H: ch}, ui.FillBox)
							})
						}
					}
					p.Border(dstRect, s.RGBA(56, 189, 248, 0.35), 1, 0)
				}).
				OnPointerMove(func(px, py float32) {
					if dv.ViewOnly.Peek() || tab.Disconnected.Peek() {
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
					if pe.Kind == ui.PointerPress {
						canvasEl.Focus()
						// Sync any newly copied local OS files/text right before right-click Paste or interaction!
						if app != nil {
							app.SyncLocalOSClipboardToDesktopTab(tab, false)
						}
					}
					if dv.ViewOnly.Peek() || tab.Disconnected.Peek() {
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
					if !dv.ScaleToFit.Peek() && (se.DX != 0 || (se.Mods&ui.Shift != 0 && se.DY != 0)) {
						bw, bh := dv.Bitmap.Size()
						if float32(bw) > viewportRect.W || float32(bh) > viewportRect.H {
							dx := se.DX
							dy := float32(0)
							if se.Mods&ui.Shift != 0 && dx == 0 {
								dx = se.DY
							} else {
								dy = se.DY
							}
							_, _, cpx, cpy := ComputeDesktopDrawAndSourceRect(viewportRect, float32(bw), float32(bh), false, dv.PanX+dx, dv.PanY+dy)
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
						releaseAllHeldKeys()
					}
				}).
				OnKey(func(ke ui.KeyEvent) bool {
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
					}
					ds, ok := tab.Session().(remotedesk.DesktopSession)
					if !ok || ds == nil {
						return false
					}
					ks := mapMyGoKeyToKeysym(ke)
					if ks == 0 {
						return false
					}
					isMod := mapModifierKeyCodeToKeysym(ke.Code) != 0
					if !isMod {
						if ke.Mods&ui.Ctrl != 0 && !heldKeys[remotedesk.KeysymControlL] && !heldKeys[0xffe4] && !synthCtrl {
							synthCtrl = true
							_ = ds.SendKey(remotedesk.KeysymControlL, 0, true)
						}
						if ke.Mods&ui.Alt != 0 && !heldKeys[remotedesk.KeysymAltL] && !heldKeys[0xffea] && !synthAlt {
							synthAlt = true
							_ = ds.SendKey(remotedesk.KeysymAltL, 0, true)
						}
						if ke.Mods&ui.Shift != 0 && !heldKeys[remotedesk.KeysymShiftL] && !heldKeys[0xffe2] && !synthShift {
							synthShift = true
							_ = ds.SendKey(remotedesk.KeysymShiftL, 0, true)
						}
					}
					heldKeys[ks] = true
					_ = ds.SendKey(ks, 0, true)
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
					ks := mapMyGoKeyToKeysym(ke)
					if ks == 0 {
						return false
					}
					delete(heldKeys, ks)
					_ = ds.SendKey(ks, 0, false)
					if mapModifierKeyCodeToKeysym(ke.Code) == 0 {
						if synthShift {
							synthShift = false
							_ = ds.SendKey(remotedesk.KeysymShiftL, 0, false)
						}
						if synthAlt {
							synthAlt = false
							_ = ds.SendKey(remotedesk.KeysymAltL, 0, false)
						}
						if synthCtrl {
							synthCtrl = false
							_ = ds.SendKey(remotedesk.KeysymControlL, 0, false)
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
					ui.Text(func() string { return app.T("desk.proto_log_title") }).Style(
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
					GhostPillButton(app.T("desk.copy_log"), "Clipboard", false, func() {
						body := dv.LogText.Peek()
						if body == "" {
							body = app.DisplayURIPeek(tab.RawURI)
						} else {
							body = "Target: " + app.DisplayURIPeek(tab.RawURI) + "\n" + body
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

				ui.ScrollView().Style(s.Width(s.Fill), s.Grow(1)).Children(func() {
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(6, 10),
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
								if strings.Contains(ln, "[MRDP-4") || strings.Contains(ln, "[MRDP-5") || strings.Contains(ln, "[MRLY-4") || strings.Contains(ln, "[MRLY-5") {
									col = s.Palette.Danger
								} else if strings.Contains(ln, "[MRDP-102]") || strings.Contains(lower, "error") || strings.Contains(lower, "failed") || strings.Contains(lower, "disconnected") {
									col = s.Palette.Warning
								} else if strings.Contains(ln, "[MRDP-200]") || strings.Contains(lower, "succeeded") || strings.Contains(lower, "first graphical frame") || strings.Contains(lower, "confirmactivepdu") || strings.Contains(lower, "mounted") || strings.Contains(lower, "ready") || strings.Contains(lower, "placed") {
									col = s.Palette.Success
								}
								ui.Text(ln).Style(
									s.Font("monospace"),
									s.FontSize(10.5),
									s.TextColor(col),
								)
							}
						})
					})
				})
			})
		})
	})
}

// ComputeDesktopDrawAndSourceRect computes both the source bitmap region `srcRect` and destination canvas box `dstRect`
// for remote desktop rendering. In `ScaleToFit` mode it preserves exact aspect ratio; in `1:1` (`!scaleToFit`) mode it
// renders true 1:1 unscaled pixels via `ImageRegion` with clamped `(panX, panY)` instead of squashing `fbW x fbH` into `outer`.
func ComputeDesktopDrawAndSourceRect(outer ui.Rect, fbW, fbH float32, scaleToFit bool, panX, panY float32) (srcRect, dstRect ui.Rect, clampedPanX, clampedPanY float32) {
	if fbW <= 0 || fbH <= 0 || outer.W <= 0 || outer.H <= 0 {
		return ui.Rect{}, ui.Rect{}, 0, 0
	}
	if !scaleToFit {
		visW := min(outer.W, fbW)
		visH := min(outer.H, fbH)
		maxPanX := max(float32(0), fbW-visW)
		maxPanY := max(float32(0), fbH-visH)
		clampedPanX = max(float32(0), min(maxPanX, panX))
		clampedPanY = max(float32(0), min(maxPanY, panY))
		dx := outer.X + max(float32(0), (outer.W-fbW)*0.5)
		dy := outer.Y + max(float32(0), (outer.H-fbH)*0.5)
		srcRect = ui.Rect{X: clampedPanX, Y: clampedPanY, W: visW, H: visH}
		dstRect = ui.Rect{X: dx, Y: dy, W: visW, H: visH}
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

// MapDesktopCanvasPointer maps an element-local pointer `(lx, ly)` inside a canvas of size `(canvasW, canvasH)`
// onto the exact remote framebuffer pixel `[0..sessionW-1, 0..sessionH-1]`, accounting for letterbox/pillarbox
// centering in `ScaleToFit` mode, unscaled `ImageRegion` viewport panning in `1:1` mode, and any transient bitmap-to-session resize.
func MapDesktopCanvasPointer(
	lx, ly float32,
	canvasW, canvasH float32,
	bitmapW, bitmapH int,
	sessionW, sessionH int,
	scaleToFit bool,
	panX, panY float32,
	allowAutoPan bool,
) (rx, ry int, nextPanX, nextPanY float32, ok bool) {
	if sessionW <= 0 || sessionH <= 0 || canvasW <= 0 || canvasH <= 0 {
		return 0, 0, panX, panY, false
	}
	bw, bh := bitmapW, bitmapH
	if bw <= 0 || bh <= 0 {
		bw, bh = sessionW, sessionH
	}
	localBox := ui.Rect{X: 0, Y: 0, W: canvasW, H: canvasH}
	if !scaleToFit && allowAutoPan {
		const edgeZone = float32(28)
		maxPanX := max(float32(0), float32(bw)-canvasW)
		maxPanY := max(float32(0), float32(bh)-canvasH)
		if maxPanX > 0 {
			if lx < edgeZone {
				panX = max(0, panX-(edgeZone-max(0, lx))*0.65)
			} else if lx > canvasW-edgeZone {
				panX = min(maxPanX, panX+(min(canvasW, lx)-(canvasW-edgeZone))*0.65)
			}
		}
		if maxPanY > 0 {
			if ly < edgeZone {
				panY = max(0, panY-(edgeZone-max(0, ly))*0.65)
			} else if ly > canvasH-edgeZone {
				panY = min(maxPanY, panY+(min(canvasH, ly)-(canvasH-edgeZone))*0.65)
			}
		}
	}
	srcRect, dstRect, cPanX, cPanY := ComputeDesktopDrawAndSourceRect(localBox, float32(bw), float32(bh), scaleToFit, panX, panY)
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
				ui.TextInput(vs.Password).
					Password(true).
					Placeholder(app.T("vncsrv.password_ph")).
					OnChange(func() {
						if app.VNCServer != nil {
							app.VNCServer.SetPassword(vs.Password.Peek())
						}
					}).
					OnSubmit(func() {
						if app.VNCServer != nil {
							app.VNCServer.SetPassword(vs.Password.Peek())
						}
					}).
					Style(s.Font("monospace"), s.Width(130))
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
