/**
 * @file win_uac_elevate.go
 * @brief Windows UAC (`RunAs`) privilege-denied detector, hidden elevated PowerShell executor, and interactive
 *        UAC Elevation Modal (`WinUACUIState`) for Windows Service, Scheduled Task, and Process operations.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
	"myterm/pkg/sysfallback"
)

// WinUACUIState holds reactive state for the Windows UAC Administrator Elevation confirmation dialog.
type WinUACUIState struct {
	Open           *ui.Signal[bool]
	Busy           *ui.Signal[bool]
	TargetLabel    *ui.Signal[string]
	OperationLabel *ui.Signal[string]
	ErrorDetail    *ui.Signal[string]
	TabID          string
	ElevatedPSCmd  string
	OnSuccess      func(output string)
}

// NewWinUACUIState initializes the Windows UAC elevation dialog state.
func NewWinUACUIState() *WinUACUIState {
	return &WinUACUIState{
		Open:           ui.NewSignal(false),
		Busy:           ui.NewSignal(false),
		TargetLabel:    ui.NewSignal(""),
		OperationLabel: ui.NewSignal(""),
		ErrorDetail:    ui.NewSignal(""),
	}
}

// IsWindowsPrivilegeDeniedError detects English and localized (`zh-CN`, `zh-TW`) Windows `ERROR_ACCESS_DENIED` (5 / `0x80070005`)
// responses from `Start-Service`, `Stop-Service`, `Set-Service`, `sc.exe`, `schtasks`, `ScheduledTask`, or `Stop-Process`.
func IsWindowsPrivilegeDeniedError(output string, err error) bool {
	var combined strings.Builder
	combined.WriteString(output)
	if err != nil {
		combined.WriteByte(' ')
		combined.WriteString(err.Error())
	}
	low := strings.ToLower(strings.TrimSpace(combined.String()))
	if low == "" {
		return false
	}
	for _, needle := range []string{
		"access is denied",
		"access denied",
		"unauthorizedaccessexception",
		"permissiondenied",
		"0x80070005",
		"openservice failed 5",
		"failed 5:",
		"system error 5",
		"error 5:",
		"requires elevation",
		"run as administrator",
		"cannot open ",
		"拒绝访问",
		"存取被拒",
		"需要提升",
		"需要管理员权限",
		"无法打开计算机",
		"無法開啟電腦",
		"失败 5",
		"错误 5",
		"錯誤 5",
	} {
		if strings.Contains(low, needle) {
			if needle == "cannot open " {
				if strings.Contains(low, "service on computer") || strings.Contains(low, "service") {
					return true
				}
				continue
			}
			return true
		}
	}
	return false
}

// RequestWindowsUACElevationModal opens the interactive Windows UAC elevation prompt for a failed privileged operation.
func (a *AppState) RequestWindowsUACElevationModal(
	tab *TabSession,
	operationLabel string,
	psCommand string,
	rawErrDetail string,
	onSuccess func(output string),
) {
	if a == nil || a.WinUACUI == nil {
		return
	}
	st := a.WinUACUI
	targetLbl := "Local Windows Workstation"
	tabID := ""
	if tab != nil {
		tabID = tab.ID
		if !tab.IsLocalTerm {
			targetLbl = a.CompactTabLabel(tab)
		}
	}
	st.TabID = tabID
	st.ElevatedPSCmd = strings.TrimSpace(psCommand)
	st.OnSuccess = onSuccess
	st.TargetLabel.Set(sysfallback.SanitizePeerDisplayString(targetLbl, 96))
	st.OperationLabel.Set(sysfallback.SanitizePeerDisplayString(operationLabel, 140))
	st.ErrorDetail.Set(sysfallback.SanitizePeerDisplayString(rawErrDetail, 260))
	st.Busy.Set(false)
	st.Open.Set(true)
}

// buildWindowsRunAsWrapperScript wraps an allowlisted PowerShell command inside `Start-Process -Verb RunAs -WindowStyle Hidden -Wait`
// using UTF-16LE Base64 `-EncodedCommand` and temporary status files so zero quoting injection or console popups occur.
func buildWindowsRunAsWrapperScript(innerPSCommand, outFilePath, rcFilePath string) string {
	escOut := strings.ReplaceAll(outFilePath, "'", "''")
	escRC := strings.ReplaceAll(rcFilePath, "'", "''")
	childScript := fmt.Sprintf(
		"$ErrorActionPreference = 'Stop'\n"+
			"try {\n"+
			"  $res = & { %s } 2>&1 | Out-String\n"+
			"  [System.IO.File]::WriteAllText('%s', [string]$res, (New-Object System.Text.UTF8Encoding($false)))\n"+
			"  [System.IO.File]::WriteAllText('%s', '0')\n"+
			"} catch {\n"+
			"  $errStr = ($_ | Out-String)\n"+
			"  [System.IO.File]::WriteAllText('%s', [string]$errStr, (New-Object System.Text.UTF8Encoding($false)))\n"+
			"  [System.IO.File]::WriteAllText('%s', '1')\n"+
			"  exit 1\n"+
			"}\n",
		innerPSCommand, escOut, escRC, escOut, escRC,
	)
	encodedChild := sysfallback.EncodePowerShellUTF16LEBase64(childScript)
	return fmt.Sprintf(
		"$ErrorActionPreference = 'Stop'; "+
			"$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden -Wait -PassThru "+
			"-ArgumentList @('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-EncodedCommand','%s'); "+
			"if ($null -ne $p -and $p.ExitCode -ne 0) { exit $p.ExitCode }",
		encodedChild,
	)
}

// ConfirmWindowsUACElevation triggers the native Windows UAC (`Start-Process -Verb RunAs`) elevation flow
// for the currently pending operation in `a.WinUACUI`.
func (a *AppState) ConfirmWindowsUACElevation() {
	if a == nil || a.WinUACUI == nil {
		return
	}
	st := a.WinUACUI
	if st.Busy.Peek() || strings.TrimSpace(st.ElevatedPSCmd) == "" {
		return
	}
	psCmd := st.ElevatedPSCmd
	opLbl := st.OperationLabel.Peek()
	onOK := st.OnSuccess
	var tab *TabSession
	if st.TabID != "" {
		tab = a.findTabByIDPeek(st.TabID)
	}
	st.Busy.Set(true)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()

		out, err := a.executeElevatedWindowsCommand(ctx, tab, psCmd)
		a.PostUI(func() {
			st.Busy.Set(false)
			if err != nil {
				msg := strings.TrimSpace(out)
				if msg == "" {
					msg = err.Error()
				}
				st.ErrorDetail.Set(sysfallback.SanitizePeerDisplayString(msg, 280))
				a.StatusBanner.Set("UAC: " + sysfallback.SanitizePeerDisplayString(msg, 140))
				return
			}
			st.Open.Set(false)
			a.StatusBanner.Set(fmt.Sprintf(a.TP("uac.exec_ok_fmt"), opLbl))
			if onOK != nil {
				onOK(out)
			}
		})
	}()
}

func (a *AppState) executeElevatedWindowsCommand(ctx context.Context, tab *TabSession, innerPSCmd string) (string, error) {
	if a.WinUACExecHook != nil {
		return a.WinUACExecHook(ctx, tab, innerPSCmd)
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tag := hex.EncodeToString(rnd[:])

	// 1. Remote graphical desktop session (MyDesk / RDP supporting DesktopPowerShellSession)
	if tab != nil && !tab.IsLocalTerm {
		if psSess, ok := tab.Session().(remotedesk.DesktopPowerShellSession); ok && psSess != nil {
			remoteOut := `$env:TEMP\myterm_uac_out_` + tag + `.txt`
			remoteRC := `$env:TEMP\myterm_uac_rc_` + tag + `.txt`
			script := fmt.Sprintf(
				"$outF = %s; $rcF = %s; "+
					"try { "+
					"  $inner = @'\n%s\n'@; "+
					"  $bytes = [System.Text.Encoding]::Unicode.GetBytes($inner); "+
					"  $b64 = [Convert]::ToBase64String($bytes); "+
					"  $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-EncodedCommand',$b64); "+
					"  if ($null -ne $p -and $p.ExitCode -ne 0) { throw ('UAC exit code ' + $p.ExitCode) } "+
					"} finally { Remove-Item -LiteralPath $outF,$rcF -Force -ErrorAction SilentlyContinue }",
				remoteOut, remoteRC, strings.ReplaceAll(innerPSCmd, "'@", "' @"),
			)
			return psSess.ExecPowerShellCommand(ctx, script)
		}

		// 2. Remote Windows OpenSSH session
		if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil {
			wrapper := fmt.Sprintf(
				"$b64 = '%s'; $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-WindowStyle','Hidden','-EncodedCommand',$b64); if ($p.ExitCode -ne 0) { exit $p.ExitCode }",
				sysfallback.EncodePowerShellUTF16LEBase64(innerPSCmd),
			)
			out, err := sysfallback.ExecRemoteWindowsWithFallback(ctx, sshSess.ExecCommand, wrapper, "", "")
			if err != nil {
				return a.TP("uac.ssh_session0_hint") + " (" + strings.TrimSpace(out) + ")", err
			}
			return out, nil
		}
	}

	// 3. Local Windows Workstation: invoke native Windows UAC consent prompt with hidden elevated PowerShell
	if runtime.GOOS != "windows" {
		return "", errors.New("local Windows UAC elevation requires a Windows host")
	}
	outPath := filepath.Join(os.TempDir(), "myterm-uac-out-"+tag+".txt")
	rcPath := filepath.Join(os.TempDir(), "myterm-uac-rc-"+tag+".txt")
	_ = os.WriteFile(outPath, nil, 0o600)
	_ = os.WriteFile(rcPath, nil, 0o600)
	defer func() {
		_ = os.Remove(outPath)
		_ = os.Remove(rcPath)
	}()

	runAsScript := buildWindowsRunAsWrapperScript(innerPSCmd, outPath, rcPath)
	rawOut, runErr := sysfallback.ExecHostWindowsPowerShellWithFallback(ctx, runAsScript, "", nil)
	capturedBytes, _ := os.ReadFile(outPath)
	rcBytes, _ := os.ReadFile(rcPath)
	captured := strings.TrimSpace(string(capturedBytes))
	if captured == "" {
		captured = strings.TrimSpace(rawOut)
	}
	if runErr != nil {
		return captured, runErr
	}
	if strings.TrimSpace(string(rcBytes)) == "1" {
		if captured == "" {
			captured = "elevated command exited with status 1"
		}
		return captured, errors.New(captured)
	}
	return captured, nil
}

// RenderWindowsUACElevationDialog mounts the modal dialog prompting the user to elevate a failed Windows Service/Task/Process action via UAC.
func RenderWindowsUACElevationDialog(app *AppState) {
	if app == nil || app.WinUACUI == nil {
		return
	}
	st := app.WinUACUI

	ui.DialogBase(st.Open, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(18),
			s.Background(s.RGBA(0, 0, 0, 0.58)),
		)
		ApplyResizableStudioPanelStyle(app, panel, "uac.modal_title", 500, 0)
		panel.Style(s.BorderColor(s.Palette.Warning)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				busy := st.Busy.Get()
				target := st.TargetLabel.Get()
				op := st.OperationLabel.Get()
				detail := st.ErrorDetail.Get()

				ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill), s.Gap(8)).Children(func() {
						ui.Row().Style(s.Gap(7), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
							ui.Icon(IconShield).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Warning), s.Shrink(0))
							ui.Text(app.T("uac.modal_title")).Style(s.FontSize(13.5), s.FontWeight(s.Bold), s.SingleLine(true))
						})
						RenderStudioHeaderRightControls(app, "uac.modal_title", 500, 0, app.TP("uac.btn_cancel"), func() {
							if !st.Busy.Peek() {
								st.Open.Set(false)
							}
						})
					})

					ui.Text(app.T("uac.modal_desc")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(8, 10),
						s.Gap(4),
						s.Radius(5),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("uac.lbl_target") + ":").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							ui.Text(target).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Accent), s.SingleLine(true))
						})
						ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							ui.Text(app.T("uac.lbl_operation") + ":").Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							ui.Text(op).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Semibold), s.SingleLine(true))
						})
						if detail != "" {
							ui.Text(detail).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
						}
					})

					ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						GhostPillButton(app.T("uac.btn_cancel"), app.TP("uac.btn_cancel"), false, func() {
							if !st.Busy.Peek() {
								st.Open.Set(false)
							}
						})
						btnLbl := app.T("uac.btn_elevate_run")
						if busy {
							btnLbl = app.T("uac.btn_running")
						}
						GhostPillButton(btnLbl, app.TP("uac.btn_elevate_run"), !busy, func() {
							app.ConfirmWindowsUACElevation()
						})
					})
				})
			})
		})
	})
}
