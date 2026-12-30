/**
 * @file rdp_ps_vt.go
 * @brief Command Execution & Interactive PowerShell VT (`pure-Go vtterm` `protocol.StreamSession`) over RDP:
 *        supports Pure-3389 `[MS-RDPEFS]` (`\\tsclient\myterm\.myterm_psvt`) hidden PowerShell VT streaming
 *        (with native remote `CommandCompletion` Tab completion, Up/Down history, `Ctrl+C`, ANSI colors, and OSC 7)
 *        plus automatic OpenSSH `:22` ConPTY direct upgrade when reachable with the same RDP credentials.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
)

// DesktopPowerShellSession extends DesktopSession for remote desktop sessions capable of spawning
// an interactive PowerShell VT (`protocol.StreamSession`) and running one-shot remote commands.
type DesktopPowerShellSession interface {
	DesktopSession
	OpenPowerShellVT(ctx context.Context, cols, rows uint16) (protocol.StreamSession, error)
	ExecPowerShellCommand(ctx context.Context, command string) (string, error)
}

var _ DesktopPowerShellSession = (*RDPSession)(nil)

// SetPowerShellBootstrapHook installs an optional hook invoked instead of live `Win+R` keystroke injection
// when bootstrapping `.myterm_psvt` (used by unit/integration tests to run a simulated remote Windows PowerShell agent).
func (s *RDPSession) SetPowerShellBootstrapHook(fn func(psvtRoot string) error) {
	s.psMu.Lock()
	s.psBootstrapHook = fn
	s.psMu.Unlock()
}

// SetDisableAutoSSHProbe controls whether OpenPowerShellVT probes `<host>:22` for native OpenSSH ConPTY
// before falling back to the pure-3389 `\\tsclient\myterm\.myterm_psvt` virtual-channel PowerShell stream.
func (s *RDPSession) SetDisableAutoSSHProbe(disable bool) {
	s.psMu.Lock()
	s.disableAutoSSH = disable
	s.psMu.Unlock()
}

// OpenPowerShellVT opens a full-duplex interactive PowerShell VT `protocol.StreamSession` bound to this RDP target,
// ready to drive myterm's GPU `pure-Go vtterm` terminal (standalone tab or side-by-side split pane).
//
// Transport priority:
//  1. Fast auto-upgrade to native Windows OpenSSH ConPTY (`:22`) if reachable with the same RDP credentials (`< 450ms`).
//  2. Pure-3389 RDP Virtual-Channel PowerShell VT Engine over `[MS-RDPEFS]` (`\\tsclient\myterm\.myterm_psvt\`),
//     bootstrapping a hidden background PowerShell dispatcher inside the active RDP session (works when ONLY TCP 3389 is open!).
func (s *RDPSession) OpenPowerShellVT(ctx context.Context, cols, rows uint16) (protocol.StreamSession, error) {
	if cols == 0 {
		cols = 110
	}
	if rows == 0 {
		rows = 32
	}

	// 1. Optional fast native OpenSSH (:22) ConPTY upgrade when target Windows machine runs sshd
	if sshStream, err := s.tryOpenDirectSSHPowerShellVT(ctx, cols, rows); err == nil && sshStream != nil {
		s.plog.Logf("PS-VT: attached native OpenSSH ConPTY (:22) PowerShell VT session for %s", s.cfg.Host)
		return sshStream, nil
	}

	// 2. Pure-3389 RDP Virtual-Channel PowerShell VT Bridge (`\\tsclient\myterm\.myterm_psvt\`)
	if s.viewOnly {
		return nil, fmt.Errorf("cannot bootstrap PowerShell VT while RDP session is in view-only mode")
	}
	return s.openRDPDRVirtualChannelPowerShellVT(ctx, cols, rows)
}

func (s *RDPSession) tryOpenDirectSSHPowerShellVT(ctx context.Context, cols, rows uint16) (protocol.StreamSession, error) {
	s.psMu.Lock()
	disabled := s.disableAutoSSH
	hasHook := s.psBootstrapHook != nil
	s.psMu.Unlock()

	if disabled || hasHook || s.cfg.Host == "" || s.cfg.User == "" || s.cfg.Password == "" {
		return nil, fmt.Errorf("direct ssh probe skipped")
	}

	sshAddr := net.JoinHostPort(s.cfg.Host, "22")
	probeCtx, cancel := context.WithTimeout(ctx, 420*time.Millisecond)
	defer cancel()

	dialFn := s.cfg.Dial
	if dialFn == nil {
		var d net.Dialer
		dialFn = d.DialContext
	}
	probeConn, err := dialFn(probeCtx, "tcp", sshAddr)
	if err != nil {
		return nil, err
	}
	_ = probeConn.Close()

	sshUser := s.cfg.User
	if s.cfg.Domain != "" && !strings.Contains(sshUser, `\`) && !strings.Contains(sshUser, "@") {
		sshUser = s.cfg.Domain + `\` + sshUser
	}
	u := &url.URL{
		Scheme: "ssh",
		User:   url.UserPassword(sshUser, s.cfg.Password),
		Host:   sshAddr,
	}
	q := u.Query()
	q.Set("cols", strconv.Itoa(int(cols)))
	q.Set("rows", strconv.Itoa(int(rows)))
	q.Set("connect_timeout", "3s")
	q.Set("inject_osc", "false")
	q.Set("remote_command", "powershell.exe -NoLogo")
	u.RawQuery = q.Encode()

	reg := protocol.NewDefaultRegistry()
	openCtx, openCancel := context.WithTimeout(ctx, 3*time.Second)
	defer openCancel()
	sess, err := reg.OpenURI(openCtx, u.String())
	if err != nil {
		return nil, err
	}
	streamSess, ok := sess.(protocol.StreamSession)
	if !ok {
		_ = sess.Close()
		return nil, fmt.Errorf("ssh driver did not return StreamSession")
	}
	return streamSess, nil
}

// ExecPowerShellCommand executes a one-shot PowerShell command on the remote Windows machine over the RDP
// `\\tsclient\myterm\.myterm_psvt` virtual channel (bootstrapping the hidden background dispatcher on first use if needed)
// and returns the combined UTF-8 stdout/stderr output.
func (s *RDPSession) ExecPowerShellCommand(ctx context.Context, command string) (string, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", nil
	}
	if s.viewOnly {
		return "", fmt.Errorf("rdp session is in view-only mode")
	}

	psvtRoot, err := s.ensurePSVTDispatcherBootstrapped()
	if err != nil {
		return "", err
	}

	seq := s.psSeq.Add(1)
	jobID := fmt.Sprintf("exec_%04d_%d", seq, time.Now().UnixMilli()%100000)
	outFile := filepath.Join(psvtRoot, "jobs", jobID+".out")
	doneFile := filepath.Join(psvtRoot, "jobs", jobID+".done")
	reqTmp := filepath.Join(psvtRoot, "queue", jobID+".tmp")
	reqFile := filepath.Join(psvtRoot, "queue", jobID+".exec")

	withBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte(command)...)
	if err := os.WriteFile(reqTmp, withBOM, 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(reqTmp, reqFile); err != nil {
		return "", err
	}

	s.plog.Logf("PS-EXEC: queued remote PowerShell command (%s): %s", jobID, command)

	ticker := time.NewTicker(35 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-s.closeCh:
			return "", fmt.Errorf("rdp session closed")
		case <-ticker.C:
			if _, err := os.Stat(doneFile); err == nil {
				raw, _ := os.ReadFile(outFile)
				_ = os.Remove(outFile)
				_ = os.Remove(doneFile)
				raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
				return string(raw), nil
			}
		}
	}
}

const rdpPSVTDaemonScript = `
$ErrorActionPreference = 'SilentlyContinue'
[Console]::InputEncoding  = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding           = [System.Text.Encoding]::UTF8

$Root     = Split-Path -Parent $MyInvocation.MyCommand.Path
$QueueDir = Join-Path $Root 'queue'
$JobsDir  = Join-Path $Root 'jobs'
$HbFile   = Join-Path $Root 'daemon.hb'
$StopFile = Join-Path $Root 'daemon.stop'

New-Item -ItemType Directory -Force -Path $QueueDir | Out-Null
New-Item -ItemType Directory -Force -Path $JobsDir  | Out-Null

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$lastHb = [DateTime]::MinValue

while (-not (Test-Path $StopFile)) {
    $now = [DateTime]::UtcNow
    if (($now - $lastHb).TotalMilliseconds -ge 1200) {
        [System.IO.File]::WriteAllText($HbFile, $now.ToString('o'), $utf8NoBom)
        $lastHb = $now
    }

    $reqs = Get-ChildItem -Path $QueueDir -File -ErrorAction SilentlyContinue | Sort-Object Name
    foreach ($req in $reqs) {
        if ($req.Extension -eq '.vt') {
            $vtDir = ([System.IO.File]::ReadAllText($req.FullName, [System.Text.Encoding]::UTF8)).Trim()
            Remove-Item -Force $req.FullName -ErrorAction SilentlyContinue
            $vtScript = Join-Path $Root 'vt_worker.ps1'
            if ((Test-Path $vtScript) -and $vtDir -ne '') {
                $vtBody = [System.IO.File]::ReadAllText($vtScript, [System.Text.Encoding]::UTF8)
                $vtCall = "& ([ScriptBlock]::Create([System.IO.File]::ReadAllText('" + ($vtScript -replace "'","''") + "',[System.Text.Encoding]::UTF8))) -SessionDir '" + ($vtDir -replace "'","''") + "'"
                Start-Process -FilePath 'powershell.exe' -ArgumentList @(
                    '-NoProfile', '-NonInteractive', '-Command', $vtCall
                ) | Out-Null
                $null = $vtBody
            }
        } elseif ($req.Extension -eq '.exec') {
            $jobBase = [System.IO.Path]::GetFileNameWithoutExtension($req.Name)
            $cmdText = [System.IO.File]::ReadAllText($req.FullName, [System.Text.Encoding]::UTF8)
            Remove-Item -Force $req.FullName -ErrorAction SilentlyContinue
            $outPath  = Join-Path $JobsDir ($jobBase + '.out')
            $donePath = Join-Path $JobsDir ($jobBase + '.done')
            try {
                $res = (& ([ScriptBlock]::Create($cmdText)) 2>&1 | Out-String -Width 160)
                [System.IO.File]::WriteAllText($outPath, $res, $utf8NoBom)
                [System.IO.File]::WriteAllText($donePath, '0', $utf8NoBom)
            } catch {
                $errTxt = ($_ | Out-String)
                [System.IO.File]::WriteAllText($outPath, $errTxt, $utf8NoBom)
                [System.IO.File]::WriteAllText($donePath, '1', $utf8NoBom)
            }
        } elseif ($req.Extension -eq '.vfs') {
            $jobBase  = [System.IO.Path]::GetFileNameWithoutExtension($req.Name)
            $jsonRaw  = [System.IO.File]::ReadAllText($req.FullName, [System.Text.Encoding]::UTF8)
            Remove-Item -Force $req.FullName -ErrorAction SilentlyContinue
            $respPath = Join-Path $JobsDir ($jobBase + '.json')
            $donePath = Join-Path $JobsDir ($jobBase + '.done')
            try {
                $vreq = ConvertFrom-Json $jsonRaw
                $op   = [string]$vreq.op
                $p    = [string]$vreq.path
                $resp = @{ ok = $true }
                if ($op -eq 'pwd') {
                    $resp.pwd     = $HOME
                    $resp.home    = $HOME
                    $resp.desktop = [Environment]::GetFolderPath('Desktop')
                } elseif ($op -eq 'readdir') {
                    $list = @()
                    if ([string]::IsNullOrWhiteSpace($p) -or $p -eq '/') {
                        foreach ($drv in [System.IO.DriveInfo]::GetDrives()) {
                            if ($drv.IsReady) {
                                $dName = $drv.Name.TrimEnd('\')
                                $list += @{ name = $dName; path = ('/' + $dName); size = [int64]$drv.TotalSize; is_dir = $true; mod_unix = [int64]0 }
                            }
                        }
                    } else {
                        foreach ($it in (Get-ChildItem -LiteralPath $p -Force -ErrorAction Stop)) {
                            $epoch = [int64]([DateTimeOffset]$it.LastWriteTimeUtc).ToUnixTimeSeconds()
                            $sz = if ($it.PSIsContainer) { [int64]0 } else { [int64]$it.Length }
                            $list += @{ name = $it.Name; path = ('/' + $it.FullName.Replace('\', '/')); size = $sz; is_dir = [bool]$it.PSIsContainer; mod_unix = $epoch }
                        }
                    }
                    $resp.entries = $list
                } elseif ($op -eq 'stat') {
                    $it = Get-Item -LiteralPath $p -Force -ErrorAction Stop
                    $epoch = [int64]([DateTimeOffset]$it.LastWriteTimeUtc).ToUnixTimeSeconds()
                    $sz = if ($it.PSIsContainer) { [int64]0 } else { [int64]$it.Length }
                    $resp.stat = @{ name = $it.Name; path = ('/' + $it.FullName.Replace('\', '/')); size = $sz; is_dir = [bool]$it.PSIsContainer; mod_unix = $epoch }
                } elseif ($op -eq 'mkdir') {
                    New-Item -ItemType Directory -Force -Path $p -ErrorAction Stop | Out-Null
                } elseif ($op -eq 'remove') {
                    if ([bool]$vreq.recurse) {
                        Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop
                    } else {
                        Remove-Item -LiteralPath $p -Force -ErrorAction Stop
                    }
                } elseif ($op -eq 'rename') {
                    Move-Item -LiteralPath $p -Destination ([string]$vreq.new_path) -Force -ErrorAction Stop
                } elseif ($op -eq 'read') {
                    $blobOut = Join-Path $JobsDir ([string]$vreq.blob)
                    [System.IO.File]::Copy($p, $blobOut, $true)
                } elseif ($op -eq 'write') {
                    $blobIn = Join-Path $JobsDir ([string]$vreq.blob)
                    $parentDir = Split-Path -Parent $p
                    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
                        New-Item -ItemType Directory -Force -Path $parentDir | Out-Null
                    }
                    [System.IO.File]::Copy($blobIn, $p, $true)
                } else {
                    $resp.ok = $false
                    $resp.error = ('unknown vfs op: ' + $op)
                }
                $outJson = ConvertTo-Json $resp -Depth 5 -Compress
                [System.IO.File]::WriteAllText($respPath, $outJson, $utf8NoBom)
                [System.IO.File]::WriteAllText($donePath, '0', $utf8NoBom)
            } catch {
                $errJson = ConvertTo-Json @{ ok = $false; error = ($_ | Out-String).Trim() } -Compress
                [System.IO.File]::WriteAllText($respPath, $errJson, $utf8NoBom)
                [System.IO.File]::WriteAllText($donePath, '1', $utf8NoBom)
            }
        }
    }
    Start-Sleep -Milliseconds 40
}
`

const rdpPSVTWorkerScript = `
param([string]$SessionDir)
$ErrorActionPreference = 'Continue'
[Console]::InputEncoding  = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding           = [System.Text.Encoding]::UTF8
if ($PSVersionTable.PSVersion.Major -ge 7 -and $null -ne $PSStyle) {
    $PSStyle.OutputRendering = 'Ansi'
}

$utf8 = New-Object System.Text.UTF8Encoding($false)
$esc  = [string][char]27
$cr   = [string][char]13
$lf   = [string][char]10
$crlf = $cr + $lf
$bsCh = [string][char]8

$txPath    = Join-Path $SessionDir 'tx.in'
$rxPath    = Join-Path $SessionDir 'rx.out'
$readyPath = Join-Path $SessionDir 'ready.flag'
$closePath = Join-Path $SessionDir 'close.flag'
$ctrlPath  = Join-Path $SessionDir 'ctrl.txt'

if (-not (Test-Path $txPath)) { [System.IO.File]::WriteAllBytes($txPath, @()) }
$rxStream = New-Object System.IO.FileStream($rxPath, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)

function Write-VT([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return }
    $bytes = $utf8.GetBytes($text)
    $rxStream.Write($bytes, 0, $bytes.Length)
    $rxStream.Flush()
}

function Get-VTPrompt() {
    $loc = (Get-Location).Path
    $slashLoc = $loc.Replace('\', '/')
    $osc7 = $esc + ']7;file://' + $env:COMPUTERNAME + '/' + $slashLoc + $esc + '\'
    return $osc7 + $esc + '[1;32mPS ' + $loc + '>' + $esc + '[0m '
}

[System.IO.File]::WriteAllText($readyPath, 'ok', $utf8)
Set-Location $HOME -ErrorAction SilentlyContinue
Write-VT ($crlf + $esc + '[1;36mWindows PowerShell VT' + $esc + '[0m ' + $esc + '[90m(myterm RDP Virtual-Channel Stream · ' + $env:USERNAME + '@' + $env:COMPUTERNAME + ' · PS ' + $PSVersionTable.PSVersion + ')' + $esc + '[0m' + $crlf)
Write-VT (Get-VTPrompt)

$txOffset  = [int64]0
$lineBuf   = ''
$history   = New-Object System.Collections.Generic.List[string]
$histIdx   = -1
$escState  = 0
$csiBuf    = ''
$colsWidth = 120
$lastWasCR = $false

function Replace-InputLine([string]$newLine) {
    $n = $script:lineBuf.Length
    $erase = ($bsCh * $n) + (' ' * $n) + ($bsCh * $n)
    Write-VT ($erase + $newLine)
    $script:lineBuf = $newLine
}

while (-not (Test-Path $closePath)) {
    if (Test-Path $ctrlPath) {
        try {
            $rawCtrl = [System.IO.File]::ReadAllText($ctrlPath, $utf8).Trim()
            if ($rawCtrl -match '^(\d+)x(\d+)$') {
                $colsWidth = [Math]::Max(40, [int]$Matches[1])
            }
        } catch {}
    }

    $fi = Get-Item -LiteralPath $txPath -ErrorAction SilentlyContinue
    if ($null -ne $fi -and $fi.Length -gt $txOffset) {
        $fs = New-Object System.IO.FileStream($txPath, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $fs.Seek($txOffset, [System.IO.SeekOrigin]::Begin) | Out-Null
        $toRead = [int]($fi.Length - $txOffset)
        $buf = New-Object byte[] $toRead
        $got = $fs.Read($buf, 0, $toRead)
        $fs.Close()
        if ($got -gt 0) {
            $txOffset += $got
            $chunkStr = $utf8.GetString($buf, 0, $got)
            foreach ($ch in $chunkStr.ToCharArray()) {
                $code = [int]$ch
                if ($escState -eq 1) {
                    if ($ch -eq '[') { $escState = 2; $csiBuf = ''; continue }
                    $escState = 0
                    continue
                } elseif ($escState -eq 2) {
                    if (($code -ge 0x40) -and ($code -le 0x7E)) {
                        $escState = 0
                        if ($ch -eq 'A' -and $history.Count -gt 0) {
                            if ($histIdx -lt 0) { $histIdx = $history.Count - 1 }
                            elseif ($histIdx -gt 0) { $histIdx-- }
                            Replace-InputLine $history[$histIdx]
                        } elseif ($ch -eq 'B' -and $history.Count -gt 0) {
                            if ($histIdx -ge 0 -and $histIdx -lt ($history.Count - 1)) {
                                $histIdx++
                                Replace-InputLine $history[$histIdx]
                            } else {
                                $histIdx = -1
                                Replace-InputLine ''
                            }
                        }
                        continue
                    } else {
                        $csiBuf += $ch
                        continue
                    }
                }

                if ($code -eq 27) {
                    $escState = 1
                    continue
                } elseif ($code -eq 3) {
                    $lineBuf = ''
                    $histIdx = -1
                    Write-VT ('^C' + $crlf)
                    Write-VT (Get-VTPrompt)
                } elseif ($code -eq 12) {
                    Write-VT ($esc + '[2J' + $esc + '[H')
                    Write-VT ((Get-VTPrompt) + $lineBuf)
                } elseif ($code -eq 8 -or $code -eq 127) {
                    if ($lineBuf.Length -gt 0) {
                        $lineBuf = $lineBuf.Substring(0, $lineBuf.Length - 1)
                        Write-VT ($bsCh + ' ' + $bsCh)
                    }
                } elseif ($code -eq 9) {
                    try {
                        $comp = [System.Management.Automation.CommandCompletion]::CompleteInput($lineBuf, $lineBuf.Length, $null)
                        if ($null -ne $comp -and $comp.CompletionMatches.Count -gt 0) {
                            $m = $comp.CompletionMatches[0].CompletionText
                            $pre = $lineBuf.Substring(0, $comp.ReplacementIndex)
                            $suf = $lineBuf.Substring($comp.ReplacementIndex + $comp.ReplacementLength)
                            Replace-InputLine ($pre + $m + $suf)
                        }
                    } catch {}
                } elseif ($code -eq 13 -or $code -eq 10) {
                    if ($code -eq 10 -and $lastWasCR) { $lastWasCR = $false; continue }
                    $lastWasCR = ($code -eq 13)
                    Write-VT $crlf
                    $cmdToRun = $lineBuf.Trim()
                    $lineBuf = ''
                    $histIdx = -1

                    if ($cmdToRun -eq 'exit') {
                        Write-VT ($esc + '[90m[PowerShell VT Session Closed]' + $esc + '[0m' + $crlf)
                        [System.IO.File]::WriteAllText($closePath, 'exit', $utf8)
                        break
                    } elseif ($cmdToRun -eq 'cls' -or $cmdToRun -eq 'clear' -or $cmdToRun -eq 'Clear-Host') {
                        $history.Add($cmdToRun)
                        Write-VT ($esc + '[2J' + $esc + '[H')
                        Write-VT (Get-VTPrompt)
                    } elseif ($cmdToRun -ne '') {
                        $history.Add($cmdToRun)
                        try {
                            $global:LASTEXITCODE = 0
                            $records = & ([ScriptBlock]::Create($cmdToRun)) 2>&1
                            foreach ($rec in $records) {
                                if ($rec -is [System.Management.Automation.ErrorRecord]) {
                                    $errStr = ($rec | Out-String -Width $colsWidth).TrimEnd([char]13, [char]10)
                                    if ($errStr -ne '') {
                                        $errStr = ($errStr -replace "\r?\n", $crlf)
                                        Write-VT ($esc + '[31m' + $errStr + $esc + '[0m' + $crlf)
                                    }
                                } else {
                                    $outStr = ($rec | Out-String -Width $colsWidth).TrimEnd([char]13, [char]10)
                                    if ($outStr -ne '') {
                                        $outStr = ($outStr -replace "\r?\n", $crlf)
                                        Write-VT ($outStr + $crlf)
                                    }
                                }
                            }
                        } catch {
                            $exStr = (($_ | Out-String -Width $colsWidth).TrimEnd([char]13, [char]10) -replace "\r?\n", $crlf)
                            Write-VT ($esc + '[31m' + $exStr + $esc + '[0m' + $crlf)
                        }
                        Write-VT (Get-VTPrompt)
                    } else {
                        Write-VT (Get-VTPrompt)
                    }
                } elseif ($code -ge 32) {
                    $lastWasCR = $false
                    $lineBuf += $ch
                    Write-VT ([string]$ch)
                }
            }
        }
    } else {
        Start-Sleep -Milliseconds 25
    }
}
$rxStream.Close()
`

func writeUTF8BOMFile(path, content string) error {
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\n", "\r\n")
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(norm)...)
	return os.WriteFile(path, raw, 0o644)
}

func isPSVTDaemonAlive(psvtRoot string) bool {
	hbPath := filepath.Join(psvtRoot, "daemon.hb")
	fi, err := os.Stat(hbPath)
	if err != nil {
		return false
	}
	return time.Since(fi.ModTime()) <= 4500*time.Millisecond
}

func (s *RDPSession) ensurePSVTDispatcherBootstrapped() (string, error) {
	sharedRoot := s.SharedDriveDir()
	if sharedRoot == "" {
		return "", fmt.Errorf("rdp shared drive directory is not configured")
	}
	psvtRoot := filepath.Join(sharedRoot, ".myterm_psvt")
	if err := os.MkdirAll(filepath.Join(psvtRoot, "queue"), 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(psvtRoot, "jobs"), 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(psvtRoot, "sessions"), 0o755); err != nil {
		return "", err
	}
	_ = os.Remove(filepath.Join(psvtRoot, "daemon.stop"))

	daemonPS1 := filepath.Join(psvtRoot, "daemon.ps1")
	workerPS1 := filepath.Join(psvtRoot, "vt_worker.ps1")
	if err := writeUTF8BOMFile(daemonPS1, rdpPSVTDaemonScript); err != nil {
		return "", err
	}
	if err := writeUTF8BOMFile(workerPS1, rdpPSVTWorkerScript); err != nil {
		return "", err
	}

	if isPSVTDaemonAlive(psvtRoot) {
		return psvtRoot, nil
	}

	s.psMu.Lock()
	hook := s.psBootstrapHook
	lastBoot := s.psLastBootAt
	if !lastBoot.IsZero() && time.Since(lastBoot) < 2500*time.Millisecond {
		s.psMu.Unlock()
		return psvtRoot, nil
	}
	s.psLastBootAt = time.Now()
	s.psMu.Unlock()

	if hook != nil {
		if err := hook(psvtRoot); err != nil {
			return "", err
		}
		return psvtRoot, nil
	}

	go s.injectSilentWinRBootstrap(`powershell.exe -NoP -NonI -W Hidden -EP Bypass -File "\\tsclient\myterm\.myterm_psvt\daemon.ps1"`)
	return psvtRoot, nil
}

func (s *RDPSession) injectSilentWinRBootstrap(runLine string) {
	s.plog.Logf("PS-VT: bootstrapping hidden PowerShell dispatcher over RDP (\\\\tsclient\\myterm\\.myterm_psvt)")

	s.clip.mu.Lock()
	prevMode := s.clip.mode
	prevText := s.clip.localText
	prevFiles := append([]stagedClipFile(nil), s.clip.stagedFiles...)
	s.clip.mu.Unlock()

	_ = s.SendClipboard(runLine)
	time.Sleep(110 * time.Millisecond)

	_ = s.SendKey(KeysymSuperL, 0, true)
	_ = s.SendKey('r', 0, true)
	_ = s.SendKey('r', 0, false)
	_ = s.SendKey(KeysymSuperL, 0, false)

	time.Sleep(340 * time.Millisecond)

	_ = s.SendKey(KeysymControlL, 0, true)
	_ = s.SendKey('v', 0, true)
	_ = s.SendKey('v', 0, false)
	_ = s.SendKey(KeysymControlL, 0, false)

	time.Sleep(80 * time.Millisecond)
	_ = s.SendKey(KeysymReturn, 0, true)
	_ = s.SendKey(KeysymReturn, 0, false)

	time.Sleep(380 * time.Millisecond)
	s.clip.mu.Lock()
	s.clip.mode = prevMode
	s.clip.localText = prevText
	s.clip.stagedFiles = prevFiles
	s.clip.mu.Unlock()
	if prevMode != "" {
		_ = s.advertiseLocalClipboardFormats()
	}
}

func (s *RDPSession) openRDPDRVirtualChannelPowerShellVT(_ context.Context, cols, rows uint16) (protocol.StreamSession, error) {
	psvtRoot, err := s.ensurePSVTDispatcherBootstrapped()
	if err != nil {
		return nil, err
	}

	seq := s.psSeq.Add(1)
	vtName := fmt.Sprintf("vt_%04d_%d", seq, time.Now().UnixMilli()%100000)
	localSessDir := filepath.Join(psvtRoot, "sessions", vtName)
	if err := os.MkdirAll(localSessDir, 0o755); err != nil {
		return nil, err
	}

	txPath := filepath.Join(localSessDir, "tx.in")
	rxPath := filepath.Join(localSessDir, "rx.out")
	ctrlPath := filepath.Join(localSessDir, "ctrl.txt")
	readyPath := filepath.Join(localSessDir, "ready.flag")
	closePath := filepath.Join(localSessDir, "close.flag")

	_ = os.WriteFile(txPath, nil, 0o644)
	_ = os.WriteFile(rxPath, nil, 0o644)
	_ = os.WriteFile(ctrlPath, []byte(fmt.Sprintf("%dx%d", cols, rows)), 0o644)

	remoteSessUNC := `\\tsclient\myterm\.myterm_psvt\sessions\` + vtName
	reqTmp := filepath.Join(psvtRoot, "queue", vtName+".tmp")
	reqVT := filepath.Join(psvtRoot, "queue", vtName+".vt")
	if err := os.WriteFile(reqTmp, []byte(remoteSessUNC), 0o644); err != nil {
		return nil, err
	}
	if err := os.Rename(reqTmp, reqVT); err != nil {
		return nil, err
	}

	vtSess := newRDPVirtualPowerShellStream(
		fmt.Sprintf("%s-psvt-%d", s.id, seq),
		s.uri,
		localSessDir,
		txPath,
		rxPath,
		ctrlPath,
		readyPath,
		closePath,
	)
	s.plog.Logf("PS-VT: opened RDP virtual-channel PowerShell VT stream (%s -> %s)", vtName, remoteSessUNC)
	return vtSess, nil
}

// RDPVirtualPowerShellStream implements `protocol.StreamSession` over an RDP `[MS-RDPEFS]` (`\\tsclient\myterm`)
// virtual-channel file stream pair (`tx.in` / `rx.out`), feeding myterm's GPU `pure-Go vtterm` terminal.
type RDPVirtualPowerShellStream struct {
	id        string
	uri       string
	sessDir   string
	txPath    string
	rxPath    string
	ctrlPath  string
	readyPath string
	closePath string

	pipeR *io.PipeReader
	pipeW *io.PipeWriter

	writeMu sync.Mutex
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
	rxPkts  atomic.Uint64
	txPkts  atomic.Uint64
	frameSq atomic.Uint64
	started time.Time

	tapMu   sync.RWMutex
	taps    map[uint64]func(protocol.Frame)
	nextTap uint64

	stateMu   sync.RWMutex
	state     protocol.SessionState
	listeners []func(protocol.SessionState, error)

	closeCh   chan struct{}
	closeOnce sync.Once
}

var _ protocol.StreamSession = (*RDPVirtualPowerShellStream)(nil)

func newRDPVirtualPowerShellStream(id, uri, sessDir, txPath, rxPath, ctrlPath, readyPath, closePath string) *RDPVirtualPowerShellStream {
	pr, pw := io.Pipe()
	st := &RDPVirtualPowerShellStream{
		id:        id,
		uri:       uri,
		sessDir:   sessDir,
		txPath:    txPath,
		rxPath:    rxPath,
		ctrlPath:  ctrlPath,
		readyPath: readyPath,
		closePath: closePath,
		pipeR:     pr,
		pipeW:     pw,
		taps:      make(map[uint64]func(protocol.Frame)),
		started:   time.Now(),
		state:     protocol.StateConnected,
		closeCh:   make(chan struct{}),
	}
	go st.tailOutputLoop()
	return st
}

func (v *RDPVirtualPowerShellStream) ID() string       { return v.id }
func (v *RDPVirtualPowerShellStream) Protocol() string { return "rdp-ps" }
func (v *RDPVirtualPowerShellStream) URI() string      { return v.uri }

func (v *RDPVirtualPowerShellStream) State() protocol.SessionState {
	v.stateMu.RLock()
	defer v.stateMu.RUnlock()
	return v.state
}

func (v *RDPVirtualPowerShellStream) Stats() protocol.SessionStats {
	return protocol.SessionStats{
		RXBytes:   v.rxBytes.Load(),
		TXBytes:   v.txBytes.Load(),
		RXFrames:  v.rxPkts.Load(),
		TXFrames:  v.txPkts.Load(),
		StartedAt: v.started,
	}
}

func (v *RDPVirtualPowerShellStream) Tap(fn func(protocol.Frame)) (unsubscribe func()) {
	if fn == nil {
		return func() {}
	}
	v.tapMu.Lock()
	v.nextTap++
	id := v.nextTap
	v.taps[id] = fn
	v.tapMu.Unlock()
	return func() {
		v.tapMu.Lock()
		delete(v.taps, id)
		v.tapMu.Unlock()
	}
}

func (v *RDPVirtualPowerShellStream) emitTap(dir protocol.Direction, data []byte) {
	if len(data) == 0 {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	f := protocol.Frame{
		Seq:       v.frameSq.Add(1),
		Timestamp: time.Now(),
		Direction: dir,
		Payload:   cp,
	}
	v.tapMu.RLock()
	fns := make([]func(protocol.Frame), 0, len(v.taps))
	for _, fn := range v.taps {
		fns = append(fns, fn)
	}
	v.tapMu.RUnlock()
	for _, fn := range fns {
		fn(f)
	}
}

func (v *RDPVirtualPowerShellStream) OnStateChange(fn func(protocol.SessionState, error)) (unsubscribe func()) {
	if fn == nil {
		return func() {}
	}
	v.stateMu.Lock()
	v.listeners = append(v.listeners, fn)
	idx := len(v.listeners) - 1
	v.stateMu.Unlock()
	return func() {
		v.stateMu.Lock()
		if idx >= 0 && idx < len(v.listeners) {
			v.listeners[idx] = nil
		}
		v.stateMu.Unlock()
	}
}

func (v *RDPVirtualPowerShellStream) Read(p []byte) (int, error) {
	return v.pipeR.Read(p)
}

func (v *RDPVirtualPowerShellStream) Write(p []byte) (int, error) {
	select {
	case <-v.closeCh:
		return 0, io.ErrClosedPipe
	default:
	}
	if len(p) == 0 {
		return 0, nil
	}
	v.writeMu.Lock()
	f, err := os.OpenFile(v.txPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		v.writeMu.Unlock()
		return 0, err
	}
	n, wErr := f.Write(p)
	_ = f.Close()
	v.writeMu.Unlock()
	if n > 0 {
		v.txBytes.Add(uint64(n))
		v.txPkts.Add(1)
		v.emitTap(protocol.DirTX, p[:n])
	}
	return n, wErr
}

func (v *RDPVirtualPowerShellStream) Resize(cols, rows int) error {
	if cols <= 0 || rows <= 0 {
		return nil
	}
	return os.WriteFile(v.ctrlPath, []byte(fmt.Sprintf("%dx%d", cols, rows)), 0o644)
}

func (v *RDPVirtualPowerShellStream) SetControlLine(_ protocol.ControlLine, _ bool) error {
	return protocol.ErrUnsupportedFeature
}

func (v *RDPVirtualPowerShellStream) ControlLines() (map[protocol.ControlLine]bool, error) {
	return nil, protocol.ErrUnsupportedFeature
}

func (v *RDPVirtualPowerShellStream) SendBreak(_ time.Duration) error {
	_, err := v.Write([]byte{0x03})
	return err
}

func (v *RDPVirtualPowerShellStream) tailOutputLoop() {
	bannerTimer := time.NewTimer(150 * time.Millisecond)
	defer bannerTimer.Stop()
	readySeen := false

	var rxOffset int64
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()

	pushRx := func(chunk []byte) bool {
		if len(chunk) == 0 {
			return true
		}
		v.rxBytes.Add(uint64(len(chunk)))
		v.rxPkts.Add(1)
		v.emitTap(protocol.DirRX, chunk)
		_, err := v.pipeW.Write(chunk)
		return err == nil
	}

	for {
		select {
		case <-v.closeCh:
			return
		case <-bannerTimer.C:
			if !readySeen {
				if _, err := os.Stat(v.readyPath); err != nil {
					_ = pushRx([]byte("\x1b[90m[myterm] Connecting PowerShell VT over RDP Virtual Channel (\\\\tsclient\\myterm)...\x1b[0m\r\n"))
				}
			}
		case <-ticker.C:
			if !readySeen {
				if _, err := os.Stat(v.readyPath); err == nil {
					readySeen = true
				}
			}
			if fi, err := os.Stat(v.rxPath); err == nil && fi.Size() > rxOffset {
				if f, oErr := os.Open(v.rxPath); oErr == nil {
					toRead := fi.Size() - rxOffset
					if toRead > 256*1024 {
						toRead = 256 * 1024
					}
					buf := make([]byte, toRead)
					n, _ := f.ReadAt(buf, rxOffset)
					_ = f.Close()
					if n > 0 {
						rxOffset += int64(n)
						if !pushRx(buf[:n]) {
							return
						}
					}
				}
			}
			if _, err := os.Stat(v.closePath); err == nil {
				if fi, sErr := os.Stat(v.rxPath); sErr == nil && fi.Size() > rxOffset {
					if f, oErr := os.Open(v.rxPath); oErr == nil {
						buf := make([]byte, fi.Size()-rxOffset)
						n, _ := f.ReadAt(buf, rxOffset)
						_ = f.Close()
						if n > 0 {
							_ = pushRx(buf[:n])
						}
					}
				}
				_ = v.Close()
				return
			}
		}
	}
}

func (v *RDPVirtualPowerShellStream) Close() error {
	v.closeOnce.Do(func() {
		close(v.closeCh)
		_ = os.WriteFile(v.closePath, []byte("closed"), 0o644)
		_ = v.pipeW.Close()
		_ = v.pipeR.Close()

		v.stateMu.Lock()
		v.state = protocol.StateClosed
		ls := append([]func(protocol.SessionState, error){}, v.listeners...)
		v.stateMu.Unlock()
		for _, fn := range ls {
			if fn != nil {
				fn(protocol.StateClosed, nil)
			}
		}
	})
	return nil
}
