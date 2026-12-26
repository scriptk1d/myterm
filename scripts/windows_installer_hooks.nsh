; SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
; Custom NSIS lifecycle hooks for myterm Windows installer & uninstaller.
; 1. Preserves the user's original portable/service directory as the default $INSTDIR when
;    InstallLocation is not yet in HKCU (never forcing %LOCALAPPDATA%\Programs\myterm blindly),
;    while keeping MUI_PAGE_DIRECTORY interactive whenever /S is not requested.
; 2. Automatically stops myterm-mydesk-svc (LocalSystem service) before overwriting myterm.exe,
;    and pre-renames myterm.exe -> myterm.exe.old during silent (/S) in-app upgrades so NSIS
;    never silently skips updating myterm.exe.
; 3. Synchronizes myterm-mydesk-svc binPath to $INSTDIR\myterm.exe if installed, restarts it if
;    configured as AUTO_START, and removes myterm-mydesk-svc cleanly on Uninstall.

!macro customInit
  Push $0
  Push $1
  Push $2

  StrCpy $1 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists $1 myterm_init_ps_ready 0
  StrCpy $1 "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  myterm_init_ps_ready:
  IfFileExists $1 0 myterm_init_done

  InitPluginsDir

  ; If $INSTDIR fell back to the stock default ($LOCALAPPDATA\Programs\myterm) and myterm.exe is
  ; not installed there yet, detect any existing running myterm.exe or myterm-mydesk-svc folder
  ; so the directory picker defaults to the user's actual original directory.
  StrCmp $INSTDIR "$LOCALAPPDATA\Programs\myterm" 0 myterm_after_dir_detect
  IfFileExists "$INSTDIR\myterm.exe" myterm_after_dir_detect 0
  FileOpen $2 "$PLUGINSDIR\detect-orig-dir.ps1" w
  FileWrite $2 "$$ErrorActionPreference = 'SilentlyContinue'$\r$\n"
  FileWrite $2 "$$dir = ''$\r$\n"
  FileWrite $2 "$$proc = Get-CimInstance Win32_Process -Filter $\"Name='myterm.exe'$\" | Where-Object { $$_.ExecutablePath } | Select-Object -First 1$\r$\n"
  FileWrite $2 "if ($$proc -and $$proc.ExecutablePath) { $$dir = Split-Path -Parent $$proc.ExecutablePath }$\r$\n"
  FileWrite $2 "if (-not $$dir) {$\r$\n"
  FileWrite $2 "  $$svc = Get-CimInstance Win32_Service -Filter $\"Name='myterm-mydesk-svc'$\"$\r$\n"
  FileWrite $2 "  if ($$svc -and $$svc.PathName) {$\r$\n"
  FileWrite $2 "    $$p = $$svc.PathName.Trim()$\r$\n"
  FileWrite $2 "    if ($$p.StartsWith('$\"')) { $$exe = ($$p -split '$\"')[1] } else { $$exe = ($$p -split ' ')[0] }$\r$\n"
  FileWrite $2 "    if ($$exe -and (Test-Path -LiteralPath $$exe)) { $$dir = Split-Path -Parent $$exe }$\r$\n"
  FileWrite $2 "  }$\r$\n"
  FileWrite $2 "}$\r$\n"
  FileWrite $2 "if ($$dir -and (Test-Path -LiteralPath $$dir)) { [IO.File]::WriteAllText($$env:MYTERM_ORIG_DIR_OUT, $$dir.Trim(), [Text.UTF8Encoding]::new($$false)) }$\r$\n"
  FileClose $2
  Delete "$PLUGINSDIR\orig-dir.txt"
  System::Call 'Kernel32::SetEnvironmentVariable(t "MYTERM_ORIG_DIR_OUT", t "$PLUGINSDIR\orig-dir.txt")'
  nsExec::ExecToLog '"$1" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\detect-orig-dir.ps1"'
  Pop $0
  IfFileExists "$PLUGINSDIR\orig-dir.txt" 0 myterm_after_dir_detect
  FileOpen $2 "$PLUGINSDIR\orig-dir.txt" r
  FileRead $2 $0
  FileClose $2
  StrCmp $0 "" myterm_after_dir_detect
  StrCpy $INSTDIR $0

  myterm_after_dir_detect:
  ; Stop myterm-mydesk-svc if running so Session 0 LocalSystem never holds a lock on myterm.exe.
  FileOpen $2 "$PLUGINSDIR\pre-stop-svc.ps1" w
  FileWrite $2 "$$ErrorActionPreference = 'SilentlyContinue'$\r$\n"
  FileWrite $2 "$$svc = Get-Service -Name 'myterm-mydesk-svc' -ErrorAction SilentlyContinue$\r$\n"
  FileWrite $2 "if ($$null -ne $$svc -and $$svc.Status -ne 'Stopped') {$\r$\n"
  FileWrite $2 "  try { Stop-Service -Name 'myterm-mydesk-svc' -Force -ErrorAction Stop } catch {$\r$\n"
  FileWrite $2 "    Start-Process -FilePath 'sc.exe' -ArgumentList @('stop','myterm-mydesk-svc') -Verb RunAs -WindowStyle Hidden -Wait$\r$\n"
  FileWrite $2 "  }$\r$\n"
  FileWrite $2 "  for ($$i = 0; $$i -lt 30; $$i++) {$\r$\n"
  FileWrite $2 "    $$s = Get-Service -Name 'myterm-mydesk-svc' -ErrorAction SilentlyContinue$\r$\n"
  FileWrite $2 "    if (-not $$s -or $$s.Status -eq 'Stopped') { break }$\r$\n"
  FileWrite $2 "    Start-Sleep -Milliseconds 150$\r$\n"
  FileWrite $2 "  }$\r$\n"
  FileWrite $2 "}$\r$\n"
  FileClose $2
  nsExec::ExecToLog '"$1" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\pre-stop-svc.ps1"'
  Pop $0

  ; During silent (/S) upgrades, $INSTDIR is already final (no MUI_PAGE_DIRECTORY), so pre-rename
  ; any existing myterm.exe -> myterm.exe.old to guarantee File extraction writes a fresh binary.
  IfSilent 0 myterm_init_done
  IfFileExists "$INSTDIR\myterm.exe" 0 myterm_init_done
  Delete "$INSTDIR\myterm.exe.old"
  Rename "$INSTDIR\myterm.exe" "$INSTDIR\myterm.exe.old"

  myterm_init_done:
  Pop $2
  Pop $1
  Pop $0
!macroend

!macro customInstall
  Push $0
  Push $1
  Push $2

  Delete "$INSTDIR\myterm.exe.old"

  StrCpy $1 "$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
  IfFileExists $1 myterm_post_ps_ready 0
  StrCpy $1 "$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"
  myterm_post_ps_ready:
  IfFileExists $1 0 myterm_post_done

  InitPluginsDir
  FileOpen $2 "$PLUGINSDIR\post-sync-svc.ps1" w
  FileWrite $2 "$$ErrorActionPreference = 'SilentlyContinue'$\r$\n"
  FileWrite $2 "$$svc = Get-CimInstance Win32_Service -Filter $\"Name='myterm-mydesk-svc'$\"$\r$\n"
  FileWrite $2 "if ($$null -ne $$svc) {$\r$\n"
  FileWrite $2 "  $$exe = Join-Path $$env:MYTERM_INSTDIR 'myterm.exe'$\r$\n"
  FileWrite $2 "  $$pd = if ($$env:ProgramData) { $$env:ProgramData } else { 'C:\ProgramData' }$\r$\n"
  FileWrite $2 "  $$cfg = Join-Path $$pd 'myterm\mydesk_service.json'$\r$\n"
  FileWrite $2 "  $$wantPath = '$\"' + $$exe + '$\" --mydesk-service-run --mydesk-service-config $\"' + $$cfg + '$\"'$\r$\n"
  FileWrite $2 "  $$needCfg = ($$svc.PathName -and ($$svc.PathName.Trim() -ne $$wantPath))$\r$\n"
  FileWrite $2 "  $$needStart = ($$svc.StartMode -eq 'Auto')$\r$\n"
  FileWrite $2 "  if ($$needCfg -and (Test-Path -LiteralPath $$exe)) {$\r$\n"
  FileWrite $2 "    Start-Process -FilePath $$exe -ArgumentList @('--mydesk-service-install','--mydesk-service-config',$$cfg) -WindowStyle Hidden -Wait$\r$\n"
  FileWrite $2 "  } elseif ($$needStart) {$\r$\n"
  FileWrite $2 "    try { Start-Service -Name 'myterm-mydesk-svc' -ErrorAction Stop } catch {$\r$\n"
  FileWrite $2 "      Start-Process -FilePath 'sc.exe' -ArgumentList @('start','myterm-mydesk-svc') -Verb RunAs -WindowStyle Hidden -Wait$\r$\n"
  FileWrite $2 "    }$\r$\n"
  FileWrite $2 "  }$\r$\n"
  FileWrite $2 "}$\r$\n"
  FileClose $2
  System::Call 'Kernel32::SetEnvironmentVariable(t "MYTERM_INSTDIR", t "$INSTDIR")'
  nsExec::ExecToLog '"$1" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\post-sync-svc.ps1"'
  Pop $0

  myterm_post_done:
  ; Idempotently ensure Windows Defender Firewall inbound TCP/UDP rules for myterm.exe.
  nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="myterm Inbound (TCP)"'
  Pop $0
  Pop $0
  nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="myterm Inbound (UDP)"'
  Pop $0
  Pop $0
  nsExec::ExecToStack 'netsh advfirewall firewall add rule name="myterm Inbound (TCP)" dir=in action=allow program="$INSTDIR\myterm.exe" protocol=TCP localport=21118-21120 profile=private,domain enable=yes'
  Pop $0
  Pop $0
  nsExec::ExecToStack 'netsh advfirewall firewall add rule name="myterm Inbound (UDP)" dir=in action=allow program="$INSTDIR\myterm.exe" protocol=UDP localport=21118-21120,51820 profile=private,domain enable=yes'
  Pop $0
  Pop $0

  Pop $2
  Pop $1
  Pop $0
!macroend

!macro customUnInstallBefore
  Delete "$INSTDIR\myterm.exe.old"
  IfFileExists "$INSTDIR\myterm.exe" 0 myterm_uninst_svc_done
  nsExec::ExecToLog '"$INSTDIR\myterm.exe" --mydesk-service-uninstall'
  Pop $R0
  myterm_uninst_svc_done:
  nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="myterm Inbound (TCP)"'
  Pop $R0
  Pop $R0
  nsExec::ExecToStack 'netsh advfirewall firewall delete rule name="myterm Inbound (UDP)"'
  Pop $R0
  Pop $R0
!macroend
