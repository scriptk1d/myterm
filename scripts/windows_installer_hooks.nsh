; SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
; Custom NSIS lifecycle hooks for myterm Windows installer & uninstaller.
; Implemented purely with native NSIS registry/file primitives and sc.exe (zero temporary script files
; in %TEMP%, zero external script-engine spawns, and zero unsolicited firewall edits)
; so Windows antivirus / EDR heuristics never flag the setup package as a script dropper.
;
; 1. Preserves the user's original portable/service directory as the default $INSTDIR when
;    InstallLocation is not yet in HKCU (never forcing %LOCALAPPDATA%\Programs\myterm blindly),
;    while keeping MUI_PAGE_DIRECTORY interactive whenever /S is not requested.
; 2. Automatically stops myterm-mydesk-svc before overwriting myterm.exe, and pre-renames
;    myterm.exe -> myterm.exe.old during silent (/S) upgrades so NSIS always writes a fresh binary.
; 3. Synchronizes myterm-mydesk-svc binPath to $INSTDIR\myterm.exe if installed, restarts it if
;    configured as AUTO_START, and removes myterm-mydesk-svc cleanly on Uninstall.

!macro customInit
  Push $0
  Push $1
  Push $2
  Push $3

  ; If $INSTDIR fell back to the stock default ($LOCALAPPDATA\Programs\myterm) and myterm.exe is
  ; not installed there yet, inspect HKLM\SYSTEM\CurrentControlSet\Services\myterm-mydesk-svc ImagePath
  ; so the directory picker defaults to the user's actual existing directory.
  StrCmp $INSTDIR "$LOCALAPPDATA\Programs\myterm" 0 myterm_after_dir_detect
  IfFileExists "$INSTDIR\myterm.exe" myterm_after_dir_detect 0

  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Services\myterm-mydesk-svc" "ImagePath"
  StrCmp $0 "" myterm_after_dir_detect 0

  ; Extract executable path from quoted '"C:\Path\myterm.exe" --mydesk-service-run ...'
  StrCpy $1 $0 1
  StrCmp $1 '"' 0 myterm_after_dir_detect
  StrCpy $0 $0 "" 1
  StrCpy $2 0
  myterm_find_quote_loop:
    StrCpy $1 $0 1 $2
    StrCmp $1 "" myterm_after_dir_detect
    StrCmp $1 '"' myterm_found_exe_quote
    IntOp $2 $2 + 1
    Goto myterm_find_quote_loop
  myterm_found_exe_quote:
  StrCpy $0 $0 $2
  IfFileExists "$0" 0 myterm_after_dir_detect

  ; Strip trailing \myterm.exe to obtain the parent folder
  StrLen $2 $0
  myterm_find_slash_loop:
    IntOp $2 $2 - 1
    IntCmp $2 0 myterm_after_dir_detect myterm_after_dir_detect 0
    StrCpy $1 $0 1 $2
    StrCmp $1 "\" myterm_found_parent_dir
    Goto myterm_find_slash_loop
  myterm_found_parent_dir:
  StrCpy $3 $0 $2
  IfFileExists "$3\*.*" 0 myterm_after_dir_detect
  StrCpy $INSTDIR $3

  myterm_after_dir_detect:
  ; Stop myterm-mydesk-svc if registered in SCM so Session 0 never holds a lock on myterm.exe.
  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Services\myterm-mydesk-svc" "ImagePath"
  StrCmp $0 "" myterm_after_pre_stop 0
  IfFileExists "$INSTDIR\myterm.exe" 0 myterm_sc_stop_fallback
  nsExec::ExecToStack '"$INSTDIR\myterm.exe" --mydesk-service-stop'
  Pop $1
  Pop $1
  Goto myterm_wait_svc_release
  myterm_sc_stop_fallback:
  nsExec::ExecToStack '"$SYSDIR\sc.exe" stop myterm-mydesk-svc'
  Pop $1
  Pop $1
  myterm_wait_svc_release:
  Sleep 500

  myterm_after_pre_stop:
  ; During silent (/S) upgrades, $INSTDIR is already final, so pre-rename any existing
  ; myterm.exe -> myterm.exe.old to guarantee File extraction writes a fresh binary.
  IfSilent 0 myterm_init_done
  IfFileExists "$INSTDIR\myterm.exe" 0 myterm_init_done
  Delete "$INSTDIR\myterm.exe.old"
  Rename "$INSTDIR\myterm.exe" "$INSTDIR\myterm.exe.old"

  myterm_init_done:
  Pop $3
  Pop $2
  Pop $1
  Pop $0
!macroend

!macro customInstall
  Push $0
  Push $1
  Push $2

  Delete "$INSTDIR\myterm.exe.old"

  ; Only touch SCM if the user previously installed the unattended myterm-mydesk-svc service.
  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Services\myterm-mydesk-svc" "ImagePath"
  StrCmp $0 "" myterm_post_done 0

  ReadEnvStr $1 "ProgramData"
  StrCmp $1 "" 0 +2
  StrCpy $1 "C:\ProgramData"
  StrCpy $2 '"$INSTDIR\myterm.exe" --mydesk-service-run --mydesk-service-config "$1\myterm\mydesk_service.json"'

  StrCmp $0 $2 myterm_svc_path_matches 0
  IfFileExists "$INSTDIR\myterm.exe" 0 myterm_post_done
  nsExec::ExecToStack '"$INSTDIR\myterm.exe" --mydesk-service-install --mydesk-service-config "$1\myterm\mydesk_service.json"'
  Pop $0
  Pop $0
  Goto myterm_post_done

  myterm_svc_path_matches:
  ; Start == 2 corresponds to SERVICE_AUTO_START
  ReadRegDWORD $0 HKLM "SYSTEM\CurrentControlSet\Services\myterm-mydesk-svc" "Start"
  IntCmp $0 2 0 myterm_post_done myterm_post_done
  nsExec::ExecToStack '"$SYSDIR\sc.exe" start myterm-mydesk-svc'
  Pop $0
  Pop $0

  myterm_post_done:
  Pop $2
  Pop $1
  Pop $0
!macroend

!macro customUnInstallBefore
  Delete "$INSTDIR\myterm.exe.old"
  ReadRegStr $R0 HKLM "SYSTEM\CurrentControlSet\Services\myterm-mydesk-svc" "ImagePath"
  StrCmp $R0 "" myterm_uninst_svc_done 0
  IfFileExists "$INSTDIR\myterm.exe" 0 myterm_uninst_svc_done
  nsExec::ExecToLog '"$INSTDIR\myterm.exe" --mydesk-service-uninstall'
  Pop $R0
  myterm_uninst_svc_done:
!macroend
