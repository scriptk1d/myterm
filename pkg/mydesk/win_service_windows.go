//go:build windows

/**
 * @file win_service_windows.go
 * @brief 100% Pure-Go (`CGO_ENABLED=0`) Windows Service Control Manager (`advapi32.dll`) installer, controller,
 *        and `Session 0` `LocalSystem` active-session supervisor (`DuplicateTokenEx` + `SetTokenInformation(TokenSessionId)`
 *        + `CreateProcessAsUserW`), keeping MyDesk screen capture and HID input online across `Winlogon` lock screens,
 *        pre-login screens, UAC Secure Desktops, and disconnected `3389` RDP sessions.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"myterm/pkg/sysfallback"
)

const (
	scManagerConnect           uint32 = 0x0001
	scManagerCreateService     uint32 = 0x0002
	scManagerAllAccess         uint32 = 0xF003F

	serviceQueryStatus         uint32 = 0x0004
	serviceStartAccess         uint32 = 0x0010
	serviceStopAccess          uint32 = 0x0020
	serviceAllAccess           uint32 = 0xF01FF

	serviceWin32OwnProcess     uint32 = 0x00000010
	serviceAutoStart           uint32 = 0x00000002
	serviceErrorNormal         uint32 = 0x00000001

	serviceStopped             uint32 = 0x00000001
	serviceStartPending        uint32 = 0x00000002
	serviceStopPending         uint32 = 0x00000003
	serviceRunning             uint32 = 0x00000004

	serviceControlStop         uint32 = 0x00000001
	serviceControlInterrogate  uint32 = 0x00000004
	serviceControlShutdown     uint32 = 0x00000005
	serviceControlSessionChg   uint32 = 0x0000000E

	serviceAcceptStop          uint32 = 0x00000001
	serviceAcceptShutdown      uint32 = 0x00000004
	serviceAcceptSessionChange uint32 = 0x00000080

	serviceConfigDescription   uint32 = 1

	tokenAssignPrimary         uint32 = 0x0001
	tokenDuplicate             uint32 = 0x0002
	tokenImpersonate           uint32 = 0x0004
	tokenQueryAccess           uint32 = 0x0008
	tokenAdjustPrivileges      uint32 = 0x0020
	tokenAdjustDefault         uint32 = 0x0080
	tokenAdjustSessionID       uint32 = 0x0100
	tokenAllSessionSpawnAccess uint32 = tokenAssignPrimary | tokenDuplicate | tokenImpersonate | tokenQueryAccess | tokenAdjustPrivileges | tokenAdjustDefault | tokenAdjustSessionID

	securityImpersonationLevel uint32 = 2
	tokenTypePrimary           uint32 = 1
	tokenInfoSessionID         uint32 = 12
	sePrivilegeEnabled         uint32 = 0x00000002

	createUnicodeEnvironment   uint32 = 0x00000400
	normalPriorityClass        uint32 = 0x00000020
	waitTimeoutCode            uint32 = 0x00000102
)

var (
	procOpenSCManagerW            = uipiAdvapi32.NewProc("OpenSCManagerW")
	procCloseServiceHandle        = uipiAdvapi32.NewProc("CloseServiceHandle")
	procCreateServiceW            = uipiAdvapi32.NewProc("CreateServiceW")
	procOpenServiceW              = uipiAdvapi32.NewProc("OpenServiceW")
	procChangeServiceConfigW      = uipiAdvapi32.NewProc("ChangeServiceConfigW")
	procChangeServiceConfig2W     = uipiAdvapi32.NewProc("ChangeServiceConfig2W")
	procStartServiceW             = uipiAdvapi32.NewProc("StartServiceW")
	procControlService            = uipiAdvapi32.NewProc("ControlService")
	procDeleteService             = uipiAdvapi32.NewProc("DeleteService")
	procQueryServiceStatus        = uipiAdvapi32.NewProc("QueryServiceStatus")
	procStartServiceCtrlDispW     = uipiAdvapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHdlExW = uipiAdvapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus          = uipiAdvapi32.NewProc("SetServiceStatus")

	procDuplicateTokenEx          = uipiAdvapi32.NewProc("DuplicateTokenEx")
	procSetTokenInformation       = uipiAdvapi32.NewProc("SetTokenInformation")
	procLookupPrivilegeValueW     = uipiAdvapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges     = uipiAdvapi32.NewProc("AdjustTokenPrivileges")
	procCreateProcessAsUserW      = uipiAdvapi32.NewProc("CreateProcessAsUserW")

	procWaitForSingleObject       = uipiKernel32.NewProc("WaitForSingleObject")
	procTerminateProcess          = uipiKernel32.NewProc("TerminateProcess")
	procGetExitCodeProcess        = uipiKernel32.NewProc("GetExitCodeProcess")
)

type winServiceStatus struct {
	dwServiceType             uint32
	dwCurrentState            uint32
	dwControlsAccepted        uint32
	dwWin32ExitCode           uint32
	dwServiceSpecificExitCode uint32
	dwCheckPoint              uint32
	dwWaitHint                uint32
}

type winServiceTableEntryW struct {
	lpServiceName *uint16
	lpServiceProc uintptr
}

type winServiceDescriptionW struct {
	lpDescription *uint16
}

type winLUID struct {
	LowPart  uint32
	HighPart int32
}

type winTokenPrivileges1 struct {
	PrivilegeCount uint32
	Luid           winLUID
	Attributes     uint32
}

type winStartupInfoW struct {
	cb              uint32
	lpReserved      *uint16
	lpDesktop       *uint16
	lpTitle         *uint16
	dwX             uint32
	dwY             uint32
	dwXSize         uint32
	dwYSize         uint32
	dwXCountChars   uint32
	dwYCountChars   uint32
	dwFillAttribute uint32
	dwFlags         uint32
	wShowWindow     uint16
	cbReserved2     uint16
	lpReserved2     *byte
	hStdInput       uintptr
	hStdOutput      uintptr
	hStdError       uintptr
}

type winProcessInformation struct {
	hProcess    uintptr
	hThread     uintptr
	dwProcessId uint32
	dwThreadId  uint32
}

// QueryMyDeskWindowsServiceStatus queries the Windows SCM (`services.exe`) for `myterm-mydesk-svc` without requiring Administrator elevation.
func QueryMyDeskWindowsServiceStatus() WindowsServiceStatus {
	cfgPath := DefaultMyDeskServiceConfigPath()
	scm, _, _ := procOpenSCManagerW.Call(0, 0, uintptr(scManagerConnect))
	if scm == 0 {
		return WindowsServiceStatus{Supported: true, StateText: "scm_unavailable", ConfigPath: cfgPath}
	}
	defer procCloseServiceHandle.Call(scm)

	svcNamePtr, _ := syscall.UTF16PtrFromString(MyDeskWindowsServiceName)
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(svcNamePtr)), uintptr(serviceQueryStatus))
	if svc == 0 {
		return WindowsServiceStatus{
			Supported:  true,
			Installed:  false,
			Running:    false,
			StateText:  "not_installed",
			ConfigPath: cfgPath,
		}
	}
	defer procCloseServiceHandle.Call(svc)

	var st winServiceStatus
	r, _, _ := procQueryServiceStatus.Call(svc, uintptr(unsafe.Pointer(&st)))
	if r == 0 {
		return WindowsServiceStatus{
			Supported:  true,
			Installed:  true,
			Running:    false,
			StateText:  "unknown",
			ConfigPath: cfgPath,
		}
	}
	stateText := "stopped"
	running := false
	switch st.dwCurrentState {
	case serviceRunning:
		stateText = "running"
		running = true
	case serviceStartPending:
		stateText = "starting"
		running = true
	case serviceStopPending:
		stateText = "stopping"
	}
	return WindowsServiceStatus{
		Supported:  true,
		Installed:  true,
		Running:    running,
		StateText:  stateText,
		ConfigPath: cfgPath,
	}
}

func runElevatedSelfCommandAndWait(args string, timeout time.Duration) error {
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return errors.New("mydesk service: unable to resolve myterm executable path")
	}
	verbPtr, _ := syscall.UTF16PtrFromString("runas")
	filePtr, _ := syscall.UTF16PtrFromString(exePath)
	paramPtr, _ := syscall.UTF16PtrFromString(args)

	var sei winShellExecuteInfoW
	sei.cbSize = uint32(unsafe.Sizeof(sei))
	sei.fMask = winSEE_MASK_NOCLOSEPROCESS
	sei.lpVerb = verbPtr
	sei.lpFile = filePtr
	sei.lpParameters = paramPtr
	sei.nShow = winSWHide

	r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if r == 0 {
		if callErr != nil {
			return callErr
		}
		return errors.New("windows UAC elevation was declined")
	}
	if sei.hProcess != 0 {
		defer procCloseHandle.Call(sei.hProcess)
		ms := uint32(timeout.Milliseconds())
		if ms == 0 {
			ms = 15000
		}
		_, _, _ = procWaitForSingleObject.Call(sei.hProcess, uintptr(ms))
		var exitCode uint32
		if gr, _, _ := procGetExitCodeProcess.Call(sei.hProcess, uintptr(unsafe.Pointer(&exitCode))); gr != 0 && exitCode != 0 && exitCode != 259 {
			return fmt.Errorf("elevated service helper exited with code %d", exitCode)
		}
	}
	return nil
}

// InstallAndStartMyDeskWindowsService installs (or updates) and starts `myterm-mydesk-svc` running as `LocalSystem` (`NT AUTHORITY\SYSTEM`).
// When called from a non-elevated user GUI, it automatically elevates via UAC (`"runas"`).
func InstallAndStartMyDeskWindowsService(cfg ServiceHostFileConfig) error {
	dstCfgPath := DefaultMyDeskServiceConfigPath()
	if !IsCurrentProcessElevated() {
		stageBase := os.TempDir()
		if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
			privBase := filepath.Join(localApp, "myterm", "staging")
			if os.MkdirAll(privBase, 0o700) == nil {
				stageBase = privBase
			}
		}
		stageDir, err := os.MkdirTemp(stageBase, "mydesk-svc-bootstrap-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stageDir)
		if err := hardenServiceStagingDirDACL(stageDir); err != nil {
			return fmt.Errorf("mydesk service: harden bootstrap dir ACL: %w", err)
		}
		tmpBootstrap := filepath.Join(stageDir, "bootstrap.json")
		if err := SaveMyDeskServiceConfigFile(tmpBootstrap, cfg); err != nil {
			return err
		}
		_ = hardenServiceStagingDirDACL(tmpBootstrap)
		args := "--mydesk-service-install --mydesk-service-config " + syscall.EscapeArg(tmpBootstrap)
		if err := runElevatedSelfCommandAndWait(args, 20*time.Second); err != nil {
			return err
		}
		st := QueryMyDeskWindowsServiceStatus()
		if !st.Installed || !st.Running {
			return errors.New("mydesk service installation did not reach running state")
		}
		return nil
	}

	_ = os.MkdirAll(filepath.Dir(dstCfgPath), 0o700)
	_ = hardenServiceStagingDirDACL(filepath.Dir(dstCfgPath))
	if err := SaveMyDeskServiceConfigFile(dstCfgPath, cfg); err != nil {
		return fmt.Errorf("save service config %s: %w", dstCfgPath, err)
	}
	_ = hardenServiceStagingDirDACL(dstCfgPath)
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return errors.New("mydesk service: unable to resolve executable path")
	}
	binCmd := syscall.EscapeArg(exePath) + " --mydesk-service-run --mydesk-service-config " + syscall.EscapeArg(dstCfgPath)

	scm, _, openErr := procOpenSCManagerW.Call(0, 0, uintptr(scManagerAllAccess))
	if scm == 0 {
		return fmt.Errorf("OpenSCManagerW failed: %w", openErr)
	}
	defer procCloseServiceHandle.Call(scm)

	svcNamePtr, _ := syscall.UTF16PtrFromString(MyDeskWindowsServiceName)
	dispNamePtr, _ := syscall.UTF16PtrFromString(MyDeskWindowsServiceDisplay)
	binCmdPtr, _ := syscall.UTF16PtrFromString(binCmd)

	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(svcNamePtr)), uintptr(serviceAllAccess))
	if svc != 0 {
		var curSt winServiceStatus
		_, _, _ = procControlService.Call(svc, uintptr(serviceControlStop), uintptr(unsafe.Pointer(&curSt)))
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if qr, _, _ := procQueryServiceStatus.Call(svc, uintptr(unsafe.Pointer(&curSt))); qr == 0 || curSt.dwCurrentState == serviceStopped {
				break
			}
			time.Sleep(120 * time.Millisecond)
		}
		cr, _, chgErr := procChangeServiceConfigW.Call(
			svc,
			uintptr(serviceWin32OwnProcess),
			uintptr(serviceAutoStart),
			uintptr(serviceErrorNormal),
			uintptr(unsafe.Pointer(binCmdPtr)),
			0, 0, 0, 0, 0,
			uintptr(unsafe.Pointer(dispNamePtr)),
		)
		if cr == 0 {
			procCloseServiceHandle.Call(svc)
			return fmt.Errorf("ChangeServiceConfigW failed: %w", chgErr)
		}
	} else {
		var createErr error
		svc, _, createErr = procCreateServiceW.Call(
			scm,
			uintptr(unsafe.Pointer(svcNamePtr)),
			uintptr(unsafe.Pointer(dispNamePtr)),
			uintptr(serviceAllAccess),
			uintptr(serviceWin32OwnProcess),
			uintptr(serviceAutoStart),
			uintptr(serviceErrorNormal),
			uintptr(unsafe.Pointer(binCmdPtr)),
			0, 0, 0,
			0, // NULL = LocalSystem (`NT AUTHORITY\SYSTEM`)
			0,
		)
		if svc == 0 {
			return fmt.Errorf("CreateServiceW failed: %w", createErr)
		}
	}
	defer procCloseServiceHandle.Call(svc)

	descStr := "Provides zero-trust E2EE MyDesk remote desktop capture and HID control across Windows lock screens (Winlogon), UAC Secure Desktops, and disconnected RDP 3389 sessions."
	descPtr, _ := syscall.UTF16PtrFromString(descStr)
	descStruct := winServiceDescriptionW{lpDescription: descPtr}
	_, _, _ = procChangeServiceConfig2W.Call(svc, uintptr(serviceConfigDescription), uintptr(unsafe.Pointer(&descStruct)))

	sr, _, startErr := procStartServiceW.Call(svc, 0, 0)
	if sr == 0 && !errors.Is(startErr, syscall.Errno(1056)) { // 1056 = ERROR_SERVICE_ALREADY_RUNNING
		return fmt.Errorf("StartServiceW failed: %w", startErr)
	}
	_ = EnsureMyDeskFirewallRules(exePath)
	return nil
}

// StopMyDeskWindowsService stops the running `myterm-mydesk-svc` Windows Service without deleting its registration,
// allowing the unified MyDesk Remote Control toggle switch to stop and later re-start the service cleanly.
func StopMyDeskWindowsService() error {
	if !IsCurrentProcessElevated() {
		st := QueryMyDeskWindowsServiceStatus()
		if !st.Installed || !st.Running {
			return nil
		}
		if err := runElevatedSelfCommandAndWait("--mydesk-service-stop", 15*time.Second); err != nil {
			return err
		}
		if QueryMyDeskWindowsServiceStatus().Running {
			return errors.New("mydesk service stop did not complete")
		}
		return nil
	}

	scm, _, openErr := procOpenSCManagerW.Call(0, 0, uintptr(scManagerConnect))
	if scm == 0 {
		return fmt.Errorf("OpenSCManagerW failed: %w", openErr)
	}
	defer procCloseServiceHandle.Call(scm)

	svcNamePtr, _ := syscall.UTF16PtrFromString(MyDeskWindowsServiceName)
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(svcNamePtr)), uintptr(serviceStopAccess|serviceQueryStatus))
	if svc == 0 {
		return nil
	}
	defer procCloseServiceHandle.Call(svc)

	var st winServiceStatus
	_, _, _ = procControlService.Call(svc, uintptr(serviceControlStop), uintptr(unsafe.Pointer(&st)))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if qr, _, _ := procQueryServiceStatus.Call(svc, uintptr(unsafe.Pointer(&st))); qr == 0 || st.dwCurrentState == serviceStopped {
			return nil
		}
		time.Sleep(120 * time.Millisecond)
	}
	return nil
}

// StartInstalledMyDeskWindowsServiceNoElevate starts an already-installed `myterm-mydesk-svc` via SCM
// WITHOUT triggering UAC (`"runas"`) elevation, satisfying the zero-implicit-elevation CLI contract.
func StartInstalledMyDeskWindowsServiceNoElevate() error {
	scm, _, openErr := procOpenSCManagerW.Call(0, 0, uintptr(scManagerConnect))
	if scm == 0 {
		return fmt.Errorf("OpenSCManagerW failed: %w", openErr)
	}
	defer procCloseServiceHandle.Call(scm)

	svcNamePtr, _ := syscall.UTF16PtrFromString(MyDeskWindowsServiceName)
	svc, _, sErr := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(svcNamePtr)), uintptr(serviceStartAccess|serviceQueryStatus))
	if svc == 0 {
		return fmt.Errorf("OpenServiceW(SERVICE_START) denied or not installed: %w", sErr)
	}
	defer procCloseServiceHandle.Call(svc)

	sr, _, startErr := procStartServiceW.Call(svc, 0, 0)
	if sr == 0 && !errors.Is(startErr, syscall.Errno(1056)) {
		return fmt.Errorf("StartServiceW failed: %w", startErr)
	}
	return nil
}

// StopInstalledMyDeskWindowsServiceNoElevate stops `myterm-mydesk-svc` via SCM WITHOUT triggering UAC elevation.
func StopInstalledMyDeskWindowsServiceNoElevate() error {
	scm, _, openErr := procOpenSCManagerW.Call(0, 0, uintptr(scManagerConnect))
	if scm == 0 {
		return fmt.Errorf("OpenSCManagerW failed: %w", openErr)
	}
	defer procCloseServiceHandle.Call(scm)

	svcNamePtr, _ := syscall.UTF16PtrFromString(MyDeskWindowsServiceName)
	svc, _, sErr := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(svcNamePtr)), uintptr(serviceStopAccess|serviceQueryStatus))
	if svc == 0 {
		return fmt.Errorf("OpenServiceW(SERVICE_STOP) denied or not installed: %w", sErr)
	}
	defer procCloseServiceHandle.Call(svc)

	var st winServiceStatus
	_, _, _ = procControlService.Call(svc, uintptr(serviceControlStop), uintptr(unsafe.Pointer(&st)))
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if qr, _, _ := procQueryServiceStatus.Call(svc, uintptr(unsafe.Pointer(&st))); qr == 0 || st.dwCurrentState == serviceStopped {
			return nil
		}
		time.Sleep(120 * time.Millisecond)
	}
	return nil
}

// StopAndUninstallMyDeskWindowsService stops and deletes `myterm-mydesk-svc` from the Windows SCM.
func StopAndUninstallMyDeskWindowsService() error {
	if !IsCurrentProcessElevated() {
		if err := runElevatedSelfCommandAndWait("--mydesk-service-uninstall", 15*time.Second); err != nil {
			return err
		}
		if QueryMyDeskWindowsServiceStatus().Installed {
			return errors.New("mydesk service uninstall did not complete")
		}
		return nil
	}

	scm, _, openErr := procOpenSCManagerW.Call(0, 0, uintptr(scManagerAllAccess))
	if scm == 0 {
		return fmt.Errorf("OpenSCManagerW failed: %w", openErr)
	}
	defer procCloseServiceHandle.Call(scm)

	svcNamePtr, _ := syscall.UTF16PtrFromString(MyDeskWindowsServiceName)
	svc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(svcNamePtr)), uintptr(serviceAllAccess))
	if svc == 0 {
		return nil
	}
	defer procCloseServiceHandle.Call(svc)

	var st winServiceStatus
	_, _, _ = procControlService.Call(svc, uintptr(serviceControlStop), uintptr(unsafe.Pointer(&st)))
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if qr, _, _ := procQueryServiceStatus.Call(svc, uintptr(unsafe.Pointer(&st))); qr == 0 || st.dwCurrentState == serviceStopped {
			break
		}
		time.Sleep(120 * time.Millisecond)
	}
	dr, _, delErr := procDeleteService.Call(svc)
	if dr == 0 && !errors.Is(delErr, syscall.Errno(1072)) { // 1072 = ERROR_SERVICE_MARKED_FOR_DELETE
		return fmt.Errorf("DeleteService failed: %w", delErr)
	}
	_ = RemoveMyDeskFirewallRules()
	return nil
}

// --- Session 0 Service Control Dispatcher & Active Interactive Session Agent Spawner ---

var (
	svcGlobalMu       sync.Mutex
	svcStatusHandle   uintptr
	svcStopCh         chan struct{}
	svcSessionWakeCh  chan struct{}
	svcConfigFilePath string
	svcMainCallback   uintptr
	svcCtrlCallback   uintptr
	svcCallbackOnce   sync.Once
)

func reportSCMStatus(state uint32, win32Exit uint32, waitHintMs uint32) {
	if svcStatusHandle == 0 {
		return
	}
	var accepted uint32
	if state == serviceRunning {
		accepted = serviceAcceptStop | serviceAcceptShutdown | serviceAcceptSessionChange
	}
	st := winServiceStatus{
		dwServiceType:      serviceWin32OwnProcess,
		dwCurrentState:     state,
		dwControlsAccepted: accepted,
		dwWin32ExitCode:    win32Exit,
		dwWaitHint:         waitHintMs,
	}
	_, _, _ = procSetServiceStatus.Call(svcStatusHandle, uintptr(unsafe.Pointer(&st)))
}

func myDeskServiceCtrlHandlerEx(control, eventType, eventData, context uintptr) uintptr {
	_ = eventType
	_ = eventData
	_ = context
	switch uint32(control) {
	case serviceControlStop, serviceControlShutdown:
		reportSCMStatus(serviceStopPending, 0, 5000)
		svcGlobalMu.Lock()
		ch := svcStopCh
		svcStopCh = nil
		svcGlobalMu.Unlock()
		if ch != nil {
			close(ch)
		}
		return 0
	case serviceControlSessionChg:
		select {
		case svcSessionWakeCh <- struct{}{}:
		default:
		}
		return 0
	case serviceControlInterrogate:
		return 0
	default:
		return 120 // ERROR_CALL_NOT_IMPLEMENTED
	}
}

func myDeskServiceMainEntry(argc uintptr, argv uintptr) uintptr {
	_ = argc
	_ = argv
	svcNamePtr, _ := syscall.UTF16PtrFromString(MyDeskWindowsServiceName)
	hdl, _, _ := procRegisterServiceCtrlHdlExW.Call(
		uintptr(unsafe.Pointer(svcNamePtr)),
		svcCtrlCallback,
		0,
	)
	if hdl == 0 {
		return 0
	}
	svcStatusHandle = hdl
	reportSCMStatus(serviceStartPending, 0, 4000)

	svcGlobalMu.Lock()
	stopCh := svcStopCh
	cfgPath := svcConfigFilePath
	svcGlobalMu.Unlock()

	reportSCMStatus(serviceRunning, 0, 0)
	runSession0ActiveDesktopSupervisor(stopCh, cfgPath)
	reportSCMStatus(serviceStopped, 0, 0)
	return 0
}

func enableTokenPrivilegeByName(tok uintptr, privName string) {
	namePtr, err := syscall.UTF16PtrFromString(privName)
	if err != nil {
		return
	}
	var luid winLUID
	r, _, _ := procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&luid)))
	if r == 0 {
		return
	}
	tp := winTokenPrivileges1{
		PrivilegeCount: 1,
		Luid:           luid,
		Attributes:     sePrivilegeEnabled,
	}
	_, _, _ = procAdjustTokenPrivileges.Call(tok, 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
}

// resolveBestInteractiveSessionID inspects all WTS sessions from Session 0:
//  1. If any non-0 RDP session just entered `WTSDisconnected` and `autoHandoff` is true, invokes `HandoffSessionToConsole`
//     so the disconnected user desktop attaches to `console` immediately.
//  2. Prefers an active (`WTSActive`) interactive session (covering both Console and active RDP); otherwise falls back to
//     `WTSGetActiveConsoleSessionId()` (which covers the physical/virtual `Winlogon` login/lock screen even when nobody is logged in).
func resolveBestInteractiveSessionID(autoHandoff bool, lastHandoffAt *time.Time) (uint32, bool) {
	conSID := activeConsoleSessionID()
	if procWTSEnumerateSessionsW.Find() == nil {
		var pInfo *wtsSessionInfoW
		var count uint32
		r, _, _ := procWTSEnumerateSessionsW.Call(
			wtsCurrentServerHandle,
			0,
			1,
			uintptr(unsafe.Pointer(&pInfo)),
			uintptr(unsafe.Pointer(&count)),
		)
		if r != 0 && pInfo != nil && count > 0 {
			defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(pInfo)))
			entries := unsafe.Slice(pInfo, int(count))
			var firstActive uint32
			hasActive := false
			for _, e := range entries {
				if e.SessionId == 0 || e.SessionId == 65536 {
					continue
				}
				if e.State == wtsStateDisconnected && autoHandoff && time.Since(*lastHandoffAt) >= 8*time.Second {
					*lastHandoffAt = time.Now()
					_ = HandoffSessionToConsole(e.SessionId)
				}
				if e.State == wtsStateActive && !hasActive {
					firstActive = e.SessionId
					hasActive = true
				}
			}
			if hasActive {
				return firstActive, true
			}
		}
	}
	if conSID != 0 && conSID != 0xFFFFFFFF {
		return conSID, true
	}
	return 0, false
}

func spawnSystemAgentInInteractiveSession(sessionID uint32, exePath, configPath string) (uintptr, error) {
	curProc, _, _ := procGetCurrentProcess.Call()
	var procTok uintptr
	r, _, openErr := procOpenProcessToken.Call(curProc, uintptr(tokenAllSessionSpawnAccess), uintptr(unsafe.Pointer(&procTok)))
	if r == 0 || procTok == 0 {
		return 0, fmt.Errorf("OpenProcessToken failed: %w", openErr)
	}
	defer procCloseHandle.Call(procTok)

	for _, priv := range []string{"SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege"} {
		enableTokenPrivilegeByName(procTok, priv)
	}

	var dupTok uintptr
	dr, _, dupErr := procDuplicateTokenEx.Call(
		procTok,
		uintptr(tokenAllSessionSpawnAccess),
		0,
		uintptr(securityImpersonationLevel),
		uintptr(tokenTypePrimary),
		uintptr(unsafe.Pointer(&dupTok)),
	)
	if dr == 0 || dupTok == 0 {
		return 0, fmt.Errorf("DuplicateTokenEx failed: %w", dupErr)
	}
	defer procCloseHandle.Call(dupTok)

	sidVal := sessionID
	sr, _, setErr := procSetTokenInformation.Call(
		dupTok,
		uintptr(tokenInfoSessionID),
		uintptr(unsafe.Pointer(&sidVal)),
		unsafe.Sizeof(sidVal),
	)
	if sr == 0 {
		return 0, fmt.Errorf("SetTokenInformation(TokenSessionId=%d) failed: %w", sessionID, setErr)
	}

	cmdLine := fmt.Sprintf(`"%s" --mydesk-session-host --mydesk-service-config "%s"`, exePath, configPath)
	cmdUTF16, err := syscall.UTF16FromString(cmdLine)
	if err != nil {
		return 0, err
	}
	deskPtr, _ := syscall.UTF16PtrFromString(`winsta0\default`)
	workDirPtr, _ := syscall.UTF16PtrFromString(filepath.Dir(exePath))

	var si winStartupInfoW
	si.cb = uint32(unsafe.Sizeof(si))
	si.lpDesktop = deskPtr
	si.dwFlags = winStartFUseShowWindow | winStartFForceOffFeedback
	si.wShowWindow = uint16(winSWHide)

	var pi winProcessInformation
	cr, _, createErr := procCreateProcessAsUserW.Call(
		dupTok,
		0,
		uintptr(unsafe.Pointer(&cmdUTF16[0])),
		0,
		0,
		0,
		uintptr(winCreateNoWindowFlag|createUnicodeEnvironment|normalPriorityClass),
		0,
		uintptr(unsafe.Pointer(workDirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if cr == 0 || pi.hProcess == 0 {
		return 0, fmt.Errorf("CreateProcessAsUserW(session=%d) failed: %w", sessionID, createErr)
	}
	if pi.hThread != 0 {
		procCloseHandle.Call(pi.hThread)
	}
	return pi.hProcess, nil
}

func isProcessHandleAlive(hProc uintptr) bool {
	if hProc == 0 {
		return false
	}
	r, _, _ := procWaitForSingleObject.Call(hProc, 0)
	return uint32(r) == waitTimeoutCode
}

func terminateAndCloseProcessHandle(hProc uintptr) {
	if hProc == 0 {
		return
	}
	_, _, _ = procTerminateProcess.Call(hProc, 0)
	_, _, _ = procWaitForSingleObject.Call(hProc, 1500)
	procCloseHandle.Call(hProc)
}

func runSession0ActiveDesktopSupervisor(stopCh <-chan struct{}, configPath string) {
	exePath, err := os.Executable()
	if err != nil || strings.TrimSpace(exePath) == "" {
		return
	}
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultMyDeskServiceConfigPath()
	}

	var childHandle uintptr
	var childSessionID uint32
	var lastHandoffAt time.Time

	defer func() {
		terminateAndCloseProcessHandle(childHandle)
	}()

	ticker := time.NewTicker(1200 * time.Millisecond)
	defer ticker.Stop()

	checkAndEnsureWorker := func() {
		autoHandoff := true
		if cfg, cErr := LoadMyDeskServiceConfigFile(configPath); cErr == nil {
			autoHandoff = cfg.AutoConsoleHandoff
		}
		targetSID, ok := resolveBestInteractiveSessionID(autoHandoff, &lastHandoffAt)
		if !ok {
			return
		}
		if childHandle != 0 && childSessionID == targetSID && isProcessHandleAlive(childHandle) {
			return
		}
		if childHandle != 0 {
			terminateAndCloseProcessHandle(childHandle)
			childHandle = 0
			childSessionID = 0
		}
		if h, sErr := spawnSystemAgentInInteractiveSession(targetSID, exePath, configPath); sErr == nil && h != 0 {
			childHandle = h
			childSessionID = targetSID
		}
	}

	checkAndEnsureWorker()
	for {
		select {
		case <-stopCh:
			return
		case <-svcSessionWakeCh:
			checkAndEnsureWorker()
		case <-ticker.C:
			checkAndEnsureWorker()
		}
	}
}

// RunMyDeskWindowsServiceDispatcher attaches to the Windows Service Control Manager (`StartServiceCtrlDispatcherW`)
// when invoked by `services.exe` with `--mydesk-service-run`.
func RunMyDeskWindowsServiceDispatcher(configPath string) error {
	svcCallbackOnce.Do(func() {
		svcMainCallback = syscall.NewCallback(myDeskServiceMainEntry)
		svcCtrlCallback = syscall.NewCallback(myDeskServiceCtrlHandlerEx)
	})

	svcGlobalMu.Lock()
	svcStopCh = make(chan struct{})
	svcSessionWakeCh = make(chan struct{}, 4)
	if strings.TrimSpace(configPath) == "" {
		svcConfigFilePath = DefaultMyDeskServiceConfigPath()
	} else {
		svcConfigFilePath = strings.TrimSpace(configPath)
	}
	svcGlobalMu.Unlock()

	svcNamePtr, err := syscall.UTF16PtrFromString(MyDeskWindowsServiceName)
	if err != nil {
		return err
	}
	table := [2]winServiceTableEntryW{
		{lpServiceName: svcNamePtr, lpServiceProc: svcMainCallback},
		{lpServiceName: nil, lpServiceProc: 0},
	}
	r, _, callErr := procStartServiceCtrlDispW.Call(uintptr(unsafe.Pointer(&table[0])))
	if r == 0 {
		if callErr != nil {
			return fmt.Errorf("StartServiceCtrlDispatcherW failed: %w", callErr)
		}
		return errors.New("StartServiceCtrlDispatcherW failed")
	}
	return nil
}

const (
	myDeskFirewallRuleTCP = "myterm Inbound (TCP)"
	myDeskFirewallRuleUDP = "myterm Inbound (UDP)"
)

func runNetshFirewall(timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "netsh", args...)
	sysfallback.HideSubprocessWindow(cmd)
	return cmd.CombinedOutput()
}

// EnsureMyDeskFirewallRules idempotently adds inbound TCP and UDP allow rules for exePath.
func EnsureMyDeskFirewallRules(exePath string) error {
	clean := strings.TrimSpace(exePath)
	if clean == "" {
		if p, err := os.Executable(); err == nil {
			clean = strings.TrimSpace(p)
		}
	}
	if clean == "" {
		return errors.New("mydesk firewall: empty executable path")
	}
	if abs, err := filepath.Abs(clean); err == nil {
		clean = abs
	}
	_ = RemoveMyDeskFirewallRules()

	var firstErr error
	for _, spec := range []struct {
		name  string
		proto string
		ports string
	}{
		{name: myDeskFirewallRuleTCP, proto: "TCP", ports: "21118-21120"},
		{name: myDeskFirewallRuleUDP, proto: "UDP", ports: "21118-21120,51820"},
	} {
		out, err := runNetshFirewall(
			8*time.Second,
			"advfirewall", "firewall", "add", "rule",
			"name="+spec.name,
			"dir=in",
			"action=allow",
			"program="+clean,
			"protocol="+spec.proto,
			"localport="+spec.ports,
			"profile=private,domain",
			"enable=yes",
		)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("netsh add %s failed: %w (%s)", spec.name, err, strings.TrimSpace(string(out)))
		}
	}
	return firstErr
}

// RemoveMyDeskFirewallRules removes myterm's inbound TCP and UDP firewall rules idempotently.
func RemoveMyDeskFirewallRules() error {
	for _, name := range []string{myDeskFirewallRuleTCP, myDeskFirewallRuleUDP} {
		_, _ = runNetshFirewall(6*time.Second, "advfirewall", "firewall", "delete", "rule", "name="+name)
	}
	return nil
}

// HasMyDeskFirewallRule checks whether an active inbound firewall rule exists for exePath.
func HasMyDeskFirewallRule(exePath string) bool {
	clean := strings.TrimSpace(exePath)
	if clean != "" {
		if abs, err := filepath.Abs(clean); err == nil {
			clean = abs
		}
	}
	for _, name := range []string{myDeskFirewallRuleTCP, myDeskFirewallRuleUDP} {
		out, err := runNetshFirewall(5*time.Second, "advfirewall", "firewall", "show", "rule", "name="+name, "verbose")
		if err != nil {
			continue
		}
		txt := strings.ToLower(string(out))
		if strings.Contains(txt, strings.ToLower(name)) {
			if clean == "" || strings.Contains(txt, strings.ToLower(clean)) {
				return true
			}
		}
	}
	return false
}

func hardenServiceStagingDirDACL(path string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}
