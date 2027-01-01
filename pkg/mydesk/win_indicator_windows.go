// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

/**
 * @file win_indicator_windows.go
 * @brief Lightweight zero-CGO Win32 topmost collapsible bottom-right status and local viewer-approval banner
 *        for unattended Windows `--mydesk-session-host` and independent user-session `Background` Host sessions.
 *        Presents interactive `Allow Control` / `View Only` / `Reject` buttons for incoming approval requests,
 *        live session duration, `Disconnect`, and explicit `Stop Service` controls without requiring the Workbench main window.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winWS_POPUP          = 0x80000000
	winWS_VISIBLE        = 0x10000000
	winWS_CHILD          = 0x40000000
	winWS_BORDER         = 0x00800000
	winBS_PUSHBUTTON     = 0x00000000
	winSS_LEFT           = 0x00000000
	winEX_TOPMOST        = 0x00000008
	winEX_TOOLWINDOW     = 0x00000080
	winEX_NOACTIVATE     = 0x08000000
	winWM_DESTROY        = winIndWMDestroy
	winWM_COMMAND        = 0x0111
	winWM_TIMER          = 0x0113
	winWM_CTLCOLORSTATIC = 0x0138
	winWM_CLOSE          = winIndWMClose
	winWM_APP_SHUTDOWN   = winIndWMAppShutdown
	winWM_NCHITTEST      = 0x0084
	winHTCLIENT          = 1
	winHTCAPTION         = 2
	winSW_HIDE           = 0
	winSW_SHOWNOACTIVATE = 4
	winSWP_NOACTIVATE    = 0x0010
	winHWND_TOPMOST      = ^uintptr(0) // (HWND)-1
	winSPI_GETWORKAREA   = 0x0030
	winDEFAULT_GUI_FONT  = 17
	winWM_SETFONT        = 0x0030

	winIndBtnToggleID      = 1001
	winIndBtnDisconnectID  = 1002
	winIndBtnApproveCtrlID = 1003
	winIndBtnApproveViewID = 1004
	winIndBtnRejectID      = 1005
	winIndBtnStopHostID    = 1006
	winIndTimerID          = 1
)

var (
	indWinUser32   = windows.NewLazySystemDLL("user32.dll")
	indWinGdi32    = windows.NewLazySystemDLL("gdi32.dll")
	indWinKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procIndRegisterClassExW      = indWinUser32.NewProc("RegisterClassExW")
	procIndCreateWindowExW       = indWinUser32.NewProc("CreateWindowExW")
	procIndDefWindowProcW        = indWinUser32.NewProc("DefWindowProcW")
	procIndShowWindow            = indWinUser32.NewProc("ShowWindow")
	procIndSetWindowPos          = indWinUser32.NewProc("SetWindowPos")
	procIndSetWindowTextW        = indWinUser32.NewProc("SetWindowTextW")
	procIndDestroyWindow         = indWinUser32.NewProc("DestroyWindow")
	procIndPostMessageW          = indWinUser32.NewProc("PostMessageW")
	procIndPostQuitMessage       = indWinUser32.NewProc("PostQuitMessage")
	procIndGetMessageW           = indWinUser32.NewProc("GetMessageW")
	procIndTranslateMessage      = indWinUser32.NewProc("TranslateMessage")
	procIndDispatchMessageW      = indWinUser32.NewProc("DispatchMessageW")
	procIndSetTimer              = indWinUser32.NewProc("SetTimer")
	procIndKillTimer             = indWinUser32.NewProc("KillTimer")
	procIndSystemParametersInfoW = indWinUser32.NewProc("SystemParametersInfoW")
	procIndSendMessageW          = indWinUser32.NewProc("SendMessageW")
	procIndCreateSolidBrush      = indWinGdi32.NewProc("CreateSolidBrush")
	procIndSetBkMode             = indWinGdi32.NewProc("SetBkMode")
	procIndSetTextColor          = indWinGdi32.NewProc("SetTextColor")
	procIndGetStockObject        = indWinGdi32.NewProc("GetStockObject")
	procIndGetModuleHandleW      = indWinKernel32.NewProc("GetModuleHandleW")
	procIndGetUserDefaultUILang  = indWinKernel32.NewProc("GetUserDefaultUILanguage")
)

type winWndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winPoint struct {
	x, y int32
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      winPoint
}

type winRect struct {
	left, top, right, bottom int32
}

type sessionHostIndicatorState struct {
	srv             *HostServer
	onStopHost      func()
	alwaysShowIdle  bool
	hwndMain        uintptr
	hwndTitle       uintptr
	hwndPeer        uintptr
	hwndBtnTg       uintptr
	hwndBtnDc       uintptr
	hwndBtnAppCtrl  uintptr
	hwndBtnAppView  uintptr
	hwndBtnReject   uintptr
	hwndBtnStopHost uintptr
	activeReqID     uint64
	bgBrush         uintptr
	collapsed       bool
	visible         bool
	isChinese       bool
}

var (
	winIndClassOnce sync.Once
	winIndBgBrush   uintptr
	winIndStateMu   sync.Mutex
	winIndActive    *sessionHostIndicatorState
)

func isChineseWindowsUILang() bool {
	if procIndGetUserDefaultUILang.Find() != nil {
		return false
	}
	r, _, _ := procIndGetUserDefaultUILang.Call()
	primary := uint16(r) & 0x03FF
	return primary == 0x04 // LANG_CHINESE
}

func queryPrimaryWorkAreaWin32() winRect {
	var rc winRect
	r, _, _ := procIndSystemParametersInfoW.Call(winSPI_GETWORKAREA, 0, uintptr(unsafe.Pointer(&rc)), 0)
	if r == 0 || rc.right <= rc.left || rc.bottom <= rc.top {
		return winRect{left: 0, top: 0, right: 1920, bottom: 1040}
	}
	return rc
}

func setWinTextUTF16(hwnd uintptr, s string) {
	if hwnd == 0 {
		return
	}
	p, err := syscall.UTF16PtrFromString(s)
	if err == nil {
		procIndSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(p)))
	}
}

func (st *sessionHostIndicatorState) hideApprovalButtons() {
	procIndShowWindow.Call(st.hwndBtnAppCtrl, winSW_HIDE)
	procIndShowWindow.Call(st.hwndBtnAppView, winSW_HIDE)
	procIndShowWindow.Call(st.hwndBtnReject, winSW_HIDE)
}

func (st *sessionHostIndicatorState) syncLayoutAndVisibility() {
	if st == nil || st.srv == nil || st.hwndMain == 0 {
		return
	}
	pend := st.srv.PendingApprovals()
	viewers := st.srv.Viewers()
	hostRunning := st.srv.IsRunning()

	// 1. Incoming Viewer Approval Mode (highest priority: always uncollapse so local user sees request immediately).
	if len(pend) > 0 {
		req := pend[0]
		st.activeReqID = req.ID
		st.collapsed = false

		var titleTxt, ctrlTxt, viewTxt, rejTxt string
		if st.isChinese {
			titleTxt = "● 收到远程连接请求"
			ctrlTxt = "允许控制"
			viewTxt = "仅观看"
			rejTxt = "拒绝"
		} else {
			titleTxt = "● Incoming Remote Request"
			ctrlTxt = "Allow Control"
			viewTxt = "View Only"
			rejTxt = "Reject"
		}
		peerTxt := formatIndicatorPeerLabel(req.ClientName, req.RemoteEndpoint)

		setWinTextUTF16(st.hwndTitle, titleTxt)
		setWinTextUTF16(st.hwndPeer, peerTxt)
		setWinTextUTF16(st.hwndBtnAppCtrl, ctrlTxt)
		setWinTextUTF16(st.hwndBtnAppView, viewTxt)
		setWinTextUTF16(st.hwndBtnReject, rejTxt)

		procIndShowWindow.Call(st.hwndBtnTg, winSW_HIDE)
		procIndShowWindow.Call(st.hwndBtnDc, winSW_HIDE)
		procIndShowWindow.Call(st.hwndBtnStopHost, winSW_HIDE)

		wa := queryPrimaryWorkAreaWin32()
		w, h := int32(332), int32(108)
		x := wa.right - w - 16
		y := wa.bottom - h - 16
		procIndSetWindowPos.Call(st.hwndTitle, 0, 12, 10, 308, 20, winSWP_NOACTIVATE)
		procIndSetWindowPos.Call(st.hwndPeer, 0, 12, 34, 308, 18, winSWP_NOACTIVATE)
		procIndSetWindowPos.Call(st.hwndBtnAppCtrl, 0, 12, 62, 108, 30, winSWP_NOACTIVATE)
		procIndSetWindowPos.Call(st.hwndBtnAppView, 0, 126, 62, 96, 30, winSWP_NOACTIVATE)
		procIndSetWindowPos.Call(st.hwndBtnReject, 0, 228, 62, 92, 30, winSWP_NOACTIVATE)
		procIndShowWindow.Call(st.hwndPeer, winSW_SHOWNOACTIVATE)
		procIndShowWindow.Call(st.hwndBtnAppCtrl, winSW_SHOWNOACTIVATE)
		procIndShowWindow.Call(st.hwndBtnAppView, winSW_SHOWNOACTIVATE)
		procIndShowWindow.Call(st.hwndBtnReject, winSW_SHOWNOACTIVATE)
		procIndSetWindowPos.Call(st.hwndMain, winHWND_TOPMOST, uintptr(x), uintptr(y), uintptr(w), uintptr(h), winSWP_NOACTIVATE)
		if !st.visible {
			st.visible = true
			procIndShowWindow.Call(st.hwndMain, winSW_SHOWNOACTIVATE)
		}
		return
	}

	st.activeReqID = 0
	st.hideApprovalButtons()

	// 2. Idle Standby Mode: hide unless `alwaysShowIdle` is active while HostServer is listening in user-session Background mode.
	if len(viewers) == 0 {
		if !st.alwaysShowIdle || !hostRunning {
			if st.visible {
				st.visible = false
				st.collapsed = false
				procIndShowWindow.Call(st.hwndMain, winSW_HIDE)
			}
			return
		}
		snap := st.srv.Snapshot()
		var titleTxt, peerTxt, toggleTxt, stopTxt string
		if st.isChinese {
			if st.collapsed {
				titleTxt = "◂ MyDesk 待命"
				toggleTxt = "展开"
			} else {
				titleTxt = "● MyDesk 后台服务运行中"
				toggleTxt = "收起 ▸"
			}
			peerTxt = "ID " + snap.DeviceID + " · " + snap.ListenAddr
			stopTxt = "停止服务"
		} else {
			if st.collapsed {
				titleTxt = "◂ MyDesk Ready"
				toggleTxt = "Open"
			} else {
				titleTxt = "● MyDesk Background Active"
				toggleTxt = "Hide ▸"
			}
			peerTxt = "ID " + snap.DeviceID + " · " + snap.ListenAddr
			stopTxt = "Stop Service"
		}
		setWinTextUTF16(st.hwndTitle, titleTxt)
		setWinTextUTF16(st.hwndPeer, peerTxt)
		setWinTextUTF16(st.hwndBtnTg, toggleTxt)
		setWinTextUTF16(st.hwndBtnStopHost, stopTxt)
		procIndShowWindow.Call(st.hwndBtnTg, winSW_SHOWNOACTIVATE)
		procIndShowWindow.Call(st.hwndBtnDc, winSW_HIDE)

		wa := queryPrimaryWorkAreaWin32()
		if st.collapsed {
			w, h := int32(168), int32(38)
			x := wa.right - w
			y := wa.bottom - h - 24
			procIndShowWindow.Call(st.hwndPeer, winSW_HIDE)
			procIndShowWindow.Call(st.hwndBtnStopHost, winSW_HIDE)
			procIndSetWindowPos.Call(st.hwndTitle, 0, 10, 10, 100, 18, winSWP_NOACTIVATE)
			procIndSetWindowPos.Call(st.hwndBtnTg, 0, 112, 6, 48, 26, winSWP_NOACTIVATE)
			procIndSetWindowPos.Call(st.hwndMain, winHWND_TOPMOST, uintptr(x), uintptr(y), uintptr(w), uintptr(h), winSWP_NOACTIVATE)
		} else {
			w, h := int32(308), int32(98)
			x := wa.right - w - 16
			y := wa.bottom - h - 16
			procIndSetWindowPos.Call(st.hwndTitle, 0, 12, 10, 210, 20, winSWP_NOACTIVATE)
			procIndSetWindowPos.Call(st.hwndBtnTg, 0, 228, 8, 68, 24, winSWP_NOACTIVATE)
			procIndSetWindowPos.Call(st.hwndPeer, 0, 12, 36, 284, 18, winSWP_NOACTIVATE)
			procIndSetWindowPos.Call(st.hwndBtnStopHost, 0, 12, 60, 284, 28, winSWP_NOACTIVATE)
			procIndShowWindow.Call(st.hwndPeer, winSW_SHOWNOACTIVATE)
			procIndShowWindow.Call(st.hwndBtnStopHost, winSW_SHOWNOACTIVATE)
			procIndSetWindowPos.Call(st.hwndMain, winHWND_TOPMOST, uintptr(x), uintptr(y), uintptr(w), uintptr(h), winSWP_NOACTIVATE)
		}
		if !st.visible {
			st.visible = true
			procIndShowWindow.Call(st.hwndMain, winSW_SHOWNOACTIVATE)
		}
		return
	}

	// 3. Active Remote Viewer(s) Mode.
	v0 := viewers[0]
	dur := time.Since(v0.ConnectedAt)
	if dur < 0 {
		dur = 0
	}
	mm := int(dur.Minutes())
	ss := int(dur.Seconds()) % 60
	durStr := fmt.Sprintf("%02d:%02d", mm, ss)

	hasCtrl := false
	for _, v := range viewers {
		if !v.ViewOnly {
			hasCtrl = true
			break
		}
	}

	var titleTxt, toggleTxt, discTxt, stopTxt string
	if st.isChinese {
		if st.collapsed {
			titleTxt = "◂ 远控中 " + durStr
			toggleTxt = "展开"
		} else {
			if hasCtrl {
				titleTxt = "● 正在被远程控制  " + durStr
			} else {
				titleTxt = "● 正在被远程观看  " + durStr
			}
			toggleTxt = "收起 ▸"
		}
		discTxt = "断开连接"
		stopTxt = "停止服务"
	} else {
		if st.collapsed {
			titleTxt = "◂ Remote " + durStr
			toggleTxt = "Open"
		} else {
			if hasCtrl {
				titleTxt = "● Remote Control Active  " + durStr
			} else {
				titleTxt = "● Remote Viewing Active  " + durStr
			}
			toggleTxt = "Hide ▸"
		}
		discTxt = "Disconnect"
		stopTxt = "Stop Service"
	}

	peerTxt := formatIndicatorPeerLabel(v0.ClientName, v0.RemoteEndpoint)
	setWinTextUTF16(st.hwndTitle, titleTxt)
	setWinTextUTF16(st.hwndPeer, peerTxt)
	setWinTextUTF16(st.hwndBtnTg, toggleTxt)
	setWinTextUTF16(st.hwndBtnDc, discTxt)
	setWinTextUTF16(st.hwndBtnStopHost, stopTxt)
	procIndShowWindow.Call(st.hwndBtnTg, winSW_SHOWNOACTIVATE)

	wa := queryPrimaryWorkAreaWin32()
	if st.collapsed {
		w, h := int32(156), int32(38)
		x := wa.right - w
		y := wa.bottom - h - 24
		procIndShowWindow.Call(st.hwndPeer, winSW_HIDE)
		procIndShowWindow.Call(st.hwndBtnDc, winSW_HIDE)
		procIndShowWindow.Call(st.hwndBtnStopHost, winSW_HIDE)
		procIndSetWindowPos.Call(st.hwndTitle, 0, 10, 10, 88, 18, winSWP_NOACTIVATE)
		procIndSetWindowPos.Call(st.hwndBtnTg, 0, 100, 6, 48, 26, winSWP_NOACTIVATE)
		procIndSetWindowPos.Call(st.hwndMain, winHWND_TOPMOST, uintptr(x), uintptr(y), uintptr(w), uintptr(h), winSWP_NOACTIVATE)
	} else {
		w, h := int32(312), int32(98)
		x := wa.right - w - 16
		y := wa.bottom - h - 16
		procIndSetWindowPos.Call(st.hwndTitle, 0, 12, 10, 214, 20, winSWP_NOACTIVATE)
		procIndSetWindowPos.Call(st.hwndBtnTg, 0, 232, 8, 68, 24, winSWP_NOACTIVATE)
		procIndSetWindowPos.Call(st.hwndPeer, 0, 12, 36, 288, 18, winSWP_NOACTIVATE)
		if st.onStopHost != nil {
			procIndSetWindowPos.Call(st.hwndBtnDc, 0, 12, 60, 140, 28, winSWP_NOACTIVATE)
			procIndSetWindowPos.Call(st.hwndBtnStopHost, 0, 160, 60, 140, 28, winSWP_NOACTIVATE)
			procIndShowWindow.Call(st.hwndBtnStopHost, winSW_SHOWNOACTIVATE)
		} else {
			procIndSetWindowPos.Call(st.hwndBtnDc, 0, 12, 60, 288, 28, winSWP_NOACTIVATE)
			procIndShowWindow.Call(st.hwndBtnStopHost, winSW_HIDE)
		}
		procIndShowWindow.Call(st.hwndPeer, winSW_SHOWNOACTIVATE)
		procIndShowWindow.Call(st.hwndBtnDc, winSW_SHOWNOACTIVATE)
		procIndSetWindowPos.Call(st.hwndMain, winHWND_TOPMOST, uintptr(x), uintptr(y), uintptr(w), uintptr(h), winSWP_NOACTIVATE)
	}

	if !st.visible {
		st.visible = true
		procIndShowWindow.Call(st.hwndMain, winSW_SHOWNOACTIVATE)
	}
}

func formatIndicatorPeerLabel(clientName, remoteEndpoint string) string {
	peerName := strings.TrimSpace(clientName)
	peerEP := strings.TrimSpace(remoteEndpoint)
	if peerName != "" && peerEP != "" {
		return peerName + " (" + peerEP + ")"
	}
	if peerName != "" {
		return peerName
	}
	return peerEP
}

func sessionHostIndicatorWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	winIndStateMu.Lock()
	st := winIndActive
	winIndStateMu.Unlock()

	switch msg {
	case winWM_CTLCOLORSTATIC:
		if st != nil && st.bgBrush != 0 {
			procIndSetBkMode.Call(wParam, 1) // TRANSPARENT
			procIndSetTextColor.Call(wParam, 0x00F8FAFC)
			return st.bgBrush
		}
	case winWM_COMMAND:
		id := uint16(wParam & 0xFFFF)
		if st != nil {
			switch id {
			case winIndBtnToggleID:
				st.collapsed = !st.collapsed
				st.syncLayoutAndVisibility()
				return 0
			case winIndBtnDisconnectID:
				st.srv.DisconnectAllViewers()
				st.syncLayoutAndVisibility()
				return 0
			case winIndBtnApproveCtrlID:
				if st.activeReqID != 0 {
					st.srv.ResolveApproval(st.activeReqID, ApprovalFullControl)
				}
				st.syncLayoutAndVisibility()
				return 0
			case winIndBtnApproveViewID:
				if st.activeReqID != 0 {
					st.srv.ResolveApproval(st.activeReqID, ApprovalViewOnly)
				}
				st.syncLayoutAndVisibility()
				return 0
			case winIndBtnRejectID:
				if st.activeReqID != 0 {
					st.srv.ResolveApproval(st.activeReqID, ApprovalReject)
				}
				st.syncLayoutAndVisibility()
				return 0
			case winIndBtnStopHostID:
				if st.onStopHost != nil {
					go st.onStopHost()
				}
				return 0
			}
		}
	case winWM_TIMER:
		if st != nil {
			st.syncLayoutAndVisibility()
		}
		return 0
	case winWM_NCHITTEST:
		r, _, _ := procIndDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		if r == winHTCLIENT {
			return winHTCAPTION
		}
		return r
	case winWM_APP_SHUTDOWN, winWM_CLOSE, winWM_DESTROY:
		var activeViewers int64
		if st != nil && st.srv != nil {
			activeViewers = st.srv.Snapshot().ActiveViewers
			if pend := len(st.srv.PendingApprovals()); pend > 0 && activeViewers == 0 {
				activeViewers = int64(pend)
			}
		}
		switch resolveWinIndicatorLifecycleAction(msg, activeViewers) {
		case winIndActionCollapse:
			if st != nil {
				st.collapsed = true
				st.syncLayoutAndVisibility()
			}
		case winIndActionDestroyWindow:
			procIndDestroyWindow.Call(hwnd)
		case winIndActionPostQuit:
			procIndPostQuitMessage.Call(0)
		}
		return 0
	}
	r, _, _ := procIndDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

// StartNativeSessionHostIndicator runs a dedicated Win32 GUI thread inside `--mydesk-session-host`
// that pops up a topmost status and approval card whenever incoming requests or active remote viewers exist.
func StartNativeSessionHostIndicator(ctx context.Context, srv *HostServer) {
	StartNativeSessionHostIndicatorEx(ctx, srv, false, nil)
}

// StartNativeSessionHostIndicatorEx launches the pure-Win32 topmost indicator with optional idle standby badge and Stop Service callback.
func StartNativeSessionHostIndicatorEx(ctx context.Context, srv *HostServer, alwaysShowIdle bool, onStopHost func()) {
	if srv == nil {
		return
	}
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		hInst, _, _ := procIndGetModuleHandleW.Call(0)
		clsName, _ := syscall.UTF16PtrFromString("MyTermRemoteIndicatorWnd")

		winIndClassOnce.Do(func() {
			winIndBgBrush, _, _ = procIndCreateSolidBrush.Call(0x00241B16) // Dark slate BGR
			wc := winWndClassExW{
				cbSize:        uint32(unsafe.Sizeof(winWndClassExW{})),
				lpfnWndProc:   syscall.NewCallback(sessionHostIndicatorWndProc),
				hInstance:     hInst,
				hbrBackground: winIndBgBrush,
				lpszClassName: clsName,
			}
			procIndRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		})

		titlePtr, _ := syscall.UTF16PtrFromString("Remote Control Active")
		hwnd, _, _ := procIndCreateWindowExW.Call(
			winEX_TOPMOST|winEX_TOOLWINDOW|winEX_NOACTIVATE,
			uintptr(unsafe.Pointer(clsName)),
			uintptr(unsafe.Pointer(titlePtr)),
			winWS_POPUP|winWS_BORDER,
			0, 0, 332, 108,
			0, 0, hInst, 0,
		)
		if hwnd == 0 {
			return
		}

		staticCls, _ := syscall.UTF16PtrFromString("STATIC")
		btnCls, _ := syscall.UTF16PtrFromString("BUTTON")
		emptyStr, _ := syscall.UTF16PtrFromString("")

		hwndTitle, _, _ := procIndCreateWindowExW.Call(0, uintptr(unsafe.Pointer(staticCls)), uintptr(unsafe.Pointer(emptyStr)),
			winWS_CHILD|winWS_VISIBLE|winSS_LEFT, 12, 10, 206, 20, hwnd, 0, hInst, 0)
		hwndPeer, _, _ := procIndCreateWindowExW.Call(0, uintptr(unsafe.Pointer(staticCls)), uintptr(unsafe.Pointer(emptyStr)),
			winWS_CHILD|winWS_VISIBLE|winSS_LEFT, 12, 36, 280, 18, hwnd, 0, hInst, 0)
		hwndBtnTg, _, _ := procIndCreateWindowExW.Call(0, uintptr(unsafe.Pointer(btnCls)), uintptr(unsafe.Pointer(emptyStr)),
			winWS_CHILD|winWS_VISIBLE|winBS_PUSHBUTTON, 224, 8, 68, 24, hwnd, winIndBtnToggleID, hInst, 0)
		hwndBtnDc, _, _ := procIndCreateWindowExW.Call(0, uintptr(unsafe.Pointer(btnCls)), uintptr(unsafe.Pointer(emptyStr)),
			winWS_CHILD|winWS_VISIBLE|winBS_PUSHBUTTON, 12, 60, 280, 28, hwnd, winIndBtnDisconnectID, hInst, 0)
		hwndBtnAppCtrl, _, _ := procIndCreateWindowExW.Call(0, uintptr(unsafe.Pointer(btnCls)), uintptr(unsafe.Pointer(emptyStr)),
			winWS_CHILD|winBS_PUSHBUTTON, 12, 62, 108, 30, hwnd, winIndBtnApproveCtrlID, hInst, 0)
		hwndBtnAppView, _, _ := procIndCreateWindowExW.Call(0, uintptr(unsafe.Pointer(btnCls)), uintptr(unsafe.Pointer(emptyStr)),
			winWS_CHILD|winBS_PUSHBUTTON, 126, 62, 96, 30, hwnd, winIndBtnApproveViewID, hInst, 0)
		hwndBtnReject, _, _ := procIndCreateWindowExW.Call(0, uintptr(unsafe.Pointer(btnCls)), uintptr(unsafe.Pointer(emptyStr)),
			winWS_CHILD|winBS_PUSHBUTTON, 228, 62, 92, 30, hwnd, winIndBtnRejectID, hInst, 0)
		hwndBtnStopHost, _, _ := procIndCreateWindowExW.Call(0, uintptr(unsafe.Pointer(btnCls)), uintptr(unsafe.Pointer(emptyStr)),
			winWS_CHILD|winBS_PUSHBUTTON, 160, 60, 140, 28, hwnd, winIndBtnStopHostID, hInst, 0)

		guiFont, _, _ := procIndGetStockObject.Call(winDEFAULT_GUI_FONT)
		if guiFont != 0 {
			for _, child := range []uintptr{hwndTitle, hwndPeer, hwndBtnTg, hwndBtnDc, hwndBtnAppCtrl, hwndBtnAppView, hwndBtnReject, hwndBtnStopHost} {
				procIndSendMessageW.Call(child, winWM_SETFONT, guiFont, 1)
			}
		}

		st := &sessionHostIndicatorState{
			srv:             srv,
			onStopHost:      onStopHost,
			alwaysShowIdle:  alwaysShowIdle,
			hwndMain:        hwnd,
			hwndTitle:       hwndTitle,
			hwndPeer:        hwndPeer,
			hwndBtnTg:       hwndBtnTg,
			hwndBtnDc:       hwndBtnDc,
			hwndBtnAppCtrl:  hwndBtnAppCtrl,
			hwndBtnAppView:  hwndBtnAppView,
			hwndBtnReject:   hwndBtnReject,
			hwndBtnStopHost: hwndBtnStopHost,
			bgBrush:         winIndBgBrush,
			isChinese:       isChineseWindowsUILang(),
		}
		winIndStateMu.Lock()
		winIndActive = st
		winIndStateMu.Unlock()

		st.syncLayoutAndVisibility()
		procIndSetTimer.Call(hwnd, winIndTimerID, 400, 0)
		go func() {
			<-ctx.Done()
			procIndPostMessageW.Call(hwnd, winWM_APP_SHUTDOWN, 0, 0)
		}()

		var m winMsg
		for {
			r, _, _ := procIndGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(r) <= 0 {
				break
			}
			procIndTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			procIndDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}

		procIndKillTimer.Call(hwnd, winIndTimerID)
		winIndStateMu.Lock()
		if winIndActive == st {
			winIndActive = nil
		}
		winIndStateMu.Unlock()
	}()
}
