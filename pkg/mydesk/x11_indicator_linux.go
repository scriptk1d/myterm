// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build linux

package mydesk

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// RunPureX11SessionIndicatorLoop hosts a zero-CGO, zero-GTK4 pure-Go X11 topmost status and local viewer-approval
// floating banner at the bottom-right of the target X11 screen. Used automatically on minimal X11 desktops where
// GTK4 shared libraries are not installed so `Background` mode still presents a visible local status/approval/stop UI.
func RunPureX11SessionIndicatorLoop(ctx context.Context, core *ServiceCore, onReady func()) error {
	if onReady != nil {
		onReady()
	}
	disp := strings.TrimSpace(os.Getenv("DISPLAY"))
	if disp == "" && core != nil {
		disp = strings.TrimSpace(core.Status().SessionTarget)
	}
	if disp == "" || strings.HasPrefix(disp, "wayland-") {
		<-ctx.Done()
		return nil
	}

	ui, err := openPureX11IndicatorWindow(disp)
	if err != nil {
		// Keep foreground service loop alive even if the minimal X server denies top-level override-redirect windows.
		<-ctx.Done()
		return nil
	}
	defer ui.Close()

	ticker := time.NewTicker(350 * time.Millisecond)
	defer ticker.Stop()

	ui.syncAndDraw(core)
	errCh := make(chan error, 1)
	go ui.eventLoop(ctx, core, errCh)

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-errCh:
			<-ctx.Done()
			return nil
		case <-ticker.C:
			ui.syncAndDraw(core)
		}
	}
}

type pureX11Indicator struct {
	conn       net.Conn
	rootWin    uint32
	rootW      uint16
	rootH      uint16
	winID      uint32
	gcBg       uint32
	gcBorder   uint32
	gcText     uint32
	gcBtnAllow  uint32
	gcBtnAlt    uint32
	gcBtnStop   uint32
	gcTxtAllow  uint32
	gcTxtAlt    uint32
	gcTxtStop   uint32
	mapped     bool
	winW       uint16
	winH       uint16
}

func openPureX11IndicatorWindow(displaySpec string) (*pureX11Indicator, error) {
	colon := strings.LastIndex(displaySpec, ":")
	if colon < 0 {
		return nil, fmt.Errorf("invalid DISPLAY %q", displaySpec)
	}
	host := displaySpec[:colon]
	rest := displaySpec[colon+1:]
	if dot := strings.IndexByte(rest, '.'); dot >= 0 {
		rest = rest[:dot]
	}
	dispNum, err := strconv.Atoi(rest)
	if err != nil || dispNum < 0 {
		return nil, fmt.Errorf("invalid DISPLAY %q", displaySpec)
	}

	var conn net.Conn
	if host == "" || host == "unix" {
		sock := fmt.Sprintf("/tmp/.X11-unix/X%d", dispNum)
		conn, err = net.DialTimeout("unix", sock, 2*time.Second)
	} else {
		conn, err = net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(6000+dispNum)), 2*time.Second)
	}
	if err != nil {
		return nil, err
	}

	authName, authData := readXAuthCookieForIndicator(dispNum)
	var hs bytes.Buffer
	hs.WriteByte('l')
	hs.WriteByte(0)
	_ = binary.Write(&hs, binary.LittleEndian, uint16(11))
	_ = binary.Write(&hs, binary.LittleEndian, uint16(0))
	_ = binary.Write(&hs, binary.LittleEndian, uint16(len(authName)))
	_ = binary.Write(&hs, binary.LittleEndian, uint16(len(authData)))
	_ = binary.Write(&hs, binary.LittleEndian, uint16(0))
	hs.WriteString(authName)
	for hs.Len()%4 != 0 {
		hs.WriteByte(0)
	}
	hs.Write(authData)
	for hs.Len()%4 != 0 {
		hs.WriteByte(0)
	}

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(hs.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var hdr [8]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 1 {
		_ = conn.Close()
		return nil, fmt.Errorf("X11 indicator handshake rejected")
	}
	addWords := binary.LittleEndian.Uint16(hdr[6:8])
	body := make([]byte, int(addWords)*4)
	if _, err := io.ReadFull(conn, body); err != nil || len(body) < 32 {
		_ = conn.Close()
		return nil, fmt.Errorf("X11 indicator setup short read")
	}
	resIDBase := binary.LittleEndian.Uint32(body[4:8])
	resIDMask := binary.LittleEndian.Uint32(body[8:12])
	vendorLen := int(binary.LittleEndian.Uint16(body[16:18]))
	numFormats := int(body[21])
	numRoots := int(body[20])
	if numRoots < 1 {
		_ = conn.Close()
		return nil, fmt.Errorf("X11 server reported 0 screens")
	}
	off := 32 + ((vendorLen + 3) & ^3) + numFormats*8
	if off+40 > len(body) {
		_ = conn.Close()
		return nil, fmt.Errorf("X11 screen descriptor truncated")
	}
	rootWin := binary.LittleEndian.Uint32(body[off : off+4])
	rootW := binary.LittleEndian.Uint16(body[off+20 : off+22])
	rootH := binary.LittleEndian.Uint16(body[off+22 : off+24])
	_ = conn.SetDeadline(time.Time{})

	step := resIDMask & -resIDMask
	if step == 0 {
		step = 1
	}
	nextID := uint32(0)
	allocID := func() uint32 {
		nextID += step
		return resIDBase | (nextID & resIDMask)
	}

	const winW, winH = uint16(328), uint16(96)
	x := int16(16)
	y := int16(16)
	if rootW > winW+20 {
		x = int16(rootW - winW - 16)
	}
	if rootH > winH+24 {
		y = int16(rootH - winH - 24)
	}

	winID := allocID()
	// CreateWindow (opcode 1) with CWBackPixel (0x0002) | CWOverrideRedirect (0x0200) | CWEventMask (0x0800)
	// ExposureMask (0x8000) | ButtonPressMask (0x0004)
	var req bytes.Buffer
	req.WriteByte(1) // CreateWindow
	req.WriteByte(0) // CopyFromParent depth
	_ = binary.Write(&req, binary.LittleEndian, uint16(11))
	_ = binary.Write(&req, binary.LittleEndian, winID)
	_ = binary.Write(&req, binary.LittleEndian, rootWin)
	_ = binary.Write(&req, binary.LittleEndian, x)
	_ = binary.Write(&req, binary.LittleEndian, y)
	_ = binary.Write(&req, binary.LittleEndian, winW)
	_ = binary.Write(&req, binary.LittleEndian, winH)
	_ = binary.Write(&req, binary.LittleEndian, uint16(1)) // border width
	_ = binary.Write(&req, binary.LittleEndian, uint16(1)) // InputOutput
	_ = binary.Write(&req, binary.LittleEndian, uint32(0)) // CopyFromParent visual
	_ = binary.Write(&req, binary.LittleEndian, uint32(0x0002|0x0200|0x0800))
	_ = binary.Write(&req, binary.LittleEndian, uint32(0x00181825)) // BackPixel
	_ = binary.Write(&req, binary.LittleEndian, uint32(1))          // OverrideRedirect = True (topmost HUD pill)
	_ = binary.Write(&req, binary.LittleEndian, uint32(0x8004))     // Exposure | ButtonPress

	mkGC := func(fg, bg uint32) uint32 {
		id := allocID()
		req.WriteByte(55) // CreateGC
		req.WriteByte(0)
		_ = binary.Write(&req, binary.LittleEndian, uint16(6))
		_ = binary.Write(&req, binary.LittleEndian, id)
		_ = binary.Write(&req, binary.LittleEndian, winID)
		_ = binary.Write(&req, binary.LittleEndian, uint32(0x0004|0x0008)) // GCForeground | GCBackground
		_ = binary.Write(&req, binary.LittleEndian, fg)
		_ = binary.Write(&req, binary.LittleEndian, bg)
		return id
	}

	ui := &pureX11Indicator{
		conn:       conn,
		rootWin:    rootWin,
		rootW:      rootW,
		rootH:      rootH,
		winID:      winID,
		gcBg:       mkGC(0x00181825, 0x00181825),
		gcBorder:   mkGC(0x0089B4FA, 0x00181825),
		gcText:     mkGC(0x00CDD6F4, 0x00181825),
		gcBtnAllow: mkGC(0x0010B981, 0x0010B981),
		gcBtnAlt:   mkGC(0x00313244, 0x00313244),
		gcBtnStop:  mkGC(0x00EF4444, 0x00EF4444),
		gcTxtAllow: mkGC(0x00FFFFFF, 0x0010B981),
		gcTxtAlt:   mkGC(0x00CDD6F4, 0x00313244),
		gcTxtStop:  mkGC(0x00FFFFFF, 0x00EF4444),
		winW:       winW,
		winH:       winH,
	}
	if _, err := conn.Write(req.Bytes()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ui, nil
}

func (u *pureX11Indicator) Close() {
	if u == nil || u.conn == nil {
		return
	}
	_ = u.conn.Close()
}

func (u *pureX11Indicator) mapWindow(show bool) {
	if u == nil || u.conn == nil || u.mapped == show {
		return
	}
	var req [8]byte
	if show {
		req[0] = 8 // MapWindow
	} else {
		req[0] = 10 // UnmapWindow
	}
	binary.LittleEndian.PutUint16(req[2:4], 2)
	binary.LittleEndian.PutUint32(req[4:8], u.winID)
	_, _ = u.conn.Write(req[:])
	u.mapped = show
}

func (u *pureX11Indicator) syncAndDraw(core *ServiceCore) {
	if u == nil || u.conn == nil || core == nil {
		return
	}
	st := core.Status()
	srv := core.Host()
	var pend []PendingApproval
	var viewers []ViewerSnapshot
	if srv != nil {
		pend = srv.PendingApprovals()
		viewers = srv.Viewers()
	}

	shouldShow := st.Phase == "running" || st.Phase == "blocked" || len(pend) > 0
	if !shouldShow {
		u.mapWindow(false)
		return
	}
	u.mapWindow(true)

	line1 := "MyDesk Background Service Active"
	line2 := fmt.Sprintf("ID %s  %s", st.DeviceID, st.ListenAddr)
	hasApproval := len(pend) > 0
	hasViewers := len(viewers) > 0

	if hasApproval {
		line1 = "Incoming Remote Request"
		line2 = truncateASCII(pend[0].ClientName+" "+pend[0].RemoteEndpoint, 44)
	} else if hasViewers {
		if viewers[0].ViewOnly {
			line1 = fmt.Sprintf("Remote Viewing Active (%d)", len(viewers))
		} else {
			line1 = fmt.Sprintf("Remote Control Active (%d)", len(viewers))
		}
		line2 = truncateASCII(viewers[0].ClientName+" "+viewers[0].RemoteEndpoint, 44)
	} else if st.Phase == "blocked" {
		line1 = "MyDesk Paused (" + st.ReasonCode + ")"
	}

	var buf bytes.Buffer
	fillRect := func(gc uint32, x, y int16, w, h uint16) {
		buf.WriteByte(70) // PolyFillRectangle
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(5))
		_ = binary.Write(&buf, binary.LittleEndian, u.winID)
		_ = binary.Write(&buf, binary.LittleEndian, gc)
		_ = binary.Write(&buf, binary.LittleEndian, x)
		_ = binary.Write(&buf, binary.LittleEndian, y)
		_ = binary.Write(&buf, binary.LittleEndian, w)
		_ = binary.Write(&buf, binary.LittleEndian, h)
	}
	drawTextWithGC := func(gc uint32, x, y int16, txt string) {
		s := truncateASCII(txt, 48)
		if len(s) == 0 {
			return
		}
		pad := (4 - (len(s) % 4)) % 4
		words := uint16(4 + (len(s)+pad)/4)
		buf.WriteByte(76) // ImageText8
		buf.WriteByte(byte(len(s)))
		_ = binary.Write(&buf, binary.LittleEndian, words)
		_ = binary.Write(&buf, binary.LittleEndian, u.winID)
		_ = binary.Write(&buf, binary.LittleEndian, gc)
		_ = binary.Write(&buf, binary.LittleEndian, x)
		_ = binary.Write(&buf, binary.LittleEndian, y)
		buf.WriteString(s)
		for i := 0; i < pad; i++ {
			buf.WriteByte(0)
		}
	}

	fillRect(u.gcBg, 0, 0, u.winW, u.winH)
	fillRect(u.gcBorder, 0, 0, u.winW, 3)
	drawTextWithGC(u.gcText, 12, 22, line1)
	drawTextWithGC(u.gcText, 12, 42, line2)

	if hasApproval {
		fillRect(u.gcBtnAllow, 12, 56, 94, 28)
		drawTextWithGC(u.gcTxtAllow, 24, 74, "Allow Ctrl")
		fillRect(u.gcBtnAlt, 114, 56, 94, 28)
		drawTextWithGC(u.gcTxtAlt, 128, 74, "View Only")
		fillRect(u.gcBtnStop, 216, 56, 98, 28)
		drawTextWithGC(u.gcTxtStop, 242, 74, "Reject")
	} else {
		if hasViewers {
			fillRect(u.gcBtnAlt, 12, 56, 144, 28)
			drawTextWithGC(u.gcTxtAlt, 42, 74, "Disconnect")
		}
		fillRect(u.gcBtnStop, 168, 56, 146, 28)
		drawTextWithGC(u.gcTxtStop, 204, 74, "Stop Service")
	}

	_, _ = u.conn.Write(buf.Bytes())
}

func (u *pureX11Indicator) eventLoop(ctx context.Context, core *ServiceCore, errCh chan<- error) {
	var pkt [32]byte
	for {
		if _, err := io.ReadFull(u.conn, pkt[:]); err != nil {
			select {
			case errCh <- err:
			default:
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		evCode := pkt[0] & 0x7F
		switch evCode {
		case 12: // Expose
			u.syncAndDraw(core)
		case 4: // ButtonPress
			ex := int16(binary.LittleEndian.Uint16(pkt[24:26]))
			ey := int16(binary.LittleEndian.Uint16(pkt[26:28]))
			if ey < 54 || ey > 88 || core == nil || core.Host() == nil {
				continue
			}
			srv := core.Host()
			pend := srv.PendingApprovals()
			if len(pend) > 0 {
				reqID := pend[0].ID
				switch {
				case ex >= 12 && ex <= 106:
					srv.ResolveApproval(reqID, ApprovalFullControl)
				case ex >= 114 && ex <= 208:
					srv.ResolveApproval(reqID, ApprovalViewOnly)
				case ex >= 216 && ex <= 314:
					srv.ResolveApproval(reqID, ApprovalReject)
				}
				u.syncAndDraw(core)
			} else {
				if ex >= 12 && ex <= 156 && len(srv.Viewers()) > 0 {
					srv.DisconnectAllViewers()
					u.syncAndDraw(core)
				} else if ex >= 168 && ex <= 314 {
					go func() { _, _ = core.Stop(context.Background()) }()
				}
			}
		}
	}
}

func truncateASCII(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			b.WriteByte(byte(r))
		} else {
			b.WriteByte('?')
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return b.String()
}

func readXAuthCookieForIndicator(displayNum int) (string, []byte) {
	authPath := strings.TrimSpace(os.Getenv("XAUTHORITY"))
	if authPath == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			authPath = filepath.Join(home, ".Xauthority")
		}
	}
	raw, err := os.ReadFile(authPath)
	if err != nil || len(raw) < 12 {
		return "", nil
	}
	dispStr := strconv.Itoa(displayNum)
	r := bytes.NewReader(raw)
	readChunk := func() ([]byte, bool) {
		var n uint16
		if binary.Read(r, binary.BigEndian, &n) != nil {
			return nil, false
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, false
		}
		return b, true
	}
	var fbName string
	var fbData []byte
	for r.Len() > 0 {
		var fam uint16
		if binary.Read(r, binary.BigEndian, &fam) != nil {
			break
		}
		_, ok1 := readChunk()
		numB, ok2 := readChunk()
		nameB, ok3 := readChunk()
		dataB, ok4 := readChunk()
		if !ok1 || !ok2 || !ok3 || !ok4 {
			break
		}
		if string(nameB) != "MIT-MAGIC-COOKIE-1" || len(dataB) == 0 {
			continue
		}
		if string(numB) == dispStr {
			return string(nameB), dataB
		}
		if fbName == "" {
			fbName = string(nameB)
			fbData = dataB
		}
	}
	return fbName, fbData
}
