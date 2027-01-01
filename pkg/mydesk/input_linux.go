//go:build linux

/**
 * @file input_linux.go
 * @brief Pure-Go (`CGO_ENABLED=0`) Linux X11 `XTEST` wire-protocol mouse & keyboard injector
 *        with automatic Wayland (`ydotool` / `wtype` / `xdotool`) and clipboard (`wl-copy` / `xclip` / `xsel`) fallback.
 * @ingroup mydesk
 */
package mydesk

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"

	"myterm/pkg/sysfallback"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"myterm/pkg/remotedesk"
	"myterm/pkg/webshare"
)

const (
	x11EvtKeyPress      uint8 = 2
	x11EvtKeyRelease    uint8 = 3
	x11EvtButtonPress   uint8 = 4
	x11EvtButtonRelease uint8 = 5
	x11EvtMotionNotify  uint8 = 6
)

type linuxInputInjector struct {
	mu              sync.Mutex
	displayOverride string
	conn            net.Conn
	rootWin         uint32
	rootW           int
	rootH           int
	xtestOpcode     uint8
	minKeycode      uint8
	maxKeycode      uint8
	keysymMap       map[uint32]uint8
	prevButtons     uint8
	originX         int
	originY         int
	logicalW        int
	logicalH        int
	frameW          int
	frameH          int
	hasLast         bool
	lastX           int
	lastY           int
	clipCache       string
	waylandCap      *webshare.HostScreenCapturer
}

// BindWaylandCapturer links the active Wayland portal capturer so mouse and keyboard events use
// native compositor-level `org.freedesktop.portal.RemoteDesktop` stream-logical coordinates when granted.
func (inj *linuxInputInjector) BindWaylandCapturer(cap *webshare.HostScreenCapturer) {
	inj.mu.Lock()
	inj.waylandCap = cap
	inj.mu.Unlock()
}

// SetCaptureOrigin sets the global logical display origin of the active captured monitor.
func (inj *linuxInputInjector) SetCaptureOrigin(originX, originY int) {
	inj.mu.Lock()
	if inj.originX != originX || inj.originY != originY {
		inj.originX = originX
		inj.originY = originY
		inj.hasLast = false
	}
	inj.mu.Unlock()
}

// SetCaptureGeometry configures fully adaptive mapping from captured frame pixel dimensions
// (`frameW x frameH`) onto OS input-space coordinates (`originX, originY, logicalW, logicalH`).
func (inj *linuxInputInjector) SetCaptureGeometry(originX, originY, logicalW, logicalH, frameW, frameH int) {
	inj.mu.Lock()
	if inj.originX != originX || inj.originY != originY ||
		inj.logicalW != logicalW || inj.logicalH != logicalH ||
		inj.frameW != frameW || inj.frameH != frameH {
		inj.originX = originX
		inj.originY = originY
		inj.logicalW = logicalW
		inj.logicalH = logicalH
		inj.frameW = frameW
		inj.frameH = frameH
		inj.hasLast = false
	}
	inj.mu.Unlock()
}

// ResolveLinuxPointerTarget maps a captured framebuffer pixel `(x, y)` into the Linux OS input coordinate space.
// Priority: explicit capture logical bounds (Wayland portal `position`+`size` / X11 monitor `crop`),
// then live X11/XWayland root geometry fallback for uncropped primary-origin streams, otherwise `(originX+x, originY+y)`.
func ResolveLinuxPointerTarget(x, y, originX, originY, logicalW, logicalH, frameW, frameH, rootW, rootH int) (int, int) {
	effLogW, effLogH := logicalW, logicalH
	if (effLogW <= 0 || effLogH <= 0) && originX == 0 && originY == 0 &&
		rootW > 0 && rootH > 0 && frameW > 0 && frameH > 0 {
		effLogW, effLogH = rootW, rootH
	}
	gx, gy := MapCapturePixelToLogicalPoint(x, y, originX, originY, effLogW, effLogH, frameW, frameH)
	tx := max(-32768, min(32767, int(math.Round(gx))))
	ty := max(-32768, min(32767, int(math.Round(gy))))
	return tx, ty
}

// NewOSInputInjector creates the native Linux mouse/keyboard/clipboard injector (`X11 XTEST` + Wayland fallback).
// ErrWaylandInputNotGranted is returned when a native Wayland session lacks an authorized RemoteDesktop portal input stream;
// silent fallback to XWayland XTEST or external privileged tools (ydotool/xdotool/wtype) is strictly prohibited.
var ErrWaylandInputNotGranted = fmt.Errorf("mydesk: Wayland RemoteDesktop input permission not granted")

func NewOSInputInjector(displayOverride string) InputInjector {
	return &linuxInputInjector{
		displayOverride: strings.TrimSpace(displayOverride),
		keysymMap:       make(map[uint32]uint8),
	}
}

// PreflightX11Input verifies that the X11 server on the target display accepts authenticated connections and exposes XTEST.
func (inj *linuxInputInjector) PreflightX11Input() error {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	if err := inj.ensureXTestLocked(); err != nil {
		return err
	}
	if inj.conn == nil || inj.xtestOpcode == 0 {
		return fmt.Errorf("X11 XTEST extension unavailable on display %q", inj.effectiveDisplayLocked())
	}
	return nil
}

func (inj *linuxInputInjector) Close() error {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	if inj.conn != nil {
		_ = inj.conn.Close()
		inj.conn = nil
	}
	return nil
}

func (inj *linuxInputInjector) MoveAndButton(x, y int, buttonMask uint8) error {
	inj.mu.Lock()
	wCap := inj.waylandCap
	fw, fh := inj.frameW, inj.frameH
	inj.mu.Unlock()

	if wCap != nil && wCap.WaylandInjectPointer(x, y, fw, fh, buttonMask) {
		return nil
	}

	inj.mu.Lock()
	defer inj.mu.Unlock()
	if webshare.IsWaylandSession() && inj.displayOverride == "" {
		return ErrWaylandInputNotGranted
	}

	// When falling back to XWayland XTEST under a Wayland session, XTestFakeInput operates in XWayland's
	// own root window coordinate space (rootW x rootH) rather than the Wayland compositor's logical size.
	logW, logH := inj.logicalW, inj.logicalH
	if webshare.IsWaylandSession() && inj.displayOverride == "" && inj.originX == 0 && inj.originY == 0 {
		logW, logH = 0, 0
	}

	if err := inj.ensureXTestLocked(); err == nil && inj.conn != nil && inj.xtestOpcode != 0 {
		tx, ty := ResolveLinuxPointerTarget(x, y, inj.originX, inj.originY, logW, logH, inj.frameW, inj.frameH, inj.rootW, inj.rootH)
		if !inj.hasLast || tx != inj.lastX || ty != inj.lastY {
			if err := inj.sendXTestFakeInputLocked(x11EvtMotionNotify, 0, inj.rootWin, int16(tx), int16(ty)); err != nil {
				inj.resetConnLocked()
				return err
			}
			inj.lastX = tx
			inj.lastY = ty
			inj.hasLast = true
		}
		// Buttons 1 (Left), 2 (Middle), 3 (Right)
		buttonMap := []struct {
			mask uint8
			btn  uint8
		}{
			{remotedesk.ButtonLeft, 1},
			{remotedesk.ButtonMiddle, 2},
			{remotedesk.ButtonRight, 3},
		}
		for _, bm := range buttonMap {
			wasDown := (inj.prevButtons & bm.mask) != 0
			nowDown := (buttonMask & bm.mask) != 0
			if nowDown != wasDown {
				evType := x11EvtButtonRelease
				if nowDown {
					evType = x11EvtButtonPress
				}
				if err := inj.sendXTestFakeInputLocked(evType, bm.btn, 0, 0, 0); err != nil {
					inj.resetConnLocked()
					return err
				}
			}
		}
		// Scroll wheel impulses (buttons 4 and 5)
		if (buttonMask & remotedesk.ButtonWheelUp) != 0 {
			_ = inj.sendXTestFakeInputLocked(x11EvtButtonPress, 4, 0, 0, 0)
			_ = inj.sendXTestFakeInputLocked(x11EvtButtonRelease, 4, 0, 0, 0)
		}
		if (buttonMask & remotedesk.ButtonWheelDown) != 0 {
			_ = inj.sendXTestFakeInputLocked(x11EvtButtonPress, 5, 0, 0, 0)
			_ = inj.sendXTestFakeInputLocked(x11EvtButtonRelease, 5, 0, 0, 0)
		}
		inj.prevButtons = buttonMask & (remotedesk.ButtonLeft | remotedesk.ButtonMiddle | remotedesk.ButtonRight)
		return nil
	}

	tx, ty := ResolveLinuxPointerTarget(x, y, inj.originX, inj.originY, logW, logH, inj.frameW, inj.frameH, inj.rootW, inj.rootH)
	return inj.fallbackMoveAndButtonLocked(tx, ty, buttonMask)
}

func (inj *linuxInputInjector) Key(keysym uint32, scancode uint16, down bool) error {
	inj.mu.Lock()
	wCap := inj.waylandCap
	inj.mu.Unlock()

	if wCap != nil && wCap.WaylandInjectKey(keysym, down) {
		return nil
	}

	inj.mu.Lock()
	defer inj.mu.Unlock()
	if webshare.IsWaylandSession() && inj.displayOverride == "" {
		return ErrWaylandInputNotGranted
	}

	if err := inj.ensureXTestLocked(); err == nil && inj.conn != nil && inj.xtestOpcode != 0 {
		kc := inj.lookupKeycodeLocked(keysym, scancode)
		if kc != 0 {
			evType := x11EvtKeyRelease
			if down {
				evType = x11EvtKeyPress
			}
			if err := inj.sendXTestFakeInputLocked(evType, kc, 0, 0, 0); err != nil {
				inj.resetConnLocked()
				return err
			}
			return nil
		}
	}
	return inj.fallbackKeyLocked(keysym, down)
}

func (inj *linuxInputInjector) SpecialCombo(combo string) error {
	return expandSpecialCombo(inj, combo)
}

func (inj *linuxInputInjector) SetClipboard(text string) error {
	inj.mu.Lock()
	inj.clipCache = text
	disp := inj.effectiveDisplayLocked()
	inj.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	if os.Getenv("WAYLAND_DISPLAY") != "" && disp == "" {
		if p, err := exec.LookPath("wl-copy"); err == nil {
			cmd := exec.CommandContext(ctx, p)
			cmd.Stdin = strings.NewReader(text)
			if cmd.Run() == nil {
				return nil
			}
		}
	}
	for _, candidate := range [][]string{
		{"xclip", "-selection", "clipboard"},
		{"xsel", "--clipboard", "--input"},
	} {
		if p, err := exec.LookPath(candidate[0]); err == nil {
			cmd := exec.CommandContext(ctx, p, candidate[1:]...)
			if disp != "" {
				cmd.Env = append(os.Environ(), "DISPLAY="+disp)
			}
			cmd.Stdin = strings.NewReader(text)
			if cmd.Run() == nil {
				return nil
			}
		}
	}
	return nil
}

func (inj *linuxInputInjector) GetClipboard() (string, error) {
	inj.mu.Lock()
	cached := inj.clipCache
	disp := inj.effectiveDisplayLocked()
	inj.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()

	if os.Getenv("WAYLAND_DISPLAY") != "" && disp == "" {
		if p, err := exec.LookPath("wl-paste"); err == nil {
			if out, err := exec.CommandContext(ctx, p, "--no-newline").Output(); err == nil {
				return string(out), nil
			}
		}
	}
	for _, candidate := range [][]string{
		{"xclip", "-selection", "clipboard", "-o"},
		{"xsel", "--clipboard", "--output"},
	} {
		if p, err := exec.LookPath(candidate[0]); err == nil {
			cmd := exec.CommandContext(ctx, p, candidate[1:]...)
			if disp != "" {
				cmd.Env = append(os.Environ(), "DISPLAY="+disp)
			}
			if out, err := cmd.Output(); err == nil {
				return string(out), nil
			}
		}
	}
	return cached, nil
}

func (inj *linuxInputInjector) effectiveDisplayLocked() string {
	if inj.displayOverride != "" {
		return inj.displayOverride
	}
	return strings.TrimSpace(os.Getenv("DISPLAY"))
}

func (inj *linuxInputInjector) resetConnLocked() {
	if inj.conn != nil {
		_ = inj.conn.Close()
		inj.conn = nil
	}
	inj.xtestOpcode = 0
}

func (inj *linuxInputInjector) sendXTestFakeInputLocked(evType, detail uint8, rootWin uint32, x, y int16) error {
	// XTestFakeInput (minor opcode 2, length 9 = 36 bytes):
	// [major(1), minor=2(1), len=9(2), type(1), detail(1), pad(2), time=0(4), root(4), pad(8), rootX(2), rootY(2), pad(7), deviceid=0(1)]
	var req [36]byte
	req[0] = inj.xtestOpcode
	req[1] = 2
	binary.LittleEndian.PutUint16(req[2:4], 9)
	req[4] = evType
	req[5] = detail
	binary.LittleEndian.PutUint32(req[12:16], rootWin)
	binary.LittleEndian.PutUint16(req[24:26], uint16(x))
	binary.LittleEndian.PutUint16(req[26:28], uint16(y))
	_ = inj.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	err := writeFull(inj.conn, req[:])
	_ = inj.conn.SetWriteDeadline(time.Time{})
	return err
}

func (inj *linuxInputInjector) lookupKeycodeLocked(keysym uint32, scancode uint16) uint8 {
	if kc, ok := inj.keysymMap[keysym]; ok && kc != 0 {
		return kc
	}
	if keysym >= 'A' && keysym <= 'Z' {
		if kc, ok := inj.keysymMap[keysym+('a'-'A')]; ok && kc != 0 {
			return kc
		}
	}
	if scancode > 0 && scancode < 247 {
		return uint8(scancode + 8)
	}
	// Standard Linux evdev + 8 X11 keycode fallback for US QWERTY
	if xt, _ := remotedesk.KeysymToXTScancode(keysym); xt != 0 {
		return xt + 8
	}
	return 0
}

func (inj *linuxInputInjector) ensureXTestLocked() error {
	if inj.conn != nil && inj.xtestOpcode != 0 {
		return nil
	}
	disp := inj.effectiveDisplayLocked()
	if disp == "" {
		return errors.New("X11 DISPLAY is not set")
	}
	host, dispNum, screenNum, err := parseLinuxX11Display(disp)
	if err != nil {
		return err
	}

	var conn net.Conn
	if host == "" || host == "unix" {
		sockPath := fmt.Sprintf("/tmp/.X11-unix/X%d", dispNum)
		conn, err = net.DialTimeout("unix", sockPath, 2*time.Second)
	} else {
		conn, err = net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(6000+dispNum)), 2*time.Second)
	}
	if err != nil {
		return err
	}

	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	authName, authData := readLinuxXauthority(dispNum)
	pad4 := func(n int) int { return (4 - (n % 4)) % 4 }
	nPad := pad4(len(authName))
	dPad := pad4(len(authData))

	setup := make([]byte, 12+len(authName)+nPad+len(authData)+dPad)
	setup[0] = 'l' // LittleEndian
	binary.LittleEndian.PutUint16(setup[2:4], 11)
	binary.LittleEndian.PutUint16(setup[4:6], 0)
	binary.LittleEndian.PutUint16(setup[6:8], uint16(len(authName)))
	binary.LittleEndian.PutUint16(setup[8:10], uint16(len(authData)))
	copy(setup[12:], authName)
	copy(setup[12+len(authName)+nPad:], authData)
	if err := writeFull(conn, setup); err != nil {
		_ = conn.Close()
		return err
	}

	var replyHdr [8]byte
	if _, err := io.ReadFull(conn, replyHdr[:]); err != nil {
		_ = conn.Close()
		return err
	}
	addWords := int(binary.LittleEndian.Uint16(replyHdr[6:8]))
	body := make([]byte, addWords*4)
	if _, err := io.ReadFull(conn, body); err != nil {
		_ = conn.Close()
		return err
	}
	if replyHdr[0] != 1 || len(body) < 32 {
		_ = conn.Close()
		return errors.New("X11 setup authentication rejected")
	}

	minKC := body[26]
	maxKC := body[27]
	vendorLen := int(binary.LittleEndian.Uint16(body[16:18]))
	numFormats := int(body[21])
	numRoots := int(body[20])
	pos := 32 + vendorLen + pad4(vendorLen) + numFormats*8

	var chosenRoot uint32
	var chosenW, chosenH int
	for s := 0; s < numRoots && pos+40 <= len(body); s++ {
		rootID := binary.LittleEndian.Uint32(body[pos : pos+4])
		wPx := int(binary.LittleEndian.Uint16(body[pos+20 : pos+22]))
		hPx := int(binary.LittleEndian.Uint16(body[pos+22 : pos+24]))
		if s == screenNum || chosenRoot == 0 {
			chosenRoot = rootID
			chosenW = wPx
			chosenH = hPx
		}
		nDepths := int(body[pos+39])
		pos += 40
		for d := 0; d < nDepths && pos+8 <= len(body); d++ {
			nVis := int(binary.LittleEndian.Uint16(body[pos+2 : pos+4]))
			pos += 8 + nVis*24
		}
	}
	if chosenRoot == 0 {
		_ = conn.Close()
		return errors.New("X11 root window not found")
	}

	// QueryExtension(opcode=98) for "XTEST" (5 bytes + 3 pad = 16 bytes)
	var qReq [16]byte
	qReq[0] = 98
	binary.LittleEndian.PutUint16(qReq[2:4], 4)
	binary.LittleEndian.PutUint16(qReq[4:6], 5)
	copy(qReq[8:13], "XTEST")
	if err := writeFull(conn, qReq[:]); err != nil {
		_ = conn.Close()
		return err
	}
	var qRep [32]byte
	if _, err := io.ReadFull(conn, qRep[:]); err != nil {
		_ = conn.Close()
		return err
	}
	if qRep[0] != 1 || qRep[8] == 0 {
		_ = conn.Close()
		return errors.New("X11 XTEST extension unavailable")
	}
	xtestMajor := qRep[9]

	// GetKeyboardMapping(opcode=101) to build exact keysym -> keycode lookup table
	ksMap := make(map[uint32]uint8)
	if maxKC >= minKC && minKC >= 8 {
		count := uint8(maxKC - minKC + 1)
		var kmReq [8]byte
		kmReq[0] = 101
		binary.LittleEndian.PutUint16(kmReq[2:4], 2)
		kmReq[4] = minKC
		kmReq[5] = count
		if err := writeFull(conn, kmReq[:]); err == nil {
			var kmRep [32]byte
			if _, err := io.ReadFull(conn, kmRep[:]); err == nil && kmRep[0] == 1 {
				symsPerKC := int(kmRep[1])
				extraWords := int(binary.LittleEndian.Uint32(kmRep[4:8]))
				symBytes := make([]byte, extraWords*4)
				if _, err := io.ReadFull(conn, symBytes); err == nil && symsPerKC > 0 {
					totalKCs := int(count)
					for i := 0; i < totalKCs; i++ {
						kc := uint8(int(minKC) + i)
						for col := 0; col < symsPerKC; col++ {
							off := (i*symsPerKC + col) * 4
							if off+4 <= len(symBytes) {
								sym := binary.LittleEndian.Uint32(symBytes[off : off+4])
								if sym != 0 {
									if _, exists := ksMap[sym]; !exists {
										ksMap[sym] = kc
									}
								}
							}
						}
					}
				}
			}
		}
	}

	inj.conn = conn
	inj.rootWin = chosenRoot
	inj.rootW = chosenW
	inj.rootH = chosenH
	inj.xtestOpcode = xtestMajor
	inj.minKeycode = minKC
	inj.maxKeycode = maxKC
	inj.keysymMap = ksMap
	return nil
}

func (inj *linuxInputInjector) fallbackMoveAndButtonLocked(x, y int, buttonMask uint8) error {
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	if p, err := exec.LookPath("ydotool"); err == nil {
		if !inj.hasLast || x != inj.lastX || y != inj.lastY {
			_ = exec.CommandContext(ctx, p, "mousemove", "--absolute", "-x", strconv.Itoa(x), "-y", strconv.Itoa(y)).Run()
			inj.lastX, inj.lastY = x, y
			inj.hasLast = true
		}
		if (buttonMask&remotedesk.ButtonLeft) != 0 && (inj.prevButtons&remotedesk.ButtonLeft) == 0 {
			_ = exec.CommandContext(ctx, p, "click", "0x40").Run()
		} else if (buttonMask&remotedesk.ButtonLeft) == 0 && (inj.prevButtons&remotedesk.ButtonLeft) != 0 {
			_ = exec.CommandContext(ctx, p, "click", "0x80").Run()
		}
		inj.prevButtons = buttonMask
		return nil
	}
	if p, err := exec.LookPath("xdotool"); err == nil {
		if !inj.hasLast || x != inj.lastX || y != inj.lastY {
			_ = exec.CommandContext(ctx, p, "mousemove", strconv.Itoa(x), strconv.Itoa(y)).Run()
			inj.lastX, inj.lastY = x, y
			inj.hasLast = true
		}
		return nil
	}
	return nil
}

func (inj *linuxInputInjector) fallbackKeyLocked(keysym uint32, down bool) error {
	if !down {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	if p, err := exec.LookPath("wtype"); err == nil && keysym >= 0x20 && keysym <= 0x7e {
		cmd := exec.CommandContext(ctx, p, "--", string(rune(keysym)))
		sysfallback.HideSubprocessWindow(cmd)
		return cmd.Run()
	}
	return nil
}

func parseLinuxX11Display(spec string) (host string, displayNum int, screenNum int, err error) {
	colonIdx := strings.LastIndex(spec, ":")
	if colonIdx < 0 {
		return "", 0, 0, fmt.Errorf("invalid DISPLAY %q", spec)
	}
	host = spec[:colonIdx]
	rest := spec[colonIdx+1:]
	if dotIdx := strings.IndexByte(rest, '.'); dotIdx >= 0 {
		d, e1 := strconv.Atoi(rest[:dotIdx])
		s, e2 := strconv.Atoi(rest[dotIdx+1:])
		if e1 != nil || e2 != nil {
			return "", 0, 0, fmt.Errorf("invalid DISPLAY %q", spec)
		}
		return host, d, s, nil
	}
	d, e := strconv.Atoi(rest)
	if e != nil {
		return "", 0, 0, fmt.Errorf("invalid DISPLAY %q", spec)
	}
	return host, d, 0, nil
}

func readLinuxXauthority(displayNum int) (string, []byte) {
	authPath := strings.TrimSpace(os.Getenv("XAUTHORITY"))
	if authPath == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			authPath = filepath.Join(home, ".Xauthority")
		}
	}
	if authPath == "" {
		return "", nil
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
		if string(nameB) == "MIT-MAGIC-COOKIE-1" {
			if string(numB) == dispStr {
				return string(nameB), dataB
			}
			if fbName == "" {
				fbName = string(nameB)
				fbData = dataB
			}
		}
	}
	return fbName, fbData
}
