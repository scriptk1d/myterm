// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file x11cap.go
 * @brief Pure-Go (`CGO_ENABLED=0`) X11 Root Window & Live Mouse Cursor screen capture client (`GetImage` + `QueryPointer`),
 *        supporting `MIT-MAGIC-COOKIE-1` `.Xauthority` authentication, reusable zero-churn band buffers,
 *        hardware SIMD (`AVX2`/`NEON`) pixel unswizzling, and multi-monitor cropping.
 * @ingroup webshare
 */
package webshare

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"io"
	"myterm/pkg/simdimg"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type x11VisualFormat struct {
	id        uint32
	depth     uint8
	bpp       uint8
	scanPad   uint8
	byteOrder uint8 // 0 = LSBFirst, 1 = MSBFirst
	redMask   uint32
	greenMask uint32
	blueMask  uint32
	redShift  uint
	greenShft uint
	blueShift uint
}

// x11DesktopGrabber maintains a persistent pure-Go X11 connection to grab the physical host desktop
// (Root Window) and composite the live mouse pointer arrow with zero CGO and zero per-frame subprocesses.
type x11DesktopGrabber struct {
	mu          sync.Mutex
	displaySpec string
	conn        net.Conn
	rootWin     uint32
	rootW       int
	rootH       int
	maxReqBytes  int
	ridBase      uint32
	vis          x11VisualFormat
	bandBuf      []byte
	shm          x11SHMState
	fbRing       [3]*image.RGBA
	fbIdx        int
	geomSkipLeft int
}

func maskLowBitShift(mask uint32) uint {
	if mask == 0 {
		return 0
	}
	var s uint
	for (mask & 1) == 0 {
		mask >>= 1
		s++
	}
	return s
}

func parseX11DisplaySpec(spec string) (host string, displayNum int, screenNum int, err error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", 0, 0, fmt.Errorf("DISPLAY is empty")
	}
	colonIdx := strings.LastIndex(spec, ":")
	if colonIdx < 0 {
		return "", 0, 0, fmt.Errorf("invalid DISPLAY %q", spec)
	}
	host = spec[:colonIdx]
	rest := spec[colonIdx+1:]
	if dotIdx := strings.IndexByte(rest, '.'); dotIdx >= 0 {
		d, e1 := strconv.Atoi(rest[:dotIdx])
		sc, e2 := strconv.Atoi(rest[dotIdx+1:])
		if e1 != nil || e2 != nil || d < 0 || sc < 0 {
			return "", 0, 0, fmt.Errorf("invalid DISPLAY %q", spec)
		}
		return host, d, sc, nil
	}
	d, e := strconv.Atoi(rest)
	if e != nil || d < 0 {
		return "", 0, 0, fmt.Errorf("invalid DISPLAY %q", spec)
	}
	return host, d, 0, nil
}

// readXauthorityCookie parses ~/.Xauthority (or $XAUTHORITY) in big-endian Xau format to extract
// the MIT-MAGIC-COOKIE-1 token for displayNum.
func readXauthorityCookie(displayNum int) (string, []byte) {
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
	readBytes := func() ([]byte, bool) {
		var n uint16
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return nil, false
		}
		buf := make([]byte, int(n))
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, false
		}
		return buf, true
	}

	var fallbackName string
	var fallbackData []byte

	for r.Len() > 0 {
		var family uint16
		if err := binary.Read(r, binary.BigEndian, &family); err != nil {
			break
		}
		_, ok1 := readBytes() // address
		numB, ok2 := readBytes()
		nameB, ok3 := readBytes()
		dataB, ok4 := readBytes()
		if !ok1 || !ok2 || !ok3 || !ok4 {
			break
		}
		name := string(nameB)
		if name != "MIT-MAGIC-COOKIE-1" || len(dataB) == 0 {
			continue
		}
		if string(numB) == dispStr {
			return name, dataB
		}
		if len(numB) == 0 && len(fallbackData) == 0 {
			fallbackName = name
			fallbackData = dataB
		}
	}
	return fallbackName, fallbackData
}

func pad4(n int) int {
	return (4 - (n % 4)) % 4
}

func (g *x11DesktopGrabber) Close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closeLocked()
}

func (g *x11DesktopGrabber) closeLocked() {
	if g.conn != nil {
		g.shm.close(g.conn)
		_ = g.conn.Close()
		g.conn = nil
	}
	g.geomSkipLeft = 0
}

func (g *x11DesktopGrabber) ensureConnectedLocked(displaySpec string) error {
	if g.conn != nil && g.displaySpec == displaySpec {
		return nil
	}
	g.closeLocked()

	host, dispNum, screenNum, err := parseX11DisplaySpec(displaySpec)
	if err != nil {
		return err
	}

	var conn net.Conn
	isLocalUnix := false
	dialer := net.Dialer{Timeout: 1200 * time.Millisecond}
	if host == "" || host == "unix" || host == "localhost" {
		sockPath := fmt.Sprintf("/tmp/.X11-unix/X%d", dispNum)
		conn, err = dialer.Dial("unix", sockPath)
		if err == nil && conn != nil {
			isLocalUnix = true
		}
	}
	if conn == nil {
		tcpHost := host
		if tcpHost == "" || tcpHost == "unix" {
			tcpHost = "127.0.0.1"
		}
		conn, err = dialer.Dial("tcp", net.JoinHostPort(tcpHost, strconv.Itoa(6000+dispNum)))
	}
	if err != nil {
		return err
	}

	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	authName, authData := readXauthorityCookie(dispNum)
	namePad := pad4(len(authName))
	dataPad := pad4(len(authData))
	setupReq := make([]byte, 12+len(authName)+namePad+len(authData)+dataPad)
	setupReq[0] = 'l' // LSBFirst
	binary.LittleEndian.PutUint16(setupReq[2:4], 11)
	binary.LittleEndian.PutUint16(setupReq[4:6], 0)
	binary.LittleEndian.PutUint16(setupReq[6:8], uint16(len(authName)))
	binary.LittleEndian.PutUint16(setupReq[8:10], uint16(len(authData)))
	off := 12
	copy(setupReq[off:], authName)
	off += len(authName) + namePad
	copy(setupReq[off:], authData)

	if _, err := conn.Write(setupReq); err != nil {
		_ = conn.Close()
		return err
	}

	var hdr [8]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return err
	}
	status := hdr[0]
	addWords := int(binary.LittleEndian.Uint16(hdr[6:8]))
	body := make([]byte, addWords*4)
	if _, err := io.ReadFull(conn, body); err != nil {
		_ = conn.Close()
		return err
	}
	if status != 1 {
		reasonLen := int(hdr[1])
		if reasonLen > len(body) {
			reasonLen = len(body)
		}
		_ = conn.Close()
		return fmt.Errorf("X11 connection rejected (status=%d): %s", status, strings.TrimSpace(string(body[:reasonLen])))
	}
	if len(body) < 32 {
		_ = conn.Close()
		return fmt.Errorf("X11 setup response truncated (%d bytes)", len(body))
	}

	// X11 Connection Setup Success body offsets (after 8-byte header):
	// 16..17: length-of-vendor
	// 18..19: maximum-request-length (in 4-byte units)
	// 20: number-of-screens-in-roots
	// 21: number-of-formats-in-pixmap-formats
	// 22: image-byte-order (0=LSBFirst, 1=MSBFirst)
	vLen := int(binary.LittleEndian.Uint16(body[16:18]))
	maxReqUnits := int(binary.LittleEndian.Uint16(body[18:20]))
	numScreens := int(body[20])
	numFormats := int(body[21])
	imageByteOrder := body[22]

	pos := 32 + vLen + pad4(vLen)
	depthToFormat := make(map[uint8][2]uint8) // depth -> {bpp, scanlinePad}
	for i := 0; i < numFormats && pos+8 <= len(body); i++ {
		d := body[pos]
		bpp := body[pos+1]
		sp := body[pos+2]
		depthToFormat[d] = [2]uint8{bpp, sp}
		pos += 8
	}

	if screenNum >= numScreens {
		screenNum = 0
	}

	var chosenRoot uint32
	var chosenW, chosenH int
	var chosenRootDepth uint8
	var chosenRootVisID uint32
	visualMasks := make(map[uint32][3]uint32)

	for sIdx := 0; sIdx < numScreens && pos+40 <= len(body); sIdx++ {
		rootID := binary.LittleEndian.Uint32(body[pos : pos+4])
		wPx := int(binary.LittleEndian.Uint16(body[pos+20 : pos+22]))
		hPx := int(binary.LittleEndian.Uint16(body[pos+22 : pos+24]))
		rootVis := binary.LittleEndian.Uint32(body[pos+32 : pos+36])
		rootDepth := body[pos+38]
		nDepths := int(body[pos+39])
		pos += 40

		for dIdx := 0; dIdx < nDepths && pos+8 <= len(body); dIdx++ {
			nVis := int(binary.LittleEndian.Uint16(body[pos+2 : pos+4]))
			pos += 8
			for vIdx := 0; vIdx < nVis && pos+24 <= len(body); vIdx++ {
				vid := binary.LittleEndian.Uint32(body[pos : pos+4])
				rMask := binary.LittleEndian.Uint32(body[pos+8 : pos+12])
				gMask := binary.LittleEndian.Uint32(body[pos+12 : pos+16])
				bMask := binary.LittleEndian.Uint32(body[pos+16 : pos+20])
				if sIdx == screenNum {
					visualMasks[vid] = [3]uint32{rMask, gMask, bMask}
				}
				pos += 24
			}
		}

		if sIdx == screenNum {
			chosenRoot = rootID
			chosenW = wPx
			chosenH = hPx
			chosenRootDepth = rootDepth
			chosenRootVisID = rootVis
		}
	}

	if chosenRoot == 0 || chosenW <= 0 || chosenH <= 0 {
		_ = conn.Close()
		return fmt.Errorf("X11 screen %d returned invalid root geometry (%dx%d)", screenNum, chosenW, chosenH)
	}

	fmtInfo, ok := depthToFormat[chosenRootDepth]
	if !ok {
		fmtInfo = [2]uint8{32, 32}
	}
	masks, hasMasks := visualMasks[chosenRootVisID]
	if !hasMasks || (masks[0] == 0 && masks[1] == 0 && masks[2] == 0) {
		masks = [3]uint32{0x00FF0000, 0x0000FF00, 0x000000FF}
	}

	maxBytes := maxReqUnits * 4
	if maxBytes < 65536 {
		maxBytes = 262144
	}

	_ = conn.SetDeadline(time.Time{})
	ridBase := binary.LittleEndian.Uint32(body[4:8])
	g.displaySpec = displaySpec
	g.conn = conn
	g.rootWin = chosenRoot
	g.rootW = chosenW
	g.rootH = chosenH
	g.maxReqBytes = maxBytes
	g.ridBase = ridBase
	g.geomSkipLeft = 60
	g.vis = x11VisualFormat{
		id:        chosenRootVisID,
		depth:     chosenRootDepth,
		bpp:       fmtInfo[0],
		scanPad:   fmtInfo[1],
		byteOrder: imageByteOrder,
		redMask:   masks[0],
		greenMask: masks[1],
		blueMask:  masks[2],
		redShift:  maskLowBitShift(masks[0]),
		greenShft: maskLowBitShift(masks[1]),
		blueShift: maskLowBitShift(masks[2]),
	}
	g.shm.initExtensions(conn, ridBase, isLocalUnix)
	return nil
}

// RootBounds returns the current X11 Root Window dimensions (virtual desktop bounding all monitors).
func (g *x11DesktopGrabber) RootBounds(displaySpec string) (int, int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.ensureConnectedLocked(displaySpec); err != nil {
		return 0, 0, err
	}
	return g.rootW, g.rootH, nil
}

// Capture grabs the requested rectangle of the X11 Root Window (or the entire desktop if crop is empty)
// and composites the live OS mouse cursor on top.
func (g *x11DesktopGrabber) Capture(displaySpec string, crop image.Rectangle) (*image.RGBA, error) {
	img, _, err := g.CaptureEx(displaySpec, crop, false)
	return img, err
}

func (g *x11DesktopGrabber) CaptureEx(displaySpec string, crop image.Rectangle, separateCursor bool) (*image.RGBA, *HardwareCursorFrame, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if err := g.ensureConnectedLocked(displaySpec); err != nil {
		return nil, nil, err
	}
	img, cur, err := g.captureRectLocked(crop, separateCursor)
	if err != nil {
		g.closeLocked()
		if rErr := g.ensureConnectedLocked(displaySpec); rErr != nil {
			return nil, nil, err
		}
		img, cur, err = g.captureRectLocked(crop, separateCursor)
	}
	return img, cur, err
}

func (g *x11DesktopGrabber) captureRectLocked(crop image.Rectangle, separateCursor bool) (*image.RGBA, *HardwareCursorFrame, error) {
	_ = g.conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	defer func() {
		if g.conn != nil {
			_ = g.conn.SetDeadline(time.Time{})
		}
	}()

	// Re-query root window geometry periodically (every 60 frames) rather than every frame
	// to avoid an extra synchronous X11 socket RTT on the hot path.
	if g.geomSkipLeft <= 0 {
		var geoReq [8]byte
		geoReq[0] = 14 // GetGeometry
		binary.LittleEndian.PutUint16(geoReq[2:4], 2)
		binary.LittleEndian.PutUint32(geoReq[4:8], g.rootWin)
		if _, err := g.conn.Write(geoReq[:]); err != nil {
			return nil, nil, err
		}
		var geoResp [32]byte
		if _, err := io.ReadFull(g.conn, geoResp[:]); err != nil {
			return nil, nil, err
		}
		if geoResp[0] == 1 {
			rw := int(binary.LittleEndian.Uint16(geoResp[16:18]))
			rh := int(binary.LittleEndian.Uint16(geoResp[18:20]))
			if rw > 0 && rh > 0 {
				g.rootW = rw
				g.rootH = rh
			}
		}
		g.geomSkipLeft = 60
	} else {
		g.geomSkipLeft--
	}

	rootRect := image.Rect(0, 0, g.rootW, g.rootH)
	target := rootRect
	if crop.Dx() > 0 && crop.Dy() > 0 {
		inter := crop.Intersect(rootRect)
		if inter.Dx() > 0 && inter.Dy() > 0 {
			target = inter
		}
	}

	w := target.Dx()
	h := target.Dy()
	// Reuse a persistent 3-slot RGBA ring buffer so steady-state capture allocates 0 B/frame.
	dst := g.fbRing[g.fbIdx]
	if dst == nil || dst.Bounds().Dx() != w || dst.Bounds().Dy() != h || dst.Stride != w*4 {
		dst = image.NewRGBA(image.Rect(0, 0, w, h))
		g.fbRing[g.fbIdx] = dst
	}
	g.fbIdx = (g.fbIdx + 1) % len(g.fbRing)

	bytesPerPixel := int(g.vis.bpp) / 8
	if bytesPerPixel < 2 {
		bytesPerPixel = 4
	}
	padBytes := int(g.vis.scanPad) / 8
	if padBytes < 1 {
		padBytes = 4
	}
	stride := ((w*bytesPerPixel + padBytes - 1) / padBytes) * padBytes

	usedSHM := false
	if g.shm.ensureAttached(g.conn, g.ridBase, w, h, stride) {
		if rawSHM, shmErr := g.shm.shmGetImage(g.conn, g.rootWin, target.Min.X, target.Min.Y, w, h); shmErr == nil {
			decodeX11BandToRGBA(dst, 0, w, h, stride, bytesPerPixel, g.vis, rawSHM)
			usedSHM = true
		} else {
			g.shm.detachSHM(g.conn)
		}
	}

	if !usedSHM {
		// Fallback: grab in horizontal bands (~2 MB per band) so 4K monitors work on any X server.
		rowsPerBand := max(1, min(h, (2*1024*1024)/max(1, stride)))
		for yOff := 0; yOff < h; yOff += rowsPerBand {
			bandH := min(rowsPerBand, h-yOff)

			var req [20]byte
			req[0] = 73 // GetImage
			req[1] = 2  // ZPixmap
			binary.LittleEndian.PutUint16(req[2:4], 5)
			binary.LittleEndian.PutUint32(req[4:8], g.rootWin)
			binary.LittleEndian.PutUint16(req[8:10], uint16(int16(target.Min.X)))
			binary.LittleEndian.PutUint16(req[10:12], uint16(int16(target.Min.Y+yOff)))
			binary.LittleEndian.PutUint16(req[12:14], uint16(w))
			binary.LittleEndian.PutUint16(req[14:16], uint16(bandH))
			binary.LittleEndian.PutUint32(req[16:20], 0xFFFFFFFF)

			if _, err := g.conn.Write(req[:]); err != nil {
				return nil, nil, err
			}

			var repHdr [32]byte
			if _, err := io.ReadFull(g.conn, repHdr[:]); err != nil {
				return nil, nil, err
			}
			if repHdr[0] == 0 {
				return nil, nil, fmt.Errorf("X11 GetImage error code=%d", repHdr[1])
			}
			if repHdr[0] != 1 {
				return nil, nil, fmt.Errorf("unexpected X11 reply type=%d", repHdr[0])
			}
			replyWords := uint64(binary.LittleEndian.Uint32(repHdr[4:8]))
			replyBytes := replyWords * 4
			const maxX11BandReplyBytes = 32 << 20
			maxExpected := uint64(stride)*uint64(bandH) + 4096
			if maxExpected < maxX11BandReplyBytes {
				maxExpected = maxX11BandReplyBytes
			}
			if replyBytes > maxX11BandReplyBytes || replyBytes > maxExpected {
				return nil, nil, fmt.Errorf("X11 GetImage reply too large (%d bytes)", replyBytes)
			}
			needBytes := int(replyBytes)
			if cap(g.bandBuf) < needBytes {
				g.bandBuf = make([]byte, needBytes)
			}
			rawPix := g.bandBuf[:needBytes]
			if _, err := io.ReadFull(g.conn, rawPix); err != nil {
				return nil, nil, err
			}

			decodeX11BandToRGBA(dst, yOff, w, bandH, stride, bytesPerPixel, g.vis, rawPix)
		}
	}

	var outCur *HardwareCursorFrame
	var ptrReq [8]byte
	ptrReq[0] = 38
	binary.LittleEndian.PutUint16(ptrReq[2:4], 2)
	binary.LittleEndian.PutUint32(ptrReq[4:8], g.rootWin)
	if _, err := g.conn.Write(ptrReq[:]); err == nil {
		var ptrRep [32]byte
		if _, rErr := io.ReadFull(g.conn, ptrRep[:]); rErr == nil && ptrRep[0] == 1 {
			rootX := int(int16(binary.LittleEndian.Uint16(ptrRep[16:18])))
			rootY := int(int16(binary.LittleEndian.Uint16(ptrRep[18:20])))
			cx := rootX - target.Min.X
			cy := rootY - target.Min.Y
			if cx >= 0 && cy >= 0 && cx < w && cy < h {
				if separateCursor {
					arrowImg, arrowID := DefaultArrowCursorRGBA()
					outCur = &HardwareCursorFrame{
						Visible: true,
						X:       cx,
						Y:       cy,
						HotX:    0,
						HotY:    0,
						ShapeID: arrowID,
						RGBA:    arrowImg,
					}
				} else {
					DrawScreenCursorArrow(dst, cx, cy)
				}
			} else if separateCursor {
				outCur = &HardwareCursorFrame{Visible: false}
			}
		}
	}

	return dst, outCur, nil
}

func decodeX11BandToRGBA(dst *image.RGBA, dstYStart, w, bandH, srcStride, bytesPerPx int, vis x11VisualFormat, raw []byte) {
	// Hardware SIMD fast paths for standard 32-bpp X11 ZPixmap formats:
	isFastBGRX := bytesPerPx == 4 && vis.byteOrder == 0 &&
		vis.redMask == 0x00FF0000 && vis.greenMask == 0x0000FF00 && vis.blueMask == 0x000000FF
	isFastRGBX := bytesPerPx == 4 && vis.byteOrder == 0 &&
		vis.redMask == 0x000000FF && vis.greenMask == 0x0000FF00 && vis.blueMask == 0x00FF0000
	isFastXRGBBig := bytesPerPx == 4 && vis.byteOrder == 1 &&
		vis.redMask == 0x00FF0000 && vis.greenMask == 0x0000FF00 && vis.blueMask == 0x000000FF

	for row := 0; row < bandH; row++ {
		srcRowOff := row * srcStride
		dstRowOff := (dstYStart + row) * dst.Stride
		if srcRowOff+w*bytesPerPx > len(raw) {
			break
		}
		if isFastBGRX {
			simdimg.ConvertBGRAToRGBAOpaque(dst.Pix[dstRowOff:dstRowOff+w*4], raw[srcRowOff:srcRowOff+w*4], w)
			continue
		}
		if isFastRGBX {
			simdimg.CopyAndForceOpaqueRGBA(dst.Pix[dstRowOff:dstRowOff+w*4], raw[srcRowOff:srcRowOff+w*4], w)
			continue
		}
		if isFastXRGBBig {
			simdimg.ConvertARGBToRGBAOpaque(dst.Pix[dstRowOff:dstRowOff+w*4], raw[srcRowOff:srcRowOff+w*4], w)
			continue
		}

		for x := 0; x < w; x++ {
			pOff := srcRowOff + x*bytesPerPx
			var px uint32
			switch bytesPerPx {
			case 4:
				if vis.byteOrder == 0 {
					px = binary.LittleEndian.Uint32(raw[pOff : pOff+4])
				} else {
					px = binary.BigEndian.Uint32(raw[pOff : pOff+4])
				}
			case 3:
				if vis.byteOrder == 0 {
					px = uint32(raw[pOff]) | (uint32(raw[pOff+1]) << 8) | (uint32(raw[pOff+2]) << 16)
				} else {
					px = (uint32(raw[pOff]) << 16) | (uint32(raw[pOff+1]) << 8) | uint32(raw[pOff+2])
				}
			case 2:
				var v16 uint16
				if vis.byteOrder == 0 {
					v16 = binary.LittleEndian.Uint16(raw[pOff : pOff+2])
				} else {
					v16 = binary.BigEndian.Uint16(raw[pOff : pOff+2])
				}
				// RGB565
				r := uint8(((uint32(v16) >> 11) & 0x1F) * 255 / 31)
				g := uint8(((uint32(v16) >> 5) & 0x3F) * 255 / 63)
				b := uint8((uint32(v16) & 0x1F) * 255 / 31)
				dOff := dstRowOff + x*4
				dst.Pix[dOff+0] = r
				dst.Pix[dOff+1] = g
				dst.Pix[dOff+2] = b
				dst.Pix[dOff+3] = 0xFF
				continue
			}

			dOff := dstRowOff + x*4
			dst.Pix[dOff+0] = uint8((px & vis.redMask) >> vis.redShift)
			dst.Pix[dOff+1] = uint8((px & vis.greenMask) >> vis.greenShft)
			dst.Pix[dOff+2] = uint8((px & vis.blueMask) >> vis.blueShift)
			dst.Pix[dOff+3] = 0xFF
		}
	}
}

// DrawScreenCursorArrow draws a crisp, high-visibility OS pointer arrow (white fill + dark outline)
// onto dst at (cx, cy) so remote meeting viewers can follow mouse movements naturally.
func DrawScreenCursorArrow(dst *image.RGBA, cx, cy int) {
	if dst == nil {
		return
	}
	// 16x16 classic pointer bitmap: 'X' = dark outline, '.' = white fill, ' ' = transparent
	var arrow = [16]string{
		"X               ",
		"XX              ",
		"X.X             ",
		"X..X            ",
		"X...X           ",
		"X....X          ",
		"X.....X         ",
		"X......X        ",
		"X.......X       ",
		"X........X      ",
		"X.....XXXXX     ",
		"X..X..X         ",
		"X.X X..X        ",
		"XX  X..X        ",
		"X    X..X       ",
		"     XXXX       ",
	}
	bounds := dst.Bounds()
	outline := color.RGBA{R: 15, G: 23, B: 42, A: 255}
	fill := color.RGBA{R: 255, G: 255, B: 255, A: 255}
	for dy, row := range arrow {
		py := cy + dy
		if py < bounds.Min.Y || py >= bounds.Max.Y {
			continue
		}
		for dx := 0; dx < len(row); dx++ {
			px := cx + dx
			if px < bounds.Min.X || px >= bounds.Max.X {
				continue
			}
			switch row[dx] {
			case 'X':
				dst.SetRGBA(px, py, outline)
			case '.':
				dst.SetRGBA(px, py, fill)
			}
		}
	}
}
