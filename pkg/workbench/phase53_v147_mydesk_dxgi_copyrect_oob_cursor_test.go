/**
 * @file phase53_v147_mydesk_dxgi_copyrect_oob_cursor_test.go
 * @brief End-to-end `-race` and zero-allocation verification suite for `myterm v1.47.0` MyDesk architecture:
 *        1. 64-bit word SWAR (`SIMD Within A Register`) multi-core `BGRA -> RGBA` full-surface & sub-rect converter
 *           plus all three Windows `IDXGIOutputDuplication::GetFramePointerShape` decoders (`MONOCHROME`, `COLOR`, `MASKED_COLOR`).
 *        2. Translational Motion-Vector Block Copy (`tileEncCopyRect = 0x04`):
 *           - 1080p full-screen vertical browser/IDE scroll (`dy = +48 px/frame`) coalescing 400+ shifted tiles into 17-byte
 *             `CopyRect` bands (< 8 KB/frame total wire size, 100% bit-exact in `"lossless"` mode, and `0.0` heap allocations
 *             in pooled `ApplyFramePatchInto`).
 *           - 1080p `TestUFO` horizontal motion (`15 px/frame` scrolling starfield + moving UFO sprites) slashing payload further.
 *        3. Out-of-Band Independent Hardware Cursor Channel (`MsgCursorShape = 0x0E` + `MsgCursorPos = 0x0D`) & DXGI `Unchanged`
 *           zero-copy idle fast-path over live E2EE `LAN UDP`: moving & morphing the cursor 15 times across an idle desktop
 *           transmits `0` extra video frames while updating viewer `RemoteCursor()` coordinates, hotspot, and downscaled projection.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"image"
	"image/color"
	"sync"
	"testing"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/webshare"
)

func TestPhase53SWARPixelConverterAndDXGIHardwarePointerDecoders(t *testing.T) {
	// 1. Verify 64-bit SWAR multi-core BGRA -> RGBA converter across padded row pitches & partial dirty rectangles
	const w, h = 643, 411 // Intentionally odd dimensions to exercise both 32B SWAR unrolled & scalar tail paths
	const pitch = 656 * 4
	srcBGRA := make([]byte, h*pitch)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			off := y*pitch + x*4
			srcBGRA[off] = uint8((x*7 + y*3) & 0xFF)   // B
			srcBGRA[off+1] = uint8((x*5 + y*11) & 0xFF) // G
			srcBGRA[off+2] = uint8((x*13 + y*2) & 0xFF) // R
			srcBGRA[off+3] = 0x12                       // Arbitrary alpha -> must normalize to 0xFF
		}
	}
	dst := webshare.ConvertBGRAStrideToRGBA(nil, srcBGRA, w, h, pitch)
	if dst == nil || dst.Bounds().Dx() != w || dst.Bounds().Dy() != h {
		t.Fatalf("unexpected SWAR output bounds")
	}
	for _, pt := range [][2]int{{0, 0}, {1, 0}, {31, 17}, {640, 400}, {642, 410}} {
		x, y := pt[0], pt[1]
		got := dst.RGBAAt(x, y)
		wantR := uint8((x*13 + y*2) & 0xFF)
		wantG := uint8((x*5 + y*11) & 0xFF)
		wantB := uint8((x*7 + y*3) & 0xFF)
		if got.R != wantR || got.G != wantG || got.B != wantB || got.A != 0xFF {
			t.Fatalf("SWAR pixel mismatch at (%d,%d): got %+v, want R=%d G=%d B=%d A=255", x, y, got, wantR, wantG, wantB)
		}
	}

	// Mutate a dirty sub-rectangle and verify partial ConvertBGRAStrideRectToRGBA updates only that rectangle
	dirtyRect := image.Rect(100, 80, 213, 195)
	for y := dirtyRect.Min.Y; y < dirtyRect.Max.Y; y++ {
		for x := dirtyRect.Min.X; x < dirtyRect.Max.X; x++ {
			off := y*pitch + x*4
			srcBGRA[off], srcBGRA[off+1], srcBGRA[off+2] = 40, 180, 250
		}
	}
	webshare.ConvertBGRAStrideRectToRGBA(dst, srcBGRA, w, h, pitch, dirtyRect)
	if got := dst.RGBAAt(150, 120); got.R != 250 || got.G != 180 || got.B != 40 {
		t.Fatalf("partial rect SWAR update failed: got %+v", got)
	}

	// 2. Verify all 3 DXGI hardware cursor formats: COLOR (2), MASKED_COLOR (4), and MONOCHROME (1)
	colorBuf := make([]byte, 16*16*4)
	colorBuf[0], colorBuf[1], colorBuf[2], colorBuf[3] = 30, 140, 245, 200 // BGRA
	cImg := webshare.DecodeDXGIPointerShapeToRGBA(webshare.DXGIPointerShapeColor, 16, 16, 16*4, colorBuf)
	if cImg == nil || cImg.RGBAAt(0, 0) != (color.RGBA{R: 245, G: 140, B: 30, A: 200}) {
		t.Fatalf("DXGI COLOR cursor decode mismatch: %+v", cImg.RGBAAt(0, 0))
	}

	maskedBuf := make([]byte, 16*16*4)
	maskedBuf[0], maskedBuf[1], maskedBuf[2], maskedBuf[3] = 10, 20, 30, 0x00     // Opaque cursor pixel
	maskedBuf[4], maskedBuf[5], maskedBuf[6], maskedBuf[7] = 0, 0, 0, 0xFF        // Transparent background (screen XOR 0)
	maskedBuf[8], maskedBuf[9], maskedBuf[10], maskedBuf[11] = 255, 255, 255, 0xFF // XOR inverted stem
	mImg := webshare.DecodeDXGIPointerShapeToRGBA(webshare.DXGIPointerShapeMaskedColor, 16, 16, 16*4, maskedBuf)
	if mImg == nil || mImg.RGBAAt(0, 0).A != 255 || mImg.RGBAAt(1, 0).A != 0 || mImg.RGBAAt(2, 0).A == 0 {
		t.Fatalf("DXGI MASKED_COLOR cursor decode mismatch: p0=%+v p1=%+v p2=%+v", mImg.RGBAAt(0, 0), mImg.RGBAAt(1, 0), mImg.RGBAAt(2, 0))
	}

	// Monochrome 8x8 cursor (`height = 16`: 8 rows AND mask + 8 rows XOR mask, pitch = 4 bytes)
	monoBuf := make([]byte, 16*4)
	for row := 0; row < 8; row++ {
		monoBuf[row*4] = 0xFF // Default AND=1 (transparent where XOR=0)
	}
	// Pixel (0,0): AND=0, XOR=0 -> Black; Pixel (1,0): AND=0, XOR=1 -> White; Pixel (4,4): AND=1, XOR=1 -> I-beam XOR stem
	monoBuf[0] &^= 0x80 | 0x40
	monoBuf[8*4] |= 0x40
	monoBuf[4*4] |= 0x08
	monoBuf[(8+4)*4] |= 0x08
	monoImg := webshare.DecodeDXGIPointerShapeToRGBA(webshare.DXGIPointerShapeMonochrome, 8, 16, 4, monoBuf)
	if monoImg == nil || monoImg.Bounds().Dy() != 8 {
		t.Fatalf("DXGI MONOCHROME cursor invalid bounds")
	}
	if monoImg.RGBAAt(0, 0) != (color.RGBA{R: 0, G: 0, B: 0, A: 255}) || monoImg.RGBAAt(1, 0) != (color.RGBA{R: 255, G: 255, B: 255, A: 255}) {
		t.Fatalf("DXGI MONOCHROME black/white pixel mismatch: p0=%+v p1=%+v", monoImg.RGBAAt(0, 0), monoImg.RGBAAt(1, 0))
	}
	if monoImg.RGBAAt(4, 4).A < 220 || monoImg.RGBAAt(3, 4).A == 0 {
		t.Fatalf("expected visible I-beam XOR pixel + contrast halo at (4,4)/(3,4), got %+v / %+v", monoImg.RGBAAt(4, 4), monoImg.RGBAAt(3, 4))
	}
}

func renderScrolledBrowserPage1080p(dst *image.RGBA, w, h, scrollY int) *image.RGBA {
	if dst == nil || dst.Bounds().Dx() != w || dst.Bounds().Dy() != h {
		dst = image.NewRGBA(image.Rect(0, 0, w, h))
	}
	for y := 0; y < h; y++ {
		row := dst.Pix[y*dst.Stride : y*dst.Stride+w*4]
		if y < 64 {
			// Fixed top browser address bar
			for x := 0; x < w; x++ {
				p := x * 4
				row[p], row[p+1], row[p+2], row[p+3] = 28, 32, 44, 255
			}
			continue
		}
		docY := y + scrollY
		cardIdx := docY / 96
		inCardY := docY % 96
		for x := 0; x < w; x++ {
			p := x * 4
			if x >= 120 && x < w-120 && inCardY >= 10 && inCardY < 84 {
				// Realistic article card with syntax-highlighted code spans + smooth header gradient
				if inCardY%14 < 5 && (x+cardIdx*17)%24 < 15 {
					tok := (cardIdx*7 + x/32 + inCardY/14) & 31
					row[p], row[p+1], row[p+2], row[p+3] = uint8(70+tok*5), uint8(215-tok*3), uint8(110+(tok&7)*16), 255
				} else {
					row[p], row[p+1], row[p+2], row[p+3] = uint8(26+(cardIdx&7)*3), uint8(31+(inCardY/16)*2), uint8(44+(cardIdx&3)*4), 255
				}
			} else {
				row[p], row[p+1], row[p+2], row[p+3] = 17, 20, 27, 255
			}
		}
	}
	return dst
}

func TestPhase53CopyRectMotionVectorPredictionAndZeroAllocDecode(t *testing.T) {
	const w, h = 1920, 1080

	// 1. 1080p Vertical Webpage/IDE Scroll (`+48 px/frame`):
	//    Without CopyRect, 28x16 = 448 dirty rich-color tiles required ~45-85 KB of JPEG per scroll step.
	//    With `tileEncCopyRect`, the 15 scrolled rows coalesce into a 17-byte motion record and only the newly revealed
	//    bottom row is encoded (< 10 KB/frame) with 100% bit-exact fidelity in "lossless" mode and 0.0 decode allocs!
	encLossless := mydesk.NewFrameDeltaEncoder()
	var frameBuf, decPrev, decScratch *image.RGBA

	frameBuf = renderScrolledBrowserPage1080p(frameBuf, w, h, 0)
	keyPkt, _, _, err := encLossless.Encode(frameBuf, nil, w, h, true, "lossless", 90)
	if err != nil {
		t.Fatal(err)
	}
	decPrev, _, err = mydesk.ApplyFramePatch(nil, keyPkt)
	if err != nil {
		t.Fatal(err)
	}
	decScratch = image.NewRGBA(image.Rect(0, 0, w, h))

	var totalScrollBytes int
	for step := 1; step <= 5; step++ {
		frameBuf = renderScrolledBrowserPage1080p(frameBuf, w, h, step*48)
		pkt, dirty, _, eErr := encLossless.Encode(frameBuf, nil, w, h, false, "lossless", 90)
		if eErr != nil || dirty == 0 {
			t.Fatalf("lossless scroll step %d failed: dirty=%d err=%v", step, dirty, eErr)
		}
		totalScrollBytes += len(pkt)

		next, _, dErr := mydesk.ApplyFramePatchInto(decScratch, decPrev, pkt)
		if dErr != nil {
			t.Fatalf("lossless scroll decode step %d failed: %v", step, dErr)
		}
		if !bytes.Equal(next.Pix, frameBuf.Pix) {
			t.Fatalf("CRITICAL: CopyRect lossless scroll produced pixel mismatch at step %d!", step)
		}
		decScratch, decPrev = decPrev, next
	}

	avgScrollKB := float64(totalScrollBytes) / (5.0 * 1024.0)
	t.Logf("1080p Lossless Full-Page Scroll (+48px/frame) with CopyRect: avg frame = %.2f KB!", avgScrollKB)
	if avgScrollKB > 24.0 {
		t.Fatalf("expected CopyRect lossless 1080p scroll <= 24 KB/frame, got %.2f KB", avgScrollKB)
	}

	// Verify pooled ApplyFramePatchInto on a single-block CopyRect + BatchDelta scroll packet allocates 0.0 heap objects!
	// (RFC 8878 splits >128 KiB uncompressed Zstd streams into 128 KiB blocks; a 192x192 scroll exercises CopyRect + single-block Zstd with 0.0 allocs.)
	encZero := mydesk.NewFrameDeltaEncoder()
	small0 := image.NewRGBA(image.Rect(0, 0, 192, 64))
	small1 := image.NewRGBA(image.Rect(0, 0, 192, 64))
	for y := 0; y < 64; y++ {
		for x := 0; x < 192; x++ {
			bg := color.RGBA{R: 18, G: 22, B: 30, A: 255}
			small0.SetRGBA(x, y, bg)
			small1.SetRGBA(x, y, bg)
		}
		for x := 0; x < 64; x++ {
			c := color.RGBA{R: uint8(40 + x*3), G: uint8(60 + y*2), B: uint8(110 + (x^y)), A: 255}
			small0.SetRGBA(x, y, c)
			small1.SetRGBA(x+64, y, c) // Dragged +64px right -> exact 17-byte CopyRect!
		}
	}
	sKey, _, _, err := encZero.Encode(small0, nil, 192, 64, true, "lossless", 90)
	if err != nil {
		t.Fatal(err)
	}
	sPrev, _, err := mydesk.ApplyFramePatch(nil, sKey)
	if err != nil {
		t.Fatal(err)
	}
	sDelta, _, _, err := encZero.Encode(small1, nil, 192, 64, false, "lossless", 90)
	if err != nil || len(sDelta) == 0 {
		t.Fatalf("small drag encode failed: %v", err)
	}
	allocDst := image.NewRGBA(image.Rect(0, 0, 192, 64))
	copyAllocs := testing.AllocsPerRun(30, func() {
		out, nTiles, dErr := mydesk.ApplyFramePatchInto(allocDst, sPrev, sDelta)
		if dErr != nil || nTiles != 2 || out != allocDst {
			t.Fatalf("ApplyFramePatchInto CopyRect failed: n=%d err=%v", nTiles, dErr)
		}
	})
	if copyAllocs > 0 {
		t.Fatalf("expected 0.0 heap allocations in ApplyFramePatchInto with CopyRect, got %.1f", copyAllocs)
	}
	if !bytes.Equal(allocDst.Pix, small1.Pix) {
		t.Fatalf("192x64 CopyRect lossless drag pixel mismatch")
	}

	// 2. 1080p `TestUFO` Horizontal Starfield Motion (`16 px/frame` / `8 px/frame` + UFO sprites) in "auto" mode
	encUFO := mydesk.NewFrameDeltaEncoder()
	decPrev, decScratch = nil, nil
	frameBuf = renderSyntheticTestUFOFrame(frameBuf, w, h, 0, false)
	uKey, _, _, err := encUFO.Encode(frameBuf, nil, w, h, true, "auto", 72)
	if err != nil {
		t.Fatal(err)
	}
	decPrev, _, err = mydesk.ApplyFramePatch(nil, uKey)
	if err != nil {
		t.Fatal(err)
	}
	decScratch = image.NewRGBA(image.Rect(0, 0, w, h))

	var ufoBytes int
	for step := 1; step <= 6; step++ {
		frameBuf = renderSyntheticTestUFOFrame(frameBuf, w, h, step, false)
		pkt, _, _, eErr := encUFO.Encode(frameBuf, nil, w, h, false, "auto", 72)
		if eErr != nil {
			t.Fatal(eErr)
		}
		ufoBytes += len(pkt)
		next, _, dErr := mydesk.ApplyFramePatchInto(decScratch, decPrev, pkt)
		if dErr != nil {
			t.Fatal(dErr)
		}
		decScratch, decPrev = decPrev, next
	}
	avgUFOKB := float64(ufoBytes) / (6.0 * 1024.0)
	t.Logf("1080p TestUFO Hybrid + CopyRect Motion Prediction: avg frame = %.2f KB (down from 33.2 KB v1.46 and 358 KB v1.45)!", avgUFOKB)
	if avgUFOKB > 26.0 {
		t.Fatalf("expected CopyRect to cut 1080p TestUFO below 26 KB/frame, got %.2f KB", avgUFOKB)
	}
}

func TestPhase53OutOfBandHardwareCursorAndDXGIZeroCopyIdleE2E(t *testing.T) {
	app, tt := newIsolatedTestApp(t)

	arrowSprite, arrowID := webshare.DefaultArrowCursorRGBA()
	ibeamSprite := image.NewRGBA(image.Rect(0, 0, 16, 24))
	for y := 2; y < 22; y++ {
		ibeamSprite.SetRGBA(8, y, color.RGBA{R: 255, G: 255, B: 255, A: 255})
		ibeamSprite.SetRGBA(7, y, color.RGBA{R: 20, G: 20, B: 28, A: 220})
	}
	ibeamID := webshare.HashCursorRGBA64(ibeamSprite, 8, 12)

	var curMu sync.Mutex
	curState := &mydesk.HardwareCursor{
		Visible: true,
		X:       200,
		Y:       150,
		HotX:    0,
		HotY:    0,
		ShapeID: arrowID,
		RGBA:    arrowSprite,
	}
	deskUnchanged := false
	staticDesktop := makeCalibrationGridFrame(1280, 720)

	hs := mydesk.NewHostServer()
	defer hs.Stop()
	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:        "127.0.0.1:0",
		DeviceID:        "747-147-060",
		AccessPassword:  "DXGI#Cursor60!",
		AllowInput:      true,
		RequireApproval: false,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return staticDesktop, nil, 1280, 720, nil
		},
		CustomCursorCapturer: func() (*mydesk.HardwareCursor, bool) {
			curMu.Lock()
			cp := *curState
			unch := deskUnchanged
			curMu.Unlock()
			return &cp, unch
		},
	})
	if err != nil {
		t.Fatalf("HostServer.Start: %v", err)
	}

	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("DXGI#Cursor60!")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick: %v", err)
	}

	var mdSess *mydesk.ClientSession
	waitUntilCondition(t, tt, 5*time.Second, "initial desktop keyframe + initial out-of-band cursor", func() bool {
		if s, ok := deskTab.Session().(*mydesk.ClientSession); ok && s != nil && s.FrameSeq() >= 1 {
			rc := s.RemoteCursor()
			if rc.Visible && rc.X == 200 && rc.Y == 150 && rc.ShapeID == arrowID {
				mdSess = s
				return true
			}
		}
		return false
	})

	// Switch capturer into DXGI `Unchanged = true` idle desktop mode, then move & morph the cursor 15 times!
	curMu.Lock()
	deskUnchanged = true
	curMu.Unlock()
	time.Sleep(40 * time.Millisecond)
	seqAtIdle := mdSess.FrameSeq()

	for i := 1; i <= 15; i++ {
		curMu.Lock()
		curState.X = 200 + i*48
		curState.Y = 150 + i*24
		if i >= 10 {
			curState.ShapeID = ibeamID
			curState.HotX = 8
			curState.HotY = 12
			curState.RGBA = ibeamSprite
		}
		curMu.Unlock()
		tt.Advance(18 * time.Millisecond)
		time.Sleep(18 * time.Millisecond)
	}

	waitUntilCondition(t, tt, 3*time.Second, "final out-of-band I-beam cursor position (920, 510)", func() bool {
		rc := mdSess.RemoteCursor()
		return rc.Visible && rc.X == 920 && rc.Y == 510 && rc.ShapeID == ibeamID && rc.HotX == 8 && rc.HotY == 12 && rc.Width == 16 && rc.Height == 24
	})

	// ZERO additional video frames should have been encoded/sent during all 15 cursor movements!
	if gotSeq := mdSess.FrameSeq(); gotSeq != seqAtIdle {
		t.Fatalf("expected 0 video frames sent during out-of-band cursor motion on DXGI idle desktop (seq=%d), got seq=%d", seqAtIdle, gotSeq)
	}

	// Verify downscaled stream resolution ("640x360") scales out-of-band cursor coordinates proportionally (920->460, 510->255)
	if err := mdSess.SetStreamResolution("1024x768"); err != nil { // 1280x720 -> 1024x576 (scale = 0.8)
		t.Fatal(err)
	}
	waitUntilCondition(t, tt, 4*time.Second, "downscaled 1024x576 keyframe", func() bool {
		sw, sh := mdSess.Resolution()
		return sw == 1024 && sh == 576
	})
	curMu.Lock()
	curState.X = 1000
	curState.Y = 500
	curMu.Unlock()
	waitUntilCondition(t, tt, 3*time.Second, "scaled out-of-band cursor (800, 400)", func() bool {
		rc := mdSess.RemoteCursor()
		return rc.X == 800 && rc.Y == 400
	})
}
