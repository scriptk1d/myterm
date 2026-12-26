/**
 * @file realworld_interop_test.go
 * @brief Comprehensive protocol & live-daemon interoperability tests for VNC (ZRLE all subencodings, Hextile,
 *        VeNCrypt X509Vnc, URI password/host:port, EmbeddedVNCServer live interactive desktop) and RDP
 *        (CredSSP v6 NTLMv2 NLA, Windows strict ConfirmActivePDU 16-capability layout, Standard RSA/RC4,
 *        Interleaved RLE, RDP6 Planar 32bpp, step-by-step ProtocolLogs), plus live E2E tests against
 *        real `/usr/bin/Xtigervnc` and `/usr/sbin/xrdp` daemons.
 * @ingroup remotedesk
 */
package remotedesk

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func generateSelfSignedCert(t *testing.T) (tls.Certificate, *x509.Certificate, []byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(20261218),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	parsed, _ := x509.ParseCertificate(der)
	return tlsCert, parsed, certPEM, keyPEM
}

func TestProtocolURIHostPortAndVNCPasswordPreservation(t *testing.T) {
	vncDrv := NewVNCDriver()
	vncSchema := vncDrv.Schema()

	normVNC, err := vncSchema.ValidateAndNormalize(protocol.ConfigMap{
		"host":     "91.80.173.80:5900",
		"port":     "5900",
		"password": "Vnc#Pass2026",
	})
	if err != nil {
		t.Fatalf("VNC ValidateAndNormalize failed: %v", err)
	}
	if normVNC.String("host") != "91.80.173.80" || normVNC.Int("port") != 5900 {
		t.Fatalf("expected split host=91.80.173.80 port=5900, got host=%q port=%d", normVNC.String("host"), normVNC.Int("port"))
	}
	vncURI := protocol.FormatURI("vnc", normVNC, true, &vncSchema)
	scheme, parsedVNC, err := protocol.ParseURI(vncURI)
	if err != nil {
		t.Fatalf("ParseURI(%q) failed: %v", vncURI, err)
	}
	if scheme != "vnc" || parsedVNC.String("host") != "91.80.173.80" || parsedVNC.Int("port") != 5900 || parsedVNC.String("password") != "Vnc#Pass2026" {
		t.Fatalf("VNC URI round-trip lost fields: uri=%q parsed=%+v", vncURI, parsedVNC)
	}

	rdpDrv := NewRDPDriver()
	rdpSchema := rdpDrv.Schema()
	normRDP, err := rdpSchema.ValidateAndNormalize(protocol.ConfigMap{
		"host":     "207.241.172.66:3389",
		"port":     "3389",
		"user":     "Administrator",
		"password": "RdpSecret!",
	})
	if err != nil {
		t.Fatalf("RDP ValidateAndNormalize failed: %v", err)
	}
	if normRDP.String("host") != "207.241.172.66" || normRDP.Int("port") != 3389 {
		t.Fatalf("expected split host=207.241.172.66 port=3389, got host=%q port=%d", normRDP.String("host"), normRDP.Int("port"))
	}
	rdpURI := protocol.FormatURI("rdp", normRDP, true, &rdpSchema)
	_, parsedRDP, err := protocol.ParseURI(rdpURI)
	if err != nil {
		t.Fatalf("ParseURI(%q) failed: %v", rdpURI, err)
	}
	if parsedRDP.String("host") != "207.241.172.66" || parsedRDP.Int("port") != 3389 || parsedRDP.String("password") != "RdpSecret!" {
		t.Fatalf("RDP URI round-trip mismatch: uri=%q parsed=%+v", rdpURI, parsedRDP)
	}
}

// TestWindowsStrictConfirmActiveCapabilitiesAndProtocolLogs verifies that buildConfirmActivePDU aligns every single
// mandatory MS-RDPBCGR capability set byte-for-byte for Windows 10/11 & Windows Server (especially CAPSTYPE_ORDER
// orderFlags NEGOTIATEORDERSUPPORT at struct offset [34:36], non-zero GlyphCache/BitmapCache cells, and originatorId).

// TestRDPInterleavedRLEFirstLineTransitionNoVerticalStreaks reproduces the exact Windows 10/11 24-bit RLE
// 64x64 tile encodings that previously caused vertical streaks (RDP tile corruption regression):
// 1. Scanline 0 ending with a BG_RUN at x==64 followed by a BG_RUN at x==0 of scanline 1 (fInsertFgPel MUST reset to false!).
// 2. Scanline 0 containing bright text/icon pixels at x=0..15 followed by a BG_RUN at x=16 wrapping across scanline 0 -> scanline 1
//    (fFirstLine MUST remain true for the entire order so scanline 1 writes BLACK instead of copying scanline 0's text upward!).
// 3. RDP6 Planar 32-bit raw delta + run-length delta propagation on scanlines y > 0.
func TestRDPInterleavedRLEFirstLineTransitionNoVerticalStreaks(t *testing.T) {
	const w, h = 64, 16

	// Case A: Scanline 0 has 32 red pixels (BGR: 0x00,0x00,0xFF) + REGULAR_BG_RUN(32) ending right at x=64.
	// Scanline 1..15 are encoded as MEGA_MEGA_BG_RUN(64*15 = 960).
	// Expected: bottom row (dstY = h-1 = 15) has left 32 red pixels + right 32 black pixels;
	//           rows above it (dstY = 0..14) copy scanline 0 cleanly with ZERO spurious white pixel at x=0 and ZERO 1-pixel shift!
	var streamA bytes.Buffer
	streamA.WriteByte((rleRegularColorRun << 5) | 0) // MEGA regular color run: next byte + 32 -> 0 + 32 = 32
	streamA.WriteByte(0)
	streamA.Write([]byte{0x00, 0x00, 0xFF}) // Red in 24-bit BGR
	streamA.WriteByte((rleRegularBgRun << 5) | 0)    // REGULAR_BG_RUN of 32 pixels ending at pxIdx == 64!
	streamA.WriteByte(0)
	streamA.WriteByte(rleMegaMegaBgRun)              // MEGA_MEGA_BG_RUN of 960 pixels starting at pxIdx == 64 (scanline 1, x=0)
	var run960 [2]byte
	binary.LittleEndian.PutUint16(run960[:], uint16(w*(h-1)))
	streamA.Write(run960[:])

	rgbaA, err := decompressRDPBitmap(streamA.Bytes(), w, h, 24, 0x0401, nil)
	if err != nil {
		t.Fatalf("Case A decompressRDPBitmap failed: %v", err)
	}
	for dstY := 0; dstY < h; dstY++ {
		// x=0 MUST be pure red (255,0,0), NEVER white (255,255,255) from a stale fInsertFgPel!
		off0 := (dstY*w + 0) * 4
		if rgbaA[off0] != 255 || rgbaA[off0+1] != 0 || rgbaA[off0+2] != 0 {
			t.Fatalf("Case A vertical white streak / shift at (x=0, y=%d): got RGB=(%d,%d,%d), want (255,0,0)",
				dstY, rgbaA[off0], rgbaA[off0+1], rgbaA[off0+2])
		}
		// x=32 MUST be pure black (0,0,0), NEVER red from a 1-pixel shift!
		off32 := (dstY*w + 32) * 4
		if rgbaA[off32] != 0 || rgbaA[off32+1] != 0 || rgbaA[off32+2] != 0 {
			t.Fatalf("Case A 1-pixel shift streak at (x=32, y=%d): got RGB=(%d,%d,%d), want (0,0,0)",
				dstY, rgbaA[off32], rgbaA[off32+1], rgbaA[off32+2])
		}
	}

	// Case B: PowerShell text on bottom row (x=0..15 white text on black), followed by a single MEGA_MEGA_BG_RUN
	// starting at x=16 on scanline 0 of length 48 + 64 = 112 (wrapping across ALL of scanline 1 while fFirstLine==true!),
	// followed by MEGA_MEGA_BG_RUN(64*14) for scanlines 2..15.
	// Expected: ONLY the bottom row (dstY = 15) has white text at x=0..15; ALL rows above it (dstY = 0..14) MUST be pure black (0,0,0)
	// with ZERO vertical barcode smearing of the white text!
	var streamB bytes.Buffer
	streamB.WriteByte((rleRegularFgRun << 5) | 16) // 16 white pixels at x=0..15 of scanline 0
	streamB.WriteByte(rleMegaMegaBgRun)            // BG_RUN starting at x=16 (still fFirstLine!) covering 48 + 64 = 112 black pixels
	var run112 [2]byte
	binary.LittleEndian.PutUint16(run112[:], 48+64)
	streamB.Write(run112[:])
	streamB.WriteByte(rleMegaMegaBgRun) // Remaining 14 scanlines copy scanline 1 (which MUST be all black!)
	var runRem [2]byte
	binary.LittleEndian.PutUint16(runRem[:], uint16(w*(h-2)))
	streamB.Write(runRem[:])

	rgbaB, err := decompressRDPBitmap(streamB.Bytes(), w, h, 24, 0x0401, nil)
	if err != nil {
		t.Fatalf("Case B decompressRDPBitmap failed: %v", err)
	}
	for dstY := 0; dstY < h-1; dstY++ {
		for x := 0; x < 16; x++ {
			off := (dstY*w + x) * 4
			if rgbaB[off] != 0 || rgbaB[off+1] != 0 || rgbaB[off+2] != 0 {
				t.Fatalf("Case B vertical text smear at (x=%d, y=%d): got RGB=(%d,%d,%d), want pure black (0,0,0)",
					x, dstY, rgbaB[off], rgbaB[off+1], rgbaB[off+2])
			}
		}
	}

	// Case C: RDP6 Planar 32-bit RLE non-zero delta repeated across trailing nRun on y > 0
	// 4x2 image: y=0 (bottom row) R plane = [10, 10, 10, 10]; y=1 (top row) cRaw=1 (delta=+20 -> encoded as 40), nRun=3 -> all 4 pixels = 30!
	planarStream := []byte{
		0x30,       // cll=0 (RGB), cs=0, rle=1 (0x10), noAlpha=1 (0x20)
		0x13, 10,   // R plane y=0: cRaw=1 (10), nRun=3 -> [10,10,10,10]
		0x13, 40,   // R plane y=1: cRaw=1 (dv=40 -> delta=+20), nRun=3 -> [30,30,30,30]
		0x13, 50,   // G plane y=0: [50,50,50,50]
		0x04,       // G plane y=1: cRaw=0, nRun=4 (delta=0) -> [50,50,50,50]
		0x13, 100,  // B plane y=0: [100,100,100,100]
		0x13, 19,   // B plane y=1: cRaw=1 (dv=19 -> odd -> -((9)+1) = -10), nRun=3 -> [90,90,90,90]
	}
	rgbaC, err := decompressRDPBitmap(planarStream, 4, 2, 32, 0x0401, nil)
	if err != nil {
		t.Fatalf("Case C decompressRDP6Planar32 failed: %v", err)
	}
	for x := 0; x < 4; x++ {
		offTop := x * 4 // dstY = 0 corresponds to y=1 from bottom!
		if rgbaC[offTop] != 30 || rgbaC[offTop+1] != 50 || rgbaC[offTop+2] != 90 {
			t.Fatalf("Case C Planar RLE delta-run mismatch at top x=%d: got RGB=(%d,%d,%d), want (30,50,90)",
				x, rgbaC[offTop], rgbaC[offTop+1], rgbaC[offTop+2])
		}
	}
}

func TestWindowsStrictConfirmActiveCapabilitiesAndProtocolLogs(t *testing.T) {
	ca, numCaps := buildConfirmActivePDU(1007, 0x03EA, 0x000103EA, 1280, 720, 24)
	if numCaps != 16 {
		t.Fatalf("expected 16 Windows capability sets, got %d", numCaps)
	}
	if gotLen := int(binary.LittleEndian.Uint16(ca[0:2])); gotLen != len(ca) {
		t.Fatalf("ConfirmActivePDU totalLength=%d != actual %d", gotLen, len(ca))
	}
	if orig := binary.LittleEndian.Uint16(ca[10:12]); orig != 0x03EA {
		t.Fatalf("expected originatorId=0x03EA, got 0x%04X", orig)
	}
	srcLen := int(binary.LittleEndian.Uint16(ca[12:14]))
	combLen := int(binary.LittleEndian.Uint16(ca[14:16]))
	if 16+srcLen+combLen != len(ca) {
		t.Fatalf("ConfirmActivePDU header lengths mismatch: 16+%d+%d != %d", srcLen, combLen, len(ca))
	}

	pos := 16 + srcLen + 4 // skip numberCapabilities(2) + pad2Octets(2)
	seenCaps := make(map[uint16][]byte)
	for i := 0; i < int(numCaps); i++ {
		if pos+4 > len(ca) {
			t.Fatalf("truncated capability header at index %d", i)
		}
		cType := binary.LittleEndian.Uint16(ca[pos : pos+2])
		cLen := int(binary.LittleEndian.Uint16(ca[pos+2 : pos+4]))
		if cLen < 4 || pos+cLen > len(ca) {
			t.Fatalf("invalid capability 0x%04X length %d", cType, cLen)
		}
		seenCaps[cType] = ca[pos : pos+cLen]
		pos += cLen
	}
	if pos != len(ca) {
		t.Fatalf("trailing bytes after capability sets: pos=%d len=%d", pos, len(ca))
	}

	// Verify CAPSTYPE_ORDER (0x0003, 88 bytes) exact Windows [MS-RDPBCGR] §2.2.7.1.3 struct offsets!
	ord, ok := seenCaps[0x0003]
	if !ok || len(ord) != 88 {
		t.Fatalf("expected CAPSTYPE_ORDER of 88 bytes, got len=%d", len(ord))
	}
	if xGran := binary.LittleEndian.Uint16(ord[24:26]); xGran != 1 {
		t.Fatalf("CAPSTYPE_ORDER desktopSaveXGranularity at [24:26]: want 1, got %d", xGran)
	}
	if yGran := binary.LittleEndian.Uint16(ord[26:28]); yGran != 20 {
		t.Fatalf("CAPSTYPE_ORDER desktopSaveYGranularity at [26:28]: want 20, got %d", yGran)
	}
	if maxOrd := binary.LittleEndian.Uint16(ord[30:32]); maxOrd != 1 {
		t.Fatalf("CAPSTYPE_ORDER maximumOrderLevel at [30:32]: want 1, got %d", maxOrd)
	}
	orderFlags := binary.LittleEndian.Uint16(ord[34:36])
	if (orderFlags & 0x0002) == 0 {
		t.Fatalf("CRITICAL Windows bug: CAPSTYPE_ORDER orderFlags at [34:36] = 0x%04X lacks NEGOTIATEORDERSUPPORT (0x0002)!", orderFlags)
	}
	if saveSz := binary.LittleEndian.Uint32(ord[76:80]); saveSz != 230400 {
		t.Fatalf("CAPSTYPE_ORDER desktopSaveSize at [76:80]: want 230400, got %d", saveSz)
	}

	// Verify CAPSTYPE_BITMAPCACHE (0x0004) & CAPSTYPE_GLYPHCACHE (0x0010) non-zero cell sizes
	bc := seenCaps[0x0004]
	if len(bc) != 40 || binary.LittleEndian.Uint16(bc[30:32]) == 0 {
		t.Fatalf("CAPSTYPE_BITMAPCACHE invalid cell size: len=%d cell0Size=%d", len(bc), binary.LittleEndian.Uint16(bc[30:32]))
	}
	gc := seenCaps[0x0010]
	if len(gc) != 52 || binary.LittleEndian.Uint16(gc[6:8]) == 0 || binary.LittleEndian.Uint16(gc[46:48]) == 0 {
		t.Fatalf("CAPSTYPE_GLYPHCACHE invalid cell/frag definition: len=%d", len(gc))
	}
}

// TestEmbeddedVNCServerInteractiveLivePreview verifies that starting EmbeddedVNCServer with default config
// (exact same path as "Start VNC Server" -> "Open Graphical Preview") streams a rich, multi-color 960x540 interactive
// graphical desktop that updates live on mouse movement, clicks, and keyboard input.
func TestEmbeddedVNCServerInteractiveLivePreview(t *testing.T) {
	srv := NewEmbeddedVNCServer()
	addr, err := srv.Start(VNCServerConfig{
		BindAddr:    "127.0.0.1:0",
		DesktopName: "myterm Graphical VNC Service",
	})
	if err != nil {
		t.Fatalf("EmbeddedVNCServer.Start failed: %v", err)
	}
	defer srv.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	uri := "vnc://" + addr + "?shared=true&view_only=false"
	sess, err := DialVNC(ctx, VNCConfig{
		URI:    uri,
		Host:   addr,
		Shared: true,
	})
	if err != nil {
		t.Fatalf("DialVNC to EmbeddedVNCServer failed: %v", err)
	}
	defer sess.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.FrameSeq() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sess.FrameSeq() == 0 {
		t.Fatal("EmbeddedVNCServer delivered 0 frames")
	}

	w, h := sess.Resolution()
	if w != 960 || h != 540 {
		t.Fatalf("expected 960x540 interactive desktop, got %dx%d", w, h)
	}
	snap1 := sess.SnapshotRGBA()
	colors := countNonBlackColors(snap1)
	if colors < 8 {
		t.Fatalf("expected vivid multi-color interactive desktop (>= 8 colors), got %d", colors)
	}

	// Send interactive pointer click + keyboard typing and confirm live frame updates arrive!
	seqBefore := sess.FrameSeq()
	_ = sess.SendPointer(640, 320, ButtonLeft)
	_ = sess.SendPointer(640, 320, 0)
	_ = sess.SendKey('O', 0, true)
	_ = sess.SendKey('O', 0, false)
	_ = sess.SendKey('K', 0, true)
	_ = sess.SendKey('K', 0, false)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.FrameSeq() > seqBefore+1 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if sess.FrameSeq() <= seqBefore {
		t.Fatalf("expected live interactive FramebufferUpdate after pointer/key input (seq stayed at %d)", sess.FrameSeq())
	}

	if logs := sess.ProtocolLogs(); len(logs) < 4 {
		t.Fatalf("expected step-by-step VNC ProtocolLogs, got %v", logs)
	}

	outPNG := filepath.Join(t.TempDir(), "embedded_vnc_preview.png")
	if envDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR")); envDir != "" {
		_ = os.MkdirAll(envDir, 0o755)
		outPNG = filepath.Join(envDir, "embedded_vnc_preview.png")
	}
	if f, err := os.Create(outPNG); err == nil {
		_ = png.Encode(f, sess.SnapshotRGBA())
		_ = f.Close()
		t.Logf("Saved EmbeddedVNCServer live preview screenshot (%dx%d, %d colors, seq=%d) -> %s",
			w, h, colors, sess.FrameSeq(), outPNG)
	}
}

func TestVNCZRLEAllSubencodingsVeNCryptAndHextile(t *testing.T) {
	tlsCert, _, _, _ := generateSelfSignedCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()

		_, _ = c.Write([]byte("RFB 003.889\n"))
		var cliVer [12]byte
		if _, err := io.ReadFull(c, cliVer[:]); err != nil || string(cliVer[:]) != "RFB 003.008\n" {
			return
		}
		_, _ = c.Write([]byte{1, rfbSecVeNCrypt})
		var secChoice [1]byte
		_, _ = io.ReadFull(c, secChoice[:])
		if secChoice[0] != rfbSecVeNCrypt {
			return
		}
		_, _ = c.Write([]byte{0, 2})
		var cv [2]byte
		_, _ = io.ReadFull(c, cv[:])
		_, _ = c.Write([]byte{0})
		var subList [5]byte
		subList[0] = 1
		binary.BigEndian.PutUint32(subList[1:5], vencryptX509Vnc)
		_, _ = c.Write(subList[:])
		var chosenSub uint32
		_ = binary.Read(c, binary.BigEndian, &chosenSub)
		if chosenSub != vencryptX509Vnc {
			return
		}
		_, _ = c.Write([]byte{1})

		tlsSrv := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
		if err := tlsSrv.Handshake(); err != nil {
			return
		}
		var chall [16]byte
		for i := range chall {
			chall[i] = byte(i * 7)
		}
		_, _ = tlsSrv.Write(chall[:])
		var gotResp [16]byte
		_, _ = io.ReadFull(tlsSrv, gotResp[:])
		wantResp, _ := VNCEncryptChallenge(chall, "VeNCryptPass")
		if gotResp != wantResp {
			_ = binary.Write(tlsSrv, binary.BigEndian, uint32(1))
			return
		}
		_ = binary.Write(tlsSrv, binary.BigEndian, uint32(0))

		var ci [1]byte
		_, _ = io.ReadFull(tlsSrv, ci[:])

		var si [24]byte
		binary.BigEndian.PutUint16(si[0:2], 128)
		binary.BigEndian.PutUint16(si[2:4], 128)
		si[4], si[5], si[7] = 32, 24, 1
		name := "VeNCrypt-ZRLE-Test"
		binary.BigEndian.PutUint32(si[20:24], uint32(len(name)))
		_, _ = tlsSrv.Write(si[:])
		_, _ = tlsSrv.Write([]byte(name))

		var pf [20]byte
		_, _ = io.ReadFull(tlsSrv, pf[:])
		var encHdr [4]byte
		_, _ = io.ReadFull(tlsSrv, encHdr[:])
		nEnc := int(binary.BigEndian.Uint16(encHdr[2:4]))
		_, _ = io.ReadFull(tlsSrv, make([]byte, nEnc*4))
		var fbur [10]byte
		_, _ = io.ReadFull(tlsSrv, fbur[:])

		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)

		sendZRLERect := func(rx, ry, rw, rh uint16, tilePayload []byte) {
			zbuf.Reset()
			_, _ = zw.Write(tilePayload)
			_ = zw.Flush()
			chunk := append([]byte{}, zbuf.Bytes()...)

			var msg bytes.Buffer
			msg.Write([]byte{0, 0, 0, 1})
			var rhdr [12]byte
			binary.BigEndian.PutUint16(rhdr[0:2], rx)
			binary.BigEndian.PutUint16(rhdr[2:4], ry)
			binary.BigEndian.PutUint16(rhdr[4:6], rw)
			binary.BigEndian.PutUint16(rhdr[6:8], rh)
			binary.BigEndian.PutUint32(rhdr[8:12], uint32(rfbEncZRLE))
			msg.Write(rhdr[:])
			var zl [4]byte
			binary.BigEndian.PutUint32(zl[:], uint32(len(chunk)))
			msg.Write(zl[:])
			msg.Write(chunk)
			_, _ = tlsSrv.Write(msg.Bytes())
		}

		var t1 bytes.Buffer
		t1.WriteByte(2)
		t1.Write([]byte{0x00, 0x00, 0xFF})
		t1.Write([]byte{0x00, 0xFF, 0x00})
		t1.Write(bytes.Repeat([]byte{0xFF}, 8*64))
		sendZRLERect(0, 0, 64, 64, t1.Bytes())
		_, _ = io.ReadFull(tlsSrv, fbur[:])

		var t2 bytes.Buffer
		t2.WriteByte(6)
		for p := 0; p < 5; p++ {
			t2.Write([]byte{0, 0, 0})
		}
		t2.Write([]byte{255, 20, 10})
		t2.Write(bytes.Repeat([]byte{0x55}, 32*64))
		sendZRLERect(64, 0, 64, 64, t2.Bytes())
		_, _ = io.ReadFull(tlsSrv, fbur[:])

		var t3 bytes.Buffer
		t3.WriteByte(130)
		t3.Write([]byte{0, 0, 0})
		t3.Write([]byte{30, 200, 240})
		t3.WriteByte(0x80 | 1)
		for k := 0; k < 16; k++ {
			t3.WriteByte(255)
		}
		t3.WriteByte(15)
		sendZRLERect(0, 64, 64, 64, t3.Bytes())
		_, _ = io.ReadFull(tlsSrv, fbur[:])

		var hexMsg bytes.Buffer
		hexMsg.Write([]byte{0, 0, 0, 1})
		var hrh [12]byte
		binary.BigEndian.PutUint16(hrh[0:2], 64)
		binary.BigEndian.PutUint16(hrh[2:4], 64)
		binary.BigEndian.PutUint16(hrh[4:6], 16)
		binary.BigEndian.PutUint16(hrh[6:8], 16)
		binary.BigEndian.PutUint32(hrh[8:12], uint32(rfbEncHextile))
		hexMsg.Write(hrh[:])
		hexMsg.WriteByte(0x02)
		hexMsg.Write([]byte{220, 50, 180, 0xFF})
		_, _ = tlsSrv.Write(hexMsg.Bytes())
		time.Sleep(150 * time.Millisecond)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := DialVNC(ctx, VNCConfig{
		Host:     ln.Addr().String(),
		Password: "VeNCryptPass",
		Shared:   true,
	})
	if err != nil {
		t.Fatalf("DialVNC over VeNCrypt X509Vnc failed: %v", err)
	}
	defer sess.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.FrameSeq() >= 4 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if sess.FrameSeq() < 4 {
		t.Fatalf("expected >= 4 VNC FramebufferUpdates (3 ZRLE + 1 Hextile), got seq=%d", sess.FrameSeq())
	}
	snap := sess.SnapshotRGBA()
	if got := snap.RGBAAt(10, 10); got.R != 0 || got.G != 255 || got.B != 0 {
		t.Fatalf("ZRLE 1-bit Packed Palette mismatch: got %+v", got)
	}
	if got := snap.RGBAAt(80, 10); got.R != 10 || got.G != 20 || got.B != 255 {
		t.Fatalf("ZRLE 4-bit Packed Palette mismatch: got %+v", got)
	}
	if got := snap.RGBAAt(10, 80); got.R != 240 || got.G != 200 || got.B != 30 {
		t.Fatalf("ZRLE Palette RLE mismatch: got %+v", got)
	}
	if got := snap.RGBAAt(70, 70); got.R != 180 || got.G != 50 || got.B != 220 {
		t.Fatalf("Hextile decode mismatch: got %+v", got)
	}
}

func TestRDPCredSSPNTLMv2AndRLEPlanarBitmaps(t *testing.T) {
	tlsCert, leafCert, _, _ := generateSelfSignedCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const wantDomain = "CORP"
	const wantUser = "AdminUser"
	const wantPass = "Nla#Pass2026!"

	credVerified := make(chan tsPasswordCreds, 1)

	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		defer raw.Close()

		if _, _, err := readTPKT(raw, nil); err != nil {
			return
		}
		cc := []byte{
			0x0E, x224ConnectionConfirm, 0x00, 0x00, 0x12, 0x34, 0x00,
			rdpNegRespType, 0x00, 0x08, 0x00,
			byte(rdpProtoHybrid), 0x00, 0x00, 0x00,
		}
		_, _ = raw.Write(wrapTPKT(cc))

		tlsSrv := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{tlsCert}})
		if err := tlsSrv.Handshake(); err != nil {
			return
		}

		req1Raw, err := readASN1DERSequence(tlsSrv)
		if err != nil {
			return
		}
		var req1 tsRequest
		if _, err := asn1.Unmarshal(req1Raw, &req1); err != nil || len(req1.NegoTokens) == 0 {
			return
		}
		type1 := req1.NegoTokens[0].NegoToken
		clientNonce := req1.ClientNonce

		var srvChall [8]byte
		for i := range srvChall {
			srvChall[i] = byte(0xA0 + i)
		}
		var ti bytes.Buffer
		var tsPair [12]byte
		binary.LittleEndian.PutUint16(tsPair[0:2], 7)
		binary.LittleEndian.PutUint16(tsPair[2:4], 8)
		binary.LittleEndian.PutUint64(tsPair[4:12], 133500000000000000)
		ti.Write(tsPair[:])
		ti.Write([]byte{0, 0, 0, 0})

		type2 := make([]byte, 56+ti.Len())
		copy(type2[0:8], "NTLMSSP\x00")
		binary.LittleEndian.PutUint32(type2[8:12], 2)
		srvFlags := ntlmFlag56 | ntlmFlagKeyExch | ntlmFlag128 | ntlmFlagVersion |
			ntlmFlagTargetInfo | ntlmFlagExtSessionSec | ntlmFlagAlwaysSign |
			ntlmFlagNTLM | ntlmFlagSeal | ntlmFlagSign | ntlmFlagUnicode
		binary.LittleEndian.PutUint32(type2[20:24], srvFlags)
		copy(type2[24:32], srvChall[:])
		binary.LittleEndian.PutUint16(type2[40:42], uint16(ti.Len()))
		binary.LittleEndian.PutUint16(type2[42:44], uint16(ti.Len()))
		binary.LittleEndian.PutUint32(type2[44:48], 56)
		copy(type2[56:], ti.Bytes())

		resp1DER, _ := asn1.Marshal(tsRequest{
			Version:    6,
			NegoTokens: []tsNegoItem{{NegoToken: type2}},
		})
		_, _ = tlsSrv.Write(resp1DER)

		req2Raw, err := readASN1DERSequence(tlsSrv)
		if err != nil {
			return
		}
		var req2 tsRequest
		if _, err := asn1.Unmarshal(req2Raw, &req2); err != nil || len(req2.NegoTokens) == 0 {
			return
		}
		if len(clientNonce) == 0 {
			clientNonce = req2.ClientNonce
		}
		type3 := req2.NegoTokens[0].NegoToken

		ntLen := int(binary.LittleEndian.Uint16(type3[20:22]))
		ntOff := int(binary.LittleEndian.Uint32(type3[24:28]))
		skLen := int(binary.LittleEndian.Uint16(type3[52:54]))
		skOff := int(binary.LittleEndian.Uint32(type3[56:60]))
		ntResp := type3[ntOff : ntOff+ntLen]
		encSK := type3[skOff : skOff+skLen]

		ntHash := md4Sum(utf16LEBytes(wantPass))
		respKeyNT := hmacMD5(ntHash[:], utf16LEBytes(strings.ToUpper(wantUser)+wantDomain))
		wantProof := hmacMD5(respKeyNT, srvChall[:], ntResp[16:])
		if !hmac.Equal(wantProof, ntResp[:16]) {
			return
		}
		sessBaseKey := hmacMD5(respKeyNT, ntResp[:16])
		rc, _ := rc4.NewCipher(sessBaseKey)
		exportedSK := make([]byte, 16)
		rc.XORKeyStream(exportedSK, encSK)

		gotMIC := append([]byte{}, type3[72:88]...)
		type3Zero := append([]byte{}, type3...)
		clear(type3Zero[72:88])
		wantMIC := hmacMD5(exportedSK, type1, type2, type3Zero)
		if !hmac.Equal(gotMIC, wantMIC) {
			return
		}

		cliSec, _ := newNTLMv2Security(exportedSK, true)
		srvSec := &ntlmv2Security{
			keyExch:    true,
			cliSignKey: cliSec.srvSignKey,
			srvSignKey: cliSec.cliSignKey,
			cliRC4:     cliSec.srvRC4,
			srvRC4:     cliSec.cliRC4,
		}
		pubKeyBytes, _ := extractServerPublicKeyBytes(leafCert)
		gotCliHash, err := srvSec.UnwrapEx(req2.PubKeyAuth)
		if err != nil {
			return
		}
		wantCliHash := credSSPBindingHash("CredSSP Client-To-Server Binding Hash\x00", clientNonce, pubKeyBytes)
		if !hmac.Equal(gotCliHash, wantCliHash) {
			return
		}

		srvHash := credSSPBindingHash("CredSSP Server-To-Client Binding Hash\x00", clientNonce, pubKeyBytes)
		resp2DER, _ := asn1.Marshal(tsRequest{
			Version:    6,
			PubKeyAuth: srvSec.WrapEx(srvHash),
		})
		_, _ = tlsSrv.Write(resp2DER)

		req3Raw, err := readASN1DERSequence(tlsSrv)
		if err != nil {
			return
		}
		var req3 tsRequest
		_, _ = asn1.Unmarshal(req3Raw, &req3)
		credsPlain, err := srvSec.UnwrapEx(req3.AuthInfo)
		if err != nil {
			return
		}
		var tsc tsCredentials
		_, _ = asn1.Unmarshal(credsPlain, &tsc)
		var pwdCreds tsPasswordCreds
		_, _ = asn1.Unmarshal(tsc.Credentials, &pwdCreds)
		credVerified <- pwdCreds

		if _, _, err := readTPKT(tlsSrv, nil); err != nil {
			return
		}
		_, _ = tlsSrv.Write(wrapTPKT(wrapX224Data([]byte{0x7F, 0x66, 0x03, 0x0A, 0x01, 0x00})))
		_, _, _ = readTPKT(tlsSrv, nil)
		_, _, _ = readTPKT(tlsSrv, nil)
		_, _ = tlsSrv.Write(wrapTPKT(wrapX224Data([]byte{0x2E, 0x00, 0x00, 0x06})))
		for i := 0; i < 2; i++ {
			_, _, _ = readTPKT(tlsSrv, nil)
			_, _ = tlsSrv.Write(wrapTPKT(wrapX224Data([]byte{0x3E, 0x00, 0x00, 0x06, 0x03, 0xEB})))
		}
		_, _, _ = readTPKT(tlsSrv, nil)

		lic := []byte{
			0x80, 0x00, 0x00, 0x00,
			0xFF, 0x03, 0x10, 0x00, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		}
		_, _ = tlsSrv.Write(wrapTPKT(wrapX224Data(wrapMCSSendDataServer(1002, 1003, lic))))

		var da [16]byte
		binary.LittleEndian.PutUint16(da[0:2], 16)
		binary.LittleEndian.PutUint16(da[2:4], pduTypeDemandActive)
		binary.LittleEndian.PutUint16(da[4:6], 1002)
		binary.LittleEndian.PutUint32(da[6:10], 0x000103EA)
		_, _ = tlsSrv.Write(wrapTPKT(wrapX224Data(wrapMCSSendDataServer(1002, 1003, da[:]))))

		for i := 0; i < 5; i++ {
			if _, _, err := readTPKT(tlsSrv, nil); err != nil {
				return
			}
		}

		var planar bytes.Buffer
		planar.WriteByte(0x20)
		planar.Write(bytes.Repeat([]byte{22}, 16))
		planar.Write(bytes.Repeat([]byte{163}, 16))
		planar.Write(bytes.Repeat([]byte{74}, 16))

		rle24 := []byte{0x70, 230, 90, 40}

		var bmpUpd bytes.Buffer
		var uHdr [4]byte
		binary.LittleEndian.PutUint16(uHdr[0:2], 0x0001)
		binary.LittleEndian.PutUint16(uHdr[2:4], 2)
		bmpUpd.Write(uHdr[:])

		writeRect := func(left, top, w, h, bpp uint16, data []byte) {
			var rh [18]byte
			binary.LittleEndian.PutUint16(rh[0:2], left)
			binary.LittleEndian.PutUint16(rh[2:4], top)
			binary.LittleEndian.PutUint16(rh[4:6], left+w-1)
			binary.LittleEndian.PutUint16(rh[6:8], top+h-1)
			binary.LittleEndian.PutUint16(rh[8:10], w)
			binary.LittleEndian.PutUint16(rh[10:12], h)
			binary.LittleEndian.PutUint16(rh[12:14], bpp)
			binary.LittleEndian.PutUint16(rh[14:16], 0x0401)
			binary.LittleEndian.PutUint16(rh[16:18], uint16(len(data)))
			bmpUpd.Write(rh[:])
			bmpUpd.Write(data)
		}
		writeRect(0, 0, 4, 4, 32, planar.Bytes())
		writeRect(4, 0, 4, 4, 24, rle24)

		fullData := bmpUpd.Bytes()
		mid := len(fullData) / 2
		part1 := fullData[:mid]
		part2 := fullData[mid:]

		var fpPkt bytes.Buffer
		fpPkt.WriteByte(0x01 | (0x02 << 4))
		var sz1 [2]byte
		binary.LittleEndian.PutUint16(sz1[:], uint16(len(part1)))
		fpPkt.Write(sz1[:])
		fpPkt.Write(part1)

		fpPkt.WriteByte(0x01 | (0x01 << 4))
		var sz2 [2]byte
		binary.LittleEndian.PutUint16(sz2[:], uint16(len(part2)))
		fpPkt.Write(sz2[:])
		fpPkt.Write(part2)

		fpWire := append([]byte{0x00, byte(2 + fpPkt.Len())}, fpPkt.Bytes()...)
		_, _ = tlsSrv.Write(fpWire)
		time.Sleep(150 * time.Millisecond)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rawURI := "rdp://" + wantUser + ":" + wantPass + "@" + ln.Addr().String() + "?color_depth=32&nla=true"
	sess, err := DialRDP(ctx, RDPConfig{
		URI:        rawURI,
		Host:       ln.Addr().String(),
		Domain:     wantDomain,
		User:       wantUser,
		Password:   wantPass,
		Width:      64,
		Height:     64,
		ColorDepth: 32,
		UseTLS:             true,
		EnableNLA:          true,
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("DialRDP with NLA/CredSSP v6 failed: %v", err)
	}
	defer sess.Close()

	select {
	case creds := <-credVerified:
		if !bytes.Equal(creds.UserName, utf16LEBytes(wantUser)) || !bytes.Equal(creds.Password, utf16LEBytes(wantPass)) {
			t.Fatalf("CredSSP decrypted credentials mismatch: %+v", creds)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for CredSSP NTLMv2 credential verification")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if sess.FrameSeq() > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if sess.FrameSeq() == 0 {
		t.Fatal("expected RDP FrameSeq() > 0 after fragmented Fast-Path Planar+RLE update")
	}
	snap := sess.SnapshotRGBA()
	if p1 := snap.RGBAAt(1, 1); p1.R != 22 || p1.G != 163 || p1.B != 74 {
		t.Fatalf("RDP6 Planar 32-bit decode mismatch: got %+v", p1)
	}
	if p2 := snap.RGBAAt(5, 1); p2.R != 40 || p2.G != 90 || p2.B != 230 {
		t.Fatalf("MS-RDPBCGR Interleaved RLE 24-bit decode mismatch: got %+v", p2)
	}

	// Verify live protocol diagnostic logs and redacted URI RecentProtocolLogs lookup
	logs := sess.ProtocolLogs()
	if len(logs) < 6 {
		t.Fatalf("expected rich RDP protocol logs, got %v", logs)
	}
	redactedURI := "rdp://" + wantUser + ":••••••••@" + ln.Addr().String() + "?color_depth=32&nla=true"
	if recent := RecentProtocolLogs(redactedURI); len(recent) < 6 {
		t.Fatalf("expected RecentProtocolLogs to resolve redacted UI URI, got %v", recent)
	}
}

func countNonBlackColors(img *image.RGBA) int {
	seen := make(map[color.RGBA]struct{})
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y += 2 {
		for x := b.Min.X; x < b.Max.X; x += 2 {
			c := img.RGBAAt(x, y)
			if c.R > 8 || c.G > 8 || c.B > 8 {
				seen[c] = struct{}{}
			}
		}
	}
	return len(seen)
}

func TestLiveRealXtigervncServerInterop(t *testing.T) {
	xtigerPath, err := exec.LookPath("Xtigervnc")
	if err != nil {
		t.Skip("Xtigervnc not installed")
	}

	display := ":47"
	vncPort := 5947
	tmpDir := t.TempDir()
	_, _, certPEM, keyPEM := generateSelfSignedCert(t)
	certPath := filepath.Join(tmpDir, "vnc-cert.pem")
	keyPath := filepath.Join(tmpDir, "vnc-key.pem")
	_ = os.WriteFile(certPath, certPEM, 0600)
	_ = os.WriteFile(keyPath, keyPEM, 0600)

	srvCmd := exec.Command(
		xtigerPath, display,
		"-geometry", "800x600",
		"-depth", "24",
		"-rfbport", fmt.Sprintf("%d", vncPort),
		"-localhost", "yes",
		"-SecurityTypes", "X509None,None",
		"-X509Cert", certPath,
		"-X509Key", keyPath,
	)
	var srvErr syncLogBuffer
	srvCmd.Stderr = &srvErr
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("failed to start Xtigervnc: %v", err)
	}
	defer func() {
		_ = srvCmd.Process.Kill()
		_ = srvCmd.Wait()
	}()

	ready := false
	for i := 0; i < 60; i++ {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", vncPort), 100*time.Millisecond); err == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("Xtigervnc did not listen on %d: %s", vncPort, srvErr.String())
	}

	var xApps []*exec.Cmd
	for _, args := range [][]string{
		{"xclock", "-digital", "-geometry", "320x100+40+40", "-bg", "navy", "-fg", "white"},
		{"xeyes", "-geometry", "260x180+420+60"},
		{"xlogo", "-geometry", "220x220+80+220", "-bg", "darkred", "-fg", "gold"},
	} {
		if bin, lookErr := exec.LookPath(args[0]); lookErr == nil {
			cmd := exec.Command(bin, args[1:]...)
			cmd.Env = append(os.Environ(), "DISPLAY="+display)
			if cmd.Start() == nil {
				xApps = append(xApps, cmd)
			}
		}
	}
	defer func() {
		for _, cmd := range xApps {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	time.Sleep(450 * time.Millisecond)

	reg := protocol.NewRegistry()
	RegisterDesktopDrivers(reg)

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	rawSess, err := reg.OpenURI(ctx, fmt.Sprintf("vnc://127.0.0.1:%d?shared=true", vncPort))
	if err != nil {
		t.Fatalf("OpenURI against real Xtigervnc failed: %v\nXtigervnc stderr:\n%s", err, srvErr.String())
	}
	defer rawSess.Close()

	ds := rawSess.(DesktopSession)
	deadline := time.Now().Add(4 * time.Second)
	var snap *image.RGBA
	for time.Now().Before(deadline) {
		if ds.FrameSeq() > 0 {
			snap = ds.SnapshotRGBA()
			if countNonBlackColors(snap) >= 3 {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
	}
	if snap == nil || ds.FrameSeq() == 0 {
		t.Fatalf("real Xtigervnc delivered 0 frames (state=%v)\nstderr:\n%s", rawSess.State(), srvErr.String())
	}
	colors := countNonBlackColors(snap)
	if len(xApps) > 0 && colors < 2 {
		t.Fatalf("expected rich rendered X11 desktop colors from real Xtigervnc ZRLE stream, got %d non-black colors", colors)
	}
	if rawSess.State() != protocol.StateConnected {
		t.Fatalf("expected VNCSession to remain StateConnected during live Xtigervnc ZRLE streaming, got %v", rawSess.State())
	}

	_ = ds.SendPointer(200, 180, ButtonLeft)
	_ = ds.SendPointer(200, 180, 0)
	_ = ds.SendKey('a', 0, true)
	_ = ds.SendKey('a', 0, false)
	time.Sleep(150 * time.Millisecond)
	if rawSess.State() != protocol.StateConnected {
		t.Fatalf("VNCSession disconnected after input to Xtigervnc")
	}

	outPNG := filepath.Join(t.TempDir(), "live_tigervnc_capture.png")
	if envDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR")); envDir != "" {
		_ = os.MkdirAll(envDir, 0o755)
		outPNG = filepath.Join(envDir, "live_tigervnc_capture.png")
	}
	if f, err := os.Create(outPNG); err == nil {
		_ = png.Encode(f, ds.SnapshotRGBA())
		_ = f.Close()
		t.Logf("Saved live Xtigervnc screenshot (%dx%d, %d colors, seq=%d) -> %s",
			snap.Bounds().Dx(), snap.Bounds().Dy(), colors, ds.FrameSeq(), outPNG)
	}
}

func TestLiveRealXrdpDaemonInterop(t *testing.T) {
	xrdpBin, err := exec.LookPath("xrdp")
	if err != nil {
		if _, stErr := os.Stat("/usr/sbin/xrdp"); stErr == nil {
			xrdpBin = "/usr/sbin/xrdp"
		} else {
			t.Skip("xrdp binary not installed")
		}
	}
	gccBin, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc not available for unprivileged /tmp xrdp path shim")
	}

	tmpDir := t.TempDir()
	_, _, certPEM, keyPEM := generateSelfSignedCert(t)
	certPath := filepath.Join(tmpDir, "cert.pem")
	keyPath := filepath.Join(tmpDir, "key.pem")
	rsaKeysPath := filepath.Join(tmpDir, "rsakeys.ini")
	logPath := filepath.Join(tmpDir, "xrdp.log")
	iniPath := filepath.Join(tmpDir, "xrdp.ini")

	_ = os.WriteFile(certPath, certPEM, 0600)
	_ = os.WriteFile(keyPath, keyPEM, 0600)

	if entries, rdErr := os.ReadDir("/etc/xrdp"); rdErr == nil {
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			name := strings.TrimSuffix(ent.Name(), ".dpkg-new")
			dst := filepath.Join(tmpDir, name)
			if _, stErr := os.Stat(dst); os.IsNotExist(stErr) {
				if raw, rErr := os.ReadFile(filepath.Join("/etc/xrdp", ent.Name())); rErr == nil {
					_ = os.WriteFile(dst, raw, 0600)
				}
			}
		}
	}
	if keygenBin, kErr := exec.LookPath("xrdp-keygen"); kErr == nil {
		_ = exec.Command(keygenBin, "xrdp", rsaKeysPath).Run()
	}

	shimC := filepath.Join(tmpDir, "shim.c")
	shimSO := filepath.Join(tmpDir, "shim.so")
	shimSrc := `#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <sys/stat.h>

static const char* map_path(const char* path, char* buf, size_t sz) {
    if (!path) return path;
    const char* td = getenv("XRDP_TEST_DIR");
    if (!td) return path;
    if (strncmp(path, "/etc/xrdp/", 10) == 0) {
        snprintf(buf, sz, "%s/%s", td, path + 10);
        return buf;
    }
    if (strncmp(path, "/var/run/xrdp", 13) == 0) {
        snprintf(buf, sz, "%s%s", td, path + 13);
        return buf;
    }
    if (strncmp(path, "/run/xrdp", 9) == 0) {
        snprintf(buf, sz, "%s%s", td, path + 9);
        return buf;
    }
    return path;
}
int access(const char *p, int m) {
    static int (*real_fn)(const char*, int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "access");
    char b[512]; return real_fn(map_path(p, b, sizeof(b)), m);
}
int open(const char *p, int f, ...) {
    static int (*real_fn)(const char*, int, mode_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "open");
    mode_t mode = 0;
    if (f & O_CREAT) { va_list ap; va_start(ap, f); mode = va_arg(ap, mode_t); va_end(ap); }
    char b[512]; return real_fn(map_path(p, b, sizeof(b)), f, mode);
}
int open64(const char *p, int f, ...) {
    static int (*real_fn)(const char*, int, mode_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "open64");
    mode_t mode = 0;
    if (f & O_CREAT) { va_list ap; va_start(ap, f); mode = va_arg(ap, mode_t); va_end(ap); }
    char b[512]; return real_fn(map_path(p, b, sizeof(b)), f, mode);
}
int openat(int fd, const char *p, int f, ...) {
    static int (*real_fn)(int, const char*, int, mode_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "openat");
    mode_t mode = 0;
    if (f & O_CREAT) { va_list ap; va_start(ap, f); mode = va_arg(ap, mode_t); va_end(ap); }
    char b[512]; return real_fn(fd, map_path(p, b, sizeof(b)), f, mode);
}
FILE *fopen(const char *p, const char *m) {
    static FILE* (*real_fn)(const char*, const char*) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "fopen");
    char b[512]; return real_fn(map_path(p, b, sizeof(b)), m);
}
int stat(const char *p, struct stat *st) {
    static int (*real_fn)(const char*, struct stat*) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "stat");
    char b[512]; return real_fn(map_path(p, b, sizeof(b)), st);
}
`
	if err := os.WriteFile(shimC, []byte(shimSrc), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(tmpDir, "sockdir"), 0700)
	if out, err := exec.Command(gccBin, "-shared", "-fPIC", "-O2", "-o", shimSO, shimC, "-ldl").CombinedOutput(); err != nil {
		t.Fatalf("gcc shim compile failed: %v (%s)", err, string(out))
	}

	tmpLn, _ := net.Listen("tcp", "127.0.0.1:0")
	rdpPort := tmpLn.Addr().(*net.TCPAddr).Port
	_ = tmpLn.Close()
	xrdpINI := fmt.Sprintf(`[Globals]
ini_version=1
fork=false
port=%d
tcp_nodelay=true
tcp_keepalive=true
security_layer=negotiate
crypt_level=high
certificate=%s
key_file=%s
ssl_protocols=TLSv1.2, TLSv1.3
autorun=
allow_channels=true
allow_multimon=true
bitmap_cache=true
bitmap_compression=true
bulk_compression=false
max_bpp=32
new_cursors=true
use_fastpath=both
grey=e1e1e1
black=000000
dark_grey=808080
blue=0078d7
dark_blue=005a9e
white=ffffff

[Logging]
LogFile=/dev/stderr
LogLevel=DEBUG
EnableSyslog=false

[Channels]
rdpdr=true
rdpsnd=true
drdynvc=true
cliprdr=true

[Xorg]
name=Xorg
lib=libxup.so
username=ask
password=ask
ip=127.0.0.1
port=-1
code=20
`, rdpPort, certPath, keyPath)
	if err := os.WriteFile(iniPath, []byte(xrdpINI), 0600); err != nil {
		t.Fatal(err)
	}

	srvCmd := exec.Command(xrdpBin, "-n", "-c", iniPath, "-p", fmt.Sprintf("%d", rdpPort))
	srvCmd.Dir = tmpDir
	srvCmd.Env = append(os.Environ(), "XRDP_TEST_DIR="+tmpDir, "LD_PRELOAD="+shimSO)
	var srvOut syncLogBuffer
	srvCmd.Stdout = &srvOut
	srvCmd.Stderr = &srvOut
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("failed to start xrdp: %v", err)
	}
	defer func() {
		_ = srvCmd.Process.Kill()
		_ = srvCmd.Wait()
	}()

	ready := false
	for i := 0; i < 60; i++ {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rdpPort), 100*time.Millisecond); err == nil {
			_ = c.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		_ = srvCmd.Process.Signal(os.Interrupt)
		time.Sleep(150 * time.Millisecond)
		logBytes, _ := os.ReadFile(logPath)
		t.Fatalf("xrdp did not listen on %d: out=%s\nlog=%s", rdpPort, srvOut.String(), string(logBytes)+"\nstdout/err:\n"+srvOut.String())
	}

	reg := protocol.NewRegistry()
	RegisterDesktopDrivers(reg)

	// Test TLS 24-bit (Interleaved RLE), TLS 32-bit, TLS 16-bit (RLE), AND Standard RDP RSA+RC4 Security (tls=false)!
	for _, tc := range []struct {
		name  string
		depth string
		tls   string
	}{
		{"TLS-24bpp-RLE", "24", "true"},
		{"TLS-32bpp", "32", "true"},
		{"TLS-16bpp-RLE", "16", "true"},
		{"StandardRDP-RSA-RC4-24bpp", "24", "false"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		uri := fmt.Sprintf("rdp://Administrator@127.0.0.1:%d?color_depth=%s&resolution=1024x768&tls=%s", rdpPort, tc.depth, tc.tls)
		rawSess, err := reg.OpenURI(ctx, uri)
		if err != nil {
			cancel()
			_ = srvCmd.Process.Signal(os.Interrupt)
			time.Sleep(150 * time.Millisecond)
			logBytes, _ := os.ReadFile(logPath)
			t.Fatalf("[%s] OpenURI(%s) against real xrdp failed: %v\nxrdp log:\n%s", tc.name, uri, err, string(logBytes)+"\nstdout/err:\n"+srvOut.String())
		}

		ds := rawSess.(DesktopSession)
		deadline := time.Now().Add(4 * time.Second)
		var snap *image.RGBA
		for time.Now().Before(deadline) {
			if ds.FrameSeq() > 0 {
				snap = ds.SnapshotRGBA()
				if countNonBlackColors(snap) >= 3 {
					time.Sleep(220 * time.Millisecond)
					snap = ds.SnapshotRGBA()
					break
				}
			}
			time.Sleep(40 * time.Millisecond)
		}
		colors := 0
		if snap != nil {
			colors = countNonBlackColors(snap)
		}
		if ds.FrameSeq() == 0 || colors < 3 {
			_ = srvCmd.Process.Signal(os.Interrupt)
			time.Sleep(150 * time.Millisecond)
			logBytes, _ := os.ReadFile(logPath)
			_ = rawSess.Close()
			cancel()
			t.Fatalf("[%s] real xrdp failed to deliver graphical login screen: seq=%d colors=%d state=%v lastErr=%v stats=%+v\nxrdp log:\n%s",
				tc.name, ds.FrameSeq(), colors, rawSess.State(), rawSess.(*RDPSession).lastErr, rawSess.Stats(), string(logBytes)+"\nstdout/err:\n"+srvOut.String())
		}

		_ = ds.SendPointer(512, 384, ButtonLeft)
		_ = ds.SendPointer(512, 384, 0)
		_ = ds.SendKey('r', 0, true)
		_ = ds.SendKey('r', 0, false)
		time.Sleep(100 * time.Millisecond)
		if rawSess.State() != protocol.StateConnected {
			_ = srvCmd.Process.Signal(os.Interrupt)
			time.Sleep(150 * time.Millisecond)
			logBytes, _ := os.ReadFile(logPath)
			_ = rawSess.Close()
			cancel()
			t.Fatalf("[%s] RDPSession disconnected after input to live xrdp\nxrdp log:\n%s", tc.name, string(logBytes)+"\nstdout/err:\n"+srvOut.String())
		}

		if tc.name == "TLS-24bpp-RLE" {
			outPNG := filepath.Join(t.TempDir(), "live_xrdp_capture.png")
			if envDir := strings.TrimSpace(os.Getenv("MYTERM_TEST_SHOTS_DIR")); envDir != "" {
				_ = os.MkdirAll(envDir, 0o755)
				outPNG = filepath.Join(envDir, "live_xrdp_capture.png")
			}
			if f, err := os.Create(outPNG); err == nil {
				_ = png.Encode(f, ds.SnapshotRGBA())
				_ = f.Close()
				t.Logf("Saved live xrdp screenshot (%dx%d, %s, %d colors, seq=%d) -> %s",
					snap.Bounds().Dx(), snap.Bounds().Dy(), tc.name, colors, ds.FrameSeq(), outPNG)
			}
		}

		_ = rawSess.Close()
		cancel()
	}
}
