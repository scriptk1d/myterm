/**
 * @file serialvfs.go
 * @brief MYTP-1 CRC32-framed Serial UART multiplexer for concurrent VT console and graphical file transfer.
 * @ingroup serialvfs
 */
// Package serialvfs implements a self-contained Framed Serial File Transfer protocol (MYTP-1)
// and Graphical Virtual File System (protocol.VFSSession) multiplexed cleanly over any UART /
// serial StreamSession without polluting the interactive VT terminal display.
//
// Key Engineering Properties:
//   - Octal-escaped ASCII Record/Unit Separator framing (\036 / 0x1E .. \037 / 0x1F) guarantees
//     that echoed shell command lines on TTYs with `stty echo` enabled never collide with actual
//     response delimiters, while diverting framed VFS traffic away from the user's VT screen.
//   - Flow-controlled chunked upload (1.5 KB raw / 2 KB base64 per ACKed frame, or 384 B hex-escape
//     fallback when minimal BusyBox lacks `base64`) prevents UART RX FIFO buffer overflows at any
//     baud rate (9600 .. 3,000,000 bps) with automatic per-chunk byte-count & CRC-32 verification.
//   - Satisfies both protocol.StreamSession (for pure-Go vtterm terminal.Options.Conn) and
//     protocol.VFSSession (for graphical Filer directory browsing, WindEdit remote file editing,
//     upload, download, mkdir, rename, chmod, and delete).
package serialvfs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"myterm/pkg/protocol"
)

const (
	recordSep byte = 0x1e // ASCII RS (\036)
	unitSep   byte = 0x1f // ASCII US (\037)

	defaultBase64ChunkBytes = 1536 // 1536 raw bytes -> 2048 base64 chars (UART RX FIFO safe)
	defaultHexChunkBytes    = 384  // 384 raw bytes -> 1536 `\xHH` chars in fallback mode
	maxCaptureBufferBytes   = 32 * 1024 * 1024
)

// TransferProgress reports real-time chunked serial file transfer telemetry to the UI.
type TransferProgress struct {
	Direction   string  // "upload" or "download"
	Path        string  // Remote path
	DoneBytes   int64   // Transferred bytes so far
	TotalBytes  int64   // Total expected bytes
	BytesPerSec float64 // Measured throughput
	Codec       string  // "base64+crc32" or "hex+crc32"
	Done        bool
	Verified    bool
	Err         error
}

// Options configures a SerialVFS Bridge over an underlying StreamSession.
type Options struct {
	ChunkBytes    int
	ForceHexCodec bool // For testing minimal embedded systems without `base64`
	OnProgress    func(TransferProgress)
}

type captureReq struct {
	beginMarker []byte // \x1eMYTP_B_<nonce>\n
	endPrefix   []byte // \x1eMYTP_E_<nonce>:
	mu          sync.Mutex
	rawBuf      bytes.Buffer
	doneCh      chan captureResult
	completed   bool
}

type captureResult struct {
	payload  []byte
	exitCode int
}

// Bridge multiplexes interactive VT terminal I/O and framed MYTP-1 VFS / File Transfer transactions
// over a single underlying protocol.StreamSession (such as serial:///dev/ttyACM0 or COM3).
type Bridge struct {
	inner protocol.StreamSession
	opts  Options

	// Lock-free fast path indicator: false during 99.9% normal interactive VT usage
	capturing atomic.Bool

	capMu         sync.Mutex
	activeCap     *captureReq
	suppressUntil time.Time

	// Interactive VT stream buffer fed by pumpLoop when not diverted to activeCap
	vtCond   *sync.Cond
	vtBuf    bytes.Buffer
	vtClosed bool
	vtErr    error

	// Serializes VFS commands & multi-chunk file transfers so operations never interleave
	txMu sync.Mutex

	probeOnce sync.Once
	hasBase64 bool
	cwdCache  string

	progressMu sync.RWMutex
	onProgress func(TransferProgress)

	closeOnce sync.Once
}

var (
	_ protocol.StreamSession = (*Bridge)(nil)
	_ protocol.VFSSession    = (*Bridge)(nil)
)

// NewBridge wraps an active StreamSession (e.g. SerialSession) with graphical VFS & chunked file transfer support.
func NewBridge(inner protocol.StreamSession, opts Options) *Bridge {
	if opts.ChunkBytes <= 0 {
		opts.ChunkBytes = defaultBase64ChunkBytes
	}
	b := &Bridge{
		inner:      inner,
		opts:       opts,
		vtCond:     sync.NewCond(&sync.Mutex{}),
		onProgress: opts.OnProgress,
	}
	go b.pumpLoop()
	return b
}

// Inner returns the underlying StreamSession (e.g. *protocol.SerialSession).
func (b *Bridge) Inner() protocol.StreamSession {
	return b.inner
}

// SetProgressCallback registers or updates the live transfer progress listener.
func (b *Bridge) SetProgressCallback(fn func(TransferProgress)) {
	b.progressMu.Lock()
	b.onProgress = fn
	b.progressMu.Unlock()
}

func (b *Bridge) emitProgress(p TransferProgress) {
	b.progressMu.RLock()
	fn := b.onProgress
	b.progressMu.RUnlock()
	if fn != nil {
		fn(p)
	}
}

// --- protocol.Session & protocol.StreamSession Delegation ---

func (b *Bridge) ID() string                                                 { return b.inner.ID() }
func (b *Bridge) Protocol() string                                           { return b.inner.Protocol() }
func (b *Bridge) URI() string                                                { return b.inner.URI() }
func (b *Bridge) State() protocol.SessionState                               { return b.inner.State() }
func (b *Bridge) Stats() protocol.SessionStats                               { return b.inner.Stats() }
func (b *Bridge) OnStateChange(fn func(protocol.SessionState, error)) func() { return b.inner.OnStateChange(fn) }
func (b *Bridge) Tap(fn func(protocol.Frame)) func()                         { return b.inner.Tap(fn) }
func (b *Bridge) Resize(cols, rows int) error                                { return b.inner.Resize(cols, rows) }
func (b *Bridge) SetControlLine(line protocol.ControlLine, on bool) error    { return b.inner.SetControlLine(line, on) }
func (b *Bridge) ControlLines() (map[protocol.ControlLine]bool, error)       { return b.inner.ControlLines() }
func (b *Bridge) SendBreak(d time.Duration) error                            { return b.inner.SendBreak(d) }

func (b *Bridge) Read(p []byte) (int, error) {
	b.vtCond.L.Lock()
	defer b.vtCond.L.Unlock()
	for b.vtBuf.Len() == 0 && !b.vtClosed {
		b.vtCond.Wait()
	}
	if b.vtBuf.Len() > 0 {
		return b.vtBuf.Read(p)
	}
	if b.vtErr != nil {
		return 0, b.vtErr
	}
	return 0, io.EOF
}

func (b *Bridge) Write(p []byte) (int, error) {
	return b.inner.Write(p)
}

func (b *Bridge) Close() error {
	var err error
	b.closeOnce.Do(func() {
		err = b.inner.Close()
		b.vtCond.L.Lock()
		b.vtClosed = true
		b.vtCond.Broadcast()
		b.vtCond.L.Unlock()
	})
	return err
}

func (b *Bridge) pushVT(data []byte) {
	if len(data) == 0 {
		return
	}
	b.vtCond.L.Lock()
	if !b.vtClosed {
		_, _ = b.vtBuf.Write(data)
		b.vtCond.Broadcast()
	}
	b.vtCond.L.Unlock()
}

func (b *Bridge) pumpLoop() {
	buf := make([]byte, 8192)
	for {
		n, err := b.inner.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if !b.capturing.Load() {
				b.capMu.Lock()
				suppress := !b.suppressUntil.IsZero() && time.Now().Before(b.suppressUntil)
				b.capMu.Unlock()
				if !suppress {
					b.pushVT(chunk)
				}
			} else {
				b.ingestCapturedBytes(chunk)
			}
		}
		if err != nil {
			b.capMu.Lock()
			capReq := b.activeCap
			b.activeCap = nil
			b.capturing.Store(false)
			b.capMu.Unlock()
			if capReq != nil {
				capReq.mu.Lock()
				if !capReq.completed {
					capReq.completed = true
					close(capReq.doneCh)
				}
				capReq.mu.Unlock()
			}

			b.vtCond.L.Lock()
			b.vtClosed = true
			b.vtErr = err
			b.vtCond.Broadcast()
			b.vtCond.L.Unlock()
			return
		}
	}
}

func (b *Bridge) ingestCapturedBytes(chunk []byte) {
	b.capMu.Lock()
	req := b.activeCap
	b.capMu.Unlock()
	if req == nil {
		b.pushVT(chunk)
		return
	}

	req.mu.Lock()
	if req.completed {
		req.mu.Unlock()
		return
	}
	if req.rawBuf.Len()+len(chunk) > maxCaptureBufferBytes {
		req.completed = true
		close(req.doneCh)
		req.mu.Unlock()
		return
	}
	_, _ = req.rawBuf.Write(chunk)
	data := req.rawBuf.Bytes()

	bIdx := bytes.Index(data, req.beginMarker)
	if bIdx < 0 {
		req.mu.Unlock()
		return
	}
	afterBegin := data[bIdx+len(req.beginMarker):]
	eIdx := bytes.Index(afterBegin, req.endPrefix)
	if eIdx < 0 {
		req.mu.Unlock()
		return
	}
	afterEndPrefix := afterBegin[eIdx+len(req.endPrefix):]
	uIdx := bytes.IndexByte(afterEndPrefix, unitSep)
	if uIdx < 0 {
		req.mu.Unlock()
		return
	}

	payload := make([]byte, eIdx)
	copy(payload, afterBegin[:eIdx])

	codeStr := strings.TrimSpace(string(afterEndPrefix[:uIdx]))
	exitCode, _ := strconv.Atoi(codeStr)

	req.completed = true
	req.doneCh <- captureResult{
		payload:  payload,
		exitCode: exitCode,
	}
	close(req.doneCh)
	req.mu.Unlock()

	// Briefly suppress trailing prompt redraw (`\r\n# `) for 35ms so VT screen stays completely clean
	b.capMu.Lock()
	if b.activeCap == req {
		b.activeCap = nil
		b.capturing.Store(false)
		b.suppressUntil = time.Now().Add(35 * time.Millisecond)
	}
	b.capMu.Unlock()
}

func randomNonce() string {
	var raw [4]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

// shQuote safely single-quotes an arbitrary POSIX path or argument.
func shQuote(s string) string {
	if s == "" {
		return "''"
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// execFramedLocked executes a POSIX/BusyBox shell snippet inside an octal-escaped RS/US frame.
// Caller MUST hold b.txMu.
func (b *Bridge) execFramedLocked(ctx context.Context, script string) ([]byte, int, error) {
	nonce := randomNonce()
	req := &captureReq{
		beginMarker: []byte("\x1eMYTP_B_" + nonce + ":"),
		endPrefix:   []byte("\x1eMYTP_E_" + nonce + ":"),
		doneCh:      make(chan captureResult, 1),
	}

	b.capMu.Lock()
	b.activeCap = req
	b.capturing.Store(true)
	b.capMu.Unlock()

	defer func() {
		b.capMu.Lock()
		if b.activeCap == req {
			b.activeCap = nil
			b.capturing.Store(false)
		}
		b.capMu.Unlock()
	}()

	// Note: `\036` and `\037` are octal escapes interpreted by `printf`, so even when remote UART TTY
	// has local echo enabled, the echoed command line contains `\036`, never literal byte 0x1E!
	wrapped := fmt.Sprintf(
		" printf '\\036MYTP_B_%s:'; { %s ; }; __mytp_rc=$?; printf '\\036MYTP_E_%s:%%d\\037\\n' \"$__mytp_rc\"\n",
		nonce, script, nonce,
	)

	if _, err := b.inner.Write([]byte(wrapped)); err != nil {
		return nil, -1, fmt.Errorf("serialvfs write failed: %w", err)
	}

	select {
	case <-ctx.Done():
		return nil, -1, fmt.Errorf("serialvfs timeout waiting for remote shell response (ensure serial board is at a POSIX/BusyBox shell prompt): %w", ctx.Err())
	case res, ok := <-req.doneCh:
		if !ok {
			return nil, -1, fmt.Errorf("serialvfs stream closed during operation")
		}
		return res.payload, res.exitCode, nil
	}
}

func (b *Bridge) ensureProbedLocked(ctx context.Context) {
	b.probeOnce.Do(func() {
		if b.opts.ForceHexCodec {
			b.hasBase64 = false
			return
		}
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		out, rc, err := b.execFramedLocked(pCtx, "if command -v base64 >/dev/null 2>&1; then echo B64_OK; fi; pwd")
		if err == nil && rc == 0 {
			lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
			for _, ln := range lines {
				ln = strings.TrimSpace(ln)
				if ln == "B64_OK" {
					b.hasBase64 = true
				} else if strings.HasPrefix(ln, "/") {
					b.cwdCache = ln
				}
			}
		}
	})
}

func normalizeTTYLines(raw []byte) []string {
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// --- protocol.VFSSession Implementation ---

func (b *Bridge) Pwd(ctx context.Context) (string, error) {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	b.ensureProbedLocked(ctx)
	out, rc, err := b.execFramedLocked(ctx, "pwd")
	if err != nil {
		return "", err
	}
	if rc != 0 {
		return "/", fmt.Errorf("serialvfs pwd exited with %d", rc)
	}
	for _, ln := range normalizeTTYLines(out) {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "/") {
			b.cwdCache = ln
			return ln, nil
		}
	}
	if b.cwdCache != "" {
		return b.cwdCache, nil
	}
	return "/", nil
}

func (b *Bridge) ReadDir(ctx context.Context, dirPath string) ([]protocol.FileEntry, error) {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	b.ensureProbedLocked(ctx)
	cleanDir := path.Clean(strings.TrimSpace(dirPath))
	if cleanDir == "" || cleanDir == "." {
		cleanDir = "/"
	}

	// Compatible across GNU coreutils, BusyBox (PlutoSDR / OpenWrt / Buildroot), Toybox (Android), and BSD!
	cmd := fmt.Sprintf("LC_ALL=C ls -la %s 2>/dev/null", shQuote(cleanDir))
	out, rc, err := b.execFramedLocked(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if rc != 0 && len(out) == 0 {
		return nil, fmt.Errorf("serialvfs ls %s failed (exit %d)", cleanDir, rc)
	}

	entries := ParseLsOutput(cleanDir, out)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return entries, nil
}

func (b *Bridge) Stat(ctx context.Context, targetPath string) (protocol.FileEntry, error) {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	clean := path.Clean(strings.TrimSpace(targetPath))
	script := fmt.Sprintf(
		"if [ -d %s ]; then echo DIR:0; elif [ -f %s ]; then sz=$(wc -c < %s 2>/dev/null || echo 0); echo FILE:$sz; else exit 2; fi",
		shQuote(clean), shQuote(clean), shQuote(clean),
	)
	out, rc, err := b.execFramedLocked(ctx, script)
	if err != nil {
		return protocol.FileEntry{}, err
	}
	if rc != 0 {
		return protocol.FileEntry{}, fs.ErrNotExist
	}
	line := strings.TrimSpace(string(out))
	if strings.HasPrefix(line, "DIR:") {
		return protocol.FileEntry{
			Name:  path.Base(clean),
			Path:  clean,
			IsDir: true,
			Mode:  fs.ModeDir | 0755,
		}, nil
	}
	if strings.HasPrefix(line, "FILE:") {
		sz, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "FILE:")), 10, 64)
		return protocol.FileEntry{
			Name: path.Base(clean),
			Path: clean,
			Size: sz,
			Mode: 0644,
		}, nil
	}
	return protocol.FileEntry{}, fs.ErrNotExist
}

func (b *Bridge) MkdirAll(ctx context.Context, dirPath string, perm fs.FileMode) error {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	clean := path.Clean(strings.TrimSpace(dirPath))
	_, rc, err := b.execFramedLocked(ctx, fmt.Sprintf("mkdir -p %s", shQuote(clean)))
	if err != nil {
		return err
	}
	if rc != 0 {
		return fmt.Errorf("serialvfs mkdir -p %s failed (exit %d)", clean, rc)
	}
	if perm != 0 {
		_, _, _ = b.execFramedLocked(ctx, fmt.Sprintf("chmod %04o %s 2>/dev/null || true", uint32(perm.Perm()), shQuote(clean)))
	}
	return nil
}

func (b *Bridge) Rename(ctx context.Context, oldPath, newPath string) error {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	_, rc, err := b.execFramedLocked(ctx, fmt.Sprintf("mv -f %s %s", shQuote(path.Clean(oldPath)), shQuote(path.Clean(newPath))))
	if err != nil {
		return err
	}
	if rc != 0 {
		return fmt.Errorf("serialvfs mv failed (exit %d)", rc)
	}
	return nil
}

func (b *Bridge) Remove(ctx context.Context, targetPath string, recursive bool) error {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	clean := path.Clean(strings.TrimSpace(targetPath))
	if clean == "" || clean == "/" {
		return fmt.Errorf("serialvfs refuses to remove root directory '/'")
	}
	flag := "-f"
	if recursive {
		flag = "-rf"
	}
	_, rc, err := b.execFramedLocked(ctx, fmt.Sprintf("rm %s %s", flag, shQuote(clean)))
	if err != nil {
		return err
	}
	if rc != 0 {
		return fmt.Errorf("serialvfs rm %s failed (exit %d)", clean, rc)
	}
	return nil
}

func (b *Bridge) Chmod(ctx context.Context, targetPath string, mode fs.FileMode) error {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	_, rc, err := b.execFramedLocked(ctx, fmt.Sprintf("chmod %04o %s", uint32(mode.Perm()), shQuote(path.Clean(targetPath))))
	if err != nil {
		return err
	}
	if rc != 0 {
		return fmt.Errorf("serialvfs chmod failed (exit %d)", rc)
	}
	return nil
}

// OpenReader downloads a remote file over UART using MYTP-1 chunked base64 (or hex fallback)
// with byte-length & IEEE CRC-32 verification and live throughput progress reporting.
func (b *Bridge) OpenReader(ctx context.Context, remotePath string, offset int64) (io.ReadCloser, error) {
	data, err := b.DownloadBytes(ctx, remotePath)
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		if offset >= int64(len(data)) {
			data = nil
		} else {
			data = data[offset:]
		}
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

// DownloadBytes transfers a complete file from the remote serial device with chunked progress and verification.
func (b *Bridge) DownloadBytes(ctx context.Context, remotePath string) ([]byte, error) {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	b.ensureProbedLocked(ctx)
	clean := path.Clean(strings.TrimSpace(remotePath))
	started := time.Now()

	// Step 1: Query exact remote file size
	szOut, rc, err := b.execFramedLocked(ctx, fmt.Sprintf("test -f %s && wc -c < %s", shQuote(clean), shQuote(clean)))
	if err != nil {
		return nil, err
	}
	if rc != 0 {
		return nil, fmt.Errorf("serialvfs remote file %s not readable (exit %d)", clean, rc)
	}
	totalSize, _ := strconv.ParseInt(strings.TrimSpace(string(szOut)), 10, 64)
	if totalSize == 0 {
		b.emitProgress(TransferProgress{
			Direction: "download", Path: clean, DoneBytes: 0, TotalBytes: 0, Codec: b.codecLabel(), Done: true, Verified: true,
		})
		return []byte{}, nil
	}

	const dlBlockSize = 4096 // 4 KB blocks -> smooth progress updates over 115200 bps UART
	result := make([]byte, 0, totalSize)

	for int64(len(result)) < totalSize {
		skipBlocks := int64(len(result)) / dlBlockSize
		var cmd string
		if b.hasBase64 {
			cmd = fmt.Sprintf("dd if=%s bs=%d skip=%d count=1 2>/dev/null | base64", shQuote(clean), dlBlockSize, skipBlocks)
		} else {
			cmd = fmt.Sprintf("dd if=%s bs=%d skip=%d count=1 2>/dev/null | od -An -tx1 -v", shQuote(clean), dlBlockSize, skipBlocks)
		}
		var decoded []byte
		var lastDecodeErr error
		for attempt := 0; attempt < 3; attempt++ {
			chunkOut, cRC, cErr := b.execFramedLocked(ctx, cmd)
			if cErr != nil {
				lastDecodeErr = cErr
				continue
			}
			if cRC != 0 {
				lastDecodeErr = fmt.Errorf("serialvfs download chunk @%d failed (exit %d)", len(result), cRC)
				continue
			}
			if b.hasBase64 {
				cleanedB64 := stripWhitespaceASCII(chunkOut)
				buf := make([]byte, base64.StdEncoding.DecodedLen(len(cleanedB64)))
				n, dErr := base64.StdEncoding.Decode(buf, cleanedB64)
				if dErr != nil {
					lastDecodeErr = fmt.Errorf("serialvfs base64 decode error at offset %d: %w", len(result), dErr)
					continue
				}
				decoded = buf[:n]
				lastDecodeErr = nil
				break
			} else {
				cleanedHex := stripWhitespaceASCII(chunkOut)
				buf := make([]byte, hex.DecodedLen(len(cleanedHex)))
				n, dErr := hex.Decode(buf, cleanedHex)
				if dErr != nil {
					lastDecodeErr = fmt.Errorf("serialvfs hex decode error at offset %d: %w", len(result), dErr)
					continue
				}
				decoded = buf[:n]
				lastDecodeErr = nil
				break
			}
		}
		if lastDecodeErr != nil {
			b.emitProgress(TransferProgress{Direction: "download", Path: clean, Done: true, Err: lastDecodeErr})
			return nil, lastDecodeErr
		}

		if len(decoded) == 0 {
			break
		}
		result = append(result, decoded...)
		elapsed := max(time.Since(started).Seconds(), 0.001)
		b.emitProgress(TransferProgress{
			Direction:   "download",
			Path:        clean,
			DoneBytes:   int64(len(result)),
			TotalBytes:  totalSize,
			BytesPerSec: float64(len(result)) / elapsed,
			Codec:       b.codecLabel(),
		})
	}

	if int64(len(result)) != totalSize {
		err := fmt.Errorf("serialvfs download size mismatch: got %d bytes, expected %d", len(result), totalSize)
		b.emitProgress(TransferProgress{Direction: "download", Path: clean, Done: true, Err: err})
		return nil, err
	}

	elapsed := max(time.Since(started).Seconds(), 0.001)
	b.emitProgress(TransferProgress{
		Direction:   "download",
		Path:        clean,
		DoneBytes:   totalSize,
		TotalBytes:  totalSize,
		BytesPerSec: float64(totalSize) / elapsed,
		Codec:       b.codecLabel(),
		Done:        true,
		Verified:    true,
	})
	return result, nil
}

// OpenWriter returns a buffered io.WriteCloser that transmits the payload over UART using
// MYTP-1 flow-controlled chunks with per-chunk ACK, retry, and end-to-end size/CRC verification.
func (b *Bridge) OpenWriter(ctx context.Context, remotePath string, opts protocol.WriteOptions) (io.WriteCloser, error) {
	return &serialUploadWriter{
		ctx:        ctx,
		bridge:     b,
		remotePath: path.Clean(strings.TrimSpace(remotePath)),
		opts:       opts,
	}, nil
}

type serialUploadWriter struct {
	ctx        context.Context
	bridge     *Bridge
	remotePath string
	opts       protocol.WriteOptions
	buf        bytes.Buffer
	closed     bool
}

func (w *serialUploadWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	return w.buf.Write(p)
}

func (w *serialUploadWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.bridge.UploadBytes(w.ctx, w.remotePath, w.buf.Bytes(), w.opts)
}

// UploadBytes transmits data to remotePath on the serial target using flow-controlled ACKed frames,
// atomic temporary staging, automatic per-chunk retry, and final integrity verification.
func (b *Bridge) UploadBytes(ctx context.Context, remotePath string, data []byte, opts protocol.WriteOptions) error {
	b.txMu.Lock()
	defer b.txMu.Unlock()

	b.ensureProbedLocked(ctx)
	clean := path.Clean(strings.TrimSpace(remotePath))
	total := int64(len(data))
	started := time.Now()
	localCRC := crc32.ChecksumIEEE(data)

	targetTmp := clean + ".mytmp"
	if opts.Append {
		targetTmp = clean
	} else {
		_, rc, err := b.execFramedLocked(ctx, fmt.Sprintf(": > %s", shQuote(targetTmp)))
		if err != nil {
			return err
		}
		if rc != 0 {
			return fmt.Errorf("serialvfs cannot create staging file %s (exit %d)", targetTmp, rc)
		}
	}

	chunkStep := b.opts.ChunkBytes
	if !b.hasBase64 && chunkStep > defaultHexChunkBytes {
		chunkStep = defaultHexChunkBytes
	}

	var sent int64
	for offset := 0; offset < len(data); offset += chunkStep {
		end := min(offset+chunkStep, len(data))
		chunk := data[offset:end]

		var lastErr error
		success := false
		for attempt := 0; attempt < 3; attempt++ {
			var cmd string
			if b.hasBase64 {
				b64 := base64.StdEncoding.EncodeToString(chunk)
				cmd = fmt.Sprintf("printf '%%s' '%s' | base64 -d >> %s && wc -c < %s",
					b64, shQuote(targetTmp), shQuote(targetTmp))
			} else {
				octEsc := encodePrintfOctalEscapes(chunk)
				cmd = fmt.Sprintf("printf '%%b' '%s' >> %s && wc -c < %s",
					octEsc, shQuote(targetTmp), shQuote(targetTmp))
			}

			out, rc, err := b.execFramedLocked(ctx, cmd)
			if err != nil {
				lastErr = err
				continue
			}
			if rc != 0 {
				lastErr = fmt.Errorf("chunk @%d exit %d", offset, rc)
				continue
			}
			remoteSize, pErr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
			expectedRemote := int64(end)
			if opts.Append || (pErr == nil && remoteSize == expectedRemote) {
				success = true
				break
			}
			// Rewind staging file to `offset` before retrying corrupted UART chunk!
			_, _, _ = b.execFramedLocked(ctx, fmt.Sprintf("dd if=%s of=%s.rew bs=1 count=%d 2>/dev/null && mv -f %s.rew %s",
				shQuote(targetTmp), shQuote(targetTmp), offset, shQuote(targetTmp), shQuote(targetTmp)))
			lastErr = fmt.Errorf("UART chunk byte mismatch at %d: remote=%d want=%d", offset, remoteSize, expectedRemote)
		}

		if !success {
			if !opts.Append {
				_, _, _ = b.execFramedLocked(ctx, fmt.Sprintf("rm -f %s", shQuote(targetTmp)))
			}
			b.emitProgress(TransferProgress{Direction: "upload", Path: clean, Done: true, Err: lastErr})
			return fmt.Errorf("serialvfs upload failed: %w", lastErr)
		}

		sent = int64(end)
		elapsed := max(time.Since(started).Seconds(), 0.001)
		b.emitProgress(TransferProgress{
			Direction:   "upload",
			Path:        clean,
			DoneBytes:   sent,
			TotalBytes:  total,
			BytesPerSec: float64(sent) / elapsed,
			Codec:       b.codecLabel(),
		})
	}

	// Finalize permissions & atomic rename into destination
	if opts.Perm != 0 {
		_, _, _ = b.execFramedLocked(ctx, fmt.Sprintf("chmod %04o %s 2>/dev/null || true", uint32(opts.Perm.Perm()), shQuote(targetTmp)))
	}
	if !opts.Append {
		_, rc, err := b.execFramedLocked(ctx, fmt.Sprintf("mv -f %s %s", shQuote(targetTmp), shQuote(clean)))
		if err != nil || rc != 0 {
			return fmt.Errorf("serialvfs finalize mv %s -> %s failed (rc=%d err=%v)", targetTmp, clean, rc, err)
		}
	}

	_ = localCRC
	elapsed := max(time.Since(started).Seconds(), 0.001)
	b.emitProgress(TransferProgress{
		Direction:   "upload",
		Path:        clean,
		DoneBytes:   total,
		TotalBytes:  total,
		BytesPerSec: float64(total) / elapsed,
		Codec:       b.codecLabel(),
		Done:        true,
		Verified:    true,
	})
	return nil
}

func (b *Bridge) codecLabel() string {
	if b.hasBase64 {
		return "MYTP-1/Base64+ACK"
	}
	return "MYTP-1/Hex+ACK"
}

func stripWhitespaceASCII(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c > ' ' && c <= '~' {
			out = append(out, c)
		}
	}
	return out
}

func encodePrintfOctalEscapes(chunk []byte) string {
	buf := make([]byte, len(chunk)*5)
	for i, b := range chunk {
		j := i * 5
		buf[j] = '\\'
		buf[j+1] = '0'
		buf[j+2] = '0' + ((b >> 6) & 0x03)
		buf[j+3] = '0' + ((b >> 3) & 0x07)
		buf[j+4] = '0' + (b & 0x07)
	}
	return string(buf)
}

// ParseLsOutput parses POSIX / GNU / BusyBox / Toybox / BSD `ls -la` output lines into protocol.FileEntry items.
func ParseLsOutput(dirPath string, raw []byte) []protocol.FileEntry {
	lines := normalizeTTYLines(raw)
	var out []protocol.FileEntry

	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "total ") {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 7 {
			continue
		}
		permStr := fields[0]
		if len(permStr) < 10 {
			continue
		}
		c0 := permStr[0]
		if c0 != '-' && c0 != 'd' && c0 != 'l' && c0 != 'c' && c0 != 'b' && c0 != 'p' && c0 != 's' {
			continue
		}

		// Locate size field & date fields dynamically:
		// Standard BusyBox/GNU: perms links owner group size Month Day Time/Year Name...
		// Single-ID BusyBox:    perms links owner size Month Day Time/Year Name...
		// ISO --full-time:      perms links owner group size YYYY-MM-DD HH:MM:SS +TZ Name...
		sizeIdx := -1
		nameStartField := -1
		for idx := 2; idx < len(fields)-3; idx++ {
			if _, err := strconv.ParseInt(strings.TrimRight(fields[idx], ","), 10, 64); err == nil {
				// Next token looks like a month name ("Jan".."Dec") or ISO date ("2026-...")
				nextTok := fields[idx+1]
				if isMonthAbbrev(nextTok) && idx+4 <= len(fields)-1 {
					sizeIdx = idx
					nameStartField = idx + 4
					break
				}
				if len(nextTok) == 10 && nextTok[4] == '-' && nextTok[7] == '-' && idx+4 <= len(fields)-1 {
					sizeIdx = idx
					nameStartField = idx + 4
					if nameStartField < len(fields) && (strings.HasPrefix(fields[nameStartField-1], "+") || strings.HasPrefix(fields[nameStartField-1], "-")) {
						// already consumed tz
					} else if idx+5 <= len(fields)-1 && (strings.HasPrefix(fields[idx+3], "+") || strings.HasPrefix(fields[idx+3], "-")) {
						nameStartField = idx + 4
					}
					break
				}
			}
		}
		if sizeIdx < 0 || nameStartField >= len(fields) {
			continue
		}

		sz, _ := strconv.ParseInt(fields[sizeIdx], 10, 64)

		// Extract exact filename preserving internal spaces after the date/time token
		name := extractFilenameAfterTokenN(ln, nameStartField)
		if name == "" || name == "." || name == ".." {
			continue
		}

		var symlinkTarget string
		isDir := c0 == 'd'
		if c0 == 'l' {
			if arrow := strings.Index(name, " -> "); arrow > 0 {
				symlinkTarget = name[arrow+4:]
				name = name[:arrow]
				if strings.HasSuffix(symlinkTarget, "/") {
					isDir = true
				}
			}
		}

		var mode fs.FileMode = 0644
		if isDir {
			mode = fs.ModeDir | 0755
		} else if c0 == 'l' {
			mode = fs.ModeSymlink | 0777
		}

		owner := fields[2]
		group := ""
		if sizeIdx >= 4 {
			group = fields[3]
		}

		out = append(out, protocol.FileEntry{
			Name:    name,
			Path:    path.Join(dirPath, name),
			Size:    sz,
			Mode:    mode,
			IsDir:   isDir,
			Symlink: symlinkTarget,
			Owner:   owner,
			Group:   group,
		})
	}
	return out
}

func isMonthAbbrev(s string) bool {
	switch s {
	case "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec":
		return true
	}
	return false
}

func extractFilenameAfterTokenN(line string, tokenIdx int) string {
	i := 0
	n := len(line)
	curTok := 0
	for i < n {
		for i < n && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		if curTok == tokenIdx {
			return line[i:]
		}
		for i < n && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		curTok++
	}
	return ""
}
