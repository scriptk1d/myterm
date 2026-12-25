/**
 * @file transfer.go
 * @brief XModem-CRC / YModem batch serial transfer, embedded TFTP daemon, and DLP session disk logger
 *        with per-line `[YYYY-MM-DD HH:MM:SS.mmm]` timestamps and automatic byte-size rotation.
 * @ingroup transfer
 */
// Package transfer implements in-band serial/terminal file transfer protocols
// (XModem-Checksum, XModem-CRC, XModem-1K, YModem batch, and ZModem signature detection),
// an embedded TFTP Server daemon for board/FPGA firmware loading, and a streaming session disk logger.
package transfer

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pin/tftp/v3"

	"myterm/pkg/sysfallback"
)

// ============================================================================
// 1. XModem / XModem-1K / YModem In-Band File Transfer Engine
// ============================================================================

const (
	xmSOH = 0x01 // 128-byte block header
	xmSTX = 0x02 // 1024-byte block header
	xmEOT = 0x04 // End of Transmission
	xmACK = 0x06 // Acknowledge
	xmNAK = 0x15 // Negative Acknowledge
	xmCAN = 0x18 // Cancel
	xmCRC = 'C'  // 0x43 Receiver requests CRC-16 mode
	xmSUB = 0x1A // Padding byte (CP/M EOF)
)

// XYVariant selects the XModem/YModem framing variant.
type XYVariant string

const (
	VariantXModem   XYVariant = "xmodem"    // 128B blocks, auto-negotiates CRC16 or 8-bit sum
	VariantXModem1K XYVariant = "xmodem-1k" // 1024B blocks with CRC16
	VariantYModem   XYVariant = "ymodem"    // Block 0 metadata (filename + size) + 1024B CRC16 blocks
)

// ProgressFunc reports transfer progress to UI.
type ProgressFunc func(sentBytes, totalBytes int64, blockNum int, status string)

// SendXYModem transmits a file over rw (e.g. a SerialSession, TelnetSession, or SSHSession)
// using XModem, XModem-1K, or YModem protocol.
func SendXYModem(ctx context.Context, rw io.ReadWriter, variant XYVariant, filename string, data []byte, onProgress ProgressFunc) error {
	total := int64(len(data))
	report := func(sent int64, blk int, msg string) {
		if onProgress != nil {
			onProgress(sent, total, blk, msg)
		}
	}

	report(0, 0, "Waiting for receiver handshake ('C' or NAK)…")
	useCRC, err := waitReceiverInit(ctx, rw)
	if err != nil {
		return err
	}

	// YModem sends Block 0 with NUL-terminated filename and decimal byte size.
	if variant == VariantYModem {
		baseName := filepath.Base(filename)
		if baseName == "" {
			baseName = "firmware.bin"
		}
		meta := fmt.Sprintf("%s\x00%d ", baseName, len(data))
		blk0 := make([]byte, 128)
		copy(blk0, meta)
		if err := sendXYBlock(ctx, rw, xmSOH, 0, blk0, true); err != nil {
			return fmt.Errorf("ymodem block 0: %w", err)
		}
		// Receiver responds ACK then 'C' to start data blocks
		if _, err := waitReceiverInit(ctx, rw); err != nil {
			return fmt.Errorf("ymodem data start handshake: %w", err)
		}
	}

	blockSize := 128
	hdrByte := byte(xmSOH)
	if variant == VariantXModem1K || variant == VariantYModem {
		blockSize = 1024
		hdrByte = xmSTX
		useCRC = true
	}

	seq := byte(1)
	offset := 0
	blockNum := 1
	buf := make([]byte, blockSize)

	for offset < len(data) || (len(data) == 0 && blockNum == 1) {
		if err := ctx.Err(); err != nil {
			_, _ = rw.Write([]byte{xmCAN, xmCAN})
			return err
		}
		for i := range buf {
			buf[i] = xmSUB
		}
		end := offset + blockSize
		if end > len(data) {
			end = len(data)
		}
		if offset < len(data) {
			copy(buf, data[offset:end])
		}

		if err := sendXYBlock(ctx, rw, hdrByte, seq, buf, useCRC); err != nil {
			_, _ = rw.Write([]byte{xmCAN, xmCAN})
			return fmt.Errorf("block %d: %w", blockNum, err)
		}

		offset = end
		seq++
		report(int64(offset), blockNum, fmt.Sprintf("Transmitting block #%d", blockNum))
		blockNum++
		if len(data) == 0 {
			break
		}
	}

	if err := sendEOT(ctx, rw); err != nil {
		return err
	}

	// YModem finishes batch with an all-zero Block 0
	if variant == VariantYModem {
		_, _ = waitReceiverInit(ctx, rw)
		emptyBlk0 := make([]byte, 128)
		_ = sendXYBlock(ctx, rw, xmSOH, 0, emptyBlk0, true)
	}

	report(total, blockNum-1, "Transfer complete")
	return nil
}

func waitReceiverInit(ctx context.Context, r io.Reader) (useCRC bool, err error) {
	type res struct {
		b   byte
		err error
	}
	var one [1]byte
	for attempt := 0; attempt < 64; attempt++ {
		ch := make(chan res, 1)
		go func() {
			_, rErr := r.Read(one[:])
			ch <- res{b: one[0], err: rErr}
		}()
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case got := <-ch:
			if got.err != nil {
				return false, got.err
			}
			switch got.b {
			case xmCRC:
				return true, nil
			case xmNAK:
				return false, nil
			case xmCAN:
				return false, errors.New("receiver cancelled transfer (CAN)")
			}
		}
	}
	return false, errors.New("xymodem: timed out waiting for receiver 'C' or NAK")
}

func sendXYBlock(ctx context.Context, rw io.ReadWriter, hdr, seq byte, payload []byte, useCRC bool) error {
	pktLen := 3 + len(payload) + 1
	if useCRC {
		pktLen++
	}
	pkt := make([]byte, 0, pktLen)
	pkt = append(pkt, hdr, seq, 0xFF-seq)
	pkt = append(pkt, payload...)
	if useCRC {
		crc := calcCRC16XModem(payload)
		var cBuf [2]byte
		binary.BigEndian.PutUint16(cBuf[:], crc)
		pkt = append(pkt, cBuf[0], cBuf[1])
	} else {
		var sum byte
		for _, b := range payload {
			sum += b
		}
		pkt = append(pkt, sum)
	}

	var resp [1]byte
	for retry := 0; retry < 10; retry++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := rw.Write(pkt); err != nil {
			return err
		}
		if _, err := rw.Read(resp[:]); err != nil {
			return err
		}
		switch resp[0] {
		case xmACK:
			return nil
		case xmCAN:
			return errors.New("receiver aborted transfer (CAN)")
		case xmNAK, xmCRC:
			continue
		}
	}
	return errors.New("max block retries exceeded")
}

func sendEOT(ctx context.Context, rw io.ReadWriter) error {
	var resp [1]byte
	for retry := 0; retry < 5; retry++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := rw.Write([]byte{xmEOT}); err != nil {
			return err
		}
		if _, err := rw.Read(resp[:]); err != nil {
			return err
		}
		if resp[0] == xmACK {
			return nil
		}
	}
	return errors.New("xymodem: EOT not acknowledged")
}

func calcCRC16XModem(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// DetectZModemSignature scans a stream chunk for ZModem ZRQINIT ("**\x18B00") or ZINIT ("**\x18B01") headers.
// Returns "download" when remote ran `sz`, "upload" when remote ran `rz`, or "" otherwise.
func DetectZModemSignature(chunk []byte) string {
	if bytes.Contains(chunk, []byte("**\x18B00")) {
		return "download"
	}
	if bytes.Contains(chunk, []byte("**\x18B01")) {
		return "upload"
	}
	return ""
}

// ============================================================================
// 2. Embedded One-Click TFTP Server Daemon (For U-Boot / FPGA / PXE Booting)
// ============================================================================

// EmbeddedTFTPServer serves a local root directory over UDP TFTP.
type EmbeddedTFTPServer struct {
	mu       sync.RWMutex
	listen   string
	rootDir  string
	allowPut bool
	srv      *tftp.Server
	running  bool
	onLog    func(msg string)
}

func NewEmbeddedTFTPServer(onLog func(msg string)) *EmbeddedTFTPServer {
	return &EmbeddedTFTPServer{onLog: onLog}
}

func (s *EmbeddedTFTPServer) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

func (s *EmbeddedTFTPServer) Status() (running bool, addr, root string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running, s.listen, s.rootDir
}

// SetAllowWrite hot-toggles TFTP WRQ (file upload) permission on a running or idle TFTP server.
func (s *EmbeddedTFTPServer) SetAllowWrite(allow bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	changed := s.allowPut != allow
	running := s.running
	s.allowPut = allow
	s.mu.Unlock()
	if running && changed {
		if allow {
			s.emitLog("TFTP WRQ hot-updated -> writable")
		} else {
			s.emitLog("TFTP WRQ hot-updated -> read-only")
		}
	}
}

// AllowWrite reports whether TFTP WRQ (upload) requests are currently permitted.
func (s *EmbeddedTFTPServer) AllowWrite() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	allow := s.allowPut
	s.mu.RUnlock()
	return allow
}

// SetRootDir hot-switches the directory served by the embedded TFTP server after verifying it exists.
func (s *EmbeddedTFTPServer) SetRootDir(rootDir string) error {
	if s == nil {
		return errors.New("nil tftp server")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return err
	}
	if st, err := os.Stat(absRoot); err != nil || !st.IsDir() {
		return fmt.Errorf("tftp root %q is not a valid directory", absRoot)
	}
	s.mu.Lock()
	changed := s.rootDir != absRoot
	running := s.running
	s.rootDir = absRoot
	s.mu.Unlock()
	if running && changed {
		s.emitLog(fmt.Sprintf("TFTP root hot-switched -> %s", absRoot))
	}
	return nil
}

// Rebind hot-rebinds a running TFTP server to a new UDP `listenAddr` while preserving `rootDir` and `allowPut`.
func (s *EmbeddedTFTPServer) Rebind(listenAddr string) error {
	if s == nil {
		return errors.New("nil tftp server")
	}
	s.mu.RLock()
	running := s.running
	curAddr := s.listen
	root := s.rootDir
	allow := s.allowPut
	s.mu.RUnlock()
	if !running {
		return errors.New("tftp server is not running")
	}
	if listenAddr == curAddr {
		return nil
	}
	s.Stop()
	if err := s.Start(listenAddr, root, allow); err != nil {
		_ = s.Start(curAddr, root, allow)
		return err
	}
	return nil
}

func (s *EmbeddedTFTPServer) Start(listenAddr, rootDir string, allowWrite bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return errors.New("tftp server already running")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return err
	}
	if st, err := os.Stat(absRoot); err != nil || !st.IsDir() {
		return fmt.Errorf("tftp root %q is not a valid directory", absRoot)
	}

	readHandler := func(filename string, rf io.ReaderFrom) error {
		s.mu.RLock()
		curRoot := s.rootDir
		s.mu.RUnlock()
		if curRoot == "" {
			curRoot = absRoot
		}
		target, err := safeJoin(curRoot, filename)
		if err != nil {
			return err
		}
		f, err := os.Open(target)
		if err != nil {
			s.emitLog(fmt.Sprintf("TFTP RRQ %s -> ERR %v", filename, err))
			return err
		}
		defer f.Close()
		if fi, sErr := f.Stat(); sErr == nil {
			if ot, ok := rf.(tftp.OutgoingTransfer); ok {
				ot.SetSize(fi.Size())
			}
		}
		n, err := rf.ReadFrom(f)
		s.emitLog(fmt.Sprintf("TFTP RRQ %s -> sent %d bytes", filename, n))
		return err
	}

	writeHandler := func(filename string, wt io.WriterTo) error {
		s.mu.RLock()
		curAllow := s.allowPut
		curRoot := s.rootDir
		s.mu.RUnlock()
		if curRoot == "" {
			curRoot = absRoot
		}
		if !curAllow {
			s.emitLog(fmt.Sprintf("TFTP WRQ %s rejected (read-only mode)", filename))
			return errors.New("tftp server is in read-only mode")
		}
		target, err := safeJoin(curRoot, filename)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		f, err := os.Create(target)
		if err != nil {
			return err
		}
		defer f.Close()
		n, err := wt.WriteTo(f)
		s.emitLog(fmt.Sprintf("TFTP WRQ %s <- saved %d bytes", filename, n))
		return err
	}

	srv := tftp.NewServer(readHandler, writeHandler)
	srv.SetTimeout(5 * time.Second)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe(listenAddr)
	}()

	select {
	case bindErr := <-errCh:
		return fmt.Errorf("tftp listen %s: %w", listenAddr, bindErr)
	case <-time.After(60 * time.Millisecond):
	}

	s.srv = srv
	s.listen = listenAddr
	s.rootDir = absRoot
	s.allowPut = allowWrite
	s.running = true
	s.emitLog(fmt.Sprintf("TFTP Server started on %s serving %s", listenAddr, absRoot))
	return nil
}

func (s *EmbeddedTFTPServer) Stop() {
	s.mu.Lock()
	srv := s.srv
	wasRunning := s.running
	s.srv = nil
	s.running = false
	s.mu.Unlock()

	if wasRunning && srv != nil {
		srv.Shutdown()
		s.emitLog("TFTP Server stopped")
	}
}

func (s *EmbeddedTFTPServer) emitLog(msg string) {
	if s.onLog != nil {
		s.onLog(msg)
	}
}

func safeJoin(root, rel string) (string, error) {
	target, err := sysfallback.ConfineLocalPathWithSymlinkCheck(root, rel, false)
	if err != nil {
		return "", errors.New("path traversal denied")
	}
	return target, nil
}

// ============================================================================
// 3. Streaming Session Disk Logger (Per-Line Millisecond Timestamps & Size Rotation)
// ============================================================================

// SessionLogger records terminal or packet streams to disk with optional DLP redaction,
// per-line `[YYYY-MM-DD HH:MM:SS.mmm]` timestamps, and automatic byte-size rotation (`.log.1`, `.log.2`...).
type SessionLogger struct {
	mu             sync.Mutex
	file           *os.File
	path           string
	hexMode        bool
	lineTimestamps bool
	atLineStart    bool
	maxRotateBytes uint64
	maxBackups     int
	rotations      int
	redactor       func([]byte) []byte
	written        uint64 // Bytes in current active file
	totalWritten   uint64 // Cumulative bytes across all rotated files
}

// NewSessionLogger opens a streaming session log file at `path`.
func NewSessionLogger(path string, hexMode bool) (*SessionLogger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	var initSize uint64
	if st, sErr := f.Stat(); sErr == nil && st.Size() > 0 {
		initSize = uint64(st.Size())
	}
	return &SessionLogger{
		file:        f,
		path:        path,
		hexMode:     hexMode,
		atLineStart: true,
		maxBackups:  5,
		written:     initSize,
	}, nil
}

// SetRedactor attaches an optional DLP credential scrubber applied before bytes hit disk.
func (l *SessionLogger) SetRedactor(fn func([]byte) []byte) {
	l.mu.Lock()
	l.redactor = fn
	l.mu.Unlock()
}

// SetLineTimestamps enables or disables `[YYYY-MM-DD HH:MM:SS.mmm] ` injection at the start of every line in plain-stream mode.
func (l *SessionLogger) SetLineTimestamps(enabled bool) {
	l.mu.Lock()
	l.lineTimestamps = enabled
	l.mu.Unlock()
}

// SetMaxRotateBytes configures automatic log file rotation once the active file reaches `maxBytes` (0 disables rotation).
func (l *SessionLogger) SetMaxRotateBytes(maxBytes uint64, maxBackups int) {
	l.mu.Lock()
	l.maxRotateBytes = maxBytes
	if maxBackups > 0 {
		l.maxBackups = maxBackups
	} else if l.maxBackups <= 0 {
		l.maxBackups = 5
	}
	l.mu.Unlock()
}

// Path returns the active `.log` file path.
func (l *SessionLogger) Path() string { return l.path }

// BytesWritten returns cumulative bytes written across the current and any rotated log files.
func (l *SessionLogger) BytesWritten() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.totalWritten + l.written
}

// Rotations returns how many size-triggered file rotations have occurred during this session.
func (l *SessionLogger) Rotations() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rotations
}

// WriteRecord writes `payload` to disk (in hex frame format or plain/timestamped stream format) and rotates if needed.
func (l *SessionLogger) WriteRecord(dir string, ts time.Time, payload []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil || len(payload) == 0 {
		return
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	outBytes := payload
	if l.redactor != nil {
		outBytes = l.redactor(outBytes)
	}

	var formatted []byte
	if l.hexMode {
		formatted = []byte(fmt.Sprintf("[%s] %-3s (%4d B): % X\n", ts.Format("2006-01-02 15:04:05.000000"), dir, len(outBytes), outBytes))
	} else if l.lineTimestamps {
		prefix := []byte("[" + ts.Format("2006-01-02 15:04:05.000") + "] ")
		var buf bytes.Buffer
		buf.Grow(len(outBytes) + len(prefix)*2)
		for _, b := range outBytes {
			if l.atLineStart && b != '\r' {
				buf.Write(prefix)
				l.atLineStart = false
			}
			buf.WriteByte(b)
			if b == '\n' {
				l.atLineStart = true
			}
		}
		formatted = buf.Bytes()
	} else {
		formatted = outBytes
	}

	if l.maxRotateBytes > 0 && l.written > 0 && l.written+uint64(len(formatted)) > l.maxRotateBytes {
		l.rotateLocked()
	}
	if l.file == nil {
		return
	}
	n, _ := l.file.Write(formatted)
	l.written += uint64(n)
}

func (l *SessionLogger) rotateLocked() {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	l.totalWritten += l.written
	l.written = 0

	backups := l.maxBackups
	if backups < 1 {
		backups = 3
	}
	// Shift .log.(N-1) -> .log.N ... .log -> .log.1
	_ = os.Remove(fmt.Sprintf("%s.%d", l.path, backups))
	for idx := backups - 1; idx >= 1; idx-- {
		src := fmt.Sprintf("%s.%d", l.path, idx)
		dst := fmt.Sprintf("%s.%d", l.path, idx+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	_ = os.Rename(l.path, l.path+".1")
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err == nil {
		l.file = f
		l.rotations++
		l.atLineStart = true
	}
}

// Close flushes and closes the active log file.
func (l *SessionLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}
