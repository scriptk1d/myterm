/**
 * @file zmodem.go
 * @brief Pure-Go in-band ZMODEM (`rz` / `sz`) file transfer protocol engine supporting ZHEX, ZBIN16, and ZBIN32.
 * @ingroup transfer
 */
package transfer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"myterm/pkg/sysfallback"
)

// ZMODEM wire framing constants (Chuck Forsberg Omen Technology specification).
const (
	zPAD   = '*'  // 0x2A frame pad
	zDLE   = 0x18 // Ctrl-X ZMODEM escape & CAN
	zDLEE  = 0x58 // Escaped ZDLE (zDLE ^ 0x40)
	zBIN   = 'A'  // 16-bit CRC binary header
	zHEX   = 'B'  // 16-bit CRC hex header
	zBIN32 = 'C'  // 32-bit CRC binary header

	// Frame types
	zRQINIT = 0  // Request receive init (remote `sz` -> local desktop)
	zRINIT  = 1  // Receive init (remote `rz` -> local desktop, or local desktop -> remote `sz`)
	zSINIT  = 2  // Send init sequence
	zACK    = 3  // ACK to above
	zFILE   = 4  // File name from sender
	zSKIP   = 5  // Skip this file
	zNAK    = 6  // Last packet was garbled
	zABORT  = 7  // Abort batch transfers
	zFIN    = 8  // Finish session
	zRPOS   = 9  // Resume data trans at this position
	zDATA   = 10 // Data packet(s) follow
	zEOF    = 11 // End of file
	zFERR   = 12 // Fatal read/write error
	zCRC    = 13 // Request for file CRC and response
	zCHALLENGE = 14
	zCOMPL  = 15

	// Data subpacket frame-end markers (escaped via ZDLE)
	zCRCE = 'h' // CRC next, frame ends, header packet follows
	zCRCG = 'i' // CRC next, frame continues nonstop
	zCRCQ = 'j' // CRC next, frame continues, ZACK expected
	zCRCW = 'k' // CRC next, ZACK expected, end of frame
	zRUB0 = 'l' // Translate to rubout 0x7F
	zRUB1 = 'm' // Translate to rubout 0xFF

	// ZRINIT capability flags in ZF0 (hdr[4] / pos byte 3)
	zf0CANFDX  = 0x01 // Rx can send and receive true full duplex
	zf0CANOVIO = 0x02 // Rx can receive data during disk I/O
	zf0CANBRK  = 0x04 // Rx can send a break signal
	zf0CANFC32 = 0x20 // Rx can use 32-bit Frame Check (ZBIN32)
	zf0ESCCTL  = 0x40 // Rx expects ctl chars to be escaped
)

// ZModemUploadFile describes a local file queued for ZMODEM upload (`rz`).
type ZModemUploadFile struct {
	Name    string
	Size    int64
	ModTime time.Time
	Mode    os.FileMode
	Reader  io.ReadSeeker
	Closer  io.Closer
}

// OpenZModemUploadFiles opens one or more local file paths as ZModemUploadFile items.
func OpenZModemUploadFiles(paths []string) ([]ZModemUploadFile, error) {
	out := make([]ZModemUploadFile, 0, len(paths))
	closeAll := func() {
		for _, item := range out {
			if item.Closer != nil {
				_ = item.Closer.Close()
			}
		}
	}
	for _, p := range paths {
		clean := strings.TrimSpace(p)
		if clean == "" {
			continue
		}
		f, err := os.Open(clean)
		if err != nil {
			closeAll()
			return nil, err
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			closeAll()
			return nil, err
		}
		if st.IsDir() {
			_ = f.Close()
			closeAll()
			return nil, fmt.Errorf("zmodem: %q is a directory (select regular files)", clean)
		}
		out = append(out, ZModemUploadFile{
			Name:    filepath.Base(clean),
			Size:    st.Size(),
			ModTime: st.ModTime(),
			Mode:    st.Mode(),
			Reader:  f,
			Closer:  f,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("zmodem: no files selected")
	}
	return out, nil
}

// AbortZModem sends the standard ZMODEM abort sequence (8x CAN + 8x BS + NULs)
// so a waiting remote `rz` or `sz` process terminates cleanly back to the shell prompt.
func AbortZModem(w io.Writer) error {
	seq := []byte{
		zDLE, zDLE, zDLE, zDLE, zDLE, zDLE, zDLE, zDLE,
		0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08,
		0x00,
	}
	_, err := w.Write(seq)
	return err
}

// ScanZModemTrigger scans a stream chunk (plus up to 5 trailing bytes from the previous chunk)
// for a ZMODEM ZRQINIT ("**\x18B00", remote `sz`) or ZRINIT ("**\x18B01", remote `rz`) trigger.
// Returns (direction "download"|"upload", startOffsetInCombined, zrinitZF0Flags).
func ScanZModemTrigger(combined []byte) (dir string, idx int) {
	if i := bytes.Index(combined, []byte("**\x18B00")); i >= 0 {
		return "download", i
	}
	if i := bytes.Index(combined, []byte("**\x18B01")); i >= 0 {
		return "upload", i
	}
	return "", -1
}

type zHeader struct {
	ftype byte
	p     [4]byte // ZP0..ZP3 (little-endian position) or ZF3..ZF0 (flags: p[3] == ZF0)
	is32  bool
}

func (h zHeader) offset() uint32 {
	return binary.LittleEndian.Uint32(h.p[:])
}

func zHeaderWithOffset(ftype byte, pos uint32) zHeader {
	var h zHeader
	h.ftype = ftype
	binary.LittleEndian.PutUint32(h.p[:], pos)
	return h
}

func zHeaderWithFlags(ftype, zf3, zf2, zf1, zf0 byte) zHeader {
	return zHeader{
		ftype: ftype,
		p:     [4]byte{zf3, zf2, zf1, zf0},
	}
}

// ReceiveZModem receives one or more files transmitted by a remote `sz` sender into destDir.
func ReceiveZModem(
	ctx context.Context,
	rw io.ReadWriter,
	destDir string,
	overwrite bool,
	onProgress ProgressFunc,
) ([]string, error) {
	if strings.TrimSpace(destDir) == "" {
		destDir = os.TempDir()
	}
	if err := os.MkdirAll(destDir, 0755); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(&ctxReader{ctx: ctx, r: rw}, 16384)
	report := func(done, total int64, blk int, msg string) {
		if onProgress != nil {
			onProgress(done, total, blk, msg)
		}
	}

	sendZRINIT := func() error {
		// Advertise full-duplex, overlap I/O, and 32-bit CRC support
		hdr := zHeaderWithFlags(zRINIT, 0, 0, 0, zf0CANFDX|zf0CANOVIO|zf0CANFC32)
		return writeZHexHeader(rw, hdr)
	}

	report(0, 0, 0, "ZMODEM: Sending ZRINIT handshake…")
	if err := sendZRINIT(); err != nil {
		return nil, err
	}
	awaitingFirstFile := true

	var savedPaths []string
	var curFile *os.File
	var curPath string
	var curName string
	var curTotal int64
	var curWritten int64
	var blockSeq int

	closeCurFile := func() {
		if curFile != nil {
			_ = curFile.Close()
			curFile = nil
		}
	}
	defer closeCurFile()

	for {
		select {
		case <-ctx.Done():
			_ = AbortZModem(rw)
			return savedPaths, ctx.Err()
		default:
		}

		hdr, err := readZHeader(br)
		if err != nil {
			return savedPaths, fmt.Errorf("zmodem rx header: %w", err)
		}

		switch hdr.ftype {
		case zRQINIT:
			if !awaitingFirstFile {
				if err := sendZRINIT(); err != nil {
					return savedPaths, err
				}
			}

		case zSINIT:
			// Consume attention string subpacket and reply ZACK
			_, frameEnd, err := readZDataSubpacket(br, hdr.is32)
			if err != nil {
				return savedPaths, err
			}
			if frameEnd == zCRCW || frameEnd == zCRCQ || frameEnd == zCRCE {
				if err := writeZHexHeader(rw, zHeaderWithOffset(zACK, 0)); err != nil {
					return savedPaths, err
				}
			}

		case zFILE:
			awaitingFirstFile = false
			if curFile != nil {
				closeCurFile()
				if curWritten == 0 && curPath != "" {
					_ = os.Remove(curPath)
				}
			}
			meta, _, err := readZDataSubpacket(br, hdr.is32)
			if err != nil {
				_ = writeZHexHeader(rw, zHeaderWithOffset(zNAK, 0))
				continue
			}
			fname, fsize := parseZFileMeta(meta)
			if fname == "" {
				fname = fmt.Sprintf("zmodem_%d.bin", time.Now().Unix())
			}
			targetPath, pErr := resolveSafeDestPath(destDir, fname, overwrite)
			if pErr != nil {
				_ = writeZHexHeader(rw, zHeaderWithOffset(zSKIP, 0))
				return savedPaths, pErr
			}
			openFlags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
			if !overwrite {
				openFlags = os.O_CREATE | os.O_EXCL | os.O_WRONLY
			}
			f, oErr := os.OpenFile(targetPath, openFlags, 0600)
			if oErr != nil {
				_ = writeZHexHeader(rw, zHeaderWithOffset(zSKIP, 0))
				return savedPaths, fmt.Errorf("zmodem create %s: %w", targetPath, oErr)
			}
			curFile = f
			curPath = targetPath
			curName = filepath.Base(targetPath)
			curTotal = fsize
			curWritten = 0
			blockSeq = 0
			report(0, curTotal, 0, "ZMODEM ↓ "+curName)
			if err := writeZHexHeader(rw, zHeaderWithOffset(zRPOS, 0)); err != nil {
				return savedPaths, err
			}

		case zDATA:
			if curFile == nil {
				_ = writeZHexHeader(rw, zHeaderWithOffset(zSKIP, 0))
				continue
			}
			pos := int64(hdr.offset())
			if pos != curWritten {
				if _, sErr := curFile.Seek(pos, io.SeekStart); sErr == nil {
					curWritten = pos
				} else {
					_ = writeZHexHeader(rw, zHeaderWithOffset(zRPOS, uint32(curWritten)))
					continue
				}
			}
			for {
				chunk, frameEnd, sErr := readZDataSubpacket(br, hdr.is32)
				if sErr != nil {
					// Request retransmission from last good offset!
					_ = writeZHexHeader(rw, zHeaderWithOffset(zRPOS, uint32(curWritten)))
					break
				}
				if len(chunk) > 0 {
					n, wErr := curFile.Write(chunk)
					curWritten += int64(n)
					if wErr != nil {
						_ = AbortZModem(rw)
						return savedPaths, wErr
					}
					blockSeq++
					report(curWritten, curTotal, blockSeq, "ZMODEM ↓ "+curName)
				}
				if frameEnd == zCRCW || frameEnd == zCRCQ {
					if err := writeZHexHeader(rw, zHeaderWithOffset(zACK, uint32(curWritten))); err != nil {
						return savedPaths, err
					}
				}
				if frameEnd == zCRCE || frameEnd == zCRCW {
					break
				}
			}

		case zEOF:
			eofPos := int64(hdr.offset())
			if curFile != nil && eofPos == curWritten {
				closeCurFile()
				savedPaths = append(savedPaths, curPath)
				report(curWritten, maxInt64(curTotal, curWritten), blockSeq, "ZMODEM ↓ "+curName+" (OK)")
				curPath = ""
				if err := sendZRINIT(); err != nil {
					return savedPaths, err
				}
			} else if curFile != nil {
				_ = writeZHexHeader(rw, zHeaderWithOffset(zRPOS, uint32(curWritten)))
			} else {
				_ = sendZRINIT()
			}

		case zFIN:
			closeCurFile()
			_ = writeZHexHeader(rw, zHeaderWithOffset(zFIN, 0))
			if br.Buffered() >= 2 {
				if peek, pErr := br.Peek(2); pErr == nil && string(peek) == "OO" {
					_, _ = br.Discard(2)
				}
			}
			return savedPaths, nil

		case zABORT, zFERR:
			closeCurFile()
			return savedPaths, errors.New("zmodem: transfer aborted by remote sender")
		}
	}
}

// SendZModem transmits one or more files to a remote `rz` receiver.
// If peerSentZRINIT is true, initialZRINITZF0 holds the remote receiver's already-received ZF0 flags;
// otherwise SendZModem initiates with ZRQINIT and waits for ZRINIT.
func SendZModem(
	ctx context.Context,
	rw io.ReadWriter,
	files []ZModemUploadFile,
	peerSentZRINIT bool,
	initialZRINITZF0 byte,
	onProgress ProgressFunc,
) error {
	if len(files) == 0 {
		return errors.New("zmodem: no upload files provided")
	}
	defer func() {
		for _, f := range files {
			if f.Closer != nil {
				_ = f.Closer.Close()
			}
		}
	}()

	br := bufio.NewReaderSize(&ctxReader{ctx: ctx, r: rw}, 16384)
	report := func(done, total int64, blk int, msg string) {
		if onProgress != nil {
			onProgress(done, total, blk, msg)
		}
	}

	useCRC32 := (initialZRINITZF0 & zf0CANFC32) != 0

	awaitZRINIT := func() error {
		for {
			hdr, err := readZHeader(br)
			if err != nil {
				return fmt.Errorf("zmodem tx await ZRINIT: %w", err)
			}
			switch hdr.ftype {
			case zRINIT:
				useCRC32 = (hdr.p[3] & zf0CANFC32) != 0
				return nil
			case zCHALLENGE:
				_ = writeZHexHeader(rw, zHeaderWithOffset(zACK, hdr.offset()))
			case zRQINIT:
				continue
			case zABORT, zFERR, zFIN:
				return errors.New("zmodem: receiver declined or aborted handshake")
			}
		}
	}

	if !peerSentZRINIT {
		report(0, files[0].Size, 0, "ZMODEM: Sending ZRQINIT handshake…")
		if err := writeZHexHeader(rw, zHeaderWithOffset(zRQINIT, 0)); err != nil {
			return err
		}
		if err := awaitZRINIT(); err != nil {
			return err
		}
	}

	const subpacketChunk = 4096

	for fileIdx := range files {
		uf := files[fileIdx]
		cleanName := filepath.Base(uf.Name)
		if cleanName == "" || cleanName == "." || cleanName == "/" {
			cleanName = fmt.Sprintf("upload_%d.bin", fileIdx+1)
		}
		mtimeOct := strconv.FormatInt(uf.ModTime.Unix(), 8)
		if uf.ModTime.IsZero() {
			mtimeOct = "0"
		}
		modeOct := fmt.Sprintf("100%03o", uf.Mode.Perm())
		if uf.Mode == 0 {
			modeOct = "100644"
		}
		filesLeft := len(files) - fileIdx
		var bytesLeft int64
		for j := fileIdx; j < len(files); j++ {
			bytesLeft += files[j].Size
		}
		meta := fmt.Sprintf("%s\x00%d %s %s 0 %d %d\x00", cleanName, uf.Size, mtimeOct, modeOct, filesLeft, bytesLeft)

		report(0, uf.Size, 0, "ZMODEM ↑ "+cleanName)
		if err := writeZBinHeader(rw, zHeaderWithFlags(zFILE, 0, 0, 0, 0), useCRC32); err != nil {
			return err
		}
		if err := writeZDataSubpacket(rw, []byte(meta), zCRCW, useCRC32); err != nil {
			return err
		}

		// Wait for ZRPOS or ZSKIP
		var offset int64
		skipped := false
		for {
			hdr, err := readZHeader(br)
			if err != nil {
				return fmt.Errorf("zmodem await ZRPOS: %w", err)
			}
			if hdr.ftype == zSKIP {
				skipped = true
				break
			}
			if hdr.ftype == zRPOS {
				offset = int64(hdr.offset())
				break
			}
			if hdr.ftype == zRINIT {
				// Receiver wants ZFILE repeated
				useCRC32 = (hdr.p[3] & zf0CANFC32) != 0
				if err := writeZBinHeader(rw, zHeaderWithFlags(zFILE, 0, 0, 0, 0), useCRC32); err != nil {
					return err
				}
				if err := writeZDataSubpacket(rw, []byte(meta), zCRCW, useCRC32); err != nil {
					return err
				}
				continue
			}
			if hdr.ftype == zABORT || hdr.ftype == zFERR {
				return errors.New("zmodem: receiver aborted transfer")
			}
		}
		if skipped {
			report(uf.Size, uf.Size, 0, "ZMODEM ↑ "+cleanName+" (skipped)")
			continue
		}

		if _, err := uf.Reader.Seek(offset, io.SeekStart); err != nil {
			return err
		}
		if err := writeZBinHeader(rw, zHeaderWithOffset(zDATA, uint32(offset)), useCRC32); err != nil {
			return err
		}

		buf := make([]byte, subpacketChunk)
		blockNum := 0
		if uf.Size == 0 || offset >= uf.Size {
			// 0-byte file: send single empty ZCRCE subpacket
			if err := writeZDataSubpacket(rw, nil, zCRCE, useCRC32); err != nil {
				return err
			}
		} else {
			for offset < uf.Size {
				select {
				case <-ctx.Done():
					_ = AbortZModem(rw)
					return ctx.Err()
				default:
				}

				n, rErr := uf.Reader.Read(buf)
				if n > 0 {
					offset += int64(n)
					blockNum++
					endType := byte(zCRCG)
					if offset >= uf.Size || errors.Is(rErr, io.EOF) {
						endType = zCRCE
					}
					if err := writeZDataSubpacket(rw, buf[:n], endType, useCRC32); err != nil {
						return err
					}
					report(offset, uf.Size, blockNum, "ZMODEM ↑ "+cleanName)
					if endType == zCRCE {
						break
					}
				}
				if rErr != nil {
					if errors.Is(rErr, io.EOF) {
						break
					}
					return rErr
				}
			}
		}

		// Send ZEOF and wait for ZRINIT confirming file acceptance (or ZRPOS retry!)
		for {
			if err := writeZBinHeader(rw, zHeaderWithOffset(zEOF, uint32(offset)), useCRC32); err != nil {
				return err
			}
			hdr, err := readZHeader(br)
			if err != nil {
				return fmt.Errorf("zmodem await post-ZEOF ZRINIT: %w", err)
			}
			if hdr.ftype == zRINIT {
				useCRC32 = (hdr.p[3] & zf0CANFC32) != 0
				report(uf.Size, uf.Size, blockNum, "ZMODEM ↑ "+cleanName+" (OK)")
				break
			}
			if hdr.ftype == zRPOS {
				// Receiver detected error and requested rewind
				rewindPos := int64(hdr.offset())
				if _, sErr := uf.Reader.Seek(rewindPos, io.SeekStart); sErr != nil {
					return sErr
				}
				offset = rewindPos
				if err := writeZBinHeader(rw, zHeaderWithOffset(zDATA, uint32(offset)), useCRC32); err != nil {
					return err
				}
				for offset < uf.Size {
					n, rErr := uf.Reader.Read(buf)
					if n > 0 {
						offset += int64(n)
						endType := byte(zCRCG)
						if offset >= uf.Size || errors.Is(rErr, io.EOF) {
							endType = zCRCE
						}
						if err := writeZDataSubpacket(rw, buf[:n], endType, useCRC32); err != nil {
							return err
						}
						if endType == zCRCE {
							break
						}
					}
					if rErr != nil {
						break
					}
				}
				continue
			}
			if hdr.ftype == zABORT || hdr.ftype == zFERR {
				return errors.New("zmodem: receiver rejected EOF")
			}
		}
	}

	// Finish session with ZFIN -> ZFIN -> "OO"
	if err := writeZHexHeader(rw, zHeaderWithOffset(zFIN, 0)); err != nil {
		return err
	}
	for {
		hdr, err := readZHeader(br)
		if err != nil {
			break
		}
		if hdr.ftype == zFIN {
			_, _ = rw.Write([]byte("OO"))
			break
		}
	}
	return nil
}

// --- Low-level ZMODEM Framing, ZDLE Escaping & CRC-16 / CRC-32 Helpers ---

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (cr *ctxReader) Read(p []byte) (int, error) {
	select {
	case <-cr.ctx.Done():
		return 0, cr.ctx.Err()
	default:
		return cr.r.Read(p)
	}
}

func writeZHexHeader(w io.Writer, h zHeader) error {
	var raw [5]byte
	raw[0] = h.ftype
	copy(raw[1:5], h.p[:])
	crc := calcZCRC16(raw[:], 0, true)

	var out [24]byte
	out[0] = zPAD
	out[1] = zPAD
	out[2] = zDLE
	out[3] = zHEX
	pos := 4
	for _, b := range raw {
		putLowerHex(out[pos:pos+2], b)
		pos += 2
	}
	putLowerHex(out[pos:pos+2], byte(crc>>8))
	pos += 2
	putLowerHex(out[pos:pos+2], byte(crc))
	pos += 2
	out[pos] = '\r'
	pos++
	out[pos] = 0x8a // LF with high bit per ZMODEM spec
	pos++
	if h.ftype != zFIN && h.ftype != zACK {
		out[pos] = 0x11 // XON
		pos++
	}
	_, err := w.Write(out[:pos])
	return err
}

func writeZBinHeader(w io.Writer, h zHeader, crc32Mode bool) error {
	var buf bytes.Buffer
	buf.Grow(24)
	buf.WriteByte(zPAD)
	buf.WriteByte(zDLE)
	if crc32Mode {
		buf.WriteByte(zBIN32)
	} else {
		buf.WriteByte(zBIN)
	}

	var raw [5]byte
	raw[0] = h.ftype
	copy(raw[1:5], h.p[:])
	for _, b := range raw {
		writeZDLEByte(&buf, b)
	}

	if crc32Mode {
		c32 := crc32.ChecksumIEEE(raw[:])
		var cb [4]byte
		binary.LittleEndian.PutUint32(cb[:], c32)
		for _, b := range cb {
			writeZDLEByte(&buf, b)
		}
	} else {
		c16 := calcZCRC16(raw[:], 0, true)
		writeZDLEByte(&buf, byte(c16>>8))
		writeZDLEByte(&buf, byte(c16))
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func writeZDataSubpacket(w io.Writer, payload []byte, frameEnd byte, crc32Mode bool) error {
	var buf bytes.Buffer
	buf.Grow(len(payload) + len(payload)/16 + 12)
	for _, b := range payload {
		writeZDLEByte(&buf, b)
	}
	buf.WriteByte(zDLE)
	buf.WriteByte(frameEnd)

	if crc32Mode {
		h := crc32.NewIEEE()
		_, _ = h.Write(payload)
		_, _ = h.Write([]byte{frameEnd})
		c32 := h.Sum32()
		var cb [4]byte
		binary.LittleEndian.PutUint32(cb[:], c32)
		for _, b := range cb {
			writeZDLEByte(&buf, b)
		}
	} else {
		c16 := calcZCRC16(payload, frameEnd, true)
		writeZDLEByte(&buf, byte(c16>>8))
		writeZDLEByte(&buf, byte(c16))
	}
	if frameEnd == zCRCW {
		buf.WriteByte(0x11) // XON
	}
	_, err := w.Write(buf.Bytes())
	return err
}

func writeZDLEByte(buf *bytes.Buffer, b byte) {
	switch b {
	case zDLE, 0x10, 0x11, 0x13, 0x90, 0x91, 0x93, 0x0d, 0x8d:
		buf.WriteByte(zDLE)
		buf.WriteByte(b ^ 0x40)
	case 0x7f:
		buf.WriteByte(zDLE)
		buf.WriteByte(zRUB0)
	case 0xff:
		buf.WriteByte(zDLE)
		buf.WriteByte(zRUB1)
	default:
		buf.WriteByte(b)
	}
}

func readZHeader(br *bufio.Reader) (zHeader, error) {
	var canCount int
	for {
		b, err := br.ReadByte()
		if err != nil {
			return zHeader{}, err
		}
		if b == zDLE {
			canCount++
			if canCount >= 5 {
				return zHeader{}, errors.New("zmodem: cancelled by peer (CANx5)")
			}
			continue
		}
		if b != zPAD {
			canCount = 0
			continue
		}
		// Consume additional ZPAD '*'
		for {
			b, err = br.ReadByte()
			if err != nil {
				return zHeader{}, err
			}
			if b != zPAD {
				break
			}
		}
		if b != zDLE {
			canCount = 0
			continue
		}
		fmtByte, err := br.ReadByte()
		if err != nil {
			return zHeader{}, err
		}
		switch fmtByte {
		case zHEX:
			var hexRaw [14]byte
			if _, err := io.ReadFull(br, hexRaw[:]); err != nil {
				return zHeader{}, err
			}
			var decoded [7]byte
			for i := 0; i < 7; i++ {
				v, ok := parseHexPair(hexRaw[i*2], hexRaw[i*2+1])
				if !ok {
					return zHeader{}, errors.New("zmodem: invalid hex header")
				}
				decoded[i] = v
			}
			wantCRC := calcZCRC16(decoded[:5], 0, true)
			gotCRC := binary.BigEndian.Uint16(decoded[5:7])
			if wantCRC != gotCRC {
				return zHeader{}, fmt.Errorf("zmodem: hex header CRC mismatch (%04x != %04x)", gotCRC, wantCRC)
			}
			// Drain trailing CR / LF / XON bytes cleanly if buffered or immediate
			drainZHexTrailer(br)
			var h zHeader
			h.ftype = decoded[0]
			copy(h.p[:], decoded[1:5])
			return h, nil

		case zBIN:
			var decoded [7]byte
			for i := 0; i < 7; i++ {
				v, err := readZDLEByte(br)
				if err != nil {
					return zHeader{}, err
				}
				decoded[i] = v
			}
			wantCRC := calcZCRC16(decoded[:5], 0, true)
			gotCRC := binary.BigEndian.Uint16(decoded[5:7])
			if wantCRC != gotCRC {
				return zHeader{}, fmt.Errorf("zmodem: zbin16 header CRC mismatch (%04x != %04x)", gotCRC, wantCRC)
			}
			var h zHeader
			h.ftype = decoded[0]
			copy(h.p[:], decoded[1:5])
			return h, nil

		case zBIN32:
			var decoded [9]byte
			for i := 0; i < 9; i++ {
				v, err := readZDLEByte(br)
				if err != nil {
					return zHeader{}, err
				}
				decoded[i] = v
			}
			wantCRC := crc32.ChecksumIEEE(decoded[:5])
			gotCRC := binary.LittleEndian.Uint32(decoded[5:9])
			if wantCRC != gotCRC {
				return zHeader{}, fmt.Errorf("zmodem: zbin32 header CRC mismatch (%08x != %08x)", gotCRC, wantCRC)
			}
			var h zHeader
			h.ftype = decoded[0]
			copy(h.p[:], decoded[1:5])
			h.is32 = true
			return h, nil
		default:
			canCount = 0
		}
	}
}

func drainZHexTrailer(br *bufio.Reader) {
	// ZHEX header ends with CR + LF (0x0a or 0x8a) and optional XON (0x11)
	b1, err := br.ReadByte()
	if err != nil {
		return
	}
	if b1 == '\r' || b1 == 0x8d {
		if b2, err2 := br.ReadByte(); err2 == nil {
			if (b2&0x7f) != '\n' && b2 != 0x11 {
				_ = br.UnreadByte()
				return
			}
		}
	} else if (b1 & 0x7f) != '\n' {
		_ = br.UnreadByte()
		return
	}
	if br.Buffered() > 0 {
		if peek, pErr := br.Peek(1); pErr == nil && len(peek) == 1 && peek[0] == 0x11 {
			_, _ = br.ReadByte()
		}
	}
}

func readZDataSubpacket(br *bufio.Reader, crc32Mode bool) ([]byte, byte, error) {
	var data []byte
	var frameEnd byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return nil, 0, err
		}
		if b == 0x11 || b == 0x13 || b == 0x91 || b == 0x93 {
			// Ignore unescaped XON/XOFF flow control bytes per ZMODEM spec
			continue
		}
		if b != zDLE {
			data = append(data, b)
			if len(data) > 65536 {
				return nil, 0, errors.New("zmodem: subpacket exceeded 64KB limit")
			}
			continue
		}
		esc, err := br.ReadByte()
		if err != nil {
			return nil, 0, err
		}
		if esc == zDLE {
			// Check for 5 consecutive CAN abort
			canRun := 2
			for canRun < 5 {
				nb, nErr := br.ReadByte()
				if nErr != nil {
					return nil, 0, nErr
				}
				if nb != zDLE {
					break
				}
				canRun++
			}
			return nil, 0, errors.New("zmodem: peer cancelled mid-subpacket")
		}
		switch esc {
		case zCRCE, zCRCG, zCRCQ, zCRCW:
			frameEnd = esc
		case zRUB0:
			data = append(data, 0x7f)
		case zRUB1:
			data = append(data, 0xff)
		default:
			if (esc & 0x60) == 0x40 {
				data = append(data, esc^0x40)
			} else {
				data = append(data, esc)
			}
		}
		if frameEnd != 0 {
			break
		}
	}

	if crc32Mode {
		var cb [4]byte
		for i := 0; i < 4; i++ {
			v, err := readZDLEByte(br)
			if err != nil {
				return nil, 0, err
			}
			cb[i] = v
		}
		h := crc32.NewIEEE()
		_, _ = h.Write(data)
		_, _ = h.Write([]byte{frameEnd})
		want := h.Sum32()
		got := binary.LittleEndian.Uint32(cb[:])
		if want != got {
			return nil, frameEnd, fmt.Errorf("zmodem: subpacket CRC32 mismatch (%08x != %08x)", got, want)
		}
	} else {
		hi, err := readZDLEByte(br)
		if err != nil {
			return nil, 0, err
		}
		lo, err := readZDLEByte(br)
		if err != nil {
			return nil, 0, err
		}
		want := calcZCRC16(data, frameEnd, true)
		got := (uint16(hi) << 8) | uint16(lo)
		if want != got {
			return nil, frameEnd, fmt.Errorf("zmodem: subpacket CRC16 mismatch (%04x != %04x)", got, want)
		}
	}
	if frameEnd == zCRCW && br.Buffered() > 0 {
		if peek, pErr := br.Peek(1); pErr == nil && len(peek) == 1 && peek[0] == 0x11 {
			_, _ = br.ReadByte()
		}
	}
	return data, frameEnd, nil
}

func readZDLEByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b == 0x11 || b == 0x13 || b == 0x91 || b == 0x93 {
			continue
		}
		if b != zDLE {
			return b, nil
		}
		esc, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		switch esc {
		case zRUB0:
			return 0x7f, nil
		case zRUB1:
			return 0xff, nil
		case zDLE:
			return 0, errors.New("zmodem: unexpected CAN in escaped byte")
		default:
			if (esc & 0x60) == 0x40 {
				return esc ^ 0x40, nil
			}
			return esc, nil
		}
	}
}

func calcZCRC16(data []byte, extra byte, withZeroAugment bool) uint16 {
	var crc uint16
	feed := func(b byte) {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	for _, b := range data {
		feed(b)
	}
	if extra != 0 {
		feed(extra)
	}
	_ = withZeroAugment
	return crc
}

func putLowerHex(dst []byte, v byte) {
	const digits = "0123456789abcdef"
	dst[0] = digits[v>>4]
	dst[1] = digits[v&0x0f]
}

func parseHexPair(hi, lo byte) (byte, bool) {
	h, ok1 := hexNibble(hi)
	l, ok2 := hexNibble(lo)
	if !ok1 || !ok2 {
		return 0, false
	}
	return (h << 4) | l, true
}

func hexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func parseZFileMeta(meta []byte) (filename string, size int64) {
	nul := bytes.IndexByte(meta, 0)
	if nul < 0 {
		return filepath.Base(strings.TrimSpace(string(meta))), 0
	}
	rawName := strings.ReplaceAll(string(meta[:nul]), "\\", "/")
	filename = filepath.Base(strings.TrimSpace(rawName))
	rest := strings.TrimRight(string(meta[nul+1:]), "\x00 ")
	fields := strings.Fields(rest)
	if len(fields) > 0 {
		if sz, err := strconv.ParseInt(fields[0], 10, 64); err == nil && sz >= 0 {
			size = sz
		}
	}
	return filename, size
}

func resolveSafeDestPath(destDir, baseName string, overwrite bool) (string, error) {
	fallback := fmt.Sprintf("zmodem_%d.bin", time.Now().UnixNano())
	clean := sysfallback.CoerceSafeSingleFileName(baseName, fallback)
	candidate, cErr := sysfallback.ConfineLocalPathWithSymlinkCheck(destDir, clean, false)
	if cErr != nil {
		candidate, cErr = sysfallback.ConfineLocalPathWithSymlinkCheck(destDir, fallback, false)
		if cErr != nil {
			return "", fmt.Errorf("zmodem: unsafe destination path in %q: %w", destDir, cErr)
		}
	}
	if overwrite {
		if st, lErr := os.Lstat(candidate); lErr == nil && st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("zmodem: refusing to overwrite symlink %q", candidate)
		}
		return candidate, nil
	}
	if _, err := os.Lstat(candidate); os.IsNotExist(err) {
		return candidate, nil
	}
	ext := filepath.Ext(clean)
	stem := strings.TrimSuffix(clean, ext)
	for i := 1; i < 1000; i++ {
		altName := fmt.Sprintf("%s (%d)%s", stem, i, ext)
		alt, aErr := sysfallback.ConfineLocalPathWithSymlinkCheck(destDir, altName, false)
		if aErr != nil {
			continue
		}
		if _, err := os.Lstat(alt); os.IsNotExist(err) {
			return alt, nil
		}
	}
	return "", fmt.Errorf("zmodem: refusing to overwrite %q after exhausting 999 duplicate suffixes", candidate)
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
