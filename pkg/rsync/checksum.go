// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file checksum.go
 * @brief Rsync rolling weak checksum (signed-char), MD4/MD5 strong checksum, block signature generator, delta matcher, and AUTHREQD challenge-response.
 * @ingroup rsync
 */
package rsync

import (
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"hash"
	"io"
	"math"
)

const (
	// DefaultBlockSize is the baseline block size for small/medium files.
	DefaultBlockSize = 700
	// MaxBlockSize matches rsync's block size cap for protocol v27.
	MaxBlockSize = 131072
	// DefaultSumLength is the full 16-byte strong checksum length.
	DefaultSumLength = 16
)

// SignExtend converts a byte to signed int32 matching C signed-char rsync protocol <= 27 rolling checksums.
func SignExtend(b byte) int32 {
	return int32(int8(b))
}

// WeakChecksum computes the rsync 32-bit rolling weak checksum over buf using signed-char semantics.
func WeakChecksum(buf []byte) uint32 {
	var s1, s2 uint32
	n := len(buf)
	for i := 0; i < n; i++ {
		v := uint32(SignExtend(buf[i]))
		s1 += v
		s2 += s1
	}
	return (s1 & 0xffff) + (s2 << 16)
}

// WeakChecksumParts returns the (s1, s2) rolling components over buf.
func WeakChecksumParts(buf []byte) (s1, s2 uint32) {
	for i := 0; i < len(buf); i++ {
		v := uint32(SignExtend(buf[i]))
		s1 += v
		s2 += s1
	}
	return s1 & 0xffff, s2 & 0xffff
}

// NewStrongHash returns MD5 (proto >= 30) or MD4 (proto <= 29).
func NewStrongHash(useMD5 bool) hash.Hash {
	if useMD5 {
		return md5.New()
	}
	return NewMD4()
}

// StrongChecksum computes the strong block digest with optional checksum seed prefix.
func StrongChecksum(seed []byte, buf []byte, useMD5 bool, sumLen int) []byte {
	h := NewStrongHash(useMD5)
	if len(seed) > 0 {
		_, _ = h.Write(seed)
	}
	_, _ = h.Write(buf)
	sum := h.Sum(nil)
	if sumLen > 0 && sumLen < len(sum) {
		return sum[:sumLen]
	}
	return sum
}

// ComputeDaemonAuthResponse computes the unpadded base64 response to @RSYNCD: AUTHREQD <challenge>.
func ComputeDaemonAuthResponse(password, challenge string, useMD5 bool) string {
	h := NewStrongHash(useMD5)
	_, _ = h.Write([]byte(password))
	_, _ = h.Write([]byte(challenge))
	return base64.RawStdEncoding.EncodeToString(h.Sum(nil))
}

// SumHead describes the block-signature header sent by the rsync receiver to the sender.
type SumHead struct {
	Count     int32
	BlockLen  int32
	SumLen    int32
	Remainder int32
}

// BlockSig holds the weak and strong checksums for a single receiver basis block.
type BlockSig struct {
	Index  int32
	Offset int64
	Length int32
	Weak   uint32
	Strong []byte
}

// OptimalBlockSize chooses a practical rsync block size for fileSize.
func OptimalBlockSize(fileSize int64) int32 {
	if fileSize <= DefaultBlockSize*DefaultBlockSize {
		return DefaultBlockSize
	}
	bl := int64(math.Sqrt(float64(fileSize)))
	bl = (bl + 7) &^ 7
	if bl < DefaultBlockSize {
		bl = DefaultBlockSize
	}
	if bl > MaxBlockSize {
		bl = MaxBlockSize
	}
	return int32(bl)
}

// GenerateSignatures reads a basis file and emits its SumHead and BlockSig slice.
func GenerateSignatures(r io.Reader, fileSize int64, seed []byte, useMD5 bool) (SumHead, []BlockSig, error) {
	if fileSize <= 0 {
		return SumHead{SumLen: DefaultSumLength}, nil, nil
	}
	bl := OptimalBlockSize(fileSize)
	rem := int32(fileSize % int64(bl))
	count := int32(fileSize / int64(bl))
	if rem > 0 {
		count++
	}
	head := SumHead{
		Count:     count,
		BlockLen:  bl,
		SumLen:    DefaultSumLength,
		Remainder: rem,
	}
	sigs := make([]BlockSig, 0, count)
	buf := make([]byte, bl)
	var offset int64
	var idx int32
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			chunk := buf[:n]
			sigs = append(sigs, BlockSig{
				Index:  idx,
				Offset: offset,
				Length: int32(n),
				Weak:   WeakChecksum(chunk),
				Strong: StrongChecksum(seed, chunk, useMD5, int(head.SumLen)),
			})
			offset += int64(n)
			idx++
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return SumHead{}, nil, err
		}
	}
	head.Count = int32(len(sigs))
	return head, sigs, nil
}

// DeltaOp represents either literal bytes (BlockIndex < 0) or a reference to basis block BlockIndex.
type DeltaOp struct {
	BlockIndex int32
	Data       []byte
}

// GenerateDelta scans src using a rolling checksum table built from receiver signatures
// and emits compact DeltaOps. Returns the operations and total literal wire bytes emitted.
func GenerateDelta(src io.Reader, head SumHead, sigs []BlockSig, seed []byte, useMD5 bool) ([]DeltaOp, int64, error) {
	data, err := io.ReadAll(src)
	if err != nil {
		return nil, 0, err
	}
	if len(data) == 0 {
		return nil, 0, nil
	}
	if head.Count == 0 || head.BlockLen <= 0 || len(sigs) == 0 {
		cp := make([]byte, len(data))
		copy(cp, data)
		return []DeltaOp{{BlockIndex: -1, Data: cp}}, int64(len(cp)), nil
	}

	bl := int(head.BlockLen)
	sumLen := int(head.SumLen)
	if sumLen <= 0 || sumLen > DefaultSumLength {
		sumLen = DefaultSumLength
	}

	weakMap := make(map[uint32][]BlockSig, len(sigs))
	for _, sig := range sigs {
		weakMap[sig.Weak] = append(weakMap[sig.Weak], sig)
	}

	var ops []DeltaOp
	var litBuf []byte
	var litBytes int64
	flushLit := func() {
		if len(litBuf) > 0 {
			cp := make([]byte, len(litBuf))
			copy(cp, litBuf)
			ops = append(ops, DeltaOp{BlockIndex: -1, Data: cp})
			litBytes += int64(len(cp))
			litBuf = litBuf[:0]
		}
	}

	pos := 0
	n := len(data)
	rollingValid := false
	var s1, s2 uint32

	for pos < n {
		remaining := n - pos
		if remaining < bl {
			// Check trailing remainder block match if exact length matches.
			if cands := weakMap[WeakChecksum(data[pos:])]; len(cands) > 0 {
				strong := StrongChecksum(seed, data[pos:], useMD5, sumLen)
				matched := int32(-1)
				for _, c := range cands {
					if int(c.Length) == remaining && bytesEqual(c.Strong, strong) {
						matched = c.Index
						break
					}
				}
				if matched >= 0 {
					flushLit()
					ops = append(ops, DeltaOp{BlockIndex: matched})
					pos = n
					break
				}
			}
			litBuf = append(litBuf, data[pos:]...)
			break
		}

		if !rollingValid {
			s1, s2 = WeakChecksumParts(data[pos : pos+bl])
			rollingValid = true
		}
		weak := (s1 & 0xffff) + (s2 << 16)
		if cands, ok := weakMap[weak]; ok {
			window := data[pos : pos+bl]
			strong := StrongChecksum(seed, window, useMD5, sumLen)
			matched := int32(-1)
			for _, c := range cands {
				if int(c.Length) == bl && bytesEqual(c.Strong, strong) {
					matched = c.Index
					break
				}
			}
			if matched >= 0 {
				flushLit()
				ops = append(ops, DeltaOp{BlockIndex: matched})
				pos += bl
				rollingValid = false
				continue
			}
		}

		outB := data[pos]
		litBuf = append(litBuf, outB)
		pos++
		if pos+bl <= n {
			inB := data[pos+bl-1]
			outV := uint32(SignExtend(outB))
			inV := uint32(SignExtend(inB))
			s1 = (s1 - outV + inV) & 0xffff
			s2 = (s2 - uint32(bl)*outV + s1) & 0xffff
		} else {
			rollingValid = false
		}
	}
	flushLit()
	return ops, litBytes, nil
}

// ApplyDelta reconstructs the target file into dst using basis for matched blocks.
func ApplyDelta(basis io.ReadSeeker, head SumHead, ops []DeltaOp, dst io.Writer) (int64, error) {
	var written int64
	var blkBuf []byte
	if head.BlockLen > 0 {
		blkBuf = make([]byte, head.BlockLen)
	}
	for _, op := range ops {
		if op.BlockIndex < 0 {
			n, err := dst.Write(op.Data)
			written += int64(n)
			if err != nil {
				return written, err
			}
			continue
		}
		if basis == nil {
			return written, io.ErrUnexpectedEOF
		}
		off := int64(op.BlockIndex) * int64(head.BlockLen)
		if _, err := basis.Seek(off, io.SeekStart); err != nil {
			return written, err
		}
		want := int(head.BlockLen)
		if op.BlockIndex == head.Count-1 && head.Remainder > 0 {
			want = int(head.Remainder)
		}
		n, err := io.ReadFull(basis, blkBuf[:want])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return written, err
		}
		w, wErr := dst.Write(blkBuf[:n])
		written += int64(w)
		if wErr != nil {
			return written, wErr
		}
	}
	return written, nil
}

// WriteDeltaStream serializes DeltaOps into rsync token wire format (int32 length >0 literal, <0 -(idx+1) block match, 0 end).
func WriteDeltaStream(w io.Writer, ops []DeltaOp) error {
	var hdr [4]byte
	for _, op := range ops {
		if op.BlockIndex < 0 {
			if len(op.Data) == 0 {
				continue
			}
			// Chunk literals at 64 KiB so receivers stay bounded.
			for off := 0; off < len(op.Data); off += 65536 {
				end := off + 65536
				if end > len(op.Data) {
					end = len(op.Data)
				}
				binary.LittleEndian.PutUint32(hdr[:], uint32(int32(end-off)))
				if _, err := w.Write(hdr[:]); err != nil {
					return err
				}
				if _, err := w.Write(op.Data[off:end]); err != nil {
					return err
				}
			}
		} else {
			tok := -(op.BlockIndex + 1)
			binary.LittleEndian.PutUint32(hdr[:], uint32(tok))
			if _, err := w.Write(hdr[:]); err != nil {
				return err
			}
		}
	}
	binary.LittleEndian.PutUint32(hdr[:], 0)
	_, err := w.Write(hdr[:])
	return err
}

// ReadDeltaStream reads rsync token wire format back into DeltaOps.
func ReadDeltaStream(r io.Reader) ([]DeltaOp, int64, error) {
	var ops []DeltaOp
	var litBytes int64
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, litBytes, err
		}
		tok := int32(binary.LittleEndian.Uint32(hdr[:]))
		if tok == 0 {
			break
		}
		if tok > 0 {
			if tok > 16*1024*1024 {
				return nil, litBytes, io.ErrShortBuffer
			}
			buf := make([]byte, tok)
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, litBytes, err
			}
			ops = append(ops, DeltaOp{BlockIndex: -1, Data: buf})
			litBytes += int64(tok)
		} else {
			idx := -(tok + 1)
			ops = append(ops, DeltaOp{BlockIndex: idx})
		}
	}
	return ops, litBytes, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
