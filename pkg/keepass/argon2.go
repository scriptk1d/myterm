/**
 * @file argon2.go
 * @brief Pure-Go RFC 9106 Argon2 (Argon2d, Argon2i, Argon2id) key derivation implementation.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keepass

import (
	"encoding/binary"
	"errors"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const (
	argon2d  uint32 = 0
	argon2i  uint32 = 1
	argon2id uint32 = 2

	argon2Version10 uint32 = 0x10
	argon2Version13 uint32 = 0x13

	argon2SyncPoints = 4
	argon2BlockWords = 128 // 1024 bytes / 8 bytes per uint64
)

type argon2Block [argon2BlockWords]uint64

// deriveArgon2Key implements RFC 9106 Argon2 for Argon2d, Argon2i, and Argon2id
// across both version 0x10 and version 0x13, supporting optional secret and associated data.
func deriveArgon2Key(
	mode uint32,
	version uint32,
	password, salt, secret, aad []byte,
	timeCost uint32,
	memoryKiB uint32,
	threads uint8,
	keyLen uint32,
) ([]byte, error) {
	if timeCost == 0 {
		return nil, errors.New("keepass: argon2 time cost must be greater than zero")
	}
	if threads == 0 {
		return nil, errors.New("keepass: argon2 parallelism must be greater than zero")
	}
	if keyLen < 4 {
		return nil, errors.New("keepass: argon2 output key length must be at least 4 bytes")
	}
	if version != argon2Version10 && version != argon2Version13 {
		return nil, errors.New("keepass: unsupported argon2 version")
	}
	if mode != argon2d && mode != argon2i && mode != argon2id {
		return nil, errors.New("keepass: unsupported argon2 mode")
	}
	if memoryKiB > (1<<20) || timeCost == 0 || timeCost > 100 || threads == 0 || threads > 64 {
		return nil, errors.New("keepass: argon2 resource parameters exceed safety bounds")
	}

	// RFC 9106 Section 3.1: adjust memory to be at least 8*p and a multiple of 4*p blocks.
	lanes := uint32(threads)
	minBlocks := uint32(2 * argon2SyncPoints) * lanes
	memBlocks := memoryKiB
	if memBlocks < minBlocks {
		memBlocks = minBlocks
	}
	segLen := memBlocks / (lanes * argon2SyncPoints)
	laneLen := segLen * argon2SyncPoints
	memBlocks = laneLen * lanes

	// RFC 9106 Section 3.2: H0 commits to the requested memory_cost (memoryKiB),
	// whereas block allocation and lane sizing use memBlocks rounded down to a
	// multiple of 4*lanes (at least 8*lanes).
	h0 := argon2InitHash(password, salt, secret, aad, timeCost, memoryKiB, lanes, keyLen, mode, version)
	blocks := make([]argon2Block, memBlocks)
	defer clear(blocks)
	argon2InitBlocks(&h0, blocks, lanes, laneLen)
	clear(h0[:])
	argon2ProcessBlocks(blocks, timeCost, lanes, laneLen, segLen, mode, version)
	return argon2ExtractHash(blocks, lanes, laneLen, keyLen), nil
}

func argon2InitHash(
	password, salt, secret, aad []byte,
	timeCost, memBlocks, lanes, keyLen, mode, version uint32,
) [blake2b.Size + 8]byte {
	h, _ := blake2b.New512(nil)
	var params [24]byte
	binary.LittleEndian.PutUint32(params[0:4], lanes)
	binary.LittleEndian.PutUint32(params[4:8], keyLen)
	binary.LittleEndian.PutUint32(params[8:12], memBlocks)
	binary.LittleEndian.PutUint32(params[12:16], timeCost)
	binary.LittleEndian.PutUint32(params[16:20], version)
	binary.LittleEndian.PutUint32(params[20:24], mode)
	h.Write(params[:])

	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(password)))
	h.Write(lenBuf[:])
	h.Write(password)

	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(salt)))
	h.Write(lenBuf[:])
	h.Write(salt)

	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(secret)))
	h.Write(lenBuf[:])
	h.Write(secret)

	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(aad)))
	h.Write(lenBuf[:])
	h.Write(aad)

	var h0 [blake2b.Size + 8]byte
	h.Sum(h0[:0])
	return h0
}

func argon2InitBlocks(h0 *[blake2b.Size + 8]byte, blocks []argon2Block, lanes, laneLen uint32) {
	var buf [1024]byte
	for lane := uint32(0); lane < lanes; lane++ {
		binary.LittleEndian.PutUint32(h0[blake2b.Size+4:], lane)

		binary.LittleEndian.PutUint32(h0[blake2b.Size:], 0)
		blake2bHashVar(buf[:], h0[:])
		for i := range blocks[lane*laneLen] {
			blocks[lane*laneLen][i] = binary.LittleEndian.Uint64(buf[i*8:])
		}

		binary.LittleEndian.PutUint32(h0[blake2b.Size:], 1)
		blake2bHashVar(buf[:], h0[:])
		for i := range blocks[lane*laneLen+1] {
			blocks[lane*laneLen+1][i] = binary.LittleEndian.Uint64(buf[i*8:])
		}
	}
}

func argon2ProcessBlocks(
	blocks []argon2Block,
	timeCost, lanes, laneLen, segLen uint32,
	mode, version uint32,
) {
	argon2ProcessBlocksWithTime(blocks, timeCost, lanes, laneLen, segLen, mode, version)
}

// argon2ProcessBlocksWithTime runs the full Argon2 filling passes with timeCost passed through.
func argon2ProcessBlocksWithTime(
	blocks []argon2Block,
	timeCost, lanes, laneLen, segLen uint32,
	mode, version uint32,
) {
	for pass := uint32(0); pass < timeCost; pass++ {
		for slice := uint32(0); slice < argon2SyncPoints; slice++ {
			var wg sync.WaitGroup
			for lane := uint32(0); lane < lanes; lane++ {
				wg.Add(1)
				go func(lane uint32) {
					defer wg.Done()
					var addresses, inBlock, zeroBlock argon2Block
					dataIndependent := mode == argon2i || (mode == argon2id && pass == 0 && slice < argon2SyncPoints/2)
					if dataIndependent {
						inBlock[0] = uint64(pass)
						inBlock[1] = uint64(lane)
						inBlock[2] = uint64(slice)
						inBlock[3] = uint64(len(blocks))
						inBlock[4] = uint64(timeCost)
						inBlock[5] = uint64(mode)
					}

					index := uint32(0)
					if pass == 0 && slice == 0 {
						index = 2
						if dataIndependent {
							inBlock[6]++
							argon2Compress(&addresses, &inBlock, &zeroBlock, false)
							argon2Compress(&addresses, &addresses, &zeroBlock, false)
						}
					}

					offset := lane*laneLen + slice*segLen + index
					for index < segLen {
						prevOffset := offset - 1
						if index == 0 && slice == 0 {
							prevOffset = lane*laneLen + laneLen - 1
						}

						var random uint64
						if dataIndependent {
							if index%argon2BlockWords == 0 {
								inBlock[6]++
								argon2Compress(&addresses, &inBlock, &zeroBlock, false)
								argon2Compress(&addresses, &addresses, &zeroBlock, false)
							}
							random = addresses[index%argon2BlockWords]
						} else {
							random = blocks[prevOffset][0]
						}

						refLane := uint32(random>>32) % lanes
						if pass == 0 && slice == 0 {
							refLane = lane
						}
						refIndex := argon2IndexAlpha(uint32(random), lanes, laneLen, segLen, pass, slice, index, refLane == lane)
						refOffset := refLane*laneLen + refIndex

						xorOut := pass > 0 && version == argon2Version13
						argon2Compress(&blocks[offset], &blocks[prevOffset], &blocks[refOffset], xorOut)

						index++
						offset++
					}
				}(lane)
			}
			wg.Wait()
		}
	}
}

func argon2IndexAlpha(
	rand32 uint32,
	lanes, laneLen, segLen, pass, slice, index uint32,
	sameLane bool,
) uint32 {
	var refAreaSize uint32
	if pass == 0 {
		if slice == 0 {
			refAreaSize = index - 1
		} else {
			if sameLane {
				refAreaSize = slice*segLen + index - 1
			} else {
				refAreaSize = slice * segLen
				if index == 0 {
					refAreaSize--
				}
			}
		}
	} else {
		if sameLane {
			refAreaSize = laneLen - segLen + index - 1
		} else {
			refAreaSize = laneLen - segLen
			if index == 0 {
				refAreaSize--
			}
		}
	}

	relPos := uint64(rand32)
	relPos = (relPos * relPos) >> 32
	relPos = uint64(refAreaSize) - 1 - ((uint64(refAreaSize) * relPos) >> 32)

	startPos := uint32(0)
	if pass != 0 && slice != argon2SyncPoints-1 {
		startPos = (slice + 1) * segLen
	}
	return (startPos + uint32(relPos)) % laneLen
}

func argon2ExtractHash(blocks []argon2Block, lanes, laneLen, keyLen uint32) []byte {
	final := blocks[laneLen-1]
	for lane := uint32(1); lane < lanes; lane++ {
		last := &blocks[lane*laneLen+laneLen-1]
		for i := range final {
			final[i] ^= last[i]
		}
	}
	var raw [1024]byte
	for i, w := range final {
		binary.LittleEndian.PutUint64(raw[i*8:], w)
	}
	out := make([]byte, keyLen)
	blake2bHashVar(out, raw[:])
	return out
}

// blake2bHashVar implements the RFC 9106 variable-length hash function H'.
func blake2bHashVar(out, in []byte) {
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(out)))

	if len(out) <= blake2b.Size {
		h, _ := blake2b.New(len(out), nil)
		h.Write(lenBuf[:])
		h.Write(in)
		h.Sum(out[:0])
		return
	}

	var v [blake2b.Size]byte
	h, _ := blake2b.New512(nil)
	h.Write(lenBuf[:])
	h.Write(in)
	h.Sum(v[:0])
	copy(out[:blake2b.Size/2], v[:blake2b.Size/2])

	pos := blake2b.Size / 2
	for len(out)-pos > blake2b.Size {
		v = blake2b.Sum512(v[:])
		copy(out[pos:pos+blake2b.Size/2], v[:blake2b.Size/2])
		pos += blake2b.Size / 2
	}

	rem := len(out) - pos
	hRem, _ := blake2b.New(rem, nil)
	hRem.Write(v[:])
	hRem.Sum(out[pos:pos])
}

func fBlaMka(x, y uint64) uint64 {
	return x + y + 2*(uint64(uint32(x))*uint64(uint32(y)))
}

func rotr64(x uint64, n uint) uint64 {
	return (x >> n) | (x << (64 - n))
}

func blamkaG(v *[16]uint64, a, b, c, d int) {
	v[a] = fBlaMka(v[a], v[b])
	v[d] = rotr64(v[d]^v[a], 32)
	v[c] = fBlaMka(v[c], v[d])
	v[b] = rotr64(v[b]^v[c], 24)
	v[a] = fBlaMka(v[a], v[b])
	v[d] = rotr64(v[d]^v[a], 16)
	v[c] = fBlaMka(v[c], v[d])
	v[b] = rotr64(v[b]^v[c], 63)
}

func blamkaP(s *[16]uint64) {
	blamkaG(s, 0, 4, 8, 12)
	blamkaG(s, 1, 5, 9, 13)
	blamkaG(s, 2, 6, 10, 14)
	blamkaG(s, 3, 7, 11, 15)

	blamkaG(s, 0, 5, 10, 15)
	blamkaG(s, 1, 6, 11, 12)
	blamkaG(s, 2, 7, 8, 13)
	blamkaG(s, 3, 4, 9, 14)
}

func argon2Compress(dst, prev, ref *argon2Block, xorOut bool) {
	var r, z argon2Block
	for i := range r {
		r[i] = prev[i] ^ ref[i]
		z[i] = r[i]
	}

	var s [16]uint64
	// Apply permutation P row-wise (8 groups of 16 uint64 words).
	for i := 0; i < 8; i++ {
		copy(s[:], z[i*16:(i+1)*16])
		blamkaP(&s)
		copy(z[i*16:(i+1)*16], s[:])
	}
	// Apply permutation P column-wise (8 groups of 8x2 uint64 words).
	for i := 0; i < 8; i++ {
		for j := 0; j < 8; j++ {
			s[2*j] = z[16*j+2*i]
			s[2*j+1] = z[16*j+2*i+1]
		}
		blamkaP(&s)
		for j := 0; j < 8; j++ {
			z[16*j+2*i] = s[2*j]
			z[16*j+2*i+1] = s[2*j+1]
		}
	}

	if xorOut {
		for i := range dst {
			dst[i] ^= r[i] ^ z[i]
		}
	} else {
		for i := range dst {
			dst[i] = r[i] ^ z[i]
		}
	}
}
