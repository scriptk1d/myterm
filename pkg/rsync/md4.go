// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file md4.go
 * @brief Pure-Go RFC 1320 MD4 hash implementation (zero external dependencies) for Rsync protocol v27 strong checksums and AUTHREQD challenge-response.
 * @ingroup rsync
 */
package rsync

import (
	"encoding/binary"
	"hash"
)

const (
	md4BlockSize = 64
	md4Size      = 16
	md4Init0     = 0x67452301
	md4Init1     = 0xEFCDAB89
	md4Init2     = 0x98BADCFE
	md4Init3     = 0x10325476
)

type md4Digest struct {
	s   [4]uint32
	x   [md4BlockSize]byte
	nx  int
	len uint64
}

// NewMD4 returns a new hash.Hash computing the RFC 1320 MD4 checksum.
func NewMD4() hash.Hash {
	d := new(md4Digest)
	d.Reset()
	return d
}

// MD4Sum returns the MD4 digest of data.
func MD4Sum(data []byte) [md4Size]byte {
	var d md4Digest
	d.Reset()
	_, _ = d.Write(data)
	var out [md4Size]byte
	d.checkSum(&out)
	return out
}

func (d *md4Digest) Reset() {
	d.s[0] = md4Init0
	d.s[1] = md4Init1
	d.s[2] = md4Init2
	d.s[3] = md4Init3
	d.nx = 0
	d.len = 0
}

func (d *md4Digest) Size() int      { return md4Size }
func (d *md4Digest) BlockSize() int { return md4BlockSize }

func (d *md4Digest) Write(p []byte) (int, error) {
	nn := len(p)
	d.len += uint64(nn)
	if d.nx > 0 {
		n := copy(d.x[d.nx:], p)
		d.nx += n
		if d.nx == md4BlockSize {
			md4Block(d, d.x[:])
			d.nx = 0
		}
		p = p[n:]
	}
	if len(p) >= md4BlockSize {
		n := len(p) &^ (md4BlockSize - 1)
		md4Block(d, p[:n])
		p = p[n:]
	}
	if len(p) > 0 {
		d.nx = copy(d.x[:], p)
	}
	return nn, nil
}

func (d *md4Digest) Sum(in []byte) []byte {
	cp := *d
	var out [md4Size]byte
	cp.checkSum(&out)
	return append(in, out[:]...)
}

func (d *md4Digest) checkSum(out *[md4Size]byte) {
	length := d.len
	var tmp [64]byte
	tmp[0] = 0x80
	if length%64 < 56 {
		_, _ = d.Write(tmp[0 : 56-length%64])
	} else {
		_, _ = d.Write(tmp[0 : 64+56-length%64])
	}
	length <<= 3
	binary.LittleEndian.PutUint64(tmp[0:8], length)
	_, _ = d.Write(tmp[0:8])
	binary.LittleEndian.PutUint32(out[0:4], d.s[0])
	binary.LittleEndian.PutUint32(out[4:8], d.s[1])
	binary.LittleEndian.PutUint32(out[8:12], d.s[2])
	binary.LittleEndian.PutUint32(out[12:16], d.s[3])
}

func md4Block(d *md4Digest, p []byte) {
	a, b, c, dd := d.s[0], d.s[1], d.s[2], d.s[3]
	var x [16]uint32
	for len(p) >= md4BlockSize {
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(p[i*4:])
		}
		aa, bb, cc, ddd := a, b, c, dd

		// Round 1
		s1 := [4]uint32{3, 7, 11, 19}
		for i := 0; i < 16; i++ {
			f := (b & c) | (^b & dd)
			t := a + f + x[i]
			t = (t << s1[i%4]) | (t >> (32 - s1[i%4]))
			a, b, c, dd = dd, t, b, c
		}

		// Round 2
		idx2 := [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
		s2 := [4]uint32{3, 5, 9, 13}
		for i := 0; i < 16; i++ {
			g := (b & c) | (b & dd) | (c & dd)
			t := a + g + x[idx2[i]] + 0x5A827999
			t = (t << s2[i%4]) | (t >> (32 - s2[i%4]))
			a, b, c, dd = dd, t, b, c
		}

		// Round 3
		idx3 := [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		s3 := [4]uint32{3, 9, 11, 15}
		for i := 0; i < 16; i++ {
			h := b ^ c ^ dd
			t := a + h + x[idx3[i]] + 0x6ED9EBA1
			t = (t << s3[i%4]) | (t >> (32 - s3[i%4]))
			a, b, c, dd = dd, t, b, c
		}

		a += aa
		b += bb
		c += cc
		dd += ddd
		p = p[md4BlockSize:]
	}
	d.s[0], d.s[1], d.s[2], d.s[3] = a, b, c, dd
}
