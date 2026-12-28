/**
 * @file stream.go
 * @brief Outer cipher encryption/decryption, HMAC/hashed block streams, and inner protected stream XOR.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keepass

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/salsa20/salsa"
	"golang.org/x/crypto/twofish"
)

// Official KDBX outer cipher UUIDs.
var (
	CipherUUIDAES256   = UUID{0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc, 0x5a, 0xff}
	CipherUUIDChaCha20 = UUID{0xd6, 0x03, 0x8a, 0x2b, 0x8b, 0x6f, 0x4c, 0xb5, 0xa5, 0x24, 0x33, 0x9a, 0x31, 0xdb, 0xb5, 0x9a}
	CipherUUIDTwofish  = UUID{0xad, 0x68, 0xf2, 0x9f, 0x57, 0x6f, 0x4b, 0xb9, 0xa3, 0x6a, 0xd4, 0x7a, 0xf9, 0x65, 0x34, 0x6c}
)

// Inner protected stream cipher IDs.
const (
	InnerStreamNone     uint32 = 0
	InnerStreamSalsa20  uint32 = 2
	InnerStreamChaCha20 uint32 = 3
)

const (
	hmacBlockSizeDefault = 1024 * 1024 // 1 MiB
	maxBlockSize         = 64 * 1024 * 1024
)

var salsa20Nonce = [8]byte{0xe8, 0x30, 0x09, 0x4b, 0x97, 0x20, 0x5d, 0x2a}

func hmacKeyForIndex(baseKey [64]byte, index uint64) [64]byte {
	var idxBuf [8]byte
	binary.LittleEndian.PutUint64(idxBuf[:], index)
	h := sha512.New()
	h.Write(idxBuf[:])
	h.Write(baseKey[:])
	var out [64]byte
	h.Sum(out[:0])
	return out
}

func computeHeaderHMAC(baseKey [64]byte, rawHeader []byte) [32]byte {
	key := hmacKeyForIndex(baseKey, 0xFFFFFFFFFFFFFFFF)
	mac := hmac.New(sha256.New, key[:])
	mac.Write(rawHeader)
	var out [32]byte
	mac.Sum(out[:0])
	return out
}

func computeBlockHMAC(baseKey [64]byte, index uint64, blockData []byte) [32]byte {
	key := hmacKeyForIndex(baseKey, index)
	mac := hmac.New(sha256.New, key[:])
	var hdr [12]byte
	binary.LittleEndian.PutUint64(hdr[0:8], index)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(int32(len(blockData))))
	mac.Write(hdr[:])
	mac.Write(blockData)
	var out [32]byte
	mac.Sum(out[:0])
	return out
}

func readHMACBlockStream(r io.Reader, baseKey [64]byte) ([]byte, error) {
	var out bytes.Buffer
	var blockIndex uint64
	var gotMAC [32]byte
	var sizeBuf [4]byte

	for {
		if _, err := io.ReadFull(r, gotMAC[:]); err != nil {
			return nil, fmt.Errorf("keepass: read HMAC block %d digest: %w", blockIndex, err)
		}
		if _, err := io.ReadFull(r, sizeBuf[:]); err != nil {
			return nil, fmt.Errorf("keepass: read HMAC block %d size: %w", blockIndex, err)
		}
		blockSize := int32(binary.LittleEndian.Uint32(sizeBuf[:]))
		if blockSize < 0 || int(blockSize) > maxBlockSize {
			return nil, fmt.Errorf("keepass: invalid HMAC block %d size %d", blockIndex, blockSize)
		}
		blockData := make([]byte, blockSize)
		if blockSize > 0 {
			if _, err := io.ReadFull(r, blockData); err != nil {
				return nil, fmt.Errorf("keepass: read HMAC block %d data: %w", blockIndex, err)
			}
		}
		wantMAC := computeBlockHMAC(baseKey, blockIndex, blockData)
		if !hmac.Equal(gotMAC[:], wantMAC[:]) {
			return nil, fmt.Errorf("keepass: HMAC verification failed for block %d", blockIndex)
		}
		if blockSize == 0 {
			break
		}
		out.Write(blockData)
		blockIndex++
	}
	return out.Bytes(), nil
}

func writeHMACBlockStream(w io.Writer, baseKey [64]byte, payload []byte) error {
	var blockIndex uint64
	for offset := 0; offset < len(payload); offset += hmacBlockSizeDefault {
		end := offset + hmacBlockSizeDefault
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[offset:end]
		mac := computeBlockHMAC(baseKey, blockIndex, chunk)
		if _, err := w.Write(mac[:]); err != nil {
			return err
		}
		var sizeBuf [4]byte
		binary.LittleEndian.PutUint32(sizeBuf[:], uint32(int32(len(chunk))))
		if _, err := w.Write(sizeBuf[:]); err != nil {
			return err
		}
		if _, err := w.Write(chunk); err != nil {
			return err
		}
		blockIndex++
	}

	// Terminating zero-length block with its valid HMAC.
	endMAC := computeBlockHMAC(baseKey, blockIndex, nil)
	if _, err := w.Write(endMAC[:]); err != nil {
		return err
	}
	var zero [4]byte
	_, err := w.Write(zero[:])
	return err
}

func readHashedBlockStream(r io.Reader) ([]byte, error) {
	var out bytes.Buffer
	var expectedIdx uint32
	var zeroHash [32]byte

	for {
		var hdr [40]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, fmt.Errorf("keepass: read hashed block %d header: %w", expectedIdx, err)
		}
		idx := binary.LittleEndian.Uint32(hdr[0:4])
		if idx != expectedIdx {
			return nil, fmt.Errorf("keepass: hashed block index mismatch: got %d, want %d", idx, expectedIdx)
		}
		gotHash := hdr[4:36]
		size := int32(binary.LittleEndian.Uint32(hdr[36:40]))
		if size < 0 || int(size) > maxBlockSize {
			return nil, fmt.Errorf("keepass: invalid hashed block %d size %d", idx, size)
		}
		if size == 0 {
			if !bytes.Equal(gotHash, zeroHash[:]) {
				return nil, errors.New("keepass: invalid terminator hash in KDBX 3.1 stream")
			}
			break
		}
		block := make([]byte, size)
		if _, err := io.ReadFull(r, block); err != nil {
			return nil, fmt.Errorf("keepass: read hashed block %d data: %w", idx, err)
		}
		wantHash := sha256.Sum256(block)
		if !bytes.Equal(gotHash, wantHash[:]) {
			return nil, fmt.Errorf("keepass: SHA-256 mismatch in hashed block %d", idx)
		}
		out.Write(block)
		expectedIdx++
	}
	return out.Bytes(), nil
}

func pkcs7Pad(src []byte, blockSize int) []byte {
	padLen := blockSize - (len(src) % blockSize)
	out := make([]byte, len(src)+padLen)
	copy(out, src)
	for i := len(src); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(src []byte, blockSize int) ([]byte, error) {
	if len(src) == 0 || len(src)%blockSize != 0 {
		return nil, errors.New("keepass: invalid padded ciphertext length")
	}
	padLen := int(src[len(src)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(src) {
		return nil, errors.New("keepass: invalid PKCS#7 padding")
	}
	for i := len(src) - padLen; i < len(src); i++ {
		if int(src[i]) != padLen {
			return nil, errors.New("keepass: corrupt PKCS#7 padding byte")
		}
	}
	return src[:len(src)-padLen], nil
}

func outerEncrypt(cipherID UUID, key [32]byte, iv, plaintext []byte) ([]byte, error) {
	switch cipherID {
	case CipherUUIDAES256:
		if len(iv) != aes.BlockSize {
			return nil, fmt.Errorf("keepass: AES-256-CBC IV must be %d bytes", aes.BlockSize)
		}
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		padded := pkcs7Pad(plaintext, aes.BlockSize)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, padded)
		return out, nil

	case CipherUUIDTwofish:
		if len(iv) != twofish.BlockSize {
			return nil, fmt.Errorf("keepass: Twofish-CBC IV must be %d bytes", twofish.BlockSize)
		}
		blk, err := twofish.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		padded := pkcs7Pad(plaintext, twofish.BlockSize)
		out := make([]byte, len(padded))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, padded)
		return out, nil

	case CipherUUIDChaCha20:
		if len(iv) != chacha20.NonceSize {
			return nil, fmt.Errorf("keepass: ChaCha20 IV must be %d bytes", chacha20.NonceSize)
		}
		s, err := chacha20.NewUnauthenticatedCipher(key[:], iv)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(plaintext))
		s.XORKeyStream(out, plaintext)
		return out, nil

	default:
		return nil, fmt.Errorf("keepass: unsupported outer cipher UUID %s", cipherID.String())
	}
}

func outerDecrypt(cipherID UUID, key [32]byte, iv, ciphertext []byte) ([]byte, error) {
	switch cipherID {
	case CipherUUIDAES256:
		if len(iv) != aes.BlockSize {
			return nil, fmt.Errorf("keepass: AES-256-CBC IV must be %d bytes", aes.BlockSize)
		}
		if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
			return nil, errors.New("keepass: invalid AES-256-CBC ciphertext length")
		}
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		plain := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, ciphertext)
		return pkcs7Unpad(plain, aes.BlockSize)

	case CipherUUIDTwofish:
		if len(iv) != twofish.BlockSize {
			return nil, fmt.Errorf("keepass: Twofish-CBC IV must be %d bytes", twofish.BlockSize)
		}
		if len(ciphertext) == 0 || len(ciphertext)%twofish.BlockSize != 0 {
			return nil, errors.New("keepass: invalid Twofish-CBC ciphertext length")
		}
		blk, err := twofish.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		plain := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, ciphertext)
		return pkcs7Unpad(plain, twofish.BlockSize)

	case CipherUUIDChaCha20:
		if len(iv) != chacha20.NonceSize {
			return nil, fmt.Errorf("keepass: ChaCha20 IV must be %d bytes", chacha20.NonceSize)
		}
		s, err := chacha20.NewUnauthenticatedCipher(key[:], iv)
		if err != nil {
			return nil, err
		}
		plain := make([]byte, len(ciphertext))
		s.XORKeyStream(plain, ciphertext)
		return plain, nil

	default:
		return nil, fmt.Errorf("keepass: unsupported outer cipher UUID %s", cipherID.String())
	}
}

// innerStreamCipher provides sequential document-order XOR keystream bytes
// for KeePass <Value Protected="True"> elements.
type innerStreamCipher struct {
	streamID uint32
	chacha   *chacha20.Cipher
	salsaKey [32]byte
	salsaBuf [64]byte
	salsaPos int
	salsaCtr uint64
}

func newInnerStreamCipher(streamID uint32, rawKey []byte) (*innerStreamCipher, error) {
	sc := &innerStreamCipher{streamID: streamID, salsaPos: 64}
	switch streamID {
	case InnerStreamNone:
		return sc, nil
	case InnerStreamChaCha20:
		sum := sha512.Sum512(rawKey)
		defer clear(sum[:])
		c, err := chacha20.NewUnauthenticatedCipher(sum[:32], sum[32:44])
		if err != nil {
			return nil, err
		}
		sc.chacha = c
		return sc, nil
	case InnerStreamSalsa20:
		sc.salsaKey = sha256.Sum256(rawKey)
		return sc, nil
	default:
		return nil, fmt.Errorf("keepass: unsupported inner random stream ID %d", streamID)
	}
}

func (sc *innerStreamCipher) XOR(data []byte) {
	if sc == nil || len(data) == 0 || sc.streamID == InnerStreamNone {
		return
	}
	if sc.streamID == InnerStreamChaCha20 {
		sc.chacha.XORKeyStream(data, data)
		return
	}
	// Salsa20 (20 rounds) with 64-byte counter blocks.
	var state [64]byte
	copy(state[0:4], salsa.Sigma[0:4])
	copy(state[4:20], sc.salsaKey[0:16])
	copy(state[20:24], salsa.Sigma[4:8])
	copy(state[24:32], salsa20Nonce[0:8])
	copy(state[40:44], salsa.Sigma[8:12])
	copy(state[44:60], sc.salsaKey[16:32])
	copy(state[60:64], salsa.Sigma[12:16])
	for i := range data {
		if sc.salsaPos >= 64 {
			binary.LittleEndian.PutUint64(state[32:40], sc.salsaCtr)
			salsa.Core208(&sc.salsaBuf, &state)
			sc.salsaCtr++
			sc.salsaPos = 0
		}
		data[i] ^= sc.salsaBuf[sc.salsaPos]
		sc.salsaPos++
	}
	clear(state[:])
}

func (sc *innerStreamCipher) Zeroize() {
	if sc == nil {
		return
	}
	clear(sc.salsaKey[:])
	clear(sc.salsaBuf[:])
	sc.chacha = nil
}
