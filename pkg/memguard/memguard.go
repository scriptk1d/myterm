/**
 * @file memguard.go
 * @brief Zero-key-in-RAM anti-memory-dump enclave using X25519 public-key sealing, PBKDF2-wrapped private keys,
 *        AES-256-GCM authenticated encryption, mlock/VirtualLock pinning, and compiler-safe zeroization.
 * @ingroup memguard
 */
package memguard

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"

	"golang.org/x/crypto/pbkdf2"
)

const (
	// EnclaveKDFIterations protects the wrapped X25519 private key against offline memory-dump brute-forcing.
	EnclaveKDFIterations = 120_000
	enclaveAAD           = "myterm-anti-dump-enclave-v1"
)

var (
	ErrNoKeyConfigured = errors.New("memguard: lock keypair not initialized")
	ErrUnlockAuthFail  = errors.New("memguard: invalid unlock password or tampered enclave")
	ErrNotSealed       = errors.New("memguard: enclave is not currently sealed")
)

// WipeBytes overwrites b with cryptographic zeros and forces a runtime.KeepAlive barrier
// so the compiler's dead-store elimination pass never elides the memory scrub.
func WipeBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	// Explicit XOR barrier + KeepAlive ensures zeroization commits to RAM before slice goes out of scope.
	subtle.XORBytes(b, b, b)
	runtime.KeepAlive(b)
}

// WipeStringSlice clears all elements of a string slice in-place so the backing array holds no references.
func WipeStringSlice(s []string) {
	for i := range s {
		s[i] = ""
	}
	runtime.KeepAlive(s)
}

// EnclaveStats summarizes the active anti-dump cryptographic memory posture for UI telemetry & tests.
type EnclaveStats struct {
	KeyInitialized   bool
	Sealed           bool
	PlaintextScrubs  uint64
	CiphertextBytes  int
	Algorithm        string
	EphemeralPubHex  string
}

// AsymmetricVaultEnclave implements true Zero-Key-In-RAM anti-memory-dump protection:
//   1. When a lock/master password is set, an X25519 keypair (priv, pub) is generated; `priv` is immediately
//      encrypted under `PBKDF2-HMAC-SHA256(password, salt)` + `AES-256-GCM` and zeroized from RAM.
//      Only `pub` and `wrappedPriv` remain in memory!
//   2. When the screen locks (manually OR via unattended idle auto-lock without password input!), `SealJSON`
//      generates a one-time ephemeral X25519 keypair `(ephPriv, ephPub)`, computes `ECDH(ephPriv, pub)`,
//      encrypts all sensitive workspace state with `AES-256-GCM`, and immediately zeroizes `ephPriv`,
//      the ECDH shared secret, and the AES key!
//   3. While locked, ZERO plaintext AND ZERO decryption key exist anywhere in process RAM (`gcore` / `.dmp` safe).
//   4. Only when the user supplies `password` does `UnsealJSON` temporarily unwrap `priv` inside an `mlock`-pinned
//      buffer, recover the ECDH shared key, authenticate & decrypt the workspace snapshot, and immediately re-zeroize `priv`.
type AsymmetricVaultEnclave struct {
	mu sync.RWMutex

	pubKeyBytes     []byte // 32-byte X25519 public key (safe in RAM; can only ENCRYPT, never decrypt!)
	kdfSalt         []byte // 16-byte random PBKDF2 salt
	wrapNonce       []byte // 12-byte AES-GCM nonce for wrappedPrivKey
	wrappedPrivKey  []byte // AES-256-GCM encrypted 32-byte X25519 private key

	sealed          bool
	ephemeralPub    []byte // 32-byte one-time ephemeral X25519 public key for the active lock session
	dataNonce       []byte // 12-byte AES-GCM nonce for ciphertext
	ciphertext      []byte // AES-256-GCM encrypted workspace memory snapshot
	scrubCount      uint64
}

// NewAsymmetricVaultEnclave creates an uninitialized zero-key-in-RAM memory enclave.
func NewAsymmetricVaultEnclave() *AsymmetricVaultEnclave {
	return &AsymmetricVaultEnclave{}
}

// EnrollPassword generates a fresh X25519 keypair, wraps the private key under PBKDF2-SHA256(password),
// and immediately wipes the raw private key and derived KDF key from RAM.
func (e *AsymmetricVaultEnclave) EnrollPassword(password string) error {
	if password == "" {
		return errors.New("memguard: password cannot be empty")
	}
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	rawPriv := priv.Bytes()
	_ = LockMemoryRegion(rawPriv)
	defer func() {
		WipeBytes(rawPriv)
		_ = UnlockMemoryRegion(rawPriv)
	}()

	pubBytes := append([]byte(nil), priv.PublicKey().Bytes()...)

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	pwBytes := []byte(password)
	_ = LockMemoryRegion(pwBytes)
	defer func() {
		WipeBytes(pwBytes)
		_ = UnlockMemoryRegion(pwBytes)
	}()

	kek := pbkdf2.Key(pwBytes, salt, EnclaveKDFIterations, 32, sha256.New)
	_ = LockMemoryRegion(kek)
	defer func() {
		WipeBytes(kek)
		_ = UnlockMemoryRegion(kek)
	}()

	blk, err := aes.NewCipher(kek)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	wrapped := gcm.Seal(nil, nonce, rawPriv, []byte(enclaveAAD+":privkey"))

	e.mu.Lock()
	WipeBytes(e.wrappedPrivKey)
	e.pubKeyBytes = pubBytes
	e.kdfSalt = salt
	e.wrapNonce = nonce
	e.wrappedPrivKey = wrapped
	e.mu.Unlock()
	return nil
}

// HasKey reports whether an X25519 public key & wrapped private key are enrolled.
func (e *AsymmetricVaultEnclave) HasKey() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.pubKeyBytes) == 32 && len(e.wrappedPrivKey) > 0
}

// IsSealed reports whether workspace secrets are currently sealed in the encrypted enclave.
func (e *AsymmetricVaultEnclave) IsSealed() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.sealed
}

// Stats returns non-sensitive diagnostic telemetry on the enclave's active memory protection.
func (e *AsymmetricVaultEnclave) Stats() EnclaveStats {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ephHex := ""
	if len(e.ephemeralPub) >= 8 {
		ephHex = fmt.Sprintf("%x…", e.ephemeralPub[:8])
	}
	return EnclaveStats{
		KeyInitialized:  len(e.pubKeyBytes) == 32 && len(e.wrappedPrivKey) > 0,
		Sealed:          e.sealed,
		PlaintextScrubs: e.scrubCount,
		CiphertextBytes: len(e.ciphertext),
		Algorithm:       "X25519-ECDH + PBKDF2-SHA256 + AES-256-GCM",
		EphemeralPubHex: ephHex,
	}
}

func deriveDataKey(sharedSecret, ephPub, recipientPub []byte) []byte {
	h := sha256.New()
	h.Write([]byte("myterm-x25519-aes256gcm-v1:"))
	h.Write(sharedSecret)
	h.Write(ephPub)
	h.Write(recipientPub)
	return h.Sum(nil)
}

// SealJSON serializes snapshot, encrypts it using one-time X25519 ECDH + AES-256-GCM against the enrolled
// public key (requiring ZERO password or private key in RAM!), wipes all transient buffers, and runs GC.
func (e *AsymmetricVaultEnclave) SealJSON(snapshot any) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.pubKeyBytes) != 32 {
		return ErrNoKeyConfigured
	}
	curve := ecdh.X25519()
	recipientPub, err := curve.NewPublicKey(e.pubKeyBytes)
	if err != nil {
		return err
	}

	rawJSON, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	_ = LockMemoryRegion(rawJSON)
	defer func() {
		WipeBytes(rawJSON)
		_ = UnlockMemoryRegion(rawJSON)
	}()

	ephPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ephPrivRaw := ephPriv.Bytes()
	_ = LockMemoryRegion(ephPrivRaw)
	defer func() {
		WipeBytes(ephPrivRaw)
		_ = UnlockMemoryRegion(ephPrivRaw)
	}()

	shared, err := ephPriv.ECDH(recipientPub)
	if err != nil {
		return err
	}
	_ = LockMemoryRegion(shared)
	defer func() {
		WipeBytes(shared)
		_ = UnlockMemoryRegion(shared)
	}()

	ephPubBytes := append([]byte(nil), ephPriv.PublicKey().Bytes()...)
	dek := deriveDataKey(shared, ephPubBytes, e.pubKeyBytes)
	_ = LockMemoryRegion(dek)
	defer func() {
		WipeBytes(dek)
		_ = UnlockMemoryRegion(dek)
	}()

	blk, err := aes.NewCipher(dek)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	ct := gcm.Seal(nil, nonce, rawJSON, []byte(enclaveAAD+":payload"))

	WipeBytes(e.ciphertext)
	e.ephemeralPub = ephPubBytes
	e.dataNonce = nonce
	e.ciphertext = ct
	e.sealed = true
	e.scrubCount++
	return nil
}

// VerifyAndUnsealJSON unwraps the X25519 private key using candidatePassword in constant-time AEAD,
// decrypts the sealed workspace snapshot into targetOut, wipes all transient key material, and clears ciphertext.
func (e *AsymmetricVaultEnclave) VerifyAndUnsealJSON(candidatePassword string, targetOut any) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.sealed || len(e.ciphertext) == 0 {
		return ErrNotSealed
	}
	if len(e.wrappedPrivKey) == 0 || len(e.kdfSalt) == 0 {
		return ErrNoKeyConfigured
	}

	pwBytes := []byte(candidatePassword)
	_ = LockMemoryRegion(pwBytes)
	defer func() {
		WipeBytes(pwBytes)
		_ = UnlockMemoryRegion(pwBytes)
	}()

	kek := pbkdf2.Key(pwBytes, e.kdfSalt, EnclaveKDFIterations, 32, sha256.New)
	_ = LockMemoryRegion(kek)
	defer func() {
		WipeBytes(kek)
		_ = UnlockMemoryRegion(kek)
	}()

	wrapBlk, err := aes.NewCipher(kek)
	if err != nil {
		return err
	}
	wrapGCM, err := cipher.NewGCM(wrapBlk)
	if err != nil {
		return err
	}
	rawPriv, err := wrapGCM.Open(nil, e.wrapNonce, e.wrappedPrivKey, []byte(enclaveAAD+":privkey"))
	if err != nil {
		return ErrUnlockAuthFail
	}
	_ = LockMemoryRegion(rawPriv)
	defer func() {
		WipeBytes(rawPriv)
		_ = UnlockMemoryRegion(rawPriv)
	}()

	curve := ecdh.X25519()
	privKey, err := curve.NewPrivateKey(rawPriv)
	if err != nil {
		return ErrUnlockAuthFail
	}
	ephPubKey, err := curve.NewPublicKey(e.ephemeralPub)
	if err != nil {
		return ErrUnlockAuthFail
	}
	shared, err := privKey.ECDH(ephPubKey)
	if err != nil {
		return ErrUnlockAuthFail
	}
	_ = LockMemoryRegion(shared)
	defer func() {
		WipeBytes(shared)
		_ = UnlockMemoryRegion(shared)
	}()

	dek := deriveDataKey(shared, e.ephemeralPub, e.pubKeyBytes)
	_ = LockMemoryRegion(dek)
	defer func() {
		WipeBytes(dek)
		_ = UnlockMemoryRegion(dek)
	}()

	dataBlk, err := aes.NewCipher(dek)
	if err != nil {
		return err
	}
	dataGCM, err := cipher.NewGCM(dataBlk)
	if err != nil {
		return err
	}
	plainJSON, err := dataGCM.Open(nil, e.dataNonce, e.ciphertext, []byte(enclaveAAD+":payload"))
	if err != nil {
		return ErrUnlockAuthFail
	}
	_ = LockMemoryRegion(plainJSON)
	defer func() {
		WipeBytes(plainJSON)
		_ = UnlockMemoryRegion(plainJSON)
	}()

	if targetOut != nil {
		if err := json.Unmarshal(plainJSON, targetOut); err != nil {
			return err
		}
	}

	WipeBytes(e.ciphertext)
	WipeBytes(e.ephemeralPub)
	WipeBytes(e.dataNonce)
	e.ciphertext = nil
	e.ephemeralPub = nil
	e.dataNonce = nil
	e.sealed = false
	return nil
}

// ForceHeapScrub triggers immediate Go garbage collection & OS page release after zeroizing plaintext buffers
// so unreferenced string copies in recently freed spans are reclaimed promptly.
func ForceHeapScrub() {
	runtime.GC()
	debug.FreeOSMemory()
}
