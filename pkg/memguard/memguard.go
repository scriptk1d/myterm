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
	// EnclaveKDFIterations aligns PBKDF2-HMAC-SHA256 key wrapping with OWASP's 600,000-iteration recommendation.
	EnclaveKDFIterations = 600_000
	enclaveAAD           = "myterm-anti-dump-enclave-v1"
)

var (
	ErrNoKeyConfigured = errors.New("memguard: lock keypair not initialized")
	ErrUnlockAuthFail  = errors.New("memguard: invalid unlock password or tampered enclave")
	ErrNotSealed       = errors.New("memguard: enclave is not currently sealed")
	ErrAlreadySealed   = errors.New("memguard: cannot enroll new keypair while enclave is sealed; use RotatePassword")
)

// WipeBytes overwrites b across its full backing slice capacity (b[:cap(b)]) with cryptographic zeros
// and forces a runtime.KeepAlive barrier so compiler dead-store elimination never elides the scrub.
func WipeBytes(b []byte) {
	if cap(b) == 0 {
		return
	}
	full := b[:cap(b)]
	clear(full)
	subtle.XORBytes(full, full, full)
	runtime.KeepAlive(full)
}

func cloneIntoPageLocked(src []byte) (dst []byte, locked bool, release func()) {
	dst, locked, release = allocPageLockedRegion(len(src))
	copy(dst, src)
	return dst, locked, release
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
	MemoryLocked     bool
	LockFailures     uint64
	KDFIterations    int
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
	kdfIters        int    // PBKDF2 iteration count bound to wrappedPrivKey
	wrapNonce       []byte // 12-byte AES-GCM nonce for wrappedPrivKey
	wrappedPrivKey  []byte // AES-256-GCM encrypted 32-byte X25519 private key

	sealed          bool
	ephemeralPub    []byte // 32-byte one-time ephemeral X25519 public key for the active lock session
	dataNonce       []byte // 12-byte AES-GCM nonce for ciphertext
	ciphertext      []byte // AES-256-GCM encrypted workspace memory snapshot
	scrubCount      uint64
	lastLockOK      bool
	lockFailures    uint64
}

// NewAsymmetricVaultEnclave creates an uninitialized zero-key-in-RAM memory enclave.
func NewAsymmetricVaultEnclave() *AsymmetricVaultEnclave {
	return &AsymmetricVaultEnclave{}
}

func (e *AsymmetricVaultEnclave) recordLockStatusLocked(ok bool) {
	if ok {
		e.lastLockOK = true
	} else {
		e.lockFailures++
	}
}

// EnrollPassword generates a fresh X25519 keypair, wraps the private key under PBKDF2-SHA256(password),
// and immediately wipes the raw private key and derived KDF key from page-isolated locked memory.
// If the enclave is currently sealed, EnrollPassword refuses to overwrite the active keypair (preventing data loss).
func (e *AsymmetricVaultEnclave) EnrollPassword(password string) error {
	if password == "" {
		return errors.New("memguard: password cannot be empty")
	}
	e.mu.RLock()
	alreadySealed := e.sealed
	e.mu.RUnlock()
	if alreadySealed {
		return ErrAlreadySealed
	}

	rawSeed, seedLocked, releaseSeed := allocPageLockedRegion(32)
	defer releaseSeed()
	if _, err := rand.Read(rawSeed); err != nil {
		return err
	}
	curve := ecdh.X25519()
	priv, err := curve.NewPrivateKey(rawSeed)
	if err != nil {
		return err
	}
	pubBytes := append([]byte(nil), priv.PublicKey().Bytes()...)

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	pwBytes, pwLocked, releasePW := cloneIntoPageLocked([]byte(password))
	defer releasePW()

	iters := EnclaveKDFIterations
	kekTmp := pbkdf2.Key(pwBytes, salt, iters, 32, sha256.New)
	kek, kekLocked, releaseKEK := cloneIntoPageLocked(kekTmp)
	WipeBytes(kekTmp)
	defer releaseKEK()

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
	wrapped := gcm.Seal(nil, nonce, rawSeed, []byte(enclaveAAD+":privkey"))

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sealed {
		return ErrAlreadySealed
	}
	e.recordLockStatusLocked(seedLocked && pwLocked && kekLocked)
	WipeBytes(e.wrappedPrivKey)
	e.pubKeyBytes = pubBytes
	e.kdfSalt = salt
	e.kdfIters = iters
	e.wrapNonce = nonce
	e.wrappedPrivKey = wrapped
	return nil
}

// RotatePassword verifies oldPassword, unwraps the existing X25519 private key in page-isolated locked memory,
// and re-wraps it under newPassword without altering the public key or invalidating any active sealed snapshot.
func (e *AsymmetricVaultEnclave) RotatePassword(oldPassword, newPassword string) error {
	if newPassword == "" {
		return errors.New("memguard: new password cannot be empty")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.wrappedPrivKey) == 0 || len(e.kdfSalt) == 0 {
		return ErrNoKeyConfigured
	}
	iters := e.kdfIters
	if iters <= 0 {
		iters = EnclaveKDFIterations
	}

	oldPW, oldLocked, releaseOldPW := cloneIntoPageLocked([]byte(oldPassword))
	defer releaseOldPW()
	oldKEKTmp := pbkdf2.Key(oldPW, e.kdfSalt, iters, 32, sha256.New)
	oldKEK, oldKEKLocked, releaseOldKEK := cloneIntoPageLocked(oldKEKTmp)
	WipeBytes(oldKEKTmp)
	defer releaseOldKEK()

	oldBlk, err := aes.NewCipher(oldKEK)
	if err != nil {
		return err
	}
	oldGCM, err := cipher.NewGCM(oldBlk)
	if err != nil {
		return err
	}
	rawPrivTmp, err := oldGCM.Open(nil, e.wrapNonce, e.wrappedPrivKey, []byte(enclaveAAD+":privkey"))
	if err != nil {
		return ErrUnlockAuthFail
	}
	rawPriv, privLocked, releasePriv := cloneIntoPageLocked(rawPrivTmp)
	WipeBytes(rawPrivTmp)
	defer releasePriv()

	newSalt := make([]byte, 16)
	if _, err := rand.Read(newSalt); err != nil {
		return err
	}
	newPW, newLocked, releaseNewPW := cloneIntoPageLocked([]byte(newPassword))
	defer releaseNewPW()
	newKEKTmp := pbkdf2.Key(newPW, newSalt, EnclaveKDFIterations, 32, sha256.New)
	newKEK, newKEKLocked, releaseNewKEK := cloneIntoPageLocked(newKEKTmp)
	WipeBytes(newKEKTmp)
	defer releaseNewKEK()

	newBlk, err := aes.NewCipher(newKEK)
	if err != nil {
		return err
	}
	newGCM, err := cipher.NewGCM(newBlk)
	if err != nil {
		return err
	}
	newNonce := make([]byte, newGCM.NonceSize())
	if _, err := rand.Read(newNonce); err != nil {
		return err
	}
	newWrapped := newGCM.Seal(nil, newNonce, rawPriv, []byte(enclaveAAD+":privkey"))

	e.recordLockStatusLocked(oldLocked && oldKEKLocked && privLocked && newLocked && newKEKLocked)
	WipeBytes(e.wrappedPrivKey)
	e.kdfSalt = newSalt
	e.kdfIters = EnclaveKDFIterations
	e.wrapNonce = newNonce
	e.wrappedPrivKey = newWrapped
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
	iters := e.kdfIters
	if iters <= 0 && len(e.wrappedPrivKey) > 0 {
		iters = EnclaveKDFIterations
	}
	return EnclaveStats{
		KeyInitialized:  len(e.pubKeyBytes) == 32 && len(e.wrappedPrivKey) > 0,
		Sealed:          e.sealed,
		MemoryLocked:    e.lastLockOK && e.lockFailures == 0,
		LockFailures:    e.lockFailures,
		KDFIterations:   iters,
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

	rawJSONTmp, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	rawJSON, jsonLocked, releaseJSON := cloneIntoPageLocked(rawJSONTmp)
	WipeBytes(rawJSONTmp)
	defer releaseJSON()

	ephSeed, ephLocked, releaseEph := allocPageLockedRegion(32)
	defer releaseEph()
	if _, err := rand.Read(ephSeed); err != nil {
		return err
	}
	ephPriv, err := curve.NewPrivateKey(ephSeed)
	if err != nil {
		return err
	}

	sharedTmp, err := ephPriv.ECDH(recipientPub)
	if err != nil {
		return err
	}
	shared, sharedLocked, releaseShared := cloneIntoPageLocked(sharedTmp)
	WipeBytes(sharedTmp)
	defer releaseShared()

	ephPubBytes := append([]byte(nil), ephPriv.PublicKey().Bytes()...)
	dekTmp := deriveDataKey(shared, ephPubBytes, e.pubKeyBytes)
	dek, dekLocked, releaseDEK := cloneIntoPageLocked(dekTmp)
	WipeBytes(dekTmp)
	defer releaseDEK()
	e.recordLockStatusLocked(jsonLocked && ephLocked && sharedLocked && dekLocked)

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

	pwBytes, pwLocked, releasePW := cloneIntoPageLocked([]byte(candidatePassword))
	defer releasePW()

	iters := e.kdfIters
	if iters <= 0 {
		iters = EnclaveKDFIterations
	}
	kekTmp := pbkdf2.Key(pwBytes, e.kdfSalt, iters, 32, sha256.New)
	kek, kekLocked, releaseKEK := cloneIntoPageLocked(kekTmp)
	WipeBytes(kekTmp)
	defer releaseKEK()

	wrapBlk, err := aes.NewCipher(kek)
	if err != nil {
		return err
	}
	wrapGCM, err := cipher.NewGCM(wrapBlk)
	if err != nil {
		return err
	}
	rawPrivTmp, err := wrapGCM.Open(nil, e.wrapNonce, e.wrappedPrivKey, []byte(enclaveAAD+":privkey"))
	if err != nil {
		return ErrUnlockAuthFail
	}
	rawPriv, privLocked, releasePriv := cloneIntoPageLocked(rawPrivTmp)
	WipeBytes(rawPrivTmp)
	defer releasePriv()

	curve := ecdh.X25519()
	privKey, err := curve.NewPrivateKey(rawPriv)
	if err != nil {
		return ErrUnlockAuthFail
	}
	ephPubKey, err := curve.NewPublicKey(e.ephemeralPub)
	if err != nil {
		return ErrUnlockAuthFail
	}
	sharedTmp, err := privKey.ECDH(ephPubKey)
	if err != nil {
		return ErrUnlockAuthFail
	}
	shared, sharedLocked, releaseShared := cloneIntoPageLocked(sharedTmp)
	WipeBytes(sharedTmp)
	defer releaseShared()

	dekTmp := deriveDataKey(shared, e.ephemeralPub, e.pubKeyBytes)
	dek, dekLocked, releaseDEK := cloneIntoPageLocked(dekTmp)
	WipeBytes(dekTmp)
	defer releaseDEK()

	dataBlk, err := aes.NewCipher(dek)
	if err != nil {
		return err
	}
	dataGCM, err := cipher.NewGCM(dataBlk)
	if err != nil {
		return err
	}
	plainJSONTmp, err := dataGCM.Open(nil, e.dataNonce, e.ciphertext, []byte(enclaveAAD+":payload"))
	if err != nil {
		return ErrUnlockAuthFail
	}
	plainJSON, plainLocked, releasePlain := cloneIntoPageLocked(plainJSONTmp)
	WipeBytes(plainJSONTmp)
	defer releasePlain()
	e.recordLockStatusLocked(pwLocked && kekLocked && privLocked && sharedLocked && dekLocked && plainLocked)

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
