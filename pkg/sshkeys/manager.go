/**
 * @file manager.go
 * @brief Pure-Go OpenSSH key pair generator (Ed25519 / ECDSA / RSA), FIDO2 (`sk-*`) hardware key recognizer,
 *        directory scanner, and authorized_keys deployer.
 * @ingroup sshkeys
 */
package sshkeys

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const maxPublicKeyFileBytes = 256 * 1024

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("sshkeys: refusing non-regular file %q", path)
	}
	if st.Size() <= 0 || st.Size() > maxBytes {
		return nil, fmt.Errorf("sshkeys: file %q size %d out of bounds", path, st.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("sshkeys: file %q exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

func writeFileAtomicNoSymlink(dir, targetPath string, content []byte, perm os.FileMode) error {
	if st, err := os.Lstat(targetPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || st.IsDir() {
			return fmt.Errorf("sshkeys: refusing to overwrite symlink or directory %q", targetPath)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(targetPath)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		if runtime.GOOS == "windows" {
			_ = os.Remove(targetPath)
			if err2 := os.Rename(tmpName, targetPath); err2 == nil {
				cleanup = false
				return nil
			}
		}
		return err
	}
	cleanup = false
	return nil
}

// KeyAlgorithm enumerates supported OpenSSH key generation algorithms.
type KeyAlgorithm string

const (
	AlgoEd25519   KeyAlgorithm = "ed25519"
	AlgoECDSAP256 KeyAlgorithm = "ecdsa-p256"
	AlgoECDSAP384 KeyAlgorithm = "ecdsa-p384"
	AlgoRSA2048   KeyAlgorithm = "rsa-2048"
	AlgoRSA4096   KeyAlgorithm = "rsa-4096"
)

// SupportedAlgorithms lists all key algorithms in recommended UI order.
func SupportedAlgorithms() []KeyAlgorithm {
	return []KeyAlgorithm{
		AlgoEd25519,
		AlgoECDSAP256,
		AlgoECDSAP384,
		AlgoRSA4096,
		AlgoRSA2048,
	}
}

// KeyInfo describes an OpenSSH key pair discovered or generated on disk.
type KeyInfo struct {
	Name           string
	PrivatePath    string
	PublicPath     string
	KeyType        string // e.g. "ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp256", "ssh-rsa"
	ShortAlgo      string // e.g. "ED25519", "FIDO2-ED25519", "ECDSA", "RSA"
	Fingerprint    string // "SHA256:..."
	Comment        string
	AuthorizedLine string // Full single-line OpenSSH `.pub` entry
	Encrypted      bool
	ModTime        time.Time
}

// DefaultSSHDir returns the user's `~/.ssh` directory path.
func DefaultSSHDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".ssh")
	}
	return filepath.Join(os.TempDir(), "myterm-ssh")
}

// GenerateKeyPair creates a new OpenSSH private key (`0600`) and `.pub` authorized_keys file (`0644`) inside dir.
func GenerateKeyPair(
	dir, name string,
	algo KeyAlgorithm,
	comment, passphrase string,
	overwrite bool,
) (KeyInfo, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultSSHDir()
	}
	cleanName := filepath.Base(strings.TrimSpace(name))
	if cleanName == "" || cleanName == "." || cleanName == ".." {
		return KeyInfo{}, errors.New("sshkeys: key filename is required")
	}
	cleanName = strings.TrimSuffix(cleanName, ".pub")

	if err := os.MkdirAll(dir, 0700); err != nil {
		return KeyInfo{}, fmt.Errorf("sshkeys mkdir %s: %w", dir, err)
	}

	privPath := filepath.Join(dir, cleanName)
	pubPath := privPath + ".pub"
	if !overwrite {
		if _, err := os.Stat(privPath); err == nil {
			return KeyInfo{}, fmt.Errorf("sshkeys: key %q already exists", privPath)
		}
	}

	var privKey crypto.PrivateKey
	switch algo {
	case AlgoEd25519, "":
		_, pk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return KeyInfo{}, err
		}
		privKey = pk
	case AlgoECDSAP256:
		pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return KeyInfo{}, err
		}
		privKey = pk
	case AlgoECDSAP384:
		pk, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return KeyInfo{}, err
		}
		privKey = pk
	case AlgoRSA2048:
		pk, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return KeyInfo{}, err
		}
		privKey = pk
	case AlgoRSA4096:
		pk, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return KeyInfo{}, err
		}
		privKey = pk
	default:
		return KeyInfo{}, fmt.Errorf("sshkeys: unsupported algorithm %q", algo)
	}

	if edPriv, ok := privKey.(ed25519.PrivateKey); ok {
		defer func() {
			clear(edPriv)
			runtime.KeepAlive(edPriv)
		}()
	}
	cleanComment := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(comment, "\r", ""), "\n", ""))
	var pemBlock *pem.Block
	var err error
	if passphrase != "" {
		pwBytes := []byte(passphrase)
		defer func() {
			clear(pwBytes)
			runtime.KeepAlive(pwBytes)
		}()
		pemBlock, err = ssh.MarshalPrivateKeyWithPassphrase(privKey, cleanComment, pwBytes)
	} else {
		pemBlock, err = ssh.MarshalPrivateKey(privKey, cleanComment)
	}
	if err != nil {
		return KeyInfo{}, fmt.Errorf("sshkeys marshal private key: %w", err)
	}
	defer func() {
		if pemBlock != nil {
			clear(pemBlock.Bytes)
			runtime.KeepAlive(pemBlock.Bytes)
		}
	}()
	privPEM := pem.EncodeToMemory(pemBlock)
	defer func() {
		clear(privPEM)
		runtime.KeepAlive(privPEM)
	}()

	signer, err := ssh.NewSignerFromKey(privKey)
	if err != nil {
		return KeyInfo{}, err
	}
	pubSSH := signer.PublicKey()
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubSSH)))
	if cleanComment != "" {
		authLine += " " + cleanComment
	}

	if err := writeFileAtomicNoSymlink(dir, privPath, privPEM, 0600); err != nil {
		return KeyInfo{}, fmt.Errorf("sshkeys write private key: %w", err)
	}
	if err := writeFileAtomicNoSymlink(dir, pubPath, []byte(authLine+"\n"), 0644); err != nil {
		return KeyInfo{}, fmt.Errorf("sshkeys write public key: %w", err)
	}

	return KeyInfo{
		Name:           cleanName,
		PrivatePath:    privPath,
		PublicPath:     pubPath,
		KeyType:        pubSSH.Type(),
		ShortAlgo:      shortAlgoForType(pubSSH.Type()),
		Fingerprint:    ssh.FingerprintSHA256(pubSSH),
		Comment:        cleanComment,
		AuthorizedLine: authLine,
		Encrypted:      passphrase != "",
		ModTime:        time.Now(),
	}, nil
}

// ScanDir discovers OpenSSH key pairs and FIDO2 `sk-*` public keys inside dir (`~/.ssh/` by default).
func ScanDir(dir string) ([]KeyInfo, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultSSHDir()
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	skipNames := map[string]bool{
		"config":          true,
		"known_hosts":     true,
		"known_hosts.old": true,
		"authorized_keys": true,
		"environment":     true,
	}

	seenPriv := make(map[string]bool)
	var list []KeyInfo

	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if skipNames[strings.ToLower(name)] || strings.HasSuffix(name, ".pub") || strings.HasSuffix(name, ".bak") {
			continue
		}
		privPath := filepath.Join(dir, name)
		info, ok := inspectKeyPair(privPath)
		if ok {
			seenPriv[privPath] = true
			list = append(list, info)
		}
	}

	// Also surface standalone `.pub` files whose private key is FIDO2 hardware-backed / external agent
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".pub") {
			continue
		}
		base := strings.TrimSuffix(ent.Name(), ".pub")
		privPath := filepath.Join(dir, base)
		if seenPriv[privPath] {
			continue
		}
		pubPath := filepath.Join(dir, ent.Name())
		pubBytes, err := readBoundedRegularFile(pubPath, maxPublicKeyFileBytes)
		if err != nil {
			continue
		}
		pubKey, comment, _, _, pErr := ssh.ParseAuthorizedKey(pubBytes)
		if pErr != nil {
			continue
		}
		st, _ := ent.Info()
		var mt time.Time
		if st != nil {
			mt = st.ModTime()
		}
		line := strings.TrimSpace(string(pubBytes))
		list = append(list, KeyInfo{
			Name:           base,
			PrivatePath:    "",
			PublicPath:     pubPath,
			KeyType:        pubKey.Type(),
			ShortAlgo:      shortAlgoForType(pubKey.Type()),
			Fingerprint:    ssh.FingerprintSHA256(pubKey),
			Comment:        comment,
			AuthorizedLine: line,
			ModTime:        mt,
		})
	}

	sort.Slice(list, func(i, j int) bool {
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
	return list, nil
}

func inspectKeyPair(privPath string) (KeyInfo, bool) {
	st, err := os.Stat(privPath)
	if err != nil || st.IsDir() || st.Size() == 0 || st.Size() > 128*1024 {
		return KeyInfo{}, false
	}
	rawPriv, err := os.ReadFile(privPath)
	if err != nil {
		return KeyInfo{}, false
	}
	if !bytes.Contains(rawPriv, []byte("PRIVATE KEY-----")) {
		return KeyInfo{}, false
	}

	encrypted := isEncryptedPrivateKeyPEM(rawPriv)
	pubPath := privPath + ".pub"
	var pubKey ssh.PublicKey
	var comment string
	var authLine string

	if pubBytes, pErr := readBoundedRegularFile(pubPath, maxPublicKeyFileBytes); pErr == nil {
		if pk, cmt, _, _, aErr := ssh.ParseAuthorizedKey(pubBytes); aErr == nil {
			pubKey = pk
			comment = cmt
			authLine = strings.TrimSpace(string(pubBytes))
		}
	}

	if pubKey == nil && !encrypted {
		if signer, sErr := ssh.ParsePrivateKey(rawPriv); sErr == nil {
			pubKey = signer.PublicKey()
			authLine = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pubKey)))
		} else if strings.Contains(strings.ToLower(sErr.Error()), "passphrase") {
			encrypted = true
		}
	}

	if pubKey == nil && !encrypted {
		return KeyInfo{}, false
	}

	keyType := "encrypted-key"
	fp := "Passphrase Protected (add .pub to preview)"
	shortAlgo := "KEY"
	if pubKey != nil {
		keyType = pubKey.Type()
		fp = ssh.FingerprintSHA256(pubKey)
		shortAlgo = shortAlgoForType(keyType)
	}

	return KeyInfo{
		Name:           filepath.Base(privPath),
		PrivatePath:    privPath,
		PublicPath:     pubPath,
		KeyType:        keyType,
		ShortAlgo:      shortAlgo,
		Fingerprint:    fp,
		Comment:        comment,
		AuthorizedLine: authLine,
		Encrypted:      encrypted,
		ModTime:        st.ModTime(),
	}, true
}

func isEncryptedPrivateKeyPEM(pemBytes []byte) bool {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return false
	}
	if strings.Contains(strings.ToUpper(blk.Type), "ENCRYPTED") {
		return true
	}
	if pt, ok := blk.Headers["Proc-Type"]; ok && strings.Contains(strings.ToUpper(pt), "ENCRYPTED") {
		return true
	}
	// OpenSSH private key binary format: "openssh-key-v1\x00" followed by ciphername length + ciphername
	const magic = "openssh-key-v1\x00"
	if blk.Type == "OPENSSH PRIVATE KEY" && bytes.HasPrefix(blk.Bytes, []byte(magic)) {
		rest := blk.Bytes[len(magic):]
		if len(rest) >= 8 {
			cLen := uint64(binary.BigEndian.Uint32(rest[:4]))
			if cLen > 0 && cLen <= uint64(len(rest)-4) {
				cipherName := string(rest[4 : 4+int(cLen)])
				return cipherName != "none"
			}
		}
	}
	return false
}

func shortAlgoForType(t string) string {
	tl := strings.ToLower(t)
	switch {
	case strings.HasPrefix(tl, "sk-ssh-ed25519"):
		return "FIDO2-ED25519"
	case strings.HasPrefix(tl, "sk-ecdsa"):
		return "FIDO2-ECDSA"
	case strings.Contains(tl, "ed25519"):
		return "ED25519"
	case strings.Contains(tl, "ecdsa"):
		return "ECDSA"
	case strings.Contains(tl, "rsa"):
		return "RSA"
	default:
		return strings.ToUpper(t)
	}
}

// BuildAuthorizedKeysDeployCommand validates an OpenSSH authorized_keys line and constructs
// an injection-proof, base64-encoded POSIX command that idempotently installs the public key
// into `~/.ssh/authorized_keys` with strict `0700` / `0600` permissions.
func BuildAuthorizedKeysDeployCommand(authorizedLine string) (string, error) {
	trimmed := strings.TrimSpace(authorizedLine)
	if trimmed == "" {
		return "", errors.New("sshkeys: public key line is empty")
	}
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return "", fmt.Errorf("sshkeys: invalid OpenSSH public key: %w", err)
	}
	canonical := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	cleanComment := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(comment, "\r", ""), "\n", ""))
	if cleanComment != "" {
		canonical += " " + cleanComment
	}

	b64 := base64.StdEncoding.EncodeToString([]byte(canonical))
	cmd := fmt.Sprintf(
		`umask 077 && mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && KEY_LINE=$(printf '%%s' '%s' | base64 -d) && (grep -qxF "$KEY_LINE" ~/.ssh/authorized_keys 2>/dev/null && echo "ALREADY_PRESENT" || (printf '%%s\n' "$KEY_LINE" >> ~/.ssh/authorized_keys && echo "DEPLOYED_OK"))`,
		b64,
	)
	return cmd, nil
}
