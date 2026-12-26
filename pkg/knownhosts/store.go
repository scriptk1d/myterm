/**
 * @file store.go
 * @brief Pure-Go OpenSSH `known_hosts` Trust-On-First-Use (TOFU) verifier, `@cert-authority` host CA checker,
 *        hashed host matcher, fingerprint mismatch MITM interceptor, and trusted host key manager.
 * @ingroup knownhosts
 */
package knownhosts

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Policy controls how SSH and SFTP connections validate remote server host keys.
type Policy string

const (
	PolicyTOFU      Policy = "tofu"       // Trust on first use; strictly block & alert on key mismatch (default)
	PolicyStrict    Policy = "strict"     // Require pre-existing trusted key (or interactive approval) for all hosts
	PolicyAcceptAny Policy = "accept-any" // Skip host key verification (lab mode only)
)

// Entry represents a trusted host public key or `@cert-authority` CA key stored in `known_hosts`.
type Entry struct {
	ID            string
	HostPattern   string
	KeyType       string
	Fingerprint   string // "SHA256:..."
	PublicKey     string // Base64 marshaled public key
	AddedOrSeen   string
	CertAuthority bool
}

// KeyMismatchError is returned during an SSH handshake when a host presents a different public key
// than the one recorded in `known_hosts` (or when PolicyStrict encounters an unknown host).
type KeyMismatchError struct {
	HostAddr             string
	NormalizedHost       string
	IsUnknownHost        bool
	ExpectedKeyType      string
	ExpectedFingerprint  string
	PresentedKeyType     string
	PresentedFingerprint string
	PresentedAuthorized  string // `<type> <base64>`
}

func (e *KeyMismatchError) Error() string {
	if e.IsUnknownHost {
		return fmt.Sprintf("knownhosts: untrusted SSH host %s (%s %s) blocked under strict policy",
			e.NormalizedHost, e.PresentedKeyType, e.PresentedFingerprint)
	}
	return fmt.Sprintf("knownhosts: REMOTE HOST IDENTIFICATION HAS CHANGED for %s! Expected %s (%s), got %s (%s)",
		e.NormalizedHost, e.ExpectedKeyType, e.ExpectedFingerprint, e.PresentedKeyType, e.PresentedFingerprint)
}

// DefaultPath returns `~/.ssh/known_hosts`.
func DefaultPath() string {
	if env := strings.TrimSpace(os.Getenv("MYTERM_KNOWN_HOSTS")); env != "" {
		return env
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".ssh", "known_hosts")
	}
	return filepath.Join(os.TempDir(), "myterm_known_hosts")
}

// NormalizeHostToken formats `host:port` into OpenSSH `known_hosts` notation (`example.com` for port 22, `[example.com]:2222` otherwise).
func NormalizeHostToken(addr string) string {
	addr = strings.TrimSpace(addr)
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return strings.ToLower(addr)
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if p == "" || p == "22" {
		return h
	}
	return fmt.Sprintf("[%s]:%s", h, p)
}

// extractPrincipalHostname strips port brackets/numbers so `ssh.CertChecker.CheckCert` verifies the bare hostname/IP principal.
func extractPrincipalHostname(addr string) string {
	addr = strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(addr); err == nil && h != "" {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(addr, "[]"))
}

// Store manages an OpenSSH-compatible `known_hosts` file with thread-safe TOFU verification,
// `@cert-authority` SSH Host Certificate validation, mismatch alerting, trust-replacement, and entry revocation.
type Store struct {
	mu         sync.Mutex
	filePath   string
	policy     Policy
	onMismatch func(err *KeyMismatchError)
	onTOFUAdd  func(hostToken, keyType, fingerprint string)
}

var (
	defaultStoreMu sync.Mutex
	defaultStore   *Store
)

// DefaultStore returns the process-wide TOFU `known_hosts` store.
// During unit tests (when MYTERM_KNOWN_HOSTS is unset), it isolates to an ephemeral per-process file.
func DefaultStore() *Store {
	defaultStoreMu.Lock()
	defer defaultStoreMu.Unlock()
	if env := strings.TrimSpace(os.Getenv("MYTERM_KNOWN_HOSTS")); env != "" {
		if defaultStore == nil || defaultStore.Path() != env {
			defaultStore = NewStore(env, PolicyTOFU)
		}
		return defaultStore
	}
	if defaultStore != nil {
		return defaultStore
	}
	if testing.Testing() {
		tf := filepath.Join(os.TempDir(), fmt.Sprintf("myterm-test-knownhosts-%d-%d", os.Getpid(), time.Now().UnixNano()))
		defaultStore = NewStore(tf, PolicyTOFU)
		return defaultStore
	}
	defaultStore = NewStore("", PolicyTOFU)
	return defaultStore
}

// NewStore creates a `known_hosts` verifier backed by filePath (defaulting to PolicyTOFU).
func NewStore(filePath string, policy Policy) *Store {
	if strings.TrimSpace(filePath) == "" {
		filePath = DefaultPath()
	}
	if policy == "" {
		policy = PolicyTOFU
	}
	return &Store{
		filePath: filePath,
		policy:   policy,
	}
}

// SetPath switches the backing `known_hosts` file path dynamically.
func (s *Store) SetPath(p string) {
	if s == nil || strings.TrimSpace(p) == "" {
		return
	}
	s.mu.Lock()
	s.filePath = p
	s.mu.Unlock()
}

// Path returns the active `known_hosts` file path.
func (s *Store) Path() string {
	if s == nil {
		return DefaultPath()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.filePath
}

// SetPolicy updates the active verification policy (`tofu`, `strict`, `accept-any`).
func (s *Store) SetPolicy(p Policy) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.policy = p
	s.mu.Unlock()
}

// Policy returns the active verification policy.
func (s *Store) Policy() Policy {
	if s == nil {
		return PolicyTOFU
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.policy
}

// SetCallbacks attaches optional UI notification hooks for key mismatches and first-use registrations.
func (s *Store) SetCallbacks(
	onMismatch func(err *KeyMismatchError),
	onTOFUAdd func(hostToken, keyType, fingerprint string),
) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onMismatch = onMismatch
	s.onTOFUAdd = onTOFUAdd
	s.mu.Unlock()
}

// HostKeyCallback returns an `ssh.HostKeyCallback` enforcing this Store's policy.
func (s *Store) HostKeyCallback() ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		if s == nil {
			return errors.New("knownhosts: store is nil")
		}
		if key == nil {
			return errors.New("knownhosts: presented public key is nil")
		}
		target := hostname
		if strings.TrimSpace(target) == "" && remote != nil {
			target = remote.String()
		}
		return s.Verify(target, key)
	}
}

// AddCertAuthority appends an `@cert-authority <hostPattern> <caPublicKey>` entry to `known_hosts`.
func (s *Store) AddCertAuthority(hostPattern, authorizedCAKey string) error {
	if s == nil {
		return errors.New("knownhosts: store is nil")
	}
	pat := strings.TrimSpace(hostPattern)
	if pat == "" {
		pat = "*"
	}
	pub, cmt, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(authorizedCAKey)))
	if err != nil {
		return fmt.Errorf("knownhosts parse CA public key: %w", err)
	}
	b64 := base64.StdEncoding.EncodeToString(pub.Marshal())
	if cmt == "" {
		cmt = "myterm-ca " + time.Now().Format("2006-01-02")
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line := fmt.Sprintf("@cert-authority %s %s %s # %s\n", pat, pub.Type(), b64, cmt)
	_, err = f.WriteString(line)
	return err
}

// Verify checks `key` (either a raw host public key or an `*ssh.Certificate` signed by `@cert-authority`)
// against stored `known_hosts` records for `addr`.
func (s *Store) Verify(addr string, key ssh.PublicKey) error {
	if s == nil {
		return errors.New("knownhosts: store is nil")
	}
	if key == nil {
		return errors.New("knownhosts: presented public key is nil")
	}
	s.mu.Lock()
	pol := s.policy
	fpPath := s.filePath
	mismatchHook := s.onMismatch
	tofuHook := s.onTOFUAdd
	s.mu.Unlock()

	if pol == PolicyAcceptAny {
		return nil
	}

	hostTok := NormalizeHostToken(addr)
	bareHost := extractPrincipalHostname(addr)

	s.mu.Lock()
	records, readErr := readAllLinesLocked(fpPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		s.mu.Unlock()
		return fmt.Errorf("knownhosts read %s: %w", fpPath, readErr)
	}

	// 1. Check OpenSSH Host Certificate (`*ssh.Certificate`) against `@cert-authority` entries!
	if cert, isCert := key.(*ssh.Certificate); isCert {
		// Reject explicitly `@revoked` host keys or signing CAs
		for i := range records {
			rec := &records[i]
			if !rec.valid || !rec.revoked {
				continue
			}
			if bytes.Equal(rec.pubKey.Marshal(), cert.Key.Marshal()) ||
				(cert.SignatureKey != nil && bytes.Equal(rec.pubKey.Marshal(), cert.SignatureKey.Marshal())) {
				s.mu.Unlock()
				return fmt.Errorf("knownhosts: host certificate or CA for %s is revoked", hostTok)
			}
		}

		var matchingCAs [][]byte
		for i := range records {
			rec := &records[i]
			if !rec.valid || rec.revoked || !rec.certAuthority {
				continue
			}
			if hostMatchesPatternList(hostTok, rec.hostsField) || hostMatchesPatternList(bareHost, rec.hostsField) {
				matchingCAs = append(matchingCAs, rec.pubKey.Marshal())
			}
		}
		s.mu.Unlock()

		if len(matchingCAs) > 0 {
			checker := &ssh.CertChecker{
				IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
					ab := auth.Marshal()
					for _, trustedCA := range matchingCAs {
						if bytes.Equal(ab, trustedCA) {
							return true
						}
					}
					return false
				},
			}
			if err := checker.CheckCert(bareHost, cert); err != nil {
				return fmt.Errorf("knownhosts: host certificate check failed for %s: %w", bareHost, err)
			}
			return nil
		}
		// If no `@cert-authority` matched, unwrap the underlying host public key `cert.Key` for standard TOFU/Strict lookup
		key = cert.Key
		s.mu.Lock()
	}

	presentedBytes := key.Marshal()
	presentedB64 := base64.StdEncoding.EncodeToString(presentedBytes)
	presentedFP := ssh.FingerprintSHA256(key)
	presentedType := key.Type()

	// Reject explicitly `@revoked` keys
	for i := range records {
		rec := &records[i]
		if rec.valid && rec.revoked && bytes.Equal(rec.pubKey.Marshal(), presentedBytes) {
			s.mu.Unlock()
			return fmt.Errorf("knownhosts: host key for %s is marked @revoked", hostTok)
		}
	}

	var matchedOtherKey *parsedLine
	exactTrusted := false

	for i := range records {
		rec := &records[i]
		if !rec.valid || rec.revoked || rec.certAuthority {
			continue
		}
		if hostMatchesPatternList(hostTok, rec.hostsField) {
			if bytes.Equal(rec.pubKey.Marshal(), presentedBytes) {
				exactTrusted = true
				break
			}
			if matchedOtherKey == nil {
				matchedOtherKey = rec
			}
		}
	}

	if exactTrusted {
		s.mu.Unlock()
		return nil
	}

	if matchedOtherKey != nil {
		s.mu.Unlock()
		mErr := &KeyMismatchError{
			HostAddr:             addr,
			NormalizedHost:       hostTok,
			IsUnknownHost:        false,
			ExpectedKeyType:      matchedOtherKey.pubKey.Type(),
			ExpectedFingerprint:  ssh.FingerprintSHA256(matchedOtherKey.pubKey),
			PresentedKeyType:     presentedType,
			PresentedFingerprint: presentedFP,
			PresentedAuthorized:  presentedType + " " + presentedB64,
		}
		if mismatchHook != nil {
			mismatchHook(mErr)
		}
		return mErr
	}

	if pol == PolicyStrict {
		s.mu.Unlock()
		uErr := &KeyMismatchError{
			HostAddr:             addr,
			NormalizedHost:       hostTok,
			IsUnknownHost:        true,
			PresentedKeyType:     presentedType,
			PresentedFingerprint: presentedFP,
			PresentedAuthorized:  presentedType + " " + presentedB64,
		}
		if mismatchHook != nil {
			mismatchHook(uErr)
		}
		return uErr
	}

	// PolicyTOFU: Trust on first use & append atomically to known_hosts!
	err := appendHostKeyLocked(fpPath, hostTok, presentedType, presentedB64)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if tofuHook != nil {
		tofuHook(hostTok, presentedType, presentedFP)
	}
	return nil
}

// TrustAndReplaceKey explicitly trusts a newly presented host key (`<type> <base64>`),
// removing any superseded non-CA key lines for `hostToken` and recording the new key in `known_hosts`.
func (s *Store) TrustAndReplaceKey(hostToken, authorizedTypeAndB64 string) error {
	if s == nil {
		return errors.New("knownhosts: store is nil")
	}
	normHost := NormalizeHostToken(hostToken)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(authorizedTypeAndB64)))
	if err != nil {
		return fmt.Errorf("knownhosts parse key: %w", err)
	}
	b64 := base64.StdEncoding.EncodeToString(pub.Marshal())

	s.mu.Lock()
	defer s.mu.Unlock()

	records, readErr := readAllLinesLocked(s.filePath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return fmt.Errorf("knownhosts read %s: %w", s.filePath, readErr)
	}
	var kept []string
	for _, rec := range records {
		if rec.valid && !rec.certAuthority && !rec.revoked && hostMatchesExactOrHashed(normHost, rec.hostsField) {
			continue
		}
		kept = append(kept, rec.raw)
	}
	kept = append(kept, fmt.Sprintf("%s %s %s # myterm-trusted %s",
		normHost, pub.Type(), b64, time.Now().Format("2006-01-02")))
	return writeLinesAtomicLocked(s.filePath, kept)
}

// RemoveEntry deletes a trusted host entry by its ID or exact normalized host pattern (without deleting wildcard rules).
func (s *Store) RemoveEntry(idOrHost string) error {
	if s == nil {
		return errors.New("knownhosts: store is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	records, err := readAllLinesLocked(s.filePath)
	if err != nil {
		return err
	}
	normTarget := NormalizeHostToken(idOrHost)
	var kept []string
	for idx, rec := range records {
		rowID := fmt.Sprintf("kh-%d", idx+1)
		if rec.valid && (rowID == idOrHost || rec.hostsField == idOrHost || (!rec.certAuthority && hostMatchesExactOrHashed(normTarget, rec.hostsField))) {
			continue
		}
		kept = append(kept, rec.raw)
	}
	return writeLinesAtomicLocked(s.filePath, kept)
}

// List returns all valid public key and `@cert-authority` entries currently stored in `known_hosts`.
func (s *Store) List() ([]Entry, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	records, err := readAllLinesLocked(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Entry
	for idx, rec := range records {
		if !rec.valid || rec.revoked {
			continue
		}
		hp := rec.hostsField
		if rec.certAuthority {
			hp = "@cert-authority " + hp
		}
		out = append(out, Entry{
			ID:            fmt.Sprintf("kh-%d", idx+1),
			HostPattern:   hp,
			KeyType:       rec.pubKey.Type(),
			Fingerprint:   ssh.FingerprintSHA256(rec.pubKey),
			PublicKey:     base64.StdEncoding.EncodeToString(rec.pubKey.Marshal()),
			AddedOrSeen:   rec.comment,
			CertAuthority: rec.certAuthority,
		})
	}
	return out, nil
}

type parsedLine struct {
	raw           string
	valid         bool
	revoked       bool
	certAuthority bool
	hostsField    string
	pubKey        ssh.PublicKey
	comment       string
}

func readAllLinesLocked(filePath string) ([]parsedLine, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	const maxKnownHostsLineBytes = 4 << 20
	var out []parsedLine
	br := bufio.NewReaderSize(f, 32*1024)
	for {
		line, rErr := br.ReadString('\n')
		if len(line) > maxKnownHostsLineBytes {
			return nil, errors.New("knownhosts: line exceeds 4 MiB safety limit")
		}
		if len(line) > 0 {
			raw := strings.TrimRight(line, "\r\n")
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				out = append(out, parsedLine{raw: raw})
			} else {
				revoked := false
				certAuthority := false
				work := trimmed
				if strings.HasPrefix(work, "@") {
					parts := strings.Fields(work)
					if len(parts) >= 4 {
						switch parts[0] {
						case "@revoked":
							revoked = true
						case "@cert-authority":
							certAuthority = true
						}
						work = strings.TrimSpace(work[len(parts[0]):])
					}
				}
				fields := strings.Fields(work)
				if len(fields) < 3 {
					out = append(out, parsedLine{raw: raw})
				} else {
					hostsField := fields[0]
					keyLine := strings.Join(fields[1:], " ")
					pub, cmt, _, _, pErr := ssh.ParseAuthorizedKey([]byte(keyLine))
					if pErr != nil {
						out = append(out, parsedLine{raw: raw})
					} else {
						out = append(out, parsedLine{
							raw:           raw,
							valid:         true,
							revoked:       revoked,
							certAuthority: certAuthority,
							hostsField:    hostsField,
							pubKey:        pub,
							comment:       cmt,
						})
					}
				}
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return nil, rErr
		}
	}
	return out, nil
}

func appendHostKeyLocked(filePath, hostTok, keyType, keyB64 string) error {
	if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	line := fmt.Sprintf("%s %s %s # myterm-tofu %s\n", hostTok, keyType, keyB64, time.Now().Format("2006-01-02"))
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeLinesAtomicLocked(filePath string, lines []string) error {
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmpF, err := os.CreateTemp(dir, ".known_hosts-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpF.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	content := strings.Join(lines, "\n")
	if len(lines) > 0 && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if _, err := tmpF.WriteString(content); err != nil {
		_ = tmpF.Close()
		return err
	}
	if err := tmpF.Chmod(0o600); err != nil {
		_ = tmpF.Close()
		return err
	}
	if err := tmpF.Sync(); err != nil {
		_ = tmpF.Close()
		return err
	}
	if err := tmpF.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filePath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// opensshWildcardMatch implements OpenSSH known_hosts wildcard matching where only '*' and '?'
// are wildcards and '[' / ']' (such as in '[host]:2222') are treated as literal characters.
func opensshWildcardMatch(pat, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pat) && (pat[pi] == '?' || pat[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pat) && pat[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx >= 0 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

func hostMatchesHashed(hostTok, patternField string) bool {
	parts := strings.Split(patternField, "|")
	if len(parts) == 4 {
		salt, err1 := base64.StdEncoding.DecodeString(parts[2])
		wantMAC, err2 := base64.StdEncoding.DecodeString(parts[3])
		if err1 == nil && err2 == nil {
			mac := hmac.New(sha1.New, salt)
			_, _ = mac.Write([]byte(hostTok))
			return hmac.Equal(mac.Sum(nil), wantMAC)
		}
	}
	return false
}

func hostMatchesExactOrHashed(hostTok, patternField string) bool {
	if strings.HasPrefix(patternField, "|1|") {
		return hostMatchesHashed(hostTok, patternField)
	}
	if strings.ContainsAny(patternField, "*?!") {
		return false
	}
	for _, pat := range strings.Split(patternField, ",") {
		if strings.ToLower(strings.TrimSpace(pat)) == hostTok {
			return true
		}
	}
	return false
}

func hostMatchesPatternList(hostTok, patternField string) bool {
	if strings.HasPrefix(patternField, "|1|") {
		return hostMatchesHashed(hostTok, patternField)
	}
	matched := false
	for _, pat := range strings.Split(patternField, ",") {
		pat = strings.ToLower(strings.TrimSpace(pat))
		if pat == "" {
			continue
		}
		neg := strings.HasPrefix(pat, "!")
		if neg {
			pat = pat[1:]
		}
		hit := pat == hostTok
		if !hit && strings.ContainsAny(pat, "*?") {
			hit = opensshWildcardMatch(pat, hostTok)
		}
		if neg && hit {
			return false
		}
		if !neg && hit {
			matched = true
		}
	}
	return matched
}
