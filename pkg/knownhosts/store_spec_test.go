// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package knownhosts

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func mustEd25519Key(t *testing.T) (ssh.PublicKey, ssh.Signer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	return sshPub, signer
}

func makeHashedHost(hostTok string, salt []byte) string {
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(hostTok))
	return fmt.Sprintf("|1|%s|%s",
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(mac.Sum(nil)))
}

func TestKnownHostsPoliciesAndMITM(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts")
	t.Setenv("MYTERM_KNOWN_HOSTS", khPath)
	if DefaultPath() != khPath {
		t.Fatalf("DefaultPath mismatch: got %q want %q", DefaultPath(), khPath)
	}

	// Nil store guards.
	var nilStore *Store
	nilStore.SetPath("/x")
	nilStore.SetPolicy(PolicyStrict)
	nilStore.SetCallbacks(nil, nil)
	if nilStore.Policy() != PolicyTOFU {
		t.Fatalf("nil policy should default to TOFU")
	}
	if err := nilStore.AddCertAuthority("*", ""); err == nil {
		t.Fatalf("expected error on nil store AddCertAuthority")
	}
	if err := nilStore.TrustAndReplaceKey("h", ""); err == nil {
		t.Fatalf("expected error on nil store TrustAndReplaceKey")
	}
	if err := nilStore.RemoveEntry("h"); err == nil {
		t.Fatalf("expected error on nil store RemoveEntry")
	}
	if list, err := nilStore.List(); err != nil || list != nil {
		t.Fatalf("expected nil/nil on nil store List")
	}
	if err := nilStore.HostKeyCallback()("h:22", nil, nil); err == nil {
		t.Fatalf("expected fail-closed error on nil store HostKeyCallback")
	}

	pub1, _ := mustEd25519Key(t)
	pub2, _ := mustEd25519Key(t)

	// NewStore defaults and getters/setters.
	s := NewStore("", "")
	if s.Path() != khPath || s.Policy() != PolicyTOFU {
		t.Fatalf("unexpected defaults: path=%q pol=%q", s.Path(), s.Policy())
	}
	altPath := filepath.Join(dir, "alt_known_hosts")
	s.SetPath(altPath)
	s.SetPolicy(PolicyStrict)
	if s.Path() != altPath || s.Policy() != PolicyStrict {
		t.Fatalf("setters did not update state")
	}

	// List on non-existent file returns empty without error.
	if entries, err := s.List(); err != nil || len(entries) != 0 {
		t.Fatalf("expected empty list for missing file, got %v %v", entries, err)
	}

	var mismatchSeen *KeyMismatchError
	var tofuHost string
	s.SetCallbacks(
		func(err *KeyMismatchError) { mismatchSeen = err },
		func(hostTok, _, _ string) { tofuHost = hostTok },
	)

	// Strict rejects unknown host with typed KeyMismatchError.
	err := s.Verify("Example.COM:2222", pub1)
	var km *KeyMismatchError
	if !errors.As(err, &km) || !km.IsUnknownHost || km.NormalizedHost != "[example.com]:2222" {
		t.Fatalf("expected strict unknown KeyMismatchError, got %v", err)
	}
	if !strings.Contains(km.Error(), "untrusted SSH host") || mismatchSeen == nil {
		t.Fatalf("unexpected strict mismatch error text: %q", km.Error())
	}

	// AcceptAny allows everything.
	s.SetPolicy(PolicyAcceptAny)
	if err := s.Verify("example.com:2222", pub1); err != nil {
		t.Fatalf("accept-any should allow unknown host: %v", err)
	}

	// TOFU records first key and verifies on repeat.
	s.SetPolicy(PolicyTOFU)
	cb := s.HostKeyCallback()
	remote := &net.TCPAddr{IP: net.ParseIP("198.51.100.1"), Port: 2222}
	if err := cb("", remote, pub1); err != nil {
		t.Fatalf("TOFU first verify failed: %v", err)
	}
	if tofuHost != "[198.51.100.1]:2222" {
		t.Fatalf("expected tofu callback host, got %q", tofuHost)
	}
	if err := s.Verify("198.51.100.1:2222", pub1); err != nil {
		t.Fatalf("TOFU repeat verify failed: %v", err)
	}

	// MITM key mismatch returns typed KeyMismatchError with both fingerprints.
	err = s.Verify("198.51.100.1:2222", pub2)
	if !errors.As(err, &km) || km.IsUnknownHost {
		t.Fatalf("expected MITM mismatch error, got %v", err)
	}
	if km.ExpectedFingerprint != ssh.FingerprintSHA256(pub1) || km.PresentedFingerprint != ssh.FingerprintSHA256(pub2) {
		t.Fatalf("fingerprint mismatch in error: %+v", km)
	}
	if !strings.Contains(km.Error(), "REMOTE HOST IDENTIFICATION HAS CHANGED") {
		t.Fatalf("unexpected MITM error text: %q", km.Error())
	}

	// TrustAndReplaceKey rotates key.
	auth2 := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub2)))
	if err := s.TrustAndReplaceKey("198.51.100.1:2222", auth2); err != nil {
		t.Fatalf("TrustAndReplaceKey failed: %v", err)
	}
	if err := s.Verify("198.51.100.1:2222", pub2); err != nil {
		t.Fatalf("verify rotated key failed: %v", err)
	}

	// List & RemoveEntry.
	entries, err := s.List()
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 entry, got %d err=%v", len(entries), err)
	}
	if err := s.RemoveEntry(entries[0].ID); err != nil {
		t.Fatalf("RemoveEntry failed: %v", err)
	}
	entries, err = s.List()
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected 0 entries after removal, got %d err=%v", len(entries), err)
	}
}

func TestCertAuthorityRevokedAndHashedHosts(t *testing.T) {
	dir := t.TempDir()
	khPath := filepath.Join(dir, "known_hosts")
	s := NewStore(khPath, PolicyStrict)

	caPub, caSigner := mustEd25519Key(t)
	hostPub, _ := mustEd25519Key(t)
	revokedPub, _ := mustEd25519Key(t)

	// Invalid CA key rejected.
	if err := s.AddCertAuthority("*.corp.internal", "not-a-valid-key"); err == nil {
		t.Fatalf("expected error on invalid CA key")
	}

	caAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(caPub)))
	if err := s.AddCertAuthority("*.corp.internal", caAuth); err != nil {
		t.Fatalf("AddCertAuthority failed: %v", err)
	}

	// Append hashed host, negated wildcard, blank/comment/malformed lines, and @revoked key.
	salt := []byte("0123456789abcdef")
	hashedTok := makeHashedHost("hashed.example.org", salt)
	hostB64 := base64.StdEncoding.EncodeToString(hostPub.Marshal())
	revB64 := base64.StdEncoding.EncodeToString(revokedPub.Marshal())
	extra := strings.Join([]string{
		"",
		"# comment line",
		"shortline",
		"badkey.example.com ssh-ed25519 !!!invalid!!!",
		fmt.Sprintf("%s %s %s # hashed", hashedTok, hostPub.Type(), hostB64),
		fmt.Sprintf("!blocked.glob.example,*.glob.example %s %s # glob", hostPub.Type(), hostB64),
		fmt.Sprintf("@revoked * %s %s # compromised", revokedPub.Type(), revB64),
		"",
	}, "\n")
	f, err := os.OpenFile(khPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open known_hosts: %v", err)
	}
	_, _ = f.WriteString(extra)
	_ = f.Close()

	// Hashed host matches.
	if err := s.Verify("hashed.example.org:22", hostPub); err != nil {
		t.Fatalf("hashed host verify failed: %v", err)
	}
	// Glob match works, negated host excluded.
	if err := s.Verify("ok.glob.example:22", hostPub); err != nil {
		t.Fatalf("glob host verify failed: %v", err)
	}
	if err := s.Verify("blocked.glob.example:22", hostPub); err == nil {
		t.Fatalf("negated host should not match")
	}
	// @revoked rejected.
	if err := s.Verify("any.example:22", revokedPub); err == nil || !strings.Contains(err.Error(), "@revoked") {
		t.Fatalf("expected @revoked error, got %v", err)
	}

	// Host Certificate signed by @cert-authority.
	cert := &ssh.Certificate{
		Key:             hostPub,
		CertType:        ssh.HostCert,
		ValidPrincipals: []string{"web01.corp.internal"},
		ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	if err := s.Verify("web01.corp.internal:22", cert); err != nil {
		t.Fatalf("valid host cert verify failed: %v", err)
	}
	// Wrong principal fails cert check.
	if err := s.Verify("other.corp.internal:22", cert); err == nil {
		t.Fatalf("expected cert check failure for wrong principal")
	}

	// List includes @cert-authority and excludes @revoked.
	list, err := s.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	foundCA := false
	for _, e := range list {
		if e.CertAuthority && strings.HasPrefix(e.HostPattern, "@cert-authority ") {
			foundCA = true
		}
	}
	if !foundCA {
		t.Fatalf("expected @cert-authority entry in List: %+v", list)
	}
}

func TestConcurrentTOFUWrites(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(filepath.Join(dir, "known_hosts"), PolicyTOFU)

	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pub, _ := mustEd25519Key(t)
			if err := s.Verify(fmt.Sprintf("host-%d.example.local:22", idx), pub); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent TOFU error: %v", err)
	}
	list, err := s.List()
	if err != nil || len(list) != n {
		t.Fatalf("expected %d TOFU entries, got %d err=%v", n, len(list), err)
	}
}

func FuzzParseKnownHosts(f *testing.F) {
	f.Add("host1,host2 ssh-ed25519 AAAA\n# comment\n@revoked * ssh-ed25519 BBBB\n")
	f.Add("|1|c2FsdA==|bWFj ssh-ed25519 AAAA\n")
	f.Add("host.example.com")
	f.Fuzz(func(t *testing.T, content string) {
		fp := filepath.Join(t.TempDir(), "kh")
		if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
			return
		}
		_, _ = readAllLinesLocked(fp)
		_ = hostMatchesPatternList("web.example.com", strings.TrimSpace(content))
		_ = NormalizeHostToken(content)
	})
}
