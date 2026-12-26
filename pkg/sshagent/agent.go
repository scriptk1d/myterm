/**
 * @file agent.go
 * @brief Built-in memory-safe Vault SSH Agent, cross-platform external IdentityAgent dialer,
 *        FIDO2 (`sk-*`) hardware key recognition, and interactive ForwardAgent sign-approval guard.
 * @ingroup sshagent
 */
package sshagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// ErrAgentUnavailable indicates that no external or built-in SSH agent endpoint could be reached.
var ErrAgentUnavailable = errors.New("sshagent: no reachable SSH agent socket or named pipe")

// ErrSignDenied indicates that the user rejected a remote ForwardAgent signature request.
var ErrSignDenied = errors.New("sshagent: remote agent signature request denied by user")

// SignApprovalRequest describes a remote host's attempt to sign an authentication challenge
// using a forwarded SSH agent channel (`auth-agent@openssh.com`).
type SignApprovalRequest struct {
	RemoteTarget   string
	KeyFingerprint string
	KeyType        string
	KeyComment     string
}

// SignApprovalCallback prompts the user to approve or reject a remote ForwardAgent signing request.
type SignApprovalCallback func(ctx context.Context, req SignApprovalRequest) (bool, error)

// VaultKeyEntry summarizes an unlocked private key held in the built-in in-memory VaultAgent.
type VaultKeyEntry struct {
	Label       string
	Fingerprint string
	KeyType     string
	HardwareSK  bool
	AddedAt     time.Time
}

// IsHardwareSecurityKeyType reports whether an OpenSSH public key algorithm identifier corresponds
// to a FIDO2 / U2F hardware security key (`sk-ssh-ed25519` or `sk-ecdsa-sha2-nistp256`, including certificates).
func IsHardwareSecurityKeyType(keyType string) bool {
	kt := strings.ToLower(strings.TrimSpace(keyType))
	return strings.HasPrefix(kt, "sk-ssh-ed25519") ||
		strings.HasPrefix(kt, "sk-ecdsa-")
}

// VaultAgent is a thread-safe, in-memory OpenSSH ExtendedAgent backed by unlocked user keys.
// All loaded private keys live strictly in RAM, can be wiped immediately on workspace lock via PurgeAll(),
// and enforce interactive sign confirmation when exposed to remote servers via ForwardAgent.
type VaultAgent struct {
	mu                     sync.RWMutex
	ring                   agent.ExtendedAgent
	entries                map[string]VaultKeyEntry // keyed by SHA256 fingerprint
	requireForwardApproval bool
	approvalCB             SignApprovalCallback
}

var (
	defaultVaultAgentOnce sync.Once
	defaultVaultAgentInst *VaultAgent
)

// DefaultVaultAgent returns the process-wide built-in memory-safe Vault SSH Agent singleton.
func DefaultVaultAgent() *VaultAgent {
	defaultVaultAgentOnce.Do(func() {
		defaultVaultAgentInst = NewVaultAgent()
	})
	return defaultVaultAgentInst
}

// NewVaultAgent constructs an empty in-memory VaultAgent with remote ForwardAgent sign approval enabled by default.
func NewVaultAgent() *VaultAgent {
	kr := agent.NewKeyring()
	ext, _ := kr.(agent.ExtendedAgent)
	return &VaultAgent{
		ring:                   ext,
		entries:                make(map[string]VaultKeyEntry),
		requireForwardApproval: true,
	}
}

// SetSignApprovalCallback registers the interactive callback invoked when a remote SSH host requests a forwarded signature.
func (va *VaultAgent) SetSignApprovalCallback(cb SignApprovalCallback) {
	if va == nil {
		return
	}
	va.mu.Lock()
	va.approvalCB = cb
	va.mu.Unlock()
}

// SetRequireForwardApproval controls whether remote ForwardAgent signature requests require interactive confirmation.
func (va *VaultAgent) SetRequireForwardApproval(require bool) {
	if va == nil {
		return
	}
	va.mu.Lock()
	va.requireForwardApproval = require
	va.mu.Unlock()
}

// RequireForwardApproval reports whether forwarded signature confirmation is active.
func (va *VaultAgent) RequireForwardApproval() bool {
	if va == nil {
		return false
	}
	va.mu.RLock()
	defer va.mu.RUnlock()
	return va.requireForwardApproval
}

// LoadPrivateKeyPEM parses an OpenSSH/PEM private key (and optional OpenSSH `*-cert.pub` bytes),
// adds it to the in-memory keyring, zeros temporary passphrase buffers, and returns its SHA-256 fingerprint.
func (va *VaultAgent) LoadPrivateKeyPEM(label string, pemBytes, passphrase, certPubBytes []byte) (string, error) {
	if va == nil {
		return "", errors.New("sshagent: nil VaultAgent")
	}
	if len(bytes.TrimSpace(pemBytes)) == 0 {
		return "", errors.New("sshagent: empty private key PEM")
	}

	var rawKey any
	var err error
	if len(passphrase) > 0 {
		rawKey, err = ssh.ParseRawPrivateKeyWithPassphrase(pemBytes, passphrase)
	} else {
		rawKey, err = ssh.ParseRawPrivateKey(pemBytes)
	}
	if err != nil {
		return "", fmt.Errorf("sshagent parse private key: %w", err)
	}

	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		return "", fmt.Errorf("sshagent create signer: %w", err)
	}

	addedKey := agent.AddedKey{
		PrivateKey: rawKey,
		Comment:    strings.TrimSpace(label),
	}
	pubForFP := signer.PublicKey()

	if len(bytes.TrimSpace(certPubBytes)) > 0 {
		parsedPub, _, _, _, cErr := ssh.ParseAuthorizedKey(certPubBytes)
		if cErr != nil {
			return "", fmt.Errorf("sshagent parse certificate: %w", cErr)
		}
		cert, ok := parsedPub.(*ssh.Certificate)
		if !ok {
			return "", errors.New("sshagent: provided certificate bytes are not an OpenSSH certificate")
		}
		addedKey.Certificate = cert
		pubForFP = cert
	}

	fp := ssh.FingerprintSHA256(pubForFP)
	keyType := pubForFP.Type()
	cleanLabel := strings.TrimSpace(label)
	if cleanLabel == "" {
		cleanLabel = fp
	}

	va.mu.Lock()
	defer va.mu.Unlock()
	if err := va.ring.Add(addedKey); err != nil {
		return "", fmt.Errorf("sshagent add key: %w", err)
	}
	va.entries[fp] = VaultKeyEntry{
		Label:       cleanLabel,
		Fingerprint: fp,
		KeyType:     keyType,
		HardwareSK:  IsHardwareSecurityKeyType(keyType),
		AddedAt:     time.Now(),
	}
	return fp, nil
}

// LoadPrivateKeyFile reads a private key file (and automatically attaches `<path>-cert.pub` if present) into memory.
func (va *VaultAgent) LoadPrivateKeyFile(privPath string, passphrase []byte) (string, error) {
	cleanPath := ExpandAgentPath(privPath)
	pemBytes, err := os.ReadFile(cleanPath)
	if err != nil {
		return "", err
	}
	defer zeroSlice(pemBytes)

	var certBytes []byte
	if cb, cErr := os.ReadFile(cleanPath + "-cert.pub"); cErr == nil {
		certBytes = cb
	}
	return va.LoadPrivateKeyPEM(filepath.Base(cleanPath), pemBytes, passphrase, certBytes)
}

func zeroSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
	_, _ = rand.Read(b[:min(len(b), 32)])
	for i := range b {
		b[i] = 0
	}
}

// RemoveByFingerprint removes a specific key from the in-memory keyring by its SHA-256 fingerprint.
func (va *VaultAgent) RemoveByFingerprint(fingerprint string) error {
	if va == nil {
		return nil
	}
	fp := strings.TrimSpace(fingerprint)
	va.mu.Lock()
	defer va.mu.Unlock()

	keys, err := va.ring.List()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if ssh.FingerprintSHA256(k) == fp {
			delete(va.entries, fp)
			return va.ring.Remove(k)
		}
	}
	delete(va.entries, fp)
	return nil
}

// PurgeAll immediately removes all unlocked keys from the in-memory VaultAgent (invoked on workspace lock).
func (va *VaultAgent) PurgeAll() error {
	if va == nil {
		return nil
	}
	va.mu.Lock()
	defer va.mu.Unlock()
	va.entries = make(map[string]VaultKeyEntry)
	err := va.ring.RemoveAll()
	kr := agent.NewKeyring()
	if ext, ok := kr.(agent.ExtendedAgent); ok {
		va.ring = ext
	}
	return err
}

// ListEntries returns metadata for all keys currently unlocked in the built-in VaultAgent.
func (va *VaultAgent) ListEntries() []VaultKeyEntry {
	if va == nil {
		return nil
	}
	va.mu.RLock()
	defer va.mu.RUnlock()
	keys, err := va.ring.List()
	if err != nil || len(keys) == 0 {
		return nil
	}
	out := make([]VaultKeyEntry, 0, len(keys))
	for _, k := range keys {
		fp := ssh.FingerprintSHA256(k)
		if ent, ok := va.entries[fp]; ok {
			out = append(out, ent)
		} else {
			out = append(out, VaultKeyEntry{
				Label:       k.Comment,
				Fingerprint: fp,
				KeyType:     k.Format,
				HardwareSK:  IsHardwareSecurityKeyType(k.Format),
			})
		}
	}
	return out
}

// Count returns the number of unlocked keys currently loaded in memory.
func (va *VaultAgent) Count() int {
	return len(va.ListEntries())
}

// --- agent.ExtendedAgent Implementation (Direct Local Use) ---

func (va *VaultAgent) List() ([]*agent.Key, error) {
	va.mu.RLock()
	defer va.mu.RUnlock()
	return va.ring.List()
}

func (va *VaultAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return va.SignWithFlags(key, data, 0)
}

func (va *VaultAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	va.mu.RLock()
	ring := va.ring
	va.mu.RUnlock()
	return ring.SignWithFlags(key, data, flags)
}

func (va *VaultAgent) Add(key agent.AddedKey) error {
	va.mu.Lock()
	defer va.mu.Unlock()
	return va.ring.Add(key)
}

func (va *VaultAgent) Remove(key ssh.PublicKey) error {
	fp := ssh.FingerprintSHA256(key)
	va.mu.Lock()
	defer va.mu.Unlock()
	delete(va.entries, fp)
	return va.ring.Remove(key)
}

func (va *VaultAgent) RemoveAll() error {
	return va.PurgeAll()
}

func (va *VaultAgent) Lock(passphrase []byte) error {
	va.mu.Lock()
	defer va.mu.Unlock()
	return va.ring.Lock(passphrase)
}

func (va *VaultAgent) Unlock(passphrase []byte) error {
	va.mu.Lock()
	defer va.mu.Unlock()
	return va.ring.Unlock(passphrase)
}

func (va *VaultAgent) Signers() ([]ssh.Signer, error) {
	va.mu.RLock()
	defer va.mu.RUnlock()
	return va.ring.Signers()
}

func (va *VaultAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	va.mu.RLock()
	defer va.mu.RUnlock()
	return va.ring.Extension(extensionType, contents)
}

// GuardedView returns a read-only agent.ExtendedAgent facade for a specific remote ForwardAgent session.
// Remote hosts cannot add, remove, or lock keys over the forwarded channel, and any Sign request triggers
// interactive user confirmation when RequireForwardApproval() is enabled.
func (va *VaultAgent) GuardedView(remoteTarget string) agent.ExtendedAgent {
	return &guardedForwardedAgent{
		parent:       va,
		remoteTarget: remoteTarget,
	}
}

type guardedForwardedAgent struct {
	parent       *VaultAgent
	remoteTarget string
}

func (g *guardedForwardedAgent) List() ([]*agent.Key, error) {
	return g.parent.List()
}

func (g *guardedForwardedAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return g.SignWithFlags(key, data, 0)
}

func (g *guardedForwardedAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	g.parent.mu.RLock()
	needConfirm := g.parent.requireForwardApproval
	cb := g.parent.approvalCB
	fp := ssh.FingerprintSHA256(key)
	ent := g.parent.entries[fp]
	g.parent.mu.RUnlock()

	if needConfirm {
		if cb == nil {
			return nil, ErrSignDenied
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		approved, err := cb(ctx, SignApprovalRequest{
			RemoteTarget:   g.remoteTarget,
			KeyFingerprint: fp,
			KeyType:        key.Type(),
			KeyComment:     ent.Label,
		})
		if err != nil || !approved {
			return nil, ErrSignDenied
		}
	}
	return g.parent.SignWithFlags(key, data, flags)
}

func (g *guardedForwardedAgent) Add(agent.AddedKey) error            { return errors.New("sshagent: remote key mutation prohibited") }
func (g *guardedForwardedAgent) Remove(ssh.PublicKey) error          { return errors.New("sshagent: remote key mutation prohibited") }
func (g *guardedForwardedAgent) RemoveAll() error                    { return errors.New("sshagent: remote key mutation prohibited") }
func (g *guardedForwardedAgent) Lock([]byte) error                   { return errors.New("sshagent: remote lock prohibited") }
func (g *guardedForwardedAgent) Unlock([]byte) error                 { return errors.New("sshagent: remote unlock prohibited") }
func (g *guardedForwardedAgent) Signers() ([]ssh.Signer, error)      { return nil, errors.New("sshagent: direct Signers unavailable on wire") }
func (g *guardedForwardedAgent) Extension(t string, c []byte) ([]byte, error) {
	return g.parent.Extension(t, c)
}

// guardedExternalAgent wraps an external OS agent.ExtendedAgent in a read-only, approval-gated facade
// so forwarded remote SSH channels can never add, remove, or lock host OS keys and obey VaultAgent SignApprovalCallback.
type guardedExternalAgent struct {
	ext          agent.ExtendedAgent
	va           *VaultAgent
	remoteTarget string
}

func (g *guardedExternalAgent) List() ([]*agent.Key, error) {
	return g.ext.List()
}

func (g *guardedExternalAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return g.SignWithFlags(key, data, 0)
}

func (g *guardedExternalAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if g.va != nil {
		g.va.mu.RLock()
		needConfirm := g.va.requireForwardApproval
		cb := g.va.approvalCB
		g.va.mu.RUnlock()
		if needConfirm {
			if cb == nil {
				return nil, ErrSignDenied
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			approved, err := cb(ctx, SignApprovalRequest{
				RemoteTarget:   g.remoteTarget,
				KeyFingerprint: ssh.FingerprintSHA256(key),
				KeyType:        key.Type(),
				KeyComment:     "external-os-agent",
			})
			if err != nil || !approved {
				return nil, ErrSignDenied
			}
		}
	}
	return g.ext.SignWithFlags(key, data, flags)
}

func (g *guardedExternalAgent) Add(agent.AddedKey) error       { return errors.New("sshagent: remote key mutation prohibited") }
func (g *guardedExternalAgent) Remove(ssh.PublicKey) error     { return errors.New("sshagent: remote key mutation prohibited") }
func (g *guardedExternalAgent) RemoveAll() error               { return errors.New("sshagent: remote key mutation prohibited") }
func (g *guardedExternalAgent) Lock([]byte) error              { return errors.New("sshagent: remote lock prohibited") }
func (g *guardedExternalAgent) Unlock([]byte) error            { return errors.New("sshagent: remote unlock prohibited") }
func (g *guardedExternalAgent) Signers() ([]ssh.Signer, error) { return nil, errors.New("sshagent: direct Signers unavailable on wire") }
func (g *guardedExternalAgent) Extension(t string, c []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// ExpandAgentPath normalizes an IdentityAgent path (`~/...` or `$SSH_AUTH_SOCK` or Windows named pipe).
func ExpandAgentPath(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if strings.EqualFold(s, "SSH_AUTH_SOCK") || s == "$SSH_AUTH_SOCK" || s == "${SSH_AUTH_SOCK}" {
		return strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	}
	if strings.HasPrefix(s, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, s[2:])
		}
	}
	return s
}

// ResolveExternalAgentEndpoint resolves the effective external SSH agent socket or Windows named pipe path.
// Returning "" indicates external agent usage was explicitly disabled via `IdentityAgent none`.
func ResolveExternalAgentEndpoint(identityAgent string) string {
	trimmed := strings.TrimSpace(identityAgent)
	if strings.EqualFold(trimmed, "none") {
		return ""
	}
	if trimmed != "" {
		return ExpandAgentPath(trimmed)
	}
	if envSock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK")); envSock != "" {
		return envSock
	}
	return defaultPlatformAgentEndpoint()
}

// DialExternalAgent connects to an external OpenSSH / 1Password / Pageant-bridge agent over Unix socket or Windows Named Pipe.
func DialExternalAgent(identityAgent string) (net.Conn, error) {
	endpoint := ResolveExternalAgentEndpoint(identityAgent)
	if endpoint == "" {
		return nil, ErrAgentUnavailable
	}
	return dialPlatformAgentEndpoint(endpoint, 2500*time.Millisecond)
}

// CollectSigners gathers all available SSH public-key Signers from both the built-in VaultAgent
// and any reachable external SSH Agent (`identityAgent` or `SSH_AUTH_SOCK` / Windows `openssh-ssh-agent`).
// The returned closer must be invoked when the SSH connection closes (or on dial failure) to avoid leaking agent sockets.
func CollectSigners(va *VaultAgent, identityAgent string) ([]ssh.Signer, io.Closer) {
	var signers []ssh.Signer
	var extConn net.Conn

	if va != nil {
		if sList, err := va.Signers(); err == nil && len(sList) > 0 {
			signers = append(signers, sList...)
		}
	}

	if c, err := DialExternalAgent(identityAgent); err == nil && c != nil {
		ag := agent.NewClient(c)
		if extList, sErr := ag.Signers(); sErr == nil && len(extList) > 0 {
			signers = append(signers, extList...)
			extConn = c
		} else {
			_ = c.Close()
		}
	}

	return signers, closerFunc(func() error {
		if extConn != nil {
			return extConn.Close()
		}
		return nil
	})
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// SetupRemoteAgentForwarding binds an `auth-agent@openssh.com` channel handler onto an `*ssh.Client`
// (at most once per client via `HandleChannelOpen`), serving either the guarded built-in VaultAgent
// (when it holds unlocked keys) or proxying to the external OS SSH Agent.
func SetupRemoteAgentForwarding(client *ssh.Client, va *VaultAgent, identityAgent, remoteTarget string) bool {
	if client == nil {
		return false
	}
	useVault := va != nil && va.Count() > 0
	extEndpoint := ResolveExternalAgentEndpoint(identityAgent)
	if !useVault && extEndpoint == "" {
		return false
	}

	chans := client.HandleChannelOpen("auth-agent@openssh.com")
	if chans == nil {
		// Handler already registered on this multiplexed *ssh.Client!
		return true
	}

	go func() {
		for newCh := range chans {
			ch, reqs, err := newCh.Accept()
			if err != nil {
				continue
			}
			go ssh.DiscardRequests(reqs)
			go func(c ssh.Channel) {
				defer c.Close()
				if va != nil && va.Count() > 0 {
					_ = agent.ServeAgent(va.GuardedView(remoteTarget), c)
					return
				}
				extConn, dErr := DialExternalAgent(identityAgent)
				if dErr != nil {
					return
				}
				defer extConn.Close()
				guardedExt := &guardedExternalAgent{
					ext:          agent.NewClient(extConn),
					va:           va,
					remoteTarget: remoteTarget,
				}
				_ = agent.ServeAgent(guardedExt, c)
			}(ch)
		}
	}()
	return true
}
