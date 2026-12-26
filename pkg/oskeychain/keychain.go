/**
 * @file keychain.go
 * @brief Zero-CGO native OS Keychain / Secret Service / Windows DPAPI integration for persisting
 *        or auto-unlocking the `myterm` Vault master encryption secret without storing plaintext keys alongside `vault.json`.
 *        Supports:
 *          - macOS Keychain (`security add-generic-password` / `find-generic-password` / `delete-generic-password`)
 *          - Linux Freedesktop Secret Service (`secret-tool store` / `lookup` / `clear` — GNOME Keyring, KDE Wallet 6, KeePassXC)
 *          - Windows Data Protection API (`ProtectedData::Protect(..., CurrentUser)` stored in `%LOCALAPPDATA%\myterm\dpapi-*.bin`)
 * @ingroup oskeychain
 */
package oskeychain

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"myterm/pkg/sysfallback"
)

const (
	// DefaultService is the OS keychain service / schema label used by myterm.
	DefaultService = "io.myterm.vault"
	// DefaultAccount is the default keychain account identifier for the vault master key.
	DefaultAccount = "vault-master-key"
)

// ErrNotFound indicates that no secret is currently stored in the OS keychain for the requested service/account.
var ErrNotFound = errors.New("oskeychain: secret not found in OS keychain")

// Backend abstracts platform credential storage and allows deterministic in-memory unit testing.
type Backend interface {
	Name() string
	Available() bool
	Store(service, account, secret string) error
	Load(service, account string) (string, error)
	Delete(service, account string) error
}

var (
	backendMu     sync.RWMutex
	activeBackend Backend
)

func init() {
	activeBackend = detectDefaultBackend()
}

// SetOverrideBackend overrides the active OS keychain backend (used by tests or custom enterprise providers).
func SetOverrideBackend(b Backend) {
	SetBackend(b)
}

// Store saves `secret` under `(service, account)` in the active OS keychain backend.
func Store(service, account, secret string) error {
	if secret == "" {
		return errors.New("oskeychain: cannot store empty secret")
	}
	if strings.TrimSpace(service) == "" {
		service = DefaultService
	}
	return ActiveBackend().Store(service, account, secret)
}

// Load retrieves the stored secret for `(service, account)` from the active OS keychain backend.
func Load(service, account string) (string, error) {
	if strings.TrimSpace(service) == "" {
		service = DefaultService
	}
	return ActiveBackend().Load(service, account)
}

// Delete removes any stored secret for `(service, account)` from the active OS keychain backend.
func Delete(service, account string) error {
	if strings.TrimSpace(service) == "" {
		service = DefaultService
	}
	return ActiveBackend().Delete(service, account)
}

// SetBackend overrides the active OS keychain backend (used by tests or custom enterprise providers).
func SetBackend(b Backend) {
	backendMu.Lock()
	defer backendMu.Unlock()
	if b == nil {
		activeBackend = detectDefaultBackend()
		return
	}
	activeBackend = b
}

// ActiveBackend returns the currently configured OS keychain backend.
func ActiveBackend() Backend {
	backendMu.RLock()
	defer backendMu.RUnlock()
	return activeBackend
}

// BackendName returns the human-readable name of the active OS keychain provider.
func BackendName() string {
	return ActiveBackend().Name()
}

// Available reports whether the current host environment has an operational OS keychain provider.
func Available() bool {
	return ActiveBackend().Available()
}

// StoreMasterKey saves the vault master password in the host OS keychain.
func StoreMasterKey(secret string) error {
	if secret == "" {
		return errors.New("oskeychain: cannot store empty secret")
	}
	return ActiveBackend().Store(DefaultService, DefaultAccount, secret)
}

// LoadMasterKey retrieves the vault master password from the host OS keychain.
func LoadMasterKey() (string, error) {
	return ActiveBackend().Load(DefaultService, DefaultAccount)
}

// DeleteMasterKey removes any stored vault master password from the host OS keychain.
func DeleteMasterKey() error {
	return ActiveBackend().Delete(DefaultService, DefaultAccount)
}

func detectDefaultBackend() Backend {
	switch runtime.GOOS {
	case "darwin":
		return macOSKeychainBackend{}
	case "windows":
		return windowsDPAPIBackend{}
	default:
		return linuxSecretToolBackend{}
	}
}

// --- In-Memory Test Backend ---

// MemoryBackend is a thread-safe in-memory Backend implementation for headless automated tests.
type MemoryBackend struct {
	mu    sync.RWMutex
	items map[string]string
}

// NewMemoryBackend creates an empty in-memory keychain backend.
func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{items: make(map[string]string)}
}

func (m *MemoryBackend) Name() string    { return "In-Memory Test Keychain" }
func (m *MemoryBackend) Available() bool { return true }

func (m *MemoryBackend) Store(service, account, secret string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[service+":"+account] = secret
	return nil
}

func (m *MemoryBackend) Load(service, account string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.items[service+":"+account]
	if !ok || v == "" {
		return "", ErrNotFound
	}
	return v, nil
}

func (m *MemoryBackend) Delete(service, account string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.items, service+":"+account)
	return nil
}

// --- Linux Freedesktop Secret Service (`secret-tool`) ---

type linuxSecretToolBackend struct{}

func (linuxSecretToolBackend) Name() string {
	return "Freedesktop Secret Service (GNOME Keyring / KWallet)"
}

func (linuxSecretToolBackend) Available() bool {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return false
	}
	_, err := exec.LookPath("secret-tool")
	return err == nil
}

func (b linuxSecretToolBackend) Store(service, account, secret string) error {
	if !b.Available() {
		return errors.New("oskeychain: secret-tool or D-Bus session bus unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "secret-tool", "store", "--label=myterm Vault Master Key", "service", service, "account", account)
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Stdin = strings.NewReader(secret)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("oskeychain: secret-tool store: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (b linuxSecretToolBackend) Load(service, account string) (string, error) {
	if !b.Available() {
		return "", ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "secret-tool", "lookup", "service", service, "account", account)
	sysfallback.HideSubprocessWindow(cmd)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", ErrNotFound
	}
	val := strings.TrimRight(stdout.String(), "\r\n")
	if val == "" {
		return "", ErrNotFound
	}
	return val, nil
}

func (b linuxSecretToolBackend) Delete(service, account string) error {
	if !b.Available() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "secret-tool", "clear", "service", service, "account", account)
	sysfallback.HideSubprocessWindow(cmd)
	_ = cmd.Run()
	return nil
}

// --- macOS Keychain (`security`) ---

type macOSKeychainBackend struct{}

func (macOSKeychainBackend) Name() string { return "macOS Keychain" }

func (macOSKeychainBackend) Available() bool {
	_, err := exec.LookPath("security")
	return err == nil
}

func quoteMacSecurityStdinArg(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

func (b macOSKeychainBackend) Store(service, account, secret string) error {
	if !b.Available() {
		return errors.New("oskeychain: macOS security tool unavailable")
	}
	if strings.ContainsAny(service, "\r\n\x00") || strings.ContainsAny(account, "\r\n\x00") {
		return errors.New("oskeychain: invalid control character in keychain service or account")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	// Pipe `add-generic-password ... -X <hex>` over `security -i` stdin so the vault master key NEVER appears in process argv / ps / KERN_PROCARGS2.
	secretBytes := []byte(secret)
	hexBuf := make([]byte, hex.EncodedLen(len(secretBytes)))
	hex.Encode(hexBuf, secretBytes)
	clear(secretBytes)
	defer clear(hexBuf)

	var stdinBuf bytes.Buffer
	stdinBuf.WriteString("add-generic-password -U -s ")
	stdinBuf.WriteString(quoteMacSecurityStdinArg(service))
	stdinBuf.WriteString(" -a ")
	stdinBuf.WriteString(quoteMacSecurityStdinArg(account))
	stdinBuf.WriteString(" -X ")
	stdinBuf.Write(hexBuf)
	stdinBuf.WriteByte('\n')
	rawCmdBytes := stdinBuf.Bytes()
	defer clear(rawCmdBytes)

	cmd := exec.CommandContext(ctx, "security", "-i")
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Stdin = bytes.NewReader(rawCmdBytes)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("oskeychain: macOS security store: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (b macOSKeychainBackend) Load(service, account string) (string, error) {
	if !b.Available() {
		return "", ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "security", "find-generic-password", "-s", service, "-a", account, "-w")
	sysfallback.HideSubprocessWindow(cmd)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", ErrNotFound
	}
	raw := strings.TrimRight(stdout.String(), "\r\n")
	if raw == "" {
		return "", ErrNotFound
	}
	if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) > 0 {
		return string(decoded), nil
	}
	return raw, nil
}

func (b macOSKeychainBackend) Delete(service, account string) error {
	if !b.Available() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "security", "delete-generic-password", "-s", service, "-a", account)
	sysfallback.HideSubprocessWindow(cmd)
	_ = cmd.Run()
	return nil
}

// --- Windows DPAPI (`System.Security.Cryptography.ProtectedData`) ---

type windowsDPAPIBackend struct{}

func (windowsDPAPIBackend) Name() string { return "Windows DPAPI (CurrentUser)" }

func (windowsDPAPIBackend) Available() bool {
	_, ok := sysfallback.ResolveHostPowerShell()
	return ok
}

func dpapiBlobPath(service, account string) string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = os.TempDir()
	}
	safeKey := base64.RawURLEncoding.EncodeToString([]byte(service + ":" + account))
	return filepath.Join(dir, "myterm", "dpapi-"+safeKey+".bin")
}

func (b windowsDPAPIBackend) Store(service, account, secret string) error {
	if !b.Available() {
		return errors.New("oskeychain: Windows DPAPI unavailable")
	}
	blobFile := dpapiBlobPath(service, account)
	if err := os.MkdirAll(filepath.Dir(blobFile), 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	script := `Add-Type -AssemblyName System.Security; $b = [System.Text.Encoding]::UTF8.GetBytes([Console]::In.ReadToEnd()); $enc = [System.Security.Cryptography.ProtectedData]::Protect($b, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); [System.IO.File]::WriteAllBytes($env:MYTERM_DPAPI_FILE, $enc)`
	psBin, _ := sysfallback.ResolveHostPowerShell()
	cmd := exec.CommandContext(ctx, psBin, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Env = append(os.Environ(), "MYTERM_DPAPI_FILE="+blobFile)
	cmd.Stdin = strings.NewReader(secret)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("oskeychain: Windows DPAPI protect: %w (%s)", err, strings.TrimSpace(sysfallback.NormalizeWindowsCommandOutput(out)))
	}
	return nil
}

func (b windowsDPAPIBackend) Load(service, account string) (string, error) {
	blobFile := dpapiBlobPath(service, account)
	if _, err := os.Stat(blobFile); err != nil {
		return "", ErrNotFound
	}
	if !b.Available() {
		return "", ErrNotFound
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	script := `Add-Type -AssemblyName System.Security; $enc = [System.IO.File]::ReadAllBytes($env:MYTERM_DPAPI_FILE); $dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); [Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($dec))`
	psBin, _ := sysfallback.ResolveHostPowerShell()
	cmd := exec.CommandContext(ctx, psBin, "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Env = append(os.Environ(), "MYTERM_DPAPI_FILE="+blobFile)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return "", ErrNotFound
	}
	return stdout.String(), nil
}

func (windowsDPAPIBackend) Delete(service, account string) error {
	_ = os.Remove(dpapiBlobPath(service, account))
	return nil
}
