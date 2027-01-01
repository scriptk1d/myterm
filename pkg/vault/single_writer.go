// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"myterm/pkg/oskeychain"
)

// DefaultVaultLockTimeout bounds how long single-writer Vault operations wait for concurrent writers.
const DefaultVaultLockTimeout = 5 * time.Second

// ErrVaultLockTimeout indicates that another writer held the Vault lock past the timeout deadline.
var ErrVaultLockTimeout = errors.New("vault: timed out acquiring single-writer lock")

var (
	inProcLocksMu sync.Mutex
	inProcLocks   = make(map[string]*sync.Mutex)
)

func getInProcessVaultMutex(cleanVaultPath string) *sync.Mutex {
	inProcLocksMu.Lock()
	defer inProcLocksMu.Unlock()
	m, ok := inProcLocks[cleanVaultPath]
	if !ok {
		m = &sync.Mutex{}
		inProcLocks[cleanVaultPath] = m
	}
	return m
}

// WithVaultFileLock serializes both intra-process goroutines and cross-process writers
// targeting vaultPath using an advisory `<vaultPath>.lock` file (`0600`).
func WithVaultFileLock(vaultPath string, timeout time.Duration, fn func() error) error {
	clean := filepath.Clean(strings.TrimSpace(vaultPath))
	if clean == "" || clean == "." {
		return errors.New("vault: empty vault path")
	}
	if timeout <= 0 {
		timeout = DefaultVaultLockTimeout
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	lockPath := clean + ".lock"
	if st, err := os.Lstat(lockPath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || st.IsDir() {
			return fmt.Errorf("vault: refusing symlink or directory lock path %q", lockPath)
		}
	}

	procMu := getInProcessVaultMutex(clean)
	procMu.Lock()
	defer procMu.Unlock()

	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lf.Close() }()

	if err := lockOSFile(lf, timeout); err != nil {
		return err
	}
	defer unlockOSFile(lf)

	return fn()
}

// ResolveUnlockPassword returns masterPassword if non-empty, or probes OS Keychain for vaultPath when empty.
func ResolveUnlockPassword(vaultPath, masterPassword string) string {
	pw := strings.TrimSpace(masterPassword)
	if pw != "" {
		return pw
	}
	clean := strings.TrimSpace(vaultPath)
	if clean == "" {
		return ""
	}
	if saved, err := oskeychain.Load(oskeychain.DefaultService, clean); err == nil && strings.TrimSpace(saved) != "" {
		return saved
	}
	return ""
}

func loadPayloadAutoUnlockUnlocked(vaultPath, masterPassword string) (Payload, string, bool, error) {
	clean := strings.TrimSpace(vaultPath)
	if clean == "" {
		return Payload{}, "", false, nil
	}
	if _, err := os.Stat(clean); err != nil {
		if os.IsNotExist(err) {
			return Payload{}, strings.TrimSpace(masterPassword), false, nil
		}
		return Payload{}, "", false, err
	}
	payload, encrypted, err := Load(clean, masterPassword)
	if err == nil {
		return payload, masterPassword, encrypted, nil
	}
	if encrypted && strings.TrimSpace(masterPassword) == "" {
		if saved := ResolveUnlockPassword(clean, ""); saved != "" {
			if p2, enc2, err2 := Load(clean, saved); err2 == nil {
				return p2, saved, enc2, nil
			}
		}
		return Payload{}, "", true, ErrPasswordRequired
	}
	return Payload{}, "", encrypted, err
}

// LoadMyDeskSection loads StoredMyDeskConfig from vaultPath under the single-writer lock,
// automatically unlocking via OS Keychain if the vault is encrypted and masterPassword is empty.
func LoadMyDeskSection(vaultPath, masterPassword string) (StoredMyDeskConfig, bool, error) {
	clean := strings.TrimSpace(vaultPath)
	if clean == "" {
		return StoredMyDeskConfig{}, false, nil
	}
	var out StoredMyDeskConfig
	var encrypted bool
	err := WithVaultFileLock(clean, DefaultVaultLockTimeout, func() error {
		p, _, enc, lErr := loadPayloadAutoUnlockUnlocked(clean, masterPassword)
		if lErr != nil {
			encrypted = enc
			return lErr
		}
		encrypted = enc
		if p.MyDesk != nil {
			out = *p.MyDesk
		}
		return nil
	})
	return out, encrypted, err
}

// UpdateMyDeskSection atomically reads, mutates, and persists only the MyDesk section of vaultPath
// while holding the cross-process single-writer file lock and preserving all sibling Vault data.
func UpdateMyDeskSection(vaultPath, masterPassword string, mutate func(cur *StoredMyDeskConfig) error) (StoredMyDeskConfig, error) {
	clean := strings.TrimSpace(vaultPath)
	if clean == "" {
		var mem StoredMyDeskConfig
		if mutate != nil {
			if err := mutate(&mem); err != nil {
				return StoredMyDeskConfig{}, err
			}
		}
		return mem, nil
	}
	var updated StoredMyDeskConfig
	err := WithVaultFileLock(clean, DefaultVaultLockTimeout, func() error {
		p, effectivePw, _, lErr := loadPayloadAutoUnlockUnlocked(clean, masterPassword)
		if lErr != nil {
			return lErr
		}
		var cur StoredMyDeskConfig
		if p.MyDesk != nil {
			cur = *p.MyDesk
		}
		if mutate != nil {
			if mErr := mutate(&cur); mErr != nil {
				return mErr
			}
		}
		cp := cur
		p.MyDesk = &cp
		iters := KDFStandardIterations
		if p.Settings != nil {
			iters = ResolveKDFIterations(p.Settings.KDFProfile)
		}
		if sErr := saveWithOptionsUnlocked(clean, effectivePw, iters, p); sErr != nil {
			return sErr
		}
		updated = cp
		return nil
	})
	return updated, err
}
