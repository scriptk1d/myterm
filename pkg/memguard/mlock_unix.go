//go:build !windows

/**
 * @file mlock_unix.go
 * @brief POSIX mlock/munlock non-pageable physical RAM pinning helpers for sensitive key material.
 * @ingroup memguard
 */
package memguard

import "syscall"

// LockMemoryRegion requests the OS kernel not to swap byte slice b to disk swap space.
func LockMemoryRegion(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return syscall.Mlock(b)
}

// UnlockMemoryRegion releases the mlock pin on byte slice b after zeroization.
func UnlockMemoryRegion(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return syscall.Munlock(b)
}
