//go:build !windows

/**
 * @file mlock_unix.go
 * @brief POSIX mlock/munlock non-pageable physical RAM pinning helpers for sensitive key material.
 * @ingroup memguard
 */
package memguard

import (
	"os"
	"runtime"
	"syscall"
)

// LockMemoryRegion requests the OS kernel not to swap byte slice b to disk swap space.
func LockMemoryRegion(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	err := syscall.Mlock(b)
	runtime.KeepAlive(b)
	return err
}

// UnlockMemoryRegion releases the mlock pin on byte slice b after zeroization.
func UnlockMemoryRegion(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	err := syscall.Munlock(b)
	runtime.KeepAlive(b)
	return err
}

// allocPageLockedRegion allocates a dedicated anonymous OS page region so mlock/munlock never
// collides with adjacent Go heap objects sharing the same 4 KiB / 16 KiB page.
func allocPageLockedRegion(n int) (buf []byte, locked bool, release func()) {
	if n <= 0 {
		return nil, true, func() {}
	}
	pageSize := os.Getpagesize()
	if pageSize <= 0 {
		pageSize = 4096
	}
	allocLen := ((n + pageSize - 1) / pageSize) * pageSize
	region, err := syscall.Mmap(-1, 0, allocLen, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE|syscall.MAP_ANON)
	if err != nil || len(region) < n {
		fallback := make([]byte, n)
		return fallback, false, func() {
			WipeBytes(fallback)
		}
	}
	lockErr := syscall.Mlock(region)
	isLocked := lockErr == nil
	return region[:n:n], isLocked, func() {
		WipeBytes(region)
		if isLocked {
			_ = syscall.Munlock(region)
		}
		_ = syscall.Munmap(region)
	}
}
