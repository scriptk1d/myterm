//go:build windows

/**
 * @file mlock_windows.go
 * @brief Windows VirtualLock/VirtualUnlock non-pageable physical RAM pinning helpers for sensitive key material.
 * @ingroup memguard
 */
package memguard

import (
	"syscall"
	"unsafe"
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procVirtualLock  = modKernel32.NewProc("VirtualLock")
	procVirtualUnlck = modKernel32.NewProc("VirtualUnlock")
)

// LockMemoryRegion requests Windows not to page byte slice b out to pagefile.sys.
func LockMemoryRegion(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	r1, _, err := procVirtualLock.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if r1 == 0 {
		return err
	}
	return nil
}

// UnlockMemoryRegion releases the VirtualLock pin on byte slice b after zeroization.
func UnlockMemoryRegion(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	r1, _, err := procVirtualUnlck.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	if r1 == 0 {
		return err
	}
	return nil
}
