//go:build windows

/**
 * @file mlock_windows.go
 * @brief Windows VirtualLock/VirtualUnlock non-pageable physical RAM pinning helpers for sensitive key material.
 * @ingroup memguard
 */
package memguard

import (
	"golang.org/x/sys/windows"
	"os"
	"runtime"
	"unsafe"
)

var (
	modKernel32      = windows.NewLazySystemDLL("kernel32.dll")
	procVirtualLock  = modKernel32.NewProc("VirtualLock")
	procVirtualUnlck = modKernel32.NewProc("VirtualUnlock")
)

// LockMemoryRegion requests Windows not to page byte slice b out to pagefile.sys.
func LockMemoryRegion(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	r1, _, err := procVirtualLock.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	runtime.KeepAlive(b)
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
	runtime.KeepAlive(b)
	if r1 == 0 {
		return err
	}
	return nil
}

// allocPageLockedRegion allocates an over-padded backing buffer so its inner page-aligned window
// occupies dedicated OS pages unshared by any adjacent Go heap allocation.
func allocPageLockedRegion(n int) (buf []byte, locked bool, release func()) {
	if n <= 0 {
		return nil, true, func() {}
	}
	pageSize := os.Getpagesize()
	if pageSize <= 0 {
		pageSize = 4096
	}
	allocLen := ((n + pageSize - 1) / pageSize) * pageSize
	backing := make([]byte, allocLen+2*pageSize)
	baseAddr := uintptr(unsafe.Pointer(&backing[0]))
	alignedAddr := (baseAddr + uintptr(pageSize-1)) &^ uintptr(pageSize-1)
	offset := int(alignedAddr - baseAddr)
	region := backing[offset : offset+allocLen : offset+allocLen]
	isLocked := LockMemoryRegion(region) == nil
	return region[:n:n], isLocked, func() {
		WipeBytes(backing)
		if isLocked {
			_ = UnlockMemoryRegion(region)
		}
		runtime.KeepAlive(backing)
	}
}
