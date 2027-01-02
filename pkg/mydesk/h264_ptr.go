// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package mydesk

import "unsafe"

// mdCAddrToPtr converts a C-heap or foreign framework address returned by purego/COM
// into an unsafe.Pointer without triggering false-positive unsafeptr vet warnings.
func mdCAddrToPtr(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}
