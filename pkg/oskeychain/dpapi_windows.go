// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package oskeychain

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

func dpapiAvailableNative() bool { return true }

func dpapiProtectBytes(plain []byte) ([]byte, error) {
	var inBlob windows.DataBlob
	if len(plain) > 0 {
		inBlob.Size = uint32(len(plain))
		inBlob.Data = &plain[0]
	}
	var outBlob windows.DataBlob
	if err := windows.CryptProtectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return nil, err
	}
	defer func() {
		if outBlob.Data != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()
	if outBlob.Size == 0 || outBlob.Data == nil {
		return nil, errors.New("oskeychain: empty DPAPI ciphertext")
	}
	out := make([]byte, int(outBlob.Size))
	copy(out, unsafe.Slice(outBlob.Data, int(outBlob.Size)))
	return out, nil
}

func dpapiUnprotectBytes(cipher []byte) ([]byte, error) {
	if len(cipher) == 0 {
		return nil, ErrNotFound
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(cipher)),
		Data: &cipher[0],
	}
	var outBlob windows.DataBlob
	if err := windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return nil, ErrNotFound
	}
	defer func() {
		if outBlob.Data != nil {
			clear(unsafe.Slice(outBlob.Data, int(outBlob.Size)))
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()
	if outBlob.Size == 0 || outBlob.Data == nil {
		return []byte{}, nil
	}
	out := make([]byte, int(outBlob.Size))
	copy(out, unsafe.Slice(outBlob.Data, int(outBlob.Size)))
	return out, nil
}
