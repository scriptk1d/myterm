// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build windows

package mydesk

import (
	"encoding/base64"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

const winCryptProtectLocalMachine = 0x4

func sealServiceSecretString(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	raw := []byte(plain)
	inBlob := windows.DataBlob{
		Size: uint32(len(raw)),
		Data: &raw[0],
	}
	var outBlob windows.DataBlob
	flags := uint32(windows.CRYPTPROTECT_UI_FORBIDDEN | winCryptProtectLocalMachine)
	if err := windows.CryptProtectData(&inBlob, nil, nil, 0, nil, flags, &outBlob); err != nil {
		return "", err
	}
	defer func() {
		if outBlob.Data != nil {
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()
	if outBlob.Size == 0 || outBlob.Data == nil {
		return "", errors.New("mydesk dpapi: empty ciphertext")
	}
	cipher := make([]byte, int(outBlob.Size))
	copy(cipher, unsafe.Slice(outBlob.Data, int(outBlob.Size)))
	return "dpapi:" + base64.StdEncoding.EncodeToString(cipher), nil
}

func unsealServiceSecretString(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	const prefix = "dpapi:"
	b64 := sealed
	if len(b64) >= len(prefix) && b64[:len(prefix)] == prefix {
		b64 = b64[len(prefix):]
	}
	cipher, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(cipher) == 0 {
		return "", errors.New("mydesk dpapi: invalid base64 payload")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(cipher)),
		Data: &cipher[0],
	}
	var outBlob windows.DataBlob
	if err := windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &outBlob); err != nil {
		return "", err
	}
	defer func() {
		if outBlob.Data != nil {
			clear(unsafe.Slice(outBlob.Data, int(outBlob.Size)))
			_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))
		}
	}()
	if outBlob.Size == 0 || outBlob.Data == nil {
		return "", nil
	}
	plain := make([]byte, int(outBlob.Size))
	copy(plain, unsafe.Slice(outBlob.Data, int(outBlob.Size)))
	out := string(plain)
	clear(plain)
	return out, nil
}
