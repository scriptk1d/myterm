// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows

package mydesk

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"
)

func localTestSealKey() []byte {
	h := sha256.Sum256([]byte("myterm-mydesk-svc-sealed:" + HardwareBoundDeviceID()))
	return h[:]
}

func sealServiceSecretString(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	block, err := aes.NewCipher(localTestSealKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), []byte("mydesk-svc-v1"))
	return "sealed:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func unsealServiceSecretString(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	b64 := strings.TrimPrefix(sealed, "sealed:")
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(localTestSealKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(raw) < gcm.NonceSize() {
		return "", errors.New("mydesk sealed config: invalid ciphertext")
	}
	nonce := raw[:gcm.NonceSize()]
	plain, err := gcm.Open(nil, nonce, raw[gcm.NonceSize():], []byte("mydesk-svc-v1"))
	if err != nil {
		return "", err
	}
	return string(plain), nil
}
