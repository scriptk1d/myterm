// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !darwin && !windows

package mydesk

import (
	"net"
	"os"
)

func prepareSecureControlDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func listenSecureControlSocket(sockPath string) (net.Listener, error) {
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	return ln, nil
}

func verifyControlPeerIdentity(_ net.Conn, expectedUIDOverride *uint32) error {
	if expectedUIDOverride != nil && *expectedUIDOverride != uint32(os.Getuid()) {
		return ErrControlPeerUnauthorized
	}
	return nil
}
