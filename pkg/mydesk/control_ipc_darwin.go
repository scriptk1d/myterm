// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build darwin

package mydesk

import (
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func prepareSecureControlDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("mydesk control ipc: directory %q is not a secure real directory", dir)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if int(sys.Uid) != os.Getuid() {
			return fmt.Errorf("mydesk control ipc: directory %q owned by uid %d (expected %d)", dir, sys.Uid, os.Getuid())
		}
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

func verifyControlPeerIdentity(conn net.Conn, expectedUIDOverride *uint32) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return ErrControlPeerUnauthorized
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var cred *unix.Xucred
	var sockErr error
	if cErr := raw.Control(func(fd uintptr) {
		cred, sockErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); cErr != nil {
		return cErr
	}
	if sockErr != nil || cred == nil {
		return fmt.Errorf("%w: %v", ErrControlPeerUnauthorized, sockErr)
	}
	wantUID := uint32(os.Getuid())
	if expectedUIDOverride != nil {
		wantUID = *expectedUIDOverride
	}
	if cred.Uid != wantUID {
		return fmt.Errorf("%w: peer uid %d != owner uid %d", ErrControlPeerUnauthorized, cred.Uid, wantUID)
	}
	return nil
}
