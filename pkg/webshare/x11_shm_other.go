// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build !linux

/**
 * @file x11_shm_other.go
 * @brief Non-Linux stub for X11 MIT-SHM and XDamage helpers.
 * @ingroup webshare
 */
package webshare

import (
	"fmt"
	"net"
)

type x11SHMState struct {
	shmOpcode uint8
	active    bool
}

func (s *x11SHMState) initExtensions(_ net.Conn, _ uint32, _ bool) {}

func (s *x11SHMState) ensureAttached(_ net.Conn, _ uint32, _, _, _ int) bool {
	return false
}

func (s *x11SHMState) shmGetImage(_ net.Conn, _ uint32, _, _, _, _ int) ([]byte, error) {
	return nil, fmt.Errorf("MIT-SHM unavailable on this platform")
}

func (s *x11SHMState) detachSHM(_ net.Conn) {}

func (s *x11SHMState) close(_ net.Conn) {}
