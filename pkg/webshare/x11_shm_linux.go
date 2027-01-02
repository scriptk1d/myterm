// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d
//go:build linux

/**
 * @file x11_shm_linux.go
 * @brief Zero-CGO Linux SysV MIT-SHM and XDamage helpers for pure-Go X11 desktop capture.
 *        Uses immediate IPC_RMID after ShmAttach so the kernel reclaims shared memory on exit.
 * @ingroup webshare
 */
package webshare

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"

	"golang.org/x/sys/unix"
)

type x11SHMState struct {
	shmOpcode uint8
	shmSegID  uint32
	sysvID    int
	data      []byte
	width     int
	height    int
	stride    int
	active    bool

	damageOpcode uint8
	damageEvent  uint8
	damageID     uint32
	fixesOpcode  uint8
	hasDamage    bool
	dirtyPending bool
}

func (s *x11SHMState) initExtensions(conn net.Conn, ridBase uint32, isLocal bool) {
	s.close(conn)
	s.dirtyPending = true
	if !isLocal {
		return
	}
	if op, _, ok := queryX11Extension(conn, "MIT-SHM"); ok {
		s.shmOpcode = op
	}
	if op, evBase, ok := queryX11Extension(conn, "DAMAGE"); ok {
		if fop, _, fok := queryX11Extension(conn, "XFIXES"); fok {
			s.damageOpcode = op
			s.damageEvent = evBase
			s.fixesOpcode = fop
			if err := initX11DamageVersion(conn, op); err == nil {
				if err := initX11FixesVersion(conn, fop); err == nil {
					s.damageID = ridBase | 0x20
					s.hasDamage = true
				}
			}
		}
	}
}

func (s *x11SHMState) ensureAttached(conn net.Conn, ridBase uint32, width, height, stride int) bool {
	if s.shmOpcode == 0 || width <= 0 || height <= 0 || stride <= 0 {
		return false
	}
	if s.active && s.width == width && s.height == height && s.stride == stride && len(s.data) >= stride*height {
		return true
	}
	s.detachSHM(conn)
	need := stride * height
	if need <= 0 || need > 128<<20 {
		return false
	}
	shmID, err := unix.SysvShmGet(unix.IPC_PRIVATE, need, 0600|unix.IPC_CREAT)
	if err != nil {
		return false
	}
	data, err := unix.SysvShmAttach(shmID, 0, 0)
	if err != nil {
		_, _ = unix.SysvShmCtl(shmID, unix.IPC_RMID, nil)
		return false
	}
	// Mark for automatic kernel cleanup once both X server and this process detach/exit.
	_, _ = unix.SysvShmCtl(shmID, unix.IPC_RMID, nil)

	segID := ridBase | 0x10
	var req [16]byte
	req[0] = s.shmOpcode
	req[1] = 1 // X_ShmAttach
	binary.LittleEndian.PutUint16(req[2:4], 4)
	binary.LittleEndian.PutUint32(req[4:8], segID)
	binary.LittleEndian.PutUint32(req[8:12], uint32(shmID))
	req[12] = 0 // read-only=false so X server can write pixels into the segment
	if _, err := conn.Write(req[:]); err != nil {
		_ = unix.SysvShmDetach(data)
		return false
	}
	// Sync with GetInputFocus (or noop) isn't strictly required before ShmGetImage reply,
	// because ShmGetImage is a round-trip request that surfaces any attach error immediately.
	s.shmSegID = segID
	s.sysvID = shmID
	s.data = data
	s.width = width
	s.height = height
	s.stride = stride
	s.active = true
	return true
}

func (s *x11SHMState) shmGetImage(conn net.Conn, rootWin uint32, x, y, w, h int) ([]byte, error) {
	if !s.active {
		return nil, fmt.Errorf("MIT-SHM not attached")
	}
	var req [28]byte
	req[0] = s.shmOpcode
	req[1] = 4 // X_ShmGetImage
	binary.LittleEndian.PutUint16(req[2:4], 7)
	binary.LittleEndian.PutUint32(req[4:8], rootWin)
	binary.LittleEndian.PutUint16(req[8:10], uint16(int16(x)))
	binary.LittleEndian.PutUint16(req[10:12], uint16(int16(y)))
	binary.LittleEndian.PutUint16(req[12:14], uint16(w))
	binary.LittleEndian.PutUint16(req[14:16], uint16(h))
	binary.LittleEndian.PutUint32(req[16:20], 0xFFFFFFFF)
	req[20] = 2 // ZPixmap
	binary.LittleEndian.PutUint32(req[24:28], s.shmSegID)
	// offset = 0
	if _, err := conn.Write(req[:]); err != nil {
		return nil, err
	}
	// Drain any queued events until we see reply (1) or error (0).
	var rep [32]byte
	for {
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			return nil, err
		}
		if rep[0] == 1 {
			break
		}
		if rep[0] == 0 {
			return nil, fmt.Errorf("X11 ShmGetImage error code=%d minor=%d", rep[1], binary.LittleEndian.Uint16(rep[8:10]))
		}
		if s.hasDamage && (rep[0]&0x7F) == s.damageEvent {
			s.dirtyPending = true
		}
	}
	need := s.stride * h
	if need > len(s.data) {
		return nil, fmt.Errorf("MIT-SHM segment too small (%d < %d)", len(s.data), need)
	}
	return s.data[:need], nil
}

func (s *x11SHMState) detachSHM(conn net.Conn) {
	if s.active {
		if conn != nil && s.shmOpcode != 0 {
			var req [8]byte
			req[0] = s.shmOpcode
			req[1] = 2 // X_ShmDetach
			binary.LittleEndian.PutUint16(req[2:4], 2)
			binary.LittleEndian.PutUint32(req[4:8], s.shmSegID)
			_, _ = conn.Write(req[:])
		}
		if len(s.data) > 0 {
			_ = unix.SysvShmDetach(s.data)
		}
	}
	s.data = nil
	s.active = false
	s.width = 0
	s.height = 0
	s.stride = 0
}

func (s *x11SHMState) close(conn net.Conn) {
	s.detachSHM(conn)
	s.shmOpcode = 0
	s.damageOpcode = 0
	s.fixesOpcode = 0
	s.hasDamage = false
	s.dirtyPending = true
}

func queryX11Extension(conn net.Conn, name string) (majorOpcode, firstEvent uint8, ok bool) {
	nLen := len(name)
	pad := (4 - (nLen % 4)) % 4
	reqLen := 8 + nLen + pad
	buf := make([]byte, reqLen)
	buf[0] = 98 // QueryExtension
	binary.LittleEndian.PutUint16(buf[2:4], uint16(reqLen/4))
	binary.LittleEndian.PutUint16(buf[4:6], uint16(nLen))
	copy(buf[8:], name)
	if _, err := conn.Write(buf); err != nil {
		return 0, 0, false
	}
	var rep [32]byte
	for {
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			return 0, 0, false
		}
		if rep[0] == 1 {
			if rep[8] == 0 {
				return 0, 0, false
			}
			return rep[9], rep[10], true
		}
		if rep[0] == 0 {
			return 0, 0, false
		}
	}
}

func initX11DamageVersion(conn net.Conn, opcode uint8) error {
	var req [12]byte
	req[0] = opcode
	req[1] = 0 // QueryVersion
	binary.LittleEndian.PutUint16(req[2:4], 3)
	binary.LittleEndian.PutUint32(req[4:8], 1)
	binary.LittleEndian.PutUint32(req[8:12], 1)
	if _, err := conn.Write(req[:]); err != nil {
		return err
	}
	var rep [32]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return err
	}
	if rep[0] != 1 {
		return fmt.Errorf("DAMAGE QueryVersion failed")
	}
	return nil
}

func initX11FixesVersion(conn net.Conn, opcode uint8) error {
	var req [12]byte
	req[0] = opcode
	req[1] = 0 // QueryVersion
	binary.LittleEndian.PutUint16(req[2:4], 3)
	binary.LittleEndian.PutUint32(req[4:8], 4)
	binary.LittleEndian.PutUint32(req[8:12], 0)
	if _, err := conn.Write(req[:]); err != nil {
		return err
	}
	var rep [32]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		return err
	}
	if rep[0] != 1 {
		return fmt.Errorf("XFIXES QueryVersion failed")
	}
	return nil
}
