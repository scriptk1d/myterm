// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone && darwin

package main

import (
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// macOS IOKit `IOSSIOSPEED` (`_IOW('T', 2, speed_t)` where `sizeof(speed_t) == 8` on 64-bit Darwin) supports arbitrary baud rates.
const darwinIOSSIOSPEED uintptr = 0x80085402

func openAndConfigureUART(req serialOpenParams) (int, error) {
	fd, err := openValidatedSerialFD(req.Path)
	if err != nil {
		return -1, err
	}
	if req.Exclusive {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCEXCL), 0)
	}
	if fl, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0); errno == 0 {
		_, _, _ = syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFL, fl&^uintptr(syscall.O_NONBLOCK))
	}
	if err := configureOpenUARTFD(fd, req); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	dtr, rts := req.DTR, req.RTS
	_ = setUARTModemPins(fd, &dtr, &rts)
	return fd, nil
}

func configureOpenUARTFD(fd int, req serialOpenParams) error {
	var t syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCGETA), uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
	t.Iflag = 0
	t.Oflag = 0
	t.Lflag = 0
	cflag := t.Cflag
	cflag &^= uint64(syscall.CSIZE | syscall.PARENB | syscall.PARODD | syscall.CSTOPB)
	cflag |= uint64(syscall.CLOCAL | syscall.CREAD)
	switch req.DataBits {
	case 5:
		cflag |= uint64(syscall.CS5)
	case 6:
		cflag |= uint64(syscall.CS6)
	case 7:
		cflag |= uint64(syscall.CS7)
	default:
		cflag |= uint64(syscall.CS8)
	}
	switch strings.ToLower(req.Parity) {
	case "even":
		cflag |= uint64(syscall.PARENB)
	case "odd":
		cflag |= uint64(syscall.PARENB | syscall.PARODD)
	}
	if req.StopBits == "2" || req.StopBits == "1.5" {
		cflag |= uint64(syscall.CSTOPB)
	}
	t.Cflag = cflag
	t.Ispeed = 115200
	t.Ospeed = 115200
	t.Cc[syscall.VMIN] = 0
	t.Cc[syscall.VTIME] = 1
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCSETA), uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
	spd := uint64(req.Baud)
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), darwinIOSSIOSPEED, uintptr(unsafe.Pointer(&spd)))
	return nil
}

func setUARTModemPins(fd int, dtr, rts *bool) error {
	if dtr != nil {
		bit := uint32(syscall.TIOCM_DTR)
		op := uintptr(syscall.TIOCMBIC)
		if *dtr {
			op = uintptr(syscall.TIOCMBIS)
		}
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), op, uintptr(unsafe.Pointer(&bit)))
	}
	if rts != nil {
		bit := uint32(syscall.TIOCM_RTS)
		op := uintptr(syscall.TIOCMBIC)
		if *rts {
			op = uintptr(syscall.TIOCMBIS)
		}
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), op, uintptr(unsafe.Pointer(&bit)))
	}
	return nil
}

func getUARTModemPins(fd int) (serialPinState, error) {
	var bits uint32
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCMGET), uintptr(unsafe.Pointer(&bits)))
	if errno != 0 {
		return serialPinState{}, errno
	}
	return serialPinState{
		DTR: bits&uint32(syscall.TIOCM_DTR) != 0,
		RTS: bits&uint32(syscall.TIOCM_RTS) != 0,
		CTS: bits&uint32(syscall.TIOCM_CTS) != 0,
		DSR: bits&uint32(syscall.TIOCM_DSR) != 0,
		DCD: bits&uint32(syscall.TIOCM_CD) != 0,
		RI:  bits&uint32(syscall.TIOCM_RI) != 0,
	}, nil
}

func sendUARTBreak(fd int, dur time.Duration) error {
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCSBRK), 0)
	time.Sleep(dur)
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TIOCCBRK), 0)
	return nil
}
