// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone && linux && (ppc64 || ppc64le)

package main

import (
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// PowerPC64 Linux embeds Ispeed/Ospeed directly inside `syscall.Termios` (`BOTHER = 0x1f`, `CBAUD = 0xff`).
const (
	ppcCBAUD      uint32  = 0xff
	ppcBOTHER     uint32  = 0x1f
	ioctlTCSBRKP  uintptr = 0x5425
	ioctlTIOCSBRK uintptr = 0x5427
	ioctlTIOCCBRK uintptr = 0x5428
	ioctlTIOCEXCL uintptr = 0x540c
)

func openAndConfigureUART(req serialOpenParams) (int, error) {
	fd, err := openValidatedSerialFD(req.Path)
	if err != nil {
		return -1, err
	}
	if req.Exclusive {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTIOCEXCL, 0)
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
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
	t.Iflag = 0
	t.Oflag = 0
	t.Lflag = 0
	cflag := t.Cflag
	cflag &^= uint32(syscall.CSIZE | syscall.PARENB | syscall.PARODD | syscall.CSTOPB)
	cflag &^= ppcCBAUD
	cflag |= uint32(syscall.CLOCAL|syscall.CREAD) | ppcBOTHER
	switch req.DataBits {
	case 5:
		cflag |= uint32(syscall.CS5)
	case 6:
		cflag |= uint32(syscall.CS6)
	case 7:
		cflag |= uint32(syscall.CS7)
	default:
		cflag |= uint32(syscall.CS8)
	}
	switch strings.ToLower(req.Parity) {
	case "even":
		cflag |= uint32(syscall.PARENB)
	case "odd":
		cflag |= uint32(syscall.PARENB | syscall.PARODD)
	}
	if req.StopBits == "2" || req.StopBits == "1.5" {
		cflag |= uint32(syscall.CSTOPB)
	}
	t.Cflag = cflag
	t.Ispeed = uint32(req.Baud)
	t.Ospeed = uint32(req.Baud)
	t.Cc[syscall.VMIN] = 0
	t.Cc[syscall.VTIME] = 1
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&t))); errno != 0 {
		return errno
	}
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
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTIOCSBRK, 0); errno == 0 {
		time.Sleep(dur)
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTIOCCBRK, 0)
		return nil
	}
	decisec := uintptr(dur.Milliseconds() / 100)
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTCSBRKP, decisec)
	return nil
}
