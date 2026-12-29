// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build myterm_agent_standalone && linux && !mips && !mipsle && !mips64 && !mips64le && !ppc64 && !ppc64le

package main

import (
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Linux generic asm-generic/termbits.h `struct termios2` (NCCS = 19, size = 44 bytes = 0x2c)
// Applies to amd64, 386, arm64, arm, riscv64, loong64, s390x.
const (
	ioctlTCGETS2  uintptr = 0x802c542a
	ioctlTCSETS2  uintptr = 0x402c542b
	cbaudMask     uint32  = 0x100f
	cbaudBOTHER   uint32  = 0x1000
	ioctlTCSBRKP  uintptr = 0x5425
	ioctlTIOCSBRK uintptr = 0x5427
	ioctlTIOCCBRK uintptr = 0x5428
	ioctlTIOCEXCL uintptr = 0x540c
)

type linuxTermios2 struct {
	Iflag  uint32
	Oflag  uint32
	Cflag  uint32
	Lflag  uint32
	Line   uint8
	Cc     [19]uint8
	Ispeed uint32
	Ospeed uint32
}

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

func buildLinuxCflag(base uint32, req serialOpenParams) uint32 {
	cflag := base
	cflag &^= uint32(syscall.CSIZE | syscall.PARENB | syscall.PARODD | syscall.CSTOPB)
	cflag &^= 0x80000000 // CRTSCTS
	cflag |= uint32(syscall.CLOCAL | syscall.CREAD)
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
	return cflag
}

func configureOpenUARTFD(fd int, req serialOpenParams) error {
	var t2 linuxTermios2
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTCGETS2, uintptr(unsafe.Pointer(&t2))); errno == 0 {
		t2.Iflag = 0
		t2.Oflag = 0
		t2.Lflag = 0
		cflag := buildLinuxCflag(t2.Cflag, req)
		cflag &^= cbaudMask
		cflag |= cbaudBOTHER
		t2.Cflag = cflag
		t2.Ispeed = uint32(req.Baud)
		t2.Ospeed = uint32(req.Baud)
		t2.Cc[syscall.VMIN] = 0
		t2.Cc[syscall.VTIME] = 1
		if _, _, errno2 := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlTCSETS2, uintptr(unsafe.Pointer(&t2))); errno2 == 0 {
			return nil
		}
	}

	// Fallback to classic TCGETS/TCSETS (e.g. pseudo-terminals or legacy tty drivers)
	var t1 syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&t1))); errno != 0 {
		return errno
	}
	t1.Iflag = 0
	t1.Oflag = 0
	t1.Lflag = 0
	bconst := linuxStandardBaud(req.Baud)
	cflag := buildLinuxCflag(t1.Cflag, req)
	cflag &^= cbaudMask
	cflag |= bconst
	t1.Cflag = cflag
	t1.Cc[syscall.VMIN] = 0
	t1.Cc[syscall.VTIME] = 1
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&t1))); errno != 0 {
		return errno
	}
	return nil
}

func linuxStandardBaud(baud int) uint32 {
	switch baud {
	case 9600:
		return syscall.B9600
	case 19200:
		return syscall.B19200
	case 38400:
		return syscall.B38400
	case 57600:
		return syscall.B57600
	case 115200:
		return syscall.B115200
	case 230400:
		return syscall.B230400
	case 460800:
		return syscall.B460800
	case 500000:
		return syscall.B500000
	case 576000:
		return syscall.B576000
	case 921600:
		return syscall.B921600
	case 1000000:
		return syscall.B1000000
	case 1152000:
		return syscall.B1152000
	case 1500000:
		return syscall.B1500000
	case 2000000:
		return syscall.B2000000
	default:
		return syscall.B115200
	}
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
