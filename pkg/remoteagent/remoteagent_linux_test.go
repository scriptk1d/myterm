// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build linux

package remoteagent_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"myterm/pkg/remoteagent"
)

func openLinuxPTYPair(t *testing.T) (master *os.File, slavePath string) {
	t.Helper()
	mfd, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("skipping PTY UART test (/dev/ptmx unavailable): %v", err)
	}
	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(mfd), syscall.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = syscall.Close(mfd)
		t.Fatalf("TIOCSPTLCK: %v", errno)
	}
	var ptyNum uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(mfd), syscall.TIOCGPTN, uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		_ = syscall.Close(mfd)
		t.Fatalf("TIOCGPTN: %v", errno)
	}
	return os.NewFile(uintptr(mfd), "/dev/ptmx"), fmt.Sprintf("/dev/pts/%d", ptyNum)
}

func TestSerialPTYFullDuplexReconfigIdleAndDisconnect(t *testing.T) {
	master, slavePath := openLinuxPTYPair(t)
	defer func() { _ = master.Close() }()

	var term syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&term))); errno == 0 {
		term.Iflag = 0
		term.Oflag = 0
		term.Lflag = 0
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&term)))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	bridge := &localShellExecBridge{}
	cli, err := remoteagent.Bootstrap(ctx, bridge, remoteagent.BootstrapOptions{})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	defer func() { _ = cli.Close() }()

	st, err := cli.OpenSerialStream(ctx, remoteagent.SerialOpenParams{
		Path:     slavePath,
		Baud:     115200,
		DataBits: 8,
		Parity:   "none",
		StopBits: "1",
	})
	if err != nil {
		t.Fatalf("OpenSerialStream(%s): %v", slavePath, err)
	}

	// Remain idle > 350ms (3+ VTIME=100ms cycles) to prove idle ports never trigger false disconnect.
	time.Sleep(360 * time.Millisecond)

	if err := st.Reconfigure(ctx, remoteagent.SerialOpenParams{
		Baud:     9600,
		DataBits: 8,
		Parity:   "even",
		StopBits: "1",
	}); err != nil {
		t.Fatalf("Reconfigure: %v", err)
	}

	wantTX := []byte("HELLO-UART-TX-2.4.0\r\n")
	if _, err := st.Write(wantTX); err != nil {
		t.Fatalf("stream.Write: %v", err)
	}
	gotTX := make([]byte, len(wantTX))
	if _, err := io.ReadFull(master, gotTX); err != nil {
		t.Fatalf("master read TX: %v", err)
	}
	if !bytes.Equal(gotTX, wantTX) {
		t.Fatalf("TX mismatch: got %q, want %q", gotTX, wantTX)
	}

	wantRX := []byte("OK-FROM-DEVICE-RX\r\n")
	if _, err := master.Write(wantRX); err != nil {
		t.Fatalf("master.Write: %v", err)
	}
	gotRX := make([]byte, len(wantRX))
	if _, err := io.ReadFull(st, gotRX); err != nil {
		t.Fatalf("stream.Read RX: %v", err)
	}
	if !bytes.Equal(gotRX, wantRX) {
		t.Fatalf("RX mismatch: got %q, want %q", gotRX, wantRX)
	}

	_ = master.Close()
	eofDone := make(chan error, 1)
	go func() {
		var tmp [64]byte
		_, rErr := st.Read(tmp[:])
		eofDone <- rErr
	}()
	select {
	case rErr := <-eofDone:
		if rErr != io.EOF {
			t.Fatalf("expected io.EOF on UART hangup, got %v", rErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for OpSerialClose / io.EOF after PTY master hangup")
	}
}
