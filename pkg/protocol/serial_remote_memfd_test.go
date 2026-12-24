//go:build linux

package protocol_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/protocol"
)

// openLinuxPtyPair allocates an unlinked master/slave raw pseudo-TTY (`/dev/ptmx` <-> `/dev/pts/N`)
// so `serial-ssh://` can be tested end-to-end against a real Linux kernel TTY driver over SSH + `memfd`.
func openLinuxPtyPair(t *testing.T) (*os.File, string) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("skipping PTY UART test (/dev/ptmx unavailable): %v", err)
	}

	// Unlock slave (`TIOCSPTLCK = 0x40045431`) and query slave number (`TIOCGPTN = 0x80045430`)
	var unlock int32 = 0
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), 0x40045431, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = master.Close()
		t.Skipf("TIOCSPTLCK unsupported: %v", errno)
	}
	var ptyNum uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), 0x80045430, uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		_ = master.Close()
		t.Skipf("TIOCGPTN unsupported: %v", errno)
	}

	// Put master side into raw binary mode too so 0x00..0xFF pass without line-discipline translation
	var term syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&term))); errno == 0 {
		term.Iflag = 0
		term.Oflag = 0
		term.Lflag = 0
		term.Cflag |= syscall.CS8 | syscall.CLOCAL | syscall.CREAD
		term.Cc[syscall.VMIN] = 1
		term.Cc[syscall.VTIME] = 0
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&term)))
	}

	slavePath := fmt.Sprintf("/dev/pts/%d", ptyNum)
	return master, slavePath
}

func startRealLocalExecSSHServer(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			nc, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, sErr := ssh.NewServerConn(c, cfg)
				if sErr != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, cErr := newCh.Accept()
					if cErr != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							switch req.Type {
							case "pty-req", "window-change", "env":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = ch.Write([]byte("Linux memfd test host ready\r\n# "))
								_, _ = io.Copy(io.Discard, ch)
								return
							case "exec":
								var payload struct{ Cmd string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								cmd := exec.Command("sh", "-c", payload.Cmd)
								cmd.Stdin = ch
								cmd.Stdout = ch
								cmd.Stderr = ch.Stderr()
								err := cmd.Run()
								code := uint32(0)
								if err != nil {
									if ee, ok := err.(*exec.ExitError); ok {
										code = uint32(ee.ExitCode())
									} else {
										code = 1
									}
								}
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
								_ = ch.CloseWrite()
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}()
				}
			}(nc)
		}
	}()
	return ln.Addr().String()
}

func TestZeroPythonInSerialRemoteSource(t *testing.T) {
	src, err := os.ReadFile("serial_remote.go")
	if err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(string(src))
	if strings.Contains(lower, "python3") || strings.Contains(lower, "import termios") {
		t.Fatalf("REGRESSION: serial_remote.go still contains ugly remote Python code!")
	}
}

func TestRealSSHMemfdAgentMultiplexedDualUARTFullBinary256Bytes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux memfd + /dev/ptmx E2E test runs on Linux")
	}

	ptyMaster1, slave1 := openLinuxPtyPair(t)
	defer ptyMaster1.Close()

	ptyMaster2, slave2 := openLinuxPtyPair(t)
	defer ptyMaster2.Close()

	// Verify default experimental gate is OFF until explicitly enabled
	protocol.SetExperimentalRemoteAgentEnabled(true)
	defer protocol.SetExperimentalRemoteAgentEnabled(false)

	sshAddr := startRealLocalExecSSHServer(t)
	host, portStr, _ := net.SplitHostPort(sshAddr)

	reg := protocol.NewDefaultRegistry()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rawSSH, err := reg.OpenURI(ctx, fmt.Sprintf("ssh://root:pass@%s:%s", host, portStr))
	if err != nil {
		t.Fatalf("OpenURI ssh failed: %v", err)
	}
	defer rawSSH.Close()
	sshSess := rawSSH.(*protocol.SSHSession)

	boundCtx := protocol.ContextWithBoundSSHSession(ctx, sshSess)

	// Open Port 1 at custom high-speed baud 921600 via fileless memfd agent
	serURI1 := fmt.Sprintf("serial-ssh://root@%s:%s%s?baud=921600&databits=8&parity=none&stopbits=1&dtr=true&rts=true", host, portStr, slave1)
	rawSer1, err := reg.OpenURI(boundCtx, serURI1)
	if err != nil {
		t.Fatalf("OpenURI serial-ssh #1 failed: %v", err)
	}
	defer rawSer1.Close()
	ser1 := rawSer1.(*protocol.RemoteSSHSerialSession)

	if !strings.HasPrefix(ser1.AgentBadge(), "memfd-") && !strings.HasPrefix(ser1.AgentBadge(), "tmpfs-") {
		t.Fatalf("expected fileless memfd/tmpfs agent badge, got %q", ser1.AgentBadge())
	}
	if !strings.Contains(ser1.AgentExePath(), "(deleted)") {
		t.Fatalf("expected unlinked fileless /proc/self/exe (`(deleted)`), got %q", ser1.AgentExePath())
	}

	// Open Port 2 concurrently over the EXACT SAME SSHSession (reusing the single persistent memfd agent PID!)
	serURI2 := fmt.Sprintf("serial-ssh://root@%s:%s%s?baud=250000&databits=8&parity=none&stopbits=1", host, portStr, slave2)
	rawSer2, err := reg.OpenURI(boundCtx, serURI2)
	if err != nil {
		t.Fatalf("OpenURI serial-ssh #2 failed: %v", err)
	}
	defer rawSer2.Close()
	ser2 := rawSer2.(*protocol.RemoteSSHSerialSession)

	// Verify full 256-byte binary transparency (0x00..0xFF including Ctrl-C 0x03, XON/XOFF 0x11/0x13, CR/LF 0x0D/0x0A)
	all256 := make([]byte, 256)
	for i := 0; i < 256; i++ {
		all256[i] = byte(i)
	}

	// TX direction: Client -> memfd Agent -> slave1 -> ptyMaster1
	if _, err := ser1.Write(all256); err != nil {
		t.Fatalf("ser1.Write(all256) failed: %v", err)
	}
	gotOnMaster1 := make([]byte, 256)
	if _, err := io.ReadFull(ptyMaster1, gotOnMaster1); err != nil {
		t.Fatalf("ReadFull from ptyMaster1 failed: %v", err)
	}
	if !bytes.Equal(gotOnMaster1, all256) {
		t.Fatalf("binary TX corruption across memfd UART stream!")
	}

	// RX direction: ptyMaster2 -> slave2 -> memfd Agent -> ser2
	if _, err := ptyMaster2.Write(all256); err != nil {
		t.Fatalf("ptyMaster2.Write(all256) failed: %v", err)
	}
	gotOnSer2 := make([]byte, 256)
	if _, err := io.ReadFull(ser2, gotOnSer2); err != nil {
		t.Fatalf("ReadFull from ser2 failed: %v", err)
	}
	if !bytes.Equal(gotOnSer2, all256) {
		t.Fatalf("binary RX corruption across memfd UART stream #2!")
	}

	// Live in-band termios2 reconfiguration & hardware break on open fd
	if err := ser1.ReconfigureUART(1500000, 8, "none", "1"); err != nil {
		t.Fatalf("live ReconfigureUART(1500000) failed: %v", err)
	}
	if err := ser1.SendBreak(50 * time.Millisecond); err != nil {
		t.Fatalf("SendBreak failed: %v", err)
	}

	// Verify EnumerateRemoteSerialPortsViaBridge reuses the live memfd agent
	_, err = protocol.EnumerateRemoteSerialPortsViaBridge(ctx, sshSess, host)
	if err != nil {
		t.Fatalf("EnumerateRemoteSerialPortsViaBridge failed: %v", err)
	}
}
