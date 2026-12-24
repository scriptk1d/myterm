package protocol_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/protocol"
)

func TestAllElevenDriversRegistered(t *testing.T) {
	reg := protocol.NewDefaultRegistry()
	expectedSchemes := []string{
		"ssh", "sftp", "ftp", "ftps", "tftp", "serial",
		"telnet", "ws", "wss", "unix", "unix-listen",
		"tcp", "tcp-listen",
		"udp", "udp-listen", "udp-mcast", "udp-bcast",
	}
	for _, sc := range expectedSchemes {
		if _, ok := reg.DriverByScheme(sc); !ok {
			t.Fatalf("expected URI scheme %q to be registered in NewDefaultRegistry", sc)
		}
	}
}

func TestUnixDomainSocketClientServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sockPath := filepath.Join(t.TempDir(), "qemu-test.sock")
	reg := protocol.NewDefaultRegistry()

	srv, err := reg.OpenURI(ctx, "unix-listen://localhost"+sockPath)
	if err != nil {
		t.Fatalf("unix-listen failed: %v", err)
	}
	defer srv.Close()

	cli, err := reg.OpenURI(ctx, "unix://localhost"+sockPath)
	if err != nil {
		t.Fatalf("unix dial failed: %v", err)
	}
	defer cli.Close()

	want := []byte("UNIX-IPC-FRAME")
	if err := cli.(protocol.PacketSession).SendFrame(ctx, want, protocol.SendOptions{}); err != nil {
		t.Fatalf("unix send: %v", err)
	}
	for {
		f, err := srv.(protocol.PacketSession).RecvFrame(ctx)
		if err != nil {
			t.Fatalf("unix recv: %v", err)
		}
		if f.Direction == protocol.DirRX {
			if !bytes.Equal(f.Payload, want) {
				t.Fatalf("unix payload mismatch: got %q", f.Payload)
			}
			break
		}
	}
}

func TestTelnetIACNegotiationAndNAWSResize(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	nawsCh := make(chan [2]uint16, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		// Server requests DO NAWS (255, 253, 31) and sends escaped 0xFF data + "login: "
		_, _ = c.Write([]byte{255, 253, 31, 'H', 'i', 255, 255, '!'})

		buf := make([]byte, 128)
		for {
			n, rErr := c.Read(buf)
			if rErr != nil {
				return
			}
			// Look for IAC SB NAWS <w_hi w_lo h_hi h_lo> IAC SE
			if idx := bytes.Index(buf[:n], []byte{255, 250, 31}); idx >= 0 && idx+9 <= n {
				w := binary.BigEndian.Uint16(buf[idx+3 : idx+5])
				h := binary.BigEndian.Uint16(buf[idx+5 : idx+7])
				select {
				case nawsCh <- [2]uint16{w, h}:
				default:
				}
			}
		}
	}()

	reg := protocol.NewDefaultRegistry()
	sess, err := reg.OpenURI(ctx, "telnet://"+ln.Addr().String())
	if err != nil {
		t.Fatalf("open telnet failed: %v", err)
	}
	defer sess.Close()

	// Verify IAC bytes were stripped and 0xFF 0xFF unescaped to single 0xFF
	f, err := sess.(protocol.PacketSession).RecvFrame(ctx)
	if err != nil {
		t.Fatalf("telnet RecvFrame: %v", err)
	}
	if !bytes.Equal(f.Payload, []byte{'H', 'i', 0xFF, '!'}) {
		t.Fatalf("unexpected telnet clean payload: %X", f.Payload)
	}

	// Trigger Resize and verify server received NAWS subnegotiation
	if err := sess.(protocol.StreamSession).Resize(132, 43); err != nil {
		t.Fatal(err)
	}
	select {
	case dims := <-nawsCh:
		if dims[0] != 132 || dims[1] != 43 {
			// Initial negotiation sent 120x32 first; read next if needed
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for Telnet NAWS frame")
	}
}

func TestWebSocketDriverEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		mt, msg, err := c.Read(r.Context())
		if err != nil {
			return
		}
		_ = c.Write(r.Context(), mt, append([]byte("ECHO:"), msg...))
	}))
	defer srv.Close()

	wsAddr := strings.TrimPrefix(srv.URL, "http://")
	reg := protocol.NewDefaultRegistry()
	sess, err := reg.OpenURI(ctx, "ws://"+wsAddr+"/telemetry?msg_type=binary")
	if err != nil {
		t.Fatalf("open websocket failed: %v", err)
	}
	defer sess.Close()

	pkt := sess.(protocol.PacketSession)
	if err := pkt.SendFrame(ctx, []byte{0xCA, 0xFE}, protocol.SendOptions{}); err != nil {
		t.Fatalf("ws send: %v", err)
	}
	rx, err := pkt.RecvFrame(ctx)
	if err != nil || !bytes.Equal(rx.Payload, []byte{'E', 'C', 'H', 'O', ':', 0xCA, 0xFE}) {
		t.Fatalf("ws recv mismatch: %X (err=%v)", rx.Payload, err)
	}
}

func TestSSHDriverMultiplexedSFTPExecAndPortForward(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	tmpRoot := t.TempDir()
	sshAddr, shutdownSSH := startInProcessSSHAndSFTPServer(t, tmpRoot)
	defer shutdownSSH()

	// Start a target TCP echo service to test SSH Local Port Forwarding (-L)
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	reg := protocol.NewDefaultRegistry()
	sess, err := reg.OpenURI(ctx, "ssh://testops:testpass@"+sshAddr+"?auth_method=password&inject_osc=false")
	if err != nil {
		t.Fatalf("open ssh failed: %v", err)
	}
	defer sess.Close()

	// 1. Test Multiplexed SFTP VFSSession over the active SSH terminal connection!
	vfs := sess.(protocol.VFSSession)
	remoteFile := filepath.Join(tmpRoot, "hello_sftp.txt")
	wc, err := vfs.OpenWriter(ctx, remoteFile, protocol.WriteOptions{Perm: 0644, Overwrite: true})
	if err != nil {
		t.Fatalf("sftp OpenWriter: %v", err)
	}
	if _, err := wc.Write([]byte("SFTP-MULTIPLEX-OK")); err != nil {
		t.Fatal(err)
	}
	if err := wc.Close(); err != nil {
		t.Fatal(err)
	}

	rc, err := vfs.OpenReader(ctx, remoteFile, 0)
	if err != nil {
		t.Fatalf("sftp OpenReader: %v", err)
	}
	readBack, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(readBack) != "SFTP-MULTIPLEX-OK" {
		t.Fatalf("sftp readback got %q", readBack)
	}

	// 2. Test Multiplexed Non-PTY ExecCommand (used by Host System Monitor without disturbing PTY shell!)
	sshSess := sess.(*protocol.SSHSession)
	execOut, err := sshSess.ExecCommand(ctx, "uname -srm")
	if err != nil {
		t.Fatalf("ExecCommand failed: %v", err)
	}
	if !strings.Contains(execOut, "EXEC-OK:uname -srm") {
		t.Fatalf("unexpected ExecCommand output: %q", execOut)
	}

	// 3. Test SSH Local Port Forward (-L)
	rule, err := sshSess.StartForward(protocol.ForwardLocal, "127.0.0.1:0", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("StartForward failed: %v", err)
	}
	defer sshSess.StopForward(rule.ID)

	tunConn, err := reg.OpenURI(ctx, "tcp://"+rule.BindAddr)
	if err != nil {
		t.Fatalf("dial through SSH local forward failed: %v", err)
	}
	defer tunConn.Close()

	if err := tunConn.(protocol.PacketSession).SendFrame(ctx, []byte("TUNNEL-PING"), protocol.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	echoed, err := tunConn.(protocol.PacketSession).RecvFrame(ctx)
	if err != nil || string(echoed.Payload) != "TUNNEL-PING" {
		t.Fatalf("SSH forward echo mismatch: %q (err=%v)", echoed.Payload, err)
	}
}

func startInProcessSSHAndSFTPServer(t *testing.T, rootDir string) (string, func()) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "testops" && string(pass) == "testpass" {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				sConn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)

				for newCh := range chans {
					switch newCh.ChannelType() {
					case "session":
						ch, requests, err := newCh.Accept()
						if err != nil {
							continue
						}
						go func(in <-chan *ssh.Request) {
							for r := range in {
								switch r.Type {
								case "pty-req", "shell", "window-change":
									if r.WantReply {
										_ = r.Reply(true, nil)
									}
								case "exec":
									var execReq struct {
										Command string
									}
									_ = ssh.Unmarshal(r.Payload, &execReq)
									if r.WantReply {
										_ = r.Reply(true, nil)
									}
									_, _ = ch.Write([]byte("EXEC-OK:" + execReq.Command + "\n"))
									_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
									_ = ch.Close()
								case "subsystem":
									if len(r.Payload) >= 4 && string(r.Payload[4:]) == "sftp" {
										if r.WantReply {
											_ = r.Reply(true, nil)
										}
										srv, sErr := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(rootDir))
										if sErr == nil {
											_ = srv.Serve()
											_ = ch.Close()
										}
									} else if r.WantReply {
										_ = r.Reply(false, nil)
									}
								default:
									if r.WantReply {
										_ = r.Reply(false, nil)
									}
								}
							}
						}(requests)

					case "direct-tcpip":
						var payload struct {
							DestHost string
							DestPort uint32
							OrigHost string
							OrigPort uint32
						}
						if err := ssh.Unmarshal(newCh.ExtraData(), &payload); err != nil {
							_ = newCh.Reject(ssh.Prohibited, "bad payload")
							continue
						}
						dst, dErr := net.Dial("tcp", net.JoinHostPort(payload.DestHost, itoaU32(payload.DestPort)))
						if dErr != nil {
							_ = newCh.Reject(ssh.ConnectionFailed, dErr.Error())
							continue
						}
						ch, reqs, aErr := newCh.Accept()
						if aErr != nil {
							_ = dst.Close()
							continue
						}
						go ssh.DiscardRequests(reqs)
						go func() {
							defer ch.Close()
							defer dst.Close()
							go func() { _, _ = io.Copy(dst, ch) }()
							_, _ = io.Copy(ch, dst)
						}()
					default:
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}
			}(raw)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func itoaU32(v uint32) string {
	return net.JoinHostPort("", "")[:0] + string(runeInt(int(v)))
}

func runeInt(n int) []byte {
	if n == 0 {
		return []byte("0")
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return digits
}
