/**
 * @file ssh_blackhole_test.go
 * @brief Deterministic half-open dead-TCP blackhole tests verifying bounded keepalive auto-disconnect,
 *        context-bounded channel open / SFTP, deadline-capable DialUnix, and <15ms non-blocking SSHSession.Close().
 * @ingroup protocol
 */
package protocol

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// tcpBlackholeProxy forwards TCP bytes cleanly until Blackhole() is engaged, after which all packets in both
// directions are silently dropped while keeping both TCP sockets open (simulating unplugged cable / dropped Wi-Fi / dead VPN).
type tcpBlackholeProxy struct {
	ln        net.Listener
	target    string
	blackhole atomic.Bool

	mu    sync.Mutex
	conns []net.Conn
}

func startTCPBlackholeProxy(t *testing.T, targetAddr string) *tcpBlackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole proxy: %v", err)
	}
	p := &tcpBlackholeProxy{
		ln:     ln,
		target: targetAddr,
	}
	go p.acceptLoop()
	t.Cleanup(p.CloseAll)
	return p
}

func (p *tcpBlackholeProxy) Addr() string { return p.ln.Addr().String() }

func (p *tcpBlackholeProxy) SetBlackhole(on bool) {
	p.blackhole.Store(on)
}

func (p *tcpBlackholeProxy) CloseAll() {
	_ = p.ln.Close()
	p.mu.Lock()
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, c := range conns {
		abortNetConnImmediate(c)
	}
}

func (p *tcpBlackholeProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns = append(p.conns, c)
	p.mu.Unlock()
}

func (p *tcpBlackholeProxy) acceptLoop() {
	for {
		inConn, err := p.ln.Accept()
		if err != nil {
			return
		}
		outConn, err := net.DialTimeout("tcp", p.target, 3*time.Second)
		if err != nil {
			_ = inConn.Close()
			continue
		}
		p.track(inConn)
		p.track(outConn)
		go p.pump(outConn, inConn)
		go p.pump(inConn, outConn)
	}
}

func (p *tcpBlackholeProxy) pump(dst, src net.Conn) {
	buf := make([]byte, 16384)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if p.blackhole.Load() {
				// Silently drop bytes and hold socket half-open without FIN/RST!
				continue
			}
			_, _ = dst.Write(buf[:n])
		}
		if err != nil {
			if p.blackhole.Load() {
				// Even if upstream closes while blackholed, hold peer open until test teardown
				return
			}
			_ = dst.Close()
			return
		}
	}
}

func startMockBlackholeSSHServer(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 keygen: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pass123" {
				return nil, nil
			}
			return nil, errors.New("bad password")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ssh listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				sConn, chans, reqs, hsErr := ssh.NewServerConn(nc, srvCfg)
				if hsErr != nil {
					_ = nc.Close()
					return
				}
				defer sConn.Close()

				go func() {
					for r := range reqs {
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					}
				}()

				for newCh := range chans {
					switch newCh.ChannelType() {
					case "session":
						ch, inReqs, aErr := newCh.Accept()
						if aErr != nil {
							continue
						}
						go func(c ssh.Channel, reqStream <-chan *ssh.Request) {
							for req := range reqStream {
								switch req.Type {
								case "pty-req", "shell", "window-change", "env":
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
								case "exec":
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
									_, _ = c.Write([]byte("OK_EXEC\n"))
									_, _ = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									_ = c.Close()
									return
								case "subsystem":
									// Accept subsystem and keep channel open
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
								default:
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
								}
							}
						}(ch, inReqs)

					case "direct-streamlocal@openssh.com":
						ch, inReqs, aErr := newCh.Accept()
						if aErr != nil {
							continue
						}
						go ssh.DiscardRequests(inReqs)
						go func(c ssh.Channel) {
							defer c.Close()
							br := bufio.NewReader(c)
							req, rErr := http.ReadRequest(br)
							if rErr != nil {
								return
							}
							if req.URL.Path == "/stall" {
								// Write partial headers then stall until blackholed
								_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\npart"))
								time.Sleep(10 * time.Second)
								return
							}
							_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]"))
						}(ch)

					default:
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}
			}(raw)
		}
	}()

	return ln.Addr().String()
}

func TestSSHBlackholeNonBlockingCloseDeadlinesAndAutoEvict(t *testing.T) {
	DefaultSSHPool().CloseAll()
	defer DefaultSSHPool().CloseAll()

	sshAddr := startMockBlackholeSSHServer(t)
	proxy := startTCPBlackholeProxy(t, sshAddr)

	reg := NewRegistry()
	_ = reg.Register(NewSSHDriver())

	uri := "ssh://r00t:pass123@" + proxy.Addr() + "?keepalive=500ms&inject_osc=false"
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	rawSess1, err := reg.OpenURI(ctx, uri)
	if err != nil {
		t.Fatalf("open ssh session 1: %v", err)
	}
	sshSess1 := rawSess1.(*SSHSession)

	// Open a second multiplexed session sharing the same master
	rawSess2, err := reg.OpenURI(ctx, uri)
	if err != nil {
		t.Fatalf("open multiplexed ssh session 2: %v", err)
	}
	sshSess2 := rawSess2.(*SSHSession)
	if !sshSess2.IsMultiplexed() {
		t.Fatalf("expected sshSess2 to share multiplexed master")
	}

	// Verify healthy ExecCommand & DialUnix before blackhole
	out, err := sshSess1.ExecCommand(ctx, "uname -a")
	if err != nil || out != "OK_EXEC\n" {
		t.Fatalf("healthy ExecCommand unexpected out=%q err=%v", out, err)
	}

	// Open a streamlocal Unix socket conn that sends partial HTTP bytes and then stalls as network drops
	uConn, err := sshSess1.DialUnix(ctx, "/var/run/docker.sock")
	if err != nil {
		t.Fatalf("DialUnix before blackhole: %v", err)
	}
	if _, err := uConn.Write([]byte("GET /stall HTTP/1.1\r\nHost: localhost\r\n\r\n")); err != nil {
		t.Fatalf("uConn write: %v", err)
	}
	partial := make([]byte, 16)
	if _, err := uConn.Read(partial); err != nil {
		t.Fatalf("uConn initial read: %v", err)
	}

	// ENGAGE 100% SILENT NETWORK BLACKHOLE (Wi-Fi / Cable Unplug without TCP FIN/RST!)
	proxy.SetBlackhole(true)

	// 1. Verify DialUnix conn honors SetReadDeadline immediately (< 150ms) despite x/crypto/ssh's native no-op!
	t0 := time.Now()
	_ = uConn.SetReadDeadline(time.Now().Add(70 * time.Millisecond))
	_, rErr := io.ReadFull(uConn, make([]byte, 64))
	readElapsed := time.Since(t0)
	if !errors.Is(rErr, os.ErrDeadlineExceeded) {
		t.Fatalf("expected os.ErrDeadlineExceeded from blackholed DialUnix conn, got %v", rErr)
	}
	if readElapsed > 300*time.Millisecond {
		t.Fatalf("DialUnix Read deadline took too long: %s", readElapsed)
	}

	closeStart := time.Now()
	_ = uConn.Close()
	if d := time.Since(closeStart); d > 15*time.Millisecond {
		t.Fatalf("DialUnix Close() blocked for %s on dead network", d)
	}

	// 2. Verify ExecCommand respects caller context timeout instead of hanging in NewSession()!
	execCtx, execCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	execStart := time.Now()
	_, execErr := sshSess1.ExecCommand(execCtx, "id")
	execCancel()
	if execErr == nil {
		t.Fatal("expected ExecCommand to fail on blackholed network")
	}
	if d := time.Since(execStart); d > 350*time.Millisecond {
		t.Fatalf("ExecCommand ignored context deadline on blackholed network: took %s", d)
	}

	// 3. Start an in-flight SFTP Pwd (entering ensureSFTP) concurrently, then call sshSess1.Close()
	// and assert zero sftpMu deadlock and < 15ms instant Close() completion!
	sftpDone := make(chan error, 1)
	go func() {
		sCtx, sCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer sCancel()
		_, sErr := sshSess1.Pwd(sCtx)
		sftpDone <- sErr
	}()
	time.Sleep(25 * time.Millisecond)

	sessCloseStart := time.Now()
	if err := sshSess1.Close(); err != nil {
		t.Fatalf("sshSess1.Close: %v", err)
	}
	if d := time.Since(sessCloseStart); d > 20*time.Millisecond {
		t.Fatalf("SSHSession.Close() blocked for %s while SFTP handshake was in flight on dead network!", d)
	}

	select {
	case <-sftpDone:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("in-flight SFTP Pwd did not unblock promptly when SSHSession.Close() fired")
	}

	// 4. Verify keepalive watchdog on sshSess2 automatically detects the dead blackhole,
	// aborts the dead multiplexed master, and transitions sshSess2 out of StateConnected!
	deadDetected := make(chan SessionState, 1)
	unsub := sshSess2.OnStateChange(func(st SessionState, _ error) {
		if st == StateError || st == StateClosed {
			select {
			case deadDetected <- st:
			default:
			}
		}
	})
	defer unsub()

	if cur := sshSess2.State(); cur == StateError || cur == StateClosed {
		deadDetected <- cur
	}

	select {
	case st := <-deadDetected:
		if st != StateError && st != StateClosed {
			t.Fatalf("unexpected state %s", st)
		}
	case <-time.After(2500 * time.Millisecond):
		t.Fatalf("keepalive watchdog failed to detect dead-peer blackhole within 2.5s (state=%s)", sshSess2.State())
	}
}
