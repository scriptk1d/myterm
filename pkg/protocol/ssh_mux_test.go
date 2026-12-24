package protocol_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/protocol"
	"myterm/pkg/sshagent"
)

func startMuxCountingSSHServer(t *testing.T, allowedPub ssh.PublicKey) (addr string, tcpAccepts *atomic.Int32, authCalls *atomic.Int32, stop func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("NewSignerFromKey: %v", err)
	}

	var accepts atomic.Int32
	var auths atomic.Int32

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			auths.Add(1)
			if c.User() == "muxops" && string(pass) == "muxpass" {
				return nil, nil
			}
			return nil, fmt.Errorf("bad credentials")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			auths.Add(1)
			if allowedPub != nil && bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown public key")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	go func() {
		for {
			rawC, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(nc net.Conn) {
				_, chans, reqs, sErr := ssh.NewServerConn(nc, srvCfg)
				if sErr != nil {
					_ = nc.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, aErr := newCh.Accept()
					if aErr != nil {
						continue
					}
					go func(c ssh.Channel, in <-chan *ssh.Request) {
						defer c.Close()
						for req := range in {
							switch req.Type {
							case "pty-req", "auth-agent-req@openssh.com", "env", "window-change":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								go ssh.DiscardRequests(in)
								_, _ = c.Write([]byte("MUX_SHELL_READY\r\n"))
								_, _ = io.Copy(c, c)
								return
							case "exec":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = c.Write([]byte("EXEC_OK\n"))
								_, _ = c.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								return
							case "subsystem":
								if len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
									srv, err := sftp.NewServer(c)
									if err == nil {
										_ = srv.Serve()
									}
									return
								}
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}(ch, chReqs)
				}
			}(rawC)
		}
	}()

	return ln.Addr().String(), &accepts, &auths, func() { _ = ln.Close() }
}

func TestSSHMultiplexPoolSharesMasterAcrossConcurrentSSHAndSFTPAndBuiltinVaultAgent(t *testing.T) {
	_, userPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	userSigner, _ := ssh.NewSignerFromKey(userPriv)
	pemBlk, _ := ssh.MarshalPrivateKey(userPriv, "vault-mux@myterm")
	pemBytes := pem.EncodeToMemory(pemBlk)

	va := sshagent.DefaultVaultAgent()
	_ = va.PurgeAll()
	defer va.PurgeAll()
	if _, err := va.LoadPrivateKeyPEM("vault-mux", pemBytes, nil, nil); err != nil {
		t.Fatalf("LoadPrivateKeyPEM: %v", err)
	}

	addr, tcpAccepts, authCalls, stopSrv := startMuxCountingSSHServer(t, userSigner.PublicKey())
	defer stopSrv()

	reg := protocol.NewDefaultRegistry()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	// Authenticate using Built-In VaultAgent (`auth_method=agent`, no SSH_AUTH_SOCK required!)
	sshURI := fmt.Sprintf("ssh://muxops@%s?auth_method=agent&inject_osc=false", addr)
	sftpURI := fmt.Sprintf("sftp://muxops@%s?auth_method=agent", addr)

	// Launch 3 concurrent sessions (2 SSH PTYs + 1 SFTP VFS) simultaneously to verify singleflight + multiplexing
	var wg sync.WaitGroup
	sessions := make([]protocol.Session, 3)
	errs := make([]error, 3)
	uris := []string{sshURI, sshURI, sftpURI}

	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sessions[idx], errs[idx] = reg.OpenURI(ctx, uris[idx])
		}(i)
	}
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("OpenURI[%d] failed: %v", i, e)
		}
	}
	defer func() {
		for _, s := range sessions {
			if s != nil {
				_ = s.Close()
			}
		}
	}()

	if got := tcpAccepts.Load(); got != 1 {
		t.Fatalf("expected exactly 1 TCP connection via ControlMaster multiplexing, got %d", got)
	}
	if got := authCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 SSH authentication handshake across 3 multiplexed sessions, got %d", got)
	}

	sharedCount := 0
	for _, s := range sessions {
		if ss, ok := s.(*protocol.SSHSession); ok && ss.IsMultiplexed() {
			sharedCount++
		}
		if sf, ok := s.(*protocol.SFTPSession); ok && sf.IsMultiplexed() {
			sharedCount++
		}
	}
	if sharedCount != 2 {
		t.Fatalf("expected 2 secondary sessions to report IsMultiplexed() == true, got %d", sharedCount)
	}

	// Closing session 0 must leave session 1's multiplexed SSH channel completely operational
	_ = sessions[0].Close()
	sessions[0] = nil

	ssh2 := sessions[1].(*protocol.SSHSession)
	out, err := ssh2.ExecCommand(ctx, "echo ok")
	if err != nil || out != "EXEC_OK\n" {
		t.Fatalf("remaining multiplexed SSHSession failed after peer tab closed: out=%q err=%v", out, err)
	}
}
