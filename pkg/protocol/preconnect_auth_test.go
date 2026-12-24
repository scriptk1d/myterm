package protocol_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/knownhosts"
	"myterm/pkg/protocol"
	"myterm/pkg/totp"
)

func TestSSHKeyboardInteractiveTOTPUserCertHostCAProxyAndWOL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	// 1. Verify Wake-on-LAN 102-byte UDP Magic Packet + UDP Port Knocking
	wolConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer wolConn.Close()
	wolPort := wolConn.LocalAddr().(*net.UDPAddr).Port

	knockUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer knockUDP.Close()
	knockPort := knockUDP.LocalAddr().(*net.UDPAddr).Port

	// 2. Generate Host CA, sign Server Host Certificate, generate User CA, sign User Certificate
	_, hostCAPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostCASigner, _ := ssh.NewSignerFromKey(hostCAPriv)

	_, srvHostPriv, _ := ed25519.GenerateKey(rand.Reader)
	srvHostSigner, _ := ssh.NewSignerFromKey(srvHostPriv)
	hostCert := &ssh.Certificate{
		Key:             srvHostSigner.PublicKey(),
		Serial:          101,
		CertType:        ssh.HostCert,
		KeyId:           "bastion-host-cert",
		ValidPrincipals: []string{"127.0.0.1", "localhost"},
		ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := hostCert.SignCert(rand.Reader, hostCASigner); err != nil {
		t.Fatalf("SignCert host: %v", err)
	}
	srvCertSigner, err := ssh.NewCertSigner(hostCert, srvHostSigner)
	if err != nil {
		t.Fatalf("NewCertSigner host: %v", err)
	}

	_, userCAPriv, _ := ed25519.GenerateKey(rand.Reader)
	userCASigner, _ := ssh.NewSignerFromKey(userCAPriv)
	_, userPriv, _ := ed25519.GenerateKey(rand.Reader)
	userRawSigner, _ := ssh.NewSignerFromKey(userPriv)
	userCert := &ssh.Certificate{
		Key:             userRawSigner.PublicKey(),
		Serial:          202,
		CertType:        ssh.UserCert,
		KeyId:           "ops-user-cert",
		ValidPrincipals: []string{"certuser"},
		ValidAfter:      uint64(time.Now().Add(-time.Hour).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := userCert.SignCert(rand.Reader, userCASigner); err != nil {
		t.Fatalf("SignCert user: %v", err)
	}

	tmpDir := t.TempDir()
	userKeyPath := filepath.Join(tmpDir, "id_ed25519")
	pemBlk, err := ssh.MarshalPrivateKey(userPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userKeyPath, pem.EncodeToMemory(pemBlk), 0o600); err != nil {
		t.Fatal(err)
	}
	// Save companion `<key_path>-cert.pub`
	if err := os.WriteFile(userKeyPath+"-cert.pub", ssh.MarshalAuthorizedKey(userCert), 0o644); err != nil {
		t.Fatal(err)
	}

	// Register `@cert-authority` in knownhosts.Store under PolicyStrict!
	khStore := knownhosts.NewStore(filepath.Join(tmpDir, "known_hosts"), knownhosts.PolicyStrict)
	if err := khStore.AddCertAuthority("127.0.0.1", string(ssh.MarshalAuthorizedKey(hostCASigner.PublicKey()))); err != nil {
		t.Fatalf("AddCertAuthority: %v", err)
	}

	// 3. Spin up SSH Server accepting BOTH:
	//    (a) OpenSSH User Certificate signed by `userCASigner`, AND
	//    (b) Keyboard-Interactive 2-question MFA (Bastion node question + RFC 6238 TOTP code) with NO pre-saved password!
	totpSeed := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("MYTERM-SSH-2FA-SEED!"))
	var certLogins atomic.Int32
	var mfaLogins atomic.Int32

	certChecker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return bytes.Equal(auth.Marshal(), userCASigner.PublicKey().Marshal())
		},
	}
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() != "certuser" {
				return nil, fmt.Errorf("user %s must use keyboard-interactive MFA", c.User())
			}
			perms, cErr := certChecker.Authenticate(c, pubKey)
			if cErr == nil {
				certLogins.Add(1)
			}
			return perms, cErr
		},
		KeyboardInteractiveCallback: func(c ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			ans, err := client(c.User(), "Bastion MFA Challenge", []string{"Target Cluster:", "Verification code:"}, []bool{true, false})
			if err != nil || len(ans) != 2 {
				return nil, fmt.Errorf("mfa aborted")
			}
			wantCode, _, _ := totp.GenerateNow(totpSeed)
			if ans[0] != "prod-sg-1" || ans[1] != wantCode {
				return nil, fmt.Errorf("invalid MFA answers: got %v, wantCode=%s", ans, wantCode)
			}
			mfaLogins.Add(1)
			return &ssh.Permissions{}, nil
		},
	}
	srvCfg.AddHostKey(srvCertSigner)

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	go func() {
		for {
			c, aErr := sshLn.Accept()
			if aErr != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, chans, reqs, sErr := ssh.NewServerConn(nc, srvCfg)
				if sErr != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, _ := newCh.Accept()
					go func() {
						for r := range chReqs {
							if r.WantReply {
								_ = r.Reply(true, nil)
							}
							if r.Type == "shell" {
								_, _ = ch.Write([]byte("ENTERPRISE_SSH_OK\r\n"))
							}
						}
					}()
				}
			}(c)
		}
	}()

	// 4. Spin up authenticated HTTP CONNECT proxy (`http://puser:ppass@127.0.0.1:<port>`)
	var proxyHits atomic.Int32
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			pc, pErr := proxyLn.Accept()
			if pErr != nil {
				return
			}
			go func(clientConn net.Conn) {
				defer clientConn.Close()
				br := bufio.NewReader(clientConn)
				req, rErr := http.ReadRequest(br)
				if rErr != nil || req.Method != http.MethodConnect {
					return
				}
				if !strings.HasPrefix(req.Header.Get("Proxy-Authorization"), "Basic ") {
					_, _ = io.WriteString(clientConn, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				proxyHits.Add(1)
				upConn, dErr := net.DialTimeout("tcp", req.Host, 3*time.Second)
				if dErr != nil {
					_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer upConn.Close()
				_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(upConn, br) }()
				_, _ = io.Copy(clientConn, upConn)
			}(pc)
		}
	}()

	reg := protocol.NewDefaultRegistry()
	proxyURL := "http://puser:ppass@" + proxyLn.Addr().String()
	sshPort := sshLn.Addr().(*net.TCPAddr).Port

	// Case A: Connect with OpenSSH User Certificate (`*-cert.pub`), `@cert-authority` Host CA, HTTP CONNECT proxy, WOL, and Port Knocking!
	qA := url.Values{}
	qA.Set("auth_method", "key")
	qA.Set("key_path", userKeyPath)
	qA.Set("proxy_url", proxyURL)
	qA.Set("wol_mac", "AA:BB:CC:DD:EE:FF")
	qA.Set("wol_bcast", fmt.Sprintf("127.0.0.1:%d", wolPort))
	qA.Set("port_knock", fmt.Sprintf("%d:udp", knockPort))
	qA.Set("inject_osc", "false")
	uriA := fmt.Sprintf("ssh://certuser@127.0.0.1:%d?%s", sshPort, qA.Encode())

	sessA, err := reg.OpenURI(ctx, uriA, protocol.WithHostKeyCallback(khStore.HostKeyCallback()))
	if err != nil {
		t.Fatalf("OpenURI (OpenSSH User Cert + Host CA + HTTP Proxy + WOL): %v", err)
	}
	defer sessA.Close()

	// Verify WOL 102-byte packet and UDP Port Knock were actually received!
	_ = wolConn.SetReadDeadline(time.Now().Add(time.Second))
	wolBuf := make([]byte, 256)
	nWOL, _, err := wolConn.ReadFromUDP(wolBuf)
	if err != nil || nWOL != 102 {
		t.Fatalf("expected 102-byte WOL magic packet, got n=%d err=%v", nWOL, err)
	}
	_ = knockUDP.SetReadDeadline(time.Now().Add(time.Second))
	knockBuf := make([]byte, 16)
	if nK, _, kErr := knockUDP.ReadFromUDP(knockBuf); kErr != nil || nK == 0 {
		t.Fatalf("expected UDP port knock packet, got n=%d err=%v", nK, kErr)
	}
	if certLogins.Load() != 1 || proxyHits.Load() < 1 {
		t.Fatalf("expected certLogins=1 and proxyHits>=1, got cert=%d proxy=%d", certLogins.Load(), proxyHits.Load())
	}

	// Case B: Connect with Keyboard-Interactive 2FA + Auto-TOTP + Interactive Prompt Handler (no static password!)
	qB := url.Values{}
	qB.Set("auth_method", "password")
	qB.Set("totp_secret", totpSeed)
	qB.Set("inject_osc", "false")
	uriB := fmt.Sprintf("ssh://mfauser@127.0.0.1:%d?%s", sshPort, qB.Encode())

	var promptInvocations atomic.Int32
	sessB, err := reg.OpenURI(ctx, uriB,
		protocol.WithHostKeyCallback(khStore.HostKeyCallback()),
		protocol.WithAuthPromptCallback(func(_ context.Context, req protocol.AuthPromptRequest) ([]string, error) {
			promptInvocations.Add(1)
			out := make([]string, len(req.Questions))
			for i, q := range req.Questions {
				if q.DefaultValue != "" {
					// Question 2 ("Verification code:") was already pre-filled with RFC 6238 TOTP!
					out[i] = q.DefaultValue
				} else if strings.Contains(q.Prompt, "Target Cluster") {
					out[i] = "prod-sg-1"
				}
			}
			return out, nil
		}),
	)
	if err != nil {
		t.Fatalf("OpenURI (Keyboard-Interactive 2FA + TOTP): %v", err)
	}
	defer sessB.Close()
	if promptInvocations.Load() != 1 || mfaLogins.Load() != 1 {
		t.Fatalf("expected promptInvocations=1 & mfaLogins=1, got %d / %d", promptInvocations.Load(), mfaLogins.Load())
	}
}
