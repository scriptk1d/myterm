package protocol

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/sshconfig"

	"golang.org/x/crypto/ssh"
)

func generateTestEd25519Key(t *testing.T, dir, name string) (string, ssh.PublicKey, ssh.Signer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	keyPath := filepath.Join(dir, name)
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("new ssh public key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new ssh signer: %v", err)
	}
	return keyPath, sshPub, signer
}

type testJumpServer struct {
	addr         string
	port         int
	forwardCount atomic.Int32
	closeFn      func()
}

func startMockSSHJumpServer(t *testing.T, allowedUser string, allowedPub ssh.PublicKey, hostSigner ssh.Signer) *testJumpServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen jump server: %v", err)
	}
	srv := &testJumpServer{
		addr:    ln.Addr().String(),
		port:    ln.Addr().(*net.TCPAddr).Port,
		closeFn: func() { _ = ln.Close() },
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == allowedUser && bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("jump auth rejected for user=%q", conn.User())
		},
	}
	cfg.AddHostKey(hostSigner)

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "direct-tcpip" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					var payload struct {
						DestAddr string
						DestPort uint32
						OrigAddr string
						OrigPort uint32
					}
					if err := ssh.Unmarshal(newChan.ExtraData(), &payload); err != nil {
						_ = newChan.Reject(ssh.ConnectionFailed, "bad payload")
						continue
					}
					targetConn, err := net.DialTimeout("tcp", net.JoinHostPort(payload.DestAddr, fmt.Sprintf("%d", payload.DestPort)), 3*time.Second)
					if err != nil {
						_ = newChan.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					srv.forwardCount.Add(1)
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						_ = targetConn.Close()
						continue
					}
					go ssh.DiscardRequests(chReqs)
					go func() {
						_, _ = io.Copy(targetConn, ch)
						_ = targetConn.Close()
					}()
					go func() {
						_, _ = io.Copy(ch, targetConn)
						_ = ch.Close()
					}()
				}
			}(rawConn)
		}
	}()
	t.Cleanup(srv.closeFn)
	return srv
}

func startMockSSHTargetServer(t *testing.T, allowedUser string, allowedPub ssh.PublicKey, hostSigner ssh.Signer) (string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target server: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == allowedUser && bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("target auth rejected for user=%q", conn.User())
		},
	}
	cfg.AddHostKey(hostSigner)

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							if req.Type == "exec" {
								_ = req.Reply(true, nil)
								_, _ = ch.Write([]byte("TARGET-OK"))
								_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								return
							}
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
					}()
				}
			}(rawConn)
		}
	}()
	return ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port
}

func TestSSHProxyJumpAliasEndToEndImportRuntimeAndHotReload(t *testing.T) {
	tmpHome := t.TempDir()
	sshDir := filepath.Join(tmpHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	// Separate keys for jump server vs target server (verifies target cert/key/password do not poison jump hop!)
	jumpKeyPath, jumpPub, _ := generateTestEd25519Key(t, sshDir, "id_jump")
	targetKeyPath, targetPub, _ := generateTestEd25519Key(t, sshDir, "id_target")
	_, _, hostSigner := generateTestEd25519Key(t, sshDir, "id_host")

	jump1 := startMockSSHJumpServer(t, "jumpadmin", jumpPub, hostSigner)
	jump2 := startMockSSHJumpServer(t, "jumpadmin2", jumpPub, hostSigner)
	_, targetPort := startMockSSHTargetServer(t, "appuser", targetPub, hostSigner)

	cfgPath := filepath.Join(sshDir, "config")
	writeCfg := func(jumpPort int, jumpUser string) {
		body := fmt.Sprintf(`
Host my-bastion-alias
    HostName 127.0.0.1
    Port %d
    User %s
    IdentityFile %s

Host my-internal-target
    HostName 127.0.0.1
    Port %d
    User appuser
    IdentityFile %s
    ProxyJump my-bastion-alias
`, jumpPort, jumpUser, jumpKeyPath, targetPort, targetKeyPath)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write ssh config: %v", err)
		}
	}
	writeCfg(jump1.port, "jumpadmin")

	// Flow 1: Import-time resolved URI -> real SSH dial through Jump Server #1 -> Target Server
	entries, err := sshconfig.ParseFile(cfgPath)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	var targetEntry sshconfig.HostEntry
	for _, e := range entries {
		if e.Alias == "my-internal-target" {
			targetEntry = e
		}
	}
	if targetEntry.Alias == "" {
		t.Fatal("my-internal-target not found in parsed entries")
	}

	_, importedCfg, err := ParseURI(targetEntry.ToURI())
	if err != nil {
		t.Fatalf("ParseURI(%q) failed: %v", targetEntry.ToURI(), err)
	}
	// Poison targetCfg with a bogus cert_path/password to prove jump hop isolates its own auth
	importedCfg["password"] = "wrong-target-password"

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tx, jClis, jConns, jClosers, err := dialSSHJumpChainWithClosers(
		ctx,
		&DirectTransport{},
		importedCfg.String("jump_host"),
		importedCfg,
		ssh.InsecureIgnoreHostKey(),
		nil,
	)
	if err != nil {
		t.Fatalf("Flow 1 (import-time resolved alias) dialSSHJumpChain failed: %v", err)
	}
	targetSSHCfg, tCloser, err := buildSSHClientConfigWithAgentCloser(ctx, "appuser@127.0.0.1", importedCfg, nil)
	if err != nil {
		t.Fatalf("build target ssh cfg: %v", err)
	}
	targetSSHCfg.HostKeyCallback = ssh.InsecureIgnoreHostKey()
	targetCli, targetRaw, err := dialSSHClientOverTransport(ctx, tx, fmt.Sprintf("127.0.0.1:%d", targetPort), targetSSHCfg)
	if err != nil {
		t.Fatalf("Flow 1 target dial over jump failed: %v", err)
	}
	_ = targetCli.Close()
	_ = targetRaw.Close()
	if tCloser != nil {
		_ = tCloser.Close()
	}
	for _, c := range jClis {
		_ = c.Close()
	}
	for _, c := range jConns {
		_ = c.Close()
	}
	for _, c := range jClosers {
		if c != nil {
			_ = c.Close()
		}
	}
	if jump1.forwardCount.Load() < 1 {
		t.Fatalf("expected Jump Server #1 to forward >= 1 connection, got %d", jump1.forwardCount.Load())
	}

	// Flow 2: Connect-time runtime fallback (pre-existing bookmark with raw unresolved jump_host=my-bastion-alias)
	rawBookmarkCfg := ConfigMap{
		"host":        "127.0.0.1",
		"port":        targetPort,
		"user":        "appuser",
		"auth_method": "key",
		"key_path":    targetKeyPath,
		"jump_host":   "my-bastion-alias",
	}
	muxKeyBefore := computeSSHMuxKey(fmt.Sprintf("127.0.0.1:%d", targetPort), rawBookmarkCfg, &DirectTransport{})
	tx2, jClis2, jConns2, jClosers2, err := dialSSHJumpChainWithClosers(
		ctx,
		&DirectTransport{},
		rawBookmarkCfg.String("jump_host"),
		rawBookmarkCfg,
		ssh.InsecureIgnoreHostKey(),
		nil,
	)
	if err != nil {
		t.Fatalf("Flow 2 (connect-time alias fallback) failed: %v", err)
	}
	targetCli2, targetRaw2, err := dialSSHClientOverTransport(ctx, tx2, fmt.Sprintf("127.0.0.1:%d", targetPort), targetSSHCfg)
	if err != nil {
		t.Fatalf("Flow 2 target dial failed: %v", err)
	}
	_ = targetCli2.Close()
	_ = targetRaw2.Close()
	for _, c := range jClis2 {
		_ = c.Close()
	}
	for _, c := range jConns2 {
		_ = c.Close()
	}
	for _, c := range jClosers2 {
		if c != nil {
			_ = c.Close()
		}
	}
	if jump1.forwardCount.Load() < 2 {
		t.Fatalf("expected Jump Server #1 forwardCount >= 2 after runtime fallback, got %d", jump1.forwardCount.Load())
	}

	// Flow 3: Environment change — rewrite ~/.ssh/config so my-bastion-alias points to Jump Server #2
	writeCfg(jump2.port, "jumpadmin2")
	muxKeyAfter := computeSSHMuxKey(fmt.Sprintf("127.0.0.1:%d", targetPort), rawBookmarkCfg, &DirectTransport{})
	if muxKeyBefore == muxKeyAfter {
		t.Fatal("Flow 3: ssh mux cache key did not change after ~/.ssh/config updated jump alias target")
	}
	tx3, jClis3, jConns3, jClosers3, err := dialSSHJumpChainWithClosers(
		ctx,
		&DirectTransport{},
		rawBookmarkCfg.String("jump_host"),
		rawBookmarkCfg,
		ssh.InsecureIgnoreHostKey(),
		nil,
	)
	if err != nil {
		t.Fatalf("Flow 3 (reloaded alias -> Jump Server #2) failed: %v", err)
	}
	targetCli3, targetRaw3, err := dialSSHClientOverTransport(ctx, tx3, fmt.Sprintf("127.0.0.1:%d", targetPort), targetSSHCfg)
	if err != nil {
		t.Fatalf("Flow 3 target dial over Jump Server #2 failed: %v", err)
	}
	_ = targetCli3.Close()
	_ = targetRaw3.Close()
	for _, c := range jClis3 {
		_ = c.Close()
	}
	for _, c := range jConns3 {
		_ = c.Close()
	}
	for _, c := range jClosers3 {
		if c != nil {
			_ = c.Close()
		}
	}
	if jump2.forwardCount.Load() < 1 {
		t.Fatalf("expected Jump Server #2 forwardCount >= 1 after config update, got %d", jump2.forwardCount.Load())
	}

	// Flow 4: Bare bracketed IPv6 jump hop must dial [::1]:22 rather than [[::1]]:22
	var dialedAddr string
	probeTransport := TunnelMiddleware(TunnelHooks{
		LayerName: "probe",
		DialStream: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialedAddr = addr
			return nil, fmt.Errorf("probe-stop")
		},
	})(&DirectTransport{})
	_, _, _, _, _ = dialSSHJumpChainWithClosers(ctx, probeTransport, "v6ops@[::1]", rawBookmarkCfg, ssh.InsecureIgnoreHostKey(), nil)
	if dialedAddr != "[::1]:22" {
		t.Fatalf("Flow 4: bare bracketed IPv6 hop dialed %q instead of [::1]:22", dialedAddr)
	}
	if strings.Contains(dialedAddr, "[[") {
		t.Fatalf("Flow 4: double-bracket IPv6 bug regressed: %q", dialedAddr)
	}
}

func TestSSHProxyURLAliasResolutionWithCustomPortAndBookmarkFallback(t *testing.T) {
	tmpHome := t.TempDir()
	sshDir := filepath.Join(tmpHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	jumpKeyPath, jumpPub, _ := generateTestEd25519Key(t, sshDir, "id_zhao_jump")
	_, targetPub, _ := generateTestEd25519Key(t, sshDir, "id_zhao_target")
	_, _, hostSigner := generateTestEd25519Key(t, sshDir, "id_zhao_host")

	jumpSrv := startMockSSHJumpServer(t, "zhaouser", jumpPub, hostSigner)
	_, targetPort := startMockSSHTargetServer(t, "root", targetPub, hostSigner)

	// Replicate exact user scenario: proxy_url=ssh://zhao-lab-aio where zhao-lab-aio is in ~/.ssh/config with custom non-22 port!
	cfgPath := filepath.Join(sshDir, "config")
	body := fmt.Sprintf(`
Host zhao-lab-aio
    HostName 127.0.0.1
    Port %d
    User zhaouser
    IdentityFile %s
`, jumpSrv.port, jumpKeyPath)
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	mws, err := ChainProxyMiddlewares("ssh://zhao-lab-aio")
	if err != nil {
		t.Fatalf("ChainProxyMiddlewares(ssh://zhao-lab-aio) failed: %v", err)
	}
	if len(mws) == 0 {
		t.Fatal("expected non-empty proxy middleware")
	}
	tx := ChainTransport(&DirectTransport{}, mws...)
	if strings.Contains(tx.Name(), "zhao-lab-aio:22") {
		t.Fatalf("proxy_url did not resolve alias+port! transport=%q", tx.Name())
	}
	expectedHostPort := fmt.Sprintf("127.0.0.1:%d", jumpSrv.port)
	if !strings.Contains(tx.Name(), expectedHostPort) {
		t.Fatalf("expected resolved custom port %q in transport name, got %q", expectedHostPort, tx.Name())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tx.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", targetPort))
	if err != nil {
		t.Fatalf("dial via resolved proxy_url ssh://zhao-lab-aio failed: %v", err)
	}
	_ = conn.Close()
	if jumpSrv.forwardCount.Load() < 1 {
		t.Fatalf("expected jump server forwardCount >= 1, got %d", jumpSrv.forwardCount.Load())
	}

	// Now test bookmark fallback when ~/.ssh/config does NOT exist (e.g. custom imported file)
	_ = os.Remove(cfgPath)
	RegisterCustomProxyMiddleware("ssh-bm", func(rawURI string) (TransportMiddleware, error) {
		id := strings.TrimPrefix(rawURI, "ssh-bm://")
		if strings.EqualFold(id, "custom-bm-alias") {
			return ProxyURIMiddlewareDirect(fmt.Sprintf("ssh://zhaouser@127.0.0.1:%d?auth_method=key&key_path=%s&host_key_policy=ignore", jumpSrv.port, jumpKeyPath))
		}
		return nil, fmt.Errorf("not found: %s", id)
	})
	mwBM, err := ProxyURIMiddleware("ssh://custom-bm-alias")
	if err != nil {
		t.Fatalf("ProxyURIMiddleware bookmark fallback failed: %v", err)
	}
	txBM := mwBM(&DirectTransport{})
	if !strings.Contains(txBM.Name(), expectedHostPort) {
		t.Fatalf("bookmark fallback did not resolve custom port %q: %q", expectedHostPort, txBM.Name())
	}
}
