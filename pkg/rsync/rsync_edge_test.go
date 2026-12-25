// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package rsync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/protocol"
)

func TestWireMuxAndFileListEdgeCases(t *testing.T) {
	// Test MsgSuccess (ignored), MsgInfo, MsgError, unknown tag, and MsgData.
	var wire bytes.Buffer
	mw := NewMuxWriter(&wire)
	_ = mw.WriteFrame(MsgSuccess, []byte("ignored"))
	_ = mw.WriteFrame(MsgInfo, []byte("info msg\n"))
	_ = mw.WriteFrame(MsgError, []byte("err msg\n"))
	_ = mw.WriteFrame(99, []byte("unknown"))
	_, _ = mw.Write([]byte("payload"))

	var msgs []string
	mr := NewMuxReader(&wire, func(tag byte, text string) {
		msgs = append(msgs, text)
	})
	got, err := io.ReadAll(mr)
	if err != nil {
		t.Fatalf("MuxReader ReadAll failed: %v", err)
	}
	if string(got) != "payload" || len(msgs) != 2 {
		t.Fatalf("unexpected mux output: data=%q msgs=%v", got, msgs)
	}

	// ReadFileList invalid XMIT_SAME_NAME prefix length.
	badSame := bytes.NewBuffer([]byte{XmitSameName, 10, 1, 'a'})
	if _, err := ReadFileList(badSame); err == nil {
		t.Fatalf("expected error on invalid XMIT_SAME_NAME prefix length")
	}
	// ReadFileList invalid long filename length.
	var badLong bytes.Buffer
	badLong.WriteByte(XmitLongName)
	_ = WriteInt32(&badLong, -5)
	if _, err := ReadFileList(&badLong); err == nil {
		t.Fatalf("expected error on invalid filename length")
	}
	// ReadFileList EOF.
	if _, err := ReadFileList(bytes.NewReader(nil)); err == nil {
		t.Fatalf("expected EOF on empty file list")
	}

	// readSignaturesWire edge cases.
	var sigBuf bytes.Buffer
	_ = writeSignaturesWire(&sigBuf, SumHead{Count: 0, BlockLen: 1024, SumLen: 16}, nil)
	if h, sigs, err := readSignaturesWire(&sigBuf); err != nil || h.Count != 0 || sigs != nil {
		t.Fatalf("expected empty sigs, got h=%+v sigs=%v err=%v", h, sigs, err)
	}
	var badSumLen bytes.Buffer
	_ = writeSignaturesWire(&badSumLen, SumHead{Count: 1, BlockLen: 1024, SumLen: 99}, nil)
	if _, _, err := readSignaturesWire(&badSumLen); err == nil {
		t.Fatalf("expected error on invalid sumLen")
	}
	// Truncated signature entry.
	var truncSig bytes.Buffer
	_ = WriteInt32(&truncSig, 1)
	_ = WriteInt32(&truncSig, 1024)
	_ = WriteInt32(&truncSig, 16)
	_ = WriteInt32(&truncSig, 0)
	if _, _, err := readSignaturesWire(&truncSig); err == nil {
		t.Fatalf("expected error on truncated signature")
	}
	// SafeJoin with empty / dot returns root.
	root := t.TempDir()
	if got, err := SafeJoin(root, "."); err != nil || got != filepath.Clean(root) {
		t.Fatalf("SafeJoin dot mismatch: %q err=%v", got, err)
	}
}

func TestClientHandshakeAndServerErrorBranches(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		resp string
	}{
		{"bad-greet", "NOT_RSYNC\n"},
		{"exit", "@RSYNCD: 27.0\n@RSYNCD: EXIT\n"},
		{"error", "@RSYNCD: 27.0\n@ERROR: denied\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli := &Client{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					c1, c2 := net.Pipe()
					go func() {
						defer c2.Close()
						_, _ = io.WriteString(c2, tc.resp)
						_, _ = io.Copy(io.Discard, c2)
					}()
					return c1, nil
				},
			}
			_, err := cli.ListDir(ctx, Target{Host: "h", Port: "873", Module: "m"})
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// ListModules with commentless module and @ERROR.
	listCli := &Client{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = io.WriteString(c2, "@RSYNCD: 27.0\n")
				buf := make([]byte, 128)
				_, _ = c2.Read(buf)
				_, _ = c2.Read(buf)
				_, _ = io.WriteString(c2, "baremod\n\n@RSYNCD: EXIT\n")
			}()
			return c1, nil
		},
	}
	mods, err := listCli.ListModules(ctx, "h")
	if err != nil || len(mods) != 1 || mods[0].Name != "baremod" {
		t.Fatalf("unexpected ListModules: %+v err=%v", mods, err)
	}

	// Server auth edge case: malformed auth response (no space).
	authDir := t.TempDir()
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []Module{
			{Name: "sec", Path: authDir, Users: map[string]string{"u": "p"}},
		},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	_, _ = conn.Read(buf)
	_, _ = io.WriteString(conn, "@RSYNCD: 27.0\nsec\n")
	_, _ = conn.Read(buf) // AUTHREQD
	_, _ = io.WriteString(conn, "malformed_no_space\n")
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "@ERROR: auth failed") {
		t.Fatalf("expected auth failed for malformed line, got %q", string(buf[:n]))
	}
	// ListModules with server returning @ERROR.
	errListCli := &Client{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				_, _ = io.WriteString(c2, "@RSYNCD: 27.0\n")
				buf := make([]byte, 128)
				_, _ = c2.Read(buf)
				_, _ = c2.Read(buf)
				_, _ = io.WriteString(c2, "@ERROR: listing disabled\n")
			}()
			return c1, nil
		},
	}
	if _, err := errListCli.ListModules(ctx, "h:873"); err == nil {
		t.Fatalf("expected error from ListModules on @ERROR")
	}

	// collectItems on nonexistent path and canceled context.
	if _, err := srv.collectItems(ctx, authDir, "does-not-exist", false); err == nil {
		t.Fatalf("expected error on missing collectItems target")
	}
	cCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := srv.collectItems(cCtx, authDir, ".", false); err == nil {
		t.Fatalf("expected context error on collectItems")
	}
}

func TestVFSNonRootErrorsAndConfigAuth(t *testing.T) {
	ctx := context.Background()
	modDir := t.TempDir()
	srv := NewServer(ServerConfig{
		ListenAddr: "127.0.0.1:0",
		Modules: []Module{
			{Name: "m", Path: modDir, Writable: true, Users: map[string]string{"bob": "pw"}},
		},
	})
	addr, err := srv.Start(ctx)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	host, port, _ := net.SplitHostPort(addr)
	drv := NewDriver()
	sessRaw, err := drv.Open(ctx, protocol.OpenRequest{
		Config: protocol.ConfigMap{
			"host":     host,
			"port":     port,
			"path":     "m",
			"user":     "bob",
			"password": "pw",
		},
	})
	if err != nil {
		t.Fatalf("Driver.Open config auth failed: %v", err)
	}
	sess := sessRaw.(protocol.VFSSession)
	var stateChanged bool
	sess.OnStateChange(func(st protocol.SessionState, _ error) {
		if st == protocol.StateClosed {
			stateChanged = true
		}
	})

	// Stat root & missing entry.
	if st, err := sess.Stat(ctx, "/"); err != nil || !st.IsDir {
		t.Fatalf("Stat root failed: %+v err=%v", st, err)
	}
	if _, err := sess.Stat(ctx, "/missing.txt"); err == nil {
		t.Fatalf("expected error for missing Stat entry")
	}
	if err := sess.MkdirAll(ctx, "/", 0o755); err != protocol.ErrUnsupportedFeature {
		t.Fatalf("expected ErrUnsupportedFeature for root MkdirAll, got %v", err)
	}
	if err := sess.Remove(ctx, "/", false); err != protocol.ErrUnsupportedFeature {
		t.Fatalf("expected ErrUnsupportedFeature for root Remove, got %v", err)
	}
	if err := sess.Rename(ctx, "/", "/b"); err != protocol.ErrUnsupportedFeature {
		t.Fatalf("expected ErrUnsupportedFeature for root Rename, got %v", err)
	}
	if _, err := sess.OpenWriter(ctx, "/", WriteOptsDefault()); err == nil {
		t.Fatalf("expected error for root OpenWriter")
	}

	// rootMode OpenReader & Stat on module name.
	rootSess, _ := NewVFSSession("rsync://bob:pw@"+addr+"/", NewClient())
	if _, err := rootSess.OpenReader(ctx, "/", 0); err == nil {
		t.Fatalf("expected error for root OpenReader")
	}
	if st, err := rootSess.Stat(ctx, "/m"); err != nil || !st.IsDir {
		t.Fatalf("expected module dir Stat, got %+v err=%v", st, err)
	}
	_ = rootSess.Close()

	// Close triggers OnStateChange callback and is idempotent.
	_ = sess.Close()
	_ = sess.Close()
	if !stateChanged {
		t.Fatalf("expected OnStateChange called on Close")
	}

	// rsync+ssh:// URI against closed port returns init error cleanly.
	_, err = drv.Open(ctx, protocol.OpenRequest{URI: "rsync+ssh://127.0.0.1:1/tmp"})
	if err == nil {
		t.Fatalf("expected error for unreachable rsync+ssh")
	}
}

func TestDialPureGoSSHKeyAuthAndSingleFileSyncSSH(t *testing.T) {
	// Generate Ed25519 key pair and write OpenSSH private key file.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "test key")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), sshPub.Marshal()) {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	cfg.AddHostKey(mustTestSSHSigner(t))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					_ = nc.Reject(ssh.UnknownChannelType, "none")
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum := 0
	for i := 0; i < len(portStr); i++ {
		portNum = portNum*10 + int(portStr[i]-'0')
	}
	cli, conn, err := dialPureGoSSHClient(context.Background(), SSHSyncOptions{
		SSHHost:    host,
		SSHPort:    portNum,
		SSHKeyPath: keyPath,
	})
	if err != nil {
		t.Fatalf("dialPureGoSSHClient key auth failed: %v", err)
	}
	_ = cli.Close()
	_ = conn.Close()

	// Single-file push & pull via SyncSSH + identical file skip.
	sftpCli, stopSFTP := startInProcessSFTPServer(t)
	defer stopSFTP()
	srcFile := filepath.Join(t.TempDir(), "single.dat")
	_ = os.WriteFile(srcFile, []byte("single-ssh-payload"), 0o644)
	remDir := t.TempDir()
	ctx := context.Background()
	if _, err := SyncSSH(ctx, SSHSyncOptions{
		Push:       true,
		LocalPath:  srcFile,
		RemotePath: remDir,
		SSHClient:  sftpCli,
	}); err != nil {
		t.Fatalf("single-file SyncSSH push failed: %v", err)
	}
	// Repeat push hits identical-file skip path.
	if _, err := SyncSSH(ctx, SSHSyncOptions{
		Push:       true,
		LocalPath:  srcFile,
		RemotePath: remDir,
		SSHClient:  sftpCli,
	}); err != nil {
		t.Fatalf("repeat single-file SyncSSH push failed: %v", err)
	}
	// Pull single file.
	pullDir := t.TempDir()
	if _, err := SyncSSH(ctx, SSHSyncOptions{
		Push:       false,
		LocalPath:  pullDir,
		RemotePath: filepath.Join(remDir, "single.dat"),
		SSHClient:  sftpCli,
	}); err != nil {
		t.Fatalf("single-file SyncSSH pull failed: %v", err)
	}
	// Repeat pull hits identical-file skip path.
	if _, err := SyncSSH(ctx, SSHSyncOptions{
		Push:       false,
		LocalPath:  pullDir,
		RemotePath: filepath.Join(remDir, "single.dat"),
		SSHClient:  sftpCli,
	}); err != nil {
		t.Fatalf("repeat single-file SyncSSH pull failed: %v", err)
	}
	// SyncSSH on missing local path errors cleanly.
	if _, err := SyncSSH(ctx, SSHSyncOptions{
		Push:       true,
		LocalPath:  filepath.Join(t.TempDir(), "nope"),
		RemotePath: remDir,
		SSHClient:  sftpCli,
	}); err == nil {
		t.Fatalf("expected error on missing local path")
	}
}
