// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package depcontract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestCryptoPrimitivesContract(t *testing.T) {
	t.Run("XChaCha20Poly1305_RoundTripAndTamper", func(t *testing.T) {
		key := bytes.Repeat([]byte{0x42}, chacha20poly1305.KeySize)
		aead, err := chacha20poly1305.NewX(key)
		if err != nil {
			t.Fatalf("NewX: %v", err)
		}
		nonce := make([]byte, chacha20poly1305.NonceSizeX)
		if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
			t.Fatalf("rand nonce: %v", err)
		}
		aad := []byte("myterm-depcontract-aad")
		plain := []byte("sensitive-vault-payload-v1")
		ct := aead.Seal(nil, nonce, plain, aad)
		got, err := aead.Open(nil, nonce, ct, aad)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("plaintext mismatch: got %q want %q", got, plain)
		}
		tampered := append([]byte(nil), ct...)
		tampered[0] ^= 0xff
		if _, err := aead.Open(nil, nonce, tampered, aad); err == nil {
			t.Fatal("expected tamper rejection on modified ciphertext")
		}
		if _, err := aead.Open(nil, nonce, ct, []byte("wrong-aad")); err == nil {
			t.Fatal("expected tamper rejection on modified AAD")
		}
	})

	t.Run("X25519_KeyAgreement", func(t *testing.T) {
		privA := bytes.Repeat([]byte{0x11}, 32)
		privB := bytes.Repeat([]byte{0x22}, 32)
		pubA, err := curve25519.X25519(privA, curve25519.Basepoint)
		if err != nil {
			t.Fatalf("X25519 pubA: %v", err)
		}
		pubB, err := curve25519.X25519(privB, curve25519.Basepoint)
		if err != nil {
			t.Fatalf("X25519 pubB: %v", err)
		}
		sharedA, err := curve25519.X25519(privA, pubB)
		if err != nil {
			t.Fatalf("X25519 sharedA: %v", err)
		}
		sharedB, err := curve25519.X25519(privB, pubA)
		if err != nil {
			t.Fatalf("X25519 sharedB: %v", err)
		}
		if !bytes.Equal(sharedA, sharedB) {
			t.Fatal("X25519 shared secret mismatch")
		}
	})

	t.Run("Ed25519_SignVerify", func(t *testing.T) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		msg := []byte("myterm-ssh-host-verify")
		sig := ed25519.Sign(priv, msg)
		if !ed25519.Verify(pub, msg, sig) {
			t.Fatal("ed25519 signature verification failed")
		}
		sig[0] ^= 0x01
		if ed25519.Verify(pub, msg, sig) {
			t.Fatal("expected ed25519 rejection on tampered signature")
		}
	})

	t.Run("Argon2id_KDBX4Determinism", func(t *testing.T) {
		pass := []byte("correct horse battery staple")
		salt := []byte("myterm-kdbx4-salt-32bytes-012345")
		k1 := argon2.IDKey(pass, salt, 2, 16*1024, 1, 32)
		k2 := argon2.IDKey(pass, salt, 2, 16*1024, 1, 32)
		if len(k1) != 32 || !bytes.Equal(k1, k2) {
			t.Fatalf("Argon2id non-deterministic or wrong length: len=%d", len(k1))
		}
		kDiff := argon2.IDKey(pass, []byte("different-salt-32bytes-012345678"), 2, 16*1024, 1, 32)
		if bytes.Equal(k1, kDiff) {
			t.Fatal("Argon2id collision on different salt")
		}
	})

	t.Run("PBKDF2_SHA256_VaultVector", func(t *testing.T) {
		// RFC 6070-style deterministic vector with SHA-256.
		key := pbkdf2.Key([]byte("password"), []byte("salt"), 1, 32, sha256.New)
		const wantHex = "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
		if got := hex.EncodeToString(key); got != wantHex {
			t.Fatalf("PBKDF2-SHA256 vector mismatch: got %s want %s", got, wantHex)
		}
	})

	t.Run("HKDF_SHA256", func(t *testing.T) {
		r := hkdf.New(sha256.New, []byte("ikm"), []byte("salt"), []byte("info"))
		out := make([]byte, 32)
		if _, err := io.ReadFull(r, out); err != nil {
			t.Fatalf("HKDF ReadFull: %v", err)
		}
		r2 := hkdf.New(sha256.New, []byte("ikm"), []byte("salt"), []byte("info"))
		out2 := make([]byte, 32)
		if _, err := io.ReadFull(r2, out2); err != nil {
			t.Fatalf("HKDF ReadFull 2: %v", err)
		}
		if !bytes.Equal(out, out2) {
			t.Fatal("HKDF output not deterministic")
		}
	})

	t.Run("MD4_RsyncV27Vector", func(t *testing.T) {
		// RFC 1320 test vector for "abc".
		h := md4.New()
		_, _ = h.Write([]byte("abc"))
		const wantHex = "a448017aaf21d8525fc10ae87aa6729d"
		if got := hex.EncodeToString(h.Sum(nil)); got != wantHex {
			t.Fatalf("MD4 vector mismatch: got %s want %s", got, wantHex)
		}
	})
}

func TestSSHandSFTPContract(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("host keygen: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	clientPub, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("client keygen: %v", err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatalf("client signer: %v", err)
	}
	sshClientPub, err := ssh.NewPublicKey(clientPub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}

	// Verify knownhosts line formatting and hashing.
	khLine := knownhosts.Line([]string{knownhosts.HashHostname("example.local:22")}, hostSigner.PublicKey())
	khFile := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(khFile, []byte(khLine+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
	if _, err := knownhosts.New(khFile); err != nil {
		t.Fatalf("knownhosts.New: %v", err)
	}

	sftpRoot := t.TempDir()
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "tester" && string(pass) == "secret-pw" {
				return &ssh.Permissions{}, nil
			}
			return nil, os.ErrPermission
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == "tester" && bytes.Equal(key.Marshal(), sshClientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, os.ErrPermission
		},
	}
	srvCfg.AddHostKey(hostSigner)

	runServer := func(conn net.Conn) {
		defer conn.Close()
		sConn, chans, reqs, err := ssh.NewServerConn(conn, srvCfg)
		if err != nil {
			return
		}
		defer sConn.Close()
		go ssh.DiscardRequests(reqs)

		for newCh := range chans {
			switch newCh.ChannelType() {
			case "session":
				ch, inReqs, err := newCh.Accept()
				if err != nil {
					continue
				}
				go handleSSHSession(ch, inReqs, sftpRoot)
			case "direct-tcpip":
				var msg struct {
					DestAddr string
					DestPort uint32
					OrigAddr string
					OrigPort uint32
				}
				if err := ssh.Unmarshal(newCh.ExtraData(), &msg); err != nil {
					_ = newCh.Reject(ssh.UnknownChannelType, err.Error())
					continue
				}
				ch, inReqs, err := newCh.Accept()
				if err != nil {
					continue
				}
				go ssh.DiscardRequests(inReqs)
				go func() {
					defer ch.Close()
					_, _ = io.Copy(ch, ch)
				}()
			default:
				_ = newCh.Reject(ssh.UnknownChannelType, "unsupported channel")
			}
		}
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ssh listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go runServer(c)
		}
	}()

	// 1. Test password auth over loopback TCP.
	pwClientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial ssh pw: %v", err)
	}
	pwClient, pwChans, pwReqs, err := ssh.NewClientConn(pwClientConn, ln.Addr().String(), &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.Password("secret-pw")},
		HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("SSH password auth failed: %v", err)
	}
	pwSSH := ssh.NewClient(pwClient, pwChans, pwReqs)
	pwSess, err := pwSSH.NewSession()
	if err != nil {
		t.Fatalf("NewSession (pw): %v", err)
	}
	out, err := pwSess.Output("echo ok")
	if err != nil {
		t.Fatalf("exec output: %v", err)
	}
	if string(out) != "exec:echo ok" {
		t.Fatalf("unexpected exec output: %q", out)
	}
	_ = pwSess.Close()
	_ = pwSSH.Close()

	// 2. Test Ed25519 key auth, PTY + exit status, direct-tcpip, and SFTP v3.
	keyClientConn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial ssh key: %v", err)
	}
	kClient, kChans, kReqs, err := ssh.NewClientConn(keyClientConn, ln.Addr().String(), &ssh.ClientConfig{
		User:            "tester",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientSigner)},
		HostKeyCallback: ssh.FixedHostKey(hostSigner.PublicKey()),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("SSH key auth failed: %v", err)
	}
	sshCli := ssh.NewClient(kClient, kChans, kReqs)
	defer sshCli.Close()

	// Verify PTY request + non-zero exit status propagation.
	sess, err := sshCli.NewSession()
	if err != nil {
		t.Fatalf("NewSession (key): %v", err)
	}
	if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	err = sess.Run("exit7")
	exitErr, ok := err.(*ssh.ExitError)
	if !ok || exitErr.ExitStatus() != 7 {
		t.Fatalf("expected ExitError(7), got %v", err)
	}
	_ = sess.Close()

	// Verify direct-tcpip channel echo.
	fwd, err := sshCli.Dial("tcp", "127.0.0.1:9999")
	if err != nil {
		t.Fatalf("direct-tcpip Dial: %v", err)
	}
	fwdPayload := []byte("myterm-direct-tcpip-echo")
	if _, err := fwd.Write(fwdPayload); err != nil {
		t.Fatalf("direct-tcpip Write: %v", err)
	}
	fwdBuf := make([]byte, len(fwdPayload))
	if _, err := io.ReadFull(fwd, fwdBuf); err != nil {
		t.Fatalf("direct-tcpip ReadFull: %v", err)
	}
	if !bytes.Equal(fwdBuf, fwdPayload) {
		t.Fatalf("direct-tcpip mismatch: got %q want %q", fwdBuf, fwdPayload)
	}
	_ = fwd.Close()

	// Verify SFTP v3 server/client operations.
	sc, err := sftp.NewClient(sshCli)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	defer sc.Close()

	subDir := filepath.ToSlash(filepath.Join(sftpRoot, "nested", "dir"))
	if err := sc.MkdirAll(subDir); err != nil {
		t.Fatalf("sftp MkdirAll: %v", err)
	}
	fileA := subDir + "/alpha.bin"
	f, err := sc.OpenFile(fileA, os.O_CREATE|os.O_RDWR|os.O_TRUNC)
	if err != nil {
		t.Fatalf("sftp OpenFile: %v", err)
	}
	if _, err := f.Write([]byte("0123456789abcdef")); err != nil {
		t.Fatalf("sftp Write: %v", err)
	}
	if _, err := f.WriteAt([]byte("WXYZ"), 4); err != nil {
		t.Fatalf("sftp WriteAt: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := f.ReadAt(buf, 4); err != nil {
		t.Fatalf("sftp ReadAt: %v", err)
	}
	if string(buf) != "WXYZ" {
		t.Fatalf("sftp ReadAt mismatch: got %q want WXYZ", buf)
	}
	_ = f.Close()

	if _, err := sc.Stat(fileA); err != nil {
		t.Fatalf("sftp Stat: %v", err)
	}
	if _, err := sc.Lstat(fileA); err != nil {
		t.Fatalf("sftp Lstat: %v", err)
	}
	if err := sc.Chmod(fileA, 0o640); err != nil {
		t.Fatalf("sftp Chmod: %v", err)
	}
	entries, err := sc.ReadDir(subDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "alpha.bin" {
		t.Fatalf("sftp ReadDir mismatch: entries=%v err=%v", entries, err)
	}
	fileB := subDir + "/beta.bin"
	if err := sc.PosixRename(fileA, fileB); err != nil {
		t.Fatalf("sftp PosixRename: %v", err)
	}
	if err := sc.Remove(fileB); err != nil {
		t.Fatalf("sftp Remove: %v", err)
	}
}

func handleSSHSession(ch ssh.Channel, inReqs <-chan *ssh.Request, sftpRoot string) {
	defer ch.Close()
	for req := range inReqs {
		switch req.Type {
		case "pty-req":
			_ = req.Reply(true, nil)
		case "exec":
			cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
			cmdStr := string(req.Payload[4 : 4+cmdLen])
			_ = req.Reply(true, nil)
			var exitCode uint32
			if cmdStr == "exit7" {
				exitCode = 7
			} else {
				_, _ = io.WriteString(ch, "exec:"+cmdStr)
			}
			var status [4]byte
			binary.BigEndian.PutUint32(status[:], exitCode)
			_, _ = ch.SendRequest("exit-status", false, status[:])
			return
		case "subsystem":
			subLen := binary.BigEndian.Uint32(req.Payload[:4])
			subName := string(req.Payload[4 : 4+subLen])
			if subName != "sftp" {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(sftpRoot))
			if err != nil {
				return
			}
			_ = srv.Serve()
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}
