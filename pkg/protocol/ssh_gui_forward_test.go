package protocol_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"myterm/pkg/protocol"
)

func TestSSHRealX11AndWaylandChannelForwarding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	tmpDir := t.TempDir()

	// 1. Start mock local X11 Server Unix listener & mock local Wayland Compositor Unix socket!
	x11UnixPath := filepath.Join(tmpDir, "X0.sock")
	x11UnixLn, err := net.Listen("unix", x11UnixPath)
	if err != nil {
		t.Fatal(err)
	}
	defer x11UnixLn.Close()

	go func() {
		c, aErr := x11UnixLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		_, _ = c.Write(append([]byte("X11_SERVER_ACK:"), buf[:n]...))
	}()

	wlSockPath := filepath.Join(tmpDir, "wayland-0")
	wlLn, err := net.Listen("unix", wlSockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer wlLn.Close()
	go func() {
		c, aErr := wlLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		_, _ = c.Write(append([]byte("WAYLAND_COMPOSITOR_ACK:"), buf[:n]...))
	}()

	// 2. Start embedded SSH server accepting "x11-req" and "streamlocal-forward@openssh.com",
	//    then opening back both an "x11" channel AND a "forwarded-streamlocal@openssh.com" channel!
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "testpass" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("rejected password")
		},
	}
	srvCfg.AddHostKey(signer)

	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()

	x11RoundtripCh := make(chan string, 1)
	wlRoundtripCh := make(chan string, 1)

	go func() {
		raw, aErr := sshLn.Accept()
		if aErr != nil {
			return
		}
		sConn, chans, reqs, hErr := ssh.NewServerConn(raw, srvCfg)
		if hErr != nil {
			return
		}
		defer sConn.Close()

		// Handle global requests including "streamlocal-forward@openssh.com"
		go func() {
			for req := range reqs {
				if req.Type == "streamlocal-forward@openssh.com" {
					_ = req.Reply(true, nil)
					// Open a forwarded-streamlocal@openssh.com channel back to myterm client!
					go func() {
						ch, chReqs, oErr := sConn.OpenChannel("forwarded-streamlocal@openssh.com", nil)
						if oErr != nil {
							return
						}
						go ssh.DiscardRequests(chReqs)
						_, _ = ch.Write([]byte("wl_display_sync"))
						_ = ch.CloseWrite()
						resp, _ := io.ReadAll(ch)
						_ = ch.Close()
						wlRoundtripCh <- string(resp)
					}()
					continue
				}
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			}
		}()

		for newCh := range chans {
			ch, chReqs, cErr := newCh.Accept()
			if cErr != nil {
				continue
			}
			go func(c ssh.Channel, in <-chan *ssh.Request) {
				for r := range in {
					switch r.Type {
					case "pty-req", "env":
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					case "x11-req":
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					case "shell":
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
						// Open a remote X11 GUI client channel back to myterm!
						go func() {
							xCh, xReqs, xErr := sConn.OpenChannel("x11", nil)
							if xErr != nil {
								return
							}
							go ssh.DiscardRequests(xReqs)
							_, _ = xCh.Write([]byte("XCreateWindow"))
							_ = xCh.CloseWrite()
							resp, _ := io.ReadAll(xCh)
							_ = xCh.Close()
							x11RoundtripCh <- string(resp)
						}()
					default:
						if r.WantReply {
							_ = r.Reply(false, nil)
						}
					}
				}
			}(ch, chReqs)
		}
	}()

	// 3. Connect myterm SSHDriver with gui_forward=auto + unix X11 + local Wayland compositor socket!
	reg := protocol.NewDefaultRegistry()
	uri := fmt.Sprintf("ssh://root:testpass@%s?auth_method=password&gui_forward=auto&x11_display=unix:%s&wayland_socket=%s&inject_osc=false",
		sshLn.Addr().String(), x11UnixPath, wlSockPath)
	sess, err := reg.OpenURI(ctx, uri)
	if err != nil {
		t.Fatalf("OpenURI SSH with X11+Wayland failed: %v", err)
	}
	defer sess.Close()

	sshSess := sess.(*protocol.SSHSession)
	st := sshSess.GUIForwardStatus()
	if !st.X11Enabled || !st.WaylandEnabled {
		t.Fatalf("expected both X11Enabled and WaylandEnabled to be true, got %+v", st)
	}

	select {
	case gotX11 := <-x11RoundtripCh:
		if !bytes.Equal([]byte(gotX11), []byte("X11_SERVER_ACK:XCreateWindow")) {
			t.Fatalf("X11 forwarded frame mismatch: %q", gotX11)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for X11 channel roundtrip")
	}

	select {
	case gotWL := <-wlRoundtripCh:
		if !bytes.Equal([]byte(gotWL), []byte("WAYLAND_COMPOSITOR_ACK:wl_display_sync")) {
			t.Fatalf("Wayland forwarded frame mismatch: %q", gotWL)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for Wayland streamlocal channel roundtrip")
	}

	stAfter := sshSess.GUIForwardStatus()
	if stAfter.TotalWindows < 2 || stAfter.BytesForwarded == 0 {
		t.Fatalf("expected GUIForwardStatus telemetry >= 2 windows & > 0 bytes, got %+v", stAfter)
	}
}
