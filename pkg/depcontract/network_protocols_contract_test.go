// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package depcontract

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jlaffaye/ftp"
	"github.com/pin/tftp/v3"
	"golang.org/x/net/proxy"
	"golang.org/x/net/webdav"
)

func TestWebSocketContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close(websocket.StatusInternalError, "closed")
		for {
			typ, data, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if err := c.Write(r.Context(), typ, data); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "bye")

	if err := conn.Write(ctx, websocket.MessageText, []byte("hello-ws")); err != nil {
		t.Fatalf("Write text: %v", err)
	}
	typ, msg, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageText || string(msg) != "hello-ws" {
		t.Fatalf("Read text mismatch: typ=%v msg=%q err=%v", typ, msg, err)
	}
	bin := []byte{0x00, 0x01, 0xfe, 0xff}
	if err := conn.Write(ctx, websocket.MessageBinary, bin); err != nil {
		t.Fatalf("Write binary: %v", err)
	}
	typ, gotBin, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || !bytes.Equal(gotBin, bin) {
		t.Fatalf("Read binary mismatch: typ=%v got=%x err=%v", typ, gotBin, err)
	}

	// coder/websocket processes incoming pong frames during Read; run a reader concurrently while pinging.
	readCtx, readCancel := context.WithCancel(ctx)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			if _, _, err := conn.Read(readCtx); err != nil {
				return
			}
		}
	}()
	if err := conn.Ping(ctx); err != nil {
		readCancel()
		<-readDone
		t.Fatalf("websocket.Ping: %v", err)
	}
	readCancel()
	<-readDone

	// Verify context cancellation on idle read.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer shortCancel()
	if _, _, err := conn.Read(shortCtx); err == nil {
		t.Fatal("expected timeout error on idle websocket Read")
	}
}

func TestWebDAVContract(t *testing.T) {
	handler := &webdav.Handler{
		FileSystem: webdav.NewMemFS(),
		LockSystem: webdav.NewMemLS(),
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	do := func(method, path string, body []byte, hdr map[string]string) *http.Response {
		req, err := http.NewRequest(method, srv.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest %s %s: %v", method, path, err)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do %s %s: %v", method, path, err)
		}
		return resp
	}

	if resp := do("MKCOL", "/docs", nil, nil); resp.StatusCode != http.StatusCreated {
		t.Fatalf("MKCOL status=%d", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}
	if resp := do("PUT", "/docs/hello.txt", []byte("webdav-ok"), nil); resp.StatusCode != http.StatusCreated {
		t.Fatalf("PUT status=%d", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}
	resp := do("GET", "/docs/hello.txt", nil, nil)
	data, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(data) != "webdav-ok" {
		t.Fatalf("GET mismatch: status=%d body=%q", resp.StatusCode, data)
	}
	prop := do("PROPFIND", "/docs", nil, map[string]string{"Depth": "1"})
	propBody, _ := io.ReadAll(prop.Body)
	_ = prop.Body.Close()
	if prop.StatusCode != http.StatusMultiStatus || !bytes.Contains(propBody, []byte("hello.txt")) {
		t.Fatalf("PROPFIND mismatch: status=%d body=%q", prop.StatusCode, propBody)
	}
	if resp := do("MOVE", "/docs/hello.txt", nil, map[string]string{"Destination": srv.URL + "/docs/renamed.txt"}); resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		t.Fatalf("MOVE status=%d", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}
	if resp := do("DELETE", "/docs/renamed.txt", nil, nil); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status=%d", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}
}

func TestSOCKS5ProxyContract(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks listen: %v", err)
	}
	defer socksLn.Close()
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go handleMinimalSOCKS5(c)
		}
	}()

	dialer, err := proxy.SOCKS5("tcp", socksLn.Addr().String(), &proxy.Auth{
		User:     "myuser",
		Password: "mypassword",
	}, proxy.Direct)
	if err != nil {
		t.Fatalf("proxy.SOCKS5: %v", err)
	}
	conn, err := dialer.Dial("tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("SOCKS5 Dial: %v", err)
	}
	defer conn.Close()
	msg := []byte("socks5-rfc1928-echo")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("SOCKS5 echo mismatch: got %q want %q", got, msg)
	}
}

func handleMinimalSOCKS5(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	// Select RFC 1929 username/password auth (0x02).
	_, _ = c.Write([]byte{0x05, 0x02})
	authHdr := make([]byte, 2)
	if _, err := io.ReadFull(c, authHdr); err != nil {
		return
	}
	u := make([]byte, authHdr[1])
	_, _ = io.ReadFull(c, u)
	plen := make([]byte, 1)
	_, _ = io.ReadFull(c, plen)
	p := make([]byte, plen[0])
	_, _ = io.ReadFull(c, p)
	if string(u) != "myuser" || string(p) != "mypassword" {
		_, _ = c.Write([]byte{0x01, 0x01})
		return
	}
	_, _ = c.Write([]byte{0x01, 0x00})

	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		_, _ = io.ReadFull(c, ip)
		host = net.IP(ip).String()
	case 0x03:
		l := make([]byte, 1)
		_, _ = io.ReadFull(c, l)
		dom := make([]byte, l[0])
		_, _ = io.ReadFull(c, dom)
		host = string(dom)
	default:
		return
	}
	portBuf := make([]byte, 2)
	_, _ = io.ReadFull(c, portBuf)
	port := int(portBuf[0])<<8 | int(portBuf[1])
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	go func() {
		_, _ = io.Copy(up, c)
	}()
	_, _ = io.Copy(c, up)
}

func TestTFTPContract(t *testing.T) {
	var mu sync.Mutex
	store := make(map[string][]byte)

	srv := tftp.NewServer(
		func(filename string, rf io.ReaderFrom) error {
			mu.Lock()
			data, ok := store[filename]
			mu.Unlock()
			if !ok {
				return fmt.Errorf("file not found: %s", filename)
			}
			_, err := rf.ReadFrom(bytes.NewReader(data))
			return err
		},
		func(filename string, wt io.WriterTo) error {
			var buf bytes.Buffer
			if _, err := wt.WriteTo(&buf); err != nil {
				return err
			}
			mu.Lock()
			store[filename] = buf.Bytes()
			mu.Unlock()
			return nil
		},
	)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	go func() { _ = srv.Serve(pc.(*net.UDPConn)) }()
	defer srv.Shutdown()

	cli, err := tftp.NewClient(pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("tftp.NewClient: %v", err)
	}
	cli.SetTimeout(3 * time.Second)
	want := []byte("myterm-tftp-octet-payload-1234567890")
	rf, err := cli.Send("config.bin", "octet")
	if err != nil {
		t.Fatalf("tftp Send: %v", err)
	}
	if _, err := rf.ReadFrom(bytes.NewReader(want)); err != nil {
		t.Fatalf("tftp ReadFrom: %v", err)
	}

	wt, err := cli.Receive("config.bin", "octet")
	if err != nil {
		t.Fatalf("tftp Receive: %v", err)
	}
	var got bytes.Buffer
	if _, err := wt.WriteTo(&got); err != nil {
		t.Fatalf("tftp WriteTo: %v", err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("tftp payload mismatch: got %q want %q", got.Bytes(), want)
	}
}

func TestFTPPASVContract(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ftp listen: %v", err)
	}
	defer ln.Close()

	var mu sync.Mutex
	files := make(map[string][]byte)

	go func() {
		for {
			ctrl, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
				send := func(line string) {
					_, _ = rw.WriteString(line + "\r\n")
					_ = rw.Flush()
				}
				send("220 myterm-mock-ftp ready")
				var dataLn net.Listener
				defer func() {
					if dataLn != nil {
						_ = dataLn.Close()
					}
				}()
				pwd := "/"
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimSpace(line)
					cmd, arg, _ := strings.Cut(line, " ")
					switch strings.ToUpper(cmd) {
					case "USER":
						send("331 Password required")
					case "PASS":
						send("230 Logged in")
					case "FEAT":
						send("211-Features:")
						send(" UTF8")
						send("211 End")
					case "OPTS":
						send("200 OK")
					case "SYST":
						send("215 UNIX Type: L8")
					case "NOOP":
						send("200 NOOP ok")
					case "TYPE":
						send("200 Type set")
					case "PWD":
						send(fmt.Sprintf(`257 "%s" is current directory`, pwd))
					case "MKD":
						send(fmt.Sprintf(`257 "%s" created`, arg))
					case "PASV":
						if dataLn != nil {
							_ = dataLn.Close()
						}
						dataLn, err = net.Listen("tcp", "127.0.0.1:0")
						if err != nil {
							send("425 Can't open data connection")
							continue
						}
						port := dataLn.Addr().(*net.TCPAddr).Port
						send(fmt.Sprintf("227 Entering Passive Mode (127,0,0,1,%d,%d)", port/256, port%256))
					case "STOR":
						send("150 Opening data connection")
						dc, err := dataLn.Accept()
						if err != nil {
							send("425 Data connection failed")
							continue
						}
						b, _ := io.ReadAll(dc)
						_ = dc.Close()
						mu.Lock()
						files[arg] = b
						mu.Unlock()
						send("226 Transfer complete")
					case "RETR":
						mu.Lock()
						b, ok := files[arg]
						mu.Unlock()
						if !ok {
							send("550 File not found")
							continue
						}
						send("150 Opening data connection")
						dc, err := dataLn.Accept()
						if err != nil {
							send("425 Data connection failed")
							continue
						}
						_, _ = dc.Write(b)
						_ = dc.Close()
						send("226 Transfer complete")
					case "LIST":
						send("150 Opening data connection")
						dc, err := dataLn.Accept()
						if err != nil {
							send("425 Data connection failed")
							continue
						}
						mu.Lock()
						for name, b := range files {
							_, _ = fmt.Fprintf(dc, "-rw-r--r-- 1 owner group %d Jan 01 00:00 %s\r\n", len(b), name)
						}
						mu.Unlock()
						_ = dc.Close()
						send("226 Directory send OK")
					case "DELE":
						mu.Lock()
						delete(files, arg)
						mu.Unlock()
						send("250 Deleted")
					case "QUIT":
						send("221 Goodbye")
						return
					default:
						send("502 Not implemented")
					}
				}
			}(ctrl)
		}
	}()

	cli, err := ftp.Dial(ln.Addr().String(), ftp.DialWithTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("ftp.Dial: %v", err)
	}
	if err := cli.Login("alice", "pass"); err != nil {
		t.Fatalf("ftp Login: %v", err)
	}
	if dir, err := cli.CurrentDir(); err != nil || dir != "/" {
		t.Fatalf("ftp CurrentDir: %q %v", dir, err)
	}
	if err := cli.MakeDir("uploads"); err != nil {
		t.Fatalf("ftp MakeDir: %v", err)
	}
	if err := cli.Stor("hello.txt", bytes.NewReader([]byte("ftp-pasv-data"))); err != nil {
		t.Fatalf("ftp Stor: %v", err)
	}
	r, err := cli.Retr("hello.txt")
	if err != nil {
		t.Fatalf("ftp Retr: %v", err)
	}
	got, _ := io.ReadAll(r)
	_ = r.Close()
	if string(got) != "ftp-pasv-data" {
		t.Fatalf("ftp Retr mismatch: %q", got)
	}
	entries, err := cli.List("")
	if err != nil || len(entries) != 1 || entries[0].Name != "hello.txt" {
		t.Fatalf("ftp List mismatch: %+v %v", entries, err)
	}
	if err := cli.Delete("hello.txt"); err != nil {
		t.Fatalf("ftp Delete: %v", err)
	}
	if err := cli.Quit(); err != nil {
		t.Fatalf("ftp Quit: %v", err)
	}
}
