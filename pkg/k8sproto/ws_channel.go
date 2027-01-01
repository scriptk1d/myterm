// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file ws_channel.go
 * @brief RFC 6455 WebSocket v5.channel.k8s.io / v4.channel.k8s.io multiplexed streaming
 *        transport for Kubernetes Pod interactive PTY exec, one-shot command execution,
 *        and local-to-Pod TCP port forwarding.
 * @ingroup k8sproto
 */
package k8sproto

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	wsOpCont  = 0x0
	wsOpText  = 0x1
	wsOpBin   = 0x2
	wsOpClose = 0x8
	wsOpPing  = 0x9
	wsOpPong  = 0xA

	// Kubernetes remotecommand stream channel indices (v4/v5.channel.k8s.io)
	k8sChanStdin  byte = 0
	k8sChanStdout byte = 1
	k8sChanStderr byte = 2
	k8sChanError  byte = 3
	k8sChanResize byte = 4
)

// WSChannelConn implements RFC 6455 WebSocket binary frame I/O for Kubernetes channel subprotocols.
type WSChannelConn struct {
	conn       net.Conn
	br         *bufio.Reader
	clientMask bool
	writeMu    sync.Mutex
	closed     atomic.Bool
}

// NewServerWSChannelConn upgrades an HTTP request to a server-side WSChannelConn (used by MockAPIServer).
func UpgradeServerWSChannel(w http.ResponseWriter, r *http.Request, subproto string) (*WSChannelConn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("k8s-ws: response writer does not support hijacking")
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" {
		return nil, errors.New("k8s-ws: missing Sec-WebSocket-Key")
	}
	accept := computeWSAccept(wsKey)

	conn, brw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	var resp strings.Builder
	resp.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	resp.WriteString("Upgrade: websocket\r\n")
	resp.WriteString("Connection: Upgrade\r\n")
	resp.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n")
	if subproto != "" {
		resp.WriteString("Sec-WebSocket-Protocol: " + subproto + "\r\n")
	}
	resp.WriteString("\r\n")
	if _, err := brw.WriteString(resp.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := brw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &WSChannelConn{
		conn:       conn,
		br:         brw.Reader,
		clientMask: false,
	}, nil
}

// DialWSChannel performs an HTTP/1.1 RFC 6455 WebSocket Upgrade for Kubernetes exec or portforward.
func DialWSChannel(
	ctx context.Context,
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
	tlsCfg *tls.Config,
	targetURL string,
	headers http.Header,
	subprotocols []string,
) (*WSChannelConn, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, err
	}
	isTLS := strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "wss")
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if isTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	rawConn, err := dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	conn := rawConn
	if isTLS {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12}
		if tlsCfg != nil {
			cfg = tlsCfg.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		tlsConn := tls.Client(rawConn, cfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	var keyRaw [16]byte
	_, _ = rand.Read(keyRaw[:])
	wsKey := base64.StdEncoding.EncodeToString(keyRaw[:])

	reqURI := u.RequestURI()
	var req strings.Builder
	req.WriteString("GET " + reqURI + " HTTP/1.1\r\n")
	req.WriteString("Host: " + u.Host + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	req.WriteString("Sec-WebSocket-Key: " + wsKey + "\r\n")
	if len(subprotocols) > 0 {
		req.WriteString("Sec-WebSocket-Protocol: " + strings.Join(subprotocols, ", ") + "\r\n")
	}
	for hk, vals := range headers {
		for _, hv := range vals {
			req.WriteString(hk + ": " + hv + "\r\n")
		}
	}
	req.WriteString("\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	httpResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if httpResp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(httpResp.Body, 4096))
		_ = httpResp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("k8s-ws: upgrade rejected (%d): %s", httpResp.StatusCode, strings.TrimSpace(string(body)))
	}
	if gotAccept := strings.TrimSpace(httpResp.Header.Get("Sec-WebSocket-Accept")); gotAccept != computeWSAccept(wsKey) {
		_ = conn.Close()
		return nil, errors.New("k8s-ws: invalid Sec-WebSocket-Accept handshake digest")
	}

	return &WSChannelConn{
		conn:       conn,
		br:         br,
		clientMask: true,
	}, nil
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key+wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// WriteChannel sends a channel-prefixed binary frame ([channelID, payload...]).
func (w *WSChannelConn) WriteChannel(ch byte, payload []byte) error {
	frameData := make([]byte, 1+len(payload))
	frameData[0] = ch
	copy(frameData[1:], payload)
	return w.writeFrame(wsOpBin, frameData)
}

func (w *WSChannelConn) writeFrame(opcode byte, payload []byte) error {
	if w.closed.Load() {
		return io.ErrClosedPipe
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()

	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f) // FIN=1
	maskBit := byte(0)
	if w.clientMask {
		maskBit = 0x80
	}

	hdrLen := 2
	plen := len(payload)
	switch {
	case plen <= 125:
		hdr[1] = maskBit | byte(plen)
	case plen <= 65535:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(plen))
		hdrLen = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(plen))
		hdrLen = 10
	}

	var maskKey [4]byte
	if w.clientMask {
		_, _ = rand.Read(maskKey[:])
		copy(hdr[hdrLen:hdrLen+4], maskKey[:])
		hdrLen += 4
	}

	out := make([]byte, hdrLen+plen)
	copy(out[:hdrLen], hdr[:hdrLen])
	if w.clientMask {
		for i := 0; i < plen; i++ {
			out[hdrLen+i] = payload[i] ^ maskKey[i&3]
		}
	} else {
		copy(out[hdrLen:], payload)
	}
	_, err := w.conn.Write(out)
	return err
}

// ReadChannel reads the next channel-prefixed data frame, handling Ping/Pong/Close transparently.
func (w *WSChannelConn) ReadChannel() (byte, []byte, error) {
	var fragBuf bytes.Buffer
	inFrag := false

	for {
		var b2 [2]byte
		if _, err := io.ReadFull(w.br, b2[:]); err != nil {
			return 0, nil, err
		}
		fin := (b2[0] & 0x80) != 0
		op := b2[0] & 0x0f
		masked := (b2[1] & 0x80) != 0
		plen := uint64(b2[1] & 0x7f)

		switch plen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, nil, err
			}
			plen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, nil, err
			}
			plen = binary.BigEndian.Uint64(ext[:])
		}
		const maxWSMessageBytes = 32 * 1024 * 1024
		if plen > maxWSMessageBytes {
			_ = w.Close()
			return 0, nil, fmt.Errorf("k8s-ws: frame too large (%d bytes)", plen)
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, maskKey[:]); err != nil {
				return 0, nil, err
			}
		}
		data := make([]byte, plen)
		if plen > 0 {
			if _, err := io.ReadFull(w.br, data); err != nil {
				return 0, nil, err
			}
			if masked {
				for i := range data {
					data[i] ^= maskKey[i&3]
				}
			}
		}

		switch op {
		case wsOpPing:
			_ = w.writeFrame(wsOpPong, data)
			continue
		case wsOpPong:
			continue
		case wsOpClose:
			_ = w.Close()
			return 0, nil, io.EOF
		case wsOpBin, wsOpText:
			if !fin {
				fragBuf.Reset()
				fragBuf.Write(data)
				inFrag = true
				continue
			}
			if len(data) == 0 {
				continue
			}
			return data[0], data[1:], nil
		case wsOpCont:
			if inFrag {
				if uint64(fragBuf.Len())+uint64(len(data)) > maxWSMessageBytes {
					_ = w.Close()
					return 0, nil, fmt.Errorf("k8s-ws: fragmented message exceeded %d bytes", maxWSMessageBytes)
				}
				fragBuf.Write(data)
				if fin {
					inFrag = false
					full := fragBuf.Bytes()
					if len(full) == 0 {
						continue
					}
					cp := make([]byte, len(full)-1)
					copy(cp, full[1:])
					return full[0], cp, nil
				}
			}
		}
	}
}

func (w *WSChannelConn) Close() error {
	if w.closed.Swap(true) {
		return nil
	}
	w.writeMu.Lock()
	// Best-effort close frame with bounded write deadline so full pipes/sockets never deadlock Close()
	hdr := []byte{0x88, 0x00}
	if w.clientMask {
		hdr = []byte{0x88, 0x80, 0, 0, 0, 0}
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	_, _ = w.conn.Write(hdr)
	w.writeMu.Unlock()
	return w.conn.Close()
}

// PodExecStream wraps a WSChannelConn as an interactive PTY ReadWriteCloser with window resize support.
type PodExecStream struct {
	ws      *WSChannelConn
	readMu  sync.Mutex
	readBuf bytes.Buffer
}

func NewPodExecStream(ws *WSChannelConn) *PodExecStream {
	return &PodExecStream{ws: ws}
}

func (s *PodExecStream) Read(p []byte) (int, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.readBuf.Len() > 0 {
		return s.readBuf.Read(p)
	}
	for {
		ch, data, err := s.ws.ReadChannel()
		if err != nil {
			return 0, err
		}
		switch ch {
		case k8sChanStdout, k8sChanStderr:
			if len(data) == 0 {
				continue
			}
			s.readBuf.Write(data)
			return s.readBuf.Read(p)
		case k8sChanError:
			// Status v1 completion frame; continue draining until WebSocket EOF unless non-Success status
			if len(data) > 0 && bytes.Contains(data, []byte(`"Failure"`)) {
				if s.readBuf.Len() == 0 {
					s.readBuf.Write(data)
					s.readBuf.WriteByte('\n')
					return s.readBuf.Read(p)
				}
			}
		}
	}
}

func (s *PodExecStream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := s.ws.WriteChannel(k8sChanStdin, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *PodExecStream) Resize(cols, rows int) error {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	msg, _ := json.Marshal(struct {
		Width  int `json:"Width"`
		Height int `json:"Height"`
	}{Width: cols, Height: rows})
	return s.ws.WriteChannel(k8sChanResize, msg)
}

func (s *PodExecStream) Close() error {
	return s.ws.Close()
}
