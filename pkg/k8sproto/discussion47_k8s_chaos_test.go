// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package k8sproto

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

// TestDiscussion47_Finding17_FragmentedWebSocketReassemblyCap verifies continuation frames
// exceeding 32 MiB cumulatively are rejected immediately without unbounded OOM growth.
func TestDiscussion47_Finding17_FragmentedWebSocketReassemblyCap(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	wsReader := &WSChannelConn{
		conn:       c1,
		br:         bufio.NewReaderSize(c1, 64*1024),
		clientMask: true,
	}

	writeFrag := func(op byte, fin bool, payload []byte) error {
		b0 := op & 0x0f
		if fin {
			b0 |= 0x80
		}
		var hdr [10]byte
		hdr[0] = b0
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(len(payload)))
		if _, err := c2.Write(hdr[:]); err != nil {
			return err
		}
		_, err := c2.Write(payload)
		return err
	}

	go func() {
		chunk := make([]byte, 1024*1024) // 1 MiB per fragment
		chunk[0] = k8sChanStdout
		_ = writeFrag(wsOpBin, false, chunk)
		for i := 0; i < 33; i++ {
			if err := writeFrag(wsOpCont, i == 32, chunk); err != nil {
				return
			}
		}
	}()

	_, _, err := wsReader.ReadChannel()
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected 32 MiB cumulative fragment limit error, got %v", err)
	}
}

// TestDiscussion47_Finding21_PortForwardStopTearsDownActiveStreams verifies StopPortForward
// immediately closes active blocking TCP/WebSocket connections.
func TestDiscussion47_Finding21_PortForwardStopTearsDownActiveStreams(t *testing.T) {
	mock, err := NewMockAPIServer()
	if err != nil {
		t.Fatalf("NewMockAPIServer: %v", err)
	}
	defer mock.Close()

	cli, err := NewClient(EndpointConfig{
		APIServerURL: mock.URL(),
		BearerToken:  mock.ValidToken,
		InsecureTLS:  true,
	}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	pods, err := cli.ListPods(context.Background(), "")
	if err != nil || len(pods) == 0 {
		t.Fatalf("ListPods: %v (len=%d)", err, len(pods))
	}
	pf, err := cli.StartPortForward(context.Background(), pods[0].Namespace, pods[0].Name, 0, 8080)
	if err != nil {
		t.Fatalf("StartPortForward: %v", err)
	}

	tcpConn, err := net.DialTimeout("tcp", pf.LocalAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial forwarded port: %v", err)
	}
	defer tcpConn.Close()

	_, _ = tcpConn.Write([]byte("ping"))
	reply := make([]byte, 64)
	_ = tcpConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, rErr := tcpConn.Read(reply); rErr != nil || n == 0 {
		t.Fatalf("expected active forwarded echo before StopPortForward: n=%d err=%v", n, rErr)
	}
	_ = tcpConn.SetReadDeadline(time.Time{})

	readDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64)
		_, rErr := tcpConn.Read(buf)
		readDone <- rErr
	}()

	time.Sleep(25 * time.Millisecond)
	if err := cli.StopPortForward(pf.ID); err != nil {
		t.Fatalf("StopPortForward: %v", err)
	}

	select {
	case rErr := <-readDone:
		if rErr == nil {
			t.Fatal("expected blocking TCP Read to terminate with error/EOF when StopPortForward runs")
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("active port-forward TCP stream stayed open after StopPortForward")
	}
}

// TestDiscussion47_Finding22_StreamingPodVFSSingleExecAndCancelMidChunk verifies PodVFSOpenWriter
// streams over a single interactive exec channel and surfaces context cancellation mid-upload.
func TestDiscussion47_Finding22_StreamingPodVFSSingleExecAndCancelMidChunk(t *testing.T) {
	mock, err := NewMockAPIServer()
	if err != nil {
		t.Fatalf("NewMockAPIServer: %v", err)
	}
	defer mock.Close()

	var execUpgrades atomic.Int32
	origDial := defaultDial
	cli, err := NewClient(EndpointConfig{
		APIServerURL: mock.URL(),
		BearerToken:  mock.ValidToken,
		InsecureTLS:  true,
	}, func(ctx context.Context, network, addr string) (net.Conn, error) {
		execUpgrades.Add(1)
		return origDial(ctx, network, addr)
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	// 1. Multi-chunk 100 KiB upload (>4 x 24 KiB chunks) must open only 1 exec WebSocket!
	payload := bytes.Repeat([]byte("k8s-stream-chunk-"), 6200) // ~105 KiB
	beforeConns := execUpgrades.Load()
	pods, pErr := cli.ListPods(context.Background(), "")
	if pErr != nil || len(pods) == 0 {
		t.Fatalf("ListPods: %v", pErr)
	}
	ns, podName := pods[0].Namespace, pods[0].Name
	beforeConns = execUpgrades.Load()
	w, err := PodVFSOpenWriter(context.Background(), cli, ns, podName, "", "/tmp/big.bin", protocol.WriteOptions{Perm: 0o640})
	if err != nil {
		t.Fatalf("PodVFSOpenWriter: %v", err)
	}
	if _, err := w.Write(payload[:60000]); err != nil {
		t.Fatalf("Write part 1: %v", err)
	}
	if _, err := w.Write(payload[60000:]); err != nil {
		t.Fatalf("Write part 2: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	usedConns := execUpgrades.Load() - beforeConns
	if usedConns != 1 {
		t.Fatalf("expected exactly 1 WebSocket exec connection for 105 KiB upload, got %d", usedConns)
	}

	// Verify streaming reader with offset
	rc, err := PodVFSOpenReader(context.Background(), cli, ns, podName, "", "/tmp/big.bin", 17)
	if err != nil {
		t.Fatalf("PodVFSOpenReader: %v", err)
	}
	var got bytes.Buffer
	buf := make([]byte, 8192)
	for {
		n, rErr := rc.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
		}
		if rErr != nil {
			break
		}
	}
	_ = rc.Close()
	if !bytes.Equal(got.Bytes(), payload[17:]) {
		t.Fatalf("streaming PodVFSOpenReader mismatch: got %d bytes, want %d", got.Len(), len(payload)-17)
	}

	// 2. Cancel context after chunk 2 and verify Write/Close returns an error!
	cCtx, cancel := context.WithCancel(context.Background())
	w2, err := PodVFSOpenWriter(cCtx, cli, ns, podName, "", "/tmp/canceled.bin", protocol.WriteOptions{Perm: 0o644})
	if err != nil {
		t.Fatalf("PodVFSOpenWriter 2: %v", err)
	}
	if _, err := w2.Write(payload[:50000]); err != nil {
		t.Fatalf("Write 2 chunks: %v", err)
	}
	cancel()
	_, wErr := w2.Write(payload[50000:])
	cErr := w2.Close()
	if wErr == nil && cErr == nil {
		t.Fatal("expected mid-upload context cancellation to surface an error on Write or Close")
	}
}

// TestDiscussion47_Finding23_24_K8sInventoryPartialRBACErrorAndParallelFanout verifies HTTP 403 on
// /api/v1/pods is surfaced via errors.Join while other authorized resources populate concurrently.
func TestDiscussion47_Finding23_24_K8sInventoryPartialRBACErrorAndParallelFanout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			time.Sleep(90 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"gitVersion":"v1.31.4","platform":"linux/amd64"}`))
		case "/api/v1/pods":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"pods is forbidden: User cannot list resource pods"}`))
		case "/api/v1/namespaces":
			_, _ = w.Write([]byte(`{"items":[{"metadata":{"name":"default"}}]}`))
		default:
			_, _ = w.Write([]byte(`{"items":[]}`))
		}
	}))
	defer srv.Close()

	cli, err := NewClient(EndpointConfig{APIServerURL: srv.URL, BearerToken: "tok"}, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	t0 := time.Now()
	inv, err := cli.FetchInventory(context.Background(), "")
	elapsed := time.Since(t0)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected HTTP 403 RBAC failure on pods to be surfaced, got err=%v", err)
	}
	if inv == nil || len(inv.Namespaces) != 1 {
		t.Fatalf("expected partial inventory (namespaces) alongside error, got %+v", inv)
	}
	// 8 delayed endpoints * 90ms sequentially would take >720ms; concurrent fan-out completes in ~95-280ms.
	if elapsed > 450*time.Millisecond {
		t.Fatalf("expected concurrent K8s FetchInventory < 450ms, took %v", elapsed)
	}
}
