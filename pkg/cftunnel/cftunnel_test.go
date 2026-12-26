/**
 * @file cftunnel_test.go
 * @brief Unit and integration tests for `pkg/cftunnel` binary lifecycle (`InstallBinary`, `DetectBinaryInDir`,
 *        `UpdateBinary`, `RemoveManagedBinary`, `IsManagedBinaryPath`), `ExtractCleanTunnelToken`,
 *        `ParseQuickTunnelURL`, `ParsePrometheusMetrics`, and pure-Go `DialAccessWebSocket`.
 * @ingroup cftunnel
 */
package cftunnel

import (
	"crypto/sha256"
	"fmt"
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func buildMockCloudflaredTGZ(t *testing.T, ver string) []byte {
	t.Helper()
	script := []byte("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  echo \"cloudflared version " + ver + "\"\n  exit 0\nfi\necho \"https://emerald-sky-myterm.trycloudflare.com\" >&2\nsleep 15\n")
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	exeName := executableFileName(runtime.GOOS)
	if err := tw.WriteHeader(&tar.Header{
		Name: exeName,
		Mode: 0o755,
		Size: int64(len(script)),
	}); err != nil {
		t.Fatalf("WriteHeader: %v", err)
	}
	if _, err := tw.Write(script); err != nil {
		t.Fatalf("Write: %v", err)
	}
	_ = tw.Close()
	_ = gzw.Close()
	return buf.Bytes()
}

func TestBinaryInstallUpdateAndRemoveLifecycle(t *testing.T) {
	for _, tc := range [][2]string{
		{"linux", "amd64"},
		{"linux", "arm64"},
		{"windows", "amd64"},
		{"darwin", "arm64"},
		{"darwin", "amd64"},
	} {
		u, kind, err := OfficialDownloadURL(tc[0], tc[1])
		if err != nil || !strings.HasPrefix(u, "https://github.com/cloudflare/cloudflared/releases/latest/download/") || kind == "" {
			t.Fatalf("OfficialDownloadURL(%s/%s) = (%q, %q, %v)", tc[0], tc[1], u, kind, err)
		}
	}

	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script version probe runs on Linux/macOS")
	}

	var curArchive atomic.Value
	curArchive.Store(buildMockCloudflaredTGZ(t, "2026.11.0"))

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		payload := curArchive.Load().([]byte)
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			sum := sha256.Sum256(payload)
			_, _ = fmt.Fprintf(w, "%x  cloudflared.tgz\n", sum)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	managedDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Install 2026.11.0 into managedDir
	installedPath, err := InstallBinary(ctx, "", "", srv.URL+"/cloudflared.tgz", "tgz", managedDir, nil)
	if err != nil {
		t.Fatalf("InstallBinary failed: %v", err)
	}
	if !IsManagedBinaryPath(installedPath, managedDir) {
		t.Fatalf("expected installedPath %q to be classified as managed inside %q", installedPath, managedDir)
	}
	if IsManagedBinaryPath("/usr/bin/cloudflared", managedDir) {
		t.Fatal("system /usr/bin/cloudflared must NEVER be classified as managed")
	}

	info := DetectBinaryInDir(installedPath, managedDir)
	if !info.Found || !info.IsManaged || !strings.Contains(info.Version, "2026.11.0") {
		t.Fatalf("unexpected DetectBinaryInDir after install: %+v", info)
	}

	// 2. Update in-place to 2026.12.5 via UpdateBinary
	curArchive.Store(buildMockCloudflaredTGZ(t, "2026.12.5"))
	updatedPath, err := UpdateBinary(ctx, "", "", srv.URL+"/cloudflared.tgz", "tgz", managedDir, nil)
	if err != nil {
		t.Fatalf("UpdateBinary failed: %v", err)
	}
	if updatedPath != installedPath {
		t.Fatalf("expected UpdateBinary path %q == %q", updatedPath, installedPath)
	}
	infoAfterUpdate := DetectBinaryInDir(updatedPath, managedDir)
	if !infoAfterUpdate.Found || !infoAfterUpdate.IsManaged || !strings.Contains(infoAfterUpdate.Version, "2026.12.5") {
		t.Fatalf("expected updated version 2026.12.5, got %+v", infoAfterUpdate)
	}

	// Create a stale .part. file to verify RemoveManagedBinary cleans temp artifacts too
	stalePart := filepath.Join(managedDir, "cloudflared.part.999")
	_ = os.WriteFile(stalePart, []byte("partial"), 0o600)

	// 3. Remove downloaded managed binary
	removedPath, err := RemoveManagedBinary("", managedDir)
	if err != nil {
		t.Fatalf("RemoveManagedBinary failed: %v", err)
	}
	if _, statErr := os.Stat(removedPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected managed binary deleted from disk, statErr=%v", statErr)
	}
	if _, partErr := os.Stat(stalePart); !errors.Is(partErr, os.ErrNotExist) {
		t.Fatalf("expected stale .part. file cleaned up, statErr=%v", partErr)
	}
	if _, secondErr := RemoveManagedBinary("", managedDir); !errors.Is(secondErr, os.ErrNotExist) {
		t.Fatalf("expected second RemoveManagedBinary to return os.ErrNotExist, got %v", secondErr)
	}
}

func TestExtractCleanTokenAndMetricsParsing(t *testing.T) {
	got := ExtractCleanTunnelToken("  sudo cloudflared tunnel run --token eyJhIjoiYWNjdCIsInQiOiJ1dWlkIn0=  ")
	if got != "eyJhIjoiYWNjdCIsInQiOiJ1dWlkIn0=" {
		t.Fatalf("ExtractCleanTunnelToken mismatch: got %q", got)
	}
	if u := ParseQuickTunnelURL("INF | https://api.trycloudflare.com |"); u != "" {
		t.Fatalf("api.trycloudflare.com must be ignored, got %q", u)
	}
	if u := ParseQuickTunnelURL("INF | https://amber-breeze-myterm.trycloudflare.com |"); u != "https://amber-breeze-myterm.trycloudflare.com" {
		t.Fatalf("unexpected ParseQuickTunnelURL: %q", u)
	}

	sum := ParsePrometheusMetrics(`
cloudflared_tunnel_ha_connections 4
cloudflared_tunnel_total_requests 128
cloudflared_tunnel_request_errors 2
cloudflared_tunnel_concurrent_requests_per_tunnel 3
cloudflared_tunnel_server_locations{connection_id="0",edge_location="SIN"} 1
`)
	if sum.HAConnections != 4 || sum.TotalRequests != 128 || sum.RequestErrors != 2 || sum.ActiveStreams != 3 || len(sum.EdgeLocations) != 1 || sum.EdgeLocations[0] != "SIN" {
		t.Fatalf("unexpected ParsePrometheusMetrics: %+v", sum)
	}
}

func TestPureGoAccessWebSocketBridge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
		defer nc.Close()
		_, _ = nc.Write([]byte("PONG-WS"))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialAccessWebSocket(ctx, AccessDialConfig{
		Hostname: "ws://" + strings.TrimPrefix(srv.URL, "http://"),
	})
	if err != nil {
		t.Fatalf("DialAccessWebSocket: %v", err)
	}
	defer conn.Close()
	buf := make([]byte, 32)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "PONG-WS" {
		t.Fatalf("unexpected ws payload %q err=%v", string(buf[:n]), err)
	}
}
