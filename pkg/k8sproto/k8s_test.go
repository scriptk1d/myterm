// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package k8sproto

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func TestK8sURIAndKubeconfigRoundTrip(t *testing.T) {
	cases := []struct {
		raw        string
		wantScheme string
		wantNS     string
		wantPod    string
	}{
		{"k8s://10.0.0.20:6443?ns=production&insecure=1", "k8s", "production", ""},
		{"k8s://10.0.0.20:6443/default/gateway-api-7c9d4-x8k2p/gateway?token=abc", "k8s", "default", "gateway-api-7c9d4-x8k2p"},
		{"k8s+ssh://ops@10.0.0.1:22/production/redis-cluster-0?api=https://127.0.0.1:6443", "k8s+ssh", "production", "redis-cluster-0"},
	}

	for _, tc := range cases {
		cfg, err := ParseURI(tc.raw)
		if err != nil {
			t.Fatalf("ParseURI(%q) failed: %v", tc.raw, err)
		}
		if cfg.Scheme != tc.wantScheme || cfg.Namespace != tc.wantNS || cfg.PodName != tc.wantPod {
			t.Fatalf("ParseURI(%q) mismatch: %+v", tc.raw, cfg)
		}
		u2 := cfg.FormatURI()
		cfg2, err := ParseURI(u2)
		if err != nil {
			t.Fatalf("re-parse %q failed: %v", u2, err)
		}
		if cfg2.Scheme != cfg.Scheme || cfg2.Namespace != cfg.Namespace || cfg2.PodName != cfg.PodName {
			t.Fatalf("round-trip mismatch: %+v vs %+v", cfg, cfg2)
		}
	}
}

func TestK8sPureGoClusterOperationsPodExecVFSAndPortForward(t *testing.T) {
	mock, err := NewMockAPIServer()
	if err != nil {
		t.Fatalf("NewMockAPIServer: %v", err)
	}
	defer mock.Close()

	// Write generated Kubeconfig YAML to temp dir and test strict CA-verified TLS connection!
	kcPath := filepath.Join(t.TempDir(), "kubeconfig.yaml")
	if err := os.WriteFile(kcPath, []byte(mock.KubeconfigYAML()), 0o600); err != nil {
		t.Fatalf("write kubeconfig: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Verify wrong Bearer token is rejected with 401 Unauthorized
	badCli, err := NewClient(EndpointConfig{
		APIServerURL: mock.URL(),
		BearerToken:  "invalid-token",
		InsecureTLS:  true,
	}, nil)
	if err != nil {
		t.Fatalf("NewClient bad token: %v", err)
	}
	if _, _, bErr := badCli.ServerVersion(ctx); bErr == nil {
		t.Fatal("expected invalid Bearer token to fail with 401")
	}
	_ = badCli.Close()

	// 2. Connect via parsed Kubeconfig YAML (with full X.509 CA verification, InsecureTLS=false!)
	cli, err := NewClient(EndpointConfig{
		KubeconfigPath: kcPath,
		ContextName:    "prod-sg-cluster",
	}, nil)
	if err != nil {
		t.Fatalf("NewClient kubeconfig: %v", err)
	}
	defer cli.Close()

	inv, err := cli.FetchInventory(ctx, "")
	if err != nil {
		t.Fatalf("FetchInventory: %v", err)
	}
	if inv.ClusterVersion != "v1.31.4" || len(inv.Nodes) != 3 || len(inv.Workloads) != 3 || len(inv.Pods) != 4 {
		t.Fatalf("unexpected inventory counts: ver=%s nodes=%d wls=%d pods=%d",
			inv.ClusterVersion, len(inv.Nodes), len(inv.Workloads), len(inv.Pods))
	}

	// Node cordon / uncordon
	if err := cli.SetNodeSchedulable(ctx, "k8s-worker-02", false); err != nil {
		t.Fatalf("cordon node: %v", err)
	}
	nodes, _ := cli.ListNodes(ctx)
	cordoned := false
	for _, n := range nodes {
		if n.Name == "k8s-worker-02" && n.Unschedulable {
			cordoned = true
		}
	}
	if !cordoned {
		t.Fatal("expected k8s-worker-02 to be marked unschedulable")
	}
	_ = cli.SetNodeSchedulable(ctx, "k8s-worker-02", true)

	// Workload scale & rollout restart
	if err := cli.ScaleWorkload(ctx, "Deployment", "default", "gateway-api", 4); err != nil {
		t.Fatalf("ScaleWorkload: %v", err)
	}
	if err := cli.RolloutRestartWorkload(ctx, "Deployment", "default", "gateway-api"); err != nil {
		t.Fatalf("RolloutRestartWorkload: %v", err)
	}
	wls, _ := cli.ListWorkloads(ctx, "default")
	if len(wls) == 0 || wls[0].DesiredReplicas != 4 {
		t.Fatalf("expected scaled replicas=4, got %+v", wls)
	}

	// Live Pod Log follow stream
	logCtx, logCancel := context.WithCancel(ctx)
	logCh := make(chan string, 16)
	go func() {
		_ = cli.StreamPodLogs(logCtx, "default", "gateway-api-7c9d4-x8k2p", "gateway", 20, true, func(ln string) {
			select {
			case logCh <- ln:
			default:
			}
		})
	}()
	time.Sleep(80 * time.Millisecond)
	mock.EmitPodLog("default", "gateway-api-7c9d4-x8k2p", "[WARN] upstream circuit-breaker half-open")
	gotLog := false
	deadline := time.After(2 * time.Second)
waitLog:
	for {
		select {
		case ln := <-logCh:
			if strings.Contains(ln, "circuit-breaker half-open") {
				gotLog = true
				break waitLog
			}
		case <-deadline:
			break waitLog
		}
	}
	logCancel()
	if !gotLog {
		t.Fatal("expected live streamed Pod log line")
	}

	// Manifest GET & PUT
	manifestJSON, err := cli.GetPodManifestJSON(ctx, "default", "gateway-api-7c9d4-x8k2p")
	if err != nil || !strings.Contains(manifestJSON, "gateway-api-7c9d4-x8k2p") {
		t.Fatalf("GetPodManifestJSON: err=%v json=%q", err, manifestJSON)
	}
	updatedManifest := strings.Replace(manifestJSON, `"myterm-cloud"`, `"myterm-cloud-v2"`, 1)
	if err := cli.ApplyPodManifestJSON(ctx, "default", "gateway-api-7c9d4-x8k2p", updatedManifest); err != nil {
		t.Fatalf("ApplyPodManifestJSON: %v", err)
	}

	// Local-to-Pod TCP Port-Forward over WebSocket v4.channel.k8s.io
	pfInfo, err := cli.StartPortForward(ctx, "default", "gateway-api-7c9d4-x8k2p", 0, 8080)
	if err != nil {
		t.Fatalf("StartPortForward: %v", err)
	}
	tcpConn, err := net.DialTimeout("tcp", pfInfo.LocalAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial local portforward %s: %v", pfInfo.LocalAddr, err)
	}
	_, _ = tcpConn.Write([]byte("ping-k8s-tunnel"))
	wantEcho := "K8S-POD-ECHO(gateway-api-7c9d4-x8k2p):ping-k8s-tunnel"
	var echoOut strings.Builder
	echoBuf := make([]byte, 256)
	_ = tcpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	for !strings.Contains(echoOut.String(), wantEcho) {
		n, rErr := tcpConn.Read(echoBuf)
		if n > 0 {
			echoOut.Write(echoBuf[:n])
		}
		if rErr != nil {
			err = rErr
			break
		}
	}
	_ = tcpConn.Close()
	if !strings.Contains(echoOut.String(), wantEcho) {
		t.Fatalf("unexpected portforward echo: %q err=%v", echoOut.String(), err)
	}
	if err := cli.StopPortForward(pfInfo.ID); err != nil {
		t.Fatalf("StopPortForward: %v", err)
	}

	// 3. Open multi-modal Pod Session via Driver (StreamSession PTY + VFSSession + TunnelSession)
	drv := NewDriver()
	podURI := "k8s://" + mock.Addr() + "/default/gateway-api-7c9d4-x8k2p/gateway?token=" + mock.ValidToken + "&insecure=1"
	rawSess, err := drv.Open(ctx, protocol.OpenRequest{URI: podURI})
	if err != nil {
		t.Fatalf("Driver.Open(%q): %v", podURI, err)
	}
	podSess := rawSess.(*Session)
	defer podSess.Close()

	if err := podSess.Resize(132, 40); err != nil {
		t.Fatalf("pod Resize: %v", err)
	}
	_, _ = podSess.Write([]byte("echo k8s_pty_ok\n"))
	var ptyOut strings.Builder
	pBuf := make([]byte, 512)
	ptyDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(ptyDeadline) && !strings.Contains(ptyOut.String(), "k8s_pty_ok") {
		nr, rErr := podSess.Read(pBuf)
		if nr > 0 {
			ptyOut.Write(pBuf[:nr])
		}
		if rErr != nil {
			break
		}
	}
	if !strings.Contains(ptyOut.String(), "k8s_pty_ok") {
		t.Fatalf("expected Pod PTY echo 'k8s_pty_ok', got %q", ptyOut.String())
	}

	// Pod Container VFSSession: ReadDir, OpenReader, OpenWriter, Stat, Rename, Remove
	entries, err := podSess.ReadDir(ctx, "/app")
	if err != nil || len(entries) == 0 {
		t.Fatalf("Pod ReadDir /app: len=%d err=%v", len(entries), err)
	}
	w, err := podSess.OpenWriter(ctx, "/app/secret.env", protocol.WriteOptions{Perm: 0o600, Overwrite: true})
	if err != nil {
		t.Fatalf("Pod OpenWriter: %v", err)
	}
	envPayload := []byte("DB_DSN=postgres://cluster.local:5432/prod\n")
	if _, err := w.Write(envPayload); err != nil || w.Close() != nil {
		t.Fatalf("Pod write/close failed: %v", err)
	}
	rc, err := podSess.OpenReader(ctx, "/app/secret.env", 0)
	if err != nil {
		t.Fatalf("Pod OpenReader: %v", err)
	}
	gotEnv, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotEnv, envPayload) {
		t.Fatalf("Pod VFS readback mismatch: got %q", string(gotEnv))
	}
	if err := podSess.Rename(ctx, "/app/secret.env", "/app/secret.bak"); err != nil {
		t.Fatalf("Pod Rename: %v", err)
	}
	if err := podSess.Remove(ctx, "/app/secret.bak", false); err != nil {
		t.Fatalf("Pod Remove: %v", err)
	}
}
