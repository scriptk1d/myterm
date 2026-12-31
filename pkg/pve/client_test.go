// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package pve

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseURI(t *testing.T) {
	cases := []struct {
		raw      string
		wantHost string
		wantPort int
		wantMode AuthMode
		wantUser string
		wantTok  string
		wantFP   string
	}{
		{
			raw:      "pve://root@pam!myterm:secret-123@192.168.10.5:8006?fp=aa:bb:cc",
			wantHost: "192.168.10.5",
			wantPort: 8006,
			wantMode: AuthAPIToken,
			wantTok:  "root@pam!myterm",
			wantFP:   "AABBCC",
		},
		{
			raw:      "proxmox://root@pam:pass123@pve.example.local",
			wantHost: "pve.example.local",
			wantPort: 8006,
			wantMode: AuthPassword,
			wantUser: "root@pam",
		},
		{
			raw:      "pve+ssh://root@10.0.0.8:2222?mode=pvesh",
			wantHost: "10.0.0.8",
			wantPort: 2222,
			wantMode: AuthSSHPvesh,
			wantUser: "root",
		},
	}

	for _, tc := range cases {
		got, err := ParseURI(tc.raw)
		if err != nil {
			t.Fatalf("ParseURI(%q) error: %v", tc.raw, err)
		}
		if got.Host != tc.wantHost || got.Port != tc.wantPort || got.AuthMode != tc.wantMode {
			t.Fatalf("ParseURI(%q) = %+v, want host=%s port=%d mode=%s", tc.raw, got, tc.wantHost, tc.wantPort, tc.wantMode)
		}
		if tc.wantUser != "" && got.Username != tc.wantUser {
			t.Fatalf("ParseURI(%q) username=%q, want %q", tc.raw, got.Username, tc.wantUser)
		}
		if tc.wantTok != "" && got.TokenID != tc.wantTok {
			t.Fatalf("ParseURI(%q) tokenID=%q, want %q", tc.raw, got.TokenID, tc.wantTok)
		}
		if tc.wantFP != "" && got.PinnedFingerprintSHA256 != tc.wantFP {
			t.Fatalf("ParseURI(%q) fp=%q, want %q", tc.raw, got.PinnedFingerprintSHA256, tc.wantFP)
		}
	}
}

func TestHTTPClientTokenPasswordAndTOFU(t *testing.T) {
	mock := NewMockServer()
	defer mock.Close()
	ctx := context.Background()

	// 1. API Token + Pinned TLS SHA-256 fingerprint
	cli, err := NewClient(mock.TokenConfig())
	if err != nil {
		t.Fatalf("NewClient(token): %v", err)
	}
	defer cli.Close()

	ver, err := cli.Version(ctx)
	if err != nil || ver.Version != "8.3.2" {
		t.Fatalf("Version() = %+v, %v", ver, err)
	}

	resources, err := cli.ClusterResources(ctx, "")
	if err != nil || len(resources) < 6 {
		t.Fatalf("ClusterResources() len=%d, err=%v", len(resources), err)
	}

	// Power cycle VM 101 (stopped -> running)
	upid, err := cli.GuestPower(ctx, "pve-node1", GuestQEMU, 101, PowerStart)
	if err != nil || !strings.HasPrefix(upid, "UPID:") {
		t.Fatalf("GuestPower(start) = %q, %v", upid, err)
	}
	st, err := cli.WaitTask(ctx, "pve-node1", upid, 10*time.Millisecond)
	if err != nil || st.ExitStatus != "OK" {
		t.Fatalf("WaitTask() = %+v, %v", st, err)
	}

	// Snapshot lifecycle
	if _, err := cli.CreateSnapshot(ctx, "pve-node1", GuestQEMU, 100, "test-snap", "before test", false); err != nil {
		t.Fatalf("CreateSnapshot: %v", err)
	}
	snaps, err := cli.Snapshots(ctx, "pve-node1", GuestQEMU, 100)
	if err != nil || len(snaps) < 3 {
		t.Fatalf("Snapshots() len=%d, err=%v", len(snaps), err)
	}
	if _, err := cli.DeleteSnapshot(ctx, "pve-node1", GuestQEMU, 100, "test-snap"); err != nil {
		t.Fatalf("DeleteSnapshot: %v", err)
	}

	// Storage content & task logs
	items, err := cli.StorageContent(ctx, "pve-node1", "local", "")
	if err != nil || len(items) < 2 {
		t.Fatalf("StorageContent() len=%d, err=%v", len(items), err)
	}
	logs, err := cli.TaskLog(ctx, "pve-node1", upid, 0, 50)
	if err != nil || len(logs) == 0 {
		t.Fatalf("TaskLog() len=%d, err=%v", len(logs), err)
	}

	// VNC proxy + binary WebSocket net.Conn bridge
	vncTicket, err := cli.CreateVNCProxy(ctx, "pve-node1", GuestQEMU, 100, true)
	if err != nil || vncTicket.Ticket == "" {
		t.Fatalf("CreateVNCProxy() = %+v, %v", vncTicket, err)
	}
	wsConn, err := cli.DialVNCWebSocket(ctx, "pve-node1", GuestQEMU, 100, vncTicket)
	if err != nil {
		t.Fatalf("DialVNCWebSocket: %v", err)
	}
	buf := make([]byte, 32)
	n, err := wsConn.Read(buf)
	_ = wsConn.Close()
	if err != nil || string(buf[:n]) != "RFB 003.008\n" {
		t.Fatalf("VNC WebSocket read = %q, %v", string(buf[:n]), err)
	}

	// 2. Password / Ticket + CSRF auth
	pwCli, err := NewClient(mock.PasswordConfig())
	if err != nil {
		t.Fatalf("NewClient(password): %v", err)
	}
	defer pwCli.Close()
	if _, err := pwCli.GuestPower(ctx, "pve-node1", GuestQEMU, 101, PowerStop); err != nil {
		t.Fatalf("Password auth mutating POST failed: %v", err)
	}

	// 3. Mismatched TLS fingerprint must return *FingerprintMismatchError
	badCfg := mock.TokenConfig()
	badCfg.PinnedFingerprintSHA256 = strings.Repeat("0", 64)
	badCli, err := NewClient(badCfg)
	if err != nil {
		t.Fatalf("NewClient(badFP): %v", err)
	}
	defer badCli.Close()
	_, err = badCli.Version(ctx)
	var fpErr *FingerprintMismatchError
	if !errors.As(err, &fpErr) {
		t.Fatalf("expected FingerprintMismatchError, got %v", err)
	}
	if fpErr.Observed != mock.FingerprintSHA256() {
		t.Fatalf("observed fp=%s, want %s", fpErr.Observed, mock.FingerprintSHA256())
	}

	// 4. Custom DialContext (SSH tunnel simulation)
	dialed := false
	tunCfg := mock.TokenConfig()
	tunCfg.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = true
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	tunCli, err := NewClient(tunCfg)
	if err != nil {
		t.Fatalf("NewClient(tunnel): %v", err)
	}
	defer tunCli.Close()
	if tunCli.Mode() != "ssh-tunnel" {
		t.Fatalf("Mode() = %q, want ssh-tunnel", tunCli.Mode())
	}
	if _, err := tunCli.Version(ctx); err != nil || !dialed {
		t.Fatalf("tunneled Version() err=%v dialed=%v", err, dialed)
	}
}

func TestPVEShellTransportAndElevation(t *testing.T) {
	ctx := context.Background()
	var lastCmd string

	cli, err := NewClient(ConnectionConfig{
		AuthMode: AuthSSHPvesh,
		SSHExec: func(_ context.Context, cmd string) (string, error) {
			lastCmd = cmd
			if strings.Contains(cmd, "/version") {
				return `{"version":"8.3.2","release":"8.3","repoid":"ssh832"}`, nil
			}
			if strings.Contains(cmd, "/cluster/resources") {
				return `[{"id":"qemu/100","type":"qemu","node":"pve1","vmid":100,"name":"web-01","status":"running"}]`, nil
			}
			return "", errors.New("403 Permission check failed (must be root)")
		},
	})
	if err != nil {
		t.Fatalf("NewClient(ssh-pvesh): %v", err)
	}
	if cli.Mode() != "ssh-pvesh" {
		t.Fatalf("Mode() = %q, want ssh-pvesh", cli.Mode())
	}

	ver, err := cli.Version(ctx)
	if err != nil || ver.Version != "8.3.2" {
		t.Fatalf("pvesh Version() = %+v, %v", ver, err)
	}
	if !strings.Contains(lastCmd, "pvesh get '/version' --output-format json") {
		t.Fatalf("unexpected pvesh cmd: %q", lastCmd)
	}

	res, err := cli.ClusterResources(ctx, "")
	if err != nil || len(res) != 1 || res[0].VMID != 100 {
		t.Fatalf("pvesh ClusterResources() = %+v, %v", res, err)
	}

	// Non-root permission error must wrap ErrElevationRequired
	_, err = cli.GuestPower(ctx, "pve1", GuestQEMU, 100, PowerStop)
	if !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired, got %v", err)
	}

	// Sudo elevation path via SSHExecWithStdin
	var sudoStdin string
	sudoCli, err := NewClient(ConnectionConfig{
		AuthMode:     AuthSSHPvesh,
		UseSudo:      true,
		SudoPassword: "secret-sudo-pw",
		SSHExecWithStdin: func(_ context.Context, cmd, stdin string) (string, error) {
			lastCmd = cmd
			sudoStdin = stdin
			return `"UPID:pve1:0001:0002:0003:qmstop:100:root@pam:"`, nil
		},
	})
	if err != nil {
		t.Fatalf("NewClient(sudo): %v", err)
	}
	upid, err := sudoCli.GuestPower(ctx, "pve1", GuestQEMU, 100, PowerStop)
	if err != nil || !strings.HasPrefix(upid, "UPID:") {
		t.Fatalf("sudo GuestPower = %q, %v", upid, err)
	}
	if !strings.HasPrefix(lastCmd, "sudo -S -p '' pvesh create ") || sudoStdin != "secret-sudo-pw\n" {
		t.Fatalf("unexpected sudo invocation: cmd=%q stdin=%q", lastCmd, sudoStdin)
	}

	// DetectPVEOverSSH helper
	ok, verStr := DetectPVEOverSSH(ctx, func(_ context.Context, _ string) (string, error) {
		return "pve-manager/8.3.2/3e76eec21c4a14a7", nil
	})
	if !ok || !strings.Contains(verStr, "8.3.2") {
		t.Fatalf("DetectPVEOverSSH = (%v, %q)", ok, verStr)
	}
}

func TestPVEShellTrailingTextAndNewAPIs(t *testing.T) {
	ctx := context.Background()

	// Regression: pvesh output with trailing informational text ("info: ...") after JSON must decode cleanly.
	cli, err := NewClient(ConnectionConfig{
		AuthMode: AuthSSHPvesh,
		SSHExec: func(_ context.Context, cmd string) (string, error) {
			if strings.Contains(cmd, "/version") {
				return "Welcome to Proxmox VE\n{\"version\":\"8.3.2\",\"release\":\"8.3\",\"repoid\":\"abc\"}\ninfo: trailing notice after json\n", nil
			}
			return "[]", nil
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ver, err := cli.Version(ctx)
	if err != nil || ver.Version != "8.3.2" {
		t.Fatalf("Version with trailing text failed: ver=%+v err=%v", ver, err)
	}

	// Test new management APIs against MockServer
	mock := NewMockServer()
	defer mock.Close()
	apiCli, err := NewClient(mock.TokenConfig())
	if err != nil {
		t.Fatalf("NewClient(mock): %v", err)
	}
	defer apiCli.Close()

	svcs, err := apiCli.NodeServices(ctx, "pve-node1")
	if err != nil || len(svcs) < 2 {
		t.Fatalf("NodeServices() = %+v, %v", svcs, err)
	}
	if upid, err := apiCli.NodeServiceAction(ctx, "pve-node1", "pveproxy", "restart"); err != nil || upid == "" {
		t.Fatalf("NodeServiceAction() = %q, %v", upid, err)
	}
	if nextID, err := apiCli.NextVMID(ctx); err != nil || nextID != 105 {
		t.Fatalf("NextVMID() = %d, %v", nextID, err)
	}
	if err := apiCli.UpdateGuestConfig(ctx, "pve-node1", GuestQEMU, 100, map[string]string{"name": "prod-web-01-renamed", "cores": "4"}); err != nil {
		t.Fatalf("UpdateGuestConfig: %v", err)
	}
	if upid, err := apiCli.CloneGuest(ctx, "pve-node1", GuestQEMU, 100, 105, "web-clone", true); err != nil || upid == "" {
		t.Fatalf("CloneGuest() = %q, %v", upid, err)
	}
	if upid, err := apiCli.MigrateGuest(ctx, "pve-node1", GuestQEMU, 100, "pve-node2", true); err != nil || upid == "" {
		t.Fatalf("MigrateGuest() = %q, %v", upid, err)
	}
	if upid, err := apiCli.BackupGuest(ctx, "pve-node1", 100, "local", "snapshot", "zstd"); err != nil || upid == "" {
		t.Fatalf("BackupGuest() = %q, %v", upid, err)
	}
	if upid, err := apiCli.DeleteStorageVolume(ctx, "pve-node1", "local", "local:iso/ubuntu.iso"); err != nil || upid == "" {
		t.Fatalf("DeleteStorageVolume() = %q, %v", upid, err)
	}
}

func TestDialVNCWebSocketSurvivesDialContextCancel(t *testing.T) {
	mock := NewMockServer()
	defer mock.Close()

	cli, err := NewClient(mock.TokenConfig())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer cli.Close()

	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	ticket, err := cli.CreateVNCProxy(dialCtx, "pve-node1", GuestQEMU, 100, true)
	if err != nil {
		cancel()
		t.Fatalf("CreateVNCProxy: %v", err)
	}
	conn, err := cli.DialVNCWebSocket(dialCtx, "pve-node1", GuestQEMU, 100, ticket)
	if err != nil {
		cancel()
		t.Fatalf("DialVNCWebSocket: %v", err)
	}
	defer conn.Close()

	// Cancel the dial context immediately (simulating defer cancel() after DialVNC).
	cancel()

	// The WebSocket net.Conn MUST remain alive and readable after dialCtx is cancelled.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 12)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		t.Fatalf("expected live VNC WebSocket read after dialCtx cancel, got n=%d err=%v", n, err)
	}
	if !strings.HasPrefix(string(buf[:n]), "RFB ") {
		t.Fatalf("expected RFB banner over live VNC WebSocket, got %q", string(buf[:n]))
	}
}

func TestPVEShellANSIPreambleAndErrorSnippet(t *testing.T) {
	ctx := context.Background()
	cli, err := NewClient(ConnectionConfig{
		AuthMode: AuthSSHPvesh,
		SSHExec: func(_ context.Context, cmd string) (string, error) {
			if !strings.Contains(cmd, "LC_ALL=C") {
				t.Errorf("expected LC_ALL=C in pvesh command, got %q", cmd)
			}
			return "\x1b[33minfo: checking cluster\x1b[0m\n{\"release\":\"8.3\",\"repoid\":\"abc123\",\"version\":\"8.3.2\"}\n200 OK\n", nil
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ver, err := cli.Version(ctx)
	if err != nil || ver.Version != "8.3.2" {
		t.Fatalf("Version() = %+v, %v", ver, err)
	}

	// Verify invalid output includes a readable raw snippet for diagnostics.
	badCli, _ := NewClient(ConnectionConfig{
		AuthMode: AuthSSHPvesh,
		SSHExec: func(_ context.Context, _ string) (string, error) {
			return "unexpected plain text failure", nil
		},
	})
	_, err = badCli.Version(ctx)
	if err == nil || !strings.Contains(err.Error(), `raw="unexpected plain text failure"`) {
		t.Fatalf("expected raw snippet in decode error, got %v", err)
	}
}

func TestPVEShellNonRootIPCCAutoSudoAndPrompt(t *testing.T) {
	ctx := context.Background()

	// Case 1: Non-root ipcc_send_rec error -> auto-retries with "sudo -n" and succeeds transparently.
	calls := 0
	autoCli, err := NewClient(ConnectionConfig{
		AuthMode: AuthSSHPvesh,
		SSHExec: func(_ context.Context, cmd string) (string, error) {
			calls++
			if strings.HasPrefix(cmd, "sudo -n ") {
				return `{"release":"8.3","repoid":"abc","version":"8.3.2"}`, nil
			}
			return "ipcc_send_rec[1] failed: Permission denied\nUnable to load access control list: Connection refused\n", nil
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ver, err := autoCli.Version(ctx)
	if err != nil || ver.Version != "8.3.2" {
		t.Fatalf("expected transparent sudo -n fallback to succeed, got ver=%+v err=%v", ver, err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 SSH exec calls (unprivileged + sudo -n), got %d", calls)
	}

	// Case 2: Non-root ipcc_send_rec error + sudo -n requires password -> returns ErrElevationRequired.
	promptCli, _ := NewClient(ConnectionConfig{
		AuthMode: AuthSSHPvesh,
		SSHExec: func(_ context.Context, cmd string) (string, error) {
			if strings.HasPrefix(cmd, "sudo -n ") {
				return "", errors.New("sudo: a password is required")
			}
			return "ipcc_send_rec[1] failed: Permission denied\n", nil
		},
	})
	_, err = promptCli.Version(ctx)
	if !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired when sudo -n needs password, got %v", err)
	}
}
