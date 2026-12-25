// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file phase87_w2_toolkit_rsync_cancel_test.go
 * @brief Unit tests for Phase 87 Worker 2: Windows firewall setting round-trip, Toolkit Rsync Daemon
 *        default 0.0.0.0:8873 & LAN URL resolution & persistence, cancellable scans, and 4-locale parity.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"myterm/pkg/rsync"
	"myterm/pkg/vault"
)

func TestPhase87_W2_RsyncDaemonDefaultsAndPersistence(t *testing.T) {
	tmp := t.TempDir()
	u := NewRsyncDaemonUIState(tmp)
	if u.BindAddr.Peek() != "0.0.0.0:8873" {
		t.Fatalf("expected default BindAddr 0.0.0.0:8873, got %q", u.BindAddr.Peek())
	}
	if u.BindHost.Peek() != "0.0.0.0" {
		t.Fatalf("expected default BindHost 0.0.0.0, got %q", u.BindHost.Peek())
	}
	if u.BindPort.Peek() != "8873" {
		t.Fatalf("expected default BindPort 8873, got %q", u.BindPort.Peek())
	}

	disp := buildRsyncShareDisplayURL("0.0.0.0:8873", "share", "r00t")
	if !strings.HasPrefix(disp, "rsync://r00t@") || !strings.HasSuffix(disp, ":8873/share/") {
		t.Fatalf("unexpected share display URL: %q", disp)
	}
	if strings.Contains(disp, "@0.0.0.0:") {
		t.Fatalf("share display URL must not expose 0.0.0.0 wildcard: %q", disp)
	}
	internal := buildRsyncInternalConnectURI("0.0.0.0:8873", "share", "r00t", "pw")
	if !strings.Contains(internal, "@127.0.0.1:8873") {
		t.Fatalf("internal connect URI should target 127.0.0.1, got %q", internal)
	}

	u.BindHost.Set("custom")
	u.CustomBindIP.Set("10.20.30.40")
	u.BindPort.Set("9873")
	u.ModuleName.Set("backup")
	u.Writable.Set(false)
	stored := u.ToStoredRsyncDaemonConfig()

	u2 := NewRsyncDaemonUIState(tmp)
	u2.ApplyStoredRsyncDaemonConfig(stored)
	if u2.BindHost.Peek() != "custom" || u2.CustomBindIP.Peek() != "10.20.30.40" || u2.BindPort.Peek() != "9873" {
		t.Fatalf("round-trip mismatch: host=%q custom=%q port=%q", u2.BindHost.Peek(), u2.CustomBindIP.Peek(), u2.BindPort.Peek())
	}
	if u2.BindAddr.Peek() != "10.20.30.40:9873" {
		t.Fatalf("expected synced BindAddr 10.20.30.40:9873, got %q", u2.BindAddr.Peek())
	}
}

func TestPhase87_W2_RsyncWildcardListenAndCancel(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := rsync.NewServer(rsync.ServerConfig{
		ListenAddr: "0.0.0.0:0",
		Modules:    []rsync.Module{{Name: "share", Path: tmp, Writable: true}},
	})
	bound, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("rsync server start on 0.0.0.0:0 failed: %v", err)
	}
	defer srv.Close()
	if !strings.Contains(bound, ":") {
		t.Fatalf("unexpected bound address: %q", bound)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, sErr := rsync.SyncLocal(ctx, tmp, t.TempDir(), rsync.TransferOptions{DryRun: true})
	if sErr != context.Canceled {
		t.Fatalf("expected context.Canceled from SyncLocal with cancelled ctx, got %v", sErr)
	}
}

func TestPhase87_W2_FirewallSettingRoundTrip(t *testing.T) {
	ws := NewWorkbenchSettings()
	ws.WinFirewallAuthorizedExe.Set(`C:\Program Files\myterm\myterm.exe`)
	vs := ws.ToVaultSettings()
	if vs.WinFirewallAuthorizedExe != `C:\Program Files\myterm\myterm.exe` {
		t.Fatalf("ToVaultSettings dropped WinFirewallAuthorizedExe: %q", vs.WinFirewallAuthorizedExe)
	}
	ws2 := NewWorkbenchSettings()
	ws2.ApplyFromVaultSettings(&vault.AppSettings{
		WinFirewallAuthorizedExe: vs.WinFirewallAuthorizedExe,
	})
	if ws2.WinFirewallAuthorizedExe.Peek() != `C:\Program Files\myterm\myterm.exe` {
		t.Fatalf("ApplyFromVaultSettings dropped WinFirewallAuthorizedExe: %q", ws2.WinFirewallAuthorizedExe.Peek())
	}
}

func TestPhase87_W2_CancelHelpersResetBusyState(t *testing.T) {
	app := NewAppState()
	app.FilerAdv.SearchBusy.Set(true)
	app.StopFilerSearch()
	if app.FilerAdv.SearchBusy.Peek() {
		t.Fatal("StopFilerSearch did not clear SearchBusy")
	}

	app.FilerAdv.SyncBusy.Set(true)
	app.StopDirectorySync()
	if app.FilerAdv.SyncBusy.Peek() {
		t.Fatal("StopDirectorySync did not clear SyncBusy")
	}

	app.MyDeskUI.LANScanning.Set(true)
	app.StopMyDeskLANScan()
	if app.MyDeskUI.LANScanning.Peek() {
		t.Fatal("StopMyDeskLANScan did not clear LANScanning")
	}

	tab := &TabSession{ID: "p87-s3-cancel-test"}
	s3st := getOrCreateS3WorkbenchState(tab, nil)
	s3st.Loading.Set(true)
	s3st.CancelActiveS3Operation()
	if s3st.Loading.Peek() {
		t.Fatal("CancelActiveS3Operation did not clear Loading")
	}
}

func TestPhase87_W2_FourLocaleParity(t *testing.T) {
	keys := []string{
		"rsync.open_toolkit_server",
		"rsync.srv_nic_lbl",
		"rsync.srv_nic_all",
		"rsync.srv_nic_loopback",
		"rsync.srv_nic_custom",
		"rsync.srv_custom_ip_lbl",
		"rsync.srv_port_lbl",
		"rsync.srv_refresh_nics",
		"rsync.srv_hot_rebind_note",
		"common.stop_interrupt",
		"mydesk.lan_scan_stop",
		"s3.cancel_op",
		"s3.op_cancelled",
		"filer.sync_stop",
		"filer.search_stop",
	}
	locales := []string{"zh-CN", "zh-TW", "en", "ja"}
	for _, k := range keys {
		for _, loc := range locales {
			if strings.TrimSpace(uiCatalogs[loc][k]) == "" {
				t.Fatalf("missing translation for key %q in locale %q", k, loc)
			}
		}
	}
}
