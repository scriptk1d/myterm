// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package adb

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func TestURIRoundTripAllModes(t *testing.T) {
	cases := []struct {
		raw        string
		wantScheme string
		wantMode   TransportMode
		wantSerial string
	}{
		{"adb://PIXEL8PRO-MOCK01", "adb", ModeSmartSocket, "PIXEL8PRO-MOCK01"},
		{"adb://127.0.0.1:5037/PIXEL8PRO-MOCK01?dir=/sdcard/Download", "adb", ModeSmartSocket, "PIXEL8PRO-MOCK01"},
		{"adb+tcp://192.168.1.50:5555", "adb+tcp", ModeDirectTCP, "192.168.1.50:5555"},
		{"adb+tls://192.168.1.50:39812?fps=25", "adb+tls", ModeDirectTLS, "192.168.1.50:39812"},
		{"adb+ssh://ops@10.0.0.10:22/PIXEL8PRO-MOCK01", "adb+ssh", ModeSSHTunnel, "PIXEL8PRO-MOCK01"},
	}

	for _, tc := range cases {
		cfg, err := ParseURI(tc.raw)
		if err != nil {
			t.Fatalf("ParseURI(%q) failed: %v", tc.raw, err)
		}
		if cfg.Scheme != tc.wantScheme || cfg.Mode != tc.wantMode || cfg.Serial != tc.wantSerial {
			t.Fatalf("ParseURI(%q) mismatch: got %+v", tc.raw, cfg)
		}
		reformatted := cfg.FormatURI()
		cfg2, err := ParseURI(reformatted)
		if err != nil {
			t.Fatalf("re-parse %q failed: %v", reformatted, err)
		}
		if cfg2.Scheme != cfg.Scheme || cfg2.Mode != cfg.Mode || cfg2.Serial != cfg.Serial {
			t.Fatalf("round-trip mismatch: %+v vs %+v", cfg, cfg2)
		}
	}
}

func TestPureGoADBAllTransportsVFSStudioAndScreen(t *testing.T) {
	mock, err := NewMockDevice()
	if err != nil {
		t.Fatalf("NewMockDevice: %v", err)
	}
	defer mock.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Verify Pure-Go TLS 1.3 SPAKE2+ Wireless Pairing (valid code succeeds; wrong code rejected!)
	if _, badErr := PairWirelessDevice(ctx, nil, "", mock.PairingAddr(), "000000", nil); badErr == nil {
		t.Fatal("expected wrong 6-digit wireless pairing code to fail")
	}
	pairMsg, err := PairWirelessDevice(ctx, nil, "", mock.PairingAddr(), mock.PairingCode, nil)
	if err != nil {
		t.Fatalf("PairWirelessDevice valid code failed: %v", err)
	}
	if !strings.Contains(pairMsg, mock.Serial) {
		t.Fatalf("expected paired GUID containing serial %q, got %q", mock.Serial, pairMsg)
	}

	// 2. Test all 3 wire backends: Smart-Socket (:5037), Direct TCP (CNXN/AUTH), Direct TLS 1.3 (STLS)
	drv := NewDriver()
	uris := []string{
		"adb://" + mock.DaemonAddr() + "/" + mock.Serial,
		"adb+tcp://" + mock.DirectTCPAddr(),
		"adb+tls://" + mock.DirectTLSAddr(),
	}

	for _, u := range uris {
		rawSess, err := drv.Open(ctx, protocol.OpenRequest{URI: u})
		if err != nil {
			t.Fatalf("Open(%q) failed: %v", u, err)
		}
		sess := rawSess.(*Session)

		// StreamSession (shell,v2 PTY + resize)
		if err := sess.Resize(132, 42); err != nil {
			t.Fatalf("[%s] Resize: %v", u, err)
		}
		if _, err := sess.Write([]byte("echo hello_adb_v2\n")); err != nil {
			t.Fatalf("[%s] shell Write: %v", u, err)
		}
		buf := make([]byte, 512)
		var outAcc strings.Builder
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && !strings.Contains(outAcc.String(), "hello_adb_v2") {
			n, rErr := sess.Read(buf)
			if n > 0 {
				outAcc.Write(buf[:n])
			}
			if rErr != nil {
				break
			}
		}
		if !strings.Contains(outAcc.String(), "hello_adb_v2") {
			t.Fatalf("[%s] expected PTY output 'hello_adb_v2', got %q", u, outAcc.String())
		}

		// VFSSession (SYNC LIST, STAT, OpenWriter, OpenReader, Rename, Remove)
		entries, err := sess.ReadDir(ctx, "/sdcard/Download")
		if err != nil || len(entries) < 2 {
			t.Fatalf("[%s] ReadDir /sdcard/Download: len=%d err=%v", u, len(entries), err)
		}
		w, err := sess.OpenWriter(ctx, "/sdcard/Download/test_upload.txt", protocol.WriteOptions{Perm: 0o644, Overwrite: true})
		if err != nil {
			t.Fatalf("[%s] OpenWriter: %v", u, err)
		}
		payload := []byte("pure-go-adb-sync-payload")
		if _, err := w.Write(payload); err != nil || w.Close() != nil {
			t.Fatalf("[%s] write/close sync file failed", u)
		}
		rc, err := sess.OpenReader(ctx, "/sdcard/Download/test_upload.txt", 0)
		if err != nil {
			t.Fatalf("[%s] OpenReader: %v", u, err)
		}
		gotBytes, _ := io.ReadAll(rc)
		_ = rc.Close()
		if !bytes.Equal(gotBytes, payload) {
			t.Fatalf("[%s] downloaded payload mismatch: %q", u, string(gotBytes))
		}
		if err := sess.Rename(ctx, "/sdcard/Download/test_upload.txt", "/sdcard/Download/renamed.txt"); err != nil {
			t.Fatalf("[%s] Rename: %v", u, err)
		}
		if err := sess.Remove(ctx, "/sdcard/Download/renamed.txt", false); err != nil {
			t.Fatalf("[%s] Remove: %v", u, err)
		}

		// Protected Sandbox Escalation: fails as standard shell, succeeds with run-as or su!
		if _, pErr := sess.OpenReader(ctx, "/data/data/com.myterm.demo/shared_prefs/prefs.xml", 0); pErr == nil {
			t.Fatalf("[%s] expected standard shell access to /data/data/... to fail", u)
		}
		sess.SetPrivilegeContext("run-as", "com.myterm.demo")
		privRC, err := sess.OpenReader(ctx, "/data/data/com.myterm.demo/shared_prefs/prefs.xml", 0)
		if err != nil {
			t.Fatalf("[%s] run-as OpenReader failed: %v", u, err)
		}
		privData, _ := io.ReadAll(privRC)
		_ = privRC.Close()
		if !strings.Contains(string(privData), "sandbox-secret-42") {
			t.Fatalf("[%s] unexpected run-as content: %q", u, string(privData))
		}
		sess.SetPrivilegeContext("", "")

		// Screen Control & Touch Gestures (framebuffer + tap + swipe + key + clipboard + rotate)
		sess.Screen().SetActive(true)
		seq0 := sess.FrameSeq()
		waitScreen := time.Now().Add(2 * time.Second)
		for time.Now().Before(waitScreen) && sess.FrameSeq() <= seq0 {
			time.Sleep(25 * time.Millisecond)
		}
		frame := sess.SnapshotRGBA()
		w0, h0 := sess.Resolution()
		if frame == nil || w0 != 360 || h0 != 720 {
			t.Fatalf("[%s] expected 360x720 live screen frame, got %dx%d", u, w0, h0)
		}
		// Tap at (120, 240)
		_ = sess.SendPointer(120, 240, ptrBtnLeft)
		_ = sess.SendPointer(120, 240, 0)
		// Swipe from (180, 580) to (180, 180)
		_ = sess.SendPointer(180, 580, ptrBtnLeft)
		_ = sess.SendPointer(180, 180, 0)
		_ = sess.SendClipboard("paste-test-123")
		_ = sess.SendSpecialCombo("home")

		// System Summary, APK Install/Uninstall, Logcat, and Port Forwards
		sum, err := QuerySystemSummary(ctx, sess.Backend(), "", "")
		if err != nil || sum.Model != "Pixel 8 Pro" || sum.BatteryLevel != 87 {
			t.Fatalf("[%s] QuerySystemSummary mismatch: %+v err=%v", u, sum, err)
		}
		apkRes, err := InstallAPK(ctx, sess.Backend(), bytes.NewReader([]byte("PK\x03\x04demo-apk")), "widget.apk", true)
		if err != nil || !strings.Contains(apkRes, "Success") {
			t.Fatalf("[%s] InstallAPK failed: %q err=%v", u, apkRes, err)
		}
		pkgs, err := ListPackages(ctx, sess.Backend(), false)
		if err != nil || len(pkgs) < 2 {
			t.Fatalf("[%s] ListPackages expected >= 2 user packages, got %d err=%v", u, len(pkgs), err)
		}
		if err := sess.AddPortRule(ctx, "forward", "tcp:0", "tcp:8080"); err != nil && !strings.HasPrefix(u, "adb://") {
			t.Fatalf("[%s] AddPortRule forward: %v", u, err)
		}
		if err := sess.AddPortRule(ctx, "reverse", "tcp:9000", "tcp:9000"); err != nil {
			t.Fatalf("[%s] AddPortRule reverse: %v", u, err)
		}
		rules, err := sess.ListAllForwards(ctx)
		if err != nil || len(rules) == 0 {
			t.Fatalf("[%s] expected active port rules, got %v err=%v", u, rules, err)
		}

		// Live Logcat Stream
		logCtx, logCancel := context.WithCancel(ctx)
		gotLog := make(chan LogcatEntry, 16)
		go func() {
			_ = StreamLogcat(logCtx, sess.Backend(), "", func(e LogcatEntry) {
				select {
				case gotLog <- e:
				default:
				}
			})
		}()
		select {
		case e := <-gotLog:
			if e.Tag == "" {
				t.Fatalf("[%s] expected parsed Logcat Tag, got %+v", u, e)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("[%s] timed out waiting for Logcat stream", u)
		}
		logCancel()

		_ = sess.Close()
	}

	if len(mock.RecordedTouches()) < 6 {
		t.Fatalf("expected >= 6 recorded tap/swipe gestures across 3 transports, got %d", len(mock.RecordedTouches()))
	}
	if mock.ClipboardText() != "paste-test-123" {
		t.Fatalf("expected device clipboard 'paste-test-123', got %q", mock.ClipboardText())
	}
}
