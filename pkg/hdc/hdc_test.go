// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package hdc

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

func TestHDCURIRoundTripAllModes(t *testing.T) {
	cases := []struct {
		raw        string
		wantScheme string
		wantMode   TransportMode
		wantKey    string
	}{
		{"hdc://localhost", "hdc", ModeServerSocket, ""},
		{"hdc://7001005458323933328A01", "hdc", ModeServerSocket, "7001005458323933328A01"},
		{"hdc://127.0.0.1:8710/7001005458323933328A01?dir=/storage/Users/currentUser&priv=root", "hdc", ModeServerSocket, "7001005458323933328A01"},
		{"hdc+tcp://192.168.1.60:55555?fps=20", "hdc+tcp", ModeDirectTCP, "192.168.1.60:55555"},
		{"hdc+ssh://ops@10.0.0.10:22/7001005458323933328A01?ssh_bookmark=bm-ssh-1", "hdc+ssh", ModeSSHTunnel, "7001005458323933328A01"},
	}

	for _, tc := range cases {
		cfg, err := ParseURI(tc.raw)
		if err != nil {
			t.Fatalf("ParseURI(%q) failed: %v", tc.raw, err)
		}
		if cfg.Scheme != tc.wantScheme || cfg.Mode != tc.wantMode || cfg.ConnectKey != tc.wantKey {
			t.Fatalf("ParseURI(%q) mismatch: got %+v", tc.raw, cfg)
		}
		reformatted := cfg.FormatURI()
		cfg2, err := ParseURI(reformatted)
		if err != nil {
			t.Fatalf("re-parse %q failed: %v", reformatted, err)
		}
		if cfg2.Scheme != cfg.Scheme || cfg2.Mode != cfg.Mode || cfg2.ConnectKey != cfg.ConnectKey {
			t.Fatalf("round-trip mismatch: %+v vs %+v", cfg, cfg2)
		}
	}
}

func TestPureGoHDCAllTransportsVFSStudioAndScreen(t *testing.T) {
	mock, err := NewMockOHOSDevice()
	if err != nil {
		t.Fatalf("NewMockOHOSDevice: %v", err)
	}
	defer mock.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Verify Server target enumeration & tconn over :8710
	targets, err := ListTargets(ctx, nil, mock.ServerAddr())
	if err != nil || len(targets) == 0 {
		t.Fatalf("ListTargets(%s) failed: len=%d err=%v", mock.ServerAddr(), len(targets), err)
	}
	if targets[0].ConnectKey != mock.ConnectKey {
		t.Fatalf("expected ConnectKey %q, got %+v", mock.ConnectKey, targets[0])
	}
	tconnMsg, err := ConnectTCPTarget(ctx, nil, mock.ServerAddr(), mock.DirectTCPAddr())
	if err != nil || !strings.Contains(strings.ToLower(tconnMsg), "connect ok") {
		t.Fatalf("ConnectTCPTarget failed: msg=%q err=%v", tconnMsg, err)
	}

	// 2. Exercise both :8710 Server channel backend and :55555 Direct TCP hdcd channel backend
	drv := NewDriver()
	uris := []string{
		"hdc://" + mock.ServerAddr() + "/" + mock.ConnectKey,
		"hdc+tcp://" + mock.DirectTCPAddr(),
	}

	for _, u := range uris {
		rawSess, err := drv.Open(ctx, protocol.OpenRequest{URI: u})
		if err != nil {
			t.Fatalf("Open(%q) failed: %v", u, err)
		}
		sess := rawSess.(*Session)

		// StreamSession interactive shell
		if err := sess.Resize(120, 36); err != nil {
			t.Fatalf("[%s] Resize: %v", u, err)
		}
		if _, err := sess.Write([]byte("echo hello_ohos_hdc\n")); err != nil {
			t.Fatalf("[%s] shell Write: %v", u, err)
		}
		buf := make([]byte, 512)
		var outAcc strings.Builder
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) && !strings.Contains(outAcc.String(), "hello_ohos_hdc") {
			n, rErr := sess.Read(buf)
			if n > 0 {
				outAcc.Write(buf[:n])
			}
			if rErr != nil {
				break
			}
		}
		if !strings.Contains(outAcc.String(), "hello_ohos_hdc") {
			t.Fatalf("[%s] expected shell echo 'hello_ohos_hdc', got %q", u, outAcc.String())
		}

		// VFSSession: ReadDir, OpenWriter, OpenReader, Stat, Rename, Remove
		entries, err := sess.ReadDir(ctx, "/data/local/tmp")
		if err != nil || len(entries) < 2 {
			t.Fatalf("[%s] ReadDir /data/local/tmp: len=%d err=%v", u, len(entries), err)
		}
		uploadPath := "/data/local/tmp/hdc_upload_test.txt"
		w, err := sess.OpenWriter(ctx, uploadPath, protocol.WriteOptions{Perm: 0o644, Overwrite: true})
		if err != nil {
			t.Fatalf("[%s] OpenWriter: %v", u, err)
		}
		payload := []byte("openharmony-hdc-vfs-payload-2026")
		if _, err := w.Write(payload); err != nil || w.Close() != nil {
			t.Fatalf("[%s] write/close failed: %v", u, err)
		}
		st, err := sess.Stat(ctx, uploadPath)
		if err != nil || st.Size != int64(len(payload)) {
			t.Fatalf("[%s] Stat mismatch: st=%+v err=%v", u, st, err)
		}
		rc, err := sess.OpenReader(ctx, uploadPath, 0)
		if err != nil {
			t.Fatalf("[%s] OpenReader: %v", u, err)
		}
		readBack, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !bytes.Equal(readBack, payload) {
			t.Fatalf("[%s] OpenReader content mismatch: got %q err=%v", u, string(readBack), err)
		}
		renamedPath := "/data/local/tmp/hdc_upload_renamed.txt"
		if err := sess.Rename(ctx, uploadPath, renamedPath); err != nil {
			t.Fatalf("[%s] Rename: %v", u, err)
		}
		if err := sess.Remove(ctx, renamedPath, false); err != nil {
			t.Fatalf("[%s] Remove: %v", u, err)
		}

		// Root escalation on protected /data/app/el2 sandbox
		sess.SetPrivilegeMode("")
		if _, err := sess.OpenReader(ctx, "/data/app/el2/100/base/com.ohos.demo/secret_kv.json", 0); err == nil {
			t.Fatalf("[%s] expected standard shell read on /data/app/el2 to be denied", u)
		}
		sess.SetPrivilegeMode("root")
		rootRC, err := sess.OpenReader(ctx, "/data/app/el2/100/base/com.ohos.demo/secret_kv.json", 0)
		if err != nil {
			t.Fatalf("[%s] expected root read on /data/app/el2 to succeed: %v", u, err)
		}
		secretBytes, _ := io.ReadAll(rootRC)
		_ = rootRC.Close()
		if !strings.Contains(string(secretBytes), "ohos-el2-root-only-99") {
			t.Fatalf("[%s] unexpected root secret payload: %q", u, string(secretBytes))
		}
		sess.SetPrivilegeMode("")

		// Studio Operations: SystemSummary, HiLog stream, HAP Install/List/Uninstall, Processes, fport
		sum, err := QuerySystemSummary(ctx, sess.Backend(), "")
		if err != nil || !strings.Contains(sum.OSFullName, "OpenHarmony") || sum.APIVersion != 14 {
			t.Fatalf("[%s] QuerySystemSummary mismatch: %+v err=%v", u, sum, err)
		}

		logCtx, logCancel := context.WithCancel(ctx)
		logCh := make(chan HiLogEntry, 16)
		go func() {
			_ = StreamHiLog(logCtx, sess.Backend(), func(e HiLogEntry) {
				select {
				case logCh <- e:
				default:
				}
			})
		}()
		time.Sleep(80 * time.Millisecond)
		mock.EmitHiLog("I", "A00099/ChaosProbe", "Live HiLog frame delivered")
		gotProbe := false
		logDeadline := time.After(2 * time.Second)
	waitLog:
		for {
			select {
			case e := <-logCh:
				if strings.Contains(e.Message, "Live HiLog frame delivered") {
					gotProbe = true
					break waitLog
				}
			case <-logDeadline:
				break waitLog
			}
		}
		logCancel()
		if !gotProbe {
			t.Fatalf("[%s] did not receive live HiLog entry", u)
		}

		if _, err := InstallHAP(ctx, sess.Backend(), bytes.NewReader([]byte("PK\x03\x04mock-hap")), "com.example.ohostest.hap"); err != nil {
			t.Fatalf("[%s] InstallHAP failed: %v", u, err)
		}
		bundles, err := ListBundles(ctx, sess.Backend(), false)
		if err != nil {
			t.Fatalf("[%s] ListBundles: %v", u, err)
		}
		foundBundle := false
		for _, b := range bundles {
			if b.BundleName == "com.example.ohostest" {
				foundBundle = true
			}
		}
		if !foundBundle {
			t.Fatalf("[%s] expected installed bundle com.example.ohostest in %+v", u, bundles)
		}
		if err := StartBundle(ctx, sess.Backend(), "com.example.ohostest"); err != nil {
			t.Fatalf("[%s] StartBundle: %v", u, err)
		}
		if err := UninstallBundle(ctx, sess.Backend(), "com.example.ohostest"); err != nil {
			t.Fatalf("[%s] UninstallBundle: %v", u, err)
		}

		// Allocate free ephemeral port for fport test so sandbox port 8080 is never touched
		probeLn, _ := net.Listen("tcp", "127.0.0.1:0")
		_, freePort, _ := net.SplitHostPort(probeLn.Addr().String())
		_ = probeLn.Close()
		localSpec := "tcp:" + freePort
		if err := sess.Backend().AddForward(ctx, "forward", localSpec, "tcp:9090"); err != nil {
			t.Fatalf("[%s] AddForward(%s -> tcp:9090): %v", u, localSpec, err)
		}
		fwds, err := sess.Backend().ListForwards(ctx)
		if err != nil || len(fwds) == 0 {
			t.Fatalf("[%s] ListForwards empty: %v", u, err)
		}
		if err := sess.Backend().RemoveForward(ctx, "forward", localSpec, "tcp:9090"); err != nil {
			t.Fatalf("[%s] RemoveForward: %v", u, err)
		}

		// Remote Screen (snapshot_display + uinput touch & rotation)
		sess.Screen().SetActive(true)
		scrDeadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(scrDeadline) {
			w0, h0 := sess.Resolution()
			if (w0 == 360 && h0 == 780) || (w0 == 780 && h0 == 360) {
				break
			}
			time.Sleep(40 * time.Millisecond)
		}
		w0, h0 := sess.Resolution()
		if (w0 != 360 || h0 != 780) && (w0 != 780 || h0 != 360) {
			t.Fatalf("[%s] expected 360x780 (or rotated 780x360) screen frame, got %dx%d", u, w0, h0)
		}
		prevTouches := len(mock.RecordedTouches())
		_ = sess.SendPointer(180, 390, 1)
		time.Sleep(25 * time.Millisecond)
		_ = sess.SendPointer(180, 390, 0)
		touchDeadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(touchDeadline) && len(mock.RecordedTouches()) <= prevTouches {
			time.Sleep(25 * time.Millisecond)
		}
		if len(mock.RecordedTouches()) <= prevTouches {
			t.Fatalf("[%s] expected uinput touch click to be recorded on MockOHOSDevice", u)
		}

		if err := sess.Close(); err != nil {
			t.Fatalf("[%s] Close: %v", u, err)
		}
	}
}
