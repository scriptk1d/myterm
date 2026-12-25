package workbench

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

func reserveEphemeralTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveEphemeralTCPAddr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func reserveEphemeralUDPAddr(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveEphemeralUDPAddr: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func TestPhase72RunningServicesLiveHotUpdate(t *testing.T) {
	// Prevent headless Linux test runs from invoking real Wayland D-Bus portal prompts on developer machines.
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("XDG_SESSION_TYPE", "")

	app, tt := newIsolatedTestApp(t)
	defer tt.Close()

	// =========================================================================
	// 1. HTTP Temporary File Share: live RootDir, AllowUpload, AccessPIN & Rebind
	// =========================================================================
	dirA := t.TempDir()
	dirB := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirA, "from-a.txt"), []byte("DIR-A-CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirB, "from-b.txt"), []byte("DIR-B-CONTENT"), 0o644); err != nil {
		t.Fatal(err)
	}

	app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
	app.HTTPFileShareUI.RootDir.Set(dirA)
	app.HTTPFileShareUI.AllowUpload.Set(false)
	app.HTTPFileShareUI.AccessPIN.Set("")
	if err := app.StartHTTPFileShare(); err != nil {
		t.Fatalf("StartHTTPFileShare: %v", err)
	}
	defer app.StopHTTPFileShare()

	baseURL1 := "http://" + app.HTTPFileServer.Stats().ListenAddr

	// Initial: dirA readable, upload blocked (403)
	resp, err := http.Get(baseURL1 + "/from-a.txt")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /from-a.txt status=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	putReq1, _ := http.NewRequest(http.MethodPut, baseURL1+"/up.txt", strings.NewReader("BLOCKED"))
	resp, err = http.DefaultClient.Do(putReq1)
	if err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected PUT while AllowUpload=false to return 403, got %v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Hot-switch RootDir -> dirB
	app.SetHTTPFileShareDirectory(dirB)
	resp, err = http.Get(baseURL1 + "/from-b.txt")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /from-b.txt after live RootDir hot-switch failed: %v err=%v", resp, err)
	}
	bodyB, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(bodyB) != "DIR-B-CONTENT" {
		t.Fatalf("unexpected /from-b.txt payload: %q", string(bodyB))
	}

	// Hot-enable AllowUpload -> true
	app.HTTPFileShareUI.AllowUpload.Set(true)
	app.HTTPFileServer.SetAllowUpload(true)
	putReq2, _ := http.NewRequest(http.MethodPut, baseURL1+"/up.txt", strings.NewReader("UPLOAD-LIVE-OK"))
	resp, err = http.DefaultClient.Do(putReq2)
	if err != nil || (resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK) {
		t.Fatalf("PUT after live SetAllowUpload(true) failed: %v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Hot-enable AccessPIN -> "7391"
	app.HTTPFileShareUI.AccessPIN.Set("7391")
	app.HTTPFileServer.UpdateAccessPIN("7391")
	resp, err = http.Get(baseURL1 + "/from-b.txt")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after live UpdateAccessPIN, got %v err=%v", resp, err)
	}
	_ = resp.Body.Close()
	resp, err = http.Get(baseURL1 + "/from-b.txt?pin=7391")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with ?pin=7391, got %v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Hot-rebind HTTP File Share port while preserving upload stats, PIN, and dirB!
	newFileBind := reserveEphemeralTCPAddr(t)
	app.HTTPFileShareUI.BindAddr.Set(newFileBind)
	if err := app.RebindHTTPFileShareLive(false); err != nil {
		t.Fatalf("RebindHTTPFileShareLive(%s): %v", newFileBind, err)
	}
	if app.HTTPFileServer.Stats().UploadedFiles != 1 {
		t.Fatalf("expected UploadedFiles=1 preserved across Rebind, got %d", app.HTTPFileServer.Stats().UploadedFiles)
	}
	resp, err = http.Get("http://" + newFileBind + "/up.txt?pin=7391")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET on hot-rebound HTTPFileShare port failed: %v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// =========================================================================
	// 2. Computer Screen Web Share: live SourceMode, FPS, AccessPIN & Rebind
	// =========================================================================
	app.WebShareUI.BindAddr.Set("127.0.0.1:0")
	app.WebShareUI.SourceMode.Set("window")
	app.WebShareUI.AccessPIN.Set("")
	if _, err := app.StartWebScreenShare(); err != nil {
		t.Fatalf("StartWebScreenShare: %v", err)
	}
	defer app.StopWebScreenShare()

	origToken := app.WebStreamer.Stats().Token
	app.WebShareUI.SourceMode.Set("session")
	app.ApplyWebShareSourceModeLive()
	app.ApplyWebShareFPSLive(25)
	if gotFPS := app.WebStreamer.Stats().FPS; gotFPS != 25 {
		t.Fatalf("WebStreamer FPS = %d, want 25", gotFPS)
	}

	app.WebStreamer.UpdateAccessPIN("4321")
	wsListen1 := app.WebStreamer.Stats().ListenAddr
	resp, err = http.Get("http://" + wsListen1 + "/s/" + origToken + "/frame.jpg")
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected WebShare 401 after live PIN update, got %v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	newWSBind := reserveEphemeralTCPAddr(t)
	app.WebShareUI.BindAddr.Set(newWSBind)
	if err := app.RebindWebScreenShareLive(false); err != nil {
		t.Fatalf("RebindWebScreenShareLive(%s): %v", newWSBind, err)
	}
	if app.WebStreamer.Stats().Token != origToken {
		t.Fatalf("expected WebShare token %q preserved across Rebind, got %q", origToken, app.WebStreamer.Stats().Token)
	}
	resp, err = http.Get("http://" + newWSBind + "/s/" + origToken + "/frame.jpg?pin=4321")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET WebShare frame on hot-rebound port failed: %v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// =========================================================================
	// 3. Embedded VNC Server: live ReadOnly on active connection, Password & Rebind
	// =========================================================================
	var vncEvents atomic.Int32
	app.VNCServer = remotedesk.NewEmbeddedVNCServer()
	vncAddr1, err := app.VNCServer.Start(remotedesk.VNCServerConfig{
		BindAddr: "127.0.0.1:0",
		Password: "",
		ReadOnly: true,
		OnEvent: func(remotedesk.VNCServerEvent) {
			vncEvents.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("VNCServer.Start: %v", err)
	}
	app.VNCServiceUI.Running.Set(true)
	defer app.StopEmbeddedVNCService()

	vc, err := net.DialTimeout("tcp", vncAddr1, 2*time.Second)
	if err != nil {
		t.Fatalf("dial VNC: %v", err)
	}
	defer vc.Close()
	_ = vc.SetDeadline(time.Now().Add(4 * time.Second))
	var rfbVer [12]byte
	if _, err := io.ReadFull(vc, rfbVer[:]); err != nil {
		t.Fatalf("read RFB banner: %v", err)
	}
	_, _ = vc.Write([]byte("RFB 003.008\n"))
	var secTypes [2]byte
	if _, err := io.ReadFull(vc, secTypes[:]); err != nil || secTypes[1] != 1 {
		t.Fatalf("expected security type 1 (None), got %v err=%v", secTypes, err)
	}
	_, _ = vc.Write([]byte{1})
	var secRes [4]byte
	if _, err := io.ReadFull(vc, secRes[:]); err != nil || binary.BigEndian.Uint32(secRes[:]) != 0 {
		t.Fatalf("VNC SecurityResult failed: %v err=%v", secRes, err)
	}
	_, _ = vc.Write([]byte{1}) // ClientInit shared=1
	var srvInitHdr [24]byte
	if _, err := io.ReadFull(vc, srvInitHdr[:]); err != nil {
		t.Fatalf("read VNC ServerInit: %v", err)
	}
	nameLen := binary.BigEndian.Uint32(srvInitHdr[20:24])
	if _, err := io.ReadFull(vc, make([]byte, nameLen)); err != nil {
		t.Fatalf("read VNC desktop name: %v", err)
	}

	// Send PointerEvent while ReadOnly=true -> must be ignored
	_, _ = vc.Write([]byte{5, 1, 0, 100, 0, 120})
	time.Sleep(40 * time.Millisecond)
	if got := vncEvents.Load(); got != 0 {
		t.Fatalf("expected 0 VNC events while ReadOnly=true, got %d", got)
	}

	// Hot-toggle ReadOnly -> false on the ALREADY CONNECTED session!
	app.VNCServer.SetReadOnly(false)
	_, _ = vc.Write([]byte{5, 1, 0, 140, 0, 160})
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && vncEvents.Load() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if got := vncEvents.Load(); got == 0 {
		t.Fatal("expected connected VNC client pointer event to take effect immediately after SetReadOnly(false)")
	}

	// Hot-update Password and Rebind VNC server
	app.VNCServer.SetPassword("secpass8")
	newVNCBind := reserveEphemeralTCPAddr(t)
	app.VNCServiceUI.BindAddr.Set(newVNCBind)
	if err := app.RebindEmbeddedVNCServiceLive(); err != nil {
		t.Fatalf("RebindEmbeddedVNCServiceLive(%s): %v", newVNCBind, err)
	}
	vc2, err := net.DialTimeout("tcp", newVNCBind, 2*time.Second)
	if err != nil {
		t.Fatalf("dial rebound VNC: %v", err)
	}
	defer vc2.Close()
	_ = vc2.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.ReadFull(vc2, rfbVer[:])
	_, _ = vc2.Write([]byte("RFB 003.008\n"))
	if _, err := io.ReadFull(vc2, secTypes[:]); err != nil || secTypes[1] != 2 {
		t.Fatalf("expected security type 2 (VNC Auth) after live SetPassword+Rebind, got %v err=%v", secTypes, err)
	}

	// =========================================================================
	// 4. Embedded TFTP Server: live SetAllowWrite, SetRootDir & Rebind
	// =========================================================================
	tftpDirA := t.TempDir()
	tftpDirB := t.TempDir()
	if err := os.WriteFile(filepath.Join(tftpDirA, "kernel-a.bin"), []byte("KERNEL-A"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tftpDirB, "kernel-b.bin"), []byte("KERNEL-B"), 0o644); err != nil {
		t.Fatal(err)
	}

	tftpAddr1 := reserveEphemeralUDPAddr(t)
	if err := app.TFTPServer.Start(tftpAddr1, tftpDirA, false); err != nil {
		t.Fatalf("TFTPServer.Start: %v", err)
	}
	app.TFTPRunning.Set(true)
	defer app.TFTPServer.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	reg := protocol.NewDefaultRegistry()
	tftpSess1, err := reg.OpenURI(ctx, "tftp://"+tftpAddr1)
	if err != nil {
		t.Fatalf("OpenURI tftp1: %v", err)
	}
	defer tftpSess1.Close()
	vfs1 := tftpSess1.(protocol.VFSSession)

	// WRQ while allowWrite=false must fail
	if wc, wErr := vfs1.OpenWriter(ctx, "/denied.bin", protocol.WriteOptions{TotalSize: 4}); wErr == nil {
		_, _ = wc.Write([]byte("NOPE"))
		if cErr := wc.Close(); cErr == nil {
			t.Fatal("expected TFTP WRQ to fail while allowWrite=false")
		}
	}

	// Hot-enable SetAllowWrite(true) & hot-switch SetRootDir(tftpDirB)
	app.TFTPServer.SetAllowWrite(true)
	if err := app.TFTPServer.SetRootDir(tftpDirB); err != nil {
		t.Fatalf("TFTPServer.SetRootDir: %v", err)
	}

	rc, err := vfs1.OpenReader(ctx, "/kernel-b.bin", 0)
	if err != nil {
		t.Fatalf("TFTP RRQ from hot-switched tftpDirB failed: %v", err)
	}
	gotKernelB, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(gotKernelB, []byte("KERNEL-B")) {
		t.Fatalf("TFTP RRQ payload = %q, want KERNEL-B", string(gotKernelB))
	}

	wc, err := vfs1.OpenWriter(ctx, "/uploaded.bin", protocol.WriteOptions{TotalSize: 7})
	if err != nil {
		t.Fatalf("TFTP OpenWriter after live SetAllowWrite(true): %v", err)
	}
	_, _ = wc.Write([]byte("LIVEWRQ"))
	if err := wc.Close(); err != nil {
		t.Fatalf("TFTP Close writer after live SetAllowWrite(true): %v", err)
	}
	savedWRQ, err := os.ReadFile(filepath.Join(tftpDirB, "uploaded.bin"))
	if err != nil || string(savedWRQ) != "LIVEWRQ" {
		t.Fatalf("expected uploaded.bin in tftpDirB, got %q err=%v", string(savedWRQ), err)
	}

	// Hot-rebind TFTP UDP port
	tftpAddr2 := reserveEphemeralUDPAddr(t)
	if err := app.TFTPServer.Rebind(tftpAddr2); err != nil {
		t.Fatalf("TFTPServer.Rebind(%s): %v", tftpAddr2, err)
	}
	tftpSess2, err := reg.OpenURI(ctx, "tftp://"+tftpAddr2)
	if err != nil {
		t.Fatalf("OpenURI rebound tftp2: %v", err)
	}
	defer tftpSess2.Close()
	rc2, err := tftpSess2.(protocol.VFSSession).OpenReader(ctx, "/uploaded.bin", 0)
	if err != nil {
		t.Fatalf("TFTP RRQ on hot-rebound UDP port failed: %v", err)
	}
	gotRebound, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(gotRebound) != "LIVEWRQ" {
		t.Fatalf("TFTP rebound payload = %q, want LIVEWRQ", string(gotRebound))
	}

	// =========================================================================
	// 5. MyDesk Host + Self-Hosted Relay Hub via AppState live hot-update methods
	// =========================================================================
	app.MyDeskUI.HubBindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.HubToken.Set("hub-tok-1")
	hubAddr1, err := app.StartMyDeskRelayHub()
	if err != nil {
		t.Fatalf("StartMyDeskRelayHub: %v", err)
	}
	defer app.StopMyDeskRelayHub()

	app.MyDeskUI.HubToken.Set("hub-tok-2")
	app.ApplyMyDeskRelayHubTokenLive()
	if got := app.MyDeskRelay.RelayToken(); got != "hub-tok-2" {
		t.Fatalf("MyDeskRelay.RelayToken() = %q, want hub-tok-2", got)
	}

	newHubBind := reserveEphemeralTCPAddr(t)
	app.MyDeskUI.HubBindAddr.Set(newHubBind)
	app.ApplyMyDeskRelayHubBindLive()
	if got := app.MyDeskUI.HubListenAddr.Peek(); got == hubAddr1 || got != newHubBind {
		t.Fatalf("expected HubListenAddr to hot-rebind to %s, got %s", newHubBind, got)
	}

	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.AccessPassword.Set("desk-pw-1")
	app.MyDeskUI.DiscoveryPort = -1
	if err := app.StartMyDeskHost(); err != nil {
		t.Fatalf("StartMyDeskHost: %v", err)
	}
	defer app.StopMyDeskHost()

	rotPW := app.RegenerateMyDeskPassword()
	if rotPW == "" || rotPW == "desk-pw-1" || app.MyDeskHost.AccessPassword() != rotPW {
		t.Fatalf("RegenerateMyDeskPassword did not live-update HostServer password: got %q vs %q", rotPW, app.MyDeskHost.AccessPassword())
	}
}
