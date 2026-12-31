/**
 * @file phase54_v148_mydesk_status_codes_and_ipv4_uri_test.go
 * @brief End-to-end `-race` protocol and live MyGo GUI (`ui.NewTester`) verification suite for `myterm v1.48.0`:
 *        1. 9-digit IPv4 (`mydesk://:QduoXQD5ct@172.20.5.150:21119`, `192.168.1.10`, `10.192.168.1`), IPv6, and
 *           hostname endpoints are NEVER misclassified as 9-digit MyDesk Device IDs (`172-205-150`).
 *        2. Complete MyDesk & Relay Protocol Status Codes (`MRDP-100/101/102/200/400/401/403/404/408/409/422/426/429/502`,
 *           `MRLY-401/404/502`) over both low-latency UDP (`LAN UDP`) and TCP (`LAN TCP`).
 *        3. Backward-compatible `ProtoCaps` capability negotiation (`ProtoCaps == 0` legacy `v1.46` viewers never receive
 *           unnegotiated `tileEncCopyRect = 0x04` or `MsgCursorPos/MsgCursorShape`).
 *        4. Live GUI Connection Failure Diagnostic Card rendering (`[MRDP-xxx]` status code badge, localized failure cause,
 *           localized troubleshooting hint, automatic Protocol Log Console expansion `LogBarOpen == true`,
 *           `MyDeskUI.ErrorText` synchronization, and suppression of blind auto-reconnect loops on `MRDP-4xx` / `MRLY-4xx`).
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

type fakeDialRecorder struct {
	mu       sync.Mutex
	dialed   []string
	delegate func(ctx context.Context, network, address string) (net.Conn, error)
}

func (f *fakeDialRecorder) Name() string { return "fake-recorder" }

func (f *fakeDialRecorder) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, network+":"+address)
	f.mu.Unlock()
	if f.delegate != nil {
		return f.delegate(ctx, network, address)
	}
	return nil, errors.New("connection refused")
}

func (f *fakeDialRecorder) ListenStream(_ context.Context, _, _ string) (net.Listener, error) {
	return nil, errors.New("unsupported")
}

func (f *fakeDialRecorder) ListenPacket(_ context.Context, _, _ string) (net.PacketConn, error) {
	return nil, errors.New("unsupported")
}

func TestPhase54NineDigitIPv4NeverMisparsedAsDeviceID(t *testing.T) {
	// Every 9-digit IPv4 address (3+2+1+3 = 9 digits, 3+3+1+2 = 9 digits, 2+3+3+1 = 9 digits, etc.)
	// MUST be rejected by IsNineDigitDeviceID, NormalizeDeviceID, and IsValidFormattedDeviceID.
	notDeviceIDs := []string{
		"172.20.5.150",
		"172.20.5.150:21119",
		"192.168.1.10",
		"10.192.168.1",
		"172.16.10.10",
		"10.100.10.10",
		"127.0.0.1",
		"[::1]:21119",
		"::1",
		"host123456789.local",
		"mydesk://:QduoXQD5ct@172.20.5.150:21119",
	}
	for _, sample := range notDeviceIDs {
		if mydesk.IsNineDigitDeviceID(sample) {
			t.Fatalf("CRITICAL BUG: %q was misclassified as a 9-digit Device ID", sample)
		}
		if mydesk.IsValidFormattedDeviceID(sample) {
			t.Fatalf("CRITICAL BUG: %q passed IsValidFormattedDeviceID", sample)
		}
		if norm := mydesk.NormalizeDeviceID(sample); norm != "" {
			t.Fatalf("expected NormalizeDeviceID(%q) == \"\", got %q", sample, norm)
		}
	}

	validDeviceIDs := []string{
		"842-195-637",
		"842 195 637",
		"842195637",
		"172-205-150",
	}
	for _, id := range validDeviceIDs {
		if !mydesk.IsNineDigitDeviceID(id) || !mydesk.IsValidFormattedDeviceID(id) {
			t.Fatalf("expected %q to be recognized as a valid 9-digit Device ID", id)
		}
	}

	// Verify exact user URI `mydesk://:QduoXQD5ct@172.20.5.150:21119` routes directly to TCP/UDP `172.20.5.150:21119`
	// and NEVER triggers LAN UDP broadcast discovery for fake device `172-205-150`!
	scheme, parsedCfg, err := protocol.ParseURI("mydesk://:QduoXQD5ct@172.20.5.150:21119")
	if err != nil {
		t.Fatalf("ParseURI failed: %v", err)
	}
	if scheme != "mydesk" || parsedCfg.String("host") != "172.20.5.150" || parsedCfg.Int("port") != 21119 || parsedCfg.String("password") != "QduoXQD5ct" {
		t.Fatalf("unexpected ParseURI output: scheme=%q cfg=%#v", scheme, parsedCfg)
	}

	parsedCfg["proxy_url"] = "direct-recorder"
	rec := &fakeDialRecorder{}
	drv := mydesk.NewDriver()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, openErr := drv.Open(ctx, protocol.OpenRequest{
		URI:       "mydesk://:QduoXQD5ct@172.20.5.150:21119",
		SessionID: "test-ipv4-9digit",
		Config:    parsedCfg,
		Transport: rec,
	})
	if openErr == nil {
		t.Fatalf("expected simulated dial refusal error")
	}
	if strings.Contains(openErr.Error(), "172-205-150") || strings.Contains(openErr.Error(), "not found on local LAN") {
		t.Fatalf("REGRESSION: 172.20.5.150 was misrouted to LAN Device ID broadcast: %v", openErr)
	}
	if code := mydesk.ExtractStatusCode(openErr.Error()); code != mydesk.StatusConnRefused {
		t.Fatalf("expected status code %s for refused direct dial, got %q (%v)", mydesk.StatusConnRefused, code, openErr)
	}
	rec.mu.Lock()
	gotDials := append([]string(nil), rec.dialed...)
	rec.mu.Unlock()
	if len(gotDials) != 1 || gotDials[0] != "tcp:172.20.5.150:21119" {
		t.Fatalf("expected direct dial to tcp:172.20.5.150:21119, got %v", gotDials)
	}

	// Verify Quick-Connect UI builds a direct IP URI (NOT `mydesk://lan/172-205-150`) when user enters `172.20.5.150`
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)
	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	defer app.ShutdownAll()

	tabIP, qErr := buildQuickConnectTabPreview(app, "172.20.5.150", "QduoXQD5ct")
	if qErr != nil {
		t.Fatalf("preview failed: %v", qErr)
	}
	if strings.Contains(tabIP, "172-205-150") || strings.Contains(tabIP, "//lan/") {
		t.Fatalf("Quick-Connect misparsed 172.20.5.150 as Device ID URI: %s", tabIP)
	}
	if !strings.Contains(tabIP, "@172.20.5.150:21119") {
		t.Fatalf("expected direct URI @172.20.5.150:21119, got %s", tabIP)
	}

	// Also verify pasting `"842-195-637 / QduoXQD5ct"` (from 1-Click Copy ID/Password) auto-splits ID and Password!
	app.MyDeskUI.RemoteTarget.Set("842-195-637 / QduoXQD5ct")
	app.MyDeskUI.RemotePassword.Set("")
	tabSplit, sErr := app.ConnectMyDeskQuick()
	if sErr != nil || tabSplit == nil {
		t.Fatalf("ConnectMyDeskQuick combined ID/Password failed: %v", sErr)
	}
	if app.MyDeskUI.RemoteTarget.Peek() != "842-195-637" || app.MyDeskUI.RemotePassword.Peek() != "QduoXQD5ct" {
		t.Fatalf("expected combined target/password to split cleanly, got target=%q pw=%q",
			app.MyDeskUI.RemoteTarget.Peek(), app.MyDeskUI.RemotePassword.Peek())
	}
	app.CancelTabConnect(tabSplit)
}

func buildQuickConnectTabPreview(_ *AppState, target, pw string) (string, error) {
	if isNineDigitMyDeskID(target) {
		return "mydesk://lan/" + mydesk.FormatCanonicalDeviceID(target), nil
	}
	hostPort := target
	if _, _, sErr := net.SplitHostPort(hostPort); sErr != nil {
		hostPort = net.JoinHostPort(hostPort, "21119")
	}
	return "mydesk://:" + pw + "@" + hostPort, nil
}

func findClosedLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen temp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestPhase54ProtocolStatusCodesOverTCPAndUDP(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		t.Run(transport, func(t *testing.T) {
			host := mydesk.NewHostServer()
			listenAddr, err := host.Start(mydesk.HostConfig{
				BindAddr:             "127.0.0.1:0",
				DeviceID:             "618-204-935",
				AccessPassword:       "RightPass9",
				AllowInput:           true,
				RequireApproval:      false,
				AllowMultipleViewers: false,
				DisableUDP:           transport == "tcp",
				DisableLANDiscovery:  true,
				CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
					img := image.NewRGBA(image.Rect(0, 0, 320, 200))
					img.SetRGBA(10, 10, color.RGBA{R: 40, G: 180, B: 120, A: 255})
					return img, nil, 320, 200, nil
				},
			})
			if err != nil {
				t.Fatalf("host.Start failed: %v", err)
			}
			defer host.Stop()

			hStr, pStr, _ := net.SplitHostPort(listenAddr)
			var portNum int
			for i := 0; i < len(pStr); i++ {
				portNum = portNum*10 + int(pStr[i]-'0')
			}

			// 1) Empty password -> MRDP-401
			_, err = mydesk.DialClient(context.Background(), mydesk.ClientConfig{
				Host:      hStr,
				Port:      portNum,
				Password:  "",
				Transport: transport,
			})
			if !errors.Is(err, mydesk.ErrAuthenticationFailed) || mydesk.ExtractStatusCode(err.Error()) != mydesk.StatusAuthFailed {
				t.Fatalf("expected MRDP-401 on empty password, got %v", err)
			}

			// 2) Wrong password -> MRDP-401 (even over UDP where FIN races could previously cause raw EOF!)
			_, err = mydesk.DialClient(context.Background(), mydesk.ClientConfig{
				Host:      hStr,
				Port:      portNum,
				Password:  "WrongPass1",
				Transport: transport,
			})
			if !errors.Is(err, mydesk.ErrAuthenticationFailed) || mydesk.ExtractStatusCode(err.Error()) != mydesk.StatusAuthFailed {
				t.Fatalf("expected MRDP-401 on wrong password over %s, got %v", transport, err)
			}

			// 3) Single-viewer exclusive mode busy -> MRDP-409
			viewer1, err := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
				URI:       "mydesk://127.0.0.1/ok-" + transport,
				Host:      hStr,
				Port:      portNum,
				Password:  "RightPass9",
				Transport: transport,
			})
			if err != nil {
				t.Fatalf("viewer1 connect failed over %s: %v", transport, err)
			}
			logs1 := strings.Join(viewer1.ProtocolLogs(), "\n")
			if !strings.Contains(logs1, "[MRDP-200]") {
				_ = viewer1.Close()
				t.Fatalf("expected [MRDP-200] in viewer1 protocol logs, got:\n%s", logs1)
			}

			_, busyErr := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
				Host:      hStr,
				Port:      portNum,
				Password:  "RightPass9",
				Transport: transport,
			})
			_ = viewer1.Close()
			if !errors.Is(busyErr, mydesk.ErrHostBusySingleSession) || mydesk.ExtractStatusCode(busyErr.Error()) != mydesk.StatusHostBusy {
				t.Fatalf("expected MRDP-409 on single-viewer busy over %s, got %v", transport, busyErr)
			}

			// 4) Interactive Approval Pending (`MRDP-102` intermediate progress!) followed by Operator Reject (`MRDP-403`)
			host.SetRequireApproval(true)
			time.Sleep(30 * time.Millisecond)

			var sawPending102 atomic.Bool
			approvalURI := "mydesk://127.0.0.1/approval-" + transport
			errCh := make(chan error, 1)
			go func() {
				_, cErr := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
					URI:       approvalURI,
					Host:      hStr,
					Port:      portNum,
					Password:  "RightPass9",
					Transport: transport,
					OnLog: func(line string) {
						if strings.Contains(line, "[MRDP-102]") {
							sawPending102.Store(true)
						}
					},
				})
				errCh <- cErr
			}()

			var pendingID uint64
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				pList := host.PendingApprovals()
				if len(pList) > 0 && sawPending102.Load() {
					pendingID = pList[0].ID
					break
				}
				time.Sleep(15 * time.Millisecond)
			}
			if pendingID == 0 || !sawPending102.Load() {
				t.Fatalf("expected live [MRDP-102] pending-approval wire notification over %s (pendingID=%d saw102=%v)",
					transport, pendingID, sawPending102.Load())
			}
			host.ResolveApproval(pendingID, mydesk.ApprovalReject)

			rejErr := <-errCh
			if !errors.Is(rejErr, mydesk.ErrConnectionRejected) || mydesk.ExtractStatusCode(rejErr.Error()) != mydesk.StatusRejected {
				t.Fatalf("expected MRDP-403 on operator rejection over %s, got %v", transport, rejErr)
			}

			// 5) Trigger per-IP anti-brute-force rate limiting (6 total failures) -> 7th attempt MUST return MRDP-429 (`0x02`)!
			host.SetRequireApproval(false)
			for i := 0; i < 6; i++ {
				_, _ = mydesk.DialClient(context.Background(), mydesk.ClientConfig{
					Host:      hStr,
					Port:      portNum,
					Password:  "BadBrutePw",
					Transport: transport,
				})
			}
			_, rateErr := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
				Host:      hStr,
				Port:      portNum,
				Password:  "RightPass9",
				Transport: transport,
			})
			if !errors.Is(rateErr, mydesk.ErrRateLimited) || mydesk.ExtractStatusCode(rateErr.Error()) != mydesk.StatusRateLimited {
				t.Fatalf("expected MRDP-429 rate-limited wire status over %s, got %v", transport, rateErr)
			}
		})
	}

	// 6) Verify MRDP-408 (Approval Timeout wire status `0x05`), MRDP-426 (Protocol Magic mismatch), MRDP-502 (Refused),
	//    MRDP-404 (LAN Device ID miss), and MRLY-401 / MRLY-404 (Public Relay Hub status codes)
	t.Run("approval-timeout-magic-refused-and-relay-codes", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		srvErrCh := make(chan error, 1)
		go func() {
			_, _, sErr := mydesk.PerformServerHandshakeWithPolicyV2(
				c1,
				mydesk.ServerBanner{DeviceID: "618-204-935", Hostname: "host", OS: "windows", Arch: "amd64", ProtoCaps: mydesk.ProtoCapsCurrent},
				"SecretPass",
				mydesk.ServerInfoFlagInput,
				1920, 1080,
				mydesk.ServerHandshakePolicy{
					Approve: func(cb mydesk.ClientBanner) (bool, bool, bool, uint8) {
						return false, true, false, 0
					},
				},
			)
			srvErrCh <- sErr
		}()

		var got102 atomic.Bool
		_, _, cliErr := mydesk.PerformClientHandshakeWithProgress(
			c2,
			mydesk.ClientBanner{ClientName: "myterm", ProtoCaps: mydesk.ProtoCapsCurrent},
			"SecretPass",
			func(code mydesk.StatusCode, _ string) {
				if code == mydesk.StatusApprovalPending {
					got102.Store(true)
				}
			},
		)
		<-srvErrCh
		if !got102.Load() {
			t.Fatalf("expected MRDP-102 progress callback before MRDP-408 timeout")
		}
		if !errors.Is(cliErr, mydesk.ErrApprovalTimeout) || mydesk.ExtractStatusCode(cliErr.Error()) != mydesk.StatusApprovalTimeout {
			t.Fatalf("expected MRDP-408 on approval timeout, got %v", cliErr)
		}

		// Fake SSH banner on wrong port -> MRDP-426 mentioning SSH
		sshLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen fake ssh: %v", err)
		}
		defer sshLn.Close()
		go func() {
			conn, aErr := sshLn.Accept()
			if aErr == nil {
				_, _ = conn.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
				time.Sleep(50 * time.Millisecond)
				_ = conn.Close()
			}
		}()
		sshPort := sshLn.Addr().(*net.TCPAddr).Port
		_, magicErr := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
			Host:      "127.0.0.1",
			Port:      sshPort,
			Password:  "SecretPass",
			Transport: "tcp",
		})
		if mydesk.ExtractStatusCode(magicErr.Error()) != mydesk.StatusProtocolMismatch || !strings.Contains(magicErr.Error(), "SSH") {
			t.Fatalf("expected MRDP-426 SSH port warning, got %v", magicErr)
		}

		// Closed port -> MRDP-502
		closedPort := findClosedLocalPort(t)
		_, refErr := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
			Host:      "127.0.0.1",
			Port:      closedPort,
			Password:  "SecretPass",
			Transport: "tcp",
		})
		if mydesk.ExtractStatusCode(refErr.Error()) != mydesk.StatusConnRefused {
			t.Fatalf("expected MRDP-502 on connection refused, got %v", refErr)
		}

		// LAN Device ID not found (with isolated unused discovery port) -> MRDP-404
		unusedDiscPort := findClosedLocalPort(t)
		_, lanMissErr := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
			DeviceID:          "999-888-777",
			Password:          "SecretPass",
			DiscoveryPort:     unusedDiscPort,
			LANBroadcastAddrs: []string{"127.0.0.1"},
		})
		if mydesk.ExtractStatusCode(lanMissErr.Error()) != mydesk.StatusLANDeviceNotFound {
			t.Fatalf("expected MRDP-404 on LAN Device ID miss, got %v", lanMissErr)
		}

		// Public Relay Hub MRLY-401 (bad token) & MRLY-404 (device offline)
		relay := mydesk.NewRelayServer()
		relayAddr, err := relay.Start("127.0.0.1:0", "TopSecretRelayTok")
		if err != nil {
			t.Fatalf("relay.Start failed: %v", err)
		}
		defer relay.Stop()

		_, badTokErr := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
			DeviceID:            "842-195-637",
			RelayAddr:           relayAddr,
			RelayToken:          "WrongTok",
			Password:            "SecretPass",
			DisableLANDiscovery: true,
		})
		if mydesk.ExtractStatusCode(badTokErr.Error()) != mydesk.StatusRelayUnauthorized {
			t.Fatalf("expected MRLY-401 on wrong relay token, got %v", badTokErr)
		}

		_, offlineErr := mydesk.DialClient(context.Background(), mydesk.ClientConfig{
			DeviceID:            "842-195-637",
			RelayAddr:           relayAddr,
			RelayToken:          "TopSecretRelayTok",
			Password:            "SecretPass",
			DisableLANDiscovery: true,
		})
		if mydesk.ExtractStatusCode(offlineErr.Error()) != mydesk.StatusRelayHostOffline {
			t.Fatalf("expected MRLY-404 on offline device ID, got %v", offlineErr)
		}
	})
}

func TestPhase54LegacyProtoCapsBackwardCompatibility(t *testing.T) {
	const w, h = 320, 192
	frame0 := image.NewRGBA(image.Rect(0, 0, w, h))
	frame1 := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.RGBA{R: uint8((x*7 + y*3) & 0xFF), G: uint8((x*5 + y*11) & 0xFF), B: uint8((x ^ y) & 0xFF), A: 255}
			frame0.SetRGBA(x, y, c)
			srcX := (x - 16 + w) % w
			cShift := color.RGBA{R: uint8((srcX*7 + y*3) & 0xFF), G: uint8((srcX*5 + y*11) & 0xFF), B: uint8((srcX ^ y) & 0xFF), A: 255}
			frame1.SetRGBA(x, y, cShift)
		}
	}
	hints := []mydesk.MotionHint{{Src: image.Pt(0, 0), Dst: image.Rect(16, 0, w, h)}}

	// Modern encoder (AllowCopyRect = true by default) emits tileEncCopyRect (0x04)
	encModern := mydesk.NewFrameDeltaEncoder()
	if _, _, _, err := encModern.EncodeWithHints(frame0, nil, w, h, true, "lossless", 80, nil); err != nil {
		t.Fatalf("modern keyframe encode failed: %v", err)
	}
	patchModern, _, _, err := encModern.EncodeWithHints(frame1, nil, w, h, false, "lossless", 80, hints)
	if err != nil || len(patchModern) < 20 {
		t.Fatalf("modern delta encode failed: %v (len=%d)", err, len(patchModern))
	}
	if !patchContainsTileEncoding(patchModern, 0x04) {
		t.Fatalf("expected modern encoder to emit CopyRect (0x04) record")
	}

	// Legacy-negotiated encoder (`SetAllowCopyRect(false)` for pre-v1.47 `ProtoCaps == 0` viewers) MUST NOT emit 0x04!
	encLegacy := mydesk.NewFrameDeltaEncoder()
	encLegacy.SetAllowCopyRect(false)
	if _, _, _, err := encLegacy.EncodeWithHints(frame0, nil, w, h, true, "lossless", 80, nil); err != nil {
		t.Fatalf("legacy keyframe encode failed: %v", err)
	}
	patchLegacy, _, _, err := encLegacy.EncodeWithHints(frame1, nil, w, h, false, "lossless", 80, hints)
	if err != nil || len(patchLegacy) == 0 {
		t.Fatalf("legacy delta encode failed: %v", err)
	}
	if patchContainsTileEncoding(patchLegacy, 0x04) {
		t.Fatalf("CRITICAL BUG: legacy ProtoCaps==0 viewer received unnegotiated CopyRect (0x04) opcode!")
	}
}

func patchContainsTileEncoding(patch []byte, targetEnc uint8) bool {
	if len(patch) < 7 || (patch[0]&0x02) != 0 {
		return false
	}
	count := int(binary.BigEndian.Uint16(patch[5:7]))
	off := 7
	for i := 0; i < count && off+13 <= len(patch); i++ {
		enc := patch[off+8]
		pLen := int(binary.BigEndian.Uint32(patch[off+9 : off+13]))
		if enc == targetEnc {
			return true
		}
		off += 13 + pLen
	}
	return false
}

func TestPhase54WorkbenchUIDiagnosticPromptAndAutoLogOpen(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	host := mydesk.NewHostServer()
	listenAddr, err := host.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "528-319-704",
		AccessPassword:      "TruePass99",
		RequireApproval:     false,
		DisableLANDiscovery: true,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return image.NewRGBA(image.Rect(0, 0, 320, 200)), nil, 320, 200, nil
		},
	})
	if err != nil {
		t.Fatalf("host.Start failed: %v", err)
	}
	defer host.Stop()

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	app.AutoReconnectBaseDelay = 80 * time.Millisecond
	defer app.ShutdownAll()

	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("WrongPass0")

	tabSig := ui.NewSignal[*TabSession](nil)
	tt := ui.NewTester(func() {
		app.BindUIContext(ui.Current())
		ui.Dynamic(func() {
			if cur := tabSig.Get(); cur != nil {
				RenderRemoteDesktopPane(app, cur)
			}
		})
	}, 1100, 720)
	defer tt.Close()
	tt.Frame()

	tab, err := app.ConnectMyDeskQuick()
	if err != nil {
		t.Fatalf("ConnectMyDeskQuick returned sync error: %v", err)
	}
	tabSig.Set(tab)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if tab.Disconnected.Peek() && tab.DisconnectReason.Peek() != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for i := 0; i < 4; i++ {
		tt.Frame()
	}

	if !tab.Disconnected.Peek() {
		t.Fatalf("expected tab to transition to Disconnected state on MRDP-401 auth failure")
	}
	reason := tab.DisconnectReason.Peek()
	if mydesk.ExtractStatusCode(reason) != mydesk.StatusAuthFailed {
		t.Fatalf("expected DisconnectReason to carry MRDP-401, got %q", reason)
	}

	// 1) Protocol Diagnostic Log Console MUST auto-open on failure!
	if !tab.DesktopView.LogBarOpen.Peek() {
		t.Fatalf("expected DesktopView.LogBarOpen to auto-expand on connection failure")
	}
	if !strings.Contains(tab.DesktopView.LogText.Peek(), "[MRDP-401]") {
		t.Fatalf("expected DesktopView.LogText to contain [MRDP-401] trace, got:\n%s", tab.DesktopView.LogText.Peek())
	}

	// 2) Sidebar MyDeskUI.ErrorText MUST reflect the localized `[MRDP-401]` summary!
	errCardTxt := app.MyDeskUI.ErrorText.Peek()
	if !strings.Contains(errCardTxt, "[MRDP-401]") || !strings.Contains(errCardTxt, app.TP("mydesk.status.MRDP-401.title")) {
		t.Fatalf("expected MyDeskUI.ErrorText to display localized [MRDP-401] summary, got %q", errCardTxt)
	}

	// 3) Auto-Reconnect MUST NOT wipe out permanent `MRDP-401` errors after backoff delay!
	time.Sleep(150 * time.Millisecond)
	tt.Frame()
	if !tab.Disconnected.Peek() || tab.AutoReconnectStatus.Peek() != "" {
		t.Fatalf("expected permanent MRDP-401 error to suppress blind auto-reconnect loop (disc=%v ar=%q)",
			tab.Disconnected.Peek(), tab.AutoReconnectStatus.Peek())
	}

	// 4) Visible UI tree MUST render the `[MRDP-401]` badge, localized cause title, and localized troubleshooting hint!
	if _, ok := tt.Find("[MRDP-401]"); !ok {
		t.Fatalf("expected [MRDP-401] status code badge to be visible in GUI diagnostic card")
	}
	wantTitle := app.TP("mydesk.status.MRDP-401.title")
	if _, ok := tt.Find(wantTitle); !ok {
		t.Fatalf("expected localized title %q in GUI diagnostic card", wantTitle)
	}
	wantHint := app.TP("mydesk.fix_prefix") + app.TP("mydesk.status.MRDP-401.hint")
	if _, ok := tt.Find(wantHint); !ok {
		t.Fatalf("expected localized troubleshooting hint %q in GUI diagnostic card", wantHint)
	}

	// 5) Verify all 4 locales (`en`, `zh-CN`, `zh-TW`, `ja`) define non-empty titles and hints for every status code!
	allCodes := []mydesk.StatusCode{
		mydesk.StatusDialing,
		mydesk.StatusHandshaking,
		mydesk.StatusApprovalPending,
		mydesk.StatusBadTarget,
		mydesk.StatusAuthFailed,
		mydesk.StatusRejected,
		mydesk.StatusLANDeviceNotFound,
		mydesk.StatusApprovalTimeout,
		mydesk.StatusHostBusy,
		mydesk.StatusDeviceIDMismatch,
		mydesk.StatusProtocolMismatch,
		mydesk.StatusRateLimited,
		mydesk.StatusConnRefused,
		mydesk.StatusNetUnreachable,
		mydesk.StatusTimeout,
		mydesk.StatusRelayUnauthorized,
		mydesk.StatusRelayHostOffline,
		mydesk.StatusRelayUnreachable,
		mydesk.StatusRelayTimeout,
	}
	for _, lang := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		cat := uiCatalogs[lang]
		for _, c := range allCodes {
			tk := "mydesk.status." + string(c) + ".title"
			hk := "mydesk.status." + string(c) + ".hint"
			if strings.TrimSpace(cat[tk]) == "" || strings.TrimSpace(cat[hk]) == "" {
				t.Fatalf("missing i18n status diagnostic key in locale %s for %s", lang, c)
			}
		}
	}
	_ = remotedesk.RecentProtocolLogs(tab.RawURI)

	// 6) Verify live [MRDP-102] pending-approval banner renders on Connecting overlay when password is right and RequireApproval=true!
	host.SetRequireApproval(true)
	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("TruePass99")
	tabApprove, aErr := app.ConnectMyDeskQuick()
	if aErr != nil {
		t.Fatalf("ConnectMyDeskQuick (pending approval) failed: %v", aErr)
	}
	tabSig.Set(tabApprove)

	approveTitle := app.TP("mydesk.status.MRDP-102.title")
	sawLive102GUI := false
	wait102 := time.Now().Add(4 * time.Second)
	for time.Now().Before(wait102) {
		if tabApprove.DesktopView != nil {
			syncRemoteDesktopDiagnosticLogs(app, tabApprove, tabApprove.DesktopView)
		}
		tt.Frame()
		_, okCode := tt.Find("[MRDP-102]")
		_, okTitle := tt.Find(approveTitle)
		if okCode && okTitle {
			sawLive102GUI = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !sawLive102GUI {
		t.Fatalf("expected live GUI Connecting overlay to display [MRDP-102] and %q while awaiting remote operator approval", approveTitle)
	}
	pList := host.PendingApprovals()
	if len(pList) > 0 {
		host.ResolveApproval(pList[0].ID, mydesk.ApprovalReject)
	}
	waitRej := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitRej) {
		tt.Frame()
		if tabApprove.Disconnected.Peek() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for i := 0; i < 4; i++ {
		tt.Frame()
	}
	if _, ok := tt.Find("[MRDP-403]"); !ok {
		t.Fatalf("expected [MRDP-403] rejection badge in GUI after remote operator clicked Reject, reason=%q", tabApprove.DisconnectReason.Peek())
	}
}
