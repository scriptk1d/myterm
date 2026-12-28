package workbench

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"myterm/pkg/autostart"
	"myterm/pkg/protocol"
	"myterm/pkg/relay"
	"myterm/pkg/vault"
)

func TestPhase75ThreeRetryCapAndCrossPlatformAutostart(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	app.SetLanguage("zh-CN")
	app.AutoReconnectBaseDelay = 40 * time.Millisecond

	// =========================================================================
	// 1. Protocol Disconnect Auto-Retry Cap: Retry 3 times -> Stop & Wait for Manual Retry!
	// =========================================================================
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	targetAddr := ln1.Addr().String()
	var activeServerConn atomic.Value
	go func() {
		c, aErr := ln1.Accept()
		if aErr == nil && c != nil {
			activeServerConn.Store(c)
		}
	}()

	tab := app.OpenProtocolSessionAsync("TCP Sensor", "tcp://"+targetAddr, "#38bdf8", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 3*time.Second, "initial TCP protocol connected", func() bool {
		return !tab.Connecting.Peek() && !tab.Disconnected.Peek() && tab.Session() != nil
	})

	// Shut down the TCP server completely so all reconnect attempts fail, then drop the active connection!
	_ = ln1.Close()
	if c, ok := activeServerConn.Load().(net.Conn); ok && c != nil {
		_ = c.Close()
	}

	exhaustedMsg := fmt.Sprintf(app.TP("session.auto_reconn_exhausted_fmt"), MaxAutoReconnectAttempts)
	waitUntilCondition(t, tt, 4*time.Second, "3 automatic retries exhausted and stopped", func() bool {
		return tab.Disconnected.Peek() &&
			!tab.Connecting.Peek() &&
			tab.AutoReconnectAttempts() == MaxAutoReconnectAttempts &&
			tab.AutoReconnectStatus.Peek() == exhaustedMsg
	})

	// Wait an extra 320ms (8x AutoReconnectBaseDelay) to prove it NEVER schedules a 4th automatic retry!
	deadline := time.Now().Add(320 * time.Millisecond)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if tab.AutoReconnectAttempts() != MaxAutoReconnectAttempts || tab.Connecting.Peek() {
			t.Fatalf("regression: tab kept auto-retrying beyond 3 attempts (attempts=%d connecting=%v)", tab.AutoReconnectAttempts(), tab.Connecting.Peek())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Bring a replacement server back up on the same address and click manual [Reconnect] -> must reset counter & connect!
	ln2, err := net.Listen("tcp", targetAddr)
	if err == nil {
		defer ln2.Close()
		go func() {
			for {
				c, aErr := ln2.Accept()
				if aErr != nil {
					return
				}
				defer c.Close()
			}
		}()

		app.ActiveTabID.Set(tab.ID)
		tt.Advance(35 * time.Millisecond)
		if err := tt.Click(app.T("session.reconnect_btn")); err != nil {
			t.Fatalf("click manual Reconnect button failed: %v", err)
		}
		waitUntilCondition(t, tt, 3*time.Second, "manual reconnect succeeded after 3-retry stop", func() bool {
			return !tab.Disconnected.Peek() && !tab.Connecting.Peek() && tab.Session() != nil && tab.AutoReconnectAttempts() == 0
		})
	}

	// =========================================================================
	// 2. Cross-Protocol Stream Bridge (`pkg/relay.Pipe`) also stops after 3 failed retries
	// =========================================================================
	brLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	brAddr := brLn.Addr().String()
	var brSrvConn atomic.Value
	go func() {
		if c, aErr := brLn.Accept(); aErr == nil {
			brSrvConn.Store(c)
		}
	}()

	reg := protocol.NewDefaultRegistry()
	rMgr := relay.NewManager(reg, nil, nil)
	defer rMgr.StopAll()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	pipe, err := rMgr.AddAndStart(ctx, relay.PipeConfig{
		Name:           "Bounded-Retry Pipe",
		Left:           relay.EndpointSpec{URI: "udp-listen://127.0.0.1:0"},
		Right:          relay.EndpointSpec{URI: "tcp://" + brAddr},
		Direction:      relay.DirBidirectional,
		AutoReconnect:  true,
		ReconnectDelay: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start relay pipe: %v", err)
	}
	_ = brLn.Close()
	if c, ok := brSrvConn.Load().(net.Conn); ok && c != nil {
		_ = c.Close()
	}
	waitUntilCondition(t, tt, 3*time.Second, "relay pipe stops after 3 failed reconnect attempts", func() bool {
		sn := pipe.Snapshot()
		return sn.State == relay.StateError && strings.Contains(sn.LastError, "stopped after 3 attempts")
	})

	// =========================================================================
	// 3. Cross-Platform Launch-at-Login (Autostart) Toggle in Settings -> General
	// =========================================================================
	app.Settings.ActiveTab.Set("general")
	app.Settings.DialogOpen.Set(true)
	tt.Advance(45 * time.Millisecond)

	if err := tt.Click(app.T("settings.launch_at_login")); err != nil {
		t.Fatalf("click settings.launch_at_login toggle failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)

	if !app.Settings.LaunchAtLogin.Peek() {
		t.Fatal("expected LaunchAtLogin == true after toggling on")
	}
	if on, err := autostart.IsEnabledWithConfig(app.AutostartConfig()); err != nil || !on {
		t.Fatalf("expected OS autostart entry registered in isolated AutostartBaseDir, got on=%v err=%v", on, err)
	}

	// Verify preference persisted in Vault
	loadedVault, _, err := vault.Load(app.VaultPath, "")
	if err != nil || loadedVault.Settings == nil || loadedVault.Settings.LaunchAtLogin == nil || !*loadedVault.Settings.LaunchAtLogin {
		t.Fatalf("expected LaunchAtLogin=true persisted in vault.json, got err=%v settings=%+v", err, loadedVault.Settings)
	}

	// Toggle off -> unregisters OS autostart entry cleanly
	if err := tt.Click(app.T("settings.launch_at_login")); err != nil {
		t.Fatalf("click settings.launch_at_login toggle off failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if app.Settings.LaunchAtLogin.Peek() {
		t.Fatal("expected LaunchAtLogin == false after toggling off")
	}
	if on, _ := autostart.IsEnabledWithConfig(app.AutostartConfig()); on {
		t.Fatal("expected OS autostart entry removed after toggling off")
	}

	for _, lang := range []string{"zh-CN", "zh-TW", "en", "ja"} {
		app.SetLanguage(lang)
		tt.Advance(30 * time.Millisecond)
		assertZeroRawCatalogKeysOnScreen(t, tt, "Phase 75 Three-Retry Cap & Autostart ("+lang+")")
	}
}
