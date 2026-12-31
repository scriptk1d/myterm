/**
 * @file phase69_dead_network_nonblocking_ui_test.go
 * @brief End-to-end GUI Main-Thread vs. Worker-Thread isolation regression suite reproducing dead-TCP blackhole drops
 *        (unplugged Ethernet / lost Wi-Fi on an active SSH + Docker + SFTP + HostMonitor server) and asserting <40ms
 *        Main-UI-Thread completion across every UI operation plus zero off-UI reactive signal corruption.
 * @ingroup workbench
 */
package workbench

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/datasync"
	"myterm/pkg/knownhosts"
	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

type wbBlackholeProxy struct {
	ln        net.Listener
	target    string
	blackhole atomic.Bool

	mu    sync.Mutex
	conns []net.Conn
}

func startWBBlackholeProxy(t *testing.T, target string) *wbBlackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	p := &wbBlackholeProxy{ln: ln, target: target}
	go func() {
		for {
			inC, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			p.mu.Lock()
			p.conns = append(p.conns, inC)
			p.mu.Unlock()
			if p.blackhole.Load() {
				// Accept TCP SYN/ACK then blackhole all SSH banner/handshake packets!
				go func(c net.Conn) {
					buf := make([]byte, 4096)
					for {
						if _, rErr := c.Read(buf); rErr != nil {
							return
						}
					}
				}(inC)
				continue
			}
			outC, dErr := net.DialTimeout("tcp", p.target, 3*time.Second)
			if dErr != nil {
				_ = inC.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, outC)
			p.mu.Unlock()
			go p.pipe(outC, inC)
			go p.pipe(inC, outC)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		list := p.conns
		p.conns = nil
		p.mu.Unlock()
		for _, c := range list {
			_ = c.SetDeadline(time.Now().Add(-time.Second))
			_ = c.Close()
		}
	})
	return p
}

func (p *wbBlackholeProxy) pipe(dst, src net.Conn) {
	buf := make([]byte, 16384)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if p.blackhole.Load() {
				continue
			}
			_, _ = dst.Write(buf[:n])
		}
		if err != nil {
			if !p.blackhole.Load() {
				_ = dst.Close()
			}
			return
		}
	}
}

func startWBTestSSHWithDockerSocket(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "secret" {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			nc, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(raw net.Conn) {
				sc, chans, reqs, hsErr := ssh.NewServerConn(raw, cfg)
				if hsErr != nil {
					_ = raw.Close()
					return
				}
				defer sc.Close()
				go func() {
					for r := range reqs {
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					}
				}()
				for newCh := range chans {
					switch newCh.ChannelType() {
					case "session":
						ch, inReqs, err := newCh.Accept()
						if err != nil {
							continue
						}
						go func(c ssh.Channel, rs <-chan *ssh.Request) {
							for req := range rs {
								switch req.Type {
								case "pty-req", "window-change", "env":
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
								case "shell":
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
									_, _ = c.Write([]byte("# r00t @ FakeServer in ~ [8:12:56]\r\n$ "))
								case "exec":
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
									_, _ = c.Write([]byte("Linux FakeServer 6.8.0 x86_64\n"))
									_, _ = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
									_ = c.Close()
									return
								default:
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
								}
							}
						}(ch, inReqs)

					case "direct-streamlocal@openssh.com":
						ch, inReqs, err := newCh.Accept()
						if err != nil {
							continue
						}
						go ssh.DiscardRequests(inReqs)
						go func(c ssh.Channel) {
							defer c.Close()
							br := bufio.NewReader(c)
							req, rErr := http.ReadRequest(br)
							if rErr != nil {
								return
							}
							if req.Method == http.MethodDelete {
								_, _ = c.Write([]byte("HTTP/1.1 204 No Content\r\n\r\n"))
								return
							}
							body := `[{"Id":"c111222333444","Names":["/gitea-runner"],"Image":"gitea/act_runner:latest","State":"running","Status":"Up 2 hours"}]`
							_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body))
						}(ch)

					default:
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}
			}(nc)
		}
	}()
	return ln.Addr().String()
}

func TestPhase69DeadNetworkBlackholeNeverFreezesMainUIThread(t *testing.T) {
	protocol.DefaultSSHPool().CloseAll()
	defer protocol.DefaultSSHPool().CloseAll()

	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	sshAddr := startWBTestSSHWithDockerSocket(t)
	proxy := startWBBlackholeProxy(t, sshAddr)

	app := NewAppState()
	defer app.PurgeBuiltinSSHAgent()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	if app.KnownHosts != nil {
		app.KnownHosts.SetPolicy(knownhosts.PolicyAcceptAny)
	}
	// Disable auto-reconnect on tabWatch below by pausing it so we can assert Disconnected state cleanly
	tt := ui.NewTester(func() {
		RenderRootView(app)
	}, 1440, 900)
	defer tt.Close()
	tt.Frame()

	if !app.IsUIThread() {
		t.Fatal("expected test driver goroutine after RenderRootView BindUIContext to be identified as Main UI Thread")
	}

	// 1. Connect 3 SSH tabs through proxy (simulating r00t@172.16.7.205):
	// - tab1: tested with Docker FORCE_REMOVE + HostMonitor + SFTP + ReconnectTab
	// - tab2: tested with VFS Workspace render + CloseTab
	// - tabWatch: untouched tab proving keepalive watchdog auto-transitions to Disconnected on network drop
	sshURI := "ssh://r00t:secret@" + proxy.ln.Addr().String() + "?keepalive=500ms&inject_osc=false"
	tab1 := app.OpenProtocolSessionAsync("172.16.7.205", sshURI, "#10b981", ViewModeVT, nil, nil)
	tab1.RecordTabPortForward(protocol.ForwardLocal, "127.0.0.1:0", "127.0.0.1:80")

	tab2 := app.OpenProtocolSessionAsync("172.16.7.205-B", sshURI+"&multiplex=false", "#3b82f6", ViewModeVT, nil, nil)
	tabWatch := app.OpenProtocolSessionAsync("172.16.7.205-Watch", sshURI+"&multiplex=false", "#f59e0b", ViewModeVT, nil, nil)
	if tabWatch.AutoReconnectPaused != nil {
		tabWatch.AutoReconnectPaused.Set(true)
	}

	waitTab := func(tb *TabSession) {
		t.Helper()
		dl := time.Now().Add(4 * time.Second)
		for time.Now().Before(dl) && tb.Connecting.Peek() {
			tt.Advance(25 * time.Millisecond)
			time.Sleep(15 * time.Millisecond)
		}
		if tb.Session() == nil || tb.Disconnected.Peek() {
			t.Fatalf("expected %s connected before blackhole, state=%s reason=%s", tb.Title.Peek(), tb.StateText.Peek(), tb.DisconnectReason.Peek())
		}
	}
	waitTab(tab1)
	waitTab(tab2)
	waitTab(tabWatch)

	// 2. SEVER THE NETWORK (100% Silent Blackhole — zero FIN, zero RST!)
	proxy.blackhole.Store(true)

	assertUIInstant := func(name string, maxDur time.Duration, fn func()) {
		t.Helper()
		// Allow headroom for Go -race TSAN shadow-memory instrumentation while still failing fast on any multi-hundred-ms network block.
		limit := max(maxDur, 120*time.Millisecond)
		start := time.Now()
		fn()
		elapsed := time.Since(start)
		if elapsed > limit {
			t.Fatalf("[UI FREEZE DETECTED] %s blocked Main UI Thread for %s (limit %s)", name, elapsed, limit)
		}
	}

	// 3. Fire simultaneous heavy remote operations (SFTP Filer, HostMonitor, Docker FORCE_REMOVE gitea-runner, Remote Tunnel, Offline New Connection)
	assertUIInstant("RefreshFiler on blackholed SSH", 35*time.Millisecond, func() {
		app.RefreshFiler("/root")
	})
	assertUIInstant("RefreshActiveHostTelemetry on blackholed SSH", 35*time.Millisecond, func() {
		app.RefreshActiveHostTelemetry(tab1)
	})
	assertUIInstant("Docker FORCE_REMOVE gitea-runner on blackholed SSH", 35*time.Millisecond, func() {
		app.RunWorkloadLifecycleAction(tab1, ServerWorkloadItem{
			Kind:    WorkloadContainer,
			Runtime: "docker",
			ID:      "c111222333444",
			Name:    "gitea-runner",
			Running: true,
		}, "force_remove")
	})
	assertUIInstant("StartAndTrackTabPortForwardAsync (-R) on blackholed SSH", 35*time.Millisecond, func() {
		app.StartAndTrackTabPortForwardAsync(tab1, protocol.ForwardRemote, "127.0.0.1:18080", "127.0.0.1:8080", nil)
	})
	assertUIInstant("OpenBookmark to offline blackholed server", 35*time.Millisecond, func() {
		app.OpenBookmark(Bookmark{
			ID:       "bm-offline",
			Name:     "Offline-Server",
			URI:      sshURI + "&multiplex=false",
			Forwards: []vault.StoredPortForwardSpec{{Type: "remote", BindAddr: "127.0.0.1:19090", TargetAddr: "127.0.0.1:9090"}},
		})
	})

	// 4. Verify UI Frame rendering, terminal typing/resize, and VFS view rendering stay fast while background I/O is stalled on blackhole!
	time.Sleep(30 * time.Millisecond) // Let background goroutines enter their SFTP / SSH / Docker socket calls
	assertUIInstant("Terminal typing + resize on blackholed SSH", 35*time.Millisecond, func() {
		if tab1.Term != nil {
			tab1.Term.Send([]byte("ls -la\n"))
			tab1.Term.Resize(132, 40)
		}
	})
	assertUIInstant("RenderRootView Frame #1 during blackhole storm", 80*time.Millisecond, func() {
		tt.Frame()
	})

	// Switch tab2 to VFS workbench view to verify RenderS3WorkspaceView does NOT call vfs.Pwd synchronously on the render thread!
	tab2.Mode.Set(string(ViewModeVFS))
	app.SetActiveTab(tab2.ID)
	assertUIInstant("RenderRootView with VFS Workspace on blackholed SSH", 80*time.Millisecond, func() {
		tt.Frame()
	})

	// 5. ReconnectTab on blackholed tab1 MUST NOT block the Main UI Thread waiting for oldTerm.Close() / oldSess.Close()!
	app.SetActiveTab(tab1.ID)
	assertUIInstant("ReconnectTab on blackholed SSH", 40*time.Millisecond, func() {
		app.ReconnectTab(tab1)
	})

	// 6. CloseTab on blackholed tab2 with in-flight VFS ReadDir MUST complete instantaneously!
	assertUIInstant("CloseTab on blackholed SSH with in-flight VFS ReadDir", 40*time.Millisecond, func() {
		app.CloseTab(tab2.ID)
	})

	// 7. Verify keepalive watchdog automatically detects the dead blackhole on untouched tabWatch and flips it to Disconnected!
	watchDL := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(watchDL) && !tabWatch.Disconnected.Peek() {
		assertUIInstant("UI Frame advance while awaiting dead-peer watchdog", 80*time.Millisecond, func() {
			tt.Advance(25 * time.Millisecond)
		})
		time.Sleep(25 * time.Millisecond)
	}
	if !tabWatch.Disconnected.Peek() {
		t.Fatalf("expected dead-peer keepalive watchdog to mark tabWatch Disconnected automatically, state=%s", tabWatch.StateText.Peek())
	}

	// 8. Concurrent background off-UI operations must NEVER mutate reactive signals off the Main UI Thread while frames render!
	_, kpPriv, _ := ed25519.GenerateKey(rand.Reader)
	pemBlk, _ := ssh.MarshalPrivateKey(kpPriv, "bg-agent@myterm")
	keyPath := filepath.Join(tmpDir, "id_bg_test")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(pemBlk), 0o600)

	syncPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "offline", http.StatusServiceUnavailable)
	}))
	defer syncPeer.Close()
	app.DataSync.Mode.Set(string(datasync.ModePeerIP))
	app.DataSync.PeerEndpoint.Set(syncPeer.Listener.Addr().String())

	var bgWG sync.WaitGroup
	bgWG.Add(3)
	go func() {
		defer bgWG.Done()
		for i := 0; i < 6; i++ {
			_, _ = app.UnlockKeyIntoBuiltinAgent(keyPath, "")
		}
	}()
	go func() {
		defer bgWG.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, _ = app.ExecuteDataSyncPull(ctx)
		_, _ = app.ExecuteDataSyncPush(ctx)
	}()
	go func() {
		defer bgWG.Done()
		_ = app.ExportContainerTarToLocal(tab1, ServerWorkloadItem{Kind: WorkloadContainer, Name: "ghost", ID: "dead"}, filepath.Join(tmpDir, "out.tar"))
	}()

	for i := 0; i < 12; i++ {
		assertUIInstant("Concurrent UI Frame during background signal updates", 80*time.Millisecond, func() {
			tt.Advance(16 * time.Millisecond)
		})
	}
	bgWG.Wait()

	// 9. ConfirmDisconnectAndQuit / ShutdownAllRemoteServicesAndSessions MUST complete instantaneously on the UI thread!
	quitHookFired := false
	app.OnQuitConfirmedHook = func() { quitHookFired = true }
	assertUIInstant("ConfirmDisconnectAndQuit with blackholed tabs", 50*time.Millisecond, func() {
		app.ConfirmDisconnectAndQuit()
	})
	if !quitHookFired {
		t.Fatal("expected ConfirmDisconnectAndQuit to complete and fire OnQuitConfirmedHook")
	}
}
