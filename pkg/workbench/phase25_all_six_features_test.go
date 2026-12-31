/**
 * @file phase25_all_six_features_test.go
 * @brief End-to-end integration tests verifying all 6 Phase 25 daily-driver workbench capabilities:
 *        (1) Multi-task SFTP transfer queue with breakpoint resume & external editor auto-upload,
 *        (2) SSH known_hosts TOFU & MITM host key mismatch security modal + trust & reconnect,
 *        (3) Exponential-backoff auto-reconnect with SSH -L port-forward tunnel self-healing,
 *        (4) Terminal Ctrl+Click smart remote File:Line:Col jump into built-in Code Editor,
 *        (5) Multi-tab & split-tree Workspace Profiles save/vault-reload/restore, and
 *        (6) Interactive Prompt & Boot Triggers (`Expect -> Send`) once-per-session execution.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/scriptk1d/nothing/ui"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/expectrule"
	"myterm/pkg/protocol"
	"myterm/pkg/xferqueue"
)

type rotatableTestSSHServer struct {
	mu          sync.Mutex
	ln          net.Listener
	addr        string
	signer      ssh.Signer
	rootDir     string
	activeConns []net.Conn
	closed      bool
}

func generateTestEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("new ssh signer: %v", err)
	}
	return signer
}

func startRotatableTestSSHServer(t *testing.T, rootDir string, signer ssh.Signer) *rotatableTestSSHServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh test server: %v", err)
	}
	srv := &rotatableTestSSHServer{
		ln:      ln,
		addr:    ln.Addr().String(),
		signer:  signer,
		rootDir: rootDir,
	}
	t.Cleanup(func() { srv.Close() })
	go srv.acceptLoop()
	return srv
}

func (s *rotatableTestSSHServer) SetSigner(signer ssh.Signer) {
	s.mu.Lock()
	s.signer = signer
	s.mu.Unlock()
}

func (s *rotatableTestSSHServer) DropActiveClients() {
	s.mu.Lock()
	conns := append([]net.Conn(nil), s.activeConns...)
	s.activeConns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *rotatableTestSSHServer) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	_ = s.ln.Close()
	conns := append([]net.Conn(nil), s.activeConns...)
	s.activeConns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *rotatableTestSSHServer) acceptLoop() {
	for {
		rawConn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = rawConn.Close()
			return
		}
		curSigner := s.signer
		s.activeConns = append(s.activeConns, rawConn)
		s.mu.Unlock()

		cfg := &ssh.ServerConfig{
			PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
				if string(pass) == "secret" {
					return nil, nil
				}
				return nil, fmt.Errorf("bad password")
			},
		}
		cfg.AddHostKey(curSigner)
		go s.serveConn(rawConn, cfg)
	}
}

func (s *rotatableTestSSHServer) serveConn(rawConn net.Conn, cfg *ssh.ServerConfig) {
	defer rawConn.Close()
	sshConn, chans, reqs, err := ssh.NewServerConn(rawConn, cfg)
	if err != nil {
		return
	}
	defer sshConn.Close()
	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		switch newCh.ChannelType() {
		case "session":
			ch, requests, cErr := newCh.Accept()
			if cErr != nil {
				continue
			}
			go s.handleSessionChannel(ch, requests)
		case "direct-tcpip":
			var payload struct {
				DestHost string
				DestPort uint32
				OrigHost string
				OrigPort uint32
			}
			if uErr := ssh.Unmarshal(newCh.ExtraData(), &payload); uErr != nil {
				_ = newCh.Reject(ssh.Prohibited, "bad payload")
				continue
			}
			targetAddr := net.JoinHostPort(payload.DestHost, strconv.Itoa(int(payload.DestPort)))
			dstConn, dErr := net.DialTimeout("tcp", targetAddr, 3*time.Second)
			if dErr != nil {
				_ = newCh.Reject(ssh.ConnectionFailed, dErr.Error())
				continue
			}
			ch, reqsCh, aErr := newCh.Accept()
			if aErr != nil {
				_ = dstConn.Close()
				continue
			}
			go ssh.DiscardRequests(reqsCh)
			go func() {
				defer ch.Close()
				defer dstConn.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(dstConn, ch); done <- struct{}{} }()
				go func() { _, _ = io.Copy(ch, dstConn); done <- struct{}{} }()
				<-done
			}()
		default:
			_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}

func (s *rotatableTestSSHServer) handleSessionChannel(ch ssh.Channel, requests <-chan *ssh.Request) {
	for req := range requests {
		switch req.Type {
		case "pty-req", "env", "window-change":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "shell":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			_, _ = ch.Write([]byte("Welcome to myterm SSH Test Host\r\napp@node:~$ "))
			go func() {
				defer ch.Close()
				buf := make([]byte, 1024)
				for {
					n, rErr := ch.Read(buf)
					if n > 0 {
						_, _ = ch.Write(buf[:n])
					}
					if rErr != nil {
						return
					}
				}
			}()
		case "subsystem":
			if len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
				srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(s.rootDir))
				if err != nil {
					_ = ch.Close()
					return
				}
				go func() {
					_ = srv.Serve()
					_ = ch.Close()
				}()
				return
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func waitUntilCondition(t *testing.T, tt *ui.Tester, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if tt != nil {
			tt.Advance(20 * time.Millisecond)
		}
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func newIsolatedTestApp(t *testing.T) (*AppState, *ui.Tester) {
	t.Helper()
	_ = terminal.Load()
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmpDir, "xdg"))
	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.AutostartBaseDir = filepath.Join(tmpDir, "autostart")
	app.SyncKnownHostsPathWithVault()
	tt := ui.NewTester(func() {
		RenderRootView(app)
	}, 1440, 880)
	var closeOnce sync.Once
	closeFn := func() {
		closeOnce.Do(func() {
			app.ShutdownAll()
			tt.Advance(20 * time.Millisecond)
			tt.Close()
		})
	}
	t.Cleanup(closeFn)
	return app, tt
}

func TestPhase25_1_TransferQueueRecursiveAndExternalEditorAutoSync(t *testing.T) {
	remoteRoot := t.TempDir()
	srv := startRotatableTestSSHServer(t, remoteRoot, generateTestEd25519Signer(t))
	app, tt := newIsolatedTestApp(t)
	app.Settings.ExternalEditorCmd.Set("none")

	uri := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	tab := app.OpenProtocolSessionAsync("Prod SFTP Node", uri, "#3b82f6", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "SSH session connected & Filer bound to remote VFS", func() bool {
		return !tab.Connecting.Peek() && !tab.Disconnected.Peek() && app.IsRemoteFiler()
	})
	app.FilerDir.Set(remoteRoot)

	// 1. Recursive Folder Upload via XferQueue
	localSrcDir := filepath.Join(t.TempDir(), "deploy_bundle")
	if err := os.MkdirAll(filepath.Join(localSrcDir, "conf"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localSrcDir, "conf", "app.toml"), []byte("port = 8080\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ids, err := app.EnqueueFilerUpload(localSrcDir)
	if err != nil || len(ids) != 1 {
		t.Fatalf("EnqueueFilerUpload error=%v ids=%v", err, ids)
	}
	waitUntilCondition(t, tt, 5*time.Second, "recursive folder upload completed", func() bool {
		for _, sp := range app.XferQueue.Snapshots() {
			if sp.ID == ids[0] && sp.State == xferqueue.StateCompleted {
				return true
			}
		}
		return false
	})
	gotRemote, err := os.ReadFile(filepath.Join(remoteRoot, "deploy_bundle", "conf", "app.toml"))
	if err != nil || string(gotRemote) != "port = 8080\n" {
		t.Fatalf("unexpected uploaded remote content: %q (err=%v)", string(gotRemote), err)
	}

	// 2. Breakpoint Resume Download (.mytermpart)
	fullPayload := []byte("0123456789-RESUMED-TAIL-PAYLOAD-OK")
	remoteArtifact := filepath.Join(remoteRoot, "firmware.bin")
	if err := os.WriteFile(remoteArtifact, fullPayload, 0644); err != nil {
		t.Fatal(err)
	}
	localSave := filepath.Join(t.TempDir(), "firmware.bin")
	if err := os.WriteFile(localSave+".mytermpart", fullPayload[:10], 0644); err != nil {
		t.Fatal(err)
	}
	dlIDs, err := app.EnqueueFilerDownload(remoteArtifact, localSave)
	if err != nil || len(dlIDs) != 1 {
		t.Fatalf("EnqueueFilerDownload error=%v ids=%v", err, dlIDs)
	}
	var resumedFrom int64
	waitUntilCondition(t, tt, 5*time.Second, "breakpoint resume download completed", func() bool {
		for _, sp := range app.XferQueue.Snapshots() {
			if sp.ID == dlIDs[0] && sp.State == xferqueue.StateCompleted {
				resumedFrom = sp.ResumedFrom
				return true
			}
		}
		return false
	})
	if resumedFrom != 10 {
		t.Fatalf("expected ResumedFrom=10, got %d", resumedFrom)
	}
	gotDL, err := os.ReadFile(localSave)
	if err != nil || !bytes.Equal(gotDL, fullPayload) {
		t.Fatalf("downloaded file mismatch: got %q, err=%v", string(gotDL), err)
	}

	// 3. External Local Editor Auto-Upload on Save
	remoteCfgPath := filepath.Join(remoteRoot, "nginx.conf")
	if err := os.WriteFile(remoteCfgPath, []byte("worker_processes 2;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	app.OpenTransferQueueDialog("tasks")
	tt.Advance(20 * time.Millisecond)
	localTemp, err := app.OpenRemoteFileInExternalEditor(FilerItem{
		Name: "nginx.conf",
		Path: remoteCfgPath,
	})
	if err != nil {
		t.Fatalf("OpenRemoteFileInExternalEditor failed: %v", err)
	}
	if err := os.WriteFile(localTemp, []byte("worker_processes 8;\n"), 0600); err != nil {
		t.Fatal(err)
	}
	waitUntilCondition(t, tt, 4*time.Second, "external editor save auto-uploaded to remote SFTP", func() bool {
		b, rErr := os.ReadFile(remoteCfgPath)
		return rErr == nil && string(b) == "worker_processes 8;\n"
	})
}

func TestPhase25_2_SSHHostKeyTOFUAndMITMFingerprintMismatchAlert(t *testing.T) {
	keyA := generateTestEd25519Signer(t)
	keyB := generateTestEd25519Signer(t)
	fpA := ssh.FingerprintSHA256(keyA.PublicKey())
	fpB := ssh.FingerprintSHA256(keyB.PublicKey())

	srv := startRotatableTestSSHServer(t, t.TempDir(), keyA)
	app, tt := newIsolatedTestApp(t)

	uri := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	tab := app.OpenProtocolSessionAsync("Bastion Host", uri, "#10b981", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "initial TOFU SSH connection", func() bool {
		return !tab.Connecting.Peek() && !tab.Disconnected.Peek()
	})

	entries, err := app.KnownHosts.List()
	if err != nil || len(entries) != 1 || entries[0].Fingerprint != fpA {
		t.Fatalf("expected 1 TOFU known_hosts entry with fp %s, got %+v (err=%v)", fpA, entries, err)
	}

	// Rotate server host key to Key B on the exact same IP:port and trigger reconnect!
	srv.SetSigner(keyB)
	app.ReconnectTab(tab)

	waitUntilCondition(t, tt, 5*time.Second, "MITM Host Key Changed Alert modal triggered", func() bool {
		return app.HostKeyUI.AlertOpen.Peek() && tab.Disconnected.Peek()
	})
	if gotExp := app.HostKeyUI.AlertExpectedFP.Peek(); gotExp != fpA {
		t.Fatalf("expected AlertExpectedFP=%s, got %s", fpA, gotExp)
	}
	if gotPres := app.HostKeyUI.AlertPresentedFP.Peek(); gotPres != fpB {
		t.Fatalf("expected AlertPresentedFP=%s, got %s", fpB, gotPres)
	}
	if !tab.AutoReconnectPaused.Peek() {
		t.Fatalf("expected auto-reconnect to pause automatically on MITM host key mismatch")
	}

	// User explicitly clicks "Trust New Key & Reconnect"
	tt.Advance(20 * time.Millisecond)
	app.OpenKnownHostsManager()
	tt.Advance(20 * time.Millisecond)
	app.HostKeyUI.ManagerOpen.Set(false)
	if err := app.TrustPendingHostKeyAndReconnect(); err != nil {
		t.Fatalf("TrustPendingHostKeyAndReconnect failed: %v", err)
	}
	waitUntilCondition(t, tt, 5*time.Second, "reconnected cleanly after trusting rotated host key", func() bool {
		return !app.HostKeyUI.AlertOpen.Peek() && !tab.Connecting.Peek() && !tab.Disconnected.Peek() && tab.Session() != nil
	})
}

func TestPhase25_3_ExponentialAutoReconnectAndPortForwardSelfHealing(t *testing.T) {
	// Start a local target TCP echo service to test SSH -L tunnel self-healing
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv := startRotatableTestSSHServer(t, t.TempDir(), generateTestEd25519Signer(t))
	app, tt := newIsolatedTestApp(t)
	app.AutoReconnectBaseDelay = 75 * time.Millisecond

	uri := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	tab := app.OpenProtocolSessionAsync("AutoHeal Node", uri, "#8b5cf6", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "SSH connected", func() bool {
		return !tab.Connecting.Peek() && !tab.Disconnected.Peek() && tab.Session() != nil
	})

	// Pick a free local port for SSH -L forwarding (with retry against concurrent ephemeral port reuse)
	var localBindAddr string
	for attempt := 0; attempt < 8; attempt++ {
		probeLn, pErr := net.Listen("tcp", "127.0.0.1:0")
		if pErr != nil {
			t.Fatal(pErr)
		}
		candAddr := probeLn.Addr().String()
		_ = probeLn.Close()
		if _, fErr := app.StartAndTrackTabPortForward(tab, protocol.ForwardLocal, candAddr, echoLn.Addr().String()); fErr == nil {
			localBindAddr = candAddr
			break
		} else if attempt == 7 {
			t.Fatalf("StartAndTrackTabPortForward failed: %v", fErr)
		}
	}

	// Forcibly drop active SSH client connections on the server to simulate an unexpected network outage!
	oldSess := tab.Session()
	srv.DropActiveClients()

	waitUntilCondition(t, tt, 6*time.Second, "automatic exponential-backoff reconnect & SSH -L tunnel self-healing", func() bool {
		cur := tab.Session()
		return cur != nil && cur != oldSess && !tab.Disconnected.Peek() && !tab.Connecting.Peek() && len(tab.ForwardsList.Peek()) == 1
	})

	// Verify the self-healed -L tunnel actually forwards traffic to echoLn!
	tunConn, err := net.DialTimeout("tcp", localBindAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial self-healed SSH -L tunnel failed: %v", err)
	}
	defer tunConn.Close()
	_ = tunConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := tunConn.Write([]byte("SELF_HEALED_OK")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 14)
	if _, err := io.ReadFull(tunConn, reply); err != nil || string(reply) != "SELF_HEALED_OK" {
		t.Fatalf("unexpected tunnel echo reply %q (err=%v)", string(reply), err)
	}
}

func TestPhase25_4_TerminalCtrlClickSmartLinkRemoteFileLineJump(t *testing.T) {
	remoteRoot := t.TempDir()
	confDir := filepath.Join(remoteRoot, "etc")
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatal(err)
	}
	confFile := filepath.Join(confDir, "service.yaml")
	lines := []string{
		"version: '3'",
		"services:",
		"  gateway:",
		"    image: envoy:v1.31",
		"    ports:",
		"      - 8443:8443",
	}
	if err := os.WriteFile(confFile, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srv := startRotatableTestSSHServer(t, remoteRoot, generateTestEd25519Signer(t))
	app, tt := newIsolatedTestApp(t)

	uri := fmt.Sprintf("ssh://ops:secret@%s?inject_osc=false", srv.addr)
	sshTab := app.OpenProtocolSessionAsync("Jump Target", uri, "#3b82f6", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 5*time.Second, "SSH connected", func() bool {
		return !sshTab.Connecting.Peek() && !sshTab.Disconnected.Peek() && sshTab.Session() != nil
	})
	sshTab.setWorkDir(remoteRoot)

	// Simulate Ctrl+Click on relative path `./etc/service.yaml:6:9` printed in compiler/log output!
	handled := app.HandleTerminalOpenLink(sshTab, "./etc/service.yaml:6:9")
	if !handled {
		t.Fatalf("expected HandleTerminalOpenLink to return true")
	}

	var edTab *TabSession
	waitUntilCondition(t, tt, 5*time.Second, "remote file opened in built-in Code Editor at line 6 col 9", func() bool {
		for _, tb := range app.Tabs.Peek() {
			if tb.Kind == TabKindEditor && tb.EditorPath == confFile {
				edTab = tb
				return true
			}
		}
		return false
	})

	if edTab.EditorRemote == nil {
		t.Fatalf("expected EditorRemote to bind to multiplexed SSH SFTP VFS")
	}
	head := edTab.EditorState.CursorPos()
	if head.Line != 5 || head.Col != 8 {
		t.Fatalf("expected 0-based cursor at Line=5 Col=8 (1-based 6:9), got Line=%d Col=%d", head.Line, head.Col)
	}
}

func TestPhase25_5_WorkspaceProfilesMultiPaneSplitSaveAndRestore(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connMu sync.Mutex
	var accepted []net.Conn
	t.Cleanup(func() {
		_ = tcpLn.Close()
		connMu.Lock()
		for _, c := range accepted {
			_ = c.Close()
		}
		connMu.Unlock()
	})
	go func() {
		for {
			c, aErr := tcpLn.Accept()
			if aErr != nil {
				return
			}
			connMu.Lock()
			accepted = append(accepted, c)
			connMu.Unlock()
		}
	}()

	_ = terminal.Load()
	tmpVault := filepath.Join(t.TempDir(), "vault.json")

	app1 := NewAppState()
	app1.VaultPath = tmpVault
	app1.SyncKnownHostsPathWithVault()
	tt1 := ui.NewTester(func() {
		RenderRootView(app1)
	}, 1440, 880)

	uri := "tcp://" + tcpLn.Addr().String()
	t1 := app1.OpenProtocolSessionAsync("Node-A", uri, "#10b981", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt1, 3*time.Second, "Node-A connected", func() bool { return !t1.Connecting.Peek() })

	t2 := app1.SplitWorkspaceDirection(t1, SplitRight)
	waitUntilCondition(t, tt1, 3*time.Second, "Node-B split connected", func() bool { return t2 != nil && !t2.Connecting.Peek() })
	t1.SyncChannel.Set(2)
	t2.SyncChannel.Set(2)
	if root := app1.SplitRoot.Peek(); root != nil && root.Pct != nil {
		root.Pct.Set(64)
	}

	app1.OpenWorkspaceProfilesDialog()
	tt1.Advance(20 * time.Millisecond)
	prof, err := app1.SaveCurrentWorkspaceProfile("Cluster Dual Split")
	if err != nil {
		t.Fatalf("SaveCurrentWorkspaceProfile failed: %v", err)
	}
	if len(prof.Tabs) != 2 || prof.SplitTree == nil {
		t.Fatalf("unexpected saved profile structure: %+v", prof)
	}

	// Cleanly shut down app1's Tester before mounting app2's Tester on the UI thread!
	app1.ShutdownAll()
	tt1.Advance(20 * time.Millisecond)
	tt1.Close()

	// Reload from persisted vault.json into a second mounted AppState and restore the profile!
	app2 := NewAppState()
	app2.VaultPath = tmpVault
	app2.loadVaultOnStartup()
	app2.SyncKnownHostsPathWithVault()
	tt2 := ui.NewTester(func() {
		RenderRootView(app2)
	}, 1440, 880)
	t.Cleanup(func() {
		app2.ShutdownAll()
		tt2.Advance(20 * time.Millisecond)
		tt2.Close()
	})

	if err := app2.RestoreWorkspaceProfile(prof.ID, true); err != nil {
		t.Fatalf("RestoreWorkspaceProfile failed: %v", err)
	}
	waitUntilCondition(t, tt2, 3*time.Second, "restored split tabs connected", func() bool {
		tabs := app2.Tabs.Peek()
		return len(tabs) == 2 && !tabs[0].Connecting.Peek() && !tabs[1].Connecting.Peek()
	})
	if len(app2.Tabs.Peek()) != 2 || !app2.IsWorkspaceSplit() {
		t.Fatalf("expected 2 restored tabs in split mode, got %d tabs (split=%v)", len(app2.Tabs.Peek()), app2.IsWorkspaceSplit())
	}
	if gotPct := app2.SplitRoot.Peek().Pct.Peek(); gotPct != 64 {
		t.Fatalf("expected restored split percentage 64, got %v", gotPct)
	}
	if app2.Tabs.Peek()[0].SyncChannel.Peek() != 2 || app2.Tabs.Peek()[1].SyncChannel.Peek() != 2 {
		t.Fatalf("expected restored SyncChannel=2 on both panes")
	}
}

func TestPhase25_6_InteractiveExpectSendPromptTriggers(t *testing.T) {
	rxCh := make(chan string, 8)
	readyCh := make(chan struct{})
	bootLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bootLn.Close()

	go func() {
		conn, aErr := bootLn.Accept()
		if aErr != nil {
			return
		}
		defer conn.Close()
		<-readyCh
		// Emit prompt in two fragmented chunks, then emit it a second time to verify OncePerSession!
		_, _ = conn.Write([]byte("U-Boot 2026.07\r\nHit any key "))
		time.Sleep(30 * time.Millisecond)
		_, _ = conn.Write([]byte("to stop autoboot:  3 "))

		buf := make([]byte, 64)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, rErr := conn.Read(buf)
		if rErr == nil && n > 0 {
			rxCh <- string(buf[:n])
		}
		// Send prompt again; OncePerSession must NOT fire a duplicate!
		_, _ = conn.Write([]byte("\r\nHit any key to stop autoboot:  2 "))
		_ = conn.SetReadDeadline(time.Now().Add(220 * time.Millisecond))
		if n2, rErr2 := conn.Read(buf); rErr2 == nil && n2 > 0 {
			rxCh <- string(buf[:n2])
		}
	}()

	app, tt := newIsolatedTestApp(t)
	app.ExpectRules.Set([]expectrule.Rule{
		{
			ID:             "exp-test-uboot",
			Name:           "Stop Autoboot",
			ScopePattern:   "tcp://*",
			MatchPattern:   "Hit any key to stop autoboot",
			SendResponse:   "halt\\r",
			OncePerSession: true,
			DelayMs:        10,
			Enabled:        true,
		},
	})

	app.OpenExpectRulesDialog()
	tt.Advance(20 * time.Millisecond)
	app.ExpectUI.Open.Set(false)
	tab := app.OpenProtocolSessionAsync("Boot UART Bridge", "tcp://"+bootLn.Addr().String(), "#f59e0b", ViewModeVT, nil, nil)
	waitUntilCondition(t, tt, 3*time.Second, "TCP boot session connected", func() bool {
		return !tab.Connecting.Peek() && !tab.Disconnected.Peek() && tab.Term != nil
	})
	close(readyCh)

	select {
	case got := <-rxCh:
		if got != "halt\r" {
			t.Fatalf("expected Expect trigger response %q, got %q", "halt\r", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Expect -> Send trigger response")
	}

	// Ensure no duplicate fire arrived within 300ms
	select {
	case dup := <-rxCh:
		t.Fatalf("OncePerSession violated: received duplicate response %q", dup)
	case <-time.After(300 * time.Millisecond):
	}
}
