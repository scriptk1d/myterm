/**
 * @file phase29_nextgen_exploration_test.go
 * @brief End-to-end race-tested verification of all 5 next-generation pillars in myterm v1.19.0:
 *        1. SSH Connection Multiplexing Pool (`ControlMaster`), Built-In Vault SSH Agent, and Lock-Screen Key Purge,
 *        2. Full `OSC 133` (`A/B/C/D;exit_code`) Semantic Command Blocks, Clean Output Copy, and Inspector UI,
 *        3. Agentless Parallel Cluster Batch Runner UI, CSV Audit Export, and Baseline Myers Diff Comparison,
 *        4. Pure-Go `s3://` / `s3s://` (AWS SigV4) and `webdav://` / `webdavs://` (RFC 4918) Cloud VFS Workbench Integration,
 *        5. Multi-Format Session Migration Wizard, Side-by-Side Myers Diff Viewer, and `systemd` / Kubernetes `kubectl` Ops Tabs.
 * @ingroup workbench
 */
package workbench_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/workbench"
	"myterm/pkg/protocol"
	"myterm/pkg/sshagent"
)

func startPhase29SSHNode(t *testing.T, allowedPub ssh.PublicKey, nodeLabel string) (addr string, tcpAccepts *atomic.Int32, stop func()) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)

	var accepts atomic.Int32
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if allowedPub != nil && bytes.Equal(key.Marshal(), allowedPub.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("rejected key")
		},
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "ops" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("rejected password")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func(c net.Conn) {
				_, chans, reqs, sErr := ssh.NewServerConn(c, srvCfg)
				if sErr != nil {
					_ = c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, aErr := newCh.Accept()
					if aErr != nil {
						continue
					}
					go func(sc ssh.Channel, in <-chan *ssh.Request) {
						defer sc.Close()
						for req := range in {
							switch req.Type {
							case "pty-req", "window-change", "env", "auth-agent-req@openssh.com":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								go ssh.DiscardRequests(in)
								// Emit full OSC 7 + OSC 133 A/B/C/D;0 sequence immediately upon shell start
								_, _ = sc.Write([]byte(
									"\x1b]7;file://" + nodeLabel + "/srv/app\x07" +
										"\x1b]133;A\x07ops@" + nodeLabel + ":/srv/app$ \x1b]133;B\x07" +
										"\x1b]133;C;cmdline=cat /etc/hostname\x07" +
										"\x1b[36m" + nodeLabel + "\x1b[0m\r\n" +
										"\x1b]133;D;0\x07",
								))
								_, _ = io.Copy(sc, sc)
								return
							case "exec":
								var cmd string
								if len(req.Payload) >= 4 {
									n := binary.BigEndian.Uint32(req.Payload[:4])
									if int(4+n) <= len(req.Payload) {
										cmd = string(req.Payload[4 : 4+n])
									}
								}
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								switch {
								case strings.Contains(cmd, "systemctl list-units"):
									_, _ = sc.Write([]byte("nginx.service loaded active running High performance web server\n"))
								case strings.Contains(cmd, "kubectl get pods"):
									_, _ = sc.Write([]byte("prod   web-api-7d4b9-x2k   1/1   Running   0   5d   10.244.0.9   " + nodeLabel + "\n"))
								default:
									_, _ = fmt.Fprintf(sc, "HOST=%s CMD=%s\n", nodeLabel, cmd)
								}
								_, _ = sc.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}(ch, chReqs)
				}
			}(nc)
		}
	}()
	return ln.Addr().String(), &accepts, func() { _ = ln.Close() }
}

func TestPhase29AllFiveNextGenPillarsE2E(t *testing.T) {
	if workbench.AppVersion == "" {
		t.Fatal("expected non-empty AppVersion")
	}

	// Prepare a temporary private key on disk for Built-In Memory-Safe Vault SSH Agent unlock
	tmpDir := t.TempDir()
	_, userPriv, _ := ed25519.GenerateKey(rand.Reader)
	userSigner, _ := ssh.NewSignerFromKey(userPriv)
	pemBlk, _ := ssh.MarshalPrivateKeyWithPassphrase(userPriv, "ops@myterm-v1.19", []byte("keypass-119"))
	privKeyPath := filepath.Join(tmpDir, "id_ed25519_v119")
	if err := os.WriteFile(privKeyPath, pem.EncodeToMemory(pemBlk), 0o600); err != nil {
		t.Fatal(err)
	}

	addr1, accepts1, stop1 := startPhase29SSHNode(t, userSigner.PublicKey(), "edge-node-01")
	defer stop1()
	addr2, _, stop2 := startPhase29SSHNode(t, userSigner.PublicKey(), "edge-node-02")
	defer stop2()

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	defer sshagent.DefaultVaultAgent().PurgeAll()
	defer protocol.DefaultSSHPool().CloseAll()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()
	app.SetLanguage("en")
	tt.Advance(40 * time.Millisecond)

	// Standing UI Invariant: Center title bar drag handle at (700, 14) must remain unobstructed
	if !tt.DragRegionAt(ui.Point{X: 700, Y: 14}) {
		t.Fatal("REGRESSION: center title bar drag region at (700, 14) obstructed!")
	}

	// -------------------------------------------------------------------------
	// Pillar 4: Verify S3 & WebDAV Cloud VFS Capability Matrix & Category Wiring
	// -------------------------------------------------------------------------
	for _, sc := range []string{"s3", "s3s", "webdav", "webdavs"} {
		caps := workbench.CapabilitiesForScheme(sc)
		if !caps.IsPureVFS || !caps.AllowVFSFiler || caps.DefaultView != workbench.ViewModeVFS {
			t.Fatalf("unexpected capabilities for %s: %+v", sc, caps)
		}
		if fam := workbench.FamilyForScheme(sc); fam != workbench.FamilyVFS {
			t.Fatalf("expected %s to belong to FamilyVFS, got %s", sc, fam)
		}
	}

	// -------------------------------------------------------------------------
	// Pillar 1 & Pillar 2: Built-In Vault SSH Agent + ControlMaster SSH Multiplexing + OSC 133 Command Blocks
	// -------------------------------------------------------------------------
	fp, err := app.UnlockKeyIntoBuiltinAgent(privKeyPath, "keypass-119")
	if err != nil || fp == "" || sshagent.DefaultVaultAgent().Count() != 1 {
		t.Fatalf("UnlockKeyIntoBuiltinAgent failed: fp=%q err=%v", fp, err)
	}

	sshURI1 := "ssh://ops@" + addr1 + "?auth_method=agent&inject_osc=false"
	tab1 := app.OpenProtocolSessionAsync("Edge-01-A", sshURI1, "#10b981", workbench.ViewModeVT, nil, nil)

	waitConnected := func(tab *workbench.TabSession) {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) && tab.Connecting.Peek() {
			tt.Advance(25 * time.Millisecond)
			time.Sleep(15 * time.Millisecond)
		}
		if tab.Disconnected.Peek() || tab.Session() == nil {
			t.Fatalf("tab %s failed to connect: %s", tab.Title.Peek(), tab.DisconnectReason.Peek())
		}
	}
	waitConnected(tab1)

	// Open second tab to the exact same host: must multiplex over tab1's master TCP connection (accepts1 == 1)!
	tab2 := app.OpenProtocolSessionAsync("Edge-01-B", sshURI1, "#10b981", workbench.ViewModeVT, nil, nil)
	waitConnected(tab2)

	if got := accepts1.Load(); got != 1 {
		t.Fatalf("expected ControlMaster SSH multiplexing to reuse 1 TCP connection across 2 tabs, got %d", got)
	}

	// Wait for OSC 133 command block emitted by shell startup to be captured cleanly
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (tab1.CmdBlocks == nil || len(tab1.CmdBlocks.Peek()) == 0) {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if tab1.CmdBlocks == nil || len(tab1.CmdBlocks.Peek()) == 0 {
		t.Fatal("expected OSC 133 command block to be captured on tab1")
	}
	cleanOut, ok := app.CopyLatestCommandOutput(tab1)
	if !ok || cleanOut != "edge-node-01" {
		t.Fatalf("unexpected OSC 133 clean command output: ok=%v out=%q", ok, cleanOut)
	}

	app.OpenCommandBlocksModal(tab1)
	tt.Advance(30 * time.Millisecond)
	if !app.CmdBlocksUI.Open.Peek() {
		t.Fatal("expected Command Blocks modal to open")
	}
	app.CmdBlocksUI.Open.Set(false)

	// -------------------------------------------------------------------------
	// Pillar 5A: systemd & Kubernetes (`kubectl`) Ops Workbench Tabs
	// -------------------------------------------------------------------------
	app.SetActiveTab(tab1.ID)
	app.RefreshTabSystemdUnits(tab1)
	app.RefreshTabK8sPods(tab1)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (tab1.OpsState == nil || len(tab1.OpsState.SystemdUnits.Peek()) == 0 || len(tab1.OpsState.K8sPods.Peek()) == 0) {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if len(tab1.OpsState.SystemdUnits.Peek()) != 1 || tab1.OpsState.SystemdUnits.Peek()[0].Name != "nginx.service" {
		t.Fatalf("unexpected systemd units on tab1: %+v", tab1.OpsState.SystemdUnits.Peek())
	}
	if len(tab1.OpsState.K8sPods.Peek()) != 1 || tab1.OpsState.K8sPods.Peek()[0].Name != "web-api-7d4b9-x2k" {
		t.Fatalf("unexpected K8s pods on tab1: %+v", tab1.OpsState.K8sPods.Peek())
	}
	tab1.OpsState.SubTab.Set("systemd")
	tt.Advance(20 * time.Millisecond)
	tab1.OpsState.SubTab.Set("k8s")
	tt.Advance(20 * time.Millisecond)

	// -------------------------------------------------------------------------
	// Pillar 5B & Pillar 3: Session Migration Wizard -> Cluster Batch Runner -> Myers Side-by-Side Diff
	// -------------------------------------------------------------------------
	app.OpenSessionMigrationModal()
	ansibleInventory := fmt.Sprintf("[edge_cluster]\nedge-01 ansible_host=127.0.0.1 ansible_port=%s ansible_user=ops\nedge-02 ansible_host=127.0.0.1 ansible_port=%s ansible_user=ops\n",
		strings.Split(addr1, ":")[1], strings.Split(addr2, ":")[1])
	app.MigrationUI.RawContent.Set(ansibleInventory)
	addedCount, err := app.CommitSessionMigration()
	if err != nil || addedCount != 2 {
		t.Fatalf("CommitSessionMigration failed: added=%d err=%v", addedCount, err)
	}
	csvExportPath, err := app.ExportBookmarksToCSV(filepath.Join(tmpDir, "exported-bookmarks.csv"))
	if err != nil || csvExportPath == "" {
		t.Fatalf("ExportBookmarksToCSV failed: %v", err)
	}
	app.MigrationUI.Open.Set(false)

	// Select only our 2 newly imported edge_cluster hosts (authenticated via Built-In Vault Agent!) and run parallel batch
	app.BatchUI.SelectedIDs.Set(map[string]bool{})
	app.SelectBatchFolder("edge_cluster")
	app.BatchUI.Command.Set("uptime -p")
	app.OpenClusterBatchRunnerModal()
	app.ExecuteClusterBatchRun()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && app.BatchUI.Running.Peek() {
		tt.Advance(30 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	batchRes := app.BatchUI.Results.Peek()
	if len(batchRes) != 2 || batchRes[0].ExitCode != 0 || batchRes[1].ExitCode != 0 {
		t.Fatalf("unexpected batch results: %+v", batchRes)
	}
	if _, err := app.ExportClusterBatchReport("csv", filepath.Join(tmpDir, "batch-audit.csv")); err != nil {
		t.Fatalf("ExportClusterBatchReport failed: %v", err)
	}

	// Compare node 1 vs node 0 in Side-by-Side Myers Diff Viewer
	app.CompareBatchHostWithBaseline(1)
	tt.Advance(30 * time.Millisecond)
	if !app.DiffUI.Open.Peek() || app.DiffUI.Summary.Peek().Identical {
		t.Fatalf("expected Side-by-Side Myers Diff dialog to show differences between edge-node-01 and edge-node-02")
	}
	app.DiffUI.Open.Set(false)

	// -------------------------------------------------------------------------
	// Verify Workspace Lock Screen Immediately Purges Built-In Vault SSH Agent Keys
	// -------------------------------------------------------------------------
	app.LockWorkspaceNow()
	tt.Advance(20 * time.Millisecond)
	if sshagent.DefaultVaultAgent().Count() != 0 {
		t.Fatalf("expected LockWorkspaceNow to purge all built-in SSH Agent keys from RAM, got %d", sshagent.DefaultVaultAgent().Count())
	}
}
