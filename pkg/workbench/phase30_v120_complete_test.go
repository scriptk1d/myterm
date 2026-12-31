/**
 * @file phase30_v120_complete_test.go
 * @brief End-to-end race-tested verification of all 5 capabilities in myterm v1.20.0:
 *        1. Terminal Drag-and-Drop (`OnDrop`) and Clipboard Screenshot PNG (`OnPaste`) Auto-Upload to Remote `OSC 7` Working Directory,
 *        2. Local `0600` `SSH_AUTH_SOCK` Vault Agent Socket Exporter & Automatic Mounting of Imported OpenSSH `LocalForward` Tunnels,
 *        3. Active Network Path (`tcping`), TLS X.509 Certificate Chain Expiry & SSHv2 `SSH_MSG_KEXINIT` Crypto Security Auditor UI,
 *        4. Stateful Multi-Step Runbook Playbook Studio (`upload` -> `exec` -> `download` pipeline + Vault persistence),
 *        5. Remote `tmux` Persistent Session Manager & 5-Field Validated Atomic User `crontab` Editor.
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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	mygotransfer "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"myterm/pkg/workbench"
	"myterm/pkg/playbook"
	"myterm/pkg/protocol"
	"myterm/pkg/sshagent"
)

func startPhase30FullSSHAndSFTPServer(
	t *testing.T,
	sftpRoot string,
) (sshAddr string, getPTYInput func() string, getInstalledCrontab func() string, stop func()) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostPriv)

	var mu sync.Mutex
	var ptyIn bytes.Buffer
	installedCron := "*/10 * * * * /usr/local/bin/check.sh\n"

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "ops" && string(pass) == "secret" {
				return nil, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_, chans, reqs, sErr := ssh.NewServerConn(c, srvCfg)
				if sErr != nil {
					_ = c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					switch newCh.ChannelType() {
					case "direct-tcpip":
						// Support -L LocalForward tunneling!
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
						targetConn, dErr := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", payload.DestHost, payload.DestPort), 2*time.Second)
						if dErr != nil {
							_ = newCh.Reject(ssh.ConnectionFailed, dErr.Error())
							continue
						}
						ch, chReqs, aErr := newCh.Accept()
						if aErr != nil {
							_ = targetConn.Close()
							continue
						}
						go ssh.DiscardRequests(chReqs)
						go func() {
							defer ch.Close()
							defer targetConn.Close()
							done := make(chan struct{}, 2)
							go func() { _, _ = io.Copy(targetConn, ch); done <- struct{}{} }()
							go func() { _, _ = io.Copy(ch, targetConn); done <- struct{}{} }()
							<-done
						}()

					case "session":
						ch, chReqs, aErr := newCh.Accept()
						if aErr != nil {
							continue
						}
						go func(sc ssh.Channel, in <-chan *ssh.Request) {
							defer sc.Close()
							for req := range in {
								switch req.Type {
								case "pty-req", "window-change", "env":
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
								case "shell":
									if req.WantReply {
										_ = req.Reply(true, nil)
									}
									go ssh.DiscardRequests(in)
									// Report OSC 7 remote working directory pointing to sftpRoot!
									_, _ = sc.Write([]byte("\x1b]7;file://prod-host" + sftpRoot + "\x07ops@prod$ "))
									buf := make([]byte, 1024)
									for {
										n, rErr := sc.Read(buf)
										if n > 0 {
											mu.Lock()
											_, _ = ptyIn.Write(buf[:n])
											mu.Unlock()
										}
										if rErr != nil {
											return
										}
									}
								case "subsystem":
									if len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
										if req.WantReply {
											_ = req.Reply(true, nil)
										}
										srv, err := sftp.NewServer(sc)
										if err == nil {
											_ = srv.Serve()
										}
										return
									}
									if req.WantReply {
										_ = req.Reply(false, nil)
									}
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
									case strings.Contains(cmd, "tmux list-sessions"):
										_, _ = sc.Write([]byte("release-ops|2|1|Sat Dec 20 19:30:00 2026|160x48\n"))
									case strings.Contains(cmd, "MYTERM_USER_CRON_BEGIN"):
										mu.Lock()
										curCron := installedCron
										mu.Unlock()
										_, _ = fmt.Fprintf(sc, "===MYTERM_USER_CRON_BEGIN===\n%s===MYTERM_USER_CRON_END===\n===MYTERM_SYS_CRON_BEGIN===\n", curCron)
									case strings.Contains(cmd, "| base64 -d | crontab -"):
										// Extract base64 payload from `printf '%s' '<b64>' | base64 -d | crontab -`
										parts := strings.Split(cmd, "'")
										if len(parts) >= 4 {
											mu.Lock()
											installedCron = "UPDATED_B64:" + parts[3] + "\n"
											mu.Unlock()
										}
									case strings.HasPrefix(cmd, "PB_TRANSFORM "):
										relName := strings.TrimSpace(strings.TrimPrefix(cmd, "PB_TRANSFORM "))
										inBytes, _ := os.ReadFile(filepath.Join(sftpRoot, relName))
										_ = os.WriteFile(filepath.Join(sftpRoot, "result.txt"), append([]byte("PROCESSED:"), inBytes...), 0o644)
										_, _ = sc.Write([]byte("TRANSFORM_DONE\n"))
									default:
										_, _ = sc.Write([]byte("OK\n"))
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
					default:
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
					}
				}
			}(nc)
		}
	}()

	return ln.Addr().String(),
		func() string {
			mu.Lock()
			defer mu.Unlock()
			return ptyIn.String()
		},
		func() string {
			mu.Lock()
			defer mu.Unlock()
			return installedCron
		},
		func() { _ = ln.Close() }
}

func TestPhase30AllFivePillarsV120E2E(t *testing.T) {
	if workbench.AppVersion == "" {
		t.Fatal("expected non-empty AppVersion")
	}

	tmpDir := t.TempDir()
	sftpRoot := filepath.Join(tmpDir, "remote-cwd")
	if err := os.MkdirAll(sftpRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	// Start local TCP echo server to verify auto-mounted OpenSSH LocalForward tunneling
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
			go func(nc net.Conn) {
				defer nc.Close()
				_, _ = io.Copy(nc, nc)
			}(c)
		}
	}()

	// Pick an unused local port for the imported OpenSSH LocalForward directive
	probeLn, _ := net.Listen("tcp", "127.0.0.1:0")
	autoFwdPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	sshAddr, getPTYInput, getInstalledCrontab, stopSSH := startPhase30FullSSHAndSFTPServer(t, sftpRoot)
	defer stopSSH()

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	defer app.StopLocalAgentSocketServer()
	defer sshagent.DefaultVaultAgent().PurgeAll()
	defer protocol.DefaultSSHPool().CloseAll()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()
	app.SetLanguage("en")
	tt.Advance(40 * time.Millisecond)

	if !tt.DragRegionAt(ui.Point{X: 700, Y: 14}) {
		t.Fatal("REGRESSION: center title bar drag region at (700, 14) obstructed!")
	}

	// -------------------------------------------------------------------------
	// Pillar 2A: Verify Local `SSH_AUTH_SOCK` Vault Agent Socket Exporter
	// -------------------------------------------------------------------------
	_, userPriv, _ := ed25519.GenerateKey(rand.Reader)
	userSigner, _ := ssh.NewSignerFromKey(userPriv)
	pemBlk, _ := ssh.MarshalPrivateKey(userPriv, "local-cli@myterm")
	keyFile := filepath.Join(tmpDir, "id_local_cli")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(pemBlk), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.UnlockKeyIntoBuiltinAgent(keyFile, ""); err != nil {
		t.Fatalf("UnlockKeyIntoBuiltinAgent: %v", err)
	}
	extraEnv := app.LocalShellExtraEnv()
	if len(extraEnv) == 0 || !strings.HasPrefix(extraEnv[0], "SSH_AUTH_SOCK=") {
		t.Fatalf("expected SSH_AUTH_SOCK in LocalShellExtraEnv, got %+v", extraEnv)
	}
	agentSockPath := strings.TrimPrefix(extraEnv[0], "SSH_AUTH_SOCK=")
	sockConn, err := net.Dial("unix", agentSockPath)
	if err != nil {
		t.Fatalf("dial exported SSH_AUTH_SOCK %s failed: %v", agentSockPath, err)
	}
	sig, err := agent.NewClient(sockConn).Sign(userSigner.PublicKey(), []byte("local-git-challenge"))
	_ = sockConn.Close()
	if err != nil || userSigner.PublicKey().Verify([]byte("local-git-challenge"), sig) != nil {
		t.Fatalf("local CLI sign via exported SSH_AUTH_SOCK failed: %v", err)
	}

	// -------------------------------------------------------------------------
	// Pillar 2B: Import OpenSSH Config with LocalForward & Auto-Mount on OpenBookmark
	// -------------------------------------------------------------------------
	sshHost, sshPort, _ := net.SplitHostPort(sshAddr)
	sshCfgText := fmt.Sprintf(
		"Host prod-auto-fwd\n    HostName %s\n    Port %s\n    User ops\n    LocalForward 127.0.0.1:%d %s\n",
		sshHost, sshPort, autoFwdPort, echoLn.Addr().String(),
	)
	app.MigrationUI.RawContent.Set(sshCfgText)
	if n, err := app.CommitSessionMigration(); err != nil || n != 1 {
		t.Fatalf("CommitSessionMigration failed: n=%d err=%v", n, err)
	}
	var importedBM workbench.Bookmark
	for _, bm := range app.Bookmarks.Peek() {
		if bm.Name == "prod-auto-fwd" {
			importedBM = bm
			break
		}
	}
	if len(importedBM.Forwards) != 1 {
		t.Fatalf("expected 1 auto-forward spec on imported bookmark, got %+v", importedBM.Forwards)
	}
	// Attach password & inject_osc=false for deterministic test handshake
	importedBM.URI = fmt.Sprintf("ssh://ops:secret@%s?auth_method=password&inject_osc=false", sshAddr)
	app.OpenBookmark(importedBM)

	tab := app.ActiveTab()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && (tab.Connecting.Peek() || len(tab.ForwardsList.Peek()) == 0) {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if tab.Disconnected.Peek() || len(tab.ForwardsList.Peek()) != 1 {
		t.Fatalf("expected OpenBookmark to connect and auto-mount LocalForward tunnel, forwards=%d err=%s",
			len(tab.ForwardsList.Peek()), tab.DisconnectReason.Peek())
	}

	// Verify live traffic flows through the auto-mounted LocalForward tunnel!
	fwdConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", autoFwdPort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial auto-mounted LocalForward failed: %v", err)
	}
	_, _ = fwdConn.Write([]byte("AUTO_FWD_PING"))
	pong := make([]byte, 13)
	_, err = io.ReadFull(fwdConn, pong)
	_ = fwdConn.Close()
	if err != nil || string(pong) != "AUTO_FWD_PING" {
		t.Fatalf("unexpected auto-mounted tunnel echo: %q (err=%v)", string(pong), err)
	}

	// -------------------------------------------------------------------------
	// Pillar 1: Terminal Drag-and-Drop & Clipboard Screenshot PNG Auto-Upload
	// -------------------------------------------------------------------------
	// Wait for OSC 7 CWD (`sftpRoot`) emitted by mock shell to register
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (tab.CmdTracker == nil || tab.CmdTracker.CurrentWorkingDir() != sftpRoot) {
		tt.Advance(20 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}

	localDropFile := filepath.Join(tmpDir, "hotfix patch.sh")
	if err := os.WriteFile(localDropFile, []byte("#!/bin/sh\necho patched\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !app.HandleTerminalFileDrop(tab, []string{localDropFile}) {
		t.Fatal("expected HandleTerminalFileDrop to accept remote SSH file drop")
	}

	pngClip := mygotransfer.New(mygotransfer.NewItem(
		mygotransfer.Bytes(mygotransfer.Format("image/png"), []byte("\x89PNG\r\n\x1a\nMOCKPNG")),
	))
	if !app.HandleTerminalRichPaste(tab, pngClip) {
		t.Fatal("expected HandleTerminalRichPaste to upload clipboard PNG screenshot")
	}

	wantRemoteDrop := filepath.Join(sftpRoot, "hotfix patch.sh")
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_, errDrop := os.Stat(wantRemoteDrop)
		ptyText := getPTYInput()
		if errDrop == nil && strings.Contains(ptyText, "'"+wantRemoteDrop+"'") && strings.Contains(ptyText, ".png'") {
			break
		}
		tt.Advance(25 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if _, err := os.Stat(wantRemoteDrop); err != nil {
		t.Fatalf("expected dropped file uploaded to remote OSC 7 CWD %s: %v", wantRemoteDrop, err)
	}
	if !strings.Contains(getPTYInput(), "'"+wantRemoteDrop+"'") || !strings.Contains(getPTYInput(), ".png'") {
		t.Fatalf("expected shell-quoted remote file & screenshot paths pasted onto PTY, got %q", getPTYInput())
	}

	// -------------------------------------------------------------------------
	// Pillar 3: Network Path, TLS X.509 Chain & SSH Crypto Security Auditor UI
	// -------------------------------------------------------------------------
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer tlsSrv.Close()
	tlsU, _ := url.Parse(tlsSrv.URL)

	app.OpenPathDiagModal("tls")
	app.PathDiagUI.Target.Set(tlsU.Host)
	app.RunPathDiagActiveProbe()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && app.PathDiagUI.Busy.Peek() {
		tt.Advance(20 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if app.PathDiagUI.TLSRep.Peek() == nil || len(app.PathDiagUI.TLSRep.Peek().Certificates) == 0 {
		t.Fatalf("expected TLS certificate chain report in PathDiagUI, err=%s", app.PathDiagUI.ErrorText.Peek())
	}

	app.PathDiagUI.SubTab.Set("ssh")
	app.PathDiagUI.Target.Set(sshAddr)
	app.RunPathDiagActiveProbe()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && app.PathDiagUI.Busy.Peek() {
		tt.Advance(20 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if app.PathDiagUI.SSHRep.Peek() == nil || app.PathDiagUI.SSHRep.Peek().Grade == "" {
		t.Fatalf("expected SSH crypto grade report in PathDiagUI, err=%s", app.PathDiagUI.ErrorText.Peek())
	}
	app.PathDiagUI.Open.Set(false)

	// -------------------------------------------------------------------------
	// Pillar 4: Stateful Multi-Step Runbook Playbook Studio (`upload` -> `exec` -> `download`)
	// -------------------------------------------------------------------------
	pbInputFile := filepath.Join(tmpDir, "pb-input.txt")
	pbOutputFile := filepath.Join(tmpDir, "pb-downloaded.txt")
	_ = os.WriteFile(pbInputFile, []byte("V120_PLAYBOOK_PAYLOAD"), 0o644)

	customPB := playbook.Spec{
		Name: "E2E Upload Transform Download",
		Steps: []playbook.Step{
			{Name: "Upload input", Kind: playbook.StepUpload, LocalPath: pbInputFile, RemotePath: filepath.Join(sftpRoot, "in.dat")},
			{Name: "Transform remotely", Kind: playbook.StepExec, Command: "PB_TRANSFORM in.dat"},
			{Name: "Download result", Kind: playbook.StepDownload, RemotePath: filepath.Join(sftpRoot, "result.txt"), LocalPath: pbOutputFile},
		},
	}
	app.OpenPlaybookStudioModal()
	app.PlaybookUI.SpecJSON.Set(playbook.FormatSpecJSON(customPB))
	if _, err := app.SavePlaybookFromStudio(); err != nil {
		t.Fatalf("SavePlaybookFromStudio: %v", err)
	}
	app.ExecutePlaybookOnTab(tab)
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && app.PlaybookUI.Running.Peek() {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	gotPBBytes, err := os.ReadFile(pbOutputFile)
	if err != nil || string(gotPBBytes) != "PROCESSED:V120_PLAYBOOK_PAYLOAD" {
		t.Fatalf("Playbook multi-step pipeline failed: got=%q err=%v", string(gotPBBytes), err)
	}
	app.PlaybookUI.Open.Set(false)

	// -------------------------------------------------------------------------
	// Pillar 5: Remote `tmux` Session Manager & 5-Field Validated Atomic `crontab` Editor
	// -------------------------------------------------------------------------
	app.RefreshTabTmuxSessions(tab)
	app.RefreshTabCrontabs(tab)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (tab.OpsState == nil || len(tab.OpsState.TmuxSessions.Peek()) == 0 || len(tab.OpsState.CronJobs.Peek()) == 0) {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if len(tab.OpsState.TmuxSessions.Peek()) != 1 || tab.OpsState.TmuxSessions.Peek()[0].Name != "release-ops" {
		t.Fatalf("unexpected tmux sessions: %+v", tab.OpsState.TmuxSessions.Peek())
	}
	tab.OpsState.SubTab.Set("tmux")
	tt.Advance(20 * time.Millisecond)
	tab.OpsState.SubTab.Set("cron")
	tt.Advance(20 * time.Millisecond)

	app.OpenUserCrontabEditorModal(tab)
	app.CronEditUI.Draft.Set("99 * * * * /bin/bad\n")
	if err := app.SaveUserCrontabAtomic(); err == nil {
		t.Fatal("expected invalid cron minute 99 to be rejected before touching remote crontab")
	}
	app.CronEditUI.Draft.Set("0 4 * * * /usr/local/bin/nightly-rotate.sh\n")
	if err := app.SaveUserCrontabAtomic(); err != nil {
		t.Fatalf("SaveUserCrontabAtomic valid cron failed: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && app.CronEditUI.Open.Peek() {
		tt.Advance(20 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.HasPrefix(getInstalledCrontab(), "UPDATED_B64:") {
		t.Fatalf("expected atomic base64 crontab installation on server, got %q", getInstalledCrontab())
	}
}
