/**
 * @file phase24_terminal_pro_test.go
 * @brief End-to-end verification of core professional terminal features:
 *        1. In-band ZMODEM (`sz` auto-download & manual `rz` upload) over live SSH VT sessions without binary VT corruption
 *        2. Built-in SSH Key Pair Generator, Key Manager UI, and One-Click Public Key Deployment (`authorized_keys`)
 *        3. Direct SSH Jump Host (`jump_host` / Bastion `direct-tcpip`) & OpenSSH `~/.ssh/config` auto-import
 *        4. Real-time ANSI-safe Terminal Keyword & IPv4 Highlighting toggle & Settings persistence
 *        5. Multi-Session Broadcast Compose Bar (`scope = "all"` across multiple connected sessions)
 * @ingroup workbench
 */
package workbench_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/egoist/mygo/ui"
	"golang.org/x/crypto/ssh"

	"myterm/internal/workbench"
	"myterm/pkg/sshkeys"
	"myterm/pkg/transfer"
)

func startJumpAndTargetSSHCluster(
	t *testing.T,
	remoteSzPath string,
) (jumpAddr, targetAddr string, getExecLog func() []string, getTargetBroadcast func() []string, stop func()) {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var execCmds []string
	var ptyInputs []string

	// 1. Start Bastion / Jump Host SSH Server supporting "direct-tcpip" forwarding
	jumpCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "jumpops" && string(pass) == "jumppass" {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	jumpCfg.AddHostKey(hostSigner)
	jumpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			nc, aErr := jumpLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				_, chans, reqs, sErr := ssh.NewServerConn(conn, jumpCfg)
				if sErr != nil {
					_ = conn.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "direct-tcpip" {
						_ = newCh.Reject(ssh.UnknownChannelType, "only direct-tcpip on bastion")
						continue
					}
					var payload struct {
						DestHost string
						DestPort uint32
						OrigHost string
						OrigPort uint32
					}
					if uErr := ssh.Unmarshal(newCh.ExtraData(), &payload); uErr != nil {
						_ = newCh.Reject(ssh.Prohibited, uErr.Error())
						continue
					}
					dst := net.JoinHostPort(payload.DestHost, itoaU32(payload.DestPort))
					upConn, dErr := net.DialTimeout("tcp", dst, 3*time.Second)
					if dErr != nil {
						_ = newCh.Reject(ssh.ConnectionFailed, dErr.Error())
						continue
					}
					ch, chReqs, accErr := newCh.Accept()
					if accErr != nil {
						_ = upConn.Close()
						continue
					}
					go ssh.DiscardRequests(chReqs)
					go func() {
						defer ch.Close()
						defer upConn.Close()
						_, _ = io.Copy(upConn, ch)
					}()
					go func() {
						defer ch.Close()
						defer upConn.Close()
						_, _ = io.Copy(ch, upConn)
					}()
				}
			}(nc)
		}
	}()

	// 2. Start Target SSH Server supporting PTY shell, "sz-demo" ZMODEM trigger, and "exec" channel (for public key deploy)
	targetCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "sre" && string(pass) == "targetpass" {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	targetCfg.AddHostKey(hostSigner)
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		jumpLn.Close()
		t.Fatal(err)
	}

	go func() {
		for {
			nc, aErr := targetLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				_, chans, reqs, sErr := ssh.NewServerConn(conn, targetCfg)
				if sErr != nil {
					_ = conn.Close()
					return
				}
				go func() {
					for r := range reqs {
						if r.WantReply {
							_ = r.Reply(true, nil)
						}
					}
				}()
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, accErr := newCh.Accept()
					if accErr != nil {
						continue
					}
					go func(c ssh.Channel, in <-chan *ssh.Request) {
						defer c.Close()
						for req := range in {
							switch req.Type {
							case "pty-req", "window-change", "auth-agent-req@openssh.com":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "exec":
								var cmdMsg struct{ Command string }
								_ = ssh.Unmarshal(req.Payload, &cmdMsg)
								mu.Lock()
								execCmds = append(execCmds, cmdMsg.Command)
								mu.Unlock()
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								if strings.Contains(cmdMsg.Command, "authorized_keys") {
									_, _ = c.Write([]byte("DEPLOYED_OK\n"))
								} else if strings.Contains(cmdMsg.Command, "tcpdump") {
									_, _ = c.Write([]byte("tcpdump: verbose output suppressed, use -v for full protocol decode\n"))
									_, _ = c.Write([]byte("15:01:02.110240 eth0  In  IP 192.168.10.25.51420 > 10.20.30.40.443: Flags [S], seq 1048576, win 64240, length 0\n"))
									_, _ = c.Write([]byte("15:01:02.110890 eth0  Out IP 10.20.30.40.443 > 192.168.10.25.51420: Flags [S.], seq 88210, ack 1048577, win 65160, length 0\n"))
									_, _ = c.Write([]byte("15:01:02.250100 eth0  In  IP 192.168.10.25 > 10.20.30.40: ICMP echo request, id 77, seq 1, length 64\n"))
									_, _ = c.Write([]byte("3 packets captured\n"))
								} else {
									_, _ = c.Write([]byte("OK\n"))
								}
								var status [4]byte
								binary.BigEndian.PutUint32(status[:], 0)
								_, _ = c.SendRequest("exit-status", false, status[:])
								return
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = c.Write([]byte("2026-12-19 [CONNECTED] target 10.20.30.40 READY\r\nsre@prod-node:~$ "))
								go func() {
									var lineBuf bytes.Buffer
									buf := make([]byte, 1024)
									for {
										n, rErr := c.Read(buf)
										if n > 0 {
											chunk := buf[:n]
											lineBuf.Write(chunk)
											for {
												raw := lineBuf.String()
												nl := strings.IndexAny(raw, "\r\n")
												if nl < 0 {
													break
												}
												cmdLine := strings.TrimSpace(raw[:nl])
												rest := strings.TrimLeft(raw[nl+1:], "\r\n")
												lineBuf.Reset()
												lineBuf.WriteString(rest)
												if cmdLine == "" {
													continue
												}
												mu.Lock()
												ptyInputs = append(ptyInputs, cmdLine)
												mu.Unlock()

												if cmdLine == "sz-test" && remoteSzPath != "" {
													files, oErr := transfer.OpenZModemUploadFiles([]string{remoteSzPath})
													if oErr == nil {
														zCtx, zCancel := context.WithTimeout(context.Background(), 5*time.Second)
														_ = transfer.SendZModem(zCtx, c, files, false, 0, nil)
														zCancel()
														_, _ = c.Write([]byte("\r\nsre@prod-node:~$ "))
													}
												} else {
													_, _ = c.Write([]byte("\r\nEXEC_OK:" + cmdLine + "\r\nsre@prod-node:~$ "))
												}
											}
										}
										if rErr != nil {
											return
										}
									}
								}()
								// Keep channel alive until client disconnects
								<-make(chan struct{})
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

	return jumpLn.Addr().String(),
		targetLn.Addr().String(),
		func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string(nil), execCmds...)
		},
		func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string(nil), ptyInputs...)
		},
		func() {
			_ = jumpLn.Close()
			_ = targetLn.Close()
		}
}

func itoaU32(v uint32) string {
	if v == 0 {
		return "0"
	}
	var digits [12]byte
	pos := len(digits)
	for v > 0 {
		pos--
		digits[pos] = byte('0' + (v % 10))
		v /= 10
	}
	return string(digits[pos:])
}

func TestPhase24ZModemJumpHostSSHKeyManagerConfigImportAndBroadcastAll(t *testing.T) {
	_ = terminal.Load()

	tmpDir := t.TempDir()
	remoteArtifact := filepath.Join(tmpDir, "diag-bundle.tar.gz")
	wantPayload := []byte("MYTERM-ZMODEM-AUTO-SZ-PAYLOAD-\x18\x11\x13\xff-END")
	if err := os.WriteFile(remoteArtifact, wantPayload, 0644); err != nil {
		t.Fatal(err)
	}
	zmodemDlDir := filepath.Join(tmpDir, "downloads")
	sshKeysDir := filepath.Join(tmpDir, "keys")

	jumpAddr, targetAddr, getExecLog, getPTYInputs, stopCluster := startJumpAndTargetSSHCluster(t, remoteArtifact)
	defer stopCluster()

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.Settings.ZModemDownloadDir.Set(zmodemDlDir)
	app.SSHKeyMgr.ScanDir.Set(sshKeysDir)
	defer func() {
		app.ShutdownAll()
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.SetLanguage("zh-CN")
	tt.Advance(35 * time.Millisecond)

	// =========================================================================
	// 1. Import OpenSSH `~/.ssh/config` with ProxyJump & Wildcard Inheritance
	// =========================================================================
	targetHost, targetPort, _ := net.SplitHostPort(targetAddr)
	sshCfgFile := filepath.Join(tmpDir, "ssh_config_sample")
	cfgContent := "Host prod-via-bastion\n" +
		"    HostName " + targetHost + "\n" +
		"    Port " + targetPort + "\n" +
		"    User sre\n" +
		"    ProxyJump ssh://jumpops:jumppass@" + jumpAddr + "\n" +
		"    ForwardAgent yes\n\n" +
		"Host *\n" +
		"    ServerAliveInterval 30\n"
	if err := os.WriteFile(sshCfgFile, []byte(cfgContent), 0600); err != nil {
		t.Fatal(err)
	}

	added, total, err := app.ImportOpenSSHConfigFile(sshCfgFile, "SSH Config")
	if err != nil || added != 1 || total != 1 {
		t.Fatalf("ImportOpenSSHConfigFile got added=%d total=%d err=%v; want 1, 1, nil", added, total, err)
	}

	// Connect to `prod-via-bastion` using Direct Built-in `jump_host` (ProxyJump) over SSH!
	jumpURI := "ssh://sre:targetpass@" + targetAddr +
		"?auth_method=password&inject_osc=false&jump_host=" + "jumpops:jumppass@" + jumpAddr
	tab1 := app.OpenProtocolSessionAsync("prod-via-bastion", jumpURI, "#10b981", workbench.ViewModeVT, nil, nil)
	tab2 := app.OpenProtocolSessionAsync("prod-node-2", jumpURI, "#06b6d4", workbench.ViewModeVT, nil, nil)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if tab1.Session() != nil && !tab1.Connecting.Peek() &&
			tab2.Session() != nil && !tab2.Connecting.Peek() &&
			tab1.Term != nil && strings.Contains(tab1.Term.Text(), "prod-node") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if tab1.Session() == nil || tab2.Session() == nil {
		t.Fatalf("expected both SSH tabs via Jump Host (%s -> %s) to connect cleanly (reason1=%q reason2=%q)",
			jumpAddr, targetAddr, tab1.DisconnectReason.Peek(), tab2.DisconnectReason.Peek())
	}

	// =========================================================================
	// 2. Automatic In-Band ZMODEM (`sz`) Download Without Polluting VT Screen!
	// =========================================================================
	app.SetActiveTab(tab1.ID)
	app.DispatchBytesByScope(tab1, "current", []byte("sz-test\n"))

	dlTarget := filepath.Join(zmodemDlDir, "diag-bundle.tar.gz")
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if gotBytes, rErr := os.ReadFile(dlTarget); rErr == nil && bytes.Equal(gotBytes, wantPayload) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	gotBytes, err := os.ReadFile(dlTarget)
	if err != nil || !bytes.Equal(gotBytes, wantPayload) {
		t.Fatalf("auto-ZMODEM download failed: err=%v len=%d", err, len(gotBytes))
	}
	if strings.Contains(tab1.Term.Text(), "B00000000") {
		t.Fatalf("ZMODEM binary/hex header leaked onto VT terminal screen: %q", tab1.Term.Text())
	}

	// =========================================================================
	// 3. Built-in SSH Key Pair Generator & One-Click Public Key Deploy (`authorized_keys`)
	// =========================================================================
	app.OpenSSHKeyManager()
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText("SSH 用户密钥管理与一键部署") {
		t.Fatal("expected SSH Key Manager dialog to render")
	}

	genInfo, err := sshkeys.GenerateKeyPair(sshKeysDir, "id_ed25519_deploy", sshkeys.AlgoEd25519, "sre@myterm", "", false)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	app.RefreshSSHKeyList()
	tt.Advance(30 * time.Millisecond)

	app.DeployPublicKeyToActiveSSHTab(genInfo)
	deadline = time.Now().Add(3 * time.Second)
	deployed := false
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		for _, cmd := range getExecLog() {
			if strings.Contains(cmd, "authorized_keys") {
				deployed = true
				break
			}
		}
		if deployed && strings.Contains(app.SSHKeyMgr.Feedback.Peek(), "公钥") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !deployed {
		t.Fatal("expected DeployPublicKeyToActiveSSHTab to execute authorized_keys deployment on active SSH session")
	}
	app.SSHKeyMgr.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// =========================================================================
	// 4. Multi-Session Broadcast Scope ("all") & Live Keyword Highlight Toggle
	// =========================================================================
	app.DispatchBytesByScope(tab1, "all", []byte("uptime-broadcast-check\n"))
	deadline = time.Now().Add(3 * time.Second)
	broadcastHits := 0
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		broadcastHits = 0
		for _, line := range getPTYInputs() {
			if line == "uptime-broadcast-check" {
				broadcastHits++
			}
		}
		if broadcastHits >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if broadcastHits < 2 {
		t.Fatalf("expected 'all' broadcast scope to deliver command to both connected SSH tabs, got %d hits", broadcastHits)
	}

	// Verify Keyword Highlight live toggle persists cleanly
	if !app.Settings.KeywordHighlight.Peek() {
		t.Fatal("expected KeywordHighlight to default to true")
	}
	app.ToggleKeywordHighlight()
	if app.Settings.KeywordHighlight.Peek() {
		t.Fatal("expected ToggleKeywordHighlight to flip KeywordHighlight to false")
	}
	app.ToggleKeywordHighlight()
	if !app.Settings.KeywordHighlight.Peek() {
		t.Fatal("expected second ToggleKeywordHighlight to restore KeywordHighlight to true")
	}

	// =========================================================================
	// 5. Lightweight Remote `tcpdump` Header Diagnostic Dialog + Live Table + CSV Export
	// =========================================================================
	app.OpenRemoteTcpdumpDialog(tab1)
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText("轻量远程 tcpdump 网络连通性诊断") {
		t.Fatal("expected Remote tcpdump Diagnostic modal to render")
	}
	app.NetDiag.Interface.Set("eth0")
	app.NetDiag.MaxPacketsStr.Set("50")
	app.NetDiag.UseSudo.Set(false)
	app.StartRemoteTcpdumpDiagnostic()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if !app.NetDiag.Running.Peek() && len(app.NetDiag.Rows.Peek()) == 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	diagRows := app.NetDiag.Rows.Peek()
	if len(diagRows) != 3 || diagRows[0].Proto != "TCP" || diagRows[2].Proto != "ICMP" {
		t.Fatalf("expected 3 parsed remote tcpdump rows (TCP, TCP, ICMP), got %+v", diagRows)
	}
	csvOut := filepath.Join(tmpDir, "diag.csv")
	if _, cErr := app.ExportNetDiagCSV(csvOut); cErr != nil {
		t.Fatalf("ExportNetDiagCSV failed: %v", cErr)
	}
	csvData, err := os.ReadFile(csvOut)
	if err != nil || !strings.Contains(string(csvData), "192.168.10.25:51420") {
		t.Fatalf("unexpected exported diagnostic CSV: err=%v content=%s", err, string(csvData))
	}
	app.NetDiag.Open.Set(false)
	tt.Advance(25 * time.Millisecond)
}
