/**
 * @file phase14_test.go
 * @brief End-to-end race-tested verification for Remote SSH Serial ports, Enumerated Hardware Device Picker, Cursor-Following IDE LSP Autocomplete, Folder-Organized Rich Snippets, and Cross-UI Linkages.
 * @ingroup workbench
 */
package workbench_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	terminal "myterm/pkg/vtterm"
	"github.com/scriptk1d/nothing/ui"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/workbench"
	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

func startPhase14RemoteSerialSSHServer(t *testing.T) (addr string, getRecordedCmds func() []string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pass) == "labpass" {
				return nil, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu   sync.Mutex
		cmds []string
	)

	sendExitStatus := func(ch ssh.Channel, code uint32) {
		var payload [4]byte
		binary.BigEndian.PutUint32(payload[:], code)
		_, _ = ch.SendRequest("exit-status", false, payload[:])
	}

	go func() {
		for {
			nc, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(raw net.Conn) {
				sConn, chans, reqs, hErr := ssh.NewServerConn(raw, srvCfg)
				if hErr != nil {
					return
				}
				defer sConn.Close()
				go ssh.DiscardRequests(reqs)

				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, inReqs, cErr := newCh.Accept()
					if cErr != nil {
						continue
					}
					go func(ch ssh.Channel, in <-chan *ssh.Request) {
						for r := range in {
							switch r.Type {
							case "pty-req", "window-change", "env":
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
							case "shell":
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								go func() {
									_, _ = ch.Write([]byte("\x1b[32mroot@rk-xczu15eg-gw\x1b[0m:\x1b[34m~\x1b[0m# "))
									buf := make([]byte, 512)
									for {
										n, rErr := ch.Read(buf)
										if n > 0 {
											mu.Lock()
											cmds = append(cmds, "SHELL:"+string(buf[:n]))
											mu.Unlock()
											_, _ = ch.Write(buf[:n])
										}
										if rErr != nil {
											_ = ch.Close()
											return
										}
									}
								}()
							case "exec":
								var execReq struct{ Command string }
								_ = ssh.Unmarshal(r.Payload, &execReq)
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								mu.Lock()
								cmds = append(cmds, execReq.Command)
								mu.Unlock()

								go func(cmdStr string) {
									// 1. Remote Serial Hardware Enumeration Probe
									if strings.Contains(cmdStr, "__SER__|") {
										out := strings.Join([]string{
											"__SER__|/dev/ttyACM0|Digilent|Xilinx Zynq UltraScale+ JTAG+UART|0403:6010|210351B7C92A|ftdi_sio|/dev/serial/by-id/usb-Digilent_Xilinx_210351B7C92A-if01",
											"__SER__|/dev/ttyUSB0|Silicon Labs|CP2102N USB to UART Bridge|10c4:ea60|AFDX-02|cp210x|/dev/serial/by-id/usb-Silicon_Labs_CP2102N_AFDX-02-if00-port0",
											"__SER__|/dev/ttyS0|||0000:0000||serial8250|",
										}, "\n") + "\n"
										_, _ = ch.Write([]byte(out))
										sendExitStatus(ch, 0)
										_ = ch.Close()
										return
									}

									// 2. Remote Host Telemetry Probe (keep quiet/clean)
									if strings.Contains(cmdStr, "@@UNAME@@") {
										_, _ = ch.Write([]byte("@@UNAME@@\nLinux rk-xczu15eg-gw 6.6.40-zynqmp aarch64\n"))
										sendExitStatus(ch, 0)
										_ = ch.Close()
										return
									}

									// 3. Remote DTR / RTS / Break ioctl one-shot command
									if !strings.Contains(cmdStr, "select.select") && (strings.Contains(cmdStr, "TIOCMBIS") || strings.Contains(cmdStr, "TIOCMBIC") || strings.Contains(cmdStr, "tcsendbreak")) {
										_, _ = ch.Write([]byte("OK\n"))
										sendExitStatus(ch, 0)
										_ = ch.Close()
										return
									}

									// 4. Live Bidirectional Remote Target Serial Bridge (`termios` / `stty` on `/dev/ttyUSB0` or `/dev/ttyACM0`)
									if strings.Contains(cmdStr, "/dev/ttyUSB0") || strings.Contains(cmdStr, "/dev/ttyACM0") {
										portTag := "/dev/ttyACM0"
										if strings.Contains(cmdStr, "/dev/ttyUSB0") {
											portTag = "/dev/ttyUSB0"
										}
										_, _ = ch.Write([]byte("U-Boot 2026.07-AFDX (" + portTag + " @ 115200 8N1 Ready)\r\nZynqMP> "))
										buf := make([]byte, 512)
										var lineBuf bytes.Buffer
										for {
											n, rErr := ch.Read(buf)
											if n > 0 {
												for _, b := range buf[:n] {
													if b == '\r' || b == '\n' {
														cmdLine := strings.TrimSpace(lineBuf.String())
														lineBuf.Reset()
														if cmdLine == "printenv board" {
															_, _ = ch.Write([]byte("\r\nboard=rk-xczu15eg-afdx-part7\r\nZynqMP> "))
														} else if cmdLine != "" {
															_, _ = ch.Write([]byte("\r\nACK:" + cmdLine + "\r\nZynqMP> "))
														}
													} else {
														lineBuf.WriteByte(b)
														_, _ = ch.Write([]byte{b})
													}
												}
											}
											if rErr != nil {
												sendExitStatus(ch, 0)
												_ = ch.Close()
												return
											}
										}
									}

									sendExitStatus(ch, 0)
									_ = ch.Close()
								}(execReq.Command)
							default:
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							}
						}
					}(ch, inReqs)
				}
			}(nc)
		}
	}()

	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		cp := make([]string, len(cmds))
		copy(cp, cmds)
		return cp
	}
}

func TestPhase14RemoteSerialHardwarePickerCursorFollowingLSPAndFolderSnippets(t *testing.T) {
	_ = terminal.Load()

	previewDir := os.Getenv("MYTERM_PREVIEW_DIR")
	sshAddr, getRecordedCmds := startPhase14RemoteSerialSSHServer(t)

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault_phase14.json")
	app.SetExperimentalFeatures(true)
	defer func() {
		app.RelayMgr.StopAll()
		app.StopAllTabBridges()
		app.TFTPServer.Stop()
		for _, tb := range app.Tabs.Peek() {
			tb.Shutdown()
		}
	}()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	app.ApplyBuiltinTheme("Catppuccin Mocha")
	app.SetLanguage("zh-CN")
	tt.Advance(40 * time.Millisecond)

	// =========================================================================
	// 1 & 2 & 5a. Active SSH Session -> 1-Click Remote Target Serial Hardware Picker
	//             Enumerating Associated USB/UART Devices Without Typing Strings!
	// =========================================================================
	sshURI := fmt.Sprintf("ssh://root:labpass@%s", sshAddr)
	sshTab := app.OpenProtocolSessionAsync("RK-XCZU15EG 网关", sshURI, "#10b981", workbench.ViewModeVT, nil, nil)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if sshTab.Session() != nil && !sshTab.Connecting.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if sshTab.Session() == nil {
		t.Fatal("expected SSH gateway session to connect")
	}
	tt.Advance(45 * time.Millisecond)

	// Right-click the SSH Terminal and verify "Connect Remote Serial on Host..." cross-feature linkage!
	termRect, ok := tt.Find("Terminal")
	if !ok {
		t.Fatal("expected interactive Terminal element")
	}
	tt.RightClickAt(ui.Point{X: termRect.X + termRect.W*0.45, Y: termRect.Y + termRect.H*0.45})
	tt.Advance(35 * time.Millisecond)

	if _, ok := tt.Find("连接此主机上的远程串口…"); !ok {
		t.Fatal("expected '连接此主机上的远程串口…' in SSH terminal right-click menu")
	}
	if _, ok := tt.Find("插入输入片段"); !ok {
		t.Fatal("expected '插入输入片段' submenu in terminal right-click menu")
	}
	if err := tt.Click("连接此主机上的远程串口…"); err != nil {
		t.Fatalf("Click '连接此主机上的远程串口…' failed: %v", err)
	}

	// Wait for live SSH remote serial hardware enumeration to populate device cards!
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if len(app.DraftState.SerialPicker.Ports.Peek()) == 3 && !app.DraftState.SerialPicker.Probing.Peek() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	ports := app.DraftState.SerialPicker.Ports.Peek()
	if len(ports) != 3 {
		t.Fatalf("expected 3 enumerated remote serial ports over SSH, got %d: %+v", len(ports), ports)
	}

	// Verify associated hardware metadata renders visually on the device picker cards!
	for _, hwText := range []string{
		"/dev/ttyACM0",
		"Xilinx Zynq UltraScale+ JTAG+UART",
		"/dev/ttyUSB0",
		"CP2102N USB to UART Bridge",
		"/dev/ttyS0",
	} {
		found := false
		for _, p := range ports {
			if p.Path == hwText || strings.Contains(p.SummaryLine(), hwText) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected enumerated serial metadata %q in picker ports %+v", hwText, ports)
		}
	}
	if _, ok := tt.Find("/dev/ttyACM0"); !ok {
		t.Fatal("expected enumerated '/dev/ttyACM0' card rendered in Serial Hardware Picker UI")
	}
	if _, ok := tt.Find("/dev/ttyUSB0"); !ok {
		t.Fatal("expected enumerated '/dev/ttyUSB0' card rendered in Serial Hardware Picker UI")
	}

	// Visually click the second enumerated device card (`/dev/ttyUSB0`) WITHOUT typing any string!
	if err := tt.Click("/dev/ttyUSB0"); err != nil {
		t.Fatalf("Click enumerated '/dev/ttyUSB0' card failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)

	if previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_phase14_remote_serial_hardware_picker.png"))
	}

	// Click "Connect Now" to open multiplexed remote serial session `serial-ssh://.../dev/ttyUSB0` over the live SSH gateway!
	if err := tt.Click("立即连接"); err != nil {
		t.Fatalf("Click '立即连接' for remote SSH serial port failed: %v", err)
	}

	var remoteSerialTab *workbench.TabSession
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		for _, tb := range app.Tabs.Peek() {
			if strings.HasPrefix(tb.RawURI, "serial-ssh://") && tb.Session() != nil && !tb.Connecting.Peek() {
				remoteSerialTab = tb
				break
			}
		}
		if remoteSerialTab != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if remoteSerialTab == nil {
		t.Fatalf("expected active 'serial-ssh://' tab to connect over bound SSH session")
	}
	if !strings.Contains(remoteSerialTab.RawURI, "/dev/ttyUSB0") {
		t.Fatalf("expected selected '/dev/ttyUSB0' in remote serial URI, got %q", remoteSerialTab.RawURI)
	}

	// Verify remote UART banner arrived in VT terminal + send interactive UART command + toggle remote DTR pin!
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if remoteSerialTab.Term != nil && strings.Contains(remoteSerialTab.Term.Text(), "U-Boot 2026.07-AFDX (/dev/ttyUSB0") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if remoteSerialTab.Term == nil || !strings.Contains(remoteSerialTab.Term.Text(), "U-Boot 2026.07-AFDX") {
		t.Fatalf("expected remote UART U-Boot banner in VT terminal, got %q", remoteSerialTab.Term.Text())
	}

	if ss, ok := remoteSerialTab.Session().(protocol.StreamSession); !ok {
		t.Fatal("expected StreamSession on remote serial tab")
	} else if _, err := ss.Write([]byte("printenv board\r")); err != nil {
		t.Fatalf("Write to remote SSH UART failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if strings.Contains(remoteSerialTab.Term.Text(), "board=rk-xczu15eg-afdx-part7") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(remoteSerialTab.Term.Text(), "board=rk-xczu15eg-afdx-part7") {
		t.Fatalf("expected remote UART response 'board=rk-xczu15eg-afdx-part7', got %q", remoteSerialTab.Term.Text())
	}

	// Toggle remote DTR pin (`DTR:1` -> `DTR:0`) and verify zero ugly remote Python scripts are spawned!
	if err := tt.Click("DTR:1"); err != nil {
		t.Fatalf("Click remote serial 'DTR:1' pill failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && remoteSerialTab.PinDTR.Peek() {
		tt.Advance(25 * time.Millisecond)
		time.Sleep(10 * time.Millisecond)
	}
	if remoteSerialTab.PinDTR.Peek() {
		t.Fatalf("expected remote serial DTR signal to toggle to false (DTR:0)")
	}
	sawAgentProbe := false
	for _, c := range getRecordedCmds() {
		if strings.Contains(c, "__MYAG_PROBE__") {
			sawAgentProbe = true
		}
		if strings.Contains(c, "python3 -u -c") || strings.Contains(c, "import os,fcntl") {
			t.Fatalf("REGRESSION: ugly remote python serial script executed over SSH: %s", c)
		}
	}
	if !sawAgentProbe {
		t.Fatalf("expected fileless memfd agent probe (__MYAG_PROBE__) over SSH, cmds=%v", getRecordedCmds())
	}

	// =========================================================================
	// 3. Cursor-Following IDE LSP-Style Autocomplete Popup (History + Snippet Merged!)
	// =========================================================================
	app.ActiveTabID.Set(sshTab.ID)
	tt.Advance(40 * time.Millisecond)

	// Populate command history + custom snippet with `docker` prefix so LSP popup merges BOTH History & Snippets!
	app.RecordCommandHistory(`docker compose -f prod-afdx.yml up -d --build`)
	app.RecordCommandHistory(`docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"`)
	app.RecordCommandHistory(`docker stats --no-stream`)
	app.CreateSnippetFolder("容器与集群/Docker运维")
	app.SaveOrUpdateSnippet(vault.QuickCommand{
		ID:          "snip-docker-logs",
		Label:       "追踪容器实时日志",
		Folder:      "容器与集群/Docker运维",
		Trigger:     "/dlogs",
		Description: "实时查看末尾 200 行容器日志",
		Payload:     "docker logs -f --tail=200 afdx-gateway",
		AppendLF:    true,
		LineEnding:  "lf",
	})

	// Position A: Near Top-Left of terminal (Row 0, short prompt `root@gw:~# doc`)
	sshTab.Term.Feed([]byte("\x1b[2J\x1b[Hroot@gw:~# doc"))
	tt.Advance(40 * time.Millisecond) // Let MakeTerminalCursorPainter capture exact top-left cursor coordinates!
	app.SyncTerminalPromptSuggestions(sshTab)
	tt.Advance(40 * time.Millisecond)

	termViewportRect, ok := tt.Find("Terminal")
	if !ok {
		t.Fatal("expected Terminal viewport rect")
	}
	popupRectA, ok := tt.Find("LSP Completion Popup")
	if !ok {
		t.Fatal("expected cursor-following 'LSP Completion Popup' to appear at Position A")
	}
	// Crucial check: at Row 0, popup MUST sit right below Row 0 (within 90px of terminal top), NOT stuck at the bottom of the 800px pane!
	if popupRectA.Y > termViewportRect.Y+105 {
		t.Fatalf("expected LSP popup at Row 0 to anchor right under top cursor (Y < %.1f), but got Y=%.1f (termRect=%+v)",
			termViewportRect.Y+105, popupRectA.Y, termViewportRect)
	}

	// Position B: Move cursor down 11 rows AND right by 30 columns (`root@rk-xczu15eg-prod-cluster:/srv/afdx/v2# doc`)
	var moveDown bytes.Buffer
	moveDown.WriteString("\r\n")
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&moveDown, "[%02d] eth0 rx_frames=%d crc_err=0 link=1000Mb/s\r\n", i, 12000+i*450)
	}
	moveDown.WriteString("\x1b[32mroot@rk-xczu15eg-prod-cluster\x1b[0m:\x1b[34m/srv/afdx/bitstreams/v2\x1b[0m# doc")
	sshTab.Term.Feed(moveDown.Bytes())
	tt.Advance(45 * time.Millisecond) // Paint cursor at Row 11, Col ~59
	app.SyncTerminalPromptSuggestions(sshTab)
	tt.Advance(45 * time.Millisecond)

	popupRectB, ok := tt.Find("LSP Completion Popup")
	if !ok {
		t.Fatal("expected cursor-following 'LSP Completion Popup' at Position B")
	}
	// Verify popup tracked the cursor BOTH downward (+140px+) AND rightward (+120px+)!
	if popupRectB.Y < popupRectA.Y+140 {
		t.Fatalf("expected LSP popup Y to follow cursor down by >140px (posA.Y=%.1f -> posB.Y=%.1f)", popupRectA.Y, popupRectB.Y)
	}
	if popupRectB.X < popupRectA.X+120 {
		t.Fatalf("expected LSP popup X to follow longer prompt rightward by >120px (posA.X=%.1f -> posB.X=%.1f)", popupRectA.X, popupRectB.X)
	}

	// Verify BOTH History and Snippet badges render inside the LSP popup, and navigate Down (#0 -> #1)!
	if _, ok := tt.Find("历史"); !ok {
		t.Fatal("expected '历史' kind badge inside LSP Completion Popup")
	}
	if _, ok := tt.Find("片段"); !ok {
		t.Fatal("expected '片段' kind badge inside LSP Completion Popup")
	}
	if !app.MoveLSPSuggestionSelection(sshTab, 1) || sshTab.TermSuggestionIdx.Peek() != 1 {
		t.Fatalf("expected MoveLSPSuggestionSelection(+1) to select index 1, got %d", sshTab.TermSuggestionIdx.Peek())
	}
	tt.Advance(35 * time.Millisecond)

	if previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_phase14_cursor_following_lsp_popup.png"))
	}

	// Test Bottom-Edge Auto-Flip: push cursor to the very bottom of the terminal viewport and verify FlippedAbove=true!
	var fillBottom bytes.Buffer
	for i := 0; i < 45; i++ {
		fmt.Fprintf(&fillBottom, "\r\nline-%02d-scroll", i)
	}
	fillBottom.WriteString("\r\nroot@gw:~# doc")
	sshTab.Term.Feed(fillBottom.Bytes())
	tt.Advance(45 * time.Millisecond)
	app.SyncTerminalPromptSuggestions(sshTab)
	tt.Advance(45 * time.Millisecond)
	anchorBottom := sshTab.TermCursorAnchor.Peek()
	if !anchorBottom.FlippedAbove || anchorBottom.Top >= anchorBottom.CursorY {
		t.Fatalf("expected LSP popup at bottom row to flip cleanly ABOVE cursor, got anchor=%+v", anchorBottom)
	}

	// Accept completion via Tab / AcceptLSPSuggestionAt(0)
	if !app.AcceptLSPSuggestionAt(sshTab, 0) {
		t.Fatal("expected AcceptLSPSuggestionAt(0) to complete active candidate")
	}
	tt.Advance(45 * time.Millisecond)

	// =========================================================================
	// 4 & 5b/5c. Folder-Organized Comprehensive Input Snippets + `{{var=default}}`
	//            Template Variables + Filer `cd` -> Terminal Linkage
	// =========================================================================
	app.RevealPanel(workbench.PanelQuickBar)
	app.CreateSnippetFolder("FPGA板卡调试/U-Boot烧录")
	app.SaveOrUpdateSnippet(vault.QuickCommand{
		ID:          "snip-uboot-tftp",
		Label:       "TFTP 加载 AFDX 比特流",
		Folder:      "FPGA板卡调试/U-Boot烧录",
		Trigger:     "/tftpbit",
		Description: "通过 TFTP 下载比特流至 DDR 指定地址",
		Payload:     "tftpboot {{addr=0x10000000}} {{tftp_ip=172.16.7.1}}:{{bitfile=afdx_es_core.bit}}",
		AppendLF:    true,
		LineEnding:  "crlf",
	})
	tt.Advance(40 * time.Millisecond)

	// Verify nested snippet folder hierarchy renders in Quick Commands panel!
	for _, snipUI := range []string{"FPGA板卡调试", "U-Boot烧录", "TFTP 加载 AFDX 比特流", "/tftpbit"} {
		if _, ok := tt.Find(snipUI); !ok {
			t.Fatalf("expected %q in folder-organized Snippet Library panel", snipUI)
		}
	}

	// Verify Vault round-trip persistence of SnippetFolders & comprehensive QuickCommand fields!
	snipVaultBundle := filepath.Join(t.TempDir(), "phase14_snippets.mytermvault")
	if _, err := app.ExportVaultBackupToFile(snipVaultBundle, "snip-vault-2026", false); err != nil {
		t.Fatalf("ExportVaultBackupToFile failed: %v", err)
	}
	reloadedApp := workbench.NewAppState()
	reloadedApp.VaultPath = filepath.Join(t.TempDir(), "reloaded_vault.json")
	if _, _, err := reloadedApp.ImportVaultBackupFromFile(snipVaultBundle, "snip-vault-2026", false); err != nil {
		t.Fatalf("ImportVaultBackupFromFile failed: %v", err)
	}
	foundReloadedSnip := false
	for _, qc := range reloadedApp.QuickCommands.Peek() {
		if qc.Label == "TFTP 加载 AFDX 比特流" && qc.Folder == "FPGA板卡调试/U-Boot烧录" && qc.Trigger == "tftpbit" && qc.LineEnding == "crlf" {
			foundReloadedSnip = true
			break
		}
	}
	if !foundReloadedSnip {
		t.Fatalf("expected rich snippet metadata (Folder, Trigger, LineEnding) to persist in Vault, got %+v", reloadedApp.QuickCommands.Peek())
	}

	// Switch active tab to Remote Serial UART and double-click the parameterized snippet `TFTP Load Bitstream`!
	app.ActiveTabID.Set(remoteSerialTab.ID)
	tt.Advance(35 * time.Millisecond)
	rSnip, okSnip := tt.Find("TFTP 加载 AFDX 比特流")
	if !okSnip {
		t.Fatal("expected parameterized snippet 'TFTP 加载 AFDX 比特流' visible in QuickBar")
	}
	ptSnip := ui.Point{X: rSnip.X + 12, Y: rSnip.Y + rSnip.H/2}
	tt.ClickCount(ptSnip, 1)
	tt.ClickCount(ptSnip, 2)
	tt.Advance(40 * time.Millisecond)

	if !app.SnippetDialog.VarPromptOpen.Peek() {
		t.Fatal("expected Template Variable Prompt dialog to open for '{{addr=...}}' parameterized snippet")
	}
	if _, ok := tt.Find("tftpboot 0x10000000 172.16.7.1:afdx_es_core.bit"); !ok {
		t.Fatal("expected live expanded command preview inside Snippet Variable Prompt modal")
	}

	if previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_phase14_snippet_folders_and_vars.png"))
	}

	// Execute parameterized snippet via "Expand & Send" and verify remote UART receives the expanded command!
	if err := tt.Click("替换参数并发送"); err != nil {
		t.Fatalf("Click '填入并执行' in Snippet Variable modal failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if strings.Contains(remoteSerialTab.Term.Text(), "ACK:tftpboot 0x10000000 172.16.7.1:afdx_es_core.bit") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(remoteSerialTab.Term.Text(), "ACK:tftpboot 0x10000000 172.16.7.1:afdx_es_core.bit") {
		t.Fatalf("expected expanded parameterized snippet to execute on remote serial UART, got %q", remoteSerialTab.Term.Text())
	}

	// Verify Filer <-> Active Terminal `cd` directory jump linkage!
	app.ActiveTabID.Set(sshTab.ID)
	tt.Advance(30 * time.Millisecond)
	app.JumpActiveTerminalToFilerDir("/opt/afdx/bitstreams")
	deadline = time.Now().Add(2 * time.Second)
	sawFilerCD := false
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		for _, c := range getRecordedCmds() {
			if strings.Contains(c, "SHELL:") && strings.Contains(c, "cd '/opt/afdx/bitstreams'") {
				sawFilerCD = true
				break
			}
		}
		if sawFilerCD {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !sawFilerCD {
		t.Fatalf("expected Filer 'cd' linkage to send \"cd '/opt/afdx/bitstreams'\" to active SSH terminal, cmds=%v", getRecordedCmds())
	}
}
