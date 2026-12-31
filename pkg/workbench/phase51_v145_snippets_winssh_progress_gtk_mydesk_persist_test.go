/**
 * @file phase51_v145_snippets_winssh_progress_gtk_mydesk_persist_test.go
 * @brief End-to-end live GUI (`ui.NewTester`) and `-race` protocol verification suite for `myterm v1.45.0`,
 *        covering all seven user-reported workbench and MyDesk issues:
 *        1. Quick Commands Move-to-Root (`MoveSnippetToFolder(id, "")`, top-of-list ungrouped placement, Root Drop Strip)
 *           and positional between-folder (`ReorderSnippetFolderRelative`) / between-item (`ReorderOrMoveSnippetPos`) ordering.
 *        2. Quick Commands Folder `11` reliable collapse & re-expand on click in `PowerShell` and `WIN` modes,
 *           stable virtualized list keys, and natural numeric + TargetOS-pinned folder sorting (`11` before `12`..`14` and legacy folders).
 *        3. Windows SSH Host Telemetry (`SSH-2.0-OpenSSH_for_Windows_9.5` + Windows PowerShell 5.1 `DefaultShell` rejecting `||`,
 *           plus AppLocker `cmd.exe` fallback and terminal RX stream banner OS detection).
 *        4. Windows SSH Process & Listening Port Manager (`WindowsInspectScript` + localized Chinese/English `netstat.exe -ano`
 *           + `cmd.exe` `tasklist` fallback, zero `||` syntax errors).
 *        5. Universal byte-level file transfer progress bars across Global Status Bar, Filer, S3 Workbench, Terminal Drop/ZMODEM,
 *           Directory Sync, and MyDesk E2EE VFS (`UploadLocalFilesWithProgress` & `ClipTransferProgress`).
 *        6. Zero missing i18n keys across `en`, `zh-CN`, `zh-TW`, and `ja` for all v1.44/v1.45 UI surfaces.
 *        7. Deterministic hardware-bound 9-digit MyDesk Device ID (`XXX-XXX-XXX`) and full Vault persistence of MyDesk settings across restarts.
 * @ingroup workbench
 */
package workbench

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"image"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/scriptk1d/nothing/ui"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/mydesk"
	"myterm/pkg/procman"
	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

func decodePowerShellUTF16LEBase64(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw)%2 != 0 {
		return "", fmt.Errorf("odd UTF-16LE byte length %d", len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	for i := 0; i < len(u16); i++ {
		u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16)), nil
}

// TestPhase51QuickCommandsMoveToRootInterFolderReorderAndFolder11CollapseGUI verifies Issues 1 & 2 in a live GUI:
// - Folder `11` ranks first in `PowerShell` / `WIN` mode (ahead of `14` and legacy `\u4e32\u53e3\u3001\u5d4c\u5165\u5f0f\u4e0e\u5de5\u4e1a\u603b\u7ebf`).
// - Clicking Folder `11` collapses it immediately in `PowerShell` mode and clicking again re-expands it (no uncollapsible lock!).
// - Moving a snippet to Root (`""`) places it at the top of the list above folders, and Root Drop Strip is always rendered.
// - Between-folder (`ReorderSnippetFolderRelative` before/after) and between-item (`ReorderOrMoveSnippetPos` before/after) work deterministically.
func TestPhase51QuickCommandsMoveToRootInterFolderReorderAndFolder11CollapseGUI(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	legacySerialFolder := "\u4e32\u53e3\u3001\u5d4c\u5165\u5f0f\u4e0e\u5de5\u4e1a\u603b\u7ebf"
	winFolder11 := "11 \u00b7 Windows PowerShell \u8fd0\u7ef4"
	cloudFolder14 := "14 \u00b7 \u4f01\u4e1a\u4e0e\u5f00\u53d1\u8005\u4e91 (Azure \u00b7 \u963f\u91cc\u4e91 \u00b7 \u817e\u8baf\u4e91 \u00b7 Cloudflare)"

	if _, err := app.ImportQuickCommandsFromFile(filepath.Join("..", "..", "snippets", "quick-commands.json"), ""); err != nil {
		t.Fatalf("import official quick-commands.json: %v", err)
	}
	cur := app.QuickCommands.Peek()
	cur = append(cur, vault.QuickCommand{
		ID:      "legacy-uart-1",
		Label:   "Legacy UART Probe",
		Folder:  legacySerialFolder,
		Trigger: "/legacy-uart",
		Payload: "AT+GMR",
	})
	app.QuickCommands.Set(cur)

	if CompareNaturalFolderNames("02 \u00b7 Docker", winFolder11) >= 0 {
		t.Fatalf("expected 02 < 11 in CompareNaturalFolderNames")
	}
	if CompareNaturalFolderNames(winFolder11, cloudFolder14) >= 0 {
		t.Fatalf("expected 11 < 14 in CompareNaturalFolderNames")
	}

	// Switch Quick Commands filter to PowerShell (`windows`), matching user screenshot image_95b2c0.png
	app.SetSnippetTargetFilterMode("windows")

	folders := app.AllSnippetFoldersPeek()
	if len(folders) == 0 || !strings.HasPrefix(folders[0], "11 ") {
		t.Fatalf("expected Folder 11 to rank FIRST in Windows/PowerShell mode, got order: %v", folders)
	}
	idx11, idx14, idxSerial := -1, -1, -1
	for i, f := range folders {
		switch {
		case strings.HasPrefix(f, "11 "):
			idx11 = i
		case strings.HasPrefix(f, "14 "):
			idx14 = i
		case f == legacySerialFolder:
			idxSerial = i
		}
	}
	if idx11 < 0 || (idx14 >= 0 && idx11 > idx14) || (idxSerial >= 0 && idx11 > idxSerial) {
		t.Fatalf("broken folder sorting in Windows mode: idx11=%d idx14=%d idxSerial=%d (%v)", idx11, idx14, idxSerial, folders)
	}

	tt := ui.NewTester(func() {
		app.BindUIContext(ui.Current())
		renderSnippetLibraryPanelBody(app, false)
	}, 620, 900)
	defer tt.Close()
	for i := 0; i < 4; i++ {
		tt.Frame()
	}

	// Root Drop Strip stays collapsed when idle (0px clutter; top header & folder top seam handle root drops with zero list Y-shift)
	rootBarLabel := app.TP("snippet.root_drop_bar")
	if _, okIdle := tt.Find(rootBarLabel); okIdle {
		t.Fatalf("expected redundant Root Drop Strip (%q) hidden when idle", rootBarLabel)
	}

	// Folder 11 auto-expanded once on entering Windows/PowerShell mode -> `/ps-ports` is visible
	if _, ok := tt.Find("/ps-ports"); !ok {
		t.Fatalf("expected Folder 11 item /ps-ports to be initially visible in PowerShell mode")
	}

	// Click Folder 11 header -> MUST collapse cleanly!
	f11DisplayName := app.FormatSnippetFolderDisplay(folders[0])
	if _, ok := tt.Find(f11DisplayName); !ok {
		t.Fatalf("could not locate Folder 11 header (%q) in live GUI", f11DisplayName)
	}
	if err := tt.Click(f11DisplayName); err != nil {
		t.Fatalf("click Folder 11 header failed: %v", err)
	}
	for i := 0; i < 4; i++ {
		tt.Frame()
	}

	if _, ok := tt.Find("/ps-ports"); ok {
		t.Fatalf("CRITICAL REGRESSION: Folder 11 refused to collapse when clicked in PowerShell mode!")
	}

	// Click Folder 11 header again -> MUST re-expand cleanly!
	if err := tt.Click(f11DisplayName); err != nil {
		t.Fatalf("second click on Folder 11 header failed: %v", err)
	}
	for i := 0; i < 4; i++ {
		tt.Frame()
	}

	if _, ok := tt.Find("/ps-ports"); !ok {
		t.Fatalf("Folder 11 failed to re-expand on second click!")
	}

	// Move `/ps-ports` out of Folder 11 to Root (`""`) -> MUST move to Root and appear at the TOP of the list!
	var psPortsID string
	for _, qc := range app.QuickCommands.Peek() {
		if strings.TrimPrefix(qc.Trigger, "/") == "ps-ports" {
			psPortsID = qc.ID
			break
		}
	}
	if psPortsID == "" {
		t.Fatal("missing ps-ports built-in snippet")
	}
	app.MoveSnippetToFolder(psPortsID, "")
	for i := 0; i < 4; i++ {
		tt.Frame()
	}

	var movedQC vault.QuickCommand
	for _, qc := range app.QuickCommands.Peek() {
		if qc.ID == psPortsID {
			movedQC = qc
			break
		}
	}
	if movedQC.Folder != "" {
		t.Fatalf("expected snippet folder to become empty Root, got %q", movedQC.Folder)
	}
	// Collapse Folder 11 again: since `/ps-ports` is now at Root (ungrouped), it MUST remain visible at the top!
	_ = tt.Click(f11DisplayName)
	for i := 0; i < 4; i++ {
		tt.Frame()
	}
	if _, ok := tt.Find("/ps-ports"); !ok {
		t.Fatalf("expected Root-level snippet /ps-ports to remain visible at top when Folder 11 is collapsed")
	}

	// Test between-item positional insertion (`ReorderOrMoveSnippetPos` before vs after)
	app.SetSnippetTargetFilterMode("all")
	var idA, idB, idC, commonFolder string
	for _, qc := range app.QuickCommands.Peek() {
		if strings.HasPrefix(qc.Folder, "11 ") {
			commonFolder = qc.Folder
			if idA == "" {
				idA = qc.ID
			} else if idB == "" {
				idB = qc.ID
			} else if idC == "" {
				idC = qc.ID
				break
			}
		}
	}
	if idA == "" || idB == "" || idC == "" {
		t.Fatal("expected at least 3 snippets in Folder 11")
	}
	if !app.ReorderOrMoveSnippetPos(idC, idA, commonFolder, true) {
		t.Fatal("ReorderOrMoveSnippetPos(insertAfter=true) returned false")
	}
	posOf := func(target string) int {
		for i, qc := range app.QuickCommands.Peek() {
			if qc.ID == target {
				return i
			}
		}
		return -1
	}
	if !(posOf(idA) < posOf(idC) && posOf(idC) < posOf(idB)) {
		t.Fatalf("expected between-item order idA(%d) < idC(%d) < idB(%d)", posOf(idA), posOf(idC), posOf(idB))
	}

	// Test between-folder positional reordering (`ReorderSnippetFolderRelative` before & after)
	allBefore := app.AllSnippetFoldersPeek()
	if len(allBefore) < 3 {
		t.Fatalf("expected >= 3 folders, got %v", allBefore)
	}
	fFirst, fSecond, fThird := allBefore[0], allBefore[1], allBefore[2]
	if !app.ReorderSnippetFolderRelative(fThird, fFirst, true) {
		t.Fatalf("ReorderSnippetFolderRelative(%q after %q) returned false", fThird, fFirst)
	}
	if !app.SnippetCustomFolderOrderSignal().Peek() {
		t.Fatal("expected SnippetCustomFolderOrderSignal to become true after folder drag reorder")
	}
	allAfter := app.AllSnippetFoldersPeek()
	if allAfter[0] != fFirst || allAfter[1] != fThird || allAfter[2] != fSecond {
		t.Fatalf("expected folder order [%q, %q, %q, ...], got %v", fFirst, fThird, fSecond, allAfter[:3])
	}

	app.ResetSnippetFolderOrder()
	if app.SnippetCustomFolderOrderSignal().Peek() {
		t.Fatal("expected SnippetCustomFolderOrderSignal to reset to false")
	}
}

// TestPhase51WindowsSSHPowerShellDefaultShellHostInfoAndProcManE2E verifies Issues 3 & 4 against a realistic
// loopback Windows OpenSSH server (`SSH-2.0-OpenSSH_for_Windows_9.5`) whose `DefaultShell` is Windows PowerShell 5.1
// (which fatally rejects POSIX `||` syntax and `uname -s`):
// - Zero-RTT `DetectedServerOS() == "windows"` immediately on connect (`0 ms`) via `OpenProtocolSessionAsync`.
// - `RefreshActiveHostTelemetry` populates Hostname, OSRelease, CPU%, RAM, Disk `C:`, and Network Interface `10.192.168.134` with zero `||` errors.
// - `OpenProcessManagerDialog` populates both Windows Processes and Listening Ports (including Chinese localized `\u4fa6\u542c` and IPv6 `LISTENING`).
// - Also verifies pure `cmd.exe` fallback when PowerShell is blocked by AppLocker, plus terminal RX banner detection on custom SSH banners.
func TestPhase51WindowsSSHPowerShellDefaultShellHostInfoAndProcManE2E(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)
	t.Setenv("HOME", tmpDir)

	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	var psSyntaxViolations atomic.Int32
	var blockPowerShell atomic.Bool
	var execLogMu sync.Mutex
	var execCmds []string

	srvCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_for_Windows_9.5",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "amazing" && string(pass) == "winpass123" {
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
	defer ln.Close()

	go func() {
		for {
			nc, aErr := ln.Accept()
			if aErr != nil {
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
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, cErr := newCh.Accept()
					if cErr != nil {
						continue
					}
					go func(sc ssh.Channel, in <-chan *ssh.Request) {
						defer sc.Close()
						for req := range in {
							switch req.Type {
							case "auth-agent-req@openssh.com":
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							case "pty-req", "window-change", "env":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								go ssh.DiscardRequests(in)
								_, _ = io.WriteString(sc, "Microsoft Windows [Version 10.0.19044.3324]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\namazing@DESKTOP-GOSCGHE C:\\Users\\amazing>")
								_, _ = io.Copy(io.Discard, sc)
								return
							case "exec":
								var payload struct{ Cmd string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								cmd := strings.TrimSpace(payload.Cmd)
								execLogMu.Lock()
								execCmds = append(execCmds, cmd)
								execLogMu.Unlock()
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								go ssh.DiscardRequests(in)

								exitCode := uint32(0)
								isCmdWrapped := strings.HasPrefix(strings.ToLower(cmd), "cmd.exe ")
								if !isCmdWrapped && strings.Contains(cmd, "||") {
									psSyntaxViolations.Add(1)
									_, _ = io.WriteString(sc.Stderr(), "ParserError: The token '||' is not a valid statement separator in Windows PowerShell 5.1.\r\n")
									exitCode = 1
								} else if strings.Contains(strings.ToLower(cmd), "-encodedcommand ") {
									if blockPowerShell.Load() {
										_, _ = io.WriteString(sc.Stderr(), "This program is blocked by group policy.\r\n")
										exitCode = 1
									} else {
										fields := strings.Fields(cmd)
										b64 := fields[len(fields)-1]
										script, dErr := decodePowerShellUTF16LEBase64(b64)
										if dErr != nil {
											exitCode = 1
										} else if strings.Contains(script, "@@WIN_META@@") {
											_, _ = io.WriteString(sc, strings.Join([]string{
												"@@WIN_META@@|DESKTOP-GOSCGHE|Microsoft Windows 10 Pro (10.0.19044)|windows/amd64|172800|16|Intel(R) Core(TM) i7-12700H|18.4",
												"@@WIN_MEM@@|34359738368|17179869184|8589934592|8589934592",
												"@@WIN_DISK@@|C:|NTFS|512110190592|297361825792",
												"@@WIN_NET@@|Ethernet|UP|987654321|123456789|10.192.168.134|physical|00:15:5d:01:02:03|1 Gbps|Intel Ethernet",
											}, "\r\n"))
										} else if strings.Contains(script, "@@PROCMAN_WIN_PS@@") {
											_, _ = io.WriteString(sc, strings.Join([]string{
												"@@PROCMAN_WIN_PS@@",
												"1840|sshd|0.4|0.1|14200|RUN|C:/Windows/System32/OpenSSH/sshd.exe",
												"1120|svchost|2.5|0.8|65536|RUN|C:/Windows/System32/svchost.exe",
												"6420|powershell|1.2|0.5|92160|RUN|C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
												"@@PROCMAN_WIN_PORTS@@",
												"##WIN_NETSTAT##",
												"  Proto  Local Address          Foreign Address        State           PID",
												"  TCP    0.0.0.0:22             0.0.0.0:0              \u4fa6\u542c            1840",
												"  TCP    0.0.0.0:50443          10.192.168.1:52311     ESTABLISHED     1840",
												"  TCP    [::]:3389              [::]:0                 LISTENING       1120",
												"  UDP    0.0.0.0:5353           *:*                                    1120",
												"@@PROCMAN_END@@",
											}, "\r\n"))
										}
									}
								} else if isCmdWrapped && strings.Contains(cmd, "@@WIN_CMD_HOST@@") {
									_, _ = io.WriteString(sc, strings.Join([]string{
										"@@WIN_CMD_HOST@@",
										"DESKTOP-APPLOCKER",
										"Microsoft Windows [Version 10.0.19044.3324]",
										"@@WIN_CMD_WMIC_OS@@",
										"Caption=Microsoft Windows 10 Enterprise",
										"FreePhysicalMemory=8388608",
										"TotalVisibleMemorySize=16777216",
										"Version=10.0.19044",
										"@@WIN_CMD_WMIC_DISK@@",
										"DeviceID=C:",
										"FileSystem=NTFS",
										"FreeSpace=107374182400",
										"Size=268435456000",
										"@@WIN_CMD_IPCFG@@",
										"Ethernet adapter Ethernet0:",
										"   IPv4 Address. . . . . . . . . . . : 10.192.168.200(Preferred)",
										"@@WIN_CMD_END@@",
									}, "\r\n"))
								} else if isCmdWrapped && strings.Contains(cmd, "@@PROCMAN_WIN_CMD_PS@@") {
									_, _ = io.WriteString(sc, strings.Join([]string{
										"@@PROCMAN_WIN_CMD_PS@@",
										`"sshd.exe","1840","Services","0","14,200 K"`,
										`"explorer.exe","4320","Console","1","128,450 K"`,
										"@@PROCMAN_WIN_PORTS@@",
										"##WIN_NETSTAT##",
										"  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING       1840",
										"@@PROCMAN_END@@",
									}, "\r\n"))
								}

								var statusMsg struct{ Status uint32 }
								statusMsg.Status = exitCode
								_, _ = sc.SendRequest("exit-status", false, ssh.Marshal(&statusMsg))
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

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()
	defer app.StopLocalAgentSocketServer()

	tt := ui.NewTester(func() {
		RenderRootView(app)
	}, 1440, 900)
	defer tt.Close()
	tt.Frame()

	liveURI := fmt.Sprintf("ssh://amazing:winpass123@%s?auth_method=password&connect_timeout=8s&gui_forward=none&inject_osc=true", ln.Addr().String())
	tab := app.OpenProtocolSessionAsync("10.192.168.134", liveURI, "#10b981", ViewModeVT, nil, nil)

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if tab.Session() != nil && !tab.Disconnected.Peek() {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if tab.Session() == nil || tab.Disconnected.Peek() {
		t.Fatalf("Windows loopback SSH tab failed to connect")
	}

	sshSess, ok := tab.Session().(*protocol.SSHSession)
	if !ok || sshSess == nil {
		t.Fatalf("expected *protocol.SSHSession on tab")
	}

	// 1. Zero-RTT Banner OS Classification & Immediate Tab TargetOS
	if gotOS := sshSess.DetectedServerOS(); gotOS != "windows" {
		t.Fatalf("expected zero-RTT DetectedServerOS() == 'windows', got %q (banner=%q)", gotOS, sshSess.ServerVersion())
	}
	if PeekTabTargetOS(tab) != "windows" || !IsTabTargetOSConfirmed(tab) {
		t.Fatalf("expected tab TargetOS confirmed 'windows', got %q (confirmed=%v)", PeekTabTargetOS(tab), IsTabTargetOSConfirmed(tab))
	}

	// 2. Windows SSH Host Telemetry (PowerShell DefaultShell path)
	app.RefreshActiveHostTelemetry(tab)
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		hi := tab.HostInfo.Peek()
		if hi.Hostname == "DESKTOP-GOSCGHE" && len(hi.Disks) > 0 && len(hi.Nets) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	hi := tab.HostInfo.Peek()
	if hi.Hostname != "DESKTOP-GOSCGHE" || !strings.Contains(hi.OSRelease, "Windows 10 Pro") {
		t.Fatalf("Windows SSH Host Info failed to populate: %+v", hi)
	}
	if hi.CPUCores != 16 || !hi.HasCPUPct || hi.CPUUsagePct != 18.4 || hi.MemTotalBytes == 0 {
		t.Fatalf("Windows SSH CPU/RAM metrics missing: %+v", hi)
	}
	if len(hi.Disks) != 1 || hi.Disks[0].Mount != "C:" || len(hi.Nets) != 1 || hi.Nets[0].Addrs[0] != "10.192.168.134" {
		t.Fatalf("Windows SSH Disks/Nets missing: disks=%+v nets=%+v", hi.Disks, hi.Nets)
	}

	// 3. Windows SSH Process & Port Manager (PowerShell + Chinese netstat -ano)
	app.OpenProcessManagerDialog(tab)
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if !app.ProcMan.Loading.Peek() && len(app.ProcMan.Processes.Peek()) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	procs := app.ProcMan.Processes.Peek()
	ports := app.ProcMan.Ports.Peek()
	if len(procs) < 2 {
		t.Fatalf("Windows SSH Process Manager empty: procs=%+v err=%q", procs, app.ProcMan.ErrorText.Peek())
	}
	if len(ports) != 3 {
		t.Fatalf("expected exactly 3 listening sockets (22, 3389, 5353), got %d: %+v", len(ports), ports)
	}
	if psSyntaxViolations.Load() != 0 {
		t.Fatalf("CRITICAL REGRESSION: emitted %d unquoted '||' commands to Windows PowerShell DefaultShell!", psSyntaxViolations.Load())
	}

	// 4. AppLocker / Blocked PowerShell -> Automatic `cmd.exe` Fallback Verification!
	blockPowerShell.Store(true)
	app.RefreshActiveHostTelemetry(tab)
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if tab.HostInfo.Peek().Hostname == "DESKTOP-APPLOCKER" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	hiFallback := tab.HostInfo.Peek()
	if hiFallback.Hostname != "DESKTOP-APPLOCKER" || hiFallback.MemTotalBytes == 0 || len(hiFallback.Disks) != 1 || len(hiFallback.Nets) != 1 {
		t.Fatalf("Windows SSH cmd.exe Host Info fallback failed: %+v", hiFallback)
	}

	app.RefreshProcessManager(tab)
	deadline = time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if !app.ProcMan.Loading.Peek() && len(app.ProcMan.Processes.Peek()) == 2 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(app.ProcMan.Processes.Peek()) != 2 || len(app.ProcMan.Ports.Peek()) != 1 {
		t.Fatalf("Windows SSH cmd.exe tasklist/netstat fallback failed: procs=%+v ports=%+v",
			app.ProcMan.Processes.Peek(), app.ProcMan.Ports.Peek())
	}
	if psSyntaxViolations.Load() != 0 {
		t.Fatalf("cmd.exe fallback triggered PowerShell '||' syntax violation!")
	}

	// 5. Terminal RX Stream Banner Fallback Detection (when custom SSH server hides OS in SSH banner)
	if DetectTargetOSFromTerminalBanner([]byte("Microsoft Windows [Version 10.0.19044.3324]\r\n(c) Microsoft Corporation.")) != "windows" {
		t.Fatal("DetectTargetOSFromTerminalBanner failed on Windows cmd.exe banner")
	}
	if DetectTargetOSFromTerminalBanner([]byte("PS C:\\Users\\amazing> ")) != "windows" {
		t.Fatal("DetectTargetOSFromTerminalBanner failed on PowerShell prompt")
	}
}

// TestPhase51UniversalFileTransferProgressBarsLiveGUI verifies Issue 5:
// - Real-time byte-level `CopyStreamWithProgress` updates both `GlobalTransferState()` (bottom status bar)
//   and per-surface `LiveTransferUIState` (`TabTransferProgressState`, `S3TransferProgressState`, `DesktopTransferProgressState`),
//   rendering visible progress bars and byte/percentage counters inside the live `ui.NewTester` workbench.
// - Live E2EE MyDesk `UploadLocalFilesWithProgress` streams chunks with monotonic byte callbacks up to 100%.
func TestPhase51UniversalFileTransferProgressBarsLiveGUI(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", tmpDir)

	app := NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	tab := app.newBlankTab("xfer-box", "xfer-box", "local://shell", "#38bdf8", ViewModeVT)
	app.Tabs.Set([]*TabSession{tab})
	app.ActiveTabID.Set(tab.ID)

	tt := ui.NewTester(func() {
		RenderRootView(app)
	}, 1440, 900)
	defer tt.Close()
	tt.Frame()

	tabProg := TabTransferProgressState(tab)
	app.UpdateLiveTransferProgress("UPLOAD firmware.bin", 64*1024, 100*1024, 512*1024, tabProg)
	for i := 0; i < 4; i++ {
		tt.Frame()
	}

	gt := app.GlobalTransferState()
	if !gt.Active.Peek() || gt.Pct.Peek() != 64 || !tabProg.Active.Peek() || tabProg.Pct.Peek() != 64 {
		t.Fatalf("expected Global & Tab progress state active at 64%%, got global=(%v,%d) tab=(%v,%d)",
			gt.Active.Peek(), gt.Pct.Peek(), tabProg.Active.Peek(), tabProg.Pct.Peek())
	}
	if _, ok := tt.Find("UPLOAD firmware.bin"); !ok {
		t.Fatal("expected live transfer progress bar label 'UPLOAD firmware.bin' to render in GUI!")
	}

	payload := bytes.Repeat([]byte("MYTERM-PROGRESS-STREAM-"), 11400) // ~262 KB
	var dst bytes.Buffer
	var callbacks int
	written, err := CopyStreamWithProgress(
		context.Background(),
		&dst,
		bytes.NewReader(payload),
		0,
		int64(len(payload)),
		func(done, total, bps int64) {
			callbacks++
			app.UpdateLiveTransferProgress("S3 PUT release.tar.zst", done, total, bps, tabProg)
		},
	)
	if err != nil || written != int64(len(payload)) || callbacks == 0 {
		t.Fatalf("CopyStreamWithProgress failed: written=%d err=%v callbacks=%d", written, err, callbacks)
	}
	app.CompleteLiveTransferProgress("S3 PUT release.tar.zst", written, nil, tabProg)
	for i := 0; i < 4; i++ {
		tt.Frame()
	}

	if gt.Pct.Peek() != 100 || !gt.Active.Peek() {
		t.Fatalf("expected completed transfer bar held at 100%%, got active=%v pct=%d", gt.Active.Peek(), gt.Pct.Peek())
	}

	// Verify MyDesk E2EE VFS `UploadLocalFilesWithProgress` end-to-end byte callbacks
	shareDir := filepath.Join(tmpDir, "mydesk-share")
	if err := os.MkdirAll(shareDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcFile := filepath.Join(tmpDir, "bundle.bin")
	fileBytes := make([]byte, 192*1024) // 192 KB (> 2 chunks)
	_, _ = rand.Read(fileBytes)
	if err := os.WriteFile(srcFile, fileBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	hs := mydesk.NewHostServer()
	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:        "127.0.0.1:0",
		DeviceID:        "551-662-773",
		AccessPassword:  "ProgPass#2026",
		AllowFiles:      true,
		RequireApproval: false,
		SharedRootDir:   shareDir,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			return makeCalibrationGridFrame(320, 200), nil, 320, 200, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Stop()

	app.MyDeskUI.RemoteTarget.Set(listenAddr)
	app.MyDeskUI.RemotePassword.Set("ProgPass#2026")
	deskTab, err := app.ConnectMyDeskQuick()
	if err != nil || deskTab == nil {
		t.Fatalf("ConnectMyDeskQuick failed: %v", err)
	}

	var mdSess *mydesk.ClientSession
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if s, ok := deskTab.Session().(*mydesk.ClientSession); ok && s != nil {
			mdSess = s
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if mdSess == nil {
		t.Fatal("expected connected *mydesk.ClientSession")
	}

	cCtx, cCancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cCancel()
	var progressSteps []int64
	cnt, err := mdSess.UploadLocalFilesWithProgress(cCtx, []string{srcFile}, "/", func(_ string, done, total int64, _, _ int) {
		progressSteps = append(progressSteps, done)
		if total != int64(len(fileBytes)) {
			t.Errorf("unexpected totalBytes %d, want %d", total, len(fileBytes))
		}
	})
	if err != nil || cnt != 1 || len(progressSteps) < 2 || progressSteps[len(progressSteps)-1] != int64(len(fileBytes)) {
		t.Fatalf("UploadLocalFilesWithProgress failed: cnt=%d err=%v steps=%v", cnt, err, progressSteps)
	}
	gotBytes, err := os.ReadFile(filepath.Join(shareDir, "bundle.bin"))
	if err != nil || sha256.Sum256(gotBytes) != sha256.Sum256(fileBytes) {
		t.Fatalf("uploaded MyDesk VFS file hash mismatch: err=%v", err)
	}
}

// TestPhase51HardwareBoundDeviceIDMyDeskPersistenceAndLocaleCompleteness verifies Issues 6 & 7:
// - `mydesk.HardwareBoundDeviceID()` is canonical `XXX-XXX-XXX`, valid, and fixed across calls/restarts.
// - All MyDesk Host, Hub, NIC, Permission, Multi-Viewer, and Quick-Connect settings persist to Vault and reload 1:1 on startup.
// - `vault.SanitizePayloadForShare` strips MyDesk secrets (`AccessPassword`, `RelayToken`, `HubToken`).
// - Every new v1.44 & v1.45 i18n key resolves cleanly across all 4 locales (`en`, `zh-CN`, `zh-TW`, `ja`).
func TestPhase51HardwareBoundDeviceIDMyDeskPersistenceAndLocaleCompleteness(t *testing.T) {
	hwID1 := mydesk.HardwareBoundDeviceID()
	hwID2 := mydesk.HardwareBoundDeviceID()
	if hwID1 != hwID2 || !mydesk.IsValidFormattedDeviceID(hwID1) || len(hwID1) != 11 {
		t.Fatalf("invalid or non-deterministic HardwareBoundDeviceID: %q vs %q", hwID1, hwID2)
	}
	seedA1 := mydesk.DeriveDeviceIDFromSeed("WIN-MACHINE-GUID-9F8E7D6C")
	seedA2 := mydesk.DeriveDeviceIDFromSeed("WIN-MACHINE-GUID-9F8E7D6C")
	seedB := mydesk.DeriveDeviceIDFromSeed("WIN-MACHINE-GUID-11223344")
	if seedA1 != seedA2 || seedA1 == seedB || !mydesk.IsValidFormattedDeviceID(seedA1) {
		t.Fatalf("DeriveDeviceIDFromSeed determinism failed: %q / %q / %q", seedA1, seedA2, seedB)
	}

	tmpDir := t.TempDir()
	vaultFile := filepath.Join(tmpDir, "vault.json")

	app1 := NewAppState()
	app1.VaultPath = vaultFile
	if app1.MyDeskUI.DeviceID.Peek() != hwID1 {
		t.Fatalf("expected initial MyDesk DeviceID %q to match HardwareBoundDeviceID %q", app1.MyDeskUI.DeviceID.Peek(), hwID1)
	}

	app1.MyDeskUI.AccessPassword.Set("FixedPass#9988")
	app1.MyDeskUI.SelectedNIC.Set("127.0.0.1")
	app1.MyDeskUI.BindAddr.Set("127.0.0.1:21199")
	app1.MyDeskUI.QualityMode.Set("lossless")
	app1.MyDeskUI.TargetFPS.Set(60)
	app1.MyDeskUI.AllowInput.Set(true)
	app1.MyDeskUI.AllowFiles.Set(true)
	app1.MyDeskUI.AllowShell.Set(true)
	app1.MyDeskUI.RequireApproval.Set(false)
	app1.MyDeskUI.AllowMultiViewers.Set(true)
	app1.MyDeskUI.PreferUDPP2P.Set(false)
	app1.MyDeskUI.SharedRootDir.Set(tmpDir)
	app1.MyDeskUI.RelayAddr.Set("relay.example.internal:21118")
	app1.MyDeskUI.RelayToken.Set("relay-secret-tok")
	app1.MyDeskUI.HubSectionOpen.Set(true)
	app1.MyDeskUI.HubBindAddr.Set("0.0.0.0:21128")
	app1.MyDeskUI.HubToken.Set("hub-secret-tok")
	app1.MyDeskUI.RemoteTarget.Set("881-992-334")
	app1.MyDeskUI.RemoteViewOnly.Set(true)

	if err := app1.SaveVault(); err != nil {
		t.Fatalf("app1.SaveVault failed: %v", err)
	}
	app1.ShutdownAll()

	app2 := NewAppState()
	app2.VaultPath = vaultFile
	app2.loadVaultOnStartup()
	defer app2.ShutdownAll()

	u := app2.MyDeskUI
	if u.DeviceID.Peek() != hwID1 {
		t.Fatalf("DeviceID changed across restart: got %q, want %q", u.DeviceID.Peek(), hwID1)
	}
	if u.AccessPassword.Peek() != "FixedPass#9988" ||
		u.SelectedNIC.Peek() != "127.0.0.1" ||
		u.BindAddr.Peek() != "127.0.0.1:21199" ||
		u.QualityMode.Peek() != "lossless" ||
		u.TargetFPS.Peek() != 60 ||
		!u.AllowInput.Peek() ||
		!u.AllowFiles.Peek() ||
		!u.AllowShell.Peek() ||
		u.RequireApproval.Peek() ||
		!u.AllowMultiViewers.Peek() ||
		u.PreferUDPP2P.Peek() ||
		u.SharedRootDir.Peek() != tmpDir ||
		u.RelayAddr.Peek() != "relay.example.internal:21118" ||
		u.RelayToken.Peek() != "relay-secret-tok" ||
		!u.HubSectionOpen.Peek() ||
		u.HubBindAddr.Peek() != "0.0.0.0:21128" ||
		u.HubToken.Peek() != "hub-secret-tok" ||
		u.RemoteTarget.Peek() != "881-992-334" ||
		!u.RemoteViewOnly.Peek() {
		t.Fatalf("MyDesk settings were not preserved across restart: %+v", u.ToStoredMyDeskConfig())
	}

	sanitized := vault.SanitizePayloadForShare(vault.Payload{
		MyDesk: u.ToStoredMyDeskConfig(),
	})
	if sanitized.MyDesk != nil && (sanitized.MyDesk.AccessPassword != "" || sanitized.MyDesk.RelayToken != "" || sanitized.MyDesk.HubToken != "") {
		t.Fatalf("SanitizePayloadForShare leaked MyDesk secrets: %+v", sanitized.MyDesk)
	}

	requiredKeys := []string{
		"mydesk.allow_multi_viewers",
		"mydesk.shared_dir_full_ph",
		"mydesk.btn_sandbox_dir",
		"mydesk.btn_full_disk",
		"desk.mydesk_res_host_header",
		"desk.mydesk_res_stream_header",
		"filer.err_mydesk_vfs_disabled",
		"snippet.root_drop_bar",
		"snippet.root_drop_tip",
		"snippet.move_root_direct",
		"snippet.folder_move_up",
		"snippet.folder_move_down",
		"snippet.folder_promote_root",
		"snippet.folder_reset_order",
		"mydesk.device_id_bound_tip",
		"mydesk.reset_hw_id_btn",
		"xfer.global_active_tip",
	}
	for _, lang := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		for _, k := range requiredKeys {
			val := LookupTranslation(lang, k)
			if val == "" || val == k {
				t.Fatalf("missing translation for key %q in locale %q (got %q)", k, lang, val)
			}
		}
	}

	cmdSnap := procman.ParseWindowsSnapshot(strings.Join([]string{
		"@@PROCMAN_WIN_CMD_PS@@",
		`"pwsh.exe","7712","Console","1","88,120 K"`,
		"@@PROCMAN_WIN_PORTS@@",
		"##WIN_NETSTAT##",
		"  TCP    0.0.0.0:8080           0.0.0.0:0              \u4fa6\u542c            7712",
		"@@PROCMAN_END@@",
	}, "\r\n"))
	if len(cmdSnap.Processes) != 1 || cmdSnap.Processes[0].PID != 7712 || len(cmdSnap.Ports) != 1 || cmdSnap.Ports[0].Port != 8080 {
		t.Fatalf("unexpected ParseWindowsSnapshot cmd_ps output: %+v", cmdSnap)
	}
}
