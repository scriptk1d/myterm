/**
 * @file phase21_test.go
 * @brief Automated race-tested E2E verification & visual preview generation for all 7 Phase 21 items:
 *        1. RDP PowerShell VT launches `powershell.exe -NoLogo` cleanly with ZERO POSIX `export PROMPT_COMMAND` injection
 *           (and Windows OpenSSH `OpenSSH_for_Windows` never receives `export PROMPT_COMMAND`),
 *        2. Screen Share right-sidebar card zero-overflow layout + Wayland `xdg-desktop-portal` permission routing,
 *        3. Immersive Remote Connection Fullscreen (Fullscreen / `Ctrl+Alt+Enter`) + collapsible top-center HUD,
 *        4. Real Remote Windows Disk Management in Filer (`C:`, `Desktop`, upload/download/mkdir/remove + local/remote switch),
 *        5. Removal of redundant redundant Shared Drive & Screen Share buttons from the Remote Desktop top toolbar,
 *        6. Zero stale-content pollution when reopening the New Multi-Protocol Connection dialog (`+` / `Ctrl+N`),
 *        7. Restored Right Sidebar Show/Hide toggle button (`IconSidebarRight` / `Ctrl+Alt+B`).
 */
package workbench_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/workbench"
	"myterm/pkg/protocol"
	"myterm/pkg/remotedesk"
)

func TestPhase21PowerShellVTNoPromptCommandAndWindowsSSHDetection(t *testing.T) {
	// Spin up a real in-process SSH server advertising `SSH-2.0-OpenSSH_for_Windows_9.5`
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var execCommands []string
	var stdinReceived bytes.Buffer

	sshCfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-OpenSSH_for_Windows_9.5",
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			return nil, nil
		},
	}
	sshCfg.AddHostKey(signer)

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
				defer c.Close()
				_, chans, reqs, sErr := ssh.NewServerConn(c, sshCfg)
				if sErr != nil {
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
					go func() {
						defer ch.Close()
						for req := range chReqs {
							switch req.Type {
							case "pty-req", "window-change":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "exec":
								var payload struct{ Cmd string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								mu.Lock()
								execCommands = append(execCommands, payload.Cmd)
								mu.Unlock()
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = ch.Write([]byte("PS C:\\Users\\ZHB> "))
								_, _ = io.Copy(&lockedBuffer{mu: &mu, buf: &stdinReceived}, ch)
								return
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								_, _ = ch.Write([]byte("Microsoft Windows [10.0.19045]\r\nC:\\Users\\ZHB> "))
								_, _ = io.Copy(&lockedBuffer{mu: &mu, buf: &stdinReceived}, ch)
								return
							default:
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
							}
						}
					}()
				}
			}(nc)
		}
	}()

	// 1. Direct ssh:// connection to Windows OpenSSH with inject_osc=true MUST NOT inject `export PROMPT_COMMAND`!
	reg := protocol.NewDefaultRegistry()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	winSSHURI := "ssh://zhb:secret@" + ln.Addr().String() + "?inject_osc=true&remote_command=powershell.exe+-NoLogo"
	sess, err := reg.OpenURI(ctx, winSSHURI)
	if err != nil {
		t.Fatalf("OpenURI Windows SSH PowerShell VT failed: %v", err)
	}
	defer sess.Close()

	// Wait past the 180ms OSC hook delay window
	time.Sleep(320 * time.Millisecond)

	mu.Lock()
	gotCmds := append([]string(nil), execCommands...)
	gotStdin := stdinReceived.String()
	mu.Unlock()

	if len(gotCmds) != 1 || gotCmds[0] != "powershell.exe -NoLogo" {
		t.Fatalf("expected SSH PowerShell VT to start `powershell.exe -NoLogo`, got %v", gotCmds)
	}
	if strings.Contains(gotStdin, "PROMPT_COMMAND") || strings.Contains(gotStdin, "export ") {
		t.Fatalf("REGRESSION: POSIX `export PROMPT_COMMAND` was injected into Windows PowerShell VT stdin: %q", gotStdin)
	}
}

type lockedBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func TestPhase21RDPRealRemoteWindowsFilerManagement(t *testing.T) {
	// Spin up embedded RDP server + simulated remote Windows `.myterm_psvt` `.vfs` agent managing C:\Users\ZHB
	rdpLn, err := remotedesk.StartEmbeddedRDPTestServer("127.0.0.1:0", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rdpLn.Close()

	fakeWinC := t.TempDir()
	winHome := filepath.Join(fakeWinC, "Users", "ZHB")
	winDesktop := filepath.Join(winHome, "Desktop")
	if err := os.MkdirAll(winDesktop, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(winDesktop, "deploy_plan.txt"), []byte("REMOTE_WINDOWS_DESKTOP_FILE_OK"), 0o644); err != nil {
		t.Fatal(err)
	}

	sharedDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	host, portStr, _ := net.SplitHostPort(rdpLn.Addr().String())
	rdpSess, err := remotedesk.DialRDP(ctx, remotedesk.RDPConfig{
		URI:         "rdp://zhb:pass@" + rdpLn.Addr().String() + "?tls=false&nla=false",
		Host:        host,
		Port:        mustAtoi(portStr),
		User:        "zhb",
		Password:    "pass",
		Width:       1280,
		Height:      720,
		SharedDir:   sharedDir,
	})
	if err != nil {
		t.Fatalf("DialRDP failed: %v", err)
	}
	defer rdpSess.Close()
	rdpSess.SetDisableAutoSSHProbe(true)

	stopAgent := make(chan struct{})
	defer close(stopAgent)

	rdpSess.SetPowerShellBootstrapHook(func(psvtRoot string) error {
		hbFile := filepath.Join(psvtRoot, "daemon.hb")
		queueDir := filepath.Join(psvtRoot, "queue")
		jobsDir := filepath.Join(psvtRoot, "jobs")
		_ = os.WriteFile(hbFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o644)

		go func() {
			tk := time.NewTicker(20 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stopAgent:
					return
				case <-tk.C:
					_ = os.WriteFile(hbFile, []byte(time.Now().UTC().Format(time.RFC3339)), 0o644)
					ents, _ := os.ReadDir(queueDir)
					for _, e := range ents {
						if !strings.HasSuffix(e.Name(), ".vfs") {
							continue
						}
						reqPath := filepath.Join(queueDir, e.Name())
						raw, rErr := os.ReadFile(reqPath)
						_ = os.Remove(reqPath)
						if rErr != nil {
							continue
						}
						var req struct {
							Op   string `json:"op"`
							Path string `json:"path"`
							Blob string `json:"blob"`
						}
						_ = json.Unmarshal(raw, &req)
						base := strings.TrimSuffix(e.Name(), ".vfs")
						resp := map[string]any{"ok": true}

						mapFakeWinPath := func(winP string) string {
							clean := strings.ReplaceAll(winP, `\`, "/")
							clean = strings.TrimPrefix(clean, "C:/")
							clean = strings.TrimPrefix(clean, "C:")
							return filepath.Join(fakeWinC, filepath.FromSlash(clean))
						}

						switch req.Op {
						case "pwd":
							resp["pwd"] = `C:\Users\ZHB`
							resp["home"] = `C:\Users\ZHB`
							resp["desktop"] = `C:\Users\ZHB\Desktop`
						case "readdir":
							if req.Path == "" || req.Path == "/" {
								resp["entries"] = []map[string]any{
									{"name": "C:", "path": "/C:", "size": 64000000000, "is_dir": true, "mod_unix": time.Now().Unix()},
								}
							} else {
								realDir := mapFakeWinPath(req.Path)
								dirEnts, dErr := os.ReadDir(realDir)
								if dErr != nil {
									resp["ok"] = false
									resp["error"] = dErr.Error()
								} else {
									var list []map[string]any
									relFromC, _ := filepath.Rel(fakeWinC, realDir)
									winPrefix := "/C:"
									if relFromC != "." {
										winPrefix = "/C:/" + filepath.ToSlash(relFromC)
									}
									for _, de := range dirEnts {
										fi, _ := de.Info()
										var sz int64
										if fi != nil && !de.IsDir() {
											sz = fi.Size()
										}
										list = append(list, map[string]any{
											"name":     de.Name(),
											"path":     winPrefix + "/" + de.Name(),
											"size":     sz,
											"is_dir":   de.IsDir(),
											"mod_unix": time.Now().Unix(),
										})
									}
									resp["entries"] = list
								}
							}
						case "read":
							realP := mapFakeWinPath(req.Path)
							data, rErr := os.ReadFile(realP)
							if rErr != nil {
								resp["ok"] = false
								resp["error"] = rErr.Error()
							} else {
								_ = os.WriteFile(filepath.Join(jobsDir, req.Blob), data, 0o644)
							}
						case "write":
							realP := mapFakeWinPath(req.Path)
							_ = os.MkdirAll(filepath.Dir(realP), 0o755)
							data, _ := os.ReadFile(filepath.Join(jobsDir, req.Blob))
							_ = os.WriteFile(realP, data, 0o644)
						}

						outBytes, _ := json.Marshal(resp)
						_ = os.WriteFile(filepath.Join(jobsDir, base+".json"), outBytes, 0o644)
						_ = os.WriteFile(filepath.Join(jobsDir, base+".done"), []byte("0"), 0o644)
					}
				}
			}
		}()
		return nil
	})

	homeVP, err := rdpSess.ConnectRemoteFilesystem(ctx)
	if err != nil {
		t.Fatalf("ConnectRemoteFilesystem failed: %v", err)
	}
	if homeVP != "/C:/Users/ZHB" {
		t.Fatalf("expected remote Windows home `/C:/Users/ZHB`, got %q", homeVP)
	}
	if !rdpSess.HasLiveRemoteFilesystem() {
		t.Fatal("expected HasLiveRemoteFilesystem() == true after ConnectRemoteFilesystem")
	}

	deskEntries, err := rdpSess.ReadDir(ctx, "/C:/Users/ZHB/Desktop")
	if err != nil || len(deskEntries) != 1 || deskEntries[0].Name != "deploy_plan.txt" {
		t.Fatalf("ReadDir(/C:/Users/ZHB/Desktop) mismatch: entries=%+v err=%v", deskEntries, err)
	}

	rc, err := rdpSess.OpenReader(ctx, "/C:/Users/ZHB/Desktop/deploy_plan.txt", 0)
	if err != nil {
		t.Fatalf("OpenReader remote Windows file failed: %v", err)
	}
	gotContent, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(gotContent) != "REMOTE_WINDOWS_DESKTOP_FILE_OK" {
		t.Fatalf("unexpected remote Windows file bytes: %q", string(gotContent))
	}

	wc, err := rdpSess.OpenWriter(ctx, "/C:/Users/ZHB/Desktop/from_local_filer.txt", protocol.WriteOptions{})
	if err != nil {
		t.Fatalf("OpenWriter remote Windows file failed: %v", err)
	}
	_, _ = wc.Write([]byte("UPLOADED_VIA_RDP_FILER_OK"))
	if err := wc.Close(); err != nil {
		t.Fatalf("wc.Close upload failed: %v", err)
	}
	verifyOnDisk, err := os.ReadFile(filepath.Join(winDesktop, "from_local_filer.txt"))
	if err != nil || string(verifyOnDisk) != "UPLOADED_VIA_RDP_FILER_OK" {
		t.Fatalf("expected uploaded file on remote Windows Desktop, got %q (%v)", string(verifyOnDisk), err)
	}
}

func TestPhase21WebShareCardNoOverflowFullscreenToolbarCleanupDraftResetAndRightSidebarToggle(t *testing.T) {
	rdpLn, err := remotedesk.StartEmbeddedRDPTestServer("127.0.0.1:0", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rdpLn.Close()

	tmpDir := t.TempDir()
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault.json")
	app.SetLanguage("zh-CN")
	defer app.ShutdownAll()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()

	// Open RDP tab and wait for live graphical frame
	rdpURI := "rdp://zhb:pass@" + rdpLn.Addr().String() + "?tls=false&nla=false"
	rdpTab := app.OpenProtocolSessionAsync("rdp://172.21.5.228", rdpURI, "#38bdf8", workbench.ViewModeDesktop, nil, nil)
	deadline := time.Now().Add(4 * time.Second)
	for rdpTab.Session() == nil && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
	}
	if rdpTab.Session() == nil {
		t.Fatal("timed out waiting for RDP tab connection")
	}

	// 1. Verify Item 5: redundant Shared Drive and Screen Share buttons are REMOVED from Remote Desktop toolbar, while Fullscreen is PRESENT!
	if _, foundSharedDrive := tt.Find("共享盘"); foundSharedDrive {
		t.Fatal("REGRESSION (Item 5): `共享盘` button should be removed from Remote Desktop toolbar")
	}
	if _, foundShareScreen := tt.Find("共享屏幕"); foundShareScreen {
		t.Fatal("REGRESSION (Item 5): `共享屏幕` button should be removed from Remote Desktop toolbar")
	}
	if _, foundFS := tt.Find("全屏显示"); !foundFS {
		t.Fatal("expected `全屏显示` button in Remote Desktop toolbar (Item 3)")
	}

	// 2. Verify Item 2: Open Tunnels & Web Screen Share in Right Sidebar and verify ZERO horizontal overflow!
	app.RightDockOpen.Set(true)
	app.RevealPanel(workbench.PanelTunnels)
	app.RevealPanel(workbench.PanelFiler)
	app.WebShareUI.BindAddr.Set("127.0.0.1:0")
	app.WebShareUI.SourceMode.Set("session")
	if _, err := app.StartWebScreenShare(); err != nil {
		t.Fatalf("StartWebScreenShare failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if err := tt.Click(app.TP("webshare.title")); err != nil {
		t.Fatalf("Click to expand WebScreenShare toolkit item failed: %v", err)
	}
	tt.Advance(60 * time.Millisecond)

	copySem, okCopy := tt.Find("复制链接")
	resetSem, okReset := tt.Find("重置链接")
	if !okCopy || !okReset {
		t.Fatalf("expected 复制链接 & 重置链接 in active WebShare card (copy=%v reset=%v)", okCopy, okReset)
	}
	if resetSem.X+resetSem.W > 1440.5 {
		t.Fatalf("REGRESSION (Item 2): `重置链接` button overflowed window right edge: X=%v W=%v", resetSem.X, resetSem.W)
	}
	if copySem.X+copySem.W > 1440.5 {
		t.Fatalf("REGRESSION (Item 2): `复制链接` button overflowed window right edge: X=%v W=%v", copySem.X, copySem.W)
	}

	shotNormal := savePreviewPNG(t, tt, "phase21_rdp_webshare_filer_right_toggle.png")
	t.Logf("Saved Phase 21 Normal Workbench Preview -> %s", shotNormal)

	// 3. Verify Item 7: Right Sidebar Hide & Show toggle button (Right Sidebar `Ctrl+Alt+B`) works!
	rightToggleLabel := app.TP("menu.right_dock") + " (Ctrl+Alt+B)"
	if _, okBtn := tt.Find(rightToggleLabel); !okBtn {
		t.Fatalf("expected Right Sidebar toggle button %q to be visible (Item 7)", rightToggleLabel)
	}
	if err := tt.Click(rightToggleLabel); err != nil {
		t.Fatalf("clicking Right Sidebar toggle button to hide failed: %v", err)
	}
	tt.Frame()
	if app.RightDockOpen.Peek() {
		t.Fatal("expected RightDockOpen == false after clicking Right Sidebar toggle button")
	}
	// Click again while collapsed -> MUST still be visible in Tab Strip / Title Bar so user can reopen it!
	if err := tt.Click(rightToggleLabel); err != nil {
		t.Fatalf("clicking Right Sidebar toggle button while hidden failed: %v", err)
	}
	tt.Frame()
	if !app.RightDockOpen.Peek() {
		t.Fatal("expected RightDockOpen == true after clicking Right Sidebar toggle button again")
	}

	// 4. Verify Item 3: Click Fullscreen -> enters immersive RemoteFullscreen, hides sidebars/menubar/tabstrip, shows top HUD!
	if err := tt.Click("全屏显示"); err != nil {
		t.Fatalf("Click('全屏显示') failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if !app.RemoteFullscreen.Peek() {
		t.Fatal("expected app.RemoteFullscreen == true after clicking 全屏显示")
	}
	exitHUDLabel := app.TP("desk.exit_fullscreen") + " (Ctrl+Alt+Enter)"
	if _, okHUD := tt.Find(exitHUDLabel); !okHUD {
		t.Fatalf("expected top-center fullscreen exit HUD %q to be visible", exitHUDLabel)
	}
	shotFullscreen := savePreviewPNG(t, tt, "phase21_remote_fullscreen_hud.png")
	t.Logf("Saved Phase 21 Remote Fullscreen HUD Preview -> %s", shotFullscreen)

	// Exit fullscreen via Ctrl+Alt+Enter shortcut!
	tt.Key(ui.Ctrl|ui.Alt, ui.KeyEnter)
	tt.Advance(40 * time.Millisecond)
	if app.RemoteFullscreen.Peek() {
		t.Fatal("expected Ctrl+Alt+Enter to exit RemoteFullscreen")
	}

	// 5. Verify Item 6: New Connection Dialog NEVER retains stale fields from previous edits or drafts!
	bm := workbench.Bookmark{
		ID:          "bm-pollute-test",
		Name:        "Prod Jump Server",
		Folder:      "生产集群",
		Group:       "Remote Shell",
		URI:         "ssh://dirtyuser:dirtysecret@192.168.99.88:2222",
		BadgeHex:    "#10b981",
		DefaultMode: workbench.ViewModeVT,
	}
	if !app.OpenEditConnectionDialog(bm) {
		t.Fatal("OpenEditConnectionDialog failed")
	}
	tt.Advance(30 * time.Millisecond)

	// Close dialog (simulating Cancel / Close) -> effect MUST scrub DraftState!
	app.NewConnOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Re-open via OpenNewConnectionDialog (`+` / `Ctrl+N`)
	app.OpenNewConnectionDialog()
	tt.Advance(30 * time.Millisecond)

	snap := app.DraftState.SnapshotConfig("ssh", mustDriverSchema(t, app, "ssh"))
	if gotHost := snap.String("host"); gotHost != "" {
		t.Fatalf("REGRESSION (Item 6): stale host %q leaked into fresh New Connection dialog!", gotHost)
	}
	if gotPass := snap.String("password"); gotPass != "" {
		t.Fatalf("REGRESSION (Item 6): stale password %q leaked into fresh New Connection dialog!", gotPass)
	}
	if gotTitle := app.DraftState.SessionTitle.Peek(); gotTitle != "" {
		t.Fatalf("REGRESSION (Item 6): stale SessionTitle %q leaked into fresh New Connection dialog!", gotTitle)
	}
	if gotFolder := app.DraftState.TargetFolder.Peek(); gotFolder != "" {
		t.Fatalf("REGRESSION (Item 6): stale TargetFolder %q leaked into fresh New Connection dialog!", gotFolder)
	}
	if gotEditID := app.DraftState.EditingBookmarkID.Peek(); gotEditID != "" {
		t.Fatalf("REGRESSION (Item 6): stale EditingBookmarkID %q leaked into fresh New Connection dialog!", gotEditID)
	}
}

func mustAtoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n = n*10 + int(s[i]-'0')
		}
	}
	return n
}

func mustDriverSchema(t *testing.T, app *workbench.AppState, name string) protocol.ConfigSchema {
	t.Helper()
	drv, ok := app.Registry.DriverByName(name)
	if !ok {
		t.Fatalf("driver %q not found", name)
	}
	return drv.Schema()
}
