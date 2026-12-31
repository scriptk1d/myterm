package workbench_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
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
)

func startTestSSHWithGUIAndContainersServer(t *testing.T) (sshAddr, x11Sock, wlSock string, getLastExec func() string) {
	t.Helper()
	tmp := t.TempDir()
	x11Sock = filepath.Join(tmp, "X0.sock")
	x11Ln, err := net.Listen("unix", x11Sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = x11Ln.Close() })
	go func() {
		for {
			c, aErr := x11Ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	wlSock = filepath.Join(tmp, "wayland-0")
	wlLn, err := net.Listen("unix", wlSock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wlLn.Close() })
	go func() {
		for {
			c, aErr := wlLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "testpass" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad auth")
		},
	}
	srvCfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var mu sync.Mutex
	vm2State := "shut off"
	lastExecCmd := ""

	go func() {
		for {
			raw, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(nc net.Conn) {
				sConn, chans, reqs, hErr := ssh.NewServerConn(nc, srvCfg)
				if hErr != nil {
					return
				}
				defer sConn.Close()

				go func() {
					for req := range reqs {
						if req.WantReply {
							_ = req.Reply(true, nil)
						}
					}
				}()

				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, cErr := newCh.Accept()
					if cErr != nil {
						continue
					}
					go func(c ssh.Channel, in <-chan *ssh.Request) {
						for r := range in {
							switch r.Type {
							case "pty-req", "env", "x11-req":
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
							case "shell":
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								_, _ = c.Write([]byte("Ubuntu 24.04.2 LTS (prod-gpu-node01) [X11+Wayland Ready]\r\nroot@prod-gpu-node01:~# "))
								// Open 1 X11 window channel & 1 Wayland streamlocal channel to simulate remote GUI apps
								go func() {
									if xCh, xReqs, err := sConn.OpenChannel("x11", nil); err == nil {
										go ssh.DiscardRequests(xReqs)
										_, _ = xCh.Write([]byte("x11_hello"))
										_ = xCh.Close()
									}
									if wCh, wReqs, err := sConn.OpenChannel("forwarded-streamlocal@openssh.com", nil); err == nil {
										go ssh.DiscardRequests(wReqs)
										_, _ = wCh.Write([]byte("wl_hello"))
										_ = wCh.Close()
									}
								}()
								go func() {
									buf := make([]byte, 512)
									for {
										n, rErr := c.Read(buf)
										if n > 0 {
											mu.Lock()
											lastExecCmd += string(buf[:n])
											mu.Unlock()
											_, _ = c.Write(buf[:n])
										}
										if rErr != nil {
											return
										}
									}
								}()
							case "exec":
								var payload struct{ Cmd string }
								_ = ssh.Unmarshal(r.Payload, &payload)
								if r.WantReply {
									_ = r.Reply(true, nil)
								}
								mu.Lock()
								if !strings.Contains(payload.Cmd, "__CTR_RT__") { lastExecCmd = payload.Cmd }
								curVM2 := vm2State
								if strings.Contains(payload.Cmd, "virsh start") && strings.Contains(payload.Cmd, "fpga-build-vm") {
									vm2State = "running"
									curVM2 = "running"
								}
								mu.Unlock()

								var out string
								switch {
								case strings.Contains(payload.Cmd, "__CTR_RT__"):
									out = strings.Join([]string{
										"__CTR_RT__|docker",
										"__CTR__|docker|c8f192a|afdx-gateway|registry.internal/afdx-es:v2.4|running|Up 6 days|0.0.0.0:8443->8443/tcp",
										"__CTR__|docker|91be04d|redis-cluster-0|redis:7.4-alpine|running|Up 14 days|127.0.0.1:6379->6379/tcp",
										"__CTR__|docker|44a01c8|pkt-replay-job|alpine:3.20|exited|Exited (0) 2 hours ago|",
										"__VM_RT__|virsh",
										"__VM__|virsh|1|ubuntu-24.04-kvm|8 vCPU · 16GB KVM|running",
										"__VM__|virsh|-|fpga-build-vm|16 vCPU · 64GB KVM|" + curVM2,
									}, "\n") + "\n"
								case strings.Contains(payload.Cmd, "docker logs"):
									out = "[2026-12-17 15:20:01] AFDX VL-1024 BAG=4ms skew=0.02ms OK\n[2026-12-17 15:20:02] Redundancy A/B frame check PASS (0 drops)\n"
								case strings.Contains(payload.Cmd, "uname"):
									out = "HOST=prod-gpu-node01\nOS=Linux 6.8.0-49-generic x86_64\nUPTIME=14 days, 06:22\nCPU_CORES=16\nLOAD=0.42 0.38 0.31\nMEM_TOTAL_KB=65536000\nMEM_AVAIL_KB=48120000\nDISK=/|ext4|512000000|198000000|314000000|39%\nNET=eth0|10.16.4.20/24|981234560|412345600\n"
								default:
									out = "OK\n"
								}
								_, _ = c.Write([]byte(out))
								_, _ = c.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								_ = c.Close()
							default:
								if r.WantReply {
									_ = r.Reply(false, nil)
								}
							}
						}
					}(ch, chReqs)
				}
			}(raw)
		}
	}()

	return ln.Addr().String(), x11Sock, wlSock, func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastExecCmd
	}
}

func TestFloatingSubWindowsCategorizedConnectionsDataStudioContainersVMsAndX11Wayland(t *testing.T) {
	_ = terminal.Load()

	previewDir := os.Getenv("MYTERM_PREVIEW_DIR")

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault_phase12.json")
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
	// 1. Verify 4-Family Connection Categorization (Remote Shell | Graphical Desktop | VFS | Raw Socket)
	// =========================================================================
	app.NewConnOpen.Set(true)
	tt.Advance(35 * time.Millisecond)

	for _, catLabel := range []string{"远程终端", "图形桌面", "文件传输", "原始报文"} {
		if _, ok := tt.Find(catLabel); !ok {
			t.Fatalf("expected connection category pill %q in New Connection dialog", catLabel)
		}
	}
	for _, removedLabel := range []string{"数据库/缓存", "工业总线"} {
		if _, leaked := tt.Find(removedLabel); leaked {
			t.Fatalf("removed category %q must not appear in New Connection dialog", removedLabel)
		}
	}

	// Default category is "shell" (ssh/serial/telnet) — Raw TCP must NOT be mixed into Remote Shell drivers!
	shellDrivers := workbench.DriversInFamily(app.Registry, workbench.FamilyShell)
	for _, d := range shellDrivers {
		if d == "raw-tcp" || d == "sftp" || d == "vnc" {
			t.Fatalf("Remote Shell family must NOT mix driver %q: %v", d, shellDrivers)
		}
	}

	// Click "Raw Packet" -> driver switches immediately to raw-tcp!
	if err := tt.Click("原始报文"); err != nil {
		t.Fatalf("Click '原始报文' failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if got := app.DraftState.SelectedDriver.Peek(); got != "raw-tcp" {
		t.Fatalf("expected clicking '原始报文' to select 'raw-tcp', got %q", got)
	}

	if previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_categorized_new_conn.png"))
	}

	app.NewConnOpen.Set(false)
	tt.Advance(30 * time.Millisecond)

	// Verify Explorer category filter separates Raw TCP from Remote Shells cleanly
	app.ExplorerCategory.Set(string(workbench.FamilyRaw))
	tt.Advance(25 * time.Millisecond)
	if !tt.HasText("Raw TCP Client (-> :9000)") || tt.HasText("Local Login Shell") {
		t.Fatal("expected Explorer 'raw' category filter to show Raw TCP Client and hide Local Login Shell")
	}
	app.ExplorerCategory.Set(string(workbench.FamilyAll))
	tt.Advance(25 * time.Millisecond)

	// =========================================================================
	// 2. Connect SSH Server with Real X11 + Wayland Display Forwarding + Containers/VMs + Floating Sub-Window!
	// =========================================================================
	sshAddr, x11Sock, wlSock, getLastExec := startTestSSHWithGUIAndContainersServer(t)
	sshURI := fmt.Sprintf("ssh://root:testpass@%s?auth_method=password&gui_forward=auto&x11_display=unix:%s&wayland_socket=%s&inject_osc=false",
		sshAddr, x11Sock, wlSock)
	sshTab := app.OpenProtocolSessionAsync("prod-gpu-node01", sshURI, "#10b981", workbench.ViewModeVT, nil, nil)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if sshTab.Session() != nil && !sshTab.Connecting.Peek() && sshTab.Term != nil && strings.Contains(sshTab.Term.Text(), "prod-gpu-node01") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if sshTab.Session() == nil {
		t.Fatalf("SSH session failed to connect: %s", sshTab.DisconnectReason.Peek())
	}

	// Verify real X11 + Wayland GUI forwarding status is active and compact status badge is shown!
	sshSess := sshTab.Session().(*protocol.SSHSession)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if sshSess.GUIForwardStatus().TotalWindows >= 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	gst := sshSess.GUIForwardStatus()
	if !gst.X11Enabled || !gst.WaylandEnabled || gst.TotalWindows < 2 {
		t.Fatalf("expected X11+Wayland forwarding with >=2 forwarded channels, got %+v", gst)
	}
	if !tt.HasText("GUI: X11+Wayland") {
		t.Fatal("expected compact 'GUI: X11+Wayland' status pill on GUI-forwarded SSH tab")
	}

	// Select "Containers & VMs" panel in ZoneRightTop and wait for Docker + KVM discovery!
	app.RevealPanel(workbench.PanelContainers)
	app.RefreshServerWorkloads(sshTab)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		if len(sshTab.OpsState.Items.Peek()) >= 5 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := len(sshTab.OpsState.Items.Peek()); got != 5 {
		t.Fatalf("expected 3 Docker containers + 2 KVM VMs (5 items), got %d", got)
	}

	// Pop out "Containers & VMs" into a Floating, Draggable Sub-Window via 1-click header button!
	if err := tt.Click("Float panel containers"); err != nil {
		t.Fatalf("Click 'Float panel containers' failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if !app.IsPanelFloatingPeek(workbench.PanelContainers) {
		t.Fatal("expected PanelContainers to transition to ZoneFloating")
	}
	fw := app.FindFloatingWindow(workbench.PanelContainers)
	if fw == nil {
		t.Fatal("expected FindFloatingWindow(PanelContainers) != nil")
	}

	// Drag the floating window's title bar across the Main View arena using real pointer events (`tt.Drag`)!
	ax, ay, _, _ := app.FloatingArenaMetricsPeek()
	origX, origY := fw.X.Peek(), fw.Y.Peek()
	dragStart := ui.Point{X: ax + origX + 90, Y: ay + origY + 14}
	dragEnd := ui.Point{X: ax + 260, Y: ay + 135}
	tt.Drag(dragStart, dragEnd)
	tt.Advance(30 * time.Millisecond)
	if fw.X.Peek() == origX || fw.Y.Peek() == origY {
		t.Fatalf("expected dragging floating title bar to move window from (%.0f,%.0f), got (%.0f,%.0f)",
			origX, origY, fw.X.Peek(), fw.Y.Peek())
	}

	// Resize the floating window by dragging its bottom-right resize grip!
	origW, origH := fw.Width.Peek(), fw.Height.Peek()
	if resizeRect, ok := tt.Find("Resize floating containers"); ok {
		rStart := ui.Point{X: resizeRect.X + resizeRect.W/2, Y: resizeRect.Y + resizeRect.H/2}
		tt.Drag(rStart, ui.Point{X: rStart.X + 40, Y: rStart.Y + 35})
		tt.Advance(30 * time.Millisecond)
	}
	if fw.Width.Peek() <= origW || fw.Height.Peek() <= origH {
		t.Fatalf("expected bottom-right resize drag to enlarge floating window from (%.0f,%.0f), got (%.0f,%.0f)",
			origW, origH, fw.Width.Peek(), fw.Height.Peek())
	}

	// Tail container logs inside the floating sub-window!
	for _, it := range sshTab.OpsState.Items.Peek() {
		if it.Name == "afdx-gateway" {
			app.FetchWorkloadLogs(sshTab, it)
			break
		}
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if strings.Contains(sshTab.OpsState.LogContent.Peek(), "AFDX VL-1024") {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !strings.Contains(sshTab.OpsState.LogContent.Peek(), "AFDX VL-1024") {
		t.Fatalf("expected live container logs in drawer, got %q", sshTab.OpsState.LogContent.Peek())
	}

	if previewDir != "" {
		saveTesterPNG(t, tt, filepath.Join(previewDir, "myterm_zh_floating_containers_and_x11_ssh.png"))
	}

	// Switch to "VMs (2)" sub-tab inside the floating sub-window and start KVM VM `fpga-build-vm`!
	if err := tt.Click("虚拟机 (2)"); err != nil {
		t.Fatalf("Click '虚拟机 (2)' sub-tab failed: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click("启动 fpga-build-vm"); err != nil {
		t.Fatalf("Click '启动' on KVM VM failed: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	vmStarted := false
	for time.Now().Before(deadline) {
		tt.Advance(35 * time.Millisecond)
		for _, it := range sshTab.OpsState.Items.Peek() {
			if it.Name == "fpga-build-vm" && it.Running {
				vmStarted = true
				break
			}
		}
		if vmStarted {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !vmStarted || !strings.Contains(getLastExec(), "virsh start") {
		t.Fatalf("expected clicking '启动' to run virsh start and transition fpga-build-vm to running (lastExec=%q)", getLastExec())
	}

	// Dock the floating sub-window back into ZoneRightTop with 1 click!
	if err := tt.Click("Dock floating containers"); err != nil {
		t.Fatalf("Click 'Dock floating containers' failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if app.IsPanelFloatingPeek(workbench.PanelContainers) {
		t.Fatal("expected PanelContainers to dock back into ZoneRightTop")
	}

}
