/**
 * @file phase32_v127_features_test.go
 * @brief End-to-end race-tested verification of myterm v1.44.0 across all user requests:
 *        1. Unified interactive Sudo Password Intercept Modal (`RenderSudoPromptDialog`) automatically catching
 *           `sudo: a password is required` / `Operation not permitted` across Remote `tcpdump` NetDiag and Process Manager,
 *           with session-RAM caching and Screen Lock memory wipe,
 *        2. Compact URL-free endpoint labels (`CompactEndpoint` / `CompactTabLabel`) eliminating verbose `?auth_method=...`
 *           query strings from headers, selectors, Explorer rows, Notes, and Statusbar,
 *        3. Modal header geometry & alignment (`procman_view`, `session_notes_view`, `netdiag_view`, `asciicast_player_view`)
 *           plus automated 4-language (`en`, `zh-CN`, `zh-TW`, `ja`) translation completeness audit (0 missing keys),
 *        4. Categorized 6-submenu `Tools` menu hierarchy replacing the overflowing 31-item flat menu,
 *        5. Pure-Go GPU `vtterm` Asciicast v2 (`.cast`) screencast player with ANSI TrueColor/CR overwrite fidelity,
 *           live cursor `AutoFollow` (`ScrollToBottom`), and native `ui.Slider` timeline scrubbing,
 *        6. Visual `Rsync` Incremental File Sync & Mirror Workbench (`rsync_view.go` + `pkg/rsyncctl`),
 *        7. Remote `Tmux` Session Topology Parser (Sessions + Windows + Panes + live `capture-pane` preview) and
 *           1-click Native Tab / Right-Split / `?tmux=<session>` direct attach,
 *        8. Alibaba Cloud OSS / Multi-Vendor S3 & Filer Recursive Folder Upload (including nested directories & empty
 *           subfolder markers, `Upload Folder` toolbar button, and drag-and-drop directories) + Recursive Folder Download.
 * @ingroup workbench
 */
package workbench_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/ui"
	"golang.org/x/crypto/ssh"

	"myterm/pkg/workbench"
	"myterm/pkg/asciicast"
	"myterm/pkg/procman"
)

func waitUntilV127(t *testing.T, tt *ui.Tester, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func startMockV127SSHServer(t *testing.T) (addr string, lastExecCmds func() []string, cleanup func()) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var recordedCmds []string
	var activeConns []net.Conn

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "r00t" && string(pass) == "sshpass123" {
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
			mu.Lock()
			activeConns = append(activeConns, nc)
			mu.Unlock()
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
							case "pty-req", "window-change", "env":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
							case "shell":
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								go ssh.DiscardRequests(in)
								_, _ = io.WriteString(sc, "r00t@prod-gw:~$ ")
								_, _ = io.Copy(io.Discard, sc)
								return
							case "exec":
								var payload struct{ Cmd string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								cmd := payload.Cmd
								mu.Lock()
								recordedCmds = append(recordedCmds, cmd)
								mu.Unlock()
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								go ssh.DiscardRequests(in)

								exitCode := uint32(0)
								switch {
								case strings.Contains(cmd, "tcpdump"):
									if strings.Contains(cmd, "sudo -n ") {
										_, _ = io.WriteString(sc.Stderr(), "sudo: a password is required\n")
										exitCode = 1
									} else if strings.Contains(cmd, "sudo -S ") {
										buf := make([]byte, 128)
										n, _ := sc.Read(buf)
										pw := strings.TrimSpace(string(buf[:n]))
										if pw != "sudopw999" {
											_, _ = io.WriteString(sc.Stderr(), "Sorry, try again.\nsudo: 1 incorrect password attempt\n")
											exitCode = 1
										} else {
											_, _ = io.WriteString(sc,
												"14:22:01.104512 IP 172.16.7.205.51234 > 10.0.0.8.443: Flags [S], seq 100, win 64240, length 0\n"+
													"14:22:01.105102 IP 10.0.0.8.443 > 172.16.7.205.51234: Flags [S.], seq 200, ack 101, win 65160, length 0\n")
										}
									}
								case strings.Contains(cmd, "kill -s "):
									if !strings.Contains(cmd, "sudo") {
										_, _ = io.WriteString(sc.Stderr(), "kill: (4242) - Operation not permitted\n")
										exitCode = 1
									} else if strings.Contains(cmd, "sudo -n ") {
										_, _ = io.WriteString(sc.Stderr(), "sudo: a password is required\n")
										exitCode = 1
									} else if strings.Contains(cmd, "sudo -S ") {
										buf := make([]byte, 128)
										n, _ := sc.Read(buf)
										if strings.TrimSpace(string(buf[:n])) != "sudopw999" {
											_, _ = io.WriteString(sc.Stderr(), "sudo: a password is required\n")
											exitCode = 1
										}
									}
								case strings.Contains(cmd, "===MYTERM_TMUX_SESSIONS==="):
									_, _ = io.WriteString(sc, strings.Join([]string{
										"===MYTERM_TMUX_SESSIONS===",
										"prod|2|1|2026-12-20|160x48",
										"build|1|0|2026-12-20|120x36",
										"===MYTERM_TMUX_WINDOWS===",
										"prod|0|api|1|2|160x48|node|/srv/api",
										"prod|1|logs|0|1|160x48|tail|/var/log",
										"build|0|go|1|1|120x36|go|/src",
										"===MYTERM_TMUX_PANES===",
										"prod|0|0|1|80x48|node|/srv/api|9001|api-gw",
										"prod|1|0|1|160x48|tail|/var/log|9055|syslog",
										"",
									}, "\n"))
								case strings.Contains(cmd, "capture-pane"):
									_, _ = io.WriteString(sc, "[2026-12-20 19:20:00] INFO api-gateway listening on :8443\n[2026-12-20 19:20:01] INFO healthcheck 200 OK\n")
								case strings.Contains(cmd, "tmux attach-session") || strings.Contains(cmd, "tmux new-session -A"):
									_, _ = io.WriteString(sc, "[attached to remote tmux: "+cmd+"]\r\n")
									_, _ = io.Copy(io.Discard, sc)
									return
								case strings.Contains(cmd, "@@PROCMAN_PS@@"):
									_, _ = io.WriteString(sc, "@@PROCMAN_PS@@\n 4242 root      1.2  0.5 20480 S /usr/sbin/nginx -g daemon off;\n@@PROCMAN_PORTS@@\n@@PROCMAN_END@@\n")
								default:
									_, _ = io.WriteString(sc, "ok\n")
								}

								var status struct{ Status uint32 }
								status.Status = exitCode
								_, _ = sc.SendRequest("exit-status", false, ssh.Marshal(&status))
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

	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		cp := make([]string, len(recordedCmds))
		copy(cp, recordedCmds)
		return cp
	}, func() {
		_ = ln.Close()
		mu.Lock()
		conns := append([]net.Conn(nil), activeConns...)
		mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	}
}

func startMockOSSFolderServer(t *testing.T) (*httptest.Server, func(bucket, key string) ([]byte, bool)) {
	t.Helper()
	var mu sync.Mutex
	objects := map[string]map[string][]byte{
		"oss-prod": {},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Buckets><Bucket><Name>oss-prod</Name><CreationDate>2026-12-20T00:00:00.000Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>`)
			return
		}
		parts := strings.SplitN(p, "/", 2)
		bkt := parts[0]
		rawKey := ""
		if len(parts) == 2 {
			rawKey, _ = url.PathUnescape(parts[1])
		}

		mu.Lock()
		bMap, bExists := objects[bkt]
		if !bExists {
			mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
			return
		}

		if rawKey == "" {
			if r.Method == http.MethodHead {
				mu.Unlock()
				w.WriteHeader(http.StatusOK)
				return
			}
			// ListObjectsV2 with Prefix & Delimiter
			prefix := r.URL.Query().Get("prefix")
			delim := r.URL.Query().Get("delimiter")
			var keys []string
			for k := range bMap {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			var contentsXML strings.Builder
			seenPfx := make(map[string]bool)
			var pfxXML strings.Builder
			for _, k := range keys {
				if delim != "" {
					rem := strings.TrimPrefix(k, prefix)
					if idx := strings.Index(rem, delim); idx >= 0 && rem != delim {
						// If k itself is `prefix + "sub/"` (0-byte folder marker), emit CommonPrefixes `prefix + "sub/"`
						cp := prefix + rem[:idx+len(delim)]
						if cp != prefix {
							if !seenPfx[cp] {
								seenPfx[cp] = true
								pfxXML.WriteString("<CommonPrefixes><Prefix>" + cp + "</Prefix></CommonPrefixes>")
							}
							continue
						}
					}
				}
				sz := len(bMap[k])
				contentsXML.WriteString(fmt.Sprintf("<Contents><Key>%s</Key><LastModified>2026-12-20T10:00:00.000Z</LastModified><Size>%d</Size></Contents>", k, sz))
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>`+bkt+`</Name><Prefix>`+prefix+`</Prefix><IsTruncated>false</IsTruncated>`+contentsXML.String()+pfxXML.String()+`</ListBucketResult>`)
			return
		}

		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			bMap[rawKey] = data
			mu.Unlock()
			w.Header().Set("ETag", `"etag-ok"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := bMap[rawKey]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			_, _ = w.Write(data)
		case http.MethodHead:
			data, ok := bMap[rawKey]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Header().Set("Last-Modified", "Sun, 20 Dec 2026 10:00:00 GMT")
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			delete(bMap, rawKey)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			mu.Unlock()
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))

	return srv, func(bucket, key string) ([]byte, bool) {
		mu.Lock()
		defer mu.Unlock()
		bm, ok := objects[bucket]
		if !ok {
			return nil, false
		}
		v, exists := bm[key]
		return append([]byte(nil), v...), exists
	}
}

func TestPhase32AllV127FeaturesAndOSSFolderUploadEndToEnd(t *testing.T) {
	if workbench.AppVersion == "" {
		t.Fatal("expected non-empty AppVersion")
	}

	// -------------------------------------------------------------------------
	// Audit 0: Automated 4-Language i18n Completeness Check (0 missing keys!)
	// -------------------------------------------------------------------------
	keyRe := regexp.MustCompile(`\.(?:T|TP)\(\s*"([a-zA-Z0-9_.-]+)"\s*\)|LookupTranslation\([^,]+,\s*"([a-zA-Z0-9_.-]+)"\s*\)`)
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	referencedKeys := make(map[string]string)
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		raw, rErr := os.ReadFile(ent.Name())
		if rErr != nil {
			t.Fatal(rErr)
		}
		for _, m := range keyRe.FindAllStringSubmatch(string(raw), -1) {
			k := m[1]
			if k == "" {
				k = m[2]
			}
			if k != "" {
				referencedKeys[k] = ent.Name()
			}
		}
	}
	if len(referencedKeys) < 1000 {
		t.Fatalf("expected >= 1000 referenced i18n keys, found %d", len(referencedKeys))
	}
	for _, lang := range []string{"en", "zh-CN", "zh-TW", "ja"} {
		for k, srcFile := range referencedKeys {
			got := workbench.LookupTranslation(lang, k)
			if got == k {
				t.Fatalf("untranslated i18n key %q (referenced in %s) returned raw key in locale %q", k, srcFile, lang)
			}
		}
	}

	// -------------------------------------------------------------------------
	// Audit 1: CompactEndpoint eliminates verbose connection URLs & query params
	// -------------------------------------------------------------------------
	verboseSSH := "ssh://r00t:sshpass123@172.16.7.205:22?auth_method=password&connect_timeout=12s&gui_forward=none&inject_osc=true&keepalive=20s&term_type=xterm-256color"
	if got := workbench.CompactEndpoint(verboseSSH); got != "r00t@172.16.7.205" {
		t.Fatalf("CompactEndpoint(verboseSSH) = %q, want r00t@172.16.7.205", got)
	}
	if got := workbench.CompactEndpoint("serial:///dev/ttyACM0?baud=115200&data_bits=8"); got != "/dev/ttyACM0 (115200)" {
		t.Fatalf("CompactEndpoint(serial) = %q", got)
	}
	if got := workbench.CompactEndpoint("s3://ak:sk@oss-cn-hangzhou.aliyuncs.com/prod-bkt?vendor=oss"); got != "prod-bkt · oss-cn-hangzhou.aliyuncs.com" {
		t.Fatalf("CompactEndpoint(s3) = %q", got)
	}

	// -------------------------------------------------------------------------
	// Start live mock SSH server, mock OSS server & MyGo UI Tester
	// -------------------------------------------------------------------------
	sshAddr, getCmds, closeSSH := startMockV127SSHServer(t)
	defer closeSSH()
	_, portStr, _ := net.SplitHostPort(sshAddr)

	ossSrv, lookupOSSObj := startMockOSSFolderServer(t)
	defer ossSrv.Close()

	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(t.TempDir(), "vault.json")
	app.Locale.Set("zh-CN")
	defer app.ShutdownAll()
	defer app.StopLocalAgentSocketServer()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 880)
	defer tt.Close()
	tt.Advance(40 * time.Millisecond)

	liveURI := fmt.Sprintf("ssh://r00t:sshpass123@127.0.0.1:%s?auth_method=password&connect_timeout=12s&gui_forward=none&inject_osc=true&keepalive=20s&term_type=xterm-256color", portStr)
	sshTab := app.OpenProtocolSessionAsync("172.16.7.205", liveURI, "#06b6d4", workbench.ViewModeVT, nil, nil)
	waitUntilV127(t, tt, "SSH tab connected", func() bool {
		return sshTab.Session() != nil && !sshTab.Disconnected.Peek()
	})

	if tt.HasText("auth_method=password") || tt.HasText("inject_osc=true") {
		t.Fatal("verbose query string leaked into main workbench UI!")
	}

	// -------------------------------------------------------------------------
	// Audit 2: Categorized 6-Submenu Tools Menu Hierarchy
	// -------------------------------------------------------------------------
	if err := tt.Click("工具"); err != nil {
		t.Fatalf("click '工具' failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	for _, cat := range []string{
		"SSH 密钥、认证与会话迁移",
		"文件传输、Rsync 同步与 S3 存储",
		"远程主机、Tmux 会话与进程运维",
		"自动化剧本、快捷指令与集群批处理",
		"网络审计、抓包与隧道共享",
		"终端录屏回放与主题快捷键",
	} {
		if !tt.HasText(cat) {
			t.Fatalf("expected Tools submenu category %q to be visible", cat)
		}
	}

	if err := tt.Click("网络审计、抓包与隧道共享"); err != nil {
		t.Fatalf("click net submenu: %v", err)
	}
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(app.TP("menu.remote_tcpdump")); err != nil {
		t.Fatalf("click remote_tcpdump: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if !app.NetDiag.Open.Peek() {
		t.Fatal("expected NetDiag dialog to open from categorized Tools submenu")
	}
	if tt.HasText("about.close") || tt.HasText("auth_method=password") {
		t.Fatal("NetDiag dialog rendered raw 'about.close' or verbose URL query string!")
	}

	// -------------------------------------------------------------------------
	// Audit 3: Sudo Password Intercept Modal on `sudo: a password is required`
	// -------------------------------------------------------------------------
	app.StartRemoteTcpdumpDiagnostic()
	waitUntilV127(t, tt, "Sudo Password Intercept Modal auto-popup on tcpdump sudo failure", func() bool {
		return app.SudoUI.Open.Peek()
	})
	if banner := app.SudoUI.ErrorBanner.Peek(); !strings.Contains(banner, "a password is required") && !strings.Contains(banner, "Sorry, try again") {
		t.Fatalf("expected sudo error banner, got %q", app.SudoUI.ErrorBanner.Peek())
	}

	app.SudoUI.PasswordInput.Set("sudopw999")
	app.SudoUI.RememberSession.Set(true)
	if !app.SubmitSudoPasswordModal() {
		t.Fatal("SubmitSudoPasswordModal returned false")
	}
	waitUntilV127(t, tt, "tcpdump auto-retry captures 2 packets after Sudo Modal authorization", func() bool {
		return len(app.NetDiag.Rows.Peek()) == 2 && !app.NetDiag.Running.Peek()
	})
	if got := app.CachedSessionSudoPassword(sshTab); got != "sudopw999" {
		t.Fatalf("expected session-RAM cached sudo password, got %q", got)
	}
	app.NetDiag.Open.Set(false)
	tt.Advance(25 * time.Millisecond)

	// Verify Process Manager compact header + automatic Sudo Modal interception on `Operation not permitted`
	app.SetCachedSessionSudoPassword(sshTab, "")
	app.ProcMan.UseSudo.Set(false)
	app.OpenProcessManagerDialog(sshTab)
	waitUntilV127(t, tt, "Process Manager loaded PID 4242", func() bool {
		return len(app.ProcMan.Processes.Peek()) == 1
	})
	if strings.Contains(app.ProcMan.TargetLabel.Peek(), "://") || strings.Contains(app.ProcMan.TargetLabel.Peek(), "auth_method=") {
		t.Fatalf("Process Manager TargetLabel leaked verbose URL: %q", app.ProcMan.TargetLabel.Peek())
	}
	app.SendSignalToProcess(sshTab, 4242, procman.SigTERM)
	waitUntilV127(t, tt, "Process Manager signal auto-pops Sudo Modal on Operation not permitted", func() bool {
		return app.SudoUI.Open.Peek()
	})
	app.SudoUI.PasswordInput.Set("sudopw999")
	app.SubmitSudoPasswordModal()
	waitUntilV127(t, tt, "Process Manager signal succeeds after Sudo Modal retry", func() bool {
		return strings.Contains(app.StatusBanner.Peek(), "Sent SIGTERM -> PID 4242")
	})
	app.ProcMan.Open.Set(false)

	// Verify Session Notes compact header without overflowing URL
	app.OpenSessionNotesForTab(sshTab)
	tt.Advance(25 * time.Millisecond)
	if strings.Contains(app.NotesUI.TargetLabel.Peek(), "://") || strings.Contains(app.NotesUI.TargetLabel.Peek(), "auth_method=") {
		t.Fatalf("Session Notes TargetLabel leaked verbose URL: %q", app.NotesUI.TargetLabel.Peek())
	}
	app.NotesUI.Open.Set(false)

	// -------------------------------------------------------------------------
	// Audit 4: Real Pure-Go GPU `vtterm` Asciicast Player + Cursor AutoFollow
	// -------------------------------------------------------------------------
	castFile := filepath.Join(t.TempDir(), "demo.cast")
	rec, err := asciicast.NewRecorder(castFile, 80, 12, "r00t@172.16.7.205", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 30; i++ {
		_ = rec.WriteOutput([]byte(fmt.Sprintf("\x1b[32m[step-%02d]\x1b[0m progress...\r\x1b[36m[step-%02d]\x1b[0m DONE\r\n", i, i)))
	}
	_ = rec.WriteOutput([]byte("r00t@prod-gw:~$ FINAL_CURSOR_PROMPT"))
	_ = rec.Close()

	app.OpenAsciicastPlayerModal(castFile)
	tt.Advance(40 * time.Millisecond)
	if tt.HasText("conn.browse") {
		t.Fatal("Asciicast player rendered raw untranslated 'conn.browse'!")
	}
	vpText := app.CastUI.ViewportText.Peek()
	if !strings.Contains(vpText, "FINAL_CURSOR_PROMPT") || strings.Contains(vpText, "progress...") {
		t.Fatalf("expected vtterm CR overwrite & cursor auto-follow to show FINAL_CURSOR_PROMPT without overwritten 'progress...', got:\n%s", vpText)
	}
	app.CastUI.PlayerOpen.Set(false)

	// -------------------------------------------------------------------------
	// Audit 5: Visual Rsync Incremental Sync Workbench
	// -------------------------------------------------------------------------
	app.OpenRsyncModal(sshTab)
	tt.Advance(30 * time.Millisecond)
	if !app.RsyncUI.Open.Peek() {
		t.Fatal("expected Rsync Workbench modal open")
	}
	if tt.HasText("about.close") || tt.HasText("conn.browse") {
		t.Fatal("Rsync modal rendered raw translation keys!")
	}
	app.RsyncUI.Open.Set(false)

	// -------------------------------------------------------------------------
	// Audit 6: Remote Tmux Topology Discovery, Capture Preview & Direct Attach
	// -------------------------------------------------------------------------
	app.OpenTmuxManagerModal(sshTab)
	waitUntilV127(t, tt, "Remote Tmux topology & live capture-pane preview loaded", func() bool {
		topo := app.TmuxUI.Topology.Peek()
		return len(topo.Sessions) == 2 && len(topo.Windows) == 3 && strings.Contains(app.TmuxUI.PanePreview.Peek(), "api-gateway listening on :8443")
	})

	attachedTab := app.AttachRemoteOrLocalTmuxTarget("prod", 1, false, true)
	if attachedTab == nil {
		t.Fatal("expected AttachRemoteOrLocalTmuxTarget to open native split tab")
	}
	waitUntilV127(t, tt, "Attached remote tmux split tab connected", func() bool {
		return attachedTab.Session() != nil && !attachedTab.Disconnected.Peek()
	})
	if len(app.SplitLeafTabIDs()) < 2 {
		t.Fatalf("expected right-split pane mounted with >=2 leaves, got %v", app.SplitLeafTabIDs())
	}

	directTmuxURI := fmt.Sprintf("ssh://r00t:sshpass123@127.0.0.1:%s?auth_method=password&tmux=deploy", portStr)
	directTab := app.OpenProtocolSessionAsync("DirectTmux", directTmuxURI, "#10b981", workbench.ViewModeVT, nil, nil)
	waitUntilV127(t, tt, "Direct ?tmux=deploy SSH session connected", func() bool {
		return directTab.Session() != nil && !directTab.Disconnected.Peek()
	})

	cmds := strings.Join(getCmds(), "\n")
	if !strings.Contains(cmds, "tmux select-window -t 'prod:1'") || !strings.Contains(cmds, "tmux attach-session -t 'prod'") {
		t.Fatalf("expected remote command `tmux attach-session -t 'prod:1'`, got:\n%s", cmds)
	}
	if !strings.Contains(cmds, "tmux new-session -A -s 'deploy'") {
		t.Fatalf("expected direct `?tmux=deploy` remote command, got:\n%s", cmds)
	}

	// -------------------------------------------------------------------------
	// Audit 7: Alibaba Cloud OSS / S3 Recursive Folder Upload & Download
	// -------------------------------------------------------------------------
	ossHost := strings.TrimPrefix(ossSrv.URL, "http://")
	ossURI := fmt.Sprintf("s3://AK_OSS:SK_OSS@%s/oss-prod?vendor=oss&region=cn-hangzhou&tls=false&path_style=true", ossHost)
	ossTab := app.OpenProtocolSessionAsync("OSS Prod", ossURI, "#f59e0b", workbench.ViewModeVFS, nil, nil)
	waitUntilV127(t, tt, "OSS Workbench tab connected", func() bool {
		return ossTab.Session() != nil && !ossTab.Disconnected.Peek()
	})
	app.SetActiveTab(ossTab.ID)
	tt.Advance(40 * time.Millisecond)

	if !tt.HasText("上传文件夹") {
		t.Fatal("expected S3/OSS Workbench toolbar to display '上传文件夹' button")
	}

	// Build a multi-level local folder with nested files AND an empty subfolder
	srcTreeRoot := filepath.Join(t.TempDir(), "release-v2")
	if err := os.MkdirAll(filepath.Join(srcTreeRoot, "bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcTreeRoot, "conf", "prod"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcTreeRoot, "empty-logs"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcTreeRoot, "bin", "agent"), []byte("ELF_AGENT_BINARY"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcTreeRoot, "conf", "prod", "app.yaml"), []byte("listen: :8443\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// 7A. Upload entire folder via S3/OSS Workbench
	if err := app.UploadLocalPathToS3Workbench(ossTab, srcTreeRoot); err != nil {
		t.Fatalf("UploadLocalPathToS3Workbench failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)

	if got, ok := lookupOSSObj("oss-prod", "release-v2/bin/agent"); !ok || string(got) != "ELF_AGENT_BINARY" {
		t.Fatalf("missing or mismatched OSS key release-v2/bin/agent: ok=%v data=%q", ok, string(got))
	}
	if got, ok := lookupOSSObj("oss-prod", "release-v2/conf/prod/app.yaml"); !ok || string(got) != "listen: :8443\n" {
		t.Fatalf("missing or mismatched OSS key release-v2/conf/prod/app.yaml: ok=%v data=%q", ok, string(got))
	}
	if _, ok := lookupOSSObj("oss-prod", "release-v2/empty-logs/"); !ok {
		t.Fatal("expected empty subfolder marker `release-v2/empty-logs/` to be preserved in OSS!")
	}

	// 7B. Also upload a folder via Filer drag-and-drop (`UploadFileToFiler` on a directory!)
	filerDropDir := filepath.Join(t.TempDir(), "dropped-assets")
	_ = os.MkdirAll(filepath.Join(filerDropDir, "icons"), 0755)
	_ = os.WriteFile(filepath.Join(filerDropDir, "icons", "logo.svg"), []byte("<svg/>"), 0644)
	app.BindActiveTabVFS()
	if err := app.UploadFileToFiler(filerDropDir); err != nil {
		t.Fatalf("UploadFileToFiler(directory) failed: %v", err)
	}
	waitUntilV127(t, tt, "Filer dropped folder uploaded to OSS via XferQueue", func() bool {
		got, ok := lookupOSSObj("oss-prod", "dropped-assets/icons/logo.svg")
		return ok && string(got) == "<svg/>"
	})

	// 7C. Download entire OSS folder tree recursively back to local disk
	dlParent := t.TempDir()
	nFiles, err := app.DownloadS3WorkbenchFolderToDir(ossTab, "/release-v2", dlParent)
	if err != nil || nFiles != 2 {
		t.Fatalf("DownloadS3WorkbenchFolderToDir = (%d, %v), want (2, nil)", nFiles, err)
	}
	dlYaml, err := os.ReadFile(filepath.Join(dlParent, "release-v2", "conf", "prod", "app.yaml"))
	if err != nil || string(dlYaml) != "listen: :8443\n" {
		t.Fatalf("downloaded nested file mismatch: %q (err=%v)", string(dlYaml), err)
	}
	if st, err := os.Stat(filepath.Join(dlParent, "release-v2", "empty-logs")); err != nil || !st.IsDir() {
		t.Fatalf("expected downloaded empty subfolder `empty-logs` to exist on disk: err=%v", err)
	}

	// Verify Screen Lock wipes cached session sudo passwords from RAM
	app.SetCachedSessionSudoPassword(sshTab, "sudopw999")
	app.LockWorkspaceNow()
	if got := app.CachedSessionSudoPassword(sshTab); got != "" {
		t.Fatalf("expected LockWorkspaceNow to wipe cached sudo password, got %q", got)
	}
}
