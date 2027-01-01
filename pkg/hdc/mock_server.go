// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file mock_server.go
 * @brief In-memory Mock OpenHarmony 5.0 / HarmonyOS NEXT device speaking authentic
 *        4-byte BE "OHOS HDC" channel framing on both :8710 Server and :55555 Direct
 *        hdcd sockets, serving snapshot_display JPEG screen frames with uinput touch
 *        markers, virtual filesystem (including root-protected /data/app/el2 sandbox),
 *        live HiLog domain/tag streaming, HAP bundle state machine (bm / aa), and
 *        fport/rport rules for deterministic CI & real GUI chaos verification.
 * @ingroup hdc
 */
package hdc

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MockOHFile represents an in-memory file or directory on a MockOHOSDevice.
type MockOHFile struct {
	Path      string
	IsDir     bool
	Mode      uint32
	Data      []byte
	ModTime   time.Time
	Owner     string
	Protected bool
}

// MockUInputTouch records an OpenHarmony `uinput -T` touch click, long-press, or move gesture.
type MockUInputTouch struct {
	Kind string // "click", "longpress", "move"
	X0   int
	Y0   int
	X1   int
	Y1   int
	At   time.Time
}

// MockOHOSDevice simulates an OpenHarmony 5.0 device & :8710 HDC Server.
type MockOHOSDevice struct {
	ConnectKey   string
	Model        string
	Brand        string
	ProductName  string
	OSFullName   string
	APIVersion   int
	BuildVersion string

	mu          sync.Mutex
	files       map[string]*MockOHFile
	bundles     map[string]BundleInfo
	hilogHist   []string
	hilogSubs   map[uint64]chan string
	nextLogSub  uint64
	forwards    map[string]ForwardRule
	screenW     int
	screenH     int
	rotated     bool
	lastTouch   MockUInputTouch
	touches     []MockUInputTouch
	keys        []int
	inputTexts  []string
	frameTick   atomic.Uint32

	serverLn net.Listener
	directLn net.Listener
	closed   atomic.Bool
}

// NewMockOHOSDevice launches an in-memory OpenHarmony 5.0 HDC Server (:8710-compatible)
// and Direct TCP hdcd (:55555-compatible) mock device.
func NewMockOHOSDevice() (*MockOHOSDevice, error) {
	now := time.Now()
	m := &MockOHOSDevice{
		ConnectKey:   "7001005458323933328A01",
		Model:        "Mate 60 Pro",
		Brand:        "OHOS",
		ProductName:  "ALN-AL00",
		OSFullName:   "OpenHarmony-5.0.2.120",
		APIVersion:   14,
		BuildVersion: "ALN-AL00 5.0.0.120(SP8)",
		files:        make(map[string]*MockOHFile),
		bundles:      make(map[string]BundleInfo),
		hilogSubs:    make(map[uint64]chan string),
		forwards:     make(map[string]ForwardRule),
		screenW:      360,
		screenH:      780,
	}

	for _, dir := range []string{
		"/", "/data", "/data/local", "/data/local/tmp",
		"/storage", "/storage/Users", "/storage/Users/currentUser",
		"/data/app", "/data/app/el1", "/data/app/el2", "/data/app/el2/100",
		"/data/app/el2/100/base", "/data/app/el2/100/base/com.ohos.demo",
	} {
		prot := strings.HasPrefix(dir, "/data/app/el2")
		owner := "shell"
		if prot {
			owner = "root"
		}
		m.files[dir] = &MockOHFile{
			Path:      dir,
			IsDir:     true,
			Mode:      sIFDIR | 0o755,
			ModTime:   now,
			Owner:     owner,
			Protected: prot,
		}
	}
	m.files["/data/local/tmp/ohos_readme.txt"] = &MockOHFile{
		Path:    "/data/local/tmp/ohos_readme.txt",
		Mode:    0o100644,
		Data:    []byte("Welcome to OpenHarmony 5.0 HDC workspace!\n"),
		ModTime: now,
		Owner:   "shell",
	}
	m.files["/data/local/tmp/module.json5"] = &MockOHFile{
		Path:    "/data/local/tmp/module.json5",
		Mode:    0o100644,
		Data:    []byte("{\n  \"module\": { \"name\": \"entry\", \"type\": \"entry\" }\n}\n"),
		ModTime: now,
		Owner:   "shell",
	}
	m.files["/data/app/el2/100/base/com.ohos.demo/secret_kv.json"] = &MockOHFile{
		Path:      "/data/app/el2/100/base/com.ohos.demo/secret_kv.json",
		Mode:      0o100600,
		Data:      []byte("{\"distributed_token\":\"ohos-el2-root-only-99\"}\n"),
		ModTime:   now,
		Owner:     "root",
		Protected: true,
	}

	m.bundles["com.ohos.demo"] = BundleInfo{
		BundleName:  "com.ohos.demo",
		HAPPath:     "/data/app/el1/bundle/public/com.ohos.demo/entry.hap",
		MainAbility: "EntryAbility",
		IsSystem:    false,
	}
	m.files["/data/app/el1/bundle"] = &MockOHFile{Path: "/data/app/el1/bundle", IsDir: true, Mode: sIFDIR | 0o755, ModTime: now, Owner: "system"}
	m.files["/data/app/el1/bundle/public"] = &MockOHFile{Path: "/data/app/el1/bundle/public", IsDir: true, Mode: sIFDIR | 0o755, ModTime: now, Owner: "system"}
	m.files["/data/app/el1/bundle/public/com.ohos.demo"] = &MockOHFile{Path: "/data/app/el1/bundle/public/com.ohos.demo", IsDir: true, Mode: sIFDIR | 0o755, ModTime: now, Owner: "system"}
	m.files["/data/app/el1/bundle/public/com.ohos.demo/entry.hap"] = &MockOHFile{
		Path:    "/data/app/el1/bundle/public/com.ohos.demo/entry.hap",
		Mode:    0o100644,
		Data:    []byte("PK\x03\x04mock-ohos-entry-hap"),
		ModTime: now,
		Owner:   "system",
	}
	m.bundles["com.ohos.settings"] = BundleInfo{
		BundleName:  "com.ohos.settings",
		HAPPath:     "/system/app/com.ohos.settings/Settings.hap",
		MainAbility: "MainAbility",
		IsSystem:    true,
	}

	m.hilogHist = []string{
		"01-01 02:55:00.110  1120  1180 I C01300/AbilityMgr: StartAbility com.ohos.demo/EntryAbility succeeded",
		"01-01 02:55:01.205  3104  3104 D A00010/OHOSDemo: ArkUI Stage initialized on Vulkan backend",
		"01-01 02:55:02.418  3104  3122 W C01400/ArkCompiler: GC pause 11ms exceeded minor threshold",
		"01-01 02:55:03.902  1540  1602 E C015B0/NetConnMgr: Cellular fallback probe scheduled",
	}

	var err1, err2 error
	m.serverLn, err1 = net.Listen("tcp", "127.0.0.1:0")
	m.directLn, err2 = net.Listen("tcp", "127.0.0.1:0")
	if err1 != nil || err2 != nil {
		_ = m.Close()
		if err1 != nil {
			return nil, err1
		}
		return nil, err2
	}

	go m.serveLoop(m.serverLn, false)
	go m.serveLoop(m.directLn, true)
	return m, nil
}

func (m *MockOHOSDevice) ServerAddr() string    { return m.serverLn.Addr().String() }
func (m *MockOHOSDevice) DirectTCPAddr() string { return m.directLn.Addr().String() }

func (m *MockOHOSDevice) EmitHiLog(level, domainTag, message string) {
	ts := time.Now().Format("01-02 15:04:05.000")
	line := fmt.Sprintf("%s  3104  3104 %s %s: %s", ts, level, domainTag, message)
	m.mu.Lock()
	m.hilogHist = append(m.hilogHist, line)
	for _, ch := range m.hilogSubs {
		select {
		case ch <- line:
		default:
		}
	}
	m.mu.Unlock()
}

func (m *MockOHOSDevice) RecordedTouches() []MockUInputTouch {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]MockUInputTouch, len(m.touches))
	copy(cp, m.touches)
	return cp
}

func (m *MockOHOSDevice) RecordedKeys() []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]int, len(m.keys))
	copy(cp, m.keys)
	return cp
}

func (m *MockOHOSDevice) Close() error {
	if m.closed.Swap(true) {
		return nil
	}
	for _, ln := range []net.Listener{m.serverLn, m.directLn} {
		if ln != nil {
			_ = ln.Close()
		}
	}
	m.mu.Lock()
	for id, ch := range m.hilogSubs {
		close(ch)
		delete(m.hilogSubs, id)
	}
	m.mu.Unlock()
	return nil
}

func (m *MockOHOSDevice) serveLoop(ln net.Listener, isDirect bool) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go m.handleChannelConn(c, isDirect)
	}
}

func (m *MockOHOSDevice) handleChannelConn(c net.Conn, isDirect bool) {
	defer c.Close()

	// 1. Send 12-byte "OHOS HDC" ChannelHandShake
	var hello [handshakeBannerSize + 4]byte
	copy(hello[:handshakeBannerSize], HandshakeBanner)
	if err := WriteChannelFrame(c, hello[:]); err != nil {
		return
	}

	// 2. Read client ChannelHandShake
	cliHello, err := ReadChannelFrame(c)
	if err != nil || len(cliHello) < len(HandshakeBanner) || !bytes.HasPrefix(cliHello, []byte(HandshakeBanner)) {
		return
	}
	var reqKey string
	if len(cliHello) > handshakeBannerSize {
		rawKey := cliHello[handshakeBannerSize:]
		if nul := bytes.IndexByte(rawKey, 0); nul >= 0 {
			rawKey = rawKey[:nul]
		}
		reqKey = strings.TrimSpace(string(rawKey))
	}

	// 3. Read HDC command frame
	cmdFrame, err := ReadChannelFrame(c)
	if err != nil {
		return
	}
	cmd := strings.TrimSpace(string(cmdFrame))

	if !isDirect && reqKey != "" && reqKey != m.ConnectKey && reqKey != m.DirectTCPAddr() &&
		!strings.HasPrefix(cmd, "list targets") && !strings.HasPrefix(cmd, "tconn ") {
		_ = WriteChannelFrame(c, []byte(fmt.Sprintf("[Fail]ExecuteCommand need connect-key? %s not found\n", reqKey)))
		return
	}

	switch {
	case cmd == "list targets -v" || cmd == "list targets":
		line := fmt.Sprintf("%s\tUSB\tConnected\tlocalhost\tmodel:%s\n",
			m.ConnectKey, strings.ReplaceAll(m.Model, " ", "_"))
		_ = WriteChannelFrame(c, []byte(line))

	case strings.HasPrefix(cmd, "tconn "):
		addr := strings.TrimSpace(strings.TrimPrefix(cmd, "tconn "))
		_ = WriteChannelFrame(c, []byte("Connect OK "+addr+"\n"))

	case cmd == "fport ls":
		m.mu.Lock()
		var lines []string
		for _, r := range m.forwards {
			tag := "[Forward]"
			a1, a2 := r.Local, r.Remote
			if r.Direction == "reverse" {
				tag = "[Reverse]"
				a1, a2 = r.Remote, r.Local
			}
			lines = append(lines, fmt.Sprintf("%s    %s %s    %s", m.ConnectKey, a1, a2, tag))
		}
		m.mu.Unlock()
		sort.Strings(lines)
		if len(lines) == 0 {
			_ = WriteChannelFrame(c, []byte("[Empty]\n"))
		} else {
			_ = WriteChannelFrame(c, []byte(strings.Join(lines, "\n")+"\n"))
		}

	case strings.HasPrefix(cmd, "fport rm "):
		args := strings.Fields(strings.TrimPrefix(cmd, "fport rm "))
		if len(args) >= 2 {
			key := args[0] + "->" + args[1]
			m.mu.Lock()
			delete(m.forwards, key)
			m.mu.Unlock()
			_ = WriteChannelFrame(c, []byte("Remove forward ruler success\n"))
		} else {
			_ = WriteChannelFrame(c, []byte("[Fail]Invalid fport rm arguments\n"))
		}

	case strings.HasPrefix(cmd, "fport "):
		args := strings.Fields(strings.TrimPrefix(cmd, "fport "))
		if len(args) >= 2 {
			key := args[0] + "->" + args[1]
			m.mu.Lock()
			m.forwards[key] = ForwardRule{
				ConnectKey: m.ConnectKey,
				Local:      args[0],
				Remote:     args[1],
				Direction:  "forward",
			}
			m.mu.Unlock()
			_ = WriteChannelFrame(c, []byte("Forwardport result:OK\n"))
		}

	case strings.HasPrefix(cmd, "rport "):
		args := strings.Fields(strings.TrimPrefix(cmd, "rport "))
		if len(args) >= 2 {
			key := args[0] + "->" + args[1]
			m.mu.Lock()
			m.forwards[key] = ForwardRule{
				ConnectKey: m.ConnectKey,
				Remote:     args[0],
				Local:      args[1],
				Direction:  "reverse",
			}
			m.mu.Unlock()
			_ = WriteChannelFrame(c, []byte("Forwardport result:OK\n"))
		}

	case cmd == "hilog" || cmd == "shell hilog":
		m.handleHiLogStream(c)

	case strings.HasPrefix(cmd, "file pull "):
		target := cleanOHOSPath(strings.TrimPrefix(cmd, "file pull "))
		m.mu.Lock()
		f := m.files[target]
		var data []byte
		if f != nil && !f.Protected {
			data = append([]byte{}, f.Data...)
		}
		m.mu.Unlock()
		if f != nil && !f.Protected && len(data) > 0 {
			_ = WriteChannelFrame(c, data)
		}

	case strings.HasPrefix(cmd, "file push "):
		spec := strings.TrimPrefix(cmd, "file push ")
		targetPath := spec
		perm := uint32(0o644)
		if idx := strings.LastIndexByte(spec, ','); idx > 0 {
			targetPath = spec[:idx]
			if p, pErr := strconv.ParseUint(spec[idx+1:], 8, 32); pErr == nil && p > 0 {
				perm = uint32(p) & 0o777
			}
		}
		clean := cleanOHOSPath(targetPath)
		var buf bytes.Buffer
		for {
			fr, rErr := ReadChannelFrame(c)
			if len(fr) > 0 {
				_, _ = buf.Write(fr)
			}
			if rErr != nil {
				break
			}
		}
		if !strings.HasPrefix(clean, "/data/app/el2/") {
			m.mu.Lock()
			m.ensureParentDirsLocked(clean)
			m.files[clean] = &MockOHFile{
				Path:    clean,
				Mode:    0o100000 | perm,
				Data:    buf.Bytes(),
				ModTime: time.Now(),
				Owner:   "shell",
			}
			m.mu.Unlock()
		}

	case cmd == "shell":
		m.handleInteractiveShell(c)

	case strings.HasPrefix(cmd, "shell "):
		sub := strings.TrimPrefix(cmd, "shell ")
		out := m.evalShell(sub)
		if len(out) > 0 {
			// Split large outputs (like JPEG snapshots) into 32 KiB framed chunks
			const chunkSz = 32 * 1024
			for off := 0; off < len(out); off += chunkSz {
				end := off + chunkSz
				if end > len(out) {
					end = len(out)
				}
				if err := WriteChannelFrame(c, out[off:end]); err != nil {
					return
				}
			}
		}

	case strings.HasPrefix(cmd, "target boot"):
		m.EmitHiLog("I", "C02900/PowerMgr", "Target reboot requested: "+cmd)
		_ = WriteChannelFrame(c, []byte("Rebooting...\n"))

	case strings.HasPrefix(cmd, "tcp:"):
		st := newFramedChannelStream(c)
		_, _ = io.Copy(st, st)
	}
}

func (m *MockOHOSDevice) handleInteractiveShell(c net.Conn) {
	_ = WriteChannelFrame(c, []byte("$ "))
	var lineBuf bytes.Buffer
	for {
		fr, err := ReadChannelFrame(c)
		if err != nil {
			return
		}
		// Echo back
		_ = WriteChannelFrame(c, bytes.ReplaceAll(fr, []byte("\r"), []byte("\r\n")))
		for _, b := range fr {
			if b == '\r' || b == '\n' {
				line := strings.TrimSpace(lineBuf.String())
				lineBuf.Reset()
				if line == "exit" {
					return
				}
				if line != "" {
					out := m.evalShell(line)
					if len(out) > 0 {
						_ = WriteChannelFrame(c, bytes.ReplaceAll(out, []byte("\n"), []byte("\r\n")))
					}
				}
				_ = WriteChannelFrame(c, []byte("$ "))
			} else if b == 0x7f || b == 0x08 {
				if lineBuf.Len() > 0 {
					cur := lineBuf.Bytes()
					lineBuf.Reset()
					_, _ = lineBuf.Write(cur[:len(cur)-1])
				}
			} else {
				lineBuf.WriteByte(b)
			}
		}
	}
}

func (m *MockOHOSDevice) handleHiLogStream(c net.Conn) {
	m.mu.Lock()
	hist := make([]string, len(m.hilogHist))
	copy(hist, m.hilogHist)
	m.nextLogSub++
	subID := m.nextLogSub
	ch := make(chan string, 64)
	m.hilogSubs[subID] = ch
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.hilogSubs, subID)
		m.mu.Unlock()
	}()

	for _, ln := range hist {
		if err := WriteChannelFrame(c, []byte(ln+"\n")); err != nil {
			return
		}
	}
	for ln := range ch {
		if err := WriteChannelFrame(c, []byte(ln+"\n")); err != nil {
			return
		}
	}
}

func (m *MockOHOSDevice) renderHarmonyScreenJPEG() []byte {
	tick := m.frameTick.Add(1)
	m.mu.Lock()
	w, h := m.screenW, m.screenH
	if m.rotated {
		w, h = h, w
	}
	lastT := m.lastTouch
	hasTouches := len(m.touches) > 0 || len(m.keys) > 0
	m.mu.Unlock()

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	// Deep HarmonyOS NEXT cosmos blue gradient + circular Harmony ring accent & 4 service cards
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			r := uint8(12 + (y*18)/h)
			g := uint8(26 + (x*30)/w)
			b := uint8(64 + ((x+y)*28)/(w+h))
			if y < 30 {
				r, g, b = 8, 14, 30
			} else if y > h-40 {
				r, g, b = 10, 18, 36
			}
			img.SetRGBA(x, y, color.RGBA{R: r, G: g, B: b, A: 255})
		}
	}

	// HarmonyOS iconic glowing blue-cyan ring in upper hero card
	cx0, cy0 := w/2, 120
	for dy := -42; dy <= 42; dy++ {
		for dx := -42; dx <= 42; dx++ {
			d2 := dx*dx + dy*dy
			if d2 >= 30*30 && d2 <= 42*42 {
				px, py := cx0+dx, cy0+dy
				if px >= 0 && px < w && py >= 0 && py < h {
					img.SetRGBA(px, py, color.RGBA{R: 56, G: 189, B: 248, A: 255})
				}
			}
		}
	}

	// ArkUI service widgets
	cards := []color.RGBA{
		{R: 14, G: 165, B: 233, A: 255},
		{R: 16, G: 185, B: 129, A: 255},
		{R: 99, G: 102, B: 241, A: 255},
		{R: 245, G: 158, B: 11, A: 255},
	}
	for idx, col := range cards {
		tx := 34 + (idx%2)*152
		ty := 210 + (idx/2)*124
		for yy := ty; yy < ty+82 && yy < h-50; yy++ {
			for xx := tx; xx < tx+112 && xx < w-20; xx++ {
				img.SetRGBA(xx, yy, col)
			}
		}
	}

	// Live heartbeat indicator + active uinput touch indicator
	barX := int((tick*20)%uint32(w-40)) + 20
	for yy := 40; yy < 48 && yy < h; yy++ {
		for xx := barX; xx < barX+26 && xx < w; xx++ {
			img.SetRGBA(xx, yy, color.RGBA{R: 56, G: 189, B: 248, A: 255})
		}
	}
	if hasTouches {
		tx, ty := lastT.X1, lastT.Y1
		if tx == 0 && ty == 0 {
			tx, ty = lastT.X0, lastT.Y0
		}
		if tx <= 0 || tx >= w {
			tx = w / 2
		}
		if ty <= 0 || ty >= h {
			ty = h / 2
		}
		for dy := -18; dy <= 18; dy++ {
			for dx := -18; dx <= 18; dx++ {
				if dx*dx+dy*dy <= 18*18 {
					px, py := tx+dx, ty+dy
					if px >= 0 && px < w && py >= 0 && py < h {
						img.SetRGBA(px, py, color.RGBA{R: 250, G: 204, B: 21, A: 255})
					}
				}
			}
		}
	}

	var out bytes.Buffer
	_ = jpeg.Encode(&out, img, &jpeg.Options{Quality: 88})
	return out.Bytes()
}

func (m *MockOHOSDevice) ensureParentDirsLocked(p string) {
	dir := path.Dir(p)
	for dir != "/" && dir != "." && dir != "" {
		if _, ok := m.files[dir]; !ok {
			m.files[dir] = &MockOHFile{
				Path:    dir,
				IsDir:   true,
				Mode:    sIFDIR | 0o755,
				ModTime: time.Now(),
				Owner:   "shell",
			}
		}
		dir = path.Dir(dir)
	}
}

func (m *MockOHOSDevice) evalShell(rawCmd string) []byte {
	isRoot := false
	cmd := strings.TrimSpace(rawCmd)
	if strings.HasPrefix(cmd, "if [ \"$(id -u") {
		isRoot = true
		if idx := strings.Index(cmd, "then sh -c "); idx > 0 {
			rest := cmd[idx+len("then sh -c "):]
			if semi := strings.Index(rest, "; else "); semi > 0 {
				cmd = unquoteSingle(strings.TrimSpace(rest[:semi]))
			}
		}
	} else if strings.HasPrefix(cmd, "su -c ") {
		isRoot = true
		cmd = unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "su -c ")))
	}

	// 1. snapshot_display screen frame
	if strings.HasPrefix(cmd, "snapshot_display ") {
		return m.renderHarmonyScreenJPEG()
	}

	// 2. QuerySystemSummary batched script
	if strings.Contains(cmd, "===OHPROPS===") {
		uidLine := "uid=2000(shell) gid=2000(shell)"
		if isRoot {
			uidLine = "uid=0(root) gid=0(root)"
		}
		m.mu.Lock()
		res := fmt.Sprintf("%dx%d", m.screenW, m.screenH)
		if m.rotated {
			res = fmt.Sprintf("%dx%d", m.screenH, m.screenW)
		}
		m.mu.Unlock()
		text := strings.Join([]string{
			"===OHPROPS===",
			m.Brand,
			m.Model,
			m.ProductName,
			m.OSFullName,
			strconv.Itoa(m.APIVersion),
			"arm64-v8a",
			m.BuildVersion,
			"===OHDISP===",
			"activeMode: " + res + " 120Hz",
			"===OHBATT===",
			"capacity: 92",
			"charging status: Charging",
			"temperature: 298",
			"===OHMEM===",
			"MemTotal:       16384000 kB",
			"MemAvailable:   10813440 kB",
			"===OHDF===",
			"/dev/block/userdata 251658240 68157440 183500800 27% /data",
			"===OHSEC===",
			uidLine,
			"Enforcing",
			"02:56:10 up 5 days, 9:42, 0 users, load average: 0.25, 0.21, 0.18",
		}, "\n") + "\n"
		return []byte(text)
	}

	if cmd == "param get const.product.model" {
		return []byte(m.Model + "\n")
	}

	// 3. uinput & rotation & text input
	if strings.HasPrefix(cmd, "uinput ") {
		m.recordUInput(cmd)
		return nil
	}
	if strings.HasPrefix(cmd, "param set persist.display.rotation ") {
		m.mu.Lock()
		m.rotated = !m.rotated
		m.mu.Unlock()
		return nil
	}
	if strings.HasPrefix(cmd, "uitest uiInput inputText ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "uitest uiInput inputText "))
		if len(args) >= 3 {
			m.mu.Lock()
			m.inputTexts = append(m.inputTexts, args[2])
			m.mu.Unlock()
		}
		return nil
	}

	// 4. VFS stat / directory listing / read / base64 write / mkdir / mv / rm / chmod
	if strings.HasPrefix(cmd, "cd ") && strings.Contains(cmd, "stat -c '%f|%s|%Y|%U|%G|%n'") {
		endIdx := strings.Index(cmd[3:], " 2>&1")
		dirArg := "/data/local/tmp"
		if endIdx > 0 {
			dirArg = cleanOHOSPath(unquoteSingle(strings.TrimSpace(cmd[3 : 3+endIdx])))
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		df := m.files[dirArg]
		if df == nil {
			return []byte("No such file or directory\n")
		}
		if df.Protected && !isRoot {
			return []byte("Permission denied\n")
		}
		var lines []string
		for p, f := range m.files {
			if p != dirArg && path.Dir(p) == dirArg {
				lines = append(lines, fmt.Sprintf("%x|%d|%d|%s|%s|%s",
					f.Mode, len(f.Data), f.ModTime.Unix(), f.Owner, f.Owner, path.Base(p)))
			}
		}
		sort.Strings(lines)
		return []byte(strings.Join(lines, "\n") + "\n")
	}

	if strings.HasPrefix(cmd, "stat -c '%f|%s|%Y|%U|%G' ") {
		rest := strings.TrimPrefix(cmd, "stat -c '%f|%s|%Y|%U|%G' ")
		if idx := strings.Index(rest, " 2>&1"); idx > 0 {
			rest = rest[:idx]
		}
		target := cleanOHOSPath(unquoteSingle(strings.TrimSpace(rest)))
		m.mu.Lock()
		defer m.mu.Unlock()
		f := m.files[target]
		if f == nil {
			return []byte("No such file or directory\n")
		}
		if f.Protected && !isRoot {
			return []byte("Permission denied\n")
		}
		return []byte(fmt.Sprintf("%x|%d|%d|%s|%s\n", f.Mode, len(f.Data), f.ModTime.Unix(), f.Owner, f.Owner))
	}

	if strings.HasPrefix(cmd, "cat ") {
		target := cleanOHOSPath(unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "cat "))))
		m.mu.Lock()
		defer m.mu.Unlock()
		f := m.files[target]
		if f == nil {
			return []byte("No such file or directory\n")
		}
		if f.Protected && !isRoot {
			return []byte("Permission denied\n")
		}
		return append([]byte{}, f.Data...)
	}

	if strings.HasPrefix(cmd, "mkdir -p ") && strings.Contains(cmd, " && : > ") {
		parts := strings.SplitN(cmd, " && : > ", 2)
		target := cleanOHOSPath(unquoteSingle(strings.TrimSpace(parts[1])))
		if strings.HasPrefix(target, "/data/app/el2/") && !isRoot {
			return []byte("Permission denied\n")
		}
		m.mu.Lock()
		m.ensureParentDirsLocked(target)
		m.files[target] = &MockOHFile{
			Path:      target,
			Mode:      0o100644,
			ModTime:   time.Now(),
			Owner:     "root",
			Protected: strings.HasPrefix(target, "/data/app/el2/"),
		}
		m.mu.Unlock()
		return nil
	}

	if strings.HasPrefix(cmd, "printf '%s' ") && strings.Contains(cmd, " | base64 -d >> ") {
		parts := strings.SplitN(strings.TrimPrefix(cmd, "printf '%s' "), " | base64 -d >> ", 2)
		b64 := unquoteSingle(strings.TrimSpace(parts[0]))
		target := cleanOHOSPath(unquoteSingle(strings.TrimSpace(parts[1])))
		raw, _ := base64.StdEncoding.DecodeString(b64)
		m.mu.Lock()
		if f := m.files[target]; f != nil {
			f.Data = append(f.Data, raw...)
		}
		m.mu.Unlock()
		return nil
	}

	if strings.HasPrefix(cmd, "mkdir -p ") {
		first := strings.SplitN(cmd, " && ", 2)[0]
		target := cleanOHOSPath(unquoteSingle(strings.TrimSpace(strings.TrimPrefix(first, "mkdir -p "))))
		m.mu.Lock()
		m.ensureParentDirsLocked(target + "/_")
		m.mu.Unlock()
		return nil
	}

	if strings.HasPrefix(cmd, "mv -f ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "mv -f "))
		if len(args) >= 2 {
			oldP, newP := cleanOHOSPath(args[0]), cleanOHOSPath(args[1])
			m.mu.Lock()
			if f, ok := m.files[oldP]; ok {
				if f.Protected && !isRoot {
					m.mu.Unlock()
					return []byte("Permission denied\n")
				}
				delete(m.files, oldP)
				cp := *f
				cp.Path = newP
				m.files[newP] = &cp
			}
			m.mu.Unlock()
		}
		return nil
	}

	if strings.HasPrefix(cmd, "rm ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "rm "))
		if len(args) >= 1 {
			target := cleanOHOSPath(args[len(args)-1])
			m.mu.Lock()
			for p, f := range m.files {
				if p == target || strings.HasPrefix(p, target+"/") {
					if f.Protected && !isRoot {
						m.mu.Unlock()
						return []byte("Permission denied\n")
					}
					delete(m.files, p)
				}
			}
			m.mu.Unlock()
		}
		return nil
	}

	if strings.HasPrefix(cmd, "chmod ") {
		return nil
	}

	// 5. HiLog & Bundle Manager (bm / aa) & Processes
	if cmd == "hilog -r" {
		m.mu.Lock()
		m.hilogHist = nil
		m.mu.Unlock()
		return []byte("Ring buffer cleared\n")
	}

	if cmd == "bm dump -a" {
		m.mu.Lock()
		var lines []string
		for _, b := range m.bundles {
			kind := "user"
			if b.IsSystem {
				kind = "system"
			}
			lines = append(lines, fmt.Sprintf("%s|%s|%s|%s", b.BundleName, b.HAPPath, kind, b.MainAbility))
		}
		m.mu.Unlock()
		sort.Strings(lines)
		return []byte(strings.Join(lines, "\n") + "\n")
	}

	if strings.HasPrefix(cmd, "bm dump -n ") {
		bName := unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "bm dump -n ")))
		m.mu.Lock()
		info, ok := m.bundles[bName]
		m.mu.Unlock()
		if !ok {
			return []byte("error: failed to get bundle info\n")
		}
		return []byte(fmt.Sprintf("%s:\n{\n  \"bundleName\": %q,\n  \"hapPath\": %q\n}\n", bName, bName, info.HAPPath))
	}

	if strings.HasPrefix(cmd, "bm install -p ") {
		args := splitQuotedArgs(strings.TrimPrefix(cmd, "bm install -p "))
		hapStage := cleanOHOSPath(args[0])
		m.mu.Lock()
		staged := m.files[hapStage]
		if staged == nil || len(staged.Data) == 0 {
			m.mu.Unlock()
			return []byte("error: failed to install bundle, hap missing\n")
		}
		if !bytes.HasPrefix(staged.Data, []byte("PK\x03\x04")) {
			m.mu.Unlock()
			return []byte("error: failed to install bundle, invalid hap signature\n")
		}
		base := strings.TrimSuffix(path.Base(hapStage), ".hap")
		base = strings.TrimSuffix(base, ".hsp")
		bundleName := strings.ReplaceAll(strings.ToLower(base), "-", "_")
		if !strings.Contains(bundleName, ".") {
			bundleName = "com.installed." + bundleName
		}
		installedPath := "/data/app/el1/bundle/public/" + bundleName + "/entry.hap"
		m.ensureParentDirsLocked(installedPath)
		m.files[installedPath] = &MockOHFile{
			Path:    installedPath,
			Mode:    0o100644,
			Data:    append([]byte{}, staged.Data...),
			ModTime: time.Now(),
			Owner:   "system",
		}
		m.bundles[bundleName] = BundleInfo{
			BundleName:  bundleName,
			HAPPath:     installedPath,
			MainAbility: "EntryAbility",
			IsSystem:    false,
		}
		m.mu.Unlock()
		m.EmitHiLog("I", "C01120/BundleMgr", "install bundle successfully: "+bundleName)
		return []byte("install bundle successfully.\n")
	}

	if strings.HasPrefix(cmd, "bm uninstall -n ") {
		bName := unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "bm uninstall -n ")))
		m.mu.Lock()
		_, ok := m.bundles[bName]
		delete(m.bundles, bName)
		m.mu.Unlock()
		if !ok {
			return []byte("error: failed to uninstall bundle\n")
		}
		m.EmitHiLog("I", "C01120/BundleMgr", "uninstall bundle successfully: "+bName)
		return []byte("uninstall bundle successfully.\n")
	}

	if strings.HasPrefix(cmd, "aa start ") || strings.HasPrefix(cmd, "aa force-stop ") || strings.HasPrefix(cmd, "bm clean ") {
		return []byte("start/clean ability successfully.\n")
	}

	if strings.HasPrefix(cmd, "ps") {
		return []byte(strings.Join([]string{
			"PID USER %CPU RSS ARGS",
			"1 root 0.1 9800 /bin/init",
			"620 foundation 2.1 245000 foundation",
			"890 graphics 3.2 198000 render_service",
			"3104 20010042 1.4 156000 com.ohos.demo",
		}, "\n") + "\n")
	}

	if strings.HasPrefix(cmd, "echo ") {
		return []byte(unquoteSingle(strings.TrimSpace(strings.TrimPrefix(cmd, "echo "))) + "\n")
	}

	return []byte("ohos-mock: " + cmd + "\n")
}

func (m *MockOHOSDevice) recordUInput(cmd string) {
	fields := strings.Fields(cmd)
	m.mu.Lock()
	defer m.mu.Unlock()

	for i := 1; i < len(fields); i++ {
		switch fields[i] {
		case "-c":
			if i+2 < len(fields) {
				x, _ := strconv.Atoi(fields[i+1])
				y, _ := strconv.Atoi(fields[i+2])
				ev := MockUInputTouch{Kind: "click", X0: x, Y0: y, X1: x, Y1: y, At: time.Now()}
				m.lastTouch = ev
				m.touches = append(m.touches, ev)
				return
			}
		case "-m":
			if i+4 < len(fields) {
				x0, _ := strconv.Atoi(fields[i+1])
				y0, _ := strconv.Atoi(fields[i+2])
				x1, _ := strconv.Atoi(fields[i+3])
				y1, _ := strconv.Atoi(fields[i+4])
				ev := MockUInputTouch{Kind: "move", X0: x0, Y0: y0, X1: x1, Y1: y1, At: time.Now()}
				m.lastTouch = ev
				m.touches = append(m.touches, ev)
				return
			}
		case "-d":
			if i > 1 && fields[i-1] == "-K" && i+1 < len(fields) {
				kc, _ := strconv.Atoi(fields[i+1])
				m.keys = append(m.keys, kc)
				return
			}
			if i+2 < len(fields) {
				x, _ := strconv.Atoi(fields[i+1])
				y, _ := strconv.Atoi(fields[i+2])
				ev := MockUInputTouch{Kind: "longpress", X0: x, Y0: y, X1: x, Y1: y, At: time.Now()}
				m.lastTouch = ev
				m.touches = append(m.touches, ev)
				return
			}
		}
	}
}

func unquoteSingle(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], `'\''`, `'`)
	}
	return s
}

func splitQuotedArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (ch == ' ' || ch == '\t') {
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}
