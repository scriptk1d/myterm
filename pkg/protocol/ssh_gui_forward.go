/**
 * @file ssh_gui_forward.go
 * @brief SSH RFC 4254 X11 display forwarding and OpenSSH streamlocal Wayland socket forwarding.
 * @ingroup protocol
 */
package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// GUIForwardMode specifies SSH graphical display forwarding mode.
type GUIForwardMode string

const (
	GUIForwardNone    GUIForwardMode = "none"
	GUIForwardX11     GUIForwardMode = "x11"
	GUIForwardWayland GUIForwardMode = "wayland"
	GUIForwardAuto    GUIForwardMode = "auto" // Enables X11 and/or Wayland based on local host environment
)

// GUIForwardSnapshot summarizes live SSH X11 & Wayland GUI forwarding status for UI badges.
type GUIForwardSnapshot struct {
	Mode                GUIForwardMode
	X11Enabled          bool
	X11LocalTarget      string // e.g. "unix:/tmp/.X11-unix/X0" or "tcp:127.0.0.1:6000"
	WaylandEnabled      bool
	WaylandLocalSocket  string // e.g. "/run/user/1000/wayland-0"
	WaylandRemoteSocket string // e.g. "/tmp/myterm-wayland-1.sock"
	ActiveWindows       int64
	TotalWindows        uint64
	BytesForwarded      uint64
	Diagnostic          string
}

type sshGUIForwarder struct {
	mode                GUIForwardMode
	x11Enabled          atomic.Bool
	x11Net              string
	x11Addr             string
	x11Screen           uint32
	x11CookieHex        string
	waylandEnabled      atomic.Bool
	waylandLocalSock    string
	waylandRemoteSock   string
	activeClients       atomic.Int64
	totalClients        atomic.Uint64
	bytesMoved          atomic.Uint64
	diagMu              sync.RWMutex
	diagnostic          string
}

// RFC 4254 Section 6.3.1 "x11-req" wire payload
type sshX11RequestPayload struct {
	SingleConnection bool
	AuthProtocol     string
	AuthCookie       string
	ScreenNumber     uint32
}

// OpenSSH PROTOCOL Section 2.4 "streamlocal-forward@openssh.com" wire payload
type sshStreamLocalForwardReq struct {
	SocketPath string
}

// OpenSSH "forwarded-streamlocal@openssh.com" channel open payload
type sshForwardedStreamLocalData struct {
	SocketPath string
	Reserved0  string
}

// ResolveLocalX11Target resolves a local X11 display spec (e.g. ":0", "unix:/tmp/.X11-unix/X0", "127.0.0.1:0.0")
// into a concrete dialable ("unix" or "tcp", address, screenNum) tuple across Linux, macOS (XQuartz), and Windows (VcXsrv/WSLg).
func ResolveLocalX11Target(override string) (network, address string, screen uint32, ok bool) {
	disp := strings.TrimSpace(override)
	if disp == "" {
		disp = strings.TrimSpace(os.Getenv("DISPLAY"))
	}
	if strings.HasPrefix(disp, "unix:") {
		sock := strings.TrimPrefix(disp, "unix:")
		return "unix", sock, 0, sock != ""
	}
	if strings.HasPrefix(disp, "/") {
		// macOS XQuartz launchd socket path (e.g. /private/tmp/com.apple.launchd.xxx/org.xquartz:0)
		base := disp
		var scr uint32
		if dot := strings.LastIndexByte(disp, '.'); dot > strings.LastIndexByte(disp, ':') {
			if n, err := strconv.Atoi(disp[dot+1:]); err == nil && n >= 0 {
				scr = uint32(n)
			}
			base = disp[:dot]
		}
		if _, err := os.Stat(base); err == nil {
			return "unix", base, scr, true
		}
	}

	if disp == "" {
		if runtime.GOOS == "windows" {
			return "tcp", "127.0.0.1:6000", 0, true
		}
		if _, err := os.Stat("/tmp/.X11-unix/X0"); err == nil {
			return "unix", "/tmp/.X11-unix/X0", 0, true
		}
		return "tcp", "127.0.0.1:6000", 0, false
	}

	hostPart, rest, hasColon := strings.Cut(disp, ":")
	if !hasColon {
		return "tcp", disp, 0, true
	}
	dispNumStr := rest
	var scrNum uint32
	if dStr, sStr, hasDot := strings.Cut(rest, "."); hasDot {
		dispNumStr = dStr
		if s, err := strconv.Atoi(sStr); err == nil && s >= 0 {
			scrNum = uint32(s)
		}
	}
	dispNum, err := strconv.Atoi(dispNumStr)
	if err != nil || dispNum < 0 {
		dispNum = 0
	}

	if (hostPart == "" || hostPart == "unix") && runtime.GOOS != "windows" {
		sockPath := fmt.Sprintf("/tmp/.X11-unix/X%d", dispNum)
		if _, sErr := os.Stat(sockPath); sErr == nil {
			return "unix", sockPath, scrNum, true
		}
	}
	targetHost := hostPart
	if targetHost == "" || targetHost == "unix" {
		targetHost = "127.0.0.1"
	}
	return "tcp", net.JoinHostPort(targetHost, strconv.Itoa(6000+dispNum)), scrNum, true
}

// ResolveLocalWaylandSocket locates the local host's active Wayland compositor Unix domain socket
// (e.g. $XDG_RUNTIME_DIR/$WAYLAND_DISPLAY -> /run/user/1000/wayland-0 or WSLg /mnt/wslg/runtime-dir/wayland-0).
func ResolveLocalWaylandSocket(override string) (string, bool) {
	cand := strings.TrimSpace(override)
	if cand != "" {
		if _, err := os.Stat(cand); err == nil {
			return cand, true
		}
		return cand, true // Explicit override (such as custom test socket path)
	}
	wd := strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY"))
	xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR"))
	if wd != "" {
		if filepath.IsAbs(wd) {
			if _, err := os.Stat(wd); err == nil {
				return wd, true
			}
		}
		if xdg != "" {
			full := filepath.Join(xdg, wd)
			if _, err := os.Stat(full); err == nil {
				return full, true
			}
		}
	}
	if xdg != "" {
		for _, defName := range []string{"wayland-0", "wayland-1"} {
			full := filepath.Join(xdg, defName)
			if _, err := os.Stat(full); err == nil {
				return full, true
			}
		}
	}
	if _, err := os.Stat("/mnt/wslg/runtime-dir/wayland-0"); err == nil {
		return "/mnt/wslg/runtime-dir/wayland-0", true
	}
	return "", false
}

func randomMITMagicCookieHex() string {
	var raw [16]byte
	_, _ = rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

// setupSSHGUIForwarding negotiates RFC 4254 X11 forwarding and/or OpenSSH streamlocal Wayland socket forwarding
// on client & shellSess BEFORE shellSess.Shell() is invoked!
func setupSSHGUIForwarding(client *ssh.Client, shellSess *ssh.Session, sessionID string, cfg ConfigMap, closeCh <-chan struct{}) *sshGUIForwarder {
	rawMode := strings.ToLower(strings.TrimSpace(cfg.String("gui_forward")))
	if rawMode == "" && cfg.Bool("x11") {
		rawMode = "x11"
	}
	mode := GUIForwardMode(rawMode)
	if mode == "" || mode == GUIForwardNone {
		return nil
	}

	gf := &sshGUIForwarder{mode: mode}
	var diags []string

	wantX11 := mode == GUIForwardX11 || mode == GUIForwardAuto
	wantWayland := mode == GUIForwardWayland || mode == GUIForwardAuto

	// 1. Negotiate RFC 4254 "x11-req" + register "x11" channel handler
	if wantX11 {
		xNet, xAddr, xScreen, hasLocalX := ResolveLocalX11Target(cfg.String("x11_display"))
		if hasLocalX || mode == GUIForwardX11 {
			gf.x11Net = xNet
			gf.x11Addr = xAddr
			gf.x11Screen = xScreen
			gf.x11CookieHex = randomMITMagicCookieHex()

			x11Chans := client.HandleChannelOpen("x11")
			reqPayload := ssh.Marshal(sshX11RequestPayload{
				SingleConnection: false,
				AuthProtocol:     "MIT-MAGIC-COOKIE-1",
				AuthCookie:       gf.x11CookieHex,
				ScreenNumber:     xScreen,
			})
			ok, err := shellSess.SendRequest("x11-req", true, reqPayload)
			if err == nil && ok {
				gf.x11Enabled.Store(true)
				diags = append(diags, fmt.Sprintf("X11→%s:%s", xNet, xAddr))
				if x11Chans != nil {
					go gf.acceptForwardedChannels(x11Chans, xNet, xAddr, closeCh)
				}
			} else if mode == GUIForwardX11 {
				diags = append(diags, "X11 rejected by sshd (check X11Forwarding yes)")
			}
		}
	}

	// 2. Negotiate OpenSSH "streamlocal-forward@openssh.com" for Wayland compositor socket!
	if wantWayland {
		wLocal, hasLocalW := ResolveLocalWaylandSocket(cfg.String("wayland_socket"))
		if hasLocalW {
			cleanID := strings.Map(func(r rune) rune {
				if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
					return r
				}
				return '_'
			}, sessionID)
			remoteSock := fmt.Sprintf("/tmp/myterm-wayland-%s.sock", cleanID)
			wlChans := client.HandleChannelOpen("forwarded-streamlocal@openssh.com")

			ok, _, err := client.SendRequest("streamlocal-forward@openssh.com", true, ssh.Marshal(sshStreamLocalForwardReq{
				SocketPath: remoteSock,
			}))
			if err == nil && ok {
				gf.waylandEnabled.Store(true)
				gf.waylandLocalSock = wLocal
				gf.waylandRemoteSock = remoteSock
				// Best-effort Setenv (and exported via shell bootstrap hook even when AcceptEnv blocks Setenv!)
				_ = shellSess.Setenv("WAYLAND_DISPLAY", remoteSock)
				diags = append(diags, fmt.Sprintf("Wayland→%s", filepath.Base(wLocal)))
				if wlChans != nil {
					go gf.acceptForwardedChannels(wlChans, "unix", wLocal, closeCh)
				}
			} else if mode == GUIForwardWayland {
				diags = append(diags, "Wayland streamlocal rejected by sshd (check AllowStreamLocalForwarding yes)")
			}
		} else if mode == GUIForwardWayland {
			diags = append(diags, "No local WAYLAND_DISPLAY socket found on host")
		}
	}

	gf.diagMu.Lock()
	gf.diagnostic = strings.Join(diags, " · ")
	gf.diagMu.Unlock()
	return gf
}

func (gf *sshGUIForwarder) acceptForwardedChannels(chans <-chan ssh.NewChannel, localNet, localAddr string, closeCh <-chan struct{}) {
	for {
		select {
		case <-closeCh:
			return
		case newCh, ok := <-chans:
			if !ok {
				return
			}
			go gf.bridgeSingleGUIChannel(newCh, localNet, localAddr)
		}
	}
}

func (gf *sshGUIForwarder) bridgeSingleGUIChannel(newCh ssh.NewChannel, localNet, localAddr string) {
	localConn, err := net.Dial(localNet, localAddr)
	if err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := newCh.Accept()
	if err != nil {
		_ = localConn.Close()
		return
	}
	go ssh.DiscardRequests(reqs)

	gf.activeClients.Add(1)
	gf.totalClients.Add(1)
	defer func() {
		gf.activeClients.Add(-1)
		_ = ch.Close()
		_ = localConn.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(localConn, ch)
		if n > 0 {
			gf.bytesMoved.Add(uint64(n))
		}
		if cw, ok := localConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(ch, localConn)
		if n > 0 {
			gf.bytesMoved.Add(uint64(n))
		}
		_ = ch.CloseWrite()
	}()
	wg.Wait()
}

func (gf *sshGUIForwarder) snapshot() GUIForwardSnapshot {
	if gf == nil {
		return GUIForwardSnapshot{Mode: GUIForwardNone}
	}
	gf.diagMu.RLock()
	diag := gf.diagnostic
	gf.diagMu.RUnlock()

	xTarget := ""
	if gf.x11Enabled.Load() {
		xTarget = gf.x11Net + ":" + gf.x11Addr
	}
	return GUIForwardSnapshot{
		Mode:                gf.mode,
		X11Enabled:          gf.x11Enabled.Load(),
		X11LocalTarget:      xTarget,
		WaylandEnabled:      gf.waylandEnabled.Load(),
		WaylandLocalSocket:  gf.waylandLocalSock,
		WaylandRemoteSocket: gf.waylandRemoteSock,
		ActiveWindows:       gf.activeClients.Load(),
		TotalWindows:        gf.totalClients.Load(),
		BytesForwarded:      gf.bytesMoved.Load(),
		Diagnostic:          diag,
	}
}

// GUIForwardStatus returns real-time X11 / Wayland forwarding telemetry for this SSHSession.
func (s *SSHSession) GUIForwardStatus() GUIForwardSnapshot {
	if s == nil || s.guiFwd == nil {
		return GUIForwardSnapshot{Mode: GUIForwardNone}
	}
	return s.guiFwd.snapshot()
}
