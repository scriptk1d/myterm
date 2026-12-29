// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file uac_agent.go
 * @brief AEAD-encrypted loopback IPC protocol (`ChaCha20-Poly1305` + `HMAC-SHA256` token proof) for the on-demand
 *        Windows High-Integrity UAC Input Helper (`--mydesk-uac-agent`), enabling `SendInput` control over elevated
 *        windows such as Windows Task Manager (`Taskmgr.exe`), `services.msc`, and `regedit.exe` without restarting `myterm`.
 * @ingroup mydesk
 */
package mydesk

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"myterm/pkg/remotedesk"
)

const uacAgentWireMagic = "MDUAC1"

// HostStatusPayload informs connected MyDesk Viewers about Host elevation state and Windows UIPI foreground blocks.
type HostStatusPayload struct {
	UIPIBlocked        bool   `json:"uipi_blocked"`
	ForegroundTitle    string `json:"foreground_title,omitempty"`
	ProcessElevated    bool   `json:"process_elevated"`
	UACHelperActive    bool   `json:"uac_helper_active"`
	AlertText          string `json:"alert_text,omitempty"`
	DesktopUnavailable bool   `json:"desktop_unavailable,omitempty"`
	DesktopIssueCode   string `json:"desktop_issue_code,omitempty"`
	DesktopState       string `json:"desktop_state,omitempty"`
	DesktopDetail      string `json:"desktop_detail,omitempty"`
	LocalSystemActive  bool   `json:"local_system_active,omitempty"`
	ServiceInstalled   bool   `json:"service_installed,omitempty"`
	ServiceRunning         bool   `json:"service_running,omitempty"`
	CanHandoffConsole      bool   `json:"can_handoff_console,omitempty"`
	MacScreenRecDenied     bool   `json:"mac_screen_rec_denied,omitempty"`
	MacAccessibilityDenied bool   `json:"mac_accessibility_denied,omitempty"`
}

// ElevationReqPayload carries a Viewer's request to release stuck modifier keys or trigger a Host UAC helper prompt.
type ElevationReqPayload struct {
	Action string `json:"action"` // "request_uac" or "release_modifiers"
}

type uacIPCCommand struct {
	Op         string `json:"op"` // "ptr", "key", "combo", "origin", "release_mods", "ping"
	X          int    `json:"x,omitempty"`
	Y          int    `json:"y,omitempty"`
	ButtonMask uint8  `json:"mask,omitempty"`
	Keysym     uint32 `json:"keysym,omitempty"`
	Scancode   uint16 `json:"scancode,omitempty"`
	Down       bool   `json:"down,omitempty"`
	Combo      string `json:"combo,omitempty"`
	SessionID  uint32 `json:"session_id,omitempty"`
}

type uacIPCResponse struct {
	OK  bool   `json:"ok"`
	Err string `json:"err,omitempty"`
}

// ReleaseAllModifierKeys sends clean key-up events for Shift, Ctrl, Alt, and Super/Win keys on any InputInjector
// so foreground focus steals (like Windows Task Manager or UAC) never leave logical modifier keys stuck down.
func ReleaseAllModifierKeys(inj InputInjector) {
	if inj == nil {
		return
	}
	for _, sym := range []uint32{
		remotedesk.KeysymShiftL,
		0xffe2, // Shift_R
		remotedesk.KeysymControlL,
		0xffe4, // Control_R
		remotedesk.KeysymAltL,
		0xffea, // Alt_R
		remotedesk.KeysymSuperL,
		0xffec, // Super_R
	} {
		_ = inj.Key(sym, 0, false)
	}
}

func deriveUACAgentAEAD(tokenHex string, nonce []byte, dirLabel string) (cipher.AEAD, error) {
	secret, err := hex.DecodeString(strings.TrimSpace(tokenHex))
	if err != nil || len(secret) < 16 {
		return nil, errors.New("mydesk uac-agent: invalid IPC token")
	}
	r := hkdf.New(sha256.New, secret, nonce, []byte("myterm-mydesk-uac-ipc:"+dirLabel))
	var key [chacha20poly1305.KeySize]byte
	if _, err := io.ReadFull(r, key[:]); err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key[:])
}

type uacIPCStream struct {
	conn    net.Conn
	send    cipher.AEAD
	recv    cipher.AEAD
	writeMu sync.Mutex
	readMu  sync.Mutex
	sendSeq uint64
	recvSeq uint64
}

func (s *uacIPCStream) writeFrame(payload []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if len(payload) > 65536 {
		return errors.New("uac ipc: frame too large")
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], s.sendSeq)
	s.sendSeq++
	ct := s.send.Seal(nil, nonce[:], payload, nil)
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(ct)))
	if _, err := s.conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err := s.conn.Write(ct)
	return err
}

func (s *uacIPCStream) readFrame() ([]byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	var hdr [4]byte
	if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > 131072 {
		return nil, errors.New("uac ipc: invalid frame size")
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(s.conn, ct); err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], s.recvSeq)
	s.recvSeq++
	return s.recv.Open(nil, nonce[:], ct, nil)
}

func (s *uacIPCStream) Close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.Close()
}

// UACHelperProxy wraps an authenticated loopback IPC connection to an elevated `--mydesk-uac-agent` child process.
type UACHelperProxy struct {
	mu     sync.Mutex
	stream *uacIPCStream
	closed bool
}

func (p *UACHelperProxy) call(cmd uacIPCCommand) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.stream == nil {
		return errors.New("uac helper disconnected")
	}
	raw, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	_ = p.stream.conn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := p.stream.writeFrame(raw); err != nil {
		p.closed = true
		_ = p.stream.Close()
		return err
	}
	respRaw, err := p.stream.readFrame()
	_ = p.stream.conn.SetDeadline(time.Time{})
	if err != nil {
		p.closed = true
		_ = p.stream.Close()
		return err
	}
	var resp uacIPCResponse
	if err := json.Unmarshal(respRaw, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Err)
	}
	return nil
}

func (p *UACHelperProxy) IsActive() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	active := !p.closed && p.stream != nil
	p.mu.Unlock()
	return active
}

func (p *UACHelperProxy) SetCaptureOrigin(x, y int) {
	_ = p.call(uacIPCCommand{Op: "origin", X: x, Y: y})
}

func (p *UACHelperProxy) MoveAndButton(x, y int, mask uint8) error {
	return p.call(uacIPCCommand{Op: "ptr", X: x, Y: y, ButtonMask: mask})
}

func (p *UACHelperProxy) Key(keysym uint32, scancode uint16, down bool) error {
	return p.call(uacIPCCommand{Op: "key", Keysym: keysym, Scancode: scancode, Down: down})
}

func (p *UACHelperProxy) SpecialCombo(combo string) error {
	return p.call(uacIPCCommand{Op: "combo", Combo: combo})
}

func (p *UACHelperProxy) ReleaseModifiers() error {
	return p.call(uacIPCCommand{Op: "release_mods"})
}

func (p *UACHelperProxy) HandoffToConsole(sessionID uint32) error {
	return p.call(uacIPCCommand{Op: "handoff_console", SessionID: sessionID})
}

func (p *UACHelperProxy) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	p.closed = true
	st := p.stream
	p.stream = nil
	p.mu.Unlock()
	if st != nil {
		return st.Close()
	}
	return nil
}

// StartLoopbackUACAgentServer binds a one-shot `127.0.0.1:0` listener, generates a 256-bit secret token,
// invokes `launchFn(addr, tokenHex)` (e.g. Win32 `ShellExecuteExW("runas")`), and completes mutual HMAC + AEAD setup.
func StartLoopbackUACAgentServer(timeout time.Duration, launchFn func(addr, tokenHex string) error) (*UACHelperProxy, error) {
	if launchFn == nil {
		return nil, errors.New("mydesk uac-agent: nil launcher")
	}
	var tokBytes [32]byte
	if _, err := rand.Read(tokBytes[:]); err != nil {
		return nil, err
	}
	tokenHex := hex.EncodeToString(tokBytes[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()

	if err := launchFn(ln.Addr().String(), tokenHex); err != nil {
		return nil, err
	}

	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if tcpLn, ok := ln.(*net.TCPListener); ok {
		_ = tcpLn.SetDeadline(time.Now().Add(timeout))
	}
	conn, err := ln.Accept()
	if err != nil {
		return nil, fmt.Errorf("mydesk uac-agent did not connect: %w", err)
	}

	// Verify peer is strictly loopback 127.0.0.1
	if host, _, sErr := net.SplitHostPort(conn.RemoteAddr().String()); sErr != nil || host != "127.0.0.1" {
		_ = conn.Close()
		return nil, errors.New("mydesk uac-agent: rejected non-loopback peer")
	}

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write(append([]byte(uacAgentWireMagic), challenge[:]...)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	var agentReply [64]byte // [agentNonce(32) || hmacProof(32)]
	if _, err := io.ReadFull(conn, agentReply[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	agentNonce := agentReply[0:32]
	gotProof := agentReply[32:64]

	mac := hmac.New(sha256.New, tokBytes[:])
	mac.Write([]byte("uac-agent-proof:"))
	mac.Write(challenge[:])
	mac.Write(agentNonce)
	if !hmac.Equal(gotProof, mac.Sum(nil)) {
		_ = conn.Close()
		return nil, errors.New("mydesk uac-agent: HMAC authentication failed")
	}

	// Send parent confirmation proof so agent also authenticates parent!
	pMac := hmac.New(sha256.New, tokBytes[:])
	pMac.Write([]byte("uac-parent-proof:"))
	pMac.Write(agentNonce)
	pMac.Write(challenge[:])
	if _, err := conn.Write(pMac.Sum(nil)); err != nil {
		_ = conn.Close()
		return nil, err
	}

	combinedSalt := append(append([]byte(nil), challenge[:]...), agentNonce...)
	sendAEAD, err := deriveUACAgentAEAD(tokenHex, combinedSalt, "p2a")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	recvAEAD, err := deriveUACAgentAEAD(tokenHex, combinedSalt, "a2p")
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})

	return &UACHelperProxy{
		stream: &uacIPCStream{
			conn: conn,
			send: sendAEAD,
			recv: recvAEAD,
		},
	}, nil
}

// RunElevatedUACInputAgent runs the headless elevated `--mydesk-uac-agent` child loop, injecting mouse and keyboard
// events at High Mandatory Integrity Level (`Taskmgr.exe` / elevated admin windows) until the parent socket closes.
func RunElevatedUACInputAgent(parentAddr, tokenHex string) error {
	return RunElevatedUACInputAgentWithInjector(parentAddr, tokenHex, nil)
}

// RunElevatedUACInputAgentWithInjector is the testable core of `RunElevatedUACInputAgent`.
func RunElevatedUACInputAgentWithInjector(parentAddr, tokenHex string, customInj InputInjector) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(parentAddr))
	if err != nil || host != "127.0.0.1" {
		return errors.New("mydesk uac-agent: parent address must be 127.0.0.1:<port>")
	}
	secret, err := hex.DecodeString(strings.TrimSpace(tokenHex))
	if err != nil || len(secret) != 32 {
		return errors.New("mydesk uac-agent: invalid 256-bit token")
	}

	conn, err := net.DialTimeout("tcp", strings.TrimSpace(parentAddr), 5*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var hello [len(uacAgentWireMagic) + 32]byte
	if _, err := io.ReadFull(conn, hello[:]); err != nil {
		return err
	}
	if string(hello[:len(uacAgentWireMagic)]) != uacAgentWireMagic {
		return errors.New("mydesk uac-agent: invalid wire magic")
	}
	challenge := hello[len(uacAgentWireMagic):]

	var agentNonce [32]byte
	if _, err := rand.Read(agentNonce[:]); err != nil {
		return err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("uac-agent-proof:"))
	mac.Write(challenge)
	mac.Write(agentNonce[:])
	proof := mac.Sum(nil)

	if _, err := conn.Write(append(agentNonce[:], proof...)); err != nil {
		return err
	}

	var parentProof [32]byte
	if _, err := io.ReadFull(conn, parentProof[:]); err != nil {
		return err
	}
	pMac := hmac.New(sha256.New, secret)
	pMac.Write([]byte("uac-parent-proof:"))
	pMac.Write(agentNonce[:])
	pMac.Write(challenge)
	if !hmac.Equal(parentProof[:], pMac.Sum(nil)) {
		return errors.New("mydesk uac-agent: parent proof mismatch")
	}

	combinedSalt := append(append([]byte(nil), challenge...), agentNonce[:]...)
	recvAEAD, err := deriveUACAgentAEAD(tokenHex, combinedSalt, "p2a")
	if err != nil {
		return err
	}
	sendAEAD, err := deriveUACAgentAEAD(tokenHex, combinedSalt, "a2p")
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})

	inj := customInj
	if inj == nil {
		inj = NewOSInputInjector("")
	}
	defer func() {
		ReleaseAllModifierKeys(inj)
		_ = inj.Close()
	}()

	st := &uacIPCStream{
		conn: conn,
		send: sendAEAD,
		recv: recvAEAD,
	}

	for {
		raw, rErr := st.readFrame()
		if rErr != nil {
			return nil
		}
		var cmd uacIPCCommand
		if uErr := json.Unmarshal(raw, &cmd); uErr != nil {
			continue
		}
		var execErr error
		switch cmd.Op {
		case "origin":
			if oa, ok := inj.(OriginAwareInjector); ok && oa != nil {
				oa.SetCaptureOrigin(cmd.X, cmd.Y)
			}
		case "ptr":
			execErr = inj.MoveAndButton(cmd.X, cmd.Y, cmd.ButtonMask)
		case "key":
			execErr = inj.Key(cmd.Keysym, cmd.Scancode, cmd.Down)
		case "combo":
			execErr = inj.SpecialCombo(cmd.Combo)
		case "release_mods":
			ReleaseAllModifierKeys(inj)
		case "handoff_console":
			execErr = HandoffSessionToConsole(cmd.SessionID)
		case "ping":
		}
		resp := uacIPCResponse{OK: execErr == nil}
		if execErr != nil {
			resp.Err = execErr.Error()
		}
		respBytes, _ := json.Marshal(resp)
		if wErr := st.writeFrame(respBytes); wErr != nil {
			return nil
		}
	}
}
