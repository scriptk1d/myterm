// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file smartsocket.go
 * @brief Pure-Go ADB Smart-Socket (:5037) client supporting device enumeration,
 *        service transport streams, TCP device connect/pair, and port forwards.
 * @ingroup adb
 */
package adb

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// DialFunc abstracts network dialing so ADB works transparently over local TCP,
// SOCKS5 proxies, WireGuard user-space netstack, or multi-hop SSH jump tunnels.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

func defaultDialFunc(ctx context.Context, network, address string) (net.Conn, error) {
	var d net.Dialer
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	return d.DialContext(ctx, network, address)
}

// DeviceInfo describes an Android device reported by an ADB daemon or direct handshake.
type DeviceInfo struct {
	Serial      string
	State       string // "device", "unauthorized", "offline", "recovery", "bootloader"
	Product     string
	Model       string
	Device      string
	TransportID string
	Source      string // "daemon", "direct-tcp", "direct-tls", "mdns"
	Address     string
}

// DisplayLabel formats a concise human-readable label for device dropdowns.
func (d DeviceInfo) DisplayLabel() string {
	model := strings.TrimSpace(d.Model)
	if model == "" {
		model = strings.TrimSpace(d.Device)
	}
	stateTag := strings.TrimSpace(d.State)
	if stateTag == "" {
		stateTag = "device"
	}
	if model != "" {
		return fmt.Sprintf("%s (%s · %s)", model, d.Serial, stateTag)
	}
	return fmt.Sprintf("%s (%s)", d.Serial, stateTag)
}

// ForwardRule represents an active ADB forward (host -> device) or reverse (device -> host) rule.
type ForwardRule struct {
	Serial    string
	Local     string // e.g. "tcp:8080"
	Remote    string // e.g. "tcp:8080" or "localabstract:webview_devtools_remote"
	Direction string // "forward" or "reverse"
}

// TransportBackend abstracts opening multiplexed ADB service streams (shell, sync, framebuffer, exec, tcp)
// regardless of whether the session runs over a :5037 daemon or a direct CNXN/STLS wire socket.
type TransportBackend interface {
	OpenService(ctx context.Context, service string) (io.ReadWriteCloser, error)
	ResolvedSerial() string
	Banner() string
	Close() error
}

// WriteSmartRequest writes a 4-hex-digit length-prefixed ADB smart-socket request.
func WriteSmartRequest(w io.Writer, payload string) error {
	if len(payload) > 0xffff {
		return fmt.Errorf("adb: smart-socket payload too large (%d bytes)", len(payload))
	}
	frame := fmt.Sprintf("%04x%s", len(payload), payload)
	_, err := io.WriteString(w, frame)
	return err
}

// ReadSmartStatus reads the 4-byte "OKAY" or "FAIL" status from an ADB smart-socket response.
// On "FAIL", it reads the length-prefixed error message and returns a descriptive error.
func ReadSmartStatus(r io.Reader) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return fmt.Errorf("adb: read status: %w", err)
	}
	switch string(hdr[:]) {
	case "OKAY":
		return nil
	case "FAIL":
		msg, err := ReadSmartString(r)
		if err != nil {
			return errors.New("adb: daemon returned FAIL")
		}
		if strings.TrimSpace(msg) == "" {
			msg = "unknown daemon error"
		}
		return fmt.Errorf("adb: %s", msg)
	default:
		return fmt.Errorf("adb: unexpected smart-socket status %q", string(hdr[:]))
	}
}

// ReadSmartString reads a 4-hex-digit length-prefixed string from an ADB smart-socket stream.
func ReadSmartString(r io.Reader) (string, error) {
	var lenHex [4]byte
	if _, err := io.ReadFull(r, lenHex[:]); err != nil {
		return "", err
	}
	rawLen, err := strconv.ParseUint(string(lenHex[:]), 16, 32)
	if err != nil {
		// double-check hex validity cleanly
		if _, hErr := hex.DecodeString(string(lenHex[:])); hErr != nil {
			return "", fmt.Errorf("adb: invalid length prefix %q", string(lenHex[:]))
		}
		return "", err
	}
	if rawLen == 0 {
		return "", nil
	}
	buf := make([]byte, rawLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func isLocalDefaultDaemon(addr string) bool {
	h, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || p != "5037" {
		return false
	}
	h = strings.Trim(h, "[]")
	return h == "127.0.0.1" || strings.EqualFold(h, "localhost") || h == "::1"
}

func findLocalADBBinary() string {
	exeName := "adb"
	if runtime.GOOS == "windows" {
		exeName = "adb.exe"
	}
	if p, err := exec.LookPath(exeName); err == nil && p != "" {
		return p
	}
	var candidates []string
	for _, envKey := range []string{"ANDROID_HOME", "ANDROID_SDK_ROOT"} {
		if root := strings.TrimSpace(os.Getenv(envKey)); root != "" {
			candidates = append(candidates, filepath.Join(root, "platform-tools", exeName))
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, "Android", "Sdk", "platform-tools", exeName),
			filepath.Join(home, "Library", "Android", "sdk", "platform-tools", exeName),
			filepath.Join(home, "AppData", "Local", "Android", "Sdk", "platform-tools", exeName),
		)
	}
	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		candidates = append(candidates, filepath.Join(localApp, "Android", "Sdk", "platform-tools", exeName))
	}
	candidates = append(candidates,
		"/opt/homebrew/bin/"+exeName,
		"/usr/local/bin/"+exeName,
		"/usr/bin/"+exeName,
	)
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func tryAutoStartLocalADBDaemon(ctx context.Context) bool {
	bin := findLocalADBBinary()
	if bin == "" {
		return false
	}
	startCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(startCtx, bin, "start-server")
	_ = cmd.Run()
	return true
}

func dialDaemonSocketWithAutoStart(ctx context.Context, dial DialFunc, serverAddr string) (net.Conn, error) {
	if dial == nil {
		dial = defaultDialFunc
	}
	if strings.TrimSpace(serverAddr) == "" {
		serverAddr = DefaultDaemonAddr
	}
	conn, err := dial(ctx, "tcp", serverAddr)
	if err != nil && isLocalDefaultDaemon(serverAddr) {
		if tryAutoStartLocalADBDaemon(ctx) {
			conn, err = dial(ctx, "tcp", serverAddr)
		}
	}
	return conn, err
}

func dialDaemonCommand(ctx context.Context, dial DialFunc, serverAddr, cmd string) (string, error) {
	if strings.TrimSpace(serverAddr) == "" {
		serverAddr = DefaultDaemonAddr
	}
	conn, err := dialDaemonSocketWithAutoStart(ctx, dial, serverAddr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if err := WriteSmartRequest(conn, cmd); err != nil {
		return "", err
	}
	if err := ReadSmartStatus(conn); err != nil {
		return "", err
	}
	resp, err := ReadSmartString(conn)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return resp, nil
}

// ListDaemonDevices queries host:devices-l on an ADB server (:5037).
func ListDaemonDevices(ctx context.Context, dial DialFunc, serverAddr string) ([]DeviceInfo, error) {
	body, err := dialDaemonCommand(ctx, dial, serverAddr, "host:devices-l")
	if err != nil {
		return nil, err
	}
	return ParseDevicesLong(body, "daemon"), nil
}

// ParseDevicesLong parses the multi-line output of host:devices-l.
func ParseDevicesLong(body, source string) []DeviceInfo {
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	out := make([]DeviceInfo, 0, len(lines))
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		fields := strings.Fields(ln)
		if len(fields) < 2 {
			continue
		}
		dev := DeviceInfo{
			Serial: fields[0],
			State:  fields[1],
			Source: source,
		}
		for _, kv := range fields[2:] {
			if idx := strings.IndexByte(kv, ':'); idx > 0 {
				k := kv[:idx]
				v := kv[idx+1:]
				switch k {
				case "product":
					dev.Product = v
				case "model":
					dev.Model = strings.ReplaceAll(v, "_", " ")
				case "device":
					dev.Device = v
				case "transport_id":
					dev.TransportID = v
				}
			}
		}
		out = append(out, dev)
	}
	return out
}

// DaemonConnectTCP asks the ADB daemon (:5037) to connect to a network Android device (host:connect:<addr>).
func DaemonConnectTCP(ctx context.Context, dial DialFunc, serverAddr, deviceAddr string) (string, error) {
	deviceAddr = ensureHostPort(deviceAddr, DefaultDevicePort)
	msg, err := dialDaemonCommand(ctx, dial, serverAddr, "host:connect:"+deviceAddr)
	if err != nil {
		return "", err
	}
	msg = strings.TrimSpace(msg)
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "unable to connect") || strings.Contains(lower, "failed to connect") || strings.Contains(lower, "cannot connect") {
		return msg, fmt.Errorf("adb: %s", msg)
	}
	return msg, nil
}

// DaemonPairWireless asks the ADB daemon (:5037) to pair with an Android 11+ Wireless Debugging endpoint.
func DaemonPairWireless(ctx context.Context, dial DialFunc, serverAddr, pairAddr, code string) (string, error) {
	pairAddr = strings.TrimSpace(pairAddr)
	code = strings.TrimSpace(code)
	if pairAddr == "" || code == "" {
		return "", errors.New("adb: pairing address and pairing code are required")
	}
	msg, err := dialDaemonCommand(ctx, dial, serverAddr, fmt.Sprintf("host:pair:%s:%s", code, pairAddr))
	if err != nil {
		return "", err
	}
	msg = strings.TrimSpace(msg)
	if strings.Contains(strings.ToLower(msg), "failed") {
		return msg, fmt.Errorf("adb: %s", msg)
	}
	return msg, nil
}

// SmartSocketBackend implements TransportBackend against a local or SSH-tunneled ADB server (:5037).
type SmartSocketBackend struct {
	dial       DialFunc
	serverAddr string
	serial     string
	banner     string
}

// NewSmartSocketBackend verifies connectivity to serverAddr and resolves the target device serial.
func NewSmartSocketBackend(ctx context.Context, dial DialFunc, serverAddr, requestedSerial string) (*SmartSocketBackend, error) {
	if dial == nil {
		dial = defaultDialFunc
	}
	if strings.TrimSpace(serverAddr) == "" {
		serverAddr = DefaultDaemonAddr
	}
	devs, err := ListDaemonDevices(ctx, dial, serverAddr)
	if err != nil {
		return nil, err
	}
	isPhysicalUSB := func(d DeviceInfo) bool {
		return !hasExplicitPort(d.Serial) && !strings.HasPrefix(strings.ToLower(d.Serial), "emulator-")
	}
	req := strings.TrimSpace(requestedSerial)
	var chosen *DeviceInfo
	if req != "" && !strings.EqualFold(req, "usb") {
		for i := range devs {
			if devs[i].Serial == req {
				chosen = &devs[i]
				break
			}
		}
		if chosen == nil && hasExplicitPort(req) {
			// Auto-connect TCP target via daemon if not yet attached.
			_, _ = DaemonConnectTCP(ctx, dial, serverAddr, req)
			if devs2, err2 := ListDaemonDevices(ctx, dial, serverAddr); err2 == nil {
				for i := range devs2 {
					if devs2[i].Serial == req {
						chosen = &devs2[i]
						break
					}
				}
			}
		}
		if chosen == nil {
			return nil, fmt.Errorf("adb: device %q not found on daemon %s", req, serverAddr)
		}
	} else {
		// 1. Prioritize physical USB-attached online devices first (just like `adb -d shell` / plug-and-play USB!).
		for i := range devs {
			if (devs[i].State == "device" || devs[i].State == "recovery") && isPhysicalUSB(devs[i]) {
				chosen = &devs[i]
				break
			}
		}
		// 2. Fall back to any other online Android device (wireless/emulator) if no physical USB device is online.
		if chosen == nil {
			for i := range devs {
				if devs[i].State == "device" || devs[i].State == "recovery" {
					chosen = &devs[i]
					break
				}
			}
		}
		if chosen == nil {
			if len(devs) == 0 {
				return nil, fmt.Errorf("adb: no Android devices detected (plug in via USB and enable USB Debugging)")
			}
			return nil, fmt.Errorf("adb: device %s is %s (authorize USB/Wireless debugging on device screen)", devs[0].Serial, devs[0].State)
		}
	}
	if chosen.State == "unauthorized" {
		return nil, fmt.Errorf("adb: device %s is unauthorized (accept debugging prompt on device screen)", chosen.Serial)
	}
	if chosen.State == "offline" {
		return nil, fmt.Errorf("adb: device %s is offline", chosen.Serial)
	}

	banner := chosen.Model
	if banner == "" {
		banner = chosen.Device
	}
	if banner == "" {
		banner = chosen.Serial
	}
	return &SmartSocketBackend{
		dial:       dial,
		serverAddr: serverAddr,
		serial:     chosen.Serial,
		banner:     banner,
	}, nil
}

func (b *SmartSocketBackend) ResolvedSerial() string { return b.serial }
func (b *SmartSocketBackend) Banner() string         { return b.banner }
func (b *SmartSocketBackend) Close() error           { return nil }

// OpenService dials :5037, switches to the bound device transport, and opens the requested service stream.
func (b *SmartSocketBackend) OpenService(ctx context.Context, service string) (io.ReadWriteCloser, error) {
	conn, err := dialDaemonSocketWithAutoStart(ctx, b.dial, b.serverAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	transportCmd := "host:transport-any"
	if b.serial != "" {
		transportCmd = "host:transport:" + b.serial
	}
	if err := WriteSmartRequest(conn, transportCmd); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := ReadSmartStatus(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := WriteSmartRequest(conn, service); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := ReadSmartStatus(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Clear handshake deadline for long-lived interactive streams.
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// ListForwards returns active host->device forward rules on the daemon for serial.
func (b *SmartSocketBackend) ListForwards(ctx context.Context) ([]ForwardRule, error) {
	prefix := "host:list-forward"
	if b.serial != "" {
		prefix = "host-serial:" + b.serial + ":list-forward"
	}
	body, err := dialDaemonCommand(ctx, b.dial, b.serverAddr, prefix)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	var out []ForwardRule
	for _, ln := range lines {
		fields := strings.Fields(strings.TrimSpace(ln))
		if len(fields) >= 3 {
			if b.serial != "" && fields[0] != b.serial {
				continue
			}
			out = append(out, ForwardRule{
				Serial:    fields[0],
				Local:     fields[1],
				Remote:    fields[2],
				Direction: "forward",
			})
		}
	}
	return out, nil
}

// AddForward registers a host->device port forward rule via the ADB daemon.
func (b *SmartSocketBackend) AddForward(ctx context.Context, localSpec, remoteSpec string) error {
	localSpec = strings.TrimSpace(localSpec)
	remoteSpec = strings.TrimSpace(remoteSpec)
	if localSpec == "" || remoteSpec == "" {
		return errors.New("adb: local and remote forward specs are required")
	}
	cmd := fmt.Sprintf("host:forward:%s;%s", localSpec, remoteSpec)
	if b.serial != "" {
		cmd = fmt.Sprintf("host-serial:%s:forward:%s;%s", b.serial, localSpec, remoteSpec)
	}
	conn, err := b.dial(ctx, "tcp", b.serverAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := WriteSmartRequest(conn, cmd); err != nil {
		return err
	}
	// ADB daemon replies OKAY for the transport/command, and optionally another OKAY + port string.
	return ReadSmartStatus(conn)
}

// RemoveForward deletes a host->device port forward rule via the ADB daemon.
func (b *SmartSocketBackend) RemoveForward(ctx context.Context, localSpec string) error {
	localSpec = strings.TrimSpace(localSpec)
	if localSpec == "" {
		return errors.New("adb: local forward spec is required")
	}
	cmd := "host:killforward:" + localSpec
	if b.serial != "" {
		cmd = fmt.Sprintf("host-serial:%s:killforward:%s", b.serial, localSpec)
	}
	conn, err := b.dial(ctx, "tcp", b.serverAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err := WriteSmartRequest(conn, cmd); err != nil {
		return err
	}
	return ReadSmartStatus(conn)
}
