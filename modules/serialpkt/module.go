// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Package serialpkt provides a decoupled Hardware Serial UART, Raw TCP/UDP,
// and Framed Hex Packet Analyzer module for the composable workbench kernel,
// powered by pkg/protocol and pkg/framer (CRC16-Modbus, SLIP, and Hex Tap).
package serialpkt

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"myterm/pkg/framer"
	"myterm/pkg/protocol"
	"myterm/pkg/wb"
)

const ModuleID = "serialpkt"

// Config configures startup behavior for the Serial & Packet Analyzer module.
type Config struct {
	AutoOpenTab bool
}

// Option customizes a Serial & Packet Analyzer Module instance.
type Option func(*Config)

// WithAutoOpenTab opens the Serial & Packet Analyzer tab automatically on boot.
func WithAutoOpenTab(open bool) Option {
	return func(c *Config) { c.AutoOpenTab = open }
}

type frameRecord struct {
	TimeStr string
	Dir     string
	Size    int
	HexStr  string
	ASCII   string
	CRC16   string
}

// Module implements wb.Module and wb.URIOpenerCap ("serial", "tcp", "udp").
type Module struct {
	cfg      Config
	registry *protocol.ProtocolRegistry

	portsSig      *ui.Signal[[]protocol.SerialPortDetail]
	uriSig        *ui.Signal[string]
	baudSig       *ui.Signal[string]
	framingSig    *ui.Signal[string]
	txInputSig    *ui.Signal[string]
	txHexModeSig  *ui.Signal[bool]
	appendCRCSig  *ui.Signal[bool]
	connectedSig  *ui.Signal[bool]
	framesSig     *ui.Signal[[]frameRecord]

	mu       sync.Mutex
	sess     protocol.Session
	unsubTap func()
	echoLn   net.Listener
}

// New constructs a decoupled Serial UART & Hex Packet Analyzer module.
func New(opts ...Option) *Module {
	cfg := Config{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Module{
		cfg:          cfg,
		registry:     protocol.NewDefaultRegistry(),
		portsSig:     ui.NewSignalFunc(protocol.EnumerateLocalSerialPorts(), nil),
		uriSig:       ui.NewSignal("tcp://127.0.0.1:9000"),
		baudSig:      ui.NewSignal("115200"),
		framingSig:   ui.NewSignal("raw"),
		txInputSig:   ui.NewSignal("01 03 00 00 00 02"),
		txHexModeSig: ui.NewSignal(true),
		appendCRCSig: ui.NewSignal(true),
		connectedSig: ui.NewSignal(false),
		framesSig:    ui.NewSignalFunc([]frameRecord{}, nil),
	}
}

func (m *Module) ID() string { return ModuleID }

func (m *Module) Register(k *wb.Kernel) error {
	k.RegisterCatalog(serialCatalog())
	wb.Provide[wb.URIOpenerCap](k, m)

	k.RegisterLauncher(wb.LauncherSpec{
		ID:            "serialpkt.open",
		ModuleID:      ModuleID,
		TitleKey:      "ser.launcher_title",
		FallbackTitle: "Serial & Packet Bus",
		DescKey:       "ser.launcher_desc",
		FallbackDesc:  "Hardware UART serial ports, Raw TCP/UDP streams, CRC16/SLIP & Hex frame spy.",
		Badge:         "UART/HEX",
		AccentHex:     "#EAB308",
		Order:         42,
		OnLaunch: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterCommand(wb.CommandSpec{
		ID:            "serialpkt.open_cmd",
		ModuleID:      ModuleID,
		TitleKey:      "ser.cmd_open",
		FallbackTitle: "Open Serial UART & Hex Packet Analyzer",
		Run: func(kern *wb.Kernel) {
			m.OpenStudio(kern)
		},
	})

	k.RegisterLifecycle(wb.LifecycleSpec{
		ModuleID: ModuleID,
		OnStart: func(kern *wb.Kernel) {
			if m.cfg.AutoOpenTab {
				m.OpenStudio(kern)
			}
		},
		OnShutdown: func(_ context.Context, _ *wb.Kernel) {
			m.Disconnect()
			m.mu.Lock()
			if m.echoLn != nil {
				_ = m.echoLn.Close()
				m.echoLn = nil
			}
			m.mu.Unlock()
		},
	})
	return nil
}

// OpenStudio focuses or creates the Serial & Hex Packet Analyzer tab.
func (m *Module) OpenStudio(k *wb.Kernel) {
	if existing := k.FindTabByKind("serialpkt.studio"); existing != nil {
		k.FocusTab(existing.ID)
		return
	}
	k.OpenTab(&wb.TabSpec{
		ID:        "serialpkt-main",
		Kind:      "serialpkt.studio",
		ModuleID:  ModuleID,
		Title:     ui.NewSignal(k.TP("ser.launcher_title", "Serial & Packet Bus")),
		Badge:     "HEX",
		AccentHex: "#EAB308",
		Closable:  true,
		Render:    m.renderStudio,
	})
}

// StartLoopbackBus starts an in-process TCP echo bus on 127.0.0.1:0 and
// connects the live Hex Packet Analyzer to it.
func (m *Module) StartLoopbackBus(k *wb.Kernel) error {
	m.mu.Lock()
	if m.echoLn == nil {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			m.mu.Unlock()
			return err
		}
		m.echoLn = ln
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 4096)
					for {
						n, rErr := conn.Read(buf)
						if n > 0 {
							_, _ = conn.Write(buf[:n])
						}
						if rErr != nil {
							return
						}
					}
				}(c)
			}
		}()
	}
	addr := m.echoLn.Addr().String()
	m.mu.Unlock()

	m.uriSig.Set("tcp://" + addr)
	return m.Connect(k)
}

// Connect opens the configured serial://, tcp://, or udp:// endpoint and taps RX/TX frames.
func (m *Module) Connect(k *wb.Kernel) error {
	m.Disconnect()
	rawURI := strings.TrimSpace(m.uriSig.Peek())
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	sess, err := m.registry.OpenURI(ctx, rawURI)
	if err != nil {
		k.SetStatus("[Serial/Bus] " + err.Error())
		return err
	}
	unsub := sess.Tap(func(fr protocol.Frame) {
		crc := framer.ComputeCRC16ModbusFast(fr.Payload)
		rec := frameRecord{
			TimeStr: time.Now().Format("15:04:05.000"),
			Dir:     string(fr.Direction),
			Size:    len(fr.Payload),
			HexStr:  strings.ToUpper(hex.EncodeToString(fr.Payload)),
			ASCII:   printableASCII(fr.Payload),
			CRC16:   fmt.Sprintf("0x%04X", crc),
		}
		k.PostUI(func() {
			cur := append([]frameRecord(nil), m.framesSig.Peek()...)
			cur = append(cur, rec)
			if len(cur) > 200 {
				cur = cur[len(cur)-200:]
			}
			m.framesSig.Set(cur)
		})
	})

	// Drain StreamSession reads so RX Tap callbacks fire continuously
	if stream, ok := sess.(protocol.StreamSession); ok {
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, rErr := stream.Read(buf); rErr != nil {
					return
				}
			}
		}()
	}

	m.mu.Lock()
	m.sess = sess
	m.unsubTap = unsub
	m.mu.Unlock()
	m.connectedSig.Set(true)
	k.SetStatus("[Serial/Bus] Connected " + rawURI)
	return nil
}

// Disconnect closes the active bus session.
func (m *Module) Disconnect() {
	m.mu.Lock()
	unsub := m.unsubTap
	sess := m.sess
	m.unsubTap = nil
	m.sess = nil
	m.mu.Unlock()
	if unsub != nil {
		unsub()
	}
	if sess != nil {
		_ = sess.Close()
	}
	m.connectedSig.Set(false)
}

// TransmitPayload encodes txInput (Hex or UTF-8, plus optional CRC16-Modbus or SLIP)
// and writes it to the connected bus session.
func (m *Module) TransmitPayload(k *wb.Kernel) error {
	raw := strings.TrimSpace(m.txInputSig.Peek())
	var payload []byte
	if m.txHexModeSig.Peek() {
		cleaned := strings.NewReplacer(" ", "", "\t", "", "0x", "", ",", "").Replace(raw)
		b, err := hex.DecodeString(cleaned)
		if err != nil {
			k.SetStatus("[Frame TX] Invalid hex bytes: " + err.Error())
			return err
		}
		payload = b
	} else {
		payload = []byte(raw)
	}
	if m.appendCRCSig.Peek() {
		crc := framer.ComputeCRC16ModbusFast(payload)
		payload = append(payload, byte(crc&0xFF), byte(crc>>8))
	}
	if m.framingSig.Peek() == "slip" {
		payload = framer.EncodeSLIP(payload)
	}

	m.mu.Lock()
	sess := m.sess
	m.mu.Unlock()
	if sess == nil {
		return fmt.Errorf("serialpkt: not connected")
	}
	if stream, ok := sess.(protocol.StreamSession); ok {
		_, err := stream.Write(payload)
		return err
	}
	if pkt, ok := sess.(protocol.PacketSession); ok {
		return pkt.SendFrame(context.Background(), payload, protocol.SendOptions{})
	}
	return nil
}

func (m *Module) renderStudio(k *wb.Kernel) {
	ui.Column().Style(
		s.Width(s.Fill),
		s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		// Bus Endpoint & Hardware Serial Bar
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(38),
			s.Padding(0, 10),
			s.Gap(6),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			wb.StyledInput(m.uriSig, "serial:///dev/ttyUSB0?baud=115200 or tcp://127.0.0.1:502", 0)
			wb.CompactButton("Scan UART", false, func() {
				ports := protocol.EnumerateLocalSerialPorts()
				m.portsSig.Set(ports)
				if len(ports) > 0 {
					m.uriSig.Set(fmt.Sprintf("serial://%s?baud=%s", ports[0].Name, m.baudSig.Peek()))
				}
			})
			wb.CompactButton("Loopback Echo Bus", false, func() {
				_ = m.StartLoopbackBus(k)
			})
			ui.Dynamic(func() {
				if m.connectedSig.Get() {
					wb.DangerButton("Close Bus", func() { m.Disconnect() })
				} else {
					wb.PrimaryButton("Open Bus", func() { _ = m.Connect(k) })
				}
			})
		})

		// Discovered local UART chips (if any)
		ui.Dynamic(func() {
			ports := m.portsSig.Get()
			if len(ports) == 0 {
				return
			}
			ui.Row().Style(s.Width(s.Fill), s.Padding(4, 10), s.Gap(6), s.Wrap(true), s.Background(s.Palette.Surface)).Children(func() {
				for _, pt := range ports {
					portInfo := pt
					wb.CompactButton(portInfo.Name, false, func() {
						m.uriSig.Set(fmt.Sprintf("serial://%s?baud=%s", portInfo.Name, m.baudSig.Peek()))
					})
				}
			})
		})

		// Live Captured Hex / ASCII / CRC16 Frame Table
		ui.ScrollView().Style(s.Width(s.Fill), s.Height(0), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Column().Style(s.Width(s.Fill), s.Padding(10), s.Gap(4)).Children(func() {
				ui.Dynamic(func() {
					rows := m.framesSig.Get()
					if len(rows) == 0 {
						ui.Text("Open a UART/TCP/UDP bus (or click 'Loopback Echo Bus') and transmit a frame to inspect live RX/TX hex packets.").Style(
							s.FontSize(11.5),
							s.TextColor(s.Palette.TextMuted),
						)
						return
					}
					for _, fr := range rows {
						dirCol := "#38BDF8"
						if fr.Dir == "TX" {
							dirCol = "#F59E0B"
						}
						ui.Row().Style(
							s.Width(s.Fill),
							s.Padding(5, 8),
							s.Gap(10),
							s.Radius(4),
							s.Align(s.Center),
							s.Background(s.Palette.Surface),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
						).Children(func() {
							ui.Text(fr.TimeStr).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
							wb.BadgePill(fr.Dir, dirCol)
							ui.Text(fmt.Sprintf("%dB", fr.Size)).Style(s.Font("monospace"), s.FontSize(10.5), s.Shrink(0))
							ui.Text(fr.HexStr).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
							ui.Text(fr.ASCII).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
							ui.Text("CRC:" + fr.CRC16).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent), s.Shrink(0))
						})
					}
				})
			})
		})

		// Bottom Structured Frame Composer
		ui.Row().Style(
			s.Width(s.Fill),
			s.Height(40),
			s.Padding(0, 10),
			s.Gap(6),
			s.Align(s.Center),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1, 0, 0, 0),
			s.BorderColor(s.Palette.Border),
			s.Shrink(0),
		).Children(func() {
			ui.Dynamic(func() {
				hexOn := m.txHexModeSig.Get()
				lbl := "UTF-8"
				if hexOn {
					lbl = "HEX"
				}
				wb.CompactButton(lbl, hexOn, func() { m.txHexModeSig.Set(!hexOn) })
			})
			ui.Dynamic(func() {
				crcOn := m.appendCRCSig.Get()
				wb.CompactButton("+CRC16-Modbus", crcOn, func() { m.appendCRCSig.Set(!crcOn) })
			})
			ui.Dynamic(func() {
				slip := m.framingSig.Get() == "slip"
				wb.CompactButton("SLIP", slip, func() {
					if slip {
						m.framingSig.Set("raw")
					} else {
						m.framingSig.Set("slip")
					}
				})
			})
			wb.StyledInput(m.txInputSig, "Hex bytes (e.g. 01 03 00 00 00 02) or ASCII text", 0)
			wb.CompactButton("Clear", false, func() { m.framesSig.Set([]frameRecord{}) })
			wb.PrimaryButton("Send Frame", func() {
				_ = m.TransmitPayload(k)
			})
		})
	})
}

func printableASCII(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 32 && c <= 126 {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
}

func (m *Module) Schemes() []string { return []string{"serial", "tcp", "udp"} }

func (m *Module) OpenURI(k *wb.Kernel, rawURI string) error {
	m.uriSig.Set(rawURI)
	m.OpenStudio(k)
	return nil
}

func serialCatalog() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {
			"ser.launcher_title": "Serial & Packet Bus",
			"ser.launcher_desc":  "Hardware UART serial ports, Raw TCP/UDP streams, CRC16/SLIP & Hex frame spy.",
			"ser.cmd_open":       "Open Serial UART & Hex Packet Analyzer",
		},
		"zh-CN": {
			"ser.launcher_title": "串口与十六进制抓包",
			"ser.launcher_desc":  "硬件 UART 串口枚举、Raw TCP/UDP 总线、CRC16-Modbus / SLIP 组帧与十六进制报文分析。",
			"ser.cmd_open":       "打开串口与十六进制报文分析仪",
		},
		"zh-TW": {
			"ser.launcher_title": "序列埠與封包分析",
			"ser.launcher_desc":  "硬體 UART 序列埠、Raw TCP/UDP、CRC16 組幀與十六進位封包監視。",
			"ser.cmd_open":       "開啟序列埠與封包分析儀",
		},
		"ja": {
			"ser.launcher_title": "シリアル & パケット解析",
			"ser.launcher_desc":  "UART シリアル、Raw TCP/UDP、CRC16/SLIP フレームと HEX パケット解析。",
			"ser.cmd_open":       "シリアル & パケット解析を開く",
		},
	}
}
