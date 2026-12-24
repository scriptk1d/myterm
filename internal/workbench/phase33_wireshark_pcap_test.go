/**
 * @file phase33_wireshark_pcap_test.go
 * @brief End-to-end race-tested verification of myterm v1.44.0:
 *        1. Full-screen Main-View `TabKindPacket` Wireshark Packet Capture & Protocol Analyzer Workbench
 *           replacing the cramped fixed modal (zero terminal occlusion) + 1-click Side-by-Side Terminal Split,
 *        2. Live binary `.pcap` streaming (`tcpdump -nn -U -w - -s 65535`) over SSH with automatic L2-L7
 *           protocol dissection (`Ethernet II`, `IPv4`, `TCP`, `UDP`, `HTTP/1.1`, `TLSv1.3` SNI+ALPN, `DNS`,
 *           and Expert `TCP Retransmission` / `TCP RST` detection),
 *        3. Interactive Wireshark Display Filter (`tls.sni`, `http && tcp.port`, `dns.qry.name`, `expert`),
 *           byte-range Hex+ASCII highlighting, Follow TCP Stream reassembly, Protocol Hierarchy & IO Stats,
 *           and Endpoints & Conversations views,
 *        4. Standard binary `.pcap` save (`ExportNetDiagPCAP`) and offline `.pcap` reload (`LoadNetDiagPCAP`) round-trip.
 * @ingroup workbench
 */
package workbench_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	"golang.org/x/crypto/ssh"

	"myterm/internal/workbench"
	"myterm/pkg/netdiag"
)

func buildV128EthIPv4TCP(srcIP, dstIP string, srcPort, dstPort uint16, seq, ack uint32, flags uint8, win uint16, payload []byte) []byte {
	tcpLen := 20 + len(payload)
	ipLen := 20 + tcpLen
	frame := make([]byte, 14+ipLen)
	copy(frame[0:6], []byte{0x00, 0x16, 0x3e, 0xaa, 0xbb, 0xcc})
	copy(frame[6:12], []byte{0x00, 0x16, 0x3e, 0x11, 0x22, 0x33})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)

	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	binary.BigEndian.PutUint16(ip[4:6], 0x2468)
	ip[6] = 0x40
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.ParseIP(srcIP).To4())
	copy(ip[16:20], net.ParseIP(dstIP).To4())

	tcp := frame[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], win)
	copy(frame[54:], payload)
	return frame
}

func buildV128EthIPv4UDPDNS(qname string) []byte {
	var dns bytes.Buffer
	_ = binary.Write(&dns, binary.BigEndian, uint16(0x4242))
	_ = binary.Write(&dns, binary.BigEndian, uint16(0x0100))
	_ = binary.Write(&dns, binary.BigEndian, uint16(1))
	_ = binary.Write(&dns, binary.BigEndian, uint16(0))
	_ = binary.Write(&dns, binary.BigEndian, uint16(0))
	_ = binary.Write(&dns, binary.BigEndian, uint16(0))
	for _, lbl := range strings.Split(qname, ".") {
		dns.WriteByte(byte(len(lbl)))
		dns.WriteString(lbl)
	}
	dns.WriteByte(0)
	_ = binary.Write(&dns, binary.BigEndian, uint16(1))
	_ = binary.Write(&dns, binary.BigEndian, uint16(1))

	udpPay := dns.Bytes()
	udpLen := 8 + len(udpPay)
	ipLen := 20 + udpLen
	frame := make([]byte, 14+ipLen)
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], net.ParseIP("10.160.96.2").To4())
	copy(ip[16:20], net.ParseIP("8.8.8.8").To4())

	udp := frame[34:42]
	binary.BigEndian.PutUint16(udp[0:2], 54123)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(frame[42:], udpPay)
	return frame
}

func buildV128TLS13ClientHello(sni, alpn string) []byte {
	var ext bytes.Buffer
	sb := []byte(sni)
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sb)+5))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sb)+3))
	ext.WriteByte(0)
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(sb)))
	ext.Write(sb)

	ab := []byte(alpn)
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0010))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(ab)+3))
	_ = binary.Write(&ext, binary.BigEndian, uint16(len(ab)+1))
	ext.WriteByte(byte(len(ab)))
	ext.Write(ab)

	_ = binary.Write(&ext, binary.BigEndian, uint16(0x002b))
	_ = binary.Write(&ext, binary.BigEndian, uint16(3))
	ext.WriteByte(2)
	_ = binary.Write(&ext, binary.BigEndian, uint16(0x0304))

	var ch bytes.Buffer
	_ = binary.Write(&ch, binary.BigEndian, uint16(0x0303))
	ch.Write(make([]byte, 32))
	ch.WriteByte(0)
	_ = binary.Write(&ch, binary.BigEndian, uint16(2))
	_ = binary.Write(&ch, binary.BigEndian, uint16(0x1301))
	ch.WriteByte(1)
	ch.WriteByte(0)
	_ = binary.Write(&ch, binary.BigEndian, uint16(ext.Len()))
	ch.Write(ext.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(22)
	_ = binary.Write(&rec, binary.BigEndian, uint16(0x0301))
	_ = binary.Write(&rec, binary.BigEndian, uint16(4+ch.Len()))
	rec.WriteByte(1)
	n := ch.Len()
	rec.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
	rec.Write(ch.Bytes())
	return rec.Bytes()
}

func TestPhase33MainViewWiresharkPacketAnalyzerAndPCAPEndToEnd(t *testing.T) {
	if workbench.AppVersion != "2.3.0" {
		t.Fatalf("expected AppVersion 2.3.0, got %s", workbench.AppVersion)
	}

	// Build a deterministic 9-packet binary `.pcap` fixture representing real mixed production traffic
	t0 := time.Unix(1734720000, 148720000)
	httpReq := []byte("GET /v1/metrics HTTP/1.1\r\nHost: metrics.myterm.dev:3000\r\nAccept: application/json\r\n\r\n")
	httpResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"uptime\":9999,\"ok\":true}")
	tlsHello := buildV128TLS13ClientHello("edge.myterm.dev", "h2")

	seedRows := []netdiag.DiagPacketRow{
		{Timestamp: t0, LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4TCP("10.160.96.2", "172.16.7.205", 46874, 3000, 1000, 0, netdiag.TCPFlagSYN, 64240, nil)},
		{Timestamp: t0.Add(1 * time.Millisecond), LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4TCP("172.16.7.205", "10.160.96.2", 3000, 46874, 5000, 1001, netdiag.TCPFlagSYN|netdiag.TCPFlagACK, 65160, nil)},
		{Timestamp: t0.Add(2 * time.Millisecond), LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4TCP("10.160.96.2", "172.16.7.205", 46874, 3000, 1001, 5001, netdiag.TCPFlagACK, 64240, nil)},
		{Timestamp: t0.Add(4 * time.Millisecond), LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4TCP("10.160.96.2", "172.16.7.205", 46874, 3000, 1001, 5001, netdiag.TCPFlagPSH|netdiag.TCPFlagACK, 64240, httpReq)},
		// Intentional TCP Retransmission of seq 1001
		{Timestamp: t0.Add(220 * time.Millisecond), LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4TCP("10.160.96.2", "172.16.7.205", 46874, 3000, 1001, 5001, netdiag.TCPFlagPSH|netdiag.TCPFlagACK, 64240, httpReq)},
		{Timestamp: t0.Add(225 * time.Millisecond), LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4TCP("172.16.7.205", "10.160.96.2", 3000, 46874, 5001, 1001+uint32(len(httpReq)), netdiag.TCPFlagPSH|netdiag.TCPFlagACK, 65160, httpResp)},
		{Timestamp: t0.Add(1100 * time.Millisecond), LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4UDPDNS("db.prod.internal")},
		{Timestamp: t0.Add(1250 * time.Millisecond), LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4TCP("10.160.96.2", "1.1.1.1", 55200, 443, 8000, 1, netdiag.TCPFlagPSH|netdiag.TCPFlagACK, 64240, tlsHello)},
		{Timestamp: t0.Add(1300 * time.Millisecond), LinkType: netdiag.LinkTypeEthernet, RawBytes: buildV128EthIPv4TCP("1.1.1.1", "10.160.96.2", 443, 55200, 1, 8000, netdiag.TCPFlagRST, 0, nil)},
	}
	pcapStreamBytes, err := netdiag.ExportPCAP(seedRows)
	if err != nil {
		t.Fatalf("ExportPCAP fixture failed: %v", err)
	}

	// Start an in-memory SSH server streaming genuine binary `.pcap` (`tcpdump -nn -U -w -`)
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	var cmdMu sync.Mutex
	var lastExecCmd string
	var activeConns []net.Conn

	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "root" && string(pass) == "pcap123" {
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
	defer func() {
		_ = ln.Close()
		cmdMu.Lock()
		for _, c := range activeConns {
			_ = c.Close()
		}
		cmdMu.Unlock()
	}()

	go func() {
		for {
			nc, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			cmdMu.Lock()
			activeConns = append(activeConns, nc)
			cmdMu.Unlock()
			go func(conn net.Conn) {
				_, chans, reqs, sErr := ssh.NewServerConn(conn, srvCfg)
				if sErr != nil {
					_ = conn.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newCh.Accept()
					if err != nil {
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
								_, _ = io.WriteString(sc, "root@pcap-node:~# ")
								_, _ = io.Copy(io.Discard, sc)
								return
							case "exec":
								var payload struct{ Cmd string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								cmdMu.Lock()
								lastExecCmd = payload.Cmd
								cmdMu.Unlock()
								if req.WantReply {
									_ = req.Reply(true, nil)
								}
								go ssh.DiscardRequests(in)
								if strings.Contains(payload.Cmd, "tcpdump") {
									_, _ = sc.Write(pcapStreamBytes)
								}
								var status [4]byte
								_, _ = sc.SendRequest("exit-status", false, status[:])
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

	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	app := workbench.NewAppState()
	app.VaultPath = filepath.Join(tmpDir, "vault-v128.json")
	app.Locale.Set("zh-CN")
	defer app.ShutdownAll()
	defer app.StopLocalAgentSocketServer()

	tt := ui.NewTester(func() {
		workbench.RenderRootView(app)
	}, 1440, 900)
	defer tt.Close()
	tt.Advance(40 * time.Millisecond)

	// Connect SSH session
	sshURI := fmt.Sprintf("ssh://root:pcap123@%s?auth_method=password", ln.Addr().String())
	sshTab := app.OpenProtocolSessionAsync("prod-pcap", sshURI, "#8b5cf6", workbench.ViewModeVT, nil, nil)
	waitUntilV127(t, tt, "SSH tab connected", func() bool {
		return sshTab.Session() != nil && !sshTab.Disconnected.Peek()
	})

	// 1. Open Packet Capture & Protocol Analyzer -> mounts directly as a full-screen Center Main Workspace Tab (`TabKindPacket`)
	app.OpenRemoteTcpdumpDialog(sshTab)
	tt.Advance(40 * time.Millisecond)

	pktTab := app.ActiveTab()
	if pktTab == nil || pktTab.Kind != workbench.TabKindPacket {
		t.Fatalf("expected ActiveTab to be TabKindPacket main-view tab, got %+v", pktTab)
	}

	// 2. Verify 1-click Side-by-Side Resizable Terminal Split (Split Right) and back to Full Main View
	app.TogglePacketAnalyzerSideSplit()
	tt.Advance(35 * time.Millisecond)
	if !app.IsWorkspaceSplit() || len(app.SplitLeafTabIDs()) != 2 {
		t.Fatalf("expected side-by-side split [sshTab, pktTab], leaves=%v", app.SplitLeafTabIDs())
	}
	app.TogglePacketAnalyzerSideSplit()
	tt.Advance(35 * time.Millisecond)
	if app.IsWorkspaceSplit() {
		t.Fatal("expected TogglePacketAnalyzerSideSplit to return to full main view")
	}

	// 3. Stream live binary `.pcap` (`tcpdump -nn -U -w - -s 65535`) over SSH
	app.NetDiag.UseSudo.Set(false)
	app.NetDiag.SnapLenStr.Set("65535")
	app.NetDiag.MaxPacketsStr.Set("500")
	app.StartRemoteTcpdumpDiagnostic()

	waitUntilV127(t, tt, "9 binary PCAP packets streamed and dissected", func() bool {
		return !app.NetDiag.Running.Peek() && len(app.NetDiag.Rows.Peek()) == 9
	})

	cmdMu.Lock()
	gotCmd := lastExecCmd
	cmdMu.Unlock()
	if !strings.Contains(gotCmd, "-nn -U -w - -s 65535") {
		t.Fatalf("expected binary PCAP streaming tcpdump command, got: %s", gotCmd)
	}

	rows := app.NetDiag.Rows.Peek()
	if rows[3].Proto != "HTTP" || rows[3].HTTPHost != "metrics.myterm.dev:3000" {
		t.Fatalf("expected packet #4 dissected as HTTP Host metrics.myterm.dev:3000, got %+v", rows[3])
	}
	if !strings.Contains(rows[4].ExpertNote, "Retransmission") {
		t.Fatalf("expected packet #5 flagged as TCP Retransmission, got %+v", rows[4])
	}
	if rows[6].Proto != "DNS" || rows[6].DNSQuery != "db.prod.internal" {
		t.Fatalf("expected packet #7 dissected as DNS db.prod.internal, got %+v", rows[6])
	}
	if rows[7].Proto != "TLS" || rows[7].TLSVersion != "TLSv1.3" || rows[7].TLSSNI != "edge.myterm.dev" || rows[7].TLSALPN != "h2" {
		t.Fatalf("expected packet #8 dissected as TLSv1.3 SNI=edge.myterm.dev ALPN=h2, got %+v", rows[7])
	}
	if !strings.Contains(rows[8].ExpertNote, "RST") {
		t.Fatalf("expected packet #9 flagged as TCP RST, got %+v", rows[8])
	}

	// 4. Select TLS packet & highlight TLS layer bytes in the 3-pane dissector + Hex/ASCII view
	app.NetDiag.SelectedSeq.Set(rows[7].Seq)
	if len(rows[7].Layers) < 4 {
		t.Fatalf("expected >= 4 dissected protocol layers on TLS packet, got %d", len(rows[7].Layers))
	}
	tlsLayer := rows[7].Layers[len(rows[7].Layers)-1]
	app.NetDiag.HighlightStart.Set(tlsLayer.ByteStart)
	app.NetDiag.HighlightEnd.Set(tlsLayer.ByteEnd)
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText("Selected Bytes") {
		t.Fatal("expected Hex & ASCII Inspector to render Selected Bytes highlight indicator")
	}

	// 5. Verify Wireshark Display Filter, Follow TCP Stream, Protocol Hierarchy & IO Stats, and Conversations sub-views
	app.NetDiag.TableFilter.Set(`tls.sni contains "myterm"`)
	tt.Advance(30 * time.Millisecond)
	if !tt.HasText("1 / 9") {
		t.Fatal("expected Wireshark display filter 'tls.sni contains \"myterm\"' to show 1 / 9 packets")
	}
	app.NetDiag.TableFilter.Set("")
	tt.Advance(25 * time.Millisecond)

	app.FollowNetDiagStream(0)
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText("GET /v1/metrics") || !tt.HasText(`{"uptime":9999,"ok":true}`) {
		t.Fatal("expected Follow TCP Stream view to render reassembled HTTP request and JSON response")
	}

	app.NetDiag.ViewTab.Set("hierarchy")
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText("TLS") || !tt.HasText("HTTP") {
		t.Fatal("expected Protocol Hierarchy & IO view to list TLSv1.3 and HTTP shares")
	}

	app.NetDiag.ViewTab.Set("conversations")
	tt.Advance(35 * time.Millisecond)
	if !tt.HasText("172.16.7.205") {
		t.Fatal("expected Endpoints & Conversations view to list 172.16.7.205")
	}

	// 6. Save `.pcap` to disk and reload via LoadNetDiagPCAP round-trip
	savedPCAP := filepath.Join(tmpDir, "roundtrip.pcap")
	if _, sErr := app.ExportNetDiagPCAP(savedPCAP, false); sErr != nil {
		t.Fatalf("ExportNetDiagPCAP failed: %v", sErr)
	}
	rawDisk, rErr := os.ReadFile(savedPCAP)
	if rErr != nil || len(rawDisk) < 24 || !netdiag.IsPCAPMagicHeader(rawDisk[:4]) {
		t.Fatalf("saved file is not a valid binary libpcap file: err=%v len=%d", rErr, len(rawDisk))
	}

	app.NetDiag.Rows.Set(nil)
	loadedCnt, lErr := app.LoadNetDiagPCAP(savedPCAP)
	if lErr != nil || loadedCnt != 9 {
		t.Fatalf("LoadNetDiagPCAP round-trip failed: cnt=%d err=%v", loadedCnt, lErr)
	}
	reloaded := app.NetDiag.Rows.Peek()
	if reloaded[7].TLSSNI != "edge.myterm.dev" || reloaded[3].HTTPHost != "metrics.myterm.dev:3000" {
		t.Fatalf("reloaded PCAP lost L7 dissection fidelity: tls=%+v http=%+v", reloaded[7], reloaded[3])
	}

	app.CloseTab(pktTab.ID)
	tt.Advance(25 * time.Millisecond)
	if app.NetDiag.Open.Peek() {
		t.Fatal("expected closing TabKindPacket tab to sync NetDiag.Open to false")
	}
}
