package relay_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/relay"
)

func TestCrossProtocolBidirectionalTCPToUDPBridge(t *testing.T) {
	reg := protocol.NewDefaultRegistry()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Backend target: Raw UDP Server listening on ephemeral port
	udpBackend, err := reg.OpenURI(ctx, "udp-listen://127.0.0.1:0")
	if err != nil {
		t.Fatalf("open udp backend: %v", err)
	}
	defer udpBackend.Close()
	udpBackendAddr := udpBackend.(protocol.ServerSession).ListenAddr()
	udpBackendPkt := udpBackend.(protocol.PacketSession)

	// Bridge Pipe: TCP-Listen (:0) <-> Raw UDP Client (-> udpBackendAddr)
	mgr := relay.NewManager(reg, nil, nil)
	defer mgr.StopAll()

	pipe, err := mgr.AddAndStart(ctx, relay.PipeConfig{
		Name: "TCP-to-UDP Stream Bridge",
		Left: relay.EndpointSpec{
			URI: "tcp-listen://127.0.0.1:0",
		},
		Right: relay.EndpointSpec{
			URI: "udp://" + udpBackendAddr,
		},
		Direction: relay.DirBidirectional,
	})
	if err != nil {
		t.Fatalf("start relay pipe: %v", err)
	}

	snap := pipe.Snapshot()
	if snap.State != relay.StateRunning || snap.LeftActualAddr == "" {
		t.Fatalf("expected running pipe with bound LeftActualAddr, got %+v", snap)
	}

	// Frontend client: Raw TCP Client connects to relay's TCP-Listen port
	tcpFront, err := reg.OpenURI(ctx, "tcp://"+snap.LeftActualAddr)
	if err != nil {
		t.Fatalf("open tcp frontend: %v", err)
	}
	defer tcpFront.Close()
	tcpFrontPkt := tcpFront.(protocol.PacketSession)

	// 1. Forward A -> B (TCP Client -> Relay -> UDP Backend)
	reqPayload := []byte("AFDX-VL102-TELEMETRY-FRAME")
	if err := tcpFrontPkt.SendFrame(ctx, reqPayload, protocol.SendOptions{}); err != nil {
		t.Fatalf("tcp frontend send: %v", err)
	}

	var gotOnUDP protocol.Frame
	for {
		f, rErr := udpBackendPkt.RecvFrame(ctx)
		if rErr != nil {
			t.Fatalf("udp backend recv: %v", rErr)
		}
		if f.Direction == protocol.DirRX {
			gotOnUDP = f
			break
		}
	}
	if !bytes.Equal(gotOnUDP.Payload, reqPayload) {
		t.Fatalf("A->B payload mismatch: got %q, want %q", gotOnUDP.Payload, reqPayload)
	}

	// 2. Reverse B -> A (UDP Backend replies -> Relay -> TCP Client!)
	respPayload := []byte("UDP-ACK-BACK-OVER-TCP")
	if err := udpBackendPkt.SendFrame(ctx, respPayload, protocol.SendOptions{TargetPeerID: gotOnUDP.PeerID}); err != nil {
		t.Fatalf("udp backend reply: %v", err)
	}

	var gotOnTCP protocol.Frame
	for {
		f, rErr := tcpFrontPkt.RecvFrame(ctx)
		if rErr != nil {
			t.Fatalf("tcp frontend recv reply: %v", rErr)
		}
		if f.Direction == protocol.DirRX {
			gotOnTCP = f
			break
		}
	}
	if !bytes.Equal(gotOnTCP.Payload, respPayload) {
		t.Fatalf("B->A payload mismatch: got %q, want %q", gotOnTCP.Payload, respPayload)
	}

	var finalSnap relay.PipeSnapshot
	deadline := time.Now().Add(300 * time.Millisecond)
	for {
		finalSnap = pipe.Snapshot()
		if finalSnap.AToBBytes == uint64(len(reqPayload)) && finalSnap.BToABytes == uint64(len(respPayload)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected relay byte counters: %+v", finalSnap)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUDPListenToTCPServerWithModbusCRCAdaptation(t *testing.T) {
	reg := protocol.NewDefaultRegistry()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Backend TCP Server expects Modbus-CRC16 appended on wire!
	modbusBackend, err := reg.OpenURI(ctx, "tcp-listen://127.0.0.1:0")
	if err != nil {
		t.Fatalf("open modbus tcp backend: %v", err)
	}
	defer modbusBackend.Close()
	backendAddr := modbusBackend.(protocol.ServerSession).ListenAddr()
	backendPkt := modbusBackend.(protocol.PacketSession)

	// Cross-Protocol Bridge: UDP-Listen (raw clean bytes) <-> TCP Client (auto-appends & verifies CRC16-Modbus!)
	mgr := relay.NewManager(reg, nil, nil)
	defer mgr.StopAll()

	pipe, err := mgr.AddAndStart(ctx, relay.PipeConfig{
		Name: "UDP-to-ModbusTCP Protocol Adapter",
		Left: relay.EndpointSpec{
			URI: "udp-listen://127.0.0.1:0",
		},
		Right: relay.EndpointSpec{
			URI: "tcp://" + backendAddr,
			FramerCfg: protocol.ConfigMap{
				"framer_mode":    "idle_timeout",
				"idle_timeout":   "10ms",
				"crc_algo":       "crc16-modbus",
				"auto_append_tx": true,
				"verify_rx":      false,
			},
		},
		Direction: relay.DirBidirectional,
	})
	if err != nil {
		t.Fatalf("start adapter pipe: %v", err)
	}

	udpClient, err := reg.OpenURI(ctx, "udp://"+pipe.Snapshot().LeftActualAddr)
	if err != nil {
		t.Fatalf("open udp client: %v", err)
	}
	defer udpClient.Close()
	udpCliPkt := udpClient.(protocol.PacketSession)

	rawPDU := []byte{0x01, 0x03, 0x00, 0x00, 0x00, 0x0A}
	if err := udpCliPkt.SendFrame(ctx, rawPDU, protocol.SendOptions{}); err != nil {
		t.Fatalf("udp client send: %v", err)
	}

	var tcpRX protocol.Frame
	for {
		f, rErr := backendPkt.RecvFrame(ctx)
		if rErr != nil {
			t.Fatalf("tcp backend recv: %v", rErr)
		}
		if f.Direction == protocol.DirRX {
			tcpRX = f
			break
		}
	}
	wantFramed := []byte{0x01, 0x03, 0x00, 0x00, 0x00, 0x0A, 0xC5, 0xCD}
	if !bytes.Equal(tcpRX.Payload, wantFramed) {
		t.Fatalf("expected CRC16-framed TCP payload %X, got %X", wantFramed, tcpRX.Payload)
	}

	reply := []byte{0xAA, 0x55}
	if err := backendPkt.SendFrame(ctx, reply, protocol.SendOptions{TargetPeerID: tcpRX.PeerID}); err != nil {
		t.Fatalf("tcp backend reply: %v", err)
	}
	gotUDP, err := udpCliPkt.RecvFrame(ctx)
	if err != nil {
		t.Fatalf("udp client recv reply: %v", err)
	}
	if !bytes.Equal(gotUDP.Payload, reply) {
		t.Fatalf("expected UDP reply %X, got %X", reply, gotUDP.Payload)
	}
}
