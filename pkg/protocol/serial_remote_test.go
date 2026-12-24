package protocol_test

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
)

type mockRemoteSerialSSHBridge struct {
	mu       sync.Mutex
	commands []string
	streamCh chan struct{}
}

func (m *mockRemoteSerialSSHBridge) ExecCommand(_ context.Context, command string) (string, error) {
	m.mu.Lock()
	m.commands = append(m.commands, command)
	m.mu.Unlock()
	if strings.Contains(command, "__SER__|") {
		return strings.Join([]string{
			"__SER__|/dev/ttyACM0|Digilent|Xilinx Zynq UltraScale+ JTAG+UART|0403:6010|210351B7C92A|ftdi_sio|/dev/serial/by-id/usb-Digilent_Xilinx_210351B7C92A-if01",
			"__SER__|/dev/ttyUSB0|Silicon Labs|CP2102N USB to UART Bridge|10c4:ea60|0001|cp210x|/dev/serial/by-id/usb-Silicon_Labs_CP2102N_0001-if00-port0",
			"__SER__|/dev/ttyS0|||0000:0000||serial8250|",
		}, "\n") + "\n", nil
	}
	return "OK\n", nil
}

func (m *mockRemoteSerialSSHBridge) ExecStream(ctx context.Context, command string, stdin io.Reader, stdout, _ io.Writer) error {
	m.mu.Lock()
	m.commands = append(m.commands, command)
	m.mu.Unlock()

	_, _ = stdout.Write([]byte("U-Boot 2026.07 (RK-XCZU15EG Remote UART Ready)\r\n=> "))
	buf := make([]byte, 256)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, err := stdin.Read(buf)
		if n > 0 {
			got := string(buf[:n])
			if strings.Contains(got, "version") {
				_, _ = stdout.Write([]byte("arm64-zynqmp-2026.07\r\n=> "))
			} else {
				_, _ = stdout.Write(buf[:n])
			}
		}
		if err != nil {
			return nil
		}
	}
}

func (m *mockRemoteSerialSSHBridge) Close() error { return nil }

func TestRemoteSerialHardwareEnumerationAndBidirectionalSession(t *testing.T) {
	mockBridge := &mockRemoteSerialSSHBridge{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ports, err := protocol.EnumerateRemoteSerialPorts(ctx, mockBridge.ExecCommand, "172.16.7.205")
	if err != nil {
		t.Fatalf("EnumerateRemoteSerialPorts failed: %v", err)
	}
	if len(ports) != 3 {
		t.Fatalf("expected 3 enumerated remote serial ports, got %d: %+v", len(ports), ports)
	}
	if ports[0].Path != "/dev/ttyACM0" || !ports[0].IsRemote || !strings.Contains(ports[0].SummaryLine(), "Xilinx") || !strings.Contains(ports[0].SummaryLine(), "0403:6010") {
		t.Fatalf("expected rich associated USB hardware summary on port 0, got %+v (%q)", ports[0], ports[0].SummaryLine())
	}

	// Open remote serial session over mock SSH bridge
	sess, err := protocol.OpenRemoteSSHSerial(ctx, protocol.OpenRequest{
		SessionID: "rser-1",
		Scheme:    "serial-ssh",
		URI:       "serial-ssh://root@172.16.7.205:22/dev/ttyACM0?baud=115200&databits=8&parity=none&stopbits=1&dtr=true&rts=true",
		Config: protocol.ConfigMap{
			"host":     "172.16.7.205",
			"port":     22,
			"user":     "root",
			"path":     "/dev/ttyACM0",
			"baud":     115200,
			"databits": "8",
			"parity":   "none",
			"stopbits": "1",
			"dtr":      true,
			"rts":      true,
		},
	}, mockBridge, false)
	if err != nil {
		t.Fatalf("OpenRemoteSSHSerial failed: %v", err)
	}
	defer sess.Close()

	// Read banner + send command + verify response + test DTR/RTS/Break pin ioctls
	rxBuf := make([]byte, 512)
	n, err := sess.Read(rxBuf)
	if err != nil || !bytes.Contains(rxBuf[:n], []byte("U-Boot 2026.07")) {
		t.Fatalf("expected remote UART U-Boot banner, got %q (err=%v)", string(rxBuf[:n]), err)
	}

	if _, err := sess.Write([]byte("version\r\n")); err != nil {
		t.Fatalf("Write to remote UART failed: %v", err)
	}
	n2, err := sess.Read(rxBuf)
	if err != nil || !bytes.Contains(rxBuf[:n2], []byte("arm64-zynqmp-2026.07")) {
		t.Fatalf("expected remote UART reply 'arm64-zynqmp-2026.07', got %q (err=%v)", string(rxBuf[:n2]), err)
	}

	if err := sess.SetControlLine(protocol.LineDTR, false); err != nil {
		t.Fatalf("SetControlLine DTR failed: %v", err)
	}
	if err := sess.SetControlLine(protocol.LineRTS, true); err != nil {
		t.Fatalf("SetControlLine RTS failed: %v", err)
	}
	lines, _ := sess.ControlLines()
	if lines[protocol.LineDTR] != false || lines[protocol.LineRTS] != true {
		t.Fatalf("unexpected control line states: %+v", lines)
	}
	if err := sess.SendBreak(250 * time.Millisecond); err != nil {
		t.Fatalf("SendBreak failed: %v", err)
	}

	// Also ensure EnumerateLocalSerialPorts runs cleanly without panic on any sandbox host
	_ = protocol.EnumerateLocalSerialPorts()
}
