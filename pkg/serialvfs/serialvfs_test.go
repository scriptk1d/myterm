package serialvfs_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/protocol"
	"myterm/pkg/serialvfs"
)

// mockSerialShellStream simulates a hardware UART attached to an embedded Linux / BusyBox `/bin/sh` console
// INCLUDING remote TTY local command echo (just like a real serial getty on `/dev/ttyACM0`!).
type mockSerialShellStream struct {
	cmd      *exec.Cmd
	stdinW   io.WriteCloser
	rxR      *io.PipeReader
	rxW      *io.PipeWriter
	echoTTY  bool
	writeMu  sync.Mutex
	closedCh chan struct{}
	once     sync.Once
}

func newMockSerialShellStream(t *testing.T, workDir string, echoTTY bool) *mockSerialShellStream {
	t.Helper()
	cmd := exec.Command("/bin/sh")
	cmd.Dir = workDir
	stdinW, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutR, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrR, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	rxR, rxW := io.Pipe()
	m := &mockSerialShellStream{
		cmd:      cmd,
		stdinW:   stdinW,
		rxR:      rxR,
		rxW:      rxW,
		echoTTY:  echoTTY,
		closedCh: make(chan struct{}),
	}

	copyOut := func(r io.Reader) {
		buf := make([]byte, 2048)
		for {
			n, rErr := r.Read(buf)
			if n > 0 {
				// Simulate CRLF serial line discipline translation (`onlcr`)
				chunk := bytes.ReplaceAll(buf[:n], []byte("\n"), []byte("\r\n"))
				_, _ = rxW.Write(chunk)
			}
			if rErr != nil {
				return
			}
		}
	}
	go copyOut(stdoutR)
	go copyOut(stderrR)
	return m
}

func (m *mockSerialShellStream) ID() string                                                 { return "serial-mock-1" }
func (m *mockSerialShellStream) Protocol() string                                           { return "serial" }
func (m *mockSerialShellStream) URI() string                                                { return "serial:///dev/ttyACM0?baud=115200" }
func (m *mockSerialShellStream) State() protocol.SessionState                               { return protocol.StateConnected }
func (m *mockSerialShellStream) Stats() protocol.SessionStats                               { return protocol.SessionStats{} }
func (m *mockSerialShellStream) OnStateChange(fn func(protocol.SessionState, error)) func() { return func() {} }
func (m *mockSerialShellStream) Tap(fn func(protocol.Frame)) func()                         { return func() {} }
func (m *mockSerialShellStream) Resize(cols, rows int) error                                { return nil }
func (m *mockSerialShellStream) SetControlLine(protocol.ControlLine, bool) error            { return nil }
func (m *mockSerialShellStream) ControlLines() (map[protocol.ControlLine]bool, error)       { return nil, nil }
func (m *mockSerialShellStream) SendBreak(time.Duration) error                              { return nil }

func (m *mockSerialShellStream) Read(p []byte) (int, error) {
	return m.rxR.Read(p)
}

func (m *mockSerialShellStream) Write(p []byte) (int, error) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if m.echoTTY {
		// Echo input onto RX stream before dispatching newline to /bin/sh, matching Linux n_tty line discipline!
		echoed := bytes.ReplaceAll(p, []byte("\n"), []byte("\r\n"))
		doneEcho := make(chan struct{})
		go func() {
			_, _ = m.rxW.Write(echoed)
			close(doneEcho)
		}()
		select {
		case <-doneEcho:
		case <-m.closedCh:
		}
	}
	return m.stdinW.Write(p)
}

func (m *mockSerialShellStream) Close() error {
	m.once.Do(func() {
		close(m.closedCh)
		_ = m.stdinW.Close()
		_ = m.rxW.Close()
		_ = m.rxR.Close()
		if m.cmd.Process != nil {
			_ = m.cmd.Process.Kill()
			_ = m.cmd.Wait()
		}
	})
	return nil
}

func TestSerialVFSGraphicalReadDirAndChunkedBinaryTransfer(t *testing.T) {
	for _, forceHex := range []bool{false, true} {
		name := "Base64Codec"
		if forceHex {
			name = "HexFallbackCodec"
		}
		t.Run(name, func(t *testing.T) {
			remoteRoot := t.TempDir()
			if err := os.WriteFile(filepath.Join(remoteRoot, ".secret_env"), []byte("UART_TOKEN=1"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(remoteRoot, "firmware"), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(remoteRoot, "readme.txt"), []byte("PlutoSDR UART Console\n"), 0644); err != nil {
				t.Fatal(err)
			}

			rawUART := newMockSerialShellStream(t, remoteRoot, true)
			defer rawUART.Close()

			var (
				progMu     sync.Mutex
				progEvents []serialvfs.TransferProgress
			)
			bridge := serialvfs.NewBridge(rawUART, serialvfs.Options{
				ChunkBytes:    1024,
				ForceHexCodec: forceHex,
				OnProgress: func(tp serialvfs.TransferProgress) {
					progMu.Lock()
					progEvents = append(progEvents, tp)
					progMu.Unlock()
				},
			})
			defer bridge.Close()

			// Concurrently drain VT terminal output to verify ZERO MYTP control frames leak onto the user's VT screen!
			var vtMu sync.Mutex
			var vtScreen bytes.Buffer
			go func() {
				buf := make([]byte, 1024)
				for {
					n, err := bridge.Read(buf)
					if n > 0 {
						vtMu.Lock()
						vtScreen.Write(buf[:n])
						vtMu.Unlock()
					}
					if err != nil {
						return
					}
				}
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			// 1. Pwd & ReadDir (including hidden files & directories)
			pwd, err := bridge.Pwd(ctx)
			if err != nil || pwd != remoteRoot {
				t.Fatalf("Pwd = %q, err=%v (want %q)", pwd, err, remoteRoot)
			}

			entries, err := bridge.ReadDir(ctx, remoteRoot)
			if err != nil {
				t.Fatalf("ReadDir failed: %v", err)
			}
			foundHidden, foundDir, foundFile := false, false, false
			for _, e := range entries {
				switch e.Name {
				case ".secret_env":
					foundHidden = true
				case "firmware":
					foundDir = e.IsDir
				case "readme.txt":
					foundFile = !e.IsDir && e.Size == 22
				}
			}
			if !foundHidden || !foundDir || !foundFile {
				t.Fatalf("ReadDir missing expected items (hidden=%v dir=%v file=%v): %+v", foundHidden, foundDir, foundFile, entries)
			}

			// 2. MkdirAll, Binary Multi-Chunk Upload (9,500 random binary bytes including 0x00, 0x1E, 0x1F, \n, quotes!)
			subDir := filepath.Join(remoteRoot, "firmware", "v2")
			if err := bridge.MkdirAll(ctx, subDir, 0755); err != nil {
				t.Fatalf("MkdirAll failed: %v", err)
			}

			payloadSize := 9500
			if forceHex {
				payloadSize = 1900 // fast multi-chunk hex test (5 chunks of 384B)
			}
			origBin := make([]byte, payloadSize)
			if _, err := rand.Read(origBin); err != nil {
				t.Fatal(err)
			}
			// Inject tricky control bytes (NUL, RS, US, CR, LF, single/double quotes, backslashes)
			copy(origBin[10:], []byte{0x00, 0x1e, 0x1f, '\r', '\n', '\'', '"', '\\', '%'})

			remoteBinPath := filepath.Join(subDir, "fpga_bitstream.bin")
			wc, err := bridge.OpenWriter(ctx, remoteBinPath, protocol.WriteOptions{
				Perm:      0644,
				Overwrite: true,
				TotalSize: int64(len(origBin)),
			})
			if err != nil {
				t.Fatalf("OpenWriter failed: %v", err)
			}
			if _, err := wc.Write(origBin); err != nil {
				t.Fatal(err)
			}
			if err := wc.Close(); err != nil {
				t.Fatalf("Serial Upload Close failed: %v", err)
			}

			// Verify exact bytes on disk!
			diskBytes, err := os.ReadFile(remoteBinPath)
			if err != nil || !bytes.Equal(diskBytes, origBin) {
				t.Fatalf("Uploaded binary mismatch: len=%d want %d, err=%v", len(diskBytes), len(origBin), err)
			}

			// 3. Binary Multi-Chunk Download & Integrity Verification
			rc, err := bridge.OpenReader(ctx, remoteBinPath, 0)
			if err != nil {
				t.Fatalf("OpenReader failed: %v", err)
			}
			dlBytes, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || !bytes.Equal(dlBytes, origBin) {
				t.Fatalf("Downloaded binary mismatch: len=%d want %d, err=%v", len(dlBytes), len(origBin), err)
			}

			// 4. Rename & Remove
			renamedPath := filepath.Join(subDir, "fpga_verified.bin")
			if err := bridge.Rename(ctx, remoteBinPath, renamedPath); err != nil {
				t.Fatalf("Rename failed: %v", err)
			}
			if st, err := bridge.Stat(ctx, renamedPath); err != nil || st.Size != int64(len(origBin)) {
				t.Fatalf("Stat after rename failed: st=%+v err=%v", st, err)
			}
			if err := bridge.Remove(ctx, renamedPath, false); err != nil {
				t.Fatalf("Remove failed: %v", err)
			}

			progMu.Lock()
			evCnt := len(progEvents)
			progMu.Unlock()
			if evCnt < 3 {
				t.Fatalf("expected live chunked progress events, got %d", evCnt)
			}

			// Verify VT terminal screen never saw MYTP_B_ framing markers!
			vtMu.Lock()
			leaked := vtScreen.String()
			vtMu.Unlock()
			if strings.Contains(leaked, "MYTP_B_") || strings.Contains(leaked, "base64 -d") {
				t.Fatalf("VFS framed traffic leaked onto interactive VT terminal screen:\n%s", leaked)
			}
		})
	}
}
