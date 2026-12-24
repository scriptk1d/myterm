package transfer_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/transfer"
)

func TestSessionLoggerLineTimestampsAndByteSizeRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "serial-boot.log")
	lg, err := transfer.NewSessionLogger(logPath, false)
	if err != nil {
		t.Fatalf("NewSessionLogger: %v", err)
	}
	lg.SetLineTimestamps(true)
	lg.SetMaxRotateBytes(160, 3)

	ts := time.Date(2026, 12, 20, 9, 15, 30, 456000000, time.UTC)
	lg.WriteRecord("RX", ts, []byte("U-Boot 2026.01 "))
	lg.WriteRecord("RX", ts, []byte("ready\nHit any key to stop autoboot:  3\n"))
	lg.WriteRecord("RX", ts, []byte("Loading kernel image from flash...\nBooting Linux on physical CPU 0x0\n"))
	lg.WriteRecord("RX", ts, []byte("eth0: link becomes ready (1000Mbps full-duplex)\n"))

	if err := lg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if lg.Rotations() < 1 {
		t.Fatalf("expected >= 1 size-triggered log rotation, got %d", lg.Rotations())
	}

	var combined strings.Builder
	for _, p := range []string{logPath + ".3", logPath + ".2", logPath + ".1", logPath} {
		if b, rErr := os.ReadFile(p); rErr == nil {
			combined.Write(b)
		}
	}
	all := combined.String()
	if !strings.Contains(all, "[2026-12-20 09:15:30.456] U-Boot 2026.01 ready\n") {
		t.Fatalf("expected single per-line millisecond timestamp across split chunks, got:\n%s", all)
	}
	if !strings.Contains(all, "[2026-12-20 09:15:30.456] Hit any key to stop autoboot:  3\n") {
		t.Fatalf("expected timestamp on second line, got:\n%s", all)
	}
}
