package asciicast_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"myterm/pkg/asciicast"
)

func TestRecorderAndSeekablePlayback(t *testing.T) {
	castPath := filepath.Join(t.TempDir(), "demo.cast")
	redact := func(in []byte) []byte {
		return bytes.ReplaceAll(in, []byte("SECRET123"), []byte("[REDACTED]"))
	}
	rec, err := asciicast.NewRecorder(castPath, 100, 30, "prod-audit", redact)
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	t0 := time.Now()
	_ = rec.WriteOutputAt([]byte("\x1b[32mapp@node:~$\x1b[0m uptime\r\n"), t0.Add(200*time.Millisecond))
	_ = rec.WriteOutputAt([]byte("token=SECRET123\r\n"), t0.Add(1200*time.Millisecond))
	_ = rec.WriteMarker("incident-check")
	_ = rec.WriteOutputAt([]byte("load average: 0.12\r\n"), t0.Add(2500*time.Millisecond))
	if err := rec.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	parsed, err := asciicast.LoadFile(castPath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if parsed.Header.Version != 2 || parsed.Header.Width != 100 || parsed.Header.Title != "prod-audit" {
		t.Fatalf("unexpected header: %+v", parsed.Header)
	}
	if parsed.Duration < 2.0 {
		t.Fatalf("expected duration >= 2.0s, got %f", parsed.Duration)
	}

	early := parsed.PlainTextTranscript(1.5)
	if !strings.Contains(early, "uptime") || !strings.Contains(early, "[REDACTED]") || strings.Contains(early, "SECRET123") {
		t.Fatalf("redaction or seek failed at 1.5s: %q", early)
	}
	if strings.Contains(early, "load average") {
		t.Fatalf("1.5s seek should not include 2.5s frame: %q", early)
	}

	full := parsed.PlainTextTranscript(3.0)
	if !strings.Contains(full, "load average: 0.12") {
		t.Fatalf("3.0s seek missing final output: %q", full)
	}
}
