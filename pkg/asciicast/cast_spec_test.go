// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package asciicast

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecorderAndParseRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "session.cast")

	// Verify nil-receiver safety on Recorder helpers.
	var nilRec *Recorder
	if nilRec.Path() != "" {
		t.Fatalf("expected empty path on nil recorder")
	}
	if ev, bw := nilRec.Stats(); ev != 0 || bw != 0 {
		t.Fatalf("expected zero stats on nil recorder, got %d/%d", ev, bw)
	}
	if err := nilRec.Close(); err != nil {
		t.Fatalf("nil close failed: %v", err)
	}
	if err := nilRec.WriteOutput([]byte("x")); err != nil {
		t.Fatalf("nil write failed: %v", err)
	}

	// Empty path rejected.
	if _, err := NewRecorder("   ", 80, 24, "bad", nil); err == nil {
		t.Fatalf("expected error for empty output path")
	}

	redactor := func(in []byte) []byte {
		return bytes.ReplaceAll(in, []byte("SECRET_TOKEN"), []byte("[REDACTED]"))
	}
	rec, err := NewRecorder(path, 0, -5, "demo session", redactor)
	if err != nil {
		t.Fatalf("NewRecorder failed: %v", err)
	}
	if rec.Path() != path {
		t.Fatalf("Path mismatch: got %q want %q", rec.Path(), path)
	}

	base := rec.startedAt
	// Negative elapsed time clamps to 0.
	if err := rec.WriteOutputAt([]byte("early "), base.Add(-2*time.Second)); err != nil {
		t.Fatalf("WriteOutputAt negative failed: %v", err)
	}
	if err := rec.WriteOutputAt([]byte("token=SECRET_TOKEN\r\n"), base.Add(150*time.Millisecond)); err != nil {
		t.Fatalf("WriteOutputAt redacted failed: %v", err)
	}
	if err := rec.WriteOutputAt([]byte("\x1b[32mgreen\x1b[0m\x1b]0;title\x07\x1b]133;D;0\x1b\\ok\n"), base.Add(200*time.Millisecond)); err != nil {
		t.Fatalf("WriteOutputAt ansi failed: %v", err)
	}
	if err := rec.WriteOutput(nil); err != nil {
		t.Fatalf("WriteOutput empty failed: %v", err)
	}
	if err := rec.WriteMarker("checkpoint-1"); err != nil {
		t.Fatalf("WriteMarker failed: %v", err)
	}

	evCount, bw := rec.Stats()
	if evCount != 4 || bw == 0 {
		t.Fatalf("unexpected stats: events=%d bytes=%d", evCount, bw)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	// Double close is idempotent.
	if err := rec.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	// Writing after close returns error.
	if err := rec.WriteOutput([]byte("after close")); err == nil {
		t.Fatalf("expected error writing to closed recorder")
	}

	parsed, err := LoadFile(path)
	if err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	if parsed.Header.Version != 2 || parsed.Header.Width != 120 || parsed.Header.Height != 32 {
		t.Fatalf("unexpected defaulted header: %+v", parsed.Header)
	}
	if parsed.Header.Title != "demo session" {
		t.Fatalf("unexpected title: %q", parsed.Header.Title)
	}
	if len(parsed.Events) != 4 {
		t.Fatalf("expected 4 events, got %d", len(parsed.Events))
	}
	if parsed.Events[0].Time != 0 {
		t.Fatalf("expected negative elapsed clamped to 0, got %f", parsed.Events[0].Time)
	}
	foundRedacted := false
	for _, ev := range parsed.Events {
		if strings.Contains(ev.Data, "SECRET_TOKEN") {
			t.Fatalf("redactor did not scrub secret: %q", ev.Data)
		}
		if strings.Contains(ev.Data, "[REDACTED]") {
			foundRedacted = true
		}
	}
	if !foundRedacted {
		t.Fatalf("expected redacted marker in events: %+v", parsed.Events)
	}

	// PlainTextTranscript strips CSI, OSC BEL, OSC ST, and CRLF.
	txt := parsed.PlainTextTranscript(parsed.Duration + 10)
	if strings.Contains(txt, "\x1b") || !strings.Contains(txt, "green") || !strings.Contains(txt, "ok") {
		t.Fatalf("unexpected plain transcript: %q", txt)
	}

	// OutputEventsUpTo progressive cursor semantics.
	chunk1, next1 := parsed.OutputEventsUpTo(-1, 0.1)
	if string(chunk1) != "early " || next1 != 2 {
		t.Fatalf("unexpected OutputEventsUpTo(0.1): %q next=%d", chunk1, next1)
	}
	chunk2, next2 := parsed.OutputEventsUpTo(next1, parsed.Duration+5)
	if next2 != len(parsed.Events) || !strings.Contains(string(chunk2), "[REDACTED]") {
		t.Fatalf("unexpected OutputEventsUpTo(all): %q next=%d", chunk2, next2)
	}
	// Nil/empty recording guards.
	var nilRecParsed *Recording
	if raw, idx := nilRecParsed.OutputEventsUpTo(0, 1); raw != nil || idx != 0 {
		t.Fatalf("expected nil/0 on nil recording")
	}
	if raw := nilRecParsed.SliceOutputBetween(0, 1, true); raw != nil {
		t.Fatalf("expected nil slice on nil recording")
	}
}

func TestParseEventTypesAndErrors(t *testing.T) {
	// Missing file.
	if _, err := LoadFile(filepath.Join(t.TempDir(), "missing.cast")); err == nil {
		t.Fatalf("expected error loading missing file")
	}

	// Empty stream.
	if _, err := Parse(strings.NewReader("  \n\n  ")); err == nil {
		t.Fatalf("expected error on empty cast stream")
	}

	// Invalid JSON header.
	if _, err := Parse(strings.NewReader("{bad-json}\n")); err == nil {
		t.Fatalf("expected error on invalid JSON header")
	}

	// Unsupported v1 header.
	if _, err := Parse(strings.NewReader(`{"version":1,"width":80,"height":24}` + "\n")); err == nil {
		t.Fatalf("expected error on v1 header")
	}

	// Mixed valid (including out-of-order, resize "r", input "i", marker "m") and malformed event lines.
	stream := strings.Join([]string{
		`{"version":2,"width":0,"height":0,"duration":5.0}`,
		``,
		`not-json`,
		`[1.0, "o"]`,
		`["bad-time", "o", "x"]`,
		`[1.0, 123, "x"]`,
		`[1.0, "o", 456]`,
		`[2.0, "o", "second"]`,
		`[0.5, "o", "first"]`,
		`[0.7, "i", "ls\r"]`,
		`[0.8, "r", "120x40"]`,
		`[1.5, "m", "mid"]`,
	}, "\n")
	rec, err := Parse(strings.NewReader(stream))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if rec.Header.Width != 120 || rec.Header.Height != 32 {
		t.Fatalf("expected defaulted dimensions 120x32, got %dx%d", rec.Header.Width, rec.Header.Height)
	}
	if rec.Duration != 5.0 {
		t.Fatalf("expected header duration 5.0 preserved, got %f", rec.Duration)
	}
	if len(rec.Events) != 5 {
		t.Fatalf("expected 5 valid events, got %d: %+v", len(rec.Events), rec.Events)
	}
	if rec.Events[0].Data != "first" || rec.Events[4].Data != "second" {
		t.Fatalf("expected stable chronological sorting, got %+v", rec.Events)
	}
	if got := string(rec.SliceOutputBetween(0.5, 2.0, false)); got != "second" {
		t.Fatalf("SliceOutputBetween exclusive failed: got %q", got)
	}
	if got := string(rec.SliceOutputBetween(0, 2.0, true)); got != "firstsecond" {
		t.Fatalf("SliceOutputBetween inclusive failed: got %q", got)
	}
	if _, err := json.Marshal(rec); err != nil {
		t.Fatalf("Recording should remain JSON-marshalable: %v", err)
	}
}

func TestStripANSIEdgeCases(t *testing.T) {
	in := "a\x1b[1;31mb\x1b[0mc\x1b]0;win\x07d\x1b]8;;https://e\x1b\\e\x1bXf\r\ng"
	got := stripANSIForPreview(in)
	if !strings.Contains(got, "abc") || !strings.Contains(got, "de") || !strings.Contains(got, "g") || strings.Contains(got, "\x1b") || strings.Contains(got, "\r") {
		t.Fatalf("unexpected stripANSIForPreview output: %q", got)
	}
}

func FuzzParseAsciicast(f *testing.F) {
	f.Add([]byte("{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hello\"]\n"))
	f.Add([]byte("{\"version\":1}\n"))
	f.Add([]byte("{bad"))
	f.Add([]byte("{\"version\":2}\n[0,\"r\",\"120x40\"]\n[1,\"m\",\"mark\"]\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, err := Parse(bytes.NewReader(data))
		if err != nil || rec == nil {
			return
		}
		_ = rec.SliceOutputBetween(0, rec.Duration, true)
		_ = rec.PlainTextTranscript(rec.Duration)
		_, _ = rec.OutputEventsUpTo(0, rec.Duration)
	})
}
