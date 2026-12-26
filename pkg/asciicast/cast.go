/**
 * @file cast.go
 * @brief Pure-Go Asciicast v2 (`.cast`) terminal screencast NDJSON recorder, parser, and seekable playback engine.
 * @ingroup asciicast
 */
// Package asciicast implements the Asciicast v2 (`.cast`) NDJSON terminal recording
// specification with optional DLP secret redaction and random-access timeline seeking.
package asciicast

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Header represents line 1 of an Asciicast v2 (`.cast`) NDJSON file.
type Header struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp,omitempty"`
	Duration  float64           `json:"duration,omitempty"`
	Title     string            `json:"title,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}

// Event represents a single timed Asciicast v2 event `[time_sec, "o"|"i"|"m", data]`.
type Event struct {
	Time float64
	Type string // "o" (stdout), "i" (stdin), "m" (marker)
	Data string
}

// Recorder streams live terminal output into a standard Asciicast v2 `.cast` file.
type Recorder struct {
	mu        sync.Mutex
	file      *os.File
	path      string
	startedAt time.Time
	redactor  func([]byte) []byte
	events    int
	bytesOut  uint64
}

// NewRecorder creates a `.cast` file at `path` and writes the Asciicast v2 JSON header line immediately.
func NewRecorder(path string, width, height int, title string, redactor func([]byte) []byte) (*Recorder, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("asciicast: empty output file path")
	}
	if width <= 0 {
		width = 120
	}
	if height <= 0 {
		height = 32
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	hdr := Header{
		Version:   2,
		Width:     width,
		Height:    height,
		Timestamp: now.Unix(),
		Title:     title,
		Env: map[string]string{
			"TERM": "xterm-256color",
		},
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	hdrLine := append(hdrBytes, '\n')
	n, err := f.Write(hdrLine)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &Recorder{
		file:      f,
		path:      path,
		startedAt: now,
		redactor:  redactor,
		bytesOut:  uint64(n),
	}, nil
}

// Path returns the `.cast` output file path.
func (r *Recorder) Path() string {
	if r == nil {
		return ""
	}
	return r.path
}

// WriteOutput appends an `"o"` (terminal output) frame to the active `.cast` stream.
func (r *Recorder) WriteOutput(chunk []byte) error {
	return r.writeEvent("o", chunk, time.Now())
}

// WriteOutputAt appends an `"o"` event using an explicit timestamp (useful for deterministic testing).
func (r *Recorder) WriteOutputAt(chunk []byte, ts time.Time) error {
	return r.writeEvent("o", chunk, ts)
}

// WriteMarker inserts an `"m"` chapter marker event into the `.cast` timeline.
func (r *Recorder) WriteMarker(label string) error {
	return r.writeEvent("m", []byte(label), time.Now())
}

func (r *Recorder) writeEvent(evType string, chunk []byte, ts time.Time) error {
	if r == nil || len(chunk) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return errors.New("asciicast: recorder closed")
	}
	clean := chunk
	if r.redactor != nil {
		clean = r.redactor(clean)
	}
	elapsed := ts.Sub(r.startedAt).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	// Round to microsecond precision for clean NDJSON output
	rounded := float64(int64(elapsed*1e6)) / 1e6
	tuple := []any{rounded, evType, string(clean)}
	raw, err := json.Marshal(tuple)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	n, err := r.file.Write(raw)
	if err != nil {
		return err
	}
	r.events++
	r.bytesOut += uint64(n)
	return nil
}

// Stats returns the event count and total bytes written so far.
func (r *Recorder) Stats() (events int, bytesWritten uint64) {
	if r == nil {
		return 0, 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.events, r.bytesOut
}

// Close flushes and closes the `.cast` file.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.file == nil {
		return nil
	}
	err := r.file.Close()
	r.file = nil
	return err
}

// Recording holds a parsed Asciicast v2 session ready for interactive seeking and speed-scaled playback.
type Recording struct {
	Header   Header
	Events   []Event
	Duration float64
}

const (
	MaxCastFileBytes = 64 << 20 // 64 MiB maximum .cast stream size
	MaxCastEvents    = 500000   // 500k maximum NDJSON events
	MaxCastCols      = 500
	MaxCastRows      = 200
)

// LoadFile reads and parses an Asciicast v2 `.cast` file from disk.
func LoadFile(path string) (*Recording, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, sErr := f.Stat(); sErr == nil && fi.Size() > MaxCastFileBytes {
		return nil, fmt.Errorf("asciicast: file size %d exceeds %d byte safety limit", fi.Size(), MaxCastFileBytes)
	}
	return Parse(f)
}

// Parse decodes an Asciicast v2 NDJSON stream from `rd`.
func Parse(rd io.Reader) (*Recording, error) {
	limited := &io.LimitedReader{R: rd, N: MaxCastFileBytes + 1}
	sc := bufio.NewScanner(limited)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 8*1024*1024)

	var hdr Header
	gotHeader := false
	var events []Event
	var maxTime float64

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if !gotHeader {
			if err := json.Unmarshal(line, &hdr); err != nil {
				return nil, fmt.Errorf("asciicast: invalid v2 header: %w", err)
			}
			if hdr.Version != 2 {
				return nil, fmt.Errorf("asciicast: unsupported version %d (expected 2)", hdr.Version)
			}
			if hdr.Width <= 0 {
				hdr.Width = 120
			} else if hdr.Width > MaxCastCols {
				hdr.Width = MaxCastCols
			}
			if hdr.Height <= 0 {
				hdr.Height = 32
			} else if hdr.Height > MaxCastRows {
				hdr.Height = MaxCastRows
			}
			gotHeader = true
			continue
		}
		if limited.N <= 0 {
			return nil, fmt.Errorf("asciicast: stream exceeds %d byte safety limit", MaxCastFileBytes)
		}
		if len(events) >= MaxCastEvents {
			return nil, fmt.Errorf("asciicast: recording exceeds %d event safety limit", MaxCastEvents)
		}

		var arr []json.RawMessage
		if err := json.Unmarshal(line, &arr); err != nil || len(arr) < 3 {
			continue
		}
		var tSec float64
		var evType string
		var data string
		if err := json.Unmarshal(arr[0], &tSec); err != nil {
			continue
		}
		if err := json.Unmarshal(arr[1], &evType); err != nil {
			continue
		}
		if err := json.Unmarshal(arr[2], &data); err != nil {
			continue
		}
		events = append(events, Event{
			Time: tSec,
			Type: evType,
			Data: data,
		})
		if tSec > maxTime {
			maxTime = tSec
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !gotHeader {
		return nil, errors.New("asciicast: empty .cast file")
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Time < events[j].Time
	})
	dur := hdr.Duration
	if maxTime > dur {
		dur = maxTime
	}
	return &Recording{
		Header:   hdr,
		Events:   events,
		Duration: dur,
	}, nil
}

// SliceOutputBetween returns concatenated `"o"` output chunks occurring in `(fromSec, toSec]`.
// When `includeStart` is true, chunks in `[0, toSec]` are returned (ideal for timeline scrubbing/seeking).
func (rec *Recording) SliceOutputBetween(fromSec, toSec float64, includeStart bool) []byte {
	if rec == nil || len(rec.Events) == 0 {
		return nil
	}
	var out bytes.Buffer
	for _, ev := range rec.Events {
		if ev.Type != "o" {
			continue
		}
		if includeStart {
			if ev.Time <= toSec+1e-9 {
				out.WriteString(ev.Data)
			}
		} else {
			if ev.Time > fromSec+1e-9 && ev.Time <= toSec+1e-9 {
				out.WriteString(ev.Data)
			}
		}
	}
	return out.Bytes()
}

// PlainTextTranscript strips ANSI CSI/OSC sequences and carriage-return overwrites from `"o"` events up to `toSec`
// so lightweight preview panels and search tools can inspect any point in the timeline cleanly.
func (rec *Recording) PlainTextTranscript(toSec float64) string {
	raw := rec.SliceOutputBetween(0, toSec, true)
	return stripANSIForPreview(string(raw))
}

func stripANSIForPreview(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	n := len(s)
	for i < n {
		if s[i] == 0x1b {
			if i+1 < n && s[i+1] == '[' {
				i += 2
				for i < n && (s[i] < 0x40 || s[i] > 0x7e) {
					i++
				}
				if i < n {
					i++
				}
				continue
			}
			if i+1 < n && s[i+1] == ']' {
				i += 2
				for i < n {
					if s[i] == 0x07 {
						i++
						break
					}
					if s[i] == 0x1b && i+1 < n && s[i+1] == '\\' {
						i += 2
						break
					}
					i++
				}
				continue
			}
			i++
			continue
		}
		if s[i] == '\r' {
			if i+1 < n && s[i+1] == '\n' {
				i++
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// OutputEventsUpTo returns concatenated `"o"` output bytes from event index `fromIdx` up to timestamp `upToSec`,
// along with the next unread event index so continuous playback feeds each recorded chunk into a live VT terminal once.
func (rec *Recording) OutputEventsUpTo(fromIdx int, upToSec float64) (raw []byte, nextIdx int) {
	if rec == nil || len(rec.Events) == 0 {
		return nil, 0
	}
	if fromIdx < 0 {
		fromIdx = 0
	}
	var out bytes.Buffer
	idx := fromIdx
	for idx < len(rec.Events) {
		ev := rec.Events[idx]
		if ev.Time > upToSec {
			break
		}
		if ev.Type == "o" {
			out.WriteString(ev.Data)
		}
		idx++
	}
	return out.Bytes(), idx
}
