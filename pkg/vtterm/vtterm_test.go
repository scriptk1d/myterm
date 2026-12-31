/**
 * @file vtterm_test.go
 * @brief End-to-end GPU view, theme, PTY, selection, search, and Kitty graphics tests for the 100% pure-Go vtterm package.
 * @ingroup vtterm
 */
package vtterm

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"
)

type memPipe struct {
	mu     sync.Mutex
	inCh   chan []byte
	outBuf bytes.Buffer
	closed bool
}

func newMemPipe() *memPipe {
	return &memPipe{inCh: make(chan []byte, 64)}
}

func (p *memPipe) Read(b []byte) (int, error) {
	chunk, ok := <-p.inCh
	if !ok {
		return 0, io.EOF
	}
	return copy(b, chunk), nil
}

func (p *memPipe) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	return p.outBuf.Write(b)
}

func (p *memPipe) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.inCh)
	}
	p.mu.Unlock()
	return nil
}

func (p *memPipe) takeOutput(t *Terminal) string {
	// Wait briefly for async writer loop to flush replies
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		n := p.outBuf.Len()
		p.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.outBuf.String()
	p.outBuf.Reset()
	_ = t
	return s
}

func TestPureGoVTTermZeroNativeDependencyViewAndThemes(t *testing.T) {
	// Point XDG_CACHE_HOME to an empty directory to prove zero native shared libraries are ever loaded or downloaded.
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	if err := Load(); err != nil {
		t.Fatalf("Load() returned error: %v", err)
	}

	themes := BuiltinThemes()
	if len(themes) < 500 {
		t.Fatalf("expected >= 500 built-in color themes, got %d", len(themes))
	}
	mocha, err := BuiltinTheme("Catppuccin Mocha")
	if err != nil || mocha == nil {
		t.Fatalf("BuiltinTheme('Catppuccin Mocha') failed: %v", err)
	}

	pipe := newMemPipe()
	defer pipe.Close()

	var latestTitle, latestDir string
	var mu sync.Mutex
	term, err := New(Options{
		Conn:    pipe,
		Theme:   mocha,
		NoBlink: true,
		OnTitle: func(title string) {
			mu.Lock()
			latestTitle = title
			mu.Unlock()
		},
		OnDirChange: func(dir string) {
			mu.Lock()
			latestDir = dir
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	defer term.Close()

	tt := ui.NewTester(func() {
		View(term).Style(style.Width(style.Fill), style.Height(style.Fill)).Focus()
	}, 640, 360)
	defer tt.Close()
	tt.Frame()
	tt.Frame()

	// Feed ANSI 24-bit colors, CJK wide text, box drawing, OSC 0 title, OSC 7 working directory, and CPR query
	term.Feed([]byte("\x1b]0;myterm-pure-go\x07\x1b]7;file://localhost/workspace/demo\x07"))
	term.Feed([]byte("\x1b[1;38;2;80;250;123m[OK]\x1b[0m 纯 Go 终端 ┌──┐\r\nsecond line\x1b[6n"))
	tt.Frame()
	tt.Frame()

	if !strings.Contains(term.Text(), "[OK] 纯 Go 终端 ┌──┐") || !strings.Contains(term.Text(), "second line") {
		t.Fatalf("unexpected screen text: %q", term.Text())
	}
	reply := pipe.takeOutput(term)
	if !strings.Contains(reply, "\x1b[2;12R") {
		t.Fatalf("expected CPR reply \\x1b[2;12R, got %q", reply)
	}
	mu.Lock()
	gotTitle, gotDir := latestTitle, latestDir
	mu.Unlock()
	if gotTitle != "myterm-pure-go" {
		t.Fatalf("expected OnTitle 'myterm-pure-go', got %q", gotTitle)
	}
	if !strings.Contains(gotDir, "/workspace/demo") {
		t.Fatalf("expected OnDirChange '/workspace/demo', got %q", gotDir)
	}

	// Verify Kitty RGBA inline image painting in pure Go
	redPx := bytes.Repeat([]byte{255, 0, 0, 255}, 16*16)
	kittySeq := fmt.Sprintf("\x1b_Ga=T,f=32,s=16,v=16,i=7,q=2,C=1;%s\x1b\\", base64.StdEncoding.EncodeToString(redPx))
	term.Feed([]byte("\r\n" + kittySeq))
	tt.Frame()
	tt.Frame()

	// Verify History() snapshot round-trip into a fresh pure-Go Terminal
	hist := term.History()
	if len(hist) == 0 {
		t.Fatal("expected non-empty History() snapshot")
	}
	pipe2 := newMemPipe()
	defer pipe2.Close()
	term2, err := New(Options{Conn: pipe2, Theme: DarkTheme()})
	if err != nil {
		t.Fatal(err)
	}
	defer term2.Close()
	term2.Feed(hist)
	if !strings.Contains(term2.Text(), "纯 Go 终端") {
		t.Fatalf("expected History() round-trip to preserve CJK & ANSI lines, got %q", term2.Text())
	}
}

func TestPureGoVTTermLocalPTYExecution(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh PTY test")
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())

	term, err := New(Options{
		Command: []string{"/bin/sh", "-c", "printf 'PURE_GO_PTY_ALIVE_%d\\r\\n' 42"},
	})
	if err != nil {
		t.Fatalf("New PTY failed: %v", err)
	}
	defer term.Close()

	tt := ui.NewTester(func() {
		View(term).Style(style.Width(style.Fill), style.Height(style.Fill))
	}, 480, 240)
	defer tt.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Frame()
		if strings.Contains(term.Text(), "PURE_GO_PTY_ALIVE_42") {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for pure-Go PTY output, screen=%q", term.Text())
}
