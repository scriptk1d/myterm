// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package cmdblock

import (
	"fmt"
	"strings"
	"testing"
)

func TestOSC133LifecycleChunkResilienceAndRingBuffer(t *testing.T) {
	// Nil receiver guards.
	var nilTracker *Tracker
	nilTracker.SetOnComplete(nil)
	nilTracker.Clear()
	nilTracker.FeedTX([]byte("ls\r"))
	nilTracker.FeedRX([]byte("out"))
	if nilTracker.CurrentWorkingDir() != "" || nilTracker.HasOSC133() || nilTracker.Blocks() != nil {
		t.Fatalf("unexpected non-zero values on nil tracker")
	}
	if _, ok := nilTracker.Latest(); ok {
		t.Fatalf("expected false from nil Latest")
	}
	if _, ok := nilTracker.FlushFallback(); ok {
		t.Fatalf("expected false from nil FlushFallback")
	}

	stream := strings.Join([]string{
		"\x1b]7;file://host/home/dev%20space\x07",
		"\x1b]133;A\x07$ ",
		"\x1b]133;B\x07echo ok",
		"\x1b]133;C;cmdline=echo%20ok\x07",
		"\x1b[32mok\x1b[0m\r\n",
		"\x1b]133;D;0\x07",
		// Second command using ST terminator (\x1b\\) and cmdline_url=.
		"\x1b]7;/var/log\x1b\\",
		"\x1b]133;A\x1b\\$ ",
		"\x1b]133;B\x1b\\",
		"\x1b]133;C;cmdline_url=false%20--now\x1b\\",
		"command failed\r\n",
		"\x1b]133;D;127\x1b\\",
		// Third command implicitly finalized by next OSC 133;A.
		"\x1b]133;C\x07implicit output\n",
		"\x1b]133;A\x07",
		// Fourth command to trigger ring-buffer eviction (maxBlocks=2).
		"\x1b]133;B\x07pwd",
		"\x1b]133;C\x07/var/log\n",
		"\x1b]133;D;0\x07",
	}, "")

	runWithChunk := func(chunkSize int) []CommandBlock {
		var cbCount int
		tr := NewTracker(2, nil)
		tr.SetOnComplete(func(CommandBlock) { cbCount++ })
		for i := 0; i < len(stream); i += chunkSize {
			end := i + chunkSize
			if end > len(stream) {
				end = len(stream)
			}
			tr.FeedRX([]byte(stream[i:end]))
		}
		if !tr.HasOSC133() {
			t.Fatalf("chunk=%d: expected HasOSC133=true", chunkSize)
		}
		if tr.CurrentWorkingDir() != "/var/log" {
			t.Fatalf("chunk=%d: unexpected cwd %q", chunkSize, tr.CurrentWorkingDir())
		}
		if cbCount != 4 {
			t.Fatalf("chunk=%d: expected 4 completed callbacks, got %d", chunkSize, cbCount)
		}
		blocks := tr.Blocks()
		if len(blocks) != 2 {
			t.Fatalf("chunk=%d: expected ring buffer max 2, got %d", chunkSize, len(blocks))
		}
		newest := tr.BlocksNewestFirst()
		if newest[0].ID != blocks[1].ID || newest[1].ID != blocks[0].ID {
			t.Fatalf("chunk=%d: BlocksNewestFirst order mismatch", chunkSize)
		}
		latest, ok := tr.Latest()
		if !ok || latest.ID != blocks[1].ID {
			t.Fatalf("chunk=%d: Latest mismatch", chunkSize)
		}
		tr.Clear()
		if len(tr.Blocks()) != 0 {
			t.Fatalf("chunk=%d: Clear did not empty blocks", chunkSize)
		}
		return blocks
	}

	b1 := runWithChunk(1)
	b7 := runWithChunk(7)
	bAll := runWithChunk(len(stream))

	for i := range bAll {
		if b1[i].Command != bAll[i].Command || b7[i].Command != bAll[i].Command ||
			b1[i].Output != bAll[i].Output || b7[i].Output != bAll[i].Output ||
			b1[i].ExitCode != bAll[i].ExitCode || b7[i].ExitCode != bAll[i].ExitCode ||
			b1[i].WorkingDir != bAll[i].WorkingDir {
			t.Fatalf("chunk boundary mismatch at %d: b1=%+v b7=%+v bAll=%+v", i, b1[i], b7[i], bAll[i])
		}
	}
}

func TestFallbackTXAndAltScreenSuppression(t *testing.T) {
	var done []CommandBlock
	tr := NewTracker(0, func(b CommandBlock) { done = append(done, b) })

	// Type "ls\b\bss -la" with backspace, then Enter.
	tr.FeedTX([]byte("lsx\x7f\r"))
	tr.FeedRX([]byte("ls\r\nfile1\r\nfile2\r\n"))

	// Bracketed paste newlines are folded to spaces; Ctrl+C clears pending line.
	tr.FeedTX([]byte("discard\x03"))
	tr.FeedTX([]byte("\x1b[200~echo\nworld\x1b[201~\r"))
	// Submitting a second command finalizes the first fallback block.
	if len(done) != 1 || !done[0].Fallback || done[0].Command != "ls" || !strings.Contains(done[0].Output, "file2") {
		t.Fatalf("unexpected first fallback block: %+v", done)
	}
	tr.FeedRX([]byte("echo world\r\nhello\r\n"))
	blk, ok := tr.FlushFallback()
	if !ok || !blk.Fallback || blk.Command != "echo world" {
		t.Fatalf("unexpected flushed fallback block: %+v ok=%v", blk, ok)
	}

	// Entering alt screen suppresses TX/RX capture; exiting restores it.
	tr.FeedRX([]byte("\x1b[?1049h"))
	tr.FeedTX([]byte("vim secret\r"))
	tr.FeedRX([]byte("secret screen"))
	if _, ok := tr.FlushFallback(); ok {
		t.Fatalf("alt screen should suppress fallback block")
	}
	tr.FeedRX([]byte("\x1b[?1049l"))
	// Single-char ESC c also resets altScreen.
	tr.FeedRX([]byte("\x1b[?1049h\x1bc"))
	tr.FeedTX([]byte("after\r"))
	tr.FeedRX([]byte("after-out\n"))
	if blk, ok := tr.FlushFallback(); !ok || blk.Command != "after" {
		t.Fatalf("expected capture restored after ESC c, got %+v ok=%v", blk, ok)
	}
}

func TestStripANSIAndTruncation(t *testing.T) {
	in := "ab\bc\x1b[31mred\x1b[0m\x1b]0;title\x07\x1b]8;;url\x1b\\ok\x1bX"
	got := StripANSI(in)
	if got != "acredok" {
		t.Fatalf("StripANSI mismatch: got %q want %q", got, "acredok")
	}
	if StripANSI("") != "" {
		t.Fatalf("StripANSI empty mismatch")
	}

	tr := NewTracker(5, nil)
	tr.maxOutputBytes = 16
	tr.FeedRX([]byte("\x1b]133;C;cmdline=big\x07" + strings.Repeat("Z", 64) + "\x1b]133;D;0\x07"))
	blk, ok := tr.Latest()
	if !ok || !blk.Truncated || len(blk.Output) != 16 {
		t.Fatalf("expected truncated 16-byte output, got ok=%v trunc=%v len=%d", ok, blk.Truncated, len(blk.Output))
	}
	if blk.ExitCode != 0 || !blk.HasExitCode {
		t.Fatalf("unexpected exit code metadata: %+v", blk)
	}
	// Check OSC 133;D with invalid exit code.
	tr.FeedRX([]byte("\x1b]133;C;cmdline=badexit\x07out\x1b]133;D;notanint\x07"))
	blk2, _ := tr.Latest()
	if blk2.HasExitCode {
		t.Fatalf("expected HasExitCode=false for non-numeric exit code")
	}
}

func FuzzCmdBlockStream(f *testing.F) {
	f.Add([]byte("\x1b]133;A\x07$ \x1b]133;B\x07ls\x1b]133;C\x07a\nb\n\x1b]133;D;0\x07"))
	f.Add([]byte("\x1b]7;file://h/tmp\x1b\\\x1b[?1049hhi\x1b[?1049l"))
	f.Add([]byte("\x1b]133;C\x1b\x1b\\x\x07"))
	f.Fuzz(func(t *testing.T, data []byte) {
		tr := NewTracker(8, nil)
		tr.FeedTX(data)
		tr.FeedRX(data)
		_, _ = tr.FlushFallback()
		_ = StripANSI(fmt.Sprintf("%s", data))
	})
}
