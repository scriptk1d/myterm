/**
 * @file tracker.go
 * @brief Streaming OSC 133 (A/B/C/D;exit_code) semantic shell integration command-block parser and ring buffer.
 * @ingroup cmdblock
 */
package cmdblock

import (
	"bytes"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	defaultMaxBlocks      = 120
	defaultMaxBlockOutput = 64 * 1024
)

type trackPhase int

const (
	phaseIdle trackPhase = iota
	phasePrompt          // After OSC 133;A
	phaseInput           // After OSC 133;B
	phaseRunning         // After OSC 133;C
)

// CommandBlock captures the metadata, exit status, timing, and clean ANSI-stripped output of one executed terminal command.
type CommandBlock struct {
	ID          uint64
	Command     string
	WorkingDir  string
	StartedAt   time.Time
	FinishedAt  time.Time
	Duration    time.Duration
	ExitCode    int
	HasExitCode bool
	Output      string
	LineCount   int
	Truncated   bool
	Fallback    bool
}

// Tracker observes terminal TX/RX byte streams without modifying rendered VT output,
// assembling structured CommandBlock records from OSC 7 and OSC 133 (A/B/C/D) sequences.
type Tracker struct {
	mu              sync.Mutex
	maxBlocks       int
	maxOutputBytes  int
	seq             atomic.Uint64
	phase           trackPhase
	cwd             string
	pendingTXLine   bytes.Buffer
	lastSubmittedTX string

	echoInputBuf bytes.Buffer
	curCmd       string
	curStart     time.Time
	curOutRaw    bytes.Buffer
	curTruncated bool

	seenOSC133     bool
	altScreen      bool
	inBracketPaste bool
	fbActive       bool
	fbCmd          string
	fbStart        time.Time
	fbOutRaw       bytes.Buffer
	fbTruncated    bool

	// Streaming escape parser carry buffer across chunk boundaries
	escState int // 0=normal, 1=saw ESC, 2=in OSC, 3=in OSC saw ESC, 4=in CSI
	oscBuf   bytes.Buffer
	csiBuf   bytes.Buffer

	blocks     []CommandBlock
	onComplete func(CommandBlock)
}

// NewTracker constructs a semantic command-block tracker retaining up to maxBlocks completed commands.
func NewTracker(maxBlocks int, onComplete func(CommandBlock)) *Tracker {
	if maxBlocks <= 0 {
		maxBlocks = defaultMaxBlocks
	}
	return &Tracker{
		maxBlocks:      maxBlocks,
		maxOutputBytes: defaultMaxBlockOutput,
		onComplete:     onComplete,
	}
}

// SetOnComplete updates the callback fired whenever a command block completes (`OSC 133;D`).
func (t *Tracker) SetOnComplete(fn func(CommandBlock)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.onComplete = fn
	t.mu.Unlock()
}

// CurrentWorkingDir returns the most recent directory reported via `OSC 7` (`file://host/path`).
func (t *Tracker) CurrentWorkingDir() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cwd
}

// Blocks returns a chronological copy of all recorded CommandBlocks (oldest first).
func (t *Tracker) Blocks() []CommandBlock {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]CommandBlock, len(t.blocks))
	copy(out, t.blocks)
	return out
}

// BlocksNewestFirst returns recorded CommandBlocks ordered from most recent to oldest.
func (t *Tracker) BlocksNewestFirst() []CommandBlock {
	asc := t.Blocks()
	for i, j := 0, len(asc)-1; i < j; i, j = i+1, j-1 {
		asc[i], asc[j] = asc[j], asc[i]
	}
	return asc
}

// Latest returns the most recently completed CommandBlock.
func (t *Tracker) Latest() (CommandBlock, bool) {
	if t == nil {
		return CommandBlock{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.blocks) == 0 {
		return CommandBlock{}, false
	}
	return t.blocks[len(t.blocks)-1], true
}

// Clear removes all stored CommandBlocks.
func (t *Tracker) Clear() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.blocks = nil
	t.mu.Unlock()
}

// FeedTX observes user keyboard/paste bytes sent to the PTY so commands remain accurately attributed
// even on shells whose `OSC 133;C` hook does not attach a `cmdline=` parameter.
// HasOSC133 reports whether the remote shell has emitted native OSC 133 integration markers.
func (t *Tracker) HasOSC133() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.seenOSC133
}

func (t *Tracker) finalizeFallbackLocked() (CommandBlock, bool) {
	now := time.Now()
	start := t.fbStart
	if start.IsZero() {
		start = now
	}
	raw := normalizeTerminalText(StripANSI(t.fbOutRaw.String()))
	cmdText := strings.TrimSpace(t.fbCmd)
	t.fbActive = false
	t.fbCmd = ""
	t.fbOutRaw.Reset()
	if cmdText == "" && raw == "" {
		return CommandBlock{}, false
	}
	if cmdText != "" && strings.HasPrefix(raw, cmdText+"\n") {
		raw = strings.TrimPrefix(raw, cmdText+"\n")
	} else if cmdText != "" && raw == cmdText {
		raw = ""
	}
	lines := 0
	if raw != "" {
		lines = strings.Count(raw, "\n") + 1
	}
	blk := CommandBlock{
		ID:          t.seq.Add(1),
		Command:     cmdText,
		WorkingDir:  t.cwd,
		StartedAt:   start,
		FinishedAt:  now,
		Duration:    max(now.Sub(start), time.Duration(0)),
		HasExitCode: false,
		Output:      raw,
		LineCount:   lines,
		Truncated:   t.fbTruncated,
		Fallback:    true,
	}
	t.blocks = append(t.blocks, blk)
	if len(t.blocks) > t.maxBlocks {
		excess := len(t.blocks) - t.maxBlocks
		t.blocks = append([]CommandBlock(nil), t.blocks[excess:]...)
	}
	return blk, true
}

// FlushFallback finalizes any pending Enter-captured fallback command so UI inspection & copy see the latest output.
func (t *Tracker) FlushFallback() (CommandBlock, bool) {
	if t == nil {
		return CommandBlock{}, false
	}
	t.mu.Lock()
	if t.seenOSC133 || !t.fbActive {
		t.mu.Unlock()
		return CommandBlock{}, false
	}
	blk, ok := t.finalizeFallbackLocked()
	cb := t.onComplete
	t.mu.Unlock()
	if ok && cb != nil {
		cb(blk)
	}
	return blk, ok
}

func (t *Tracker) FeedTX(p []byte) {
	if t == nil || len(p) == 0 {
		return
	}
	var fbCompleted []CommandBlock
	t.mu.Lock()
	if t.altScreen {
		// Never record keystrokes or multi-line pastes inside full-screen TUIs (vim, nvim, htop, less).
		t.pendingTXLine.Reset()
		t.inBracketPaste = false
		t.mu.Unlock()
		return
	}
	cb := t.onComplete

	inEsc := false
	var escSeq [16]byte
	escLen := 0
	for _, b := range p {
		if inEsc {
			if escLen < len(escSeq) {
				escSeq[escLen] = b
				escLen++
			}
			if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '~' {
				seqStr := string(escSeq[:escLen])
				if seqStr == "[200~" {
					t.inBracketPaste = true
				} else if seqStr == "[201~" {
					t.inBracketPaste = false
				}
				inEsc = false
				escLen = 0
			}
			continue
		}
		switch b {
		case 0x1b:
			inEsc = true
			escLen = 0
		case '\r', '\n':
			if t.inBracketPaste {
				if t.pendingTXLine.Len() < 4096 {
					_ = t.pendingTXLine.WriteByte(' ')
				}
				continue
			}
			line := strings.TrimSpace(t.pendingTXLine.String())
			if line != "" {
				t.lastSubmittedTX = line
				if !t.seenOSC133 {
					if t.fbActive {
						if blk, ok := t.finalizeFallbackLocked(); ok {
							fbCompleted = append(fbCompleted, blk)
						}
					}
					t.fbActive = true
					t.fbCmd = line
					t.fbStart = time.Now()
					t.fbOutRaw.Reset()
					t.fbTruncated = false
				}
			}
			t.pendingTXLine.Reset()
		case 0x7f, '\b':
			if t.pendingTXLine.Len() > 0 {
				raw := t.pendingTXLine.Bytes()
				_, sz := utf8.DecodeLastRune(raw)
				if sz <= 0 {
					sz = 1
				}
				t.pendingTXLine.Truncate(len(raw) - sz)
			}
		case 0x03, 0x15: // Ctrl+C or Ctrl+U clears line buffer
			t.pendingTXLine.Reset()
			t.inBracketPaste = false
		default:
			if b >= 0x20 && t.pendingTXLine.Len() < 4096 {
				_ = t.pendingTXLine.WriteByte(b)
			}
		}
	}
	t.mu.Unlock()
	if cb != nil {
		for _, blk := range fbCompleted {
			cb(blk)
		}
	}
}

// FeedRX scans incoming PTY output bytes for `OSC 7` and `OSC 133` sequences while collecting per-block output.
func (t *Tracker) FeedRX(p []byte) {
	if t == nil || len(p) == 0 {
		return
	}
	var completed []CommandBlock
	var cb func(CommandBlock)

	t.mu.Lock()
	cb = t.onComplete
	for _, b := range p {
		switch t.escState {
		case 0:
			if b == 0x1b {
				t.escState = 1
				continue
			}
			t.appendContentByteLocked(b)
		case 1: // Saw ESC
			if b == ']' {
				t.escState = 2
				t.oscBuf.Reset()
				continue
			}
			if b == '[' {
				t.escState = 4
				t.csiBuf.Reset()
				t.appendContentByteLocked(0x1b)
				t.appendContentByteLocked(b)
				continue
			}
			if b == 'c' {
				t.altScreen = false
			}
			t.escState = 0
			t.appendContentByteLocked(0x1b)
			t.appendContentByteLocked(b)
		case 4: // Inside CSI sequence: track Alternate Screen (?1049/?1047/?47 h/l)
			t.appendContentByteLocked(b)
			if t.csiBuf.Len() < 64 {
				_ = t.csiBuf.WriteByte(b)
			}
			if b >= 0x40 && b <= 0x7e {
				t.inspectCSIModeLocked(t.csiBuf.String())
				t.csiBuf.Reset()
				t.escState = 0
			}
		case 2: // Inside OSC payload
			if b == 0x07 { // BEL terminator
				t.escState = 0
				if blk, ok := t.handleOSCPayloadLocked(t.oscBuf.String()); ok {
					completed = append(completed, blk)
				}
				t.oscBuf.Reset()
				continue
			}
			if b == 0x1b {
				t.escState = 3
				continue
			}
			if t.oscBuf.Len() < 8192 {
				_ = t.oscBuf.WriteByte(b)
			}
		case 3: // Inside OSC, saw ESC (expecting '\' for ST terminator)
			if b == '\\' {
				t.escState = 0
				if blk, ok := t.handleOSCPayloadLocked(t.oscBuf.String()); ok {
					completed = append(completed, blk)
				}
				t.oscBuf.Reset()
				continue
			}
			t.escState = 2
			if t.oscBuf.Len() < 8190 {
				_ = t.oscBuf.WriteByte(0x1b)
				_ = t.oscBuf.WriteByte(b)
			}
		}
	}
	t.mu.Unlock()

	if cb != nil {
		for _, blk := range completed {
			cb(blk)
		}
	}
}

func (t *Tracker) inspectCSIModeLocked(seq string) {
	if len(seq) < 2 {
		return
	}
	final := seq[len(seq)-1]
	if (final == 'h' || final == 'l') && seq[0] == '?' {
		enter := final == 'h'
		for _, tok := range strings.Split(seq[1:len(seq)-1], ";") {
			if tok == "1049" || tok == "1047" || tok == "47" {
				t.altScreen = enter
				if enter {
					// Drop full-screen TUI launch command fallback output buffer cleanly
					t.fbActive = false
					t.fbCmd = ""
					t.fbOutRaw.Reset()
				}
			}
		}
	}
}

func (t *Tracker) appendContentByteLocked(b byte) {
	if t.altScreen {
		return
	}
	switch t.phase {
	case phaseInput:
		if t.echoInputBuf.Len() < 4096 {
			_ = t.echoInputBuf.WriteByte(b)
		}
	case phaseRunning:
		if t.curOutRaw.Len() < t.maxOutputBytes {
			_ = t.curOutRaw.WriteByte(b)
		} else {
			t.curTruncated = true
		}
	default:
		if !t.seenOSC133 && t.fbActive {
			if t.fbOutRaw.Len() < t.maxOutputBytes {
				_ = t.fbOutRaw.WriteByte(b)
			} else {
				t.fbTruncated = true
			}
		}
	}
}

func (t *Tracker) handleOSCPayloadLocked(payload string) (CommandBlock, bool) {
	if strings.HasPrefix(payload, "7;") {
		rawURI := strings.TrimSpace(strings.TrimPrefix(payload, "7;"))
		if strings.HasPrefix(rawURI, "file://") {
			if u, err := url.Parse(rawURI); err == nil && u.Path != "" {
				if decoded, dErr := url.PathUnescape(u.Path); dErr == nil {
					t.cwd = decoded
				} else {
					t.cwd = u.Path
				}
			}
		} else if strings.HasPrefix(rawURI, "/") {
			t.cwd = rawURI
		}
		return CommandBlock{}, false
	}

	if strings.HasPrefix(payload, "133;") {
		t.seenOSC133 = true
		t.fbActive = false
		t.fbCmd = ""
		t.fbOutRaw.Reset()
	}
	if !strings.HasPrefix(payload, "133;") {
		return CommandBlock{}, false
	}
	rest := strings.TrimPrefix(payload, "133;")
	if rest == "" {
		return CommandBlock{}, false
	}
	parts := strings.Split(rest, ";")
	marker := parts[0]

	switch marker {
	case "A": // Prompt start
		var finished CommandBlock
		var hasFinished bool
		if t.phase == phaseRunning {
			finished, hasFinished = t.finalizeRunningBlockLocked(0, false)
		}
		t.phase = phasePrompt
		t.echoInputBuf.Reset()
		return finished, hasFinished

	case "B": // Command input start
		t.phase = phaseInput
		t.echoInputBuf.Reset()
		return CommandBlock{}, false

	case "C": // Command execution / output start
		explicitCmd := extractOSCCmdlineParam(parts[1:])
		if explicitCmd == "" {
			explicitCmd = cleanCommandText(StripANSI(t.echoInputBuf.String()))
		}
		if explicitCmd == "" {
			explicitCmd = strings.TrimSpace(t.lastSubmittedTX)
		}
		t.lastSubmittedTX = ""
		t.echoInputBuf.Reset()
		t.curCmd = explicitCmd
		t.curStart = time.Now()
		t.curOutRaw.Reset()
		t.curTruncated = false
		t.phase = phaseRunning
		return CommandBlock{}, false

	case "D": // Command execution finished
		exitCode := 0
		hasExit := false
		if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
			if ec, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
				exitCode = ec
				hasExit = true
			}
		}
		if t.phase == phaseRunning {
			blk, ok := t.finalizeRunningBlockLocked(exitCode, hasExit)
			t.phase = phaseIdle
			return blk, ok
		}
		t.phase = phaseIdle
	}
	return CommandBlock{}, false
}

func (t *Tracker) finalizeRunningBlockLocked(exitCode int, hasExit bool) (CommandBlock, bool) {
	now := time.Now()
	start := t.curStart
	if start.IsZero() {
		start = now
	}
	cleanOut := normalizeTerminalText(StripANSI(t.curOutRaw.String()))
	cmdText := strings.TrimSpace(t.curCmd)
	t.curCmd = ""
	t.curOutRaw.Reset()

	// Ignore empty Enter presses at an idle prompt when both command and output are empty
	if cmdText == "" && cleanOut == "" {
		return CommandBlock{}, false
	}
	if cmdText == "" {
		cmdText = "(interactive command)"
	}

	lines := 0
	if cleanOut != "" {
		lines = strings.Count(cleanOut, "\n") + 1
	}
	blk := CommandBlock{
		ID:          t.seq.Add(1),
		Command:     cmdText,
		WorkingDir:  t.cwd,
		StartedAt:   start,
		FinishedAt:  now,
		Duration:    max(now.Sub(start), time.Duration(0)),
		ExitCode:    exitCode,
		HasExitCode: hasExit,
		Output:      cleanOut,
		LineCount:   lines,
		Truncated:   t.curTruncated,
	}

	t.blocks = append(t.blocks, blk)
	if len(t.blocks) > t.maxBlocks {
		excess := len(t.blocks) - t.maxBlocks
		t.blocks = append([]CommandBlock(nil), t.blocks[excess:]...)
	}
	return blk, true
}

func extractOSCCmdlineParam(params []string) string {
	for _, p := range params {
		if strings.HasPrefix(p, "cmdline_url=") {
			raw := strings.TrimPrefix(p, "cmdline_url=")
			if dec, err := url.PathUnescape(raw); err == nil {
				return strings.TrimSpace(dec)
			}
			return strings.TrimSpace(raw)
		}
		if strings.HasPrefix(p, "cmdline=") {
			return strings.TrimSpace(strings.TrimPrefix(p, "cmdline="))
		}
	}
	return ""
}

func cleanCommandText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func normalizeTerminalText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "")
	return strings.TrimRight(s, "\n")
}

// StripANSI removes CSI, OSC, and single-character ANSI escape sequences from terminal text
// so copied command output is clean plain UTF-8 ready for pasting into editors or tickets.
func StripANSI(input string) string {
	if input == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(input))

	const (
		stNormal = iota
		stESC
		stCSI
		stOSC
		stOSCESC
	)
	state := stNormal

	for i := 0; i < len(input); i++ {
		c := input[i]
		switch state {
		case stNormal:
			if c == 0x1b {
				state = stESC
			} else if c == '\b' {
				// Apply destructive backspace if preceded by a non-newline byte
				cur := out.String()
				if len(cur) > 0 && cur[len(cur)-1] != '\n' {
					_, sz := utf8.DecodeLastRuneInString(cur)
					out.Reset()
					out.WriteString(cur[:len(cur)-sz])
				}
			} else if c >= 0x20 || c == '\n' || c == '\r' || c == '\t' {
				out.WriteByte(c)
			}
		case stESC:
			switch c {
			case '[':
				state = stCSI
			case ']':
				state = stOSC
			default:
				state = stNormal
			}
		case stCSI:
			if c >= 0x40 && c <= 0x7e {
				state = stNormal
			}
		case stOSC:
			if c == 0x07 {
				state = stNormal
			} else if c == 0x1b {
				state = stOSCESC
			}
		case stOSCESC:
			if c == '\\' {
				state = stNormal
			} else {
				state = stOSC
			}
		}
	}
	return out.String()
}
