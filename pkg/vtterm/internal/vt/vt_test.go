/**
 * @file vt_test.go
 * @brief Conformance and race tests for the 100% pure-Go VT state machine (zero external shared libraries).
 * @ingroup vtterm
 */
package vt

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"runtime"
	"strings"
	"testing"
)

func rowText(r *RenderState) []string {
	var rows []string
	r.Rows()
	for r.NextRow() {
		var b strings.Builder
		for _, c := range r.RowCells() {
			if c.Codepoint == 0 {
				b.WriteByte(' ')
			} else if c.Wide != SpacerTail && c.Wide != SpacerHead {
				b.WriteRune(c.Codepoint)
			}
		}
		rows = append(rows, strings.TrimRight(b.String(), " "))
	}
	return rows
}

func TestPureGoTerminalCore(t *testing.T) {
	var replies []string
	var titled bool
	term, err := NewTerminal(20, 5, Effects{
		WritePTY:     func(p []byte) { replies = append(replies, string(p)) },
		TitleChanged: func() { titled = true },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer term.Free()

	term.Write([]byte("Hello, \x1b[1;32mworld\x1b[0m!\r\nsecond line\x1b]2;the title\x07\x1b[6n"))
	if want := "\x1b[2;12R"; strings.Join(replies, "") != want {
		t.Fatalf("replies = %q, want %q", replies, want)
	}
	if !titled || term.Title() != "the title" {
		t.Fatalf("title = %q (changed %v)", term.Title(), titled)
	}

	r, err := NewRenderState()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Free()
	if err := r.Update(term); err != nil {
		t.Fatal(err)
	}
	if cols, rows := r.Size(); cols != 20 || rows != 5 {
		t.Fatalf("size = %dx%d", cols, rows)
	}
	if got := rowText(r); got[0] != "Hello, world!" || got[1] != "second line" {
		t.Fatalf("rows = %q", got)
	}
	r.Rows()
	r.NextRow()
	cells := r.RowCells()
	if cells[7].Style == 0 {
		t.Fatal("expected non-default style on 'w'")
	}
	st := r.CellStyle(7)
	if !st.Bold || st.FG != (Color{Kind: 1, Index: 2}) {
		t.Fatalf("style of w = %+v", st)
	}
	if got := term.Text(); got != "Hello, world!\nsecond line" {
		t.Fatalf("text = %q", got)
	}
	if c := r.Cursor(); !c.InView || c.X != 11 || c.Y != 1 {
		t.Fatalf("cursor = %+v", c)
	}
}

func TestWideAndGraphemesSplitUTF8(t *testing.T) {
	term, _ := NewTerminal(10, 2, Effects{})
	defer term.Free()

	// Feed split UTF-8 bytes one by one to verify streaming UTF-8 decoder + emoji Fitzpatrick cluster
	payload := []byte("\x1b[?2027h世\xf0\x9f\x91\x8d\xf0\x9f\x8f\xbd")
	for _, b := range payload {
		term.Write([]byte{b})
	}
	r, _ := NewRenderState()
	defer r.Free()
	_ = r.Update(term)
	r.Rows()
	r.NextRow()
	cells := r.RowCells()
	if cells[0].Codepoint != '世' || cells[0].Wide != WideChar || cells[1].Wide != SpacerTail {
		t.Fatalf("cells = %+v", cells[:2])
	}
	if !cells[2].Grapheme {
		t.Fatalf("expected cell 2 Grapheme=true, got %+v", cells[2])
	}
	if got := string(r.CellGraphemes(2, nil)); got != "\xf0\x9f\x91\x8d\xf0\x9f\x8f\xbd" {
		t.Fatalf("graphemes = %q", got)
	}
}

func TestRowPromptOSC133(t *testing.T) {
	term, _ := NewTerminal(10, 5, Effects{})
	defer term.Free()
	term.Write([]byte("out\r\n\x1b]133;A\a$ \x1b]133;B\aecho hello world"))
	want := []struct {
		prompt RowPrompt
		wrap   bool
	}{{NoPrompt, false}, {PromptStart, true}, {PromptContinuation, false}, {NoPrompt, false}}
	r, _ := NewRenderState()
	defer r.Free()
	_ = r.Update(term)
	r.Rows()
	for y, w := range want {
		r.NextRow()
		if p, wrap := term.Row(y); p != w.prompt || wrap != w.wrap {
			t.Errorf("row %d is %d, wrapping %v; want %d, %v", y, p, wrap, w.prompt, w.wrap)
		}
		if p := r.RowPrompt(); p != w.prompt {
			t.Errorf("render state row %d is %d, want %d", y, p, w.prompt)
		}
	}
	if p, _ := term.Row(99); p != NoPrompt {
		t.Errorf("row 99 is %d", p)
	}
}

func TestKeyMouseFocusAndPasteEncoders(t *testing.T) {
	term, _ := NewTerminal(80, 24, Effects{})
	defer term.Free()
	k, err := NewKeyEncoder()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Free()
	k.Sync(term, false)
	for _, c := range []struct {
		ev   KeyEvent
		want string
	}{
		{KeyEvent{Action: KeyPress, Key: KeyEnter}, "\r"},
		{KeyEvent{Action: KeyPress, Key: KeyC, Mods: ModCtrl, Unshifted: 'c'}, "\x03"},
		{KeyEvent{Action: KeyPress, Key: KeyArrowUp}, "\x1b[A"},
		{KeyEvent{Action: KeyPress, Key: KeyA, Text: "a", Unshifted: 'a'}, "a"},
		{KeyEvent{Action: KeyPress, Key: KeyA, Mods: ModShift, Consumed: ModShift, Text: "A", Unshifted: 'a'}, "A"},
		{KeyEvent{Action: KeyRelease, Key: KeyA, Unshifted: 'a'}, ""},
		{KeyEvent{Action: KeyPress, Key: KeyEscape}, "\x1b"},
		{KeyEvent{Action: KeyPress, Key: KeyF1}, "\x1bOP"},
	} {
		if got := string(k.Encode(c.ev)); got != c.want {
			t.Errorf("Encode(%+v) = %q, want %q", c.ev, got, c.want)
		}
	}

	term.Write([]byte("\x1b[?1h"))
	k.Sync(term, false)
	if got := string(k.Encode(KeyEvent{Action: KeyPress, Key: KeyArrowUp})); got != "\x1bOA" {
		t.Errorf("up in application cursor key mode = %q", got)
	}

	m, err := NewMouseEncoder()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Free()
	m.Sync(term, 800, 480, 10, 20, 0, 0, false)
	if got := m.Encode(MousePress, ButtonLeft, 0, 5, 5); got != nil {
		t.Errorf("press without tracking = %q", got)
	}
	term.Write([]byte("\x1b[?1000h\x1b[?1006h"))
	m.Sync(term, 800, 480, 10, 20, 0, 0, false)
	if got := string(m.Encode(MousePress, ButtonLeft, 0, 25, 45)); got != "\x1b[<0;3;3M" {
		t.Errorf("press = %q", got)
	}
	if got := string(m.Encode(MouseRelease, ButtonLeft, 0, 25, 45)); got != "\x1b[<0;3;3m" {
		t.Errorf("release = %q", got)
	}

	if got := string(EncodeFocus(true)); got != "\x1b[I" {
		t.Errorf("focus = %q", got)
	}
	if got := string(EncodePaste("a\nb", false)); got != "a\rb" {
		t.Errorf("paste = %q", got)
	}
	if got := string(EncodePaste("a\nb", true)); got != "\x1b[200~a\nb\x1b[201~" {
		t.Errorf("bracketed paste = %q", got)
	}
	if PasteIsSafe("echo bad\n") || !PasteIsSafe("ls") {
		t.Error("PasteIsSafe failed")
	}
}

func TestSelectionScrollbackAndSearch(t *testing.T) {
	term, _ := NewTerminal(20, 3, Effects{})
	defer term.Free()
	term.Write([]byte("hello world\r\nsecond"))
	g, err := NewGesture(500e6, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Free(term)
	geo := Geometry{Columns: 20, CellWidth: 10, Height: 60}
	a, _ := term.CellAt(0, 0)
	g.Press(term, a, 2, 5, 1)
	b, _ := term.CellAt(4, 0)
	s, ok := g.Drag(term, b, 46, 5, geo, false)
	if !ok {
		t.Fatal("no selection")
	}
	term.SetSelection(&s)
	g.Release(term, &b)
	if text, ok := term.SelectionText(); !ok || text != "hello" {
		t.Errorf("selection = %q, %v", text, ok)
	}

	// Double-click selects word
	c, _ := term.CellAt(7, 0)
	g.Press(term, c, 72, 5, 600e6)
	g.Release(term, &c)
	s, ok = g.Press(term, c, 72, 5, 700e6)
	if !ok {
		t.Fatal("double click selected nothing")
	}
	term.SetSelection(&s)
	if text, _ := term.SelectionText(); text != "world" {
		t.Errorf("word = %q", text)
	}
	all, _ := term.SelectAll()
	term.SetSelection(&all)
	if text, _ := term.SelectionText(); text != "hello world\nsecond" {
		t.Errorf("all = %q", text)
	}
	term.SetSelection(nil)
	if _, ok := term.SelectionText(); ok {
		t.Error("selection remained after clearing")
	}

	// Scrollback + Search test
	term2, _ := NewTerminal(20, 3, Effects{})
	defer term2.Free()
	for i := range 10 {
		line := "line"
		if i%3 == 0 {
			line = "an Error here"
		}
		term2.Write([]byte(line + "\r\n"))
	}
	srch, err := NewSearch(term2)
	if err != nil {
		t.Fatal(err)
	}
	defer srch.Free()
	srch.SetText("error")
	if srch.Tick() == SearchFeedRequired {
		srch.Feed()
	}
	if srch.Total() != 4 {
		t.Fatalf("search total = %d, want 4", srch.Total())
	}
	if !srch.Select(false) {
		t.Fatal("Select(false) failed")
	}
	if idx, ok := srch.Selected(); !ok || idx != 0 {
		t.Fatalf("selected = %d, %v", idx, ok)
	}
	srch.Select(false)
	m, _ := srch.SelectedMatch()
	stRef, _ := m.Ends()
	row, ok := term2.ScreenRow(stRef)
	if idx, _ := srch.Selected(); idx != 1 || !term2.AtBottom() || !ok || row != 6 {
		t.Fatalf("selected %d at row %d (%v)", idx, row, ok)
	}
	term2.ScrollToRow(row)
	srch.Feed()
	if got := len(srch.ViewportMatches(nil)); got != 1 {
		t.Fatalf("viewport matches = %d, want 1", got)
	}
	srch.Select(true)
	srch.Select(true)
	if idx, _ := srch.Selected(); idx != 3 {
		t.Fatalf("selected after wrap = %d, want 3", idx)
	}
}

func TestKeyboardModesClipboardAndKittyPNG(t *testing.T) {
	term, _ := NewTerminal(20, 3, Effects{})
	defer term.Free()
	term.Write([]byte("\x1b]22;pointer\x1b\\"))
	if term.MouseShape() != 3 || term.ModifyOtherKeys() {
		t.Fatalf("after OSC 22: shape %d, modifyOtherKeys %v", term.MouseShape(), term.ModifyOtherKeys())
	}
	term.Write([]byte("text\x1b[>4;2m"))
	if !term.ModifyOtherKeys() {
		t.Fatal("expected modifyOtherKeys on after CSI > 4 ; 2 m")
	}
	term.Write([]byte("\x1b[>5u"))
	if f := term.KittyKeyboardFlags(); f != 5 {
		t.Fatalf("kitty flags = %d, want 5", f)
	}

	// Deferred OSC 52 clipboard read
	var out bytes.Buffer
	var deferred *DeferredClipboardRead
	termClip, _ := NewTerminal(80, 24, Effects{
		WritePTY: func(p []byte) { out.Write(p) },
		ClipboardRead: func(req ClipboardRead) (ClipboardReply, ClipboardAnswer) {
			deferred = &DeferredClipboardRead{}
			return ClipboardReply{Deferred: deferred}, ClipboardDeferred
		},
	})
	defer termClip.Free()
	termClip.Write([]byte("\x1b]52;c;?\x1b\\"))
	if out.Len() != 0 || deferred == nil {
		t.Fatalf("expected deferred read held back, out=%q", out.String())
	}
	termClip.AnswerClipboard(deferred, true, map[string][]byte{"text/plain": []byte("hello")}, nil)
	if got := out.String(); got != "\x1b]52;c;aGVsbG8=\x1b\\" {
		t.Fatalf("OSC 52 reply = %q", got)
	}

	// Kitty PNG limits & decoding
	termImg, _ := NewTerminal(20, 5, Effects{})
	defer termImg.Free()
	termImg.SetImageLimit(320 << 20)

	rect := image.Rect(0, 0, 3, 2)
	nrgba := image.NewNRGBA(rect)
	for y := range 2 {
		for x := range 3 {
			nrgba.SetNRGBA(x, y, color.NRGBA{uint8(40 * x), uint8(90 * y), 77, 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, nrgba); err != nil {
		t.Fatal(err)
	}
	sendPNG := func(id int, data []byte) {
		enc := base64.StdEncoding.EncodeToString(data)
		fmt.Fprintf(&pngBuf, "")
		var seq bytes.Buffer
		for i := 0; i == 0 || i < len(enc); i += 4096 {
			more := 0
			if i+4096 < len(enc) {
				more = 1
			}
			part := enc[i:min(i+4096, len(enc))]
			if i == 0 {
				fmt.Fprintf(&seq, "\x1b_Ga=t,f=100,i=%d,q=2,m=%d;%s\x1b\\", id, more, part)
			} else {
				fmt.Fprintf(&seq, "\x1b_Gm=%d;%s\x1b\\", more, part)
			}
		}
		termImg.Write(seq.Bytes())
	}
	sendPNG(1, pngBuf.Bytes())
	gotImg, ok := termImg.Image(1)
	if !ok {
		t.Fatal("expected image 1 decoded")
	}
	wantImg := image.NewNRGBA(rect)
	draw.Draw(wantImg, rect, nrgba, image.Point{}, draw.Src)
	if gotImg.Width != 3 || gotImg.Height != 2 || !bytes.Equal(gotImg.Pixels, wantImg.Pix) {
		t.Fatalf("unexpected decoded pixels")
	}

	// Malicious 20000x20000 PNG header rejected before pixel allocation
	var bomb bytes.Buffer
	bomb.WriteString("\x89PNG\r\n\x1a\n")
	writeChunk := func(typ string, data []byte) {
		_ = binary.Write(&bomb, binary.BigEndian, uint32(len(data)))
		bomb.WriteString(typ)
		bomb.Write(data)
		_ = binary.Write(&bomb, binary.BigEndian, crc32.ChecksumIEEE(append([]byte(typ), data...)))
	}
	ihdr := binary.BigEndian.AppendUint32(nil, 20000)
	ihdr = binary.BigEndian.AppendUint32(ihdr, 20000)
	writeChunk("IHDR", append(ihdr, 8, 0, 0, 0, 0))
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	_, _ = zw.Write(make([]byte, 64))
	_ = zw.Close()
	writeChunk("IDAT", zb.Bytes())
	writeChunk("IEND", nil)

	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	sendPNG(12, bomb.Bytes())
	runtime.ReadMemStats(&m1)
	if _, ok := termImg.Image(12); ok {
		t.Fatal("expected 20000x20000 PNG to be rejected")
	}
	if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc > 16<<20 {
		t.Fatalf("refusing oversized PNG allocated %d MiB", alloc>>20)
	}
}
