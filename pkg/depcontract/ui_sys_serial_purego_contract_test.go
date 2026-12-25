// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package depcontract

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
	s "github.com/egoist/mygo/style"
	"go.bug.st/serial"
)

func TestMyGoUIReactiveAndWidgetContract(t *testing.T) {
	count := ui.NewSignal(1)
	items := ui.NewSignalFunc([]string{"alpha", "beta"}, slices.Equal[[]string])
	doubled := ui.NewMemo(func() int {
		return count.Get() * 2
	})
	textSig := ui.NewSignal("initial")
	areaSig := ui.NewSignal("line1\nline2")
	selSig := ui.NewSignal("opt-a")
	openSig := ui.NewSignal(true)
	svg := ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="M4 12h16"/></svg>`))
	if svg == nil {
		t.Fatal("MustParseSVG returned nil")
	}

	effectRuns := 0
	var lastSeen int
	tt := ui.NewTester(func() {
		ui.Effect(func() {
			lastSeen = doubled.Get()
			effectRuns++
		})
		ui.Column().Style(s.Width(s.Fill), s.Height(s.Fill), s.Gap(6)).Children(func() {
			ui.Row().Style(s.Gap(4)).Children(func() {
				ui.Text(func() string {
					return fmt.Sprintf("val=%d items=%d", doubled.Get(), len(items.Get()))
				})
			})
			ui.TextInput(textSig).Style(s.Width(200))
			ui.TextArea(areaSig).Style(s.Width(200), s.Height(80))
			ui.SelectNamed(selSig, []string{"opt-a", "opt-b"}, func(v string) string {
				return "Label-" + v
			})
			ui.ScrollView().Style(s.Width(200), s.Height(60)).Children(func() {
				ui.Text("scrollable-content")
			})
			ui.DialogBase(openSig, func(backdrop, panel ui.Element) {
				backdrop.Style(s.Width(s.Fill), s.Height(s.Fill))
				panel.Style(s.Width(160), s.Height(80)).Children(func() {
					ui.Text("dialog-ok")
				})
			})
		})
	}, 800, 600)

	tt.Advance(20 * time.Millisecond)
	if lastSeen != 2 || effectRuns == 0 {
		t.Fatalf("expected initial memo/effect evaluation: lastSeen=%d runs=%d", lastSeen, effectRuns)
	}

	count.Set(5)
	items.Set([]string{"alpha", "beta", "gamma"})
	tt.Advance(20 * time.Millisecond)
	if got := doubled.Get(); got != 10 {
		t.Fatalf("expected Memo doubled=10, got %d", got)
	}
	if lastSeen != 10 {
		t.Fatalf("expected Effect to observe doubled=10, got %d", lastSeen)
	}
	if _, ok := tt.Find("val=10 items=3"); !ok {
		t.Fatal("expected updated reactive text 'val=10 items=3' in UI tree")
	}
	if _, ok := tt.Find("dialog-ok"); !ok {
		t.Fatal("expected DialogBase content 'dialog-ok' in UI tree")
	}
	openSig.Set(false)
	tt.Advance(20 * time.Millisecond)
}

func TestSerialConfigAndErrorContract(t *testing.T) {
	mode := &serial.Mode{
		BaudRate: 115200,
		DataBits: 8,
		Parity:   serial.NoParity,
		StopBits: serial.OneStopBit,
	}
	_, err := serial.Open("/dev/myterm-nonexistent-serial-port-contract", mode)
	if err == nil {
		t.Fatal("expected error opening non-existent serial device")
	}
}
