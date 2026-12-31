package workbench

import (
	"fmt"
	"image"
	"image/color"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	mygotransfer "github.com/scriptk1d/nothing/desktop"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/remotedesk"
)

type phase78RecordingInjector struct {
	mu       sync.Mutex
	clipKind string // "files" or "text"
	clipText string
	clipPath []string
	keys     []mydesk.KeyEvent
	buttons  []uint8
}

func (r *phase78RecordingInjector) MoveAndButton(_, _ int, buttonMask uint8) error {
	r.mu.Lock()
	r.buttons = append(r.buttons, buttonMask)
	r.mu.Unlock()
	return nil
}

func (r *phase78RecordingInjector) Key(keysym uint32, scancode uint16, down bool) error {
	r.mu.Lock()
	r.keys = append(r.keys, mydesk.KeyEvent{Keysym: keysym, Scancode: scancode, Down: down})
	r.mu.Unlock()
	return nil
}

func (r *phase78RecordingInjector) SpecialCombo(_ string) error { return nil }

func (r *phase78RecordingInjector) SetClipboard(text string) error {
	r.mu.Lock()
	r.clipKind = "text"
	r.clipText = text
	r.mu.Unlock()
	return nil
}

func (r *phase78RecordingInjector) GetClipboard() (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clipText, nil
}

func (r *phase78RecordingInjector) Close() error { return nil }

func (r *phase78RecordingInjector) setFiles(paths []string) error {
	r.mu.Lock()
	r.clipKind = "files"
	r.clipPath = append([]string(nil), paths...)
	r.mu.Unlock()
	return nil
}

func (r *phase78RecordingInjector) snapshot() (kind, txt string, files []string, keys []mydesk.KeyEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clipKind, r.clipText, append([]string(nil), r.clipPath...), append([]mydesk.KeyEvent(nil), r.keys...)
}

func TestPhase78MyDeskCanvasFileDropNotClobberedByStaleClipboardAndPaste(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer tt.Close()
	app.SetLanguage("zh-CN")

	srcDir := t.TempDir()
	hostStageDir := t.TempDir()

	rec := &phase78RecordingInjector{}
	host := mydesk.NewHostServer()
	listenAddr, err := host.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "780-111-222",
		AccessPassword:      "DropPaste#78",
		AllowInput:          true,
		AllowFiles:          true,
		AllowShell:          true,
		RequireApproval:     false,
		DisableUDP:          true,
		DisableLANDiscovery: true,
		DiscoveryPort:       -1,
		SharedRootDir:       hostStageDir,
		CustomInput:         rec,
		CustomCapturer: func() (*image.RGBA, []byte, int, int, error) {
			img := image.NewRGBA(image.Rect(0, 0, 320, 200))
			img.SetRGBA(10, 10, color.RGBA{R: 40, G: 110, B: 190, A: 255})
			return img, nil, 320, 200, nil
		},
		CustomFileClipboardSetter: rec.setFiles,
	})
	if err != nil {
		t.Fatalf("host.Start: %v", err)
	}
	defer host.Stop()

	uri := fmt.Sprintf("mydesk://:DropPaste%%2378@%s", listenAddr)
	app.OpenProtocolSessionAsync("MyDesk Drop Test", uri, FamilyBadgeHex(FamilyDesktop), ViewModeDesktop, nil, nil)

	var deskTab *TabSession
	var mdSess *mydesk.ClientSession
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		if cur := app.ActiveTab(); cur != nil {
			if s, ok := cur.Session().(*mydesk.ClientSession); ok && s != nil && s.AllowFiles() {
				deskTab = cur
				mdSess = s
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if deskTab == nil || mdSess == nil {
		t.Fatal("timed out waiting for connected MyDesk desktop tab")
	}

	var canvasRect ui.Rect
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(30 * time.Millisecond)
		if r, ok := tt.Find("Remote Desktop Canvas"); ok && r.W > 80 && r.H > 60 {
			canvasRect = r
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if canvasRect.W <= 0 {
		t.Fatal("Remote Desktop Canvas not found")
	}
	center := ui.Point{X: canvasRect.X + canvasRect.W*0.5, Y: canvasRect.Y + canvasRect.H*0.5}

	// =========================================================================
	// 1. Pre-load stale plain text in Viewer's local clipboard, then DRAG file onto canvas!
	//    Clicking the canvas MUST NOT clobber the Host's file clipboard with stale text!
	// =========================================================================
	app.uiCtx.Clipboard().SetText("echo stale_terminal_command_from_earlier")

	droppedB := filepath.Join(srcDir, "dragged_to_screen.bin")
	if err := os.WriteFile(droppedB, []byte("DRAGGED-SCREEN-PAYLOAD-78"), 0o644); err != nil {
		t.Fatal(err)
	}

	if !tt.DropFiles(center, droppedB) {
		t.Fatal("expected Remote Desktop Canvas OnFileDrop to accept dragged_to_screen.bin")
	}

	// Wait for E2EE file staging on Host
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		kind, _, files, _ := rec.snapshot()
		if kind == "files" && len(files) == 1 && filepath.Base(files[0]) == "dragged_to_screen.bin" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	kind, _, files, _ := rec.snapshot()
	if kind != "files" || len(files) != 1 {
		t.Fatalf("expected Host clipboard to hold dragged_to_screen.bin, got kind=%q files=%v", kind, files)
	}
	if gotBytes, rErr := os.ReadFile(files[0]); rErr != nil || string(gotBytes) != "DRAGGED-SCREEN-PAYLOAD-78" {
		t.Fatalf("staged file content mismatch: %q (err=%v)", string(gotBytes), rErr)
	}

	// Now simulate user clicking on the remote desktop canvas (left-click / right-click) to paste!
	// Even if a stubborn OS clipboard still returned stale text or an ignored pre-drop file signature,
	// clicking the canvas must NOT overwrite the Host's staged file clipboard!
	tt.ClickAt(center)
	tt.Advance(40 * time.Millisecond)
	time.Sleep(40 * time.Millisecond)

	kindAfterClick, txtAfterClick, filesAfterClick, _ := rec.snapshot()
	if kindAfterClick != "files" || len(filesAfterClick) != 1 || filepath.Base(filesAfterClick[0]) != "dragged_to_screen.bin" {
		t.Fatalf("REGRESSION: clicking canvas clobbered dragged file on Host clipboard! kind=%q txt=%q files=%v",
			kindAfterClick, txtAfterClick, filesAfterClick)
	}

	// =========================================================================
	// 2. Also simulate an OS environment where dragging did NOT replace an older fileA in local clipboard:
	//    Verify `IgnoredPreDropFilesSig` prevents old fileA from overwriting newly dragged fileC!
	// =========================================================================
	oldFileA := filepath.Join(srcDir, "terminal_old_A.txt")
	droppedC := filepath.Join(srcDir, "dragged_new_C.txt")
	_ = os.WriteFile(oldFileA, []byte("OLD-A"), 0o644)
	_ = os.WriteFile(droppedC, []byte("NEW-DROPPED-C"), 0o644)

	fdA, _ := mygotransfer.FileData(oldFileA)
	app.uiCtx.Clipboard().SetData(fdA)

	if !tt.DropFiles(center, droppedC) {
		t.Fatal("expected Remote Desktop Canvas OnFileDrop to accept dragged_new_C.txt")
	}
	// Force-restore oldFileA into uiCtx.Clipboard() to mimic an OS where WriteFiles couldn't overwrite the external drag source
	app.uiCtx.Clipboard().SetData(fdA)

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		k, _, fs, _ := rec.snapshot()
		if k == "files" && len(fs) == 1 && filepath.Base(fs[0]) == "dragged_new_C.txt" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Click canvas -> must NOT revert Host clipboard back to terminal_old_A.txt!
	tt.ClickAt(center)
	tt.Advance(40 * time.Millisecond)
	time.Sleep(40 * time.Millisecond)

	kC, _, fsC, _ := rec.snapshot()
	if kC != "files" || len(fsC) != 1 || filepath.Base(fsC[0]) != "dragged_new_C.txt" {
		t.Fatalf("REGRESSION: old pre-drop clipboard file overwrote newly dragged file! kind=%q files=%v", kC, fsC)
	}

	// Press macOS Cmd+V on canvas -> when RemoteOS != "darwin", must translate Cmd+V into Control_L + 'v'!
	if mdSess.RemoteOSName() != "darwin" {
		tt.Key(ui.Cmd, ui.KeyV)
		deadline = time.Now().Add(2 * time.Second)
		sawCtrlV := false
		for time.Now().Before(deadline) {
			tt.Advance(25 * time.Millisecond)
			_, _, _, ks := rec.snapshot()
			hasCtrlDown := false
			for _, ev := range ks {
				if ev.Keysym == remotedesk.KeysymControlL && ev.Down {
					hasCtrlDown = true
				}
				if hasCtrlDown && ev.Keysym == 'v' && ev.Down {
					sawCtrlV = true
					break
				}
			}
			if sawCtrlV {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !sawCtrlV {
			t.Fatal("expected Cmd+V on Remote Desktop Canvas to inject Ctrl+V on non-darwin Host")
		}
	}

	// =========================================================================
	// 3. Linux Nautilus / Thunar `copy\nfile:///...` URI text in clipboard must sync as FILE (not plain text!)
	// =========================================================================
	uriCopiedD := filepath.Join(srcDir, "nautilus_copied_D.txt")
	_ = os.WriteFile(uriCopiedD, []byte("NAUTILUS-URI-FILE-D"), 0o644)
	fileURI := (&url.URL{Scheme: "file", Path: filepath.ToSlash(uriCopiedD)}).String()
	app.uiCtx.Clipboard().SetText("copy\n" + fileURI)

	tt.ClickAt(center)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(25 * time.Millisecond)
		k, _, fs, _ := rec.snapshot()
		if k == "files" && len(fs) == 1 && filepath.Base(fs[0]) == "nautilus_copied_D.txt" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	kD, txtD, fsD, _ := rec.snapshot()
	if kD != "files" || len(fsD) != 1 || filepath.Base(fsD[0]) != "nautilus_copied_D.txt" {
		t.Fatalf("expected file:// URI clipboard to sync as Host file clipboard, got kind=%q txt=%q files=%v", kD, txtD, fsD)
	}
}
