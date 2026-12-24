//go:build darwin

/**
 * @file input_darwin.go
 * @brief Zero-CGO macOS Quartz `CoreGraphics` (`osascript -l JavaScript` persistent JXA worker)
 *        and `pbcopy` / `pbpaste` input injector for `pkg/mydesk`.
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"myterm/pkg/remotedesk"
)

const macJXACoreGraphicsWorker = `
ObjC.import('CoreGraphics');
ObjC.import('Foundation');

var stdIn = $.NSFileHandle.fileHandleWithStandardInput;
var buf = '';
while (true) {
  var data = stdIn.availableData;
  if (!data || data.length === 0) break;
  var chunk = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding).js;
  buf += chunk;
  var idx;
  while ((idx = buf.indexOf('\n')) >= 0) {
    var line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (line === 'QUIT') $.exit(0);
    var p = line.split(' ');
    try {
      if (p[0] === 'M') {
        var pt = $.CGPointMake(parseFloat(p[1]), parseFloat(p[2]));
        var evType = parseInt(p[3], 10);
        var btn = parseInt(p[4], 10);
        var ev = $.CGEventCreateMouseEvent($(), evType, pt, btn);
        $.CGEventPost($.kCGHIDEventTap, ev);
      } else if (p[0] === 'K') {
        var kc = parseInt(p[1], 10);
        var down = p[2] === '1';
        var kev = $.CGEventCreateKeyboardEvent($(), kc, down);
        $.CGEventPost($.kCGHIDEventTap, kev);
      }
    } catch (e) {}
  }
}
`

type darwinInputInjector struct {
	mu          sync.Mutex
	cmd         *exec.Cmd
	stdin       io.WriteCloser
	prevButtons uint8
	lastX       int
	lastY       int
	clipCache   string
}

// NewOSInputInjector creates a zero-CGO macOS Quartz CoreGraphics input injector.
func NewOSInputInjector(_ string) InputInjector {
	return &darwinInputInjector{}
}

func (inj *darwinInputInjector) Close() error {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	inj.closeLocked()
	return nil
}

func (inj *darwinInputInjector) closeLocked() {
	if inj.stdin != nil {
		_, _ = io.WriteString(inj.stdin, "QUIT\n")
		_ = inj.stdin.Close()
		inj.stdin = nil
	}
	if inj.cmd != nil && inj.cmd.Process != nil {
		_ = inj.cmd.Process.Kill()
		_ = inj.cmd.Wait()
	}
	inj.cmd = nil
}

func (inj *darwinInputInjector) ensureWorkerLocked() error {
	if inj.cmd != nil && inj.stdin != nil {
		return nil
	}
	inj.closeLocked()
	p, err := exec.LookPath("osascript")
	if err != nil {
		return err
	}
	cmd := exec.Command(p, "-l", "JavaScript", "-e", macJXACoreGraphicsWorker)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	inj.cmd = cmd
	inj.stdin = in
	return nil
}

func (inj *darwinInputInjector) MoveAndButton(x, y int, buttonMask uint8) error {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	if err := inj.ensureWorkerLocked(); err != nil {
		return nil
	}
	// kCGEventMouseMoved=5, kCGEventLeftMouseDown=1, kCGEventLeftMouseUp=2, kCGEventRightMouseDown=3, kCGEventRightMouseUp=4, kCGEventLeftMouseDragged=6
	if x != inj.lastX || y != inj.lastY {
		evType := 5
		if (buttonMask & remotedesk.ButtonLeft) != 0 {
			evType = 6
		}
		_, _ = fmt.Fprintf(inj.stdin, "M %d %d %d 0\n", x, y, evType)
		inj.lastX, inj.lastY = x, y
	}
	if (buttonMask&remotedesk.ButtonLeft) != 0 && (inj.prevButtons&remotedesk.ButtonLeft) == 0 {
		_, _ = fmt.Fprintf(inj.stdin, "M %d %d 1 0\n", x, y)
	} else if (buttonMask&remotedesk.ButtonLeft) == 0 && (inj.prevButtons&remotedesk.ButtonLeft) != 0 {
		_, _ = fmt.Fprintf(inj.stdin, "M %d %d 2 0\n", x, y)
	}
	if (buttonMask&remotedesk.ButtonRight) != 0 && (inj.prevButtons&remotedesk.ButtonRight) == 0 {
		_, _ = fmt.Fprintf(inj.stdin, "M %d %d 3 1\n", x, y)
	} else if (buttonMask&remotedesk.ButtonRight) == 0 && (inj.prevButtons&remotedesk.ButtonRight) != 0 {
		_, _ = fmt.Fprintf(inj.stdin, "M %d %d 4 1\n", x, y)
	}
	inj.prevButtons = buttonMask & (remotedesk.ButtonLeft | remotedesk.ButtonMiddle | remotedesk.ButtonRight)
	return nil
}

func (inj *darwinInputInjector) Key(keysym uint32, _ uint16, down bool) error {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	kc, ok := KeysymToMacKeyCode(keysym)
	if !ok {
		return nil
	}
	if err := inj.ensureWorkerLocked(); err != nil {
		return nil
	}
	d := 0
	if down {
		d = 1
	}
	_, _ = fmt.Fprintf(inj.stdin, "K %d %d\n", kc, d)
	return nil
}

func (inj *darwinInputInjector) SpecialCombo(combo string) error {
	return expandSpecialCombo(inj, combo)
}

func (inj *darwinInputInjector) SetClipboard(text string) error {
	inj.mu.Lock()
	inj.clipCache = text
	inj.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if p, err := exec.LookPath("pbcopy"); err == nil {
		cmd := exec.CommandContext(ctx, p)
		cmd.Stdin = strings.NewReader(text)
		_ = cmd.Run()
	}
	return nil
}

func (inj *darwinInputInjector) GetClipboard() (string, error) {
	inj.mu.Lock()
	cached := inj.clipCache
	inj.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	if p, err := exec.LookPath("pbpaste"); err == nil {
		if out, err := exec.CommandContext(ctx, p).Output(); err == nil {
			return string(out), nil
		}
	}
	return cached, nil
}
