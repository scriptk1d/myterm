//go:build darwin

/**
 * @file input_darwin.go
 * @brief Zero-CGO macOS Quartz `CoreGraphics` (`osascript -l JavaScript` persistent JXA worker)
 *        and `pbcopy` / `pbpaste` input injector for `pkg/mydesk`, with Retina HiDPI backing-pixel
 *        to global logical-point mapping (`SetCaptureGeometry`).
 * @ingroup mydesk
 */
package mydesk

import (
	"context"
	"fmt"
	"io"
	"math"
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
      } else if (p[0] === 'W') {
        var dy = parseInt(p[1], 10);
        var sev = $.CGEventCreateScrollWheelEvent($(), $.kCGScrollEventUnitLine, 1, dy);
        $.CGEventPost($.kCGHIDEventTap, sev);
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
	originX     int
	originY     int
	logicalW    int
	logicalH    int
	frameW      int
	frameH      int
	hasLast     bool
	lastGX      float64
	lastGY      float64
	clipCache   string
}

// NewOSInputInjector creates a zero-CGO macOS Quartz CoreGraphics input injector.
func NewOSInputInjector(_ string) InputInjector {
	return &darwinInputInjector{}
}

// SetCaptureOrigin sets the global Quartz logical origin of the active captured display.
func (inj *darwinInputInjector) SetCaptureOrigin(originX, originY int) {
	inj.mu.Lock()
	if inj.originX != originX || inj.originY != originY {
		inj.originX = originX
		inj.originY = originY
		inj.hasLast = false
	}
	inj.mu.Unlock()
}

// SetCaptureGeometry configures the mapping from captured backing-pixel frame dimensions
// (`frameW x frameH`) onto global Quartz logical display coordinates (`originX, originY, logicalW, logicalH`).
func (inj *darwinInputInjector) SetCaptureGeometry(originX, originY, logicalW, logicalH, frameW, frameH int) {
	inj.mu.Lock()
	if inj.originX != originX || inj.originY != originY ||
		inj.logicalW != logicalW || inj.logicalH != logicalH ||
		inj.frameW != frameW || inj.frameH != frameH {
		inj.originX = originX
		inj.originY = originY
		inj.logicalW = logicalW
		inj.logicalH = logicalH
		inj.frameW = frameW
		inj.frameH = frameH
		inj.hasLast = false
	}
	inj.mu.Unlock()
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

func (inj *darwinInputInjector) writeLineLocked(line string) {
	if err := inj.ensureWorkerLocked(); err != nil {
		return
	}
	if _, err := io.WriteString(inj.stdin, line); err != nil {
		inj.closeLocked()
		if rErr := inj.ensureWorkerLocked(); rErr == nil {
			_, _ = io.WriteString(inj.stdin, line)
		}
	}
}

func (inj *darwinInputInjector) MoveAndButton(x, y int, buttonMask uint8) error {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	gx, gy := MapCapturePixelToLogicalPoint(x, y, inj.originX, inj.originY, inj.logicalW, inj.logicalH, inj.frameW, inj.frameH)

	// kCGEventLeftMouseDown=1, kCGEventLeftMouseUp=2, kCGEventRightMouseDown=3, kCGEventRightMouseUp=4,
	// kCGEventMouseMoved=5, kCGEventLeftMouseDragged=6, kCGEventRightMouseDragged=7,
	// kCGEventOtherMouseDown=25, kCGEventOtherMouseUp=26, kCGEventOtherMouseDragged=27
	if !inj.hasLast || math.Abs(gx-inj.lastGX) > 0.01 || math.Abs(gy-inj.lastGY) > 0.01 {
		evType, btn := 5, 0
		switch {
		case (buttonMask & remotedesk.ButtonLeft) != 0:
			evType, btn = 6, 0
		case (buttonMask & remotedesk.ButtonRight) != 0:
			evType, btn = 7, 1
		case (buttonMask & remotedesk.ButtonMiddle) != 0:
			evType, btn = 27, 2
		}
		inj.writeLineLocked(fmt.Sprintf("M %.2f %.2f %d %d\n", gx, gy, evType, btn))
		inj.lastGX, inj.lastGY = gx, gy
		inj.hasLast = true
	}
	if (buttonMask&remotedesk.ButtonLeft) != 0 && (inj.prevButtons&remotedesk.ButtonLeft) == 0 {
		inj.writeLineLocked(fmt.Sprintf("M %.2f %.2f 1 0\n", gx, gy))
	} else if (buttonMask&remotedesk.ButtonLeft) == 0 && (inj.prevButtons&remotedesk.ButtonLeft) != 0 {
		inj.writeLineLocked(fmt.Sprintf("M %.2f %.2f 2 0\n", gx, gy))
	}
	if (buttonMask&remotedesk.ButtonRight) != 0 && (inj.prevButtons&remotedesk.ButtonRight) == 0 {
		inj.writeLineLocked(fmt.Sprintf("M %.2f %.2f 3 1\n", gx, gy))
	} else if (buttonMask&remotedesk.ButtonRight) == 0 && (inj.prevButtons&remotedesk.ButtonRight) != 0 {
		inj.writeLineLocked(fmt.Sprintf("M %.2f %.2f 4 1\n", gx, gy))
	}
	if (buttonMask&remotedesk.ButtonMiddle) != 0 && (inj.prevButtons&remotedesk.ButtonMiddle) == 0 {
		inj.writeLineLocked(fmt.Sprintf("M %.2f %.2f 25 2\n", gx, gy))
	} else if (buttonMask&remotedesk.ButtonMiddle) == 0 && (inj.prevButtons&remotedesk.ButtonMiddle) != 0 {
		inj.writeLineLocked(fmt.Sprintf("M %.2f %.2f 26 2\n", gx, gy))
	}
	if (buttonMask & remotedesk.ButtonWheelUp) != 0 {
		inj.writeLineLocked("W 3\n")
	} else if (buttonMask & remotedesk.ButtonWheelDown) != 0 {
		inj.writeLineLocked("W -3\n")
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
	d := 0
	if down {
		d = 1
	}
	inj.writeLineLocked(fmt.Sprintf("K %d %d\n", kc, d))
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
