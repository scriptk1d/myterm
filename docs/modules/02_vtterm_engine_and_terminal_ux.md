# Module Guide 02: Pure-Go Virtual Terminal Engine & Shell UX Pipeline

**Covered Packages**:
- `pkg/vtterm`
- `pkg/vtterm/internal/vt`
- `pkg/vtterm/pty`
- `pkg/cmdblock`
- `pkg/termhighlight`
- `pkg/asciicast`
- `pkg/expectrule`

---

## 1. Pure-Go Virtual Terminal Engine (`pkg/vtterm`, `pkg/vtterm/internal/vt`, `pkg/vtterm/pty`)

### 1.1 Design Rationale

Most cross-platform terminal emulators bind C/C++ libraries (`libvterm`, `vte`) via CGO or embed an entire Chromium/xterm.js browser engine, sacrificing single-binary portability, startup speed, and memory efficiency. `pkg/vtterm` implements a complete VT100 / VT220 / VT520 / ECMA-48 / `xterm-256color` / 24-bit TrueColor state machine and retained-mode GPU view in **100% pure Go**.

### 1.2 Three-Layer Internal Architecture

```mermaid
flowchart LR
    PTY["pkg/vtterm/pty (POSIX /dev/ptmx or Windows ConPTY)"]
    TAP["Stream Interceptors (cmdblock + termhighlight + expectrule + asciicast)"]
    PARSER["pkg/vtterm/internal/vt (Zero-Alloc UTF-8 & ECMA-48 State Machine)"]
    GRID["Dual Screen Grid (Main Ring Scrollback + Alt Screen + Reflow)"]
    GPU["pkg/vtterm Retained-Mode MyGo GPU Renderer (Glyphs + Box Vectors + Kitty Images)"]

    PTY --> TAP --> PARSER --> GRID --> GPU
```

1. **ECMA-48 / VT520 Parser & Grid (`pkg/vtterm/internal/vt`)**:
   - Table-driven Paul Williams VT500 state machine handling `CSI`, `OSC`, `DCS`, `APC`, `PM`, and `SOS` sequences without regex or per-sequence heap allocations on the hot path.
   - **Dual Screen Buffers & Soft-Wrap Reflow**: Maintains primary screen + ring-buffered scrollback alongside the alternate screen (`DECSET 47 / 1047 / 1049`), re-wrapping soft-wrapped logical lines cleanly when terminal columns resize.
   - **Modern Terminal Extensions**: Full Unicode East Asian Width / grapheme cluster cell sizing, 24-bit RGB SGR attributes, curly/double/dotted/dashed colored underlines (`CSI 4:x m`, `CSI 58;2;... m`), `OSC 7` working-directory tracking, `OSC 8` hyperlinks, `OSC 52` clipboard control (sanitized upstream against control-sequence injection), `OSC 133` FinalTerm/Shell-Integration markers, Bracketed Paste (`2004`), SGR 1006 mouse encoding, Kitty Keyboard Protocol progressive enhancement, and inline Kitty Graphics (`APC G...`) RGBA/PNG/zlib image placement.
2. **Cross-Platform Pure-Go PTY Runner (`pkg/vtterm/pty`)**:
   - **Linux & macOS**: Opens `/dev/ptmx`, unlocks/grants slave PTY descriptors via pure `syscall` / `golang.org/x/sys/unix` ioctls (`TIOCGPTN`, `TIOCSPTLCK`, `TIOCSWINSZ`, `Setsid` controlling terminal attach) with zero `libc` CGO calls.
   - **Windows**: Dynamically binds `CreatePseudoConsole`, `ResizePseudoConsole`, and `ClosePseudoConsole` (`ConPTY` in `kernel32.dll`) plus `InitializeProcThreadAttributeList` / `UpdateProcThreadAttribute` in pure Go so PowerShell 7, `cmd.exe`, `wsl.exe`, and OpenSSH render full 24-bit ANSI colors natively on Windows 10/11.
3. **Retained-Mode GPU Terminal View (`pkg/vtterm`)**:
   - Batches dirty terminal rows, vector-drawn DEC Special Graphics / box-drawing / block-element / Powerline glyphs (pixel-snapped at any DPI zoom multiplier without font seam gaps), selection highlights, search match overlays, inline fish-style ghost autocomplete hints, and Kitty bitmap textures directly onto the MyGo GPU canvas, plus 500+ built-in terminal color themes.

---

## 2. Semantic Shell Integration & Command Blocks (`pkg/cmdblock`)

### Design Rationale & State Machine

Copying command output from traditional terminals requires manually scrolling up to find where stdout started and ended. `pkg/cmdblock` parses streaming `OSC 7` (`file://host/cwd`) and `OSC 133` markers in real time without mutating the byte stream fed to `vtterm`:

- `OSC 133 ; A` (Prompt Start) -> Finalizes any in-flight block and anchors prompt row index.
- `OSC 133 ; B` (Command Input Start) -> Captures typed command text.
- `OSC 133 ; C` (Execution / Output Start) -> Starts wall-clock timer and captures command stdout/stderr into a bounded ring buffer.
- `OSC 133 ; D ; <exit_code>` (Command Finished) -> Records exit status, duration, working directory, and ANSI-stripped clean output so the **Outline** panel and **Command Blocks** dialog offer 1-click jump-to-prompt, exit-code outlier filtering, and clean output copy.
- Includes `BuildShellIntegrationBootstrapCommand()`, written in 100% portable POSIX `/bin/sh` (`ash`/`dash`/`bash`/`zsh` compatible) and disabled by default (`inject_osc=false`) unless explicitly opted in.

---

## 3. Stateful ANSI-Safe Real-Time Log Highlighter (`pkg/termhighlight`)

### Design Rationale

Naive regex highlighting on raw PTY chunks corrupts split ANSI escape sequences (`\x1b[3...`) and breaks full-screen TUI applications (`vim`, `htop`, `tmux`). `pkg/termhighlight` solves both problems:

- **Escape-Aware Tokenizer**: Tracks partial `ESC` / `CSI` / `OSC` sequences across arbitrary network packet boundaries and never injects color codes inside control sequences.
- **Alternate-Screen Bypass**: Automatically detects `DECSET ?1049h` / `?47h` entry and suspends keyword injection while full-screen TUIs are active, resuming seamlessly on `DECRST ?1049l`.
- **Rule Engine**: Highlights severity tokens (`ERROR`, `FATAL`, `PANIC`, `WARN`, `OK`), IPv4 addresses, HTTP status classes, and user-defined regex rules using non-destructive foreground/background SGR wrappers.

---

## 4. Asciicast v2 Terminal Recorder & Seekable Player (`pkg/asciicast`)

### Design Architecture

Implements the standard NDJSON Asciicast v2 (`.cast`) specification (`{"version": 2, "width": W, "height": H, ...}` header followed by `[elapsed_sec, "o", "data"]` event tuples):

- **DLP-Aware Recorder**: Streams live terminal output frames with microsecond-accurate monotonic timestamps while optionally passing chunks through `dataprotect.Redactor` so Bearer tokens, AWS keys, and inline passwords never hit disk.
- **Seekable Playback Engine**: Pre-indexes cumulative frame timestamps on load so dragging the timeline scrubber backward (`Seek`) deterministically resets an offscreen `vtterm` instance to the nearest key checkpoint and replays forward to the target timestamp at `0.5x` to `8x` speed.

---

## 5. Rolling-Window Interactive Prompt Trigger Engine (`pkg/expectrule`)

### Design Architecture

Embedded board consoles (`U-Boot`, `Buildroot`, serial bootloaders) and legacy equipment jump hosts frequently require timed automated responses (`Hit any key to stop autoboot`, `login:`, `--More--`):

- **Bounded Rolling Tail Buffer**: Maintains a fixed `4 KiB` sliding window of ANSI-stripped incoming text per session so arbitrarily split TCP/UART byte chunks still match multi-word substrings or compiled regular expressions (`regexp.Regexp`).
- **Safety Guards**: Supports URI glob scoping (`serial://*`, `ssh://lab-*`), `OncePerSession` latch flags preventing infinite echo loops, cooldown timers, and `Secret` response masking in UI tables and vaults.
