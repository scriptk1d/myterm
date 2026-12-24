package termhighlight_test

import (
	"strings"
	"testing"

	"myterm/pkg/termhighlight"
)

func TestStreamHighlighterANSISafetyAltScreenBypassAndIPv4(t *testing.T) {
	hl := termhighlight.NewStreamHighlighter(true, "DEPLOY_TAG, K8S_POD")

	// 1. Plain log line: highlights ERROR, WARN, CONNECTED, IPv4, and custom keyword
	out1 := string(hl.Feed([]byte("2026-12-19 [ERROR] peer 192.168.10.42:22 TIMEOUT -> RETRY -> CONNECTED [DEPLOY_TAG]\n")))
	for _, must := range []string{
		"\x1b[1;91mERROR\x1b[22;39m",
		"\x1b[96m192.168.10.42\x1b[39m:22",
		"\x1b[1;93mTIMEOUT\x1b[22;39m",
		"\x1b[1;92mCONNECTED\x1b[22;39m",
		"\x1b[1;95mDEPLOY_TAG\x1b[22;39m",
	} {
		if !strings.Contains(out1, must) {
			t.Fatalf("expected highlighted output to contain %q, got %q", must, out1)
		}
	}

	// 2. Already-colored prompt / ls output MUST NOT be re-colored until SGR reset (\x1b[0m or \x1b[39m)
	alreadyGreen := "\x1b[32mERROR_IN_GREEN_PROMPT\x1b[0m plain ERROR after reset"
	out2 := string(hl.Feed([]byte(alreadyGreen)))
	if strings.Contains(out2, "\x1b[32m\x1b[1;91m") {
		t.Fatalf("highlighter clobbered existing SGR foreground color: %q", out2)
	}
	if !strings.Contains(out2, "plain \x1b[1;91mERROR\x1b[22;39m after reset") {
		t.Fatalf("expected highlighting to resume after \\x1b[0m reset: %q", out2)
	}

	// 3. Alternate screen buffer (\x1b[?1049h .. \x1b[?1049l) MUST pass through 100% untouched (e.g. vim/htop)!
	altEnter := "\x1b[?1049hERROR inside vim buffer 10.0.0.1"
	outAlt := string(hl.Feed([]byte(altEnter)))
	if outAlt != altEnter {
		t.Fatalf("expected zero modifications inside alternate screen TUI, got %q", outAlt)
	}
	outLeave := string(hl.Feed([]byte("\x1b[?1049lERROR back in main scrollback")))
	if !strings.Contains(outLeave, "\x1b[1;91mERROR\x1b[22;39m back in main scrollback") {
		t.Fatalf("expected highlighting to resume after leaving alternate screen: %q", outLeave)
	}
}
