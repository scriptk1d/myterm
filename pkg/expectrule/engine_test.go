package expectrule_test

import (
	"bytes"
	"testing"

	"myterm/pkg/expectrule"
)

func TestSessionMatcherCrossChunkOncePerSessionAndScopeGlob(t *testing.T) {
	rules := []expectrule.Rule{
		{
			ID:             "r1",
			Name:           "U-Boot Break",
			ScopePattern:   "serial://*",
			MatchPattern:   "stop autoboot:",
			SendResponse:   "\\r",
			OncePerSession: true,
			Enabled:        true,
		},
		{
			ID:             "r2",
			Name:           "Pager Space",
			ScopePattern:   "*",
			MatchPattern:   "--More--",
			SendResponse:   " ",
			OncePerSession: false,
			Enabled:        true,
		},
	}

	sm := expectrule.NewSessionMatcher("serial:///dev/ttyUSB0?baud=115200")

	// 1. Pattern split across 2 UART chunks -> triggers on 2nd chunk!
	if got := sm.Feed([]byte("Hit any key to stop "), rules); len(got) != 0 {
		t.Fatalf("unexpected early trigger: %+v", got)
	}
	got := sm.Feed([]byte("autoboot:  3 "), rules)
	if len(got) != 1 || !bytes.Equal(got[0].Payload, []byte("\r")) {
		t.Fatalf("expected U-Boot '\\r' trigger, got %+v", got)
	}

	// 2. OncePerSession=true -> MUST NOT fire a second time during the same connection!
	if got2 := sm.Feed([]byte("Hit any key to stop autoboot:  2 "), rules); len(got2) != 0 {
		t.Fatalf("OncePerSession rule fired twice: %+v", got2)
	}

	// 3. OncePerSession=false ("--More--") -> fires on every distinct occurrence!
	if m1 := sm.Feed([]byte("line 1\r\n--More--"), rules); len(m1) != 1 || string(m1[0].Payload) != " " {
		t.Fatalf("expected 1st --More-- space, got %+v", m1)
	}
	if m2 := sm.Feed([]byte("line 2\r\n--More--"), rules); len(m2) != 1 || string(m2[0].Payload) != " " {
		t.Fatalf("expected 2nd --More-- space, got %+v", m2)
	}

	// 4. Scope mismatch: ssh:// session must ignore serial://* rule
	sshMatcher := expectrule.NewSessionMatcher("ssh://root@10.0.0.5:22")
	if gotSSH := sshMatcher.Feed([]byte("Hit any key to stop autoboot:"), rules); len(gotSSH) != 0 {
		t.Fatalf("ssh session should not match serial://* rule: %+v", gotSSH)
	}
}
