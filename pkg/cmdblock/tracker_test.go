package cmdblock_test

import (
	"testing"

	"myterm/pkg/cmdblock"
)

func TestOSC133CommandBlockLifecycleAndChunkSplitting(t *testing.T) {
	var events []cmdblock.CommandBlock
	tr := cmdblock.NewTracker(10, func(blk cmdblock.CommandBlock) {
		events = append(events, blk)
	})

	// Simulate OSC 7 + OSC 133 A/B/C/D split arbitrarily across 1-3 byte chunks, including ANSI color codes in output
	stream := "\x1b]7;file://prod-node/etc/nginx\x07" +
		"\x1b]133;A\x07ops@prod:/etc/nginx$ \x1b]133;B\x07" +
		"nginx -t\r\n" +
		"\x1b]133;C\x07" +
		"\x1b[32mnginx: the configuration file /etc/nginx/nginx.conf syntax is ok\x1b[0m\r\n" +
		"nginx: configuration file /etc/nginx/nginx.conf test is successful\r\n" +
		"\x1b]133;D;0\x07" +
		"\x1b]133;A\x1b\\ops@prod:/etc/nginx$ \x1b]133;B\x1b\\" +
		"\x1b]133;C;cmdline=systemctl reload missing-svc\x1b\\" +
		"Failed to reload missing-svc.service: Unit not found.\r\n" +
		"\x1b]133;D;5\x1b\\"

	raw := []byte(stream)
	for i := 0; i < len(raw); i += 3 {
		end := min(i+3, len(raw))
		tr.FeedRX(raw[i:end])
	}

	if tr.CurrentWorkingDir() != "/etc/nginx" {
		t.Fatalf("unexpected CWD: %q", tr.CurrentWorkingDir())
	}
	if len(events) != 2 {
		t.Fatalf("expected 2 completed command blocks, got %d", len(events))
	}

	b0 := events[0]
	if b0.Command != "nginx -t" || !b0.HasExitCode || b0.ExitCode != 0 || b0.WorkingDir != "/etc/nginx" {
		t.Fatalf("unexpected block 0 metadata: %+v", b0)
	}
	wantOut0 := "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful"
	if b0.Output != wantOut0 || b0.LineCount != 2 {
		t.Fatalf("unexpected block 0 clean output: %q (lines=%d)", b0.Output, b0.LineCount)
	}

	b1 := events[1]
	if b1.Command != "systemctl reload missing-svc" || !b1.HasExitCode || b1.ExitCode != 5 {
		t.Fatalf("unexpected block 1 metadata: %+v", b1)
	}
	if b1.Output != "Failed to reload missing-svc.service: Unit not found." {
		t.Fatalf("unexpected block 1 output: %q", b1.Output)
	}
}
