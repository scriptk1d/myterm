package opsprobe_test

import (
	"strings"
	"testing"

	"myterm/pkg/opsprobe"
)

func TestTmuxSessionParserAndCrontabValidatorAtomicInstaller(t *testing.T) {
	tmuxOut := "deploy-prod|3|1|Sat Dec 20 19:00:00 2026|160x48\nnightly-build|1|0|Sat Dec 20 10:00:00 2026|120x32\n"
	sessions, err := opsprobe.ParseTmuxSessions(tmuxOut)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("ParseTmuxSessions failed: len=%d err=%v", len(sessions), err)
	}
	if !sessions[0].Attached || sessions[0].Windows != 3 || sessions[1].Attached {
		t.Fatalf("unexpected parsed tmux sessions: %+v", sessions)
	}
	if _, err := opsprobe.BuildTmuxAttachOrCreateCommand("bad;name"); err == nil {
		t.Fatal("expected shell metacharacters in tmux session name to be rejected")
	}

	cronProbe := "===MYTERM_USER_CRON_BEGIN===\nSHELL=/bin/bash\n*/15 * * * * /usr/local/bin/healthcheck.sh\n30 3 * * * /usr/local/bin/backup.sh\n===MYTERM_USER_CRON_END===\n===MYTERM_SYS_CRON_BEGIN===\n/etc/cron.d/certbot:0 */12 * * * root certbot renew -q\n"
	userText, jobs := opsprobe.ParseCrontabDiscovery(cronProbe)
	if len(jobs) != 3 || !strings.Contains(userText, "healthcheck.sh") {
		t.Fatalf("unexpected crontab discovery: jobs=%+v userText=%q", jobs, userText)
	}
	if jobs[0].Summary != "Every 15 minutes" || jobs[1].Summary != "Daily at 03:30" {
		t.Fatalf("unexpected cron summaries: %+v", jobs)
	}

	// Reject malformed 60+ minute field before touching crontab
	if _, err := opsprobe.BuildInstallUserCrontabCommand("99 * * * * /bin/echo bad\n"); err == nil {
		t.Fatal("expected out-of-range minute 99 to be rejected by ValidateUserCrontabText")
	}
	installCmd, err := opsprobe.BuildInstallUserCrontabCommand(userText)
	if err != nil || !strings.Contains(installCmd, "| base64 -d | crontab -") {
		t.Fatalf("unexpected atomic crontab install command: %q (err=%v)", installCmd, err)
	}
}

func TestParseTmuxTopologyAndTargetBuilders(t *testing.T) {
	sample := strings.Join([]string{
		"===MYTERM_TMUX_SESSIONS===",
		"prod|2|1|Sun Dec 21 10:00:00 2026|160x48",
		"build|1|0|Sun Dec 21 09:30:00 2026|120x32",
		"===MYTERM_TMUX_WINDOWS===",
		"prod|0|api|1|2|160x48|go|/srv/api",
		"prod|1|logs|0|1|160x48|tail|/var/log",
		"build|0|compile|1|1|120x32|make|/src/myterm",
		"===MYTERM_TMUX_PANES===",
		"prod|0|0|1|80x48|go|/srv/api|4120|api-main",
		"prod|0|1|0|79x48|htop|/srv/api|4155|monitor",
	}, "\n")

	topo, err := opsprobe.ParseTmuxTopology(sample)
	if err != nil {
		t.Fatalf("ParseTmuxTopology: %v", err)
	}
	if !topo.Installed || len(topo.Sessions) != 2 || len(topo.Windows) != 3 || len(topo.Panes) != 2 {
		t.Fatalf("unexpected topology counts: %+v", topo)
	}
	if topo.Windows[0].Name != "api" || !topo.Windows[0].Active || topo.Panes[0].PID != 4120 {
		t.Fatalf("unexpected window/pane fields: win=%+v pane=%+v", topo.Windows[0], topo.Panes[0])
	}

	attCmd, err := opsprobe.BuildTmuxAttachTargetCommand("prod", 1, true)
	if err != nil || !strings.Contains(attCmd, "select-window -t 'prod:1'") || !strings.Contains(attCmd, "attach-session -d -t 'prod'") {
		t.Fatalf("unexpected attach target cmd: %q (%v)", attCmd, err)
	}
	capCmd, err := opsprobe.BuildTmuxCapturePaneCommand("prod", 0, 1, 25)
	if err != nil || !strings.Contains(capCmd, "capture-pane -p -t 'prod:0.1' -S -25") {
		t.Fatalf("unexpected capture-pane cmd: %q (%v)", capCmd, err)
	}
}
