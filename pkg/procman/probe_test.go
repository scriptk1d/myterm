/**
 * @file probe_test.go
 * @brief Unit tests for POSIX process & listening socket parsing (`ss`, `netstat`, `lsof`) and signal safety guards.
 * @ingroup procman
 */
package procman

import (
	"strings"
	"testing"
)

func TestParseSnapshotSSAndPS(t *testing.T) {
	raw := `@@PROCMAN_PS@@
    1 root      0.0  0.1  12840 Ss   /sbin/init
 1420 postgres  2.5  8.4 348120 Ss   /usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/data
 2318 www-data 14.2  3.1  96240 S    nginx: worker process
@@PROCMAN_PORTS@@
##FMT:SS##
tcp   LISTEN 0      511          0.0.0.0:80         0.0.0.0:*    users:(("nginx",pid=2318,fd=6))
tcp   LISTEN 0      244        127.0.0.1:5432       0.0.0.0:*    users:(("postgres",pid=1420,fd=5))
tcp   LISTEN 0      128             [::]:8080          [::]:*    users:(("api-srv",pid=4100,fd=8))
udp   UNCONN 0      0          127.0.0.53%lo:53     0.0.0.0:*    users:(("systemd-resolve",pid=512,fd=13))
@@PROCMAN_END@@`

	snap := ParseSnapshot(raw)
	if len(snap.Processes) != 3 {
		t.Fatalf("expected 3 processes, got %d", len(snap.Processes))
	}
	// Default sort is CPU descending
	if snap.Processes[0].PID != 2318 || snap.Processes[0].CPUPct != 14.2 {
		t.Fatalf("expected top CPU process PID 2318 (14.2%%), got %+v", snap.Processes[0])
	}
	if len(snap.Ports) != 4 {
		t.Fatalf("expected 4 listening ports, got %d: %+v", len(snap.Ports), snap.Ports)
	}
	// Sorted ascending by port: 53, 80, 5432, 8080
	if snap.Ports[0].Port != 53 || snap.Ports[0].BindAddr != "127.0.0.53" {
		t.Fatalf("unexpected port[0]: %+v", snap.Ports[0])
	}
	if snap.Ports[1].Port != 80 || snap.Ports[1].Process != "nginx" || snap.Ports[1].PID != 2318 {
		t.Fatalf("unexpected port[1]: %+v", snap.Ports[1])
	}
	if got := RemoteForwardTargetForPort(snap.Ports[1]); got != "127.0.0.1:80" {
		t.Fatalf("expected wildcard 0.0.0.0:80 -> 127.0.0.1:80, got %q", got)
	}
	if got := RemoteForwardTargetForPort(snap.Ports[2]); got != "127.0.0.1:5432" {
		t.Fatalf("expected 127.0.0.1:5432 -> 127.0.0.1:5432, got %q", got)
	}
}

func TestParseSnapshotNetstatAndLSOF(t *testing.T) {
	rawNetstat := `@@PROCMAN_PORTS@@
##FMT:NETSTAT##
tcp        0      0 127.0.0.1:6379          0.0.0.0:*               LISTEN      991/redis-server
tcp        0      0 10.0.0.5:49210          10.0.0.9:443            ESTABLISHED 1200/curl
@@PROCMAN_END@@`

	s1 := ParseSnapshot(rawNetstat)
	if len(s1.Ports) != 1 || s1.Ports[0].Port != 6379 || s1.Ports[0].Process != "redis-server" || s1.Ports[0].PID != 991 {
		t.Fatalf("unexpected netstat parse result: %+v", s1.Ports)
	}

	rawLSOF := `@@PROCMAN_PORTS@@
##FMT:LSOF##
COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
node     8821  dev   21u  IPv4  91234      0t0  TCP *:3000 (LISTEN)
@@PROCMAN_END@@`
	s2 := ParseSnapshot(rawLSOF)
	if len(s2.Ports) != 1 || s2.Ports[0].Port != 3000 || s2.Ports[0].PID != 8821 || s2.Ports[0].BindAddr != "0.0.0.0" {
		t.Fatalf("unexpected lsof parse result: %+v", s2.Ports)
	}
}

func TestBuildSignalCommandSafety(t *testing.T) {
	if _, err := BuildSignalCommand(1, SigTERM, false); err == nil {
		t.Fatalf("expected PID 1 to be rejected")
	}
	if _, err := BuildSignalCommand(-5, SigKILL, false); err == nil {
		t.Fatalf("expected negative PID to be rejected")
	}
	if _, err := BuildSignalCommand(2048, AllowedSignal("9; rm -rf /"), false); err == nil {
		t.Fatalf("expected non-allowlisted signal to be rejected")
	}
	cmd, err := BuildSignalCommand(2318, SigHUP, true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(cmd, "sudo -n kill -s HUP 2318") {
		t.Fatalf("unexpected command: %q", cmd)
	}
}
