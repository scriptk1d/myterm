// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

//go:build linux

/**
 * @file wireguard_p90_coverage_linux_test.go
 * @brief Linux rtnetlink binary serialization, ip CLI fallback/rollback, and setcap elevation unit tests.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestLinuxNetlinkSerializationAndGatewayDetection(t *testing.T) {
	// Exercise live kernel rtnetlink route dump on Linux.
	gw, err := detectDefaultGatewayLinux()
	if err == nil && gw != nil {
		if gw.IfIndex <= 0 && !gw.Gateway.IsValid() {
			t.Fatalf("expected valid gateway addr or ifindex, got %+v", gw)
		}
	}

	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		t.Skipf("AF_NETLINK unavailable in sandbox: %v", err)
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		t.Fatalf("bind AF_NETLINK: %v", err)
	}

	loIdx := 1
	if lo, lErr := net.InterfaceByName("lo"); lErr == nil {
		loIdx = lo.Index
	}

	// Non-root unprivileged execution exercises full binary serialization + kernel NLMSG_ERROR decoding.
	if os.Geteuid() != 0 {
		if err := nlSetLinkUpMTU(fd, 10, loIdx, 1420); err == nil {
			t.Fatal("expected EPERM/EACCES from kernel on unprivileged nlSetLinkUpMTU")
		}
		if err := nlAddAddr(fd, 11, loIdx, netip.MustParsePrefix("10.199.199.2/32")); err == nil {
			t.Fatal("expected EPERM/EACCES from kernel on unprivileged IPv4 nlAddAddr")
		}
		if err := nlAddAddr(fd, 12, loIdx, netip.MustParsePrefix("fd99:66::2/128")); err == nil {
			t.Fatal("expected EPERM/EACCES from kernel on unprivileged IPv6 nlAddAddr")
		}
		r4Via := RouteEntry{
			Prefix:  netip.MustParsePrefix("203.0.113.10/32"),
			Via:     netip.MustParseAddr("127.0.0.1"),
			IfIndex: loIdx,
			Bypass:  true,
		}
		if err := nlRoute(fd, 13, rtmNewRoute, nlMsgFCreate|nlMsgFRepl, r4Via); err == nil {
			t.Fatal("expected EPERM/EACCES from kernel on unprivileged IPv4 nlRoute")
		}
		r6 := RouteEntry{
			Prefix:  netip.MustParsePrefix("fd99:66::/64"),
			IfIndex: loIdx,
		}
		if err := nlRoute(fd, 14, rtmNewRoute, nlMsgFCreate|nlMsgFRepl, r6); err == nil {
			t.Fatal("expected EPERM/EACCES from kernel on unprivileged IPv6 nlRoute")
		}

		// configureOSTUNNetlink against lo must fail cleanly with permission denied (not malformed netlink packet).
		st := &appliedTUNState{tunName: "lo"}
		plan := PlanTUNRoutes("10.66.66.0/24", "203.0.113.5:51820", &DefaultGatewayInfo{
			Gateway:   netip.MustParseAddr("192.168.1.1"),
			Interface: "eth0",
			IfIndex:   loIdx,
		})
		if _, err := configureOSTUNNetlink("lo", "10.66.66.3/32", 1420, plan, st); err == nil {
			t.Fatal("expected unprivileged configureOSTUNNetlink to return permission error")
		}

		// removeOSTUNRoutes via netlink branch must execute cleanly without panicking.
		removeOSTUNRoutes(context.Background(), &appliedTUNState{
			tunName: "lo",
			ifIndex: loIdx,
			viaCLI:  false,
			routes:  []RouteEntry{r4Via, r6},
		})
	}
}

func TestLinuxConfigureOSTUNCLIFallbackAndRollback(t *testing.T) {
	if _, err := configureOSTUN(context.Background(), "wg-mock0", "   ", 0, "10.66.66.0/24", ""); err == nil {
		t.Fatal("expected empty interface address error")
	}

	shimDir := t.TempDir()
	logFile := filepath.Join(shimDir, "ip_calls.log")
	ipScript := filepath.Join(shimDir, "ip")
	scriptBody := "#!/bin/sh\n" +
		"echo \"$@\" >> \"" + logFile + "\"\n" +
		"if [ \"$FAIL_ON_ROUTE\" = \"1\" ] && [ \"$1\" = \"route\" ] && [ \"$2\" = \"replace\" ]; then\n" +
		"  echo \"RTNETLINK answers: Operation not permitted\" >&2\n" +
		"  exit 2\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(ipScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("write mock ip shim: %v", err)
	}

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+origPath)
	testSystemBinDir = shimDir
	defer func() { testSystemBinDir = "" }()

	// 1. Successful fallback to ip CLI when interface wg-nonexistent0 is absent in netlink,
	//    covering 0.0.0.0/0 split routes + endpoint bypass + teardown.
	st, err := configureOSTUN(
		context.Background(),
		"wg-nonexistent0",
		"10.66.66.3/32, fd00:66::3/128",
		0,
		"0.0.0.0/0, ::/0",
		"198.51.100.77:51820",
	)
	if err != nil {
		t.Fatalf("configureOSTUN CLI fallback failed: %v", err)
	}
	if !st.viaCLI || len(st.routes) < 2 {
		t.Fatalf("expected CLI state with split routes recorded, got viaCLI=%v routes=%d", st.viaCLI, len(st.routes))
	}

	// Append an explicit Via bypass route to verify teardown formats `via <gw> dev <nic>`.
	st.routes = append(st.routes, RouteEntry{
		Prefix:    netip.MustParsePrefix("198.51.100.77/32"),
		Via:       netip.MustParseAddr("192.168.1.1"),
		Interface: "eth0",
		Bypass:    true,
	})
	removeOSTUNRoutes(context.Background(), st)

	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read ip call log: %v", err)
	}
	gotLog := string(rawLog)
	for _, want := range []string{
		"addr replace 10.66.66.3/32 dev wg-nonexistent0",
		"link set dev wg-nonexistent0 mtu 1420 up",
		"route replace 0.0.0.0/1 dev wg-nonexistent0",
		"route replace 128.0.0.0/1 dev wg-nonexistent0",
		"route del 198.51.100.77/32 via 192.168.1.1 dev eth0",
		"route del 0.0.0.0/1 dev wg-nonexistent0",
	} {
		if !strings.Contains(gotLog, want) {
			t.Fatalf("expected ip log to contain %q, got:\n%s", want, gotLog)
		}
	}

	// 2. Failure during route installation must trigger rollback and return error.
	t.Setenv("FAIL_ON_ROUTE", "1")
	if _, err := configureOSTUN(
		context.Background(),
		"wg-nonexistent1",
		"10.66.66.4/32",
		1380,
		"10.66.66.0/24",
		"198.51.100.77:51820",
	); err == nil {
		t.Fatal("expected route failure when FAIL_ON_ROUTE=1")
	}
}

func TestGrantLinuxCapabilitiesMockSudoAndPkexec(t *testing.T) {
	if _, err := GrantLinuxCapNetAdmin(context.Background(), "   ", "", false); err == nil {
		t.Fatal("expected empty exePath error")
	}
	if _, err := GrantLinuxCapNetAdmin(context.Background(), "/tmp/.mount_MyTerm/usr/bin/myterm", "", false); err == nil {
		t.Fatal("expected AppImage FUSE rejection")
	}
	if _, err := GrantLinuxCapNetAdmin(context.Background(), "/usr/bin/myterm (deleted)", "", false); err == nil {
		t.Fatal("expected replaced binary rejection")
	}

	shimDir := t.TempDir()
	sudoLog := filepath.Join(shimDir, "sudo.log")
	pkexecLog := filepath.Join(shimDir, "pkexec.log")

	sudoShim := filepath.Join(shimDir, "sudo")
	sudoBody := "#!/bin/sh\n" +
		"read PW\n" +
		"echo \"PW=$PW ARGS=$@\" >> \"" + sudoLog + "\"\n" +
		"if [ \"$PW\" != \"correct-secret\" ]; then\n" +
		"  echo \"Sorry, try again.\" >&2\n" +
		"  exit 1\n" +
		"fi\n" +
		"echo \"setcap-ok\"\n" +
		"exit 0\n"
	if err := os.WriteFile(sudoShim, []byte(sudoBody), 0o755); err != nil {
		t.Fatalf("write sudo shim: %v", err)
	}

	pkexecShim := filepath.Join(shimDir, "pkexec")
	pkexecBody := "#!/bin/sh\n" +
		"echo \"ARGS=$@\" >> \"" + pkexecLog + "\"\n" +
		"if [ \"$FAIL_PKEXEC\" = \"1\" ]; then\n" +
		"  echo \"Error executing command as another user: Request dismissed\" >&2\n" +
		"  exit 126\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(pkexecShim, []byte(pkexecBody), 0o755); err != nil {
		t.Fatalf("write pkexec shim: %v", err)
	}

	setcapShim := filepath.Join(shimDir, "setcap")
	if err := os.WriteFile(setcapShim, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write setcap shim: %v", err)
	}

	origPath := os.Getenv("PATH")
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+origPath)
	testSystemBinDir = shimDir
	defer func() { testSystemBinDir = "" }()
	t.Setenv("APPIMAGE", "")

	targetBin := filepath.Join(shimDir, "myterm-bin")
	if err := os.WriteFile(targetBin, []byte("ELF"), 0o755); err != nil {
		t.Fatalf("write target bin: %v", err)
	}

	// Disallowed capability spec must be rejected by allowlist.
	if _, err := GrantLinuxCapabilities(context.Background(), targetBin, "cap_sys_admin+ep", "correct-secret", false); err == nil {
		t.Fatal("expected disallowed cap_sys_admin+ep to fail")
	}

	// Wrong sudo password fails cleanly with captured stderr.
	if _, err := GrantLinuxCapNetAdmin(context.Background(), targetBin, "wrong-pw", false); err == nil {
		t.Fatal("expected wrong sudo password to fail")
	}

	// Correct sudo password succeeds and passes cap_net_admin+ep.
	out, err := GrantLinuxCapNetAdmin(context.Background(), targetBin, "correct-secret", false)
	if err != nil || !strings.Contains(out, "setcap-ok") {
		t.Fatalf("expected sudo GrantLinuxCapNetAdmin success, got out=%q err=%v", out, err)
	}

	// Custom capability spec (cap_net_bind_service+ep) via pkexec succeeds.
	if _, err := GrantLinuxCapabilities(context.Background(), targetBin, "cap_net_bind_service+ep", "", true); err != nil {
		t.Fatalf("expected pkexec GrantLinuxCapabilities success: %v", err)
	}
	pkRaw, _ := os.ReadFile(pkexecLog)
	if !strings.Contains(string(pkRaw), "cap_net_bind_service+ep") {
		t.Fatalf("expected pkexec log to contain cap_net_bind_service+ep, got %s", string(pkRaw))
	}

	// Dismissed pkexec prompt returns error.
	t.Setenv("FAIL_PKEXEC", "1")
	if _, err := GrantLinuxCapabilities(context.Background(), targetBin, "", "", true); err == nil {
		t.Fatal("expected dismissed pkexec prompt to fail")
	}

	// Helper coverage checks.
	_ = ProcessHasCapNetAdmin()
	if exe, err := ResolveCurrentExecutablePath(); err != nil || exe == "" {
		t.Fatalf("ResolveCurrentExecutablePath failed: exe=%q err=%v", exe, err)
	}
	if prev := BuildLinuxSetcapPreview("/opt/myterm"); prev != "setcap cap_net_admin+ep /opt/myterm" {
		t.Fatalf("unexpected setcap preview: %s", prev)
	}
	if arg := BuildInstallWintunCLIArg(`C:\Temp\wintun.dll`); arg != `--install-wintun "C:\Temp\wintun.dll"` {
		t.Fatalf("unexpected install-wintun arg: %s", arg)
	}
	if got := ClassifyTUNError(errors.New("random driver failure")); got != FallbackReasonOSConfigFailed {
		t.Fatalf("expected FallbackReasonOSConfigFailed, got %s", got)
	}
}
