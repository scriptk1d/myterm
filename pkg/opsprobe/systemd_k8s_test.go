package opsprobe_test

import (
	"strings"
	"testing"

	"myterm/pkg/opsprobe"
)

func TestSystemdAndKubectlParsersAndCommandValidation(t *testing.T) {
	sysRaw := `
● nginx.service                  loaded active   running A high performance web server and a reverse proxy server
  backup-nightly.service         loaded failed   failed  Nightly database backup job
  certbot.timer                  loaded active   waiting Run certbot twice daily
`
	units, err := opsprobe.ParseSystemdUnits(sysRaw)
	if err != nil || len(units) != 3 {
		t.Fatalf("ParseSystemdUnits failed: err=%v len=%d", err, len(units))
	}
	// Failed unit must sort first for rapid triage
	if units[0].Name != "backup-nightly.service" || units[0].ActiveState != "failed" {
		t.Fatalf("expected failed unit sorted first, got %+v", units[0])
	}
	if _, err := opsprobe.BuildSystemdActionCommand("nginx.service; whoami", "restart", false); err == nil {
		t.Fatal("expected shell metacharacters in unit name to be rejected")
	}
	cmd, err := opsprobe.BuildSystemdActionCommand("nginx.service", "restart", true)
	if err != nil || !strings.Contains(cmd, "sudo -S") {
		t.Fatalf("unexpected systemd restart cmd: %q (err=%v)", cmd, err)
	}

	k8sRaw := `
kube-system   coredns-7db6d8ff4d-9x2pq          1/1   Running            0              14d   10.244.0.4    node-a   <none>   <none>
prod          api-gateway-6b8f9c7d5-m4k8z       1/2   CrashLoopBackOff   5 (38s ago)    2h    10.244.1.19   node-b   <none>   <none>
`
	pods, err := opsprobe.ParseKubectlPodsWide(k8sRaw, "all")
	if err != nil || len(pods) != 2 {
		t.Fatalf("ParseKubectlPodsWide failed: err=%v len=%d", err, len(pods))
	}
	if pods[1].Namespace != "prod" || pods[1].Status != "CrashLoopBackOff" || pods[1].Restarts != "5 (38s ago)" || pods[1].IP != "10.244.1.19" {
		t.Fatalf("unexpected parsed K8s pod[1]: %+v", pods[1])
	}
	execCmd, err := opsprobe.BuildKubectlExecShellCommand("prod", "api-gateway-6b8f9c7d5-m4k8z")
	if err != nil || !strings.Contains(execCmd, "kubectl exec -it -n 'prod'") {
		t.Fatalf("unexpected kubectl exec command: %q (%v)", execCmd, err)
	}
}
