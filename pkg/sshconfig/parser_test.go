package sshconfig_test

import (
	"os"
	"strings"
	"testing"

	"myterm/pkg/sshconfig"
)

func TestOpenSSHConfigWildcardInheritanceAndURIConversion(t *testing.T) {
	sample := `
# Global defaults
User globalops
ServerAliveInterval 25

Host bastion
    HostName 203.0.113.10
    User jumpadmin
    Port 2222
    IdentityFile ~/.ssh/id_ed25519

Host prod-db prod-cache
    HostName %h.internal.corp
    ProxyJump jumpadmin@203.0.113.10:2222
    ForwardAgent yes

Host *.internal.corp prod-*
    User sre
    Port 2200
`
	entries, err := sshconfig.ParseString(sample, "")
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 concrete Host entries (bastion, prod-db, prod-cache), got %d: %+v", len(entries), entries)
	}

	if entries[0].Alias != "bastion" || entries[0].Port != 2222 || entries[0].User != "jumpadmin" || entries[0].KeepaliveSec != 25 {
		t.Fatalf("unexpected bastion entry: %+v", entries[0])
	}

	// Verify prod-db inherited User=sre, Port=2200 from `Host prod-*` BEFORE top-level `User globalops`?
	// Wait: top-level before first `Host` acts as `Host *` at top, while `Host prod-*` comes after:
	// First-match-wins means top-level `User globalops` won if placed before `Host`, whereas `Port 2200` came from `Host prod-*`!
	if entries[1].Alias != "prod-db" || entries[1].HostName != "prod-db.internal.corp" || entries[1].Port != 2200 || !entries[1].ForwardAgent {
		t.Fatalf("unexpected prod-db entry: %+v", entries[1])
	}

	uri := entries[1].ToURI()
	if !strings.HasPrefix(uri, "ssh://") ||
		!strings.Contains(uri, "prod-db.internal.corp:2200") ||
		!strings.Contains(uri, "forward_agent=true") ||
		!strings.Contains(uri, "jump_host=") {
		t.Fatalf("unexpected converted URI: %s", uri)
	}
}

func TestProxyJumpAliasResolutionAndChaining(t *testing.T) {
	sample := `
Host internal-app
    HostName 10.20.30.40
    User appuser
    ProxyJump jump-mid

Host direct-via-bastion
    HostName 10.20.30.50
    User ops
    ProxyJump customuser@bastion:2299

Host multi-hop
    HostName 10.20.30.60
    User root
    ProxyJump bastion,jump-plain

Host jump-mid
    HostName 10.10.0.2
    User miduser
    Port 2202
    ProxyJump bastion

Host bastion
    HostName 203.0.113.10
    User jumpadmin
    Port 2222
    IdentityFile /tmp/id_bastion

Host jump-plain
    HostName 198.51.100.5
    User plainops
    Port 2205

Host loop-a
    HostName 10.0.0.1
    ProxyJump loop-b

Host loop-b
    HostName 10.0.0.2
    ProxyJump loop-a
`
	entries, err := sshconfig.ParseString(sample, "")
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}
	byAlias := make(map[string]sshconfig.HostEntry, len(entries))
	for _, e := range entries {
		byAlias[e.Alias] = e
	}

	// 1. Nested recursive ProxyJump: internal-app -> jump-mid -> bastion (outer-to-inner)
	app := byAlias["internal-app"]
	if !strings.Contains(app.ProxyJump, "203.0.113.10:2222") ||
		!strings.Contains(app.ProxyJump, "key_path=%2Ftmp%2Fid_bastion") ||
		!strings.HasSuffix(app.ProxyJump, ",miduser@10.10.0.2:2202") {
		t.Fatalf("unexpected chained ProxyJump for internal-app: %q", app.ProxyJump)
	}
	if !strings.HasPrefix(app.ProxyJump, "ssh://jumpadmin@203.0.113.10:2222?") || strings.Contains(app.ProxyJump, "jump-mid") || strings.Contains(app.ProxyJump, "@bastion") {
		t.Fatalf("unresolved alias remained in internal-app ProxyJump: %q", app.ProxyJump)
	}

	// 2. Explicit user@alias:port override takes precedence over alias User/Port while keeping HostName + IdentityFile
	direct := byAlias["direct-via-bastion"]
	if !strings.HasPrefix(direct.ProxyJump, "ssh://customuser@203.0.113.10:2299?") ||
		!strings.Contains(direct.ProxyJump, "key_path=%2Ftmp%2Fid_bastion") {
		t.Fatalf("unexpected override ProxyJump: %q", direct.ProxyJump)
	}

	// 3. Comma-separated multi-hop aliases
	multi := byAlias["multi-hop"]
	if !strings.Contains(multi.ProxyJump, "jumpadmin@203.0.113.10:2222") ||
		!strings.HasSuffix(multi.ProxyJump, ",plainops@198.51.100.5:2205") {
		t.Fatalf("unexpected multi-hop ProxyJump: %q", multi.ProxyJump)
	}

	// 4. Cycle guard: loop-a <-> loop-b terminates cleanly without infinite recursion
	loopA := byAlias["loop-a"]
	if loopA.ProxyJump != "10.0.0.2" {
		t.Fatalf("expected cycle-broken ProxyJump 10.0.0.2 for loop-a, got %q", loopA.ProxyJump)
	}
}

func TestResolveProxyJumpFromFile(t *testing.T) {
	dir := t.TempDir()
	cfgPath := dir + "/config"
	content := `
Host *
    User globaluser
    Port 2299

Host corp-jump
    HostName 198.51.100.77
    User jumpuser
    Port 2222
`
	if err := writeTestFile(cfgPath, content); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	// Alias matches specific Host block -> resolved to IP:port
	got := sshconfig.ResolveProxyJumpFromFile("corp-jump", cfgPath)
	if got != "jumpuser@198.51.100.77:2222" {
		t.Fatalf("expected jumpuser@198.51.100.77:2222, got %q", got)
	}

	// Raw IP does NOT match a specific Host block -> untouched (not mutated by Host *)
	raw := sshconfig.ResolveProxyJumpFromFile("10.9.9.9:2200", cfgPath)
	if raw != "10.9.9.9:2200" {
		t.Fatalf("expected raw IP untouched, got %q", raw)
	}
}

func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
