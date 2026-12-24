package sshconfig_test

import (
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
