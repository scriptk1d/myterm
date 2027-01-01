package sshconfig_test

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"myterm/pkg/sshconfig"
)

func TestProxyJumpChaos_InactionAndEmptyInputs(t *testing.T) {
	// Dimension 1: Inaction / empty / missing files / ProxyJump none
	sample := `
Host empty-jump
    HostName 10.0.0.10
    ProxyJump none

Host upper-none
    HostName 10.0.0.11
    ProxyJump NONE

Host blank-commas
    HostName 10.0.0.12
    ProxyJump , , ,

Host port-only-alias
    Port 2229
    User onlyuser

Host via-port-only
    HostName 10.0.0.13
    ProxyJump port-only-alias
`
	entries, err := sshconfig.ParseString(sample, "")
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}
	byAlias := map[string]sshconfig.HostEntry{}
	for _, e := range entries {
		byAlias[e.Alias] = e
	}

	if got := byAlias["empty-jump"].ToURI(); strings.Contains(got, "jump_host=") {
		t.Fatalf("ProxyJump none must not emit jump_host: %s", got)
	}
	if got := byAlias["upper-none"].ToURI(); strings.Contains(got, "jump_host=") {
		t.Fatalf("ProxyJump NONE must not emit jump_host: %s", got)
	}
	if got := byAlias["blank-commas"].ProxyJump; got != "" {
		t.Fatalf("blank comma ProxyJump should resolve to empty, got %q", got)
	}
	if got := byAlias["via-port-only"].ProxyJump; got != "onlyuser@port-only-alias:2229" {
		t.Fatalf("alias without HostName should preserve alias name with Port/User, got %q", got)
	}

	// Missing config file or empty jumpSpec must return cleanly without panic
	missingPath := filepath.Join(t.TempDir(), "does-not-exist")
	if got := sshconfig.ResolveProxyJumpFromFile("bastion", missingPath); got != "bastion" {
		t.Fatalf("missing config should return raw jumpSpec, got %q", got)
	}
	if got := sshconfig.ResolveProxyJumpFromFile("", missingPath); got != "" {
		t.Fatalf("empty jumpSpec should stay empty, got %q", got)
	}
	if got := sshconfig.ResolveProxyJumpFromFile("none", missingPath); got != "none" {
		t.Fatalf("none jumpSpec should stay none, got %q", got)
	}
}

func TestProxyJumpChaos_InvalidExtremesEncodingIPv6AndDoS(t *testing.T) {
	// Dimension 2: Invalid ports, IPv6, Unicode/CJK, spaces/commas in IdentityFile, cycles, billion-laughs fan-out
	sample := `
Host v6-with-port
    HostName 2001:db8::1
    Port 2222
    User v6ops

Host v6-default-port
    HostName 2001:db8::2
    User v6ops

Host 生产跳板机
    HostName 203.0.113.88
    Port 2288
    User cnops
    IdentityFile "/tmp/my keys,v1/id_ed25519"

Host bad-port-alias
    HostName 198.51.100.99
    Port 99999
    User badp

Host target-v6-port
    HostName 10.1.1.1
    ProxyJump v6-with-port

Host target-v6-bare
    HostName 10.1.1.2
    ProxyJump v6-default-port

Host target-unicode
    HostName 10.1.1.3
    ProxyJump 生产跳板机

Host target-bad-override-port
    HostName 10.1.1.4
    ProxyJump bad-port-alias:70000

Host self-loop
    HostName 10.2.0.1
    ProxyJump self-loop

Host tri-a
    HostName 10.2.0.2
    ProxyJump tri-b

Host tri-b
    HostName 10.2.0.3
    ProxyJump tri-c

Host tri-c
    HostName 10.2.0.4
    ProxyJump tri-a

Host h0
    HostName 10.3.0.0
    ProxyJump h1,h1,h1,h1,h1
Host h1
    HostName 10.3.0.1
    ProxyJump h2,h2,h2,h2,h2
Host h2
    HostName 10.3.0.2
    ProxyJump h3,h3,h3,h3,h3
Host h3
    HostName 10.3.0.3
    ProxyJump h4,h4,h4,h4,h4
Host h4
    HostName 10.3.0.4
    ProxyJump h5,h5,h5,h5,h5
Host h5
    HostName 10.3.0.5
    ProxyJump h6,h6,h6,h6,h6
Host h6
    HostName 10.3.0.6
    ProxyJump h7,h7,h7,h7,h7
Host h7
    HostName 10.3.0.7
`
	start := time.Now()
	entries, err := sshconfig.ParseString(sample, "")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("exponential ProxyJump fan-out took too long: %v", elapsed)
	}

	byAlias := map[string]sshconfig.HostEntry{}
	for _, e := range entries {
		byAlias[e.Alias] = e
	}

	if got := byAlias["target-v6-port"].ProxyJump; got != "v6ops@[2001:db8::1]:2222" {
		t.Fatalf("IPv6 with port mismatch: %q", got)
	}
	if got := byAlias["target-v6-bare"].ProxyJump; got != "v6ops@[2001:db8::2]" {
		t.Fatalf("bare IPv6 mismatch: %q", got)
	}
	uniPJ := byAlias["target-unicode"].ProxyJump
	if !strings.HasPrefix(uniPJ, "ssh://cnops@203.0.113.88:2288?") || strings.Contains(uniPJ, ",") {
		t.Fatalf("Unicode alias with comma in key_path must percent-encode comma and resolve IP: %q", uniPJ)
	}
	if got := byAlias["target-bad-override-port"].ProxyJump; got != "badp@198.51.100.99" {
		t.Fatalf("out-of-range ports should be ignored safely, got %q", got)
	}
	if got := byAlias["self-loop"].ProxyJump; got != "" {
		t.Fatalf("self-loop must break to empty, got %q", got)
	}
	if got := byAlias["tri-a"].ProxyJump; got != "10.2.0.4,10.2.0.3" {
		t.Fatalf("3-node cycle tri-a->tri-b->tri-c->tri-a should break cleanly to outer-to-inner 10.2.0.4,10.2.0.3, got %q", got)
	}

	hops := strings.Split(byAlias["h0"].ProxyJump, ",")
	if len(hops) > 16 {
		t.Fatalf("billion-laughs fan-out exceeded 16-hop budget: got %d hops", len(hops))
	}
}

func TestProxyJumpChaos_WildcardReorderingIncludeAndRepetition(t *testing.T) {
	// Dimensions 3 & 4: Repetition (first-match-wins), Reordering (Host * before Host bastion, Include files)
	dir := t.TempDir()
	confD := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(confD, 0o755); err != nil {
		t.Fatal(err)
	}

	// Jump alias lives in an Included file, and target lives in main config
	incContent := `
Host edge-jump
    HostName 198.51.100.10
    Port 2210
    User edge1

# Duplicate block: OpenSSH first-match-wins must keep Port 2210 and User edge1
Host edge-jump
    HostName 198.51.100.99
    Port 9999
    User wronguser
`
	if err := os.WriteFile(filepath.Join(confD, "jumps.conf"), []byte(incContent), 0o600); err != nil {
		t.Fatal(err)
	}

	mainContent := `
Host *
    ProxyJump edge-jump
    User globaldefault

Include conf.d/*.conf

Host app-service
    HostName 10.50.0.10
    ProxyJump EDGE-JUMP
    ProxyJump ignored-second-proxyjump

Host jump-*
    HostName %h.bastion.example.net
    Port 2244
    User wildjump

Host via-wild
    HostName 10.50.0.20
    ProxyJump jump-sg
`
	mainPath := filepath.Join(dir, "config")
	if err := os.WriteFile(mainPath, []byte(mainContent), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := sshconfig.ParseFile(mainPath)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	byAlias := map[string]sshconfig.HostEntry{}
	for _, e := range entries {
		byAlias[e.Alias] = e
	}

	// edge-jump matched Host * ProxyJump edge-jump, but self-cycle guard must prevent edge-jump from jumping through itself!
	if got := byAlias["edge-jump"].ProxyJump; got != "" {
		t.Fatalf("edge-jump must not self-jump via Host *, got %q", got)
	}
	// Case-insensitive EDGE-JUMP resolved from Include file, respecting first-match-wins
	if got := byAlias["app-service"].ProxyJump; got != "edge1@198.51.100.10:2210" {
		t.Fatalf("app-service ProxyJump mismatch: %q", got)
	}
	// Wildcard Host jump-* resolved %h token
	if got := byAlias["via-wild"].ProxyJump; got != "edge1@198.51.100.10:2210,wildjump@jump-sg.bastion.example.net:2244" {
		t.Fatalf("wildcard jump-* resolution mismatch: %q", got)
	}

	// Runtime ResolveProxyJumpFromFile also follows Include files and wildcard jump-*
	if got := sshconfig.ResolveProxyJumpFromFile("edge-jump", mainPath); got != "edge1@198.51.100.10:2210" {
		t.Fatalf("ResolveProxyJumpFromFile Include mismatch: %q", got)
	}
	if got := sshconfig.ResolveProxyJumpFromFile("jump-tokyo", mainPath); got != "edge1@198.51.100.10:2210,wildjump@jump-tokyo.bastion.example.net:2244" {
		t.Fatalf("ResolveProxyJumpFromFile wildcard mismatch: %q", got)
	}
	// Raw IP must NOT be mutated by Host * ProxyJump edge-jump
	if got := sshconfig.ResolveProxyJumpFromFile("172.16.0.5:22", mainPath); got != "172.16.0.5:22" {
		t.Fatalf("ResolveProxyJumpFromFile must leave raw IP untouched even with Host *, got %q", got)
	}
}

func TestProxyJumpChaos_ConcurrencyInterruptionAndEnvironment(t *testing.T) {
	// Dimensions 5, 6, 7: Concurrent reads during atomic config rewrite, truncated file, directory path, chmod 0000
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config")
	cfgV1 := "Host dyn-jump\n    HostName 198.51.100.1\n    Port 2201\n    User u1\n"
	cfgV2 := "Host dyn-jump\n    HostName 198.51.100.2\n    Port 2202\n    User u2\n"
	if err := os.WriteFile(cfgPath, []byte(cfgV1), 0o600); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errCh := make(chan string, 64)

	// 16 concurrent readers
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				got := sshconfig.ResolveProxyJumpFromFile("dyn-jump", cfgPath)
				if got != "u1@198.51.100.1:2201" && got != "u2@198.51.100.2:2202" && got != "dyn-jump" {
					errCh <- fmt.Sprintf("unexpected torn read: %q", got)
					return
				}
			}
		}()
	}

	// Writer atomically swapping config file
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 20; j++ {
			tmp := filepath.Join(dir, fmt.Sprintf("config.tmp.%d", j))
			body := cfgV1
			if j%2 == 1 {
				body = cfgV2
			}
			if err := os.WriteFile(tmp, []byte(body), 0o600); err == nil {
				_ = os.Rename(tmp, cfgPath)
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatal(msg)
	}

	// Dimension 6: Truncated/corrupted mid-write file (unclosed quote, missing newline)
	corrupt := "Host dyn-jump\n    HostName \"198.51.100.3\n    Port 2203"
	if err := os.WriteFile(cfgPath, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = sshconfig.ResolveProxyJumpFromFile("dyn-jump", cfgPath) // Must not panic

	// Restore valid file -> recovers immediately
	if err := os.WriteFile(cfgPath, []byte(cfgV2), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := sshconfig.ResolveProxyJumpFromFile("dyn-jump", cfgPath); got != "u2@198.51.100.2:2202" {
		t.Fatalf("recovery after corruption failed: got %q", got)
	}

	// Dimension 7: Non-regular file (directory) must be refused cleanly
	if got := sshconfig.ResolveProxyJumpFromFile("dyn-jump", dir); got != "dyn-jump" {
		t.Fatalf("directory path should fall back cleanly, got %q", got)
	}

	// Dimension 7: Unreadable file (chmod 0000) on non-root Unix
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		noRead := filepath.Join(dir, "noread_config")
		if err := os.WriteFile(noRead, []byte(cfgV1), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(noRead, 0o600) })
		if got := sshconfig.ResolveProxyJumpFromFile("dyn-jump", noRead); got != "dyn-jump" {
			t.Fatalf("unreadable config should fall back cleanly, got %q", got)
		}
	}
}
