// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package sshconfig

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestDiscussion47_Finding28_29_IncludeCacheAndSpecialPasswordProxyJump verifies:
// - Finding #28: 64 concurrent ResolveProxyJumpFromFile lookups across a 16-file Include tree parse from disk only once.
// - Finding #29: ProxyJump hops containing '@', ',', and ':' in the password round-trip cleanly as percent-encoded URIs.
func TestDiscussion47_Finding28_29_IncludeCacheAndSpecialPasswordProxyJump(t *testing.T) {
	dir := t.TempDir()
	incDir := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(incDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	for i := 0; i < 16; i++ {
		p := filepath.Join(incDir, fmt.Sprintf("hop_%02d.conf", i))
		body := fmt.Sprintf("Host jump-%02d\n  HostName 10.77.0.%d\n  Port %d\n  User bastion%d\n", i, i+1, 2200+i, i)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	rootCfg := filepath.Join(dir, "config")
	if err := os.WriteFile(rootCfg, []byte("Include conf.d/*.conf\n"), 0o600); err != nil {
		t.Fatalf("WriteFile root: %v", err)
	}

	InvalidateConfigCache()
	before := ConfigCacheParseCount()

	var wg sync.WaitGroup
	for g := 0; g < 64; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			alias := fmt.Sprintf("jump-%02d", idx%16)
			got := ResolveProxyJumpFromFile(alias, rootCfg)
			want := fmt.Sprintf("bastion%d@10.77.0.%d:%d", idx%16, (idx%16)+1, 2200+(idx%16))
			if got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		}(g)
	}
	wg.Wait()

	parses := ConfigCacheParseCount() - before
	if parses != 1 {
		t.Fatalf("expected 64 concurrent ResolveProxyJumpFromFile calls to parse Include tree once, got %d parses", parses)
	}

	// Finding #29: Password containing '@', ',', and ':' in a multi-hop ProxyJump spec
	hop0URI := (&url.URL{
		Scheme: "ssh",
		User:   url.UserPassword("ops", "p@ss,w0:rd!"),
		Host:   "jump-03",
	}).String()
	rawSpec := hop0URI + ",ops2:sec,ret:2@jump-00"
	resolved := ResolveProxyJumpFromFile(rawSpec, rootCfg)
	hops := SplitProxyJumpHops(resolved)
	if len(hops) != 2 {
		t.Fatalf("expected 2 resolved hops without splitting inside password comma, got %d (%q)", len(hops), resolved)
	}
	u0, err := url.Parse(hops[0])
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", hops[0], err)
	}
	pw, hasPw := u0.User.Password()
	if !hasPw || u0.User.Username() != "ops" || pw != "p@ss,w0:rd!" || u0.Hostname() != "10.77.0.4" || u0.Port() != "2203" {
		t.Fatalf("unexpected decoded credentials/host for hop[0]=%q: user=%q pw=%q host=%s:%s",
			hops[0], u0.User.Username(), pw, u0.Hostname(), u0.Port())
	}
	u1, err := url.Parse(hops[1])
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", hops[1], err)
	}
	pw1, hasPw1 := u1.User.Password()
	if !hasPw1 || u1.User.Username() != "ops2" || pw1 != "sec,ret:2" || u1.Hostname() != "10.77.0.1" || u1.Port() != "2200" {
		t.Fatalf("unexpected decoded credentials/host for hop[1]=%q: user=%q pw=%q host=%s:%s",
			hops[1], u1.User.Username(), pw1, u1.Hostname(), u1.Port())
	}
	// Also verify non-URI single hop with '@' and ':' in password forces URI percent-encoding
	resAt := ResolveProxyJumpFromFile("ops:p@ss:w0rd@jump-03", rootCfg)
	uAt, err := url.Parse(resAt)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", resAt, err)
	}
	pwAt, _ := uAt.User.Password()
	if uAt.User.Username() != "ops" || pwAt != "p@ss:w0rd" {
		t.Fatalf("expected non-URI hop with '@' in password to encode cleanly, got %q (pw=%q)", resAt, pwAt)
	}
}
