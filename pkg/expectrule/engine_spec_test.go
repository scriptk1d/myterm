// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

package expectrule

import (
	"bytes"
	"strings"
	"testing"
)

func TestDefaultSeedRules(t *testing.T) {
	rules := DefaultSeedRules()
	if len(rules) < 3 {
		t.Fatalf("expected at least 3 seed rules, got %d", len(rules))
	}
	for _, r := range rules {
		if r.Enabled {
			t.Fatalf("seed rule %q must be disabled by default", r.ID)
		}
		if r.ID == "" || r.MatchPattern == "" || r.SendResponse == "" {
			t.Fatalf("seed rule incomplete: %+v", r)
		}
	}
}

func TestSessionMatcherFragmentedAndGuards(t *testing.T) {
	// Nil matcher safety.
	var nilMatcher *SessionMatcher
	nilMatcher.ResetOnce()
	if acts := nilMatcher.Feed([]byte("Password:"), DefaultSeedRules()); acts != nil {
		t.Fatalf("expected nil actions from nil matcher")
	}

	m := NewSessionMatcher("ssh://user@bastion.example.com:22")
	rules := []Rule{
		{
			ID:             "pw",
			Name:           "Password prompt",
			ScopePattern:   "ssh://*bastion*",
			MatchPattern:   "Password:",
			SendResponse:   "s3cr3t\\n",
			Secret:         true,
			OncePerSession: true,
			DelayMs:        -50,
			Enabled:        true,
		},
		{
			ID:           "bad-regex",
			Name:         "Invalid regex",
			ScopePattern: "*",
			MatchPattern: "[unclosed",
			IsRegex:      true,
			SendResponse: "x",
			Enabled:      true,
		},
		{
			ID:           "disabled",
			Name:         "Disabled",
			ScopePattern: "*",
			MatchPattern: "Password:",
			SendResponse: "no",
			Enabled:      false,
		},
		{
			ID:           "empty-resp",
			Name:         "Empty expanded",
			ScopePattern: "*",
			MatchPattern: "Empty:",
			SendResponse: "hex:",
			Enabled:      true,
		},
		{
			ID:           "other-scope",
			Name:         "Serial only",
			ScopePattern: "serial://*",
			MatchPattern: "Password:",
			SendResponse: "wrong",
			Enabled:      true,
		},
		{
			ID:           "exact-substr-scope",
			Name:         "Bastion substring",
			ScopePattern: "bastion.example.com",
			MatchPattern: `login:\s*$`,
			IsRegex:      true,
			SendResponse: "admin\\r",
			DelayMs:      25,
			Enabled:      true,
		},
	}

	// Empty chunk returns nil.
	if acts := m.Feed(nil, rules); acts != nil {
		t.Fatalf("expected nil actions on empty chunk")
	}

	// Split "Password:" across two fragmented chunks.
	if acts := m.Feed([]byte("user@host Pass"), rules); len(acts) != 0 {
		t.Fatalf("should not match partial prompt: %+v", acts)
	}
	acts := m.Feed([]byte("word:"), rules)
	if len(acts) != 1 {
		t.Fatalf("expected exactly 1 action, got %d: %+v", len(acts), acts)
	}
	if acts[0].RuleID != "pw" || !acts[0].Secret || acts[0].DelayMs != 0 || string(acts[0].Payload) != "s3cr3t\n" {
		t.Fatalf("unexpected action: %+v", acts[0])
	}

	// OncePerSession prevents re-firing on repeated prompt.
	if again := m.Feed([]byte("Password:"), rules); len(again) != 0 {
		t.Fatalf("OncePerSession rule fired twice: %+v", again)
	}

	// ResetOnce clears state so it can fire again on reconnect.
	m.ResetOnce()
	if acts = m.Feed([]byte("Password:"), rules); len(acts) != 1 || acts[0].RuleID != "pw" {
		t.Fatalf("expected rule to fire again after ResetOnce, got %+v", acts)
	}

	// Regex rule with substring scope.
	acts = m.Feed([]byte("router login: "), rules)
	if len(acts) != 1 || acts[0].RuleID != "exact-substr-scope" || acts[0].DelayMs != 25 || string(acts[0].Payload) != "admin\r" {
		t.Fatalf("unexpected regex action: %+v", acts)
	}

	// Rolling window overflow trim (>1024 bytes) retains tail and still matches.
	padding := bytes.Repeat([]byte("A"), 1200)
	if acts = m.Feed(append(padding, []byte("Empty:")...), rules); len(acts) != 0 {
		t.Fatalf("expected empty expanded payload to be skipped, got %+v", acts)
	}
}

func TestExpandResponseBytesAllEscapes(t *testing.T) {
	cases := []struct {
		raw  string
		want []byte
	}{
		{"hex: 0x03, 0X0a ff", []byte{0x03, 0x0a, 0xff}},
		{"hex:not-valid", []byte("hex:not-valid")},
		{`a\rb\nc\td\e\\`, []byte{'a', '\r', 'b', '\n', 'c', '\t', 'd', 0x1b, '\\'}},
		{`\x03\X7f`, []byte{0x03, 0x7f}},
		{`\xzz`, []byte{'x', 'z', 'z'}},
		{`\q`, []byte{'\\', 'q'}},
		{`trail\`, []byte{'t', 'r', 'a', 'i', 'l', '\\'}},
	}
	for _, tc := range cases {
		got := ExpandResponseBytes(tc.raw)
		if !bytes.Equal(got, tc.want) {
			t.Fatalf("ExpandResponseBytes(%q) = %x, want %x", tc.raw, got, tc.want)
		}
	}
}

func FuzzExpectEngineFeed(f *testing.F) {
	f.Add([]byte("Pass"), []byte("word:"))
	f.Add([]byte("--More--"), []byte(" "))
	f.Add([]byte("hex:0d0a"), []byte("test"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		m := NewSessionMatcher("ssh://user@host:22")
		rules := []Rule{
			{ID: "lit", ScopePattern: "*", MatchPattern: "Password:", SendResponse: "ok\\n", Enabled: true},
			{ID: "re", ScopePattern: "ssh://*", MatchPattern: `(?i)more--`, IsRegex: true, SendResponse: " ", Enabled: true},
		}
		_ = m.Feed(a, rules)
		_ = m.Feed(b, rules)
		_ = ExpandResponseBytes(strings.ToValidUTF8(string(a), ""))
	})
}
