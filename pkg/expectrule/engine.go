/**
 * @file engine.go
 * @brief Interactive prompt/boot trigger engine (`Expect -> Send`) supporting substring & regex matching,
 *        once-per-session safety guards, secret masking, and escape sequence expansion.
 * @ingroup expectrule
 */
package expectrule

import (
	"bytes"
	"encoding/hex"
	"path"
	"regexp"
	"strings"
	"sync"
)

// Rule defines one pattern-to-response interactive prompt trigger.
type Rule struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	ScopePattern   string `json:"scope_pattern,omitempty"` // e.g. "", "serial://*", "ssh://*bastion*"
	MatchPattern   string `json:"match_pattern"`
	IsRegex        bool   `json:"is_regex,omitempty"`
	SendResponse   string `json:"send_response"` // supports \r, \n, \t, \x03, hex:...
	Secret         bool   `json:"secret,omitempty"`
	OncePerSession bool   `json:"once_per_session,omitempty"`
	DelayMs        int    `json:"delay_ms,omitempty"`
	Enabled        bool   `json:"enabled"`
}

// DefaultSeedRules returns practical, disabled-by-default templates for U-Boot, switch paging, and login prompts.
func DefaultSeedRules() []Rule {
	return []Rule{
		{
			ID:             "exp-uboot-stop",
			Name:           "U-Boot Autoboot Countdown Interrupt",
			ScopePattern:   "serial*",
			MatchPattern:   "Hit any key to stop autoboot",
			SendResponse:   "\\r",
			OncePerSession: true,
			Enabled:        false,
		},
		{
			ID:             "exp-switch-more",
			Name:           "Switch / Router --More-- Auto-Page",
			ScopePattern:   "*",
			MatchPattern:   "--More--",
			SendResponse:   " ",
			OncePerSession: false,
			Enabled:        false,
		},
		{
			ID:             "exp-continue-yes",
			Name:           "Interactive Continue (yes/no) Auto-Confirm",
			ScopePattern:   "ssh://*",
			MatchPattern:   "Are you sure you want to continue connecting (yes/no",
			SendResponse:   "yes\\n",
			OncePerSession: true,
			Enabled:        false,
		},
	}
}

// FiredAction describes a matched trigger ready to transmit `Payload` after `DelayMs`.
type FiredAction struct {
	RuleID   string
	RuleName string
	Payload  []byte
	DelayMs  int
	Secret   bool
}

// SessionMatcher maintains a rolling 512-byte RX window and per-session fired-once state for one open tab.
type SessionMatcher struct {
	mu        sync.Mutex
	uri       string
	window    []byte
	firedOnce map[string]bool
	regexps   map[string]*regexp.Regexp
}

// NewSessionMatcher constructs a per-session trigger evaluator bound to `sessionURI`.
func NewSessionMatcher(sessionURI string) *SessionMatcher {
	return &SessionMatcher{
		uri:       strings.ToLower(strings.TrimSpace(sessionURI)),
		firedOnce: make(map[string]bool),
		regexps:   make(map[string]*regexp.Regexp),
	}
}

// ResetOnce clears the per-session fired-once set (called when a tab reconnects).
func (m *SessionMatcher) ResetOnce() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.firedOnce = make(map[string]bool)
	m.window = m.window[:0]
	m.mu.Unlock()
}

// Feed appends an incoming RX chunk to the rolling window and returns any newly triggered actions.
func (m *SessionMatcher) Feed(chunk []byte, rules []Rule) []FiredAction {
	if m == nil || len(chunk) == 0 || len(rules) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.window = append(m.window, chunk...)
	if len(m.window) > 1024 {
		m.window = append([]byte(nil), m.window[len(m.window)-512:]...)
	}

	if len(m.regexps) > len(rules)+8 {
		activeKeys := make(map[string]struct{}, len(rules))
		for _, r := range rules {
			if r.IsRegex {
				activeKeys[r.ID+"::"+r.MatchPattern] = struct{}{}
			}
		}
		for k := range m.regexps {
			if _, ok := activeKeys[k]; !ok {
				delete(m.regexps, k)
			}
		}
	}

	var actions []FiredAction
	matchedAny := false

	for _, r := range rules {
		if !r.Enabled || strings.TrimSpace(r.MatchPattern) == "" || r.SendResponse == "" {
			continue
		}
		if r.OncePerSession && m.firedOnce[r.ID] {
			continue
		}
		if !scopeMatches(r.ScopePattern, m.uri) {
			continue
		}

		matched := false
		if r.IsRegex {
			key := r.ID + "::" + r.MatchPattern
			re, ok := m.regexps[key]
			if !ok {
				compiled, err := regexp.Compile(r.MatchPattern)
				if err != nil {
					continue
				}
				re = compiled
				m.regexps[key] = re
			}
			matched = re.Match(m.window)
		} else {
			matched = bytes.Contains(m.window, []byte(r.MatchPattern))
		}

		if matched {
			payload := ExpandResponseBytes(r.SendResponse)
			if len(payload) == 0 {
				continue
			}
			if r.OncePerSession {
				m.firedOnce[r.ID] = true
			}
			actions = append(actions, FiredAction{
				RuleID:   r.ID,
				RuleName: r.Name,
				Payload:  payload,
				DelayMs:  max(0, r.DelayMs),
				Secret:   r.Secret,
			})
			matchedAny = true
		}
	}

	// Clear rolling window after firing so non-OncePerSession rules (e.g. "--More--") fire once per occurrence!
	if matchedAny {
		m.window = m.window[:0]
	}
	return actions
}

func scopeMatches(pattern, uriLower string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" {
		return true
	}
	if !strings.ContainsAny(p, "*?") {
		return strings.Contains(uriLower, p)
	}
	// path.Match treats '/' specially, so normalize '/' -> ':' for full URI globbing
	normPat := strings.ReplaceAll(p, "/", "|")
	normURI := strings.ReplaceAll(uriLower, "/", "|")
	ok, err := path.Match(normPat, normURI)
	return err == nil && ok
}

// ExpandResponseBytes decodes `hex:...` or C-style escape sequences (`\r`, `\n`, `\t`, `\e`, `\xHH`) into raw TX bytes.
func ExpandResponseBytes(raw string) []byte {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(trimmed), "hex:") {
		clean := strings.NewReplacer(" ", "", "0x", "", "0X", "", ",", "").Replace(trimmed[4:])
		if b, err := hex.DecodeString(clean); err == nil {
			return b
		}
	}
	var out []byte
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			out = append(out, raw[i])
			continue
		}
		i++
		switch raw[i] {
		case 'r':
			out = append(out, '\r')
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'e':
			out = append(out, 0x1b)
		case '\\':
			out = append(out, '\\')
		case 'x', 'X':
			if i+2 < len(raw) {
				if b, err := hex.DecodeString(raw[i+1 : i+3]); err == nil && len(b) == 1 {
					out = append(out, b[0])
					i += 2
					continue
				}
			}
			out = append(out, 'x')
		default:
			out = append(out, '\\', raw[i])
		}
	}
	return out
}
