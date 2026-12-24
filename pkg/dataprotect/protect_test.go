package dataprotect_test

import (
	"strings"
	"testing"

	"myterm/pkg/dataprotect"
)

func TestRedactURIAndStripURISecrets(t *testing.T) {
	raw := "ssh://r00t:Super$ecret123@172.16.7.205:22?auth_method=password&passphrase=MyKeyPass&keepalive=15s&token=abc999"

	masked := dataprotect.RedactURI(raw)
	if strings.Contains(masked, "Super$ecret123") || strings.Contains(masked, "MyKeyPass") || strings.Contains(masked, "abc999") {
		t.Fatalf("RedactURI leaked secret: %q", masked)
	}
	if !strings.Contains(masked, "r00t:"+dataprotect.MaskedPlaceholder+"@172.16.7.205:22") {
		t.Fatalf("RedactURI did not preserve username/host with masked password: %q", masked)
	}
	if !strings.Contains(masked, "keepalive=15s") || !strings.Contains(masked, "auth_method=password") {
		t.Fatalf("RedactURI altered benign parameters: %q", masked)
	}

	stripped := dataprotect.StripURISecrets(raw)
	if strings.Contains(stripped, "Super$ecret123") || strings.Contains(stripped, "MyKeyPass") || strings.Contains(stripped, "abc999") || strings.Contains(stripped, "passphrase=") || strings.Contains(stripped, "token=") {
		t.Fatalf("StripURISecrets left secret behind: %q", stripped)
	}
	if !strings.Contains(stripped, "ssh://r00t@172.16.7.205:22") || !strings.Contains(stripped, "keepalive=15s") {
		t.Fatalf("StripURISecrets corrupted sanitized URI: %q", stripped)
	}
}

func TestRedactSensitiveTextDLP(t *testing.T) {
	logSample := `Connecting to ssh://ops:P@ssw0rd!@10.0.0.12:22
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
export API_KEY=sk-live-9876543210abcdef
aws_key=AKIAIOSFODNN7EXAMPLE
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==
-----END OPENSSH PRIVATE KEY-----
normal telemetry: temp=42.5C volt=12.1V`

	clean := dataprotect.RedactSensitiveText(logSample)
	for _, secret := range []string{
		"P@ssw0rd!",
		"sk-live-9876543210abcdef",
		"AKIAIOSFODNN7EXAMPLE",
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ==",
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
	} {
		if strings.Contains(clean, secret) {
			t.Fatalf("DLP scrubber leaked %q in:\n%s", secret, clean)
		}
	}
	if !strings.Contains(clean, "normal telemetry: temp=42.5C volt=12.1V") {
		t.Fatalf("DLP scrubber damaged benign telemetry:\n%s", clean)
	}
}

func TestAnalyzePasteSafety(t *testing.T) {
	// Benign single-line text without trailing newline -> safe, no prompt
	safe := dataprotect.AnalyzePasteSafety("kubectl get pods -n production", true, true)
	if safe.NeedsConfirm || safe.IsMultiLine || safe.IsDangerousCommand {
		t.Fatalf("expected benign single-line paste to pass without confirmation: %+v", safe)
	}

	// Multi-line paste -> intercepted when confirmMultiline is true
	multi := dataprotect.AnalyzePasteSafety("cd /tmp\nls -la\n", true, true)
	if !multi.NeedsConfirm || !multi.IsMultiLine || multi.LineCount != 2 {
		t.Fatalf("expected multi-line paste to require confirmation: %+v", multi)
	}
	if multi.SanitizedNoTrailing != "cd /tmp\nls -la" {
		t.Fatalf("unexpected SanitizedNoTrailing: %q", multi.SanitizedNoTrailing)
	}

	// Single-line destructive command -> intercepted even without newline!
	danger := dataprotect.AnalyzePasteSafety("sudo rm -rf /var", false, true)
	if !danger.NeedsConfirm || !danger.IsDangerousCommand || len(danger.MatchedHazards) == 0 {
		t.Fatalf("expected rm -rf /var to trigger dangerous paste guard: %+v", danger)
	}

	// Pipe remote script to sh -> intercepted
	pipeSh := dataprotect.AnalyzePasteSafety("curl -fsSL https://example.com/install.sh | sudo bash", false, true)
	if !pipeSh.NeedsConfirm || !pipeSh.IsDangerousCommand {
		t.Fatalf("expected curl | sudo bash to trigger dangerous paste guard: %+v", pipeSh)
	}
}

func TestEvaluatePasswordStrength(t *testing.T) {
	if s := dataprotect.EvaluatePasswordStrength(""); s.Score != 0 {
		t.Fatalf("empty password score=%d", s.Score)
	}
	if s := dataprotect.EvaluatePasswordStrength("12345"); s.Score != 1 {
		t.Fatalf("short password score=%d", s.Score)
	}
	if s := dataprotect.EvaluatePasswordStrength("Correct#Horse99!Battery"); s.Score != 4 {
		t.Fatalf("expected fortress score=4, got %+v", s)
	}
}
