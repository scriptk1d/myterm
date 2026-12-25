// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
package dataprotect

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestRedactAndStripURIEdgeCases(t *testing.T) {
	// Fast-path bypasses: empty, no scheme, no '@' or '?'
	for _, raw := range []string{"", "localhost:22", "ssh://example.com:22/path"} {
		if got := RedactURI(raw); got != raw {
			t.Fatalf("RedactURI(%q) = %q, want unchanged", raw, got)
		}
		if got := StripURISecrets(raw); got != raw {
			t.Fatalf("StripURISecrets(%q) = %q, want unchanged", raw, got)
		}
	}

	// Empty username with password: :secret@host
	anon := "redis://:hunter2@10.0.0.5:6379/0?token=tok123&db=0"
	redAnon := RedactURI(anon)
	if strings.Contains(redAnon, "hunter2") || strings.Contains(redAnon, "tok123") {
		t.Fatalf("RedactURI leaked secret in %q", redAnon)
	}
	if !strings.Contains(redAnon, ":"+MaskedPlaceholder+"@") {
		t.Fatalf("expected masked empty-user password in %q", redAnon)
	}
	stripAnon := StripURISecrets(anon)
	if strings.Contains(stripAnon, "hunter2") || strings.Contains(stripAnon, "tok123") || strings.Contains(stripAnon, "@") {
		t.Fatalf("StripURISecrets did not fully strip anon userinfo/token: %q", stripAnon)
	}

	// Non-sensitive query parameter and username-only userinfo remain unchanged
	benign := "ssh://alice@host.example.com:2222?timeout=10&mode=ro"
	if got := RedactURI(benign); got != benign {
		t.Fatalf("RedactURI altered benign URI: got %q want %q", got, benign)
	}
	if got := StripURISecrets(benign); got != benign {
		t.Fatalf("StripURISecrets altered benign URI: got %q want %q", got, benign)
	}

	// Invalid URI fallback triggers regex password redaction
	malformed := "ssh://admin:s3cr3t@[invalid-host"
	redMalformed := RedactURI(malformed)
	if strings.Contains(redMalformed, "s3cr3t") {
		t.Fatalf("RedactURI leaked password in malformed URI: %q", redMalformed)
	}
	stripMalformed := StripURISecrets(malformed)
	if strings.Contains(stripMalformed, "s3cr3t") {
		t.Fatalf("StripURISecrets leaked password in malformed URI: %q", stripMalformed)
	}

	// Suffix-based sensitive query keys (_password, _secret, _token, _apikey)
	suffixed := "https://api.example.com/v1?db_password=p1&svc_secret=s2&my_token=t3&x_apikey=k4&page=2"
	stripped := StripURISecrets(suffixed)
	for _, leak := range []string{"p1", "s2", "t3", "k4"} {
		if strings.Contains(stripped, leak) {
			t.Fatalf("StripURISecrets leaked %q in %q", leak, stripped)
		}
	}
	if !strings.Contains(stripped, "page=2") {
		t.Fatalf("StripURISecrets dropped benign param page=2: %q", stripped)
	}
}

func TestRedactURICacheEvictionAndConcurrency(t *testing.T) {
	// Exercise the 2048-entry bounded cache eviction and concurrent read/write safety.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				uri := fmt.Sprintf("ssh://user:pass-%d-%d@10.0.%d.%d:22?token=tok-%d", id, i, id, i%250, i)
				out := RedactURI(uri)
				if strings.Contains(out, fmt.Sprintf("pass-%d-%d", id, i)) {
					t.Errorf("concurrent RedactURI leaked password: %q", out)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestRedactSensitiveBytes(t *testing.T) {
	// Short and clean fast-path slices return original content unchanged.
	short := []byte("abc")
	if got := RedactSensitiveBytes(short); !bytes.Equal(got, short) {
		t.Fatalf("short slice changed: %q", got)
	}
	clean := []byte("compiling pkg/wireguard/server.go (0 errors, 12ms)")
	if got := RedactSensitiveBytes(clean); !bytes.Equal(got, clean) {
		t.Fatalf("clean slice changed: %q", got)
	}
	// Candidate char '=' present, but no sensitive key name -> flags == 0 fast path.
	benignKV := []byte("width=1920 height=1080 ratio=16:9")
	if got := RedactSensitiveBytes(benignKV); !bytes.Equal(got, benignKV) {
		t.Fatalf("benign KV slice changed: %q", got)
	}

	cases := []struct {
		name string
		in   string
		leak string
		want string
	}{
		{
			name: "bearer_header",
			in:   "Authorization: Bearer abcDEF123.xyz-456_789==",
			leak: "abcDEF123",
			want: "[REDACTED]",
		},
		{
			name: "pem_private_key",
			in:   "-----BEGIN EC PRIVATE KEY-----\nMIGHAgEAMBMG\n-----END EC PRIVATE KEY-----",
			leak: "MIGHAgEAMBMG",
			want: "[REDACTED PRIVATE KEY BLOCK]",
		},
		{
			name: "aws_access_key",
			in:   "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
			leak: "AKIAIOSFODNN7EXAMPLE",
			want: "[REDACTED_AWS_KEY]",
		},
		{
			name: "uri_userinfo",
			in:   "postgres://admin:SuperSecret99@db.internal:5432/app",
			leak: "SuperSecret99",
			want: "[REDACTED]@",
		},
		{
			name: "jwt_token",
			in:   "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			leak: "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
			want: "[REDACTED]",
		},
		{
			name: "kv_password",
			in:   "PASSWORD=VerySecretValue",
			leak: "VerySecretValue",
			want: "PASSWORD=[REDACTED]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := string(RedactSensitiveBytes([]byte(tc.in)))
			if strings.Contains(out, tc.leak) {
				t.Fatalf("leak %q remained in %q", tc.leak, out)
			}
			if !strings.Contains(out, tc.want) {
				t.Fatalf("expected marker %q in %q", tc.want, out)
			}
		})
	}
}

func TestContainsFoldTokenEdgeCases(t *testing.T) {
	if containsFoldToken("ab", "token") {
		t.Fatal("expected false when haystack shorter than needle")
	}
	if !containsFoldToken("xxxBeArEr yyy", "bearer ") {
		t.Fatal("expected case-insensitive match for bearer")
	}
	if containsFoldToken("xxxBEACON yyy", "bearer ") {
		t.Fatal("expected false for partial prefix mismatch")
	}
}

func TestAnalyzePasteSafetyAndPasswordStrengthEdges(t *testing.T) {
	empty := AnalyzePasteSafety("", true, true)
	if empty.NeedsConfirm || empty.LineCount != 0 {
		t.Fatalf("unexpected empty paste assessment: %+v", empty)
	}
	// Trailing CRLF only, 1 logical line
	single := AnalyzePasteSafety("ls -la\r\n", true, true)
	if !single.IsMultiLine || !single.HasTrailingNewline || single.LineCount != 1 {
		t.Fatalf("unexpected single-line CRLF assessment: %+v", single)
	}
	// Password strength levels 0..4
	if got := EvaluatePasswordStrength(""); got.Score != 0 || got.Label != "none" {
		t.Fatalf("empty pw: %+v", got)
	}
	if got := EvaluatePasswordStrength("ab1!"); got.Score != 1 || got.Label != "weak" {
		t.Fatalf("short pw: %+v", got)
	}
	if got := EvaluatePasswordStrength("abcdefghij"); got.Score != 2 || got.Label != "fair" {
		t.Fatalf("single-class pw: %+v", got)
	}
	if got := EvaluatePasswordStrength("Abcdefghij"); got.Score != 3 || got.Label != "strong" {
		t.Fatalf("strong pw: %+v", got)
	}
	if got := EvaluatePasswordStrength("Abcdefghij1234!"); got.Score != 4 || got.Label != "fortress" {
		t.Fatalf("fortress pw: %+v", got)
	}
}

func FuzzRedactSensitiveBytes(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890"))
	f.Add([]byte("postgres://user:pass@localhost:5432/db?token=secret&api_key=xyz"))
	f.Add([]byte("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"))
	f.Add([]byte("AKIAIOSFODNN7EXAMPLE password=foo"))
	f.Fuzz(func(t *testing.T, data []byte) {
		out := RedactSensitiveBytes(data)
		// Idempotence invariant: redacting an already-redacted slice must produce identical bytes.
		out2 := RedactSensitiveBytes(out)
		if !bytes.Equal(out, out2) {
			t.Fatalf("RedactSensitiveBytes is not idempotent: %q vs %q", out, out2)
		}
	})
}
