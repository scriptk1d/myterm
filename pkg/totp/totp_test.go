package totp_test

import (
	"encoding/base32"
	"testing"
	"time"

	"myterm/pkg/totp"
)

func TestRFC6238VectorsAndOTPAuthURI(t *testing.T) {
	// RFC 6238 Appendix B test seed: ASCII "12345678901234567890"
	rfcSeed := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))

	code59, rem, err := totp.GenerateAt(rfcSeed, time.Unix(59, 0))
	if err != nil {
		t.Fatalf("GenerateAt(59): %v", err)
	}
	// RFC 6238 SHA1 8-digit at T=59 is 94287082, so 6-digit is 287082, remaining = 1s
	if code59 != "287082" || rem != 1 {
		t.Fatalf("unexpected 6-digit code at T=59: got %s (rem=%d), want 287082 (rem=1)", code59, rem)
	}

	uri := "otpauth://totp/myterm:ops@bastion?secret=" + rfcSeed + "&issuer=myterm&algorithm=SHA1&digits=8&period=30"
	cfg, err := totp.Parse(uri)
	if err != nil {
		t.Fatalf("Parse(otpauth): %v", err)
	}
	if cfg.Issuer != "myterm" || cfg.Account != "ops@bastion" || cfg.Digits != 8 {
		t.Fatalf("parsed metadata mismatch: %+v", cfg)
	}
	code8, _, err := cfg.GenerateAt(time.Unix(59, 0))
	if err != nil || code8 != "94287082" {
		t.Fatalf("expected RFC 6238 8-digit vector 94287082, got %q (err=%v)", code8, err)
	}

	if !totp.LooksLikeOTPChallenge("Verification code: ") || totp.LooksLikeOTPChallenge("Password: ") {
		t.Fatal("LooksLikeOTPChallenge classification mismatch")
	}
}
