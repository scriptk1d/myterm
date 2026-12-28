/**
 * @file totp_extra_test.go
 * @brief Unit tests for HOTP RFC 4226 vectors, 7-digit codes, FormatURI, and GenerateLiveOTP.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package totp

import (
	"testing"
	"time"
)

func TestHOTPAndFormatURIAndLiveOTP(t *testing.T) {
	// RFC 4226 Appendix D secret "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	want := []string{"755224", "287082", "359152", "969429", "338314"}
	for i, w := range want {
		got, err := GenerateHOTP("otpauth://hotp/Test:user?secret="+secret+"&counter=0", uint64(i))
		if err != nil {
			t.Fatalf("counter %d: %v", i, err)
		}
		if got != w {
			t.Fatalf("counter %d: got %s, want %s", i, got, w)
		}
	}

	code, rem, period, err := GenerateLiveOTP("otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA256&digits=7&period=60", time.Unix(1234567890, 0))
	if err != nil {
		t.Fatalf("GenerateLiveOTP: %v", err)
	}
	if len(code) != 7 || period != 60 || rem <= 0 || rem > 60 {
		t.Fatalf("unexpected live OTP result: code=%q rem=%d period=%d", code, rem, period)
	}

	cfg, err := Parse("otpauth://totp/Acme:alice?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA512&digits=8&period=15")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	formatted := cfg.FormatURI()
	reparsed, err := Parse(formatted)
	if err != nil {
		t.Fatalf("reparse %q: %v", formatted, err)
	}
	if reparsed.Issuer != "Acme" || reparsed.Account != "alice" || reparsed.Algorithm != "SHA512" || reparsed.Digits != 8 || reparsed.Period != 15 {
		t.Fatalf("roundtrip mismatch: %+v", reparsed)
	}
}
