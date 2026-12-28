/**
 * @file argon2_interop_test.go
 * @brief Regression tests for libargon2 non-divisible memory/parallelism, KDBX 4.1 Argon2d interop, and KeePassXC OTP fields.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keepass

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

const kdbx41Argon2dP3NonDivB64 = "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"

func TestOpenRealKDBX41Argon2dNonDivisibleMemory(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(kdbx41Argon2dP3NonDivB64)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	info, err := InspectHeader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("InspectHeader: %v", err)
	}
	if info.FormatVersion() != "4.1" || info.KDF != KDFArgon2d || info.Cipher != CipherChaCha20 {
		t.Fatalf("unexpected header: v%s kdf=%s cipher=%s", info.FormatVersion(), info.KDF, info.Cipher)
	}

	db, err := Open(bytes.NewReader(raw), NewPasswordCredentials("KeePassXCTestPassword!2026"))
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	found := map[string]*Entry{}
	db.WalkEntries(func(_ string, e *Entry) bool {
		found[e.Title()] = e
		return true
	})
	if e, ok := found["Prod Bastion"]; !ok || e.Password() != "s3cr3t!" || !strings.Contains(e.TOTPSecret(), "algorithm=SHA256") {
		t.Fatalf("unexpected Prod Bastion entry: %+v", found["Prod Bastion"])
	}
	if e, ok := found["Legacy OTP"]; !ok || !strings.Contains(e.TOTPSecret(), "digits=8") || !strings.Contains(e.TOTPSecret(), "period=60") || !strings.Contains(e.TOTPSecret(), "algorithm=SHA256") {
		t.Fatalf("unexpected Legacy OTP TOTPSecret: %q", found["Legacy OTP"].TOTPSecret())
	}
}

func TestArgon2MatchesLibArgon2NonDivisibleAndEdgeCases(t *testing.T) {
	pw1 := sha256.Sum256([]byte("testpassword"))
	pw := sha256.Sum256(pw1[:])
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i)
	}

	cases := []struct {
		name string
		mode uint32
		ver  uint32
		time uint32
		mem  uint32
		par  uint8
		want string
	}{
		{"argon2d_v10_t2_m32_p1", argon2d, 0x10, 2, 32, 1, "baea1a0900fd73574a91c1c2c5a48d0f65713451e5fc9547e6c6d3a655eb6dbc"},
		{"argon2d_v10_t3_m64_p2", argon2d, 0x10, 3, 64, 2, "96ca642210417582ef71563a820dd92cd742e8f84b86132e3dc5628ceb8f2d4f"},
		{"argon2d_v13_t2_m65536_p3", argon2d, 0x13, 2, 65536, 3, "e4fdc092da1ae4dbe5fbaea8e885c5b83a52c43fb95a024c7bcc0def70c8b115"},
		{"argon2d_v13_t4_m65536_p6", argon2d, 0x13, 4, 65536, 6, "9aec58b800b6e0691f1ebda33bdd039b8bfc7234049c34116232b6057e95ef08"},
		{"argon2d_v13_t2_m65536_p8", argon2d, 0x13, 2, 65536, 8, "eea225d2cc9e9ff48c0c770823ad28015f66b339e7012a623155b53d73b651a7"},
		{"argon2d_v13_t2_m100000_p3", argon2d, 0x13, 2, 100000, 3, "935bb092afbcb8ba7b98cb8c631fec3b7845f75d4d2bc7d1e8c4b5c1fd4faf2d"},
		{"argon2id_v13_t2_m100000_p3", argon2id, 0x13, 2, 100000, 3, "f50e7b11421b9d8758b2387856754f71fb8ac0da27809b9f7b1f81834966b9a3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := deriveArgon2Key(tc.mode, tc.ver, pw[:], salt, nil, nil, tc.time, tc.mem, tc.par, 32)
			if err != nil {
				t.Fatal(err)
			}
			if gotHex := hex.EncodeToString(got); gotHex != tc.want {
				t.Fatalf("got %s, want %s", gotHex, tc.want)
			}
		})
	}
}

func TestEntryTOTPSecretAllFormats(t *testing.T) {
	eHex := NewEntry("HexOTP")
	eHex.SetField("TimeOtp-Secret-Hex", "48656c6c6f21deadbeef", true)
	eHex.SetField("TimeOtp-Length", "8", false)
	eHex.SetField("TimeOtp-Period", "60", false)
	eHex.SetField("TimeOtp-Algorithm", "HMAC-SHA-512", false)
	gotHex := eHex.TOTPSecret()
	if !strings.HasPrefix(gotHex, "otpauth://totp/") || !strings.Contains(gotHex, "algorithm=SHA512") || !strings.Contains(gotHex, "digits=8") || !strings.Contains(gotHex, "period=60") {
		t.Fatalf("unexpected hex otp uri: %q", gotHex)
	}

	eHOTP := NewEntry("HardwareToken")
	eHOTP.SetField("HmacOtp-Secret-Base32", "JBSWY3DPEHPK3PXP", true)
	eHOTP.SetField("HmacOtp-Counter", "7", false)
	gotHOTP := eHOTP.TOTPSecret()
	if !strings.HasPrefix(gotHOTP, "otpauth://hotp/") || !strings.Contains(gotHOTP, "counter=7") {
		t.Fatalf("unexpected hotp uri: %q", gotHOTP)
	}

	eLegacy := NewEntry("KeeOtp")
	eLegacy.SetField("TOTP Seed", "MFRGGZDFMZTWQ2LK", true)
	eLegacy.SetField("TOTP Settings", "15;8", false)
	gotLegacy := eLegacy.TOTPSecret()
	if !strings.Contains(gotLegacy, "period=15") || !strings.Contains(gotLegacy, "digits=8") {
		t.Fatalf("unexpected legacy KeeOtp uri: %q", gotLegacy)
	}
}
