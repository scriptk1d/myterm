/**
 * @file import_export_test.go
 * @brief Unit tests for keyring Live OTP helper and OTPAuth/CSV/JSON import/export.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keyring

import (
	"strings"
	"testing"
	"time"
)

func TestImportExportOTPAuthCSVJSON(t *testing.T) {
	entries := []Entry{
		{
			ID:          "11111111-1111-1111-1111-111111111111",
			Folder:      "Prod",
			Title:       "Bastion",
			Kind:        KindPassword,
			Username:    "ops",
			Password:    "p@ss",
			HostPattern: "ssh://bastion.example.com:22",
			Notes:       "primary host",
			TOTPSecret:  "otpauth://totp/Bastion:ops?secret=JBSWY3DPEHPK3PXP&issuer=Bastion&algorithm=SHA256&digits=8&period=30",
		},
		{
			ID:         "22222222-2222-2222-2222-222222222222",
			Folder:     "OTP",
			Title:      "GitHub",
			Kind:       KindOTP,
			Username:   "alice",
			TOTPSecret: "MFRGGZDFMZTWQ2LK",
		},
	}

	code, rem, period, err := GenerateLiveOTP(entries[0].TOTPSecret, time.Unix(1700000000, 0))
	if err != nil || len(code) != 8 || period != 30 || rem <= 0 || rem > 30 {
		t.Fatalf("GenerateLiveOTP failed: code=%q rem=%d period=%d err=%v", code, rem, period, err)
	}

	list := ExportOTPAuthList(entries)
	if !strings.Contains(list, "otpauth://totp/Bastion") || !strings.Contains(list, "otpauth://totp/GitHub") {
		t.Fatalf("unexpected otpauth export:\n%s", list)
	}
	importedOTP, err := ImportOTPAuthList(list)
	if err != nil || len(importedOTP) != 2 || importedOTP[0].Kind != KindOTP {
		t.Fatalf("ImportOTPAuthList failed: len=%d err=%v", len(importedOTP), err)
	}

	csvBytes, err := ExportCSV(entries)
	if err != nil {
		t.Fatalf("ExportCSV: %v", err)
	}
	importedCSV, err := ImportCSV(csvBytes)
	if err != nil || len(importedCSV) != 2 || importedCSV[0].Title != "Bastion" || importedCSV[1].Kind != KindOTP {
		t.Fatalf("ImportCSV (KeePassXC) failed: %+v err=%v", importedCSV, err)
	}

	chromeCSV := []byte("name,url,username,password,totp\nPortal,https://portal.example.com,bob,secret123,JBSWY3DPEHPK3PXP\n")
	importedChrome, err := ImportCSV(chromeCSV)
	if err != nil || len(importedChrome) != 1 || importedChrome[0].Title != "Portal" || importedChrome[0].TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("ImportCSV (Chrome/Bitwarden) failed: %+v err=%v", importedChrome, err)
	}

	jsonBytes, err := ExportJSON(entries)
	if err != nil {
		t.Fatalf("ExportJSON: %v", err)
	}
	importedJSON, err := ImportJSON(jsonBytes)
	if err != nil || len(importedJSON) != 2 || importedJSON[1].Kind != KindOTP {
		t.Fatalf("ImportJSON failed: %+v err=%v", importedJSON, err)
	}
}
