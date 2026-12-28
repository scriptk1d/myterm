/**
 * @file keepass_test.go
 * @brief Unit tests for RFC 9106 Argon2d/i/id, AES-KDF, keyfiles, KDBX 3.1 reader, and KDBX 4.x round-trips.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keepass

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestArgon2RFC9106Vectors(t *testing.T) {
	password := bytes.Repeat([]byte{0x01}, 32)
	salt := bytes.Repeat([]byte{0x02}, 16)
	secret := bytes.Repeat([]byte{0x03}, 8)
	aad := bytes.Repeat([]byte{0x04}, 12)

	cases := []struct {
		name string
		mode uint32
		want string
	}{
		{"Argon2d", argon2d, "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb"},
		{"Argon2i", argon2i, "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"},
		{"Argon2id", argon2id, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := deriveArgon2Key(tc.mode, argon2Version13, password, salt, secret, aad, 3, 32, 4, 32)
			if err != nil {
				t.Fatalf("deriveArgon2Key failed: %v", err)
			}
			gotHex := hex.EncodeToString(got)
			if gotHex != tc.want {
				t.Fatalf("%s mismatch:\n got: %s\nwant: %s", tc.name, gotHex, tc.want)
			}
		})
	}
}

func TestAESKDFDeterministic(t *testing.T) {
	comp := sha256.Sum256([]byte("composite-input"))
	seed := bytes.Repeat([]byte{0x42}, 32)
	k1, err := deriveAESKDF(comp, seed, 1000)
	if err != nil {
		t.Fatalf("deriveAESKDF failed: %v", err)
	}
	k2, err := deriveAESKDF(comp, seed, 1000)
	if err != nil {
		t.Fatalf("deriveAESKDF second call failed: %v", err)
	}
	if k1 != k2 {
		t.Fatal("AES-KDF output is not deterministic")
	}
	k3, err := deriveAESKDF(comp, seed, 1001)
	if err != nil {
		t.Fatalf("deriveAESKDF third call failed: %v", err)
	}
	if k1 == k3 {
		t.Fatal("AES-KDF output did not change with round count")
	}
}

func TestParseKeyFileFormats(t *testing.T) {
	raw32 := bytes.Repeat([]byte{0xab}, 32)
	sum := sha256.Sum256(raw32)
	hashAttr := strings.ToUpper(hex.EncodeToString(sum[:4]))
	hexStr := strings.ToUpper(hex.EncodeToString(raw32))

	xmlV2 := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<KeyFile>
  <Meta><Version>2.0</Version></Meta>
  <Key><Data Hash="%s">%s</Data></Key>
</KeyFile>`, hashAttr, hexStr)

	gotV2, err := ParseKeyFile([]byte(xmlV2))
	if err != nil || !bytes.Equal(gotV2, raw32) {
		t.Fatalf("XML v2.0 parse failed: err=%v got=%x", err, gotV2)
	}

	b64 := base64.StdEncoding.EncodeToString(raw32)
	xmlV1 := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<KeyFile>
  <Meta><Version>1.00</Version></Meta>
  <Key><Data>%s</Data></Key>
</KeyFile>`, b64)

	gotV1, err := ParseKeyFile([]byte(xmlV1))
	if err != nil || !bytes.Equal(gotV1, raw32) {
		t.Fatalf("XML v1.0 parse failed: err=%v got=%x", err, gotV1)
	}

	gotRaw, err := ParseKeyFile(raw32)
	if err != nil || !bytes.Equal(gotRaw, raw32) {
		t.Fatalf("raw 32-byte parse failed: err=%v got=%x", err, gotRaw)
	}

	gotHex, err := ParseKeyFile([]byte(hexStr))
	if err != nil || !bytes.Equal(gotHex, raw32) {
		t.Fatalf("64-byte ASCII hex parse failed: err=%v got=%x", err, gotHex)
	}

	arbitrary := []byte("arbitrary-keyfile-payload-content-for-sha256-fallback")
	wantFallback := sha256.Sum256(arbitrary)
	gotFallback, err := ParseKeyFile(arbitrary)
	if err != nil || !bytes.Equal(gotFallback, wantFallback[:]) {
		t.Fatalf("fallback SHA-256 parse failed: err=%v got=%x", err, gotFallback)
	}
}

func buildTestDatabase() *Database {
	db := NewDatabase("myterm-test-vault")
	db.Description = "Integration test vault"
	db.CustomData["env"] = "staging"

	prod := db.EnsureGroupPath("Production/SSH")
	e1 := NewEntry("web-01")
	e1.SetField("UserName", "deploy", false)
	e1.SetField("Password", "S3cr3t!Web#01", true)
	e1.SetField("URL", "ssh://web-01.example.internal:22", false)
	e1.SetField("Notes", "Primary web host", false)
	e1.SetField("otp", "JBSWY3DPEHPK3PXP", true)
	e1.SetField("CustomToken", "tok_live_987654321", true)
	e1.Tags = []string{"prod", "ssh"}
	e1.Attachments = []Attachment{
		{
			Name:      "id_ed25519",
			Data:      []byte("-----BEGIN OPENSSH PRIVATE KEY-----\ntestkeydata\n-----END OPENSSH PRIVATE KEY-----\n"),
			Protected: true,
		},
	}

	// History entry with protected password to verify zero inner stream drift.
	hist := *NewEntry("web-01")
	hist.SetField("UserName", "deploy", false)
	hist.SetField("Password", "OldP@ssword!BeforeRotation", true)
	e1.History = []Entry{hist}
	prod.Entries = append(prod.Entries, e1)

	apiGrp := db.EnsureGroupPath("Cloud/API")
	e2 := NewEntry("storage-ro")
	e2.SetField("UserName", "AKIAEXAMPLE123", false)
	e2.SetField("Password", "super-secret-api-key-value", true)
	e2.Tags = []string{"cloud", "api"}
	apiGrp.Entries = append(apiGrp.Entries, e2)

	return db
}

func assertDatabaseMatches(t *testing.T, got *Database) {
	t.Helper()
	if got.Name != "myterm-test-vault" {
		t.Fatalf("unexpected db name: %q", got.Name)
	}
	if got.CustomData["env"] != "staging" {
		t.Fatalf("unexpected custom data env: %q", got.CustomData["env"])
	}

	entries := make(map[string]struct {
		path string
		e    *Entry
	})
	got.WalkEntries(func(path string, e *Entry) bool {
		entries[e.Title()] = struct {
			path string
			e    *Entry
		}{path: path, e: e}
		return true
	})

	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}

	web := entries["web-01"]
	if web.path != "Production/SSH" {
		t.Fatalf("unexpected web-01 path: %q", web.path)
	}
	if web.e.Password() != "S3cr3t!Web#01" {
		t.Fatalf("web-01 password mismatch: %q", web.e.Password())
	}
	if web.e.TOTPSecret() != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("web-01 TOTP mismatch: %q", web.e.TOTPSecret())
	}
	if web.e.GetField("CustomToken") != "tok_live_987654321" {
		t.Fatalf("web-01 CustomToken mismatch: %q", web.e.GetField("CustomToken"))
	}
	if len(web.e.History) != 1 || web.e.History[0].Password() != "OldP@ssword!BeforeRotation" {
		t.Fatalf("web-01 history protected password mismatch: %+v", web.e.History)
	}
	if !strings.Contains(web.e.SSHPrivateKey(), "OPENSSH PRIVATE KEY") {
		t.Fatalf("web-01 SSH attachment missing: %q", web.e.SSHPrivateKey())
	}

	api := entries["storage-ro"]
	if api.path != "Cloud/API" {
		t.Fatalf("unexpected storage-ro path: %q", api.path)
	}
	if api.e.Password() != "super-secret-api-key-value" {
		t.Fatalf("storage-ro password mismatch (possible stream drift): %q", api.e.Password())
	}
}

func TestKDBX4RoundTripMatrix(t *testing.T) {
	keyFile := bytes.Repeat([]byte{0x5a}, 32)
	matrix := []struct {
		name  string
		opts  SaveOptions
		creds Credentials
	}{
		{
			name: "Argon2d_ChaCha20_PasswordOnly",
			opts: SaveOptions{
				MinorVersion:   0,
				Cipher:         CipherChaCha20,
				KDF:            KDFArgon2d,
				Compression:    true,
				InnerStreamID:  InnerStreamChaCha20,
				Argon2Memory:   64 * 1024,
				Argon2Iters:    2,
				Argon2Parallel: 2,
			},
			creds: NewPasswordCredentials("correct-horse-battery"),
		},
		{
			name: "Argon2id_AES256_PasswordAndKeyFile",
			opts: SaveOptions{
				MinorVersion:   1,
				Cipher:         CipherAES256,
				KDF:            KDFArgon2id,
				Compression:    true,
				InnerStreamID:  InnerStreamChaCha20,
				Argon2Memory:   64 * 1024,
				Argon2Iters:    2,
				Argon2Parallel: 2,
			},
			creds: NewCompositeCredentials("master-pass", keyFile),
		},
		{
			name: "AESKDF_Twofish_KeyFileOnly",
			opts: SaveOptions{
				MinorVersion:  0,
				Cipher:        CipherTwofish,
				KDF:           KDFAES,
				Compression:   false,
				InnerStreamID: InnerStreamSalsa20,
				AESRounds:     1000,
			},
			creds: NewKeyFileCredentials(keyFile),
		},
		{
			name: "Argon2d_AES256_EmptyPassword",
			opts: SaveOptions{
				MinorVersion:   0,
				Cipher:         CipherAES256,
				KDF:            KDFArgon2d,
				Compression:    true,
				InnerStreamID:  InnerStreamChaCha20,
				Argon2Memory:   64 * 1024,
				Argon2Iters:    1,
				Argon2Parallel: 1,
			},
			creds: NewPasswordCredentials(""),
		},
	}

	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			db := buildTestDatabase()
			var buf bytes.Buffer
			if err := Save(&buf, db, tc.creds, tc.opts); err != nil {
				t.Fatalf("Save failed: %v", err)
			}

			hdr, err := InspectHeader(bytes.NewReader(buf.Bytes()))
			if err != nil {
				t.Fatalf("InspectHeader failed: %v", err)
			}
			if hdr.MajorVersion != 4 || hdr.MinorVersion != tc.opts.MinorVersion {
				t.Fatalf("unexpected version: %s", hdr.FormatVersion())
			}
			if hdr.Cipher != tc.opts.Cipher {
				t.Fatalf("unexpected cipher: %q, want %q", hdr.Cipher, tc.opts.Cipher)
			}
			if hdr.KDF != tc.opts.KDF {
				t.Fatalf("unexpected KDF: %q, want %q", hdr.KDF, tc.opts.KDF)
			}

			opened, err := Open(bytes.NewReader(buf.Bytes()), tc.creds)
			if err != nil {
				t.Fatalf("Open failed: %v", err)
			}
			assertDatabaseMatches(t, opened)

			// Verify wrong password fails HMAC verification.
			if _, err := Open(bytes.NewReader(buf.Bytes()), NewPasswordCredentials("wrong-password-123")); err == nil {
				t.Fatal("expected error with wrong password")
			}
		})
	}
}

func TestKDBX31SynthesizedReader(t *testing.T) {
	pw := "kdbx31-test-pass"
	creds := NewPasswordCredentials(pw)
	compKey, err := DeriveCompositeKey(creds)
	if err != nil {
		t.Fatalf("DeriveCompositeKey: %v", err)
	}

	masterSeed := bytes.Repeat([]byte{0x11}, 32)
	transformSeed := bytes.Repeat([]byte{0x22}, 32)
	transformRounds := uint64(500)
	encIV := bytes.Repeat([]byte{0x33}, 16)
	protKey := bytes.Repeat([]byte{0x44}, 32)
	startBytes := bytes.Repeat([]byte{0x55}, 32)

	inner, err := newInnerStreamCipher(InnerStreamSalsa20, protKey)
	if err != nil {
		t.Fatalf("newInnerStreamCipher: %v", err)
	}
	secret := []byte("LegacyKDBX31Secret!")
	inner.XOR(secret)
	encSecret := base64.StdEncoding.EncodeToString(secret)

	ts := time.Date(2026, 12, 24, 6, 0, 0, 0, time.UTC).Format(time.RFC3339)
	xmlPayload := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta>
    <DatabaseName>legacy-31</DatabaseName>
    <Binaries>
      <Binary ID="0" Compressed="False">%s</Binary>
    </Binaries>
  </Meta>
  <Root>
    <Group>
      <Name>Root</Name>
      <Entry>
        <String><Key>Title</Key><Value>legacy-host</Value></String>
        <String><Key>UserName</Key><Value>admin</Value></String>
        <String><Key>Password</Key><Value Protected="True">%s</Value></String>
        <Binary><Key>note.txt</Key><Value Ref="0" /></Binary>
        <Times>
          <CreationTime>%s</CreationTime>
          <LastModificationTime>%s</LastModificationTime>
        </Times>
      </Entry>
    </Group>
  </Root>
</KeePassFile>`, base64.StdEncoding.EncodeToString([]byte("hello-kdbx31")), encSecret, ts, ts)

	gzXML, err := gzipCompress([]byte(xmlPayload))
	if err != nil {
		t.Fatalf("gzipCompress: %v", err)
	}

	var hashed bytes.Buffer
	_ = binary.Write(&hashed, binary.LittleEndian, uint32(0))
	hsum := sha256.Sum256(gzXML)
	hashed.Write(hsum[:])
	_ = binary.Write(&hashed, binary.LittleEndian, uint32(len(gzXML)))
	hashed.Write(gzXML)
	// Terminator block.
	_ = binary.Write(&hashed, binary.LittleEndian, uint32(1))
	hashed.Write(make([]byte, 32))
	_ = binary.Write(&hashed, binary.LittleEndian, uint32(0))

	plain := append(append([]byte(nil), startBytes...), hashed.Bytes()...)

	transformed, err := deriveAESKDF(compKey, transformSeed, transformRounds)
	if err != nil {
		t.Fatalf("deriveAESKDF: %v", err)
	}
	mh := sha256.New()
	mh.Write(masterSeed)
	mh.Write(transformed[:])
	var masterKey [32]byte
	mh.Sum(masterKey[:0])

	ciphertext, err := outerEncrypt(CipherUUIDAES256, masterKey, encIV, plain)
	if err != nil {
		t.Fatalf("outerEncrypt: %v", err)
	}

	var fileBuf bytes.Buffer
	_ = binary.Write(&fileBuf, binary.LittleEndian, kdbxSig1)
	_ = binary.Write(&fileBuf, binary.LittleEndian, kdbxSig2)
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&fileBuf, binary.LittleEndian, kdbxMajor3)

	writeHdr3 := func(id byte, data []byte) {
		fileBuf.WriteByte(id)
		_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(len(data)))
		fileBuf.Write(data)
	}
	writeHdr3(hdrCipherID, CipherUUIDAES256[:])
	var comp [4]byte
	binary.LittleEndian.PutUint32(comp[:], compressionGZip)
	writeHdr3(hdrCompressionFlags, comp[:])
	writeHdr3(hdrMasterSeed, masterSeed)
	writeHdr3(hdrTransformSeed, transformSeed)
	var roundsBytes [8]byte
	binary.LittleEndian.PutUint64(roundsBytes[:], transformRounds)
	writeHdr3(hdrTransformRounds, roundsBytes[:])
	writeHdr3(hdrEncryptionIV, encIV)
	writeHdr3(hdrProtectedKey, protKey)
	writeHdr3(hdrStreamStartBytes, startBytes)
	var innerID [4]byte
	binary.LittleEndian.PutUint32(innerID[:], InnerStreamSalsa20)
	writeHdr3(hdrInnerStreamID, innerID[:])
	fileBuf.WriteByte(hdrEnd)
	_ = binary.Write(&fileBuf, binary.LittleEndian, uint16(0))
	fileBuf.Write(ciphertext)

	db, err := Open(bytes.NewReader(fileBuf.Bytes()), creds)
	if err != nil {
		t.Fatalf("Open KDBX 3.1 failed: %v", err)
	}
	if db.Header.FormatVersion() != "3.1" || db.Name != "legacy-31" {
		t.Fatalf("unexpected KDBX 3.1 metadata: ver=%s name=%q", db.Header.FormatVersion(), db.Name)
	}
	if len(db.Root.Entries) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(db.Root.Entries))
	}
	e := db.Root.Entries[0]
	if e.Password() != "LegacyKDBX31Secret!" {
		t.Fatalf("KDBX 3.1 password mismatch: %q", e.Password())
	}
	if len(e.Attachments) != 1 || string(e.Attachments[0].Data) != "hello-kdbx31" {
		t.Fatalf("KDBX 3.1 attachment mismatch: %+v", e.Attachments)
	}
	if e.CreatedAt.Year() != 2026 || e.CreatedAt.Month() != time.December || e.CreatedAt.Day() != 24 {
		t.Fatalf("KDBX 3.1 ISO-8601 timestamp mismatch: %v", e.CreatedAt)
	}
}
