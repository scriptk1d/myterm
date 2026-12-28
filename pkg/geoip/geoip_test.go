// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package geoip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
)

// buildSyntheticMMDB builds a minimal valid MMDB v2 (IPv4, 24-bit records) mapping:
//   - 0.0.0.0/1 (first bit = 0) -> SG ("Singapore")
//   - 128.0.0.0/1 (first bit = 1) -> US ("United States")
func buildSyntheticMMDB() []byte {
	var dataSec bytes.Buffer
	writeStr := func(b *bytes.Buffer, s string) {
		b.WriteByte(byte((2 << 5) | len(s)))
		b.WriteString(s)
	}
	writeMapHdr := func(b *bytes.Buffer, n int) {
		b.WriteByte(byte((7 << 5) | n))
	}
	writeUint := func(b *bytes.Buffer, typ byte, val uint64) {
		var tmp [8]byte
		binary.BigEndian.PutUint64(tmp[:], val)
		start := 0
		for start < 8 && tmp[start] == 0 {
			start++
		}
		n := 8 - start
		b.WriteByte(byte((typ << 5) | byte(n)))
		b.Write(tmp[start:])
	}

	// Record 0 at data offset 0: SG country record with localized en and zh-CN names
	sgOff := uint32(dataSec.Len())
	writeMapHdr(&dataSec, 1)
	writeStr(&dataSec, "country")
	writeMapHdr(&dataSec, 2)
	writeStr(&dataSec, "iso_code")
	writeStr(&dataSec, "SG")
	writeStr(&dataSec, "names")
	writeMapHdr(&dataSec, 2)
	writeStr(&dataSec, "en")
	writeStr(&dataSec, "Singapore")
	writeStr(&dataSec, "zh-CN")
	writeStr(&dataSec, "新加坡")

	// Record 1 at data offset usOff: {"country": {"iso_code": "US", "names": {"en": "United States"}}}
	usOff := uint32(dataSec.Len())
	writeMapHdr(&dataSec, 1)
	writeStr(&dataSec, "country")
	writeMapHdr(&dataSec, 2)
	writeStr(&dataSec, "iso_code")
	writeStr(&dataSec, "US")
	writeStr(&dataSec, "names")
	writeMapHdr(&dataSec, 1)
	writeStr(&dataSec, "en")
	writeStr(&dataSec, "United States")

	// 1-node search tree (24-bit records => 6 bytes/node):
	// bit 0 -> nodeCount + 16 + sgOff
	// bit 1 -> nodeCount + 16 + usOff
	const nodeCount = uint32(1)
	left := nodeCount + 16 + sgOff
	right := nodeCount + 16 + usOff

	var out bytes.Buffer
	out.Write([]byte{
		byte(left >> 16), byte(left >> 8), byte(left),
		byte(right >> 16), byte(right >> 8), byte(right),
	})
	// 16-byte null separator
	out.Write(make([]byte, 16))
	// Data section
	out.Write(dataSec.Bytes())
	// Metadata marker + metadata map
	out.Write(mmdbMetadataMarker)
	writeMapHdr(&out, 6)
	writeStr(&out, "binary_format_major_version")
	writeUint(&out, 5, 2)
	writeStr(&out, "binary_format_minor_version")
	writeUint(&out, 5, 0)
	writeStr(&out, "database_type")
	writeStr(&out, "GeoLite2-Country")
	writeStr(&out, "ip_version")
	writeUint(&out, 5, 4)
	writeStr(&out, "node_count")
	writeUint(&out, 6, uint64(nodeCount))
	writeStr(&out, "record_size")
	writeUint(&out, 5, 24)
	return out.Bytes()
}

func TestMMDBParseAndLookup(t *testing.T) {
	raw := buildSyntheticMMDB()
	db, err := ParseMMDB(raw)
	if err != nil {
		t.Fatalf("ParseMMDB failed: %v", err)
	}
	if db.Metadata().DatabaseType != "GeoLite2-Country" || db.Metadata().RecordSize != 24 {
		t.Fatalf("unexpected metadata: %+v", db.Metadata())
	}

	mgr := NewManager(filepath.Join(t.TempDir(), "Country.mmdb"))
	if mgr.HasDatabase() {
		t.Fatal("expected HasDatabase=false before loading")
	}
	if err := mgr.LoadBytes(raw, DBMeta{Version: "20261224"}); err != nil {
		t.Fatalf("LoadBytes failed: %v", err)
	}
	if !mgr.HasDatabase() {
		t.Fatal("expected HasDatabase=true after loading")
	}

	infoSG, ok := mgr.LookupString("1.1.1.1:443")
	if !ok || infoSG.Code != "SG" || !infoSG.FromMMDB {
		t.Fatalf("expected SG from MMDB for 1.1.1.1:443, got %+v (ok=%v)", infoSG, ok)
	}
	if got := infoSG.DisplayName("zh-CN"); got != "新加坡" {
		t.Fatalf("expected zh-CN name 新加坡, got %q", got)
	}

	infoUS, ok := mgr.LookupString("ssh://root@140.82.121.4:22")
	if !ok || infoUS.Code != "US" {
		t.Fatalf("expected US for 140.82.121.4, got %+v (ok=%v)", infoUS, ok)
	}
	if got := infoUS.DisplayName("zh-CN"); got != "美国" {
		t.Fatalf("expected fallback zh-CN name 美国, got %q", got)
	}
}

func TestSpecialIPAndExtractIP(t *testing.T) {
	mgr := NewManager(filepath.Join(t.TempDir(), "missing.mmdb"))
	cases := []struct {
		in   string
		code string
		ok   bool
	}{
		{"127.0.0.1:8080", "LO", true},
		{"::1", "LO", true},
		{"10.192.168.139", "LAN", true},
		{"192.168.1.10/24", "LAN", true},
		{"fc00::1", "LAN", true},
		{"100.64.10.2:51820", "CGNAT", true},
		{"fe80::1%eth0", "LL", true},
		{"224.0.0.251", "MC", true},
		{"example.com:443", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		info, ok := mgr.LookupString(tc.in)
		if ok != tc.ok || info.Code != tc.code {
			t.Fatalf("LookupString(%q) = (%+v, %v), want code=%q ok=%v", tc.in, info, ok, tc.code, tc.ok)
		}
	}

	if _, err := ParseMMDB([]byte("not an mmdb")); err == nil {
		t.Fatal("expected error for invalid MMDB bytes")
	}
	if _, ok := mgr.LookupAddr(netip.Addr{}); ok {
		t.Fatal("expected invalid netip.Addr to return ok=false")
	}
}

func TestUpdateOnlineWithSHA256AndCorruptionGuard(t *testing.T) {
	validMMDB := buildSyntheticMMDB()
	sumBytes := sha256.Sum256(validMMDB)
	validSHA := hex.EncodeToString(sumBytes[:])

	var serveCorruptSHA bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name":     "202612240016",
				"published_at": "2026-12-24T00:17:48Z",
				"assets": []map[string]any{
					{"name": "Country.mmdb", "browser_download_url": srv.URL + "/Country.mmdb"},
					{"name": "Country.mmdb.sha256sum", "browser_download_url": srv.URL + "/Country.mmdb.sha256sum"},
				},
			})
		case "/Country.mmdb":
			_, _ = w.Write(validMMDB)
		case "/Country.mmdb.sha256sum":
			if serveCorruptSHA {
				_, _ = w.Write([]byte("0000000000000000000000000000000000000000000000000000000000000000  Country.mmdb\n"))
			} else {
				_, _ = w.Write([]byte(validSHA + "  Country.mmdb\n"))
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dbPath := filepath.Join(t.TempDir(), "geoip", "Country.mmdb")
	mgr := NewManager(dbPath)

	res, err := mgr.UpdateOnline(context.Background(), UpdateOptions{
		APIURL:     srv.URL + "/api/latest",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("UpdateOnline failed: %v", err)
	}
	if !res.SHA256Verified || res.Meta.Version != "202612240016" {
		t.Fatalf("unexpected update result: %+v", res)
	}
	if info, ok := mgr.LookupString("1.1.1.1"); !ok || info.Code != "SG" {
		t.Fatalf("expected hot-reloaded lookup SG, got %+v (ok=%v)", info, ok)
	}

	// Corrupt checksum must fail closed and leave existing DB intact.
	serveCorruptSHA = true
	if _, err := mgr.UpdateOnline(context.Background(), UpdateOptions{
		APIURL:     srv.URL + "/api/latest",
		HTTPClient: srv.Client(),
	}); err == nil {
		t.Fatal("expected SHA-256 mismatch error")
	}
	if info, ok := mgr.LookupString("1.1.1.1"); !ok || info.Code != "SG" {
		t.Fatalf("expected existing DB to remain intact after failed update, got %+v", info)
	}

	// Reload from disk in a fresh Manager must recover persisted metadata and lookups.
	mgr2 := NewManager(dbPath)
	if !mgr2.HasDatabase() || mgr2.Status().Meta.Version != "202612240016" {
		t.Fatalf("expected persisted reload to succeed, status=%+v", mgr2.Status())
	}
}
