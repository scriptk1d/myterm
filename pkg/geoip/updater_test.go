// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package geoip

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestUpdateOnlineFailsClosedWhenChecksumReturns500(t *testing.T) {
	validMMDB := buildSyntheticMMDB()
	sentinel := []byte("existing-on-disk-mmdb-sentinel")

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": "202612290001",
				"assets": []map[string]any{
					{"name": "Country.mmdb", "browser_download_url": srv.URL + "/Country.mmdb"},
					{"name": "Country.mmdb.sha256sum", "browser_download_url": srv.URL + "/Country.mmdb.sha256sum"},
				},
			})
		case "/Country.mmdb":
			_, _ = w.Write(validMMDB)
		case "/Country.mmdb.sha256sum":
			http.Error(w, "upstream checksum failure", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dbPath := filepath.Join(t.TempDir(), "Country.mmdb")
	if err := os.WriteFile(dbPath, sentinel, 0o644); err != nil {
		t.Fatalf("seed existing DB: %v", err)
	}
	mgr := NewManager(dbPath)

	if _, err := mgr.UpdateOnline(context.Background(), UpdateOptions{
		APIURL:     srv.URL + "/api/latest",
		HTTPClient: srv.Client(),
	}); err == nil {
		t.Fatal("expected UpdateOnline error when advertised .sha256sum returns HTTP 500")
	}

	got, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatalf("read existing DB: %v", err)
	}
	if !bytes.Equal(got, sentinel) {
		t.Fatalf("on-disk Country.mmdb was modified after checksum failure: got %q, want %q", got, sentinel)
	}
}
