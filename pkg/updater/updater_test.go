// Copyright (c) 2026 scriptk1d. MIT NO Anthropic License.

package updater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"2.3.0", "2.3.0", 0},
		{"v2.3.0", "2.3.0", 0},
		{"v2.3.0", "v2.3.1", -1},
		{"2.3.0", "2.4.0", -1},
		{"2.4.0", "2.3.9", 1},
		{"2.3.0-beta.1", "2.3.0", -1},
		{"2.3.0", "2.3.0-rc.1", 1},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Fatalf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestCheckLatest_NoReleaseYet404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()

	res := CheckLatestWithConfig(context.Background(), "2.3.0", Config{
		APILatestURL: srv.URL + "/repos/scriptk1d/myterm/releases/latest",
		ReleasesURL:  DefaultReleasesURL,
		Client:       srv.Client(),
	})
	if res.Status != StatusNoReleaseYet {
		t.Fatalf("expected StatusNoReleaseYet on HTTP 404, got %q (%s)", res.Status, res.ErrorMessage)
	}
	if res.HTMLURL != DefaultReleasesURL {
		t.Fatalf("expected fallback HTMLURL %q, got %q", DefaultReleasesURL, res.HTMLURL)
	}
}

func TestCheckLatest_UpdateAvailableAndAssetMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tag_name": "v2.4.0",
			"name": "myterm v2.4.0",
			"body": "Multi-arch native release",
			"html_url": "https://github.com/scriptk1d/myterm/releases/tag/v2.4.0",
			"published_at": "2026-12-24T12:00:00Z",
			"assets": [
				{"name": "SHA256SUMS.txt", "browser_download_url": "https://github.com/scriptk1d/myterm/releases/download/v2.4.0/SHA256SUMS.txt", "size": 512},
				{"name": "mydeskd-linux-arm64", "browser_download_url": "https://github.com/scriptk1d/myterm/releases/download/v2.4.0/mydeskd-linux-arm64", "size": 102400},
				{"name": "myterm-v2.4.0-linux-arm64.tar.gz", "browser_download_url": "https://github.com/scriptk1d/myterm/releases/download/v2.4.0/myterm-v2.4.0-linux-arm64.tar.gz", "size": 18400000},
				{"name": "myterm-v2.4.0-windows-amd64-setup.exe", "browser_download_url": "https://github.com/scriptk1d/myterm/releases/download/v2.4.0/myterm-v2.4.0-windows-amd64-setup.exe", "size": 19200000}
			]
		}`))
	}))
	defer srv.Close()

	res := CheckLatestWithConfig(context.Background(), "v2.3.0", Config{
		APILatestURL: srv.URL + "/latest",
		GOOS:         "linux",
		GOARCH:       "arm64",
		Client:       srv.Client(),
	})
	if res.Status != StatusUpdateAvailable {
		t.Fatalf("expected StatusUpdateAvailable, got %q", res.Status)
	}
	if res.LatestVersion != "2.4.0" {
		t.Fatalf("expected LatestVersion 2.4.0, got %q", res.LatestVersion)
	}
	if res.AssetName != "myterm-v2.4.0-linux-arm64.tar.gz" {
		t.Fatalf("expected linux/arm64 myterm asset (not mydeskd), got %q", res.AssetName)
	}

	resSame := CheckLatestWithConfig(context.Background(), "2.4.0", Config{
		APILatestURL: srv.URL + "/latest",
		GOOS:         "windows",
		GOARCH:       "amd64",
		Client:       srv.Client(),
	})
	if resSame.Status != StatusUpToDate {
		t.Fatalf("expected StatusUpToDate, got %q", resSame.Status)
	}
	if resSame.AssetName != "myterm-v2.4.0-windows-amd64-setup.exe" {
		t.Fatalf("expected windows/amd64 setup asset, got %q", resSame.AssetName)
	}
}

func TestCheckLatest_RateLimitHTMLRedirectFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/latest":
			w.WriteHeader(http.StatusForbidden)
		case "/html/latest":
			w.Header().Set("Location", "https://github.com/scriptk1d/myterm/releases/tag/v2.5.1")
			w.WriteHeader(http.StatusFound)
		case "/html/unreleased":
			w.Header().Set("Location", "https://github.com/scriptk1d/myterm/releases")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	res := CheckLatestWithConfig(context.Background(), "2.3.0", Config{
		APILatestURL:  srv.URL + "/api/latest",
		HTMLLatestURL: srv.URL + "/html/latest",
		Client:        srv.Client(),
	})
	if res.Status != StatusUpdateAvailable || res.LatestVersion != "2.5.1" {
		t.Fatalf("expected HTML redirect fallback to detect v2.5.1, got status=%q ver=%q", res.Status, res.LatestVersion)
	}

	resNoRel := CheckLatestWithConfig(context.Background(), "2.3.0", Config{
		APILatestURL:  srv.URL + "/api/latest",
		HTMLLatestURL: srv.URL + "/html/unreleased",
		Client:        srv.Client(),
	})
	if resNoRel.Status != StatusNoReleaseYet {
		t.Fatalf("expected StatusNoReleaseYet when HTML redirects to /releases, got %q", resNoRel.Status)
	}
}
