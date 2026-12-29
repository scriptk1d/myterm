// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file updater.go
 * @brief Online GeoIP MMDB updater supporting Loyalsoldier/geoip GitHub Releases
 *        (with automatic Country.mmdb.sha256sum verification) and custom MMDB mirrors,
 *        pre-swap MMDB binary validation, and atomic file replacement.
 * @ingroup geoip
 */
package geoip

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const maxGeoIPDownloadBytes = int64(128 << 20) // 128 MiB hard cap

// UpdateProgress reports streaming download and validation progress to the UI.
type UpdateProgress struct {
	Downloaded int64
	Total      int64
	Percent    float64
	Stage      string // "resolving", "downloading", "verifying", "reloading"
}

// UpdateOptions configures online GeoIP MMDB update behavior.
type UpdateOptions struct {
	// SourceURL overrides the MMDB download URL. When empty or matching DefaultLoyalsoldierDownloadURL,
	// the updater queries Loyalsoldier/geoip's GitHub Releases API first (falling back to direct URL).
	SourceURL string
	// APIURL overrides the GitHub Releases API endpoint in unit tests.
	APIURL string
	// HTTPClient overrides the default HTTP client.
	HTTPClient *http.Client
	// OnProgress is invoked periodically during download and verification.
	OnProgress func(UpdateProgress)
}

// UpdateResult summarizes a completed GeoIP database update.
type UpdateResult struct {
	Meta           DBMeta
	SHA256Verified bool
	DBPath         string
}

type githubReleaseInfo struct {
	TagName     string `json:"tag_name"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// UpdateOnline downloads, verifies (SHA-256 + MMDB header parse), atomically installs,
// and hot-reloads the GeoIP MMDB database into Manager m.
func (m *Manager) UpdateOnline(ctx context.Context, opts UpdateOptions) (UpdateResult, error) {
	if m == nil {
		return UpdateResult{}, errors.New("geoip: nil manager")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}
	emit := func(p UpdateProgress) {
		if opts.OnProgress != nil {
			opts.OnProgress(p)
		}
	}

	emit(UpdateProgress{Stage: "resolving"})
	downloadURL, checksumURL, versionTag := resolveGeoIPSource(ctx, client, opts)
	if strings.TrimSpace(downloadURL) == "" {
		return UpdateResult{}, errors.New("geoip: empty download URL")
	}

	// Enforce SHA-256 verification whenever a checksum URL is advertised or configured.
	expectedSHA := ""
	if checksumURL != "" {
		sha, err := fetchSHA256Sum(ctx, client, checksumURL)
		if err != nil {
			return UpdateResult{}, fmt.Errorf("geoip: fetch checksum from %s: %w", checksumURL, err)
		}
		expectedSHA = sha
	}

	// Stream MMDB payload to a temporary file beside dbPath so os.Rename is atomic on the same filesystem.
	dbPath := m.DBPath()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return UpdateResult{}, fmt.Errorf("geoip: create dir: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("geoip: build request: %w", err)
	}
	req.Header.Set("User-Agent", "myterm-geoip-updater")

	resp, err := client.Do(req)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("geoip: download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return UpdateResult{}, fmt.Errorf("geoip: HTTP %d from %s", resp.StatusCode, downloadURL)
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(dbPath), "Country.mmdb.*.tmp")
	if err != nil {
		return UpdateResult{}, fmt.Errorf("geoip: create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxGeoIPDownloadBytes+1)
	total := resp.ContentLength
	buf := make([]byte, 64*1024)
	var written int64
	lastEmit := time.Time{}

	for {
		n, rErr := limited.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > maxGeoIPDownloadBytes {
				_ = tmpFile.Close()
				return UpdateResult{}, errors.New("geoip: downloaded file exceeds 128 MiB limit")
			}
			if _, wErr := tmpFile.Write(buf[:n]); wErr != nil {
				_ = tmpFile.Close()
				return UpdateResult{}, fmt.Errorf("geoip: write temp file: %w", wErr)
			}
			_, _ = hasher.Write(buf[:n])
			if time.Since(lastEmit) >= 80*time.Millisecond || rErr == io.EOF {
				pct := 0.0
				if total > 0 {
					pct = float64(written) * 100.0 / float64(total)
					if pct > 100 {
						pct = 100
					}
				}
				emit(UpdateProgress{
					Downloaded: written,
					Total:      total,
					Percent:    pct,
					Stage:      "downloading",
				})
				lastEmit = time.Now()
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			_ = tmpFile.Close()
			return UpdateResult{}, fmt.Errorf("geoip: stream read error: %w", rErr)
		}
	}
	if err := tmpFile.Close(); err != nil {
		return UpdateResult{}, fmt.Errorf("geoip: close temp file: %w", err)
	}

	emit(UpdateProgress{Downloaded: written, Total: total, Percent: 100, Stage: "verifying"})
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	shaVerified := false
	if expectedSHA != "" {
		if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
			return UpdateResult{}, fmt.Errorf("geoip: SHA-256 mismatch (got %s, want %s)", actualSHA[:12], expectedSHA[:12])
		}
		shaVerified = true
	}

	// Validate the downloaded MMDB binary BEFORE replacing the live file.
	parsed, err := OpenMMDB(tmpPath)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("geoip: invalid MMDB file: %w", err)
	}
	mm := parsed.Metadata()
	if versionTag == "" && mm.BuildEpoch > 0 {
		versionTag = time.Unix(int64(mm.BuildEpoch), 0).UTC().Format("2006-01-02")
	}
	meta := DBMeta{
		Version:      versionTag,
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
		SourceURL:    downloadURL,
		SHA256:       actualSHA,
		FileSize:     written,
		DatabaseType: mm.DatabaseType,
		BuildEpoch:   mm.BuildEpoch,
		NodeCount:    mm.NodeCount,
	}

	emit(UpdateProgress{Downloaded: written, Total: total, Percent: 100, Stage: "reloading"})
	if err := os.Rename(tmpPath, dbPath); err != nil {
		return UpdateResult{}, fmt.Errorf("geoip: atomic install failed: %w", err)
	}
	cleanupTmp = false
	_ = writeSidecarMeta(metaPathForDB(dbPath), meta)

	m.mu.Lock()
	m.db = parsed
	m.meta = meta
	m.loadErr = ""
	m.cache = make(map[netip.Addr]Info, 128)
	m.mu.Unlock()

	return UpdateResult{
		Meta:           meta,
		SHA256Verified: shaVerified,
		DBPath:         dbPath,
	}, nil
}

func resolveGeoIPSource(ctx context.Context, client *http.Client, opts UpdateOptions) (downloadURL, checksumURL, versionTag string) {
	custom := strings.TrimSpace(opts.SourceURL)
	useDefaultAPI := custom == "" || custom == DefaultLoyalsoldierDownloadURL
	if useDefaultAPI {
		apiURL := strings.TrimSpace(opts.APIURL)
		if apiURL == "" {
			apiURL = DefaultLoyalsoldierAPIURL
		}
		if dl, cs, tag, ok := queryLoyalsoldierRelease(ctx, client, apiURL); ok {
			return dl, cs, tag
		}
		return DefaultLoyalsoldierDownloadURL, DefaultLoyalsoldierDownloadURL + ".sha256sum", ""
	}
	// Custom URL: if it ends with .mmdb, opportunistically try .sha256sum companion if hosted.
	cs := ""
	if strings.HasSuffix(strings.ToLower(custom), ".mmdb") && strings.Contains(strings.ToLower(custom), "loyalsoldier") {
		cs = custom + ".sha256sum"
	}
	return custom, cs, ""
}

func queryLoyalsoldierRelease(ctx context.Context, client *http.Client, apiURL string) (dlURL, csURL, tag string, ok bool) {
	apiCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(apiCtx, http.MethodGet, apiURL, nil)
	if err != nil {
		return "", "", "", false
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "myterm-geoip-updater")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", false
	}
	var rel githubReleaseInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return "", "", "", false
	}
	for _, a := range rel.Assets {
		switch a.Name {
		case "Country.mmdb":
			dlURL = a.BrowserDownloadURL
		case "Country.mmdb.sha256sum":
			csURL = a.BrowserDownloadURL
		}
	}
	if dlURL == "" {
		return "", "", "", false
	}
	return dlURL, csURL, strings.TrimSpace(rel.TagName), true
}

func fetchSHA256Sum(ctx context.Context, client *http.Client, checksumURL string) (string, error) {
	cCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cCtx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "myterm-geoip-updater")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 || len(fields[0]) != 64 {
		return "", errors.New("invalid sha256sum format")
	}
	h := strings.ToLower(fields[0])
	if _, err := hex.DecodeString(h); err != nil {
		return "", err
	}
	return h, nil
}
