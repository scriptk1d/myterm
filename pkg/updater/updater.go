// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d. MIT AND LicenseRef-MITNC-1.0.

/**
 * @file updater.go
 * @brief Non-blocking online GitHub Release update checker for scriptk1d/myterm supporting
 *        bidirectional Stable <-> Pre-release (Beta) channel switching, graceful unreleased
 *        repository (HTTP 404) handling, rate-limit HTML fallback, SemVer 2.0.0 comparison,
 *        and OS/CPU platform asset selection.
 * @ingroup updater
 */
package updater

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultOwner       = "scriptk1d"
	DefaultRepo        = "myterm"
	DefaultRepoURL     = "https://github.com/scriptk1d/myterm"
	DefaultReleasesURL = "https://github.com/scriptk1d/myterm/releases"
	DefaultAPILatest   = "https://api.github.com/repos/scriptk1d/myterm/releases/latest"
	DefaultAPIReleases = "https://api.github.com/repos/scriptk1d/myterm/releases?per_page=15"
	DefaultHTMLLatest  = "https://github.com/scriptk1d/myterm/releases/latest"
	DefaultTimeout     = 8 * time.Second
)

// Channel identifies whether update checks target formal Stable releases or include Pre-release (Beta) builds.
type Channel string

const (
	ChannelStable     Channel = "stable"
	ChannelPrerelease Channel = "prerelease"
)

// NormalizeChannel normalizes user or config channel strings to ChannelStable or ChannelPrerelease.
func NormalizeChannel(raw string) Channel {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "prerelease", "pre-release", "beta", "test", "testing", "preview", "rc", "nightly":
		return ChannelPrerelease
	default:
		return ChannelStable
	}
}

// IsPrereleaseVersion reports whether v carries a SemVer pre-release suffix (e.g. "2.3.4-beta.1").
func IsPrereleaseVersion(v string) bool {
	return parseSemver(v).pre != ""
}

// Status classifies the outcome of an online update check.
type Status string

const (
	StatusIdle            Status = "idle"
	StatusChecking        Status = "checking"
	StatusUpToDate        Status = "up_to_date"
	StatusUpdateAvailable Status = "update_available"
	StatusNoReleaseYet    Status = "no_release_yet"
	StatusError           Status = "error"
)

// ReleaseAsset describes a downloadable release artifact attached to a GitHub release.
type ReleaseAsset struct {
	Name        string `json:"name"`
	DownloadURL string `json:"browser_download_url"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
}

// Result holds the structured, UI-ready result of checking for the latest myterm release.
type Result struct {
	Status               Status
	Channel              Channel
	CurrentVersion       string
	LatestVersion        string
	Prerelease           bool
	IsChannelRollback    bool
	AltPrereleaseVersion string
	AltPrereleaseHTMLURL string
	ReleaseTitle         string
	ReleaseNotes         string
	Changelog            ParsedChangelog
	PublishedAt          string
	HTMLURL              string
	DownloadURL          string
	AssetName            string
	AssetSize            int64
	MatchedFormat        PackageFormat
	Candidates           []CandidateAsset
	NeedsAssetChoice     bool
	ChecksumsURL         string
	Env                  RuntimeEnv
	CheckedAt            string
	ErrorMessage         string
}

// Config configures the target endpoints and channel for CheckLatestWithConfig (overridable in unit tests).
type Config struct {
	APILatestURL   string
	APIReleasesURL string
	HTMLLatestURL  string
	ReleasesURL    string
	Channel        Channel
	GOOS           string
	GOARCH         string
	EnvOverride    *RuntimeEnv
	Client         *http.Client
}

type githubReleasePayload struct {
	TagName     string         `json:"tag_name"`
	Name        string         `json:"name"`
	Body        string         `json:"body"`
	HTMLURL     string         `json:"html_url"`
	PublishedAt string         `json:"published_at"`
	Draft       bool           `json:"draft"`
	Prerelease  bool           `json:"prerelease"`
	Assets      []ReleaseAsset `json:"assets"`
}

var htmlReleaseTagRe = regexp.MustCompile(`/releases/tag/(v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z._-]+)?)`)

// CheckLatest queries https://github.com/scriptk1d/myterm for the latest published stable release.
// Always invoke from a background goroutine so the UI thread never blocks on network I/O.
func CheckLatest(ctx context.Context, currentVersion string) Result {
	return CheckLatestWithConfig(ctx, currentVersion, Config{})
}

// CheckLatestWithConfig checks the configured release endpoints on the requested update channel
// and compares against currentVersion.
func CheckLatestWithConfig(ctx context.Context, currentVersion string, cfg Config) Result {
	ch := NormalizeChannel(string(cfg.Channel))
	releasesURL := strings.TrimSpace(cfg.ReleasesURL)
	if releasesURL == "" {
		releasesURL = DefaultReleasesURL
	}
	htmlURL := strings.TrimSpace(cfg.HTMLLatestURL)
	if htmlURL == "" {
		htmlURL = DefaultHTMLLatest
	}

	// Select primary API endpoint:
	// - Explicit APIReleasesURL takes top precedence when set.
	// - On ChannelStable, an explicit APILatestURL override (e.g. unit tests) is honored directly;
	//   in production (no overrides), DefaultAPIReleases (?per_page=15) is queried so a single API
	//   request resolves both the latest Stable release and any newer Pre-release hint.
	// - On ChannelPrerelease, DefaultAPIReleases is queried unless overridden by APIReleasesURL / APILatestURL.
	apiURL := strings.TrimSpace(cfg.APIReleasesURL)
	if apiURL == "" {
		if ch == ChannelStable && strings.TrimSpace(cfg.APILatestURL) != "" {
			apiURL = strings.TrimSpace(cfg.APILatestURL)
		} else if ch == ChannelPrerelease && strings.TrimSpace(cfg.APILatestURL) != "" {
			apiURL = strings.TrimSpace(cfg.APILatestURL)
		} else {
			apiURL = DefaultAPIReleases
		}
	}

	goos := strings.TrimSpace(cfg.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(cfg.GOARCH)
	var env RuntimeEnv
	if cfg.EnvOverride != nil {
		env = *cfg.EnvOverride
		if strings.TrimSpace(env.GOOS) == "" {
			env.GOOS = goos
		}
		if strings.TrimSpace(env.GOARCH) == "" {
			env.GOARCH = goarch
		}
	} else if strings.TrimSpace(cfg.GOOS) != "" || strings.TrimSpace(cfg.GOARCH) != "" {
		env = RuntimeEnv{
			GOOS:   goos,
			GOARCH: goarch,
		}
	} else {
		env = DetectRuntimeEnvironment()
	}

	curNorm := NormalizeVersion(currentVersion)
	nowText := time.Now().Format("15:04:05")

	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultTimeout)
		defer cancel()
	}

	httpClient := cfg.Client
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultTimeout}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "myterm-updater/"+curNorm)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := httpClient.Do(req)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		if readErr != nil {
			return Result{
				Status:         StatusError,
				Channel:        ch,
				CurrentVersion: curNorm,
				HTMLURL:        releasesURL,
				CheckedAt:      nowText,
				ErrorMessage:   readErr.Error(),
			}
		}
		releases, parseErr := decodeReleasePayloads(bodyBytes)
		if parseErr != nil {
			return Result{
				Status:         StatusError,
				Channel:        ch,
				CurrentVersion: curNorm,
				HTMLURL:        releasesURL,
				CheckedAt:      nowText,
				ErrorMessage:   fmt.Sprintf("invalid release json: %v", parseErr),
			}
		}
		chosen, altPreVer, altPreURL, ok := selectReleaseForChannel(releases, ch, curNorm)
		if !ok {
			return Result{
				Status:               StatusNoReleaseYet,
				Channel:              ch,
				CurrentVersion:       curNorm,
				AltPrereleaseVersion: altPreVer,
				AltPrereleaseHTMLURL: altPreURL,
				HTMLURL:              releasesURL,
				CheckedAt:            nowText,
			}
		}
		tag := NormalizeVersion(chosen.TagName)
		res := buildComparisonResult(curNorm, tag, chosen, ch, releasesURL, env, nowText)
		res.AltPrereleaseVersion = altPreVer
		res.AltPrereleaseHTMLURL = altPreURL
		return res

	case http.StatusNotFound:
		return Result{
			Status:         StatusNoReleaseYet,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
		}

	case http.StatusForbidden, http.StatusTooManyRequests:
		if ch == ChannelPrerelease {
			return checkPrereleaseViaHTMLPage(ctx, httpClient, curNorm, releasesURL, env, nowText)
		}
		return checkViaHTMLRedirect(ctx, httpClient, curNorm, ch, htmlURL, releasesURL, env, nowText)

	default:
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}
}

// decodeReleasePayloads accepts either a GitHub `/releases` JSON array or a `/releases/latest` single JSON object.
func decodeReleasePayloads(raw []byte) ([]githubReleasePayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty response body")
	}
	if trimmed[0] == '[' {
		var list []githubReleasePayload
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, err
		}
		return list, nil
	}
	var single githubReleasePayload
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, err
	}
	return []githubReleasePayload{single}, nil
}

func isPayloadPrerelease(p githubReleasePayload) bool {
	return p.Prerelease || IsPrereleaseVersion(p.TagName)
}

// selectReleaseForChannel picks the highest SemVer non-draft release matching ch, and when ch == ChannelStable
// also identifies any newer Pre-release build so the UI can offer a 1-click switch to the Beta channel.
func selectReleaseForChannel(list []githubReleasePayload, ch Channel, curNorm string) (chosen githubReleasePayload, altPreVer string, altPreURL string, ok bool) {
	var bestStable *githubReleasePayload
	var bestStableVer string
	var bestAny *githubReleasePayload
	var bestAnyVer string
	var bestPre *githubReleasePayload
	var bestPreVer string

	for i := range list {
		p := list[i]
		if p.Draft {
			continue
		}
		ver := NormalizeVersion(p.TagName)
		if ver == "" {
			continue
		}
		isPre := isPayloadPrerelease(p)
		if bestAny == nil || CompareVersions(bestAnyVer, ver) < 0 {
			cp := p
			bestAny = &cp
			bestAnyVer = ver
		}
		if isPre {
			if bestPre == nil || CompareVersions(bestPreVer, ver) < 0 {
				cp := p
				bestPre = &cp
				bestPreVer = ver
			}
		} else {
			if bestStable == nil || CompareVersions(bestStableVer, ver) < 0 {
				cp := p
				bestStable = &cp
				bestStableVer = ver
			}
		}
	}

	if ch == ChannelPrerelease {
		if bestAny == nil {
			return githubReleasePayload{}, "", "", false
		}
		return *bestAny, "", "", true
	}

	// ChannelStable: check if there is a pre-release strictly newer than both currentVersion and bestStableVer.
	if bestPre != nil {
		newerThanCur := curNorm == "" || CompareVersions(curNorm, bestPreVer) < 0
		newerThanStable := bestStable == nil || CompareVersions(bestStableVer, bestPreVer) < 0
		if newerThanCur && newerThanStable {
			altPreVer = bestPreVer
			altPreURL = strings.TrimSpace(bestPre.HTMLURL)
		}
	}
	if bestStable == nil {
		return githubReleasePayload{}, altPreVer, altPreURL, false
	}
	return *bestStable, altPreVer, altPreURL, true
}

func checkViaHTMLRedirect(ctx context.Context, baseClient *http.Client, curNorm string, ch Channel, htmlLatestURL, releasesURL string, env RuntimeEnv, nowText string) Result {
	noRedirectClient := *baseClient
	noRedirectClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, htmlLatestURL, nil)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	req.Header.Set("User-Agent", "myterm-updater/"+curNorm)
	resp, err := noRedirectClient.Do(req)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return Result{
			Status:         StatusNoReleaseYet,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
		}
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	const marker = "/releases/tag/"
	if idx := strings.Index(loc, marker); idx >= 0 {
		rawTag := loc[idx+len(marker):]
		if qIdx := strings.IndexAny(rawTag, "?#/"); qIdx >= 0 {
			rawTag = rawTag[:qIdx]
		}
		tag := NormalizeVersion(rawTag)
		if tag != "" {
			fullHTML := loc
			if strings.HasPrefix(fullHTML, "/") {
				fullHTML = "https://github.com" + fullHTML
			}
			payload := githubReleasePayload{
				TagName:    "v" + tag,
				Name:       "myterm v" + tag,
				HTMLURL:    fullHTML,
				Prerelease: IsPrereleaseVersion(tag),
			}
			return buildComparisonResult(curNorm, tag, payload, ch, releasesURL, env, nowText)
		}
	}
	if strings.HasSuffix(strings.TrimRight(loc, "/"), "/releases") || resp.StatusCode == http.StatusOK {
		return Result{
			Status:         StatusNoReleaseYet,
			Channel:        ch,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
		}
	}
	return Result{
		Status:         StatusError,
		Channel:        ch,
		CurrentVersion: curNorm,
		HTMLURL:        releasesURL,
		CheckedAt:      nowText,
		ErrorMessage:   fmt.Sprintf("GitHub API rate-limited (HTTP %d)", resp.StatusCode),
	}
}

// checkPrereleaseViaHTMLPage inspects the public /releases HTML index when the REST API is rate-limited
// on ChannelPrerelease (since /releases/latest 302-redirects only to stable releases).
func checkPrereleaseViaHTMLPage(ctx context.Context, httpClient *http.Client, curNorm, releasesURL string, env RuntimeEnv, nowText string) Result {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releasesURL, nil)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	req.Header.Set("User-Agent", "myterm-updater/"+curNorm)
	resp, err := httpClient.Do(req)
	if err != nil {
		return Result{
			Status:         StatusError,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return Result{
			Status:         StatusNoReleaseYet,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
		}
	}
	if resp.StatusCode != http.StatusOK || readErr != nil {
		return Result{
			Status:         StatusError,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   fmt.Sprintf("GitHub API rate-limited (HTTP %d)", resp.StatusCode),
		}
	}

	matches := htmlReleaseTagRe.FindAllStringSubmatch(string(bodyBytes), -1)
	bestTag := ""
	bestRawTag := ""
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		norm := NormalizeVersion(m[1])
		if norm == "" {
			continue
		}
		if bestTag == "" || CompareVersions(bestTag, norm) < 0 {
			bestTag = norm
			bestRawTag = m[1]
		}
	}
	if bestTag == "" {
		return Result{
			Status:         StatusNoReleaseYet,
			Channel:        ChannelPrerelease,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
		}
	}
	tagPage := strings.TrimRight(releasesURL, "/") + "/tag/" + bestRawTag
	payload := githubReleasePayload{
		TagName:    bestRawTag,
		Name:       "myterm v" + bestTag,
		HTMLURL:    tagPage,
		Prerelease: IsPrereleaseVersion(bestTag),
	}
	return buildComparisonResult(curNorm, bestTag, payload, ChannelPrerelease, releasesURL, env, nowText)
}

func buildComparisonResult(curNorm, latestNorm string, payload githubReleasePayload, ch Channel, fallbackURL string, env RuntimeEnv, nowText string) Result {
	pageURL := strings.TrimSpace(payload.HTMLURL)
	if pageURL == "" {
		pageURL = fallbackURL
	}
	pub := strings.TrimSpace(payload.PublishedAt)
	if len(pub) >= 10 {
		pub = pub[:10]
	}
	rawBody := strings.TrimSpace(payload.Body)
	parsedCL := ParseConciseChangelog(rawBody, latestNorm)
	notes := rawBody
	if len(notes) > 1200 {
		notes = strings.TrimSpace(notes[:1200]) + "..."
	}
	isPre := isPayloadPrerelease(payload) || IsPrereleaseVersion(latestNorm)
	res := Result{
		Channel:        ch,
		CurrentVersion: curNorm,
		LatestVersion:  latestNorm,
		Prerelease:     isPre,
		ReleaseTitle:   strings.TrimSpace(payload.Name),
		ReleaseNotes:   notes,
		Changelog:      parsedCL,
		PublishedAt:    pub,
		HTMLURL:        pageURL,
		DownloadURL:    pageURL,
		ChecksumsURL:   FindChecksumsAssetURL(payload.Assets),
		Env:            env,
		CheckedAt:      nowText,
	}
	if best, cands, needsChoice := MatchAssetsForEnvironment(payload.Assets, env); best != nil {
		if strings.TrimSpace(best.Asset.DownloadURL) != "" {
			res.DownloadURL = strings.TrimSpace(best.Asset.DownloadURL)
		}
		res.AssetName = best.Asset.Name
		res.AssetSize = best.Asset.Size
		res.MatchedFormat = best.Format
		res.Candidates = cands
		res.NeedsAssetChoice = needsChoice
	} else if bestFallback := SelectBestAssetForPlatform(payload.Assets, env.GOOS, env.GOARCH); bestFallback != nil {
		if strings.TrimSpace(bestFallback.DownloadURL) != "" {
			res.DownloadURL = strings.TrimSpace(bestFallback.DownloadURL)
		}
		res.AssetName = bestFallback.Name
		res.AssetSize = bestFallback.Size
	}

	cmp := CompareVersions(curNorm, latestNorm)
	if cmp < 0 {
		res.Status = StatusUpdateAvailable
	} else if cmp > 0 && ch == ChannelStable && IsPrereleaseVersion(curNorm) && !isPre && latestNorm != "" {
		// Running a Pre-release build (e.g. 2.3.4-beta.1) while explicitly switching to Stable channel (e.g. 2.3.3):
		// allow 1-click switch/rollback back to the latest Stable release!
		res.Status = StatusUpdateAvailable
		res.IsChannelRollback = true
	} else {
		res.Status = StatusUpToDate
	}
	return res
}

// NormalizeVersion strips leading "v"/"V" prefixes and whitespace (e.g. "v2.3.0" -> "2.3.0").
func NormalizeVersion(v string) string {
	s := strings.TrimSpace(v)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	return strings.TrimSpace(s)
}

type parsedSemver struct {
	nums [3]int
	pre  string
}

func parseSemver(v string) parsedSemver {
	clean := NormalizeVersion(v)
	if plus := strings.IndexByte(clean, '+'); plus >= 0 {
		clean = clean[:plus]
	}
	var pre string
	if dash := strings.IndexByte(clean, '-'); dash >= 0 {
		pre = clean[dash+1:]
		clean = clean[:dash]
	}
	parts := strings.Split(clean, ".")
	var out parsedSemver
	out.pre = pre
	for i := 0; i < len(parts) && i < 3; i++ {
		if n, err := strconv.Atoi(strings.TrimSpace(parts[i])); err == nil {
			out.nums[i] = n
		}
	}
	return out
}

// CompareVersions returns -1 if a < b, 0 if a == b, and +1 if a > b according to SemVer 2.0.0 §11 precedence.
func CompareVersions(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa.nums[i] < pb.nums[i] {
			return -1
		}
		if pa.nums[i] > pb.nums[i] {
			return 1
		}
	}
	// Stable release > pre-release with identical major.minor.patch.
	if pa.pre == "" && pb.pre == "" {
		return 0
	}
	if pa.pre != "" && pb.pre == "" {
		return -1
	}
	if pa.pre == "" && pb.pre != "" {
		return 1
	}
	return comparePrereleaseIdentifiers(pa.pre, pb.pre)
}

func comparePrereleaseIdentifiers(a, b string) int {
	if a == b {
		return 0
	}
	sa := strings.Split(a, ".")
	sb := strings.Split(b, ".")
	limit := len(sa)
	if len(sb) < limit {
		limit = len(sb)
	}
	for i := 0; i < limit; i++ {
		ia, ib := sa[i], sb[i]
		if ia == ib {
			continue
		}
		na, errA := parseDecimalIdentifier(ia)
		nb, errB := parseDecimalIdentifier(ib)
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
		case errA == nil && errB != nil:
			// SemVer 2.0.0 §11.4.3: numeric identifiers always have lower precedence than non-numeric identifiers.
			return -1
		case errA != nil && errB == nil:
			return 1
		default:
			return strings.Compare(ia, ib)
		}
	}
	if len(sa) < len(sb) {
		return -1
	}
	if len(sa) > len(sb) {
		return 1
	}
	return 0
}

func parseDecimalIdentifier(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit")
		}
	}
	return strconv.ParseUint(s, 10, 64)
}

// SelectBestAssetForPlatform chooses the highest-scoring release asset for goos/goarch.
func SelectBestAssetForPlatform(assets []ReleaseAsset, goos, goarch string) *ReleaseAsset {
	if len(assets) == 0 {
		return nil
	}
	goos = strings.ToLower(strings.TrimSpace(goos))
	goarch = strings.ToLower(strings.TrimSpace(goarch))

	bestScore := 0
	bestIdx := -1

	for i := range assets {
		name := strings.ToLower(strings.TrimSpace(assets[i].Name))
		if name == "" || strings.Contains(name, "sha256") || strings.HasSuffix(name, ".sig") || strings.HasSuffix(name, ".asc") {
			continue
		}
		// Prefer primary myterm desktop artifacts over standalone mydeskd relay daemon artifacts.
		if strings.HasPrefix(name, "mydeskd") {
			continue
		}

		score := 0
		switch goos {
		case "windows":
			if strings.Contains(name, "windows") || strings.Contains(name, "win") || strings.HasSuffix(name, ".exe") || strings.HasSuffix(name, ".msi") {
				score += 50
			} else {
				continue
			}
			if strings.Contains(name, "setup") || strings.HasSuffix(name, ".exe") {
				score += 10
			}
		case "darwin":
			if strings.Contains(name, "darwin") || strings.Contains(name, "macos") || strings.Contains(name, "osx") || strings.HasSuffix(name, ".dmg") || strings.HasSuffix(name, ".app.zip") {
				score += 50
			} else {
				continue
			}
			if strings.HasSuffix(name, ".dmg") {
				score += 15
			} else if strings.HasSuffix(name, ".app.zip") {
				score += 10
			}
		case "linux":
			if strings.Contains(name, "linux") || strings.HasSuffix(name, ".deb") || strings.HasSuffix(name, ".rpm") || strings.HasSuffix(name, ".appimage") {
				score += 50
			} else {
				continue
			}
			if strings.HasSuffix(name, ".tar.gz") || strings.HasSuffix(name, ".deb") {
				score += 10
			}
		default:
			if strings.Contains(name, goos) {
				score += 50
			} else {
				continue
			}
		}

		archMatched := false
		switch goarch {
		case "amd64":
			if strings.Contains(name, "amd64") || strings.Contains(name, "x86_64") || strings.Contains(name, "x64") {
				score += 35
				archMatched = true
			} else if goos == "darwin" && strings.Contains(name, "universal") {
				score += 30
				archMatched = true
			}
		case "arm64":
			if strings.Contains(name, "arm64") || strings.Contains(name, "aarch64") {
				score += 35
				archMatched = true
			} else if goos == "darwin" && strings.Contains(name, "universal") {
				score += 30
				archMatched = true
			}
		case "riscv64":
			if strings.Contains(name, "riscv64") {
				score += 35
				archMatched = true
			}
		case "loong64":
			if strings.Contains(name, "loong64") {
				score += 35
				archMatched = true
			}
		case "386":
			if strings.Contains(name, "386") || strings.Contains(name, "x86") && !strings.Contains(name, "x86_64") {
				score += 35
				archMatched = true
			}
		default:
			if strings.Contains(name, goarch) {
				score += 35
				archMatched = true
			}
		}
		if !archMatched {
			hasOtherArch := strings.Contains(name, "arm64") || strings.Contains(name, "aarch64") ||
				strings.Contains(name, "amd64") || strings.Contains(name, "x86_64") ||
				strings.Contains(name, "riscv64") || strings.Contains(name, "loong64") || strings.Contains(name, "386")
			if hasOtherArch {
				continue
			}
		}

		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}

	if bestIdx < 0 {
		return nil
	}
	cp := assets[bestIdx]
	return &cp
}
