// Copyright (c) 2026 scriptk1d. MIT NO Anthropic License.

/**
 * @file updater.go
 * @brief Non-blocking online GitHub Release update checker for scriptk1d/myterm with graceful
 *        unreleased-repository (HTTP 404) handling, rate-limit HTML redirect fallback, semantic
 *        version comparison, and OS/CPU platform asset selection.
 * @ingroup updater
 */
package updater

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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
	DefaultHTMLLatest  = "https://github.com/scriptk1d/myterm/releases/latest"
	DefaultTimeout     = 8 * time.Second
)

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
	Status           Status
	CurrentVersion   string
	LatestVersion    string
	ReleaseTitle     string
	ReleaseNotes     string
	Changelog        ParsedChangelog
	PublishedAt      string
	HTMLURL          string
	DownloadURL      string
	AssetName        string
	AssetSize        int64
	MatchedFormat    PackageFormat
	Candidates       []CandidateAsset
	NeedsAssetChoice bool
	ChecksumsURL     string
	Env              RuntimeEnv
	CheckedAt        string
	ErrorMessage     string
}

// Config configures the target endpoints for CheckLatestWithConfig (overridable in unit tests).
type Config struct {
	APILatestURL  string
	HTMLLatestURL string
	ReleasesURL   string
	GOOS          string
	GOARCH        string
	EnvOverride   *RuntimeEnv
	Client        *http.Client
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

// CheckLatest queries https://github.com/scriptk1d/myterm for the latest published release.
// Always invoke from a background goroutine so the UI thread never blocks on network I/O.
func CheckLatest(ctx context.Context, currentVersion string) Result {
	return CheckLatestWithConfig(ctx, currentVersion, Config{})
}

// CheckLatestWithConfig checks the configured release endpoints and compares against currentVersion.
func CheckLatestWithConfig(ctx context.Context, currentVersion string, cfg Config) Result {
	apiURL := strings.TrimSpace(cfg.APILatestURL)
	if apiURL == "" {
		apiURL = DefaultAPILatest
	}
	htmlURL := strings.TrimSpace(cfg.HTMLLatestURL)
	if htmlURL == "" {
		htmlURL = DefaultHTMLLatest
	}
	releasesURL := strings.TrimSpace(cfg.ReleasesURL)
	if releasesURL == "" {
		releasesURL = DefaultReleasesURL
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
		// Explicit GOOS/GOARCH test override without full EnvOverride
		env = RuntimeEnv{
			GOOS:   goos,
			GOARCH: goarch,
		}
	} else {
		env = DetectRuntimeEnvironment()
	}
	goos = env.GOOS
	goarch = env.GOARCH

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
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   err.Error(),
		}
	}
	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		if readErr != nil {
			return Result{
				Status:         StatusError,
				CurrentVersion: curNorm,
				HTMLURL:        releasesURL,
				CheckedAt:      nowText,
				ErrorMessage:   readErr.Error(),
			}
		}
		var payload githubReleasePayload
		if jErr := json.Unmarshal(bodyBytes, &payload); jErr != nil {
			return Result{
				Status:         StatusError,
				CurrentVersion: curNorm,
				HTMLURL:        releasesURL,
				CheckedAt:      nowText,
				ErrorMessage:   fmt.Sprintf("invalid release json: %v", jErr),
			}
		}
		tag := NormalizeVersion(payload.TagName)
		if tag == "" {
			return Result{
				Status:         StatusNoReleaseYet,
				CurrentVersion: curNorm,
				HTMLURL:        releasesURL,
				CheckedAt:      nowText,
			}
		}
		return buildComparisonResult(curNorm, tag, payload, releasesURL, env, nowText)

	case http.StatusNotFound:
		// Repository exists or has zero published GitHub Releases yet.
		return Result{
			Status:         StatusNoReleaseYet,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
		}

	case http.StatusForbidden, http.StatusTooManyRequests:
		// Fallback to unauthenticated GitHub HTML /releases/latest 302 redirect inspection.
		return checkViaHTMLRedirect(ctx, httpClient, curNorm, htmlURL, releasesURL, env, nowText)

	default:
		return Result{
			Status:         StatusError,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
			ErrorMessage:   fmt.Sprintf("HTTP %d", resp.StatusCode),
		}
	}
}

func checkViaHTMLRedirect(ctx context.Context, baseClient *http.Client, curNorm, htmlLatestURL, releasesURL string, env RuntimeEnv, nowText string) Result {
	noRedirectClient := *baseClient
	noRedirectClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, htmlLatestURL, nil)
	if err != nil {
		return Result{
			Status:         StatusError,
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
				TagName: "v" + tag,
				Name:    "myterm v" + tag,
				HTMLURL: fullHTML,
			}
			return buildComparisonResult(curNorm, tag, payload, releasesURL, env, nowText)
		}
	}
	// When no release has been published yet, GitHub redirects /releases/latest -> /releases.
	if strings.HasSuffix(strings.TrimRight(loc, "/"), "/releases") || resp.StatusCode == http.StatusOK {
		return Result{
			Status:         StatusNoReleaseYet,
			CurrentVersion: curNorm,
			HTMLURL:        releasesURL,
			CheckedAt:      nowText,
		}
	}
	return Result{
		Status:         StatusError,
		CurrentVersion: curNorm,
		HTMLURL:        releasesURL,
		CheckedAt:      nowText,
		ErrorMessage:   fmt.Sprintf("GitHub API rate-limited (HTTP %d)", resp.StatusCode),
	}
}

func buildComparisonResult(curNorm, latestNorm string, payload githubReleasePayload, fallbackURL string, env RuntimeEnv, nowText string) Result {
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
	res := Result{
		CurrentVersion: curNorm,
		LatestVersion:  latestNorm,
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
	if CompareVersions(curNorm, latestNorm) < 0 {
		res.Status = StatusUpdateAvailable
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

// CompareVersions returns -1 if a < b, 0 if a == b, and +1 if a > b according to SemVer precedence.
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
	return strings.Compare(pa.pre, pb.pre)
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
		// Reject explicitly mismatched architecture binaries.
		if !archMatched {
			hasOtherArch := strings.Contains(name, "arm64") || strings.Contains(name, "aarch64") ||
				strings.Contains(name, "amd64") || strings.Contains(name, "x86_64") ||
				strings.Contains(name, "riscv64") || strings.Contains(name, "386")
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
