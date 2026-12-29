// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file supplier.go
 * @brief 4-Tier multi-architecture agent payload supplier (Embedded Core -> Content-Addressed Disk Cache ->
 *        Offline Embedded-Source Zero-CGO Synthesis -> Release / Intranet Mirror Fetch) supporting 17 OS/CPU targets.
 * @ingroup remoteagent
 */
package remoteagent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"myterm/pkg/sysfallback"
)

//go:embed agent_src/*.go
var embeddedAgentSrcFS embed.FS

//go:embed prebuilt/*
var embeddedPrebuiltFS embed.FS

// PrebuiltSourceHashFilename stores the 16-hex-char SHA-256 source digest inside pkg/remoteagent/prebuilt/.
const PrebuiltSourceHashFilename = "SOURCE_HASH.txt"

// DefaultReleaseBaseURL is the fallback release download prefix for exotic architectures on machines without Go installed.
const DefaultReleaseBaseURL = "https://github.com/scriptk1d/myterm/releases/latest/download"

// PayloadResult describes a resolved gzip-compressed static agent binary ready for fileless injection.
type PayloadResult struct {
	Target   AgentTarget
	GzipData []byte
	Origin   string // "embedded", "disk-cache", "local-go-synth", "remote-mirror"
	SHA256   string
}

// Supplier resolves and caches compressed static agent binaries across all 17 supported OS/Arch targets.
type Supplier struct {
	mu             sync.Mutex
	memCache       map[string]PayloadResult
	buildLocks     map[string]*sync.Mutex
	cacheRoot      string
	releaseBaseURL string
	disableNet     bool
	srcHashOnce    sync.Once
	srcHashVal     string
}

var defaultSupplier = NewSupplier("")

// DefaultSupplier returns the process-wide multi-arch agent supplier.
func DefaultSupplier() *Supplier {
	return defaultSupplier
}

// NewSupplier creates a multi-arch agent payload supplier rooted at cacheRoot (defaults to <UserCacheDir>/myterm/agents).
func NewSupplier(cacheRoot string) *Supplier {
	if strings.TrimSpace(cacheRoot) == "" {
		if base, err := os.UserCacheDir(); err == nil && base != "" {
			cacheRoot = filepath.Join(base, "myterm", "agents")
		} else {
			cacheRoot = filepath.Join(os.TempDir(), "myterm-agents-cache")
		}
	}
	mirror := strings.TrimSpace(os.Getenv("MYTERM_AGENT_MIRROR"))
	if mirror == "" {
		mirror = DefaultReleaseBaseURL
	}
	return &Supplier{
		memCache:       make(map[string]PayloadResult),
		buildLocks:     make(map[string]*sync.Mutex),
		cacheRoot:      cacheRoot,
		releaseBaseURL: strings.TrimRight(mirror, "/"),
	}
}

// SetDisableNetwork toggles Tier-4 HTTP release fallback (useful in deterministic offline unit tests).
func (s *Supplier) SetDisableNetwork(disable bool) {
	s.mu.Lock()
	s.disableNet = disable
	s.mu.Unlock()
}

// ComputeSourceHashFromFS computes a deterministic 16-hex-char SHA-256 fingerprint over all .go files in dir inside fsys.
func ComputeSourceHashFromFS(fsys fs.FS, dir string) (string, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		_, _ = h.Write([]byte(name + "\x00"))
		p := name
		if dir != "." && dir != "" {
			p = dir + "/" + name
		}
		b, rErr := fs.ReadFile(fsys, p)
		if rErr != nil {
			return "", rErr
		}
		_, _ = h.Write(b)
		_, _ = h.Write([]byte{0})
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8]), nil
}

// ComputeSourceHashFromDir computes the canonical 16-hex-char SHA-256 fingerprint over all .go files in dir on disk.
func ComputeSourceHashFromDir(dir string) (string, error) {
	return ComputeSourceHashFromFS(os.DirFS(dir), ".")
}

// EmbeddedPrebuiltSourceHash returns the source digest stamped into pkg/remoteagent/prebuilt/SOURCE_HASH.txt at build time.
func EmbeddedPrebuiltSourceHash() string {
	b, err := embeddedPrebuiltFS.ReadFile("prebuilt/" + PrebuiltSourceHashFilename)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// SourceHash computes a deterministic 16-hex-char SHA-256 fingerprint over all embedded agent_src/*.go files.
func (s *Supplier) SourceHash() string {
	s.srcHashOnce.Do(func() {
		s.srcHashVal, _ = ComputeSourceHashFromFS(embeddedAgentSrcFS, "agent_src")
	})
	return s.srcHashVal
}

func (s *Supplier) embeddedPrebuiltMatchesSource() bool {
	stamp := EmbeddedPrebuiltSourceHash()
	return stamp != "" && stamp == s.SourceHash()
}

func (s *Supplier) targetLock(key string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	lk, ok := s.buildLocks[key]
	if !ok {
		lk = &sync.Mutex{}
		s.buildLocks[key] = lk
	}
	return lk
}

// Resolve locates or synthesizes the gzip-compressed static agent payload for target.
func (s *Supplier) Resolve(ctx context.Context, target AgentTarget) (PayloadResult, error) {
	key := target.Key()

	s.mu.Lock()
	if hit, ok := s.memCache[key]; ok {
		s.mu.Unlock()
		return hit, nil
	}
	s.mu.Unlock()

	lk := s.targetLock(key)
	lk.Lock()
	defer lk.Unlock()

	s.mu.Lock()
	if hit, ok := s.memCache[key]; ok {
		s.mu.Unlock()
		return hit, nil
	}
	disableNet := s.disableNet
	releaseURL := s.releaseBaseURL
	s.mu.Unlock()

	// Tier 1: Embedded prebuilt payload (verified against embedded agent_src/*.go SHA-256 digest)
	if s.embeddedPrebuiltMatchesSource() {
		if data, err := embeddedPrebuiltFS.ReadFile("prebuilt/" + target.ArtifactName()); err == nil && len(data) > 64 {
			if verifyCompressedExecutable(data) == nil {
				res := makePayloadResult(target, data, "embedded")
				s.storeMem(key, res)
				return res, nil
			}
		}
	}

	// Tier 2: Content-addressed persistent disk cache (<UserCacheDir>/myterm/agents/v1-<srcHash>/myterm-agent-<os>-<arch>.gz)
	cacheDir := filepath.Join(s.cacheRoot, "v1-"+s.SourceHash())
	cacheFile := filepath.Join(cacheDir, target.ArtifactName())
	if data, err := os.ReadFile(cacheFile); err == nil && len(data) > 64 {
		if verifyCompressedExecutable(data) == nil {
			res := makePayloadResult(target, data, "disk-cache")
			s.storeMem(key, res)
			return res, nil
		}
	}

	// Tier 3: Offline On-Demand Zero-CGO Synthesis from embedded 100%-stdlib agent_src/*.go
	var synthErr error
	if goBin := locateGoToolchain(); goBin != "" {
		gzData, err := s.synthesizeWithGo(ctx, goBin, target)
		if err == nil {
			_ = writeCacheFileAtomic(cacheDir, cacheFile, gzData)
			res := makePayloadResult(target, gzData, "local-go-synth")
			s.storeMem(key, res)
			return res, nil
		}
		synthErr = err
	}

	// Tier 4: Remote Release / Intranet Mirror Fetch (MYTERM_AGENT_MIRROR or GitHub Releases)
	if !disableNet && releaseURL != "" {
		gzData, err := fetchRemoteAgentPayload(ctx, releaseURL, target.ArtifactName())
		if err == nil {
			_ = writeCacheFileAtomic(cacheDir, cacheFile, gzData)
			res := makePayloadResult(target, gzData, "remote-mirror")
			s.storeMem(key, res)
			return res, nil
		}
		if synthErr != nil {
			return PayloadResult{}, fmt.Errorf("remoteagent: failed to resolve %s (local synth: %v; mirror fetch: %v)", key, synthErr, err)
		}
		return PayloadResult{}, fmt.Errorf("remoteagent: failed to fetch %s payload: %w", key, err)
	}

	if synthErr != nil {
		return PayloadResult{}, fmt.Errorf("remoteagent: local zero-cgo synthesis for %s failed: %w", key, synthErr)
	}
	return PayloadResult{}, fmt.Errorf("remoteagent: no prebuilt payload or local Go toolchain available for %s", key)
}

func (s *Supplier) storeMem(key string, res PayloadResult) {
	s.mu.Lock()
	s.memCache[key] = res
	s.mu.Unlock()
}

func makePayloadResult(target AgentTarget, gzData []byte, origin string) PayloadResult {
	sum := sha256.Sum256(gzData)
	return PayloadResult{
		Target:   target,
		GzipData: gzData,
		Origin:   origin,
		SHA256:   hex.EncodeToString(sum[:]),
	}
}

func writeCacheFileAtomic(dir, targetPath string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".agent-cache-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, targetPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// locateGoToolchain discovers a working go binary on developer, CI, or sandbox workstations.
func locateGoToolchain() string {
	if envBin := strings.TrimSpace(os.Getenv("MYTERM_GO_BIN")); envBin != "" {
		if st, err := os.Stat(envBin); err == nil && !st.IsDir() {
			return envBin
		}
	}
	if p, err := exec.LookPath("go"); err == nil && p != "" {
		return p
	}
	exeName := "go"
	if runtime.GOOS == "windows" {
		exeName = "go.exe"
	}
	candidates := []string{
		filepath.Join("/usr/local/go/bin", exeName),
		filepath.Join("/usr/local/gosdk/go/bin", exeName),
		filepath.Join("/opt/homebrew/bin", exeName),
		filepath.Join("/tmp/gosdk/go/bin", exeName),
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates,
			filepath.Join(home, "sdk", "go", "bin", exeName),
			filepath.Join(home, ".local", "go", "bin", exeName),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

// synthesizeWithGo extracts embedded agent_src/*.go into an isolated temp workspace and cross-compiles a stripped static ELF/Mach-O.
func (s *Supplier) synthesizeWithGo(ctx context.Context, goBin string, target AgentTarget) ([]byte, error) {
	tmpDir, err := os.MkdirTemp("", "myterm-agent-synth-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte("module mytermagent\n\ngo 1.22\n"), 0o644); err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(embeddedAgentSrcFS, "agent_src")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		b, rErr := embeddedAgentSrcFS.ReadFile("agent_src/" + e.Name())
		if rErr != nil {
			return nil, rErr
		}
		if wErr := os.WriteFile(filepath.Join(tmpDir, e.Name()), b, 0o644); wErr != nil {
			return nil, wErr
		}
	}

	outBin := filepath.Join(tmpDir, "myterm-agent")
	buildCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	cmd := exec.CommandContext(buildCtx, goBin,
		"build",
		"-tags", "myterm_agent_standalone",
		"-trimpath",
		"-ldflags=-s -w",
		"-o", outBin,
		".",
	)
	sysfallback.HideSubprocessWindow(cmd)
	cmd.Dir = tmpDir
	env := append([]string{}, os.Environ()...)
	env = append(env,
		"CGO_ENABLED=0",
		"GOOS="+target.GOOS,
		"GOARCH="+target.GOARCH,
	)
	if target.GOARM != "" {
		env = append(env, "GOARM="+target.GOARM)
	}
	if target.GOMIPS != "" {
		env = append(env, "GOMIPS="+target.GOMIPS)
	}
	if target.GOMIPS64 != "" {
		env = append(env, "GOMIPS64="+target.GOMIPS64)
	}
	cmd.Env = env

	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go build %s: %w (%s)", target.Key(), err, strings.TrimSpace(stderr.String()))
	}

	rawELF, err := os.ReadFile(outBin)
	if err != nil {
		return nil, err
	}
	var gzBuf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := gzw.Write(rawELF); err != nil {
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}
	return gzBuf.Bytes(), nil
}

func validateHTTPSAgentURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid agent download URL: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return fmt.Errorf("refusing non-HTTPS agent download URL %q", rawURL)
	}
	return nil
}

var remoteAgentHTTPClient = &http.Client{
	Timeout: 25 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
			return errors.New("refusing redirect to non-HTTPS agent mirror URL")
		}
		return nil
	},
}

func fetchHTTPSBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if err := validateHTTPSAgentURL(rawURL); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "myterm-AgentSupplier/2.4.0 (+https://github.com/scriptk1d)")

	resp, err := remoteAgentHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response from %s exceeds %d bytes", rawURL, maxBytes)
	}
	return data, nil
}

func parseExpectedAgentSHA256(manifest []byte, artifactName string) (string, error) {
	for _, line := range strings.Split(string(manifest), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hashTok := strings.ToLower(strings.TrimSpace(fields[0]))
		nameTok := strings.TrimPrefix(strings.TrimSpace(fields[1]), "*")
		nameTok = filepath.Base(nameTok)
		if nameTok == artifactName {
			if len(hashTok) != 64 {
				return "", fmt.Errorf("invalid SHA-256 digest length for %s", artifactName)
			}
			if _, err := hex.DecodeString(hashTok); err != nil {
				return "", fmt.Errorf("invalid SHA-256 hex digest for %s: %w", artifactName, err)
			}
			return hashTok, nil
		}
	}
	return "", fmt.Errorf("artifact %s missing from SHA-256 manifest", artifactName)
}

func fetchRemoteAgentPayload(ctx context.Context, baseURL, artifactName string) ([]byte, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if err := validateHTTPSAgentURL(baseURL + "/" + artifactName); err != nil {
		return nil, err
	}

	var manifest []byte
	var mErr error
	for _, sumName := range []string{"myterm-agent-SHA256SUMS.txt", "SHA256SUMS.txt"} {
		manifest, mErr = fetchHTTPSBytes(ctx, baseURL+"/"+sumName, 1<<20)
		if mErr == nil && len(manifest) > 0 {
			break
		}
	}
	if len(manifest) == 0 {
		return nil, fmt.Errorf("failed to fetch mandatory SHA-256 manifest for %s: %v", artifactName, mErr)
	}
	wantHex, err := parseExpectedAgentSHA256(manifest, artifactName)
	if err != nil {
		return nil, err
	}

	data, err := fetchHTTPSBytes(ctx, baseURL+"/"+artifactName, 16<<20)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	gotHex := strings.ToLower(hex.EncodeToString(sum[:]))
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return nil, fmt.Errorf("SHA-256 mismatch for %s: got %s, expected %s", artifactName, gotHex, wantHex)
	}
	if err := verifyCompressedExecutable(data); err != nil {
		return nil, err
	}
	return data, nil
}

// verifyCompressedExecutable ensures data is valid gzip containing an ELF (\x7fELF) or Mach-O (\xcf\xfa\xed\xfe) executable header.
func verifyCompressedExecutable(gzData []byte) error {
	zr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return fmt.Errorf("invalid gzip agent payload: %w", err)
	}
	defer func() { _ = zr.Close() }()

	var magic [4]byte
	if _, err := io.ReadFull(zr, magic[:]); err != nil {
		return fmt.Errorf("truncated agent binary header: %w", err)
	}
	isELF := magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F'
	isMachO := (magic[0] == 0xcf && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe) ||
		(magic[0] == 0xfe && magic[1] == 0xed && magic[2] == 0xfa && magic[3] == 0xcf)
	if !isELF && !isMachO {
		return fmt.Errorf("unrecognized executable magic 0x%x", magic)
	}
	return nil
}
