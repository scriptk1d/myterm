/**
 * @file parser.go
 * @brief OpenSSH `~/.ssh/config` parser (with Include, Match host/all, wildcard inheritance, ProxyJump/ProxyCommand alias resolution, multi-IdentityFile, % tokens, IdentityAgent, CertificateFile, StrictHostKeyChecking, ConnectTimeout, and port forwards) and myterm URI converter.
 * @ingroup sshconfig
 */
package sshconfig

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"sync/atomic"
	"sync"
)

// ForwardSpec describes an OpenSSH `LocalForward`, `RemoteForward`, or `DynamicForward` directive.
type ForwardSpec struct {
	Type       string // "local", "remote", or "dynamic"
	BindAddr   string
	TargetAddr string
}

// HostEntry represents a concrete, non-wildcard host resolved from OpenSSH configuration.
type HostEntry struct {
	Alias                 string
	HostName              string
	User                  string
	Port                  int
	IdentityFile          string
	IdentityFiles         []string
	IdentitiesOnly        bool
	CertificateFile       string
	IdentityAgent         string
	ProxyJump             string
	ProxyURL              string
	ForwardAgent          bool
	Compression           bool
	StrictHostKeyChecking string
	ConnectTimeoutSec     int
	KeepaliveSec          int
	Forwards              []ForwardSpec
}

// DefaultConfigPath returns `~/.ssh/config`.
func DefaultConfigPath() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".ssh", "config")
	}
	return ""
}

// ToURI converts an OpenSSH HostEntry into a normalized `ssh://...` connection URI.
func (e HostEntry) ToURI() string {
	host := strings.TrimSpace(e.HostName)
	if host == "" {
		host = strings.TrimSpace(e.Alias)
	}
	port := e.Port
	if port <= 0 || port > 65535 {
		port = 22
	}
	user := strings.TrimSpace(e.User)
	if user == "" {
		user = currentSystemUsername()
	}

	q := url.Values{}
	if idFile := strings.TrimSpace(e.IdentityFile); idFile != "" {
		q.Set("auth_method", "key")
		q.Set("key_path", idFile)
	} else {
		q.Set("auth_method", "auto")
	}
	if certFile := strings.TrimSpace(e.CertificateFile); certFile != "" {
		q.Set("cert_path", certFile)
	}
	if idAgent := strings.TrimSpace(e.IdentityAgent); idAgent != "" {
		q.Set("identity_agent", idAgent)
	}
	if pu := strings.TrimSpace(e.ProxyURL); pu != "" && !strings.EqualFold(pu, "none") {
		q.Set("proxy_url", pu)
	}
	if pj := strings.TrimSpace(e.ProxyJump); pj != "" && !strings.EqualFold(pj, "none") {
		q.Set("jump_host", pj)
	}
	if e.ForwardAgent {
		q.Set("forward_agent", "true")
	}
	if policy := mapStrictHostKeyPolicy(e.StrictHostKeyChecking); policy != "" {
		q.Set("host_key_policy", policy)
	}
	if e.ConnectTimeoutSec > 0 {
		q.Set("connect_timeout", fmt.Sprintf("%ds", e.ConnectTimeoutSec))
	}
	if e.KeepaliveSec > 0 {
		q.Set("keepalive", fmt.Sprintf("%ds", e.KeepaliveSec))
	}

	u := &url.URL{
		Scheme:   "ssh",
		User:     url.User(user),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: q.Encode(),
	}
	return u.String()
}

func mapStrictHostKeyPolicy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "no", "off", "false":
		return "ignore"
	case "accept-new":
		return "tofu"
	case "yes", "on", "true":
		return "strict"
	default:
		return ""
	}
}

type rawHostBlock struct {
	patterns      []string
	opts          map[string]string
	identityFiles []string
	forwards      []ForwardSpec
	fromMatch     bool
}

const (
	maxSSHConfigIncludeDepth = 4
	maxSSHConfigOpenFiles    = 32
	maxSSHConfigFileBytes    = 2 << 20 // 2 MiB per config file
)

type cachedConfigFileStat struct {
	path      string
	mtimeNano int64
	size      int64
}

type sshConfigIncludeState struct {
	visitedStats []cachedConfigFileStat
	allowInclude bool
	openedFiles  int
	ancestors    map[string]bool
}

// ParseFile parses an OpenSSH config file (expanding top-level/in-block `Include` directives up to depth 4
// with cycle detection, regular-file checks, and a 32-file total open budget) and resolves concrete Host entries.
func ParseFile(configPath string) ([]HostEntry, error) {
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigPath()
	}
	st := &sshConfigIncludeState{
		allowInclude: true,
		ancestors:    make(map[string]bool),
	}
	blocks, err := loadBlocksRecursive(expandHome(configPath), 0, []string{"*"}, st)
	if err != nil {
		return nil, err
	}
	return resolveBlocks(blocks), nil
}

// ParseString parses OpenSSH configuration content from an in-memory string (pasted configs & tests).
// Local filesystem `Include` directives are disabled in ParseString so untrusted pasted snippets cannot probe local files.
func ParseString(content string, baseDir string) ([]HostEntry, error) {
	st := &sshConfigIncludeState{
		allowInclude: false,
		ancestors:    make(map[string]bool),
	}
	blocks, err := parseBlocksFromScanner(bufio.NewScanner(strings.NewReader(content)), baseDir, 0, []string{"*"}, st)
	if err != nil {
		return nil, err
	}
	return resolveBlocks(blocks), nil
}

func loadBlocksRecursive(filePath string, depth int, initialPatterns []string, st *sshConfigIncludeState) ([]rawHostBlock, error) {
	if depth > maxSSHConfigIncludeDepth || st == nil {
		return nil, nil
	}
	if st.openedFiles >= maxSSHConfigOpenFiles {
		return nil, fmt.Errorf("sshconfig: exceeded maximum included config file limit (%d)", maxSSHConfigOpenFiles)
	}
	canonical := filepath.Clean(filePath)
	if resolved, err := filepath.EvalSymlinks(filePath); err == nil && resolved != "" {
		canonical = resolved
	}
	if abs, err := filepath.Abs(canonical); err == nil {
		canonical = abs
	}
	if st.ancestors[canonical] {
		return nil, nil
	}
	fi, err := os.Stat(canonical)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("sshconfig: refusing non-regular config file %q", filePath)
	}
	if fi.Size() > maxSSHConfigFileBytes {
		return nil, fmt.Errorf("sshconfig: config file %q exceeds %d bytes", filePath, maxSSHConfigFileBytes)
	}

	f, err := os.Open(canonical)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	st.openedFiles++
	st.visitedStats = append(st.visitedStats, cachedConfigFileStat{
		path:      canonical,
		mtimeNano: fi.ModTime().UnixNano(),
		size:      fi.Size(),
	})
	st.ancestors[canonical] = true
	defer delete(st.ancestors, canonical)

	return parseBlocksFromScanner(bufio.NewScanner(f), filepath.Dir(canonical), depth, initialPatterns, st)
}

func parseBlocksFromScanner(sc *bufio.Scanner, baseDir string, depth int, initialPatterns []string, st *sshConfigIncludeState) ([]rawHostBlock, error) {
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var blocks []rawHostBlock
	initPats := append([]string(nil), initialPatterns...)
	if len(initPats) == 0 {
		initPats = []string{"*"}
	}
	cur := rawHostBlock{
		patterns: initPats,
		opts:     make(map[string]string),
	}
	flush := func() {
		if len(cur.opts) > 0 || len(cur.forwards) > 0 || len(cur.identityFiles) > 0 || len(cur.patterns) > 0 {
			blocks = append(blocks, cur)
		}
	}

	firstLine := true
	for sc.Scan() {
		rawLine := sc.Text()
		if firstLine {
			firstLine = false
			rawLine = strings.TrimPrefix(rawLine, "\uFEFF")
		}
		line := strings.TrimSpace(stripInlineComment(rawLine))
		if line == "" {
			continue
		}
		key, val := splitDirective(line)
		if key == "" || val == "" {
			continue
		}
		kl := strings.ToLower(key)
		switch kl {
		case "include":
			// Skip Include when disabled (ParseString) or inside an inactive/skipped Match block.
			if st == nil || !st.allowInclude || len(cur.patterns) == 0 {
				continue
			}
			enclosingPatterns := append([]string(nil), cur.patterns...)
			for _, tok := range splitConfigTokens(val) {
				globPat := expandHome(tok)
				if !filepath.IsAbs(globPat) && baseDir != "" {
					globPat = filepath.Join(baseDir, globPat)
				}
				matches, gErr := filepath.Glob(globPat)
				if gErr != nil {
					continue
				}
				for _, m := range matches {
					if st.openedFiles >= maxSSHConfigOpenFiles {
						break
					}
					// Inherit enclosing Host patterns for top-of-included-file directives so in-Host Includes do not leak globally.
					sub, sErr := loadBlocksRecursive(m, depth+1, enclosingPatterns, st)
					if sErr == nil {
						flush()
						blocks = append(blocks, sub...)
						cur = rawHostBlock{
							patterns: append([]string(nil), enclosingPatterns...),
							opts:     make(map[string]string),
						}
					}
				}
			}
		case "host":
			flush()
			cur = rawHostBlock{
				patterns: splitConfigTokens(val),
				opts:     make(map[string]string),
			}
		case "match":
			flush()
			// Support static `Match all`, `Match host <patterns>`, and `Match originalhost <patterns>`
			// while safely skipping dynamic `Match exec` / `Match user` / compound criteria.
			cur = rawHostBlock{
				patterns:  parseStaticMatchPatterns(val),
				opts:      make(map[string]string),
				fromMatch: true,
			}
		case "identityfile":
			if len(cur.patterns) > 0 {
				if idPath := unquote(val); idPath != "" {
					cur.identityFiles = append(cur.identityFiles, idPath)
					if _, exists := cur.opts[kl]; !exists {
						cur.opts[kl] = idPath
					}
				}
			}
		case "localforward":
			if len(cur.patterns) > 0 {
				if fw, ok := parseForwardDirective("local", val); ok {
					cur.forwards = append(cur.forwards, fw)
				}
			}
		case "remoteforward":
			if len(cur.patterns) > 0 {
				if fw, ok := parseForwardDirective("remote", val); ok {
					cur.forwards = append(cur.forwards, fw)
				}
			}
		case "dynamicforward":
			if len(cur.patterns) > 0 {
				if fw, ok := parseForwardDirective("dynamic", val); ok {
					cur.forwards = append(cur.forwards, fw)
				}
			}
		default:
			if len(cur.patterns) == 0 {
				continue
			}
			// OpenSSH first-match-wins within a block
			if _, exists := cur.opts[kl]; !exists {
				cur.opts[kl] = unquote(val)
			}
		}
	}
	flush()
	return blocks, sc.Err()
}

func parseStaticMatchPatterns(val string) []string {
	toks := splitConfigTokens(val)
	if len(toks) == 0 {
		return nil
	}
	first := strings.ToLower(toks[0])
	if first == "all" && len(toks) == 1 {
		return []string{"*"}
	}
	if len(toks) == 1 {
		if strings.HasPrefix(first, "host=") {
			toks = []string{"host", toks[0][len("host="):]}
			first = "host"
		} else if strings.HasPrefix(first, "originalhost=") {
			toks = []string{"originalhost", toks[0][len("originalhost="):]}
			first = "originalhost"
		}
	}
	if (first == "host" || first == "originalhost") && len(toks) == 2 {
		parts := strings.Split(toks[1], ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	// Skip dynamic/unsupported Match clauses (e.g., `Match exec ...`) safely.
	return nil
}

func parseForwardDirective(kind, raw string) (ForwardSpec, bool) {
	toks := splitConfigTokens(raw)
	if kind == "dynamic" {
		if len(toks) < 1 {
			return ForwardSpec{}, false
		}
		bind := normalizeBindSpec(toks[0])
		return ForwardSpec{Type: "dynamic", BindAddr: bind}, bind != ""
	}
	if len(toks) < 2 {
		return ForwardSpec{}, false
	}
	bind := normalizeBindSpec(toks[0])
	target := normalizeBindSpec(toks[1])
	return ForwardSpec{Type: kind, BindAddr: bind, TargetAddr: target}, bind != "" && target != ""
}

func normalizeBindSpec(tok string) string {
	s := strings.TrimSpace(tok)
	if s == "" {
		return ""
	}
	if _, err := strconv.Atoi(s); err == nil {
		return "127.0.0.1:" + s
	}
	return s
}

// ResolveProxyJumpFromFile resolves OpenSSH Host aliases inside jumpSpec against configPath
// (defaulting to ~/.ssh/config). Only hops matching a specific (non-catch-all) Host pattern
// are rewritten so raw IP/hostname jump specs are left untouched.
type cachedSSHConfigBlocks struct {
	rootMtimeNano int64
	rootSize      int64
	files         []cachedConfigFileStat
	blocks        []rawHostBlock
	validatedAt   time.Time
}

var (
	sshBlocksCacheMu    sync.RWMutex
	sshBlocksCache      = make(map[string]*cachedSSHConfigBlocks)
	sshBlocksParseCount atomic.Int64
)

// InvalidateConfigCache clears cached parsed OpenSSH config blocks.
func InvalidateConfigCache() {
	sshBlocksCacheMu.Lock()
	clear(sshBlocksCache)
	sshBlocksCacheMu.Unlock()
}

// ConfigCacheParseCount returns the cumulative number of full disk parses triggered by ResolveProxyJumpFromFile.
func ConfigCacheParseCount() int64 {
	return sshBlocksParseCount.Load()
}

func loadBlocksCached(configPath string) ([]rawHostBlock, error) {
	expanded := filepath.Clean(expandHome(configPath))
	if abs, err := filepath.Abs(expanded); err == nil {
		expanded = abs
	}
	rootFI, err := os.Stat(expanded)
	if err != nil {
		return nil, err
	}
	rootMtime := rootFI.ModTime().UnixNano()
	rootSize := rootFI.Size()

	sshBlocksCacheMu.RLock()
	ent := sshBlocksCache[expanded]
	sshBlocksCacheMu.RUnlock()
	if ent != nil && ent.rootMtimeNano == rootMtime && ent.rootSize == rootSize {
		allMatch := true
		for _, fs := range ent.files {
			fi, sErr := os.Stat(fs.path)
			if sErr != nil || fi.ModTime().UnixNano() != fs.mtimeNano || fi.Size() != fs.size {
				allMatch = false
				break
			}
		}
		if allMatch {
			return ent.blocks, nil
		}
	}

	sshBlocksCacheMu.Lock()
	defer sshBlocksCacheMu.Unlock()
	if ent = sshBlocksCache[expanded]; ent != nil && ent.rootMtimeNano == rootMtime && ent.rootSize == rootSize {
		allMatch := true
		for _, fs := range ent.files {
			fi, sErr := os.Stat(fs.path)
			if sErr != nil || fi.ModTime().UnixNano() != fs.mtimeNano || fi.Size() != fs.size {
				allMatch = false
				break
			}
		}
		if allMatch {
			return ent.blocks, nil
		}
	}

	st := &sshConfigIncludeState{
		allowInclude: true,
		ancestors:    make(map[string]bool),
	}
	blocks, err := loadBlocksRecursive(expanded, 0, []string{"*"}, st)
	if err != nil {
		return nil, err
	}
	sshBlocksParseCount.Add(1)
	if len(sshBlocksCache) >= 32 {
		clear(sshBlocksCache)
	}
	sshBlocksCache[expanded] = &cachedSSHConfigBlocks{
		rootMtimeNano: rootMtime,
		rootSize:      rootSize,
		files:         st.visitedStats,
		blocks:        blocks,
		validatedAt:   time.Now(),
	}
	return blocks, nil
}

func ResolveProxyJumpFromFile(jumpSpec, configPath string) string {
	trimmed := strings.TrimSpace(jumpSpec)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return trimmed
	}
	if strings.TrimSpace(configPath) == "" {
		configPath = DefaultConfigPath()
	}
	if strings.TrimSpace(configPath) == "" {
		return trimmed
	}
	blocks, err := loadBlocksCached(configPath)
	if err != nil || len(blocks) == 0 {
		return trimmed
	}
	return resolveProxyJump(trimmed, blocks, true, make(map[string]bool), 0)
}

func mergeOptionsForAlias(alias string, blocks []rawHostBlock) (map[string]string, []string, []ForwardSpec, bool) {
	merged := make(map[string]string)
	var idFiles []string
	seenID := make(map[string]bool)
	var forwards []ForwardSpec
	matchedSpecific := false

	applyBlock := func(b rawHostBlock) {
		for k, v := range b.opts {
			if _, exists := merged[k]; !exists {
				merged[k] = v
			}
		}
		for _, idf := range b.identityFiles {
			if !seenID[idf] {
				seenID[idf] = true
				idFiles = append(idFiles, idf)
			}
		}
		forwards = append(forwards, b.forwards...)
	}

	// Pass 1: exact (non-wildcard) Host blocks matching alias
	for _, b := range blocks {
		if !blockHasWildcard(b.patterns) && matchesHostPatterns(alias, b.patterns) {
			matchedSpecific = true
			applyBlock(b)
		}
	}
	// Pass 2a: specific wildcard Host blocks (e.g. Host prod-*, Host jump-*) take precedence over catch-all Host *
	for _, b := range blocks {
		if blockHasWildcard(b.patterns) && blockHasSpecificPattern(b.patterns) && matchesHostPatterns(alias, b.patterns) {
			matchedSpecific = true
			applyBlock(b)
		}
	}
	// Pass 2b: catch-all wildcard Host blocks (e.g. Host *, Match all) inheriting remaining global defaults
	for _, b := range blocks {
		if blockHasWildcard(b.patterns) && !blockHasSpecificPattern(b.patterns) && matchesHostPatterns(alias, b.patterns) {
			applyBlock(b)
		}
	}
	return merged, idFiles, forwards, matchedSpecific
}

func blockHasSpecificPattern(patterns []string) bool {
	for _, p := range patterns {
		if p != "" && p != "*" && !strings.HasPrefix(p, "!") {
			return true
		}
	}
	return false
}

// extractProxyFromCommand parses common OpenSSH ProxyCommand forms into either a ProxyJump hop
// (e.g. `ssh -W %h:%p [-p port] [-l user] [-i key] <jumpHost>`) or an upstream proxy URL
// (e.g. `nc -X 5 -x host:port %h %p`, `nc -X connect -x host:port %h %p`, `connect -S host:port`, `connect -H host:port`, `ncat --proxy ...`).
func extractProxyFromCommand(cmd string) (jumpSpec string, proxyURL string) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return "", ""
	}
	toks := splitConfigTokens(trimmed)
	if len(toks) == 0 {
		return "", ""
	}
	bin := strings.ToLower(filepath.Base(strings.ReplaceAll(toks[0], "\\", "/")))
	bin = strings.TrimSuffix(bin, ".exe")

	switch bin {
	case "ssh":
		var jumpUser, jumpPort, jumpKey, jumpTarget string
		hasStdioForward := false
		for i := 1; i < len(toks); i++ {
			t := toks[i]
			switch t {
			case "-W":
				hasStdioForward = true
				i++ // skip %h:%p argument
			case "-p":
				if i+1 < len(toks) {
					jumpPort = toks[i+1]
					i++
				}
			case "-l":
				if i+1 < len(toks) {
					jumpUser = toks[i+1]
					i++
				}
			case "-i":
				if i+1 < len(toks) {
					jumpKey = toks[i+1]
					i++
				}
			case "-F", "-o", "-J", "-c", "-b", "-B", "-D", "-E", "-I", "-L", "-m", "-O", "-Q", "-R", "-S", "-w":
				i++ // skip flag value
			default:
				if strings.HasPrefix(t, "-W") && len(t) > 2 {
					hasStdioForward = true
				} else if strings.HasPrefix(t, "-p") && len(t) > 2 {
					jumpPort = t[2:]
				} else if strings.HasPrefix(t, "-l") && len(t) > 2 {
					jumpUser = t[2:]
				} else if strings.HasPrefix(t, "-i") && len(t) > 2 {
					jumpKey = t[2:]
				} else if !strings.HasPrefix(t, "-") && jumpTarget == "" {
					jumpTarget = t
				}
			}
		}
		if !hasStdioForward || jumpTarget == "" {
			return "", ""
		}
		// Build hop spec preserving explicit -l / -p / -i overrides (IPv6-safe)
		uPart := jumpUser
		hPart := jumpTarget
		if at := strings.LastIndexByte(jumpTarget, '@'); at > 0 {
			uPart = jumpTarget[:at]
			hPart = jumpTarget[at+1:]
		}
		if jumpPort != "" {
			if _, _, err := net.SplitHostPort(hPart); err != nil {
				bareHost := strings.TrimPrefix(strings.TrimSuffix(hPart, "]"), "[")
				hPart = net.JoinHostPort(bareHost, jumpPort)
			}
		}
		hop := hPart
		if uPart != "" {
			hop = uPart + "@" + hPart
		}
		if jumpKey != "" {
			u := &url.URL{
				Scheme: "ssh",
				Host:   hop,
			}
			if at := strings.LastIndexByte(hop, '@'); at > 0 {
				u.User = url.User(hop[:at])
				u.Host = hop[at+1:]
			}
			q := url.Values{}
			q.Set("auth_method", "key")
			q.Set("key_path", expandHome(jumpKey))
			u.RawQuery = q.Encode()
			return u.String(), ""
		}
		return hop, ""

	case "nc", "netcat":
		scheme := "socks5"
		proxyAddr := ""
		for i := 1; i < len(toks); i++ {
			switch toks[i] {
			case "-X":
				if i+1 < len(toks) {
					proto := strings.ToLower(toks[i+1])
					if proto == "connect" || proto == "http" {
						scheme = "http"
					} else {
						scheme = "socks5"
					}
					i++
				}
			case "-x":
				if i+1 < len(toks) {
					proxyAddr = toks[i+1]
					i++
				}
			}
		}
		if proxyAddr != "" {
			return "", scheme + "://" + proxyAddr
		}

	case "ncat":
		scheme := "http"
		proxyAddr := ""
		for i := 1; i < len(toks); i++ {
			t := toks[i]
			if t == "--proxy" && i+1 < len(toks) {
				proxyAddr = toks[i+1]
				i++
			} else if strings.HasPrefix(t, "--proxy=") {
				proxyAddr = strings.TrimPrefix(t, "--proxy=")
			} else if t == "--proxy-type" && i+1 < len(toks) {
				pt := strings.ToLower(toks[i+1])
				if strings.HasPrefix(pt, "socks") {
					scheme = "socks5"
				} else {
					scheme = "http"
				}
				i++
			} else if strings.HasPrefix(t, "--proxy-type=") {
				pt := strings.ToLower(strings.TrimPrefix(t, "--proxy-type="))
				if strings.HasPrefix(pt, "socks") {
					scheme = "socks5"
				} else {
					scheme = "http"
				}
			}
		}
		if proxyAddr != "" {
			return "", scheme + "://" + proxyAddr
		}

	case "connect":
		for i := 1; i < len(toks); i++ {
			if toks[i] == "-S" && i+1 < len(toks) {
				return "", "socks5://" + toks[i+1]
			}
			if toks[i] == "-H" && i+1 < len(toks) {
				return "", "http://" + toks[i+1]
			}
		}
	}
	return "", ""
}

type parsedJumpHop struct {
	scheme          string
	user            string
	password        string
	hasPassword     bool
	host            string
	port            int
	hasExplicitPort bool
	query           url.Values
	passthrough     bool
}

func parseJumpHop(raw string) parsedJumpHop {
	hop := strings.TrimSpace(raw)
	if hop == "" {
		return parsedJumpHop{passthrough: true}
	}
	low := strings.ToLower(hop)
	if strings.HasPrefix(low, "wg://") || strings.HasPrefix(low, "wireguard://") ||
		strings.HasPrefix(low, "socks5://") || strings.HasPrefix(low, "socks5h://") ||
		strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "http-connect://") {
		return parsedJumpHop{passthrough: true}
	}
	if strings.Contains(hop, "://") {
		u, err := url.Parse(hop)
		if err != nil || strings.TrimSpace(u.Hostname()) == "" {
			return parsedJumpHop{passthrough: true}
		}
		out := parsedJumpHop{
			scheme: u.Scheme,
			host:   u.Hostname(),
			query:  u.Query(),
		}
		if u.User != nil {
			out.user = u.User.Username()
			if pw, ok := u.User.Password(); ok {
				out.password = pw
				out.hasPassword = true
			}
		}
		if pStr := u.Port(); pStr != "" {
			if pv, err := strconv.Atoi(pStr); err == nil && pv >= 1 && pv <= 65535 {
				out.port = pv
				out.hasExplicitPort = true
			}
		}
		return out
	}

	var out parsedJumpHop
	hostPort := hop
	if at := strings.LastIndexByte(hop, '@'); at > 0 {
		userPart := hop[:at]
		hostPort = hop[at+1:]
		if colon := strings.IndexByte(userPart, ':'); colon >= 0 {
			out.user = userPart[:colon]
			out.password = userPart[colon+1:]
			out.hasPassword = true
		} else {
			out.user = userPart
		}
	}
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil && h != "" {
		out.host = h
		if pv, pErr := strconv.Atoi(pStr); pErr == nil && pv >= 1 && pv <= 65535 {
			out.port = pv
			out.hasExplicitPort = true
		}
	} else {
		trimmedHost := strings.TrimSpace(hostPort)
		if strings.HasPrefix(trimmedHost, "[") && strings.HasSuffix(trimmedHost, "]") {
			trimmedHost = trimmedHost[1 : len(trimmedHost)-1]
		}
		out.host = trimmedHost
	}
	return out
}

const (
	maxProxyJumpDepth        = 8
	maxResolvedProxyJumpHops = 16
)

func resolveProxyJump(jumpSpec string, blocks []rawHostBlock, requireSpecificMatch bool, visiting map[string]bool, depth int) string {
	budget := maxResolvedProxyJumpHops
	return resolveProxyJumpWithBudget(jumpSpec, blocks, requireSpecificMatch, visiting, depth, &budget)
}

func resolveProxyJumpWithBudget(jumpSpec string, blocks []rawHostBlock, requireSpecificMatch bool, visiting map[string]bool, depth int, remaining *int) string {
	trimmed := strings.TrimSpace(jumpSpec)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || depth > maxProxyJumpDepth {
		return trimmed
	}
	if remaining != nil && *remaining <= 0 {
		return ""
	}
	rawHops := SplitProxyJumpHops(trimmed)
	resolvedHops := make([]string, 0, len(rawHops))
	for _, raw := range rawHops {
		if remaining != nil && *remaining <= 0 {
			break
		}
		hopStr := strings.TrimSpace(raw)
		if hopStr == "" || strings.EqualFold(hopStr, "none") {
			continue
		}
		parsed := parseJumpHop(hopStr)
		if parsed.passthrough || parsed.host == "" {
			resolvedHops = append(resolvedHops, hopStr)
			continue
		}
		visitKey := strings.ToLower(parsed.host)
		if visiting[visitKey] {
			continue
		}
		merged, idFiles, _, matchedSpecific := mergeOptionsForAlias(parsed.host, blocks)
		if requireSpecificMatch && !matchedSpecific {
			resolvedHops = append(resolvedHops, hopStr)
			continue
		}

		visiting[visitKey] = true
		// Recursively expand chained ProxyJump (or ProxyCommand ssh -W) defined on this jump alias (outer-to-inner order).
		nestedPJ := strings.TrimSpace(merged["proxyjump"])
		if nestedPJ == "" || strings.EqualFold(nestedPJ, "none") {
			if cmdJump, cmdProxy := extractProxyFromCommand(merged["proxycommand"]); cmdJump != "" || cmdProxy != "" {
				if cmdProxy != "" && cmdJump != "" {
					nestedPJ = cmdProxy + "," + cmdJump
				} else if cmdJump != "" {
					nestedPJ = cmdJump
				} else {
					nestedPJ = cmdProxy
				}
			}
		}
		if nestedPJ != "" && !strings.EqualFold(nestedPJ, "none") {
			if expanded := resolveProxyJumpWithBudget(nestedPJ, blocks, false, visiting, depth+1, remaining); expanded != "" {
				for _, nh := range strings.Split(expanded, ",") {
					if nh = strings.TrimSpace(nh); nh != "" {
						resolvedHops = append(resolvedHops, nh)
					}
				}
			}
		}
		delete(visiting, visitKey)

		resolvedHost := expandHostTokens(merged["hostname"], parsed.host)
		if resolvedHost == "" {
			resolvedHost = parsed.host
		}
		resolvedUser := parsed.user
		if resolvedUser == "" {
			resolvedUser = strings.TrimSpace(merged["user"])
		}
		resolvedPort := parsed.port
		portSet := parsed.hasExplicitPort
		if !portSet {
			if pStr := merged["port"]; pStr != "" {
				if pv, err := strconv.Atoi(pStr); err == nil && pv >= 1 && pv <= 65535 {
					resolvedPort = pv
					portSet = true
				}
			}
		}
		effectivePort := resolvedPort
		if effectivePort <= 0 {
			effectivePort = 22
		}
		effectiveUser := resolvedUser
		if effectiveUser == "" {
			effectiveUser = currentSystemUsername()
		}

		idFile := selectBestIdentityFile(idFiles, parsed.host, resolvedHost, effectivePort, effectiveUser)
		certFile := expandPathTokens(merged["certificatefile"], parsed.host, resolvedHost, effectivePort, effectiveUser)
		idAgent := strings.TrimSpace(merged["identityagent"])
		if idAgent != "" && !strings.EqualFold(idAgent, "none") {
			idAgent = expandPathTokens(idAgent, parsed.host, resolvedHost, effectivePort, effectiveUser)
		} else {
			idAgent = ""
		}
		hkPolicy := mapStrictHostKeyPolicy(merged["stricthostkeychecking"])

		needURI := parsed.scheme != "" || parsed.hasPassword || len(parsed.query) > 0 || idFile != "" || certFile != "" || idAgent != "" || hkPolicy != ""
		if needURI {
			q := url.Values{}
			for k, vals := range parsed.query {
				for _, v := range vals {
					q.Add(k, v)
				}
			}
			if idFile != "" && q.Get("key_path") == "" {
				q.Set("auth_method", "key")
				q.Set("key_path", idFile)
			}
			if certFile != "" && q.Get("cert_path") == "" {
				q.Set("cert_path", certFile)
			}
			if idAgent != "" && q.Get("identity_agent") == "" {
				q.Set("identity_agent", idAgent)
			}
			if hkPolicy != "" && q.Get("host_key_policy") == "" {
				q.Set("host_key_policy", hkPolicy)
			}
			hostField := resolvedHost
			if portSet && resolvedPort > 0 {
				hostField = net.JoinHostPort(resolvedHost, strconv.Itoa(resolvedPort))
			} else if strings.Contains(resolvedHost, ":") {
				hostField = "[" + resolvedHost + "]"
			}
			scheme := parsed.scheme
			if scheme == "" {
				scheme = "ssh"
			}
			u := &url.URL{
				Scheme:   scheme,
				Host:     hostField,
				RawQuery: q.Encode(),
			}
			if resolvedUser != "" {
				if parsed.hasPassword {
					u.User = url.UserPassword(resolvedUser, parsed.password)
				} else {
					u.User = url.User(resolvedUser)
				}
			}
			if remaining != nil {
				if *remaining <= 0 {
					break
				}
				*remaining--
			}
			resolvedHops = append(resolvedHops, escapeCommasInURIUserinfo(u.String()))
			continue
		}

		hostField := resolvedHost
		if portSet && resolvedPort > 0 {
			hostField = net.JoinHostPort(resolvedHost, strconv.Itoa(resolvedPort))
		} else if strings.Contains(resolvedHost, ":") {
			hostField = "[" + resolvedHost + "]"
		}
		if remaining != nil {
			if *remaining <= 0 {
				break
			}
			*remaining--
		}
		if resolvedUser != "" {
			if parsed.hasPassword {
				resolvedHops = append(resolvedHops, resolvedUser+":"+parsed.password+"@"+hostField)
			} else {
				resolvedHops = append(resolvedHops, resolvedUser+"@"+hostField)
			}
		} else {
			resolvedHops = append(resolvedHops, hostField)
		}
	}
	return strings.Join(resolvedHops, ",")
}

func selectBestIdentityFile(rawFiles []string, alias, hostName string, port int, remoteUser string) string {
	if len(rawFiles) == 0 {
		return ""
	}
	expanded := make([]string, 0, len(rawFiles))
	for _, rf := range rawFiles {
		p := expandPathTokens(rf, alias, hostName, port, remoteUser)
		if p != "" {
			expanded = append(expanded, p)
		}
	}
	if len(expanded) == 0 {
		return ""
	}
	// OpenSSH tries IdentityFile entries in order; prefer the first one that exists on disk.
	for _, p := range expanded {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return expanded[0]
}

func resolveBlocks(blocks []rawHostBlock) []HostEntry {
	var aliases []string
	seenAlias := make(map[string]bool)
	for _, b := range blocks {
		if b.fromMatch {
			continue
		}
		for _, pat := range b.patterns {
			if pat == "" || strings.HasPrefix(pat, "!") || strings.ContainsAny(pat, "*?") {
				continue
			}
			if !seenAlias[pat] {
				seenAlias[pat] = true
				aliases = append(aliases, pat)
			}
		}
	}

	out := make([]HostEntry, 0, len(aliases))
	for _, alias := range aliases {
		merged, rawIDFiles, forwards, _ := mergeOptionsForAlias(alias, blocks)

		hostName := expandHostTokens(merged["hostname"], alias)
		if hostName == "" {
			hostName = alias
		}
		port := 22
		if pStr := merged["port"]; pStr != "" {
			if pv, err := strconv.Atoi(pStr); err == nil && pv >= 1 && pv <= 65535 {
				port = pv
			}
		}
		keepalive := 0
		if kaStr := merged["serveraliveinterval"]; kaStr != "" {
			if kv, err := strconv.Atoi(kaStr); err == nil && kv > 0 {
				keepalive = kv
			}
		}
		connectTimeout := 0
		if ctStr := merged["connecttimeout"]; ctStr != "" {
			if cv, err := strconv.Atoi(ctStr); err == nil && cv > 0 {
				connectTimeout = cv
			}
		}
		fwdAgent := strings.EqualFold(merged["forwardagent"], "yes") || strings.EqualFold(merged["forwardagent"], "true")
		identitiesOnly := strings.EqualFold(merged["identitiesonly"], "yes") || strings.EqualFold(merged["identitiesonly"], "true")
		compression := strings.EqualFold(merged["compression"], "yes") || strings.EqualFold(merged["compression"], "true")

		remoteUser := strings.TrimSpace(merged["user"])
		effectiveUser := remoteUser
		if effectiveUser == "" {
			effectiveUser = currentSystemUsername()
		}

		expandedIDs := make([]string, 0, len(rawIDFiles))
		for _, rf := range rawIDFiles {
			if ep := expandPathTokens(rf, alias, hostName, port, effectiveUser); ep != "" {
				expandedIDs = append(expandedIDs, ep)
			}
		}
		idFile := selectBestIdentityFile(rawIDFiles, alias, hostName, port, effectiveUser)
		certFile := expandPathTokens(merged["certificatefile"], alias, hostName, port, effectiveUser)
		idAgent := strings.TrimSpace(merged["identityagent"])
		if idAgent != "" && !strings.EqualFold(idAgent, "none") {
			idAgent = expandPathTokens(idAgent, alias, hostName, port, effectiveUser)
		} else {
			idAgent = ""
		}

		proxyJump := strings.TrimSpace(merged["proxyjump"])
		proxyURL := ""
		if proxyJump == "" || strings.EqualFold(proxyJump, "none") {
			if cmdJump, cmdProxy := extractProxyFromCommand(merged["proxycommand"]); cmdJump != "" || cmdProxy != "" {
				if cmdJump != "" {
					proxyJump = cmdJump
				}
				if cmdProxy != "" {
					proxyURL = cmdProxy
				}
			}
		}
		if proxyJump != "" && !strings.EqualFold(proxyJump, "none") {
			visiting := map[string]bool{strings.ToLower(alias): true}
			proxyJump = resolveProxyJump(proxyJump, blocks, false, visiting, 0)
		}

		out = append(out, HostEntry{
			Alias:                 alias,
			HostName:              hostName,
			User:                  remoteUser,
			Port:                  port,
			IdentityFile:          idFile,
			IdentityFiles:         expandedIDs,
			IdentitiesOnly:        identitiesOnly,
			CertificateFile:       certFile,
			IdentityAgent:         idAgent,
			ProxyJump:             proxyJump,
			ProxyURL:              proxyURL,
			ForwardAgent:          fwdAgent,
			Compression:           compression,
			StrictHostKeyChecking: strings.TrimSpace(merged["stricthostkeychecking"]),
			ConnectTimeoutSec:     connectTimeout,
			KeepaliveSec:          keepalive,
			Forwards:              forwards,
		})
	}
	return out
}

func matchesHostPatterns(host string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	matchedPositive := false
	for _, p := range patterns {
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "!") {
			if globMatch(p[1:], host) {
				return false
			}
			continue
		}
		if globMatch(p, host) {
			matchedPositive = true
		}
	}
	return matchedPositive
}

func globMatch(pattern, name string) bool {
	if pattern == "*" {
		return true
	}
	ok, err := path.Match(strings.ToLower(pattern), strings.ToLower(name))
	return err == nil && ok
}

func expandHostTokens(val, alias string) string {
	if val == "" {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(val); i++ {
		if val[i] == '%' && i+1 < len(val) {
			switch val[i+1] {
			case '%':
				b.WriteByte('%')
				i++
				continue
			case 'h', 'n':
				b.WriteString(alias)
				i++
				continue
			}
		}
		b.WriteByte(val[i])
	}
	return b.String()
}

func expandPathTokens(val, alias, hostName string, port int, remoteUser string) string {
	s := strings.TrimSpace(val)
	if s == "" {
		return ""
	}
	s = expandHome(s)
	if !strings.Contains(s, "%") {
		return s
	}
	homeDir, _ := os.UserHomeDir()
	localUser := currentSystemUsername()
	portStr := strconv.Itoa(port)
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+1 < len(s) {
			switch s[i+1] {
			case '%':
				b.WriteByte('%')
				i++
				continue
			case 'd':
				b.WriteString(homeDir)
				i++
				continue
			case 'h':
				b.WriteString(hostName)
				i++
				continue
			case 'n':
				b.WriteString(alias)
				i++
				continue
			case 'p':
				b.WriteString(portStr)
				i++
				continue
			case 'r':
				b.WriteString(remoteUser)
				i++
				continue
			case 'u':
				b.WriteString(localUser)
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func stripInlineComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
		} else if c == '#' && !inQuote && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func splitDirective(line string) (string, string) {
	i := 0
	for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '=' {
		i++
	}
	if i == 0 || i >= len(line) {
		return "", ""
	}
	key := line[:i]
	rest := strings.TrimLeft(line[i:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	return strings.TrimSpace(key), strings.TrimSpace(rest)
}

func splitConfigTokens(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if (c == ' ' || c == '\t') && !inQuote {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func expandHome(p string) string {
	p = unquote(p)
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, "~\\") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func currentSystemUsername() string {
	for _, env := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v
		}
	}
	return "root"
}

func blockHasWildcard(patterns []string) bool {
	for _, p := range patterns {
		if strings.ContainsAny(p, "*?") {
			return true
		}
	}
	return false
}

// escapeCommasInURIUserinfo percent-encodes literal commas inside URI userinfo so comma-joined ProxyJump lists never split inside passwords.
func escapeCommasInURIUserinfo(rawURI string) string {
	schemeIdx := strings.Index(rawURI, "://")
	if schemeIdx < 0 {
		return rawURI
	}
	rest := rawURI[schemeIdx+3:]
	slashIdx := strings.IndexAny(rest, "/?#")
	auth := rest
	suffix := ""
	if slashIdx >= 0 {
		auth = rest[:slashIdx]
		suffix = rest[slashIdx:]
	}
	atIdx := strings.LastIndexByte(auth, '@')
	if atIdx < 0 || !strings.Contains(auth[:atIdx], ",") {
		return rawURI
	}
	return rawURI[:schemeIdx+3] + strings.ReplaceAll(auth[:atIdx], ",", "%2C") + auth[atIdx:] + suffix
}

// SplitProxyJumpHops splits a comma-delimited ProxyJump specification while preserving commas inside inline user:password@host credentials.
func SplitProxyJumpHops(spec string) []string {
	parts := strings.Split(spec, ",")
	if len(parts) <= 1 {
		return parts
	}
	out := make([]string, 0, len(parts))
	for i := 0; i < len(parts); i++ {
		cur := parts[i]
		for i+1 < len(parts) && isIncompleteUserPassHopPrefix(cur) && strings.Contains(parts[i+1], "@") {
			i++
			cur += "," + parts[i]
		}
		out = append(out, cur)
	}
	return out
}

func isIncompleteUserPassHopPrefix(seg string) bool {
	s := strings.TrimSpace(seg)
	if s == "" {
		return false
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return false
	}
	afterColon := s[colon+1:]
	// If there is no '@' after ':', check whether afterColon is a numeric port (valid host:port hop) vs password prefix.
	if at := strings.LastIndexByte(afterColon, '@'); at < 0 {
		if p, err := strconv.Atoi(afterColon); err == nil && p >= 1 && p <= 65535 {
			return false
		}
		return true
	}
	return false
}
