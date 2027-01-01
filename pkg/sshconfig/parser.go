/**
 * @file parser.go
 * @brief OpenSSH `~/.ssh/config` parser (with Include, wildcard inheritance, IdentityAgent, CertificateFile, and port forwards) and myterm URI converter.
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
)

// ForwardSpec describes an OpenSSH `LocalForward`, `RemoteForward`, or `DynamicForward` directive.
type ForwardSpec struct {
	Type       string // "local", "remote", or "dynamic"
	BindAddr   string
	TargetAddr string
}

// HostEntry represents a concrete, non-wildcard host resolved from OpenSSH configuration.
type HostEntry struct {
	Alias           string
	HostName        string
	User            string
	Port            int
	IdentityFile    string
	CertificateFile string
	IdentityAgent   string
	ProxyJump       string
	ForwardAgent    bool
	KeepaliveSec    int
	Forwards        []ForwardSpec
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
	if pj := strings.TrimSpace(e.ProxyJump); pj != "" && !strings.EqualFold(pj, "none") {
		q.Set("jump_host", pj)
	}
	if e.ForwardAgent {
		q.Set("forward_agent", "true")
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

type rawHostBlock struct {
	patterns []string
	opts     map[string]string
	forwards []ForwardSpec
}

const (
	maxSSHConfigIncludeDepth = 4
	maxSSHConfigOpenFiles    = 32
	maxSSHConfigFileBytes    = 2 << 20 // 2 MiB per config file
)

type sshConfigIncludeState struct {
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
	st.ancestors[canonical] = true
	defer delete(st.ancestors, canonical)

	return parseBlocksFromScanner(bufio.NewScanner(f), filepath.Dir(canonical), depth, initialPatterns, st)
}

func parseBlocksFromScanner(sc *bufio.Scanner, baseDir string, depth int, initialPatterns []string, st *sshConfigIncludeState) ([]rawHostBlock, error) {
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
		if len(cur.opts) > 0 || len(cur.forwards) > 0 || len(cur.patterns) > 0 {
			blocks = append(blocks, cur)
		}
	}

	for sc.Scan() {
		line := strings.TrimSpace(stripInlineComment(sc.Text()))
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
			// Skip unsupported dynamic `Match exec` blocks safely
			cur = rawHostBlock{
				patterns: nil,
				opts:     make(map[string]string),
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
	st := &sshConfigIncludeState{
		allowInclude: true,
		ancestors:    make(map[string]bool),
	}
	blocks, err := loadBlocksRecursive(expandHome(configPath), 0, []string{"*"}, st)
	if err != nil || len(blocks) == 0 {
		return trimmed
	}
	return resolveProxyJump(trimmed, blocks, true, make(map[string]bool), 0)
}

func mergeOptionsForAlias(alias string, blocks []rawHostBlock) (map[string]string, []ForwardSpec, bool) {
	merged := make(map[string]string)
	var forwards []ForwardSpec
	matchedSpecific := false
	// Pass 1: exact (non-wildcard) Host blocks matching alias
	for _, b := range blocks {
		if !blockHasWildcard(b.patterns) && matchesHostPatterns(alias, b.patterns) {
			matchedSpecific = true
			for k, v := range b.opts {
				if _, exists := merged[k]; !exists {
					merged[k] = v
				}
			}
			forwards = append(forwards, b.forwards...)
		}
	}
	// Pass 2a: specific wildcard Host blocks (e.g. Host prod-*, Host jump-*) take precedence over catch-all Host *
	for _, b := range blocks {
		if blockHasWildcard(b.patterns) && blockHasSpecificPattern(b.patterns) && matchesHostPatterns(alias, b.patterns) {
			matchedSpecific = true
			for k, v := range b.opts {
				if _, exists := merged[k]; !exists {
					merged[k] = v
				}
			}
			forwards = append(forwards, b.forwards...)
		}
	}
	// Pass 2b: catch-all wildcard Host blocks (e.g. Host *) inheriting remaining global defaults
	for _, b := range blocks {
		if blockHasWildcard(b.patterns) && !blockHasSpecificPattern(b.patterns) && matchesHostPatterns(alias, b.patterns) {
			for k, v := range b.opts {
				if _, exists := merged[k]; !exists {
					merged[k] = v
				}
			}
			forwards = append(forwards, b.forwards...)
		}
	}
	return merged, forwards, matchedSpecific
}

func blockHasSpecificPattern(patterns []string) bool {
	for _, p := range patterns {
		if p != "" && p != "*" && !strings.HasPrefix(p, "!") {
			return true
		}
	}
	return false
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
	if strings.HasPrefix(low, "wg://") || strings.HasPrefix(low, "wireguard://") {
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
	rawHops := strings.Split(trimmed, ",")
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
		merged, _, matchedSpecific := mergeOptionsForAlias(parsed.host, blocks)
		if requireSpecificMatch && !matchedSpecific {
			resolvedHops = append(resolvedHops, hopStr)
			continue
		}

		visiting[visitKey] = true
		// Recursively expand chained ProxyJump hops defined on this jump alias (outer-to-inner order).
		if nestedPJ := strings.TrimSpace(merged["proxyjump"]); nestedPJ != "" && !strings.EqualFold(nestedPJ, "none") {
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

		idFile := strings.TrimSpace(merged["identityfile"])
		if idFile != "" {
			idFile = expandHome(idFile)
		}
		certFile := strings.TrimSpace(merged["certificatefile"])
		if certFile != "" {
			certFile = expandHome(certFile)
		}
		idAgent := strings.TrimSpace(merged["identityagent"])
		if idAgent != "" && !strings.EqualFold(idAgent, "none") {
			idAgent = expandHome(idAgent)
		} else {
			idAgent = ""
		}

		needURI := parsed.scheme != "" || len(parsed.query) > 0 || idFile != "" || certFile != "" || idAgent != ""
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
			resolvedHops = append(resolvedHops, u.String())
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

func resolveBlocks(blocks []rawHostBlock) []HostEntry {
	var aliases []string
	seenAlias := make(map[string]bool)
	for _, b := range blocks {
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
		merged, forwards, _ := mergeOptionsForAlias(alias, blocks)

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
		fwdAgent := strings.EqualFold(merged["forwardagent"], "yes") || strings.EqualFold(merged["forwardagent"], "true")

		idFile := merged["identityfile"]
		if idFile != "" {
			idFile = expandHome(idFile)
		}
		certFile := merged["certificatefile"]
		if certFile != "" {
			certFile = expandHome(certFile)
		}
		idAgent := merged["identityagent"]
		if idAgent != "" && !strings.EqualFold(idAgent, "none") {
			idAgent = expandHome(idAgent)
		}

		proxyJump := strings.TrimSpace(merged["proxyjump"])
		if proxyJump != "" && !strings.EqualFold(proxyJump, "none") {
			visiting := map[string]bool{strings.ToLower(alias): true}
			proxyJump = resolveProxyJump(proxyJump, blocks, false, visiting, 0)
		}

		out = append(out, HostEntry{
			Alias:           alias,
			HostName:        hostName,
			User:            merged["user"],
			Port:            port,
			IdentityFile:    idFile,
			CertificateFile: certFile,
			IdentityAgent:   idAgent,
			ProxyJump:       proxyJump,
			ForwardAgent:    fwdAgent,
			KeepaliveSec:    keepalive,
			Forwards:        forwards,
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
	return strings.ReplaceAll(val, "%h", alias)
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
