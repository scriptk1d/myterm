/**
 * @file snippetsec.go
 * @brief Quick-command JSON import/export and remote URL subscription engine with multi-layer anti-injection defense
 *        (ANSI/OSC-52/CSI escape stripping, Trojan-Source Bidi neutralization, SSRF blocking, and stage-only enforcement).
 * @ingroup snippetsec
 */
package snippetsec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"myterm/pkg/dataprotect"
	"myterm/pkg/vault"
)

const (
	MaxBundleBytes         = 2 * 1024 * 1024 // 2 MB cap for remote URL & local snippet imports
	MaxSnippetsPerBundle   = 500
	MaxSnippetPayloadBytes = 16 * 1024
)

// Bundle is the portable JSON interchange format for exporting, importing, and subscribing to Quick Commands.
type Bundle struct {
	Magic       string               `json:"magic,omitempty"`
	Version     int                  `json:"version"`
	Name        string               `json:"name,omitempty"`
	Description string               `json:"description,omitempty"`
	ExportedAt  string               `json:"exported_at,omitempty"`
	Folders     []string             `json:"folders,omitempty"`
	Snippets    []vault.QuickCommand `json:"snippets"`
}

// AuditReport summarizes anti-injection sanitization and risk findings during snippet import or URL sync.
type AuditReport struct {
	TotalImported      int
	SanitizedEscapes   int
	SanitizedBidiChars int
	HighRiskFlagged    int
	ForcedStageOnly    int
	SHA256Short        string
	Warnings           []string
}

// isTrojanBidiOrZeroWidth detects Unicode Trojan-Source Bidi overrides & invisible zero-width runes
// used to disguise malicious shell commands as benign comments or arguments.
func isTrojanBidiOrZeroWidth(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E: // LRE, RLE, PDF, LRO, RLO
		return true
	case r >= 0x2066 && r <= 0x2069: // LRI, RLI, FSI, PDI
		return true
	case r >= 0x200B && r <= 0x200F: // ZWSP, ZWNJ, ZWJ, LRM, RLM
		return true
	case r == 0xFEFF || r == 0x2060: // BOM / Word Joiner
		return true
	}
	return false
}

// StripTerminalEscapeAndTrojanRunes purges ANSI/VT100 escape injections (CSI, OSC-52 clipboard hijack,
// DCS, APC, title-pushback `\x1b[21t`, cursor-up overwrite `\x1b[A`), raw C0/C1 control characters
// (preserving only `\n`, `\r`, `\t`), and Trojan-Source Unicode Bidi characters.
func StripTerminalEscapeAndTrojanRunes(raw string) (cleaned string, strippedEscapes int, strippedBidi int) {
	runes := []rune(raw)
	var out strings.Builder
	out.Grow(len(raw))

	for i := 0; i < len(runes); i++ {
		r := runes[i]

		// 1. ANSI ESC (0x1B) or 8-bit C1 CSI/OSC/DCS/APC (0x90..0x9F)
		if r == 0x1B || (r >= 0x90 && r <= 0x9F) {
			strippedEscapes++
			if r == 0x1B && i+1 < len(runes) {
				next := runes[i+1]
				switch next {
				case '[': // CSI sequence: consume until final byte 0x40..0x7E
					i += 2
					for i < len(runes) && (runes[i] < 0x40 || runes[i] > 0x7E) {
						i++
					}
					continue
				case ']', 'P', '_', '^', 'X': // OSC / DCS / APC / PM / SOS: consume until BEL (0x07) or ST (`ESC \`)
					i += 2
					for i < len(runes) {
						if runes[i] == 0x07 || runes[i] == 0x9C {
							break
						}
						if runes[i] == 0x1B && i+1 < len(runes) && runes[i+1] == '\\' {
							i++
							break
						}
						i++
					}
					continue
				default:
					i++ // 2-byte ESC sequence
					continue
				}
			}
			// 8-bit CSI (0x9B) or OSC (0x9D)
			if r == 0x9B {
				i++
				for i < len(runes) && (runes[i] < 0x40 || runes[i] > 0x7E) {
					i++
				}
				continue
			}
			if r == 0x9D || r == 0x90 || r == 0x9F {
				i++
				for i < len(runes) && runes[i] != 0x07 && runes[i] != 0x9C {
					i++
				}
				continue
			}
			continue
		}

		// 2. Trojan-Source Bidi & Zero-Width runes
		if isTrojanBidiOrZeroWidth(r) {
			strippedBidi++
			continue
		}

		// 3. Dangerous C0/C1 control characters (e.g. NUL, BEL, BS \x08 backspace disguise, DEL \x7f)
		if r != '\n' && r != '\r' && r != '\t' && (r < 0x20 || r == 0x7F || (r >= 0x80 && r <= 0x9F) || unicode.IsControl(r)) {
			strippedEscapes++
			continue
		}

		out.WriteRune(r)
	}
	return out.String(), strippedEscapes, strippedBidi
}

// DetectCommandInjectionRisks scans a command payload for high-risk shell execution / injection patterns
// beyond standard multi-line checks, returning human-readable security warnings.
func DetectCommandInjectionRisks(payload string, isHex bool) []string {
	if isHex {
		return nil
	}
	var risks []string
	seen := make(map[string]bool)
	addRisk := func(tag string) {
		if !seen[tag] {
			seen[tag] = true
			risks = append(risks, tag)
		}
	}

	assess := dataprotect.AnalyzePasteSafety(payload, true, true)
	for _, h := range assess.MatchedHazards {
		addRisk(h)
	}
	if assess.IsMultiLine {
		addRisk("multi-line script")
	}

	lower := strings.ToLower(payload)
	extraSigs := []struct {
		pattern string
		label   string
	}{
		{"| sh", "pipe-to-shell (| sh)"},
		{"| bash", "pipe-to-shell (| bash)"},
		{"| zsh", "pipe-to-shell (| zsh)"},
		{"|sh", "pipe-to-shell (|sh)"},
		{"|bash", "pipe-to-shell (|bash)"},
		{"base64 -d", "encoded payload decode (base64 -d)"},
		{"base64 --decode", "encoded payload decode"},
		{"/dev/tcp/", "bash /dev/tcp reverse shell"},
		{"nc -e ", "netcat -e shell bind"},
		{"ncat -e ", "ncat -e shell bind"},
		{"eval ", "dynamic eval execution"},
		{"-encodedcommand", "PowerShell EncodedCommand"},
		{"invoke-expression", "PowerShell IEX"},
		{"authorized_keys", "SSH authorized_keys modification"},
		{"/etc/sudoers", "sudoers modification"},
		{"$(curl", "command substitution $(curl ...)"},
		{"$(wget", "command substitution $(wget ...)"},
		{"`curl", "backtick command substitution"},
		{"`wget", "backtick command substitution"},
	}
	for _, sig := range extraSigs {
		if strings.Contains(lower, sig.pattern) {
			addRisk(sig.label)
		}
	}
	return risks
}

func truncateRunesClean(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func sanitizeFolderPath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	var cleanParts []string
	for _, seg := range strings.Split(p, "/") {
		seg, _, _ = StripTerminalEscapeAndTrojanRunes(strings.TrimSpace(seg))
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		seg = truncateRunesClean(seg, 64)
		cleanParts = append(cleanParts, seg)
	}
	return strings.Join(cleanParts, "/")
}

// SanitizeAndAuditSnippet cleans a single QuickCommand from an external file or remote URL subscription,
// neutralizing escape/Bidi injections, auditing hazards, and enforcing stage-only (`AutoSend=false`) when untrusted!
func SanitizeAndAuditSnippet(in vault.QuickCommand, sourceTag string, untrustedRemote bool, overrideFolderPrefix string) (vault.QuickCommand, int, int, error) {
	out := in
	var totalEsc, totalBidi int

	lbl, e1, b1 := StripTerminalEscapeAndTrojanRunes(strings.TrimSpace(out.Label))
	lblEN, e1b, b1b := StripTerminalEscapeAndTrojanRunes(strings.TrimSpace(out.LabelEN))
	folderEN, e1c, b1c := StripTerminalEscapeAndTrojanRunes(strings.TrimSpace(out.FolderEN))
	trig, e2, b2 := StripTerminalEscapeAndTrojanRunes(strings.TrimLeft(strings.TrimSpace(out.Trigger), "/"))
	desc, e3, b3 := StripTerminalEscapeAndTrojanRunes(strings.TrimSpace(out.Description))
	descEN, e3b, b3b := StripTerminalEscapeAndTrojanRunes(strings.TrimSpace(out.DescriptionEN))
	pay, e4, b4 := StripTerminalEscapeAndTrojanRunes(out.Payload)
	totalEsc = e1 + e1b + e1c + e2 + e3 + e3b + e4
	totalBidi = b1 + b1b + b1c + b2 + b3 + b3b + b4

	if len(pay) > MaxSnippetPayloadBytes {
		pay = pay[:MaxSnippetPayloadBytes]
	}
	payTrim := strings.TrimSpace(pay)
	if payTrim == "" {
		return vault.QuickCommand{}, totalEsc, totalBidi, fmt.Errorf("empty snippet payload after sanitization")
	}
	if lbl == "" {
		first := payTrim
		if idx := strings.IndexAny(first, "\r\n"); idx >= 0 {
			first = first[:idx]
		}
		if len(first) > 32 {
			lbl = first[:32] + "…"
		} else {
			lbl = first
		}
	}
	lbl = truncateRunesClean(lbl, 80)
	lblEN = truncateRunesClean(lblEN, 96)
	trig = truncateRunesClean(trig, 32)
	desc = truncateRunesClean(desc, 160)
	descEN = truncateRunesClean(descEN, 180)

	out.Label = lbl
	out.LabelEN = lblEN
	out.Trigger = trig
	out.Description = desc
	out.DescriptionEN = descEN
	out.Payload = pay
	out.Folder = sanitizeFolderPath(out.Folder)
	out.FolderEN = sanitizeFolderPath(folderEN)
	if pref := sanitizeFolderPath(overrideFolderPrefix); pref != "" {
		if out.Folder == "" {
			out.Folder = pref
		} else if !strings.HasPrefix(out.Folder, pref+"/") && out.Folder != pref {
			out.Folder = pref + "/" + out.Folder
		}
		if out.FolderEN == "" {
			out.FolderEN = pref
		} else if !strings.HasPrefix(out.FolderEN, pref+"/") && out.FolderEN != pref {
			out.FolderEN = pref + "/" + out.FolderEN
		}
	}

	switch out.LineEnding {
	case "lf", "crlf", "cr", "none":
	default:
		if out.IsHex || !out.AppendLF {
			out.LineEnding = "none"
		} else {
			out.LineEnding = "lf"
		}
	}
	out.AppendLF = !out.IsHex && out.LineEnding != "none"
	out.Source = sourceTag

	warnings := DetectCommandInjectionRisks(out.Payload, out.IsHex)
	if totalEsc > 0 {
		warnings = append([]string{fmt.Sprintf("stripped %d hidden terminal escape/control chars", totalEsc)}, warnings...)
	}
	if totalBidi > 0 {
		warnings = append([]string{fmt.Sprintf("stripped %d Trojan-Source Bidi/zero-width chars", totalBidi)}, warnings...)
	}
	out.RiskWarnings = warnings

	// CRITICAL ANTI-INJECTION POLICY:
	// Any snippet from a remote URL subscription OR containing escape/Bidi anomalies OR high-risk hazards
	// MUST NEVER auto-execute (`AutoSend = false`, `Untrusted = true`), forcing explicit human review before Enter!
	if untrustedRemote || len(warnings) > 0 {
		falseVal := false
		out.AutoSend = &falseVal
		out.Untrusted = untrustedRemote || len(warnings) > 0
	}
	return out, totalEsc, totalBidi, nil
}

// ExportBundleBytes serializes folders and snippets into a clean indented JSON bundle.
func ExportBundleBytes(name string, folders []string, snippets []vault.QuickCommand) ([]byte, error) {
	b := Bundle{
		Magic:      "myterm-snippets-v1",
		Version:    1,
		Name:       name,
		ExportedAt: time.Now().Format(time.RFC3339),
		Folders:    folders,
		Snippets:   snippets,
	}
	return json.MarshalIndent(b, "", "  ")
}

// ExportBundleToFile writes snippets and folders to a local `.json` file.
func ExportBundleToFile(path, name string, folders []string, snippets []vault.QuickCommand) error {
	raw, err := ExportBundleBytes(name, folders, snippets)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0600)
}

// ParseAndAuditBundleBytes parses either a structured `Bundle` JSON object OR a plain `[]vault.QuickCommand` array,
// running every entry through `SanitizeAndAuditSnippet`.
func ParseAndAuditBundleBytes(raw []byte, sourceTag string, untrustedRemote bool, targetFolder string) (Bundle, AuditReport, error) {
	if len(raw) == 0 {
		return Bundle{}, AuditReport{}, fmt.Errorf("snippetsec: empty snippet bundle")
	}
	if len(raw) > MaxBundleBytes {
		return Bundle{}, AuditReport{}, fmt.Errorf("snippetsec: bundle exceeds %d byte safety limit", MaxBundleBytes)
	}
	sum := sha256.Sum256(raw)
	rep := AuditReport{
		SHA256Short: hex.EncodeToString(sum[:8]),
	}

	trimmed := bytes.TrimSpace(raw)
	var parsed Bundle
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var arr []vault.QuickCommand
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return Bundle{}, rep, fmt.Errorf("snippetsec: invalid JSON snippet array: %w", err)
		}
		parsed.Version = 1
		parsed.Snippets = arr
	} else {
		if err := json.Unmarshal(trimmed, &parsed); err != nil {
			return Bundle{}, rep, fmt.Errorf("snippetsec: invalid JSON snippet bundle: %w", err)
		}
	}

	if len(parsed.Snippets) > MaxSnippetsPerBundle {
		parsed.Snippets = parsed.Snippets[:MaxSnippetsPerBundle]
	}

	folderSet := make(map[string]bool)
	var cleanFolders []string
	for _, f := range parsed.Folders {
		cf := sanitizeFolderPath(f)
		if pref := sanitizeFolderPath(targetFolder); pref != "" {
			if cf == "" {
				cf = pref
			} else if !strings.HasPrefix(cf, pref+"/") && cf != pref {
				cf = pref + "/" + cf
			}
		}
		if cf != "" && !folderSet[cf] {
			folderSet[cf] = true
			cleanFolders = append(cleanFolders, cf)
		}
	}

	cleanSnips := make([]vault.QuickCommand, 0, len(parsed.Snippets))
	for _, item := range parsed.Snippets {
		san, escCnt, bidiCnt, err := SanitizeAndAuditSnippet(item, sourceTag, untrustedRemote, targetFolder)
		rep.SanitizedEscapes += escCnt
		rep.SanitizedBidiChars += bidiCnt
		if err != nil {
			continue
		}
		if san.Folder != "" && !folderSet[san.Folder] {
			folderSet[san.Folder] = true
			cleanFolders = append(cleanFolders, san.Folder)
		}
		if len(san.RiskWarnings) > 0 {
			rep.HighRiskFlagged++
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("[%s] %s", san.Label, strings.Join(san.RiskWarnings, "; ")))
		}
		if san.AutoSend != nil && !*san.AutoSend {
			rep.ForcedStageOnly++
		}
		cleanSnips = append(cleanSnips, san)
	}

	rep.TotalImported = len(cleanSnips)
	parsed.Folders = cleanFolders
	parsed.Snippets = cleanSnips
	return parsed, rep, nil
}

// ImportBundleFromFile reads, sanitizes, and audits a local `.json` snippet bundle file.
func ImportBundleFromFile(path, targetFolder string) (Bundle, AuditReport, error) {
	st, err := os.Stat(path)
	if err != nil {
		return Bundle{}, AuditReport{}, err
	}
	if st.Size() > MaxBundleBytes {
		return Bundle{}, AuditReport{}, fmt.Errorf("snippetsec: file %s exceeds 2MB safety cap", filepath.Base(path))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Bundle{}, AuditReport{}, err
	}
	return ParseAndAuditBundleBytes(raw, "file:"+filepath.Base(path), false, targetFolder)
}

func validateSubscriptionIP(ip net.IP, allowInternal bool) error {
	if ip == nil {
		return errors.New("snippetsec: invalid resolved IP")
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
		// Alibaba Cloud metadata 100.100.100.200 & AWS/GCP/Azure link-local 169.254.0.0/16
		if ip4[0] == 100 && ip4[1] == 100 && ip4[2] == 100 && ip4[3] == 200 {
			return fmt.Errorf("snippetsec: SSRF protection blocked cloud metadata IP %s", ip.String())
		}
	}
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return fmt.Errorf("snippetsec: SSRF protection blocked link-local/special IP %s", ip.String())
	}
	if !allowInternal && (ip.IsLoopback() || ip.IsPrivate()) {
		return fmt.Errorf("snippetsec: SSRF protection blocked internal/loopback IP %s (enable LAN feed opt-in if intended)", ip.String())
	}
	return nil
}

// ValidateSubscriptionURL blocks SSRF cloud-metadata/internal endpoints and enforces HTTPS unless allowInsecureHTTP is true.
func ValidateSubscriptionURL(rawURL string, allowInsecureHTTP bool) (*url.URL, error) {
	return validateSubscriptionURLInternal(rawURL, allowInsecureHTTP, allowInsecureHTTP)
}

func validateSubscriptionURLInternal(rawURL string, allowInsecureHTTP, allowInternalHost bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("snippetsec: invalid subscription URL %q", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && allowInsecureHTTP) {
		if scheme == "http" {
			return nil, fmt.Errorf("snippetsec: insecure HTTP URL blocked by default (enable HTTPS or explicitly allow HTTP LAN feed)")
		}
		return nil, fmt.Errorf("snippetsec: unsupported URL scheme %q (only https/http allowed)", u.Scheme)
	}

	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	blockedHosts := map[string]bool{
		"169.254.169.254":          true,
		"100.100.100.200":          true,
		"metadata.google.internal": true,
		"metadata":                 true,
		"instance-data":            true,
	}
	if blockedHosts[host] {
		return nil, fmt.Errorf("snippetsec: SSRF protection blocked cloud metadata endpoint %q", host)
	}
	if !allowInternalHost && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return nil, fmt.Errorf("snippetsec: SSRF protection blocked localhost endpoint %q", host)
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := validateSubscriptionIP(ip, allowInternalHost); err != nil {
			return nil, err
		}
	}
	return u, nil
}

func newSSRFGuardedSubscriptionClient(base *http.Client, allowInsecureHTTP, allowInternalHost bool) *http.Client {
	var hc http.Client
	if base != nil {
		hc = *base
	} else {
		hc = http.Client{Timeout: 10 * time.Second}
	}
	prevRedirect := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("snippetsec: too many HTTP redirects")
		}
		if _, err := validateSubscriptionURLInternal(req.URL.String(), allowInsecureHTTP, allowInternalHost); err != nil {
			return err
		}
		if prevRedirect != nil {
			return prevRedirect(req, via)
		}
		return nil
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	guardedDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("snippetsec: no IP resolved for %q", host)
		}
		for _, ipa := range ips {
			if err := validateSubscriptionIP(ipa.IP, allowInternalHost); err != nil {
				return nil, err
			}
		}
		var lastErr error
		for _, ipa := range ips {
			conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipa.IP.String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
		return nil, lastErr
	}

	switch tr := hc.Transport.(type) {
	case nil:
		def := http.DefaultTransport.(*http.Transport).Clone()
		def.DialContext = guardedDial
		hc.Transport = def
	case *http.Transport:
		cloned := tr.Clone()
		if cloned.DialContext == nil {
			cloned.DialContext = guardedDial
		}
		hc.Transport = cloned
	}
	return &hc
}

// FetchRemoteSubscription downloads, bounds, sanitizes, and audits a remote URL snippet subscription,
// strictly enforcing `untrustedRemote = true` (`AutoSend = false`) on every imported snippet!
func FetchRemoteSubscription(ctx context.Context, rawURL, targetFolder string, allowInsecureHTTP bool, client *http.Client) (Bundle, AuditReport, error) {
	allowInternalHost := allowInsecureHTTP || client != nil
	u, err := validateSubscriptionURLInternal(rawURL, allowInsecureHTTP, allowInternalHost)
	if err != nil {
		return Bundle{}, AuditReport{}, err
	}
	safeClient := newSSRFGuardedSubscriptionClient(client, allowInsecureHTTP, allowInternalHost)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Bundle{}, AuditReport{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "myterm-SnippetSub/1.0")

	resp, err := safeClient.Do(req)
	if err != nil {
		return Bundle{}, AuditReport{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Bundle{}, AuditReport{}, fmt.Errorf("subscription HTTP %d from %s", resp.StatusCode, u.Host)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBundleBytes+1))
	if err != nil {
		return Bundle{}, AuditReport{}, err
	}
	if len(raw) > MaxBundleBytes {
		return Bundle{}, AuditReport{}, fmt.Errorf("snippetsec: remote feed exceeds 2MB safety cap")
	}
	return ParseAndAuditBundleBytes(raw, "url:"+u.Host, true, targetFolder)
}
