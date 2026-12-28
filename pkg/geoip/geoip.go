// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file geoip.go
 * @brief Thread-safe GeoIP lookup manager with special/private IP classification,
 *        bounded O(1) lookup cache, hot-reloadable MMDB v2 backing store, and
 *        endpoint/CIDR/URL IP extraction.
 * @ingroup geoip
 */
package geoip

import (
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultLoyalsoldierDownloadURL points to the latest Country.mmdb release from Loyalsoldier/geoip.
	DefaultLoyalsoldierDownloadURL = "https://github.com/Loyalsoldier/geoip/releases/latest/download/Country.mmdb"
	// DefaultLoyalsoldierAPIURL points to the GitHub Releases API for Loyalsoldier/geoip.
	DefaultLoyalsoldierAPIURL = "https://api.github.com/repos/Loyalsoldier/geoip/releases/latest"

	maxLookupCacheEntries = 4096
)

var (
	cgnatPrefix      = netip.MustParsePrefix("100.64.0.0/10")
	rfc2544TunPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// Info represents a resolved GeoIP region/country result for an IP address.
type Info struct {
	IP          string
	Code        string            // Short badge code: ISO-2 ("US", "CN", "SG") or special ("LAN", "LO", "CGNAT", "LL", "MC")
	Names       map[string]string // Optional localized names extracted from MMDB
	IsPrivate   bool              // True for loopback, RFC1918, ULA, CGNAT, link-local, or multicast
	FromMMDB    bool              // True when resolved via the loaded MMDB database
	City        string            // Optional city name when using a City MMDB
	Continent   string            // Optional continent code (e.g. "AS", "NA", "EU")
}

// Valid reports whether Info contains a usable region/country code.
func (i Info) Valid() bool {
	return strings.TrimSpace(i.Code) != ""
}

var compactBadgeAliases = map[string]string{
	"CLOUDFLARE": "CF",
	"CLOUDFRONT": "AWS",
	"GOOGLE":     "GOOG",
	"FASTLY":     "FST",
	"TELEGRAM":   "TG",
	"TWITTER":    "X",
	"FACEBOOK":   "META",
	"NETFLIX":    "NFLX",
	"PRIVATE":    "LAN",
}

// BadgeText returns a compact uppercase badge code suitable for node cards (e.g. "SG", "US", "CF", "LAN").
func (i Info) BadgeText() string {
	c := strings.ToUpper(strings.TrimSpace(i.Code))
	if alias, ok := compactBadgeAliases[c]; ok {
		return alias
	}
	if len(c) > 5 {
		return c[:5]
	}
	return c
}

// DisplayName returns the localized human-readable country/region name for locale ("en", "zh-CN", "zh-TW", "ja").
func (i Info) DisplayName(locale string) string {
	if !i.Valid() {
		return ""
	}
	name := LocalizedCountryName(i.Code, locale, i.Names)
	if i.City != "" && !strings.EqualFold(i.City, name) {
		return name + " · " + i.City
	}
	return name
}

// FullLabel returns "LocalizedName (CODE)" (or just "CODE" if identical).
func (i Info) FullLabel(locale string) string {
	if !i.Valid() {
		return ""
	}
	name := i.DisplayName(locale)
	code := i.BadgeText()
	if name == "" || strings.EqualFold(name, code) {
		return code
	}
	return name + " (" + code + ")"
}

// DBMeta records persisted metadata about the locally stored MMDB database.
type DBMeta struct {
	Version      string `json:"version,omitempty"`
	UpdatedAt    string `json:"updated_at,omitempty"`
	SourceURL    string `json:"source_url,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	FileSize     int64  `json:"file_size,omitempty"`
	DatabaseType string `json:"database_type,omitempty"`
	BuildEpoch   uint64 `json:"build_epoch,omitempty"`
	NodeCount    uint32 `json:"node_count,omitempty"`
}

// Status describes the live state of the GeoIP manager.
type Status struct {
	Loaded   bool
	DBPath   string
	Meta     DBMeta
	LoadErr  string
}

// Manager provides concurrent, cached GeoIP resolution and hot-reloading.
type Manager struct {
	mu      sync.RWMutex
	db      *MMDB
	dbPath  string
	meta    DBMeta
	loadErr string
	cache   map[netip.Addr]Info
}

// DefaultDBPath returns the standard per-user GeoIP database file path.
func DefaultDBPath() string {
	if cfgDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
		return filepath.Join(cfgDir, "myterm", "geoip", "Country.mmdb")
	}
	return filepath.Join(os.TempDir(), "myterm-geoip", "Country.mmdb")
}

// NewManager creates a Manager backed by dbPath (or DefaultDBPath if empty)
// and attempts to load any existing MMDB file on disk without failing if absent.
func NewManager(dbPath string) *Manager {
	if strings.TrimSpace(dbPath) == "" {
		dbPath = DefaultDBPath()
	}
	m := &Manager{
		dbPath: dbPath,
		cache:  make(map[netip.Addr]Info, 128),
	}
	_ = m.ReloadFromDisk()
	return m
}

// DBPath returns the configured MMDB file path.
func (m *Manager) DBPath() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.dbPath
}

// Status returns a snapshot of the loaded database status and metadata.
func (m *Manager) Status() Status {
	if m == nil {
		return Status{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return Status{
		Loaded:  m.db != nil,
		DBPath:  m.dbPath,
		Meta:    m.meta,
		LoadErr: m.loadErr,
	}
}

// HasDatabase reports whether an MMDB file is currently loaded in memory.
func (m *Manager) HasDatabase() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.db != nil
}

// ReloadFromDisk loads or reloads the MMDB file and sidecar metadata from disk.
func (m *Manager) ReloadFromDisk() error {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	path := m.dbPath
	m.mu.RUnlock()

	st, err := os.Stat(path)
	if err != nil {
		m.mu.Lock()
		if os.IsNotExist(err) {
			m.loadErr = ""
		} else {
			m.loadErr = err.Error()
		}
		m.mu.Unlock()
		return err
	}
	db, err := OpenMMDB(path)
	if err != nil {
		m.mu.Lock()
		m.loadErr = err.Error()
		m.mu.Unlock()
		return err
	}
	meta := readSidecarMeta(metaPathForDB(path))
	mm := db.Metadata()
	if meta.FileSize == 0 {
		meta.FileSize = st.Size()
	}
	if meta.DatabaseType == "" {
		meta.DatabaseType = mm.DatabaseType
	}
	if meta.BuildEpoch == 0 {
		meta.BuildEpoch = mm.BuildEpoch
	}
	if meta.NodeCount == 0 {
		meta.NodeCount = mm.NodeCount
	}
	if meta.UpdatedAt == "" && mm.BuildEpoch > 0 {
		meta.UpdatedAt = time.Unix(int64(mm.BuildEpoch), 0).UTC().Format(time.RFC3339)
	}

	m.mu.Lock()
	m.db = db
	m.meta = meta
	m.loadErr = ""
	m.cache = make(map[netip.Addr]Info, 128)
	m.mu.Unlock()
	return nil
}

// LoadBytes parses an in-memory MMDB payload and atomically swaps it into the Manager.
func (m *Manager) LoadBytes(data []byte, meta DBMeta) error {
	db, err := ParseMMDB(data)
	if err != nil {
		return err
	}
	mm := db.Metadata()
	if meta.FileSize == 0 {
		meta.FileSize = int64(len(data))
	}
	if meta.DatabaseType == "" {
		meta.DatabaseType = mm.DatabaseType
	}
	if meta.BuildEpoch == 0 {
		meta.BuildEpoch = mm.BuildEpoch
	}
	if meta.NodeCount == 0 {
		meta.NodeCount = mm.NodeCount
	}
	m.mu.Lock()
	m.db = db
	m.meta = meta
	m.loadErr = ""
	m.cache = make(map[netip.Addr]Info, 128)
	m.mu.Unlock()
	return nil
}

// LookupString extracts an IP address from raw (bare IP, host:port, CIDR, or URL) and resolves its GeoIP Info.
func (m *Manager) LookupString(raw string) (Info, bool) {
	addr, ok := ExtractIP(raw)
	if !ok {
		return Info{}, false
	}
	return m.LookupAddr(addr)
}

// LookupAddr resolves GeoIP Info for addr, recognizing special/private ranges even without an MMDB file.
func (m *Manager) LookupAddr(addr netip.Addr) (Info, bool) {
	if !addr.IsValid() {
		return Info{}, false
	}
	addr = addr.Unmap()

	if m != nil {
		m.mu.RLock()
		if cached, ok := m.cache[addr]; ok {
			m.mu.RUnlock()
			return cached, cached.Valid()
		}
		db := m.db
		m.mu.RUnlock()

		info := resolveAddr(db, addr)
		m.mu.Lock()
		if len(m.cache) >= maxLookupCacheEntries {
			m.cache = make(map[netip.Addr]Info, 128)
		}
		m.cache[addr] = info
		m.mu.Unlock()
		return info, info.Valid()
	}

	info := resolveAddr(nil, addr)
	return info, info.Valid()
}

func resolveAddr(db *MMDB, addr netip.Addr) Info {
	ipStr := addr.String()
	// 1. Classify non-global / special network scopes immediately (works offline & without MMDB).
	if addr.IsLoopback() {
		return Info{IP: ipStr, Code: "LO", IsPrivate: true}
	}
	if addr.IsMulticast() {
		return Info{IP: ipStr, Code: "MC", IsPrivate: true}
	}
	if addr.IsLinkLocalUnicast() {
		return Info{IP: ipStr, Code: "LL", IsPrivate: true}
	}
	if addr.Is4() && cgnatPrefix.Contains(addr) {
		return Info{IP: ipStr, Code: "CGNAT", IsPrivate: true}
	}
	if addr.Is4() && rfc2544TunPrefix.Contains(addr) {
		return Info{IP: ipStr, Code: "TUN", IsPrivate: true}
	}
	if addr.IsPrivate() {
		return Info{IP: ipStr, Code: "LAN", IsPrivate: true}
	}
	if addr.IsUnspecified() {
		return Info{}
	}

	// 2. Public IP: query loaded MMDB database if available.
	if db == nil {
		return Info{}
	}
	rec, err := db.LookupRaw(addr)
	if err != nil || len(rec) == 0 {
		return Info{}
	}

	code, names := extractCountryFromRecord(rec)
	if code == "" {
		return Info{}
	}
	isPriv := strings.EqualFold(code, "PRIVATE")
	if isPriv {
		code = "LAN"
	}
	city := extractCityFromRecord(rec)
	continent := ""
	if contMap, ok := rec["continent"].(map[string]any); ok {
		continent = strings.ToUpper(strings.TrimSpace(asString(contMap["code"])))
	}
	return Info{
		IP:        ipStr,
		Code:      strings.ToUpper(code),
		Names:     names,
		IsPrivate: isPriv,
		FromMMDB:  true,
		City:      city,
		Continent: continent,
	}
}

func extractCountryFromRecord(rec map[string]any) (string, map[string]string) {
	// Standard MaxMind / Loyalsoldier Country.mmdb order: country -> registered_country -> represented_country
	for _, key := range []string{"country", "registered_country", "represented_country"} {
		sub, ok := rec[key].(map[string]any)
		if !ok {
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(asString(sub["iso_code"])))
		if code == "" {
			continue
		}
		names := extractNamesMap(sub["names"])
		return code, names
	}
	// Fallback: direct iso_code at root (some custom minimal MMDB builds)
	if code := strings.ToUpper(strings.TrimSpace(asString(rec["iso_code"]))); code != "" {
		return code, extractNamesMap(rec["names"])
	}
	return "", nil
}

func extractCityFromRecord(rec map[string]any) string {
	sub, ok := rec["city"].(map[string]any)
	if !ok {
		return ""
	}
	names := extractNamesMap(sub["names"])
	if v := names["en"]; v != "" {
		return v
	}
	for _, v := range names {
		if v != "" {
			return v
		}
	}
	return ""
}

func extractNamesMap(v any) map[string]string {
	raw, ok := v.(map[string]any)
	if !ok || len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, val := range raw {
		if s, ok := val.(string); ok && strings.TrimSpace(s) != "" {
			out[k] = strings.TrimSpace(s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ExtractIP parses an IP address from a raw string that may be a bare IP,
// CIDR ("1.1.1.1/32"), host:port ("[2001:db8::1]:443"), or URL ("ssh://user@1.2.3.4:22").
func ExtractIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	// Direct IP parse (fast path)
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return a.Unmap(), true
	}
	// Strip URL scheme if present (e.g., ssh://root@1.2.3.4:22)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			if a, err := netip.ParseAddr(u.Hostname()); err == nil {
				return a.Unmap(), true
			}
		}
	}
	// Strip user@ prefix (e.g., root@1.2.3.4:22)
	if at := strings.LastIndex(s, "@"); at >= 0 && at+1 < len(s) {
		s = s[at+1:]
	}
	// Strip CIDR suffix (e.g., 10.0.0.1/24)
	if slash := strings.Index(s, "/"); slash > 0 {
		if a, err := netip.ParseAddr(strings.Trim(s[:slash], "[]")); err == nil {
			return a.Unmap(), true
		}
	}
	// Strip port via net.SplitHostPort
	if host, _, err := net.SplitHostPort(s); err == nil {
		if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			return a.Unmap(), true
		}
	}
	// Strip zone ID (e.g., fe80::1%eth0)
	if pct := strings.Index(s, "%"); pct > 0 {
		if a, err := netip.ParseAddr(strings.Trim(s[:pct], "[]")); err == nil {
			return a.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func metaPathForDB(dbPath string) string {
	return dbPath + ".meta.json"
}

func readSidecarMeta(path string) DBMeta {
	raw, err := os.ReadFile(path)
	if err != nil {
		return DBMeta{}
	}
	var meta DBMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return DBMeta{}
	}
	return meta
}

func writeSidecarMeta(path string, meta DBMeta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
