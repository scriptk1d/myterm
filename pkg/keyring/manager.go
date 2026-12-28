/**
 * @file manager.go
 * @brief Thread-safe multi-source keyring manager combining built-in entries and mounted KeePass vaults.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keyring

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"myterm/pkg/keepass"
)

type mountedVault struct {
	id       string
	name     string
	path     string
	header   keepass.HeaderInfo
	db       *keepass.Database
	creds    keepass.Credentials
	saveOpts keepass.SaveOptions
	entries  []Entry
	unlocked bool
}

// Manager coordinates myterm's built-in keyring entries alongside zero or more
// mounted external KeePass .kdbx databases.
type Manager struct {
	mu      sync.RWMutex
	builtin map[string]Entry
	vaults  map[string]*mountedVault
}

// NewManager initializes an empty thread-safe keyring Manager.
func NewManager() *Manager {
	return &Manager{
		builtin: make(map[string]Entry),
		vaults:  make(map[string]*mountedVault),
	}
}

// UpsertBuiltin adds or replaces an entry in the built-in vault.
func (m *Manager) UpsertBuiltin(e Entry) Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC().Truncate(time.Second)
	if strings.TrimSpace(e.ID) == "" {
		e.ID = keepass.NewUUID().String()
	}
	e.SourceID = SourceBuiltin
	if e.Kind == "" {
		e.Kind = KindPassword
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	e.UpdatedAt = now
	m.builtin[e.ID] = e
	return e
}

// DeleteBuiltin removes an entry from the built-in vault by ID.
func (m *Manager) DeleteBuiltin(entryID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.builtin[entryID]; !ok {
		return false
	}
	delete(m.builtin, entryID)
	return true
}

// BuiltinEntries returns a sorted copy of all built-in entries.
func (m *Manager) BuiltinEntries() []Entry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Entry, 0, len(m.builtin))
	for _, e := range m.builtin {
		out = append(out, e)
	}
	sortEntries(out)
	return out
}

// MountKDBX registers an existing .kdbx file path in locked state after inspecting its header.
func (m *Manager) MountKDBX(id, name, path string) (SourceInfo, error) {
	hdr, err := keepass.InspectHeaderFile(path)
	if err != nil {
		return SourceInfo{}, err
	}
	if strings.TrimSpace(id) == "" {
		id = keepass.NewUUID().String()
	}
	if strings.TrimSpace(name) == "" {
		name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	mv := &mountedVault{
		id:       id,
		name:     name,
		path:     path,
		header:   hdr,
		saveOpts: keepass.DefaultSaveOptions(),
	}
	m.vaults[id] = mv
	return sourceInfoForVault(mv), nil
}

// CreateKDBX creates a new KDBX 4.x database on disk, mounts it, and leaves it unlocked.
func (m *Manager) CreateKDBX(id, name, path string, creds keepass.Credentials, opts keepass.SaveOptions) (SourceInfo, error) {
	if strings.TrimSpace(id) == "" {
		id = keepass.NewUUID().String()
	}
	if strings.TrimSpace(name) == "" {
		name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	db := keepass.NewDatabase(name)
	if err := keepass.SaveFile(path, db, creds, opts); err != nil {
		return SourceInfo{}, err
	}
	hdr, err := keepass.InspectHeaderFile(path)
	if err != nil {
		return SourceInfo{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	mv := &mountedVault{
		id:       id,
		name:     name,
		path:     path,
		header:   hdr,
		db:       db,
		creds:    creds,
		saveOpts: opts,
		entries:  FromKeepassDatabase(id, db),
		unlocked: true,
	}
	m.vaults[id] = mv
	return sourceInfoForVault(mv), nil
}

// UnlockKDBX decrypts a mounted KeePass vault and caches its entries in memory.
func (m *Manager) UnlockKDBX(id string, creds keepass.Credentials) (SourceInfo, error) {
	m.mu.RLock()
	mv, ok := m.vaults[id]
	if !ok {
		m.mu.RUnlock()
		return SourceInfo{}, fmt.Errorf("keyring: unknown vault source %q", id)
	}
	path := mv.path
	m.mu.RUnlock()

	db, err := keepass.OpenFile(path, creds)
	if err != nil {
		return SourceInfo{}, err
	}
	entries := FromKeepassDatabase(id, db)

	m.mu.Lock()
	defer m.mu.Unlock()
	mv, ok = m.vaults[id]
	if !ok {
		return SourceInfo{}, fmt.Errorf("keyring: vault source %q was unmounted", id)
	}
	mv.db = db
	mv.header = db.Header
	mv.creds = creds
	mv.entries = entries
	mv.unlocked = true
	if db.Name != "" {
		mv.name = db.Name
	}
	return sourceInfoForVault(mv), nil
}

// LockKDBX clears decrypted entries and credentials from memory for the given vault.
func (m *Manager) LockKDBX(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	mv, ok := m.vaults[id]
	if !ok {
		return fmt.Errorf("keyring: unknown vault source %q", id)
	}
	mv.db = nil
	mv.entries = nil
	mv.creds = keepass.Credentials{}
	mv.unlocked = false
	return nil
}

// SaveKDBX persists an unlocked mounted vault back to disk.
func (m *Manager) SaveKDBX(id string) error {
	m.mu.RLock()
	mv, ok := m.vaults[id]
	if !ok {
		m.mu.RUnlock()
		return fmt.Errorf("keyring: unknown vault source %q", id)
	}
	if !mv.unlocked || mv.db == nil {
		m.mu.RUnlock()
		return fmt.Errorf("keyring: vault source %q is locked", id)
	}
	path := mv.path
	db := mv.db
	creds := mv.creds
	opts := mv.saveOpts
	m.mu.RUnlock()

	return keepass.SaveFile(path, db, creds, opts)
}

// ImportKDBXIntoBuiltin reads a .kdbx file and imports all entries into the built-in keyring.
func (m *Manager) ImportKDBXIntoBuiltin(path string, creds keepass.Credentials) (int, error) {
	db, err := keepass.OpenFile(path, creds)
	if err != nil {
		return 0, err
	}
	entries := FromKeepassDatabase(SourceBuiltin, db)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range entries {
		e.SourceID = SourceBuiltin
		if e.ID == "" {
			e.ID = keepass.NewUUID().String()
		}
		m.builtin[e.ID] = e
	}
	return len(entries), nil
}

// ExportBuiltinToKDBX writes all built-in keyring entries into a new encrypted .kdbx file.
func (m *Manager) ExportBuiltinToKDBX(path, dbName string, creds keepass.Credentials, opts keepass.SaveOptions) error {
	entries := m.BuiltinEntries()
	db := ToKeepassDatabase(entries, dbName)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return keepass.SaveFile(path, db, creds, opts)
}

// Sources returns metadata for the built-in store and all mounted .kdbx vaults.
func (m *Manager) Sources() []SourceInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []SourceInfo{
		{
			ID:         SourceBuiltin,
			Name:       "myterm Built-in Keyring",
			Format:     "vault",
			Unlocked:   true,
			EntryCount: len(m.builtin),
		},
	}
	for _, mv := range m.vaults {
		out = append(out, sourceInfoForVault(mv))
	}
	return out
}

// Lookup searches the built-in store and all unlocked vaults for an entry by ID.
func (m *Manager) Lookup(entryID string) (Entry, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if e, ok := m.builtin[entryID]; ok {
		return e, true
	}
	for _, mv := range m.vaults {
		if !mv.unlocked {
			continue
		}
		for _, e := range mv.entries {
			if e.ID == entryID {
				return e, true
			}
		}
	}
	return Entry{}, false
}

// ListAll returns all unlocked entries optionally filtered by substring query and kind.
func (m *Manager) ListAll(filter, kind string) []Entry {
	m.mu.RLock()
	defer m.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(filter))
	k := strings.ToLower(strings.TrimSpace(kind))
	var out []Entry

	match := func(e Entry) bool {
		if k != "" && !strings.EqualFold(e.Kind, k) {
			return false
		}
		if q == "" {
			return true
		}
		if strings.Contains(strings.ToLower(e.Title), q) ||
			strings.Contains(strings.ToLower(e.Username), q) ||
			strings.Contains(strings.ToLower(e.Folder), q) ||
			strings.Contains(strings.ToLower(e.HostPattern), q) ||
			strings.Contains(strings.ToLower(e.Notes), q) {
			return true
		}
		for _, tag := range e.Tags {
			if strings.Contains(strings.ToLower(tag), q) {
				return true
			}
		}
		return false
	}

	for _, e := range m.builtin {
		if match(e) {
			out = append(out, e)
		}
	}
	for _, mv := range m.vaults {
		if !mv.unlocked {
			continue
		}
		for _, e := range mv.entries {
			if match(e) {
				out = append(out, e)
			}
		}
	}
	sortEntries(out)
	return out
}

// MatchForHost returns ranked credential candidates matching host, username, and optional scheme.
func (m *Manager) MatchForHost(host, user, scheme string) []Entry {
	h := strings.ToLower(strings.TrimSpace(host))
	u := strings.ToLower(strings.TrimSpace(user))
	s := strings.ToLower(strings.TrimSpace(scheme))
	if h == "" {
		return nil
	}

	type scored struct {
		entry Entry
		score int
	}

	all := m.ListAll("", "")
	var matches []scored
	for _, e := range all {
		sc := 0
		hp := strings.ToLower(strings.TrimSpace(e.HostPattern))
		title := strings.ToLower(strings.TrimSpace(e.Title))
		if hp != "" {
			if strings.Contains(hp, h) {
				sc += 50
			}
			if s != "" && strings.HasPrefix(hp, s+"://") {
				sc += 10
			}
		}
		if strings.Contains(title, h) {
			sc += 25
		}
		if u != "" && strings.EqualFold(e.Username, u) {
			sc += 20
		}
		if sc > 0 {
			matches = append(matches, scored{entry: e, score: sc})
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		return strings.ToLower(matches[i].entry.Title) < strings.ToLower(matches[j].entry.Title)
	})

	out := make([]Entry, len(matches))
	for i, m := range matches {
		out[i] = m.entry
	}
	return out
}

func sourceInfoForVault(mv *mountedVault) SourceInfo {
	return SourceInfo{
		ID:         mv.id,
		Name:       mv.name,
		Path:       mv.path,
		Format:     mv.header.FormatVersion(),
		Cipher:     string(mv.header.Cipher),
		KDF:        string(mv.header.KDF),
		Unlocked:   mv.unlocked,
		EntryCount: len(mv.entries),
	}
}

func sortEntries(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		fi := strings.ToLower(entries[i].Folder)
		fj := strings.ToLower(entries[j].Folder)
		if fi != fj {
			return fi < fj
		}
		return strings.ToLower(entries[i].Title) < strings.ToLower(entries[j].Title)
	})
}
