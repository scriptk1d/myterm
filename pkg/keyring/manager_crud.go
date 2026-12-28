/**
 * @file manager_crud.go
 * @brief Read-write entry CRUD across built-in vault and mounted KeePass .kdbx databases, bulk lock, and source helpers.
 * @license MIT AND LicenseRef-MITNC-1.0
 */
package keyring

import (
	"fmt"
	"strings"
	"time"

	"myterm/pkg/keepass"
)

// ResetBuiltin replaces all built-in entries atomically (used when loading vault.Payload).
func (m *Manager) ResetBuiltin(entries []Entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.builtin = make(map[string]Entry, len(entries))
	for _, e := range entries {
		if strings.TrimSpace(e.ID) == "" {
			e.ID = keepass.NewUUID().String()
		}
		e.SourceID = SourceBuiltin
		if e.Kind == "" {
			e.Kind = KindPassword
		}
		m.builtin[e.ID] = e
	}
}

// UpsertEntry inserts or updates an entry inside either SourceBuiltin or an unlocked mounted .kdbx database,
// persisting the updated .kdbx database atomically to disk when sourceID refers to a mounted KeePass vault.
func (m *Manager) UpsertEntry(sourceID string, e Entry) (Entry, error) {
	src := strings.TrimSpace(sourceID)
	if src == "" || src == SourceBuiltin {
		return m.UpsertBuiltin(e), nil
	}

	m.mu.Lock()
	mv, ok := m.vaults[src]
	if !ok {
		m.mu.Unlock()
		return Entry{}, fmt.Errorf("keyring: unknown vault source %q", src)
	}
	if !mv.unlocked || mv.db == nil {
		m.mu.Unlock()
		return Entry{}, fmt.Errorf("keyring: KeePass vault %q is locked", mv.name)
	}

	now := time.Now().UTC().Truncate(time.Second)
	if strings.TrimSpace(e.ID) == "" {
		e.ID = keepass.NewUUID().String()
	} else if _, err := keepass.ParseUUID(e.ID); err != nil {
		e.ID = keepass.NewUUID().String()
	}
	e.SourceID = src
	if e.Kind == "" {
		e.Kind = KindPassword
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = now
	}
	e.UpdatedAt = now

	// Remove any old placement of this UUID in case its Folder changed
	removeEntryFromGroup(mv.db.Root, e.ID)
	grp := mv.db.EnsureGroupPath(e.Folder)
	ke := ToKeepassEntry(e)
	grp.Entries = append(grp.Entries, ke)
	mv.entries = FromKeepassDatabase(src, mv.db)

	path := mv.path
	db := mv.db
	creds := mv.creds
	opts := mv.saveOpts
	m.mu.Unlock()

	if err := keepass.SaveFile(path, db, creds, opts); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// DeleteEntry removes an entry by ID from either SourceBuiltin or an unlocked mounted .kdbx database.
func (m *Manager) DeleteEntry(sourceID, entryID string) error {
	src := strings.TrimSpace(sourceID)
	if src == "" || src == SourceBuiltin {
		if !m.DeleteBuiltin(entryID) {
			return fmt.Errorf("keyring: entry %q not found", entryID)
		}
		return nil
	}

	m.mu.Lock()
	mv, ok := m.vaults[src]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("keyring: unknown vault source %q", src)
	}
	if !mv.unlocked || mv.db == nil {
		m.mu.Unlock()
		return fmt.Errorf("keyring: KeePass vault %q is locked", mv.name)
	}
	if !removeEntryFromGroup(mv.db.Root, entryID) {
		m.mu.Unlock()
		return fmt.Errorf("keyring: entry %q not found in %q", entryID, mv.name)
	}
	mv.entries = FromKeepassDatabase(src, mv.db)
	path := mv.path
	db := mv.db
	creds := mv.creds
	opts := mv.saveOpts
	m.mu.Unlock()

	return keepass.SaveFile(path, db, creds, opts)
}

func removeEntryFromGroup(g *keepass.Group, uuidStr string) bool {
	if g == nil {
		return false
	}
	removed := false
	kept := g.Entries[:0]
	for _, entry := range g.Entries {
		if strings.EqualFold(entry.UUID.String(), uuidStr) {
			removed = true
			continue
		}
		kept = append(kept, entry)
	}
	g.Entries = kept
	for i := range g.Groups {
		if removeEntryFromGroup(g.Groups[i], uuidStr) {
			removed = true
		}
	}
	return removed
}

// UnmountKDBX detaches a mounted .kdbx vault from memory without deleting the file on disk.
func (m *Manager) UnmountKDBX(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	mv, ok := m.vaults[id]
	if !ok {
		return false
	}
	mv.db = nil
	mv.entries = nil
	mv.creds = keepass.Credentials{}
	delete(m.vaults, id)
	return true
}

// LockAllKDBX clears all decrypted .kdbx databases and master credentials from memory (invoked on workspace lock).
func (m *Manager) LockAllKDBX() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, mv := range m.vaults {
		mv.db = nil
		mv.entries = nil
		mv.creds = keepass.Credentials{}
		mv.unlocked = false
	}
}

// MountedKDBXPaths returns the sorted file paths of all currently mounted external .kdbx databases.
func (m *Manager) MountedKDBXPaths() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	paths := make([]string, 0, len(m.vaults))
	for _, mv := range m.vaults {
		if strings.TrimSpace(mv.path) != "" {
			paths = append(paths, mv.path)
		}
	}
	return paths
}

// HasLockedVaults reports whether at least one mounted .kdbx database is currently locked.
func (m *Manager) HasLockedVaults() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, mv := range m.vaults {
		if !mv.unlocked {
			return true
		}
	}
	return false
}

// SourceByID returns metadata for a specific source ID ("builtin" or mounted vault ID).
func (m *Manager) SourceByID(sourceID string) (SourceInfo, bool) {
	for _, s := range m.Sources() {
		if s.ID == sourceID {
			return s, true
		}
	}
	return SourceInfo{}, false
}
