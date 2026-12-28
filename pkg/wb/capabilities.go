// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package wb

import (
	"errors"
	"fmt"
	"reflect"
	"strings"

	"myterm/pkg/protocol"
)

// ErrCapabilityUnavailable is returned when an optional cross-module capability
// has not been provided by any mounted module.
var ErrCapabilityUnavailable = errors.New("wb: requested capability is not mounted")

// Provide registers an implementation of capability interface T on the Kernel.
// Multiple modules may provide the same capability interface (for example,
// both local terminal and SSH remote modules may provide TerminalSinkCap).
func Provide[T any](k *Kernel, impl T) {
	if k == nil {
		return
	}
	key := reflect.TypeFor[T]()
	k.capMu.Lock()
	k.caps[key] = append(k.caps[key], impl)
	k.capMu.Unlock()
	k.bumpCapRevision()
}

// Use retrieves the first registered implementation of capability interface T.
func Use[T any](k *Kernel) (T, bool) {
	var zero T
	if k == nil {
		return zero, false
	}
	key := reflect.TypeFor[T]()
	k.capMu.RLock()
	list := k.caps[key]
	k.capMu.RUnlock()
	for _, item := range list {
		if typed, ok := item.(T); ok {
			return typed, true
		}
	}
	return zero, false
}

// UseAll retrieves all registered implementations of capability interface T in
// registration order.
func UseAll[T any](k *Kernel) []T {
	if k == nil {
		return nil
	}
	key := reflect.TypeFor[T]()
	k.capMu.RLock()
	list := append([]any(nil), k.caps[key]...)
	k.capMu.RUnlock()
	if len(list) == 0 {
		return nil
	}
	out := make([]T, 0, len(list))
	for _, item := range list {
		if typed, ok := item.(T); ok {
			out = append(out, typed)
		}
	}
	return out
}

// HasCapability reports whether at least one module provides capability T.
func HasCapability[T any](k *Kernel) bool {
	_, ok := Use[T](k)
	return ok
}

// TerminalSinkCap is provided by modules that host interactive byte-stream or
// shell sessions (such as local terminals, SSH tabs, or serial consoles) and
// consumed by automation modules (such as QuickCmd snippets).
type TerminalSinkCap interface {
	SinkModuleID() string
	OwnsTab(tabID string) bool
	HasActiveTerminal() bool
	ActiveTerminalLabel() string
	SendTerminalBytes(data []byte) error
	SendTerminalCommand(line string, appendNewline bool) error
}

// ResolveActiveTerminalSink selects the best currently active TerminalSinkCap,
// preferring the provider that owns the currently focused workspace tab.
func ResolveActiveTerminalSink(k *Kernel) (TerminalSinkCap, bool) {
	sinks := UseAll[TerminalSinkCap](k)
	if len(sinks) == 0 {
		return nil, false
	}
	activeTabID := ""
	if k != nil && k.ActiveTabID != nil {
		activeTabID = k.ActiveTabID.Peek()
	}
	if activeTabID != "" {
		for _, s := range sinks {
			if s.OwnsTab(activeTabID) && s.HasActiveTerminal() {
				return s, true
			}
		}
	}
	for _, s := range sinks {
		if s.HasActiveTerminal() {
			return s, true
		}
	}
	return nil, false
}

// CredentialRecord is a normalized secret record exchanged across modules via
// CredentialProviderCap without exposing provider internals.
type CredentialRecord struct {
	ID       string
	Provider string
	Title    string
	Username string
	Password string
	URL      string
	OTPCode  string
	Notes    string
}

// CredentialProviderCap is provided by password managers / secret vaults (such
// as KeePass) and consumed by connection modules (such as SSH, VNC/RDP, MyDesk,
// or S3/SFTP).
type CredentialProviderCap interface {
	ProviderID() string
	ProviderTitle() string
	IsUnlocked() bool
	ListCredentials(query string) []CredentialRecord
	MatchTarget(target string) []CredentialRecord
	OpenVaultUI(k *Kernel)
}

// CollectMatchingCredentials aggregates matching credentials across all
// unlocked CredentialProviderCap modules.
func CollectMatchingCredentials(k *Kernel, target string) []CredentialRecord {
	providers := UseAll[CredentialProviderCap](k)
	var out []CredentialRecord
	for _, p := range providers {
		if !p.IsUnlocked() {
			continue
		}
		if strings.TrimSpace(target) == "" {
			out = append(out, p.ListCredentials("")...)
		} else {
			matches := p.MatchTarget(target)
			if len(matches) == 0 {
				matches = p.ListCredentials("")
			}
			out = append(out, matches...)
		}
	}
	return out
}

// VFSMountInfo describes a live browsable filesystem endpoint exposed by any
// mounted protocol module (such as an active SSH/SFTP session).
type VFSMountInfo struct {
	ID       string
	ModuleID string
	Label    string
	Scheme   string
	RootPath string
	VFS      protocol.VFSSession
}

// VFSProviderCap exposes remote or virtual filesystems to the File Browser
// module without requiring direct package imports.
type VFSProviderCap interface {
	ProviderID() string
	ActiveVFSMounts() []VFSMountInfo
}

// CollectVFSMounts returns all currently available virtual filesystem mounts
// across mounted VFSProviderCap modules.
func CollectVFSMounts(k *Kernel) []VFSMountInfo {
	providers := UseAll[VFSProviderCap](k)
	var out []VFSMountInfo
	for _, p := range providers {
		out = append(out, p.ActiveVFSMounts()...)
	}
	return out
}

// CryptoServiceCap exposes cryptographic hashing, inspection, and pipeline
// studio handoff to sibling modules (such as File Browser or KeePass).
type CryptoServiceCap interface {
	OpenPayloadInStudio(k *Kernel, sourceLabel string, payload []byte, initialOpID string)
	ComputeDigestHex(alg string, payload []byte) (string, error)
}

// URIOpenerCap routes scheme-prefixed URIs (such as ssh://, vnc://, rdp://,
// mydesk://, file://, kdbx://) to whichever mounted module handles the scheme.
type URIOpenerCap interface {
	Schemes() []string
	OpenURI(k *Kernel, rawURI string) error
}

// DispatchURI routes rawURI to the mounted URIOpenerCap supporting its scheme.
func DispatchURI(k *Kernel, rawURI string) error {
	trimmed := strings.TrimSpace(rawURI)
	idx := strings.Index(trimmed, "://")
	if idx <= 0 {
		return fmt.Errorf("wb: URI %q missing scheme", rawURI)
	}
	scheme := strings.ToLower(strings.TrimSpace(trimmed[:idx]))
	for _, opener := range UseAll[URIOpenerCap](k) {
		for _, s := range opener.Schemes() {
			if strings.EqualFold(strings.TrimSpace(s), scheme) {
				return opener.OpenURI(k, trimmed)
			}
		}
	}
	return fmt.Errorf("%w: no module registered for scheme %q", ErrCapabilityUnavailable, scheme)
}
