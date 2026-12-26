// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file discussions_hardening_test.go
 * @brief Unit tests covering ephemeral in-memory rsync VFS password references and cred_ref URI stripping.
 * @ingroup rsync
 */
package rsync

import (
	"strings"
	"testing"
)

func TestEphemeralPasswordCredRefStore(t *testing.T) {
	if id := RegisterEphemeralPassword(""); id != "" {
		t.Fatalf("expected empty id for empty password, got %q", id)
	}
	if pw, ok := consumeEphemeralPassword(""); ok || pw != "" {
		t.Fatal("expected empty id consumption to return false")
	}

	rawNoRef := "rsync://backup.example.com:8873/docs"
	if clean, pw, ok := resolveAndStripCredRefURI(rawNoRef); clean != rawNoRef || ok || pw != "" {
		t.Fatalf("unexpected result on URI without cred_ref: clean=%q ok=%v", clean, ok)
	}

	token := RegisterEphemeralPassword("S3cr3t-Rsync-Token!")
	if len(token) != 32 {
		t.Fatalf("expected 32-hex-char token, got %q", token)
	}
	withRef := "rsync://alice@backup.example.com:8873/docs?compress=1&cred_ref=" + token
	cleanURI, pw, ok := resolveAndStripCredRefURI(withRef)
	if !ok || pw != "S3cr3t-Rsync-Token!" {
		t.Fatalf("expected resolved password, ok=%v pw=%q", ok, pw)
	}
	if strings.Contains(cleanURI, "cred_ref") || strings.Contains(cleanURI, token) || !strings.Contains(cleanURI, "compress=1") {
		t.Fatalf("cred_ref not stripped cleanly: %q", cleanURI)
	}

	// Second consumption must fail closed (one-time token)
	if _, pw2, ok2 := resolveAndStripCredRefURI(withRef); ok2 || pw2 != "" {
		t.Fatal("expected ephemeral password token to be single-use")
	}
}
