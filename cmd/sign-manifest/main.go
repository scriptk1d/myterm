// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file main.go
 * @brief Release build helper that signs SHA256SUMS.txt with Ed25519 and verifies
 *        the detached signature against the embedded updater public key.
 * @ingroup cmd
 */
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"myterm/pkg/updater"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sign-manifest <path/to/SHA256SUMS.txt>")
		os.Exit(2)
	}
	manifestPath := os.Args[1]
	privHex := strings.TrimSpace(os.Getenv("MYTERM_RELEASE_ED25519_PRIVATE_KEY"))
	if privHex == "" {
		fmt.Fprintln(os.Stderr, "error: MYTERM_RELEASE_ED25519_PRIVATE_KEY is empty")
		os.Exit(1)
	}
	raw, err := hex.DecodeString(privHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid private key hex: %v\n", err)
		os.Exit(1)
	}
	var priv ed25519.PrivateKey
	switch len(raw) {
	case ed25519.PrivateKeySize:
		priv = ed25519.PrivateKey(raw)
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(raw)
	default:
		fmt.Fprintf(os.Stderr, "error: unexpected private key length %d bytes\n", len(raw))
		os.Exit(1)
	}

	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: read manifest %s: %v\n", manifestPath, err)
		os.Exit(1)
	}
	sig := ed25519.Sign(priv, manifestBytes)
	sigHex := hex.EncodeToString(sig) + "\n"

	pinnedPub := updater.ReleaseSigningPublicKeyHex()
	if pinnedPub == "" {
		fmt.Fprintln(os.Stderr, "error: updater.ReleaseSigningPublicKeyHex() is empty")
		os.Exit(1)
	}
	if err := updater.VerifyManifestEd25519(manifestBytes, []byte(sigHex), pinnedPub); err != nil {
		fmt.Fprintf(os.Stderr, "error: generated signature does not match embedded updater public key: %v\n", err)
		os.Exit(1)
	}

	sigPath := manifestPath + ".sig"
	if err := os.WriteFile(sigPath, []byte(sigHex), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "error: write %s: %v\n", sigPath, err)
		os.Exit(1)
	}
	fmt.Printf("signed %s -> %s (verified against embedded key %s...)\n", manifestPath, sigPath, pinnedPub[:16])
}
