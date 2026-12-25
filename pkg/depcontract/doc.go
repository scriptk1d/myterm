// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

// Package depcontract provides runtime contract, wire-protocol, cryptographic
// vector, reactive UI, and cross-OS compilation tests for myterm's external
// module dependencies.
//
// Dependency update bots and maintainers can execute:
//
//	CGO_ENABLED=1 go test -race -count=1 ./pkg/depcontract/...
//
// to verify whether an upgraded module version preserves every contract that
// myterm relies on at runtime.
package depcontract
