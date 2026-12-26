// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

//go:build !linux && !windows && !darwin

/**
 * @file routes_other.go
 * @brief Fallback OS TUN route stubs for unsupported platforms.
 * @ingroup wireguard
 */
package wireguard

import (
	"context"
	"fmt"
	"runtime"
)

func configureOSTUN(_ context.Context, _, _ string, _ int, _, _ string) (*appliedTUNState, error) {
	return nil, fmt.Errorf("unsupported OS %s for system TUN configuration", runtime.GOOS)
}

func removeOSTUNRoutes(_ context.Context, _ *appliedTUNState) {}
