// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows

package mydesk

import "context"

// StartNativeSessionHostIndicator is a no-op stub on non-Windows platforms.
func StartNativeSessionHostIndicator(_ context.Context, _ *HostServer) {}

// StartNativeSessionHostIndicatorEx is a no-op stub on non-Windows platforms.
func StartNativeSessionHostIndicatorEx(_ context.Context, _ *HostServer, _ bool, _ func()) {}
