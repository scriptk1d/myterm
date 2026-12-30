// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows

package mydesk

import "context"

// StartNativeSessionHostIndicator is a no-op on non-Windows platforms where the workbench GUI indicator handles notifications.
func StartNativeSessionHostIndicator(_ context.Context, _ *HostServer) {}
