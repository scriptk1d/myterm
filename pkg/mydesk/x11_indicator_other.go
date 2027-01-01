// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux

package mydesk

import "context"

// RunPureX11SessionIndicatorLoop is only used on Linux X11 desktops.
func RunPureX11SessionIndicatorLoop(ctx context.Context, _ *ServiceCore, onReady func()) error {
	if onReady != nil {
		onReady()
	}
	<-ctx.Done()
	return nil
}
