// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !windows

package workbench

import (
	"context"

	"myterm/pkg/opsprobe"
)

func probeLocalWindowsServicesNative() ([]opsprobe.WindowsService, bool) {
	return nil, false
}

func probeLocalWindowsSecondaryDirect(_ context.Context, _ string) (
	svcs []opsprobe.WindowsService,
	pods []opsprobe.K8sPod,
	wsls []opsprobe.WSLDistro,
	tasks []opsprobe.WindowsScheduledTask,
	handled bool,
) {
	return nil, nil, nil, nil, false
}

func probeLocalWindowsVMsDirect(_ context.Context) (string, bool) {
	return "", false
}
