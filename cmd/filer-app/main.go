// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command filer-app assembles a standalone, zero-clutter native GPU File Browser.
package main

import (
	"log"

	"myterm/modules/filer"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "filer-app",
		Title: "MyFiler",
		Modules: []wb.Module{
			filer.New(filer.WithAutoOpenTab(true)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
