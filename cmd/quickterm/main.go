// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command quickterm assembles a lightweight GPU terminal with a right-docked
// Quick Commands panel (zero unused left/bottom chrome).
package main

import (
	"log"

	"myterm/modules/quickcmd"
	"myterm/modules/term"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "quickterm",
		Title: "QuickTerm",
		Modules: []wb.Module{
			term.New(term.WithAutoOpen(true), term.WithSmoothCursor(true)),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
