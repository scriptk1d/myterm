// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command myterm-next demonstrates the full modular orchestration of all
// decoupled workbench modules (Terminal, QuickCmd, Remote SSH/VNC/RDP, MyDesk,
// File Browser, CryptoLab, and KeePass) managed by pkg/wb.
package main

import (
	"log"

	"myterm/modules/cryptolab"
	"myterm/modules/filer"
	"myterm/modules/keepass"
	"myterm/modules/mydesk"
	"myterm/modules/quickcmd"
	"myterm/modules/remote"
	"myterm/modules/term"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "myterm-next",
		Title: "myterm Modular Workbench",
		Modules: []wb.Module{
			term.New(term.WithAutoOpen(true), term.WithSmoothCursor(true)),
			remote.New(remote.WithBookmarksSidebar(true, true)),
			mydesk.New(mydesk.WithRoles(true, true, true)),
			filer.New(),
			cryptolab.New(),
			keepass.New(),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
