// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command remotedesk assembles an SSHv2 terminal, VNC/RDP graphical remote
// desktop, Quick Commands, and KeePass credential autofill workstation.
package main

import (
	"log"

	"myterm/modules/keepass"
	"myterm/modules/quickcmd"
	"myterm/modules/remote"
	"myterm/modules/term"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "remotedesk",
		Title: "RemoteDesk Studio",
		Modules: []wb.Module{
			term.New(term.WithAutoOpen(false)),
			remote.New(remote.WithBookmarksSidebar(true, true)),
			quickcmd.New(),
			keepass.New(),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
