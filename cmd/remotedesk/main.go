// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command remotedesk assembles an SSHv2 terminal and VNC/RDP graphical remote
// desktop workstation.
package main

import (
	"log"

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
		},
		OnReady: func(k *wb.Kernel) {
			_ = wb.DispatchURI(k, "ssh://root@127.0.0.1:22")
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
