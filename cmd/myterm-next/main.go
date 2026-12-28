// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command myterm-next orchestrates the complete 16-module suite of decoupled
// feature modules onto the pkg/wb composable workbench kernel.
package main

import (
	"log"

	"myterm/modules/automation"
	"myterm/modules/cryptolab"
	"myterm/modules/editor"
	"myterm/modules/filer"
	"myterm/modules/keepass"
	"myterm/modules/kvm"
	"myterm/modules/mydesk"
	"myterm/modules/nettopo"
	"myterm/modules/opsmon"
	"myterm/modules/quickcmd"
	"myterm/modules/remote"
	"myterm/modules/s3cloud"
	"myterm/modules/serialpkt"
	"myterm/modules/term"
	"myterm/modules/tunnels"
	"myterm/modules/wireguard"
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
			nettopo.New(),
			s3cloud.New(),
			kvm.New(),
			wireguard.New(),
			cryptolab.New(),
			serialpkt.New(),
			tunnels.New(),
			opsmon.New(),
			automation.New(),
			keepass.New(),
			editor.New(),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
