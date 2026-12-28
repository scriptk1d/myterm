// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command mydesk-app assembles a standalone Zero-Trust E2EE MyDesk Remote
// Control Client, Host Server, and headless --mydesk-relay hub.
package main

import (
	"log"

	"myterm/modules/mydesk"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "mydesk-app",
		Title: "MyDesk Remote Control",
		Modules: []wb.Module{
			mydesk.New(mydesk.WithAutoOpenTab(true), mydesk.WithRoles(true, true, true)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
