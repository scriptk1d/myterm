// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command serial-analyzer assembles a standalone Hardware UART Serial & Raw
// TCP/UDP Framed Hex Packet Analyzer tool.
package main

import (
	"log"

	"myterm/modules/cryptolab"
	"myterm/modules/serialpkt"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "serial-analyzer",
		Title: "Serial & Hex Bus Analyzer",
		Modules: []wb.Module{
			serialpkt.New(serialpkt.WithAutoOpenTab(true)),
			cryptolab.New(),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
