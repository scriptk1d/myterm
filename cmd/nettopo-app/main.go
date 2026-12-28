// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command nettopo-app assembles a standalone Network Topology, GeoIP Region
// Badge, and TCP Endpoint Probe desktop application.
package main

import (
	"log"

	"myterm/modules/nettopo"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "nettopo-app",
		Title: "NetTopo & GeoIP Studio",
		Modules: []wb.Module{
			nettopo.New(nettopo.WithAutoOpenTab(true)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
