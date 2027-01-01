// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file main.go
 * @brief Declarative myterm native GPU application entrypoint assembling all 16
 *        decoupled feature modules onto the composable pkg/wb workbench kernel.
 * @ingroup app_entry
 */
package main

import (
	"log"

	"myterm/modules/adb"
	"myterm/modules/hdc"
	"myterm/modules/automation"
	"myterm/modules/cryptolab"
	"myterm/modules/editor"
	"myterm/modules/filer"
	"myterm/modules/keepass"
	"myterm/modules/ipmi"
	"myterm/modules/k8s"
	"myterm/modules/kvm"
	"myterm/modules/mydesk"
	"myterm/modules/nettopo"
	"myterm/modules/opsmon"
	"myterm/modules/pve"
	"myterm/modules/vsphere"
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
		ID:              "myterm",
		Title:           "myterm",
		PlatformPreInit: preparePlatformGUIEnvironment,
		OnWindowCreated: enforceNativeSquareCorners,
		Modules: []wb.Module{
			term.New(),
			quickcmd.New(),
			remote.New(),
			mydesk.New(mydesk.WithRoles(true, true, true)),
			filer.New(),
			nettopo.New(),
			s3cloud.New(),
			kvm.New(),
			pve.New(),
			vsphere.New(),
			k8s.New(),
			ipmi.New(),
			adb.New(),
			hdc.New(),
			wireguard.New(),
			cryptolab.New(),
			serialpkt.New(),
			tunnels.New(),
			opsmon.New(),
			automation.New(),
			keepass.New(),
			editor.New(),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
