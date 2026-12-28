// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command kvm-studio assembles a standalone KVM / Libvirt Virtualization and
// VNC Console desktop manager.
package main

import (
	"log"

	"myterm/modules/kvm"
	"myterm/modules/remote"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "kvm-studio",
		Title: "KVM Virtualization Studio",
		Modules: []wb.Module{
			kvm.New(kvm.WithAutoOpenTab(true)),
			remote.New(remote.WithBookmarksSidebar(false, false)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
