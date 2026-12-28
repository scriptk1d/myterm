// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

// Command ciphervault assembles a dedicated Cryptography Pipeline Studio paired
// with a KeePass KDBX 3.1/4.x Password & Live TOTP Vault.
package main

import (
	"log"

	"myterm/modules/cryptolab"
	"myterm/modules/keepass"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "ciphervault",
		Title: "CipherVault Studio",
		Modules: []wb.Module{
			keepass.New(keepass.WithAutoOpenTab(true)),
			cryptolab.New(),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
