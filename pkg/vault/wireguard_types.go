// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file wireguard_types.go
 * @brief Persistence struct definition for WireGuard server and client profiles in Vault.
 * @ingroup vault
 */
package vault

import "myterm/pkg/wireguard"

// WireGuardVaultSection stores the built-in WireGuard server configuration and saved client profiles
// inside an encrypted Vault document.
type WireGuardVaultSection struct {
	Server         wireguard.ServerConfig          `json:"server,omitempty"`
	ClientProfiles []wireguard.ClientProfileConfig `json:"client_profiles,omitempty"`
}
