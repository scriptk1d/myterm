//go:build !windows && !linux

/**
 * @file display_modes_other.go
 * @brief Fallback stub on platforms without direct OS display mode switching APIs (stream scaling remains 100% supported).
 * @ingroup mydesk
 */
package mydesk

import "errors"

// ListHostDisplayModes returns nil on platforms where OS display mode switching is not exposed.
func ListHostDisplayModes(_, _ string) []ResolutionMode {
	return nil
}

// SwitchHostDisplayResolution returns an unsupported error on platforms without OS display mode switching.
func SwitchHostDisplayResolution(_, _ string, _, _ int) error {
	return errors.New("mydesk: remote OS display mode switching is not supported on this host OS; use stream resolution scaling")
}
