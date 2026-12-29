// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build darwin

/**
 * @file wayland_portal_darwin.go
 * @brief No-op Wayland portal stub on macOS builds (`CGO_ENABLED=0 GOOS=darwin`).
 * @ingroup webshare
 */
package webshare

import (
	"context"
	"fmt"
	"image"
)

func IsWaylandSession() bool { return false }

type waylandPortalCapturer struct{}

func (w *waylandPortalCapturer) IsAuthorized() bool                                           { return false }
func (w *waylandPortalCapturer) HasRemoteInput() bool                                         { return false }
func (w *waylandPortalCapturer) ClearAuthBackoff()                                            {}
func (w *waylandPortalCapturer) InAuthBackoff() bool                                          { return false }
func (w *waylandPortalCapturer) CancelPendingAuth()                                           {}
func (w *waylandPortalCapturer) ResetSelection()                                              {}
func (w *waylandPortalCapturer) Close()                                                       {}
func (w *waylandPortalCapturer) AuthorizeAndStart(_ context.Context, _ int) error             { return fmt.Errorf("wayland unsupported on darwin") }
func (w *waylandPortalCapturer) AuthorizeAndStartEx(_ context.Context, _ int, _ bool) error   { return fmt.Errorf("wayland unsupported on darwin") }
func (w *waylandPortalCapturer) LatestFrame() ([]byte, int, int, string, error)               { return nil, 0, 0, "", fmt.Errorf("wayland unsupported on darwin") }
func (w *waylandPortalCapturer) LatestFrameGeometry() (image.Rectangle, bool)                 { return image.Rectangle{}, false }
func (w *waylandPortalCapturer) InjectPointer(_, _, _, _ int, _ uint8) bool                   { return false }
func (w *waylandPortalCapturer) InjectKey(_ uint32, _ bool) bool                              { return false }
