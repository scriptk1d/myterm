// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
//go:build windows

/**
 * @file wayland_portal_windows.go
 * @brief No-op Wayland portal stub on Windows builds (`CGO_ENABLED=0 GOOS=windows`).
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
func (w *waylandPortalCapturer) AuthorizeAndStart(_ context.Context, _ int) error             { return fmt.Errorf("wayland unsupported on windows") }
func (w *waylandPortalCapturer) AuthorizeAndStartEx(_ context.Context, _ int, _ bool) error   { return fmt.Errorf("wayland unsupported on windows") }
func (w *waylandPortalCapturer) LatestFrame() ([]byte, int, int, string, error)               { return nil, 0, 0, "", fmt.Errorf("wayland unsupported on windows") }
func (w *waylandPortalCapturer) LatestFrameRGBA(_ uint64) (*image.RGBA, uint64, int, int, string, bool, error) { return nil, 0, 0, 0, "", false, fmt.Errorf("wayland unsupported on windows") }
func (w *waylandPortalCapturer) LatestFrameGeometry() (image.Rectangle, bool)                 { return image.Rectangle{}, false }
func (w *waylandPortalCapturer) InjectPointer(_, _, _, _ int, _ uint8) bool                   { return false }
func (w *waylandPortalCapturer) InjectKey(_ uint32, _ bool) bool                              { return false }

func (w *waylandPortalCapturer) GrantedDevices() uint32             { return 0 }
func (w *waylandPortalCapturer) PipelineBackend() string            { return "" }
func (w *waylandPortalCapturer) SetRestoreTokenRD(_ string)         {}
func (w *waylandPortalCapturer) RestoreTokenRD() string             { return "" }
func (w *waylandPortalCapturer) SetOnSessionClosed(_ func())        {}
func (w *waylandPortalCapturer) SetOnRestoreToken(_ func(string))   {}
