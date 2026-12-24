//go:build windows

/**
 * @file display_modes_windows.go
 * @brief Zero-CGO Win32 `EnumDisplayDevicesW` + `EnumDisplaySettingsW` + `ChangeDisplaySettingsExW`
 *        physical monitor resolution mode enumeration and live resolution switching for MyDesk Hosts on Windows.
 * @ingroup mydesk
 */
package mydesk

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winDispAttachedToDesktop uint32 = 0x00000001
	winDispPrimaryDevice     uint32 = 0x00000004
	winEnumCurrentMode       uint32 = 0xFFFFFFFF
	winDMPelsWidth           uint32 = 0x00080000
	winDMPelsHeight          uint32 = 0x00100000
	winDMBitsPerPel          uint32 = 0x00040000
	winDMDisplayFreq         uint32 = 0x00400000
	winCDSFullscreen         uintptr = 0x00000004
	winDispChangeSuccessful  int32   = 0
)

var (
	dispUser32                = syscall.NewLazyDLL("user32.dll")
	procDispEnumDevicesW      = dispUser32.NewProc("EnumDisplayDevicesW")
	procDispEnumSettingsW     = dispUser32.NewProc("EnumDisplaySettingsW")
	procDispChangeSettingsExW = dispUser32.NewProc("ChangeDisplaySettingsExW")
)

type winDispDeviceW struct {
	cb           uint32
	DeviceName   [32]uint16
	DeviceString [128]uint16
	StateFlags   uint32
	DeviceID     [128]uint16
	DeviceKey    [128]uint16
}

type winDispDevModeW struct {
	dmDeviceName       [32]uint16
	dmSpecVersion      uint16
	dmDriverVersion    uint16
	dmSize             uint16
	dmDriverExtra      uint16
	dmFields           uint32
	dmPositionX        int32
	dmPositionY        int32
	dmDisplayOrient    uint32
	dmDisplayFixedOut  uint32
	dmColor            int16
	dmDuplex           int16
	dmYResolution      int16
	dmTTOption         int16
	dmCollate          int16
	dmFormName         [32]uint16
	dmLogPixels        uint16
	dmBitsPerPel       uint32
	dmPelsWidth        uint32
	dmPelsHeight       uint32
	dmDisplayFlags     uint32
	dmDisplayFrequency uint32
	dmPadding          [64]byte
}

func resolveWinDisplayDeviceName(sourceDisplay string) *[32]uint16 {
	wantIdx := -1
	src := strings.TrimSpace(strings.ToLower(sourceDisplay))
	if strings.HasPrefix(src, "screen:") {
		if idx, err := strconv.Atoi(strings.TrimPrefix(src, "screen:")); err == nil && idx >= 0 {
			wantIdx = idx
		}
	}
	var primaryDev *[32]uint16
	activeIdx := 0
	for devNum := uint32(0); devNum < 16; devNum++ {
		var dd winDispDeviceW
		dd.cb = uint32(unsafe.Sizeof(dd))
		r, _, _ := procDispEnumDevicesW.Call(0, uintptr(devNum), uintptr(unsafe.Pointer(&dd)), 0)
		if r == 0 {
			break
		}
		if dd.StateFlags&winDispAttachedToDesktop == 0 {
			continue
		}
		nameCopy := dd.DeviceName
		if dd.StateFlags&winDispPrimaryDevice != 0 && primaryDev == nil {
			primaryDev = &nameCopy
		}
		if wantIdx == activeIdx {
			return &nameCopy
		}
		activeIdx++
	}
	return primaryDev
}

// ListHostDisplayModes enumerates distinct supported `(Width x Height)` hardware display modes on the active Windows monitor.
func ListHostDisplayModes(sourceDisplay, _ string) []ResolutionMode {
	ensureWindowsInputDPIAwareness()
	restoreDPI := enterWindowsInputPerMonitorV2Thread()
	defer restoreDPI()

	devName := resolveWinDisplayDeviceName(sourceDisplay)
	var devPtr uintptr
	if devName != nil {
		devPtr = uintptr(unsafe.Pointer(&devName[0]))
	}
	seen := make(map[string]bool, 16)
	var modes []ResolutionMode

	for modeIdx := uint32(0); modeIdx < 2048; modeIdx++ {
		var dm winDispDevModeW
		dm.dmSize = uint16(unsafe.Sizeof(dm))
		r, _, _ := procDispEnumSettingsW.Call(devPtr, uintptr(modeIdx), uintptr(unsafe.Pointer(&dm)))
		if r == 0 {
			break
		}
		w := int(dm.dmPelsWidth)
		h := int(dm.dmPelsHeight)
		if w < 800 || h < 600 || dm.dmBitsPerPel < 24 {
			continue
		}
		key := fmt.Sprintf("%dx%d", w, h)
		if seen[key] {
			continue
		}
		seen[key] = true
		modes = append(modes, ResolutionMode{
			Width:  w,
			Height: h,
			Label:  fmt.Sprintf("%d x %d", w, h),
		})
	}
	sort.Slice(modes, func(i, j int) bool {
		pi := modes[i].Width * modes[i].Height
		pj := modes[j].Width * modes[j].Height
		if pi != pj {
			return pi > pj
		}
		return modes[i].Width > modes[j].Width
	})
	if len(modes) > 16 {
		modes = modes[:16]
	}
	return modes
}

// SwitchHostDisplayResolution switches the active Windows physical/virtual display to `(width x height)` via `ChangeDisplaySettingsExW`.
func SwitchHostDisplayResolution(sourceDisplay, _ string, width, height int) error {
	ensureWindowsInputDPIAwareness()
	restoreDPI := enterWindowsInputPerMonitorV2Thread()
	defer restoreDPI()

	if width < 640 || height < 480 {
		return fmt.Errorf("mydesk: invalid target display resolution %dx%d", width, height)
	}
	devName := resolveWinDisplayDeviceName(sourceDisplay)
	var devPtr uintptr
	devLabel := "Primary Display"
	if devName != nil {
		devPtr = uintptr(unsafe.Pointer(&devName[0]))
		devLabel = windows.UTF16ToString(devName[:])
	}

	var cur winDispDevModeW
	cur.dmSize = uint16(unsafe.Sizeof(cur))
	curFreq := uint32(60)
	if r, _, _ := procDispEnumSettingsW.Call(devPtr, uintptr(winEnumCurrentMode), uintptr(unsafe.Pointer(&cur))); r != 0 {
		if int(cur.dmPelsWidth) == width && int(cur.dmPelsHeight) == height {
			return nil
		}
		if cur.dmDisplayFrequency > 0 {
			curFreq = cur.dmDisplayFrequency
		}
	}

	// Pick best matching hardware mode (preferring current refresh rate & 32bpp)
	var best winDispDevModeW
	found := false
	for modeIdx := uint32(0); modeIdx < 2048; modeIdx++ {
		var dm winDispDevModeW
		dm.dmSize = uint16(unsafe.Sizeof(dm))
		r, _, _ := procDispEnumSettingsW.Call(devPtr, uintptr(modeIdx), uintptr(unsafe.Pointer(&dm)))
		if r == 0 {
			break
		}
		if int(dm.dmPelsWidth) != width || int(dm.dmPelsHeight) != height || dm.dmBitsPerPel < 24 {
			continue
		}
		if !found || dm.dmBitsPerPel > best.dmBitsPerPel || dm.dmDisplayFrequency == curFreq {
			best = dm
			found = true
			if dm.dmBitsPerPel >= 32 && dm.dmDisplayFrequency == curFreq {
				break
			}
		}
	}

	if !found {
		best = cur
		best.dmSize = uint16(unsafe.Sizeof(best))
		best.dmPelsWidth = uint32(width)
		best.dmPelsHeight = uint32(height)
		best.dmBitsPerPel = 32
		best.dmFields = winDMPelsWidth | winDMPelsHeight | winDMBitsPerPel
	} else {
		best.dmFields = winDMPelsWidth | winDMPelsHeight | winDMBitsPerPel | winDMDisplayFreq
	}

	ret, _, _ := procDispChangeSettingsExW.Call(devPtr, uintptr(unsafe.Pointer(&best)), 0, 0, 0)
	code := int32(ret)
	if code == winDispChangeSuccessful {
		return nil
	}

	// Fallback 1: Drop fixed frequency constraint (virtual GPUs / fractional 59.94Hz panels often reject explicit dmDisplayFrequency)
	retry := best
	retry.dmFields = winDMPelsWidth | winDMPelsHeight | winDMBitsPerPel
	ret, _, _ = procDispChangeSettingsExW.Call(devPtr, uintptr(unsafe.Pointer(&retry)), 0, 0, 0)
	if int32(ret) == winDispChangeSuccessful {
		return nil
	}

	// Fallback 2: Width & Height only with CDS_FULLSCREEN dynamic mode switch
	retry2 := cur
	retry2.dmSize = uint16(unsafe.Sizeof(retry2))
	retry2.dmPelsWidth = uint32(width)
	retry2.dmPelsHeight = uint32(height)
	retry2.dmFields = winDMPelsWidth | winDMPelsHeight
	ret, _, _ = procDispChangeSettingsExW.Call(devPtr, uintptr(unsafe.Pointer(&retry2)), 0, winCDSFullscreen, 0)
	code = int32(ret)
	if code != winDispChangeSuccessful {
		return fmt.Errorf("mydesk: ChangeDisplaySettingsExW(%s -> %dx%d) failed (code %d)", devLabel, width, height, code)
	}
	return nil
}
