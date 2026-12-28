//go:build linux

/**
 * @file gtk_env_linux.go
 * @brief Pre-GTK4 Linux renderer validation (preventing Vulkan initialization errors on VM/non-Vulkan DRM drivers)
 *        and clean stderr filter for legacy GTK3-in-GTK4 desktop theme CSS warnings (`-gtk-icon-effect`).
 * @ingroup app_entry
 */
package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"golang.org/x/sys/unix"
)

var linuxGUIEnvOnce sync.Once

// virtualOrDisplayOnlyDRMDrivers lists virtualized and display-only Linux DRM kernel drivers
// that expose `/sys/class/drm/renderD*` without a hardware Vulkan physical device.
var virtualOrDisplayOnlyDRMDrivers = map[string]bool{
	"simpledrm":          true,
	"simple-framebuffer": true,
	"bochs":              true,
	"bochs-drm":          true,
	"cirrus":             true,
	"cirrus-qemu":        true,
	"vboxvideo":          true,
	"vmwgfx":             true,
	"virtio_gpu":         true,
	"virtio-pci":         true,
	"qxl":                true,
	"hyperv_drm":         true,
	"xen_drm_front":      true,
	"ast":                true,
	"mgag200":            true,
	"udl":                true,
	"vkms":               true,
	"evdi":               true,
}

func hasHardwareVulkanCapableGPU() bool {
	if os.Getenv("MYGO_GPU") == "0" {
		return false
	}
	var hwDrivers []string
	if m, _ := filepath.Glob("/dev/nvidia*"); len(m) > 0 {
		hwDrivers = append(hwDrivers, "nvidia")
	}
	nodes, _ := filepath.Glob("/sys/class/drm/renderD*")
	for _, node := range nodes {
		target, err := os.Readlink(filepath.Join(node, "device", "driver"))
		if err != nil {
			continue
		}
		drv := strings.ToLower(filepath.Base(target))
		if drv == "" || virtualOrDisplayOnlyDRMDrivers[drv] {
			continue
		}
		hwDrivers = append(hwDrivers, drv)
	}
	if _, err := os.Stat("/dev/dxg"); err == nil && os.Getenv("GALLIUM_DRIVER") == "d3d12" {
		hwDrivers = append(hwDrivers, "d3d12")
	}
	if len(hwDrivers) == 0 {
		return false
	}
	return hasInstalledHardwareVulkanICD(hwDrivers)
}

func hasInstalledHardwareVulkanICD(hwDrivers []string) bool {
	for _, envKey := range []string{"VK_DRIVER_FILES", "VK_ICD_FILENAMES"} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			for _, p := range filepath.SplitList(v) {
				if p != "" && !strings.Contains(strings.ToLower(filepath.Base(p)), "lvp") {
					if _, err := os.Stat(p); err == nil {
						return true
					}
				}
			}
		}
	}
	icdDirs := []string{
		"/usr/share/vulkan/icd.d",
		"/etc/vulkan/icd.d",
		"/usr/local/share/vulkan/icd.d",
		"/usr/lib/x86_64-linux-gnu/GL/vulkan/icd.d",
		"/usr/lib/aarch64-linux-gnu/GL/vulkan/icd.d",
		"/usr/lib/GL/vulkan/icd.d",
	}
	var icdNames []string
	for _, dir := range icdDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				continue
			}
			lower := strings.ToLower(e.Name())
			if strings.Contains(lower, "lvp") || strings.Contains(lower, "lavapipe") {
				continue
			}
			icdNames = append(icdNames, lower)
		}
	}
	if len(icdNames) == 0 {
		return false
	}
	for _, drv := range hwDrivers {
		for _, icd := range icdNames {
			switch {
			case drv == "nvidia" && strings.Contains(icd, "nvidia"):
				return true
			case (drv == "i915" || drv == "xe") && strings.Contains(icd, "intel"):
				return true
			case (drv == "amdgpu" || drv == "radeon") && (strings.Contains(icd, "radeon") || strings.Contains(icd, "amd")):
				return true
			case drv == "nouveau" && (strings.Contains(icd, "nouveau") || strings.Contains(icd, "nvk")):
				return true
			case drv == "d3d12" && strings.Contains(icd, "dzn"):
				return true
			case !strings.Contains(icd, "intel") && !strings.Contains(icd, "radeon") && !strings.Contains(icd, "nvidia"):
				return true
			}
		}
	}
	return false
}

func isBenignLinuxGTKStartupWarning(line string) bool {
	if strings.Contains(line, `No property named "-gtk-icon-effect"`) ||
		strings.Contains(line, `No property named "-gtk-icon-source"`) ||
		strings.Contains(line, `No property named "-gtk-icon-shadow"`) ||
		strings.Contains(line, `No property named "-gtk-outline-radius"`) {
		return true
	}
	if strings.Contains(line, "setup_loader_term_phys_devs:  Failed to detect any valid GPUs") ||
		strings.Contains(line, "vkEnumeratePhysicalDevices(): Initialization of an object could not be completed") ||
		strings.Contains(line, "Failed to realize renderer 'GskVulkanRenderer'") {
		return true
	}
	return false
}

func installLinuxGTKStderrWarningFilter() {
	if os.Getenv("MYTERM_RAW_GTK_STDERR") == "1" {
		return
	}
	origFD, err := unix.Dup(2)
	if err != nil || origFD < 0 {
		return
	}
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		_ = unix.Close(origFD)
		return
	}
	if err := unix.Dup2(int(wPipe.Fd()), 2); err != nil {
		_ = rPipe.Close()
		_ = wPipe.Close()
		_ = unix.Close(origFD)
		return
	}
	_ = wPipe.Close()
	origOut := os.NewFile(uintptr(origFD), "stderr-real")

	go func() {
		defer origOut.Close()
		defer rPipe.Close()
		br := bufio.NewReaderSize(rPipe, 16*1024)
		skipTrailingBlankAfterGdkWarn := false
		for {
			line, rErr := br.ReadString('\n')
			if len(line) > 0 {
				if isBenignLinuxGTKStartupWarning(line) {
					skipTrailingBlankAfterGdkWarn = true
				} else if skipTrailingBlankAfterGdkWarn && strings.TrimSpace(line) == "" {
					skipTrailingBlankAfterGdkWarn = false
				} else {
					skipTrailingBlankAfterGdkWarn = false
					_, _ = io.WriteString(origOut, line)
				}
			}
			if rErr != nil {
				return
			}
		}
	}()
}

func preparePlatformGUIEnvironment() {
	linuxGUIEnvOnce.Do(func() {
		if os.Getenv("GSK_RENDERER") == "" && os.Getenv("GDK_DISABLE") == "" && os.Getenv("GDK_DEBUG") == "" {
			if !hasHardwareVulkanCapableGPU() {
				_ = os.Setenv("GSK_RENDERER", "cairo")
				_ = os.Setenv("GDK_DISABLE", "gl,vulkan")
			}
		}
		installLinuxGTKStderrWarningFilter()
	})
}
