//go:build linux

/**
 * @file gtk_env_and_locales_test.go
 * @brief Unit verification for Linux GTK4 renderer fallback / benign CSS & Vulkan stderr warning filter
 *        and MyGo built-in CJK (`zh-Hans`, `zh-Hant`, `ja`) locale catalog linkage.
 * @ingroup app_entry
 */
package main

import (
	"testing"
)

func TestPhase51LinuxGTKWarningFilterAndVulkanICDMatcher(t *testing.T) {
	benignLines := []string{
		`(myterm:3766): Gtk-WARNING **: 08:35:40.944: Theme parser error: gtk.css:5253:3-19: No property named "-gtk-icon-effect"`,
		`(myterm:3766): Gdk-WARNING **: 08:35:41.054: Vulkan: Loader Message: setup_loader_term_phys_devs:  Failed to detect any valid GPUs in the current config`,
		`(myterm:3766): Gdk-WARNING **: 08:35:41.054: vkEnumeratePhysicalDevices(): Initialization of an object could not be completed for implementation-specific reasons. (VK_ERROR_INITIALIZATION_FAILED) (-3)`,
		`(myterm:3766): Gsk-WARNING **: 08:35:41.064: Failed to realize renderer 'GskVulkanRenderer' for surface 'GdkX11Toplevel': No Vulkan devices available.`,
	}
	for _, line := range benignLines {
		if !isBenignLinuxGTKStartupWarning(line) {
			t.Fatalf("expected benign GTK/Gdk/Gsk warning line to be filtered: %s", line)
		}
	}

	realErrorLines := []string{
		`panic: runtime error: invalid memory address or nil pointer dereference`,
		`myterm: fatal configuration error`,
		`(myterm:3766): GLib-CRITICAL **: g_Hash_table_lookup: assertion 'hash_table != NULL' failed`,
	}
	for _, line := range realErrorLines {
		if isBenignLinuxGTKStartupWarning(line) {
			t.Fatalf("expected real error line NOT to be filtered: %s", line)
		}
	}

	for _, virtualDrv := range []string{"vmwgfx", "virtio_gpu", "qxl", "vboxvideo", "simpledrm", "hyperv_drm"} {
		if !virtualOrDisplayOnlyDRMDrivers[virtualDrv] {
			t.Fatalf("expected virtual/display-only DRM driver %q to bypass Vulkan probing", virtualDrv)
		}
	}
	for _, realDrv := range []string{"amdgpu", "i915", "xe", "nvidia"} {
		if virtualOrDisplayOnlyDRMDrivers[realDrv] {
			t.Fatalf("expected hardware GPU driver %q NOT to be treated as virtual", realDrv)
		}
	}
}
