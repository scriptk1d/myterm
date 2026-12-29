/*
 * mydesk_os_backend.h - Cross-platform screen capture and HID input backend.
 *
 * MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 *
 * Backends:
 *   - Linux: Pure-C11 X11 wire-protocol socket (zero libX11) -> /dev/fb0 ->
 *            1280x720 dark-slate headless diagnostic canvas
 *   - Windows: Win32 GDI BitBlt + SendInput + Clipboard
 *   - macOS / Other: 1280x720 headless diagnostic canvas
 */

#ifndef MYDESK_OS_BACKEND_H
#define MYDESK_OS_BACKEND_H

#include "mydesk_plat.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum md_capture_kind {
    MD_CAP_NONE = 0,
    MD_CAP_HEADLESS = 1,
    MD_CAP_LINUX_FB = 2,
    MD_CAP_LINUX_X11 = 3,
    MD_CAP_WIN32_GDI = 4,
    MD_CAP_DARWIN_CG = 5
} md_capture_kind_t;

typedef struct md_capturer {
    md_capture_kind_t kind;
    int width;
    int height;
    char backend_name[32];
    char host_label[128];
    char device_id_label[32];
    uint64_t frame_count;
    uint64_t last_render_sec;

    /* Headless canvas buffer */
    uint8_t *headless_buf;
    size_t headless_cap;

    /* Linux X11 wire-protocol state */
    int x11_fd;
    uint32_t x11_root;
    uint8_t x11_depth;
    uint32_t x11_rmask;
    uint32_t x11_gmask;
    uint32_t x11_bmask;
    uint8_t x11_xtest_opcode;
    uint8_t x11_min_keycode;
    uint8_t x11_max_keycode;
    uint8_t *x11_raw_buf;
    size_t x11_raw_cap;

    /* Linux framebuffer state */
    int fb_fd;
    void *fb_map;
    size_t fb_map_len;
    int fb_bpp;
    int fb_line_len;
    int fb_roffs;
    int fb_goffs;
    int fb_boffs;
    int fb_rlen;
    int fb_glen;
    int fb_blen;

    /* Windows GDI handles stored as opaque pointers */
    void *win_hdc_screen;
    void *win_hdc_mem;
    void *win_hbmp;
    void *win_bits;
    int win_virt_x;
    int win_virt_y;
    int darwin_origin_x;
    int darwin_origin_y;
    int darwin_logical_w;
    int darwin_logical_h;

    md_mutex_t lock;
} md_capturer_t;

typedef struct md_injector {
    int kind;
    int screen_w;
    int screen_h;
    int x11_fd;
    uint32_t x11_root;
    uint8_t x11_xtest_opcode;
    uint8_t x11_min_keycode;
    uint8_t x11_max_keycode;
    uint8_t prev_btn_mask;
    int origin_x;
    int origin_y;
    int logical_w;
    int logical_h;
    uint64_t darwin_mod_flags;
    md_darwin_click_tracker_t darwin_click_tracker;

    /* Keyboard mapping cache (X11) */
    uint32_t *keysyms;
    int keysym_per_code;
    int keycode_count;

    /* Clipboard storage */
    char *clip_buf;
    size_t clip_len;
    md_mutex_t lock;
} md_injector_t;

/*
 * Initializes the screen capturer. Automatically selects the best available
 * backend on the current platform.
 */
int md_capturer_init(md_capturer_t *cap, const char *device_id_pretty);

/*
 * Releases all capture resources.
 */
void md_capturer_free(md_capturer_t *cap);

/*
 * Captures one RGBA frame (4 bytes/pixel: R, G, B, 255) into a caller-supplied
 * buffer grown via *out_rgba / *out_cap if needed.
 * Returns 0 on success, -1 on failure.
 */
int md_capturer_grab_rgba(md_capturer_t *cap,
                          uint8_t **out_rgba, size_t *out_cap,
                          int *out_w, int *out_h, int *out_stride);

/*
 * Returns human-readable backend name ("x11-wire", "fbdev", "win32-gdi", "headless").
 */
const char *md_capturer_backend_name(const md_capturer_t *cap);

/*
 * Initializes the HID input injector and clipboard handler.
 * Optionally shares X11 connection metadata from an initialized capturer.
 */
int md_injector_init(md_injector_t *inj, md_capturer_t *cap);
void md_injector_free(md_injector_t *inj);

/*
 * Injects pointer move and button mask (bit0=left, bit1=middle, bit2=right,
 * bit3=wheel up, bit4=wheel down).
 */
int md_injector_pointer(md_injector_t *inj, int x, int y, uint8_t btn_mask);

/*
 * Injects key press/release using X11 keysym (e.g. 0xFF0D = Return, 'a' = 0x61).
 */
int md_injector_key(md_injector_t *inj, uint32_t keysym, uint16_t scancode, int down);

/*
 * Injects special key chord (e.g. "ctrl+alt+del", "alt+tab", "super", "esc").
 */
int md_injector_special_key(md_injector_t *inj, const char *combo);

/*
 * Updates the local clipboard UTF-8 buffer (and OS clipboard when supported).
 */
int md_injector_set_clipboard(md_injector_t *inj, const char *utf8_text, size_t len);

/*
 * Copies the current in-memory clipboard buffer into out_buf.
 */
size_t md_injector_get_clipboard(md_injector_t *inj, char *out_buf, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* MYDESK_OS_BACKEND_H */
