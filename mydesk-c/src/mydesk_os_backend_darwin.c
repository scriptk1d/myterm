/*
 * mydesk_os_backend_darwin.c - macOS CoreGraphics Retina screen capture and
 *                              CGEvent logical-point HID input backend.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#if !defined(_WIN32) && defined(__APPLE__)

#include "mydesk_os_backend_internal.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { double x; double y; } md_cg_point_t;
typedef struct { double w; double h; } md_cg_size_t;
typedef struct { md_cg_point_t origin; md_cg_size_t size; } md_cg_rect_t;

typedef uint32_t (*fn_cg_main_disp_t)(void);
typedef md_cg_rect_t (*fn_cg_disp_bounds_t)(uint32_t);
typedef size_t (*fn_cg_disp_px_t)(uint32_t);
typedef void *(*fn_cg_disp_img_t)(uint32_t);
typedef void (*fn_cg_img_rel_t)(void *);
typedef size_t (*fn_cg_img_dim_t)(void *);
typedef uint32_t (*fn_cg_img_binfo_t)(void *);
typedef void *(*fn_cg_img_prov_t)(void *);
typedef void *(*fn_cg_prov_copy_t)(void *);
typedef const uint8_t *(*fn_cf_data_ptr_t)(void *);
typedef long (*fn_cf_data_len_t)(void *);
typedef void (*fn_cf_rel_t)(void *);
typedef bool (*fn_cg_preflight_t)(void);

typedef void *(*fn_cg_src_create_t)(int32_t);
typedef void *(*fn_cg_mouse_ev_t)(void *, uint32_t, md_cg_point_t, uint32_t);
typedef void *(*fn_cg_scroll_ev2_t)(void *, uint32_t, uint32_t, int32_t, int32_t, int32_t);
typedef void *(*fn_cg_key_ev_t)(void *, uint16_t, bool);
typedef void (*fn_cg_key_set_unicode_t)(void *, size_t, const uint16_t *);
typedef void (*fn_cg_set_int_t)(void *, uint32_t, int64_t);
typedef void (*fn_cg_set_flags_t)(void *, uint64_t);
typedef void (*fn_cg_post_t)(uint32_t, void *);
typedef bool (*fn_ax_trusted_t)(void);

static pthread_once_t g_darwin_cg_once = PTHREAD_ONCE_INIT;

static struct {
    int ok;
    uint32_t main_id;
    void *ev_src;
    fn_cg_main_disp_t main_disp;
    fn_cg_disp_bounds_t disp_bounds;
    fn_cg_disp_px_t px_wide;
    fn_cg_disp_px_t px_high;
    fn_cg_disp_img_t create_img;
    fn_cg_img_rel_t img_rel;
    fn_cg_img_dim_t img_w;
    fn_cg_img_dim_t img_h;
    fn_cg_img_dim_t img_bpr;
    fn_cg_img_dim_t img_bpp;
    fn_cg_img_binfo_t img_binfo;
    fn_cg_img_prov_t img_prov;
    fn_cg_prov_copy_t prov_copy;
    fn_cf_data_ptr_t data_ptr;
    fn_cf_data_len_t data_len;
    fn_cf_rel_t cf_rel;
    fn_cg_preflight_t preflight_sc;
    fn_cg_src_create_t src_create;
    fn_cg_mouse_ev_t mouse_ev;
    fn_cg_scroll_ev2_t scroll_ev2;
    fn_cg_key_ev_t key_ev;
    fn_cg_key_set_unicode_t key_set_unicode;
    fn_cg_set_int_t set_int;
    fn_cg_set_flags_t set_flags;
    fn_cg_post_t post_ev;
    fn_ax_trusted_t ax_trusted;
} g_darwin_cg;

#define MD_DLSYM_BIND(lib, dst, name) do { \
    void *sym_ = dlsym((lib), (name)); \
    if (sym_) { memcpy(&(dst), &sym_, sizeof(dst)); } \
} while (0)

static void darwin_cg_load_once(void)
{
    void *cg;
    void *cf;
    void *ax;
    cg = dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", RTLD_LAZY | RTLD_GLOBAL);
    if (!cg) {
        cg = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY | RTLD_GLOBAL);
    }
    cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY | RTLD_GLOBAL);
    ax = dlopen("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices", RTLD_LAZY | RTLD_GLOBAL);
    if (!cg || !cf) {
        return;
    }

    MD_DLSYM_BIND(cg, g_darwin_cg.main_disp, "CGMainDisplayID");
    MD_DLSYM_BIND(cg, g_darwin_cg.disp_bounds, "CGDisplayBounds");
    MD_DLSYM_BIND(cg, g_darwin_cg.px_wide, "CGDisplayPixelsWide");
    MD_DLSYM_BIND(cg, g_darwin_cg.px_high, "CGDisplayPixelsHigh");
    MD_DLSYM_BIND(cg, g_darwin_cg.create_img, "CGDisplayCreateImage");
    MD_DLSYM_BIND(cg, g_darwin_cg.img_rel, "CGImageRelease");
    MD_DLSYM_BIND(cg, g_darwin_cg.img_w, "CGImageGetWidth");
    MD_DLSYM_BIND(cg, g_darwin_cg.img_h, "CGImageGetHeight");
    MD_DLSYM_BIND(cg, g_darwin_cg.img_bpr, "CGImageGetBytesPerRow");
    MD_DLSYM_BIND(cg, g_darwin_cg.img_bpp, "CGImageGetBitsPerPixel");
    MD_DLSYM_BIND(cg, g_darwin_cg.img_binfo, "CGImageGetBitmapInfo");
    MD_DLSYM_BIND(cg, g_darwin_cg.img_prov, "CGImageGetDataProvider");
    MD_DLSYM_BIND(cg, g_darwin_cg.prov_copy, "CGDataProviderCopyData");
    MD_DLSYM_BIND(cg, g_darwin_cg.preflight_sc, "CGPreflightScreenCaptureAccess");
    MD_DLSYM_BIND(cg, g_darwin_cg.src_create, "CGEventSourceCreate");
    MD_DLSYM_BIND(cg, g_darwin_cg.mouse_ev, "CGEventCreateMouseEvent");
    MD_DLSYM_BIND(cg, g_darwin_cg.scroll_ev2, "CGEventCreateScrollWheelEvent2");
    MD_DLSYM_BIND(cg, g_darwin_cg.key_ev, "CGEventCreateKeyboardEvent");
    MD_DLSYM_BIND(cg, g_darwin_cg.key_set_unicode, "CGEventKeyboardSetUnicodeString");
    MD_DLSYM_BIND(cg, g_darwin_cg.set_int, "CGEventSetIntegerValueField");
    MD_DLSYM_BIND(cg, g_darwin_cg.set_flags, "CGEventSetFlags");
    MD_DLSYM_BIND(cg, g_darwin_cg.post_ev, "CGEventPost");

    MD_DLSYM_BIND(cf, g_darwin_cg.data_ptr, "CFDataGetBytePtr");
    MD_DLSYM_BIND(cf, g_darwin_cg.data_len, "CFDataGetLength");
    MD_DLSYM_BIND(cf, g_darwin_cg.cf_rel, "CFRelease");
    if (ax) {
        MD_DLSYM_BIND(ax, g_darwin_cg.ax_trusted, "AXIsProcessTrusted");
    }

    if (!g_darwin_cg.main_disp || !g_darwin_cg.create_img || !g_darwin_cg.img_rel ||
        !g_darwin_cg.img_w || !g_darwin_cg.img_h || !g_darwin_cg.img_bpr ||
        !g_darwin_cg.img_bpp || !g_darwin_cg.img_binfo || !g_darwin_cg.img_prov ||
        !g_darwin_cg.prov_copy || !g_darwin_cg.data_ptr || !g_darwin_cg.data_len ||
        !g_darwin_cg.cf_rel) {
        return;
    }
    if (g_darwin_cg.src_create) {
        g_darwin_cg.ev_src = g_darwin_cg.src_create(-1 /* kCGEventSourceStatePrivate */);
    }
    g_darwin_cg.ok = 1;
}

static int darwin_cg_load(void)
{
    pthread_once(&g_darwin_cg_once, darwin_cg_load_once);
    return g_darwin_cg.ok ? 0 : -1;
}

int md_os_capturer_try_init(md_capturer_t *cap)
{
    uint32_t did;
    void *test_img;
    int pw, ph;
    if (darwin_cg_load() != 0) {
        return -1;
    }
    did = g_darwin_cg.main_disp();
    if (did == 0U) {
        return -1;
    }
    if (g_darwin_cg.preflight_sc && !g_darwin_cg.preflight_sc()) {
        md_log_diag(0, "macos", "WARN: macOS TCC Screen Recording permission not granted to mydeskd; other apps' windows will be hidden until authorized in System Settings -> Privacy & Security -> Screen Recording");
    }
    if (g_darwin_cg.ax_trusted && !g_darwin_cg.ax_trusted()) {
        md_log_diag(0, "macos", "WARN: macOS TCC Accessibility permission not granted to mydeskd; remote mouse/keyboard control requires System Settings -> Privacy & Security -> Accessibility");
    }
    test_img = g_darwin_cg.create_img(did);
    if (!test_img) {
        return -1;
    }
    pw = (int)g_darwin_cg.img_w(test_img);
    ph = (int)g_darwin_cg.img_h(test_img);
    g_darwin_cg.img_rel(test_img);
    if (pw <= 0 || ph <= 0) {
        return -1;
    }
    g_darwin_cg.main_id = did;
    cap->kind = MD_CAP_DARWIN_CG;
    cap->width = pw;
    cap->height = ph;
    cap->darwin_logical_w = pw;
    cap->darwin_logical_h = ph;
    if (g_darwin_cg.disp_bounds) {
        md_cg_rect_t b = g_darwin_cg.disp_bounds(did);
        if (b.size.w > 0.0 && b.size.h > 0.0) {
            cap->darwin_origin_x = (int)b.origin.x;
            cap->darwin_origin_y = (int)b.origin.y;
            cap->darwin_logical_w = (int)b.size.w;
            cap->darwin_logical_h = (int)b.size.h;
        }
    }
    snprintf(cap->backend_name, sizeof(cap->backend_name), "darwin-coregraphics");
    return 0;
}

void md_os_capturer_release(md_capturer_t *cap)
{
    (void)cap;
}

int md_os_capturer_grab_rgba(md_capturer_t *cap,
                             uint8_t **out_rgba, size_t *out_cap,
                             int *io_stride)
{
    void *img;
    void *prov;
    void *cfdata;
    const uint8_t *src;
    long dlen;
    int iw, ih, bpr, bpp, y, x;
    int dst_stride;
    size_t need;
    uint32_t binfo, byte_order, alpha_info;
    int is_le32, alpha_first;

    if (cap->kind != MD_CAP_DARWIN_CG) {
        return -1;
    }

    img = g_darwin_cg.create_img(g_darwin_cg.main_id);
    if (!img) {
        return -1;
    }
    iw = (int)g_darwin_cg.img_w(img);
    ih = (int)g_darwin_cg.img_h(img);
    bpr = (int)g_darwin_cg.img_bpr(img);
    bpp = (int)g_darwin_cg.img_bpp(img);
    binfo = g_darwin_cg.img_binfo(img);
    if (iw <= 0 || ih <= 0 || iw > 16384 || ih > 16384 || bpp != 32 || bpr < iw * 4) {
        g_darwin_cg.img_rel(img);
        return -1;
    }
    dst_stride = iw * 4;
    need = (size_t)dst_stride * (size_t)ih;
    if (*out_cap < need) {
        uint8_t *nb = (uint8_t *)realloc(*out_rgba, need);
        if (!nb) {
            g_darwin_cg.img_rel(img);
            return -1;
        }
        *out_rgba = nb;
        *out_cap = need;
    }
    if (iw != cap->width || ih != cap->height) {
        cap->width = iw;
        cap->height = ih;
        cap->darwin_logical_w = iw;
        cap->darwin_logical_h = ih;
        if (g_darwin_cg.disp_bounds) {
            md_cg_rect_t b = g_darwin_cg.disp_bounds(g_darwin_cg.main_id);
            if (b.size.w > 0.0 && b.size.h > 0.0) {
                cap->darwin_origin_x = (int)b.origin.x;
                cap->darwin_origin_y = (int)b.origin.y;
                cap->darwin_logical_w = (int)b.size.w;
                cap->darwin_logical_h = (int)b.size.h;
            }
        }
    }
    prov = g_darwin_cg.img_prov(img);
    cfdata = prov ? g_darwin_cg.prov_copy(prov) : NULL;
    if (!cfdata) {
        g_darwin_cg.img_rel(img);
        return -1;
    }
    src = g_darwin_cg.data_ptr(cfdata);
    dlen = g_darwin_cg.data_len(cfdata);
    if (!src || dlen < (long)(ih - 1) * (long)bpr + (long)iw * 4L) {
        g_darwin_cg.cf_rel(cfdata);
        g_darwin_cg.img_rel(img);
        return -1;
    }

    byte_order = binfo & 0x7000U;
    alpha_info = binfo & 0x1FU;
    is_le32 = (byte_order == 0x2000U); /* kCGBitmapByteOrder32Little */
    alpha_first = (alpha_info == 2U || alpha_info == 4U || alpha_info == 6U);

    for (y = 0; y < ih; ++y) {
        const uint8_t *srow = src + (size_t)y * (size_t)bpr;
        uint8_t *drow = *out_rgba + (size_t)y * (size_t)dst_stride;
        if (is_le32 && alpha_first) {
            /* Standard macOS BGRA (kCGBitmapByteOrder32Little | PremultipliedFirst/NoneSkipFirst) */
            for (x = 0; x < iw; ++x) {
                drow[x * 4 + 0] = srow[x * 4 + 2];
                drow[x * 4 + 1] = srow[x * 4 + 1];
                drow[x * 4 + 2] = srow[x * 4 + 0];
                drow[x * 4 + 3] = 255U;
            }
        } else {
            for (x = 0; x < iw; ++x) {
                drow[x * 4 + 0] = srow[x * 4 + 0];
                drow[x * 4 + 1] = srow[x * 4 + 1];
                drow[x * 4 + 2] = srow[x * 4 + 2];
                drow[x * 4 + 3] = 255U;
            }
        }
    }

    *io_stride = dst_stride;
    g_darwin_cg.cf_rel(cfdata);
    g_darwin_cg.img_rel(img);
    return 0;
}

void md_os_injector_attach(md_injector_t *inj, md_capturer_t *cap)
{
    (void)inj;
    (void)cap;
}

void md_os_injector_release(md_injector_t *inj)
{
    (void)inj;
}

void md_os_injector_pointer(md_injector_t *inj, int x, int y, uint8_t btn_mask, uint8_t changed)
{
    if (darwin_cg_load() != 0 || !g_darwin_cg.mouse_ev || !g_darwin_cg.post_ev) {
        return;
    }
    md_cg_point_t pt;
    uint32_t mv_type = 5U; /* kCGEventMouseMoved */
    uint32_t mv_btn = 0U;
    void *ev;

    if (inj->logical_w > 0 && inj->logical_h > 0 && inj->screen_w > 0 && inj->screen_h > 0 &&
        (inj->logical_w != inj->screen_w || inj->logical_h != inj->screen_h)) {
        int cx = x < 0 ? 0 : (x >= inj->screen_w ? inj->screen_w - 1 : x);
        int cy = y < 0 ? 0 : (y >= inj->screen_h ? inj->screen_h - 1 : y);
        pt.x = (double)inj->origin_x + ((double)cx + 0.5) * (double)inj->logical_w / (double)inj->screen_w;
        pt.y = (double)inj->origin_y + ((double)cy + 0.5) * (double)inj->logical_h / (double)inj->screen_h;
    } else {
        pt.x = (double)(inj->origin_x + x);
        pt.y = (double)(inj->origin_y + y);
    }
    if (btn_mask & 0x01U) { mv_type = 6U; mv_btn = 0U; }
    else if (btn_mask & 0x04U) { mv_type = 7U; mv_btn = 1U; }
    else if (btn_mask & 0x02U) { mv_type = 27U; mv_btn = 2U; }

    ev = g_darwin_cg.mouse_ev(g_darwin_cg.ev_src, mv_type, pt, mv_btn);
    if (ev) {
        if (g_darwin_cg.set_flags && inj->darwin_mod_flags) g_darwin_cg.set_flags(ev, inj->darwin_mod_flags);
        g_darwin_cg.post_ev(0U, ev);
        g_darwin_cg.cf_rel(ev);
    }
    if (changed & 0x01U) {
        int is_down = (btn_mask & 0x01U) != 0U;
        int64_t cs = is_down
            ? md_darwin_click_tracker_next(&inj->darwin_click_tracker, 0, x, y, md_now_mono_ms())
            : (inj->darwin_click_tracker.click_state >= 1 ? inj->darwin_click_tracker.click_state : 1);
        ev = g_darwin_cg.mouse_ev(g_darwin_cg.ev_src, is_down ? 1U : 2U, pt, 0U);
        if (ev) {
            if (g_darwin_cg.set_flags && inj->darwin_mod_flags) g_darwin_cg.set_flags(ev, inj->darwin_mod_flags);
            if (g_darwin_cg.set_int) g_darwin_cg.set_int(ev, 1U, cs);
            g_darwin_cg.post_ev(0U, ev);
            g_darwin_cg.cf_rel(ev);
        }
    }
    if (changed & 0x04U) {
        int is_down = (btn_mask & 0x04U) != 0U;
        int64_t cs = is_down
            ? md_darwin_click_tracker_next(&inj->darwin_click_tracker, 1, x, y, md_now_mono_ms())
            : (inj->darwin_click_tracker.click_state >= 1 ? inj->darwin_click_tracker.click_state : 1);
        ev = g_darwin_cg.mouse_ev(g_darwin_cg.ev_src, is_down ? 3U : 4U, pt, 1U);
        if (ev) {
            if (g_darwin_cg.set_flags && inj->darwin_mod_flags) g_darwin_cg.set_flags(ev, inj->darwin_mod_flags);
            if (g_darwin_cg.set_int) g_darwin_cg.set_int(ev, 1U, cs);
            g_darwin_cg.post_ev(0U, ev);
            g_darwin_cg.cf_rel(ev);
        }
    }
    if (changed & 0x02U) {
        int is_down = (btn_mask & 0x02U) != 0U;
        int64_t cs = is_down
            ? md_darwin_click_tracker_next(&inj->darwin_click_tracker, 2, x, y, md_now_mono_ms())
            : (inj->darwin_click_tracker.click_state >= 1 ? inj->darwin_click_tracker.click_state : 1);
        ev = g_darwin_cg.mouse_ev(g_darwin_cg.ev_src, is_down ? 25U : 26U, pt, 2U);
        if (ev) {
            if (g_darwin_cg.set_flags && inj->darwin_mod_flags) g_darwin_cg.set_flags(ev, inj->darwin_mod_flags);
            if (g_darwin_cg.set_int) g_darwin_cg.set_int(ev, 1U, cs);
            if (g_darwin_cg.set_int) g_darwin_cg.set_int(ev, 3U, 2);
            g_darwin_cg.post_ev(0U, ev);
            g_darwin_cg.cf_rel(ev);
        }
    }
    if ((btn_mask & 0x18U) && g_darwin_cg.scroll_ev2) {
        int32_t dy = (btn_mask & 0x08U) ? 3 : -3;
        ev = g_darwin_cg.scroll_ev2(g_darwin_cg.ev_src, 1U, 1U, dy, 0, 0);
        if (ev) {
            if (g_darwin_cg.set_flags && inj->darwin_mod_flags) g_darwin_cg.set_flags(ev, inj->darwin_mod_flags);
            g_darwin_cg.post_ev(0U, ev);
            g_darwin_cg.cf_rel(ev);
        }
    }
}

void md_os_injector_key(md_injector_t *inj, uint32_t keysym, uint16_t scancode, int down)
{
    (void)scancode;
    if (darwin_cg_load() != 0 || !g_darwin_cg.key_ev || !g_darwin_cg.post_ev) {
        return;
    }
    uint16_t kc = 0;
    int needs_shift = 0;
    if (md_darwin_keysym_to_vk(keysym, &kc, &needs_shift) == 0) {
        uint64_t mbit = 0ULL;
        uint64_t eff_flags;
        void *kev;
        if (kc == 56U || kc == 60U) mbit = 0x00020000ULL;
        else if (kc == 59U || kc == 62U) mbit = 0x00040000ULL;
        else if (kc == 58U || kc == 61U) mbit = 0x00080000ULL;
        else if (kc == 55U || kc == 54U) mbit = 0x00100000ULL;
        else if (kc == 57U) mbit = 0x00010000ULL;
        if (mbit != 0ULL) {
            if (down) inj->darwin_mod_flags |= mbit;
            else inj->darwin_mod_flags &= ~mbit;
        }
        eff_flags = inj->darwin_mod_flags;
        if (down && needs_shift && (eff_flags & (0x00040000ULL | 0x00100000ULL)) == 0ULL) {
            eff_flags |= 0x00020000ULL;
        }
        kev = g_darwin_cg.key_ev(g_darwin_cg.ev_src, kc, down != 0);
        if (kev) {
            if (g_darwin_cg.set_flags) g_darwin_cg.set_flags(kev, eff_flags);
            g_darwin_cg.post_ev(0U, kev);
            g_darwin_cg.cf_rel(kev);
        }
    } else if (g_darwin_cg.key_set_unicode) {
        uint32_t cp = 0U;
        if (keysym >= 0x01000100U && keysym <= 0x0110FFFFU) {
            cp = keysym - 0x01000000U;
        } else if (keysym >= 0x0020U && keysym <= 0x00FFU) {
            cp = keysym;
        }
        if (cp != 0U) {
            uint16_t u16[2];
            size_t u16_len = 0U;
            if (cp <= 0xFFFFU) {
                u16[0] = (uint16_t)cp;
                u16_len = 1U;
            } else {
                uint32_t v = cp - 0x10000U;
                u16[0] = (uint16_t)(0xD800U + (v >> 10));
                u16[1] = (uint16_t)(0xDC00U + (v & 0x3FFU));
                u16_len = 2U;
            }
            void *kev = g_darwin_cg.key_ev(g_darwin_cg.ev_src, 0U, down != 0);
            if (kev) {
                g_darwin_cg.key_set_unicode(kev, u16_len, u16);
                if (g_darwin_cg.set_flags && inj->darwin_mod_flags) {
                    g_darwin_cg.set_flags(kev, inj->darwin_mod_flags);
                }
                g_darwin_cg.post_ev(0U, kev);
                g_darwin_cg.cf_rel(kev);
            }
        }
    }
}

void md_os_injector_set_clipboard(const char *utf8_text, size_t len)
{
    (void)utf8_text;
    (void)len;
}

#endif /* !defined(_WIN32) && defined(__APPLE__) */

typedef int md_os_backend_darwin_tu_anchor_t;
