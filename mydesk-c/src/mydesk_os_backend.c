/*
 * mydesk_os_backend.c - OS-agnostic screen capturer dispatcher, headless
 *                       diagnostic canvas, and HID/clipboard state manager.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#include "mydesk_os_backend_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* --------------------------------------------------------------------------
 * Built-in 5x7 ASCII Bitmap Font for Headless Diagnostic Canvas
 * -------------------------------------------------------------------------- */

static const uint8_t k_font5x7[96][5] = {
    {0x00,0x00,0x00,0x00,0x00}, /* 32 ' ' */
    {0x00,0x00,0x5F,0x00,0x00}, /* 33 '!' */
    {0x00,0x07,0x00,0x07,0x00}, /* 34 '"' */
    {0x14,0x7F,0x14,0x7F,0x14}, /* 35 '#' */
    {0x24,0x2A,0x7F,0x2A,0x12}, /* 36 '$' */
    {0x23,0x13,0x08,0x64,0x62}, /* 37 '%' */
    {0x36,0x49,0x55,0x22,0x50}, /* 38 '&' */
    {0x00,0x05,0x03,0x00,0x00}, /* 39 ''' */
    {0x00,0x1C,0x22,0x41,0x00}, /* 40 '(' */
    {0x00,0x41,0x22,0x1C,0x00}, /* 41 ')' */
    {0x14,0x08,0x3E,0x08,0x14}, /* 42 '*' */
    {0x08,0x08,0x3E,0x08,0x08}, /* 43 '+' */
    {0x00,0x50,0x30,0x00,0x00}, /* 44 ',' */
    {0x08,0x08,0x08,0x08,0x08}, /* 45 '-' */
    {0x00,0x60,0x60,0x00,0x00}, /* 46 '.' */
    {0x20,0x10,0x08,0x04,0x02}, /* 47 '/' */
    {0x3E,0x51,0x49,0x45,0x3E}, /* 48 '0' */
    {0x00,0x42,0x7F,0x40,0x00}, /* 49 '1' */
    {0x42,0x61,0x51,0x49,0x46}, /* 50 '2' */
    {0x21,0x41,0x45,0x4B,0x31}, /* 51 '3' */
    {0x18,0x14,0x12,0x7F,0x10}, /* 52 '4' */
    {0x27,0x45,0x45,0x45,0x39}, /* 53 '5' */
    {0x3C,0x4A,0x49,0x49,0x30}, /* 54 '6' */
    {0x01,0x71,0x09,0x05,0x03}, /* 55 '7' */
    {0x36,0x49,0x49,0x49,0x36}, /* 56 '8' */
    {0x06,0x49,0x49,0x29,0x1E}, /* 57 '9' */
    {0x00,0x36,0x36,0x00,0x00}, /* 58 ':' */
    {0x00,0x56,0x36,0x00,0x00}, /* 59 ';' */
    {0x08,0x14,0x22,0x41,0x00}, /* 60 '<' */
    {0x14,0x14,0x14,0x14,0x14}, /* 61 '=' */
    {0x00,0x41,0x22,0x14,0x08}, /* 62 '>' */
    {0x02,0x01,0x51,0x09,0x06}, /* 63 '?' */
    {0x32,0x49,0x79,0x41,0x3E}, /* 64 '@' */
    {0x7E,0x11,0x11,0x11,0x7E}, /* 65 'A' */
    {0x7F,0x49,0x49,0x49,0x36}, /* 66 'B' */
    {0x3E,0x41,0x41,0x41,0x22}, /* 67 'C' */
    {0x7F,0x41,0x41,0x22,0x1C}, /* 68 'D' */
    {0x7F,0x49,0x49,0x49,0x41}, /* 69 'E' */
    {0x7F,0x09,0x09,0x09,0x01}, /* 70 'F' */
    {0x3E,0x41,0x49,0x49,0x7A}, /* 71 'G' */
    {0x7F,0x08,0x08,0x08,0x7F}, /* 72 'H' */
    {0x00,0x41,0x7F,0x41,0x00}, /* 73 'I' */
    {0x20,0x40,0x41,0x3F,0x01}, /* 74 'J' */
    {0x7F,0x08,0x14,0x22,0x41}, /* 75 'K' */
    {0x7F,0x40,0x40,0x40,0x40}, /* 76 'L' */
    {0x7F,0x02,0x0C,0x02,0x7F}, /* 77 'M' */
    {0x7F,0x04,0x08,0x10,0x7F}, /* 78 'N' */
    {0x3E,0x41,0x41,0x41,0x3E}, /* 79 'O' */
    {0x7F,0x09,0x09,0x09,0x06}, /* 80 'P' */
    {0x3E,0x41,0x51,0x21,0x5E}, /* 81 'Q' */
    {0x7F,0x09,0x19,0x29,0x46}, /* 82 'R' */
    {0x46,0x49,0x49,0x49,0x31}, /* 83 'S' */
    {0x01,0x01,0x7F,0x01,0x01}, /* 84 'T' */
    {0x3F,0x40,0x40,0x40,0x3F}, /* 85 'U' */
    {0x1F,0x20,0x40,0x20,0x1F}, /* 86 'V' */
    {0x3F,0x40,0x38,0x40,0x3F}, /* 87 'W' */
    {0x63,0x14,0x08,0x14,0x63}, /* 88 'X' */
    {0x07,0x08,0x70,0x08,0x07}, /* 89 'Y' */
    {0x61,0x51,0x49,0x45,0x43}, /* 90 'Z' */
    {0x00,0x7F,0x41,0x41,0x00}, /* 91 '[' */
    {0x02,0x04,0x08,0x10,0x20}, /* 92 '\' */
    {0x00,0x41,0x41,0x7F,0x00}, /* 93 ']' */
    {0x04,0x02,0x01,0x02,0x04}, /* 94 '^' */
    {0x40,0x40,0x40,0x40,0x40}, /* 95 '_' */
    {0x00,0x01,0x02,0x04,0x00}, /* 96 '`' */
    {0x20,0x54,0x54,0x54,0x78}, /* 97 'a' */
    {0x7F,0x48,0x44,0x44,0x38}, /* 98 'b' */
    {0x38,0x44,0x44,0x44,0x20}, /* 99 'c' */
    {0x38,0x44,0x44,0x48,0x7F}, /* 100 'd' */
    {0x38,0x54,0x54,0x54,0x18}, /* 101 'e' */
    {0x08,0x7E,0x09,0x01,0x02}, /* 102 'f' */
    {0x0C,0x52,0x52,0x52,0x3E}, /* 103 'g' */
    {0x7F,0x08,0x04,0x04,0x78}, /* 104 'h' */
    {0x00,0x44,0x7D,0x40,0x00}, /* 105 'i' */
    {0x20,0x40,0x44,0x3D,0x00}, /* 106 'j' */
    {0x7F,0x10,0x28,0x44,0x00}, /* 107 'k' */
    {0x00,0x41,0x7F,0x40,0x00}, /* 108 'l' */
    {0x7C,0x04,0x18,0x04,0x78}, /* 109 'm' */
    {0x7C,0x08,0x04,0x04,0x78}, /* 110 'n' */
    {0x38,0x44,0x44,0x44,0x38}, /* 111 'o' */
    {0x7C,0x14,0x14,0x14,0x08}, /* 112 'p' */
    {0x08,0x14,0x14,0x18,0x7C}, /* 113 'q' */
    {0x7C,0x08,0x04,0x04,0x08}, /* 114 'r' */
    {0x48,0x54,0x54,0x54,0x20}, /* 115 's' */
    {0x04,0x3F,0x44,0x40,0x20}, /* 116 't' */
    {0x3C,0x40,0x40,0x20,0x7C}, /* 117 'u' */
    {0x1C,0x20,0x40,0x20,0x1C}, /* 118 'v' */
    {0x3C,0x40,0x30,0x40,0x3C}, /* 119 'w' */
    {0x44,0x28,0x10,0x28,0x44}, /* 120 'x' */
    {0x0C,0x50,0x50,0x50,0x3C}, /* 121 'y' */
    {0x44,0x64,0x54,0x4C,0x44}, /* 122 'z' */
    {0x00,0x08,0x36,0x41,0x00}, /* 123 '{' */
    {0x00,0x00,0x7F,0x00,0x00}, /* 124 '|' */
    {0x00,0x41,0x36,0x08,0x00}, /* 125 '}' */
    {0x10,0x08,0x08,0x10,0x08}, /* 126 '~' */
    {0x00,0x00,0x00,0x00,0x00}  /* 127 DEL */
};

static void draw_pixel(uint8_t *buf, int w, int h, int x, int y,
                       uint8_t r, uint8_t g, uint8_t b)
{
    uint8_t *p;
    if (x < 0 || x >= w || y < 0 || y >= h) {
        return;
    }
    p = buf + ((size_t)y * (size_t)w + (size_t)x) * 4U;
    p[0] = r;
    p[1] = g;
    p[2] = b;
    p[3] = 255U;
}

static void draw_rect(uint8_t *buf, int w, int h, int x0, int y0, int rw, int rh,
                      uint8_t r, uint8_t g, uint8_t b)
{
    int y, x;
    int x1 = x0 + rw;
    int y1 = y0 + rh;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > w) x1 = w;
    if (y1 > h) y1 = h;
    for (y = y0; y < y1; ++y) {
        uint8_t *row = buf + (size_t)y * (size_t)w * 4U;
        for (x = x0; x < x1; ++x) {
            row[x * 4 + 0] = r;
            row[x * 4 + 1] = g;
            row[x * 4 + 2] = b;
            row[x * 4 + 3] = 255U;
        }
    }
}

static void draw_rect_outline(uint8_t *buf, int w, int h, int x0, int y0, int rw, int rh,
                              uint8_t r, uint8_t g, uint8_t b)
{
    draw_rect(buf, w, h, x0, y0, rw, 1, r, g, b);
    draw_rect(buf, w, h, x0, y0 + rh - 1, rw, 1, r, g, b);
    draw_rect(buf, w, h, x0, y0, 1, rh, r, g, b);
    draw_rect(buf, w, h, x0 + rw - 1, y0, 1, rh, r, g, b);
}

static void draw_char(uint8_t *buf, int w, int h, int x0, int y0, char c,
                      int scale, uint8_t r, uint8_t g, uint8_t b)
{
    int idx = (int)(unsigned char)c - 32;
    int col, row;
    if (idx < 0 || idx >= 96) {
        idx = 0;
    }
    for (col = 0; col < 5; ++col) {
        uint8_t bits = k_font5x7[idx][col];
        for (row = 0; row < 7; ++row) {
            if ((bits >> row) & 1U) {
                if (scale <= 1) {
                    draw_pixel(buf, w, h, x0 + col, y0 + row, r, g, b);
                } else {
                    draw_rect(buf, w, h, x0 + col * scale, y0 + row * scale,
                              scale, scale, r, g, b);
                }
            }
        }
    }
}

static void draw_text(uint8_t *buf, int w, int h, int x0, int y0, const char *s,
                      int scale, uint8_t r, uint8_t g, uint8_t b)
{
    int x = x0;
    while (*s) {
        draw_char(buf, w, h, x, y0, *s, scale, r, g, b);
        x += 6 * scale;
        s++;
    }
}

static void render_headless_canvas(md_capturer_t *cap, uint8_t *buf, int w, int h)
{
    uint64_t now_sec = (uint64_t)(md_now_unix_ns() / UINT64_C(1000000000));
    char line[256];
    time_t tt = (time_t)now_sec;
    struct tm tmv;
    int x, y;

    if (cap->last_render_sec == now_sec && cap->frame_count > 0) {
        return;
    }
    cap->last_render_sec = now_sec;

    /* Background dark slate */
    draw_rect(buf, w, h, 0, 0, w, h, 15, 23, 42);

    /* Subtle engineering grid */
    for (y = 0; y < h; y += 64) {
        draw_rect(buf, w, h, 0, y, w, 1, 30, 41, 59);
    }
    for (x = 0; x < w; x += 64) {
        draw_rect(buf, w, h, x, 0, 1, h, 30, 41, 59);
    }

    /* Top header bar */
    draw_rect(buf, w, h, 0, 0, w, 44, 17, 24, 39);
    draw_rect(buf, w, h, 0, 43, w, 1, 56, 189, 248);
    draw_text(buf, w, h, 24, 15, "MYDESKD CONTROLLED HOST - MRDP V1", 2, 224, 242, 254);

    /* Center diagnostic card */
    draw_rect(buf, w, h, 180, 150, 920, 380, 23, 33, 52);
    draw_rect_outline(buf, w, h, 180, 150, 920, 380, 56, 189, 248);

    draw_text(buf, w, h, 220, 190,
              "HEADLESS HOST - E2EE VFS & PTY SHELL ACTIVE", 2, 56, 189, 248);

    draw_rect(buf, w, h, 220, 225, 840, 2, 51, 65, 85);

    snprintf(line, sizeof(line), "HOSTNAME : %s", cap->host_label[0] ? cap->host_label : "unknown");
    draw_text(buf, w, h, 220, 255, line, 2, 226, 232, 240);

    snprintf(line, sizeof(line), "PLATFORM : %s / %s", md_host_os_name(), md_host_arch_name());
    draw_text(buf, w, h, 220, 295, line, 2, 226, 232, 240);

    snprintf(line, sizeof(line), "DEVICE ID: %s",
             cap->device_id_label[0] ? cap->device_id_label : "000-000-000");
    draw_text(buf, w, h, 220, 335, line, 2, 134, 239, 172);

    snprintf(line, sizeof(line), "BACKEND  : %s (%dx%d)", cap->backend_name, w, h);
    draw_text(buf, w, h, 220, 375, line, 2, 203, 213, 225);

    /* Clock ticker */
    (void)md_gmtime_utc(tt, &tmv);
    snprintf(line, sizeof(line), "UTC CLOCK: %04d-%02d-%02d %02d:%02d:%02dZ",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    draw_text(buf, w, h, 220, 425, line, 2, 251, 191, 36);

    /* Bottom status bar */
    draw_rect(buf, w, h, 0, h - 32, w, 32, 17, 24, 39);
    draw_rect(buf, w, h, 0, h - 32, w, 1, 51, 65, 85);
    snprintf(line, sizeof(line), "STATUS: ONLINE   CANVAS: %dx%d   E2EE: MRDP/1.0", w, h);
    draw_text(buf, w, h, 24, h - 20, line, 1, 148, 163, 184);
}

/* --------------------------------------------------------------------------
 * Public Capturer API
 * -------------------------------------------------------------------------- */

int md_capturer_init(md_capturer_t *cap, const char *device_id_pretty)
{
    if (!cap) {
        return -1;
    }
    memset(cap, 0, sizeof(*cap));
    cap->x11_fd = -1;
    cap->fb_fd = -1;
    md_mutex_init(&cap->lock);
    md_get_hostname(cap->host_label, sizeof(cap->host_label));
    if (device_id_pretty && device_id_pretty[0]) {
        snprintf(cap->device_id_label, sizeof(cap->device_id_label), "%s", device_id_pretty);
    }

    if (md_os_capturer_try_init(cap) == 0) {
        return 0;
    }

    /* Fallback: 1280x720 dark-slate headless diagnostic canvas */
    cap->kind = MD_CAP_HEADLESS;
    cap->width = 1280;
    cap->height = 720;
    snprintf(cap->backend_name, sizeof(cap->backend_name), "headless");
    cap->headless_cap = (size_t)cap->width * (size_t)cap->height * 4U;
    cap->headless_buf = (uint8_t *)malloc(cap->headless_cap);
    if (!cap->headless_buf) {
        md_mutex_destroy(&cap->lock);
        return -1;
    }
    render_headless_canvas(cap, cap->headless_buf, cap->width, cap->height);
    return 0;
}

void md_capturer_free(md_capturer_t *cap)
{
    if (!cap) {
        return;
    }
    free(cap->headless_buf);
    free(cap->x11_raw_buf);

    md_os_capturer_release(cap);

    md_mutex_destroy(&cap->lock);
    memset(cap, 0, sizeof(*cap));
    cap->x11_fd = -1;
    cap->fb_fd = -1;
}

const char *md_capturer_backend_name(const md_capturer_t *cap)
{
    if (!cap || !cap->backend_name[0]) {
        return "unknown";
    }
    return cap->backend_name;
}

int md_capturer_grab_rgba(md_capturer_t *cap,
                          uint8_t **out_rgba, size_t *out_cap,
                          int *out_w, int *out_h, int *out_stride)
{
    size_t need;
    int stride;
    int rc = 0;

    if (!cap || !out_rgba || !out_cap || !out_w || !out_h || !out_stride) {
        return -1;
    }

    md_mutex_lock(&cap->lock);
    stride = cap->width * 4;
    need = (size_t)stride * (size_t)cap->height;
    if (*out_cap < need) {
        uint8_t *nb = (uint8_t *)realloc(*out_rgba, need);
        if (!nb) {
            md_mutex_unlock(&cap->lock);
            return -1;
        }
        *out_rgba = nb;
        *out_cap = need;
    }

    if (cap->kind == MD_CAP_HEADLESS) {
        render_headless_canvas(cap, cap->headless_buf, cap->width, cap->height);
        memcpy(*out_rgba, cap->headless_buf, need);
        rc = 0;
    } else {
        rc = md_os_capturer_grab_rgba(cap, out_rgba, out_cap, &stride);
    }

    if (rc == 0) {
        cap->frame_count++;
        *out_w = cap->width;
        *out_h = cap->height;
        *out_stride = stride;
    }
    md_mutex_unlock(&cap->lock);
    return rc;
}

/* --------------------------------------------------------------------------
 * Public HID Input & Clipboard Injector API
 * -------------------------------------------------------------------------- */

int md_injector_init(md_injector_t *inj, md_capturer_t *cap)
{
    if (!inj) {
        return -1;
    }
    memset(inj, 0, sizeof(*inj));
    inj->x11_fd = -1;
    md_mutex_init(&inj->lock);

    if (cap) {
        inj->screen_w = cap->width;
        inj->screen_h = cap->height;
        inj->origin_x = cap->darwin_origin_x;
        inj->origin_y = cap->darwin_origin_y;
        inj->logical_w = cap->darwin_logical_w;
        inj->logical_h = cap->darwin_logical_h;
        inj->kind = (int)cap->kind;
        md_os_injector_attach(inj, cap);
    }
    return 0;
}

void md_injector_free(md_injector_t *inj)
{
    if (!inj) {
        return;
    }
    md_os_injector_release(inj);
    free(inj->keysyms);
    free(inj->clip_buf);
    md_mutex_destroy(&inj->lock);
    memset(inj, 0, sizeof(*inj));
    inj->x11_fd = -1;
}

int md_injector_pointer(md_injector_t *inj, int x, int y, uint8_t btn_mask)
{
    uint8_t changed;
    if (!inj) {
        return -1;
    }
    md_mutex_lock(&inj->lock);
    changed = (uint8_t)(btn_mask ^ inj->prev_btn_mask);
    md_os_injector_pointer(inj, x, y, btn_mask, changed);
    inj->prev_btn_mask = btn_mask;
    md_mutex_unlock(&inj->lock);
    return 0;
}

int md_injector_key(md_injector_t *inj, uint32_t keysym, uint16_t scancode, int down)
{
    if (!inj) {
        return -1;
    }
    md_mutex_lock(&inj->lock);
    md_os_injector_key(inj, keysym, scancode, down);
    md_mutex_unlock(&inj->lock);
    return 0;
}

int md_injector_special_key(md_injector_t *inj, const char *combo)
{
    if (!inj || !combo) {
        return -1;
    }
    if (strcmp(combo, "ctrl+alt+del") == 0) {
        md_injector_key(inj, 0xFFE3U, 0, 1);
        md_injector_key(inj, 0xFFE9U, 0, 1);
        md_injector_key(inj, 0xFFFFU, 0, 1);
        md_injector_key(inj, 0xFFFFU, 0, 0);
        md_injector_key(inj, 0xFFE9U, 0, 0);
        md_injector_key(inj, 0xFFE3U, 0, 0);
    } else if (strcmp(combo, "alt+tab") == 0) {
        md_injector_key(inj, 0xFFE9U, 0, 1);
        md_injector_key(inj, 0xFF09U, 0, 1);
        md_injector_key(inj, 0xFF09U, 0, 0);
        md_injector_key(inj, 0xFFE9U, 0, 0);
    } else if (strcmp(combo, "esc") == 0) {
        md_injector_key(inj, 0xFF1BU, 0, 1);
        md_injector_key(inj, 0xFF1BU, 0, 0);
    } else if (strcmp(combo, "super") == 0) {
        md_injector_key(inj, 0xFFEB, 0, 1);
        md_injector_key(inj, 0xFFEB, 0, 0);
    }
    return 0;
}

int md_injector_set_clipboard(md_injector_t *inj, const char *utf8_text, size_t len)
{
    char *nb;
    if (!inj || (!utf8_text && len > 0)) {
        return -1;
    }
    md_mutex_lock(&inj->lock);
    nb = (char *)realloc(inj->clip_buf, len + 1U);
    if (!nb) {
        md_mutex_unlock(&inj->lock);
        return -1;
    }
    if (len > 0) {
        memcpy(nb, utf8_text, len);
    }
    nb[len] = '\0';
    inj->clip_buf = nb;
    inj->clip_len = len;
    md_mutex_unlock(&inj->lock);

    md_os_injector_set_clipboard(utf8_text, len);
    return 0;
}

size_t md_injector_get_clipboard(md_injector_t *inj, char *out_buf, size_t cap)
{
    size_t n;
    if (!inj || !out_buf || cap == 0) {
        return 0;
    }
    md_mutex_lock(&inj->lock);
    n = inj->clip_len;
    if (n >= cap) {
        n = cap - 1U;
    }
    if (n > 0 && inj->clip_buf) {
        memcpy(out_buf, inj->clip_buf, n);
    }
    out_buf[n] = '\0';
    md_mutex_unlock(&inj->lock);
    return n;
}
