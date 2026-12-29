/*
 * mydesk_os_backend_stub.c - Fallback screen capture and HID stubs on generic
 *                            POSIX/BSD platforms without native GUI capture.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#if !defined(_WIN32) && !defined(__APPLE__) && !defined(__linux__)

#include "mydesk_os_backend_internal.h"

int md_os_capturer_try_init(md_capturer_t *cap)
{
    (void)cap;
    return -1;
}

void md_os_capturer_release(md_capturer_t *cap)
{
    (void)cap;
}

int md_os_capturer_grab_rgba(md_capturer_t *cap,
                             uint8_t **out_rgba, size_t *out_cap,
                             int *io_stride)
{
    (void)cap;
    (void)out_rgba;
    (void)out_cap;
    (void)io_stride;
    return -1;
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
    (void)inj;
    (void)x;
    (void)y;
    (void)btn_mask;
    (void)changed;
}

void md_os_injector_key(md_injector_t *inj, uint32_t keysym, uint16_t scancode, int down)
{
    (void)inj;
    (void)keysym;
    (void)scancode;
    (void)down;
}

void md_os_injector_set_clipboard(const char *utf8_text, size_t len)
{
    (void)utf8_text;
    (void)len;
}

#endif /* !defined(_WIN32) && !defined(__APPLE__) && !defined(__linux__) */

typedef int md_os_backend_stub_tu_anchor_t;
