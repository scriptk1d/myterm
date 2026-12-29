/*
 * mydesk_os_backend_internal.h - Internal per-OS screen capture and HID hooks
 *                                connecting OS-agnostic mydesk_os_backend.c with
 *                                mydesk_os_backend_{linux,darwin,win32,stub}.c.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#ifndef MYDESK_OS_BACKEND_INTERNAL_H
#define MYDESK_OS_BACKEND_INTERNAL_H

#include "mydesk_os_backend.h"

int md_os_capturer_try_init(md_capturer_t *cap);
void md_os_capturer_release(md_capturer_t *cap);
int md_os_capturer_grab_rgba(md_capturer_t *cap,
                             uint8_t **out_rgba, size_t *out_cap,
                             int *io_stride);

void md_os_injector_attach(md_injector_t *inj, md_capturer_t *cap);
void md_os_injector_release(md_injector_t *inj);
void md_os_injector_pointer(md_injector_t *inj, int x, int y, uint8_t btn_mask, uint8_t changed);
void md_os_injector_key(md_injector_t *inj, uint32_t keysym, uint16_t scancode, int down);
void md_os_injector_set_clipboard(const char *utf8_text, size_t len);

#endif /* MYDESK_OS_BACKEND_INTERNAL_H */
