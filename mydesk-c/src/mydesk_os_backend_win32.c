/*
 * mydesk_os_backend_win32.c - Windows GDI BitBlt screen capture, SendInput HID
 *                             injection, and CF_UNICODETEXT clipboard backend.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "mydesk_os_backend_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static WORD keysym_to_vk(uint32_t ks)
{
    if (ks >= 'a' && ks <= 'z') return (WORD)('A' + (ks - 'a'));
    if (ks >= 'A' && ks <= 'Z') return (WORD)ks;
    if (ks >= '0' && ks <= '9') return (WORD)ks;
    switch (ks) {
    case 0xFF08: return VK_BACK;
    case 0xFF09: return VK_TAB;
    case 0xFF0D: return VK_RETURN;
    case 0xFF1B: return VK_ESCAPE;
    case 0xFFFF: return VK_DELETE;
    case 0xFF50: return VK_HOME;
    case 0xFF51: return VK_LEFT;
    case 0xFF52: return VK_UP;
    case 0xFF53: return VK_RIGHT;
    case 0xFF54: return VK_DOWN;
    case 0xFF55: return VK_PRIOR;
    case 0xFF56: return VK_NEXT;
    case 0xFF57: return VK_END;
    case 0xFFE1: return VK_LSHIFT;
    case 0xFFE2: return VK_RSHIFT;
    case 0xFFE3: return VK_LCONTROL;
    case 0xFFE4: return VK_RCONTROL;
    case 0xFFE9: return VK_LMENU;
    case 0xFFEA: return VK_RMENU;
    case 0xFFEB: return VK_LWIN;
    case ' ':    return VK_SPACE;
    default:     return 0;
    }
}

int md_os_capturer_try_init(md_capturer_t *cap)
{
    HDESK hdesk = OpenInputDesktop(0, FALSE, GENERIC_ALL);
    HDC hdc_screen, hdc_mem;
    BITMAPINFO bi;
    void *bits = NULL;
    HBITMAP hbmp;
    int vx, vy, vw, vh;

    if (hdesk) {
        SetThreadDesktop(hdesk);
    }

    vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0 || vh <= 0) {
        vw = GetSystemMetrics(SM_CXSCREEN);
        vh = GetSystemMetrics(SM_CYSCREEN);
        vx = 0;
        vy = 0;
    }
    if (vw <= 0 || vh <= 0) {
        return -1;
    }

    hdc_screen = GetDC(NULL);
    if (!hdc_screen) {
        return -1;
    }
    hdc_mem = CreateCompatibleDC(hdc_screen);
    if (!hdc_mem) {
        ReleaseDC(NULL, hdc_screen);
        return -1;
    }

    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = vw;
    bi.bmiHeader.biHeight = -vh; /* top-down */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    hbmp = CreateDIBSection(hdc_screen, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (!hbmp || !bits) {
        DeleteDC(hdc_mem);
        ReleaseDC(NULL, hdc_screen);
        return -1;
    }
    SelectObject(hdc_mem, hbmp);

    cap->win_hdc_screen = hdc_screen;
    cap->win_hdc_mem = hdc_mem;
    cap->win_hbmp = hbmp;
    cap->win_bits = bits;
    cap->win_virt_x = vx;
    cap->win_virt_y = vy;
    cap->width = vw;
    cap->height = vh;
    cap->kind = MD_CAP_WIN32_GDI;
    snprintf(cap->backend_name, sizeof(cap->backend_name), "win32-gdi");
    return 0;
}

void md_os_capturer_release(md_capturer_t *cap)
{
    if (cap->win_hbmp) {
        DeleteObject((HBITMAP)cap->win_hbmp);
    }
    if (cap->win_hdc_mem) {
        DeleteDC((HDC)cap->win_hdc_mem);
    }
    if (cap->win_hdc_screen) {
        ReleaseDC(NULL, (HDC)cap->win_hdc_screen);
    }
}

int md_os_capturer_grab_rgba(md_capturer_t *cap,
                             uint8_t **out_rgba, size_t *out_cap,
                             int *io_stride)
{
    int y, x;
    int dst_stride = *io_stride;
    uint8_t *dst = *out_rgba;
    const uint8_t *src = (const uint8_t *)cap->win_bits;
    (void)out_cap;

    if (cap->kind != MD_CAP_WIN32_GDI) {
        return -1;
    }
    if (!BitBlt((HDC)cap->win_hdc_mem, 0, 0, cap->width, cap->height,
                (HDC)cap->win_hdc_screen, cap->win_virt_x, cap->win_virt_y,
                SRCCOPY | CAPTUREBLT)) {
        return -1;
    }
    for (y = 0; y < cap->height; ++y) {
        const uint8_t *srow = src + (size_t)y * (size_t)cap->width * 4U;
        uint8_t *drow = dst + (size_t)y * (size_t)dst_stride;
        for (x = 0; x < cap->width; ++x) {
            drow[x * 4 + 0] = srow[x * 4 + 2]; /* R */
            drow[x * 4 + 1] = srow[x * 4 + 1]; /* G */
            drow[x * 4 + 2] = srow[x * 4 + 0]; /* B */
            drow[x * 4 + 3] = 255U;
        }
    }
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
    INPUT in;
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    (void)inj;

    if (vw <= 0) vw = 1;
    if (vh <= 0) vh = 1;
    memset(&in, 0, sizeof(in));
    in.type = INPUT_MOUSE;
    in.mi.dx = (LONG)((double)x * 65535.0 / (double)vw);
    in.mi.dy = (LONG)((double)y * 65535.0 / (double)vh);
    in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
    SendInput(1, &in, sizeof(in));

    if (changed & 0x01U) {
        in.mi.dwFlags = (btn_mask & 0x01U) ? MOUSEEVENTF_LEFTDOWN : MOUSEEVENTF_LEFTUP;
        SendInput(1, &in, sizeof(in));
    }
    if (changed & 0x02U) {
        in.mi.dwFlags = (btn_mask & 0x02U) ? MOUSEEVENTF_MIDDLEDOWN : MOUSEEVENTF_MIDDLEUP;
        SendInput(1, &in, sizeof(in));
    }
    if (changed & 0x04U) {
        in.mi.dwFlags = (btn_mask & 0x04U) ? MOUSEEVENTF_RIGHTDOWN : MOUSEEVENTF_RIGHTUP;
        SendInput(1, &in, sizeof(in));
    }
}

void md_os_injector_key(md_injector_t *inj, uint32_t keysym, uint16_t scancode, int down)
{
    WORD vk = keysym_to_vk(keysym);
    (void)inj;
    (void)scancode;

    if (vk != 0) {
        INPUT in;
        memset(&in, 0, sizeof(in));
        in.type = INPUT_KEYBOARD;
        in.ki.wVk = vk;
        in.ki.dwFlags = down ? 0 : KEYEVENTF_KEYUP;
        SendInput(1, &in, sizeof(in));
    }
}

void md_os_injector_set_clipboard(const char *utf8_text, size_t len)
{
    if (len > 0 && OpenClipboard(NULL)) {
        int wlen = MultiByteToWideChar(CP_UTF8, 0, utf8_text, (int)len, NULL, 0);
        if (wlen > 0) {
            HGLOBAL hmem = GlobalAlloc(GMEM_MOVEABLE, (size_t)(wlen + 1) * sizeof(WCHAR));
            if (hmem) {
                WCHAR *wp = (WCHAR *)GlobalLock(hmem);
                if (wp) {
                    MultiByteToWideChar(CP_UTF8, 0, utf8_text, (int)len, wp, wlen);
                    wp[wlen] = L'\0';
                    GlobalUnlock(hmem);
                    EmptyClipboard();
                    SetClipboardData(CF_UNICODETEXT, hmem);
                } else {
                    GlobalFree(hmem);
                }
            }
        }
        CloseClipboard();
    }
}

#endif /* defined(_WIN32) */

typedef int md_os_backend_win32_tu_anchor_t;
