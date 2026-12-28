/*
 * mydesk_os_backend.c - Cross-platform screen capture and HID input backend.
 *
 * MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#include "mydesk_os_backend.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <netdb.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fb.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#endif
#endif

/* --------------------------------------------------------------------------
 * Little-endian wire helpers (unaligned-safe)
 * -------------------------------------------------------------------------- */

#ifdef __linux__
static uint16_t os_le16_read(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static void os_le16_write(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static uint32_t os_le32_read_local(const uint8_t *p)
{
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void os_le32_write_local(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static int mask_shift(uint32_t mask)
{
    int s = 0;
    if (mask == 0U) {
        return 0;
    }
    while ((mask & 1U) == 0U) {
        mask >>= 1;
        s++;
    }
    return s;
}

static uint8_t mask_extract_8(uint32_t pixel, uint32_t mask)
{
    int shift;
    uint32_t max_val;
    uint32_t v;
    if (mask == 0U) {
        return 0;
    }
    shift = mask_shift(mask);
    max_val = mask >> shift;
    v = (pixel & mask) >> shift;
    if (max_val == 255U) {
        return (uint8_t)v;
    }
    if (max_val == 0U) {
        return 0;
    }
    return (uint8_t)((v * 255U + max_val / 2U) / max_val);
}

#endif /* __linux__ */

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
    memset(&tmv, 0, sizeof(tmv));
#ifdef _WIN32
    gmtime_s(&tmv, &tt);
#else
    gmtime_r(&tt, &tmv);
#endif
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
 * Linux Pure-C11 X11 Wire-Protocol Client & Framebuffer
 * -------------------------------------------------------------------------- */

#if !defined(_WIN32) && defined(__linux__)

static int fd_read_all(int fd, void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static int fd_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int x11_parse_display(const char *disp, char *host, size_t host_cap, int *dnum)
{
    const char *colon;
    const char *num_start;
    if (!disp || !disp[0]) {
        return -1;
    }
    colon = strrchr(disp, ':');
    if (!colon) {
        return -1;
    }
    num_start = colon + 1;
    *dnum = atoi(num_start);
    if (*dnum < 0 || *dnum > 999) {
        return -1;
    }
    if (colon == disp) {
        host[0] = '\0';
    } else {
        size_t hlen = (size_t)(colon - disp);
        if (hlen >= host_cap) {
            hlen = host_cap - 1;
        }
        memcpy(host, disp, hlen);
        host[hlen] = '\0';
    }
    return 0;
}

static int x11_read_auth_string(FILE *f, uint8_t *out, size_t cap, uint16_t *out_len)
{
    uint8_t lb[2];
    uint16_t n;
    if (fread(lb, 1, 2, f) != 2) {
        return -1;
    }
    n = (uint16_t)(((uint16_t)lb[0] << 8) | (uint16_t)lb[1]);
    if (n > cap) {
        if (fseek(f, (long)n, SEEK_CUR) != 0) {
            return -1;
        }
        *out_len = 0;
        return 0;
    }
    if (n > 0 && fread(out, 1, n, f) != n) {
        return -1;
    }
    *out_len = n;
    return 0;
}

static int x11_load_mit_cookie(int dnum, uint8_t *cookie, size_t cap, uint16_t *cookie_len)
{
    const char *xauth = getenv("XAUTHORITY");
    char path[512];
    FILE *f;
    char dnum_str[16];

    *cookie_len = 0;
    if (!xauth || !xauth[0]) {
        const char *home = getenv("HOME");
        if (!home || !home[0]) {
            return -1;
        }
        snprintf(path, sizeof(path), "%s/.Xauthority", home);
        xauth = path;
    }

    f = fopen(xauth, "rb");
    if (!f) {
        return -1;
    }
    snprintf(dnum_str, sizeof(dnum_str), "%d", dnum);

    while (!feof(f)) {
        uint8_t fam[2];
        uint8_t addr[256], num[64], name[64], data[128];
        uint16_t addr_len = 0, num_len = 0, name_len = 0, data_len = 0;
        if (fread(fam, 1, 2, f) != 2) {
            break;
        }
        if (x11_read_auth_string(f, addr, sizeof(addr), &addr_len) != 0 ||
            x11_read_auth_string(f, num, sizeof(num), &num_len) != 0 ||
            x11_read_auth_string(f, name, sizeof(name), &name_len) != 0 ||
            x11_read_auth_string(f, data, sizeof(data), &data_len) != 0) {
            break;
        }
        if (name_len == 18 && memcmp(name, "MIT-MAGIC-COOKIE-1", 18) == 0) {
            if ((num_len == strlen(dnum_str) && memcmp(num, dnum_str, num_len) == 0) ||
                num_len == 0) {
                if (data_len <= cap) {
                    memcpy(cookie, data, data_len);
                    *cookie_len = data_len;
                    fclose(f);
                    return 0;
                }
            }
        }
    }
    fclose(f);
    return -1;
}

static int x11_connect(const char *disp, int *out_dnum)
{
    char host[256];
    int dnum = 0;
    int fd = -1;

    if (x11_parse_display(disp, host, sizeof(host), &dnum) != 0) {
        return -1;
    }
    *out_dnum = dnum;

    if (host[0] == '\0' || strcmp(host, "unix") == 0) {
        struct sockaddr_un un;
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            return -1;
        }
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        snprintf(un.sun_path, sizeof(un.sun_path), "/tmp/.X11-unix/X%d", dnum);
        if (connect(fd, (struct sockaddr *)&un, sizeof(un)) != 0) {
            close(fd);
            return -1;
        }
        return fd;
    } else {
        char port_str[16];
        struct addrinfo hints, *res = NULL, *it;
        snprintf(port_str, sizeof(port_str), "%d", 6000 + dnum);
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (getaddrinfo(host, port_str, &hints, &res) != 0) {
            return -1;
        }
        for (it = res; it; it = it->ai_next) {
            fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
            if (fd < 0) {
                continue;
            }
            if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
                break;
            }
            close(fd);
            fd = -1;
        }
        freeaddrinfo(res);
        return fd;
    }
}

static size_t x11_pad4(size_t n)
{
    return (4U - (n & 3U)) & 3U;
}

static int x11_try_init(md_capturer_t *cap)
{
    const char *disp = getenv("DISPLAY");
    int dnum = 0;
    int fd;
    uint8_t cookie[64];
    uint16_t cookie_len = 0;
    const char *auth_name = "MIT-MAGIC-COOKIE-1";
    uint16_t auth_name_len = 0;
    uint8_t req[256];
    size_t req_len = 0;
    uint8_t hdr[8];
    uint32_t body_len;
    uint8_t *body = NULL;
    size_t off;
    uint16_t vendor_len;
    uint8_t num_formats;
    uint8_t num_roots;
    uint32_t root_visual_id;
    uint8_t num_depths;
    int di;

    if (!disp || !disp[0]) {
        return -1;
    }
    fd = x11_connect(disp, &dnum);
    if (fd < 0) {
        return -1;
    }

    if (x11_load_mit_cookie(dnum, cookie, sizeof(cookie), &cookie_len) == 0 && cookie_len > 0) {
        auth_name_len = (uint16_t)strlen(auth_name);
    }

    memset(req, 0, sizeof(req));
    req[0] = 'l'; /* little-endian byte order */
    req[1] = 0;
    os_le16_write(req + 2, 11); /* protocol major */
    os_le16_write(req + 4, 0);  /* protocol minor */
    os_le16_write(req + 6, auth_name_len);
    os_le16_write(req + 8, cookie_len);
    req_len = 12;
    if (auth_name_len > 0) {
        memcpy(req + req_len, auth_name, auth_name_len);
        req_len += auth_name_len + x11_pad4(auth_name_len);
    }
    if (cookie_len > 0) {
        memcpy(req + req_len, cookie, cookie_len);
        req_len += cookie_len + x11_pad4(cookie_len);
    }

    if (fd_write_all(fd, req, req_len) != 0 || fd_read_all(fd, hdr, 8) != 0) {
        close(fd);
        return -1;
    }
    if (hdr[0] != 1U) {
        close(fd);
        return -1;
    }
    body_len = (uint32_t)os_le16_read(hdr + 6) * 4U;
    body = (uint8_t *)malloc(body_len);
    if (!body) {
        close(fd);
        return -1;
    }
    if (fd_read_all(fd, body, body_len) != 0) {
        free(body);
        close(fd);
        return -1;
    }

    if (body_len < 32) {
        free(body);
        close(fd);
        return -1;
    }

    cap->x11_min_keycode = body[26];
    cap->x11_max_keycode = body[27];
    vendor_len = os_le16_read(body + 16);
    num_roots = body[20];
    num_formats = body[21];

    off = 32U + (size_t)vendor_len + x11_pad4((size_t)vendor_len) + (size_t)num_formats * 8U;
    if (num_roots < 1 || off + 40U > body_len) {
        free(body);
        close(fd);
        return -1;
    }

    /* Parse first root screen */
    cap->x11_root = os_le32_read_local(body + off + 0);
    cap->width = (int)os_le16_read(body + off + 20);
    cap->height = (int)os_le16_read(body + off + 22);
    root_visual_id = os_le32_read_local(body + off + 32);
    cap->x11_depth = body[off + 38];
    num_depths = body[off + 39];

    /* Default masks for 24/32-bit BGRX */
    cap->x11_rmask = 0x00FF0000U;
    cap->x11_gmask = 0x0000FF00U;
    cap->x11_bmask = 0x000000FFU;

    off += 40U;
    for (di = 0; di < (int)num_depths && off + 8U <= body_len; ++di) {
        uint16_t nvis = os_le16_read(body + off + 2);
        int vi;
        off += 8U;
        for (vi = 0; vi < (int)nvis && off + 24U <= body_len; ++vi) {
            uint32_t vid = os_le32_read_local(body + off);
            if (vid == root_visual_id) {
                cap->x11_rmask = os_le32_read_local(body + off + 4);
                cap->x11_gmask = os_le32_read_local(body + off + 8);
                cap->x11_bmask = os_le32_read_local(body + off + 12);
            }
            off += 24U;
        }
    }
    free(body);

    if (cap->width <= 0 || cap->height <= 0) {
        close(fd);
        return -1;
    }

    /* Query XTEST extension (opcode 98) */
    {
        uint8_t qreq[16];
        uint8_t qrep[32];
        memset(qreq, 0, sizeof(qreq));
        qreq[0] = 98; /* QueryExtension */
        os_le16_write(qreq + 2, 4); /* length = 4 words (16 bytes) */
        os_le16_write(qreq + 4, 5); /* strlen("XTEST") */
        memcpy(qreq + 8, "XTEST", 5);
        if (fd_write_all(fd, qreq, sizeof(qreq)) == 0 &&
            fd_read_all(fd, qrep, sizeof(qrep)) == 0 &&
            qrep[0] == 1 && qrep[8] == 1) {
            cap->x11_xtest_opcode = qrep[9];
        }
    }

    cap->x11_fd = fd;
    cap->kind = MD_CAP_LINUX_X11;
    snprintf(cap->backend_name, sizeof(cap->backend_name), "x11-wire");
    return 0;
}

static int x11_grab_rgba(md_capturer_t *cap, uint8_t *dst, int dst_stride)
{
    uint8_t req[20];
    uint8_t rep[32];
    uint32_t data_words;
    size_t data_bytes;
    int x, y;
    int bpp_bytes;

    memset(req, 0, sizeof(req));
    req[0] = 73; /* GetImage */
    req[1] = 2;  /* ZPixmap */
    os_le16_write(req + 2, 5); /* 5 * 4 = 20 bytes */
    os_le32_write_local(req + 4, cap->x11_root);
    os_le16_write(req + 8, 0);
    os_le16_write(req + 10, 0);
    os_le16_write(req + 12, (uint16_t)cap->width);
    os_le16_write(req + 14, (uint16_t)cap->height);
    os_le32_write_local(req + 16, 0xFFFFFFFFU);

    if (fd_write_all(cap->x11_fd, req, sizeof(req)) != 0 ||
        fd_read_all(cap->x11_fd, rep, sizeof(rep)) != 0) {
        return -1;
    }
    if (rep[0] != 1U) {
        return -1;
    }
    data_words = os_le32_read_local(rep + 4);
    data_bytes = (size_t)data_words * 4U;

    if (cap->x11_raw_cap < data_bytes) {
        uint8_t *nb = (uint8_t *)realloc(cap->x11_raw_buf, data_bytes);
        if (!nb) {
            return -1;
        }
        cap->x11_raw_buf = nb;
        cap->x11_raw_cap = data_bytes;
    }
    if (fd_read_all(cap->x11_fd, cap->x11_raw_buf, data_bytes) != 0) {
        return -1;
    }

    bpp_bytes = (cap->x11_depth <= 16) ? 2 : 4;
    if ((size_t)cap->width * (size_t)cap->height * (size_t)bpp_bytes > data_bytes) {
        return -1;
    }

    for (y = 0; y < cap->height; ++y) {
        const uint8_t *srow = cap->x11_raw_buf + (size_t)y * (size_t)cap->width * (size_t)bpp_bytes;
        uint8_t *drow = dst + (size_t)y * (size_t)dst_stride;
        for (x = 0; x < cap->width; ++x) {
            uint32_t pix = (bpp_bytes == 2)
                ? (uint32_t)os_le16_read(srow + (size_t)x * 2U)
                : os_le32_read_local(srow + (size_t)x * 4U);
            drow[x * 4 + 0] = mask_extract_8(pix, cap->x11_rmask);
            drow[x * 4 + 1] = mask_extract_8(pix, cap->x11_gmask);
            drow[x * 4 + 2] = mask_extract_8(pix, cap->x11_bmask);
            drow[x * 4 + 3] = 255U;
        }
    }
    return 0;
}

static int fbdev_try_init(md_capturer_t *cap)
{
    struct fb_var_screeninfo vinfo;
    struct fb_fix_screeninfo finfo;
    size_t len;
    int fd = open("/dev/fb0", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    if (ioctl(fd, FBIOGET_VSCREENINFO, &vinfo) != 0 ||
        ioctl(fd, FBIOGET_FSCREENINFO, &finfo) != 0) {
        close(fd);
        return -1;
    }
    if (vinfo.bits_per_pixel != 16 && vinfo.bits_per_pixel != 24 && vinfo.bits_per_pixel != 32) {
        close(fd);
        return -1;
    }
    len = (size_t)finfo.smem_len;
    if (len == 0U) {
        len = (size_t)finfo.line_length * (size_t)vinfo.yres;
    }
    cap->fb_map = mmap(NULL, len, PROT_READ, MAP_SHARED, fd, 0);
    if (cap->fb_map == MAP_FAILED) {
        cap->fb_map = NULL;
        close(fd);
        return -1;
    }
    cap->fb_fd = fd;
    cap->fb_map_len = len;
    cap->width = (int)vinfo.xres;
    cap->height = (int)vinfo.yres;
    cap->fb_bpp = (int)vinfo.bits_per_pixel;
    cap->fb_line_len = (int)finfo.line_length;
    cap->fb_roffs = (int)vinfo.red.offset;
    cap->fb_goffs = (int)vinfo.green.offset;
    cap->fb_boffs = (int)vinfo.blue.offset;
    cap->fb_rlen = (int)vinfo.red.length;
    cap->fb_glen = (int)vinfo.green.length;
    cap->fb_blen = (int)vinfo.blue.length;
    cap->kind = MD_CAP_LINUX_FB;
    snprintf(cap->backend_name, sizeof(cap->backend_name), "fbdev");
    return 0;
}

static uint8_t fb_chan(uint32_t pix, int offs, int len)
{
    uint32_t max_val;
    uint32_t v;
    if (len <= 0) {
        return 0;
    }
    max_val = (len >= 32) ? 0xFFFFFFFFU : ((1U << len) - 1U);
    v = (pix >> offs) & max_val;
    if (max_val == 255U) {
        return (uint8_t)v;
    }
    return (uint8_t)((v * 255U + max_val / 2U) / max_val);
}

static int fbdev_grab_rgba(md_capturer_t *cap, uint8_t *dst, int dst_stride)
{
    const uint8_t *base = (const uint8_t *)cap->fb_map;
    int bytes_pp = cap->fb_bpp / 8;
    int y, x;
    if (!base) {
        return -1;
    }
    for (y = 0; y < cap->height; ++y) {
        const uint8_t *srow = base + (size_t)y * (size_t)cap->fb_line_len;
        uint8_t *drow = dst + (size_t)y * (size_t)dst_stride;
        for (x = 0; x < cap->width; ++x) {
            uint32_t pix = 0;
            if (bytes_pp == 4) {
                pix = os_le32_read_local(srow + (size_t)x * 4U);
            } else if (bytes_pp == 3) {
                pix = (uint32_t)srow[x * 3 + 0] |
                      ((uint32_t)srow[x * 3 + 1] << 8) |
                      ((uint32_t)srow[x * 3 + 2] << 16);
            } else {
                pix = (uint32_t)os_le16_read(srow + (size_t)x * 2U);
            }
            drow[x * 4 + 0] = fb_chan(pix, cap->fb_roffs, cap->fb_rlen);
            drow[x * 4 + 1] = fb_chan(pix, cap->fb_goffs, cap->fb_glen);
            drow[x * 4 + 2] = fb_chan(pix, cap->fb_boffs, cap->fb_blen);
            drow[x * 4 + 3] = 255U;
        }
    }
    return 0;
}

#endif /* !defined(_WIN32) && defined(__linux__) */

/* --------------------------------------------------------------------------
 * Windows GDI Capture
 * -------------------------------------------------------------------------- */

#ifdef _WIN32

static int win32_try_init(md_capturer_t *cap)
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

static int win32_grab_rgba(md_capturer_t *cap, uint8_t *dst, int dst_stride)
{
    int y, x;
    const uint8_t *src = (const uint8_t *)cap->win_bits;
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

#endif /* _WIN32 */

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

#ifdef _WIN32
    if (win32_try_init(cap) == 0) {
        return 0;
    }
#elif defined(__linux__)
    if (x11_try_init(cap) == 0) {
        return 0;
    }
    if (fbdev_try_init(cap) == 0) {
        return 0;
    }
#endif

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

#ifdef _WIN32
    if (cap->win_hbmp) DeleteObject((HBITMAP)cap->win_hbmp);
    if (cap->win_hdc_mem) DeleteDC((HDC)cap->win_hdc_mem);
    if (cap->win_hdc_screen) ReleaseDC(NULL, (HDC)cap->win_hdc_screen);
#elif defined(__linux__)
    if (cap->x11_fd >= 0) close(cap->x11_fd);
    if (cap->fb_map) munmap(cap->fb_map, cap->fb_map_len);
    if (cap->fb_fd >= 0) close(cap->fb_fd);
#endif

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

    switch (cap->kind) {
#ifdef _WIN32
    case MD_CAP_WIN32_GDI:
        rc = win32_grab_rgba(cap, *out_rgba, stride);
        break;
#elif defined(__linux__)
    case MD_CAP_LINUX_X11:
        rc = x11_grab_rgba(cap, *out_rgba, stride);
        break;
    case MD_CAP_LINUX_FB:
        rc = fbdev_grab_rgba(cap, *out_rgba, stride);
        break;
#endif
    case MD_CAP_HEADLESS:
    default:
        render_headless_canvas(cap, cap->headless_buf, cap->width, cap->height);
        memcpy(*out_rgba, cap->headless_buf, need);
        rc = 0;
        break;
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
 * HID Input & Clipboard Injector
 * -------------------------------------------------------------------------- */

#if !defined(_WIN32) && defined(__linux__)

static void x11_load_keymap(md_injector_t *inj)
{
    uint8_t req[8];
    uint8_t rep[32];
    int count;
    uint32_t data_words;
    uint8_t *buf;
    int i;

    if (inj->x11_fd < 0 || inj->x11_max_keycode < inj->x11_min_keycode) {
        return;
    }
    count = (int)inj->x11_max_keycode - (int)inj->x11_min_keycode + 1;
    memset(req, 0, sizeof(req));
    req[0] = 101; /* GetKeyboardMapping */
    os_le16_write(req + 2, 2);
    req[4] = inj->x11_min_keycode;
    req[5] = (uint8_t)count;

    if (fd_write_all(inj->x11_fd, req, sizeof(req)) != 0 ||
        fd_read_all(inj->x11_fd, rep, sizeof(rep)) != 0 ||
        rep[0] != 1U) {
        return;
    }

    inj->keysym_per_code = (int)rep[1];
    data_words = os_le32_read_local(rep + 4);
    if (inj->keysym_per_code <= 0 || count <= 0 || data_words == 0U || data_words > (1U << 20)) {
        return;
    }
    buf = (uint8_t *)malloc((size_t)data_words * 4U);
    if (!buf) {
        return;
    }
    if (fd_read_all(inj->x11_fd, buf, (size_t)data_words * 4U) != 0) {
        free(buf);
        return;
    }
    if ((size_t)count * (size_t)inj->keysym_per_code > (size_t)data_words) {
        free(buf);
        return;
    }

    inj->keysyms = (uint32_t *)malloc((size_t)data_words * sizeof(uint32_t));
    if (inj->keysyms) {
        for (i = 0; i < (int)data_words; ++i) {
            inj->keysyms[i] = os_le32_read_local(buf + (size_t)i * 4U);
        }
        inj->keycode_count = count;
    }
    free(buf);
}

static uint8_t x11_keysym_to_keycode(const md_injector_t *inj, uint32_t keysym)
{
    int kc, lvl;
    if (!inj->keysyms || inj->keysym_per_code <= 0) {
        return 0;
    }
    for (kc = 0; kc < inj->keycode_count; ++kc) {
        for (lvl = 0; lvl < inj->keysym_per_code && lvl < 2; ++lvl) {
            if (inj->keysyms[kc * inj->keysym_per_code + lvl] == keysym) {
                return (uint8_t)(inj->x11_min_keycode + kc);
            }
        }
    }
    return 0;
}

static int x11_fake_input(md_injector_t *inj, uint8_t ev_type, uint8_t detail,
                          int16_t rx, int16_t ry)
{
    uint8_t req[36];
    if (inj->x11_fd < 0 || inj->x11_xtest_opcode == 0) {
        return 0;
    }
    memset(req, 0, sizeof(req));
    req[0] = inj->x11_xtest_opcode;
    req[1] = 2; /* XTestFakeInput minor opcode */
    os_le16_write(req + 2, 9); /* 9 * 4 = 36 bytes */
    req[4] = ev_type;
    req[5] = detail;
    os_le32_write_local(req + 12, inj->x11_root);
    os_le16_write(req + 24, (uint16_t)rx);
    os_le16_write(req + 26, (uint16_t)ry);
    return fd_write_all(inj->x11_fd, req, sizeof(req));
}

#endif /* !defined(_WIN32) && defined(__linux__) */

#ifdef _WIN32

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

#endif /* _WIN32 */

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
        inj->kind = (int)cap->kind;
#if !defined(_WIN32) && defined(__linux__)
        if (cap->kind == MD_CAP_LINUX_X11 && cap->x11_fd >= 0 && cap->x11_xtest_opcode != 0) {
            inj->x11_fd = dup(cap->x11_fd);
            inj->x11_root = cap->x11_root;
            inj->x11_xtest_opcode = cap->x11_xtest_opcode;
            inj->x11_min_keycode = cap->x11_min_keycode;
            inj->x11_max_keycode = cap->x11_max_keycode;
            x11_load_keymap(inj);
        }
#endif
    }
    return 0;
}

void md_injector_free(md_injector_t *inj)
{
    if (!inj) {
        return;
    }
#if !defined(_WIN32) && defined(__linux__)
    if (inj->x11_fd >= 0) {
        close(inj->x11_fd);
    }
#endif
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

#ifdef _WIN32
    {
        INPUT in;
        int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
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
#elif defined(__linux__)
    if (inj->x11_fd >= 0 && inj->x11_xtest_opcode != 0) {
        int b;
        x11_fake_input(inj, 6 /* MotionNotify */, 0, (int16_t)x, (int16_t)y);
        for (b = 0; b < 5; ++b) {
            uint8_t bit = (uint8_t)(1U << b);
            if (changed & bit) {
                uint8_t ev = (btn_mask & bit) ? 4 /* ButtonPress */ : 5 /* ButtonRelease */;
                x11_fake_input(inj, ev, (uint8_t)(b + 1), (int16_t)x, (int16_t)y);
            }
        }
    }
#else
    (void)x;
    (void)y;
    (void)changed;
#endif

    inj->prev_btn_mask = btn_mask;
    md_mutex_unlock(&inj->lock);
    return 0;
}

int md_injector_key(md_injector_t *inj, uint32_t keysym, uint16_t scancode, int down)
{
    if (!inj) {
        return -1;
    }
    (void)scancode;
    md_mutex_lock(&inj->lock);

#ifdef _WIN32
    {
        WORD vk = keysym_to_vk(keysym);
        if (vk != 0) {
            INPUT in;
            memset(&in, 0, sizeof(in));
            in.type = INPUT_KEYBOARD;
            in.ki.wVk = vk;
            in.ki.dwFlags = down ? 0 : KEYEVENTF_KEYUP;
            SendInput(1, &in, sizeof(in));
        }
    }
#elif defined(__linux__)
    if (inj->x11_fd >= 0 && inj->x11_xtest_opcode != 0) {
        uint8_t kc = x11_keysym_to_keycode(inj, keysym);
        if (kc != 0) {
            x11_fake_input(inj, down ? 2 /* KeyPress */ : 3 /* KeyRelease */, kc, 0, 0);
        }
    }
#else
    (void)keysym;
    (void)down;
#endif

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

#ifdef _WIN32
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
#endif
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
