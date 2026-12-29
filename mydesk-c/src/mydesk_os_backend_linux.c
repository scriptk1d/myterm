/*
 * mydesk_os_backend_linux.c - Linux pure-C11 X11 wire-protocol (zero libX11),
 *                             XTEST HID input, and /dev/fb0 framebuffer backend.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#if !defined(_WIN32) && defined(__linux__)

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "mydesk_os_backend_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/fb.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

/* --------------------------------------------------------------------------
 * Little-endian wire helpers (unaligned-safe)
 * -------------------------------------------------------------------------- */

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

/* --------------------------------------------------------------------------
 * Pure-C11 X11 Wire-Protocol Client & Framebuffer
 * -------------------------------------------------------------------------- */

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

/* --------------------------------------------------------------------------
 * Internal Linux OS Backend Hooks
 * -------------------------------------------------------------------------- */

int md_os_capturer_try_init(md_capturer_t *cap)
{
    if (x11_try_init(cap) == 0) {
        return 0;
    }
    if (fbdev_try_init(cap) == 0) {
        return 0;
    }
    return -1;
}

void md_os_capturer_release(md_capturer_t *cap)
{
    if (cap->x11_fd >= 0) {
        close(cap->x11_fd);
    }
    if (cap->fb_map) {
        munmap(cap->fb_map, cap->fb_map_len);
    }
    if (cap->fb_fd >= 0) {
        close(cap->fb_fd);
    }
}

int md_os_capturer_grab_rgba(md_capturer_t *cap,
                             uint8_t **out_rgba, size_t *out_cap,
                             int *io_stride)
{
    (void)out_cap;
    if (cap->kind == MD_CAP_LINUX_X11) {
        return x11_grab_rgba(cap, *out_rgba, *io_stride);
    }
    if (cap->kind == MD_CAP_LINUX_FB) {
        return fbdev_grab_rgba(cap, *out_rgba, *io_stride);
    }
    return -1;
}

void md_os_injector_attach(md_injector_t *inj, md_capturer_t *cap)
{
    if (cap->kind == MD_CAP_LINUX_X11 && cap->x11_fd >= 0 && cap->x11_xtest_opcode != 0) {
        inj->x11_fd = dup(cap->x11_fd);
        inj->x11_root = cap->x11_root;
        inj->x11_xtest_opcode = cap->x11_xtest_opcode;
        inj->x11_min_keycode = cap->x11_min_keycode;
        inj->x11_max_keycode = cap->x11_max_keycode;
        x11_load_keymap(inj);
    }
}

void md_os_injector_release(md_injector_t *inj)
{
    if (inj->x11_fd >= 0) {
        close(inj->x11_fd);
    }
}

void md_os_injector_pointer(md_injector_t *inj, int x, int y, uint8_t btn_mask, uint8_t changed)
{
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
}

void md_os_injector_key(md_injector_t *inj, uint32_t keysym, uint16_t scancode, int down)
{
    (void)scancode;
    if (inj->x11_fd >= 0 && inj->x11_xtest_opcode != 0) {
        uint8_t kc = x11_keysym_to_keycode(inj, keysym);
        if (kc != 0) {
            x11_fake_input(inj, down ? 2 /* KeyPress */ : 3 /* KeyRelease */, kc, 0, 0);
        }
    }
}

void md_os_injector_set_clipboard(const char *utf8_text, size_t len)
{
    (void)utf8_text;
    (void)len;
}

#endif /* !defined(_WIN32) && defined(__linux__) */

typedef int md_os_backend_linux_tu_anchor_t;
