/*
 * mydesk_plat.c - OS-agnostic platform utilities, diagnostic logger, endpoint
 *                 parser, deterministic Device ID derivation, and keymap helpers.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#include "mydesk_plat_internal.h"
#include "mydesk_crypto.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Architecture identification (CPU ISA only; OS lives in mydesk_plat_{posix,win32}.c)
 * -------------------------------------------------------------------------- */

const char *md_host_arch_name(void) {
#if defined(__x86_64__) || defined(_M_X64)
    return "amd64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#elif defined(__arm__) || defined(_M_ARM)
    return "armv7";
#elif defined(__riscv) && (__riscv_xlen == 64)
    return "riscv64";
#elif defined(__riscv) && (__riscv_xlen == 32)
    return "riscv32";
#elif defined(__mips__) && (defined(__MIPSEL__) || defined(_MIPSEL))
    return "mipsel";
#elif defined(__mips__)
    return "mips";
#elif defined(__i386__) || defined(_M_IX86)
    return "x86";
#else
    return "unknown";
#endif
}

/* --------------------------------------------------------------------------
 * Structured Socket Error Classification & OpenSSH-Style Debug Logger
 * -------------------------------------------------------------------------- */

const char *md_sock_err_name(md_sock_err_t err) {
    switch (err) {
        case MD_SOCK_OK:              return "OK";
        case MD_SOCK_ERR_INVALID_ARG: return "INVALID_ARG";
        case MD_SOCK_ERR_DNS:         return "DNS_LOOKUP_FAILED";
        case MD_SOCK_ERR_REFUSED:     return "CONNECTION_REFUSED";
        case MD_SOCK_ERR_UNREACHABLE: return "NETWORK_UNREACHABLE";
        case MD_SOCK_ERR_TIMEOUT:     return "IO_TIMEOUT";
        case MD_SOCK_ERR_RESET:       return "CONNECTION_RESET";
        case MD_SOCK_ERR_EOF:         return "UNEXPECTED_EOF";
        case MD_SOCK_ERR_IO:          return "SOCKET_IO_ERROR";
        default:                      return "SOCKET_IO_ERROR";
    }
}

static volatile int g_md_debug_level = 0;
static md_debug_log_cb_t g_md_debug_cb = NULL;
static void *g_md_debug_ud = NULL;

void md_set_debug_level(int level) {
    if (level < 0) {
        level = 0;
    } else if (level > 3) {
        level = 3;
    }
    g_md_debug_level = level;
}

int md_get_debug_level(void) {
    return g_md_debug_level;
}

void md_init_debug_from_env(void) {
    const char *env = getenv("MYDESK_DEBUG");
    if (!env || !env[0]) {
        return;
    }
    if (strcmp(env, "debug3") == 0 || strcmp(env, "vvv") == 0 || strcmp(env, "3") == 0) {
        md_set_debug_level(3);
    } else if (strcmp(env, "debug2") == 0 || strcmp(env, "vv") == 0 || strcmp(env, "2") == 0) {
        md_set_debug_level(2);
    } else if (strcmp(env, "debug1") == 0 || strcmp(env, "v") == 0 ||
               strcmp(env, "1") == 0 || strcmp(env, "true") == 0 || strcmp(env, "on") == 0) {
        md_set_debug_level(1);
    } else {
        int v = atoi(env);
        if (v > 0) {
            md_set_debug_level(v);
        }
    }
}

void md_set_debug_callback(md_debug_log_cb_t cb, void *userdata) {
    md_plat_log_lock();
    g_md_debug_cb = cb;
    g_md_debug_ud = userdata;
    md_plat_log_unlock();
}

static void md_format_wall_hms_ms(char out[16]) {
    uint64_t ns = md_now_unix_ns();
    uint64_t total_ms = ns / 1000000ULL;
    unsigned ms = (unsigned)(total_ms % 1000ULL);
    uint64_t sec_day = (total_ms / 1000ULL) % 86400ULL;
    unsigned hh = (unsigned)(sec_day / 3600ULL);
    unsigned mm = (unsigned)((sec_day % 3600ULL) / 60ULL);
    unsigned ss = (unsigned)(sec_day % 60ULL);
    snprintf(out, 16, "%02u:%02u:%02u.%03u", hh, mm, ss, ms);
}

void md_log_diag(int level, const char *component, const char *fmt, ...) {
    char msg[768];
    char line[896];
    char ts[16];
    const char *comp;
    const char *tag;
    md_debug_log_cb_t cb;
    void *ud;
    va_list ap;

    if (level > g_md_debug_level) {
        return;
    }
    if (!fmt) {
        return;
    }

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    msg[sizeof(msg) - 1] = '\0';

    md_format_wall_hms_ms(ts);
    comp = (component && component[0]) ? component : "mydeskd";
    if (level <= 0) {
        tag = "mydeskd";
    } else if (level == 1) {
        tag = "debug1:";
    } else if (level == 2) {
        tag = "debug2:";
    } else {
        tag = "debug3:";
    }

    if (level <= 0) {
        snprintf(line, sizeof(line), "[%s] [%s] [%s] %s", ts, tag, comp, msg);
    } else {
        snprintf(line, sizeof(line), "[%s] %s [%s] %s", ts, tag, comp, msg);
    }
    line[sizeof(line) - 1] = '\0';

    md_plat_log_lock();
    cb = g_md_debug_cb;
    ud = g_md_debug_ud;
    if (cb != NULL) {
        cb(level, line, ud);
    } else {
        fprintf(stderr, "%s\n", line);
        fflush(stderr);
    }
    md_plat_log_unlock();
}

void md_redact_secret_tag(const char *secret, char *out, size_t cap) {
    size_t len;
    size_t st = 0;
    uint8_t digest[32];
    if (!out || cap == 0) {
        return;
    }
    if (!secret) {
        snprintf(out, cap, "<none>");
        return;
    }
    len = strlen(secret);
    while (st < len && (secret[st] == ' ' || secret[st] == '\t' || secret[st] == '\r' || secret[st] == '\n')) {
        st++;
    }
    while (len > st && (secret[len - 1] == ' ' || secret[len - 1] == '\t' || secret[len - 1] == '\r' || secret[len - 1] == '\n')) {
        len--;
    }
    if (len == st) {
        snprintf(out, cap, "<none>");
        return;
    }
    md_sha256((const uint8_t *)(secret + st), len - st, digest);
    snprintf(out, cap, "<set:len=%lu,fp=%02x%02x%02x%02x>",
             (unsigned long)(len - st),
             (unsigned)digest[0], (unsigned)digest[1],
             (unsigned)digest[2], (unsigned)digest[3]);
}

void md_hex_prefix(const uint8_t *data, size_t len, size_t max_bytes, char *out, size_t cap) {
    static const char hx[] = "0123456789abcdef";
    size_t show;
    size_t pos = 0;
    size_t i;
    if (!out || cap == 0) {
        return;
    }
    out[0] = '\0';
    if (!data || len == 0) {
        snprintf(out, cap, "<empty>");
        return;
    }
    show = (len < max_bytes) ? len : max_bytes;
    for (i = 0; i < show && pos + 3 < cap; i++) {
        out[pos++] = hx[(data[i] >> 4) & 0x0FU];
        out[pos++] = hx[data[i] & 0x0FU];
    }
    if (len > show && pos + 4 < cap) {
        out[pos++] = '.';
        out[pos++] = '.';
        out[pos++] = '.';
    }
    out[pos] = '\0';
}

/* --------------------------------------------------------------------------
 * OS-agnostic socket wrappers & endpoint parser
 * -------------------------------------------------------------------------- */

md_sock_t md_tcp_dial(const char *host, uint16_t port, uint32_t timeout_ms) {
    return md_tcp_dial_ex(host, port, timeout_ms, NULL);
}

int md_sock_read_full(md_sock_t s, uint8_t *buf, size_t len) {
    return md_sock_read_full_ex(s, buf, len, NULL);
}

int md_sock_write_full(md_sock_t s, const uint8_t *buf, size_t len) {
    return md_sock_write_full_ex(s, buf, len, NULL);
}

int md_split_host_port(const char *endpoint, char *host_out, size_t host_cap, uint16_t *port_out) {
    if (!endpoint || !host_out || host_cap == 0 || !port_out) {
        return -1;
    }
    const char *p = endpoint;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    if (*p == '\0') {
        return -1;
    }

    const char *host_start = p;
    const char *host_end = NULL;
    const char *port_start = NULL;

    if (*p == '[') {
        host_start = p + 1;
        const char *rb = strchr(host_start, ']');
        if (!rb || rb[1] != ':') {
            return -1;
        }
        host_end = rb;
        port_start = rb + 2;
    } else {
        const char *colon = strrchr(p, ':');
        if (!colon) {
            return -1;
        }
        /* Reject unbracketed IPv6 with multiple colons */
        if (strchr(p, ':') != colon) {
            return -1;
        }
        host_end = colon;
        port_start = colon + 1;
    }

    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen + 1 > host_cap) {
        return -1;
    }
    if (port_start[0] == '\0') {
        return -1;
    }

    char *endp = NULL;
    unsigned long pval = strtoul(port_start, &endp, 10);
    while (endp && (*endp == ' ' || *endp == '\t' || *endp == '\r' || *endp == '\n')) {
        endp++;
    }
    if (!endp || *endp != '\0' || pval > 65535UL) {
        return -1;
    }

    memcpy(host_out, host_start, hlen);
    host_out[hlen] = '\0';
    *port_out = (uint16_t)pval;
    return 0;
}

/* --------------------------------------------------------------------------
 * Device ID helpers
 * -------------------------------------------------------------------------- */

int md_normalize_device_id(const char *in, char *out, size_t out_cap) {
    if (!in || !out || out_cap < 2) {
        return -1;
    }
    size_t len = strlen(in);
    size_t start = 0;
    size_t end = len;
    while (start < end && (in[start] == ' ' || in[start] == '\t' ||
                           in[start] == '\r' || in[start] == '\n')) {
        start++;
    }
    while (end > start && (in[end - 1] == ' ' || in[end - 1] == '\t' ||
                           in[end - 1] == '\r' || in[end - 1] == '\n')) {
        end--;
    }
    if (start == end) {
        return -1;
    }

    size_t w = 0;
    for (size_t i = start; i < end; i++) {
        unsigned char ch = (unsigned char)in[i];
        if (ch == '.' || ch == ':' || ch == '/' || ch == '@' || ch == '[' || ch == ']') {
            return -1;
        }
        if (ch == '-' || ch == '_' || ch == ' ') {
            continue;
        }
        if (ch >= 'A' && ch <= 'Z') {
            ch = (unsigned char)(ch - 'A' + 'a');
        }
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z'))) {
            return -1;
        }
        if (w + 1 >= out_cap) {
            return -1;
        }
        out[w++] = (char)ch;
    }

    if (w == 0) {
        return -1;
    }
    out[w] = '\0';
    return 0;
}

void md_format_pretty_device_id(const char *norm, char *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return;
    }
    out[0] = '\0';
    if (!norm) {
        return;
    }
    size_t len = strlen(norm);
    if (len == 9 && out_cap >= 12) {
        out[0] = norm[0];
        out[1] = norm[1];
        out[2] = norm[2];
        out[3] = '-';
        out[4] = norm[3];
        out[5] = norm[4];
        out[6] = norm[5];
        out[7] = '-';
        out[8] = norm[6];
        out[9] = norm[7];
        out[10] = norm[8];
        out[11] = '\0';
        return;
    }
    size_t copy = (len < out_cap - 1) ? len : (out_cap - 1);
    memcpy(out, norm, copy);
    out[copy] = '\0';
}

void md_derive_hardware_device_id(char *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return;
    }
    out[0] = '\0';

    char seed[256];
    memset(seed, 0, sizeof(seed));

    (void)md_plat_read_machine_id(seed, sizeof(seed));
    if (seed[0] == '\0') {
        if (md_get_hostname(seed, sizeof(seed)) != 0 || seed[0] == '\0') {
            snprintf(seed, sizeof(seed), "mydesk-host");
        }
    }

    /* Lowercase seed */
    for (size_t i = 0; seed[i] != '\0'; i++) {
        if (seed[i] >= 'A' && seed[i] <= 'Z') {
            seed[i] = (char)(seed[i] - 'A' + 'a');
        }
    }

    static const char prefix[] = "myterm-mydesk-device-id-v1:";
    size_t plen = sizeof(prefix) - 1;
    size_t slen = strlen(seed);
    uint8_t msg[512];
    if (plen + slen > sizeof(msg)) {
        slen = sizeof(msg) - plen;
    }
    memcpy(msg, prefix, plen);
    memcpy(msg + plen, seed, slen);

    uint8_t hash[32];
    md_sha256(msg, plen + slen, hash);

    uint64_t num = md_be64_read(hash);
    uint64_t nine = (num % 900000000ULL) + 100000000ULL;
    char digits[16];
    snprintf(digits, sizeof(digits), "%09llu", (unsigned long long)nine);
    md_format_pretty_device_id(digits, out, out_cap);
}

/* --------------------------------------------------------------------------
 * Platform-independent macOS input mapping & multi-click tracker helpers
 * -------------------------------------------------------------------------- */

int md_darwin_keysym_to_vk(uint32_t keysym, uint16_t *out_keycode, int *out_needs_shift)
{
    uint32_t c = keysym;
    uint16_t kc = 0;
    int needs_shift = 0;

    if (c >= 'A' && c <= 'Z') {
        c += 'a' - 'A';
        needs_shift = 1;
    } else {
        switch (c) {
        case '!': case '@': case '#': case '$': case '%': case '^': case '&':
        case '*': case '(': case ')': case '_': case '+': case '{': case '}':
        case '|': case ':': case '"': case '<': case '>': case '?': case '~':
            needs_shift = 1;
            break;
        default:
            break;
        }
    }

    switch (c) {
    case 'a': kc = 0; break;
    case 's': kc = 1; break;
    case 'd': kc = 2; break;
    case 'f': kc = 3; break;
    case 'h': kc = 4; break;
    case 'g': kc = 5; break;
    case 'z': kc = 6; break;
    case 'x': kc = 7; break;
    case 'c': kc = 8; break;
    case 'v': kc = 9; break;
    case 'b': kc = 11; break;
    case 'q': kc = 12; break;
    case 'w': kc = 13; break;
    case 'e': kc = 14; break;
    case 'r': kc = 15; break;
    case 'y': kc = 16; break;
    case 't': kc = 17; break;
    case '1': case '!': kc = 18; break;
    case '2': case '@': kc = 19; break;
    case '3': case '#': kc = 20; break;
    case '4': case '$': kc = 21; break;
    case '6': case '^': kc = 22; break;
    case '5': case '%': kc = 23; break;
    case '=': case '+': kc = 24; break;
    case '9': case '(': kc = 25; break;
    case '7': case '&': kc = 26; break;
    case '-': case '_': kc = 27; break;
    case '8': case '*': kc = 28; break;
    case '0': case ')': kc = 29; break;
    case ']': case '}': kc = 30; break;
    case 'o': kc = 31; break;
    case 'u': kc = 32; break;
    case '[': case '{': kc = 33; break;
    case 'i': kc = 34; break;
    case 'p': kc = 35; break;
    case 0xFF0D: kc = 36; break;  /* Return */
    case 'l': kc = 37; break;
    case 'j': kc = 38; break;
    case '\'': case '"': kc = 39; break;
    case 'k': kc = 40; break;
    case ';': case ':': kc = 41; break;
    case '\\': case '|': kc = 42; break;
    case ',': case '<': kc = 43; break;
    case '/': case '?': kc = 44; break;
    case 'n': kc = 45; break;
    case 'm': kc = 46; break;
    case '.': case '>': kc = 47; break;
    case 0xFF09: kc = 48; break;  /* Tab */
    case ' ': kc = 49; break;
    case '`': case '~': kc = 50; break;
    case 0xFF08: kc = 51; break;  /* BackSpace */
    case 0xFF1B: kc = 53; break;  /* Escape */
    case 0xFFEC: kc = 54; break;  /* Super_R */
    case 0xFFEB: kc = 55; break;  /* Super_L */
    case 0xFFE1: kc = 56; break;  /* Shift_L */
    case 0xFFE5: kc = 57; break;  /* Caps_Lock */
    case 0xFFE9: kc = 58; break;  /* Alt_L */
    case 0xFFE3: kc = 59; break;  /* Control_L */
    case 0xFFE2: kc = 60; break;  /* Shift_R */
    case 0xFFEA: kc = 61; break;  /* Alt_R */
    case 0xFFE4: kc = 62; break;  /* Control_R */
    case 0xFFBE: kc = 122; break; /* F1 */
    case 0xFFBF: kc = 120; break; /* F2 */
    case 0xFFC0: kc = 99; break;  /* F3 */
    case 0xFFC1: kc = 118; break; /* F4 */
    case 0xFFC2: kc = 96; break;  /* F5 */
    case 0xFFC3: kc = 97; break;  /* F6 */
    case 0xFFC4: kc = 98; break;  /* F7 */
    case 0xFFC5: kc = 100; break; /* F8 */
    case 0xFFC6: kc = 101; break; /* F9 */
    case 0xFFC7: kc = 109; break; /* F10 */
    case 0xFFC8: kc = 103; break; /* F11 */
    case 0xFFC9: kc = 111; break; /* F12 */
    case 0xFF50: kc = 115; break; /* Home */
    case 0xFF55: kc = 116; break; /* PageUp */
    case 0xFFFF: kc = 117; break; /* Delete */
    case 0xFF57: kc = 119; break; /* End */
    case 0xFF56: kc = 121; break; /* PageDown */
    case 0xFF51: kc = 123; break; /* Left */
    case 0xFF53: kc = 124; break; /* Right */
    case 0xFF54: kc = 125; break; /* Down */
    case 0xFF52: kc = 126; break; /* Up */
    default:
        return -1;
    }

    if (out_keycode) {
        *out_keycode = kc;
    }
    if (out_needs_shift) {
        *out_needs_shift = needs_shift;
    }
    return 0;
}

int64_t md_darwin_click_tracker_next(md_darwin_click_tracker_t *tr,
                                     int button, int x, int y, uint64_t now_ms)
{
    int dx, dy;
    if (!tr) {
        return 1;
    }
    dx = x - tr->last_x;
    dy = y - tr->last_y;
    if (dx < 0) dx = -dx;
    if (dy < 0) dy = -dy;

    if (tr->click_state >= 1 &&
        tr->last_button == button &&
        now_ms >= tr->last_ms &&
        (now_ms - tr->last_ms) <= 450ULL &&
        dx <= 4 && dy <= 4) {
        tr->click_state++;
        if (tr->click_state > 3) {
            tr->click_state = 1;
        }
    } else {
        tr->click_state = 1;
    }

    tr->last_ms = now_ms;
    tr->last_button = button;
    tr->last_x = x;
    tr->last_y = y;
    return tr->click_state;
}
