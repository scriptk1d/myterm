/*
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 *
 * Copyright (c) 2026 scriptk1d
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#ifndef MYDESK_PLAT_H
#define MYDESK_PLAT_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <pthread.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------------
 * Alignment-safe endian helpers (byte-shift only; safe on armv7/mipsel/riscv64)
 * -------------------------------------------------------------------------- */

static inline uint16_t md_be16_read(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) |
                      ((uint16_t)p[1]));
}

static inline uint32_t md_be32_read(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static inline uint64_t md_be64_read(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           ((uint64_t)p[7]);
}

static inline void md_be16_write(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFU);
    p[1] = (uint8_t)(v & 0xFFU);
}

static inline void md_be32_write(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static inline void md_be64_write(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)((v >> 56) & 0xFFU);
    p[1] = (uint8_t)((v >> 48) & 0xFFU);
    p[2] = (uint8_t)((v >> 40) & 0xFFU);
    p[3] = (uint8_t)((v >> 32) & 0xFFU);
    p[4] = (uint8_t)((v >> 24) & 0xFFU);
    p[5] = (uint8_t)((v >> 16) & 0xFFU);
    p[6] = (uint8_t)((v >> 8) & 0xFFU);
    p[7] = (uint8_t)(v & 0xFFU);
}

static inline uint32_t md_le32_read(const uint8_t *p) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t md_le64_read(const uint8_t *p) {
    return ((uint64_t)p[0])       |
           ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static inline void md_le32_write(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline void md_le64_write(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
    p[4] = (uint8_t)((v >> 32) & 0xFFU);
    p[5] = (uint8_t)((v >> 40) & 0xFFU);
    p[6] = (uint8_t)((v >> 48) & 0xFFU);
    p[7] = (uint8_t)((v >> 56) & 0xFFU);
}

/* --------------------------------------------------------------------------
 * Platform and architecture strings
 * -------------------------------------------------------------------------- */

const char *md_host_os_name(void);
const char *md_host_arch_name(void);
int md_get_hostname(char *buf, size_t cap);

/* --------------------------------------------------------------------------
 * Lifecycle, time, and CSPRNG
 * -------------------------------------------------------------------------- */

int md_net_init(void);
void md_net_cleanup(void);
uint64_t md_now_unix_ns(void);
uint64_t md_now_mono_ms(void);
int md_gmtime_utc(time_t sec, struct tm *out);
void md_sleep_ms(uint32_t ms);
int md_rand_bytes(uint8_t *buf, size_t len);

/* --------------------------------------------------------------------------
 * Threads, mutexes, and condition variables
 * -------------------------------------------------------------------------- */

typedef void *(*md_thread_fn)(void *arg);

#ifdef _WIN32
typedef CRITICAL_SECTION md_mutex_t;
typedef CONDITION_VARIABLE md_cond_t;
typedef HANDLE md_thread_t;
#else
typedef pthread_mutex_t md_mutex_t;
typedef pthread_cond_t md_cond_t;
typedef pthread_t md_thread_t;
#endif

void md_mutex_init(md_mutex_t *m);
void md_mutex_destroy(md_mutex_t *m);
void md_mutex_lock(md_mutex_t *m);
void md_mutex_unlock(md_mutex_t *m);

void md_cond_init(md_cond_t *c);
void md_cond_destroy(md_cond_t *c);
void md_cond_signal(md_cond_t *c);
void md_cond_broadcast(md_cond_t *c);
void md_cond_wait(md_cond_t *c, md_mutex_t *m);
/* Returns 0 on wake/signal, -1 on timeout or error. */
int md_cond_timedwait_ms(md_cond_t *c, md_mutex_t *m, uint32_t timeout_ms);

int md_thread_create(md_thread_t *t, md_thread_fn fn, void *arg);
int md_thread_create_detached(md_thread_fn fn, void *arg);
void md_thread_join(md_thread_t t);

/* --------------------------------------------------------------------------
 * Structured Socket Error Classification
 * -------------------------------------------------------------------------- */

typedef enum md_sock_err {
    MD_SOCK_OK = 0,
    MD_SOCK_ERR_INVALID_ARG = 1,
    MD_SOCK_ERR_DNS = 2,
    MD_SOCK_ERR_REFUSED = 3,
    MD_SOCK_ERR_UNREACHABLE = 4,
    MD_SOCK_ERR_TIMEOUT = 5,
    MD_SOCK_ERR_RESET = 6,
    MD_SOCK_ERR_EOF = 7,
    MD_SOCK_ERR_IO = 8
} md_sock_err_t;

const char *md_sock_err_name(md_sock_err_t err);

/* --------------------------------------------------------------------------
 * OpenSSH-Style Verbose Diagnostic Logger (-v / -vv / -vvv)
 * -------------------------------------------------------------------------- */

typedef void (*md_debug_log_cb_t)(int level, const char *line, void *userdata);

/* Verbosity levels:
 *   0 = standard operational notices/errors only
 *   1 = debug1 (-v): state transitions, wire greetings, status codes, capability negotiation
 *   2 = debug2 (-vv): nonces/SIDs, candidate bundles, VFS/PTY/control RPCs
 *   3 = debug3 (-vvv): keepalive heartbeats, STUN packets, AEAD sequence frames
 */
void md_set_debug_level(int level);
int md_get_debug_level(void);
void md_init_debug_from_env(void);
void md_set_debug_callback(md_debug_log_cb_t cb, void *userdata);

void md_log_diag(int level, const char *component, const char *fmt, ...);

/* Formats a secret into a safe fingerprint tag ("<none>" or "<set:len=N,fp=XXXXXXXX>")
 * so debug logs never leak plaintext passwords or relay tokens. */
void md_redact_secret_tag(const char *secret, char *out, size_t cap);

/* Formats the first max_bytes of data as lowercase hex (plus "..." if truncated). */
void md_hex_prefix(const uint8_t *data, size_t len, size_t max_bytes, char *out, size_t cap);

/* --------------------------------------------------------------------------
 * Sockets
 * -------------------------------------------------------------------------- */

#ifdef _WIN32
typedef SOCKET md_sock_t;
#define MD_INVALID_SOCK INVALID_SOCKET
#else
typedef int md_sock_t;
#define MD_INVALID_SOCK (-1)
#endif

md_sock_t md_tcp_listen(const char *bind_host, uint16_t port, uint16_t *out_bound_port);
md_sock_t md_tcp_accept(md_sock_t ln_sock, char *peer_addr_buf, size_t peer_cap);
md_sock_t md_tcp_dial(const char *host, uint16_t port, uint32_t timeout_ms);
md_sock_t md_tcp_dial_ex(const char *host, uint16_t port, uint32_t timeout_ms, md_sock_err_t *out_err);
md_sock_t md_udp_bind(const char *bind_host, uint16_t port, int enable_broadcast, uint16_t *out_bound_port);
/* Returns bytes > 0, 0 on timeout, -1 on error or closed socket. */
int md_udp_recvfrom(md_sock_t s, uint8_t *buf, size_t cap, char *sender_ip_port, size_t addr_cap, uint32_t timeout_ms);
int md_udp_sendto_str(md_sock_t s, const uint8_t *buf, size_t len, const char *dest_ip_port);
int md_sock_set_timeout(md_sock_t s, uint32_t rw_timeout_ms);
int md_last_sock_err_timeout_or_intr(void);
/* Returns 0 when exactly len bytes are read/written, -1 on EOF or error. */
int md_sock_read_full(md_sock_t s, uint8_t *buf, size_t len);
int md_sock_read_full_ex(md_sock_t s, uint8_t *buf, size_t len, md_sock_err_t *out_err);
int md_sock_write_full(md_sock_t s, const uint8_t *buf, size_t len);
int md_sock_write_full_ex(md_sock_t s, const uint8_t *buf, size_t len, md_sock_err_t *out_err);
/* Returns > 0 bytes read, <= 0 on EOF or error. */
int md_sock_read_some(md_sock_t s, uint8_t *buf, size_t cap);
void md_sock_get_peer_addr(md_sock_t s, char *buf, size_t cap);
void md_sock_shutdown(md_sock_t s);
void md_sock_close(md_sock_t s);
int md_split_host_port(const char *endpoint, char *host_out, size_t host_cap, uint16_t *port_out);

/* --------------------------------------------------------------------------
 * Device ID helpers (matches Go pkg/mydesk/device_id.go and crypto.go)
 * -------------------------------------------------------------------------- */

int md_normalize_device_id(const char *in, char *out, size_t out_cap);
void md_format_pretty_device_id(const char *norm, char *out, size_t out_cap);
void md_derive_hardware_device_id(char *out, size_t out_cap);

/* --------------------------------------------------------------------------
 * Platform-independent macOS input mapping & multi-click tracker helpers
 * -------------------------------------------------------------------------- */

typedef struct md_darwin_click_tracker {
    uint64_t last_ms;
    int      last_button;
    int      last_x;
    int      last_y;
    int64_t  click_state;
} md_darwin_click_tracker_t;

/*
 * Translates an X11 keysym to a macOS virtual keycode (CGKeyCode).
 * Sets *out_needs_shift to 1 for uppercase ASCII letters and shifted US ANSI
 * symbols, 0 otherwise. Returns 0 on match, -1 if unmapped.
 */
int md_darwin_keysym_to_vk(uint32_t keysym, uint16_t *out_keycode, int *out_needs_shift);

/*
 * Advances click state for consecutive presses of the same mouse button within
 * 450ms and |dx| <= 4, |dy| <= 4 (1 -> 2 -> 3 -> 1). Returns the new click state.
 */
int64_t md_darwin_click_tracker_next(md_darwin_click_tracker_t *tr,
                                     int button, int x, int y, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* MYDESK_PLAT_H */
