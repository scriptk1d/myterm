/*
 * MIT AND LicenseRef-MITNC-1.0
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

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#include "mydesk_plat.h"
#include "mydesk_crypto.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <bcrypt.h>
#include <mstcpip.h>
#include <process.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
#endif

/* --------------------------------------------------------------------------
 * Platform and architecture strings
 * -------------------------------------------------------------------------- */

const char *md_host_os_name(void) {
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__) && defined(__MACH__)
    return "darwin";
#elif defined(__linux__)
    return "linux";
#else
    return "posix";
#endif
}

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

int md_get_hostname(char *buf, size_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    buf[0] = '\0';
    if (gethostname(buf, cap) != 0) {
        return -1;
    }
    buf[cap - 1] = '\0';
    return 0;
}

/* --------------------------------------------------------------------------
 * Lifecycle, time, and CSPRNG
 * -------------------------------------------------------------------------- */

int md_net_init(void) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return -1;
    }
    return 0;
#else
    signal(SIGPIPE, SIG_IGN);
    return 0;
#endif
}

void md_net_cleanup(void) {
#ifdef _WIN32
    WSACleanup();
#endif
}

uint64_t md_now_unix_ns(void) {
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    /* Offset between 1601-01-01 and 1970-01-01 in 100ns intervals */
    const uint64_t epoch_diff = 116444736000000000ULL;
    if (ticks < epoch_diff) {
        return 0;
    }
    return (ticks - epoch_diff) * 100ULL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

uint64_t md_now_mono_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

void md_sleep_ms(uint32_t ms) {
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
#endif
}

int md_rand_bytes(uint8_t *buf, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (!buf) {
        return -1;
    }
#ifdef _WIN32
    NTSTATUS st = BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (st == 0) ? 0 : -1;
#else
    size_t done = 0;
#if defined(__linux__)
    while (done < len) {
        ssize_t n = getrandom(buf + done, len - done, 0);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == -1 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    if (done == len) {
        return 0;
    }
#endif
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    while (done < len) {
        ssize_t n = read(fd, buf + done, len - done);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == -1 && errno == EINTR) {
            continue;
        } else {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
#endif
}

/* --------------------------------------------------------------------------
 * Threads, mutexes, and condition variables
 * -------------------------------------------------------------------------- */

void md_mutex_init(md_mutex_t *m) {
#ifdef _WIN32
    InitializeCriticalSection(m);
#else
    pthread_mutex_init(m, NULL);
#endif
}

void md_mutex_destroy(md_mutex_t *m) {
#ifdef _WIN32
    DeleteCriticalSection(m);
#else
    pthread_mutex_destroy(m);
#endif
}

void md_mutex_lock(md_mutex_t *m) {
#ifdef _WIN32
    EnterCriticalSection(m);
#else
    pthread_mutex_lock(m);
#endif
}

void md_mutex_unlock(md_mutex_t *m) {
#ifdef _WIN32
    LeaveCriticalSection(m);
#else
    pthread_mutex_unlock(m);
#endif
}

void md_cond_init(md_cond_t *c) {
#ifdef _WIN32
    InitializeConditionVariable(c);
#else
    pthread_cond_init(c, NULL);
#endif
}

void md_cond_destroy(md_cond_t *c) {
#ifdef _WIN32
    (void)c;
#else
    pthread_cond_destroy(c);
#endif
}

void md_cond_signal(md_cond_t *c) {
#ifdef _WIN32
    WakeConditionVariable(c);
#else
    pthread_cond_signal(c);
#endif
}

void md_cond_broadcast(md_cond_t *c) {
#ifdef _WIN32
    WakeAllConditionVariable(c);
#else
    pthread_cond_broadcast(c);
#endif
}

void md_cond_wait(md_cond_t *c, md_mutex_t *m) {
#ifdef _WIN32
    (void)SleepConditionVariableCS(c, m, INFINITE);
#else
    (void)pthread_cond_wait(c, m);
#endif
}

int md_cond_timedwait_ms(md_cond_t *c, md_mutex_t *m, uint32_t timeout_ms) {
#ifdef _WIN32
    if (SleepConditionVariableCS(c, m, (DWORD)timeout_ms)) {
        return 0;
    }
    return -1;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return -1;
    }
    ts.tv_sec += (time_t)(timeout_ms / 1000U);
    ts.tv_nsec += (long)((timeout_ms % 1000U) * 1000000UL);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    int rc = pthread_cond_timedwait(c, m, &ts);
    return (rc == 0) ? 0 : -1;
#endif
}

#ifdef _WIN32
typedef struct md_win_thread_ctx {
    md_thread_fn fn;
    void *arg;
} md_win_thread_ctx_t;

static unsigned __stdcall md_win_thread_entry(void *p) {
    md_win_thread_ctx_t *ctx = (md_win_thread_ctx_t *)p;
    md_thread_fn fn = ctx->fn;
    void *arg = ctx->arg;
    free(ctx);
    (void)fn(arg);
    return 0;
}
#endif

int md_thread_create(md_thread_t *t, md_thread_fn fn, void *arg) {
    if (!t || !fn) {
        return -1;
    }
#ifdef _WIN32
    md_win_thread_ctx_t *ctx = (md_win_thread_ctx_t *)malloc(sizeof(*ctx));
    if (!ctx) {
        return -1;
    }
    ctx->fn = fn;
    ctx->arg = arg;
    uintptr_t h = _beginthreadex(NULL, 0, md_win_thread_entry, ctx, 0, NULL);
    if (h == 0) {
        free(ctx);
        return -1;
    }
    *t = (HANDLE)h;
    return 0;
#else
    return (pthread_create(t, NULL, fn, arg) == 0) ? 0 : -1;
#endif
}

int md_thread_create_detached(md_thread_fn fn, void *arg) {
    if (!fn) {
        return -1;
    }
#ifdef _WIN32
    md_thread_t t = NULL;
    if (md_thread_create(&t, fn, arg) != 0) {
        return -1;
    }
    CloseHandle(t);
    return 0;
#else
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&t, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return (rc == 0) ? 0 : -1;
#endif
}

void md_thread_join(md_thread_t t) {
#ifdef _WIN32
    if (t) {
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
#else
    pthread_join(t, NULL);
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

static md_sock_err_t md_classify_os_sock_err(int code) {
#ifdef _WIN32
    switch (code) {
        case 0:
            return MD_SOCK_OK;
        case WSAECONNREFUSED:
            return MD_SOCK_ERR_REFUSED;
        case WSAETIMEDOUT:
        case WSAEWOULDBLOCK:
            return MD_SOCK_ERR_TIMEOUT;
        case WSAENETUNREACH:
        case WSAEHOSTUNREACH:
        case WSAENETDOWN:
        case WSAEHOSTDOWN:
        case WSAEADDRNOTAVAIL:
            return MD_SOCK_ERR_UNREACHABLE;
        case WSAECONNRESET:
        case WSAECONNABORTED:
        case WSAESHUTDOWN:
            return MD_SOCK_ERR_RESET;
        default:
            return MD_SOCK_ERR_IO;
    }
#else
    switch (code) {
        case 0:
            return MD_SOCK_OK;
        case ECONNREFUSED:
            return MD_SOCK_ERR_REFUSED;
        case ETIMEDOUT:
        case EAGAIN:
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
        case EWOULDBLOCK:
#endif
            return MD_SOCK_ERR_TIMEOUT;
        case ENETUNREACH:
        case EHOSTUNREACH:
#ifdef ENETDOWN
        case ENETDOWN:
#endif
#ifdef EHOSTDOWN
        case EHOSTDOWN:
#endif
        case EADDRNOTAVAIL:
            return MD_SOCK_ERR_UNREACHABLE;
        case ECONNRESET:
        case ECONNABORTED:
        case EPIPE:
            return MD_SOCK_ERR_RESET;
        default:
            return MD_SOCK_ERR_IO;
    }
#endif
}

static md_sock_err_t md_capture_last_os_sock_err(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
#else
    int e = errno;
#endif
    md_sock_err_t c = md_classify_os_sock_err(e);
    return (c == MD_SOCK_OK) ? MD_SOCK_ERR_IO : c;
}

static volatile int g_md_debug_level = 0;
static md_debug_log_cb_t g_md_debug_cb = NULL;
static void *g_md_debug_ud = NULL;
#ifdef _WIN32
static INIT_ONCE g_md_log_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_md_log_mu;
static BOOL CALLBACK md_init_log_mu_win(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_md_log_mu);
    return TRUE;
}
static void md_log_lock(void) {
    InitOnceExecuteOnce(&g_md_log_once, md_init_log_mu_win, NULL, NULL);
    EnterCriticalSection(&g_md_log_mu);
}
static void md_log_unlock(void) {
    LeaveCriticalSection(&g_md_log_mu);
}
#else
static pthread_mutex_t g_md_log_mu = PTHREAD_MUTEX_INITIALIZER;
static void md_log_lock(void) { pthread_mutex_lock(&g_md_log_mu); }
static void md_log_unlock(void) { pthread_mutex_unlock(&g_md_log_mu); }
#endif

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
    md_log_lock();
    g_md_debug_cb = cb;
    g_md_debug_ud = userdata;
    md_log_unlock();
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

    md_log_lock();
    cb = g_md_debug_cb;
    ud = g_md_debug_ud;
    if (cb != NULL) {
        cb(level, line, ud);
    } else {
        fprintf(stderr, "%s\n", line);
        fflush(stderr);
    }
    md_log_unlock();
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
 * Sockets
 * -------------------------------------------------------------------------- */

#define MD_TCP_SOCK_BUF_BYTES (512 * 1024)
#define MD_UDP_SOCK_BUF_BYTES (4 * 1024 * 1024)

static void md_sock_tune_buffers(md_sock_t s, int rcv_bytes, int snd_bytes) {
#ifdef _WIN32
    if (rcv_bytes > 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv_bytes, (int)sizeof(rcv_bytes));
    }
    if (snd_bytes > 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&snd_bytes, (int)sizeof(snd_bytes));
    }
#else
    if (rcv_bytes > 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcv_bytes, (socklen_t)sizeof(rcv_bytes));
    }
    if (snd_bytes > 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, &snd_bytes, (socklen_t)sizeof(snd_bytes));
    }
#endif
}

static void md_sock_tune_tcp(md_sock_t s) {
    int one = 1;
#ifdef _WIN32
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, (int)sizeof(one));
    (void)setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char *)&one, (int)sizeof(one));
#ifdef SIO_KEEPALIVE_VALS
    {
        struct tcp_keepalive ka;
        DWORD bytes_returned = 0;
        ka.onoff = 1;
        ka.keepalivetime = 5000UL;
        ka.keepaliveinterval = 2000UL;
        (void)WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, (DWORD)sizeof(ka),
                       NULL, 0, &bytes_returned, NULL, NULL);
    }
#endif
#else
    (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
    (void)setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, &one, (socklen_t)sizeof(one));
    {
        int idle = 5;
        int intvl = 2;
        int cnt = 3;
        (void)idle;
        (void)intvl;
        (void)cnt;
#if defined(__linux__)
#ifdef TCP_KEEPIDLE
        (void)setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, &idle, (socklen_t)sizeof(idle));
#endif
#ifdef TCP_KEEPINTVL
        (void)setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, (socklen_t)sizeof(intvl));
#endif
#ifdef TCP_KEEPCNT
        (void)setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &cnt, (socklen_t)sizeof(cnt));
#endif
#ifdef TCP_QUICKACK
        (void)setsockopt(s, IPPROTO_TCP, TCP_QUICKACK, &one, (socklen_t)sizeof(one));
#endif
#elif defined(__APPLE__) && defined(__MACH__)
#ifdef TCP_KEEPALIVE
        (void)setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, &idle, (socklen_t)sizeof(idle));
#endif
#ifdef TCP_KEEPINTVL
        (void)setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, (socklen_t)sizeof(intvl));
#endif
#ifdef TCP_KEEPCNT
        (void)setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, &cnt, (socklen_t)sizeof(cnt));
#endif
#endif
    }
#endif
    md_sock_tune_buffers(s, MD_TCP_SOCK_BUF_BYTES, MD_TCP_SOCK_BUF_BYTES);
}

static void md_format_sockaddr(const struct sockaddr *sa, char *buf, size_t cap) {
    if (!buf || cap == 0) {
        return;
    }
    buf[0] = '\0';
    if (!sa) {
        return;
    }
    char ip[INET6_ADDRSTRLEN];
    ip[0] = '\0';
    uint16_t port = 0;

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        inet_ntop(AF_INET, &sin->sin_addr, ip, (socklen_t)sizeof(ip));
        port = ntohs(sin->sin_port);
        snprintf(buf, cap, "%s:%u", ip, (unsigned)port);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, &sin6->sin6_addr, ip, (socklen_t)sizeof(ip));
        port = ntohs(sin6->sin6_port);
        snprintf(buf, cap, "[%s]:%u", ip, (unsigned)port);
    }
}

static int md_set_nonblocking(md_sock_t s, int nonblock) {
#ifdef _WIN32
    u_long mode = nonblock ? 1UL : 0UL;
    return (ioctlsocket(s, FIONBIO, &mode) == 0) ? 0 : -1;
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    if (nonblock) {
        flags |= O_NONBLOCK;
    } else {
        flags &= ~O_NONBLOCK;
    }
    return (fcntl(s, F_SETFL, flags) == 0) ? 0 : -1;
#endif
}

static int md_last_sock_err_interrupted(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return (e == WSAEINTR);
#else
    return (errno == EINTR);
#endif
}

static int md_last_sock_err_inprogress(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS);
#else
    return (errno == EINPROGRESS || errno == EAGAIN || errno == EWOULDBLOCK);
#endif
}

int md_last_sock_err_timeout_or_intr(void) {
#ifdef _WIN32
    int e = WSAGetLastError();
    return (e == WSAETIMEDOUT || e == WSAEWOULDBLOCK || e == WSAEINTR);
#else
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
#endif
}

md_sock_t md_tcp_listen(const char *bind_host, uint16_t port, uint16_t *out_bound_port) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    const char *host = (bind_host && bind_host[0] != '\0') ? bind_host : "0.0.0.0";
    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        return MD_INVALID_SOCK;
    }

    md_sock_t s = MD_INVALID_SOCK;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == MD_INVALID_SOCK) {
            continue;
        }
        int one = 1;
#ifdef _WIN32
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#else
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
#endif
        if (bind(s, p->ai_addr, (int)p->ai_addrlen) == 0 && listen(s, 128) == 0) {
            if (out_bound_port) {
                struct sockaddr_storage ss;
                socklen_t slen = (socklen_t)sizeof(ss);
                if (getsockname(s, (struct sockaddr *)&ss, &slen) == 0) {
                    if (ss.ss_family == AF_INET) {
                        *out_bound_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
                    } else if (ss.ss_family == AF_INET6) {
                        *out_bound_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
                    }
                }
            }
            break;
        }
        md_sock_close(s);
        s = MD_INVALID_SOCK;
    }

    freeaddrinfo(res);
    return s;
}

md_sock_t md_tcp_accept(md_sock_t ln_sock, char *peer_addr_buf, size_t peer_cap) {
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
    md_sock_t cs;

    for (;;) {
        slen = (socklen_t)sizeof(ss);
        cs = accept(ln_sock, (struct sockaddr *)&ss, &slen);
        if (cs == MD_INVALID_SOCK) {
            if (md_last_sock_err_interrupted()) {
                continue;
            }
            return MD_INVALID_SOCK;
        }
        break;
    }

    md_sock_tune_tcp(cs);
    if (peer_addr_buf && peer_cap > 0) {
        md_format_sockaddr((const struct sockaddr *)&ss, peer_addr_buf, peer_cap);
    }
    return cs;
}

md_sock_t md_tcp_dial_ex(const char *host, uint16_t port, uint32_t timeout_ms, md_sock_err_t *out_err) {
    md_sock_err_t last_err = MD_SOCK_ERR_IO;
    if (out_err) {
        *out_err = MD_SOCK_OK;
    }
    if (!host || host[0] == '\0' || port == 0U) {
        if (out_err) {
            *out_err = MD_SOCK_ERR_INVALID_ARG;
        }
        return MD_INVALID_SOCK;
    }
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    int gai_rc = getaddrinfo(host, port_str, &hints, &res);
    if (gai_rc != 0) {
        if (out_err) {
            *out_err = MD_SOCK_ERR_DNS;
        }
        md_log_diag(2, "net", "TCP DNS lookup failed for %s:%u (gai_rc=%d)", host, (unsigned)port, gai_rc);
        return MD_INVALID_SOCK;
    }

    md_sock_t s = MD_INVALID_SOCK;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        char cand_ep[128];
        md_format_sockaddr(p->ai_addr, cand_ep, sizeof(cand_ep));
        s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == MD_INVALID_SOCK) {
            last_err = md_capture_last_os_sock_err();
            continue;
        }
        if (timeout_ms == 0) {
            if (connect(s, p->ai_addr, (int)p->ai_addrlen) == 0) {
                md_sock_tune_tcp(s);
                last_err = MD_SOCK_OK;
                break;
            }
            last_err = md_capture_last_os_sock_err();
            md_sock_close(s);
            s = MD_INVALID_SOCK;
            continue;
        }

        if (md_set_nonblocking(s, 1) != 0) {
            last_err = md_capture_last_os_sock_err();
            md_sock_close(s);
            s = MD_INVALID_SOCK;
            continue;
        }

        int rc = connect(s, p->ai_addr, (int)p->ai_addrlen);
        if (rc == 0) {
            md_set_nonblocking(s, 0);
            md_sock_tune_tcp(s);
            last_err = MD_SOCK_OK;
            break;
        }
        if (!md_last_sock_err_inprogress()) {
            last_err = md_capture_last_os_sock_err();
            md_log_diag(2, "net", "TCP connect(%s) failed immediately: %s", cand_ep, md_sock_err_name(last_err));
            md_sock_close(s);
            s = MD_INVALID_SOCK;
            continue;
        }

#ifdef _WIN32
        fd_set wfds, efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(s, &wfds);
        FD_SET(s, &efds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000U);
        tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
        int sel = select(0, NULL, &wfds, &efds, &tv);
        if (sel == 0) {
            last_err = MD_SOCK_ERR_TIMEOUT;
        } else if (sel > 0) {
            int so_err = 0;
            socklen_t err_len = (socklen_t)sizeof(so_err);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &err_len) == 0) {
                if (so_err == 0 && FD_ISSET(s, &wfds) && !FD_ISSET(s, &efds)) {
                    md_set_nonblocking(s, 0);
                    md_sock_tune_tcp(s);
                    last_err = MD_SOCK_OK;
                    break;
                }
                last_err = (so_err != 0) ? md_classify_os_sock_err(so_err) : MD_SOCK_ERR_IO;
            } else {
                last_err = md_capture_last_os_sock_err();
            }
        } else {
            last_err = md_capture_last_os_sock_err();
        }
#else
        struct pollfd pfd;
        pfd.fd = s;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int sel = poll(&pfd, 1, (int)timeout_ms);
        if (sel == 0) {
            last_err = MD_SOCK_ERR_TIMEOUT;
        } else if (sel > 0) {
            int so_err = 0;
            socklen_t err_len = (socklen_t)sizeof(so_err);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &err_len) == 0) {
                if (so_err == 0) {
                    md_set_nonblocking(s, 0);
                    md_sock_tune_tcp(s);
                    last_err = MD_SOCK_OK;
                    break;
                }
                last_err = md_classify_os_sock_err(so_err);
            } else {
                last_err = md_capture_last_os_sock_err();
            }
        } else {
            last_err = md_capture_last_os_sock_err();
        }
#endif
        md_log_diag(2, "net", "TCP dial candidate %s failed: %s (timeout=%ums)",
                    cand_ep, md_sock_err_name(last_err), (unsigned)timeout_ms);
        md_sock_close(s);
        s = MD_INVALID_SOCK;
    }

    freeaddrinfo(res);
    if (s == MD_INVALID_SOCK && out_err) {
        *out_err = (last_err == MD_SOCK_OK) ? MD_SOCK_ERR_IO : last_err;
    }
    return s;
}

md_sock_t md_tcp_dial(const char *host, uint16_t port, uint32_t timeout_ms) {
    return md_tcp_dial_ex(host, port, timeout_ms, NULL);
}

md_sock_t md_udp_bind(const char *bind_host, uint16_t port, int enable_broadcast, uint16_t *out_bound_port) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_PASSIVE;
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    const char *host = (bind_host && bind_host[0] != '\0') ? bind_host : "0.0.0.0";
    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        return MD_INVALID_SOCK;
    }

    md_sock_t s = MD_INVALID_SOCK;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
        s = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (s == MD_INVALID_SOCK) {
            continue;
        }
        int one = 1;
#ifdef _WIN32
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        if (enable_broadcast) {
            setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char *)&one, sizeof(one));
        }
#else
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
        if (enable_broadcast) {
            setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, (socklen_t)sizeof(one));
        }
#endif
        md_sock_tune_buffers(s, MD_UDP_SOCK_BUF_BYTES, MD_UDP_SOCK_BUF_BYTES);
        if (bind(s, p->ai_addr, (int)p->ai_addrlen) == 0) {
            if (out_bound_port) {
                struct sockaddr_storage ss;
                socklen_t slen = (socklen_t)sizeof(ss);
                if (getsockname(s, (struct sockaddr *)&ss, &slen) == 0) {
                    if (ss.ss_family == AF_INET) {
                        *out_bound_port = ntohs(((struct sockaddr_in *)&ss)->sin_port);
                    } else if (ss.ss_family == AF_INET6) {
                        *out_bound_port = ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
                    }
                }
            }
            break;
        }
        md_sock_close(s);
        s = MD_INVALID_SOCK;
    }

    freeaddrinfo(res);
    return s;
}

int md_udp_recvfrom(md_sock_t s, uint8_t *buf, size_t cap, char *sender_ip_port, size_t addr_cap, uint32_t timeout_ms) {
    if (s == MD_INVALID_SOCK || !buf || cap == 0) {
        return -1;
    }
    if (timeout_ms > 0) {
#ifdef _WIN32
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000U);
        tv.tv_usec = (long)((timeout_ms % 1000U) * 1000U);
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel == 0) {
            return 0;
        }
        if (sel < 0) {
            return -1;
        }
#else
        struct pollfd pfd;
        pfd.fd = s;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int sel = poll(&pfd, 1, (int)timeout_ms);
        if (sel == 0) {
            return 0;
        }
        if (sel < 0) {
            if (errno == EINTR) {
                return 0;
            }
            return -1;
        }
#endif
    }

    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
#ifdef _WIN32
    int n = recvfrom(s, (char *)buf, (int)cap, 0, (struct sockaddr *)&ss, &slen);
    if (n == SOCKET_ERROR) {
        return -1;
    }
#else
    ssize_t n = recvfrom(s, buf, cap, 0, (struct sockaddr *)&ss, &slen);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -1;
    }
#endif
    if (sender_ip_port && addr_cap > 0) {
        md_format_sockaddr((const struct sockaddr *)&ss, sender_ip_port, addr_cap);
    }
    return (int)n;
}

int md_udp_sendto_str(md_sock_t s, const uint8_t *buf, size_t len, const char *dest_ip_port) {
    if (s == MD_INVALID_SOCK || !buf || !dest_ip_port) {
        return -1;
    }
    char host[256];
    uint16_t port = 0;
    if (md_split_host_port(dest_ip_port, host, sizeof(host), &port) != 0) {
        return -1;
    }

    struct addrinfo hints;
    struct addrinfo *res = NULL;
    char port_str[16];
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    if (getaddrinfo(host, port_str, &hints, &res) != 0) {
        return -1;
    }

    int rc = -1;
    for (struct addrinfo *p = res; p != NULL; p = p->ai_next) {
#ifdef _WIN32
        int n = sendto(s, (const char *)buf, (int)len, 0, p->ai_addr, (int)p->ai_addrlen);
        if (n >= 0 && (size_t)n == len) {
            rc = 0;
            break;
        }
#else
        ssize_t n = sendto(s, buf, len, 0, p->ai_addr, p->ai_addrlen);
        if (n >= 0 && (size_t)n == len) {
            rc = 0;
            break;
        }
#endif
    }

    freeaddrinfo(res);
    return rc;
}

int md_sock_set_timeout(md_sock_t s, uint32_t rw_timeout_ms) {
    if (s == MD_INVALID_SOCK) {
        return -1;
    }
#ifdef _WIN32
    DWORD tv = (DWORD)rw_timeout_ms;
    int r1 = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    int r2 = setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    return (r1 == 0 && r2 == 0) ? 0 : -1;
#else
    struct timeval tv;
    tv.tv_sec = (time_t)(rw_timeout_ms / 1000U);
    tv.tv_usec = (suseconds_t)((rw_timeout_ms % 1000U) * 1000U);
    int r1 = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    int r2 = setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
    return (r1 == 0 && r2 == 0) ? 0 : -1;
#endif
}

int md_sock_read_full_ex(md_sock_t s, uint8_t *buf, size_t len, md_sock_err_t *out_err) {
    if (out_err) {
        *out_err = MD_SOCK_OK;
    }
    if (len == 0) {
        return 0;
    }
    if (s == MD_INVALID_SOCK || !buf) {
        if (out_err) {
            *out_err = MD_SOCK_ERR_INVALID_ARG;
        }
        return -1;
    }
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
#ifdef _WIN32
        if (chunk > 0x7FFFFFFFU) {
            chunk = 0x7FFFFFFFU;
        }
        int n = recv(s, (char *)(buf + done), (int)chunk, 0);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == 0) {
            if (out_err) {
                *out_err = MD_SOCK_ERR_EOF;
            }
            return -1;
        } else if (md_last_sock_err_interrupted()) {
            continue;
        } else {
            if (out_err) {
                *out_err = md_capture_last_os_sock_err();
            }
            return -1;
        }
#else
        ssize_t n = recv(s, buf + done, chunk, 0);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == 0) {
            if (out_err) {
                *out_err = MD_SOCK_ERR_EOF;
            }
            return -1;
        } else if (md_last_sock_err_interrupted()) {
            continue;
        } else {
            if (out_err) {
                *out_err = md_capture_last_os_sock_err();
            }
            return -1;
        }
#endif
    }
    return 0;
}

int md_sock_read_full(md_sock_t s, uint8_t *buf, size_t len) {
    return md_sock_read_full_ex(s, buf, len, NULL);
}

int md_sock_write_full_ex(md_sock_t s, const uint8_t *buf, size_t len, md_sock_err_t *out_err) {
    if (out_err) {
        *out_err = MD_SOCK_OK;
    }
    if (len == 0) {
        return 0;
    }
    if (s == MD_INVALID_SOCK || !buf) {
        if (out_err) {
            *out_err = MD_SOCK_ERR_INVALID_ARG;
        }
        return -1;
    }
    size_t done = 0;
    while (done < len) {
        size_t chunk = len - done;
#ifdef _WIN32
        if (chunk > 0x7FFFFFFFU) {
            chunk = 0x7FFFFFFFU;
        }
        int n = send(s, (const char *)(buf + done), (int)chunk, 0);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == SOCKET_ERROR && md_last_sock_err_interrupted()) {
            continue;
        } else {
            if (out_err) {
                *out_err = (n == 0) ? MD_SOCK_ERR_EOF : md_capture_last_os_sock_err();
            }
            return -1;
        }
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        ssize_t n = send(s, buf + done, chunk, flags);
        if (n > 0) {
            done += (size_t)n;
        } else if (n < 0 && md_last_sock_err_interrupted()) {
            continue;
        } else {
            if (out_err) {
                *out_err = (n == 0) ? MD_SOCK_ERR_EOF : md_capture_last_os_sock_err();
            }
            return -1;
        }
#endif
    }
    return 0;
}

int md_sock_write_full(md_sock_t s, const uint8_t *buf, size_t len) {
    return md_sock_write_full_ex(s, buf, len, NULL);
}

void md_sock_get_peer_addr(md_sock_t s, char *buf, size_t cap) {
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
    if (!buf || cap == 0) {
        return;
    }
    buf[0] = '\0';
    if (s != MD_INVALID_SOCK && getpeername(s, (struct sockaddr *)&ss, &slen) == 0) {
        md_format_sockaddr((const struct sockaddr *)&ss, buf, cap);
    }
    if (buf[0] == '\0') {
        snprintf(buf, cap, "<peer>");
    }
}

int md_sock_read_some(md_sock_t s, uint8_t *buf, size_t cap) {
    if (s == MD_INVALID_SOCK || !buf || cap == 0) {
        return -1;
    }
    for (;;) {
#ifdef _WIN32
        int n = recv(s, (char *)buf, (int)cap, 0);
        if (n == SOCKET_ERROR && md_last_sock_err_interrupted()) {
            continue;
        }
        return n;
#else
        ssize_t n = recv(s, buf, cap, 0);
        if (n < 0 && md_last_sock_err_interrupted()) {
            continue;
        }
        return (int)n;
#endif
    }
}

void md_sock_shutdown(md_sock_t s) {
    if (s == MD_INVALID_SOCK) {
        return;
    }
#ifdef _WIN32
    shutdown(s, SD_BOTH);
#else
    shutdown(s, SHUT_RDWR);
#endif
}

void md_sock_close(md_sock_t s) {
    if (s == MD_INVALID_SOCK) {
        return;
    }
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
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

#ifndef _WIN32
    FILE *fp = fopen("/etc/machine-id", "rb");
    if (!fp) {
        fp = fopen("/var/lib/dbus/machine-id", "rb");
    }
    if (fp) {
        size_t n = fread(seed, 1, sizeof(seed) - 1, fp);
        fclose(fp);
        seed[n] = '\0';
        while (n > 0 && (seed[n - 1] == '\n' || seed[n - 1] == '\r' ||
                         seed[n - 1] == ' ' || seed[n - 1] == '\t')) {
            seed[--n] = '\0';
        }
    }
#endif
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
