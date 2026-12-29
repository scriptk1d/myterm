/*
 * mydesk_plat_win32.c - Windows (Win32 / Winsock2 / BCrypt) time, CSPRNG,
 *                       threads, and socket runtime primitives for mydeskd.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#if defined(_WIN32)

#include "mydesk_plat_internal.h"

#include <bcrypt.h>
#include <mstcpip.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#endif

const char *md_host_os_name(void) {
    return "windows";
}

int md_get_hostname(char *buf, size_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    buf[0] = '\0';
    if (gethostname(buf, (int)cap) != 0) {
        return -1;
    }
    buf[cap - 1] = '\0';
    return 0;
}

int md_net_init(void) {
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        return -1;
    }
    return 0;
}

void md_net_cleanup(void) {
    WSACleanup();
}

uint64_t md_now_unix_ns(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t ticks = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    /* Offset between 1601-01-01 and 1970-01-01 in 100ns intervals */
    const uint64_t epoch_diff = 116444736000000000ULL;
    if (ticks < epoch_diff) {
        return 0;
    }
    return (ticks - epoch_diff) * 100ULL;
}

uint64_t md_now_mono_ms(void) {
    return (uint64_t)GetTickCount64();
}

int md_gmtime_utc(time_t sec, struct tm *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    return (gmtime_s(out, &sec) == 0) ? 0 : -1;
}

void md_sleep_ms(uint32_t ms) {
    Sleep((DWORD)ms);
}

int md_rand_bytes(uint8_t *buf, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (!buf) {
        return -1;
    }
    NTSTATUS st = BCryptGenRandom(NULL, (PUCHAR)buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return (st == 0) ? 0 : -1;
}

void md_mutex_init(md_mutex_t *m) {
    InitializeCriticalSection(m);
}

void md_mutex_destroy(md_mutex_t *m) {
    DeleteCriticalSection(m);
}

void md_mutex_lock(md_mutex_t *m) {
    EnterCriticalSection(m);
}

void md_mutex_unlock(md_mutex_t *m) {
    LeaveCriticalSection(m);
}

void md_cond_init(md_cond_t *c) {
    InitializeConditionVariable(c);
}

void md_cond_destroy(md_cond_t *c) {
    (void)c;
}

void md_cond_signal(md_cond_t *c) {
    WakeConditionVariable(c);
}

void md_cond_broadcast(md_cond_t *c) {
    WakeAllConditionVariable(c);
}

void md_cond_wait(md_cond_t *c, md_mutex_t *m) {
    (void)SleepConditionVariableCS(c, m, INFINITE);
}

int md_cond_timedwait_ms(md_cond_t *c, md_mutex_t *m, uint32_t timeout_ms) {
    if (SleepConditionVariableCS(c, m, (DWORD)timeout_ms)) {
        return 0;
    }
    return -1;
}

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

int md_thread_create(md_thread_t *t, md_thread_fn fn, void *arg) {
    if (!t || !fn) {
        return -1;
    }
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
}

int md_thread_create_detached(md_thread_fn fn, void *arg) {
    if (!fn) {
        return -1;
    }
    md_thread_t t = NULL;
    if (md_thread_create(&t, fn, arg) != 0) {
        return -1;
    }
    CloseHandle(t);
    return 0;
}

void md_thread_join(md_thread_t t) {
    if (t) {
        WaitForSingleObject(t, INFINITE);
        CloseHandle(t);
    }
}

static INIT_ONCE g_md_log_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_md_log_mu;

static BOOL CALLBACK md_init_log_mu_win(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_md_log_mu);
    return TRUE;
}

void md_plat_log_lock(void) {
    InitOnceExecuteOnce(&g_md_log_once, md_init_log_mu_win, NULL, NULL);
    EnterCriticalSection(&g_md_log_mu);
}

void md_plat_log_unlock(void) {
    LeaveCriticalSection(&g_md_log_mu);
}

int md_plat_read_machine_id(char *buf, size_t cap) {
    if (buf && cap > 0) {
        buf[0] = '\0';
    }
    return -1;
}

static md_sock_err_t md_classify_os_sock_err(int code) {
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
}

static md_sock_err_t md_capture_last_os_sock_err(void) {
    int e = WSAGetLastError();
    md_sock_err_t c = md_classify_os_sock_err(e);
    return (c == MD_SOCK_OK) ? MD_SOCK_ERR_IO : c;
}

static void md_sock_tune_buffers(md_sock_t s, int rcv_bytes, int snd_bytes) {
    if (rcv_bytes > 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv_bytes, (int)sizeof(rcv_bytes));
    }
    if (snd_bytes > 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&snd_bytes, (int)sizeof(snd_bytes));
    }
}

static void md_sock_tune_tcp(md_sock_t s) {
    int one = 1;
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
    u_long mode = nonblock ? 1UL : 0UL;
    return (ioctlsocket(s, FIONBIO, &mode) == 0) ? 0 : -1;
}

static int md_last_sock_err_interrupted(void) {
    int e = WSAGetLastError();
    return (e == WSAEINTR);
}

static int md_last_sock_err_inprogress(void) {
    int e = WSAGetLastError();
    return (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS);
}

int md_last_sock_err_timeout_or_intr(void) {
    int e = WSAGetLastError();
    return (e == WSAETIMEDOUT || e == WSAEWOULDBLOCK || e == WSAEINTR);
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
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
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
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        if (enable_broadcast) {
            setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char *)&one, sizeof(one));
        }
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
    }

    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
    int n = recvfrom(s, (char *)buf, (int)cap, 0, (struct sockaddr *)&ss, &slen);
    if (n == SOCKET_ERROR) {
        return -1;
    }
    if (sender_ip_port && addr_cap > 0) {
        md_format_sockaddr((const struct sockaddr *)&ss, sender_ip_port, addr_cap);
    }
    return n;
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
        int n = sendto(s, (const char *)buf, (int)len, 0, p->ai_addr, (int)p->ai_addrlen);
        if (n >= 0 && (size_t)n == len) {
            rc = 0;
            break;
        }
    }

    freeaddrinfo(res);
    return rc;
}

int md_sock_set_timeout(md_sock_t s, uint32_t rw_timeout_ms) {
    if (s == MD_INVALID_SOCK) {
        return -1;
    }
    DWORD tv = (DWORD)rw_timeout_ms;
    int r1 = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    int r2 = setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    return (r1 == 0 && r2 == 0) ? 0 : -1;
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
    }
    return 0;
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
    }
    return 0;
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
        int n = recv(s, (char *)buf, (int)cap, 0);
        if (n == SOCKET_ERROR && md_last_sock_err_interrupted()) {
            continue;
        }
        return n;
    }
}

void md_sock_shutdown(md_sock_t s) {
    if (s == MD_INVALID_SOCK) {
        return;
    }
    shutdown(s, SD_BOTH);
}

void md_sock_close(md_sock_t s) {
    if (s == MD_INVALID_SOCK) {
        return;
    }
    closesocket(s);
}

#endif /* defined(_WIN32) */

typedef int md_plat_win32_tu_anchor_t;
