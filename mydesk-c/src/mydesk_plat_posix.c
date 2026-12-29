/*
 * mydesk_plat_posix.c - POSIX (Linux / macOS / BSD) time, CSPRNG, pthreads,
 *                       and BSD socket runtime primitives for mydeskd.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#if !defined(_WIN32)

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "mydesk_plat_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif

const char *md_host_os_name(void) {
#if defined(__APPLE__) && defined(__MACH__)
    return "darwin";
#elif defined(__linux__)
    return "linux";
#else
    return "posix";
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

int md_net_init(void) {
    signal(SIGPIPE, SIG_IGN);
    return 0;
}

void md_net_cleanup(void) {
}

uint64_t md_now_unix_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

uint64_t md_now_mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int md_gmtime_utc(time_t sec, struct tm *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    return (gmtime_r(&sec, out) != NULL) ? 0 : -1;
}

void md_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
}

int md_rand_bytes(uint8_t *buf, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (!buf) {
        return -1;
    }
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
}

void md_mutex_init(md_mutex_t *m) {
    pthread_mutex_init(m, NULL);
}

void md_mutex_destroy(md_mutex_t *m) {
    pthread_mutex_destroy(m);
}

void md_mutex_lock(md_mutex_t *m) {
    pthread_mutex_lock(m);
}

void md_mutex_unlock(md_mutex_t *m) {
    pthread_mutex_unlock(m);
}

void md_cond_init(md_cond_t *c) {
    pthread_cond_init(c, NULL);
}

void md_cond_destroy(md_cond_t *c) {
    pthread_cond_destroy(c);
}

void md_cond_signal(md_cond_t *c) {
    pthread_cond_signal(c);
}

void md_cond_broadcast(md_cond_t *c) {
    pthread_cond_broadcast(c);
}

void md_cond_wait(md_cond_t *c, md_mutex_t *m) {
    (void)pthread_cond_wait(c, m);
}

int md_cond_timedwait_ms(md_cond_t *c, md_mutex_t *m, uint32_t timeout_ms) {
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
}

int md_thread_create(md_thread_t *t, md_thread_fn fn, void *arg) {
    if (!t || !fn) {
        return -1;
    }
    return (pthread_create(t, NULL, fn, arg) == 0) ? 0 : -1;
}

int md_thread_create_detached(md_thread_fn fn, void *arg) {
    if (!fn) {
        return -1;
    }
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&t, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return (rc == 0) ? 0 : -1;
}

void md_thread_join(md_thread_t t) {
    pthread_join(t, NULL);
}

static pthread_mutex_t g_md_log_mu = PTHREAD_MUTEX_INITIALIZER;

void md_plat_log_lock(void) {
    pthread_mutex_lock(&g_md_log_mu);
}

void md_plat_log_unlock(void) {
    pthread_mutex_unlock(&g_md_log_mu);
}

int md_plat_read_machine_id(char *buf, size_t cap) {
    if (!buf || cap == 0) {
        return -1;
    }
    buf[0] = '\0';
    FILE *fp = fopen("/etc/machine-id", "rb");
    if (!fp) {
        fp = fopen("/var/lib/dbus/machine-id", "rb");
    }
    if (!fp) {
        return -1;
    }
    size_t n = fread(buf, 1, cap - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return (n > 0) ? 0 : -1;
}

static md_sock_err_t md_classify_os_sock_err(int code) {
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
}

static md_sock_err_t md_capture_last_os_sock_err(void) {
    int e = errno;
    md_sock_err_t c = md_classify_os_sock_err(e);
    return (c == MD_SOCK_OK) ? MD_SOCK_ERR_IO : c;
}

static void md_sock_tune_buffers(md_sock_t s, int rcv_bytes, int snd_bytes) {
    if (rcv_bytes > 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, &rcv_bytes, (socklen_t)sizeof(rcv_bytes));
    }
    if (snd_bytes > 0) {
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, &snd_bytes, (socklen_t)sizeof(snd_bytes));
    }
}

static void md_sock_tune_tcp(md_sock_t s) {
    int one = 1;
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
}

static int md_last_sock_err_interrupted(void) {
    return (errno == EINTR);
}

static int md_last_sock_err_inprogress(void) {
    return (errno == EINPROGRESS || errno == EAGAIN || errno == EWOULDBLOCK);
}

int md_last_sock_err_timeout_or_intr(void) {
    return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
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
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
        if (bind(s, p->ai_addr, (socklen_t)p->ai_addrlen) == 0 && listen(s, 128) == 0) {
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
            if (connect(s, p->ai_addr, (socklen_t)p->ai_addrlen) == 0) {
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

        int rc = connect(s, p->ai_addr, (socklen_t)p->ai_addrlen);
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
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
        if (enable_broadcast) {
            setsockopt(s, SOL_SOCKET, SO_BROADCAST, &one, (socklen_t)sizeof(one));
        }
        md_sock_tune_buffers(s, MD_UDP_SOCK_BUF_BYTES, MD_UDP_SOCK_BUF_BYTES);
        if (bind(s, p->ai_addr, (socklen_t)p->ai_addrlen) == 0) {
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
    }

    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
    ssize_t n = recvfrom(s, buf, cap, 0, (struct sockaddr *)&ss, &slen);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return 0;
        }
        return -1;
    }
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
        ssize_t n = sendto(s, buf, len, 0, p->ai_addr, p->ai_addrlen);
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
    struct timeval tv;
    tv.tv_sec = (time_t)(rw_timeout_ms / 1000U);
    tv.tv_usec = (suseconds_t)((rw_timeout_ms % 1000U) * 1000U);
    int r1 = setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    int r2 = setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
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
        ssize_t n = recv(s, buf, cap, 0);
        if (n < 0 && md_last_sock_err_interrupted()) {
            continue;
        }
        return (int)n;
    }
}

void md_sock_shutdown(md_sock_t s) {
    if (s == MD_INVALID_SOCK) {
        return;
    }
    shutdown(s, SHUT_RDWR);
}

void md_sock_close(md_sock_t s) {
    if (s == MD_INVALID_SOCK) {
        return;
    }
    close(s);
}

#endif /* !defined(_WIN32) */

typedef int md_plat_posix_tu_anchor_t;
