/*
 * mydesk_relay.c - Public NAT Traversal Relay Server (mrly v1)
 *
 * Copyright (c) 2026 scriptk1d
 * Licensed under the MIT AND LicenseRef-MITNC-1.0.
 */

#include "mydesk_relay.h"
#include "mydesk_plat.h"
#include "mydesk_crypto.h"
#include "mydesk_json.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MD_RELAY_HANDSHAKE_TIMEOUT_MS    10000
#define MD_RELAY_HOST_PING_TIMEOUT_MS    60000
#define MD_RELAY_PENDING_WAIT_TIMEOUT_MS 8000
#define MD_RELAY_P2P_BUNDLE_TIMEOUT_MS   6000
#define MD_RELAY_P2P_COMMIT_TIMEOUT_MS   5000
#define MD_RELAY_PORT_TUN_TIMEOUT_MS     65000
#define MD_RELAY_UDP_RECV_POLL_MS        30
#define MD_RELAY_STOP_WAIT_MS            5000
#define MD_RELAY_MAX_JSON_BUF            4096u

static const uint8_t MD_RELAY_MAGIC[MD_RELAY_MAGIC_LEN] = {
    'M', 'R', 'L', 'Y', 0x00, 0x01
};

typedef struct md_relay_host {
    char                  device_id[MD_RELAY_MAX_ID_LEN + 1];
    md_sock_t             sock;
    md_mutex_t            write_mu;
    uint32_t              refs;
    int                   removed;
    uint64_t              last_seen_ms;
    int                   has_key_bind;
    uint8_t               pub_key[32];
    struct md_relay_host *next;
} md_relay_host_t;

typedef struct md_relay_owner {
    char                   device_id[MD_RELAY_MAX_ID_LEN + 1];
    uint8_t                pub_key[32];
    struct md_relay_owner *next;
} md_relay_owner_t;

typedef struct md_relay_pending {
    uint8_t                  sid[MD_RELAY_SID_LEN];
    md_mutex_t               mu;
    md_cond_t                cv;
    md_sock_t                host_conn;
    int                      ready;
    int                      cancelled;
    uint32_t                 refs;
    struct md_relay_pending *next;
} md_relay_pending_t;

typedef struct md_relay_port_tun {
    md_relay_server_t        *rs;
    md_sock_t                 ctrl_conn;
    md_mutex_t                ctrl_write_mu;
    int                       is_udp;
    uint16_t                  assigned_port;
    md_sock_t                 pub_tcp;
    md_sock_t                 pub_udp;
    md_mutex_t                mu;
    int                       stop;
    md_thread_t               ingress_thread;
    int                       ingress_started;
    struct md_relay_port_tun *next;
} md_relay_port_tun_t;

struct md_relay_server {
    md_mutex_t           mu;
    md_cond_t            workers_cv;
    int                  running;
    md_relay_config_t    cfg;
    uint16_t             bound_port;
    md_sock_t            tcp_listen;
    md_sock_t            udp_sock;
    int                  udp_enabled;

    md_thread_t          accept_thread;
    int                  accept_started;
    md_thread_t          udp_thread;
    int                  udp_started;

    uint32_t             active_workers;
    uint32_t             online_hosts;
    int64_t              active_sessions;
    uint64_t             total_sessions;
    uint64_t             p2p_sessions;
    uint64_t             total_bytes_relayed;
    uint32_t             active_port_tunnels;

    md_relay_host_t     *hosts;
    md_relay_owner_t    *owners;
    uint32_t             owner_count;
    md_relay_pending_t  *pending;
    md_relay_port_tun_t *tunnels;
    struct md_relay_splice_node *splices;
};

typedef struct md_relay_conn_arg {
    md_relay_server_t *rs;
    md_sock_t          sock;
} md_relay_conn_arg_t;

typedef struct md_relay_splice_dir {
    md_relay_server_t *rs;
    md_sock_t          src;
    md_sock_t          dst;
} md_relay_splice_dir_t;

typedef struct md_relay_pt_tcp_accept_arg {
    md_relay_port_tun_t *tun;
    md_sock_t            ext_conn;
} md_relay_pt_tcp_accept_arg_t;

static int md_relay_is_running(md_relay_server_t *rs) {
    int r;
    md_mutex_lock(&rs->mu);
    r = rs->running;
    md_mutex_unlock(&rs->mu);
    return r;
}

static void md_relay_worker_enter(md_relay_server_t *rs) {
    md_mutex_lock(&rs->mu);
    rs->active_workers++;
    md_mutex_unlock(&rs->mu);
}

static void md_relay_worker_leave(md_relay_server_t *rs) {
    md_mutex_lock(&rs->mu);
    if (rs->active_workers > 0) {
        rs->active_workers--;
    }
    if (rs->active_workers == 0) {
        md_cond_broadcast(&rs->workers_cv);
    }
    md_mutex_unlock(&rs->mu);
}

static int md_relay_hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a') + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A') + 10;
    }
    return -1;
}

static int md_relay_hex_decode16(const char *hex, uint8_t out[MD_RELAY_SID_LEN]) {
    size_t i;
    if (hex == NULL || strlen(hex) != MD_RELAY_SID_LEN * 2u) {
        return -1;
    }
    for (i = 0; i < MD_RELAY_SID_LEN; i++) {
        int hi = md_relay_hex_val(hex[i * 2u]);
        int lo = md_relay_hex_val(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int md_relay_send_status(md_sock_t sock, uint8_t status) {
    return md_sock_write_full(sock, &status, 1);
}

static int md_relay_write_locked(md_mutex_t *mu, md_sock_t sock,
                                 const uint8_t *buf, size_t len) {
    int rc;
    md_mutex_lock(mu);
    rc = md_sock_write_full(sock, buf, len);
    md_mutex_unlock(mu);
    return rc;
}

static int md_relay_read_p2p_bundle(md_sock_t sock, uint8_t **out_buf,
                                    uint16_t *out_len) {
    uint8_t len_hdr[2];
    uint16_t blen;
    uint8_t *buf;

    *out_buf = NULL;
    *out_len = 0;

    if (md_sock_read_full(sock, len_hdr, 2) != 0) {
        return -1;
    }
    blen = md_be16_read(len_hdr);
    if (blen < 1u || blen > MD_RELAY_MAX_P2P_BUNDLE_LEN) {
        return -1;
    }
    buf = (uint8_t *)malloc(blen);
    if (buf == NULL) {
        return -1;
    }
    if (md_sock_read_full(sock, buf, blen) != 0) {
        free(buf);
        return -1;
    }
    *out_buf = buf;
    *out_len = blen;
    return 0;
}

/* ---------- Host table (refcounted) ---------- */

static void md_relay_host_release(md_relay_host_t *h) {
    int destroy = 0;
    md_mutex_lock(&h->write_mu);
    if (h->refs > 0) {
        h->refs--;
    }
    if (h->refs == 0) {
        destroy = 1;
    }
    md_mutex_unlock(&h->write_mu);

    if (destroy) {
        if (h->sock != MD_INVALID_SOCK) {
            md_sock_close(h->sock);
            h->sock = MD_INVALID_SOCK;
        }
        md_mutex_destroy(&h->write_mu);
        free(h);
    }
}

static void md_relay_host_ref(md_relay_host_t *h) {
    md_mutex_lock(&h->write_mu);
    h->refs++;
    md_mutex_unlock(&h->write_mu);
}

static md_relay_host_t *md_relay_host_register(md_relay_server_t *rs,
                                               const char *device_id,
                                               md_sock_t sock,
                                               int has_key_bind,
                                               const uint8_t host_pub[32],
                                               int *out_conflict) {
    md_relay_host_t *entry;
    md_relay_host_t **pp;
    md_relay_host_t *old = NULL;
    md_relay_owner_t *owner = NULL;
    uint64_t now_ms = md_now_mono_ms();

    if (out_conflict != NULL) {
        *out_conflict = 0;
    }

    entry = (md_relay_host_t *)calloc(1, sizeof(*entry));
    if (entry == NULL) {
        return NULL;
    }
    snprintf(entry->device_id, sizeof(entry->device_id), "%s", device_id);
    entry->sock = sock;
    md_mutex_init(&entry->write_mu);
    /* One ref for rs->hosts table, one ref for the register_host loop. */
    entry->refs = 2;
    entry->removed = 0;
    entry->last_seen_ms = now_ms;
    entry->has_key_bind = has_key_bind;
    if (has_key_bind && host_pub != NULL) {
        memcpy(entry->pub_key, host_pub, 32U);
    }

    md_mutex_lock(&rs->mu);
    for (owner = rs->owners; owner != NULL; owner = owner->next) {
        if (strcmp(owner->device_id, device_id) == 0) {
            break;
        }
    }
    pp = &rs->hosts;
    while (*pp != NULL) {
        if (strcmp((*pp)->device_id, device_id) == 0) {
            old = *pp;
            break;
        }
        pp = &(*pp)->next;
    }

    if (owner != NULL) {
        if (!has_key_bind || host_pub == NULL || !md_ct_memeq(owner->pub_key, host_pub, 32U)) {
            md_mutex_unlock(&rs->mu);
            md_mutex_destroy(&entry->write_mu);
            free(entry);
            if (out_conflict != NULL) {
                *out_conflict = 1;
            }
            return NULL;
        }
    } else if (old != NULL && !old->removed) {
        /* Reject conflicting registration while existing unpinned host is active/recent (<10s). */
        if (now_ms >= old->last_seen_ms && (now_ms - old->last_seen_ms) < 10000ULL) {
            md_mutex_unlock(&rs->mu);
            md_mutex_destroy(&entry->write_mu);
            free(entry);
            if (out_conflict != NULL) {
                *out_conflict = 1;
            }
            return NULL;
        }
    }

    if (has_key_bind && owner == NULL && host_pub != NULL) {
        if (rs->owner_count >= 16384U) {
            /* Evict an offline pinned entry near tail so rs->owners stays bounded in memory. */
            md_relay_owner_t **opp = &rs->owners;
            md_relay_owner_t **victim = NULL;
            while (*opp != NULL) {
                int online = 0;
                md_relay_host_t *hc;
                for (hc = rs->hosts; hc != NULL; hc = hc->next) {
                    if (!hc->removed && strcmp(hc->device_id, (*opp)->device_id) == 0) {
                        online = 1;
                        break;
                    }
                }
                if (!online) {
                    victim = opp;
                }
                opp = &(*opp)->next;
            }
            if (victim != NULL) {
                md_relay_owner_t *ev = *victim;
                *victim = ev->next;
                free(ev);
                rs->owner_count--;
            }
        }
        md_relay_owner_t *no = (md_relay_owner_t *)calloc(1, sizeof(*no));
        if (no == NULL) {
            md_mutex_unlock(&rs->mu);
            md_mutex_destroy(&entry->write_mu);
            free(entry);
            return NULL;
        }
        snprintf(no->device_id, sizeof(no->device_id), "%s", device_id);
        memcpy(no->pub_key, host_pub, 32U);
        no->next = rs->owners;
        rs->owners = no;
        rs->owner_count++;
    }

    if (old != NULL) {
        *pp = old->next;
        old->next = NULL;
        old->removed = 1;
        if (rs->online_hosts > 0) {
            rs->online_hosts--;
        }
    }

    entry->next = rs->hosts;
    rs->hosts = entry;
    rs->online_hosts++;
    md_mutex_unlock(&rs->mu);

    if (old != NULL) {
        md_sock_shutdown(old->sock);
        md_relay_host_release(old);
    }
    return entry;
}

static void md_relay_host_unregister(md_relay_server_t *rs,
                                     md_relay_host_t *entry) {
    md_relay_host_t **pp;
    int removed_from_list = 0;

    md_mutex_lock(&rs->mu);
    pp = &rs->hosts;
    while (*pp != NULL) {
        if (*pp == entry) {
            *pp = entry->next;
            entry->next = NULL;
            entry->removed = 1;
            if (rs->online_hosts > 0) {
                rs->online_hosts--;
            }
            removed_from_list = 1;
            break;
        }
        pp = &(*pp)->next;
    }
    md_mutex_unlock(&rs->mu);

    if (removed_from_list) {
        md_relay_host_release(entry);
    }
    /* Release the register_host loop's own reference. */
    md_relay_host_release(entry);
}

static md_relay_host_t *md_relay_host_lookup(md_relay_server_t *rs,
                                             const char *device_id) {
    md_relay_host_t *cur;
    md_relay_host_t *found = NULL;

    md_mutex_lock(&rs->mu);
    for (cur = rs->hosts; cur != NULL; cur = cur->next) {
        if (!cur->removed && strcmp(cur->device_id, device_id) == 0) {
            md_relay_host_ref(cur);
            found = cur;
            break;
        }
    }
    md_mutex_unlock(&rs->mu);
    return found;
}

/* ---------- Pending session rendezvous (refcounted) ---------- */

static void md_relay_pending_release(md_relay_pending_t *p) {
    int destroy = 0;
    md_mutex_lock(&p->mu);
    if (p->refs > 0) {
        p->refs--;
    }
    if (p->refs == 0) {
        destroy = 1;
    }
    md_mutex_unlock(&p->mu);

    if (destroy) {
        if (p->host_conn != MD_INVALID_SOCK) {
            md_sock_close(p->host_conn);
            p->host_conn = MD_INVALID_SOCK;
        }
        md_cond_destroy(&p->cv);
        md_mutex_destroy(&p->mu);
        free(p);
    }
}

static md_relay_pending_t *md_relay_pending_add(md_relay_server_t *rs,
                                                const uint8_t sid[MD_RELAY_SID_LEN]) {
    md_relay_pending_t *p = (md_relay_pending_t *)calloc(1, sizeof(*p));
    if (p == NULL) {
        return NULL;
    }
    memcpy(p->sid, sid, MD_RELAY_SID_LEN);
    md_mutex_init(&p->mu);
    md_cond_init(&p->cv);
    p->host_conn = MD_INVALID_SOCK;
    p->refs = 1; /* Owned by waiter. */

    md_mutex_lock(&rs->mu);
    p->next = rs->pending;
    rs->pending = p;
    md_mutex_unlock(&rs->mu);
    return p;
}

static void md_relay_pending_remove(md_relay_server_t *rs,
                                    md_relay_pending_t *target) {
    md_relay_pending_t **pp;
    md_mutex_lock(&rs->mu);
    pp = &rs->pending;
    while (*pp != NULL) {
        if (*pp == target) {
            *pp = target->next;
            target->next = NULL;
            break;
        }
        pp = &(*pp)->next;
    }
    md_mutex_unlock(&rs->mu);
}

static md_relay_pending_t *md_relay_pending_take(md_relay_server_t *rs,
                                                 const uint8_t sid[MD_RELAY_SID_LEN]) {
    md_relay_pending_t **pp;
    md_relay_pending_t *found = NULL;

    md_mutex_lock(&rs->mu);
    pp = &rs->pending;
    while (*pp != NULL) {
        if (memcmp((*pp)->sid, sid, MD_RELAY_SID_LEN) == 0) {
            found = *pp;
            *pp = found->next;
            found->next = NULL;
            md_mutex_lock(&found->mu);
            found->refs++;
            md_mutex_unlock(&found->mu);
            break;
        }
        pp = &(*pp)->next;
    }
    md_mutex_unlock(&rs->mu);
    return found;
}

static md_sock_t md_relay_pending_wait(md_relay_server_t *rs,
                                       md_relay_pending_t *p,
                                       int timeout_ms) {
    uint64_t deadline = md_now_mono_ms() + (uint64_t)timeout_ms;
    md_sock_t got = MD_INVALID_SOCK;

    md_mutex_lock(&p->mu);
    while (!p->ready && !p->cancelled) {
        uint64_t now;
        int remain;
        if (!md_relay_is_running(rs)) {
            p->cancelled = 1;
            break;
        }
        now = md_now_mono_ms();
        if (now >= deadline) {
            p->cancelled = 1;
            break;
        }
        remain = (int)(deadline - now);
        if (remain > 250) {
            remain = 250;
        }
        (void)md_cond_timedwait_ms(&p->cv, &p->mu, remain);
    }
    if (p->ready && !p->cancelled && p->host_conn != MD_INVALID_SOCK) {
        got = p->host_conn;
        p->host_conn = MD_INVALID_SOCK;
    } else if (p->host_conn != MD_INVALID_SOCK) {
        md_sock_close(p->host_conn);
        p->host_conn = MD_INVALID_SOCK;
    }
    md_mutex_unlock(&p->mu);

    md_relay_pending_remove(rs, p);
    md_relay_pending_release(p);
    return got;
}

/* ---------- Full-duplex bidirectional splicing ---------- */

static void *md_relay_splice_one_dir(void *arg) {
    md_relay_splice_dir_t *d = (md_relay_splice_dir_t *)arg;
    uint8_t *buf = (uint8_t *)malloc(MD_RELAY_SPLICE_BUF_SIZE);
    uint64_t local_bytes = 0;

    if (buf != NULL) {
        for (;;) {
            int n = md_sock_read_some(d->src, buf, MD_RELAY_SPLICE_BUF_SIZE);
            if (n <= 0) {
                break;
            }
            if (md_sock_write_full(d->dst, buf, (size_t)n) != 0) {
                break;
            }
            local_bytes += (uint64_t)n;
            if (local_bytes >= (256u * 1024u)) {
                md_mutex_lock(&d->rs->mu);
                d->rs->total_bytes_relayed += local_bytes;
                md_mutex_unlock(&d->rs->mu);
                local_bytes = 0;
            }
        }
        free(buf);
    }
    if (local_bytes > 0) {
        md_mutex_lock(&d->rs->mu);
        d->rs->total_bytes_relayed += local_bytes;
        md_mutex_unlock(&d->rs->mu);
    }
    md_sock_shutdown(d->dst);
    return NULL;
}

typedef struct md_relay_splice_node {
    md_sock_t                    a;
    md_sock_t                    b;
    struct md_relay_splice_node *next;
} md_relay_splice_node_t;

static int md_relay_has_session_capacity(md_relay_server_t *rs) {
    int ok = 1;
    md_mutex_lock(&rs->mu);
    if (!rs->running ||
        (rs->cfg.max_sessions > 0 &&
         rs->active_sessions >= (int64_t)rs->cfg.max_sessions)) {
        ok = 0;
    }
    md_mutex_unlock(&rs->mu);
    return ok;
}

static void md_relay_splice_pair_pre_reserved(md_relay_server_t *rs, md_sock_t a, md_sock_t b, int already_reserved) {
    md_relay_splice_dir_t d1;
    md_relay_splice_dir_t d2;
    md_relay_splice_node_t snode;
    md_thread_t t1;

    snode.a = a;
    snode.b = b;
    snode.next = NULL;

    md_mutex_lock(&rs->mu);
    if (!already_reserved) {
        if (!rs->running ||
            (rs->cfg.max_sessions > 0 &&
             rs->active_sessions >= (int64_t)rs->cfg.max_sessions)) {
            md_mutex_unlock(&rs->mu);
            md_log_diag(1, "relay", "[MRLY-503] Closing pair: relay at max_sessions=%u",
                        (unsigned)rs->cfg.max_sessions);
            md_sock_close(a);
            md_sock_close(b);
            return;
        }
        rs->active_sessions++;
        rs->total_sessions++;
    } else if (!rs->running) {
        if (rs->active_sessions > 0) {
            rs->active_sessions--;
        }
        md_mutex_unlock(&rs->mu);
        md_sock_close(a);
        md_sock_close(b);
        return;
    }
    snode.next = rs->splices;
    rs->splices = &snode;
    md_mutex_unlock(&rs->mu);

    md_sock_set_timeout(a, 0);
    md_sock_set_timeout(b, 0);

    d1.rs = rs;
    d1.src = a;
    d1.dst = b;
    d2.rs = rs;
    d2.src = b;
    d2.dst = a;

    if (md_thread_create(&t1, md_relay_splice_one_dir, &d1) == 0) {
        (void)md_relay_splice_one_dir(&d2);
        md_thread_join(t1);
    } else {
        md_sock_shutdown(a);
        md_sock_shutdown(b);
    }

    md_mutex_lock(&rs->mu);
    {
        md_relay_splice_node_t **pp = &rs->splices;
        while (*pp != NULL) {
            if (*pp == &snode) {
                *pp = snode.next;
                break;
            }
            pp = &(*pp)->next;
        }
    }
    if (rs->active_sessions > 0) {
        rs->active_sessions--;
    }
    md_mutex_unlock(&rs->mu);

    md_sock_close(a);
    md_sock_close(b);
}

static void md_relay_splice_pair(md_relay_server_t *rs, md_sock_t a, md_sock_t b) {
    md_relay_splice_pair_pre_reserved(rs, a, b, 0);
}

/* ---------- Port tunnel helpers ---------- */

static void md_relay_port_tun_track(md_relay_server_t *rs, md_relay_port_tun_t *tun) {
    md_mutex_lock(&rs->mu);
    tun->next = rs->tunnels;
    rs->tunnels = tun;
    rs->active_port_tunnels++;
    md_mutex_unlock(&rs->mu);
}

static void md_relay_port_tun_untrack(md_relay_server_t *rs, md_relay_port_tun_t *tun) {
    md_relay_port_tun_t **pp;
    md_mutex_lock(&rs->mu);
    pp = &rs->tunnels;
    while (*pp != NULL) {
        if (*pp == tun) {
            *pp = tun->next;
            tun->next = NULL;
            if (rs->active_port_tunnels > 0) {
                rs->active_port_tunnels--;
            }
            break;
        }
        pp = &(*pp)->next;
    }
    md_mutex_unlock(&rs->mu);
}

static int md_relay_port_tun_is_stopped(md_relay_port_tun_t *tun) {
    int s;
    md_mutex_lock(&tun->mu);
    s = tun->stop;
    md_mutex_unlock(&tun->mu);
    return s || !md_relay_is_running(tun->rs);
}

static void *md_relay_port_tun_tcp_conn_worker(void *arg) {
    md_relay_pt_tcp_accept_arg_t *aa = (md_relay_pt_tcp_accept_arg_t *)arg;
    md_relay_port_tun_t *tun = aa->tun;
    md_relay_server_t *rs = tun->rs;
    md_sock_t ext_conn = aa->ext_conn;
    uint8_t sid[MD_RELAY_SID_LEN];
    uint8_t wake[1 + MD_RELAY_SID_LEN];
    md_relay_pending_t *pend;
    md_sock_t host_stream;

    free(aa);

    if (md_rand_bytes(sid, sizeof(sid)) != 0) {
        md_sock_close(ext_conn);
        md_relay_worker_leave(rs);
        return NULL;
    }
    pend = md_relay_pending_add(rs, sid);
    if (pend == NULL) {
        md_sock_close(ext_conn);
        md_relay_worker_leave(rs);
        return NULL;
    }

    wake[0] = MD_RELAY_PORT_TUN_CTRL_OPEN_TCP;
    memcpy(wake + 1, sid, MD_RELAY_SID_LEN);
    if (md_relay_write_locked(&tun->ctrl_write_mu, tun->ctrl_conn,
                              wake, sizeof(wake)) != 0) {
        md_relay_pending_remove(rs, pend);
        md_relay_pending_release(pend);
        md_sock_close(ext_conn);
        md_relay_worker_leave(rs);
        return NULL;
    }

    host_stream = md_relay_pending_wait(rs, pend, MD_RELAY_PENDING_WAIT_TIMEOUT_MS);
    if (host_stream == MD_INVALID_SOCK) {
        md_sock_close(ext_conn);
        md_relay_worker_leave(rs);
        return NULL;
    }

    md_relay_splice_pair(rs, host_stream, ext_conn);
    md_relay_worker_leave(rs);
    return NULL;
}

static void *md_relay_port_tun_ingress(void *arg) {
    md_relay_port_tun_t *tun = (md_relay_port_tun_t *)arg;
    md_relay_server_t *rs = tun->rs;

    if (!tun->is_udp) {
        while (!md_relay_port_tun_is_stopped(tun)) {
            char peer[96];
            md_sock_t ext = md_tcp_accept(tun->pub_tcp, peer, sizeof(peer));
            md_relay_pt_tcp_accept_arg_t *aa;

            if (ext == MD_INVALID_SOCK) {
                if (md_relay_port_tun_is_stopped(tun)) {
                    break;
                }
                md_sleep_ms(10);
                continue;
            }
            aa = (md_relay_pt_tcp_accept_arg_t *)malloc(sizeof(*aa));
            if (aa == NULL) {
                md_sock_close(ext);
                continue;
            }
            aa->tun = tun;
            aa->ext_conn = ext;
            md_relay_worker_enter(rs);
            if (md_thread_create_detached(md_relay_port_tun_tcp_conn_worker, aa) != 0) {
                md_relay_worker_leave(rs);
                free(aa);
                md_sock_close(ext);
            }
        }
    } else {
        uint8_t *buf = (uint8_t *)malloc(MD_RELAY_MAX_UDP_PAYLOAD_LEN + 1u);
        uint8_t *pkt = (uint8_t *)malloc(4u + 255u + MD_RELAY_MAX_UDP_PAYLOAD_LEN);
        if (buf != NULL && pkt != NULL) {
            while (!md_relay_port_tun_is_stopped(tun)) {
                char sender[128];
                int n = md_udp_recvfrom(tun->pub_udp, buf,
                                        MD_RELAY_MAX_UDP_PAYLOAD_LEN,
                                        sender, sizeof(sender),
                                        MD_RELAY_UDP_RECV_POLL_MS);
                if (n < 0) {
                    if (md_relay_port_tun_is_stopped(tun)) {
                        break;
                    }
                    continue;
                }
                if (n == 0) {
                    continue;
                }
                {
                    size_t slen = strlen(sender);
                    size_t frame_len;
                    if (slen == 0 || slen > 255u ||
                        (uint32_t)n > MD_RELAY_MAX_UDP_PAYLOAD_LEN) {
                        continue;
                    }
                    pkt[0] = MD_RELAY_PORT_TUN_CTRL_UDP_DATA;
                    pkt[1] = (uint8_t)slen;
                    memcpy(pkt + 2, sender, slen);
                    md_be16_write(pkt + 2 + slen, (uint16_t)n);
                    memcpy(pkt + 4 + slen, buf, (size_t)n);
                    frame_len = 4u + slen + (size_t)n;
                    if (md_relay_write_locked(&tun->ctrl_write_mu, tun->ctrl_conn,
                                              pkt, frame_len) != 0) {
                        break;
                    }
                }
            }
        }
        free(pkt);
        free(buf);
    }
    return NULL;
}

static void md_relay_port_tun_send_err(md_sock_t sock, const char *err_msg) {
    char esc[256];
    char resp[384];
    md_json_escape_str(err_msg != NULL ? err_msg : "error", esc, sizeof(esc));
    snprintf(resp, sizeof(resp),
             "{\"ok\":false,\"assigned_port\":0,\"error\":\"%s\"}", esc);
    (void)md_write_len16_json(sock, resp);
}

/* ---------- Role handlers ---------- */

static size_t md_relay_build_host_key_bind_msg(const uint8_t chal[MD_RELAY_CHAL_LEN],
                                               const char *norm_id,
                                               uint8_t *out, size_t out_cap) {
    static const char prefix[] = "MRLY-HOST-BIND:";
    const size_t plen = sizeof(prefix) - 1u; /* 15 bytes */
    const size_t ilen = strlen(norm_id);
    const size_t total = plen + MD_RELAY_CHAL_LEN + ilen;
    if (total > out_cap) {
        return 0;
    }
    memcpy(out, prefix, plen);
    memcpy(out + plen, chal, MD_RELAY_CHAL_LEN);
    memcpy(out + plen + MD_RELAY_CHAL_LEN, norm_id, ilen);
    return total;
}

static void md_relay_handle_register_host(md_relay_server_t *rs,
                                          md_sock_t sock,
                                          const uint8_t chal[MD_RELAY_CHAL_LEN],
                                          const char *id_raw,
                                          int has_key_bind,
                                          const uint8_t key_bind_ext[96]) {
    char norm_id[MD_RELAY_MAX_ID_LEN + 1];
    char peer[96];
    const uint8_t *host_pub = NULL;
    int conflict = 0;
    md_relay_host_t *entry;

    md_sock_get_peer_addr(sock, peer, sizeof(peer));
    if (md_normalize_device_id(id_raw, norm_id, sizeof(norm_id)) != 0) {
        md_log_diag(1, "relay", "[MRLY-400] Host registration from %s rejected: malformed device_id '%s'",
                    peer, id_raw);
        (void)md_relay_send_status(sock, MD_RELAY_STATUS_BAD_REQUEST);
        md_sock_close(sock);
        return;
    }

    if (has_key_bind) {
        uint8_t bind_msg[15 + MD_RELAY_CHAL_LEN + MD_RELAY_MAX_ID_LEN];
        size_t bind_len = md_relay_build_host_key_bind_msg(chal, norm_id, bind_msg, sizeof(bind_msg));
        if (bind_len == 0 ||
            md_ed25519_verify(key_bind_ext, bind_msg, bind_len, key_bind_ext + 32) != 0) {
            md_log_diag(1, "relay", "[MRLY-401] Host %s Ed25519 key-bind signature verification failed for device_id=%s",
                        peer, norm_id);
            (void)md_relay_send_status(sock, MD_RELAY_STATUS_UNAUTHORIZED);
            md_sock_close(sock);
            return;
        }
        host_pub = key_bind_ext;
    }

    entry = md_relay_host_register(rs, norm_id, sock, has_key_bind, host_pub, &conflict);
    if (entry == NULL) {
        if (conflict) {
            md_log_diag(1, "relay", "[MRLY-409] Host registration from %s rejected: device_id=%s conflict",
                        peer, norm_id);
            (void)md_relay_send_status(sock, MD_RELAY_STATUS_DEVICE_CONFLICT);
        }
        md_sock_close(sock);
        return;
    }

    if (md_relay_write_locked(&entry->write_mu, sock,
                              (const uint8_t[]){MD_RELAY_STATUS_OK}, 1) != 0) {
        md_relay_host_unregister(rs, entry);
        return;
    }
    md_log_diag(1, "relay", "Host registered online: device_id=%s peer=%s", norm_id, peer);

    md_sock_set_timeout(sock, MD_RELAY_HOST_PING_TIMEOUT_MS);
    while (md_relay_is_running(rs)) {
        uint8_t cmd;
        if (md_sock_read_full(sock, &cmd, 1) != 0) {
            break;
        }
        md_mutex_lock(&rs->mu);
        entry->last_seen_ms = md_now_mono_ms();
        md_mutex_unlock(&rs->mu);
        if (cmd == MD_RELAY_CTRL_PING) {
            uint8_t pong = MD_RELAY_CTRL_PONG;
            md_log_diag(3, "relay", "Heartbeat PING/PONG for host %s", norm_id);
            if (md_relay_write_locked(&entry->write_mu, sock, &pong, 1) != 0) {
                break;
            }
        } else {
            md_log_diag(1, "relay", "[MRLY-426] Unexpected control byte 0x%02x from registered host %s; closing",
                        (unsigned)cmd, norm_id);
            break;
        }
    }

    md_log_diag(1, "relay", "Host unregistered: device_id=%s peer=%s", norm_id, peer);
    md_relay_host_unregister(rs, entry);
}

static void md_relay_handle_accept_rendezvous(md_relay_server_t *rs,
                                              md_sock_t sock,
                                              const char *id_raw) {
    uint8_t sid[MD_RELAY_SID_LEN];
    char peer[96];
    md_relay_pending_t *p;

    md_sock_get_peer_addr(sock, peer, sizeof(peer));
    if (md_relay_hex_decode16(id_raw, sid) != 0) {
        md_log_diag(1, "relay", "[MRLY-400] Accept rendezvous from %s has malformed sid '%s'",
                    peer, id_raw);
        (void)md_relay_send_status(sock, MD_RELAY_STATUS_BAD_REQUEST);
        md_sock_close(sock);
        return;
    }

    p = md_relay_pending_take(rs, sid);
    if (p == NULL) {
        md_log_diag(1, "relay", "[MRLY-410] Accept rendezvous sid=%s from %s expired or not found",
                    id_raw, peer);
        (void)md_relay_send_status(sock, MD_RELAY_STATUS_SESSION_GONE);
        md_sock_close(sock);
        return;
    }

    if (md_relay_send_status(sock, MD_RELAY_STATUS_OK) != 0) {
        md_mutex_lock(&p->mu);
        p->cancelled = 1;
        md_cond_signal(&p->cv);
        md_mutex_unlock(&p->mu);
        md_relay_pending_release(p);
        md_sock_close(sock);
        return;
    }

    md_mutex_lock(&p->mu);
    if (p->cancelled) {
        md_mutex_unlock(&p->mu);
        md_relay_pending_release(p);
        md_sock_close(sock);
        return;
    }
    p->host_conn = sock;
    p->ready = 1;
    md_cond_signal(&p->cv);
    md_mutex_unlock(&p->mu);
    md_relay_pending_release(p);
    md_log_diag(2, "relay", "Host data tunnel paired for sid=%s from %s", id_raw, peer);
    /* Ownership of sock transferred to the waiting client/ingress thread. */
}

static void md_relay_handle_connect_client(md_relay_server_t *rs,
                                           md_sock_t client_conn,
                                           const char *id_raw) {
    char target_id[MD_RELAY_MAX_ID_LEN + 1];
    char sid_hex[36];
    md_relay_host_t *host;
    uint8_t sid[MD_RELAY_SID_LEN];
    uint8_t wake[1 + MD_RELAY_SID_LEN];
    md_relay_pending_t *pend;
    md_sock_t host_data_conn;
    int reserved = 0;

    if (md_normalize_device_id(id_raw, target_id, sizeof(target_id)) != 0) {
        md_log_diag(1, "relay", "[MRLY-400] CONNECT_CLIENT malformed target id '%s'", id_raw);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_BAD_REQUEST);
        md_sock_close(client_conn);
        return;
    }

    if (!md_relay_has_session_capacity(rs)) {
        md_log_diag(1, "relay", "[MRLY-503] CONNECT_CLIENT for %s rejected: max_sessions=%u reached",
                    target_id, (unsigned)rs->cfg.max_sessions);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_SESSION_LIMIT);
        md_sock_close(client_conn);
        return;
    }

    host = md_relay_host_lookup(rs, target_id);
    if (host == NULL) {
        md_log_diag(1, "relay", "[MRLY-404] CONNECT_CLIENT target %s is offline", target_id);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_HOST_OFFLINE);
        md_sock_close(client_conn);
        return;
    }

    if (md_rand_bytes(sid, sizeof(sid)) != 0) {
        md_relay_host_release(host);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_HOST_OFFLINE);
        md_sock_close(client_conn);
        return;
    }

    pend = md_relay_pending_add(rs, sid);
    if (pend == NULL) {
        md_relay_host_release(host);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_HOST_OFFLINE);
        md_sock_close(client_conn);
        return;
    }

    md_hex_prefix(sid, sizeof(sid), 8U, sid_hex, sizeof(sid_hex));
    md_log_diag(2, "relay", "Waking host %s with CTRL_WAKE(0x12) sid=%s", target_id, sid_hex);

    wake[0] = MD_RELAY_CTRL_WAKE;
    memcpy(wake + 1, sid, MD_RELAY_SID_LEN);
    if (md_relay_write_locked(&host->write_mu, host->sock,
                              wake, sizeof(wake)) != 0) {
        md_relay_pending_remove(rs, pend);
        md_relay_pending_release(pend);
        md_relay_host_release(host);
        md_log_diag(1, "relay", "[MRLY-404] Writing CTRL_WAKE to host %s failed; marking offline", target_id);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_HOST_OFFLINE);
        md_sock_close(client_conn);
        return;
    }
    md_relay_host_release(host);

    host_data_conn = md_relay_pending_wait(rs, pend, MD_RELAY_PENDING_WAIT_TIMEOUT_MS);
    if (host_data_conn == MD_INVALID_SOCK) {
        md_log_diag(1, "relay", "[MRLY-504] Wake rendezvous timed out (8000ms) waiting for host %s", target_id);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_TIMEOUT);
        md_sock_close(client_conn);
        return;
    }

    /* Atomically reserve session slot before sending STATUS_OK so client never gets OK + silent EOF. */
    md_mutex_lock(&rs->mu);
    if (rs->running &&
        (rs->cfg.max_sessions == 0 || rs->active_sessions < (int64_t)rs->cfg.max_sessions)) {
        rs->active_sessions++;
        rs->total_sessions++;
        reserved = 1;
    }
    md_mutex_unlock(&rs->mu);
    if (!reserved) {
        md_log_diag(1, "relay", "[MRLY-503] Session limit %u reached while splicing %s",
                    (unsigned)rs->cfg.max_sessions, target_id);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_SESSION_LIMIT);
        md_sock_close(host_data_conn);
        md_sock_close(client_conn);
        return;
    }

    if (md_relay_send_status(client_conn, MD_RELAY_STATUS_OK) != 0) {
        md_mutex_lock(&rs->mu);
        if (rs->active_sessions > 0) {
            rs->active_sessions--;
        }
        md_mutex_unlock(&rs->mu);
        md_sock_close(host_data_conn);
        md_sock_close(client_conn);
        return;
    }

    md_log_diag(1, "relay", "Splicing encrypted TCP stream for target %s (sid=%s)", target_id, sid_hex);
    md_relay_splice_pair_pre_reserved(rs, host_data_conn, client_conn, 1);
}

static void md_relay_handle_connect_p2p(md_relay_server_t *rs,
                                        md_sock_t client_conn,
                                        const char *id_raw) {
    char target_id[MD_RELAY_MAX_ID_LEN + 1];
    char sid_hex[36];
    md_relay_host_t *host;
    uint8_t *offer_buf = NULL;
    uint16_t offer_len = 0;
    uint8_t *ans_buf = NULL;
    uint16_t ans_len = 0;
    uint8_t sid[MD_RELAY_SID_LEN];
    uint8_t *wake_buf = NULL;
    size_t wake_len;
    uint8_t *fwd_buf = NULL;
    size_t fwd_len;
    md_relay_pending_t *pend = NULL;
    md_sock_t host_data_conn = MD_INVALID_SOCK;
    uint8_t decision = 0;

    if (md_normalize_device_id(id_raw, target_id, sizeof(target_id)) != 0) {
        md_log_diag(1, "relay", "[MRLY-400] CONNECT_P2P malformed target id '%s'", id_raw);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_BAD_REQUEST);
        md_sock_close(client_conn);
        return;
    }

    if (!md_relay_has_session_capacity(rs)) {
        md_log_diag(1, "relay", "[MRLY-503] CONNECT_P2P for %s rejected: max_sessions=%u reached",
                    target_id, (unsigned)rs->cfg.max_sessions);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_SESSION_LIMIT);
        md_sock_close(client_conn);
        return;
    }

    host = md_relay_host_lookup(rs, target_id);
    if (host == NULL) {
        md_log_diag(1, "relay", "[MRLY-404] CONNECT_P2P target %s is offline", target_id);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_HOST_OFFLINE);
        md_sock_close(client_conn);
        return;
    }

    if (md_relay_send_status(client_conn, MD_RELAY_STATUS_OK) != 0) {
        md_relay_host_release(host);
        md_sock_close(client_conn);
        return;
    }

    md_sock_set_timeout(client_conn, MD_RELAY_P2P_BUNDLE_TIMEOUT_MS);
    if (md_relay_read_p2p_bundle(client_conn, &offer_buf, &offer_len) != 0) {
        md_relay_host_release(host);
        md_sock_close(client_conn);
        return;
    }

    if (md_rand_bytes(sid, sizeof(sid)) != 0) {
        free(offer_buf);
        md_relay_host_release(host);
        md_sock_close(client_conn);
        return;
    }

    pend = md_relay_pending_add(rs, sid);
    if (pend == NULL) {
        free(offer_buf);
        md_relay_host_release(host);
        md_sock_close(client_conn);
        return;
    }

    wake_len = 1u + MD_RELAY_SID_LEN + 2u + (size_t)offer_len;
    wake_buf = (uint8_t *)malloc(wake_len);
    if (wake_buf == NULL) {
        md_relay_pending_remove(rs, pend);
        md_relay_pending_release(pend);
        free(offer_buf);
        md_relay_host_release(host);
        md_sock_close(client_conn);
        return;
    }
    wake_buf[0] = MD_RELAY_CTRL_WAKE_P2P;
    memcpy(wake_buf + 1, sid, MD_RELAY_SID_LEN);
    md_be16_write(wake_buf + 1 + MD_RELAY_SID_LEN, offer_len);
    memcpy(wake_buf + 1 + MD_RELAY_SID_LEN + 2, offer_buf, offer_len);
    free(offer_buf);
    offer_buf = NULL;

    if (md_relay_write_locked(&host->write_mu, host->sock,
                              wake_buf, wake_len) != 0) {
        free(wake_buf);
        md_relay_pending_remove(rs, pend);
        md_relay_pending_release(pend);
        md_relay_host_release(host);
        md_sock_close(client_conn);
        return;
    }
    free(wake_buf);
    md_relay_host_release(host);

    md_hex_prefix(sid, sizeof(sid), 8U, sid_hex, sizeof(sid_hex));
    host_data_conn = md_relay_pending_wait(rs, pend, MD_RELAY_PENDING_WAIT_TIMEOUT_MS);
    if (host_data_conn == MD_INVALID_SOCK) {
        md_log_diag(1, "relay", "[MRLY-504] CONNECT_P2P wake timed out (8000ms) waiting for host %s (sid=%s)",
                    target_id, sid_hex);
        (void)md_relay_send_status(client_conn, MD_RELAY_STATUS_TIMEOUT);
        md_sock_close(client_conn);
        return;
    }

    md_sock_set_timeout(host_data_conn, MD_RELAY_P2P_BUNDLE_TIMEOUT_MS);
    if (md_relay_read_p2p_bundle(host_data_conn, &ans_buf, &ans_len) != 0) {
        md_sock_close(host_data_conn);
        md_sock_close(client_conn);
        return;
    }

    fwd_len = MD_RELAY_SID_LEN + 2u + (size_t)ans_len;
    fwd_buf = (uint8_t *)malloc(fwd_len);
    if (fwd_buf == NULL) {
        free(ans_buf);
        md_sock_close(host_data_conn);
        md_sock_close(client_conn);
        return;
    }
    memcpy(fwd_buf, sid, MD_RELAY_SID_LEN);
    md_be16_write(fwd_buf + MD_RELAY_SID_LEN, ans_len);
    memcpy(fwd_buf + MD_RELAY_SID_LEN + 2, ans_buf, ans_len);
    free(ans_buf);

    md_sock_set_timeout(client_conn, MD_RELAY_P2P_COMMIT_TIMEOUT_MS);
    if (md_sock_write_full(client_conn, fwd_buf, fwd_len) != 0) {
        free(fwd_buf);
        md_sock_close(host_data_conn);
        md_sock_close(client_conn);
        return;
    }
    free(fwd_buf);

    if (md_sock_read_full(client_conn, &decision, 1) != 0) {
        md_sock_close(host_data_conn);
        md_sock_close(client_conn);
        return;
    }

    if (md_sock_write_full(host_data_conn, &decision, 1) != 0) {
        md_sock_close(host_data_conn);
        md_sock_close(client_conn);
        return;
    }

    if (decision == MD_RELAY_P2P_COMMIT_USE_UDP) {
        md_mutex_lock(&rs->mu);
        rs->p2p_sessions++;
        rs->total_sessions++;
        md_mutex_unlock(&rs->mu);
        md_sock_close(host_data_conn);
        md_sock_close(client_conn);
        return;
    }

    md_relay_splice_pair(rs, host_data_conn, client_conn);
}

static void md_relay_handle_register_port_tunnel(md_relay_server_t *rs,
                                                 md_sock_t ctrl_conn) {
    char req_json[MD_RELAY_MAX_JSON_BUF];
    size_t req_len = 0;
    char name[64];
    char proto[16];
    int64_t remote_port_i64 = 0;
    uint16_t remote_port = 0;
    uint16_t assigned_port = 0;
    int is_udp = 0;
    md_relay_port_tun_t *tun;
    char ok_json[128];

    if (md_relay_send_status(ctrl_conn, MD_RELAY_STATUS_OK) != 0) {
        md_sock_close(ctrl_conn);
        return;
    }

    md_sock_set_timeout(ctrl_conn, MD_RELAY_HANDSHAKE_TIMEOUT_MS);
    if (md_read_len16_json(ctrl_conn, req_json, sizeof(req_json), &req_len) != 0) {
        md_sock_close(ctrl_conn);
        return;
    }

    if (!rs->cfg.enable_port_tunnels) {
        md_relay_port_tun_send_err(ctrl_conn, "port tunnels disabled");
        md_sock_close(ctrl_conn);
        return;
    }

    name[0] = '\0';
    proto[0] = '\0';
    (void)md_json_get_str(req_json, req_len, "name", name, sizeof(name));
    if (md_json_get_str(req_json, req_len, "protocol", proto, sizeof(proto)) != 0) {
        md_relay_port_tun_send_err(ctrl_conn, "missing protocol");
        md_sock_close(ctrl_conn);
        return;
    }
    if (strcmp(proto, "tcp") == 0) {
        is_udp = 0;
    } else if (strcmp(proto, "udp") == 0) {
        is_udp = 1;
    } else {
        md_relay_port_tun_send_err(ctrl_conn, "invalid protocol");
        md_sock_close(ctrl_conn);
        return;
    }

    if (md_json_get_int64(req_json, req_len, "remote_port", &remote_port_i64) == 0) {
        if (remote_port_i64 < 0 || remote_port_i64 > 65535) {
            md_relay_port_tun_send_err(ctrl_conn, "invalid remote_port");
            md_sock_close(ctrl_conn);
            return;
        }
        remote_port = (uint16_t)remote_port_i64;
    }

    if (remote_port != 0 && remote_port == rs->bound_port) {
        md_relay_port_tun_send_err(ctrl_conn, "remote_port collides with relay port");
        md_sock_close(ctrl_conn);
        return;
    }

    tun = (md_relay_port_tun_t *)calloc(1, sizeof(*tun));
    if (tun == NULL) {
        md_relay_port_tun_send_err(ctrl_conn, "out of memory");
        md_sock_close(ctrl_conn);
        return;
    }
    tun->rs = rs;
    tun->ctrl_conn = ctrl_conn;
    tun->is_udp = is_udp;
    tun->pub_tcp = MD_INVALID_SOCK;
    tun->pub_udp = MD_INVALID_SOCK;
    md_mutex_init(&tun->ctrl_write_mu);
    md_mutex_init(&tun->mu);

    if (!is_udp) {
        tun->pub_tcp = md_tcp_listen(rs->cfg.bind_host, remote_port, &assigned_port);
        if (tun->pub_tcp == MD_INVALID_SOCK) {
            md_relay_port_tun_send_err(ctrl_conn, "failed to bind public tcp port");
            md_mutex_destroy(&tun->mu);
            md_mutex_destroy(&tun->ctrl_write_mu);
            free(tun);
            md_sock_close(ctrl_conn);
            return;
        }
    } else {
        tun->pub_udp = md_udp_bind(rs->cfg.bind_host, remote_port, 0, &assigned_port);
        if (tun->pub_udp == MD_INVALID_SOCK) {
            md_relay_port_tun_send_err(ctrl_conn, "failed to bind public udp port");
            md_mutex_destroy(&tun->mu);
            md_mutex_destroy(&tun->ctrl_write_mu);
            free(tun);
            md_sock_close(ctrl_conn);
            return;
        }
    }
    tun->assigned_port = assigned_port;

    snprintf(ok_json, sizeof(ok_json),
             "{\"ok\":true,\"assigned_port\":%u}", (unsigned)assigned_port);
    if (md_write_len16_json(ctrl_conn, ok_json) != 0) {
        if (tun->pub_tcp != MD_INVALID_SOCK) {
            md_sock_close(tun->pub_tcp);
        }
        if (tun->pub_udp != MD_INVALID_SOCK) {
            md_sock_close(tun->pub_udp);
        }
        md_mutex_destroy(&tun->mu);
        md_mutex_destroy(&tun->ctrl_write_mu);
        free(tun);
        md_sock_close(ctrl_conn);
        return;
    }

    md_relay_port_tun_track(rs, tun);

    if (md_thread_create(&tun->ingress_thread, md_relay_port_tun_ingress, tun) == 0) {
        tun->ingress_started = 1;
    }

    md_sock_set_timeout(ctrl_conn, MD_RELAY_PORT_TUN_TIMEOUT_MS);
    while (!md_relay_port_tun_is_stopped(tun)) {
        uint8_t cmd;
        if (md_sock_read_full(ctrl_conn, &cmd, 1) != 0) {
            break;
        }
        if (cmd == MD_RELAY_PORT_TUN_CTRL_PING) {
            uint8_t pong = MD_RELAY_PORT_TUN_CTRL_PONG;
            if (md_relay_write_locked(&tun->ctrl_write_mu, ctrl_conn, &pong, 1) != 0) {
                break;
            }
        } else if (cmd == MD_RELAY_PORT_TUN_CTRL_UDP_DATA) {
            uint8_t addr_len = 0;
            char addr[256];
            uint8_t dlen_hdr[2];
            uint16_t dlen;
            uint8_t *payload;

            if (md_sock_read_full(ctrl_conn, &addr_len, 1) != 0) {
                break;
            }
            if (addr_len == 0) {
                break;
            }
            if (md_sock_read_full(ctrl_conn, (uint8_t *)addr, addr_len) != 0) {
                break;
            }
            addr[addr_len] = '\0';
            if (md_sock_read_full(ctrl_conn, dlen_hdr, 2) != 0) {
                break;
            }
            dlen = md_be16_read(dlen_hdr);
            if (dlen == 0 || (uint32_t)dlen > MD_RELAY_MAX_UDP_PAYLOAD_LEN) {
                break;
            }
            payload = (uint8_t *)malloc(dlen);
            if (payload == NULL) {
                break;
            }
            if (md_sock_read_full(ctrl_conn, payload, dlen) != 0) {
                free(payload);
                break;
            }
            if (tun->is_udp && tun->pub_udp != MD_INVALID_SOCK) {
                (void)md_udp_sendto_str(tun->pub_udp, payload, dlen, addr);
            }
            free(payload);
        } else {
            break;
        }
    }

    md_mutex_lock(&tun->mu);
    tun->stop = 1;
    md_mutex_unlock(&tun->mu);

    md_relay_port_tun_untrack(rs, tun);

    if (tun->pub_tcp != MD_INVALID_SOCK) {
        md_sock_shutdown(tun->pub_tcp);
        md_sock_close(tun->pub_tcp);
        tun->pub_tcp = MD_INVALID_SOCK;
    }
    if (tun->pub_udp != MD_INVALID_SOCK) {
        md_sock_close(tun->pub_udp);
        tun->pub_udp = MD_INVALID_SOCK;
    }
    if (tun->ingress_started) {
        md_thread_join(tun->ingress_thread);
    }
    md_sock_close(ctrl_conn);
    md_mutex_destroy(&tun->mu);
    md_mutex_destroy(&tun->ctrl_write_mu);
    free(tun);
}


static int md_relay_cmp_pretty_id(const void *a, const void *b) {
    const char *sa = (const char *)a;
    const char *sb = (const char *)b;
    return strcmp(sa, sb);
}

static void md_relay_handle_query_devices(md_relay_server_t *rs,
                                          md_sock_t client_conn,
                                          const char *id_raw) {
    char target_norm[MD_RELAY_MAX_ID_LEN + 1];
    int has_target = 0;
    int target_online = 0;
    size_t online_count = 0u;
    size_t listed_count = 0u;
    char (*pretty_ids)[16] = NULL;
    char *json_buf = NULL;
    size_t json_cap = 8192u;
    size_t pos = 0u;
    int wrote;
    md_relay_host_t *cur;

    target_norm[0] = '\0';
    if (id_raw != NULL && id_raw[0] != '\0' && strcmp(id_raw, "*") != 0) {
        if (md_normalize_device_id(id_raw, target_norm, sizeof(target_norm)) == 0) {
            has_target = 1;
        }
    }

    pretty_ids = (char (*)[16])calloc(MD_RELAY_MAX_QUERY_HOSTS, sizeof(*pretty_ids));
    json_buf = (char *)malloc(json_cap);
    if (pretty_ids == NULL || json_buf == NULL) {
        free(pretty_ids);
        free(json_buf);
        md_sock_close(client_conn);
        return;
    }

    md_mutex_lock(&rs->mu);
    for (cur = rs->hosts; cur != NULL; cur = cur->next) {
        if (cur->removed || cur->device_id[0] == '\0') {
            continue;
        }
        if (has_target && strcmp(cur->device_id, target_norm) == 0) {
            target_online = 1;
        }
        if (listed_count < MD_RELAY_MAX_QUERY_HOSTS) {
            md_format_pretty_device_id(cur->device_id, pretty_ids[listed_count], sizeof(pretty_ids[listed_count]));
            listed_count++;
        }
        online_count++;
    }
    md_mutex_unlock(&rs->mu);

    if (listed_count > 1u) {
        qsort(pretty_ids, listed_count, sizeof(*pretty_ids), md_relay_cmp_pretty_id);
    }

    wrote = snprintf(json_buf, json_cap,
                     "{\"ok\":true,\"target_online\":%s,\"online_devices\":[",
                     target_online ? "true" : "false");
    if (wrote > 0 && (size_t)wrote < json_cap) {
        size_t i;
        pos = (size_t)wrote;
        for (i = 0u; i < listed_count; i++) {
            char esc[32];
            md_json_escape_str(pretty_ids[i], esc, sizeof(esc));
            wrote = snprintf(json_buf + pos, json_cap - pos, "%s\"%s\"",
                             (i > 0u) ? "," : "", esc);
            if (wrote < 0 || (size_t)wrote >= json_cap - pos) {
                break;
            }
            pos += (size_t)wrote;
        }
        wrote = snprintf(json_buf + pos, json_cap - pos,
                         "],\"online_count\":%lu}", (unsigned long)online_count);
        if (wrote > 0 && (size_t)wrote < json_cap - pos) {
            md_sock_set_timeout(client_conn, MD_RELAY_HANDSHAKE_TIMEOUT_MS);
            if (md_relay_send_status(client_conn, MD_RELAY_STATUS_OK) == 0) {
                (void)md_write_len16_json(client_conn, json_buf);
            }
        }
    }

    free(pretty_ids);
    free(json_buf);
    md_sock_close(client_conn);
}

/* ---------- Common TCP connection handshake ---------- */

static void *md_relay_handle_conn(void *arg) {
    md_relay_conn_arg_t *ca = (md_relay_conn_arg_t *)arg;
    md_relay_server_t *rs = ca->rs;
    md_sock_t sock = ca->sock;
    md_sock_err_t serr = MD_SOCK_OK;
    char peer[96];
    char hex_buf[36];
    uint8_t hdr[MD_RELAY_HDR_LEN];
    uint8_t role;
    uint8_t chal[MD_RELAY_CHAL_LEN];
    uint8_t raw_id_len = 0;
    uint8_t actual_id_len = 0;
    int has_host_key_bind = 0;
    char id_raw[MD_RELAY_MAX_ID_LEN + 1];
    uint8_t got_mac[MD_RELAY_MAC_LEN];
    uint8_t key_bind_ext[96];

    free(ca);
    memset(key_bind_ext, 0, sizeof(key_bind_ext));

    md_sock_get_peer_addr(sock, peer, sizeof(peer));
    md_sock_set_timeout(sock, MD_RELAY_HANDSHAKE_TIMEOUT_MS);

    /* Read 6B magic first so foreign protocols (< 7B) are logged accurately. */
    if (md_sock_read_full_ex(sock, hdr, MD_RELAY_MAGIC_LEN, &serr) != 0) {
        md_log_diag(2, "relay", "Peer %s disconnected before MRLY magic (%s)",
                    peer, md_sock_err_name(serr));
        md_sock_close(sock);
        md_relay_worker_leave(rs);
        return NULL;
    }
    if (memcmp(hdr, MD_RELAY_MAGIC, MD_RELAY_MAGIC_LEN) != 0) {
        const char *foreign = md_detect_foreign_wire_magic(hdr, MD_RELAY_MAGIC_LEN, 1);
        md_hex_prefix(hdr, MD_RELAY_MAGIC_LEN, MD_RELAY_MAGIC_LEN, hex_buf, sizeof(hex_buf));
        md_log_diag(1, "relay", "[MRLY-426] Rejecting non-MRLY greeting from %s: %s (bytes=%s)",
                    peer, foreign ? foreign : "unrecognized magic", hex_buf);
        md_sock_close(sock);
        md_relay_worker_leave(rs);
        return NULL;
    }
    if (md_sock_read_full_ex(sock, &hdr[6], 1U, &serr) != 0) {
        md_sock_close(sock);
        md_relay_worker_leave(rs);
        return NULL;
    }
    role = hdr[6];
    md_log_diag(2, "relay", "Accepted MRLY greeting from %s: role=%s (0x%02x)",
                peer, md_relay_role_name(role), (unsigned)role);

    if (md_rand_bytes(chal, sizeof(chal)) != 0 ||
        md_sock_write_full_ex(sock, chal, sizeof(chal), &serr) != 0) {
        md_sock_close(sock);
        md_relay_worker_leave(rs);
        return NULL;
    }

    if (md_sock_read_full_ex(sock, &raw_id_len, 1U, &serr) != 0) {
        md_sock_close(sock);
        md_relay_worker_leave(rs);
        return NULL;
    }
    /* Support Go Host Ed25519 key-bind flag (high bit 0x80 on REGISTER_HOST id_len). */
    has_host_key_bind = (role == MD_RELAY_ROLE_REGISTER_HOST && (raw_id_len & 0x80U) != 0U) ? 1 : 0;
    actual_id_len = has_host_key_bind ? (uint8_t)(raw_id_len & 0x7FU) : raw_id_len;
    if (actual_id_len < 1U || actual_id_len > MD_RELAY_MAX_ID_LEN) {
        md_log_diag(1, "relay", "[MRLY-400] Invalid id_len=%u (raw=0x%02x) from %s for role=%s",
                    (unsigned)actual_id_len, (unsigned)raw_id_len, peer, md_relay_role_name(role));
        (void)md_relay_send_status(sock, MD_RELAY_STATUS_BAD_REQUEST);
        md_sock_close(sock);
        md_relay_worker_leave(rs);
        return NULL;
    }
    if (md_sock_read_full_ex(sock, (uint8_t *)id_raw, actual_id_len, &serr) != 0) {
        md_sock_close(sock);
        md_relay_worker_leave(rs);
        return NULL;
    }
    id_raw[actual_id_len] = '\0';

    if (md_sock_read_full_ex(sock, got_mac, sizeof(got_mac), &serr) != 0) {
        md_sock_close(sock);
        md_relay_worker_leave(rs);
        return NULL;
    }
    if (has_host_key_bind) {
        if (md_sock_read_full_ex(sock, key_bind_ext, sizeof(key_bind_ext), &serr) != 0) {
            md_sock_close(sock);
            md_relay_worker_leave(rs);
            return NULL;
        }
        md_log_diag(2, "relay", "Received 96B Ed25519 host-key bind extension from %s for id=%s",
                    peer, id_raw);
    }

    if (rs->cfg.relay_token[0] != '\0') {
        uint8_t want_mac[MD_RELAY_MAC_LEN];
        md_compute_relay_token_mac(rs->cfg.relay_token, chal, role, id_raw, want_mac);
        if (!md_ct_memeq(got_mac, want_mac, MD_RELAY_MAC_LEN)) {
            md_log_diag(1, "relay", "[MRLY-401] Relay token HMAC verification failed for %s (role=%s, id='%s')",
                        peer, md_relay_role_name(role), id_raw);
            (void)md_relay_send_status(sock, MD_RELAY_STATUS_UNAUTHORIZED);
            md_sock_close(sock);
            md_relay_worker_leave(rs);
            return NULL;
        }
    }

    md_sock_set_timeout(sock, 0);

    switch (role) {
        case MD_RELAY_ROLE_REGISTER_HOST:
            md_relay_handle_register_host(rs, sock, chal, id_raw, has_host_key_bind, key_bind_ext);
            break;
        case MD_RELAY_ROLE_ACCEPT_SESSION:
        case MD_RELAY_ROLE_ACCEPT_P2P:
        case MD_RELAY_ROLE_ACCEPT_PORT_STREAM:
            md_relay_handle_accept_rendezvous(rs, sock, id_raw);
            break;
        case MD_RELAY_ROLE_CONNECT_CLIENT:
            md_relay_handle_connect_client(rs, sock, id_raw);
            break;
        case MD_RELAY_ROLE_CONNECT_P2P:
            md_relay_handle_connect_p2p(rs, sock, id_raw);
            break;
        case MD_RELAY_ROLE_REGISTER_PORT_TUNNEL:
            md_relay_handle_register_port_tunnel(rs, sock);
            break;
        case MD_RELAY_ROLE_QUERY_DEVICES:
            md_relay_handle_query_devices(rs, sock, id_raw);
            break;
        default:
            md_log_diag(1, "relay", "[MRLY-400] Unknown MRLY role 0x%02x from %s",
                        (unsigned)role, peer);
            (void)md_relay_send_status(sock, MD_RELAY_STATUS_BAD_REQUEST);
            md_sock_close(sock);
            break;
    }

    md_relay_worker_leave(rs);
    return NULL;
}

/* ---------- Listener & UDP STUN threads ---------- */

static void *md_relay_accept_loop(void *arg) {
    md_relay_server_t *rs = (md_relay_server_t *)arg;

    while (md_relay_is_running(rs)) {
        char peer[96];
        md_sock_t conn = md_tcp_accept(rs->tcp_listen, peer, sizeof(peer));
        md_relay_conn_arg_t *ca;

        if (conn == MD_INVALID_SOCK) {
            if (!md_relay_is_running(rs)) {
                break;
            }
            md_sleep_ms(10);
            continue;
        }

        ca = (md_relay_conn_arg_t *)malloc(sizeof(*ca));
        if (ca == NULL) {
            md_sock_close(conn);
            continue;
        }
        ca->rs = rs;
        ca->sock = conn;

        md_relay_worker_enter(rs);
        if (md_thread_create_detached(md_relay_handle_conn, ca) != 0) {
            md_relay_worker_leave(rs);
            free(ca);
            md_sock_close(conn);
        }
    }
    return NULL;
}

static void *md_relay_udp_stun_loop(void *arg) {
    md_relay_server_t *rs = (md_relay_server_t *)arg;
    uint8_t buf[256];
    uint8_t resp[MD_RELAY_UDP_STUN_REQ_LEN + 128];

    while (md_relay_is_running(rs)) {
        char sender_ep[128];
        int n = md_udp_recvfrom(rs->udp_sock, buf, sizeof(buf),
                                sender_ep, sizeof(sender_ep),
                                MD_RELAY_UDP_RECV_POLL_MS);
        if (n < 0) {
            if (!md_relay_is_running(rs)) {
                break;
            }
            continue;
        }
        if (n == (int)MD_RELAY_UDP_STUN_REQ_LEN &&
            buf[0] == 'M' && buf[1] == 'U' &&
            buf[2] == MD_RELAY_UDP_PKT_STUN_REQ) {
            size_t ep_len = strlen(sender_ep);
            if (ep_len > 0 && ep_len < 128u) {
                resp[0] = 'M';
                resp[1] = 'U';
                resp[2] = MD_RELAY_UDP_PKT_STUN_RESP;
                memcpy(resp + 3, buf + 3, 16);
                memcpy(resp + MD_RELAY_UDP_STUN_REQ_LEN, sender_ep, ep_len);
                (void)md_udp_sendto_str(rs->udp_sock, resp,
                                        MD_RELAY_UDP_STUN_REQ_LEN + ep_len,
                                        sender_ep);
            }
        }
    }
    return NULL;
}

/* ---------- Public API ---------- */

md_relay_server_t *md_relay_create(void) {
    md_relay_server_t *rs = (md_relay_server_t *)calloc(1, sizeof(*rs));
    if (rs == NULL) {
        return NULL;
    }
    md_mutex_init(&rs->mu);
    md_cond_init(&rs->workers_cv);
    rs->tcp_listen = MD_INVALID_SOCK;
    rs->udp_sock = MD_INVALID_SOCK;
    return rs;
}

int md_relay_start(md_relay_server_t *rs, const md_relay_config_t *cfg,
                   uint16_t *out_port) {
    md_relay_config_t eff;
    uint16_t bound = 0;

    if (rs == NULL) {
        return -1;
    }

    md_mutex_lock(&rs->mu);
    if (rs->running) {
        md_mutex_unlock(&rs->mu);
        return -1;
    }
    memset(&eff, 0, sizeof(eff));
    if (cfg != NULL) {
        eff = *cfg;
    } else {
        eff.port = MD_RELAY_DEFAULT_PORT;
        eff.enable_udp_stun = 1;
        eff.enable_port_tunnels = 1;
    }
    if (eff.bind_host[0] == '\0') {
        snprintf(eff.bind_host, sizeof(eff.bind_host), "%s", "0.0.0.0");
    }
    rs->cfg = eff;
    rs->tcp_listen = md_tcp_listen(rs->cfg.bind_host, rs->cfg.port, &bound);
    if (rs->tcp_listen == MD_INVALID_SOCK) {
        md_mutex_unlock(&rs->mu);
        return -1;
    }
    rs->bound_port = bound;
    rs->udp_enabled = 0;

    if (rs->cfg.enable_udp_stun) {
        uint16_t udp_bound = 0;
        rs->udp_sock = md_udp_bind(rs->cfg.bind_host, rs->bound_port, 0, &udp_bound);
        if (rs->udp_sock != MD_INVALID_SOCK) {
            rs->udp_enabled = 1;
        }
    }

    rs->running = 1;
    rs->accept_started = 0;
    rs->udp_started = 0;
    md_mutex_unlock(&rs->mu);

    if (md_thread_create(&rs->accept_thread, md_relay_accept_loop, rs) != 0) {
        md_relay_stop(rs);
        return -1;
    }
    rs->accept_started = 1;

    if (rs->udp_enabled) {
        if (md_thread_create(&rs->udp_thread, md_relay_udp_stun_loop, rs) == 0) {
            rs->udp_started = 1;
        }
    }

    if (out_port != NULL) {
        *out_port = rs->bound_port;
    }
    return 0;
}

void md_relay_stop(md_relay_server_t *rs) {
    md_sock_t tcp_ln;
    md_sock_t udp_s;
    int join_accept;
    int join_udp;
    md_relay_host_t *h;
    md_relay_pending_t *p;
    md_relay_port_tun_t *t;
    uint64_t deadline;

    if (rs == NULL) {
        return;
    }

    md_mutex_lock(&rs->mu);
    if (!rs->running && rs->tcp_listen == MD_INVALID_SOCK &&
        rs->udp_sock == MD_INVALID_SOCK) {
        md_mutex_unlock(&rs->mu);
        return;
    }
    rs->running = 0;
    tcp_ln = rs->tcp_listen;
    rs->tcp_listen = MD_INVALID_SOCK;
    udp_s = rs->udp_sock;
    rs->udp_sock = MD_INVALID_SOCK;
    join_accept = rs->accept_started;
    rs->accept_started = 0;
    join_udp = rs->udp_started;
    rs->udp_started = 0;

    for (h = rs->hosts; h != NULL; h = h->next) {
        md_sock_shutdown(h->sock);
    }
    for (p = rs->pending; p != NULL; p = p->next) {
        md_mutex_lock(&p->mu);
        p->cancelled = 1;
        md_cond_broadcast(&p->cv);
        md_mutex_unlock(&p->mu);
    }
    for (t = rs->tunnels; t != NULL; t = t->next) {
        md_mutex_lock(&t->mu);
        t->stop = 1;
        md_mutex_unlock(&t->mu);
        md_sock_shutdown(t->ctrl_conn);
        if (t->pub_tcp != MD_INVALID_SOCK) {
            md_sock_shutdown(t->pub_tcp);
        }
    }
    {
        md_relay_splice_node_t *sn;
        for (sn = rs->splices; sn != NULL; sn = sn->next) {
            md_sock_shutdown(sn->a);
            md_sock_shutdown(sn->b);
        }
    }
    md_mutex_unlock(&rs->mu);

    if (tcp_ln != MD_INVALID_SOCK) {
        md_sock_shutdown(tcp_ln);
        md_sock_close(tcp_ln);
    }
    if (udp_s != MD_INVALID_SOCK) {
        md_sock_shutdown(udp_s);
        md_sock_close(udp_s);
    }

    if (join_accept) {
        md_thread_join(rs->accept_thread);
    }
    if (join_udp) {
        md_thread_join(rs->udp_thread);
    }

    deadline = md_now_mono_ms() + MD_RELAY_STOP_WAIT_MS;
    md_mutex_lock(&rs->mu);
    while (rs->active_workers > 0) {
        uint64_t now = md_now_mono_ms();
        if (now >= deadline) {
            break;
        }
        (void)md_cond_timedwait_ms(&rs->workers_cv, &rs->mu, (int)(deadline - now));
    }
    md_mutex_unlock(&rs->mu);
}

void md_relay_destroy(md_relay_server_t *rs) {
    md_relay_owner_t *ow;
    if (rs == NULL) {
        return;
    }
    md_relay_stop(rs);
    ow = rs->owners;
    while (ow != NULL) {
        md_relay_owner_t *next = ow->next;
        free(ow);
        ow = next;
    }
    rs->owners = NULL;
    md_cond_destroy(&rs->workers_cv);
    md_mutex_destroy(&rs->mu);
    free(rs);
}

void md_relay_get_snapshot(md_relay_server_t *rs, md_relay_snapshot_t *out) {
    md_relay_host_t *h;
    uint32_t idx = 0;

    if (rs == NULL || out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));

    md_mutex_lock(&rs->mu);
    out->running = rs->running;
    out->bound_port = rs->bound_port;
    if (strchr(rs->cfg.bind_host, ':') != NULL) {
        snprintf(out->listen_addr, sizeof(out->listen_addr), "[%s]:%u",
                 rs->cfg.bind_host, (unsigned)rs->bound_port);
    } else {
        snprintf(out->listen_addr, sizeof(out->listen_addr), "%s:%u",
                 rs->cfg.bind_host, (unsigned)rs->bound_port);
    }
    out->udp_enabled = rs->udp_enabled;
    out->online_hosts = rs->online_hosts;
    out->active_sessions = rs->active_sessions;
    out->total_sessions = rs->total_sessions;
    out->p2p_sessions = rs->p2p_sessions;
    out->total_bytes_relayed = rs->total_bytes_relayed;
    out->active_port_tunnels = rs->active_port_tunnels;

    for (h = rs->hosts; h != NULL && idx < MD_RELAY_MAX_SNAP_HOSTS; h = h->next) {
        if (!h->removed) {
            size_t cap = sizeof(out->online_device_ids[idx]);
            size_t len = strlen(h->device_id);
            if (len >= cap) {
                len = cap - 1u;
            }
            memcpy(out->online_device_ids[idx], h->device_id, len);
            out->online_device_ids[idx][len] = '\0';
            idx++;
        }
    }
    md_mutex_unlock(&rs->mu);
}

int md_relay_query_devices_ex(const char *relay_host,
                              uint16_t relay_port,
                              const char *relay_token,
                              const char *check_device_id,
                              int *out_target_online,
                              char *out_json,
                              size_t out_json_cap,
                              md_proto_err_t *out_err) {
    char norm_id[MD_RELAY_MAX_ID_LEN + 1];
    const char *wire_id = "*";
    const char *tok = (relay_token != NULL) ? relay_token : "";
    md_sock_err_t serr = MD_SOCK_OK;
    md_proto_err_t perr = MD_PROTO_OK;
    md_sock_t sock;
    uint8_t status = 0u;
    char json_buf[8192];
    size_t json_len = 0u;
    int t_online = 0;

    if (out_err != NULL) {
        *out_err = MD_PROTO_OK;
    }
    if (out_target_online != NULL) {
        *out_target_online = 0;
    }
    if (out_json != NULL && out_json_cap > 0u) {
        out_json[0] = '\0';
    }
    if (relay_host == NULL || relay_host[0] == '\0' || relay_port == 0u) {
        if (out_err != NULL) {
            *out_err = MD_PROTO_ERR_RELAY_BAD_REQUEST;
        }
        return -1;
    }

    if (check_device_id != NULL && check_device_id[0] != '\0' && strcmp(check_device_id, "*") != 0) {
        if (md_normalize_device_id(check_device_id, norm_id, sizeof(norm_id)) == 0) {
            wire_id = norm_id;
        }
    }

    sock = md_tcp_dial_ex(relay_host, relay_port, 4000u, &serr);
    if (sock == MD_INVALID_SOCK) {
        perr = md_map_sock_err_to_proto(serr, 1);
        md_log_diag(1, "relay-query", "[%s] Failed dialing relay %s:%u: %s",
                    md_proto_err_code(perr), relay_host, (unsigned)relay_port, md_sock_err_name(serr));
        if (out_err != NULL) {
            *out_err = perr;
        }
        return -1;
    }
    md_sock_set_timeout(sock, 5000u);

    if (md_relay_client_handshake_ex(sock, tok, MD_RELAY_ROLE_QUERY_DEVICES, wire_id, &status, &perr) != 0) {
        md_sock_close(sock);
        if (out_err != NULL) {
            *out_err = perr;
        }
        if (status == MD_RELAY_STATUS_UNAUTHORIZED) {
            return -2;
        }
        return -1;
    }

    if (md_read_len16_json(sock, json_buf, sizeof(json_buf), &json_len) != 0) {
        md_sock_close(sock);
        if (out_err != NULL) {
            *out_err = MD_PROTO_ERR_RELAY_PROTOCOL_MISMATCH;
        }
        return -1;
    }
    md_sock_close(sock);

    if (md_json_get_bool(json_buf, json_len, "target_online", &t_online) == 0 && t_online) {
        if (out_target_online != NULL) {
            *out_target_online = 1;
        }
    }
    if (out_json != NULL && out_json_cap > 0u) {
        if (json_len + 1u > out_json_cap) {
            if (out_err != NULL) {
                *out_err = MD_PROTO_ERR_RELAY_BAD_REQUEST;
            }
            return -1;
        }
        memcpy(out_json, json_buf, json_len + 1u);
    }
    return 0;
}

int md_relay_query_devices(const char *relay_host,
                           uint16_t relay_port,
                           const char *relay_token,
                           const char *check_device_id,
                           int *out_target_online,
                           char *out_json,
                           size_t out_json_cap) {
    return md_relay_query_devices_ex(relay_host, relay_port, relay_token,
                                     check_device_id, out_target_online,
                                     out_json, out_json_cap, NULL);
}
