/*
 * mydesk_host.h - MRDP v1 controlled host agent and session multiplexer.
 *
 * MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#ifndef MYDESK_HOST_H
#define MYDESK_HOST_H

#include "mydesk_codec.h"
#include "mydesk_crypto.h"
#include "mydesk_os_backend.h"
#include "mydesk_plat.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MD_HOST_DEFAULT_PORT    21119
#define MD_LAN_DISCOVERY_PORT   21120
#define MD_VFS_MAX_READ_LEN     131072

typedef struct md_host_config {
    char bind_host[128];
    int direct_port;
    int relay_only;
    char relay_addr[256];
    char relay_token[256];
    char device_id_norm[32];
    char device_id_pretty[32];
    char access_password[128];
    char shared_root[512];
    int target_fps;
    md_quality_mode_t quality_mode;
    uint8_t default_perms;
    int single_viewer;
    int lan_discovery;
    int status_interval_sec;
} md_host_config_t;

typedef struct md_host_stats {
    int active_viewers;
    uint64_t total_sessions;
    uint64_t total_frames_sent;
    uint64_t total_bytes_sent;
    int relay_connected;
    char capture_backend[32];
    int screen_w;
    int screen_h;
} md_host_stats_t;

typedef struct md_viewer_sock_node {
    md_encconn_t               *ec;
    struct md_viewer_sock_node *next;
} md_viewer_sock_node_t;

typedef struct md_host {
    md_host_config_t cfg;
    md_capturer_t capturer;
    md_injector_t injector;

    md_sock_t listen_sock;
    md_sock_t lan_sock;
    md_sock_t relay_ctrl_sock;
    struct md_viewer_sock_node *viewer_socks;

    md_thread_t accept_thread;
    md_thread_t lan_thread;
    md_thread_t relay_thread;
    int accept_thread_started;
    int lan_thread_started;
    int relay_thread_started;

    volatile int stop_flag;
    int relay_connected;

    md_mutex_t lock;
    int active_viewers;
    uint64_t total_sessions;
    uint64_t total_frames_sent;
    uint64_t total_bytes_sent;

    /* Auth failure rate limiting */
    uint64_t auth_fail_ts[16];
    int auth_fail_count;
} md_host_t;

/*
 * Populates cfg with safe default values.
 */
void md_host_config_defaults(md_host_config_t *cfg);

/*
 * Initializes the host runtime (capturer, injector, device ID, password).
 */
int md_host_init(md_host_t *host, const md_host_config_t *cfg);

/*
 * Starts direct TCP listener, LAN discovery responder, and/or relay registration.
 */
int md_host_start(md_host_t *host);

/*
 * Signals all background threads to shut down and closes listeners.
 */
void md_host_stop(md_host_t *host);

/*
 * Joins background threads started by md_host_start().
 */
void md_host_wait(md_host_t *host);

/*
 * Releases all host resources.
 */
void md_host_free(md_host_t *host);

/*
 * Copies current runtime statistics safely under lock.
 */
void md_host_get_stats(md_host_t *host, md_host_stats_t *out);

/*
 * Directly serves a single MRDP v1 viewer on an already-connected socket.
 * Exposed for direct unit/integration testing and relay-dialed sessions.
 */
void md_host_serve_viewer_sock(md_host_t *host, md_sock_t sock);

#ifdef __cplusplus
}
#endif

#endif /* MYDESK_HOST_H */
