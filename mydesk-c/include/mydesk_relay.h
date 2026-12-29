/*
 * mydesk_relay.h - Public NAT Traversal Relay Server (mrly v1)
 *
 * Copyright (c) 2026 scriptk1d
 * Licensed under the MIT AND LicenseRef-MITNC-1.0.
 */

#ifndef MYDESK_RELAY_H
#define MYDESK_RELAY_H

#include "mydesk_crypto.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MD_RELAY_MAGIC_LEN            6u
#define MD_RELAY_HDR_LEN              7u
#define MD_RELAY_CHAL_LEN             16u
#define MD_RELAY_SID_LEN              16u
#define MD_RELAY_MAC_LEN              32u
#define MD_RELAY_MAX_ID_LEN           64u
#define MD_RELAY_DEFAULT_PORT         21118u
#define MD_RELAY_MAX_P2P_BUNDLE_LEN   32768u
#define MD_RELAY_MAX_UDP_PAYLOAD_LEN  65507u
#define MD_RELAY_SPLICE_BUF_SIZE      65536u
#define MD_RELAY_MAX_SNAP_HOSTS       32u
#define MD_RELAY_MAX_QUERY_HOSTS      256u
#define MD_RELAY_UDP_STUN_REQ_LEN     19u

typedef struct md_relay_config {
    char     bind_host[64];
    uint16_t port;                /* Default 21118; 0 = ephemeral. */
    char     relay_token[128];
    int      enable_udp_stun;     /* Default 1. */
    int      enable_port_tunnels; /* Default 1. */
    uint32_t max_sessions;        /* 0 = unlimited. */
} md_relay_config_t;

typedef struct md_relay_snapshot {
    int      running;
    char     listen_addr[96];
    uint16_t bound_port;
    int      udp_enabled;
    uint32_t online_hosts;
    int64_t  active_sessions;
    uint64_t total_sessions;
    uint64_t p2p_sessions;
    uint64_t total_bytes_relayed;
    uint32_t active_port_tunnels;
    char     online_device_ids[32][16];
} md_relay_snapshot_t;

typedef struct md_relay_server md_relay_server_t;

md_relay_server_t *md_relay_create(void);
int md_relay_start(md_relay_server_t *rs, const md_relay_config_t *cfg, uint16_t *out_port);
void md_relay_stop(md_relay_server_t *rs);
void md_relay_destroy(md_relay_server_t *rs);
void md_relay_get_snapshot(md_relay_server_t *rs, md_relay_snapshot_t *out);

/* Authenticated MRLY v1 role 0x08 online device-ID discovery and presence query.
 * Returns 0 on success, -2 on unauthorized token (0x02), -1 on I/O or framing error. */
int md_relay_query_devices(const char *relay_host,
                           uint16_t relay_port,
                           const char *relay_token,
                           const char *check_device_id,
                           int *out_target_online,
                           char *out_json,
                           size_t out_json_cap);

int md_relay_query_devices_ex(const char *relay_host,
                              uint16_t relay_port,
                              const char *relay_token,
                              const char *check_device_id,
                              int *out_target_online,
                              char *out_json,
                              size_t out_json_cap,
                              md_proto_err_t *out_err);

#ifdef __cplusplus
}
#endif

#endif /* MYDESK_RELAY_H */
