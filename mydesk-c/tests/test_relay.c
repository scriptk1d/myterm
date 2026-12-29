/*
 * test_relay.c - End-to-end verification suite for mydesk_relay (mrly v1).
 *
 * Copyright (c) 2026 scriptk1d
 * Licensed under the MIT AND LicenseRef-MITNC-1.0.
 */

#include "mydesk_relay.h"
#include "mydesk_plat.h"
#include "mydesk_crypto.h"
#include "mydesk_json.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hex_encode16(const uint8_t in[16], char out[33]) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < 16; i++) {
        out[i * 2] = hex[(in[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = hex[in[i] & 0x0Fu];
    }
    out[32] = '\0';
}

static md_sock_t relay_handshake(uint16_t port, uint8_t role, const char *id_str,
                                 const char *token, uint8_t *out_status) {
    md_sock_t s = md_tcp_dial("127.0.0.1", port, 3000);
    uint8_t hdr[7] = { 'M', 'R', 'L', 'Y', 0x00, 0x01, role };
    uint8_t chal[16];
    uint8_t id_len = (uint8_t)strlen(id_str);
    uint8_t mac[32];

    assert(s != MD_INVALID_SOCK);
    md_sock_set_timeout(s, 5000);
    assert(md_sock_write_full(s, hdr, sizeof(hdr)) == 0);
    assert(md_sock_read_full(s, chal, sizeof(chal)) == 0);
    assert(md_sock_write_full(s, &id_len, 1) == 0);
    assert(md_sock_write_full(s, (const uint8_t *)id_str, id_len) == 0);
    md_compute_relay_token_mac(token, chal, role, id_str, mac);
    assert(md_sock_write_full(s, mac, sizeof(mac)) == 0);
    if (out_status != NULL) {
        assert(md_sock_read_full(s, out_status, 1) == 0);
    }
    return s;
}

typedef struct host_relay_arg {
    uint16_t    port;
    const char *token;
    md_sock_t   ctrl;
    size_t      bytes_to_echo;
} host_relay_arg_t;

static void *host_tcp_splice_thread(void *arg) {
    host_relay_arg_t *ha = (host_relay_arg_t *)arg;
    uint8_t wake[17];
    char sid_hex[33];
    uint8_t status = 0;
    md_sock_t ds;
    uint8_t *buf;
    size_t total = 0;

    assert(md_sock_read_full(ha->ctrl, wake, sizeof(wake)) == 0);
    assert(wake[0] == MD_RELAY_CTRL_WAKE);
    hex_encode16(wake + 1, sid_hex);

    ds = relay_handshake(ha->port, MD_RELAY_ROLE_ACCEPT_SESSION, sid_hex,
                         ha->token, &status);
    assert(status == MD_RELAY_STATUS_OK);

    buf = (uint8_t *)malloc(65536);
    assert(buf != NULL);
    while (total < ha->bytes_to_echo) {
        int n = md_sock_read_some(ds, buf, 65536);
        assert(n > 0);
        assert(md_sock_write_full(ds, buf, (size_t)n) == 0);
        total += (size_t)n;
    }
    free(buf);
    md_sock_close(ds);
    return NULL;
}

typedef struct p2p_host_arg {
    uint16_t    port;
    const char *token;
    md_sock_t   ctrl;
    uint8_t     expected_decision;
    size_t      fallback_bytes;
} p2p_host_arg_t;

static void *host_p2p_thread(void *arg) {
    p2p_host_arg_t *pa = (p2p_host_arg_t *)arg;
    uint8_t op = 0;
    uint8_t sid[16];
    uint8_t len_hdr[2];
    uint16_t offer_len;
    char offer[256];
    char sid_hex[33];
    uint8_t status = 0;
    md_sock_t ds;
    const char *ans = "{\"cands\":[\"127.0.0.1:40002\"]}";
    uint16_t ans_len = (uint16_t)strlen(ans);
    uint8_t ans_hdr[2];
    uint8_t decision = 0;

    assert(md_sock_read_full(pa->ctrl, &op, 1) == 0);
    assert(op == MD_RELAY_CTRL_WAKE_P2P);
    assert(md_sock_read_full(pa->ctrl, sid, 16) == 0);
    assert(md_sock_read_full(pa->ctrl, len_hdr, 2) == 0);
    offer_len = md_be16_read(len_hdr);
    assert(offer_len < sizeof(offer));
    assert(md_sock_read_full(pa->ctrl, (uint8_t *)offer, offer_len) == 0);
    offer[offer_len] = '\0';
    assert(strstr(offer, "127.0.0.1:40001") != NULL);

    hex_encode16(sid, sid_hex);
    ds = relay_handshake(pa->port, MD_RELAY_ROLE_ACCEPT_P2P, sid_hex,
                         pa->token, &status);
    assert(status == MD_RELAY_STATUS_OK);

    md_be16_write(ans_hdr, ans_len);
    assert(md_sock_write_full(ds, ans_hdr, 2) == 0);
    assert(md_sock_write_full(ds, (const uint8_t *)ans, ans_len) == 0);

    assert(md_sock_read_full(ds, &decision, 1) == 0);
    assert(decision == pa->expected_decision);

    if (decision == MD_RELAY_P2P_COMMIT_FALLBACK_TCP) {
        uint8_t *buf = (uint8_t *)malloc(pa->fallback_bytes);
        assert(buf != NULL);
        assert(md_sock_read_full(ds, buf, pa->fallback_bytes) == 0);
        assert(md_sock_write_full(ds, buf, pa->fallback_bytes) == 0);
        free(buf);
    }
    md_sock_close(ds);
    return NULL;
}

typedef struct pt_tcp_host_arg {
    uint16_t    port;
    const char *token;
    md_sock_t   ctrl;
} pt_tcp_host_arg_t;

static void *pt_tcp_host_thread(void *arg) {
    pt_tcp_host_arg_t *pa = (pt_tcp_host_arg_t *)arg;
    uint8_t wake[17];
    char sid_hex[33];
    uint8_t status = 0;
    md_sock_t ds;
    uint8_t buf[64];

    assert(md_sock_read_full(pa->ctrl, wake, sizeof(wake)) == 0);
    assert(wake[0] == MD_RELAY_PORT_TUN_CTRL_OPEN_TCP);
    hex_encode16(wake + 1, sid_hex);

    ds = relay_handshake(pa->port, MD_RELAY_ROLE_ACCEPT_PORT_STREAM, sid_hex,
                         pa->token, &status);
    assert(status == MD_RELAY_STATUS_OK);

    assert(md_sock_read_full(ds, buf, 11) == 0);
    assert(memcmp(buf, "hello-tcp-!", 11) == 0);
    assert(md_sock_write_full(ds, (const uint8_t *)"world-tcp-!", 11) == 0);
    md_sock_close(ds);
    return NULL;
}

int main(void) {
    md_relay_server_t *rs;
    md_relay_config_t cfg;
    md_relay_snapshot_t snap;
    uint16_t port = 0;
    const char *token = "super-secret-relay-token";
    uint8_t status = 0;
    md_sock_t bad_s;
    md_sock_t host_ctrl;

    rs = md_relay_create();
    assert(rs != NULL);
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.bind_host, sizeof(cfg.bind_host), "%s", "127.0.0.1");
    cfg.port = 0; /* ephemeral */
    snprintf(cfg.relay_token, sizeof(cfg.relay_token), "%s", token);
    cfg.enable_udp_stun = 1;
    cfg.enable_port_tunnels = 1;
    cfg.max_sessions = 0;

    assert(md_relay_start(rs, &cfg, &port) == 0);
    assert(port > 0);
    printf("Relay started on 127.0.0.1:%u\n", (unsigned)port);

    /* Test 1: Auth challenge-response */
    bad_s = relay_handshake(port, MD_RELAY_ROLE_REGISTER_HOST, "abc123456",
                            "wrong-token", &status);
    assert(status == MD_RELAY_STATUS_UNAUTHORIZED);
    md_sock_close(bad_s);
    printf("[PASS] Test 1a: Wrong token rejected with 0x02\n");

    host_ctrl = relay_handshake(port, MD_RELAY_ROLE_REGISTER_HOST, "abc-123-456",
                                token, &status);
    assert(status == MD_RELAY_STATUS_OK);
    printf("[PASS] Test 1b: Valid token accepted with 0x01\n");

    /* Test 2a: Ping/Pong */
    {
        uint8_t ping = MD_RELAY_CTRL_PING;
        uint8_t pong = 0;
        assert(md_sock_write_full(host_ctrl, &ping, 1) == 0);
        assert(md_sock_read_full(host_ctrl, &pong, 1) == 0);
        assert(pong == MD_RELAY_CTRL_PONG);
        printf("[PASS] Test 2a: Host Ping/Pong (0x10/0x11)\n");
    }

    /* Test 2b: Pure TCP rendezvous + 1 MB full-duplex payload splicing */
    {
        const size_t payload_len = 1024u * 1024u;
        uint8_t *tx = (uint8_t *)malloc(payload_len);
        uint8_t *rx = (uint8_t *)malloc(payload_len);
        size_t i;
        host_relay_arg_t ha;
        md_thread_t ht;
        md_sock_t cli;
        uint8_t cli_status = 0;

        assert(tx != NULL && rx != NULL);
        for (i = 0; i < payload_len; i++) {
            tx[i] = (uint8_t)((i * 131u + 17u) & 0xFFu);
        }

        ha.port = port;
        ha.token = token;
        ha.ctrl = host_ctrl;
        ha.bytes_to_echo = payload_len;
        assert(md_thread_create(&ht, host_tcp_splice_thread, &ha) == 0);

        cli = relay_handshake(port, MD_RELAY_ROLE_CONNECT_CLIENT, "abc123456",
                              token, &cli_status);
        assert(cli_status == MD_RELAY_STATUS_OK);

        assert(md_sock_write_full(cli, tx, payload_len) == 0);
        assert(md_sock_read_full(cli, rx, payload_len) == 0);
        assert(memcmp(tx, rx, payload_len) == 0);

        md_sock_close(cli);
        md_thread_join(ht);
        free(tx);
        free(rx);
        printf("[PASS] Test 2b: Pure TCP rendezvous + 1 MB full-duplex splice\n");
    }

    /* Test 3a: P2P rendezvous with 0x01 UDP commit */
    {
        p2p_host_arg_t pa;
        md_thread_t pt;
        md_sock_t cli;
        uint8_t cli_status = 0;
        const char *offer = "{\"cands\":[\"127.0.0.1:40001\"]}";
        uint16_t olen = (uint16_t)strlen(offer);
        uint8_t ohdr[2];
        uint8_t sid[16];
        uint8_t ahdr[2];
        uint16_t alen;
        char ans[256];
        uint8_t commit = MD_RELAY_P2P_COMMIT_USE_UDP;

        pa.port = port;
        pa.token = token;
        pa.ctrl = host_ctrl;
        pa.expected_decision = MD_RELAY_P2P_COMMIT_USE_UDP;
        pa.fallback_bytes = 0;
        assert(md_thread_create(&pt, host_p2p_thread, &pa) == 0);

        cli = relay_handshake(port, MD_RELAY_ROLE_CONNECT_P2P, "abc123456",
                              token, &cli_status);
        assert(cli_status == MD_RELAY_STATUS_OK);
        md_be16_write(ohdr, olen);
        assert(md_sock_write_full(cli, ohdr, 2) == 0);
        assert(md_sock_write_full(cli, (const uint8_t *)offer, olen) == 0);

        assert(md_sock_read_full(cli, sid, 16) == 0);
        assert(md_sock_read_full(cli, ahdr, 2) == 0);
        alen = md_be16_read(ahdr);
        assert(alen < sizeof(ans));
        assert(md_sock_read_full(cli, (uint8_t *)ans, alen) == 0);
        ans[alen] = '\0';
        assert(strstr(ans, "127.0.0.1:40002") != NULL);

        assert(md_sock_write_full(cli, &commit, 1) == 0);
        md_sock_close(cli);
        md_thread_join(pt);
        printf("[PASS] Test 3a: P2P rendezvous + UDP commit (0x01)\n");
    }

    /* Test 3b: P2P rendezvous with 0x02 TCP fallback splicing */
    {
        const size_t fblen = 64u * 1024u;
        uint8_t *tx = (uint8_t *)malloc(fblen);
        uint8_t *rx = (uint8_t *)malloc(fblen);
        size_t i;
        p2p_host_arg_t pa;
        md_thread_t pt;
        md_sock_t cli;
        uint8_t cli_status = 0;
        const char *offer = "{\"cands\":[\"127.0.0.1:40001\"]}";
        uint16_t olen = (uint16_t)strlen(offer);
        uint8_t ohdr[2];
        uint8_t sid[16];
        uint8_t ahdr[2];
        uint16_t alen;
        char ans[256];
        uint8_t commit = MD_RELAY_P2P_COMMIT_FALLBACK_TCP;

        assert(tx != NULL && rx != NULL);
        for (i = 0; i < fblen; i++) {
            tx[i] = (uint8_t)((i * 73u + 5u) & 0xFFu);
        }

        pa.port = port;
        pa.token = token;
        pa.ctrl = host_ctrl;
        pa.expected_decision = MD_RELAY_P2P_COMMIT_FALLBACK_TCP;
        pa.fallback_bytes = fblen;
        assert(md_thread_create(&pt, host_p2p_thread, &pa) == 0);

        cli = relay_handshake(port, MD_RELAY_ROLE_CONNECT_P2P, "abc123456",
                              token, &cli_status);
        assert(cli_status == MD_RELAY_STATUS_OK);
        md_be16_write(ohdr, olen);
        assert(md_sock_write_full(cli, ohdr, 2) == 0);
        assert(md_sock_write_full(cli, (const uint8_t *)offer, olen) == 0);

        assert(md_sock_read_full(cli, sid, 16) == 0);
        assert(md_sock_read_full(cli, ahdr, 2) == 0);
        alen = md_be16_read(ahdr);
        assert(alen < sizeof(ans));
        assert(md_sock_read_full(cli, (uint8_t *)ans, alen) == 0);
        ans[alen] = '\0';
        assert(strstr(ans, "127.0.0.1:40002") != NULL);

        assert(md_sock_write_full(cli, &commit, 1) == 0);
        assert(md_sock_write_full(cli, tx, fblen) == 0);
        assert(md_sock_read_full(cli, rx, fblen) == 0);
        assert(memcmp(tx, rx, fblen) == 0);

        md_sock_close(cli);
        md_thread_join(pt);
        free(tx);
        free(rx);
        printf("[PASS] Test 3b: P2P rendezvous + TCP fallback splice (0x02)\n");
    }

    /* Test 4: Single-port UDP STUN */
    {
        uint16_t cli_udp_port = 0;
        md_sock_t us = md_udp_bind("127.0.0.1", 0, 0, &cli_udp_port);
        uint8_t req[19];
        uint8_t resp[128];
        char dest[64];
        char from[64];
        int n;

        assert(us != MD_INVALID_SOCK);
        req[0] = 'M';
        req[1] = 'U';
        req[2] = MD_RELAY_UDP_PKT_STUN_REQ;
        assert(md_rand_bytes(req + 3, 16) == 0);

        snprintf(dest, sizeof(dest), "127.0.0.1:%u", (unsigned)port);
        assert(md_udp_sendto_str(us, req, sizeof(req), dest) == 0);

        n = md_udp_recvfrom(us, resp, sizeof(resp) - 1, from, sizeof(from), 2000);
        assert(n > 19);
        assert(resp[0] == 'M' && resp[1] == 'U' && resp[2] == MD_RELAY_UDP_PKT_STUN_RESP);
        assert(memcmp(resp + 3, req + 3, 16) == 0);
        resp[n] = '\0';
        assert(strstr((const char *)(resp + 19), "127.0.0.1:") != NULL);
        printf("[PASS] Test 4: UDP STUN response -> %s\n", (const char *)(resp + 19));
        md_sock_close(us);
    }

    /* Test 5a: Public Raw TCP Port Penetration */
    {
        md_sock_t pt_ctrl;
        uint8_t pt_status = 0;
        char resp_json[256];
        size_t resp_len = 0;
        int ok = 0;
        int64_t assigned = 0;
        pt_tcp_host_arg_t pa;
        md_thread_t ht;
        md_sock_t ext;
        uint8_t rx[16];

        pt_ctrl = relay_handshake(port, MD_RELAY_ROLE_REGISTER_PORT_TUNNEL,
                                  "abc123456", token, &pt_status);
        assert(pt_status == MD_RELAY_STATUS_OK);
        assert(md_write_len16_json(pt_ctrl,
            "{\"name\":\"web\",\"protocol\":\"tcp\",\"remote_port\":0}") == 0);
        assert(md_read_len16_json(pt_ctrl, resp_json, sizeof(resp_json), &resp_len) == 0);
        assert(md_json_get_bool(resp_json, resp_len, "ok", &ok) == 0 && ok == 1);
        assert(md_json_get_int64(resp_json, resp_len, "assigned_port", &assigned) == 0 && assigned > 0);

        pa.port = port;
        pa.token = token;
        pa.ctrl = pt_ctrl;
        assert(md_thread_create(&ht, pt_tcp_host_thread, &pa) == 0);

        ext = md_tcp_dial("127.0.0.1", (uint16_t)assigned, 3000);
        assert(ext != MD_INVALID_SOCK);
        assert(md_sock_write_full(ext, (const uint8_t *)"hello-tcp-!", 11) == 0);
        assert(md_sock_read_full(ext, rx, 11) == 0);
        assert(memcmp(rx, "world-tcp-!", 11) == 0);

        md_sock_close(ext);
        md_thread_join(ht);
        md_sock_close(pt_ctrl);
        printf("[PASS] Test 5a: Public Raw TCP Port Penetration (port %lld)\n",
               (long long)assigned);
    }

    /* Test 5b: Public Raw UDP Port Penetration */
    {
        md_sock_t pt_ctrl;
        uint8_t pt_status = 0;
        char resp_json[256];
        size_t resp_len = 0;
        int ok = 0;
        int64_t assigned = 0;
        uint16_t ext_port = 0;
        md_sock_t ext_udp;
        char dest[64];
        uint8_t op = 0;
        uint8_t addr_len = 0;
        char sender[128];
        uint8_t dlen_hdr[2];
        uint16_t dlen = 0;
        uint8_t payload[64];
        uint8_t reply_pkt[256];
        char from[64];
        int n;

        pt_ctrl = relay_handshake(port, MD_RELAY_ROLE_REGISTER_PORT_TUNNEL,
                                  "abc123456", token, &pt_status);
        assert(pt_status == MD_RELAY_STATUS_OK);
        assert(md_write_len16_json(pt_ctrl,
            "{\"name\":\"dns\",\"protocol\":\"udp\",\"remote_port\":0}") == 0);
        assert(md_read_len16_json(pt_ctrl, resp_json, sizeof(resp_json), &resp_len) == 0);
        assert(md_json_get_bool(resp_json, resp_len, "ok", &ok) == 0 && ok == 1);
        assert(md_json_get_int64(resp_json, resp_len, "assigned_port", &assigned) == 0 && assigned > 0);

        ext_udp = md_udp_bind("127.0.0.1", 0, 0, &ext_port);
        assert(ext_udp != MD_INVALID_SOCK);
        snprintf(dest, sizeof(dest), "127.0.0.1:%u", (unsigned)assigned);
        assert(md_udp_sendto_str(ext_udp, (const uint8_t *)"ping-udp", 8, dest) == 0);

        assert(md_sock_read_full(pt_ctrl, &op, 1) == 0);
        assert(op == MD_RELAY_PORT_TUN_CTRL_UDP_DATA);
        assert(md_sock_read_full(pt_ctrl, &addr_len, 1) == 0);
        assert(addr_len > 0 && addr_len < sizeof(sender));
        assert(md_sock_read_full(pt_ctrl, (uint8_t *)sender, addr_len) == 0);
        sender[addr_len] = '\0';
        assert(md_sock_read_full(pt_ctrl, dlen_hdr, 2) == 0);
        dlen = md_be16_read(dlen_hdr);
        assert(dlen == 8);
        assert(md_sock_read_full(pt_ctrl, payload, dlen) == 0);
        assert(memcmp(payload, "ping-udp", 8) == 0);

        /* Echo back with modified payload */
        reply_pkt[0] = MD_RELAY_PORT_TUN_CTRL_UDP_DATA;
        reply_pkt[1] = addr_len;
        memcpy(reply_pkt + 2, sender, addr_len);
        md_be16_write(reply_pkt + 2 + addr_len, 8);
        memcpy(reply_pkt + 4 + addr_len, "pong-udp", 8);
        assert(md_sock_write_full(pt_ctrl, reply_pkt, 4u + addr_len + 8u) == 0);

        n = md_udp_recvfrom(ext_udp, payload, sizeof(payload), from, sizeof(from), 2000);
        assert(n == 8 && memcmp(payload, "pong-udp", 8) == 0);

        md_sock_close(ext_udp);
        md_sock_close(pt_ctrl);
        printf("[PASS] Test 5b: Public Raw UDP Port Penetration (port %lld)\n",
               (long long)assigned);
    }

    /* Test 6: Role 0x08 Authenticated Online Device-ID Discovery & Presence Query */
    {
        char qjson[4096];
        int target_online = -1;
        int rc;

        qjson[0] = '\0';
        rc = md_relay_query_devices("127.0.0.1", port, "wrong-token",
                                    "abc-123-456", &target_online, qjson, sizeof(qjson));
        assert(rc == -2);
        assert(target_online == 0);
        assert(qjson[0] == '\0');

        /* Register a numeric 9-digit device ID as well to verify canonical sorting & formatting */
        {
            uint8_t st2 = 0;
            md_sock_t h2 = relay_handshake(port, MD_RELAY_ROLE_REGISTER_HOST, "804-612-937",
                                           token, &st2);
            assert(st2 == MD_RELAY_STATUS_OK);

            rc = md_relay_query_devices("127.0.0.1", port, token,
                                        "804-612-937", &target_online, qjson, sizeof(qjson));
            assert(rc == 0);
            assert(target_online == 1);
            assert(strstr(qjson, "\"ok\":true") != NULL);
            assert(strstr(qjson, "\"target_online\":true") != NULL);
            assert(strstr(qjson, "\"804-612-937\"") != NULL);
            assert(strstr(qjson, "\"online_count\":2") != NULL);

            rc = md_relay_query_devices("127.0.0.1", port, token,
                                        "999-888-777", &target_online, qjson, sizeof(qjson));
            assert(rc == 0);
            assert(target_online == 0);
            assert(strstr(qjson, "\"target_online\":false") != NULL);

            rc = md_relay_query_devices("127.0.0.1", port, token,
                                        NULL, &target_online, qjson, sizeof(qjson));
            assert(rc == 0);
            assert(target_online == 0);
            assert(strstr(qjson, "\"804-612-937\"") != NULL);

            md_sock_close(h2);
            md_sleep_ms(60);
        }
        printf("[PASS] Test 6: Role 0x08 Authenticated Online Device-ID Discovery & Presence Query\n");
    }

    md_relay_get_snapshot(rs, &snap);
    printf("Snapshot: running=%d listen=%s udp=%d online_hosts=%u total_sessions=%llu p2p_sessions=%llu bytes_relayed=%llu\n",
           snap.running, snap.listen_addr, snap.udp_enabled,
           snap.online_hosts, (unsigned long long)snap.total_sessions,
           (unsigned long long)snap.p2p_sessions,
           (unsigned long long)snap.total_bytes_relayed);
    assert(snap.online_hosts == 1);
    assert(snap.total_sessions >= 4);
    assert(snap.p2p_sessions == 1);
    assert(snap.total_bytes_relayed >= (1024u * 1024u * 2u));

    /* Test 6b: Exhaustive MRLY Error Branches (0x03 OFFLINE, 0x05 BAD_REQUEST, 0x08 SESSION_GONE, Go 0x80 key-bind, 0x06 SESSION_LIMIT) */
    {
        uint8_t st = 0;
        md_proto_err_t perr = MD_PROTO_OK;
        md_sock_t s;

        /* 0x03 HOST_OFFLINE -> MRLY-404 */
        s = md_tcp_dial("127.0.0.1", port, 3000);
        assert(s != MD_INVALID_SOCK);
        assert(md_relay_client_handshake_ex(s, token, MD_RELAY_ROLE_CONNECT_CLIENT, "999888777", &st, &perr) != 0);
        assert(st == MD_RELAY_STATUS_HOST_OFFLINE && perr == MD_PROTO_ERR_RELAY_HOST_OFFLINE);
        md_sock_close(s);

        /* 0x05 BAD_REQUEST on unknown role 0xFE -> MRLY-400 */
        s = relay_handshake(port, 0xFEu, "abc123456", token, &st);
        assert(st == MD_RELAY_STATUS_BAD_REQUEST);
        md_sock_close(s);

        /* 0x05 BAD_REQUEST on malformed sid in ACCEPT_SESSION */
        s = relay_handshake(port, MD_RELAY_ROLE_ACCEPT_SESSION, "not-a-32-hex-sid", token, &st);
        assert(st == MD_RELAY_STATUS_BAD_REQUEST);
        md_sock_close(s);

        /* 0x08 SESSION_GONE on unknown/expired 32-hex sid in ACCEPT_SESSION -> MRLY-410 */
        s = md_tcp_dial("127.0.0.1", port, 3000);
        assert(s != MD_INVALID_SOCK);
        assert(md_relay_client_handshake_ex(s, token, MD_RELAY_ROLE_ACCEPT_SESSION,
                                            "00112233445566778899aabbccddeeff", &st, &perr) != 0);
        assert(st == MD_RELAY_STATUS_SESSION_GONE && perr == MD_PROTO_ERR_RELAY_SESSION_GONE);
        md_sock_close(s);

        /* Go Host 0x80 Ed25519 key-bind 96B extension: invalid sig rejected with 0x02, valid sig pinned, hijack rejected with 0x07, matching reconnect accepted with 0x01 */
        {
            static const uint8_t seed_a[32] = {
                0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
            };
            static const uint8_t seed_b[32] = {
                0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
                0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8,
                0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8,
                0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8
            };
            uint8_t pub_a[32], pub_b[32];
            const char *gid = "777666555";
            uint8_t ghdr[7] = { 'M', 'R', 'L', 'Y', 0x00, 0x01, MD_RELAY_ROLE_REGISTER_HOST };
            uint8_t raw_len = (uint8_t)(strlen(gid) | 0x80u);
            uint8_t gchal[16], gmac[32], key_ext[96], msg[15 + 16 + 9], gst = 0;
            md_sock_t gs_bad, gs_a, gs_b, gs_unpin, gs_a2;

            md_ed25519_public_from_seed(pub_a, seed_a);
            md_ed25519_public_from_seed(pub_b, seed_b);

            /* 1) Invalid Ed25519 signature -> 0x02 UNAUTHORIZED */
            gs_bad = md_tcp_dial("127.0.0.1", port, 3000);
            assert(gs_bad != MD_INVALID_SOCK);
            memset(key_ext, 0x42, sizeof(key_ext));
            assert(md_sock_write_full(gs_bad, ghdr, sizeof(ghdr)) == 0);
            assert(md_sock_read_full(gs_bad, gchal, sizeof(gchal)) == 0);
            md_compute_relay_token_mac(token, gchal, MD_RELAY_ROLE_REGISTER_HOST, gid, gmac);
            assert(md_sock_write_full(gs_bad, &raw_len, 1) == 0);
            assert(md_sock_write_full(gs_bad, (const uint8_t *)gid, strlen(gid)) == 0);
            assert(md_sock_write_full(gs_bad, gmac, sizeof(gmac)) == 0);
            assert(md_sock_write_full(gs_bad, key_ext, sizeof(key_ext)) == 0);
            assert(md_sock_read_full(gs_bad, &gst, 1) == 0);
            assert(gst == MD_RELAY_STATUS_UNAUTHORIZED);
            md_sock_close(gs_bad);

            /* 2) Valid Ed25519 signature from Host A -> 0x01 OK (pins device_id) */
            gs_a = md_tcp_dial("127.0.0.1", port, 3000);
            assert(gs_a != MD_INVALID_SOCK);
            assert(md_sock_write_full(gs_a, ghdr, sizeof(ghdr)) == 0);
            assert(md_sock_read_full(gs_a, gchal, sizeof(gchal)) == 0);
            md_compute_relay_token_mac(token, gchal, MD_RELAY_ROLE_REGISTER_HOST, gid, gmac);
            memcpy(msg, "MRLY-HOST-BIND:", 15);
            memcpy(msg + 15, gchal, 16);
            memcpy(msg + 31, gid, 9);
            memcpy(key_ext, pub_a, 32);
            md_ed25519_sign(key_ext + 32, msg, sizeof(msg), seed_a, pub_a);
            assert(md_sock_write_full(gs_a, &raw_len, 1) == 0);
            assert(md_sock_write_full(gs_a, (const uint8_t *)gid, strlen(gid)) == 0);
            assert(md_sock_write_full(gs_a, gmac, sizeof(gmac)) == 0);
            assert(md_sock_write_full(gs_a, key_ext, sizeof(key_ext)) == 0);
            assert(md_sock_read_full(gs_a, &gst, 1) == 0);
            assert(gst == MD_RELAY_STATUS_OK);

            /* 3) Hijack from Host B with different Ed25519 key -> 0x07 DEVICE_CONFLICT */
            gs_b = md_tcp_dial("127.0.0.1", port, 3000);
            assert(gs_b != MD_INVALID_SOCK);
            assert(md_sock_write_full(gs_b, ghdr, sizeof(ghdr)) == 0);
            assert(md_sock_read_full(gs_b, gchal, sizeof(gchal)) == 0);
            md_compute_relay_token_mac(token, gchal, MD_RELAY_ROLE_REGISTER_HOST, gid, gmac);
            memcpy(msg, "MRLY-HOST-BIND:", 15);
            memcpy(msg + 15, gchal, 16);
            memcpy(msg + 31, gid, 9);
            memcpy(key_ext, pub_b, 32);
            md_ed25519_sign(key_ext + 32, msg, sizeof(msg), seed_b, pub_b);
            assert(md_sock_write_full(gs_b, &raw_len, 1) == 0);
            assert(md_sock_write_full(gs_b, (const uint8_t *)gid, strlen(gid)) == 0);
            assert(md_sock_write_full(gs_b, gmac, sizeof(gmac)) == 0);
            assert(md_sock_write_full(gs_b, key_ext, sizeof(key_ext)) == 0);
            assert(md_sock_read_full(gs_b, &gst, 1) == 0);
            assert(gst == MD_RELAY_STATUS_DEVICE_CONFLICT);
            md_sock_close(gs_b);

            /* 4) Hijack attempt without 0x80 key-bind on pinned device -> 0x07 DEVICE_CONFLICT */
            gs_unpin = relay_handshake(port, MD_RELAY_ROLE_REGISTER_HOST, gid, token, &gst);
            assert(gst == MD_RELAY_STATUS_DEVICE_CONFLICT);
            md_sock_close(gs_unpin);

            /* Verify Host A control socket is still alive (PING/PONG) */
            {
                uint8_t ping = MD_RELAY_CTRL_PING, pong = 0;
                assert(md_sock_write_full(gs_a, &ping, 1) == 0);
                assert(md_sock_read_full(gs_a, &pong, 1) == 0);
                assert(pong == MD_RELAY_CTRL_PONG);
            }

            /* 5) Legitimate reconnect from Host A with matching Ed25519 key -> 0x01 OK */
            gs_a2 = md_tcp_dial("127.0.0.1", port, 3000);
            assert(gs_a2 != MD_INVALID_SOCK);
            assert(md_sock_write_full(gs_a2, ghdr, sizeof(ghdr)) == 0);
            assert(md_sock_read_full(gs_a2, gchal, sizeof(gchal)) == 0);
            md_compute_relay_token_mac(token, gchal, MD_RELAY_ROLE_REGISTER_HOST, gid, gmac);
            memcpy(msg, "MRLY-HOST-BIND:", 15);
            memcpy(msg + 15, gchal, 16);
            memcpy(msg + 31, gid, 9);
            memcpy(key_ext, pub_a, 32);
            md_ed25519_sign(key_ext + 32, msg, sizeof(msg), seed_a, pub_a);
            assert(md_sock_write_full(gs_a2, &raw_len, 1) == 0);
            assert(md_sock_write_full(gs_a2, (const uint8_t *)gid, strlen(gid)) == 0);
            assert(md_sock_write_full(gs_a2, gmac, sizeof(gmac)) == 0);
            assert(md_sock_write_full(gs_a2, key_ext, sizeof(key_ext)) == 0);
            assert(md_sock_read_full(gs_a2, &gst, 1) == 0);
            assert(gst == MD_RELAY_STATUS_OK);

            md_sock_close(gs_a);
            md_sock_close(gs_a2);
            md_sleep_ms(40);

            /* 6) Live unpinned host hijack rejection -> 0x07 DEVICE_CONFLICT while Host A is online */
            {
                md_sock_t ua, ub;
                uint8_t ust = 0;
                uint8_t ping = MD_RELAY_CTRL_PING, pong = 0;
                ua = relay_handshake(port, MD_RELAY_ROLE_REGISTER_HOST, "444333222", token, &ust);
                assert(ust == MD_RELAY_STATUS_OK);
                ub = relay_handshake(port, MD_RELAY_ROLE_REGISTER_HOST, "444333222", token, &ust);
                assert(ust == MD_RELAY_STATUS_DEVICE_CONFLICT);
                md_sock_close(ub);
                assert(md_sock_write_full(ua, &ping, 1) == 0);
                assert(md_sock_read_full(ua, &pong, 1) == 0);
                assert(pong == MD_RELAY_CTRL_PONG);
                md_sock_close(ua);
                md_sleep_ms(40);
            }
        }

        /* 0x06 SESSION_LIMIT when max_sessions=1 is saturated -> MRLY-503 */
        {
            md_relay_server_t *rs_lim = md_relay_create();
            md_relay_config_t lcfg;
            uint16_t lport = 0;
            md_sock_t lh, lc1, lc2;
            host_relay_arg_t lha;
            md_thread_t lht;
            uint8_t lst = 0;
            md_proto_err_t lerr = MD_PROTO_OK;

            memset(&lcfg, 0, sizeof(lcfg));
            snprintf(lcfg.bind_host, sizeof(lcfg.bind_host), "%s", "127.0.0.1");
            lcfg.port = 0;
            snprintf(lcfg.relay_token, sizeof(lcfg.relay_token), "%s", token);
            lcfg.max_sessions = 1;
            assert(md_relay_start(rs_lim, &lcfg, &lport) == 0);

            lh = relay_handshake(lport, MD_RELAY_ROLE_REGISTER_HOST, "111222333", token, &lst);
            assert(lst == MD_RELAY_STATUS_OK);

            lha.port = lport;
            lha.token = token;
            lha.ctrl = lh;
            lha.bytes_to_echo = 4;
            assert(md_thread_create(&lht, host_tcp_splice_thread, &lha) == 0);

            lc1 = relay_handshake(lport, MD_RELAY_ROLE_CONNECT_CLIENT, "111222333", token, &lst);
            assert(lst == MD_RELAY_STATUS_OK);

            /* While session 1 is active, session 2 must get 0x06 SESSION_LIMIT (MRLY-503), NOT silent EOF! */
            lc2 = md_tcp_dial("127.0.0.1", lport, 3000);
            assert(md_relay_client_handshake_ex(lc2, token, MD_RELAY_ROLE_CONNECT_CLIENT, "111222333", &lst, &lerr) != 0);
            assert(lst == MD_RELAY_STATUS_SESSION_LIMIT && lerr == MD_PROTO_ERR_RELAY_SESSION_LIMIT);
            md_sock_close(lc2);

            /* Also CONNECT_P2P must get 0x06 SESSION_LIMIT (MRLY-503) */
            lc2 = md_tcp_dial("127.0.0.1", lport, 3000);
            assert(md_relay_client_handshake_ex(lc2, token, MD_RELAY_ROLE_CONNECT_P2P, "111222333", &lst, &lerr) != 0);
            assert(lst == MD_RELAY_STATUS_SESSION_LIMIT && lerr == MD_PROTO_ERR_RELAY_SESSION_LIMIT);
            md_sock_close(lc2);

            {
                uint8_t rx4[4];
                assert(md_sock_write_full(lc1, (const uint8_t *)"ping", 4) == 0);
                assert(md_sock_read_full(lc1, rx4, 4) == 0);
            }
            md_sock_close(lc1);
            md_thread_join(lht);
            md_sock_close(lh);
            md_relay_stop(rs_lim);
            md_relay_destroy(rs_lim);
        }
        printf("[PASS] Test 6b: Exhaustive MRLY status codes (0x03/0x05/0x06/0x08) & Go 0x80 key-bind\n");
    }

    /* Test 6c: CONNECT_P2P wake timeout sends wire status 0x04 (MD_RELAY_STATUS_TIMEOUT) instead of EOF */
    {
        uint8_t st = 0;
        md_sock_t pcli = relay_handshake(port, MD_RELAY_ROLE_CONNECT_P2P, "abc123456", token, &st);
        const char *offer = "{\"cands\":[\"127.0.0.1:49999\"]}";
        uint16_t olen = (uint16_t)strlen(offer);
        uint8_t ohdr[2];
        uint8_t resp = 0;
        int n;
        assert(st == MD_RELAY_STATUS_OK);
        md_sock_set_timeout(pcli, 12000U);
        md_be16_write(ohdr, olen);
        assert(md_sock_write_full(pcli, ohdr, 2) == 0);
        assert(md_sock_write_full(pcli, (const uint8_t *)offer, olen) == 0);
        /* host_ctrl receives and intentionally ignores MD_RELAY_CTRL_WAKE_P2P; drain it so Test 7 observes EOF. */
        {
            uint8_t wake_op = 0, wake_sid[16], wlen_hdr[2], woffer[64];
            uint16_t wlen;
            assert(md_sock_read_full(host_ctrl, &wake_op, 1U) == 0 && wake_op == MD_RELAY_CTRL_WAKE_P2P);
            assert(md_sock_read_full(host_ctrl, wake_sid, sizeof(wake_sid)) == 0);
            assert(md_sock_read_full(host_ctrl, wlen_hdr, 2U) == 0);
            wlen = md_be16_read(wlen_hdr);
            assert(wlen == olen && wlen <= sizeof(woffer));
            assert(md_sock_read_full(host_ctrl, woffer, wlen) == 0);
        }
        n = md_sock_read_some(pcli, &resp, 1U);
        assert(n == 1 && resp == MD_RELAY_STATUS_TIMEOUT);
        md_sock_close(pcli);
        printf("[PASS] Test 6c: CONNECT_P2P wake timeout returned 0x04 (MD_RELAY_STATUS_TIMEOUT)\n");
    }

    /* Test 7: md_relay_stop() delivers immediate EOF (<= 100 ms) to parked role 0x01 host */
    {
        uint64_t t0_ms = md_now_mono_ms();
        uint64_t elapsed_ms;
        uint8_t b = 0;
        int n;
        md_sock_set_timeout(host_ctrl, 1000U);
        md_relay_stop(rs);
        n = md_sock_read_some(host_ctrl, &b, 1U);
        elapsed_ms = md_now_mono_ms() - t0_ms;
        assert(n <= 0);
        assert(elapsed_ms <= 100U);
        printf("[PASS] Test 7: md_relay_stop() delivered immediate EOF to parked host in %llu ms\n",
               (unsigned long long)elapsed_ms);
    }

    md_sock_close(host_ctrl);
    md_relay_destroy(rs);
    printf("ALL RELAY TESTS PASSED!\n");
    return 0;
}
