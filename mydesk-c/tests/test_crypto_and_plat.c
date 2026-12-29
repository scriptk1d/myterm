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

#include "mydesk_crypto.h"
#include "mydesk_json.h"
#include "mydesk_plat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check_bytes(const char *name, const uint8_t *got, const uint8_t *exp, size_t len) {
    if (memcmp(got, exp, len) != 0) {
        fprintf(stderr, "FAIL: %s\n", name);
        fprintf(stderr, "  got: ");
        for (size_t i = 0; i < len; i++) fprintf(stderr, "%02x", got[i]);
        fprintf(stderr, "\n  exp: ");
        for (size_t i = 0; i < len; i++) fprintf(stderr, "%02x", exp[i]);
        fprintf(stderr, "\n");
        failures++;
    } else {
        printf("PASS: %s\n", name);
    }
}

static void check_true(const char *name, int cond) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    } else {
        printf("PASS: %s\n", name);
    }
}

static int test_rfc7748_x25519(void) {
    static const uint8_t alice_priv[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    static const uint8_t alice_pub_exp[32] = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
        0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
        0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
    };
    static const uint8_t bob_priv[32] = {
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b,
        0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e, 0xe6,
        0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd,
        0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88, 0xe0, 0xeb
    };
    static const uint8_t bob_pub_exp[32] = {
        0xde, 0x9e, 0xdb, 0x7d, 0x7b, 0x7d, 0xc1, 0xb4,
        0xd3, 0x5b, 0x61, 0xc2, 0xec, 0xe4, 0x35, 0x37,
        0x3f, 0x83, 0x43, 0xc8, 0x5b, 0x78, 0x67, 0x4d,
        0xad, 0xfc, 0x7e, 0x14, 0x6f, 0x88, 0x2b, 0x4f
    };
    static const uint8_t shared_exp[32] = {
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
        0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
        0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
        0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42
    };

    uint8_t alice_pub[32], bob_pub[32], shared_ab[32], shared_ba[32];
    md_x25519_base(alice_pub, alice_priv);
    md_x25519_base(bob_pub, bob_priv);
    check_bytes("RFC 7748 X25519 alice_pub", alice_pub, alice_pub_exp, 32);
    check_bytes("RFC 7748 X25519 bob_pub", bob_pub, bob_pub_exp, 32);

    int rc1 = md_x25519(shared_ab, alice_priv, bob_pub);
    int rc2 = md_x25519(shared_ba, bob_priv, alice_pub);
    check_true("RFC 7748 X25519 rc", rc1 == 0 && rc2 == 0);
    check_bytes("RFC 7748 X25519 shared_ab", shared_ab, shared_exp, 32);
    check_bytes("RFC 7748 X25519 shared_ba", shared_ba, shared_exp, 32);

    /* Low-order zero point must be rejected */
    uint8_t zero_peer[32];
    uint8_t zero_out[32];
    memset(zero_peer, 0, sizeof(zero_peer));
    check_true("RFC 7748 X25519 reject zero peer", md_x25519(zero_out, alice_priv, zero_peer) == -1);
    return 0;
}

static void test_rfc8439_chacha20_poly1305(void) {
    static const uint8_t key[32] = {
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
        0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
        0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
    };
    static const uint8_t nonce[12] = {
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43,
        0x44, 0x45, 0x46, 0x47
    };
    static const uint8_t aad[12] = {
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3,
        0xc4, 0xc5, 0xc6, 0xc7
    };
    static const char plaintext[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    static const uint8_t cipher_exp[114] = {
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb,
        0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2,
        0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe,
        0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee, 0x62, 0xd6,
        0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12,
        0x82, 0xfa, 0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b,
        0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
        0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36,
        0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c,
        0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58,
        0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94,
        0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc,
        0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d,
        0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
        0x61, 0x16
    };
    static const uint8_t tag_exp[16] = {
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a,
        0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91
    };

    size_t plen = sizeof(plaintext) - 1U;
    uint8_t cipher[114];
    uint8_t tag[16];
    uint8_t dec[114];

    md_chacha20_poly1305_seal(key, nonce, aad, sizeof(aad),
                              (const uint8_t *)plaintext, plen,
                              cipher, tag);
    check_bytes("RFC 8439 ciphertext", cipher, cipher_exp, plen);
    check_bytes("RFC 8439 tag", tag, tag_exp, 16);

    int open_ok = md_chacha20_poly1305_open(key, nonce, aad, sizeof(aad),
                                            cipher, plen, tag, dec);
    check_true("RFC 8439 open valid", open_ok == 0);
    check_bytes("RFC 8439 decrypted", dec, (const uint8_t *)plaintext, plen);

    tag[0] ^= 0x01U;
    int open_bad = md_chacha20_poly1305_open(key, nonce, aad, sizeof(aad),
                                             cipher, plen, tag, dec);
    check_true("RFC 8439 open tampered tag rejected", open_bad == -1);
}

static void test_rfc5869_hkdf_case1(void) {
    uint8_t ikm[22];
    uint8_t salt[13];
    uint8_t info[10];
    for (int i = 0; i < 22; i++) ikm[i] = 0x0b;
    for (int i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (int i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);

    static const uint8_t okm_exp[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
        0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
        0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
        0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
        0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
        0x58, 0x65
    };

    uint8_t okm[42];
    md_hkdf_sha256(ikm, sizeof(ikm), salt, sizeof(salt),
                   info, sizeof(info), okm, sizeof(okm));
    check_bytes("RFC 5869 HKDF-SHA256 case 1", okm, okm_exp, sizeof(okm));
}

typedef struct srv_task_arg {
    md_sock_t ln;
    const char *password;
    int expect_ok;
    int result_code;
} srv_task_arg_t;

static void *srv_thread_fn(void *p) {
    srv_task_arg_t *arg = (srv_task_arg_t *)p;
    char peer[128];
    md_sock_t cs = md_tcp_accept(arg->ln, peer, sizeof(peer));
    if (cs == MD_INVALID_SOCK) {
        arg->result_code = -99;
        return NULL;
    }

    md_server_banner_t sb;
    memset(&sb, 0, sizeof(sb));
    snprintf(sb.device_id, sizeof(sb.device_id), "123-456-789");
    snprintf(sb.hostname, sizeof(sb.hostname), "test-host");
    snprintf(sb.os_name, sizeof(sb.os_name), "%s", md_host_os_name());
    snprintf(sb.arch_name, sizeof(sb.arch_name), "%s", md_host_arch_name());
    sb.proto_caps = MD_PROTO_CAP_COPYRECT | MD_PROTO_CAP_OOB_CURSOR | MD_PROTO_CAP_STATUS_V2;

    md_encconn_t conn;
    md_client_banner_t cb;
    uint8_t perms = 0;
    int rc = md_mrdp_server_handshake(cs, &sb, arg->password,
                                      (uint8_t)(MD_PERM_INPUT | MD_PERM_FILES | MD_PERM_SHELL),
                                      1920, 1080, 0, 0,
                                      &conn, &cb, &perms);
    arg->result_code = rc;
    if (rc != 0) {
        md_sock_close(cs);
        return NULL;
    }

    /* Read client message, echo back server message */
    uint8_t mtype = 0;
    uint8_t *payload = NULL;
    uint32_t plen = 0;
    if (md_encconn_read_msg(&conn, &mtype, &payload, &plen) == 0) {
        if (mtype == MD_MSG_PING && plen == 11 && strcmp((const char *)payload, "hello-host!") == 0) {
            static const uint8_t reply[] = "hello-client!";
            (void)md_encconn_write_msg(&conn, MD_MSG_PONG, reply, (uint32_t)(sizeof(reply) - 1U));
        }
        free(payload);
    }

    md_encconn_close(&conn);
    return NULL;
}

static void test_mrdp_loopback(void) {
    uint16_t port = 0;
    md_sock_t ln = md_tcp_listen("127.0.0.1", 0, &port);
    check_true("MRDP listen ephemeral port", ln != MD_INVALID_SOCK && port > 0);
    if (ln == MD_INVALID_SOCK) {
        return;
    }

    /* 1. Valid password loopback */
    srv_task_arg_t sarg = { ln, "correct-horse-battery", 1, -1 };
    md_thread_t th;
    check_true("MRDP spawn server thread", md_thread_create(&th, srv_thread_fn, &sarg) == 0);

    md_sock_t cli = md_tcp_dial("127.0.0.1", port, 2000);
    check_true("MRDP client dial", cli != MD_INVALID_SOCK);

    md_client_banner_t cb;
    memset(&cb, 0, sizeof(cb));
    snprintf(cb.client_name, sizeof(cb.client_name), "test-client");
    snprintf(cb.quality_mode, sizeof(cb.quality_mode), "balanced");
    cb.max_fps = 30;
    snprintf(cb.resolution, sizeof(cb.resolution), "1920x1080");
    cb.proto_caps = MD_PROTO_CAP_COPYRECT;

    md_encconn_t cconn;
    md_server_banner_t sb;
    uint8_t perms = 0;
    uint16_t w = 0, h = 0;
    int crc = md_mrdp_client_handshake(cli, &cb, "correct-horse-battery", &cconn, &sb, &perms, &w, &h);
    check_true("MRDP client handshake ok", crc == 0);
    check_true("MRDP server banner device_id", strcmp(sb.device_id, "123-456-789") == 0);
    check_true("MRDP dims & perms", w == 1920 && h == 1080 && perms == (MD_PERM_INPUT | MD_PERM_FILES | MD_PERM_SHELL));

    static const uint8_t ping[] = "hello-host!";
    check_true("MRDP client write ping", md_encconn_write_msg(&cconn, MD_MSG_PING, ping, (uint32_t)(sizeof(ping) - 1U)) == 0);

    uint8_t rtype = 0;
    uint8_t *rpay = NULL;
    uint32_t rlen = 0;
    check_true("MRDP client read pong", md_encconn_read_msg(&cconn, &rtype, &rpay, &rlen) == 0);
    check_true("MRDP pong content", rtype == MD_MSG_PONG && rpay && strcmp((const char *)rpay, "hello-client!") == 0);
    free(rpay);

    md_encconn_close(&cconn);
    md_thread_join(th);
    check_true("MRDP server handshake ok", sarg.result_code == 0);

    /* 2. Wrong password rejection (0x00 -> server returns -2) */
    srv_task_arg_t barg = { ln, "correct-horse-battery", 0, -1 };
    check_true("MRDP spawn bad-pw server thread", md_thread_create(&th, srv_thread_fn, &barg) == 0);
    md_sock_t bcli = md_tcp_dial("127.0.0.1", port, 2000);
    check_true("MRDP bad-pw client dial", bcli != MD_INVALID_SOCK);

    md_encconn_t bconn;
    int bcrc = md_mrdp_client_handshake(bcli, &cb, "wrong-password", &bconn, &sb, &perms, &w, &h);
    check_true("MRDP bad-pw client rejected", bcrc == -2);
    md_sock_close(bcli);
    md_thread_join(th);
    check_true("MRDP bad-pw server returned -2", barg.result_code == -2);

    md_sock_close(ln);
}

static void test_misc_helpers(void) {
    char norm[32], pretty[32], dev_id[32];
    check_true("normalize valid id", md_normalize_device_id(" 123-456_789 ", norm, sizeof(norm)) == 0 && strcmp(norm, "123456789") == 0);
    check_true("normalize rejects slash", md_normalize_device_id("123/456", norm, sizeof(norm)) == -1);
    md_format_pretty_device_id(norm, pretty, sizeof(pretty));
    check_true("pretty format", strcmp(pretty, "123-456-789") == 0);
    md_derive_hardware_device_id(dev_id, sizeof(dev_id));
    check_true("derived hardware id len=11", strlen(dev_id) == 11 && dev_id[3] == '-' && dev_id[7] == '-');

    const char *js = "{\"name\":\"my\\\"desk\\n\\u0041\",\"num\":-42,\"flag\":true}";
    char str_out[64];
    int64_t num_out = 0;
    int bool_out = 0;
    check_true("json get str", md_json_get_str(js, strlen(js), "name", str_out, sizeof(str_out)) == 0 && strcmp(str_out, "my\"desk\nA") == 0);
    check_true("json get int64", md_json_get_int64(js, strlen(js), "num", &num_out) == 0 && num_out == -42);
    check_true("json get bool", md_json_get_bool(js, strlen(js), "flag", &bool_out) == 0 && bool_out == 1);

    uint8_t b64_dec[32];
    char b64_enc[32];
    size_t out_len = 0;
    md_base64_encode((const uint8_t *)"mydesk", 6, b64_enc, sizeof(b64_enc));
    check_true("base64 encode", strcmp(b64_enc, "bXlkZXNr") == 0);
    check_true("base64 decode", md_base64_decode(b64_enc, strlen(b64_enc), b64_dec, sizeof(b64_dec), &out_len) == 0 && out_len == 6 && memcmp(b64_dec, "mydesk", 6) == 0);
}

typedef struct diag_cap {
    int count_l1;
    int count_l2;
    int count_l3;
    int leaked_secret;
    char last_line[896];
} diag_cap_t;

static void test_diag_cb(int level, const char *line, void *ud) {
    diag_cap_t *dc = (diag_cap_t *)ud;
    if (!dc || !line) return;
    if (level == 1) dc->count_l1++;
    else if (level == 2) dc->count_l2++;
    else if (level >= 3) dc->count_l3++;
    if (strstr(line, "top-secret-pw-999") != NULL || strstr(line, "top-secret-tok-888") != NULL) {
        dc->leaked_secret = 1;
    }
    snprintf(dc->last_line, sizeof(dc->last_line), "%s", line);
}

typedef struct mock_wire_arg {
    md_sock_t ln;
    uint8_t mode; /* 1=send SSH banner, 2=send MRDP magic to MRLY client, 3=APPROVAL_PENDING->REJECTED, 4=HOST_BUSY, 5=RATE_LIMITED */
} mock_wire_arg_t;

static void *mock_wire_srv_fn(void *p) {
    mock_wire_arg_t *ma = (mock_wire_arg_t *)p;
    char peer[96];
    md_sock_t cs = md_tcp_accept(ma->ln, peer, sizeof(peer));
    if (cs == MD_INVALID_SOCK) return NULL;
    md_sock_set_timeout(cs, 3000U);

    if (ma->mode == 1) {
        static const char ssh_b[] = "SSH-2.0-OpenSSH_9.6\r\n";
        (void)md_sock_write_full(cs, (const uint8_t *)ssh_b, sizeof(ssh_b) - 1U);
        md_sleep_ms(50);
    } else if (ma->mode == 2) {
        uint8_t req[7];
        (void)md_sock_read_full(cs, req, sizeof(req));
        (void)md_sock_write_full(cs, (const uint8_t *)MD_MRDP_MAGIC, MD_MAGIC_LEN);
        md_sleep_ms(50);
    } else if (ma->mode == 3 || ma->mode == 4 || ma->mode == 5) {
        uint8_t srv_priv[32], srv_pub[32], srv_salt[32];
        const char *jb = "{\"device_id\":\"111-222-333\",\"hostname\":\"mock\",\"os\":\"linux\",\"arch\":\"amd64\",\"proto_caps\":7}";
        uint16_t jlen = (uint16_t)strlen(jb);
        uint8_t hdr[MD_MAGIC_LEN + 32U + 32U + 2U];
        uint8_t cli_hdr[98];
        char cb[512];
        (void)md_rand_bytes(srv_priv, 32U);
        (void)md_rand_bytes(srv_salt, 32U);
        md_x25519_base(srv_pub, srv_priv);
        memcpy(hdr, MD_MRDP_MAGIC, MD_MAGIC_LEN);
        memcpy(hdr + MD_MAGIC_LEN, srv_pub, 32U);
        memcpy(hdr + MD_MAGIC_LEN + 32U, srv_salt, 32U);
        md_be16_write(hdr + MD_MAGIC_LEN + 64U, jlen);
        (void)md_sock_write_full(cs, hdr, sizeof(hdr));
        (void)md_sock_write_full(cs, (const uint8_t *)jb, jlen);
        if (md_sock_read_full(cs, cli_hdr, sizeof(cli_hdr)) == 0) {
            uint16_t cblen = md_be16_read(cli_hdr + 96U);
            if (cblen > 0 && cblen < sizeof(cb)) {
                (void)md_sock_read_full(cs, (uint8_t *)cb, cblen);
            }
            if (ma->mode == 3) {
                uint8_t pend = MD_HS_STATUS_APPROVAL_PENDING;
                uint8_t rej = MD_HS_STATUS_REJECTED;
                (void)md_sock_write_full(cs, &pend, 1U);
                md_sleep_ms(30);
                (void)md_sock_write_full(cs, &rej, 1U);
            } else if (ma->mode == 4) {
                uint8_t busy = MD_HS_STATUS_HOST_BUSY;
                (void)md_sock_write_full(cs, &busy, 1U);
            } else {
                uint8_t rl = MD_HS_STATUS_RATE_LIMITED;
                (void)md_sock_write_full(cs, &rl, 1U);
            }
        }
        md_sleep_ms(30);
    }
    md_sock_close(cs);
    return NULL;
}

static void test_protocol_states_and_verbose_diag(void) {
    diag_cap_t dc;
    memset(&dc, 0, sizeof(dc));
    md_set_debug_callback(test_diag_cb, &dc);
    md_set_debug_level(3);

    /* Verify secret redaction format */
    char tag[48];
    md_redact_secret_tag("top-secret-pw-999", tag, sizeof(tag));
    check_true("secret redaction hides plaintext", strstr(tag, "top-secret") == NULL && strstr(tag, "<set:len=17,fp=") == tag);
    md_redact_secret_tag("   ", tag, sizeof(tag));
    check_true("empty secret redacts to <none>", strcmp(tag, "<none>") == 0);

    /* Verify closed port refused classification -> MD_SOCK_ERR_REFUSED -> MRDP-502 */
    uint16_t closed_port = 0;
    md_sock_t tmp_ln = md_tcp_listen("127.0.0.1", 0, &closed_port);
    check_true("ephemeral port for refused check", tmp_ln != MD_INVALID_SOCK && closed_port > 0);
    md_sock_close(tmp_ln);
    md_sock_err_t serr = MD_SOCK_OK;
    md_sock_t s_ref = md_tcp_dial_ex("127.0.0.1", closed_port, 1500U, &serr);
    check_true("closed port classified as MD_SOCK_ERR_REFUSED", s_ref == MD_INVALID_SOCK && serr == MD_SOCK_ERR_REFUSED);
    check_true("refused maps to MRDP-502 / MRLY-502",
               md_map_sock_err_to_proto(serr, 0) == MD_PROTO_ERR_CONN_REFUSED &&
               md_map_sock_err_to_proto(serr, 1) == MD_PROTO_ERR_RELAY_UNREACHABLE);

    uint16_t mport = 0;
    md_sock_t mln = md_tcp_listen("127.0.0.1", 0, &mport);
    check_true("mock wire listener", mln != MD_INVALID_SOCK);

    md_client_banner_t cb;
    memset(&cb, 0, sizeof(cb));
    snprintf(cb.client_name, sizeof(cb.client_name), "diag-viewer");
    snprintf(cb.quality_mode, sizeof(cb.quality_mode), "balanced");
    cb.max_fps = 30;
    cb.proto_caps = MD_PROTO_CAP_COPYRECT | MD_PROTO_CAP_STATUS_V2;

    /* Branch A: MRDP client connected to SSH port -> MRDP-426 */
    {
        mock_wire_arg_t ma = { mln, 1 };
        md_thread_t th;
        md_encconn_t ec;
        md_proto_err_t perr = MD_PROTO_OK;
        uint8_t wst = 0;
        md_thread_create(&th, mock_wire_srv_fn, &ma);
        md_sock_t cs = md_tcp_dial("127.0.0.1", mport, 2000U);
        md_sock_set_timeout(cs, 2000U);
        int rc = md_mrdp_client_handshake_ex(cs, &cb, "top-secret-pw-999", &ec, NULL, NULL, NULL, NULL, &wst, &perr);
        md_sock_close(cs);
        md_thread_join(th);
        check_true("MRDP vs SSH banner -> MRDP-426", rc < 0 && perr == MD_PROTO_ERR_PROTOCOL_MISMATCH && strcmp(md_proto_err_code(perr), "MRDP-426") == 0);
    }

    /* Branch B: MRLY client connected to MRDP host port (21119 instead of 21118) -> MRLY-426 */
    {
        mock_wire_arg_t ma = { mln, 2 };
        md_thread_t th;
        md_proto_err_t perr = MD_PROTO_OK;
        uint8_t wst = 0;
        md_thread_create(&th, mock_wire_srv_fn, &ma);
        md_sock_t cs = md_tcp_dial("127.0.0.1", mport, 2000U);
        md_sock_set_timeout(cs, 2000U);
        int rc = md_relay_client_handshake_ex(cs, "top-secret-tok-888", MD_RELAY_ROLE_REGISTER_HOST, "123456789", &wst, &perr);
        md_sock_close(cs);
        md_thread_join(th);
        check_true("MRLY vs MRDP magic -> MRLY-426", rc < 0 && perr == MD_PROTO_ERR_RELAY_PROTOCOL_MISMATCH && strcmp(md_proto_err_code(perr), "MRLY-426") == 0);
    }

    /* Branch C: ProtoCapStatusV2 APPROVAL_PENDING (0x10) -> REJECTED (0x03) -> MRDP-403 */
    {
        mock_wire_arg_t ma = { mln, 3 };
        md_thread_t th;
        md_encconn_t ec;
        md_proto_err_t perr = MD_PROTO_OK;
        uint8_t wst = 0;
        md_thread_create(&th, mock_wire_srv_fn, &ma);
        md_sock_t cs = md_tcp_dial("127.0.0.1", mport, 2000U);
        md_sock_set_timeout(cs, 2000U);
        int rc = md_mrdp_client_handshake_ex(cs, &cb, "top-secret-pw-999", &ec, NULL, NULL, NULL, NULL, &wst, &perr);
        md_sock_close(cs);
        md_thread_join(th);
        check_true("MRDP 0x10->0x03 -> MRDP-403", rc == -5 && wst == MD_HS_STATUS_REJECTED && perr == MD_PROTO_ERR_REJECTED);
    }

    /* Branch D: HOST_BUSY (0x04) -> MRDP-409 & RATE_LIMITED (0x02) -> MRDP-429 */
    {
        mock_wire_arg_t ma4 = { mln, 4 };
        md_thread_t th;
        md_encconn_t ec;
        md_proto_err_t perr = MD_PROTO_OK;
        uint8_t wst = 0;
        md_thread_create(&th, mock_wire_srv_fn, &ma4);
        md_sock_t cs = md_tcp_dial("127.0.0.1", mport, 2000U);
        md_sock_set_timeout(cs, 2000U);
        int rc = md_mrdp_client_handshake_ex(cs, &cb, "top-secret-pw-999", &ec, NULL, NULL, NULL, NULL, &wst, &perr);
        md_sock_close(cs);
        md_thread_join(th);
        check_true("MRDP 0x04 -> MRDP-409", rc == -6 && wst == MD_HS_STATUS_HOST_BUSY && perr == MD_PROTO_ERR_HOST_BUSY);

        mock_wire_arg_t ma5 = { mln, 5 };
        md_thread_create(&th, mock_wire_srv_fn, &ma5);
        cs = md_tcp_dial("127.0.0.1", mport, 2000U);
        md_sock_set_timeout(cs, 2000U);
        rc = md_mrdp_client_handshake_ex(cs, &cb, "top-secret-pw-999", &ec, NULL, NULL, NULL, NULL, &wst, &perr);
        md_sock_close(cs);
        md_thread_join(th);
        check_true("MRDP 0x02 -> MRDP-429", rc == -4 && wst == MD_HS_STATUS_RATE_LIMITED && perr == MD_PROTO_ERR_RATE_LIMITED);
    }

    md_sock_close(mln);

    check_true("debug1 & debug2 traces emitted", dc.count_l1 >= 6 && dc.count_l2 >= 2);
    check_true("zero plaintext secret leaks in debug traces", dc.leaked_secret == 0);

    md_set_debug_level(0);
    md_set_debug_callback(NULL, NULL);
}

static void test_rfc8032_ed25519(void) {
    /* RFC 8032 Section 7.1 TEST 1 (empty message) */
    static const uint8_t seed1[32] = {
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
        0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
        0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
        0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60
    };
    static const uint8_t pub1_exp[32] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
        0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
        0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a
    };
    static const uint8_t sig1_exp[64] = {
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72,
        0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
        0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74,
        0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
        0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac,
        0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
        0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24,
        0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b
    };

    /* RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72) */
    static const uint8_t seed2[32] = {
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda,
        0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
        0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24,
        0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb
    };
    static const uint8_t pub2_exp[32] = {
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a,
        0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
        0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c,
        0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c
    };
    static const uint8_t msg2[1] = { 0x72 };
    static const uint8_t sig2_exp[64] = {
        0x92, 0xa0, 0x09, 0xa9, 0xf0, 0xd4, 0xca, 0xb8,
        0x72, 0x0e, 0x82, 0x0b, 0x5f, 0x64, 0x25, 0x40,
        0xa2, 0xb2, 0x7b, 0x54, 0x16, 0x50, 0x3f, 0x8f,
        0xb3, 0x76, 0x22, 0x23, 0xeb, 0xdb, 0x69, 0xda,
        0x08, 0x5a, 0xc1, 0xe4, 0x3e, 0x15, 0x99, 0x6e,
        0x45, 0x8f, 0x36, 0x13, 0xd0, 0xf1, 0x1d, 0x8c,
        0x38, 0x7b, 0x2e, 0xae, 0xb4, 0x30, 0x2a, 0xee,
        0xb0, 0x0d, 0x29, 0x16, 0x12, 0xbb, 0x0c, 0x00
    };

    uint8_t pub1[32], sig1[64], pub2[32], sig2[64], bad_sig[64];
    md_ed25519_public_from_seed(pub1, seed1);
    check_bytes("RFC 8032 Ed25519 pub1", pub1, pub1_exp, 32);
    md_ed25519_sign(sig1, NULL, 0, seed1, pub1);
    check_bytes("RFC 8032 Ed25519 sig1", sig1, sig1_exp, 64);
    check_true("RFC 8032 Ed25519 verify1", md_ed25519_verify(pub1, NULL, 0, sig1) == 0);

    md_ed25519_public_from_seed(pub2, seed2);
    check_bytes("RFC 8032 Ed25519 pub2", pub2, pub2_exp, 32);
    md_ed25519_sign(sig2, msg2, 1, seed2, pub2);
    check_bytes("RFC 8032 Ed25519 sig2", sig2, sig2_exp, 64);
    check_true("RFC 8032 Ed25519 verify2", md_ed25519_verify(pub2, msg2, 1, sig2) == 0);

    memcpy(bad_sig, sig2, 64);
    bad_sig[0] ^= 0x01U;
    check_true("RFC 8032 Ed25519 reject tampered sig", md_ed25519_verify(pub2, msg2, 1, bad_sig) == -1);
    check_true("RFC 8032 Ed25519 reject wrong pubkey", md_ed25519_verify(pub1, msg2, 1, sig2) == -1);
    check_true("RFC 8032 Ed25519 reject wrong message", md_ed25519_verify(pub2, (const uint8_t *)"x", 1, sig2) == -1);
}

static void test_darwin_key_and_click_helpers(void) {
    uint16_t kc = 0;
    int shift = -1;
    uint32_t shifted[] = { 'A', 'Z', '!', '@', '~', '_', '+', '{', '}', '|', ':', '"', '<', '>', '?' };
    uint32_t unshifted[] = { 'a', 'z', '1', '0', '`', '-', '=', '[', ']', '\\', ';', '\'', ',', '.', '/' };
    uint16_t fkey_exp[12] = { 122, 120, 99, 118, 96, 97, 98, 100, 101, 109, 103, 111 };
    size_t i;

    for (i = 0; i < sizeof(shifted) / sizeof(shifted[0]); i++) {
        check_true("darwin shifted keysym needs_shift==1",
                   md_darwin_keysym_to_vk(shifted[i], &kc, &shift) == 0 && shift == 1);
    }
    for (i = 0; i < sizeof(unshifted) / sizeof(unshifted[0]); i++) {
        check_true("darwin unshifted keysym needs_shift==0",
                   md_darwin_keysym_to_vk(unshifted[i], &kc, &shift) == 0 && shift == 0);
    }
    for (i = 0; i < 12; i++) {
        check_true("darwin F1..F12 keycode & no shift",
                   md_darwin_keysym_to_vk(0xFFBEU + (uint32_t)i, &kc, &shift) == 0 &&
                   kc == fkey_exp[i] && shift == 0);
    }
    check_true("darwin unmapped Unicode returns -1",
               md_darwin_keysym_to_vk(0x01004E2DU, &kc, &shift) == -1);

    /* Multi-click tracker */
    {
        md_darwin_click_tracker_t tr;
        memset(&tr, 0, sizeof(tr));
        check_true("click 1 -> state 1", md_darwin_click_tracker_next(&tr, 0, 100, 200, 1000) == 1);
        check_true("click 2 within 450ms/4px -> state 2", md_darwin_click_tracker_next(&tr, 0, 104, 196, 1450) == 2);
        check_true("click 3 within 450ms/4px -> state 3", md_darwin_click_tracker_next(&tr, 0, 102, 198, 1700) == 3);
        check_true("click 4 wraps -> state 1", md_darwin_click_tracker_next(&tr, 0, 102, 198, 1800) == 1);
        check_true("distant click resets -> state 1", md_darwin_click_tracker_next(&tr, 0, 107, 198, 1900) == 1);
        check_true("slow click (>450ms) resets -> state 1", md_darwin_click_tracker_next(&tr, 0, 107, 198, 2351) == 1);
        check_true("different button resets -> state 1", md_darwin_click_tracker_next(&tr, 1, 107, 198, 2400) == 1);
    }
}

int main(void) {
    if (md_net_init() != 0) {
        fprintf(stderr, "md_net_init failed\n");
        return 1;
    }

    printf("Platform: %s/%s\n", md_host_os_name(), md_host_arch_name());
    test_rfc7748_x25519();
    test_rfc8032_ed25519();
    test_rfc8439_chacha20_poly1305();
    test_rfc5869_hkdf_case1();
    test_mrdp_loopback();
    test_misc_helpers();
    test_darwin_key_and_click_helpers();
    test_protocol_states_and_verbose_diag();

    md_net_cleanup();
    if (failures > 0) {
        fprintf(stderr, "TOTAL FAILURES: %d\n", failures);
        return 1;
    }
    printf("ALL TESTS PASSED\n");
    return 0;
}
