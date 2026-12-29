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

#ifndef MYDESK_CRYPTO_H
#define MYDESK_CRYPTO_H

#include "mydesk_plat.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------------
 * Wire constants matching Go pkg/mydesk
 * -------------------------------------------------------------------------- */

#define MD_MRLY_MAGIC "MRLY\x00\x01"
#define MD_MRDP_MAGIC "MRDP\x00\x01"
#define MD_MAGIC_LEN  6U

#define MD_DEFAULT_RELAY_PORT     21118U
#define MD_DEFAULT_DIRECT_PORT    21119U
#define MD_DEFAULT_DISCOVERY_PORT 21120U
#define MD_MAX_ENCRYPTED_PAYLOAD  (32U * 1024U * 1024U)

/* MRLY relay roles (exact match to Go pkg/mydesk/relay.go) */
#define MD_RELAY_ROLE_REGISTER_HOST        0x01U
#define MD_RELAY_ROLE_ACCEPT_SESSION       0x02U
#define MD_RELAY_ROLE_CONNECT_CLIENT       0x03U
#define MD_RELAY_ROLE_CONNECT_P2P          0x04U
#define MD_RELAY_ROLE_ACCEPT_P2P           0x05U
#define MD_RELAY_ROLE_REGISTER_PORT_TUNNEL 0x06U
#define MD_RELAY_ROLE_ACCEPT_PORT_STREAM   0x07U
#define MD_RELAY_ROLE_QUERY_DEVICES        0x08U

/* MRLY control bytes */
#define MD_RELAY_CTRL_PING                 0x10U
#define MD_RELAY_CTRL_PONG                 0x11U
#define MD_RELAY_CTRL_WAKE                 0x12U
#define MD_RELAY_CTRL_WAKE_P2P             0x14U
#define MD_RELAY_CTRL_WAKE_V2              0x16U

/* MRLY wire statuses (0x01..0x09, exact match to Go pkg/mydesk/relay.go) */
#define MD_RELAY_STATUS_OK                 0x01U
#define MD_RELAY_STATUS_UNAUTHORIZED       0x02U
#define MD_RELAY_STATUS_HOST_OFFLINE       0x03U
#define MD_RELAY_STATUS_TIMEOUT            0x04U
#define MD_RELAY_STATUS_BAD_REQUEST        0x05U
#define MD_RELAY_STATUS_SESSION_LIMIT      0x06U
#define MD_RELAY_STATUS_DEVICE_CONFLICT    0x07U
#define MD_RELAY_STATUS_SESSION_GONE       0x08U
#define MD_RELAY_STATUS_FEATURE_DISABLED   0x09U

/* MRLY P2P commit bytes */
#define MD_RELAY_P2P_COMMIT_USE_UDP        0x01U
#define MD_RELAY_P2P_COMMIT_FALLBACK_TCP   0x02U

/* MRLY port tunnel control opcodes */
#define MD_RELAY_PORT_TUN_CTRL_PING        0x30U
#define MD_RELAY_PORT_TUN_CTRL_PONG        0x31U
#define MD_RELAY_PORT_TUN_CTRL_OPEN_TCP    0x32U
#define MD_RELAY_PORT_TUN_CTRL_UDP_DATA    0x33U

/* UDP STUN tags */
#define MD_STUN_MAGIC_0                    ((uint8_t)'M')
#define MD_STUN_MAGIC_1                    ((uint8_t)'U')
#define MD_RELAY_UDP_PKT_STUN_REQ          0x20U
#define MD_RELAY_UDP_PKT_STUN_RESP         0x21U

/* MRDP v1 message types (exact match to Go pkg/mydesk/crypto.go) */
#define MD_MSG_FRAME_PATCH                 0x01U
#define MD_MSG_FRAME_ACK                   0x02U
#define MD_MSG_POINTER                     0x03U
#define MD_MSG_KEY                         0x04U
#define MD_MSG_CLIPBOARD                   0x05U
#define MD_MSG_SPECIAL_KEY                 0x06U
#define MD_MSG_PING                        0x07U
#define MD_MSG_PONG                        0x08U
#define MD_MSG_FORCE_KEY                   0x09U
#define MD_MSG_SERVER_INFO                 0x0AU
#define MD_MSG_DISPLAY_LIST                0x0BU
#define MD_MSG_CONTROL_UPDATE              0x0CU
#define MD_MSG_CURSOR_POS                  0x0DU
#define MD_MSG_CURSOR_SHAPE                0x0EU
#define MD_MSG_VFS_REQ                     0x10U
#define MD_MSG_VFS_RESP                    0x11U
#define MD_MSG_SHELL_OPEN                  0x20U
#define MD_MSG_SHELL_DATA                  0x21U
#define MD_MSG_SHELL_RESIZE                0x22U
#define MD_MSG_SHELL_CLOSE                 0x23U
#define MD_MSG_SHELL_EXEC_REQ              0x24U
#define MD_MSG_SHELL_EXEC_RESP             0x25U
#define MD_MSG_CLIP_FILES_OFFER            0x30U
#define MD_MSG_CLIP_FILE_PULL_REQ          0x31U
#define MD_MSG_CLIP_FILE_PULL_RESP         0x32U
#define MD_MSG_CLIP_FILES_READY            0x33U
#define MD_MSG_HOST_STATUS                 0x34U
#define MD_MSG_ELEVATION_REQ               0x35U
#define MD_MSG_DISCONNECT                  0x36U

/* Server permission bits (byte 0 of MsgServerInfo) */
#define MD_PERM_INPUT                      (1U << 0)
#define MD_PERM_FILES                      (1U << 1)
#define MD_PERM_SHELL                      (1U << 2)

/* Wire handshake statuses */
#define MD_HS_STATUS_AUTH_FAIL             0x00U
#define MD_HS_STATUS_OK                    0x01U
#define MD_HS_STATUS_RATE_LIMITED          0x02U
#define MD_HS_STATUS_REJECTED              0x03U
#define MD_HS_STATUS_HOST_BUSY             0x04U
#define MD_HS_STATUS_APPROVAL_TIMEOUT      0x05U
#define MD_HS_STATUS_APPROVAL_PENDING      0x10U

/* Protocol capability bits */
#define MD_PROTO_CAP_COPYRECT   (1U << 0)
#define MD_PROTO_CAP_OOB_CURSOR (1U << 1)
#define MD_PROTO_CAP_STATUS_V2  (1U << 2)

/* --------------------------------------------------------------------------
 * Canonical MRDP / MRLY Protocol Error & State Registry
 * -------------------------------------------------------------------------- */

typedef enum md_proto_err {
    MD_PROTO_OK = 0,

    /* MRDP 4xx Client, Authentication, Policy & Target Errors */
    MD_PROTO_ERR_BAD_TARGET = 1,             /* MRDP-400 */
    MD_PROTO_ERR_AUTH_FAILED = 2,            /* MRDP-401 */
    MD_PROTO_ERR_REJECTED = 3,               /* MRDP-403 */
    MD_PROTO_ERR_LAN_NOT_FOUND = 4,          /* MRDP-404 */
    MD_PROTO_ERR_APPROVAL_TIMEOUT = 5,       /* MRDP-408 */
    MD_PROTO_ERR_HOST_BUSY = 6,              /* MRDP-409 */
    MD_PROTO_ERR_SESSION_CLOSED = 7,         /* MRDP-410 */
    MD_PROTO_ERR_DEVICE_ID_MISMATCH = 8,     /* MRDP-422 */
    MD_PROTO_ERR_PROTOCOL_MISMATCH = 9,      /* MRDP-426 */
    MD_PROTO_ERR_RATE_LIMITED = 10,          /* MRDP-429 */

    /* MRDP 5xx Network, Transport & Record Integrity Errors */
    MD_PROTO_ERR_DNS_FAILED = 11,            /* MRDP-501 */
    MD_PROTO_ERR_CONN_REFUSED = 12,          /* MRDP-502 */
    MD_PROTO_ERR_NET_UNREACHABLE = 13,       /* MRDP-503 */
    MD_PROTO_ERR_TIMEOUT = 14,               /* MRDP-504 */
    MD_PROTO_ERR_AEAD_INTEGRITY = 15,        /* MRDP-507 */
    MD_PROTO_ERR_HEARTBEAT_TIMEOUT = 16,     /* MRDP-508 */

    /* MRLY 4xx/5xx Public Relay Errors */
    MD_PROTO_ERR_RELAY_BAD_REQUEST = 20,     /* MRLY-400 */
    MD_PROTO_ERR_RELAY_UNAUTHORIZED = 21,    /* MRLY-401 */
    MD_PROTO_ERR_RELAY_FEATURE_DISABLED = 22,/* MRLY-403 */
    MD_PROTO_ERR_RELAY_HOST_OFFLINE = 23,    /* MRLY-404 */
    MD_PROTO_ERR_RELAY_DEVICE_CONFLICT = 24, /* MRLY-409 */
    MD_PROTO_ERR_RELAY_SESSION_GONE = 25,    /* MRLY-410 */
    MD_PROTO_ERR_RELAY_PROTOCOL_MISMATCH = 26,/* MRLY-426 */
    MD_PROTO_ERR_RELAY_DNS_FAILED = 27,      /* MRLY-501 */
    MD_PROTO_ERR_RELAY_UNREACHABLE = 28,     /* MRLY-502 */
    MD_PROTO_ERR_RELAY_SESSION_LIMIT = 29,   /* MRLY-503 */
    MD_PROTO_ERR_RELAY_TIMEOUT = 30          /* MRLY-504 */
} md_proto_err_t;

const char *md_proto_err_code(md_proto_err_t err);
const char *md_proto_err_title(md_proto_err_t err);
const char *md_relay_role_name(uint8_t role);
const char *md_relay_status_name(uint8_t status);
const char *md_mrdp_status_name(uint8_t status);
const char *md_mrdp_msg_name(uint8_t msg_type);
const char *md_detect_foreign_wire_magic(const uint8_t *buf, size_t len, int expect_mrly);
md_proto_err_t md_map_sock_err_to_proto(md_sock_err_t serr, int is_relay);
md_proto_err_t md_map_relay_wire_status(uint8_t status);
md_proto_err_t md_map_mrdp_wire_status(uint8_t status);

/* --------------------------------------------------------------------------
 * Self-contained RFC cryptographic primitives
 * -------------------------------------------------------------------------- */

void md_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

void md_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len,
                    uint8_t out[32]);

void md_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *okm, size_t okm_len);

/* Constant-time byte equality: returns 1 if equal, 0 otherwise. */
int md_ct_memeq(const void *a, const void *b, size_t len);
void md_secure_zero(void *p, size_t len);

/* RFC 7748 X25519 */
void md_x25519_base(uint8_t pub_out[32], const uint8_t priv_in[32]);
/* Returns 0 on success, -1 if shared secret is all zeros (low-order peer key). */
int md_x25519(uint8_t shared_out[32], const uint8_t priv_in[32],
              const uint8_t peer_pub[32]);

/* RFC 8032 SHA-512 and Ed25519 */
void md_sha512(const uint8_t *data, size_t len, uint8_t out[64]);
void md_ed25519_public_from_seed(uint8_t pub_out[32], const uint8_t seed[32]);
void md_ed25519_sign(uint8_t sig_out[64], const uint8_t *msg, size_t msg_len,
                     const uint8_t seed[32], const uint8_t pub[32]);
/* Returns 0 on valid signature, -1 on invalid signature or malformed encoding. */
int md_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msg_len,
                      const uint8_t sig[64]);

/* RFC 8439 ChaCha20-Poly1305 AEAD */
void md_chacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *plain, size_t plain_len,
                               uint8_t *cipher_out, uint8_t tag_out[16]);

/* Returns 0 on valid tag, -1 on authentication failure. */
int md_chacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *cipher, size_t cipher_len,
                              const uint8_t tag[16], uint8_t *plain_out);

/* Standard Base64 (RFC 4648) */
size_t md_base64_encode(const uint8_t *src, size_t len, char *dst, size_t dst_cap);
int md_base64_decode(const char *src, size_t len, uint8_t *dst, size_t dst_cap,
                     size_t *out_len);

/* --------------------------------------------------------------------------
 * MRLY v1 and MRDP v1 wire protocol helpers
 * -------------------------------------------------------------------------- */

void md_compute_relay_token_mac(const char *token, const uint8_t challenge[16],
                                uint8_t role, const char *id_str,
                                uint8_t out_mac[32]);

int md_relay_client_handshake(md_sock_t sock, const char *relay_token,
                              uint8_t role, const char *id_payload,
                              uint8_t *out_status);

int md_relay_client_handshake_ex(md_sock_t sock, const char *relay_token,
                                 uint8_t role, const char *id_payload,
                                 uint8_t *out_status,
                                 md_proto_err_t *out_err);

typedef struct md_server_banner {
    char device_id[32];
    char hostname[64];
    char os_name[24];
    char arch_name[24];
    uint32_t proto_caps;
} md_server_banner_t;

typedef struct md_client_banner {
    char client_name[64];
    int view_only;
    char quality_mode[32];
    int max_fps;
    char resolution[32];
    uint32_t proto_caps;
} md_client_banner_t;

typedef struct md_encconn {
    md_sock_t sock;
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint64_t send_seq;
    uint64_t recv_seq;
    md_mutex_t write_mu;
    md_mutex_t read_mu;
    char fingerprint[16];
} md_encconn_t;

/* Server-side MRDP v1 handshake.
 * Returns:
 *   0  on success (status 0x01)
 *  -1  on I/O, framing, or rate limit (0x02)
 *  -2  on auth MAC mismatch (0x00)
 *  -3  on host busy (0x04)
 */
int md_mrdp_server_handshake(md_sock_t sock,
                             const md_server_banner_t *srv_banner,
                             const char *access_password,
                             uint8_t default_perm_flags,
                             uint16_t init_w, uint16_t init_h,
                             int is_rate_limited, int is_host_busy,
                             md_encconn_t *out_conn,
                             md_client_banner_t *out_cli_banner,
                             uint8_t *out_granted_perms);

int md_mrdp_server_handshake_ex(md_sock_t sock,
                                const md_server_banner_t *srv_banner,
                                const char *access_password,
                                uint8_t default_perm_flags,
                                uint16_t init_w, uint16_t init_h,
                                int is_rate_limited, int is_host_busy,
                                md_encconn_t *out_conn,
                                md_client_banner_t *out_cli_banner,
                                uint8_t *out_granted_perms,
                                md_proto_err_t *out_err);

/* Client-side MRDP v1 handshake counterpart.
 * Returns 0 on success, negative on error or non-OK status. */
int md_mrdp_client_handshake(md_sock_t sock,
                             const md_client_banner_t *cli_banner,
                             const char *access_password,
                             md_encconn_t *out_conn,
                             md_server_banner_t *out_srv_banner,
                             uint8_t *out_perms,
                             uint16_t *out_w, uint16_t *out_h);

int md_mrdp_client_handshake_ex(md_sock_t sock,
                                const md_client_banner_t *cli_banner,
                                const char *access_password,
                                md_encconn_t *out_conn,
                                md_server_banner_t *out_srv_banner,
                                uint8_t *out_perms,
                                uint16_t *out_w, uint16_t *out_h,
                                uint8_t *out_wire_status,
                                md_proto_err_t *out_err);

int md_encconn_write_msg(md_encconn_t *c, uint8_t msg_type,
                         const uint8_t *payload, uint32_t len);

/* Allocates *out_payload (len + 1 bytes, NUL-terminated). Caller must free(). */
int md_encconn_read_msg(md_encconn_t *c, uint8_t *out_type,
                        uint8_t **out_payload, uint32_t *out_len);

int md_encconn_read_msg_ex(md_encconn_t *c, uint8_t *out_type,
                           uint8_t **out_payload, uint32_t *out_len,
                           md_proto_err_t *out_err);

void md_encconn_close(md_encconn_t *c);

#ifdef __cplusplus
}
#endif

#endif /* MYDESK_CRYPTO_H */
