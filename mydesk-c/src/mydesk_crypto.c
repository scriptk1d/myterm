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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Constant-time helpers
 * -------------------------------------------------------------------------- */

int md_ct_memeq(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (diff == 0) ? 1 : 0;
}

void md_secure_zero(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    for (size_t i = 0; i < len; i++) {
        vp[i] = 0;
    }
}

static uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

/* --------------------------------------------------------------------------
 * SHA-256 (FIPS 180-4)
 * -------------------------------------------------------------------------- */

static const uint32_t md_sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

typedef struct md_sha256_ctx {
    uint32_t h[8];
    uint8_t buf[64];
    size_t buf_len;
    uint64_t total_len;
} md_sha256_ctx_t;

static void sha256_init(md_sha256_ctx_t *ctx) {
    ctx->h[0] = 0x6a09e667U;
    ctx->h[1] = 0xbb67ae85U;
    ctx->h[2] = 0x3c6ef372U;
    ctx->h[3] = 0xa54ff53aU;
    ctx->h[4] = 0x510e527fU;
    ctx->h[5] = 0x9b05688cU;
    ctx->h[6] = 0x1f83d9abU;
    ctx->h[7] = 0x5be0cd19U;
    ctx->buf_len = 0;
    ctx->total_len = 0;
}

static void sha256_compress(md_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = md_be32_read(block + (size_t)i * 4U);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->h[0], b = ctx->h[1], c = ctx->h[2], d = ctx->h[3];
    uint32_t e = ctx->h[4], f = ctx->h[5], g = ctx->h[6], h = ctx->h[7];

    for (int i = 0; i < 64; i++) {
        uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + md_sha256_k[i] + w[i];
        uint32_t s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static void sha256_update(md_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t i = 0;
    if (ctx->buf_len > 0) {
        size_t take = 64U - ctx->buf_len;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        i += take;
        if (ctx->buf_len == 64U) {
            sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0;
        }
    }
    while (i + 64U <= len) {
        sha256_compress(ctx, data + i);
        i += 64U;
    }
    if (i < len) {
        size_t rem = len - i;
        memcpy(ctx->buf, data + i, rem);
        ctx->buf_len = rem;
    }
}

static void sha256_final(md_sha256_ctx_t *ctx, uint8_t out[32]) {
    uint64_t bit_len = ctx->total_len * 8ULL;
    uint8_t pad[64];
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80U;

    size_t pad_len = (ctx->buf_len < 56U) ? (56U - ctx->buf_len) : (120U - ctx->buf_len);
    sha256_update(ctx, pad, pad_len);

    uint8_t len_be[8];
    md_be64_write(len_be, bit_len);
    sha256_update(ctx, len_be, 8);

    for (int i = 0; i < 8; i++) {
        md_be32_write(out + (size_t)i * 4U, ctx->h[i]);
    }
    md_secure_zero(ctx, sizeof(*ctx));
}

void md_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    md_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, len);
    sha256_final(&ctx, out);
}

/* --------------------------------------------------------------------------
 * HMAC-SHA256 (RFC 2104) and HKDF-SHA256 (RFC 5869)
 * -------------------------------------------------------------------------- */

void md_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len,
                    uint8_t out[32]) {
    uint8_t kblock[64];
    uint8_t ipad[64];
    uint8_t opad[64];
    memset(kblock, 0, sizeof(kblock));

    if (key_len > 64U) {
        md_sha256(key, key_len, kblock);
    } else if (key_len > 0) {
        memcpy(kblock, key, key_len);
    }

    for (size_t i = 0; i < 64U; i++) {
        ipad[i] = (uint8_t)(kblock[i] ^ 0x36U);
        opad[i] = (uint8_t)(kblock[i] ^ 0x5cU);
    }

    uint8_t inner[32];
    md_sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64U);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64U);
    sha256_update(&ctx, inner, 32U);
    sha256_final(&ctx, out);

    md_secure_zero(kblock, sizeof(kblock));
    md_secure_zero(ipad, sizeof(ipad));
    md_secure_zero(opad, sizeof(opad));
    md_secure_zero(inner, sizeof(inner));
}

void md_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *okm, size_t okm_len) {
    uint8_t zero_salt[32];
    memset(zero_salt, 0, sizeof(zero_salt));
    if (!salt || salt_len == 0) {
        salt = zero_salt;
        salt_len = sizeof(zero_salt);
    }

    uint8_t prk[32];
    md_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);

    uint8_t t[32];
    size_t t_len = 0;
    size_t done = 0;
    uint8_t counter = 1;

    while (done < okm_len) {
        size_t in_len = t_len + info_len + 1U;
        uint8_t stack_buf[256];
        uint8_t *in_buf = stack_buf;
        if (in_len > sizeof(stack_buf)) {
            in_buf = (uint8_t *)malloc(in_len);
            if (!in_buf) {
                break;
            }
        }
        size_t off = 0;
        if (t_len > 0) {
            memcpy(in_buf, t, t_len);
            off += t_len;
        }
        if (info && info_len > 0) {
            memcpy(in_buf + off, info, info_len);
            off += info_len;
        }
        in_buf[off] = counter++;
        md_hmac_sha256(prk, 32U, in_buf, in_len, t);
        if (in_buf != stack_buf) {
            md_secure_zero(in_buf, in_len);
            free(in_buf);
        }
        t_len = 32U;
        size_t take = okm_len - done;
        if (take > 32U) {
            take = 32U;
        }
        memcpy(okm + done, t, take);
        done += take;
    }

    md_secure_zero(prk, sizeof(prk));
    md_secure_zero(t, sizeof(t));
}

/* --------------------------------------------------------------------------
 * X25519 (RFC 7748) using portable 16-limb int64_t field arithmetic
 * -------------------------------------------------------------------------- */

typedef int64_t md_gf[16];

static const md_gf md_gf_121665 = { 0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
static const uint8_t md_x25519_basepoint[32] = { 9 };

static int64_t md_floor_div_65536(int64_t x) {
    if (x >= 0) {
        return x >> 16;
    }
    return -(((-x) + 65535LL) >> 16);
}

static void gf_car(md_gf o) {
    for (int i = 0; i < 16; i++) {
        o[i] += 65536LL;
        int64_t c = md_floor_div_65536(o[i]);
        int next = (i < 15) ? (i + 1) : 0;
        int64_t carry = c - 1LL;
        o[next] += carry + ((i == 15) ? (37LL * carry) : 0LL);
        o[i] -= c * 65536LL;
    }
}

static void gf_sel(md_gf p, md_gf q, int b) {
    int64_t mask = -((int64_t)b);
    for (int i = 0; i < 16; i++) {
        int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void gf_pack(uint8_t o[32], const md_gf n) {
    md_gf t, m;
    for (int i = 0; i < 16; i++) {
        t[i] = n[i];
    }
    gf_car(t);
    gf_car(t);
    gf_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xFFEDLL;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xFFFFLL - ((m[i - 1] >> 16) & 1LL);
            m[i - 1] &= 0xFFFFLL;
        }
        m[15] = t[15] - 0x7FFFLL - ((m[14] >> 16) & 1LL);
        int b = (int)((m[15] >> 16) & 1LL);
        m[14] &= 0xFFFFLL;
        gf_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xFFLL);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xFFLL);
    }
}

static void gf_unpack(md_gf o, const uint8_t n[32]) {
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7FFFLL;
}

static void gf_add(md_gf o, const md_gf a, const md_gf b) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] + b[i];
    }
}

static void gf_sub(md_gf o, const md_gf a, const md_gf b) {
    for (int i = 0; i < 16; i++) {
        o[i] = a[i] - b[i];
    }
}

static void gf_mul(md_gf o, const md_gf a, const md_gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) {
        t[i] = 0;
    }
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) {
        t[i] += 38LL * t[i + 16];
    }
    for (int i = 0; i < 16; i++) {
        o[i] = t[i];
    }
    gf_car(o);
    gf_car(o);
}

static void gf_sqr(md_gf o, const md_gf a) {
    gf_mul(o, a, a);
}

static void gf_inv(md_gf o, const md_gf i) {
    md_gf c;
    for (int a = 0; a < 16; a++) {
        c[a] = i[a];
    }
    for (int a = 253; a >= 0; a--) {
        gf_sqr(c, c);
        if (a != 2 && a != 4) {
            gf_mul(c, c, i);
        }
    }
    for (int a = 0; a < 16; a++) {
        o[a] = c[a];
    }
}

int md_x25519(uint8_t shared_out[32], const uint8_t priv_in[32],
              const uint8_t peer_pub[32]) {
    uint8_t z[32];
    memcpy(z, priv_in, 32);
    /* RFC 7748 scalar clamping */
    z[0] &= 248U;
    z[31] = (uint8_t)((z[31] & 127U) | 64U);

    md_gf x, a, b, c, d, e, f;
    gf_unpack(x, peer_pub);
    for (int i = 0; i < 16; i++) {
        a[i] = 0; b[i] = x[i]; c[i] = 0; d[i] = 0;
    }
    a[0] = 1;
    d[0] = 1;

    for (int i = 254; i >= 0; i--) {
        int r = (int)((z[i >> 3] >> (i & 7)) & 1U);
        gf_sel(a, b, r);
        gf_sel(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sqr(d, e);
        gf_sqr(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sqr(b, a);
        gf_sub(c, d, f);
        gf_mul(a, c, md_gf_121665);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sqr(b, e);
        gf_sel(a, b, r);
        gf_sel(c, d, r);
    }

    gf_inv(c, c);
    gf_mul(a, a, c);
    gf_pack(shared_out, a);

    md_secure_zero(z, sizeof(z));
    uint8_t zeros[32];
    memset(zeros, 0, sizeof(zeros));
    if (md_ct_memeq(shared_out, zeros, 32)) {
        return -1;
    }
    return 0;
}

void md_x25519_base(uint8_t pub_out[32], const uint8_t priv_in[32]) {
    (void)md_x25519(pub_out, priv_in, md_x25519_basepoint);
}

/* --------------------------------------------------------------------------
 * ChaCha20 (RFC 8439)
 * -------------------------------------------------------------------------- */

#define CHACHA_QR(a, b, c, d)          \
    do {                               \
        a += b; d ^= a; d = rotl32(d, 16); \
        c += d; b ^= c; b = rotl32(b, 12); \
        a += b; d ^= a; d = rotl32(d, 8);  \
        c += d; b ^= c; b = rotl32(b, 7);  \
    } while (0)

static void chacha20_block(const uint8_t key[32], uint32_t counter,
                           const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t state[16];
    uint32_t work[16];

    state[0] = 0x61707865U;
    state[1] = 0x3320646eU;
    state[2] = 0x79622d32U;
    state[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) {
        state[4 + i] = md_le32_read(key + (size_t)i * 4U);
    }
    state[12] = counter;
    state[13] = md_le32_read(nonce);
    state[14] = md_le32_read(nonce + 4);
    state[15] = md_le32_read(nonce + 8);

    memcpy(work, state, sizeof(state));
    for (int i = 0; i < 10; i++) {
        CHACHA_QR(work[0], work[4], work[8],  work[12]);
        CHACHA_QR(work[1], work[5], work[9],  work[13]);
        CHACHA_QR(work[2], work[6], work[10], work[14]);
        CHACHA_QR(work[3], work[7], work[11], work[15]);
        CHACHA_QR(work[0], work[5], work[10], work[15]);
        CHACHA_QR(work[1], work[6], work[11], work[12]);
        CHACHA_QR(work[2], work[7], work[8],  work[13]);
        CHACHA_QR(work[3], work[4], work[9],  work[14]);
    }
    for (int i = 0; i < 16; i++) {
        md_le32_write(out + (size_t)i * 4U, work[i] + state[i]);
    }
}

static void chacha20_xor(const uint8_t key[32], uint32_t counter,
                         const uint8_t nonce[12], const uint8_t *in,
                         size_t len, uint8_t *out) {
    uint8_t stream[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce, stream);
        size_t take = len - off;
        if (take > 64U) {
            take = 64U;
        }
        for (size_t i = 0; i < take; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ stream[i]);
        }
        off += take;
    }
    md_secure_zero(stream, sizeof(stream));
}

/* --------------------------------------------------------------------------
 * Poly1305 (RFC 8439) - portable 32-bit limb implementation (radix 2^26)
 * -------------------------------------------------------------------------- */

typedef struct md_poly1305_ctx {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buf[16];
    size_t buf_len;
} md_poly1305_ctx_t;

static void poly1305_init(md_poly1305_ctx_t *st, const uint8_t key[32]) {
    /* r &= 0x0ffffffc0ffffffc0ffffffc0fffffff */
    uint32_t t0 = md_le32_read(key + 0);
    uint32_t t1 = md_le32_read(key + 4);
    uint32_t t2 = md_le32_read(key + 8);
    uint32_t t3 = md_le32_read(key + 12);

    st->r[0] = (t0) & 0x03ffffffU;
    st->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x03ffff03U;
    st->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x03ffc0ffU;
    st->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x03f03fffU;
    st->r[4] = (t3 >> 8) & 0x000fffffU;

    st->h[0] = 0; st->h[1] = 0; st->h[2] = 0; st->h[3] = 0; st->h[4] = 0;

    st->pad[0] = md_le32_read(key + 16);
    st->pad[1] = md_le32_read(key + 20);
    st->pad[2] = md_le32_read(key + 24);
    st->pad[3] = md_le32_read(key + 28);

    st->buf_len = 0;
}

static void poly1305_block(md_poly1305_ctx_t *st, const uint8_t m[16], int final_block) {
    uint32_t hibit = final_block ? 0U : (1U << 24);
    uint32_t t0 = md_le32_read(m + 0);
    uint32_t t1 = md_le32_read(m + 4);
    uint32_t t2 = md_le32_read(m + 8);
    uint32_t t3 = md_le32_read(m + 12);

    uint32_t h0 = st->h[0] + (t0 & 0x03ffffffU);
    uint32_t h1 = st->h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ffffffU);
    uint32_t h2 = st->h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ffffffU);
    uint32_t h3 = st->h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ffffffU);
    uint32_t h4 = st->h[4] + ((t3 >> 8) | hibit);

    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5U, s2 = r2 * 5U, s3 = r3 * 5U, s4 = r4 * 5U;

    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    uint64_t c;
    c = d0 >> 26; h0 = (uint32_t)d0 & 0x03ffffffU; d1 += c;
    c = d1 >> 26; h1 = (uint32_t)d1 & 0x03ffffffU; d2 += c;
    c = d2 >> 26; h2 = (uint32_t)d2 & 0x03ffffffU; d3 += c;
    c = d3 >> 26; h3 = (uint32_t)d3 & 0x03ffffffU; d4 += c;
    c = d4 >> 26; h4 = (uint32_t)d4 & 0x03ffffffU; h0 += (uint32_t)(c * 5U);
    c = h0 >> 26; h0 &= 0x03ffffffU; h1 += (uint32_t)c;

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_update(md_poly1305_ctx_t *st, const uint8_t *m, size_t len) {
    size_t i = 0;
    if (st->buf_len > 0) {
        size_t want = 16U - st->buf_len;
        if (want > len) {
            want = len;
        }
        memcpy(st->buf + st->buf_len, m, want);
        st->buf_len += want;
        i += want;
        if (st->buf_len == 16U) {
            poly1305_block(st, st->buf, 0);
            st->buf_len = 0;
        }
    }
    while (i + 16U <= len) {
        poly1305_block(st, m + i, 0);
        i += 16U;
    }
    if (i < len) {
        size_t rem = len - i;
        memcpy(st->buf, m + i, rem);
        st->buf_len = rem;
    }
}

static void poly1305_pad16(md_poly1305_ctx_t *st, size_t len) {
    size_t rem = len & 15U;
    if (rem != 0) {
        uint8_t zeros[16];
        memset(zeros, 0, sizeof(zeros));
        poly1305_update(st, zeros, 16U - rem);
    }
}

static void poly1305_final(md_poly1305_ctx_t *st, uint8_t mac[16]) {
    if (st->buf_len > 0) {
        st->buf[st->buf_len++] = 1U;
        while (st->buf_len < 16U) {
            st->buf[st->buf_len++] = 0U;
        }
        poly1305_block(st, st->buf, 1);
    }

    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x03ffffffU; h2 += c;
    c = h2 >> 26; h2 &= 0x03ffffffU; h3 += c;
    c = h3 >> 26; h3 &= 0x03ffffffU; h4 += c;
    c = h4 >> 26; h4 &= 0x03ffffffU; h0 += c * 5U;
    c = h0 >> 26; h0 &= 0x03ffffffU; h1 += c;

    uint32_t g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x03ffffffU;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x03ffffffU;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x03ffffffU;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x03ffffffU;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    uint32_t w0 = h0 | (h1 << 26);
    uint32_t w1 = (h1 >> 6) | (h2 << 20);
    uint32_t w2 = (h2 >> 12) | (h3 << 14);
    uint32_t w3 = (h3 >> 18) | (h4 << 8);

    uint64_t f;
    f = (uint64_t)w0 + st->pad[0]; w0 = (uint32_t)f;
    f = (uint64_t)w1 + st->pad[1] + (f >> 32); w1 = (uint32_t)f;
    f = (uint64_t)w2 + st->pad[2] + (f >> 32); w2 = (uint32_t)f;
    f = (uint64_t)w3 + st->pad[3] + (f >> 32); w3 = (uint32_t)f;

    md_le32_write(mac + 0, w0);
    md_le32_write(mac + 4, w1);
    md_le32_write(mac + 8, w2);
    md_le32_write(mac + 12, w3);
    md_secure_zero(st, sizeof(*st));
}

static void aead_compute_tag(const uint8_t poly_key[32],
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *cipher, size_t cipher_len,
                             uint8_t tag_out[16]) {
    md_poly1305_ctx_t st;
    poly1305_init(&st, poly_key);
    if (aad && aad_len > 0) {
        poly1305_update(&st, aad, aad_len);
        poly1305_pad16(&st, aad_len);
    }
    if (cipher && cipher_len > 0) {
        poly1305_update(&st, cipher, cipher_len);
        poly1305_pad16(&st, cipher_len);
    }
    uint8_t lens[16];
    md_le64_write(lens, (uint64_t)aad_len);
    md_le64_write(lens + 8, (uint64_t)cipher_len);
    poly1305_update(&st, lens, 16);
    poly1305_final(&st, tag_out);
}

void md_chacha20_poly1305_seal(const uint8_t key[32], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *plain, size_t plain_len,
                               uint8_t *cipher_out, uint8_t tag_out[16]) {
    uint8_t poly_block[64];
    chacha20_block(key, 0U, nonce, poly_block);
    if (plain_len > 0) {
        chacha20_xor(key, 1U, nonce, plain, plain_len, cipher_out);
    }
    aead_compute_tag(poly_block, aad, aad_len, cipher_out, plain_len, tag_out);
    md_secure_zero(poly_block, sizeof(poly_block));
}

int md_chacha20_poly1305_open(const uint8_t key[32], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *cipher, size_t cipher_len,
                              const uint8_t tag[16], uint8_t *plain_out) {
    uint8_t poly_block[64];
    uint8_t expected[16];
    chacha20_block(key, 0U, nonce, poly_block);
    aead_compute_tag(poly_block, aad, aad_len, cipher, cipher_len, expected);
    md_secure_zero(poly_block, sizeof(poly_block));

    if (!md_ct_memeq(expected, tag, 16)) {
        md_secure_zero(expected, sizeof(expected));
        return -1;
    }
    md_secure_zero(expected, sizeof(expected));
    if (cipher_len > 0) {
        chacha20_xor(key, 1U, nonce, cipher, cipher_len, plain_out);
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * Base64 (RFC 4648)
 * -------------------------------------------------------------------------- */

static const char md_b64_alpha[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t md_base64_encode(const uint8_t *src, size_t len, char *dst, size_t dst_cap) {
    size_t needed = ((len + 2U) / 3U) * 4U;
    if (!dst || dst_cap < needed + 1U) {
        return needed;
    }
    size_t i = 0, o = 0;
    while (i + 3U <= len) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8) | src[i + 2];
        dst[o++] = md_b64_alpha[(v >> 18) & 63U];
        dst[o++] = md_b64_alpha[(v >> 12) & 63U];
        dst[o++] = md_b64_alpha[(v >> 6) & 63U];
        dst[o++] = md_b64_alpha[v & 63U];
        i += 3U;
    }
    if (i < len) {
        uint32_t v = (uint32_t)src[i] << 16;
        if (i + 1U < len) {
            v |= (uint32_t)src[i + 1] << 8;
        }
        dst[o++] = md_b64_alpha[(v >> 18) & 63U];
        dst[o++] = md_b64_alpha[(v >> 12) & 63U];
        dst[o++] = (i + 1U < len) ? md_b64_alpha[(v >> 6) & 63U] : '=';
        dst[o++] = '=';
    }
    dst[o] = '\0';
    return o;
}

static int b64_rev(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int md_base64_decode(const char *src, size_t len, uint8_t *dst, size_t dst_cap,
                     size_t *out_len) {
    if (!src || !dst || !out_len) {
        return -1;
    }
    size_t o = 0;
    uint32_t buf = 0;
    int bits = 0;
    int pad = 0;

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            continue;
        }
        if (c == '=') {
            pad++;
            continue;
        }
        if (pad > 0) {
            return -1;
        }
        int v = b64_rev(c);
        if (v < 0) {
            return -1;
        }
        buf = (buf << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= dst_cap) {
                return -1;
            }
            dst[o++] = (uint8_t)((buf >> bits) & 0xFFU);
        }
    }
    *out_len = o;
    return 0;
}

/* --------------------------------------------------------------------------
 * MRLY v1 Relay helpers
 * -------------------------------------------------------------------------- */

static size_t trim_bounds(const char *s, size_t *out_start) {
    if (!s) {
        *out_start = 0;
        return 0;
    }
    size_t len = strlen(s);
    size_t st = 0;
    while (st < len && (s[st] == ' ' || s[st] == '\t' || s[st] == '\r' || s[st] == '\n')) {
        st++;
    }
    while (len > st && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) {
        len--;
    }
    *out_start = st;
    return len - st;
}

void md_compute_relay_token_mac(const char *token, const uint8_t challenge[16],
                                uint8_t role, const char *id_str,
                                uint8_t out_mac[32]) {
    size_t tok_start = 0;
    size_t tok_len = trim_bounds(token, &tok_start);
    static const char key_prefix[] = "MRLY-TOKEN:";
    size_t kp_len = sizeof(key_prefix) - 1U;
    size_t key_len = kp_len + tok_len;
    uint8_t key_stack[256];
    uint8_t *key_buf = key_stack;
    if (key_len > sizeof(key_stack)) {
        key_buf = (uint8_t *)malloc(key_len);
        if (!key_buf) {
            memset(out_mac, 0, 32);
            return;
        }
    }
    memcpy(key_buf, key_prefix, kp_len);
    if (tok_len > 0) {
        memcpy(key_buf + kp_len, token + tok_start, tok_len);
    }

    size_t id_len = id_str ? strlen(id_str) : 0;
    size_t data_len = 16U + 1U + id_len;
    uint8_t data_stack[320];
    uint8_t *data_buf = data_stack;
    if (data_len > sizeof(data_stack)) {
        data_buf = (uint8_t *)malloc(data_len);
        if (!data_buf) {
            if (key_buf != key_stack) {
                md_secure_zero(key_buf, key_len);
                free(key_buf);
            }
            memset(out_mac, 0, 32);
            return;
        }
    }
    memcpy(data_buf, challenge, 16U);
    data_buf[16] = role;
    if (id_len > 0) {
        memcpy(data_buf + 17U, id_str, id_len);
    }

    md_hmac_sha256(key_buf, key_len, data_buf, data_len, out_mac);

    md_secure_zero(key_buf, key_len);
    if (key_buf != key_stack) {
        free(key_buf);
    }
    md_secure_zero(data_buf, data_len);
    if (data_buf != data_stack) {
        free(data_buf);
    }
}

int md_relay_client_handshake(md_sock_t sock, const char *relay_token,
                              uint8_t role, const char *id_payload,
                              uint8_t *out_status) {
    uint8_t init[MD_MAGIC_LEN + 1U];
    memcpy(init, MD_MRLY_MAGIC, MD_MAGIC_LEN);
    init[MD_MAGIC_LEN] = role;
    if (md_sock_write_full(sock, init, sizeof(init)) != 0) {
        return -1;
    }

    uint8_t challenge[16];
    if (md_sock_read_full(sock, challenge, sizeof(challenge)) != 0) {
        return -1;
    }

    const char *id = id_payload ? id_payload : "";
    size_t id_len = strlen(id);
    if (id_len > 255U) {
        return -1;
    }

    uint8_t mac[32];
    md_compute_relay_token_mac(relay_token, challenge, role, id, mac);

    uint8_t id_len_b = (uint8_t)id_len;
    if (md_sock_write_full(sock, &id_len_b, 1) != 0) {
        return -1;
    }
    if (id_len > 0 && md_sock_write_full(sock, (const uint8_t *)id, id_len) != 0) {
        return -1;
    }
    if (md_sock_write_full(sock, mac, sizeof(mac)) != 0) {
        return -1;
    }

    uint8_t status = 0;
    if (md_sock_read_full(sock, &status, 1) != 0) {
        return -1;
    }
    if (out_status) {
        *out_status = status;
    }
    return (status == MD_RELAY_STATUS_OK) ? 0 : -1;
}

/* --------------------------------------------------------------------------
 * MRDP v1 Handshake and Encrypted Record Layer
 * -------------------------------------------------------------------------- */

static void derive_mrdp_keys(const uint8_t shared[32],
                             const uint8_t srv_salt[32],
                             const uint8_t cli_salt[32],
                             const char *access_password,
                             uint8_t auth_key[32],
                             uint8_t s2c_key[32],
                             uint8_t c2s_key[32],
                             char fp_hex[16]) {
    size_t pw_start = 0;
    size_t pw_len = trim_bounds(access_password, &pw_start);
    static const char tag[] = "MRDP-V1-ACCESS:";
    size_t tag_len = sizeof(tag) - 1U;

    size_t in_len = 32U + 32U + tag_len + pw_len;
    uint8_t stack_buf[320];
    uint8_t *buf = stack_buf;
    if (in_len > sizeof(stack_buf)) {
        buf = (uint8_t *)malloc(in_len);
        if (!buf) {
            return;
        }
    }
    memcpy(buf, srv_salt, 32U);
    memcpy(buf + 32U, cli_salt, 32U);
    memcpy(buf + 64U, tag, tag_len);
    if (pw_len > 0) {
        memcpy(buf + 64U + tag_len, access_password + pw_start, pw_len);
    }

    uint8_t combined_salt[32];
    md_sha256(buf, in_len, combined_salt);
    md_secure_zero(buf, in_len);
    if (buf != stack_buf) {
        free(buf);
    }

    static const char info[] = "myterm-mydesk-e2ee-v1";
    uint8_t okm[112];
    md_hkdf_sha256(shared, 32U, combined_salt, 32U,
                   (const uint8_t *)info, sizeof(info) - 1U,
                   okm, sizeof(okm));

    memcpy(auth_key, okm + 0, 32U);
    memcpy(s2c_key, okm + 32U, 32U);
    memcpy(c2s_key, okm + 64U, 32U);

    if (fp_hex) {
        static const char hx[] = "0123456789abcdef";
        for (int i = 0; i < 6; i++) {
            uint8_t b = okm[96 + i];
            fp_hex[2 * i] = hx[(b >> 4) & 0xFU];
            fp_hex[2 * i + 1] = hx[b & 0xFU];
        }
        fp_hex[12] = '\0';
    }

    md_secure_zero(combined_salt, sizeof(combined_salt));
    md_secure_zero(okm, sizeof(okm));
}

static void compute_mrdp_auth_mac(const uint8_t auth_key[32],
                                  const char *label,
                                  const uint8_t pub1[32],
                                  const uint8_t pub2[32],
                                  const uint8_t salt1[32],
                                  const uint8_t salt2[32],
                                  uint8_t out_mac[32]) {
    size_t l_len = strlen(label);
    uint8_t msg[192];
    memcpy(msg, label, l_len);
    memcpy(msg + l_len, pub1, 32U);
    memcpy(msg + l_len + 32U, pub2, 32U);
    memcpy(msg + l_len + 64U, salt1, 32U);
    memcpy(msg + l_len + 96U, salt2, 32U);
    md_hmac_sha256(auth_key, 32U, msg, l_len + 128U, out_mac);
}

static void encconn_init(md_encconn_t *c, md_sock_t sock,
                         const uint8_t send_key[32], const uint8_t recv_key[32],
                         const char fp_hex[16]) {
    memset(c, 0, sizeof(*c));
    c->sock = sock;
    memcpy(c->send_key, send_key, 32U);
    memcpy(c->recv_key, recv_key, 32U);
    c->send_seq = 0;
    c->recv_seq = 0;
    md_mutex_init(&c->write_mu);
    md_mutex_init(&c->read_mu);
    if (fp_hex) {
        memcpy(c->fingerprint, fp_hex, 16);
        c->fingerprint[15] = '\0';
    }
}

int md_mrdp_server_handshake(md_sock_t sock,
                             const md_server_banner_t *srv_banner,
                             const char *access_password,
                             uint8_t default_perm_flags,
                             uint16_t init_w, uint16_t init_h,
                             int is_rate_limited, int is_host_busy,
                             md_encconn_t *out_conn,
                             md_client_banner_t *out_cli_banner,
                             uint8_t *out_granted_perms) {
    if (!srv_banner || !out_conn) {
        return -1;
    }

    uint8_t srv_priv[32], srv_pub[32], srv_salt[32];
    if (md_rand_bytes(srv_priv, 32U) != 0 || md_rand_bytes(srv_salt, 32U) != 0) {
        return -1;
    }
    md_x25519_base(srv_pub, srv_priv);

    char e_id[96], e_host[192], e_os[64], e_arch[64];
    md_json_escape_str(srv_banner->device_id, e_id, sizeof(e_id));
    md_json_escape_str(srv_banner->hostname, e_host, sizeof(e_host));
    md_json_escape_str(srv_banner->os_name, e_os, sizeof(e_os));
    md_json_escape_str(srv_banner->arch_name, e_arch, sizeof(e_arch));

    char json_buf[768];
    int jlen = snprintf(json_buf, sizeof(json_buf),
                        "{\"device_id\":\"%s\",\"hostname\":\"%s\",\"os\":\"%s\",\"arch\":\"%s\",\"proto_caps\":%u}",
                        e_id, e_host, e_os, e_arch, (unsigned)srv_banner->proto_caps);
    if (jlen < 0 || (size_t)jlen >= sizeof(json_buf) || jlen > 0xFFFF) {
        md_secure_zero(srv_priv, sizeof(srv_priv));
        return -1;
    }

    /* Send magic(6) || srvPub(32) || srvSalt(32) || be16(jsonLen) || json */
    uint8_t hdr[MD_MAGIC_LEN + 32U + 32U + 2U];
    memcpy(hdr, MD_MRDP_MAGIC, MD_MAGIC_LEN);
    memcpy(hdr + MD_MAGIC_LEN, srv_pub, 32U);
    memcpy(hdr + MD_MAGIC_LEN + 32U, srv_salt, 32U);
    md_be16_write(hdr + MD_MAGIC_LEN + 64U, (uint16_t)jlen);

    if (md_sock_write_full(sock, hdr, sizeof(hdr)) != 0 ||
        md_sock_write_full(sock, (const uint8_t *)json_buf, (size_t)jlen) != 0) {
        md_secure_zero(srv_priv, sizeof(srv_priv));
        return -1;
    }

    /* Read cliPub(32) || cliSalt(32) || cliMAC(32) || be16(cbLen) */
    uint8_t cli_hdr[32U + 32U + 32U + 2U];
    if (md_sock_read_full(sock, cli_hdr, sizeof(cli_hdr)) != 0) {
        md_secure_zero(srv_priv, sizeof(srv_priv));
        return -1;
    }
    const uint8_t *cli_pub = cli_hdr;
    const uint8_t *cli_salt = cli_hdr + 32U;
    const uint8_t *cli_mac = cli_hdr + 64U;
    uint16_t cb_len = md_be16_read(cli_hdr + 96U);
    if (cb_len > 8192U) {
        md_secure_zero(srv_priv, sizeof(srv_priv));
        return -1;
    }

    char cb_raw[8193];
    if (cb_len > 0 && md_sock_read_full(sock, (uint8_t *)cb_raw, (size_t)cb_len) != 0) {
        md_secure_zero(srv_priv, sizeof(srv_priv));
        return -1;
    }
    cb_raw[cb_len] = '\0';

    md_client_banner_t parsed_cb;
    memset(&parsed_cb, 0, sizeof(parsed_cb));
    if (cb_len > 0) {
        int64_t tmp_i = 0;
        int tmp_b = 0;
        (void)md_json_get_str(cb_raw, cb_len, "client_name", parsed_cb.client_name, sizeof(parsed_cb.client_name));
        if (md_json_get_bool(cb_raw, cb_len, "view_only", &tmp_b) == 0) {
            parsed_cb.view_only = tmp_b;
        }
        (void)md_json_get_str(cb_raw, cb_len, "quality_mode", parsed_cb.quality_mode, sizeof(parsed_cb.quality_mode));
        if (md_json_get_int64(cb_raw, cb_len, "max_fps", &tmp_i) == 0) {
            parsed_cb.max_fps = (int)tmp_i;
        }
        (void)md_json_get_str(cb_raw, cb_len, "resolution", parsed_cb.resolution, sizeof(parsed_cb.resolution));
        if (md_json_get_int64(cb_raw, cb_len, "proto_caps", &tmp_i) == 0 && tmp_i >= 0) {
            parsed_cb.proto_caps = (uint32_t)tmp_i;
        }
    }
    if (out_cli_banner) {
        *out_cli_banner = parsed_cb;
    }

    if (is_rate_limited) {
        uint8_t st = MD_HS_STATUS_RATE_LIMITED;
        (void)md_sock_write_full(sock, &st, 1);
        md_secure_zero(srv_priv, sizeof(srv_priv));
        return -1;
    }

    uint8_t shared[32];
    if (md_x25519(shared, srv_priv, cli_pub) != 0) {
        uint8_t st = MD_HS_STATUS_AUTH_FAIL;
        (void)md_sock_write_full(sock, &st, 1);
        md_secure_zero(srv_priv, sizeof(srv_priv));
        return -2;
    }
    md_secure_zero(srv_priv, sizeof(srv_priv));

    uint8_t auth_key[32], s2c_key[32], c2s_key[32];
    char fp_hex[16];
    derive_mrdp_keys(shared, srv_salt, cli_salt, access_password,
                     auth_key, s2c_key, c2s_key, fp_hex);
    md_secure_zero(shared, sizeof(shared));

    uint8_t expected_cli_mac[32];
    compute_mrdp_auth_mac(auth_key, "client-auth-v1",
                          srv_pub, cli_pub, srv_salt, cli_salt,
                          expected_cli_mac);

    if (!md_ct_memeq(expected_cli_mac, cli_mac, 32U)) {
        uint8_t st = MD_HS_STATUS_AUTH_FAIL;
        (void)md_sock_write_full(sock, &st, 1);
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        md_secure_zero(expected_cli_mac, sizeof(expected_cli_mac));
        return -2;
    }
    md_secure_zero(expected_cli_mac, sizeof(expected_cli_mac));

    if (is_host_busy) {
        uint8_t st = MD_HS_STATUS_HOST_BUSY;
        (void)md_sock_write_full(sock, &st, 1);
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        return -3;
    }

    uint8_t perms = parsed_cb.view_only ? 0U : default_perm_flags;
    if (out_granted_perms) {
        *out_granted_perms = perms;
    }

    uint8_t srv_mac[32];
    compute_mrdp_auth_mac(auth_key, "server-auth-v1",
                          cli_pub, srv_pub, cli_salt, srv_salt,
                          srv_mac);
    md_secure_zero(auth_key, sizeof(auth_key));

    /* status(1) || srvMAC(32) || perms(1) || be16(init_w) || be16(init_h) = 38 bytes */
    uint8_t resp[38];
    resp[0] = MD_HS_STATUS_OK;
    memcpy(resp + 1, srv_mac, 32U);
    resp[33] = perms;
    md_be16_write(resp + 34, init_w);
    md_be16_write(resp + 36, init_h);

    if (md_sock_write_full(sock, resp, sizeof(resp)) != 0) {
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        return -1;
    }

    encconn_init(out_conn, sock, s2c_key, c2s_key, fp_hex);
    md_secure_zero(s2c_key, sizeof(s2c_key));
    md_secure_zero(c2s_key, sizeof(c2s_key));
    return 0;
}

int md_mrdp_client_handshake(md_sock_t sock,
                             const md_client_banner_t *cli_banner,
                             const char *access_password,
                             md_encconn_t *out_conn,
                             md_server_banner_t *out_srv_banner,
                             uint8_t *out_perms,
                             uint16_t *out_w, uint16_t *out_h) {
    if (!cli_banner || !out_conn) {
        return -1;
    }

    /* Read magic(6) || srvPub(32) || srvSalt(32) || be16(sbLen) */
    uint8_t srv_hdr[MD_MAGIC_LEN + 32U + 32U + 2U];
    if (md_sock_read_full(sock, srv_hdr, sizeof(srv_hdr)) != 0) {
        return -1;
    }
    if (memcmp(srv_hdr, MD_MRDP_MAGIC, MD_MAGIC_LEN) != 0) {
        return -1;
    }
    const uint8_t *srv_pub = srv_hdr + MD_MAGIC_LEN;
    const uint8_t *srv_salt = srv_hdr + MD_MAGIC_LEN + 32U;
    uint16_t sb_len = md_be16_read(srv_hdr + MD_MAGIC_LEN + 64U);
    if (sb_len > 8192U) {
        return -1;
    }

    char sb_raw[8193];
    if (sb_len > 0 && md_sock_read_full(sock, (uint8_t *)sb_raw, (size_t)sb_len) != 0) {
        return -1;
    }
    sb_raw[sb_len] = '\0';

    if (out_srv_banner) {
        memset(out_srv_banner, 0, sizeof(*out_srv_banner));
        if (sb_len > 0) {
            int64_t tmp_i = 0;
            (void)md_json_get_str(sb_raw, sb_len, "device_id", out_srv_banner->device_id, sizeof(out_srv_banner->device_id));
            (void)md_json_get_str(sb_raw, sb_len, "hostname", out_srv_banner->hostname, sizeof(out_srv_banner->hostname));
            (void)md_json_get_str(sb_raw, sb_len, "os", out_srv_banner->os_name, sizeof(out_srv_banner->os_name));
            (void)md_json_get_str(sb_raw, sb_len, "arch", out_srv_banner->arch_name, sizeof(out_srv_banner->arch_name));
            if (md_json_get_int64(sb_raw, sb_len, "proto_caps", &tmp_i) == 0 && tmp_i >= 0) {
                out_srv_banner->proto_caps = (uint32_t)tmp_i;
            }
        }
    }

    uint8_t cli_priv[32], cli_pub[32], cli_salt[32];
    if (md_rand_bytes(cli_priv, 32U) != 0 || md_rand_bytes(cli_salt, 32U) != 0) {
        return -1;
    }
    md_x25519_base(cli_pub, cli_priv);

    uint8_t shared[32];
    if (md_x25519(shared, cli_priv, srv_pub) != 0) {
        md_secure_zero(cli_priv, sizeof(cli_priv));
        return -1;
    }
    md_secure_zero(cli_priv, sizeof(cli_priv));

    uint8_t auth_key[32], s2c_key[32], c2s_key[32];
    char fp_hex[16];
    derive_mrdp_keys(shared, srv_salt, cli_salt, access_password,
                     auth_key, s2c_key, c2s_key, fp_hex);
    md_secure_zero(shared, sizeof(shared));

    uint8_t cli_mac[32];
    compute_mrdp_auth_mac(auth_key, "client-auth-v1",
                          srv_pub, cli_pub, srv_salt, cli_salt,
                          cli_mac);

    char e_name[192], e_qual[96], e_res[96];
    md_json_escape_str(cli_banner->client_name, e_name, sizeof(e_name));
    md_json_escape_str(cli_banner->quality_mode, e_qual, sizeof(e_qual));
    md_json_escape_str(cli_banner->resolution, e_res, sizeof(e_res));

    char cb_json[768];
    int cblen = snprintf(cb_json, sizeof(cb_json),
                         "{\"client_name\":\"%s\",\"view_only\":%s,\"quality_mode\":\"%s\",\"max_fps\":%d,\"resolution\":\"%s\",\"proto_caps\":%u}",
                         e_name, cli_banner->view_only ? "true" : "false",
                         e_qual, cli_banner->max_fps, e_res, (unsigned)cli_banner->proto_caps);
    if (cblen < 0 || (size_t)cblen >= sizeof(cb_json) || cblen > 0xFFFF) {
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        return -1;
    }

    uint8_t cli_hdr[32U + 32U + 32U + 2U];
    memcpy(cli_hdr, cli_pub, 32U);
    memcpy(cli_hdr + 32U, cli_salt, 32U);
    memcpy(cli_hdr + 64U, cli_mac, 32U);
    md_be16_write(cli_hdr + 96U, (uint16_t)cblen);

    if (md_sock_write_full(sock, cli_hdr, sizeof(cli_hdr)) != 0 ||
        md_sock_write_full(sock, (const uint8_t *)cb_json, (size_t)cblen) != 0) {
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        return -1;
    }

    uint8_t status = 0;
    if (md_sock_read_full(sock, &status, 1) != 0) {
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        return -1;
    }
    if (status != MD_HS_STATUS_OK) {
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        return -2;
    }

    uint8_t rest[37];
    if (md_sock_read_full(sock, rest, sizeof(rest)) != 0) {
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        return -1;
    }

    uint8_t expected_srv_mac[32];
    compute_mrdp_auth_mac(auth_key, "server-auth-v1",
                          cli_pub, srv_pub, cli_salt, srv_salt,
                          expected_srv_mac);
    md_secure_zero(auth_key, sizeof(auth_key));

    if (!md_ct_memeq(expected_srv_mac, rest, 32U)) {
        md_secure_zero(expected_srv_mac, sizeof(expected_srv_mac));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        return -3;
    }
    md_secure_zero(expected_srv_mac, sizeof(expected_srv_mac));

    if (out_perms) {
        *out_perms = rest[32];
    }
    if (out_w) {
        *out_w = md_be16_read(rest + 33);
    }
    if (out_h) {
        *out_h = md_be16_read(rest + 35);
    }

    /* Client sends with c2sKey and receives with s2cKey */
    encconn_init(out_conn, sock, c2s_key, s2c_key, fp_hex);
    md_secure_zero(s2c_key, sizeof(s2c_key));
    md_secure_zero(c2s_key, sizeof(c2s_key));
    return 0;
}

int md_encconn_write_msg(md_encconn_t *c, uint8_t msg_type,
                         const uint8_t *payload, uint32_t len) {
    if (!c || c->sock == MD_INVALID_SOCK || len > MD_MAX_ENCRYPTED_PAYLOAD) {
        return -1;
    }

    uint8_t hdr[5];
    hdr[0] = msg_type;
    md_be32_write(hdr + 1, len);

    uint8_t stack_buf[4096];
    uint8_t *cipher = stack_buf;
    if ((size_t)len > sizeof(stack_buf)) {
        cipher = (uint8_t *)malloc((size_t)len);
        if (!cipher) {
            return -1;
        }
    }

    uint8_t tag[16];
    uint8_t nonce[12];
    memset(nonce, 0, sizeof(nonce));

    md_mutex_lock(&c->write_mu);
    md_be64_write(nonce + 4, c->send_seq++);
    md_chacha20_poly1305_seal(c->send_key, nonce, hdr, sizeof(hdr),
                              payload, (size_t)len, cipher, tag);

    int rc = 0;
    if (md_sock_write_full(c->sock, hdr, sizeof(hdr)) != 0 ||
        (len > 0 && md_sock_write_full(c->sock, cipher, (size_t)len) != 0) ||
        md_sock_write_full(c->sock, tag, sizeof(tag)) != 0) {
        rc = -1;
    }
    md_mutex_unlock(&c->write_mu);

    if (cipher != stack_buf) {
        free(cipher);
    }
    return rc;
}

int md_encconn_read_msg(md_encconn_t *c, uint8_t *out_type,
                        uint8_t **out_payload, uint32_t *out_len) {
    if (!c || c->sock == MD_INVALID_SOCK || !out_type || !out_payload || !out_len) {
        return -1;
    }
    *out_payload = NULL;
    *out_len = 0;

    md_mutex_lock(&c->read_mu);

    uint8_t hdr[5];
    if (md_sock_read_full(c->sock, hdr, sizeof(hdr)) != 0) {
        md_mutex_unlock(&c->read_mu);
        return -1;
    }
    uint8_t msg_type = hdr[0];
    uint32_t len = md_be32_read(hdr + 1);
    if (len > MD_MAX_ENCRYPTED_PAYLOAD) {
        md_mutex_unlock(&c->read_mu);
        return -1;
    }

    uint8_t *cipher = NULL;
    if (len > 0) {
        cipher = (uint8_t *)malloc((size_t)len);
        if (!cipher) {
            md_mutex_unlock(&c->read_mu);
            return -1;
        }
        if (md_sock_read_full(c->sock, cipher, (size_t)len) != 0) {
            free(cipher);
            md_mutex_unlock(&c->read_mu);
            return -1;
        }
    }

    uint8_t tag[16];
    if (md_sock_read_full(c->sock, tag, sizeof(tag)) != 0) {
        free(cipher);
        md_mutex_unlock(&c->read_mu);
        return -1;
    }

    uint8_t *plain = (uint8_t *)malloc((size_t)len + 1U);
    if (!plain) {
        free(cipher);
        md_mutex_unlock(&c->read_mu);
        return -1;
    }

    uint8_t nonce[12];
    memset(nonce, 0, sizeof(nonce));
    md_be64_write(nonce + 4, c->recv_seq++);

    int rc = md_chacha20_poly1305_open(c->recv_key, nonce, hdr, sizeof(hdr),
                                       cipher, (size_t)len, tag, plain);
    md_mutex_unlock(&c->read_mu);
    free(cipher);

    if (rc != 0) {
        md_secure_zero(plain, (size_t)len + 1U);
        free(plain);
        return -1;
    }

    plain[len] = '\0';
    *out_type = msg_type;
    *out_payload = plain;
    *out_len = len;
    return 0;
}

void md_encconn_close(md_encconn_t *c) {
    if (!c) {
        return;
    }
    if (c->sock != MD_INVALID_SOCK) {
        md_sock_close(c->sock);
        c->sock = MD_INVALID_SOCK;
    }
    md_secure_zero(c->send_key, sizeof(c->send_key));
    md_secure_zero(c->recv_key, sizeof(c->recv_key));
    md_mutex_destroy(&c->write_mu);
    md_mutex_destroy(&c->read_mu);
}
