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
 * SHA-512 (RFC 6234) and Ed25519 (RFC 8032)
 * -------------------------------------------------------------------------- */

static uint64_t rotr64(uint64_t x, int n) {
    return (x >> n) | (x << (64 - n));
}

static const uint64_t md_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

typedef struct md_sha512_ctx {
    uint64_t h[8];
    uint64_t len_lo;
    uint64_t len_hi;
    uint8_t  buf[128];
    size_t   buflen;
} md_sha512_ctx_t;

static void sha512_init(md_sha512_ctx_t *ctx) {
    ctx->h[0] = 0x6a09e667f3bcc908ULL;
    ctx->h[1] = 0xbb67ae8584caa73bULL;
    ctx->h[2] = 0x3c6ef372fe94f82bULL;
    ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->h[4] = 0x510e527fade682d1ULL;
    ctx->h[5] = 0x9b05688c2b3e6c1fULL;
    ctx->h[6] = 0x1f83d9abfb41bd6bULL;
    ctx->h[7] = 0x5be0cd19137e2179ULL;
    ctx->len_lo = 0;
    ctx->len_hi = 0;
    ctx->buflen = 0;
}

static void sha512_compress(md_sha512_ctx_t *ctx, const uint8_t block[128]) {
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, h;
    for (int i = 0; i < 16; i++) {
        w[i] = md_be64_read(block + (size_t)i * 8U);
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
        uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
    e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t temp1 = h + S1 + ch + md_sha512_k[i] + w[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t temp2 = S0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static void sha512_update(md_sha512_ctx_t *ctx, const uint8_t *data, size_t len) {
    uint64_t bits_lo = (uint64_t)len << 3;
    uint64_t bits_hi = (uint64_t)len >> 61;
    ctx->len_lo += bits_lo;
    if (ctx->len_lo < bits_lo) {
        ctx->len_hi++;
    }
    ctx->len_hi += bits_hi;

    while (len > 0) {
        size_t take = 128U - ctx->buflen;
        if (take > len) {
            take = len;
        }
        memcpy(ctx->buf + ctx->buflen, data, take);
        ctx->buflen += take;
        data += take;
        len -= take;
        if (ctx->buflen == 128U) {
            sha512_compress(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
}

static void sha512_final(md_sha512_ctx_t *ctx, uint8_t out[64]) {
    ctx->buf[ctx->buflen++] = 0x80U;
    if (ctx->buflen > 112U) {
        while (ctx->buflen < 128U) {
            ctx->buf[ctx->buflen++] = 0;
        }
        sha512_compress(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 112U) {
        ctx->buf[ctx->buflen++] = 0;
    }
    md_be64_write(ctx->buf + 112, ctx->len_hi);
    md_be64_write(ctx->buf + 120, ctx->len_lo);
    sha512_compress(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        md_be64_write(out + (size_t)i * 8U, ctx->h[i]);
    }
}

void md_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
    md_sha512_ctx_t ctx;
    sha512_init(&ctx);
    if (len > 0) {
        sha512_update(&ctx, data, len);
    }
    sha512_final(&ctx, out);
}

static const md_gf ed_gf0 = { 0 };
static const md_gf ed_gf1 = { 1 };
static const md_gf ed_D  = { 0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                             0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203 };
static const md_gf ed_D2 = { 0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                             0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406 };
static const md_gf ed_X  = { 0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                             0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169 };
static const md_gf ed_Y  = { 0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                             0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666 };
static const md_gf ed_I  = { 0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                             0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83 };
static const uint64_t ed_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
};

static void ed_set25519(md_gf r, const md_gf a) {
    for (int i = 0; i < 16; i++) r[i] = a[i];
}

static uint8_t ed_par25519(const md_gf a) {
    uint8_t d[32];
    gf_pack(d, a);
    return (uint8_t)(d[0] & 1U);
}

static int ed_neq25519(const md_gf a, const md_gf b) {
    uint8_t c[32], d[32];
    gf_pack(c, a);
    gf_pack(d, b);
    return !md_ct_memeq(c, d, 32U);
}

static void ed_pow2523(md_gf o, const md_gf i) {
    md_gf c;
    ed_set25519(c, i);
    for (int a = 250; a >= 0; a--) {
        gf_sqr(c, c);
        if (a != 1) gf_mul(c, c, i);
    }
    ed_set25519(o, c);
}

static void ed_cswap(md_gf p[4], md_gf q[4], uint8_t b) {
    for (int i = 0; i < 4; i++) gf_sel(p[i], q[i], (int)b);
}

static void ed_add(md_gf p[4], md_gf q[4]) {
    md_gf a, b, c, d, t, e, f, g, h;
    gf_sub(a, p[1], p[0]);
    gf_sub(t, q[1], q[0]);
    gf_mul(a, a, t);
    gf_add(b, p[0], p[1]);
    gf_add(t, q[0], q[1]);
    gf_mul(b, b, t);
    gf_mul(c, p[3], q[3]);
    gf_mul(c, c, ed_D2);
    gf_mul(d, p[2], q[2]);
    gf_add(d, d, d);
    gf_sub(e, b, a);
    gf_sub(f, d, c);
    gf_add(g, d, c);
    gf_add(h, b, a);
    gf_mul(p[0], e, f);
    gf_mul(p[1], h, g);
    gf_mul(p[2], g, f);
    gf_mul(p[3], e, h);
}

static void ed_pack(uint8_t r[32], md_gf p[4]) {
    md_gf tx, ty, zi;
    gf_inv(zi, p[2]);
    gf_mul(tx, p[0], zi);
    gf_mul(ty, p[1], zi);
    gf_pack(r, ty);
    r[31] ^= (uint8_t)(ed_par25519(tx) << 7);
}

static void ed_scalarmult(md_gf p[4], md_gf q[4], const uint8_t s[32]) {
    ed_set25519(p[0], ed_gf0);
    ed_set25519(p[1], ed_gf1);
    ed_set25519(p[2], ed_gf1);
    ed_set25519(p[3], ed_gf0);
    for (int i = 255; i >= 0; i--) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1U);
        ed_cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        ed_cswap(p, q, b);
    }
}

static void ed_scalarbase(md_gf p[4], const uint8_t s[32]) {
    md_gf q[4];
    ed_set25519(q[0], ed_X);
    ed_set25519(q[1], ed_Y);
    ed_set25519(q[2], ed_gf1);
    gf_mul(q[3], ed_X, ed_Y);
    ed_scalarmult(p, q, s);
}

static int ed_unpackneg(md_gf r[4], const uint8_t p[32]) {
    md_gf t, chk, num, den, den2, den4, den6;
    ed_set25519(r[2], ed_gf1);
    gf_unpack(r[1], p);
    gf_sqr(num, r[1]);
    gf_mul(den, num, ed_D);
    gf_sub(num, num, r[2]);
    gf_add(den, r[2], den);
    gf_sqr(den2, den);
    gf_sqr(den4, den2);
    gf_mul(den6, den4, den2);
    gf_mul(t, den6, num);
    gf_mul(t, t, den);
    ed_pow2523(t, t);
    gf_mul(t, t, num);
    gf_mul(t, t, den);
    gf_mul(t, t, den);
    gf_mul(r[0], t, den);

    gf_sqr(chk, r[0]);
    gf_mul(chk, chk, den);
    if (ed_neq25519(chk, num)) {
        gf_mul(r[0], r[0], ed_I);
    }
    gf_sqr(chk, r[0]);
    gf_mul(chk, chk, den);
    if (ed_neq25519(chk, num)) {
        return -1;
    }
    if (ed_par25519(r[0]) == ((p[31] >> 7) & 1U)) {
        gf_sub(r[0], ed_gf0, r[0]);
    }
    gf_mul(r[3], r[0], r[1]);
    return 0;
}

static void ed_modL(uint8_t r[32], int64_t x[64]) {
    int64_t carry;
    for (int i = 63; i >= 32; i--) {
        carry = 0;
        for (int j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * (int64_t)ed_L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (int j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (int64_t)ed_L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; j++) {
        x[j] -= carry * (int64_t)ed_L[j];
    }
    for (int i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void ed_reduce(uint8_t r[64]) {
    int64_t x[64];
    for (int i = 0; i < 64; i++) x[i] = (int64_t)r[i];
    for (int i = 0; i < 64; i++) r[i] = 0;
    ed_modL(r, x);
}

static int ed_scalar_is_canonical(const uint8_t s[32]) {
    for (int i = 31; i >= 0; i--) {
        if (s[i] < (uint8_t)ed_L[i]) return 1;
        if (s[i] > (uint8_t)ed_L[i]) return 0;
    }
    return 0; /* s == L is non-canonical */
}

void md_ed25519_public_from_seed(uint8_t pub_out[32], const uint8_t seed[32]) {
    uint8_t d[64];
    md_gf p[4];
    md_sha512(seed, 32U, d);
    d[0] &= 248U;
    d[31] &= 127U;
    d[31] |= 64U;
    ed_scalarbase(p, d);
    ed_pack(pub_out, p);
    md_secure_zero(d, sizeof(d));
}

void md_ed25519_sign(uint8_t sig_out[64], const uint8_t *msg, size_t msg_len,
                     const uint8_t seed[32], const uint8_t pub[32]) {
    uint8_t d[64], r[64], h[64];
    int64_t x[64];
    md_gf p[4];
    md_sha512_ctx_t ctx;

    md_sha512(seed, 32U, d);
    d[0] &= 248U;
    d[31] &= 127U;
    d[31] |= 64U;

    sha512_init(&ctx);
    sha512_update(&ctx, d + 32, 32U);
    if (msg_len > 0) sha512_update(&ctx, msg, msg_len);
    sha512_final(&ctx, r);
    ed_reduce(r);

    ed_scalarbase(p, r);
    ed_pack(sig_out, p);

    sha512_init(&ctx);
    sha512_update(&ctx, sig_out, 32U);
    sha512_update(&ctx, pub, 32U);
    if (msg_len > 0) sha512_update(&ctx, msg, msg_len);
    sha512_final(&ctx, h);
    ed_reduce(h);

    for (int i = 0; i < 64; i++) x[i] = 0;
    for (int i = 0; i < 32; i++) x[i] = (int64_t)r[i];
    for (int i = 0; i < 32; i++) {
        for (int j = 0; j < 32; j++) {
            x[i + j] += (int64_t)h[i] * (int64_t)d[j];
        }
    }
    ed_modL(sig_out + 32, x);
    md_secure_zero(d, sizeof(d));
    md_secure_zero(r, sizeof(r));
}

int md_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msg_len,
                      const uint8_t sig[64]) {
    uint8_t t[32], h[64];
    md_gf p[4], q[4];
    md_sha512_ctx_t ctx;

    if (!pub || !sig || (msg_len > 0 && !msg)) {
        return -1;
    }
    /* RFC 8032 strictness: reject non-canonical S >= L */
    if (!ed_scalar_is_canonical(sig + 32)) {
        return -1;
    }
    if (ed_unpackneg(q, pub) != 0) {
        return -1;
    }

    sha512_init(&ctx);
    sha512_update(&ctx, sig, 32U);
    sha512_update(&ctx, pub, 32U);
    if (msg_len > 0) sha512_update(&ctx, msg, msg_len);
    sha512_final(&ctx, h);
    ed_reduce(h);

    ed_scalarmult(p, q, h);
    ed_scalarbase(q, sig + 32);
    ed_add(p, q);
    ed_pack(t, p);

    return md_ct_memeq(sig, t, 32U) ? 0 : -1;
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

const char *md_proto_err_code(md_proto_err_t err) {
    switch (err) {
        case MD_PROTO_OK:                          return "OK";
        case MD_PROTO_ERR_BAD_TARGET:              return "MRDP-400";
        case MD_PROTO_ERR_AUTH_FAILED:             return "MRDP-401";
        case MD_PROTO_ERR_REJECTED:                return "MRDP-403";
        case MD_PROTO_ERR_LAN_NOT_FOUND:           return "MRDP-404";
        case MD_PROTO_ERR_APPROVAL_TIMEOUT:        return "MRDP-408";
        case MD_PROTO_ERR_HOST_BUSY:               return "MRDP-409";
        case MD_PROTO_ERR_SESSION_CLOSED:          return "MRDP-410";
        case MD_PROTO_ERR_DEVICE_ID_MISMATCH:      return "MRDP-422";
        case MD_PROTO_ERR_PROTOCOL_MISMATCH:       return "MRDP-426";
        case MD_PROTO_ERR_RATE_LIMITED:            return "MRDP-429";
        case MD_PROTO_ERR_DNS_FAILED:              return "MRDP-501";
        case MD_PROTO_ERR_CONN_REFUSED:            return "MRDP-502";
        case MD_PROTO_ERR_NET_UNREACHABLE:         return "MRDP-503";
        case MD_PROTO_ERR_TIMEOUT:                 return "MRDP-504";
        case MD_PROTO_ERR_AEAD_INTEGRITY:          return "MRDP-507";
        case MD_PROTO_ERR_HEARTBEAT_TIMEOUT:       return "MRDP-508";
        case MD_PROTO_ERR_RELAY_BAD_REQUEST:       return "MRLY-400";
        case MD_PROTO_ERR_RELAY_UNAUTHORIZED:      return "MRLY-401";
        case MD_PROTO_ERR_RELAY_FEATURE_DISABLED:  return "MRLY-403";
        case MD_PROTO_ERR_RELAY_HOST_OFFLINE:      return "MRLY-404";
        case MD_PROTO_ERR_RELAY_DEVICE_CONFLICT:   return "MRLY-409";
        case MD_PROTO_ERR_RELAY_SESSION_GONE:      return "MRLY-410";
        case MD_PROTO_ERR_RELAY_PROTOCOL_MISMATCH: return "MRLY-426";
        case MD_PROTO_ERR_RELAY_DNS_FAILED:        return "MRLY-501";
        case MD_PROTO_ERR_RELAY_UNREACHABLE:       return "MRLY-502";
        case MD_PROTO_ERR_RELAY_SESSION_LIMIT:     return "MRLY-503";
        case MD_PROTO_ERR_RELAY_TIMEOUT:           return "MRLY-504";
        default:                                   return "MRDP-503";
    }
}

const char *md_proto_err_title(md_proto_err_t err) {
    switch (err) {
        case MD_PROTO_OK:                          return "OK";
        case MD_PROTO_ERR_BAD_TARGET:              return "Invalid Target or Missing Relay Configuration";
        case MD_PROTO_ERR_AUTH_FAILED:             return "Access Password Rejected (E2EE MAC Failed)";
        case MD_PROTO_ERR_REJECTED:                return "Remote Operator Declined Session Request";
        case MD_PROTO_ERR_LAN_NOT_FOUND:           return "Device ID Not Found on Local Network";
        case MD_PROTO_ERR_APPROVAL_TIMEOUT:        return "Remote Operator Approval Timed Out";
        case MD_PROTO_ERR_HOST_BUSY:               return "Remote Host Busy (Single-Viewer Policy Active)";
        case MD_PROTO_ERR_SESSION_CLOSED:          return "Remote Host Closed Session";
        case MD_PROTO_ERR_DEVICE_ID_MISMATCH:      return "Target Device ID Mismatch";
        case MD_PROTO_ERR_PROTOCOL_MISMATCH:       return "MRDP v1 Protocol Handshake Mismatch";
        case MD_PROTO_ERR_RATE_LIMITED:            return "Authentication Rate Limit Triggered";
        case MD_PROTO_ERR_DNS_FAILED:              return "Host DNS Resolution Failed";
        case MD_PROTO_ERR_CONN_REFUSED:            return "TCP Connection Refused by Target Host";
        case MD_PROTO_ERR_NET_UNREACHABLE:         return "Target Host Network Unreachable";
        case MD_PROTO_ERR_TIMEOUT:                 return "Connection Timed Out";
        case MD_PROTO_ERR_AEAD_INTEGRITY:          return "Encrypted Stream AEAD Integrity Failure";
        case MD_PROTO_ERR_HEARTBEAT_TIMEOUT:       return "Encrypted Session Keepalive Watchdog Timed Out";
        case MD_PROTO_ERR_RELAY_BAD_REQUEST:       return "Malformed Relay Handshake Request";
        case MD_PROTO_ERR_RELAY_UNAUTHORIZED:      return "Relay Token Authentication Rejected";
        case MD_PROTO_ERR_RELAY_FEATURE_DISABLED:  return "Relay Port Penetration Disabled by Server Policy";
        case MD_PROTO_ERR_RELAY_HOST_OFFLINE:      return "Target Device Offline on Relay Server";
        case MD_PROTO_ERR_RELAY_DEVICE_CONFLICT:   return "Device ID Already Registered or Key-Pinned on Relay";
        case MD_PROTO_ERR_RELAY_SESSION_GONE:      return "Relay Rendezvous Session Expired or Cancelled";
        case MD_PROTO_ERR_RELAY_PROTOCOL_MISMATCH: return "Relay Endpoint Protocol Mismatch (Not MRLY v1)";
        case MD_PROTO_ERR_RELAY_DNS_FAILED:        return "Public Relay DNS Resolution Failed";
        case MD_PROTO_ERR_RELAY_UNREACHABLE:       return "Public Relay Server Unreachable";
        case MD_PROTO_ERR_RELAY_SESSION_LIMIT:     return "Public Relay Server at Maximum Session Capacity";
        case MD_PROTO_ERR_RELAY_TIMEOUT:           return "Relay Wake Timed Out Waiting for Host";
        default:                                   return "Protocol Transport Error";
    }
}

const char *md_relay_role_name(uint8_t role) {
    switch (role) {
        case MD_RELAY_ROLE_REGISTER_HOST:        return "REGISTER_HOST(0x01)";
        case MD_RELAY_ROLE_ACCEPT_SESSION:       return "ACCEPT_SESSION(0x02)";
        case MD_RELAY_ROLE_CONNECT_CLIENT:       return "CONNECT_CLIENT(0x03)";
        case MD_RELAY_ROLE_CONNECT_P2P:          return "CONNECT_P2P(0x04)";
        case MD_RELAY_ROLE_ACCEPT_P2P:           return "ACCEPT_P2P(0x05)";
        case MD_RELAY_ROLE_REGISTER_PORT_TUNNEL: return "REGISTER_PORT_TUNNEL(0x06)";
        case MD_RELAY_ROLE_ACCEPT_PORT_STREAM:   return "ACCEPT_PORT_STREAM(0x07)";
        case MD_RELAY_ROLE_QUERY_DEVICES:        return "QUERY_DEVICES(0x08)";
        default:                                 return "UNKNOWN_ROLE";
    }
}

const char *md_relay_status_name(uint8_t status) {
    switch (status) {
        case MD_RELAY_STATUS_OK:               return "OK(0x01)";
        case MD_RELAY_STATUS_UNAUTHORIZED:     return "UNAUTHORIZED(0x02)";
        case MD_RELAY_STATUS_HOST_OFFLINE:     return "HOST_OFFLINE(0x03)";
        case MD_RELAY_STATUS_TIMEOUT:          return "TIMEOUT(0x04)";
        case MD_RELAY_STATUS_BAD_REQUEST:      return "BAD_REQUEST(0x05)";
        case MD_RELAY_STATUS_SESSION_LIMIT:    return "SESSION_LIMIT(0x06)";
        case MD_RELAY_STATUS_DEVICE_CONFLICT:  return "DEVICE_CONFLICT(0x07)";
        case MD_RELAY_STATUS_SESSION_GONE:     return "SESSION_GONE(0x08)";
        case MD_RELAY_STATUS_FEATURE_DISABLED: return "FEATURE_DISABLED(0x09)";
        default:                               return "UNKNOWN_RELAY_STATUS";
    }
}

const char *md_mrdp_status_name(uint8_t status) {
    switch (status) {
        case MD_HS_STATUS_AUTH_FAIL:        return "AUTH_FAIL(0x00)";
        case MD_HS_STATUS_OK:               return "OK(0x01)";
        case MD_HS_STATUS_RATE_LIMITED:     return "RATE_LIMITED(0x02)";
        case MD_HS_STATUS_REJECTED:         return "REJECTED(0x03)";
        case MD_HS_STATUS_HOST_BUSY:        return "HOST_BUSY(0x04)";
        case MD_HS_STATUS_APPROVAL_TIMEOUT: return "APPROVAL_TIMEOUT(0x05)";
        case MD_HS_STATUS_APPROVAL_PENDING: return "APPROVAL_PENDING(0x10)";
        default:                            return "UNKNOWN_MRDP_STATUS";
    }
}

const char *md_mrdp_msg_name(uint8_t msg_type) {
    switch (msg_type) {
        case MD_MSG_FRAME_PATCH:         return "FRAME_PATCH(0x01)";
        case MD_MSG_FRAME_ACK:           return "FRAME_ACK(0x02)";
        case MD_MSG_POINTER:             return "POINTER(0x03)";
        case MD_MSG_KEY:                 return "KEY(0x04)";
        case MD_MSG_CLIPBOARD:           return "CLIPBOARD(0x05)";
        case MD_MSG_SPECIAL_KEY:         return "SPECIAL_KEY(0x06)";
        case MD_MSG_PING:                return "PING(0x07)";
        case MD_MSG_PONG:                return "PONG(0x08)";
        case MD_MSG_FORCE_KEY:           return "FORCE_KEY(0x09)";
        case MD_MSG_SERVER_INFO:         return "SERVER_INFO(0x0A)";
        case MD_MSG_DISPLAY_LIST:        return "DISPLAY_LIST(0x0B)";
        case MD_MSG_CONTROL_UPDATE:      return "CONTROL_UPDATE(0x0C)";
        case MD_MSG_CURSOR_POS:          return "CURSOR_POS(0x0D)";
        case MD_MSG_CURSOR_SHAPE:        return "CURSOR_SHAPE(0x0E)";
        case MD_MSG_VFS_REQ:             return "VFS_REQ(0x10)";
        case MD_MSG_VFS_RESP:            return "VFS_RESP(0x11)";
        case MD_MSG_SHELL_OPEN:          return "SHELL_OPEN(0x20)";
        case MD_MSG_SHELL_DATA:          return "SHELL_DATA(0x21)";
        case MD_MSG_SHELL_RESIZE:        return "SHELL_RESIZE(0x22)";
        case MD_MSG_SHELL_CLOSE:         return "SHELL_CLOSE(0x23)";
        case MD_MSG_SHELL_EXEC_REQ:      return "SHELL_EXEC_REQ(0x24)";
        case MD_MSG_SHELL_EXEC_RESP:     return "SHELL_EXEC_RESP(0x25)";
        case MD_MSG_CLIP_FILES_OFFER:    return "CLIP_FILES_OFFER(0x30)";
        case MD_MSG_CLIP_FILE_PULL_REQ:  return "CLIP_FILE_PULL_REQ(0x31)";
        case MD_MSG_CLIP_FILE_PULL_RESP: return "CLIP_FILE_PULL_RESP(0x32)";
        case MD_MSG_CLIP_FILES_READY:    return "CLIP_FILES_READY(0x33)";
        case MD_MSG_HOST_STATUS:         return "HOST_STATUS(0x34)";
        case MD_MSG_ELEVATION_REQ:       return "ELEVATION_REQ(0x35)";
        case MD_MSG_DISCONNECT:          return "DISCONNECT(0x36)";
        default:                         return "UNKNOWN_MSG";
    }
}

const char *md_detect_foreign_wire_magic(const uint8_t *buf, size_t len, int expect_mrly) {
    if (!buf || len < 4U) {
        return NULL;
    }
    if (expect_mrly && len >= 6U && memcmp(buf, MD_MRDP_MAGIC, 6U) == 0) {
        return "MRDP v1 Host Port (connected to port 21119 instead of Relay port 21118)";
    }
    if (!expect_mrly && len >= 6U && memcmp(buf, MD_MRLY_MAGIC, 6U) == 0) {
        return "MRLY v1 Relay Port (connected to port 21118 instead of Host port 21119)";
    }
    if (len >= 6U && (memcmp(buf, "SSH-2.", 6U) == 0 || memcmp(buf, "SSH-1.", 6U) == 0)) {
        return "SSH Server Banner";
    }
    if (len >= 6U && memcmp(buf, "RFB 00", 6U) == 0) {
        return "VNC/RFB Server Banner";
    }
    if (len >= 6U && (memcmp(buf, "HTTP/1", 6U) == 0 || memcmp(buf, "HTTP/2", 6U) == 0)) {
        return "HTTP Response Banner";
    }
    if (!expect_mrly && len >= 4U &&
        (memcmp(buf, "GET ", 4U) == 0 || memcmp(buf, "POST", 4U) == 0 ||
         memcmp(buf, "HEAD", 4U) == 0 || memcmp(buf, "PUT ", 4U) == 0)) {
        return "HTTP Request";
    }
    if (len >= 5U && (buf[0] == 0x15U || buf[0] == 0x16U) &&
        buf[1] == 0x03U && buf[2] <= 0x04U && buf[3] == 0x00U) {
        return "TLS/HTTPS Record";
    }
    return NULL;
}

md_proto_err_t md_map_sock_err_to_proto(md_sock_err_t serr, int is_relay) {
    switch (serr) {
        case MD_SOCK_OK:
            return MD_PROTO_OK;
        case MD_SOCK_ERR_INVALID_ARG:
            return is_relay ? MD_PROTO_ERR_RELAY_BAD_REQUEST : MD_PROTO_ERR_BAD_TARGET;
        case MD_SOCK_ERR_DNS:
            return is_relay ? MD_PROTO_ERR_RELAY_DNS_FAILED : MD_PROTO_ERR_DNS_FAILED;
        case MD_SOCK_ERR_TIMEOUT:
            return is_relay ? MD_PROTO_ERR_RELAY_TIMEOUT : MD_PROTO_ERR_TIMEOUT;
        case MD_SOCK_ERR_REFUSED:
            return is_relay ? MD_PROTO_ERR_RELAY_UNREACHABLE : MD_PROTO_ERR_CONN_REFUSED;
        case MD_SOCK_ERR_UNREACHABLE:
        case MD_SOCK_ERR_RESET:
        case MD_SOCK_ERR_EOF:
        case MD_SOCK_ERR_IO:
        default:
            return is_relay ? MD_PROTO_ERR_RELAY_UNREACHABLE : MD_PROTO_ERR_NET_UNREACHABLE;
    }
}

md_proto_err_t md_map_relay_wire_status(uint8_t status) {
    switch (status) {
        case MD_RELAY_STATUS_OK:               return MD_PROTO_OK;
        case MD_RELAY_STATUS_UNAUTHORIZED:     return MD_PROTO_ERR_RELAY_UNAUTHORIZED;
        case MD_RELAY_STATUS_HOST_OFFLINE:     return MD_PROTO_ERR_RELAY_HOST_OFFLINE;
        case MD_RELAY_STATUS_TIMEOUT:          return MD_PROTO_ERR_RELAY_TIMEOUT;
        case MD_RELAY_STATUS_BAD_REQUEST:      return MD_PROTO_ERR_RELAY_BAD_REQUEST;
        case MD_RELAY_STATUS_SESSION_LIMIT:    return MD_PROTO_ERR_RELAY_SESSION_LIMIT;
        case MD_RELAY_STATUS_DEVICE_CONFLICT:  return MD_PROTO_ERR_RELAY_DEVICE_CONFLICT;
        case MD_RELAY_STATUS_SESSION_GONE:     return MD_PROTO_ERR_RELAY_SESSION_GONE;
        case MD_RELAY_STATUS_FEATURE_DISABLED: return MD_PROTO_ERR_RELAY_FEATURE_DISABLED;
        default:                               return MD_PROTO_ERR_RELAY_PROTOCOL_MISMATCH;
    }
}

md_proto_err_t md_map_mrdp_wire_status(uint8_t status) {
    switch (status) {
        case MD_HS_STATUS_OK:               return MD_PROTO_OK;
        case MD_HS_STATUS_AUTH_FAIL:        return MD_PROTO_ERR_AUTH_FAILED;
        case MD_HS_STATUS_RATE_LIMITED:     return MD_PROTO_ERR_RATE_LIMITED;
        case MD_HS_STATUS_REJECTED:         return MD_PROTO_ERR_REJECTED;
        case MD_HS_STATUS_HOST_BUSY:        return MD_PROTO_ERR_HOST_BUSY;
        case MD_HS_STATUS_APPROVAL_TIMEOUT: return MD_PROTO_ERR_APPROVAL_TIMEOUT;
        default:                            return MD_PROTO_ERR_PROTOCOL_MISMATCH;
    }
}

int md_relay_client_handshake_ex(md_sock_t sock, const char *relay_token,
                                 uint8_t role, const char *id_payload,
                                 uint8_t *out_status,
                                 md_proto_err_t *out_err) {
    md_sock_err_t serr = MD_SOCK_OK;
    char peer[96];
    char tok_tag[48];
    char hex_buf[48];
    const char *id = id_payload ? id_payload : "";
    size_t id_len = strlen(id);

    if (out_status) {
        *out_status = 0U;
    }
    if (out_err) {
        *out_err = MD_PROTO_OK;
    }
    if (sock == MD_INVALID_SOCK || id_len == 0U || id_len > 64U) {
        if (out_err) {
            *out_err = MD_PROTO_ERR_RELAY_BAD_REQUEST;
        }
        return -1;
    }

    md_sock_get_peer_addr(sock, peer, sizeof(peer));
    md_redact_secret_tag(relay_token, tok_tag, sizeof(tok_tag));
    md_log_diag(1, "mrly", "Sending MRLY v1 greeting to %s: role=%s id='%s' token=%s",
                peer, md_relay_role_name(role), id, tok_tag);

    uint8_t init[MD_MAGIC_LEN + 1U];
    memcpy(init, MD_MRLY_MAGIC, MD_MAGIC_LEN);
    init[MD_MAGIC_LEN] = role;
    if (md_sock_write_full_ex(sock, init, sizeof(init), &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 1);
        md_log_diag(1, "mrly", "[%s] Failed sending MRLY greeting to %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    /* Read first 6 bytes of challenge so foreign 6..12-byte banners (MRDP/SSH/VNC/HTTP/TLS)
     * are detected immediately without stalling for 16 bytes. */
    uint8_t challenge[16];
    if (md_sock_read_full_ex(sock, challenge, 6U, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 1);
        md_log_diag(1, "mrly", "[%s] Failed reading MRLY challenge prefix from %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }
    const char *foreign = md_detect_foreign_wire_magic(challenge, 6U, 1);
    if (foreign != NULL) {
        md_hex_prefix(challenge, 6U, 6U, hex_buf, sizeof(hex_buf));
        md_log_diag(1, "mrly", "[MRLY-426] Foreign protocol detected on %s: %s (bytes=%s)",
                    peer, foreign, hex_buf);
        if (out_err) {
            *out_err = MD_PROTO_ERR_RELAY_PROTOCOL_MISMATCH;
        }
        return -1;
    }
    if (md_sock_read_full_ex(sock, challenge + 6U, 10U, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 1);
        md_log_diag(1, "mrly", "[%s] Failed reading MRLY 16B challenge from %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    md_hex_prefix(challenge, sizeof(challenge), 8U, hex_buf, sizeof(hex_buf));
    md_log_diag(2, "mrly", "Received 16B challenge from %s: chal=%s", peer, hex_buf);

    uint8_t mac[32];
    md_compute_relay_token_mac(relay_token, challenge, role, id, mac);

    uint8_t id_len_b = (uint8_t)id_len;
    if (md_sock_write_full_ex(sock, &id_len_b, 1U, &serr) != 0 ||
        md_sock_write_full_ex(sock, (const uint8_t *)id, id_len, &serr) != 0 ||
        md_sock_write_full_ex(sock, mac, sizeof(mac), &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 1);
        md_log_diag(1, "mrly", "[%s] Failed sending MRLY HMAC response to %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    uint8_t status = 0U;
    if (md_sock_read_full_ex(sock, &status, 1U, &serr) != 0) {
        md_proto_err_t perr = (serr == MD_SOCK_ERR_TIMEOUT &&
                               (role == MD_RELAY_ROLE_CONNECT_CLIENT || role == MD_RELAY_ROLE_CONNECT_P2P))
                              ? MD_PROTO_ERR_RELAY_TIMEOUT
                              : md_map_sock_err_to_proto(serr, 1);
        md_log_diag(1, "mrly", "[%s] Failed reading MRLY status byte from %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }
    if (out_status) {
        *out_status = status;
    }

    md_proto_err_t mapped = md_map_relay_wire_status(status);
    if (out_err) {
        *out_err = mapped;
    }
    if (status == MD_RELAY_STATUS_OK) {
        md_log_diag(1, "mrly", "MRLY handshake accepted by %s: role=%s status=%s",
                    peer, md_relay_role_name(role), md_relay_status_name(status));
        return 0;
    }
    md_log_diag(1, "mrly", "[%s] MRLY handshake rejected by %s: role=%s wire_status=0x%02x (%s) - %s",
                md_proto_err_code(mapped), peer, md_relay_role_name(role),
                (unsigned)status, md_relay_status_name(status), md_proto_err_title(mapped));
    return -1;
}

int md_relay_client_handshake(md_sock_t sock, const char *relay_token,
                              uint8_t role, const char *id_payload,
                              uint8_t *out_status) {
    return md_relay_client_handshake_ex(sock, relay_token, role, id_payload, out_status, NULL);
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

int md_mrdp_server_handshake_ex(md_sock_t sock,
                                const md_server_banner_t *srv_banner,
                                const char *access_password,
                                uint8_t default_perm_flags,
                                uint16_t init_w, uint16_t init_h,
                                int is_rate_limited, int is_host_busy,
                                md_encconn_t *out_conn,
                                md_client_banner_t *out_cli_banner,
                                uint8_t *out_granted_perms,
                                md_proto_err_t *out_err) {
    md_sock_err_t serr = MD_SOCK_OK;
    char peer[96];
    char pw_tag[48];
    char pub_hex[48];

    if (out_err) {
        *out_err = MD_PROTO_OK;
    }
    if (!srv_banner || !out_conn || sock == MD_INVALID_SOCK) {
        if (out_err) {
            *out_err = MD_PROTO_ERR_BAD_TARGET;
        }
        return -1;
    }

    md_sock_get_peer_addr(sock, peer, sizeof(peer));
    md_redact_secret_tag(access_password, pw_tag, sizeof(pw_tag));

    uint8_t srv_priv[32], srv_pub[32], srv_salt[32];
    if (md_rand_bytes(srv_priv, 32U) != 0 || md_rand_bytes(srv_salt, 32U) != 0) {
        if (out_err) {
            *out_err = MD_PROTO_ERR_NET_UNREACHABLE;
        }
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
        if (out_err) {
            *out_err = MD_PROTO_ERR_PROTOCOL_MISMATCH;
        }
        return -1;
    }

    md_hex_prefix(srv_pub, 32U, 8U, pub_hex, sizeof(pub_hex));
    md_log_diag(1, "mrdp-srv", "Sending MRDP v1 ServerHello to %s: id=%s caps=0x%x pw=%s",
                peer, srv_banner->device_id, (unsigned)srv_banner->proto_caps, pw_tag);
    md_log_diag(2, "mrdp-srv", "ServerHello ephemeral X25519 pub=%s banner_len=%d", pub_hex, jlen);

    /* Send magic(6) || srvPub(32) || srvSalt(32) || be16(jsonLen) || json */
    uint8_t hdr[MD_MAGIC_LEN + 32U + 32U + 2U];
    memcpy(hdr, MD_MRDP_MAGIC, MD_MAGIC_LEN);
    memcpy(hdr + MD_MAGIC_LEN, srv_pub, 32U);
    memcpy(hdr + MD_MAGIC_LEN + 32U, srv_salt, 32U);
    md_be16_write(hdr + MD_MAGIC_LEN + 64U, (uint16_t)jlen);

    if (md_sock_write_full_ex(sock, hdr, sizeof(hdr), &serr) != 0 ||
        md_sock_write_full_ex(sock, (const uint8_t *)json_buf, (size_t)jlen, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-srv", "[%s] Failed writing ServerHello to %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        md_secure_zero(srv_priv, sizeof(srv_priv));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    /* Read cliPub(32) || cliSalt(32) || cliMAC(32) || be16(cbLen) */
    uint8_t cli_hdr[32U + 32U + 32U + 2U];
    if (md_sock_read_full_ex(sock, cli_hdr, 6U, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(2, "mrdp-srv", "[%s] Peer %s closed before ClientAuth (%s)",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        md_secure_zero(srv_priv, sizeof(srv_priv));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }
    const char *foreign_cli = md_detect_foreign_wire_magic(cli_hdr, 6U, 0);
    if (foreign_cli != NULL) {
        md_log_diag(1, "mrdp-srv", "[MRDP-426] Peer %s sent foreign protocol instead of MRDP ClientAuth: %s",
                    peer, foreign_cli);
        md_secure_zero(srv_priv, sizeof(srv_priv));
        if (out_err) {
            *out_err = MD_PROTO_ERR_PROTOCOL_MISMATCH;
        }
        return -1;
    }
    if (md_sock_read_full_ex(sock, cli_hdr + 6U, sizeof(cli_hdr) - 6U, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-srv", "[%s] Truncated MRDP ClientAuth from %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        md_secure_zero(srv_priv, sizeof(srv_priv));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    const uint8_t *cli_pub = cli_hdr;
    const uint8_t *cli_salt = cli_hdr + 32U;
    const uint8_t *cli_mac = cli_hdr + 64U;
    uint16_t cb_len = md_be16_read(cli_hdr + 96U);
    if (cb_len > 8192U) {
        md_log_diag(1, "mrdp-srv", "[MRDP-426] ClientBanner length %u from %s exceeds 8192B limit",
                    (unsigned)cb_len, peer);
        md_secure_zero(srv_priv, sizeof(srv_priv));
        if (out_err) {
            *out_err = MD_PROTO_ERR_PROTOCOL_MISMATCH;
        }
        return -1;
    }

    char cb_raw[8193];
    if (cb_len > 0 && md_sock_read_full_ex(sock, (uint8_t *)cb_raw, (size_t)cb_len, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-srv", "[%s] Failed reading ClientBanner (%uB) from %s: %s",
                    md_proto_err_code(perr), (unsigned)cb_len, peer, md_sock_err_name(serr));
        md_secure_zero(srv_priv, sizeof(srv_priv));
        if (out_err) {
            *out_err = perr;
        }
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

    md_log_diag(2, "mrdp-srv", "Received ClientAuth from %s: client='%s' view_only=%d quality=%s fps=%d caps=0x%x",
                peer, parsed_cb.client_name[0] ? parsed_cb.client_name : "<anonymous>",
                parsed_cb.view_only, parsed_cb.quality_mode[0] ? parsed_cb.quality_mode : "default",
                parsed_cb.max_fps, (unsigned)parsed_cb.proto_caps);

    if (is_rate_limited) {
        uint8_t st = MD_HS_STATUS_RATE_LIMITED;
        (void)md_sock_write_full(sock, &st, 1);
        md_secure_zero(srv_priv, sizeof(srv_priv));
        md_log_diag(1, "mrdp-srv", "[MRDP-429] Rejecting %s with RATE_LIMITED (0x02)", peer);
        if (out_err) {
            *out_err = MD_PROTO_ERR_RATE_LIMITED;
        }
        return -1;
    }

    uint8_t shared[32];
    if (md_x25519(shared, srv_priv, cli_pub) != 0) {
        uint8_t st = MD_HS_STATUS_AUTH_FAIL;
        (void)md_sock_write_full(sock, &st, 1);
        md_secure_zero(srv_priv, sizeof(srv_priv));
        md_log_diag(1, "mrdp-srv", "[MRDP-401] Low-order X25519 public key from %s rejected", peer);
        if (out_err) {
            *out_err = MD_PROTO_ERR_AUTH_FAILED;
        }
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
        md_log_diag(1, "mrdp-srv", "[MRDP-401] Access password HMAC verification failed for %s (client='%s')",
                    peer, parsed_cb.client_name);
        if (out_err) {
            *out_err = MD_PROTO_ERR_AUTH_FAILED;
        }
        return -2;
    }
    md_secure_zero(expected_cli_mac, sizeof(expected_cli_mac));

    if (is_host_busy) {
        uint8_t st = MD_HS_STATUS_HOST_BUSY;
        (void)md_sock_write_full(sock, &st, 1);
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        md_log_diag(1, "mrdp-srv", "[MRDP-409] Rejecting authenticated peer %s with HOST_BUSY (0x04; single-viewer policy)",
                    peer);
        if (out_err) {
            *out_err = MD_PROTO_ERR_HOST_BUSY;
        }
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

    if (md_sock_write_full_ex(sock, resp, sizeof(resp), &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-srv", "[%s] Failed sending ServerFinish to %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    encconn_init(out_conn, sock, s2c_key, c2s_key, fp_hex);
    md_secure_zero(s2c_key, sizeof(s2c_key));
    md_secure_zero(c2s_key, sizeof(c2s_key));
    md_log_diag(1, "mrdp-srv", "MRDP v1 E2EE session established with %s: client='%s' perms=0x%02x screen=%ux%u fp=%s",
                peer, parsed_cb.client_name[0] ? parsed_cb.client_name : "<anonymous>",
                (unsigned)perms, (unsigned)init_w, (unsigned)init_h, fp_hex);
    return 0;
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
    return md_mrdp_server_handshake_ex(sock, srv_banner, access_password,
                                       default_perm_flags, init_w, init_h,
                                       is_rate_limited, is_host_busy,
                                       out_conn, out_cli_banner,
                                       out_granted_perms, NULL);
}

int md_mrdp_client_handshake_ex(md_sock_t sock,
                                const md_client_banner_t *cli_banner,
                                const char *access_password,
                                md_encconn_t *out_conn,
                                md_server_banner_t *out_srv_banner,
                                uint8_t *out_perms,
                                uint16_t *out_w, uint16_t *out_h,
                                uint8_t *out_wire_status,
                                md_proto_err_t *out_err) {
    md_sock_err_t serr = MD_SOCK_OK;
    char peer[96];
    char pw_tag[48];
    char hex_buf[48];

    if (out_wire_status) {
        *out_wire_status = 0xFFU;
    }
    if (out_err) {
        *out_err = MD_PROTO_OK;
    }
    if (!cli_banner || !out_conn || sock == MD_INVALID_SOCK) {
        if (out_err) {
            *out_err = MD_PROTO_ERR_BAD_TARGET;
        }
        return -1;
    }

    md_sock_get_peer_addr(sock, peer, sizeof(peer));
    md_redact_secret_tag(access_password, pw_tag, sizeof(pw_tag));
    md_log_diag(1, "mrdp-cli", "Awaiting MRDP v1 ServerHello from %s (client='%s', pw=%s)",
                peer, cli_banner->client_name, pw_tag);

    /* Read 6B magic first so foreign protocol banners (MRLY/SSH/VNC/HTTP/TLS)
     * never stall waiting for 72 bytes. */
    uint8_t srv_hdr[MD_MAGIC_LEN + 32U + 32U + 2U];
    if (md_sock_read_full_ex(sock, srv_hdr, MD_MAGIC_LEN, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-cli", "[%s] Failed reading MRDP magic from %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }
    if (memcmp(srv_hdr, MD_MRDP_MAGIC, MD_MAGIC_LEN) != 0) {
        const char *foreign = md_detect_foreign_wire_magic(srv_hdr, MD_MAGIC_LEN, 0);
        md_hex_prefix(srv_hdr, MD_MAGIC_LEN, MD_MAGIC_LEN, hex_buf, sizeof(hex_buf));
        md_log_diag(1, "mrdp-cli", "[MRDP-426] Invalid MRDP magic from %s: %s (bytes=%s)",
                    peer, foreign ? foreign : "unrecognized wire greeting", hex_buf);
        if (out_err) {
            *out_err = MD_PROTO_ERR_PROTOCOL_MISMATCH;
        }
        return -1;
    }
    if (md_sock_read_full_ex(sock, srv_hdr + MD_MAGIC_LEN, sizeof(srv_hdr) - MD_MAGIC_LEN, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-cli", "[%s] Truncated ServerHello header from %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    const uint8_t *srv_pub = srv_hdr + MD_MAGIC_LEN;
    const uint8_t *srv_salt = srv_hdr + MD_MAGIC_LEN + 32U;
    uint16_t sb_len = md_be16_read(srv_hdr + MD_MAGIC_LEN + 64U);
    if (sb_len > 8192U) {
        md_log_diag(1, "mrdp-cli", "[MRDP-426] ServerBanner length %u from %s exceeds 8192B limit",
                    (unsigned)sb_len, peer);
        if (out_err) {
            *out_err = MD_PROTO_ERR_PROTOCOL_MISMATCH;
        }
        return -1;
    }

    char sb_raw[8193];
    if (sb_len > 0 && md_sock_read_full_ex(sock, (uint8_t *)sb_raw, (size_t)sb_len, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-cli", "[%s] Failed reading ServerBanner (%uB) from %s: %s",
                    md_proto_err_code(perr), (unsigned)sb_len, peer, md_sock_err_name(serr));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }
    sb_raw[sb_len] = '\0';

    md_server_banner_t parsed_sb;
    memset(&parsed_sb, 0, sizeof(parsed_sb));
    if (sb_len > 0) {
        int64_t tmp_i = 0;
        (void)md_json_get_str(sb_raw, sb_len, "device_id", parsed_sb.device_id, sizeof(parsed_sb.device_id));
        (void)md_json_get_str(sb_raw, sb_len, "hostname", parsed_sb.hostname, sizeof(parsed_sb.hostname));
        (void)md_json_get_str(sb_raw, sb_len, "os", parsed_sb.os_name, sizeof(parsed_sb.os_name));
        (void)md_json_get_str(sb_raw, sb_len, "arch", parsed_sb.arch_name, sizeof(parsed_sb.arch_name));
        if (md_json_get_int64(sb_raw, sb_len, "proto_caps", &tmp_i) == 0 && tmp_i >= 0) {
            parsed_sb.proto_caps = (uint32_t)tmp_i;
        }
    }
    if (out_srv_banner) {
        *out_srv_banner = parsed_sb;
    }

    md_hex_prefix(srv_pub, 32U, 8U, hex_buf, sizeof(hex_buf));
    md_log_diag(1, "mrdp-cli", "Received ServerHello from %s: id=%s host='%s' os=%s/%s caps=0x%x",
                peer, parsed_sb.device_id, parsed_sb.hostname,
                parsed_sb.os_name, parsed_sb.arch_name, (unsigned)parsed_sb.proto_caps);
    md_log_diag(2, "mrdp-cli", "Peer X25519 pub=%s", hex_buf);

    uint8_t cli_priv[32], cli_pub[32], cli_salt[32];
    if (md_rand_bytes(cli_priv, 32U) != 0 || md_rand_bytes(cli_salt, 32U) != 0) {
        if (out_err) {
            *out_err = MD_PROTO_ERR_NET_UNREACHABLE;
        }
        return -1;
    }
    md_x25519_base(cli_pub, cli_priv);

    uint8_t shared[32];
    if (md_x25519(shared, cli_priv, srv_pub) != 0) {
        md_secure_zero(cli_priv, sizeof(cli_priv));
        md_log_diag(1, "mrdp-cli", "[MRDP-401] Rejected low-order X25519 public key from %s", peer);
        if (out_err) {
            *out_err = MD_PROTO_ERR_AUTH_FAILED;
        }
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
        if (out_err) {
            *out_err = MD_PROTO_ERR_PROTOCOL_MISMATCH;
        }
        return -1;
    }

    uint8_t cli_hdr[32U + 32U + 32U + 2U];
    memcpy(cli_hdr, cli_pub, 32U);
    memcpy(cli_hdr + 32U, cli_salt, 32U);
    memcpy(cli_hdr + 64U, cli_mac, 32U);
    md_be16_write(cli_hdr + 96U, (uint16_t)cblen);

    if (md_sock_write_full_ex(sock, cli_hdr, sizeof(cli_hdr), &serr) != 0 ||
        md_sock_write_full_ex(sock, (const uint8_t *)cb_json, (size_t)cblen, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-cli", "[%s] Failed writing ClientAuth to %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    uint8_t status = 0U;
    if (md_sock_read_full_ex(sock, &status, 1U, &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-cli", "[%s] Failed reading MRDP handshake status from %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    /* Handle ProtoCapStatusV2 intermediate APPROVAL_PENDING (0x10) state */
    if (status == MD_HS_STATUS_APPROVAL_PENDING) {
        md_log_diag(1, "mrdp-cli", "Handshake state -> APPROVAL_PENDING(0x10); waiting up to 35s for operator confirmation on %s",
                    peer);
        (void)md_sock_set_timeout(sock, 35000U);
        if (md_sock_read_full_ex(sock, &status, 1U, &serr) != 0) {
            md_proto_err_t perr = (serr == MD_SOCK_ERR_TIMEOUT || serr == MD_SOCK_ERR_EOF)
                                  ? MD_PROTO_ERR_APPROVAL_TIMEOUT
                                  : md_map_sock_err_to_proto(serr, 0);
            md_log_diag(1, "mrdp-cli", "[%s] Waiting for interactive approval from %s failed: %s",
                        md_proto_err_code(perr), peer, md_sock_err_name(serr));
            md_secure_zero(auth_key, sizeof(auth_key));
            md_secure_zero(s2c_key, sizeof(s2c_key));
            md_secure_zero(c2s_key, sizeof(c2s_key));
            if (out_err) {
                *out_err = perr;
            }
            return -1;
        }
    }

    if (out_wire_status) {
        *out_wire_status = status;
    }

    if (status != MD_HS_STATUS_OK) {
        md_proto_err_t perr = md_map_mrdp_wire_status(status);
        md_log_diag(1, "mrdp-cli", "[%s] MRDP handshake rejected by %s: wire_status=0x%02x (%s) - %s",
                    md_proto_err_code(perr), peer, (unsigned)status,
                    md_mrdp_status_name(status), md_proto_err_title(perr));
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        if (out_err) {
            *out_err = perr;
        }
        switch (status) {
            case MD_HS_STATUS_AUTH_FAIL:        return -2;
            case MD_HS_STATUS_RATE_LIMITED:     return -4;
            case MD_HS_STATUS_REJECTED:         return -5;
            case MD_HS_STATUS_HOST_BUSY:        return -6;
            case MD_HS_STATUS_APPROVAL_TIMEOUT: return -7;
            default:                            return -8;
        }
    }

    uint8_t rest[37];
    if (md_sock_read_full_ex(sock, rest, sizeof(rest), &serr) != 0) {
        md_proto_err_t perr = md_map_sock_err_to_proto(serr, 0);
        md_log_diag(1, "mrdp-cli", "[%s] Truncated ServerFinish from %s: %s",
                    md_proto_err_code(perr), peer, md_sock_err_name(serr));
        md_secure_zero(auth_key, sizeof(auth_key));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        if (out_err) {
            *out_err = perr;
        }
        return -1;
    }

    uint8_t expected_srv_mac[32];
    compute_mrdp_auth_mac(auth_key, "server-auth-v1",
                          cli_pub, srv_pub, cli_salt, srv_salt,
                          expected_srv_mac);
    md_secure_zero(auth_key, sizeof(auth_key));

    if (!md_ct_memeq(expected_srv_mac, rest, 32U)) {
        md_log_diag(1, "mrdp-cli", "[MRDP-401] Server mutual authentication MAC mismatch from %s", peer);
        md_secure_zero(expected_srv_mac, sizeof(expected_srv_mac));
        md_secure_zero(s2c_key, sizeof(s2c_key));
        md_secure_zero(c2s_key, sizeof(c2s_key));
        if (out_err) {
            *out_err = MD_PROTO_ERR_AUTH_FAILED;
        }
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
    md_log_diag(1, "mrdp-cli", "MRDP v1 E2EE session established with %s: id=%s perms=0x%02x screen=%ux%u fp=%s",
                peer, parsed_sb.device_id, (unsigned)rest[32],
                (unsigned)md_be16_read(rest + 33), (unsigned)md_be16_read(rest + 35), fp_hex);
    return 0;
}

int md_mrdp_client_handshake(md_sock_t sock,
                             const md_client_banner_t *cli_banner,
                             const char *access_password,
                             md_encconn_t *out_conn,
                             md_server_banner_t *out_srv_banner,
                             uint8_t *out_perms,
                             uint16_t *out_w, uint16_t *out_h) {
    return md_mrdp_client_handshake_ex(sock, cli_banner, access_password,
                                       out_conn, out_srv_banner,
                                       out_perms, out_w, out_h, NULL, NULL);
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
    uint64_t seq_used;
    memset(nonce, 0, sizeof(nonce));

    md_mutex_lock(&c->write_mu);
    seq_used = c->send_seq++;
    md_be64_write(nonce + 4, seq_used);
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
    if (rc == 0 && msg_type != MD_MSG_FRAME_PATCH && msg_type != MD_MSG_FRAME_ACK &&
        msg_type != MD_MSG_POINTER && msg_type != MD_MSG_CURSOR_POS) {
        int lvl = (msg_type == MD_MSG_PING || msg_type == MD_MSG_PONG) ? 3 : 2;
        md_log_diag(lvl, "mrdp-aead", "TX %s len=%u seq=%lu",
                    md_mrdp_msg_name(msg_type), (unsigned)len, (unsigned long)seq_used);
    }
    return rc;
}

int md_encconn_read_msg_ex(md_encconn_t *c, uint8_t *out_type,
                           uint8_t **out_payload, uint32_t *out_len,
                           md_proto_err_t *out_err) {
    md_sock_err_t serr = MD_SOCK_OK;
    uint64_t seq_used;

    if (out_err) {
        *out_err = MD_PROTO_OK;
    }
    if (!c || c->sock == MD_INVALID_SOCK || !out_type || !out_payload || !out_len) {
        if (out_err) {
            *out_err = MD_PROTO_ERR_BAD_TARGET;
        }
        return -1;
    }
    *out_payload = NULL;
    *out_len = 0;

    md_mutex_lock(&c->read_mu);

    uint8_t hdr[5];
    if (md_sock_read_full_ex(c->sock, hdr, sizeof(hdr), &serr) != 0) {
        md_mutex_unlock(&c->read_mu);
        if (out_err) {
            *out_err = md_map_sock_err_to_proto(serr, 0);
        }
        return -1;
    }
    uint8_t msg_type = hdr[0];
    uint32_t len = md_be32_read(hdr + 1);
    if (len > MD_MAX_ENCRYPTED_PAYLOAD) {
        md_mutex_unlock(&c->read_mu);
        md_log_diag(1, "mrdp-aead", "[MRDP-507] Oversized AEAD record length %u exceeds 32 MiB limit",
                    (unsigned)len);
        if (out_err) {
            *out_err = MD_PROTO_ERR_AEAD_INTEGRITY;
        }
        return -1;
    }

    uint8_t *cipher = NULL;
    if (len > 0) {
        cipher = (uint8_t *)malloc((size_t)len);
        if (!cipher) {
            md_mutex_unlock(&c->read_mu);
            if (out_err) {
                *out_err = MD_PROTO_ERR_NET_UNREACHABLE;
            }
            return -1;
        }
        if (md_sock_read_full_ex(c->sock, cipher, (size_t)len, &serr) != 0) {
            free(cipher);
            md_mutex_unlock(&c->read_mu);
            if (out_err) {
                *out_err = md_map_sock_err_to_proto(serr, 0);
            }
            return -1;
        }
    }

    uint8_t tag[16];
    if (md_sock_read_full_ex(c->sock, tag, sizeof(tag), &serr) != 0) {
        free(cipher);
        md_mutex_unlock(&c->read_mu);
        if (out_err) {
            *out_err = md_map_sock_err_to_proto(serr, 0);
        }
        return -1;
    }

    uint8_t *plain = (uint8_t *)malloc((size_t)len + 1U);
    if (!plain) {
        free(cipher);
        md_mutex_unlock(&c->read_mu);
        if (out_err) {
            *out_err = MD_PROTO_ERR_NET_UNREACHABLE;
        }
        return -1;
    }

    uint8_t nonce[12];
    memset(nonce, 0, sizeof(nonce));
    seq_used = c->recv_seq++;
    md_be64_write(nonce + 4, seq_used);

    int rc = md_chacha20_poly1305_open(c->recv_key, nonce, hdr, sizeof(hdr),
                                       cipher, (size_t)len, tag, plain);
    md_mutex_unlock(&c->read_mu);
    free(cipher);

    if (rc != 0) {
        md_secure_zero(plain, (size_t)len + 1U);
        free(plain);
        md_log_diag(1, "mrdp-aead", "[MRDP-507] ChaCha20-Poly1305 authentication tag mismatch on %s (seq=%lu, len=%u)",
                    md_mrdp_msg_name(msg_type), (unsigned long)seq_used, (unsigned)len);
        if (out_err) {
            *out_err = MD_PROTO_ERR_AEAD_INTEGRITY;
        }
        return -1;
    }

    plain[len] = '\0';
    *out_type = msg_type;
    *out_payload = plain;
    *out_len = len;
    if (msg_type != MD_MSG_FRAME_PATCH && msg_type != MD_MSG_FRAME_ACK &&
        msg_type != MD_MSG_POINTER && msg_type != MD_MSG_CURSOR_POS) {
        int lvl = (msg_type == MD_MSG_PING || msg_type == MD_MSG_PONG) ? 3 : 2;
        md_log_diag(lvl, "mrdp-aead", "RX %s len=%u seq=%lu",
                    md_mrdp_msg_name(msg_type), (unsigned)len, (unsigned long)seq_used);
    }
    return 0;
}

int md_encconn_read_msg(md_encconn_t *c, uint8_t *out_type,
                        uint8_t **out_payload, uint32_t *out_len) {
    return md_encconn_read_msg_ex(c, out_type, out_payload, out_len, NULL);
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
