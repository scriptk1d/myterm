/*
 * mydesk_codec.c - Zero-dependency video dirty-tile delta codec for mydeskd.
 *
 * MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#include "mydesk_codec.h"
#include "mydesk_plat.h"

#include <stdlib.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * FNV-1a 64-bit Hashing
 * -------------------------------------------------------------------------- */

uint64_t md_fnv1a_64(const uint8_t *data, size_t len)
{
    uint64_t h = UINT64_C(14695981039346656037);
    size_t i;
    for (i = 0; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

uint64_t md_tile_hash_rgba(const uint8_t *rgba, int stride,
                           int x0, int y0, int tw, int th)
{
    uint64_t h = UINT64_C(14695981039346656037);
    int y;
    size_t row_bytes = (size_t)tw * 4U;
    for (y = 0; y < th; ++y) {
        const uint8_t *row = rgba + (size_t)(y0 + y) * (size_t)stride + (size_t)x0 * 4U;
        size_t i;
        for (i = 0; i < row_bytes; ++i) {
            h ^= (uint64_t)row[i];
            h *= UINT64_C(1099511628211);
        }
    }
    return h;
}

/* --------------------------------------------------------------------------
 * RFC 8878 Zstandard Framing (Raw_Block & RLE_Block)
 * -------------------------------------------------------------------------- */

size_t md_zstd_compress_bound(size_t raw_len)
{
    size_t blocks = (raw_len == 0U) ? 1U : ((raw_len + MD_ZSTD_BLOCK_MAX - 1U) / MD_ZSTD_BLOCK_MAX);
    /* Magic(4) + FHD(1) + FCS(4) + blocks * (BlockHeader(3)) + raw_len */
    return 9U + blocks * 3U + raw_len;
}

static int md_is_uniform_byte(const uint8_t *buf, size_t len)
{
    uint8_t v;
    size_t i;
    if (len < 4U) {
        return 0;
    }
    v = buf[0];
    for (i = 1; i < len; ++i) {
        if (buf[i] != v) {
            return 0;
        }
    }
    return 1;
}

size_t md_zstd_compress_raw(const uint8_t *raw, size_t raw_len,
                            uint8_t *out, size_t out_cap)
{
    size_t pos = 0;
    size_t off = 0;

    if (out_cap < 12U) {
        return 0;
    }
    /* RFC 8878 Magic_Number: 0xFD2FB528 little-endian */
    out[pos++] = 0x28U;
    out[pos++] = 0xB5U;
    out[pos++] = 0x2FU;
    out[pos++] = 0xFDU;

    /*
     * Frame_Header_Descriptor = 0xA0:
     *   bit 7..6 = 2 (FCS_Field_Size = 4 bytes LE)
     *   bit 5    = 1 (Single_Segment_Flag = 1, omits Window_Descriptor)
     *   bit 2    = 0 (Content_Checksum_Flag = 0)
     */
    out[pos++] = 0xA0U;
    md_le32_write(out + pos, (uint32_t)raw_len);
    pos += 4U;

    if (raw_len == 0U) {
        /* Emit single empty last raw block */
        uint32_t bh = 1U;
        out[pos++] = (uint8_t)(bh & 0xFFU);
        out[pos++] = (uint8_t)((bh >> 8) & 0xFFU);
        out[pos++] = (uint8_t)((bh >> 16) & 0xFFU);
        return pos;
    }

    while (off < raw_len) {
        size_t chunk = raw_len - off;
        uint32_t is_last;
        uint32_t bh;
        if (chunk > MD_ZSTD_BLOCK_MAX) {
            chunk = MD_ZSTD_BLOCK_MAX;
        }
        is_last = (off + chunk >= raw_len) ? 1U : 0U;

        if (md_is_uniform_byte(raw + off, chunk)) {
            /* Block_Type = 1 (RLE_Block) */
            if (pos + 4U > out_cap) {
                return 0;
            }
            bh = is_last | (1U << 1) | ((uint32_t)chunk << 3);
            out[pos++] = (uint8_t)(bh & 0xFFU);
            out[pos++] = (uint8_t)((bh >> 8) & 0xFFU);
            out[pos++] = (uint8_t)((bh >> 16) & 0xFFU);
            out[pos++] = raw[off];
        } else {
            /* Block_Type = 0 (Raw_Block) */
            if (pos + 3U + chunk > out_cap) {
                return 0;
            }
            bh = is_last | (0U << 1) | ((uint32_t)chunk << 3);
            out[pos++] = (uint8_t)(bh & 0xFFU);
            out[pos++] = (uint8_t)((bh >> 8) & 0xFFU);
            out[pos++] = (uint8_t)((bh >> 16) & 0xFFU);
            memcpy(out + pos, raw + off, chunk);
            pos += chunk;
        }
        off += chunk;
    }

    return pos;
}

/* --------------------------------------------------------------------------
 * Pure-C11 Baseline YCbCr 4:2:0 Huffman JPEG Encoder (ITU-T T.81)
 * -------------------------------------------------------------------------- */

/* Zigzag scan order */
static const uint8_t k_zigzag[64] = {
     0,  1,  5,  6, 14, 15, 27, 28,
     2,  4,  7, 13, 16, 26, 29, 42,
     3,  8, 12, 17, 25, 30, 41, 43,
     9, 11, 18, 24, 31, 40, 44, 53,
    10, 19, 23, 32, 39, 45, 52, 54,
    20, 22, 33, 38, 46, 51, 55, 60,
    21, 34, 37, 47, 50, 56, 59, 61,
    35, 36, 48, 49, 57, 58, 62, 63
};

/* Inverse of zigzag order: k_unzigzag[z] = natural index */
static const uint8_t k_unzigzag[64] = {
     0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63
};

/* Standard luminance quantization table (Annex K.1) */
static const uint8_t k_qtable_luma[64] = {
    16, 11, 10, 16,  24,  40,  51,  61,
    12, 12, 14, 19,  26,  58,  60,  55,
    14, 13, 16, 24,  40,  57,  69,  56,
    14, 17, 22, 29,  51,  87,  80,  62,
    18, 22, 37, 56,  68, 109, 103,  77,
    24, 35, 55, 64,  81, 104, 113,  92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103,  99
};

/* Standard chrominance quantization table (Annex K.1) */
static const uint8_t k_qtable_chroma[64] = {
    17, 18, 24, 47, 99, 99, 99, 99,
    18, 21, 26, 66, 99, 99, 99, 99,
    24, 26, 56, 99, 99, 99, 99, 99,
    47, 66, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99
};

/* Standard Huffman tables (Annex K.3) */
static const uint8_t k_dc_luma_bits[16] = {
    0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0
};
static const uint8_t k_dc_luma_vals[12] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
};

static const uint8_t k_dc_chroma_bits[16] = {
    0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0
};
static const uint8_t k_dc_chroma_vals[12] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11
};

static const uint8_t k_ac_luma_bits[16] = {
    0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125
};
static const uint8_t k_ac_luma_vals[162] = {
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12,
    0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
    0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16,
    0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
    0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
    0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
    0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
    0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
    0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6,
    0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
    0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4,
    0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
    0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA,
    0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA
};

static const uint8_t k_ac_chroma_bits[16] = {
    0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119
};
static const uint8_t k_ac_chroma_vals[162] = {
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21,
    0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91,
    0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33, 0x52, 0xF0,
    0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34,
    0xE1, 0x25, 0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26,
    0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38,
    0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
    0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    0x79, 0x7A, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96,
    0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5,
    0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4,
    0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
    0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2,
    0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA,
    0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9,
    0xEA, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
    0xF9, 0xFA
};

/*
 * Precomputed 8x8 DCT matrix:
 *   C[u][x] = alpha(u) * cos(((2*x + 1) * u * pi) / 16)
 *   alpha(0) = 1 / sqrt(8), alpha(u > 0) = 0.5
 * Hardcoded to avoid any libm (-lm) link dependency.
 */
static const double k_dct_mat[8][8] = {
    {  0.3535533905932738,  0.3535533905932738,  0.3535533905932738,  0.3535533905932738,
       0.3535533905932738,  0.3535533905932738,  0.3535533905932738,  0.3535533905932738 },
    {  0.4903926402016152,  0.4157348061512726,  0.2777851165098011,  0.0975451610080642,
      -0.0975451610080642, -0.2777851165098011, -0.4157348061512726, -0.4903926402016152 },
    {  0.4619397662556434,  0.1913417161825449, -0.1913417161825449, -0.4619397662556434,
      -0.4619397662556434, -0.1913417161825449,  0.1913417161825449,  0.4619397662556434 },
    {  0.4157348061512726, -0.0975451610080642, -0.4903926402016152, -0.2777851165098011,
       0.2777851165098011,  0.4903926402016152,  0.0975451610080642, -0.4157348061512726 },
    {  0.3535533905932738, -0.3535533905932738, -0.3535533905932738,  0.3535533905932738,
       0.3535533905932738, -0.3535533905932738, -0.3535533905932738,  0.3535533905932738 },
    {  0.2777851165098011, -0.4903926402016152,  0.0975451610080642,  0.4157348061512726,
      -0.4157348061512726, -0.0975451610080642,  0.4903926402016152, -0.2777851165098011 },
    {  0.1913417161825449, -0.4619397662556434,  0.4619397662556434, -0.1913417161825449,
      -0.1913417161825449,  0.4619397662556434, -0.4619397662556434,  0.1913417161825449 },
    {  0.0975451610080642, -0.2777851165098011,  0.4157348061512726, -0.4903926402016152,
       0.4903926402016152, -0.4157348061512726,  0.2777851165098011, -0.0975451610080642 }
};

typedef struct md_huff_code {
    uint16_t code;
    uint8_t bits;
} md_huff_code_t;

typedef struct md_huff_table {
    md_huff_code_t codes[256];
} md_huff_table_t;

typedef struct md_bitwriter {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    uint32_t acc;
    int nbits;
    int overflow;
} md_bitwriter_t;

static void bw_init(md_bitwriter_t *bw, uint8_t *buf, size_t cap)
{
    bw->buf = buf;
    bw->cap = cap;
    bw->pos = 0;
    bw->acc = 0;
    bw->nbits = 0;
    bw->overflow = 0;
}

static void bw_put_byte_raw(md_bitwriter_t *bw, uint8_t b)
{
    if (bw->pos >= bw->cap) {
        bw->overflow = 1;
        return;
    }
    bw->buf[bw->pos++] = b;
}

static void bw_put_bytes_raw(md_bitwriter_t *bw, const uint8_t *data, size_t len)
{
    if (bw->pos + len > bw->cap) {
        bw->overflow = 1;
        return;
    }
    memcpy(bw->buf + bw->pos, data, len);
    bw->pos += len;
}

static void bw_put_bits(md_bitwriter_t *bw, uint32_t bits, int count)
{
    bw->acc = (bw->acc << count) | (bits & ((1U << count) - 1U));
    bw->nbits += count;
    while (bw->nbits >= 8) {
        uint8_t byte;
        bw->nbits -= 8;
        byte = (uint8_t)((bw->acc >> bw->nbits) & 0xFFU);
        bw_put_byte_raw(bw, byte);
        if (byte == 0xFFU) {
            bw_put_byte_raw(bw, 0x00U);
        }
    }
}

static void bw_flush(md_bitwriter_t *bw)
{
    if (bw->nbits > 0) {
        int pad = 8 - bw->nbits;
        bw_put_bits(bw, (1U << pad) - 1U, pad);
    }
}

static void build_huff_table(md_huff_table_t *tbl,
                             const uint8_t bits[16],
                             const uint8_t *vals)
{
    uint16_t code = 0;
    size_t k = 0;
    int len;
    memset(tbl, 0, sizeof(*tbl));
    for (len = 1; len <= 16; ++len) {
        int count = (int)bits[len - 1];
        int i;
        for (i = 0; i < count; ++i) {
            uint8_t sym = vals[k++];
            tbl->codes[sym].code = code;
            tbl->codes[sym].bits = (uint8_t)len;
            code++;
        }
        code = (uint16_t)(code << 1);
    }
}

static int md_huff_inited = 0;
static md_huff_table_t g_dc_luma;
static md_huff_table_t g_dc_chroma;
static md_huff_table_t g_ac_luma;
static md_huff_table_t g_ac_chroma;

static void ensure_huff_tables(void)
{
    if (md_huff_inited) {
        return;
    }
    build_huff_table(&g_dc_luma, k_dc_luma_bits, k_dc_luma_vals);
    build_huff_table(&g_dc_chroma, k_dc_chroma_bits, k_dc_chroma_vals);
    build_huff_table(&g_ac_luma, k_ac_luma_bits, k_ac_luma_vals);
    build_huff_table(&g_ac_chroma, k_ac_chroma_bits, k_ac_chroma_vals);
    md_huff_inited = 1;
}

static int bit_category(int val)
{
    int abs_v = (val < 0) ? -val : val;
    int cat = 0;
    while (abs_v > 0) {
        abs_v >>= 1;
        cat++;
    }
    return cat;
}

static void encode_block(md_bitwriter_t *bw,
                         const double samples[64],
                         const double inv_q[64],
                         const md_huff_table_t *dc_tbl,
                         const md_huff_table_t *ac_tbl,
                         int *prev_dc)
{
    double tmp[64];
    int qcoef[64];
    int u, v, x, y;
    int dc_diff, cat;
    int run, last_nz;

    /* 1D DCT along rows */
    for (y = 0; y < 8; ++y) {
        for (u = 0; u < 8; ++u) {
            double sum = 0.0;
            for (x = 0; x < 8; ++x) {
                sum += k_dct_mat[u][x] * samples[y * 8 + x];
            }
            tmp[y * 8 + u] = sum;
        }
    }

    /* 1D DCT along columns + quantize */
    for (v = 0; v < 8; ++v) {
        for (u = 0; u < 8; ++u) {
            double sum = 0.0;
            double qv;
            int iv;
            for (y = 0; y < 8; ++y) {
                sum += k_dct_mat[v][y] * tmp[y * 8 + u];
            }
            qv = sum * inv_q[v * 8 + u];
            iv = (qv >= 0.0) ? (int)(qv + 0.5) : (int)(qv - 0.5);
            qcoef[k_zigzag[v * 8 + u]] = iv;
        }
    }

    /* Encode DC coefficient */
    dc_diff = qcoef[0] - *prev_dc;
    *prev_dc = qcoef[0];
    cat = bit_category(dc_diff);
    bw_put_bits(bw, dc_tbl->codes[cat].code, dc_tbl->codes[cat].bits);
    if (cat > 0) {
        uint32_t amp = (dc_diff >= 0) ? (uint32_t)dc_diff : (uint32_t)(dc_diff + (1 << cat) - 1);
        bw_put_bits(bw, amp, cat);
    }

    /* Find last non-zero AC coefficient */
    last_nz = 0;
    for (x = 63; x >= 1; --x) {
        if (qcoef[x] != 0) {
            last_nz = x;
            break;
        }
    }

    /* Encode AC coefficients */
    run = 0;
    for (x = 1; x <= last_nz; ++x) {
        int val = qcoef[x];
        if (val == 0) {
            run++;
            if (run == 16) {
                /* ZRL (0xF0) */
                bw_put_bits(bw, ac_tbl->codes[0xF0].code, ac_tbl->codes[0xF0].bits);
                run = 0;
            }
        } else {
            uint8_t sym;
            uint32_t amp;
            cat = bit_category(val);
            sym = (uint8_t)((run << 4) | cat);
            bw_put_bits(bw, ac_tbl->codes[sym].code, ac_tbl->codes[sym].bits);
            amp = (val >= 0) ? (uint32_t)val : (uint32_t)(val + (1 << cat) - 1);
            bw_put_bits(bw, amp, cat);
            run = 0;
        }
    }

    if (last_nz < 63) {
        /* EOB (0x00) */
        bw_put_bits(bw, ac_tbl->codes[0x00].code, ac_tbl->codes[0x00].bits);
    }
}

static void scale_qtable(const uint8_t base[64], int quality, uint8_t out_q[64], double out_inv[64])
{
    int scale;
    int i;
    if (quality < 35) {
        quality = 35;
    }
    if (quality > 95) {
        quality = 95;
    }
    scale = (quality < 50) ? (5000 / quality) : (200 - quality * 2);
    for (i = 0; i < 64; ++i) {
        int q = ((int)base[i] * scale + 50) / 100;
        if (q < 1) {
            q = 1;
        }
        if (q > 255) {
            q = 255;
        }
        out_q[i] = (uint8_t)q;
        out_inv[i] = 1.0 / (double)q;
    }
}

static void write_dht_segment(md_bitwriter_t *bw, uint8_t class_id,
                              const uint8_t bits[16],
                              const uint8_t *vals, size_t val_count)
{
    uint16_t len = (uint16_t)(2U + 1U + 16U + val_count);
    bw_put_byte_raw(bw, 0xFFU);
    bw_put_byte_raw(bw, 0xC4U);
    bw_put_byte_raw(bw, (uint8_t)(len >> 8));
    bw_put_byte_raw(bw, (uint8_t)(len & 0xFFU));
    bw_put_byte_raw(bw, class_id);
    bw_put_bytes_raw(bw, bits, 16U);
    bw_put_bytes_raw(bw, vals, val_count);
}

size_t md_jpeg_encode_bound(int tw, int th)
{
    if (tw <= 0 || th <= 0) {
        return 0;
    }
    /* Generous upper bound for headers + high-entropy worst-case tile */
    return 1024U + (size_t)tw * (size_t)th * 4U;
}

size_t md_jpeg_encode_rgba(const uint8_t *rgba, int stride,
                           int x0, int y0, int tw, int th,
                           int quality, uint8_t *out, size_t out_cap)
{
    md_bitwriter_t bw;
    uint8_t ql[64], qc[64];
    double inv_ql[64], inv_qc[64];
    uint8_t header[64];
    int mcu_w, mcu_h, mx, my;
    int prev_dc_y = 0, prev_dc_cb = 0, prev_dc_cr = 0;
    int i;

    if (!rgba || !out || tw <= 0 || th <= 0 || out_cap < 700U) {
        return 0;
    }
    ensure_huff_tables();
    scale_qtable(k_qtable_luma, quality, ql, inv_ql);
    scale_qtable(k_qtable_chroma, quality, qc, inv_qc);

    bw_init(&bw, out, out_cap);

    /* SOI */
    bw_put_byte_raw(&bw, 0xFFU);
    bw_put_byte_raw(&bw, 0xD8U);

    /* APP0 (JFIF 1.01) */
    {
        static const uint8_t app0[18] = {
            0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00,
            0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00
        };
        bw_put_bytes_raw(&bw, app0, sizeof(app0));
    }

    /* DQT (table 0: luma, table 1: chroma, written in zigzag order) */
    bw_put_byte_raw(&bw, 0xFFU);
    bw_put_byte_raw(&bw, 0xDBU);
    bw_put_byte_raw(&bw, 0x00U);
    bw_put_byte_raw(&bw, 0x84U); /* 2 + 2*(1+64) = 132 */
    bw_put_byte_raw(&bw, 0x00U);
    for (i = 0; i < 64; ++i) {
        header[i] = ql[k_unzigzag[i]];
    }
    bw_put_bytes_raw(&bw, header, 64U);
    bw_put_byte_raw(&bw, 0x01U);
    for (i = 0; i < 64; ++i) {
        header[i] = qc[k_unzigzag[i]];
    }
    bw_put_bytes_raw(&bw, header, 64U);

    /* SOF0 (Baseline DCT, 8-bit, YCbCr 4:2:0) */
    {
        uint8_t sof0[19] = {
            0xFF, 0xC0, 0x00, 0x11, 0x08,
            (uint8_t)((th >> 8) & 0xFF), (uint8_t)(th & 0xFF),
            (uint8_t)((tw >> 8) & 0xFF), (uint8_t)(tw & 0xFF),
            0x03,
            0x01, 0x22, 0x00, /* Y:  2x2, quant 0 */
            0x02, 0x11, 0x01, /* Cb: 1x1, quant 1 */
            0x03, 0x11, 0x01  /* Cr: 1x1, quant 1 */
        };
        bw_put_bytes_raw(&bw, sof0, sizeof(sof0));
    }

    /* DHT */
    write_dht_segment(&bw, 0x00U, k_dc_luma_bits, k_dc_luma_vals, sizeof(k_dc_luma_vals));
    write_dht_segment(&bw, 0x10U, k_ac_luma_bits, k_ac_luma_vals, sizeof(k_ac_luma_vals));
    write_dht_segment(&bw, 0x01U, k_dc_chroma_bits, k_dc_chroma_vals, sizeof(k_dc_chroma_vals));
    write_dht_segment(&bw, 0x11U, k_ac_chroma_bits, k_ac_chroma_vals, sizeof(k_ac_chroma_vals));

    /* SOS */
    {
        static const uint8_t sos[14] = {
            0xFF, 0xDA, 0x00, 0x0C, 0x03,
            0x01, 0x00, /* Y:  DC0/AC0 */
            0x02, 0x11, /* Cb: DC1/AC1 */
            0x03, 0x11, /* Cr: DC1/AC1 */
            0x00, 0x3F, 0x00
        };
        bw_put_bytes_raw(&bw, sos, sizeof(sos));
    }

    /* Encode 16x16 MCUs */
    mcu_w = (tw + 15) / 16;
    mcu_h = (th + 15) / 16;

    for (my = 0; my < mcu_h; ++my) {
        for (mx = 0; mx < mcu_w; ++mx) {
            double y_blk[4][64];
            double cb_blk[64];
            double cr_blk[64];
            int py, px;

            memset(cb_blk, 0, sizeof(cb_blk));
            memset(cr_blk, 0, sizeof(cr_blk));

            for (py = 0; py < 16; ++py) {
                int sy = my * 16 + py;
                if (sy >= th) {
                    sy = th - 1;
                }
                const uint8_t *row = rgba + (size_t)(y0 + sy) * (size_t)stride;
                for (px = 0; px < 16; ++px) {
                    int sx = mx * 16 + px;
                    const uint8_t *pix;
                    double r, g, b, yy, cb, cr;
                    int bi, bx, by, ci;
                    if (sx >= tw) {
                        sx = tw - 1;
                    }
                    pix = row + (size_t)(x0 + sx) * 4U;
                    r = (double)pix[0];
                    g = (double)pix[1];
                    b = (double)pix[2];
                    yy = 0.299 * r + 0.587 * g + 0.114 * b - 128.0;
                    cb = -0.168736 * r - 0.331264 * g + 0.5 * b;
                    cr = 0.5 * r - 0.418688 * g - 0.081312 * b;

                    bi = (py / 8) * 2 + (px / 8);
                    by = py % 8;
                    bx = px % 8;
                    y_blk[bi][by * 8 + bx] = yy;

                    ci = (py / 2) * 8 + (px / 2);
                    cb_blk[ci] += cb * 0.25;
                    cr_blk[ci] += cr * 0.25;
                }
            }

            encode_block(&bw, y_blk[0], inv_ql, &g_dc_luma, &g_ac_luma, &prev_dc_y);
            encode_block(&bw, y_blk[1], inv_ql, &g_dc_luma, &g_ac_luma, &prev_dc_y);
            encode_block(&bw, y_blk[2], inv_ql, &g_dc_luma, &g_ac_luma, &prev_dc_y);
            encode_block(&bw, y_blk[3], inv_ql, &g_dc_luma, &g_ac_luma, &prev_dc_y);
            encode_block(&bw, cb_blk, inv_qc, &g_dc_chroma, &g_ac_chroma, &prev_dc_cb);
            encode_block(&bw, cr_blk, inv_qc, &g_dc_chroma, &g_ac_chroma, &prev_dc_cr);

            if (bw.overflow) {
                return 0;
            }
        }
    }

    bw_flush(&bw);

    /* EOI */
    bw_put_byte_raw(&bw, 0xFFU);
    bw_put_byte_raw(&bw, 0xD9U);

    if (bw.overflow) {
        return 0;
    }
    return bw.pos;
}

/* --------------------------------------------------------------------------
 * Quality Mode Helpers & Dirty-Tile Delta Encoder
 * -------------------------------------------------------------------------- */

md_quality_mode_t md_quality_from_str(const char *s)
{
    if (!s) {
        return MD_QUALITY_BALANCED;
    }
    if (strcmp(s, "lossless") == 0) {
        return MD_QUALITY_LOSSLESS;
    }
    if (strcmp(s, "low_bandwidth") == 0 || strcmp(s, "low") == 0) {
        return MD_QUALITY_LOW_BANDWIDTH;
    }
    return MD_QUALITY_BALANCED;
}

const char *md_quality_to_str(md_quality_mode_t mode)
{
    switch (mode) {
    case MD_QUALITY_LOSSLESS:
        return "lossless";
    case MD_QUALITY_LOW_BANDWIDTH:
        return "low_bandwidth";
    case MD_QUALITY_BALANCED:
    default:
        return "balanced";
    }
}

int md_encoder_init(md_encoder_t *enc, md_quality_mode_t mode)
{
    if (!enc) {
        return -1;
    }
    memset(enc, 0, sizeof(*enc));
    md_encoder_set_quality(enc, mode);
    return 0;
}

void md_encoder_free(md_encoder_t *enc)
{
    if (!enc) {
        return;
    }
    free(enc->prev_hashes);
    free(enc->scratch_rgb);
    free(enc->scratch_enc);
    memset(enc, 0, sizeof(*enc));
}

void md_encoder_set_quality(md_encoder_t *enc, md_quality_mode_t mode)
{
    if (!enc) {
        return;
    }
    enc->quality_mode = mode;
    switch (mode) {
    case MD_QUALITY_LOSSLESS:
        enc->jpeg_quality = 92;
        break;
    case MD_QUALITY_LOW_BANDWIDTH:
        enc->jpeg_quality = 48;
        break;
    case MD_QUALITY_BALANCED:
    default:
        enc->jpeg_quality = 75;
        break;
    }
}

void md_encoder_reset(md_encoder_t *enc)
{
    if (!enc) {
        return;
    }
    enc->has_prev = 0;
}

static int ensure_buf(uint8_t **ptr, size_t *cap, size_t need)
{
    uint8_t *nb;
    size_t ncap;
    if (*cap >= need) {
        return 0;
    }
    ncap = (*cap == 0U) ? 4096U : *cap;
    while (ncap < need) {
        if (ncap > (SIZE_MAX / 2U)) {
            ncap = need;
            break;
        }
        ncap *= 2U;
    }
    nb = (uint8_t *)realloc(*ptr, ncap);
    if (!nb) {
        return -1;
    }
    *ptr = nb;
    *cap = ncap;
    return 0;
}

static void pack_rgba_to_rgb(const uint8_t *rgba, int stride,
                             int x0, int y0, int tw, int th,
                             uint8_t *dst)
{
    int y, x;
    for (y = 0; y < th; ++y) {
        const uint8_t *row = rgba + (size_t)(y0 + y) * (size_t)stride + (size_t)x0 * 4U;
        for (x = 0; x < tw; ++x) {
            dst[0] = row[x * 4 + 0];
            dst[1] = row[x * 4 + 1];
            dst[2] = row[x * 4 + 2];
            dst += 3;
        }
    }
}

int md_encoder_encode_frame(md_encoder_t *enc,
                            const uint8_t *rgba, int width, int height, int stride,
                            uint64_t frame_seq, uint64_t send_unix_ns,
                            int force_key,
                            uint8_t **out_buf, size_t *out_len,
                            int *out_records)
{
    int tiles_x, tiles_y, tile_count;
    int tx, ty;
    int is_key;
    uint8_t *dirty = NULL;
    uint8_t *pkt = NULL;
    size_t pkt_cap = 0;
    size_t pkt_pos = 0;
    int record_count = 0;

    if (!enc || !rgba || width <= 0 || height <= 0 || !out_buf || !out_len || !out_records) {
        return -1;
    }
    if (stride <= 0) {
        stride = width * 4;
    }

    *out_buf = NULL;
    *out_len = 0;
    *out_records = 0;

    tiles_x = (width + MD_TILE_SIZE - 1) / MD_TILE_SIZE;
    tiles_y = (height + MD_TILE_SIZE - 1) / MD_TILE_SIZE;
    tile_count = tiles_x * tiles_y;

    if (enc->width != width || enc->height != height || !enc->prev_hashes) {
        uint64_t *nh = (uint64_t *)realloc(enc->prev_hashes,
                                           (size_t)tile_count * sizeof(uint64_t));
        if (!nh) {
            return -1;
        }
        enc->prev_hashes = nh;
        enc->width = width;
        enc->height = height;
        enc->tiles_x = tiles_x;
        enc->tiles_y = tiles_y;
        enc->tile_count = tile_count;
        enc->has_prev = 0;
    }

    is_key = (force_key || !enc->has_prev) ? 1 : 0;

    dirty = (uint8_t *)calloc((size_t)tile_count, 1U);
    if (!dirty) {
        return -1;
    }

    /* Phase 1: Hash tiles and mark dirty entries */
    for (ty = 0; ty < tiles_y; ++ty) {
        int y0 = ty * MD_TILE_SIZE;
        int th = (y0 + MD_TILE_SIZE <= height) ? MD_TILE_SIZE : (height - y0);
        for (tx = 0; tx < tiles_x; ++tx) {
            int x0 = tx * MD_TILE_SIZE;
            int tw = (x0 + MD_TILE_SIZE <= width) ? MD_TILE_SIZE : (width - x0);
            int idx = ty * tiles_x + tx;
            uint64_t h = md_tile_hash_rgba(rgba, stride, x0, y0, tw, th);
            if (is_key || h != enc->prev_hashes[idx]) {
                dirty[idx] = 1U;
                enc->prev_hashes[idx] = h;
            }
        }
    }
    enc->has_prev = 1;

    /* Count dirty tiles; skip empty delta frames */
    {
        int any_dirty = 0;
        int i;
        for (i = 0; i < tile_count; ++i) {
            if (dirty[i]) {
                any_dirty = 1;
                break;
            }
        }
        if (!any_dirty && !is_key) {
            free(dirty);
            return 0;
        }
    }

    /* Reserve MsgFramePatch header: 8(seq) + 8(ts) + 7(patch hdr) = 23 bytes */
    pkt_cap = 23U + (size_t)tile_count * 2048U;
    if (pkt_cap < 65536U) {
        pkt_cap = 65536U;
    }
    pkt = (uint8_t *)malloc(pkt_cap);
    if (!pkt) {
        free(dirty);
        return -1;
    }
    pkt_pos = 23U;

    /* Phase 2: Encode dirty tiles (with optional horizontal band merge up to 256x64) */
    for (ty = 0; ty < tiles_y; ++ty) {
        int y0 = ty * MD_TILE_SIZE;
        int th = (y0 + MD_TILE_SIZE <= height) ? MD_TILE_SIZE : (height - y0);
        tx = 0;
        while (tx < tiles_x) {
            int idx = ty * tiles_x + tx;
            int x0, tw, span_tiles, max_span;
            uint8_t enc_kind;
            size_t enc_len = 0;
            size_t rgb_need, zstd_need, jpeg_need;

            if (!dirty[idx]) {
                tx++;
                continue;
            }

            span_tiles = 1;
            max_span = (enc->quality_mode == MD_QUALITY_LOW_BANDWIDTH) ? 4 : 1;
            while (span_tiles < max_span && (tx + span_tiles) < tiles_x &&
                   dirty[ty * tiles_x + tx + span_tiles]) {
                span_tiles++;
            }

            x0 = tx * MD_TILE_SIZE;
            tw = span_tiles * MD_TILE_SIZE;
            if (x0 + tw > width) {
                tw = width - x0;
            }

            rgb_need = (size_t)tw * (size_t)th * 3U;
            zstd_need = md_zstd_compress_bound(rgb_need);
            jpeg_need = md_jpeg_encode_bound(tw, th);

            if (enc->quality_mode == MD_QUALITY_LOSSLESS) {
                if (ensure_buf(&enc->scratch_rgb, &enc->scratch_rgb_cap, rgb_need) != 0 ||
                    ensure_buf(&enc->scratch_enc, &enc->scratch_enc_cap, zstd_need) != 0) {
                    free(pkt);
                    free(dirty);
                    return -1;
                }
                pack_rgba_to_rgb(rgba, stride, x0, y0, tw, th, enc->scratch_rgb);
                enc_len = md_zstd_compress_raw(enc->scratch_rgb, rgb_need,
                                               enc->scratch_enc, enc->scratch_enc_cap);
                enc_kind = MD_TILE_ENC_ZSTD_RGB;
            } else {
                if (ensure_buf(&enc->scratch_enc, &enc->scratch_enc_cap,
                               (jpeg_need > zstd_need) ? jpeg_need : zstd_need) != 0) {
                    free(pkt);
                    free(dirty);
                    return -1;
                }
                enc_len = md_jpeg_encode_rgba(rgba, stride, x0, y0, tw, th,
                                              enc->jpeg_quality,
                                              enc->scratch_enc, enc->scratch_enc_cap);
                enc_kind = MD_TILE_ENC_JPEG;
                if (enc_len == 0) {
                    /* Fallback to Zstd RGB if JPEG encoding failed */
                    if (ensure_buf(&enc->scratch_rgb, &enc->scratch_rgb_cap, rgb_need) != 0) {
                        free(pkt);
                        free(dirty);
                        return -1;
                    }
                    pack_rgba_to_rgb(rgba, stride, x0, y0, tw, th, enc->scratch_rgb);
                    enc_len = md_zstd_compress_raw(enc->scratch_rgb, rgb_need,
                                                   enc->scratch_enc, enc->scratch_enc_cap);
                    enc_kind = MD_TILE_ENC_ZSTD_RGB;
                }
            }

            if (enc_len == 0) {
                free(pkt);
                free(dirty);
                return -1;
            }

            /* Record header: be16(x0)||be16(y0)||be16(tw)||be16(th)||enc_kind(1B)||be32(len) = 13B */
            if (ensure_buf(&pkt, &pkt_cap, pkt_pos + 13U + enc_len) != 0) {
                free(pkt);
                free(dirty);
                return -1;
            }
            md_be16_write(pkt + pkt_pos + 0, (uint16_t)x0);
            md_be16_write(pkt + pkt_pos + 2, (uint16_t)y0);
            md_be16_write(pkt + pkt_pos + 4, (uint16_t)tw);
            md_be16_write(pkt + pkt_pos + 6, (uint16_t)th);
            pkt[pkt_pos + 8] = enc_kind;
            md_be32_write(pkt + pkt_pos + 9, (uint32_t)enc_len);
            memcpy(pkt + pkt_pos + 13, enc->scratch_enc, enc_len);
            pkt_pos += 13U + enc_len;
            record_count++;

            tx += span_tiles;
        }
    }

    free(dirty);

    /* Write MsgFramePatch outer header */
    md_be64_write(pkt + 0, frame_seq);
    md_be64_write(pkt + 8, send_unix_ns);
    pkt[16] = is_key ? MD_PATCH_FLAG_KEYFRAME : MD_PATCH_FLAG_DELTA;
    md_be16_write(pkt + 17, (uint16_t)width);
    md_be16_write(pkt + 19, (uint16_t)height);
    md_be16_write(pkt + 21, (uint16_t)record_count);

    *out_buf = pkt;
    *out_len = pkt_pos;
    *out_records = record_count;
    return 0;
}
