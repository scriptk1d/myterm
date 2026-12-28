/*
 * mydesk_codec.h - Zero-dependency video dirty-tile delta codec for mydeskd.
 *
 * MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 *
 * Implements:
 *   - RFC 8878 compliant Zstandard framing (Raw and RLE blocks, <= 128 KB chunks)
 *   - Baseline ITU-T T.81 YCbCr 4:2:0 Huffman JPEG encoder (quality 35..95)
 *   - 64x64 FNV-1a dirty-tile delta encoder with horizontal band merging
 *   - MRDP v1 MsgFramePatch (0x01) packet builder
 */

#ifndef MYDESK_CODEC_H
#define MYDESK_CODEC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MD_TILE_SIZE                  64
#define MD_ZSTD_BLOCK_MAX             131072U

#define MD_PATCH_FLAG_DELTA           0x00U
#define MD_PATCH_FLAG_KEYFRAME        0x01U

#define MD_TILE_ENC_ZSTD_RGB          0x01U
#define MD_TILE_ENC_JPEG              0x02U
#define MD_TILE_ENC_BATCH_DELTA_ZSTD  0x03U

typedef enum md_quality_mode {
    MD_QUALITY_LOSSLESS = 0,
    MD_QUALITY_BALANCED = 1,
    MD_QUALITY_LOW_BANDWIDTH = 2
} md_quality_mode_t;

typedef struct md_encoder {
    int width;
    int height;
    int tiles_x;
    int tiles_y;
    int tile_count;
    md_quality_mode_t quality_mode;
    int jpeg_quality;
    uint64_t *prev_hashes;
    int has_prev;
    uint8_t *scratch_rgb;
    size_t scratch_rgb_cap;
    uint8_t *scratch_enc;
    size_t scratch_enc_cap;
} md_encoder_t;

/*
 * Computes 64-bit FNV-1a hash for a byte buffer.
 */
uint64_t md_fnv1a_64(const uint8_t *data, size_t len);

/*
 * Computes 64-bit FNV-1a hash for a rectangular RGBA tile.
 */
uint64_t md_tile_hash_rgba(const uint8_t *rgba, int stride,
                           int x0, int y0, int tw, int th);

/*
 * Returns the maximum output size in bytes for md_zstd_compress_raw().
 */
size_t md_zstd_compress_bound(size_t raw_len);

/*
 * Encodes raw bytes into a standards-compliant RFC 8878 Zstandard frame using
 * Raw_Block (type 0) and RLE_Block (type 1) chunks <= 128 KB.
 * Returns number of bytes written on success, or 0 if out_cap is insufficient.
 */
size_t md_zstd_compress_raw(const uint8_t *raw, size_t raw_len,
                            uint8_t *out, size_t out_cap);

/*
 * Returns a conservative maximum output size for md_jpeg_encode_rgba().
 */
size_t md_jpeg_encode_bound(int tw, int th);

/*
 * Encodes a rectangular RGBA region into a baseline YCbCr 4:2:0 Huffman JPEG.
 * Quality is clamped to [35, 95].
 * Returns number of bytes written on success, or 0 on error/insufficient space.
 */
size_t md_jpeg_encode_rgba(const uint8_t *rgba, int stride,
                           int x0, int y0, int tw, int th,
                           int quality, uint8_t *out, size_t out_cap);

/*
 * Parses a quality mode string ("lossless", "balanced", "low_bandwidth").
 * Defaults to MD_QUALITY_BALANCED if unrecognized.
 */
md_quality_mode_t md_quality_from_str(const char *s);

/*
 * Returns canonical string name for a quality mode.
 */
const char *md_quality_to_str(md_quality_mode_t mode);

/*
 * Initializes or resets the dirty-tile encoder state.
 */
int md_encoder_init(md_encoder_t *enc, md_quality_mode_t mode);
void md_encoder_free(md_encoder_t *enc);
void md_encoder_set_quality(md_encoder_t *enc, md_quality_mode_t mode);
void md_encoder_reset(md_encoder_t *enc);

/*
 * Encodes a full RGBA frame (width x height, stride = width * 4 unless > 0)
 * into an MRDP v1 MsgFramePatch (0x01) payload:
 *   be64(frame_seq) || be64(send_unix_ns) || patch
 *
 * Allocates *out_buf via malloc() when *out_len > 0 (caller must free()).
 * When force_key == 0 and no tiles changed, sets *out_buf = NULL,
 * *out_len = 0, *out_records = 0 and returns 0 (idle suppression).
 *
 * Returns 0 on success, -1 on error.
 */
int md_encoder_encode_frame(md_encoder_t *enc,
                            const uint8_t *rgba, int width, int height, int stride,
                            uint64_t frame_seq, uint64_t send_unix_ns,
                            int force_key,
                            uint8_t **out_buf, size_t *out_len,
                            int *out_records);

#ifdef __cplusplus
}
#endif

#endif /* MYDESK_CODEC_H */
