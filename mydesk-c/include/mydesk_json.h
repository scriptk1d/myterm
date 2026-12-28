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

#ifndef MYDESK_JSON_H
#define MYDESK_JSON_H

#include "mydesk_plat.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Extracts a string field from a simple JSON object, decoding escapes.
 * Returns 0 on success, -1 if missing, wrong type, malformed, or truncated. */
int md_json_get_str(const char *json, size_t json_len, const char *key,
                    char *out, size_t out_cap);

/* Extracts an int64 field from a simple JSON object.
 * Returns 0 on success, -1 if missing, wrong type, or malformed. */
int md_json_get_int64(const char *json, size_t json_len, const char *key,
                      int64_t *out_val);

/* Extracts a boolean field from a simple JSON object (0 or 1).
 * Returns 0 on success, -1 if missing, wrong type, or malformed. */
int md_json_get_bool(const char *json, size_t json_len, const char *key,
                     int *out_bool);

/* Escapes raw bytes for embedding inside JSON double quotes (without outer quotes).
 * Always NUL-terminates out when out_cap > 0. Returns total bytes needed (excluding NUL). */
size_t md_json_escape_str(const char *raw, char *out, size_t out_cap);

/* Writes [be16(len) || json_str] to socket s. Returns 0 on success, -1 on error. */
int md_write_len16_json(md_sock_t s, const char *json_str);

/* Reads [be16(len) || json_bytes] from socket s into buf, NUL-terminating buf.
 * Returns 0 on success, -1 on EOF, error, or buffer overflow. */
int md_read_len16_json(md_sock_t s, char *buf, size_t cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* MYDESK_JSON_H */
