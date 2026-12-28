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

#include "mydesk_json.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int is_json_ws(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static size_t skip_ws(const char *s, size_t len, size_t pos) {
    while (pos < len && is_json_ws(s[pos])) {
        pos++;
    }
    return pos;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static int parse_hex4(const char *s, size_t len, size_t pos, uint32_t *out) {
    if (pos + 4 > len) {
        return -1;
    }
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(s[pos + (size_t)i]);
        if (h < 0) {
            return -1;
        }
        v = (v << 4) | (uint32_t)h;
    }
    *out = v;
    return 0;
}

static size_t encode_utf8(uint32_t cp, char *dst, size_t avail) {
    if (cp <= 0x7FU) {
        if (avail < 1) {
            return 0;
        }
        dst[0] = (char)cp;
        return 1;
    } else if (cp <= 0x7FFU) {
        if (avail < 2) {
            return 0;
        }
        dst[0] = (char)(0xC0U | (cp >> 6));
        dst[1] = (char)(0x80U | (cp & 0x3FU));
        return 2;
    } else if (cp <= 0xFFFFU) {
        if (avail < 3) {
            return 0;
        }
        dst[0] = (char)(0xE0U | (cp >> 12));
        dst[1] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        dst[2] = (char)(0x80U | (cp & 0x3FU));
        return 3;
    } else if (cp <= 0x10FFFFU) {
        if (avail < 4) {
            return 0;
        }
        dst[0] = (char)(0xF0U | (cp >> 18));
        dst[1] = (char)(0x80U | ((cp >> 12) & 0x3FU));
        dst[2] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        dst[3] = (char)(0x80U | (cp & 0x3FU));
        return 4;
    }
    return 0;
}

/* Parses a JSON string starting at s[pos] == '"'.
 * Advances *out_pos past closing '"'. Writes decoded bytes into out (if non-NULL). */
static int parse_json_string(const char *s, size_t len, size_t pos,
                             char *out, size_t out_cap, size_t *out_pos) {
    if (pos >= len || s[pos] != '"') {
        return -1;
    }
    pos++;
    size_t w = 0;

    while (pos < len) {
        unsigned char c = (unsigned char)s[pos++];
        if (c == '"') {
            if (out && out_cap > 0) {
                out[w] = '\0';
            }
            if (out_pos) {
                *out_pos = pos;
            }
            return 0;
        }
        if (c < 0x20U) {
            return -1;
        }
        if (c == '\\') {
            if (pos >= len) {
                return -1;
            }
            char esc = s[pos++];
            char decoded = 0;
            switch (esc) {
            case '"':  decoded = '"';  break;
            case '\\': decoded = '\\'; break;
            case '/':  decoded = '/';  break;
            case 'b':  decoded = '\b'; break;
            case 'f':  decoded = '\f'; break;
            case 'n':  decoded = '\n'; break;
            case 'r':  decoded = '\r'; break;
            case 't':  decoded = '\t'; break;
            case 'u': {
                uint32_t cp = 0;
                if (parse_hex4(s, len, pos, &cp) != 0) {
                    return -1;
                }
                pos += 4;
                if (cp >= 0xD800U && cp <= 0xDBFFU) {
                    if (pos + 6 <= len && s[pos] == '\\' && s[pos + 1] == 'u') {
                        uint32_t low = 0;
                        if (parse_hex4(s, len, pos + 2, &low) == 0 &&
                            low >= 0xDC00U && low <= 0xDFFFU) {
                            pos += 6;
                            cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                        }
                    }
                }
                if (out && out_cap > 0) {
                    size_t avail = (w + 1 < out_cap) ? (out_cap - 1 - w) : 0;
                    size_t wrote = encode_utf8(cp, out + w, avail);
                    if (wrote == 0) {
                        return -1;
                    }
                    w += wrote;
                }
                continue;
            }
            default:
                return -1;
            }
            if (out && out_cap > 0) {
                if (w + 1 >= out_cap) {
                    return -1;
                }
                out[w++] = decoded;
            }
        } else {
            if (out && out_cap > 0) {
                if (w + 1 >= out_cap) {
                    return -1;
                }
                out[w++] = (char)c;
            }
        }
    }
    return -1;
}

/* Skips any JSON value starting at pos, returning the position after it. */
static int skip_json_value(const char *s, size_t len, size_t pos, size_t *out_pos, int depth) {
    if (depth > 32) {
        return -1;
    }
    pos = skip_ws(s, len, pos);
    if (pos >= len) {
        return -1;
    }
    char c = s[pos];
    if (c == '"') {
        return parse_json_string(s, len, pos, NULL, 0, out_pos);
    }
    if (c == '{' || c == '[') {
        char close_ch = (c == '{') ? '}' : ']';
        pos++;
        pos = skip_ws(s, len, pos);
        if (pos < len && s[pos] == close_ch) {
            *out_pos = pos + 1;
            return 0;
        }
        while (pos < len) {
            if (c == '{') {
                if (parse_json_string(s, len, pos, NULL, 0, &pos) != 0) {
                    return -1;
                }
                pos = skip_ws(s, len, pos);
                if (pos >= len || s[pos] != ':') {
                    return -1;
                }
                pos++;
            }
            if (skip_json_value(s, len, pos, &pos, depth + 1) != 0) {
                return -1;
            }
            pos = skip_ws(s, len, pos);
            if (pos >= len) {
                return -1;
            }
            if (s[pos] == close_ch) {
                *out_pos = pos + 1;
                return 0;
            }
            if (s[pos] != ',') {
                return -1;
            }
            pos = skip_ws(s, len, pos + 1);
        }
        return -1;
    }
    /* Primitive: number, true, false, null */
    while (pos < len && !is_json_ws(s[pos]) && s[pos] != ',' && s[pos] != '}' && s[pos] != ']') {
        pos++;
    }
    *out_pos = pos;
    return 0;
}

/* Finds the top-level key in a JSON object and sets *out_val_pos to the value start. */
static int find_object_value(const char *json, size_t json_len, const char *key, size_t *out_val_pos) {
    if (!json || !key || !out_val_pos) {
        return -1;
    }
    size_t pos = skip_ws(json, json_len, 0);
    if (pos >= json_len || json[pos] != '{') {
        return -1;
    }
    pos = skip_ws(json, json_len, pos + 1);
    if (pos < json_len && json[pos] == '}') {
        return -1;
    }

    char cur_key[128];
    while (pos < json_len) {
        if (json[pos] != '"') {
            return -1;
        }
        int matched = 0;
        size_t next_pos = pos;
        if (parse_json_string(json, json_len, pos, cur_key, sizeof(cur_key), &next_pos) == 0) {
            if (strcmp(cur_key, key) == 0) {
                matched = 1;
            }
        } else {
            /* Key might be longer than buffer; skip it safely */
            if (parse_json_string(json, json_len, pos, NULL, 0, &next_pos) != 0) {
                return -1;
            }
        }
        pos = skip_ws(json, json_len, next_pos);
        if (pos >= json_len || json[pos] != ':') {
            return -1;
        }
        pos = skip_ws(json, json_len, pos + 1);
        if (matched) {
            *out_val_pos = pos;
            return 0;
        }
        if (skip_json_value(json, json_len, pos, &pos, 0) != 0) {
            return -1;
        }
        pos = skip_ws(json, json_len, pos);
        if (pos >= json_len) {
            return -1;
        }
        if (json[pos] == '}') {
            return -1;
        }
        if (json[pos] != ',') {
            return -1;
        }
        pos = skip_ws(json, json_len, pos + 1);
    }
    return -1;
}

int md_json_get_str(const char *json, size_t json_len, const char *key,
                    char *out, size_t out_cap) {
    if (!out || out_cap == 0) {
        return -1;
    }
    out[0] = '\0';
    size_t vpos = 0;
    if (find_object_value(json, json_len, key, &vpos) != 0) {
        return -1;
    }
    if (vpos >= json_len || json[vpos] != '"') {
        return -1;
    }
    return parse_json_string(json, json_len, vpos, out, out_cap, NULL);
}

int md_json_get_int64(const char *json, size_t json_len, const char *key,
                      int64_t *out_val) {
    if (!out_val) {
        return -1;
    }
    size_t vpos = 0;
    if (find_object_value(json, json_len, key, &vpos) != 0) {
        return -1;
    }
    if (vpos >= json_len) {
        return -1;
    }
    int neg = 0;
    if (json[vpos] == '-') {
        neg = 1;
        vpos++;
    }
    if (vpos >= json_len || json[vpos] < '0' || json[vpos] > '9') {
        return -1;
    }
    uint64_t acc = 0;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
    while (vpos < json_len && json[vpos] >= '0' && json[vpos] <= '9') {
        uint64_t d = (uint64_t)(json[vpos] - '0');
        if (acc > (limit - d) / 10ULL) {
            return -1;
        }
        acc = acc * 10ULL + d;
        vpos++;
    }
    /* Ensure number ends at delimiter or whitespace */
    if (vpos < json_len && !is_json_ws(json[vpos]) &&
        json[vpos] != ',' && json[vpos] != '}' && json[vpos] != ']') {
        return -1;
    }
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1ULL) {
            *out_val = INT64_MIN;
        } else {
            *out_val = -(int64_t)acc;
        }
    } else {
        *out_val = (int64_t)acc;
    }
    return 0;
}

int md_json_get_bool(const char *json, size_t json_len, const char *key,
                     int *out_bool) {
    if (!out_bool) {
        return -1;
    }
    size_t vpos = 0;
    if (find_object_value(json, json_len, key, &vpos) != 0) {
        return -1;
    }
    if (vpos + 4 <= json_len && memcmp(json + vpos, "true", 4) == 0) {
        size_t end = vpos + 4;
        if (end == json_len || is_json_ws(json[end]) || json[end] == ',' || json[end] == '}') {
            *out_bool = 1;
            return 0;
        }
    }
    if (vpos + 5 <= json_len && memcmp(json + vpos, "false", 5) == 0) {
        size_t end = vpos + 5;
        if (end == json_len || is_json_ws(json[end]) || json[end] == ',' || json[end] == '}') {
            *out_bool = 0;
            return 0;
        }
    }
    return -1;
}

size_t md_json_escape_str(const char *raw, char *out, size_t out_cap) {
    if (!raw) {
        if (out && out_cap > 0) {
            out[0] = '\0';
        }
        return 0;
    }
    size_t needed = 0;
    size_t w = 0;
    for (size_t i = 0; raw[i] != '\0'; i++) {
        unsigned char c = (unsigned char)raw[i];
        const char *esc = NULL;
        char ubuf[7];
        size_t elen = 0;

        switch (c) {
        case '"':  esc = "\\\""; elen = 2; break;
        case '\\': esc = "\\\\"; elen = 2; break;
        case '\b': esc = "\\b";  elen = 2; break;
        case '\f': esc = "\\f";  elen = 2; break;
        case '\n': esc = "\\n";  elen = 2; break;
        case '\r': esc = "\\r";  elen = 2; break;
        case '\t': esc = "\\t";  elen = 2; break;
        default:
            if (c < 0x20U) {
                snprintf(ubuf, sizeof(ubuf), "\\u%04x", (unsigned)c);
                esc = ubuf;
                elen = 6;
            } else {
                elen = 1;
            }
            break;
        }

        needed += elen;
        if (out && out_cap > 0) {
            if (w + elen + 1 <= out_cap) {
                if (esc) {
                    memcpy(out + w, esc, elen);
                } else {
                    out[w] = (char)c;
                }
                w += elen;
            }
        }
    }
    if (out && out_cap > 0) {
        out[w] = '\0';
    }
    return needed;
}

int md_write_len16_json(md_sock_t s, const char *json_str) {
    if (!json_str) {
        return -1;
    }
    size_t len = strlen(json_str);
    if (len > 0xFFFFU) {
        return -1;
    }
    uint8_t hdr[2];
    md_be16_write(hdr, (uint16_t)len);
    if (md_sock_write_full(s, hdr, 2) != 0) {
        return -1;
    }
    if (len > 0 && md_sock_write_full(s, (const uint8_t *)json_str, len) != 0) {
        return -1;
    }
    return 0;
}

int md_read_len16_json(md_sock_t s, char *buf, size_t cap, size_t *out_len) {
    if (!buf || cap == 0) {
        return -1;
    }
    uint8_t hdr[2];
    if (md_sock_read_full(s, hdr, 2) != 0) {
        return -1;
    }
    uint16_t len = md_be16_read(hdr);
    if ((size_t)len + 1 > cap) {
        return -1;
    }
    if (len > 0 && md_sock_read_full(s, (uint8_t *)buf, (size_t)len) != 0) {
        return -1;
    }
    buf[len] = '\0';
    if (out_len) {
        *out_len = (size_t)len;
    }
    return 0;
}
