/*
 * mydesk_host.c - MRDP v1 controlled host agent and session multiplexer.
 *
 * MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#ifndef _WIN32
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 600
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#include "mydesk_host.h"
#include "mydesk_json.h"

#include <string.h>
static int host_json_str(const char *j, const char *k, char *out, size_t cap) {
    return md_json_get_str(j, j ? strlen(j) : 0U, k, out, cap);
}
static int host_json_i64(const char *j, const char *k, int64_t *out) {
    return md_json_get_int64(j, j ? strlen(j) : 0U, k, out);
}
static int host_json_bool(const char *j, const char *k, int *out) {
    return md_json_get_bool(j, j ? strlen(j) : 0U, k, out);
}
#include "mydesk_relay.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <limits.h>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#elif _WIN32_WINNT < 0x0600
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <direct.h>
#include <io.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#endif

#define MD_MAX_SHELL_CHANS 16
#define MD_MAX_IN_FLIGHT   3

/* --------------------------------------------------------------------------
 * Dynamic String Builder (for VFS / DisplayList / Shell JSON responses)
 * -------------------------------------------------------------------------- */

typedef struct md_strbuf {
    char *data;
    size_t len;
    size_t cap;
    int err;
} md_strbuf_t;

static void sb_init(md_strbuf_t *sb, size_t init_cap)
{
    sb->cap = (init_cap < 128U) ? 128U : init_cap;
    sb->data = (char *)malloc(sb->cap);
    sb->len = 0;
    sb->err = (sb->data == NULL);
    if (sb->data) {
        sb->data[0] = '\0';
    }
}

static void sb_free(md_strbuf_t *sb)
{
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static void sb_reserve(md_strbuf_t *sb, size_t extra)
{
    size_t need;
    size_t ncap;
    char *nb;
    if (sb->err) {
        return;
    }
    need = sb->len + extra + 1U;
    if (need <= sb->cap) {
        return;
    }
    ncap = sb->cap;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2U) {
            sb->err = 1;
            return;
        }
        ncap *= 2U;
    }
    nb = (char *)realloc(sb->data, ncap);
    if (!nb) {
        sb->err = 1;
        return;
    }
    sb->data = nb;
    sb->cap = ncap;
}

static void sb_append_mem(md_strbuf_t *sb, const char *s, size_t n)
{
    sb_reserve(sb, n);
    if (sb->err) {
        return;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append_str(md_strbuf_t *sb, const char *s)
{
    if (s) {
        sb_append_mem(sb, s, strlen(s));
    }
}

static void sb_append_json_str(md_strbuf_t *sb, const char *s)
{
    size_t raw_len = s ? strlen(s) : 0U;
    size_t cap = raw_len * 6U + 4U;
    char *tmp = (char *)malloc(cap);
    if (!tmp) {
        sb->err = 1;
        return;
    }
    md_json_escape_str(s ? s : "", tmp, cap);
    sb_append_str(sb, "\"");
    sb_append_str(sb, tmp);
    sb_append_str(sb, "\"");
    free(tmp);
}

static void sb_append_i64(md_strbuf_t *sb, int64_t v)
{
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%lld", (long long)v);
    sb_append_str(sb, tmp);
}

/* --------------------------------------------------------------------------
 * Password & Hex Helpers
 * -------------------------------------------------------------------------- */

static void md_bytes_to_hex_lower(const uint8_t *in, size_t len, char *out)
{
    static const char k_hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; ++i) {
        out[i * 2] = k_hex[(in[i] >> 4) & 0x0FU];
        out[i * 2 + 1] = k_hex[in[i] & 0x0FU];
    }
    out[len * 2] = '\0';
}

static void md_generate_password(char *out, size_t len)
{
    static const char k_chars[] =
        "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    size_t nchars = sizeof(k_chars) - 1U;
    uint8_t rnd[32];
    size_t i;
    if (len > 31U) {
        len = 31U;
    }
    if (md_rand_bytes(rnd, len) != 0) {
        uint64_t t = (uint64_t)md_now_unix_ns();
        for (i = 0; i < len; ++i) {
            t = t * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
            rnd[i] = (uint8_t)(t >> 33);
        }
    }
    for (i = 0; i < len; ++i) {
        out[i] = k_chars[rnd[i] % nchars];
    }
    out[len] = '\0';
}

/* --------------------------------------------------------------------------
 * Path Normalization & shared_root Confinement
 * -------------------------------------------------------------------------- */

static int is_path_sep(char c)
{
    return (c == '/' || c == '\\');
}

static int normalize_abs_path(const char *in, char *out, size_t cap)
{
    const char *segs[128];
    size_t seg_lens[128];
    int nsegs = 0;
    const char *p = in;
    size_t pos = 0;
    int i;

    if (!in || !in[0] || cap < 2U) {
        return -1;
    }
    while (*p) {
        const char *start;
        size_t slen;
        while (is_path_sep(*p)) {
            p++;
        }
        if (!*p) {
            break;
        }
        start = p;
        while (*p && !is_path_sep(*p)) {
            p++;
        }
        slen = (size_t)(p - start);
        if (slen == 1U && start[0] == '.') {
            continue;
        }
        if (slen == 2U && start[0] == '.' && start[1] == '.') {
            if (nsegs > 0) {
                nsegs--;
            }
            continue;
        }
        if (nsegs >= 128) {
            return -1;
        }
        segs[nsegs] = start;
        seg_lens[nsegs] = slen;
        nsegs++;
    }

    if (nsegs == 0) {
        out[0] = '/';
        out[1] = '\0';
        return 0;
    }

    for (i = 0; i < nsegs; ++i) {
        if (pos + 1U + seg_lens[i] >= cap) {
            return -1;
        }
        out[pos++] = '/';
        memcpy(out + pos, segs[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    out[pos] = '\0';
    return 0;
}

static int canonicalize_path_symlinks(const char *abs_in, char *out, size_t cap)
{
    char probe[1024];
    char resolved_anc[2048];
    size_t full_len;
    size_t split_at;

    if (!abs_in || !abs_in[0] || cap < 2U) {
        return -1;
    }
    full_len = strlen(abs_in);
    if (full_len >= sizeof(probe)) {
        return -1;
    }
    memcpy(probe, abs_in, full_len + 1U);
    split_at = full_len;

    for (;;) {
        probe[split_at] = '\0';
#ifdef _WIN32
        {
            const char *open_p = (split_at == 0U) ? "/" : probe;
            DWORD attrs = GetFileAttributesA(open_p);
            if (attrs != INVALID_FILE_ATTRIBUTES) {
                HANDLE h = CreateFileA(open_p, 0,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
                if (h == INVALID_HANDLE_VALUE) {
                    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
                        return -1; /* Broken or inaccessible reparse point / symlink */
                    }
                } else {
                    char win_final[2048];
                    DWORD n = GetFinalPathNameByHandleA(h, win_final, (DWORD)sizeof(win_final), 0);
                    CloseHandle(h);
                    if (n > 0U && n < sizeof(win_final)) {
                        const char *clean_p = win_final;
                        if (strncmp(clean_p, "\\?\\UNC\\", 8) == 0) {
                            clean_p += 6;
                        } else if (strncmp(clean_p, "\\?\\", 4) == 0) {
                            clean_p += 4;
                        }
                        if (normalize_abs_path(clean_p, resolved_anc, sizeof(resolved_anc)) != 0) {
                            return -1;
                        }
                        break;
                    }
                }
            }
        }
#else
        {
            const char *rp_in = (split_at == 0U) ? "/" : probe;
            char *rp = realpath(rp_in, NULL);
            if (rp != NULL) {
                int nrc = normalize_abs_path(rp, resolved_anc, sizeof(resolved_anc));
                free(rp);
                if (nrc != 0) {
                    return -1;
                }
                break;
            }
            {
                struct stat lst;
                if (lstat(rp_in, &lst) == 0 && S_ISLNK(lst.st_mode)) {
                    return -1; /* Reject dangling or looping symlink */
                }
            }
        }
#endif
        if (split_at == 0U) {
            return -1;
        }
        while (split_at > 0U && !is_path_sep(abs_in[split_at - 1U])) {
            split_at--;
        }
        if (split_at > 0U) {
            split_at--;
        }
    }

    if (split_at == full_len) {
        if (strlen(resolved_anc) >= cap) {
            return -1;
        }
        snprintf(out, cap, "%s", resolved_anc);
        return 0;
    }
    {
        char combined[4096];
        const char *tail = abs_in + split_at;
        while (is_path_sep(*tail)) {
            tail++;
        }
        if (strcmp(resolved_anc, "/") == 0) {
            snprintf(combined, sizeof(combined), "/%s", tail);
        } else {
            snprintf(combined, sizeof(combined), "%s/%s", resolved_anc, tail);
        }
        return normalize_abs_path(combined, out, cap);
    }
}

static int is_within_canonical_root(const char *canon_root, const char *canon_target)
{
    size_t rlen = strlen(canon_root);
    if (rlen == 1U && canon_root[0] == '/') {
        return (canon_target[0] == '/') ? 1 : 0;
    }
    if (strncmp(canon_target, canon_root, rlen) != 0) {
        return 0;
    }
    return (canon_target[rlen] == '\0' || canon_target[rlen] == '/') ? 1 : 0;
}

static int resolve_vfs_path(const md_host_t *host, const char *req_path,
                            char *out, size_t cap)
{
    const char *root = host->cfg.shared_root;
    if (!req_path || !req_path[0]) {
        if (root[0]) {
            char norm_root[1024];
            if (normalize_abs_path(root, norm_root, sizeof(norm_root)) != 0) {
                return -1;
            }
            return canonicalize_path_symlinks(norm_root, out, cap);
        }
#ifdef _WIN32
        if (_getcwd(out, (int)cap) != NULL) {
            return 0;
        }
#else
        if (getcwd(out, cap) != NULL) {
            return 0;
        }
#endif
        snprintf(out, cap, "/");
        return 0;
    }

    if (root[0]) {
        char lex_root[1024];
        char canon_root[1024];
        char joined[2048];
        char norm_target[1024];
        char canon_target[1024];
        size_t rlen;

        if (normalize_abs_path(root, lex_root, sizeof(lex_root)) != 0) {
            return -1;
        }
        if (canonicalize_path_symlinks(lex_root, canon_root, sizeof(canon_root)) != 0) {
            return -1;
        }
        rlen = strlen(canon_root);
        if (is_path_sep(req_path[0])) {
            size_t lroot_len = strlen(lex_root);
            if (strncmp(req_path, canon_root, rlen) == 0 &&
                (req_path[rlen] == '\0' || is_path_sep(req_path[rlen]))) {
                snprintf(joined, sizeof(joined), "%s", req_path);
            } else if (strncmp(req_path, lex_root, lroot_len) == 0 &&
                       (req_path[lroot_len] == '\0' || is_path_sep(req_path[lroot_len]))) {
                snprintf(joined, sizeof(joined), "%s/%s", canon_root, req_path + lroot_len);
            } else {
                const char *rel = req_path;
                while (is_path_sep(*rel)) {
                    rel++;
                }
                snprintf(joined, sizeof(joined), "%s/%s", canon_root, rel);
            }
        } else {
            snprintf(joined, sizeof(joined), "%s/%s", canon_root, req_path);
        }
        if (normalize_abs_path(joined, norm_target, sizeof(norm_target)) != 0) {
            return -1;
        }
        if (!is_within_canonical_root(canon_root, norm_target)) {
            return -1; /* Lexical escape from shared_root */
        }
        if (canonicalize_path_symlinks(norm_target, canon_target, sizeof(canon_target)) != 0) {
            return -1;
        }
        if (!is_within_canonical_root(canon_root, canon_target)) {
            return -1; /* Symlink escape from shared_root */
        }
        if (strlen(canon_target) >= cap) {
            return -1;
        }
        snprintf(out, cap, "%s", canon_target);
        return 0;
    }

    if (is_path_sep(req_path[0])) {
        return normalize_abs_path(req_path, out, cap);
    }
#ifdef _WIN32
    if (_getcwd(out, (int)cap) == NULL) {
        return -1;
    }
#else
    {
        char cwd[1024];
        char joined[2048];
        if (getcwd(cwd, sizeof(cwd)) == NULL) {
            return -1;
        }
        snprintf(joined, sizeof(joined), "%s/%s", cwd, req_path);
        return normalize_abs_path(joined, out, cap);
    }
#endif
    return 0;
}

static int remove_recursive(const char *path)
{
#ifdef _WIN32
    struct _stat st;
    if (_stat(path, &st) != 0) {
        return -1;
    }
    if ((st.st_mode & _S_IFDIR) != 0) {
        return _rmdir(path);
    }
    return _unlink(path);
#else
    struct stat st;
    if (lstat(path, &st) != 0) {
        return -1;
    }
    if (S_ISDIR(st.st_mode)) {
        DIR *dir = opendir(path);
        struct dirent *ent;
        char child[1024];
        if (!dir) {
            return -1;
        }
        while ((ent = readdir(dir)) != NULL) {
            if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                continue;
            }
            snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
            if (remove_recursive(child) != 0) {
                closedir(dir);
                return -1;
            }
        }
        closedir(dir);
        return rmdir(path);
    }
    return unlink(path);
#endif
}

/* --------------------------------------------------------------------------
 * Per-Viewer Session & Shell Channel Structures
 * -------------------------------------------------------------------------- */

struct md_viewer_session;

typedef struct md_shell_chan {
    int in_use;
    int reader_started;
    uint32_t chan_id;
    struct md_viewer_session *sess;
#ifdef _WIN32
    HANDLE proc;
    HANDLE stdin_wr;
    HANDLE stdout_rd;
#else
    int master_fd;
    int reader_fd;
    pid_t pid;
#endif
    md_thread_t reader_thread;
} md_shell_chan_t;

typedef struct md_viewer_session {
    md_host_t *host;
    md_encconn_t ec;
    uint8_t granted_perms;

    md_mutex_t write_lock;
    md_mutex_t state_lock;
    md_cond_t ack_cond;

    volatile int stop_flag;
    volatile int force_key;
    volatile md_quality_mode_t quality_mode;
    volatile int target_fps;

    uint64_t next_seq;
    uint64_t acked_seq;
    int in_flight;

    md_shell_chan_t shells[MD_MAX_SHELL_CHANS];
    md_mutex_t shell_lock;

    md_thread_t video_thread;
    int video_thread_started;
} md_viewer_session_t;

static int sess_write_msg(md_viewer_session_t *sess, uint8_t msg_type,
                          const uint8_t *payload, size_t len)
{
    int rc;
    md_mutex_lock(&sess->write_lock);
    rc = md_encconn_write_msg(&sess->ec, msg_type, payload, len);
    md_mutex_unlock(&sess->write_lock);
    return rc;
}

static int sess_write_json(md_viewer_session_t *sess, uint8_t msg_type,
                           const char *json)
{
    if (!json) {
        return -1;
    }
    return sess_write_msg(sess, msg_type, (const uint8_t *)json, strlen(json));
}

static int md_fseek64(FILE *f, int64_t offset)
{
#ifdef _WIN32
    return _fseeki64(f, (__int64)offset, SEEK_SET);
#else
    return fseeko(f, (off_t)offset, SEEK_SET);
#endif
}

/* --------------------------------------------------------------------------
 * VFS Request Handler (MsgVFSReq 0x10 -> MsgVFSResp 0x11)
 * -------------------------------------------------------------------------- */

static int mkdir_single(const char *p)
{
    struct stat st;
    if (stat(p, &st) == 0) {
        return 0;
    }
#ifdef _WIN32
    if (_mkdir(p) == 0 || errno == EEXIST) {
        return 0;
    }
#else
    if (mkdir(p, 0755) == 0 || errno == EEXIST) {
        return 0;
    }
#endif
    return -1;
}

static int mkdir_recursive(const char *abs_path)
{
    char tmp[1024];
    size_t len, i;
    if (!abs_path || !abs_path[0]) {
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s", abs_path);
    len = strlen(tmp);
    while (len > 1U && (tmp[len - 1U] == '/' || tmp[len - 1U] == '\\')) {
        tmp[--len] = '\0';
    }
    for (i = 1U; i < len; ++i) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char saved = tmp[i];
#ifdef _WIN32
            if (i == 2U && tmp[1] == ':') {
                continue;
            }
#endif
            tmp[i] = '\0';
            (void)mkdir_single(tmp);
            tmp[i] = saved;
        }
    }
    return mkdir_single(tmp);
}

static void handle_vfs_req(md_viewer_session_t *sess, const char *json)
{
    int64_t req_id = 0;
    char op[32] = {0};
    char req_path[512] = {0};
    char req_new_path[512] = {0};
    char abs_path[1024] = {0};
    char abs_new_path[1024] = {0};
    md_strbuf_t sb;

    host_json_i64(json, "req_id", &req_id);
    host_json_str(json, "op", op, sizeof(op));
    host_json_str(json, "path", req_path, sizeof(req_path));
    host_json_str(json, "new_path", req_new_path, sizeof(req_new_path));

    sb_init(&sb, 512U);
    sb_append_str(&sb, "{\"req_id\":");
    sb_append_i64(&sb, req_id);

    if ((sess->granted_perms & MD_PERM_FILES) == 0U) {
        sb_append_str(&sb, ",\"err\":\"permission denied\"}");
        sess_write_json(sess, MD_MSG_VFS_RESP, sb.data);
        sb_free(&sb);
        return;
    }

    if (strcmp(op, "pwd") == 0) {
        if (resolve_vfs_path(sess->host, "", abs_path, sizeof(abs_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"failed to resolve cwd\"");
        } else {
            const char *virt_pwd = sess->host->cfg.shared_root[0] ? "/" : abs_path;
            sb_append_str(&sb, ",\"pwd\":");
            sb_append_json_str(&sb, virt_pwd);
            sb_append_str(&sb, ",\"path\":");
            sb_append_json_str(&sb, virt_pwd);
        }
    } else if (strcmp(op, "readdir") == 0) {
        if (resolve_vfs_path(sess->host, req_path, abs_path, sizeof(abs_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"access denied\"");
        } else {
#ifdef _WIN32
            char pattern[1100];
            WIN32_FIND_DATAA ffd;
            HANDLE hFind;
            snprintf(pattern, sizeof(pattern), "%s\\*", abs_path);
            hFind = FindFirstFileA(pattern, &ffd);
            if (hFind == INVALID_HANDLE_VALUE) {
                sb_append_str(&sb, ",\"err\":\"opendir failed\"");
            } else {
                int first = 1;
                sb_append_str(&sb, ",\"entries\":[");
                do {
                    char child_virt[1280];
                    uint64_t fsz;
                    int is_d;
                    if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) {
                        continue;
                    }
                    is_d = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
                    fsz = ((uint64_t)ffd.nFileSizeHigh << 32) | (uint64_t)ffd.nFileSizeLow;
                    snprintf(child_virt, sizeof(child_virt), "%s/%s",
                             (req_path[0] && strcmp(req_path, "/") != 0) ? req_path : "", ffd.cFileName);
                    if (!first) sb_append_str(&sb, ",");
                    first = 0;
                    sb_append_str(&sb, "{\"name\":");
                    sb_append_json_str(&sb, ffd.cFileName);
                    sb_append_str(&sb, ",\"path\":");
                    sb_append_json_str(&sb, child_virt);
                    sb_append_str(&sb, ",\"size\":");
                    sb_append_i64(&sb, (int64_t)fsz);
                    sb_append_str(&sb, ",\"is_dir\":");
                    sb_append_str(&sb, is_d ? "true" : "false");
                    sb_append_str(&sb, ",\"mode\":");
                    sb_append_i64(&sb, is_d ? 0755 : 0644);
                    sb_append_str(&sb, ",\"mod_unix\":0}");
                } while (FindNextFileA(hFind, &ffd) != 0);
                FindClose(hFind);
                sb_append_str(&sb, "]");
            }
#else
            DIR *dir = opendir(abs_path);
            if (!dir) {
                sb_append_str(&sb, ",\"err\":\"opendir failed\"");
            } else {
                struct dirent *ent;
                int first = 1;
                const char *base_virt = sess->host->cfg.shared_root[0]
                    ? ((req_path[0] && strcmp(req_path, "/") != 0) ? req_path : "")
                    : abs_path;
                sb_append_str(&sb, ",\"path\":");
                sb_append_json_str(&sb, abs_path);
                sb_append_str(&sb, ",\"entries\":[");
                while ((ent = readdir(dir)) != NULL) {
                    char full[1280];
                    char child_virt[1280];
                    struct stat st;
                    if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                        continue;
                    }
                    snprintf(full, sizeof(full), "%s/%s", abs_path, ent->d_name);
                    snprintf(child_virt, sizeof(child_virt), "%s/%s",
                             (strcmp(base_virt, "/") == 0) ? "" : base_virt, ent->d_name);
                    memset(&st, 0, sizeof(st));
                    lstat(full, &st);
                    if (!first) {
                        sb_append_str(&sb, ",");
                    }
                    first = 0;
                    sb_append_str(&sb, "{\"name\":");
                    sb_append_json_str(&sb, ent->d_name);
                    sb_append_str(&sb, ",\"path\":");
                    sb_append_json_str(&sb, child_virt);
                    sb_append_str(&sb, ",\"size\":");
                    sb_append_i64(&sb, (int64_t)st.st_size);
                    sb_append_str(&sb, ",\"is_dir\":");
                    sb_append_str(&sb, S_ISDIR(st.st_mode) ? "true" : "false");
                    sb_append_str(&sb, ",\"mode\":");
                    sb_append_i64(&sb, (int64_t)(st.st_mode & 07777));
                    sb_append_str(&sb, ",\"mod_unix\":");
                    sb_append_i64(&sb, (int64_t)st.st_mtime);
                    sb_append_str(&sb, ",\"mod_time\":");
                    sb_append_i64(&sb, (int64_t)st.st_mtime);
                    sb_append_str(&sb, "}");
                }
                closedir(dir);
                sb_append_str(&sb, "]");
            }
#endif
        }
    } else if (strcmp(op, "stat") == 0) {
        if (resolve_vfs_path(sess->host, req_path, abs_path, sizeof(abs_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"access denied\"");
        } else {
            struct stat st;
            if (stat(abs_path, &st) != 0) {
                sb_append_str(&sb, ",\"err\":\"stat failed\"");
            } else {
                const char *bname = strrchr(abs_path, '/');
#ifdef _WIN32
                const char *bname_w = strrchr(abs_path, '\\');
                if (bname_w && (!bname || bname_w > bname)) bname = bname_w;
#endif
                bname = (bname && bname[1]) ? (bname + 1) : abs_path;
                const char *epath = sess->host->cfg.shared_root[0]
                    ? (req_path[0] ? req_path : "/")
                    : abs_path;
                int is_d =
#ifdef _WIN32
                    ((st.st_mode & _S_IFDIR) != 0) ? 1 : 0;
#else
                    S_ISDIR(st.st_mode) ? 1 : 0;
#endif
                sb_append_str(&sb, ",\"entry\":{\"name\":");
                sb_append_json_str(&sb, bname);
                sb_append_str(&sb, ",\"path\":");
                sb_append_json_str(&sb, epath);
                sb_append_str(&sb, ",\"size\":");
                sb_append_i64(&sb, (int64_t)st.st_size);
                sb_append_str(&sb, ",\"is_dir\":");
                sb_append_str(&sb, is_d ? "true" : "false");
                sb_append_str(&sb, ",\"mode\":");
                sb_append_i64(&sb, (int64_t)(st.st_mode & 07777));
                sb_append_str(&sb, ",\"mod_unix\":");
                sb_append_i64(&sb, (int64_t)st.st_mtime);
                sb_append_str(&sb, "}");
                sb_append_str(&sb, ",\"path\":");
                sb_append_json_str(&sb, epath);
                sb_append_str(&sb, ",\"size\":");
                sb_append_i64(&sb, (int64_t)st.st_size);
                sb_append_str(&sb, ",\"is_dir\":");
                sb_append_str(&sb, is_d ? "true" : "false");
                sb_append_str(&sb, ",\"mode\":");
                sb_append_i64(&sb, (int64_t)(st.st_mode & 07777));
                sb_append_str(&sb, ",\"mod_time\":");
                sb_append_i64(&sb, (int64_t)st.st_mtime);
            }
        }
    } else if (strcmp(op, "mkdir") == 0) {
        if (resolve_vfs_path(sess->host, req_path, abs_path, sizeof(abs_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"access denied\"");
        } else {
            if (mkdir_recursive(abs_path) != 0) {
                sb_append_str(&sb, ",\"err\":\"mkdir failed\"");
            } else {
                sb_append_str(&sb, ",\"ok\":true");
            }
        }
    } else if (strcmp(op, "read") == 0) {
        int64_t offset = 0;
        int64_t length = MD_VFS_MAX_READ_LEN;
        host_json_i64(json, "offset", &offset);
        if (host_json_i64(json, "length", &length) != 0 || length <= 0) {
            length = MD_VFS_MAX_READ_LEN;
        }
        if (length > MD_VFS_MAX_READ_LEN) {
            length = MD_VFS_MAX_READ_LEN;
        }
        if (offset < 0) {
            offset = 0;
        }
        if (resolve_vfs_path(sess->host, req_path, abs_path, sizeof(abs_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"access denied\"");
        } else {
            FILE *f = fopen(abs_path, "rb");
            if (!f) {
                sb_append_str(&sb, ",\"err\":\"open failed\"");
            } else {
                uint8_t *raw = (uint8_t *)malloc((size_t)length);
                size_t b64_cap = ((size_t)length + 2U) / 3U * 4U + 4U;
                char *b64 = (char *)malloc(b64_cap);
                if (!raw || !b64) {
                    free(raw);
                    free(b64);
                    fclose(f);
                    sb_append_str(&sb, ",\"err\":\"out of memory\"");
                } else {
                    size_t nread = 0;
                    int is_eof = 0;
                    if (offset > 0 && md_fseek64(f, offset) != 0) {
                        free(raw);
                        free(b64);
                        fclose(f);
                        sb_append_str(&sb, ",\"err\":\"seek failed\"");
                        goto vfs_done;
                    }
                    nread = fread(raw, 1, (size_t)length, f);
                    is_eof = (feof(f) || nread < (size_t)length) ? 1 : 0;
                    fclose(f);
                    md_base64_encode(raw, nread, b64, b64_cap);
                    sb_append_str(&sb, ",\"data\":\"");
                    sb_append_str(&sb, b64);
                    sb_append_str(&sb, "\",\"read\":");
                    sb_append_i64(&sb, (int64_t)nread);
                    sb_append_str(&sb, ",\"eof\":");
                    sb_append_str(&sb, is_eof ? "true" : "false");
                    free(raw);
                    free(b64);
                }
            }
        }
    } else if (strcmp(op, "write") == 0) {
        int truncate_flag = 0;
        int append_flag = 0;
        int64_t offset = 0;
        char *b64_in = NULL;
        size_t jlen = strlen(json);
        size_t b64_cap = jlen + 16U;

        host_json_bool(json, "truncate", &truncate_flag);
        host_json_bool(json, "append", &append_flag);
        host_json_i64(json, "offset", &offset);
        if (resolve_vfs_path(sess->host, req_path, abs_path, sizeof(abs_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"access denied\"");
        } else {
            b64_in = (char *)malloc(b64_cap);
            if (!b64_in) {
                sb_append_str(&sb, ",\"err\":\"out of memory\"");
            } else {
                uint8_t *raw = (uint8_t *)malloc(b64_cap);
                size_t raw_len = 0;
                int has_data = (host_json_str(json, "data", b64_in, b64_cap) == 0);
                if (!raw) {
                    free(b64_in);
                    sb_append_str(&sb, ",\"err\":\"out of memory\"");
                } else {
                    const char *mode = append_flag ? "ab" : (truncate_flag ? "wb" : "r+b");
                    FILE *f;
                    if (has_data) {
                        if (md_base64_decode(b64_in, strlen(b64_in), raw, b64_cap, &raw_len) != 0) {
                            free(raw);
                            free(b64_in);
                            sb_append_str(&sb, ",\"err\":\"invalid base64\"");
                            goto vfs_done;
                        }
                    }
                    f = fopen(abs_path, mode);
                    if (!f && !append_flag && !truncate_flag) {
                        f = fopen(abs_path, "wb");
                    }
                    if (!f) {
                        sb_append_str(&sb, ",\"err\":\"open for write failed\"");
                    } else {
                        size_t nw;
                        if (!append_flag && offset > 0 && md_fseek64(f, offset) != 0) {
                            fclose(f);
                            free(raw);
                            free(b64_in);
                            sb_append_str(&sb, ",\"err\":\"seek failed\"");
                            goto vfs_done;
                        }
                        nw = (raw_len > 0) ? fwrite(raw, 1, raw_len, f) : 0;
                        fclose(f);
                        sb_append_str(&sb, ",\"written\":");
                        sb_append_i64(&sb, (int64_t)nw);
                    }
                    free(raw);
                    free(b64_in);
                }
            }
        }
    } else if (strcmp(op, "rename") == 0) {
        if (resolve_vfs_path(sess->host, req_path, abs_path, sizeof(abs_path)) != 0 ||
            resolve_vfs_path(sess->host, req_new_path, abs_new_path, sizeof(abs_new_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"access denied\"");
        } else if (rename(abs_path, abs_new_path) != 0) {
            sb_append_str(&sb, ",\"err\":\"rename failed\"");
        } else {
            sb_append_str(&sb, ",\"ok\":true");
        }
    } else if (strcmp(op, "remove") == 0) {
        if (resolve_vfs_path(sess->host, req_path, abs_path, sizeof(abs_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"access denied\"");
        } else {
            int rec = 0;
            host_json_bool(json, "recursive", &rec);
            if ((rec ? remove_recursive(abs_path) : remove(abs_path)) != 0) {
                sb_append_str(&sb, ",\"err\":\"remove failed\"");
            } else {
                sb_append_str(&sb, ",\"ok\":true");
            }
        }
    } else if (strcmp(op, "chmod") == 0) {
        int64_t mode = 0644;
        host_json_i64(json, "mode", &mode);
        if (resolve_vfs_path(sess->host, req_path, abs_path, sizeof(abs_path)) != 0) {
            sb_append_str(&sb, ",\"err\":\"access denied\"");
        } else {
#ifdef _WIN32
            (void)mode;
            sb_append_str(&sb, ",\"ok\":true");
#else
            if (chmod(abs_path, (mode_t)(mode & 07777)) != 0) {
                sb_append_str(&sb, ",\"err\":\"chmod failed\"");
            } else {
                sb_append_str(&sb, ",\"ok\":true");
            }
#endif
        }
    } else {
        sb_append_str(&sb, ",\"err\":\"unknown vfs op\"");
    }

vfs_done:
    sb_append_str(&sb, "}");
    if (!sb.err && sb.data) {
        sess_write_json(sess, MD_MSG_VFS_RESP, sb.data);
    }
    sb_free(&sb);
}

/* --------------------------------------------------------------------------
 * PTY Shell Multiplexer (MsgShellOpen/Data/Resize/Close/Exec)
 * -------------------------------------------------------------------------- */

#ifndef _WIN32
#if !defined(__linux__)
static pthread_mutex_t g_ptsname_mu = PTHREAD_MUTEX_INITIALIZER;
#endif

static int md_ptsname_safe(int mfd, char *buf, size_t cap)
{
#if defined(__linux__)
    return ptsname_r(mfd, buf, cap);
#else
    int rc = -1;
    const char *p;
    pthread_mutex_lock(&g_ptsname_mu);
    p = ptsname(mfd);
    if (p && strlen(p) < cap) {
        snprintf(buf, cap, "%s", p);
        rc = 0;
    }
    pthread_mutex_unlock(&g_ptsname_mu);
    return rc;
#endif
}
#endif

static void shell_chan_close_locked(md_shell_chan_t *ch)
{
    if (!ch->in_use) {
        return;
    }
    ch->in_use = 0;
#ifdef _WIN32
    if (ch->stdin_wr) {
        CloseHandle(ch->stdin_wr);
        ch->stdin_wr = NULL;
    }
    if (ch->proc) {
        TerminateProcess(ch->proc, 0);
        WaitForSingleObject(ch->proc, 1000);
        CloseHandle(ch->proc);
        ch->proc = NULL;
    }
#else
    if (ch->master_fd >= 0) {
        close(ch->master_fd);
        ch->master_fd = -1;
    }
    if (ch->pid > 0) {
        kill(ch->pid, SIGHUP);
        kill(ch->pid, SIGTERM);
        waitpid(ch->pid, NULL, WNOHANG);
        ch->pid = -1;
    }
#endif
}

static void *shell_reader_proc(void *arg)
{
    md_shell_chan_t *ch = (md_shell_chan_t *)arg;
    md_viewer_session_t *sess = ch->sess;
    uint32_t chan_id;
    uint8_t buf[4 + 4096];
#ifdef _WIN32
    HANDLE rpipe = NULL;
#else
    int rfd = -1;
#endif

    md_mutex_lock(&sess->shell_lock);
    chan_id = ch->chan_id;
#ifdef _WIN32
    rpipe = ch->stdout_rd;
    ch->stdout_rd = NULL;
#else
    rfd = ch->reader_fd;
    ch->reader_fd = -1;
#endif
    md_mutex_unlock(&sess->shell_lock);

    md_be32_write(buf, chan_id);

#ifdef _WIN32
    if (rpipe != NULL) {
        for (;;) {
            DWORD nread = 0;
            int active;
            md_mutex_lock(&sess->shell_lock);
            active = (!sess->stop_flag && ch->in_use && ch->chan_id == chan_id);
            md_mutex_unlock(&sess->shell_lock);
            if (!active) {
                break;
            }
            if (!ReadFile(rpipe, buf + 4, 4096, &nread, NULL) || nread == 0) {
                break;
            }
            if (sess->stop_flag || sess_write_msg(sess, MD_MSG_SHELL_DATA, buf, 4U + (size_t)nread) != 0) {
                break;
            }
        }
        CloseHandle(rpipe);
    }
#else
    if (rfd >= 0) {
        for (;;) {
            struct pollfd pfd;
            int prc;
            int active;
            ssize_t n;

            md_mutex_lock(&sess->shell_lock);
            active = (!sess->stop_flag && ch->in_use && ch->chan_id == chan_id);
            md_mutex_unlock(&sess->shell_lock);
            if (!active) {
                break;
            }

            pfd.fd = rfd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            prc = poll(&pfd, 1, 50);
            if (prc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (prc == 0) {
                continue;
            }
            if ((pfd.revents & POLLIN) == 0) {
                break;
            }

            n = read(rfd, buf + 4, 4096);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            if (n == 0) {
                break;
            }
            if (sess->stop_flag || sess_write_msg(sess, MD_MSG_SHELL_DATA, buf, 4U + (size_t)n) != 0) {
                break;
            }
        }
        close(rfd);
    }
#endif

    md_mutex_lock(&sess->shell_lock);
    if (ch->in_use && ch->chan_id == chan_id) {
        shell_chan_close_locked(ch);
    }
    md_mutex_unlock(&sess->shell_lock);

    if (!sess->stop_flag) {
        sess_write_msg(sess, MD_MSG_SHELL_CLOSE, buf, 4U);
    }
    return NULL;
}

static void send_shell_open_error(md_viewer_session_t *sess, uint32_t chan_id, const char *reason)
{
    uint8_t pkt[256];
    size_t rlen = reason ? strlen(reason) : 0U;
    if (rlen > sizeof(pkt) - 4U) {
        rlen = sizeof(pkt) - 4U;
    }
    md_be32_write(pkt, chan_id);
    if (rlen > 0U) {
        memcpy(pkt + 4U, reason, rlen);
    }
    md_log_diag(1, "host-shell", "Rejecting SHELL_OPEN chan=%u: %s",
                (unsigned)chan_id, reason ? reason : "error");
    sess_write_msg(sess, MD_MSG_SHELL_CLOSE, pkt, (uint32_t)(4U + rlen));
}

static void handle_shell_open(md_viewer_session_t *sess, const char *json)
{
    int64_t chan_id64 = 1;
    int64_t cols64 = 80;
    int64_t rows64 = 24;
    uint32_t chan_id;
    uint8_t ack[4];
    int slot = -1;
    int i;
    int join_old = 0;
    md_thread_t old_thr;

    host_json_i64(json, "chan_id", &chan_id64);
    host_json_i64(json, "cols", &cols64);
    host_json_i64(json, "rows", &rows64);
    if (cols64 < 1) cols64 = 80;
    if (rows64 < 1) rows64 = 24;
    chan_id = (uint32_t)chan_id64;

    if ((sess->granted_perms & MD_PERM_SHELL) == 0U) {
        send_shell_open_error(sess, chan_id, "remote shell permission disabled by host policy");
        return;
    }

    memset(&old_thr, 0, sizeof(old_thr));
    md_mutex_lock(&sess->shell_lock);
    for (i = 0; i < MD_MAX_SHELL_CHANS; ++i) {
        if (!sess->shells[i].in_use) {
            slot = i;
            if (sess->shells[i].reader_started) {
                join_old = 1;
                old_thr = sess->shells[i].reader_thread;
                sess->shells[i].reader_started = 0;
            }
            sess->shells[i].in_use = 1; /* Reserve slot during optional stale join */
            sess->shells[i].chan_id = 0;
            break;
        }
    }
    if (slot < 0) {
        md_mutex_unlock(&sess->shell_lock);
        send_shell_open_error(sess, chan_id, "maximum concurrent shell channels reached");
        return;
    }
    if (join_old) {
        md_mutex_unlock(&sess->shell_lock);
        md_thread_join(old_thr);
        md_mutex_lock(&sess->shell_lock);
        if (sess->stop_flag) {
            sess->shells[slot].in_use = 0;
            md_mutex_unlock(&sess->shell_lock);
            return;
        }
    }

#ifdef _WIN32
    {
        SECURITY_ATTRIBUTES sa;
        HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        char cmd[] = "cmd.exe";

        memset(&sa, 0, sizeof(sa));
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        if (!CreatePipe(&in_r, &in_w, &sa, 0) || !CreatePipe(&out_r, &out_w, &sa, 0)) {
            if (in_r) CloseHandle(in_r);
            if (in_w) CloseHandle(in_w);
            if (out_r) CloseHandle(out_r);
            if (out_w) CloseHandle(out_w);
            sess->shells[slot].in_use = 0;
            md_mutex_unlock(&sess->shell_lock);
            return;
        }
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);

        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in_r;
        si.hStdOutput = out_w;
        si.hStdError = out_w;
        memset(&pi, 0, sizeof(pi));
        if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW,
                            NULL, NULL, &si, &pi)) {
            CloseHandle(in_r);
            CloseHandle(in_w);
            CloseHandle(out_r);
            CloseHandle(out_w);
            sess->shells[slot].in_use = 0;
            md_mutex_unlock(&sess->shell_lock);
            return;
        }
        CloseHandle(in_r);
        CloseHandle(out_w);
        CloseHandle(pi.hThread);

        sess->shells[slot].in_use = 1;
        sess->shells[slot].chan_id = chan_id;
        sess->shells[slot].sess = sess;
        sess->shells[slot].proc = pi.hProcess;
        sess->shells[slot].stdin_wr = in_w;
        sess->shells[slot].stdout_rd = out_r;
    }
#else
    {
        int mfd = posix_openpt(O_RDWR | O_NOCTTY);
        int rfd = -1;
        char slave_name[128];
        pid_t pid;

        if (mfd < 0) {
            sess->shells[slot].in_use = 0;
            md_mutex_unlock(&sess->shell_lock);
            return;
        }
        if (grantpt(mfd) != 0 || unlockpt(mfd) != 0 ||
            md_ptsname_safe(mfd, slave_name, sizeof(slave_name)) != 0) {
            close(mfd);
            sess->shells[slot].in_use = 0;
            md_mutex_unlock(&sess->shell_lock);
            return;
        }
        rfd = dup(mfd);
        if (rfd < 0) {
            close(mfd);
            sess->shells[slot].in_use = 0;
            md_mutex_unlock(&sess->shell_lock);
            return;
        }

        pid = fork();
        if (pid < 0) {
            close(rfd);
            close(mfd);
            sess->shells[slot].in_use = 0;
            md_mutex_unlock(&sess->shell_lock);
            return;
        }
        if (pid == 0) {
            int sfd;
            struct winsize ws;
            const char *shell = getenv("SHELL");
            char *argv[2];

            setsid();
            sfd = open(slave_name, O_RDWR);
            if (sfd < 0) {
                _exit(127);
            }
            ioctl(sfd, TIOCSCTTY, 0);
            memset(&ws, 0, sizeof(ws));
            ws.ws_col = (unsigned short)cols64;
            ws.ws_row = (unsigned short)rows64;
            ioctl(sfd, TIOCSWINSZ, &ws);

            dup2(sfd, STDIN_FILENO);
            dup2(sfd, STDOUT_FILENO);
            dup2(sfd, STDERR_FILENO);
            if (sfd > STDERR_FILENO) {
                close(sfd);
            }
            close(rfd);
            close(mfd);

            setenv("TERM", "xterm-256color", 1);
            if (!shell || !shell[0]) {
                if (access("/bin/bash", X_OK) == 0) {
                    shell = "/bin/bash";
                } else {
                    shell = "/bin/sh";
                }
            }
            argv[0] = (char *)shell;
            argv[1] = NULL;
            execvp(shell, argv);
            _exit(127);
        }

        sess->shells[slot].in_use = 1;
        sess->shells[slot].chan_id = chan_id;
        sess->shells[slot].sess = sess;
        sess->shells[slot].master_fd = mfd;
        sess->shells[slot].reader_fd = rfd;
        sess->shells[slot].pid = pid;
    }
#endif

    if (md_thread_create(&sess->shells[slot].reader_thread, shell_reader_proc, &sess->shells[slot]) != 0) {
#ifdef _WIN32
        if (sess->shells[slot].stdout_rd) {
            CloseHandle(sess->shells[slot].stdout_rd);
            sess->shells[slot].stdout_rd = NULL;
        }
#else
        if (sess->shells[slot].reader_fd >= 0) {
            close(sess->shells[slot].reader_fd);
            sess->shells[slot].reader_fd = -1;
        }
#endif
        shell_chan_close_locked(&sess->shells[slot]);
        md_mutex_unlock(&sess->shell_lock);
        return;
    }
    sess->shells[slot].reader_started = 1;
    md_be32_write(ack, chan_id);
    sess_write_msg(sess, MD_MSG_SHELL_OPEN, ack, 4U);
    md_mutex_unlock(&sess->shell_lock);
}

static void handle_shell_data(md_viewer_session_t *sess, const uint8_t *data, size_t len)
{
    uint32_t chan_id;
    int i;
    if (len < 4U) {
        return;
    }
    chan_id = md_be32_read(data);
    md_mutex_lock(&sess->shell_lock);
    for (i = 0; i < MD_MAX_SHELL_CHANS; ++i) {
        if (sess->shells[i].in_use && sess->shells[i].chan_id == chan_id) {
#ifdef _WIN32
            DWORD nw = 0;
            WriteFile(sess->shells[i].stdin_wr, data + 4, (DWORD)(len - 4U), &nw, NULL);
#else
            size_t off = 4U;
            while (off < len) {
                ssize_t nw = write(sess->shells[i].master_fd, data + off, len - off);
                if (nw <= 0) {
                    if (nw < 0 && errno == EINTR) {
                        continue;
                    }
                    break;
                }
                off += (size_t)nw;
            }
#endif
            break;
        }
    }
    md_mutex_unlock(&sess->shell_lock);
}

static void handle_shell_resize(md_viewer_session_t *sess, const uint8_t *data, size_t len)
{
    uint32_t chan_id;
    uint16_t cols, rows;
    int i;
    if (len < 8U) {
        return;
    }
    chan_id = md_be32_read(data);
    cols = md_be16_read(data + 4);
    rows = md_be16_read(data + 6);
    md_mutex_lock(&sess->shell_lock);
    for (i = 0; i < MD_MAX_SHELL_CHANS; ++i) {
        if (sess->shells[i].in_use && sess->shells[i].chan_id == chan_id) {
#ifndef _WIN32
            struct winsize ws;
            memset(&ws, 0, sizeof(ws));
            ws.ws_col = cols;
            ws.ws_row = rows;
            ioctl(sess->shells[i].master_fd, TIOCSWINSZ, &ws);
#else
            (void)cols;
            (void)rows;
#endif
            break;
        }
    }
    md_mutex_unlock(&sess->shell_lock);
}

static void handle_shell_close(md_viewer_session_t *sess, const uint8_t *data, size_t len)
{
    uint32_t chan_id;
    int i;
    int need_join = 0;
    md_thread_t thr;
    if (len < 4U) {
        return;
    }
    memset(&thr, 0, sizeof(thr));
    chan_id = md_be32_read(data);
    md_mutex_lock(&sess->shell_lock);
    for (i = 0; i < MD_MAX_SHELL_CHANS; ++i) {
        if (sess->shells[i].in_use && sess->shells[i].chan_id == chan_id) {
            shell_chan_close_locked(&sess->shells[i]);
            if (sess->shells[i].reader_started) {
                need_join = 1;
                thr = sess->shells[i].reader_thread;
                sess->shells[i].reader_started = 0;
            }
            break;
        }
    }
    md_mutex_unlock(&sess->shell_lock);
    if (need_join) {
        md_thread_join(thr);
    }
}

static void handle_shell_exec(md_viewer_session_t *sess, const char *json)
{
    int64_t req_id = 0;
    char cmd[2048] = {0};
    md_strbuf_t sb;

    host_json_i64(json, "req_id", &req_id);
    host_json_str(json, "command", cmd, sizeof(cmd));

    sb_init(&sb, 512U);
    sb_append_str(&sb, "{\"req_id\":");
    sb_append_i64(&sb, req_id);

    if ((sess->granted_perms & MD_PERM_SHELL) == 0U) {
        sb_append_str(&sb, ",\"output\":\"\",\"err\":\"permission denied\"}");
        sess_write_json(sess, MD_MSG_SHELL_EXEC_RESP, sb.data);
        sb_free(&sb);
        return;
    }

    if (!cmd[0]) {
        sb_append_str(&sb, ",\"output\":\"\",\"err\":\"empty command\"}");
        sess_write_json(sess, MD_MSG_SHELL_EXEC_RESP, sb.data);
        sb_free(&sb);
        return;
    }

    {
        FILE *fp;
        md_strbuf_t out_sb;
        char chunk[1024];
        size_t n;
        int rc;

        sb_init(&out_sb, 1024U);
#ifdef _WIN32
        fp = _popen(cmd, "r");
#else
        fp = popen(cmd, "r");
#endif
        if (!fp) {
            sb_append_str(&sb, ",\"output\":\"\",\"err\":\"popen failed\"}");
            sb_free(&out_sb);
        } else {
            while ((n = fread(chunk, 1, sizeof(chunk), fp)) > 0) {
                if (out_sb.len + n > 262144U) {
                    break;
                }
                sb_append_mem(&out_sb, chunk, n);
            }
#ifdef _WIN32
            rc = _pclose(fp);
#else
            rc = pclose(fp);
#endif
            sb_append_str(&sb, ",\"output\":");
            sb_append_json_str(&sb, out_sb.data ? out_sb.data : "");
            if (rc != 0) {
                char errbuf[64];
                snprintf(errbuf, sizeof(errbuf), "exit status %d", rc);
                sb_append_str(&sb, ",\"err\":");
                sb_append_json_str(&sb, errbuf);
            } else {
                sb_append_str(&sb, ",\"err\":\"\"");
            }
            sb_append_str(&sb, "}");
            sb_free(&out_sb);
        }
    }

    if (!sb.err && sb.data) {
        sess_write_json(sess, MD_MSG_SHELL_EXEC_RESP, sb.data);
    }
    sb_free(&sb);
}

/* --------------------------------------------------------------------------
 * Viewer Video Capture / Encode / Send Thread
 * -------------------------------------------------------------------------- */

static void *viewer_video_proc(void *arg)
{
    md_viewer_session_t *sess = (md_viewer_session_t *)arg;
    md_encoder_t enc;
    uint8_t *rgba = NULL;
    size_t rgba_cap = 0;

    md_encoder_init(&enc, sess->quality_mode);

    while (!sess->stop_flag) {
        int fps;
        int frame_ms;
        uint64_t t0_ms;
        int force_k;
        int w = 0, h = 0, stride = 0;
        uint8_t *pkt = NULL;
        size_t pkt_len = 0;
        int rec_count = 0;
        uint64_t seq;

        md_mutex_lock(&sess->state_lock);
        while (!sess->stop_flag && sess->in_flight >= MD_MAX_IN_FLIGHT && !sess->force_key) {
            md_cond_wait(&sess->ack_cond, &sess->state_lock);
        }
        if (sess->stop_flag) {
            md_mutex_unlock(&sess->state_lock);
            break;
        }
        force_k = sess->force_key;
        sess->force_key = 0;
        fps = sess->target_fps;
        if (fps < 1) fps = 1;
        if (fps > 60) fps = 60;
        if (enc.quality_mode != sess->quality_mode) {
            md_encoder_set_quality(&enc, sess->quality_mode);
        }
        seq = sess->next_seq++;
        md_mutex_unlock(&sess->state_lock);

        t0_ms = (uint64_t)md_now_mono_ms();
        frame_ms = 1000 / fps;

        if (md_capturer_grab_rgba(&sess->host->capturer, &rgba, &rgba_cap,
                                  &w, &h, &stride) == 0) {
            uint64_t send_ns = (uint64_t)md_now_unix_ns();
            if (md_encoder_encode_frame(&enc, rgba, w, h, stride,
                                        seq, send_ns, force_k,
                                        &pkt, &pkt_len, &rec_count) == 0) {
                if (pkt && pkt_len > 0) {
                    if (sess_write_msg(sess, MD_MSG_FRAME_PATCH, pkt, pkt_len) != 0) {
                        free(pkt);
                        sess->stop_flag = 1;
                        break;
                    }
                    md_mutex_lock(&sess->state_lock);
                    sess->in_flight++;
                    md_mutex_unlock(&sess->state_lock);

                    md_mutex_lock(&sess->host->lock);
                    sess->host->total_frames_sent++;
                    sess->host->total_bytes_sent += pkt_len;
                    md_mutex_unlock(&sess->host->lock);
                    free(pkt);
                }
            }
        }

        {
            uint64_t elapsed = (uint64_t)md_now_mono_ms() - t0_ms;
            if ((int)elapsed < frame_ms && !sess->stop_flag) {
                md_sleep_ms((uint32_t)(frame_ms - (int)elapsed));
            }
        }
    }

    free(rgba);
    md_encoder_free(&enc);
    return NULL;
}

/* --------------------------------------------------------------------------
 * Per-Viewer MRDP v1 Session Entry
 * -------------------------------------------------------------------------- */

static int host_is_rate_limited(md_host_t *host)
{
    uint64_t now = (uint64_t)md_now_mono_ms();
    int recent = 0;
    int i;
    md_mutex_lock(&host->lock);
    for (i = 0; i < host->auth_fail_count && i < 16; ++i) {
        if (now >= host->auth_fail_ts[i] && (now - host->auth_fail_ts[i]) < 60000U) {
            recent++;
        }
    }
    md_mutex_unlock(&host->lock);
    return (recent >= 5) ? 1 : 0;
}

void md_host_serve_viewer_sock(md_host_t *host, md_sock_t sock)
{
    md_viewer_session_t sess;
    md_server_banner_t srv_banner;
    md_client_banner_t cli_banner;
    uint8_t granted = 0;
    int is_busy = 0;
    int is_rl = 0;
    uint8_t srv_info[5];
    char disp_json[1024];
    int i;

    if (!host || sock == MD_INVALID_SOCK) {
        return;
    }

    memset(&srv_banner, 0, sizeof(srv_banner));
    memset(&cli_banner, 0, sizeof(cli_banner));
    md_get_hostname(srv_banner.hostname, sizeof(srv_banner.hostname));
    snprintf(srv_banner.os_name, sizeof(srv_banner.os_name), "%s", md_host_os_name());
    snprintf(srv_banner.arch_name, sizeof(srv_banner.arch_name), "%s", md_host_arch_name());
    snprintf(srv_banner.device_id, sizeof(srv_banner.device_id), "%s",
             host->cfg.device_id_pretty);
    srv_banner.proto_caps = MD_PROTO_CAP_STATUS_V2;

    md_mutex_lock(&host->lock);
    if (host->cfg.single_viewer && host->active_viewers > 0) {
        is_busy = 1;
    }
    md_mutex_unlock(&host->lock);
    is_rl = host_is_rate_limited(host);

    memset(&sess, 0, sizeof(sess));
    {
        md_proto_err_t hs_err = MD_PROTO_OK;
        md_sock_set_timeout(sock, 12000U);
        int hs_rc = md_mrdp_server_handshake_ex(sock, &srv_banner,
                                                host->cfg.access_password,
                                                host->cfg.default_perms,
                                                (uint16_t)host->capturer.width,
                                                (uint16_t)host->capturer.height,
                                                is_rl, is_busy,
                                                &sess.ec, &cli_banner, &granted,
                                                &hs_err);
        md_sock_set_timeout(sock, 0U);
        if (hs_rc != 0) {
            /* Record brute-force lockout timestamps strictly on password/MAC authentication failure,
             * never on HOST_BUSY (0x04) or benign TCP disconnects/probes. */
            if (hs_err == MD_PROTO_ERR_AUTH_FAILED) {
                md_mutex_lock(&host->lock);
                if (host->auth_fail_count < 16) {
                    host->auth_fail_ts[host->auth_fail_count++] = (uint64_t)md_now_mono_ms();
                } else {
                    memmove(&host->auth_fail_ts[0], &host->auth_fail_ts[1],
                            15U * sizeof(uint64_t));
                    host->auth_fail_ts[15] = (uint64_t)md_now_mono_ms();
                }
                md_mutex_unlock(&host->lock);
            }
            md_sock_close(sock);
            return;
        }
    }

    md_viewer_sock_node_t vnode;
    vnode.ec = &sess.ec;
    vnode.next = NULL;

    md_mutex_lock(&host->lock);
    host->active_viewers++;
    host->total_sessions++;
    vnode.next = host->viewer_socks;
    host->viewer_socks = &vnode;
    md_mutex_unlock(&host->lock);

    sess.host = host;
    sess.granted_perms = granted;
    sess.quality_mode = host->cfg.quality_mode;
    sess.target_fps = (host->cfg.target_fps > 0) ? host->cfg.target_fps : 30;
    sess.next_seq = 1;
    sess.force_key = 1;

    md_mutex_init(&sess.write_lock);
    md_mutex_init(&sess.state_lock);
    md_cond_init(&sess.ack_cond);
    md_mutex_init(&sess.shell_lock);
    for (i = 0; i < MD_MAX_SHELL_CHANS; ++i) {
#ifndef _WIN32
        sess.shells[i].master_fd = -1;
        sess.shells[i].reader_fd = -1;
        sess.shells[i].pid = -1;
#endif
    }

    /* 1. Send MsgServerInfo (0x0A): [granted_perms(1B)||be16(w)||be16(h)] */
    srv_info[0] = granted;
    md_be16_write(srv_info + 1, (uint16_t)host->capturer.width);
    md_be16_write(srv_info + 3, (uint16_t)host->capturer.height);
    sess_write_msg(&sess, MD_MSG_SERVER_INFO, srv_info, sizeof(srv_info));

    /* 2. Send MsgDisplayList (0x0B) */
    {
        int lw = host->capturer.darwin_logical_w > 0 ? host->capturer.darwin_logical_w : host->capturer.width;
        int lh = host->capturer.darwin_logical_h > 0 ? host->capturer.darwin_logical_h : host->capturer.height;
        double sfac = (lw > 0 && host->capturer.width > 0) ? ((double)host->capturer.width / (double)lw) : 1.0;
        if (sfac < 1.0) { sfac = 1.0; }
        snprintf(disp_json, sizeof(disp_json),
                 "{\"displays\":[{\"id\":\"screen:primary\",\"label\":\"Primary Display\","
                 "\"width\":%d,\"height\":%d,\"logical_width\":%d,\"logical_height\":%d,"
                 "\"scale_factor\":%.2f,\"primary\":true}],"
                 "\"active_display\":\"screen:primary\","
                 "\"quality_mode\":\"%s\","
                 "\"target_fps\":%d,"
                 "\"physical_width\":%d,"
                 "\"physical_height\":%d,"
                 "\"logical_width\":%d,"
                 "\"logical_height\":%d,"
                 "\"scale_factor\":%.2f,"
                 "\"capture_backend\":\"%s\"}",
                 host->capturer.width, host->capturer.height, lw, lh, sfac,
                 md_quality_to_str(sess.quality_mode),
                 sess.target_fps,
                 host->capturer.width, host->capturer.height,
                 lw, lh, sfac,
                 md_capturer_backend_name(&host->capturer));
    }
    sess_write_json(&sess, MD_MSG_DISPLAY_LIST, disp_json);

    /* 3. Start dedicated video capture/encode/send thread */
    if (md_thread_create(&sess.video_thread, viewer_video_proc, &sess) == 0) {
        sess.video_thread_started = 1;
    }

    /* 4. Viewer receive loop */
    while (!host->stop_flag && !sess.stop_flag) {
        uint8_t msg_type = 0;
        uint8_t *payload = NULL;
        uint32_t len = 0;

        if (md_encconn_read_msg(&sess.ec, &msg_type, &payload, &len) != 0) {
            break;
        }

        switch (msg_type) {
        case MD_MSG_FRAME_ACK:
            if (len >= 8U) {
                uint64_t ack_seq = md_be64_read(payload);
                md_mutex_lock(&sess.state_lock);
                if (ack_seq > sess.acked_seq) {
                    sess.acked_seq = ack_seq;
                }
                if (sess.in_flight > 0) {
                    sess.in_flight--;
                }
                md_cond_signal(&sess.ack_cond);
                md_mutex_unlock(&sess.state_lock);
            }
            break;

        case MD_MSG_POINTER:
            if ((granted & MD_PERM_INPUT) && len >= 5U) {
                uint16_t x = md_be16_read(payload);
                uint16_t y = md_be16_read(payload + 2);
                uint8_t btn = payload[4];
                md_injector_pointer(&host->injector, (int)x, (int)y, btn);
            }
            break;

        case MD_MSG_KEY:
            if ((granted & MD_PERM_INPUT) && len >= 7U) {
                uint32_t ks = md_be32_read(payload);
                uint16_t sc = md_be16_read(payload + 4);
                int down = (payload[6] != 0) ? 1 : 0;
                md_injector_key(&host->injector, ks, sc, down);
            }
            break;

        case MD_MSG_CLIPBOARD:
            if ((granted & MD_PERM_INPUT) && payload && len > 0) {
                md_injector_set_clipboard(&host->injector, (const char *)payload, len);
            }
            break;

        case MD_MSG_SPECIAL_KEY:
            if ((granted & MD_PERM_INPUT) && payload && len > 0) {
                char combo[64];
                size_t cl = (len < sizeof(combo) - 1U) ? len : (sizeof(combo) - 1U);
                memcpy(combo, payload, cl);
                combo[cl] = '\0';
                md_injector_special_key(&host->injector, combo);
            }
            break;

        case MD_MSG_PING:
            sess_write_msg(&sess, MD_MSG_PONG, payload, len);
            break;

        case MD_MSG_FORCE_KEY:
            md_mutex_lock(&sess.state_lock);
            sess.force_key = 1;
            md_cond_signal(&sess.ack_cond);
            md_mutex_unlock(&sess.state_lock);
            break;

        case MD_MSG_CONTROL_UPDATE:
            if (payload && len > 0) {
                char *jstr = (char *)malloc(len + 1U);
                if (jstr) {
                    char qm[32] = {0};
                    int64_t mf = 0;
                    memcpy(jstr, payload, len);
                    jstr[len] = '\0';
                    md_mutex_lock(&sess.state_lock);
                    if (host_json_str(jstr, "quality_mode", qm, sizeof(qm)) == 0 && qm[0]) {
                        sess.quality_mode = md_quality_from_str(qm);
                    }
                    if (host_json_i64(jstr, "max_fps", &mf) == 0 && mf >= 1 && mf <= 60) {
                        sess.target_fps = (int)mf;
                    }
                    md_mutex_unlock(&sess.state_lock);
                    free(jstr);
                }
            }
            break;

        case MD_MSG_VFS_REQ:
            if (payload && len > 0) {
                char *jstr = (char *)malloc(len + 1U);
                if (jstr) {
                    memcpy(jstr, payload, len);
                    jstr[len] = '\0';
                    handle_vfs_req(&sess, jstr);
                    free(jstr);
                }
            }
            break;

        case MD_MSG_SHELL_OPEN:
            if (payload && len > 0) {
                char *jstr = (char *)malloc(len + 1U);
                if (jstr) {
                    memcpy(jstr, payload, len);
                    jstr[len] = '\0';
                    handle_shell_open(&sess, jstr);
                    free(jstr);
                }
            }
            break;

        case MD_MSG_SHELL_DATA:
            handle_shell_data(&sess, payload, len);
            break;

        case MD_MSG_SHELL_RESIZE:
            handle_shell_resize(&sess, payload, len);
            break;

        case MD_MSG_SHELL_CLOSE:
            handle_shell_close(&sess, payload, len);
            break;

        case MD_MSG_SHELL_EXEC_REQ:
            if (payload && len > 0) {
                char *jstr = (char *)malloc(len + 1U);
                if (jstr) {
                    memcpy(jstr, payload, len);
                    jstr[len] = '\0';
                    handle_shell_exec(&sess, jstr);
                    free(jstr);
                }
            }
            break;

        case MD_MSG_DISCONNECT:
            md_log_diag(1, "host", "Viewer requested graceful disconnect (%s)",
                        (payload && len > 0) ? (const char *)payload : "client closed");
            sess.stop_flag = 1;
            break;

        default:
            md_log_diag(2, "host", "Ignoring unsupported MRDP message opcode 0x%02x (%s, len=%u)",
                        (unsigned)msg_type, md_mrdp_msg_name(msg_type), (unsigned)len);
            break;
        }

        free(payload);
    }

    /* Cleanup session */
    sess.stop_flag = 1;
    md_mutex_lock(&sess.state_lock);
    md_cond_broadcast(&sess.ack_cond);
    md_mutex_unlock(&sess.state_lock);

    if (sess.video_thread_started) {
        md_thread_join(sess.video_thread);
    }

    {
        md_thread_t join_threads[MD_MAX_SHELL_CHANS];
        int join_count = 0;
        md_mutex_lock(&sess.shell_lock);
        for (i = 0; i < MD_MAX_SHELL_CHANS; ++i) {
            shell_chan_close_locked(&sess.shells[i]);
            if (sess.shells[i].reader_started) {
                join_threads[join_count++] = sess.shells[i].reader_thread;
                sess.shells[i].reader_started = 0;
            }
        }
        md_mutex_unlock(&sess.shell_lock);
        for (i = 0; i < join_count; ++i) {
            md_thread_join(join_threads[i]);
        }
    }

    md_mutex_lock(&host->lock);
    {
        struct md_viewer_sock_node **pp = &host->viewer_socks;
        while (*pp != NULL) {
            if (*pp == &vnode) {
                *pp = vnode.next;
                break;
            }
            pp = &(*pp)->next;
        }
    }
    if (host->active_viewers > 0) {
        host->active_viewers--;
    }
    md_mutex_unlock(&host->lock);

    if (host->stop_flag) {
        const char *bye = "remote host stopped";
        sess_write_msg(&sess, MD_MSG_DISCONNECT, (const uint8_t *)bye, (uint32_t)strlen(bye));
    }
    md_encconn_close(&sess.ec);
    md_mutex_destroy(&sess.shell_lock);
    md_cond_destroy(&sess.ack_cond);
    md_mutex_destroy(&sess.state_lock);
    md_mutex_destroy(&sess.write_lock);
}

/* --------------------------------------------------------------------------
 * Direct TCP Accept Loop, LAN Discovery & Relay Registration Threads
 * -------------------------------------------------------------------------- */

typedef struct md_viewer_task {
    md_host_t *host;
    md_sock_t sock;
    uint8_t sid[16];
    int is_p2p;
} md_viewer_task_t;

static void *direct_viewer_thread(void *arg)
{
    md_viewer_task_t *task = (md_viewer_task_t *)arg;
    md_host_serve_viewer_sock(task->host, task->sock);
    free(task);
    return NULL;
}

static void *accept_loop_proc(void *arg)
{
    md_host_t *host = (md_host_t *)arg;
    while (!host->stop_flag) {
        char peer[64];
        md_sock_t c = md_tcp_accept(host->listen_sock, peer, sizeof(peer));
        if (c == MD_INVALID_SOCK) {
            if (host->stop_flag) {
                break;
            }
            md_sleep_ms(50);
            continue;
        }
        {
            md_viewer_task_t *t = (md_viewer_task_t *)calloc(1, sizeof(*t));
            if (!t) {
                md_sock_close(c);
                continue;
            }
            t->host = host;
            t->sock = c;
            if (md_thread_create_detached(direct_viewer_thread, t) != 0) {
                md_sock_close(c);
                free(t);
            }
        }
    }
    return NULL;
}

static void *lan_discovery_proc(void *arg)
{
    md_host_t *host = (md_host_t *)arg;
    char hostname[128];
    md_get_hostname(hostname, sizeof(hostname));

    while (!host->stop_flag) {
        char buf[1024];
        char from_ep[96];
        int n = md_udp_recvfrom(host->lan_sock, (uint8_t *)buf, sizeof(buf) - 1U,
                                from_ep, sizeof(from_ep), 250U);
        if (n <= 0) {
            if (host->stop_flag) {
                break;
            }
            continue;
        }
        buf[n] = '\0';
        {
            char magic[32] = {0};
            char op[32] = {0};
            char nonce[64] = {0};
            if (host_json_str(buf, "m", magic, sizeof(magic)) == 0 &&
                strcmp(magic, "MYDESK-LAN-1") == 0 &&
                host_json_str(buf, "op", op, sizeof(op)) == 0 &&
                strcmp(op, "QUERY") == 0) {
                char resp[512];
                host_json_str(buf, "n", nonce, sizeof(nonce));
                snprintf(resp, sizeof(resp),
                         "{\"m\":\"MYDESK-LAN-1\",\"op\":\"ANNOUNCE\","
                         "\"n\":\"%s\",\"id\":\"%s\",\"host\":\"%s\","
                         "\"os\":\"%s\",\"port\":%d,\"ip\":\"\","
                         "\"udp\":false,\"appr\":false}",
                         nonce, host->cfg.device_id_pretty, hostname,
                         md_host_os_name(), host->cfg.direct_port);
                md_udp_sendto_str(host->lan_sock, (const uint8_t *)resp, strlen(resp),
                                  from_ep);
            }
        }
    }
    return NULL;
}

static void *relay_data_thread(void *arg)
{
    md_viewer_task_t *task = (md_viewer_task_t *)arg;
    md_host_t *host = task->host;
    char sid_hex[33];
    char rhost[128];
    uint16_t rport = 0;
    md_sock_err_t serr = MD_SOCK_OK;
    md_proto_err_t perr = MD_PROTO_OK;
    md_sock_t sock;
    uint8_t status = 0;
    uint8_t role = task->is_p2p ? MD_RELAY_ROLE_ACCEPT_P2P : MD_RELAY_ROLE_ACCEPT_SESSION;

    md_bytes_to_hex_lower(task->sid, 16U, sid_hex);
    if (md_split_host_port(host->cfg.relay_addr, rhost, sizeof(rhost), &rport) != 0) {
        free(task);
        return NULL;
    }

    md_log_diag(1, "host-relay", "Accepting woke session sid=%s via %s:%u (role=%s)",
                sid_hex, rhost, (unsigned)rport, md_relay_role_name(role));

    sock = md_tcp_dial_ex(rhost, rport, 8000, &serr);
    if (sock == MD_INVALID_SOCK) {
        perr = md_map_sock_err_to_proto(serr, 1);
        md_log_diag(1, "host-relay", "[%s] Data tunnel dial to %s:%u failed for sid=%s: %s",
                    md_proto_err_code(perr), rhost, (unsigned)rport, sid_hex, md_sock_err_name(serr));
        free(task);
        return NULL;
    }
    md_sock_set_timeout(sock, 8000U);

    if (md_relay_client_handshake_ex(sock, host->cfg.relay_token, role,
                                     sid_hex, &status, &perr) != 0 || status != MD_RELAY_STATUS_OK) {
        md_sock_close(sock);
        free(task);
        return NULL;
    }

    if (task->is_p2p) {
        const char *ans = "{\"udp_addrs\":[]}";
        uint8_t hdr[2];
        uint8_t decision = 0;
        md_be16_write(hdr, (uint16_t)strlen(ans));
        if (md_sock_write_full(sock, hdr, 2U) != 0 ||
            md_sock_write_full(sock, (const uint8_t *)ans, strlen(ans)) != 0 ||
            md_sock_read_full(sock, &decision, 1U) != 0) {
            md_log_diag(1, "host-relay", "P2P candidate exchange interrupted for sid=%s", sid_hex);
            md_sock_close(sock);
            free(task);
            return NULL;
        }
        md_log_diag(2, "host-relay", "P2P client transport commit for sid=%s: decision=0x%02x",
                    sid_hex, (unsigned)decision);
        /* decision == 0x02 means commit to relay-tunneled MRDP */
        if (decision != MD_RELAY_P2P_COMMIT_FALLBACK_TCP) {
            md_sock_close(sock);
            free(task);
            return NULL;
        }
    }
    md_sock_set_timeout(sock, 0U);

    free(task);
    md_host_serve_viewer_sock(host, sock);
    return NULL;
}

static void *relay_reg_proc(void *arg)
{
    md_host_t *host = (md_host_t *)arg;
    char rhost[128];
    uint16_t rport = 0;
    uint32_t backoff_ms = 1000;
    md_proto_err_t last_logged_err = MD_PROTO_OK;

    if (md_split_host_port(host->cfg.relay_addr, rhost, sizeof(rhost), &rport) != 0) {
        fprintf(stderr, "[mydeskd] [MRLY-400] invalid --connect-relay endpoint '%s' (expected host:port)\n",
                host->cfg.relay_addr);
        fflush(stderr);
        return NULL;
    }

    while (!host->stop_flag) {
        md_sock_err_t serr = MD_SOCK_OK;
        md_proto_err_t perr = MD_PROTO_OK;
        md_sock_t sock = md_tcp_dial_ex(rhost, rport, 8000, &serr);
        uint8_t status = 0;
        uint64_t last_ping;

        if (sock == MD_INVALID_SOCK) {
            perr = md_map_sock_err_to_proto(serr, 1);
            if (perr != last_logged_err || md_get_debug_level() >= 1) {
                fprintf(stderr, "[mydeskd] [%s] relay registration dial to %s:%u failed (%s: %s); retrying in %ums\n",
                        md_proto_err_code(perr), rhost, (unsigned)rport,
                        md_sock_err_name(serr), md_proto_err_title(perr), (unsigned)backoff_ms);
                fflush(stderr);
                last_logged_err = perr;
            }
            md_sleep_ms(backoff_ms);
            if (backoff_ms < 15000) backoff_ms *= 2;
            continue;
        }
        md_sock_set_timeout(sock, 8000U);

        if (md_relay_client_handshake_ex(sock, host->cfg.relay_token,
                                         MD_RELAY_ROLE_REGISTER_HOST,
                                         host->cfg.device_id_norm, &status, &perr) != 0 ||
            status != MD_RELAY_STATUS_OK) {
            if (perr != last_logged_err || md_get_debug_level() >= 1) {
                fprintf(stderr, "[mydeskd] [%s] relay registration rejected by %s:%u (wire_status=0x%02x %s: %s); retrying in %ums\n",
                        md_proto_err_code(perr), rhost, (unsigned)rport,
                        (unsigned)status, md_relay_status_name(status),
                        md_proto_err_title(perr), (unsigned)backoff_ms);
                fflush(stderr);
                last_logged_err = perr;
            }
            md_sock_close(sock);
            md_sleep_ms(backoff_ms);
            if (backoff_ms < 15000) backoff_ms *= 2;
            continue;
        }

        if (last_logged_err != MD_PROTO_OK) {
            fprintf(stderr, "[mydeskd] relay registration recovered on %s:%u (device_id=%s)\n",
                    rhost, (unsigned)rport, host->cfg.device_id_pretty);
            fflush(stderr);
            last_logged_err = MD_PROTO_OK;
        }
        md_log_diag(1, "host-relay", "Registered device_id=%s on relay %s:%u",
                    host->cfg.device_id_pretty, rhost, (unsigned)rport);

        backoff_ms = 1000;
        md_mutex_lock(&host->lock);
        host->relay_ctrl_sock = sock;
        host->relay_connected = 1;
        md_mutex_unlock(&host->lock);

        md_sock_set_timeout(sock, 1000U);
        last_ping = (uint64_t)md_now_mono_ms();
        {
            uint64_t last_rx = last_ping;
            while (!host->stop_flag) {
                uint8_t op = 0;
                uint64_t now = (uint64_t)md_now_mono_ms();
                if (now - last_rx >= 6500U) {
                    md_log_diag(1, "host-relay", "[MRLY-504] Relay control heartbeat watchdog timed out (>6500ms) on %s:%u; reconnecting",
                                rhost, (unsigned)rport);
                    break;
                }
                if (now - last_ping >= 2500U) {
                    uint8_t ping = MD_RELAY_CTRL_PING;
                    md_log_diag(3, "host-relay", "Sending CTRL_PING(0x10) to relay %s:%u",
                                rhost, (unsigned)rport);
                    if (md_sock_write_full(sock, &ping, 1U) != 0) {
                        break;
                    }
                    last_ping = now;
                }
                if (md_sock_read_full(sock, &op, 1U) != 0) {
                    if (md_last_sock_err_timeout_or_intr()) {
                        continue;
                    }
                    md_log_diag(1, "host-relay", "Relay control stream closed by %s:%u", rhost, (unsigned)rport);
                    break;
                }
                last_rx = (uint64_t)md_now_mono_ms();
                if (op == MD_RELAY_CTRL_PONG) {
                    md_log_diag(3, "host-relay", "Received CTRL_PONG(0x11) from relay");
                    continue;
                }
                if (op == MD_RELAY_CTRL_PING) {
                    uint8_t pong = MD_RELAY_CTRL_PONG;
                    if (md_sock_write_full(sock, &pong, 1U) != 0) {
                        break;
                    }
                    continue;
                }
                if (op == MD_RELAY_CTRL_WAKE || op == MD_RELAY_CTRL_WAKE_V2 || op == MD_RELAY_CTRL_WAKE_P2P) {
                    uint8_t sid[16];
                    char sid_hex[36];
                    md_viewer_task_t *t;
                    if (md_sock_read_full(sock, sid, 16U) != 0) {
                        break;
                    }
                    if (op == MD_RELAY_CTRL_WAKE_V2) {
                        uint8_t peer_tag[8];
                        if (md_sock_read_full(sock, peer_tag, 8U) != 0) {
                            break;
                        }
                    } else if (op == MD_RELAY_CTRL_WAKE_P2P) {
                        uint8_t lb[2];
                        uint16_t olen;
                        if (md_sock_read_full(sock, lb, 2U) != 0) {
                            break;
                        }
                        olen = md_be16_read(lb);
                        if (olen > 0) {
                            uint8_t *offer = (uint8_t *)malloc(olen);
                            if (!offer || md_sock_read_full(sock, offer, olen) != 0) {
                                free(offer);
                                break;
                            }
                            free(offer);
                        }
                    }
                    md_hex_prefix(sid, sizeof(sid), 8U, sid_hex, sizeof(sid_hex));
                    md_log_diag(1, "host-relay", "Received wake signal opcode=0x%02x sid=%s",
                                (unsigned)op, sid_hex);
                    t = (md_viewer_task_t *)calloc(1, sizeof(*t));
                    if (t) {
                        t->host = host;
                        t->sock = MD_INVALID_SOCK;
                        memcpy(t->sid, sid, 16U);
                        t->is_p2p = (op == MD_RELAY_CTRL_WAKE_P2P) ? 1 : 0;
                        if (md_thread_create_detached(relay_data_thread, t) != 0) {
                            free(t);
                        }
                    }
                    continue;
                }
                md_log_diag(1, "host-relay", "[MRLY-426] Unknown relay control opcode 0x%02x; reconnecting",
                            (unsigned)op);
                break;
            }
        }
        md_mutex_lock(&host->lock);
        host->relay_ctrl_sock = MD_INVALID_SOCK;
        host->relay_connected = 0;
        md_mutex_unlock(&host->lock);
        md_sock_close(sock);
        if (!host->stop_flag) {
            md_sleep_ms(1000);
        }
    }
    return NULL;
}

/* --------------------------------------------------------------------------
 * Public Host Lifecycle API
 * -------------------------------------------------------------------------- */

void md_host_config_defaults(md_host_config_t *cfg)
{
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    snprintf(cfg->bind_host, sizeof(cfg->bind_host), "0.0.0.0");
    cfg->direct_port = MD_HOST_DEFAULT_PORT;
    cfg->target_fps = 30;
    cfg->quality_mode = MD_QUALITY_BALANCED;
    cfg->default_perms = (uint8_t)(MD_PERM_INPUT | MD_PERM_FILES | MD_PERM_SHELL);
    cfg->lan_discovery = 1;
    cfg->status_interval_sec = 30;
}

int md_host_init(md_host_t *host, const md_host_config_t *cfg)
{
    if (!host || !cfg) {
        return -1;
    }
    memset(host, 0, sizeof(*host));
    host->cfg = *cfg;
    host->listen_sock = MD_INVALID_SOCK;
    host->lan_sock = MD_INVALID_SOCK;
    host->relay_ctrl_sock = MD_INVALID_SOCK;
    md_mutex_init(&host->lock);

    if (!host->cfg.device_id_norm[0]) {
        char raw_id[32];
        md_derive_hardware_device_id(raw_id, sizeof(raw_id));
        md_normalize_device_id(raw_id, host->cfg.device_id_norm,
                               sizeof(host->cfg.device_id_norm));
    } else {
        char norm[32];
        md_normalize_device_id(host->cfg.device_id_norm, norm, sizeof(norm));
        snprintf(host->cfg.device_id_norm, sizeof(host->cfg.device_id_norm), "%s", norm);
    }
    md_format_pretty_device_id(host->cfg.device_id_norm,
                               host->cfg.device_id_pretty,
                               sizeof(host->cfg.device_id_pretty));

    if (!host->cfg.access_password[0]) {
        md_generate_password(host->cfg.access_password, 10U);
    }

    if (md_capturer_init(&host->capturer, host->cfg.device_id_pretty) != 0) {
        md_mutex_destroy(&host->lock);
        return -1;
    }
    md_injector_init(&host->injector, &host->capturer);
    return 0;
}

int md_host_start(md_host_t *host)
{
    if (!host) {
        return -1;
    }

    if (!host->cfg.relay_only && host->cfg.direct_port >= 0) {
        uint16_t bound_direct = 0;
        host->listen_sock = md_tcp_listen(host->cfg.bind_host, (uint16_t)host->cfg.direct_port, &bound_direct);
        if (host->listen_sock == MD_INVALID_SOCK) {
            return -1;
        }
        host->cfg.direct_port = (int)bound_direct;
        if (md_thread_create(&host->accept_thread, accept_loop_proc, host) == 0) {
            host->accept_thread_started = 1;
        }
        if (host->cfg.lan_discovery) {
            host->lan_sock = md_udp_bind(host->cfg.bind_host, (uint16_t)MD_LAN_DISCOVERY_PORT, 1, NULL);
            if (host->lan_sock != MD_INVALID_SOCK) {
                if (md_thread_create(&host->lan_thread, lan_discovery_proc, host) == 0) {
                    host->lan_thread_started = 1;
                }
            }
        }
    }

    if (host->cfg.relay_addr[0]) {
        if (md_thread_create(&host->relay_thread, relay_reg_proc, host) == 0) {
            host->relay_thread_started = 1;
        }
    }

    return 0;
}

void md_host_stop(md_host_t *host)
{
    md_sock_t rctrl;
    md_viewer_sock_node_t *vn;

    if (!host) {
        return;
    }
    host->stop_flag = 1;
    if (host->listen_sock != MD_INVALID_SOCK) {
        md_sock_shutdown(host->listen_sock);
        md_sock_close(host->listen_sock);
        host->listen_sock = MD_INVALID_SOCK;
    }
    if (host->lan_sock != MD_INVALID_SOCK) {
        md_sock_close(host->lan_sock);
        host->lan_sock = MD_INVALID_SOCK;
    }

    md_mutex_lock(&host->lock);
    rctrl = host->relay_ctrl_sock;
    for (vn = host->viewer_socks; vn != NULL; vn = vn->next) {
        if (vn->ec != NULL && vn->ec->sock != MD_INVALID_SOCK) {
            md_sock_shutdown(vn->ec->sock);
        }
    }
    md_mutex_unlock(&host->lock);

    if (rctrl != MD_INVALID_SOCK) {
        md_sock_shutdown(rctrl);
    }
}

void md_host_wait(md_host_t *host)
{
    if (!host) {
        return;
    }
    if (host->accept_thread_started) {
        md_thread_join(host->accept_thread);
        host->accept_thread_started = 0;
    }
    if (host->lan_thread_started) {
        md_thread_join(host->lan_thread);
        host->lan_thread_started = 0;
    }
    if (host->relay_thread_started) {
        md_thread_join(host->relay_thread);
        host->relay_thread_started = 0;
    }
}

void md_host_free(md_host_t *host)
{
    if (!host) {
        return;
    }
    md_host_stop(host);
    md_host_wait(host);
    md_injector_free(&host->injector);
    md_capturer_free(&host->capturer);
    md_mutex_destroy(&host->lock);
}

void md_host_get_stats(md_host_t *host, md_host_stats_t *out)
{
    if (!host || !out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    md_mutex_lock(&host->lock);
    out->active_viewers = host->active_viewers;
    out->total_sessions = host->total_sessions;
    out->total_frames_sent = host->total_frames_sent;
    out->total_bytes_sent = host->total_bytes_sent;
    out->relay_connected = host->relay_connected;
    md_mutex_unlock(&host->lock);
    snprintf(out->capture_backend, sizeof(out->capture_backend), "%s",
             md_capturer_backend_name(&host->capturer));
    out->screen_w = host->capturer.width;
    out->screen_h = host->capturer.height;
}
