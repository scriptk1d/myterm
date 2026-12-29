/*
 * mydesk_host_plat_win32.c - Windows VFS filesystem and subprocess shell
 *                            primitives for mydesk_host.c.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#if defined(_WIN32)

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#elif _WIN32_WINNT < 0x0600
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "mydesk_host_plat.h"

#include <direct.h>
#include <errno.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <windows.h>

int md_host_fs_resolve_existing(const char *path, char *out, size_t cap, int *out_fatal_link)
{
    DWORD attrs;
    HANDLE h;
    char win_final[2048];
    DWORD n;
    const char *clean_p;

    if (out_fatal_link) {
        *out_fatal_link = 0;
    }
    if (!path || !out || cap < 2U) {
        if (out_fatal_link) {
            *out_fatal_link = 1;
        }
        return -1;
    }

    attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        return -1;
    }
    h = CreateFileA(path, 0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0U && out_fatal_link) {
            *out_fatal_link = 1;
        }
        return -1;
    }
    n = GetFinalPathNameByHandleA(h, win_final, (DWORD)sizeof(win_final), 0);
    CloseHandle(h);
    if (n == 0U || n >= sizeof(win_final)) {
        return -1;
    }
    clean_p = win_final;
    if (strncmp(clean_p, "\\\\?\\UNC\\", 8) == 0) {
        clean_p += 6;
    } else if (strncmp(clean_p, "\\\\?\\", 4) == 0) {
        clean_p += 4;
    }
    if (strlen(clean_p) >= cap) {
        if (out_fatal_link) {
            *out_fatal_link = 1;
        }
        return -1;
    }
    snprintf(out, cap, "%s", clean_p);
    return 0;
}

int md_host_fs_getcwd(char *out, size_t cap)
{
    if (!out || cap == 0U) {
        return -1;
    }
    return (_getcwd(out, (int)cap) != NULL) ? 0 : -1;
}

int md_host_fs_remove_recursive(const char *path)
{
    struct _stat st;
    if (_stat(path, &st) != 0) {
        return -1;
    }
    if ((st.st_mode & _S_IFDIR) != 0) {
        char pattern[1100];
        WIN32_FIND_DATAA ffd;
        HANDLE hFind;
        snprintf(pattern, sizeof(pattern), "%s\\*", path);
        hFind = FindFirstFileA(pattern, &ffd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                char child[1280];
                if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) {
                    continue;
                }
                snprintf(child, sizeof(child), "%s\\%s", path, ffd.cFileName);
                if (md_host_fs_remove_recursive(child) != 0) {
                    FindClose(hFind);
                    return -1;
                }
            } while (FindNextFileA(hFind, &ffd) != 0);
            FindClose(hFind);
        }
        return _rmdir(path);
    }
    return _unlink(path);
}

int md_host_fs_fseek64(FILE *f, int64_t offset)
{
    return _fseeki64(f, (__int64)offset, SEEK_SET);
}

static int mkdir_single_win32(const char *p)
{
    struct _stat st;
    if (_stat(p, &st) == 0) {
        return 0;
    }
    if (_mkdir(p) == 0 || errno == EEXIST) {
        return 0;
    }
    return -1;
}

int md_host_fs_mkdir_p(const char *abs_path)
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
            if (i == 2U && tmp[1] == ':') {
                continue;
            }
            tmp[i] = '\0';
            (void)mkdir_single_win32(tmp);
            tmp[i] = saved;
        }
    }
    return mkdir_single_win32(tmp);
}

int md_host_fs_readdir(const char *abs_path,
                       md_host_fs_dirent_cb_t cb,
                       void *userdata,
                       int *out_emit_root_path)
{
    char pattern[1100];
    WIN32_FIND_DATAA ffd;
    HANDLE hFind;
    if (out_emit_root_path) {
        *out_emit_root_path = 0;
    }
    snprintf(pattern, sizeof(pattern), "%s\\*", abs_path);
    hFind = FindFirstFileA(pattern, &ffd);
    if (hFind == INVALID_HANDLE_VALUE) {
        return -1;
    }
    do {
        uint64_t fsz;
        int is_d;
        if (strcmp(ffd.cFileName, ".") == 0 || strcmp(ffd.cFileName, "..") == 0) {
            continue;
        }
        is_d = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
        fsz = ((uint64_t)ffd.nFileSizeHigh << 32) | (uint64_t)ffd.nFileSizeLow;
        cb(ffd.cFileName, fsz, is_d, is_d ? 0755 : 0644, 0, 0, userdata);
    } while (FindNextFileA(hFind, &ffd) != 0);
    FindClose(hFind);
    return 0;
}

int md_host_fs_stat(const char *abs_path,
                    uint64_t *out_size,
                    int *out_is_dir,
                    int *out_mode,
                    int64_t *out_mtime)
{
    struct stat st;
    if (stat(abs_path, &st) != 0) {
        return -1;
    }
    if (out_size) *out_size = (uint64_t)st.st_size;
    if (out_is_dir) *out_is_dir = ((st.st_mode & _S_IFDIR) != 0) ? 1 : 0;
    if (out_mode) *out_mode = (int)(st.st_mode & 07777);
    if (out_mtime) *out_mtime = (int64_t)st.st_mtime;
    return 0;
}

int md_host_fs_chmod(const char *abs_path, int mode)
{
    (void)abs_path;
    (void)mode;
    return 0;
}

void md_host_shell_os_reset(md_host_shell_os_t *s)
{
    if (!s) {
        return;
    }
    s->h0 = 0; /* proc HANDLE */
    s->h1 = 0; /* stdin_wr HANDLE */
    s->h2 = 0; /* stdout_rd HANDLE */
}

int md_host_shell_os_spawn(md_host_shell_os_t *s, uint16_t cols, uint16_t rows)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    char cmd[] = "cmd.exe";
    (void)cols;
    (void)rows;

    if (!s) {
        return -1;
    }
    md_host_shell_os_reset(s);

    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&in_r, &in_w, &sa, 0) || !CreatePipe(&out_r, &out_w, &sa, 0)) {
        if (in_r) CloseHandle(in_r);
        if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        return -1;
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
        return -1;
    }
    CloseHandle(in_r);
    CloseHandle(out_w);
    CloseHandle(pi.hThread);

    s->h0 = (intptr_t)pi.hProcess;
    s->h1 = (intptr_t)in_w;
    s->h2 = (intptr_t)out_r;
    return 0;
}

intptr_t md_host_shell_os_take_reader(md_host_shell_os_t *s)
{
    intptr_t r;
    if (!s) {
        return 0;
    }
    r = s->h2;
    s->h2 = 0;
    return r;
}

int md_host_shell_os_reader_valid(intptr_t r)
{
    return (r != 0) ? 1 : 0;
}

void md_host_shell_os_close_reader(intptr_t r)
{
    if (r != 0) {
        CloseHandle((HANDLE)r);
    }
}

int md_host_shell_os_read(intptr_t r, uint8_t *buf, size_t cap)
{
    DWORD nread = 0;
    if (r == 0 || !buf || cap == 0U) {
        return -1;
    }
    if (!ReadFile((HANDLE)r, buf, (DWORD)cap, &nread, NULL) || nread == 0) {
        return -1;
    }
    return (int)nread;
}

void md_host_shell_os_write(md_host_shell_os_t *s, const uint8_t *data, size_t len)
{
    DWORD nw = 0;
    if (!s || s->h1 == 0 || !data || len == 0U) {
        return;
    }
    (void)WriteFile((HANDLE)s->h1, data, (DWORD)len, &nw, NULL);
}

void md_host_shell_os_resize(md_host_shell_os_t *s, uint16_t cols, uint16_t rows)
{
    (void)s;
    (void)cols;
    (void)rows;
}

void md_host_shell_os_close(md_host_shell_os_t *s)
{
    if (!s) {
        return;
    }
    if (s->h2 != 0) {
        CloseHandle((HANDLE)s->h2);
        s->h2 = 0;
    }
    if (s->h1 != 0) {
        CloseHandle((HANDLE)s->h1);
        s->h1 = 0;
    }
    if (s->h0 != 0) {
        HANDLE proc = (HANDLE)s->h0;
        TerminateProcess(proc, 0);
        WaitForSingleObject(proc, 1000);
        CloseHandle(proc);
        s->h0 = 0;
    }
}

FILE *md_host_popen_read(const char *cmd)
{
    return _popen(cmd, "r");
}

int md_host_pclose(FILE *fp)
{
    return _pclose(fp);
}

#endif /* defined(_WIN32) */

typedef int md_host_plat_win32_tu_anchor_t;
