/*
 * mydesk_host_plat_posix.c - POSIX VFS filesystem and interactive PTY shell
 *                            primitives for mydesk_host.c.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#if !defined(_WIN32)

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

#include "mydesk_host_plat.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

int md_host_fs_resolve_existing(const char *path, char *out, size_t cap, int *out_fatal_link)
{
    char *rp;
    struct stat lst;
    if (out_fatal_link) {
        *out_fatal_link = 0;
    }
    if (!path || !out || cap < 2U) {
        if (out_fatal_link) {
            *out_fatal_link = 1;
        }
        return -1;
    }
    rp = realpath(path, NULL);
    if (rp != NULL) {
        size_t n = strlen(rp);
        if (n >= cap) {
            free(rp);
            if (out_fatal_link) {
                *out_fatal_link = 1;
            }
            return -1;
        }
        memcpy(out, rp, n + 1U);
        free(rp);
        return 0;
    }
    if (lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode)) {
        if (out_fatal_link) {
            *out_fatal_link = 1;
        }
        return -1;
    }
    return -1;
}

int md_host_fs_getcwd(char *out, size_t cap)
{
    if (!out || cap == 0U) {
        return -1;
    }
    return (getcwd(out, cap) != NULL) ? 0 : -1;
}

int md_host_fs_remove_recursive(const char *path)
{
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
            int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
            if (n < 0 || (size_t)n >= sizeof(child)) {
                closedir(dir);
                errno = ENAMETOOLONG;
                return -1;
            }
            if (md_host_fs_remove_recursive(child) != 0) {
                closedir(dir);
                return -1;
            }
        }
        closedir(dir);
        return rmdir(path);
    }
    return unlink(path);
}

int md_host_fs_fseek64(FILE *f, int64_t offset)
{
    return fseeko(f, (off_t)offset, SEEK_SET);
}

static int mkdir_single_posix(const char *p)
{
    struct stat st;
    if (stat(p, &st) == 0) {
        return 0;
    }
    if (mkdir(p, 0755) == 0 || errno == EEXIST) {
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
    {
        int n = snprintf(tmp, sizeof(tmp), "%s", abs_path);
        if (n < 0 || (size_t)n >= sizeof(tmp)) {
            errno = ENAMETOOLONG;
            return -1;
        }
    }
    len = strlen(tmp);
    while (len > 1U && (tmp[len - 1U] == '/' || tmp[len - 1U] == '\\')) {
        tmp[--len] = '\0';
    }
    for (i = 1U; i < len; ++i) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char saved = tmp[i];
            tmp[i] = '\0';
            (void)mkdir_single_posix(tmp);
            tmp[i] = saved;
        }
    }
    return mkdir_single_posix(tmp);
}

int md_host_fs_readdir(const char *abs_path,
                       md_host_fs_dirent_cb_t cb,
                       void *userdata,
                       int *out_emit_root_path)
{
    DIR *dir;
    struct dirent *ent;
    if (out_emit_root_path) {
        *out_emit_root_path = 1;
    }
    dir = opendir(abs_path);
    if (!dir) {
        return -1;
    }
    while ((ent = readdir(dir)) != NULL) {
        char full[1280];
        struct stat st;
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        int n = snprintf(full, sizeof(full), "%s/%s", abs_path, ent->d_name);
        memset(&st, 0, sizeof(st));
        if (n >= 0 && (size_t)n < sizeof(full)) {
            (void)lstat(full, &st);
        }
        cb(ent->d_name,
           (uint64_t)st.st_size,
           S_ISDIR(st.st_mode) ? 1 : 0,
           (int)(st.st_mode & 07777),
           (int64_t)st.st_mtime,
           1,
           userdata);
    }
    closedir(dir);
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
    if (out_is_dir) *out_is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
    if (out_mode) *out_mode = (int)(st.st_mode & 07777);
    if (out_mtime) *out_mtime = (int64_t)st.st_mtime;
    return 0;
}

int md_host_fs_chmod(const char *abs_path, int mode)
{
    return (chmod(abs_path, (mode_t)(mode & 07777)) == 0) ? 0 : -1;
}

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

void md_host_shell_os_reset(md_host_shell_os_t *s)
{
    if (!s) {
        return;
    }
    s->h0 = -1; /* master_fd */
    s->h1 = -1; /* reader_fd */
    s->h2 = -1; /* pid */
}

int md_host_shell_os_spawn(md_host_shell_os_t *s, uint16_t cols, uint16_t rows)
{
    int mfd;
    int rfd;
    char slave_name[128];
    pid_t pid;

    if (!s) {
        return -1;
    }
    md_host_shell_os_reset(s);

    mfd = posix_openpt(O_RDWR | O_NOCTTY);
    if (mfd < 0) {
        return -1;
    }
    if (grantpt(mfd) != 0 || unlockpt(mfd) != 0 ||
        md_ptsname_safe(mfd, slave_name, sizeof(slave_name)) != 0) {
        close(mfd);
        return -1;
    }
    rfd = dup(mfd);
    if (rfd < 0) {
        close(mfd);
        return -1;
    }

    pid = fork();
    if (pid < 0) {
        close(rfd);
        close(mfd);
        return -1;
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
        ws.ws_col = cols;
        ws.ws_row = rows;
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

    s->h0 = (intptr_t)mfd;
    s->h1 = (intptr_t)rfd;
    s->h2 = (intptr_t)pid;
    return 0;
}

intptr_t md_host_shell_os_take_reader(md_host_shell_os_t *s)
{
    intptr_t r;
    if (!s) {
        return -1;
    }
    r = s->h1;
    s->h1 = -1;
    return r;
}

int md_host_shell_os_reader_valid(intptr_t r)
{
    return (r >= 0) ? 1 : 0;
}

void md_host_shell_os_close_reader(intptr_t r)
{
    if (r >= 0) {
        close((int)r);
    }
}

int md_host_shell_os_read(intptr_t r, uint8_t *buf, size_t cap)
{
    struct pollfd pfd;
    int prc;
    ssize_t n;
    if (r < 0 || !buf || cap == 0U) {
        return -1;
    }
    pfd.fd = (int)r;
    pfd.events = POLLIN;
    pfd.revents = 0;
    prc = poll(&pfd, 1, 50);
    if (prc < 0) {
        return (errno == EINTR) ? 0 : -1;
    }
    if (prc == 0) {
        return 0;
    }
    if ((pfd.revents & POLLIN) == 0) {
        return -1;
    }
    n = read((int)r, buf, cap);
    if (n < 0) {
        return (errno == EINTR) ? 0 : -1;
    }
    if (n == 0) {
        return -1;
    }
    return (int)n;
}

void md_host_shell_os_write(md_host_shell_os_t *s, const uint8_t *data, size_t len)
{
    size_t off = 0U;
    if (!s || s->h0 < 0 || !data) {
        return;
    }
    while (off < len) {
        ssize_t nw = write((int)s->h0, data + off, len - off);
        if (nw <= 0) {
            if (nw < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        off += (size_t)nw;
    }
}

void md_host_shell_os_resize(md_host_shell_os_t *s, uint16_t cols, uint16_t rows)
{
    struct winsize ws;
    if (!s || s->h0 < 0) {
        return;
    }
    memset(&ws, 0, sizeof(ws));
    ws.ws_col = cols;
    ws.ws_row = rows;
    (void)ioctl((int)s->h0, TIOCSWINSZ, &ws);
}

void md_host_shell_os_close(md_host_shell_os_t *s)
{
    if (!s) {
        return;
    }
    if (s->h1 >= 0) {
        close((int)s->h1);
        s->h1 = -1;
    }
    if (s->h0 >= 0) {
        close((int)s->h0);
        s->h0 = -1;
    }
    if (s->h2 > 0) {
        pid_t pid = (pid_t)s->h2;
        kill(pid, SIGHUP);
        kill(pid, SIGTERM);
        (void)waitpid(pid, NULL, WNOHANG);
        s->h2 = -1;
    }
}

FILE *md_host_popen_read(const char *cmd)
{
    return popen(cmd, "r");
}

int md_host_pclose(FILE *fp)
{
    return pclose(fp);
}

#endif /* !defined(_WIN32) */

typedef int md_host_plat_posix_tu_anchor_t;
