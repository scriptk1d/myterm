/*
 * mydesk_host_plat.h - Internal VFS filesystem and interactive PTY/subprocess
 *                      hooks connecting OS-agnostic mydesk_host.c with
 *                      mydesk_host_plat_posix.c and mydesk_host_plat_win32.c.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#ifndef MYDESK_HOST_PLAT_H
#define MYDESK_HOST_PLAT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef void (*md_host_fs_dirent_cb_t)(const char *name,
                                       uint64_t size,
                                       int is_dir,
                                       int mode,
                                       int64_t mtime,
                                       int include_mod_time,
                                       void *userdata);

int md_host_fs_resolve_existing(const char *path, char *out, size_t cap, int *out_fatal_link);
int md_host_fs_getcwd(char *out, size_t cap);
int md_host_fs_remove_recursive(const char *path);
int md_host_fs_fseek64(FILE *f, int64_t offset);
int md_host_fs_mkdir_p(const char *abs_path);
int md_host_fs_readdir(const char *abs_path,
                       md_host_fs_dirent_cb_t cb,
                       void *userdata,
                       int *out_emit_root_path);
int md_host_fs_stat(const char *abs_path,
                    uint64_t *out_size,
                    int *out_is_dir,
                    int *out_mode,
                    int64_t *out_mtime);
int md_host_fs_chmod(const char *abs_path, int mode);

typedef struct md_host_shell_os {
    intptr_t h0;
    intptr_t h1;
    intptr_t h2;
} md_host_shell_os_t;

void md_host_shell_os_reset(md_host_shell_os_t *s);
int md_host_shell_os_spawn(md_host_shell_os_t *s, uint16_t cols, uint16_t rows);
intptr_t md_host_shell_os_take_reader(md_host_shell_os_t *s);
int md_host_shell_os_reader_valid(intptr_t r);
void md_host_shell_os_close_reader(intptr_t r);
/* Returns >0 bytes read, 0 on timeout/retry, -1 on EOF or error. */
int md_host_shell_os_read(intptr_t r, uint8_t *buf, size_t cap);
void md_host_shell_os_write(md_host_shell_os_t *s, const uint8_t *data, size_t len);
void md_host_shell_os_resize(md_host_shell_os_t *s, uint16_t cols, uint16_t rows);
void md_host_shell_os_close(md_host_shell_os_t *s);

FILE *md_host_popen_read(const char *cmd);
int md_host_pclose(FILE *fp);

#endif /* MYDESK_HOST_PLAT_H */
