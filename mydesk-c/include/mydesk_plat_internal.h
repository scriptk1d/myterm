/*
 * mydesk_plat_internal.h - Internal hooks connecting OS-agnostic mydesk_plat.c
 *                          with mydesk_plat_posix.c and mydesk_plat_win32.c.
 *
 * SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#ifndef MYDESK_PLAT_INTERNAL_H
#define MYDESK_PLAT_INTERNAL_H

#include "mydesk_plat.h"

#define MD_TCP_SOCK_BUF_BYTES (512 * 1024)
#define MD_UDP_SOCK_BUF_BYTES (4 * 1024 * 1024)

void md_plat_log_lock(void);
void md_plat_log_unlock(void);
int md_plat_read_machine_id(char *buf, size_t cap);

#endif /* MYDESK_PLAT_INTERNAL_H */
