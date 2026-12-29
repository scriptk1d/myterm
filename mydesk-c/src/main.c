/*
 * main.c - Unified standalone CLI daemon (mydeskd) for MRLY v1 Relay Server
 *          and MRDP v1 Controlled Host Agent.
 *
 * MIT AND LicenseRef-MITNC-1.0
 * Copyright (c) 2026 scriptk1d
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#endif

#include "mydesk_host.h"
#include "mydesk_plat.h"
#include "mydesk_relay.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MYDESKD_VERSION "2.4.0-beta.2"

typedef enum md_run_mode {
    MD_MODE_RELAY = 0,
    MD_MODE_HOST  = 1,
    MD_MODE_BOTH  = 2
} md_run_mode_t;

static volatile sig_atomic_t g_shutdown = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_shutdown = 1;
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [options]\n\n", prog);
    printf("Modes:\n");
    printf("  --mode <relay|host|both>   Daemon operating mode (default: relay)\n");
    printf("  --relay                    Run standalone Public NAT Traversal Relay Hub\n");
    printf("  --host                     Run MRDP v1 Controlled Host Agent\n");
    printf("  --both                     Run Relay Hub + Controlled Host Agent together\n\n");
    printf("Relay Server options:\n");
    printf("  --relay-bind <host:port>   Relay TCP+UDP STUN listen address (default: 0.0.0.0:21118)\n");
    printf("  --relay-token <token>      Shared relay HMAC-SHA256 authentication token\n");
    printf("  --no-stun                  Disable single-port UDP STUN responder on relay\n");
    printf("  --no-port-tunnels          Disable public raw TCP/UDP port penetration on relay\n");
    printf("  --max-sessions <n>         Maximum concurrent relayed sessions (0 = unlimited)\n\n");
    printf("Controlled Host options:\n");
    printf("  --host-bind <host:port>    Direct MRDP listen address, or 'relay-only'\n");
    printf("                             (default: 0.0.0.0:21119)\n");
    printf("  --connect-relay <h:port>   Outbound MRLY v1 relay server address\n");
    printf("  --device-id <XXX-XXX-XXX>  Override derived 9-digit device ID\n");
    printf("  --password <pass>          E2EE access password (auto-generated if omitted)\n");
    printf("  --shared-root <dir>        Restrict VFS access strictly inside directory tree\n");
    printf("  --fps <1..60>              Target capture frame rate (default: 30)\n");
    printf("  --quality <mode>           lossless | balanced | low_bandwidth\n");
    printf("  --no-input                 Disable remote keyboard/mouse/clipboard injection\n");
    printf("  --no-files                 Disable multiplexed E2EE VFS file transfer\n");
    printf("  --no-shell                 Disable multiplexed E2EE PTY shell and command exec\n");
    printf("  --single-viewer            Allow at most one active viewer session\n");
    printf("  --no-lan                   Disable UDP 21120 MYDESK-LAN-1 broadcast responder\n");
    printf("  --status-interval <sec>    Periodic telemetry log interval (0 = off, default: 30)\n\n");
    printf("Diagnostics & General:\n");
    printf("  -v, -vv, -vvv, --verbose   Increase ssh -v style protocol debug verbosity (debug1..debug3)\n");
    printf("  --debug <0..3>             Set explicit protocol debug trace level (or MYDESK_DEBUG=1..3)\n");
    printf("  -V, --version              Print version, OS/arch, and license\n");
    printf("  -h, --help                 Print this help message\n");
}

int main(int argc, char **argv)
{
    md_run_mode_t mode = MD_MODE_RELAY;
    char relay_bind[256] = "0.0.0.0:21118";
    char relay_token[128] = "";
    int enable_stun = 1;
    int enable_port_tunnels = 1;
    uint32_t max_sessions = 0;

    char host_bind[256] = "0.0.0.0:21119";
    md_host_config_t hcfg;
    md_host_t host;
    int host_inited = 0;

    md_relay_server_t *relay = NULL;
    uint16_t bound_relay_port = 0;

    int status_interval = 30;
    int i;
    int rc = 0;

    md_init_debug_from_env();
    md_host_config_defaults(&hcfg);

    for (i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0 || strcmp(arg, "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(arg, "--version") == 0 || strcmp(arg, "-V") == 0) {
            printf("mydeskd v%s (%s/%s, C11 Zero-Dependency)\n",
                   MYDESKD_VERSION, md_host_os_name(), md_host_arch_name());
            printf("License: MIT & MITNC-1.0 (Copyright (c) 2026 scriptk1d)\n");
            return 0;
        } else if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
            md_set_debug_level(md_get_debug_level() + 1);
        } else if (strcmp(arg, "-vv") == 0) {
            md_set_debug_level(md_get_debug_level() < 2 ? 2 : md_get_debug_level() + 1);
        } else if (strcmp(arg, "-vvv") == 0) {
            md_set_debug_level(3);
        } else if (strcmp(arg, "--debug") == 0 && i + 1 < argc) {
            md_set_debug_level(atoi(argv[++i]));
        } else if (strncmp(arg, "--debug=", 8) == 0) {
            md_set_debug_level(atoi(arg + 8));
        } else if (strcmp(arg, "--relay") == 0) {
            mode = MD_MODE_RELAY;
        } else if (strcmp(arg, "--host") == 0) {
            mode = MD_MODE_HOST;
        } else if (strcmp(arg, "--both") == 0) {
            mode = MD_MODE_BOTH;
        } else if (strcmp(arg, "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "relay") == 0) {
                mode = MD_MODE_RELAY;
            } else if (strcmp(m, "host") == 0) {
                mode = MD_MODE_HOST;
            } else if (strcmp(m, "both") == 0) {
                mode = MD_MODE_BOTH;
            } else {
                fprintf(stderr, "error: invalid --mode '%s'\n", m);
                return 1;
            }
        } else if (strcmp(arg, "--relay-bind") == 0 && i + 1 < argc) {
            snprintf(relay_bind, sizeof(relay_bind), "%s", argv[++i]);
        } else if (strcmp(arg, "--relay-token") == 0 && i + 1 < argc) {
            snprintf(relay_token, sizeof(relay_token), "%s", argv[++i]);
        } else if (strcmp(arg, "--no-stun") == 0) {
            enable_stun = 0;
        } else if (strcmp(arg, "--no-port-tunnels") == 0) {
            enable_port_tunnels = 0;
        } else if (strcmp(arg, "--max-sessions") == 0 && i + 1 < argc) {
            int ms = atoi(argv[++i]);
            max_sessions = (ms > 0) ? (uint32_t)ms : 0U;
        } else if (strcmp(arg, "--host-bind") == 0 && i + 1 < argc) {
            snprintf(host_bind, sizeof(host_bind), "%s", argv[++i]);
        } else if (strcmp(arg, "--connect-relay") == 0 && i + 1 < argc) {
            snprintf(hcfg.relay_addr, sizeof(hcfg.relay_addr), "%s", argv[++i]);
        } else if (strcmp(arg, "--device-id") == 0 && i + 1 < argc) {
            snprintf(hcfg.device_id_norm, sizeof(hcfg.device_id_norm), "%s", argv[++i]);
        } else if (strcmp(arg, "--password") == 0 && i + 1 < argc) {
            snprintf(hcfg.access_password, sizeof(hcfg.access_password), "%s", argv[++i]);
        } else if (strcmp(arg, "--shared-root") == 0 && i + 1 < argc) {
            snprintf(hcfg.shared_root, sizeof(hcfg.shared_root), "%s", argv[++i]);
        } else if (strcmp(arg, "--fps") == 0 && i + 1 < argc) {
            int f = atoi(argv[++i]);
            if (f < 1) f = 1;
            if (f > 60) f = 60;
            hcfg.target_fps = f;
        } else if (strcmp(arg, "--quality") == 0 && i + 1 < argc) {
            hcfg.quality_mode = md_quality_from_str(argv[++i]);
        } else if (strcmp(arg, "--no-input") == 0) {
            hcfg.default_perms &= (uint8_t)(~MD_PERM_INPUT);
        } else if (strcmp(arg, "--no-files") == 0) {
            hcfg.default_perms &= (uint8_t)(~MD_PERM_FILES);
        } else if (strcmp(arg, "--no-shell") == 0) {
            hcfg.default_perms &= (uint8_t)(~MD_PERM_SHELL);
        } else if (strcmp(arg, "--single-viewer") == 0) {
            hcfg.single_viewer = 1;
        } else if (strcmp(arg, "--no-lan") == 0) {
            hcfg.lan_discovery = 0;
        } else if (strcmp(arg, "--status-interval") == 0 && i + 1 < argc) {
            status_interval = atoi(argv[++i]);
            if (status_interval < 0) status_interval = 0;
            hcfg.status_interval_sec = status_interval;
        } else {
            fprintf(stderr, "error: unknown or incomplete option '%s'\n", arg);
            print_usage(argv[0]);
            return 1;
        }
    }

    if (md_net_init() != 0) {
        fprintf(stderr, "error: failed to initialize networking\n");
        return 1;
    }

    if (md_get_debug_level() > 0) {
        md_log_diag(1, "daemon", "mydeskd v%s starting on %s/%s (debug_level=%d, mode=%s)",
                    MYDESKD_VERSION, md_host_os_name(), md_host_arch_name(),
                    md_get_debug_level(),
                    mode == MD_MODE_RELAY ? "relay" : (mode == MD_MODE_HOST ? "host" : "both"));
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    snprintf(hcfg.relay_token, sizeof(hcfg.relay_token), "%s", relay_token);

    /* 1. Start MRLY v1 Public NAT Traversal Relay Hub when mode is relay or both */
    if (mode == MD_MODE_RELAY || mode == MD_MODE_BOTH) {
        md_relay_config_t rcfg;
        char rh[64];
        uint16_t rp = MD_RELAY_DEFAULT_PORT;

        memset(&rcfg, 0, sizeof(rcfg));
        if (md_split_host_port(relay_bind, rh, sizeof(rh), &rp) != 0) {
            fprintf(stderr, "error: invalid --relay-bind '%s'\n", relay_bind);
            rc = 1;
            goto cleanup;
        }
        snprintf(rcfg.bind_host, sizeof(rcfg.bind_host), "%s", rh[0] ? rh : "0.0.0.0");
        rcfg.port = rp;
        snprintf(rcfg.relay_token, sizeof(rcfg.relay_token), "%s", relay_token);
        rcfg.enable_udp_stun = enable_stun;
        rcfg.enable_port_tunnels = enable_port_tunnels;
        rcfg.max_sessions = max_sessions;

        relay = md_relay_create();
        if (!relay || md_relay_start(relay, &rcfg, &bound_relay_port) != 0) {
            fprintf(stderr, "error: failed to bind relay server on %s\n", relay_bind);
            rc = 1;
            goto cleanup;
        }
        printf("[mydeskd] relay started (v%s, %s/%s)\n",
               MYDESKD_VERSION, md_host_os_name(), md_host_arch_name());
        printf("[mydeskd] relay bind: %s:%u (udp_stun=%s, port_tunnels=%s, token=%s)\n",
               rcfg.bind_host, (unsigned)bound_relay_port,
               enable_stun ? "on" : "off",
               enable_port_tunnels ? "on" : "off",
               relay_token[0] ? "<configured>" : "<none>");
        fflush(stdout);

        if (mode == MD_MODE_BOTH && !hcfg.relay_addr[0]) {
            const char *loop_h = (strcmp(rcfg.bind_host, "0.0.0.0") == 0 ||
                                  strcmp(rcfg.bind_host, "::") == 0 ||
                                  !rcfg.bind_host[0])
                                 ? "127.0.0.1"
                                 : rcfg.bind_host;
            snprintf(hcfg.relay_addr, sizeof(hcfg.relay_addr), "%s:%u",
                     loop_h, (unsigned)bound_relay_port);
        }
    }

    /* 2. Start MRDP v1 Controlled Host Agent when mode is host or both */
    if (mode == MD_MODE_HOST || mode == MD_MODE_BOTH) {
        if (strcmp(host_bind, "relay-only") == 0) {
            hcfg.relay_only = 1;
            hcfg.direct_port = 0;
        } else {
            char bh[128];
            uint16_t bp = MD_HOST_DEFAULT_PORT;
            if (md_split_host_port(host_bind, bh, sizeof(bh), &bp) == 0) {
                snprintf(hcfg.bind_host, sizeof(hcfg.bind_host), "%s", bh[0] ? bh : "0.0.0.0");
                hcfg.direct_port = (int)bp;
            } else {
                fprintf(stderr, "error: invalid --host-bind '%s'\n", host_bind);
                rc = 1;
                goto cleanup;
            }
        }

        if (md_host_init(&host, &hcfg) != 0) {
            fprintf(stderr, "error: failed to initialize controlled host backend\n");
            rc = 1;
            goto cleanup;
        }
        host_inited = 1;

        if (md_host_start(&host) != 0) {
            fprintf(stderr, "error: failed to start controlled host listener\n");
            rc = 1;
            goto cleanup;
        }

        printf("[mydeskd] host started (v%s, %s/%s)\n",
               MYDESKD_VERSION, md_host_os_name(), md_host_arch_name());
        printf("[mydeskd] device id : %s\n", host.cfg.device_id_pretty);
        printf("[mydeskd] password  : %s\n", host.cfg.access_password);
        printf("[mydeskd] backend   : %s (%dx%d)\n",
               md_capturer_backend_name(&host.capturer),
               host.capturer.width, host.capturer.height);
        if (!host.cfg.relay_only) {
            printf("[mydeskd] direct tcp: %s:%d (lan discovery udp:%d)\n",
                   host.cfg.bind_host, host.cfg.direct_port,
                   host.cfg.lan_discovery ? MD_LAN_DISCOVERY_PORT : 0);
        } else {
            printf("[mydeskd] direct tcp: disabled (relay-only)\n");
        }
        if (host.cfg.relay_addr[0]) {
            printf("[mydeskd] relay addr: %s\n", host.cfg.relay_addr);
        }
        if (host.cfg.shared_root[0]) {
            printf("[mydeskd] vfs root  : %s\n", host.cfg.shared_root);
        }
        printf("[mydeskd] quality   : %s @ %d fps (perms=0x%02x)\n",
               md_quality_to_str(host.cfg.quality_mode),
               host.cfg.target_fps, host.cfg.default_perms);
        fflush(stdout);
    }

    /* 3. Main daemon event / telemetry loop */
    {
        uint64_t last_status = md_now_mono_ms();
        while (!g_shutdown) {
            md_sleep_ms(200);
            if (status_interval > 0) {
                uint64_t now = md_now_mono_ms();
                if (now - last_status >= (uint64_t)status_interval * 1000ULL) {
                    if (relay != NULL) {
                        md_relay_snapshot_t rs;
                        md_relay_get_snapshot(relay, &rs);
                        printf("[mydeskd] relay-telemetry: hosts=%u active_sess=%lld total_sess=%llu p2p=%llu tunnels=%u bytes=%llu\n",
                               (unsigned)rs.online_hosts,
                               (long long)rs.active_sessions,
                               (unsigned long long)rs.total_sessions,
                               (unsigned long long)rs.p2p_sessions,
                               (unsigned)rs.active_port_tunnels,
                               (unsigned long long)rs.total_bytes_relayed);
                    }
                    if (host_inited) {
                        md_host_stats_t st;
                        md_host_get_stats(&host, &st);
                        printf("[mydeskd] host-telemetry : viewers=%d sessions=%llu frames=%llu bytes=%llu relay=%s\n",
                               st.active_viewers,
                               (unsigned long long)st.total_sessions,
                               (unsigned long long)st.total_frames_sent,
                               (unsigned long long)st.total_bytes_sent,
                               st.relay_connected ? "up" : "down");
                    }
                    fflush(stdout);
                    last_status = now;
                }
            }
        }
    }

    printf("\n[mydeskd] shutting down gracefully...\n");
    fflush(stdout);

cleanup:
    if (host_inited) {
        md_host_stop(&host);
        md_host_wait(&host);
        md_host_free(&host);
    }
    if (relay != NULL) {
        md_relay_stop(relay);
        md_relay_destroy(relay);
    }
    md_net_cleanup();
    return rc;
}
