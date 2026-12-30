#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "mydesk_codec.h"
#include "mydesk_os_backend.h"
#include "mydesk_host.h"
#include "mydesk_host_plat.h"
#include "mydesk_crypto.h"
#include "mydesk_json.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_codec(void) {
    printf("[TEST] codec: Zstd RFC 8878 + JPEG 4:2:0 + idle delta suppression\n");

    /* 1. Test Zstd raw frame & RLE block */
    uint8_t raw_rle[4096];
    memset(raw_rle, 0x42, sizeof(raw_rle));
    uint8_t zbuf[8192];
    size_t zlen = md_zstd_compress_raw(raw_rle, sizeof(raw_rle), zbuf, sizeof(zbuf));
    assert(zlen == 4 + 1 + 4 + 3 + 1); /* Magic(4)+FHD(1)+FCS(4)+BH(3)+byte(1) */
    assert(zbuf[0] == 0x28 && zbuf[1] == 0xB5 && zbuf[2] == 0x2F && zbuf[3] == 0xFD);
    assert(zbuf[4] == 0xA0);
    assert(md_le32_read(zbuf + 5) == sizeof(raw_rle));
    assert((zbuf[9] & 0x07) == 0x03); /* Last=1, Type=RLE(1) */
    printf("  Zstd RLE frame: %zu bytes -> %zu bytes OK\n", sizeof(raw_rle), zlen);

    /* Non-uniform Zstd raw block */
    uint8_t raw_mix[500];
    for (size_t i = 0; i < sizeof(raw_mix); ++i) raw_mix[i] = (uint8_t)(i * 37);
    zlen = md_zstd_compress_raw(raw_mix, sizeof(raw_mix), zbuf, sizeof(zbuf));
    assert(zlen == 4 + 1 + 4 + 3 + sizeof(raw_mix));
    assert((zbuf[9] & 0x07) == 0x01); /* Last=1, Type=Raw(0) */
    printf("  Zstd Raw frame: %zu bytes -> %zu bytes OK\n", sizeof(raw_mix), zlen);

    /* 2. Test JPEG 4:2:0 encoder */
    int w = 256, h = 128;
    uint8_t *rgba = (uint8_t *)malloc((size_t)w * (size_t)h * 4U);
    assert(rgba != NULL);
    for (int y = 0; y < h; ++y) {
        for (int x = 0; x < w; ++x) {
            uint8_t *p = rgba + ((size_t)y * (size_t)w + (size_t)x) * 4U;
            p[0] = (uint8_t)(x & 0xFF);
            p[1] = (uint8_t)((y * 2) & 0xFF);
            p[2] = (uint8_t)((x ^ y) & 0xFF);
            p[3] = 255;
        }
    }
    uint8_t jbuf[65536];
    size_t jlen = md_jpeg_encode_rgba(rgba, w * 4, 0, 0, 64, 64, 75, jbuf, sizeof(jbuf));
    assert(jlen > 100);
    assert(jbuf[0] == 0xFF && jbuf[1] == 0xD8); /* SOI */
    assert(jbuf[jlen - 2] == 0xFF && jbuf[jlen - 1] == 0xD9); /* EOI */
    printf("  JPEG 64x64 q=75: 12288 raw RGB -> %zu bytes (%.1fx) SOI/EOI OK\n",
           jlen, 12288.0 / (double)jlen);

    /* 3. Test Dirty-Tile Delta Encoder */
    md_encoder_t enc;
    assert(md_encoder_init(&enc, MD_QUALITY_BALANCED) == 0);
    uint8_t *pkt = NULL;
    size_t pkt_len = 0;
    int recs = 0;

    assert(md_encoder_encode_frame(&enc, rgba, w, h, w * 4, 1, 1000, 1, &pkt, &pkt_len, &recs) == 0);
    assert(pkt != NULL && pkt_len > 23 && recs == (w / 64) * (h / 64));
    assert(md_be64_read(pkt) == 1);
    assert(pkt[16] == MD_PATCH_FLAG_KEYFRAME);
    printf("  Keyframe #1: %d records, %zu bytes OK\n", recs, pkt_len);
    free(pkt);

    /* Identical frame -> 0-byte idle delta suppression */
    assert(md_encoder_encode_frame(&enc, rgba, w, h, w * 4, 2, 2000, 0, &pkt, &pkt_len, &recs) == 0);
    assert(pkt == NULL && pkt_len == 0 && recs == 0);
    printf("  Idle delta #2: 0 bytes, 0 records (suppressed) OK\n");

    /* Modify 1 pixel -> 1 dirty tile */
    rgba[0] ^= 0xFF;
    assert(md_encoder_encode_frame(&enc, rgba, w, h, w * 4, 3, 3000, 0, &pkt, &pkt_len, &recs) == 0);
    assert(pkt != NULL && pkt_len > 23 && recs == 1);
    assert(pkt[16] == MD_PATCH_FLAG_DELTA);
    printf("  Delta #3 (1px change): %d record, %zu bytes OK\n", recs, pkt_len);
    free(pkt);

    /* Low-bandwidth horizontal band merge */
    md_encoder_set_quality(&enc, MD_QUALITY_LOW_BANDWIDTH);
    assert(md_encoder_encode_frame(&enc, rgba, w, h, w * 4, 4, 4000, 1, &pkt, &pkt_len, &recs) == 0);
    assert(pkt != NULL && recs == 2); /* 2 rows of 256x64 bands */
    printf("  Low-BW merged bands keyframe #4: %d records (256x64), %zu bytes OK\n", recs, pkt_len);
    free(pkt);

    md_encoder_free(&enc);
    free(rgba);
}

static void test_live_host_session(void) {
    printf("[TEST] host: live MRDP v1 E2EE session (X25519 + ChaCha20-Poly1305 + ServerInfo + DisplayList + FramePatch + VFS + PTY + Exec)\n");

    char root_dir[] = "/tmp/mydesk_test_vfs_XXXXXX";
    assert(mkdtemp(root_dir) != NULL);

    md_host_config_t cfg;
    md_host_config_defaults(&cfg);
    snprintf(cfg.bind_host, sizeof(cfg.bind_host), "127.0.0.1");
    cfg.direct_port = 29119;
    cfg.lan_discovery = 0;
    cfg.target_fps = 10;
    snprintf(cfg.access_password, sizeof(cfg.access_password), "TestSecret#2026");
    snprintf(cfg.shared_root, sizeof(cfg.shared_root), "%s", root_dir);

    md_host_t host;
    assert(md_host_init(&host, &cfg) == 0);
    assert(md_host_start(&host) == 0);
    md_sleep_ms(100);

    md_sock_t c = md_tcp_dial("127.0.0.1", 29119, 3000);
    assert(c != MD_INVALID_SOCK);
    md_sock_set_timeout(c, 5000);

    /* Real MRDP v1 X25519 + HKDF-SHA256 + Mutual HMAC + ChaCha20-Poly1305 Client Handshake */
    md_client_banner_t cb;
    memset(&cb, 0, sizeof(cb));
    snprintf(cb.client_name, sizeof(cb.client_name), "c11-unit-viewer");
    cb.view_only = 0;
    snprintf(cb.quality_mode, sizeof(cb.quality_mode), "balanced");
    cb.max_fps = 15;
    snprintf(cb.resolution, sizeof(cb.resolution), "native");
    cb.proto_caps = MD_PROTO_CAP_STATUS_V2;

    md_encconn_t ec;
    md_server_banner_t sb;
    uint8_t hs_perms = 0;
    uint16_t hs_w = 0, hs_h = 0;
    assert(md_mrdp_client_handshake(c, &cb, "TestSecret#2026", &ec, &sb, &hs_perms, &hs_w, &hs_h) == 0);
    assert((hs_perms & (MD_PERM_INPUT | MD_PERM_FILES | MD_PERM_SHELL)) ==
           (MD_PERM_INPUT | MD_PERM_FILES | MD_PERM_SHELL));
    assert(hs_w > 0 && hs_h > 0);
    printf("  Handshake OK: host=%s (%s/%s) perms=0x%02x %ux%u fp=%s\n",
           sb.hostname, sb.os_name, sb.arch_name, hs_perms, hs_w, hs_h, ec.fingerprint);

    int got_info = 0, got_disp = 0, got_frame = 0;

    for (int i = 0; i < 15 && !(got_info && got_disp && got_frame); ++i) {
        uint8_t mt = 0;
        uint8_t *pl = NULL;
        uint32_t len = 0;
        assert(md_encconn_read_msg(&ec, &mt, &pl, &len) == 0);
        if (mt == MD_MSG_SERVER_INFO) {
            assert(len == 5U);
            got_info = 1;
            printf("  Received MsgServerInfo: perms=0x%02x %ux%u\n",
                   pl[0], md_be16_read(pl + 1), md_be16_read(pl + 3));
        } else if (mt == MD_MSG_DISPLAY_LIST) {
            got_disp = 1;
            printf("  Received MsgDisplayList: %.*s\n", (int)len, (char *)pl);
        } else if (mt == MD_MSG_FRAME_PATCH) {
            got_frame = 1;
            uint64_t seq = md_be64_read(pl);
            uint16_t recs = md_be16_read(pl + 21);
            printf("  Received MsgFramePatch: seq=%llu records=%u len=%u\n",
                   (unsigned long long)seq, recs, (unsigned)len);
            /* Ack frame */
            uint8_t ack[16];
            md_be64_write(ack, seq);
            md_be64_write(ack + 8, md_be64_read(pl + 8));
            assert(md_encconn_write_msg(&ec, MD_MSG_FRAME_ACK, ack, 16) == 0);
        }
        free(pl);
    }
    assert(got_info && got_disp && got_frame);

    /* Helper to wait for specific response msg type */
    #define WAIT_FOR(target_mt, out_pl, out_len) do { \
        int _found = 0; \
        for (int _k = 0; _k < 50; ++_k) { \
            uint8_t _mt = 0; uint8_t *_p = NULL; uint32_t _l = 0; \
            assert(md_encconn_read_msg(&ec, &_mt, &_p, &_l) == 0); \
            if (_mt == (target_mt)) { *(out_pl) = _p; *(out_len) = _l; _found = 1; break; } \
            free(_p); \
        } \
        assert(_found); \
    } while (0)

    uint8_t *rp = NULL;
    uint32_t rl = 0;

    /* Ping -> Pong */
    uint8_t ping[8] = {1,2,3,4,5,6,7,8};
    assert(md_encconn_write_msg(&ec, MD_MSG_PING, ping, 8) == 0);
    WAIT_FOR(MD_MSG_PONG, &rp, &rl);
    assert(rl == 8U && memcmp(rp, ping, 8) == 0);
    free(rp);
    printf("  Ping/Pong OK\n");

    /* VFS: mkdir */
    const char *req_mkdir = "{\"req_id\":1,\"op\":\"mkdir\",\"path\":\"sub\"}";
    assert(md_encconn_write_msg(&ec, MD_MSG_VFS_REQ, (const uint8_t *)req_mkdir, (uint32_t)strlen(req_mkdir)) == 0);
    WAIT_FOR(MD_MSG_VFS_RESP, &rp, &rl);
    printf("  VFS mkdir: %.*s\n", (int)rl, (char *)rp);
    assert(strstr((char *)rp, "\"ok\":true") != NULL);
    free(rp);

    /* VFS: write */
    const char *req_write = "{\"req_id\":2,\"op\":\"write\",\"path\":\"sub/hello.txt\",\"truncate\":true,\"data\":\"aGVsbG8gd29ybGQ=\"}";
    assert(md_encconn_write_msg(&ec, MD_MSG_VFS_REQ, (const uint8_t *)req_write, (uint32_t)strlen(req_write)) == 0);
    WAIT_FOR(MD_MSG_VFS_RESP, &rp, &rl);
    printf("  VFS write: %.*s\n", (int)rl, (char *)rp);
    assert(strstr((char *)rp, "\"written\":11") != NULL);
    free(rp);

    /* VFS: read */
    const char *req_read = "{\"req_id\":3,\"op\":\"read\",\"path\":\"sub/hello.txt\",\"offset\":0,\"length\":64}";
    assert(md_encconn_write_msg(&ec, MD_MSG_VFS_REQ, (const uint8_t *)req_read, (uint32_t)strlen(req_read)) == 0);
    WAIT_FOR(MD_MSG_VFS_RESP, &rp, &rl);
    printf("  VFS read: %.*s\n", (int)rl, (char *)rp);
    assert(strstr((char *)rp, "aGVsbG8gd29ybGQ=") != NULL);
    free(rp);

    /* VFS: readdir */
    const char *req_ls = "{\"req_id\":4,\"op\":\"readdir\",\"path\":\"sub\"}";
    assert(md_encconn_write_msg(&ec, MD_MSG_VFS_REQ, (const uint8_t *)req_ls, (uint32_t)strlen(req_ls)) == 0);
    WAIT_FOR(MD_MSG_VFS_RESP, &rp, &rl);
    printf("  VFS readdir: %.*s\n", (int)rl, (char *)rp);
    assert(strstr((char *)rp, "hello.txt") != NULL);
    free(rp);

    /* VFS: stat */
    const char *req_stat = "{\"req_id\":5,\"op\":\"stat\",\"path\":\"sub/hello.txt\"}";
    assert(md_encconn_write_msg(&ec, MD_MSG_VFS_REQ, (const uint8_t *)req_stat, (uint32_t)strlen(req_stat)) == 0);
    WAIT_FOR(MD_MSG_VFS_RESP, &rp, &rl);
    printf("  VFS stat: %.*s\n", (int)rl, (char *)rp);
    assert(strstr((char *)rp, "\"size\":11") != NULL);
    free(rp);

    /* VFS: confinement traversal check -> single clean closing brace */
    const char *req_bad = "{\"req_id\":55,\"op\":\"read\",\"path\":\"../../etc/passwd\",\"offset\":0,\"length\":16}";
    assert(md_encconn_write_msg(&ec, MD_MSG_VFS_REQ, (const uint8_t *)req_bad, (uint32_t)strlen(req_bad)) == 0);
    WAIT_FOR(MD_MSG_VFS_RESP, &rp, &rl);
    printf("  VFS confinement error: %.*s\n", (int)rl, (char *)rp);
    assert(strstr((char *)rp, "\"err\":") != NULL);
    assert(strstr((char *)rp, "}}") == NULL);
    free(rp);

    /* VFS: symlink & dangling-symlink escape regression check (#12.2) */
    {
        char sym_out[512];
        char sym_dangling[512];
        snprintf(sym_out, sizeof(sym_out), "%s/sub/escape_link", root_dir);
        snprintf(sym_dangling, sizeof(sym_dangling), "%s/sub/dangling_link", root_dir);
        assert(symlink("/etc/hosts", sym_out) == 0);
        assert(symlink("/tmp/mydesk_nonexistent_outside_target_999999", sym_dangling) == 0);

        const char *req_sym = "{\"req_id\":56,\"op\":\"read\",\"path\":\"sub/escape_link\",\"offset\":0,\"length\":16}";
        assert(md_encconn_write_msg(&ec, MD_MSG_VFS_REQ, (const uint8_t *)req_sym, (uint32_t)strlen(req_sym)) == 0);
        WAIT_FOR(MD_MSG_VFS_RESP, &rp, &rl);
        assert(strstr((char *)rp, "\"err\":\"access denied\"") != NULL);
        free(rp);

        const char *req_dang = "{\"req_id\":57,\"op\":\"write\",\"path\":\"sub/dangling_link\",\"truncate\":true,\"data\":\"ZGF0YQ==\"}";
        assert(md_encconn_write_msg(&ec, MD_MSG_VFS_REQ, (const uint8_t *)req_dang, (uint32_t)strlen(req_dang)) == 0);
        WAIT_FOR(MD_MSG_VFS_RESP, &rp, &rl);
        assert(strstr((char *)rp, "\"err\":\"access denied\"") != NULL);
        free(rp);
        printf("  VFS symlink & dangling-symlink escape blocked OK\n");
    }

    /* Shell Exec: echo hello */
    const char *req_exec = "{\"req_id\":6,\"command\":\"echo hello\"}";
    assert(md_encconn_write_msg(&ec, MD_MSG_SHELL_EXEC_REQ, (const uint8_t *)req_exec, (uint32_t)strlen(req_exec)) == 0);
    WAIT_FOR(MD_MSG_SHELL_EXEC_RESP, &rp, &rl);
    printf("  ShellExec: %.*s\n", (int)rl, (char *)rp);
    assert(strstr((char *)rp, "hello") != NULL);
    free(rp);

    /* PTY Shell Open + echo */
    const char *req_open = "{\"chan_id\":42,\"cols\":80,\"rows\":24}";
    assert(md_encconn_write_msg(&ec, MD_MSG_SHELL_OPEN, (const uint8_t *)req_open, (uint32_t)strlen(req_open)) == 0);
    WAIT_FOR(MD_MSG_SHELL_OPEN, &rp, &rl);
    assert(rl == 4U && md_be32_read(rp) == 42U);
    free(rp);
    printf("  PTY ShellOpen ACK chan_id=42 OK\n");

    const char *pty_cmd = "echo PTY_OK_TOKEN\n";
    uint8_t sdata[64];
    md_be32_write(sdata, 42);
    memcpy(sdata + 4, pty_cmd, strlen(pty_cmd));
    assert(md_encconn_write_msg(&ec, MD_MSG_SHELL_DATA, sdata, (uint32_t)(4U + strlen(pty_cmd))) == 0);

    int got_pty = 0;
    for (int i = 0; i < 60 && !got_pty; ++i) {
        uint8_t mt = 0;
        uint8_t *pl = NULL;
        uint32_t len = 0;
        assert(md_encconn_read_msg(&ec, &mt, &pl, &len) == 0);
        if (mt == MD_MSG_SHELL_DATA && len > 4U && md_be32_read(pl) == 42U) {
            char *txt = (char *)malloc((size_t)len - 3U);
            memcpy(txt, pl + 4, (size_t)len - 4U);
            txt[len - 4U] = '\0';
            if (strstr(txt, "PTY_OK_TOKEN") != NULL) {
                got_pty = 1;
                printf("  PTY ShellData echo verified OK\n");
            }
            free(txt);
        }
        free(pl);
    }
    assert(got_pty);

    uint8_t sclose[4];
    md_be32_write(sclose, 42);
    md_encconn_write_msg(&ec, MD_MSG_SHELL_CLOSE, sclose, 4);

    /* Open second PTY and immediately drop viewer socket to exercise joinable session teardown (#12.1) */
    const char *req_open2 = "{\"chan_id\":43,\"cols\":80,\"rows\":24}";
    assert(md_encconn_write_msg(&ec, MD_MSG_SHELL_OPEN, (const uint8_t *)req_open2, (uint32_t)strlen(req_open2)) == 0);
    WAIT_FOR(MD_MSG_SHELL_OPEN, &rp, &rl);
    assert(rl == 4U && md_be32_read(rp) == 43U);
    free(rp);

    md_encconn_close(&ec);
    md_host_free(&host);

    /* Cleanup temp VFS dir */
    char rm_cmd[256];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf %s", root_dir);
    (void)system(rm_cmd);
}

#if !defined(_WIN32)
#include <errno.h>
static void test_posix_path_truncation(void) {
    char base[1200];
    char leaf[128];
    size_t pos = 0;
    int rc;

    printf("Testing POSIX path truncation guard in md_host_fs_remove_recursive...\n");
    strcpy(base, "/tmp/md_trunc_test");
    (void)system("rm -rf /tmp/md_trunc_test");
    assert(mkdir(base, 0700) == 0);
    pos = strlen(base);

    while (pos < 960U) {
        size_t chunk = 60U;
        if (pos + 1U + chunk >= 1000U) {
            chunk = 1000U - pos - 1U;
        }
        base[pos++] = '/';
        memset(base + pos, 'd', chunk);
        pos += chunk;
        base[pos] = '\0';
        assert(mkdir(base, 0700) == 0);
    }

    memset(leaf, 'f', 80U);
    leaf[80U] = '\0';
    {
        char full[1280];
        FILE *fp;
        int n = snprintf(full, sizeof(full), "%s/%s", base, leaf);
        assert(n > 1024 && (size_t)n < sizeof(full));
        fp = fopen(full, "wb");
        assert(fp != NULL);
        fclose(fp);
    }

    errno = 0;
    rc = md_host_fs_remove_recursive("/tmp/md_trunc_test");
    assert(rc == -1);
    assert(errno == ENAMETOOLONG);

    {
        char full[1280];
        struct stat st;
        snprintf(full, sizeof(full), "%s/%s", base, leaf);
        assert(stat(full, &st) == 0);
    }

    {
        char long_dir[1100];
        memset(long_dir, 'a', sizeof(long_dir) - 2U);
        long_dir[0] = '/';
        long_dir[sizeof(long_dir) - 1U] = '\0';
        errno = 0;
        assert(md_host_fs_mkdir_p(long_dir) == -1);
        assert(errno == ENAMETOOLONG);
    }

    (void)system("rm -rf /tmp/md_trunc_test");
    printf("  POSIX path truncation guard OK\n");
}
#endif

int main(void) {
    md_net_init();
    test_codec();
    test_live_host_session();
#if !defined(_WIN32)
    test_posix_path_truncation();
#endif
    printf("[PASS] All Track 3 verification checks passed!\n");
    return 0;
}
