/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file test_storage_ipc.c
 * @brief Deterministic offline unit tests for storage, control.sock IPC,
 *        SBW1 core_bridge, and desktop helpers (ASan/UBSan clean).
 */

#include "core_bridge.h"
#include "hotkey.h"
#include "ipc.h"
#include "storage.h"
#include "tray.h"
#include "window_platform.h"
#include "xdg.h"

#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);\
            exit(1);                                                             \
        }                                                                        \
    } while (0)

typedef struct {
    scratch_ipc_server_t *server;
    atomic_bool running;
    uint32_t toggle_count;
    char buffer[4096];
    size_t buffer_len;
} ipc_test_ctx_t;

static void make_test_paths(const char *root, scratch_xdg_paths_t *paths) {
    assert(root != NULL);
    assert(paths != NULL);

    char rt[SCRATCH_PATH_MAX];
    (void)snprintf(rt, sizeof(rt), "%s/rt", root);
    (void)mkdir(rt, 0700U);

    CHECK(setenv("HOME", root, 1) == 0);
    CHECK(setenv("XDG_RUNTIME_DIR", rt, 1) == 0);
    (void)unsetenv("XDG_CONFIG_HOME");
    (void)unsetenv("XDG_DATA_HOME");
    (void)unsetenv("XDG_STATE_HOME");
    (void)unsetenv("XDG_CACHE_HOME");

    CHECK(scratch_xdg_resolve(paths) == SCRATCH_XDG_OK);
    CHECK(scratch_xdg_ensure_dirs(paths) == SCRATCH_XDG_OK);
}

static void test_storage_buffer_and_window_state(const scratch_xdg_paths_t *paths) {
    assert(paths != NULL);
    _Static_assert(SCRATCH_MAX_BUFFER_BYTES == 1048576U, "max buffer 1 MiB");

    char *text = NULL;
    size_t len = 99U;
    CHECK(scratch_storage_load_buffer(paths, SCRATCH_FORMAT_MARKDOWN, &text, &len) == SCRATCH_STORAGE_OK);
    CHECK(text != NULL && len == 0U && text[0] == '\0');
    free(text);

    static const char sample[] = "# Scratch\n2 + 2 =\n";
    CHECK(scratch_storage_save_buffer(paths, SCRATCH_FORMAT_MARKDOWN, sample, strlen(sample)) == SCRATCH_STORAGE_OK);

    char md_path[SCRATCH_PATH_MAX];
    CHECK(scratch_xdg_buffer_path(paths, "md", md_path, sizeof(md_path)) == SCRATCH_XDG_OK);
    struct stat st;
    CHECK(stat(md_path, &st) == 0 && (st.st_mode & 0777U) == 0600U);

    /* Mode change fallback: loading ORG finds existing scratch.md when scratch.org absent. */
    CHECK(scratch_storage_load_buffer(paths, SCRATCH_FORMAT_ORG, &text, &len) == SCRATCH_STORAGE_OK);
    CHECK(len == strlen(sample) && strcmp(text, sample) == 0);
    free(text);

    /* Reject > 1 MiB payload. */
    CHECK(scratch_storage_save_buffer(paths, SCRATCH_FORMAT_MARKDOWN, sample, SCRATCH_MAX_BUFFER_BYTES + 1U)
          == SCRATCH_STORAGE_ERR_TOO_LARGE);

    /* Window state persistence round-trip. */
    scratch_window_state_t ws;
    CHECK(scratch_storage_load_window_state(paths, &ws) == SCRATCH_STORAGE_OK);
    CHECK(!ws.valid);
    CHECK(scratch_storage_save_window_state(paths, 520, 610, SCRATCH_WINDOW_NORMAL) == SCRATCH_STORAGE_OK);
    CHECK(scratch_storage_load_window_state(paths, &ws) == SCRATCH_STORAGE_OK);
    CHECK(ws.valid && ws.width == 520 && ws.height == 610 && ws.mode == SCRATCH_WINDOW_NORMAL);
    CHECK(scratch_storage_save_window_state(paths, 100, 600, SCRATCH_WINDOW_DROPDOWN) == SCRATCH_STORAGE_ERR_INVALID);
}

static void test_storage_append_prepend_divider(const scratch_xdg_paths_t *paths) {
    assert(paths != NULL);
    assert(paths->data_home[0] == '/');

    CHECK(scratch_storage_save_buffer(paths, SCRATCH_FORMAT_MARKDOWN, "First line", 10U) == SCRATCH_STORAGE_OK);

    size_t new_len = 0U;
    CHECK(scratch_storage_append_buffer(paths, SCRATCH_FORMAT_MARKDOWN, "Entry A", 7U, false, true, &new_len)
          == SCRATCH_STORAGE_OK);
    CHECK(scratch_storage_append_buffer(paths, SCRATCH_FORMAT_MARKDOWN, "Entry B", 7U, false, true, &new_len)
          == SCRATCH_STORAGE_OK);

    char *buf = NULL;
    size_t len = 0U;
    CHECK(scratch_storage_load_buffer(paths, SCRATCH_FORMAT_MARKDOWN, &buf, &len) == SCRATCH_STORAGE_OK);
    CHECK(len == new_len);

    const time_t now = time(NULL);
    struct tm tm_now;
    CHECK(localtime_r(&now, &tm_now) != NULL);
    char expected_div[32];
    (void)snprintf(
        expected_div, sizeof(expected_div), "## %04d-%02d-%02d",
        tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday
    );

    /* Daily divider must appear exactly once (deduplicated on second append). */
    const char *first = strstr(buf, expected_div);
    CHECK(first != NULL);
    CHECK(strstr(first + strlen(expected_div), expected_div) == NULL);
    CHECK(strstr(buf, "Entry A") != NULL && strstr(buf, "Entry B") != NULL);
    free(buf);

    /* Prepend places text at index 0. */
    CHECK(scratch_storage_append_buffer(paths, SCRATCH_FORMAT_MARKDOWN, "TOP LINE", 8U, true, false, &new_len)
          == SCRATCH_STORAGE_OK);
    CHECK(scratch_storage_load_buffer(paths, SCRATCH_FORMAT_MARKDOWN, &buf, &len) == SCRATCH_STORAGE_OK);
    CHECK(strncmp(buf, "TOP LINE\n", 9U) == 0);
    free(buf);
}

static void test_storage_archives_and_pruning(const scratch_xdg_paths_t *paths) {
    assert(paths != NULL);
    _Static_assert(SCRATCH_MAX_ARCHIVES == 64U, "max archives 64");

    char last_name[SCRATCH_MAX_ARCHIVE_NAME];
    memset(last_name, 0, sizeof(last_name));

    for (size_t i = 0U; i < 68U; ++i) {
        char payload[64];
        const int n = snprintf(payload, sizeof(payload), "snapshot body #%zu\n", i);
        CHECK(n > 0);
        CHECK(scratch_storage_archive_snapshot(
            paths, "manual-test", payload, (size_t)n, last_name, sizeof(last_name)
        ) == SCRATCH_STORAGE_OK);
    }

    scratch_archive_entry_t entries[80];
    size_t count = 0U;
    CHECK(scratch_storage_list_archives(paths, entries, 80U, &count) == SCRATCH_STORAGE_OK);
    CHECK(count == SCRATCH_MAX_ARCHIVES);
    CHECK(strcmp(entries[0].filename, last_name) == 0);

    char *snap = NULL;
    size_t snap_len = 0U;
    CHECK(scratch_storage_read_archive(paths, last_name, &snap, &snap_len) == SCRATCH_STORAGE_OK);
    CHECK(strcmp(snap, "snapshot body #67\n") == 0);
    free(snap);

    /* Path traversal and invalid names must be rejected. */
    CHECK(scratch_storage_read_archive(paths, "../scratch.md", &snap, &snap_len) == SCRATCH_STORAGE_ERR_INVALID);
    CHECK(scratch_storage_read_archive(paths, ".hidden.md", &snap, &snap_len) == SCRATCH_STORAGE_ERR_INVALID);
    CHECK(scratch_storage_read_archive(paths, "sub/file.md", &snap, &snap_len) == SCRATCH_STORAGE_ERR_INVALID);
}

static void ipc_test_handler(
    scratch_ipc_op_t op,
    uint8_t flags,
    const uint8_t *payload,
    size_t payload_len,
    scratch_ipc_response_t *resp,
    void *user_data
) {
    ipc_test_ctx_t *ctx = (ipc_test_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(resp != NULL);
    (void)flags;

    if (op == IPC_OP_TOGGLE) {
        ctx->toggle_count++;
        resp->payload = (uint8_t *)malloc(3U);
        if (resp->payload != NULL) {
            memcpy(resp->payload, "ok", 3U);
            resp->payload_len = 2U;
        }
    } else if (op == IPC_OP_STATUS) {
        char msg[64];
        const int n = snprintf(msg, sizeof(msg), "toggles=%u", ctx->toggle_count);
        if (n > 0) {
            resp->payload = (uint8_t *)malloc((size_t)n);
            if (resp->payload != NULL) {
                memcpy(resp->payload, msg, (size_t)n);
                resp->payload_len = (size_t)n;
            }
        }
    } else if (op == IPC_OP_APPEND && payload_len < sizeof(ctx->buffer) - ctx->buffer_len) {
        memcpy(ctx->buffer + ctx->buffer_len, payload, payload_len);
        ctx->buffer_len += payload_len;
    } else if (op == IPC_OP_PREPEND && payload_len < sizeof(ctx->buffer) - ctx->buffer_len) {
        memmove(ctx->buffer + payload_len, ctx->buffer, ctx->buffer_len);
        memcpy(ctx->buffer, payload, payload_len);
        ctx->buffer_len += payload_len;
    } else if (op == IPC_OP_GET_BUFFER && ctx->buffer_len > 0U) {
        resp->payload = (uint8_t *)malloc(ctx->buffer_len);
        if (resp->payload != NULL) {
            memcpy(resp->payload, ctx->buffer, ctx->buffer_len);
            resp->payload_len = ctx->buffer_len;
        }
    } else if (op == IPC_OP_RELOAD_PEERS) {
        resp->payload = (uint8_t *)malloc(9U);
        if (resp->payload != NULL) {
            memcpy(resp->payload, "reloaded", 9U);
            resp->payload_len = 8U;
        }
    }
}

static void *ipc_server_thread_main(void *arg) {
    ipc_test_ctx_t *ctx = (ipc_test_ctx_t *)arg;
    assert(ctx != NULL);
    assert(ctx->server != NULL);

    for (size_t i = 0U; i < 4000U && atomic_load(&ctx->running); ++i) {
        (void)scratch_ipc_server_poll_once(ctx->server, 5);
    }
    return NULL;
}

static void send_raw_oversize_control_frame(const char *sock_path) {
    assert(sock_path != NULL);
    _Static_assert(SCRATCH_IPC_HEADER_BYTES == 12U, "ipc header 12 bytes");

    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(fd >= 0);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const size_t plen = strnlen(sock_path, sizeof(addr.sun_path));
    CHECK(plen > 0U && plen < sizeof(addr.sun_path));
    memcpy(addr.sun_path, sock_path, plen + 1U);
    CHECK(connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0);

    /* Magic SBI1, op=IPC_OP_TOGGLE (control cap 4096), payload_len=5000 (oversize). */
    const uint8_t hdr[12] = {
        0x53U, 0x42U, 0x49U, 0x31U,
        (uint8_t)IPC_OP_TOGGLE, 0x00U, 0x00U, 0x00U,
        0x00U, 0x00U, 0x13U, 0x88U
    };
    CHECK(send(fd, hdr, sizeof(hdr), MSG_NOSIGNAL) == 12);

    uint8_t resp_hdr[12];
    const ssize_t n = recv(fd, resp_hdr, sizeof(resp_hdr), MSG_WAITALL);
    CHECK(n == 12);
    CHECK(resp_hdr[5] == SCRATCH_IPC_FLAG_ERR);
    (void)close(fd);
}

static void test_ipc_stale_socket_recovery(const char *sock_path, ipc_test_ctx_t *ctx) {
    assert(sock_path != NULL && ctx != NULL);
    const int stale_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(stale_fd >= 0);
    struct sockaddr_un saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sun_family = AF_UNIX;
    const size_t splen = strnlen(sock_path, sizeof(saddr.sun_path));
    CHECK(splen > 0U && splen < sizeof(saddr.sun_path));
    memcpy(saddr.sun_path, sock_path, splen + 1U);
    CHECK(bind(stale_fd, (const struct sockaddr *)&saddr, (socklen_t)sizeof(saddr)) == 0);
    (void)close(stale_fd);

    scratch_ipc_server_t *recovered = NULL;
    CHECK(scratch_ipc_server_start(sock_path, ipc_test_handler, ctx, &recovered) == SCRATCH_IPC_OK);
    CHECK(recovered != NULL);
    scratch_ipc_server_stop(recovered);
}

static void test_ipc_roundtrip_peercred_and_limits(const scratch_xdg_paths_t *paths) {
    assert(paths != NULL);
    assert(paths->control_sock[0] == '/');

    int sv[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    CHECK(scratch_ipc_verify_peer_uid(sv[0], geteuid()) == SCRATCH_IPC_OK);
    CHECK(scratch_ipc_verify_peer_uid(sv[0], geteuid() + 1U) == SCRATCH_IPC_ERR_AUTH);
    (void)close(sv[0]);
    (void)close(sv[1]);

    ipc_test_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    atomic_store(&ctx.running, true);
    CHECK(scratch_ipc_server_start(paths->control_sock, ipc_test_handler, &ctx, &ctx.server) == SCRATCH_IPC_OK);

    struct stat st;
    CHECK(stat(paths->control_sock, &st) == 0 && (st.st_mode & 0777U) == 0600U);

    pthread_t thr;
    CHECK(pthread_create(&thr, NULL, ipc_server_thread_main, &ctx) == 0);

    scratch_ipc_response_t resp;
    CHECK(scratch_ipc_send(paths->control_sock, IPC_OP_TOGGLE, 0U, NULL, 0U, &resp) == SCRATCH_IPC_OK);
    CHECK(resp.flags == SCRATCH_IPC_FLAG_OK && resp.payload_len == 2U && strcmp((const char *)resp.payload, "ok") == 0);
    scratch_ipc_response_free(&resp);

    CHECK(scratch_ipc_send(paths->control_sock, IPC_OP_STATUS, 0U, NULL, 0U, &resp) == SCRATCH_IPC_OK);
    CHECK(resp.payload != NULL && strcmp((const char *)resp.payload, "toggles=1") == 0);
    scratch_ipc_response_free(&resp);

    CHECK(scratch_ipc_send(paths->control_sock, IPC_OP_APPEND, 0U, (const uint8_t *)"world", 5U, &resp) == SCRATCH_IPC_OK);
    scratch_ipc_response_free(&resp);
    CHECK(scratch_ipc_send(paths->control_sock, IPC_OP_PREPEND, 0U, (const uint8_t *)"hello ", 6U, &resp) == SCRATCH_IPC_OK);
    scratch_ipc_response_free(&resp);
    CHECK(scratch_ipc_send(paths->control_sock, IPC_OP_GET_BUFFER, 0U, NULL, 0U, &resp) == SCRATCH_IPC_OK);
    CHECK(resp.payload_len == 11U && strcmp((const char *)resp.payload, "hello world") == 0);
    scratch_ipc_response_free(&resp);

    scratch_ipc_server_t *dup_srv = NULL;
    CHECK(scratch_ipc_server_start(paths->control_sock, ipc_test_handler, &ctx, &dup_srv) == SCRATCH_IPC_ERR_BUSY);
    CHECK(dup_srv == NULL);

    CHECK(scratch_ipc_send(paths->control_sock, SCRATCH_IPC_OP_RELOAD_PEERS, 0U, NULL, 0U, &resp) == SCRATCH_IPC_OK);
    CHECK(resp.flags == SCRATCH_IPC_FLAG_OK && resp.payload_len == 8U && strcmp((const char *)resp.payload, "reloaded") == 0);
    scratch_ipc_response_free(&resp);

    uint8_t big_ctrl[5000];
    memset(big_ctrl, 'x', sizeof(big_ctrl));
    CHECK(scratch_ipc_send(paths->control_sock, IPC_OP_TOGGLE, 0U, big_ctrl, sizeof(big_ctrl), &resp)
          == SCRATCH_IPC_ERR_TOO_LARGE);
    send_raw_oversize_control_frame(paths->control_sock);

    atomic_store(&ctx.running, false);
    CHECK(pthread_join(thr, NULL) == 0);
    CHECK(scratch_ipc_server_rejected_count(ctx.server) >= 1U);
    scratch_ipc_server_stop(ctx.server);
    test_ipc_stale_socket_recovery(paths->control_sock, &ctx);
}

static void test_ipc_perm_fail_closed_and_glib_reaper(const char *root, const scratch_xdg_paths_t *paths) {
    assert(root != NULL);
    assert(paths != NULL);

    /* Reject binding control.sock inside a group/world-accessible (0755) directory. */
    char bad_dir[SCRATCH_PATH_MAX];
    char bad_sock[SCRATCH_PATH_MAX];
    CHECK(snprintf(bad_dir, sizeof(bad_dir), "%s/bad_rt_0755", root) > 0);
    CHECK(mkdir(bad_dir, 0755U) == 0);
    CHECK(chmod(bad_dir, 0755U) == 0);
    CHECK(snprintf(bad_sock, sizeof(bad_sock), "%s/control.sock", bad_dir) > 0);

    scratch_ipc_server_t *bad_srv = NULL;
    CHECK(scratch_ipc_server_start(bad_sock, ipc_test_handler, NULL, &bad_srv) == SCRATCH_IPC_ERR_AUTH);
    CHECK(bad_srv == NULL);
    (void)rmdir(bad_dir);

    /* Verify GLib 1-second reaper timer closes a stalled half-frame client past deadline_ms. */
    GMainContext *gctx = g_main_context_new();
    CHECK(gctx != NULL);
    ipc_test_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    CHECK(scratch_ipc_server_start(paths->control_sock, ipc_test_handler, &ctx, &ctx.server) == SCRATCH_IPC_OK);
    CHECK(scratch_ipc_server_attach_glib(ctx.server, gctx) == SCRATCH_IPC_OK);

    const int cfd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(cfd >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    const size_t plen = strnlen(paths->control_sock, sizeof(addr.sun_path));
    CHECK(plen > 0U && plen < sizeof(addr.sun_path));
    memcpy(addr.sun_path, paths->control_sock, plen + 1U);
    CHECK(connect(cfd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) == 0);

    /* Send only 4 bytes of the 12-byte header and stall. */
    const uint8_t partial[4] = { 0x53U, 0x42U, 0x49U, 0x31U };
    CHECK(send(cfd, partial, sizeof(partial), MSG_NOSIGNAL) == 4);

    bool reaped = false;
    const struct timespec tick = { 0, 50000000L }; /* 50ms */
    for (size_t step = 0U; step < 90U && !reaped; ++step) {
        for (size_t inner = 0U; inner < 16U && g_main_context_iteration(gctx, FALSE); ++inner) {
            /* drain pending GLib events */
        }
        struct pollfd pfd = { cfd, POLLIN, 0 };
        if (poll(&pfd, 1U, 0) > 0) {
            uint8_t sink = 0U;
            if (recv(cfd, &sink, 1U, 0) == 0) {
                reaped = true;
            }
        } else {
            (void)nanosleep(&tick, NULL);
        }
    }
    CHECK(reaped);
    (void)close(cfd);
    scratch_ipc_server_stop(ctx.server);
    g_main_context_unref(gctx);
}

static void test_occur_utf8_truncation(void) {
    _Static_assert(SCRATCH_OCCUR_PREVIEW_MAX == 256U, "preview max 256");
    char utf8_line[320];
    memset(utf8_line, 'a', 253U);
    utf8_line[0] = 'K';
    utf8_line[1] = 'E';
    utf8_line[2] = 'Y';
    utf8_line[253] = (char)0xF0U;
    utf8_line[254] = (char)0x9FU;
    utf8_line[255] = (char)0x9AU;
    utf8_line[256] = (char)0x80U;
    utf8_line[257] = 'z';
    utf8_line[258] = '\n';
    utf8_line[259] = '\0';

    scratch_occur_match_t matches[2];
    size_t match_count = 0U;
    CHECK(scratch_core_occur_filter(utf8_line, 259U, "key", matches, 1U, &match_count) == SCRATCH_CORE_OK);
    CHECK(match_count == 1U);
    CHECK(strlen(matches[0].preview) == 253U);
    CHECK(g_utf8_validate(matches[0].preview, -1, NULL));
}

static void test_core_bridge_analysis_and_helpers(void) {
    static const char md_doc[] =
        "# Sprint Plan\n"
        "- [x] Ship storage\n"
        "- [ ] Ship UI\n"
        "rate = 21\n"
        "rate * 2 =\n";

    scratch_analysis_t md;
    CHECK(scratch_core_analyze(md_doc, strlen(md_doc), SCRATCHBUF_OPT_MARKDOWN | SCRATCHBUF_OPT_MATH, &md)
          == SCRATCH_CORE_OK);
    assert(md.stats.lines >= 5U);
    assert(md.heading_count >= 1U);
    CHECK(md.ghost_count == 1U && strcmp(md.ghosts[0].result, "42") == 0);
    CHECK(md.headings[0].kind == SCRATCH_HEADING_MARKDOWN);
    CHECK(md.headings[0].done_boxes == 1U && md.headings[0].total_boxes == 2U);
    CHECK(md.checkbox_count == 2U && md.checkboxes[0].checked && !md.checkboxes[1].checked);
    scratch_analysis_free(&md);

    static const char org_doc[] = "* Parent\n** Child\nBody details\n";
    scratch_analysis_t org;
    CHECK(scratch_core_analyze(org_doc, strlen(org_doc), SCRATCHBUF_OPT_ORG, &org) == SCRATCH_CORE_OK);
    CHECK(org.heading_count == 2U && org.headings[0].kind == SCRATCH_HEADING_ORG);
    CHECK(org.headings[0].direct_children_count == 1U && org.headings[0].direct_children_lines[0] == 1U);
    scratch_analysis_free(&org);

    char math_out[64];
    bool approx = false;
    CHECK(scratch_core_eval_math_line("2 + 2 * 10", math_out, sizeof(math_out), &approx) == SCRATCH_CORE_OK);
    CHECK(strcmp(math_out, "22") == 0 && !approx);
    CHECK(scratch_core_eval_math_line("100 / 4 =", math_out, sizeof(math_out), NULL) == SCRATCH_CORE_OK);
    CHECK(strcmp(math_out, "25") == 0);

    scratch_occur_match_t matches[8];
    size_t match_count = 0U;
    CHECK(scratch_core_occur_filter(md_doc, strlen(md_doc), "ship", matches, 8U, &match_count) == SCRATCH_CORE_OK);
    CHECK(match_count == 2U && matches[0].line_number == 2U && matches[1].line_number == 3U);
    test_occur_utf8_truncation();

    uint8_t bad_wire[68];
    memset(bad_wire, 0xFF, sizeof(bad_wire));
    scratch_analysis_t bad;
    CHECK(scratch_core_decode_wire(bad_wire, 12U, &bad) == SCRATCH_CORE_ERR_WIRE_BOUNDS);
    CHECK(scratch_core_decode_wire(bad_wire, sizeof(bad_wire), &bad) == SCRATCH_CORE_ERR_WIRE_FORMAT);
}

static void test_desktop_helpers_headless(void) {
    uint8_t emblem[SCRATCH_TRAY_ICON_BYTES];
    CHECK(scratch_tray_generate_emblem_argb32(emblem, sizeof(emblem)));
    assert(emblem[0] == 0U);
    assert(emblem[((size_t)7U * (size_t)SCRATCH_TRAY_ICON_DIM + (size_t)7U) * (size_t)4U] == 0xFFU);
    CHECK(!scratch_tray_generate_emblem_argb32(emblem, 16U));

    uint32_t mods = 0U;
    char key[32];
    CHECK(scratch_hotkey_parse_accelerator("<Super><Shift>s", &mods, key, sizeof(key)));
    CHECK(mods == (SCRATCH_MOD_SUPER | SCRATCH_MOD_SHIFT) && strcmp(key, "s") == 0);

    char trigger[64];
    CHECK(scratch_hotkey_format_portal_trigger("<Super><Shift>s", trigger, sizeof(trigger)));
    CHECK(strcmp(trigger, "LOGO+SHIFT+s") == 0);
    CHECK(scratch_hotkey_format_portal_trigger("<Control><Alt>space", trigger, sizeof(trigger)));
    CHECK(strcmp(trigger, "CTRL+ALT+space") == 0);
    CHECK(!scratch_hotkey_parse_accelerator("<Bogus>x", &mods, key, sizeof(key)));

    scratch_window_platform_t plat;
    scratch_window_platform_init(&plat);
    CHECK(strcmp(scratch_window_placement_name(SCRATCH_PLACEMENT_LAYER_SHELL), "layer-shell") == 0);
    CHECK(strcmp(scratch_window_placement_name(SCRATCH_PLACEMENT_FLOATING_FALLBACK), "floating-fallback") == 0);
    scratch_window_platform_cleanup(&plat);
}

typedef struct {
    const scratch_xdg_paths_t *paths;
    size_t tid;
} archive_race_arg_t;

static void *archive_race_worker(void *arg) {
    assert(arg != NULL);
    const archive_race_arg_t *ra = (const archive_race_arg_t *)arg;
    assert(ra->paths != NULL);
    for (size_t i = 0U; i < 4U; ++i) {
        char body[64];
        const int n = snprintf(body, sizeof(body), "worker-%zu-snap-%zu\n", ra->tid, i);
        CHECK(n > 0);
        CHECK(scratch_storage_archive_snapshot(
            ra->paths, "race", body, (size_t)n, NULL, 0U
        ) == SCRATCH_STORAGE_OK);
    }
    return NULL;
}

static void test_storage_concurrent_archives(const char *root) {
    assert(root != NULL);
    _Static_assert(SCRATCH_MAX_ARCHIVES == 64U, "max archives 64");

    char sub[SCRATCH_PATH_MAX];
    CHECK(snprintf(sub, sizeof(sub), "%s/race_home", root) > 0);
    CHECK(mkdir(sub, 0700U) == 0);
    scratch_xdg_paths_t rpaths;
    make_test_paths(sub, &rpaths);

    pthread_t th[4];
    archive_race_arg_t args[4];
    for (size_t i = 0U; i < 4U; ++i) {
        args[i].paths = &rpaths;
        args[i].tid = i;
        CHECK(pthread_create(&th[i], NULL, archive_race_worker, &args[i]) == 0);
    }
    for (size_t i = 0U; i < 4U; ++i) {
        CHECK(pthread_join(th[i], NULL) == 0);
    }

    scratch_archive_entry_t entries[32];
    size_t count = 0U;
    CHECK(scratch_storage_list_archives(&rpaths, entries, 32U, &count) == SCRATCH_STORAGE_OK);
    CHECK(count == 16U);
}

int main(void) {
    char tmpl[] = "/tmp/scratchbuf-stage2b-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL);
    assert(root[0] == '/');
    _Static_assert(SCRATCH_PATH_MAX == 4096U, "path max 4096");

    scratch_xdg_paths_t paths;
    make_test_paths(root, &paths);

    test_storage_buffer_and_window_state(&paths);
    test_storage_append_prepend_divider(&paths);
    test_storage_archives_and_pruning(&paths);
    test_storage_concurrent_archives(root);
    test_ipc_roundtrip_peercred_and_limits(&paths);
    test_ipc_perm_fail_closed_and_glib_reaper(root, &paths);
    test_core_bridge_analysis_and_helpers();
    test_desktop_helpers_headless();

    (void)printf("All scratchbuf-linux Stage 2b storage, IPC, SBW1 core bridge, and desktop helper tests passed.\n");
    return 0;
}
