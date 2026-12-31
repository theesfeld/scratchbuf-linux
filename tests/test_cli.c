/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file test_cli.c
 * @brief Deterministic offline unit test suite for cli.c covering argument parsing,
 *        color/NO_COLOR policy, --init-config, buffer append/prepend/cat, --math,
 *        --occur, peers, and status --json inside an isolated XDG environment.
 */

#include "cli.h"
#include "config.h"
#include "ipc.h"
#include "peer_store.h"
#include "storage.h"
#include "themes.h"
#include "xdg.h"

#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

#define TEST_CAPTURE_MAX 16384U

static void clear_test_env(void) {
    static const char *const vars[] = {
        "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_HOME",
        "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
        "NO_COLOR", "TERM",
        "SCRATCHBUF_THEME_PRESET", "SCRATCHBUF_WINDOW_MODE",
        "SCRATCHBUF_EDITOR_FORMAT_MODE", "SCRATCHBUF_SYNC_ENABLED"
    };
    const size_t count = sizeof(vars) / sizeof(vars[0]);
    assert(count > 5U);
    assert(vars[0] != NULL);
    for (size_t i = 0U; i < count; ++i) {
        (void)unsetenv(vars[i]);
    }
}

static int run_execute_capture_stdout(
    const char *root,
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    char *out_buf,
    size_t out_cap,
    size_t *out_len
) {
    assert(root != NULL);
    assert(opts != NULL);
    assert(out_buf != NULL && out_cap > 0U);

    char cap_path[SCRATCH_PATH_MAX];
    const int n = snprintf(cap_path, sizeof(cap_path), "%s/stdout_capture.txt", root);
    CHECK(n > 0 && (size_t)n < sizeof(cap_path));

    const int cap_fd = open(cap_path, O_RDWR | O_CREAT | O_TRUNC, 0600U);
    CHECK(cap_fd >= 0);

    (void)fflush(stdout);
    const int saved_stdout = dup(STDOUT_FILENO);
    CHECK(saved_stdout >= 0);
    CHECK(dup2(cap_fd, STDOUT_FILENO) >= 0);
    (void)close(cap_fd);

    const int rc = scratch_cli_execute(opts, paths, cfg);

    (void)fflush(stdout);
    CHECK(dup2(saved_stdout, STDOUT_FILENO) >= 0);
    (void)close(saved_stdout);

    FILE *fp = fopen(cap_path, "rb");
    CHECK(fp != NULL);
    const size_t got = fread(out_buf, 1U, out_cap - 1U, fp);
    out_buf[got] = '\0';
    CHECK(fclose(fp) == 0);
    (void)unlink(cap_path);
    if (out_len != NULL) {
        *out_len = got;
    }
    return rc;
}

static void test_cli_parse_flags(void) {
    scratch_cli_opts_t opts;
    char err[256];
    err[0] = '\0';
    assert(err[0] == '\0');

    char *argv_help[] = { "scratch", "-h" };
    CHECK(scratch_cli_parse(2, argv_help, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_HELP);

    char *argv_ver[] = { "scratch", "--version" };
    CHECK(scratch_cli_parse(2, argv_ver, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_VERSION);

    char *argv_init[] = { "scratch", "--init-config", "--force", "-c", "/tmp/c.ini" };
    CHECK(scratch_cli_parse(5, argv_init, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_INIT_CONFIG);
    CHECK(opts.force);
    CHECK(strcmp(opts.config_path, "/tmp/c.ini") == 0);

    char *argv_append[] = { "scratch", "-a", "hello note", "--daily-divider" };
    CHECK(scratch_cli_parse(4, argv_append, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_APPEND);
    CHECK(strcmp(opts.arg_text, "hello note") == 0);
    CHECK(opts.daily_divider);

    char *argv_prepend[] = { "scratch", "--prepend=top line", "--color=never", "--no-anim" };
    CHECK(scratch_cli_parse(4, argv_prepend, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_PREPEND);
    CHECK(strcmp(opts.arg_text, "top line") == 0);
    CHECK(opts.color_mode == SCRATCH_COLOR_NEVER);
    CHECK(opts.no_anim);

    char *argv_math[] = { "scratch", "--math", "2 + 2" };
    CHECK(scratch_cli_parse(3, argv_math, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_MATH);
    CHECK(strcmp(opts.arg_text, "2 + 2") == 0);

    char *argv_occur[] = { "scratch", "--occur=TODO" };
    CHECK(scratch_cli_parse(2, argv_occur, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_OCCUR);
    CHECK(strcmp(opts.arg_text, "TODO") == 0);

    char *argv_daemon[] = { "scratch", "--daemon" };
    CHECK(scratch_cli_parse(2, argv_daemon, &opts, err, sizeof(err)));
    CHECK(opts.daemon);
    CHECK(opts.cmd == SCRATCH_CMD_GUI);
    assert(opts.daemon);
}

static void test_cli_parse_pair_pin(void) {
    scratch_cli_opts_t opts;
    char err[256];
    err[0] = '\0';
    assert(err[0] == '\0');

    char *argv_pin_host[] = { "scratch", "pair", "--pin" };
    CHECK(scratch_cli_parse(3, argv_pin_host, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_PAIR);
    CHECK(opts.peer_id != NULL && opts.peer_id[0] == '\0');
    CHECK(opts.peer_endpoint == NULL);

    char *argv_pin_conn[] = {
        "scratch", "pair", "--connect", "192.168.1.5:41820", "--pin", "482917"
    };
    CHECK(scratch_cli_parse(6, argv_pin_conn, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_PAIR);
    CHECK(opts.peer_endpoint != NULL && strcmp(opts.peer_endpoint, "192.168.1.5:41820") == 0);
    CHECK(opts.peer_id != NULL && strcmp(opts.peer_id, "482917") == 0);

    char *argv_pin_eq[] = {
        "scratch", "pair", "--connect=100.64.0.2:41820", "--pin=482 917"
    };
    CHECK(scratch_cli_parse(4, argv_pin_eq, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_PAIR);
    CHECK(opts.peer_endpoint != NULL && strcmp(opts.peer_endpoint, "100.64.0.2:41820") == 0);
    CHECK(opts.peer_id != NULL && strcmp(opts.peer_id, "482 917") == 0);
    assert(opts.cmd == SCRATCH_CMD_PAIR);
}

static void test_cli_parse_subcommands(void) {
    scratch_cli_opts_t opts;
    char err[256];
    err[0] = '\0';
    assert(err[0] == '\0');

    char *argv_cat[] = { "scratch", "cat" };
    CHECK(scratch_cli_parse(2, argv_cat, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_PRINT);

    char *argv_pair[] = { "scratch", "pair", "--ascii", "scratchsync://pair/v1?x=1" };
    CHECK(scratch_cli_parse(4, argv_pair, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_PAIR);
    CHECK(opts.ascii_qr);
    CHECK(strcmp(opts.arg_text, "scratchsync://pair/v1?x=1") == 0);

    char *argv_peers_rm[] = { "scratch", "peers", "--remove", "abcd1234" };
    CHECK(scratch_cli_parse(4, argv_peers_rm, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_PEERS);
    CHECK(opts.peer_remove);
    CHECK(strcmp(opts.peer_id, "abcd1234") == 0);

    char *argv_peers_ep[] = { "scratch", "peers", "--add-endpoint", "abcd1234", "100.64.0.2:41820" };
    CHECK(scratch_cli_parse(5, argv_peers_ep, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_PEERS);
    CHECK(!opts.peer_remove);
    CHECK(strcmp(opts.peer_id, "abcd1234") == 0);
    CHECK(strcmp(opts.peer_endpoint, "100.64.0.2:41820") == 0);

    char *argv_status[] = { "scratch", "status", "--json" };
    CHECK(scratch_cli_parse(3, argv_status, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_STATUS);
    CHECK(opts.json_output);

    char *argv_emacs[] = { "scratch", "emacs-inject" };
    CHECK(scratch_cli_parse(2, argv_emacs, &opts, err, sizeof(err)));
    CHECK(opts.cmd == SCRATCH_CMD_EMACS_INJECT);
    assert(opts.cmd == SCRATCH_CMD_EMACS_INJECT);
}

static void test_cli_parse_error_cases(void) {
    scratch_cli_opts_t opts;
    char err[256];
    err[0] = '\0';
    assert(err[0] == '\0');

    char *argv_unknown[] = { "scratch", "--does-not-exist" };
    CHECK(!scratch_cli_parse(2, argv_unknown, &opts, err, sizeof(err)));
    CHECK(err[0] != '\0');

    char *argv_bad_color[] = { "scratch", "--color=rainbow" };
    CHECK(!scratch_cli_parse(2, argv_bad_color, &opts, err, sizeof(err)));

    char *argv_missing_cfg[] = { "scratch", "-c" };
    CHECK(!scratch_cli_parse(2, argv_missing_cfg, &opts, err, sizeof(err)));

    char *argv_conflict[] = { "scratch", "cat", "--math", "1+1" };
    CHECK(!scratch_cli_parse(4, argv_conflict, &opts, err, sizeof(err)));

    char *argv_orphan_rm[] = { "scratch", "--remove", "abcd" };
    CHECK(!scratch_cli_parse(3, argv_orphan_rm, &opts, err, sizeof(err)));

    char *argv_conn_no_pin[] = { "scratch", "pair", "--connect", "192.168.1.5:41820" };
    CHECK(!scratch_cli_parse(4, argv_conn_no_pin, &opts, err, sizeof(err)));

    char *argv_conn_empty_pin[] = { "scratch", "pair", "--connect", "192.168.1.5:41820", "--pin" };
    CHECK(!scratch_cli_parse(5, argv_conn_empty_pin, &opts, err, sizeof(err)));

    char *argv_bad_pin_len[] = { "scratch", "pair", "--connect", "192.168.1.5:41820", "--pin", "12345" };
    CHECK(!scratch_cli_parse(6, argv_bad_pin_len, &opts, err, sizeof(err)));

    char *argv_bad_pin_alpha[] = { "scratch", "pair", "--connect", "192.168.1.5:41820", "--pin", "12ab56" };
    CHECK(!scratch_cli_parse(6, argv_bad_pin_alpha, &opts, err, sizeof(err)));

    char *argv_pin_code_no_conn[] = { "scratch", "pair", "--pin", "482917" };
    CHECK(!scratch_cli_parse(4, argv_pin_code_no_conn, &opts, err, sizeof(err)));

    char *argv_pin_wrong_cmd[] = { "scratch", "status", "--pin" };
    CHECK(!scratch_cli_parse(3, argv_pin_wrong_cmd, &opts, err, sizeof(err)));

    char *argv_pin_and_uri[] = { "scratch", "pair", "--pin", "scratchsync://pair/v1?x=1" };
    CHECK(!scratch_cli_parse(4, argv_pin_and_uri, &opts, err, sizeof(err)));
    assert(err[0] != '\0');
}

static void test_cli_color_policy(void) {
    int pipe_fds[2] = { -1, -1 };
    CHECK(pipe(pipe_fds) == 0);
    assert(pipe_fds[0] >= 0);
    assert(pipe_fds[1] >= 0);

    CHECK(!scratch_cli_use_color(SCRATCH_COLOR_NEVER, pipe_fds[1]));
    CHECK(scratch_cli_use_color(SCRATCH_COLOR_ALWAYS, pipe_fds[1]));

    CHECK(setenv("NO_COLOR", "1", 1) == 0);
    CHECK(!scratch_cli_use_color(SCRATCH_COLOR_AUTO, pipe_fds[1]));
    CHECK(scratch_cli_use_color(SCRATCH_COLOR_ALWAYS, pipe_fds[1]));

    CHECK(setenv("NO_COLOR", "", 1) == 0);
    CHECK(setenv("TERM", "xterm-256color", 1) == 0);
    CHECK(!scratch_cli_use_color(SCRATCH_COLOR_AUTO, pipe_fds[1]));

    CHECK(setenv("TERM", "dumb", 1) == 0);
    CHECK(!scratch_cli_use_color(SCRATCH_COLOR_AUTO, pipe_fds[1]));

    (void)close(pipe_fds[0]);
    (void)close(pipe_fds[1]);
}

static void test_cli_execute_basic(const char *root, const scratch_xdg_paths_t *paths) {
    assert(root != NULL);
    assert(paths != NULL);

    char out[TEST_CAPTURE_MAX];
    size_t out_len = 0U;
    scratch_cli_opts_t opts;
    char err[256];

    char *av_help[] = { "scratch", "--help" };
    CHECK(scratch_cli_parse(2, av_help, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, NULL, NULL, out, sizeof(out), &out_len) == 0);
    CHECK(strstr(out, "USAGE:") != NULL);
    CHECK(strstr(out, "--init-config") != NULL);
    CHECK(strstr(out, "emacs-inject") != NULL);

    char *av_ver[] = { "scratch", "-V" };
    CHECK(scratch_cli_parse(2, av_ver, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, NULL, NULL, out, sizeof(out), &out_len) == 0);
    CHECK(strcmp(out, "scratch 1.2.0 (MITNC-1.0)\n") == 0);

    char *av_init[] = { "scratch", "--init-config" };
    CHECK(scratch_cli_parse(2, av_init, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, NULL, out, sizeof(out), &out_len) == 0);
    CHECK(run_execute_capture_stdout(root, &opts, paths, NULL, out, sizeof(out), &out_len) == 3);

    char *av_init_force[] = { "scratch", "--init-config", "--force" };
    CHECK(scratch_cli_parse(3, av_init_force, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, NULL, out, sizeof(out), &out_len) == 0);
}

static void test_cli_execute_buffer_and_sync(
    const char *root,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(root != NULL && paths != NULL && cfg != NULL);
    assert(root[0] == '/');

    char out[TEST_CAPTURE_MAX];
    size_t out_len = 0U;
    scratch_cli_opts_t opts;
    char err[256];

    char *av_app[] = { "scratch", "-a", "Second line alpha" };
    CHECK(scratch_cli_parse(3, av_app, &opts, err, sizeof(err)));
    CHECK(scratch_cli_execute(&opts, paths, cfg) == 0);

    char *av_pre[] = { "scratch", "--prepend", "First line BETA" };
    CHECK(scratch_cli_parse(3, av_pre, &opts, err, sizeof(err)));
    CHECK(scratch_cli_execute(&opts, paths, cfg) == 0);

    char *av_cat[] = { "scratch", "cat" };
    CHECK(scratch_cli_parse(2, av_cat, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 0);
    const char *pos_first = strstr(out, "First line BETA");
    const char *pos_second = strstr(out, "Second line alpha");
    CHECK(pos_first != NULL && pos_second != NULL && pos_first < pos_second);

    char *av_math_ok[] = { "scratch", "--math", "2 + 2" };
    CHECK(scratch_cli_parse(3, av_math_ok, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 0);
    CHECK(strstr(out, "4") != NULL);

    char *av_math_none[] = { "scratch", "--math", "just plain words" };
    CHECK(scratch_cli_parse(3, av_math_none, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 1);

    char *av_occ[] = { "scratch", "--occur", "alpha" };
    CHECK(scratch_cli_parse(3, av_occ, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 0);
    CHECK(strstr(out, "Second line alpha") != NULL);
    CHECK(strstr(out, ": ") != NULL);

    char *av_peers[] = { "scratch", "peers" };
    CHECK(scratch_cli_parse(2, av_peers, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 0);
    CHECK(strstr(out, "Local Peer ID:") != NULL);

    char *av_peers_json[] = { "scratch", "peers", "--json" };
    CHECK(scratch_cli_parse(3, av_peers_json, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 0);
    CHECK(strstr(out, "\"peer_count\":0") != NULL);
    CHECK(strstr(out, "\"peers\":[]") != NULL);

    char *av_status_json[] = { "scratch", "status", "--json" };
    CHECK(scratch_cli_parse(3, av_status_json, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 0);
    CHECK(strstr(out, "\"version\":\"1.2.0\"") != NULL);
    CHECK(strstr(out, "\"daemon_running\":false") != NULL);
    CHECK(strstr(out, "\"peer_count\":0") != NULL);
    CHECK(strstr(out, "\"format_mode\":\"markdown\"") != NULL);
    CHECK(strstr(out, "\"emacs_inject_scratch\":false") != NULL);
}

typedef struct {
    scratch_ipc_server_t *srv;
    scratch_ipc_op_t last_op;
    size_t handled;
    bool stop;
} test_ipc_poll_ctx_t;

static void test_ipc_capture_handler(
    scratch_ipc_op_t op,
    uint8_t flags,
    const uint8_t *payload,
    size_t payload_len,
    scratch_ipc_response_t *resp,
    void *user_data
) {
    (void)flags;
    (void)payload;
    (void)payload_len;
    test_ipc_poll_ctx_t *ctx = (test_ipc_poll_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(resp != NULL);

    ctx->last_op = op;
    ctx->handled++;
    resp->op = op;
    resp->flags = SCRATCH_IPC_FLAG_OK;
}

static void *test_ipc_poll_thread(void *arg) {
    test_ipc_poll_ctx_t *ctx = (test_ipc_poll_ctx_t *)arg;
    assert(ctx != NULL);
    assert(ctx->srv != NULL);

    for (size_t i = 0U; i < 100U && !ctx->stop; ++i) {
        (void)scratch_ipc_server_poll_once(ctx->srv, 20);
    }
    return NULL;
}

static void test_cli_peers_reload_ipc_and_theme_css(
    const char *root,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(root != NULL && paths != NULL && cfg != NULL);
    assert(paths->control_sock[0] != '\0');

    scratch_palette_t pal;
    scratch_theme_resolve(SCRATCH_THEME_TOKYO_NIGHT, false, true, false, &pal);
    char css[SCRATCH_THEME_CSS_MAX];
    CHECK(scratch_theme_build_css(&pal, "Intel One Mono", 14, true, css, sizeof(css)) > 0);
    CHECK(scratch_theme_build_css(&pal, "Bad\\Font", 14, true, css, sizeof(css)) < 0);
    CHECK(scratch_theme_build_css(&pal, "Bad;Font", 14, true, css, sizeof(css)) < 0);

    scratch_peer_store_t *store = (scratch_peer_store_t *)calloc(1U, sizeof(*store));
    CHECK(store != NULL);
    CHECK(scratch_peer_store_load(paths, store) == SCRATCH_PEER_OK);
    scratch_peer_record_t peer;
    memset(&peer, 0, sizeof(peer));
    (void)snprintf(peer.peer_id, sizeof(peer.peer_id), "%s", "0123456789abcdef0123456789abcdef");
    (void)snprintf(peer.name, sizeof(peer.name), "%s", "TestPeer");
    peer.pub_key[0] = 0x11U;
    peer.session_psk[0] = 0x22U;
    CHECK(scratch_peer_store_upsert_peer(store, &peer) == SCRATCH_PEER_OK);
    scratch_peer_store_zeroize(store);
    free(store);

    test_ipc_poll_ctx_t ipc_ctx;
    memset(&ipc_ctx, 0, sizeof(ipc_ctx));
    CHECK(scratch_ipc_server_start(paths->control_sock, test_ipc_capture_handler, &ipc_ctx, &ipc_ctx.srv)
          == SCRATCH_IPC_OK);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, test_ipc_poll_thread, &ipc_ctx) == 0);

    char out[TEST_CAPTURE_MAX];
    size_t out_len = 0U;
    scratch_cli_opts_t opts;
    char err[256];

    char *av_ep[] = { "scratch", "peers", "--add-endpoint", "0123456789abcdef0123456789abcdef", "100.64.0.9:41820" };
    CHECK(scratch_cli_parse(5, av_ep, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 0);
    CHECK(ipc_ctx.handled == 1U);
    CHECK(ipc_ctx.last_op == SCRATCH_IPC_OP_RELOAD_PEERS);

    char *av_rm[] = { "scratch", "peers", "--remove", "0123456789abcdef0123456789abcdef" };
    CHECK(scratch_cli_parse(4, av_rm, &opts, err, sizeof(err)));
    CHECK(run_execute_capture_stdout(root, &opts, paths, cfg, out, sizeof(out), &out_len) == 0);
    CHECK(ipc_ctx.handled == 2U);
    CHECK(ipc_ctx.last_op == SCRATCH_IPC_OP_RELOAD_PEERS);

    ipc_ctx.stop = true;
    CHECK(pthread_join(th, NULL) == 0);
    scratch_ipc_server_stop(ipc_ctx.srv);
}

int main(void) {
    char tmpl[] = "/tmp/scratchbuf-test-cli-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL);
    assert(root[0] == '/');
    assert(strlen(root) < SCRATCH_PATH_MAX);

    char rt_dir[SCRATCH_PATH_MAX];
    const int n = snprintf(rt_dir, sizeof(rt_dir), "%s/rt", root);
    CHECK(n > 0 && (size_t)n < sizeof(rt_dir));
    CHECK(mkdir(rt_dir, 0700U) == 0);

    clear_test_env();
    CHECK(setenv("HOME", root, 1) == 0);
    CHECK(setenv("XDG_RUNTIME_DIR", rt_dir, 1) == 0);
    CHECK(setenv("NO_COLOR", "1", 1) == 0);

    scratch_xdg_paths_t paths;
    CHECK(scratch_xdg_resolve(&paths) == SCRATCH_XDG_OK);
    CHECK(scratch_xdg_ensure_dirs(&paths) == SCRATCH_XDG_OK);

    scratch_config_t cfg;
    scratch_config_init_defaults(&cfg);

    test_cli_parse_flags();
    test_cli_parse_pair_pin();
    test_cli_parse_subcommands();
    test_cli_parse_error_cases();
    test_cli_color_policy();
    test_cli_execute_basic(root, &paths);
    test_cli_execute_buffer_and_sync(root, &paths, &cfg);
    test_cli_peers_reload_ipc_and_theme_css(root, &paths, &cfg);

    (void)fputs("PASS: test_cli\n", stdout);
    return 0;
}
