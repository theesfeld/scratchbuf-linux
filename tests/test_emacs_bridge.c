/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file test_emacs_bridge.c
 * @brief Unit and real live Emacs daemon end-to-end tests for emacs_bridge.c.
 */

#include "config.h"
#include "emacs_bridge.h"
#include "xdg.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

#define TEST_MAX_READ_BYTES 8192U
#define TEST_MAX_WAIT_STEPS 200U

static void test_build_elisp_escaping_and_rejections(void) {
    char out[SCRATCH_EMACS_ELISP_MAX];
    out[0] = '\0';
    assert(sizeof(out) == SCRATCH_EMACS_ELISP_MAX);
    assert(out[0] == '\0');

    CHECK(scratch_emacs_build_elisp("/tmp/scratch.md", out, sizeof(out)));
    CHECK(strstr(out, "(let ((f \"/tmp/scratch.md\"))") == out);
    CHECK(strstr(out, "(insert-file-contents f)") != NULL);
    CHECK(strstr(out, "(set-buffer-modified-p nil)") != NULL);

    CHECK(scratch_emacs_build_elisp("/tmp/a\"b\\c/scratch.md", out, sizeof(out)));
    CHECK(strstr(out, "(let ((f \"/tmp/a\\\"b\\\\c/scratch.md\"))") == out);

    /* Reject relative paths, empty paths, control chars, and tiny buffers. */
    CHECK(!scratch_emacs_build_elisp(NULL, out, sizeof(out)));
    CHECK(!scratch_emacs_build_elisp("", out, sizeof(out)));
    CHECK(!scratch_emacs_build_elisp("scratch.md", out, sizeof(out)));
    CHECK(!scratch_emacs_build_elisp("./scratch.md", out, sizeof(out)));
    CHECK(!scratch_emacs_build_elisp("/tmp/bad\npath", out, sizeof(out)));
    CHECK(!scratch_emacs_build_elisp("/tmp/bad\rpath", out, sizeof(out)));
    CHECK(!scratch_emacs_build_elisp("/tmp/bad\tpath", out, sizeof(out)));
    CHECK(!scratch_emacs_build_elisp("/tmp/bad\x7f" "path", out, sizeof(out)));
    CHECK(!scratch_emacs_build_elisp("/tmp/scratch.md", out, 32U));
}

static void test_socket_validation_and_invalid_sync(void) {
    static const char *const bad_sockets[] = {
        "-e", "--eval", "../bad", "foo/../bar", "has space", "semi;cmd", "quote\"x", "tab\tx"
    };
    static const char *const good_sockets[] = {
        "", "default", "scratchbuf-test-123", "/run/user/1000/emacs/server", "work_srv:1@host"
    };

    const size_t bad_n = sizeof(bad_sockets) / sizeof(bad_sockets[0]);
    const size_t good_n = sizeof(good_sockets) / sizeof(good_sockets[0]);
    assert(bad_n == 8U);
    assert(good_n == 5U);

    for (size_t i = 0U; i < bad_n; ++i) {
        CHECK(!scratch_config_is_valid_emacs_socket(bad_sockets[i]));
        CHECK(scratch_emacs_inject_sync("/tmp/scratch.md", bad_sockets[i], 500U)
              == SCRATCH_EMACS_ERR_INVALID);
    }
    for (size_t i = 0U; i < good_n; ++i) {
        CHECK(scratch_config_is_valid_emacs_socket(good_sockets[i]));
    }
    CHECK(scratch_emacs_inject_sync("relative.md", "", 500U) == SCRATCH_EMACS_ERR_INVALID);
    CHECK(scratch_emacs_status_message(SCRATCH_EMACS_OK)[0] != '\0');
    CHECK(scratch_emacs_status_message(SCRATCH_EMACS_ERR_NO_CLIENT)[0] != '\0');
    CHECK(scratch_emacs_status_message(SCRATCH_EMACS_ERR_NO_SERVER)[0] != '\0');
}

static void test_async_injector_lifecycle(void) {
    scratch_emacs_injector_t *inj = scratch_emacs_injector_create();
    CHECK(inj != NULL);
    assert(inj != NULL);
    assert(SCRATCH_EMACS_DEFAULT_TIMEOUT_MS > 0U);

    /* Schedule invalid inputs (ignored safely) and non-existent socket (coalesced). */
    scratch_emacs_injector_schedule(inj, "relative.md", "");
    scratch_emacs_injector_schedule(inj, "/tmp/nonexistent-scratch.md", "-bad");
    scratch_emacs_injector_schedule(inj, "/tmp/nonexistent-scratch.md", "scratchbuf-no-such-daemon-1");
    scratch_emacs_injector_schedule(inj, "/tmp/nonexistent-scratch.md", "scratchbuf-no-such-daemon-2");
    scratch_emacs_injector_destroy(inj);
    scratch_emacs_injector_destroy(NULL);
}

static void test_child_fd_hygiene(void) {
    assert(SCRATCH_EMACS_DEFAULT_TIMEOUT_MS == 2000U);
    assert(SCRATCH_EMACS_MAX_TIMEOUT_MS == 10000U);

    int extra_pipe[2] = { -1, -1 };
    CHECK(pipe(extra_pipe) == 0);
    const scratch_emacs_status_t st = scratch_emacs_inject_sync(
        "/tmp/nonexistent-scratch-fd-test.md",
        "scratchbuf-no-such-daemon-fdtest",
        1000U
    );
    CHECK(st == SCRATCH_EMACS_OK
          || st == SCRATCH_EMACS_ERR_NO_SERVER
          || st == SCRATCH_EMACS_ERR_NO_CLIENT);
    (void)close(extra_pipe[0]);
    (void)close(extra_pipe[1]);
}

static int run_process_capture(
    const char *exe,
    char *const argv[],
    char *out_buf,
    size_t out_cap
) {
    assert(exe != NULL);
    assert(argv != NULL && argv[0] != NULL);

    int pipefd[2] = { -1, -1 };
    if (out_buf != NULL && out_cap > 0U) {
        CHECK(pipe(pipefd) == 0);
    }

    const pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        const int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (pipefd[1] < 0) {
                (void)dup2(devnull, STDOUT_FILENO);
            }
            if (devnull > STDERR_FILENO) {
                (void)close(devnull);
            }
        }
        if (pipefd[1] >= 0) {
            (void)close(pipefd[0]);
            (void)dup2(pipefd[1], STDOUT_FILENO);
            (void)close(pipefd[1]);
        }
        (void)execv(exe, argv);
        _exit(127);
    }

    if (pipefd[1] >= 0) {
        (void)close(pipefd[1]);
        size_t total = 0U;
        for (size_t step = 0U; step < 64U && total + 1U < out_cap; ++step) {
            const ssize_t n = read(pipefd[0], out_buf + total, out_cap - 1U - total);
            if (n <= 0) {
                break;
            }
            total += (size_t)n;
        }
        out_buf[total] = '\0';
        (void)close(pipefd[0]);
    }

    int wstatus = 0;
    for (size_t step = 0U; step < 32U; ++step) {
        const pid_t r = waitpid(pid, &wstatus, 0);
        if (r == pid || (r < 0 && errno != EINTR)) {
            break;
        }
    }
    return WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1;
}

static void write_file_exact(const char *path, const char *data, size_t len) {
    assert(path != NULL);
    assert(data != NULL);

    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL);
    CHECK(fwrite(data, 1U, len, fp) == len);
    CHECK(fclose(fp) == 0);
}

static size_t read_file_exact(const char *path, char *buf, size_t cap) {
    assert(path != NULL);
    assert(buf != NULL && cap > 0U);

    FILE *fp = fopen(path, "rb");
    CHECK(fp != NULL);
    const size_t n = fread(buf, 1U, cap - 1U, fp);
    buf[n] = '\0';
    CHECK(fclose(fp) == 0);
    return n;
}

static int eval_on_test_daemon(const char *sock_name, const char *expr, char *out, size_t out_cap) {
    assert(sock_name != NULL && sock_name[0] != '\0');
    assert(expr != NULL && expr[0] != '\0');

    char p0[] = "emacsclient";
    char p1[] = "--socket-name";
    char p2[SCRATCH_CONFIG_STR_MAX];
    char p3[] = "--eval";
    char p4[SCRATCH_EMACS_ELISP_MAX];
    (void)snprintf(p2, sizeof(p2), "%s", sock_name);
    (void)snprintf(p4, sizeof(p4), "%s", expr);

    char *argv[] = { p0, p1, p2, p3, p4, NULL };
    return run_process_capture("/usr/bin/emacsclient", argv, out, out_cap);
}

static void verify_live_daemon_buffer(
    const char *sock_name,
    const char *verify_path,
    const char *expected,
    size_t expected_len
) {
    assert(sock_name != NULL && verify_path != NULL);
    assert(expected != NULL && expected_len > 0U);

    char eval_out[TEST_MAX_READ_BYTES];
    CHECK(eval_on_test_daemon(
        sock_name,
        "(with-current-buffer \"*scratch*\" (buffer-string))",
        eval_out,
        sizeof(eval_out)
    ) == 0);
    CHECK(strstr(eval_out, "must-never-eval") != NULL);

    char mod_out[64];
    CHECK(eval_on_test_daemon(
        sock_name,
        "(with-current-buffer \"*scratch*\" (buffer-modified-p))",
        mod_out,
        sizeof(mod_out)
    ) == 0);
    CHECK(strncmp(mod_out, "nil", 3U) == 0);

    char dump_expr[SCRATCH_PATH_MAX + 256U];
    (void)snprintf(
        dump_expr,
        sizeof(dump_expr),
        "(with-current-buffer \"*scratch*\" "
        "(let ((coding-system-for-write 'utf-8-unix)) "
        "(write-region (point-min) (point-max) \"%s\" nil 'silent)))",
        verify_path
    );
    CHECK(eval_on_test_daemon(sock_name, dump_expr, NULL, 0U) == 0);

    char actual[TEST_MAX_READ_BYTES];
    const size_t actual_len = read_file_exact(verify_path, actual, sizeof(actual));
    CHECK(actual_len == expected_len);
    CHECK(memcmp(actual, expected, expected_len) == 0);
}

static void verify_async_live_inject(
    const char *sock_name,
    const char *buf_path,
    const char *verify_path
) {
    assert(sock_name != NULL && buf_path != NULL);
    assert(verify_path != NULL);

    static const char payload2[] = "Updated asynchronously: (error \"must-never-eval\") #2\n";
    write_file_exact(buf_path, payload2, sizeof(payload2) - 1U);

    scratch_emacs_injector_t *inj = scratch_emacs_injector_create();
    CHECK(inj != NULL);
    scratch_emacs_injector_schedule(inj, buf_path, sock_name);

    const struct timespec wait_ts = { .tv_sec = 0, .tv_nsec = 25000000L };
    for (size_t i = 0U; i < TEST_MAX_WAIT_STEPS; ++i) {
        char probe[256];
        if (eval_on_test_daemon(
                sock_name,
                "(with-current-buffer \"*scratch*\" (buffer-string))",
                probe,
                sizeof(probe)) == 0
            && strstr(probe, "#2") != NULL) {
            break;
        }
        (void)nanosleep(&wait_ts, NULL);
    }
    scratch_emacs_injector_destroy(inj);
    verify_live_daemon_buffer(sock_name, verify_path, payload2, sizeof(payload2) - 1U);
}

static void test_live_emacs_daemon_e2e(void) {
    assert(SCRATCH_PATH_MAX == 4096U);
    assert(SCRATCH_CONFIG_STR_MAX == 128U);

    if (access("/usr/bin/emacs", X_OK) != 0 || access("/usr/bin/emacsclient", X_OK) != 0) {
        (void)fputs("SKIP: live Emacs daemon test (/usr/bin/emacs or /usr/bin/emacsclient absent)\n", stdout);
        return;
    }
    CHECK(scratch_emacs_client_available());

    char tmpl[] = "/tmp/scratchbuf-emacs-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);

    char sock_name[SCRATCH_CONFIG_STR_MAX];
    char daemon_arg[SCRATCH_CONFIG_STR_MAX + 16U];
    (void)snprintf(sock_name, sizeof(sock_name), "scratchbuf-test-%ld", (long)getpid());
    (void)snprintf(daemon_arg, sizeof(daemon_arg), "--daemon=%s", sock_name);

    char e0[] = "emacs";
    char e1[] = "-Q";
    char *start_argv[] = { e0, e1, daemon_arg, NULL };
    CHECK(run_process_capture("/usr/bin/emacs", start_argv, NULL, 0U) == 0);

    char buf_path[SCRATCH_PATH_MAX];
    char verify_path[SCRATCH_PATH_MAX];
    (void)snprintf(buf_path, sizeof(buf_path), "%s/scratch.md", dir);
    (void)snprintf(verify_path, sizeof(verify_path), "%s/verify.txt", dir);

    static const char payload[] =
        "# Scratchbuf Live Test — UTF-8 λ π ≈ 3.14\n"
        "Quotes: \"hello\" and backslashes: C:\\temp\\notes\n"
        "Parens & hostile Lisp: (error \"must-never-eval\")\n";
    write_file_exact(buf_path, payload, sizeof(payload) - 1U);

    const scratch_emacs_status_t st = scratch_emacs_inject_sync(buf_path, sock_name, 5000U);
    if (st != SCRATCH_EMACS_OK) {
        (void)eval_on_test_daemon(sock_name, "(kill-emacs)", NULL, 0U);
        CHECK(st == SCRATCH_EMACS_OK);
    }

    verify_live_daemon_buffer(sock_name, verify_path, payload, sizeof(payload) - 1U);
    verify_async_live_inject(sock_name, buf_path, verify_path);

    CHECK(eval_on_test_daemon(sock_name, "(kill-emacs)", NULL, 0U) == 0);
    (void)unlink(buf_path);
    (void)unlink(verify_path);
    (void)rmdir(dir);
}

int main(void) {
    assert(SCRATCH_EMACS_OK == 0);
    assert(SCRATCH_EMACS_DEFAULT_TIMEOUT_MS == 2000U);

    test_build_elisp_escaping_and_rejections();
    test_socket_validation_and_invalid_sync();
    test_async_injector_lifecycle();
    test_child_fd_hygiene();
    test_live_emacs_daemon_e2e();

    (void)fputs("PASS: test_emacs_bridge\n", stdout);
    return 0;
}
