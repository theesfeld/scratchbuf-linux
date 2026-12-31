/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file emacs_bridge.c
 * @brief Safe native Emacs `*scratch*` injection via `fork()` + `execvp("emacsclient")`
 *        and a coalesced pthread worker (NASA Power of 10).
 */

#include "emacs_bridge.h"

#include "config.h"
#include "xdg.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/** Maximum bytes scanned from `PATH` when locating `emacsclient`. */
#define SCRATCH_EMACS_MAX_PATH_ENV 16384U

/** Maximum `PATH` entries scanned when locating `emacsclient`. */
#define SCRATCH_EMACS_MAX_PATH_ENTRIES 256U

/** Poll interval in milliseconds while waiting on `emacsclient`. */
#define SCRATCH_EMACS_POLL_MS 10U

/** Maximum `waitpid` poll steps corresponding to SCRATCH_EMACS_MAX_TIMEOUT_MS. */
#define SCRATCH_EMACS_MAX_POLL_STEPS (SCRATCH_EMACS_MAX_TIMEOUT_MS / SCRATCH_EMACS_POLL_MS)

/** Maximum EINTR retries while reaping a killed child process. */
#define SCRATCH_EMACS_MAX_REAP_RETRIES 32U

/** Maximum spurious condvar wakes per outer worker loop iteration. */
#define SCRATCH_EMACS_MAX_COND_WAITS 64U

static const char ELISP_PREFIX[] = "(let ((f \"";
static const char ELISP_SUFFIX[] =
    "\")) (when (file-readable-p f) (with-current-buffer "
    "(get-buffer-create \"*scratch*\") (let ((inhibit-read-only t) (pt (point))) "
    "(erase-buffer) (insert-file-contents f) (goto-char (min pt (point-max))) "
    "(set-buffer-modified-p nil)))))";

struct scratch_emacs_injector {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t worker;
    bool thread_started;
    bool stop;
    bool pending;
    atomic_bool cancel;
    char buffer_path[SCRATCH_PATH_MAX];
    char socket_name[SCRATCH_CONFIG_STR_MAX];
};

static bool is_executable_regular_file(const char *path) {
    assert(path != NULL);
    assert(path[0] != '\0');

    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    return access(path, X_OK) == 0;
}

bool scratch_emacs_client_available(void) {
    assert(SCRATCH_EMACS_MAX_PATH_ENTRIES > 0U);
    assert(SCRATCH_PATH_MAX > 32U);

    const char *path_env = getenv("PATH");
    if (path_env == NULL || path_env[0] == '\0') {
        path_env = "/usr/bin:/bin";
    }

    const size_t total_len = strnlen(path_env, SCRATCH_EMACS_MAX_PATH_ENV);
    size_t pos = 0U;
    for (size_t entry = 0U; entry < SCRATCH_EMACS_MAX_PATH_ENTRIES && pos <= total_len; ++entry) {
        size_t start = pos;
        for (size_t step = 0U; step < SCRATCH_PATH_MAX && pos < total_len && path_env[pos] != ':'; ++step) {
            pos++;
        }
        const size_t seg_len = pos - start;
        if (seg_len > 0U && seg_len < SCRATCH_PATH_MAX - 16U) {
            char cand[SCRATCH_PATH_MAX];
            const int n = snprintf(cand, sizeof(cand), "%.*s/emacsclient", (int)seg_len, path_env + start);
            if (n > 0 && (size_t)n < sizeof(cand) && is_executable_regular_file(cand)) {
                return true;
            }
        }
        if (pos >= total_len) {
            break;
        }
        pos++;
    }
    return false;
}

bool scratch_emacs_build_elisp(const char *buffer_path, char *out, size_t out_cap) {
    assert(SCRATCH_PATH_MAX > 1U);
    if (buffer_path == NULL || out == NULL || out_cap == 0U || buffer_path[0] != '/') {
        return false;
    }
    assert(buffer_path[0] == '/');

    const size_t path_len = strnlen(buffer_path, SCRATCH_PATH_MAX);
    if (path_len == 0U || path_len >= SCRATCH_PATH_MAX) {
        return false;
    }

    const size_t prefix_len = sizeof(ELISP_PREFIX) - 1U;
    const size_t suffix_len = sizeof(ELISP_SUFFIX) - 1U;
    if (prefix_len + suffix_len + 1U > out_cap) {
        return false;
    }

    memcpy(out, ELISP_PREFIX, prefix_len);
    size_t w = prefix_len;
    const size_t max_w = out_cap - suffix_len - 1U;

    for (size_t i = 0U; i < path_len; ++i) {
        const unsigned char c = (unsigned char)buffer_path[i];
        if (c < 0x20U || c == 0x7FU) {
            out[0] = '\0';
            return false;
        }
        if (c == '\\' || c == '"') {
            if (w + 2U > max_w) {
                out[0] = '\0';
                return false;
            }
            out[w++] = '\\';
            out[w++] = (char)c;
        } else {
            if (w + 1U > max_w) {
                out[0] = '\0';
                return false;
            }
            out[w++] = (char)c;
        }
    }

    memcpy(out + w, ELISP_SUFFIX, suffix_len);
    out[w + suffix_len] = '\0';
    return true;
}

extern int close_range(unsigned int first, unsigned int last, unsigned int flags);

static void close_inherited_fds_from(unsigned int first_fd) {
    assert(first_fd >= 3U);
    assert(SCRATCH_EMACS_MAX_PATH_ENTRIES > 0U);

    if (close_range(first_fd, ~0U, 0U) == 0) {
        return;
    }
    const long open_max = sysconf(_SC_OPEN_MAX);
    const long limit = (open_max > (long)first_fd && open_max <= 4096L) ? open_max : 4096L;
    for (int fd = (int)first_fd; fd < (int)limit; ++fd) {
        (void)close(fd);
    }
}

static void exec_emacsclient_child(char *const argv[]) {
    assert(argv != NULL);
    assert(argv[0] != NULL);

    const int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull >= 0) {
        (void)dup2(devnull, STDIN_FILENO);
        (void)dup2(devnull, STDOUT_FILENO);
        (void)dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO) {
            (void)close(devnull);
        }
    }
    close_inherited_fds_from(3U);
    (void)execvp("emacsclient", argv);
    _exit((errno == ENOENT || errno == EACCES) ? 127 : 126);
}

static void kill_and_reap_child(pid_t pid) {
    assert(pid > 0);
    assert(SCRATCH_EMACS_MAX_REAP_RETRIES > 0U);

    (void)kill(pid, SIGKILL);
    int wstatus = 0;
    for (size_t i = 0U; i < SCRATCH_EMACS_MAX_REAP_RETRIES; ++i) {
        const pid_t r = waitpid(pid, &wstatus, 0);
        if (r == pid || (r < 0 && errno != EINTR)) {
            break;
        }
    }
}

static scratch_emacs_status_t map_child_status(int wstatus) {
    assert(SCRATCH_EMACS_OK == 0);
    assert(SCRATCH_EMACS_ERR_NO_CLIENT != SCRATCH_EMACS_OK);

    if (!WIFEXITED(wstatus)) {
        return SCRATCH_EMACS_ERR_IO;
    }
    const int code = WEXITSTATUS(wstatus);
    if (code == 0) {
        return SCRATCH_EMACS_OK;
    }
    if (code == 127) {
        return SCRATCH_EMACS_ERR_NO_CLIENT;
    }
    return SCRATCH_EMACS_ERR_NO_SERVER;
}

static scratch_emacs_status_t wait_for_child_bounded(
    pid_t pid,
    unsigned int timeout_ms,
    const atomic_bool *cancel_flag
) {
    assert(pid > 0);
    assert(timeout_ms > 0U && timeout_ms <= SCRATCH_EMACS_MAX_TIMEOUT_MS);

    unsigned int steps = (timeout_ms + SCRATCH_EMACS_POLL_MS - 1U) / SCRATCH_EMACS_POLL_MS;
    if (steps == 0U) {
        steps = 1U;
    }
    if (steps > SCRATCH_EMACS_MAX_POLL_STEPS) {
        steps = SCRATCH_EMACS_MAX_POLL_STEPS;
    }

    const struct timespec ts = { .tv_sec = 0, .tv_nsec = (long)SCRATCH_EMACS_POLL_MS * 1000000L };
    for (unsigned int i = 0U; i < steps; ++i) {
        if (cancel_flag != NULL && atomic_load_explicit(cancel_flag, memory_order_acquire)) {
            kill_and_reap_child(pid);
            return SCRATCH_EMACS_ERR_TIMEOUT;
        }
        int wstatus = 0;
        const pid_t r = waitpid(pid, &wstatus, WNOHANG);
        if (r == pid) {
            return map_child_status(wstatus);
        }
        if (r < 0 && errno != EINTR) {
            return SCRATCH_EMACS_ERR_IO;
        }
        (void)nanosleep(&ts, NULL);
    }

    kill_and_reap_child(pid);
    return SCRATCH_EMACS_ERR_TIMEOUT;
}

static scratch_emacs_status_t inject_sync_internal(
    const char *buffer_path,
    const char *socket_name,
    unsigned int timeout_ms,
    const atomic_bool *cancel_flag
) {
    assert(SCRATCH_EMACS_DEFAULT_TIMEOUT_MS > 0U);
    assert(SCRATCH_EMACS_MAX_TIMEOUT_MS >= SCRATCH_EMACS_DEFAULT_TIMEOUT_MS);

    const char *sock = (socket_name != NULL) ? socket_name : "";
    if (!scratch_config_is_valid_emacs_socket(sock)) {
        return SCRATCH_EMACS_ERR_INVALID;
    }

    char elisp[SCRATCH_EMACS_ELISP_MAX];
    if (!scratch_emacs_build_elisp(buffer_path, elisp, sizeof(elisp))) {
        return SCRATCH_EMACS_ERR_INVALID;
    }

    unsigned int eff_timeout = (timeout_ms == 0U) ? SCRATCH_EMACS_DEFAULT_TIMEOUT_MS : timeout_ms;
    if (eff_timeout > SCRATCH_EMACS_MAX_TIMEOUT_MS) {
        eff_timeout = SCRATCH_EMACS_MAX_TIMEOUT_MS;
    }

    char arg_prog[] = "emacsclient";
    char arg_sock_flag[] = "--socket-name";
    char arg_eval_flag[] = "--eval";
    char arg_sock[SCRATCH_CONFIG_STR_MAX];
    (void)snprintf(arg_sock, sizeof(arg_sock), "%s", sock);

    char *argv[6];
    size_t argc = 0U;
    argv[argc++] = arg_prog;
    if (arg_sock[0] != '\0') {
        argv[argc++] = arg_sock_flag;
        argv[argc++] = arg_sock;
    }
    argv[argc++] = arg_eval_flag;
    argv[argc++] = elisp;
    argv[argc] = NULL;

    const pid_t pid = fork();
    if (pid < 0) {
        return SCRATCH_EMACS_ERR_IO;
    }
    if (pid == 0) {
        exec_emacsclient_child(argv);
    }
    return wait_for_child_bounded(pid, eff_timeout, cancel_flag);
}

scratch_emacs_status_t scratch_emacs_inject_sync(
    const char *buffer_path,
    const char *socket_name,
    unsigned int timeout_ms
) {
    assert(SCRATCH_EMACS_DEFAULT_TIMEOUT_MS == 2000U);
    assert(SCRATCH_EMACS_MAX_TIMEOUT_MS == 10000U);
    return inject_sync_internal(buffer_path, socket_name, timeout_ms, NULL);
}

const char *scratch_emacs_status_message(scratch_emacs_status_t status) {
    assert(status <= SCRATCH_EMACS_OK);
    assert(status >= SCRATCH_EMACS_ERR_IO);

    switch (status) {
    case SCRATCH_EMACS_OK:
        return "Injected into Emacs *scratch*";
    case SCRATCH_EMACS_ERR_NO_CLIENT:
        return "emacsclient not found on PATH";
    case SCRATCH_EMACS_ERR_NO_SERVER:
        return "No Emacs server running — start emacs --daemon or M-x server-start";
    case SCRATCH_EMACS_ERR_TIMEOUT:
        return "Emacs server timed out";
    case SCRATCH_EMACS_ERR_INVALID:
        return "Invalid Emacs socket name or buffer path";
    case SCRATCH_EMACS_ERR_IO:
    default:
        return "Failed to invoke emacsclient";
    }
}

static bool dequeue_pending_job(
    scratch_emacs_injector_t *inj,
    char *path_out,
    size_t path_cap,
    char *sock_out,
    size_t sock_cap
) {
    assert(inj != NULL);
    assert(path_out != NULL && sock_out != NULL);

    pthread_mutex_lock(&inj->mu);
    for (size_t w = 0U; w < SCRATCH_EMACS_MAX_COND_WAITS && !inj->stop && !inj->pending; ++w) {
        (void)pthread_cond_wait(&inj->cv, &inj->mu);
    }
    if (inj->stop) {
        pthread_mutex_unlock(&inj->mu);
        return false;
    }
    if (!inj->pending) {
        pthread_mutex_unlock(&inj->mu);
        path_out[0] = '\0';
        sock_out[0] = '\0';
        return true;
    }
    (void)snprintf(path_out, path_cap, "%s", inj->buffer_path);
    (void)snprintf(sock_out, sock_cap, "%s", inj->socket_name);
    inj->pending = false;
    pthread_mutex_unlock(&inj->mu);
    return true;
}

static void *emacs_injector_worker(void *arg) {
    assert(arg != NULL);
    scratch_emacs_injector_t *inj = (scratch_emacs_injector_t *)arg;
    assert(SCRATCH_EMACS_DEFAULT_TIMEOUT_MS > 0U);

    char path[SCRATCH_PATH_MAX];
    char sock[SCRATCH_CONFIG_STR_MAX];

    for (uint64_t iter = 0U; iter < UINT64_MAX; ++iter) {
        if (!dequeue_pending_job(inj, path, sizeof(path), sock, sizeof(sock))) {
            break;
        }
        if (path[0] == '/') {
            (void)inject_sync_internal(path, sock, SCRATCH_EMACS_DEFAULT_TIMEOUT_MS, &inj->cancel);
        }
    }
    return NULL;
}

scratch_emacs_injector_t *scratch_emacs_injector_create(void) {
    assert(sizeof(scratch_emacs_injector_t) > 0U);
    scratch_emacs_injector_t *inj = (scratch_emacs_injector_t *)calloc(1U, sizeof(*inj));
    if (inj == NULL) {
        return NULL;
    }
    assert(inj != NULL);

    if (pthread_mutex_init(&inj->mu, NULL) != 0) {
        free(inj);
        return NULL;
    }
    if (pthread_cond_init(&inj->cv, NULL) != 0) {
        (void)pthread_mutex_destroy(&inj->mu);
        free(inj);
        return NULL;
    }
    atomic_init(&inj->cancel, false);
    if (pthread_create(&inj->worker, NULL, emacs_injector_worker, inj) != 0) {
        (void)pthread_cond_destroy(&inj->cv);
        (void)pthread_mutex_destroy(&inj->mu);
        free(inj);
        return NULL;
    }
    inj->thread_started = true;
    return inj;
}

void scratch_emacs_injector_schedule(
    scratch_emacs_injector_t *inj,
    const char *buffer_path,
    const char *socket_name
) {
    if (inj == NULL || buffer_path == NULL || buffer_path[0] != '/') {
        return;
    }
    assert(inj != NULL);
    assert(buffer_path[0] == '/');

    const char *sock = (socket_name != NULL) ? socket_name : "";
    if (!scratch_config_is_valid_emacs_socket(sock)) {
        return;
    }

    pthread_mutex_lock(&inj->mu);
    if (!inj->stop) {
        (void)snprintf(inj->buffer_path, sizeof(inj->buffer_path), "%s", buffer_path);
        (void)snprintf(inj->socket_name, sizeof(inj->socket_name), "%s", sock);
        inj->pending = true;
        (void)pthread_cond_signal(&inj->cv);
    }
    pthread_mutex_unlock(&inj->mu);
}

void scratch_emacs_injector_destroy(scratch_emacs_injector_t *inj) {
    if (inj == NULL) {
        return;
    }
    assert(inj != NULL);
    assert(inj->thread_started);

    atomic_store_explicit(&inj->cancel, true, memory_order_release);
    pthread_mutex_lock(&inj->mu);
    inj->stop = true;
    inj->pending = false;
    (void)pthread_cond_broadcast(&inj->cv);
    pthread_mutex_unlock(&inj->mu);

    if (inj->thread_started) {
        (void)pthread_join(inj->worker, NULL);
        inj->thread_started = false;
    }
    (void)pthread_cond_destroy(&inj->cv);
    (void)pthread_mutex_destroy(&inj->mu);
    free(inj);
}
