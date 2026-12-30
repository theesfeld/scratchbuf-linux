/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file emacs_bridge.h
 * @brief Safe native Emacs `*scratch*` buffer injection via `fork()` + `execvp("emacsclient")`.
 *
 * Loads raw UTF-8 bytes directly from disk using `(insert-file-contents f)` so buffer
 * contents are never evaluated as Emacs Lisp. Includes a coalesced non-blocking
 * background injector thread for live GTK4 editor updates.
 */

#ifndef SCRATCHBUF_EMACS_BRIDGE_H
#define SCRATCHBUF_EMACS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Default synchronous `emacsclient` invocation timeout in milliseconds. */
#define SCRATCH_EMACS_DEFAULT_TIMEOUT_MS 2000U

/** Hard upper bound for `emacsclient` invocation timeout in milliseconds. */
#define SCRATCH_EMACS_MAX_TIMEOUT_MS 10000U

/** Maximum generated Elisp payload buffer size in bytes (including NUL). */
#define SCRATCH_EMACS_ELISP_MAX 8704U

/** Status codes returned by Emacs bridge operations. */
typedef enum {
    SCRATCH_EMACS_OK = 0,
    SCRATCH_EMACS_ERR_INVALID = -1,
    SCRATCH_EMACS_ERR_NO_CLIENT = -2,
    SCRATCH_EMACS_ERR_NO_SERVER = -3,
    SCRATCH_EMACS_ERR_TIMEOUT = -4,
    SCRATCH_EMACS_ERR_IO = -5
} scratch_emacs_status_t;

/** Opaque handle for the coalesced non-blocking background Emacs injector. */
typedef struct scratch_emacs_injector scratch_emacs_injector_t;

/**
 * Check whether an executable `emacsclient` binary is available on `PATH`.
 *
 * @return true if an executable `emacsclient` was found, false otherwise.
 */
bool scratch_emacs_client_available(void);

/**
 * Build a safe Emacs Lisp expression that replaces `*scratch*` with the raw
 * UTF-8 contents of `buffer_path` via `(insert-file-contents f)`.
 *
 * Rejects non-absolute paths, empty paths, and paths containing control
 * characters (`< 0x20` or `0x7F`). Escapes only `\` and `"` inside the Elisp
 * string literal.
 *
 * @param buffer_path Absolute filesystem path to the scratch buffer file.
 * @param out         Destination buffer for the generated Elisp string.
 * @param out_cap     Capacity of `out` in bytes.
 * @return true on success, false on invalid input or insufficient capacity.
 */
bool scratch_emacs_build_elisp(const char *buffer_path, char *out, size_t out_cap);

/**
 * Synchronously inject `buffer_path` into a running Emacs server's `*scratch*`
 * buffer using `fork()` + `execvp("emacsclient", ...)` with stdio redirected
 * to `/dev/null` and a bounded waitpid timeout.
 *
 * @param buffer_path Absolute path to the scratch buffer file on disk.
 * @param socket_name Optional Emacs server socket name (NULL or `""` for default).
 * @param timeout_ms  Timeout in milliseconds (0 uses default 2000ms, capped at 10000ms).
 * @return SCRATCH_EMACS_OK on success, or a negative status code on failure.
 */
scratch_emacs_status_t scratch_emacs_inject_sync(
    const char *buffer_path,
    const char *socket_name,
    unsigned int timeout_ms
);

/**
 * Return a human-readable UI/CLI status message for a `scratch_emacs_status_t`.
 *
 * @param status Status code from `scratch_emacs_inject_sync()`.
 * @return Static NUL-terminated descriptive message.
 */
const char *scratch_emacs_status_message(scratch_emacs_status_t status);

/**
 * Create and start a coalesced non-blocking background Emacs injector worker.
 *
 * @return Newly allocated injector handle, or NULL on allocation/thread error.
 */
scratch_emacs_injector_t *scratch_emacs_injector_create(void);

/**
 * Schedule an asynchronous `*scratch*` injection for `buffer_path`.
 * Multiple rapid calls while an injection is in flight coalesce into a single
 * latest pending request so UI editing never stalls.
 *
 * @param inj         Injector handle (no-op if NULL).
 * @param buffer_path Absolute path to the scratch buffer file.
 * @param socket_name Optional Emacs server socket name (NULL or `""` for default).
 */
void scratch_emacs_injector_schedule(
    scratch_emacs_injector_t *inj,
    const char *buffer_path,
    const char *socket_name
);

/**
 * Stop, join, and free a background Emacs injector immediately.
 *
 * @param inj Injector handle (no-op if NULL).
 */
void scratch_emacs_injector_destroy(scratch_emacs_injector_t *inj);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_EMACS_BRIDGE_H */
