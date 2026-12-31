/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ipc.h
 * @brief Secure local Unix domain socket (`control.sock`) framed binary IPC
 *        with `SO_PEERCRED` peer UID verification and GLib/headless polling.
 */

#ifndef SCRATCHBUF_IPC_H
#define SCRATCHBUF_IPC_H

#include <glib.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Framed IPC magic ("SBI1" big-endian). */
#define SCRATCH_IPC_MAGIC 0x53424931U

/** Fixed framed IPC header size in bytes. */
#define SCRATCH_IPC_HEADER_BYTES 12U

/** Maximum payload for buffer-transfer operations (`GET_BUFFER`, `APPEND`, `PREPEND`). */
#define SCRATCH_IPC_MAX_BUFFER_PAYLOAD 1048576U

/** Maximum payload for control operations. */
#define SCRATCH_IPC_MAX_CONTROL_PAYLOAD 4096U

/** Maximum concurrent connected IPC clients. */
#define SCRATCH_IPC_MAX_CLIENTS 8U

/** Socket I/O timeout in seconds (`SO_RCVTIMEO` / `SO_SNDTIMEO`). */
#define SCRATCH_IPC_TIMEOUT_SECS 2U

/** IPC response flag indicating success. */
#define SCRATCH_IPC_FLAG_OK 0x00U

/** IPC response flag indicating an application or protocol error. */
#define SCRATCH_IPC_FLAG_ERR 0x01U

/** Optional client request flag requesting a daily date divider on append/prepend. */
#define SCRATCH_IPC_FLAG_DAILY_DIVIDER 0x02U

/** IPC operation codes. */
typedef enum {
    IPC_OP_TOGGLE = 1,
    IPC_OP_SHOW = 2,
    IPC_OP_HIDE = 3,
    IPC_OP_GET_BUFFER = 4,
    IPC_OP_APPEND = 5,
    IPC_OP_PREPEND = 6,
    IPC_OP_SYNC_NOW = 7,
    IPC_OP_STATUS = 8,
    IPC_OP_QUIT = 9,
    IPC_OP_RELOAD_DISK = 10,
    IPC_OP_PAIR_START = 11,
    IPC_OP_RELOAD_PEERS = 12
} scratch_ipc_op_t;

/** Compatibility alias for `IPC_OP_RELOAD_PEERS`. */
#define SCRATCH_IPC_OP_RELOAD_PEERS IPC_OP_RELOAD_PEERS

/** Status codes returned by IPC server and client routines. */
typedef enum {
    SCRATCH_IPC_OK = 0,
    SCRATCH_IPC_ERR_INVALID = -1,
    SCRATCH_IPC_ERR_IO = -2,
    SCRATCH_IPC_ERR_AUTH = -3,
    SCRATCH_IPC_ERR_PROTO = -4,
    SCRATCH_IPC_ERR_TOO_LARGE = -5,
    SCRATCH_IPC_ERR_CONNECT = -6,
    SCRATCH_IPC_ERR_OOM = -7,
    SCRATCH_IPC_ERR_BUSY = -8
} scratch_ipc_status_t;

/** Framed IPC response payload owned by the caller until `scratch_ipc_response_free()`. */
typedef struct {
    scratch_ipc_op_t op;
    uint8_t flags;
    uint8_t *payload;
    size_t payload_len;
} scratch_ipc_response_t;

/** Opaque Unix domain socket IPC server. */
typedef struct scratch_ipc_server scratch_ipc_server_t;

/**
 * Application callback invoked by the IPC server for each authenticated,
 * bounds-checked incoming request.
 *
 * The handler may populate `resp->flags`, `resp->payload` (heap-allocated via
 * `malloc()` / `calloc()`), and `resp->payload_len`. The IPC server takes
 * ownership of `resp->payload` and frees it after transmitting the frame.
 */
typedef void (*scratch_ipc_handler_fn)(
    scratch_ipc_op_t op,
    uint8_t flags,
    const uint8_t *payload,
    size_t payload_len,
    scratch_ipc_response_t *resp,
    void *user_data
);

/**
 * Validate whether an IPC op code is defined and return its maximum allowed
 * request payload size in bytes (0 if invalid).
 */
size_t scratch_ipc_max_request_payload(scratch_ipc_op_t op);

/**
 * Verify a connected Unix domain socket peer's effective UID via `SO_PEERCRED`.
 *
 * @param fd           Connected `AF_UNIX` socket descriptor.
 * @param expected_uid Expected UID (typically `geteuid()`).
 * @return SCRATCH_IPC_OK if `cred.uid == expected_uid`, else SCRATCH_IPC_ERR_AUTH/IO.
 */
scratch_ipc_status_t scratch_ipc_verify_peer_uid(int fd, uid_t expected_uid);

/**
 * Create, bind (`chmod 0600`), and listen on `sock_path` (`control.sock`).
 *
 * @param sock_path  Absolute path inside `$XDG_RUNTIME_DIR/scratchbuf`.
 * @param handler    Request dispatch callback.
 * @param user_data  Opaque pointer passed to `handler`.
 * @param out_server Receives newly allocated server handle.
 * @return SCRATCH_IPC_OK on success, or negative error code on failure.
 */
scratch_ipc_status_t scratch_ipc_server_start(
    const char *sock_path,
    scratch_ipc_handler_fn handler,
    void *user_data,
    scratch_ipc_server_t **out_server
);

/**
 * Attach the IPC server's listening and client descriptors to a GLib `GMainContext`
 * (`ctx == NULL` attaches to the default main context).
 *
 * @param server Running IPC server.
 * @param ctx    Target `GMainContext` or `NULL`.
 * @return SCRATCH_IPC_OK on success, or negative error code on failure.
 */
scratch_ipc_status_t scratch_ipc_server_attach_glib(
    scratch_ipc_server_t *server,
    GMainContext *ctx
);

/**
 * Drive one non-blocking `poll()` iteration of the IPC server (for headless
 * event loops and deterministic offline unit tests without GTK/GLib).
 *
 * @param server     Running IPC server.
 * @param timeout_ms Poll timeout in milliseconds (`>= 0`).
 * @return SCRATCH_IPC_OK on success, or negative error code on failure.
 */
scratch_ipc_status_t scratch_ipc_server_poll_once(
    scratch_ipc_server_t *server,
    int timeout_ms
);

/**
 * Return the cumulative count of rejected requests/connections (auth, protocol,
 * or oversize payload rejections) for diagnostics and testing.
 */
uint64_t scratch_ipc_server_rejected_count(const scratch_ipc_server_t *server);

/**
 * Stop the IPC server, close all sockets, remove `control.sock`, and free memory.
 * Safe to call with `NULL`.
 */
void scratch_ipc_server_stop(scratch_ipc_server_t *server);

/**
 * Connect to `sock_path`, transmit a framed IPC request, and read the framed
 * response with a 2-second socket timeout.
 *
 * @param sock_path   Path to `control.sock`.
 * @param op          IPC operation code.
 * @param flags       Request flags.
 * @param payload     Optional request payload bytes (may be `NULL` if `payload_len == 0`).
 * @param payload_len Byte length of `payload`.
 * @param out_resp    Receives decoded response (free via `scratch_ipc_response_free()`).
 * @return SCRATCH_IPC_OK on success, or negative error code on failure.
 */
scratch_ipc_status_t scratch_ipc_send(
    const char *sock_path,
    scratch_ipc_op_t op,
    uint8_t flags,
    const uint8_t *payload,
    size_t payload_len,
    scratch_ipc_response_t *out_resp
);

/**
 * Free heap memory owned by a `scratch_ipc_response_t` and zero its fields.
 */
void scratch_ipc_response_free(scratch_ipc_response_t *resp);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_IPC_H */
