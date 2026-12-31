/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ipc.c
 * @brief Secure local Unix domain socket (`control.sock`) framed binary IPC
 *        with `SO_PEERCRED` peer UID verification (NASA Power of 10).
 */

#include "ipc.h"
#include "xdg.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <glib-unix.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/** Maximum read/write loop iterations for bounded socket I/O. */
#define SCRATCH_IPC_MAX_IO_LOOPS 4096U

/** Maximum client accept attempts per single wakeup. */
#define SCRATCH_IPC_MAX_ACCEPT_BURST 16U

typedef struct {
    int fd;
    GSource *glib_source;
    scratch_ipc_server_t *owner;
    uint64_t deadline_ms;

    uint8_t req_hdr[SCRATCH_IPC_HEADER_BYTES];
    size_t req_hdr_read;
    scratch_ipc_op_t req_op;
    uint8_t req_flags;
    uint8_t *req_body;
    size_t req_body_len;
    size_t req_body_read;

    uint8_t *resp_buf;
    size_t resp_len;
    size_t resp_sent;
    bool writing;
} ipc_client_slot_t;

struct scratch_ipc_server {
    int listen_fd;
    char sock_path[SCRATCH_PATH_MAX];
    scratch_ipc_handler_fn handler;
    void *user_data;
    GMainContext *glib_ctx;
    GSource *listen_source;
    GSource *reap_source;
    guint reap_source_id;
    bool in_reap_timer;
    ipc_client_slot_t slots[SCRATCH_IPC_MAX_CLIENTS];
    uint64_t rejected_count;
};

static uint64_t monotonic_now_ms(void) {
    struct timespec ts;
    assert(CLOCK_MONOTONIC >= 0);
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    assert(ts.tv_nsec >= 0);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
}

static void encode_header(
    uint8_t out[SCRATCH_IPC_HEADER_BYTES],
    scratch_ipc_op_t op,
    uint8_t flags,
    uint32_t payload_len
) {
    assert(out != NULL);
    assert(SCRATCH_IPC_HEADER_BYTES == 12U);

    out[0] = (uint8_t)((SCRATCH_IPC_MAGIC >> 24U) & 0xFFU);
    out[1] = (uint8_t)((SCRATCH_IPC_MAGIC >> 16U) & 0xFFU);
    out[2] = (uint8_t)((SCRATCH_IPC_MAGIC >> 8U) & 0xFFU);
    out[3] = (uint8_t)(SCRATCH_IPC_MAGIC & 0xFFU);
    out[4] = (uint8_t)op;
    out[5] = flags;
    out[6] = 0U;
    out[7] = 0U;
    out[8] = (uint8_t)((payload_len >> 24U) & 0xFFU);
    out[9] = (uint8_t)((payload_len >> 16U) & 0xFFU);
    out[10] = (uint8_t)((payload_len >> 8U) & 0xFFU);
    out[11] = (uint8_t)(payload_len & 0xFFU);
}

static bool decode_header(
    const uint8_t in[SCRATCH_IPC_HEADER_BYTES],
    scratch_ipc_op_t *out_op,
    uint8_t *out_flags,
    uint32_t *out_len
) {
    assert(in != NULL);
    assert(out_op != NULL);
    assert(out_flags != NULL);
    assert(out_len != NULL);

    const uint32_t magic = ((uint32_t)in[0] << 24U) |
                           ((uint32_t)in[1] << 16U) |
                           ((uint32_t)in[2] << 8U) |
                           ((uint32_t)in[3]);
    if (magic != SCRATCH_IPC_MAGIC) {
        return false;
    }

    const scratch_ipc_op_t op = (scratch_ipc_op_t)in[4];
    if (scratch_ipc_max_request_payload(op) == 0U) {
        return false;
    }

    *out_op = op;
    *out_flags = in[5];
    *out_len = ((uint32_t)in[8] << 24U) |
               ((uint32_t)in[9] << 16U) |
               ((uint32_t)in[10] << 8U) |
               ((uint32_t)in[11]);
    return true;
}

static void apply_socket_timeouts(int fd) {
    assert(fd >= 0);
    assert(SCRATCH_IPC_TIMEOUT_SECS > 0U);

    struct timeval tv;
    tv.tv_sec = (time_t)SCRATCH_IPC_TIMEOUT_SECS;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
}

size_t scratch_ipc_max_request_payload(scratch_ipc_op_t op) {
    assert(SCRATCH_IPC_MAX_BUFFER_PAYLOAD >= SCRATCH_IPC_MAX_CONTROL_PAYLOAD);
    assert(SCRATCH_IPC_MAX_CONTROL_PAYLOAD == 4096U);

    switch (op) {
        case IPC_OP_GET_BUFFER:
        case IPC_OP_APPEND:
        case IPC_OP_PREPEND:
            return SCRATCH_IPC_MAX_BUFFER_PAYLOAD;
        case IPC_OP_TOGGLE:
        case IPC_OP_SHOW:
        case IPC_OP_HIDE:
        case IPC_OP_SYNC_NOW:
        case IPC_OP_STATUS:
        case IPC_OP_QUIT:
        case IPC_OP_RELOAD_DISK:
        case IPC_OP_PAIR_START:
        case IPC_OP_RELOAD_PEERS:
            return SCRATCH_IPC_MAX_CONTROL_PAYLOAD;
        default:
            return 0U;
    }
}

scratch_ipc_status_t scratch_ipc_verify_peer_uid(int fd, uid_t expected_uid) {
    if (fd < 0) {
        return SCRATCH_IPC_ERR_INVALID;
    }
    assert(fd >= 0);
    _Static_assert(sizeof(struct ucred) >= sizeof(uid_t), "ucred size");

    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t cred_len = (socklen_t)sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
        return SCRATCH_IPC_ERR_IO;
    }
    if (cred_len != (socklen_t)sizeof(cred)) {
        return SCRATCH_IPC_ERR_AUTH;
    }
    return (cred.uid == expected_uid) ? SCRATCH_IPC_OK : SCRATCH_IPC_ERR_AUTH;
}

static void server_stop_reap_timer_if_idle(scratch_ipc_server_t *server);

static void slot_close(ipc_client_slot_t *slot) {
    assert(slot != NULL);
    assert(slot->owner != NULL || slot->fd == -1);

    if (slot->glib_source != NULL) {
        g_source_destroy(slot->glib_source);
        g_source_unref(slot->glib_source);
        slot->glib_source = NULL;
    }
    if (slot->fd >= 0) {
        (void)close(slot->fd);
        slot->fd = -1;
    }
    free(slot->req_body);
    free(slot->resp_buf);
    slot->req_body = NULL;
    slot->resp_buf = NULL;
    slot->req_hdr_read = 0U;
    slot->req_body_len = 0U;
    slot->req_body_read = 0U;
    slot->resp_len = 0U;
    slot->resp_sent = 0U;
    slot->writing = false;
    slot->deadline_ms = 0U;

    if (slot->owner != NULL && !slot->owner->in_reap_timer) {
        server_stop_reap_timer_if_idle(slot->owner);
    }
}

static bool slot_queue_response(
    ipc_client_slot_t *slot,
    scratch_ipc_op_t op,
    uint8_t flags,
    const uint8_t *payload,
    size_t payload_len
) {
    assert(slot != NULL);
    assert(payload_len <= SCRATCH_IPC_MAX_BUFFER_PAYLOAD);

    const size_t total = SCRATCH_IPC_HEADER_BYTES + payload_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (buf == NULL) {
        return false;
    }

    encode_header(buf, op, flags, (uint32_t)payload_len);
    if (payload_len > 0U && payload != NULL) {
        memcpy(buf + SCRATCH_IPC_HEADER_BYTES, payload, payload_len);
    }

    free(slot->resp_buf);
    slot->resp_buf = buf;
    slot->resp_len = total;
    slot->resp_sent = 0U;
    slot->writing = true;
    return true;
}

static void slot_switch_glib_out(ipc_client_slot_t *slot);

static void slot_flush_write(ipc_client_slot_t *slot) {
    assert(slot != NULL);
    assert(slot->fd >= 0);

    for (size_t i = 0U; i < SCRATCH_IPC_MAX_IO_LOOPS && slot->resp_sent < slot->resp_len; ++i) {
        const ssize_t n = send(
            slot->fd,
            slot->resp_buf + slot->resp_sent,
            slot->resp_len - slot->resp_sent,
            MSG_NOSIGNAL
        );
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                slot_switch_glib_out(slot);
                return;
            }
            slot_close(slot);
            return;
        }
        slot->resp_sent += (size_t)n;
    }

    if (slot->resp_sent >= slot->resp_len) {
        slot_close(slot);
    }
}

static void slot_dispatch_request(ipc_client_slot_t *slot) {
    assert(slot != NULL);
    assert(slot->owner != NULL);

    scratch_ipc_response_t resp;
    memset(&resp, 0, sizeof(resp));
    resp.op = slot->req_op;
    resp.flags = SCRATCH_IPC_FLAG_OK;

    if (slot->owner->handler != NULL) {
        slot->owner->handler(
            slot->req_op,
            slot->req_flags,
            slot->req_body,
            slot->req_body_len,
            &resp,
            slot->owner->user_data
        );
    }

    if (resp.payload_len > SCRATCH_IPC_MAX_BUFFER_PAYLOAD) {
        scratch_ipc_response_free(&resp);
        slot->owner->rejected_count++;
        (void)slot_queue_response(slot, slot->req_op, SCRATCH_IPC_FLAG_ERR, NULL, 0U);
    } else if (!slot_queue_response(slot, slot->req_op, resp.flags, resp.payload, resp.payload_len)) {
        scratch_ipc_response_free(&resp);
        slot_close(slot);
        return;
    } else {
        scratch_ipc_response_free(&resp);
    }
    slot_flush_write(slot);
}

static bool slot_parse_ready_header(ipc_client_slot_t *slot) {
    assert(slot != NULL);
    assert(slot->req_hdr_read == SCRATCH_IPC_HEADER_BYTES);

    uint32_t body_len = 0U;
    if (!decode_header(slot->req_hdr, &slot->req_op, &slot->req_flags, &body_len)) {
        slot->owner->rejected_count++;
        slot_close(slot);
        return false;
    }

    const size_t max_allowed = scratch_ipc_max_request_payload(slot->req_op);
    if ((size_t)body_len > max_allowed) {
        slot->owner->rejected_count++;
        if (slot_queue_response(slot, slot->req_op, SCRATCH_IPC_FLAG_ERR, NULL, 0U)) {
            slot_flush_write(slot);
        } else {
            slot_close(slot);
        }
        return false;
    }

    slot->req_body_len = (size_t)body_len;
    slot->req_body_read = 0U;
    if (body_len > 0U) {
        slot->req_body = (uint8_t *)malloc(slot->req_body_len);
        if (slot->req_body == NULL) {
            slot_close(slot);
            return false;
        }
    }
    return true;
}

static void slot_read_step(ipc_client_slot_t *slot) {
    assert(slot != NULL);
    assert(slot->fd >= 0);

    for (size_t i = 0U; i < SCRATCH_IPC_MAX_IO_LOOPS; ++i) {
        if (slot->req_hdr_read < SCRATCH_IPC_HEADER_BYTES) {
            const ssize_t n = recv(
                slot->fd,
                slot->req_hdr + slot->req_hdr_read,
                SCRATCH_IPC_HEADER_BYTES - slot->req_hdr_read,
                0
            );
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                slot_close(slot);
                return;
            }
            if (n == 0) {
                slot_close(slot);
                return;
            }
            slot->req_hdr_read += (size_t)n;
            if (slot->req_hdr_read == SCRATCH_IPC_HEADER_BYTES && !slot_parse_ready_header(slot)) {
                return;
            }
        } else if (slot->req_body_read < slot->req_body_len) {
            const ssize_t n = recv(
                slot->fd,
                slot->req_body + slot->req_body_read,
                slot->req_body_len - slot->req_body_read,
                0
            );
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                slot_close(slot);
                return;
            }
            if (n == 0) {
                slot_close(slot);
                return;
            }
            slot->req_body_read += (size_t)n;
        } else {
            slot_dispatch_request(slot);
            return;
        }
    }
}

static gboolean glib_slot_cb(gint fd, GIOCondition cond, gpointer user_data) {
    ipc_client_slot_t *slot = (ipc_client_slot_t *)user_data;
    assert(slot != NULL);
    assert(fd >= 0);

    if (slot->fd != fd) {
        return G_SOURCE_REMOVE;
    }
    const unsigned int err_mask = (unsigned int)G_IO_ERR | (unsigned int)G_IO_NVAL;
    if (((unsigned int)cond & err_mask) != 0U) {
        slot_close(slot);
        return G_SOURCE_REMOVE;
    }
    if (slot->writing) {
        slot_flush_write(slot);
    } else {
        slot_read_step(slot);
    }
    return (slot->fd >= 0) ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
}

static void slot_switch_glib_out(ipc_client_slot_t *slot) {
    assert(slot != NULL);
    assert(slot->owner != NULL);

    if (slot->owner->listen_source == NULL || slot->fd < 0) {
        return;
    }
    if (slot->glib_source != NULL) {
        g_source_destroy(slot->glib_source);
        g_source_unref(slot->glib_source);
        slot->glib_source = NULL;
    }
    GSource *src = g_unix_fd_source_new(slot->fd, G_IO_OUT);
    if (src != NULL) {
        g_source_set_callback(src, (GSourceFunc)(void (*)(void))glib_slot_cb, slot, NULL);
        (void)g_source_attach(src, slot->owner->glib_ctx);
        slot->glib_source = src;
    }
}

static void server_attach_slot_glib(scratch_ipc_server_t *server, ipc_client_slot_t *slot) {
    assert(server != NULL);
    assert(slot != NULL);

    if (server->listen_source == NULL || slot->fd < 0 || slot->glib_source != NULL) {
        return;
    }
    GSource *src = g_unix_fd_source_new(slot->fd, slot->writing ? G_IO_OUT : G_IO_IN);
    if (src != NULL) {
        g_source_set_callback(src, (GSourceFunc)(void (*)(void))glib_slot_cb, slot, NULL);
        (void)g_source_attach(src, server->glib_ctx);
        slot->glib_source = src;
    }
}

static gboolean on_ipc_reap_timer(gpointer user_data);

static bool server_has_active_clients(const scratch_ipc_server_t *server) {
    assert(server != NULL);
    _Static_assert(SCRATCH_IPC_MAX_CLIENTS == 8U, "max clients must be 8");
    for (size_t i = 0U; i < SCRATCH_IPC_MAX_CLIENTS; ++i) {
        if (server->slots[i].fd >= 0) {
            return true;
        }
    }
    return false;
}

static void server_ensure_reap_timer(scratch_ipc_server_t *server) {
    assert(server != NULL);
    assert(SCRATCH_IPC_MAX_CLIENTS == 8U);

    if (server->listen_source == NULL || server->reap_source != NULL || server->reap_source_id != 0U) {
        return;
    }
    if (server->glib_ctx == NULL) {
        server->reap_source_id = g_timeout_add_seconds(1U, on_ipc_reap_timer, server);
    } else {
        GSource *tsrc = g_timeout_source_new_seconds(1U);
        if (tsrc != NULL) {
            g_source_set_callback(tsrc, on_ipc_reap_timer, server, NULL);
            server->reap_source_id = g_source_attach(tsrc, server->glib_ctx);
            server->reap_source = tsrc;
        }
    }
}

static void server_stop_reap_timer_if_idle(scratch_ipc_server_t *server) {
    assert(server != NULL);
    assert(SCRATCH_IPC_MAX_CLIENTS == 8U);

    if (server_has_active_clients(server)) {
        return;
    }
    if (server->reap_source != NULL) {
        g_source_destroy(server->reap_source);
        g_source_unref(server->reap_source);
        server->reap_source = NULL;
        server->reap_source_id = 0U;
    } else if (server->reap_source_id != 0U) {
        (void)g_source_remove(server->reap_source_id);
        server->reap_source_id = 0U;
    }
}

static void server_accept_pending(scratch_ipc_server_t *server) {
    assert(server != NULL);
    assert(server->listen_fd >= 0);

    const uid_t my_uid = geteuid();
    for (size_t iter = 0U; iter < SCRATCH_IPC_MAX_ACCEPT_BURST; ++iter) {
        const int cfd = accept4(server->listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        apply_socket_timeouts(cfd);

        if (scratch_ipc_verify_peer_uid(cfd, my_uid) != SCRATCH_IPC_OK) {
            server->rejected_count++;
            (void)close(cfd);
            continue;
        }

        ipc_client_slot_t *free_slot = NULL;
        for (size_t s = 0U; s < SCRATCH_IPC_MAX_CLIENTS; ++s) {
            if (server->slots[s].fd < 0) {
                free_slot = &server->slots[s];
                break;
            }
        }
        if (free_slot == NULL) {
            server->rejected_count++;
            (void)close(cfd);
            continue;
        }

        free_slot->fd = cfd;
        free_slot->owner = server;
        free_slot->deadline_ms = monotonic_now_ms() + ((uint64_t)SCRATCH_IPC_TIMEOUT_SECS * 1000U);
        server_attach_slot_glib(server, free_slot);
        server_ensure_reap_timer(server);
    }
}

static gboolean glib_listen_cb(gint fd, GIOCondition cond, gpointer user_data) {
    scratch_ipc_server_t *server = (scratch_ipc_server_t *)user_data;
    assert(server != NULL);
    assert(fd >= 0);

    const unsigned int err_mask = (unsigned int)G_IO_ERR | (unsigned int)G_IO_NVAL;
    if (server->listen_fd != fd || ((unsigned int)cond & err_mask) != 0U) {
        return G_SOURCE_REMOVE;
    }
    server_accept_pending(server);
    return G_SOURCE_CONTINUE;
}

static gboolean on_ipc_reap_timer(gpointer user_data) {
    scratch_ipc_server_t *server = (scratch_ipc_server_t *)user_data;
    assert(server != NULL);
    _Static_assert(SCRATCH_IPC_MAX_CLIENTS == 8U, "max clients must be 8");

    const uint64_t now_ms = monotonic_now_ms();
    server->in_reap_timer = true;
    for (size_t i = 0U; i < SCRATCH_IPC_MAX_CLIENTS; ++i) {
        ipc_client_slot_t *slot = &server->slots[i];
        if (slot->fd >= 0 && slot->deadline_ms > 0U && now_ms > slot->deadline_ms) {
            slot_close(slot);
        }
    }
    server->in_reap_timer = false;

    if (!server_has_active_clients(server)) {
        if (server->reap_source != NULL) {
            g_source_unref(server->reap_source);
            server->reap_source = NULL;
        }
        server->reap_source_id = 0U;
        return G_SOURCE_REMOVE;
    }
    return G_SOURCE_CONTINUE;
}

static scratch_ipc_status_t verify_parent_dir_0700(const char *sock_path) {
    assert(sock_path != NULL);
    assert(sock_path[0] == '/');

    const char *slash = strrchr(sock_path, '/');
    if (slash == NULL) {
        return SCRATCH_IPC_ERR_INVALID;
    }
    char parent[SCRATCH_PATH_MAX];
    const size_t dir_len = (slash == sock_path) ? 1U : (size_t)(slash - sock_path);
    if (dir_len >= sizeof(parent)) {
        return SCRATCH_IPC_ERR_INVALID;
    }
    memcpy(parent, sock_path, dir_len);
    parent[dir_len] = '\0';

    struct stat pst;
    if (stat(parent, &pst) != 0) {
        return SCRATCH_IPC_ERR_AUTH;
    }
    if (!S_ISDIR(pst.st_mode) || pst.st_uid != geteuid() || ((pst.st_mode & 0077U) != 0U)) {
        return SCRATCH_IPC_ERR_AUTH;
    }
    return SCRATCH_IPC_OK;
}

static scratch_ipc_status_t probe_existing_socket(const char *sock_path, const struct sockaddr_un *addr) {
    assert(sock_path != NULL);
    assert(addr != NULL);

    const int pfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (pfd < 0) {
        return SCRATCH_IPC_ERR_IO;
    }
    const int rc = connect(pfd, (const struct sockaddr *)addr, (socklen_t)sizeof(*addr));
    const int err = (rc != 0) ? errno : 0;
    (void)close(pfd);

    if (rc == 0 || err == EINPROGRESS || err == EAGAIN || err == EWOULDBLOCK) {
        return SCRATCH_IPC_ERR_BUSY;
    }
    if (err == ECONNREFUSED || err == ENOENT) {
        (void)unlink(sock_path);
        return SCRATCH_IPC_OK;
    }
    return SCRATCH_IPC_ERR_IO;
}

static scratch_ipc_status_t bind_unix_listener(const char *sock_path, int *out_fd) {
    assert(sock_path != NULL);
    assert(out_fd != NULL);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    const size_t path_len = strnlen(sock_path, sizeof(addr.sun_path));
    if (path_len == 0U || path_len >= sizeof(addr.sun_path)) {
        return SCRATCH_IPC_ERR_INVALID;
    }

    const scratch_ipc_status_t dst = verify_parent_dir_0700(sock_path);
    if (dst != SCRATCH_IPC_OK) {
        return dst;
    }

    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, path_len + 1U);

    struct stat st;
    if (lstat(sock_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            return SCRATCH_IPC_ERR_IO;
        }
        const scratch_ipc_status_t pst = probe_existing_socket(sock_path, &addr);
        if (pst != SCRATCH_IPC_OK) {
            return pst;
        }
    }

    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return SCRATCH_IPC_ERR_IO;
    }

    if (bind(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        const int bind_err = errno;
        (void)close(fd);
        return (bind_err == EADDRINUSE) ? SCRATCH_IPC_ERR_BUSY : SCRATCH_IPC_ERR_IO;
    }
    if (chmod(sock_path, 0600U) != 0 || listen(fd, (int)SCRATCH_IPC_MAX_CLIENTS) != 0) {
        (void)close(fd);
        (void)unlink(sock_path);
        return SCRATCH_IPC_ERR_IO;
    }

    *out_fd = fd;
    return SCRATCH_IPC_OK;
}

scratch_ipc_status_t scratch_ipc_server_start(
    const char *sock_path,
    scratch_ipc_handler_fn handler,
    void *user_data,
    scratch_ipc_server_t **out_server
) {
    if (sock_path == NULL || sock_path[0] != '/' || out_server == NULL) {
        return SCRATCH_IPC_ERR_INVALID;
    }
    assert(sock_path != NULL);
    assert(out_server != NULL);

    *out_server = NULL;
    int listen_fd = -1;
    const scratch_ipc_status_t bst = bind_unix_listener(sock_path, &listen_fd);
    if (bst != SCRATCH_IPC_OK) {
        return bst;
    }

    scratch_ipc_server_t *srv = (scratch_ipc_server_t *)calloc(1U, sizeof(scratch_ipc_server_t));
    if (srv == NULL) {
        (void)close(listen_fd);
        (void)unlink(sock_path);
        return SCRATCH_IPC_ERR_OOM;
    }

    srv->listen_fd = listen_fd;
    srv->handler = handler;
    srv->user_data = user_data;
    (void)snprintf(srv->sock_path, sizeof(srv->sock_path), "%s", sock_path);
    for (size_t i = 0U; i < SCRATCH_IPC_MAX_CLIENTS; ++i) {
        srv->slots[i].fd = -1;
        srv->slots[i].owner = srv;
    }

    *out_server = srv;
    return SCRATCH_IPC_OK;
}

scratch_ipc_status_t scratch_ipc_server_attach_glib(
    scratch_ipc_server_t *server,
    GMainContext *ctx
) {
    if (server == NULL || server->listen_fd < 0) {
        return SCRATCH_IPC_ERR_INVALID;
    }
    assert(server != NULL);
    assert(server->listen_fd >= 0);

    if (server->listen_source != NULL) {
        return SCRATCH_IPC_OK;
    }

    GSource *src = g_unix_fd_source_new(server->listen_fd, G_IO_IN);
    if (src == NULL) {
        return SCRATCH_IPC_ERR_OOM;
    }

    server->glib_ctx = ctx;
    g_source_set_callback(src, (GSourceFunc)(void (*)(void))glib_listen_cb, server, NULL);
    (void)g_source_attach(src, ctx);
    server->listen_source = src;

    if (server_has_active_clients(server)) {
        server_ensure_reap_timer(server);
    }
    return SCRATCH_IPC_OK;
}

scratch_ipc_status_t scratch_ipc_server_poll_once(scratch_ipc_server_t *server, int timeout_ms) {
    if (server == NULL || server->listen_fd < 0 || timeout_ms < 0) {
        return SCRATCH_IPC_ERR_INVALID;
    }
    assert(server != NULL);
    assert(timeout_ms >= 0);

    struct pollfd pfds[1U + SCRATCH_IPC_MAX_CLIENTS];
    size_t slot_map[1U + SCRATCH_IPC_MAX_CLIENTS];
    nfds_t nfds = 0U;

    pfds[nfds].fd = server->listen_fd;
    pfds[nfds].events = POLLIN;
    pfds[nfds].revents = 0;
    slot_map[nfds] = SCRATCH_IPC_MAX_CLIENTS;
    nfds++;

    for (size_t i = 0U; i < SCRATCH_IPC_MAX_CLIENTS; ++i) {
        if (server->slots[i].fd >= 0) {
            pfds[nfds].fd = server->slots[i].fd;
            pfds[nfds].events = server->slots[i].writing ? POLLOUT : POLLIN;
            pfds[nfds].revents = 0;
            slot_map[nfds] = i;
            nfds++;
        }
    }

    const int rc = poll(pfds, nfds, timeout_ms);
    if (rc < 0) {
        return (errno == EINTR) ? SCRATCH_IPC_OK : SCRATCH_IPC_ERR_IO;
    }

    if (((unsigned int)pfds[0].revents & (unsigned int)POLLIN) != 0U) {
        server_accept_pending(server);
    }

    const uint64_t now_ms = monotonic_now_ms();
    for (nfds_t k = 1U; k < nfds; ++k) {
        ipc_client_slot_t *slot = &server->slots[slot_map[k]];
        if (slot->fd < 0) {
            continue;
        }
        const unsigned int rev = (unsigned int)pfds[k].revents;
        const unsigned int err_bits = (unsigned int)POLLERR | (unsigned int)POLLNVAL;
        const unsigned int in_bits = (unsigned int)POLLIN | (unsigned int)POLLHUP;
        if ((rev & err_bits) != 0U || (slot->deadline_ms > 0U && now_ms > slot->deadline_ms)) {
            slot_close(slot);
        } else if (slot->writing && (rev & (unsigned int)POLLOUT) != 0U) {
            slot_flush_write(slot);
        } else if (!slot->writing && (rev & in_bits) != 0U) {
            slot_read_step(slot);
        }
    }
    return SCRATCH_IPC_OK;
}

uint64_t scratch_ipc_server_rejected_count(const scratch_ipc_server_t *server) {
    assert(SCRATCH_IPC_MAX_CLIENTS == 8U);
    if (server == NULL) {
        return 0U;
    }
    assert(server != NULL);
    return server->rejected_count;
}

void scratch_ipc_server_stop(scratch_ipc_server_t *server) {
    if (server == NULL) {
        return;
    }
    assert(server != NULL);
    assert(SCRATCH_IPC_MAX_CLIENTS == 8U);

    for (size_t i = 0U; i < SCRATCH_IPC_MAX_CLIENTS; ++i) {
        slot_close(&server->slots[i]);
    }
    if (server->reap_source != NULL) {
        g_source_destroy(server->reap_source);
        g_source_unref(server->reap_source);
        server->reap_source = NULL;
        server->reap_source_id = 0U;
    } else if (server->reap_source_id != 0U) {
        (void)g_source_remove(server->reap_source_id);
        server->reap_source_id = 0U;
    }
    if (server->listen_source != NULL) {
        g_source_destroy(server->listen_source);
        g_source_unref(server->listen_source);
        server->listen_source = NULL;
    }
    if (server->listen_fd >= 0) {
        (void)close(server->listen_fd);
        server->listen_fd = -1;
    }
    if (server->sock_path[0] == '/') {
        (void)unlink(server->sock_path);
    }
    free(server);
}

static scratch_ipc_status_t send_all_blocking(int fd, const uint8_t *buf, size_t len) {
    assert(fd >= 0);
    assert(len == 0U || buf != NULL);

    size_t sent = 0U;
    for (size_t i = 0U; i < SCRATCH_IPC_MAX_IO_LOOPS && sent < len; ++i) {
        const ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return SCRATCH_IPC_ERR_IO;
        }
        sent += (size_t)n;
    }
    return (sent == len) ? SCRATCH_IPC_OK : SCRATCH_IPC_ERR_IO;
}

static scratch_ipc_status_t recv_all_blocking(int fd, uint8_t *buf, size_t len) {
    assert(fd >= 0);
    assert(len == 0U || buf != NULL);

    size_t got = 0U;
    for (size_t i = 0U; i < SCRATCH_IPC_MAX_IO_LOOPS && got < len; ++i) {
        const ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return SCRATCH_IPC_ERR_IO;
        }
        if (n == 0) {
            return SCRATCH_IPC_ERR_PROTO;
        }
        got += (size_t)n;
    }
    return (got == len) ? SCRATCH_IPC_OK : SCRATCH_IPC_ERR_IO;
}

static scratch_ipc_status_t recv_framed_response(int fd, scratch_ipc_response_t *out_resp) {
    assert(fd >= 0);
    assert(out_resp != NULL);

    uint8_t hdr[SCRATCH_IPC_HEADER_BYTES];
    scratch_ipc_status_t st = recv_all_blocking(fd, hdr, sizeof(hdr));
    if (st != SCRATCH_IPC_OK) {
        return st;
    }

    uint32_t resp_len = 0U;
    if (!decode_header(hdr, &out_resp->op, &out_resp->flags, &resp_len)) {
        return SCRATCH_IPC_ERR_PROTO;
    }
    if ((size_t)resp_len > SCRATCH_IPC_MAX_BUFFER_PAYLOAD) {
        return SCRATCH_IPC_ERR_TOO_LARGE;
    }
    if (resp_len == 0U) {
        return SCRATCH_IPC_OK;
    }

    out_resp->payload = (uint8_t *)malloc((size_t)resp_len + 1U);
    if (out_resp->payload == NULL) {
        return SCRATCH_IPC_ERR_OOM;
    }
    st = recv_all_blocking(fd, out_resp->payload, (size_t)resp_len);
    if (st != SCRATCH_IPC_OK) {
        scratch_ipc_response_free(out_resp);
        return st;
    }
    out_resp->payload[resp_len] = '\0';
    out_resp->payload_len = (size_t)resp_len;
    return SCRATCH_IPC_OK;
}

scratch_ipc_status_t scratch_ipc_send(
    const char *sock_path,
    scratch_ipc_op_t op,
    uint8_t flags,
    const uint8_t *payload,
    size_t payload_len,
    scratch_ipc_response_t *out_resp
) {
    if (sock_path == NULL || out_resp == NULL || (payload_len > 0U && payload == NULL)) {
        return SCRATCH_IPC_ERR_INVALID;
    }
    assert(sock_path != NULL);
    assert(out_resp != NULL);

    memset(out_resp, 0, sizeof(*out_resp));
    const size_t max_payload = scratch_ipc_max_request_payload(op);
    if (max_payload == 0U) {
        return SCRATCH_IPC_ERR_INVALID;
    }
    if (payload_len > max_payload) {
        return SCRATCH_IPC_ERR_TOO_LARGE;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    const size_t path_len = strnlen(sock_path, sizeof(addr.sun_path));
    if (path_len == 0U || path_len >= sizeof(addr.sun_path)) {
        return SCRATCH_IPC_ERR_INVALID;
    }

    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return SCRATCH_IPC_ERR_IO;
    }
    apply_socket_timeouts(fd);

    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, sock_path, path_len + 1U);
    if (connect(fd, (const struct sockaddr *)&addr, (socklen_t)sizeof(addr)) != 0) {
        (void)close(fd);
        return SCRATCH_IPC_ERR_CONNECT;
    }

    uint8_t hdr[SCRATCH_IPC_HEADER_BYTES];
    encode_header(hdr, op, flags, (uint32_t)payload_len);
    scratch_ipc_status_t st = send_all_blocking(fd, hdr, sizeof(hdr));
    if (st == SCRATCH_IPC_OK && payload_len > 0U) {
        st = send_all_blocking(fd, payload, payload_len);
    }
    if (st == SCRATCH_IPC_OK) {
        st = recv_framed_response(fd, out_resp);
    }
    (void)close(fd);
    return st;
}

void scratch_ipc_response_free(scratch_ipc_response_t *resp) {
    if (resp == NULL) {
        return;
    }
    assert(resp != NULL);
    _Static_assert(sizeof(*resp) >= sizeof(resp->op), "response struct size");

    free(resp->payload);
    memset(resp, 0, sizeof(*resp));
}
