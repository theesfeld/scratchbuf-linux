/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file sync_net.c
 * @brief Zero-server encrypted multi-peer mesh sync engine over LAN mDNS (Avahi),
 *        Direct Remote TCP endpoints, and opt-in Bluetooth LE L2CAP CoC using
 *        `Noise_XXpsk3` pairing + `Noise_IKpsk2` encrypted sync.
 */

#include "sync_net.h"

#include "ble_sync.h"
#include "mdns_fallback.h"
#include "storage.h"

#include <arpa/inet.h>
#include <assert.h>
#include <avahi-client/client.h>
#include <avahi-client/lookup.h>
#include <avahi-client/publish.h>
#include <avahi-common/address.h>
#include <avahi-common/alternative.h>
#include <avahi-common/error.h>
#include <avahi-common/malloc.h>
#include <avahi-common/strlst.h>
#include <avahi-common/thread-watch.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glib.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/** mDNS / DNS-SD service type shared with iOS ScratchbufPeerSyncManager. */
#define SYNC_MDNS_SERVICE_TYPE "_scratchbuf._tcp"

/** Socket I/O timeout during Noise handshakes (`XXpsk3` and `IKpsk2`) in ms. */
#define SYNC_HANDSHAKE_TIMEOUT_MS 5000

/** Socket I/O timeout per transport frame read/write in milliseconds. */
#define SYNC_IO_TIMEOUT_MS 15000

/** Maximum concurrent inbound handler threads before immediate rejection. */
#define SYNC_MAX_INBOUND_CONNS 4U

/** Maximum consecutive failed responder pairing handshakes before lockout. */
#define SYNC_MAX_PAIR_FAILURES 3U

/** Maximum recent ancestor SHA-256 hashes advertised per offer/buffer message. */
#define SYNC_MAX_RECENT_ANCESTORS 16U

/** Maximum base_store directory entries scanned when collecting recent ancestors. */
#define SYNC_MAX_BASE_SCAN 512U

/** Outbound TCP connect timeout in milliseconds. */
#define SYNC_CONNECT_TIMEOUT_MS 5000

/** Worker poll tick interval in milliseconds. */
#define SYNC_WORKER_POLL_MS 250

/** Pairing QR TTL in seconds (matches Rust PAIRING_TTL_SECS). */
#define SYNC_PAIRING_TTL_SECS 120U

/** Chunk size for SYNC_BUFFER and ATTACH_CHUNK transport frames. */
#define SYNC_CHUNK_BYTES 49152U

/** Maximum chunks allowed for a single 1 MiB JSON-encoded buffer transfer. */
#define SYNC_MAX_BUFFER_CHUNKS 64U

/** Maximum chunks allowed for a single 25 MiB attachment transfer. */
#define SYNC_MAX_ATTACH_CHUNKS 1024U

/** Maximum consecutive REKEY frames handled while reading one message. */
#define SYNC_MAX_REKEY_STEPS 16U

/** Maximum JSON bytes accepted for an assembled SYNC_BUFFER payload. */
#define SYNC_MAX_BUFFER_JSON (SCRATCHSYNC_MAX_BUFFER_BYTES * 2U + 65536U)

/** Maximum bytes for small control JSON payloads (HELLO/OFFER/REQ/ACK). */
#define SYNC_MAX_CTRL_JSON 65536U

/** Maximum attachment entries scanned from `<data_home>/attachments/`. */
#define SYNC_MAX_ATTACH_SCAN 2048U

/** Maximum attachment filename length including trailing NUL. */
#define SYNC_ATTACH_NAME_MAX 80U

/** Maximum temporary file creation attempts for atomic attachment writes. */
#define SYNC_MAX_TMP_TRIES 64U

/** Maximum socket send/recv loop iterations per frame. */
#define SYNC_MAX_IO_LOOPS 4096U

/** Maximum tracked pending GLib idle callback sources. */
#define SYNC_MAX_IDLE_SOURCES 32U

/** Maximum mDNS discovered peers tracked simultaneously (paired + nearby). */
#define SYNC_MAX_DISCOVERED_PEERS SCRATCH_MDNS_CACHE_MAX

/** Single mDNS-discovered peer endpoint (Avahi or built-in RFC 6762 fallback). */
typedef struct {
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char name[SCRATCH_PEER_NAME_MAX];
    char host[SCRATCH_PEER_ENDPOINT_MAX];
    char endpoint[SCRATCH_PEER_ENDPOINT_MAX];
    char service_name[128];
    uint16_t port;
    bool ready_to_pair;
    uint64_t last_seen_mono_ms;
} mdns_peer_entry_t;

/** String list helper for attachments and endpoints. */
typedef struct {
    char items[SCRATCHSYNC_MAX_ATTACHMENTS_SESSION][SYNC_ATTACH_NAME_MAX];
    size_t count;
} name_list_t;

/** Bounded list of recent content-addressed ancestor SHA-256 hex strings. */
typedef struct {
    char hashes[SYNC_MAX_RECENT_ANCESTORS][65];
    size_t count;
} ancestor_list_t;

/** Decoded `SYNC_OFFER` payload. */
typedef struct {
    char state_sha256[65];
    char vv_json[SCRATCH_VV_JSON_MAX];
    char hlc[SCRATCHSYNC_HLC_BUF_LEN];
    name_list_t attachments;
    ancestor_list_t recent_ancestors;
} wire_offer_t;

/** Decoded `SYNC_REQUEST` payload. */
typedef struct {
    bool want_buffer;
    name_list_t want_attachments;
} wire_request_t;

/** Decoded `SYNC_BUFFER` payload. */
typedef struct {
    char vv_json[SCRATCH_VV_JSON_MAX];
    char hlc[SCRATCHSYNC_HLC_BUF_LEN];
    char *text;
    size_t text_len;
    ancestor_list_t recent_ancestors;
} wire_buffer_t;

/** Active sync session tracking slot (max 1 active sync per `peer_id`). */
typedef struct {
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    int fd;
    bool is_outbound;
    bool active;
    uint64_t gen;
} active_sync_slot_t;

/** Argument passed to a bounded inbound connection handler thread. */
typedef struct {
    scratch_sync_net_t *net;
    int fd;
    size_t slot_idx;
} inbound_conn_arg_t;

/** Sync session commit outcome returned from snapshot-backed exchange. */
typedef struct {
    char remote_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char remote_name[SCRATCH_PEER_NAME_MAX];
    char merged_vv[SCRATCH_VV_JSON_MAX];
    char merged_hlc[SCRATCHSYNC_HLC_BUF_LEN];
    char post_merge_sha[65];
    bool has_merged_vv;
    bool has_merged_hlc;
    bool has_post_merge_sha;
    bool changed;
    bool conflict;
    char conflict_archive[SCRATCH_MAX_ARCHIVE_NAME];
} sync_session_result_t;

/** Session-scoped wire I/O context with reusable cipher frame buffer. */
typedef struct {
    ScratchSyncHandle *h;
    int fd;
    uint8_t *cipher;
} sync_wire_ctx_t;

/** Refcounted guard tracking queued `g_idle_add` callbacks for safe destroy. */
typedef struct {
    pthread_mutex_t mu;
    bool alive;
    bool event_pending;
    size_t refs;
    guint source_ids[SYNC_MAX_IDLE_SOURCES];
    size_t source_count;
} sync_idle_guard_t;

/** Argument passed to the joinable pairing worker thread. */
typedef struct {
    scratch_sync_net_t *net;
    bool is_initiator;
    bool is_pake;
    int fd;
    uint8_t first_msg1[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t first_msg1_len;
    uint8_t expected_remote_pub[SCRATCHSYNC_KEY_LEN];
    uint8_t qr_psk[SCRATCHSYNC_KEY_LEN];
    char pake_pin[SCRATCHSYNC_PIN_BUF_LEN];
    char remote_name[SCRATCH_PEER_NAME_MAX];
    char endpoints[SCRATCH_PEER_MAX_ENDPOINTS][SCRATCH_PEER_ENDPOINT_MAX];
    size_t endpoint_count;
    char ble_hint[SCRATCH_PEER_BLE_HINT_MAX];
} pair_worker_arg_t;

/** Main Peer Sync network engine state (ordered for minimal struct padding). */
struct scratch_sync_net {
    /* 8-byte aligned pointers, callbacks, timestamps, threads, and large structs */
    scratch_sync_merged_cb merged_cb;
    scratch_sync_event_cb event_cb;
    void *user_data;
    sync_idle_guard_t *idle_guard;

    uint64_t next_debounce_ms;
    uint64_t last_auto_sync_unix;
    uint64_t last_sync_unix;
    pthread_t worker_thread;
    size_t active_inbound_conns;
    uint64_t sync_session_gen;

    AvahiThreadedPoll *avahi_poll;
    AvahiClient *avahi_client;
    AvahiEntryGroup *avahi_group;
    AvahiServiceBrowser *avahi_browser;
    char *avahi_service_name;
    scratch_mdns_fallback_t *mdns_fallback;
    size_t mdns_peer_count;
    scratch_ble_sync_t *ble;
    uint64_t responder_expires_mono_ms;
    pthread_t pair_thread;

    pthread_mutex_t lock;
    pthread_mutex_t merge_lock;
    pthread_cond_t pair_cond;
    pthread_cond_t inbound_cond;
    active_sync_slot_t active_syncs[SCRATCHSYNC_MAX_PEERS];
    scratch_pairing_info_t pair_info;
    scratch_xdg_paths_t paths;
    scratch_peer_store_t store;

    /* 4-byte aligned integers and enums */
    scratch_sync_state_t state;
    int listen_fd;
    uint32_t responder_pair_failures;
    int pair_decision; /* 0 = pending, 1 = accept, -1 = reject */
    int pair_fd;
    int wake_pipe[2];
    int inbound_fds[SYNC_MAX_INBOUND_CONNS];
    scratch_config_t cfg;

    /* 2-byte aligned fields */
    uint16_t listen_port;

    /* 1-byte aligned booleans and byte/char arrays */
    bool running;
    bool stop_requested;
    bool worker_started;
    bool sync_requested;
    bool ble_scan_requested;
    bool mdns_clear_pair_pending;
    bool vv_dirty;
    bool mdns_active;
    bool mdns_fallback_active;
    bool ble_active;
    bool responder_qr_ready;
    bool responder_pin_ready;
    bool pairing_succeeded;
    bool pair_thread_started;
    bool pair_thread_finished;
    uint8_t responder_qr_psk[SCRATCHSYNC_KEY_LEN];
    char responder_pin[SCRATCHSYNC_PIN_BUF_LEN];
    char pairing_stage[64];
    char last_paired_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char last_paired_peer_name[SCRATCH_PEER_NAME_MAX];
    char last_error[128];
    mdns_peer_entry_t mdns_peers[SYNC_MAX_DISCOVERED_PEERS];
};

/* ==================== Basic Utility Helpers ==================== */

static void sync_secure_zero(void *ptr, size_t len) {
    assert(ptr != NULL || len == 0U);
    assert(len <= SYNC_MAX_CTRL_JSON);
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

static uint64_t now_unix_secs(void) {
    _Static_assert(SYNC_PAIRING_TTL_SECS == 120U, "pairing TTL must be 120s");
    const time_t t = time(NULL);
    assert(t >= 0 || t == (time_t)-1);
    return (t > 0) ? (uint64_t)t : 1U;
}

static uint64_t now_unix_ms_sync(void) {
    _Static_assert(SCRATCHSYNC_HLC_MAX_LEN == 54U, "HLC len must be 54");
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0) {
        return 1U;
    }
    assert(ts.tv_nsec >= 0);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
}

static uint64_t now_mono_ms(void) {
    _Static_assert(SYNC_WORKER_POLL_MS > 0, "poll ms must be positive");
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    assert(ts.tv_nsec >= 0);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
}

static void sync_bytes_to_hex(const uint8_t *src, size_t len, char *out, size_t out_cap) {
    static const char HEX[] = "0123456789abcdef";
    assert(src != NULL);
    assert(out != NULL);
    assert(out_cap >= (len * 2U) + 1U);
    if (out_cap < (len * 2U) + 1U) {
        if (out_cap > 0U) {
            out[0] = '\0';
        }
        return;
    }

    for (size_t i = 0U; i < len; ++i) {
        const unsigned int bv = (unsigned int)src[i];
        out[i * 2U] = HEX[(bv >> 4U) & 0x0FU];
        out[(i * 2U) + 1U] = HEX[bv & 0x0FU];
    }
    out[len * 2U] = '\0';
}

static bool sync_ct_eq_32(
    const uint8_t a[SCRATCHSYNC_KEY_LEN],
    const uint8_t b[SCRATCHSYNC_KEY_LEN]
) {
    assert(a != NULL);
    assert(b != NULL);
    uint8_t diff = 0U;
    for (size_t i = 0U; i < SCRATCHSYNC_KEY_LEN; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static uint32_t read_u32_be(const uint8_t p[4]) {
    assert(p != NULL);
    _Static_assert(SCRATCHSYNC_MERGE_RESULT_HEADER_LEN == 24U, "SMR1 header len");
    return ((uint32_t)p[0] << 24U)
        | ((uint32_t)p[1] << 16U)
        | ((uint32_t)p[2] << 8U)
        | (uint32_t)p[3];
}

static bool compute_buffer_sha256_hex(const char *text, size_t len, char out_hex[65]) {
    assert(out_hex != NULL);
    assert(len <= SCRATCHSYNC_MAX_BUFFER_BYTES);

    if (len > 0U && text == NULL) {
        return false;
    }
    uint8_t *norm = (uint8_t *)malloc(len + 1U);
    if (norm == NULL) {
        return false;
    }
    size_t nlen = 0U;
    for (size_t i = 0U; i < len; ++i) {
        if (text[i] == '\r') {
            if (i + 1U < len && text[i + 1U] == '\n') {
                i++;
            }
            norm[nlen++] = (uint8_t)'\n';
        } else {
            norm[nlen++] = (uint8_t)text[i];
        }
    }
    uint8_t digest[SCRATCHSYNC_KEY_LEN];
    const int32_t rc = scratchsync_sha256(norm, nlen, digest);
    free(norm);
    if (rc != SCRATCHSYNC_OK) {
        return false;
    }
    sync_bytes_to_hex(digest, SCRATCHSYNC_KEY_LEN, out_hex, 65U);
    return true;
}

/* ==================== GLib Main-Loop Event Marshaling ==================== */

typedef struct {
    sync_idle_guard_t *guard;
    guint source_id;
    scratch_sync_event_cb cb;
    void *user_data;
} idle_event_ctx_t;

typedef struct {
    sync_idle_guard_t *guard;
    guint source_id;
    scratch_sync_merged_cb cb;
    void *user_data;
    char *new_text;
    size_t new_len;
    bool had_conflict;
    char conflict_file[SCRATCH_MAX_ARCHIVE_NAME];
} idle_merged_ctx_t;

static sync_idle_guard_t *idle_guard_create(void) {
    _Static_assert(SYNC_MAX_IDLE_SOURCES == 32U, "max idle sources must be 32");
    sync_idle_guard_t *g = (sync_idle_guard_t *)calloc(1U, sizeof(sync_idle_guard_t));
    if (g == NULL) {
        return NULL;
    }
    assert(g != NULL);
    if (pthread_mutex_init(&g->mu, NULL) != 0) {
        free(g);
        return NULL;
    }
    g->alive = true;
    g->refs = 1U;
    return g;
}

static void idle_guard_unref(sync_idle_guard_t *g) {
    assert(g != NULL);
    _Static_assert(SYNC_MAX_IDLE_SOURCES == 32U, "max idle sources must be 32");
    pthread_mutex_lock(&g->mu);
    const bool destroy_now = (g->refs <= 1U);
    if (g->refs > 0U) {
        g->refs--;
    }
    pthread_mutex_unlock(&g->mu);
    if (destroy_now) {
        (void)pthread_mutex_destroy(&g->mu);
        free(g);
    }
}

static void idle_guard_untrack_locked(sync_idle_guard_t *g, guint sid) {
    assert(g != NULL);
    assert(g->source_count <= SYNC_MAX_IDLE_SOURCES);
    if (sid == 0U) {
        return;
    }
    for (size_t i = 0U; i < g->source_count; ++i) {
        if (g->source_ids[i] == sid) {
            g->source_ids[i] = g->source_ids[g->source_count - 1U];
            g->source_count--;
            break;
        }
    }
}

static guint idle_guard_track_locked(sync_idle_guard_t *g, guint sid) {
    assert(g != NULL);
    assert(g->source_count <= SYNC_MAX_IDLE_SOURCES);
    guint evicted = 0U;
    if (g->source_count >= SYNC_MAX_IDLE_SOURCES) {
        evicted = g->source_ids[0];
        memmove(&g->source_ids[0], &g->source_ids[1], (SYNC_MAX_IDLE_SOURCES - 1U) * sizeof(guint));
        g->source_count = SYNC_MAX_IDLE_SOURCES - 1U;
    }
    g->source_ids[g->source_count++] = sid;
    return evicted;
}

static void idle_guard_cancel_all(sync_idle_guard_t *g, bool mark_dead) {
    assert(g != NULL);
    _Static_assert(SYNC_MAX_IDLE_SOURCES == 32U, "max idle sources must be 32");

    guint ids[SYNC_MAX_IDLE_SOURCES];
    size_t count = 0U;
    pthread_mutex_lock(&g->mu);
    if (mark_dead) {
        g->alive = false;
    }
    g->event_pending = false;
    count = g->source_count;
    if (count > 0U) {
        memcpy(ids, g->source_ids, count * sizeof(guint));
        g->source_count = 0U;
    }
    pthread_mutex_unlock(&g->mu);

    for (size_t i = 0U; i < count && i < SYNC_MAX_IDLE_SOURCES; ++i) {
        if (ids[i] != 0U) {
            (void)g_source_remove(ids[i]);
        }
    }
}

static void destroy_event_idle(gpointer data) {
    assert(data != NULL);
    idle_event_ctx_t *ctx = (idle_event_ctx_t *)data;
    assert(ctx->guard != NULL);
    pthread_mutex_lock(&ctx->guard->mu);
    idle_guard_untrack_locked(ctx->guard, ctx->source_id);
    ctx->guard->event_pending = false;
    pthread_mutex_unlock(&ctx->guard->mu);
    idle_guard_unref(ctx->guard);
    free(ctx);
}

static gboolean dispatch_event_idle(gpointer data) {
    assert(data != NULL);
    idle_event_ctx_t *ctx = (idle_event_ctx_t *)data;
    assert(ctx->guard != NULL);

    pthread_mutex_lock(&ctx->guard->mu);
    const bool run = ctx->guard->alive;
    ctx->guard->event_pending = false;
    idle_guard_untrack_locked(ctx->guard, ctx->source_id);
    pthread_mutex_unlock(&ctx->guard->mu);

    if (run && ctx->cb != NULL) {
        ctx->cb(ctx->user_data);
    }
    return G_SOURCE_REMOVE;
}

static void destroy_merged_idle(gpointer data) {
    assert(data != NULL);
    idle_merged_ctx_t *ctx = (idle_merged_ctx_t *)data;
    assert(ctx->guard != NULL);
    pthread_mutex_lock(&ctx->guard->mu);
    idle_guard_untrack_locked(ctx->guard, ctx->source_id);
    pthread_mutex_unlock(&ctx->guard->mu);
    idle_guard_unref(ctx->guard);
    free(ctx->new_text);
    free(ctx);
}

static gboolean dispatch_merged_idle(gpointer data) {
    assert(data != NULL);
    idle_merged_ctx_t *ctx = (idle_merged_ctx_t *)data;
    assert(ctx->guard != NULL);

    pthread_mutex_lock(&ctx->guard->mu);
    const bool run = ctx->guard->alive;
    idle_guard_untrack_locked(ctx->guard, ctx->source_id);
    pthread_mutex_unlock(&ctx->guard->mu);

    if (run && ctx->cb != NULL) {
        ctx->cb(
            (ctx->new_text != NULL) ? ctx->new_text : "",
            ctx->new_len,
            ctx->had_conflict,
            (ctx->conflict_file[0] != '\0') ? ctx->conflict_file : NULL,
            ctx->user_data
        );
    }
    return G_SOURCE_REMOVE;
}

static void post_event_cb(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->paths.data_home[0] == '/');
    if (net->event_cb == NULL || net->idle_guard == NULL) {
        return;
    }

    sync_idle_guard_t *g = net->idle_guard;
    pthread_mutex_lock(&g->mu);
    if (!g->alive || g->event_pending) {
        pthread_mutex_unlock(&g->mu);
        return;
    }
    idle_event_ctx_t *ctx = (idle_event_ctx_t *)calloc(1U, sizeof(idle_event_ctx_t));
    if (ctx == NULL) {
        pthread_mutex_unlock(&g->mu);
        return;
    }
    g->refs++;
    g->event_pending = true;
    ctx->guard = g;
    ctx->cb = net->event_cb;
    ctx->user_data = net->user_data;
    const guint sid = g_idle_add_full(
        G_PRIORITY_DEFAULT_IDLE, dispatch_event_idle, ctx, destroy_event_idle
    );
    ctx->source_id = sid;
    const guint evicted = (sid != 0U) ? idle_guard_track_locked(g, sid) : 0U;
    pthread_mutex_unlock(&g->mu);

    if (evicted != 0U) {
        (void)g_source_remove(evicted);
    }
}

static void post_merged_cb(
    scratch_sync_net_t *net,
    const char *text,
    size_t len,
    bool had_conflict,
    const char *conflict_file
) {
    assert(net != NULL);
    assert(len <= SCRATCHSYNC_MAX_BUFFER_BYTES);
    if (net->merged_cb == NULL || net->idle_guard == NULL) {
        return;
    }
    idle_merged_ctx_t *ctx = (idle_merged_ctx_t *)calloc(1U, sizeof(idle_merged_ctx_t));
    if (ctx == NULL) {
        return;
    }
    ctx->new_text = (char *)malloc(len + 1U);
    if (ctx->new_text == NULL) {
        free(ctx);
        return;
    }
    if (len > 0U && text != NULL) {
        memcpy(ctx->new_text, text, len);
    }
    ctx->new_text[len] = '\0';
    ctx->new_len = len;
    ctx->had_conflict = had_conflict;
    if (conflict_file != NULL && conflict_file[0] != '\0') {
        (void)snprintf(ctx->conflict_file, sizeof(ctx->conflict_file), "%s", conflict_file);
    }
    ctx->cb = net->merged_cb;
    ctx->user_data = net->user_data;

    sync_idle_guard_t *g = net->idle_guard;
    pthread_mutex_lock(&g->mu);
    if (!g->alive) {
        pthread_mutex_unlock(&g->mu);
        free(ctx->new_text);
        free(ctx);
        return;
    }
    g->refs++;
    ctx->guard = g;
    const guint sid = g_idle_add_full(
        G_PRIORITY_DEFAULT_IDLE, dispatch_merged_idle, ctx, destroy_merged_idle
    );
    ctx->source_id = sid;
    const guint evicted = (sid != 0U) ? idle_guard_track_locked(g, sid) : 0U;
    pthread_mutex_unlock(&g->mu);

    if (evicted != 0U) {
        (void)g_source_remove(evicted);
    }
}

static void wake_worker_pipe(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);
    const int wfd = net->wake_pipe[1];
    if (wfd >= 0) {
        const uint8_t b = 1U;
        const ssize_t ignored = write(wfd, &b, 1U);
        (void)ignored;
    }
}

/* ==================== Framed Stream Socket I/O ==================== */

static int remaining_deadline_ms(uint64_t deadline_ms) {
    _Static_assert(SYNC_IO_TIMEOUT_MS > 0, "io timeout positive");
    const uint64_t now = now_mono_ms();
    if (now >= deadline_ms) {
        return 0;
    }
    const uint64_t rem = deadline_ms - now;
    return (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
}

static bool net_write_all(int fd, const uint8_t *buf, size_t len, int timeout_ms) {
    assert(fd >= 0);
    assert(buf != NULL || len == 0U);
    assert(timeout_ms > 0);

    const uint64_t deadline = now_mono_ms() + (uint64_t)timeout_ms;
    size_t off = 0U;
    for (size_t i = 0U; i < SYNC_MAX_IO_LOOPS && off < len; ++i) {
        const int rem_ms = remaining_deadline_ms(deadline);
        if (rem_ms <= 0) {
            return false;
        }
        struct pollfd pfd = { fd, POLLOUT, 0 };
        const int prc = poll(&pfd, 1U, rem_ms);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0) {
            return false;
        }
        const ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        off += (size_t)n;
    }
    return off == len;
}

static bool net_read_exact(int fd, uint8_t *buf, size_t len, int timeout_ms) {
    assert(fd >= 0);
    assert(buf != NULL || len == 0U);
    assert(timeout_ms > 0);

    const uint64_t deadline = now_mono_ms() + (uint64_t)timeout_ms;
    size_t off = 0U;
    for (size_t i = 0U; i < SYNC_MAX_IO_LOOPS && off < len; ++i) {
        const int rem_ms = remaining_deadline_ms(deadline);
        if (rem_ms <= 0) {
            return false;
        }
        struct pollfd pfd = { fd, POLLIN, 0 };
        const int prc = poll(&pfd, 1U, rem_ms);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0) {
            return false;
        }
        const ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        off += (size_t)n;
    }
    return off == len;
}

static bool write_outer_frame(int fd, const uint8_t *data, size_t len, bool is_handshake) {
    assert(fd >= 0);
    assert(data != NULL);

    const size_t min_len = is_handshake ? 1U : SCRATCHSYNC_MIN_TRANSPORT_BYTES;
    const size_t max_len = is_handshake
        ? SCRATCHSYNC_MAX_HANDSHAKE_BYTES
        : SCRATCHSYNC_MAX_TRANSPORT_BYTES;
    if (len < min_len || len > max_len) {
        return false;
    }
    const int timeout_ms = is_handshake ? SYNC_HANDSHAKE_TIMEOUT_MS : SYNC_IO_TIMEOUT_MS;
    uint8_t hdr[2];
    hdr[0] = (uint8_t)((len >> 8U) & 0xFFU);
    hdr[1] = (uint8_t)(len & 0xFFU);
    return net_write_all(fd, hdr, 2U, timeout_ms) && net_write_all(fd, data, len, timeout_ms);
}

static bool read_outer_frame_timeout(
    int fd,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len,
    bool is_handshake,
    int timeout_ms
) {
    assert(fd >= 0);
    assert(out != NULL);
    assert(out_len != NULL);

    *out_len = 0U;
    uint8_t hdr[2];
    if (!net_read_exact(fd, hdr, 2U, timeout_ms)) {
        return false;
    }
    const size_t len = ((size_t)hdr[0] << 8U) | (size_t)hdr[1];
    const size_t min_len = is_handshake ? 1U : SCRATCHSYNC_MIN_TRANSPORT_BYTES;
    const size_t max_len = is_handshake
        ? SCRATCHSYNC_MAX_HANDSHAKE_BYTES
        : SCRATCHSYNC_MAX_TRANSPORT_BYTES;
    if (len < min_len || len > max_len || len > out_cap) {
        return false;
    }
    if (!net_read_exact(fd, out, len, timeout_ms)) {
        return false;
    }
    *out_len = len;
    return true;
}

static bool read_outer_frame(
    int fd,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len,
    bool is_handshake
) {
    assert(fd >= 0);
    assert(out_len != NULL);
    const int timeout_ms = is_handshake ? SYNC_HANDSHAKE_TIMEOUT_MS : SYNC_IO_TIMEOUT_MS;
    return read_outer_frame_timeout(fd, out, out_cap, out_len, is_handshake, timeout_ms);
}

/* ==================== Minimal Bounded JSON Builder & Parser ==================== */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t max_cap;
    bool failed;
} sjbuf_t;

static void sjb_init(sjbuf_t *b, size_t init_cap, size_t max_cap) {
    assert(b != NULL);
    assert(init_cap > 0U && init_cap <= max_cap);

    b->data = (char *)malloc(init_cap);
    b->len = 0U;
    b->cap = (b->data != NULL) ? init_cap : 0U;
    b->max_cap = max_cap;
    b->failed = (b->data == NULL);
    if (b->data != NULL) {
        b->data[0] = '\0';
    }
}

static bool sjb_grow(sjbuf_t *b, size_t extra) {
    assert(b != NULL);
    assert(b->len <= b->cap);

    if (b->failed || extra > b->max_cap || b->len > b->max_cap - extra - 1U) {
        b->failed = true;
        return false;
    }
    const size_t needed = b->len + extra + 1U;
    if (needed <= b->cap) {
        return true;
    }
    size_t ncap = (b->cap > 0U) ? b->cap : 256U;
    for (size_t i = 0U; i < 32U && ncap < needed; ++i) {
        ncap = (ncap > b->max_cap / 2U) ? b->max_cap : (ncap * 2U);
    }
    char *next = (ncap >= needed) ? (char *)realloc(b->data, ncap) : NULL;
    if (next == NULL) {
        b->failed = true;
        return false;
    }
    b->data = next;
    b->cap = ncap;
    return true;
}

static void sjb_raw(sjbuf_t *b, const char *s, size_t n) {
    assert(b != NULL);
    assert(s != NULL || n == 0U);
    if (n == 0U || !sjb_grow(b, n)) {
        return;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void sjb_cstr(sjbuf_t *b, const char *s) {
    assert(b != NULL);
    assert(s != NULL);
    sjb_raw(b, s, strlen(s));
}

static void sjb_str(sjbuf_t *b, const char *s, size_t n) {
    assert(b != NULL);
    assert(s != NULL || n == 0U);

    sjb_raw(b, "\"", 1U);
    size_t i = 0U;
    for (size_t outer = 0U; outer <= n && i < n; ++outer) {
        const size_t run_start = i;
        while (i < n) {
            const unsigned char c = (unsigned char)s[i];
            if (c < 0x20U || c == '"' || c == '\\') {
                break;
            }
            i++;
        }
        if (i > run_start) {
            sjb_raw(b, s + run_start, i - run_start);
        }
        if (i >= n) {
            break;
        }
        const unsigned char c = (unsigned char)s[i++];
        if (c == '"' || c == '\\') {
            const char p[2] = { '\\', (char)c };
            sjb_raw(b, p, 2U);
        } else if (c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
            char m = 't';
            if (c == '\b') {
                m = 'b';
            } else if (c == '\f') {
                m = 'f';
            } else if (c == '\n') {
                m = 'n';
            } else if (c == '\r') {
                m = 'r';
            }
            const char p[2] = { '\\', m };
            sjb_raw(b, p, 2U);
        } else {
            char esc[8];
            const int w = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
            if (w == 6) {
                sjb_raw(b, esc, 6U);
            }
        }
    }
    sjb_raw(b, "\"", 1U);
}

static void sjb_free(sjbuf_t *b) {
    assert(b != NULL);
    assert(b->len <= b->cap || b->data == NULL);
    free(b->data);
    b->data = NULL;
    b->len = 0U;
    b->cap = 0U;
}

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
} sjp_t;

static void sjp_ws(sjp_t *p) {
    assert(p != NULL);
    assert(p->pos <= p->len);
    for (size_t i = 0U; i < SYNC_MAX_BUFFER_JSON && p->pos < p->len; ++i) {
        const char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            p->pos++;
        } else {
            break;
        }
    }
}

static bool sjp_chr(sjp_t *p, char expected) {
    assert(p != NULL);
    assert(p->pos <= p->len);
    sjp_ws(p);
    if (p->pos >= p->len || p->src[p->pos] != expected) {
        return false;
    }
    p->pos++;
    return true;
}

static int sjp_hex_val(char c) {
    _Static_assert(sizeof(char) == 1U, "char must be 1 byte");
    _Static_assert(SCRATCHSYNC_KEY_LEN == 32U, "key length must be 32");
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static bool sjp_hex4(const char *s, uint16_t *out) {
    assert(s != NULL);
    assert(out != NULL);
    unsigned int v = 0U;
    for (size_t i = 0U; i < 4U; ++i) {
        const int h = sjp_hex_val(s[i]);
        if (h < 0) {
            return false;
        }
        v = (v << 4U) | (unsigned int)h;
    }
    *out = (uint16_t)v;
    return true;
}

static bool sjp_emit_utf8_cp(uint32_t cp, sjbuf_t *dst) {
    assert(dst != NULL);
    assert(cp <= 0x10FFFFU);

    char tmp[4];
    if (cp < 0x80U) {
        tmp[0] = (char)cp;
        sjb_raw(dst, tmp, 1U);
    } else if (cp < 0x800U) {
        tmp[0] = (char)(0xC0U | (cp >> 6U));
        tmp[1] = (char)(0x80U | (cp & 0x3FU));
        sjb_raw(dst, tmp, 2U);
    } else if (cp < 0x10000U) {
        tmp[0] = (char)(0xE0U | (cp >> 12U));
        tmp[1] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
        tmp[2] = (char)(0x80U | (cp & 0x3FU));
        sjb_raw(dst, tmp, 3U);
    } else {
        tmp[0] = (char)(0xF0U | (cp >> 18U));
        tmp[1] = (char)(0x80U | ((cp >> 12U) & 0x3FU));
        tmp[2] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
        tmp[3] = (char)(0x80U | (cp & 0x3FU));
        sjb_raw(dst, tmp, 4U);
    }
    return !dst->failed;
}

static bool sjp_decode_esc(sjp_t *p, sjbuf_t *dst) {
    assert(p != NULL);
    assert(dst != NULL);

    if (p->pos >= p->len) {
        return false;
    }
    const char e = p->src[p->pos++];
    if (e == 'u') {
        uint16_t u1 = 0U;
        if (p->pos + 4U > p->len || !sjp_hex4(p->src + p->pos, &u1)) {
            return false;
        }
        p->pos += 4U;
        uint32_t cp = (uint32_t)u1;
        if (u1 >= 0xD800U && u1 <= 0xDBFFU && p->pos + 6U <= p->len
            && p->src[p->pos] == '\\' && p->src[p->pos + 1U] == 'u') {
            uint16_t u2 = 0U;
            if (sjp_hex4(p->src + p->pos + 2U, &u2) && u2 >= 0xDC00U && u2 <= 0xDFFFU) {
                p->pos += 6U;
                cp = 0x10000U + ((((uint32_t)u1 - 0xD800U) << 10U) | ((uint32_t)u2 - 0xDC00U));
            }
        }
        return sjp_emit_utf8_cp(cp, dst);
    }
    char out_c = '\0';
    if (e == '"' || e == '\\' || e == '/') {
        out_c = e;
    } else if (e == 'b') {
        out_c = '\b';
    } else if (e == 'f') {
        out_c = '\f';
    } else if (e == 'n') {
        out_c = '\n';
    } else if (e == 'r') {
        out_c = '\r';
    } else if (e == 't') {
        out_c = '\t';
    } else {
        return false;
    }
    sjb_raw(dst, &out_c, 1U);
    return !dst->failed;
}

static bool sjp_str_alloc(sjp_t *p, size_t max_len, char **out_str, size_t *out_len) {
    assert(p != NULL);
    assert(out_str != NULL);
    assert(out_len != NULL);

    *out_str = NULL;
    *out_len = 0U;
    if (!sjp_chr(p, '"')) {
        return false;
    }
    sjbuf_t dst;
    const size_t init_cap = (max_len + 1U < 256U) ? (max_len + 1U) : 256U;
    sjb_init(&dst, init_cap, max_len + 1U);
    for (size_t step = 0U; step < SYNC_MAX_BUFFER_JSON && p->pos < p->len; ++step) {
        const size_t run_start = p->pos;
        while (p->pos < p->len) {
            const unsigned char c = (unsigned char)p->src[p->pos];
            if (c < 0x20U || c == '"' || c == '\\') {
                break;
            }
            p->pos++;
        }
        if (p->pos > run_start) {
            sjb_raw(&dst, p->src + run_start, p->pos - run_start);
            if (dst.failed) {
                sjb_free(&dst);
                return false;
            }
        }
        if (p->pos >= p->len) {
            break;
        }
        const char c = p->src[p->pos++];
        if (c == '"') {
            if (dst.failed || dst.data == NULL) {
                sjb_free(&dst);
                return false;
            }
            *out_str = dst.data;
            *out_len = dst.len;
            return true;
        }
        if (c == '\\') {
            if (!sjp_decode_esc(p, &dst)) {
                sjb_free(&dst);
                return false;
            }
        } else {
            sjb_free(&dst);
            return false;
        }
    }
    sjb_free(&dst);
    return false;
}

static bool sjp_str_fixed(sjp_t *p, char *out, size_t out_cap) {
    assert(p != NULL);
    assert(out != NULL);
    assert(out_cap > 0U);

    char *tmp = NULL;
    size_t len = 0U;
    if (!sjp_str_alloc(p, out_cap - 1U, &tmp, &len)) {
        return false;
    }
    memcpy(out, tmp, len + 1U);
    free(tmp);
    return true;
}

static bool sjp_u64(sjp_t *p, uint64_t *out) {
    assert(p != NULL);
    assert(out != NULL);

    sjp_ws(p);
    if (p->pos >= p->len || !isdigit((unsigned char)p->src[p->pos])) {
        return false;
    }
    uint64_t val = 0U;
    size_t digits = 0U;
    for (size_t i = 0U; i < 32U && p->pos < p->len; ++i) {
        const char c = p->src[p->pos];
        if (!isdigit((unsigned char)c)) {
            break;
        }
        const uint64_t d = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - d) / 10U) {
            return false;
        }
        val = (val * 10U) + d;
        p->pos++;
        digits++;
    }
    if (digits == 0U) {
        return false;
    }
    *out = val;
    return true;
}

static bool sjp_bool(sjp_t *p, bool *out) {
    assert(p != NULL);
    assert(out != NULL);

    sjp_ws(p);
    if (p->pos + 4U <= p->len && memcmp(p->src + p->pos, "true", 4U) == 0) {
        p->pos += 4U;
        *out = true;
        return true;
    }
    if (p->pos + 5U <= p->len && memcmp(p->src + p->pos, "false", 5U) == 0) {
        p->pos += 5U;
        *out = false;
        return true;
    }
    return false;
}

static bool sjp_capture_balanced(sjp_t *p, char open_c, char close_c, char *out, size_t out_cap) {
    assert(p != NULL);
    assert(out != NULL);

    sjp_ws(p);
    if (p->pos >= p->len || p->src[p->pos] != open_c) {
        return false;
    }
    const size_t start = p->pos;
    size_t depth = 0U;
    bool in_str = false;
    bool esc = false;

    for (size_t i = 0U; i < SYNC_MAX_BUFFER_JSON && p->pos < p->len; ++i) {
        const char c = p->src[p->pos++];
        if (in_str) {
            esc = (!esc && c == '\\');
            in_str = (esc || c != '"');
        } else if (c == '"') {
            in_str = true;
        } else if (c == open_c) {
            depth++;
            if (depth > 16U) {
                return false;
            }
        } else if (c == close_c) {
            if (depth == 0U) {
                return false;
            }
            depth--;
            if (depth == 0U) {
                const size_t slice_len = p->pos - start;
                if (slice_len >= out_cap) {
                    return false;
                }
                memcpy(out, p->src + start, slice_len);
                out[slice_len] = '\0';
                return true;
            }
        }
    }
    return false;
}

static bool sjp_skip(sjp_t *p) {
    assert(p != NULL);
    assert(p->pos <= p->len);

    sjp_ws(p);
    if (p->pos >= p->len) {
        return false;
    }
    const char c = p->src[p->pos];
    if (c == '"') {
        char *tmp = NULL;
        size_t len = 0U;
        const bool ok = sjp_str_alloc(p, SYNC_MAX_BUFFER_JSON, &tmp, &len);
        free(tmp);
        return ok;
    }
    if (c == '{' || c == '[') {
        const char open_c = c;
        const char close_c = (c == '{') ? '}' : ']';
        size_t depth = 0U;
        bool in_str = false;
        bool esc = false;
        for (size_t i = 0U; i < SYNC_MAX_BUFFER_JSON && p->pos < p->len; ++i) {
            const char ch = p->src[p->pos++];
            if (in_str) {
                esc = (!esc && ch == '\\');
                in_str = (esc || ch != '"');
            } else if (ch == '"') {
                in_str = true;
            } else if (ch == open_c) {
                depth++;
                if (depth > 16U) {
                    return false;
                }
            } else if (ch == close_c) {
                depth--;
                if (depth == 0U) {
                    return true;
                }
            }
        }
        return false;
    }
    for (size_t i = 0U; i < 64U && p->pos < p->len; ++i) {
        const char ch = p->src[p->pos];
        if (ch == ',' || ch == '}' || ch == ']' || ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
            return i > 0U;
        }
        p->pos++;
    }
    return true;
}

static bool sjp_endpoint_array(
    sjp_t *p,
    char endpoints[SCRATCH_PEER_MAX_ENDPOINTS][SCRATCH_PEER_ENDPOINT_MAX],
    size_t *out_count
) {
    assert(p != NULL);
    assert(endpoints != NULL);
    assert(out_count != NULL);

    *out_count = 0U;
    if (!sjp_chr(p, '[')) {
        return false;
    }
    sjp_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return true;
    }
    for (size_t i = 0U; i < 64U; ++i) {
        char item[SCRATCH_PEER_ENDPOINT_MAX];
        if (!sjp_str_fixed(p, item, sizeof(item))) {
            return false;
        }
        if (*out_count < SCRATCH_PEER_MAX_ENDPOINTS) {
            (void)snprintf(endpoints[(*out_count)++], SCRATCH_PEER_ENDPOINT_MAX, "%s", item);
        }
        sjp_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        return sjp_chr(p, ']');
    }
    return false;
}

static bool sjp_name_array(sjp_t *p, name_list_t *list, size_t max_items) {
    assert(p != NULL);
    assert(list != NULL);

    list->count = 0U;
    if (!sjp_chr(p, '[')) {
        return false;
    }
    sjp_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return true;
    }
    for (size_t i = 0U; i < 256U; ++i) {
        char item[SYNC_ATTACH_NAME_MAX];
        if (!sjp_str_fixed(p, item, sizeof(item))) {
            return false;
        }
        if (list->count < max_items && list->count < SCRATCHSYNC_MAX_ATTACHMENTS_SESSION) {
            (void)snprintf(list->items[list->count++], SYNC_ATTACH_NAME_MAX, "%s", item);
        }
        sjp_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        return sjp_chr(p, ']');
    }
    return false;
}

static bool is_valid_canonical_hlc(const char *s) {
    _Static_assert(SCRATCHSYNC_HLC_MAX_LEN == 54U, "HLC len must be 54");
    if (s == NULL) {
        return false;
    }
    if (s[0] == '\0') {
        return true;
    }
    const size_t len = strnlen(s, SCRATCHSYNC_HLC_BUF_LEN);
    assert(len <= SCRATCHSYNC_HLC_BUF_LEN);
    if (len != SCRATCHSYNC_HLC_MAX_LEN || s[16] != '-' || s[21] != '-') {
        return false;
    }
    for (size_t i = 0U; i < SCRATCHSYNC_HLC_MAX_LEN; ++i) {
        if (i == 16U || i == 21U) {
            continue;
        }
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

static bool is_valid_sha256_hex_sync(const char *s) {
    _Static_assert(SCRATCHSYNC_KEY_LEN == 32U, "sha256 digest is 32 bytes");
    if (s == NULL) {
        return false;
    }
    const size_t len = strnlen(s, 65U);
    assert(len <= 65U);
    if (len != 64U) {
        return false;
    }
    for (size_t i = 0U; i < 64U; ++i) {
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

static bool sjp_ancestor_array(sjp_t *p, ancestor_list_t *list) {
    assert(p != NULL);
    assert(list != NULL);

    list->count = 0U;
    if (!sjp_chr(p, '[')) {
        return false;
    }
    sjp_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return true;
    }
    for (size_t i = 0U; i < 64U; ++i) {
        char item[80];
        if (!sjp_str_fixed(p, item, sizeof(item))) {
            return false;
        }
        if (list->count < SYNC_MAX_RECENT_ANCESTORS && is_valid_sha256_hex_sync(item)) {
            memcpy(list->hashes[list->count++], item, 65U);
        }
        sjp_ws(p);
        if (p->pos < p->len && p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        return sjp_chr(p, ']');
    }
    return false;
}

/* ==================== Version Vector & Base Store LCA Helpers ==================== */

typedef struct {
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    uint64_t counter;
} sync_vv_pair_t;

typedef struct {
    char sha[65];
    int64_t mtime_sec;
    long mtime_nsec;
} ancestor_meta_t;

static int compare_vv_pairs(const void *a, const void *b) {
    assert(a != NULL);
    assert(b != NULL);
    const sync_vv_pair_t *va = (const sync_vv_pair_t *)a;
    const sync_vv_pair_t *vb = (const sync_vv_pair_t *)b;
    return strcmp(va->peer_id, vb->peer_id);
}

static void upsert_vv_pair(
    sync_vv_pair_t *pairs,
    size_t *count,
    const char *peer_id,
    uint64_t val
) {
    assert(pairs != NULL);
    assert(count != NULL);
    if (peer_id == NULL || peer_id[0] == '\0' || val == 0U) {
        return;
    }
    for (size_t i = 0U; i < *count && i < 64U; ++i) {
        if (strcmp(pairs[i].peer_id, peer_id) == 0) {
            if (val > pairs[i].counter) {
                pairs[i].counter = val;
            }
            return;
        }
    }
    if (*count < 64U) {
        (void)snprintf(pairs[*count].peer_id, sizeof(pairs[*count].peer_id), "%s", peer_id);
        pairs[*count].counter = val;
        (*count)++;
    }
}

static bool parse_vv_pairs_into(const char *json, sync_vv_pair_t *pairs, size_t *count) {
    assert(pairs != NULL);
    assert(count != NULL);
    if (json == NULL || json[0] != '{') {
        return true;
    }
    const size_t len = strnlen(json, SCRATCH_VV_JSON_MAX);
    sjp_t p = { json, len, 0U };
    if (!sjp_chr(&p, '{')) {
        return false;
    }
    sjp_ws(&p);
    if (p.pos < p.len && p.src[p.pos] == '}') {
        p.pos++;
        return true;
    }
    for (size_t i = 0U; i < 64U; ++i) {
        char key[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
        uint64_t val = 0U;
        if (!sjp_str_fixed(&p, key, sizeof(key)) || !sjp_chr(&p, ':') || !sjp_u64(&p, &val)) {
            return false;
        }
        upsert_vv_pair(pairs, count, key, val);
        sjp_ws(&p);
        if (p.pos < p.len && p.src[p.pos] == ',') {
            p.pos++;
            continue;
        }
        return sjp_chr(&p, '}');
    }
    return false;
}

static bool serialize_vv_pairs(sync_vv_pair_t *pairs, size_t count, char *out, size_t out_cap) {
    assert(out != NULL);
    assert(out_cap >= 3U);
    if (count > 1U) {
        qsort(pairs, count, sizeof(pairs[0]), compare_vv_pairs);
    }
    sjbuf_t jb;
    const size_t icap = (out_cap < 256U) ? out_cap : 256U;
    sjb_init(&jb, icap, out_cap);
    sjb_cstr(&jb, "{");
    size_t emitted = 0U;
    for (size_t i = 0U; i < count && i < 64U; ++i) {
        if (pairs[i].counter == 0U) {
            continue;
        }
        if (emitted > 0U) {
            sjb_cstr(&jb, ",");
        }
        sjb_str(&jb, pairs[i].peer_id, strlen(pairs[i].peer_id));
        char num[32];
        const int n = snprintf(num, sizeof(num), ":%llu", (unsigned long long)pairs[i].counter);
        if (n <= 0 || (size_t)n >= sizeof(num)) {
            jb.failed = true;
            break;
        }
        sjb_raw(&jb, num, (size_t)n);
        emitted++;
    }
    sjb_cstr(&jb, "}");
    const bool ok = !jb.failed && jb.data != NULL && jb.len < out_cap;
    if (ok) {
        memcpy(out, jb.data, jb.len + 1U);
    }
    sjb_free(&jb);
    return ok;
}

static uint64_t extract_vv_counter(const char *vv_json, const char *peer_id) {
    assert(peer_id != NULL);
    assert(peer_id[0] != '\0');
    sync_vv_pair_t pairs[64];
    size_t count = 0U;
    (void)parse_vv_pairs_into(vv_json, pairs, &count);
    for (size_t i = 0U; i < count && i < 64U; ++i) {
        if (strcmp(pairs[i].peer_id, peer_id) == 0) {
            return pairs[i].counter;
        }
    }
    return 0U;
}

static void bump_vv_json_local(const char *peer_id, char *vv_json, size_t cap) {
    assert(peer_id != NULL);
    assert(vv_json != NULL);
    sync_vv_pair_t pairs[64];
    size_t count = 0U;
    (void)parse_vv_pairs_into(vv_json, pairs, &count);
    bool found = false;
    for (size_t i = 0U; i < count && i < 64U; ++i) {
        if (strcmp(pairs[i].peer_id, peer_id) == 0) {
            if (pairs[i].counter < UINT64_MAX) {
                pairs[i].counter++;
            }
            found = true;
            break;
        }
    }
    if (!found) {
        upsert_vv_pair(pairs, &count, peer_id, 1U);
    }
    (void)serialize_vv_pairs(pairs, count, vv_json, cap);
}

static void merge_vv_json_max(const char *vv_a, const char *vv_b, char *out, size_t cap) {
    assert(out != NULL);
    assert(cap >= 3U);
    sync_vv_pair_t pairs[64];
    size_t count = 0U;
    (void)parse_vv_pairs_into(vv_a, pairs, &count);
    (void)parse_vv_pairs_into(vv_b, pairs, &count);
    if (!serialize_vv_pairs(pairs, count, out, cap)) {
        (void)snprintf(out, cap, "{}");
    }
}

static int compare_ancestor_newest_first(const void *a, const void *b) {
    assert(a != NULL);
    assert(b != NULL);
    const ancestor_meta_t *aa = (const ancestor_meta_t *)a;
    const ancestor_meta_t *ab = (const ancestor_meta_t *)b;
    if (aa->mtime_sec != ab->mtime_sec) {
        return (aa->mtime_sec > ab->mtime_sec) ? -1 : 1;
    }
    if (aa->mtime_nsec != ab->mtime_nsec) {
        return (aa->mtime_nsec > ab->mtime_nsec) ? -1 : 1;
    }
    return strcmp(aa->sha, ab->sha);
}

static void list_recent_ancestors(const char *base_store_dir, ancestor_list_t *out) {
    assert(base_store_dir != NULL);
    assert(out != NULL);

    out->count = 0U;
    const int dirfd = open(base_store_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return;
    }
    DIR *dir = fdopendir(dirfd);
    if (dir == NULL) {
        (void)close(dirfd);
        return;
    }
    ancestor_meta_t *items = (ancestor_meta_t *)calloc(SYNC_MAX_BASE_SCAN, sizeof(ancestor_meta_t));
    size_t found = 0U;
    for (size_t i = 0U; items != NULL && i < SYNC_MAX_BASE_SCAN; ++i) {
        const struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            break;
        }
        if (strlen(ent->d_name) != 68U || strcmp(ent->d_name + 64, ".txt") != 0) {
            continue;
        }
        char sha[65];
        memcpy(sha, ent->d_name, 64U);
        sha[64] = '\0';
        struct stat st;
        if (!is_valid_sha256_hex_sync(sha)
            || fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0
            || !S_ISREG(st.st_mode)) {
            continue;
        }
        memcpy(items[found].sha, sha, 65U);
        items[found].mtime_sec = (int64_t)st.st_mtim.tv_sec;
        items[found].mtime_nsec = st.st_mtim.tv_nsec;
        found++;
    }
    (void)closedir(dir);
    if (items != NULL) {
        if (found > 1U) {
            qsort(items, found, sizeof(items[0]), compare_ancestor_newest_first);
        }
        const size_t limit = (found < SYNC_MAX_RECENT_ANCESTORS) ? found : SYNC_MAX_RECENT_ANCESTORS;
        for (size_t i = 0U; i < limit; ++i) {
            memcpy(out->hashes[out->count++], items[i].sha, 65U);
        }
        free(items);
    }
}

static bool load_base_by_sha256(
    const char *base_store_dir,
    const char *sha_hex,
    char **out_text,
    size_t *out_len
) {
    assert(base_store_dir != NULL);
    assert(out_text != NULL);
    assert(out_len != NULL);

    *out_text = NULL;
    *out_len = 0U;
    if (!is_valid_sha256_hex_sync(sha_hex)) {
        return false;
    }
    const int dirfd = open(base_store_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return false;
    }
    struct stat dst;
    if (fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode)
        || dst.st_uid != geteuid() || ((dst.st_mode & 0077U) != 0U)) {
        (void)close(dirfd);
        return false;
    }
    char fname[80];
    const int fn = snprintf(fname, sizeof(fname), "%s.txt", sha_hex);
    const int fd = (fn == 68) ? openat(dirfd, fname, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) : -1;
    (void)close(dirfd);
    if (fd < 0) {
        return false;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_uid != geteuid()
        || fst.st_size < 0 || (uint64_t)fst.st_size > SCRATCHSYNC_MAX_BUFFER_BYTES) {
        (void)close(fd);
        return false;
    }
    const size_t total = (size_t)fst.st_size;
    char *buf = (char *)malloc(total + 1U);
    if (buf == NULL) {
        (void)close(fd);
        return false;
    }
    size_t got = 0U;
    for (size_t i = 0U; i < SYNC_MAX_IO_LOOPS && got < total; ++i) {
        const ssize_t r = read(fd, buf + got, total - got);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            break;
        }
        got += (size_t)r;
    }
    (void)close(fd);
    if (got != total) {
        free(buf);
        return false;
    }
    buf[total] = '\0';
    *out_text = buf;
    *out_len = total;
    return true;
}

static void serialize_ancestors_json(
    const ancestor_list_t *anc,
    char *out,
    size_t out_cap
) {
    assert(out != NULL);
    assert(out_cap >= 3U);

    sjbuf_t jb;
    const size_t icap = (out_cap < 256U) ? out_cap : 256U;
    sjb_init(&jb, icap, out_cap);
    sjb_cstr(&jb, "[");
    if (anc != NULL) {
        for (size_t i = 0U; i < anc->count && i < SYNC_MAX_RECENT_ANCESTORS; ++i) {
            if (i > 0U) {
                sjb_cstr(&jb, ",");
            }
            sjb_str(&jb, anc->hashes[i], strlen(anc->hashes[i]));
        }
    }
    sjb_cstr(&jb, "]");
    if (!jb.failed && jb.data != NULL && jb.len < out_cap) {
        memcpy(out, jb.data, jb.len + 1U);
    } else {
        (void)snprintf(out, out_cap, "[]");
    }
    sjb_free(&jb);
}

static void prepend_peer_base_ancestor(
    const scratch_peer_store_t *store,
    const char *remote_peer_id,
    ancestor_list_t *anc
) {
    assert(store != NULL);
    assert(anc != NULL);

    if (remote_peer_id == NULL || remote_peer_id[0] == '\0') {
        return;
    }
    char sha[65] = { 0 };
    if (scratch_peer_store_load_peer_base_sha(store, remote_peer_id, sha) != SCRATCH_PEER_OK
        || sha[0] == '\0') {
        return;
    }
    for (size_t i = 0U; i < anc->count && i < SYNC_MAX_RECENT_ANCESTORS; ++i) {
        if (strcmp(anc->hashes[i], sha) == 0) {
            return;
        }
    }
    const size_t move_n = (anc->count < SYNC_MAX_RECENT_ANCESTORS)
        ? anc->count : (SYNC_MAX_RECENT_ANCESTORS - 1U);
    if (move_n > 0U) {
        memmove(&anc->hashes[1], &anc->hashes[0], move_n * sizeof(anc->hashes[0]));
    }
    memcpy(anc->hashes[0], sha, 65U);
    if (anc->count < SYNC_MAX_RECENT_ANCESTORS) {
        anc->count++;
    }
}

static void resolve_lca_base(
    const scratch_peer_store_t *store,
    const ancestor_list_t *local_ancestors,
    const ancestor_list_t *remote_ancestors,
    char **out_base,
    size_t *out_len
) {
    assert(store != NULL);
    assert(out_base != NULL);
    assert(out_len != NULL);

    *out_base = NULL;
    *out_len = 0U;
    if (local_ancestors == NULL || remote_ancestors == NULL
        || local_ancestors->count == 0U || remote_ancestors->count == 0U) {
        return;
    }
    char local_json[2048];
    char remote_json[2048];
    serialize_ancestors_json(local_ancestors, local_json, sizeof(local_json));
    serialize_ancestors_json(remote_ancestors, remote_json, sizeof(remote_json));

    char lca_sha[65] = { 0 };
    if (scratchsync_select_lca_json(local_json, remote_json, lca_sha, sizeof(lca_sha)) == SCRATCHSYNC_OK
        && lca_sha[0] != '\0') {
        (void)load_base_by_sha256(store->base_store_dir, lca_sha, out_base, out_len);
    }
}

/* ==================== SSY1 Transport Framing with Rekey ==================== */

static bool send_sync_frame(
    sync_wire_ctx_t *w,
    uint8_t msg_type,
    uint16_t flags,
    const uint8_t *payload,
    size_t payload_len
) {
    assert(w != NULL);
    assert(w->h != NULL && w->fd >= 0 && w->cipher != NULL);

    if (msg_type != SCRATCHSYNC_MSG_REKEY && msg_type != SCRATCHSYNC_MSG_BYE
        && scratchsync_needs_rekey(w->h) == 1) {
        size_t rk_len = 0U;
        if (scratchsync_encrypt_ssy1_frame(
                w->h, SCRATCHSYNC_MSG_REKEY, 0U, NULL, 0U,
                w->cipher, SCRATCHSYNC_MAX_TRANSPORT_BYTES, &rk_len) != SCRATCHSYNC_OK
            || !write_outer_frame(w->fd, w->cipher, rk_len, false)
            || scratchsync_rekey_outgoing(w->h) != SCRATCHSYNC_OK) {
            return false;
        }
    }
    size_t c_len = 0U;
    const int32_t rc = scratchsync_encrypt_ssy1_frame(
        w->h, msg_type, flags, payload, payload_len,
        w->cipher, SCRATCHSYNC_MAX_TRANSPORT_BYTES, &c_len
    );
    return (rc == SCRATCHSYNC_OK) && write_outer_frame(w->fd, w->cipher, c_len, false);
}

static bool recv_sync_frame(
    sync_wire_ctx_t *w,
    uint8_t *out_type,
    uint16_t *out_flags,
    uint8_t *out_payload,
    size_t out_cap,
    size_t *out_len
) {
    assert(w != NULL);
    assert(w->h != NULL && w->fd >= 0 && w->cipher != NULL);
    assert(out_type != NULL && out_flags != NULL && out_len != NULL);

    for (size_t step = 0U; step < SYNC_MAX_REKEY_STEPS; ++step) {
        size_t c_len = 0U;
        if (!read_outer_frame(w->fd, w->cipher, SCRATCHSYNC_MAX_TRANSPORT_BYTES, &c_len, false)) {
            return false;
        }
        uint64_t seq = 0U;
        if (scratchsync_decrypt_ssy1_frame(
                w->h, w->cipher, c_len, out_type, out_flags, &seq, out_payload, out_cap, out_len) != SCRATCHSYNC_OK) {
            return false;
        }
        if (*out_type == SCRATCHSYNC_MSG_REKEY) {
            if (scratchsync_rekey_incoming(w->h) != SCRATCHSYNC_OK) {
                return false;
            }
            continue;
        }
        return true;
    }
    return false;
}

/* ==================== Wire Message Encode / Decode ==================== */

static bool send_hello_msg(
    sync_wire_ctx_t *w,
    const char *peer_id,
    const char *device_name
) {
    assert(w != NULL);
    assert(peer_id != NULL);

    sjbuf_t jb;
    sjb_init(&jb, 256U, 1024U);
    sjb_cstr(&jb, "{\"name\":");
    const char *name = (device_name != NULL && device_name[0] != '\0') ? device_name : "scratchbuf";
    sjb_str(&jb, name, strnlen(name, SCRATCH_PEER_NAME_MAX - 1U));
    sjb_cstr(&jb, ",\"peer_id\":");
    sjb_str(&jb, peer_id, strlen(peer_id));
    sjb_cstr(&jb, ",\"protocol_version\":1}");
    const bool ok = !jb.failed && send_sync_frame(
        w, SCRATCHSYNC_MSG_HELLO, 0U, (const uint8_t *)jb.data, jb.len
    );
    sjb_free(&jb);
    return ok;
}

static bool recv_hello_msg(
    sync_wire_ctx_t *w,
    const char *expected_peer_id,
    char *out_remote_name,
    size_t name_cap
) {
    assert(w != NULL);
    assert(expected_peer_id != NULL);

    uint8_t buf[2048];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    if (!recv_sync_frame(w, &mtype, &flags, buf, sizeof(buf) - 1U, &len)
        || mtype != SCRATCHSYNC_MSG_HELLO) {
        return false;
    }
    buf[len] = 0U;
    sjp_t p = { (const char *)buf, len, 0U };
    if (!sjp_chr(&p, '{')) {
        return false;
    }
    char got_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN] = { 0 };
    uint64_t proto = 0U;
    for (size_t i = 0U; i < 16U; ++i) {
        char key[32];
        if (!sjp_str_fixed(&p, key, sizeof(key)) || !sjp_chr(&p, ':')) {
            return false;
        }
        bool field_ok = true;
        if (strcmp(key, "peer_id") == 0) {
            field_ok = sjp_str_fixed(&p, got_id, sizeof(got_id));
        } else if (strcmp(key, "name") == 0 && out_remote_name != NULL && name_cap > 1U) {
            field_ok = sjp_str_fixed(&p, out_remote_name, name_cap);
        } else if (strcmp(key, "protocol_version") == 0) {
            field_ok = sjp_u64(&p, &proto);
        } else {
            field_ok = sjp_skip(&p);
        }
        if (!field_ok) {
            return false;
        }
        sjp_ws(&p);
        if (p.pos < p.len && p.src[p.pos] == ',') {
            p.pos++;
            continue;
        }
        return sjp_chr(&p, '}') && (strcmp(got_id, expected_peer_id) == 0) && (proto == 1U);
    }
    return false;
}

static void list_local_attachments(const char *attach_dir, name_list_t *out) {
    assert(attach_dir != NULL);
    assert(out != NULL);

    out->count = 0U;
    DIR *dir = opendir(attach_dir);
    if (dir == NULL) {
        return;
    }
    for (size_t i = 0U; i < SYNC_MAX_ATTACH_SCAN; ++i) {
        const struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            break;
        }
        const size_t nlen = strlen(ent->d_name);
        if (nlen < SYNC_ATTACH_NAME_MAX
            && scratchsync_validate_attachment_name(ent->d_name) == 1
            && out->count < SCRATCHSYNC_MAX_ATTACHMENTS_SESSION) {
            memcpy(out->items[out->count++], ent->d_name, nlen + 1U);
        }
    }
    (void)closedir(dir);
}

static void append_ancestors_json(sjbuf_t *jb, const ancestor_list_t *ancestors) {
    assert(jb != NULL);
    _Static_assert(SYNC_MAX_RECENT_ANCESTORS == 16U, "max recent ancestors must be 16");
    sjb_cstr(jb, "[");
    if (ancestors != NULL) {
        for (size_t i = 0U; i < ancestors->count && i < SYNC_MAX_RECENT_ANCESTORS; ++i) {
            if (i > 0U) {
                sjb_cstr(jb, ",");
            }
            sjb_str(jb, ancestors->hashes[i], strlen(ancestors->hashes[i]));
        }
    }
    sjb_cstr(jb, "]");
}

static bool send_offer_msg(
    sync_wire_ctx_t *w,
    const char *vv_json,
    const char *hlc,
    const char *sha256_hex,
    const name_list_t *attachments,
    const ancestor_list_t *ancestors
) {
    assert(w != NULL);
    assert(sha256_hex != NULL);
    assert(attachments != NULL);

    sjbuf_t jb;
    sjb_init(&jb, 512U, SYNC_MAX_CTRL_JSON);
    sjb_cstr(&jb, "{\"attachments\":[");
    for (size_t i = 0U; i < attachments->count; ++i) {
        if (i > 0U) {
            sjb_cstr(&jb, ",");
        }
        sjb_str(&jb, attachments->items[i], strlen(attachments->items[i]));
    }
    sjb_cstr(&jb, "],\"hlc\":");
    const char *hlc_s = (hlc != NULL) ? hlc : "";
    sjb_str(&jb, hlc_s, strnlen(hlc_s, SCRATCHSYNC_HLC_MAX_LEN));
    sjb_cstr(&jb, ",\"recent_ancestors\":");
    append_ancestors_json(&jb, ancestors);
    sjb_cstr(&jb, ",\"state_sha256\":");
    sjb_str(&jb, sha256_hex, strlen(sha256_hex));
    sjb_cstr(&jb, ",\"vv\":");
    sjb_cstr(&jb, (vv_json != NULL && vv_json[0] == '{') ? vv_json : "{}");
    sjb_cstr(&jb, "}");
    const bool ok = !jb.failed && send_sync_frame(
        w, SCRATCHSYNC_MSG_SYNC_OFFER, 0U, (const uint8_t *)jb.data, jb.len
    );
    sjb_free(&jb);
    return ok;
}

static bool parse_offer_json(const char *json, size_t len, wire_offer_t *out) {
    assert(json != NULL);
    assert(out != NULL);

    sjp_t p = { json, len, 0U };
    if (!sjp_chr(&p, '{')) {
        return false;
    }
    for (size_t i = 0U; i < 16U; ++i) {
        char key[32];
        if (!sjp_str_fixed(&p, key, sizeof(key)) || !sjp_chr(&p, ':')) {
            return false;
        }
        bool ok = true;
        if (strcmp(key, "state_sha256") == 0) {
            ok = sjp_str_fixed(&p, out->state_sha256, sizeof(out->state_sha256));
        } else if (strcmp(key, "vv") == 0) {
            ok = sjp_capture_balanced(&p, '{', '}', out->vv_json, sizeof(out->vv_json));
        } else if (strcmp(key, "hlc") == 0) {
            char hbuf[128];
            ok = sjp_str_fixed(&p, hbuf, sizeof(hbuf));
            if (ok && hbuf[0] != '\0' && is_valid_canonical_hlc(hbuf)) {
                memcpy(out->hlc, hbuf, SCRATCHSYNC_HLC_BUF_LEN);
            } else if (ok) {
                out->hlc[0] = '\0';
            }
        } else if (strcmp(key, "attachments") == 0) {
            ok = sjp_name_array(&p, &out->attachments, SCRATCHSYNC_MAX_ATTACHMENTS_SESSION);
        } else if (strcmp(key, "recent_ancestors") == 0) {
            ok = sjp_ancestor_array(&p, &out->recent_ancestors);
        } else {
            ok = sjp_skip(&p);
        }
        if (!ok) {
            return false;
        }
        sjp_ws(&p);
        if (p.pos < p.len && p.src[p.pos] == ',') {
            p.pos++;
            continue;
        }
        return sjp_chr(&p, '}');
    }
    return false;
}

static bool recv_offer_msg(sync_wire_ctx_t *w, wire_offer_t *out) {
    assert(w != NULL);
    assert(out != NULL);

    memset(out, 0, sizeof(*out));
    (void)snprintf(out->vv_json, sizeof(out->vv_json), "{}");

    uint8_t *buf = (uint8_t *)malloc(SYNC_MAX_CTRL_JSON);
    if (buf == NULL) {
        return false;
    }
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    bool ok = recv_sync_frame(w, &mtype, &flags, buf, SYNC_MAX_CTRL_JSON - 1U, &len)
        && mtype == SCRATCHSYNC_MSG_SYNC_OFFER;
    if (ok) {
        buf[len] = 0U;
        ok = parse_offer_json((const char *)buf, len, out);
    }
    free(buf);
    return ok;
}

static bool send_request_msg(sync_wire_ctx_t *w, const wire_request_t *req) {
    assert(w != NULL);
    assert(req != NULL);

    sjbuf_t jb;
    sjb_init(&jb, 512U, SYNC_MAX_CTRL_JSON);
    sjb_cstr(&jb, "{\"want_attachments\":[");
    for (size_t i = 0U; i < req->want_attachments.count; ++i) {
        if (i > 0U) {
            sjb_cstr(&jb, ",");
        }
        sjb_str(&jb, req->want_attachments.items[i], strlen(req->want_attachments.items[i]));
    }
    sjb_cstr(&jb, "],\"want_buffer\":");
    sjb_cstr(&jb, req->want_buffer ? "true}" : "false}");
    const bool ok = !jb.failed && send_sync_frame(
        w, SCRATCHSYNC_MSG_SYNC_REQUEST, 0U, (const uint8_t *)jb.data, jb.len
    );
    sjb_free(&jb);
    return ok;
}

static bool parse_request_json(const char *json, size_t len, wire_request_t *out) {
    assert(json != NULL);
    assert(out != NULL);

    sjp_t p = { json, len, 0U };
    if (!sjp_chr(&p, '{')) {
        return false;
    }
    for (size_t i = 0U; i < 16U; ++i) {
        char key[32];
        if (!sjp_str_fixed(&p, key, sizeof(key)) || !sjp_chr(&p, ':')) {
            return false;
        }
        bool ok = true;
        if (strcmp(key, "want_buffer") == 0) {
            ok = sjp_bool(&p, &out->want_buffer);
        } else if (strcmp(key, "want_attachments") == 0) {
            ok = sjp_name_array(&p, &out->want_attachments, SCRATCHSYNC_MAX_ATTACHMENTS_SESSION);
        } else {
            ok = sjp_skip(&p);
        }
        if (!ok) {
            return false;
        }
        sjp_ws(&p);
        if (p.pos < p.len && p.src[p.pos] == ',') {
            p.pos++;
            continue;
        }
        return sjp_chr(&p, '}');
    }
    return false;
}

static bool recv_request_msg(sync_wire_ctx_t *w, wire_request_t *out) {
    assert(w != NULL);
    assert(out != NULL);

    memset(out, 0, sizeof(*out));
    uint8_t *buf = (uint8_t *)malloc(SYNC_MAX_CTRL_JSON);
    if (buf == NULL) {
        return false;
    }
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    bool ok = recv_sync_frame(w, &mtype, &flags, buf, SYNC_MAX_CTRL_JSON - 1U, &len)
        && mtype == SCRATCHSYNC_MSG_SYNC_REQUEST;
    if (ok) {
        buf[len] = 0U;
        ok = parse_request_json((const char *)buf, len, out);
    }
    free(buf);
    return ok;
}

static bool send_buffer_msg(
    sync_wire_ctx_t *w,
    const char *vv_json,
    const char *hlc,
    const char *text,
    size_t text_len,
    const ancestor_list_t *ancestors
) {
    assert(w != NULL);
    assert(text_len <= SCRATCHSYNC_MAX_BUFFER_BYTES);

    sjbuf_t jb;
    sjb_init(&jb, text_len + 1536U, SYNC_MAX_BUFFER_JSON);
    sjb_cstr(&jb, "{\"hlc\":");
    const char *hlc_s = (hlc != NULL) ? hlc : "";
    sjb_str(&jb, hlc_s, strnlen(hlc_s, SCRATCHSYNC_HLC_MAX_LEN));
    sjb_cstr(&jb, ",\"recent_ancestors\":");
    append_ancestors_json(&jb, ancestors);
    sjb_cstr(&jb, ",\"text\":");
    sjb_str(&jb, (text != NULL) ? text : "", text_len);
    sjb_cstr(&jb, ",\"vv\":");
    sjb_cstr(&jb, (vv_json != NULL && vv_json[0] == '{') ? vv_json : "{}");
    sjb_cstr(&jb, "}");
    if (jb.failed || jb.data == NULL) {
        sjb_free(&jb);
        return false;
    }
    bool ok = true;
    size_t off = 0U;
    for (size_t chunk = 0U; chunk < SYNC_MAX_BUFFER_CHUNKS; ++chunk) {
        const size_t rem = jb.len - off;
        const size_t n = (rem > SYNC_CHUNK_BYTES) ? SYNC_CHUNK_BYTES : rem;
        const bool is_final = (off + n >= jb.len);
        const uint16_t flags = is_final ? 0x0002U : 0x0001U;
        if (!send_sync_frame(w, SCRATCHSYNC_MSG_SYNC_BUFFER, flags, (const uint8_t *)(jb.data + off), n)) {
            ok = false;
            break;
        }
        off += n;
        if (is_final) {
            break;
        }
    }
    sjb_free(&jb);
    return ok && off > 0U;
}

static bool parse_buffer_json(const char *json, size_t len, wire_buffer_t *out) {
    assert(json != NULL);
    assert(out != NULL);

    memset(out, 0, sizeof(*out));
    (void)snprintf(out->vv_json, sizeof(out->vv_json), "{}");
    sjp_t p = { json, len, 0U };
    if (!sjp_chr(&p, '{')) {
        return false;
    }
    bool has_text = false;
    for (size_t i = 0U; i < 16U; ++i) {
        char key[32];
        if (!sjp_str_fixed(&p, key, sizeof(key)) || !sjp_chr(&p, ':')) {
            break;
        }
        bool ok = true;
        if (strcmp(key, "text") == 0) {
            free(out->text);
            out->text = NULL;
            ok = sjp_str_alloc(&p, SCRATCHSYNC_MAX_BUFFER_BYTES, &out->text, &out->text_len);
            has_text = ok;
        } else if (strcmp(key, "vv") == 0) {
            ok = sjp_capture_balanced(&p, '{', '}', out->vv_json, sizeof(out->vv_json));
        } else if (strcmp(key, "hlc") == 0) {
            char hbuf[128];
            ok = sjp_str_fixed(&p, hbuf, sizeof(hbuf));
            if (ok && hbuf[0] != '\0' && is_valid_canonical_hlc(hbuf)) {
                memcpy(out->hlc, hbuf, SCRATCHSYNC_HLC_BUF_LEN);
            } else if (ok) {
                out->hlc[0] = '\0';
            }
        } else if (strcmp(key, "recent_ancestors") == 0) {
            ok = sjp_ancestor_array(&p, &out->recent_ancestors);
        } else {
            ok = sjp_skip(&p);
        }
        if (!ok) {
            break;
        }
        sjp_ws(&p);
        if (p.pos < p.len && p.src[p.pos] == ',') {
            p.pos++;
            continue;
        }
        if (sjp_chr(&p, '}') && has_text) {
            return true;
        }
        break;
    }
    free(out->text);
    out->text = NULL;
    return false;
}

static bool recv_buffer_msg(sync_wire_ctx_t *w, wire_buffer_t *out) {
    assert(w != NULL);
    assert(out != NULL);

    sjbuf_t assembled;
    sjb_init(&assembled, 4096U, SYNC_MAX_BUFFER_JSON);
    uint8_t *chunk = (uint8_t *)malloc(SCRATCHSYNC_MAX_TRANSPORT_BYTES);
    if (chunk == NULL || assembled.failed) {
        free(chunk);
        sjb_free(&assembled);
        return false;
    }
    bool done = false;
    for (size_t i = 0U; i < SYNC_MAX_BUFFER_CHUNKS; ++i) {
        uint8_t mtype = 0U;
        uint16_t flags = 0U;
        size_t clen = 0U;
        if (!recv_sync_frame(w, &mtype, &flags, chunk, SCRATCHSYNC_MAX_TRANSPORT_BYTES, &clen)
            || mtype != SCRATCHSYNC_MSG_SYNC_BUFFER) {
            break;
        }
        sjb_raw(&assembled, (const char *)chunk, clen);
        if (assembled.failed) {
            break;
        }
        if ((flags & 0x0002U) != 0U || flags == 0U) {
            done = true;
            break;
        }
    }
    free(chunk);
    const bool ok = done && parse_buffer_json(assembled.data, assembled.len, out);
    sjb_free(&assembled);
    return ok;
}

static bool send_ack_msg(sync_wire_ctx_t *w, const char *sha256_hex, const char *vv_json) {
    assert(w != NULL);
    assert(sha256_hex != NULL);

    sjbuf_t jb;
    sjb_init(&jb, 256U, SCRATCH_VV_JSON_MAX + 256U);
    sjb_cstr(&jb, "{\"state_sha256\":");
    sjb_str(&jb, sha256_hex, strlen(sha256_hex));
    sjb_cstr(&jb, ",\"vv\":");
    sjb_cstr(&jb, (vv_json != NULL && vv_json[0] == '{') ? vv_json : "{}");
    sjb_cstr(&jb, "}");
    const bool ok = !jb.failed && send_sync_frame(
        w, SCRATCHSYNC_MSG_SYNC_ACK, 0U, (const uint8_t *)jb.data, jb.len
    );
    sjb_free(&jb);
    return ok;
}

/* ==================== Pull-Only Attachment Exchange ==================== */

static int open_att_tmp_at(int dirfd, char tmp_name[32]) {
    assert(dirfd >= 0);
    assert(tmp_name != NULL);

    uint8_t rnd[SCRATCHSYNC_KEY_LEN];
    char hex16[17];
    for (size_t attempt = 0U; attempt < SYNC_MAX_TMP_TRIES; ++attempt) {
        if (scratchsync_random_bytes_32(rnd) != SCRATCHSYNC_OK) {
            return -1;
        }
        sync_bytes_to_hex(rnd, 8U, hex16, sizeof(hex16));
        sync_secure_zero(rnd, sizeof(rnd));
        const int n = snprintf(tmp_name, 32U, ".att.%s.tmp", hex16);
        if (n < 0 || (size_t)n >= 32U) {
            return -1;
        }
        const int fd = openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600U);
        if (fd >= 0) {
            return fd;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }
    return -1;
}

static bool atomic_write_attachment(
    const char *attach_dir,
    const char *name,
    const uint8_t *data,
    size_t len
) {
    assert(attach_dir != NULL);
    assert(name != NULL);

    if (scratchsync_validate_attachment_name(name) != 1 || len > SCRATCHSYNC_MAX_ATTACHMENT_BYTES) {
        return false;
    }
    (void)mkdir(attach_dir, 0700U);
    const int dirfd = open(attach_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return false;
    }
    struct stat dst;
    if (fstat(dirfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != geteuid()) {
        (void)close(dirfd);
        return false;
    }
    char tmp_name[32];
    const int fd = open_att_tmp_at(dirfd, tmp_name);
    if (fd < 0) {
        (void)close(dirfd);
        return false;
    }
    size_t off = 0U;
    for (size_t i = 0U; i < SYNC_MAX_IO_LOOPS && off < len; ++i) {
        const ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) {
            continue;
        }
        if (w < 0) {
            break;
        }
        off += (size_t)w;
    }
    const bool ok = (off == len) && (fsync(fd) == 0);
    const int crc = close(fd);
    if (!ok || crc != 0 || renameat(dirfd, tmp_name, dirfd, name) != 0) {
        (void)unlinkat(dirfd, tmp_name, 0);
        (void)close(dirfd);
        return false;
    }
    (void)fsync(dirfd);
    (void)close(dirfd);
    return true;
}

static size_t compute_attachment_dir_bytes(const char *attach_dir) {
    assert(attach_dir != NULL);
    _Static_assert(SCRATCHSYNC_MAX_ATTACHMENT_QUOTA > 0U, "quota must be positive");

    const int dirfd = open(attach_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return 0U;
    }
    DIR *dir = fdopendir(dirfd);
    if (dir == NULL) {
        (void)close(dirfd);
        return 0U;
    }
    size_t total = 0U;
    for (size_t i = 0U; i < SYNC_MAX_ATTACH_SCAN; ++i) {
        const struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            break;
        }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        struct stat st;
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0
            && S_ISREG(st.st_mode) && st.st_size > 0) {
            const uint64_t sz = (uint64_t)st.st_size;
            if (sz >= (uint64_t)(SCRATCHSYNC_MAX_ATTACHMENT_QUOTA - total)) {
                total = SCRATCHSYNC_MAX_ATTACHMENT_QUOTA;
                break;
            }
            total += (size_t)sz;
        }
    }
    (void)closedir(dir);
    return total;
}

static bool read_local_attachment(
    const char *attach_dir,
    const char *name,
    uint8_t **out_buf,
    size_t *out_len
) {
    assert(attach_dir != NULL);
    assert(name != NULL);
    assert(out_buf != NULL);
    assert(out_len != NULL);

    *out_buf = NULL;
    *out_len = 0U;
    if (scratchsync_validate_attachment_name(name) != 1) {
        return false;
    }
    const int dirfd = open(attach_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0) {
        return false;
    }
    const int afd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    (void)close(dirfd);
    if (afd < 0) {
        return false;
    }
    struct stat st;
    if (fstat(afd, &st) != 0 || !S_ISREG(st.st_mode)
        || st.st_size < 0 || (uint64_t)st.st_size > SCRATCHSYNC_MAX_ATTACHMENT_BYTES) {
        (void)close(afd);
        return false;
    }
    const size_t total = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(total + 1U);
    if (buf == NULL) {
        (void)close(afd);
        return false;
    }
    size_t got = 0U;
    for (size_t i = 0U; i < SYNC_MAX_IO_LOOPS && got < total; ++i) {
        const ssize_t r = read(afd, buf + got, total - got);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r <= 0) {
            break;
        }
        got += (size_t)r;
    }
    (void)close(afd);
    if (got != total) {
        free(buf);
        return false;
    }
    *out_buf = buf;
    *out_len = total;
    return true;
}

static bool send_one_attachment(
    sync_wire_ctx_t *w,
    const char *attach_dir,
    const char *name
) {
    assert(w != NULL);
    assert(attach_dir != NULL);
    assert(name != NULL);

    uint8_t *buf = NULL;
    size_t total = 0U;
    uint8_t digest[SCRATCHSYNC_KEY_LEN];
    char sha_hex[65];
    if (!read_local_attachment(attach_dir, name, &buf, &total)
        || scratchsync_sha256(buf, total, digest) != SCRATCHSYNC_OK) {
        free(buf);
        return false;
    }
    sync_bytes_to_hex(digest, SCRATCHSYNC_KEY_LEN, sha_hex, sizeof(sha_hex));

    char hdr_json[256];
    const int hn = snprintf(hdr_json, sizeof(hdr_json), "{\"name\":\"%s\"}", name);
    bool ok = (hn > 0 && (size_t)hn < sizeof(hdr_json))
        && send_sync_frame(w, SCRATCHSYNC_MSG_WANT_ATTACH, 0U, (const uint8_t *)hdr_json, (size_t)hn);

    size_t off = 0U;
    for (size_t chunk = 0U; ok && off < total && chunk < SYNC_MAX_ATTACH_CHUNKS; ++chunk) {
        const size_t n = ((total - off) > SYNC_CHUNK_BYTES) ? SYNC_CHUNK_BYTES : (total - off);
        ok = send_sync_frame(w, SCRATCHSYNC_MSG_ATTACH_CHUNK, 0U, buf + off, n);
        off += n;
    }
    free(buf);

    char done_json[384];
    const int dn = snprintf(
        done_json, sizeof(done_json),
        "{\"bytes\":%zu,\"name\":\"%s\",\"sha256\":\"%s\"}",
        total, name, sha_hex
    );
    return ok && (off == total) && (dn > 0 && (size_t)dn < sizeof(done_json))
        && send_sync_frame(w, SCRATCHSYNC_MSG_ATTACH_DONE, 0U, (const uint8_t *)done_json, (size_t)dn);
}

static bool parse_attach_meta_json(
    const uint8_t *raw,
    size_t len,
    char out_name[SYNC_ATTACH_NAME_MAX],
    char out_sha[65],
    uint64_t *out_bytes
) {
    assert(raw != NULL);
    assert(out_bytes != NULL);

    out_name[0] = '\0';
    out_sha[0] = '\0';
    *out_bytes = 0U;

    sjp_t p = { (const char *)raw, len, 0U };
    if (!sjp_chr(&p, '{')) {
        return false;
    }
    for (size_t i = 0U; i < 8U; ++i) {
        char key[32];
        if (!sjp_str_fixed(&p, key, sizeof(key)) || !sjp_chr(&p, ':')) {
            return false;
        }
        bool ok = true;
        if (strcmp(key, "name") == 0) {
            ok = sjp_str_fixed(&p, out_name, SYNC_ATTACH_NAME_MAX);
        } else if (strcmp(key, "sha256") == 0) {
            ok = sjp_str_fixed(&p, out_sha, 65U);
        } else if (strcmp(key, "bytes") == 0) {
            ok = sjp_u64(&p, out_bytes);
        } else {
            ok = sjp_skip(&p);
        }
        if (!ok) {
            return false;
        }
        sjp_ws(&p);
        if (p.pos < p.len && p.src[p.pos] == ',') {
            p.pos++;
            continue;
        }
        return sjp_chr(&p, '}');
    }
    return false;
}

static bool append_attach_chunk(
    uint8_t **data,
    size_t *dlen,
    size_t *dcap,
    size_t *quota_used,
    const uint8_t *chunk,
    size_t flen
) {
    assert(data != NULL);
    assert(dlen != NULL);
    assert(dcap != NULL);
    assert(quota_used != NULL);

    if (flen > SCRATCHSYNC_MAX_ATTACHMENT_BYTES - *dlen
        || *quota_used > SCRATCHSYNC_MAX_ATTACHMENT_QUOTA
        || flen > SCRATCHSYNC_MAX_ATTACHMENT_QUOTA - *quota_used) {
        return false;
    }
    const size_t needed = *dlen + flen;
    if (needed > *dcap) {
        size_t ncap = (*dcap > 0U) ? *dcap : 65536U;
        for (size_t i = 0U; i < 32U && ncap < needed; ++i) {
            ncap = (ncap > SCRATCHSYNC_MAX_ATTACHMENT_BYTES / 2U)
                ? SCRATCHSYNC_MAX_ATTACHMENT_BYTES
                : (ncap * 2U);
        }
        if (ncap < needed) {
            ncap = needed;
        }
        uint8_t *nb = (uint8_t *)realloc(*data, ncap);
        if (nb == NULL) {
            return false;
        }
        *data = nb;
        *dcap = ncap;
    }
    if (flen > 0U) {
        memcpy(*data + *dlen, chunk, flen);
        *dlen += flen;
        *quota_used += flen;
    }
    return true;
}

static bool verify_and_store_attachment(
    const char *attach_dir,
    const char *expected_name,
    const uint8_t *done_frame,
    size_t done_len,
    const uint8_t *data,
    size_t dlen
) {
    assert(attach_dir != NULL);
    assert(expected_name != NULL);
    assert(done_frame != NULL);

    char dname[SYNC_ATTACH_NAME_MAX];
    char dsha[65];
    uint64_t dbytes = 0U;
    uint8_t actual_digest[SCRATCHSYNC_KEY_LEN];
    char actual_sha[65];
    const uint8_t *payload = (data != NULL) ? data : (const uint8_t *)"";

    if (!parse_attach_meta_json(done_frame, done_len, dname, dsha, &dbytes)
        || strcmp(dname, expected_name) != 0
        || dbytes != (uint64_t)dlen
        || scratchsync_sha256(payload, dlen, actual_digest) != SCRATCHSYNC_OK) {
        return false;
    }
    sync_bytes_to_hex(actual_digest, SCRATCHSYNC_KEY_LEN, actual_sha, sizeof(actual_sha));
    if (strcmp(actual_sha, dsha) != 0 || strncmp(expected_name, actual_sha, 64U) != 0) {
        return false;
    }
    return atomic_write_attachment(attach_dir, expected_name, payload, dlen);
}

static bool recv_one_attachment(
    sync_wire_ctx_t *w,
    const char *attach_dir,
    const char *expected_name,
    size_t *quota_used
) {
    assert(w != NULL);
    assert(expected_name != NULL);
    assert(quota_used != NULL);

    if (scratchsync_validate_attachment_name(expected_name) != 1) {
        return false;
    }
    uint8_t *frame = (uint8_t *)malloc(SCRATCHSYNC_MAX_TRANSPORT_BYTES);
    if (frame == NULL) {
        return false;
    }
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t flen = 0U;
    char hdr_name[SYNC_ATTACH_NAME_MAX];
    char hdr_sha[65];
    uint64_t hdr_bytes = 0U;
    if (!recv_sync_frame(w, &mtype, &flags, frame, SCRATCHSYNC_MAX_TRANSPORT_BYTES - 1U, &flen)
        || mtype != SCRATCHSYNC_MSG_WANT_ATTACH
        || !parse_attach_meta_json(frame, flen, hdr_name, hdr_sha, &hdr_bytes)
        || strcmp(hdr_name, expected_name) != 0) {
        free(frame);
        return false;
    }

    uint8_t *data = NULL;
    size_t dlen = 0U;
    size_t dcap = 0U;
    bool finished = false;
    for (size_t step = 0U; step < SYNC_MAX_ATTACH_CHUNKS; ++step) {
        if (!recv_sync_frame(w, &mtype, &flags, frame, SCRATCHSYNC_MAX_TRANSPORT_BYTES - 1U, &flen)) {
            break;
        }
        if (mtype == SCRATCHSYNC_MSG_ATTACH_CHUNK) {
            if (!append_attach_chunk(&data, &dlen, &dcap, quota_used, frame, flen)) {
                break;
            }
        } else if (mtype == SCRATCHSYNC_MSG_ATTACH_DONE) {
            frame[flen] = 0U;
            finished = verify_and_store_attachment(attach_dir, expected_name, frame, flen, data, dlen);
            break;
        } else {
            break;
        }
    }
    free(data);
    free(frame);
    return finished;
}

static bool exchange_attachments(
    sync_wire_ctx_t *w,
    const char *attach_dir,
    const name_list_t *send_list,
    const name_list_t *recv_list,
    bool receive_first
) {
    assert(w != NULL);
    assert(send_list != NULL);
    assert(recv_list != NULL);

    size_t quota = compute_attachment_dir_bytes(attach_dir);
    for (size_t pass = 0U; pass < 2U; ++pass) {
        const bool do_recv = receive_first ? (pass == 0U) : (pass == 1U);
        if (do_recv) {
            for (size_t i = 0U; i < recv_list->count && i < SCRATCHSYNC_MAX_ATTACHMENTS_SESSION; ++i) {
                if (!recv_one_attachment(w, attach_dir, recv_list->items[i], &quota)) {
                    return false;
                }
            }
        } else {
            for (size_t i = 0U; i < send_list->count && i < SCRATCHSYNC_MAX_ATTACHMENTS_SESSION; ++i) {
                if (!send_one_attachment(w, attach_dir, send_list->items[i])) {
                    return false;
                }
            }
        }
    }
    return true;
}

/* ==================== Deterministic Merge Application ==================== */

typedef struct {
    uint8_t outcome;
    uint8_t changed_flag;
    const char *winner;
    size_t w_len;
    const char *merged_vv;
    size_t v_len;
    const char *loser;
    size_t l_len;
    size_t h_len;
} smr1_view_t;

static bool parse_smr1_view(const uint8_t *smr, size_t res_len, smr1_view_t *out) {
    assert(smr != NULL);
    assert(out != NULL);

    if (res_len < SCRATCHSYNC_MERGE_RESULT_HEADER_LEN || memcmp(smr, "SMR1", 4U) != 0) {
        return false;
    }
    const size_t w_len = (size_t)read_u32_be(smr + 8);
    const size_t v_len = (size_t)read_u32_be(smr + 12);
    const size_t l_len = (size_t)read_u32_be(smr + 16);
    const size_t h_len = (size_t)read_u32_be(smr + 20);
    if (w_len > res_len || v_len > res_len - w_len || l_len > res_len - w_len - v_len
        || h_len > res_len - w_len - v_len - l_len
        || SCRATCHSYNC_MERGE_RESULT_HEADER_LEN + w_len + v_len + l_len + h_len > res_len) {
        return false;
    }
    out->outcome = smr[4];
    out->changed_flag = smr[5];
    out->winner = (const char *)(smr + SCRATCHSYNC_MERGE_RESULT_HEADER_LEN);
    out->w_len = w_len;
    out->merged_vv = out->winner + w_len;
    out->v_len = v_len;
    out->loser = out->merged_vv + v_len;
    out->l_len = l_len;
    out->h_len = h_len;
    return true;
}

static void compute_max_hlc(
    const char *hlc_a,
    const char *hlc_b,
    char out_hlc[SCRATCHSYNC_HLC_BUF_LEN]
) {
    assert(out_hlc != NULL);
    _Static_assert(SCRATCHSYNC_HLC_BUF_LEN == 55U, "HLC buf len must be 55");

    const char *a = (hlc_a != NULL && is_valid_canonical_hlc(hlc_a)) ? hlc_a : "";
    const char *b = (hlc_b != NULL && is_valid_canonical_hlc(hlc_b)) ? hlc_b : "";
    const char *winner = (strcmp(a, b) >= 0) ? a : b;
    (void)snprintf(out_hlc, SCRATCHSYNC_HLC_BUF_LEN, "%s", winner);
}

static void archive_merge_conflict(
    const scratch_xdg_paths_t *paths,
    const char *loser,
    size_t l_len,
    size_t h_len,
    sync_session_result_t *res
) {
    assert(paths != NULL);
    assert(res != NULL);
    char reason[48];
    if (h_len > 0U && h_len <= 32U) {
        char hbuf[33];
        memcpy(hbuf, loser + l_len, h_len);
        hbuf[h_len] = '\0';
        (void)snprintf(reason, sizeof(reason), "conflict_%s", hbuf);
    } else {
        (void)snprintf(reason, sizeof(reason), "conflict");
    }
    (void)scratch_storage_archive_snapshot(
        paths, reason, loser, l_len,
        res->conflict_archive, sizeof(res->conflict_archive)
    );
    res->conflict = true;
}

static bool persist_smr1_outcome(
    scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *remote_peer_id,
    bool pin_peer_base,
    const char *cur_text,
    size_t cur_len,
    const char *local_hlc,
    const char *remote_hlc,
    const uint8_t *smr,
    size_t res_len,
    bool persist_vv_directly,
    sync_session_result_t *res
) {
    assert(store != NULL);
    assert(smr != NULL && res != NULL);

    smr1_view_t v;
    if (!parse_smr1_view(smr, res_len, &v)) {
        return false;
    }
    if (v.v_len > 0U && v.v_len < sizeof(res->merged_vv)) {
        memcpy(res->merged_vv, v.merged_vv, v.v_len);
        res->merged_vv[v.v_len] = '\0';
        res->has_merged_vv = true;
    }
    compute_max_hlc(local_hlc, remote_hlc, res->merged_hlc);
    res->has_merged_hlc = (res->merged_hlc[0] != '\0');
    (void)scratch_peer_store_save_base(
        store, pin_peer_base ? remote_peer_id : NULL, v.winner, v.w_len
    );
    if (compute_buffer_sha256_hex(v.winner, v.w_len, res->post_merge_sha)) {
        res->has_post_merge_sha = true;
    }
    if (persist_vv_directly) {
        if (res->has_merged_hlc) {
            (void)scratch_peer_store_absorb_hlc_mem(store, res->merged_hlc);
        }
        (void)scratch_peer_store_set_vv(store, v.merged_vv, v.v_len);
        if (res->has_post_merge_sha) {
            memcpy(store->last_known_disk_sha, res->post_merge_sha, sizeof(store->last_known_disk_sha));
            store->last_known_vv_counter = scratch_peer_store_local_vv_counter(store);
        }
        (void)scratch_peer_store_save_state(store);
    }
    const bool differs = (v.w_len != cur_len) || (v.w_len > 0U && memcmp(v.winner, cur_text, v.w_len) != 0);
    if (v.changed_flag != 0U || differs) {
        if (scratch_storage_save_buffer(paths, fmt, v.winner, v.w_len) != SCRATCH_STORAGE_OK) {
            return false;
        }
        res->changed = true;
    }
    if (v.outcome == SCRATCHSYNC_MERGE_OUTCOME_CONFLICT) {
        archive_merge_conflict(paths, v.loser, v.l_len, v.h_len, res);
    }
    return true;
}

static void refresh_local_vv_and_hlc_for_cas(
    scratch_sync_net_t *net,
    const scratch_peer_store_t *store,
    const char *pre_vv,
    const char *pre_hlc,
    char out_vv[SCRATCH_VV_JSON_MAX],
    char out_hlc[SCRATCHSYNC_HLC_BUF_LEN]
) {
    assert(store != NULL);
    assert(out_vv != NULL && out_hlc != NULL);

    const char *clean_pre_vv = (pre_vv != NULL && pre_vv[0] == '{') ? pre_vv : "{}";
    const char *clean_pre_hlc = (pre_hlc != NULL && is_valid_canonical_hlc(pre_hlc)) ? pre_hlc : "";
    (void)snprintf(out_vv, SCRATCH_VV_JSON_MAX, "%s", clean_pre_vv);
    (void)snprintf(out_hlc, SCRATCHSYNC_HLC_BUF_LEN, "%s", clean_pre_hlc);

    if (net != NULL) {
        pthread_mutex_lock(&net->lock);
        if (net->store.local_vv_json[0] == '{') {
            (void)snprintf(out_vv, SCRATCH_VV_JSON_MAX, "%s", net->store.local_vv_json);
        }
        if (net->store.local_hlc[0] != '\0' && is_valid_canonical_hlc(net->store.local_hlc)) {
            (void)snprintf(out_hlc, SCRATCHSYNC_HLC_BUF_LEN, "%s", net->store.local_hlc);
        }
        pthread_mutex_unlock(&net->lock);
    } else {
        const int fd = open(store->vv_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            char disk_vv[SCRATCH_VV_JSON_MAX];
            const ssize_t n = read(fd, disk_vv, sizeof(disk_vv) - 1U);
            (void)close(fd);
            if (n > 1 && disk_vv[0] == '{') {
                disk_vv[(size_t)n] = '\0';
                (void)snprintf(out_vv, SCRATCH_VV_JSON_MAX, "%s", disk_vv);
            }
        }
    }
    const uint64_t pre_ctr = extract_vv_counter(clean_pre_vv, store->identity.peer_id);
    const uint64_t cur_ctr = extract_vv_counter(out_vv, store->identity.peer_id);
    if (cur_ctr <= pre_ctr) {
        bump_vv_json_local(store->identity.peer_id, out_vv, SCRATCH_VV_JSON_MAX);
    }
    if (out_hlc[0] == '\0' || strcmp(out_hlc, clean_pre_hlc) <= 0) {
        char ticked[SCRATCHSYNC_HLC_BUF_LEN];
        const char *seed = (clean_pre_hlc[0] != '\0') ? clean_pre_hlc : NULL;
        if (scratchsync_hlc_tick(seed, now_unix_ms_sync(), store->identity.peer_id,
                                 ticked, sizeof(ticked)) == SCRATCHSYNC_OK) {
            memcpy(out_hlc, ticked, SCRATCHSYNC_HLC_BUF_LEN);
        }
    }
}

static uint8_t *run_smr2_merge_parts(
    const char *local_peer_id,
    const char *remote_peer_id,
    const char *cur_text,
    size_t cur_len,
    const char *cur_vv,
    const char *cur_hlc,
    const char *rem_text,
    size_t rem_len,
    const char *rem_vv,
    const char *rem_hlc,
    const char *base_text,
    size_t *out_len
) {
    assert(local_peer_id != NULL && remote_peer_id != NULL);
    assert(out_len != NULL);

    *out_len = 0U;
    const char *lt = (cur_text != NULL) ? cur_text : "";
    const char *rt = (rem_text != NULL) ? rem_text : "";
    const char *lh = (cur_hlc != NULL && is_valid_canonical_hlc(cur_hlc)) ? cur_hlc : "";
    const char *rh = (rem_hlc != NULL && is_valid_canonical_hlc(rem_hlc)) ? rem_hlc : "";
    const size_t init_cap = cur_len + rem_len + 8192U;
    uint8_t *buf = (uint8_t *)malloc(init_cap);
    if (buf == NULL) {
        return NULL;
    }
    size_t req_len = 0U;
    int32_t rc = scratchsync_merge_text_v2(
        local_peer_id, lt, cur_vv, lh,
        remote_peer_id, rt, rem_vv, rh,
        base_text, buf, init_cap, &req_len
    );
    if (rc == SCRATCHSYNC_ERR_BUFFER_TOO_SMALL && req_len > init_cap
        && req_len <= (SCRATCHSYNC_MAX_BUFFER_BYTES * 3U + 65536U)) {
        uint8_t *grown = (uint8_t *)realloc(buf, req_len);
        if (grown == NULL) {
            free(buf);
            return NULL;
        }
        buf = grown;
        rc = scratchsync_merge_text_v2(
            local_peer_id, lt, cur_vv, lh,
            remote_peer_id, rt, rem_vv, rh,
            base_text, buf, req_len, &req_len
        );
    }
    if (rc != SCRATCHSYNC_OK || req_len < SCRATCHSYNC_MERGE_RESULT_HEADER_LEN
        || memcmp(buf, "SMR1", 4U) != 0) {
        free(buf);
        return NULL;
    }
    *out_len = req_len;
    return buf;
}

static uint8_t *run_cas_remerge_step(
    scratch_sync_net_t *net,
    const scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    const char *remote_peer_id,
    const char *local_text,
    const char *local_vv,
    const char *local_hlc,
    const char *remote_hlc,
    const uint8_t *initial_smr,
    size_t initial_len,
    const char *disk_text,
    size_t disk_len,
    char out_cas_hlc[SCRATCHSYNC_HLC_BUF_LEN],
    char out_initial_hlc[SCRATCHSYNC_HLC_BUF_LEN],
    size_t *out_cas_len,
    sync_session_result_t *res
) {
    assert(store != NULL && paths != NULL);
    assert(initial_smr != NULL && out_cas_len != NULL && res != NULL);

    *out_cas_len = 0U;
    smr1_view_t init_v;
    if (!parse_smr1_view(initial_smr, initial_len, &init_v)
        || init_v.v_len >= SCRATCH_VV_JSON_MAX) {
        return NULL;
    }
    if (init_v.outcome == SCRATCHSYNC_MERGE_OUTCOME_CONFLICT) {
        archive_merge_conflict(paths, init_v.loser, init_v.l_len, init_v.h_len, res);
    }
    compute_max_hlc(local_hlc, remote_hlc, out_initial_hlc);
    (void)scratch_peer_store_save_base(store, remote_peer_id, init_v.winner, init_v.w_len);

    char *init_winner_str = (char *)malloc(init_v.w_len + 1U);
    if (init_winner_str == NULL) {
        return NULL;
    }
    if (init_v.w_len > 0U) {
        memcpy(init_winner_str, init_v.winner, init_v.w_len);
    }
    init_winner_str[init_v.w_len] = '\0';

    char init_vv[SCRATCH_VV_JSON_MAX];
    if (init_v.v_len > 0U) {
        memcpy(init_vv, init_v.merged_vv, init_v.v_len);
        init_vv[init_v.v_len] = '\0';
    } else {
        (void)snprintf(init_vv, sizeof(init_vv), "{}");
    }

    char cas_vv[SCRATCH_VV_JSON_MAX];
    refresh_local_vv_and_hlc_for_cas(net, store, local_vv, local_hlc, cas_vv, out_cas_hlc);
    uint8_t *cas_smr = run_smr2_merge_parts(
        store->identity.peer_id, remote_peer_id,
        (disk_text != NULL) ? disk_text : "", disk_len, cas_vv, out_cas_hlc,
        init_winner_str, init_v.w_len, init_vv, out_initial_hlc,
        (local_text != NULL) ? local_text : "", out_cas_len
    );
    free(init_winner_str);
    return cas_smr;
}

static void request_cas_followup_sync(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);
    pthread_mutex_lock(&net->lock);
    net->sync_requested = true;
    pthread_mutex_unlock(&net->lock);
    wake_worker_pipe(net);
}

static bool apply_remote_merge(
    scratch_sync_net_t *net,
    scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *remote_peer_id,
    const char *local_text,
    size_t local_len,
    const char *pre_sync_sha,
    const char *local_vv,
    const char *local_hlc,
    const ancestor_list_t *local_ancestors,
    const wire_buffer_t *remote_buf,
    sync_session_result_t *res
) {
    assert(store != NULL && paths != NULL);
    assert(remote_peer_id != NULL && remote_buf != NULL);

    char *base_text = NULL;
    size_t base_len = 0U;
    resolve_lca_base(store, local_ancestors, &remote_buf->recent_ancestors, &base_text, &base_len);
    if (net != NULL) {
        pthread_mutex_lock(&net->merge_lock);
    }

    size_t init_len = 0U;
    uint8_t *init_smr = run_smr2_merge_parts(
        store->identity.peer_id, remote_peer_id, local_text, local_len, local_vv, local_hlc,
        remote_buf->text, remote_buf->text_len, remote_buf->vv_json, remote_buf->hlc,
        base_text, &init_len
    );
    char *disk_text = NULL;
    size_t disk_len = 0U;
    char disk_sha[65] = { 0 };
    uint8_t *cas_smr = NULL;
    size_t cas_len = 0U;
    char cas_hlc[SCRATCHSYNC_HLC_BUF_LEN] = { 0 };
    char init_hlc[SCRATCHSYNC_HLC_BUF_LEN] = { 0 };
    bool did_cas = false;
    if (init_smr != NULL
        && scratch_storage_load_buffer(paths, fmt, &disk_text, &disk_len) == SCRATCH_STORAGE_OK
        && compute_buffer_sha256_hex(disk_text, disk_len, disk_sha)
        && strcmp(disk_sha, pre_sync_sha) != 0) {
        did_cas = true;
        cas_smr = run_cas_remerge_step(
            net, store, paths, remote_peer_id, local_text, local_vv, local_hlc, remote_buf->hlc,
            init_smr, init_len, disk_text, disk_len, cas_hlc, init_hlc, &cas_len, res
        );
    }
    const uint8_t *final_smr = did_cas ? cas_smr : init_smr;
    const bool ok = (final_smr != NULL) && persist_smr1_outcome(
        store, paths, fmt, remote_peer_id, !did_cas,
        did_cas ? ((disk_text != NULL) ? disk_text : "") : local_text,
        did_cas ? disk_len : local_len, did_cas ? cas_hlc : local_hlc,
        did_cas ? init_hlc : remote_buf->hlc, final_smr, did_cas ? cas_len : init_len,
        (net == NULL), res
    );
    if (net != NULL) {
        pthread_mutex_unlock(&net->merge_lock);
        if (ok && did_cas) {
            request_cas_followup_sync(net);
        }
    }
    free(disk_text);
    free(base_text);
    free(cas_smr);
    free(init_smr);
    return ok;
}

/* ==================== Core Synchronous Pairing & Sync Exchanges ==================== */

static bool run_pair_xxpsk3(
    ScratchPairHandle *h,
    int fd,
    bool is_initiator,
    const uint8_t *pre_msg1,
    size_t pre_msg1_len
) {
    assert(h != NULL);
    assert(fd >= 0);

    uint8_t buf[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t len = 0U;
    bool ok = false;

    if (is_initiator) {
        ok = (scratchpair_write_handshake(h, buf, sizeof(buf), &len) == SCRATCHSYNC_OK)
            && write_outer_frame(fd, buf, len, true)
            && read_outer_frame(fd, buf, sizeof(buf), &len, true)
            && (scratchpair_read_handshake(h, buf, len) == SCRATCHSYNC_OK)
            && (scratchpair_write_handshake(h, buf, sizeof(buf), &len) == SCRATCHSYNC_OK)
            && write_outer_frame(fd, buf, len, true);
    } else {
        if (pre_msg1 != NULL && pre_msg1_len > 0U && pre_msg1_len <= sizeof(buf)) {
            memcpy(buf, pre_msg1, pre_msg1_len);
            len = pre_msg1_len;
            ok = true;
        } else {
            ok = read_outer_frame(fd, buf, sizeof(buf), &len, true);
        }
        ok = ok
            && (scratchpair_read_handshake(h, buf, len) == SCRATCHSYNC_OK)
            && (scratchpair_write_handshake(h, buf, sizeof(buf), &len) == SCRATCHSYNC_OK)
            && write_outer_frame(fd, buf, len, true)
            && read_outer_frame(fd, buf, sizeof(buf), &len, true)
            && (scratchpair_read_handshake(h, buf, len) == SCRATCHSYNC_OK);
    }
    return ok && (scratchpair_is_handshake_done(h) == 1);
}

static bool run_pair_pq_exchange(ScratchPairHandle *h, int fd, bool is_initiator) {
    assert(h != NULL);
    assert(fd >= 0);

    uint8_t pq_in[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    uint8_t pq_out[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t in_len = 0U;
    size_t out_len = 0U;
    if (is_initiator) {
        return (scratchpair_build_pq_ek(h, pq_out, sizeof(pq_out), &out_len) == SCRATCHSYNC_OK)
            && write_outer_frame(fd, pq_out, out_len, false)
            && read_outer_frame(fd, pq_in, sizeof(pq_in), &in_len, false)
            && (scratchpair_process_pq_ct(h, pq_in, in_len) == SCRATCHSYNC_OK);
    }
    return read_outer_frame(fd, pq_in, sizeof(pq_in), &in_len, false)
        && (scratchpair_process_pq_ek_build_ct(
                h, pq_in, in_len, pq_out, sizeof(pq_out), &out_len) == SCRATCHSYNC_OK)
        && write_outer_frame(fd, pq_out, out_len, false);
}

static bool run_pair_nonces_and_pq(ScratchPairHandle *h, int fd, bool is_initiator) {
    assert(h != NULL);
    assert(fd >= 0);

    uint8_t buf[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    uint8_t pbuf[256];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    size_t plen = 0U;
    bool ok = false;

    if (is_initiator) {
        ok = (scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_NONCE, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK)
            && write_outer_frame(fd, buf, len, false)
            && read_outer_frame(fd, buf, sizeof(buf), &len, false)
            && (scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK)
            && (mtype == SCRATCHSYNC_MSG_PAIR_NONCE);
    } else {
        ok = read_outer_frame(fd, buf, sizeof(buf), &len, false)
            && (scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK)
            && (mtype == SCRATCHSYNC_MSG_PAIR_NONCE)
            && (scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_NONCE, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK)
            && write_outer_frame(fd, buf, len, false);
    }
    return ok && run_pair_pq_exchange(h, fd, is_initiator);
}

static bool run_pair_handshake_and_nonces(
    ScratchPairHandle *h,
    int fd,
    bool is_initiator,
    const uint8_t *pre_msg1,
    size_t pre_msg1_len
) {
    assert(h != NULL);
    assert(fd >= 0);
    return run_pair_xxpsk3(h, fd, is_initiator, pre_msg1, pre_msg1_len)
        && run_pair_nonces_and_pq(h, fd, is_initiator);
}

static bool finalize_confirmed_pair(
    ScratchPairHandle *h,
    int fd,
    scratch_peer_store_t *store,
    bool persist_to_store,
    const char *rname,
    const char *initial_endpoint,
    const char *ble_hint,
    scratch_peer_record_t *out_peer
) {
    assert(h != NULL);
    assert(store != NULL);

    uint8_t buf[512];
    uint8_t pbuf[256];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    size_t plen = 0U;
    const bool confirmed =
        (scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_CONFIRM, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK)
        && write_outer_frame(fd, buf, len, false)
        && read_outer_frame_timeout(fd, buf, sizeof(buf), &len, false, (int)(SYNC_PAIRING_TTL_SECS * 1000U))
        && (scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK)
        && (mtype == SCRATCHSYNC_MSG_PAIR_CONFIRM);
    if (!confirmed) {
        return false;
    }

    scratch_peer_record_t rec;
    memset(&rec, 0, sizeof(rec));
    uint8_t *fin_sas = NULL;
    size_t fin_sas_len = 0U;
    const int32_t frc = scratchpair_finalize_credentials(
        h, rec.peer_id, rec.pub_key, rec.session_psk, &fin_sas, &fin_sas_len
    );
    scratchsync_free_bytes(fin_sas, fin_sas_len);
    if (frc != SCRATCHSYNC_OK) {
        sync_secure_zero(&rec, sizeof(rec));
        return false;
    }

    (void)snprintf(rec.name, sizeof(rec.name), "%s", rname);
    if (initial_endpoint != NULL && initial_endpoint[0] != '\0') {
        (void)snprintf(rec.endpoints[0], SCRATCH_PEER_ENDPOINT_MAX, "%s", initial_endpoint);
        rec.endpoint_count = 1U;
    }
    if (ble_hint != NULL && ble_hint[0] != '\0') {
        (void)snprintf(rec.ble_hint, sizeof(rec.ble_hint), "%s", ble_hint);
    }
    const uint64_t ts = now_unix_secs();
    rec.created_unix = ts;
    rec.last_seen_unix = ts;

    const scratch_peer_status_t ust = persist_to_store
        ? scratch_peer_store_upsert_peer(store, &rec)
        : SCRATCH_PEER_OK;
    if (ust == SCRATCH_PEER_OK && out_peer != NULL) {
        *out_peer = rec;
    }
    sync_secure_zero(&rec, sizeof(rec));
    return ust == SCRATCH_PEER_OK;
}

static bool pair_fd_internal(
    scratch_peer_store_t *store,
    bool persist_to_store,
    int fd,
    bool is_initiator,
    const uint8_t *pre_msg1,
    size_t pre_msg1_len,
    const uint8_t expected_remote_pub[SCRATCHSYNC_KEY_LEN],
    const uint8_t qr_psk[SCRATCHSYNC_KEY_LEN],
    const char *remote_name_hint,
    const char *initial_endpoint,
    const char *ble_hint,
    scratch_pair_sas_confirm_fn sas_confirm_cb,
    void *user_data,
    scratch_peer_record_t *out_peer
) {
    assert(store != NULL);
    assert(fd >= 0);

    if (store == NULL || !store->identity.loaded || qr_psk == NULL || sas_confirm_cb == NULL) {
        return false;
    }
    ScratchPairHandle *h = is_initiator
        ? scratchpair_new_initiator(store->identity.priv_key, store->identity.pub_key, expected_remote_pub, qr_psk)
        : scratchpair_new_responder(store->identity.priv_key, store->identity.pub_key, qr_psk);
    if (h == NULL) {
        return false;
    }

    bool ok = run_pair_handshake_and_nonces(h, fd, is_initiator, pre_msg1, pre_msg1_len);
    uint8_t *sas_raw = NULL;
    size_t sas_len = 0U;
    if (ok && scratchpair_sas_words(h, &sas_raw, &sas_len) == SCRATCHSYNC_OK
        && sas_raw != NULL && sas_len < 128U) {
        char sas_str[128];
        memcpy(sas_str, sas_raw, sas_len);
        sas_str[sas_len] = '\0';
        scratchsync_free_bytes(sas_raw, sas_len);

        char remote_id_hint[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN] = "pending";
        if (is_initiator && expected_remote_pub != NULL) {
            (void)scratchsync_peer_id(expected_remote_pub, remote_id_hint);
        }
        const char *rname = (remote_name_hint != NULL && remote_name_hint[0] != '\0')
            ? remote_name_hint : "New Paired Device";

        ok = sas_confirm_cb(sas_str, rname, remote_id_hint, user_data)
            && finalize_confirmed_pair(
                h, fd, store, persist_to_store, rname, initial_endpoint, ble_hint, out_peer
            );
    } else {
        scratchsync_free_bytes(sas_raw, sas_len);
        ok = false;
    }
    scratchpair_free(h);
    return ok;
}

static uint64_t active_sync_try_acquire(
    scratch_sync_net_t *net,
    const char *peer_id,
    int fd,
    bool is_outbound
) {
    assert(net != NULL);
    assert(peer_id != NULL);

    pthread_mutex_lock(&net->lock);
    active_sync_slot_t *free_slot = NULL;
    active_sync_slot_t *existing = NULL;
    for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (net->active_syncs[i].active && strcmp(net->active_syncs[i].peer_id, peer_id) == 0) {
            existing = &net->active_syncs[i];
            break;
        }
        if (!net->active_syncs[i].active && free_slot == NULL) {
            free_slot = &net->active_syncs[i];
        }
    }
    uint64_t gen = 0U;
    if (existing != NULL) {
        const bool keep_out = (scratchsync_should_keep_outbound(net->store.identity.peer_id, peer_id) == 1);
        const bool new_wins = (existing->is_outbound != is_outbound)
            && ((is_outbound && keep_out) || (!is_outbound && !keep_out));
        if (new_wins) {
            if (existing->fd >= 0) {
                (void)shutdown(existing->fd, SHUT_RDWR);
            }
            gen = ++net->sync_session_gen;
            existing->fd = fd;
            existing->is_outbound = is_outbound;
            existing->gen = gen;
        }
    } else if (free_slot != NULL) {
        gen = ++net->sync_session_gen;
        (void)snprintf(free_slot->peer_id, sizeof(free_slot->peer_id), "%s", peer_id);
        free_slot->fd = fd;
        free_slot->is_outbound = is_outbound;
        free_slot->active = true;
        free_slot->gen = gen;
    }
    pthread_mutex_unlock(&net->lock);
    return gen;
}

static void active_sync_release(scratch_sync_net_t *net, const char *peer_id, uint64_t gen) {
    assert(net != NULL);
    assert(gen > 0U);

    pthread_mutex_lock(&net->lock);
    for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (net->active_syncs[i].active
            && net->active_syncs[i].gen == gen
            && (peer_id == NULL || peer_id[0] == '\0'
                || strcmp(net->active_syncs[i].peer_id, peer_id) == 0)) {
            net->active_syncs[i].active = false;
            net->active_syncs[i].fd = -1;
            net->active_syncs[i].gen = 0U;
            net->active_syncs[i].peer_id[0] = '\0';
            break;
        }
    }
    pthread_mutex_unlock(&net->lock);
}

static bool run_sync_pq_kem(ScratchSyncHandle *h, int fd, bool is_initiator) {
    assert(h != NULL);
    assert(fd >= 0);

    uint8_t pq_in[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    uint8_t pq_out[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t in_len = 0U;
    size_t out_len = 0U;
    if (is_initiator) {
        return (scratchsync_build_pq_kem_ek(h, pq_out, sizeof(pq_out), &out_len) == SCRATCHSYNC_OK)
            && write_outer_frame(fd, pq_out, out_len, false)
            && read_outer_frame(fd, pq_in, sizeof(pq_in), &in_len, false)
            && (scratchsync_process_pq_kem_ct(h, pq_in, in_len) == SCRATCHSYNC_OK);
    }
    return read_outer_frame(fd, pq_in, sizeof(pq_in), &in_len, false)
        && (scratchsync_process_pq_kem_ek_build_ct(
                h, pq_in, in_len, pq_out, sizeof(pq_out), &out_len) == SCRATCHSYNC_OK)
        && write_outer_frame(fd, pq_out, out_len, false);
}

static ScratchSyncHandle *run_sync_handshake_initiator(
    scratch_peer_store_t *store,
    int fd,
    const char *target_peer_id,
    char out_remote_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN]
) {
    assert(store != NULL);
    assert(out_remote_id != NULL);

    uint8_t msg[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t mlen = 0U;
    const scratch_peer_record_t *peer = (target_peer_id != NULL)
        ? scratch_peer_store_find_by_id(store, target_peer_id)
        : ((store->peer_count == 1U) ? &store->peers[0] : NULL);
    ScratchSyncHandle *h = (peer != NULL)
        ? scratchsync_new_initiator(store->identity.priv_key, store->identity.pub_key, peer->pub_key, peer->session_psk)
        : NULL;
    if (h == NULL
        || scratchsync_initiator_write_msg1(h, msg, sizeof(msg), &mlen) != SCRATCHSYNC_OK
        || !write_outer_frame(fd, msg, mlen, true)
        || !read_outer_frame(fd, msg, sizeof(msg), &mlen, true)
        || scratchsync_initiator_read_msg2(h, msg, mlen) != SCRATCHSYNC_OK
        || !run_sync_pq_kem(h, fd, true)) {
        scratchsync_free(h);
        return NULL;
    }
    (void)snprintf(out_remote_id, SCRATCHSYNC_PEER_ID_HEX_BUF_LEN, "%s", peer->peer_id);
    return h;
}

static ScratchSyncHandle *run_sync_handshake(
    scratch_peer_store_t *store,
    int fd,
    bool is_initiator,
    const char *target_peer_id,
    const uint8_t *pre_msg1,
    size_t pre_msg1_len,
    char out_remote_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN]
) {
    assert(store != NULL);
    assert(out_remote_id != NULL);

    if (is_initiator) {
        return run_sync_handshake_initiator(store, fd, target_peer_id, out_remote_id);
    }
    ScratchSyncHandle *h = scratchsync_new_responder(store->identity.priv_key, store->identity.pub_key);
    if (h == NULL) {
        return NULL;
    }
    uint8_t msg[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t mlen = 0U;
    if (pre_msg1 != NULL && pre_msg1_len > 0U && pre_msg1_len <= sizeof(msg)) {
        memcpy(msg, pre_msg1, pre_msg1_len);
        mlen = pre_msg1_len;
    } else if (!read_outer_frame(fd, msg, sizeof(msg), &mlen, true)) {
        scratchsync_free(h);
        return NULL;
    }
    uint8_t remote_pk[SCRATCHSYNC_KEY_LEN];
    const scratch_peer_record_t *peer = NULL;
    if (scratchsync_read_msg1_extract_peer_pk(h, msg, mlen, remote_pk) == SCRATCHSYNC_OK
        && !sync_ct_eq_32(remote_pk, store->identity.pub_key)) {
        peer = scratch_peer_store_find_by_pub(store, remote_pk);
    }
    if (peer == NULL
        || scratchsync_responder_accept_with_psk(h, peer->session_psk, msg, sizeof(msg), &mlen) != SCRATCHSYNC_OK
        || !write_outer_frame(fd, msg, mlen, true)
        || !run_sync_pq_kem(h, fd, false)) {
        scratchsync_free(h);
        return NULL;
    }
    (void)snprintf(out_remote_id, SCRATCHSYNC_PEER_ID_HEX_BUF_LEN, "%s", peer->peer_id);
    return h;
}

static void compute_missing_attachments(
    const name_list_t *local_atts,
    const name_list_t *remote_atts,
    name_list_t *out_missing
) {
    assert(local_atts != NULL);
    assert(remote_atts != NULL);
    assert(out_missing != NULL);

    out_missing->count = 0U;
    for (size_t i = 0U; i < remote_atts->count && out_missing->count < SCRATCHSYNC_MAX_ATTACHMENTS_SESSION; ++i) {
        const char *cand = remote_atts->items[i];
        if (scratchsync_validate_attachment_name(cand) != 1) {
            continue;
        }
        bool have = false;
        for (size_t k = 0U; k < local_atts->count; ++k) {
            if (strcmp(local_atts->items[k], cand) == 0) {
                have = true;
                break;
            }
        }
        if (!have) {
            (void)snprintf(out_missing->items[out_missing->count++], SYNC_ATTACH_NAME_MAX, "%s", cand);
        }
    }
}

static bool is_empty_vv_json(const char *vv) {
    _Static_assert(SCRATCH_VV_JSON_MAX > 4U, "vv json cap");
    if (vv == NULL || vv[0] == '\0') {
        return true;
    }
    assert(vv != NULL);
    return strcmp(vv, "{}") == 0;
}

static void seed_empty_vv_if_buffer_nonempty(
    scratch_sync_net_t *net,
    scratch_peer_store_t *store,
    size_t local_len,
    char local_vv[SCRATCH_VV_JSON_MAX]
) {
    assert(store != NULL);
    assert(local_vv != NULL);

    if (local_len == 0U || !is_empty_vv_json(local_vv) || !store->identity.loaded) {
        return;
    }
    bump_vv_json_local(store->identity.peer_id, local_vv, SCRATCH_VV_JSON_MAX);
    (void)snprintf(store->local_vv_json, sizeof(store->local_vv_json), "%s", local_vv);
    (void)scratch_peer_store_tick_hlc_mem(store);
    (void)scratch_peer_store_save_vv(store);
    if (net != NULL) {
        pthread_mutex_lock(&net->lock);
        if (is_empty_vv_json(net->store.local_vv_json)) {
            (void)snprintf(net->store.local_vv_json, sizeof(net->store.local_vv_json), "%s", local_vv);
            (void)scratch_peer_store_absorb_hlc_mem(&net->store, store->local_hlc);
            net->vv_dirty = false;
        }
        pthread_mutex_unlock(&net->lock);
    }
}

static bool exchange_buffer_phase(
    sync_wire_ctx_t *w,
    bool is_initiator,
    const wire_request_t *my_req,
    const wire_request_t *peer_req,
    const char *local_vv,
    const char *local_hlc,
    const char *local_text,
    size_t local_len,
    const ancestor_list_t *local_ancestors,
    wire_buffer_t *remote_buf
) {
    assert(w != NULL);
    assert(my_req != NULL);
    assert(peer_req != NULL);
    assert(remote_buf != NULL);

    if (is_initiator) {
        if (peer_req->want_buffer
            && !send_buffer_msg(w, local_vv, local_hlc, local_text, local_len, local_ancestors)) {
            return false;
        }
        if (my_req->want_buffer && !recv_buffer_msg(w, remote_buf)) {
            return false;
        }
        return true;
    }
    if (my_req->want_buffer && !recv_buffer_msg(w, remote_buf)) {
        return false;
    }
    if (peer_req->want_buffer
        && !send_buffer_msg(w, local_vv, local_hlc, local_text, local_len, local_ancestors)) {
        return false;
    }
    return true;
}

static bool exchange_ack_bye_phase(
    sync_wire_ctx_t *w,
    bool is_initiator,
    const char *local_sha,
    const char *vv_json
) {
    assert(w != NULL);
    assert(local_sha != NULL);

    uint8_t ack_buf[SCRATCH_VV_JSON_MAX + 512U];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t alen = 0U;

    if (is_initiator) {
        const bool ok = send_ack_msg(w, local_sha, vv_json)
            && recv_sync_frame(w, &mtype, &flags, ack_buf, sizeof(ack_buf), &alen)
            && mtype == SCRATCHSYNC_MSG_SYNC_ACK;
        if (ok) {
            (void)send_sync_frame(w, SCRATCHSYNC_MSG_BYE, 0U, NULL, 0U);
        }
        return ok;
    }
    const bool ok = recv_sync_frame(w, &mtype, &flags, ack_buf, sizeof(ack_buf), &alen)
        && mtype == SCRATCHSYNC_MSG_SYNC_ACK
        && send_ack_msg(w, local_sha, vv_json);
    if (ok) {
        (void)recv_sync_frame(w, &mtype, &flags, ack_buf, sizeof(ack_buf), &alen);
    }
    return ok;
}

static bool exchange_offer_and_request(
    sync_wire_ctx_t *w,
    bool is_initiator,
    const char *local_vv,
    const char *local_hlc,
    const char *local_sha,
    const name_list_t *local_atts,
    const ancestor_list_t *local_ancestors,
    wire_offer_t *remote_offer,
    wire_request_t *my_req,
    wire_request_t *peer_req
) {
    assert(w != NULL);
    assert(remote_offer != NULL);
    assert(my_req != NULL && peer_req != NULL);

    memset(remote_offer, 0, sizeof(*remote_offer));
    memset(my_req, 0, sizeof(*my_req));
    memset(peer_req, 0, sizeof(*peer_req));

    const bool offer_ok = is_initiator
        ? (send_offer_msg(w, local_vv, local_hlc, local_sha, local_atts, local_ancestors)
           && recv_offer_msg(w, remote_offer))
        : (recv_offer_msg(w, remote_offer)
           && send_offer_msg(w, local_vv, local_hlc, local_sha, local_atts, local_ancestors));
    if (!offer_ok) {
        return false;
    }
    my_req->want_buffer = (strcmp(local_sha, remote_offer->state_sha256) != 0);
    compute_missing_attachments(local_atts, &remote_offer->attachments, &my_req->want_attachments);
    return is_initiator
        ? (send_request_msg(w, my_req) && recv_request_msg(w, peer_req))
        : (recv_request_msg(w, peer_req) && send_request_msg(w, my_req));
}

static bool exchange_hello_and_acquire_slot(
    scratch_sync_net_t *net,
    sync_wire_ctx_t *w,
    const scratch_peer_store_t *store,
    const char *device_name,
    bool is_initiator,
    uint64_t *io_slot_gen,
    sync_session_result_t *res
) {
    assert(w != NULL);
    assert(store != NULL);
    assert(res != NULL);

    if (is_initiator) {
        return send_hello_msg(w, store->identity.peer_id, device_name)
            && recv_hello_msg(w, res->remote_id, res->remote_name, SCRATCH_PEER_NAME_MAX);
    }
    if (!recv_hello_msg(w, res->remote_id, res->remote_name, SCRATCH_PEER_NAME_MAX)) {
        return false;
    }
    if (net != NULL && io_slot_gen != NULL) {
        *io_slot_gen = active_sync_try_acquire(net, res->remote_id, w->fd, false);
        if (*io_slot_gen == 0U) {
            return false;
        }
    }
    return send_hello_msg(w, store->identity.peer_id, device_name);
}

static void detect_external_disk_edit_if_needed(
    scratch_sync_net_t *net,
    scratch_peer_store_t *store,
    const char cur_sha[65]
) {
    assert(store != NULL);
    assert(cur_sha != NULL);

    const uint64_t cur_ctr = scratch_peer_store_local_vv_counter(store);
    if (store->last_known_disk_sha[0] != '\0' && strcmp(store->last_known_disk_sha, cur_sha) != 0) {
        if (cur_ctr <= store->last_known_vv_counter) {
            (void)scratch_peer_store_bump_local_vv_mem(store);
        }
        memcpy(store->last_known_disk_sha, cur_sha, sizeof(store->last_known_disk_sha));
        store->last_known_vv_counter = scratch_peer_store_local_vv_counter(store);
        (void)scratch_peer_store_save_vv(store);
        if (net != NULL) {
            pthread_mutex_lock(&net->lock);
            char merged[SCRATCH_VV_JSON_MAX];
            merge_vv_json_max(net->store.local_vv_json, store->local_vv_json, merged, sizeof(merged));
            (void)snprintf(net->store.local_vv_json, sizeof(net->store.local_vv_json), "%s", merged);
            (void)scratch_peer_store_absorb_hlc_mem(&net->store, store->local_hlc);
            memcpy(net->store.last_known_disk_sha, cur_sha, sizeof(net->store.last_known_disk_sha));
            net->store.last_known_vv_counter = scratch_peer_store_local_vv_counter(&net->store);
            pthread_mutex_unlock(&net->lock);
        }
    } else if (store->last_known_disk_sha[0] == '\0') {
        memcpy(store->last_known_disk_sha, cur_sha, sizeof(store->last_known_disk_sha));
        store->last_known_vv_counter = cur_ctr;
    }
}

static bool load_local_sync_snapshot(
    scratch_sync_net_t *net,
    scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *remote_peer_id,
    char **out_text,
    size_t *out_len,
    char out_sha[65],
    char out_vv[SCRATCH_VV_JSON_MAX],
    char out_hlc[SCRATCHSYNC_HLC_BUF_LEN],
    name_list_t *out_atts,
    ancestor_list_t *out_ancestors
) {
    assert(store != NULL && paths != NULL);
    assert(out_text != NULL && out_len != NULL);

    if (scratch_storage_load_buffer(paths, fmt, out_text, out_len) != SCRATCH_STORAGE_OK) {
        return false;
    }
    if (!compute_buffer_sha256_hex(*out_text, (*out_text != NULL) ? *out_len : 0U, out_sha)) {
        return false;
    }
    detect_external_disk_edit_if_needed(net, store, out_sha);
    (void)snprintf(
        out_vv, SCRATCH_VV_JSON_MAX, "%s",
        (store->local_vv_json[0] == '{') ? store->local_vv_json : "{}"
    );
    seed_empty_vv_if_buffer_nonempty(net, store, *out_len, out_vv);
    (void)snprintf(
        out_hlc, SCRATCHSYNC_HLC_BUF_LEN, "%s",
        is_valid_canonical_hlc(store->local_hlc) ? store->local_hlc : ""
    );
    list_local_attachments(paths->attachments_dir, out_atts);
    list_recent_ancestors(store->base_store_dir, out_ancestors);
    prepend_peer_base_ancestor(store, remote_peer_id, out_ancestors);
    return true;
}

static void record_identical_sha_metadata(
    scratch_sync_net_t *net,
    scratch_peer_store_t *store,
    const char *remote_id,
    const char *local_text,
    size_t local_len,
    const char *local_sha,
    const char *local_vv,
    const char *local_hlc,
    const wire_offer_t *remote_offer,
    sync_session_result_t *res
) {
    assert(store != NULL && remote_offer != NULL);
    assert(res != NULL);

    merge_vv_json_max(local_vv, remote_offer->vv_json, res->merged_vv, sizeof(res->merged_vv));
    res->has_merged_vv = true;
    compute_max_hlc(local_hlc, remote_offer->hlc, res->merged_hlc);
    res->has_merged_hlc = (res->merged_hlc[0] != '\0');
    memcpy(res->post_merge_sha, local_sha, sizeof(res->post_merge_sha));
    res->has_post_merge_sha = true;
    (void)scratch_peer_store_save_base(store, remote_id, (local_text != NULL) ? local_text : "", local_len);
    if (net == NULL) {
        if (res->has_merged_hlc) {
            (void)scratch_peer_store_absorb_hlc_mem(store, res->merged_hlc);
        }
        (void)scratch_peer_store_set_vv(store, res->merged_vv, strlen(res->merged_vv));
        memcpy(store->last_known_disk_sha, local_sha, sizeof(store->last_known_disk_sha));
        store->last_known_vv_counter = scratch_peer_store_local_vv_counter(store);
        (void)scratch_peer_store_save_state(store);
    }
}

static bool run_sync_session_body(
    scratch_sync_net_t *net,
    ScratchSyncHandle *h,
    scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *device_name,
    int fd,
    bool is_initiator,
    uint64_t *io_slot_gen,
    sync_session_result_t *res
) {
    assert(h != NULL);
    assert(store != NULL && res != NULL);

    uint8_t *cipher = (uint8_t *)malloc(SCRATCHSYNC_MAX_TRANSPORT_BYTES);
    if (cipher == NULL) {
        return false;
    }
    sync_wire_ctx_t w = { h, fd, cipher };
    char *local_text = NULL;
    size_t local_len = 0U;
    char local_sha[65] = { 0 };
    char local_vv[SCRATCH_VV_JSON_MAX] = { 0 };
    char local_hlc[SCRATCHSYNC_HLC_BUF_LEN] = { 0 };
    name_list_t local_atts = { 0 };
    ancestor_list_t local_ancestors = { 0 };
    wire_offer_t remote_offer = { 0 };
    wire_request_t my_req = { 0 };
    wire_request_t peer_req = { 0 };
    wire_buffer_t remote_buf = { 0 };

    bool ok = exchange_hello_and_acquire_slot(
            net, &w, store, device_name, is_initiator, io_slot_gen, res)
        && load_local_sync_snapshot(
            net, store, paths, fmt, res->remote_id, &local_text, &local_len,
            local_sha, local_vv, local_hlc, &local_atts, &local_ancestors)
        && exchange_offer_and_request(
            &w, is_initiator, local_vv, local_hlc, local_sha,
            &local_atts, &local_ancestors, &remote_offer, &my_req, &peer_req)
        && exchange_buffer_phase(
            &w, is_initiator, &my_req, &peer_req, local_vv, local_hlc,
            local_text, local_len, &local_ancestors, &remote_buf);
    if (ok && my_req.want_buffer) {
        ok = apply_remote_merge(
            net, store, paths, fmt, res->remote_id, (local_text != NULL) ? local_text : "", local_len,
            local_sha, local_vv, local_hlc, &local_ancestors, &remote_buf, res);
    } else if (ok) {
        record_identical_sha_metadata(
            net, store, res->remote_id, local_text, local_len,
            local_sha, local_vv, local_hlc, &remote_offer, res);
    }
    free(remote_buf.text);
    free(local_text);

    const char *ack_vv = res->has_merged_vv ? res->merged_vv : local_vv;
    const char *ack_sha = res->has_post_merge_sha ? res->post_merge_sha : local_sha;
    ok = ok
        && exchange_attachments(
            &w, paths->attachments_dir,
            &peer_req.want_attachments, &my_req.want_attachments, !is_initiator)
        && exchange_ack_bye_phase(&w, is_initiator, ack_sha, ack_vv);
    free(cipher);
    return ok;
}

static bool sync_exchange_fd_internal(
    scratch_sync_net_t *net,
    scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *device_name,
    int fd,
    bool is_initiator,
    const char *target_peer_id,
    const uint8_t *pre_msg1,
    size_t pre_msg1_len,
    uint64_t *io_slot_gen,
    sync_session_result_t *res
) {
    assert(store != NULL);
    assert(paths != NULL);
    assert(fd >= 0);
    assert(res != NULL);

    memset(res, 0, sizeof(*res));
    ScratchSyncHandle *h = run_sync_handshake(
        store, fd, is_initiator, target_peer_id, pre_msg1, pre_msg1_len, res->remote_id
    );
    if (h == NULL) {
        return false;
    }

    const bool ok = run_sync_session_body(
        net, h, store, paths, fmt, device_name, fd, is_initiator, io_slot_gen, res
    );
    scratchsync_free(h);

    if (ok && net == NULL) {
        scratch_peer_record_t *peer = scratch_peer_store_find_by_id(store, res->remote_id);
        if (peer != NULL) {
            peer->last_seen_unix = now_unix_secs();
            if (res->remote_name[0] != '\0' && strcmp(peer->name, "New Paired Device") == 0) {
                (void)snprintf(peer->name, sizeof(peer->name), "%s", res->remote_name);
            }
            (void)scratch_peer_store_save(store);
        }
    }
    return ok;
}

/* ==================== TCP Socket Listener & Outbound Dialer ==================== */

static int bind_tcp_v6_dualstack(uint16_t port) {
    _Static_assert(SYNC_CONNECT_TIMEOUT_MS > 0, "connect timeout positive");
    _Static_assert(AF_INET6 != AF_INET, "address families distinct");

    const int fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    const int one = 1;
    const int zero = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, (socklen_t)sizeof(zero));

    struct sockaddr_in6 addr6;
    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = in6addr_any;
    addr6.sin6_port = htons(port);
    if (bind(fd, (const struct sockaddr *)&addr6, (socklen_t)sizeof(addr6)) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int bind_tcp_v4(uint16_t port) {
    _Static_assert(SYNC_CONNECT_TIMEOUT_MS > 0, "connect timeout positive");
    _Static_assert(AF_INET != AF_INET6, "address families distinct");

    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    const int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));

    struct sockaddr_in addr4;
    memset(&addr4, 0, sizeof(addr4));
    addr4.sin_family = AF_INET;
    addr4.sin_addr.s_addr = htonl(INADDR_ANY);
    addr4.sin_port = htons(port);
    if (bind(fd, (const struct sockaddr *)&addr4, (socklen_t)sizeof(addr4)) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int open_tcp_listener(uint16_t requested_port, uint16_t *out_port) {
    assert(out_port != NULL);
    _Static_assert(SYNC_CONNECT_TIMEOUT_MS > 0, "connect timeout positive");

    *out_port = 0U;
    int fd = bind_tcp_v6_dualstack(requested_port);
    if (fd < 0) {
        fd = bind_tcp_v4(requested_port);
    }
    if (fd < 0 || listen(fd, 8) != 0) {
        if (fd >= 0) {
            (void)close(fd);
        }
        return -1;
    }
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    socklen_t slen = (socklen_t)sizeof(ss);
    if (getsockname(fd, (struct sockaddr *)&ss, &slen) != 0) {
        (void)close(fd);
        return -1;
    }
    if (ss.ss_family == AF_INET6) {
        struct sockaddr_in6 s6;
        memcpy(&s6, &ss, sizeof(s6));
        *out_port = ntohs(s6.sin6_port);
    } else if (ss.ss_family == AF_INET) {
        struct sockaddr_in s4;
        memcpy(&s4, &ss, sizeof(s4));
        *out_port = ntohs(s4.sin_port);
    }
    if (*out_port == 0U) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static bool split_endpoint_host_port(
    const char *endpoint,
    char *out_host,
    size_t host_cap,
    char *out_port,
    size_t port_cap
) {
    assert(endpoint != NULL);
    assert(out_host != NULL);
    assert(out_port != NULL);

    const char *colon = strrchr(endpoint, ':');
    if (colon == NULL || colon == endpoint || colon[1] == '\0') {
        return false;
    }
    const char *hstart = endpoint;
    size_t hlen = (size_t)(colon - endpoint);
    if (hstart[0] == '[') {
        if (hlen < 3U || hstart[hlen - 1U] != ']') {
            return false;
        }
        hstart++;
        hlen -= 2U;
    }
    if (hlen == 0U || hlen >= host_cap) {
        return false;
    }
    memcpy(out_host, hstart, hlen);
    out_host[hlen] = '\0';
    const int pn = snprintf(out_port, port_cap, "%s", colon + 1);
    return (pn > 0 && (size_t)pn < port_cap);
}

static bool sync_net_is_stopping(scratch_sync_net_t *net) {
    _Static_assert(SYNC_CONNECT_TIMEOUT_MS > 0, "connect timeout positive");
    if (net == NULL) {
        return false;
    }
    assert(net->listen_fd >= -1);
    pthread_mutex_lock(&net->lock);
    const bool stopping = net->stop_requested;
    pthread_mutex_unlock(&net->lock);
    return stopping;
}

static void drain_wake_pipe(int fd);

static bool wait_connect_nonblock(int fd, scratch_sync_net_t *net) {
    assert(fd >= 0);
    assert(SYNC_CONNECT_TIMEOUT_MS > 0);

    int wake_fd = -1;
    if (net != NULL) {
        pthread_mutex_lock(&net->lock);
        wake_fd = net->wake_pipe[0];
        pthread_mutex_unlock(&net->lock);
    }

    const uint64_t deadline = now_mono_ms() + (uint64_t)SYNC_CONNECT_TIMEOUT_MS;
    for (size_t step = 0U; step < SYNC_MAX_IO_LOOPS; ++step) {
        if (sync_net_is_stopping(net)) {
            return false;
        }
        const int rem_ms = remaining_deadline_ms(deadline);
        if (rem_ms <= 0) {
            return false;
        }
        struct pollfd pfds[2] = { { fd, POLLOUT, 0 }, { wake_fd, POLLIN, 0 } };
        const nfds_t nfds = (wake_fd >= 0) ? 2U : 1U;
        const int prc = poll(pfds, nfds, rem_ms);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0) {
            return false;
        }
        if (wake_fd >= 0 && ((unsigned int)pfds[1].revents
            & ((unsigned int)POLLIN | (unsigned int)POLLHUP | (unsigned int)POLLERR)) != 0U) {
            if (sync_net_is_stopping(net)) {
                return false;
            }
            drain_wake_pipe(wake_fd);
            if (((unsigned int)pfds[0].revents & (unsigned int)POLLOUT) == 0U) {
                continue;
            }
        }
        if (((unsigned int)pfds[0].revents
            & ((unsigned int)POLLOUT | (unsigned int)POLLERR | (unsigned int)POLLHUP)) != 0U) {
            int so_err = 0;
            socklen_t elen = (socklen_t)sizeof(so_err);
            return (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) == 0 && so_err == 0);
        }
    }
    return false;
}

static int connect_addrinfo_nonblock(const struct addrinfo *ai, scratch_sync_net_t *net) {
    assert(ai != NULL);
    assert(ai->ai_addr != NULL);

    if (sync_net_is_stopping(net)) {
        return -1;
    }
    const int fd = socket(
        ai->ai_family,
        (int)((unsigned int)ai->ai_socktype | (unsigned int)SOCK_CLOEXEC | (unsigned int)SOCK_NONBLOCK),
        ai->ai_protocol
    );
    if (fd < 0) {
        return -1;
    }
    int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc < 0 && errno == EINPROGRESS) {
        rc = wait_connect_nonblock(fd, net) ? 0 : -1;
    }
    if (rc != 0) {
        (void)close(fd);
        return -1;
    }
    const int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, (int)((unsigned int)fl & ~((unsigned int)O_NONBLOCK))) != 0) {
        (void)close(fd);
        return -1;
    }
    const int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
    return fd;
}

static int dial_endpoint_tcp_ex(const char *endpoint, scratch_sync_net_t *net) {
    assert(endpoint != NULL);
    _Static_assert(SCRATCH_PEER_ENDPOINT_MAX > 8U, "endpoint max too small");

    if (sync_net_is_stopping(net)) {
        return -1;
    }
    char host[SCRATCH_PEER_ENDPOINT_MAX];
    char port_str[16];
    if (!split_endpoint_host_port(endpoint, host, sizeof(host), port_str, sizeof(port_str))) {
        return -1;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || res == NULL) {
        return -1;
    }
    int fd = -1;
    const struct addrinfo *cur = res;
    for (size_t i = 0U; i < 8U && cur != NULL; ++i, cur = cur->ai_next) {
        if (sync_net_is_stopping(net)) {
            break;
        }
        fd = connect_addrinfo_nonblock(cur, net);
        if (fd >= 0) {
            break;
        }
    }
    freeaddrinfo(res);
    return fd;
}

static int dial_endpoint_tcp(const char *endpoint) {
    assert(endpoint != NULL);
    _Static_assert(SCRATCH_PEER_ENDPOINT_MAX > 8U, "endpoint max too small");
    return dial_endpoint_tcp_ex(endpoint, NULL);
}

/* ==================== Avahi & Built-In RFC 6762 mDNS ==================== */

static void avahi_publish_service(scratch_sync_net_t *net, AvahiClient *client);

static void avahi_group_cb(
    AvahiEntryGroup *group,
    AvahiEntryGroupState state,
    void *userdata
) {
    assert(userdata != NULL);
    scratch_sync_net_t *net = (scratch_sync_net_t *)userdata;
    assert(net->listen_fd >= -1);

    if (state == AVAHI_ENTRY_GROUP_ESTABLISHED) {
        pthread_mutex_lock(&net->lock);
        net->mdns_active = true;
        pthread_mutex_unlock(&net->lock);
        post_event_cb(net);
    } else if (state == AVAHI_ENTRY_GROUP_COLLISION && net->avahi_service_name != NULL) {
        char *alt = avahi_alternative_service_name(net->avahi_service_name);
        avahi_free(net->avahi_service_name);
        net->avahi_service_name = alt;
        avahi_publish_service(net, avahi_entry_group_get_client(group));
    }
}

static void avahi_publish_service(scratch_sync_net_t *net, AvahiClient *client) {
    assert(net != NULL);
    assert(client != NULL);

    if (net->avahi_group == NULL) {
        net->avahi_group = avahi_entry_group_new(client, avahi_group_cb, net);
        if (net->avahi_group == NULL) {
            return;
        }
    }
    if (!avahi_entry_group_is_empty(net->avahi_group)) {
        return;
    }
    char local_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char dev_name[SCRATCH_PEER_NAME_MAX];
    pthread_mutex_lock(&net->lock);
    (void)snprintf(local_id, sizeof(local_id), "%s", net->store.identity.peer_id);
    (void)snprintf(
        dev_name, sizeof(dev_name), "%s",
        (net->cfg.sync_device_name[0] != '\0') ? net->cfg.sync_device_name : "scratchbuf"
    );
    const uint16_t port = net->listen_port;
    const bool pair_on = net->responder_pin_ready;
    pthread_mutex_unlock(&net->lock);

    char id_txt[48];
    char name_txt[SCRATCH_PEER_NAME_MAX + 8U];
    const int n = snprintf(id_txt, sizeof(id_txt), "id=%s", local_id);
    const int m = snprintf(name_txt, sizeof(name_txt), "name=%s", dev_name);
    if (n <= 0 || (size_t)n >= sizeof(id_txt) || m <= 0 || (size_t)m >= sizeof(name_txt)
        || net->avahi_service_name == NULL) {
        return;
    }
    const int rc = avahi_entry_group_add_service(
        net->avahi_group, AVAHI_IF_UNSPEC, AVAHI_PROTO_UNSPEC, AVAHI_PUBLISH_USE_MULTICAST,
        net->avahi_service_name, SYNC_MDNS_SERVICE_TYPE, NULL, NULL,
        port, "v=1", id_txt, name_txt, pair_on ? "pair=1" : (char *)NULL, (char *)NULL
    );
    if (rc == 0) {
        (void)avahi_entry_group_commit(net->avahi_group);
    }
}

static void update_mdns_pair_flag(scratch_sync_net_t *net, bool pair_active) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);

    if (net->mdns_fallback != NULL) {
        scratch_mdns_fallback_set_pair_active(net->mdns_fallback, pair_active);
        return;
    }
    if (net->avahi_poll == NULL || net->avahi_group == NULL || net->avahi_service_name == NULL) {
        return;
    }
    char local_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char dev_name[SCRATCH_PEER_NAME_MAX];
    pthread_mutex_lock(&net->lock);
    (void)snprintf(local_id, sizeof(local_id), "%s", net->store.identity.peer_id);
    (void)snprintf(
        dev_name, sizeof(dev_name), "%s",
        (net->cfg.sync_device_name[0] != '\0') ? net->cfg.sync_device_name : "scratchbuf"
    );
    pthread_mutex_unlock(&net->lock);

    char id_txt[48];
    char name_txt[SCRATCH_PEER_NAME_MAX + 8U];
    if (snprintf(id_txt, sizeof(id_txt), "id=%s", local_id) <= 0
        || snprintf(name_txt, sizeof(name_txt), "name=%s", dev_name) <= 0) {
        return;
    }
    avahi_threaded_poll_lock(net->avahi_poll);
    if (net->avahi_group != NULL
        && avahi_entry_group_get_state(net->avahi_group) == AVAHI_ENTRY_GROUP_ESTABLISHED) {
        (void)avahi_entry_group_update_service_txt(
            net->avahi_group, AVAHI_IF_UNSPEC, AVAHI_PROTO_UNSPEC, AVAHI_PUBLISH_USE_MULTICAST,
            net->avahi_service_name, SYNC_MDNS_SERVICE_TYPE, NULL,
            "v=1", id_txt, name_txt, pair_active ? "pair=1" : (char *)NULL, (char *)NULL
        );
    }
    avahi_threaded_poll_unlock(net->avahi_poll);
}

static size_t pick_discovered_evict_slot(const scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->mdns_peer_count >= SYNC_MAX_DISCOVERED_PEERS);

    size_t best = 0U;
    uint8_t best_tier = 3U;
    for (size_t i = 0U; i < SYNC_MAX_DISCOVERED_PEERS; ++i) {
        bool paired = false;
        for (size_t p = 0U; p < net->store.peer_count && p < SCRATCHSYNC_MAX_PEERS; ++p) {
            if (strcmp(net->store.peers[p].peer_id, net->mdns_peers[i].peer_id) == 0) {
                paired = true;
                break;
            }
        }
        const uint8_t tier = paired ? 2U : (net->mdns_peers[i].ready_to_pair ? 1U : 0U);
        if (tier < best_tier
            || (tier == best_tier
                && net->mdns_peers[i].last_seen_mono_ms < net->mdns_peers[best].last_seen_mono_ms)) {
            best = i;
            best_tier = tier;
        }
    }
    return best;
}

static void sanitize_mdns_display_name(const char *src, char *dst, size_t dst_cap) {
    assert(dst != NULL);
    assert(dst_cap > 0U);

    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t w = 0U;
    for (size_t i = 0U; i < 1024U && src[i] != '\0' && (w + 1U) < dst_cap; ++i) {
        const uint8_t ch = (uint8_t)src[i];
        if (ch < 0x20U || ch == 0x7FU) {
            continue;
        }
        dst[w++] = (char)ch;
    }
    dst[w] = '\0';
}

static void mdns_upsert_discovered(
    scratch_sync_net_t *net,
    const char *remote_id,
    const char *display_name,
    const char *host_ip,
    uint16_t port,
    const char *endpoint,
    const char *service_name,
    bool ready_to_pair,
    bool removed
) {
    assert(net != NULL);
    assert(remote_id != NULL);

    bool notify_ui = false;
    pthread_mutex_lock(&net->lock);
    if (strcmp(remote_id, net->store.identity.peer_id) == 0) {
        pthread_mutex_unlock(&net->lock);
        return;
    }
    const bool is_paired = (scratch_peer_store_find_by_id(&net->store, remote_id) != NULL);
    size_t idx = SYNC_MAX_DISCOVERED_PEERS;
    for (size_t i = 0U; i < net->mdns_peer_count && i < SYNC_MAX_DISCOVERED_PEERS; ++i) {
        if (strcmp(net->mdns_peers[i].peer_id, remote_id) == 0) {
            idx = i;
            break;
        }
    }
    if (removed) {
        if (idx < net->mdns_peer_count) {
            net->mdns_peers[idx] = net->mdns_peers[net->mdns_peer_count - 1U];
            net->mdns_peer_count--;
            notify_ui = !is_paired;
        }
        pthread_mutex_unlock(&net->lock);
        if (notify_ui) {
            post_event_cb(net);
        }
        return;
    }
    if (idx >= SYNC_MAX_DISCOVERED_PEERS) {
        idx = (net->mdns_peer_count < SYNC_MAX_DISCOVERED_PEERS)
            ? net->mdns_peer_count++ : pick_discovered_evict_slot(net);
        notify_ui = !is_paired;
    } else if (net->mdns_peers[idx].ready_to_pair != ready_to_pair) {
        notify_ui = !is_paired;
    }
    mdns_peer_entry_t *e = &net->mdns_peers[idx];
    (void)snprintf(e->peer_id, sizeof(e->peer_id), "%s", remote_id);
    const char *raw_disp = (display_name != NULL && display_name[0] != '\0')
        ? display_name : ((service_name != NULL) ? service_name : "");
    sanitize_mdns_display_name(raw_disp, e->name, sizeof(e->name));
    (void)snprintf(e->host, sizeof(e->host), "%s", (host_ip != NULL) ? host_ip : "");
    (void)snprintf(e->endpoint, sizeof(e->endpoint), "%s", (endpoint != NULL) ? endpoint : "");
    (void)snprintf(e->service_name, sizeof(e->service_name), "%s", (service_name != NULL) ? service_name : "");
    e->port = port;
    e->ready_to_pair = ready_to_pair;
    e->last_seen_mono_ms = now_mono_ms();

    if (is_paired && scratchsync_should_keep_outbound(net->store.identity.peer_id, remote_id) == 1) {
        net->sync_requested = true;
        wake_worker_pipe(net);
    }
    pthread_mutex_unlock(&net->lock);
    if (notify_ui) {
        post_event_cb(net);
    }
}

static void on_mdns_fallback_discovered(const scratch_mdns_service_t *svc, void *user_data) {
    assert(svc != NULL);
    assert(user_data != NULL);

    scratch_sync_net_t *net = (scratch_sync_net_t *)user_data;
    char ep[SCRATCH_PEER_ENDPOINT_MAX] = { 0 };
    if (!svc->removed && svc->host[0] != '\0' && svc->port > 0U) {
        if (scratchsync_is_allowed_mdns_ip(svc->host) != 1) {
            return;
        }
        const int w = (strchr(svc->host, ':') != NULL)
            ? snprintf(ep, sizeof(ep), "[%s]:%u", svc->host, (unsigned int)svc->port)
            : snprintf(ep, sizeof(ep), "%s:%u", svc->host, (unsigned int)svc->port);
        if (w <= 0 || (size_t)w >= sizeof(ep)) {
            return;
        }
    }
    mdns_upsert_discovered(
        net, svc->peer_id, svc->name, svc->host, svc->port,
        ep, svc->instance, svc->ready_to_pair, svc->removed
    );
}

static void extract_avahi_txt_optional(
    AvahiStringList *txt,
    const char *key,
    char *out,
    size_t out_cap
) {
    assert(out != NULL && out_cap > 0U);
    assert(key != NULL);
    out[0] = '\0';
    AvahiStringList *item = avahi_string_list_find(txt, key);
    if (item == NULL) {
        return;
    }
    char *k = NULL;
    char *v = NULL;
    if (avahi_string_list_get_pair(item, &k, &v, NULL) == 0 && v != NULL) {
        (void)snprintf(out, out_cap, "%s", v);
    }
    avahi_free(k);
    avahi_free(v);
}

static void avahi_resolve_cb(
    AvahiServiceResolver *r,
    AvahiIfIndex iface,
    AvahiProtocol proto,
    AvahiResolverEvent event,
    const char *name,
    const char *type,
    const char *domain,
    const char *host_name,
    const AvahiAddress *address,
    uint16_t port,
    AvahiStringList *txt,
    AvahiLookupResultFlags flags,
    void *userdata
) {
    (void)iface;
    (void)proto;
    (void)type;
    (void)domain;
    (void)host_name;
    (void)flags;
    assert(userdata != NULL);
    assert(r != NULL);

    scratch_sync_net_t *net = (scratch_sync_net_t *)userdata;
    if (event == AVAHI_RESOLVER_FOUND && address != NULL && txt != NULL && port > 0U) {
        char v_val[16] = { 0 };
        char id_val[64] = { 0 };
        char raw_name_val[256] = { 0 };
        char name_val[SCRATCH_PEER_NAME_MAX] = { 0 };
        char pair_val[16] = { 0 };
        extract_avahi_txt_optional(txt, "v", v_val, sizeof(v_val));
        extract_avahi_txt_optional(txt, "id", id_val, sizeof(id_val));
        extract_avahi_txt_optional(txt, "name", raw_name_val, sizeof(raw_name_val));
        sanitize_mdns_display_name(raw_name_val, name_val, sizeof(name_val));
        extract_avahi_txt_optional(txt, "pair", pair_val, sizeof(pair_val));
        if (strcmp(v_val, "1") == 0 && strlen(id_val) == 32U) {
            char ip_str[AVAHI_ADDRESS_STR_MAX];
            avahi_address_snprint(ip_str, sizeof(ip_str), address);
            if (scratchsync_is_allowed_mdns_ip(ip_str) == 1) {
                char ep[SCRATCH_PEER_ENDPOINT_MAX];
                const int w = (address->proto == AVAHI_PROTO_INET6)
                    ? snprintf(ep, sizeof(ep), "[%s]:%u", ip_str, (unsigned int)port)
                    : snprintf(ep, sizeof(ep), "%s:%u", ip_str, (unsigned int)port);
                if (w > 0 && (size_t)w < sizeof(ep)) {
                    const char *disp = (name_val[0] != '\0') ? name_val : ((name != NULL) ? name : "");
                    mdns_upsert_discovered(
                        net, id_val, disp, ip_str, port, ep,
                        (name != NULL) ? name : "", (strcmp(pair_val, "1") == 0), false
                    );
                }
            }
        }
    }
    avahi_service_resolver_free(r);
}

static void avahi_browse_cb(
    AvahiServiceBrowser *b,
    AvahiIfIndex iface,
    AvahiProtocol proto,
    AvahiBrowserEvent event,
    const char *name,
    const char *type,
    const char *domain,
    AvahiLookupResultFlags flags,
    void *userdata
) {
    (void)flags;
    assert(b != NULL);
    assert(userdata != NULL);

    scratch_sync_net_t *net = (scratch_sync_net_t *)userdata;
    if (event == AVAHI_BROWSER_NEW && name != NULL) {
        (void)avahi_service_resolver_new(
            avahi_service_browser_get_client(b), iface, proto, name, type, domain,
            AVAHI_PROTO_UNSPEC, AVAHI_LOOKUP_USE_MULTICAST, avahi_resolve_cb, net
        );
    } else if (event == AVAHI_BROWSER_REMOVE && name != NULL) {
        pthread_mutex_lock(&net->lock);
        for (size_t i = 0U; i < net->mdns_peer_count; ++i) {
            if (strcmp(net->mdns_peers[i].service_name, name) == 0) {
                net->mdns_peers[i] = net->mdns_peers[net->mdns_peer_count - 1U];
                net->mdns_peer_count--;
                break;
            }
        }
        pthread_mutex_unlock(&net->lock);
        post_event_cb(net);
    }
}

static void avahi_client_cb(AvahiClient *c, AvahiClientState state, void *userdata) {
    assert(c != NULL);
    assert(userdata != NULL);

    scratch_sync_net_t *net = (scratch_sync_net_t *)userdata;
    if (state == AVAHI_CLIENT_S_RUNNING) {
        avahi_publish_service(net, c);
    } else if (state == AVAHI_CLIENT_FAILURE) {
        pthread_mutex_lock(&net->lock);
        net->mdns_active = false;
        pthread_mutex_unlock(&net->lock);
    }
}

static void start_mdns_fallback_responder(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_port > 0U);

    char local_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char dev_name[SCRATCH_PEER_NAME_MAX];
    pthread_mutex_lock(&net->lock);
    (void)snprintf(local_id, sizeof(local_id), "%s", net->store.identity.peer_id);
    (void)snprintf(
        dev_name, sizeof(dev_name), "%s",
        (net->cfg.sync_device_name[0] != '\0') ? net->cfg.sync_device_name : "scratchbuf"
    );
    const uint16_t port = net->listen_port;
    const bool pair_on = net->responder_pin_ready;
    pthread_mutex_unlock(&net->lock);

    net->mdns_fallback = scratch_mdns_fallback_create(
        local_id, dev_name, port, pair_on, on_mdns_fallback_discovered, net
    );
    if (net->mdns_fallback != NULL && scratch_mdns_fallback_start(net->mdns_fallback)) {
        pthread_mutex_lock(&net->lock);
        net->mdns_fallback_active = true;
        net->mdns_active = true;
        pthread_mutex_unlock(&net->lock);
    } else {
        scratch_mdns_fallback_destroy(net->mdns_fallback);
        net->mdns_fallback = NULL;
    }
}

static void start_avahi_mdns(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_port > 0U);

    if (!net->cfg.sync_mdns_enabled) {
        return;
    }
    net->avahi_poll = avahi_threaded_poll_new();
    if (net->avahi_poll == NULL) {
        start_mdns_fallback_responder(net);
        return;
    }
    const char *base_name = (net->cfg.sync_device_name[0] != '\0')
        ? net->cfg.sync_device_name : "scratchbuf";
    net->avahi_service_name = avahi_strdup(base_name);

    int err = 0;
    net->avahi_client = avahi_client_new(
        avahi_threaded_poll_get(net->avahi_poll), AVAHI_CLIENT_IGNORE_USER_CONFIG, avahi_client_cb, net, &err
    );
    if (net->avahi_client == NULL) {
        avahi_free(net->avahi_service_name);
        net->avahi_service_name = NULL;
        avahi_threaded_poll_free(net->avahi_poll);
        net->avahi_poll = NULL;
        start_mdns_fallback_responder(net);
        return;
    }
    net->avahi_browser = avahi_service_browser_new(
        net->avahi_client, AVAHI_IF_UNSPEC, AVAHI_PROTO_UNSPEC,
        SYNC_MDNS_SERVICE_TYPE, NULL, AVAHI_LOOKUP_USE_MULTICAST, avahi_browse_cb, net
    );
    (void)avahi_threaded_poll_start(net->avahi_poll);
}

static void stop_avahi_mdns(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);

    if (net->mdns_fallback != NULL) {
        scratch_mdns_fallback_destroy(net->mdns_fallback);
        net->mdns_fallback = NULL;
    }
    if (net->avahi_poll != NULL) {
        (void)avahi_threaded_poll_stop(net->avahi_poll);
    }
    if (net->avahi_browser != NULL) {
        avahi_service_browser_free(net->avahi_browser);
        net->avahi_browser = NULL;
    }
    if (net->avahi_group != NULL) {
        avahi_entry_group_free(net->avahi_group);
        net->avahi_group = NULL;
    }
    if (net->avahi_client != NULL) {
        avahi_client_free(net->avahi_client);
        net->avahi_client = NULL;
    }
    if (net->avahi_poll != NULL) {
        avahi_threaded_poll_free(net->avahi_poll);
        net->avahi_poll = NULL;
    }
    if (net->avahi_service_name != NULL) {
        avahi_free(net->avahi_service_name);
        net->avahi_service_name = NULL;
    }
    pthread_mutex_lock(&net->lock);
    net->mdns_active = false;
    net->mdns_fallback_active = false;
    net->mdns_peer_count = 0U;
    pthread_mutex_unlock(&net->lock);
}

/* ==================== Interactive Pairing Worker ==================== */

static bool gui_sas_confirm_cb(
    const char *sas_words,
    const char *remote_name,
    const char *remote_peer_id,
    void *user_data
) {
    assert(sas_words != NULL);
    assert(user_data != NULL);

    scratch_sync_net_t *net = (scratch_sync_net_t *)user_data;
    pthread_mutex_lock(&net->lock);
    net->pair_info.awaiting_sas_confirm = true;
    (void)snprintf(net->pair_info.sas_words, sizeof(net->pair_info.sas_words), "%s", sas_words);
    (void)snprintf(net->pair_info.remote_name, sizeof(net->pair_info.remote_name), "%s",
                   (remote_name != NULL) ? remote_name : "New Paired Device");
    (void)snprintf(net->pair_info.remote_peer_id, sizeof(net->pair_info.remote_peer_id), "%s",
                   (remote_peer_id != NULL) ? remote_peer_id : "");
    net->pair_decision = 0;
    pthread_mutex_unlock(&net->lock);
    post_event_cb(net);

    struct timespec deadline;
    (void)clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += (time_t)SYNC_PAIRING_TTL_SECS;

    pthread_mutex_lock(&net->lock);
    for (size_t i = 0U; i < 64U && net->pair_decision == 0 && !net->stop_requested && net->pair_info.active; ++i) {
        if (pthread_cond_timedwait(&net->pair_cond, &net->lock, &deadline) == ETIMEDOUT) {
            break;
        }
    }
    const bool accepted = (net->pair_decision == 1) && !net->stop_requested;
    net->pair_info.awaiting_sas_confirm = false;
    pthread_mutex_unlock(&net->lock);
    return accepted;
}

static void lock_out_responder_pairing(scratch_sync_net_t *net, const char *reason) {
    assert(net != NULL);
    assert(reason != NULL);
    const bool had_pin = net->responder_pin_ready;
    net->responder_qr_ready = false;
    net->responder_pin_ready = false;
    net->responder_expires_mono_ms = 0U;
    net->pair_info.active = false;
    net->pair_info.awaiting_sas_confirm = false;
    net->pair_info.completed = false;
    net->pair_info.failed = true;
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    sync_secure_zero(net->responder_pin, sizeof(net->responder_pin));
    (void)snprintf(net->pair_info.error_msg, sizeof(net->pair_info.error_msg), "%s", reason);
    (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "%s", reason);
    if (had_pin) {
        net->mdns_clear_pair_pending = true;
        wake_worker_pipe(net);
    }
}

static void enrich_paired_from_discovered_locked(
    const scratch_sync_net_t *net,
    scratch_peer_record_t *rec
) {
    assert(net != NULL);
    assert(rec != NULL);
    for (size_t i = 0U; i < net->mdns_peer_count && i < SYNC_MAX_DISCOVERED_PEERS; ++i) {
        if (strcmp(net->mdns_peers[i].peer_id, rec->peer_id) == 0) {
            if (net->mdns_peers[i].name[0] != '\0'
                && (rec->name[0] == '\0' || strcmp(rec->name, "New Paired Device") == 0)) {
                (void)snprintf(rec->name, sizeof(rec->name), "%s", net->mdns_peers[i].name);
            }
            if (rec->endpoint_count == 0U && net->mdns_peers[i].endpoint[0] != '\0') {
                (void)snprintf(rec->endpoints[0], SCRATCH_PEER_ENDPOINT_MAX, "%s", net->mdns_peers[i].endpoint);
                rec->endpoint_count = 1U;
            }
            break;
        }
    }
}

static bool run_net_sync_exchange(
    scratch_sync_net_t *net,
    int fd,
    bool is_initiator,
    const char *target_peer_id,
    const uint8_t *pre_msg1,
    size_t pre_msg1_len
);

static void consume_responder_pin_after_auth(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);
    pthread_mutex_lock(&net->lock);
    net->responder_pin_ready = false;
    net->responder_expires_mono_ms = 0U;
    net->responder_pair_failures = 0U;
    sync_secure_zero(net->responder_pin, sizeof(net->responder_pin));
    (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Exchanging ML-KEM-1024 keys...");
    pthread_mutex_unlock(&net->lock);
    update_mdns_pair_flag(net, false);
    post_event_cb(net);
}

static bool run_pake_pair_session(
    scratch_sync_net_t *net,
    scratch_peer_store_t *snap,
    pair_worker_arg_t *pa,
    int fd,
    const char *used_ep,
    scratch_peer_record_t *out_peer
) {
    assert(net != NULL && snap != NULL);
    assert(pa != NULL && out_peer != NULL);

    uint8_t msg_local[SCRATCHSYNC_PAKE_MSG_LEN];
    uint8_t msg_peer[SCRATCHSYNC_PAKE_MSG_LEN];
    size_t peer_len = 0U;
    uint8_t pake_psk[SCRATCHSYNC_KEY_LEN];
    uint8_t prologue[SCRATCHSYNC_PAKE_PROLOGUE_LEN];

    ScratchPakeHandle *ph = NULL;
    bool pake_ok = false;
    if (pa->is_initiator) {
        ph = scratchpake_new_initiator(pa->pake_pin, msg_local, sizeof(msg_local));
        pake_ok = (ph != NULL)
            && write_outer_frame(fd, msg_local, sizeof(msg_local), true)
            && read_outer_frame(fd, msg_peer, sizeof(msg_peer), &peer_len, true)
            && (peer_len == SCRATCHSYNC_PAKE_MSG_LEN)
            && (scratchpake_finish_initiator(ph, msg_peer, peer_len, pake_psk, prologue, sizeof(prologue)) == SCRATCHSYNC_OK);
    } else {
        ph = scratchpake_new_responder(pa->pake_pin, pa->first_msg1, pa->first_msg1_len, msg_local, sizeof(msg_local));
        pake_ok = (ph != NULL)
            && write_outer_frame(fd, msg_local, sizeof(msg_local), true)
            && (scratchpake_finish_responder(ph, pake_psk, prologue, sizeof(prologue)) == SCRATCHSYNC_OK);
    }
    scratchpake_free(ph);
    sync_secure_zero(pa->pake_pin, sizeof(pa->pake_pin));
    if (!pake_ok) {
        sync_secure_zero(pake_psk, sizeof(pake_psk));
        sync_secure_zero(prologue, sizeof(prologue));
        return false;
    }

    ScratchPairHandle *h = pa->is_initiator
        ? scratchpair_new_pake_initiator(snap->identity.priv_key, pake_psk, prologue, sizeof(prologue))
        : scratchpair_new_pake_responder(snap->identity.priv_key, pake_psk, prologue, sizeof(prologue));
    sync_secure_zero(pake_psk, sizeof(pake_psk));
    sync_secure_zero(prologue, sizeof(prologue));
    if (h == NULL) {
        return false;
    }

    bool ok = run_pair_xxpsk3(h, fd, pa->is_initiator, NULL, 0U);
    if (ok && !pa->is_initiator) {
        consume_responder_pin_after_auth(net);
    }
    const char *rname = (pa->remote_name[0] != '\0') ? pa->remote_name : "New Paired Device";
    ok = ok && run_pair_nonces_and_pq(h, fd, pa->is_initiator)
        && finalize_confirmed_pair(h, fd, snap, false, rname, used_ep, pa->ble_hint, out_peer);
    scratchpair_free(h);
    return ok;
}

static void consume_responder_qr_after_auth(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);
    pthread_mutex_lock(&net->lock);
    net->responder_qr_ready = false;
    net->responder_expires_mono_ms = 0U;
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Exchanging ML-KEM-1024 keys...");
    pthread_mutex_unlock(&net->lock);
    post_event_cb(net);
}

static bool run_qr_responder_auto_pair(
    scratch_sync_net_t *net,
    scratch_peer_store_t *snap,
    pair_worker_arg_t *pa,
    int fd,
    scratch_peer_record_t *out_peer
) {
    assert(net != NULL && snap != NULL);
    assert(pa != NULL && out_peer != NULL);

    ScratchPairHandle *h = scratchpair_new_responder(
        snap->identity.priv_key, snap->identity.pub_key, pa->qr_psk
    );
    if (h == NULL) {
        return false;
    }
    bool ok = run_pair_xxpsk3(
        h, fd, false, (pa->first_msg1_len > 0U) ? pa->first_msg1 : NULL, pa->first_msg1_len
    );
    if (ok) {
        consume_responder_qr_after_auth(net);
        ok = run_pair_nonces_and_pq(h, fd, false);
    }
    uint8_t *sas_raw = NULL;
    size_t sas_len = 0U;
    if (ok && scratchpair_sas_words(h, &sas_raw, &sas_len) == SCRATCHSYNC_OK
        && sas_raw != NULL && sas_len < 128U) {
        pthread_mutex_lock(&net->lock);
        net->pair_info.awaiting_sas_confirm = true;
        memcpy(net->pair_info.sas_words, sas_raw, sas_len);
        net->pair_info.sas_words[sas_len] = '\0';
        (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Confirming pairing...");
        pthread_mutex_unlock(&net->lock);
        post_event_cb(net);
        ok = finalize_confirmed_pair(
            h, fd, snap, false, "New Paired Device", NULL, NULL, out_peer
        );
    } else {
        ok = false;
    }
    scratchsync_free_bytes(sas_raw, sas_len);
    scratchpair_free(h);
    return ok;
}

static void trigger_post_pair_first_sync(
    scratch_sync_net_t *net,
    const scratch_peer_record_t *paired,
    const char *used_ep
) {
    assert(net != NULL);
    assert(paired != NULL);

    if (used_ep == NULL || used_ep[0] == '\0' || sync_net_is_stopping(net)) {
        return;
    }
    const int sfd = dial_endpoint_tcp_ex(used_ep, net);
    if (sfd < 0) {
        return;
    }
    const bool synced = run_net_sync_exchange(net, sfd, true, paired->peer_id, NULL, 0U);
    (void)close(sfd);
    if (synced) {
        pthread_mutex_lock(&net->lock);
        const scratch_peer_record_t *cur = scratch_peer_store_find_by_id(&net->store, paired->peer_id);
        if (cur != NULL && cur->name[0] != '\0') {
            (void)snprintf(net->last_paired_peer_name, sizeof(net->last_paired_peer_name), "%s", cur->name);
        }
        (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Paired & synced!");
        pthread_mutex_unlock(&net->lock);
        post_event_cb(net);
    }
}

static bool record_pair_success_locked(
    scratch_sync_net_t *net,
    bool is_responder,
    const char *used_ep,
    scratch_peer_record_t *to_save,
    bool *out_clear_mdns_pair
) {
    assert(net != NULL && to_save != NULL);
    assert(out_clear_mdns_pair != NULL);

    enrich_paired_from_discovered_locked(net, to_save);
    const bool saved = (scratch_peer_store_upsert_peer(&net->store, to_save) == SCRATCH_PEER_OK);
    *out_clear_mdns_pair = net->responder_pin_ready;
    net->responder_qr_ready = false;
    net->responder_pin_ready = false;
    net->responder_expires_mono_ms = 0U;
    net->responder_pair_failures = 0U;
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    sync_secure_zero(net->responder_pin, sizeof(net->responder_pin));
    net->pair_info.active = false;
    net->pair_info.completed = saved;
    net->pair_info.failed = !saved;
    if (saved) {
        net->pairing_succeeded = true;
        (void)snprintf(net->pair_info.remote_peer_id, sizeof(net->pair_info.remote_peer_id), "%s", to_save->peer_id);
        (void)snprintf(net->last_paired_peer_id, sizeof(net->last_paired_peer_id), "%s", to_save->peer_id);
        (void)snprintf(net->last_paired_peer_name, sizeof(net->last_paired_peer_name), "%s", to_save->name);
        (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Syncing *scratch*...");
        if (!is_responder && used_ep != NULL && used_ep[0] != '\0') {
            return true;
        }
        net->sync_requested = true;
        wake_worker_pipe(net);
    } else {
        (void)snprintf(net->pair_info.error_msg, sizeof(net->pair_info.error_msg), "Failed to save paired peer.");
        (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Failed to save paired peer.");
    }
    return false;
}

static bool record_pair_failure_locked(
    scratch_sync_net_t *net,
    bool is_responder,
    bool is_pake
) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);

    if (is_responder) {
        net->responder_pair_failures++;
        const bool expired = (now_mono_ms() >= net->responder_expires_mono_ms);
        const bool active_resp = is_pake ? net->responder_pin_ready : net->responder_qr_ready;
        if (net->pair_decision == -1 || net->stop_requested || !active_resp || expired) {
            lock_out_responder_pairing(net, "Pairing cancelled or expired.");
            return true;
        }
        if (net->responder_pair_failures >= SYNC_MAX_PAIR_FAILURES) {
            lock_out_responder_pairing(net, "Pairing locked out after 3 failed attempts.");
            return true;
        }
        (void)snprintf(
            net->pairing_stage, sizeof(net->pairing_stage), "Wrong PIN (attempt %u of %u)",
            (unsigned int)net->responder_pair_failures, (unsigned int)SYNC_MAX_PAIR_FAILURES
        );
        return false;
    }
    net->pair_info.active = false;
    net->pair_info.completed = false;
    net->pair_info.failed = true;
    if (net->pair_info.error_msg[0] == '\0') {
        (void)snprintf(net->pair_info.error_msg, sizeof(net->pair_info.error_msg), "Pairing did not complete.");
    }
    (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "%.63s", net->pair_info.error_msg);
    return false;
}

static void record_pair_worker_outcome(
    scratch_sync_net_t *net,
    bool ok,
    bool is_responder,
    bool is_pake,
    const scratch_peer_record_t *paired,
    const char *used_ep
) {
    assert(net != NULL);
    assert(paired != NULL);

    bool clear_mdns_pair = false;
    bool run_first_sync = false;
    scratch_peer_record_t to_save = *paired;

    pthread_mutex_lock(&net->lock);
    net->pair_info.awaiting_sas_confirm = false;
    if (ok) {
        run_first_sync = record_pair_success_locked(
            net, is_responder, used_ep, &to_save, &clear_mdns_pair
        );
    } else {
        clear_mdns_pair = record_pair_failure_locked(net, is_responder, is_pake);
    }
    net->pair_thread_finished = true;
    pthread_mutex_unlock(&net->lock);

    if (clear_mdns_pair) {
        update_mdns_pair_flag(net, false);
    }
    post_event_cb(net);
    if (run_first_sync) {
        trigger_post_pair_first_sync(net, &to_save, used_ep);
    }
    sync_secure_zero(&to_save, sizeof(to_save));
}

static void *pair_worker_main(void *arg) {
    assert(arg != NULL);
    pair_worker_arg_t *pa = (pair_worker_arg_t *)arg;
    scratch_sync_net_t *net = pa->net;
    assert(net != NULL);

    int fd = pa->fd;
    const char *used_ep = NULL;
    if (pa->is_initiator && fd < 0) {
        for (size_t i = 0U; i < pa->endpoint_count && i < SCRATCH_PEER_MAX_ENDPOINTS; ++i) {
            if (sync_net_is_stopping(net)) {
                break;
            }
            fd = dial_endpoint_tcp_ex(pa->endpoints[i], net);
            if (fd >= 0) {
                used_ep = pa->endpoints[i];
                break;
            }
        }
    }

    bool ok = false;
    scratch_peer_record_t paired;
    memset(&paired, 0, sizeof(paired));
    if (fd >= 0) {
        scratch_peer_store_t snap;
        pthread_mutex_lock(&net->lock);
        net->pair_fd = fd;
        snap = net->store;
        pthread_mutex_unlock(&net->lock);

        if (pa->is_pake) {
            ok = run_pake_pair_session(net, &snap, pa, fd, used_ep, &paired);
        } else if (!pa->is_initiator) {
            ok = run_qr_responder_auto_pair(net, &snap, pa, fd, &paired);
        } else {
            ok = pair_fd_internal(
                &snap, false, fd, true,
                (pa->first_msg1_len > 0U) ? pa->first_msg1 : NULL, pa->first_msg1_len,
                pa->expected_remote_pub, pa->qr_psk, pa->remote_name,
                used_ep, pa->ble_hint, gui_sas_confirm_cb, net, &paired
            );
        }
        scratch_peer_store_zeroize(&snap);
        pthread_mutex_lock(&net->lock);
        net->pair_fd = -1;
        pthread_mutex_unlock(&net->lock);
        (void)close(fd);
    }
    record_pair_worker_outcome(net, ok, !pa->is_initiator, pa->is_pake, &paired, used_ep);
    sync_secure_zero(&paired, sizeof(paired));
    sync_secure_zero(pa, sizeof(*pa));
    free(pa);
    return NULL;
}

static void join_pair_thread_if_started(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);

    pthread_mutex_lock(&net->lock);
    const bool started = net->pair_thread_started;
    if (started) {
        net->pair_info.active = false;
        net->pair_decision = -1;
        if (net->pair_fd >= 0) {
            (void)shutdown(net->pair_fd, SHUT_RDWR);
        }
        (void)pthread_cond_broadcast(&net->pair_cond);
    }
    pthread_mutex_unlock(&net->lock);

    if (started) {
        (void)pthread_join(net->pair_thread, NULL);
        pthread_mutex_lock(&net->lock);
        net->pair_thread_started = false;
        net->pair_thread_finished = false;
        net->pair_fd = -1;
        pthread_mutex_unlock(&net->lock);
    }
}

/* ==================== Inbound/Outbound Sync Dispatch & Worker ==================== */

static void notify_post_sync_result(
    scratch_sync_net_t *net,
    bool changed,
    bool conflict,
    const char *conflict_file
) {
    assert(net != NULL);
    assert(conflict_file != NULL);

    if (changed) {
        pthread_mutex_lock(&net->lock);
        const scratch_format_mode_t fmt = net->cfg.editor_format_mode;
        pthread_mutex_unlock(&net->lock);
        char *text = NULL;
        size_t len = 0U;
        if (scratch_storage_load_buffer(&net->paths, fmt, &text, &len) == SCRATCH_STORAGE_OK) {
            post_merged_cb(net, text, len, conflict, conflict_file);
            free(text);
        }
    }
    pthread_mutex_lock(&net->lock);
    net->last_sync_unix = now_unix_secs();
    net->state = conflict ? SCRATCH_SYNC_STATE_CONFLICT : SCRATCH_SYNC_STATE_SYNCED;
    net->last_error[0] = '\0';
    pthread_mutex_unlock(&net->lock);
    post_event_cb(net);
}

static void commit_net_sync_result(scratch_sync_net_t *net, const sync_session_result_t *res) {
    assert(net != NULL);
    assert(res != NULL);

    pthread_mutex_lock(&net->lock);
    if (res->has_merged_vv) {
        char combined_vv[SCRATCH_VV_JSON_MAX];
        merge_vv_json_max(net->store.local_vv_json, res->merged_vv, combined_vv, sizeof(combined_vv));
        (void)snprintf(net->store.local_vv_json, sizeof(net->store.local_vv_json), "%s", combined_vv);
    }
    if (res->has_merged_hlc) {
        (void)scratch_peer_store_absorb_hlc_mem(&net->store, res->merged_hlc);
    }
    if (res->has_post_merge_sha) {
        memcpy(net->store.last_known_disk_sha, res->post_merge_sha, sizeof(net->store.last_known_disk_sha));
        net->store.last_known_vv_counter = scratch_peer_store_local_vv_counter(&net->store);
    }
    scratch_peer_record_t *peer = scratch_peer_store_find_by_id(&net->store, res->remote_id);
    if (peer != NULL) {
        peer->last_seen_unix = now_unix_secs();
        if (res->remote_name[0] != '\0' && strcmp(peer->name, "New Paired Device") == 0) {
            (void)snprintf(peer->name, sizeof(peer->name), "%s", res->remote_name);
        }
        if (strcmp(net->last_paired_peer_id, res->remote_id) == 0) {
            (void)snprintf(net->last_paired_peer_name, sizeof(net->last_paired_peer_name), "%s", peer->name);
            (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Paired & synced!");
        }
    }
    (void)scratch_peer_store_save(&net->store);
    pthread_mutex_unlock(&net->lock);
}

static bool run_net_sync_exchange(
    scratch_sync_net_t *net,
    int fd,
    bool is_initiator,
    const char *target_peer_id,
    const uint8_t *pre_msg1,
    size_t pre_msg1_len
) {
    assert(net != NULL);
    assert(fd >= 0);

    uint64_t slot_gen = 0U;
    if (is_initiator && target_peer_id != NULL) {
        slot_gen = active_sync_try_acquire(net, target_peer_id, fd, true);
        if (slot_gen == 0U) {
            return false;
        }
    }

    scratch_peer_store_t snap;
    char dev_name[SCRATCH_PEER_NAME_MAX];
    pthread_mutex_lock(&net->lock);
    snap = net->store;
    const scratch_format_mode_t fmt = net->cfg.editor_format_mode;
    (void)snprintf(dev_name, sizeof(dev_name), "%s", net->cfg.sync_device_name);
    pthread_mutex_unlock(&net->lock);

    sync_session_result_t res;
    const bool ok = sync_exchange_fd_internal(
        net, &snap, &net->paths, fmt, dev_name, fd, is_initiator,
        target_peer_id, pre_msg1, pre_msg1_len, &slot_gen, &res
    );
    if (slot_gen != 0U) {
        active_sync_release(net, is_initiator ? target_peer_id : res.remote_id, slot_gen);
    }
    scratch_peer_store_zeroize(&snap);

    if (ok) {
        commit_net_sync_result(net, &res);
        notify_post_sync_result(net, res.changed, res.conflict, res.conflict_archive);
    }
    return ok;
}

static bool spawn_inbound_pair_worker(
    scratch_sync_net_t *net,
    int fd,
    bool is_pake,
    const uint8_t *first,
    size_t flen
) {
    assert(net != NULL);
    assert(fd >= 0);

    pthread_mutex_lock(&net->lock);
    if (net->pair_thread_started && net->pair_thread_finished) {
        const pthread_t old_thr = net->pair_thread;
        net->pair_thread_started = false;
        net->pair_thread_finished = false;
        pthread_mutex_unlock(&net->lock);
        (void)pthread_join(old_thr, NULL);
        pthread_mutex_lock(&net->lock);
    }
    const uint64_t now_ms = now_mono_ms();
    if ((net->responder_qr_ready || net->responder_pin_ready)
        && now_ms >= net->responder_expires_mono_ms) {
        lock_out_responder_pairing(net, "Pairing code expired.");
    }
    const bool mode_ready = is_pake ? net->responder_pin_ready : net->responder_qr_ready;
    const bool ready = mode_ready
        && !net->pair_thread_started
        && net->responder_pair_failures < SYNC_MAX_PAIR_FAILURES
        && (now_ms < net->responder_expires_mono_ms);
    pair_worker_arg_t *pa = ready ? (pair_worker_arg_t *)calloc(1U, sizeof(pair_worker_arg_t)) : NULL;
    if (pa != NULL) {
        pa->net = net;
        pa->is_initiator = false;
        pa->is_pake = is_pake;
        pa->fd = fd;
        memcpy(pa->first_msg1, first, flen);
        pa->first_msg1_len = flen;
        if (is_pake) {
            memcpy(pa->pake_pin, net->responder_pin, sizeof(pa->pake_pin));
            (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Verifying PIN & PQ keys...");
        } else {
            memcpy(pa->qr_psk, net->responder_qr_psk, SCRATCHSYNC_KEY_LEN);
        }
        if (pthread_create(&net->pair_thread, NULL, pair_worker_main, pa) == 0) {
            net->pair_thread_started = true;
            net->pair_thread_finished = false;
            net->pair_fd = fd;
            pthread_mutex_unlock(&net->lock);
            return true;
        }
        sync_secure_zero(pa, sizeof(*pa));
        free(pa);
    }
    pthread_mutex_unlock(&net->lock);
    return false;
}

static void handle_inbound_stream(scratch_sync_net_t *net, int fd, size_t slot_idx) {
    assert(net != NULL);
    assert(fd >= 0);

    uint8_t first[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t flen = 0U;
    if (!read_outer_frame(fd, first, sizeof(first), &flen, true)) {
        pthread_mutex_lock(&net->lock);
        if (slot_idx < SYNC_MAX_INBOUND_CONNS) {
            net->inbound_fds[slot_idx] = -1;
        }
        pthread_mutex_unlock(&net->lock);
        (void)close(fd);
        return;
    }
    const bool is_pake = (flen == SCRATCHSYNC_PAKE_MSG_LEN && first[0] == SCRATCHSYNC_PAKE_FRAME_TAG);
    if (is_pake || flen == SCRATCHSYNC_XXPSK3_MSG1_LEN) {
        pthread_mutex_lock(&net->lock);
        if (slot_idx < SYNC_MAX_INBOUND_CONNS) {
            net->inbound_fds[slot_idx] = -1;
        }
        pthread_mutex_unlock(&net->lock);
        if (spawn_inbound_pair_worker(net, fd, is_pake, first, flen)) {
            return;
        }
        (void)close(fd);
        return;
    }
    if (flen == SCRATCHSYNC_IKPSK2_MSG1_LEN) {
        (void)run_net_sync_exchange(net, fd, false, NULL, first, flen);
    }
    pthread_mutex_lock(&net->lock);
    if (slot_idx < SYNC_MAX_INBOUND_CONNS) {
        net->inbound_fds[slot_idx] = -1;
    }
    pthread_mutex_unlock(&net->lock);
    (void)close(fd);
}

static void *inbound_conn_thread_main(void *arg) {
    assert(arg != NULL);
    inbound_conn_arg_t *ia = (inbound_conn_arg_t *)arg;
    scratch_sync_net_t *net = ia->net;
    const int fd = ia->fd;
    const size_t slot_idx = ia->slot_idx;
    free(ia);
    assert(net != NULL);
    assert(fd >= 0);

    handle_inbound_stream(net, fd, slot_idx);

    pthread_mutex_lock(&net->lock);
    if (slot_idx < SYNC_MAX_INBOUND_CONNS) {
        net->inbound_fds[slot_idx] = -1;
    }
    if (net->active_inbound_conns > 0U) {
        net->active_inbound_conns--;
    }
    (void)pthread_cond_broadcast(&net->inbound_cond);
    pthread_mutex_unlock(&net->lock);
    return NULL;
}

static void spawn_inbound_conn_thread(scratch_sync_net_t *net, int fd) {
    assert(net != NULL);
    assert(fd >= 0);

    pthread_mutex_lock(&net->lock);
    size_t slot_idx = SYNC_MAX_INBOUND_CONNS;
    if (!net->stop_requested && net->active_inbound_conns < SYNC_MAX_INBOUND_CONNS) {
        for (size_t s = 0U; s < SYNC_MAX_INBOUND_CONNS; ++s) {
            if (net->inbound_fds[s] < 0) {
                slot_idx = s;
                break;
            }
        }
    }
    inbound_conn_arg_t *ia = (slot_idx < SYNC_MAX_INBOUND_CONNS)
        ? (inbound_conn_arg_t *)calloc(1U, sizeof(inbound_conn_arg_t)) : NULL;
    if (ia == NULL) {
        pthread_mutex_unlock(&net->lock);
        (void)close(fd);
        return;
    }
    ia->net = net;
    ia->fd = fd;
    ia->slot_idx = slot_idx;
    net->inbound_fds[slot_idx] = fd;
    net->active_inbound_conns++;
    pthread_mutex_unlock(&net->lock);

    pthread_attr_t attr;
    bool spawned = false;
    if (pthread_attr_init(&attr) == 0) {
        pthread_t thr;
        if (pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0
            && pthread_create(&thr, &attr, inbound_conn_thread_main, ia) == 0) {
            spawned = true;
        }
        (void)pthread_attr_destroy(&attr);
    }
    if (!spawned) {
        free(ia);
        pthread_mutex_lock(&net->lock);
        net->inbound_fds[slot_idx] = -1;
        if (net->active_inbound_conns > 0U) {
            net->active_inbound_conns--;
        }
        (void)pthread_cond_broadcast(&net->inbound_cond);
        pthread_mutex_unlock(&net->lock);
        (void)close(fd);
    }
}

static bool ble_hint_matches_device(
    const char *ble_hint,
    const char *remote_addr,
    uint16_t remote_psm
) {
    _Static_assert(SCRATCH_PEER_BLE_HINT_MAX == 64U, "ble hint max");
    if (ble_hint == NULL || ble_hint[0] == '\0') {
        return false;
    }
    assert(ble_hint != NULL);
    if (remote_addr != NULL && remote_addr[0] != '\0' && strstr(ble_hint, remote_addr) != NULL) {
        return true;
    }
    if (remote_psm > 0U) {
        char psm_tag[24];
        const int n = snprintf(psm_tag, sizeof(psm_tag), "psm=%u", (unsigned int)remote_psm);
        if (n > 0 && (size_t)n < sizeof(psm_tag) && strstr(ble_hint, psm_tag) != NULL) {
            return true;
        }
    }
    return false;
}

static size_t build_ble_candidate_order(
    scratch_sync_net_t *net,
    const char *remote_addr,
    uint16_t remote_psm,
    char out_ids[SCRATCHSYNC_MAX_PEERS][SCRATCHSYNC_PEER_ID_HEX_BUF_LEN]
) {
    assert(net != NULL);
    assert(out_ids != NULL);

    scratch_peer_record_t peers[SCRATCHSYNC_MAX_PEERS];
    const size_t count = scratch_sync_net_list_peers(net, peers, SCRATCHSYNC_MAX_PEERS);
    size_t out_n = 0U;
    for (size_t pass = 0U; pass < 2U; ++pass) {
        for (size_t i = 0U; i < count && out_n < SCRATCHSYNC_MAX_PEERS; ++i) {
            const bool matched = ble_hint_matches_device(peers[i].ble_hint, remote_addr, remote_psm);
            if ((pass == 0U && matched) || (pass == 1U && !matched)) {
                (void)snprintf(
                    out_ids[out_n++], SCRATCHSYNC_PEER_ID_HEX_BUF_LEN, "%.32s", peers[i].peer_id
                );
            }
        }
    }
    for (size_t i = 0U; i < count; ++i) {
        sync_secure_zero(peers[i].session_psk, sizeof(peers[i].session_psk));
    }
    return out_n;
}

static void on_ble_stream_connected_ex(
    int stream_fd,
    bool is_initiator,
    const char *remote_addr,
    const char *remote_addr_type,
    uint16_t remote_psm,
    void *user_data
) {
    assert(stream_fd >= 0);
    assert(user_data != NULL);

    scratch_sync_net_t *net = (scratch_sync_net_t *)user_data;
    if (!is_initiator) {
        spawn_inbound_conn_thread(net, stream_fd);
        return;
    }

    char candidates[SCRATCHSYNC_MAX_PEERS][SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    const size_t cand_count = build_ble_candidate_order(net, remote_addr, remote_psm, candidates);
    int cur_fd = stream_fd;
    for (size_t i = 0U; i < cand_count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (sync_net_is_stopping(net)) {
            break;
        }
        if (cur_fd < 0) {
            if (net->ble == NULL || remote_addr == NULL || remote_psm == 0U) {
                break;
            }
            cur_fd = scratch_ble_sync_dial_device(
                net->ble, remote_addr, remote_addr_type, remote_psm
            );
            if (cur_fd < 0) {
                break;
            }
        }
        const bool ok = run_net_sync_exchange(net, cur_fd, true, candidates[i], NULL, 0U);
        (void)close(cur_fd);
        cur_fd = -1;
        if (ok) {
            break;
        }
    }
    if (cur_fd >= 0) {
        (void)close(cur_fd);
    }
}

static void on_ble_stream_connected(int l2cap_fd, bool is_initiator, void *user_data) {
    assert(l2cap_fd >= 0);
    assert(user_data != NULL);
    on_ble_stream_connected_ex(l2cap_fd, is_initiator, NULL, NULL, 0U, user_data);
}

static int dial_peer_best_endpoint(scratch_sync_net_t *net, const scratch_peer_record_t *peer) {
    assert(net != NULL);
    assert(peer != NULL);

    if (sync_net_is_stopping(net)) {
        return -1;
    }
    char mdns_ep[SCRATCH_PEER_ENDPOINT_MAX] = { 0 };
    pthread_mutex_lock(&net->lock);
    for (size_t i = 0U; i < net->mdns_peer_count && i < SYNC_MAX_DISCOVERED_PEERS; ++i) {
        if (strcmp(net->mdns_peers[i].peer_id, peer->peer_id) == 0) {
            (void)snprintf(mdns_ep, sizeof(mdns_ep), "%s", net->mdns_peers[i].endpoint);
            break;
        }
    }
    pthread_mutex_unlock(&net->lock);

    if (mdns_ep[0] != '\0') {
        const int fd = dial_endpoint_tcp_ex(mdns_ep, net);
        if (fd >= 0) {
            return fd;
        }
    }
    for (size_t i = 0U; i < peer->endpoint_count && i < SCRATCH_PEER_MAX_ENDPOINTS; ++i) {
        if (sync_net_is_stopping(net)) {
            return -1;
        }
        const int fd = dial_endpoint_tcp_ex(peer->endpoints[i], net);
        if (fd >= 0) {
            return fd;
        }
    }
    return -1;
}

static void poll_accept_nonblock_once(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);

    pthread_mutex_lock(&net->lock);
    const int lfd = net->listen_fd;
    const bool stopping = net->stop_requested;
    pthread_mutex_unlock(&net->lock);
    if (stopping || lfd < 0) {
        return;
    }
    struct pollfd pfd = { lfd, POLLIN, 0 };
    if (poll(&pfd, 1U, 0) > 0 && ((unsigned int)pfd.revents & (unsigned int)POLLIN) != 0U) {
        const int cfd = accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
            spawn_inbound_conn_thread(net, cfd);
        }
    }
}

static void run_outbound_sync_sweep(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);

    if (sync_net_is_stopping(net)) {
        return;
    }
    scratch_peer_record_t peers[SCRATCHSYNC_MAX_PEERS];
    const size_t count = scratch_sync_net_list_peers(net, peers, SCRATCHSYNC_MAX_PEERS);
    if (count == 0U) {
        return;
    }

    pthread_mutex_lock(&net->lock);
    net->state = SCRATCH_SYNC_STATE_SYNCING;
    pthread_mutex_unlock(&net->lock);
    post_event_cb(net);

    bool any_ok = false;
    for (size_t i = 0U; i < count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (sync_net_is_stopping(net)) {
            break;
        }
        poll_accept_nonblock_once(net);
        const int fd = dial_peer_best_endpoint(net, &peers[i]);
        if (fd < 0) {
            continue;
        }
        const bool ok = run_net_sync_exchange(net, fd, true, peers[i].peer_id, NULL, 0U);
        (void)close(fd);
        if (ok) {
            any_ok = true;
        }
    }
    for (size_t i = 0U; i < count; ++i) {
        sync_secure_zero(peers[i].session_psk, sizeof(peers[i].session_psk));
    }
    if (!any_ok && !sync_net_is_stopping(net)) {
        pthread_mutex_lock(&net->lock);
        if (net->state == SCRATCH_SYNC_STATE_SYNCING) {
            net->state = SCRATCH_SYNC_STATE_LISTENING;
        }
        pthread_mutex_unlock(&net->lock);
        post_event_cb(net);
    }
}

static void drain_wake_pipe(int fd) {
    assert(fd >= 0);
    _Static_assert(SYNC_WORKER_POLL_MS > 0, "poll ms positive");
    uint8_t sink[64];
    for (size_t i = 0U; i < 8U; ++i) {
        if (read(fd, sink, sizeof(sink)) <= 0) {
            break;
        }
    }
}

static int min_poll_timeout_ms(int cur_ms, uint64_t rem_ms) {
    _Static_assert(SYNC_WORKER_POLL_MS > 0, "poll ms positive");
    const int clamped = (rem_ms > (uint64_t)INT_MAX)
        ? INT_MAX
        : ((rem_ms == 0U) ? 1 : (int)rem_ms);
    if (cur_ms < 0 || clamped < cur_ms) {
        return clamped;
    }
    return cur_ms;
}

static void flush_dirty_vv_unlocked(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->paths.data_home[0] == '/');

    scratch_peer_store_t snap;
    bool need_flush = false;
    pthread_mutex_lock(&net->lock);
    if (net->vv_dirty) {
        memset(&snap, 0, sizeof(snap));
        snap.paths = net->store.paths;
        (void)snprintf(snap.vv_file, sizeof(snap.vv_file), "%s", net->store.vv_file);
        (void)snprintf(snap.state_file, sizeof(snap.state_file), "%s", net->store.state_file);
        (void)snprintf(snap.local_vv_json, sizeof(snap.local_vv_json), "%s", net->store.local_vv_json);
        (void)snprintf(snap.local_hlc, sizeof(snap.local_hlc), "%s", net->store.local_hlc);
        (void)snprintf(snap.last_known_disk_sha, sizeof(snap.last_known_disk_sha), "%s", net->store.last_known_disk_sha);
        snap.last_known_vv_counter = net->store.last_known_vv_counter;
        net->vv_dirty = false;
        need_flush = true;
    }
    pthread_mutex_unlock(&net->lock);
    if (need_flush) {
        (void)scratch_peer_store_save_vv(&snap);
    }
}

static bool poll_worker_tick_flags(
    scratch_sync_net_t *net,
    int *out_lfd,
    int *out_wfd,
    bool *out_do_sweep,
    bool *out_do_ble_scan,
    bool *out_clear_mdns_pair,
    int *out_poll_ms
) {
    assert(net != NULL);
    assert(out_lfd != NULL && out_wfd != NULL);
    assert(out_do_sweep != NULL && out_do_ble_scan != NULL && out_poll_ms != NULL);

    pthread_mutex_lock(&net->lock);
    const bool stopping = net->stop_requested;
    *out_lfd = net->listen_fd;
    *out_wfd = net->wake_pipe[0];
    bool do_sweep = net->sync_requested;
    net->sync_requested = false;
    *out_do_ble_scan = net->ble_scan_requested;
    net->ble_scan_requested = false;
    *out_clear_mdns_pair = net->mdns_clear_pair_pending;
    net->mdns_clear_pair_pending = false;

    int timeout_ms = -1;
    const uint64_t now_ms = now_mono_ms();
    if (net->next_debounce_ms > 0U) {
        if (now_ms >= net->next_debounce_ms) {
            net->next_debounce_ms = 0U;
            do_sweep = true;
        } else {
            timeout_ms = min_poll_timeout_ms(timeout_ms, net->next_debounce_ms - now_ms);
        }
    }
    const uint64_t now_s = now_unix_secs();
    if (net->cfg.sync_auto_sync_secs > 0 && net->store.peer_count > 0U) {
        const uint64_t interval_s = (uint64_t)net->cfg.sync_auto_sync_secs;
        const uint64_t elapsed_s = (now_s >= net->last_auto_sync_unix)
            ? (now_s - net->last_auto_sync_unix) : interval_s;
        if (elapsed_s >= interval_s) {
            net->last_auto_sync_unix = now_s;
            do_sweep = true;
        } else {
            timeout_ms = min_poll_timeout_ms(timeout_ms, (interval_s - elapsed_s) * 1000U);
        }
    }
    if (net->responder_qr_ready || net->responder_pin_ready) {
        if (now_ms >= net->responder_expires_mono_ms) {
            if (net->responder_pin_ready) {
                *out_clear_mdns_pair = true;
            }
            net->responder_qr_ready = false;
            net->responder_pin_ready = false;
            net->responder_expires_mono_ms = 0U;
            net->pair_info.active = false;
            sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
            sync_secure_zero(net->responder_pin, sizeof(net->responder_pin));
        } else {
            timeout_ms = min_poll_timeout_ms(timeout_ms, net->responder_expires_mono_ms - now_ms);
        }
    }
    pthread_mutex_unlock(&net->lock);
    *out_do_sweep = do_sweep;
    *out_poll_ms = timeout_ms;
    return !stopping && (*out_lfd >= 0) && (*out_wfd >= 0);
}

static void *sync_worker_main(void *arg) {
    assert(arg != NULL);
    scratch_sync_net_t *net = (scratch_sync_net_t *)arg;
    assert(net->listen_fd >= 0);

    for (uint64_t iter = 0U; iter < UINT64_MAX; ++iter) {
        flush_dirty_vv_unlocked(net);
        int lfd = -1;
        int wfd = -1;
        bool do_sweep = false;
        bool do_ble_scan = false;
        bool clear_mdns_pair = false;
        int poll_ms = -1;
        if (!poll_worker_tick_flags(
                net, &lfd, &wfd, &do_sweep, &do_ble_scan, &clear_mdns_pair, &poll_ms)) {
            break;
        }
        if (clear_mdns_pair) {
            update_mdns_pair_flag(net, false);
        }
        if (do_sweep) {
            run_outbound_sync_sweep(net);
        }
        if (do_ble_scan && !sync_net_is_stopping(net) && net->ble != NULL && net->ble_active) {
            scratch_ble_sync_trigger_scan(net->ble);
        }
        if (sync_net_is_stopping(net)) {
            break;
        }
        struct pollfd pfds[2] = { { lfd, POLLIN, 0 }, { wfd, POLLIN, 0 } };
        const int rc = poll(pfds, 2U, poll_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (rc > 0 && ((unsigned int)pfds[1].revents & (unsigned int)POLLIN) != 0U) {
            drain_wake_pipe(wfd);
        }
        if (rc > 0 && ((unsigned int)pfds[0].revents & (unsigned int)POLLIN) != 0U) {
            const int cfd = accept(lfd, NULL, NULL);
            if (cfd >= 0) {
                (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
                spawn_inbound_conn_thread(net, cfd);
            }
        }
    }
    return NULL;
}

/* ==================== Public API Implementation ==================== */

static bool init_monotonic_cond(pthread_cond_t *cond) {
    assert(cond != NULL);
    _Static_assert(CLOCK_MONOTONIC >= 0, "CLOCK_MONOTONIC must be non-negative");

    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) {
        return false;
    }
    const bool ok = (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) == 0)
        && (pthread_cond_init(cond, &cattr) == 0);
    (void)pthread_condattr_destroy(&cattr);
    return ok;
}

static void init_sync_net_defaults(
    scratch_sync_net_t *net,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    scratch_sync_merged_cb merged_cb,
    scratch_sync_event_cb event_cb,
    void *user_data
) {
    assert(net != NULL);
    assert(paths != NULL && cfg != NULL);

    net->paths = *paths;
    net->cfg = *cfg;
    net->merged_cb = merged_cb;
    net->event_cb = event_cb;
    net->user_data = user_data;
    net->listen_fd = -1;
    net->wake_pipe[0] = -1;
    net->wake_pipe[1] = -1;
    net->pair_fd = -1;
    net->state = SCRATCH_SYNC_STATE_OFFLINE;
    for (size_t i = 0U; i < SYNC_MAX_INBOUND_CONNS; ++i) {
        net->inbound_fds[i] = -1;
    }
    for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
        net->active_syncs[i].fd = -1;
    }
}

scratch_sync_net_t *scratch_sync_net_create(
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    scratch_sync_merged_cb merged_cb,
    scratch_sync_event_cb event_cb,
    void *user_data
) {
    assert(paths != NULL);
    assert(cfg != NULL);

    if (paths == NULL || cfg == NULL) {
        return NULL;
    }
    scratch_sync_net_t *net = (scratch_sync_net_t *)calloc(1U, sizeof(scratch_sync_net_t));
    if (net == NULL) {
        return NULL;
    }
    if (pthread_mutex_init(&net->lock, NULL) != 0) {
        free(net);
        return NULL;
    }
    if (pthread_mutex_init(&net->merge_lock, NULL) != 0) {
        (void)pthread_mutex_destroy(&net->lock);
        free(net);
        return NULL;
    }
    net->idle_guard = idle_guard_create();
    if (net->idle_guard == NULL
        || !init_monotonic_cond(&net->pair_cond)
        || !init_monotonic_cond(&net->inbound_cond)) {
        if (net->idle_guard != NULL) {
            idle_guard_unref(net->idle_guard);
        }
        (void)pthread_cond_destroy(&net->pair_cond);
        (void)pthread_mutex_destroy(&net->merge_lock);
        (void)pthread_mutex_destroy(&net->lock);
        free(net);
        return NULL;
    }
    init_sync_net_defaults(net, paths, cfg, merged_cb, event_cb, user_data);

    if (scratch_peer_store_load(paths, &net->store) != SCRATCH_PEER_OK) {
        idle_guard_unref(net->idle_guard);
        (void)pthread_cond_destroy(&net->inbound_cond);
        (void)pthread_cond_destroy(&net->pair_cond);
        (void)pthread_mutex_destroy(&net->merge_lock);
        (void)pthread_mutex_destroy(&net->lock);
        free(net);
        return NULL;
    }
    return net;
}

static bool bind_listener_and_wake_pipe(
    uint16_t req_port,
    int *out_lfd,
    uint16_t *out_port,
    int out_wpipe[2]
) {
    assert(out_lfd != NULL);
    assert(out_port != NULL);
    assert(out_wpipe != NULL);

    *out_lfd = open_tcp_listener(req_port, out_port);
    if (*out_lfd < 0 && req_port != 0U) {
        *out_lfd = open_tcp_listener(0U, out_port);
    }
    out_wpipe[0] = -1;
    out_wpipe[1] = -1;
    if (*out_lfd < 0 || pipe(out_wpipe) != 0) {
        if (*out_lfd >= 0) {
            (void)close(*out_lfd);
            *out_lfd = -1;
        }
        return false;
    }
    for (size_t i = 0U; i < 2U; ++i) {
        (void)fcntl(out_wpipe[i], F_SETFD, FD_CLOEXEC);
        const int fl = fcntl(out_wpipe[i], F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(out_wpipe[i], F_SETFL, (int)((unsigned int)fl | (unsigned int)O_NONBLOCK));
        }
    }
    return true;
}

static void seed_startup_vv_if_needed(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->store.identity.loaded);

    pthread_mutex_lock(&net->lock);
    const bool empty_vv = is_empty_vv_json(net->store.local_vv_json);
    const scratch_format_mode_t fmt = net->cfg.editor_format_mode;
    pthread_mutex_unlock(&net->lock);
    if (!empty_vv) {
        return;
    }

    char *text = NULL;
    size_t len = 0U;
    if (scratch_storage_load_buffer(&net->paths, fmt, &text, &len) == SCRATCH_STORAGE_OK) {
        free(text);
        if (len > 0U) {
            scratch_peer_store_t snap;
            char seeded_vv[SCRATCH_VV_JSON_MAX] = "{}";
            pthread_mutex_lock(&net->lock);
            snap = net->store;
            pthread_mutex_unlock(&net->lock);
            seed_empty_vv_if_buffer_nonempty(net, &snap, len, seeded_vv);
            scratch_peer_store_zeroize(&snap);
        }
    }
}

static void start_ble_transport_if_enabled(
    scratch_sync_net_t *net,
    bool ble_enabled,
    const char *local_id
) {
    assert(net != NULL);
    assert(local_id != NULL);
    if (!ble_enabled) {
        return;
    }
    net->ble = scratch_ble_sync_create(local_id, on_ble_stream_connected, net);
    if (net->ble != NULL) {
        scratch_ble_sync_set_addr_callback(net->ble, on_ble_stream_connected_ex);
        net->ble_active = scratch_ble_sync_start(net->ble);
    }
}

bool scratch_sync_net_start(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return false;
    }
    assert(net->store.identity.loaded);

    scratch_sync_net_stop(net);
    pthread_mutex_lock(&net->lock);
    const bool enabled = net->cfg.sync_enabled;
    const uint16_t req_port = net->cfg.sync_listen_port;
    const bool ble_enabled = net->cfg.sync_bluetooth_enabled;
    char local_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    (void)snprintf(local_id, sizeof(local_id), "%s", net->store.identity.peer_id);
    pthread_mutex_unlock(&net->lock);
    if (!enabled) {
        return true;
    }

    seed_startup_vv_if_needed(net);

    int lfd = -1;
    uint16_t bound_port = 0U;
    int wpipe[2] = { -1, -1 };
    if (!bind_listener_and_wake_pipe(req_port, &lfd, &bound_port, wpipe)) {
        pthread_mutex_lock(&net->lock);
        net->state = SCRATCH_SYNC_STATE_ERROR;
        (void)snprintf(net->last_error, sizeof(net->last_error), "Failed to bind TCP sync listener.");
        pthread_mutex_unlock(&net->lock);
        return false;
    }

    pthread_mutex_lock(&net->lock);
    net->listen_fd = lfd;
    net->listen_port = bound_port;
    net->wake_pipe[0] = wpipe[0];
    net->wake_pipe[1] = wpipe[1];
    net->stop_requested = false;
    net->last_auto_sync_unix = now_unix_secs();
    net->state = SCRATCH_SYNC_STATE_LISTENING;
    net->last_error[0] = '\0';
    pthread_mutex_unlock(&net->lock);

    start_avahi_mdns(net);
    start_ble_transport_if_enabled(net, ble_enabled, local_id);
    if (pthread_create(&net->worker_thread, NULL, sync_worker_main, net) != 0) {
        scratch_sync_net_stop(net);
        return false;
    }
    pthread_mutex_lock(&net->lock);
    net->worker_started = true;
    net->running = true;
    pthread_mutex_unlock(&net->lock);
    post_event_cb(net);
    return true;
}

void scratch_sync_net_reconfigure(scratch_sync_net_t *net, const scratch_config_t *cfg) {
    assert(net != NULL);
    assert(cfg != NULL);

    if (net == NULL || cfg == NULL) {
        return;
    }
    scratch_sync_net_stop(net);
    pthread_mutex_lock(&net->lock);
    net->cfg = *cfg;
    pthread_mutex_unlock(&net->lock);
    if (cfg->sync_enabled) {
        (void)scratch_sync_net_start(net);
    }
}

static void drain_inbound_threads(scratch_sync_net_t *net) {
    assert(net != NULL);
    _Static_assert(SYNC_MAX_INBOUND_CONNS == 4U, "max inbound conns must be 4");

    pthread_mutex_lock(&net->lock);
    for (size_t step = 0U; step < 1200U && net->active_inbound_conns > 0U; ++step) {
        for (size_t i = 0U; i < SYNC_MAX_INBOUND_CONNS; ++i) {
            if (net->inbound_fds[i] >= 0) {
                (void)shutdown(net->inbound_fds[i], SHUT_RDWR);
            }
        }
        for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
            if (net->active_syncs[i].active && net->active_syncs[i].fd >= 0) {
                (void)shutdown(net->active_syncs[i].fd, SHUT_RDWR);
            }
        }
        struct timespec dl;
        (void)clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_nsec += 50000000L;
        if (dl.tv_nsec >= 1000000000L) {
            dl.tv_sec += 1;
            dl.tv_nsec -= 1000000000L;
        }
        (void)pthread_cond_timedwait(&net->inbound_cond, &net->lock, &dl);
    }
    pthread_mutex_unlock(&net->lock);
}

static void sync_net_stop_internal(scratch_sync_net_t *net, bool notify_event) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);

    pthread_mutex_lock(&net->lock);
    net->stop_requested = true;
    net->ble_scan_requested = false;
    net->mdns_clear_pair_pending = false;
    net->responder_qr_ready = false;
    net->responder_pin_ready = false;
    net->responder_expires_mono_ms = 0U;
    net->responder_pair_failures = 0U;
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    sync_secure_zero(net->responder_pin, sizeof(net->responder_pin));
    for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (net->active_syncs[i].active && net->active_syncs[i].fd >= 0) {
            (void)shutdown(net->active_syncs[i].fd, SHUT_RDWR);
        }
    }
    const bool join_worker = net->worker_started;
    pthread_mutex_unlock(&net->lock);

    join_pair_thread_if_started(net);
    wake_worker_pipe(net);
    if (join_worker) {
        (void)pthread_join(net->worker_thread, NULL);
    }
    stop_avahi_mdns(net);
    if (net->ble != NULL) {
        scratch_ble_sync_destroy(net->ble);
        net->ble = NULL;
    }
    drain_inbound_threads(net);
    flush_dirty_vv_unlocked(net);

    pthread_mutex_lock(&net->lock);
    net->worker_started = false;
    net->running = false;
    net->ble_active = false;
    net->listen_port = 0U;
    net->state = SCRATCH_SYNC_STATE_OFFLINE;
    if (net->listen_fd >= 0) {
        (void)close(net->listen_fd);
        net->listen_fd = -1;
    }
    if (net->wake_pipe[0] >= 0) {
        (void)close(net->wake_pipe[0]);
        net->wake_pipe[0] = -1;
    }
    if (net->wake_pipe[1] >= 0) {
        (void)close(net->wake_pipe[1]);
        net->wake_pipe[1] = -1;
    }
    pthread_mutex_unlock(&net->lock);
    if (notify_event) {
        post_event_cb(net);
    }
}

void scratch_sync_net_stop(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return;
    }
    assert(net->listen_fd >= -1);
    sync_net_stop_internal(net, true);
}

void scratch_sync_net_destroy(scratch_sync_net_t *net) {
    _Static_assert(SCRATCHSYNC_MAX_PEERS == 16U, "max peers must be 16");
    if (net == NULL) {
        return;
    }
    assert(net->listen_fd >= -1);
    if (net->idle_guard != NULL) {
        idle_guard_cancel_all(net->idle_guard, true);
    }
    sync_net_stop_internal(net, false);
    if (net->idle_guard != NULL) {
        idle_guard_cancel_all(net->idle_guard, true);
        idle_guard_unref(net->idle_guard);
        net->idle_guard = NULL;
    }
    scratch_peer_store_zeroize(&net->store);
    (void)pthread_cond_destroy(&net->inbound_cond);
    (void)pthread_cond_destroy(&net->pair_cond);
    (void)pthread_mutex_destroy(&net->merge_lock);
    (void)pthread_mutex_destroy(&net->lock);
    free(net);
}

void scratch_sync_net_sync_now(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return;
    }
    assert(net->listen_fd >= -1);

    pthread_mutex_lock(&net->lock);
    net->sync_requested = true;
    if (net->ble != NULL && net->ble_active) {
        net->ble_scan_requested = true;
    }
    wake_worker_pipe(net);
    pthread_mutex_unlock(&net->lock);
}

void scratch_sync_net_notify_local_edit(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return;
    }
    assert(net->store.identity.loaded);

    bool flush_now = false;
    pthread_mutex_lock(&net->lock);
    if (!net->cfg.sync_enabled && net->store.peer_count == 0U) {
        pthread_mutex_unlock(&net->lock);
        return;
    }
    (void)scratch_peer_store_bump_local_vv_mem(&net->store);
    net->vv_dirty = true;
    if (net->running) {
        if (net->store.peer_count > 0U) {
            net->next_debounce_ms = now_mono_ms() + 400U;
        }
        wake_worker_pipe(net);
    } else {
        flush_now = true;
    }
    pthread_mutex_unlock(&net->lock);

    if (flush_now) {
        flush_dirty_vv_unlocked(net);
    }
}

static uint8_t *build_responder_uri_snapshot(
    scratch_sync_net_t *net,
    const uint8_t psk[SCRATCHSYNC_KEY_LEN],
    uint64_t expires_unix,
    size_t *out_len
) {
    assert(net != NULL);
    assert(psk != NULL);
    assert(out_len != NULL);

    uint8_t local_pub[SCRATCHSYNC_KEY_LEN];
    char dname[SCRATCH_PEER_NAME_MAX];
    pthread_mutex_lock(&net->lock);
    memcpy(local_pub, net->store.identity.pub_key, SCRATCHSYNC_KEY_LEN);
    const uint16_t port = net->listen_port;
    (void)snprintf(
        dname, sizeof(dname), "%s",
        (net->cfg.sync_device_name[0] != '\0') ? net->cfg.sync_device_name : "scratchbuf"
    );
    pthread_mutex_unlock(&net->lock);

    char ep_csv[512];
    (void)scratch_peer_store_detect_local_endpoints(port, ep_csv, sizeof(ep_csv));
    char ble_hint[32] = { 0 };
    const uint16_t psm = (net->ble != NULL) ? scratch_ble_sync_get_psm(net->ble) : 0U;
    if (psm > 0U) {
        (void)snprintf(ble_hint, sizeof(ble_hint), "psm=%u", (unsigned int)psm);
    }
    return scratchsync_build_pairing_uri(
        local_pub, psk, dname, ep_csv,
        (ble_hint[0] != '\0') ? ble_hint : NULL, expires_unix, out_len
    );
}

bool scratch_sync_net_begin_pair_responder(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return false;
    }
    assert(net->store.identity.loaded);

    join_pair_thread_if_started(net);
    if (!net->running && net->cfg.sync_enabled && !scratch_sync_net_start(net)) {
        return false;
    }
    uint8_t psk[SCRATCHSYNC_KEY_LEN];
    if (scratchsync_random_bytes_32(psk) != SCRATCHSYNC_OK) {
        return false;
    }

    const uint64_t expires = now_unix_secs() + SYNC_PAIRING_TTL_SECS;
    const uint64_t expires_mono = now_mono_ms() + ((uint64_t)SYNC_PAIRING_TTL_SECS * 1000U);
    size_t uri_len = 0U;
    uint8_t *uri = build_responder_uri_snapshot(net, psk, expires, &uri_len);
    if (uri == NULL || uri_len >= sizeof(net->pair_info.uri)) {
        scratchsync_free_bytes(uri, uri_len);
        sync_secure_zero(psk, sizeof(psk));
        return false;
    }

    pthread_mutex_lock(&net->lock);
    const bool had_pin = net->responder_pin_ready;
    memset(&net->pair_info, 0, sizeof(net->pair_info));
    net->pair_info.active = true;
    net->pair_info.is_responder = true;
    net->pair_info.expires_unix = expires;
    memcpy(net->pair_info.uri, uri, uri_len);
    net->pair_info.uri[uri_len] = '\0';
    memcpy(net->responder_qr_psk, psk, SCRATCHSYNC_KEY_LEN);
    net->responder_expires_mono_ms = expires_mono;
    net->responder_pair_failures = 0U;
    net->responder_qr_ready = true;
    net->responder_pin_ready = false;
    net->pairing_succeeded = false;
    sync_secure_zero(net->responder_pin, sizeof(net->responder_pin));
    (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Waiting for QR scan...");
    wake_worker_pipe(net);
    pthread_mutex_unlock(&net->lock);

    if (had_pin) {
        update_mdns_pair_flag(net, false);
    }

    scratchsync_free_bytes(uri, uri_len);
    sync_secure_zero(psk, sizeof(psk));
    post_event_cb(net);
    return true;
}

static bool parse_pair_meta_json(const uint8_t *meta, size_t meta_len, pair_worker_arg_t *pa) {
    assert(meta != NULL);
    assert(pa != NULL);

    sjp_t p = { (const char *)meta, meta_len, 0U };
    if (!sjp_chr(&p, '{')) {
        return false;
    }
    for (size_t i = 0U; i < 8U; ++i) {
        char key[32];
        if (!sjp_str_fixed(&p, key, sizeof(key)) || !sjp_chr(&p, ':')) {
            return false;
        }
        bool ok = true;
        if (strcmp(key, "name") == 0) {
            ok = sjp_str_fixed(&p, pa->remote_name, sizeof(pa->remote_name));
        } else if (strcmp(key, "endpoints") == 0) {
            ok = sjp_endpoint_array(&p, pa->endpoints, &pa->endpoint_count);
        } else if (strcmp(key, "ble_hint") == 0) {
            sjp_ws(&p);
            if (p.pos + 4U <= p.len && memcmp(p.src + p.pos, "null", 4U) == 0) {
                p.pos += 4U;
            } else {
                ok = sjp_str_fixed(&p, pa->ble_hint, sizeof(pa->ble_hint));
            }
        } else {
            ok = sjp_skip(&p);
        }
        if (!ok) {
            return false;
        }
        sjp_ws(&p);
        if (p.pos < p.len && p.src[p.pos] == ',') {
            p.pos++;
            continue;
        }
        return sjp_chr(&p, '}');
    }
    return false;
}

bool scratch_sync_net_begin_pair_initiator(scratch_sync_net_t *net, const char *uri) {
    assert(net != NULL);
    assert(uri != NULL);

    if (net == NULL || uri == NULL || uri[0] == '\0') {
        return false;
    }
    join_pair_thread_if_started(net);

    pair_worker_arg_t *pa = (pair_worker_arg_t *)calloc(1U, sizeof(pair_worker_arg_t));
    if (pa == NULL) {
        return false;
    }
    pa->net = net;
    pa->is_initiator = true;
    pa->fd = -1;

    uint64_t expires = 0U;
    uint8_t *meta = NULL;
    size_t meta_len = 0U;
    const int32_t prc = scratchsync_parse_pairing_uri(
        (const uint8_t *)uri, strlen(uri),
        pa->expected_remote_pub, pa->qr_psk, &expires, &meta, &meta_len
    );
    const bool parsed_ok = (prc == SCRATCHSYNC_OK)
        && (expires >= now_unix_secs())
        && (meta != NULL)
        && parse_pair_meta_json(meta, meta_len, pa);
    scratchsync_free_bytes(meta, meta_len);

    if (!parsed_ok) {
        sync_secure_zero(pa, sizeof(*pa));
        free(pa);
        return false;
    }

    pthread_mutex_lock(&net->lock);
    memset(&net->pair_info, 0, sizeof(net->pair_info));
    net->pair_info.active = true;
    net->pair_info.is_responder = false;
    net->pair_info.expires_unix = expires;
    (void)snprintf(net->pair_info.remote_name, sizeof(net->pair_info.remote_name), "%s", pa->remote_name);
    const bool spawned = (pthread_create(&net->pair_thread, NULL, pair_worker_main, pa) == 0);
    net->pair_thread_started = spawned;
    if (!spawned) {
        net->pair_info.active = false;
    }
    pthread_mutex_unlock(&net->lock);

    if (!spawned) {
        sync_secure_zero(pa, sizeof(*pa));
        free(pa);
        return false;
    }
    post_event_cb(net);
    return true;
}

bool scratch_sync_net_confirm_pair_sas(scratch_sync_net_t *net, bool accept) {
    assert(net != NULL);
    if (net == NULL) {
        return false;
    }
    assert(net->listen_fd >= -1);

    pthread_mutex_lock(&net->lock);
    const bool waiting = net->pair_info.awaiting_sas_confirm;
    if (waiting) {
        net->pair_decision = accept ? 1 : -1;
        if (!accept && net->pair_info.is_responder && net->pair_fd >= 0) {
            (void)shutdown(net->pair_fd, SHUT_RDWR);
        }
        (void)pthread_cond_broadcast(&net->pair_cond);
    }
    pthread_mutex_unlock(&net->lock);
    return waiting;
}

void scratch_sync_net_cancel_pair(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return;
    }
    assert(net->listen_fd >= -1);

    join_pair_thread_if_started(net);
    pthread_mutex_lock(&net->lock);
    const bool had_pin = net->responder_pin_ready;
    net->responder_qr_ready = false;
    net->responder_pin_ready = false;
    net->responder_expires_mono_ms = 0U;
    net->responder_pair_failures = 0U;
    net->pairing_succeeded = false;
    net->pairing_stage[0] = '\0';
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    sync_secure_zero(net->responder_pin, sizeof(net->responder_pin));
    memset(&net->pair_info, 0, sizeof(net->pair_info));
    pthread_mutex_unlock(&net->lock);
    if (had_pin) {
        update_mdns_pair_flag(net, false);
    }
    post_event_cb(net);
}

void scratch_sync_net_get_status(scratch_sync_net_t *net, scratch_sync_status_info_t *out) {
    assert(net != NULL);
    assert(out != NULL);

    if (net == NULL || out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    pthread_mutex_lock(&net->lock);
    out->state = net->state;
    out->enabled = net->cfg.sync_enabled;
    out->mdns_active = net->mdns_active;
    out->mdns_fallback_active = net->mdns_fallback_active;
    out->ble_active = net->ble_active;
    out->pairing_pin_active = net->responder_pin_ready;
    out->pairing_succeeded = net->pairing_succeeded;
    out->listen_port = net->listen_port;
    out->peer_count = net->store.peer_count;
    out->last_sync_unix = net->last_sync_unix;
    (void)snprintf(out->local_peer_id, sizeof(out->local_peer_id), "%s", net->store.identity.peer_id);
    if (net->responder_pin_ready) {
        (void)snprintf(out->pairing_pin, sizeof(out->pairing_pin), "%s", net->responder_pin);
    }
    (void)snprintf(out->pairing_stage, sizeof(out->pairing_stage), "%s", net->pairing_stage);
    (void)snprintf(out->last_paired_peer_id, sizeof(out->last_paired_peer_id), "%s", net->last_paired_peer_id);
    (void)snprintf(out->last_paired_peer_name, sizeof(out->last_paired_peer_name), "%s", net->last_paired_peer_name);
    (void)snprintf(out->last_error, sizeof(out->last_error), "%s", net->last_error);
    pthread_mutex_unlock(&net->lock);
}

void scratch_sync_net_get_pairing_info(scratch_sync_net_t *net, scratch_pairing_info_t *out) {
    assert(net != NULL);
    assert(out != NULL);

    if (net == NULL || out == NULL) {
        return;
    }
    pthread_mutex_lock(&net->lock);
    *out = net->pair_info;
    pthread_mutex_unlock(&net->lock);
}

size_t scratch_sync_net_list_peers(
    scratch_sync_net_t *net,
    scratch_peer_record_t *out_peers,
    size_t max_peers
) {
    assert(net != NULL);
    assert(out_peers != NULL || max_peers == 0U);

    if (net == NULL || out_peers == NULL || max_peers == 0U) {
        return 0U;
    }
    pthread_mutex_lock(&net->lock);
    const size_t n = (net->store.peer_count < max_peers) ? net->store.peer_count : max_peers;
    for (size_t i = 0U; i < n && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        out_peers[i] = net->store.peers[i];
    }
    pthread_mutex_unlock(&net->lock);
    return n;
}

static int compare_nearby_peers(const void *a, const void *b) {
    assert(a != NULL);
    assert(b != NULL);
    const scratch_nearby_peer_t *pa = (const scratch_nearby_peer_t *)a;
    const scratch_nearby_peer_t *pb = (const scratch_nearby_peer_t *)b;
    if (pa->ready_to_pair != pb->ready_to_pair) {
        return pa->ready_to_pair ? -1 : 1;
    }
    const int ncmp = strcmp(pa->name, pb->name);
    return (ncmp != 0) ? ncmp : strcmp(pa->peer_id, pb->peer_id);
}

size_t scratch_sync_net_list_nearby_peers(
    scratch_sync_net_t *net,
    scratch_nearby_peer_t *out_peers,
    size_t max_peers
) {
    assert(net != NULL);
    assert(out_peers != NULL || max_peers == 0U);

    if (net == NULL) {
        return 0U;
    }
    if (net->mdns_fallback != NULL) {
        scratch_mdns_fallback_trigger_browse(net->mdns_fallback);
    }
    if (out_peers == NULL || max_peers == 0U) {
        return 0U;
    }

    scratch_nearby_peer_t list[SYNC_MAX_DISCOVERED_PEERS];
    size_t count = 0U;
    pthread_mutex_lock(&net->lock);
    for (size_t i = 0U; i < net->mdns_peer_count && i < SYNC_MAX_DISCOVERED_PEERS; ++i) {
        const mdns_peer_entry_t *e = &net->mdns_peers[i];
        if (e->host[0] == '\0' || e->port == 0U
            || strcmp(e->peer_id, net->store.identity.peer_id) == 0
            || scratch_peer_store_find_by_id(&net->store, e->peer_id) != NULL) {
            continue;
        }
        scratch_nearby_peer_t *dst = &list[count++];
        memset(dst, 0, sizeof(*dst));
        (void)snprintf(dst->peer_id, sizeof(dst->peer_id), "%s", e->peer_id);
        (void)snprintf(dst->name, sizeof(dst->name), "%s", e->name);
        (void)snprintf(dst->host, sizeof(dst->host), "%s", e->host);
        dst->port = e->port;
        dst->ready_to_pair = e->ready_to_pair;
    }
    pthread_mutex_unlock(&net->lock);

    if (count > 1U) {
        qsort(list, count, sizeof(list[0]), compare_nearby_peers);
    }
    const size_t cap = (max_peers < SCRATCH_NEARBY_MAX_PEERS) ? max_peers : SCRATCH_NEARBY_MAX_PEERS;
    const size_t emit = (count < cap) ? count : cap;
    if (emit > 0U) {
        memcpy(out_peers, list, emit * sizeof(out_peers[0]));
    }
    return emit;
}

bool scratch_sync_net_start_pin_pair(
    scratch_sync_net_t *net,
    char out_pin[SCRATCHSYNC_PIN_BUF_LEN],
    uint64_t *out_expires_unix
) {
    assert(net != NULL);
    if (net == NULL) {
        return false;
    }
    assert(net->store.identity.loaded);

    join_pair_thread_if_started(net);
    if (!net->running && net->cfg.sync_enabled && !scratch_sync_net_start(net)) {
        return false;
    }
    char pin[SCRATCHSYNC_PIN_BUF_LEN];
    if (scratchsync_generate_pin(pin, sizeof(pin)) != SCRATCHSYNC_OK) {
        return false;
    }
    const uint64_t expires = now_unix_secs() + SYNC_PAIRING_TTL_SECS;
    const uint64_t expires_mono = now_mono_ms() + ((uint64_t)SYNC_PAIRING_TTL_SECS * 1000U);

    pthread_mutex_lock(&net->lock);
    memset(&net->pair_info, 0, sizeof(net->pair_info));
    net->pair_info.active = true;
    net->pair_info.is_responder = true;
    net->pair_info.expires_unix = expires;
    net->responder_qr_ready = false;
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    memcpy(net->responder_pin, pin, sizeof(net->responder_pin));
    net->responder_pin_ready = true;
    net->responder_expires_mono_ms = expires_mono;
    net->responder_pair_failures = 0U;
    net->pairing_succeeded = false;
    (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Waiting for peer to enter PIN...");
    wake_worker_pipe(net);
    pthread_mutex_unlock(&net->lock);

    update_mdns_pair_flag(net, true);
    if (out_pin != NULL) {
        memcpy(out_pin, pin, SCRATCHSYNC_PIN_BUF_LEN);
    }
    if (out_expires_unix != NULL) {
        *out_expires_unix = expires;
    }
    sync_secure_zero(pin, sizeof(pin));
    post_event_cb(net);
    return true;
}

static bool is_valid_pin6(const char *pin6) {
    _Static_assert(SCRATCHSYNC_PIN_LEN == 6U, "PIN must be 6 digits");
    if (pin6 == NULL || strnlen(pin6, SCRATCHSYNC_PIN_BUF_LEN) != SCRATCHSYNC_PIN_LEN) {
        return false;
    }
    assert(pin6[SCRATCHSYNC_PIN_LEN] == '\0');
    for (size_t i = 0U; i < SCRATCHSYNC_PIN_LEN; ++i) {
        if (pin6[i] < '0' || pin6[i] > '9') {
            return false;
        }
    }
    return true;
}

bool scratch_sync_net_pair_with_pin(
    scratch_sync_net_t *net,
    const char *host,
    uint16_t port,
    const char *pin6
) {
    assert(net != NULL);
    assert(host != NULL && pin6 != NULL);

    if (net == NULL || host == NULL || host[0] == '\0' || port == 0U || !is_valid_pin6(pin6)) {
        return false;
    }
    join_pair_thread_if_started(net);

    pair_worker_arg_t *pa = (pair_worker_arg_t *)calloc(1U, sizeof(pair_worker_arg_t));
    if (pa == NULL) {
        return false;
    }
    const int ep_n = (strchr(host, ':') != NULL)
        ? snprintf(pa->endpoints[0], SCRATCH_PEER_ENDPOINT_MAX, "[%s]:%u", host, (unsigned int)port)
        : snprintf(pa->endpoints[0], SCRATCH_PEER_ENDPOINT_MAX, "%s:%u", host, (unsigned int)port);
    if (ep_n <= 0 || (size_t)ep_n >= SCRATCH_PEER_ENDPOINT_MAX) {
        free(pa);
        return false;
    }
    pa->net = net;
    pa->is_initiator = true;
    pa->is_pake = true;
    pa->fd = -1;
    pa->endpoint_count = 1U;
    memcpy(pa->pake_pin, pin6, SCRATCHSYNC_PIN_BUF_LEN);

    pthread_mutex_lock(&net->lock);
    for (size_t i = 0U; i < net->mdns_peer_count && i < SYNC_MAX_DISCOVERED_PEERS; ++i) {
        if (strcmp(net->mdns_peers[i].host, host) == 0 && net->mdns_peers[i].port == port) {
            (void)snprintf(pa->remote_name, sizeof(pa->remote_name), "%s", net->mdns_peers[i].name);
            break;
        }
    }
    memset(&net->pair_info, 0, sizeof(net->pair_info));
    net->pair_info.active = true;
    net->pair_info.is_responder = false;
    net->pair_info.expires_unix = now_unix_secs() + SYNC_PAIRING_TTL_SECS;
    net->pairing_succeeded = false;
    (void)snprintf(net->pairing_stage, sizeof(net->pairing_stage), "Verifying PIN & PQ keys...");
    const bool spawned = (pthread_create(&net->pair_thread, NULL, pair_worker_main, pa) == 0);
    net->pair_thread_started = spawned;
    net->pair_thread_finished = false;
    if (!spawned) {
        net->pair_info.active = false;
    }
    pthread_mutex_unlock(&net->lock);

    if (!spawned) {
        sync_secure_zero(pa, sizeof(*pa));
        free(pa);
        return false;
    }
    post_event_cb(net);
    return true;
}

bool scratch_sync_net_peer_safety_words(
    scratch_sync_net_t *net,
    const char *peer_id,
    char *out_buf,
    size_t out_cap
) {
    assert(net != NULL);
    assert(peer_id != NULL && out_buf != NULL);

    if (net == NULL || peer_id == NULL || out_buf == NULL || out_cap == 0U) {
        return false;
    }
    uint8_t local_pub[SCRATCHSYNC_KEY_LEN];
    uint8_t peer_pub[SCRATCHSYNC_KEY_LEN];
    bool found = false;
    pthread_mutex_lock(&net->lock);
    const scratch_peer_record_t *peer = scratch_peer_store_find_by_id(&net->store, peer_id);
    if (peer != NULL && net->store.identity.loaded) {
        memcpy(local_pub, net->store.identity.pub_key, SCRATCHSYNC_KEY_LEN);
        memcpy(peer_pub, peer->pub_key, SCRATCHSYNC_KEY_LEN);
        found = true;
    }
    pthread_mutex_unlock(&net->lock);
    if (!found) {
        return false;
    }
    return scratchsync_identity_safety_words(local_pub, peer_pub, out_buf, out_cap) == SCRATCHSYNC_OK;
}

bool scratch_sync_net_unpair_peer(scratch_sync_net_t *net, const char *peer_id) {
    assert(net != NULL);
    assert(peer_id != NULL);

    if (net == NULL || peer_id == NULL) {
        return false;
    }
    pthread_mutex_lock(&net->lock);
    const bool ok = (scratch_peer_store_remove_peer(&net->store, peer_id) == SCRATCH_PEER_OK);
    pthread_mutex_unlock(&net->lock);
    if (ok) {
        post_event_cb(net);
    }
    return ok;
}

bool scratch_sync_net_add_peer_endpoint(
    scratch_sync_net_t *net,
    const char *peer_id,
    const char *endpoint
) {
    assert(net != NULL);
    assert(peer_id != NULL);
    assert(endpoint != NULL);

    if (net == NULL || peer_id == NULL || endpoint == NULL) {
        return false;
    }
    pthread_mutex_lock(&net->lock);
    const bool ok = (scratch_peer_store_add_endpoint(&net->store, peer_id, endpoint) == SCRATCH_PEER_OK);
    pthread_mutex_unlock(&net->lock);
    if (ok) {
        post_event_cb(net);
    }
    return ok;
}

bool scratch_sync_net_reload_peers(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return false;
    }
    assert(net->store.identity.loaded);

    pthread_mutex_lock(&net->lock);
    const bool ok = (scratch_peer_store_reload_peers(&net->store) == SCRATCH_PEER_OK);
    if (ok && net->running) {
        net->sync_requested = true;
        wake_worker_pipe(net);
    }
    pthread_mutex_unlock(&net->lock);
    if (ok) {
        post_event_cb(net);
    }
    return ok;
}

bool scratch_sync_net_exchange_fd(
    scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    int fd,
    bool is_initiator,
    const char *target_peer_id,
    bool *out_changed,
    bool *out_conflict,
    char *out_conflict_archive,
    size_t out_conflict_archive_cap
) {
    assert(store != NULL);
    assert(paths != NULL);
    assert(fd >= 0);

    if (store == NULL || paths == NULL || fd < 0) {
        return false;
    }
    sync_session_result_t res;
    const bool ok = sync_exchange_fd_internal(
        NULL, store, paths, fmt, "scratchbuf", fd, is_initiator, target_peer_id,
        NULL, 0U, NULL, &res
    );
    if (out_changed != NULL) {
        *out_changed = res.changed;
    }
    if (out_conflict != NULL) {
        *out_conflict = res.conflict;
    }
    if (out_conflict_archive != NULL && out_conflict_archive_cap > 0U) {
        (void)snprintf(out_conflict_archive, out_conflict_archive_cap, "%s", res.conflict_archive);
    }
    return ok;
}

bool scratch_sync_net_pair_fd(
    scratch_peer_store_t *store,
    const char *local_device_name,
    int fd,
    bool is_initiator,
    const uint8_t expected_remote_pub[SCRATCHSYNC_KEY_LEN],
    const uint8_t qr_psk[SCRATCHSYNC_KEY_LEN],
    const char *initial_endpoint,
    scratch_pair_sas_confirm_fn sas_confirm_cb,
    void *user_data,
    scratch_peer_record_t *out_peer
) {
    (void)local_device_name;
    assert(store != NULL);
    assert(fd >= 0);

    if (store == NULL || fd < 0 || qr_psk == NULL || sas_confirm_cb == NULL) {
        return false;
    }
    return pair_fd_internal(
        store, true, fd, is_initiator, NULL, 0U,
        expected_remote_pub, qr_psk, NULL, initial_endpoint, NULL,
        sas_confirm_cb, user_data, out_peer
    );
}

int scratch_sync_net_cli_sync_once(
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(paths != NULL);
    assert(cfg != NULL);

    if (paths == NULL || cfg == NULL) {
        return -1;
    }
    scratch_peer_store_t store;
    if (scratch_peer_store_load(paths, &store) != SCRATCH_PEER_OK) {
        return -1;
    }
    int synced = 0;
    for (size_t i = 0U; i < store.peer_count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        int fd = -1;
        for (size_t e = 0U; e < store.peers[i].endpoint_count && e < SCRATCH_PEER_MAX_ENDPOINTS; ++e) {
            fd = dial_endpoint_tcp(store.peers[i].endpoints[e]);
            if (fd >= 0) {
                break;
            }
        }
        if (fd < 0) {
            continue;
        }
        sync_session_result_t res;
        if (sync_exchange_fd_internal(
                NULL, &store, paths, cfg->editor_format_mode, cfg->sync_device_name,
                fd, true, store.peers[i].peer_id, NULL, 0U, NULL, &res)) {
            synced++;
        }
        (void)close(fd);
    }
    scratch_peer_store_zeroize(&store);
    return synced;
}

const char *scratch_sync_state_name(scratch_sync_state_t state) {
    assert((int)state >= 0);
    assert((int)state <= (int)SCRATCH_SYNC_STATE_ERROR);

    switch (state) {
        case SCRATCH_SYNC_STATE_OFFLINE:   return "offline";
        case SCRATCH_SYNC_STATE_LISTENING: return "listening";
        case SCRATCH_SYNC_STATE_SYNCING:   return "syncing";
        case SCRATCH_SYNC_STATE_SYNCED:    return "synced";
        case SCRATCH_SYNC_STATE_CONFLICT:  return "conflict";
        case SCRATCH_SYNC_STATE_ERROR:     return "error";
        default:                           return "offline";
    }
}
