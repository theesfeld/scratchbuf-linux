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

/** Maximum mDNS discovered peers tracked simultaneously. */
#define SYNC_MAX_MDNS_PEERS SCRATCHSYNC_MAX_PEERS

/** Single mDNS-discovered peer endpoint. */
typedef struct {
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char endpoint[SCRATCH_PEER_ENDPOINT_MAX];
    char service_name[128];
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
} inbound_conn_arg_t;

/** Sync session commit outcome returned from snapshot-backed exchange. */
typedef struct {
    char remote_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char remote_name[SCRATCH_PEER_NAME_MAX];
    char merged_vv[SCRATCH_VV_JSON_MAX];
    bool has_merged_vv;
    bool changed;
    bool conflict;
    char conflict_archive[SCRATCH_MAX_ARCHIVE_NAME];
} sync_session_result_t;

/** Argument passed to the joinable pairing worker thread. */
typedef struct {
    scratch_sync_net_t *net;
    bool is_initiator;
    int fd;
    uint8_t first_msg1[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t first_msg1_len;
    uint8_t expected_remote_pub[SCRATCHSYNC_KEY_LEN];
    uint8_t qr_psk[SCRATCHSYNC_KEY_LEN];
    char remote_name[SCRATCH_PEER_NAME_MAX];
    char endpoints[SCRATCH_PEER_MAX_ENDPOINTS][SCRATCH_PEER_ENDPOINT_MAX];
    size_t endpoint_count;
    char ble_hint[SCRATCH_PEER_BLE_HINT_MAX];
} pair_worker_arg_t;

/** Main Peer Sync network engine state. */
struct scratch_sync_net {
    scratch_xdg_paths_t paths;
    scratch_config_t cfg;
    scratch_peer_store_t store;

    scratch_sync_merged_cb merged_cb;
    scratch_sync_event_cb event_cb;
    void *user_data;

    pthread_mutex_t lock;
    pthread_cond_t pair_cond;
    pthread_cond_t inbound_cond;

    scratch_sync_state_t state;
    bool running;
    bool stop_requested;
    bool worker_started;
    bool sync_requested;
    uint64_t next_debounce_ms;
    uint64_t last_auto_sync_unix;
    uint64_t last_sync_unix;
    char last_error[128];

    int listen_fd;
    int wake_pipe[2];
    uint16_t listen_port;
    pthread_t worker_thread;

    /* Bounded inbound handler pool & active-peer tie-breaker table */
    size_t active_inbound_conns;
    active_sync_slot_t active_syncs[SCRATCHSYNC_MAX_PEERS];
    uint64_t sync_session_gen;

    /* Avahi mDNS state */
    AvahiThreadedPoll *avahi_poll;
    AvahiClient *avahi_client;
    AvahiEntryGroup *avahi_group;
    AvahiServiceBrowser *avahi_browser;
    char *avahi_service_name;
    bool mdns_active;
    mdns_peer_entry_t mdns_peers[SYNC_MAX_MDNS_PEERS];
    size_t mdns_peer_count;

    /* Optional BlueZ BLE L2CAP CoC transport */
    scratch_ble_sync_t *ble;
    bool ble_active;

    /* Ephemeral QR pairing state (zeroized on cancel/complete/destroy) */
    scratch_pairing_info_t pair_info;
    uint8_t responder_qr_psk[SCRATCHSYNC_KEY_LEN];
    uint64_t responder_expires_mono_ms;
    uint32_t responder_pair_failures;
    bool responder_qr_ready;
    int pair_decision; /* 0 = pending, 1 = accept, -1 = reject */
    bool pair_thread_started;
    bool pair_thread_finished;
    pthread_t pair_thread;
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
    scratch_sync_event_cb cb;
    void *user_data;
} idle_event_ctx_t;

typedef struct {
    scratch_sync_merged_cb cb;
    void *user_data;
    char *new_text;
    size_t new_len;
    bool had_conflict;
    char conflict_file[SCRATCH_MAX_ARCHIVE_NAME];
} idle_merged_ctx_t;

static gboolean dispatch_event_idle(gpointer data) {
    assert(data != NULL);
    idle_event_ctx_t *ctx = (idle_event_ctx_t *)data;
    assert(ctx->cb != NULL);
    ctx->cb(ctx->user_data);
    free(ctx);
    return G_SOURCE_REMOVE;
}

static gboolean dispatch_merged_idle(gpointer data) {
    assert(data != NULL);
    idle_merged_ctx_t *ctx = (idle_merged_ctx_t *)data;
    assert(ctx->cb != NULL);
    ctx->cb(
        (ctx->new_text != NULL) ? ctx->new_text : "",
        ctx->new_len,
        ctx->had_conflict,
        (ctx->conflict_file[0] != '\0') ? ctx->conflict_file : NULL,
        ctx->user_data
    );
    free(ctx->new_text);
    free(ctx);
    return G_SOURCE_REMOVE;
}

static void post_event_cb(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->paths.data_home[0] == '/');
    if (net->event_cb == NULL) {
        return;
    }
    idle_event_ctx_t *ctx = (idle_event_ctx_t *)malloc(sizeof(idle_event_ctx_t));
    if (ctx == NULL) {
        return;
    }
    ctx->cb = net->event_cb;
    ctx->user_data = net->user_data;
    (void)g_idle_add(dispatch_event_idle, ctx);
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
    if (net->merged_cb == NULL) {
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
    (void)g_idle_add(dispatch_merged_idle, ctx);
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

static bool net_write_all(int fd, const uint8_t *buf, size_t len, int timeout_ms) {
    assert(fd >= 0);
    assert(buf != NULL || len == 0U);
    assert(timeout_ms > 0);

    size_t off = 0U;
    for (size_t i = 0U; i < SYNC_MAX_IO_LOOPS && off < len; ++i) {
        struct pollfd pfd = { fd, POLLOUT, 0 };
        const int prc = poll(&pfd, 1U, timeout_ms);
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

    size_t off = 0U;
    for (size_t i = 0U; i < SYNC_MAX_IO_LOOPS && off < len; ++i) {
        struct pollfd pfd = { fd, POLLIN, 0 };
        const int prc = poll(&pfd, 1U, timeout_ms);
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

static bool read_outer_frame(
    int fd,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len,
    bool is_handshake
) {
    assert(fd >= 0);
    assert(out != NULL);
    assert(out_len != NULL);

    *out_len = 0U;
    const int timeout_ms = is_handshake ? SYNC_HANDSHAKE_TIMEOUT_MS : SYNC_IO_TIMEOUT_MS;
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
    for (size_t i = 0U; i < n; ++i) {
        const unsigned char c = (unsigned char)s[i];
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
        } else if (c < 0x20U) {
            char esc[8];
            const int w = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
            if (w == 6) {
                sjb_raw(b, esc, 6U);
            }
        } else {
            const char ch = (char)c;
            sjb_raw(b, &ch, 1U);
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
        } else if ((unsigned char)c < 0x20U) {
            sjb_free(&dst);
            return false;
        } else {
            sjb_raw(&dst, &c, 1U);
            if (dst.failed) {
                sjb_free(&dst);
                return false;
            }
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
    const int dirfd = open(base_store_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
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
    const int dirfd = open(base_store_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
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
    const int fd = (fn == 68) ? openat(dirfd, fname, O_RDONLY | O_NOFOLLOW) : -1;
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

static void resolve_lca_base(
    const scratch_peer_store_t *store,
    const char *remote_peer_id,
    const ancestor_list_t *remote_ancestors,
    char **out_base,
    size_t *out_len
) {
    assert(store != NULL);
    assert(out_base != NULL);
    assert(out_len != NULL);

    *out_base = NULL;
    *out_len = 0U;
    if (remote_ancestors != NULL) {
        for (size_t i = 0U; i < remote_ancestors->count && i < SYNC_MAX_RECENT_ANCESTORS; ++i) {
            if (load_base_by_sha256(store->base_store_dir, remote_ancestors->hashes[i], out_base, out_len)) {
                return;
            }
        }
    }
    (void)scratch_peer_store_load_base(store, remote_peer_id, out_base, out_len);
}

/* ==================== SSY1 Transport Framing with Rekey ==================== */

static bool send_sync_frame(
    ScratchSyncHandle *h,
    int fd,
    uint8_t msg_type,
    uint16_t flags,
    const uint8_t *payload,
    size_t payload_len
) {
    assert(h != NULL);
    assert(fd >= 0);

    uint8_t *cipher = (uint8_t *)malloc(SCRATCHSYNC_MAX_TRANSPORT_BYTES);
    if (cipher == NULL) {
        return false;
    }
    if (msg_type != SCRATCHSYNC_MSG_REKEY && msg_type != SCRATCHSYNC_MSG_BYE
        && scratchsync_needs_rekey(h) == 1) {
        size_t rk_len = 0U;
        if (scratchsync_encrypt_ssy1_frame(
                h, SCRATCHSYNC_MSG_REKEY, 0U, NULL, 0U,
                cipher, SCRATCHSYNC_MAX_TRANSPORT_BYTES, &rk_len) != SCRATCHSYNC_OK
            || !write_outer_frame(fd, cipher, rk_len, false)
            || scratchsync_rekey_outgoing(h) != SCRATCHSYNC_OK) {
            free(cipher);
            return false;
        }
    }
    size_t c_len = 0U;
    const int32_t rc = scratchsync_encrypt_ssy1_frame(
        h, msg_type, flags, payload, payload_len,
        cipher, SCRATCHSYNC_MAX_TRANSPORT_BYTES, &c_len
    );
    const bool ok = (rc == SCRATCHSYNC_OK) && write_outer_frame(fd, cipher, c_len, false);
    free(cipher);
    return ok;
}

static bool recv_sync_frame(
    ScratchSyncHandle *h,
    int fd,
    uint8_t *out_type,
    uint16_t *out_flags,
    uint8_t *out_payload,
    size_t out_cap,
    size_t *out_len
) {
    assert(h != NULL);
    assert(fd >= 0);
    assert(out_type != NULL);
    assert(out_flags != NULL);
    assert(out_len != NULL);

    uint8_t *cipher = (uint8_t *)malloc(SCRATCHSYNC_MAX_TRANSPORT_BYTES);
    if (cipher == NULL) {
        return false;
    }
    bool ok = false;
    for (size_t step = 0U; step < SYNC_MAX_REKEY_STEPS; ++step) {
        size_t c_len = 0U;
        if (!read_outer_frame(fd, cipher, SCRATCHSYNC_MAX_TRANSPORT_BYTES, &c_len, false)) {
            break;
        }
        uint64_t seq = 0U;
        if (scratchsync_decrypt_ssy1_frame(
                h, cipher, c_len, out_type, out_flags, &seq, out_payload, out_cap, out_len) != SCRATCHSYNC_OK) {
            break;
        }
        if (*out_type == SCRATCHSYNC_MSG_REKEY) {
            if (scratchsync_rekey_incoming(h) != SCRATCHSYNC_OK) {
                break;
            }
            continue;
        }
        ok = true;
        break;
    }
    free(cipher);
    return ok;
}

/* ==================== Wire Message Encode / Decode ==================== */

static bool send_hello_msg(
    ScratchSyncHandle *h,
    int fd,
    const char *peer_id,
    const char *device_name
) {
    assert(h != NULL);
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
        h, fd, SCRATCHSYNC_MSG_HELLO, 0U, (const uint8_t *)jb.data, jb.len
    );
    sjb_free(&jb);
    return ok;
}

static bool recv_hello_msg(
    ScratchSyncHandle *h,
    int fd,
    const char *expected_peer_id,
    char *out_remote_name,
    size_t name_cap
) {
    assert(h != NULL);
    assert(expected_peer_id != NULL);

    uint8_t buf[2048];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    if (!recv_sync_frame(h, fd, &mtype, &flags, buf, sizeof(buf) - 1U, &len)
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
    ScratchSyncHandle *h,
    int fd,
    const char *vv_json,
    const char *sha256_hex,
    const name_list_t *attachments,
    const ancestor_list_t *ancestors
) {
    assert(h != NULL);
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
    sjb_cstr(&jb, "],\"recent_ancestors\":");
    append_ancestors_json(&jb, ancestors);
    sjb_cstr(&jb, ",\"state_sha256\":");
    sjb_str(&jb, sha256_hex, strlen(sha256_hex));
    sjb_cstr(&jb, ",\"vv\":");
    sjb_cstr(&jb, (vv_json != NULL && vv_json[0] == '{') ? vv_json : "{}");
    sjb_cstr(&jb, "}");
    const bool ok = !jb.failed && send_sync_frame(
        h, fd, SCRATCHSYNC_MSG_SYNC_OFFER, 0U, (const uint8_t *)jb.data, jb.len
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

static bool recv_offer_msg(ScratchSyncHandle *h, int fd, wire_offer_t *out) {
    assert(h != NULL);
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
    bool ok = recv_sync_frame(h, fd, &mtype, &flags, buf, SYNC_MAX_CTRL_JSON - 1U, &len)
        && mtype == SCRATCHSYNC_MSG_SYNC_OFFER;
    if (ok) {
        buf[len] = 0U;
        ok = parse_offer_json((const char *)buf, len, out);
    }
    free(buf);
    return ok;
}

static bool send_request_msg(ScratchSyncHandle *h, int fd, const wire_request_t *req) {
    assert(h != NULL);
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
        h, fd, SCRATCHSYNC_MSG_SYNC_REQUEST, 0U, (const uint8_t *)jb.data, jb.len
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

static bool recv_request_msg(ScratchSyncHandle *h, int fd, wire_request_t *out) {
    assert(h != NULL);
    assert(out != NULL);

    memset(out, 0, sizeof(*out));
    uint8_t *buf = (uint8_t *)malloc(SYNC_MAX_CTRL_JSON);
    if (buf == NULL) {
        return false;
    }
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    bool ok = recv_sync_frame(h, fd, &mtype, &flags, buf, SYNC_MAX_CTRL_JSON - 1U, &len)
        && mtype == SCRATCHSYNC_MSG_SYNC_REQUEST;
    if (ok) {
        buf[len] = 0U;
        ok = parse_request_json((const char *)buf, len, out);
    }
    free(buf);
    return ok;
}

static bool send_buffer_msg(
    ScratchSyncHandle *h,
    int fd,
    const char *vv_json,
    const char *text,
    size_t text_len,
    const ancestor_list_t *ancestors
) {
    assert(h != NULL);
    assert(text_len <= SCRATCHSYNC_MAX_BUFFER_BYTES);

    sjbuf_t jb;
    sjb_init(&jb, text_len + 1536U, SYNC_MAX_BUFFER_JSON);
    sjb_cstr(&jb, "{\"recent_ancestors\":");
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
        if (!send_sync_frame(h, fd, SCRATCHSYNC_MSG_SYNC_BUFFER, flags, (const uint8_t *)(jb.data + off), n)) {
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

static bool recv_buffer_msg(ScratchSyncHandle *h, int fd, wire_buffer_t *out) {
    assert(h != NULL);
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
        if (!recv_sync_frame(h, fd, &mtype, &flags, chunk, SCRATCHSYNC_MAX_TRANSPORT_BYTES, &clen)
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

static bool send_ack_msg(ScratchSyncHandle *h, int fd, const char *sha256_hex, const char *vv_json) {
    assert(h != NULL);
    assert(sha256_hex != NULL);

    sjbuf_t jb;
    sjb_init(&jb, 256U, SCRATCH_VV_JSON_MAX + 256U);
    sjb_cstr(&jb, "{\"state_sha256\":");
    sjb_str(&jb, sha256_hex, strlen(sha256_hex));
    sjb_cstr(&jb, ",\"vv\":");
    sjb_cstr(&jb, (vv_json != NULL && vv_json[0] == '{') ? vv_json : "{}");
    sjb_cstr(&jb, "}");
    const bool ok = !jb.failed && send_sync_frame(
        h, fd, SCRATCHSYNC_MSG_SYNC_ACK, 0U, (const uint8_t *)jb.data, jb.len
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
        const int fd = openat(dirfd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600U);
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
    const int dirfd = open(attach_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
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

    const int dirfd = open(attach_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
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
    const int dirfd = open(attach_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dirfd < 0) {
        return false;
    }
    const int afd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW);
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
    ScratchSyncHandle *h,
    int fd,
    const char *attach_dir,
    const char *name
) {
    assert(h != NULL);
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
        && send_sync_frame(h, fd, SCRATCHSYNC_MSG_WANT_ATTACH, 0U, (const uint8_t *)hdr_json, (size_t)hn);

    size_t off = 0U;
    for (size_t chunk = 0U; ok && off < total && chunk < SYNC_MAX_ATTACH_CHUNKS; ++chunk) {
        const size_t n = ((total - off) > SYNC_CHUNK_BYTES) ? SYNC_CHUNK_BYTES : (total - off);
        ok = send_sync_frame(h, fd, SCRATCHSYNC_MSG_ATTACH_CHUNK, 0U, buf + off, n);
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
        && send_sync_frame(h, fd, SCRATCHSYNC_MSG_ATTACH_DONE, 0U, (const uint8_t *)done_json, (size_t)dn);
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
    if (*dlen + flen > *dcap) {
        const size_t ncap = (*dlen + flen + 4096U > SCRATCHSYNC_MAX_ATTACHMENT_BYTES)
            ? SCRATCHSYNC_MAX_ATTACHMENT_BYTES
            : (*dlen + flen + 4096U);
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
    ScratchSyncHandle *h,
    int fd,
    const char *attach_dir,
    const char *expected_name,
    size_t *quota_used
) {
    assert(h != NULL);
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
    if (!recv_sync_frame(h, fd, &mtype, &flags, frame, SCRATCHSYNC_MAX_TRANSPORT_BYTES - 1U, &flen)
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
        if (!recv_sync_frame(h, fd, &mtype, &flags, frame, SCRATCHSYNC_MAX_TRANSPORT_BYTES - 1U, &flen)) {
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
    ScratchSyncHandle *h,
    int fd,
    const char *attach_dir,
    const name_list_t *send_list,
    const name_list_t *recv_list,
    bool receive_first
) {
    assert(h != NULL);
    assert(send_list != NULL);
    assert(recv_list != NULL);

    size_t quota = compute_attachment_dir_bytes(attach_dir);
    for (size_t pass = 0U; pass < 2U; ++pass) {
        const bool do_recv = receive_first ? (pass == 0U) : (pass == 1U);
        if (do_recv) {
            for (size_t i = 0U; i < recv_list->count && i < SCRATCHSYNC_MAX_ATTACHMENTS_SESSION; ++i) {
                if (!recv_one_attachment(h, fd, attach_dir, recv_list->items[i], &quota)) {
                    return false;
                }
            }
        } else {
            for (size_t i = 0U; i < send_list->count && i < SCRATCHSYNC_MAX_ATTACHMENTS_SESSION; ++i) {
                if (!send_one_attachment(h, fd, attach_dir, send_list->items[i])) {
                    return false;
                }
            }
        }
    }
    return true;
}

/* ==================== Deterministic Merge Application ==================== */

static bool persist_smr1_outcome(
    scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *remote_peer_id,
    const char *cur_text,
    size_t cur_len,
    const uint8_t *smr,
    size_t res_len,
    bool persist_vv_directly,
    sync_session_result_t *res
) {
    assert(store != NULL);
    assert(smr != NULL);
    assert(res != NULL);

    const uint8_t outcome = smr[4];
    const uint8_t changed_flag = smr[5];
    const size_t w_len = (size_t)read_u32_be(smr + 8);
    const size_t v_len = (size_t)read_u32_be(smr + 12);
    const size_t l_len = (size_t)read_u32_be(smr + 16);
    const size_t h_len = (size_t)read_u32_be(smr + 20);
    if (w_len > res_len || v_len > res_len - w_len || l_len > res_len - w_len - v_len
        || h_len > res_len - w_len - v_len - l_len
        || SCRATCHSYNC_MERGE_RESULT_HEADER_LEN + w_len + v_len + l_len + h_len > res_len) {
        return false;
    }

    const char *winner = (const char *)(smr + SCRATCHSYNC_MERGE_RESULT_HEADER_LEN);
    const char *merged_vv = winner + w_len;
    const char *loser = merged_vv + v_len;

    if (v_len > 0U && v_len < sizeof(res->merged_vv)) {
        memcpy(res->merged_vv, merged_vv, v_len);
        res->merged_vv[v_len] = '\0';
        res->has_merged_vv = true;
    }
    if (persist_vv_directly) {
        (void)scratch_peer_store_set_vv(store, merged_vv, v_len);
    }
    (void)scratch_peer_store_save_base(store, remote_peer_id, winner, w_len);

    const bool differs = (w_len != cur_len) || (w_len > 0U && memcmp(winner, cur_text, w_len) != 0);
    if (changed_flag != 0U || differs) {
        if (scratch_storage_save_buffer(paths, fmt, winner, w_len) != SCRATCH_STORAGE_OK) {
            return false;
        }
        res->changed = true;
    }
    if (outcome == SCRATCHSYNC_MERGE_OUTCOME_CONFLICT) {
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
    return true;
}

static void refresh_local_vv_for_cas(
    scratch_sync_net_t *net,
    const scratch_peer_store_t *store,
    const char *pre_vv,
    char out_vv[SCRATCH_VV_JSON_MAX]
) {
    assert(store != NULL);
    assert(out_vv != NULL);

    (void)snprintf(out_vv, SCRATCH_VV_JSON_MAX, "%s", (pre_vv != NULL && pre_vv[0] == '{') ? pre_vv : "{}");
    if (net != NULL) {
        pthread_mutex_lock(&net->lock);
        if (net->store.local_vv_json[0] == '{') {
            (void)snprintf(out_vv, SCRATCH_VV_JSON_MAX, "%s", net->store.local_vv_json);
        }
        pthread_mutex_unlock(&net->lock);
    } else {
        const int fd = open(store->vv_file, O_RDONLY | O_NOFOLLOW);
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
    if (pre_vv == NULL || strcmp(out_vv, pre_vv) == 0) {
        bump_vv_json_local(store->identity.peer_id, out_vv, SCRATCH_VV_JSON_MAX);
    }
}

static uint8_t *run_smr1_merge(
    const scratch_peer_store_t *store,
    const char *remote_peer_id,
    const char *cur_text,
    size_t cur_len,
    const char *cur_vv,
    const wire_buffer_t *remote_buf,
    const char *base_text,
    size_t base_len,
    size_t *out_len
) {
    assert(store != NULL);
    assert(remote_buf != NULL);
    assert(out_len != NULL);

    *out_len = 0U;
    uint8_t *smr = scratchsync_merge_text(
        store->identity.peer_id,
        (const uint8_t *)((cur_text != NULL) ? cur_text : ""), cur_len,
        (const uint8_t *)cur_vv, strlen(cur_vv),
        remote_peer_id,
        (const uint8_t *)((remote_buf->text != NULL) ? remote_buf->text : ""),
        remote_buf->text_len,
        (const uint8_t *)remote_buf->vv_json, strlen(remote_buf->vv_json),
        (const uint8_t *)base_text, base_len,
        out_len
    );
    if (smr != NULL && (*out_len < SCRATCHSYNC_MERGE_RESULT_HEADER_LEN || memcmp(smr, "SMR1", 4U) != 0)) {
        scratchsync_free_bytes(smr, *out_len);
        *out_len = 0U;
        return NULL;
    }
    return smr;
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
    const wire_buffer_t *remote_buf,
    sync_session_result_t *res
) {
    assert(store != NULL);
    assert(paths != NULL);
    assert(remote_peer_id != NULL);
    assert(remote_buf != NULL);

    char *base_text = NULL;
    size_t base_len = 0U;
    resolve_lca_base(store, remote_peer_id, &remote_buf->recent_ancestors, &base_text, &base_len);

    size_t res_len = 0U;
    uint8_t *smr = run_smr1_merge(
        store, remote_peer_id, local_text, local_len, local_vv,
        remote_buf, base_text, base_len, &res_len
    );

    char *disk_text = NULL;
    size_t disk_len = 0U;
    char disk_sha[65] = { 0 };
    const char *commit_text = local_text;
    size_t commit_len = local_len;

    if (smr != NULL
        && scratch_storage_load_buffer(paths, fmt, &disk_text, &disk_len) == SCRATCH_STORAGE_OK
        && compute_buffer_sha256_hex(disk_text, disk_len, disk_sha)
        && strcmp(disk_sha, pre_sync_sha) != 0) {
        scratchsync_free_bytes(smr, res_len);
        char cas_vv[SCRATCH_VV_JSON_MAX];
        refresh_local_vv_for_cas(net, store, local_vv, cas_vv);
        const char *cas_base = (base_text != NULL) ? base_text : local_text;
        const size_t cas_base_len = (base_text != NULL) ? base_len : local_len;
        smr = run_smr1_merge(
            store, remote_peer_id, disk_text, disk_len, cas_vv,
            remote_buf, cas_base, cas_base_len, &res_len
        );
        commit_text = (disk_text != NULL) ? disk_text : "";
        commit_len = disk_len;
    }

    const bool ok = (smr != NULL) && persist_smr1_outcome(
        store, paths, fmt, remote_peer_id, commit_text, commit_len,
        smr, res_len, (net == NULL), res
    );
    free(disk_text);
    free(base_text);
    scratchsync_free_bytes(smr, res_len);
    return ok;
}

/* ==================== Core Synchronous Pairing & Sync Exchanges ==================== */

static bool run_pair_handshake_and_nonces(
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
    if (!ok || scratchpair_is_handshake_done(h) != 1) {
        return false;
    }

    uint8_t pbuf[256];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t plen = 0U;
    if (is_initiator) {
        return (scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_NONCE, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK)
            && write_outer_frame(fd, buf, len, false)
            && read_outer_frame(fd, buf, sizeof(buf), &len, false)
            && (scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK)
            && (mtype == SCRATCHSYNC_MSG_PAIR_NONCE);
    }
    return read_outer_frame(fd, buf, sizeof(buf), &len, false)
        && (scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK)
        && (mtype == SCRATCHSYNC_MSG_PAIR_NONCE)
        && (scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_NONCE, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK)
        && write_outer_frame(fd, buf, len, false);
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
        && read_outer_frame(fd, buf, sizeof(buf), &len, false)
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
        || scratchsync_initiator_read_msg2(h, msg, mlen) != SCRATCHSYNC_OK) {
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
        || !write_outer_frame(fd, msg, mlen, true)) {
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

static bool exchange_buffer_phase(
    ScratchSyncHandle *h,
    int fd,
    bool is_initiator,
    const wire_request_t *my_req,
    const wire_request_t *peer_req,
    const char *local_vv,
    const char *local_text,
    size_t local_len,
    const ancestor_list_t *local_ancestors,
    wire_buffer_t *remote_buf
) {
    assert(h != NULL);
    assert(my_req != NULL);
    assert(peer_req != NULL);
    assert(remote_buf != NULL);

    if (is_initiator) {
        if (peer_req->want_buffer
            && !send_buffer_msg(h, fd, local_vv, local_text, local_len, local_ancestors)) {
            return false;
        }
        if (my_req->want_buffer && !recv_buffer_msg(h, fd, remote_buf)) {
            return false;
        }
        return true;
    }
    if (my_req->want_buffer && !recv_buffer_msg(h, fd, remote_buf)) {
        return false;
    }
    if (peer_req->want_buffer
        && !send_buffer_msg(h, fd, local_vv, local_text, local_len, local_ancestors)) {
        return false;
    }
    return true;
}

static bool exchange_ack_bye_phase(
    ScratchSyncHandle *h,
    int fd,
    bool is_initiator,
    const char *local_sha,
    const char *vv_json
) {
    assert(h != NULL);
    assert(local_sha != NULL);

    uint8_t ack_buf[SCRATCH_VV_JSON_MAX + 512U];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t alen = 0U;

    if (is_initiator) {
        const bool ok = send_ack_msg(h, fd, local_sha, vv_json)
            && recv_sync_frame(h, fd, &mtype, &flags, ack_buf, sizeof(ack_buf), &alen)
            && mtype == SCRATCHSYNC_MSG_SYNC_ACK;
        if (ok) {
            (void)send_sync_frame(h, fd, SCRATCHSYNC_MSG_BYE, 0U, NULL, 0U);
        }
        return ok;
    }
    const bool ok = recv_sync_frame(h, fd, &mtype, &flags, ack_buf, sizeof(ack_buf), &alen)
        && mtype == SCRATCHSYNC_MSG_SYNC_ACK
        && send_ack_msg(h, fd, local_sha, vv_json);
    if (ok) {
        (void)recv_sync_frame(h, fd, &mtype, &flags, ack_buf, sizeof(ack_buf), &alen);
    }
    return ok;
}

static bool exchange_offer_and_request(
    ScratchSyncHandle *h,
    int fd,
    bool is_initiator,
    const char *local_vv,
    const char *local_sha,
    const name_list_t *local_atts,
    const ancestor_list_t *local_ancestors,
    wire_request_t *my_req,
    wire_request_t *peer_req
) {
    assert(h != NULL);
    assert(my_req != NULL);
    assert(peer_req != NULL);

    wire_offer_t remote_offer;
    memset(&remote_offer, 0, sizeof(remote_offer));
    memset(my_req, 0, sizeof(*my_req));
    memset(peer_req, 0, sizeof(*peer_req));

    const bool offer_ok = is_initiator
        ? (send_offer_msg(h, fd, local_vv, local_sha, local_atts, local_ancestors)
           && recv_offer_msg(h, fd, &remote_offer))
        : (recv_offer_msg(h, fd, &remote_offer)
           && send_offer_msg(h, fd, local_vv, local_sha, local_atts, local_ancestors));
    if (!offer_ok) {
        return false;
    }
    my_req->want_buffer = (strcmp(local_sha, remote_offer.state_sha256) != 0);
    compute_missing_attachments(local_atts, &remote_offer.attachments, &my_req->want_attachments);
    return is_initiator
        ? (send_request_msg(h, fd, my_req) && recv_request_msg(h, fd, peer_req))
        : (recv_request_msg(h, fd, peer_req) && send_request_msg(h, fd, my_req));
}

static bool exchange_hello_and_acquire_slot(
    scratch_sync_net_t *net,
    ScratchSyncHandle *h,
    const scratch_peer_store_t *store,
    const char *device_name,
    int fd,
    bool is_initiator,
    uint64_t *io_slot_gen,
    sync_session_result_t *res
) {
    assert(h != NULL);
    assert(store != NULL);
    assert(res != NULL);

    if (is_initiator) {
        return send_hello_msg(h, fd, store->identity.peer_id, device_name)
            && recv_hello_msg(h, fd, res->remote_id, res->remote_name, SCRATCH_PEER_NAME_MAX);
    }
    if (!recv_hello_msg(h, fd, res->remote_id, res->remote_name, SCRATCH_PEER_NAME_MAX)) {
        return false;
    }
    if (net != NULL && io_slot_gen != NULL) {
        *io_slot_gen = active_sync_try_acquire(net, res->remote_id, fd, false);
        if (*io_slot_gen == 0U) {
            return false;
        }
    }
    return send_hello_msg(h, fd, store->identity.peer_id, device_name);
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
    assert(store != NULL);
    assert(res != NULL);

    bool ok = exchange_hello_and_acquire_slot(
        net, h, store, device_name, fd, is_initiator, io_slot_gen, res
    );

    char *local_text = NULL;
    size_t local_len = 0U;
    char local_sha[65] = { 0 };
    char local_vv[SCRATCH_VV_JSON_MAX] = { 0 };
    name_list_t local_atts;
    ancestor_list_t local_ancestors;
    memset(&local_atts, 0, sizeof(local_atts));
    memset(&local_ancestors, 0, sizeof(local_ancestors));
    if (ok) {
        ok = (scratch_storage_load_buffer(paths, fmt, &local_text, &local_len) == SCRATCH_STORAGE_OK)
            && compute_buffer_sha256_hex(local_text, (local_text != NULL) ? local_len : 0U, local_sha);
        (void)snprintf(local_vv, sizeof(local_vv), "%s", (store->local_vv_json[0] == '{') ? store->local_vv_json : "{}");
        list_local_attachments(paths->attachments_dir, &local_atts);
        list_recent_ancestors(store->base_store_dir, &local_ancestors);
    }

    wire_request_t my_req;
    wire_request_t peer_req;
    wire_buffer_t remote_buf;
    memset(&my_req, 0, sizeof(my_req));
    memset(&peer_req, 0, sizeof(peer_req));
    memset(&remote_buf, 0, sizeof(remote_buf));

    if (ok) {
        ok = exchange_offer_and_request(
                h, fd, is_initiator, local_vv, local_sha, &local_atts, &local_ancestors, &my_req, &peer_req)
            && exchange_buffer_phase(
                h, fd, is_initiator, &my_req, &peer_req, local_vv, local_text, local_len, &local_ancestors, &remote_buf);
    }
    if (ok && my_req.want_buffer) {
        ok = apply_remote_merge(
            net, store, paths, fmt, res->remote_id, (local_text != NULL) ? local_text : "", local_len,
            local_sha, local_vv, &remote_buf, res
        );
    }
    free(remote_buf.text);
    free(local_text);

    const char *ack_vv = res->has_merged_vv ? res->merged_vv : store->local_vv_json;
    return ok
        && exchange_attachments(
            h, fd, paths->attachments_dir,
            &peer_req.want_attachments, &my_req.want_attachments, !is_initiator
        )
        && exchange_ack_bye_phase(h, fd, is_initiator, local_sha, ack_vv);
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

    const int fd = socket(AF_INET6, SOCK_STREAM, 0);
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

    const int fd = socket(AF_INET, SOCK_STREAM, 0);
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

static int connect_addrinfo_nonblock(const struct addrinfo *ai) {
    assert(ai != NULL);
    assert(ai->ai_addr != NULL);

    const int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) {
        return -1;
    }
    const int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, (int)((unsigned int)fl | (unsigned int)O_NONBLOCK)) != 0) {
        (void)close(fd);
        return -1;
    }
    int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc < 0 && errno == EINPROGRESS) {
        struct pollfd pfd = { fd, POLLOUT, 0 };
        const int prc = poll(&pfd, 1U, SYNC_CONNECT_TIMEOUT_MS);
        int so_err = 0;
        socklen_t elen = (socklen_t)sizeof(so_err);
        if (prc == 1 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) == 0 && so_err == 0) {
            rc = 0;
        }
    }
    if (rc != 0 || fcntl(fd, F_SETFL, fl) != 0) {
        (void)close(fd);
        return -1;
    }
    const int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, (socklen_t)sizeof(one));
    return fd;
}

static int dial_endpoint_tcp(const char *endpoint) {
    assert(endpoint != NULL);
    _Static_assert(SCRATCH_PEER_ENDPOINT_MAX > 8U, "endpoint max too small");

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
        fd = connect_addrinfo_nonblock(cur);
        if (fd >= 0) {
            break;
        }
    }
    freeaddrinfo(res);
    return fd;
}

/* ==================== Avahi mDNS Advertisement & Browsing ==================== */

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
    pthread_mutex_lock(&net->lock);
    (void)snprintf(local_id, sizeof(local_id), "%s", net->store.identity.peer_id);
    const uint16_t port = net->listen_port;
    pthread_mutex_unlock(&net->lock);

    char id_txt[48];
    const int n = snprintf(id_txt, sizeof(id_txt), "id=%s", local_id);
    if (n <= 0 || (size_t)n >= sizeof(id_txt) || net->avahi_service_name == NULL) {
        return;
    }
    const int rc = avahi_entry_group_add_service(
        net->avahi_group, AVAHI_IF_UNSPEC, AVAHI_PROTO_UNSPEC, AVAHI_PUBLISH_USE_MULTICAST,
        net->avahi_service_name, SYNC_MDNS_SERVICE_TYPE, NULL, NULL,
        port, "v=1", id_txt, (char *)NULL
    );
    if (rc == 0) {
        (void)avahi_entry_group_commit(net->avahi_group);
    }
}

static void avahi_upsert_discovered(
    scratch_sync_net_t *net,
    const char *remote_id,
    const char *endpoint,
    const char *service_name
) {
    assert(net != NULL);
    assert(remote_id != NULL);
    assert(endpoint != NULL);

    pthread_mutex_lock(&net->lock);
    if (scratch_peer_store_find_by_id(&net->store, remote_id) == NULL) {
        pthread_mutex_unlock(&net->lock);
        return;
    }
    bool updated = false;
    for (size_t i = 0U; i < net->mdns_peer_count && i < SYNC_MAX_MDNS_PEERS; ++i) {
        if (strcmp(net->mdns_peers[i].peer_id, remote_id) == 0) {
            (void)snprintf(net->mdns_peers[i].endpoint, SCRATCH_PEER_ENDPOINT_MAX, "%s", endpoint);
            (void)snprintf(net->mdns_peers[i].service_name, sizeof(net->mdns_peers[i].service_name), "%s", service_name);
            updated = true;
            break;
        }
    }
    if (!updated && net->mdns_peer_count < SYNC_MAX_MDNS_PEERS) {
        mdns_peer_entry_t *e = &net->mdns_peers[net->mdns_peer_count++];
        (void)snprintf(e->peer_id, sizeof(e->peer_id), "%s", remote_id);
        (void)snprintf(e->endpoint, sizeof(e->endpoint), "%s", endpoint);
        (void)snprintf(e->service_name, sizeof(e->service_name), "%s", service_name);
    }
    if (scratchsync_should_keep_outbound(net->store.identity.peer_id, remote_id) == 1) {
        net->sync_requested = true;
        wake_worker_pipe(net);
    }
    pthread_mutex_unlock(&net->lock);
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
        char local_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
        pthread_mutex_lock(&net->lock);
        (void)snprintf(local_id, sizeof(local_id), "%s", net->store.identity.peer_id);
        pthread_mutex_unlock(&net->lock);

        AvahiStringList *v_item = avahi_string_list_find(txt, "v");
        AvahiStringList *id_item = avahi_string_list_find(txt, "id");
        char *v_key = NULL;
        char *v_val = NULL;
        char *id_key = NULL;
        char *id_val = NULL;
        if (v_item != NULL && id_item != NULL
            && avahi_string_list_get_pair(v_item, &v_key, &v_val, NULL) == 0
            && avahi_string_list_get_pair(id_item, &id_key, &id_val, NULL) == 0
            && v_val != NULL && strcmp(v_val, "1") == 0
            && id_val != NULL && strlen(id_val) == 32U
            && strcmp(id_val, local_id) != 0) {
            char ip_str[AVAHI_ADDRESS_STR_MAX];
            avahi_address_snprint(ip_str, sizeof(ip_str), address);
            if (scratchsync_is_allowed_mdns_ip(ip_str) == 1) {
                char ep[SCRATCH_PEER_ENDPOINT_MAX];
                const int w = (address->proto == AVAHI_PROTO_INET6)
                    ? snprintf(ep, sizeof(ep), "[%s]:%u", ip_str, (unsigned int)port)
                    : snprintf(ep, sizeof(ep), "%s:%u", ip_str, (unsigned int)port);
                if (w > 0 && (size_t)w < sizeof(ep)) {
                    avahi_upsert_discovered(net, id_val, ep, (name != NULL) ? name : "");
                }
            }
        }
        avahi_free(v_key);
        avahi_free(v_val);
        avahi_free(id_key);
        avahi_free(id_val);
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

static void start_avahi_mdns(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_port > 0U);

    if (!net->cfg.sync_mdns_enabled) {
        return;
    }
    net->avahi_poll = avahi_threaded_poll_new();
    if (net->avahi_poll == NULL) {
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
    net->responder_qr_ready = false;
    net->responder_expires_mono_ms = 0U;
    net->pair_info.active = false;
    net->pair_info.awaiting_sas_confirm = false;
    net->pair_info.completed = false;
    net->pair_info.failed = true;
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    (void)snprintf(net->pair_info.error_msg, sizeof(net->pair_info.error_msg), "%s", reason);
}

static void record_pair_worker_outcome(
    scratch_sync_net_t *net,
    bool ok,
    bool is_responder,
    const scratch_peer_record_t *paired
) {
    assert(net != NULL);
    assert(paired != NULL);

    pthread_mutex_lock(&net->lock);
    net->pair_info.awaiting_sas_confirm = false;
    if (ok) {
        const bool saved = (scratch_peer_store_upsert_peer(&net->store, paired) == SCRATCH_PEER_OK);
        net->responder_qr_ready = false;
        net->responder_expires_mono_ms = 0U;
        net->responder_pair_failures = 0U;
        sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
        net->pair_info.active = false;
        net->pair_info.completed = saved;
        net->pair_info.failed = !saved;
        if (saved) {
            (void)snprintf(net->pair_info.remote_peer_id, sizeof(net->pair_info.remote_peer_id), "%s", paired->peer_id);
            net->sync_requested = true;
            wake_worker_pipe(net);
        } else {
            (void)snprintf(net->pair_info.error_msg, sizeof(net->pair_info.error_msg), "Failed to save paired peer.");
        }
    } else if (is_responder) {
        net->responder_pair_failures++;
        const bool expired = (now_mono_ms() >= net->responder_expires_mono_ms);
        if (net->pair_decision == -1 || net->stop_requested || !net->responder_qr_ready || expired) {
            lock_out_responder_pairing(net, "Pairing cancelled or expired.");
        } else if (net->responder_pair_failures >= SYNC_MAX_PAIR_FAILURES) {
            lock_out_responder_pairing(net, "Pairing locked out after 3 failed attempts.");
        }
    } else {
        net->pair_info.active = false;
        net->pair_info.completed = false;
        net->pair_info.failed = true;
        if (net->pair_info.error_msg[0] == '\0') {
            (void)snprintf(net->pair_info.error_msg, sizeof(net->pair_info.error_msg), "Pairing did not complete.");
        }
    }
    net->pair_thread_finished = true;
    pthread_mutex_unlock(&net->lock);
    post_event_cb(net);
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
            fd = dial_endpoint_tcp(pa->endpoints[i]);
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
        snap = net->store;
        pthread_mutex_unlock(&net->lock);

        ok = pair_fd_internal(
            &snap, false, fd, pa->is_initiator,
            (pa->first_msg1_len > 0U) ? pa->first_msg1 : NULL, pa->first_msg1_len,
            pa->expected_remote_pub, pa->qr_psk, pa->remote_name,
            used_ep, pa->ble_hint, gui_sas_confirm_cb, net, &paired
        );
        scratch_peer_store_zeroize(&snap);
        (void)close(fd);
    }
    record_pair_worker_outcome(net, ok, !pa->is_initiator, &paired);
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
        (void)pthread_cond_broadcast(&net->pair_cond);
    }
    pthread_mutex_unlock(&net->lock);

    if (started) {
        (void)pthread_join(net->pair_thread, NULL);
        pthread_mutex_lock(&net->lock);
        net->pair_thread_started = false;
        net->pair_thread_finished = false;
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
    scratch_peer_record_t *peer = scratch_peer_store_find_by_id(&net->store, res->remote_id);
    if (peer != NULL) {
        peer->last_seen_unix = now_unix_secs();
        if (res->remote_name[0] != '\0' && strcmp(peer->name, "New Paired Device") == 0) {
            (void)snprintf(peer->name, sizeof(peer->name), "%s", res->remote_name);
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

static void spawn_inbound_pair_worker(
    scratch_sync_net_t *net,
    int fd,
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
    if (net->responder_qr_ready && now_ms >= net->responder_expires_mono_ms) {
        lock_out_responder_pairing(net, "Pairing code expired.");
    }
    const bool ready = net->responder_qr_ready
        && !net->pair_thread_started
        && net->responder_pair_failures < SYNC_MAX_PAIR_FAILURES
        && (now_ms < net->responder_expires_mono_ms);
    pair_worker_arg_t *pa = ready ? (pair_worker_arg_t *)calloc(1U, sizeof(pair_worker_arg_t)) : NULL;
    if (pa != NULL) {
        pa->net = net;
        pa->is_initiator = false;
        pa->fd = fd;
        memcpy(pa->first_msg1, first, flen);
        pa->first_msg1_len = flen;
        memcpy(pa->qr_psk, net->responder_qr_psk, SCRATCHSYNC_KEY_LEN);
        if (pthread_create(&net->pair_thread, NULL, pair_worker_main, pa) == 0) {
            net->pair_thread_started = true;
            net->pair_thread_finished = false;
            pthread_mutex_unlock(&net->lock);
            return;
        }
        sync_secure_zero(pa, sizeof(*pa));
        free(pa);
    }
    pthread_mutex_unlock(&net->lock);
    (void)close(fd);
}

static void handle_inbound_stream(scratch_sync_net_t *net, int fd) {
    assert(net != NULL);
    assert(fd >= 0);

    uint8_t first[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t flen = 0U;
    if (!read_outer_frame(fd, first, sizeof(first), &flen, true)) {
        (void)close(fd);
        return;
    }
    if (flen == SCRATCHSYNC_XXPSK3_MSG1_LEN) {
        spawn_inbound_pair_worker(net, fd, first, flen);
        return;
    }
    if (flen == SCRATCHSYNC_IKPSK2_MSG1_LEN) {
        (void)run_net_sync_exchange(net, fd, false, NULL, first, flen);
    }
    (void)close(fd);
}

static void *inbound_conn_thread_main(void *arg) {
    assert(arg != NULL);
    inbound_conn_arg_t *ia = (inbound_conn_arg_t *)arg;
    scratch_sync_net_t *net = ia->net;
    const int fd = ia->fd;
    free(ia);
    assert(net != NULL);
    assert(fd >= 0);

    handle_inbound_stream(net, fd);

    pthread_mutex_lock(&net->lock);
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
    if (net->stop_requested || net->active_inbound_conns >= SYNC_MAX_INBOUND_CONNS) {
        pthread_mutex_unlock(&net->lock);
        (void)close(fd);
        return;
    }
    inbound_conn_arg_t *ia = (inbound_conn_arg_t *)calloc(1U, sizeof(inbound_conn_arg_t));
    if (ia == NULL) {
        pthread_mutex_unlock(&net->lock);
        (void)close(fd);
        return;
    }
    ia->net = net;
    ia->fd = fd;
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
        (void)close(fd);
        pthread_mutex_lock(&net->lock);
        if (net->active_inbound_conns > 0U) {
            net->active_inbound_conns--;
        }
        (void)pthread_cond_broadcast(&net->inbound_cond);
        pthread_mutex_unlock(&net->lock);
    }
}

static void on_ble_stream_connected(int l2cap_fd, bool is_initiator, void *user_data) {
    assert(l2cap_fd >= 0);
    assert(user_data != NULL);

    scratch_sync_net_t *net = (scratch_sync_net_t *)user_data;
    if (!is_initiator) {
        spawn_inbound_conn_thread(net, l2cap_fd);
        return;
    }
    char target_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN] = { 0 };
    pthread_mutex_lock(&net->lock);
    if (net->store.peer_count > 0U) {
        (void)snprintf(target_id, sizeof(target_id), "%s", net->store.peers[0].peer_id);
    }
    pthread_mutex_unlock(&net->lock);

    if (target_id[0] != '\0') {
        (void)run_net_sync_exchange(net, l2cap_fd, true, target_id, NULL, 0U);
    }
    (void)close(l2cap_fd);
}

static int dial_peer_best_endpoint(scratch_sync_net_t *net, const scratch_peer_record_t *peer) {
    assert(net != NULL);
    assert(peer != NULL);

    char mdns_ep[SCRATCH_PEER_ENDPOINT_MAX] = { 0 };
    pthread_mutex_lock(&net->lock);
    for (size_t i = 0U; i < net->mdns_peer_count && i < SYNC_MAX_MDNS_PEERS; ++i) {
        if (strcmp(net->mdns_peers[i].peer_id, peer->peer_id) == 0) {
            (void)snprintf(mdns_ep, sizeof(mdns_ep), "%s", net->mdns_peers[i].endpoint);
            break;
        }
    }
    pthread_mutex_unlock(&net->lock);

    if (mdns_ep[0] != '\0') {
        const int fd = dial_endpoint_tcp(mdns_ep);
        if (fd >= 0) {
            return fd;
        }
    }
    for (size_t i = 0U; i < peer->endpoint_count && i < SCRATCH_PEER_MAX_ENDPOINTS; ++i) {
        const int fd = dial_endpoint_tcp(peer->endpoints[i]);
        if (fd >= 0) {
            return fd;
        }
    }
    return -1;
}

static void run_outbound_sync_sweep(scratch_sync_net_t *net) {
    assert(net != NULL);
    assert(net->listen_fd >= -1);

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
    if (!any_ok) {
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

static bool poll_worker_tick_flags(
    scratch_sync_net_t *net,
    int *out_lfd,
    int *out_wfd,
    bool *out_do_sweep
) {
    assert(net != NULL);
    assert(out_lfd != NULL);
    assert(out_wfd != NULL);
    assert(out_do_sweep != NULL);

    pthread_mutex_lock(&net->lock);
    const bool stopping = net->stop_requested;
    *out_lfd = net->listen_fd;
    *out_wfd = net->wake_pipe[0];
    bool do_sweep = net->sync_requested;
    net->sync_requested = false;

    const uint64_t now_ms = now_mono_ms();
    if (net->next_debounce_ms > 0U && now_ms >= net->next_debounce_ms) {
        net->next_debounce_ms = 0U;
        do_sweep = true;
    }
    const uint64_t now_s = now_unix_secs();
    if (net->cfg.sync_auto_sync_secs > 0
        && (now_s - net->last_auto_sync_unix) >= (uint64_t)net->cfg.sync_auto_sync_secs) {
        net->last_auto_sync_unix = now_s;
        do_sweep = true;
    }
    if (net->responder_qr_ready && now_ms >= net->responder_expires_mono_ms) {
        net->responder_qr_ready = false;
        net->responder_expires_mono_ms = 0U;
        net->pair_info.active = false;
        sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    }
    pthread_mutex_unlock(&net->lock);
    *out_do_sweep = do_sweep;
    return !stopping && (*out_lfd >= 0) && (*out_wfd >= 0);
}

static void *sync_worker_main(void *arg) {
    assert(arg != NULL);
    scratch_sync_net_t *net = (scratch_sync_net_t *)arg;
    assert(net->listen_fd >= 0);

    for (uint64_t iter = 0U; iter < UINT64_MAX; ++iter) {
        int lfd = -1;
        int wfd = -1;
        bool do_sweep = false;
        if (!poll_worker_tick_flags(net, &lfd, &wfd, &do_sweep)) {
            break;
        }
        if (do_sweep) {
            run_outbound_sync_sweep(net);
        }
        struct pollfd pfds[2] = { { lfd, POLLIN, 0 }, { wfd, POLLIN, 0 } };
        const int rc = poll(pfds, 2U, SYNC_WORKER_POLL_MS);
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
    if (!init_monotonic_cond(&net->pair_cond) || !init_monotonic_cond(&net->inbound_cond)) {
        (void)pthread_cond_destroy(&net->pair_cond);
        (void)pthread_mutex_destroy(&net->lock);
        free(net);
        return NULL;
    }
    net->paths = *paths;
    net->cfg = *cfg;
    net->merged_cb = merged_cb;
    net->event_cb = event_cb;
    net->user_data = user_data;
    net->listen_fd = -1;
    net->wake_pipe[0] = -1;
    net->wake_pipe[1] = -1;
    net->state = SCRATCH_SYNC_STATE_OFFLINE;
    for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
        net->active_syncs[i].fd = -1;
    }

    if (scratch_peer_store_load(paths, &net->store) != SCRATCH_PEER_OK) {
        (void)pthread_cond_destroy(&net->inbound_cond);
        (void)pthread_cond_destroy(&net->pair_cond);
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
    const int fl = fcntl(out_wpipe[0], F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(out_wpipe[0], F_SETFL, (int)((unsigned int)fl | (unsigned int)O_NONBLOCK));
    }
    return true;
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
    if (ble_enabled) {
        net->ble = scratch_ble_sync_create(local_id, on_ble_stream_connected, net);
        net->ble_active = (net->ble != NULL) && scratch_ble_sync_start(net->ble);
    }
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

    struct timespec deadline;
    (void)clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += 10;

    pthread_mutex_lock(&net->lock);
    for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (net->active_syncs[i].active && net->active_syncs[i].fd >= 0) {
            (void)shutdown(net->active_syncs[i].fd, SHUT_RDWR);
        }
    }
    for (size_t i = 0U; i < 64U && net->active_inbound_conns > 0U; ++i) {
        if (pthread_cond_timedwait(&net->inbound_cond, &net->lock, &deadline) == ETIMEDOUT) {
            break;
        }
    }
    pthread_mutex_unlock(&net->lock);
}

void scratch_sync_net_stop(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return;
    }
    assert(net->listen_fd >= -1);

    pthread_mutex_lock(&net->lock);
    net->stop_requested = true;
    net->responder_qr_ready = false;
    net->responder_expires_mono_ms = 0U;
    net->responder_pair_failures = 0U;
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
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
    post_event_cb(net);
}

void scratch_sync_net_destroy(scratch_sync_net_t *net) {
    _Static_assert(SCRATCHSYNC_MAX_PEERS == 16U, "max peers must be 16");
    if (net == NULL) {
        return;
    }
    assert(net->listen_fd >= -1);
    scratch_sync_net_stop(net);
    scratch_peer_store_zeroize(&net->store);
    (void)pthread_cond_destroy(&net->inbound_cond);
    (void)pthread_cond_destroy(&net->pair_cond);
    (void)pthread_mutex_destroy(&net->lock);
    free(net);
}

void scratch_sync_net_sync_now(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return;
    }
    assert(net->listen_fd >= -1);

    if (net->ble != NULL && net->ble_active) {
        scratch_ble_sync_trigger_scan(net->ble);
    }
    pthread_mutex_lock(&net->lock);
    net->sync_requested = true;
    wake_worker_pipe(net);
    pthread_mutex_unlock(&net->lock);
}

void scratch_sync_net_notify_local_edit(scratch_sync_net_t *net) {
    assert(net != NULL);
    if (net == NULL) {
        return;
    }
    assert(net->store.identity.loaded);

    pthread_mutex_lock(&net->lock);
    (void)scratch_peer_store_bump_local_vv(&net->store);
    if (net->running && net->store.peer_count > 0U) {
        net->next_debounce_ms = now_mono_ms() + 400U;
        wake_worker_pipe(net);
    }
    pthread_mutex_unlock(&net->lock);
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
    pthread_mutex_unlock(&net->lock);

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
            name_list_t eps;
            ok = sjp_name_array(&p, &eps, SCRATCH_PEER_MAX_ENDPOINTS);
            for (size_t e = 0U; ok && e < eps.count && e < SCRATCH_PEER_MAX_ENDPOINTS; ++e) {
                (void)snprintf(pa->endpoints[pa->endpoint_count++], SCRATCH_PEER_ENDPOINT_MAX, "%s", eps.items[e]);
            }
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
    net->responder_qr_ready = false;
    net->responder_expires_mono_ms = 0U;
    net->responder_pair_failures = 0U;
    sync_secure_zero(net->responder_qr_psk, sizeof(net->responder_qr_psk));
    memset(&net->pair_info, 0, sizeof(net->pair_info));
    pthread_mutex_unlock(&net->lock);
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
    out->ble_active = net->ble_active;
    out->listen_port = net->listen_port;
    out->peer_count = net->store.peer_count;
    out->last_sync_unix = net->last_sync_unix;
    (void)snprintf(out->local_peer_id, sizeof(out->local_peer_id), "%s", net->store.identity.peer_id);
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
