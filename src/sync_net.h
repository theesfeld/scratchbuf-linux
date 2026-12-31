/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file sync_net.h
 * @brief Zero-server encrypted multi-peer mesh sync engine over LAN mDNS (Avahi),
 *        Direct Remote TCP endpoints (Tailscale/WireGuard/IPv6/host:port), and
 *        opt-in Bluetooth LE L2CAP CoC using `Noise_XXpsk3` + `Noise_IKpsk2`.
 */

#ifndef SCRATCHBUF_SYNC_NET_H
#define SCRATCHBUF_SYNC_NET_H

#include "config.h"
#include "peer_store.h"
#include "xdg.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** High-level sync runtime state. */
typedef enum {
    SCRATCH_SYNC_STATE_OFFLINE = 0,
    SCRATCH_SYNC_STATE_LISTENING = 1,
    SCRATCH_SYNC_STATE_SYNCING = 2,
    SCRATCH_SYNC_STATE_SYNCED = 3,
    SCRATCH_SYNC_STATE_CONFLICT = 4,
    SCRATCH_SYNC_STATE_ERROR = 5
} scratch_sync_state_t;

/** Maximum nearby unpaired LAN peers returned by `scratch_sync_net_list_nearby_peers()`. */
#define SCRATCH_NEARBY_MAX_PEERS 16U

/** Single nearby unpaired LAN peer discovered via Avahi or built-in RFC 6762 mDNS. */
typedef struct {
    uint16_t port;
    bool ready_to_pair;
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char name[SCRATCH_PEER_NAME_MAX];
    char host[SCRATCH_PEER_ENDPOINT_MAX];
} scratch_nearby_peer_t;

/** Snapshot of current sync engine status for GUI and CLI `scratch status`. */
typedef struct {
    scratch_sync_state_t state;
    bool enabled;
    bool mdns_active;
    bool mdns_fallback_active;
    bool ble_active;
    bool pairing_pin_active;
    bool pairing_succeeded;
    uint16_t listen_port;
    size_t peer_count;
    uint64_t last_sync_unix;
    char local_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char pairing_pin[SCRATCHSYNC_PIN_BUF_LEN];
    char pairing_stage[64];
    char last_paired_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char last_paired_peer_name[SCRATCH_PEER_NAME_MAX];
    char last_error[128];
} scratch_sync_status_info_t;

/** Alias for `scratch_sync_status_info_t`. */
typedef scratch_sync_status_info_t scratch_sync_status_t;

/** Snapshot of an in-progress QR pairing session (responder or initiator). */
typedef struct {
    bool active;
    bool is_responder;
    bool awaiting_sas_confirm;
    bool completed;
    bool failed;
    uint64_t expires_unix;
    char uri[1024];
    char sas_words[128];
    char remote_name[SCRATCH_PEER_NAME_MAX];
    char remote_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char error_msg[128];
} scratch_pairing_info_t;

/** Callback invoked when a remote peer merge updates the scratch buffer. */
typedef void (*scratch_sync_merged_cb)(
    const char *new_text,
    size_t new_len,
    bool had_conflict,
    const char *archived_conflict_filename,
    void *user_data
);

/** Callback invoked when sync status or pairing state changes (on main loop). */
typedef void (*scratch_sync_event_cb)(void *user_data);

/** Opaque Peer Sync network engine handle. */
typedef struct scratch_sync_net scratch_sync_net_t;

/**
 * Create a new Peer Sync engine instance and load the XDG peer store.
 */
scratch_sync_net_t *scratch_sync_net_create(
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    scratch_sync_merged_cb merged_cb,
    scratch_sync_event_cb event_cb,
    void *user_data
);

/**
 * Start TCP listener, optional Avahi mDNS advertisement/browsing, and optional
 * BlueZ BLE L2CAP CoC transport when `cfg->sync_enabled` is true.
 * Returns true on success (or clean no-op when sync is disabled).
 */
bool scratch_sync_net_start(scratch_sync_net_t *net);

/**
 * Apply updated configuration (e.g., toggling Peer Sync, mDNS, Bluetooth LE,
 * or device name at runtime from Settings).
 */
void scratch_sync_net_reconfigure(
    scratch_sync_net_t *net,
    const scratch_config_t *cfg
);

/**
 * Stop all listeners, mDNS, BLE, and active connections.
 */
void scratch_sync_net_stop(scratch_sync_net_t *net);

/**
 * Stop, zeroize all keys/session state, and free `net`. Safe with NULL.
 */
void scratch_sync_net_destroy(scratch_sync_net_t *net);

/**
 * Trigger an asynchronous sync sweep across all paired peers (mDNS discovered,
 * direct remote endpoints, and BLE if enabled).
 */
void scratch_sync_net_sync_now(scratch_sync_net_t *net);

/**
 * Notify the sync engine that the local scratch buffer was edited.
 * Increments the local version vector and schedules a debounced sync push.
 */
void scratch_sync_net_notify_local_edit(scratch_sync_net_t *net);

/**
 * Start an ephemeral QR pairing responder session (`Noise_XXpsk3`, 120s TTL)
 * and generate the `scratchsync://pair/v1?...` URI including LAN + Tailscale/IPv6
 * endpoints and optional BLE hint.
 */
bool scratch_sync_net_begin_pair_responder(scratch_sync_net_t *net);

/**
 * Start an ephemeral QR pairing initiator session by parsing `uri` and dialing
 * the responder's advertised endpoints (`Noise_XXpsk3`).
 */
bool scratch_sync_net_begin_pair_initiator(
    scratch_sync_net_t *net,
    const char *uri
);

/**
 * Confirm (`accept == true`) or reject (`accept == false`) the displayed
 * 6-word SAS during an active pairing session. Only `accept == true` derives
 * and persists the long-term `session_psk`!
 */
bool scratch_sync_net_confirm_pair_sas(scratch_sync_net_t *net, bool accept);

/** Cancel any active pairing session and scrub ephemeral pairing keys. */
void scratch_sync_net_cancel_pair(scratch_sync_net_t *net);

/** Query a thread-safe snapshot of current sync engine status. */
void scratch_sync_net_get_status(
    scratch_sync_net_t *net,
    scratch_sync_status_info_t *out
);

/** Query a thread-safe snapshot of current pairing session state. */
void scratch_sync_net_get_pairing_info(
    scratch_sync_net_t *net,
    scratch_pairing_info_t *out
);

/** Copy the current paired peers list into caller buffer (up to `max_peers`). */
size_t scratch_sync_net_list_peers(
    scratch_sync_net_t *net,
    scratch_peer_record_t *out_peers,
    size_t max_peers
);

/**
 * List nearby unpaired LAN peers discovered via Avahi or built-in RFC 6762 mDNS,
 * sorted with `ready_to_pair == true` (`pair=1`) first. Also triggers a lightweight
 * mDNS PTR browse query when fallback mDNS is active.
 */
size_t scratch_sync_net_list_nearby_peers(
    scratch_sync_net_t *net,
    scratch_nearby_peer_t *out_peers,
    size_t max_peers
);

/**
 * Start a Zero-QR RFC 9382 SPAKE2 6-digit PIN pairing host session (120s TTL),
 * publish `pair=1` in mDNS TXT records, and optionally write the generated 6-digit
 * PIN and expiration Unix timestamp to `out_pin` and `out_expires_unix`.
 */
bool scratch_sync_net_start_pin_pair(
    scratch_sync_net_t *net,
    char out_pin[SCRATCHSYNC_PIN_BUF_LEN],
    uint64_t *out_expires_unix
);

/**
 * Dial a nearby host (`host:port`) and execute Zero-QR RFC 9382 SPAKE2 6-digit PIN
 * + `Noise_XXpsk3` + `FIPS 203 ML-KEM-1024` pairing followed by an automatic first sync.
 */
bool scratch_sync_net_pair_with_pin(
    scratch_sync_net_t *net,
    const char *host,
    uint16_t port,
    const char *pin6
);

/**
 * Compute symmetric, order-independent 6-word identity safety words between this
 * device and a paired peer (`peer_id`) for post-pairing verification.
 */
bool scratch_sync_net_peer_safety_words(
    scratch_sync_net_t *net,
    const char *peer_id,
    char *out_buf,
    size_t out_cap
);

/** Remove a paired peer by ID and persist changes. */
bool scratch_sync_net_unpair_peer(scratch_sync_net_t *net, const char *peer_id);

/** Add a direct remote endpoint (`host:port`) to a paired peer and persist. */
bool scratch_sync_net_add_peer_endpoint(
    scratch_sync_net_t *net,
    const char *peer_id,
    const char *endpoint
);

/**
 * Reload `peers.json` (and merge `sync_vv.json` if updated on disk) into the
 * live engine without dropping active connections or local identity, and wake
 * the background worker thread.
 */
bool scratch_sync_net_reload_peers(scratch_sync_net_t *net);

/**
 * Execute a direct synchronous encrypted sync exchange over an already-connected
 * TCP or L2CAP stream socket `fd` (used by both background worker threads and
 * offline deterministic loopback unit tests).
 */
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
);

/**
 * Execute a direct synchronous `Noise_XXpsk3` pairing exchange over a connected
 * stream socket `fd` (used by CLI `scratch pair` and loopback unit tests).
 * `sas_confirm_cb` MUST return true only after interactive user verification.
 */
typedef bool (*scratch_pair_sas_confirm_fn)(
    const char *sas_words,
    const char *remote_name,
    const char *remote_peer_id,
    void *user_data
);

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
);

/**
 * Run a one-shot CLI sync against all paired peers' saved endpoints without
 * requiring a running GUI daemon. Returns number of peers synced (>= 0), or -1.
 */
int scratch_sync_net_cli_sync_once(
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
);

/** Return a short human-readable status label (`"offline"`, `"listening"`, etc.). */
const char *scratch_sync_state_name(scratch_sync_state_t state);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_SYNC_NET_H */
