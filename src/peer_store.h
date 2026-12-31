/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file peer_store.h
 * @brief Persistent local X25519 identity (`0600`), paired-peer registry,
 *        version vector, bounded Base Store (`<= 32` ancestor blobs), and
 *        automatic local/Tailscale/WireGuard/IPv6 endpoint discovery.
 */

#ifndef SCRATCHBUF_PEER_STORE_H
#define SCRATCHBUF_PEER_STORE_H

#include "scratchbuf_sync.h"
#include "xdg.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum saved host:port endpoints per paired peer. */
#define SCRATCH_PEER_MAX_ENDPOINTS 4U

/** Maximum length of a single endpoint string (`host:port` or `[ipv6]:port`). */
#define SCRATCH_PEER_ENDPOINT_MAX 128U

/** Maximum length of a peer display name. */
#define SCRATCH_PEER_NAME_MAX 128U

/** Maximum length of an optional BLE hint string. */
#define SCRATCH_PEER_BLE_HINT_MAX 64U

/** Maximum retained immutable merge ancestor blobs in `<data_home>/base_store/`. */
#define SCRATCH_BASE_STORE_MAX 32U

/** Maximum serialized version-vector JSON length. */
#define SCRATCH_VV_JSON_MAX 4096U

/** Status codes returned by peer store routines. */
typedef enum {
    SCRATCH_PEER_OK = 0,
    SCRATCH_PEER_ERR_INVALID = -1,
    SCRATCH_PEER_ERR_IO = -2,
    SCRATCH_PEER_ERR_PERM = -3,
    SCRATCH_PEER_ERR_FORMAT = -4,
    SCRATCH_PEER_ERR_FULL = -5,
    SCRATCH_PEER_ERR_NOT_FOUND = -6,
    SCRATCH_PEER_ERR_CRYPTO = -7
} scratch_peer_status_t;

/** Local device X25519 identity (private key zeroized on cleanup). */
typedef struct {
    uint8_t priv_key[SCRATCHSYNC_KEY_LEN];
    uint8_t pub_key[SCRATCHSYNC_KEY_LEN];
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    bool loaded;
} scratch_identity_t;

/** Single paired remote peer record (`session_psk` zeroized on cleanup). */
typedef struct {
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char name[SCRATCH_PEER_NAME_MAX];
    uint8_t pub_key[SCRATCHSYNC_KEY_LEN];
    uint8_t session_psk[SCRATCHSYNC_KEY_LEN];
    char endpoints[SCRATCH_PEER_MAX_ENDPOINTS][SCRATCH_PEER_ENDPOINT_MAX];
    size_t endpoint_count;
    char ble_hint[SCRATCH_PEER_BLE_HINT_MAX];
    uint64_t last_seen_unix;
    uint64_t created_unix;
} scratch_peer_record_t;

/** Complete in-memory peer store state backed by XDG data directory. */
typedef struct {
    scratch_xdg_paths_t paths;
    scratch_identity_t identity;
    scratch_peer_record_t peers[SCRATCHSYNC_MAX_PEERS];
    size_t peer_count;
    char local_vv_json[SCRATCH_VV_JSON_MAX];
    char local_hlc[SCRATCHSYNC_HLC_BUF_LEN];
    char last_known_disk_sha[65];
    uint64_t last_known_vv_counter;
    char base_store_dir[SCRATCH_PATH_MAX];
    char vv_file[SCRATCH_PATH_MAX];
    char state_file[SCRATCH_PATH_MAX];
} scratch_peer_store_t;

/**
 * Load or generate the local device X25519 identity (`0600` fail-closed),
 * load paired peers (`0600` fail-closed), and load the local version vector.
 */
scratch_peer_status_t scratch_peer_store_load(
    const scratch_xdg_paths_t *paths,
    scratch_peer_store_t *store
);

/**
 * Atomically persist `peers.json` (`0600`) and `sync_vv.json` (`0600`).
 */
scratch_peer_status_t scratch_peer_store_save(const scratch_peer_store_t *store);

/**
 * Insert or update a paired peer record in memory and persist to disk.
 */
scratch_peer_status_t scratch_peer_store_upsert_peer(
    scratch_peer_store_t *store,
    const scratch_peer_record_t *record
);

/**
 * Remove a paired peer by `peer_id`, securely scrubbing its `session_psk`,
 * and persist to disk.
 */
scratch_peer_status_t scratch_peer_store_remove_peer(
    scratch_peer_store_t *store,
    const char *peer_id
);

/** Find a peer record by 32-hex `peer_id` (returns NULL if not found). */
scratch_peer_record_t *scratch_peer_store_find_by_id(
    scratch_peer_store_t *store,
    const char *peer_id
);

/** Find a peer record by 32-byte X25519 public key (constant-time compare). */
scratch_peer_record_t *scratch_peer_store_find_by_pub(
    scratch_peer_store_t *store,
    const uint8_t pub_key[SCRATCHSYNC_KEY_LEN]
);

/**
 * Add or replace a manual/discovered remote endpoint (`host:port` or `[ipv6]:port`)
 * on an existing peer and persist to disk.
 */
scratch_peer_status_t scratch_peer_store_add_endpoint(
    scratch_peer_store_t *store,
    const char *peer_id,
    const char *endpoint
);

/**
 * Increment this device's monotonic counter inside `store->local_vv_json`
 * and persist `sync_vv.json`.
 */
scratch_peer_status_t scratch_peer_store_bump_local_vv(scratch_peer_store_t *store);

/**
 * Increment this device's monotonic counter inside `store->local_vv_json`
 * in memory without performing disk I/O (caller persists later via
 * `scratch_peer_store_save_vv()`).
 */
scratch_peer_status_t scratch_peer_store_bump_local_vv_mem(scratch_peer_store_t *store);

/**
 * Atomically persist `store->local_vv_json` to `sync_vv.json` (`0600`)
 * and SMR-2 HLC/disk state to `sync_state.json` (`0600`).
 */
scratch_peer_status_t scratch_peer_store_save_vv(const scratch_peer_store_t *store);

/**
 * Advance `store->local_hlc` monotonically in memory using `scratchsync_hlc_tick()`.
 */
scratch_peer_status_t scratch_peer_store_tick_hlc_mem(scratch_peer_store_t *store);

/**
 * Absorb a remote peer's canonical 54-char HLC into `store->local_hlc`
 * (`local_hlc = max(local_hlc, remote_hlc)`). Ignores empty/invalid legacy values.
 */
scratch_peer_status_t scratch_peer_store_absorb_hlc_mem(
    scratch_peer_store_t *store,
    const char *remote_hlc
);

/**
 * Atomically persist `store->local_hlc`, `store->last_known_disk_sha`, and
 * `store->last_known_vv_counter` to `sync_state.json` (`0600`).
 */
scratch_peer_status_t scratch_peer_store_save_state(const scratch_peer_store_t *store);

/**
 * Return the local device's current counter inside `store->local_vv_json` (`0` if absent).
 */
uint64_t scratch_peer_store_local_vv_counter(const scratch_peer_store_t *store);

/**
 * Load the pinned 64-hex SHA-256 base hash for `peer_id` from `base_store/peer_<id>.ref`
 * (and verify `<sha>.txt` exists). Writes `""` if none exists.
 */
scratch_peer_status_t scratch_peer_store_load_peer_base_sha(
    const scratch_peer_store_t *store,
    const char *peer_id,
    char out_sha[65]
);

/**
 * Reload `peers.json` (and merge `sync_vv.json` if updated on disk) into an
 * already-loaded `store` without disturbing `store->identity`.
 */
scratch_peer_status_t scratch_peer_store_reload_peers(scratch_peer_store_t *store);

/**
 * Replace `store->local_vv_json` with a validated merged version vector JSON
 * and persist `sync_vv.json`.
 */
scratch_peer_status_t scratch_peer_store_set_vv(
    scratch_peer_store_t *store,
    const char *vv_json,
    size_t vv_len
);

/**
 * Save an immutable ancestor buffer blob into `<data_home>/base_store/<sha256>.txt`
 * (`0600`), pruning oldest blobs beyond `SCRATCH_BASE_STORE_MAX` (32), and
 * record the latest common ancestor hash for `peer_id` (optional).
 */
scratch_peer_status_t scratch_peer_store_save_base(
    const scratch_peer_store_t *store,
    const char *peer_id,
    const char *text,
    size_t len
);

/**
 * Load the last common ancestor buffer for `peer_id` from `<data_home>/base_store/`.
 * If no base exists yet, sets `*out_text = NULL`, `*out_len = 0`, and returns OK.
 */
scratch_peer_status_t scratch_peer_store_load_base(
    const scratch_peer_store_t *store,
    const char *peer_id,
    char **out_text,
    size_t *out_len
);

/**
 * Auto-detect reachable local & direct remote endpoints (LAN IPv4, Tailscale
 * `100.64.0.0/10`, WireGuard/RFC1918, and global IPv6) via `getifaddrs()` and
 * format a comma-separated `host:port` list suitable for pairing QR URIs.
 */
size_t scratch_peer_store_detect_local_endpoints(
    uint16_t port,
    char *out_csv,
    size_t out_cap
);

/** Securely zeroize all secret keys (`priv_key`, `session_psk`) in `store`. */
void scratch_peer_store_zeroize(scratch_peer_store_t *store);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_PEER_STORE_H */
