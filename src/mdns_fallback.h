/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file mdns_fallback.h
 * @brief Built-in zero-Avahi RFC 6762 / RFC 6763 mDNS responder and browser
 *        for `_scratchbuf._tcp.local.` with hardened non-recursive DNS parsing
 *        and token-bucket reply rate limiting (`<= 4` multicast replies/sec).
 */

#ifndef SCRATCHBUF_MDNS_FALLBACK_H
#define SCRATCHBUF_MDNS_FALLBACK_H

#include "peer_store.h"
#include "scratchbuf_sync.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Hard maximum mDNS UDP packet size accepted or emitted (bytes). */
#define SCRATCH_MDNS_MAX_PACKET 4096U

/** Hard cap on cached discovered services and host A records. */
#define SCRATCH_MDNS_CACHE_MAX 64U

/** Maximum decoded DNS domain name buffer length (RFC 1035: 255 + NUL). */
#define SCRATCH_MDNS_NAME_MAX 256U

/** Maximum DNS compression pointer hops permitted during name decompression. */
#define SCRATCH_MDNS_MAX_PTR_HOPS 16U

/** Maximum IPv4 LAN addresses advertised in a single announcement packet. */
#define SCRATCH_MDNS_MAX_ADDRS 8U

/** Discovered `_scratchbuf._tcp.local.` peer service snapshot. */
typedef struct {
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char name[SCRATCH_PEER_NAME_MAX];
    char host[SCRATCH_PEER_ENDPOINT_MAX];
    char instance[SCRATCH_PEER_NAME_MAX];
    uint16_t port;
    bool ready_to_pair;
    bool removed;
} scratch_mdns_service_t;

/** Callback invoked from the mDNS fallback worker thread on peer updates. */
typedef void (*scratch_mdns_discovered_cb)(
    const scratch_mdns_service_t *svc,
    void *user_data
);

/** Opaque built-in mDNS fallback responder/browser handle. */
typedef struct scratch_mdns_fallback scratch_mdns_fallback_t;

/**
 * Create a built-in mDNS fallback handle advertising `_scratchbuf._tcp.local.`
 * with TXT records `v=1`, `id=<peer_id>`, `name=<device_name>`, and optional
 * `pair=1` while `pair_active` is true.
 */
scratch_mdns_fallback_t *scratch_mdns_fallback_create(
    const char *peer_id,
    const char *device_name,
    uint16_t listen_port,
    bool pair_active,
    scratch_mdns_discovered_cb cb,
    void *user_data
);

/**
 * Bind UDP `224.0.0.251:5353`, join active non-loopback IPv4 LAN interfaces,
 * start the responder/browser thread, and emit an initial announcement + PTR query.
 */
bool scratch_mdns_fallback_start(scratch_mdns_fallback_t *fb);

/**
 * Toggle the `pair=1` TXT record dynamically and emit an immediate multicast
 * update (with cache-flush so remote browsers drop `pair=1` immediately on exit).
 */
void scratch_mdns_fallback_set_pair_active(
    scratch_mdns_fallback_t *fb,
    bool pair_active
);

/**
 * Trigger a lightweight PTR query for `_scratchbuf._tcp.local.` (rate-limited).
 */
void scratch_mdns_fallback_trigger_browse(scratch_mdns_fallback_t *fb);

/**
 * Emit a `TTL = 0` goodbye packet, stop the background thread, and close sockets.
 */
void scratch_mdns_fallback_stop(scratch_mdns_fallback_t *fb);

/** Stop and free `fb`. Safe with NULL. */
void scratch_mdns_fallback_destroy(scratch_mdns_fallback_t *fb);

/**
 * Pure wire-level RFC 6762/6763 announcement builder (PTR + SRV + TXT + A).
 * Returns encoded packet length (`0` on error or insufficient capacity).
 */
size_t scratch_mdns_build_announcement(
    const char *instance_label,
    const char *host_label,
    const char *peer_id,
    const char *device_name,
    uint16_t port,
    bool pair_active,
    uint32_t ttl,
    const uint32_t *ipv4_addrs_be,
    size_t ipv4_count,
    uint8_t *out,
    size_t out_cap
);

/**
 * Pure wire-level RFC 6762 PTR query builder for `_scratchbuf._tcp.local.`.
 * Returns encoded packet length (`0` on error).
 */
size_t scratch_mdns_build_ptr_query(uint8_t *out, size_t out_cap);

/**
 * Pure hardened C17 RFC 6762/6763 response parser (non-recursive name
 * decompression with hop cap `<= 16`, backward-only jump guard, strict RDLENGTH
 * bounds check, and `scratchsync_is_allowed_mdns_ip()` filtering on all A records).
 * Returns `true` if packet syntax is valid, `false` on malformed/malicious packets.
 */
bool scratch_mdns_parse_response(
    const uint8_t *pkt,
    size_t pkt_len,
    scratch_mdns_service_t *out_services,
    size_t max_services,
    size_t *out_count
);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_MDNS_FALLBACK_H */
