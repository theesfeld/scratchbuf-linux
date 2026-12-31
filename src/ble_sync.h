/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ble_sync.h
 * @brief Opt-in Bluetooth LE L2CAP Connection-Oriented Channel (CoC) proximity
 *        transport via Linux BlueZ (`AF_BLUETOOTH`/`BTPROTO_L2CAP` + GDBus
 *        `org.bluez.LEAdvertisingManager1` / `GattManager1`).
 *
 * All payload frames carried over the L2CAP CoC stream are end-to-end encrypted
 * using the exact same `Noise_IKpsk2` + `SSY1` framing as TCP. Gracefully
 * degrades to inactive when no Bluetooth adapter or BlueZ daemon is present.
 */

#ifndef SCRATCHBUF_BLE_SYNC_H
#define SCRATCHBUF_BLE_SYNC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Dedicated ScratchSync GATT Service UUID (shared with iOS CoreBluetooth). */
#define SCRATCH_BLE_SERVICE_UUID "73637261-7463-6862-7566-73796e630001"

/** Dedicated ScratchSync L2CAP PSM Characteristic UUID (2-byte big-endian). */
#define SCRATCH_BLE_PSM_CHAR_UUID "73637261-7463-6862-7566-73796e630002"

/** Default dynamic LE L2CAP PSM range base (0x0080..0x00FF per BT Core Spec). */
#define SCRATCH_BLE_PSM_DYNAMIC_BASE 0x0080U

/** Callback invoked when an incoming or outgoing L2CAP CoC stream connects. */
typedef void (*scratch_ble_stream_cb)(
    int l2cap_fd,
    bool is_initiator,
    void *user_data
);

/** Extended callback invoked with remote Bluetooth address metadata. */
typedef void (*scratch_ble_stream_addr_cb)(
    int stream_fd,
    bool is_initiator,
    const char *remote_addr,
    const char *remote_addr_type,
    uint16_t remote_psm,
    void *user_data
);

/** Opaque BlueZ BLE L2CAP CoC transport handle. */
typedef struct scratch_ble_sync scratch_ble_sync_t;

/**
 * Create a BlueZ BLE L2CAP transport handle. Does not open sockets or touch
 * Bluetooth hardware until `scratch_ble_sync_start()` is called.
 */
scratch_ble_sync_t *scratch_ble_sync_create(
    const char *local_peer_id,
    scratch_ble_stream_cb stream_cb,
    void *user_data
);

/**
 * Register an optional extended callback receiving remote Bluetooth address,
 * address type (`"public"`/`"random"`), and PSM alongside the stream-bridged fd.
 */
void scratch_ble_sync_set_addr_callback(
    scratch_ble_sync_t *ble,
    scratch_ble_stream_addr_cb addr_cb
);

/**
 * Dial a specific remote BLE device's L2CAP CoC PSM and return a stream-bridged
 * `AF_UNIX` `SOCK_STREAM` fd (or -1 on error/timeout).
 */
int scratch_ble_sync_dial_device(
    scratch_ble_sync_t *ble,
    const char *remote_addr,
    const char *remote_addr_type,
    uint16_t remote_psm
);

/**
 * Wrap an already-connected `SOCK_SEQPACKET` fd with a bidirectional
 * `AF_UNIX` `SOCK_STREAM` MTU-fragmenting pump thread owned by `ble`.
 * Passing 0 for `snd_mtu_override`/`rcv_mtu_override` queries `BT_SNDMTU`/`BT_RCVMTU`
 * with a 672B fallback clamped to `[256, 65535]`.
 * On success, takes ownership of `seqpacket_fd` and returns the stream fd >= 0.
 */
int scratch_ble_sync_bridge_seqpacket(
    scratch_ble_sync_t *ble,
    int seqpacket_fd,
    uint16_t snd_mtu_override,
    uint16_t rcv_mtu_override
);

/**
 * Start the `AF_BLUETOOTH`/`BTPROTO_L2CAP` LE CoC listener and publish the
 * ScratchSync GATT Service + PSM Characteristic over BlueZ D-Bus.
 * Returns true if active, false if Bluetooth/BlueZ is unavailable (non-fatal).
 */
bool scratch_ble_sync_start(scratch_ble_sync_t *ble);

/**
 * Trigger a short bounded BlueZ BLE scan for nearby peers advertising
 * `SCRATCH_BLE_SERVICE_UUID`, read their PSM characteristic, and dial their
 * L2CAP CoC stream.
 */
void scratch_ble_sync_trigger_scan(scratch_ble_sync_t *ble);

/** Stop advertising, scanning, and listening on L2CAP. */
void scratch_ble_sync_stop(scratch_ble_sync_t *ble);

/** Return true if BLE L2CAP CoC is currently active on a live adapter. */
bool scratch_ble_sync_is_active(const scratch_ble_sync_t *ble);

/** Return the bound dynamic LE L2CAP PSM (0 if inactive). */
uint16_t scratch_ble_sync_get_psm(const scratch_ble_sync_t *ble);

/** Stop and free the BLE transport handle. Safe with NULL. */
void scratch_ble_sync_destroy(scratch_ble_sync_t *ble);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_BLE_SYNC_H */
