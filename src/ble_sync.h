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
