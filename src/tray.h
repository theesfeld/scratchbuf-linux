/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file tray.h
 * @brief Native GDBus `org.kde.StatusNotifierItem` and `com.canonical.dbusmenu`
 *        system tray icon without `libappindicator`.
 */

#ifndef SCRATCHBUF_TRAY_H
#define SCRATCHBUF_TRAY_H

#include "config.h"

#include <gio/gio.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Generated fallback tray emblem width and height in pixels (22x22 ARGB32). */
#define SCRATCH_TRAY_ICON_DIM 22U

/** Byte length of the 22x22 ARGB32 network-byte-order emblem buffer. */
#define SCRATCH_TRAY_ICON_BYTES ((size_t)SCRATCH_TRAY_ICON_DIM * (size_t)SCRATCH_TRAY_ICON_DIM * (size_t)4U)

/** Context menu actions exported over `com.canonical.dbusmenu`. */
typedef enum {
    SCRATCH_TRAY_ACT_TOGGLE = 1,
    SCRATCH_TRAY_ACT_MODE_DROPDOWN = 3,
    SCRATCH_TRAY_ACT_MODE_NORMAL = 4,
    SCRATCH_TRAY_ACT_COPY_ALL = 6,
    SCRATCH_TRAY_ACT_PASTE_APPEND = 7,
    SCRATCH_TRAY_ACT_SYNC_NOW = 9,
    SCRATCH_TRAY_ACT_PAIR_DEVICE = 10,
    SCRATCH_TRAY_ACT_SETTINGS = 12,
    SCRATCH_TRAY_ACT_QUIT = 13
} scratch_tray_action_t;

/** Callback invoked when the user clicks the tray icon (`Activate(x, y)`). */
typedef void (*scratch_tray_activate_fn)(int32_t x, int32_t y, void *user_data);

/** Callback invoked when the user selects a DBusMenu context action. */
typedef void (*scratch_tray_menu_fn)(scratch_tray_action_t action, void *user_data);

/** Opaque StatusNotifierItem + DBusMenu tray handle. */
typedef struct scratch_tray scratch_tray_t;

/**
 * Render the crisp 22x22 ARGB32 (big-endian network byte order) `;;` emblem
 * used for SNI `IconPixmap` so the tray icon renders sharply even before an
 * icon theme cache refresh.
 *
 * @param out     Destination buffer (`>= SCRATCH_TRAY_ICON_BYTES` bytes).
 * @param out_cap Capacity of `out`.
 * @return true on success, false if `out == NULL` or `out_cap < SCRATCH_TRAY_ICON_BYTES`.
 */
bool scratch_tray_generate_emblem_argb32(uint8_t *out, size_t out_cap);

/**
 * Export `/StatusNotifierItem` (`org.kde.StatusNotifierItem`) and `/MenuBar`
 * (`com.canonical.dbusmenu`) on the session D-Bus, register with
 * `org.kde.StatusNotifierWatcher`, and watch the watcher name owner for
 * seamless re-registration across shell/panel restarts.
 *
 * @param conn        Optional existing session `GDBusConnection` (`NULL` opens session bus).
 * @param mode        Initial window presentation mode (for radio toggle state).
 * @param activate_cb Primary click callback (`Activate(x, y)`).
 * @param menu_cb     Context menu click callback.
 * @param user_data   Opaque pointer passed to callbacks.
 * @return Newly allocated tray handle, or `NULL` if session D-Bus is unavailable.
 */
scratch_tray_t *scratch_tray_create(
    GDBusConnection *conn,
    scratch_window_mode_t mode,
    scratch_tray_activate_fn activate_cb,
    scratch_tray_menu_fn menu_cb,
    void *user_data
);

/**
 * Update the checked radio state (`Mode: Dropdown` vs `Mode: Normal Window`)
 * and emit `com.canonical.dbusmenu.LayoutUpdated`.
 */
void scratch_tray_set_window_mode(scratch_tray_t *tray, scratch_window_mode_t mode);

/**
 * Unregister D-Bus objects, stop watching the SNI watcher, and free `tray`.
 * Safe to call with `NULL`.
 */
void scratch_tray_destroy(scratch_tray_t *tray);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_TRAY_H */
