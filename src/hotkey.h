/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file hotkey.h
 * @brief Universal Linux global hotkey manager: XDG Desktop Portal
 *        `org.freedesktop.portal.GlobalShortcuts` with `dlopen("libX11.so.6")`
 *        `XGrabKey` fallback on X11.
 */

#ifndef SCRATCHBUF_HOTKEY_H
#define SCRATCHBUF_HOTKEY_H

#include "config.h"

#include <gio/gio.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Modifier bitmasks decoded from GTK/XDG accelerator strings. */
#define SCRATCH_MOD_SHIFT 0x01U
#define SCRATCH_MOD_CTRL  0x02U
#define SCRATCH_MOD_ALT   0x04U
#define SCRATCH_MOD_SUPER 0x08U

/** Active global hotkey backend. */
typedef enum {
    SCRATCH_HOTKEY_NONE = 0,
    SCRATCH_HOTKEY_PORTAL = 1,
    SCRATCH_HOTKEY_X11 = 2
} scratch_hotkey_backend_t;

/**
 * Callback invoked on the main loop when the global toggle hotkey is triggered.
 * `activation_token` is an optional XDG activation token (or `NULL`).
 */
typedef void (*scratch_hotkey_cb)(const char *activation_token, void *user_data);

/** Opaque global hotkey manager handle. */
typedef struct scratch_hotkey scratch_hotkey_t;

/**
 * Parse a GTK-style (`<Super><Shift>s`) or XDG-style (`LOGO+SHIFT+s`)
 * accelerator string into modifier bits and key name.
 *
 * @param accel       Accelerator string.
 * @param out_mods    Receives bitwise OR of `SCRATCH_MOD_*`.
 * @param out_key     Receives key identifier (e.g. `"s"`, `"space"`).
 * @param out_key_cap Capacity of `out_key`.
 * @return true on valid accelerator with non-empty key, false otherwise.
 */
bool scratch_hotkey_parse_accelerator(
    const char *accel,
    uint32_t *out_mods,
    char *out_key,
    size_t out_key_cap
);

/**
 * Convert a GTK-style (`<Super><Shift>s`) accelerator into the XDG Portal
 * GlobalShortcuts `preferred_trigger` format (`LOGO+SHIFT+s`).
 *
 * @param accel   Input accelerator string.
 * @param out     Destination buffer.
 * @param out_cap Capacity of `out`.
 * @return true on success, false on invalid input or insufficient capacity.
 */
bool scratch_hotkey_format_portal_trigger(
    const char *accel,
    char *out,
    size_t out_cap
);

/**
 * Initialize global hotkey registration.
 * Prefers `org.freedesktop.portal.GlobalShortcuts` over session D-Bus when on
 * Wayland or when the portal is available; falls back cleanly to runtime
 * `dlopen("libX11.so.6")` `XGrabKey` on X11 sessions.
 *
 * @param conn      Optional session `GDBusConnection` (`NULL` connects automatically).
 * @param cfg       Active runtime configuration (`cfg->hotkey_accelerator`).
 * @param cb        Callback invoked when the hotkey fires.
 * @param user_data Opaque pointer passed to `cb`.
 * @return Newly allocated hotkey manager (never fails fatally; degrades to `NONE`).
 */
scratch_hotkey_t *scratch_hotkey_create(
    GDBusConnection *conn,
    const scratch_config_t *cfg,
    scratch_hotkey_cb cb,
    void *user_data
);

/**
 * Interactively trigger `org.freedesktop.portal.GlobalShortcuts.BindShortcuts`
 * (e.g., from the Settings "Configure Hotkey" button). On X11, re-applies the
 * grab for `accelerator` if provided.
 *
 * @param hk            Hotkey manager handle.
 * @param parent_window Optional XDG parent window handle string (may be `NULL` or `""`).
 * @param accelerator   Optional updated preferred accelerator (may be `NULL` to reuse current).
 * @return true if a bind/configure request was dispatched, false otherwise.
 */
bool scratch_hotkey_configure(
    scratch_hotkey_t *hk,
    const char *parent_window,
    const char *accelerator
);

/** Return the active backend (`PORTAL`, `X11`, or `NONE`). */
scratch_hotkey_backend_t scratch_hotkey_get_backend(const scratch_hotkey_t *hk);

/** Return a human-readable backend label (`"portal"`, `"x11"`, or `"none"`). */
const char *scratch_hotkey_backend_name(scratch_hotkey_backend_t backend);

/**
 * Close portal session / ungrab X11 key, detach sources, and free `hk`.
 * Safe to call with `NULL`.
 */
void scratch_hotkey_destroy(scratch_hotkey_t *hk);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_HOTKEY_H */
