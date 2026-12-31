/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ui_settings.h
 * @brief Modern libadwaita 1.10 3-page `AdwPreferencesDialog` (Appearance,
 *        Behavior, zero-friction Peer Sync with Nearby 6-digit PIN, Safety Words,
 *        and collapsed Remote/QR/Advanced expanders), Archives Snapshot `AdwDialog`,
 *        and `AdwAboutDialog`.
 */

#ifndef SCRATCHBUF_UI_SETTINGS_H
#define SCRATCHBUF_UI_SETTINGS_H

#include "config.h"
#include "hotkey.h"
#include "sync_net.h"
#include "xdg.h"

#include <adwaita.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle to an open Settings preferences dialog for live sync updates. */
typedef struct scratch_settings_view scratch_settings_view_t;

/** Callbacks connecting Settings & Archives dialogs back to the main application. */
typedef struct {
    void (*on_config_changed)(const scratch_config_t *new_cfg, void *user_data);
    void (*on_hotkey_configure)(const char *accelerator, void *user_data);
    void (*on_restore_buffer)(const char *text, size_t len, void *user_data);
    void (*on_toast)(const char *message, void *user_data);
    void (*on_settings_closed)(void *user_data);
    void *user_data;
} scratch_settings_callbacks_t;

/**
 * Atomically persist `cfg` in Strict INI format to `explicit_config_path` (if
 * non-NULL and non-empty) or `$XDG_CONFIG_HOME/scratchbuf/config.ini` (`0600`).
 *
 * @return true on success, false on I/O or formatting failure.
 */
bool scratch_ui_save_config_atomic(
    const scratch_xdg_paths_t *paths,
    const char *explicit_config_path,
    const scratch_config_t *cfg
);

/**
 * Present the 3-page `AdwPreferencesDialog` (Appearance, Behavior, Peer Sync).
 * Returns a handle valid until `cbs->on_settings_closed` fires.
 *
 * @param parent               Parent window.
 * @param paths                Resolved XDG paths.
 * @param explicit_config_path Optional `--config` path for saving changes.
 * @param cfg                  Current runtime configuration.
 * @param hotkey               Active hotkey manager (may be NULL).
 * @param sync_net             Active Peer Sync engine (may be NULL).
 * @param initial_page         Optional initial page name (`"appearance"`, `"behavior"`, `"sync"`).
 * @param cbs                  Application callbacks.
 * @return Handle to the open settings view, or `NULL` on failure.
 */
scratch_settings_view_t *scratch_ui_present_settings(
    GtkWindow *parent,
    const scratch_xdg_paths_t *paths,
    const char *explicit_config_path,
    const scratch_config_t *cfg,
    scratch_hotkey_t *hotkey,
    scratch_sync_net_t *sync_net,
    const char *initial_page,
    const scratch_settings_callbacks_t *cbs
);

/** Refresh Peer Sync status, QR/SAS pairing card, and Paired Devices rows live. */
void scratch_ui_settings_refresh_sync(scratch_settings_view_t *view);

/** Switch an already-open Settings dialog to the named preferences page (`"appearance"`, `"behavior"`, `"sync"`). */
void scratch_ui_settings_select_page(scratch_settings_view_t *view, const char *page_name);

/**
 * Force-close an open Settings dialog during application shutdown, cancelling
 * periodic timers and detaching app callbacks immediately. Safe with `NULL`.
 */
void scratch_ui_settings_force_close(scratch_settings_view_t *view);

/**
 * Present the Archives Snapshot browser `AdwDialog` with live preview and
 * backup-first Restore action.
 */
void scratch_ui_present_archives(
    GtkWindow *parent,
    const scratch_xdg_paths_t *paths,
    const char *current_text,
    size_t current_len,
    const scratch_settings_callbacks_t *cbs
);

/** Present the libadwaita `AdwAboutDialog` for `*scratch*`. */
void scratch_ui_present_about(GtkWindow *parent);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_UI_SETTINGS_H */
