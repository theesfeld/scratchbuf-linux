/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file window_platform.h
 * @brief Optional runtime `dlopen("libgtk4-layer-shell.so.0")` loader for
 *        wlroots Wayland dropdown anchoring and floating/normal fallback.
 */

#ifndef SCRATCHBUF_WINDOW_PLATFORM_H
#define SCRATCHBUF_WINDOW_PLATFORM_H

#include "config.h"

#include <gtk/gtk.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Dropdown margin in pixels when anchored via `gtk4-layer-shell`. */
#define SCRATCH_LAYER_SHELL_MARGIN_PX 8

/** Resolved window presentation placement mode. */
typedef enum {
    SCRATCH_PLACEMENT_NORMAL = 0,
    SCRATCH_PLACEMENT_LAYER_SHELL = 1,
    SCRATCH_PLACEMENT_FLOATING_FALLBACK = 2
} scratch_window_placement_t;

/** Function-pointer table resolved dynamically from `libgtk4-layer-shell.so.0`. */
typedef struct {
    void *dl_handle;
    gboolean (*is_supported)(void);
    void (*init_for_window)(GtkWindow *window);
    void (*set_layer)(GtkWindow *window, int layer);
    void (*set_anchor)(GtkWindow *window, int edge, gboolean anchor_to_edge);
    void (*set_margin)(GtkWindow *window, int edge, int margin_size);
    void (*set_keyboard_mode)(GtkWindow *window, int mode);
    void (*set_namespace)(GtkWindow *window, const char *name_space);
    bool layer_shell_loaded;
    bool layer_shell_initialized;
    scratch_window_placement_t placement_mode;
} scratch_window_platform_t;

/**
 * Probe and dynamically load `libgtk4-layer-shell.so.0` via `dlopen(RTLD_LAZY)`.
 * Never fails fatally if the library is absent; gracefully marks unavailable.
 *
 * @param plat Platform state struct to initialize.
 */
void scratch_window_platform_init(scratch_window_platform_t *plat);

/**
 * Release the dynamically loaded library handle and zero `plat`.
 * Safe to call multiple times.
 */
void scratch_window_platform_cleanup(scratch_window_platform_t *plat);

/**
 * Return true if `libgtk4-layer-shell.so.0` is loaded AND `gtk_layer_is_supported()`
 * reports Wayland layer-shell protocol support on the active display.
 */
bool scratch_window_platform_layer_shell_supported(const scratch_window_platform_t *plat);

/**
 * Configure `window` according to `cfg->window_mode` and `cfg->window_dropdown_edge`.
 * Must be called BEFORE the window is realized when using `gtk4-layer-shell`.
 *
 * - Normal mode: decorated `GtkWindow` at `cfg->window_width x cfg->window_height`.
 * - Dropdown mode + wlroots layer-shell: `LAYER_TOP`, edge anchor (`TOP`/`BOTTOM` +
 *   `RIGHT`), 8px margin, `KEYBOARD_MODE_ON_DEMAND`, namespace `"scratchbuf"`.
 * - Dropdown mode fallback (GNOME/KDE Wayland or X11): sleek undecorated floating
 *   window (`480x560` default) with CSS class `"scratch-floating-dropdown"`.
 *
 * @param plat   Initialized platform state.
 * @param window Target GTK4 window.
 * @param cfg    Validated runtime configuration.
 * @return Effective `scratch_window_placement_t` mode.
 */
scratch_window_placement_t scratch_window_platform_configure(
    scratch_window_platform_t *plat,
    GtkWindow *window,
    const scratch_config_t *cfg
);

/**
 * Apply optional tray click coordinates `(tray_x, tray_y)` to adjust auto edge
 * anchoring (top vs bottom) when dropdown mode is active.
 */
void scratch_window_platform_apply_tray_coords(
    scratch_window_platform_t *plat,
    GtkWindow *window,
    int32_t tray_x,
    int32_t tray_y,
    const scratch_config_t *cfg
);

/** Return canonical lowercase string name for a placement mode. */
const char *scratch_window_placement_name(scratch_window_placement_t mode);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_WINDOW_PLATFORM_H */
