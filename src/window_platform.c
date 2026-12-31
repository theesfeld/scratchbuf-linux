/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file window_platform.c
 * @brief Optional runtime `dlopen("libgtk4-layer-shell.so.0")` loader and
 *        Wayland/X11 dropdown vs. normal window placement (NASA Power of 10).
 */

#include "window_platform.h"

#include <assert.h>
#include <dlfcn.h>
#include <string.h>

/** Verified `gtk4-layer-shell` enum constants (official `gtk4-layer-shell.h`). */
#define SCRATCH_LS_LAYER_TOP 2
#define SCRATCH_LS_EDGE_LEFT 0
#define SCRATCH_LS_EDGE_RIGHT 1
#define SCRATCH_LS_EDGE_TOP 2
#define SCRATCH_LS_EDGE_BOTTOM 3
#define SCRATCH_LS_KB_ON_DEMAND 2
#define SCRATCH_MAX_MONITORS 32U

static bool load_symbol(void *handle, const char *name, void *dst, size_t dst_size) {
    assert(handle != NULL);
    assert(name != NULL);
    assert(dst != NULL);
    assert(dst_size == sizeof(void *));

    void *sym = dlsym(handle, name);
    if (sym == NULL) {
        return false;
    }
    memcpy(dst, &sym, dst_size);
    return true;
}

void scratch_window_platform_init(scratch_window_platform_t *plat) {
    if (plat == NULL) {
        return;
    }
    assert(plat != NULL);

    memset(plat, 0, sizeof(*plat));
    assert(!plat->layer_shell_loaded);

    void *handle = dlopen("libgtk4-layer-shell.so.0", RTLD_LAZY);
    if (handle == NULL) {
        handle = dlopen("libgtk4-layer-shell.so", RTLD_LAZY);
    }
    if (handle == NULL) {
        return;
    }

    const bool ok =
        load_symbol(handle, "gtk_layer_is_supported", &plat->is_supported, sizeof(plat->is_supported)) &&
        load_symbol(handle, "gtk_layer_init_for_window", &plat->init_for_window, sizeof(plat->init_for_window)) &&
        load_symbol(handle, "gtk_layer_set_layer", &plat->set_layer, sizeof(plat->set_layer)) &&
        load_symbol(handle, "gtk_layer_set_anchor", &plat->set_anchor, sizeof(plat->set_anchor)) &&
        load_symbol(handle, "gtk_layer_set_margin", &plat->set_margin, sizeof(plat->set_margin)) &&
        load_symbol(handle, "gtk_layer_set_keyboard_mode", &plat->set_keyboard_mode, sizeof(plat->set_keyboard_mode)) &&
        load_symbol(handle, "gtk_layer_set_namespace", &plat->set_namespace, sizeof(plat->set_namespace));

    if (!ok) {
        (void)dlclose(handle);
        memset(plat, 0, sizeof(*plat));
        return;
    }

    plat->dl_handle = handle;
    plat->layer_shell_loaded = true;
}

void scratch_window_platform_cleanup(scratch_window_platform_t *plat) {
    if (plat == NULL) {
        return;
    }
    assert(plat != NULL);

    /*
     * Intentionally do NOT dlclose(libgtk4-layer-shell.so.0): GTK4/Wayland
     * retains GType and surface hooks inside the loaded module for the
     * lifetime of the process, and unloading it causes SIGSEGV on shutdown.
     */
    memset(plat, 0, sizeof(*plat));
    assert(plat->dl_handle == NULL);
}

bool scratch_window_platform_layer_shell_supported(const scratch_window_platform_t *plat) {
    _Static_assert(SCRATCH_LAYER_SHELL_MARGIN_PX == 8, "layer-shell margin must be 8px");
    if (plat == NULL || !plat->layer_shell_loaded || plat->is_supported == NULL) {
        return false;
    }
    assert(plat->layer_shell_loaded);
    assert(plat->is_supported != NULL);
    return plat->is_supported() != FALSE;
}

static void apply_layer_shell_anchors(
    const scratch_window_platform_t *plat,
    GtkWindow *window,
    bool anchor_bottom
) {
    assert(plat != NULL);
    assert(window != NULL);

    plat->set_anchor(window, SCRATCH_LS_EDGE_LEFT, FALSE);
    plat->set_anchor(window, SCRATCH_LS_EDGE_RIGHT, TRUE);
    plat->set_anchor(window, SCRATCH_LS_EDGE_TOP, anchor_bottom ? FALSE : TRUE);
    plat->set_anchor(window, SCRATCH_LS_EDGE_BOTTOM, anchor_bottom ? TRUE : FALSE);

    plat->set_margin(window, SCRATCH_LS_EDGE_RIGHT, SCRATCH_LAYER_SHELL_MARGIN_PX);
    plat->set_margin(window, SCRATCH_LS_EDGE_TOP, anchor_bottom ? 0 : SCRATCH_LAYER_SHELL_MARGIN_PX);
    plat->set_margin(window, SCRATCH_LS_EDGE_BOTTOM, anchor_bottom ? SCRATCH_LAYER_SHELL_MARGIN_PX : 0);
}

scratch_window_placement_t scratch_window_platform_configure(
    scratch_window_platform_t *plat,
    GtkWindow *window,
    const scratch_config_t *cfg
) {
    if (plat == NULL || window == NULL || cfg == NULL) {
        return SCRATCH_PLACEMENT_NORMAL;
    }
    assert(plat != NULL);
    assert(window != NULL);
    assert(cfg != NULL);

    gtk_window_set_default_size(window, cfg->window_width, cfg->window_height);

    if (cfg->window_mode == SCRATCH_WINDOW_NORMAL) {
        gtk_window_set_decorated(window, TRUE);
        gtk_widget_remove_css_class(GTK_WIDGET(window), "scratch-floating-dropdown");
        plat->placement_mode = SCRATCH_PLACEMENT_NORMAL;
        return plat->placement_mode;
    }

    gtk_window_set_decorated(window, FALSE);
    gtk_window_set_resizable(window, TRUE);
    gtk_widget_add_css_class(GTK_WIDGET(window), "scratch-floating-dropdown");

    if (scratch_window_platform_layer_shell_supported(plat)) {
        if (!plat->layer_shell_initialized) {
            if (gtk_widget_get_realized(GTK_WIDGET(window)) != FALSE) {
                plat->placement_mode = SCRATCH_PLACEMENT_FLOATING_FALLBACK;
                return plat->placement_mode;
            }
            plat->init_for_window(window);
            plat->set_namespace(window, "scratchbuf");
            plat->layer_shell_initialized = true;
        }
        plat->set_layer(window, SCRATCH_LS_LAYER_TOP);
        plat->set_keyboard_mode(window, SCRATCH_LS_KB_ON_DEMAND);
        apply_layer_shell_anchors(plat, window, cfg->window_dropdown_edge == SCRATCH_EDGE_BOTTOM);
        plat->placement_mode = SCRATCH_PLACEMENT_LAYER_SHELL;
        return plat->placement_mode;
    }

    plat->placement_mode = SCRATCH_PLACEMENT_FLOATING_FALLBACK;
    return plat->placement_mode;
}

void scratch_window_platform_apply_tray_coords(
    scratch_window_platform_t *plat,
    GtkWindow *window,
    int32_t tray_x,
    int32_t tray_y,
    const scratch_config_t *cfg
) {
    if (plat == NULL || window == NULL || cfg == NULL) {
        return;
    }
    assert(plat != NULL);
    assert(window != NULL);

    if (plat->placement_mode != SCRATCH_PLACEMENT_LAYER_SHELL ||
        !plat->layer_shell_initialized ||
        cfg->window_dropdown_edge != SCRATCH_EDGE_AUTO) {
        return;
    }

    GdkDisplay *display = gtk_widget_get_display(GTK_WIDGET(window));
    if (display == NULL) {
        return;
    }
    GListModel *monitors = gdk_display_get_monitors(display);
    if (monitors == NULL) {
        return;
    }
    const guint total = g_list_model_get_n_items(monitors);
    if (total == 0U) {
        return;
    }

    GdkRectangle chosen = {0};
    bool found_mon = false;
    const guint limit = (total < SCRATCH_MAX_MONITORS) ? total : SCRATCH_MAX_MONITORS;
    for (guint i = 0U; i < limit; ++i) {
        GdkMonitor *mon = (GdkMonitor *)g_list_model_get_item(monitors, i);
        if (mon == NULL) {
            continue;
        }
        GdkRectangle geom = {0};
        gdk_monitor_get_geometry(mon, &geom);
        g_object_unref(mon);
        if (!found_mon) {
            chosen = geom;
            found_mon = true;
        }
        if (tray_x >= geom.x && tray_x < (geom.x + geom.width) &&
            tray_y >= geom.y && tray_y < (geom.y + geom.height)) {
            chosen = geom;
            break;
        }
    }
    if (!found_mon || chosen.height <= 0) {
        return;
    }

    const bool prefer_bottom = (tray_y - chosen.y) > (chosen.height / 2);
    apply_layer_shell_anchors(plat, window, prefer_bottom);
}

const char *scratch_window_placement_name(scratch_window_placement_t mode) {
    _Static_assert(SCRATCH_PLACEMENT_NORMAL == 0, "normal placement enum value");
    _Static_assert(SCRATCH_PLACEMENT_FLOATING_FALLBACK == 2, "fallback placement enum value");
    assert(mode >= SCRATCH_PLACEMENT_NORMAL);
    assert(mode <= SCRATCH_PLACEMENT_FLOATING_FALLBACK);

    switch (mode) {
        case SCRATCH_PLACEMENT_LAYER_SHELL:
            return "layer-shell";
        case SCRATCH_PLACEMENT_FLOATING_FALLBACK:
            return "floating-fallback";
        case SCRATCH_PLACEMENT_NORMAL:
        default:
            return "normal";
    }
}
