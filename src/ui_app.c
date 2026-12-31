/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ui_app.c
 * @brief Native GTK4 + libadwaita 1.10 `*scratch*` application lifecycle,
 *        minimalist single-line chrome, tray, global hotkey, `$XDG_RUNTIME_DIR`
 *        IPC server, and zero-server Peer Sync integration (NASA Power of 10).
 */

#include "ui_app.h"

#include "emacs_bridge.h"
#include "hotkey.h"
#include "ipc.h"
#include "storage.h"
#include "sync_net.h"
#include "themes.h"
#include "tray.h"
#include "ui_editor.h"
#include "ui_settings.h"
#include "window_platform.h"

#include <adwaita.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <glib-unix.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <time.h>
#include <unistd.h>

#define SCRATCH_SAVE_DEBOUNCE_MS 250U
#define SCRATCH_EXTRA_CSS_MAX 3072U
#define SCRATCH_LOCK_IPC_RETRIES 10U

typedef struct {
    AdwApplication *adw_app;
    GtkWidget *window;
    GtkWidget *toast_overlay;
    GtkWidget *banner;
    GtkWidget *menu_btn;
    GtkWidget *sync_pill_btn;
    GtkCssProvider *css_provider;
    GtkSettings *gtk_settings;
    AdwStyleManager *style_manager;
    gulong anim_notify_id;
    gulong dark_notify_id;
    gulong hc_notify_id;
    GSimpleAction *format_action;
    GCancellable *clipboard_cancellable;

    scratch_xdg_paths_t paths;
    scratch_config_t cfg;
    scratch_ui_launch_opts_t opts;
    char explicit_config_path[SCRATCH_PATH_MAX];
    scratch_palette_t palette;

    scratch_editor_t *editor;
    scratch_settings_view_t *settings_view;
    scratch_window_platform_t platform;
    scratch_tray_t *tray;
    scratch_hotkey_t *hotkey;
    scratch_ipc_server_t *ipc;
    scratch_sync_net_t *sync_net;
    scratch_emacs_injector_t *emacs_injector;

    int daemon_lock_fd;
    guint save_timer_id;
    guint sigint_id;
    guint sigterm_id;
    bool dirty;
    bool app_held;
    bool conflict_reviewed;
    bool last_pairing_succeeded;
    char last_announced_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
} scratch_app_t;

/* =========================== Forward Declarations =========================== */

static void show_toast(scratch_app_t *app, const char *msg);
static void apply_theme_live(scratch_app_t *app);
static void refresh_sync_pill(scratch_app_t *app);
static void open_settings(scratch_app_t *app, const char *initial_page);
static void open_archives(scratch_app_t *app);
static void flush_pending_save(scratch_app_t *app, bool notify_sync);
static void show_window(scratch_app_t *app);
static void hide_window(scratch_app_t *app);
static void toggle_window(scratch_app_t *app);
static void copy_all_to_clipboard(scratch_app_t *app);
static void paste_and_append_clipboard(scratch_app_t *app);
static void schedule_emacs_inject_if_enabled(scratch_app_t *app);
static void run_manual_emacs_inject(scratch_app_t *app);

/* =========================== Toast & Theme =========================== */

static void show_toast(scratch_app_t *app, const char *msg) {
    if (app == NULL || msg == NULL || app->toast_overlay == NULL) {
        return;
    }
    assert(app != NULL);
    assert(msg != NULL);

    AdwToast *toast = adw_toast_new(msg);
    adw_toast_set_use_markup(toast, FALSE);
    adw_toast_set_timeout(toast, 2U);
    adw_toast_overlay_add_toast(ADW_TOAST_OVERLAY(app->toast_overlay), toast);
}

static void show_action_toast(
    scratch_app_t *app,
    const char *msg,
    const char *btn_label,
    const char *action_name,
    guint timeout_secs
) {
    if (app == NULL || msg == NULL || app->toast_overlay == NULL) {
        return;
    }
    assert(app != NULL);
    assert(msg != NULL);

    AdwToast *toast = adw_toast_new(msg);
    adw_toast_set_use_markup(toast, FALSE);
    adw_toast_set_timeout(toast, timeout_secs);
    if (btn_label != NULL && action_name != NULL) {
        adw_toast_set_button_label(toast, btn_label);
        adw_toast_set_action_name(toast, action_name);
    }
    adw_toast_overlay_add_toast(ADW_TOAST_OVERLAY(app->toast_overlay), toast);
}

static void apply_adw_color_scheme(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->adw_app != NULL);

    AdwStyleManager *sm = adw_application_get_style_manager(app->adw_app);
    if (sm == NULL) {
        return;
    }
    if (app->cfg.theme_preset == SCRATCH_THEME_AUTO) {
        adw_style_manager_set_color_scheme(sm, ADW_COLOR_SCHEME_DEFAULT);
    } else if (app->cfg.theme_preset == SCRATCH_THEME_DAYLIGHT) {
        adw_style_manager_set_color_scheme(sm, ADW_COLOR_SCHEME_FORCE_LIGHT);
    } else {
        adw_style_manager_set_color_scheme(sm, ADW_COLOR_SCHEME_FORCE_DARK);
    }
}

static bool compute_effective_animate(const scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    gboolean gtk_anim_enabled = TRUE;
    GdkDisplay *disp = gtk_widget_get_display(app->window);
    if (disp != NULL) {
        GtkSettings *gs = gtk_settings_get_for_display(disp);
        if (gs != NULL) {
            g_object_get(gs, "gtk-enable-animations", &gtk_anim_enabled, NULL);
        }
    }
    return app->cfg.theme_animate && !app->opts.no_anim && (gtk_anim_enabled != FALSE);
}

static void apply_theme_live(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    apply_adw_color_scheme(app);
    AdwStyleManager *sm = adw_application_get_style_manager(app->adw_app);
    const bool is_dark = (sm != NULL && adw_style_manager_get_dark(sm) != FALSE);
    const bool is_hc = (sm != NULL && adw_style_manager_get_high_contrast(sm) != FALSE);
    const bool effective_animate = compute_effective_animate(app);

    scratch_theme_resolve(
        app->cfg.theme_preset,
        app->cfg.theme_oled_black,
        is_dark,
        is_hc,
        &app->palette
    );

    char css[SCRATCH_THEME_CSS_MAX + SCRATCH_EXTRA_CSS_MAX];
    const int n = scratch_theme_build_css(
        &app->palette,
        app->cfg.theme_font_family,
        app->cfg.theme_font_size,
        effective_animate,
        css,
        SCRATCH_THEME_CSS_MAX
    );
    if (n > 0) {
        (void)snprintf(
            css + (size_t)n,
            sizeof(css) - (size_t)n,
            "\n.scratch-headerbar { min-height: 40px; padding: 0 6px; }\n"
            ".scratch-floating-dropdown { border-radius: 12px; border: 1px solid @scratch_border_subtle; }\n"
            ".scratch-sync-pill { font-size: 11px; min-height: 24px; padding: 0 10px; "
            "border-radius: 999px; color: @scratch_fg_secondary; background-color: @scratch_bg_code_pill; }\n"
            ".scratch-sync-pill-review { color: @scratch_accent; background-color: @scratch_bg_code_pill; }\n"
            ".scratch-pin-pill { font-family: \"Intel One Mono\", monospace; font-size: 32px; font-weight: 700; "
            "font-feature-settings: \"tnum\" 1; letter-spacing: 0.12em; padding: 14px 28px; border-radius: 14px; "
            "color: @scratch_fg_primary; background-color: @scratch_bg_code_pill; "
            "border: 1px solid @scratch_border_subtle; }\n"
            ".scratch-pin-entry { font-family: \"Intel One Mono\", monospace; font-size: 24px; font-weight: 600; "
            "font-feature-settings: \"tnum\" 1; letter-spacing: 0.14em; }\n"
            ".scratch-pin-success { color: @scratch_checkbox_done; font-weight: 600; }\n"
            ".scratch-empty-hint { color: @scratch_fg_syntax_dim; font-family: \"%s\", monospace; }\n"
            ".scratch-empty-sub { color: @scratch_fg_syntax_dim; font-size: 11px; }\n"
            ".scratch-find-bar { background-color: @scratch_bg_elevated; border-bottom: 1px solid @scratch_border_subtle; }\n",
            app->cfg.theme_font_family
        );
        gtk_css_provider_load_from_string(app->css_provider, css);
    }
    if (app->editor != NULL) {
        scratch_editor_apply_theme(app->editor, &app->palette);
        scratch_editor_set_animate(app->editor, effective_animate);
    }
}

static void on_style_manager_changed(GObject *obj, GParamSpec *pspec, gpointer user_data) {
    (void)obj;
    (void)pspec;
    apply_theme_live((scratch_app_t *)user_data);
}

/* =========================== Persistence & Window Visibility =========================== */

static void schedule_emacs_inject_if_enabled(scratch_app_t *app) {
    if (app == NULL || !app->cfg.emacs_inject_scratch || app->emacs_injector == NULL) {
        return;
    }
    assert(app != NULL);
    assert(app->emacs_injector != NULL);

    char buf_path[SCRATCH_PATH_MAX];
    const char *ext = scratch_format_mode_extension(app->cfg.editor_format_mode);
    if (scratch_xdg_buffer_path(&app->paths, ext, buf_path, sizeof(buf_path)) == SCRATCH_XDG_OK) {
        scratch_emacs_injector_schedule(app->emacs_injector, buf_path, app->cfg.emacs_socket_name);
    }
}

static void run_manual_emacs_inject(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->editor != NULL);

    flush_pending_save(app, true);
    char buf_path[SCRATCH_PATH_MAX];
    const char *ext = scratch_format_mode_extension(app->cfg.editor_format_mode);
    if (scratch_xdg_buffer_path(&app->paths, ext, buf_path, sizeof(buf_path)) != SCRATCH_XDG_OK) {
        show_toast(app, "Invalid Emacs socket name or buffer path");
        return;
    }
    const scratch_emacs_status_t st = scratch_emacs_inject_sync(
        buf_path,
        app->cfg.emacs_socket_name,
        SCRATCH_EMACS_DEFAULT_TIMEOUT_MS
    );
    show_toast(app, scratch_emacs_status_message(st));
}

static void flush_pending_save(scratch_app_t *app, bool notify_sync) {
    assert(app != NULL);
    assert(app->editor != NULL);

    if (app->save_timer_id != 0U) {
        g_source_remove(app->save_timer_id);
        app->save_timer_id = 0U;
    }
    if (!app->dirty) {
        return;
    }
    size_t len = 0U;
    char *text = scratch_editor_dup_text(app->editor, &len);
    if (text != NULL) {
        const scratch_storage_status_t st = scratch_storage_save_buffer(
            &app->paths, app->cfg.editor_format_mode, text, len
        );
        free(text);
        app->dirty = false;
        if (st == SCRATCH_STORAGE_OK) {
            schedule_emacs_inject_if_enabled(app);
        }
        if (notify_sync && app->sync_net != NULL) {
            scratch_sync_net_notify_local_edit(app->sync_net);
        }
    }
}

static gboolean on_save_debounce_timeout(gpointer user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->editor != NULL);

    app->save_timer_id = 0U;
    flush_pending_save(app, true);
    return G_SOURCE_REMOVE;
}

static void on_editor_changed(void *user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->editor != NULL);

    app->dirty = true;
    if (app->save_timer_id != 0U) {
        g_source_remove(app->save_timer_id);
    }
    app->save_timer_id = g_timeout_add(SCRATCH_SAVE_DEBOUNCE_MS, on_save_debounce_timeout, app);
}

static void persist_window_geometry(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    const int w = gtk_widget_get_width(app->window);
    const int h = gtk_widget_get_height(app->window);
    if (w >= SCRATCH_WINDOW_WIDTH_MIN && w <= SCRATCH_WINDOW_WIDTH_MAX &&
        h >= SCRATCH_WINDOW_HEIGHT_MIN && h <= SCRATCH_WINDOW_HEIGHT_MAX) {
        app->cfg.window_width = w;
        app->cfg.window_height = h;
        (void)scratch_storage_save_window_state(&app->paths, w, h, app->cfg.window_mode);
    }
}

static void show_window(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    gtk_widget_set_visible(app->window, TRUE);
    gtk_window_present(GTK_WINDOW(app->window));
    scratch_editor_focus(app->editor);
}

static void hide_window(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    flush_pending_save(app, true);
    persist_window_geometry(app);
    gtk_widget_set_visible(app->window, FALSE);
}

static void toggle_window(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    if (gtk_widget_get_visible(app->window) != FALSE) {
        hide_window(app);
    } else {
        show_window(app);
    }
}

static gboolean on_window_close_request(GtkWindow *win, gpointer user_data) {
    (void)win;
    hide_window((scratch_app_t *)user_data);
    return TRUE;
}

/* =========================== Clipboard & Archive Helpers =========================== */

static void copy_all_to_clipboard(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->editor != NULL);

    size_t len = 0U;
    char *text = scratch_editor_dup_text(app->editor, &len);
    if (text == NULL) {
        return;
    }
    GdkDisplay *disp = gtk_widget_get_display(app->window);
    if (disp != NULL) {
        gdk_clipboard_set_text(gdk_display_get_clipboard(disp), text);
        show_toast(app, "Copied");
    }
    free(text);
}

static void reload_buffer_from_disk(scratch_app_t *app, bool notify_sync) {
    assert(app != NULL);
    assert(app->editor != NULL);

    if (app->save_timer_id != 0U) {
        g_source_remove(app->save_timer_id);
        app->save_timer_id = 0U;
    }

    char *text = NULL;
    size_t len = 0U;
    if (scratch_storage_load_buffer(&app->paths, app->cfg.editor_format_mode, &text, &len) == SCRATCH_STORAGE_OK &&
        text != NULL) {
        size_t cur_len = 0U;
        char *cur = scratch_editor_dup_text(app->editor, &cur_len);
        const bool unchanged = (cur != NULL && cur_len == len &&
                                (len == 0U || memcmp(cur, text, len) == 0));
        free(cur);
        if (!unchanged) {
            scratch_editor_set_text(app->editor, text, len, false);
        }
        free(text);
        app->dirty = false;
        schedule_emacs_inject_if_enabled(app);
        if (notify_sync && app->sync_net != NULL) {
            scratch_sync_net_notify_local_edit(app->sync_net);
        }
    }
}

static void on_paste_text_ready(GObject *source, GAsyncResult *res, gpointer user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(source != NULL);

    GError *err = NULL;
    char *pasted = gdk_clipboard_read_text_finish(GDK_CLIPBOARD(source), res, &err);
    if (err != NULL) {
        const gboolean cancelled = g_error_matches(err, G_IO_ERROR, G_IO_ERROR_CANCELLED);
        g_error_free(err);
        g_free(pasted);
        (void)cancelled;
        return;
    }
    if (app == NULL || app->editor == NULL || pasted == NULL || pasted[0] == '\0') {
        g_free(pasted);
        return;
    }
    assert(app->editor != NULL);

    flush_pending_save(app, false);
    const scratch_storage_status_t st = scratch_storage_append_buffer(
        &app->paths,
        app->cfg.editor_format_mode,
        pasted,
        strlen(pasted),
        app->cfg.editor_prepend_captures,
        app->cfg.editor_daily_date_divider,
        NULL
    );
    g_free(pasted);
    if (st == SCRATCH_STORAGE_OK) {
        reload_buffer_from_disk(app, true);
        show_toast(app, app->cfg.editor_prepend_captures ? "Prepended from clipboard" : "Appended from clipboard");
    }
}

static void paste_and_append_clipboard(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    GdkDisplay *disp = gtk_widget_get_display(app->window);
    if (disp != NULL) {
        if (app->clipboard_cancellable == NULL) {
            app->clipboard_cancellable = g_cancellable_new();
        }
        gdk_clipboard_read_text_async(
            gdk_display_get_clipboard(disp),
            app->clipboard_cancellable,
            on_paste_text_ready,
            app
        );
    }
}

/* =========================== Settings & Archives Callbacks =========================== */

static void apply_config_change(scratch_app_t *app, const scratch_config_t *new_cfg) {
    assert(app != NULL);
    assert(new_cfg != NULL);

    const scratch_format_mode_t old_fmt = app->cfg.editor_format_mode;
    const scratch_window_mode_t old_win_mode = app->cfg.window_mode;
    const scratch_dropdown_edge_t old_edge = app->cfg.window_dropdown_edge;
    const bool old_emacs = app->cfg.emacs_inject_scratch;

    if (old_fmt != new_cfg->editor_format_mode) {
        flush_pending_save(app, false);
    }

    app->cfg = *new_cfg;
    apply_theme_live(app);
    scratch_editor_apply_config(app->editor, &app->cfg);

    if (app->format_action != NULL) {
        g_simple_action_set_state(
            app->format_action,
            g_variant_new_string(scratch_format_mode_name(app->cfg.editor_format_mode))
        );
    }
    if (old_fmt != app->cfg.editor_format_mode) {
        app->dirty = true;
        flush_pending_save(app, true);
    }
    if (old_win_mode != app->cfg.window_mode || old_edge != app->cfg.window_dropdown_edge) {
        const scratch_window_placement_t placed =
            scratch_window_platform_configure(&app->platform, GTK_WINDOW(app->window), &app->cfg);
        if (old_win_mode != app->cfg.window_mode &&
            scratch_window_platform_layer_shell_supported(&app->platform) &&
            (app->platform.layer_shell_initialized || placed == SCRATCH_PLACEMENT_FLOATING_FALLBACK)) {
            show_toast(app, "Window mode saved — relaunch to re-anchor layer-shell");
        }
        if (app->tray != NULL) {
            scratch_tray_set_window_mode(app->tray, app->cfg.window_mode);
        }
        persist_window_geometry(app);
    }
    if (app->sync_net != NULL) {
        scratch_sync_net_reconfigure(app->sync_net, &app->cfg);
    }
    if (!old_emacs && app->cfg.emacs_inject_scratch) {
        schedule_emacs_inject_if_enabled(app);
    }
    refresh_sync_pill(app);
}

static void on_settings_config_changed(const scratch_config_t *new_cfg, void *user_data) {
    apply_config_change((scratch_app_t *)user_data, new_cfg);
}

static void on_settings_hotkey_configure(const char *accel, void *user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    if (app->hotkey != NULL && scratch_hotkey_configure(app->hotkey, "", accel)) {
        show_toast(app, "Hotkey configuration requested");
    } else {
        show_toast(app, "Bind `scratch toggle` in desktop keyboard settings");
    }
}

static void on_settings_restore_buffer(const char *text, size_t len, void *user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->editor != NULL);

    scratch_editor_set_text(app->editor, text, len, false);
    app->dirty = true;
    flush_pending_save(app, true);
}

static void on_settings_toast(const char *msg, void *user_data) {
    show_toast((scratch_app_t *)user_data, msg);
}

static void on_settings_closed(void *user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    app->settings_view = NULL;
}

static scratch_settings_callbacks_t make_settings_callbacks(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    const scratch_settings_callbacks_t cbs = {
        on_settings_config_changed,
        on_settings_hotkey_configure,
        on_settings_restore_buffer,
        on_settings_toast,
        on_settings_closed,
        app
    };
    return cbs;
}

static void open_settings(scratch_app_t *app, const char *initial_page) {
    assert(app != NULL);
    assert(app->window != NULL);

    if (gtk_widget_get_visible(app->window) == FALSE) {
        show_window(app);
    }
    if (app->settings_view != NULL) {
        if (initial_page != NULL && initial_page[0] != '\0') {
            scratch_ui_settings_select_page(app->settings_view, initial_page);
        }
        scratch_ui_settings_refresh_sync(app->settings_view);
        return;
    }
    const scratch_settings_callbacks_t cbs = make_settings_callbacks(app);
    app->settings_view = scratch_ui_present_settings(
        GTK_WINDOW(app->window),
        &app->paths,
        app->explicit_config_path,
        &app->cfg,
        app->hotkey,
        app->sync_net,
        initial_page,
        &cbs
    );
}

static void open_archives(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->editor != NULL);

    if (app->banner != NULL) {
        adw_banner_set_revealed(ADW_BANNER(app->banner), FALSE);
    }
    app->conflict_reviewed = true;
    refresh_sync_pill(app);

    size_t len = 0U;
    char *cur = scratch_editor_dup_text(app->editor, &len);
    const scratch_settings_callbacks_t cbs = make_settings_callbacks(app);
    scratch_ui_present_archives(GTK_WINDOW(app->window), &app->paths, cur, len, &cbs);
    free(cur);
}

/* =========================== Peer Sync Callbacks =========================== */

static void refresh_sync_pill(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->sync_pill_btn != NULL);

    if (!app->cfg.sync_enabled || app->sync_net == NULL) {
        gtk_widget_set_visible(app->sync_pill_btn, FALSE);
        return;
    }

    scratch_sync_status_info_t st;
    memset(&st, 0, sizeof(st));
    scratch_sync_net_get_status(app->sync_net, &st);

    const char *label = "Offline";
    const char *css_class = NULL;
    if (st.state == SCRATCH_SYNC_STATE_SYNCED) {
        label = "Synced";
        css_class = "scratch-sync-pill-ok";
    } else if (st.state == SCRATCH_SYNC_STATE_SYNCING) {
        label = "Syncing…";
    } else if (st.state == SCRATCH_SYNC_STATE_LISTENING) {
        label = (st.last_sync_unix > 0U) ? "Synced" : "Ready";
        css_class = (st.last_sync_unix > 0U) ? "scratch-sync-pill-ok" : NULL;
    } else if (st.state == SCRATCH_SYNC_STATE_CONFLICT) {
        if (!app->conflict_reviewed) {
            label = "Review copy";
            css_class = "scratch-sync-pill-review";
        } else {
            label = "Synced";
            css_class = "scratch-sync-pill-ok";
        }
    } else if (st.state == SCRATCH_SYNC_STATE_ERROR) {
        label = "Offline";
    }

    gtk_button_set_label(GTK_BUTTON(app->sync_pill_btn), label);
    gtk_widget_remove_css_class(app->sync_pill_btn, "scratch-sync-pill-ok");
    gtk_widget_remove_css_class(app->sync_pill_btn, "scratch-sync-pill-conflict");
    gtk_widget_remove_css_class(app->sync_pill_btn, "scratch-sync-pill-review");
    gtk_widget_remove_css_class(app->sync_pill_btn, "scratch-sync-pill-error");
    if (css_class != NULL) {
        gtk_widget_add_css_class(app->sync_pill_btn, css_class);
    }
    gtk_widget_set_visible(app->sync_pill_btn, TRUE);
}

static void on_sync_merged(
    const char *new_text,
    size_t new_len,
    bool had_conflict,
    const char *archived_conflict_filename,
    void *user_data
) {
    (void)archived_conflict_filename;
    scratch_app_t *app = (scratch_app_t *)user_data;
    if (app == NULL || app->editor == NULL) {
        return;
    }
    assert(app != NULL);
    assert(app->editor != NULL);

    scratch_editor_set_text(app->editor, new_text, new_len, false);
    app->dirty = false;
    schedule_emacs_inject_if_enabled(app);
    if (had_conflict) {
        app->conflict_reviewed = false;
        if (app->banner != NULL) {
            adw_banner_set_revealed(ADW_BANNER(app->banner), TRUE);
        }
        show_action_toast(
            app,
            "Both devices edited the same lines offline — kept newer edit and saved other copy in Archives.",
            "View Saved Copy",
            "win.view-archives",
            6U
        );
    } else {
        show_toast(app, "Synced");
    }
    refresh_sync_pill(app);
    if (app->settings_view != NULL) {
        scratch_ui_settings_refresh_sync(app->settings_view);
    }
}

static void announce_newly_paired_peer(scratch_app_t *app, const scratch_sync_status_info_t *st) {
    assert(app != NULL);
    assert(st != NULL);

    if (!st->pairing_succeeded) {
        app->last_pairing_succeeded = false;
        return;
    }
    const bool new_id = (st->last_paired_peer_id[0] != '\0')
        && (strcmp(app->last_announced_peer_id, st->last_paired_peer_id) != 0);
    if (app->last_pairing_succeeded && !new_id) {
        return;
    }

    app->last_pairing_succeeded = true;
    (void)snprintf(
        app->last_announced_peer_id,
        sizeof(app->last_announced_peer_id),
        "%s",
        st->last_paired_peer_id
    );

    const char *name = (st->last_paired_peer_name[0] != '\0')
        ? st->last_paired_peer_name
        : "Device";
    char msg[224];
    if (st->last_paired_peer_id[0] != '\0') {
        (void)snprintf(msg, sizeof(msg), "Paired & synced with %s (%.8s)", name, st->last_paired_peer_id);
    } else {
        (void)snprintf(msg, sizeof(msg), "Paired & synced with %s", name);
    }
    show_action_toast(app, msg, "Settings", "win.sync-settings", 5U);
}

static void on_sync_event(void *user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    if (app == NULL || app->sync_pill_btn == NULL) {
        return;
    }
    assert(app != NULL);
    assert(app->sync_pill_btn != NULL);

    if (app->sync_net != NULL) {
        scratch_sync_status_info_t st;
        memset(&st, 0, sizeof(st));
        scratch_sync_net_get_status(app->sync_net, &st);
        announce_newly_paired_peer(app, &st);
    }
    refresh_sync_pill(app);
    if (app->settings_view != NULL) {
        scratch_ui_settings_refresh_sync(app->settings_view);
    }
}

/* =========================== Tray, Hotkey & IPC Handlers =========================== */

static void on_tray_activate(int32_t x, int32_t y, void *user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->window != NULL);

    scratch_window_platform_apply_tray_coords(&app->platform, GTK_WINDOW(app->window), x, y, &app->cfg);
    toggle_window(app);
}

static void on_tray_menu(scratch_tray_action_t action, void *user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->window != NULL);

    switch (action) {
        case SCRATCH_TRAY_ACT_TOGGLE:
            toggle_window(app);
            break;
        case SCRATCH_TRAY_ACT_MODE_DROPDOWN: {
            scratch_config_t next = app->cfg;
            next.window_mode = SCRATCH_WINDOW_DROPDOWN;
            (void)scratch_ui_save_config_atomic(&app->paths, app->explicit_config_path, &next);
            apply_config_change(app, &next);
            break;
        }
        case SCRATCH_TRAY_ACT_MODE_NORMAL: {
            scratch_config_t next = app->cfg;
            next.window_mode = SCRATCH_WINDOW_NORMAL;
            (void)scratch_ui_save_config_atomic(&app->paths, app->explicit_config_path, &next);
            apply_config_change(app, &next);
            break;
        }
        case SCRATCH_TRAY_ACT_COPY_ALL:
            copy_all_to_clipboard(app);
            break;
        case SCRATCH_TRAY_ACT_PASTE_APPEND:
            paste_and_append_clipboard(app);
            break;
        case SCRATCH_TRAY_ACT_SYNC_NOW:
            if (app->sync_net != NULL) {
                scratch_sync_net_sync_now(app->sync_net);
            }
            break;
        case SCRATCH_TRAY_ACT_PAIR_DEVICE:
            open_settings(app, "sync");
            break;
        case SCRATCH_TRAY_ACT_SETTINGS:
            open_settings(app, NULL);
            break;
        case SCRATCH_TRAY_ACT_QUIT:
            g_application_quit(G_APPLICATION(app->adw_app));
            break;
        default:
            break;
    }
}

static void on_hotkey_fired(const char *activation_token, void *user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->window != NULL);

    if (gtk_widget_get_visible(app->window) != FALSE) {
        hide_window(app);
        return;
    }
    if (activation_token != NULL && activation_token[0] != '\0') {
        gtk_window_set_startup_id(GTK_WINDOW(app->window), activation_token);
    }
    show_window(app);
}

static void ipc_set_text_resp(scratch_ipc_response_t *resp, uint8_t flags, const char *str) {
    assert(resp != NULL);
    assert(str != NULL);

    resp->flags = flags;
    const size_t len = strlen(str);
    uint8_t *buf = (uint8_t *)malloc(len + 1U);
    if (buf != NULL) {
        memcpy(buf, str, len + 1U);
        resp->payload = buf;
        resp->payload_len = len;
    }
}

static void ipc_handle_status(scratch_app_t *app, scratch_ipc_response_t *resp) {
    assert(app != NULL);
    assert(resp != NULL);

    scratch_sync_status_info_t st;
    memset(&st, 0, sizeof(st));
    if (app->sync_net != NULL) {
        scratch_sync_net_get_status(app->sync_net, &st);
    }
    char json[512];
    (void)snprintf(
        json,
        sizeof(json),
        "{\"visible\":%s,\"mode\":\"%s\",\"placement\":\"%s\",\"format\":\"%s\","
        "\"hotkey_backend\":\"%s\",\"sync_enabled\":%s,\"sync_state\":\"%s\","
        "\"sync_port\":%u,\"peers\":%zu}",
        gtk_widget_get_visible(app->window) != FALSE ? "true" : "false",
        scratch_window_mode_name(app->cfg.window_mode),
        scratch_window_placement_name(app->platform.placement_mode),
        scratch_format_mode_name(app->cfg.editor_format_mode),
        scratch_hotkey_backend_name(scratch_hotkey_get_backend(app->hotkey)),
        st.enabled ? "true" : "false",
        scratch_sync_state_name(st.state),
        (unsigned int)st.listen_port,
        st.peer_count
    );
    ipc_set_text_resp(resp, SCRATCH_IPC_FLAG_OK, json);
}

static void ipc_handle_append_prepend(
    scratch_app_t *app,
    bool prepend,
    uint8_t flags,
    const uint8_t *payload,
    size_t payload_len,
    scratch_ipc_response_t *resp
) {
    assert(app != NULL);
    assert(resp != NULL);

    flush_pending_save(app, false);
    const bool daily = ((flags & SCRATCH_IPC_FLAG_DAILY_DIVIDER) != 0U) ||
                       app->cfg.editor_daily_date_divider;
    const scratch_storage_status_t st = scratch_storage_append_buffer(
        &app->paths,
        app->cfg.editor_format_mode,
        (const char *)payload,
        payload_len,
        prepend,
        daily,
        NULL
    );
    if (st == SCRATCH_STORAGE_OK) {
        reload_buffer_from_disk(app, true);
        ipc_set_text_resp(resp, SCRATCH_IPC_FLAG_OK, "ok");
    } else {
        ipc_set_text_resp(resp, SCRATCH_IPC_FLAG_ERR, "append failed");
    }
}

static void ipc_handle_reload_peers(scratch_app_t *app, scratch_ipc_response_t *resp) {
    assert(app != NULL);
    assert(resp != NULL);

    if (app->sync_net != NULL && !scratch_sync_net_reload_peers(app->sync_net)) {
        ipc_set_text_resp(resp, SCRATCH_IPC_FLAG_ERR, "reload peers failed");
        return;
    }
    refresh_sync_pill(app);
    if (app->settings_view != NULL) {
        scratch_ui_settings_refresh_sync(app->settings_view);
    }
}

static void ipc_handle_pair_start(scratch_app_t *app, scratch_ipc_response_t *resp) {
    assert(app != NULL);
    assert(resp != NULL);

    open_settings(app, "sync");
    if (app->sync_net != NULL && scratch_sync_net_begin_pair_responder(app->sync_net)) {
        scratch_pairing_info_t pi;
        memset(&pi, 0, sizeof(pi));
        scratch_sync_net_get_pairing_info(app->sync_net, &pi);
        ipc_set_text_resp(resp, SCRATCH_IPC_FLAG_OK, pi.uri);
    }
}

static void on_ipc_request(
    scratch_ipc_op_t op,
    uint8_t flags,
    const uint8_t *payload,
    size_t payload_len,
    scratch_ipc_response_t *resp,
    void *user_data
) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(resp != NULL);

    resp->op = op;
    resp->flags = SCRATCH_IPC_FLAG_OK;

    switch (op) {
        case IPC_OP_TOGGLE:
            toggle_window(app);
            break;
        case IPC_OP_SHOW:
            show_window(app);
            break;
        case IPC_OP_HIDE:
            hide_window(app);
            break;
        case IPC_OP_GET_BUFFER: {
            size_t len = 0U;
            char *txt = scratch_editor_dup_text(app->editor, &len);
            if (txt != NULL) {
                resp->payload = (uint8_t *)txt;
                resp->payload_len = len;
            }
            break;
        }
        case IPC_OP_APPEND:
        case IPC_OP_PREPEND:
            ipc_handle_append_prepend(app, op == IPC_OP_PREPEND, flags, payload, payload_len, resp);
            break;
        case IPC_OP_SYNC_NOW:
            if (app->sync_net != NULL) {
                scratch_sync_net_sync_now(app->sync_net);
            }
            break;
        case IPC_OP_STATUS:
            ipc_handle_status(app, resp);
            break;
        case IPC_OP_QUIT:
            g_application_quit(G_APPLICATION(app->adw_app));
            break;
        case IPC_OP_RELOAD_DISK:
            if (app->dirty) {
                flush_pending_save(app, false);
            }
            reload_buffer_from_disk(app, false);
            break;
        case IPC_OP_PAIR_START:
            ipc_handle_pair_start(app, resp);
            break;
        case SCRATCH_IPC_OP_RELOAD_PEERS:
            ipc_handle_reload_peers(app, resp);
            break;
        default:
            ipc_set_text_resp(resp, SCRATCH_IPC_FLAG_ERR, "unknown op");
            break;
    }
}

/* =========================== Actions, Menu & Chrome =========================== */

static void on_act_format(GSimpleAction *action, GVariant *param, gpointer user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(param != NULL);

    const char *mode = g_variant_get_string(param, NULL);
    scratch_config_t next = app->cfg;
    if (strcmp(mode, "markdown") == 0) {
        next.editor_format_mode = SCRATCH_FORMAT_MARKDOWN;
    } else if (strcmp(mode, "org") == 0) {
        next.editor_format_mode = SCRATCH_FORMAT_ORG;
    } else {
        next.editor_format_mode = SCRATCH_FORMAT_NONE;
    }
    g_simple_action_set_state(action, g_variant_new_string(scratch_format_mode_name(next.editor_format_mode)));
    (void)scratch_ui_save_config_atomic(&app->paths, app->explicit_config_path, &next);
    apply_config_change(app, &next);
}

static void on_act_simple(GSimpleAction *action, GVariant *param, gpointer user_data) {
    (void)param;
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(action != NULL);

    const char *name = g_action_get_name(G_ACTION(action));
    if (strcmp(name, "archive-now") == 0) {
        size_t len = 0U;
        char *txt = scratch_editor_dup_text(app->editor, &len);
        if (txt != NULL) {
            (void)scratch_storage_archive_snapshot(&app->paths, "manual", txt, len, NULL, 0U);
            free(txt);
            show_toast(app, "Archived");
        }
    } else if (strcmp(name, "view-archives") == 0) {
        open_archives(app);
    } else if (strcmp(name, "copy-all") == 0) {
        copy_all_to_clipboard(app);
    } else if (strcmp(name, "paste-append") == 0) {
        paste_and_append_clipboard(app);
    } else if (strcmp(name, "emacs-inject") == 0) {
        run_manual_emacs_inject(app);
    } else if (strcmp(name, "jump-heading") == 0) {
        scratch_editor_show_jump_popover(app->editor, app->menu_btn);
    } else if (strcmp(name, "find") == 0) {
        scratch_editor_show_find(app->editor, false);
    } else if (strcmp(name, "occur") == 0) {
        scratch_editor_show_find(app->editor, true);
    } else if (strcmp(name, "toggle-fold") == 0) {
        scratch_editor_toggle_fold_at_cursor(app->editor);
    } else if (strcmp(name, "fold-all") == 0) {
        scratch_editor_fold_all(app->editor, true);
    } else if (strcmp(name, "unfold-all") == 0) {
        scratch_editor_fold_all(app->editor, false);
    } else if (strcmp(name, "toggle-mode") == 0) {
        scratch_config_t next = app->cfg;
        next.window_mode = (next.window_mode == SCRATCH_WINDOW_DROPDOWN)
            ? SCRATCH_WINDOW_NORMAL
            : SCRATCH_WINDOW_DROPDOWN;
        (void)scratch_ui_save_config_atomic(&app->paths, app->explicit_config_path, &next);
        apply_config_change(app, &next);
    } else if (strcmp(name, "settings") == 0) {
        open_settings(app, NULL);
    } else if (strcmp(name, "sync-settings") == 0) {
        open_settings(app, "sync");
    } else if (strcmp(name, "about") == 0) {
        scratch_ui_present_about(GTK_WINDOW(app->window));
    } else if (strcmp(name, "quit") == 0) {
        g_application_quit(G_APPLICATION(app->adw_app));
    }
}

static GMenu *build_scratch_popover_menu(void) {
    GMenu *root = g_menu_new();
    assert(root != NULL);

    GMenu *fmt_sec = g_menu_new();
    assert(fmt_sec != NULL);
    g_menu_append(fmt_sec, "Plain Text", "win.format::none");
    g_menu_append(fmt_sec, "Markdown", "win.format::markdown");
    g_menu_append(fmt_sec, "Org-mode", "win.format::org");
    g_menu_append_section(root, "Formatting", G_MENU_MODEL(fmt_sec));
    g_object_unref(fmt_sec);

    GMenu *buf_sec = g_menu_new();
    g_menu_append(buf_sec, "New Archive Snapshot", "win.archive-now");
    g_menu_append(buf_sec, "View Archives…", "win.view-archives");
    g_menu_append(buf_sec, "Copy All", "win.copy-all");
    g_menu_append(buf_sec, "Paste & Append", "win.paste-append");
    g_menu_append(buf_sec, "Inject into Emacs *scratch*", "win.emacs-inject");
    g_menu_append_section(root, NULL, G_MENU_MODEL(buf_sec));
    g_object_unref(buf_sec);

    GMenu *nav_sec = g_menu_new();
    g_menu_append(nav_sec, "Jump to Heading", "win.jump-heading");
    g_menu_append(nav_sec, "Find / Occur", "win.find");
    g_menu_append(nav_sec, "Toggle Fold", "win.toggle-fold");
    g_menu_append(nav_sec, "Fold All", "win.fold-all");
    g_menu_append(nav_sec, "Unfold All", "win.unfold-all");
    g_menu_append_section(root, NULL, G_MENU_MODEL(nav_sec));
    g_object_unref(nav_sec);

    GMenu *app_sec = g_menu_new();
    g_menu_append(app_sec, "Toggle Window Mode", "win.toggle-mode");
    g_menu_append(app_sec, "Settings", "win.settings");
    g_menu_append(app_sec, "About *scratch*", "win.about");
    g_menu_append(app_sec, "Quit", "win.quit");
    g_menu_append_section(root, NULL, G_MENU_MODEL(app_sec));
    g_object_unref(app_sec);

    return root;
}

static void register_window_actions(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    static const char *const SIMPLE_NAMES[] = {
        "archive-now", "view-archives", "copy-all", "paste-append",
        "emacs-inject", "jump-heading", "find", "occur", "toggle-fold",
        "fold-all", "unfold-all", "toggle-mode", "settings", "sync-settings",
        "about", "quit"
    };
    for (size_t i = 0U; i < (sizeof(SIMPLE_NAMES) / sizeof(SIMPLE_NAMES[0])); ++i) {
        GSimpleAction *act = g_simple_action_new(SIMPLE_NAMES[i], NULL);
        g_signal_connect(act, "activate", G_CALLBACK(on_act_simple), app);
        g_action_map_add_action(G_ACTION_MAP(app->window), G_ACTION(act));
        g_object_unref(act);
    }

    app->format_action = g_simple_action_new_stateful(
        "format",
        G_VARIANT_TYPE_STRING,
        g_variant_new_string(scratch_format_mode_name(app->cfg.editor_format_mode))
    );
    g_signal_connect(app->format_action, "change-state", G_CALLBACK(on_act_format), app);
    g_action_map_add_action(G_ACTION_MAP(app->window), G_ACTION(app->format_action));

    static const char *const A_FIND[] = { "<Control>f", NULL };
    static const char *const A_OCCUR[] = { "<Control><Shift>f", NULL };
    static const char *const A_JUMP[] = { "<Control>j", NULL };
    static const char *const A_FOLD[] = { "<Control>period", NULL };
    static const char *const A_PREFS[] = { "<Control>comma", NULL };
    static const char *const A_QUIT[] = { "<Control>q", NULL };

    gtk_application_set_accels_for_action(GTK_APPLICATION(app->adw_app), "win.find", A_FIND);
    gtk_application_set_accels_for_action(GTK_APPLICATION(app->adw_app), "win.occur", A_OCCUR);
    gtk_application_set_accels_for_action(GTK_APPLICATION(app->adw_app), "win.jump-heading", A_JUMP);
    gtk_application_set_accels_for_action(GTK_APPLICATION(app->adw_app), "win.toggle-fold", A_FOLD);
    gtk_application_set_accels_for_action(GTK_APPLICATION(app->adw_app), "win.settings", A_PREFS);
    gtk_application_set_accels_for_action(GTK_APPLICATION(app->adw_app), "win.quit", A_QUIT);
}

static gboolean on_window_key_pressed(
    GtkEventControllerKey *ctrl,
    guint keyval,
    guint keycode,
    GdkModifierType state,
    gpointer user_data
) {
    (void)ctrl;
    (void)keycode;
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->editor != NULL);

    const bool is_esc = (keyval == GDK_KEY_Escape);
    const bool is_ctrl_g = (((unsigned int)state & (unsigned int)GDK_CONTROL_MASK) != 0U) &&
                           (keyval == GDK_KEY_g || keyval == GDK_KEY_G);
    if (!is_esc && !is_ctrl_g) {
        return FALSE;
    }
    if (scratch_editor_dismiss_overlays(app->editor)) {
        return TRUE;
    }
    if (is_ctrl_g) {
        return TRUE;
    }
    if (app->cfg.window_esc_hides) {
        hide_window(app);
        return TRUE;
    }
    return FALSE;
}

static void on_sync_pill_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->window != NULL);

    if (app->sync_net != NULL && !app->conflict_reviewed) {
        scratch_sync_status_info_t st;
        memset(&st, 0, sizeof(st));
        scratch_sync_net_get_status(app->sync_net, &st);
        if (st.state == SCRATCH_SYNC_STATE_CONFLICT) {
            open_archives(app);
            return;
        }
    }
    open_settings(app, "sync");
}

static void on_settings_gear_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    open_settings((scratch_app_t *)user_data, NULL);
}

static void on_hide_btn_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    hide_window((scratch_app_t *)user_data);
}

static void on_conflict_banner_clicked(AdwBanner *banner, gpointer user_data) {
    adw_banner_set_revealed(banner, FALSE);
    open_archives((scratch_app_t *)user_data);
}

static GtkWidget *build_header_bar(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    GtkWidget *hb = adw_header_bar_new();
    gtk_widget_add_css_class(hb, "scratch-headerbar");
    adw_header_bar_set_show_start_title_buttons(ADW_HEADER_BAR(hb), FALSE);
    adw_header_bar_set_show_end_title_buttons(ADW_HEADER_BAR(hb), FALSE);

    app->menu_btn = gtk_menu_button_new();
    gtk_menu_button_set_label(GTK_MENU_BUTTON(app->menu_btn), "*scratch* ▾");
    gtk_widget_add_css_class(app->menu_btn, "flat");
    GMenu *menu = build_scratch_popover_menu();
    gtk_menu_button_set_menu_model(GTK_MENU_BUTTON(app->menu_btn), G_MENU_MODEL(menu));
    g_object_unref(menu);
    adw_header_bar_pack_start(ADW_HEADER_BAR(hb), app->menu_btn);

    app->sync_pill_btn = gtk_button_new_with_label("Offline");
    gtk_widget_add_css_class(app->sync_pill_btn, "flat");
    gtk_widget_add_css_class(app->sync_pill_btn, "scratch-sync-pill");
    gtk_widget_set_tooltip_text(app->sync_pill_btn, "Peer Sync Status — click to open settings");
    gtk_widget_set_visible(app->sync_pill_btn, FALSE);
    g_signal_connect(app->sync_pill_btn, "clicked", G_CALLBACK(on_sync_pill_clicked), app);
    adw_header_bar_set_title_widget(ADW_HEADER_BAR(hb), app->sync_pill_btn);

    GtkWidget *hide_btn = gtk_button_new_from_icon_name("window-close-symbolic");
    gtk_widget_add_css_class(hide_btn, "flat");
    gtk_widget_set_tooltip_text(hide_btn, "Hide to Tray (Esc)");
    gtk_accessible_update_property(
        GTK_ACCESSIBLE(hide_btn),
        GTK_ACCESSIBLE_PROPERTY_LABEL, "Hide window to system tray",
        -1
    );
    g_signal_connect(hide_btn, "clicked", G_CALLBACK(on_hide_btn_clicked), app);

    GtkWidget *gear_btn = gtk_button_new_from_icon_name("emblem-system-symbolic");
    gtk_widget_add_css_class(gear_btn, "flat");
    gtk_widget_set_tooltip_text(gear_btn, "Settings (Ctrl+,)");
    gtk_accessible_update_property(
        GTK_ACCESSIBLE(gear_btn),
        GTK_ACCESSIBLE_PROPERTY_LABEL, "Open Settings",
        -1
    );
    g_signal_connect(gear_btn, "clicked", G_CALLBACK(on_settings_gear_clicked), app);

    adw_header_bar_pack_end(ADW_HEADER_BAR(hb), hide_btn);
    adw_header_bar_pack_end(ADW_HEADER_BAR(hb), gear_btn);
    return hb;
}

/* =========================== Lifecycle =========================== */

static gboolean on_unix_signal(gpointer user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(app->adw_app != NULL);

    g_application_quit(G_APPLICATION(app->adw_app));
    return G_SOURCE_REMOVE;
}

static void start_subsystems(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    app->tray = scratch_tray_create(NULL, app->cfg.window_mode, on_tray_activate, on_tray_menu, app);
    app->hotkey = scratch_hotkey_create(NULL, &app->cfg, on_hotkey_fired, app);

    const scratch_ipc_status_t ipc_rc = scratch_ipc_server_start(
        app->paths.control_sock, on_ipc_request, app, &app->ipc
    );
    if (ipc_rc == SCRATCH_IPC_OK) {
        if (scratch_ipc_server_attach_glib(app->ipc, NULL) != SCRATCH_IPC_OK) {
            (void)fprintf(stderr, "scratch: failed to attach IPC server to main loop\n");
        }
    } else {
        (void)fprintf(
            stderr,
            "scratch: failed to start IPC server at %s (status %d)\n",
            app->paths.control_sock,
            (int)ipc_rc
        );
    }

    app->sync_net = scratch_sync_net_create(&app->paths, &app->cfg, on_sync_merged, on_sync_event, app);
    if (app->sync_net != NULL) {
        (void)scratch_sync_net_start(app->sync_net);
    }
    refresh_sync_pill(app);
}

static void attach_theme_observers(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window != NULL);

    app->css_provider = gtk_css_provider_new();
    GdkDisplay *disp = gtk_widget_get_display(app->window);
    if (disp != NULL) {
        gtk_style_context_add_provider_for_display(
            disp,
            GTK_STYLE_PROVIDER(app->css_provider),
            GTK_STYLE_PROVIDER_PRIORITY_APPLICATION
        );
        app->gtk_settings = gtk_settings_get_for_display(disp);
        if (app->gtk_settings != NULL) {
            app->anim_notify_id = g_signal_connect(
                app->gtk_settings,
                "notify::gtk-enable-animations",
                G_CALLBACK(on_style_manager_changed),
                app
            );
        }
    }
    app->style_manager = adw_application_get_style_manager(app->adw_app);
    if (app->style_manager != NULL) {
        app->dark_notify_id = g_signal_connect(
            app->style_manager, "notify::dark", G_CALLBACK(on_style_manager_changed), app
        );
        app->hc_notify_id = g_signal_connect(
            app->style_manager, "notify::high-contrast", G_CALLBACK(on_style_manager_changed), app
        );
    }
}

static void build_main_window(scratch_app_t *app, GApplication *gapp) {
    assert(app != NULL);
    assert(gapp != NULL);

    app->window = adw_application_window_new(GTK_APPLICATION(gapp));
    gtk_window_set_title(GTK_WINDOW(app->window), "*scratch*");
    gtk_widget_add_css_class(app->window, "scratch-window");
    g_signal_connect(app->window, "close-request", G_CALLBACK(on_window_close_request), app);

    scratch_window_platform_init(&app->platform);
    (void)scratch_window_platform_configure(&app->platform, GTK_WINDOW(app->window), &app->cfg);
    attach_theme_observers(app);
    apply_theme_live(app);

    app->editor = scratch_editor_new(&app->cfg, &app->palette, on_editor_changed, app);
    scratch_editor_set_animate(app->editor, compute_effective_animate(app));

    GtkWidget *tv = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), build_header_bar(app));

    app->banner = adw_banner_new(
        "Both devices edited the same lines offline — kept newer edit and saved other copy in Archives."
    );
    adw_banner_set_button_label(ADW_BANNER(app->banner), "View Saved Copy");
    adw_banner_set_revealed(ADW_BANNER(app->banner), FALSE);
    g_signal_connect(app->banner, "button-clicked", G_CALLBACK(on_conflict_banner_clicked), app);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), app->banner);

    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), scratch_editor_get_widget(app->editor));

    app->toast_overlay = adw_toast_overlay_new();
    adw_toast_overlay_set_child(ADW_TOAST_OVERLAY(app->toast_overlay), tv);
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(app->window), app->toast_overlay);
}

static void on_app_activate(GApplication *gapp, gpointer user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(gapp != NULL);

    if (app->window != NULL) {
        show_window(app);
        return;
    }

    g_application_hold(gapp);
    app->app_held = true;

    scratch_window_state_t wst;
    memset(&wst, 0, sizeof(wst));
    if (scratch_storage_load_window_state(&app->paths, &wst) == SCRATCH_STORAGE_OK && wst.valid) {
        app->cfg.window_width = wst.width;
        app->cfg.window_height = wst.height;
    }

    build_main_window(app, gapp);
    register_window_actions(app);

    GtkEventController *win_key = gtk_event_controller_key_new();
    gtk_event_controller_set_propagation_phase(win_key, GTK_PHASE_BUBBLE);
    g_signal_connect(win_key, "key-pressed", G_CALLBACK(on_window_key_pressed), app);
    gtk_widget_add_controller(app->window, win_key);

    app->emacs_injector = scratch_emacs_injector_create();
    reload_buffer_from_disk(app, false);
    start_subsystems(app);

    app->sigint_id = g_unix_signal_add(SIGINT, on_unix_signal, app);
    app->sigterm_id = g_unix_signal_add(SIGTERM, on_unix_signal, app);

    if (!app->opts.start_hidden) {
        show_window(app);
    }
    if (app->opts.open_pair_dialog) {
        open_settings(app, "sync");
    } else if (app->opts.open_settings) {
        open_settings(app, NULL);
    }
}

static void disconnect_theme_signals(scratch_app_t *app) {
    assert(app != NULL);
    assert(sizeof(*app) > 0U);

    if (app->style_manager != NULL) {
        if (app->dark_notify_id != 0UL) {
            g_signal_handler_disconnect(app->style_manager, app->dark_notify_id);
            app->dark_notify_id = 0UL;
        }
        if (app->hc_notify_id != 0UL) {
            g_signal_handler_disconnect(app->style_manager, app->hc_notify_id);
            app->hc_notify_id = 0UL;
        }
        app->style_manager = NULL;
    }
    if (app->gtk_settings != NULL && app->anim_notify_id != 0UL) {
        g_signal_handler_disconnect(app->gtk_settings, app->anim_notify_id);
        app->anim_notify_id = 0UL;
        app->gtk_settings = NULL;
    }
}

static void destroy_subsystems(scratch_app_t *app) {
    assert(app != NULL);
    assert(app->window == NULL);

    scratch_emacs_injector_destroy(app->emacs_injector);
    app->emacs_injector = NULL;
    scratch_sync_net_destroy(app->sync_net);
    app->sync_net = NULL;
    scratch_ipc_server_stop(app->ipc);
    app->ipc = NULL;
    scratch_hotkey_destroy(app->hotkey);
    app->hotkey = NULL;
    scratch_tray_destroy(app->tray);
    app->tray = NULL;
    scratch_window_platform_cleanup(&app->platform);
    scratch_editor_destroy(app->editor);
    app->editor = NULL;

    if (app->format_action != NULL) {
        g_object_unref(app->format_action);
        app->format_action = NULL;
    }
    if (app->css_provider != NULL) {
        g_object_unref(app->css_provider);
        app->css_provider = NULL;
    }
    if (app->daemon_lock_fd >= 0) {
        (void)close(app->daemon_lock_fd);
        app->daemon_lock_fd = -1;
    }
}

static void on_app_shutdown(GApplication *gapp, gpointer user_data) {
    scratch_app_t *app = (scratch_app_t *)user_data;
    assert(app != NULL);
    assert(gapp != NULL);

    if (app->editor != NULL) {
        flush_pending_save(app, false);
    }
    if (app->window != NULL) {
        persist_window_geometry(app);
    }
    if (app->clipboard_cancellable != NULL) {
        g_cancellable_cancel(app->clipboard_cancellable);
        g_object_unref(app->clipboard_cancellable);
        app->clipboard_cancellable = NULL;
    }
    if (app->settings_view != NULL) {
        scratch_ui_settings_force_close(app->settings_view);
        app->settings_view = NULL;
    }
    disconnect_theme_signals(app);

    if (app->sigint_id != 0U) {
        g_source_remove(app->sigint_id);
        app->sigint_id = 0U;
    }
    if (app->sigterm_id != 0U) {
        g_source_remove(app->sigterm_id);
        app->sigterm_id = 0U;
    }

    if (app->window != NULL) {
        gtk_window_destroy(GTK_WINDOW(app->window));
        app->window = NULL;
    }
    destroy_subsystems(app);

    if (app->app_held) {
        g_application_release(gapp);
        app->app_held = false;
    }
}

static void ui_ignore_sigpipe(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    assert(SIGPIPE > 0);
    assert(sa.sa_handler == SIG_IGN);
    (void)sigaction(SIGPIPE, &sa, NULL);
}

static bool forward_to_existing_daemon(
    const scratch_xdg_paths_t *paths,
    const scratch_ui_launch_opts_t *opts
) {
    assert(paths != NULL);
    assert(paths->control_sock[0] != '\0');

    if (opts != NULL && opts->daemon_mode) {
        return true;
    }
    const scratch_ipc_op_t op = (opts != NULL && opts->prefer_show) ? IPC_OP_SHOW : IPC_OP_TOGGLE;
    for (size_t attempt = 0U; attempt < SCRATCH_LOCK_IPC_RETRIES; ++attempt) {
        scratch_ipc_response_t resp;
        memset(&resp, 0, sizeof(resp));
        const scratch_ipc_status_t rc = scratch_ipc_send(paths->control_sock, op, 0U, NULL, 0U, &resp);
        if (rc == SCRATCH_IPC_OK) {
            const bool ok = (resp.flags & SCRATCH_IPC_FLAG_ERR) == 0U;
            scratch_ipc_response_free(&resp);
            return ok;
        }
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000000L };
        (void)nanosleep(&ts, NULL);
    }
    return false;
}

static int acquire_daemon_lock(
    const scratch_xdg_paths_t *paths,
    const scratch_ui_launch_opts_t *opts,
    int *out_lock_fd
) {
    assert(paths != NULL);
    assert(out_lock_fd != NULL);
    *out_lock_fd = -1;

    char lock_path[SCRATCH_PATH_MAX];
    const int n = snprintf(lock_path, sizeof(lock_path), "%s/daemon.lock", paths->runtime_dir);
    if (n <= 0 || (size_t)n >= sizeof(lock_path)) {
        (void)fputs("scratch: runtime directory path too long for daemon.lock\n", stderr);
        return -1;
    }

    const int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        (void)fprintf(stderr, "scratch: failed to open %s: %s\n", lock_path, strerror(errno));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        const int saved_err = errno;
        (void)close(fd);
        if (saved_err == EWOULDBLOCK || saved_err == EAGAIN) {
            return forward_to_existing_daemon(paths, opts) ? 1 : -1;
        }
        (void)fprintf(stderr, "scratch: failed to lock %s: %s\n", lock_path, strerror(saved_err));
        return -1;
    }
    *out_lock_fd = fd;
    return 0;
}

int scratch_ui_run(
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    const scratch_ui_launch_opts_t *opts
) {
    if (paths == NULL || cfg == NULL) {
        return 1;
    }
    assert(paths != NULL);
    assert(cfg != NULL);

    ui_ignore_sigpipe();

    int lock_fd = -1;
    const int lock_res = acquire_daemon_lock(paths, opts, &lock_fd);
    if (lock_res > 0) {
        return 0;
    }
    if (lock_res < 0) {
        return 1;
    }

    scratch_app_t *app = (scratch_app_t *)calloc(1U, sizeof(*app));
    if (app == NULL) {
        (void)close(lock_fd);
        return 1;
    }

    app->daemon_lock_fd = lock_fd;
    app->paths = *paths;
    app->cfg = *cfg;
    if (opts != NULL) {
        app->opts = *opts;
        if (opts->explicit_config_path != NULL) {
            (void)snprintf(
                app->explicit_config_path,
                sizeof(app->explicit_config_path),
                "%s",
                opts->explicit_config_path
            );
        }
    }

    app->adw_app = adw_application_new("net.theesfeld.scratchbuf", G_APPLICATION_NON_UNIQUE);
    g_signal_connect(app->adw_app, "activate", G_CALLBACK(on_app_activate), app);
    g_signal_connect(app->adw_app, "shutdown", G_CALLBACK(on_app_shutdown), app);

    const int rc = g_application_run(G_APPLICATION(app->adw_app), 0, NULL);
    g_object_unref(app->adw_app);
    if (app->daemon_lock_fd >= 0) {
        (void)close(app->daemon_lock_fd);
        app->daemon_lock_fd = -1;
    }
    free(app);
    return rc;
}
