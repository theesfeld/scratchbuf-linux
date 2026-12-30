/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ui_settings.c
 * @brief Modern libadwaita 1.10 3-page `AdwPreferencesDialog` (Appearance,
 *        Behavior, Peer Sync with QR/SAS pairing), Archives Snapshot `AdwDialog`,
 *        and `AdwAboutDialog` (NASA Power of 10).
 */

#include "ui_settings.h"

#include "emacs_bridge.h"
#include "scratchbuf_sync.h"
#include "storage.h"

#include <assert.h>
#include <cairo.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SCRATCH_QR_QUIET_MODULES 4U
#define SCRATCH_QR_MAX_DIM 177U
#define SCRATCH_INI_OUT_CAP 8192U
#define SCRATCH_ARCHIVE_MAX_ROWS 64U

struct scratch_settings_view {
    AdwDialog *dialog;
    GtkWindow *parent;
    scratch_xdg_paths_t paths;
    char explicit_config_path[SCRATCH_PATH_MAX];
    scratch_config_t cfg;
    scratch_hotkey_t *hotkey;
    scratch_sync_net_t *sync_net;
    scratch_settings_callbacks_t cbs;
    bool updating_widgets;

    /* Appearance widgets */
    GtkWidget *theme_combo;
    GtkWidget *oled_switch;
    GtkWidget *font_entry;
    GtkWidget *font_spin;
    GtkWidget *animate_switch;

    /* Behavior widgets */
    GtkWidget *win_mode_combo;
    GtkWidget *edge_combo;
    GtkWidget *esc_switch;
    GtkWidget *hidden_switch;
    GtkWidget *fmt_combo;
    GtkWidget *math_switch;
    GtkWidget *fold_switch;
    GtkWidget *smart_switch;
    GtkWidget *date_switch;
    GtkWidget *prepend_switch;
    GtkWidget *links_switch;
    GtkWidget *hotkey_row;
    GtkWidget *emacs_inject_switch;
    GtkWidget *emacs_socket_entry;

    /* Peer Sync widgets */
    GtkWidget *sync_enable_switch;
    GtkWidget *sync_status_row;
    GtkWidget *sync_now_btn;
    GtkWidget *mdns_switch;
    GtkWidget *ble_switch;
    GtkWidget *dev_name_entry;
    GtkWidget *port_spin;
    GtkWidget *pair_uri_entry;

    /* Pairing live card */
    GtkWidget *pair_card_group;
    GtkWidget *pair_qr_area;
    GtkWidget *pair_uri_label;
    GtkWidget *pair_copy_btn;
    GtkWidget *pair_regen_btn;
    GtkWidget *pair_countdown_label;
    GtkWidget *pair_connecting_box;
    GtkWidget *pair_sas_box;
    GtkWidget *pair_sas_words_label;
    GtkWidget *pair_sas_peer_label;
    GtkWidget *pair_qr_box;
    GtkWidget *pair_status_label;

    /* Cached QR matrix */
    uint8_t *qr_matrix;
    size_t qr_matrix_len;
    uint32_t qr_size;
    char qr_cached_uri[1024];
    guint pair_timer_id;

    /* Paired devices dynamic group */
    GtkWidget *peers_group;
    GtkWidget *peer_rows[SCRATCHSYNC_MAX_PEERS + 1U];
    size_t peer_row_count;
};

/* =========================== Atomic Config Save =========================== */

bool scratch_ui_save_config_atomic(
    const scratch_xdg_paths_t *paths,
    const char *explicit_config_path,
    const scratch_config_t *cfg
) {
    if (paths == NULL || cfg == NULL) {
        return false;
    }
    assert(paths != NULL);
    assert(cfg != NULL);

    const char *target = (explicit_config_path != NULL && explicit_config_path[0] != '\0')
        ? explicit_config_path
        : paths->config_file;
    if (target[0] == '\0') {
        return false;
    }

    char ini[SCRATCH_INI_OUT_CAP];
    const int n = scratch_config_format_ini(cfg, ini, sizeof(ini));
    if (n <= 0 || (size_t)n >= sizeof(ini)) {
        return false;
    }

    const GFileSetContentsFlags flags = (GFileSetContentsFlags)(
        (unsigned int)G_FILE_SET_CONTENTS_CONSISTENT |
        (unsigned int)G_FILE_SET_CONTENTS_DURABLE
    );
    return g_file_set_contents_full(target, ini, (gssize)n, flags, 0600, NULL) != FALSE;
}

static void emit_toast(const scratch_settings_callbacks_t *cbs, const char *msg) {
    assert(msg != NULL);
    assert(msg[0] != '\0');
    if (cbs != NULL && cbs->on_toast != NULL) {
        cbs->on_toast(msg, cbs->user_data);
    }
}

static void persist_and_notify(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->updating_widgets) {
        return;
    }
    (void)scratch_ui_save_config_atomic(&v->paths, v->explicit_config_path, &v->cfg);
    if (v->cbs.on_config_changed != NULL) {
        v->cbs.on_config_changed(&v->cfg, v->cbs.user_data);
    }
}

static void update_conditional_sensitivity(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->fold_switch != NULL) {
        gtk_widget_set_sensitive(
            v->fold_switch,
            (v->cfg.editor_format_mode != SCRATCH_FORMAT_NONE) ? TRUE : FALSE
        );
    }
    if (v->edge_combo != NULL) {
        gtk_widget_set_sensitive(
            v->edge_combo,
            (v->cfg.window_mode != SCRATCH_WINDOW_NORMAL) ? TRUE : FALSE
        );
    }
    if (v->oled_switch != NULL) {
        gtk_widget_set_sensitive(
            v->oled_switch,
            (v->cfg.theme_preset != SCRATCH_THEME_DAYLIGHT) ? TRUE : FALSE
        );
    }
    if (v->emacs_socket_entry != NULL) {
        gtk_widget_set_sensitive(
            v->emacs_socket_entry,
            v->cfg.emacs_inject_scratch ? TRUE : FALSE
        );
    }
}

/* =========================== Appearance & Behavior Callbacks =========================== */

static void on_appearance_changed(GObject *obj, GParamSpec *pspec, gpointer user_data) {
    (void)obj;
    (void)pspec;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->theme_combo != NULL);

    if (v->updating_widgets) {
        return;
    }
    const guint theme_idx = adw_combo_row_get_selected(ADW_COMBO_ROW(v->theme_combo));
    if (theme_idx <= (guint)SCRATCH_THEME_NORD) {
        v->cfg.theme_preset = (scratch_theme_preset_t)theme_idx;
    }
    v->cfg.theme_oled_black = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->oled_switch)) != FALSE);
    const int fsz = (int)llround(adw_spin_row_get_value(ADW_SPIN_ROW(v->font_spin)));
    if (fsz >= SCRATCH_FONT_SIZE_MIN && fsz <= SCRATCH_FONT_SIZE_MAX) {
        v->cfg.theme_font_size = fsz;
    }
    v->cfg.theme_animate = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->animate_switch)) != FALSE);
    update_conditional_sensitivity(v);
    persist_and_notify(v);
}

static void on_font_entry_applied(AdwEntryRow *row, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(row != NULL);

    const char *txt = gtk_editable_get_text(GTK_EDITABLE(row));
    if (txt != NULL && txt[0] != '\0') {
        (void)snprintf(v->cfg.theme_font_family, sizeof(v->cfg.theme_font_family), "%s", txt);
        persist_and_notify(v);
    }
}

static void on_behavior_changed(GObject *obj, GParamSpec *pspec, gpointer user_data) {
    (void)obj;
    (void)pspec;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->win_mode_combo != NULL);

    if (v->updating_widgets) {
        return;
    }
    const guint mode_idx = adw_combo_row_get_selected(ADW_COMBO_ROW(v->win_mode_combo));
    v->cfg.window_mode = (mode_idx == 1U) ? SCRATCH_WINDOW_NORMAL : SCRATCH_WINDOW_DROPDOWN;

    const guint edge_idx = adw_combo_row_get_selected(ADW_COMBO_ROW(v->edge_combo));
    if (edge_idx <= (guint)SCRATCH_EDGE_BOTTOM) {
        v->cfg.window_dropdown_edge = (scratch_dropdown_edge_t)edge_idx;
    }
    v->cfg.window_esc_hides = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->esc_switch)) != FALSE);
    v->cfg.window_start_hidden = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->hidden_switch)) != FALSE);

    const guint fmt_idx = adw_combo_row_get_selected(ADW_COMBO_ROW(v->fmt_combo));
    if (fmt_idx <= (guint)SCRATCH_FORMAT_ORG) {
        v->cfg.editor_format_mode = (scratch_format_mode_t)fmt_idx;
    }
    v->cfg.editor_inline_math = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->math_switch)) != FALSE);
    v->cfg.editor_heading_folding = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->fold_switch)) != FALSE);
    v->cfg.editor_smart_typing = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->smart_switch)) != FALSE);
    v->cfg.editor_daily_date_divider = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->date_switch)) != FALSE);
    v->cfg.editor_prepend_captures = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->prepend_switch)) != FALSE);
    v->cfg.editor_clean_tracking_links = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->links_switch)) != FALSE);
    if (v->emacs_inject_switch != NULL) {
        v->cfg.emacs_inject_scratch = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->emacs_inject_switch)) != FALSE);
    }

    update_conditional_sensitivity(v);
    persist_and_notify(v);
}

static void on_emacs_socket_applied(AdwEntryRow *row, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(row != NULL);

    const char *txt = gtk_editable_get_text(GTK_EDITABLE(row));
    const char *val = (txt != NULL) ? txt : "";
    if (!scratch_config_is_valid_emacs_socket(val)) {
        emit_toast(&v->cbs, "Invalid Emacs socket name (no leading '-', '..', or spaces)");
        gtk_editable_set_text(GTK_EDITABLE(row), v->cfg.emacs_socket_name);
        return;
    }
    (void)snprintf(v->cfg.emacs_socket_name, sizeof(v->cfg.emacs_socket_name), "%s", val);
    persist_and_notify(v);
    emit_toast(&v->cbs, val[0] != '\0' ? "Emacs server socket saved" : "Using default Emacs server socket");
}

static void on_emacs_test_inject_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->dialog != NULL);

    const char *sock = v->cfg.emacs_socket_name;
    if (v->emacs_socket_entry != NULL) {
        const char *entry_txt = gtk_editable_get_text(GTK_EDITABLE(v->emacs_socket_entry));
        if (entry_txt != NULL) {
            if (!scratch_config_is_valid_emacs_socket(entry_txt)) {
                emit_toast(&v->cbs, "Invalid Emacs socket name (no leading '-', '..', or spaces)");
                return;
            }
            sock = entry_txt;
        }
    }

    char buf_path[SCRATCH_PATH_MAX];
    const char *ext = scratch_format_mode_extension(v->cfg.editor_format_mode);
    if (scratch_xdg_buffer_path(&v->paths, ext, buf_path, sizeof(buf_path)) != SCRATCH_XDG_OK) {
        emit_toast(&v->cbs, "Invalid Emacs socket name or buffer path");
        return;
    }
    const scratch_emacs_status_t st = scratch_emacs_inject_sync(
        buf_path,
        sock,
        SCRATCH_EMACS_DEFAULT_TIMEOUT_MS
    );
    emit_toast(&v->cbs, scratch_emacs_status_message(st));
}

static void on_configure_hotkey_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->cbs.on_hotkey_configure != NULL) {
        v->cbs.on_hotkey_configure(v->cfg.hotkey_accelerator, v->cbs.user_data);
    } else if (v->hotkey != NULL) {
        (void)scratch_hotkey_configure(v->hotkey, "", v->cfg.hotkey_accelerator);
    }
}

/* =========================== Peer Sync Callbacks & QR Rendering =========================== */

static void on_sync_settings_changed(GObject *obj, GParamSpec *pspec, gpointer user_data) {
    (void)obj;
    (void)pspec;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->sync_enable_switch != NULL);

    if (v->updating_widgets) {
        return;
    }
    v->cfg.sync_enabled = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->sync_enable_switch)) != FALSE);
    v->cfg.sync_mdns_enabled = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->mdns_switch)) != FALSE);
    v->cfg.sync_bluetooth_enabled = (adw_switch_row_get_active(ADW_SWITCH_ROW(v->ble_switch)) != FALSE);

    const int raw_port = (int)llround(adw_spin_row_get_value(ADW_SPIN_ROW(v->port_spin)));
    if (raw_port > 0 && raw_port < SCRATCH_SYNC_PORT_MIN) {
        const uint16_t snapped = (v->cfg.sync_listen_port == 0U)
            ? (uint16_t)SCRATCH_SYNC_PORT_MIN
            : 0U;
        v->cfg.sync_listen_port = snapped;
        v->updating_widgets = true;
        adw_spin_row_set_value(ADW_SPIN_ROW(v->port_spin), (double)snapped);
        v->updating_widgets = false;
    } else if (raw_port == 0 || (raw_port >= SCRATCH_SYNC_PORT_MIN && raw_port <= SCRATCH_SYNC_PORT_MAX)) {
        v->cfg.sync_listen_port = (uint16_t)raw_port;
    } else {
        v->cfg.sync_listen_port = 0U;
        v->updating_widgets = true;
        adw_spin_row_set_value(ADW_SPIN_ROW(v->port_spin), 0.0);
        v->updating_widgets = false;
    }

    persist_and_notify(v);
    scratch_ui_settings_refresh_sync(v);
}

static void on_dev_name_applied(AdwEntryRow *row, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(row != NULL);

    const char *txt = gtk_editable_get_text(GTK_EDITABLE(row));
    if (txt != NULL && txt[0] != '\0') {
        (void)snprintf(v->cfg.sync_device_name, sizeof(v->cfg.sync_device_name), "%s", txt);
        persist_and_notify(v);
    }
}

static void on_sync_now_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->sync_net != NULL) {
        scratch_sync_net_sync_now(v->sync_net);
        emit_toast(&v->cbs, "Syncing with paired devices…");
    }
}

static void on_show_qr_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->sync_net == NULL) {
        return;
    }
    if (!v->cfg.sync_enabled) {
        v->cfg.sync_enabled = true;
        v->updating_widgets = true;
        adw_switch_row_set_active(ADW_SWITCH_ROW(v->sync_enable_switch), TRUE);
        v->updating_widgets = false;
        persist_and_notify(v);
    }
    (void)scratch_sync_net_begin_pair_responder(v->sync_net);
    scratch_ui_settings_refresh_sync(v);
}

static void on_pair_uri_connect_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->pair_uri_entry != NULL);

    if (v->sync_net == NULL) {
        return;
    }
    const char *uri = gtk_editable_get_text(GTK_EDITABLE(v->pair_uri_entry));
    if (uri == NULL || uri[0] == '\0') {
        emit_toast(&v->cbs, "Enter a scratchsync://pair/v1?... URI first");
        return;
    }
    if (!scratch_sync_net_begin_pair_initiator(v->sync_net, uri)) {
        emit_toast(&v->cbs, "Invalid pairing URI or failed to connect");
    }
    scratch_ui_settings_refresh_sync(v);
}

static void on_copy_pair_uri_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->qr_cached_uri[0] == '\0') {
        return;
    }
    GdkDisplay *disp = gtk_widget_get_display(GTK_WIDGET(v->dialog));
    if (disp != NULL) {
        GdkClipboard *cb = gdk_display_get_clipboard(disp);
        gdk_clipboard_set_text(cb, v->qr_cached_uri);
        emit_toast(&v->cbs, "Pairing URI copied");
    }
}

static void on_sas_trust_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    if (v->sync_net != NULL) {
        (void)scratch_sync_net_confirm_pair_sas(v->sync_net, true);
        scratch_ui_settings_refresh_sync(v);
    }
}

static void on_sas_cancel_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    if (v->sync_net != NULL) {
        scratch_sync_net_cancel_pair(v->sync_net);
        scratch_ui_settings_refresh_sync(v);
    }
}

static void on_qr_area_draw(
    GtkDrawingArea *area,
    cairo_t *cr,
    int width,
    int height,
    gpointer user_data
) {
    (void)area;
    const scratch_settings_view_t *v = (const scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(cr != NULL);

    /* ALWAYS pure #FFFFFF card even in OLED Black dark mode for reliable camera scanning. */
    cairo_set_source_rgb(cr, 1.0, 1.0, 1.0);
    cairo_rectangle(cr, 0.0, 0.0, (double)width, (double)height);
    cairo_fill(cr);

    if (v->qr_matrix == NULL || v->qr_size == 0U || v->qr_size > SCRATCH_QR_MAX_DIM) {
        return;
    }
    const uint32_t total_mod = v->qr_size + (SCRATCH_QR_QUIET_MODULES * 2U);
    const int min_dim = (width < height) ? width : height;
    const double cell = floor((double)min_dim / (double)total_mod);
    if (cell < 1.0) {
        return;
    }
    const double board = cell * (double)total_mod;
    const double ox = floor(((double)width - board) * 0.5) + ((double)SCRATCH_QR_QUIET_MODULES * cell);
    const double oy = floor(((double)height - board) * 0.5) + ((double)SCRATCH_QR_QUIET_MODULES * cell);

    cairo_set_antialias(cr, CAIRO_ANTIALIAS_NONE);
    cairo_set_source_rgb(cr, 0.0, 0.0, 0.0);
    for (uint32_t y = 0U; y < v->qr_size; ++y) {
        for (uint32_t x = 0U; x < v->qr_size; ++x) {
            const size_t idx = ((size_t)y * (size_t)v->qr_size) + (size_t)x;
            if (idx < v->qr_matrix_len && v->qr_matrix[idx] != 0U) {
                cairo_rectangle(cr, ox + ((double)x * cell), oy + ((double)y * cell), cell, cell);
            }
        }
    }
    cairo_fill(cr);
}

static void update_qr_cache(scratch_settings_view_t *v, const char *uri) {
    assert(v != NULL);
    assert(uri != NULL);

    if (strncmp(v->qr_cached_uri, uri, sizeof(v->qr_cached_uri)) == 0 && v->qr_matrix != NULL) {
        return;
    }
    if (v->qr_matrix != NULL) {
        scratchsync_free_bytes(v->qr_matrix, v->qr_matrix_len);
        v->qr_matrix = NULL;
        v->qr_matrix_len = 0U;
        v->qr_size = 0U;
    }
    (void)snprintf(v->qr_cached_uri, sizeof(v->qr_cached_uri), "%s", uri);
    if (uri[0] != '\0') {
        v->qr_matrix = scratchsync_qr_matrix(
            (const uint8_t *)uri,
            strlen(uri),
            &v->qr_size,
            &v->qr_matrix_len
        );
    }
    gtk_widget_queue_draw(v->pair_qr_area);
}

/* =========================== Paired Devices Endpoint & Unpair =========================== */

typedef struct {
    scratch_settings_view_t *view;
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    GtkWidget *entry;
} add_endpoint_ctx_t;

static void on_add_endpoint_response(AdwAlertDialog *dlg, const char *response, gpointer user_data) {
    (void)dlg;
    add_endpoint_ctx_t *ctx = (add_endpoint_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->view != NULL);

    if (response != NULL && strcmp(response, "add") == 0 && ctx->view->sync_net != NULL) {
        const char *ep = gtk_editable_get_text(GTK_EDITABLE(ctx->entry));
        if (ep != NULL && ep[0] != '\0') {
            if (scratch_sync_net_add_peer_endpoint(ctx->view->sync_net, ctx->peer_id, ep)) {
                emit_toast(&ctx->view->cbs, "Remote endpoint added");
                scratch_ui_settings_refresh_sync(ctx->view);
            } else {
                emit_toast(&ctx->view->cbs, "Invalid endpoint (use host:port)");
            }
        }
    }
    free(ctx);
}

static void on_peer_add_endpoint_clicked(GtkButton *btn, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(btn != NULL);

    const char *peer_id = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-id");
    if (peer_id == NULL) {
        return;
    }
    add_endpoint_ctx_t *ctx = (add_endpoint_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return;
    }
    ctx->view = v;
    (void)snprintf(ctx->peer_id, sizeof(ctx->peer_id), "%s", peer_id);

    AdwDialog *dlg = adw_alert_dialog_new(
        "Add Remote Endpoint",
        "Enter a Tailscale, WireGuard, IPv6, or LAN address (host:port or [ipv6]:port)."
    );
    ctx->entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(ctx->entry), "100.64.0.12:47291");
    adw_alert_dialog_set_extra_child(ADW_ALERT_DIALOG(dlg), ctx->entry);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dlg), "cancel", "Cancel", "add", "Add Endpoint", NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dlg), "add", ADW_RESPONSE_SUGGESTED);
    g_signal_connect(dlg, "response", G_CALLBACK(on_add_endpoint_response), ctx);
    adw_dialog_present(dlg, GTK_WIDGET(v->dialog));
}

typedef struct {
    scratch_settings_view_t *view;
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
} unpair_confirm_ctx_t;

static void on_unpair_confirm_response(AdwAlertDialog *dlg, const char *response, gpointer user_data) {
    (void)dlg;
    unpair_confirm_ctx_t *ctx = (unpair_confirm_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->view != NULL);

    if (response != NULL && strcmp(response, "unpair") == 0 && ctx->view->sync_net != NULL) {
        if (scratch_sync_net_unpair_peer(ctx->view->sync_net, ctx->peer_id)) {
            emit_toast(&ctx->view->cbs, "Device unpaired");
            scratch_ui_settings_refresh_sync(ctx->view);
        }
    }
    free(ctx);
}

static void on_peer_unpair_clicked(GtkButton *btn, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(btn != NULL);

    const char *peer_id = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-id");
    const char *peer_name = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-name");
    if (peer_id == NULL || v->sync_net == NULL) {
        return;
    }

    unpair_confirm_ctx_t *ctx = (unpair_confirm_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return;
    }
    ctx->view = v;
    (void)snprintf(ctx->peer_id, sizeof(ctx->peer_id), "%s", peer_id);

    char body[256];
    (void)snprintf(
        body,
        sizeof(body),
        "Remove \"%s\" (%.12s…) from paired devices? You will need to pair again to resume encrypted sync.",
        (peer_name != NULL && peer_name[0] != '\0') ? peer_name : "Unnamed Peer",
        peer_id
    );

    AdwDialog *dlg = adw_alert_dialog_new("Unpair Device?", body);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dlg), "cancel", "Cancel", "unpair", "Unpair", NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dlg), "unpair", ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dlg), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dlg), "cancel");
    g_signal_connect(dlg, "response", G_CALLBACK(on_unpair_confirm_response), ctx);
    adw_dialog_present(dlg, GTK_WIDGET(v->dialog));
}

static GtkWidget *make_peer_row(scratch_settings_view_t *v, const scratch_peer_record_t *peer) {
    assert(v != NULL);
    assert(peer != NULL);

    const char *disp_name = (peer->name[0] != '\0') ? peer->name : "Unnamed Peer";
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), disp_name);

    char sub[256];
    const char *ep0 = (peer->endpoint_count > 0U) ? peer->endpoints[0] : "mDNS / Auto";
    (void)snprintf(sub, sizeof(sub), "ID %.12s…  •  %s", peer->peer_id, ep0);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);

    GtkWidget *btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_valign(btns, GTK_ALIGN_CENTER);

    GtkWidget *ep_btn = gtk_button_new_with_label("Endpoint");
    gtk_widget_set_tooltip_text(ep_btn, "Add Remote Endpoint (Tailscale / IP:Port)");
    g_object_set_data_full(G_OBJECT(ep_btn), "scratch-peer-id", g_strdup(peer->peer_id), g_free);
    g_signal_connect(ep_btn, "clicked", G_CALLBACK(on_peer_add_endpoint_clicked), v);

    GtkWidget *rm_btn = gtk_button_new_with_label("Unpair");
    gtk_widget_add_css_class(rm_btn, "destructive-action");
    g_object_set_data_full(G_OBJECT(rm_btn), "scratch-peer-id", g_strdup(peer->peer_id), g_free);
    g_object_set_data_full(G_OBJECT(rm_btn), "scratch-peer-name", g_strdup(disp_name), g_free);
    g_signal_connect(rm_btn, "clicked", G_CALLBACK(on_peer_unpair_clicked), v);

    gtk_box_append(GTK_BOX(btns), ep_btn);
    gtk_box_append(GTK_BOX(btns), rm_btn);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), btns);
    return row;
}

static void rebuild_peers_group(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->peers_group != NULL);

    for (size_t i = 0U; i < v->peer_row_count; ++i) {
        if (v->peer_rows[i] != NULL) {
            adw_preferences_group_remove(ADW_PREFERENCES_GROUP(v->peers_group), v->peer_rows[i]);
            v->peer_rows[i] = NULL;
        }
    }
    v->peer_row_count = 0U;

    scratch_peer_record_t peers[SCRATCHSYNC_MAX_PEERS];
    const size_t count = (v->sync_net != NULL)
        ? scratch_sync_net_list_peers(v->sync_net, peers, SCRATCHSYNC_MAX_PEERS)
        : 0U;

    if (count == 0U) {
        GtkWidget *empty = adw_action_row_new();
        adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(empty), FALSE);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(empty), "No paired devices");
        adw_action_row_set_subtitle(ADW_ACTION_ROW(empty), "Use Show QR Code or Pair via URI above to connect another device.");
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(v->peers_group), empty);
        v->peer_rows[v->peer_row_count++] = empty;
        return;
    }

    for (size_t i = 0U; i < count && v->peer_row_count < SCRATCHSYNC_MAX_PEERS; ++i) {
        GtkWidget *row = make_peer_row(v, &peers[i]);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(v->peers_group), row);
        v->peer_rows[v->peer_row_count++] = row;
    }
}

static void refresh_pairing_qr_state(scratch_settings_view_t *v, const scratch_pairing_info_t *pi) {
    assert(v != NULL);
    assert(pi != NULL);

    update_qr_cache(v, pi->uri);
    gtk_label_set_text(GTK_LABEL(v->pair_uri_label), pi->uri);
    const uint64_t now = (uint64_t)time(NULL);
    const uint64_t rem = (pi->expires_unix > now) ? (pi->expires_unix - now) : 0U;
    if (rem == 0U) {
        gtk_label_set_text(GTK_LABEL(v->pair_countdown_label), "Expired — click Regenerate");
        gtk_widget_add_css_class(v->pair_regen_btn, "suggested-action");
        gtk_widget_set_sensitive(v->pair_copy_btn, FALSE);
    } else {
        char cd[64];
        (void)snprintf(cd, sizeof(cd), "Expires in %llus", (unsigned long long)rem);
        gtk_label_set_text(GTK_LABEL(v->pair_countdown_label), cd);
        gtk_widget_remove_css_class(v->pair_regen_btn, "suggested-action");
        gtk_widget_set_sensitive(v->pair_copy_btn, TRUE);
    }
}

static void refresh_pairing_card(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->pair_card_group != NULL);

    scratch_pairing_info_t pi;
    memset(&pi, 0, sizeof(pi));
    if (v->sync_net != NULL) {
        scratch_sync_net_get_pairing_info(v->sync_net, &pi);
    }

    const gboolean show_card = (pi.active || pi.completed || pi.failed) ? TRUE : FALSE;
    gtk_widget_set_visible(v->pair_card_group, show_card);
    if (show_card == FALSE) {
        return;
    }

    const gboolean show_sas = (pi.active && pi.awaiting_sas_confirm) ? TRUE : FALSE;
    const gboolean show_qr = (pi.active && pi.is_responder && !pi.awaiting_sas_confirm) ? TRUE : FALSE;
    const gboolean show_conn = (pi.active && !pi.is_responder && !pi.awaiting_sas_confirm) ? TRUE : FALSE;
    gtk_widget_set_visible(v->pair_qr_box, show_qr);
    gtk_widget_set_visible(v->pair_connecting_box, show_conn);
    gtk_widget_set_visible(v->pair_sas_box, show_sas);

    if (show_qr != FALSE) {
        refresh_pairing_qr_state(v, &pi);
    }
    if (show_sas != FALSE) {
        char peer_hdr[192];
        (void)snprintf(
            peer_hdr,
            sizeof(peer_hdr),
            "Verify 6-word code with %s (%.12s…):",
            pi.remote_name[0] != '\0' ? pi.remote_name : "remote device",
            pi.remote_peer_id
        );
        gtk_label_set_text(GTK_LABEL(v->pair_sas_peer_label), peer_hdr);
        gtk_label_set_text(GTK_LABEL(v->pair_sas_words_label), pi.sas_words);
    }

    if (pi.completed) {
        gtk_label_set_text(GTK_LABEL(v->pair_status_label), "Device paired and trusted.");
        gtk_widget_set_visible(v->pair_status_label, TRUE);
    } else if (pi.failed) {
        gtk_label_set_text(
            GTK_LABEL(v->pair_status_label),
            pi.error_msg[0] != '\0' ? pi.error_msg : "Pairing failed or cancelled."
        );
        gtk_widget_set_visible(v->pair_status_label, TRUE);
    } else {
        gtk_widget_set_visible(v->pair_status_label, FALSE);
    }
}

void scratch_ui_settings_refresh_sync(scratch_settings_view_t *view) {
    if (view == NULL) {
        return;
    }
    assert(view != NULL);
    assert(view->sync_status_row != NULL);

    scratch_sync_status_info_t st;
    memset(&st, 0, sizeof(st));
    if (view->sync_net != NULL) {
        scratch_sync_net_get_status(view->sync_net, &st);
    }

    const char *state_str = scratch_sync_state_name(st.state);
    char title[64];
    (void)snprintf(title, sizeof(title), "Status: %s", state_str);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(view->sync_status_row), title);

    char sub[192];
    if (!st.enabled) {
        (void)snprintf(sub, sizeof(sub), "Zero-server E2EE Peer Sync is disabled");
    } else if (st.state == SCRATCH_SYNC_STATE_ERROR) {
        (void)snprintf(
            sub,
            sizeof(sub),
            "%s",
            st.last_error[0] != '\0' ? st.last_error : "Sync error — check peer endpoints or network"
        );
    } else if (st.state == SCRATCH_SYNC_STATE_CONFLICT) {
        (void)snprintf(
            sub,
            sizeof(sub),
            "Conflict archived — open Archive Snapshots from *scratch* menu to review"
        );
    } else if (st.local_peer_id[0] != '\0') {
        (void)snprintf(
            sub,
            sizeof(sub),
            "Device ID %.12s…  •  Port %u  •  %zu peer(s)",
            st.local_peer_id,
            (unsigned int)st.listen_port,
            st.peer_count
        );
    } else {
        (void)snprintf(sub, sizeof(sub), "Port %u  •  %zu peer(s)", (unsigned int)st.listen_port, st.peer_count);
    }
    adw_action_row_set_subtitle(ADW_ACTION_ROW(view->sync_status_row), sub);

    if (st.state == SCRATCH_SYNC_STATE_SYNCING) {
        gtk_button_set_label(GTK_BUTTON(view->sync_now_btn), "Syncing…");
        gtk_widget_set_sensitive(view->sync_now_btn, FALSE);
    } else {
        gtk_button_set_label(GTK_BUTTON(view->sync_now_btn), "Sync Now");
        gtk_widget_set_sensitive(view->sync_now_btn, (st.enabled && st.peer_count > 0U) ? TRUE : FALSE);
    }

    refresh_pairing_card(view);
    rebuild_peers_group(view);
}

void scratch_ui_settings_select_page(scratch_settings_view_t *view, const char *page_name) {
    if (view == NULL || view->dialog == NULL || page_name == NULL || page_name[0] == '\0') {
        return;
    }
    assert(view != NULL);
    assert(view->dialog != NULL);
    adw_preferences_dialog_set_visible_page_name(ADW_PREFERENCES_DIALOG(view->dialog), page_name);
}

static gboolean on_pair_countdown_tick(gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->pair_card_group != NULL);

    refresh_pairing_card(v);
    return G_SOURCE_CONTINUE;
}

/* =========================== Page Builders =========================== */

static GtkWidget *make_combo_row(const char *title, const char *const *items, guint selected) {
    assert(title != NULL);
    assert(items != NULL);

    GtkWidget *row = adw_combo_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    GtkStringList *list = gtk_string_list_new(items);
    adw_combo_row_set_model(ADW_COMBO_ROW(row), G_LIST_MODEL(list));
    g_object_unref(list);
    adw_combo_row_set_selected(ADW_COMBO_ROW(row), selected);
    return row;
}

static GtkWidget *make_switch_row(const char *title, const char *subtitle, bool active) {
    assert(title != NULL);
    assert(title[0] != '\0');

    GtkWidget *row = adw_switch_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    if (subtitle != NULL) {
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), subtitle);
    }
    adw_switch_row_set_active(ADW_SWITCH_ROW(row), active ? TRUE : FALSE);
    return row;
}

static GtkWidget *make_action_row(const char *title, const char *subtitle) {
    assert(title != NULL);
    assert(title[0] != '\0' || subtitle == NULL);

    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    if (title[0] != '\0') {
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    }
    if (subtitle != NULL) {
        adw_action_row_set_subtitle(ADW_ACTION_ROW(row), subtitle);
    }
    return row;
}

static GtkWidget *make_entry_row(const char *title, const char *initial_text, bool show_apply) {
    assert(title != NULL);
    assert(title[0] != '\0');

    GtkWidget *row = adw_entry_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), title);
    if (initial_text != NULL) {
        gtk_editable_set_text(GTK_EDITABLE(row), initial_text);
    }
    adw_entry_row_set_show_apply_button(ADW_ENTRY_ROW(row), show_apply ? TRUE : FALSE);
    return row;
}

static AdwPreferencesPage *build_appearance_page(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *page = adw_preferences_page_new();
    adw_preferences_page_set_name(ADW_PREFERENCES_PAGE(page), "appearance");
    adw_preferences_page_set_title(ADW_PREFERENCES_PAGE(page), "Appearance");
    adw_preferences_page_set_icon_name(ADW_PREFERENCES_PAGE(page), "preferences-desktop-appearance-symbolic");

    GtkWidget *theme_grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(theme_grp), "Theme");

    static const char *const THEME_ITEMS[] = { "Auto", "Daylight", "Tokyo Night", "Gruvbox", "Nord", NULL };
    v->theme_combo = make_combo_row("Theme Preset", THEME_ITEMS, (guint)v->cfg.theme_preset);
    g_signal_connect(v->theme_combo, "notify::selected", G_CALLBACK(on_appearance_changed), v);

    v->oled_switch = make_switch_row("OLED Black", "Pure #000000 canvas on dark themes", v->cfg.theme_oled_black);
    g_signal_connect(v->oled_switch, "notify::active", G_CALLBACK(on_appearance_changed), v);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(theme_grp), v->theme_combo);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(theme_grp), v->oled_switch);

    GtkWidget *typo_grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(typo_grp), "Typography &amp; Motion");

    v->font_entry = make_entry_row("Font Family", v->cfg.theme_font_family, true);
    g_signal_connect(v->font_entry, "apply", G_CALLBACK(on_font_entry_applied), v);

    v->font_spin = adw_spin_row_new_with_range((double)SCRATCH_FONT_SIZE_MIN, (double)SCRATCH_FONT_SIZE_MAX, 1.0);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(v->font_spin), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(v->font_spin), "Font Size (pt)");
    adw_spin_row_set_value(ADW_SPIN_ROW(v->font_spin), (double)v->cfg.theme_font_size);
    g_signal_connect(v->font_spin, "notify::value", G_CALLBACK(on_appearance_changed), v);

    v->animate_switch = make_switch_row("Smooth Animations", "Enable subtle surface transitions", v->cfg.theme_animate);
    g_signal_connect(v->animate_switch, "notify::active", G_CALLBACK(on_appearance_changed), v);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(typo_grp), v->font_entry);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(typo_grp), v->font_spin);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(typo_grp), v->animate_switch);

    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(theme_grp));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(typo_grp));
    return ADW_PREFERENCES_PAGE(page);
}

static GtkWidget *build_behavior_editor_group(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(grp), "Editor &amp; Capture");

    static const char *const FMT_ITEMS[] = { "None (Plain Text)", "Markdown", "Org-mode", NULL };
    v->fmt_combo = make_combo_row("Formatting Mode", FMT_ITEMS, (guint)v->cfg.editor_format_mode);
    g_signal_connect(v->fmt_combo, "notify::selected", G_CALLBACK(on_behavior_changed), v);

    v->math_switch = make_switch_row("Inline Math (=)", "Evaluate expressions ending in '=' inline", v->cfg.editor_inline_math);
    g_signal_connect(v->math_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    v->fold_switch = make_switch_row("Heading Folding", "Collapse Markdown & Org subtrees (Ctrl+.)", v->cfg.editor_heading_folding);
    g_signal_connect(v->fold_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    v->smart_switch = make_switch_row("Smart List Continuation", "Auto-continue bullets, checkboxes, and numbered lists", v->cfg.editor_smart_typing);
    g_signal_connect(v->smart_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    v->date_switch = make_switch_row("Daily Date Divider on Capture", "Insert ISO date header on CLI/paste capture", v->cfg.editor_daily_date_divider);
    g_signal_connect(v->date_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    v->prepend_switch = make_switch_row("Prepend Captures", "Insert quick captures at the top of the buffer", v->cfg.editor_prepend_captures);
    g_signal_connect(v->prepend_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    v->links_switch = make_switch_row("Clean Tracking Links", "Strip UTM and click-tracking query parameters on capture", v->cfg.editor_clean_tracking_links);
    g_signal_connect(v->links_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->fmt_combo);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->math_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->fold_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->smart_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->date_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->prepend_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->links_switch);
    return grp;
}

static GtkWidget *build_behavior_emacs_group(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(grp), "Emacs Integration");
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(grp),
        "Optionally mirror your persistent buffer into a running Emacs *scratch* buffer via emacsclient."
    );

    v->emacs_inject_switch = make_switch_row(
        "Inject into Emacs *scratch*",
        "Mirror buffer saves and sync merges into a running Emacs daemon",
        v->cfg.emacs_inject_scratch
    );
    g_signal_connect(v->emacs_inject_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    v->emacs_socket_entry = make_entry_row(
        "Emacs Server Socket (blank = default)",
        v->cfg.emacs_socket_name,
        true
    );
    g_signal_connect(v->emacs_socket_entry, "apply", G_CALLBACK(on_emacs_socket_applied), v);

    GtkWidget *test_row = make_action_row(
        "Inject into Emacs Now",
        "Test pushing the current persistent buffer into Emacs *scratch*"
    );
    GtkWidget *test_btn = gtk_button_new_with_label("Test Inject");
    gtk_widget_set_valign(test_btn, GTK_ALIGN_CENTER);
    g_signal_connect(test_btn, "clicked", G_CALLBACK(on_emacs_test_inject_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(test_row), test_btn);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->emacs_inject_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->emacs_socket_entry);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), test_row);
    return grp;
}

static AdwPreferencesPage *build_behavior_page(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *page = adw_preferences_page_new();
    adw_preferences_page_set_name(ADW_PREFERENCES_PAGE(page), "behavior");
    adw_preferences_page_set_title(ADW_PREFERENCES_PAGE(page), "Behavior");
    adw_preferences_page_set_icon_name(ADW_PREFERENCES_PAGE(page), "preferences-system-symbolic");

    GtkWidget *win_grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(win_grp), "Window &amp; Tray");

    static const char *const MODE_ITEMS[] = { "Taskbar Dropdown", "Normal Window", NULL };
    v->win_mode_combo = make_combo_row("Window Mode", MODE_ITEMS, (guint)v->cfg.window_mode);
    g_signal_connect(v->win_mode_combo, "notify::selected", G_CALLBACK(on_behavior_changed), v);

    static const char *const EDGE_ITEMS[] = { "Auto", "Top", "Bottom", NULL };
    v->edge_combo = make_combo_row("Dropdown Edge", EDGE_ITEMS, (guint)v->cfg.window_dropdown_edge);
    g_signal_connect(v->edge_combo, "notify::selected", G_CALLBACK(on_behavior_changed), v);

    v->esc_switch = make_switch_row("Esc Hides Window", "Hide to system tray when pressing Escape", v->cfg.window_esc_hides);
    g_signal_connect(v->esc_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    v->hidden_switch = make_switch_row("Start Hidden in Tray", "Launch silently in the background", v->cfg.window_start_hidden);
    g_signal_connect(v->hidden_switch, "notify::active", G_CALLBACK(on_behavior_changed), v);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(win_grp), v->win_mode_combo);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(win_grp), v->edge_combo);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(win_grp), v->esc_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(win_grp), v->hidden_switch);

    GtkWidget *hk_grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(hk_grp), "Global Hotkey");

    const scratch_hotkey_backend_t bk = (v->hotkey != NULL)
        ? scratch_hotkey_get_backend(v->hotkey)
        : SCRATCH_HOTKEY_NONE;
    const char *bk_label = (bk == SCRATCH_HOTKEY_PORTAL)
        ? "Backend: XDG Desktop Portal"
        : ((bk == SCRATCH_HOTKEY_X11) ? "Backend: X11 XGrabKey" : "Backend: IPC CLI (`scratch toggle`)");
    v->hotkey_row = make_action_row(v->cfg.hotkey_accelerator, bk_label);

    GtkWidget *hk_btn = gtk_button_new_with_label("Configure Hotkey");
    gtk_widget_set_valign(hk_btn, GTK_ALIGN_CENTER);
    g_signal_connect(hk_btn, "clicked", G_CALLBACK(on_configure_hotkey_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(v->hotkey_row), hk_btn);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(hk_grp), v->hotkey_row);

    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(win_grp));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(build_behavior_editor_group(v)));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(build_behavior_emacs_group(v)));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(hk_grp));
    return ADW_PREFERENCES_PAGE(page);
}

static GtkWidget *build_pair_qr_box(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    v->pair_qr_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_halign(v->pair_qr_box, GTK_ALIGN_CENTER);

    v->pair_qr_area = gtk_drawing_area_new();
    gtk_drawing_area_set_content_width(GTK_DRAWING_AREA(v->pair_qr_area), 220);
    gtk_drawing_area_set_content_height(GTK_DRAWING_AREA(v->pair_qr_area), 220);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(v->pair_qr_area), on_qr_area_draw, v, NULL);

    v->pair_uri_label = gtk_label_new("");
    gtk_label_set_ellipsize(GTK_LABEL(v->pair_uri_label), PANGO_ELLIPSIZE_MIDDLE);
    gtk_label_set_max_width_chars(GTK_LABEL(v->pair_uri_label), 42);
    gtk_widget_add_css_class(v->pair_uri_label, "dim-label");

    v->pair_countdown_label = gtk_label_new("");
    gtk_widget_add_css_class(v->pair_countdown_label, "caption");
    gtk_widget_add_css_class(v->pair_countdown_label, "numeric");

    GtkWidget *qr_actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(qr_actions, GTK_ALIGN_CENTER);
    v->pair_copy_btn = gtk_button_new_with_label("Copy URI");
    g_signal_connect(v->pair_copy_btn, "clicked", G_CALLBACK(on_copy_pair_uri_clicked), v);
    v->pair_regen_btn = gtk_button_new_with_label("Regenerate");
    g_signal_connect(v->pair_regen_btn, "clicked", G_CALLBACK(on_show_qr_clicked), v);
    GtkWidget *cancel_qr = gtk_button_new_with_label("Cancel");
    g_signal_connect(cancel_qr, "clicked", G_CALLBACK(on_sas_cancel_clicked), v);
    gtk_box_append(GTK_BOX(qr_actions), v->pair_copy_btn);
    gtk_box_append(GTK_BOX(qr_actions), v->pair_regen_btn);
    gtk_box_append(GTK_BOX(qr_actions), cancel_qr);

    gtk_box_append(GTK_BOX(v->pair_qr_box), v->pair_qr_area);
    gtk_box_append(GTK_BOX(v->pair_qr_box), v->pair_uri_label);
    gtk_box_append(GTK_BOX(v->pair_qr_box), v->pair_countdown_label);
    gtk_box_append(GTK_BOX(v->pair_qr_box), qr_actions);
    return v->pair_qr_box;
}

static GtkWidget *build_pairing_card_group(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    v->pair_card_group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(v->pair_card_group), "Active Pairing Session");
    gtk_widget_set_visible(v->pair_card_group, FALSE);

    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(card, 8);
    gtk_widget_set_margin_bottom(card, 8);

    v->pair_sas_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    v->pair_sas_peer_label = gtk_label_new("");
    v->pair_sas_words_label = gtk_label_new("");
    gtk_widget_add_css_class(v->pair_sas_words_label, "title-3");
    gtk_widget_add_css_class(v->pair_sas_words_label, "monospace");
    gtk_label_set_wrap(GTK_LABEL(v->pair_sas_words_label), TRUE);

    GtkWidget *sas_btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(sas_btns, GTK_ALIGN_CENTER);
    GtkWidget *trust_btn = gtk_button_new_with_label("Words Match — Trust Device");
    gtk_widget_add_css_class(trust_btn, "suggested-action");
    g_signal_connect(trust_btn, "clicked", G_CALLBACK(on_sas_trust_clicked), v);
    GtkWidget *reject_btn = gtk_button_new_with_label("Cancel");
    gtk_widget_add_css_class(reject_btn, "destructive-action");
    g_signal_connect(reject_btn, "clicked", G_CALLBACK(on_sas_cancel_clicked), v);
    gtk_box_append(GTK_BOX(sas_btns), trust_btn);
    gtk_box_append(GTK_BOX(sas_btns), reject_btn);

    gtk_box_append(GTK_BOX(v->pair_sas_box), v->pair_sas_peer_label);
    gtk_box_append(GTK_BOX(v->pair_sas_box), v->pair_sas_words_label);
    gtk_box_append(GTK_BOX(v->pair_sas_box), sas_btns);

    v->pair_connecting_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_set_halign(v->pair_connecting_box, GTK_ALIGN_CENTER);
    gtk_widget_set_visible(v->pair_connecting_box, FALSE);
    GtkWidget *conn_lbl = gtk_label_new("Connecting to peer…");
    gtk_widget_add_css_class(conn_lbl, "dim-label");
    GtkWidget *conn_cancel = gtk_button_new_with_label("Cancel");
    g_signal_connect(conn_cancel, "clicked", G_CALLBACK(on_sas_cancel_clicked), v);
    gtk_box_append(GTK_BOX(v->pair_connecting_box), conn_lbl);
    gtk_box_append(GTK_BOX(v->pair_connecting_box), conn_cancel);

    v->pair_status_label = gtk_label_new("");
    gtk_box_append(GTK_BOX(card), build_pair_qr_box(v));
    gtk_box_append(GTK_BOX(card), v->pair_connecting_box);
    gtk_box_append(GTK_BOX(card), v->pair_sas_box);
    gtk_box_append(GTK_BOX(card), v->pair_status_label);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(v->pair_card_group), card);
    return v->pair_card_group;
}

static GtkWidget *build_sync_transports_group(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(grp), "Transports &amp; Identity");

    v->mdns_switch = make_switch_row("LAN Auto-Discovery (mDNS)", "Discover paired devices on local Wi-Fi/Ethernet", v->cfg.sync_mdns_enabled);
    g_signal_connect(v->mdns_switch, "notify::active", G_CALLBACK(on_sync_settings_changed), v);

    v->ble_switch = make_switch_row("Bluetooth LE Proximity Sync", "Opt-in direct L2CAP CoC sync over BlueZ", v->cfg.sync_bluetooth_enabled);
    g_signal_connect(v->ble_switch, "notify::active", G_CALLBACK(on_sync_settings_changed), v);

    v->dev_name_entry = make_entry_row("Device Name", v->cfg.sync_device_name, true);
    g_signal_connect(v->dev_name_entry, "apply", G_CALLBACK(on_dev_name_applied), v);

    v->port_spin = adw_spin_row_new_with_range(0.0, (double)SCRATCH_SYNC_PORT_MAX, 1.0);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(v->port_spin), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(v->port_spin), "Listen Port (0 = Auto)");
    adw_spin_row_set_value(ADW_SPIN_ROW(v->port_spin), (double)v->cfg.sync_listen_port);
    g_signal_connect(v->port_spin, "notify::value", G_CALLBACK(on_sync_settings_changed), v);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->mdns_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->ble_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->dev_name_entry);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(grp), v->port_spin);
    return grp;
}

static AdwPreferencesPage *build_sync_page(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *page = adw_preferences_page_new();
    adw_preferences_page_set_name(ADW_PREFERENCES_PAGE(page), "sync");
    adw_preferences_page_set_title(ADW_PREFERENCES_PAGE(page), "Peer Sync");
    adw_preferences_page_set_icon_name(ADW_PREFERENCES_PAGE(page), "network-wireless-symbolic");

    GtkWidget *master_grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(master_grp), "Zero-Server Encrypted Sync");
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(master_grp),
        "Direct peer-to-peer Noise-encrypted sync with zero cloud servers or accounts."
    );

    v->sync_enable_switch = make_switch_row("Enable Peer Sync", "Listen for and sync with explicitly paired devices", v->cfg.sync_enabled);
    g_signal_connect(v->sync_enable_switch, "notify::active", G_CALLBACK(on_sync_settings_changed), v);

    v->sync_status_row = make_action_row("", NULL);
    v->sync_now_btn = gtk_button_new_with_label("Sync Now");
    gtk_widget_set_valign(v->sync_now_btn, GTK_ALIGN_CENTER);
    g_signal_connect(v->sync_now_btn, "clicked", G_CALLBACK(on_sync_now_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(v->sync_status_row), v->sync_now_btn);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(master_grp), v->sync_enable_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(master_grp), v->sync_status_row);

    GtkWidget *pair_grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(pair_grp), "Pair New Device");

    GtkWidget *qr_row = make_action_row(
        "Show Pairing QR Code",
        "Scan from iOS or another Linux desktop (120s TTL)"
    );
    GtkWidget *qr_btn = gtk_button_new_with_label("Show QR");
    gtk_widget_add_css_class(qr_btn, "suggested-action");
    gtk_widget_set_valign(qr_btn, GTK_ALIGN_CENTER);
    g_signal_connect(qr_btn, "clicked", G_CALLBACK(on_show_qr_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(qr_row), qr_btn);

    v->pair_uri_entry = make_entry_row("Pair via URI", NULL, false);
    GtkWidget *conn_btn = gtk_button_new_with_label("Connect");
    gtk_widget_set_valign(conn_btn, GTK_ALIGN_CENTER);
    g_signal_connect(conn_btn, "clicked", G_CALLBACK(on_pair_uri_connect_clicked), v);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(v->pair_uri_entry), conn_btn);

    adw_preferences_group_add(ADW_PREFERENCES_GROUP(pair_grp), qr_row);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(pair_grp), v->pair_uri_entry);

    v->peers_group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(v->peers_group), "Paired Devices");

    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(master_grp));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(build_sync_transports_group(v)));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(pair_grp));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(build_pairing_card_group(v)));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(v->peers_group));
    return ADW_PREFERENCES_PAGE(page);
}

static void on_settings_dialog_closed(AdwDialog *dlg, gpointer user_data) {
    (void)dlg;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);

    if (v->pair_timer_id != 0U) {
        g_source_remove(v->pair_timer_id);
        v->pair_timer_id = 0U;
    }
    if (v->qr_matrix != NULL) {
        scratchsync_free_bytes(v->qr_matrix, v->qr_matrix_len);
        v->qr_matrix = NULL;
    }
    if (v->cbs.on_settings_closed != NULL) {
        v->cbs.on_settings_closed(v->cbs.user_data);
    }
    free(v);
}

scratch_settings_view_t *scratch_ui_present_settings(
    GtkWindow *parent,
    const scratch_xdg_paths_t *paths,
    const char *explicit_config_path,
    const scratch_config_t *cfg,
    scratch_hotkey_t *hotkey,
    scratch_sync_net_t *sync_net,
    const char *initial_page,
    const scratch_settings_callbacks_t *cbs
) {
    if (parent == NULL || paths == NULL || cfg == NULL) {
        return NULL;
    }
    assert(parent != NULL);
    assert(cfg != NULL);

    scratch_settings_view_t *v = (scratch_settings_view_t *)calloc(1U, sizeof(*v));
    if (v == NULL) {
        return NULL;
    }

    v->parent = parent;
    v->paths = *paths;
    if (explicit_config_path != NULL) {
        (void)snprintf(v->explicit_config_path, sizeof(v->explicit_config_path), "%s", explicit_config_path);
    }
    v->cfg = *cfg;
    v->hotkey = hotkey;
    v->sync_net = sync_net;
    if (cbs != NULL) {
        v->cbs = *cbs;
    }

    v->dialog = adw_preferences_dialog_new();
    adw_dialog_set_title(v->dialog, "*scratch* Settings");
    adw_preferences_dialog_set_search_enabled(ADW_PREFERENCES_DIALOG(v->dialog), TRUE);

    v->updating_widgets = true;
    adw_preferences_dialog_add(ADW_PREFERENCES_DIALOG(v->dialog), build_appearance_page(v));
    adw_preferences_dialog_add(ADW_PREFERENCES_DIALOG(v->dialog), build_behavior_page(v));
    adw_preferences_dialog_add(ADW_PREFERENCES_DIALOG(v->dialog), build_sync_page(v));
    v->updating_widgets = false;
    update_conditional_sensitivity(v);

    if (initial_page != NULL && initial_page[0] != '\0') {
        adw_preferences_dialog_set_visible_page_name(ADW_PREFERENCES_DIALOG(v->dialog), initial_page);
    }

    scratch_ui_settings_refresh_sync(v);
    v->pair_timer_id = g_timeout_add_seconds(1U, on_pair_countdown_tick, v);
    g_signal_connect(v->dialog, "closed", G_CALLBACK(on_settings_dialog_closed), v);

    adw_dialog_present(v->dialog, GTK_WIDGET(parent));
    return v;
}

/* =========================== Archives Snapshot Dialog =========================== */

typedef struct {
    AdwDialog *dialog;
    scratch_xdg_paths_t paths;
    scratch_settings_callbacks_t cbs;
    scratch_archive_entry_t entries[SCRATCH_ARCHIVE_MAX_ROWS];
    size_t entry_count;
    char *current_text;
    size_t current_len;
    char *selected_text;
    size_t selected_len;
    GtkWidget *preview_view;
    GtkWidget *restore_btn;
} archives_ctx_t;

static void on_archive_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer user_data) {
    (void)box;
    archives_ctx_t *ctx = (archives_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->preview_view != NULL);

    free(ctx->selected_text);
    ctx->selected_text = NULL;
    ctx->selected_len = 0U;

    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ctx->preview_view));
    if (row == NULL) {
        gtk_text_buffer_set_text(buf, "", 0);
        gtk_widget_set_sensitive(ctx->restore_btn, FALSE);
        return;
    }

    const int idx = gtk_list_box_row_get_index(row);
    if (idx < 0 || (size_t)idx >= ctx->entry_count) {
        return;
    }

    if (scratch_storage_read_archive(
            &ctx->paths,
            ctx->entries[(size_t)idx].filename,
            &ctx->selected_text,
            &ctx->selected_len) == SCRATCH_STORAGE_OK &&
        ctx->selected_text != NULL) {
        gtk_text_buffer_set_text(buf, ctx->selected_text, (int)ctx->selected_len);
        gtk_widget_set_sensitive(ctx->restore_btn, TRUE);
    } else {
        gtk_text_buffer_set_text(buf, "(Unable to read archive snapshot)", -1);
        gtk_widget_set_sensitive(ctx->restore_btn, FALSE);
    }
}

static void on_archive_restore_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    archives_ctx_t *ctx = (archives_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->dialog != NULL);

    if (ctx->selected_text == NULL) {
        return;
    }
    if (ctx->current_text != NULL && ctx->current_len > 0U) {
        (void)scratch_storage_archive_snapshot(
            &ctx->paths,
            "pre-restore",
            ctx->current_text,
            ctx->current_len,
            NULL,
            0U
        );
    }
    if (ctx->cbs.on_restore_buffer != NULL) {
        ctx->cbs.on_restore_buffer(ctx->selected_text, ctx->selected_len, ctx->cbs.user_data);
    }
    emit_toast(&ctx->cbs, "Snapshot restored (previous buffer backed up)");
    adw_dialog_close(ctx->dialog);
}

static void on_archives_closed(AdwDialog *dlg, gpointer user_data) {
    (void)dlg;
    archives_ctx_t *ctx = (archives_ctx_t *)user_data;
    assert(ctx != NULL);
    free(ctx->current_text);
    free(ctx->selected_text);
    free(ctx);
}

static void populate_archive_rows(archives_ctx_t *ctx, GtkWidget *list) {
    assert(ctx != NULL);
    assert(list != NULL);

    for (size_t i = 0U; i < ctx->entry_count; ++i) {
        const scratch_archive_entry_t *e = &ctx->entries[i];
        char ts[32];
        GDateTime *dt = g_date_time_new_from_unix_local(e->mtime_epoch);
        if (dt != NULL) {
            char *formatted = g_date_time_format(dt, "%Y-%m-%d %H:%M");
            if (formatted != NULL) {
                (void)snprintf(ts, sizeof(ts), "%s", formatted);
                g_free(formatted);
            } else {
                (void)snprintf(ts, sizeof(ts), "Unknown time");
            }
            g_date_time_unref(dt);
        } else {
            (void)snprintf(ts, sizeof(ts), "Unknown time");
        }
        char sub[192];
        (void)snprintf(sub, sizeof(sub), "%s  •  %zu B", ts, e->size_bytes);

        GtkWidget *row = make_action_row(e->filename, sub);
        gtk_list_box_append(GTK_LIST_BOX(list), row);
    }
}

static GtkWidget *build_archives_paned(archives_ctx_t *ctx, GtkWidget **out_list) {
    assert(ctx != NULL);
    assert(out_list != NULL);

    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_paned_set_position(GTK_PANED(paned), 260);

    GtkWidget *lsc = gtk_scrolled_window_new();
    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
    populate_archive_rows(ctx, list);
    g_signal_connect(list, "row-selected", G_CALLBACK(on_archive_row_selected), ctx);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(lsc), list);

    GtkWidget *rsc = gtk_scrolled_window_new();
    ctx->preview_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(ctx->preview_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(ctx->preview_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(ctx->preview_view), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(ctx->preview_view), 12);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(ctx->preview_view), 12);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(ctx->preview_view), 10);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(rsc), ctx->preview_view);

    gtk_paned_set_start_child(GTK_PANED(paned), lsc);
    gtk_paned_set_end_child(GTK_PANED(paned), rsc);
    *out_list = list;
    return paned;
}

static GtkWidget *build_archives_empty_state(void) {
    GtkWidget *empty = adw_status_page_new();
    assert(empty != NULL);
    adw_status_page_set_icon_name(ADW_STATUS_PAGE(empty), "document-open-recent-symbolic");
    adw_status_page_set_title(ADW_STATUS_PAGE(empty), "No Archive Snapshots");
    adw_status_page_set_description(
        ADW_STATUS_PAGE(empty),
        "Snapshots are saved before clearing or restoring your buffer, and whenever a sync conflict occurs."
    );
    assert(ADW_IS_STATUS_PAGE(empty) != FALSE);
    return empty;
}

void scratch_ui_present_archives(
    GtkWindow *parent,
    const scratch_xdg_paths_t *paths,
    const char *current_text,
    size_t current_len,
    const scratch_settings_callbacks_t *cbs
) {
    if (parent == NULL || paths == NULL) {
        return;
    }
    assert(parent != NULL);
    assert(paths != NULL);

    archives_ctx_t *ctx = (archives_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return;
    }
    ctx->paths = *paths;
    if (cbs != NULL) {
        ctx->cbs = *cbs;
    }
    if (current_text != NULL && current_len > 0U) {
        ctx->current_text = (char *)malloc(current_len + 1U);
        if (ctx->current_text != NULL) {
            memcpy(ctx->current_text, current_text, current_len);
            ctx->current_text[current_len] = '\0';
            ctx->current_len = current_len;
        }
    }
    (void)scratch_storage_list_archives(paths, ctx->entries, SCRATCH_ARCHIVE_MAX_ROWS, &ctx->entry_count);

    ctx->dialog = adw_dialog_new();
    adw_dialog_set_title(ctx->dialog, "Archive Snapshots");
    adw_dialog_set_content_width(ctx->dialog, 680);
    adw_dialog_set_content_height(ctx->dialog, 440);

    GtkWidget *tv = adw_toolbar_view_new();
    GtkWidget *hb = adw_header_bar_new();
    ctx->restore_btn = gtk_button_new_with_label("Restore to Buffer");
    gtk_widget_add_css_class(ctx->restore_btn, "suggested-action");
    gtk_widget_set_sensitive(ctx->restore_btn, FALSE);
    g_signal_connect(ctx->restore_btn, "clicked", G_CALLBACK(on_archive_restore_clicked), ctx);
    adw_header_bar_pack_end(ADW_HEADER_BAR(hb), ctx->restore_btn);
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), hb);

    GtkWidget *list = NULL;
    if (ctx->entry_count == 0U) {
        gtk_widget_set_visible(ctx->restore_btn, FALSE);
        adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), build_archives_empty_state());
    } else {
        adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), build_archives_paned(ctx, &list));
        gtk_list_box_select_row(GTK_LIST_BOX(list), gtk_list_box_get_row_at_index(GTK_LIST_BOX(list), 0));
    }
    adw_dialog_set_child(ctx->dialog, tv);
    g_signal_connect(ctx->dialog, "closed", G_CALLBACK(on_archives_closed), ctx);
    adw_dialog_present(ctx->dialog, GTK_WIDGET(parent));
}

/* =========================== About Dialog =========================== */

void scratch_ui_present_about(GtkWindow *parent) {
    if (parent == NULL || GTK_IS_WINDOW(parent) == FALSE) {
        return;
    }
    assert(parent != NULL);

    AdwDialog *dlg = adw_about_dialog_new();
    assert(dlg != NULL);
    adw_about_dialog_set_application_name(ADW_ABOUT_DIALOG(dlg), "*scratch*");
    adw_about_dialog_set_application_icon(ADW_ABOUT_DIALOG(dlg), "net.theesfeld.scratchbuf");
    adw_about_dialog_set_version(ADW_ABOUT_DIALOG(dlg), "1.1.1");
    adw_about_dialog_set_developer_name(ADW_ABOUT_DIALOG(dlg), "TJ Theesfeld");
    adw_about_dialog_set_copyright(
        ADW_ABOUT_DIALOG(dlg),
        "Copyright © 2026 TJ Theesfeld &lt;william@theesfeld.net&gt;"
    );
    adw_about_dialog_set_comments(
        ADW_ABOUT_DIALOG(dlg),
        "Standalone persistent *scratch* buffer for Linux (GTK4/libadwaita + Unix CLI) "
        "with inline math, Markdown &amp; Org-mode, optional Emacs *scratch* injection, "
        "and optional zero-server encrypted Peer Sync with the companion iOS &amp; iPadOS app."
    );
    adw_about_dialog_set_website(ADW_ABOUT_DIALOG(dlg), "https://theesfeld.net");
    adw_about_dialog_set_issue_url(ADW_ABOUT_DIALOG(dlg), "https://github.com/theesfeld/scratchbuf-linux/issues");
    adw_about_dialog_add_link(
        ADW_ABOUT_DIALOG(dlg),
        "Companion iOS / iPadOS App",
        "https://github.com/theesfeld/scratchbuf-ios"
    );
    adw_about_dialog_add_link(
        ADW_ABOUT_DIALOG(dlg),
        "Website (theesfeld.net)",
        "https://theesfeld.net"
    );
    adw_about_dialog_add_link(
        ADW_ABOUT_DIALOG(dlg),
        "Linux Source (GitHub)",
        "https://github.com/theesfeld/scratchbuf-linux"
    );
    adw_about_dialog_add_link(
        ADW_ABOUT_DIALOG(dlg),
        "Buy Me a Coffee",
        "https://buymeacoffee.com/theesfeld"
    );
    adw_about_dialog_set_license_type(ADW_ABOUT_DIALOG(dlg), GTK_LICENSE_CUSTOM);
    adw_about_dialog_set_license(
        ADW_ABOUT_DIALOG(dlg),
        "MIT + NO CLAUDE License (MITNC-1.0 / LicenseRef-MITNC-1.0)\n"
        "https://github.com/the-shop/mitnc"
    );
    adw_dialog_present(dlg, GTK_WIDGET(parent));
}
