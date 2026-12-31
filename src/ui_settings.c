/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ui_settings.c
 * @brief Modern libadwaita 1.10 3-page `AdwPreferencesDialog` (Appearance,
 *        Behavior, zero-friction Peer Sync with Nearby 6-digit PIN, Safety Words,
 *        and collapsed Remote/QR/Advanced expanders), Archives Snapshot `AdwDialog`,
 *        and `AdwAboutDialog` (NASA Power of 10).
 */

#include "ui_settings.h"

#include "emacs_bridge.h"
#include "scratchbuf_sync.h"
#include "storage.h"

#include <assert.h>
#include <cairo.h>
#include <ctype.h>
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
#define SCRATCH_DEVICE_NAME_MAX_BYTES 64U
#define SCRATCH_NEARBY_POLL_MS 1500U
#define SCRATCH_PIN_POLL_MS 500U
#define SCRATCH_PIN_DISMISS_MS 1100U
#define SCRATCH_PIN_TTL_SECS 120U
#define SCRATCH_PIN_SCAN_MAX 32U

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
    GtkWidget *device_id_row;
    GtkWidget *pair_uri_entry;
    char cached_local_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];

    /* Nearby devices live group */
    GtkWidget *nearby_group;
    GtkWidget *nearby_rows[SCRATCH_NEARBY_MAX_PEERS + 1U];
    size_t nearby_row_count;
    scratch_nearby_peer_t last_nearby[SCRATCH_NEARBY_MAX_PEERS];
    size_t last_nearby_count;
    bool nearby_initialized;
    guint nearby_timer_id;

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

static void ensure_sync_enabled(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->sync_enable_switch != NULL);

    if (!v->cfg.sync_enabled) {
        v->cfg.sync_enabled = true;
        v->updating_widgets = true;
        adw_switch_row_set_active(ADW_SWITCH_ROW(v->sync_enable_switch), TRUE);
        v->updating_widgets = false;
        persist_and_notify(v);
    }
}

static void format_relative_sync_time(uint64_t ts_unix, char *out, size_t out_cap) {
    assert(out != NULL);
    assert(out_cap >= 32U);

    if (ts_unix == 0U) {
        (void)snprintf(out, out_cap, "Not synced yet");
        return;
    }
    const time_t now_raw = time(NULL);
    const uint64_t now = (now_raw > 0) ? (uint64_t)now_raw : ts_unix;
    const uint64_t diff = (now > ts_unix) ? (now - ts_unix) : 0U;
    if (diff < 60U) {
        (void)snprintf(out, out_cap, "Synced just now");
    } else if (diff < 3600U) {
        (void)snprintf(out, out_cap, "Synced %llum ago", (unsigned long long)(diff / 60U));
    } else if (diff < 86400U) {
        (void)snprintf(out, out_cap, "Synced %lluh ago", (unsigned long long)(diff / 3600U));
    } else {
        (void)snprintf(out, out_cap, "Synced %llud ago", (unsigned long long)(diff / 86400U));
    }
}

static void format_pin_spaced(const char *pin6, char out[16]) {
    assert(pin6 != NULL);
    assert(out != NULL);

    if (strnlen(pin6, SCRATCHSYNC_PIN_BUF_LEN) == SCRATCHSYNC_PIN_LEN) {
        (void)snprintf(out, 16U, "%.3s %.3s", pin6, pin6 + 3);
    } else {
        (void)snprintf(out, 16U, "%s", pin6);
    }
}

static size_t extract_pin_digits(const char *raw, char out_digits[SCRATCHSYNC_PIN_BUF_LEN]) {
    assert(raw != NULL);
    assert(out_digits != NULL);

    size_t n = 0U;
    for (size_t i = 0U; i < SCRATCH_PIN_SCAN_MAX && raw[i] != '\0'; ++i) {
        const unsigned char ch = (unsigned char)raw[i];
        if (ch >= (unsigned char)'0' && ch <= (unsigned char)'9') {
            if (n < SCRATCHSYNC_PIN_LEN) {
                out_digits[n++] = (char)ch;
            } else {
                out_digits[0] = '\0';
                return SCRATCHSYNC_PIN_LEN + 1U;
            }
        } else if (ch != (unsigned char)' ' && ch != (unsigned char)'-') {
            out_digits[0] = '\0';
            return 0U;
        }
    }
    out_digits[n] = '\0';
    return n;
}

static bool split_host_port(
    const char *addr,
    char *host_out,
    size_t host_cap,
    uint16_t *out_port
) {
    assert(addr != NULL);
    assert(host_out != NULL && host_cap > 1U);
    assert(out_port != NULL);

    const char *host_start = addr;
    const char *host_end = NULL;
    const char *port_start = NULL;

    if (addr[0] == '[') {
        const char *rb = strchr(addr + 1, ']');
        if (rb == NULL || rb[1] != ':') {
            return false;
        }
        host_start = addr + 1;
        host_end = rb;
        port_start = rb + 2;
    } else {
        const char *colon = strrchr(addr, ':');
        if (colon == NULL || colon == addr) {
            return false;
        }
        host_end = colon;
        port_start = colon + 1;
    }

    const size_t hlen = (size_t)(host_end - host_start);
    const size_t plen = strnlen(port_start, 8U);
    if (hlen == 0U || hlen >= host_cap || plen == 0U || plen > 5U) {
        return false;
    }

    unsigned int pval = 0U;
    for (size_t i = 0U; i < plen; ++i) {
        if (!isdigit((unsigned char)port_start[i])) {
            return false;
        }
        pval = (pval * 10U) + (unsigned int)(port_start[i] - '0');
    }
    if (pval == 0U || pval > 65535U) {
        return false;
    }
    memcpy(host_out, host_start, hlen);
    host_out[hlen] = '\0';
    *out_port = (uint16_t)pval;
    return true;
}

static const char *map_pairing_stage_label(const char *stage, bool is_host) {
    assert(stage != NULL);
    assert(is_host || !is_host);

    if (strstr(stage, "sync") != NULL || strstr(stage, "Sync") != NULL) {
        return "Syncing *scratch*…";
    }
    if (strstr(stage, "secur") != NULL || strstr(stage, "Secur") != NULL
        || strstr(stage, "kem") != NULL || strstr(stage, "KEM") != NULL
        || strstr(stage, "pake") != NULL || strstr(stage, "PAKE") != NULL
        || strstr(stage, "handshak") != NULL) {
        return "Securing (ML-KEM-1024)…";
    }
    if (strstr(stage, "connect") != NULL || strstr(stage, "Connect") != NULL) {
        return "Connecting…";
    }
    return is_host ? "Waiting for other device…" : "Connecting…";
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

static bool is_valid_font_family(const char *s) {
    if (s == NULL) {
        return false;
    }
    const size_t len = strnlen(s, SCRATCH_CONFIG_STR_MAX);
    assert(len <= SCRATCH_CONFIG_STR_MAX);
    if (len == 0U || len >= SCRATCH_CONFIG_STR_MAX) {
        return false;
    }
    bool has_non_space = false;
    for (size_t i = 0U; i < len; ++i) {
        const unsigned char ch = (unsigned char)s[i];
        if (ch < 0x20U || ch == 0x7FU ||
            ch == '"' || ch == '\'' || ch == ';' ||
            ch == '{' || ch == '}' || ch == '\\') {
            return false;
        }
        if (ch != ' ' && ch != '\t') {
            has_non_space = true;
        }
    }
    return has_non_space;
}

static bool is_valid_device_name(const char *s) {
    if (s == NULL) {
        return false;
    }
    const size_t len = strnlen(s, SCRATCH_DEVICE_NAME_MAX_BYTES + 1U);
    assert(len <= SCRATCH_DEVICE_NAME_MAX_BYTES + 1U);
    if (len == 0U || len > SCRATCH_DEVICE_NAME_MAX_BYTES) {
        return false;
    }
    if (g_utf8_validate(s, (gssize)len, NULL) == FALSE) {
        return false;
    }
    bool has_non_space = false;
    for (size_t i = 0U; i < len; ++i) {
        const unsigned char ch = (unsigned char)s[i];
        if (ch < 0x20U || ch == 0x7FU) {
            return false;
        }
        if (ch != ' ' && ch != '\t') {
            has_non_space = true;
        }
    }
    return has_non_space;
}

static void on_font_entry_applied(AdwEntryRow *row, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(row != NULL);

    const char *txt = gtk_editable_get_text(GTK_EDITABLE(row));
    if (!is_valid_font_family(txt)) {
        emit_toast(&v->cbs, "Invalid font family (avoid quotes, ';', '{', '}', '\\', or empty text)");
        gtk_editable_set_text(GTK_EDITABLE(row), v->cfg.theme_font_family);
        return;
    }
    (void)snprintf(v->cfg.theme_font_family, sizeof(v->cfg.theme_font_family), "%s", txt);
    persist_and_notify(v);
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

/* =========================== Peer Sync Basic Callbacks =========================== */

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
    if (!is_valid_device_name(txt)) {
        emit_toast(&v->cbs, "Invalid device name (1-64 UTF-8 bytes, no control characters)");
        gtk_editable_set_text(GTK_EDITABLE(row), v->cfg.sync_device_name);
        return;
    }
    (void)snprintf(v->cfg.sync_device_name, sizeof(v->cfg.sync_device_name), "%s", txt);
    persist_and_notify(v);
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

static void on_copy_device_id_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->cached_local_peer_id[0] == '\0') {
        return;
    }
    GdkDisplay *disp = gtk_widget_get_display(GTK_WIDGET(v->dialog));
    if (disp != NULL) {
        gdk_clipboard_set_text(gdk_display_get_clipboard(disp), v->cached_local_peer_id);
        emit_toast(&v->cbs, "Device ID copied");
    }
}

/* =========================== Host PIN Dialog ("Pair a Device") =========================== */

typedef struct {
    GWeakRef parent_ref;
    scratch_settings_view_t *view;
    AdwDialog *dlg;
    GtkWidget *pin_label;
    GtkWidget *status_label;
    GtkWidget *regen_btn;
    uint64_t expires_unix;
    size_t baseline_peers;
    bool baseline_succeeded;
    char baseline_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    bool succeeded;
    guint poll_timer_id;
    guint dismiss_timer_id;
} pin_host_ctx_t;

static gboolean on_pin_host_autodismiss(gpointer user_data) {
    pin_host_ctx_t *ctx = (pin_host_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    ctx->dismiss_timer_id = 0U;
    adw_dialog_close(ctx->dlg);
    return G_SOURCE_REMOVE;
}

static bool pin_host_start_code(pin_host_ctx_t *ctx, scratch_settings_view_t *v) {
    assert(ctx != NULL);
    assert(v != NULL);

    if (v->sync_net == NULL) {
        return false;
    }
    scratch_sync_status_info_t st;
    memset(&st, 0, sizeof(st));
    scratch_sync_net_get_status(v->sync_net, &st);
    ctx->baseline_peers = st.peer_count;
    ctx->baseline_succeeded = st.pairing_succeeded;
    (void)snprintf(ctx->baseline_peer_id, sizeof(ctx->baseline_peer_id), "%s", st.last_paired_peer_id);

    char pin[SCRATCHSYNC_PIN_BUF_LEN];
    memset(pin, 0, sizeof(pin));
    uint64_t exp = 0U;
    if (!scratch_sync_net_start_pin_pair(v->sync_net, pin, &exp)) {
        return false;
    }
    const time_t now_raw = time(NULL);
    const uint64_t now = (now_raw > 0) ? (uint64_t)now_raw : 0U;
    ctx->expires_unix = (exp > now) ? exp : (now + SCRATCH_PIN_TTL_SECS);

    char spaced[16];
    format_pin_spaced(pin, spaced);
    gtk_label_set_text(GTK_LABEL(ctx->pin_label), spaced);
    gtk_widget_remove_css_class(ctx->pin_label, "dim-label");
    gtk_widget_set_visible(ctx->regen_btn, FALSE);

    char status_buf[96];
    const uint64_t rem = (ctx->expires_unix > now) ? (ctx->expires_unix - now) : 0U;
    (void)snprintf(
        status_buf,
        sizeof(status_buf),
        "Waiting for other device… (%llu:%02llu)",
        (unsigned long long)(rem / 60U),
        (unsigned long long)(rem % 60U)
    );
    gtk_label_set_text(GTK_LABEL(ctx->status_label), status_buf);
    gtk_widget_remove_css_class(ctx->status_label, "scratch-pin-success");
    return true;
}

static void pin_host_handle_success(
    pin_host_ctx_t *ctx,
    scratch_settings_view_t *v,
    const scratch_sync_status_info_t *st
) {
    assert(ctx != NULL);
    assert(v != NULL && st != NULL);

    ctx->succeeded = true;
    ctx->poll_timer_id = 0U;
    char ok_msg[192];
    const char *name = (st->last_paired_peer_name[0] != '\0') ? st->last_paired_peer_name : "Device";
    (void)snprintf(ok_msg, sizeof(ok_msg), "✓ Paired & synced with %s", name);
    gtk_label_set_text(GTK_LABEL(ctx->status_label), ok_msg);
    gtk_widget_add_css_class(ctx->status_label, "scratch-pin-success");
    gtk_widget_set_visible(ctx->regen_btn, FALSE);
    scratch_ui_settings_refresh_sync(v);
    ctx->dismiss_timer_id = g_timeout_add(SCRATCH_PIN_DISMISS_MS, on_pin_host_autodismiss, ctx);
}

static gboolean on_pin_host_poll(gpointer user_data) {
    pin_host_ctx_t *ctx = (pin_host_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->status_label != NULL);

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg == NULL || ctx->view == NULL || ctx->view->sync_net == NULL) {
        if (parent_dlg != NULL) {
            g_object_unref(parent_dlg);
        }
        ctx->poll_timer_id = 0U;
        return G_SOURCE_REMOVE;
    }
    scratch_settings_view_t *v = ctx->view;

    scratch_sync_status_info_t st;
    memset(&st, 0, sizeof(st));
    scratch_sync_net_get_status(v->sync_net, &st);

    const bool newly_paired = st.pairing_succeeded
        && (!ctx->baseline_succeeded
            || st.peer_count > ctx->baseline_peers
            || (st.last_paired_peer_id[0] != '\0'
                && strcmp(st.last_paired_peer_id, ctx->baseline_peer_id) != 0));
    if (newly_paired) {
        pin_host_handle_success(ctx, v, &st);
        g_object_unref(parent_dlg);
        return G_SOURCE_REMOVE;
    }

    const time_t now_raw = time(NULL);
    const uint64_t now = (now_raw > 0) ? (uint64_t)now_raw : 0U;
    if (now >= ctx->expires_unix) {
        ctx->poll_timer_id = 0U;
        gtk_label_set_text(GTK_LABEL(ctx->status_label), "Code expired");
        gtk_widget_add_css_class(ctx->pin_label, "dim-label");
        gtk_widget_set_visible(ctx->regen_btn, TRUE);
        g_object_unref(parent_dlg);
        return G_SOURCE_REMOVE;
    }

    const uint64_t rem = ctx->expires_unix - now;
    if (st.pairing_stage[0] != '\0' && strcmp(st.pairing_stage, "waiting") != 0) {
        gtk_label_set_text(GTK_LABEL(ctx->status_label), map_pairing_stage_label(st.pairing_stage, true));
    } else {
        char status_buf[96];
        (void)snprintf(
            status_buf,
            sizeof(status_buf),
            "Waiting for other device… (%llu:%02llu)",
            (unsigned long long)(rem / 60U),
            (unsigned long long)(rem % 60U)
        );
        gtk_label_set_text(GTK_LABEL(ctx->status_label), status_buf);
    }

    g_object_unref(parent_dlg);
    return G_SOURCE_CONTINUE;
}

static void on_pin_host_regen_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    pin_host_ctx_t *ctx = (pin_host_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->pin_label != NULL);

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg == NULL || ctx->view == NULL) {
        if (parent_dlg != NULL) {
            g_object_unref(parent_dlg);
        }
        return;
    }
    if (pin_host_start_code(ctx, ctx->view)) {
        if (ctx->poll_timer_id == 0U) {
            ctx->poll_timer_id = g_timeout_add(SCRATCH_PIN_POLL_MS, on_pin_host_poll, ctx);
        }
    } else {
        emit_toast(&ctx->view->cbs, "Couldn't generate pairing code");
    }
    g_object_unref(parent_dlg);
}

static void on_pin_host_closed(AdwDialog *dlg, gpointer user_data) {
    (void)dlg;
    pin_host_ctx_t *ctx = (pin_host_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(sizeof(*ctx) > 0U);

    if (ctx->poll_timer_id != 0U) {
        g_source_remove(ctx->poll_timer_id);
        ctx->poll_timer_id = 0U;
    }
    if (ctx->dismiss_timer_id != 0U) {
        g_source_remove(ctx->dismiss_timer_id);
        ctx->dismiss_timer_id = 0U;
    }

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg != NULL) {
        if (!ctx->succeeded && ctx->view != NULL && ctx->view->sync_net != NULL) {
            scratch_sync_net_cancel_pair(ctx->view->sync_net);
        }
        if (ctx->view != NULL) {
            scratch_ui_settings_refresh_sync(ctx->view);
        }
        g_object_unref(parent_dlg);
    }
    g_weak_ref_clear(&ctx->parent_ref);
    free(ctx);
}

static GtkWidget *build_pin_host_content(pin_host_ctx_t *ctx) {
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 16);
    gtk_widget_set_margin_top(box, 20);
    gtk_widget_set_margin_bottom(box, 24);
    gtk_widget_set_margin_start(box, 24);
    gtk_widget_set_margin_end(box, 24);
    gtk_widget_set_valign(box, GTK_ALIGN_CENTER);

    ctx->pin_label = gtk_label_new("--- ---");
    gtk_widget_add_css_class(ctx->pin_label, "scratch-pin-pill");
    gtk_widget_add_css_class(ctx->pin_label, "numeric");
    gtk_widget_set_halign(ctx->pin_label, GTK_ALIGN_CENTER);
    gtk_label_set_selectable(GTK_LABEL(ctx->pin_label), TRUE);

    GtkWidget *instr = gtk_label_new(
        "On your iPhone or other computer, open *scratch* → Settings → Peer Sync, "
        "tap this device under Nearby, and enter this code."
    );
    gtk_label_set_wrap(GTK_LABEL(instr), TRUE);
    gtk_label_set_justify(GTK_LABEL(instr), GTK_JUSTIFY_CENTER);

    GtkWidget *privacy = gtk_label_new(
        "Private one-time code (2 min) — anyone who enters this code can pair."
    );
    gtk_label_set_wrap(GTK_LABEL(privacy), TRUE);
    gtk_label_set_justify(GTK_LABEL(privacy), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(privacy, "caption");
    gtk_widget_add_css_class(privacy, "dim-label");

    ctx->status_label = gtk_label_new("Starting pairing…");
    gtk_label_set_wrap(GTK_LABEL(ctx->status_label), TRUE);
    gtk_label_set_justify(GTK_LABEL(ctx->status_label), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(ctx->status_label, "heading");

    ctx->regen_btn = gtk_button_new_with_label("Generate New Code");
    gtk_widget_add_css_class(ctx->regen_btn, "suggested-action");
    gtk_widget_add_css_class(ctx->regen_btn, "pill");
    gtk_widget_set_halign(ctx->regen_btn, GTK_ALIGN_CENTER);
    gtk_widget_set_visible(ctx->regen_btn, FALSE);
    g_signal_connect(ctx->regen_btn, "clicked", G_CALLBACK(on_pin_host_regen_clicked), ctx);

    gtk_box_append(GTK_BOX(box), ctx->pin_label);
    gtk_box_append(GTK_BOX(box), instr);
    gtk_box_append(GTK_BOX(box), privacy);
    gtk_box_append(GTK_BOX(box), ctx->status_label);
    gtk_box_append(GTK_BOX(box), ctx->regen_btn);
    return box;
}

static void on_pair_device_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->sync_net == NULL) {
        return;
    }
    ensure_sync_enabled(v);

    pin_host_ctx_t *ctx = (pin_host_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return;
    }
    g_weak_ref_init(&ctx->parent_ref, v->dialog);
    ctx->view = v;

    ctx->dlg = adw_dialog_new();
    adw_dialog_set_title(ctx->dlg, "Pair a Device");
    adw_dialog_set_content_width(ctx->dlg, 380);
    adw_dialog_set_content_height(ctx->dlg, 440);

    GtkWidget *tv = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), build_pin_host_content(ctx));
    adw_dialog_set_child(ctx->dlg, tv);

    if (!pin_host_start_code(ctx, v)) {
        g_weak_ref_clear(&ctx->parent_ref);
        g_object_ref_sink(ctx->dlg);
        g_object_unref(ctx->dlg);
        free(ctx);
        emit_toast(&v->cbs, "Couldn't start pairing — check network settings");
        return;
    }

    ctx->poll_timer_id = g_timeout_add(SCRATCH_PIN_POLL_MS, on_pin_host_poll, ctx);
    g_signal_connect(ctx->dlg, "closed", G_CALLBACK(on_pin_host_closed), ctx);
    adw_dialog_present(ctx->dlg, GTK_WIDGET(v->dialog));
}

/* =========================== Initiator PIN Dialog (Nearby / Manual) =========================== */

typedef struct {
    GWeakRef parent_ref;
    scratch_settings_view_t *view;
    AdwDialog *dlg;
    GtkWidget *addr_entry; /* NULL for Nearby device, non-NULL for Manual Address+PIN */
    GtkWidget *pin_entry;
    GtkWidget *pair_btn;
    GtkWidget *retry_btn;
    GtkWidget *status_label;
    char host[SCRATCH_PEER_ENDPOINT_MAX];
    uint16_t port;
    char target_name[SCRATCH_PEER_NAME_MAX];
    size_t baseline_peers;
    bool baseline_succeeded;
    char baseline_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    bool submitting;
    bool succeeded;
    unsigned int poll_ticks;
    guint poll_timer_id;
    guint dismiss_timer_id;
} pin_join_ctx_t;

static gboolean on_pin_join_autodismiss(gpointer user_data) {
    pin_join_ctx_t *ctx = (pin_join_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    ctx->dismiss_timer_id = 0U;
    adw_dialog_close(ctx->dlg);
    return G_SOURCE_REMOVE;
}

static void show_pin_join_failure(pin_join_ctx_t *ctx) {
    assert(ctx != NULL);
    assert(ctx->status_label != NULL);

    ctx->submitting = false;
    gtk_label_set_text(
        GTK_LABEL(ctx->status_label),
        "Couldn't connect. Check that port 41820 is allowed in your firewall, or enable Bluetooth."
    );
    gtk_widget_set_sensitive(ctx->pin_entry, TRUE);
    if (ctx->addr_entry != NULL) {
        gtk_widget_set_sensitive(ctx->addr_entry, TRUE);
    }
    gtk_widget_set_sensitive(ctx->pair_btn, TRUE);
    gtk_widget_set_visible(ctx->retry_btn, TRUE);
}

static void pin_join_handle_success(pin_join_ctx_t *ctx, scratch_settings_view_t *v) {
    assert(ctx != NULL);
    assert(v != NULL);

    ctx->succeeded = true;
    ctx->submitting = false;
    ctx->poll_timer_id = 0U;
    gtk_label_set_text(GTK_LABEL(ctx->status_label), "✓ Paired & synced!");
    gtk_widget_add_css_class(ctx->status_label, "scratch-pin-success");
    gtk_widget_set_visible(ctx->retry_btn, FALSE);
    scratch_ui_settings_refresh_sync(v);
    ctx->dismiss_timer_id = g_timeout_add(SCRATCH_PIN_DISMISS_MS, on_pin_join_autodismiss, ctx);
}

static gboolean on_pin_join_poll(gpointer user_data) {
    pin_join_ctx_t *ctx = (pin_join_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->status_label != NULL);

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg == NULL || ctx->view == NULL || ctx->view->sync_net == NULL) {
        if (parent_dlg != NULL) {
            g_object_unref(parent_dlg);
        }
        ctx->poll_timer_id = 0U;
        return G_SOURCE_REMOVE;
    }
    scratch_settings_view_t *v = ctx->view;
    ctx->poll_ticks++;

    scratch_sync_status_info_t st;
    memset(&st, 0, sizeof(st));
    scratch_sync_net_get_status(v->sync_net, &st);

    scratch_pairing_info_t pi;
    memset(&pi, 0, sizeof(pi));
    scratch_sync_net_get_pairing_info(v->sync_net, &pi);

    const bool newly_paired = st.pairing_succeeded
        && (!ctx->baseline_succeeded
            || st.peer_count > ctx->baseline_peers
            || (st.last_paired_peer_id[0] != '\0'
                && strcmp(st.last_paired_peer_id, ctx->baseline_peer_id) != 0));
    if (newly_paired || pi.completed) {
        pin_join_handle_success(ctx, v);
        g_object_unref(parent_dlg);
        return G_SOURCE_REMOVE;
    }
    if (pi.failed || (ctx->poll_ticks >= 3U && !st.pairing_pin_active && !pi.active)) {
        ctx->poll_timer_id = 0U;
        show_pin_join_failure(ctx);
        g_object_unref(parent_dlg);
        return G_SOURCE_REMOVE;
    }
    if (st.pairing_stage[0] != '\0') {
        gtk_label_set_text(GTK_LABEL(ctx->status_label), map_pairing_stage_label(st.pairing_stage, false));
    }
    g_object_unref(parent_dlg);
    return G_SOURCE_CONTINUE;
}

static void pin_join_set_busy(pin_join_ctx_t *ctx, bool busy) {
    assert(ctx != NULL);
    assert(ctx->pin_entry != NULL);

    ctx->submitting = busy;
    gtk_widget_set_sensitive(ctx->pin_entry, busy ? FALSE : TRUE);
    if (ctx->addr_entry != NULL) {
        gtk_widget_set_sensitive(ctx->addr_entry, busy ? FALSE : TRUE);
    }
    gtk_widget_set_sensitive(ctx->pair_btn, busy ? FALSE : TRUE);
    if (busy) {
        gtk_widget_set_visible(ctx->retry_btn, FALSE);
        gtk_label_set_text(GTK_LABEL(ctx->status_label), "Connecting…");
    }
}

static void submit_pin_join(pin_join_ctx_t *ctx) {
    assert(ctx != NULL);
    assert(ctx->pin_entry != NULL);

    if (ctx->submitting || ctx->succeeded) {
        return;
    }
    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg == NULL || ctx->view == NULL || ctx->view->sync_net == NULL) {
        if (parent_dlg != NULL) {
            g_object_unref(parent_dlg);
        }
        return;
    }
    scratch_settings_view_t *v = ctx->view;

    if (ctx->addr_entry != NULL) {
        const char *addr = gtk_editable_get_text(GTK_EDITABLE(ctx->addr_entry));
        if (addr == NULL || !split_host_port(addr, ctx->host, sizeof(ctx->host), &ctx->port)) {
            gtk_label_set_text(GTK_LABEL(ctx->status_label), "Enter a valid address (host:port or [ipv6]:port).");
            g_object_unref(parent_dlg);
            return;
        }
    }
    const char *raw_pin = gtk_editable_get_text(GTK_EDITABLE(ctx->pin_entry));
    char digits[SCRATCHSYNC_PIN_BUF_LEN];
    if (raw_pin == NULL || extract_pin_digits(raw_pin, digits) != SCRATCHSYNC_PIN_LEN) {
        gtk_label_set_text(GTK_LABEL(ctx->status_label), "Enter the 6-digit code shown on the other device.");
        g_object_unref(parent_dlg);
        return;
    }

    scratch_sync_status_info_t st;
    memset(&st, 0, sizeof(st));
    scratch_sync_net_get_status(v->sync_net, &st);
    ctx->baseline_peers = st.peer_count;
    ctx->baseline_succeeded = st.pairing_succeeded;
    (void)snprintf(ctx->baseline_peer_id, sizeof(ctx->baseline_peer_id), "%s", st.last_paired_peer_id);

    ctx->poll_ticks = 0U;
    pin_join_set_busy(ctx, true);
    if (!scratch_sync_net_pair_with_pin(v->sync_net, ctx->host, ctx->port, digits)) {
        show_pin_join_failure(ctx);
        g_object_unref(parent_dlg);
        return;
    }
    if (ctx->poll_timer_id == 0U) {
        ctx->poll_timer_id = g_timeout_add(SCRATCH_PIN_POLL_MS, on_pin_join_poll, ctx);
    }
    g_object_unref(parent_dlg);
}

static void on_pin_join_entry_changed(GtkEditable *editable, gpointer user_data) {
    pin_join_ctx_t *ctx = (pin_join_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(editable != NULL);

    if (ctx->submitting || ctx->succeeded || ctx->addr_entry != NULL) {
        return;
    }
    const char *raw = gtk_editable_get_text(editable);
    char digits[SCRATCHSYNC_PIN_BUF_LEN];
    if (raw != NULL && extract_pin_digits(raw, digits) == SCRATCHSYNC_PIN_LEN) {
        submit_pin_join(ctx);
    }
}

static void on_pin_join_activate(GtkWidget *w, gpointer user_data) {
    (void)w;
    submit_pin_join((pin_join_ctx_t *)user_data);
}

static void on_pin_join_retry_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    pin_join_ctx_t *ctx = (pin_join_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->pin_entry != NULL);

    gtk_widget_set_visible(ctx->retry_btn, FALSE);
    gtk_editable_set_text(GTK_EDITABLE(ctx->pin_entry), "");
    gtk_label_set_text(GTK_LABEL(ctx->status_label), "Enter the 6-digit code to try again.");
    gtk_widget_grab_focus(ctx->pin_entry);
}

static void on_pin_join_closed(AdwDialog *dlg, gpointer user_data) {
    (void)dlg;
    pin_join_ctx_t *ctx = (pin_join_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(sizeof(*ctx) > 0U);

    if (ctx->poll_timer_id != 0U) {
        g_source_remove(ctx->poll_timer_id);
        ctx->poll_timer_id = 0U;
    }
    if (ctx->dismiss_timer_id != 0U) {
        g_source_remove(ctx->dismiss_timer_id);
        ctx->dismiss_timer_id = 0U;
    }
    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg != NULL) {
        if (!ctx->succeeded && ctx->submitting && ctx->view != NULL && ctx->view->sync_net != NULL) {
            scratch_sync_net_cancel_pair(ctx->view->sync_net);
        }
        g_object_unref(parent_dlg);
    }
    g_weak_ref_clear(&ctx->parent_ref);
    free(ctx);
}

static GtkWidget *build_pin_join_actions(pin_join_ctx_t *ctx) {
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    GtkWidget *btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(btns, GTK_ALIGN_CENTER);
    ctx->pair_btn = gtk_button_new_with_label("Pair");
    gtk_widget_add_css_class(ctx->pair_btn, "suggested-action");
    gtk_widget_add_css_class(ctx->pair_btn, "pill");
    g_signal_connect(ctx->pair_btn, "clicked", G_CALLBACK(on_pin_join_activate), ctx);

    ctx->retry_btn = gtk_button_new_with_label("Try Again");
    gtk_widget_add_css_class(ctx->retry_btn, "pill");
    gtk_widget_set_visible(ctx->retry_btn, FALSE);
    g_signal_connect(ctx->retry_btn, "clicked", G_CALLBACK(on_pin_join_retry_clicked), ctx);

    gtk_box_append(GTK_BOX(btns), ctx->pair_btn);
    gtk_box_append(GTK_BOX(btns), ctx->retry_btn);
    return btns;
}

static GtkWidget *build_pin_join_content(pin_join_ctx_t *ctx, bool manual_mode) {
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_top(box, 18);
    gtk_widget_set_margin_bottom(box, 20);
    gtk_widget_set_margin_start(box, 24);
    gtk_widget_set_margin_end(box, 24);
    gtk_widget_set_valign(box, GTK_ALIGN_CENTER);

    char prompt[200];
    if (manual_mode) {
        (void)snprintf(prompt, sizeof(prompt), "Enter the remote host:port and the 6-digit code shown on that device.");
    } else {
        (void)snprintf(prompt, sizeof(prompt), "Enter the 6-digit code shown on %s.", ctx->target_name);
    }
    GtkWidget *lbl = gtk_label_new(prompt);
    gtk_label_set_wrap(GTK_LABEL(lbl), TRUE);
    gtk_label_set_justify(GTK_LABEL(lbl), GTK_JUSTIFY_CENTER);
    gtk_box_append(GTK_BOX(box), lbl);

    if (manual_mode) {
        ctx->addr_entry = gtk_entry_new();
        gtk_entry_set_placeholder_text(GTK_ENTRY(ctx->addr_entry), "100.64.0.12:41820");
        gtk_box_append(GTK_BOX(box), ctx->addr_entry);
    }

    ctx->pin_entry = gtk_entry_new();
    gtk_entry_set_max_length(GTK_ENTRY(ctx->pin_entry), 7);
    gtk_entry_set_alignment(GTK_ENTRY(ctx->pin_entry), 0.5F);
    gtk_entry_set_placeholder_text(GTK_ENTRY(ctx->pin_entry), "000 000");
    gtk_entry_set_input_purpose(GTK_ENTRY(ctx->pin_entry), GTK_INPUT_PURPOSE_DIGITS);
    gtk_widget_add_css_class(ctx->pin_entry, "scratch-pin-entry");
    g_signal_connect(ctx->pin_entry, "changed", G_CALLBACK(on_pin_join_entry_changed), ctx);
    g_signal_connect(ctx->pin_entry, "activate", G_CALLBACK(on_pin_join_activate), ctx);
    gtk_box_append(GTK_BOX(box), ctx->pin_entry);

    ctx->status_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(ctx->status_label), TRUE);
    gtk_label_set_justify(GTK_LABEL(ctx->status_label), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(ctx->status_label, "dim-label");
    gtk_box_append(GTK_BOX(box), ctx->status_label);
    gtk_box_append(GTK_BOX(box), build_pin_join_actions(ctx));
    return box;
}

static void present_pin_join_dialog(
    scratch_settings_view_t *v,
    const char *target_name,
    const char *host,
    uint16_t port
) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->sync_net == NULL) {
        return;
    }
    ensure_sync_enabled(v);

    pin_join_ctx_t *ctx = (pin_join_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return;
    }
    g_weak_ref_init(&ctx->parent_ref, v->dialog);
    ctx->view = v;
    const bool manual_mode = (host == NULL || host[0] == '\0' || port == 0U);
    if (!manual_mode) {
        (void)snprintf(ctx->host, sizeof(ctx->host), "%s", host);
        ctx->port = port;
    }
    (void)snprintf(
        ctx->target_name,
        sizeof(ctx->target_name),
        "%s",
        (target_name != NULL && target_name[0] != '\0') ? target_name : "Device"
    );

    char title[160];
    if (manual_mode) {
        (void)snprintf(title, sizeof(title), "Pair by Address");
    } else {
        (void)snprintf(title, sizeof(title), "Pair with %s", ctx->target_name);
    }

    ctx->dlg = adw_dialog_new();
    adw_dialog_set_title(ctx->dlg, title);
    adw_dialog_set_content_width(ctx->dlg, 360);
    adw_dialog_set_content_height(ctx->dlg, manual_mode ? 380 : 320);

    GtkWidget *tv = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), build_pin_join_content(ctx, manual_mode));
    adw_dialog_set_child(ctx->dlg, tv);
    g_signal_connect(ctx->dlg, "closed", G_CALLBACK(on_pin_join_closed), ctx);
    adw_dialog_present(ctx->dlg, GTK_WIDGET(v->dialog));
    gtk_widget_grab_focus(manual_mode ? ctx->addr_entry : ctx->pin_entry);
}

static void on_nearby_pair_clicked(GtkButton *btn, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(btn != NULL);

    const char *host = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-nearby-host");
    const char *name = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-nearby-name");
    const guint port_u = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(btn), "scratch-nearby-port"));
    if (host == NULL || host[0] == '\0' || port_u == 0U || port_u > 65535U) {
        return;
    }
    present_pin_join_dialog(v, name, host, (uint16_t)port_u);
}

static void on_manual_pin_pair_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    present_pin_join_dialog((scratch_settings_view_t *)user_data, NULL, NULL, 0U);
}

/* =========================== QR & URI Pairing Dialogs =========================== */

typedef struct {
    GWeakRef parent_ref;
    scratch_settings_view_t *view;
    AdwDialog *dlg;
    bool is_qr_mode;
    GtkWidget *qr_box;
    GtkWidget *qr_area;
    GtkWidget *countdown_label;
    GtkWidget *copy_btn;
    GtkWidget *regen_btn;
    GtkWidget *conn_box;
    GtkWidget *sas_box;
    GtkWidget *sas_peer_label;
    GtkWidget *sas_words_label;
    GtkWidget *status_label;
    uint8_t *qr_matrix;
    size_t qr_matrix_len;
    uint32_t qr_size;
    char cached_uri[1024];
    bool succeeded;
    guint poll_timer_id;
    guint dismiss_timer_id;
} qr_uri_ctx_t;

static gboolean on_qr_uri_autodismiss(gpointer user_data) {
    qr_uri_ctx_t *ctx = (qr_uri_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    ctx->dismiss_timer_id = 0U;
    adw_dialog_close(ctx->dlg);
    return G_SOURCE_REMOVE;
}

static void on_qr_dialog_draw(
    GtkDrawingArea *area,
    cairo_t *cr,
    int width,
    int height,
    gpointer user_data
) {
    (void)area;
    const qr_uri_ctx_t *ctx = (const qr_uri_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(cr != NULL);

    /* ALWAYS pure #FFFFFF quiet zone even in OLED Black dark mode. */
    cairo_set_source_rgb(cr, 1.0, 1.0, 1.0);
    cairo_rectangle(cr, 0.0, 0.0, (double)width, (double)height);
    cairo_fill(cr);

    if (ctx->qr_matrix == NULL || ctx->qr_size == 0U || ctx->qr_size > SCRATCH_QR_MAX_DIM) {
        return;
    }
    const uint32_t total_mod = ctx->qr_size + (SCRATCH_QR_QUIET_MODULES * 2U);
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
    for (uint32_t y = 0U; y < ctx->qr_size; ++y) {
        for (uint32_t x = 0U; x < ctx->qr_size; ++x) {
            const size_t idx = ((size_t)y * (size_t)ctx->qr_size) + (size_t)x;
            if (idx < ctx->qr_matrix_len && ctx->qr_matrix[idx] != 0U) {
                cairo_rectangle(cr, ox + ((double)x * cell), oy + ((double)y * cell), cell, cell);
            }
        }
    }
    cairo_fill(cr);
}

static void qr_dialog_update_matrix(qr_uri_ctx_t *ctx, const char *uri) {
    assert(ctx != NULL);
    assert(uri != NULL);

    if (strncmp(ctx->cached_uri, uri, sizeof(ctx->cached_uri)) == 0 && ctx->qr_matrix != NULL) {
        return;
    }
    if (ctx->qr_matrix != NULL) {
        scratchsync_free_bytes(ctx->qr_matrix, ctx->qr_matrix_len);
        ctx->qr_matrix = NULL;
        ctx->qr_matrix_len = 0U;
        ctx->qr_size = 0U;
    }
    (void)snprintf(ctx->cached_uri, sizeof(ctx->cached_uri), "%s", uri);
    if (uri[0] != '\0') {
        ctx->qr_matrix = scratchsync_qr_matrix(
            (const uint8_t *)uri,
            strlen(uri),
            &ctx->qr_size,
            &ctx->qr_matrix_len
        );
    }
    if (ctx->qr_area != NULL) {
        gtk_widget_queue_draw(ctx->qr_area);
    }
}

static void qr_uri_apply_views(qr_uri_ctx_t *ctx, const scratch_pairing_info_t *pi) {
    assert(ctx != NULL);
    assert(pi != NULL);

    const gboolean show_sas = (pi->active && pi->awaiting_sas_confirm) ? TRUE : FALSE;
    const gboolean show_qr = (ctx->is_qr_mode && pi->active && pi->is_responder && !pi->awaiting_sas_confirm) ? TRUE : FALSE;
    const gboolean show_conn = (!ctx->is_qr_mode && pi->active && !pi->awaiting_sas_confirm) ? TRUE : FALSE;

    if (ctx->qr_box != NULL) {
        gtk_widget_set_visible(ctx->qr_box, show_qr);
    }
    if (ctx->conn_box != NULL) {
        gtk_widget_set_visible(ctx->conn_box, show_conn);
    }
    gtk_widget_set_visible(ctx->sas_box, show_sas);

    if (show_qr != FALSE) {
        qr_dialog_update_matrix(ctx, pi->uri);
        const time_t now_raw = time(NULL);
        const uint64_t now = (now_raw > 0) ? (uint64_t)now_raw : 0U;
        const uint64_t rem = (pi->expires_unix > now) ? (pi->expires_unix - now) : 0U;
        if (rem == 0U) {
            gtk_label_set_text(GTK_LABEL(ctx->countdown_label), "Code expired — click Regenerate");
            gtk_widget_set_sensitive(ctx->copy_btn, FALSE);
        } else {
            char cd[64];
            (void)snprintf(cd, sizeof(cd), "Expires in %llus", (unsigned long long)rem);
            gtk_label_set_text(GTK_LABEL(ctx->countdown_label), cd);
            gtk_widget_set_sensitive(ctx->copy_btn, TRUE);
        }
    }
    if (show_sas != FALSE) {
        char hdr[192];
        (void)snprintf(
            hdr,
            sizeof(hdr),
            "Verify 6-word code with %s (%.12s…):",
            pi->remote_name[0] != '\0' ? pi->remote_name : "remote device",
            pi->remote_peer_id
        );
        gtk_label_set_text(GTK_LABEL(ctx->sas_peer_label), hdr);
        gtk_label_set_text(GTK_LABEL(ctx->sas_words_label), pi->sas_words);
    }
}

static gboolean on_qr_uri_poll(gpointer user_data) {
    qr_uri_ctx_t *ctx = (qr_uri_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->status_label != NULL);

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg == NULL || ctx->view == NULL || ctx->view->sync_net == NULL) {
        if (parent_dlg != NULL) {
            g_object_unref(parent_dlg);
        }
        ctx->poll_timer_id = 0U;
        return G_SOURCE_REMOVE;
    }
    scratch_settings_view_t *v = ctx->view;

    scratch_pairing_info_t pi;
    memset(&pi, 0, sizeof(pi));
    scratch_sync_net_get_pairing_info(v->sync_net, &pi);
    qr_uri_apply_views(ctx, &pi);

    if (pi.completed) {
        ctx->succeeded = true;
        ctx->poll_timer_id = 0U;
        gtk_label_set_text(GTK_LABEL(ctx->status_label), "✓ Paired & synced!");
        gtk_widget_add_css_class(ctx->status_label, "scratch-pin-success");
        gtk_widget_set_visible(ctx->status_label, TRUE);
        scratch_ui_settings_refresh_sync(v);
        ctx->dismiss_timer_id = g_timeout_add(SCRATCH_PIN_DISMISS_MS, on_qr_uri_autodismiss, ctx);
        g_object_unref(parent_dlg);
        return G_SOURCE_REMOVE;
    }
    if (pi.failed) {
        gtk_label_set_text(
            GTK_LABEL(ctx->status_label),
            pi.error_msg[0] != '\0' ? pi.error_msg : "Pairing failed or cancelled."
        );
        gtk_widget_set_visible(ctx->status_label, TRUE);
    } else {
        gtk_widget_set_visible(ctx->status_label, FALSE);
    }

    g_object_unref(parent_dlg);
    return G_SOURCE_CONTINUE;
}

static void on_qr_copy_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    qr_uri_ctx_t *ctx = (qr_uri_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    if (ctx->cached_uri[0] == '\0') {
        return;
    }
    GdkDisplay *disp = gtk_widget_get_display(GTK_WIDGET(ctx->dlg));
    if (disp != NULL) {
        gdk_clipboard_set_text(gdk_display_get_clipboard(disp), ctx->cached_uri);
    }
    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg != NULL) {
        if (ctx->view != NULL) {
            emit_toast(&ctx->view->cbs, "Pairing code copied");
        }
        g_object_unref(parent_dlg);
    }
}

static void on_qr_regen_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    qr_uri_ctx_t *ctx = (qr_uri_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg != NULL) {
        if (ctx->view != NULL && ctx->view->sync_net != NULL) {
            (void)scratch_sync_net_begin_pair_responder(ctx->view->sync_net);
            (void)on_qr_uri_poll(ctx);
        }
        g_object_unref(parent_dlg);
    }
}

static void on_qr_sas_trust_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    qr_uri_ctx_t *ctx = (qr_uri_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg != NULL) {
        if (ctx->view != NULL && ctx->view->sync_net != NULL) {
            (void)scratch_sync_net_confirm_pair_sas(ctx->view->sync_net, true);
        }
        g_object_unref(parent_dlg);
    }
}

static void on_qr_sas_cancel_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    qr_uri_ctx_t *ctx = (qr_uri_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);
    adw_dialog_close(ctx->dlg);
}

static void on_qr_uri_closed(AdwDialog *dlg, gpointer user_data) {
    (void)dlg;
    qr_uri_ctx_t *ctx = (qr_uri_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(sizeof(*ctx) > 0U);

    if (ctx->poll_timer_id != 0U) {
        g_source_remove(ctx->poll_timer_id);
        ctx->poll_timer_id = 0U;
    }
    if (ctx->dismiss_timer_id != 0U) {
        g_source_remove(ctx->dismiss_timer_id);
        ctx->dismiss_timer_id = 0U;
    }
    if (ctx->qr_area != NULL) {
        gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(ctx->qr_area), NULL, NULL, NULL);
        ctx->qr_area = NULL;
    }
    if (ctx->qr_matrix != NULL) {
        scratchsync_free_bytes(ctx->qr_matrix, ctx->qr_matrix_len);
        ctx->qr_matrix = NULL;
        ctx->qr_matrix_len = 0U;
    }

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->parent_ref);
    if (parent_dlg != NULL) {
        if (!ctx->succeeded && ctx->view != NULL && ctx->view->sync_net != NULL) {
            scratch_sync_net_cancel_pair(ctx->view->sync_net);
        }
        if (ctx->view != NULL) {
            scratch_ui_settings_refresh_sync(ctx->view);
        }
        g_object_unref(parent_dlg);
    }
    g_weak_ref_clear(&ctx->parent_ref);
    free(ctx);
}

static GtkWidget *build_qr_dialog_qr_box(qr_uri_ctx_t *ctx) {
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    ctx->qr_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_halign(ctx->qr_box, GTK_ALIGN_CENTER);

    ctx->qr_area = gtk_drawing_area_new();
    gtk_drawing_area_set_content_width(GTK_DRAWING_AREA(ctx->qr_area), 220);
    gtk_drawing_area_set_content_height(GTK_DRAWING_AREA(ctx->qr_area), 220);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(ctx->qr_area), on_qr_dialog_draw, ctx, NULL);

    ctx->countdown_label = gtk_label_new("");
    gtk_widget_add_css_class(ctx->countdown_label, "caption");
    gtk_widget_add_css_class(ctx->countdown_label, "numeric");

    GtkWidget *btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(btns, GTK_ALIGN_CENTER);
    ctx->copy_btn = gtk_button_new_with_label("Copy Pairing Code");
    g_signal_connect(ctx->copy_btn, "clicked", G_CALLBACK(on_qr_copy_clicked), ctx);
    ctx->regen_btn = gtk_button_new_with_label("Regenerate");
    g_signal_connect(ctx->regen_btn, "clicked", G_CALLBACK(on_qr_regen_clicked), ctx);
    gtk_box_append(GTK_BOX(btns), ctx->copy_btn);
    gtk_box_append(GTK_BOX(btns), ctx->regen_btn);

    gtk_box_append(GTK_BOX(ctx->qr_box), ctx->qr_area);
    gtk_box_append(GTK_BOX(ctx->qr_box), ctx->countdown_label);
    gtk_box_append(GTK_BOX(ctx->qr_box), btns);
    return ctx->qr_box;
}

static GtkWidget *build_qr_dialog_sas_box(qr_uri_ctx_t *ctx) {
    assert(ctx != NULL);
    assert(ctx->dlg != NULL);

    ctx->sas_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_visible(ctx->sas_box, FALSE);
    ctx->sas_peer_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(ctx->sas_peer_label), TRUE);
    gtk_label_set_justify(GTK_LABEL(ctx->sas_peer_label), GTK_JUSTIFY_CENTER);
    ctx->sas_words_label = gtk_label_new("");
    gtk_widget_add_css_class(ctx->sas_words_label, "title-3");
    gtk_widget_add_css_class(ctx->sas_words_label, "monospace");
    gtk_label_set_wrap(GTK_LABEL(ctx->sas_words_label), TRUE);
    gtk_label_set_justify(GTK_LABEL(ctx->sas_words_label), GTK_JUSTIFY_CENTER);

    GtkWidget *sas_btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_halign(sas_btns, GTK_ALIGN_CENTER);
    GtkWidget *trust_btn = gtk_button_new_with_label("Words Match — Trust");
    gtk_widget_add_css_class(trust_btn, "suggested-action");
    g_signal_connect(trust_btn, "clicked", G_CALLBACK(on_qr_sas_trust_clicked), ctx);
    GtkWidget *cancel_btn = gtk_button_new_with_label("Cancel");
    gtk_widget_add_css_class(cancel_btn, "destructive-action");
    g_signal_connect(cancel_btn, "clicked", G_CALLBACK(on_qr_sas_cancel_clicked), ctx);
    gtk_box_append(GTK_BOX(sas_btns), trust_btn);
    gtk_box_append(GTK_BOX(sas_btns), cancel_btn);

    gtk_box_append(GTK_BOX(ctx->sas_box), ctx->sas_peer_label);
    gtk_box_append(GTK_BOX(ctx->sas_box), ctx->sas_words_label);
    gtk_box_append(GTK_BOX(ctx->sas_box), sas_btns);
    return ctx->sas_box;
}

static void present_qr_or_uri_dialog(scratch_settings_view_t *v, bool is_qr_mode) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    qr_uri_ctx_t *ctx = (qr_uri_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return;
    }
    g_weak_ref_init(&ctx->parent_ref, v->dialog);
    ctx->view = v;
    ctx->is_qr_mode = is_qr_mode;

    ctx->dlg = adw_dialog_new();
    adw_dialog_set_title(ctx->dlg, is_qr_mode ? "Pair via QR Code" : "Pair via URI");
    adw_dialog_set_content_width(ctx->dlg, 380);
    adw_dialog_set_content_height(ctx->dlg, is_qr_mode ? 480 : 320);

    GtkWidget *tv = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(tv), adw_header_bar_new());

    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_top(root, 18);
    gtk_widget_set_margin_bottom(root, 20);
    gtk_widget_set_margin_start(root, 20);
    gtk_widget_set_margin_end(root, 20);
    gtk_widget_set_valign(root, GTK_ALIGN_CENTER);

    if (is_qr_mode) {
        gtk_box_append(GTK_BOX(root), build_qr_dialog_qr_box(ctx));
    } else {
        ctx->conn_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
        gtk_widget_set_halign(ctx->conn_box, GTK_ALIGN_CENTER);
        GtkWidget *clbl = gtk_label_new("Connecting to peer…");
        gtk_widget_add_css_class(clbl, "heading");
        gtk_box_append(GTK_BOX(ctx->conn_box), clbl);
        gtk_box_append(GTK_BOX(root), ctx->conn_box);
    }

    ctx->status_label = gtk_label_new("");
    gtk_label_set_wrap(GTK_LABEL(ctx->status_label), TRUE);
    gtk_label_set_justify(GTK_LABEL(ctx->status_label), GTK_JUSTIFY_CENTER);
    gtk_widget_set_visible(ctx->status_label, FALSE);

    gtk_box_append(GTK_BOX(root), build_qr_dialog_sas_box(ctx));
    gtk_box_append(GTK_BOX(root), ctx->status_label);

    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(tv), root);
    adw_dialog_set_child(ctx->dlg, tv);

    (void)on_qr_uri_poll(ctx);
    ctx->poll_timer_id = g_timeout_add(SCRATCH_PIN_POLL_MS, on_qr_uri_poll, ctx);
    g_signal_connect(ctx->dlg, "closed", G_CALLBACK(on_qr_uri_closed), ctx);
    adw_dialog_present(ctx->dlg, GTK_WIDGET(v->dialog));
}

static void on_show_qr_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->dialog != NULL);

    if (v->sync_net == NULL) {
        return;
    }
    ensure_sync_enabled(v);
    if (!scratch_sync_net_begin_pair_responder(v->sync_net)) {
        emit_toast(&v->cbs, "Couldn't generate QR code");
        return;
    }
    present_qr_or_uri_dialog(v, true);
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
    ensure_sync_enabled(v);
    if (!scratch_sync_net_begin_pair_initiator(v->sync_net, uri)) {
        emit_toast(&v->cbs, "Invalid pairing URI or failed to connect");
        return;
    }
    present_qr_or_uri_dialog(v, false);
}

/* =========================== Paired Devices: Safety Words, Endpoints, Unpair =========================== */

static void on_peer_safety_words_clicked(GtkButton *btn, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(btn != NULL);

    const char *peer_id = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-id");
    const char *peer_name = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-name");
    if (peer_id == NULL || v->sync_net == NULL || v->dialog == NULL) {
        return;
    }

    char words[128];
    memset(words, 0, sizeof(words));
    if (!scratch_sync_net_peer_safety_words(v->sync_net, peer_id, words, sizeof(words)) || words[0] == '\0') {
        emit_toast(&v->cbs, "Couldn't compute safety words for this device");
        return;
    }

    char body[256];
    (void)snprintf(
        body,
        sizeof(body),
        "Compare these 6 safety words with \"%s\" to verify your end-to-end encryption identity.",
        (peer_name != NULL && peer_name[0] != '\0') ? peer_name : "Paired Device"
    );

    AdwDialog *dlg = adw_alert_dialog_new("Safety Words", body);
    GtkWidget *wlbl = gtk_label_new(words);
    gtk_widget_add_css_class(wlbl, "title-3");
    gtk_widget_add_css_class(wlbl, "monospace");
    gtk_label_set_wrap(GTK_LABEL(wlbl), TRUE);
    gtk_label_set_justify(GTK_LABEL(wlbl), GTK_JUSTIFY_CENTER);
    gtk_label_set_selectable(GTK_LABEL(wlbl), TRUE);
    adw_alert_dialog_set_extra_child(ADW_ALERT_DIALOG(dlg), wlbl);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dlg), "ok", "Done", NULL);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dlg), "ok");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dlg), "ok");
    adw_dialog_present(dlg, GTK_WIDGET(v->dialog));
}

typedef struct {
    GWeakRef dialog_ref;
    scratch_settings_view_t *view;
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    GtkWidget *entry;
} add_endpoint_ctx_t;

static void add_endpoint_ctx_free(gpointer data, GClosure *closure) {
    (void)closure;
    add_endpoint_ctx_t *ctx = (add_endpoint_ctx_t *)data;
    if (ctx == NULL) {
        return;
    }
    assert(ctx != NULL);
    assert(sizeof(*ctx) > 0U);

    g_weak_ref_clear(&ctx->dialog_ref);
    free(ctx);
}

static void on_add_endpoint_response(AdwAlertDialog *dlg, const char *response, gpointer user_data) {
    (void)dlg;
    add_endpoint_ctx_t *ctx = (add_endpoint_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->entry != NULL);

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->dialog_ref);
    if (parent_dlg == NULL) {
        return;
    }
    scratch_settings_view_t *v = ctx->view;
    if (v != NULL && response != NULL && strcmp(response, "add") == 0 && v->sync_net != NULL) {
        const char *ep = gtk_editable_get_text(GTK_EDITABLE(ctx->entry));
        if (ep != NULL && ep[0] != '\0') {
            if (scratch_sync_net_add_peer_endpoint(v->sync_net, ctx->peer_id, ep)) {
                emit_toast(&v->cbs, "Remote endpoint added");
                scratch_ui_settings_refresh_sync(v);
            } else {
                emit_toast(&v->cbs, "Invalid endpoint (use host:port)");
            }
        }
    }
    g_object_unref(parent_dlg);
}

static void on_peer_add_endpoint_clicked(GtkButton *btn, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(btn != NULL);

    const char *peer_id = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-id");
    const char *cur_ep = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-ep");
    if (peer_id == NULL || v->dialog == NULL) {
        return;
    }
    add_endpoint_ctx_t *ctx = (add_endpoint_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return;
    }
    g_weak_ref_init(&ctx->dialog_ref, v->dialog);
    ctx->view = v;
    (void)snprintf(ctx->peer_id, sizeof(ctx->peer_id), "%s", peer_id);

    char body[256];
    if (cur_ep != NULL && cur_ep[0] != '\0') {
        (void)snprintf(
            body,
            sizeof(body),
            "Current address: %s\nAdd a Tailscale, WireGuard, IPv6, or LAN address (host:port).",
            cur_ep
        );
    } else {
        (void)snprintf(
            body,
            sizeof(body),
            "Add a Tailscale, WireGuard, IPv6, or LAN address (host:port or [ipv6]:port)."
        );
    }

    AdwDialog *dlg = adw_alert_dialog_new("Remote Endpoints", body);
    ctx->entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(ctx->entry), "100.64.0.12:41820");
    adw_alert_dialog_set_extra_child(ADW_ALERT_DIALOG(dlg), ctx->entry);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dlg), "cancel", "Cancel", "add", "Add Endpoint", NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dlg), "add", ADW_RESPONSE_SUGGESTED);
    g_signal_connect_data(
        dlg,
        "response",
        G_CALLBACK(on_add_endpoint_response),
        ctx,
        add_endpoint_ctx_free,
        (GConnectFlags)0
    );
    adw_dialog_present(dlg, GTK_WIDGET(v->dialog));
}

typedef struct {
    GWeakRef dialog_ref;
    scratch_settings_view_t *view;
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
} unpair_confirm_ctx_t;

static void unpair_confirm_ctx_free(gpointer data, GClosure *closure) {
    (void)closure;
    unpair_confirm_ctx_t *ctx = (unpair_confirm_ctx_t *)data;
    if (ctx == NULL) {
        return;
    }
    assert(ctx != NULL);
    assert(sizeof(*ctx) > 0U);

    g_weak_ref_clear(&ctx->dialog_ref);
    free(ctx);
}

static void on_unpair_confirm_response(AdwAlertDialog *dlg, const char *response, gpointer user_data) {
    (void)dlg;
    unpair_confirm_ctx_t *ctx = (unpair_confirm_ctx_t *)user_data;
    assert(ctx != NULL);
    assert(ctx->peer_id[0] != '\0');

    AdwDialog *parent_dlg = (AdwDialog *)g_weak_ref_get(&ctx->dialog_ref);
    if (parent_dlg == NULL) {
        return;
    }
    scratch_settings_view_t *v = ctx->view;
    if (v != NULL && response != NULL && strcmp(response, "unpair") == 0 && v->sync_net != NULL) {
        if (scratch_sync_net_unpair_peer(v->sync_net, ctx->peer_id)) {
            emit_toast(&v->cbs, "Device unpaired");
            scratch_ui_settings_refresh_sync(v);
        }
    }
    g_object_unref(parent_dlg);
}

static void on_peer_unpair_clicked(GtkButton *btn, gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(btn != NULL);

    const char *peer_id = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-id");
    const char *peer_name = (const char *)g_object_get_data(G_OBJECT(btn), "scratch-peer-name");
    if (peer_id == NULL || v->sync_net == NULL || v->dialog == NULL) {
        return;
    }

    unpair_confirm_ctx_t *ctx = (unpair_confirm_ctx_t *)calloc(1U, sizeof(*ctx));
    if (ctx == NULL) {
        return;
    }
    g_weak_ref_init(&ctx->dialog_ref, v->dialog);
    ctx->view = v;
    (void)snprintf(ctx->peer_id, sizeof(ctx->peer_id), "%s", peer_id);

    char body[256];
    (void)snprintf(
        body,
        sizeof(body),
        "Remove \"%s\" from paired devices? You will need to pair again to resume encrypted sync.",
        (peer_name != NULL && peer_name[0] != '\0') ? peer_name : "Unnamed Device"
    );

    AdwDialog *dlg = adw_alert_dialog_new("Unpair Device?", body);
    adw_alert_dialog_add_responses(ADW_ALERT_DIALOG(dlg), "cancel", "Cancel", "unpair", "Unpair", NULL);
    adw_alert_dialog_set_response_appearance(ADW_ALERT_DIALOG(dlg), "unpair", ADW_RESPONSE_DESTRUCTIVE);
    adw_alert_dialog_set_default_response(ADW_ALERT_DIALOG(dlg), "cancel");
    adw_alert_dialog_set_close_response(ADW_ALERT_DIALOG(dlg), "cancel");
    g_signal_connect_data(
        dlg,
        "response",
        G_CALLBACK(on_unpair_confirm_response),
        ctx,
        unpair_confirm_ctx_free,
        (GConnectFlags)0
    );
    adw_dialog_present(dlg, GTK_WIDGET(v->dialog));
}

/* =========================== Dynamic Nearby & Paired Lists =========================== */

static bool nearby_lists_equal(
    const scratch_nearby_peer_t *a,
    size_t a_count,
    const scratch_nearby_peer_t *b,
    size_t b_count
) {
    assert(a != NULL || a_count == 0U);
    assert(b != NULL || b_count == 0U);

    if (a_count != b_count) {
        return false;
    }
    for (size_t i = 0U; i < a_count && i < SCRATCH_NEARBY_MAX_PEERS; ++i) {
        if (a[i].port != b[i].port
            || a[i].ready_to_pair != b[i].ready_to_pair
            || strcmp(a[i].peer_id, b[i].peer_id) != 0
            || strcmp(a[i].name, b[i].name) != 0
            || strcmp(a[i].host, b[i].host) != 0) {
            return false;
        }
    }
    return true;
}

static GtkWidget *make_nearby_row(scratch_settings_view_t *v, const scratch_nearby_peer_t *peer) {
    assert(v != NULL);
    assert(peer != NULL);

    const char *disp_name = (peer->name[0] != '\0') ? peer->name : "Nearby Device";
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), disp_name);
    adw_action_row_set_subtitle(
        ADW_ACTION_ROW(row),
        peer->ready_to_pair ? "Ready to pair" : "Nearby on Wi-Fi"
    );

    GtkWidget *pair_btn = gtk_button_new_with_label("Pair");
    gtk_widget_set_valign(pair_btn, GTK_ALIGN_CENTER);
    if (peer->ready_to_pair) {
        gtk_widget_add_css_class(pair_btn, "suggested-action");
    }
    g_object_set_data_full(G_OBJECT(pair_btn), "scratch-nearby-host", g_strdup(peer->host), g_free);
    g_object_set_data_full(G_OBJECT(pair_btn), "scratch-nearby-name", g_strdup(disp_name), g_free);
    g_object_set_data(G_OBJECT(pair_btn), "scratch-nearby-port", GUINT_TO_POINTER((guint)peer->port));
    g_signal_connect(pair_btn, "clicked", G_CALLBACK(on_nearby_pair_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), pair_btn);
    return row;
}

static void refresh_nearby_group(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->nearby_group != NULL);

    scratch_nearby_peer_t peers[SCRATCH_NEARBY_MAX_PEERS];
    memset(peers, 0, sizeof(peers));
    const size_t count = (v->sync_net != NULL)
        ? scratch_sync_net_list_nearby_peers(v->sync_net, peers, SCRATCH_NEARBY_MAX_PEERS)
        : 0U;

    if (v->nearby_initialized && nearby_lists_equal(peers, count, v->last_nearby, v->last_nearby_count)) {
        return;
    }

    for (size_t i = 0U; i < v->nearby_row_count; ++i) {
        if (v->nearby_rows[i] != NULL) {
            adw_preferences_group_remove(ADW_PREFERENCES_GROUP(v->nearby_group), v->nearby_rows[i]);
            v->nearby_rows[i] = NULL;
        }
    }
    v->nearby_row_count = 0U;

    v->nearby_initialized = true;
    v->last_nearby_count = (count <= SCRATCH_NEARBY_MAX_PEERS) ? count : SCRATCH_NEARBY_MAX_PEERS;
    if (v->last_nearby_count > 0U) {
        memcpy(v->last_nearby, peers, v->last_nearby_count * sizeof(peers[0]));
    }

    if (v->last_nearby_count == 0U) {
        GtkWidget *empty = adw_action_row_new();
        adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(empty), FALSE);
        adw_preferences_row_set_title(ADW_PREFERENCES_ROW(empty), "No nearby devices");
        adw_action_row_set_subtitle(
            ADW_ACTION_ROW(empty),
            "Open Settings → Peer Sync on your other device on the same Wi-Fi."
        );
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(v->nearby_group), empty);
        v->nearby_rows[v->nearby_row_count++] = empty;
        return;
    }

    for (size_t i = 0U; i < v->last_nearby_count && v->nearby_row_count < SCRATCH_NEARBY_MAX_PEERS; ++i) {
        GtkWidget *row = make_nearby_row(v, &peers[i]);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(v->nearby_group), row);
        v->nearby_rows[v->nearby_row_count++] = row;
    }
}

static gboolean on_nearby_poll_tick(gpointer user_data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(v->nearby_group != NULL);

    refresh_nearby_group(v);
    return G_SOURCE_CONTINUE;
}

static GtkWidget *make_peer_row(scratch_settings_view_t *v, const scratch_peer_record_t *peer) {
    assert(v != NULL);
    assert(peer != NULL);

    const char *disp_name = (peer->name[0] != '\0') ? peer->name : "Unnamed Device";
    GtkWidget *row = adw_action_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(row), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(row), disp_name);

    char sub[64];
    format_relative_sync_time(peer->last_seen_unix, sub, sizeof(sub));
    adw_action_row_set_subtitle(ADW_ACTION_ROW(row), sub);

    GtkWidget *btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_valign(btns, GTK_ALIGN_CENTER);

    GtkWidget *sw_btn = gtk_button_new_with_label("Safety Words");
    gtk_widget_set_tooltip_text(sw_btn, "Verify 6-word encryption identity");
    g_object_set_data_full(G_OBJECT(sw_btn), "scratch-peer-id", g_strdup(peer->peer_id), g_free);
    g_object_set_data_full(G_OBJECT(sw_btn), "scratch-peer-name", g_strdup(disp_name), g_free);
    g_signal_connect(sw_btn, "clicked", G_CALLBACK(on_peer_safety_words_clicked), v);

    GtkWidget *ep_btn = gtk_button_new_with_label("Endpoints");
    gtk_widget_set_tooltip_text(ep_btn, "Add direct remote address (Tailscale / host:port)");
    const char *ep0 = (peer->endpoint_count > 0U) ? peer->endpoints[0] : "";
    g_object_set_data_full(G_OBJECT(ep_btn), "scratch-peer-id", g_strdup(peer->peer_id), g_free);
    g_object_set_data_full(G_OBJECT(ep_btn), "scratch-peer-ep", g_strdup(ep0), g_free);
    g_signal_connect(ep_btn, "clicked", G_CALLBACK(on_peer_add_endpoint_clicked), v);

    GtkWidget *rm_btn = gtk_button_new_with_label("Unpair");
    gtk_widget_add_css_class(rm_btn, "destructive-action");
    g_object_set_data_full(G_OBJECT(rm_btn), "scratch-peer-id", g_strdup(peer->peer_id), g_free);
    g_object_set_data_full(G_OBJECT(rm_btn), "scratch-peer-name", g_strdup(disp_name), g_free);
    g_signal_connect(rm_btn, "clicked", G_CALLBACK(on_peer_unpair_clicked), v);

    gtk_box_append(GTK_BOX(btns), sw_btn);
    gtk_box_append(GTK_BOX(btns), ep_btn);
    gtk_box_append(GTK_BOX(btns), rm_btn);
    adw_action_row_add_suffix(ADW_ACTION_ROW(row), btns);
    return row;
}

static size_t rebuild_peers_group(scratch_settings_view_t *v) {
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
        adw_action_row_set_subtitle(
            ADW_ACTION_ROW(empty),
            "Click Pair a Device above to connect your iPhone, iPad, or another computer."
        );
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(v->peers_group), empty);
        v->peer_rows[v->peer_row_count++] = empty;
        return 0U;
    }

    for (size_t i = 0U; i < count && v->peer_row_count < SCRATCHSYNC_MAX_PEERS; ++i) {
        GtkWidget *row = make_peer_row(v, &peers[i]);
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(v->peers_group), row);
        v->peer_rows[v->peer_row_count++] = row;
    }
    return count;
}

static void update_sync_status_row(
    scratch_settings_view_t *v,
    const scratch_sync_status_info_t *st
) {
    assert(v != NULL);
    assert(st != NULL);

    char title[96];
    char sub[192];
    if (!st->enabled) {
        (void)snprintf(title, sizeof(title), "Peer Sync is off");
        (void)snprintf(sub, sizeof(sub), "Turn on to sync directly with your paired devices");
    } else if (st->state == SCRATCH_SYNC_STATE_SYNCING) {
        (void)snprintf(title, sizeof(title), "Syncing…");
        (void)snprintf(sub, sizeof(sub), "Exchanging encrypted updates");
    } else if (st->state == SCRATCH_SYNC_STATE_CONFLICT) {
        (void)snprintf(title, sizeof(title), "Review copy saved");
        (void)snprintf(sub, sizeof(sub), "Saved alternate copy in Archives — open Archives from *scratch* menu");
    } else if (st->state == SCRATCH_SYNC_STATE_ERROR) {
        (void)snprintf(title, sizeof(title), "Offline — edits queued");
        (void)snprintf(
            sub,
            sizeof(sub),
            "%s",
            st->last_error[0] != '\0' ? st->last_error : "Edits will sync automatically when reconnected"
        );
    } else if (st->peer_count == 0U) {
        (void)snprintf(title, sizeof(title), "Ready to pair");
        (void)snprintf(sub, sizeof(sub), "Pair your iPhone, iPad, or another computer below");
    } else if (st->state == SCRATCH_SYNC_STATE_SYNCED || st->last_sync_unix > 0U) {
        format_relative_sync_time(st->last_sync_unix, title, sizeof(title));
        (void)snprintf(
            sub,
            sizeof(sub),
            st->peer_count == 1U ? "1 paired device" : "%zu paired devices",
            st->peer_count
        );
    } else if (st->state == SCRATCH_SYNC_STATE_LISTENING) {
        (void)snprintf(title, sizeof(title), "Ready to sync");
        (void)snprintf(
            sub,
            sizeof(sub),
            st->peer_count == 1U ? "Waiting for 1 paired device" : "Waiting for %zu paired devices",
            st->peer_count
        );
    } else {
        (void)snprintf(title, sizeof(title), "Offline — edits queued");
        (void)snprintf(sub, sizeof(sub), "Changes will sync automatically when reconnected");
    }

    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(v->sync_status_row), title);
    adw_action_row_set_subtitle(ADW_ACTION_ROW(v->sync_status_row), sub);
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

    update_sync_status_row(view, &st);

    if (view->mdns_switch != NULL) {
        adw_action_row_set_subtitle(
            ADW_ACTION_ROW(view->mdns_switch),
            st.mdns_fallback_active
                ? "Discover devices on local Wi-Fi (using built-in mDNS fallback)"
                : "Discover devices automatically on local Wi-Fi"
        );
    }
    if (view->device_id_row != NULL) {
        (void)snprintf(
            view->cached_local_peer_id,
            sizeof(view->cached_local_peer_id),
            "%s",
            st.local_peer_id
        );
        adw_action_row_set_subtitle(
            ADW_ACTION_ROW(view->device_id_row),
            st.local_peer_id[0] != '\0' ? st.local_peer_id : "Not initialized"
        );
    }

    const size_t peer_count = rebuild_peers_group(view);
    if (view->sync_now_btn != NULL) {
        const gboolean show_sync_btn = (st.enabled && peer_count > 0U) ? TRUE : FALSE;
        gtk_widget_set_visible(view->sync_now_btn, show_sync_btn);
        if (st.state == SCRATCH_SYNC_STATE_SYNCING) {
            gtk_button_set_label(GTK_BUTTON(view->sync_now_btn), "Syncing…");
            gtk_widget_set_sensitive(view->sync_now_btn, FALSE);
        } else {
            gtk_button_set_label(GTK_BUTTON(view->sync_now_btn), "Sync Now");
            gtk_widget_set_sensitive(view->sync_now_btn, show_sync_btn);
        }
    }

    refresh_nearby_group(view);
}

void scratch_ui_settings_select_page(scratch_settings_view_t *view, const char *page_name) {
    if (view == NULL || view->dialog == NULL || page_name == NULL || page_name[0] == '\0') {
        return;
    }
    assert(view != NULL);
    assert(view->dialog != NULL);
    adw_preferences_dialog_set_visible_page_name(ADW_PREFERENCES_DIALOG(view->dialog), page_name);
}

void scratch_ui_settings_force_close(scratch_settings_view_t *view) {
    if (view == NULL) {
        return;
    }
    assert(view != NULL);
    assert(sizeof(*view) > 0U);

    if (view->nearby_timer_id != 0U) {
        g_source_remove(view->nearby_timer_id);
        view->nearby_timer_id = 0U;
    }
    view->sync_net = NULL;
    view->hotkey = NULL;
    memset(&view->cbs, 0, sizeof(view->cbs));

    if (view->dialog != NULL) {
        AdwDialog *dlg = view->dialog;
        view->dialog = NULL;
        adw_dialog_force_close(dlg);
    }
}

/* =========================== Row Helpers =========================== */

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

/* =========================== Page Builders =========================== */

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

static GtkWidget *build_sync_remote_expander(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *exp = adw_expander_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(exp), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(exp), "Remote or Manual Pairing");
    adw_expander_row_set_subtitle(ADW_EXPANDER_ROW(exp), "QR code, pairing URI, or Tailscale/WAN address");
    adw_expander_row_set_expanded(ADW_EXPANDER_ROW(exp), FALSE);

    GtkWidget *qr_row = make_action_row("Show QR Code", "Scan with iOS or another desktop (2 min TTL)");
    GtkWidget *qr_btn = gtk_button_new_with_label("Show QR");
    gtk_widget_set_valign(qr_btn, GTK_ALIGN_CENTER);
    g_signal_connect(qr_btn, "clicked", G_CALLBACK(on_show_qr_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(qr_row), qr_btn);

    v->pair_uri_entry = make_entry_row("Pair via URI", NULL, false);
    GtkWidget *conn_btn = gtk_button_new_with_label("Connect");
    gtk_widget_set_valign(conn_btn, GTK_ALIGN_CENTER);
    g_signal_connect(conn_btn, "clicked", G_CALLBACK(on_pair_uri_connect_clicked), v);
    adw_entry_row_add_suffix(ADW_ENTRY_ROW(v->pair_uri_entry), conn_btn);

    GtkWidget *man_row = make_action_row(
        "Pair by Address & Code",
        "Enter host:port and 6-digit code over Tailscale or WAN"
    );
    GtkWidget *man_btn = gtk_button_new_with_label("Pair…");
    gtk_widget_set_valign(man_btn, GTK_ALIGN_CENTER);
    g_signal_connect(man_btn, "clicked", G_CALLBACK(on_manual_pin_pair_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(man_row), man_btn);

    adw_expander_row_add_row(ADW_EXPANDER_ROW(exp), qr_row);
    adw_expander_row_add_row(ADW_EXPANDER_ROW(exp), v->pair_uri_entry);
    adw_expander_row_add_row(ADW_EXPANDER_ROW(exp), man_row);
    return exp;
}

static GtkWidget *build_sync_advanced_expander(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *exp = adw_expander_row_new();
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(exp), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(exp), "Advanced");
    adw_expander_row_set_subtitle(ADW_EXPANDER_ROW(exp), "Discovery, Bluetooth LE, device identity, and port");
    adw_expander_row_set_expanded(ADW_EXPANDER_ROW(exp), FALSE);

    v->mdns_switch = make_switch_row(
        "LAN Discovery (mDNS)",
        "Discover devices automatically on local Wi-Fi",
        v->cfg.sync_mdns_enabled
    );
    g_signal_connect(v->mdns_switch, "notify::active", G_CALLBACK(on_sync_settings_changed), v);

    v->ble_switch = make_switch_row(
        "Bluetooth LE",
        "Direct proximity sync over BlueZ L2CAP",
        v->cfg.sync_bluetooth_enabled
    );
    g_signal_connect(v->ble_switch, "notify::active", G_CALLBACK(on_sync_settings_changed), v);

    v->dev_name_entry = make_entry_row("Device Name", v->cfg.sync_device_name, true);
    g_signal_connect(v->dev_name_entry, "apply", G_CALLBACK(on_dev_name_applied), v);

    v->port_spin = adw_spin_row_new_with_range(0.0, (double)SCRATCH_SYNC_PORT_MAX, 1.0);
    adw_preferences_row_set_use_markup(ADW_PREFERENCES_ROW(v->port_spin), FALSE);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(v->port_spin), "Listen Port (0 = Auto)");
    adw_spin_row_set_value(ADW_SPIN_ROW(v->port_spin), (double)v->cfg.sync_listen_port);
    g_signal_connect(v->port_spin, "notify::value", G_CALLBACK(on_sync_settings_changed), v);

    v->device_id_row = make_action_row("Device ID", "Not initialized");
    GtkWidget *copy_id_btn = gtk_button_new_with_label("Copy");
    gtk_widget_set_valign(copy_id_btn, GTK_ALIGN_CENTER);
    g_signal_connect(copy_id_btn, "clicked", G_CALLBACK(on_copy_device_id_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(v->device_id_row), copy_id_btn);

    adw_expander_row_add_row(ADW_EXPANDER_ROW(exp), v->mdns_switch);
    adw_expander_row_add_row(ADW_EXPANDER_ROW(exp), v->ble_switch);
    adw_expander_row_add_row(ADW_EXPANDER_ROW(exp), v->dev_name_entry);
    adw_expander_row_add_row(ADW_EXPANDER_ROW(exp), v->port_spin);
    adw_expander_row_add_row(ADW_EXPANDER_ROW(exp), v->device_id_row);
    return exp;
}

static GtkWidget *build_sync_nearby_group(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    v->nearby_group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(v->nearby_group), "Nearby");
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(v->nearby_group),
        "Pair devices on the same Wi-Fi with a 6-digit code."
    );

    GtkWidget *pair_row = make_action_row(
        "Pair a Device",
        "Show a one-time 6-digit code for your iPhone or other computer"
    );
    GtkWidget *pair_btn = gtk_button_new_with_label("Pair a Device");
    gtk_widget_add_css_class(pair_btn, "suggested-action");
    gtk_widget_set_valign(pair_btn, GTK_ALIGN_CENTER);
    g_signal_connect(pair_btn, "clicked", G_CALLBACK(on_pair_device_clicked), v);
    adw_action_row_add_suffix(ADW_ACTION_ROW(pair_row), pair_btn);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(v->nearby_group), pair_row);
    return v->nearby_group;
}

static AdwPreferencesPage *build_sync_page(scratch_settings_view_t *v) {
    assert(v != NULL);
    assert(v->dialog != NULL);

    GtkWidget *page = adw_preferences_page_new();
    adw_preferences_page_set_name(ADW_PREFERENCES_PAGE(page), "sync");
    adw_preferences_page_set_title(ADW_PREFERENCES_PAGE(page), "Peer Sync");
    adw_preferences_page_set_icon_name(ADW_PREFERENCES_PAGE(page), "network-wireless-symbolic");

    GtkWidget *top_grp = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(top_grp), "Peer Sync");
    adw_preferences_group_set_description(
        ADW_PREFERENCES_GROUP(top_grp),
        "Direct post-quantum encrypted sync (ML-KEM-1024) — no cloud servers."
    );

    v->sync_enable_switch = make_switch_row(
        "Enable Peer Sync",
        "Sync directly with your paired devices",
        v->cfg.sync_enabled
    );
    g_signal_connect(v->sync_enable_switch, "notify::active", G_CALLBACK(on_sync_settings_changed), v);

    v->sync_status_row = make_action_row("Ready to pair", NULL);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(top_grp), v->sync_enable_switch);
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(top_grp), v->sync_status_row);

    v->peers_group = adw_preferences_group_new();
    adw_preferences_group_set_title(ADW_PREFERENCES_GROUP(v->peers_group), "Paired Devices");
    v->sync_now_btn = gtk_button_new_with_label("Sync Now");
    gtk_widget_add_css_class(v->sync_now_btn, "flat");
    gtk_widget_set_valign(v->sync_now_btn, GTK_ALIGN_CENTER);
    gtk_widget_set_visible(v->sync_now_btn, FALSE);
    g_signal_connect(v->sync_now_btn, "clicked", G_CALLBACK(on_sync_now_clicked), v);
    adw_preferences_group_set_header_suffix(ADW_PREFERENCES_GROUP(v->peers_group), v->sync_now_btn);

    GtkWidget *more_grp = adw_preferences_group_new();
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(more_grp), build_sync_remote_expander(v));
    adw_preferences_group_add(ADW_PREFERENCES_GROUP(more_grp), build_sync_advanced_expander(v));

    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(top_grp));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(build_sync_nearby_group(v)));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(v->peers_group));
    adw_preferences_page_add(ADW_PREFERENCES_PAGE(page), ADW_PREFERENCES_GROUP(more_grp));
    return ADW_PREFERENCES_PAGE(page);
}

/* =========================== Settings Lifecycle =========================== */

static void settings_view_destroy_notify(gpointer data) {
    scratch_settings_view_t *v = (scratch_settings_view_t *)data;
    if (v == NULL) {
        return;
    }
    assert(v != NULL);
    assert(sizeof(*v) > 0U);

    if (v->nearby_timer_id != 0U) {
        g_source_remove(v->nearby_timer_id);
        v->nearby_timer_id = 0U;
    }
    free(v);
}

static void on_settings_dialog_closed(AdwDialog *dlg, gpointer user_data) {
    (void)dlg;
    scratch_settings_view_t *v = (scratch_settings_view_t *)user_data;
    assert(v != NULL);
    assert(sizeof(*v) > 0U);

    if (v->nearby_timer_id != 0U) {
        g_source_remove(v->nearby_timer_id);
        v->nearby_timer_id = 0U;
    }
    v->sync_net = NULL;
    v->hotkey = NULL;
    v->dialog = NULL;
    if (v->cbs.on_settings_closed != NULL) {
        void (*closed_cb)(void *) = v->cbs.on_settings_closed;
        void *ud = v->cbs.user_data;
        v->cbs.on_settings_closed = NULL;
        closed_cb(ud);
    }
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
    g_object_set_data_full(
        G_OBJECT(v->dialog),
        "scratch-settings-view",
        v,
        settings_view_destroy_notify
    );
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
    v->nearby_timer_id = g_timeout_add(SCRATCH_NEARBY_POLL_MS, on_nearby_poll_tick, v);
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
        "Snapshots are saved before clearing or restoring your buffer, and whenever a sync copy is archived."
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

static void about_add_project_links(AdwAboutDialog *dlg) {
    assert(dlg != NULL);
    assert(ADW_IS_ABOUT_DIALOG(dlg) != FALSE);

    adw_about_dialog_set_website(dlg, "https://theesfeld.net");
    adw_about_dialog_set_issue_url(dlg, "https://github.com/theesfeld/scratchbuf-linux/issues");
    adw_about_dialog_add_link(dlg, "Companion iOS / iPadOS App", "https://github.com/theesfeld/scratchbuf-ios");
    adw_about_dialog_add_link(dlg, "Website (theesfeld.net)", "https://theesfeld.net");
    adw_about_dialog_add_link(dlg, "Linux Source (GitHub)", "https://github.com/theesfeld/scratchbuf-linux");
    adw_about_dialog_add_link(dlg, "Buy Me a Coffee", "https://buymeacoffee.com/theesfeld");
}

void scratch_ui_present_about(GtkWindow *parent) {
    if (parent == NULL || GTK_IS_WINDOW(parent) == FALSE) {
        return;
    }
    assert(parent != NULL);

    AdwDialog *dlg = adw_about_dialog_new();
    assert(dlg != NULL);
    adw_about_dialog_set_application_name(ADW_ABOUT_DIALOG(dlg), "*scratch*");
    adw_about_dialog_set_application_icon(ADW_ABOUT_DIALOG(dlg), "net.theesfeld.scratchbuf");
    adw_about_dialog_set_version(ADW_ABOUT_DIALOG(dlg), "1.2.0");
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
    about_add_project_links(ADW_ABOUT_DIALOG(dlg));
    adw_about_dialog_set_license_type(ADW_ABOUT_DIALOG(dlg), GTK_LICENSE_CUSTOM);
    adw_about_dialog_set_license(
        ADW_ABOUT_DIALOG(dlg),
        "MIT + NO CLAUDE License (MITNC-1.0 / LicenseRef-MITNC-1.0)\n"
        "https://github.com/the-shop/mitnc"
    );
    adw_dialog_present(dlg, GTK_WIDGET(parent));
}
