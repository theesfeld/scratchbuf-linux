/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file hotkey.c
 * @brief Universal Linux global hotkey manager: XDG Desktop Portal
 *        `org.freedesktop.portal.GlobalShortcuts` + runtime `libX11.so.6`
 *        `XGrabKey` fallback (NASA Power of 10).
 */

#include "hotkey.h"

#include <assert.h>
#include <ctype.h>
#include <dlfcn.h>
#include <glib-unix.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/** Portal D-Bus constants. */
#define SCRATCH_PORTAL_BUS    "org.freedesktop.portal.Desktop"
#define SCRATCH_PORTAL_PATH   "/org/freedesktop/portal/desktop"
#define SCRATCH_PORTAL_IFACE  "org.freedesktop.portal.GlobalShortcuts"
#define SCRATCH_PORTAL_REQ    "org.freedesktop.portal.Request"
#define SCRATCH_SHORTCUT_ID   "toggle-scratch"
#define SCRATCH_SHORTCUT_DESC "Show or hide *scratch*"

/** Maximum tokens parsed in an accelerator string. */
#define SCRATCH_MAX_ACCEL_TOKENS 16U

/** Maximum X11 events drained per GLib wakeup. */
#define SCRATCH_MAX_X11_EVENTS 64U

/** Maximum shortcuts inspected in portal `ListShortcuts` response. */
#define SCRATCH_MAX_PORTAL_SHORTCUTS 128U

/** X11 error handler signature. */
typedef int (*scratch_x11_err_fn)(void *, void *);

/** Bounded file-static flag for synchronous XGrabKey error detection. */
static volatile sig_atomic_t g_x11_grab_error = 0;

/** ABI-stable X11 constants (Xlib protocol fixed since X11R1). */
#define SCRATCH_X11_KEYPRESS   2
#define SCRATCH_X11_SHIFT_MASK 0x01U
#define SCRATCH_X11_LOCK_MASK  0x02U
#define SCRATCH_X11_CTRL_MASK  0x04U
#define SCRATCH_X11_MOD1_MASK  0x08U
#define SCRATCH_X11_MOD2_MASK  0x10U
#define SCRATCH_X11_MOD4_MASK  0x40U
#define SCRATCH_X11_GRAB_ASYNC 1

typedef struct {
    int type;
    unsigned long serial;
    int send_event;
    void *display;
    unsigned long window;
    unsigned long root;
    unsigned long subwindow;
    unsigned long time;
    int x;
    int y;
    int x_root;
    int y_root;
    unsigned int state;
    unsigned int keycode;
    int same_screen;
} scratch_xkey_event_t;

typedef union {
    int type;
    scratch_xkey_event_t xkey;
    long pad[24];
} scratch_xevent_t;

typedef struct {
    void *dl_handle;
    void *(*open_display)(const char *name);
    unsigned long (*default_root_window)(void *dpy);
    unsigned long (*string_to_keysym)(const char *str);
    unsigned char (*keysym_to_keycode)(void *dpy, unsigned long keysym);
    int (*grab_key)(void *dpy, int keycode, unsigned int mods, unsigned long win, int owner_events, int ptr_mode, int kb_mode);
    int (*ungrab_key)(void *dpy, int keycode, unsigned int mods, unsigned long win);
    int (*sync_fn)(void *dpy, int discard);
    int (*pending)(void *dpy);
    int (*next_event)(void *dpy, scratch_xevent_t *ev);
    int (*close_display)(void *dpy);
    int (*connection_number)(void *dpy);
    scratch_x11_err_fn (*set_error_handler)(scratch_x11_err_fn handler);
    void *display;
    unsigned long root_win;
    int grabbed_keycode;
    unsigned int grabbed_mods;
    bool grabbed;
    GSource *fd_source;
} x11_hotkey_state_t;

struct scratch_hotkey {
    scratch_hotkey_backend_t backend;
    char accelerator[SCRATCH_CONFIG_STR_MAX];
    scratch_hotkey_cb cb;
    void *user_data;

    /* XDG Portal state */
    GDBusConnection *conn;
    GCancellable *cancellable;
    char session_handle[256];
    guint req_sub_id;
    guint act_sub_id;
    uint32_t token_seq;
    bool pending_bind_interactive;
    char pending_parent_win[128];

    /* X11 fallback state */
    x11_hotkey_state_t x11;
};

static bool equals_ci(const char *a, size_t a_len, const char *b) {
    assert(a != NULL);
    assert(b != NULL);

    const size_t b_len = strlen(b);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0U; i < a_len; ++i) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return false;
        }
    }
    return true;
}

static bool match_modifier_token(const char *tok, size_t len, uint32_t *mods) {
    assert(tok != NULL);
    assert(mods != NULL);

    if (equals_ci(tok, len, "shift")) {
        *mods |= SCRATCH_MOD_SHIFT;
        return true;
    }
    if (equals_ci(tok, len, "control") || equals_ci(tok, len, "ctrl") || equals_ci(tok, len, "primary")) {
        *mods |= SCRATCH_MOD_CTRL;
        return true;
    }
    if (equals_ci(tok, len, "alt") || equals_ci(tok, len, "mod1")) {
        *mods |= SCRATCH_MOD_ALT;
        return true;
    }
    if (equals_ci(tok, len, "super") || equals_ci(tok, len, "logo") ||
        equals_ci(tok, len, "meta") || equals_ci(tok, len, "mod4")) {
        *mods |= SCRATCH_MOD_SUPER;
        return true;
    }
    return false;
}

bool scratch_hotkey_parse_accelerator(
    const char *accel,
    uint32_t *out_mods,
    char *out_key,
    size_t out_key_cap
) {
    if (accel == NULL || out_mods == NULL || out_key == NULL || out_key_cap < 2U) {
        return false;
    }
    assert(accel != NULL);
    assert(out_key != NULL);

    *out_mods = 0U;
    out_key[0] = '\0';

    const size_t len = strnlen(accel, SCRATCH_CONFIG_STR_MAX);
    if (len == 0U || len >= SCRATCH_CONFIG_STR_MAX) {
        return false;
    }

    size_t pos = 0U;
    for (size_t tok = 0U; tok < SCRATCH_MAX_ACCEL_TOKENS && pos < len; ++tok) {
        if (accel[pos] == '<') {
            const char *close = (const char *)memchr(accel + pos + 1U, '>', len - pos - 1U);
            if (close == NULL) {
                return false;
            }
            const size_t tlen = (size_t)(close - (accel + pos + 1U));
            if (!match_modifier_token(accel + pos + 1U, tlen, out_mods)) {
                return false;
            }
            pos = (size_t)(close - accel) + 1U;
        } else {
            const char *plus = (const char *)memchr(accel + pos, '+', len - pos);
            if (plus != NULL) {
                const size_t tlen = (size_t)(plus - (accel + pos));
                if (!match_modifier_token(accel + pos, tlen, out_mods)) {
                    return false;
                }
                pos = (size_t)(plus - accel) + 1U;
            } else {
                const size_t klen = len - pos;
                if (klen == 0U || klen >= out_key_cap) {
                    return false;
                }
                memcpy(out_key, accel + pos, klen);
                out_key[klen] = '\0';
                return true;
            }
        }
    }
    return false;
}

bool scratch_hotkey_format_portal_trigger(const char *accel, char *out, size_t out_cap) {
    if (accel == NULL || out == NULL || out_cap < 4U) {
        return false;
    }
    assert(accel != NULL);
    assert(out != NULL);

    uint32_t mods = 0U;
    char key[64];
    if (!scratch_hotkey_parse_accelerator(accel, &mods, key, sizeof(key))) {
        return false;
    }

    const int n = snprintf(
        out,
        out_cap,
        "%s%s%s%s%s",
        ((mods & SCRATCH_MOD_SUPER) != 0U) ? "LOGO+" : "",
        ((mods & SCRATCH_MOD_CTRL) != 0U) ? "CTRL+" : "",
        ((mods & SCRATCH_MOD_ALT) != 0U) ? "ALT+" : "",
        ((mods & SCRATCH_MOD_SHIFT) != 0U) ? "SHIFT+" : "",
        key
    );
    return (n > 0 && (size_t)n < out_cap);
}

static int x11_grab_error_handler(void *dpy, void *ev) {
    assert(SCRATCH_X11_KEYPRESS == 2);
    assert(SCRATCH_X11_GRAB_ASYNC == 1);
    (void)dpy;
    (void)ev;
    g_x11_grab_error = 1;
    return 0;
}

static bool load_x11_sym(void *handle, const char *name, void *dst) {
    assert(handle != NULL);
    assert(name != NULL);
    assert(dst != NULL);

    void *sym = dlsym(handle, name);
    if (sym == NULL) {
        return false;
    }
    memcpy(dst, &sym, sizeof(void *));
    return true;
}

static bool x11_load_symbols(x11_hotkey_state_t *x11) {
    assert(x11 != NULL);
    assert(x11->dl_handle == NULL);

    void *h = dlopen("libX11.so.6", RTLD_LAZY);
    if (h == NULL) {
        return false;
    }
    const bool ok =
        load_x11_sym(h, "XOpenDisplay", &x11->open_display) &&
        load_x11_sym(h, "XDefaultRootWindow", &x11->default_root_window) &&
        load_x11_sym(h, "XStringToKeysym", &x11->string_to_keysym) &&
        load_x11_sym(h, "XKeysymToKeycode", &x11->keysym_to_keycode) &&
        load_x11_sym(h, "XGrabKey", &x11->grab_key) &&
        load_x11_sym(h, "XUngrabKey", &x11->ungrab_key) &&
        load_x11_sym(h, "XSync", &x11->sync_fn) &&
        load_x11_sym(h, "XPending", &x11->pending) &&
        load_x11_sym(h, "XNextEvent", &x11->next_event) &&
        load_x11_sym(h, "XCloseDisplay", &x11->close_display) &&
        load_x11_sym(h, "XConnectionNumber", &x11->connection_number) &&
        load_x11_sym(h, "XSetErrorHandler", &x11->set_error_handler);
    if (!ok) {
        (void)dlclose(h);
        memset(x11, 0, sizeof(*x11));
        return false;
    }
    x11->dl_handle = h;
    return true;
}

static void x11_ungrab_current(x11_hotkey_state_t *x11) {
    assert(x11 != NULL);
    assert(SCRATCH_X11_LOCK_MASK != 0U);

    if (!x11->grabbed || x11->display == NULL) {
        return;
    }
    static const unsigned int extra_masks[4] = {
        0U, SCRATCH_X11_MOD2_MASK, SCRATCH_X11_LOCK_MASK, SCRATCH_X11_MOD2_MASK | SCRATCH_X11_LOCK_MASK
    };
    scratch_x11_err_fn prev_handler = x11->set_error_handler(x11_grab_error_handler);
    for (size_t i = 0U; i < 4U; ++i) {
        (void)x11->ungrab_key(
            x11->display, x11->grabbed_keycode, x11->grabbed_mods | extra_masks[i], x11->root_win
        );
    }
    (void)x11->sync_fn(x11->display, 0);
    (void)x11->set_error_handler(prev_handler);
    x11->grabbed = false;
}

static bool x11_apply_grab(x11_hotkey_state_t *x11, const char *accel) {
    assert(x11 != NULL);
    assert(accel != NULL);

    if (x11->display == NULL) {
        return false;
    }
    uint32_t mods = 0U;
    char key[64];
    if (!scratch_hotkey_parse_accelerator(accel, &mods, key, sizeof(key))) {
        return false;
    }
    const unsigned long ks = x11->string_to_keysym(key);
    if (ks == 0UL) {
        return false;
    }
    const unsigned char kc = x11->keysym_to_keycode(x11->display, ks);
    if (kc == 0U) {
        return false;
    }

    unsigned int xmods = 0U;
    if ((mods & SCRATCH_MOD_SHIFT) != 0U) { xmods |= SCRATCH_X11_SHIFT_MASK; }
    if ((mods & SCRATCH_MOD_CTRL) != 0U)  { xmods |= SCRATCH_X11_CTRL_MASK; }
    if ((mods & SCRATCH_MOD_ALT) != 0U)   { xmods |= SCRATCH_X11_MOD1_MASK; }
    if ((mods & SCRATCH_MOD_SUPER) != 0U) { xmods |= SCRATCH_X11_MOD4_MASK; }

    x11_ungrab_current(x11);
    static const unsigned int extra_masks[4] = {
        0U, SCRATCH_X11_MOD2_MASK, SCRATCH_X11_LOCK_MASK, SCRATCH_X11_MOD2_MASK | SCRATCH_X11_LOCK_MASK
    };
    g_x11_grab_error = 0;
    scratch_x11_err_fn prev_handler = x11->set_error_handler(x11_grab_error_handler);
    for (size_t i = 0U; i < 4U; ++i) {
        (void)x11->grab_key(
            x11->display, (int)kc, xmods | extra_masks[i], x11->root_win,
            0, SCRATCH_X11_GRAB_ASYNC, SCRATCH_X11_GRAB_ASYNC
        );
    }
    (void)x11->sync_fn(x11->display, 0);
    if (g_x11_grab_error != 0) {
        for (size_t i = 0U; i < 4U; ++i) {
            (void)x11->ungrab_key(
                x11->display, (int)kc, xmods | extra_masks[i], x11->root_win
            );
        }
        (void)x11->sync_fn(x11->display, 0);
        (void)x11->set_error_handler(prev_handler);
        return false;
    }
    (void)x11->set_error_handler(prev_handler);
    x11->grabbed_keycode = (int)kc;
    x11->grabbed_mods = xmods;
    x11->grabbed = true;
    return true;
}

static gboolean x11_fd_ready_cb(gint fd, GIOCondition cond, gpointer user_data) {
    scratch_hotkey_t *hk = (scratch_hotkey_t *)user_data;
    assert(hk != NULL);
    assert(fd >= 0);
    (void)fd;

    const unsigned int err_mask = (unsigned int)G_IO_ERR | (unsigned int)G_IO_HUP | (unsigned int)G_IO_NVAL;
    if (((unsigned int)cond & err_mask) != 0U || hk->x11.display == NULL) {
        return G_SOURCE_REMOVE;
    }

    const unsigned int mod_mask =
        SCRATCH_X11_SHIFT_MASK | SCRATCH_X11_CTRL_MASK |
        SCRATCH_X11_MOD1_MASK | SCRATCH_X11_MOD4_MASK;
    for (size_t i = 0U; i < SCRATCH_MAX_X11_EVENTS && hk->x11.pending(hk->x11.display) > 0; ++i) {
        scratch_xevent_t ev;
        memset(&ev, 0, sizeof(ev));
        (void)hk->x11.next_event(hk->x11.display, &ev);
        if (ev.type == SCRATCH_X11_KEYPRESS &&
            (int)ev.xkey.keycode == hk->x11.grabbed_keycode &&
            (ev.xkey.state & mod_mask) == hk->x11.grabbed_mods) {
            if (hk->cb != NULL) {
                hk->cb(NULL, hk->user_data);
            }
        }
    }
    return G_SOURCE_CONTINUE;
}

static bool try_start_x11_fallback(scratch_hotkey_t *hk) {
    assert(hk != NULL);
    assert(hk->x11.display == NULL);

    if (getenv("DISPLAY") == NULL || !x11_load_symbols(&hk->x11)) {
        return false;
    }
    hk->x11.display = hk->x11.open_display(NULL);
    if (hk->x11.display == NULL) {
        (void)dlclose(hk->x11.dl_handle);
        memset(&hk->x11, 0, sizeof(hk->x11));
        return false;
    }

    hk->x11.root_win = hk->x11.default_root_window(hk->x11.display);
    if (!x11_apply_grab(&hk->x11, hk->accelerator)) {
        (void)hk->x11.close_display(hk->x11.display);
        (void)dlclose(hk->x11.dl_handle);
        memset(&hk->x11, 0, sizeof(hk->x11));
        return false;
    }

    const int xfd = hk->x11.connection_number(hk->x11.display);
    GSource *src = g_unix_fd_source_new(xfd, G_IO_IN);
    if (src == NULL) {
        x11_ungrab_current(&hk->x11);
        (void)hk->x11.close_display(hk->x11.display);
        (void)dlclose(hk->x11.dl_handle);
        memset(&hk->x11, 0, sizeof(hk->x11));
        return false;
    }
    g_source_set_callback(src, (GSourceFunc)(void (*)(void))x11_fd_ready_cb, hk, NULL);
    (void)g_source_attach(src, NULL);
    hk->x11.fd_source = src;
    hk->backend = SCRATCH_HOTKEY_X11;
    return true;
}

static void build_portal_request_path(
    const scratch_hotkey_t *hk,
    const char *token,
    char *out,
    size_t out_cap
) {
    assert(hk != NULL);
    assert(token != NULL);
    assert(out != NULL);

    const gchar *unique = g_dbus_connection_get_unique_name(hk->conn);
    char sender[128];
    size_t pos = 0U;
    if (unique != NULL) {
        const char *p = (unique[0] == ':') ? (unique + 1) : unique;
        for (size_t i = 0U; i < sizeof(sender) - 1U && p[i] != '\0'; ++i) {
            if (p[i] == '.') {
                sender[pos++] = '_';
            } else {
                sender[pos++] = p[i];
            }
        }
    }
    sender[pos] = '\0';
    (void)snprintf(out, out_cap, "/org/freedesktop/portal/desktop/request/%s/%s", sender, token);
}

static void on_portal_activated(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *obj_path,
    const gchar *iface,
    const gchar *sig,
    GVariant *params,
    gpointer user_data
) {
    scratch_hotkey_t *hk = (scratch_hotkey_t *)user_data;
    assert(hk != NULL);
    assert(params != NULL);
    (void)conn;
    (void)sender;
    (void)obj_path;
    (void)iface;
    (void)sig;

    const gchar *sess = NULL;
    const gchar *shortcut_id = NULL;
    guint64 ts = 0U;
    GVariant *opts = NULL;
    g_variant_get(params, "(&o&st@a{sv})", &sess, &shortcut_id, &ts, &opts);
    (void)ts;

    if (shortcut_id != NULL && strcmp(shortcut_id, SCRATCH_SHORTCUT_ID) == 0 &&
        (hk->session_handle[0] == '\0' || (sess != NULL && strcmp(sess, hk->session_handle) == 0))) {
        const gchar *act_token = NULL;
        if (opts != NULL) {
            (void)g_variant_lookup(opts, "activation_token", "&s", &act_token);
        }
        if (hk->cb != NULL) {
            hk->cb(act_token, hk->user_data);
        }
    }
    if (opts != NULL) {
        g_variant_unref(opts);
    }
}

static bool portal_bind_shortcuts(scratch_hotkey_t *hk, const char *parent_window) {
    assert(hk != NULL);
    assert(hk->conn != NULL);

    if (hk->session_handle[0] == '\0') {
        return false;
    }

    char trigger[SCRATCH_CONFIG_STR_MAX];
    const bool has_trigger = scratch_hotkey_format_portal_trigger(hk->accelerator, trigger, sizeof(trigger));

    GVariantBuilder props;
    g_variant_builder_init(&props, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&props, "{sv}", "description", g_variant_new_string(SCRATCH_SHORTCUT_DESC));
    if (has_trigger) {
        g_variant_builder_add(&props, "{sv}", "preferred_trigger", g_variant_new_string(trigger));
    }

    GVariantBuilder shortcuts;
    g_variant_builder_init(&shortcuts, G_VARIANT_TYPE("a(sa{sv})"));
    g_variant_builder_add(&shortcuts, "(sa{sv})", SCRATCH_SHORTCUT_ID, &props);

    hk->token_seq++;
    char tok[64];
    (void)snprintf(tok, sizeof(tok), "scratch_bs_%lu_%u", (unsigned long)getpid(), hk->token_seq);

    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(tok));

    g_dbus_connection_call(
        hk->conn,
        SCRATCH_PORTAL_BUS,
        SCRATCH_PORTAL_PATH,
        SCRATCH_PORTAL_IFACE,
        "BindShortcuts",
        g_variant_new("(oa(sa{sv})sa{sv})", hk->session_handle, &shortcuts, (parent_window != NULL) ? parent_window : "", &opts),
        NULL,
        G_DBUS_CALL_FLAGS_NONE,
        5000,
        NULL,
        NULL,
        NULL
    );
    return true;
}

static void on_list_shortcuts_response(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *obj_path,
    const gchar *iface,
    const gchar *sig,
    GVariant *params,
    gpointer user_data
) {
    scratch_hotkey_t *hk = (scratch_hotkey_t *)user_data;
    assert(hk != NULL);
    assert(params != NULL);
    (void)conn;
    (void)sender;
    (void)obj_path;
    (void)iface;
    (void)sig;

    if (hk->req_sub_id != 0U) {
        g_dbus_connection_signal_unsubscribe(hk->conn, hk->req_sub_id);
        hk->req_sub_id = 0U;
    }

    guint32 response = 1U;
    GVariant *results = NULL;
    g_variant_get(params, "(u@a{sv})", &response, &results);

    bool already_bound = false;
    if (response == 0U && results != NULL) {
        GVariant *shortcuts = g_variant_lookup_value(results, "shortcuts", G_VARIANT_TYPE("a(sa{sv})"));
        if (shortcuts != NULL) {
            GVariantIter iter;
            g_variant_iter_init(&iter, shortcuts);
            const gchar *sc_id = NULL;
            GVariant *sc_props = NULL;
            for (size_t i = 0U;
                 i < SCRATCH_MAX_PORTAL_SHORTCUTS &&
                 g_variant_iter_next(&iter, "(&s@a{sv})", &sc_id, &sc_props);
                 ++i) {
                if (sc_props != NULL) {
                    g_variant_unref(sc_props);
                    sc_props = NULL;
                }
                if (sc_id != NULL && strcmp(sc_id, SCRATCH_SHORTCUT_ID) == 0) {
                    already_bound = true;
                    break;
                }
            }
            g_variant_unref(shortcuts);
        }
    }
    if (results != NULL) {
        g_variant_unref(results);
    }

    if (!already_bound) {
        (void)portal_bind_shortcuts(hk, hk->pending_parent_win);
    }
}

static void on_list_shortcuts_call_done(GObject *src, GAsyncResult *res, gpointer user_data) {
    GError *err = NULL;
    GVariant *ret = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &err);
    if (ret != NULL) {
        g_variant_unref(ret);
        return;
    }
    const gboolean cancelled = (err != NULL && g_error_matches(err, G_IO_ERROR, G_IO_ERROR_CANCELLED));
    if (err != NULL) {
        g_error_free(err);
    }
    if (cancelled) {
        return;
    }
    scratch_hotkey_t *hk = (scratch_hotkey_t *)user_data;
    assert(hk != NULL);
    if (hk->req_sub_id != 0U && hk->conn != NULL) {
        g_dbus_connection_signal_unsubscribe(hk->conn, hk->req_sub_id);
        hk->req_sub_id = 0U;
    }
    (void)portal_bind_shortcuts(hk, hk->pending_parent_win);
}

static void portal_list_shortcuts(scratch_hotkey_t *hk) {
    assert(hk != NULL);
    assert(hk->conn != NULL);

    if (hk->session_handle[0] == '\0') {
        return;
    }
    hk->token_seq++;
    char req_tok[64];
    char req_path[256];
    (void)snprintf(req_tok, sizeof(req_tok), "scratch_ls_%lu_%u", (unsigned long)getpid(), hk->token_seq);
    build_portal_request_path(hk, req_tok, req_path, sizeof(req_path));

    if (hk->req_sub_id != 0U) {
        g_dbus_connection_signal_unsubscribe(hk->conn, hk->req_sub_id);
        hk->req_sub_id = 0U;
    }
    hk->req_sub_id = g_dbus_connection_signal_subscribe(
        hk->conn,
        SCRATCH_PORTAL_BUS,
        SCRATCH_PORTAL_REQ,
        "Response",
        req_path,
        NULL,
        G_DBUS_SIGNAL_FLAGS_NONE,
        on_list_shortcuts_response,
        hk,
        NULL
    );

    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(req_tok));

    g_dbus_connection_call(
        hk->conn,
        SCRATCH_PORTAL_BUS,
        SCRATCH_PORTAL_PATH,
        SCRATCH_PORTAL_IFACE,
        "ListShortcuts",
        g_variant_new("(oa{sv})", hk->session_handle, &opts),
        NULL,
        G_DBUS_CALL_FLAGS_NONE,
        2000,
        hk->cancellable,
        on_list_shortcuts_call_done,
        hk
    );
}

static void on_create_session_response(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *obj_path,
    const gchar *iface,
    const gchar *sig,
    GVariant *params,
    gpointer user_data
) {
    scratch_hotkey_t *hk = (scratch_hotkey_t *)user_data;
    assert(hk != NULL);
    assert(params != NULL);
    (void)conn;
    (void)sender;
    (void)obj_path;
    (void)iface;
    (void)sig;

    if (hk->req_sub_id != 0U) {
        g_dbus_connection_signal_unsubscribe(hk->conn, hk->req_sub_id);
        hk->req_sub_id = 0U;
    }

    guint32 response = 1U;
    GVariant *results = NULL;
    g_variant_get(params, "(u@a{sv})", &response, &results);

    const gchar *sess_handle = NULL;
    if (response == 0U && results != NULL &&
        g_variant_lookup(results, "session_handle", "&s", &sess_handle) &&
        sess_handle != NULL && sess_handle[0] == '/') {
        (void)snprintf(hk->session_handle, sizeof(hk->session_handle), "%s", sess_handle);
        hk->backend = SCRATCH_HOTKEY_PORTAL;
        hk->act_sub_id = g_dbus_connection_signal_subscribe(
            hk->conn,
            SCRATCH_PORTAL_BUS,
            SCRATCH_PORTAL_IFACE,
            "Activated",
            SCRATCH_PORTAL_PATH,
            NULL,
            G_DBUS_SIGNAL_FLAGS_NONE,
            on_portal_activated,
            hk,
            NULL
        );
        portal_list_shortcuts(hk);
    } else if (getenv("WAYLAND_DISPLAY") == NULL) {
        (void)try_start_x11_fallback(hk);
    }

    if (results != NULL) {
        g_variant_unref(results);
    }
}

static void on_create_session_call_done(GObject *src, GAsyncResult *res, gpointer user_data) {
    GError *err = NULL;
    GVariant *ret = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &err);
    if (ret != NULL) {
        g_variant_unref(ret);
        return;
    }
    const gboolean cancelled = (err != NULL && g_error_matches(err, G_IO_ERROR, G_IO_ERROR_CANCELLED));
    if (err != NULL) {
        g_error_free(err);
    }
    if (cancelled) {
        return;
    }
    scratch_hotkey_t *hk = (scratch_hotkey_t *)user_data;
    assert(hk != NULL);
    if (hk->req_sub_id != 0U && hk->conn != NULL) {
        g_dbus_connection_signal_unsubscribe(hk->conn, hk->req_sub_id);
        hk->req_sub_id = 0U;
    }
    if (hk->backend == SCRATCH_HOTKEY_NONE && getenv("WAYLAND_DISPLAY") == NULL) {
        (void)try_start_x11_fallback(hk);
    }
}

static bool try_start_portal(scratch_hotkey_t *hk, GDBusConnection *conn) {
    assert(hk != NULL);
    assert(hk->conn == NULL);

    GDBusConnection *bus = (conn != NULL)
        ? (GDBusConnection *)g_object_ref(conn)
        : g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    if (bus == NULL) {
        return false;
    }
    hk->conn = bus;
    hk->cancellable = g_cancellable_new();
    hk->token_seq++;

    char req_tok[64];
    char sess_tok[64];
    char req_path[256];
    (void)snprintf(req_tok, sizeof(req_tok), "scratch_cs_%lu_%u", (unsigned long)getpid(), hk->token_seq);
    (void)snprintf(sess_tok, sizeof(sess_tok), "scratch_sess_%lu_%u", (unsigned long)getpid(), hk->token_seq);
    build_portal_request_path(hk, req_tok, req_path, sizeof(req_path));

    hk->req_sub_id = g_dbus_connection_signal_subscribe(
        hk->conn,
        SCRATCH_PORTAL_BUS,
        SCRATCH_PORTAL_REQ,
        "Response",
        req_path,
        NULL,
        G_DBUS_SIGNAL_FLAGS_NONE,
        on_create_session_response,
        hk,
        NULL
    );

    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&opts, "{sv}", "handle_token", g_variant_new_string(req_tok));
    g_variant_builder_add(&opts, "{sv}", "session_handle_token", g_variant_new_string(sess_tok));

    g_dbus_connection_call(
        hk->conn,
        SCRATCH_PORTAL_BUS,
        SCRATCH_PORTAL_PATH,
        SCRATCH_PORTAL_IFACE,
        "CreateSession",
        g_variant_new("(a{sv})", &opts),
        NULL,
        G_DBUS_CALL_FLAGS_NONE,
        2000,
        hk->cancellable,
        on_create_session_call_done,
        hk
    );
    return true;
}

scratch_hotkey_t *scratch_hotkey_create(
    GDBusConnection *conn,
    const scratch_config_t *cfg,
    scratch_hotkey_cb cb,
    void *user_data
) {
    assert(SCRATCH_MAX_ACCEL_TOKENS == 16U);
    assert(SCRATCH_MAX_X11_EVENTS == 64U);

    scratch_hotkey_t *hk = (scratch_hotkey_t *)calloc(1U, sizeof(scratch_hotkey_t));
    if (hk == NULL) {
        return NULL;
    }

    hk->cb = cb;
    hk->user_data = user_data;
    const char *accel = (cfg != NULL && cfg->hotkey_accelerator[0] != '\0')
        ? cfg->hotkey_accelerator
        : "<Super><Shift>s";
    (void)snprintf(hk->accelerator, sizeof(hk->accelerator), "%s", accel);

    const bool is_wayland = (getenv("WAYLAND_DISPLAY") != NULL);
    if (!is_wayland && getenv("DISPLAY") != NULL) {
        if (try_start_x11_fallback(hk)) {
            return hk;
        }
    }
    (void)try_start_portal(hk, conn);
    return hk;
}

bool scratch_hotkey_configure(
    scratch_hotkey_t *hk,
    const char *parent_window,
    const char *accelerator
) {
    if (hk == NULL) {
        return false;
    }
    assert(hk != NULL);
    assert(sizeof(hk->accelerator) == SCRATCH_CONFIG_STR_MAX);

    if (accelerator != NULL && accelerator[0] != '\0') {
        (void)snprintf(hk->accelerator, sizeof(hk->accelerator), "%s", accelerator);
    }
    if (parent_window != NULL) {
        (void)snprintf(hk->pending_parent_win, sizeof(hk->pending_parent_win), "%s", parent_window);
    }
    if (hk->backend == SCRATCH_HOTKEY_PORTAL && hk->conn != NULL) {
        return portal_bind_shortcuts(hk, hk->pending_parent_win);
    }
    if (hk->backend == SCRATCH_HOTKEY_X11) {
        return x11_apply_grab(&hk->x11, hk->accelerator);
    }
    return false;
}

scratch_hotkey_backend_t scratch_hotkey_get_backend(const scratch_hotkey_t *hk) {
    assert(SCRATCH_HOTKEY_NONE == 0);
    assert(SCRATCH_HOTKEY_X11 == 2);
    return (hk != NULL) ? hk->backend : SCRATCH_HOTKEY_NONE;
}

const char *scratch_hotkey_backend_name(scratch_hotkey_backend_t backend) {
    assert(SCRATCH_HOTKEY_PORTAL == 1);
    assert(SCRATCH_HOTKEY_X11 == 2);

    switch (backend) {
        case SCRATCH_HOTKEY_PORTAL:
            return "portal";
        case SCRATCH_HOTKEY_X11:
            return "x11";
        case SCRATCH_HOTKEY_NONE:
        default:
            return "none";
    }
}

void scratch_hotkey_destroy(scratch_hotkey_t *hk) {
    if (hk == NULL) {
        return;
    }
    assert(hk != NULL);
    assert(sizeof(*hk) > 0U);

    if (hk->cancellable != NULL) {
        g_cancellable_cancel(hk->cancellable);
        g_object_unref(hk->cancellable);
        hk->cancellable = NULL;
    }
    if (hk->conn != NULL) {
        if (hk->req_sub_id != 0U) {
            g_dbus_connection_signal_unsubscribe(hk->conn, hk->req_sub_id);
        }
        if (hk->act_sub_id != 0U) {
            g_dbus_connection_signal_unsubscribe(hk->conn, hk->act_sub_id);
        }
        if (hk->session_handle[0] == '/') {
            g_dbus_connection_call(
                hk->conn, SCRATCH_PORTAL_BUS, hk->session_handle,
                "org.freedesktop.portal.Session", "Close",
                NULL, NULL, G_DBUS_CALL_FLAGS_NONE, 1000, NULL, NULL, NULL
            );
        }
        g_object_unref(hk->conn);
    }

    if (hk->x11.fd_source != NULL) {
        g_source_destroy(hk->x11.fd_source);
        g_source_unref(hk->x11.fd_source);
    }
    if (hk->x11.display != NULL) {
        x11_ungrab_current(&hk->x11);
        (void)hk->x11.close_display(hk->x11.display);
    }
    if (hk->x11.dl_handle != NULL) {
        (void)dlclose(hk->x11.dl_handle);
    }
    free(hk);
}
