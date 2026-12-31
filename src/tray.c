/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file tray.c
 * @brief Native GDBus `org.kde.StatusNotifierItem` and `com.canonical.dbusmenu`
 *        system tray icon without `libappindicator` (NASA Power of 10).
 */

#include "tray.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

/** Menu item count in `/MenuBar`. */
#define SCRATCH_TRAY_MENU_COUNT 13U

/** Maximum property requests processed in one `GetGroupProperties` call. */
#define SCRATCH_TRAY_MAX_GROUP_IDS 64U

typedef struct {
    const char *label;
    int32_t id;
    bool is_separator;
    bool is_radio;
} tray_menu_def_t;

static const tray_menu_def_t SCRATCH_TRAY_MENU_DEFS[SCRATCH_TRAY_MENU_COUNT] = {
    { "Show / Hide *scratch*", 1,  false, false },
    { NULL,                    2,  true,  false },
    { "Mode: Dropdown",        3,  false, true  },
    { "Mode: Normal Window",   4,  false, true  },
    { NULL,                    5,  true,  false },
    { "Copy All",              6,  false, false },
    { "Paste & Append",        7,  false, false },
    { NULL,                    8,  true,  false },
    { "Sync Now",              9,  false, false },
    { "Pair New Device…",      10, false, false },
    { NULL,                    11, true,  false },
    { "Settings…",             12, false, false },
    { "Quit",                  13, false, false }
};

static const char SNI_INTROSPECTION_XML[] =
    "<node>"
    "  <interface name='org.kde.StatusNotifierItem'>"
    "    <method name='ContextMenu'><arg name='x' type='i' direction='in'/><arg name='y' type='i' direction='in'/></method>"
    "    <method name='Activate'><arg name='x' type='i' direction='in'/><arg name='y' type='i' direction='in'/></method>"
    "    <method name='SecondaryActivate'><arg name='x' type='i' direction='in'/><arg name='y' type='i' direction='in'/></method>"
    "    <method name='Scroll'><arg name='delta' type='i' direction='in'/><arg name='orientation' type='s' direction='in'/></method>"
    "    <signal name='NewTitle'/>"
    "    <signal name='NewIcon'/>"
    "    <signal name='NewToolTip'/>"
    "    <signal name='NewStatus'><arg name='status' type='s'/></signal>"
    "    <property name='Category' type='s' access='read'/>"
    "    <property name='Id' type='s' access='read'/>"
    "    <property name='Title' type='s' access='read'/>"
    "    <property name='Status' type='s' access='read'/>"
    "    <property name='WindowId' type='u' access='read'/>"
    "    <property name='IconName' type='s' access='read'/>"
    "    <property name='IconPixmap' type='a(iiay)' access='read'/>"
    "    <property name='OverlayIconName' type='s' access='read'/>"
    "    <property name='OverlayIconPixmap' type='a(iiay)' access='read'/>"
    "    <property name='AttentionIconName' type='s' access='read'/>"
    "    <property name='AttentionIconPixmap' type='a(iiay)' access='read'/>"
    "    <property name='ToolTip' type='(sa(iiay)ss)' access='read'/>"
    "    <property name='ItemIsMenu' type='b' access='read'/>"
    "    <property name='Menu' type='o' access='read'/>"
    "  </interface>"
    "</node>";

static const char DBUSMENU_INTROSPECTION_XML[] =
    "<node>"
    "  <interface name='com.canonical.dbusmenu'>"
    "    <method name='GetLayout'>"
    "      <arg name='parentId' type='i' direction='in'/>"
    "      <arg name='recursionDepth' type='i' direction='in'/>"
    "      <arg name='propertyNames' type='as' direction='in'/>"
    "      <arg name='revision' type='u' direction='out'/>"
    "      <arg name='layout' type='(ia{sv}av)' direction='out'/>"
    "    </method>"
    "    <method name='GetGroupProperties'>"
    "      <arg name='ids' type='ai' direction='in'/>"
    "      <arg name='propertyNames' type='as' direction='in'/>"
    "      <arg name='properties' type='a(ia{sv})' direction='out'/>"
    "    </method>"
    "    <method name='GetProperty'>"
    "      <arg name='id' type='i' direction='in'/>"
    "      <arg name='name' type='s' direction='in'/>"
    "      <arg name='value' type='v' direction='out'/>"
    "    </method>"
    "    <method name='Event'>"
    "      <arg name='id' type='i' direction='in'/>"
    "      <arg name='eventId' type='s' direction='in'/>"
    "      <arg name='data' type='v' direction='in'/>"
    "      <arg name='timestamp' type='u' direction='in'/>"
    "    </method>"
    "    <method name='EventGroup'>"
    "      <arg name='events' type='a(isvu)' direction='in'/>"
    "      <arg name='idErrors' type='ai' direction='out'/>"
    "    </method>"
    "    <method name='AboutToShow'>"
    "      <arg name='id' type='i' direction='in'/>"
    "      <arg name='needUpdate' type='b' direction='out'/>"
    "    </method>"
    "    <method name='AboutToShowGroup'>"
    "      <arg name='ids' type='ai' direction='in'/>"
    "      <arg name='updatesNeeded' type='ai' direction='out'/>"
    "      <arg name='idErrors' type='ai' direction='out'/>"
    "    </method>"
    "    <signal name='LayoutUpdated'>"
    "      <arg name='revision' type='u'/>"
    "      <arg name='parent' type='i'/>"
    "    </signal>"
    "    <property name='Version' type='u' access='read'/>"
    "    <property name='TextDirection' type='s' access='read'/>"
    "    <property name='Status' type='s' access='read'/>"
    "    <property name='IconThemePath' type='as' access='read'/>"
    "  </interface>"
    "</node>";

struct scratch_tray {
    GDBusConnection *conn;
    GDBusNodeInfo *sni_info;
    GDBusNodeInfo *menu_info;
    guint sni_reg_id;
    guint menu_reg_id;
    guint watcher_id;
    uint32_t menu_revision;
    scratch_window_mode_t window_mode;
    scratch_tray_activate_fn activate_cb;
    scratch_tray_menu_fn menu_cb;
    void *user_data;
    uint8_t emblem_argb32[SCRATCH_TRAY_ICON_BYTES];
};

static void put_argb_px(uint8_t *buf, uint32_t x, uint32_t y, uint8_t a, uint8_t r, uint8_t g, uint8_t b) {
    assert(buf != NULL);
    assert(x < SCRATCH_TRAY_ICON_DIM && y < SCRATCH_TRAY_ICON_DIM);

    const size_t idx = (((size_t)y * SCRATCH_TRAY_ICON_DIM) + (size_t)x) * 4U;
    buf[idx + 0U] = a;
    buf[idx + 1U] = r;
    buf[idx + 2U] = g;
    buf[idx + 3U] = b;
}

static void draw_semicolon(uint8_t *buf, uint32_t cx) {
    assert(buf != NULL);
    assert(cx >= 2U && cx + 2U < SCRATCH_TRAY_ICON_DIM);

    /* Upper 2x2 dot (y = 6..7) */
    for (uint32_t dy = 0U; dy < 2U; ++dy) {
        for (uint32_t dx = 0U; dx < 2U; ++dx) {
            put_argb_px(buf, cx + dx, 6U + dy, 0xFFU, 0xC0U, 0xCAU, 0xF5U);
        }
    }
    /* Lower comma body (y = 11..13) + diagonal tail (y = 14..15) */
    for (uint32_t dy = 0U; dy < 3U; ++dy) {
        for (uint32_t dx = 0U; dx < 2U; ++dx) {
            put_argb_px(buf, cx + dx, 11U + dy, 0xFFU, 0x7AU, 0xA2U, 0xF7U);
        }
    }
    put_argb_px(buf, cx, 14U, 0xFFU, 0x7AU, 0xA2U, 0xF7U);
    put_argb_px(buf, cx - 1U, 15U, 0xFFU, 0x7AU, 0xA2U, 0xF7U);
}

bool scratch_tray_generate_emblem_argb32(uint8_t *out, size_t out_cap) {
    if (out == NULL || out_cap < SCRATCH_TRAY_ICON_BYTES) {
        return false;
    }
    assert(out != NULL);
    assert(out_cap >= SCRATCH_TRAY_ICON_BYTES);

    memset(out, 0, SCRATCH_TRAY_ICON_BYTES);

    /* Rounded-corner 20x20 indigo badge centered in 22x22 canvas. */
    for (uint32_t y = 1U; y < SCRATCH_TRAY_ICON_DIM - 1U; ++y) {
        for (uint32_t x = 1U; x < SCRATCH_TRAY_ICON_DIM - 1U; ++x) {
            const bool corner =
                ((x == 1U || x == 20U) && (y == 1U || y == 20U));
            if (corner) {
                continue;
            }
            const bool border = (x == 1U || x == 20U || y == 1U || y == 20U);
            if (border) {
                put_argb_px(out, x, y, 0xFFU, 0x7AU, 0xA2U, 0xF7U);
            } else {
                put_argb_px(out, x, y, 0xFFU, 0x1FU, 0x23U, 0x35U);
            }
        }
    }

    /* Crisp Lisp/scratch `;;` emblem. */
    draw_semicolon(out, 7U);
    draw_semicolon(out, 13U);
    return true;
}

static GVariant *build_icon_pixmap_variant(const scratch_tray_t *tray) {
    assert(tray != NULL);
    assert(SCRATCH_TRAY_ICON_DIM == 22U);

    GVariant *bytes = g_variant_new_fixed_array(
        G_VARIANT_TYPE_BYTE,
        tray->emblem_argb32,
        SCRATCH_TRAY_ICON_BYTES,
        1U
    );
    GVariantBuilder arr;
    g_variant_builder_init(&arr, G_VARIANT_TYPE("a(iiay)"));
    g_variant_builder_add(
        &arr,
        "(ii@ay)",
        (gint32)SCRATCH_TRAY_ICON_DIM,
        (gint32)SCRATCH_TRAY_ICON_DIM,
        bytes
    );
    return g_variant_builder_end(&arr);
}

static GVariant *sni_get_property(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *obj_path,
    const gchar *iface,
    const gchar *prop,
    GError **error,
    gpointer user_data
) {
    const scratch_tray_t *tray = (const scratch_tray_t *)user_data;
    assert(tray != NULL);
    assert(prop != NULL);
    (void)conn;
    (void)sender;
    (void)obj_path;
    (void)iface;
    (void)error;
    (void)user_data;

    if (strcmp(prop, "Category") == 0) {
        return g_variant_new_string("ApplicationStatus");
    }
    if (strcmp(prop, "Id") == 0) {
        return g_variant_new_string("net.theesfeld.scratchbuf");
    }
    if (strcmp(prop, "Title") == 0) {
        return g_variant_new_string("*scratch*");
    }
    if (strcmp(prop, "Status") == 0) {
        return g_variant_new_string("Active");
    }
    if (strcmp(prop, "WindowId") == 0) {
        return g_variant_new_uint32(0U);
    }
    if (strcmp(prop, "IconName") == 0) {
        return g_variant_new_string("net.theesfeld.scratchbuf-symbolic");
    }
    if (strcmp(prop, "IconPixmap") == 0) {
        return build_icon_pixmap_variant(tray);
    }
    if (strcmp(prop, "Menu") == 0) {
        return g_variant_new_object_path("/MenuBar");
    }
    if (strcmp(prop, "ItemIsMenu") == 0) {
        return g_variant_new_boolean(FALSE);
    }
    if (strcmp(prop, "ToolTip") == 0) {
        GVariantBuilder empty_pix;
        g_variant_builder_init(&empty_pix, G_VARIANT_TYPE("a(iiay)"));
        return g_variant_new(
            "(sa(iiay)ss)",
            "net.theesfeld.scratchbuf-symbolic",
            &empty_pix,
            "*scratch*",
            "Persistent scratch buffer"
        );
    }
    if (strstr(prop, "Pixmap") != NULL) {
        GVariantBuilder empty_pix;
        g_variant_builder_init(&empty_pix, G_VARIANT_TYPE("a(iiay)"));
        return g_variant_builder_end(&empty_pix);
    }
    return g_variant_new_string("");
}

static void sni_method_call(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *obj_path,
    const gchar *iface,
    const gchar *method,
    GVariant *params,
    GDBusMethodInvocation *inv,
    gpointer user_data
) {
    scratch_tray_t *tray = (scratch_tray_t *)user_data;
    assert(tray != NULL);
    assert(method != NULL);
    (void)conn;
    (void)sender;
    (void)obj_path;
    (void)iface;

    if (strcmp(method, "Activate") == 0) {
        gint32 x = 0;
        gint32 y = 0;
        g_variant_get(params, "(ii)", &x, &y);
        if (tray->activate_cb != NULL) {
            tray->activate_cb(x, y, tray->user_data);
        }
    } else if (strcmp(method, "SecondaryActivate") == 0) {
        if (tray->menu_cb != NULL) {
            tray->menu_cb(SCRATCH_TRAY_ACT_PASTE_APPEND, tray->user_data);
        }
    }
    g_dbus_method_invocation_return_value(inv, NULL);
}

static const tray_menu_def_t *find_menu_def(int32_t id) {
    assert(SCRATCH_TRAY_MENU_COUNT == 13U);
    assert(SCRATCH_TRAY_MENU_DEFS[0].id == 1);

    for (size_t i = 0U; i < SCRATCH_TRAY_MENU_COUNT; ++i) {
        if (SCRATCH_TRAY_MENU_DEFS[i].id == id) {
            return &SCRATCH_TRAY_MENU_DEFS[i];
        }
    }
    return NULL;
}

static GVariant *build_menu_props_dict(const scratch_tray_t *tray, int32_t id) {
    assert(tray != NULL);
    assert(id >= 0);

    GVariantBuilder dict;
    g_variant_builder_init(&dict, G_VARIANT_TYPE("a{sv}"));

    if (id == 0) {
        g_variant_builder_add(&dict, "{sv}", "children-display", g_variant_new_string("submenu"));
        return g_variant_builder_end(&dict);
    }

    const tray_menu_def_t *def = find_menu_def(id);
    if (def == NULL) {
        return g_variant_builder_end(&dict);
    }

    g_variant_builder_add(&dict, "{sv}", "visible", g_variant_new_boolean(TRUE));
    g_variant_builder_add(&dict, "{sv}", "enabled", g_variant_new_boolean(TRUE));

    if (def->is_separator) {
        g_variant_builder_add(&dict, "{sv}", "type", g_variant_new_string("separator"));
        return g_variant_builder_end(&dict);
    }

    g_variant_builder_add(&dict, "{sv}", "label", g_variant_new_string(def->label));
    if (def->is_radio) {
        const gboolean checked =
            (def->id == 3 && tray->window_mode == SCRATCH_WINDOW_DROPDOWN) ||
            (def->id == 4 && tray->window_mode == SCRATCH_WINDOW_NORMAL);
        g_variant_builder_add(&dict, "{sv}", "toggle-type", g_variant_new_string("radio"));
        g_variant_builder_add(&dict, "{sv}", "toggle-state", g_variant_new_int32(checked ? 1 : 0));
    }
    return g_variant_builder_end(&dict);
}

static GVariant *build_layout_node(const scratch_tray_t *tray, int32_t parent_id, int32_t depth) {
    assert(tray != NULL);
    assert(parent_id >= 0);

    GVariant *props = build_menu_props_dict(tray, parent_id);
    GVariantBuilder children;
    g_variant_builder_init(&children, G_VARIANT_TYPE("av"));

    if (parent_id == 0 && depth != 0) {
        for (size_t i = 0U; i < SCRATCH_TRAY_MENU_COUNT; ++i) {
            GVariant *child_props = build_menu_props_dict(tray, SCRATCH_TRAY_MENU_DEFS[i].id);
            GVariantBuilder grand;
            g_variant_builder_init(&grand, G_VARIANT_TYPE("av"));
            GVariant *child_tuple = g_variant_new(
                "(i@a{sv}av)",
                SCRATCH_TRAY_MENU_DEFS[i].id,
                child_props,
                &grand
            );
            g_variant_builder_add(&children, "v", child_tuple);
        }
    }
    return g_variant_new("(i@a{sv}av)", parent_id, props, &children);
}

static bool menu_id_to_action(int32_t id, scratch_tray_action_t *out) {
    assert(out != NULL);
    assert(SCRATCH_TRAY_MENU_COUNT == 13U);

    switch (id) {
        case SCRATCH_TRAY_ACT_TOGGLE:
            *out = SCRATCH_TRAY_ACT_TOGGLE;
            return true;
        case SCRATCH_TRAY_ACT_MODE_DROPDOWN:
            *out = SCRATCH_TRAY_ACT_MODE_DROPDOWN;
            return true;
        case SCRATCH_TRAY_ACT_MODE_NORMAL:
            *out = SCRATCH_TRAY_ACT_MODE_NORMAL;
            return true;
        case SCRATCH_TRAY_ACT_COPY_ALL:
            *out = SCRATCH_TRAY_ACT_COPY_ALL;
            return true;
        case SCRATCH_TRAY_ACT_PASTE_APPEND:
            *out = SCRATCH_TRAY_ACT_PASTE_APPEND;
            return true;
        case SCRATCH_TRAY_ACT_SYNC_NOW:
            *out = SCRATCH_TRAY_ACT_SYNC_NOW;
            return true;
        case SCRATCH_TRAY_ACT_PAIR_DEVICE:
            *out = SCRATCH_TRAY_ACT_PAIR_DEVICE;
            return true;
        case SCRATCH_TRAY_ACT_SETTINGS:
            *out = SCRATCH_TRAY_ACT_SETTINGS;
            return true;
        case SCRATCH_TRAY_ACT_QUIT:
            *out = SCRATCH_TRAY_ACT_QUIT;
            return true;
        default:
            return false;
    }
}

static void handle_menu_event(scratch_tray_t *tray, int32_t id, const char *event_id) {
    assert(tray != NULL);
    assert(event_id != NULL);

    if (strcmp(event_id, "clicked") != 0 || tray->menu_cb == NULL) {
        return;
    }
    scratch_tray_action_t act = SCRATCH_TRAY_ACT_TOGGLE;
    if (!menu_id_to_action(id, &act)) {
        return;
    }
    tray->menu_cb(act, tray->user_data);
}

static void handle_menu_group_props(
    const scratch_tray_t *tray,
    GVariant *params,
    GDBusMethodInvocation *inv
) {
    assert(tray != NULL);
    assert(inv != NULL);

    GVariantIter *id_iter = NULL;
    g_variant_get(params, "(ai@as)", &id_iter, NULL);

    GVariantBuilder out;
    g_variant_builder_init(&out, G_VARIANT_TYPE("a(ia{sv})"));
    gint32 id = 0;
    for (size_t i = 0U; i < SCRATCH_TRAY_MAX_GROUP_IDS && g_variant_iter_next(id_iter, "i", &id); ++i) {
        if (id >= 0) {
            g_variant_builder_add(&out, "(i@a{sv})", id, build_menu_props_dict(tray, id));
        }
    }
    g_variant_iter_free(id_iter);
    g_dbus_method_invocation_return_value(inv, g_variant_new("(a(ia{sv}))", &out));
}

static void handle_menu_get_property(
    const scratch_tray_t *tray,
    GVariant *params,
    GDBusMethodInvocation *inv
) {
    assert(tray != NULL);
    assert(inv != NULL);

    gint32 id = 0;
    const gchar *name = NULL;
    g_variant_get(params, "(i&s)", &id, &name);

    if (id < 0 || name == NULL || (id != 0 && find_menu_def(id) == NULL)) {
        g_dbus_method_invocation_return_error(
            inv,
            G_DBUS_ERROR,
            G_DBUS_ERROR_INVALID_ARGS,
            "Unknown menu item id %d",
            (int)id
        );
        return;
    }

    GVariant *dict = g_variant_ref_sink(build_menu_props_dict(tray, id));
    GVariant *val = g_variant_lookup_value(dict, name, NULL);
    g_variant_unref(dict);

    if (val == NULL) {
        g_dbus_method_invocation_return_error(
            inv,
            G_DBUS_ERROR,
            G_DBUS_ERROR_UNKNOWN_PROPERTY,
            "Property '%s' not found on menu item %d",
            name,
            (int)id
        );
        return;
    }

    g_dbus_method_invocation_return_value(inv, g_variant_new("(v)", val));
    g_variant_unref(val);
}

static void handle_menu_event_group(
    scratch_tray_t *tray,
    GVariant *params,
    GDBusMethodInvocation *inv
) {
    assert(tray != NULL);
    assert(inv != NULL);

    GVariantIter *ev_iter = NULL;
    g_variant_get(params, "(a(isvu))", &ev_iter);

    GVariantBuilder errs;
    g_variant_builder_init(&errs, G_VARIANT_TYPE("ai"));

    gint32 id = 0;
    const gchar *ev_id = NULL;
    GVariant *ev_data = NULL;
    guint32 ts = 0U;
    for (size_t i = 0U;
         i < SCRATCH_TRAY_MAX_GROUP_IDS &&
         g_variant_iter_next(ev_iter, "(i&svu)", &id, &ev_id, &ev_data, &ts);
         ++i) {
        (void)ts;
        if (ev_data != NULL) {
            g_variant_unref(ev_data);
            ev_data = NULL;
        }
        if (id != 0 && find_menu_def(id) == NULL) {
            g_variant_builder_add(&errs, "i", id);
        } else if (ev_id != NULL) {
            handle_menu_event(tray, id, ev_id);
        }
    }
    g_variant_iter_free(ev_iter);
    g_dbus_method_invocation_return_value(inv, g_variant_new("(ai)", &errs));
}

static void menu_method_call(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *obj_path,
    const gchar *iface,
    const gchar *method,
    GVariant *params,
    GDBusMethodInvocation *inv,
    gpointer user_data
) {
    scratch_tray_t *tray = (scratch_tray_t *)user_data;
    assert(tray != NULL);
    assert(method != NULL);
    (void)conn;
    (void)sender;
    (void)obj_path;
    (void)iface;

    if (strcmp(method, "GetLayout") == 0) {
        gint32 parent_id = 0;
        gint32 depth = -1;
        g_variant_get(params, "(ii@as)", &parent_id, &depth, NULL);
        GVariant *node = build_layout_node(tray, (parent_id >= 0) ? parent_id : 0, depth);
        g_dbus_method_invocation_return_value(inv, g_variant_new("(u@(ia{sv}av))", tray->menu_revision, node));
    } else if (strcmp(method, "GetGroupProperties") == 0) {
        handle_menu_group_props(tray, params, inv);
    } else if (strcmp(method, "GetProperty") == 0) {
        handle_menu_get_property(tray, params, inv);
    } else if (strcmp(method, "Event") == 0) {
        gint32 id = 0;
        const gchar *ev_id = NULL;
        g_variant_get(params, "(i&s@vu)", &id, &ev_id, NULL, NULL);
        if (ev_id != NULL) {
            handle_menu_event(tray, id, ev_id);
        }
        g_dbus_method_invocation_return_value(inv, NULL);
    } else if (strcmp(method, "EventGroup") == 0) {
        handle_menu_event_group(tray, params, inv);
    } else if (strcmp(method, "AboutToShow") == 0) {
        g_dbus_method_invocation_return_value(inv, g_variant_new("(b)", FALSE));
    } else if (strcmp(method, "AboutToShowGroup") == 0) {
        GVariantBuilder upd;
        GVariantBuilder err;
        g_variant_builder_init(&upd, G_VARIANT_TYPE("ai"));
        g_variant_builder_init(&err, G_VARIANT_TYPE("ai"));
        g_dbus_method_invocation_return_value(inv, g_variant_new("(aiai)", &upd, &err));
    } else {
        g_dbus_method_invocation_return_value(inv, NULL);
    }
}

static GVariant *menu_get_property(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *obj_path,
    const gchar *iface,
    const gchar *prop,
    GError **error,
    gpointer user_data
) {
    assert(prop != NULL);
    assert(user_data != NULL);
    (void)conn;
    (void)sender;
    (void)obj_path;
    (void)iface;
    (void)error;
    (void)user_data;

    if (strcmp(prop, "Version") == 0) {
        return g_variant_new_uint32(3U);
    }
    if (strcmp(prop, "TextDirection") == 0) {
        return g_variant_new_string("ltr");
    }
    if (strcmp(prop, "Status") == 0) {
        return g_variant_new_string("normal");
    }
    GVariantBuilder empty;
    g_variant_builder_init(&empty, G_VARIANT_TYPE("as"));
    return g_variant_builder_end(&empty);
}

static void register_with_watcher(scratch_tray_t *tray) {
    assert(tray != NULL);
    assert(tray->conn != NULL);

    const gchar *unique_name = g_dbus_connection_get_unique_name(tray->conn);
    const gchar *service_id = (unique_name != NULL) ? unique_name : "/StatusNotifierItem";

    g_dbus_connection_call(
        tray->conn,
        "org.kde.StatusNotifierWatcher",
        "/StatusNotifierWatcher",
        "org.kde.StatusNotifierWatcher",
        "RegisterStatusNotifierItem",
        g_variant_new("(s)", service_id),
        NULL,
        G_DBUS_CALL_FLAGS_NONE,
        2000,
        NULL,
        NULL,
        NULL
    );
}

static void on_watcher_appeared(
    GDBusConnection *conn,
    const gchar *name,
    const gchar *name_owner,
    gpointer user_data
) {
    scratch_tray_t *tray = (scratch_tray_t *)user_data;
    assert(tray != NULL);
    assert(conn != NULL);
    (void)conn;
    (void)name;
    (void)name_owner;
    register_with_watcher(tray);
}

scratch_tray_t *scratch_tray_create(
    GDBusConnection *conn,
    scratch_window_mode_t mode,
    scratch_tray_activate_fn activate_cb,
    scratch_tray_menu_fn menu_cb,
    void *user_data
) {
    assert(SCRATCH_TRAY_ICON_BYTES == 1936U);
    assert(SCRATCH_TRAY_MENU_COUNT == 13U);

    GDBusConnection *bus = NULL;
    if (conn != NULL) {
        bus = (GDBusConnection *)g_object_ref(conn);
    } else {
        bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL);
    }
    if (bus == NULL) {
        return NULL;
    }

    scratch_tray_t *tray = (scratch_tray_t *)calloc(1U, sizeof(scratch_tray_t));
    if (tray == NULL) {
        g_object_unref(bus);
        return NULL;
    }

    tray->conn = bus;
    tray->menu_revision = 1U;
    tray->window_mode = mode;
    tray->activate_cb = activate_cb;
    tray->menu_cb = menu_cb;
    tray->user_data = user_data;
    (void)scratch_tray_generate_emblem_argb32(tray->emblem_argb32, sizeof(tray->emblem_argb32));

    tray->sni_info = g_dbus_node_info_new_for_xml(SNI_INTROSPECTION_XML, NULL);
    tray->menu_info = g_dbus_node_info_new_for_xml(DBUSMENU_INTROSPECTION_XML, NULL);
    if (tray->sni_info == NULL || tray->menu_info == NULL) {
        scratch_tray_destroy(tray);
        return NULL;
    }

    static const GDBusInterfaceVTable sni_vtable = { sni_method_call, sni_get_property, NULL, { NULL } };
    static const GDBusInterfaceVTable menu_vtable = { menu_method_call, menu_get_property, NULL, { NULL } };

    tray->sni_reg_id = g_dbus_connection_register_object(
        tray->conn, "/StatusNotifierItem", tray->sni_info->interfaces[0], &sni_vtable, tray, NULL, NULL
    );
    tray->menu_reg_id = g_dbus_connection_register_object(
        tray->conn, "/MenuBar", tray->menu_info->interfaces[0], &menu_vtable, tray, NULL, NULL
    );
    if (tray->sni_reg_id == 0U || tray->menu_reg_id == 0U) {
        scratch_tray_destroy(tray);
        return NULL;
    }

    tray->watcher_id = g_bus_watch_name_on_connection(
        tray->conn,
        "org.kde.StatusNotifierWatcher",
        G_BUS_NAME_WATCHER_FLAGS_NONE,
        on_watcher_appeared,
        NULL,
        tray,
        NULL
    );
    return tray;
}

void scratch_tray_set_window_mode(scratch_tray_t *tray, scratch_window_mode_t mode) {
    if (tray == NULL || tray->window_mode == mode) {
        return;
    }
    assert(tray != NULL);
    assert(tray->conn != NULL);

    tray->window_mode = mode;
    tray->menu_revision++;
    (void)g_dbus_connection_emit_signal(
        tray->conn,
        NULL,
        "/MenuBar",
        "com.canonical.dbusmenu",
        "LayoutUpdated",
        g_variant_new("(ui)", tray->menu_revision, 0),
        NULL
    );
}

void scratch_tray_destroy(scratch_tray_t *tray) {
    if (tray == NULL) {
        return;
    }
    assert(tray != NULL);
    assert(sizeof(*tray) > 0U);

    if (tray->watcher_id != 0U) {
        g_bus_unwatch_name(tray->watcher_id);
        tray->watcher_id = 0U;
    }
    if (tray->conn != NULL) {
        if (tray->sni_reg_id != 0U) {
            (void)g_dbus_connection_unregister_object(tray->conn, tray->sni_reg_id);
        }
        if (tray->menu_reg_id != 0U) {
            (void)g_dbus_connection_unregister_object(tray->conn, tray->menu_reg_id);
        }
        g_object_unref(tray->conn);
    }
    if (tray->sni_info != NULL) {
        g_dbus_node_info_unref(tray->sni_info);
    }
    if (tray->menu_info != NULL) {
        g_dbus_node_info_unref(tray->menu_info);
    }
    free(tray);
}
