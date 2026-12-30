/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ble_sync.c
 * @brief Opt-in Bluetooth LE L2CAP Connection-Oriented Channel (CoC) proximity
 *        transport via Linux BlueZ (`AF_BLUETOOTH`/`BTPROTO_L2CAP` + GDBus
 *        `org.bluez.LEAdvertisingManager1` / `GattManager1`).
 */

#include "ble_sync.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* Linux kernel Bluetooth L2CAP ABI constants (self-contained, no libbluetooth-dev). */
#define SCRATCH_AF_BLUETOOTH      31
#define SCRATCH_BTPROTO_L2CAP     0
#define SCRATCH_SOL_BLUETOOTH     274
#define SCRATCH_BT_SECURITY       4
#define SCRATCH_BT_SECURITY_LOW   1U
#define SCRATCH_BDADDR_LE_PUBLIC  1U
#define SCRATCH_BDADDR_LE_RANDOM  2U

/** Maximum dynamic LE PSM probes when kernel auto-assign is unavailable. */
#define BLE_MAX_PSM_PROBES        128U

/** Maximum BlueZ D-Bus managed objects scanned in one discovery pass. */
#define BLE_MAX_MANAGED_OBJECTS   512U

/** Maximum accept-loop iterations per poll wake epoch (bounded outer check). */
#define BLE_ACCEPT_POLL_MS        250

/** D-Bus object paths exported by ScratchSync BLE peripheral. */
#define BLE_APP_PATH              "/net/theesfeld/scratchbuf/ble"
#define BLE_SVC_PATH              "/net/theesfeld/scratchbuf/ble/service0"
#define BLE_CHR_PATH              "/net/theesfeld/scratchbuf/ble/service0/char0"
#define BLE_ADV_PATH              "/net/theesfeld/scratchbuf/ble/adv0"

/** Linux kernel `bdaddr_t` binary ABI layout. */
typedef struct {
    uint8_t b[6];
} scratch_bdaddr_t;

/** Linux kernel `struct sockaddr_l2` binary ABI layout. */
typedef struct {
    sa_family_t l2_family;
    unsigned short l2_psm;
    scratch_bdaddr_t l2_bdaddr;
    unsigned short l2_cid;
    uint8_t l2_bdaddr_type;
} scratch_sockaddr_l2_t;

/** Linux kernel `struct bt_security` binary ABI layout. */
typedef struct {
    uint8_t level;
    uint8_t key_size;
} scratch_bt_security_t;

/** Internal BLE transport instance. */
struct scratch_ble_sync {
    char local_peer_id[33];
    scratch_ble_stream_cb stream_cb;
    void *user_data;

    pthread_mutex_t lock;
    bool active;
    bool stop_requested;
    bool thread_started;
    pthread_t accept_thread;

    int listen_fd;
    int wake_pipe[2];
    uint16_t psm;

    GDBusConnection *bus;
    GDBusNodeInfo *node_info;
    char adapter_path[128];
    guint reg_objmgr;
    guint reg_svc;
    guint reg_chr;
    guint reg_adv;
    bool gatt_registered;
    bool adv_registered;
};

static const char BLE_INTROSPECTION_XML[] =
    "<node>"
    "  <interface name='org.freedesktop.DBus.ObjectManager'>"
    "    <method name='GetManagedObjects'>"
    "      <arg name='objects' type='a{oa{sa{sv}}}' direction='out'/>"
    "    </method>"
    "  </interface>"
    "  <interface name='org.bluez.GattService1'>"
    "    <property name='UUID' type='s' access='read'/>"
    "    <property name='Primary' type='b' access='read'/>"
    "  </interface>"
    "  <interface name='org.bluez.GattCharacteristic1'>"
    "    <method name='ReadValue'>"
    "      <arg name='options' type='a{sv}' direction='in'/>"
    "      <arg name='value' type='ay' direction='out'/>"
    "    </method>"
    "    <property name='UUID' type='s' access='read'/>"
    "    <property name='Service' type='o' access='read'/>"
    "    <property name='Flags' type='as' access='read'/>"
    "  </interface>"
    "  <interface name='org.bluez.LEAdvertisement1'>"
    "    <method name='Release'/>"
    "    <property name='Type' type='s' access='read'/>"
    "    <property name='ServiceUUIDs' type='as' access='read'/>"
    "  </interface>"
    "</node>";

/** Portable host-to-LE16 conversion matching Linux kernel `htole16`. */
static uint16_t host_to_le16(uint16_t val) {
    _Static_assert(sizeof(uint16_t) == 2U, "uint16_t must be 2 bytes");
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");

    const unsigned int uval = (unsigned int)val;
    uint8_t b[2];
    b[0] = (uint8_t)(uval & 0xFFU);
    b[1] = (uint8_t)((uval >> 8U) & 0xFFU);
    uint16_t out = 0U;
    memcpy(&out, b, sizeof(out));
    return out;
}

/** Portable LE16-to-host conversion matching Linux kernel `le16toh`. */
static uint16_t le16_to_host(uint16_t le_val) {
    _Static_assert(sizeof(uint16_t) == 2U, "uint16_t must be 2 bytes");
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");

    uint8_t b[2];
    memcpy(b, &le_val, sizeof(b));
    return (uint16_t)(((unsigned int)b[1] << 8U) | (unsigned int)b[0]);
}

/** Decode 2-byte big-endian dynamic LE PSM with little-endian fallback. */
static uint16_t decode_psm_bytes(const uint8_t bytes[2]) {
    assert(bytes != NULL);
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");

    const uint16_t be = (uint16_t)(((unsigned int)bytes[0] << 8U) | (unsigned int)bytes[1]);
    const uint16_t le = (uint16_t)(((unsigned int)bytes[1] << 8U) | (unsigned int)bytes[0]);
    if (be >= 0x0001U && be <= 0x00FFU) {
        return be;
    }
    if (le >= 0x0080U && le <= 0x00FFU) {
        return le;
    }
    return be;
}

/** Parse `"AA:BB:CC:DD:EE:FF"` into Bluetooth little-endian wire order. */
static bool parse_bdaddr(const char *addr_str, scratch_bdaddr_t *out) {
    assert(addr_str != NULL);
    assert(out != NULL);

    if (strlen(addr_str) != 17U) {
        return false;
    }
    for (size_t i = 0U; i < 6U; ++i) {
        if (i < 5U && addr_str[(i * 3U) + 2U] != ':') {
            return false;
        }
        char pair[3] = { addr_str[i * 3U], addr_str[(i * 3U) + 1U], '\0' };
        char *endp = NULL;
        errno = 0;
        const unsigned long byte_val = strtoul(pair, &endp, 16);
        if (errno != 0 || endp != pair + 2 || byte_val > 0xFFUL) {
            return false;
        }
        out->b[5U - i] = (uint8_t)byte_val;
    }
    return true;
}

/* ==================== GDBus GATT & Advertisement Callbacks ==================== */

static GVariant *build_managed_objects_variant(void) {
    _Static_assert(sizeof(SCRATCH_BLE_SERVICE_UUID) > 1U, "BLE service UUID required");
    _Static_assert(sizeof(SCRATCH_BLE_PSM_CHAR_UUID) > 1U, "BLE char UUID required");

    GVariantBuilder root;
    g_variant_builder_init(&root, G_VARIANT_TYPE("a{oa{sa{sv}}}"));

    /* Service object */
    GVariantBuilder svc_ifaces;
    g_variant_builder_init(&svc_ifaces, G_VARIANT_TYPE("a{sa{sv}}"));
    GVariantBuilder svc_props;
    g_variant_builder_init(&svc_props, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&svc_props, "{sv}", "UUID", g_variant_new_string(SCRATCH_BLE_SERVICE_UUID));
    g_variant_builder_add(&svc_props, "{sv}", "Primary", g_variant_new_boolean(TRUE));
    g_variant_builder_add(&svc_ifaces, "{sa{sv}}", "org.bluez.GattService1", &svc_props);
    g_variant_builder_add(&root, "{oa{sa{sv}}}", BLE_SVC_PATH, &svc_ifaces);

    /* Characteristic object */
    GVariantBuilder chr_ifaces;
    g_variant_builder_init(&chr_ifaces, G_VARIANT_TYPE("a{sa{sv}}"));
    GVariantBuilder chr_props;
    g_variant_builder_init(&chr_props, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&chr_props, "{sv}", "UUID", g_variant_new_string(SCRATCH_BLE_PSM_CHAR_UUID));
    g_variant_builder_add(&chr_props, "{sv}", "Service", g_variant_new_object_path(BLE_SVC_PATH));
    GVariantBuilder flags;
    g_variant_builder_init(&flags, G_VARIANT_TYPE("as"));
    g_variant_builder_add(&flags, "s", "read");
    g_variant_builder_add(&chr_props, "{sv}", "Flags", g_variant_builder_end(&flags));
    g_variant_builder_add(&chr_ifaces, "{sa{sv}}", "org.bluez.GattCharacteristic1", &chr_props);
    g_variant_builder_add(&root, "{oa{sa{sv}}}", BLE_CHR_PATH, &chr_ifaces);

    return g_variant_new("(a{oa{sa{sv}}})", &root);
}

static void on_objmgr_method(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *object_path,
    const gchar *iface_name,
    const gchar *method_name,
    GVariant *params,
    GDBusMethodInvocation *invocation,
    gpointer user_data
) {
    (void)conn;
    (void)sender;
    (void)object_path;
    (void)iface_name;
    (void)params;
    (void)user_data;

    assert(invocation != NULL);
    assert(method_name != NULL);

    if (strcmp(method_name, "GetManagedObjects") == 0) {
        g_dbus_method_invocation_return_value(invocation, build_managed_objects_variant());
        return;
    }
    g_dbus_method_invocation_return_error(
        invocation,
        G_DBUS_ERROR,
        G_DBUS_ERROR_UNKNOWN_METHOD,
        "Unknown method"
    );
}

static void on_chr_method(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *object_path,
    const gchar *iface_name,
    const gchar *method_name,
    GVariant *params,
    GDBusMethodInvocation *invocation,
    gpointer user_data
) {
    (void)conn;
    (void)sender;
    (void)object_path;
    (void)iface_name;
    (void)params;

    assert(invocation != NULL);
    assert(user_data != NULL);

    scratch_ble_sync_t *ble = (scratch_ble_sync_t *)user_data;
    if (strcmp(method_name, "ReadValue") == 0) {
        const unsigned int psm = (unsigned int)scratch_ble_sync_get_psm(ble);
        GVariantBuilder ay;
        g_variant_builder_init(&ay, G_VARIANT_TYPE("ay"));
        g_variant_builder_add(&ay, "y", (guchar)((psm >> 8U) & 0xFFU));
        g_variant_builder_add(&ay, "y", (guchar)(psm & 0xFFU));
        g_dbus_method_invocation_return_value(invocation, g_variant_new("(ay)", &ay));
        return;
    }
    g_dbus_method_invocation_return_error(
        invocation,
        G_DBUS_ERROR,
        G_DBUS_ERROR_UNKNOWN_METHOD,
        "Unknown method"
    );
}

static GVariant *on_gatt_get_prop(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *object_path,
    const gchar *iface_name,
    const gchar *prop_name,
    GError **error,
    gpointer user_data
) {
    (void)conn;
    (void)sender;
    (void)object_path;
    (void)error;
    (void)user_data;

    assert(iface_name != NULL);
    assert(prop_name != NULL);

    if (strcmp(iface_name, "org.bluez.GattService1") == 0) {
        if (strcmp(prop_name, "UUID") == 0) {
            return g_variant_new_string(SCRATCH_BLE_SERVICE_UUID);
        }
        if (strcmp(prop_name, "Primary") == 0) {
            return g_variant_new_boolean(TRUE);
        }
    } else if (strcmp(iface_name, "org.bluez.GattCharacteristic1") == 0) {
        if (strcmp(prop_name, "UUID") == 0) {
            return g_variant_new_string(SCRATCH_BLE_PSM_CHAR_UUID);
        }
        if (strcmp(prop_name, "Service") == 0) {
            return g_variant_new_object_path(BLE_SVC_PATH);
        }
        if (strcmp(prop_name, "Flags") == 0) {
            GVariantBuilder b;
            g_variant_builder_init(&b, G_VARIANT_TYPE("as"));
            g_variant_builder_add(&b, "s", "read");
            return g_variant_builder_end(&b);
        }
    }
    return NULL;
}

static void on_adv_method(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *object_path,
    const gchar *iface_name,
    const gchar *method_name,
    GVariant *params,
    GDBusMethodInvocation *invocation,
    gpointer user_data
) {
    (void)conn;
    (void)sender;
    (void)object_path;
    (void)iface_name;
    (void)params;
    (void)user_data;

    assert(invocation != NULL);
    assert(method_name != NULL);

    if (strcmp(method_name, "Release") == 0) {
        g_dbus_method_invocation_return_value(invocation, NULL);
        return;
    }
    g_dbus_method_invocation_return_error(
        invocation,
        G_DBUS_ERROR,
        G_DBUS_ERROR_UNKNOWN_METHOD,
        "Unknown method"
    );
}

static GVariant *on_adv_get_prop(
    GDBusConnection *conn,
    const gchar *sender,
    const gchar *object_path,
    const gchar *iface_name,
    const gchar *prop_name,
    GError **error,
    gpointer user_data
) {
    (void)conn;
    (void)sender;
    (void)object_path;
    (void)iface_name;
    (void)error;
    (void)user_data;

    assert(prop_name != NULL);
    _Static_assert(sizeof(SCRATCH_BLE_SERVICE_UUID) > 1U, "BLE service UUID required");

    if (strcmp(prop_name, "Type") == 0) {
        return g_variant_new_string("peripheral");
    }
    if (strcmp(prop_name, "ServiceUUIDs") == 0) {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("as"));
        g_variant_builder_add(&b, "s", SCRATCH_BLE_SERVICE_UUID);
        return g_variant_builder_end(&b);
    }
    return NULL;
}

/* ==================== L2CAP Socket & BlueZ D-Bus Helpers ==================== */

/** Open, configure, bind, and listen on a dynamic LE L2CAP CoC socket. */
static int open_l2cap_listener(uint16_t *out_psm) {
    assert(out_psm != NULL);
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");

    *out_psm = 0U;
    const int fd = socket(SCRATCH_AF_BLUETOOTH, SOCK_SEQPACKET, SCRATCH_BTPROTO_L2CAP);
    if (fd < 0) {
        return -1;
    }
    const scratch_bt_security_t sec = { SCRATCH_BT_SECURITY_LOW, 0U };
    (void)setsockopt(fd, SCRATCH_SOL_BLUETOOTH, SCRATCH_BT_SECURITY, &sec, sizeof(sec));

    scratch_sockaddr_l2_t addr;
    memset(&addr, 0, sizeof(addr));
    addr.l2_family = SCRATCH_AF_BLUETOOTH;
    addr.l2_bdaddr_type = SCRATCH_BDADDR_LE_PUBLIC;
    addr.l2_psm = 0U;

    bool bound = (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
    for (uint16_t probe = 0U; !bound && probe < BLE_MAX_PSM_PROBES; ++probe) {
        const uint16_t psm = (uint16_t)(SCRATCH_BLE_PSM_DYNAMIC_BASE + probe);
        addr.l2_psm = host_to_le16(psm);
        if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound = true;
        }
    }
    if (!bound) {
        (void)close(fd);
        return -1;
    }

    scratch_sockaddr_l2_t actual;
    socklen_t alen = (socklen_t)sizeof(actual);
    memset(&actual, 0, sizeof(actual));
    if (getsockname(fd, (struct sockaddr *)&actual, &alen) != 0 || listen(fd, 4) != 0) {
        (void)close(fd);
        return -1;
    }
    const uint16_t assigned = le16_to_host(actual.l2_psm);
    if (assigned == 0U) {
        (void)close(fd);
        return -1;
    }
    *out_psm = assigned;
    return fd;
}

/** Query BlueZ ObjectManager for the first powered BLE adapter path. */
static bool find_powered_bluez_adapter(GDBusConnection *bus, char *out_path, size_t out_cap) {
    assert(bus != NULL);
    assert(out_path != NULL);
    assert(out_cap > 1U);

    out_path[0] = '\0';
    GError *err = NULL;
    GVariant *res = g_dbus_connection_call_sync(
        bus,
        "org.bluez",
        "/",
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        NULL,
        G_VARIANT_TYPE("(a{oa{sa{sv}}})"),
        G_DBUS_CALL_FLAGS_NONE,
        1500,
        NULL,
        &err
    );
    if (res == NULL) {
        g_clear_error(&err);
        return false;
    }

    GVariant *objects = g_variant_get_child_value(res, 0);
    GVariantIter iter;
    g_variant_iter_init(&iter, objects);
    const gchar *obj_path = NULL;
    GVariant *ifaces = NULL;
    bool found = false;

    for (size_t i = 0U; i < BLE_MAX_MANAGED_OBJECTS && g_variant_iter_next(&iter, "{&o@a{sa{sv}}}", &obj_path, &ifaces); ++i) {
        GVariant *adapter = g_variant_lookup_value(ifaces, "org.bluez.Adapter1", G_VARIANT_TYPE("a{sv}"));
        GVariant *gatt = g_variant_lookup_value(ifaces, "org.bluez.GattManager1", G_VARIANT_TYPE("a{sv}"));
        if (adapter != NULL && gatt != NULL && !found) {
            gboolean powered = FALSE;
            if (g_variant_lookup(adapter, "Powered", "b", &powered) && powered) {
                const int w = snprintf(out_path, out_cap, "%s", obj_path);
                found = (w > 0 && (size_t)w < out_cap);
            }
        }
        g_clear_pointer(&adapter, g_variant_unref);
        g_clear_pointer(&gatt, g_variant_unref);
        g_variant_unref(ifaces);
        if (found) {
            break;
        }
    }
    g_variant_unref(objects);
    g_variant_unref(res);
    return found;
}

static bool register_bluez_objects(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    assert(ble->bus != NULL);

    static const GDBusInterfaceVTable OBJMGR_VT = { on_objmgr_method, NULL, NULL, { 0 } };
    static const GDBusInterfaceVTable SVC_VT = { NULL, on_gatt_get_prop, NULL, { 0 } };
    static const GDBusInterfaceVTable CHR_VT = { on_chr_method, on_gatt_get_prop, NULL, { 0 } };
    static const GDBusInterfaceVTable ADV_VT = { on_adv_method, on_adv_get_prop, NULL, { 0 } };

    GError *err = NULL;
    ble->node_info = g_dbus_node_info_new_for_xml(BLE_INTROSPECTION_XML, &err);
    if (ble->node_info == NULL) {
        g_clear_error(&err);
        return false;
    }

    ble->reg_objmgr = g_dbus_connection_register_object(
        ble->bus, BLE_APP_PATH, ble->node_info->interfaces[0], &OBJMGR_VT, ble, NULL, &err
    );
    if (ble->reg_objmgr == 0U) {
        g_clear_error(&err);
        return false;
    }
    ble->reg_svc = g_dbus_connection_register_object(
        ble->bus, BLE_SVC_PATH, ble->node_info->interfaces[1], &SVC_VT, ble, NULL, &err
    );
    ble->reg_chr = g_dbus_connection_register_object(
        ble->bus, BLE_CHR_PATH, ble->node_info->interfaces[2], &CHR_VT, ble, NULL, &err
    );
    ble->reg_adv = g_dbus_connection_register_object(
        ble->bus, BLE_ADV_PATH, ble->node_info->interfaces[3], &ADV_VT, ble, NULL, &err
    );
    g_clear_error(&err);
    return (ble->reg_svc != 0U && ble->reg_chr != 0U && ble->reg_adv != 0U);
}

static bool register_with_bluez_managers(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    assert(ble->bus != NULL);

    GError *err = NULL;
    GVariantBuilder empty_opts;
    g_variant_builder_init(&empty_opts, G_VARIANT_TYPE("a{sv}"));
    GVariant *res = g_dbus_connection_call_sync(
        ble->bus,
        "org.bluez",
        ble->adapter_path,
        "org.bluez.GattManager1",
        "RegisterApplication",
        g_variant_new("(oa{sv})", BLE_APP_PATH, &empty_opts),
        NULL,
        G_DBUS_CALL_FLAGS_NONE,
        2000,
        NULL,
        &err
    );
    if (res == NULL) {
        g_clear_error(&err);
        return false;
    }
    g_variant_unref(res);
    ble->gatt_registered = true;

    GVariantBuilder adv_opts;
    g_variant_builder_init(&adv_opts, G_VARIANT_TYPE("a{sv}"));
    res = g_dbus_connection_call_sync(
        ble->bus,
        "org.bluez",
        ble->adapter_path,
        "org.bluez.LEAdvertisingManager1",
        "RegisterAdvertisement",
        g_variant_new("(oa{sv})", BLE_ADV_PATH, &adv_opts),
        NULL,
        G_DBUS_CALL_FLAGS_NONE,
        2000,
        NULL,
        &err
    );
    if (res != NULL) {
        g_variant_unref(res);
        ble->adv_registered = true;
    } else {
        g_clear_error(&err);
    }
    return true;
}

static void unregister_bluez_dbus(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    _Static_assert(sizeof(ble->adapter_path) == 128U, "adapter path cap");

    if (ble->bus != NULL) {
        if (ble->adv_registered && ble->adapter_path[0] != '\0') {
            GVariant *r = g_dbus_connection_call_sync(
                ble->bus, "org.bluez", ble->adapter_path, "org.bluez.LEAdvertisingManager1",
                "UnregisterAdvertisement", g_variant_new("(o)", BLE_ADV_PATH),
                NULL, G_DBUS_CALL_FLAGS_NONE, 500, NULL, NULL
            );
            g_clear_pointer(&r, g_variant_unref);
            ble->adv_registered = false;
        }
        if (ble->gatt_registered && ble->adapter_path[0] != '\0') {
            GVariant *r = g_dbus_connection_call_sync(
                ble->bus, "org.bluez", ble->adapter_path, "org.bluez.GattManager1",
                "UnregisterApplication", g_variant_new("(o)", BLE_APP_PATH),
                NULL, G_DBUS_CALL_FLAGS_NONE, 500, NULL, NULL
            );
            g_clear_pointer(&r, g_variant_unref);
            ble->gatt_registered = false;
        }
        if (ble->reg_adv != 0U) {
            (void)g_dbus_connection_unregister_object(ble->bus, ble->reg_adv);
            ble->reg_adv = 0U;
        }
        if (ble->reg_chr != 0U) {
            (void)g_dbus_connection_unregister_object(ble->bus, ble->reg_chr);
            ble->reg_chr = 0U;
        }
        if (ble->reg_svc != 0U) {
            (void)g_dbus_connection_unregister_object(ble->bus, ble->reg_svc);
            ble->reg_svc = 0U;
        }
        if (ble->reg_objmgr != 0U) {
            (void)g_dbus_connection_unregister_object(ble->bus, ble->reg_objmgr);
            ble->reg_objmgr = 0U;
        }
        g_clear_object(&ble->bus);
    }
    g_clear_pointer(&ble->node_info, g_dbus_node_info_unref);
    ble->adapter_path[0] = '\0';
}

/* ==================== L2CAP Accept Worker Thread ==================== */

static void *ble_accept_thread_main(void *arg) {
    assert(arg != NULL);
    scratch_ble_sync_t *ble = (scratch_ble_sync_t *)arg;
    assert(ble->listen_fd >= 0);

    for (uint64_t iter = 0U; iter < UINT64_MAX; ++iter) {
        pthread_mutex_lock(&ble->lock);
        const bool stopping = ble->stop_requested;
        const int lfd = ble->listen_fd;
        const int wfd = ble->wake_pipe[0];
        pthread_mutex_unlock(&ble->lock);

        if (stopping || lfd < 0 || wfd < 0) {
            break;
        }

        struct pollfd fds[2];
        fds[0].fd = lfd;
        fds[0].events = POLLIN;
        fds[0].revents = 0;
        fds[1].fd = wfd;
        fds[1].events = POLLIN;
        fds[1].revents = 0;

        const int rc = poll(fds, 2U, BLE_ACCEPT_POLL_MS);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (rc == 0) {
            continue;
        }
        const unsigned int rev1 = (unsigned int)fds[1].revents;
        const unsigned int rev0 = (unsigned int)fds[0].revents;
        if ((rev1 & ((unsigned int)POLLIN | (unsigned int)POLLHUP | (unsigned int)POLLERR)) != 0U) {
            break;
        }
        if ((rev0 & (unsigned int)POLLIN) != 0U) {
            scratch_sockaddr_l2_t peer;
            socklen_t plen = (socklen_t)sizeof(peer);
            const int cfd = accept(lfd, (struct sockaddr *)&peer, &plen);
            if (cfd >= 0) {
                if (ble->stream_cb != NULL) {
                    ble->stream_cb(cfd, false, ble->user_data);
                } else {
                    (void)close(cfd);
                }
            }
        }
    }
    return NULL;
}

/* ==================== Outbound BLE Peer Dialing ==================== */

static bool read_remote_psm_char(GDBusConnection *bus, const char *char_path, uint16_t *out_psm) {
    assert(bus != NULL);
    assert(char_path != NULL);
    assert(out_psm != NULL);

    GVariantBuilder opts;
    g_variant_builder_init(&opts, G_VARIANT_TYPE("a{sv}"));
    GError *err = NULL;
    GVariant *res = g_dbus_connection_call_sync(
        bus, "org.bluez", char_path, "org.bluez.GattCharacteristic1", "ReadValue",
        g_variant_new("(a{sv})", &opts), G_VARIANT_TYPE("(ay)"),
        G_DBUS_CALL_FLAGS_NONE, 2000, NULL, &err
    );
    if (res == NULL) {
        g_clear_error(&err);
        return false;
    }
    GVariant *ay = g_variant_get_child_value(res, 0);
    gsize n_bytes = 0U;
    const uint8_t *raw = (const uint8_t *)g_variant_get_fixed_array(ay, &n_bytes, sizeof(uint8_t));
    bool ok = false;
    if (raw != NULL && n_bytes == 2U) {
        const uint16_t psm = decode_psm_bytes(raw);
        if (psm > 0U) {
            *out_psm = psm;
            ok = true;
        }
    }
    g_variant_unref(ay);
    g_variant_unref(res);
    return ok;
}

static int connect_l2cap_peer(const char *addr_str, const char *addr_type_str, uint16_t psm) {
    assert(addr_str != NULL);
    assert(psm > 0U);

    scratch_bdaddr_t bd;
    if (!parse_bdaddr(addr_str, &bd)) {
        return -1;
    }
    const int fd = socket(SCRATCH_AF_BLUETOOTH, SOCK_SEQPACKET, SCRATCH_BTPROTO_L2CAP);
    if (fd < 0) {
        return -1;
    }
    const scratch_bt_security_t sec = { SCRATCH_BT_SECURITY_LOW, 0U };
    (void)setsockopt(fd, SCRATCH_SOL_BLUETOOTH, SCRATCH_BT_SECURITY, &sec, sizeof(sec));

    scratch_sockaddr_l2_t dest;
    memset(&dest, 0, sizeof(dest));
    dest.l2_family = SCRATCH_AF_BLUETOOTH;
    dest.l2_psm = host_to_le16(psm);
    dest.l2_bdaddr = bd;
    dest.l2_bdaddr_type = (addr_type_str != NULL && strcmp(addr_type_str, "random") == 0)
        ? SCRATCH_BDADDR_LE_RANDOM
        : SCRATCH_BDADDR_LE_PUBLIC;

    if (connect(fd, (const struct sockaddr *)&dest, sizeof(dest)) != 0) {
        (void)close(fd);
        return -1;
    }
    return fd;
}

static bool lookup_device_for_char_path(
    GVariant *objects,
    const char *char_path,
    char *out_addr,
    size_t addr_cap,
    char *out_type,
    size_t type_cap
) {
    assert(objects != NULL);
    assert(char_path != NULL);

    GVariantIter iter;
    g_variant_iter_init(&iter, objects);
    const gchar *obj_path = NULL;
    GVariant *ifaces = NULL;
    bool found = false;

    for (size_t i = 0U; i < BLE_MAX_MANAGED_OBJECTS && g_variant_iter_next(&iter, "{&o@a{sa{sv}}}", &obj_path, &ifaces); ++i) {
        const size_t olen = strlen(obj_path);
        if (olen > 1U && strncmp(char_path, obj_path, olen) == 0 && char_path[olen] == '/') {
            GVariant *dev = g_variant_lookup_value(ifaces, "org.bluez.Device1", G_VARIANT_TYPE("a{sv}"));
            if (dev != NULL) {
                const gchar *addr = NULL;
                const gchar *atype = NULL;
                if (g_variant_lookup(dev, "Address", "&s", &addr) && addr != NULL) {
                    (void)snprintf(out_addr, addr_cap, "%s", addr);
                    if (g_variant_lookup(dev, "AddressType", "&s", &atype) && atype != NULL) {
                        (void)snprintf(out_type, type_cap, "%s", atype);
                    } else {
                        (void)snprintf(out_type, type_cap, "public");
                    }
                    found = true;
                }
                g_variant_unref(dev);
            }
        }
        g_variant_unref(ifaces);
        if (found) {
            break;
        }
    }
    return found;
}

/* ==================== Public API Implementation ==================== */

scratch_ble_sync_t *scratch_ble_sync_create(
    const char *local_peer_id,
    scratch_ble_stream_cb stream_cb,
    void *user_data
) {
    _Static_assert(sizeof(SCRATCH_BLE_SERVICE_UUID) > 1U, "BLE service UUID required");
    _Static_assert(sizeof(SCRATCH_BLE_PSM_CHAR_UUID) > 1U, "BLE char UUID required");

    scratch_ble_sync_t *ble = (scratch_ble_sync_t *)calloc(1U, sizeof(scratch_ble_sync_t));
    if (ble == NULL) {
        return NULL;
    }
    if (pthread_mutex_init(&ble->lock, NULL) != 0) {
        free(ble);
        return NULL;
    }
    if (local_peer_id != NULL) {
        (void)snprintf(ble->local_peer_id, sizeof(ble->local_peer_id), "%s", local_peer_id);
    }
    ble->stream_cb = stream_cb;
    ble->user_data = user_data;
    ble->listen_fd = -1;
    ble->wake_pipe[0] = -1;
    ble->wake_pipe[1] = -1;
    return ble;
}

bool scratch_ble_sync_start(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    if (ble == NULL) {
        return false;
    }
    assert(ble->listen_fd >= -1);

    scratch_ble_sync_stop(ble);

    uint16_t bound_psm = 0U;
    const int lfd = open_l2cap_listener(&bound_psm);
    if (lfd < 0) {
        return false;
    }

    GError *err = NULL;
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SYSTEM, NULL, &err);
    char adapter[128];
    int wpipe[2] = { -1, -1 };
    if (bus == NULL || !find_powered_bluez_adapter(bus, adapter, sizeof(adapter)) || pipe(wpipe) != 0) {
        g_clear_error(&err);
        g_clear_object(&bus);
        (void)close(lfd);
        return false;
    }

    pthread_mutex_lock(&ble->lock);
    ble->listen_fd = lfd;
    ble->wake_pipe[0] = wpipe[0];
    ble->wake_pipe[1] = wpipe[1];
    ble->psm = bound_psm;
    ble->bus = bus;
    (void)snprintf(ble->adapter_path, sizeof(ble->adapter_path), "%s", adapter);
    ble->stop_requested = false;
    pthread_mutex_unlock(&ble->lock);

    if (!register_bluez_objects(ble) || !register_with_bluez_managers(ble)
        || pthread_create(&ble->accept_thread, NULL, ble_accept_thread_main, ble) != 0) {
        scratch_ble_sync_stop(ble);
        return false;
    }
    pthread_mutex_lock(&ble->lock);
    ble->thread_started = true;
    ble->active = true;
    pthread_mutex_unlock(&ble->lock);
    return true;
}

void scratch_ble_sync_trigger_scan(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    if (ble == NULL) {
        return;
    }
    assert(ble->listen_fd >= -1);

    pthread_mutex_lock(&ble->lock);
    GDBusConnection *bus = (ble->bus != NULL) ? (GDBusConnection *)g_object_ref(ble->bus) : NULL;
    pthread_mutex_unlock(&ble->lock);
    if (bus == NULL) {
        return;
    }

    GError *err = NULL;
    GVariant *res = g_dbus_connection_call_sync(
        bus, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
        NULL, G_VARIANT_TYPE("(a{oa{sa{sv}}})"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, &err
    );
    if (res == NULL) {
        g_clear_error(&err);
        g_object_unref(bus);
        return;
    }

    GVariant *objects = g_variant_get_child_value(res, 0);
    GVariantIter iter;
    g_variant_iter_init(&iter, objects);
    const gchar *obj_path = NULL;
    GVariant *ifaces = NULL;

    for (size_t i = 0U; i < BLE_MAX_MANAGED_OBJECTS && g_variant_iter_next(&iter, "{&o@a{sa{sv}}}", &obj_path, &ifaces); ++i) {
        GVariant *chr = g_variant_lookup_value(ifaces, "org.bluez.GattCharacteristic1", G_VARIANT_TYPE("a{sv}"));
        if (chr != NULL) {
            const gchar *uuid = NULL;
            uint16_t remote_psm = 0U;
            char addr[32];
            char atype[16];
            if (g_variant_lookup(chr, "UUID", "&s", &uuid) && uuid != NULL
                && strcmp(uuid, SCRATCH_BLE_PSM_CHAR_UUID) == 0
                && read_remote_psm_char(bus, obj_path, &remote_psm)
                && lookup_device_for_char_path(objects, obj_path, addr, sizeof(addr), atype, sizeof(atype))) {
                const int cfd = connect_l2cap_peer(addr, atype, remote_psm);
                if (cfd >= 0) {
                    if (ble->stream_cb != NULL) {
                        ble->stream_cb(cfd, true, ble->user_data);
                    } else {
                        (void)close(cfd);
                    }
                }
            }
            g_variant_unref(chr);
        }
        g_variant_unref(ifaces);
    }
    g_variant_unref(objects);
    g_variant_unref(res);
    g_object_unref(bus);
}

void scratch_ble_sync_stop(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    if (ble == NULL) {
        return;
    }
    assert(ble->listen_fd >= -1);

    pthread_mutex_lock(&ble->lock);
    ble->stop_requested = true;
    const bool join_needed = ble->thread_started;
    const int wake_wr = ble->wake_pipe[1];
    pthread_mutex_unlock(&ble->lock);

    if (wake_wr >= 0) {
        const uint8_t ping = 1U;
        const ssize_t ignored = write(wake_wr, &ping, 1U);
        (void)ignored;
    }
    if (join_needed) {
        (void)pthread_join(ble->accept_thread, NULL);
    }

    pthread_mutex_lock(&ble->lock);
    ble->thread_started = false;
    ble->active = false;
    ble->psm = 0U;
    if (ble->listen_fd >= 0) {
        (void)close(ble->listen_fd);
        ble->listen_fd = -1;
    }
    if (ble->wake_pipe[0] >= 0) {
        (void)close(ble->wake_pipe[0]);
        ble->wake_pipe[0] = -1;
    }
    if (ble->wake_pipe[1] >= 0) {
        (void)close(ble->wake_pipe[1]);
        ble->wake_pipe[1] = -1;
    }
    pthread_mutex_unlock(&ble->lock);

    unregister_bluez_dbus(ble);
}

bool scratch_ble_sync_is_active(const scratch_ble_sync_t *ble) {
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");
    if (ble == NULL) {
        return false;
    }
    assert(ble->listen_fd >= -1);
    return ble->active;
}

uint16_t scratch_ble_sync_get_psm(const scratch_ble_sync_t *ble) {
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");
    if (ble == NULL) {
        return 0U;
    }
    assert(ble->listen_fd >= -1);
    return ble->psm;
}

void scratch_ble_sync_destroy(scratch_ble_sync_t *ble) {
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");
    if (ble == NULL) {
        return;
    }
    assert(ble->listen_fd >= -1);
    scratch_ble_sync_stop(ble);
    (void)pthread_mutex_destroy(&ble->lock);
    free(ble);
}
