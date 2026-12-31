/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ble_sync.c
 * @brief Opt-in Bluetooth LE L2CAP Connection-Oriented Channel (CoC) proximity
 *        transport via Linux BlueZ (`AF_BLUETOOTH`/`BTPROTO_L2CAP` + GDBus
 *        `org.bluez.LEAdvertisingManager1` / `GattManager1`) with a
 *        `SOCK_SEQPACKET` <-> `SOCK_STREAM` MTU-fragmenting bridge.
 */

#include "ble_sync.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Linux kernel Bluetooth L2CAP ABI constants (self-contained, no libbluetooth-dev). */
#define SCRATCH_AF_BLUETOOTH      31
#define SCRATCH_BTPROTO_L2CAP     0
#define SCRATCH_SOL_BLUETOOTH     274
#define SCRATCH_BT_SECURITY       4
#define SCRATCH_BT_SNDMTU         12
#define SCRATCH_BT_RCVMTU         13
#define SCRATCH_BT_SECURITY_LOW   1U
#define SCRATCH_BDADDR_LE_PUBLIC  1U
#define SCRATCH_BDADDR_LE_RANDOM  2U

/** Default and clamped LE L2CAP CoC MTU bounds (Bluetooth Core Spec Vol 3 Part A §4.22). */
#define BLE_DEFAULT_MTU           672U
#define BLE_MIN_MTU               23U
#define BLE_MAX_MTU               65535U

/** Maximum dynamic LE PSM probes when kernel auto-assign is unavailable. */
#define BLE_MAX_PSM_PROBES        128U

/** Maximum BlueZ D-Bus managed objects scanned in one discovery pass. */
#define BLE_MAX_MANAGED_OBJECTS   512U

/** Maximum concurrent active L2CAP-to-stream pump threads. */
#define BLE_MAX_PUMPS             8U

/** Bounded non-blocking L2CAP connect timeout in milliseconds. */
#define BLE_CONNECT_TIMEOUT_MS    5000

/** Bounded BLE discovery scan window in milliseconds. */
#define BLE_DISCOVERY_WINDOW_MS   1500

/** Maximum poll iterations per pump thread (~256 MiB at 256B MTU). */
#define BLE_MAX_PUMP_ITERS        2097152U

/** Maximum I/O retries for a single pump send/write operation. */
#define BLE_MAX_PUMP_IO_LOOPS     4096U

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

/** Refcounted shared guard for async BlueZ GDBus registration callbacks. */
typedef struct {
    pthread_mutex_t mu;
    scratch_ble_sync_t *owner;
    size_t refs;
} ble_reg_ctx_t;

/** Bidirectional L2CAP `SOCK_SEQPACKET` <-> `AF_UNIX` `SOCK_STREAM` pump context. */
typedef struct {
    scratch_ble_sync_t *ble;
    size_t slot_idx;
    int l2cap_fd;
    int stream_fd;
    uint16_t snd_mtu;
    uint16_t rcv_mtu;
} ble_pump_ctx_t;

/** Internal BLE transport instance. */
struct scratch_ble_sync {
    char local_peer_id[33];
    scratch_ble_stream_cb stream_cb;
    scratch_ble_stream_addr_cb addr_cb;
    void *user_data;

    pthread_mutex_t lock;
    pthread_cond_t pump_cond;
    atomic_bool active;
    atomic_uint_least16_t psm;
    bool stop_requested;
    bool thread_started;
    pthread_t accept_thread;

    int listen_fd;
    int wake_pipe[2];

    int pump_l2cap_fds[BLE_MAX_PUMPS];
    int pump_stream_fds[BLE_MAX_PUMPS];
    size_t active_pumps;

    GDBusConnection *bus;
    GDBusNodeInfo *node_info;
    GCancellable *dbus_cancel;
    ble_reg_ctx_t *reg_ctx;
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

static uint64_t ble_now_mono_ms(void) {
    _Static_assert(BLE_CONNECT_TIMEOUT_MS > 0, "connect timeout positive");
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    assert(ts.tv_nsec >= 0);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
}

static bool init_ble_mono_cond(pthread_cond_t *cond) {
    assert(cond != NULL);
    _Static_assert(CLOCK_MONOTONIC >= 0, "CLOCK_MONOTONIC valid");

    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) {
        return false;
    }
    const bool ok = (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) == 0)
        && (pthread_cond_init(cond, &cattr) == 0);
    (void)pthread_condattr_destroy(&cattr);
    return ok;
}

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

/** Format Bluetooth wire-order `bdaddr_t` into `"AA:BB:CC:DD:EE:FF"`. */
static void format_bdaddr(const scratch_bdaddr_t *bd, char out[18]) {
    assert(bd != NULL);
    assert(out != NULL);
    (void)snprintf(
        out, 18U, "%02X:%02X:%02X:%02X:%02X:%02X",
        (unsigned int)bd->b[5], (unsigned int)bd->b[4], (unsigned int)bd->b[3],
        (unsigned int)bd->b[2], (unsigned int)bd->b[1], (unsigned int)bd->b[0]
    );
}

static uint16_t clamp_ble_mtu(uint16_t raw_mtu) {
    _Static_assert(BLE_MIN_MTU == 23U, "min MTU 23 per BT Core Spec");
    _Static_assert(BLE_DEFAULT_MTU == 672U, "default MTU 672");
    if (raw_mtu == 0U) {
        return (uint16_t)BLE_DEFAULT_MTU;
    }
    if (raw_mtu < (uint16_t)BLE_MIN_MTU) {
        return (uint16_t)BLE_MIN_MTU;
    }
    return raw_mtu;
}

static uint16_t query_l2cap_mtu(int fd, int optname, uint16_t override_mtu) {
    assert(fd >= 0);
    assert(optname == SCRATCH_BT_SNDMTU || optname == SCRATCH_BT_RCVMTU);

    if (override_mtu > 0U) {
        return clamp_ble_mtu(override_mtu);
    }
    uint16_t mtu = 0U;
    socklen_t len = (socklen_t)sizeof(mtu);
    if (getsockopt(fd, SCRATCH_SOL_BLUETOOTH, optname, &mtu, &len) != 0 || len != sizeof(mtu)) {
        return (uint16_t)BLE_DEFAULT_MTU;
    }
    return clamp_ble_mtu(mtu);
}

/* ==================== SOCK_SEQPACKET <-> SOCK_STREAM Bridge Pump ==================== */

static bool pump_write_all_stream(int fd, const uint8_t *buf, size_t len) {
    assert(fd >= 0);
    assert(buf != NULL || len == 0U);

    size_t off = 0U;
    for (size_t i = 0U; i < BLE_MAX_PUMP_IO_LOOPS && off < len; ++i) {
        struct pollfd pfd = { fd, POLLOUT, 0 };
        const int prc = poll(&pfd, 1U, 15000);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0) {
            return false;
        }
        const ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        off += (size_t)n;
    }
    return off == len;
}

static bool pump_send_seqpacket(int fd, const uint8_t *buf, size_t len) {
    assert(fd >= 0);
    assert(buf != NULL && len > 0U);

    for (size_t i = 0U; i < BLE_MAX_PUMP_IO_LOOPS; ++i) {
        struct pollfd pfd = { fd, POLLOUT, 0 };
        const int prc = poll(&pfd, 1U, 15000);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0) {
            return false;
        }
        const ssize_t n = send(fd, buf, len, MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
            continue;
        }
        return (n == (ssize_t)len);
    }
    return false;
}

static bool pump_forward_l2cap_to_stream(int l2cap_fd, int stream_fd, uint8_t *rx_buf, uint16_t rcv_mtu) {
    assert(l2cap_fd >= 0 && stream_fd >= 0);
    assert(rx_buf != NULL && rcv_mtu >= BLE_MIN_MTU);

    struct iovec iov = { rx_buf, (size_t)rcv_mtu };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1U;

    const ssize_t n = recvmsg(l2cap_fd, &msg, 0);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
        return true;
    }
    if (n <= 0 || ((unsigned int)msg.msg_flags & (unsigned int)MSG_TRUNC) != 0U) {
        return false;
    }
    return pump_write_all_stream(stream_fd, rx_buf, (size_t)n);
}

static bool pump_forward_stream_to_l2cap(int stream_fd, int l2cap_fd, uint8_t *tx_buf, uint16_t snd_mtu) {
    assert(stream_fd >= 0 && l2cap_fd >= 0);
    assert(tx_buf != NULL && snd_mtu >= BLE_MIN_MTU);

    const ssize_t n = recv(stream_fd, tx_buf, (size_t)snd_mtu, 0);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
        return true;
    }
    if (n <= 0) {
        return false;
    }
    return pump_send_seqpacket(l2cap_fd, tx_buf, (size_t)n);
}

static void ble_pump_release_slot(ble_pump_ctx_t *ctx) {
    assert(ctx != NULL);
    assert(ctx->ble != NULL);

    scratch_ble_sync_t *ble = ctx->ble;
    pthread_mutex_lock(&ble->lock);
    if (ctx->slot_idx < BLE_MAX_PUMPS) {
        ble->pump_l2cap_fds[ctx->slot_idx] = -1;
        ble->pump_stream_fds[ctx->slot_idx] = -1;
    }
    pthread_mutex_unlock(&ble->lock);

    (void)shutdown(ctx->l2cap_fd, SHUT_RDWR);
    (void)shutdown(ctx->stream_fd, SHUT_RDWR);
    (void)close(ctx->l2cap_fd);
    (void)close(ctx->stream_fd);

    pthread_mutex_lock(&ble->lock);
    if (ble->active_pumps > 0U) {
        ble->active_pumps--;
    }
    (void)pthread_cond_broadcast(&ble->pump_cond);
    pthread_mutex_unlock(&ble->lock);
}

static void *ble_l2cap_pump_main(void *arg) {
    assert(arg != NULL);
    ble_pump_ctx_t *ctx = (ble_pump_ctx_t *)arg;
    assert(ctx->l2cap_fd >= 0 && ctx->stream_fd >= 0);

    uint8_t *rx_buf = (uint8_t *)malloc((size_t)ctx->rcv_mtu);
    uint8_t *tx_buf = (uint8_t *)malloc((size_t)ctx->snd_mtu);
    if (rx_buf != NULL && tx_buf != NULL) {
        const unsigned int err_mask = (unsigned int)POLLERR | (unsigned int)POLLNVAL;
        for (size_t iter = 0U; iter < BLE_MAX_PUMP_ITERS; ++iter) {
            struct pollfd pfds[2] = {
                { ctx->l2cap_fd, POLLIN, 0 },
                { ctx->stream_fd, POLLIN, 0 }
            };
            const int rc = poll(pfds, 2U, -1);
            if (rc < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            const unsigned int r0 = (unsigned int)pfds[0].revents;
            const unsigned int r1 = (unsigned int)pfds[1].revents;
            if ((r0 & (unsigned int)POLLIN) != 0U
                && !pump_forward_l2cap_to_stream(ctx->l2cap_fd, ctx->stream_fd, rx_buf, ctx->rcv_mtu)) {
                break;
            }
            if ((r1 & (unsigned int)POLLIN) != 0U
                && !pump_forward_stream_to_l2cap(ctx->stream_fd, ctx->l2cap_fd, tx_buf, ctx->snd_mtu)) {
                break;
            }
            if (((r0 | r1) & err_mask) != 0U
                || (((r0 & (unsigned int)POLLHUP) != 0U) && ((r0 & (unsigned int)POLLIN) == 0U))
                || (((r1 & (unsigned int)POLLHUP) != 0U) && ((r1 & (unsigned int)POLLIN) == 0U))) {
                break;
            }
        }
    }
    free(rx_buf);
    free(tx_buf);
    ble_pump_release_slot(ctx);
    free(ctx);
    return NULL;
}

static void drain_ble_pumps(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    _Static_assert(BLE_MAX_PUMPS == 8U, "max pumps must be 8");

    pthread_mutex_lock(&ble->lock);
    for (size_t step = 0U; step < 1200U && ble->active_pumps > 0U; ++step) {
        for (size_t i = 0U; i < BLE_MAX_PUMPS; ++i) {
            if (ble->pump_l2cap_fds[i] >= 0) {
                (void)shutdown(ble->pump_l2cap_fds[i], SHUT_RDWR);
            }
            if (ble->pump_stream_fds[i] >= 0) {
                (void)shutdown(ble->pump_stream_fds[i], SHUT_RDWR);
            }
        }
        struct timespec dl;
        (void)clock_gettime(CLOCK_MONOTONIC, &dl);
        dl.tv_nsec += 50000000L;
        if (dl.tv_nsec >= 1000000000L) {
            dl.tv_sec += 1;
            dl.tv_nsec -= 1000000000L;
        }
        (void)pthread_cond_timedwait(&ble->pump_cond, &ble->lock, &dl);
    }
    pthread_mutex_unlock(&ble->lock);
}

static bool alloc_pump_slot(
    scratch_ble_sync_t *ble,
    int seqpacket_fd,
    int stream_fd,
    size_t *out_slot
) {
    assert(ble != NULL);
    assert(out_slot != NULL);

    pthread_mutex_lock(&ble->lock);
    size_t slot = BLE_MAX_PUMPS;
    if (!ble->stop_requested) {
        for (size_t i = 0U; i < BLE_MAX_PUMPS; ++i) {
            if (ble->pump_l2cap_fds[i] < 0) {
                slot = i;
                break;
            }
        }
    }
    if (slot >= BLE_MAX_PUMPS) {
        pthread_mutex_unlock(&ble->lock);
        return false;
    }
    ble->pump_l2cap_fds[slot] = seqpacket_fd;
    ble->pump_stream_fds[slot] = stream_fd;
    ble->active_pumps++;
    pthread_mutex_unlock(&ble->lock);
    *out_slot = slot;
    return true;
}

static bool spawn_detached_pump(ble_pump_ctx_t *ctx) {
    assert(ctx != NULL);
    assert(ctx->ble != NULL);

    pthread_attr_t attr;
    bool spawned = false;
    if (pthread_attr_init(&attr) == 0) {
        pthread_t thr;
        if (pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0
            && pthread_create(&thr, &attr, ble_l2cap_pump_main, ctx) == 0) {
            spawned = true;
        }
        (void)pthread_attr_destroy(&attr);
    }
    return spawned;
}

int scratch_ble_sync_bridge_seqpacket(
    scratch_ble_sync_t *ble,
    int seqpacket_fd,
    uint16_t snd_mtu_override,
    uint16_t rcv_mtu_override
) {
    assert(ble != NULL);
    assert(seqpacket_fd >= 0);

    if (ble == NULL || seqpacket_fd < 0) {
        return -1;
    }
    int pair[2] = { -1, -1 };
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) {
        return -1;
    }
    ble_pump_ctx_t *ctx = (ble_pump_ctx_t *)calloc(1U, sizeof(ble_pump_ctx_t));
    size_t slot = BLE_MAX_PUMPS;
    if (ctx == NULL || !alloc_pump_slot(ble, seqpacket_fd, pair[1], &slot)) {
        free(ctx);
        (void)close(pair[0]);
        (void)close(pair[1]);
        return -1;
    }
    ctx->ble = ble;
    ctx->slot_idx = slot;
    ctx->l2cap_fd = seqpacket_fd;
    ctx->stream_fd = pair[1];
    ctx->snd_mtu = query_l2cap_mtu(seqpacket_fd, SCRATCH_BT_SNDMTU, snd_mtu_override);
    ctx->rcv_mtu = query_l2cap_mtu(seqpacket_fd, SCRATCH_BT_RCVMTU, rcv_mtu_override);

    if (!spawn_detached_pump(ctx)) {
        pthread_mutex_lock(&ble->lock);
        ble->pump_l2cap_fds[slot] = -1;
        ble->pump_stream_fds[slot] = -1;
        if (ble->active_pumps > 0U) {
            ble->active_pumps--;
        }
        (void)pthread_cond_broadcast(&ble->pump_cond);
        pthread_mutex_unlock(&ble->lock);
        free(ctx);
        (void)close(pair[0]);
        (void)close(pair[1]);
        return -1;
    }
    return pair[0];
}

/* ==================== Async BlueZ Registration Guard ==================== */

static ble_reg_ctx_t *ble_reg_ctx_create(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    _Static_assert(BLE_MAX_PUMPS == 8U, "max pumps must be 8");

    ble_reg_ctx_t *ctx = (ble_reg_ctx_t *)calloc(1U, sizeof(ble_reg_ctx_t));
    if (ctx == NULL) {
        return NULL;
    }
    if (pthread_mutex_init(&ctx->mu, NULL) != 0) {
        free(ctx);
        return NULL;
    }
    ctx->owner = ble;
    ctx->refs = 1U;
    return ctx;
}

static void ble_reg_ctx_unref(ble_reg_ctx_t *ctx) {
    assert(ctx != NULL);
    _Static_assert(BLE_MAX_PUMPS == 8U, "max pumps must be 8");

    pthread_mutex_lock(&ctx->mu);
    const bool destroy_now = (ctx->refs <= 1U);
    if (ctx->refs > 0U) {
        ctx->refs--;
    }
    pthread_mutex_unlock(&ctx->mu);
    if (destroy_now) {
        (void)pthread_mutex_destroy(&ctx->mu);
        free(ctx);
    }
}

static void on_bluez_gatt_reg_done(GObject *source, GAsyncResult *res, gpointer user_data) {
    assert(user_data != NULL);
    ble_reg_ctx_t *ctx = (ble_reg_ctx_t *)user_data;
    assert(source != NULL);

    GError *err = NULL;
    GVariant *ret = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &err);
    if (ret != NULL) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->owner != NULL) {
            pthread_mutex_lock(&ctx->owner->lock);
            ctx->owner->gatt_registered = true;
            pthread_mutex_unlock(&ctx->owner->lock);
        }
        pthread_mutex_unlock(&ctx->mu);
        g_variant_unref(ret);
    }
    g_clear_error(&err);
    ble_reg_ctx_unref(ctx);
}

static void on_bluez_adv_reg_done(GObject *source, GAsyncResult *res, gpointer user_data) {
    assert(user_data != NULL);
    ble_reg_ctx_t *ctx = (ble_reg_ctx_t *)user_data;
    assert(source != NULL);

    GError *err = NULL;
    GVariant *ret = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &err);
    if (ret != NULL) {
        pthread_mutex_lock(&ctx->mu);
        if (ctx->owner != NULL) {
            pthread_mutex_lock(&ctx->owner->lock);
            ctx->owner->adv_registered = true;
            pthread_mutex_unlock(&ctx->owner->lock);
        }
        pthread_mutex_unlock(&ctx->mu);
        g_variant_unref(ret);
    }
    g_clear_error(&err);
    ble_reg_ctx_unref(ctx);
}

/* ==================== GDBus GATT & Advertisement Callbacks ==================== */

static GVariant *build_managed_objects_variant(void) {
    _Static_assert(sizeof(SCRATCH_BLE_SERVICE_UUID) > 1U, "BLE service UUID required");
    _Static_assert(sizeof(SCRATCH_BLE_PSM_CHAR_UUID) > 1U, "BLE char UUID required");

    GVariantBuilder root;
    g_variant_builder_init(&root, G_VARIANT_TYPE("a{oa{sa{sv}}}"));

    GVariantBuilder svc_ifaces;
    g_variant_builder_init(&svc_ifaces, G_VARIANT_TYPE("a{sa{sv}}"));
    GVariantBuilder svc_props;
    g_variant_builder_init(&svc_props, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&svc_props, "{sv}", "UUID", g_variant_new_string(SCRATCH_BLE_SERVICE_UUID));
    g_variant_builder_add(&svc_props, "{sv}", "Primary", g_variant_new_boolean(TRUE));
    g_variant_builder_add(&svc_ifaces, "{sa{sv}}", "org.bluez.GattService1", &svc_props);
    g_variant_builder_add(&root, "{oa{sa{sv}}}", BLE_SVC_PATH, &svc_ifaces);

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
        invocation, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD, "Unknown method"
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
        invocation, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD, "Unknown method"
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
        invocation, G_DBUS_ERROR, G_DBUS_ERROR_UNKNOWN_METHOD, "Unknown method"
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
    const int fd = socket(
        SCRATCH_AF_BLUETOOTH,
        SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC,
        SCRATCH_BTPROTO_L2CAP
    );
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
        bus, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
        NULL, G_VARIANT_TYPE("(a{oa{sa{sv}}})"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, &err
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

    for (size_t i = 0U; i < BLE_MAX_MANAGED_OBJECTS
         && g_variant_iter_next(&iter, "{&o@a{sa{sv}}}", &obj_path, &ifaces); ++i) {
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
    if (ble->reg_svc == 0U) {
        g_clear_error(&err);
        return false;
    }
    ble->reg_chr = g_dbus_connection_register_object(
        ble->bus, BLE_CHR_PATH, ble->node_info->interfaces[2], &CHR_VT, ble, NULL, &err
    );
    if (ble->reg_chr == 0U) {
        g_clear_error(&err);
        return false;
    }
    ble->reg_adv = g_dbus_connection_register_object(
        ble->bus, BLE_ADV_PATH, ble->node_info->interfaces[3], &ADV_VT, ble, NULL, &err
    );
    if (ble->reg_adv == 0U) {
        g_clear_error(&err);
        return false;
    }
    return true;
}

static bool register_with_bluez_managers_async(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    assert(ble->bus != NULL);

    ble->dbus_cancel = g_cancellable_new();
    ble->reg_ctx = ble_reg_ctx_create(ble);
    if (ble->dbus_cancel == NULL || ble->reg_ctx == NULL) {
        return false;
    }

    pthread_mutex_lock(&ble->reg_ctx->mu);
    ble->reg_ctx->refs += 2U;
    pthread_mutex_unlock(&ble->reg_ctx->mu);

    GVariantBuilder empty_opts;
    g_variant_builder_init(&empty_opts, G_VARIANT_TYPE("a{sv}"));
    g_dbus_connection_call(
        ble->bus, "org.bluez", ble->adapter_path, "org.bluez.GattManager1",
        "RegisterApplication", g_variant_new("(oa{sv})", BLE_APP_PATH, &empty_opts),
        NULL, G_DBUS_CALL_FLAGS_NONE, 4000, ble->dbus_cancel,
        on_bluez_gatt_reg_done, ble->reg_ctx
    );

    GVariantBuilder adv_opts;
    g_variant_builder_init(&adv_opts, G_VARIANT_TYPE("a{sv}"));
    g_dbus_connection_call(
        ble->bus, "org.bluez", ble->adapter_path, "org.bluez.LEAdvertisingManager1",
        "RegisterAdvertisement", g_variant_new("(oa{sv})", BLE_ADV_PATH, &adv_opts),
        NULL, G_DBUS_CALL_FLAGS_NONE, 4000, ble->dbus_cancel,
        on_bluez_adv_reg_done, ble->reg_ctx
    );
    return true;
}

static void unregister_bluez_objects_only(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    assert(ble->bus != NULL);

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
}

static void unregister_bluez_dbus(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    _Static_assert(sizeof(ble->adapter_path) == 128U, "adapter path cap");

    if (ble->dbus_cancel != NULL) {
        g_cancellable_cancel(ble->dbus_cancel);
        g_clear_object(&ble->dbus_cancel);
    }
    if (ble->reg_ctx != NULL) {
        ble_reg_ctx_t *ctx = ble->reg_ctx;
        ble->reg_ctx = NULL;
        pthread_mutex_lock(&ctx->mu);
        ctx->owner = NULL;
        pthread_mutex_unlock(&ctx->mu);
        ble_reg_ctx_unref(ctx);
    }

    if (ble->bus != NULL) {
        pthread_mutex_lock(&ble->lock);
        const bool adv_reg = ble->adv_registered;
        const bool gatt_reg = ble->gatt_registered;
        ble->adv_registered = false;
        ble->gatt_registered = false;
        pthread_mutex_unlock(&ble->lock);

        if (adv_reg && ble->adapter_path[0] != '\0') {
            GVariant *r = g_dbus_connection_call_sync(
                ble->bus, "org.bluez", ble->adapter_path, "org.bluez.LEAdvertisingManager1",
                "UnregisterAdvertisement", g_variant_new("(o)", BLE_ADV_PATH),
                NULL, G_DBUS_CALL_FLAGS_NONE, 500, NULL, NULL
            );
            g_clear_pointer(&r, g_variant_unref);
        }
        if (gatt_reg && ble->adapter_path[0] != '\0') {
            GVariant *r = g_dbus_connection_call_sync(
                ble->bus, "org.bluez", ble->adapter_path, "org.bluez.GattManager1",
                "UnregisterApplication", g_variant_new("(o)", BLE_APP_PATH),
                NULL, G_DBUS_CALL_FLAGS_NONE, 500, NULL, NULL
            );
            g_clear_pointer(&r, g_variant_unref);
        }
        unregister_bluez_objects_only(ble);
        g_clear_object(&ble->bus);
    }
    g_clear_pointer(&ble->node_info, g_dbus_node_info_unref);
    ble->adapter_path[0] = '\0';
}

/* ==================== L2CAP Accept Worker Thread ==================== */

static void dispatch_ble_stream(
    scratch_ble_sync_t *ble,
    int stream_fd,
    bool is_initiator,
    const char *remote_addr,
    const char *remote_addr_type,
    uint16_t remote_psm
) {
    assert(ble != NULL);
    assert(stream_fd >= 0);

    pthread_mutex_lock(&ble->lock);
    const scratch_ble_stream_addr_cb acb = ble->addr_cb;
    const scratch_ble_stream_cb scb = ble->stream_cb;
    void *ud = ble->user_data;
    pthread_mutex_unlock(&ble->lock);

    if (acb != NULL) {
        acb(stream_fd, is_initiator, remote_addr, remote_addr_type, remote_psm, ud);
    } else if (scb != NULL) {
        scb(stream_fd, is_initiator, ud);
    } else {
        (void)close(stream_fd);
    }
}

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

        struct pollfd fds[2] = { { lfd, POLLIN, 0 }, { wfd, POLLIN, 0 } };
        const int rc = poll(fds, 2U, -1);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        const unsigned int rev1 = (unsigned int)fds[1].revents;
        const unsigned int rev0 = (unsigned int)fds[0].revents;
        if ((rev1 & ((unsigned int)POLLIN | (unsigned int)POLLHUP | (unsigned int)POLLERR)) != 0U) {
            break;
        }
        if ((rev0 & (unsigned int)POLLIN) != 0U) {
            scratch_sockaddr_l2_t peer;
            socklen_t plen = (socklen_t)sizeof(peer);
            memset(&peer, 0, sizeof(peer));
            const int cfd = accept(lfd, (struct sockaddr *)&peer, &plen);
            if (cfd >= 0) {
                (void)fcntl(cfd, F_SETFD, FD_CLOEXEC);
                const int stream_fd = scratch_ble_sync_bridge_seqpacket(ble, cfd, 0U, 0U);
                if (stream_fd >= 0) {
                    char addr_str[18];
                    format_bdaddr(&peer.l2_bdaddr, addr_str);
                    const char *atype = (peer.l2_bdaddr_type == SCRATCH_BDADDR_LE_RANDOM)
                        ? "random" : "public";
                    dispatch_ble_stream(
                        ble, stream_fd, false, addr_str, atype, le16_to_host(peer.l2_psm)
                    );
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

static bool wait_l2cap_connect_nonblock(int fd, int wake_fd) {
    assert(fd >= 0);
    assert(BLE_CONNECT_TIMEOUT_MS > 0);

    const uint64_t deadline = ble_now_mono_ms() + (uint64_t)BLE_CONNECT_TIMEOUT_MS;
    for (size_t step = 0U; step < BLE_MAX_PUMP_IO_LOOPS; ++step) {
        const uint64_t now = ble_now_mono_ms();
        if (now >= deadline) {
            return false;
        }
        const uint64_t rem = deadline - now;
        const int rem_ms = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;

        struct pollfd pfds[2] = { { fd, POLLOUT, 0 }, { wake_fd, POLLIN, 0 } };
        const nfds_t nfds = (wake_fd >= 0) ? 2U : 1U;
        const int prc = poll(pfds, nfds, rem_ms);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc <= 0) {
            return false;
        }
        if (wake_fd >= 0 && ((unsigned int)pfds[1].revents
            & ((unsigned int)POLLIN | (unsigned int)POLLHUP | (unsigned int)POLLERR)) != 0U) {
            return false;
        }
        if (((unsigned int)pfds[0].revents
            & ((unsigned int)POLLOUT | (unsigned int)POLLERR | (unsigned int)POLLHUP)) != 0U) {
            int so_err = 0;
            socklen_t elen = (socklen_t)sizeof(so_err);
            return (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &elen) == 0 && so_err == 0);
        }
    }
    return false;
}

static int connect_l2cap_peer(
    const char *addr_str,
    const char *addr_type_str,
    uint16_t psm,
    int wake_fd
) {
    assert(addr_str != NULL);
    assert(psm > 0U);

    scratch_bdaddr_t bd;
    if (!parse_bdaddr(addr_str, &bd)) {
        return -1;
    }
    const int fd = socket(
        SCRATCH_AF_BLUETOOTH,
        SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK,
        SCRATCH_BTPROTO_L2CAP
    );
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

    int rc = connect(fd, (const struct sockaddr *)&dest, sizeof(dest));
    if (rc < 0 && errno == EINPROGRESS) {
        rc = wait_l2cap_connect_nonblock(fd, wake_fd) ? 0 : -1;
    }
    if (rc != 0) {
        (void)close(fd);
        return -1;
    }
    const int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(fd, F_SETFL, (int)((unsigned int)fl & ~((unsigned int)O_NONBLOCK)));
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

    for (size_t i = 0U; i < BLE_MAX_MANAGED_OBJECTS
         && g_variant_iter_next(&iter, "{&o@a{sa{sv}}}", &obj_path, &ifaces); ++i) {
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

static bool wait_discovery_window(int wake_fd, int window_ms) {
    assert(window_ms > 0);
    _Static_assert(BLE_DISCOVERY_WINDOW_MS > 0, "discovery window positive");

    const uint64_t deadline = ble_now_mono_ms() + (uint64_t)window_ms;
    for (size_t step = 0U; step < 128U; ++step) {
        const uint64_t now = ble_now_mono_ms();
        if (now >= deadline) {
            return true;
        }
        const uint64_t rem = deadline - now;
        const int rem_ms = (rem > (uint64_t)INT_MAX) ? INT_MAX : (int)rem;
        if (wake_fd < 0) {
            struct timespec ts = { rem_ms / 1000, (long)(rem_ms % 1000) * 1000000L };
            (void)nanosleep(&ts, NULL);
            return true;
        }
        struct pollfd pfd = { wake_fd, POLLIN, 0 };
        const int prc = poll(&pfd, 1U, rem_ms);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (prc > 0) {
            return false;
        }
        return true;
    }
    return true;
}

static bool start_adapter_discovery(GDBusConnection *bus, const char *adapter_path) {
    assert(bus != NULL);
    assert(adapter_path != NULL);

    if (adapter_path[0] == '\0') {
        return false;
    }
    GError *err = NULL;
    GVariant *r = g_dbus_connection_call_sync(
        bus, "org.bluez", adapter_path, "org.bluez.Adapter1", "StartDiscovery",
        NULL, NULL, G_DBUS_CALL_FLAGS_NONE, 1500, NULL, &err
    );
    if (r != NULL) {
        g_variant_unref(r);
        return true;
    }
    g_clear_error(&err);
    return false;
}

static void stop_adapter_discovery(GDBusConnection *bus, const char *adapter_path) {
    assert(bus != NULL);
    assert(adapter_path != NULL);

    if (adapter_path[0] == '\0') {
        return;
    }
    GError *err = NULL;
    GVariant *r = g_dbus_connection_call_sync(
        bus, "org.bluez", adapter_path, "org.bluez.Adapter1", "StopDiscovery",
        NULL, NULL, G_DBUS_CALL_FLAGS_NONE, 500, NULL, &err
    );
    g_clear_pointer(&r, g_variant_unref);
    g_clear_error(&err);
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
    if (!init_ble_mono_cond(&ble->pump_cond)) {
        (void)pthread_mutex_destroy(&ble->lock);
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
    atomic_init(&ble->active, false);
    atomic_init(&ble->psm, 0U);
    for (size_t i = 0U; i < BLE_MAX_PUMPS; ++i) {
        ble->pump_l2cap_fds[i] = -1;
        ble->pump_stream_fds[i] = -1;
    }
    return ble;
}

void scratch_ble_sync_set_addr_callback(
    scratch_ble_sync_t *ble,
    scratch_ble_stream_addr_cb addr_cb
) {
    assert(ble != NULL);
    if (ble == NULL) {
        return;
    }
    assert(ble->listen_fd >= -1);
    pthread_mutex_lock(&ble->lock);
    ble->addr_cb = addr_cb;
    pthread_mutex_unlock(&ble->lock);
}

int scratch_ble_sync_dial_device(
    scratch_ble_sync_t *ble,
    const char *remote_addr,
    const char *remote_addr_type,
    uint16_t remote_psm
) {
    assert(ble != NULL);
    if (ble == NULL || remote_addr == NULL || remote_psm == 0U) {
        return -1;
    }
    pthread_mutex_lock(&ble->lock);
    const bool stopping = ble->stop_requested;
    const int wake_fd = ble->wake_pipe[0];
    pthread_mutex_unlock(&ble->lock);
    if (stopping) {
        return -1;
    }
    const int raw_fd = connect_l2cap_peer(remote_addr, remote_addr_type, remote_psm, wake_fd);
    if (raw_fd < 0) {
        return -1;
    }
    const int stream_fd = scratch_ble_sync_bridge_seqpacket(ble, raw_fd, 0U, 0U);
    if (stream_fd < 0) {
        (void)close(raw_fd);
        return -1;
    }
    return stream_fd;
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
    if (bus == NULL || !find_powered_bluez_adapter(bus, adapter, sizeof(adapter))
        || pipe(wpipe) != 0) {
        g_clear_error(&err);
        g_clear_object(&bus);
        (void)close(lfd);
        return false;
    }
    for (size_t i = 0U; i < 2U; ++i) {
        (void)fcntl(wpipe[i], F_SETFD, FD_CLOEXEC);
        const int fl = fcntl(wpipe[i], F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(wpipe[i], F_SETFL, (int)((unsigned int)fl | (unsigned int)O_NONBLOCK));
        }
    }

    pthread_mutex_lock(&ble->lock);
    ble->listen_fd = lfd;
    ble->wake_pipe[0] = wpipe[0];
    ble->wake_pipe[1] = wpipe[1];
    atomic_store_explicit(&ble->psm, bound_psm, memory_order_release);
    ble->bus = bus;
    (void)snprintf(ble->adapter_path, sizeof(ble->adapter_path), "%s", adapter);
    ble->stop_requested = false;
    pthread_mutex_unlock(&ble->lock);

    if (!register_bluez_objects(ble) || !register_with_bluez_managers_async(ble)
        || pthread_create(&ble->accept_thread, NULL, ble_accept_thread_main, ble) != 0) {
        scratch_ble_sync_stop(ble);
        return false;
    }
    pthread_mutex_lock(&ble->lock);
    ble->thread_started = true;
    atomic_store_explicit(&ble->active, true, memory_order_release);
    pthread_mutex_unlock(&ble->lock);
    return true;
}

static void scan_managed_ble_objects(scratch_ble_sync_t *ble, GDBusConnection *bus, GVariant *objects) {
    assert(ble != NULL);
    assert(bus != NULL);
    assert(objects != NULL);

    GVariantIter iter;
    g_variant_iter_init(&iter, objects);
    const gchar *obj_path = NULL;
    GVariant *ifaces = NULL;

    for (size_t i = 0U; i < BLE_MAX_MANAGED_OBJECTS
         && g_variant_iter_next(&iter, "{&o@a{sa{sv}}}", &obj_path, &ifaces); ++i) {
        pthread_mutex_lock(&ble->lock);
        const bool stop_now = ble->stop_requested;
        pthread_mutex_unlock(&ble->lock);
        if (stop_now) {
            g_variant_unref(ifaces);
            break;
        }
        GVariant *chr = g_variant_lookup_value(
            ifaces, "org.bluez.GattCharacteristic1", G_VARIANT_TYPE("a{sv}")
        );
        if (chr != NULL) {
            const gchar *uuid = NULL;
            uint16_t remote_psm = 0U;
            char addr[32];
            char atype[16];
            if (g_variant_lookup(chr, "UUID", "&s", &uuid) && uuid != NULL
                && strcmp(uuid, SCRATCH_BLE_PSM_CHAR_UUID) == 0
                && read_remote_psm_char(bus, obj_path, &remote_psm)
                && lookup_device_for_char_path(
                    objects, obj_path, addr, sizeof(addr), atype, sizeof(atype))) {
                const int stream_fd = scratch_ble_sync_dial_device(ble, addr, atype, remote_psm);
                if (stream_fd >= 0) {
                    dispatch_ble_stream(ble, stream_fd, true, addr, atype, remote_psm);
                }
            }
            g_variant_unref(chr);
        }
        g_variant_unref(ifaces);
    }
}

void scratch_ble_sync_trigger_scan(scratch_ble_sync_t *ble) {
    assert(ble != NULL);
    if (ble == NULL) {
        return;
    }
    assert(ble->listen_fd >= -1);

    char adapter[128] = { 0 };
    pthread_mutex_lock(&ble->lock);
    const bool stopping = ble->stop_requested;
    const int wake_fd = ble->wake_pipe[0];
    GDBusConnection *bus = (!stopping && ble->bus != NULL)
        ? (GDBusConnection *)g_object_ref(ble->bus) : NULL;
    (void)snprintf(adapter, sizeof(adapter), "%s", ble->adapter_path);
    pthread_mutex_unlock(&ble->lock);
    if (bus == NULL) {
        return;
    }

    const bool started_disc = start_adapter_discovery(bus, adapter);
    const bool keep_going = wait_discovery_window(wake_fd, BLE_DISCOVERY_WINDOW_MS);

    GError *err = NULL;
    GVariant *res = keep_going ? g_dbus_connection_call_sync(
        bus, "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
        NULL, G_VARIANT_TYPE("(a{oa{sa{sv}}})"), G_DBUS_CALL_FLAGS_NONE, 1500, NULL, &err
    ) : NULL;
    if (res != NULL) {
        GVariant *objects = g_variant_get_child_value(res, 0);
        scan_managed_ble_objects(ble, bus, objects);
        g_variant_unref(objects);
        g_variant_unref(res);
    }
    g_clear_error(&err);
    if (started_disc) {
        stop_adapter_discovery(bus, adapter);
    }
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
    drain_ble_pumps(ble);

    pthread_mutex_lock(&ble->lock);
    ble->thread_started = false;
    atomic_store_explicit(&ble->active, false, memory_order_release);
    atomic_store_explicit(&ble->psm, 0U, memory_order_release);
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
    return atomic_load_explicit(&ble->active, memory_order_acquire);
}

uint16_t scratch_ble_sync_get_psm(const scratch_ble_sync_t *ble) {
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");
    if (ble == NULL) {
        return 0U;
    }
    assert(ble->listen_fd >= -1);
    return (uint16_t)atomic_load_explicit(&ble->psm, memory_order_acquire);
}

void scratch_ble_sync_destroy(scratch_ble_sync_t *ble) {
    _Static_assert(SCRATCH_BLE_PSM_DYNAMIC_BASE == 0x0080U, "LE PSM base");
    if (ble == NULL) {
        return;
    }
    assert(ble->listen_fd >= -1);
    scratch_ble_sync_stop(ble);
    (void)pthread_cond_destroy(&ble->pump_cond);
    (void)pthread_mutex_destroy(&ble->lock);
    free(ble);
}
