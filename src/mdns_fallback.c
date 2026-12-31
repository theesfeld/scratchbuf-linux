/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file mdns_fallback.c
 * @brief Built-in zero-Avahi RFC 6762 / RFC 6763 mDNS responder & browser
 *        for `_scratchbuf._tcp.local.`.
 */

#include "mdns_fallback.h"

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/** mDNS multicast group IPv4 address (224.0.0.251). */
#define MDNS_MCAST_GROUP "224.0.0.251"

/** mDNS UDP port (RFC 6762). */
#define MDNS_PORT 5353U

/** Standard DNS-SD record TTL in seconds. */
#define MDNS_TTL_DEFAULT 120U

/** DNS RR type codes (RFC 1035 / RFC 2782). */
#define DNS_TYPE_A   1U
#define DNS_TYPE_PTR 12U
#define DNS_TYPE_TXT 16U
#define DNS_TYPE_SRV 33U
#define DNS_TYPE_ANY 255U

/** DNS RR class codes (RFC 1035 / RFC 6762 §10.2). */
#define DNS_CLASS_IN          0x0001U
#define DNS_CLASS_CACHE_FLUSH 0x8001U

/** Service type FQDN without trailing dot. */
#define MDNS_SVC_TYPE_FQDN "_scratchbuf._tcp.local"

/** Maximum questions parsed from one packet. */
#define MDNS_MAX_QUESTIONS 32U

/** Maximum resource records parsed from one packet. */
#define MDNS_MAX_RRS 128U

/** Maximum labels parsed while decompressing a single DNS name. */
#define MDNS_MAX_NAME_LABELS 128U

/** Maximum interfaces inspected via `getifaddrs()`. */
#define MDNS_MAX_IFADDRS 256U

/** Token bucket parameters: max 4 multicast replies/sec (millitokens). */
#define MDNS_TB_MAX_MILLI   4000U
#define MDNS_TB_COST_MILLI  1000U
#define MDNS_TB_RATE_PER_MS 4U

/** Minimum interval between triggered browse PTR queries (ms). */
#define MDNS_BROWSE_MIN_INTERVAL_MS 500U

/** Periodic background browse interval (ms). */
#define MDNS_PERIODIC_BROWSE_MS 30000U

/** Parsed temporary SRV/TXT/A staging record for response decoding. */
typedef struct {
    char instance_fqdn[SCRATCH_MDNS_NAME_MAX];
    char target_fqdn[SCRATCH_MDNS_NAME_MAX];
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char name[SCRATCH_PEER_NAME_MAX];
    char host_ip[SCRATCH_PEER_ENDPOINT_MAX];
    uint16_t port;
    bool has_srv;
    bool has_txt;
    bool ready_to_pair;
    bool goodbye;
    uint64_t updated_ms;
} mdns_record_state_t;

/** Cached `host.local -> IPv4` mapping for split-packet mDNS resolution. */
typedef struct {
    char host_fqdn[SCRATCH_MDNS_NAME_MAX];
    char ip[INET_ADDRSTRLEN];
    uint64_t updated_ms;
} mdns_host_cache_t;

/** Bounded DNS packet writer cursor. */
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    bool overflow;
} dns_writer_t;

/** Main built-in mDNS fallback state. */
struct scratch_mdns_fallback {
    pthread_mutex_t lock;
    pthread_t thread;
    scratch_mdns_discovered_cb cb;
    void *user_data;

    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    char device_name[SCRATCH_PEER_NAME_MAX];
    char instance_label[64];
    char host_label[64];
    char instance_fqdn[SCRATCH_MDNS_NAME_MAX];
    char host_fqdn[SCRATCH_MDNS_NAME_MAX];

    uint64_t tb_last_ms;
    uint64_t last_browse_ms;
    uint32_t tb_tokens_milli;
    uint32_t ipv4_addrs[SCRATCH_MDNS_MAX_ADDRS];
    size_t ipv4_count;

    int sock_fd;
    int wake_pipe[2];
    uint16_t listen_port;

    bool running;
    bool stop_requested;
    bool pair_active;
    bool announce_pending;
    bool browse_pending;

    mdns_record_state_t cache[SCRATCH_MDNS_CACHE_MAX];
    size_t cache_count;
    mdns_host_cache_t host_cache[SCRATCH_MDNS_CACHE_MAX];
    size_t host_cache_count;
};

/* ==================== Utility Helpers ==================== */

static uint64_t mdns_now_mono_ms(void) {
    _Static_assert(MDNS_TB_MAX_MILLI == 4000U, "token bucket max 4/sec");
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    assert(ts.tv_nsec >= 0);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
}

static unsigned char ascii_lower(unsigned char c) {
    _Static_assert('a' > 'A', "ASCII ordering");
    _Static_assert('z' - 'a' == 25, "ASCII alphabet");
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z')
        ? (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A')) : c;
}

static bool ascii_isalnum(unsigned char c) {
    _Static_assert('9' - '0' == 9, "ASCII digits");
    _Static_assert('Z' - 'A' == 25, "ASCII uppercase");
    return (c >= (unsigned char)'0' && c <= (unsigned char)'9')
        || (c >= (unsigned char)'A' && c <= (unsigned char)'Z')
        || (c >= (unsigned char)'a' && c <= (unsigned char)'z');
}

static bool dns_name_eq_ci(const char *a, const char *b) {
    assert(a != NULL);
    assert(b != NULL);
    for (size_t i = 0U; i < SCRATCH_MDNS_NAME_MAX; ++i) {
        if (a[i] == '\0' || b[i] == '\0') {
            return a[i] == b[i];
        }
        if (ascii_lower((unsigned char)a[i]) != ascii_lower((unsigned char)b[i])) {
            return false;
        }
    }
    return false;
}

static bool is_ignored_mdns_iface(const char *name) {
    static const char *const PREFIXES[] = {
        "ipv6leakintrf", "docker", "br-", "veth", "virbr",
        "cni", "podman", "kube", "proton", "mullvad", "nordlynx"
    };
    assert(PREFIXES[0] != NULL);
    assert(sizeof(PREFIXES) / sizeof(PREFIXES[0]) == 11U);
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    const size_t count = sizeof(PREFIXES) / sizeof(PREFIXES[0]);
    for (size_t i = 0U; i < count; ++i) {
        if (strncmp(name, PREFIXES[i], strlen(PREFIXES[i])) == 0) {
            return true;
        }
    }
    return false;
}

static void sanitize_dns_label(const char *src, bool host_mode, char out[64]) {
    assert(out != NULL);
    assert(src != NULL || !host_mode);

    size_t w = 0U;
    if (src != NULL) {
        const size_t slen = strnlen(src, 128U);
        for (size_t i = 0U; i < slen && w < 63U; ++i) {
            const unsigned char c = (unsigned char)src[i];
            if (host_mode) {
                if (ascii_isalnum(c) || c == (unsigned char)'-') {
                    out[w++] = (char)ascii_lower(c);
                } else if (c == (unsigned char)'.' || c == (unsigned char)'_' || c == (unsigned char)' ') {
                    if (w > 0U && out[w - 1U] != '-') {
                        out[w++] = '-';
                    }
                }
            } else if (c >= 0x20U && c < 0x7FU && c != (unsigned char)'.') {
                out[w++] = (char)c;
            }
        }
    }
    while (host_mode && w > 0U && out[w - 1U] == '-') {
        w--;
    }
    if (w == 0U) {
        (void)snprintf(out, 64U, "scratchbuf");
    } else {
        out[w] = '\0';
    }
}

static size_t collect_lan_ipv4_addrs(uint32_t out_addrs[SCRATCH_MDNS_MAX_ADDRS]) {
    assert(out_addrs != NULL);
    _Static_assert(SCRATCH_MDNS_MAX_ADDRS == 8U, "max addrs must be 8");

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || ifap == NULL) {
        return 0U;
    }
    size_t count = 0U;
    const struct ifaddrs *cur = ifap;
    for (size_t step = 0U;
         step < MDNS_MAX_IFADDRS && cur != NULL && count < SCRATCH_MDNS_MAX_ADDRS;
         ++step, cur = cur->ifa_next) {
        if (cur->ifa_addr == NULL
            || cur->ifa_addr->sa_family != AF_INET
            || (cur->ifa_flags & IFF_UP) == 0U
            || (cur->ifa_flags & IFF_LOOPBACK) != 0U
            || (cur->ifa_flags & IFF_MULTICAST) == 0U
            || is_ignored_mdns_iface(cur->ifa_name)) {
            continue;
        }
        struct sockaddr_in sin;
        memcpy(&sin, cur->ifa_addr, sizeof(sin));
        char ip_str[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &sin.sin_addr, ip_str, sizeof(ip_str)) == NULL
            || scratchsync_is_allowed_mdns_ip(ip_str) != 1) {
            continue;
        }
        bool dup = false;
        for (size_t k = 0U; k < count; ++k) {
            if (out_addrs[k] == sin.sin_addr.s_addr) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            out_addrs[count++] = sin.sin_addr.s_addr;
        }
    }
    freeifaddrs(ifap);
    return count;
}

/* ==================== DNS Packet Wire Builder ==================== */

static void dw_u8(dns_writer_t *w, uint8_t v) {
    assert(w != NULL);
    assert(w->cap <= SCRATCH_MDNS_MAX_PACKET);
    if (w->overflow || w->pos + 1U > w->cap) {
        w->overflow = true;
        return;
    }
    w->buf[w->pos++] = v;
}

static void dw_u16(dns_writer_t *w, uint16_t v) {
    assert(w != NULL);
    assert(w->cap <= SCRATCH_MDNS_MAX_PACKET);
    if (w->overflow || w->pos + 2U > w->cap) {
        w->overflow = true;
        return;
    }
    const unsigned int uv = (unsigned int)v;
    w->buf[w->pos++] = (uint8_t)((uv >> 8U) & 0xFFU);
    w->buf[w->pos++] = (uint8_t)(uv & 0xFFU);
}

static void dw_u32(dns_writer_t *w, uint32_t v) {
    assert(w != NULL);
    assert(w->cap <= SCRATCH_MDNS_MAX_PACKET);
    if (w->overflow || w->pos + 4U > w->cap) {
        w->overflow = true;
        return;
    }
    w->buf[w->pos++] = (uint8_t)((v >> 24U) & 0xFFU);
    w->buf[w->pos++] = (uint8_t)((v >> 16U) & 0xFFU);
    const unsigned int uv = (unsigned int)v;
    w->buf[w->pos++] = (uint8_t)((uv >> 8U) & 0xFFU);
    w->buf[w->pos++] = (uint8_t)(uv & 0xFFU);
}

static void dw_bytes(dns_writer_t *w, const uint8_t *data, size_t len) {
    assert(w != NULL);
    assert(data != NULL || len == 0U);
    if (w->overflow || len > w->cap || w->pos > w->cap - len) {
        w->overflow = true;
        return;
    }
    if (len > 0U) {
        memcpy(w->buf + w->pos, data, len);
        w->pos += len;
    }
}

static void dw_label(dns_writer_t *w, const char *label) {
    assert(w != NULL);
    assert(label != NULL);
    const size_t len = strnlen(label, 64U);
    if (len == 0U || len > 63U) {
        w->overflow = true;
        return;
    }
    dw_u8(w, (uint8_t)len);
    dw_bytes(w, (const uint8_t *)label, len);
}

static void dw_service_type(dns_writer_t *w) {
    assert(w != NULL);
    assert(w->cap <= SCRATCH_MDNS_MAX_PACKET);
    dw_label(w, "_scratchbuf");
    dw_label(w, "_tcp");
    dw_label(w, "local");
    dw_u8(w, 0U);
}

static void dw_instance_name(dns_writer_t *w, const char *instance_label) {
    assert(w != NULL);
    assert(instance_label != NULL);
    dw_label(w, instance_label);
    dw_service_type(w);
}

static void dw_host_name(dns_writer_t *w, const char *host_label) {
    assert(w != NULL);
    assert(host_label != NULL);
    dw_label(w, host_label);
    dw_label(w, "local");
    dw_u8(w, 0U);
}

static void dw_txt_kv(dns_writer_t *w, const char *key, const char *val) {
    assert(w != NULL);
    assert(key != NULL && val != NULL);
    char entry[256];
    const int n = snprintf(entry, sizeof(entry), "%s=%s", key, val);
    if (n <= 0) {
        w->overflow = true;
        return;
    }
    const size_t clen = ((size_t)n > 255U) ? 255U : (size_t)n;
    dw_u8(w, (uint8_t)clen);
    dw_bytes(w, (const uint8_t *)entry, clen);
}

static void dw_rr_header(
    dns_writer_t *w,
    uint16_t rtype,
    uint16_t rclass,
    uint32_t ttl,
    size_t *out_rdlen_pos
) {
    assert(w != NULL);
    assert(out_rdlen_pos != NULL);
    dw_u16(w, rtype);
    dw_u16(w, rclass);
    dw_u32(w, ttl);
    *out_rdlen_pos = w->pos;
    dw_u16(w, 0U);
}

static void dw_patch_rdlen(dns_writer_t *w, size_t rdlen_pos) {
    assert(w != NULL);
    assert(rdlen_pos + 2U <= w->cap);
    if (w->overflow || w->pos < rdlen_pos + 2U) {
        w->overflow = true;
        return;
    }
    const size_t rdlen = w->pos - (rdlen_pos + 2U);
    if (rdlen > 65535U) {
        w->overflow = true;
        return;
    }
    w->buf[rdlen_pos] = (uint8_t)((rdlen >> 8U) & 0xFFU);
    w->buf[rdlen_pos + 1U] = (uint8_t)(rdlen & 0xFFU);
}

size_t scratch_mdns_build_announcement(
    const char *instance_label,
    const char *host_label,
    const char *peer_id,
    const char *device_name,
    uint16_t port,
    bool pair_active,
    uint32_t ttl,
    const uint32_t *ipv4_addrs_be,
    size_t ipv4_count,
    uint8_t *out,
    size_t out_cap
) {
    assert(instance_label != NULL && host_label != NULL);
    assert(peer_id != NULL && out != NULL);

    if (out == NULL || out_cap < 64U || out_cap > SCRATCH_MDNS_MAX_PACKET
        || instance_label == NULL || host_label == NULL || peer_id == NULL || port == 0U) {
        return 0U;
    }
    const size_t acount = (ipv4_addrs_be != NULL && ipv4_count > 0U)
        ? ((ipv4_count < SCRATCH_MDNS_MAX_ADDRS) ? ipv4_count : SCRATCH_MDNS_MAX_ADDRS)
        : 0U;
    const uint16_t ancount = (uint16_t)(3U + acount);

    dns_writer_t w = { out, out_cap, 0U, false };
    dw_u16(&w, 0U);      /* ID = 0 */
    dw_u16(&w, 0x8400U); /* QR=1, AA=1 */
    dw_u16(&w, 0U);      /* QDCOUNT */
    dw_u16(&w, ancount); /* ANCOUNT */
    dw_u16(&w, 0U);      /* NSCOUNT */
    dw_u16(&w, 0U);      /* ARCOUNT */

    /* 1. PTR: _scratchbuf._tcp.local. -> <instance>._scratchbuf._tcp.local. */
    size_t rd_pos = 0U;
    dw_service_type(&w);
    dw_rr_header(&w, DNS_TYPE_PTR, DNS_CLASS_IN, ttl, &rd_pos);
    dw_instance_name(&w, instance_label);
    dw_patch_rdlen(&w, rd_pos);

    /* 2. SRV: <instance>._scratchbuf._tcp.local. -> 0 0 <port> <host>.local. */
    dw_instance_name(&w, instance_label);
    dw_rr_header(&w, DNS_TYPE_SRV, DNS_CLASS_CACHE_FLUSH, ttl, &rd_pos);
    dw_u16(&w, 0U);
    dw_u16(&w, 0U);
    dw_u16(&w, port);
    dw_host_name(&w, host_label);
    dw_patch_rdlen(&w, rd_pos);

    /* 3. TXT: v=1, id=<32-hex>, name=<device_name>, [pair=1] */
    dw_instance_name(&w, instance_label);
    dw_rr_header(&w, DNS_TYPE_TXT, DNS_CLASS_CACHE_FLUSH, ttl, &rd_pos);
    dw_txt_kv(&w, "v", "1");
    dw_txt_kv(&w, "id", peer_id);
    dw_txt_kv(&w, "name", (device_name != NULL && device_name[0] != '\0') ? device_name : instance_label);
    if (pair_active) {
        dw_txt_kv(&w, "pair", "1");
    }
    dw_patch_rdlen(&w, rd_pos);

    /* 4. A records: <host>.local. -> IPv4 */
    for (size_t i = 0U; i < acount; ++i) {
        dw_host_name(&w, host_label);
        dw_rr_header(&w, DNS_TYPE_A, DNS_CLASS_CACHE_FLUSH, ttl, &rd_pos);
        dw_bytes(&w, (const uint8_t *)&ipv4_addrs_be[i], 4U);
        dw_patch_rdlen(&w, rd_pos);
    }
    return w.overflow ? 0U : w.pos;
}

size_t scratch_mdns_build_ptr_query(uint8_t *out, size_t out_cap) {
    assert(out != NULL);
    assert(out_cap > 0U);

    if (out == NULL || out_cap < 40U || out_cap > SCRATCH_MDNS_MAX_PACKET) {
        return 0U;
    }
    dns_writer_t w = { out, out_cap, 0U, false };
    dw_u16(&w, 0U); /* ID = 0 */
    dw_u16(&w, 0U); /* Flags = standard query */
    dw_u16(&w, 1U); /* QDCOUNT = 1 */
    dw_u16(&w, 0U); /* ANCOUNT */
    dw_u16(&w, 0U); /* NSCOUNT */
    dw_u16(&w, 0U); /* ARCOUNT */
    dw_service_type(&w);
    dw_u16(&w, DNS_TYPE_PTR);
    dw_u16(&w, DNS_CLASS_IN);
    return w.overflow ? 0U : w.pos;
}

/* ==================== Hardened Non-Recursive DNS Parser ==================== */

static uint16_t rd_u16(const uint8_t *p) {
    assert(p != NULL);
    _Static_assert(sizeof(uint16_t) == 2U, "uint16_t must be 2 bytes");
    return (uint16_t)((((unsigned int)p[0]) << 8U) | (unsigned int)p[1]);
}

static uint32_t rd_u32(const uint8_t *p) {
    assert(p != NULL);
    _Static_assert(sizeof(uint32_t) == 4U, "uint32_t must be 4 bytes");
    return ((uint32_t)p[0] << 24U)
        | ((uint32_t)p[1] << 16U)
        | ((uint32_t)p[2] << 8U)
        | (uint32_t)p[3];
}

static bool dns_follow_ptr(
    const uint8_t *pkt,
    size_t pkt_len,
    size_t *cur,
    size_t *min_jump,
    size_t *hops,
    bool *jumped,
    size_t *out_next_pos
) {
    assert(pkt != NULL && cur != NULL);
    assert(min_jump != NULL && hops != NULL);

    if (*cur + 1U >= pkt_len || *hops >= SCRATCH_MDNS_MAX_PTR_HOPS) {
        return false;
    }
    const size_t target = (((size_t)(pkt[*cur] & 0x3FU)) << 8U) | (size_t)pkt[*cur + 1U];
    if (target >= pkt_len || target >= *cur || target >= *min_jump) {
        return false;
    }
    if (!*jumped) {
        *out_next_pos = *cur + 2U;
        *jumped = true;
    }
    *min_jump = target;
    *cur = target;
    (*hops)++;
    return true;
}

/**
 * Non-recursive RFC 1035 / RFC 6762 DNS name decompression:
 * - Strictly enforces `pkt_len <= SCRATCH_MDNS_MAX_PACKET` (4096 B)
 * - Strictly enforces hop limit `<= 16` (`SCRATCH_MDNS_MAX_PTR_HOPS`)
 * - Strictly enforces backward-only jumps (`target < min_jump` and `target < cur`),
 *   making compression pointer cycles and forward jumps mathematically impossible.
 */
static bool dns_read_name(
    const uint8_t *pkt,
    size_t pkt_len,
    size_t start_pos,
    size_t *out_next_pos,
    char out_name[SCRATCH_MDNS_NAME_MAX]
) {
    assert(pkt != NULL);
    assert(out_next_pos != NULL && out_name != NULL);

    if (pkt_len > SCRATCH_MDNS_MAX_PACKET || start_pos >= pkt_len) {
        return false;
    }
    size_t cur = start_pos;
    size_t min_jump = pkt_len;
    size_t hops = 0U;
    size_t out_len = 0U;
    bool jumped = false;

    for (size_t step = 0U; step < MDNS_MAX_NAME_LABELS && cur < pkt_len; ++step) {
        const uint8_t len_byte = pkt[cur];
        if (len_byte == 0U) {
            if (!jumped) {
                *out_next_pos = cur + 1U;
            }
            out_name[out_len] = '\0';
            return true;
        }
        const uint8_t tag = (uint8_t)(len_byte & 0xC0U);
        if (tag == 0xC0U) {
            if (!dns_follow_ptr(pkt, pkt_len, &cur, &min_jump, &hops, &jumped, out_next_pos)) {
                return false;
            }
            continue;
        }
        const size_t llen = (size_t)len_byte;
        const size_t need = ((out_len > 0U) ? 1U : 0U) + llen;
        if (tag != 0U || llen > 63U || cur + 1U + llen > pkt_len
            || out_len + need >= SCRATCH_MDNS_NAME_MAX) {
            return false;
        }
        if (out_len > 0U) {
            out_name[out_len++] = '.';
        }
        memcpy(out_name + out_len, pkt + cur + 1U, llen);
        out_len += llen;
        cur += 1U + llen;
    }
    return false;
}

static bool has_service_suffix(const char *fqdn) {
    assert(fqdn != NULL);
    const size_t flen = strlen(fqdn);
    const size_t slen = strlen(MDNS_SVC_TYPE_FQDN);
    assert(slen > 0U);
    if (flen <= slen + 1U) {
        return false;
    }
    return fqdn[flen - slen - 1U] == '.'
        && dns_name_eq_ci(fqdn + (flen - slen), MDNS_SVC_TYPE_FQDN);
}

static void extract_instance_short_name(const char *fqdn, char out[SCRATCH_PEER_NAME_MAX]) {
    assert(fqdn != NULL);
    assert(out != NULL);
    const size_t flen = strlen(fqdn);
    const size_t slen = strlen(MDNS_SVC_TYPE_FQDN);
    size_t copy_len = (flen > slen + 1U) ? (flen - slen - 1U) : flen;
    if (copy_len >= SCRATCH_PEER_NAME_MAX) {
        copy_len = SCRATCH_PEER_NAME_MAX - 1U;
    }
    memcpy(out, fqdn, copy_len);
    out[copy_len] = '\0';
}

static bool is_valid_peer_id_32(const char *s, size_t len) {
    _Static_assert(SCRATCHSYNC_PEER_ID_HEX_BUF_LEN == 33U, "peer id buf must be 33");
    if (s == NULL || len != 32U) {
        return false;
    }
    assert(len == 32U);
    for (size_t i = 0U; i < 32U; ++i) {
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

static mdns_record_state_t *find_or_add_state(
    mdns_record_state_t *arr,
    size_t *count,
    size_t cap,
    const char *instance_fqdn,
    uint64_t now_ms
) {
    assert(arr != NULL && count != NULL);
    assert(instance_fqdn != NULL);

    for (size_t i = 0U; i < *count && i < cap; ++i) {
        if (dns_name_eq_ci(arr[i].instance_fqdn, instance_fqdn)) {
            arr[i].updated_ms = now_ms;
            return &arr[i];
        }
    }
    size_t idx = *count;
    if (idx >= cap) {
        /* Evict oldest non-pair entry. */
        size_t evict = 0U;
        bool found_non_pair = false;
        for (size_t i = 0U; i < cap; ++i) {
            if (!arr[i].ready_to_pair) {
                if (!found_non_pair || arr[i].updated_ms < arr[evict].updated_ms) {
                    evict = i;
                    found_non_pair = true;
                }
            } else if (!found_non_pair && arr[i].updated_ms < arr[evict].updated_ms) {
                evict = i;
            }
        }
        idx = evict;
    } else {
        (*count)++;
    }
    memset(&arr[idx], 0, sizeof(arr[idx]));
    (void)snprintf(arr[idx].instance_fqdn, sizeof(arr[idx].instance_fqdn), "%s", instance_fqdn);
    arr[idx].updated_ms = now_ms;
    return &arr[idx];
}

static void upsert_host_ip(
    mdns_host_cache_t *hosts,
    size_t *host_count,
    size_t cap,
    const char *host_fqdn,
    const char *ip_str,
    uint64_t now_ms
) {
    assert(hosts != NULL && host_count != NULL);
    assert(host_fqdn != NULL && ip_str != NULL);

    for (size_t i = 0U; i < *host_count && i < cap; ++i) {
        if (dns_name_eq_ci(hosts[i].host_fqdn, host_fqdn)) {
            (void)snprintf(hosts[i].ip, sizeof(hosts[i].ip), "%s", ip_str);
            hosts[i].updated_ms = now_ms;
            return;
        }
    }
    size_t idx = *host_count;
    if (idx >= cap) {
        idx = 0U;
        for (size_t i = 1U; i < cap; ++i) {
            if (hosts[i].updated_ms < hosts[idx].updated_ms) {
                idx = i;
            }
        }
    } else {
        (*host_count)++;
    }
    (void)snprintf(hosts[idx].host_fqdn, sizeof(hosts[idx].host_fqdn), "%s", host_fqdn);
    (void)snprintf(hosts[idx].ip, sizeof(hosts[idx].ip), "%s", ip_str);
    hosts[idx].updated_ms = now_ms;
}

static const char *lookup_host_ip(
    const mdns_host_cache_t *hosts,
    size_t host_count,
    const char *host_fqdn
) {
    assert(hosts != NULL);
    assert(host_fqdn != NULL);
    for (size_t i = 0U; i < host_count && i < SCRATCH_MDNS_CACHE_MAX; ++i) {
        if (dns_name_eq_ci(hosts[i].host_fqdn, host_fqdn)) {
            return hosts[i].ip;
        }
    }
    return NULL;
}

static void sanitize_mdns_display_name(
    const char *src,
    size_t src_len,
    char *dst,
    size_t dst_cap
) {
    assert(dst != NULL);
    assert(dst_cap > 0U);

    if (src == NULL || src_len == 0U) {
        dst[0] = '\0';
        return;
    }
    const size_t limit = (src_len < SCRATCH_MDNS_MAX_PACKET) ? src_len : SCRATCH_MDNS_MAX_PACKET;
    size_t w = 0U;
    for (size_t i = 0U; i < limit && (w + 1U) < dst_cap; ++i) {
        const uint8_t ch = (uint8_t)src[i];
        if (ch < 0x20U || ch == 0x7FU) {
            continue;
        }
        dst[w++] = (char)ch;
    }
    dst[w] = '\0';
}

static bool parse_txt_rdata(
    const uint8_t *rdata,
    size_t rdlen,
    mdns_record_state_t *st
) {
    assert(rdata != NULL || rdlen == 0U);
    assert(st != NULL);

    bool v_ok = false;
    bool has_id = false;
    bool pair_flag = false;
    char parsed_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN] = { 0 };
    char parsed_name[SCRATCH_PEER_NAME_MAX] = { 0 };

    size_t pos = 0U;
    for (size_t step = 0U; step < 64U && pos < rdlen; ++step) {
        const size_t slen = (size_t)rdata[pos++];
        if (slen > rdlen - pos) {
            return false;
        }
        const char *s = (const char *)(rdata + pos);
        pos += slen;
        if (slen == 3U && memcmp(s, "v=1", 3U) == 0) {
            v_ok = true;
        } else if (slen == 35U && memcmp(s, "id=", 3U) == 0 && is_valid_peer_id_32(s + 3, 32U)) {
            memcpy(parsed_id, s + 3, 32U);
            parsed_id[32] = '\0';
            has_id = true;
        } else if (slen > 5U && memcmp(s, "name=", 5U) == 0) {
            sanitize_mdns_display_name(s + 5, slen - 5U, parsed_name, sizeof(parsed_name));
        } else if (slen == 6U && memcmp(s, "pair=1", 6U) == 0) {
            pair_flag = true;
        }
    }
    if (!v_ok || !has_id) {
        return true;
    }
    memcpy(st->peer_id, parsed_id, sizeof(st->peer_id));
    if (parsed_name[0] != '\0') {
        (void)snprintf(st->name, sizeof(st->name), "%s", parsed_name);
    }
    st->ready_to_pair = pair_flag;
    st->has_txt = true;
    return true;
}

static bool process_rr_srv_or_txt(
    const uint8_t *pkt,
    size_t pkt_len,
    const char *rr_name,
    uint16_t rtype,
    uint32_t ttl,
    size_t rdata_pos,
    size_t rdlen,
    mdns_record_state_t *states,
    size_t *state_count,
    uint64_t now_ms
) {
    assert(pkt != NULL && rr_name != NULL);
    assert(states != NULL && state_count != NULL);

    if (rtype == DNS_TYPE_SRV) {
        if (rdlen < 7U) {
            return false;
        }
        const uint16_t port = rd_u16(pkt + rdata_pos + 4U);
        char target[SCRATCH_MDNS_NAME_MAX];
        size_t end_pos = 0U;
        if (!dns_read_name(pkt, pkt_len, rdata_pos + 6U, &end_pos, target)
            || end_pos != rdata_pos + rdlen) {
            return false;
        }
        mdns_record_state_t *st = find_or_add_state(
            states, state_count, SCRATCH_MDNS_CACHE_MAX, rr_name, now_ms
        );
        st->port = port;
        (void)snprintf(st->target_fqdn, sizeof(st->target_fqdn), "%s", target);
        st->has_srv = (port > 0U);
        st->goodbye = (ttl == 0U);
        if (ttl == 0U) {
            st->ready_to_pair = false;
        }
        return true;
    }
    mdns_record_state_t *st = find_or_add_state(
        states, state_count, SCRATCH_MDNS_CACHE_MAX, rr_name, now_ms
    );
    if (!parse_txt_rdata(pkt + rdata_pos, rdlen, st)) {
        return false;
    }
    if (ttl == 0U) {
        st->goodbye = true;
        st->ready_to_pair = false;
    }
    return true;
}

static bool process_rr_into_tables(
    const uint8_t *pkt,
    size_t pkt_len,
    const char *rr_name,
    uint16_t rtype,
    uint32_t ttl,
    size_t rdata_pos,
    size_t rdlen,
    mdns_record_state_t *states,
    size_t *state_count,
    mdns_host_cache_t *hosts,
    size_t *host_count,
    uint64_t now_ms
) {
    assert(pkt != NULL && rr_name != NULL);
    assert(states != NULL && hosts != NULL);

    if (rdlen > pkt_len - rdata_pos) {
        return false;
    }
    if (rtype == DNS_TYPE_PTR && dns_name_eq_ci(rr_name, MDNS_SVC_TYPE_FQDN)) {
        char target[SCRATCH_MDNS_NAME_MAX];
        size_t end_pos = 0U;
        if (!dns_read_name(pkt, pkt_len, rdata_pos, &end_pos, target)
            || end_pos != rdata_pos + rdlen) {
            return false;
        }
        if (has_service_suffix(target)) {
            mdns_record_state_t *st = find_or_add_state(
                states, state_count, SCRATCH_MDNS_CACHE_MAX, target, now_ms
            );
            if (ttl == 0U) {
                st->goodbye = true;
                st->ready_to_pair = false;
            }
        }
        return true;
    }
    if ((rtype == DNS_TYPE_SRV || rtype == DNS_TYPE_TXT) && has_service_suffix(rr_name)) {
        return process_rr_srv_or_txt(
            pkt, pkt_len, rr_name, rtype, ttl, rdata_pos, rdlen, states, state_count, now_ms
        );
    }
    if (rtype == DNS_TYPE_A) {
        if (rdlen != 4U) {
            return false;
        }
        if (ttl > 0U) {
            struct in_addr addr;
            memcpy(&addr.s_addr, pkt + rdata_pos, 4U);
            char ip_str[INET_ADDRSTRLEN];
            if (inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str)) != NULL
                && scratchsync_is_allowed_mdns_ip(ip_str) == 1) {
                upsert_host_ip(hosts, host_count, SCRATCH_MDNS_CACHE_MAX, rr_name, ip_str, now_ms);
            }
        }
    }
    return true;
}

static bool parse_response_into_tables(
    const uint8_t *pkt,
    size_t pkt_len,
    mdns_record_state_t *states,
    size_t *state_count,
    mdns_host_cache_t *hosts,
    size_t *host_count,
    uint64_t now_ms
) {
    assert(pkt != NULL);
    assert(states != NULL && hosts != NULL);

    if (pkt_len < 12U || pkt_len > SCRATCH_MDNS_MAX_PACKET) {
        return false;
    }
    const uint16_t flags = rd_u16(pkt + 2U);
    if ((flags & 0x8000U) == 0U) {
        return false;
    }
    const size_t qdcount = (size_t)rd_u16(pkt + 4U);
    const size_t total_rr = (size_t)rd_u16(pkt + 6U)
        + (size_t)rd_u16(pkt + 8U)
        + (size_t)rd_u16(pkt + 10U);
    if (qdcount > MDNS_MAX_QUESTIONS || total_rr > MDNS_MAX_RRS) {
        return false;
    }

    size_t pos = 12U;
    for (size_t q = 0U; q < qdcount; ++q) {
        char qname[SCRATCH_MDNS_NAME_MAX] = { 0 };
        if (!dns_read_name(pkt, pkt_len, pos, &pos, qname) || pos + 4U > pkt_len) {
            return false;
        }
        pos += 4U;
    }
    for (size_t r = 0U; r < total_rr; ++r) {
        char rname[SCRATCH_MDNS_NAME_MAX];
        if (!dns_read_name(pkt, pkt_len, pos, &pos, rname) || pos + 10U > pkt_len) {
            return false;
        }
        const uint16_t rtype = rd_u16(pkt + pos);
        const uint32_t ttl = rd_u32(pkt + pos + 4U);
        const size_t rdlen = (size_t)rd_u16(pkt + pos + 8U);
        pos += 10U;
        if (rdlen > pkt_len - pos) {
            return false;
        }
        if (!process_rr_into_tables(
                pkt, pkt_len, rname, rtype, ttl, pos, rdlen,
                states, state_count, hosts, host_count, now_ms)) {
            return false;
        }
        pos += rdlen;
    }
    return true;
}

static size_t materialize_services(
    const mdns_record_state_t *states,
    size_t state_count,
    const mdns_host_cache_t *hosts,
    size_t host_count,
    scratch_mdns_service_t *out_services,
    size_t max_services
) {
    assert(states != NULL && hosts != NULL);
    assert(out_services != NULL || max_services == 0U);

    size_t emitted = 0U;
    for (size_t i = 0U; i < state_count && i < SCRATCH_MDNS_CACHE_MAX && emitted < max_services; ++i) {
        const mdns_record_state_t *st = &states[i];
        if (!st->has_txt || st->peer_id[0] == '\0') {
            continue;
        }
        const char *ip = (st->target_fqdn[0] != '\0')
            ? lookup_host_ip(hosts, host_count, st->target_fqdn) : NULL;
        if (!st->goodbye && (!st->has_srv || ip == NULL)) {
            continue;
        }
        scratch_mdns_service_t *dst = &out_services[emitted++];
        memset(dst, 0, sizeof(*dst));
        (void)snprintf(dst->peer_id, sizeof(dst->peer_id), "%s", st->peer_id);
        extract_instance_short_name(st->instance_fqdn, dst->instance);
        const char *raw_name = (st->name[0] != '\0') ? st->name : dst->instance;
        sanitize_mdns_display_name(
            raw_name, strnlen(raw_name, SCRATCH_PEER_NAME_MAX), dst->name, sizeof(dst->name)
        );
        if (ip != NULL) {
            (void)snprintf(dst->host, sizeof(dst->host), "%s", ip);
        }
        dst->port = st->port;
        dst->ready_to_pair = st->ready_to_pair && !st->goodbye;
        dst->removed = st->goodbye;
    }
    return emitted;
}

bool scratch_mdns_parse_response(
    const uint8_t *pkt,
    size_t pkt_len,
    scratch_mdns_service_t *out_services,
    size_t max_services,
    size_t *out_count
) {
    assert(out_count != NULL);
    assert(pkt != NULL || pkt_len == 0U);

    if (pkt == NULL || out_count == NULL) {
        return false;
    }
    *out_count = 0U;

    mdns_record_state_t *states = (mdns_record_state_t *)calloc(
        SCRATCH_MDNS_CACHE_MAX, sizeof(mdns_record_state_t)
    );
    mdns_host_cache_t *hosts = (mdns_host_cache_t *)calloc(
        SCRATCH_MDNS_CACHE_MAX, sizeof(mdns_host_cache_t)
    );
    if (states == NULL || hosts == NULL) {
        free(states);
        free(hosts);
        return false;
    }
    size_t state_count = 0U;
    size_t host_count = 0U;
    const bool ok = parse_response_into_tables(
        pkt, pkt_len, states, &state_count, hosts, &host_count, 1U
    );
    if (ok && out_services != NULL && max_services > 0U) {
        *out_count = materialize_services(
            states, state_count, hosts, host_count, out_services, max_services
        );
    }
    free(states);
    free(hosts);
    return ok;
}

/* ==================== Multicast Socket & Query Answering ==================== */

static bool query_matches_local(
    const scratch_mdns_fallback_t *fb,
    const uint8_t *pkt,
    size_t pkt_len
) {
    assert(fb != NULL);
    assert(pkt != NULL);

    if (pkt_len < 12U || pkt_len > SCRATCH_MDNS_MAX_PACKET) {
        return false;
    }
    const uint16_t flags = rd_u16(pkt + 2U);
    if ((flags & 0x8000U) != 0U) {
        return false;
    }
    const size_t qdcount = (size_t)rd_u16(pkt + 4U);
    if (qdcount == 0U || qdcount > MDNS_MAX_QUESTIONS) {
        return false;
    }
    size_t pos = 12U;
    for (size_t q = 0U; q < qdcount; ++q) {
        char qname[SCRATCH_MDNS_NAME_MAX] = { 0 };
        if (!dns_read_name(pkt, pkt_len, pos, &pos, qname) || pos + 4U > pkt_len) {
            return false;
        }
        const uint16_t qtype = rd_u16(pkt + pos);
        pos += 4U;
        if ((qtype == DNS_TYPE_PTR || qtype == DNS_TYPE_ANY)
            && dns_name_eq_ci(qname, MDNS_SVC_TYPE_FQDN)) {
            return true;
        }
        if ((qtype == DNS_TYPE_SRV || qtype == DNS_TYPE_TXT || qtype == DNS_TYPE_ANY)
            && dns_name_eq_ci(qname, fb->instance_fqdn)) {
            return true;
        }
        if ((qtype == DNS_TYPE_A || qtype == DNS_TYPE_ANY)
            && dns_name_eq_ci(qname, fb->host_fqdn)) {
            return true;
        }
    }
    return false;
}

static bool token_bucket_take(scratch_mdns_fallback_t *fb, uint64_t now_ms) {
    assert(fb != NULL);
    assert(fb->tb_tokens_milli <= MDNS_TB_MAX_MILLI);

    if (now_ms > fb->tb_last_ms) {
        const uint64_t dt = now_ms - fb->tb_last_ms;
        const uint64_t add = (dt > 1000U) ? (uint64_t)MDNS_TB_MAX_MILLI : (dt * MDNS_TB_RATE_PER_MS);
        const uint64_t next = (uint64_t)fb->tb_tokens_milli + add;
        fb->tb_tokens_milli = (next > MDNS_TB_MAX_MILLI) ? MDNS_TB_MAX_MILLI : (uint32_t)next;
        fb->tb_last_ms = now_ms;
    }
    if (fb->tb_tokens_milli < MDNS_TB_COST_MILLI) {
        return false;
    }
    fb->tb_tokens_milli -= MDNS_TB_COST_MILLI;
    return true;
}

static void send_multicast_packet(
    scratch_mdns_fallback_t *fb,
    const uint8_t *pkt,
    size_t pkt_len
) {
    assert(fb != NULL);
    assert(pkt != NULL && pkt_len > 0U);

    if (fb->sock_fd < 0) {
        return;
    }
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)MDNS_PORT);
    if (inet_pton(AF_INET, MDNS_MCAST_GROUP, &dst.sin_addr) != 1) {
        return;
    }
    if (fb->ipv4_count == 0U) {
        (void)sendto(
            fb->sock_fd, pkt, pkt_len, MSG_NOSIGNAL,
            (const struct sockaddr *)&dst, (socklen_t)sizeof(dst)
        );
        return;
    }
    for (size_t i = 0U; i < fb->ipv4_count && i < SCRATCH_MDNS_MAX_ADDRS; ++i) {
        struct in_addr if_addr;
        if_addr.s_addr = fb->ipv4_addrs[i];
        (void)setsockopt(
            fb->sock_fd, IPPROTO_IP, IP_MULTICAST_IF, &if_addr, (socklen_t)sizeof(if_addr)
        );
        (void)sendto(
            fb->sock_fd, pkt, pkt_len, MSG_NOSIGNAL,
            (const struct sockaddr *)&dst, (socklen_t)sizeof(dst)
        );
    }
}

static void emit_announcement_packet(
    scratch_mdns_fallback_t *fb,
    bool pair_active,
    uint32_t ttl
) {
    assert(fb != NULL);
    assert(fb->listen_port > 0U);

    uint8_t pkt[SCRATCH_MDNS_MAX_PACKET];
    const size_t len = scratch_mdns_build_announcement(
        fb->instance_label, fb->host_label, fb->peer_id, fb->device_name,
        fb->listen_port, pair_active, ttl, fb->ipv4_addrs, fb->ipv4_count,
        pkt, sizeof(pkt)
    );
    if (len > 0U) {
        send_multicast_packet(fb, pkt, len);
    }
}

static void emit_browse_query(scratch_mdns_fallback_t *fb) {
    assert(fb != NULL);
    assert(fb->sock_fd >= -1);

    uint8_t pkt[128];
    const size_t len = scratch_mdns_build_ptr_query(pkt, sizeof(pkt));
    if (len > 0U) {
        send_multicast_packet(fb, pkt, len);
    }
}

static int open_mdns_udp_socket(
    const uint32_t addrs[SCRATCH_MDNS_MAX_ADDRS],
    size_t addr_count
) {
    assert(addrs != NULL);
    assert(addr_count <= SCRATCH_MDNS_MAX_ADDRS);

    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    const int one = 1;
    const int ttl = 255;
    const int loop = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, (socklen_t)sizeof(one));
#ifdef SO_REUSEPORT
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, (socklen_t)sizeof(one));
#endif
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, (socklen_t)sizeof(ttl));
    (void)setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, (socklen_t)sizeof(loop));

    struct sockaddr_in bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons((uint16_t)MDNS_PORT);
    if (bind(fd, (const struct sockaddr *)&bind_addr, (socklen_t)sizeof(bind_addr)) != 0) {
        (void)close(fd);
        return -1;
    }

    struct ip_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    if (inet_pton(AF_INET, MDNS_MCAST_GROUP, &mreq.imr_multiaddr) != 1) {
        (void)close(fd);
        return -1;
    }
    size_t joined = 0U;
    for (size_t i = 0U; i < addr_count && i < SCRATCH_MDNS_MAX_ADDRS; ++i) {
        mreq.imr_interface.s_addr = addrs[i];
        if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, (socklen_t)sizeof(mreq)) == 0) {
            joined++;
        }
    }
    if (joined == 0U) {
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
        (void)setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, (socklen_t)sizeof(mreq));
    }
    return fd;
}

static void handle_incoming_udp_packet(
    scratch_mdns_fallback_t *fb,
    const uint8_t *pkt,
    size_t pkt_len,
    uint64_t now_ms
) {
    assert(fb != NULL);
    assert(pkt != NULL);

    if (pkt_len < 12U || pkt_len > SCRATCH_MDNS_MAX_PACKET) {
        return;
    }
    const uint16_t flags = rd_u16(pkt + 2U);
    if ((flags & 0x8000U) == 0U) {
        if (query_matches_local(fb, pkt, pkt_len) && token_bucket_take(fb, now_ms)) {
            pthread_mutex_lock(&fb->lock);
            const bool pair_on = fb->pair_active;
            pthread_mutex_unlock(&fb->lock);
            emit_announcement_packet(fb, pair_on, MDNS_TTL_DEFAULT);
        }
        return;
    }
    if (!parse_response_into_tables(
            pkt, pkt_len, fb->cache, &fb->cache_count,
            fb->host_cache, &fb->host_cache_count, now_ms)) {
        return;
    }
    scratch_mdns_service_t resolved[SCRATCH_MDNS_CACHE_MAX];
    const size_t n = materialize_services(
        fb->cache, fb->cache_count, fb->host_cache, fb->host_cache_count,
        resolved, SCRATCH_MDNS_CACHE_MAX
    );
    for (size_t i = 0U; i < n && i < SCRATCH_MDNS_CACHE_MAX; ++i) {
        if (strcmp(resolved[i].peer_id, fb->peer_id) != 0 && fb->cb != NULL) {
            fb->cb(&resolved[i], fb->user_data);
        }
    }
}

static void drain_fb_pipe(int fd) {
    assert(fd >= 0);
    _Static_assert(MDNS_PORT == 5353U, "mdns port must be 5353");
    uint8_t sink[32];
    for (size_t i = 0U; i < 8U; ++i) {
        if (read(fd, sink, sizeof(sink)) <= 0) {
            break;
        }
    }
}

static void wake_fb_pipe(scratch_mdns_fallback_t *fb) {
    assert(fb != NULL);
    assert(fb->sock_fd >= -1);
    if (fb->wake_pipe[1] >= 0) {
        const uint8_t b = 1U;
        const ssize_t ignored = write(fb->wake_pipe[1], &b, 1U);
        (void)ignored;
    }
}

static bool mdns_fallback_step(
    scratch_mdns_fallback_t *fb,
    uint8_t pkt[SCRATCH_MDNS_MAX_PACKET]
) {
    assert(fb != NULL);
    assert(pkt != NULL);

    pthread_mutex_lock(&fb->lock);
    const bool stopping = fb->stop_requested;
    const bool do_ann = fb->announce_pending;
    const bool do_browse = fb->browse_pending;
    const bool pair_on = fb->pair_active;
    fb->announce_pending = false;
    fb->browse_pending = false;
    pthread_mutex_unlock(&fb->lock);
    if (stopping) {
        return false;
    }

    const uint64_t now_ms = mdns_now_mono_ms();
    if (do_ann) {
        fb->ipv4_count = collect_lan_ipv4_addrs(fb->ipv4_addrs);
        emit_announcement_packet(fb, pair_on, MDNS_TTL_DEFAULT);
    }
    if (do_browse || (now_ms >= fb->last_browse_ms + MDNS_PERIODIC_BROWSE_MS)) {
        if (fb->last_browse_ms == 0U || now_ms >= fb->last_browse_ms + MDNS_BROWSE_MIN_INTERVAL_MS) {
            emit_browse_query(fb);
            fb->last_browse_ms = now_ms;
        }
    }

    struct pollfd pfds[2] = { { fb->sock_fd, POLLIN, 0 }, { fb->wake_pipe[0], POLLIN, 0 } };
    const int prc = poll(pfds, 2U, 2000);
    if (prc < 0) {
        return errno == EINTR;
    }
    if (prc > 0 && ((unsigned int)pfds[1].revents & (unsigned int)POLLIN) != 0U) {
        drain_fb_pipe(fb->wake_pipe[0]);
    }
    if (prc > 0 && ((unsigned int)pfds[0].revents & (unsigned int)POLLIN) != 0U) {
        for (size_t rx = 0U; rx < 16U; ++rx) {
            const ssize_t n = recvfrom(fb->sock_fd, pkt, SCRATCH_MDNS_MAX_PACKET, 0, NULL, NULL);
            if (n <= 0) {
                break;
            }
            handle_incoming_udp_packet(fb, pkt, (size_t)n, mdns_now_mono_ms());
        }
    }
    return true;
}

static void *mdns_fallback_thread_main(void *arg) {
    assert(arg != NULL);
    scratch_mdns_fallback_t *fb = (scratch_mdns_fallback_t *)arg;
    assert(fb->sock_fd >= 0);

    uint8_t pkt[SCRATCH_MDNS_MAX_PACKET];
    for (uint64_t iter = 0U; iter < UINT64_MAX; ++iter) {
        if (!mdns_fallback_step(fb, pkt)) {
            break;
        }
    }
    emit_announcement_packet(fb, false, 0U);
    return NULL;
}

/* ==================== Public Lifecycle API ==================== */

scratch_mdns_fallback_t *scratch_mdns_fallback_create(
    const char *peer_id,
    const char *device_name,
    uint16_t listen_port,
    bool pair_active,
    scratch_mdns_discovered_cb cb,
    void *user_data
) {
    assert(peer_id != NULL);
    assert(listen_port > 0U);

    if (peer_id == NULL || listen_port == 0U) {
        return NULL;
    }
    scratch_mdns_fallback_t *fb = (scratch_mdns_fallback_t *)calloc(
        1U, sizeof(scratch_mdns_fallback_t)
    );
    if (fb == NULL) {
        return NULL;
    }
    if (pthread_mutex_init(&fb->lock, NULL) != 0) {
        free(fb);
        return NULL;
    }
    fb->sock_fd = -1;
    fb->wake_pipe[0] = -1;
    fb->wake_pipe[1] = -1;
    fb->cb = cb;
    fb->user_data = user_data;
    fb->listen_port = listen_port;
    fb->pair_active = pair_active;
    fb->tb_tokens_milli = MDNS_TB_MAX_MILLI;
    fb->tb_last_ms = mdns_now_mono_ms();

    (void)snprintf(fb->peer_id, sizeof(fb->peer_id), "%.32s", peer_id);
    const char *dname = (device_name != NULL && device_name[0] != '\0') ? device_name : "scratchbuf";
    (void)snprintf(fb->device_name, sizeof(fb->device_name), "%s", dname);
    sanitize_dns_label(dname, false, fb->instance_label);

    char hbuf[128] = { 0 };
    if (gethostname(hbuf, sizeof(hbuf) - 1U) != 0 || hbuf[0] == '\0') {
        (void)snprintf(hbuf, sizeof(hbuf), "scratchbuf");
    }
    sanitize_dns_label(hbuf, true, fb->host_label);
    (void)snprintf(fb->instance_fqdn, sizeof(fb->instance_fqdn), "%s.%s", fb->instance_label, MDNS_SVC_TYPE_FQDN);
    (void)snprintf(fb->host_fqdn, sizeof(fb->host_fqdn), "%s.local", fb->host_label);
    return fb;
}

bool scratch_mdns_fallback_start(scratch_mdns_fallback_t *fb) {
    assert(fb != NULL);
    if (fb == NULL) {
        return false;
    }
    assert(fb->listen_port > 0U);

    scratch_mdns_fallback_stop(fb);
    fb->ipv4_count = collect_lan_ipv4_addrs(fb->ipv4_addrs);
    fb->sock_fd = open_mdns_udp_socket(fb->ipv4_addrs, fb->ipv4_count);
    if (fb->sock_fd < 0) {
        return false;
    }
    if (pipe(fb->wake_pipe) != 0) {
        (void)close(fb->sock_fd);
        fb->sock_fd = -1;
        return false;
    }
    for (size_t i = 0U; i < 2U; ++i) {
        (void)fcntl(fb->wake_pipe[i], F_SETFD, FD_CLOEXEC);
        const int fl = fcntl(fb->wake_pipe[i], F_GETFL, 0);
        if (fl >= 0) {
            (void)fcntl(fb->wake_pipe[i], F_SETFL, (int)((unsigned int)fl | (unsigned int)O_NONBLOCK));
        }
    }

    pthread_mutex_lock(&fb->lock);
    fb->stop_requested = false;
    fb->announce_pending = true;
    fb->browse_pending = true;
    pthread_mutex_unlock(&fb->lock);

    if (pthread_create(&fb->thread, NULL, mdns_fallback_thread_main, fb) != 0) {
        (void)close(fb->sock_fd);
        (void)close(fb->wake_pipe[0]);
        (void)close(fb->wake_pipe[1]);
        fb->sock_fd = -1;
        fb->wake_pipe[0] = -1;
        fb->wake_pipe[1] = -1;
        return false;
    }
    pthread_mutex_lock(&fb->lock);
    fb->running = true;
    pthread_mutex_unlock(&fb->lock);
    return true;
}

void scratch_mdns_fallback_set_pair_active(scratch_mdns_fallback_t *fb, bool pair_active) {
    assert(fb != NULL);
    if (fb == NULL) {
        return;
    }
    assert(fb->listen_port > 0U);
    pthread_mutex_lock(&fb->lock);
    fb->pair_active = pair_active;
    fb->announce_pending = true;
    pthread_mutex_unlock(&fb->lock);
    wake_fb_pipe(fb);
}

void scratch_mdns_fallback_trigger_browse(scratch_mdns_fallback_t *fb) {
    assert(fb != NULL);
    if (fb == NULL) {
        return;
    }
    assert(fb->listen_port > 0U);
    pthread_mutex_lock(&fb->lock);
    fb->browse_pending = true;
    pthread_mutex_unlock(&fb->lock);
    wake_fb_pipe(fb);
}

void scratch_mdns_fallback_stop(scratch_mdns_fallback_t *fb) {
    assert(fb != NULL);
    if (fb == NULL) {
        return;
    }
    assert(fb->listen_port > 0U);

    pthread_mutex_lock(&fb->lock);
    const bool join_thr = fb->running;
    fb->stop_requested = true;
    pthread_mutex_unlock(&fb->lock);

    if (join_thr) {
        wake_fb_pipe(fb);
        (void)pthread_join(fb->thread, NULL);
    }
    pthread_mutex_lock(&fb->lock);
    fb->running = false;
    if (fb->sock_fd >= 0) {
        (void)close(fb->sock_fd);
        fb->sock_fd = -1;
    }
    if (fb->wake_pipe[0] >= 0) {
        (void)close(fb->wake_pipe[0]);
        fb->wake_pipe[0] = -1;
    }
    if (fb->wake_pipe[1] >= 0) {
        (void)close(fb->wake_pipe[1]);
        fb->wake_pipe[1] = -1;
    }
    pthread_mutex_unlock(&fb->lock);
}

void scratch_mdns_fallback_destroy(scratch_mdns_fallback_t *fb) {
    _Static_assert(SCRATCH_MDNS_CACHE_MAX == 64U, "cache cap must be 64");
    if (fb == NULL) {
        return;
    }
    assert(fb->listen_port > 0U);
    scratch_mdns_fallback_stop(fb);
    (void)pthread_mutex_destroy(&fb->lock);
    free(fb);
}
