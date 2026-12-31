/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file peer_store.c
 * @brief Persistent local X25519 identity (`0600`), paired-peer registry,
 *        version vector, bounded Base Store (`<= 32` ancestor blobs), and
 *        automatic local/Tailscale/WireGuard/IPv6 endpoint discovery.
 */

#include "peer_store.h"

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/** Maximum read/write loop iterations for bounded file I/O. */
#define PEER_STORE_MAX_IO_LOOPS 4096U

/** Maximum unique temp-file creation attempts for atomic saves. */
#define PEER_STORE_MAX_TMP_TRIES 64U

/** Maximum bytes accepted when reading `peers.json`. */
#define PEER_STORE_MAX_PEERS_JSON 262144U

/** Maximum directory entries scanned inside `<data_home>/base_store/`. */
#define PEER_STORE_MAX_BASE_SCAN 512U

/** Maximum entries tracked inside a version vector JSON object. */
#define PEER_STORE_MAX_VV_ENTRIES 64U

/** Maximum network interfaces inspected by `getifaddrs()`. */
#define PEER_STORE_MAX_IFADDRS 256U

/** Maximum candidate endpoints collected before prioritization. */
#define PEER_STORE_MAX_CANDIDATES 64U

/** Expected byte length of hex-encoded 32-byte key. */
#define PEER_STORE_KEY_HEX_LEN 64U

/** Maximum bytes accepted in `identity.key` (64 + '\n' + 64 + '\n'). */
#define PEER_STORE_IDENTITY_FILE_MAX 256U

/** Version vector entry for bounded parsing/serialization. */
typedef struct {
    char peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    uint64_t counter;
} vv_entry_t;

/** Base store file metadata for bounded LRU eviction. */
typedef struct {
    char filename[128];
    char sha256[65];
    int64_t mtime_sec;
    long mtime_nsec;
    bool pinned;
} base_blob_entry_t;

/** Prioritized local endpoint candidate. */
typedef struct {
    char endpoint[SCRATCH_PEER_ENDPOINT_MAX];
    char ip[INET6_ADDRSTRLEN];
    uint8_t priority;
} endpoint_candidate_t;

/** Portable constant-time memory zeroization. */
static void secure_zero(void *ptr, size_t len) {
    assert(ptr != NULL || len == 0U);
    assert(len <= PEER_STORE_MAX_PEERS_JSON);

    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0U; i < len; ++i) {
        p[i] = 0U;
    }
}

/** Constant-time 32-byte equality comparison. */
static bool ct_eq_32(
    const uint8_t a[SCRATCHSYNC_KEY_LEN],
    const uint8_t b[SCRATCHSYNC_KEY_LEN]
) {
    assert(a != NULL);
    assert(b != NULL);

    uint8_t diff = 0U;
    for (size_t i = 0U; i < SCRATCHSYNC_KEY_LEN; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

/** Constant-time all-zero 32-byte check. */
static bool is_all_zero_32(const uint8_t key[SCRATCHSYNC_KEY_LEN]) {
    assert(key != NULL);
    _Static_assert(SCRATCHSYNC_KEY_LEN == 32U, "key length must be 32 bytes");

    uint8_t acc = 0U;
    for (size_t i = 0U; i < SCRATCHSYNC_KEY_LEN; ++i) {
        acc |= key[i];
    }
    return acc == 0U;
}

/** Convert single hex nibble to 0..15, or -1 if invalid. */
static int hex_nibble(char c) {
    _Static_assert(sizeof(char) == 1U, "char must be 1 byte");
    _Static_assert(PEER_STORE_KEY_HEX_LEN == 64U, "hex key must be 64 chars");

    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

/** Encode `len` bytes into `2 * len` lowercase hex characters + NUL. */
static void bytes_to_hex(const uint8_t *src, size_t len, char *out, size_t out_cap) {
    static const char HEX[] = "0123456789abcdef";

    assert(src != NULL);
    assert(out != NULL);
    assert(out_cap >= (len * 2U) + 1U);
    if (out_cap < (len * 2U) + 1U) {
        if (out_cap > 0U) {
            out[0] = '\0';
        }
        return;
    }

    for (size_t i = 0U; i < len; ++i) {
        const unsigned int byte_val = (unsigned int)src[i];
        out[i * 2U] = HEX[(byte_val >> 4U) & 0x0FU];
        out[(i * 2U) + 1U] = HEX[byte_val & 0x0FU];
    }
    out[len * 2U] = '\0';
}

/** Decode exactly `byte_len * 2` hex characters into `out[0..byte_len]`. */
static bool hex_to_bytes(const char *hex, size_t hex_len, uint8_t *out, size_t byte_len) {
    assert(hex != NULL);
    assert(out != NULL);

    if (hex_len != byte_len * 2U) {
        return false;
    }
    for (size_t i = 0U; i < byte_len; ++i) {
        const int hi = hex_nibble(hex[i * 2U]);
        const int lo = hex_nibble(hex[(i * 2U) + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)(((unsigned int)hi << 4U) | (unsigned int)lo);
    }
    return true;
}

/** Validate a lowercase hex string of exact length `expected_len`. */
static bool is_lower_hex_exact(const char *s, size_t expected_len) {
    assert(expected_len > 0U && expected_len <= 64U);
    if (s == NULL) {
        return false;
    }
    const size_t len = strnlen(s, expected_len + 1U);
    assert(len <= expected_len + 1U);
    if (len != expected_len) {
        return false;
    }
    for (size_t i = 0U; i < expected_len; ++i) {
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

/** Validate a 32-character lowercase hexadecimal peer ID. */
static bool is_valid_peer_id(const char *peer_id) {
    _Static_assert(SCRATCHSYNC_PEER_ID_HEX_BUF_LEN == 33U, "peer id buf must be 33");
    _Static_assert(PEER_STORE_KEY_HEX_LEN == 64U, "hex len must be 64");
    return is_lower_hex_exact(peer_id, 32U);
}

/** Validate a 64-character lowercase hexadecimal SHA-256 string. */
static bool is_valid_sha256_hex(const char *hex) {
    _Static_assert(PEER_STORE_KEY_HEX_LEN == 64U, "sha256 hex must be 64");
    _Static_assert(SCRATCHSYNC_KEY_LEN == 32U, "sha256 bytes must be 32");
    return is_lower_hex_exact(hex, 64U);
}

/** Validate an endpoint string (`host:port` or `[ipv6]:port`, port 1..65535). */
static bool is_valid_endpoint(const char *ep) {
    _Static_assert(SCRATCH_PEER_ENDPOINT_MAX > 8U, "endpoint cap too small");
    if (ep == NULL || ep[0] == '\0') {
        return false;
    }
    const size_t len = strnlen(ep, SCRATCH_PEER_ENDPOINT_MAX);
    assert(len <= SCRATCH_PEER_ENDPOINT_MAX);
    if (len < 3U || len >= SCRATCH_PEER_ENDPOINT_MAX) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        const unsigned char ch = (unsigned char)ep[i];
        if (ch <= 0x20U || ch >= 0x7FU || ch == ',') {
            return false;
        }
    }
    const char *colon = strrchr(ep, ':');
    if (colon == NULL || colon == ep || colon[1] == '\0') {
        return false;
    }
    if (ep[0] == '[' && (colon[-1] != ']' || (size_t)(colon - ep) < 3U)) {
        return false;
    }
    char *endptr = NULL;
    errno = 0;
    const unsigned long port = strtoul(colon + 1, &endptr, 10);
    return (errno == 0 && endptr != NULL && *endptr == '\0' && port > 0UL && port <= 65535UL);
}

/** Ensure directory exists with restrictive mode `0700` owned by `geteuid()`. */
static scratch_peer_status_t ensure_dir_0700(const char *dir_path) {
    assert(dir_path != NULL);
    assert(dir_path[0] == '/');

    if (mkdir(dir_path, 0700U) == 0) {
        return SCRATCH_PEER_OK;
    }
    if (errno != EEXIST) {
        return SCRATCH_PEER_ERR_IO;
    }
    struct stat st;
    if (lstat(dir_path, &st) != 0) {
        return SCRATCH_PEER_ERR_IO;
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || ((st.st_mode & 0077U) != 0U)) {
        return SCRATCH_PEER_ERR_PERM;
    }
    return SCRATCH_PEER_OK;
}

/** Bounded full write to a file descriptor. */
static scratch_peer_status_t write_all_fd(int fd, const uint8_t *data, size_t len) {
    assert(fd >= 0);
    assert(len <= SCRATCHSYNC_MAX_BUFFER_BYTES);

    if (len == 0U) {
        return SCRATCH_PEER_OK;
    }
    if (data == NULL) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    size_t off = 0U;
    for (size_t i = 0U; i < PEER_STORE_MAX_IO_LOOPS && off < len; ++i) {
        const ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return SCRATCH_PEER_ERR_IO;
        }
        off += (size_t)n;
    }
    return (off == len) ? SCRATCH_PEER_OK : SCRATCH_PEER_ERR_IO;
}

/** Fsync parent directory to make atomic rename durable. */
static scratch_peer_status_t fsync_dir_path(const char *dir_path) {
    assert(dir_path != NULL);
    assert(dir_path[0] == '/');

    const int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return SCRATCH_PEER_ERR_IO;
    }
    const int sync_rc = fsync(dfd);
    const int sync_err = (sync_rc != 0) ? errno : 0;
    const int close_rc = close(dfd);
    if (sync_rc != 0 && sync_err != EINVAL && sync_err != EROFS) {
        return SCRATCH_PEER_ERR_IO;
    }
    return (close_rc == 0) ? SCRATCH_PEER_OK : SCRATCH_PEER_ERR_IO;
}

/** Create an exclusive `0600` temporary file inside `dir_path`. */
static int open_exclusive_tmp(const char *dir_path, char *tmp_path, size_t tmp_cap) {
    assert(dir_path != NULL);
    assert(tmp_path != NULL);

    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        ts.tv_sec = 0;
        ts.tv_nsec = 0;
    }
    const unsigned long pid_val = (unsigned long)getpid();
    for (size_t attempt = 0U; attempt < PEER_STORE_MAX_TMP_TRIES; ++attempt) {
        const int n = snprintf(
            tmp_path,
            tmp_cap,
            "%s/.peer.tmp.%lu.%ld.%zu",
            dir_path,
            pid_val,
            (long)ts.tv_nsec,
            attempt
        );
        if (n < 0 || (size_t)n >= tmp_cap) {
            return -1;
        }
        const int fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600U);
        if (fd >= 0) {
            return fd;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }
    return -1;
}

/** Atomically write `data[0..len]` to `target_path` inside `dir_path` with mode `0600`. */
static scratch_peer_status_t atomic_write_0600(
    const char *dir_path,
    const char *target_path,
    const uint8_t *data,
    size_t len
) {
    assert(dir_path != NULL);
    assert(target_path != NULL);

    if (len > SCRATCHSYNC_MAX_BUFFER_BYTES || (len > 0U && data == NULL)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    char tmp_path[SCRATCH_PATH_MAX];
    const int fd = open_exclusive_tmp(dir_path, tmp_path, sizeof(tmp_path));
    if (fd < 0) {
        return SCRATCH_PEER_ERR_IO;
    }
    const scratch_peer_status_t wst = write_all_fd(fd, data, len);
    const int sync_rc = (wst == SCRATCH_PEER_OK) ? fsync(fd) : -1;
    const int close_rc = close(fd);
    if (wst != SCRATCH_PEER_OK || sync_rc != 0 || close_rc != 0) {
        (void)unlink(tmp_path);
        return SCRATCH_PEER_ERR_IO;
    }
    if (rename(tmp_path, target_path) != 0) {
        (void)unlink(tmp_path);
        return SCRATCH_PEER_ERR_IO;
    }
    return fsync_dir_path(dir_path);
}

/** Open and validate regular file permissions fail-closed. */
static scratch_peer_status_t open_strict_fd(
    const char *path,
    size_t max_bytes,
    bool require_0600,
    int *out_fd,
    size_t *out_size
) {
    assert(path != NULL);
    assert(out_fd != NULL);
    assert(out_size != NULL);

    *out_fd = -1;
    *out_size = 0U;

    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            return SCRATCH_PEER_ERR_NOT_FOUND;
        }
        return (errno == ELOOP || errno == EACCES) ? SCRATCH_PEER_ERR_PERM : SCRATCH_PEER_ERR_IO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        (void)close(fd);
        return SCRATCH_PEER_ERR_IO;
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != geteuid()
        || (require_0600 && ((st.st_mode & 0077U) != 0U))) {
        (void)close(fd);
        return SCRATCH_PEER_ERR_PERM;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        (void)close(fd);
        return SCRATCH_PEER_ERR_FORMAT;
    }
    *out_fd = fd;
    *out_size = (size_t)st.st_size;
    return SCRATCH_PEER_OK;
}

/** Read a strict-permission regular file completely into a heap buffer. */
static scratch_peer_status_t read_file_strict(
    const char *path,
    size_t max_bytes,
    bool require_0600,
    uint8_t **out_buf,
    size_t *out_len
) {
    assert(path != NULL);
    assert(out_buf != NULL);
    assert(out_len != NULL);

    *out_buf = NULL;
    *out_len = 0U;

    int fd = -1;
    size_t expected = 0U;
    const scratch_peer_status_t ost = open_strict_fd(path, max_bytes, require_0600, &fd, &expected);
    if (ost != SCRATCH_PEER_OK) {
        return ost;
    }

    uint8_t *buf = (uint8_t *)malloc(expected + 1U);
    if (buf == NULL) {
        (void)close(fd);
        return SCRATCH_PEER_ERR_IO;
    }
    size_t total = 0U;
    for (size_t i = 0U; i < PEER_STORE_MAX_IO_LOOPS && total < expected; ++i) {
        const ssize_t n = read(fd, buf + total, expected - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            secure_zero(buf, expected + 1U);
            free(buf);
            (void)close(fd);
            return SCRATCH_PEER_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    (void)close(fd);
    if (total != expected) {
        secure_zero(buf, expected + 1U);
        free(buf);
        return SCRATCH_PEER_ERR_IO;
    }
    buf[total] = 0U;
    *out_buf = buf;
    *out_len = total;
    return SCRATCH_PEER_OK;
}

/* ==================== Minimal Bounded JSON Helpers ==================== */

/** Dynamic growable string builder with strict hard cap. */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t max_cap;
    bool failed;
} json_buf_t;

static void jbuf_init(json_buf_t *jb, size_t initial_cap, size_t max_cap) {
    assert(jb != NULL);
    assert(initial_cap > 0U && initial_cap <= max_cap);

    jb->data = (char *)malloc(initial_cap);
    jb->len = 0U;
    jb->cap = (jb->data != NULL) ? initial_cap : 0U;
    jb->max_cap = max_cap;
    jb->failed = (jb->data == NULL);
    if (jb->data != NULL) {
        jb->data[0] = '\0';
    }
}

static bool jbuf_reserve(json_buf_t *jb, size_t extra) {
    assert(jb != NULL);
    assert(jb->len <= jb->cap);

    if (jb->failed || extra > jb->max_cap || jb->len > jb->max_cap - extra - 1U) {
        jb->failed = true;
        return false;
    }
    const size_t needed = jb->len + extra + 1U;
    if (needed <= jb->cap) {
        return true;
    }
    size_t new_cap = (jb->cap > 0U) ? jb->cap : 256U;
    for (size_t i = 0U; i < 32U && new_cap < needed; ++i) {
        new_cap = (new_cap > jb->max_cap / 2U) ? jb->max_cap : (new_cap * 2U);
    }
    char *next = (new_cap >= needed) ? (char *)malloc(new_cap) : NULL;
    if (next == NULL) {
        jb->failed = true;
        return false;
    }
    if (jb->len > 0U) {
        memcpy(next, jb->data, jb->len);
    }
    next[jb->len] = '\0';
    secure_zero(jb->data, jb->cap);
    free(jb->data);
    jb->data = next;
    jb->cap = new_cap;
    return true;
}

static void jbuf_append_raw(json_buf_t *jb, const char *s, size_t n) {
    assert(jb != NULL);
    assert(s != NULL || n == 0U);

    if (n == 0U || !jbuf_reserve(jb, n)) {
        return;
    }
    memcpy(jb->data + jb->len, s, n);
    jb->len += n;
    jb->data[jb->len] = '\0';
}

static void jbuf_append_cstr(json_buf_t *jb, const char *s) {
    assert(jb != NULL);
    assert(s != NULL);
    jbuf_append_raw(jb, s, strlen(s));
}

static void jbuf_append_u64(json_buf_t *jb, uint64_t val) {
    assert(jb != NULL);
    assert(jb->max_cap >= 32U);

    char num[32];
    const int n = snprintf(num, sizeof(num), "%llu", (unsigned long long)val);
    if (n <= 0 || (size_t)n >= sizeof(num)) {
        jb->failed = true;
        return;
    }
    jbuf_append_raw(jb, num, (size_t)n);
}

static void jbuf_append_escaped_str(json_buf_t *jb, const char *s) {
    assert(jb != NULL);
    assert(s != NULL);

    jbuf_append_raw(jb, "\"", 1U);
    const size_t slen = strnlen(s, PEER_STORE_MAX_PEERS_JSON);
    for (size_t i = 0U; i < slen; ++i) {
        const unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            const char pair[2] = { '\\', (char)c };
            jbuf_append_raw(jb, pair, 2U);
        } else if (c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
            char mapped = 't';
            if (c == '\b') {
                mapped = 'b';
            } else if (c == '\f') {
                mapped = 'f';
            } else if (c == '\n') {
                mapped = 'n';
            } else if (c == '\r') {
                mapped = 'r';
            }
            const char pair[2] = { '\\', mapped };
            jbuf_append_raw(jb, pair, 2U);
        } else if (c < 0x20U) {
            char esc[8];
            const int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
            if (n == 6) {
                jbuf_append_raw(jb, esc, 6U);
            }
        } else {
            const char ch = (char)c;
            jbuf_append_raw(jb, &ch, 1U);
        }
    }
    jbuf_append_raw(jb, "\"", 1U);
}

static void jbuf_destroy(json_buf_t *jb) {
    assert(jb != NULL);
    assert(jb->len <= jb->cap || jb->data == NULL);

    if (jb->data != NULL) {
        secure_zero(jb->data, jb->cap);
        free(jb->data);
        jb->data = NULL;
    }
    jb->len = 0U;
    jb->cap = 0U;
}

/** Cursor for bounded non-recursive JSON parsing. */
typedef struct {
    const char *src;
    size_t len;
    size_t pos;
} jparse_t;

static void jp_skip_ws(jparse_t *jp) {
    assert(jp != NULL);
    assert(jp->pos <= jp->len);

    for (size_t i = 0U; i < PEER_STORE_MAX_PEERS_JSON && jp->pos < jp->len; ++i) {
        const char c = jp->src[jp->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            jp->pos++;
        } else {
            break;
        }
    }
}

static bool jp_expect_char(jparse_t *jp, char expected) {
    assert(jp != NULL);
    assert(jp->pos <= jp->len);

    jp_skip_ws(jp);
    if (jp->pos >= jp->len || jp->src[jp->pos] != expected) {
        return false;
    }
    jp->pos++;
    return true;
}

static bool jp_parse_hex4(const char *s, uint16_t *out) {
    assert(s != NULL);
    assert(out != NULL);

    unsigned int val = 0U;
    for (size_t i = 0U; i < 4U; ++i) {
        const int nib = hex_nibble(s[i]);
        if (nib < 0) {
            return false;
        }
        val = (val << 4U) | (unsigned int)nib;
    }
    *out = (uint16_t)val;
    return true;
}

/** Append decoded `\uXXXX` BMP codepoint as UTF-8 bytes. */
static bool jp_append_utf8_bmp(uint16_t cp, char *out, size_t out_cap, size_t *w) {
    assert(out != NULL);
    assert(w != NULL);

    const unsigned int ucp = (unsigned int)cp;
    if (ucp < 0x80U) {
        if (*w + 1U >= out_cap) {
            return false;
        }
        out[(*w)++] = (char)ucp;
        return true;
    }
    if (ucp < 0x800U) {
        if (*w + 2U >= out_cap) {
            return false;
        }
        out[(*w)++] = (char)(0xC0U | (ucp >> 6U));
        out[(*w)++] = (char)(0x80U | (ucp & 0x3FU));
        return true;
    }
    if (*w + 3U >= out_cap) {
        return false;
    }
    out[(*w)++] = (char)(0xE0U | (ucp >> 12U));
    out[(*w)++] = (char)(0x80U | ((ucp >> 6U) & 0x3FU));
    out[(*w)++] = (char)(0x80U | (ucp & 0x3FU));
    return true;
}

/** Decode a single JSON escape sequence following `\`. */
static bool jp_decode_escape(jparse_t *jp, char *out, size_t out_cap, size_t *w) {
    assert(jp != NULL);
    assert(out != NULL);
    assert(w != NULL);

    if (jp->pos >= jp->len) {
        return false;
    }
    const char esc = jp->src[jp->pos++];
    if (esc == 'u') {
        uint16_t cp = 0U;
        if (jp->pos + 4U > jp->len || !jp_parse_hex4(jp->src + jp->pos, &cp)) {
            return false;
        }
        jp->pos += 4U;
        return jp_append_utf8_bmp(cp, out, out_cap, w);
    }
    char decoded = '\0';
    if (esc == '"' || esc == '\\' || esc == '/') {
        decoded = esc;
    } else if (esc == 'b') {
        decoded = '\b';
    } else if (esc == 'f') {
        decoded = '\f';
    } else if (esc == 'n') {
        decoded = '\n';
    } else if (esc == 'r') {
        decoded = '\r';
    } else if (esc == 't') {
        decoded = '\t';
    } else {
        return false;
    }
    if (*w + 1U >= out_cap) {
        return false;
    }
    out[(*w)++] = decoded;
    return true;
}

/** Parse a JSON string into `out[0..out_cap]`. */
static bool jp_parse_string(jparse_t *jp, char *out, size_t out_cap) {
    assert(jp != NULL);
    assert(out != NULL);
    assert(out_cap > 0U);

    if (!jp_expect_char(jp, '"')) {
        return false;
    }
    size_t w = 0U;
    for (size_t step = 0U; step < PEER_STORE_MAX_PEERS_JSON && jp->pos < jp->len; ++step) {
        const char c = jp->src[jp->pos++];
        if (c == '"') {
            out[w] = '\0';
            return true;
        }
        if (c == '\\') {
            if (!jp_decode_escape(jp, out, out_cap, &w)) {
                return false;
            }
        } else if ((unsigned char)c < 0x20U || w + 1U >= out_cap) {
            return false;
        } else {
            out[w++] = c;
        }
    }
    return false;
}

/** Parse an unsigned 64-bit JSON integer. */
static bool jp_parse_u64(jparse_t *jp, uint64_t *out) {
    assert(jp != NULL);
    assert(out != NULL);

    jp_skip_ws(jp);
    if (jp->pos >= jp->len || !isdigit((unsigned char)jp->src[jp->pos])) {
        return false;
    }
    uint64_t val = 0U;
    size_t digits = 0U;
    for (size_t i = 0U; i < 32U && jp->pos < jp->len; ++i) {
        const char c = jp->src[jp->pos];
        if (!isdigit((unsigned char)c)) {
            break;
        }
        const uint64_t d = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - d) / 10U) {
            return false;
        }
        val = (val * 10U) + d;
        jp->pos++;
        digits++;
    }
    if (digits == 0U) {
        return false;
    }
    *out = val;
    return true;
}

/** Iteratively skip an unknown JSON value (bounded depth <= 16, zero recursion). */
static bool jp_skip_value(jparse_t *jp) {
    assert(jp != NULL);
    assert(jp->pos <= jp->len);

    jp_skip_ws(jp);
    if (jp->pos >= jp->len) {
        return false;
    }
    const char start = jp->src[jp->pos];
    if (start == '"') {
        char discard[512];
        return jp_parse_string(jp, discard, sizeof(discard));
    }
    if (start == '{' || start == '[') {
        size_t depth = 0U;
        bool in_str = false;
        bool esc = false;
        for (size_t i = 0U; i < PEER_STORE_MAX_PEERS_JSON && jp->pos < jp->len; ++i) {
            const char c = jp->src[jp->pos++];
            if (in_str) {
                esc = (!esc && c == '\\');
                in_str = (esc || c != '"');
            } else if (c == '"') {
                in_str = true;
            } else if (c == '{' || c == '[') {
                depth++;
                if (depth > 16U) {
                    return false;
                }
            } else if (c == '}' || c == ']') {
                if (depth == 0U) {
                    return false;
                }
                depth--;
                if (depth == 0U) {
                    return true;
                }
            }
        }
        return false;
    }
    for (size_t i = 0U; i < 64U && jp->pos < jp->len; ++i) {
        const char c = jp->src[jp->pos];
        if (c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            return i > 0U;
        }
        jp->pos++;
    }
    return true;
}

/* ==================== Identity Load / Generate ==================== */

static scratch_peer_status_t create_and_save_identity(
    const scratch_xdg_paths_t *paths,
    scratch_identity_t *id
) {
    assert(paths != NULL);
    assert(id != NULL);

    if (scratchsync_generate_keypair(id->priv_key, id->pub_key) != SCRATCHSYNC_OK
        || scratchsync_peer_id(id->pub_key, id->peer_id) != SCRATCHSYNC_OK) {
        secure_zero(id->priv_key, sizeof(id->priv_key));
        return SCRATCH_PEER_ERR_CRYPTO;
    }
    char priv_hex[65];
    char pub_hex[65];
    char payload[136];
    bytes_to_hex(id->priv_key, SCRATCHSYNC_KEY_LEN, priv_hex, sizeof(priv_hex));
    bytes_to_hex(id->pub_key, SCRATCHSYNC_KEY_LEN, pub_hex, sizeof(pub_hex));
    const int n = snprintf(payload, sizeof(payload), "%s\n%s\n", priv_hex, pub_hex);
    secure_zero(priv_hex, sizeof(priv_hex));
    if (n != 130) {
        secure_zero(payload, sizeof(payload));
        secure_zero(id->priv_key, sizeof(id->priv_key));
        return SCRATCH_PEER_ERR_FORMAT;
    }
    const scratch_peer_status_t wst = atomic_write_0600(
        paths->data_home,
        paths->identity_key,
        (const uint8_t *)payload,
        (size_t)n
    );
    secure_zero(payload, sizeof(payload));
    if (wst != SCRATCH_PEER_OK) {
        secure_zero(id->priv_key, sizeof(id->priv_key));
        return wst;
    }
    id->loaded = true;
    return SCRATCH_PEER_OK;
}

static scratch_peer_status_t load_or_create_identity(
    const scratch_xdg_paths_t *paths,
    scratch_identity_t *id
) {
    assert(paths != NULL);
    assert(id != NULL);

    memset(id, 0, sizeof(*id));
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    const scratch_peer_status_t rst = read_file_strict(
        paths->identity_key,
        PEER_STORE_IDENTITY_FILE_MAX,
        true,
        &raw,
        &raw_len
    );
    if (rst == SCRATCH_PEER_ERR_NOT_FOUND) {
        return create_and_save_identity(paths, id);
    }
    if (rst != SCRATCH_PEER_OK) {
        return rst;
    }

    bool ok = false;
    if ((raw_len == 129U || raw_len == 130U) && raw[64] == (uint8_t)'\n') {
        if (raw_len == 129U || raw[129] == (uint8_t)'\n') {
            ok = hex_to_bytes((const char *)raw, 64U, id->priv_key, SCRATCHSYNC_KEY_LEN)
                && hex_to_bytes((const char *)(raw + 65), 64U, id->pub_key, SCRATCHSYNC_KEY_LEN)
                && !is_all_zero_32(id->priv_key)
                && !is_all_zero_32(id->pub_key);
        }
    }
    secure_zero(raw, raw_len + 1U);
    free(raw);
    if (!ok) {
        secure_zero(id->priv_key, sizeof(id->priv_key));
        return SCRATCH_PEER_ERR_FORMAT;
    }
    if (scratchsync_peer_id(id->pub_key, id->peer_id) != SCRATCHSYNC_OK) {
        secure_zero(id->priv_key, sizeof(id->priv_key));
        return SCRATCH_PEER_ERR_CRYPTO;
    }
    id->loaded = true;
    return SCRATCH_PEER_OK;
}

/* ==================== peers.json Parse / Serialize ==================== */

static bool parse_endpoints_array(jparse_t *jp, scratch_peer_record_t *rec) {
    assert(jp != NULL);
    assert(rec != NULL);

    if (!jp_expect_char(jp, '[')) {
        return false;
    }
    rec->endpoint_count = 0U;
    jp_skip_ws(jp);
    if (jp->pos < jp->len && jp->src[jp->pos] == ']') {
        jp->pos++;
        return true;
    }
    for (size_t i = 0U; i < 32U; ++i) {
        char ep[SCRATCH_PEER_ENDPOINT_MAX];
        if (!jp_parse_string(jp, ep, sizeof(ep))) {
            return false;
        }
        if (rec->endpoint_count < SCRATCH_PEER_MAX_ENDPOINTS && is_valid_endpoint(ep)) {
            (void)snprintf(
                rec->endpoints[rec->endpoint_count],
                SCRATCH_PEER_ENDPOINT_MAX,
                "%s",
                ep
            );
            rec->endpoint_count++;
        }
        jp_skip_ws(jp);
        if (jp->pos < jp->len && jp->src[jp->pos] == ',') {
            jp->pos++;
            continue;
        }
        return jp_expect_char(jp, ']');
    }
    return false;
}

/** Parse one field inside a `peers.json` record object. */
static bool parse_peer_field(
    jparse_t *jp,
    const char *key,
    scratch_peer_record_t *rec,
    unsigned int *req_mask
) {
    assert(jp != NULL);
    assert(key != NULL);
    assert(rec != NULL);
    assert(req_mask != NULL);

    if (strcmp(key, "peer_id") == 0) {
        if (!jp_parse_string(jp, rec->peer_id, sizeof(rec->peer_id))) {
            return false;
        }
        if (is_valid_peer_id(rec->peer_id)) {
            *req_mask |= 1U;
        }
        return true;
    }
    if (strcmp(key, "name") == 0) {
        return jp_parse_string(jp, rec->name, sizeof(rec->name));
    }
    if (strcmp(key, "pub_key_hex") == 0) {
        char hex[80];
        if (!jp_parse_string(jp, hex, sizeof(hex))) {
            return false;
        }
        if (hex_to_bytes(hex, strlen(hex), rec->pub_key, SCRATCHSYNC_KEY_LEN)
            && !is_all_zero_32(rec->pub_key)) {
            *req_mask |= 2U;
        }
        return true;
    }
    if (strcmp(key, "session_psk_hex") == 0) {
        char hex[80];
        const bool ok = jp_parse_string(jp, hex, sizeof(hex));
        if (ok && hex_to_bytes(hex, strlen(hex), rec->session_psk, SCRATCHSYNC_KEY_LEN)
            && !is_all_zero_32(rec->session_psk)) {
            *req_mask |= 4U;
        }
        secure_zero(hex, sizeof(hex));
        return ok;
    }
    if (strcmp(key, "endpoints") == 0) {
        return parse_endpoints_array(jp, rec);
    }
    if (strcmp(key, "ble_hint") == 0) {
        jp_skip_ws(jp);
        if (jp->pos + 4U <= jp->len && memcmp(jp->src + jp->pos, "null", 4U) == 0) {
            jp->pos += 4U;
            rec->ble_hint[0] = '\0';
            return true;
        }
        return jp_parse_string(jp, rec->ble_hint, sizeof(rec->ble_hint));
    }
    if (strcmp(key, "last_seen_unix") == 0) {
        return jp_parse_u64(jp, &rec->last_seen_unix);
    }
    if (strcmp(key, "created_unix") == 0) {
        return jp_parse_u64(jp, &rec->created_unix);
    }
    return jp_skip_value(jp);
}

static bool parse_single_peer_object(jparse_t *jp, scratch_peer_record_t *rec) {
    assert(jp != NULL);
    assert(rec != NULL);

    memset(rec, 0, sizeof(*rec));
    if (!jp_expect_char(jp, '{')) {
        return false;
    }
    jp_skip_ws(jp);
    if (jp->pos < jp->len && jp->src[jp->pos] == '}') {
        jp->pos++;
        return false;
    }
    unsigned int req_mask = 0U;
    for (size_t field = 0U; field < 32U; ++field) {
        char key[64];
        if (!jp_parse_string(jp, key, sizeof(key))
            || !jp_expect_char(jp, ':')
            || !parse_peer_field(jp, key, rec, &req_mask)) {
            return false;
        }
        jp_skip_ws(jp);
        if (jp->pos < jp->len && jp->src[jp->pos] == ',') {
            jp->pos++;
            continue;
        }
        return jp_expect_char(jp, '}') && (req_mask == 7U);
    }
    return false;
}

static scratch_peer_status_t load_peers_json(
    const scratch_xdg_paths_t *paths,
    scratch_peer_store_t *store
) {
    assert(paths != NULL);
    assert(store != NULL);

    store->peer_count = 0U;
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    const scratch_peer_status_t rst = read_file_strict(
        paths->peers_json,
        PEER_STORE_MAX_PEERS_JSON,
        true,
        &raw,
        &raw_len
    );
    if (rst == SCRATCH_PEER_ERR_NOT_FOUND) {
        return SCRATCH_PEER_OK;
    }
    if (rst != SCRATCH_PEER_OK) {
        return rst;
    }

    jparse_t jp = { (const char *)raw, raw_len, 0U };
    bool ok = jp_expect_char(&jp, '[');
    if (ok) {
        jp_skip_ws(&jp);
        if (jp.pos < jp.len && jp.src[jp.pos] == ']') {
            jp.pos++;
        } else {
            for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
                scratch_peer_record_t rec;
                if (!parse_single_peer_object(&jp, &rec)) {
                    secure_zero(&rec, sizeof(rec));
                    ok = false;
                    break;
                }
                store->peers[store->peer_count++] = rec;
                secure_zero(&rec, sizeof(rec));
                jp_skip_ws(&jp);
                if (jp.pos < jp.len && jp.src[jp.pos] == ',') {
                    jp.pos++;
                    continue;
                }
                ok = jp_expect_char(&jp, ']');
                break;
            }
        }
    }
    secure_zero(raw, raw_len + 1U);
    free(raw);
    if (!ok) {
        scratch_peer_store_zeroize(store);
        store->peer_count = 0U;
        return SCRATCH_PEER_ERR_FORMAT;
    }
    return SCRATCH_PEER_OK;
}

static void append_peer_json_entry(json_buf_t *jb, const scratch_peer_record_t *p) {
    assert(jb != NULL);
    assert(p != NULL);

    char pub_hex[65];
    char psk_hex[65];
    bytes_to_hex(p->pub_key, SCRATCHSYNC_KEY_LEN, pub_hex, sizeof(pub_hex));
    bytes_to_hex(p->session_psk, SCRATCHSYNC_KEY_LEN, psk_hex, sizeof(psk_hex));

    jbuf_append_cstr(jb, "  {\"peer_id\":");
    jbuf_append_escaped_str(jb, p->peer_id);
    jbuf_append_cstr(jb, ",\"name\":");
    jbuf_append_escaped_str(jb, p->name);
    jbuf_append_cstr(jb, ",\"pub_key_hex\":");
    jbuf_append_escaped_str(jb, pub_hex);
    jbuf_append_cstr(jb, ",\"session_psk_hex\":");
    jbuf_append_escaped_str(jb, psk_hex);
    secure_zero(psk_hex, sizeof(psk_hex));

    jbuf_append_cstr(jb, ",\"endpoints\":[");
    for (size_t e = 0U; e < p->endpoint_count && e < SCRATCH_PEER_MAX_ENDPOINTS; ++e) {
        if (e > 0U) {
            jbuf_append_cstr(jb, ",");
        }
        jbuf_append_escaped_str(jb, p->endpoints[e]);
    }
    jbuf_append_cstr(jb, "],\"ble_hint\":");
    jbuf_append_escaped_str(jb, p->ble_hint);
    jbuf_append_cstr(jb, ",\"last_seen_unix\":");
    jbuf_append_u64(jb, p->last_seen_unix);
    jbuf_append_cstr(jb, ",\"created_unix\":");
    jbuf_append_u64(jb, p->created_unix);
    jbuf_append_cstr(jb, "}");
}

static scratch_peer_status_t save_peers_json(const scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->peer_count <= SCRATCHSYNC_MAX_PEERS);

    json_buf_t jb;
    jbuf_init(&jb, 1024U, PEER_STORE_MAX_PEERS_JSON);
    jbuf_append_cstr(&jb, "[\n");
    for (size_t i = 0U; i < store->peer_count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (i > 0U) {
            jbuf_append_cstr(&jb, ",\n");
        }
        append_peer_json_entry(&jb, &store->peers[i]);
    }
    jbuf_append_cstr(&jb, "\n]\n");

    scratch_peer_status_t st = SCRATCH_PEER_ERR_IO;
    if (!jb.failed && jb.data != NULL) {
        st = atomic_write_0600(
            store->paths.data_home,
            store->paths.peers_json,
            (const uint8_t *)jb.data,
            jb.len
        );
    }
    jbuf_destroy(&jb);
    return st;
}

/* ==================== Version Vector Helpers ==================== */

static int compare_vv_entries(const void *a, const void *b) {
    assert(a != NULL);
    assert(b != NULL);
    const vv_entry_t *va = (const vv_entry_t *)a;
    const vv_entry_t *vb = (const vv_entry_t *)b;
    return strcmp(va->peer_id, vb->peer_id);
}

static void vv_upsert_entry(
    vv_entry_t *entries,
    size_t *count,
    const char *key,
    uint64_t val
) {
    assert(entries != NULL);
    assert(count != NULL);
    assert(key != NULL);

    if (val == 0U) {
        return;
    }
    for (size_t k = 0U; k < *count && k < PEER_STORE_MAX_VV_ENTRIES; ++k) {
        if (strcmp(entries[k].peer_id, key) == 0) {
            if (val > entries[k].counter) {
                entries[k].counter = val;
            }
            return;
        }
    }
    if (*count < PEER_STORE_MAX_VV_ENTRIES) {
        (void)snprintf(entries[*count].peer_id, sizeof(entries[*count].peer_id), "%.32s", key);
        entries[*count].counter = val;
        (*count)++;
    }
}

static bool parse_vv_json(
    const char *json,
    size_t len,
    vv_entry_t *out_entries,
    size_t *out_count
) {
    assert(json != NULL);
    assert(out_entries != NULL);
    assert(out_count != NULL);

    *out_count = 0U;
    jparse_t jp = { json, len, 0U };
    if (!jp_expect_char(&jp, '{')) {
        return false;
    }
    jp_skip_ws(&jp);
    if (jp.pos < jp.len && jp.src[jp.pos] == '}') {
        jp.pos++;
        jp_skip_ws(&jp);
        return jp.pos == jp.len;
    }
    for (size_t i = 0U; i < PEER_STORE_MAX_VV_ENTRIES; ++i) {
        char key[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
        uint64_t val = 0U;
        if (!jp_parse_string(&jp, key, sizeof(key))
            || key[0] == '\0'
            || !jp_expect_char(&jp, ':')
            || !jp_parse_u64(&jp, &val)) {
            return false;
        }
        vv_upsert_entry(out_entries, out_count, key, val);
        jp_skip_ws(&jp);
        if (jp.pos < jp.len && jp.src[jp.pos] == ',') {
            jp.pos++;
            continue;
        }
        if (!jp_expect_char(&jp, '}')) {
            return false;
        }
        jp_skip_ws(&jp);
        return jp.pos == jp.len;
    }
    return false;
}

static bool serialize_vv_json(
    vv_entry_t *entries,
    size_t count,
    char *out,
    size_t out_cap
) {
    assert(out != NULL);
    assert(out_cap >= 3U);

    if (count > 1U) {
        qsort(entries, count, sizeof(entries[0]), compare_vv_entries);
    }
    json_buf_t jb;
    const size_t init_cap = (out_cap < 256U) ? out_cap : 256U;
    jbuf_init(&jb, init_cap, out_cap);
    jbuf_append_cstr(&jb, "{");
    size_t emitted = 0U;
    for (size_t i = 0U; i < count && i < PEER_STORE_MAX_VV_ENTRIES; ++i) {
        if (entries[i].counter == 0U) {
            continue;
        }
        if (emitted > 0U) {
            jbuf_append_cstr(&jb, ",");
        }
        jbuf_append_escaped_str(&jb, entries[i].peer_id);
        jbuf_append_cstr(&jb, ":");
        jbuf_append_u64(&jb, entries[i].counter);
        emitted++;
    }
    jbuf_append_cstr(&jb, "}");

    const bool ok = (!jb.failed && jb.data != NULL && jb.len < out_cap);
    if (ok) {
        memcpy(out, jb.data, jb.len + 1U);
    }
    jbuf_destroy(&jb);
    return ok;
}

static scratch_peer_status_t load_vv_file(scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->vv_file[0] == '/');

    (void)snprintf(store->local_vv_json, sizeof(store->local_vv_json), "{}");
    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    const scratch_peer_status_t rst = read_file_strict(
        store->vv_file,
        SCRATCH_VV_JSON_MAX - 1U,
        true,
        &raw,
        &raw_len
    );
    if (rst == SCRATCH_PEER_ERR_NOT_FOUND) {
        return SCRATCH_PEER_OK;
    }
    if (rst != SCRATCH_PEER_OK) {
        return rst;
    }
    vv_entry_t entries[PEER_STORE_MAX_VV_ENTRIES];
    size_t count = 0U;
    const bool ok = parse_vv_json((const char *)raw, raw_len, entries, &count)
        && serialize_vv_json(entries, count, store->local_vv_json, sizeof(store->local_vv_json));
    free(raw);
    return ok ? SCRATCH_PEER_OK : SCRATCH_PEER_ERR_FORMAT;
}

static bool is_valid_canonical_hlc(const char *s) {
    _Static_assert(SCRATCHSYNC_HLC_MAX_LEN == 54U, "HLC len must be 54");
    if (s == NULL) {
        return false;
    }
    if (s[0] == '\0') {
        return true;
    }
    const size_t len = strnlen(s, SCRATCHSYNC_HLC_BUF_LEN);
    assert(len <= SCRATCHSYNC_HLC_BUF_LEN);
    if (len != SCRATCHSYNC_HLC_MAX_LEN || s[16] != '-' || s[21] != '-') {
        return false;
    }
    for (size_t i = 0U; i < SCRATCHSYNC_HLC_MAX_LEN; ++i) {
        if (i == 16U || i == 21U) {
            continue;
        }
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

static uint64_t now_unix_ms_peer(void) {
    _Static_assert(SCRATCHSYNC_HLC_MAX_LEN == 54U, "HLC len must be 54");
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0) {
        return 1U;
    }
    assert(ts.tv_nsec >= 0);
    return ((uint64_t)ts.tv_sec * 1000U) + ((uint64_t)ts.tv_nsec / 1000000U);
}

static bool parse_sync_state_json(
    const char *json,
    size_t len,
    char out_hlc[SCRATCHSYNC_HLC_BUF_LEN],
    char out_disk_sha[65],
    uint64_t *out_vv_counter
) {
    assert(json != NULL);
    assert(out_hlc != NULL && out_disk_sha != NULL && out_vv_counter != NULL);

    out_hlc[0] = '\0';
    out_disk_sha[0] = '\0';
    *out_vv_counter = 0U;
    jparse_t jp = { json, len, 0U };
    if (!jp_expect_char(&jp, '{')) {
        return false;
    }
    jp_skip_ws(&jp);
    if (jp.pos < jp.len && jp.src[jp.pos] == '}') {
        return true;
    }
    for (size_t i = 0U; i < 16U; ++i) {
        char key[32];
        if (!jp_parse_string(&jp, key, sizeof(key)) || !jp_expect_char(&jp, ':')) {
            return false;
        }
        bool ok = true;
        if (strcmp(key, "local_hlc") == 0) {
            char hbuf[128];
            ok = jp_parse_string(&jp, hbuf, sizeof(hbuf));
            if (ok && hbuf[0] != '\0' && is_valid_canonical_hlc(hbuf)) {
                memcpy(out_hlc, hbuf, SCRATCHSYNC_HLC_BUF_LEN);
            } else if (ok) {
                out_hlc[0] = '\0';
            }
        } else if (strcmp(key, "last_known_disk_sha") == 0) {
            char sbuf[65];
            ok = jp_parse_string(&jp, sbuf, sizeof(sbuf));
            if (ok && is_valid_sha256_hex(sbuf)) {
                memcpy(out_disk_sha, sbuf, 65U);
            }
        } else if (strcmp(key, "last_known_vv_counter") == 0) {
            ok = jp_parse_u64(&jp, out_vv_counter);
        } else {
            ok = jp_skip_value(&jp);
        }
        if (!ok) {
            return false;
        }
        jp_skip_ws(&jp);
        if (jp.pos < jp.len && jp.src[jp.pos] == ',') {
            jp.pos++;
            continue;
        }
        return jp_expect_char(&jp, '}');
    }
    return false;
}

static scratch_peer_status_t load_state_file(scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->state_file[0] == '/');

    store->local_hlc[0] = '\0';
    store->last_known_disk_sha[0] = '\0';
    store->last_known_vv_counter = 0U;

    uint8_t *raw = NULL;
    size_t raw_len = 0U;
    const scratch_peer_status_t rst = read_file_strict(
        store->state_file, 1024U, true, &raw, &raw_len
    );
    if (rst == SCRATCH_PEER_ERR_NOT_FOUND) {
        return SCRATCH_PEER_OK;
    }
    if (rst != SCRATCH_PEER_OK) {
        return rst;
    }
    const bool ok = parse_sync_state_json(
        (const char *)raw, raw_len,
        store->local_hlc, store->last_known_disk_sha, &store->last_known_vv_counter
    );
    free(raw);
    return ok ? SCRATCH_PEER_OK : SCRATCH_PEER_ERR_FORMAT;
}

/* ==================== Base Store Pruning ==================== */

static int compare_base_oldest_first(const void *a, const void *b) {
    assert(a != NULL);
    assert(b != NULL);
    const base_blob_entry_t *ba = (const base_blob_entry_t *)a;
    const base_blob_entry_t *bb = (const base_blob_entry_t *)b;
    if (ba->mtime_sec != bb->mtime_sec) {
        return (ba->mtime_sec < bb->mtime_sec) ? -1 : 1;
    }
    if (ba->mtime_nsec != bb->mtime_nsec) {
        return (ba->mtime_nsec < bb->mtime_nsec) ? -1 : 1;
    }
    return strcmp(ba->filename, bb->filename);
}

static size_t collect_pinned_refs(
    const char *base_dir,
    char pinned[SCRATCHSYNC_MAX_PEERS][65]
) {
    assert(base_dir != NULL);
    assert(pinned != NULL);

    DIR *dir = opendir(base_dir);
    if (dir == NULL) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < PEER_STORE_MAX_BASE_SCAN && count < SCRATCHSYNC_MAX_PEERS; ++i) {
        const struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            break;
        }
        if (strncmp(ent->d_name, "peer_", 5U) != 0) {
            continue;
        }
        char ref_path[SCRATCH_PATH_MAX];
        const int n = snprintf(ref_path, sizeof(ref_path), "%s/%s", base_dir, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(ref_path)) {
            continue;
        }
        uint8_t *buf = NULL;
        size_t len = 0U;
        if (read_file_strict(ref_path, 80U, false, &buf, &len) == SCRATCH_PEER_OK) {
            if (len >= 64U) {
                char hash[65];
                memcpy(hash, buf, 64U);
                hash[64] = '\0';
                if (is_valid_sha256_hex(hash)) {
                    memcpy(pinned[count++], hash, 65U);
                }
            }
            free(buf);
        }
    }
    (void)closedir(dir);
    return count;
}

static size_t scan_base_blobs(
    const char *base_dir,
    const char *keep_sha,
    char pinned[SCRATCHSYNC_MAX_PEERS][65],
    size_t pin_count,
    base_blob_entry_t *entries
) {
    assert(base_dir != NULL);
    assert(keep_sha != NULL);
    assert(entries != NULL);

    DIR *dir = opendir(base_dir);
    if (dir == NULL) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < PEER_STORE_MAX_BASE_SCAN; ++i) {
        const struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            break;
        }
        if (strlen(ent->d_name) != 68U || strcmp(ent->d_name + 64, ".txt") != 0) {
            continue;
        }
        char sha[65];
        memcpy(sha, ent->d_name, 64U);
        sha[64] = '\0';
        if (!is_valid_sha256_hex(sha)) {
            continue;
        }
        char full[SCRATCH_PATH_MAX];
        const int w = snprintf(full, sizeof(full), "%s/%s", base_dir, ent->d_name);
        struct stat st;
        if (w < 0 || (size_t)w >= sizeof(full) || lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        memcpy(entries[count].filename, ent->d_name, 69U);
        memcpy(entries[count].sha256, sha, 65U);
        entries[count].mtime_sec = (int64_t)st.st_mtim.tv_sec;
        entries[count].mtime_nsec = st.st_mtim.tv_nsec;
        entries[count].pinned = (strcmp(sha, keep_sha) == 0);
        for (size_t p = 0U; p < pin_count && !entries[count].pinned; ++p) {
            if (strcmp(sha, pinned[p]) == 0) {
                entries[count].pinned = true;
            }
        }
        count++;
    }
    (void)closedir(dir);
    return count;
}

static void unlink_base_entry(const char *base_dir, const char *filename) {
    assert(base_dir != NULL);
    assert(filename != NULL);

    char full[SCRATCH_PATH_MAX];
    const int w = snprintf(full, sizeof(full), "%s/%s", base_dir, filename);
    if (w > 0 && (size_t)w < sizeof(full)) {
        (void)unlink(full);
    }
}

static void prune_base_store(const char *base_dir, const char *keep_sha) {
    assert(base_dir != NULL);
    assert(keep_sha != NULL);

    char pinned[SCRATCHSYNC_MAX_PEERS][65];
    const size_t pin_count = collect_pinned_refs(base_dir, pinned);
    base_blob_entry_t *entries = (base_blob_entry_t *)calloc(
        PEER_STORE_MAX_BASE_SCAN,
        sizeof(base_blob_entry_t)
    );
    if (entries == NULL) {
        return;
    }

    const size_t count = scan_base_blobs(base_dir, keep_sha, pinned, pin_count, entries);
    if (count > SCRATCH_BASE_STORE_MAX) {
        qsort(entries, count, sizeof(entries[0]), compare_base_oldest_first);
        size_t remaining = count;
        for (size_t i = 0U; i < count && remaining > SCRATCH_BASE_STORE_MAX; ++i) {
            if (!entries[i].pinned) {
                unlink_base_entry(base_dir, entries[i].filename);
                entries[i].filename[0] = '\0';
                remaining--;
            }
        }
        for (size_t i = 0U; i < count && remaining > SCRATCH_BASE_STORE_MAX; ++i) {
            if (entries[i].filename[0] != '\0' && strcmp(entries[i].sha256, keep_sha) != 0) {
                unlink_base_entry(base_dir, entries[i].filename);
                remaining--;
            }
        }
    }
    free(entries);
}

/* ==================== Endpoint Detection Helpers ==================== */

static uint8_t classify_ipv4(const struct in_addr *addr) {
    assert(addr != NULL);
    _Static_assert(sizeof(addr->s_addr) == 4U, "IPv4 addr must be 4 bytes");

    const uint32_t ip = ntohl(addr->s_addr);
    const uint8_t a = (uint8_t)((ip >> 24U) & 0xFFU);
    const uint8_t b = (uint8_t)((ip >> 16U) & 0xFFU);

    if (a == 10U || (a == 172U && b >= 16U && b <= 31U) || (a == 192U && b == 168U)) {
        return 1U;
    }
    if (a == 100U && (b & 0xC0U) == 64U) {
        return 2U;
    }
    return 0U;
}

static uint8_t classify_ipv6(const struct in6_addr *addr) {
    assert(addr != NULL);
    _Static_assert(sizeof(addr->s6_addr) == 16U, "IPv6 addr must be 16 bytes");

    const uint8_t b0 = addr->s6_addr[0];
    const uint8_t b1 = addr->s6_addr[1];

    if ((b0 == 0xFEU && (b1 & 0xC0U) == 0x80U) || b0 == 0xFFU) {
        return 0U;
    }
    if ((b0 & 0xFEU) == 0xFCU) {
        return 3U;
    }
    if ((b0 & 0xE0U) == 0x20U) {
        return 4U;
    }
    return 0U;
}

static int compare_candidates(const void *a, const void *b) {
    assert(a != NULL);
    assert(b != NULL);
    const endpoint_candidate_t *ca = (const endpoint_candidate_t *)a;
    const endpoint_candidate_t *cb = (const endpoint_candidate_t *)b;
    if (ca->priority != cb->priority) {
        return (ca->priority < cb->priority) ? -1 : 1;
    }
    return strcmp(ca->endpoint, cb->endpoint);
}

static bool is_ignored_interface(const char *name) {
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
        const size_t plen = strlen(PREFIXES[i]);
        if (strncmp(name, PREFIXES[i], plen) == 0) {
            return true;
        }
    }
    return false;
}

static bool extract_ifaddr_candidate(
    const struct ifaddrs *cur,
    uint16_t port,
    endpoint_candidate_t *out
) {
    assert(cur != NULL);
    assert(out != NULL);

    if (cur->ifa_addr == NULL
        || (cur->ifa_flags & IFF_UP) == 0U
        || (cur->ifa_flags & IFF_LOOPBACK) != 0U
        || is_ignored_interface(cur->ifa_name)) {
        return false;
    }
    const int fam = cur->ifa_addr->sa_family;
    char ip_buf[INET6_ADDRSTRLEN];
    uint8_t prio = 0U;

    if (fam == AF_INET) {
        struct sockaddr_in sin;
        memcpy(&sin, cur->ifa_addr, sizeof(sin));
        prio = classify_ipv4(&sin.sin_addr);
        if (prio == 1U && (cur->ifa_flags & IFF_POINTOPOINT) != 0U) {
            prio = 5U;
        }
        if (prio == 0U || inet_ntop(AF_INET, &sin.sin_addr, ip_buf, sizeof(ip_buf)) == NULL) {
            return false;
        }
    } else if (fam == AF_INET6) {
        struct sockaddr_in6 sin6;
        memcpy(&sin6, cur->ifa_addr, sizeof(sin6));
        prio = classify_ipv6(&sin6.sin6_addr);
        if (prio == 0U || inet_ntop(AF_INET6, &sin6.sin6_addr, ip_buf, sizeof(ip_buf)) == NULL) {
            return false;
        }
    } else {
        return false;
    }

    const int w = (fam == AF_INET6)
        ? snprintf(out->endpoint, sizeof(out->endpoint), "[%s]:%u", ip_buf, (unsigned int)port)
        : snprintf(out->endpoint, sizeof(out->endpoint), "%s:%u", ip_buf, (unsigned int)port);
    if (w <= 0 || (size_t)w >= sizeof(out->endpoint)) {
        return false;
    }
    (void)snprintf(out->ip, sizeof(out->ip), "%s", ip_buf);
    out->priority = prio;
    return true;
}

/* ==================== Public API Implementation ==================== */

scratch_peer_status_t scratch_peer_store_load(
    const scratch_xdg_paths_t *paths,
    scratch_peer_store_t *store
) {
    assert(paths != NULL);
    assert(store != NULL);

    if (paths == NULL || store == NULL || paths->data_home[0] != '/') {
        return SCRATCH_PEER_ERR_INVALID;
    }
    memset(store, 0, sizeof(*store));
    store->paths = *paths;

    const int b_len = snprintf(
        store->base_store_dir,
        sizeof(store->base_store_dir),
        "%s/base_store",
        paths->data_home
    );
    const int v_len = snprintf(
        store->vv_file,
        sizeof(store->vv_file),
        "%s/sync_vv.json",
        paths->data_home
    );
    const int s_len = snprintf(
        store->state_file,
        sizeof(store->state_file),
        "%s/sync_state.json",
        paths->data_home
    );
    if (b_len < 0 || (size_t)b_len >= sizeof(store->base_store_dir)
        || v_len < 0 || (size_t)v_len >= sizeof(store->vv_file)
        || s_len < 0 || (size_t)s_len >= sizeof(store->state_file)) {
        return SCRATCH_PEER_ERR_INVALID;
    }

    scratch_peer_status_t st = ensure_dir_0700(paths->data_home);
    if (st == SCRATCH_PEER_OK) {
        st = ensure_dir_0700(store->base_store_dir);
    }
    if (st == SCRATCH_PEER_OK) {
        st = load_or_create_identity(paths, &store->identity);
    }
    if (st == SCRATCH_PEER_OK) {
        st = load_peers_json(paths, store);
    }
    if (st == SCRATCH_PEER_OK) {
        st = load_vv_file(store);
    }
    if (st == SCRATCH_PEER_OK) {
        st = load_state_file(store);
    }
    if (st != SCRATCH_PEER_OK) {
        scratch_peer_store_zeroize(store);
    }
    return st;
}

scratch_peer_status_t scratch_peer_store_save(const scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->peer_count <= SCRATCHSYNC_MAX_PEERS);

    if (store == NULL || store->paths.data_home[0] != '/') {
        return SCRATCH_PEER_ERR_INVALID;
    }
    scratch_peer_status_t st = ensure_dir_0700(store->paths.data_home);
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    st = save_peers_json(store);
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    const char *vv = (store->local_vv_json[0] != '\0') ? store->local_vv_json : "{}";
    st = atomic_write_0600(
        store->paths.data_home,
        store->vv_file,
        (const uint8_t *)vv,
        strnlen(vv, SCRATCH_VV_JSON_MAX)
    );
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    return scratch_peer_store_save_state(store);
}

scratch_peer_status_t scratch_peer_store_upsert_peer(
    scratch_peer_store_t *store,
    const scratch_peer_record_t *record
) {
    assert(store != NULL);
    assert(record != NULL);

    if (store == NULL || record == NULL
        || !is_valid_peer_id(record->peer_id)
        || is_all_zero_32(record->pub_key)
        || is_all_zero_32(record->session_psk)
        || record->endpoint_count > SCRATCH_PEER_MAX_ENDPOINTS) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    for (size_t i = 0U; i < store->peer_count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (strcmp(store->peers[i].peer_id, record->peer_id) == 0) {
            secure_zero(store->peers[i].session_psk, sizeof(store->peers[i].session_psk));
            store->peers[i] = *record;
            return scratch_peer_store_save(store);
        }
    }
    if (store->peer_count >= SCRATCHSYNC_MAX_PEERS) {
        return SCRATCH_PEER_ERR_FULL;
    }
    store->peers[store->peer_count++] = *record;
    return scratch_peer_store_save(store);
}

scratch_peer_status_t scratch_peer_store_remove_peer(
    scratch_peer_store_t *store,
    const char *peer_id
) {
    assert(store != NULL);
    assert(peer_id != NULL);

    if (store == NULL || !is_valid_peer_id(peer_id)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    size_t idx = SCRATCHSYNC_MAX_PEERS;
    for (size_t i = 0U; i < store->peer_count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (strcmp(store->peers[i].peer_id, peer_id) == 0) {
            idx = i;
            break;
        }
    }
    if (idx >= store->peer_count) {
        return SCRATCH_PEER_ERR_NOT_FOUND;
    }
    secure_zero(&store->peers[idx], sizeof(store->peers[idx]));
    for (size_t i = idx; i + 1U < store->peer_count && i + 1U < SCRATCHSYNC_MAX_PEERS; ++i) {
        store->peers[i] = store->peers[i + 1U];
    }
    store->peer_count--;
    secure_zero(&store->peers[store->peer_count], sizeof(store->peers[store->peer_count]));

    char ref_path[SCRATCH_PATH_MAX];
    const int n = snprintf(ref_path, sizeof(ref_path), "%s/peer_%s.ref", store->base_store_dir, peer_id);
    if (n > 0 && (size_t)n < sizeof(ref_path)) {
        (void)unlink(ref_path);
    }
    return scratch_peer_store_save(store);
}

scratch_peer_record_t *scratch_peer_store_find_by_id(
    scratch_peer_store_t *store,
    const char *peer_id
) {
    assert(store != NULL);
    assert(peer_id != NULL);

    if (store == NULL || peer_id == NULL) {
        return NULL;
    }
    for (size_t i = 0U; i < store->peer_count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (strcmp(store->peers[i].peer_id, peer_id) == 0) {
            return &store->peers[i];
        }
    }
    return NULL;
}

scratch_peer_record_t *scratch_peer_store_find_by_pub(
    scratch_peer_store_t *store,
    const uint8_t pub_key[SCRATCHSYNC_KEY_LEN]
) {
    assert(store != NULL);
    assert(pub_key != NULL);

    if (store == NULL || pub_key == NULL || is_all_zero_32(pub_key)) {
        return NULL;
    }
    scratch_peer_record_t *match = NULL;
    for (size_t i = 0U; i < store->peer_count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        if (ct_eq_32(store->peers[i].pub_key, pub_key)) {
            match = &store->peers[i];
        }
    }
    return match;
}

scratch_peer_status_t scratch_peer_store_add_endpoint(
    scratch_peer_store_t *store,
    const char *peer_id,
    const char *endpoint
) {
    assert(store != NULL);
    assert(peer_id != NULL);
    assert(endpoint != NULL);

    if (store == NULL || !is_valid_peer_id(peer_id) || !is_valid_endpoint(endpoint)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    scratch_peer_record_t *peer = scratch_peer_store_find_by_id(store, peer_id);
    if (peer == NULL) {
        return SCRATCH_PEER_ERR_NOT_FOUND;
    }
    for (size_t i = 0U; i < peer->endpoint_count && i < SCRATCH_PEER_MAX_ENDPOINTS; ++i) {
        if (strcmp(peer->endpoints[i], endpoint) == 0) {
            return SCRATCH_PEER_OK;
        }
    }
    if (peer->endpoint_count < SCRATCH_PEER_MAX_ENDPOINTS) {
        (void)snprintf(peer->endpoints[peer->endpoint_count++], SCRATCH_PEER_ENDPOINT_MAX, "%s", endpoint);
    } else {
        for (size_t i = 0U; i + 1U < SCRATCH_PEER_MAX_ENDPOINTS; ++i) {
            memmove(peer->endpoints[i], peer->endpoints[i + 1U], SCRATCH_PEER_ENDPOINT_MAX);
        }
        (void)snprintf(
            peer->endpoints[SCRATCH_PEER_MAX_ENDPOINTS - 1U],
            SCRATCH_PEER_ENDPOINT_MAX,
            "%s",
            endpoint
        );
    }
    return scratch_peer_store_save(store);
}

scratch_peer_status_t scratch_peer_store_bump_local_vv_mem(scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->identity.loaded);

    if (store == NULL || !store->identity.loaded || !is_valid_peer_id(store->identity.peer_id)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    vv_entry_t entries[PEER_STORE_MAX_VV_ENTRIES];
    size_t count = 0U;
    const size_t cur_len = strnlen(store->local_vv_json, sizeof(store->local_vv_json));
    if (cur_len > 0U && !parse_vv_json(store->local_vv_json, cur_len, entries, &count)) {
        count = 0U;
    }
    bool found = false;
    for (size_t i = 0U; i < count && i < PEER_STORE_MAX_VV_ENTRIES; ++i) {
        if (strcmp(entries[i].peer_id, store->identity.peer_id) == 0) {
            if (entries[i].counter < UINT64_MAX) {
                entries[i].counter++;
            }
            found = true;
            break;
        }
    }
    if (!found) {
        if (count >= PEER_STORE_MAX_VV_ENTRIES) {
            return SCRATCH_PEER_ERR_FULL;
        }
        (void)snprintf(entries[count].peer_id, sizeof(entries[count].peer_id), "%s", store->identity.peer_id);
        entries[count++].counter = 1U;
    }
    if (!serialize_vv_json(entries, count, store->local_vv_json, sizeof(store->local_vv_json))) {
        return SCRATCH_PEER_ERR_FORMAT;
    }
    return scratch_peer_store_tick_hlc_mem(store);
}

scratch_peer_status_t scratch_peer_store_tick_hlc_mem(scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->identity.loaded);

    if (store == NULL || !store->identity.loaded || !is_valid_peer_id(store->identity.peer_id)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    char next_hlc[SCRATCHSYNC_HLC_BUF_LEN];
    const char *prev_hlc = (store->local_hlc[0] != '\0' && is_valid_canonical_hlc(store->local_hlc))
        ? store->local_hlc : NULL;
    const int32_t rc = scratchsync_hlc_tick(
        prev_hlc,
        now_unix_ms_peer(),
        store->identity.peer_id,
        next_hlc,
        sizeof(next_hlc)
    );
    if (rc != SCRATCHSYNC_OK) {
        return SCRATCH_PEER_ERR_CRYPTO;
    }
    memcpy(store->local_hlc, next_hlc, sizeof(store->local_hlc));
    return SCRATCH_PEER_OK;
}

scratch_peer_status_t scratch_peer_store_absorb_hlc_mem(
    scratch_peer_store_t *store,
    const char *remote_hlc
) {
    assert(store != NULL);
    if (store == NULL) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    assert(store->paths.data_home[0] == '/' || store->identity.loaded);

    if (remote_hlc == NULL || remote_hlc[0] == '\0' || !is_valid_canonical_hlc(remote_hlc)) {
        return SCRATCH_PEER_OK;
    }
    if (store->local_hlc[0] == '\0' || strcmp(remote_hlc, store->local_hlc) > 0) {
        memcpy(store->local_hlc, remote_hlc, SCRATCHSYNC_HLC_BUF_LEN);
    }
    return SCRATCH_PEER_OK;
}

scratch_peer_status_t scratch_peer_store_save_state(const scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->paths.data_home[0] == '/');

    if (store == NULL || store->paths.data_home[0] != '/' || store->state_file[0] != '/') {
        return SCRATCH_PEER_ERR_INVALID;
    }
    char payload[512];
    const int n = snprintf(
        payload,
        sizeof(payload),
        "{\"last_known_disk_sha\":\"%s\",\"last_known_vv_counter\":%llu,\"local_hlc\":\"%s\"}\n",
        store->last_known_disk_sha,
        (unsigned long long)store->last_known_vv_counter,
        store->local_hlc
    );
    if (n <= 0 || (size_t)n >= sizeof(payload)) {
        return SCRATCH_PEER_ERR_FORMAT;
    }
    return atomic_write_0600(
        store->paths.data_home,
        store->state_file,
        (const uint8_t *)payload,
        (size_t)n
    );
}

uint64_t scratch_peer_store_local_vv_counter(const scratch_peer_store_t *store) {
    assert(store != NULL);
    if (store == NULL || !store->identity.loaded) {
        return 0U;
    }
    assert(store->identity.peer_id[0] != '\0');

    vv_entry_t entries[PEER_STORE_MAX_VV_ENTRIES];
    size_t count = 0U;
    const size_t cur_len = strnlen(store->local_vv_json, sizeof(store->local_vv_json));
    if (cur_len == 0U || !parse_vv_json(store->local_vv_json, cur_len, entries, &count)) {
        return 0U;
    }
    for (size_t i = 0U; i < count && i < PEER_STORE_MAX_VV_ENTRIES; ++i) {
        if (strcmp(entries[i].peer_id, store->identity.peer_id) == 0) {
            return entries[i].counter;
        }
    }
    return 0U;
}

scratch_peer_status_t scratch_peer_store_load_peer_base_sha(
    const scratch_peer_store_t *store,
    const char *peer_id,
    char out_sha[65]
) {
    assert(store != NULL);
    assert(out_sha != NULL);

    if (store == NULL || out_sha == NULL) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    out_sha[0] = '\0';
    if (!is_valid_peer_id(peer_id)) {
        return SCRATCH_PEER_OK;
    }
    char ref_path[SCRATCH_PATH_MAX];
    const int r_len = snprintf(ref_path, sizeof(ref_path), "%s/peer_%s.ref", store->base_store_dir, peer_id);
    if (r_len < 0 || (size_t)r_len >= sizeof(ref_path)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    uint8_t *ref_buf = NULL;
    size_t ref_len = 0U;
    const scratch_peer_status_t st = read_file_strict(ref_path, 80U, false, &ref_buf, &ref_len);
    if (st == SCRATCH_PEER_ERR_NOT_FOUND) {
        return SCRATCH_PEER_OK;
    }
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    char sha_hex[65] = { 0 };
    if (ref_len >= 64U) {
        memcpy(sha_hex, ref_buf, 64U);
        sha_hex[64] = '\0';
    }
    free(ref_buf);
    if (!is_valid_sha256_hex(sha_hex)) {
        return SCRATCH_PEER_OK;
    }
    char blob_path[SCRATCH_PATH_MAX];
    const int b_len = snprintf(blob_path, sizeof(blob_path), "%s/%s.txt", store->base_store_dir, sha_hex);
    struct stat bst;
    if (b_len > 0 && (size_t)b_len < sizeof(blob_path)
        && lstat(blob_path, &bst) == 0 && S_ISREG(bst.st_mode)) {
        memcpy(out_sha, sha_hex, 65U);
    }
    return SCRATCH_PEER_OK;
}

scratch_peer_status_t scratch_peer_store_save_vv(const scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->vv_file[0] == '/');

    if (store == NULL || store->paths.data_home[0] != '/' || store->vv_file[0] != '/') {
        return SCRATCH_PEER_ERR_INVALID;
    }
    const char *vv = (store->local_vv_json[0] != '\0') ? store->local_vv_json : "{}";
    const scratch_peer_status_t st = atomic_write_0600(
        store->paths.data_home,
        store->vv_file,
        (const uint8_t *)vv,
        strnlen(vv, SCRATCH_VV_JSON_MAX)
    );
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    if (store->state_file[0] == '/') {
        return scratch_peer_store_save_state(store);
    }
    return SCRATCH_PEER_OK;
}

scratch_peer_status_t scratch_peer_store_bump_local_vv(scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->identity.loaded);

    const scratch_peer_status_t st = scratch_peer_store_bump_local_vv_mem(store);
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    return scratch_peer_store_save_vv(store);
}

scratch_peer_status_t scratch_peer_store_reload_peers(scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->paths.data_home[0] == '/');

    if (store == NULL || store->paths.data_home[0] != '/') {
        return SCRATCH_PEER_ERR_INVALID;
    }

    scratch_peer_store_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.paths = store->paths;
    (void)snprintf(tmp.vv_file, sizeof(tmp.vv_file), "%s", store->vv_file);
    (void)snprintf(tmp.state_file, sizeof(tmp.state_file), "%s", store->state_file);

    scratch_peer_status_t st = load_peers_json(&store->paths, &tmp);
    if (st != SCRATCH_PEER_OK) {
        scratch_peer_store_zeroize(&tmp);
        return st;
    }

    const scratch_peer_status_t vv_st = load_vv_file(&tmp);
    if (vv_st == SCRATCH_PEER_OK) {
        vv_entry_t merged[PEER_STORE_MAX_VV_ENTRIES];
        size_t count = 0U;
        const size_t cur_len = strnlen(store->local_vv_json, sizeof(store->local_vv_json));
        const size_t disk_len = strnlen(tmp.local_vv_json, sizeof(tmp.local_vv_json));
        if (cur_len > 0U) {
            (void)parse_vv_json(store->local_vv_json, cur_len, merged, &count);
        }
        if (disk_len > 0U) {
            vv_entry_t disk_entries[PEER_STORE_MAX_VV_ENTRIES];
            size_t disk_count = 0U;
            if (parse_vv_json(tmp.local_vv_json, disk_len, disk_entries, &disk_count)) {
                for (size_t i = 0U; i < disk_count && i < PEER_STORE_MAX_VV_ENTRIES; ++i) {
                    vv_upsert_entry(merged, &count, disk_entries[i].peer_id, disk_entries[i].counter);
                }
            }
        }
        (void)serialize_vv_json(merged, count, store->local_vv_json, sizeof(store->local_vv_json));
    }
    if (load_state_file(&tmp) == SCRATCH_PEER_OK) {
        (void)scratch_peer_store_absorb_hlc_mem(store, tmp.local_hlc);
        if (store->last_known_disk_sha[0] == '\0' && tmp.last_known_disk_sha[0] != '\0') {
            memcpy(store->last_known_disk_sha, tmp.last_known_disk_sha, sizeof(store->last_known_disk_sha));
            store->last_known_vv_counter = tmp.last_known_vv_counter;
        }
    }

    for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
        secure_zero(&store->peers[i], sizeof(store->peers[i]));
    }
    for (size_t i = 0U; i < tmp.peer_count && i < SCRATCHSYNC_MAX_PEERS; ++i) {
        store->peers[i] = tmp.peers[i];
    }
    store->peer_count = tmp.peer_count;
    scratch_peer_store_zeroize(&tmp);
    return SCRATCH_PEER_OK;
}

scratch_peer_status_t scratch_peer_store_set_vv(
    scratch_peer_store_t *store,
    const char *vv_json,
    size_t vv_len
) {
    assert(store != NULL);
    assert(vv_json != NULL);

    if (store == NULL || vv_json == NULL || vv_len == 0U || vv_len >= SCRATCH_VV_JSON_MAX) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    vv_entry_t entries[PEER_STORE_MAX_VV_ENTRIES];
    size_t count = 0U;
    if (!parse_vv_json(vv_json, vv_len, entries, &count)
        || !serialize_vv_json(entries, count, store->local_vv_json, sizeof(store->local_vv_json))) {
        return SCRATCH_PEER_ERR_FORMAT;
    }
    return atomic_write_0600(
        store->paths.data_home,
        store->vv_file,
        (const uint8_t *)store->local_vv_json,
        strlen(store->local_vv_json)
    );
}

/** Normalize CRLF/CR to LF into a heap buffer and compute lowercase SHA-256 hex. */
static scratch_peer_status_t normalize_and_hash(
    const char *text,
    size_t len,
    uint8_t **out_norm,
    size_t *out_norm_len,
    char out_sha_hex[65]
) {
    assert(out_norm != NULL);
    assert(out_norm_len != NULL);
    assert(out_sha_hex != NULL);

    uint8_t *norm = (uint8_t *)malloc(len + 1U);
    if (norm == NULL) {
        return SCRATCH_PEER_ERR_IO;
    }
    size_t nlen = 0U;
    for (size_t i = 0U; i < len; ++i) {
        if (text[i] == '\r') {
            if (i + 1U < len && text[i + 1U] == '\n') {
                i++;
            }
            norm[nlen++] = (uint8_t)'\n';
        } else {
            norm[nlen++] = (uint8_t)text[i];
        }
    }
    uint8_t digest[SCRATCHSYNC_KEY_LEN];
    if (scratchsync_sha256(norm, nlen, digest) != SCRATCHSYNC_OK) {
        free(norm);
        return SCRATCH_PEER_ERR_CRYPTO;
    }
    bytes_to_hex(digest, SCRATCHSYNC_KEY_LEN, out_sha_hex, 65U);
    *out_norm = norm;
    *out_norm_len = nlen;
    return SCRATCH_PEER_OK;
}

scratch_peer_status_t scratch_peer_store_save_base(
    const scratch_peer_store_t *store,
    const char *peer_id,
    const char *text,
    size_t len
) {
    assert(store != NULL);
    assert(len <= SCRATCHSYNC_MAX_BUFFER_BYTES);

    if (store == NULL || len > SCRATCHSYNC_MAX_BUFFER_BYTES || (len > 0U && text == NULL)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    scratch_peer_status_t st = ensure_dir_0700(store->base_store_dir);
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    uint8_t *norm = NULL;
    size_t norm_len = 0U;
    char sha_hex[65];
    st = normalize_and_hash(text, len, &norm, &norm_len, sha_hex);
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    char blob_path[SCRATCH_PATH_MAX];
    const int b_len = snprintf(blob_path, sizeof(blob_path), "%s/%s.txt", store->base_store_dir, sha_hex);
    if (b_len < 0 || (size_t)b_len >= sizeof(blob_path)) {
        free(norm);
        return SCRATCH_PEER_ERR_INVALID;
    }
    st = atomic_write_0600(store->base_store_dir, blob_path, norm, norm_len);
    free(norm);
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    if (peer_id != NULL && is_valid_peer_id(peer_id)) {
        char ref_path[SCRATCH_PATH_MAX];
        char ref_body[66];
        const int r_len = snprintf(ref_path, sizeof(ref_path), "%s/peer_%s.ref", store->base_store_dir, peer_id);
        const int rb_len = snprintf(ref_body, sizeof(ref_body), "%s\n", sha_hex);
        if (r_len > 0 && (size_t)r_len < sizeof(ref_path) && rb_len == 65) {
            st = atomic_write_0600(store->base_store_dir, ref_path, (const uint8_t *)ref_body, (size_t)rb_len);
            if (st != SCRATCH_PEER_OK) {
                return st;
            }
        }
    }
    prune_base_store(store->base_store_dir, sha_hex);
    return SCRATCH_PEER_OK;
}

scratch_peer_status_t scratch_peer_store_load_base(
    const scratch_peer_store_t *store,
    const char *peer_id,
    char **out_text,
    size_t *out_len
) {
    assert(store != NULL);
    assert(out_text != NULL);
    assert(out_len != NULL);

    if (store == NULL || out_text == NULL || out_len == NULL || !is_valid_peer_id(peer_id)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    *out_text = NULL;
    *out_len = 0U;

    struct stat dst;
    if (lstat(store->base_store_dir, &dst) == 0
        && (!S_ISDIR(dst.st_mode) || dst.st_uid != geteuid() || ((dst.st_mode & 0077U) != 0U))) {
        return SCRATCH_PEER_ERR_PERM;
    }

    char ref_path[SCRATCH_PATH_MAX];
    const int r_len = snprintf(ref_path, sizeof(ref_path), "%s/peer_%s.ref", store->base_store_dir, peer_id);
    if (r_len < 0 || (size_t)r_len >= sizeof(ref_path)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    uint8_t *ref_buf = NULL;
    size_t ref_len = 0U;
    scratch_peer_status_t st = read_file_strict(ref_path, 80U, false, &ref_buf, &ref_len);
    if (st == SCRATCH_PEER_ERR_NOT_FOUND) {
        return SCRATCH_PEER_OK;
    }
    if (st != SCRATCH_PEER_OK) {
        return st;
    }
    char sha_hex[65];
    const bool valid_ref = (ref_len >= 64U);
    if (valid_ref) {
        memcpy(sha_hex, ref_buf, 64U);
        sha_hex[64] = '\0';
    }
    free(ref_buf);
    if (!valid_ref || !is_valid_sha256_hex(sha_hex)) {
        return SCRATCH_PEER_ERR_FORMAT;
    }
    char blob_path[SCRATCH_PATH_MAX];
    const int b_len = snprintf(blob_path, sizeof(blob_path), "%s/%s.txt", store->base_store_dir, sha_hex);
    if (b_len < 0 || (size_t)b_len >= sizeof(blob_path)) {
        return SCRATCH_PEER_ERR_INVALID;
    }
    uint8_t *blob = NULL;
    size_t blob_len = 0U;
    st = read_file_strict(blob_path, SCRATCHSYNC_MAX_BUFFER_BYTES, false, &blob, &blob_len);
    if (st == SCRATCH_PEER_ERR_NOT_FOUND) {
        return SCRATCH_PEER_OK;
    }
    if (st == SCRATCH_PEER_OK) {
        *out_text = (char *)blob;
        *out_len = blob_len;
    }
    return st;
}

static size_t format_candidates_csv(
    const endpoint_candidate_t *candidates,
    size_t cand_count,
    char *out_csv,
    size_t out_cap
) {
    assert(candidates != NULL);
    assert(out_csv != NULL);

    size_t written_count = 0U;
    size_t out_len = 0U;
    for (size_t i = 0U; i < cand_count && written_count < SCRATCH_PEER_MAX_ENDPOINTS; ++i) {
        const size_t ep_len = strlen(candidates[i].endpoint);
        const size_t sep = (written_count > 0U) ? 1U : 0U;
        if (out_len + sep + ep_len + 1U > out_cap) {
            break;
        }
        if (sep > 0U) {
            out_csv[out_len++] = ',';
        }
        memcpy(out_csv + out_len, candidates[i].endpoint, ep_len);
        out_len += ep_len;
        out_csv[out_len] = '\0';
        written_count++;
    }
    return written_count;
}

size_t scratch_peer_store_detect_local_endpoints(
    uint16_t port,
    char *out_csv,
    size_t out_cap
) {
    assert(out_csv != NULL);
    assert(out_cap > 0U);

    if (out_csv == NULL || out_cap == 0U) {
        return 0U;
    }
    out_csv[0] = '\0';
    if (port == 0U) {
        return 0U;
    }

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0 || ifap == NULL) {
        return 0U;
    }

    endpoint_candidate_t candidates[PEER_STORE_MAX_CANDIDATES];
    size_t cand_count = 0U;
    struct ifaddrs *cur = ifap;

    for (size_t step = 0U;
         step < PEER_STORE_MAX_IFADDRS && cur != NULL && cand_count < PEER_STORE_MAX_CANDIDATES;
         ++step, cur = cur->ifa_next) {
        endpoint_candidate_t cand;
        if (!extract_ifaddr_candidate(cur, port, &cand)) {
            continue;
        }
        bool dup = false;
        for (size_t k = 0U; k < cand_count; ++k) {
            if (strcmp(candidates[k].ip, cand.ip) == 0) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            candidates[cand_count++] = cand;
        }
    }
    freeifaddrs(ifap);

    if (cand_count > 1U) {
        qsort(candidates, cand_count, sizeof(candidates[0]), compare_candidates);
    }
    return format_candidates_csv(candidates, cand_count, out_csv, out_cap);
}

void scratch_peer_store_zeroize(scratch_peer_store_t *store) {
    _Static_assert(SCRATCHSYNC_MAX_PEERS == 16U, "max peers must be 16");
    if (store == NULL) {
        return;
    }
    assert(store->peer_count <= SCRATCHSYNC_MAX_PEERS);

    secure_zero(store->identity.priv_key, sizeof(store->identity.priv_key));
    for (size_t i = 0U; i < SCRATCHSYNC_MAX_PEERS; ++i) {
        secure_zero(store->peers[i].session_psk, sizeof(store->peers[i].session_psk));
    }
}
