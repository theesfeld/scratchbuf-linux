/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file core_bridge.c
 * @brief Bounds-checked `SBW1` packed binary wire decoder, inline math evaluator,
 *        and case-insensitive Occur filter (NASA Power of 10).
 */

#include "core_bridge.h"

#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** Wire structure sizes matching `scratchbuf-core/src/engine/wire.rs`. */
#define SCRATCH_WIRE_HEADER_BYTES 68U
#define SCRATCH_WIRE_GHOST_BYTES 24U
#define SCRATCH_WIRE_SPAN_BYTES 20U
#define SCRATCH_WIRE_HEADING_BYTES 56U
#define SCRATCH_WIRE_CHECKBOX_BYTES 16U

/** Wire bitflags matching `wire.rs`. */
#define SCRATCH_WIRE_HDR_FLAG_TRUNCATED 0x0001U
#define SCRATCH_WIRE_HDR_FLAG_HAS_ERROR 0x0002U
#define SCRATCH_WIRE_GHOST_FLAG_APPROX  0x0001U
#define SCRATCH_WIRE_HEADING_IS_MD      0x0100U
#define SCRATCH_WIRE_CHECKBOX_CHECKED   0x0100U

/** Hard safety bounds for wire decoding. */
#define SCRATCH_WIRE_MAX_GHOSTS      2000U
#define SCRATCH_WIRE_MAX_SPANS       50000U
#define SCRATCH_WIRE_MAX_HEADINGS    5000U
#define SCRATCH_WIRE_MAX_CHECKBOXES  5000U
#define SCRATCH_WIRE_MAX_CHILD_LINES 65536U
#define SCRATCH_WIRE_MAX_STRING_POOL 2097152U

/** Maximum input math line length for `scratch --math`. */
#define SCRATCH_MATH_LINE_MAX 960U

/** Maximum occur query length. */
#define SCRATCH_OCCUR_QUERY_MAX 256U

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} wire_cursor_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t flags;
    uint32_t err_code_off;
    uint32_t err_code_len;
    uint32_t err_msg_off;
    uint32_t err_msg_len;
    scratch_buffer_stats_t stats;
    uint32_t ghost_count;
    uint32_t span_count;
    uint32_t heading_count;
    uint32_t checkbox_count;
    uint32_t child_lines_count;
    uint32_t string_pool_len;
} wire_header_t;

typedef struct {
    const uint8_t *pool;
    size_t pool_len;
    char *arena;
    size_t arena_cap;
    size_t arena_pos;
} string_arena_builder_t;

static const char SCRATCH_EMPTY_STR[] = "";

static bool read_u32_le(wire_cursor_t *cur, uint32_t *out) {
    assert(cur != NULL);
    assert(out != NULL);

    if (cur->pos > cur->len || cur->len - cur->pos < 4U) {
        return false;
    }
    const uint8_t *p = cur->buf + cur->pos;
    *out = ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) |
           ((uint32_t)p[3] << 24U);
    cur->pos += 4U;
    return true;
}

static bool add_checked_size(size_t a, size_t b, size_t *out) {
    assert(out != NULL);
    assert(SIZE_MAX > 0U);
    if (a > SIZE_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
}

static bool copy_pool_str(
    string_arena_builder_t *ab,
    uint32_t off,
    uint32_t len,
    bool empty_as_null,
    const char **out_str
) {
    assert(ab != NULL);
    assert(out_str != NULL);

    if (len == 0U) {
        *out_str = empty_as_null ? NULL : SCRATCH_EMPTY_STR;
        return true;
    }
    if ((size_t)off > ab->pool_len || (size_t)len > ab->pool_len - (size_t)off) {
        return false;
    }
    if (ab->arena == NULL || ab->arena_pos >= ab->arena_cap ||
        (size_t)len >= ab->arena_cap - ab->arena_pos) {
        return false;
    }

    char *dst = ab->arena + ab->arena_pos;
    memcpy(dst, ab->pool + (size_t)off, (size_t)len);
    dst[len] = '\0';
    ab->arena_pos += (size_t)len + 1U;
    *out_str = dst;
    return true;
}

static scratch_core_status_t parse_wire_header(wire_cursor_t *cur, wire_header_t *hdr) {
    assert(cur != NULL);
    assert(hdr != NULL);

    if (cur->len < SCRATCH_WIRE_HEADER_BYTES) {
        return SCRATCH_CORE_ERR_WIRE_BOUNDS;
    }

    bool ok = read_u32_le(cur, &hdr->magic) &&
              read_u32_le(cur, &hdr->version) &&
              read_u32_le(cur, &hdr->flags) &&
              read_u32_le(cur, &hdr->err_code_off) &&
              read_u32_le(cur, &hdr->err_code_len) &&
              read_u32_le(cur, &hdr->err_msg_off) &&
              read_u32_le(cur, &hdr->err_msg_len) &&
              read_u32_le(cur, &hdr->stats.lines) &&
              read_u32_le(cur, &hdr->stats.words) &&
              read_u32_le(cur, &hdr->stats.chars) &&
              read_u32_le(cur, &hdr->stats.utf16_len) &&
              read_u32_le(cur, &hdr->ghost_count) &&
              read_u32_le(cur, &hdr->span_count) &&
              read_u32_le(cur, &hdr->heading_count) &&
              read_u32_le(cur, &hdr->checkbox_count) &&
              read_u32_le(cur, &hdr->child_lines_count) &&
              read_u32_le(cur, &hdr->string_pool_len);
    if (!ok) {
        return SCRATCH_CORE_ERR_WIRE_BOUNDS;
    }

    if (hdr->magic != SCRATCHBUF_WIRE_MAGIC || hdr->version != SCRATCHBUF_WIRE_VERSION) {
        return SCRATCH_CORE_ERR_WIRE_FORMAT;
    }
    if (hdr->ghost_count > SCRATCH_WIRE_MAX_GHOSTS ||
        hdr->span_count > SCRATCH_WIRE_MAX_SPANS ||
        hdr->heading_count > SCRATCH_WIRE_MAX_HEADINGS ||
        hdr->checkbox_count > SCRATCH_WIRE_MAX_CHECKBOXES ||
        hdr->child_lines_count > SCRATCH_WIRE_MAX_CHILD_LINES ||
        hdr->string_pool_len > SCRATCH_WIRE_MAX_STRING_POOL) {
        return SCRATCH_CORE_ERR_WIRE_BOUNDS;
    }

    size_t expected = SCRATCH_WIRE_HEADER_BYTES;
    if (!add_checked_size(expected, (size_t)hdr->ghost_count * SCRATCH_WIRE_GHOST_BYTES, &expected) ||
        !add_checked_size(expected, (size_t)hdr->span_count * SCRATCH_WIRE_SPAN_BYTES, &expected) ||
        !add_checked_size(expected, (size_t)hdr->heading_count * SCRATCH_WIRE_HEADING_BYTES, &expected) ||
        !add_checked_size(expected, (size_t)hdr->checkbox_count * SCRATCH_WIRE_CHECKBOX_BYTES, &expected) ||
        !add_checked_size(expected, (size_t)hdr->child_lines_count * 4U, &expected) ||
        !add_checked_size(expected, (size_t)hdr->string_pool_len, &expected)) {
        return SCRATCH_CORE_ERR_WIRE_BOUNDS;
    }

    return (expected == cur->len) ? SCRATCH_CORE_OK : SCRATCH_CORE_ERR_WIRE_BOUNDS;
}

static scratch_core_status_t decode_ghosts(
    wire_cursor_t *cur,
    uint32_t count,
    string_arena_builder_t *ab,
    scratch_math_ghost_t *dst
) {
    assert(cur != NULL);
    assert(ab != NULL);

    for (uint32_t i = 0U; i < count; ++i) {
        uint32_t res_off = 0U;
        uint32_t res_len = 0U;
        uint32_t flags = 0U;
        if (!read_u32_le(cur, &dst[i].line) ||
            !read_u32_le(cur, &dst[i].utf16_offset) ||
            !read_u32_le(cur, &dst[i].utf16_replace_len) ||
            !read_u32_le(cur, &res_off) ||
            !read_u32_le(cur, &res_len) ||
            !read_u32_le(cur, &flags)) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
        dst[i].is_approximate = (flags & SCRATCH_WIRE_GHOST_FLAG_APPROX) != 0U;
        if (!copy_pool_str(ab, res_off, res_len, false, &dst[i].result)) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
    }
    return SCRATCH_CORE_OK;
}

static scratch_core_status_t decode_spans(
    wire_cursor_t *cur,
    uint32_t count,
    string_arena_builder_t *ab,
    scratch_highlight_span_t *dst
) {
    assert(cur != NULL);
    assert(ab != NULL);

    for (uint32_t i = 0U; i < count; ++i) {
        uint32_t kind_raw = 0U;
        uint32_t url_off = 0U;
        uint32_t url_len = 0U;
        if (!read_u32_le(cur, &dst[i].utf16_start) ||
            !read_u32_le(cur, &dst[i].utf16_len) ||
            !read_u32_le(cur, &kind_raw) ||
            !read_u32_le(cur, &url_off) ||
            !read_u32_le(cur, &url_len)) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
        if (kind_raw > (uint32_t)SCRATCH_SPAN_MATH_ASSIGNMENT) {
            return SCRATCH_CORE_ERR_WIRE_FORMAT;
        }
        dst[i].kind = (scratch_span_kind_t)kind_raw;
        if (!copy_pool_str(ab, url_off, url_len, true, &dst[i].target_url)) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
    }
    return SCRATCH_CORE_OK;
}

static scratch_core_status_t decode_headings(
    wire_cursor_t *cur,
    uint32_t count,
    const uint32_t *child_pool,
    uint32_t child_pool_count,
    string_arena_builder_t *ab,
    scratch_heading_t *dst
) {
    assert(cur != NULL);
    assert(ab != NULL);

    for (uint32_t i = 0U; i < count; ++i) {
        uint32_t level_flags = 0U;
        uint32_t ch_off = 0U;
        uint32_t ch_len = 0U;
        uint32_t boxes = 0U;
        uint32_t fp_off = 0U;
        uint32_t fp_len = 0U;
        if (!read_u32_le(cur, &dst[i].line) ||
            !read_u32_le(cur, &level_flags) ||
            !read_u32_le(cur, &dst[i].line_utf16_start) ||
            !read_u32_le(cur, &dst[i].line_utf16_len) ||
            !read_u32_le(cur, &dst[i].gutter_utf16_len) ||
            !read_u32_le(cur, &dst[i].title_utf16_start) ||
            !read_u32_le(cur, &dst[i].subtree_end_line) ||
            !read_u32_le(cur, &dst[i].subtree_utf16_start) ||
            !read_u32_le(cur, &dst[i].subtree_utf16_len) ||
            !read_u32_le(cur, &ch_off) ||
            !read_u32_le(cur, &ch_len) ||
            !read_u32_le(cur, &boxes) ||
            !read_u32_le(cur, &fp_off) ||
            !read_u32_le(cur, &fp_len)) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
        if (ch_off > child_pool_count || ch_len > child_pool_count - ch_off) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
        dst[i].level = (uint8_t)(level_flags & 0xFFU);
        dst[i].kind = ((level_flags & SCRATCH_WIRE_HEADING_IS_MD) != 0U)
            ? SCRATCH_HEADING_MARKDOWN
            : SCRATCH_HEADING_ORG;
        dst[i].direct_children_lines = (ch_len > 0U && child_pool != NULL)
            ? (child_pool + ch_off)
            : NULL;
        dst[i].direct_children_count = ch_len;
        dst[i].done_boxes = (uint16_t)(boxes & 0xFFFFU);
        dst[i].total_boxes = (uint16_t)((boxes >> 16U) & 0xFFFFU);
        if (!copy_pool_str(ab, fp_off, fp_len, false, &dst[i].fingerprint)) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
    }
    return SCRATCH_CORE_OK;
}

static scratch_core_status_t decode_checkboxes(
    wire_cursor_t *cur,
    uint32_t count,
    scratch_checkbox_t *dst
) {
    assert(cur != NULL);
    assert(count <= SCRATCH_WIRE_MAX_CHECKBOXES);

    for (uint32_t i = 0U; i < count; ++i) {
        uint32_t src_flags = 0U;
        if (!read_u32_le(cur, &dst[i].line) ||
            !read_u32_le(cur, &dst[i].utf16_start) ||
            !read_u32_le(cur, &dst[i].utf16_len) ||
            !read_u32_le(cur, &src_flags)) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
        const uint32_t src_raw = src_flags & 0xFFU;
        if (src_raw > (uint32_t)SCRATCH_CHECKBOX_ORG_TASK) {
            return SCRATCH_CORE_ERR_WIRE_FORMAT;
        }
        dst[i].source = (scratch_checkbox_source_t)src_raw;
        dst[i].checked = (src_flags & SCRATCH_WIRE_CHECKBOX_CHECKED) != 0U;
    }
    return SCRATCH_CORE_OK;
}

static scratch_core_status_t allocate_analysis_pools(
    const wire_header_t *hdr,
    scratch_analysis_t *out,
    size_t *out_arena_cap
) {
    assert(hdr != NULL);
    assert(out != NULL);
    assert(out_arena_cap != NULL);

    if (hdr->ghost_count > 0U) {
        out->ghosts = (scratch_math_ghost_t *)calloc(hdr->ghost_count, sizeof(scratch_math_ghost_t));
        if (out->ghosts == NULL) {
            return SCRATCH_CORE_ERR_OOM;
        }
    }
    if (hdr->span_count > 0U) {
        out->spans = (scratch_highlight_span_t *)calloc(hdr->span_count, sizeof(scratch_highlight_span_t));
        if (out->spans == NULL) {
            return SCRATCH_CORE_ERR_OOM;
        }
    }
    if (hdr->heading_count > 0U) {
        out->headings = (scratch_heading_t *)calloc(hdr->heading_count, sizeof(scratch_heading_t));
        if (out->headings == NULL) {
            return SCRATCH_CORE_ERR_OOM;
        }
    }
    if (hdr->checkbox_count > 0U) {
        out->checkboxes = (scratch_checkbox_t *)calloc(hdr->checkbox_count, sizeof(scratch_checkbox_t));
        if (out->checkboxes == NULL) {
            return SCRATCH_CORE_ERR_OOM;
        }
    }
    if (hdr->child_lines_count > 0U) {
        out->child_lines_pool = (uint32_t *)calloc(hdr->child_lines_count, sizeof(uint32_t));
        if (out->child_lines_pool == NULL) {
            return SCRATCH_CORE_ERR_OOM;
        }
    }

    const size_t max_strings = 2U + (size_t)hdr->ghost_count +
                               (size_t)hdr->span_count + (size_t)hdr->heading_count;
    size_t arena_cap = 0U;
    if (!add_checked_size((size_t)hdr->string_pool_len, max_strings, &arena_cap)) {
        return SCRATCH_CORE_ERR_WIRE_BOUNDS;
    }
    if (hdr->string_pool_len > 0U) {
        out->string_arena = (char *)malloc(arena_cap);
        if (out->string_arena == NULL) {
            return SCRATCH_CORE_ERR_OOM;
        }
    }
    *out_arena_cap = arena_cap;
    return SCRATCH_CORE_OK;
}

static scratch_core_status_t decode_wire_sections(
    wire_cursor_t *cur,
    const wire_header_t *hdr,
    string_arena_builder_t *ab,
    scratch_analysis_t *out
) {
    assert(cur != NULL);
    assert(hdr != NULL);
    assert(ab != NULL);
    assert(out != NULL);

    out->truncated = (hdr->flags & SCRATCH_WIRE_HDR_FLAG_TRUNCATED) != 0U;
    out->has_error = (hdr->flags & SCRATCH_WIRE_HDR_FLAG_HAS_ERROR) != 0U;
    out->stats = hdr->stats;
    out->ghost_count = hdr->ghost_count;
    out->span_count = hdr->span_count;
    out->heading_count = hdr->heading_count;
    out->checkbox_count = hdr->checkbox_count;
    out->child_lines_count = hdr->child_lines_count;

    if (out->has_error) {
        if (!copy_pool_str(ab, hdr->err_code_off, hdr->err_code_len, false, &out->error_code) ||
            !copy_pool_str(ab, hdr->err_msg_off, hdr->err_msg_len, false, &out->error_message)) {
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
    }

    scratch_core_status_t st = decode_ghosts(cur, hdr->ghost_count, ab, out->ghosts);
    if (st == SCRATCH_CORE_OK) {
        st = decode_spans(cur, hdr->span_count, ab, out->spans);
    }
    if (st == SCRATCH_CORE_OK) {
        st = decode_headings(
            cur, hdr->heading_count, out->child_lines_pool, hdr->child_lines_count, ab, out->headings
        );
    }
    if (st == SCRATCH_CORE_OK) {
        st = decode_checkboxes(cur, hdr->checkbox_count, out->checkboxes);
    }
    if (st == SCRATCH_CORE_OK) {
        out->string_arena_len = ab->arena_pos;
    }
    return st;
}

scratch_core_status_t scratch_core_decode_wire(
    const uint8_t *wire,
    size_t wire_len,
    scratch_analysis_t *out
) {
    if (wire == NULL || out == NULL) {
        return SCRATCH_CORE_ERR_INVALID;
    }
    assert(wire != NULL);
    assert(out != NULL);

    memset(out, 0, sizeof(*out));
    wire_cursor_t cur = { .buf = wire, .len = wire_len, .pos = 0U };
    wire_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));

    scratch_core_status_t st = parse_wire_header(&cur, &hdr);
    if (st != SCRATCH_CORE_OK) {
        return st;
    }

    size_t arena_cap = 0U;
    st = allocate_analysis_pools(&hdr, out, &arena_cap);
    if (st != SCRATCH_CORE_OK) {
        scratch_analysis_free(out);
        return st;
    }

    const size_t pool_start = wire_len - (size_t)hdr.string_pool_len;
    const size_t child_start = pool_start - ((size_t)hdr.child_lines_count * 4U);
    wire_cursor_t child_cur = { .buf = wire + child_start, .len = pool_start - child_start, .pos = 0U };
    for (uint32_t i = 0U; i < hdr.child_lines_count; ++i) {
        if (!read_u32_le(&child_cur, &out->child_lines_pool[i])) {
            scratch_analysis_free(out);
            return SCRATCH_CORE_ERR_WIRE_BOUNDS;
        }
    }

    string_arena_builder_t ab = {
        .pool = wire + pool_start,
        .pool_len = (size_t)hdr.string_pool_len,
        .arena = out->string_arena,
        .arena_cap = arena_cap,
        .arena_pos = 0U
    };

    st = decode_wire_sections(&cur, &hdr, &ab, out);
    if (st != SCRATCH_CORE_OK) {
        scratch_analysis_free(out);
    }
    return st;
}

scratch_core_status_t scratch_core_analyze(
    const char *text,
    size_t text_len,
    uint32_t options_flags,
    scratch_analysis_t *out
) {
    if (out == NULL || (text_len > 0U && text == NULL)) {
        return SCRATCH_CORE_ERR_INVALID;
    }
    assert(out != NULL);
    assert(text_len == 0U || text != NULL);

    static const uint8_t empty_byte = 0U;
    const uint8_t *ptr = (text_len > 0U) ? (const uint8_t *)text : &empty_byte;

    size_t wire_len = 0U;
    uint8_t *wire = scratchbuf_analyze_bin(ptr, text_len, options_flags, &wire_len);
    if (wire == NULL || wire_len == 0U) {
        return SCRATCH_CORE_ERR_OOM;
    }

    const scratch_core_status_t st = scratch_core_decode_wire(wire, wire_len, out);
    scratchbuf_free_buffer(wire, wire_len);
    return st;
}

void scratch_analysis_free(scratch_analysis_t *analysis) {
    if (analysis == NULL) {
        return;
    }
    assert(analysis != NULL);
    assert(sizeof(*analysis) > 0U);

    free(analysis->ghosts);
    free(analysis->spans);
    free(analysis->headings);
    free(analysis->checkboxes);
    free(analysis->child_lines_pool);
    free(analysis->string_arena);
    memset(analysis, 0, sizeof(*analysis));
}

scratch_core_status_t scratch_core_eval_math_line(
    const char *expr,
    char *out_buf,
    size_t out_cap,
    bool *out_is_approx
) {
    if (expr == NULL || out_buf == NULL || out_cap < 2U) {
        return SCRATCH_CORE_ERR_INVALID;
    }
    assert(expr != NULL);
    assert(out_buf != NULL);

    size_t len = strnlen(expr, SCRATCH_MATH_LINE_MAX + 1U);
    if (len == 0U || len > SCRATCH_MATH_LINE_MAX) {
        return SCRATCH_CORE_ERR_INVALID;
    }

    for (size_t i = 0U; i < SCRATCH_MATH_LINE_MAX && len > 0U; ++i) {
        const unsigned char c = (unsigned char)expr[len - 1U];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            len--;
        } else {
            break;
        }
    }
    if (len == 0U) {
        return SCRATCH_CORE_ERR_INVALID;
    }

    char line[SCRATCH_MATH_LINE_MAX + 8U];
    const int n = (expr[len - 1U] == '=')
        ? snprintf(line, sizeof(line), "%.*s", (int)len, expr)
        : snprintf(line, sizeof(line), "%.*s =", (int)len, expr);
    if (n <= 0 || (size_t)n >= sizeof(line)) {
        return SCRATCH_CORE_ERR_INVALID;
    }

    scratch_analysis_t analysis;
    const scratch_core_status_t st = scratch_core_analyze(line, (size_t)n, SCRATCHBUF_OPT_MATH, &analysis);
    if (st != SCRATCH_CORE_OK) {
        return st;
    }
    if (analysis.ghost_count == 0U || analysis.ghosts[0].result == NULL) {
        scratch_analysis_free(&analysis);
        return SCRATCH_CORE_ERR_NO_RESULT;
    }

    const int written = snprintf(out_buf, out_cap, "%s", analysis.ghosts[0].result);
    if (out_is_approx != NULL) {
        *out_is_approx = analysis.ghosts[0].is_approximate;
    }
    scratch_analysis_free(&analysis);
    return (written >= 0 && (size_t)written < out_cap)
        ? SCRATCH_CORE_OK
        : SCRATCH_CORE_ERR_WIRE_BOUNDS;
}

static bool line_contains_ci(const char *hay, size_t hay_len, const char *needle, size_t needle_len) {
    assert(needle != NULL);
    assert(needle_len > 0U);

    if (hay == NULL || hay_len < needle_len) {
        return false;
    }
    const size_t limit = hay_len - needle_len + 1U;
    for (size_t i = 0U; i < limit; ++i) {
        bool match = true;
        for (size_t j = 0U; j < needle_len; ++j) {
            if (tolower((unsigned char)hay[i + j]) != tolower((unsigned char)needle[j])) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

static size_t utf8_safe_prefix_len(const char *s, size_t len, size_t max_bytes) {
    assert(s != NULL || len == 0U);
    assert(max_bytes < SCRATCH_OCCUR_PREVIEW_MAX);

    if (len <= max_bytes) {
        return len;
    }
    size_t n = max_bytes;
    if (n > 0U && (((unsigned char)s[n] & 0xC0U) == 0x80U)) {
        for (size_t step = 0U; step < 4U && n > 0U && (((unsigned char)s[n - 1U] & 0xC0U) == 0x80U); ++step) {
            n--;
        }
        if (n > 0U && (((unsigned char)s[n - 1U] & 0xC0U) == 0xC0U)) {
            n--;
        }
    }
    return n;
}

scratch_core_status_t scratch_core_occur_filter(
    const char *text,
    size_t text_len,
    const char *query,
    scratch_occur_match_t *out_matches,
    size_t max_matches,
    size_t *out_count
) {
    if (query == NULL || out_count == NULL ||
        (text_len > 0U && text == NULL) ||
        (max_matches > 0U && out_matches == NULL)) {
        return SCRATCH_CORE_ERR_INVALID;
    }
    assert(query != NULL);
    assert(out_count != NULL);

    *out_count = 0U;
    const size_t qlen = strnlen(query, SCRATCH_OCCUR_QUERY_MAX);
    if (qlen == 0U || qlen >= SCRATCH_OCCUR_QUERY_MAX || text_len == 0U || max_matches == 0U) {
        return (qlen == 0U || qlen >= SCRATCH_OCCUR_QUERY_MAX)
            ? SCRATCH_CORE_ERR_INVALID
            : SCRATCH_CORE_OK;
    }

    size_t pos = 0U;
    size_t matched = 0U;
    for (uint32_t line_no = 1U; line_no <= SCRATCH_MAX_OCCUR_LINES && pos < text_len; ++line_no) {
        size_t end = pos;
        while (end < text_len && text[end] != '\n') {
            end++;
        }
        size_t line_len = end - pos;
        if (line_len > 0U && text[pos + line_len - 1U] == '\r') {
            line_len--;
        }

        if (line_contains_ci(text + pos, line_len, query, qlen)) {
            const size_t prev_len = utf8_safe_prefix_len(
                text + pos, line_len, SCRATCH_OCCUR_PREVIEW_MAX - 1U
            );
            out_matches[matched].line_number = line_no;
            out_matches[matched].byte_offset = pos;
            out_matches[matched].line_len = line_len;
            if (prev_len > 0U) {
                memcpy(out_matches[matched].preview, text + pos, prev_len);
            }
            out_matches[matched].preview[prev_len] = '\0';
            matched++;
            if (matched >= max_matches) {
                break;
            }
        }

        if (end >= text_len) {
            break;
        }
        pos = end + 1U;
    }

    *out_count = matched;
    return SCRATCH_CORE_OK;
}
