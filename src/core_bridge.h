/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file core_bridge.h
 * @brief Bounds-checked `SBW1` packed binary wire decoder over `libscratchbuf_core.a`
 *        plus inline math evaluation and case-insensitive Occur line filtering.
 */

#ifndef SCRATCHBUF_CORE_BRIDGE_H
#define SCRATCHBUF_CORE_BRIDGE_H

#include "scratchbuf_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum occur preview line length including trailing NUL. */
#define SCRATCH_OCCUR_PREVIEW_MAX 256U

/** Maximum lines scanned by `scratch_core_occur_filter()`. */
#define SCRATCH_MAX_OCCUR_LINES 20000U

/** Status codes returned by core bridge operations. */
typedef enum {
    SCRATCH_CORE_OK = 0,
    SCRATCH_CORE_ERR_INVALID = -1,
    SCRATCH_CORE_ERR_WIRE_FORMAT = -2,
    SCRATCH_CORE_ERR_WIRE_BOUNDS = -3,
    SCRATCH_CORE_ERR_OOM = -4,
    SCRATCH_CORE_ERR_NO_RESULT = -5
} scratch_core_status_t;

/** Highlight span kinds mirrored from `scratchbuf-core/src/engine/types.rs`. */
typedef enum {
    SCRATCH_SPAN_MD_HEADING1 = 0,
    SCRATCH_SPAN_MD_HEADING2 = 1,
    SCRATCH_SPAN_MD_HEADING3 = 2,
    SCRATCH_SPAN_MD_BOLD = 3,
    SCRATCH_SPAN_MD_ITALIC = 4,
    SCRATCH_SPAN_MD_STRIKE = 5,
    SCRATCH_SPAN_MD_CODE_INLINE = 6,
    SCRATCH_SPAN_MD_CODE_BLOCK = 7,
    SCRATCH_SPAN_MD_QUOTE = 8,
    SCRATCH_SPAN_MD_LINK = 9,
    SCRATCH_SPAN_MD_RULE = 10,
    SCRATCH_SPAN_MD_BULLET = 11,
    SCRATCH_SPAN_MD_CHECKBOX_OPEN = 12,
    SCRATCH_SPAN_MD_CHECKBOX_DONE = 13,
    SCRATCH_SPAN_MD_DIM_SYNTAX = 14,
    SCRATCH_SPAN_ORG_HEADING1 = 15,
    SCRATCH_SPAN_ORG_HEADING2 = 16,
    SCRATCH_SPAN_ORG_HEADING3 = 17,
    SCRATCH_SPAN_ORG_TASK_OPEN = 18,
    SCRATCH_SPAN_ORG_TASK_DONE = 19,
    SCRATCH_SPAN_ORG_DIM_SYNTAX = 20,
    SCRATCH_SPAN_ORG_BOLD = 21,
    SCRATCH_SPAN_ORG_ITALIC = 22,
    SCRATCH_SPAN_ORG_CODE = 23,
    SCRATCH_SPAN_ORG_STRIKE = 24,
    SCRATCH_SPAN_ORG_LINK = 25,
    SCRATCH_SPAN_ORG_PRIORITY = 26,
    SCRATCH_SPAN_ORG_TAG = 27,
    SCRATCH_SPAN_ORG_TIMESTAMP = 28,
    SCRATCH_SPAN_ORG_PROGRESS = 29,
    SCRATCH_SPAN_ORG_BLOCK = 30,
    SCRATCH_SPAN_MATH_ASSIGNMENT = 31
} scratch_span_kind_t;

/** Heading syntax family. */
typedef enum {
    SCRATCH_HEADING_ORG = 0,
    SCRATCH_HEADING_MARKDOWN = 1
} scratch_heading_kind_t;

/** Checkbox syntax source. */
typedef enum {
    SCRATCH_CHECKBOX_MARKDOWN = 0,
    SCRATCH_CHECKBOX_ORG = 1,
    SCRATCH_CHECKBOX_ORG_TASK = 2
} scratch_checkbox_source_t;

/** Buffer line/word/char/UTF-16 counters. */
typedef struct {
    uint32_t lines;
    uint32_t words;
    uint32_t chars;
    uint32_t utf16_len;
} scratch_buffer_stats_t;

/** Inline '=' math ghost evaluation result. */
typedef struct {
    uint32_t line;
    uint32_t utf16_offset;
    uint32_t utf16_replace_len;
    const char *result;
    bool is_approximate;
} scratch_math_ghost_t;

/** Syntax highlight span in UTF-16 code-unit coordinates. */
typedef struct {
    uint32_t utf16_start;
    uint32_t utf16_len;
    scratch_span_kind_t kind;
    const char *target_url;
} scratch_highlight_span_t;

/** Unified Markdown / Org-mode foldable heading node. */
typedef struct {
    uint32_t line;
    uint8_t level;
    scratch_heading_kind_t kind;
    uint32_t line_utf16_start;
    uint32_t line_utf16_len;
    uint32_t gutter_utf16_len;
    uint32_t title_utf16_start;
    uint32_t subtree_end_line;
    uint32_t subtree_utf16_start;
    uint32_t subtree_utf16_len;
    const uint32_t *direct_children_lines;
    uint32_t direct_children_count;
    uint16_t done_boxes;
    uint16_t total_boxes;
    const char *fingerprint;
} scratch_heading_t;

/** Interactive Markdown or Org-mode checkbox/task token. */
typedef struct {
    uint32_t line;
    uint32_t utf16_start;
    uint32_t utf16_len;
    bool checked;
    scratch_checkbox_source_t source;
} scratch_checkbox_t;

/** Complete decoded analysis result (release via `scratch_analysis_free()`). */
typedef struct {
    bool truncated;
    bool has_error;
    const char *error_code;
    const char *error_message;
    scratch_buffer_stats_t stats;

    scratch_math_ghost_t *ghosts;
    uint32_t ghost_count;

    scratch_highlight_span_t *spans;
    uint32_t span_count;

    scratch_heading_t *headings;
    uint32_t heading_count;

    scratch_checkbox_t *checkboxes;
    uint32_t checkbox_count;

    /* Internal owned backing pools freed by `scratch_analysis_free()`. */
    uint32_t *child_lines_pool;
    uint32_t child_lines_count;
    char *string_arena;
    size_t string_arena_len;
} scratch_analysis_t;

/** Single line match returned by `scratch_core_occur_filter()`. */
typedef struct {
    uint32_t line_number;
    size_t byte_offset;
    size_t line_len;
    char preview[SCRATCH_OCCUR_PREVIEW_MAX];
} scratch_occur_match_t;

/**
 * Decode a raw `SBW1` packed little-endian binary wire buffer into `out`.
 * Strictly validates header magic, version, total byte length, enum ranges,
 * child-line slices, and string pool bounds with zero out-of-bounds reads.
 *
 * @param wire     Raw `SBW1` wire bytes.
 * @param wire_len Byte length of `wire`.
 * @param out      Destination struct (zeroed on entry; free via `scratch_analysis_free()`).
 * @return SCRATCH_CORE_OK on success, or negative error code on malformed input.
 */
scratch_core_status_t scratch_core_decode_wire(
    const uint8_t *wire,
    size_t wire_len,
    scratch_analysis_t *out
);

/**
 * Analyze UTF-8 text using `libscratchbuf_core.a` (`scratchbuf_analyze_bin`)
 * and decode the resulting `SBW1` wire buffer into `out`.
 *
 * @param text          UTF-8 input buffer (may be empty if `text_len == 0`).
 * @param text_len      Byte length of `text`.
 * @param options_flags Bitwise OR of `SCRATCHBUF_OPT_*`.
 * @param out           Destination analysis struct.
 * @return SCRATCH_CORE_OK on success, or negative error code on failure.
 */
scratch_core_status_t scratch_core_analyze(
    const char *text,
    size_t text_len,
    uint32_t options_flags,
    scratch_analysis_t *out
);

/**
 * Free all heap pools owned by `analysis` and zero the struct.
 * Safe to call on a zero-initialized or NULL struct.
 */
void scratch_analysis_free(scratch_analysis_t *analysis);

/**
 * Evaluate a single inline math expression (with or without trailing `=`)
 * via `libscratchbuf_core.a` for `scratch --math`.
 *
 * @param expr          Null-terminated math expression (e.g. `"2 + 2"` or `"100 km to mi ="`).
 * @param out_buf       Destination buffer receiving the formatted result.
 * @param out_cap       Capacity of `out_buf` in bytes.
 * @param out_is_approx Optional output indicating approximate result (`~`).
 * @return SCRATCH_CORE_OK if evaluated, SCRATCH_CORE_ERR_NO_RESULT if no math ghost produced.
 */
scratch_core_status_t scratch_core_eval_math_line(
    const char *expr,
    char *out_buf,
    size_t out_cap,
    bool *out_is_approx
);

/**
 * Filter lines of `text` matching `query` (ASCII case-insensitive substring)
 * for `scratch --occur` and the GTK4 Occur bar.
 *
 * @param text        UTF-8 buffer to scan.
 * @param text_len    Byte length of `text`.
 * @param query       Non-empty search query string.
 * @param out_matches Caller-supplied array of matches.
 * @param max_matches Capacity of `out_matches`.
 * @param out_count   Receives the number of populated matches.
 * @return SCRATCH_CORE_OK on success, or negative error code on invalid arguments.
 */
scratch_core_status_t scratch_core_occur_filter(
    const char *text,
    size_t text_len,
    const char *query,
    scratch_occur_match_t *out_matches,
    size_t max_matches,
    size_t *out_count
);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_CORE_BRIDGE_H */
