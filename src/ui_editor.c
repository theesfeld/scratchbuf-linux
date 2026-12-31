/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ui_editor.c
 * @brief Native GTK4 `*scratch*` editor canvas with live syntax tagging,
 *        inline amber math ghost pills, interactive checkboxes, heading
 *        folding, smart typing, Find/Occur bar, and Jump-to-Heading popover.
 */

#include "ui_editor.h"

#include "core_bridge.h"

#include <assert.h>
#include <cairo.h>
#include <ctype.h>
#include <math.h>
#include <pango/pangocairo.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SCRATCH_SPAN_COUNT 32U
#define SCRATCH_MAX_FOLDED_HEADINGS 256U
#define SCRATCH_FP_MAX 128U
#define SCRATCH_MAX_SEARCH_MATCHES 2048U
#define SCRATCH_MAX_OCCUR_UI_MATCHES 256U
#define SCRATCH_ANALYZE_DEBOUNCE_MS 80U
#define SCRATCH_MAX_GHOSTS_DRAWN 256U
#define SCRATCH_MAX_LINE_SCAN 4096U
#define SCRATCH_PI 3.14159265358979323846

typedef struct {
    int start_char;
    int end_char;
} search_span_t;

typedef struct {
    GdkRGBA bg;
    GdkRGBA border;
    GdkRGBA fg;
    GdkRGBA opaque_bg;
} cached_pill_colors_t;

struct scratch_editor {
    GtkWidget *root_box;
    GtkWidget *find_revealer;
    GtkWidget *find_entry;
    GtkWidget *find_count_label;
    GtkWidget *occur_toggle;
    GtkWidget *occur_revealer;
    GtkWidget *occur_list;

    GtkWidget *overlay;
    GtkWidget *scrolled;
    GtkWidget *text_view;
    GtkTextBuffer *buffer;
    GtkWidget *ghost_area;
    GtkWidget *empty_hint_box;
    GtkWidget *empty_sub_label;
    GtkWidget *jump_popover;

    GtkTextTag *span_tags[SCRATCH_SPAN_COUNT];
    GtkTextTag *tag_folded;
    GtkTextTag *tag_search_match;
    GtkTextTag *tag_search_current;
    uint32_t applied_tag_mask;

    cached_pill_colors_t ghost_colors;
    cached_pill_colors_t fold_colors;
    PangoFontDescription *pill_font_desc;

    scratch_config_t cfg;
    scratch_palette_t palette;
    scratch_analysis_t analysis;

    uint32_t *u16_to_char;
    size_t u16_map_len;

    char folded_fps[SCRATCH_MAX_FOLDED_HEADINGS][SCRATCH_FP_MAX];
    size_t folded_count;

    search_span_t search_matches[SCRATCH_MAX_SEARCH_MATCHES];
    size_t search_match_count;
    size_t search_current_idx;

    scratch_occur_match_t occur_matches[SCRATCH_MAX_OCCUR_UI_MATCHES];
    size_t occur_match_count;

    guint analyze_timer_id;
    bool suppress_notify;

    scratch_editor_changed_fn on_changed;
    void *user_data;
};

/* =========================== UTF-16 Offset Map =========================== */

static void rebuild_u16_map(scratch_editor_t *ed, const char *utf8, size_t utf8_len) {
    assert(ed != NULL);
    assert(utf8 != NULL || utf8_len == 0U);

    free(ed->u16_to_char);
    ed->u16_to_char = NULL;
    ed->u16_map_len = 0U;

    const size_t cap = utf8_len + 2U;
    uint32_t *map = (uint32_t *)calloc(cap, sizeof(uint32_t));
    if (map == NULL) {
        return;
    }

    size_t i = 0U;
    size_t u16 = 0U;
    uint32_t ch_idx = 0U;
    while (i < utf8_len && u16 + 2U <= cap) {
        const unsigned char b = (unsigned char)utf8[i];
        size_t step = 1U;
        if (b < 0x80U) {
            map[u16++] = ch_idx;
        } else if ((b & 0xE0U) == 0xC0U) {
            step = 2U;
            map[u16++] = ch_idx;
        } else if ((b & 0xF0U) == 0xE0U) {
            step = 3U;
            map[u16++] = ch_idx;
        } else if ((b & 0xF8U) == 0xF0U) {
            step = 4U;
            map[u16++] = ch_idx;
            if (u16 < cap) {
                map[u16++] = ch_idx;
            }
        } else {
            map[u16++] = ch_idx;
        }
        i = (i + step <= utf8_len) ? (i + step) : utf8_len;
        ch_idx++;
    }
    if (u16 < cap) {
        map[u16] = ch_idx;
    }
    ed->u16_to_char = map;
    ed->u16_map_len = u16 + 1U;
}

static int map_u16_to_char(const scratch_editor_t *ed, uint32_t u16_off) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (ed->u16_to_char == NULL || ed->u16_map_len == 0U) {
        return 0;
    }
    const size_t idx = ((size_t)u16_off < ed->u16_map_len)
        ? (size_t)u16_off
        : (ed->u16_map_len - 1U);
    return (int)ed->u16_to_char[idx];
}

static uint32_t build_core_options(const scratch_config_t *cfg) {
    assert(cfg != NULL);
    assert(cfg->editor_format_mode >= SCRATCH_FORMAT_NONE && cfg->editor_format_mode <= SCRATCH_FORMAT_ORG);

    uint32_t flags = 0U;
    if (cfg->editor_format_mode == SCRATCH_FORMAT_MARKDOWN) {
        flags |= SCRATCHBUF_OPT_MARKDOWN;
    } else if (cfg->editor_format_mode == SCRATCH_FORMAT_ORG) {
        flags |= SCRATCHBUF_OPT_ORG;
    }
    if (cfg->editor_inline_math) {
        flags |= SCRATCHBUF_OPT_MATH;
    }
    return flags;
}

/* =========================== Theme & Tag Styling =========================== */

static void set_tag_rgba(GtkTextTag *tag, const char *prop, const char *color_str) {
    assert(tag != NULL);
    assert(prop != NULL);

    GdkRGBA rgba = {0};
    if (color_str != NULL && gdk_rgba_parse(&rgba, color_str) != FALSE) {
        g_object_set(tag, prop, &rgba, NULL);
    }
}

static void create_span_tags(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    for (size_t i = 0U; i < SCRATCH_SPAN_COUNT; ++i) {
        char name[32];
        (void)snprintf(name, sizeof(name), "scratch-span-%zu", i);
        ed->span_tags[i] = gtk_text_buffer_create_tag(ed->buffer, name, NULL);
    }
    ed->tag_folded = gtk_text_buffer_create_tag(
        ed->buffer,
        "scratch-folded",
        "invisible", TRUE,
        NULL
    );
    ed->tag_search_match = gtk_text_buffer_create_tag(ed->buffer, "scratch-search-match", NULL);
    ed->tag_search_current = gtk_text_buffer_create_tag(ed->buffer, "scratch-search-current", NULL);
}

static void style_markdown_tags(scratch_editor_t *ed, const scratch_palette_t *p) {
    assert(ed != NULL);
    assert(p != NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_HEADING1], "foreground-rgba", p->accent);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_HEADING1], "weight", PANGO_WEIGHT_BOLD, "scale", 1.24, NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_HEADING2], "foreground-rgba", p->accent);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_HEADING2], "weight", PANGO_WEIGHT_BOLD, "scale", 1.14, NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_HEADING3], "foreground-rgba", p->fg_primary);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_HEADING3], "weight", PANGO_WEIGHT_BOLD, "scale", 1.06, NULL);

    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_BOLD], "weight", PANGO_WEIGHT_BOLD, NULL);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_ITALIC], "style", PANGO_STYLE_ITALIC, NULL);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_STRIKE], "strikethrough", TRUE, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_STRIKE], "foreground-rgba", p->fg_syntax_dim);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_CODE_INLINE], "foreground-rgba", p->code_ink);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_CODE_INLINE], "background-rgba", p->bg_code_pill);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_CODE_BLOCK], "foreground-rgba", p->code_ink);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_CODE_BLOCK], "background-rgba", p->bg_elevated);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_QUOTE], "foreground-rgba", p->fg_secondary);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_QUOTE], "style", PANGO_STYLE_ITALIC, NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_LINK], "foreground-rgba", p->link);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_LINK], "underline", PANGO_UNDERLINE_SINGLE, NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_RULE], "foreground-rgba", p->fg_syntax_dim);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_BULLET], "foreground-rgba", p->accent);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_CHECKBOX_OPEN], "foreground-rgba", p->accent);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_CHECKBOX_OPEN], "weight", PANGO_WEIGHT_BOLD, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_CHECKBOX_DONE], "foreground-rgba", p->checkbox_done);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MD_CHECKBOX_DONE], "weight", PANGO_WEIGHT_BOLD, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MD_DIM_SYNTAX], "foreground-rgba", p->fg_syntax_dim);
}

static void style_org_and_math_tags(scratch_editor_t *ed, const scratch_palette_t *p) {
    assert(ed != NULL);
    assert(p != NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_HEADING1], "foreground-rgba", p->accent);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_HEADING1], "weight", PANGO_WEIGHT_BOLD, "scale", 1.24, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_HEADING2], "foreground-rgba", p->accent);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_HEADING2], "weight", PANGO_WEIGHT_BOLD, "scale", 1.14, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_HEADING3], "foreground-rgba", p->fg_primary);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_HEADING3], "weight", PANGO_WEIGHT_BOLD, "scale", 1.06, NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_TASK_OPEN], "foreground-rgba", p->org_todo_fg);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_TASK_OPEN], "background-rgba", p->org_todo_bg);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_TASK_OPEN], "weight", PANGO_WEIGHT_BOLD, NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_TASK_DONE], "foreground-rgba", p->org_done_fg);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_TASK_DONE], "background-rgba", p->org_done_bg);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_TASK_DONE], "weight", PANGO_WEIGHT_BOLD, NULL);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_DIM_SYNTAX], "foreground-rgba", p->fg_syntax_dim);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_BOLD], "weight", PANGO_WEIGHT_BOLD, NULL);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_ITALIC], "style", PANGO_STYLE_ITALIC, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_CODE], "foreground-rgba", p->code_ink);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_CODE], "background-rgba", p->bg_code_pill);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_STRIKE], "strikethrough", TRUE, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_STRIKE], "foreground-rgba", p->fg_syntax_dim);

    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_LINK], "foreground-rgba", p->link);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_LINK], "underline", PANGO_UNDERLINE_SINGLE, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_PRIORITY], "foreground-rgba", p->ghost_fg);
    g_object_set(ed->span_tags[SCRATCH_SPAN_ORG_PRIORITY], "weight", PANGO_WEIGHT_BOLD, NULL);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_TAG], "foreground-rgba", p->fg_secondary);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_TAG], "background-rgba", p->bg_code_pill);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_TIMESTAMP], "foreground-rgba", p->link);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_PROGRESS], "foreground-rgba", p->checkbox_done);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_BLOCK], "foreground-rgba", p->code_ink);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_ORG_BLOCK], "background-rgba", p->bg_elevated);
    set_tag_rgba(ed->span_tags[SCRATCH_SPAN_MATH_ASSIGNMENT], "foreground-rgba", p->ghost_fg);
    g_object_set(ed->span_tags[SCRATCH_SPAN_MATH_ASSIGNMENT], "weight", PANGO_WEIGHT_SEMIBOLD, NULL);
}

static void cache_pill_colors(scratch_editor_t *ed, const scratch_palette_t *p) {
    assert(ed != NULL);
    assert(p != NULL);

    (void)gdk_rgba_parse(&ed->ghost_colors.bg, p->ghost_bg);
    (void)gdk_rgba_parse(&ed->ghost_colors.border, p->ghost_border);
    (void)gdk_rgba_parse(&ed->ghost_colors.fg, p->ghost_fg);
    (void)gdk_rgba_parse(&ed->ghost_colors.opaque_bg, p->bg_elevated);

    (void)gdk_rgba_parse(&ed->fold_colors.bg, p->bg_code_pill);
    (void)gdk_rgba_parse(&ed->fold_colors.border, p->border_subtle);
    (void)gdk_rgba_parse(&ed->fold_colors.fg, p->fg_secondary);
    (void)gdk_rgba_parse(&ed->fold_colors.opaque_bg, p->bg_elevated);
}

static void rebuild_pill_font_desc(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->cfg.theme_font_size >= SCRATCH_FONT_SIZE_MIN);

    if (ed->pill_font_desc != NULL) {
        pango_font_description_free(ed->pill_font_desc);
        ed->pill_font_desc = NULL;
    }
    char font_desc_str[160];
    const int pill_pt = (ed->cfg.theme_font_size > 11) ? (ed->cfg.theme_font_size - 1) : 10;
    (void)snprintf(font_desc_str, sizeof(font_desc_str), "%s %d", ed->cfg.theme_font_family, pill_pt);
    ed->pill_font_desc = pango_font_description_from_string(font_desc_str);
}

/* =========================== Folding State =========================== */

static bool is_fingerprint_folded(const scratch_editor_t *ed, const char *fp) {
    assert(ed != NULL);
    if (fp == NULL || fp[0] == '\0') {
        return false;
    }
    assert(ed->folded_count <= SCRATCH_MAX_FOLDED_HEADINGS);

    for (size_t i = 0U; i < ed->folded_count; ++i) {
        if (strncmp(ed->folded_fps[i], fp, SCRATCH_FP_MAX) == 0) {
            return true;
        }
    }
    return false;
}

static void toggle_fingerprint_fold(scratch_editor_t *ed, const char *fp) {
    assert(ed != NULL);
    if (fp == NULL || fp[0] == '\0') {
        return;
    }
    assert(ed->folded_count <= SCRATCH_MAX_FOLDED_HEADINGS);

    for (size_t i = 0U; i < ed->folded_count; ++i) {
        if (strncmp(ed->folded_fps[i], fp, SCRATCH_FP_MAX) == 0) {
            for (size_t j = i; j + 1U < ed->folded_count; ++j) {
                memcpy(ed->folded_fps[j], ed->folded_fps[j + 1U], SCRATCH_FP_MAX);
            }
            ed->folded_count--;
            return;
        }
    }
    if (ed->folded_count < SCRATCH_MAX_FOLDED_HEADINGS) {
        (void)snprintf(ed->folded_fps[ed->folded_count], SCRATCH_FP_MAX, "%s", fp);
        ed->folded_count++;
    }
}

static void prune_stale_folded_fps(scratch_editor_t *ed, uint32_t heading_limit) {
    assert(ed != NULL);
    assert(ed->folded_count <= SCRATCH_MAX_FOLDED_HEADINGS);

    size_t write_idx = 0U;
    for (size_t f = 0U; f < ed->folded_count && f < SCRATCH_MAX_FOLDED_HEADINGS; ++f) {
        bool still_exists = false;
        for (uint32_t i = 0U; i < heading_limit; ++i) {
            const char *hfp = ed->analysis.headings[i].fingerprint;
            if (hfp != NULL && strncmp(ed->folded_fps[f], hfp, SCRATCH_FP_MAX) == 0) {
                still_exists = true;
                break;
            }
        }
        if (still_exists) {
            if (write_idx != f) {
                memcpy(ed->folded_fps[write_idx], ed->folded_fps[f], SCRATCH_FP_MAX);
            }
            write_idx++;
        }
    }
    ed->folded_count = write_idx;
}

static void apply_folds(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    GtkTextIter all_start;
    GtkTextIter all_end;
    gtk_text_buffer_get_bounds(ed->buffer, &all_start, &all_end);
    gtk_text_buffer_remove_tag(ed->buffer, ed->tag_folded, &all_start, &all_end);

    if (!ed->cfg.editor_heading_folding) {
        return;
    }
    if (ed->analysis.headings == NULL || ed->analysis.heading_count == 0U) {
        ed->folded_count = 0U;
        return;
    }

    const uint32_t limit = (ed->analysis.heading_count < 5000U)
        ? ed->analysis.heading_count
        : 5000U;
    prune_stale_folded_fps(ed, limit);

    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_heading_t *h = &ed->analysis.headings[i];
        if (h->subtree_utf16_len == 0U || !is_fingerprint_folded(ed, h->fingerprint)) {
            continue;
        }
        const int s_off = map_u16_to_char(ed, h->subtree_utf16_start);
        const int e_off = map_u16_to_char(ed, h->subtree_utf16_start + h->subtree_utf16_len);
        if (e_off > s_off) {
            GtkTextIter s_it;
            gtk_text_buffer_get_iter_at_offset(ed->buffer, &s_it, s_off);
            GtkTextIter e_it = s_it;
            (void)gtk_text_iter_forward_chars(&e_it, e_off - s_off);
            gtk_text_buffer_apply_tag(ed->buffer, ed->tag_folded, &s_it, &e_it);
        }
    }
}

/* =========================== Empty Hint & Analysis =========================== */

static void update_empty_hint(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->empty_hint_box != NULL);

    const gboolean empty = (gtk_text_buffer_get_char_count(ed->buffer) == 0);
    gtk_widget_set_visible(ed->empty_hint_box, empty);

    char sub[128];
    const char *mode_label = (ed->cfg.editor_format_mode == SCRATCH_FORMAT_MARKDOWN)
        ? "Markdown"
        : ((ed->cfg.editor_format_mode == SCRATCH_FORMAT_ORG) ? "Org-mode" : "Plain Text");
    (void)snprintf(
        sub,
        sizeof(sub),
        "%s  •  Type 2 + 2 = for live math  •  Ctrl+F Find  •  Ctrl+, Settings",
        mode_label
    );
    gtk_label_set_text(GTK_LABEL(ed->empty_sub_label), sub);
}

static void apply_analysis_tags(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    GtkTextIter all_start;
    GtkTextIter all_end;
    gtk_text_buffer_get_bounds(ed->buffer, &all_start, &all_end);
    for (size_t t = 0U; t < SCRATCH_SPAN_COUNT; ++t) {
        if ((ed->applied_tag_mask & (1U << t)) != 0U) {
            gtk_text_buffer_remove_tag(ed->buffer, ed->span_tags[t], &all_start, &all_end);
        }
    }
    ed->applied_tag_mask = 0U;

    if (ed->analysis.spans == NULL) {
        return;
    }

    GtkTextIter walk_it = all_start;
    int walk_off = 0;
    const uint32_t limit = (ed->analysis.span_count < 50000U)
        ? ed->analysis.span_count
        : 50000U;
    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_highlight_span_t *sp = &ed->analysis.spans[i];
        const size_t k = (size_t)sp->kind;
        if (k >= SCRATCH_SPAN_COUNT || sp->utf16_len == 0U) {
            continue;
        }
        const int s_off = map_u16_to_char(ed, sp->utf16_start);
        const int e_off = map_u16_to_char(ed, sp->utf16_start + sp->utf16_len);
        if (e_off <= s_off) {
            continue;
        }
        if (s_off >= walk_off) {
            if (s_off > walk_off) {
                (void)gtk_text_iter_forward_chars(&walk_it, s_off - walk_off);
                walk_off = s_off;
            }
        } else {
            gtk_text_buffer_get_iter_at_offset(ed->buffer, &walk_it, s_off);
            walk_off = s_off;
        }
        GtkTextIter e_it = walk_it;
        (void)gtk_text_iter_forward_chars(&e_it, e_off - s_off);
        gtk_text_buffer_apply_tag(ed->buffer, ed->span_tags[k], &walk_it, &e_it);
        ed->applied_tag_mask |= (1U << k);
    }
}

static void run_find_update(scratch_editor_t *ed);

void scratch_editor_reanalyze_now(scratch_editor_t *ed) {
    if (ed == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (ed->analyze_timer_id != 0U) {
        g_source_remove(ed->analyze_timer_id);
        ed->analyze_timer_id = 0U;
    }

    GtkTextIter start;
    GtkTextIter end;
    gtk_text_buffer_get_bounds(ed->buffer, &start, &end);
    char *text = gtk_text_buffer_get_text(ed->buffer, &start, &end, TRUE);
    if (text == NULL) {
        return;
    }
    const size_t len = strlen(text);
    rebuild_u16_map(ed, text, len);

    scratch_analysis_free(&ed->analysis);
    const uint32_t opts = build_core_options(&ed->cfg);
    (void)scratch_core_analyze(text, len, opts, &ed->analysis);
    g_free(text);

    apply_analysis_tags(ed);
    apply_folds(ed);
    update_empty_hint(ed);

    if (gtk_revealer_get_reveal_child(GTK_REVEALER(ed->find_revealer)) != FALSE) {
        run_find_update(ed);
    }
    if (ed->ghost_area != NULL) {
        gtk_widget_queue_draw(ed->ghost_area);
    }
}

static void ensure_analysis_fresh(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (ed->analyze_timer_id != 0U) {
        scratch_editor_reanalyze_now(ed);
    }
}

static gboolean on_analyze_timeout(gpointer data) {
    scratch_editor_t *ed = (scratch_editor_t *)data;
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    ed->analyze_timer_id = 0U;
    scratch_editor_reanalyze_now(ed);
    return G_SOURCE_REMOVE;
}

static void schedule_reanalyze(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (ed->analyze_timer_id != 0U) {
        g_source_remove(ed->analyze_timer_id);
        ed->analyze_timer_id = 0U;
    }
    ed->analyze_timer_id = g_timeout_add(SCRATCH_ANALYZE_DEBOUNCE_MS, on_analyze_timeout, ed);
}

/* =========================== Ghost Pill & Fold Badge Cairo Overlay =========================== */

static void draw_rounded_rect(cairo_t *cr, double x, double y, double w, double h, double r) {
    assert(cr != NULL);
    assert(w >= 0.0 && h >= 0.0);

    const double rad = (r > h / 2.0) ? (h / 2.0) : r;
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + w - rad, y + rad, rad, -SCRATCH_PI / 2.0, 0.0);
    cairo_arc(cr, x + w - rad, y + h - rad, rad, 0.0, SCRATCH_PI / 2.0);
    cairo_arc(cr, x + rad, y + h - rad, rad, SCRATCH_PI / 2.0, SCRATCH_PI);
    cairo_arc(cr, x + rad, y + rad, rad, SCRATCH_PI, 1.5 * SCRATCH_PI);
    cairo_close_path(cr);
}

typedef struct {
    GdkRGBA bg;
    GdkRGBA border;
    GdkRGBA fg;
    GdkRGBA opaque_bg;
    int area_w;
} pill_style_t;

static void draw_pill(
    cairo_t *cr,
    PangoLayout *layout,
    const char *label,
    double px,
    double py,
    double line_h,
    const pill_style_t *st
) {
    assert(cr != NULL);
    assert(layout != NULL);
    assert(st != NULL);

    pango_layout_set_text(layout, label, -1);
    int tw = 0;
    int th = 0;
    pango_layout_get_pixel_size(layout, &tw, &th);

    const double pad_x = 7.0;
    const double pill_w = ceil((double)tw + (2.0 * pad_x));
    const double pill_h = ceil((double)th + 4.0);
    const bool clamped = (px + pill_w > (double)st->area_w - 8.0);
    if (clamped) {
        px = fmax(8.0, (double)st->area_w - pill_w - 8.0);
    }

    const double snap_x = floor(px);
    const double snap_y = floor(py + ((line_h - pill_h) * 0.5));

    if (clamped) {
        draw_rounded_rect(cr, snap_x, snap_y, pill_w, pill_h, 6.0);
        cairo_set_source_rgba(cr, (double)st->opaque_bg.red, (double)st->opaque_bg.green,
                              (double)st->opaque_bg.blue, 1.0);
        cairo_fill(cr);
    }

    draw_rounded_rect(cr, snap_x, snap_y, pill_w, pill_h, 6.0);
    cairo_set_source_rgba(cr, (double)st->bg.red, (double)st->bg.green,
                          (double)st->bg.blue, (double)st->bg.alpha);
    cairo_fill(cr);

    draw_rounded_rect(cr, snap_x + 0.5, snap_y + 0.5, pill_w - 1.0, pill_h - 1.0, 5.5);
    cairo_set_line_width(cr, 1.0);
    cairo_set_source_rgba(cr, (double)st->border.red, (double)st->border.green,
                          (double)st->border.blue, (double)st->border.alpha);
    cairo_stroke(cr);

    cairo_set_source_rgba(cr, (double)st->fg.red, (double)st->fg.green,
                          (double)st->fg.blue, (double)st->fg.alpha);
    cairo_move_to(cr, snap_x + pad_x, snap_y + 2.0);
    pango_cairo_show_layout(cr, layout);
}

static void draw_math_ghosts(
    const scratch_editor_t *ed,
    cairo_t *cr,
    PangoLayout *layout,
    int area_w,
    int area_h,
    uint32_t vis_top,
    uint32_t vis_bot
) {
    assert(ed != NULL);
    assert(cr != NULL);

    if (!ed->cfg.editor_inline_math || ed->analysis.ghosts == NULL) {
        return;
    }

    const pill_style_t st = {
        ed->ghost_colors.bg,
        ed->ghost_colors.border,
        ed->ghost_colors.fg,
        ed->ghost_colors.opaque_bg,
        area_w
    };

    PangoAttrList *attrs = pango_attr_list_new();
    pango_attr_list_insert(attrs, pango_attr_font_features_new("tnum=1, zero=1"));
    pango_layout_set_attributes(layout, attrs);

    const uint32_t limit = (ed->analysis.ghost_count < SCRATCH_MAX_GHOSTS_DRAWN)
        ? ed->analysis.ghost_count
        : SCRATCH_MAX_GHOSTS_DRAWN;
    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_math_ghost_t *g = &ed->analysis.ghosts[i];
        if (g->line < vis_top || g->line > vis_bot || g->result == NULL || g->result[0] == '\0') {
            continue;
        }
        const int end_off = map_u16_to_char(ed, g->utf16_offset + g->utf16_replace_len);
        GtkTextIter it;
        gtk_text_buffer_get_iter_at_offset(ed->buffer, &it, end_off);
        if (gtk_text_iter_has_tag(&it, ed->tag_folded) != FALSE) {
            continue;
        }

        GdkRectangle loc = {0};
        gtk_text_view_get_iter_location(GTK_TEXT_VIEW(ed->text_view), &it, &loc);
        int wx = 0;
        int wy = 0;
        gtk_text_view_buffer_to_window_coords(
            GTK_TEXT_VIEW(ed->text_view), GTK_TEXT_WINDOW_WIDGET,
            loc.x + loc.width, loc.y, &wx, &wy
        );
        if (wy + loc.height < 0 || wy > area_h || wx > area_w) {
            continue;
        }

        char text_buf[160];
        (void)snprintf(text_buf, sizeof(text_buf), g->is_approximate ? "≈ %s" : "%s", g->result);
        draw_pill(cr, layout, text_buf, (double)wx + 8.0, (double)wy, (double)loc.height, &st);
    }

    pango_layout_set_attributes(layout, NULL);
    pango_attr_list_unref(attrs);
}

static void draw_folded_badges(
    const scratch_editor_t *ed,
    cairo_t *cr,
    PangoLayout *layout,
    int area_w,
    int area_h,
    uint32_t vis_top,
    uint32_t vis_bot
) {
    assert(ed != NULL);
    assert(cr != NULL);

    if (!ed->cfg.editor_heading_folding || ed->folded_count == 0U || ed->analysis.headings == NULL) {
        return;
    }

    const pill_style_t st = {
        ed->fold_colors.bg,
        ed->fold_colors.border,
        ed->fold_colors.fg,
        ed->fold_colors.opaque_bg,
        area_w
    };

    const uint32_t limit = (ed->analysis.heading_count < SCRATCH_MAX_GHOSTS_DRAWN)
        ? ed->analysis.heading_count
        : SCRATCH_MAX_GHOSTS_DRAWN;
    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_heading_t *h = &ed->analysis.headings[i];
        if (h->line < vis_top || h->line > vis_bot ||
            h->subtree_utf16_len == 0U || !is_fingerprint_folded(ed, h->fingerprint)) {
            continue;
        }
        const int end_off = map_u16_to_char(ed, h->line_utf16_start + h->line_utf16_len);
        GtkTextIter it;
        gtk_text_buffer_get_iter_at_offset(ed->buffer, &it, end_off);
        GdkRectangle loc = {0};
        gtk_text_view_get_iter_location(GTK_TEXT_VIEW(ed->text_view), &it, &loc);
        int wx = 0;
        int wy = 0;
        gtk_text_view_buffer_to_window_coords(
            GTK_TEXT_VIEW(ed->text_view), GTK_TEXT_WINDOW_WIDGET,
            loc.x + loc.width, loc.y, &wx, &wy
        );
        if (wy + loc.height < 0 || wy > area_h || wx > area_w) {
            continue;
        }
        draw_pill(cr, layout, "…", (double)wx + 8.0, (double)wy, (double)loc.height, &st);
    }
}

static void on_ghost_area_draw(
    GtkDrawingArea *area,
    cairo_t *cr,
    int width,
    int height,
    gpointer user_data
) {
    (void)area;
    const scratch_editor_t *ed = (const scratch_editor_t *)user_data;
    assert(ed != NULL);
    assert(cr != NULL);

    if (ed->text_view == NULL || width <= 0 || height <= 0) {
        return;
    }

    GdkRectangle vis = {0};
    gtk_text_view_get_visible_rect(GTK_TEXT_VIEW(ed->text_view), &vis);
    if (vis.height <= 0) {
        return;
    }
    GtkTextIter top_it;
    GtkTextIter bot_it;
    gtk_text_view_get_line_at_y(GTK_TEXT_VIEW(ed->text_view), &top_it, vis.y, NULL);
    gtk_text_view_get_line_at_y(GTK_TEXT_VIEW(ed->text_view), &bot_it, vis.y + vis.height, NULL);
    const int top_l = gtk_text_iter_get_line(&top_it);
    const int bot_l = gtk_text_iter_get_line(&bot_it);
    const uint32_t vis_top = (top_l > 0) ? (uint32_t)top_l : 0U;
    const uint32_t vis_bot = (bot_l >= 0) ? ((uint32_t)bot_l + 1U) : 1U;

    PangoLayout *layout = pango_cairo_create_layout(cr);
    if (ed->pill_font_desc != NULL) {
        pango_layout_set_font_description(layout, ed->pill_font_desc);
    }

    draw_math_ghosts(ed, cr, layout, width, height, vis_top, vis_bot);
    draw_folded_badges(ed, cr, layout, width, height, vis_top, vis_bot);

    g_object_unref(layout);
}

static void on_scroll_changed(GtkAdjustment *adj, gpointer user_data) {
    (void)adj;
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (ed->ghost_area != NULL) {
        gtk_widget_queue_draw(ed->ghost_area);
    }
}

/* =========================== Interactive Editing =========================== */

static bool try_commit_math_ghost(scratch_editor_t *ed, bool append_newline) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (!ed->cfg.editor_inline_math) {
        return false;
    }
    ensure_analysis_fresh(ed);
    if (ed->analysis.ghosts == NULL) {
        return false;
    }

    GtkTextIter cursor;
    gtk_text_buffer_get_iter_at_mark(ed->buffer, &cursor, gtk_text_buffer_get_insert(ed->buffer));
    const uint32_t cur_line = (uint32_t)gtk_text_iter_get_line(&cursor);
    const int cur_off = gtk_text_iter_get_offset(&cursor);

    const uint32_t limit = (ed->analysis.ghost_count < SCRATCH_MAX_GHOSTS_DRAWN)
        ? ed->analysis.ghost_count
        : SCRATCH_MAX_GHOSTS_DRAWN;
    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_math_ghost_t *g = &ed->analysis.ghosts[i];
        if (g->line != cur_line || g->result == NULL || g->result[0] == '\0') {
            continue;
        }
        const int s_off = map_u16_to_char(ed, g->utf16_offset);
        const int e_off = map_u16_to_char(ed, g->utf16_offset + g->utf16_replace_len);
        if (cur_off < s_off || cur_off > e_off) {
            continue;
        }

        GtkTextIter s_it;
        GtkTextIter e_it;
        gtk_text_buffer_get_iter_at_offset(ed->buffer, &s_it, s_off);
        gtk_text_buffer_get_iter_at_offset(ed->buffer, &e_it, e_off);

        char commit_buf[192];
        (void)snprintf(
            commit_buf,
            sizeof(commit_buf),
            " %s%s",
            g->result,
            append_newline ? "\n" : ""
        );

        gtk_text_buffer_begin_user_action(ed->buffer);
        gtk_text_buffer_delete(ed->buffer, &s_it, &e_it);
        gtk_text_buffer_insert(ed->buffer, &s_it, commit_buf, -1);
        gtk_text_buffer_place_cursor(ed->buffer, &s_it);
        gtk_text_buffer_end_user_action(ed->buffer);
        return true;
    }
    return false;
}

static bool compute_smart_list_prefix(
    const char *line,
    scratch_format_mode_t fmt_mode,
    char *out_prefix,
    size_t out_cap,
    bool *is_empty_item
) {
    assert(line != NULL);
    assert(out_prefix != NULL);
    assert(is_empty_item != NULL);

    size_t indent = 0U;
    while (indent < 64U && (line[indent] == ' ' || line[indent] == '\t')) {
        indent++;
    }
    const char *p = line + indent;

    if ((strncmp(p, "- [ ] ", 6U) == 0) || (strncmp(p, "- [x] ", 6U) == 0) || (strncmp(p, "- [X] ", 6U) == 0)) {
        *is_empty_item = (p[6] == '\0');
        (void)snprintf(out_prefix, out_cap, "%.*s- [ ] ", (int)indent, line);
        return true;
    }
    const bool is_org_h1 = (fmt_mode == SCRATCH_FORMAT_ORG && indent == 0U && p[0] == '*');
    if (!is_org_h1 && (p[0] == '-' || p[0] == '*') && p[1] == ' ') {
        *is_empty_item = (p[2] == '\0');
        (void)snprintf(out_prefix, out_cap, "%.*s%c ", (int)indent, line, p[0]);
        return true;
    }

    size_t digits = 0U;
    unsigned long num = 0UL;
    while (digits < 6U && isdigit((unsigned char)p[digits]) != 0) {
        num = (num * 10UL) + (unsigned long)(p[digits] - '0');
        digits++;
    }
    if (digits > 0U && p[digits] == '.' && p[digits + 1U] == ' ') {
        *is_empty_item = (p[digits + 2U] == '\0');
        (void)snprintf(out_prefix, out_cap, "%.*s%lu. ", (int)indent, line, num + 1UL);
        return true;
    }
    return false;
}

static bool line_tail_is_blank(GtkTextBuffer *buf, const GtkTextIter *cursor) {
    assert(buf != NULL);
    assert(cursor != NULL);

    GtkTextIter line_end = *cursor;
    if (gtk_text_iter_ends_line(&line_end) == FALSE) {
        (void)gtk_text_iter_forward_to_line_end(&line_end);
    }
    char *after = gtk_text_buffer_get_text(buf, cursor, &line_end, FALSE);
    if (after == NULL) {
        return true;
    }
    bool blank = true;
    const size_t alen = strnlen(after, SCRATCH_MAX_LINE_SCAN);
    for (size_t i = 0U; i < alen; ++i) {
        if (after[i] != ' ' && after[i] != '\t' && after[i] != '\r') {
            blank = false;
            break;
        }
    }
    g_free(after);
    return blank;
}

static bool try_smart_enter(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (!ed->cfg.editor_smart_typing) {
        return false;
    }

    GtkTextIter cursor;
    gtk_text_buffer_get_iter_at_mark(ed->buffer, &cursor, gtk_text_buffer_get_insert(ed->buffer));
    GtkTextIter line_start = cursor;
    gtk_text_iter_set_line_offset(&line_start, 0);

    char *before = gtk_text_buffer_get_text(ed->buffer, &line_start, &cursor, FALSE);
    if (before == NULL) {
        return false;
    }

    char prefix[128];
    bool is_empty_item = false;
    const bool matched = compute_smart_list_prefix(
        before, ed->cfg.editor_format_mode, prefix, sizeof(prefix), &is_empty_item
    );
    g_free(before);
    if (!matched) {
        return false;
    }

    if (is_empty_item && !line_tail_is_blank(ed->buffer, &cursor)) {
        is_empty_item = false;
    }

    gtk_text_buffer_begin_user_action(ed->buffer);
    if (is_empty_item) {
        gtk_text_buffer_delete(ed->buffer, &line_start, &cursor);
    } else {
        char ins[140];
        (void)snprintf(ins, sizeof(ins), "\n%s", prefix);
        gtk_text_buffer_insert(ed->buffer, &cursor, ins, -1);
    }
    gtk_text_buffer_end_user_action(ed->buffer);
    return true;
}

static gboolean on_editor_key_pressed(
    GtkEventControllerKey *ctrl,
    guint keyval,
    guint keycode,
    GdkModifierType state,
    gpointer user_data
) {
    (void)ctrl;
    (void)keycode;
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    const unsigned int mods = (unsigned int)state &
        ((unsigned int)GDK_CONTROL_MASK | (unsigned int)GDK_ALT_MASK | (unsigned int)GDK_SUPER_MASK);
    if (mods != 0U) {
        return FALSE;
    }

    if (keyval == GDK_KEY_Tab) {
        return try_commit_math_ghost(ed, false) ? TRUE : FALSE;
    }
    if (keyval == GDK_KEY_Return || keyval == GDK_KEY_KP_Enter) {
        if (try_commit_math_ghost(ed, true)) {
            return TRUE;
        }
        return try_smart_enter(ed) ? TRUE : FALSE;
    }
    return FALSE;
}

static bool try_toggle_checkbox_at_offset(scratch_editor_t *ed, int click_off) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    ensure_analysis_fresh(ed);
    if (ed->analysis.checkboxes == NULL) {
        return false;
    }
    const uint32_t limit = (ed->analysis.checkbox_count < 5000U)
        ? ed->analysis.checkbox_count
        : 5000U;
    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_checkbox_t *cb = &ed->analysis.checkboxes[i];
        const int s_off = map_u16_to_char(ed, cb->utf16_start);
        const int e_off = map_u16_to_char(ed, cb->utf16_start + cb->utf16_len);
        if (click_off < s_off || click_off >= e_off) {
            continue;
        }
        const char *replacement = (cb->source == SCRATCH_CHECKBOX_ORG_TASK)
            ? (cb->checked ? "TODO" : "DONE")
            : (cb->checked ? "[ ]" : "[x]");

        GtkTextIter s_it;
        GtkTextIter e_it;
        gtk_text_buffer_get_iter_at_offset(ed->buffer, &s_it, s_off);
        gtk_text_buffer_get_iter_at_offset(ed->buffer, &e_it, e_off);
        gtk_text_buffer_begin_user_action(ed->buffer);
        gtk_text_buffer_delete(ed->buffer, &s_it, &e_it);
        gtk_text_buffer_insert(ed->buffer, &s_it, replacement, -1);
        gtk_text_buffer_end_user_action(ed->buffer);
        return true;
    }
    return false;
}

static bool try_toggle_heading_at_offset(scratch_editor_t *ed, int click_off) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (!ed->cfg.editor_heading_folding) {
        return false;
    }
    ensure_analysis_fresh(ed);
    if (ed->analysis.headings == NULL) {
        return false;
    }
    const uint32_t limit = (ed->analysis.heading_count < 5000U)
        ? ed->analysis.heading_count
        : 5000U;
    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_heading_t *h = &ed->analysis.headings[i];
        const int s_off = map_u16_to_char(ed, h->line_utf16_start);
        const int g_end = map_u16_to_char(ed, h->line_utf16_start + h->gutter_utf16_len);
        if (click_off >= s_off && click_off < g_end && h->subtree_utf16_len > 0U) {
            toggle_fingerprint_fold(ed, h->fingerprint);
            apply_folds(ed);
            if (ed->ghost_area != NULL) {
                gtk_widget_queue_draw(ed->ghost_area);
            }
            return true;
        }
    }
    return false;
}

static void on_editor_click_released(
    GtkGestureClick *gesture,
    int n_press,
    double x,
    double y,
    gpointer user_data
) {
    (void)gesture;
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    assert(ed->text_view != NULL);

    if (n_press != 1) {
        return;
    }
    if (gtk_text_buffer_get_has_selection(ed->buffer) != FALSE) {
        return;
    }
    int bx = 0;
    int by = 0;
    gtk_text_view_window_to_buffer_coords(
        GTK_TEXT_VIEW(ed->text_view),
        GTK_TEXT_WINDOW_WIDGET,
        (int)x,
        (int)y,
        &bx,
        &by
    );
    GtkTextIter it;
    if (gtk_text_view_get_iter_at_location(GTK_TEXT_VIEW(ed->text_view), &it, bx, by) == FALSE) {
        return;
    }
    const int off = gtk_text_iter_get_offset(&it);
    if (!try_toggle_checkbox_at_offset(ed, off)) {
        (void)try_toggle_heading_at_offset(ed, off);
    }
}

static void on_buffer_changed(GtkTextBuffer *buf, gpointer user_data) {
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    assert(buf == ed->buffer);
    (void)buf;

    update_empty_hint(ed);
    schedule_reanalyze(ed);

    if (ed->suppress_notify || ed->on_changed == NULL) {
        return;
    }
    ed->on_changed(ed->user_data);
}

/* =========================== Find & Occur Bar =========================== */

static void clear_search_highlights(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    GtkTextIter start;
    GtkTextIter end;
    gtk_text_buffer_get_bounds(ed->buffer, &start, &end);
    gtk_text_buffer_remove_tag(ed->buffer, ed->tag_search_match, &start, &end);
    gtk_text_buffer_remove_tag(ed->buffer, ed->tag_search_current, &start, &end);
}

static void highlight_current_search_match(scratch_editor_t *ed, bool scroll_to) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    char count_text[64];
    if (ed->search_match_count == 0U) {
        (void)snprintf(count_text, sizeof(count_text), "0/0");
        gtk_label_set_text(GTK_LABEL(ed->find_count_label), count_text);
        return;
    }

    if (ed->search_current_idx >= ed->search_match_count) {
        ed->search_current_idx = 0U;
    }
    (void)snprintf(
        count_text,
        sizeof(count_text),
        "%zu/%zu",
        ed->search_current_idx + 1U,
        ed->search_match_count
    );
    gtk_label_set_text(GTK_LABEL(ed->find_count_label), count_text);

    GtkTextIter s_it;
    GtkTextIter e_it;
    gtk_text_buffer_get_bounds(ed->buffer, &s_it, &e_it);
    gtk_text_buffer_remove_tag(ed->buffer, ed->tag_search_current, &s_it, &e_it);

    const search_span_t cur = ed->search_matches[ed->search_current_idx];
    gtk_text_buffer_get_iter_at_offset(ed->buffer, &s_it, cur.start_char);
    gtk_text_buffer_get_iter_at_offset(ed->buffer, &e_it, cur.end_char);
    gtk_text_buffer_apply_tag(ed->buffer, ed->tag_search_current, &s_it, &e_it);

    if (scroll_to) {
        gtk_text_buffer_place_cursor(ed->buffer, &s_it);
        gtk_text_view_scroll_to_iter(GTK_TEXT_VIEW(ed->text_view), &s_it, 0.15, FALSE, 0.0, 0.0);
    }
}

static void populate_occur_list(scratch_editor_t *ed, const char *text, size_t text_len, const char *query) {
    assert(ed != NULL);
    assert(ed->occur_list != NULL);

    GtkWidget *child = gtk_widget_get_first_child(ed->occur_list);
    size_t guard = 0U;
    while (child != NULL && guard < SCRATCH_MAX_OCCUR_UI_MATCHES + 16U) {
        GtkWidget *next = gtk_widget_get_next_sibling(child);
        gtk_list_box_remove(GTK_LIST_BOX(ed->occur_list), child);
        child = next;
        guard++;
    }
    ed->occur_match_count = 0U;

    const gboolean occur_on = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(ed->occur_toggle));
    if (occur_on == FALSE || query == NULL || query[0] == '\0') {
        gtk_revealer_set_reveal_child(GTK_REVEALER(ed->occur_revealer), FALSE);
        return;
    }

    (void)scratch_core_occur_filter(
        text,
        text_len,
        query,
        ed->occur_matches,
        SCRATCH_MAX_OCCUR_UI_MATCHES,
        &ed->occur_match_count
    );

    for (size_t i = 0U; i < ed->occur_match_count; ++i) {
        char row_text[SCRATCH_OCCUR_PREVIEW_MAX + 24U];
        (void)snprintf(
            row_text,
            sizeof(row_text),
            "%u:  %s",
            ed->occur_matches[i].line_number,
            ed->occur_matches[i].preview
        );
        GtkWidget *lbl = gtk_label_new(row_text);
        gtk_label_set_xalign(GTK_LABEL(lbl), 0.0F);
        gtk_label_set_ellipsize(GTK_LABEL(lbl), PANGO_ELLIPSIZE_END);
        gtk_widget_set_margin_start(lbl, 8);
        gtk_widget_set_margin_end(lbl, 8);
        gtk_widget_set_margin_top(lbl, 4);
        gtk_widget_set_margin_bottom(lbl, 4);
        gtk_list_box_append(GTK_LIST_BOX(ed->occur_list), lbl);
    }
    gtk_revealer_set_reveal_child(
        GTK_REVEALER(ed->occur_revealer),
        ed->occur_match_count > 0U ? TRUE : FALSE
    );
}

static void run_find_update(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    clear_search_highlights(ed);
    ed->search_match_count = 0U;

    const char *query = gtk_editable_get_text(GTK_EDITABLE(ed->find_entry));
    if (query == NULL || query[0] == '\0') {
        highlight_current_search_match(ed, false);
        populate_occur_list(ed, "", 0U, "");
        return;
    }

    GtkTextIter iter;
    GtkTextIter match_start;
    GtkTextIter match_end;
    gtk_text_buffer_get_start_iter(ed->buffer, &iter);

    while (ed->search_match_count < SCRATCH_MAX_SEARCH_MATCHES) {
        const gboolean found = gtk_text_iter_forward_search(
            &iter,
            query,
            GTK_TEXT_SEARCH_CASE_INSENSITIVE,
            &match_start,
            &match_end,
            NULL
        );
        if (found == FALSE) {
            break;
        }
        ed->search_matches[ed->search_match_count].start_char = gtk_text_iter_get_offset(&match_start);
        ed->search_matches[ed->search_match_count].end_char = gtk_text_iter_get_offset(&match_end);
        ed->search_match_count++;
        gtk_text_buffer_apply_tag(ed->buffer, ed->tag_search_match, &match_start, &match_end);
        iter = match_end;
    }

    highlight_current_search_match(ed, false);

    GtkTextIter b_start;
    GtkTextIter b_end;
    gtk_text_buffer_get_bounds(ed->buffer, &b_start, &b_end);
    char *full = gtk_text_buffer_get_text(ed->buffer, &b_start, &b_end, TRUE);
    if (full != NULL) {
        populate_occur_list(ed, full, strlen(full), query);
        g_free(full);
    }
}

static void step_search_match(scratch_editor_t *ed, bool forward) {
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    if (ed->search_match_count == 0U) {
        return;
    }
    if (forward) {
        ed->search_current_idx = (ed->search_current_idx + 1U) % ed->search_match_count;
    } else {
        ed->search_current_idx = (ed->search_current_idx == 0U)
            ? (ed->search_match_count - 1U)
            : (ed->search_current_idx - 1U);
    }
    highlight_current_search_match(ed, true);
}

static void on_find_changed(GtkSearchEntry *entry, gpointer user_data) {
    (void)entry;
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    assert(ed->find_entry != NULL);

    ed->search_current_idx = 0U;
    run_find_update(ed);
}

static void on_find_next_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    step_search_match((scratch_editor_t *)user_data, true);
}

static void on_find_prev_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    step_search_match((scratch_editor_t *)user_data, false);
}

static void on_occur_toggled(GtkToggleButton *btn, gpointer user_data) {
    (void)btn;
    run_find_update((scratch_editor_t *)user_data);
}

static void on_find_close_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    (void)scratch_editor_dismiss_overlays((scratch_editor_t *)user_data);
}

static gboolean on_find_key_pressed(
    GtkEventControllerKey *ctrl,
    guint keyval,
    guint keycode,
    GdkModifierType state,
    gpointer user_data
) {
    (void)ctrl;
    (void)keycode;
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    assert(ed->find_entry != NULL);

    if (keyval == GDK_KEY_Return || keyval == GDK_KEY_KP_Enter) {
        const bool shift = (((unsigned int)state & (unsigned int)GDK_SHIFT_MASK) != 0U);
        step_search_match(ed, !shift);
        return TRUE;
    }
    if (keyval == GDK_KEY_Escape) {
        (void)scratch_editor_dismiss_overlays(ed);
        return TRUE;
    }
    return FALSE;
}

static void on_occur_row_activated(GtkListBox *box, GtkListBoxRow *row, gpointer user_data) {
    (void)box;
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    if (row == NULL) {
        return;
    }
    const int idx = gtk_list_box_row_get_index(row);
    if (idx < 0 || (size_t)idx >= ed->occur_match_count) {
        return;
    }
    const uint32_t line_1 = ed->occur_matches[(size_t)idx].line_number;
    const int line_0 = (line_1 > 0U) ? (int)(line_1 - 1U) : 0;

    GtkTextIter it;
    gtk_text_buffer_get_iter_at_line(ed->buffer, &it, line_0);
    gtk_text_buffer_place_cursor(ed->buffer, &it);
    gtk_text_view_scroll_to_iter(GTK_TEXT_VIEW(ed->text_view), &it, 0.15, FALSE, 0.0, 0.0);
    gtk_widget_grab_focus(ed->text_view);
}

static GtkWidget *make_find_icon_btn(
    const char *icon_name,
    const char *tooltip,
    const char *a11y_label,
    GCallback callback,
    scratch_editor_t *ed
) {
    assert(icon_name != NULL);
    assert(a11y_label != NULL);
    assert(ed != NULL);

    GtkWidget *btn = gtk_button_new_from_icon_name(icon_name);
    gtk_widget_add_css_class(btn, "flat");
    gtk_widget_set_tooltip_text(btn, tooltip);
    gtk_accessible_update_property(
        GTK_ACCESSIBLE(btn),
        GTK_ACCESSIBLE_PROPERTY_LABEL,
        a11y_label,
        -1
    );
    g_signal_connect(btn, "clicked", callback, ed);
    return btn;
}

static GtkWidget *build_find_toolbar_row(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->root_box != NULL);

    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    ed->find_entry = gtk_search_entry_new();
    gtk_widget_set_hexpand(ed->find_entry, TRUE);
    g_object_set(ed->find_entry, "placeholder-text", "Find in *scratch*…", NULL);
    g_signal_connect(ed->find_entry, "search-changed", G_CALLBACK(on_find_changed), ed);

    GtkEventController *fkey = gtk_event_controller_key_new();
    g_signal_connect(fkey, "key-pressed", G_CALLBACK(on_find_key_pressed), ed);
    gtk_widget_add_controller(ed->find_entry, fkey);

    ed->find_count_label = gtk_label_new("0/0");
    gtk_widget_add_css_class(ed->find_count_label, "dim-label");
    gtk_widget_add_css_class(ed->find_count_label, "numeric");

    GtkWidget *prev_btn = make_find_icon_btn(
        "go-up-symbolic", "Previous Match (Shift+Enter)", "Previous match",
        G_CALLBACK(on_find_prev_clicked), ed
    );
    GtkWidget *next_btn = make_find_icon_btn(
        "go-down-symbolic", "Next Match (Enter)", "Next match",
        G_CALLBACK(on_find_next_clicked), ed
    );

    ed->occur_toggle = gtk_toggle_button_new_with_label("Occur");
    gtk_widget_add_css_class(ed->occur_toggle, "flat");
    gtk_widget_set_tooltip_text(ed->occur_toggle, "List all matching lines");
    g_signal_connect(ed->occur_toggle, "toggled", G_CALLBACK(on_occur_toggled), ed);

    GtkWidget *close_btn = make_find_icon_btn(
        "window-close-symbolic", "Close Find Bar (Esc)", "Close find bar",
        G_CALLBACK(on_find_close_clicked), ed
    );

    gtk_box_append(GTK_BOX(row), ed->find_entry);
    gtk_box_append(GTK_BOX(row), ed->find_count_label);
    gtk_box_append(GTK_BOX(row), prev_btn);
    gtk_box_append(GTK_BOX(row), next_btn);
    gtk_box_append(GTK_BOX(row), ed->occur_toggle);
    gtk_box_append(GTK_BOX(row), close_btn);
    return row;
}

static void build_find_bar(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->root_box != NULL);

    ed->find_revealer = gtk_revealer_new();
    gtk_revealer_set_transition_type(GTK_REVEALER(ed->find_revealer), GTK_REVEALER_TRANSITION_TYPE_SLIDE_DOWN);
    gtk_revealer_set_reveal_child(GTK_REVEALER(ed->find_revealer), FALSE);

    GtkWidget *outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_add_css_class(outer, "scratch-find-bar");
    gtk_widget_set_margin_start(outer, 10);
    gtk_widget_set_margin_end(outer, 10);
    gtk_widget_set_margin_top(outer, 6);
    gtk_widget_set_margin_bottom(outer, 6);

    GtkWidget *row = build_find_toolbar_row(ed);

    ed->occur_revealer = gtk_revealer_new();
    gtk_revealer_set_reveal_child(GTK_REVEALER(ed->occur_revealer), FALSE);
    GtkWidget *osc = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(osc), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(osc), 160);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(osc), TRUE);

    ed->occur_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(ed->occur_list), GTK_SELECTION_SINGLE);
    g_signal_connect(ed->occur_list, "row-activated", G_CALLBACK(on_occur_row_activated), ed);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(osc), ed->occur_list);
    gtk_revealer_set_child(GTK_REVEALER(ed->occur_revealer), osc);

    gtk_box_append(GTK_BOX(outer), row);
    gtk_box_append(GTK_BOX(outer), ed->occur_revealer);
    gtk_revealer_set_child(GTK_REVEALER(ed->find_revealer), outer);
    gtk_box_append(GTK_BOX(ed->root_box), ed->find_revealer);
}

/* =========================== Jump to Heading Popover =========================== */

static void on_jump_row_activated(GtkListBox *box, GtkListBoxRow *row, gpointer user_data) {
    (void)box;
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    if (row == NULL) {
        return;
    }
    const gpointer line_ptr = g_object_get_data(G_OBJECT(row), "scratch-line");
    const int line = GPOINTER_TO_INT(line_ptr);

    if (ed->jump_popover != NULL) {
        gtk_popover_popdown(GTK_POPOVER(ed->jump_popover));
    }
    GtkTextIter it;
    gtk_text_buffer_get_iter_at_line(ed->buffer, &it, line);
    gtk_text_buffer_place_cursor(ed->buffer, &it);
    gtk_text_view_scroll_to_iter(GTK_TEXT_VIEW(ed->text_view), &it, 0.15, FALSE, 0.0, 0.0);
    gtk_widget_grab_focus(ed->text_view);
}

static void extract_heading_title(
    const scratch_editor_t *ed,
    const scratch_heading_t *h,
    char *out,
    size_t out_cap
) {
    assert(ed != NULL);
    assert(h != NULL);
    assert(out != NULL);

    const int s_off = map_u16_to_char(ed, h->title_utf16_start);
    const int e_off = map_u16_to_char(ed, h->line_utf16_start + h->line_utf16_len);
    GtkTextIter s_it;
    GtkTextIter e_it;
    gtk_text_buffer_get_iter_at_offset(ed->buffer, &s_it, s_off);
    gtk_text_buffer_get_iter_at_offset(ed->buffer, &e_it, e_off);
    char *raw = gtk_text_buffer_get_text(ed->buffer, &s_it, &e_it, TRUE);
    if (raw != NULL) {
        (void)snprintf(out, out_cap, "%s", raw);
        g_free(raw);
    } else {
        (void)snprintf(out, out_cap, "Line %u", h->line + 1U);
    }
}

static void populate_jump_heading_rows(scratch_editor_t *ed, GtkWidget *list, uint32_t limit) {
    assert(ed != NULL);
    assert(list != NULL);

    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_heading_t *h = &ed->analysis.headings[i];
        char title[128];
        extract_heading_title(ed, h, title, sizeof(title));
        GtkWidget *lbl = gtk_label_new(title);
        gtk_label_set_xalign(GTK_LABEL(lbl), 0.0F);
        gtk_label_set_ellipsize(GTK_LABEL(lbl), PANGO_ELLIPSIZE_END);
        const int indent = (h->level > 1U) ? ((int)(h->level - 1U) * 14) : 0;
        gtk_widget_set_margin_start(lbl, 8 + indent);
        gtk_widget_set_margin_end(lbl, 8);
        gtk_widget_set_margin_top(lbl, 5);
        gtk_widget_set_margin_bottom(lbl, 5);

        GtkWidget *row = gtk_list_box_row_new();
        gtk_list_box_row_set_child(GTK_LIST_BOX_ROW(row), lbl);
        g_object_set_data(G_OBJECT(row), "scratch-line", GINT_TO_POINTER((int)h->line));
        gtk_list_box_append(GTK_LIST_BOX(list), row);
    }
}

static void position_jump_popover(scratch_editor_t *ed, GtkWidget *relative_to) {
    assert(ed != NULL);
    assert(ed->jump_popover != NULL);

    GdkRectangle rect = { 0, 0, 1, 1 };
    graphene_rect_t bounds;
    if (relative_to != NULL &&
        gtk_widget_compute_bounds(relative_to, ed->root_box, &bounds) != FALSE) {
        rect.x = (int)floorf(bounds.origin.x);
        rect.y = (bounds.origin.y < 0.0F) ? 0 : (int)floorf(bounds.origin.y);
        rect.width = (int)ceilf(fmaxf(1.0F, bounds.size.width));
        rect.height = (bounds.origin.y < 0.0F) ? 1 : (int)ceilf(fmaxf(1.0F, bounds.size.height));
    } else {
        const int root_w = gtk_widget_get_width(ed->root_box);
        rect.x = (root_w > 24) ? (root_w - 24) : 0;
        rect.y = 0;
        rect.width = 1;
        rect.height = 1;
    }
    gtk_popover_set_pointing_to(GTK_POPOVER(ed->jump_popover), &rect);
}

void scratch_editor_show_jump_popover(scratch_editor_t *ed, GtkWidget *relative_to) {
    if (ed == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(ed->root_box != NULL);

    ensure_analysis_fresh(ed);

    if (ed->jump_popover != NULL) {
        if (gtk_widget_get_parent(ed->jump_popover) != NULL) {
            gtk_widget_unparent(ed->jump_popover);
        }
        ed->jump_popover = NULL;
    }

    ed->jump_popover = gtk_popover_new();
    gtk_widget_set_parent(ed->jump_popover, ed->root_box);
    gtk_widget_set_size_request(ed->jump_popover, 280, -1);
    position_jump_popover(ed, relative_to);

    const uint32_t limit = (ed->analysis.heading_count < 256U) ? ed->analysis.heading_count : 256U;
    if (limit == 0U || ed->analysis.headings == NULL) {
        GtkWidget *empty_lbl = gtk_label_new("No headings in buffer");
        gtk_widget_add_css_class(empty_lbl, "dim-label");
        gtk_widget_set_margin_top(empty_lbl, 12);
        gtk_widget_set_margin_bottom(empty_lbl, 12);
        gtk_widget_set_margin_start(empty_lbl, 12);
        gtk_widget_set_margin_end(empty_lbl, 12);
        gtk_popover_set_child(GTK_POPOVER(ed->jump_popover), empty_lbl);
        gtk_popover_popup(GTK_POPOVER(ed->jump_popover));
        return;
    }

    GtkWidget *sc = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sc), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(sc), 300);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(sc), TRUE);

    GtkWidget *list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(list), GTK_SELECTION_SINGLE);
    g_signal_connect(list, "row-activated", G_CALLBACK(on_jump_row_activated), ed);
    populate_jump_heading_rows(ed, list, limit);

    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sc), list);
    gtk_popover_set_child(GTK_POPOVER(ed->jump_popover), sc);
    gtk_popover_popup(GTK_POPOVER(ed->jump_popover));
}

/* =========================== Public API =========================== */

static void on_root_box_destroy(GtkWidget *widget, gpointer user_data) {
    (void)widget;
    scratch_editor_t *ed = (scratch_editor_t *)user_data;
    assert(ed != NULL);
    assert(ed->folded_count <= SCRATCH_MAX_FOLDED_HEADINGS);

    if (ed->ghost_area != NULL) {
        gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(ed->ghost_area), NULL, NULL, NULL);
        ed->ghost_area = NULL;
    }
    if (ed->jump_popover != NULL) {
        if (gtk_widget_get_parent(ed->jump_popover) != NULL) {
            gtk_widget_unparent(ed->jump_popover);
        }
        ed->jump_popover = NULL;
    }
}

static void build_editor_overlays(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->overlay != NULL);

    ed->ghost_area = gtk_drawing_area_new();
    gtk_widget_set_can_target(ed->ghost_area, FALSE);
    gtk_widget_set_hexpand(ed->ghost_area, TRUE);
    gtk_widget_set_vexpand(ed->ghost_area, TRUE);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(ed->ghost_area), on_ghost_area_draw, ed, NULL);
    gtk_overlay_add_overlay(GTK_OVERLAY(ed->overlay), ed->ghost_area);

    ed->empty_hint_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_can_target(ed->empty_hint_box, FALSE);
    gtk_widget_set_halign(ed->empty_hint_box, GTK_ALIGN_START);
    gtk_widget_set_valign(ed->empty_hint_box, GTK_ALIGN_START);
    gtk_widget_set_margin_start(ed->empty_hint_box, 18);
    gtk_widget_set_margin_top(ed->empty_hint_box, 12);

    GtkWidget *main_hint = gtk_label_new(";; This is a persistent scratch buffer");
    gtk_label_set_xalign(GTK_LABEL(main_hint), 0.0F);
    gtk_widget_add_css_class(main_hint, "scratch-empty-hint");

    ed->empty_sub_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(ed->empty_sub_label), 0.0F);
    gtk_widget_add_css_class(ed->empty_sub_label, "scratch-empty-sub");

    gtk_box_append(GTK_BOX(ed->empty_hint_box), main_hint);
    gtk_box_append(GTK_BOX(ed->empty_hint_box), ed->empty_sub_label);
    gtk_overlay_add_overlay(GTK_OVERLAY(ed->overlay), ed->empty_hint_box);
}

static void build_editor_canvas(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->root_box != NULL);

    ed->overlay = gtk_overlay_new();
    gtk_widget_set_vexpand(ed->overlay, TRUE);
    gtk_widget_set_hexpand(ed->overlay, TRUE);

    ed->scrolled = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(ed->scrolled), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(ed->scrolled, TRUE);
    gtk_widget_set_hexpand(ed->scrolled, TRUE);

    ed->text_view = gtk_text_view_new();
    gtk_widget_add_css_class(ed->text_view, "scratch-editor");
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(ed->text_view), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(ed->text_view), TRUE);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(ed->text_view), 16);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(ed->text_view), 16);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(ed->text_view), 12);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(ed->text_view), 16);

    ed->buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(ed->text_view));
    create_span_tags(ed);
    g_signal_connect(ed->buffer, "changed", G_CALLBACK(on_buffer_changed), ed);

    GtkEventController *key_ctrl = gtk_event_controller_key_new();
    g_signal_connect(key_ctrl, "key-pressed", G_CALLBACK(on_editor_key_pressed), ed);
    gtk_widget_add_controller(ed->text_view, key_ctrl);

    GtkGesture *click = gtk_gesture_click_new();
    gtk_gesture_single_set_button(GTK_GESTURE_SINGLE(click), GDK_BUTTON_PRIMARY);
    g_signal_connect(click, "released", G_CALLBACK(on_editor_click_released), ed);
    gtk_widget_add_controller(ed->text_view, GTK_EVENT_CONTROLLER(click));

    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(ed->scrolled), ed->text_view);
    gtk_overlay_set_child(GTK_OVERLAY(ed->overlay), ed->scrolled);

    GtkAdjustment *vadj = gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(ed->scrolled));
    GtkAdjustment *hadj = gtk_scrolled_window_get_hadjustment(GTK_SCROLLED_WINDOW(ed->scrolled));
    g_signal_connect(vadj, "value-changed", G_CALLBACK(on_scroll_changed), ed);
    g_signal_connect(hadj, "value-changed", G_CALLBACK(on_scroll_changed), ed);

    build_editor_overlays(ed);
    gtk_box_append(GTK_BOX(ed->root_box), ed->overlay);
}

scratch_editor_t *scratch_editor_new(
    const scratch_config_t *cfg,
    const scratch_palette_t *palette,
    scratch_editor_changed_fn on_changed,
    void *user_data
) {
    if (cfg == NULL || palette == NULL) {
        return NULL;
    }
    assert(cfg != NULL);
    assert(palette != NULL);

    scratch_editor_t *ed = (scratch_editor_t *)calloc(1U, sizeof(*ed));
    if (ed == NULL) {
        return NULL;
    }

    ed->cfg = *cfg;
    ed->palette = *palette;
    ed->on_changed = on_changed;
    ed->user_data = user_data;

    ed->root_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_vexpand(ed->root_box, TRUE);
    gtk_widget_set_hexpand(ed->root_box, TRUE);
    g_signal_connect(ed->root_box, "destroy", G_CALLBACK(on_root_box_destroy), ed);

    build_find_bar(ed);
    build_editor_canvas(ed);
    rebuild_pill_font_desc(ed);
    scratch_editor_set_animate(ed, cfg->theme_animate);
    scratch_editor_apply_theme(ed, palette);
    update_empty_hint(ed);

    return ed;
}

void scratch_editor_destroy(scratch_editor_t *ed) {
    if (ed == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(ed->folded_count <= SCRATCH_MAX_FOLDED_HEADINGS);

    if (ed->analyze_timer_id != 0U) {
        g_source_remove(ed->analyze_timer_id);
        ed->analyze_timer_id = 0U;
    }
    if (ed->ghost_area != NULL) {
        gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(ed->ghost_area), NULL, NULL, NULL);
        ed->ghost_area = NULL;
    }
    if (ed->jump_popover != NULL) {
        if (gtk_widget_get_parent(ed->jump_popover) != NULL) {
            gtk_widget_unparent(ed->jump_popover);
        }
        ed->jump_popover = NULL;
    }
    if (ed->pill_font_desc != NULL) {
        pango_font_description_free(ed->pill_font_desc);
        ed->pill_font_desc = NULL;
    }
    scratch_analysis_free(&ed->analysis);
    free(ed->u16_to_char);
    ed->u16_to_char = NULL;
    free(ed);
}

GtkWidget *scratch_editor_get_widget(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->root_box != NULL);
    return ed->root_box;
}

GtkWidget *scratch_editor_get_text_view(scratch_editor_t *ed) {
    assert(ed != NULL);
    assert(ed->text_view != NULL);
    return ed->text_view;
}

void scratch_editor_set_text(
    scratch_editor_t *ed,
    const char *text,
    size_t len,
    bool notify_changed
) {
    if (ed == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    GtkTextIter cur_it;
    gtk_text_buffer_get_iter_at_mark(ed->buffer, &cur_it, gtk_text_buffer_get_insert(ed->buffer));
    const int saved_cursor = gtk_text_iter_get_offset(&cur_it);

    GtkAdjustment *vadj = gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(ed->scrolled));
    GtkAdjustment *hadj = gtk_scrolled_window_get_hadjustment(GTK_SCROLLED_WINDOW(ed->scrolled));
    const double saved_v = (vadj != NULL) ? gtk_adjustment_get_value(vadj) : 0.0;
    const double saved_h = (hadj != NULL) ? gtk_adjustment_get_value(hadj) : 0.0;

    const bool prev_suppress = ed->suppress_notify;
    ed->suppress_notify = !notify_changed;
    if (text != NULL && len > 0U) {
        gtk_text_buffer_set_text(ed->buffer, text, (int)len);
    } else {
        gtk_text_buffer_set_text(ed->buffer, "", 0);
    }
    ed->suppress_notify = prev_suppress;

    const int new_chars = gtk_text_buffer_get_char_count(ed->buffer);
    const int clamped_cursor = (saved_cursor < 0) ? 0
        : ((saved_cursor > new_chars) ? new_chars : saved_cursor);
    GtkTextIter restore_it;
    gtk_text_buffer_get_iter_at_offset(ed->buffer, &restore_it, clamped_cursor);
    gtk_text_buffer_place_cursor(ed->buffer, &restore_it);

    scratch_editor_reanalyze_now(ed);

    if (vadj != NULL) {
        const double vmin = gtk_adjustment_get_lower(vadj);
        const double vmax = fmax(vmin, gtk_adjustment_get_upper(vadj) - gtk_adjustment_get_page_size(vadj));
        gtk_adjustment_set_value(vadj, fmin(fmax(saved_v, vmin), vmax));
    }
    if (hadj != NULL) {
        const double hmin = gtk_adjustment_get_lower(hadj);
        const double hmax = fmax(hmin, gtk_adjustment_get_upper(hadj) - gtk_adjustment_get_page_size(hadj));
        gtk_adjustment_set_value(hadj, fmin(fmax(saved_h, hmin), hmax));
    }
}

char *scratch_editor_dup_text(scratch_editor_t *ed, size_t *out_len) {
    if (ed == NULL) {
        return NULL;
    }
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    GtkTextIter start;
    GtkTextIter end;
    gtk_text_buffer_get_bounds(ed->buffer, &start, &end);
    char *gtext = gtk_text_buffer_get_text(ed->buffer, &start, &end, TRUE);
    if (gtext == NULL) {
        return NULL;
    }
    const size_t len = strlen(gtext);
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        g_free(gtext);
        return NULL;
    }
    memcpy(copy, gtext, len + 1U);
    g_free(gtext);
    if (out_len != NULL) {
        *out_len = len;
    }
    return copy;
}

void scratch_editor_apply_theme(
    scratch_editor_t *ed,
    const scratch_palette_t *palette
) {
    if (ed == NULL || palette == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(palette != NULL);

    ed->palette = *palette;
    style_markdown_tags(ed, palette);
    style_org_and_math_tags(ed, palette);
    cache_pill_colors(ed, palette);

    set_tag_rgba(ed->tag_search_match, "background-rgba", palette->ghost_bg);
    set_tag_rgba(ed->tag_search_current, "background-rgba", palette->accent);
    set_tag_rgba(ed->tag_search_current, "foreground-rgba", palette->bg_canvas);

    if (ed->ghost_area != NULL) {
        gtk_widget_queue_draw(ed->ghost_area);
    }
}

void scratch_editor_set_animate(scratch_editor_t *ed, bool animate) {
    if (ed == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(ed->find_revealer != NULL);
    assert(ed->occur_revealer != NULL);

    const GtkRevealerTransitionType ttype = animate
        ? GTK_REVEALER_TRANSITION_TYPE_SLIDE_DOWN
        : GTK_REVEALER_TRANSITION_TYPE_NONE;
    const guint dur = animate ? 140U : 0U;

    gtk_revealer_set_transition_type(GTK_REVEALER(ed->find_revealer), ttype);
    gtk_revealer_set_transition_duration(GTK_REVEALER(ed->find_revealer), dur);
    gtk_revealer_set_transition_type(GTK_REVEALER(ed->occur_revealer), ttype);
    gtk_revealer_set_transition_duration(GTK_REVEALER(ed->occur_revealer), dur);
}

void scratch_editor_apply_config(
    scratch_editor_t *ed,
    const scratch_config_t *cfg
) {
    if (ed == NULL || cfg == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(cfg != NULL);

    ed->cfg = *cfg;
    rebuild_pill_font_desc(ed);
    if (!ed->cfg.editor_heading_folding) {
        ed->folded_count = 0U;
    }
    scratch_editor_reanalyze_now(ed);
}

void scratch_editor_show_find(scratch_editor_t *ed, bool occur_mode) {
    if (ed == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(ed->find_revealer != NULL);

    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(ed->occur_toggle), occur_mode ? TRUE : FALSE);
    gtk_revealer_set_reveal_child(GTK_REVEALER(ed->find_revealer), TRUE);
    gtk_widget_grab_focus(ed->find_entry);
    gtk_editable_select_region(GTK_EDITABLE(ed->find_entry), 0, -1);
    run_find_update(ed);
}

bool scratch_editor_dismiss_overlays(scratch_editor_t *ed) {
    if (ed == NULL) {
        return false;
    }
    assert(ed != NULL);
    assert(ed->find_revealer != NULL);

    bool dismissed = false;
    if (ed->jump_popover != NULL && gtk_widget_get_visible(ed->jump_popover) != FALSE) {
        gtk_popover_popdown(GTK_POPOVER(ed->jump_popover));
        dismissed = true;
    }
    if (gtk_revealer_get_reveal_child(GTK_REVEALER(ed->find_revealer)) != FALSE) {
        gtk_revealer_set_reveal_child(GTK_REVEALER(ed->find_revealer), FALSE);
        gtk_revealer_set_reveal_child(GTK_REVEALER(ed->occur_revealer), FALSE);
        clear_search_highlights(ed);
        gtk_widget_grab_focus(ed->text_view);
        dismissed = true;
    }
    return dismissed;
}

void scratch_editor_toggle_fold_at_cursor(scratch_editor_t *ed) {
    if (ed == NULL || !ed->cfg.editor_heading_folding) {
        return;
    }
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    ensure_analysis_fresh(ed);
    if (ed->analysis.headings == NULL) {
        return;
    }

    GtkTextIter cursor;
    gtk_text_buffer_get_iter_at_mark(ed->buffer, &cursor, gtk_text_buffer_get_insert(ed->buffer));
    const uint32_t cur_line = (uint32_t)gtk_text_iter_get_line(&cursor);

    const scratch_heading_t *best = NULL;
    const uint32_t limit = (ed->analysis.heading_count < 5000U)
        ? ed->analysis.heading_count
        : 5000U;
    for (uint32_t i = 0U; i < limit; ++i) {
        const scratch_heading_t *h = &ed->analysis.headings[i];
        if (h->subtree_utf16_len > 0U && h->line <= cur_line && cur_line <= h->subtree_end_line) {
            best = h;
        }
    }
    if (best != NULL) {
        toggle_fingerprint_fold(ed, best->fingerprint);
        if (is_fingerprint_folded(ed, best->fingerprint) && cur_line > best->line) {
            GtkTextIter head_it;
            gtk_text_buffer_get_iter_at_line(ed->buffer, &head_it, (int)best->line);
            gtk_text_buffer_place_cursor(ed->buffer, &head_it);
        }
        apply_folds(ed);
        if (ed->ghost_area != NULL) {
            gtk_widget_queue_draw(ed->ghost_area);
        }
    }
}

void scratch_editor_fold_all(scratch_editor_t *ed, bool fold) {
    if (ed == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(ed->buffer != NULL);

    ensure_analysis_fresh(ed);
    ed->folded_count = 0U;
    if (fold && ed->cfg.editor_heading_folding && ed->analysis.headings != NULL) {
        const uint32_t limit = (ed->analysis.heading_count < SCRATCH_MAX_FOLDED_HEADINGS)
            ? ed->analysis.heading_count
            : SCRATCH_MAX_FOLDED_HEADINGS;
        for (uint32_t i = 0U; i < limit; ++i) {
            const scratch_heading_t *h = &ed->analysis.headings[i];
            if (h->subtree_utf16_len > 0U && h->fingerprint != NULL && h->fingerprint[0] != '\0') {
                (void)snprintf(ed->folded_fps[ed->folded_count], SCRATCH_FP_MAX, "%s", h->fingerprint);
                ed->folded_count++;
            }
        }
    }
    apply_folds(ed);
    if (ed->ghost_area != NULL) {
        gtk_widget_queue_draw(ed->ghost_area);
    }
}

void scratch_editor_focus(scratch_editor_t *ed) {
    if (ed == NULL) {
        return;
    }
    assert(ed != NULL);
    assert(ed->text_view != NULL);
    gtk_widget_grab_focus(ed->text_view);
}
