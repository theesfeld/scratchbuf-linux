/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file themes.c
 * @brief WCAG 2.2 AA semantic palette tables (iOS parity) and GTK4 CSS generator.
 */

#include "themes.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    bool is_dark;
    uint32_t bg_canvas;
    uint32_t bg_elevated;
    uint32_t bg_code_pill;
    uint32_t border_rgb;
    uint32_t fg_primary;
    uint32_t fg_secondary;
    uint32_t fg_secondary_hc;
    uint32_t fg_syntax_dim;
    uint32_t accent;
    uint32_t accent_hc;
    uint32_t ghost_fg;
    uint32_t ghost_fg_hc;
} theme_base_spec_t;

static void format_hex(char out[8], uint32_t rgb) {
    assert(out != NULL);
    assert(rgb <= 0xFFFFFFU);
    (void)snprintf(
        out,
        8U,
        "#%02X%02X%02X",
        (unsigned int)((rgb >> 16U) & 0xFFU),
        (unsigned int)((rgb >> 8U) & 0xFFU),
        (unsigned int)(rgb & 0xFFU)
    );
}

static void format_rgba(char out[32], uint32_t rgb, const char *alpha_str) {
    assert(out != NULL);
    assert(alpha_str != NULL);
    (void)snprintf(
        out,
        32U,
        "rgba(%u, %u, %u, %s)",
        (unsigned int)((rgb >> 16U) & 0xFFU),
        (unsigned int)((rgb >> 8U) & 0xFFU),
        (unsigned int)(rgb & 0xFFU),
        alpha_str
    );
}

static theme_base_spec_t get_base_spec(scratch_theme_preset_t effective) {
    assert(effective >= SCRATCH_THEME_DAYLIGHT);
    assert(effective <= SCRATCH_THEME_NORD);

    if (effective == SCRATCH_THEME_DAYLIGHT) {
        const theme_base_spec_t daylight = {
            false,
            0xFAF9F5U, 0xF1EFE8U, 0xEAE6DCU, 0xD6D3CBU,
            0x1C1D22U, 0x4E5260U, 0x1C1D22U, 0x575B6BU,
            0x1D4ED8U, 0x153BA8U, 0x8A4300U, 0x6E3500U
        };
        return daylight;
    }
    if (effective == SCRATCH_THEME_GRUVBOX) {
        const theme_base_spec_t gruvbox = {
            true,
            0x282828U, 0x32302FU, 0x3C3836U, 0x504945U,
            0xEBDBB2U, 0xC9BA9EU, 0xEBDBB2U, 0xAE9F8EU,
            0x9AC1B2U, 0xB8DDD0U, 0xFBBF24U, 0xFBBF24U
        };
        return gruvbox;
    }
    if (effective == SCRATCH_THEME_NORD) {
        const theme_base_spec_t nord = {
            true,
            0x2E3440U, 0x353C4AU, 0x3B4252U, 0x4C566AU,
            0xECEFF4U, 0xD8DEE9U, 0xECEFF4U, 0xA8B5C9U,
            0x98D2E3U, 0xB9E6F4U, 0xFBBF24U, 0xFBBF24U
        };
        return nord;
    }

    const theme_base_spec_t tokyo = {
        true,
        0x16161EU, 0x1F202EU, 0x24283BU, 0x3B4261U,
        0xE4E8F5U, 0xA6AEC7U, 0xE4E8F5U, 0x8E97B4U,
        0x82AAFFU, 0xA8C5FFU, 0xFBBF24U, 0xFBBF24U
    };
    return tokyo;
}

static void populate_semantic_accents(scratch_palette_t *out, bool dark, bool hc) {
    assert(out != NULL);
    assert(out->is_dark == dark);
    _Static_assert(sizeof(out->link) == 8U, "link hex buffer must hold #RRGGBB + NUL");

    format_hex(out->link, dark ? (hc ? 0x99C0FFU : 0x7EB2FFU) : (hc ? 0x0F3F99U : 0x1A4FA8U));
    format_hex(out->code_ink, dark ? (hc ? 0xDEC9FFU : 0xCAA9FFU) : (hc ? 0x4C1D95U : 0x5B21B6U));
    format_hex(out->checkbox_done, dark ? 0x4ADE80U : 0x046C4EU);

    format_hex(out->org_todo_fg, dark ? (hc ? 0xFFB3C1U : 0xFF91A4U) : (hc ? 0x8F1111U : 0xA81616U));
    format_rgba(out->org_todo_bg, dark ? 0xFB7185U : 0xDC2626U, dark ? "0.16" : "0.11");

    format_hex(out->org_done_fg, dark ? (hc ? 0x6EE7B7U : 0x4ADE80U) : (hc ? 0x024A33U : 0x046546U));
    format_rgba(out->org_done_bg, dark ? 0x34D399U : 0x10B981U, dark ? "0.15" : "0.12");

    format_rgba(out->ghost_bg, dark ? 0xFBBF24U : 0xF59E0BU, "0.14");
    format_rgba(out->ghost_border, dark ? 0xFBBF24U : 0xB45309U, dark ? "0.38" : "0.36");
    format_hex(out->danger, dark ? (hc ? 0xFCA5A5U : 0xFF8B8BU) : (hc ? 0x8F1111U : 0xA81616U));
}

void scratch_theme_resolve(
    scratch_theme_preset_t preset,
    bool oled_black,
    bool is_dark_system,
    bool is_high_contrast,
    scratch_palette_t *out
) {
    if (out == NULL) {
        return;
    }
    assert(out != NULL);
    assert(preset >= SCRATCH_THEME_AUTO && preset <= SCRATCH_THEME_NORD);

    memset(out, 0, sizeof(*out));

    scratch_theme_preset_t effective = preset;
    if (preset == SCRATCH_THEME_AUTO) {
        effective = is_dark_system ? SCRATCH_THEME_TOKYO_NIGHT : SCRATCH_THEME_DAYLIGHT;
    }

    const theme_base_spec_t spec = get_base_spec(effective);
    const bool use_oled = (spec.is_dark && oled_black);

    out->is_dark = spec.is_dark;
    out->is_high_contrast = is_high_contrast;
    out->oled_black = use_oled;
    out->effective_preset = effective;

    format_hex(out->bg_canvas, use_oled ? 0x000000U : spec.bg_canvas);
    format_hex(out->bg_elevated, use_oled ? 0x121319U : spec.bg_elevated);
    format_hex(out->bg_code_pill, use_oled ? 0x1A1C26U : spec.bg_code_pill);

    if (use_oled) {
        format_rgba(out->border_subtle, 0xFFFFFFU, is_high_contrast ? "0.32" : "0.14");
    } else {
        format_rgba(out->border_subtle, spec.border_rgb, is_high_contrast ? "0.95" : "0.65");
    }

    format_hex(out->fg_primary, spec.fg_primary);
    format_hex(out->fg_secondary, is_high_contrast ? spec.fg_secondary_hc : spec.fg_secondary);
    format_hex(out->fg_syntax_dim, is_high_contrast ? spec.fg_secondary : spec.fg_syntax_dim);
    format_hex(out->accent, is_high_contrast ? spec.accent_hc : spec.accent);
    format_hex(out->ghost_fg, is_high_contrast ? spec.ghost_fg_hc : spec.ghost_fg);

    populate_semantic_accents(out, spec.is_dark, is_high_contrast);
}

static bool font_family_is_css_safe(const char *font_family) {
    assert(font_family != NULL);
    const size_t len = strnlen(font_family, SCRATCH_CONFIG_STR_MAX);
    assert(len <= SCRATCH_CONFIG_STR_MAX);
    if (len == 0U || len >= SCRATCH_CONFIG_STR_MAX) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        const unsigned char ch = (unsigned char)font_family[i];
        if (ch < 0x20U || ch == 0x7FU || ch == '"' || ch == '\'' || ch == ';' || ch == '{' || ch == '}' || ch == '\\') {
            return false;
        }
    }
    return true;
}

static int write_css_tokens_surface(const scratch_palette_t *p, char *out, size_t cap) {
    assert(p != NULL);
    assert(out != NULL);

    const char *accent_fg = p->is_dark ? p->bg_canvas : "#FFFFFF";
    const int n = snprintf(
        out,
        cap,
        "/* Generated by Scratchbuf theme engine */\n"
        "@define-color window_bg_color %s;\n@define-color window_fg_color %s;\n"
        "@define-color view_bg_color %s;\n@define-color view_fg_color %s;\n"
        "@define-color headerbar_bg_color %s;\n@define-color headerbar_fg_color %s;\n"
        "@define-color dialog_bg_color %s;\n@define-color dialog_fg_color %s;\n"
        "@define-color card_bg_color %s;\n@define-color card_fg_color %s;\n"
        "@define-color popover_bg_color %s;\n@define-color popover_fg_color %s;\n"
        "@define-color accent_bg_color %s;\n@define-color accent_fg_color %s;\n"
        "@define-color accent_color %s;\n"
        "@define-color scratch_bg_canvas %s;\n@define-color scratch_bg_elevated %s;\n"
        "@define-color scratch_bg_code_pill %s;\n@define-color scratch_border_subtle %s;\n"
        "@define-color scratch_fg_primary %s;\n@define-color scratch_fg_secondary %s;\n"
        "@define-color scratch_fg_syntax_dim %s;\n@define-color scratch_accent %s;\n",
        p->bg_canvas, p->fg_primary, p->bg_canvas, p->fg_primary,
        p->bg_elevated, p->fg_primary, p->bg_canvas, p->fg_primary,
        p->bg_elevated, p->fg_primary, p->bg_elevated, p->fg_primary,
        p->accent, accent_fg, p->accent,
        p->bg_canvas, p->bg_elevated, p->bg_code_pill, p->border_subtle,
        p->fg_primary, p->fg_secondary, p->fg_syntax_dim, p->accent
    );
    return (n < 0 || (size_t)n >= cap) ? -1 : n;
}

static int write_css_tokens_semantic(const scratch_palette_t *p, char *out, size_t cap) {
    assert(p != NULL);
    assert(out != NULL);

    const int n = snprintf(
        out,
        cap,
        "@define-color scratch_link %s;\n@define-color scratch_code_ink %s;\n"
        "@define-color scratch_checkbox_done %s;\n@define-color scratch_org_todo_fg %s;\n"
        "@define-color scratch_org_todo_bg %s;\n@define-color scratch_org_done_fg %s;\n"
        "@define-color scratch_org_done_bg %s;\n@define-color scratch_ghost_fg %s;\n"
        "@define-color scratch_ghost_bg %s;\n@define-color scratch_ghost_border %s;\n"
        "@define-color scratch_danger %s;\n\n",
        p->link, p->code_ink, p->checkbox_done, p->org_todo_fg, p->org_todo_bg,
        p->org_done_fg, p->org_done_bg, p->ghost_fg, p->ghost_bg, p->ghost_border, p->danger
    );
    return (n < 0 || (size_t)n >= cap) ? -1 : n;
}

static int write_css_rules(
    const char *font_family,
    int font_size_pt,
    bool animate,
    char *out,
    size_t cap
) {
    assert(font_family != NULL);
    assert(out != NULL);

    const char *tr = animate
        ? "background-color 140ms ease, color 140ms ease, border-color 140ms ease"
        : "none";

    const int n = snprintf(
        out,
        cap,
        ".scratch-window { background-color: @scratch_bg_canvas; color: @scratch_fg_primary; transition: %s; }\n"
        ".scratch-headerbar { background-color: @scratch_bg_elevated; color: @scratch_fg_primary; "
        "border-bottom: 1px solid @scratch_border_subtle; box-shadow: none; }\n"
        ".scratch-editor, .scratch-editor text { background-color: @scratch_bg_canvas; color: @scratch_fg_primary; "
        "caret-color: @scratch_accent; font-family: \"%s\", monospace; font-size: %dpt; }\n"
        ".scratch-status-bar { background-color: @scratch_bg_elevated; color: @scratch_fg_secondary; "
        "border-top: 1px solid @scratch_border_subtle; font-size: 11px; padding: 4px 12px; }\n"
        ".scratch-ghost-chip { background-color: @scratch_ghost_bg; color: @scratch_ghost_fg; "
        "border: 1px solid @scratch_ghost_border; border-radius: 6px; padding: 1px 6px; }\n"
        ".scratch-code-pill { background-color: @scratch_bg_code_pill; color: @scratch_code_ink; border-radius: 4px; }\n"
        ".scratch-org-todo { background-color: @scratch_org_todo_bg; color: @scratch_org_todo_fg; border-radius: 4px; }\n"
        ".scratch-org-done { background-color: @scratch_org_done_bg; color: @scratch_org_done_fg; border-radius: 4px; }\n"
        ".scratch-sync-pill.scratch-sync-pill-ok { color: @scratch_checkbox_done; }\n"
        ".scratch-sync-pill.scratch-sync-pill-conflict { color: @scratch_ghost_fg; }\n"
        ".scratch-sync-pill.scratch-sync-pill-error { color: @scratch_danger; }\n"
        ".scratch-danger { color: @scratch_danger; }\n",
        tr, font_family, font_size_pt
    );
    return (n < 0 || (size_t)n >= cap) ? -1 : n;
}

int scratch_theme_build_css(
    const scratch_palette_t *palette,
    const char *font_family,
    int font_size_pt,
    bool animate,
    char *out_css,
    size_t out_cap
) {
    if (palette == NULL || font_family == NULL || out_css == NULL || out_cap == 0U) {
        return -1;
    }
    assert(palette != NULL);
    assert(out_css != NULL);

    if (font_size_pt < SCRATCH_FONT_SIZE_MIN || font_size_pt > SCRATCH_FONT_SIZE_MAX ||
        !font_family_is_css_safe(font_family)) {
        return -1;
    }

    const int n1 = write_css_tokens_surface(palette, out_css, out_cap);
    if (n1 < 0) {
        return -1;
    }
    const size_t o1 = (size_t)n1;
    const int n2 = write_css_tokens_semantic(palette, out_css + o1, out_cap - o1);
    if (n2 < 0) {
        return -1;
    }
    const size_t o2 = o1 + (size_t)n2;
    const int n3 = write_css_rules(font_family, font_size_pt, animate, out_css + o2, out_cap - o2);
    if (n3 < 0) {
        return -1;
    }
    return n1 + n2 + n3;
}

static int hex_nibble(char ch) {
    const int code = (int)(unsigned char)ch;
    assert(ch != '\0');
    assert(code > 0);
    if (code >= (int)'0' && code <= (int)'9') {
        return code - (int)'0';
    }
    if (code >= (int)'a' && code <= (int)'f') {
        return 10 + (code - (int)'a');
    }
    if (code >= (int)'A' && code <= (int)'F') {
        return 10 + (code - (int)'A');
    }
    return -1;
}

static bool parse_hex_luminance(const char *hex, double *lum_out) {
    assert(hex != NULL);
    assert(lum_out != NULL);

    if (hex[0] != '#' || strnlen(hex, 8U) != 7U) {
        return false;
    }

    double linear[3];
    for (size_t c = 0U; c < 3U; ++c) {
        const int hi = hex_nibble(hex[1U + (c * 2U)]);
        const int lo = hex_nibble(hex[2U + (c * 2U)]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        const double srgb = (double)((hi * 16) + lo) / 255.0;
        linear[c] = (srgb <= 0.04045)
            ? (srgb / 12.92)
            : pow((srgb + 0.055) / 1.055, 2.4);
    }

    *lum_out = (0.2126 * linear[0]) + (0.7152 * linear[1]) + (0.0722 * linear[2]);
    return true;
}

double scratch_theme_contrast_ratio(const char *hex_a, const char *hex_b) {
    if (hex_a == NULL || hex_b == NULL) {
        return -1.0;
    }
    assert(hex_a != NULL);
    assert(hex_b != NULL);

    double lum_a = 0.0;
    double lum_b = 0.0;
    if (!parse_hex_luminance(hex_a, &lum_a) || !parse_hex_luminance(hex_b, &lum_b)) {
        return -1.0;
    }

    const double lighter = (lum_a >= lum_b) ? lum_a : lum_b;
    const double darker = (lum_a >= lum_b) ? lum_b : lum_a;
    return (lighter + 0.05) / (darker + 0.05);
}
