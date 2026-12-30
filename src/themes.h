/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file themes.h
 * @brief WCAG 2.2 AA semantic color palettes (mirrored from iOS ScratchbufTheme)
 *        and GTK4 / libadwaita CSS stylesheet generator.
 */

#ifndef SCRATCHBUF_THEMES_H
#define SCRATCHBUF_THEMES_H

#include "config.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Recommended minimum buffer capacity for generated GTK4 CSS. */
#define SCRATCH_THEME_CSS_MAX 8192U

/** Complete semantic color token palette matching iOS ScratchbufPalette. */
typedef struct {
    bool is_dark;
    bool is_high_contrast;
    bool oled_black;
    scratch_theme_preset_t effective_preset;

    char bg_canvas[8];
    char bg_elevated[8];
    char bg_code_pill[8];
    char border_subtle[32];

    char fg_primary[8];
    char fg_secondary[8];
    char fg_syntax_dim[8];

    char accent[8];
    char link[8];
    char code_ink[8];
    char checkbox_done[8];

    char org_todo_fg[8];
    char org_todo_bg[32];
    char org_done_fg[8];
    char org_done_bg[32];

    char ghost_fg[8];
    char ghost_bg[32];
    char ghost_border[32];
    char danger[8];
} scratch_palette_t;

/**
 * Resolve a WCAG 2.2 AA semantic palette for a given theme preset, OLED Black
 * setting, system dark-mode preference, and high-contrast preference.
 *
 * @param preset           Theme preset (`auto` resolves to `tokyo-night` or `daylight`).
 * @param oled_black       True to force `#000000` canvas and pure-black elevated surfaces on dark themes.
 * @param is_dark_system   System prefers-dark hint (used when `preset == SCRATCH_THEME_AUTO`).
 * @param is_high_contrast True for WCAG AAA / high-contrast token variants.
 * @param out              Destination palette struct.
 */
void scratch_theme_resolve(
    scratch_theme_preset_t preset,
    bool oled_black,
    bool is_dark_system,
    bool is_high_contrast,
    scratch_palette_t *out
);

/**
 * Build a GTK4 / libadwaita CSS stylesheet from a resolved semantic palette
 * and typography settings.
 *
 * @param palette      Resolved semantic palette.
 * @param font_family  Editor font family (non-empty, sanitized).
 * @param font_size_pt Editor font size in points (`10..32`).
 * @param animate      Enable smooth CSS transitions (`false` emits `transition: none`).
 * @param out_css      Destination UTF-8 CSS buffer.
 * @param out_cap      Capacity of `out_css` in bytes.
 * @return Number of bytes written (excluding NUL), or -1 on error/truncation.
 */
int scratch_theme_build_css(
    const scratch_palette_t *palette,
    const char *font_family,
    int font_size_pt,
    bool animate,
    char *out_css,
    size_t out_cap
);

/**
 * Compute the WCAG 2.2 relative luminance contrast ratio (1.0 .. 21.0) between
 * two `#RRGGBB` sRGB hex colors. Returns -1.0 on invalid hex input.
 *
 * @param hex_a First color string (`"#RRGGBB"`).
 * @param hex_b Second color string (`"#RRGGBB"`).
 * @return Contrast ratio >= 1.0, or -1.0 if either input is malformed.
 */
double scratch_theme_contrast_ratio(const char *hex_a, const char *hex_b);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_THEMES_H */
