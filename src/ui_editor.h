/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ui_editor.h
 * @brief Native GTK4 `*scratch*` editor canvas with live `scratchbuf-core`
 *        syntax highlighting, inline amber `=` math ghost pills, interactive
 *        checkboxes, heading folding, smart list continuation, Find/Occur bar,
 *        and Jump-to-Heading popover.
 */

#ifndef SCRATCHBUF_UI_EDITOR_H
#define SCRATCHBUF_UI_EDITOR_H

#include "config.h"
#include "themes.h"

#include <gtk/gtk.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque editor canvas widget controller. */
typedef struct scratch_editor scratch_editor_t;

/** Callback invoked when the user modifies the scratch buffer text. */
typedef void (*scratch_editor_changed_fn)(
    const char *text,
    size_t len,
    void *user_data
);

/**
 * Create a new `*scratch*` editor widget bound to `cfg` and `palette`.
 *
 * @param cfg        Initial validated configuration.
 * @param palette    Initial resolved theme palette.
 * @param on_changed Optional callback fired on user edits.
 * @param user_data  Opaque pointer passed to `on_changed`.
 * @return Newly allocated editor handle, or `NULL` on allocation failure.
 */
scratch_editor_t *scratch_editor_new(
    const scratch_config_t *cfg,
    const scratch_palette_t *palette,
    scratch_editor_changed_fn on_changed,
    void *user_data
);

/**
 * Destroy `ed`, cancelling pending debounce timers and releasing analysis state.
 * Safe to call with `NULL`.
 */
void scratch_editor_destroy(scratch_editor_t *ed);

/** Return the root `GtkWidget` (`GtkBox`) to pack into the application window. */
GtkWidget *scratch_editor_get_widget(scratch_editor_t *ed);

/** Return the underlying `GtkTextView` widget. */
GtkWidget *scratch_editor_get_text_view(scratch_editor_t *ed);

/**
 * Replace the entire editor buffer text.
 *
 * @param ed             Editor handle.
 * @param text           UTF-8 text bytes (may be NULL if `len == 0`).
 * @param len            Byte length of `text`.
 * @param notify_changed When false, suppresses the `on_changed` callback to avoid sync echo.
 */
void scratch_editor_set_text(
    scratch_editor_t *ed,
    const char *text,
    size_t len,
    bool notify_changed
);

/**
 * Return a freshly `malloc()`-allocated NUL-terminated copy of the current buffer.
 * Caller MUST `free()` the returned pointer.
 *
 * @param ed      Editor handle.
 * @param out_len Optional byte length excluding NUL.
 * @return Heap-allocated UTF-8 string, or `NULL` on error.
 */
char *scratch_editor_dup_text(scratch_editor_t *ed, size_t *out_len);

/** Update all 32 syntax `GtkTextTag`s and ghost pill colors from `palette`. */
void scratch_editor_apply_theme(
    scratch_editor_t *ed,
    const scratch_palette_t *palette
);

/** Enable or disable Find/Occur revealer animations (respects reduced motion & --no-anim). */
void scratch_editor_set_animate(scratch_editor_t *ed, bool animate);

/** Apply updated editor/formatting configuration and re-analyze immediately. */
void scratch_editor_apply_config(
    scratch_editor_t *ed,
    const scratch_config_t *cfg
);

/** Reveal the collapsible Find / Occur bar and focus its search entry. */
void scratch_editor_show_find(scratch_editor_t *ed, bool occur_mode);

/**
 * Dismiss any open Find/Occur bar or Jump-to-Heading popover.
 *
 * @return true if an overlay was visible and dismissed, false if nothing was open.
 */
bool scratch_editor_dismiss_overlays(scratch_editor_t *ed);

/** Open the Jump-to-Heading popover anchored to `relative_to` (or the text view). */
void scratch_editor_show_jump_popover(
    scratch_editor_t *ed,
    GtkWidget *relative_to
);

/** Toggle fold state on the heading covering the current cursor line (`Ctrl+.`). */
void scratch_editor_toggle_fold_at_cursor(scratch_editor_t *ed);

/** Fold (`fold == true`) or unfold (`fold == false`) all headings in the buffer. */
void scratch_editor_fold_all(scratch_editor_t *ed, bool fold);

/** Place keyboard focus inside the editor `GtkTextView`. */
void scratch_editor_focus(scratch_editor_t *ed);

/** Run `scratch_core_analyze()` synchronously and repaint highlights & ghosts. */
void scratch_editor_reanalyze_now(scratch_editor_t *ed);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_UI_EDITOR_H */
