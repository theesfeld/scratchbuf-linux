/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file config.h
 * @brief Strict INI configuration parser, validator, and layered XDG loader.
 */

#ifndef SCRATCHBUF_CONFIG_H
#define SCRATCHBUF_CONFIG_H

#include "xdg.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum number of lines permitted in a Strict INI configuration file. */
#define SCRATCH_CONFIG_MAX_LINES 512U

/** Maximum number of bytes permitted per INI line. */
#define SCRATCH_CONFIG_MAX_LINE_LEN 1024U

/** Maximum string buffer length for config string fields. */
#define SCRATCH_CONFIG_STR_MAX 128U

/** Configuration validation bounds. */
#define SCRATCH_FONT_SIZE_MIN 10
#define SCRATCH_FONT_SIZE_MAX 32
#define SCRATCH_WINDOW_WIDTH_MIN 340
#define SCRATCH_WINDOW_WIDTH_MAX 2400
#define SCRATCH_WINDOW_HEIGHT_MIN 280
#define SCRATCH_WINDOW_HEIGHT_MAX 1600
#define SCRATCH_SYNC_PORT_MIN 1024
#define SCRATCH_SYNC_PORT_MAX 65535
#define SCRATCH_AUTO_SYNC_MIN 5
#define SCRATCH_AUTO_SYNC_MAX 3600

/** Status codes returned by configuration loading and validation functions. */
typedef enum {
    SCRATCH_CFG_OK = 0,
    SCRATCH_CFG_ERR_INVALID_ARG = -1,
    SCRATCH_CFG_ERR_IO = -2,
    SCRATCH_CFG_ERR_SYNTAX = -3,
    SCRATCH_CFG_ERR_UNKNOWN_SECTION = -4,
    SCRATCH_CFG_ERR_UNKNOWN_KEY = -5,
    SCRATCH_CFG_ERR_BAD_VALUE = -6,
    SCRATCH_CFG_ERR_LIMIT = -7
} scratch_cfg_status_t;

/** Theme preset identifiers (matching iOS ScratchbufThemeID). */
typedef enum {
    SCRATCH_THEME_AUTO = 0,
    SCRATCH_THEME_DAYLIGHT = 1,
    SCRATCH_THEME_TOKYO_NIGHT = 2,
    SCRATCH_THEME_GRUVBOX = 3,
    SCRATCH_THEME_NORD = 4
} scratch_theme_preset_t;

/** Window presentation modes. */
typedef enum {
    SCRATCH_WINDOW_DROPDOWN = 0,
    SCRATCH_WINDOW_NORMAL = 1
} scratch_window_mode_t;

/** Dropdown edge anchoring modes. */
typedef enum {
    SCRATCH_EDGE_AUTO = 0,
    SCRATCH_EDGE_TOP = 1,
    SCRATCH_EDGE_BOTTOM = 2
} scratch_dropdown_edge_t;

/** Mutually exclusive editor formatting modes. */
typedef enum {
    SCRATCH_FORMAT_NONE = 0,
    SCRATCH_FORMAT_MARKDOWN = 1,
    SCRATCH_FORMAT_ORG = 2
} scratch_format_mode_t;

/** Structured parse/validation diagnostic. */
typedef struct {
    size_t line;
    char message[256];
} scratch_config_error_t;

/** Complete validated Scratchbuf runtime configuration. */
typedef struct {
    /* [theme] */
    scratch_theme_preset_t theme_preset;
    bool theme_oled_black;
    char theme_font_family[SCRATCH_CONFIG_STR_MAX];
    int theme_font_size;
    bool theme_animate;

    /* [window] */
    scratch_window_mode_t window_mode;
    scratch_dropdown_edge_t window_dropdown_edge;
    int window_width;
    int window_height;
    bool window_esc_hides;
    bool window_start_hidden;

    /* [editor] */
    scratch_format_mode_t editor_format_mode;
    bool editor_inline_math;
    bool editor_heading_folding;
    bool editor_smart_typing;
    bool editor_daily_date_divider;
    bool editor_prepend_captures;
    bool editor_clean_tracking_links;

    /* [hotkey] */
    char hotkey_accelerator[SCRATCH_CONFIG_STR_MAX];

    /* [sync] */
    bool sync_enabled;
    char sync_device_name[SCRATCH_CONFIG_STR_MAX];
    uint16_t sync_listen_port;
    bool sync_mdns_enabled;
    bool sync_bluetooth_enabled;
    int sync_auto_sync_secs;

    /* [emacs] */
    bool emacs_inject_scratch;
    char emacs_socket_name[SCRATCH_CONFIG_STR_MAX];
} scratch_config_t;

/**
 * Initialize a configuration struct with compiled-in canonical defaults.
 * Sets `sync_device_name` from the system hostname when available.
 *
 * @param cfg Configuration struct to initialize.
 */
void scratch_config_init_defaults(scratch_config_t *cfg);

/**
 * Parse a Strict INI text buffer and apply validated overrides onto `cfg`.
 *
 * @param cfg      Existing configuration struct to update in place.
 * @param ini_text UTF-8 INI text buffer.
 * @param len      Byte length of `ini_text`.
 * @param err      Optional diagnostic output on error.
 * @return SCRATCH_CFG_OK on success, or a negative status code on error.
 */
scratch_cfg_status_t scratch_config_parse_string(
    scratch_config_t *cfg,
    const char *ini_text,
    size_t len,
    scratch_config_error_t *err
);

/**
 * Load and validate a single Strict INI file into `cfg`.
 *
 * @param cfg      Existing configuration struct to update in place.
 * @param path     Filesystem path to the INI file.
 * @param required When false, a missing file (ENOENT) returns SCRATCH_CFG_OK.
 * @param err      Optional diagnostic output on error.
 * @return SCRATCH_CFG_OK on success, or a negative status code on error.
 */
scratch_cfg_status_t scratch_config_load_file(
    scratch_config_t *cfg,
    const char *path,
    bool required,
    scratch_config_error_t *err
);

/**
 * Apply validated `SCRATCHBUF_*` environment variable overrides onto `cfg`.
 *
 * @param cfg Existing configuration struct to update in place.
 * @param err Optional diagnostic output on error.
 * @return SCRATCH_CFG_OK on success, or a negative status code on error.
 */
scratch_cfg_status_t scratch_config_apply_env(
    scratch_config_t *cfg,
    scratch_config_error_t *err
);

/**
 * Load the full XDG layered configuration precedence chain:
 * defaults -> XDG_CONFIG_DIRS (rightmost first) -> XDG_CONFIG_HOME
 * -> SCRATCHBUF_* env -> explicit `--config` path (if non-NULL).
 *
 * @param cfg                  Destination configuration struct.
 * @param paths                Resolved XDG paths.
 * @param explicit_config_path Optional `--config` path (must exist if set).
 * @param err                  Optional diagnostic output on error.
 * @return SCRATCH_CFG_OK on success, or a negative status code on error.
 */
scratch_cfg_status_t scratch_config_load_layered(
    scratch_config_t *cfg,
    const scratch_xdg_paths_t *paths,
    const char *explicit_config_path,
    scratch_config_error_t *err
);

/**
 * Format a configuration struct into canonical Strict INI text.
 *
 * @param cfg     Configuration struct to serialize.
 * @param out     Destination buffer.
 * @param out_cap Capacity of `out` in bytes.
 * @return Number of bytes written (excluding NUL), or -1 on error/truncation.
 */
int scratch_config_format_ini(const scratch_config_t *cfg, char *out, size_t out_cap);

/** Return canonical INI string name for a theme preset. */
const char *scratch_theme_preset_name(scratch_theme_preset_t preset);

/** Return canonical INI string name for a window mode. */
const char *scratch_window_mode_name(scratch_window_mode_t mode);

/** Return canonical INI string name for a dropdown edge. */
const char *scratch_dropdown_edge_name(scratch_dropdown_edge_t edge);

/** Return canonical INI string name for a formatting mode. */
const char *scratch_format_mode_name(scratch_format_mode_t mode);

/** Return buffer file extension (`"txt"`, `"md"`, `"org"`) for a format mode. */
const char *scratch_format_mode_extension(scratch_format_mode_t mode);

/**
 * Validate an optional Emacs server socket name (`[emacs].socket_name`).
 * Allows empty string (auto-detect default server). Non-empty values must not
 * start with `'-'`, must not contain `".."`, and may contain only
 * `[A-Za-z0-9._/@:-]` within `SCRATCH_CONFIG_STR_MAX - 1` bytes.
 *
 * @param val Candidate socket name string.
 * @return true if valid, false otherwise.
 */
bool scratch_config_is_valid_emacs_socket(const char *val);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_CONFIG_H */
