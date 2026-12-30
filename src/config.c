/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file config.c
 * @brief Strict INI configuration parser, validator, and XDG layered loader.
 */

#include "config.h"

#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/** Maximum INI file payload size in bytes (512 lines * 1024 bytes). */
#define SCRATCH_CONFIG_MAX_FILE_BYTES \
    ((size_t)SCRATCH_CONFIG_MAX_LINES * (size_t)SCRATCH_CONFIG_MAX_LINE_LEN)

typedef enum {
    SECTION_NONE = 0,
    SECTION_THEME = 1,
    SECTION_WINDOW = 2,
    SECTION_EDITOR = 3,
    SECTION_HOTKEY = 4,
    SECTION_SYNC = 5,
    SECTION_EMACS = 6
} ini_section_t;

static void set_error(scratch_config_error_t *err, size_t line, const char *msg) {
    assert(msg != NULL);
    assert(msg[0] != '\0');
    if (err == NULL) {
        return;
    }
    err->line = line;
    (void)snprintf(err->message, sizeof(err->message), "%s", msg);
}

static bool copy_safe_string(
    char *dst,
    size_t dst_cap,
    const char *src,
    bool forbid_css_specials
) {
    assert(dst != NULL);
    assert(src != NULL);
    if (dst_cap < 2U) {
        return false;
    }

    const size_t len = strnlen(src, dst_cap);
    if (len == 0U || len >= dst_cap) {
        return false;
    }

    for (size_t i = 0U; i < len; ++i) {
        const unsigned char ch = (unsigned char)src[i];
        if (ch < 0x20U || ch == 0x7FU) {
            return false;
        }
        if (forbid_css_specials && (ch == '"' || ch == '\'' || ch == ';' || ch == '{' || ch == '}')) {
            return false;
        }
    }

    memcpy(dst, src, len);
    dst[len] = '\0';
    return true;
}

static void init_default_hostname(char *dst, size_t dst_cap) {
    assert(dst != NULL);
    assert(dst_cap >= 16U);

    char host[SCRATCH_CONFIG_STR_MAX];
    memset(host, 0, sizeof(host));
    if (gethostname(host, sizeof(host) - 1U) == 0) {
        host[sizeof(host) - 1U] = '\0';
        if (copy_safe_string(dst, dst_cap, host, false)) {
            return;
        }
    }
    (void)snprintf(dst, dst_cap, "%s", "linux-scratch");
}

void scratch_config_init_defaults(scratch_config_t *cfg) {
    if (cfg == NULL) {
        return;
    }
    assert(cfg != NULL);
    assert(sizeof(cfg->theme_font_family) == SCRATCH_CONFIG_STR_MAX);

    memset(cfg, 0, sizeof(*cfg));

    cfg->theme_preset = SCRATCH_THEME_AUTO;
    cfg->theme_oled_black = false;
    (void)snprintf(cfg->theme_font_family, sizeof(cfg->theme_font_family), "%s", "Intel One Mono");
    cfg->theme_font_size = 14;
    cfg->theme_animate = true;

    cfg->window_mode = SCRATCH_WINDOW_DROPDOWN;
    cfg->window_dropdown_edge = SCRATCH_EDGE_AUTO;
    cfg->window_width = 480;
    cfg->window_height = 560;
    cfg->window_esc_hides = true;
    cfg->window_start_hidden = false;

    cfg->editor_format_mode = SCRATCH_FORMAT_MARKDOWN;
    cfg->editor_inline_math = true;
    cfg->editor_heading_folding = true;
    cfg->editor_smart_typing = true;
    cfg->editor_daily_date_divider = false;
    cfg->editor_prepend_captures = false;
    cfg->editor_clean_tracking_links = false;

    (void)snprintf(cfg->hotkey_accelerator, sizeof(cfg->hotkey_accelerator), "%s", "<Super><Shift>s");

    cfg->sync_enabled = false;
    init_default_hostname(cfg->sync_device_name, sizeof(cfg->sync_device_name));
    cfg->sync_listen_port = 41820U;
    cfg->sync_mdns_enabled = true;
    cfg->sync_bluetooth_enabled = false;
    cfg->sync_auto_sync_secs = 30;

    cfg->emacs_inject_scratch = false;
    cfg->emacs_socket_name[0] = '\0';
}

static bool parse_bool_strict(const char *val, bool *out) {
    assert(val != NULL);
    assert(out != NULL);

    if (strcmp(val, "true") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(val, "false") == 0) {
        *out = false;
        return true;
    }
    return false;
}

static bool parse_int_range(const char *val, int min_v, int max_v, int *out) {
    assert(val != NULL);
    assert(out != NULL);

    if (val[0] == '\0' || isspace((unsigned char)val[0]) != 0) {
        return false;
    }

    char *endp = NULL;
    errno = 0;
    const long parsed = strtol(val, &endp, 10);
    if (errno != 0 || endp == val || endp == NULL || *endp != '\0') {
        return false;
    }
    if (parsed < (long)min_v || parsed > (long)max_v) {
        return false;
    }
    *out = (int)parsed;
    return true;
}

static bool parse_listen_port(const char *val, uint16_t *out) {
    assert(val != NULL);
    assert(out != NULL);

    int port = 0;
    if (!parse_int_range(val, 0, SCRATCH_SYNC_PORT_MAX, &port)) {
        return false;
    }
    if (port != 0 && port < SCRATCH_SYNC_PORT_MIN) {
        return false;
    }
    *out = (uint16_t)port;
    return true;
}

static bool parse_theme_preset(const char *val, scratch_theme_preset_t *out) {
    assert(val != NULL);
    assert(out != NULL);

    if (strcmp(val, "auto") == 0) {
        *out = SCRATCH_THEME_AUTO;
        return true;
    }
    if (strcmp(val, "daylight") == 0) {
        *out = SCRATCH_THEME_DAYLIGHT;
        return true;
    }
    if (strcmp(val, "tokyo-night") == 0) {
        *out = SCRATCH_THEME_TOKYO_NIGHT;
        return true;
    }
    if (strcmp(val, "gruvbox") == 0) {
        *out = SCRATCH_THEME_GRUVBOX;
        return true;
    }
    if (strcmp(val, "nord") == 0) {
        *out = SCRATCH_THEME_NORD;
        return true;
    }
    return false;
}

static scratch_cfg_status_t apply_theme_key(
    scratch_config_t *cfg,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    if (strcmp(key, "preset") == 0) {
        if (!parse_theme_preset(val, &cfg->theme_preset)) {
            set_error(err, line, "invalid [theme].preset (expected auto|daylight|tokyo-night|gruvbox|nord)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "oled_black") == 0) {
        if (!parse_bool_strict(val, &cfg->theme_oled_black)) {
            set_error(err, line, "invalid [theme].oled_black (expected true|false)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "font_family") == 0) {
        if (!copy_safe_string(cfg->theme_font_family, sizeof(cfg->theme_font_family), val, true)) {
            set_error(err, line, "invalid [theme].font_family");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "font_size") == 0) {
        if (!parse_int_range(val, SCRATCH_FONT_SIZE_MIN, SCRATCH_FONT_SIZE_MAX, &cfg->theme_font_size)) {
            set_error(err, line, "invalid [theme].font_size (expected 10..32)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "animate") == 0) {
        if (!parse_bool_strict(val, &cfg->theme_animate)) {
            set_error(err, line, "invalid [theme].animate (expected true|false)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    set_error(err, line, "unknown key in [theme]");
    return SCRATCH_CFG_ERR_UNKNOWN_KEY;
}

static scratch_cfg_status_t apply_window_enum_key(
    scratch_config_t *cfg,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    if (strcmp(key, "mode") == 0) {
        if (strcmp(val, "dropdown") == 0) {
            cfg->window_mode = SCRATCH_WINDOW_DROPDOWN;
            return SCRATCH_CFG_OK;
        }
        if (strcmp(val, "window") == 0) {
            cfg->window_mode = SCRATCH_WINDOW_NORMAL;
            return SCRATCH_CFG_OK;
        }
        set_error(err, line, "invalid [window].mode (expected dropdown|window)");
        return SCRATCH_CFG_ERR_BAD_VALUE;
    }
    if (strcmp(val, "auto") == 0) {
        cfg->window_dropdown_edge = SCRATCH_EDGE_AUTO;
        return SCRATCH_CFG_OK;
    }
    if (strcmp(val, "top") == 0) {
        cfg->window_dropdown_edge = SCRATCH_EDGE_TOP;
        return SCRATCH_CFG_OK;
    }
    if (strcmp(val, "bottom") == 0) {
        cfg->window_dropdown_edge = SCRATCH_EDGE_BOTTOM;
        return SCRATCH_CFG_OK;
    }
    set_error(err, line, "invalid [window].dropdown_edge (expected auto|top|bottom)");
    return SCRATCH_CFG_ERR_BAD_VALUE;
}

static scratch_cfg_status_t apply_window_key(
    scratch_config_t *cfg,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    if (strcmp(key, "mode") == 0 || strcmp(key, "dropdown_edge") == 0) {
        return apply_window_enum_key(cfg, key, val, line, err);
    }
    if (strcmp(key, "width") == 0) {
        if (!parse_int_range(val, SCRATCH_WINDOW_WIDTH_MIN, SCRATCH_WINDOW_WIDTH_MAX, &cfg->window_width)) {
            set_error(err, line, "invalid [window].width (expected 340..2400)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "height") == 0) {
        if (!parse_int_range(val, SCRATCH_WINDOW_HEIGHT_MIN, SCRATCH_WINDOW_HEIGHT_MAX, &cfg->window_height)) {
            set_error(err, line, "invalid [window].height (expected 280..1600)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "esc_hides") == 0) {
        if (!parse_bool_strict(val, &cfg->window_esc_hides)) {
            set_error(err, line, "invalid [window].esc_hides (expected true|false)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "start_hidden") == 0) {
        if (!parse_bool_strict(val, &cfg->window_start_hidden)) {
            set_error(err, line, "invalid [window].start_hidden (expected true|false)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    set_error(err, line, "unknown key in [window]");
    return SCRATCH_CFG_ERR_UNKNOWN_KEY;
}

static scratch_cfg_status_t apply_editor_bool_key(
    scratch_config_t *cfg,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    bool *target = NULL;
    if (strcmp(key, "inline_math") == 0) {
        target = &cfg->editor_inline_math;
    } else if (strcmp(key, "heading_folding") == 0) {
        target = &cfg->editor_heading_folding;
    } else if (strcmp(key, "smart_typing") == 0) {
        target = &cfg->editor_smart_typing;
    } else if (strcmp(key, "daily_date_divider") == 0) {
        target = &cfg->editor_daily_date_divider;
    } else if (strcmp(key, "prepend_captures") == 0) {
        target = &cfg->editor_prepend_captures;
    } else if (strcmp(key, "clean_tracking_links") == 0) {
        target = &cfg->editor_clean_tracking_links;
    } else {
        set_error(err, line, "unknown key in [editor]");
        return SCRATCH_CFG_ERR_UNKNOWN_KEY;
    }

    if (!parse_bool_strict(val, target)) {
        set_error(err, line, "invalid boolean in [editor] (expected true|false)");
        return SCRATCH_CFG_ERR_BAD_VALUE;
    }
    return SCRATCH_CFG_OK;
}

static scratch_cfg_status_t apply_editor_key(
    scratch_config_t *cfg,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    if (strcmp(key, "format_mode") == 0) {
        if (strcmp(val, "none") == 0) {
            cfg->editor_format_mode = SCRATCH_FORMAT_NONE;
            return SCRATCH_CFG_OK;
        }
        if (strcmp(val, "markdown") == 0) {
            cfg->editor_format_mode = SCRATCH_FORMAT_MARKDOWN;
            return SCRATCH_CFG_OK;
        }
        if (strcmp(val, "org") == 0) {
            cfg->editor_format_mode = SCRATCH_FORMAT_ORG;
            return SCRATCH_CFG_OK;
        }
        set_error(err, line, "invalid [editor].format_mode (expected none|markdown|org)");
        return SCRATCH_CFG_ERR_BAD_VALUE;
    }
    return apply_editor_bool_key(cfg, key, val, line, err);
}

static scratch_cfg_status_t apply_hotkey_key(
    scratch_config_t *cfg,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    if (strcmp(key, "accelerator") != 0) {
        set_error(err, line, "unknown key in [hotkey]");
        return SCRATCH_CFG_ERR_UNKNOWN_KEY;
    }
    if (!copy_safe_string(cfg->hotkey_accelerator, sizeof(cfg->hotkey_accelerator), val, false)) {
        set_error(err, line, "invalid [hotkey].accelerator");
        return SCRATCH_CFG_ERR_BAD_VALUE;
    }
    return SCRATCH_CFG_OK;
}

static scratch_cfg_status_t apply_sync_key(
    scratch_config_t *cfg,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    if (strcmp(key, "enabled") == 0) {
        if (!parse_bool_strict(val, &cfg->sync_enabled)) {
            set_error(err, line, "invalid [sync].enabled (expected true|false)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "device_name") == 0) {
        if (!copy_safe_string(cfg->sync_device_name, sizeof(cfg->sync_device_name), val, false)) {
            set_error(err, line, "invalid [sync].device_name");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "listen_port") == 0) {
        if (!parse_listen_port(val, &cfg->sync_listen_port)) {
            set_error(err, line, "invalid [sync].listen_port (expected 0 or 1024..65535)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "mdns_enabled") == 0) {
        if (!parse_bool_strict(val, &cfg->sync_mdns_enabled)) {
            set_error(err, line, "invalid [sync].mdns_enabled (expected true|false)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "bluetooth_enabled") == 0) {
        if (!parse_bool_strict(val, &cfg->sync_bluetooth_enabled)) {
            set_error(err, line, "invalid [sync].bluetooth_enabled (expected true|false)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "auto_sync_secs") == 0) {
        if (!parse_int_range(val, SCRATCH_AUTO_SYNC_MIN, SCRATCH_AUTO_SYNC_MAX, &cfg->sync_auto_sync_secs)) {
            set_error(err, line, "invalid [sync].auto_sync_secs (expected 5..3600)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    set_error(err, line, "unknown key in [sync]");
    return SCRATCH_CFG_ERR_UNKNOWN_KEY;
}

bool scratch_config_is_valid_emacs_socket(const char *val) {
    assert(SCRATCH_CONFIG_STR_MAX > 1U);
    if (val == NULL) {
        return false;
    }
    assert(val != NULL);
    if (val[0] == '\0') {
        return true;
    }
    const size_t len = strnlen(val, SCRATCH_CONFIG_STR_MAX);
    if (len >= SCRATCH_CONFIG_STR_MAX || val[0] == '-') {
        return false;
    }
    if (strstr(val, "..") != NULL) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        const unsigned char c = (unsigned char)val[i];
        const bool ok = (c >= 'A' && c <= 'Z')
            || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9')
            || c == '.' || c == '_' || c == '/'
            || c == '@' || c == ':' || c == '-';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static scratch_cfg_status_t apply_emacs_key(
    scratch_config_t *cfg,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    if (strcmp(key, "inject_scratch") == 0) {
        if (!parse_bool_strict(val, &cfg->emacs_inject_scratch)) {
            set_error(err, line, "invalid [emacs].inject_scratch (expected true|false)");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        return SCRATCH_CFG_OK;
    }
    if (strcmp(key, "socket_name") == 0) {
        if (!scratch_config_is_valid_emacs_socket(val)) {
            set_error(err, line, "invalid [emacs].socket_name (allowed: [A-Za-z0-9._/@:-], no leading '-' or '..')");
            return SCRATCH_CFG_ERR_BAD_VALUE;
        }
        const size_t len = strnlen(val, sizeof(cfg->emacs_socket_name) - 1U);
        if (len > 0U) {
            memcpy(cfg->emacs_socket_name, val, len);
        }
        cfg->emacs_socket_name[len] = '\0';
        return SCRATCH_CFG_OK;
    }
    set_error(err, line, "unknown key in [emacs]");
    return SCRATCH_CFG_ERR_UNKNOWN_KEY;
}

static scratch_cfg_status_t dispatch_key(
    scratch_config_t *cfg,
    ini_section_t sec,
    const char *key,
    const char *val,
    size_t line,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(key != NULL);
    assert(val != NULL);

    switch (sec) {
    case SECTION_THEME:
        return apply_theme_key(cfg, key, val, line, err);
    case SECTION_WINDOW:
        return apply_window_key(cfg, key, val, line, err);
    case SECTION_EDITOR:
        return apply_editor_key(cfg, key, val, line, err);
    case SECTION_HOTKEY:
        return apply_hotkey_key(cfg, key, val, line, err);
    case SECTION_SYNC:
        return apply_sync_key(cfg, key, val, line, err);
    case SECTION_EMACS:
        return apply_emacs_key(cfg, key, val, line, err);
    case SECTION_NONE:
    default:
        set_error(err, line, "key-value pair outside of any [section]");
        return SCRATCH_CFG_ERR_SYNTAX;
    }
}

static char *trim_whitespace(char *s) {
    assert(s != NULL);
    assert(SCRATCH_CONFIG_MAX_LINE_LEN > 0U);

    size_t idx = 0U;
    while (idx < SCRATCH_CONFIG_MAX_LINE_LEN && s[idx] != '\0' && isspace((unsigned char)s[idx]) != 0) {
        idx++;
    }
    char *start = s + idx;
    size_t len = strnlen(start, SCRATCH_CONFIG_MAX_LINE_LEN);
    for (size_t i = 0U; i < SCRATCH_CONFIG_MAX_LINE_LEN && len > 0U && isspace((unsigned char)start[len - 1U]) != 0; ++i) {
        len--;
    }
    start[len] = '\0';
    return start;
}

static scratch_cfg_status_t parse_section_header(
    const char *trimmed,
    ini_section_t *sec_out,
    size_t line,
    scratch_config_error_t *err
) {
    assert(trimmed != NULL);
    assert(sec_out != NULL);

    const size_t len = strnlen(trimmed, SCRATCH_CONFIG_MAX_LINE_LEN);
    if (len < 3U || trimmed[len - 1U] != ']') {
        set_error(err, line, "malformed section header");
        return SCRATCH_CFG_ERR_SYNTAX;
    }

    char name[64];
    const size_t inner_len = len - 2U;
    if (inner_len >= sizeof(name)) {
        set_error(err, line, "unknown section");
        return SCRATCH_CFG_ERR_UNKNOWN_SECTION;
    }
    memcpy(name, trimmed + 1U, inner_len);
    name[inner_len] = '\0';

    if (strcmp(name, "theme") == 0) {
        *sec_out = SECTION_THEME;
    } else if (strcmp(name, "window") == 0) {
        *sec_out = SECTION_WINDOW;
    } else if (strcmp(name, "editor") == 0) {
        *sec_out = SECTION_EDITOR;
    } else if (strcmp(name, "hotkey") == 0) {
        *sec_out = SECTION_HOTKEY;
    } else if (strcmp(name, "sync") == 0) {
        *sec_out = SECTION_SYNC;
    } else if (strcmp(name, "emacs") == 0) {
        *sec_out = SECTION_EMACS;
    } else {
        set_error(err, line, "unknown [section]");
        return SCRATCH_CFG_ERR_UNKNOWN_SECTION;
    }
    return SCRATCH_CFG_OK;
}

static scratch_cfg_status_t parse_ini_line(
    scratch_config_t *cfg,
    ini_section_t *section,
    char *line_buf,
    size_t line_no,
    scratch_config_error_t *err
) {
    assert(cfg != NULL);
    assert(section != NULL);
    assert(line_buf != NULL);

    char *trimmed = trim_whitespace(line_buf);
    if (trimmed[0] == '\0' || trimmed[0] == '#' || trimmed[0] == ';') {
        return SCRATCH_CFG_OK;
    }
    if (trimmed[0] == '[') {
        return parse_section_header(trimmed, section, line_no, err);
    }

    char *eq = strchr(trimmed, '=');
    if (eq == NULL) {
        set_error(err, line_no, "expected 'key = value'");
        return SCRATCH_CFG_ERR_SYNTAX;
    }

    *eq = '\0';
    char *key = trim_whitespace(trimmed);
    char *val = trim_whitespace(eq + 1);
    if (key[0] == '\0') {
        set_error(err, line_no, "empty key name");
        return SCRATCH_CFG_ERR_SYNTAX;
    }

    return dispatch_key(cfg, *section, key, val, line_no, err);
}

scratch_cfg_status_t scratch_config_parse_string(
    scratch_config_t *cfg,
    const char *ini_text,
    size_t len,
    scratch_config_error_t *err
) {
    if (cfg == NULL || (ini_text == NULL && len > 0U)) {
        set_error(err, 0U, "invalid arguments");
        return SCRATCH_CFG_ERR_INVALID_ARG;
    }
    assert(cfg != NULL);
    assert(SCRATCH_CONFIG_MAX_LINES > 0U);

    if (len > SCRATCH_CONFIG_MAX_FILE_BYTES) {
        set_error(err, 0U, "config file exceeds maximum byte limit");
        return SCRATCH_CFG_ERR_LIMIT;
    }

    ini_section_t section = SECTION_NONE;
    size_t pos = 0U;
    size_t line_no = 0U;

    for (size_t iter = 0U; iter < SCRATCH_CONFIG_MAX_LINES && pos < len; ++iter) {
        line_no++;
        size_t start = pos;
        size_t scan = 0U;
        while (pos < len && ini_text[pos] != '\n' && scan < SCRATCH_CONFIG_MAX_LINE_LEN) {
            pos++;
            scan++;
        }
        if (pos < len && ini_text[pos] != '\n') {
            set_error(err, line_no, "line exceeds maximum length");
            return SCRATCH_CFG_ERR_LIMIT;
        }

        size_t line_len = pos - start;
        if (line_len > 0U && ini_text[start + line_len - 1U] == '\r') {
            line_len--;
        }

        char line_buf[SCRATCH_CONFIG_MAX_LINE_LEN + 1U];
        memcpy(line_buf, ini_text + start, line_len);
        line_buf[line_len] = '\0';

        const scratch_cfg_status_t st = parse_ini_line(cfg, &section, line_buf, line_no, err);
        if (st != SCRATCH_CFG_OK) {
            return st;
        }
        if (pos < len && ini_text[pos] == '\n') {
            pos++;
        }
    }

    if (pos < len) {
        set_error(err, line_no + 1U, "config file exceeds maximum line count");
        return SCRATCH_CFG_ERR_LIMIT;
    }
    return SCRATCH_CFG_OK;
}

scratch_cfg_status_t scratch_config_load_file(
    scratch_config_t *cfg,
    const char *path,
    bool required,
    scratch_config_error_t *err
) {
    if (cfg == NULL || path == NULL || path[0] == '\0') {
        set_error(err, 0U, "invalid arguments");
        return SCRATCH_CFG_ERR_INVALID_ARG;
    }
    assert(cfg != NULL);
    assert(path != NULL);

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        if (!required && errno == ENOENT) {
            return SCRATCH_CFG_OK;
        }
        set_error(err, 0U, "unable to open config file");
        return SCRATCH_CFG_ERR_IO;
    }

    char *buf = (char *)malloc(SCRATCH_CONFIG_MAX_FILE_BYTES + 2U);
    if (buf == NULL) {
        (void)fclose(fp);
        set_error(err, 0U, "out of memory reading config file");
        return SCRATCH_CFG_ERR_IO;
    }

    const size_t nread = fread(buf, 1U, SCRATCH_CONFIG_MAX_FILE_BYTES + 1U, fp);
    const int had_err = ferror(fp);
    (void)fclose(fp);

    if (had_err != 0) {
        free(buf);
        set_error(err, 0U, "I/O error reading config file");
        return SCRATCH_CFG_ERR_IO;
    }
    if (nread > SCRATCH_CONFIG_MAX_FILE_BYTES) {
        free(buf);
        set_error(err, 0U, "config file exceeds maximum byte limit");
        return SCRATCH_CFG_ERR_LIMIT;
    }

    buf[nread] = '\0';
    const scratch_cfg_status_t st = scratch_config_parse_string(cfg, buf, nread, err);
    free(buf);
    return st;
}

typedef struct {
    const char *env_var;
    ini_section_t section;
    const char *key;
} env_override_spec_t;

scratch_cfg_status_t scratch_config_apply_env(
    scratch_config_t *cfg,
    scratch_config_error_t *err
) {
    if (cfg == NULL) {
        set_error(err, 0U, "invalid arguments");
        return SCRATCH_CFG_ERR_INVALID_ARG;
    }
    assert(cfg != NULL);

    static const env_override_spec_t specs[] = {
        {"SCRATCHBUF_THEME_PRESET", SECTION_THEME, "preset"},
        {"SCRATCHBUF_THEME_OLED_BLACK", SECTION_THEME, "oled_black"},
        {"SCRATCHBUF_THEME_FONT_FAMILY", SECTION_THEME, "font_family"},
        {"SCRATCHBUF_THEME_FONT_SIZE", SECTION_THEME, "font_size"},
        {"SCRATCHBUF_THEME_ANIMATE", SECTION_THEME, "animate"},
        {"SCRATCHBUF_WINDOW_MODE", SECTION_WINDOW, "mode"},
        {"SCRATCHBUF_WINDOW_DROPDOWN_EDGE", SECTION_WINDOW, "dropdown_edge"},
        {"SCRATCHBUF_WINDOW_WIDTH", SECTION_WINDOW, "width"},
        {"SCRATCHBUF_WINDOW_HEIGHT", SECTION_WINDOW, "height"},
        {"SCRATCHBUF_WINDOW_ESC_HIDES", SECTION_WINDOW, "esc_hides"},
        {"SCRATCHBUF_WINDOW_START_HIDDEN", SECTION_WINDOW, "start_hidden"},
        {"SCRATCHBUF_EDITOR_FORMAT_MODE", SECTION_EDITOR, "format_mode"},
        {"SCRATCHBUF_EDITOR_INLINE_MATH", SECTION_EDITOR, "inline_math"},
        {"SCRATCHBUF_EDITOR_HEADING_FOLDING", SECTION_EDITOR, "heading_folding"},
        {"SCRATCHBUF_EDITOR_SMART_TYPING", SECTION_EDITOR, "smart_typing"},
        {"SCRATCHBUF_EDITOR_DAILY_DATE_DIVIDER", SECTION_EDITOR, "daily_date_divider"},
        {"SCRATCHBUF_EDITOR_PREPEND_CAPTURES", SECTION_EDITOR, "prepend_captures"},
        {"SCRATCHBUF_EDITOR_CLEAN_TRACKING_LINKS", SECTION_EDITOR, "clean_tracking_links"},
        {"SCRATCHBUF_HOTKEY_ACCELERATOR", SECTION_HOTKEY, "accelerator"},
        {"SCRATCHBUF_SYNC_ENABLED", SECTION_SYNC, "enabled"},
        {"SCRATCHBUF_SYNC_DEVICE_NAME", SECTION_SYNC, "device_name"},
        {"SCRATCHBUF_SYNC_LISTEN_PORT", SECTION_SYNC, "listen_port"},
        {"SCRATCHBUF_SYNC_MDNS_ENABLED", SECTION_SYNC, "mdns_enabled"},
        {"SCRATCHBUF_SYNC_BLUETOOTH_ENABLED", SECTION_SYNC, "bluetooth_enabled"},
        {"SCRATCHBUF_SYNC_AUTO_SYNC_SECS", SECTION_SYNC, "auto_sync_secs"},
        {"SCRATCHBUF_EMACS_INJECT_SCRATCH", SECTION_EMACS, "inject_scratch"},
        {"SCRATCHBUF_EMACS_SOCKET_NAME", SECTION_EMACS, "socket_name"}
    };

    const size_t spec_count = sizeof(specs) / sizeof(specs[0]);
    assert(spec_count == 27U);

    for (size_t i = 0U; i < spec_count; ++i) {
        const char *val = getenv(specs[i].env_var);
        if (val != NULL && val[0] != '\0') {
            const scratch_cfg_status_t st = dispatch_key(
                cfg,
                specs[i].section,
                specs[i].key,
                val,
                0U,
                err
            );
            if (st != SCRATCH_CFG_OK) {
                return st;
            }
        }
    }
    return SCRATCH_CFG_OK;
}

scratch_cfg_status_t scratch_config_load_layered(
    scratch_config_t *cfg,
    const scratch_xdg_paths_t *paths,
    const char *explicit_config_path,
    scratch_config_error_t *err
) {
    if (cfg == NULL || paths == NULL) {
        set_error(err, 0U, "invalid arguments");
        return SCRATCH_CFG_ERR_INVALID_ARG;
    }
    assert(cfg != NULL);
    assert(paths != NULL);

    scratch_config_init_defaults(cfg);

    const size_t dir_count = (paths->config_dir_count < SCRATCH_MAX_CONFIG_DIRS)
        ? paths->config_dir_count
        : SCRATCH_MAX_CONFIG_DIRS;

    for (size_t i = 0U; i < dir_count; ++i) {
        const scratch_cfg_status_t st = scratch_config_load_file(cfg, paths->config_dirs[i], false, err);
        if (st != SCRATCH_CFG_OK) {
            return st;
        }
    }

    scratch_cfg_status_t st = scratch_config_load_file(cfg, paths->config_file, false, err);
    if (st != SCRATCH_CFG_OK) {
        return st;
    }

    st = scratch_config_apply_env(cfg, err);
    if (st != SCRATCH_CFG_OK) {
        return st;
    }

    if (explicit_config_path != NULL && explicit_config_path[0] != '\0') {
        return scratch_config_load_file(cfg, explicit_config_path, true, err);
    }
    return SCRATCH_CFG_OK;
}

const char *scratch_theme_preset_name(scratch_theme_preset_t preset) {
    assert(preset >= SCRATCH_THEME_AUTO);
    assert(preset <= SCRATCH_THEME_NORD);
    switch (preset) {
    case SCRATCH_THEME_DAYLIGHT:
        return "daylight";
    case SCRATCH_THEME_TOKYO_NIGHT:
        return "tokyo-night";
    case SCRATCH_THEME_GRUVBOX:
        return "gruvbox";
    case SCRATCH_THEME_NORD:
        return "nord";
    case SCRATCH_THEME_AUTO:
    default:
        return "auto";
    }
}

const char *scratch_window_mode_name(scratch_window_mode_t mode) {
    assert(mode == SCRATCH_WINDOW_DROPDOWN || mode == SCRATCH_WINDOW_NORMAL);
    assert(SCRATCH_WINDOW_DROPDOWN == 0);
    return (mode == SCRATCH_WINDOW_NORMAL) ? "window" : "dropdown";
}

const char *scratch_dropdown_edge_name(scratch_dropdown_edge_t edge) {
    assert(edge >= SCRATCH_EDGE_AUTO);
    assert(edge <= SCRATCH_EDGE_BOTTOM);
    switch (edge) {
    case SCRATCH_EDGE_TOP:
        return "top";
    case SCRATCH_EDGE_BOTTOM:
        return "bottom";
    case SCRATCH_EDGE_AUTO:
    default:
        return "auto";
    }
}

const char *scratch_format_mode_name(scratch_format_mode_t mode) {
    assert(mode >= SCRATCH_FORMAT_NONE);
    assert(mode <= SCRATCH_FORMAT_ORG);
    switch (mode) {
    case SCRATCH_FORMAT_NONE:
        return "none";
    case SCRATCH_FORMAT_ORG:
        return "org";
    case SCRATCH_FORMAT_MARKDOWN:
    default:
        return "markdown";
    }
}

const char *scratch_format_mode_extension(scratch_format_mode_t mode) {
    assert(mode >= SCRATCH_FORMAT_NONE);
    assert(mode <= SCRATCH_FORMAT_ORG);
    switch (mode) {
    case SCRATCH_FORMAT_NONE:
        return "txt";
    case SCRATCH_FORMAT_ORG:
        return "org";
    case SCRATCH_FORMAT_MARKDOWN:
    default:
        return "md";
    }
}

static int format_ini_theme_window(const scratch_config_t *cfg, char *out, size_t cap) {
    assert(cfg != NULL);
    assert(out != NULL);

    const int n = snprintf(
        out,
        cap,
        "[theme]\npreset = %s\noled_black = %s\nfont_family = %s\nfont_size = %d\nanimate = %s\n\n"
        "[window]\nmode = %s\ndropdown_edge = %s\nwidth = %d\nheight = %d\nesc_hides = %s\nstart_hidden = %s\n\n",
        scratch_theme_preset_name(cfg->theme_preset),
        cfg->theme_oled_black ? "true" : "false",
        cfg->theme_font_family,
        cfg->theme_font_size,
        cfg->theme_animate ? "true" : "false",
        scratch_window_mode_name(cfg->window_mode),
        scratch_dropdown_edge_name(cfg->window_dropdown_edge),
        cfg->window_width,
        cfg->window_height,
        cfg->window_esc_hides ? "true" : "false",
        cfg->window_start_hidden ? "true" : "false"
    );
    return (n < 0 || (size_t)n >= cap) ? -1 : n;
}

static int format_ini_editor_sync(const scratch_config_t *cfg, char *out, size_t cap) {
    assert(cfg != NULL);
    assert(out != NULL);

    const int n = snprintf(
        out,
        cap,
        "[editor]\nformat_mode = %s\ninline_math = %s\nheading_folding = %s\n"
        "smart_typing = %s\ndaily_date_divider = %s\nprepend_captures = %s\nclean_tracking_links = %s\n\n"
        "[hotkey]\naccelerator = %s\n\n"
        "[sync]\nenabled = %s\ndevice_name = %s\nlisten_port = %u\n"
        "mdns_enabled = %s\nbluetooth_enabled = %s\nauto_sync_secs = %d\n\n"
        "[emacs]\ninject_scratch = %s\nsocket_name = %s\n",
        scratch_format_mode_name(cfg->editor_format_mode),
        cfg->editor_inline_math ? "true" : "false",
        cfg->editor_heading_folding ? "true" : "false",
        cfg->editor_smart_typing ? "true" : "false",
        cfg->editor_daily_date_divider ? "true" : "false",
        cfg->editor_prepend_captures ? "true" : "false",
        cfg->editor_clean_tracking_links ? "true" : "false",
        cfg->hotkey_accelerator,
        cfg->sync_enabled ? "true" : "false",
        cfg->sync_device_name,
        (unsigned int)cfg->sync_listen_port,
        cfg->sync_mdns_enabled ? "true" : "false",
        cfg->sync_bluetooth_enabled ? "true" : "false",
        cfg->sync_auto_sync_secs,
        cfg->emacs_inject_scratch ? "true" : "false",
        cfg->emacs_socket_name
    );
    return (n < 0 || (size_t)n >= cap) ? -1 : n;
}

int scratch_config_format_ini(const scratch_config_t *cfg, char *out, size_t out_cap) {
    if (cfg == NULL || out == NULL || out_cap == 0U) {
        return -1;
    }
    assert(cfg != NULL);
    assert(out != NULL);

    const int n1 = format_ini_theme_window(cfg, out, out_cap);
    if (n1 < 0) {
        return -1;
    }
    const size_t used = (size_t)n1;
    if (used >= out_cap) {
        return -1;
    }
    const int n2 = format_ini_editor_sync(cfg, out + used, out_cap - used);
    if (n2 < 0) {
        return -1;
    }
    return n1 + n2;
}
