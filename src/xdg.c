/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file xdg.c
 * @brief Full XDG Base Directory Specification implementation (NASA Power of 10).
 */

#include "xdg.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/** Maximum depth of path components for iterative mkdir_p. */
#define SCRATCH_MAX_PATH_DEPTH 128U

/** Maximum number of bytes scanned in XDG_CONFIG_DIRS. */
#define SCRATCH_MAX_ENV_SCAN 16384U

/** Maximum write loop iterations when writing the initial config file. */
#define SCRATCH_MAX_WRITE_LOOPS 64U

static const char SCRATCH_DEFAULT_CONFIG_TEMPLATE[] =
    "# SPDX-License-Identifier: LicenseRef-MITNC-1.0\n"
    "# Scratchbuf Linux Configuration (Strict INI)\n"
    "\n"
    "[theme]\n"
    "preset = auto\n"
    "oled_black = false\n"
    "font_family = Intel One Mono\n"
    "font_size = 14\n"
    "animate = true\n"
    "\n"
    "[window]\n"
    "mode = dropdown\n"
    "dropdown_edge = auto\n"
    "width = 480\n"
    "height = 560\n"
    "esc_hides = true\n"
    "start_hidden = false\n"
    "\n"
    "[editor]\n"
    "format_mode = markdown\n"
    "inline_math = true\n"
    "heading_folding = true\n"
    "smart_typing = true\n"
    "daily_date_divider = false\n"
    "prepend_captures = false\n"
    "clean_tracking_links = false\n"
    "\n"
    "[hotkey]\n"
    "accelerator = <Super><Shift>s\n"
    "\n"
    "[sync]\n"
    "enabled = false\n"
    "listen_port = 41820\n"
    "mdns_enabled = true\n"
    "bluetooth_enabled = false\n"
    "auto_sync_secs = 30\n"
    "\n"
    "[emacs]\n"
    "inject_scratch = false\n"
    "socket_name =\n";

static bool is_valid_abs_env(const char *val) {
    assert(SCRATCH_PATH_MAX > 1U);
    if (val == NULL || val[0] != '/') {
        return false;
    }
    const size_t len = strnlen(val, SCRATCH_PATH_MAX);
    assert(len <= SCRATCH_PATH_MAX);
    return (len > 0U && len < SCRATCH_PATH_MAX);
}

static scratch_xdg_status_t join_path(
    char *out,
    size_t out_cap,
    const char *base,
    const char *suffix
) {
    assert(out != NULL);
    assert(base != NULL);
    assert(suffix != NULL);

    if (out_cap == 0U || base[0] == '\0') {
        return SCRATCH_XDG_ERR_INVALID;
    }

    size_t base_len = strnlen(base, SCRATCH_PATH_MAX);
    if (base_len >= SCRATCH_PATH_MAX) {
        return SCRATCH_XDG_ERR_PATH_TOO_LONG;
    }

    for (size_t i = 0U; i < SCRATCH_PATH_MAX && base_len > 1U && base[base_len - 1U] == '/'; ++i) {
        base_len--;
    }

    const int written = (base_len == 1U && base[0] == '/')
        ? snprintf(out, out_cap, "/%s", suffix)
        : snprintf(out, out_cap, "%.*s/%s", (int)base_len, base, suffix);

    if (written < 0 || (size_t)written >= out_cap) {
        return SCRATCH_XDG_ERR_PATH_TOO_LONG;
    }
    return SCRATCH_XDG_OK;
}

static scratch_xdg_status_t resolve_xdg_base(
    const char *env_name,
    const char *home,
    const char *home_fallback_rel,
    char *out,
    size_t out_cap
) {
    assert(env_name != NULL);
    assert(home != NULL);
    assert(home_fallback_rel != NULL);
    assert(out != NULL);

    const char *env_val = getenv(env_name);
    if (is_valid_abs_env(env_val)) {
        return join_path(out, out_cap, env_val, SCRATCH_APP_DIR_NAME);
    }

    char base_dir[SCRATCH_PATH_MAX];
    const scratch_xdg_status_t st = join_path(base_dir, sizeof(base_dir), home, home_fallback_rel);
    if (st != SCRATCH_XDG_OK) {
        return st;
    }
    return join_path(out, out_cap, base_dir, SCRATCH_APP_DIR_NAME);
}

static bool runtime_dir_is_owned_by_euid(const char *dir_path) {
    assert(dir_path != NULL);
    assert(dir_path[0] == '/');

    struct stat st;
    if (lstat(dir_path, &st) != 0) {
        return false;
    }
    if (!S_ISDIR(st.st_mode)) {
        return false;
    }
    if (st.st_uid != geteuid()) {
        return false;
    }
    return true;
}

static scratch_xdg_status_t resolve_config_dirs(scratch_xdg_paths_t *out) {
    assert(out != NULL);
    assert(SCRATCH_MAX_CONFIG_DIRS > 0U);

    const char *raw = getenv("XDG_CONFIG_DIRS");
    if (raw == NULL || raw[0] == '\0') {
        raw = "/etc/xdg";
    }

    char temp_dirs[SCRATCH_MAX_CONFIG_DIRS][SCRATCH_PATH_MAX];
    size_t found = 0U;
    size_t pos = 0U;
    const size_t raw_len = strnlen(raw, SCRATCH_MAX_ENV_SCAN);

    for (size_t iter = 0U; iter < SCRATCH_MAX_ENV_SCAN && pos <= raw_len; ++iter) {
        size_t start = pos;
        while (pos < raw_len && raw[pos] != ':') {
            pos++;
        }
        const size_t seg_len = pos - start;
        if (seg_len > 0U && seg_len < SCRATCH_PATH_MAX && raw[start] == '/') {
            if (found < SCRATCH_MAX_CONFIG_DIRS) {
                char seg[SCRATCH_PATH_MAX];
                memcpy(seg, raw + start, seg_len);
                seg[seg_len] = '\0';
                const scratch_xdg_status_t st = join_path(
                    temp_dirs[found],
                    sizeof(temp_dirs[found]),
                    seg,
                    SCRATCH_APP_DIR_NAME "/config.ini"
                );
                if (st == SCRATCH_XDG_OK) {
                    found++;
                }
            }
        }
        if (pos >= raw_len) {
            break;
        }
        pos++;
    }

    /* Reverse order so index 0 is lowest precedence (rightmost XDG_CONFIG_DIRS). */
    out->config_dir_count = found;
    for (size_t i = 0U; i < found; ++i) {
        memcpy(out->config_dirs[i], temp_dirs[found - 1U - i], SCRATCH_PATH_MAX);
    }
    return SCRATCH_XDG_OK;
}

static scratch_xdg_status_t resolve_derived_paths(scratch_xdg_paths_t *out) {
    assert(out != NULL);
    assert(out->data_home[0] == '/');

    if (join_path(out->config_file, sizeof(out->config_file), out->config_home, "config.ini") != SCRATCH_XDG_OK ||
        join_path(out->control_sock, sizeof(out->control_sock), out->runtime_dir, "control.sock") != SCRATCH_XDG_OK ||
        join_path(out->window_state, sizeof(out->window_state), out->state_home, "window.ini") != SCRATCH_XDG_OK ||
        join_path(out->attachments_dir, sizeof(out->attachments_dir), out->data_home, "attachments") != SCRATCH_XDG_OK ||
        join_path(out->archives_dir, sizeof(out->archives_dir), out->data_home, "archives") != SCRATCH_XDG_OK ||
        join_path(out->identity_key, sizeof(out->identity_key), out->data_home, "identity.key") != SCRATCH_XDG_OK ||
        join_path(out->peers_json, sizeof(out->peers_json), out->data_home, "peers.json") != SCRATCH_XDG_OK) {
        return SCRATCH_XDG_ERR_PATH_TOO_LONG;
    }
    return SCRATCH_XDG_OK;
}

scratch_xdg_status_t scratch_xdg_resolve(scratch_xdg_paths_t *out) {
    if (out == NULL) {
        return SCRATCH_XDG_ERR_INVALID;
    }
    assert(out != NULL);
    assert(sizeof(out->config_home) == SCRATCH_PATH_MAX);

    memset(out, 0, sizeof(*out));

    const char *home = getenv("HOME");
    if (!is_valid_abs_env(home)) {
        return SCRATCH_XDG_ERR_NO_HOME;
    }

    scratch_xdg_status_t st = resolve_xdg_base("XDG_CONFIG_HOME", home, ".config", out->config_home, sizeof(out->config_home));
    if (st != SCRATCH_XDG_OK) {
        return st;
    }
    st = resolve_xdg_base("XDG_DATA_HOME", home, ".local/share", out->data_home, sizeof(out->data_home));
    if (st != SCRATCH_XDG_OK) {
        return st;
    }
    st = resolve_xdg_base("XDG_STATE_HOME", home, ".local/state", out->state_home, sizeof(out->state_home));
    if (st != SCRATCH_XDG_OK) {
        return st;
    }
    st = resolve_xdg_base("XDG_CACHE_HOME", home, ".cache", out->cache_home, sizeof(out->cache_home));
    if (st != SCRATCH_XDG_OK) {
        return st;
    }

    const char *rt_env = getenv("XDG_RUNTIME_DIR");
    if (is_valid_abs_env(rt_env) && runtime_dir_is_owned_by_euid(rt_env)) {
        st = join_path(out->runtime_dir, sizeof(out->runtime_dir), rt_env, SCRATCH_APP_DIR_NAME);
    } else {
        st = join_path(out->runtime_dir, sizeof(out->runtime_dir), out->state_home, "run");
    }
    if (st != SCRATCH_XDG_OK) {
        return st;
    }

    st = resolve_config_dirs(out);
    if (st != SCRATCH_XDG_OK) {
        return st;
    }
    return resolve_derived_paths(out);
}

static scratch_xdg_status_t mkdir_p_mode(const char *path, mode_t mode) {
    assert(path != NULL);
    assert(path[0] == '/');

    const size_t len = strnlen(path, SCRATCH_PATH_MAX);
    if (len == 0U || len >= SCRATCH_PATH_MAX) {
        return SCRATCH_XDG_ERR_PATH_TOO_LONG;
    }

    char buf[SCRATCH_PATH_MAX];
    memcpy(buf, path, len + 1U);

    size_t depth = 0U;
    for (size_t i = 1U; i < len && depth < SCRATCH_MAX_PATH_DEPTH; ++i) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            struct stat st;
            if (stat(buf, &st) == 0) {
                if (!S_ISDIR(st.st_mode)) {
                    return SCRATCH_XDG_ERR_IO;
                }
            } else if (mkdir(buf, mode) != 0 && errno != EEXIST) {
                return SCRATCH_XDG_ERR_IO;
            }
            buf[i] = '/';
            depth++;
        }
    }

    struct stat final_st;
    if (lstat(buf, &final_st) != 0) {
        if (mkdir(buf, mode) != 0 && errno != EEXIST) {
            return SCRATCH_XDG_ERR_IO;
        }
    }

    const int dfd = open(buf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        return SCRATCH_XDG_ERR_IO;
    }
    if (fstat(dfd, &final_st) != 0 || !S_ISDIR(final_st.st_mode)
        || final_st.st_uid != geteuid() || fchmod(dfd, mode) != 0) {
        (void)close(dfd);
        return SCRATCH_XDG_ERR_IO;
    }
    (void)close(dfd);
    return SCRATCH_XDG_OK;
}

scratch_xdg_status_t scratch_xdg_ensure_dirs(const scratch_xdg_paths_t *paths) {
    if (paths == NULL || paths->config_home[0] != '/') {
        return SCRATCH_XDG_ERR_INVALID;
    }
    assert(paths != NULL);
    assert(paths->data_home[0] == '/');

    const char *dirs[7];
    dirs[0] = paths->config_home;
    dirs[1] = paths->data_home;
    dirs[2] = paths->attachments_dir;
    dirs[3] = paths->archives_dir;
    dirs[4] = paths->state_home;
    dirs[5] = paths->cache_home;
    dirs[6] = paths->runtime_dir;

    for (size_t i = 0U; i < 7U; ++i) {
        if (dirs[i][0] != '/') {
            return SCRATCH_XDG_ERR_INVALID;
        }
        const scratch_xdg_status_t st = mkdir_p_mode(dirs[i], 0700U);
        if (st != SCRATCH_XDG_OK) {
            return st;
        }
    }
    return SCRATCH_XDG_OK;
}

scratch_xdg_status_t scratch_xdg_buffer_path(
    const scratch_xdg_paths_t *paths,
    const char *format_ext,
    char *out,
    size_t out_cap
) {
    if (paths == NULL || format_ext == NULL || out == NULL || out_cap == 0U) {
        return SCRATCH_XDG_ERR_INVALID;
    }
    assert(paths != NULL);
    assert(out != NULL);

    if (strcmp(format_ext, "md") != 0 &&
        strcmp(format_ext, "org") != 0 &&
        strcmp(format_ext, "txt") != 0) {
        return SCRATCH_XDG_ERR_INVALID;
    }

    char filename[32];
    const int n = snprintf(filename, sizeof(filename), "scratch.%s", format_ext);
    if (n < 0 || (size_t)n >= sizeof(filename)) {
        return SCRATCH_XDG_ERR_INVALID;
    }
    return join_path(out, out_cap, paths->data_home, filename);
}

static scratch_xdg_status_t write_all_fd(int fd, const char *data, size_t len) {
    assert(fd >= 0);
    assert(data != NULL);

    size_t offset = 0U;
    for (size_t iter = 0U; iter < SCRATCH_MAX_WRITE_LOOPS && offset < len; ++iter) {
        const ssize_t n = write(fd, data + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return SCRATCH_XDG_ERR_IO;
        }
        offset += (size_t)n;
    }
    return (offset == len) ? SCRATCH_XDG_OK : SCRATCH_XDG_ERR_IO;
}

static scratch_xdg_status_t ensure_parent_dir(const char *file_path) {
    assert(file_path != NULL);
    assert(file_path[0] == '/');

    const char *last_slash = strrchr(file_path, '/');
    if (last_slash == NULL || last_slash == file_path) {
        return SCRATCH_XDG_OK;
    }

    const size_t dir_len = (size_t)(last_slash - file_path);
    if (dir_len >= SCRATCH_PATH_MAX) {
        return SCRATCH_XDG_ERR_PATH_TOO_LONG;
    }

    char parent[SCRATCH_PATH_MAX];
    memcpy(parent, file_path, dir_len);
    parent[dir_len] = '\0';
    return mkdir_p_mode(parent, 0700U);
}

scratch_xdg_status_t scratch_xdg_init_config(const char *config_path, bool force) {
    if (config_path == NULL || config_path[0] != '/') {
        return SCRATCH_XDG_ERR_INVALID;
    }
    assert(config_path != NULL);
    assert(config_path[0] == '/');

    const scratch_xdg_status_t dir_st = ensure_parent_dir(config_path);
    if (dir_st != SCRATCH_XDG_OK) {
        return dir_st;
    }

    const size_t payload_len = sizeof(SCRATCH_DEFAULT_CONFIG_TEMPLATE) - 1U;
    if (!force) {
        const int fd = open(config_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600U);
        if (fd < 0) {
            return (errno == EEXIST) ? SCRATCH_XDG_ERR_EXISTS : SCRATCH_XDG_ERR_IO;
        }
        const scratch_xdg_status_t wst = write_all_fd(fd, SCRATCH_DEFAULT_CONFIG_TEMPLATE, payload_len);
        const int cst = close(fd);
        return (wst == SCRATCH_XDG_OK && cst == 0) ? SCRATCH_XDG_OK : SCRATCH_XDG_ERR_IO;
    }

    char tmp_path[SCRATCH_PATH_MAX];
    const int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.XXXXXX", config_path);
    if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
        return SCRATCH_XDG_ERR_PATH_TOO_LONG;
    }

    const int fd = mkstemp(tmp_path);
    if (fd < 0) {
        return SCRATCH_XDG_ERR_IO;
    }
    if (fchmod(fd, 0600U) != 0) {
        (void)close(fd);
        (void)unlink(tmp_path);
        return SCRATCH_XDG_ERR_IO;
    }

    const scratch_xdg_status_t wst = write_all_fd(fd, SCRATCH_DEFAULT_CONFIG_TEMPLATE, payload_len);
    const int cst = close(fd);
    if (wst != SCRATCH_XDG_OK || cst != 0) {
        (void)unlink(tmp_path);
        return SCRATCH_XDG_ERR_IO;
    }
    if (rename(tmp_path, config_path) != 0) {
        (void)unlink(tmp_path);
        return SCRATCH_XDG_ERR_IO;
    }
    return SCRATCH_XDG_OK;
}
