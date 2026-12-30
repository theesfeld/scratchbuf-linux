/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file xdg.h
 * @brief Full XDG Base Directory Specification path resolution and directory management.
 */

#ifndef SCRATCHBUF_XDG_H
#define SCRATCHBUF_XDG_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum filesystem path buffer length including trailing NUL. */
#define SCRATCH_PATH_MAX 4096U

/** Maximum number of system config directories parsed from XDG_CONFIG_DIRS. */
#define SCRATCH_MAX_CONFIG_DIRS 32U

/** Canonical XDG application directory name. */
#define SCRATCH_APP_DIR_NAME "scratchbuf"

/** Status codes returned by XDG path and directory routines. */
typedef enum {
    SCRATCH_XDG_OK = 0,
    SCRATCH_XDG_ERR_INVALID = -1,
    SCRATCH_XDG_ERR_NO_HOME = -2,
    SCRATCH_XDG_ERR_PATH_TOO_LONG = -3,
    SCRATCH_XDG_ERR_IO = -4,
    SCRATCH_XDG_ERR_EXISTS = -5
} scratch_xdg_status_t;

/** Resolved XDG Base Directory paths for Scratchbuf. */
typedef struct {
    char config_home[SCRATCH_PATH_MAX];
    char config_file[SCRATCH_PATH_MAX];
    char data_home[SCRATCH_PATH_MAX];
    char state_home[SCRATCH_PATH_MAX];
    char cache_home[SCRATCH_PATH_MAX];
    char runtime_dir[SCRATCH_PATH_MAX];
    char control_sock[SCRATCH_PATH_MAX];
    char window_state[SCRATCH_PATH_MAX];
    char attachments_dir[SCRATCH_PATH_MAX];
    char archives_dir[SCRATCH_PATH_MAX];
    char identity_key[SCRATCH_PATH_MAX];
    char peers_json[SCRATCH_PATH_MAX];
    /**
     * System config files `<dir>/scratchbuf/config.ini` ordered from lowest
     * precedence (rightmost XDG_CONFIG_DIRS entry) to highest precedence
     * (leftmost XDG_CONFIG_DIRS entry).
     */
    char config_dirs[SCRATCH_MAX_CONFIG_DIRS][SCRATCH_PATH_MAX];
    size_t config_dir_count;
} scratch_xdg_paths_t;

/**
 * Resolve all XDG Base Directory paths from the process environment without
 * mutating the filesystem. Relative XDG_* paths are ignored per the XDG Base
 * Directory Specification.
 *
 * @param out Destination structure receiving resolved paths.
 * @return SCRATCH_XDG_OK on success, or a negative status code on failure.
 */
scratch_xdg_status_t scratch_xdg_resolve(scratch_xdg_paths_t *out);

/**
 * Create all required Scratchbuf XDG directories (`config_home`, `data_home`,
 * `attachments_dir`, `archives_dir`, `state_home`, `cache_home`, `runtime_dir`)
 * with restrictive mode 0700.
 *
 * @param paths Previously resolved XDG paths.
 * @return SCRATCH_XDG_OK on success, or a negative status code on failure.
 */
scratch_xdg_status_t scratch_xdg_ensure_dirs(const scratch_xdg_paths_t *paths);

/**
 * Build the path to the persistent scratch buffer file inside `data_home`
 * (`<data_home>/scratch.<ext>`).
 *
 * @param paths      Resolved XDG paths.
 * @param format_ext File extension without leading dot (`"md"`, `"org"`, `"txt"`).
 * @param out        Destination buffer.
 * @param out_cap    Capacity of `out` in bytes.
 * @return SCRATCH_XDG_OK on success, or a negative status code on failure.
 */
scratch_xdg_status_t scratch_xdg_buffer_path(
    const scratch_xdg_paths_t *paths,
    const char *format_ext,
    char *out,
    size_t out_cap
);

/**
 * Write a fresh documented Strict INI configuration file at `config_path`.
 * Refuses to overwrite an existing file unless `force` is true.
 *
 * @param config_path Target file path (parent directories are created 0700).
 * @param force       When true, atomically replace an existing file.
 * @return SCRATCH_XDG_OK on success, SCRATCH_XDG_ERR_EXISTS if file exists and
 *         `!force`, or another negative error code on failure.
 */
scratch_xdg_status_t scratch_xdg_init_config(const char *config_path, bool force);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_XDG_H */
