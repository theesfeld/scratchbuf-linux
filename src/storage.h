/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file storage.h
 * @brief Atomic persistence for the scratch buffer, archive snapshots, and window state.
 */

#ifndef SCRATCHBUF_STORAGE_H
#define SCRATCHBUF_STORAGE_H

#include "config.h"
#include "xdg.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum scratch buffer size in bytes (1 MiB). */
#define SCRATCH_MAX_BUFFER_BYTES 1048576U

/** Maximum retained archive snapshots inside `<data_home>/archives`. */
#define SCRATCH_MAX_ARCHIVES 64U

/** Maximum archive filename length including trailing NUL. */
#define SCRATCH_MAX_ARCHIVE_NAME 128U

/** Status codes returned by storage routines. */
typedef enum {
    SCRATCH_STORAGE_OK = 0,
    SCRATCH_STORAGE_ERR_INVALID = -1,
    SCRATCH_STORAGE_ERR_IO = -2,
    SCRATCH_STORAGE_ERR_TOO_LARGE = -3,
    SCRATCH_STORAGE_ERR_NOT_FOUND = -4,
    SCRATCH_STORAGE_ERR_OOM = -5,
    SCRATCH_STORAGE_ERR_LOCK = -6
} scratch_storage_status_t;

/** Metadata for a single timestamped archive snapshot. */
typedef struct {
    char filename[SCRATCH_MAX_ARCHIVE_NAME];
    size_t size_bytes;
    int64_t mtime_epoch;
} scratch_archive_entry_t;

/** Persisted window geometry and presentation mode stored in `<state_home>/window.ini`. */
typedef struct {
    int width;
    int height;
    scratch_window_mode_t mode;
    bool valid;
} scratch_window_state_t;

/**
 * Load the scratch buffer from `<data_home>/scratch.<ext>`.
 * If the file for `fmt` does not exist yet, falls back to an existing
 * `scratch.md`, `scratch.org`, or `scratch.txt` in `<data_home>`.
 * If no buffer exists on disk, returns an empty heap-allocated string.
 * Enforces regular-file check (`fstat`) and `<= SCRATCH_MAX_BUFFER_BYTES`.
 *
 * @param paths    Resolved XDG paths.
 * @param fmt      Active editor formatting mode.
 * @param out_text Receives heap-allocated NUL-terminated UTF-8 buffer (caller `free()`s).
 * @param out_len  Receives byte length excluding trailing NUL.
 * @return SCRATCH_STORAGE_OK on success, or negative status on failure.
 */
scratch_storage_status_t scratch_storage_load_buffer(
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    char **out_text,
    size_t *out_len
);

/**
 * Atomically save `text[0..len]` to `<data_home>/scratch.<ext>` under an
 * exclusive `flock` lock using `O_CREAT|O_EXCL|O_NOFOLLOW` mode `0600`,
 * `fsync(fd)`, `rename()`, and `fsync(dirfd)`.
 *
 * @param paths Resolved XDG paths.
 * @param fmt   Active editor formatting mode.
 * @param text  Buffer bytes to persist (may be empty if `len == 0`).
 * @param len   Byte length (`<= SCRATCH_MAX_BUFFER_BYTES`).
 * @return SCRATCH_STORAGE_OK on success, or negative status on failure.
 */
scratch_storage_status_t scratch_storage_save_buffer(
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *text,
    size_t len
);

/**
 * Atomically load, append or prepend `incoming[0..incoming_len]`, optionally
 * inserting a deduplicated Gregorian ISO daily date divider (`## YYYY-MM-DD`,
 * `* YYYY-MM-DD`, or `--- YYYY-MM-DD ---`), and persist under exclusive `flock`.
 *
 * @param paths         Resolved XDG paths.
 * @param fmt           Active editor formatting mode.
 * @param incoming      UTF-8 text to append or prepend.
 * @param incoming_len  Byte length of `incoming`.
 * @param prepend       When true, insert at the top; otherwise append at the bottom.
 * @param daily_divider When true, ensure today's ISO date divider exists once.
 * @param out_new_len   Optional pointer receiving the resulting buffer byte length.
 * @return SCRATCH_STORAGE_OK on success, or negative status on failure.
 */
scratch_storage_status_t scratch_storage_append_buffer(
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *incoming,
    size_t incoming_len,
    bool prepend,
    bool daily_divider,
    size_t *out_new_len
);

/**
 * Persist a timestamped archive snapshot `<archives_dir>/YYYYMMDD-HHMMSS-<reason>.md`
 * atomically with mode `0600`, pruning oldest snapshots beyond `SCRATCH_MAX_ARCHIVES` (64).
 *
 * @param paths            Resolved XDG paths.
 * @param reason           Short ASCII tag (sanitized to `[A-Za-z0-9_-]`).
 * @param text             Snapshot contents.
 * @param len              Byte length (`<= SCRATCH_MAX_BUFFER_BYTES`).
 * @param out_filename     Optional buffer receiving created basename.
 * @param out_filename_cap Capacity of `out_filename`.
 * @return SCRATCH_STORAGE_OK on success, or negative status on failure.
 */
scratch_storage_status_t scratch_storage_archive_snapshot(
    const scratch_xdg_paths_t *paths,
    const char *reason,
    const char *text,
    size_t len,
    char *out_filename,
    size_t out_filename_cap
);

/**
 * List archive snapshots in `<archives_dir>` sorted newest-first.
 *
 * @param paths       Resolved XDG paths.
 * @param out_entries Caller-provided array of archive metadata.
 * @param max_entries Maximum entries to write into `out_entries`.
 * @param out_count   Receives the number of populated entries.
 * @return SCRATCH_STORAGE_OK on success, or negative status on failure.
 */
scratch_storage_status_t scratch_storage_list_archives(
    const scratch_xdg_paths_t *paths,
    scratch_archive_entry_t *out_entries,
    size_t max_entries,
    size_t *out_count
);

/**
 * Read a single validated archive snapshot from `<archives_dir>/<filename>`.
 * Rejects path traversal, leading dots, non-regular files, and > 1 MiB payloads.
 *
 * @param paths    Resolved XDG paths.
 * @param filename Single-segment archive basename.
 * @param out_text Receives heap-allocated NUL-terminated text (caller `free()`s).
 * @param out_len  Receives byte length excluding trailing NUL.
 * @return SCRATCH_STORAGE_OK on success, or negative status on failure.
 */
scratch_storage_status_t scratch_storage_read_archive(
    const scratch_xdg_paths_t *paths,
    const char *filename,
    char **out_text,
    size_t *out_len
);

/**
 * Atomically persist window geometry and mode into `<state_home>/window.ini`.
 *
 * @param paths  Resolved XDG paths.
 * @param width  Window width (`SCRATCH_WINDOW_WIDTH_MIN..SCRATCH_WINDOW_WIDTH_MAX`).
 * @param height Window height (`SCRATCH_WINDOW_HEIGHT_MIN..SCRATCH_WINDOW_HEIGHT_MAX`).
 * @param mode   Window presentation mode.
 * @return SCRATCH_STORAGE_OK on success, or negative status on failure.
 */
scratch_storage_status_t scratch_storage_save_window_state(
    const scratch_xdg_paths_t *paths,
    int width,
    int height,
    scratch_window_mode_t mode
);

/**
 * Load persisted window geometry and mode from `<state_home>/window.ini`.
 * If the file does not exist, sets `out_state->valid = false` and returns OK.
 *
 * @param paths     Resolved XDG paths.
 * @param out_state Destination window state struct.
 * @return SCRATCH_STORAGE_OK on success, or negative status on failure.
 */
scratch_storage_status_t scratch_storage_load_window_state(
    const scratch_xdg_paths_t *paths,
    scratch_window_state_t *out_state
);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_STORAGE_H */
