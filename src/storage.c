/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file storage.c
 * @brief Atomic buffer, archive snapshot, and window-state persistence (NASA Power of 10).
 */

#include "storage.h"

#include <assert.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/** Maximum read/write loop iterations for bounded I/O. */
#define SCRATCH_STORAGE_MAX_IO_LOOPS 4096U

/** Maximum unique temp-file creation attempts. */
#define SCRATCH_STORAGE_MAX_TMP_TRIES 64U

/** Maximum directory entries scanned in `<archives_dir>`. */
#define SCRATCH_STORAGE_MAX_DIR_SCAN 1024U

/** Maximum archive collision suffix attempts per second. */
#define SCRATCH_STORAGE_MAX_NAME_TRIES 100U

/** Maximum sanitized archive reason tag length. */
#define SCRATCH_STORAGE_MAX_REASON_LEN 32U

/** Maximum formatted daily date divider length. */
#define SCRATCH_STORAGE_DIVIDER_MAX 64U

static scratch_storage_status_t write_all_fd(int fd, const char *data, size_t len) {
    assert(fd >= 0);
    assert(len <= SCRATCH_MAX_BUFFER_BYTES);

    if (len == 0U) {
        return SCRATCH_STORAGE_OK;
    }
    if (data == NULL) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }

    size_t offset = 0U;
    for (size_t i = 0U; i < SCRATCH_STORAGE_MAX_IO_LOOPS && offset < len; ++i) {
        const ssize_t n = write(fd, data + offset, len - offset);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return SCRATCH_STORAGE_ERR_IO;
        }
        offset += (size_t)n;
    }
    return (offset == len) ? SCRATCH_STORAGE_OK : SCRATCH_STORAGE_ERR_IO;
}

static scratch_storage_status_t fsync_dir_path(const char *dir_path) {
    assert(dir_path != NULL);
    assert(dir_path[0] == '/');

    const int dirfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        return SCRATCH_STORAGE_ERR_IO;
    }
    const int sync_rc = fsync(dirfd);
    const int sync_err = (sync_rc != 0) ? errno : 0;
    const int close_rc = close(dirfd);
    if (sync_rc != 0 && sync_err != EINVAL && sync_err != EROFS) {
        return SCRATCH_STORAGE_ERR_IO;
    }
    return (close_rc == 0) ? SCRATCH_STORAGE_OK : SCRATCH_STORAGE_ERR_IO;
}

static scratch_storage_status_t atomic_write_file(
    const char *dir_path,
    const char *target_path,
    const char *data,
    size_t len
) {
    assert(dir_path != NULL);
    assert(target_path != NULL);

    if (len > SCRATCH_MAX_BUFFER_BYTES || (len > 0U && data == NULL)) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }

    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        ts.tv_sec = 0;
        ts.tv_nsec = 0;
    }

    const unsigned long pid_val = (unsigned long)getpid();
    char tmp_path[SCRATCH_PATH_MAX];
    int fd = -1;

    for (size_t attempt = 0U; attempt < SCRATCH_STORAGE_MAX_TMP_TRIES; ++attempt) {
        const int n = snprintf(
            tmp_path,
            sizeof(tmp_path),
            "%s/.scratch.tmp.%lu.%ld.%zu",
            dir_path,
            pid_val,
            (long)ts.tv_nsec,
            attempt
        );
        if (n < 0 || (size_t)n >= sizeof(tmp_path)) {
            return SCRATCH_STORAGE_ERR_INVALID;
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600U);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return SCRATCH_STORAGE_ERR_IO;
        }
    }

    if (fd < 0) {
        return SCRATCH_STORAGE_ERR_IO;
    }

    const scratch_storage_status_t wst = write_all_fd(fd, data, len);
    const int sync_rc = (wst == SCRATCH_STORAGE_OK) ? fsync(fd) : -1;
    const int close_rc = close(fd);
    if (wst != SCRATCH_STORAGE_OK || sync_rc != 0 || close_rc != 0) {
        (void)unlink(tmp_path);
        return SCRATCH_STORAGE_ERR_IO;
    }

    if (rename(tmp_path, target_path) != 0) {
        (void)unlink(tmp_path);
        return SCRATCH_STORAGE_ERR_IO;
    }
    return fsync_dir_path(dir_path);
}

static scratch_storage_status_t read_regular_file(
    const char *path,
    char **out_text,
    size_t *out_len
) {
    assert(path != NULL);
    assert(out_text != NULL);
    assert(out_len != NULL);

    *out_text = NULL;
    *out_len = 0U;

    const int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return (errno == ENOENT) ? SCRATCH_STORAGE_ERR_NOT_FOUND : SCRATCH_STORAGE_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)close(fd);
        return SCRATCH_STORAGE_ERR_IO;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)SCRATCH_MAX_BUFFER_BYTES) {
        (void)close(fd);
        return SCRATCH_STORAGE_ERR_TOO_LARGE;
    }

    const size_t expected = (size_t)st.st_size;
    char *buf = (char *)malloc(expected + 1U);
    if (buf == NULL) {
        (void)close(fd);
        return SCRATCH_STORAGE_ERR_OOM;
    }

    size_t total = 0U;
    for (size_t i = 0U; i < SCRATCH_STORAGE_MAX_IO_LOOPS && total < expected; ++i) {
        const ssize_t n = read(fd, buf + total, expected - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            (void)close(fd);
            return SCRATCH_STORAGE_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    char extra = '\0';
    const ssize_t extra_n = read(fd, &extra, 1U);
    (void)close(fd);
    if (extra_n > 0) {
        free(buf);
        return SCRATCH_STORAGE_ERR_TOO_LARGE;
    }

    buf[total] = '\0';
    *out_text = buf;
    *out_len = total;
    return SCRATCH_STORAGE_OK;
}

static int acquire_data_lock(const scratch_xdg_paths_t *paths) {
    assert(paths != NULL);
    assert(paths->data_home[0] == '/');

    char lock_path[SCRATCH_PATH_MAX];
    const int n = snprintf(lock_path, sizeof(lock_path), "%s/.scratch.lock", paths->data_home);
    if (n < 0 || (size_t)n >= sizeof(lock_path)) {
        return -1;
    }

    int fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600U);
    if (fd < 0 && errno == ENOENT) {
        if (scratch_xdg_ensure_dirs(paths) != SCRATCH_XDG_OK) {
            return -1;
        }
        fd = open(lock_path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600U);
    }
    if (fd < 0) {
        return -1;
    }

    for (size_t i = 0U; i < SCRATCH_STORAGE_MAX_TMP_TRIES; ++i) {
        if (flock(fd, LOCK_EX) == 0) {
            return fd;
        }
        if (errno != EINTR) {
            break;
        }
    }
    (void)close(fd);
    return -1;
}

static void release_data_lock(int lock_fd) {
    assert(lock_fd >= 0);
    assert(LOCK_UN != 0);
    (void)flock(lock_fd, LOCK_UN);
    (void)close(lock_fd);
}

static scratch_storage_status_t load_buffer_unlocked(
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    char **out_text,
    size_t *out_len
) {
    assert(paths != NULL);
    assert(out_text != NULL);
    assert(out_len != NULL);

    static const char *const fallback_exts[3] = { "md", "org", "txt" };
    const char *primary = scratch_format_mode_extension(fmt);
    char candidate[SCRATCH_PATH_MAX];

    if (scratch_xdg_buffer_path(paths, primary, candidate, sizeof(candidate)) != SCRATCH_XDG_OK) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }

    scratch_storage_status_t st = read_regular_file(candidate, out_text, out_len);
    if (st != SCRATCH_STORAGE_ERR_NOT_FOUND) {
        return st;
    }

    for (size_t i = 0U; i < 3U; ++i) {
        if (strcmp(fallback_exts[i], primary) == 0) {
            continue;
        }
        if (scratch_xdg_buffer_path(paths, fallback_exts[i], candidate, sizeof(candidate)) != SCRATCH_XDG_OK) {
            continue;
        }
        st = read_regular_file(candidate, out_text, out_len);
        if (st != SCRATCH_STORAGE_ERR_NOT_FOUND) {
            return st;
        }
    }

    char *empty = (char *)calloc(1U, 1U);
    if (empty == NULL) {
        return SCRATCH_STORAGE_ERR_OOM;
    }
    *out_text = empty;
    *out_len = 0U;
    return SCRATCH_STORAGE_OK;
}

scratch_storage_status_t scratch_storage_load_buffer(
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    char **out_text,
    size_t *out_len
) {
    if (paths == NULL || out_text == NULL || out_len == NULL) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    assert(paths != NULL);
    assert(out_text != NULL);

    return load_buffer_unlocked(paths, fmt, out_text, out_len);
}

scratch_storage_status_t scratch_storage_save_buffer(
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *text,
    size_t len
) {
    if (paths == NULL || (len > 0U && text == NULL)) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    if (len > SCRATCH_MAX_BUFFER_BYTES) {
        return SCRATCH_STORAGE_ERR_TOO_LARGE;
    }
    assert(paths != NULL);
    assert(len <= SCRATCH_MAX_BUFFER_BYTES);

    char target[SCRATCH_PATH_MAX];
    const char *ext = scratch_format_mode_extension(fmt);
    if (scratch_xdg_buffer_path(paths, ext, target, sizeof(target)) != SCRATCH_XDG_OK) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }

    const int lock_fd = acquire_data_lock(paths);
    if (lock_fd < 0) {
        return SCRATCH_STORAGE_ERR_LOCK;
    }

    const scratch_storage_status_t st = atomic_write_file(paths->data_home, target, text, len);
    release_data_lock(lock_fd);
    return st;
}

static size_t format_daily_divider(scratch_format_mode_t fmt, char *out, size_t out_cap) {
    assert(out != NULL);
    assert(out_cap >= SCRATCH_STORAGE_DIVIDER_MAX);

    const time_t now = time(NULL);
    struct tm tm_now;
    if (localtime_r(&now, &tm_now) == NULL) {
        return 0U;
    }

    const int year = tm_now.tm_year + 1900;
    const int mon = tm_now.tm_mon + 1;
    const int day = tm_now.tm_mday;
    int n = 0;

    if (fmt == SCRATCH_FORMAT_MARKDOWN) {
        n = snprintf(out, out_cap, "## %04d-%02d-%02d", year, mon, day);
    } else if (fmt == SCRATCH_FORMAT_ORG) {
        n = snprintf(out, out_cap, "* %04d-%02d-%02d", year, mon, day);
    } else {
        n = snprintf(out, out_cap, "--- %04d-%02d-%02d ---", year, mon, day);
    }

    return (n > 0 && (size_t)n < out_cap) ? (size_t)n : 0U;
}

static bool buffer_contains_line(const char *buf, size_t buf_len, const char *line, size_t line_len) {
    assert(line != NULL);
    assert(line_len > 0U);

    if (buf == NULL || buf_len < line_len) {
        return false;
    }

    size_t pos = 0U;
    for (size_t iter = 0U; iter < SCRATCH_MAX_BUFFER_BYTES && pos < buf_len; ++iter) {
        size_t end = pos;
        while (end < buf_len && buf[end] != '\n') {
            end++;
        }
        size_t content_len = end - pos;
        if (content_len > 0U && buf[pos + content_len - 1U] == '\r') {
            content_len--;
        }
        if (content_len == line_len && memcmp(buf + pos, line, line_len) == 0) {
            return true;
        }
        if (end >= buf_len) {
            break;
        }
        pos = end + 1U;
    }
    return false;
}

static size_t merge_prepend_into(
    char *dst,
    const char *existing,
    size_t existing_len,
    const char *incoming,
    size_t incoming_len,
    const char *divider,
    size_t divider_len
) {
    assert(dst != NULL);
    assert(divider_len <= SCRATCH_STORAGE_DIVIDER_MAX);

    size_t pos = 0U;
    if (divider_len > 0U) {
        memcpy(dst + pos, divider, divider_len);
        pos += divider_len;
        dst[pos++] = '\n';
    }
    if (incoming_len > 0U) {
        memcpy(dst + pos, incoming, incoming_len);
        pos += incoming_len;
    }
    if (existing_len > 0U) {
        if (pos > 0U && dst[pos - 1U] != '\n') {
            dst[pos++] = '\n';
        }
        memcpy(dst + pos, existing, existing_len);
        pos += existing_len;
    }
    return pos;
}

static size_t merge_append_into(
    char *dst,
    const char *existing,
    size_t existing_len,
    const char *incoming,
    size_t incoming_len,
    const char *divider,
    size_t divider_len
) {
    assert(dst != NULL);
    assert(divider_len <= SCRATCH_STORAGE_DIVIDER_MAX);

    size_t pos = 0U;
    if (existing_len > 0U) {
        memcpy(dst + pos, existing, existing_len);
        pos += existing_len;
    }
    if (divider_len > 0U) {
        if (pos > 0U && dst[pos - 1U] != '\n') {
            dst[pos++] = '\n';
        }
        if (pos > 0U) {
            dst[pos++] = '\n';
        }
        memcpy(dst + pos, divider, divider_len);
        pos += divider_len;
        dst[pos++] = '\n';
    } else if (pos > 0U && incoming_len > 0U && dst[pos - 1U] != '\n') {
        dst[pos++] = '\n';
    }
    if (incoming_len > 0U) {
        memcpy(dst + pos, incoming, incoming_len);
        pos += incoming_len;
    }
    return pos;
}

static scratch_storage_status_t build_merged_buffer(
    const char *existing,
    size_t existing_len,
    const char *incoming,
    size_t incoming_len,
    const char *divider,
    size_t divider_len,
    bool prepend,
    char **out_merged,
    size_t *out_len
) {
    assert(out_merged != NULL);
    assert(out_len != NULL);

    if (existing_len > SCRATCH_MAX_BUFFER_BYTES ||
        incoming_len > SCRATCH_MAX_BUFFER_BYTES ||
        divider_len > SCRATCH_STORAGE_DIVIDER_MAX) {
        return SCRATCH_STORAGE_ERR_TOO_LARGE;
    }

    const size_t max_needed = existing_len + incoming_len + divider_len + 4U;
    if (max_needed > SCRATCH_MAX_BUFFER_BYTES + 4U) {
        return SCRATCH_STORAGE_ERR_TOO_LARGE;
    }

    char *dst = (char *)malloc(max_needed + 1U);
    if (dst == NULL) {
        return SCRATCH_STORAGE_ERR_OOM;
    }

    const size_t pos = prepend
        ? merge_prepend_into(dst, existing, existing_len, incoming, incoming_len, divider, divider_len)
        : merge_append_into(dst, existing, existing_len, incoming, incoming_len, divider, divider_len);

    if (pos > SCRATCH_MAX_BUFFER_BYTES) {
        free(dst);
        return SCRATCH_STORAGE_ERR_TOO_LARGE;
    }

    dst[pos] = '\0';
    *out_merged = dst;
    *out_len = pos;
    return SCRATCH_STORAGE_OK;
}

static scratch_storage_status_t append_buffer_locked(
    const scratch_xdg_paths_t *paths,
    const char *target,
    scratch_format_mode_t fmt,
    const char *incoming,
    size_t incoming_len,
    bool prepend,
    bool daily_divider,
    size_t *out_new_len
) {
    assert(paths != NULL);
    assert(target != NULL);

    char *existing = NULL;
    size_t existing_len = 0U;
    scratch_storage_status_t st = load_buffer_unlocked(paths, fmt, &existing, &existing_len);
    if (st != SCRATCH_STORAGE_OK) {
        return st;
    }

    char divider[SCRATCH_STORAGE_DIVIDER_MAX];
    size_t divider_len = 0U;
    if (daily_divider) {
        divider_len = format_daily_divider(fmt, divider, sizeof(divider));
        if (divider_len > 0U && buffer_contains_line(existing, existing_len, divider, divider_len)) {
            divider_len = 0U;
        }
    }

    char *merged = NULL;
    size_t merged_len = 0U;
    st = build_merged_buffer(
        existing, existing_len, incoming, incoming_len, divider, divider_len, prepend, &merged, &merged_len
    );
    free(existing);

    if (st == SCRATCH_STORAGE_OK) {
        st = atomic_write_file(paths->data_home, target, merged, merged_len);
        if (st == SCRATCH_STORAGE_OK && out_new_len != NULL) {
            *out_new_len = merged_len;
        }
    }
    free(merged);
    return st;
}

scratch_storage_status_t scratch_storage_append_buffer(
    const scratch_xdg_paths_t *paths,
    scratch_format_mode_t fmt,
    const char *incoming,
    size_t incoming_len,
    bool prepend,
    bool daily_divider,
    size_t *out_new_len
) {
    if (paths == NULL || (incoming_len > 0U && incoming == NULL)) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    if (incoming_len > SCRATCH_MAX_BUFFER_BYTES) {
        return SCRATCH_STORAGE_ERR_TOO_LARGE;
    }
    assert(paths != NULL);
    assert(incoming_len <= SCRATCH_MAX_BUFFER_BYTES);

    char target[SCRATCH_PATH_MAX];
    const char *ext = scratch_format_mode_extension(fmt);
    if (scratch_xdg_buffer_path(paths, ext, target, sizeof(target)) != SCRATCH_XDG_OK) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }

    const int lock_fd = acquire_data_lock(paths);
    if (lock_fd < 0) {
        return SCRATCH_STORAGE_ERR_LOCK;
    }

    const scratch_storage_status_t st = append_buffer_locked(
        paths, target, fmt, incoming, incoming_len, prepend, daily_divider, out_new_len
    );
    release_data_lock(lock_fd);
    return st;
}

static void sanitize_reason(const char *reason, char *out, size_t out_cap) {
    assert(out != NULL);
    assert(out_cap > 16U);

    size_t dst = 0U;
    if (reason != NULL) {
        for (size_t i = 0U; i < SCRATCH_STORAGE_MAX_REASON_LEN && reason[i] != '\0' && dst + 1U < out_cap; ++i) {
            const unsigned char ch = (unsigned char)reason[i];
            if (isalnum(ch) || ch == '_' || ch == '-') {
                out[dst++] = (char)tolower(ch);
            } else if (ch == ' ' || ch == '.') {
                out[dst++] = '-';
            }
        }
    }
    if (dst == 0U) {
        (void)snprintf(out, out_cap, "%s", "snapshot");
    } else {
        out[dst] = '\0';
    }
}

static bool is_valid_archive_filename(const char *name) {
    assert(SCRATCH_MAX_ARCHIVE_NAME > 8U);
    if (name == NULL || name[0] == '\0' || name[0] == '.') {
        return false;
    }

    const size_t len = strnlen(name, SCRATCH_MAX_ARCHIVE_NAME);
    assert(len <= SCRATCH_MAX_ARCHIVE_NAME);
    if (len < 4U || len >= SCRATCH_MAX_ARCHIVE_NAME) {
        return false;
    }
    if (strcmp(name + len - 3U, ".md") != 0) {
        return false;
    }

    for (size_t i = 0U; i < len; ++i) {
        const unsigned char ch = (unsigned char)name[i];
        if (!isalnum(ch) && ch != '.' && ch != '_' && ch != '-') {
            return false;
        }
        if (ch == '.' && i + 1U < len && name[i + 1U] == '.') {
            return false;
        }
    }
    return true;
}

static int compare_archives_newest_first(const void *a, const void *b) {
    const scratch_archive_entry_t *ea = (const scratch_archive_entry_t *)a;
    const scratch_archive_entry_t *eb = (const scratch_archive_entry_t *)b;
    assert(ea != NULL);
    assert(eb != NULL);

    /* Lexicographical descending on YYYYMMDD-HHMMSS-... puts newest first deterministically. */
    const int cmp = strcmp(eb->filename, ea->filename);
    if (cmp != 0) {
        return cmp;
    }
    if (eb->mtime_epoch > ea->mtime_epoch) {
        return 1;
    }
    return (eb->mtime_epoch < ea->mtime_epoch) ? -1 : 0;
}

static scratch_storage_status_t scan_archives_sorted(
    const char *archives_dir,
    scratch_archive_entry_t *entries,
    size_t cap,
    size_t *out_count
) {
    assert(archives_dir != NULL);
    assert(entries != NULL);
    assert(out_count != NULL);

    *out_count = 0U;
    DIR *dir = opendir(archives_dir);
    if (dir == NULL) {
        return (errno == ENOENT) ? SCRATCH_STORAGE_OK : SCRATCH_STORAGE_ERR_IO;
    }

    size_t count = 0U;
    for (size_t iter = 0U; iter < SCRATCH_STORAGE_MAX_DIR_SCAN; ++iter) {
        const struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            break;
        }
        if (!is_valid_archive_filename(ent->d_name)) {
            continue;
        }

        char full_path[SCRATCH_PATH_MAX];
        const int n = snprintf(full_path, sizeof(full_path), "%s/%s", archives_dir, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(full_path)) {
            continue;
        }

        struct stat st;
        if (lstat(full_path, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }

        if (count < cap) {
            const size_t name_len = strnlen(ent->d_name, SCRATCH_MAX_ARCHIVE_NAME - 1U);
            memcpy(entries[count].filename, ent->d_name, name_len);
            entries[count].filename[name_len] = '\0';
            entries[count].size_bytes = (st.st_size > 0) ? (size_t)st.st_size : 0U;
            entries[count].mtime_epoch = (int64_t)st.st_mtime;
            count++;
        }
    }
    (void)closedir(dir);

    if (count > 1U) {
        qsort(entries, count, sizeof(entries[0]), compare_archives_newest_first);
    }
    *out_count = count;
    return SCRATCH_STORAGE_OK;
}

static void prune_excess_archives(const char *archives_dir) {
    assert(archives_dir != NULL);
    assert(SCRATCH_MAX_ARCHIVES > 0U);

    scratch_archive_entry_t *all = (scratch_archive_entry_t *)calloc(
        SCRATCH_STORAGE_MAX_DIR_SCAN,
        sizeof(scratch_archive_entry_t)
    );
    if (all == NULL) {
        return;
    }

    size_t count = 0U;
    if (scan_archives_sorted(archives_dir, all, SCRATCH_STORAGE_MAX_DIR_SCAN, &count) == SCRATCH_STORAGE_OK) {
        for (size_t i = SCRATCH_MAX_ARCHIVES; i < count; ++i) {
            char victim[SCRATCH_PATH_MAX];
            const int n = snprintf(victim, sizeof(victim), "%s/%s", archives_dir, all[i].filename);
            if (n > 0 && (size_t)n < sizeof(victim)) {
                (void)unlink(victim);
            }
        }
    }
    free(all);
}

static int format_archive_basename(
    const struct tm *tm_now,
    const char *clean_reason,
    size_t seq,
    char *out_basename,
    size_t basename_cap
) {
    assert(tm_now != NULL);
    assert(clean_reason != NULL);
    assert(out_basename != NULL);

    if (seq == 0U) {
        return snprintf(
            out_basename, basename_cap, "%04d%02d%02d-%02d%02d%02d-%s.md",
            tm_now->tm_year + 1900, tm_now->tm_mon + 1, tm_now->tm_mday,
            tm_now->tm_hour, tm_now->tm_min, tm_now->tm_sec, clean_reason
        );
    }
    return snprintf(
        out_basename, basename_cap, "%04d%02d%02d-%02d%02d%02d-%s_%03zu.md",
        tm_now->tm_year + 1900, tm_now->tm_mon + 1, tm_now->tm_mday,
        tm_now->tm_hour, tm_now->tm_min, tm_now->tm_sec, clean_reason, seq
    );
}

static int check_archive_seq_exists(
    const char *archives_dir,
    const char *clean_reason,
    const struct tm *tm_now,
    size_t seq
) {
    assert(archives_dir != NULL);
    assert(clean_reason != NULL);
    assert(tm_now != NULL);

    char cand_base[SCRATCH_MAX_ARCHIVE_NAME];
    char cand_path[SCRATCH_PATH_MAX];
    const int bn = format_archive_basename(tm_now, clean_reason, seq, cand_base, sizeof(cand_base));
    if (bn < 0 || (size_t)bn >= sizeof(cand_base)) {
        return -1;
    }
    const int tn = snprintf(cand_path, sizeof(cand_path), "%s/%s", archives_dir, cand_base);
    if (tn < 0 || (size_t)tn >= sizeof(cand_path)) {
        return -1;
    }
    struct stat st;
    if (lstat(cand_path, &st) == 0) {
        return 1;
    }
    return (errno == ENOENT) ? 0 : -1;
}

static scratch_storage_status_t select_unique_archive_path(
    const char *archives_dir,
    const char *clean_reason,
    const struct tm *tm_now,
    char *out_basename,
    size_t basename_cap,
    char *out_target,
    size_t target_cap
) {
    assert(archives_dir != NULL);
    assert(clean_reason != NULL);
    assert(tm_now != NULL);

    size_t start_seq = 0U;
    const int s0 = check_archive_seq_exists(archives_dir, clean_reason, tm_now, 0U);
    if (s0 < 0) {
        return SCRATCH_STORAGE_ERR_IO;
    }
    size_t next_seq = SCRATCH_STORAGE_MAX_NAME_TRIES;
    if (s0 == 0) {
        /* If seq=0 was pruned during a >64/sec burst, seq=64 must exist in [1..99]. */
        const int s64 = check_archive_seq_exists(
            archives_dir, clean_reason, tm_now, SCRATCH_MAX_ARCHIVES
        );
        if (s64 < 0) {
            return SCRATCH_STORAGE_ERR_IO;
        }
        if (s64 == 0) {
            next_seq = 0U;
        } else {
            start_seq = SCRATCH_MAX_ARCHIVES + 1U;
        }
    } else {
        start_seq = 1U;
    }

    for (size_t seq = start_seq; next_seq >= SCRATCH_STORAGE_MAX_NAME_TRIES
         && seq < SCRATCH_STORAGE_MAX_NAME_TRIES; ++seq) {
        const int ex = check_archive_seq_exists(archives_dir, clean_reason, tm_now, seq);
        if (ex < 0) {
            return SCRATCH_STORAGE_ERR_IO;
        }
        if (ex == 0) {
            next_seq = seq;
            break;
        }
    }

    if (next_seq >= SCRATCH_STORAGE_MAX_NAME_TRIES) {
        return SCRATCH_STORAGE_ERR_IO;
    }
    const int bn = format_archive_basename(tm_now, clean_reason, next_seq, out_basename, basename_cap);
    if (bn < 0 || (size_t)bn >= basename_cap) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    const int tn = snprintf(out_target, target_cap, "%s/%s", archives_dir, out_basename);
    return (tn > 0 && (size_t)tn < target_cap) ? SCRATCH_STORAGE_OK : SCRATCH_STORAGE_ERR_INVALID;
}

scratch_storage_status_t scratch_storage_archive_snapshot(
    const scratch_xdg_paths_t *paths,
    const char *reason,
    const char *text,
    size_t len,
    char *out_filename,
    size_t out_filename_cap
) {
    if (paths == NULL || (len > 0U && text == NULL)) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    if (len > SCRATCH_MAX_BUFFER_BYTES) {
        return SCRATCH_STORAGE_ERR_TOO_LARGE;
    }
    assert(paths != NULL);
    assert(len <= SCRATCH_MAX_BUFFER_BYTES);

    struct stat ast;
    if (stat(paths->archives_dir, &ast) != 0 && scratch_xdg_ensure_dirs(paths) != SCRATCH_XDG_OK) {
        return SCRATCH_STORAGE_ERR_IO;
    }

    char clean_reason[SCRATCH_STORAGE_MAX_REASON_LEN + 1U];
    sanitize_reason(reason, clean_reason, sizeof(clean_reason));

    const time_t now = time(NULL);
    struct tm tm_now;
    if (localtime_r(&now, &tm_now) == NULL) {
        return SCRATCH_STORAGE_ERR_IO;
    }

    const int lock_fd = acquire_data_lock(paths);
    if (lock_fd < 0) {
        return SCRATCH_STORAGE_ERR_LOCK;
    }

    char basename[SCRATCH_MAX_ARCHIVE_NAME];
    char target[SCRATCH_PATH_MAX];
    scratch_storage_status_t st = select_unique_archive_path(
        paths->archives_dir, clean_reason, &tm_now, basename, sizeof(basename), target, sizeof(target)
    );
    if (st == SCRATCH_STORAGE_OK) {
        st = atomic_write_file(paths->archives_dir, target, text, len);
    }
    if (st == SCRATCH_STORAGE_OK) {
        prune_excess_archives(paths->archives_dir);
    }
    release_data_lock(lock_fd);

    if (st == SCRATCH_STORAGE_OK && out_filename != NULL && out_filename_cap > 0U) {
        (void)snprintf(out_filename, out_filename_cap, "%s", basename);
    }
    return st;
}

scratch_storage_status_t scratch_storage_list_archives(
    const scratch_xdg_paths_t *paths,
    scratch_archive_entry_t *out_entries,
    size_t max_entries,
    size_t *out_count
) {
    if (paths == NULL || out_count == NULL || (max_entries > 0U && out_entries == NULL)) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    assert(paths != NULL);
    assert(out_count != NULL);

    *out_count = 0U;
    if (max_entries == 0U) {
        return SCRATCH_STORAGE_OK;
    }

    scratch_archive_entry_t *all = (scratch_archive_entry_t *)calloc(
        SCRATCH_STORAGE_MAX_DIR_SCAN,
        sizeof(scratch_archive_entry_t)
    );
    if (all == NULL) {
        return SCRATCH_STORAGE_ERR_OOM;
    }

    size_t total = 0U;
    const scratch_storage_status_t st = scan_archives_sorted(
        paths->archives_dir,
        all,
        SCRATCH_STORAGE_MAX_DIR_SCAN,
        &total
    );
    if (st == SCRATCH_STORAGE_OK) {
        const size_t copy_n = (total < max_entries) ? total : max_entries;
        if (copy_n > 0U) {
            memcpy(out_entries, all, copy_n * sizeof(scratch_archive_entry_t));
        }
        *out_count = copy_n;
    }
    free(all);
    return st;
}

scratch_storage_status_t scratch_storage_read_archive(
    const scratch_xdg_paths_t *paths,
    const char *filename,
    char **out_text,
    size_t *out_len
) {
    if (paths == NULL || out_text == NULL || out_len == NULL || !is_valid_archive_filename(filename)) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    assert(paths != NULL);
    assert(filename != NULL);

    char full_path[SCRATCH_PATH_MAX];
    const int n = snprintf(full_path, sizeof(full_path), "%s/%s", paths->archives_dir, filename);
    if (n < 0 || (size_t)n >= sizeof(full_path)) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    return read_regular_file(full_path, out_text, out_len);
}

scratch_storage_status_t scratch_storage_save_window_state(
    const scratch_xdg_paths_t *paths,
    int width,
    int height,
    scratch_window_mode_t mode
) {
    if (paths == NULL ||
        width < SCRATCH_WINDOW_WIDTH_MIN || width > SCRATCH_WINDOW_WIDTH_MAX ||
        height < SCRATCH_WINDOW_HEIGHT_MIN || height > SCRATCH_WINDOW_HEIGHT_MAX) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    assert(paths != NULL);
    assert(width >= SCRATCH_WINDOW_WIDTH_MIN);

    char ini[256];
    const int n = snprintf(
        ini,
        sizeof(ini),
        "[window]\nwidth = %d\nheight = %d\nmode = %s\n",
        width,
        height,
        scratch_window_mode_name(mode)
    );
    if (n < 0 || (size_t)n >= sizeof(ini)) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    scratch_storage_status_t st = atomic_write_file(
        paths->state_home, paths->window_state, ini, (size_t)n
    );
    if (st != SCRATCH_STORAGE_OK && scratch_xdg_ensure_dirs(paths) == SCRATCH_XDG_OK) {
        st = atomic_write_file(paths->state_home, paths->window_state, ini, (size_t)n);
    }
    return st;
}

scratch_storage_status_t scratch_storage_load_window_state(
    const scratch_xdg_paths_t *paths,
    scratch_window_state_t *out_state
) {
    if (paths == NULL || out_state == NULL) {
        return SCRATCH_STORAGE_ERR_INVALID;
    }
    assert(paths != NULL);
    assert(out_state != NULL);

    memset(out_state, 0, sizeof(*out_state));

    struct stat st;
    if (lstat(paths->window_state, &st) != 0) {
        return (errno == ENOENT) ? SCRATCH_STORAGE_OK : SCRATCH_STORAGE_ERR_IO;
    }
    if (!S_ISREG(st.st_mode)) {
        return SCRATCH_STORAGE_ERR_IO;
    }

    scratch_config_t cfg;
    scratch_config_error_t err;
    scratch_config_init_defaults(&cfg);
    if (scratch_config_load_file(&cfg, paths->window_state, true, &err) != SCRATCH_CFG_OK) {
        return SCRATCH_STORAGE_ERR_IO;
    }

    out_state->width = cfg.window_width;
    out_state->height = cfg.window_height;
    out_state->mode = cfg.window_mode;
    out_state->valid = true;
    return SCRATCH_STORAGE_OK;
}
