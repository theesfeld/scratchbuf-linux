/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file test_sync_loopback.c
 * @brief Deterministic offline tests for `peer_store`, `ble_sync`, and `sync_net`
 *        (`Noise_XXpsk3` QR pairing + `Noise_IKpsk2` encrypted sync, 3-way merge,
 *        conflict archival, unknown-peer rejection, and verified attachments).
 */

#include "ble_sync.h"
#include "config.h"
#include "mdns_fallback.h"
#include "peer_store.h"
#include "storage.h"
#include "sync_net.h"
#include "xdg.h"

#include <arpa/inet.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/** Maximum entries scanned during directory cleanup or counting. */
#define TEST_MAX_DIR_ENTRIES 256U

/** Temporary test peer environment backed by isolated XDG directories. */
typedef struct {
    char root[256];
    scratch_xdg_paths_t paths;
    scratch_peer_store_t store;
} test_peer_env_t;

/** Pairing thread argument. */
typedef struct {
    scratch_peer_store_t *store;
    const char *device_name;
    int fd;
    bool is_initiator;
    const uint8_t *expected_remote_pub;
    const uint8_t *qr_psk;
    bool accept_sas;
    char recorded_sas[128];
    bool result;
    scratch_peer_record_t out_peer;
} pair_thread_arg_t;

/** Sync exchange thread argument. */
typedef struct {
    scratch_peer_store_t *store;
    const scratch_xdg_paths_t *paths;
    int fd;
    bool is_initiator;
    const char *target_peer_id;
    bool changed;
    bool conflict;
    char conflict_archive[SCRATCH_MAX_ARCHIVE_NAME];
    bool result;
} sync_thread_arg_t;

static void bytes_to_hex_test(const uint8_t *src, size_t len, char *out, size_t cap) {
    static const char HEX[] = "0123456789abcdef";
    assert(src != NULL);
    assert(out != NULL);
    assert(cap >= (len * 2U) + 1U);

    for (size_t i = 0U; i < len; ++i) {
        const unsigned int bv = (unsigned int)src[i];
        out[i * 2U] = HEX[(bv >> 4U) & 0x0FU];
        out[(i * 2U) + 1U] = HEX[bv & 0x0FU];
    }
    out[len * 2U] = '\0';
}

static void init_peer_env(test_peer_env_t *env, const char *tag) {
    assert(env != NULL);
    assert(tag != NULL);

    memset(env, 0, sizeof(*env));
    char tmpl[256];
    const int n = snprintf(tmpl, sizeof(tmpl), "/tmp/scratchbuf_test_%s_XXXXXX", tag);
    assert(n > 0 && (size_t)n < sizeof(tmpl));
    const char *created = mkdtemp(tmpl);
    assert(created != NULL);
    (void)snprintf(env->root, sizeof(env->root), "%s", created);

    char dirs[5][512];
    const char *names[5] = { "cfg", "data", "state", "cache", "run" };
    const char *vars[5] = {
        "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
        "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"
    };
    for (size_t i = 0U; i < 5U; ++i) {
        const int w = snprintf(dirs[i], sizeof(dirs[i]), "%s/%s", env->root, names[i]);
        assert(w > 0 && (size_t)w < sizeof(dirs[i]));
        const int src = setenv(vars[i], dirs[i], 1);
        assert(src == 0);
    }

    const scratch_xdg_status_t r1 = scratch_xdg_resolve(&env->paths);
    const scratch_xdg_status_t r2 = scratch_xdg_ensure_dirs(&env->paths);
    const scratch_peer_status_t r3 = scratch_peer_store_load(&env->paths, &env->store);
    assert(r1 == SCRATCH_XDG_OK);
    assert(r2 == SCRATCH_XDG_OK);
    assert(r3 == SCRATCH_PEER_OK);
}

static void remove_files_in_dir(const char *dir_path) {
    assert(dir_path != NULL);
    assert(dir_path[0] == '/');

    DIR *dir = opendir(dir_path);
    if (dir == NULL) {
        return;
    }
    for (size_t i = 0U; i < TEST_MAX_DIR_ENTRIES; ++i) {
        const struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            break;
        }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char full[SCRATCH_PATH_MAX];
        if (snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name) > 0) {
            (void)unlink(full);
        }
    }
    (void)closedir(dir);
}

static void cleanup_peer_env(test_peer_env_t *env) {
    assert(env != NULL);
    assert(env->root[0] == '/');

    scratch_peer_store_zeroize(&env->store);
    remove_files_in_dir(env->store.base_store_dir);
    remove_files_in_dir(env->paths.attachments_dir);
    remove_files_in_dir(env->paths.archives_dir);
    remove_files_in_dir(env->paths.data_home);
    (void)rmdir(env->store.base_store_dir);
    (void)rmdir(env->paths.attachments_dir);
    (void)rmdir(env->paths.archives_dir);
    (void)rmdir(env->paths.data_home);
    (void)rmdir(env->paths.config_home);
    (void)rmdir(env->paths.state_home);
    (void)rmdir(env->paths.cache_home);
    (void)rmdir(env->paths.runtime_dir);

    char sub[512];
    const char *dirs[5] = { "cfg", "data", "state", "cache", "run" };
    for (size_t i = 0U; i < 5U; ++i) {
        if (snprintf(sub, sizeof(sub), "%s/%s", env->root, dirs[i]) > 0) {
            (void)rmdir(sub);
        }
    }
    (void)rmdir(env->root);
}

static size_t count_txt_files(const char *dir_path) {
    assert(dir_path != NULL);
    assert(dir_path[0] == '/');

    DIR *dir = opendir(dir_path);
    assert(dir != NULL);
    size_t count = 0U;
    for (size_t i = 0U; i < TEST_MAX_DIR_ENTRIES; ++i) {
        const struct dirent *ent = readdir(dir);
        if (ent == NULL) {
            break;
        }
        const size_t nlen = strlen(ent->d_name);
        if (nlen > 4U && strcmp(ent->d_name + nlen - 4U, ".txt") == 0) {
            count++;
        }
    }
    (void)closedir(dir);
    return count;
}

/* ==================== Test 1: peer_store Fail-Closed & Base Store ==================== */

static void test_peer_store_base_eviction(scratch_peer_store_t *store, const char *peer_id) {
    assert(store != NULL);
    assert(peer_id != NULL);

    const scratch_peer_status_t s0 = scratch_peer_store_save_base(store, peer_id, "pinned-ancestor", 15U);
    assert(s0 == SCRATCH_PEER_OK);
    for (size_t i = 0U; i < 40U; ++i) {
        char blob[64];
        const int bn = snprintf(blob, sizeof(blob), "ancestor-blob-number-%zu", i);
        assert(bn > 0);
        const scratch_peer_status_t st = scratch_peer_store_save_base(store, NULL, blob, (size_t)bn);
        assert(st == SCRATCH_PEER_OK);
    }
    const size_t remaining = count_txt_files(store->base_store_dir);
    assert(remaining <= SCRATCH_BASE_STORE_MAX);

    char *loaded_base = NULL;
    size_t loaded_len = 0U;
    const scratch_peer_status_t lst = scratch_peer_store_load_base(store, peer_id, &loaded_base, &loaded_len);
    assert(lst == SCRATCH_PEER_OK);
    assert(loaded_base != NULL && loaded_len == 15U && strcmp(loaded_base, "pinned-ancestor") == 0);
    free(loaded_base);
}

static void check_base_store_perm_rejection(test_peer_env_t *env) {
    assert(env != NULL);
    assert(env->store.base_store_dir[0] == '/');

    int chrc = chmod(env->store.base_store_dir, 0755U);
    assert(chrc == 0);
    scratch_peer_store_t bad_store;
    scratch_peer_status_t st = scratch_peer_store_load(&env->paths, &bad_store);
    assert(st == SCRATCH_PEER_ERR_PERM);
    st = scratch_peer_store_save_base(&env->store, NULL, "blocked", 7U);
    assert(st == SCRATCH_PEER_ERR_PERM);
    chrc = chmod(env->store.base_store_dir, 0700U);
    assert(chrc == 0);
}

static void test_peer_store_permissions_and_eviction(void) {
    _Static_assert(SCRATCH_BASE_STORE_MAX == 32U, "base store cap must be 32");
    test_peer_env_t env;
    init_peer_env(&env, "pstore");

    check_base_store_perm_rejection(&env);

    /* Fail-closed 0600 check on identity.key. */
    int chrc = chmod(env.paths.identity_key, 0644U);
    assert(chrc == 0);
    scratch_peer_store_t bad_store;
    scratch_peer_status_t st = scratch_peer_store_load(&env.paths, &bad_store);
    assert(st == SCRATCH_PEER_ERR_PERM);
    chrc = chmod(env.paths.identity_key, 0600U);
    assert(chrc == 0);

    /* Save peer and test fail-closed 0600 check on peers.json. */
    scratch_peer_record_t sample_rec;
    memset(&sample_rec, 0, sizeof(sample_rec));
    const int32_t krc = scratchsync_generate_keypair(sample_rec.session_psk, sample_rec.pub_key);
    const int32_t irc = scratchsync_peer_id(sample_rec.pub_key, sample_rec.peer_id);
    assert(krc == SCRATCHSYNC_OK && irc == SCRATCHSYNC_OK);
    (void)snprintf(sample_rec.name, sizeof(sample_rec.name), "Test Peer");
    st = scratch_peer_store_upsert_peer(&env.store, &sample_rec);
    assert(st == SCRATCH_PEER_OK);
    st = scratch_peer_store_add_endpoint(&env.store, sample_rec.peer_id, "10.0.0.5:41820");
    assert(st == SCRATCH_PEER_OK);

    chrc = chmod(env.paths.peers_json, 0644U);
    assert(chrc == 0);
    st = scratch_peer_store_load(&env.paths, &bad_store);
    assert(st == SCRATCH_PEER_ERR_PERM);
    chrc = chmod(env.paths.peers_json, 0600U);
    assert(chrc == 0);

    const scratch_peer_status_t b1 = scratch_peer_store_bump_local_vv(&env.store);
    const scratch_peer_status_t b2 = scratch_peer_store_bump_local_vv(&env.store);
    assert(b1 == SCRATCH_PEER_OK && b2 == SCRATCH_PEER_OK);
    scratch_peer_store_t reloaded;
    st = scratch_peer_store_load(&env.paths, &reloaded);
    assert(st == SCRATCH_PEER_OK && reloaded.peer_count == 1U);
    assert(strcmp(reloaded.peers[0].endpoints[0], "10.0.0.5:41820") == 0 && strstr(reloaded.local_vv_json, ":2") != NULL);

    test_peer_store_base_eviction(&reloaded, sample_rec.peer_id);

    char ep_csv[512];
    (void)scratch_peer_store_detect_local_endpoints(41820U, ep_csv, sizeof(ep_csv));
    scratch_peer_store_zeroize(&reloaded);
    uint8_t acc = 0U;
    for (size_t i = 0U; i < SCRATCHSYNC_KEY_LEN; ++i) {
        acc |= reloaded.identity.priv_key[i];
        acc |= reloaded.peers[0].session_psk[i];
    }
    assert(acc == 0U);
    cleanup_peer_env(&env);
}

/* ==================== Thread Helpers for Pairing & Sync ==================== */

static bool test_sas_cb(
    const char *sas_words,
    const char *remote_name,
    const char *remote_peer_id,
    void *user_data
) {
    (void)remote_name;
    (void)remote_peer_id;
    assert(sas_words != NULL);
    assert(user_data != NULL);

    pair_thread_arg_t *pa = (pair_thread_arg_t *)user_data;
    (void)snprintf(pa->recorded_sas, sizeof(pa->recorded_sas), "%s", sas_words);
    return pa->accept_sas;
}

static void *run_pair_thread(void *arg) {
    assert(arg != NULL);
    pair_thread_arg_t *pa = (pair_thread_arg_t *)arg;
    assert(pa->store != NULL);

    pa->result = scratch_sync_net_pair_fd(
        pa->store, pa->device_name, pa->fd, pa->is_initiator,
        pa->expected_remote_pub, pa->qr_psk, "127.0.0.1:41820",
        test_sas_cb, pa, &pa->out_peer
    );
    (void)shutdown(pa->fd, SHUT_RDWR);
    return NULL;
}

static void *run_sync_thread(void *arg) {
    assert(arg != NULL);
    sync_thread_arg_t *sa = (sync_thread_arg_t *)arg;
    assert(sa->store != NULL);

    sa->result = scratch_sync_net_exchange_fd(
        sa->store, sa->paths, SCRATCH_FORMAT_MARKDOWN, sa->fd,
        sa->is_initiator, sa->target_peer_id, &sa->changed,
        &sa->conflict, sa->conflict_archive, sizeof(sa->conflict_archive)
    );
    (void)shutdown(sa->fd, SHUT_RDWR);
    return NULL;
}

static void run_loopback_pair(
    test_peer_env_t *peer_a,
    test_peer_env_t *peer_b,
    bool accept_sas,
    pair_thread_arg_t *out_a,
    pair_thread_arg_t *out_b
) {
    assert(peer_a != NULL);
    assert(peer_b != NULL);

    uint8_t qr_psk[SCRATCHSYNC_KEY_LEN];
    const int32_t rrc = scratchsync_random_bytes_32(qr_psk);
    assert(rrc == SCRATCHSYNC_OK);

    int sv[2] = { -1, -1 };
    const int sprc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    assert(sprc == 0);

    memset(out_a, 0, sizeof(*out_a));
    memset(out_b, 0, sizeof(*out_b));

    out_a->store = &peer_a->store;
    out_a->device_name = "Peer-A";
    out_a->fd = sv[0];
    out_a->is_initiator = true;
    out_a->expected_remote_pub = peer_b->store.identity.pub_key;
    out_a->qr_psk = qr_psk;
    out_a->accept_sas = accept_sas;

    out_b->store = &peer_b->store;
    out_b->device_name = "Peer-B";
    out_b->fd = sv[1];
    out_b->is_initiator = false;
    out_b->expected_remote_pub = NULL;
    out_b->qr_psk = qr_psk;
    out_b->accept_sas = accept_sas;

    pthread_t ta;
    pthread_t tb;
    const int c1 = pthread_create(&ta, NULL, run_pair_thread, out_a);
    const int c2 = pthread_create(&tb, NULL, run_pair_thread, out_b);
    assert(c1 == 0 && c2 == 0);
    const int j1 = pthread_join(ta, NULL);
    const int j2 = pthread_join(tb, NULL);
    assert(j1 == 0 && j2 == 0);
    (void)close(sv[0]);
    (void)close(sv[1]);

    assert(out_a->recorded_sas[0] != '\0');
    assert(strcmp(out_a->recorded_sas, out_b->recorded_sas) == 0);
    if (accept_sas) {
        assert(memcmp(out_a->out_peer.session_psk, qr_psk, SCRATCHSYNC_KEY_LEN) != 0);
    }
}

static void run_loopback_sync(
    test_peer_env_t *peer_a,
    test_peer_env_t *peer_b,
    const char *target_id,
    sync_thread_arg_t *out_a,
    sync_thread_arg_t *out_b
) {
    assert(peer_a != NULL);
    assert(peer_b != NULL);

    int sv[2] = { -1, -1 };
    const int sprc = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    assert(sprc == 0);

    memset(out_a, 0, sizeof(*out_a));
    memset(out_b, 0, sizeof(*out_b));

    out_a->store = &peer_a->store;
    out_a->paths = &peer_a->paths;
    out_a->fd = sv[0];
    out_a->is_initiator = true;
    out_a->target_peer_id = target_id;

    out_b->store = &peer_b->store;
    out_b->paths = &peer_b->paths;
    out_b->fd = sv[1];
    out_b->is_initiator = false;
    out_b->target_peer_id = NULL;

    pthread_t ta;
    pthread_t tb;
    const int c1 = pthread_create(&ta, NULL, run_sync_thread, out_a);
    const int c2 = pthread_create(&tb, NULL, run_sync_thread, out_b);
    assert(c1 == 0 && c2 == 0);
    const int j1 = pthread_join(ta, NULL);
    const int j2 = pthread_join(tb, NULL);
    assert(j1 == 0 && j2 == 0);
    (void)close(sv[0]);
    (void)close(sv[1]);
}

/* ==================== Test 2..5: Pairing, Clean/Conflict Merge, Reject, Attachments ==================== */

static void write_file_bytes(const char *path, const uint8_t *data, size_t len) {
    assert(path != NULL);
    assert(data != NULL);
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600U);
    assert(fd >= 0);
    const ssize_t wn = write(fd, data, len);
    const int crc = close(fd);
    assert(wn == (ssize_t)len && crc == 0);
}

static void verify_clean_merge(test_peer_env_t *peer_a, test_peer_env_t *peer_b) {
    assert(peer_a != NULL);
    assert(peer_b != NULL);

    const char *base = "Line 1\nLine 2\nLine 3\nLine 4\n";
    const char *edit_a = "Line 1A\nLine 2\nLine 3\nLine 4\n";
    const char *edit_b = "Line 1\nLine 2\nLine 3\nLine 4B\n";
    const char *expected = "Line 1A\nLine 2\nLine 3\nLine 4B\n";

    const scratch_peer_status_t b1 = scratch_peer_store_save_base(&peer_a->store, peer_b->store.identity.peer_id, base, strlen(base));
    const scratch_peer_status_t b2 = scratch_peer_store_save_base(&peer_b->store, peer_a->store.identity.peer_id, base, strlen(base));
    const scratch_storage_status_t s1 = scratch_storage_save_buffer(&peer_a->paths, SCRATCH_FORMAT_MARKDOWN, edit_a, strlen(edit_a));
    const scratch_storage_status_t s2 = scratch_storage_save_buffer(&peer_b->paths, SCRATCH_FORMAT_MARKDOWN, edit_b, strlen(edit_b));
    const scratch_peer_status_t v1 = scratch_peer_store_bump_local_vv(&peer_a->store);
    const scratch_peer_status_t v2 = scratch_peer_store_bump_local_vv(&peer_b->store);
    assert(b1 == SCRATCH_PEER_OK && b2 == SCRATCH_PEER_OK);
    assert(s1 == SCRATCH_STORAGE_OK && s2 == SCRATCH_STORAGE_OK);
    assert(v1 == SCRATCH_PEER_OK && v2 == SCRATCH_PEER_OK);

    sync_thread_arg_t sa;
    sync_thread_arg_t sb;
    run_loopback_sync(peer_a, peer_b, peer_b->store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result && !sa.conflict && !sb.conflict);

    char *buf_a = NULL;
    char *buf_b = NULL;
    size_t len_a = 0U;
    size_t len_b = 0U;
    const scratch_storage_status_t l1 = scratch_storage_load_buffer(&peer_a->paths, SCRATCH_FORMAT_MARKDOWN, &buf_a, &len_a);
    const scratch_storage_status_t l2 = scratch_storage_load_buffer(&peer_b->paths, SCRATCH_FORMAT_MARKDOWN, &buf_b, &len_b);
    assert(l1 == SCRATCH_STORAGE_OK && l2 == SCRATCH_STORAGE_OK);
    assert(strcmp(buf_a, expected) == 0 && strcmp(buf_b, expected) == 0);
    free(buf_a);
    free(buf_b);
}

static void verify_conflict_merge(test_peer_env_t *peer_a, test_peer_env_t *peer_b) {
    assert(peer_a != NULL);
    assert(peer_b != NULL);

    const char *conf_a = "Line 1A\nLine 2 from A\nLine 3\nLine 4B\n";
    const char *conf_b = "Line 1A\nLine 2 from B\nLine 3\nLine 4B\n";
    const scratch_storage_status_t s1 = scratch_storage_save_buffer(&peer_a->paths, SCRATCH_FORMAT_MARKDOWN, conf_a, strlen(conf_a));
    const scratch_storage_status_t s2 = scratch_storage_save_buffer(&peer_b->paths, SCRATCH_FORMAT_MARKDOWN, conf_b, strlen(conf_b));
    const scratch_peer_status_t v1 = scratch_peer_store_bump_local_vv(&peer_a->store);
    const scratch_peer_status_t v2 = scratch_peer_store_bump_local_vv(&peer_b->store);
    assert(s1 == SCRATCH_STORAGE_OK && s2 == SCRATCH_STORAGE_OK);
    assert(v1 == SCRATCH_PEER_OK && v2 == SCRATCH_PEER_OK);

    sync_thread_arg_t sa;
    sync_thread_arg_t sb;
    run_loopback_sync(peer_a, peer_b, peer_b->store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result && sa.conflict && sb.conflict);
    assert(sa.conflict_archive[0] != '\0' && sb.conflict_archive[0] != '\0');
    const char *tag_a = strstr(sa.conflict_archive, "-conflict_");
    const char *tag_b = strstr(sb.conflict_archive, "-conflict_");
    assert(tag_a != NULL && tag_b != NULL && strcmp(tag_a, tag_b) == 0);

    char *buf_a = NULL;
    char *buf_b = NULL;
    size_t len_a = 0U;
    size_t len_b = 0U;
    const scratch_storage_status_t l1 = scratch_storage_load_buffer(&peer_a->paths, SCRATCH_FORMAT_MARKDOWN, &buf_a, &len_a);
    const scratch_storage_status_t l2 = scratch_storage_load_buffer(&peer_b->paths, SCRATCH_FORMAT_MARKDOWN, &buf_b, &len_b);
    assert(l1 == SCRATCH_STORAGE_OK && l2 == SCRATCH_STORAGE_OK);
    assert(len_a == len_b && strcmp(buf_a, buf_b) == 0);
    free(buf_a);
    free(buf_b);

    scratch_archive_entry_t arch[8];
    size_t cnt_a = 0U;
    size_t cnt_b = 0U;
    const scratch_storage_status_t a1 = scratch_storage_list_archives(&peer_a->paths, arch, 8U, &cnt_a);
    const scratch_storage_status_t a2 = scratch_storage_list_archives(&peer_b->paths, arch, 8U, &cnt_b);
    assert(a1 == SCRATCH_STORAGE_OK && a2 == SCRATCH_STORAGE_OK);
    assert(cnt_a >= 1U && cnt_b >= 1U);
}

static void verify_attachments_and_unknown_peer(test_peer_env_t *peer_a, test_peer_env_t *peer_b) {
    assert(peer_a != NULL);
    assert(peer_b != NULL);

    const int32_t trav_ok = scratchsync_validate_attachment_name("../escape.png");
    assert(trav_ok == 0);
    const uint8_t att_data[] = "scratchbuf-verified-attachment-payload-2026";
    uint8_t digest[SCRATCHSYNC_KEY_LEN];
    char sha_hex[65];
    const int32_t hrc = scratchsync_sha256(att_data, sizeof(att_data) - 1U, digest);
    assert(hrc == SCRATCHSYNC_OK);
    bytes_to_hex_test(digest, SCRATCHSYNC_KEY_LEN, sha_hex, sizeof(sha_hex));

    char valid_name[80];
    char src_valid[SCRATCH_PATH_MAX + 128U];
    char src_invalid[SCRATCH_PATH_MAX + 128U];
    char dst_valid[SCRATCH_PATH_MAX + 128U];
    char dst_invalid[SCRATCH_PATH_MAX + 128U];
    const int n0 = snprintf(valid_name, sizeof(valid_name), "%s.png", sha_hex);
    const int n1 = snprintf(src_valid, sizeof(src_valid), "%s/%s", peer_a->paths.attachments_dir, valid_name);
    const int n2 = snprintf(src_invalid, sizeof(src_invalid), "%s/bad-name.txt", peer_a->paths.attachments_dir);
    const int n3 = snprintf(dst_valid, sizeof(dst_valid), "%s/%s", peer_b->paths.attachments_dir, valid_name);
    const int n4 = snprintf(dst_invalid, sizeof(dst_invalid), "%s/bad-name.txt", peer_b->paths.attachments_dir);
    assert(n0 > 0 && n1 > 0 && n2 > 0 && n3 > 0 && n4 > 0);

    write_file_bytes(src_valid, att_data, sizeof(att_data) - 1U);
    write_file_bytes(src_invalid, (const uint8_t *)"nope", 4U);

    sync_thread_arg_t sa;
    sync_thread_arg_t sb;
    run_loopback_sync(peer_a, peer_b, peer_b->store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result);

    struct stat st;
    const int s_valid = stat(dst_valid, &st);
    assert(s_valid == 0 && (st.st_mode & 0777U) == 0600U);
    const int s_invalid = stat(dst_invalid, &st);
    assert(s_invalid != 0 && errno == ENOENT);

    test_peer_env_t peer_c;
    init_peer_env(&peer_c, "peerc");
    scratch_peer_record_t forged;
    memset(&forged, 0, sizeof(forged));
    (void)snprintf(forged.peer_id, sizeof(forged.peer_id), "%s", peer_b->store.identity.peer_id);
    memcpy(forged.pub_key, peer_b->store.identity.pub_key, SCRATCHSYNC_KEY_LEN);
    const int32_t rrc = scratchsync_random_bytes_32(forged.session_psk);
    const scratch_peer_status_t ust = scratch_peer_store_upsert_peer(&peer_c.store, &forged);
    assert(rrc == SCRATCHSYNC_OK && ust == SCRATCH_PEER_OK);

    run_loopback_sync(&peer_c, peer_b, peer_b->store.identity.peer_id, &sa, &sb);
    assert(!sa.result && !sb.result);
    cleanup_peer_env(&peer_c);
}

static void test_full_loopback_pairing_and_sync(void) {
    _Static_assert(SCRATCHSYNC_KEY_LEN == 32U, "key length must be 32");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    init_peer_env(&peer_a, "peera");
    init_peer_env(&peer_b, "peerb");

    pair_thread_arg_t pa;
    pair_thread_arg_t pb;
    run_loopback_pair(&peer_a, &peer_b, false, &pa, &pb);
    assert(!pa.result && !pb.result);
    assert(peer_a.store.peer_count == 0U && peer_b.store.peer_count == 0U);

    run_loopback_pair(&peer_a, &peer_b, true, &pa, &pb);
    assert(pa.result && pb.result);
    assert(peer_a.store.peer_count == 1U && peer_b.store.peer_count == 1U);
    assert(memcmp(
        peer_a.store.peers[0].session_psk,
        peer_b.store.peers[0].session_psk,
        SCRATCHSYNC_KEY_LEN
    ) == 0);

    verify_clean_merge(&peer_a, &peer_b);
    verify_conflict_merge(&peer_a, &peer_b);
    verify_attachments_and_unknown_peer(&peer_a, &peer_b);

    scratch_ble_sync_t *ble = scratch_ble_sync_create(peer_a.store.identity.peer_id, NULL, NULL);
    assert(ble != NULL);
    assert(!scratch_ble_sync_is_active(ble));
    assert(scratch_ble_sync_get_psm(ble) == 0U);
    scratch_ble_sync_destroy(ble);

    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
}

/* ==================== Test 6: Triangle A<->B<->C<->A LCA & CAS Edit ==================== */

static void save_and_bump(test_peer_env_t *env, const char *text) {
    assert(env != NULL);
    assert(text != NULL);
    const scratch_storage_status_t sst = scratch_storage_save_buffer(
        &env->paths, SCRATCH_FORMAT_MARKDOWN, text, strlen(text)
    );
    const scratch_peer_status_t vst = scratch_peer_store_bump_local_vv(&env->store);
    assert(sst == SCRATCH_STORAGE_OK && vst == SCRATCH_PEER_OK);
}

static void assert_buffer_equals(test_peer_env_t *env, const char *expected) {
    assert(env != NULL);
    assert(expected != NULL);
    char *buf = NULL;
    size_t len = 0U;
    const scratch_storage_status_t lst = scratch_storage_load_buffer(
        &env->paths, SCRATCH_FORMAT_MARKDOWN, &buf, &len
    );
    assert(lst == SCRATCH_STORAGE_OK && buf != NULL && strcmp(buf, expected) == 0);
    free(buf);
}

static void test_triangle_lca_via_recent_ancestors(void) {
    _Static_assert(SCRATCHSYNC_KEY_LEN == 32U, "key length must be 32");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    test_peer_env_t peer_c;
    init_peer_env(&peer_a, "tria");
    init_peer_env(&peer_b, "trib");
    init_peer_env(&peer_c, "tric");

    pair_thread_arg_t p1;
    pair_thread_arg_t p2;
    run_loopback_pair(&peer_a, &peer_b, true, &p1, &p2);
    assert(p1.result && p2.result);
    run_loopback_pair(&peer_b, &peer_c, true, &p1, &p2);
    assert(p1.result && p2.result);
    run_loopback_pair(&peer_a, &peer_c, true, &p1, &p2);
    assert(p1.result && p2.result);

    save_and_bump(&peer_a, "Header\nAlpha\nMiddle\nOmega\n");
    sync_thread_arg_t sa;
    sync_thread_arg_t sb;
    run_loopback_sync(&peer_a, &peer_b, peer_b.store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result && !sa.conflict && !sb.conflict);
    run_loopback_sync(&peer_b, &peer_c, peer_c.store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result && !sa.conflict && !sb.conflict);

    char ref_ac[SCRATCH_PATH_MAX + 64U];
    const int rn = snprintf(ref_ac, sizeof(ref_ac), "%s/peer_%s.ref",
                            peer_a.store.base_store_dir, peer_c.store.identity.peer_id);
    struct stat st;
    const int sres = stat(ref_ac, &st);
    assert(rn > 0 && sres != 0 && errno == ENOENT);

    save_and_bump(&peer_a, "Header\nAlpha from A\nMiddle\nOmega\n");
    save_and_bump(&peer_c, "Header\nAlpha\nMiddle\nOmega from C\n");
    run_loopback_sync(&peer_a, &peer_c, peer_c.store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result && !sa.conflict && !sb.conflict);

    const char *expected = "Header\nAlpha from A\nMiddle\nOmega from C\n";
    assert_buffer_equals(&peer_a, expected);
    assert_buffer_equals(&peer_c, expected);

    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
    cleanup_peer_env(&peer_c);
}

typedef struct {
    int from_fd;
    int to_fd;
    const scratch_xdg_paths_t *edit_paths;
    const char *concurrent_edit;
    size_t trigger_frame;
} cas_relay_arg_t;

static bool relay_read_exact(int fd, uint8_t *buf, size_t len) {
    assert(fd >= 0);
    assert(buf != NULL);
    size_t off = 0U;
    for (size_t i = 0U; i < 4096U && off < len; ++i) {
        const ssize_t n = recv(fd, buf + off, len - off, 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        off += (size_t)n;
    }
    return off == len;
}

static bool relay_write_all(int fd, const uint8_t *buf, size_t len) {
    assert(fd >= 0);
    assert(buf != NULL);
    size_t off = 0U;
    for (size_t i = 0U; i < 4096U && off < len; ++i) {
        const ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        off += (size_t)n;
    }
    return off == len;
}

static void *cas_relay_thread(void *arg) {
    assert(arg != NULL);
    cas_relay_arg_t *ra = (cas_relay_arg_t *)arg;
    assert(ra->from_fd >= 0 && ra->to_fd >= 0);

    uint8_t *buf = (uint8_t *)malloc(SCRATCHSYNC_MAX_TRANSPORT_BYTES + 2U);
    assert(buf != NULL);
    for (size_t frame = 1U; frame <= 64U; ++frame) {
        if (!relay_read_exact(ra->from_fd, buf, 2U)) {
            break;
        }
        const size_t flen = ((size_t)buf[0] << 8U) | (size_t)buf[1];
        if (flen == 0U || flen > SCRATCHSYNC_MAX_TRANSPORT_BYTES || !relay_read_exact(ra->from_fd, buf + 2, flen)) {
            break;
        }
        if (ra->trigger_frame > 0U && frame == ra->trigger_frame && ra->edit_paths != NULL) {
            const scratch_storage_status_t sst = scratch_storage_save_buffer(
                ra->edit_paths, SCRATCH_FORMAT_MARKDOWN,
                ra->concurrent_edit, strlen(ra->concurrent_edit)
            );
            assert(sst == SCRATCH_STORAGE_OK);
        }
        if (!relay_write_all(ra->to_fd, buf, flen + 2U)) {
            break;
        }
    }
    free(buf);
    (void)shutdown(ra->to_fd, SHUT_WR);
    return NULL;
}

static void run_cas_relayed_sync(
    test_peer_env_t *peer_a,
    test_peer_env_t *peer_b,
    const char *concurrent_a
) {
    assert(peer_a != NULL);
    assert(peer_b != NULL);

    int sv_a[2] = { -1, -1 };
    int sv_b[2] = { -1, -1 };
    const int sp1 = socketpair(AF_UNIX, SOCK_STREAM, 0, sv_a);
    const int sp2 = socketpair(AF_UNIX, SOCK_STREAM, 0, sv_b);
    assert(sp1 == 0 && sp2 == 0);

    sync_thread_arg_t sa = { &peer_a->store, &peer_a->paths, sv_a[0], true, peer_b->store.identity.peer_id, false, false, { 0 }, false };
    sync_thread_arg_t sb = { &peer_b->store, &peer_b->paths, sv_b[0], false, NULL, false, false, { 0 }, false };
    cas_relay_arg_t fwd_ab = { sv_a[1], sv_b[1], NULL, NULL, 0U };
    cas_relay_arg_t fwd_ba = { sv_b[1], sv_a[1], &peer_a->paths, concurrent_a, 6U };

    pthread_t th[4];
    const int c0 = pthread_create(&th[0], NULL, run_sync_thread, &sa);
    const int c1 = pthread_create(&th[1], NULL, run_sync_thread, &sb);
    const int c2 = pthread_create(&th[2], NULL, cas_relay_thread, &fwd_ab);
    const int c3 = pthread_create(&th[3], NULL, cas_relay_thread, &fwd_ba);
    assert(c0 == 0 && c1 == 0 && c2 == 0 && c3 == 0);
    for (size_t i = 0U; i < 4U; ++i) {
        const int jr = pthread_join(th[i], NULL);
        assert(jr == 0);
    }
    (void)close(sv_a[0]);
    (void)close(sv_a[1]);
    (void)close(sv_b[0]);
    (void)close(sv_b[1]);
    assert(sa.result && sb.result && !sa.conflict);
}

static void test_cas_preserves_concurrent_local_edit(void) {
    _Static_assert(SCRATCHSYNC_MAX_TRANSPORT_BYTES == 65535U, "max transport bytes");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    init_peer_env(&peer_a, "casa");
    init_peer_env(&peer_b, "casb");

    pair_thread_arg_t p1;
    pair_thread_arg_t p2;
    run_loopback_pair(&peer_a, &peer_b, true, &p1, &p2);
    assert(p1.result && p2.result);

    const char *base = "Line 1\nLine 2\nLine 3\nLine 4\n";
    const char *edit_b = "Line 1\nLine 2\nLine 3\nLine 4 from B\n";
    const char *concurrent_a = "Line 1 local CAS\nLine 2\nLine 3\nLine 4\n";
    const char *expected_a = "Line 1 local CAS\nLine 2\nLine 3\nLine 4 from B\n";

    const scratch_peer_status_t b1 = scratch_peer_store_save_base(&peer_a.store, peer_b.store.identity.peer_id, base, strlen(base));
    const scratch_peer_status_t b2 = scratch_peer_store_save_base(&peer_b.store, peer_a.store.identity.peer_id, base, strlen(base));
    assert(b1 == SCRATCH_PEER_OK && b2 == SCRATCH_PEER_OK);
    save_and_bump(&peer_a, base);
    const scratch_peer_status_t sv = scratch_peer_store_set_vv(&peer_b.store, peer_a.store.local_vv_json, strlen(peer_a.store.local_vv_json));
    assert(sv == SCRATCH_PEER_OK);
    save_and_bump(&peer_b, edit_b);

    run_cas_relayed_sync(&peer_a, &peer_b, concurrent_a);
    assert_buffer_equals(&peer_a, expected_a);

    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
}

/* ==================== Test 7: BLE SOCK_SEQPACKET 672B MTU Bridge ==================== */

static void test_ble_seqpacket_bridge_large_sync(void) {
    _Static_assert(SCRATCHSYNC_MAX_BUFFER_BYTES == 1048576U, "max buffer 1 MiB");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    init_peer_env(&peer_a, "blea");
    init_peer_env(&peer_b, "bleb");

    pair_thread_arg_t p1;
    pair_thread_arg_t p2;
    run_loopback_pair(&peer_a, &peer_b, true, &p1, &p2);
    assert(p1.result && p2.result);

    /* Create a 96 KiB buffer (> 140 SDUs at 672B BLE CoC MTU). */
    const size_t big_len = 98304U;
    char *big = (char *)malloc(big_len + 1U);
    assert(big != NULL);
    for (size_t i = 0U; i < big_len; ++i) {
        big[i] = ((i % 64U) == 63U) ? '\n' : (char)('a' + (i % 26U));
    }
    big[big_len] = '\0';
    save_and_bump(&peer_a, big);

    int seq_sv[2] = { -1, -1 };
    const int sp = socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, seq_sv);
    assert(sp == 0);

    scratch_ble_sync_t *ble_a = scratch_ble_sync_create(peer_a.store.identity.peer_id, NULL, NULL);
    scratch_ble_sync_t *ble_b = scratch_ble_sync_create(peer_b.store.identity.peer_id, NULL, NULL);
    assert(ble_a != NULL && ble_b != NULL);

    const int stream_a = scratch_ble_sync_bridge_seqpacket(ble_a, seq_sv[0], 672U, 672U);
    const int stream_b = scratch_ble_sync_bridge_seqpacket(ble_b, seq_sv[1], 672U, 672U);
    assert(stream_a >= 0 && stream_b >= 0);

    sync_thread_arg_t sa = { &peer_a.store, &peer_a.paths, stream_a, true, peer_b.store.identity.peer_id, false, false, { 0 }, false };
    sync_thread_arg_t sb = { &peer_b.store, &peer_b.paths, stream_b, false, NULL, false, false, { 0 }, false };
    pthread_t ta;
    pthread_t tb;
    const int c1 = pthread_create(&ta, NULL, run_sync_thread, &sa);
    const int c2 = pthread_create(&tb, NULL, run_sync_thread, &sb);
    assert(c1 == 0 && c2 == 0);
    const int j1 = pthread_join(ta, NULL);
    const int j2 = pthread_join(tb, NULL);
    assert(j1 == 0 && j2 == 0);
    (void)close(stream_a);
    (void)close(stream_b);

    assert(sa.result && sb.result && !sa.conflict && !sb.conflict);
    assert_buffer_equals(&peer_b, big);

    scratch_ble_sync_destroy(ble_a);
    scratch_ble_sync_destroy(ble_b);
    free(big);
    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
}

/* ==================== Test 8: Empty-VV First Sync Preserves Notes ==================== */

static void test_empty_vv_first_sync_preserves_local_notes(void) {
    _Static_assert(SCRATCH_VV_JSON_MAX == 4096U, "vv json max");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    init_peer_env(&peer_a, "evva");
    init_peer_env(&peer_b, "evvb");

    pair_thread_arg_t p1;
    pair_thread_arg_t p2;
    run_loopback_pair(&peer_a, &peer_b, true, &p1, &p2);
    assert(p1.result && p2.result);

    /* Peer A has pre-existing notes written before Peer Sync was enabled (localVV == "{}"). */
    const char *notes_a = "Pre-existing local notes on A\n";
    const scratch_storage_status_t s1 = scratch_storage_save_buffer(
        &peer_a.paths, SCRATCH_FORMAT_MARKDOWN, notes_a, strlen(notes_a)
    );
    assert(s1 == SCRATCH_STORAGE_OK);
    assert(strcmp(peer_a.store.local_vv_json, "{}") == 0);

    /* Peer B has its own notes with non-empty VV. */
    save_and_bump(&peer_b, "Different notes on B\n");

    sync_thread_arg_t sa;
    sync_thread_arg_t sb;
    run_loopback_sync(&peer_a, &peer_b, peer_b.store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result);
    /* SMR-2 first-pair dual-content performs a Clean union preserving both notes identically. */
    assert(!sa.conflict && !sb.conflict);
    assert(strcmp(peer_a.store.local_vv_json, "{}") != 0);

    char *buf_a = NULL;
    char *buf_b = NULL;
    size_t len_a = 0U;
    size_t len_b = 0U;
    assert(scratch_storage_load_buffer(&peer_a.paths, SCRATCH_FORMAT_MARKDOWN, &buf_a, &len_a) == SCRATCH_STORAGE_OK);
    assert(scratch_storage_load_buffer(&peer_b.paths, SCRATCH_FORMAT_MARKDOWN, &buf_b, &len_b) == SCRATCH_STORAGE_OK);
    assert(buf_a != NULL && buf_b != NULL && len_a == len_b && strcmp(buf_a, buf_b) == 0);
    assert(strstr(buf_a, "Pre-existing local notes on A") != NULL);
    assert(strstr(buf_a, "Different notes on B") != NULL);
    free(buf_a);
    free(buf_b);

    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
}

/* ==================== Test 9: Post-Merge SYNC_ACK state_sha256 ==================== */

static bool write_test_outer_frame(int fd, const uint8_t *data, size_t len) {
    assert(fd >= 0 && data != NULL);
    uint8_t hdr[2] = { (uint8_t)((len >> 8U) & 0xFFU), (uint8_t)(len & 0xFFU) };
    return relay_write_all(fd, hdr, 2U) && relay_write_all(fd, data, len);
}

static bool read_test_outer_frame(int fd, uint8_t *buf, size_t cap, size_t *out_len) {
    assert(fd >= 0 && buf != NULL && out_len != NULL);
    uint8_t hdr[2];
    if (!relay_read_exact(fd, hdr, 2U)) {
        return false;
    }
    const size_t len = ((size_t)hdr[0] << 8U) | (size_t)hdr[1];
    if (len == 0U || len > cap || !relay_read_exact(fd, buf, len)) {
        return false;
    }
    *out_len = len;
    return true;
}

static void send_test_ssy1(ScratchSyncHandle *h, int fd, uint8_t mtype, uint16_t flags, const char *json) {
    assert(h != NULL && fd >= 0);
    uint8_t cipher[4096];
    size_t clen = 0U;
    const size_t plen = (json != NULL) ? strlen(json) : 0U;
    const int32_t rc = scratchsync_encrypt_ssy1_frame(
        h, mtype, flags, (const uint8_t *)json, plen, cipher, sizeof(cipher), &clen
    );
    assert(rc == SCRATCHSYNC_OK);
    const bool ok = write_test_outer_frame(fd, cipher, clen);
    assert(ok);
}

static void recv_test_ssy1(ScratchSyncHandle *h, int fd, uint8_t expected_type, char *out_json, size_t out_cap) {
    assert(h != NULL && fd >= 0 && out_json != NULL);
    uint8_t cipher[4096];
    size_t clen = 0U;
    const bool ok = read_test_outer_frame(fd, cipher, sizeof(cipher), &clen);
    assert(ok);
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    uint64_t seq = 0U;
    size_t plen = 0U;
    const int32_t rc = scratchsync_decrypt_ssy1_frame(
        h, cipher, clen, &mtype, &flags, &seq, (uint8_t *)out_json, out_cap - 1U, &plen
    );
    assert(rc == SCRATCHSYNC_OK && mtype == expected_type);
    out_json[plen] = '\0';
}

static void drive_responder_ack_verification(
    int fd,
    const test_peer_env_t *peer_b,
    const char *winner_sha
) {
    assert(fd >= 0 && peer_b != NULL && winner_sha != NULL);
    ScratchSyncHandle *hb = scratchsync_new_responder(
        peer_b->store.identity.priv_key, peer_b->store.identity.pub_key
    );
    assert(hb != NULL);

    uint8_t msg[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t mlen = 0U;
    assert(read_test_outer_frame(fd, msg, sizeof(msg), &mlen));
    uint8_t rpk[SCRATCHSYNC_KEY_LEN];
    assert(scratchsync_read_msg1_extract_peer_pk(hb, msg, mlen, rpk) == SCRATCHSYNC_OK);
    assert(scratchsync_responder_accept_with_psk(
        hb, peer_b->store.peers[0].session_psk, msg, sizeof(msg), &mlen
    ) == SCRATCHSYNC_OK);
    assert(write_test_outer_frame(fd, msg, mlen));

    /* Hybrid PQ ML-KEM-1024 ephemeral KEM at seq = 0 before HELLO. */
    uint8_t pq_in[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    uint8_t pq_out[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t pq_in_len = 0U;
    size_t pq_out_len = 0U;
    assert(read_test_outer_frame(fd, pq_in, sizeof(pq_in), &pq_in_len));
    assert(scratchsync_process_pq_kem_ek_build_ct(
        hb, pq_in, pq_in_len, pq_out, sizeof(pq_out), &pq_out_len
    ) == SCRATCHSYNC_OK);
    assert(write_test_outer_frame(fd, pq_out, pq_out_len));

    char rx[4096];
    char tx[1024];
    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_HELLO, rx, sizeof(rx));
    (void)snprintf(tx, sizeof(tx), "{\"name\":\"B\",\"peer_id\":\"%s\",\"protocol_version\":1}", peer_b->store.identity.peer_id);
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_HELLO, 0U, tx);

    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_OFFER, rx, sizeof(rx));
    (void)snprintf(tx, sizeof(tx), "{\"attachments\":[],\"recent_ancestors\":[],\"state_sha256\":\"%s\",\"vv\":{\"%s\":1}}", winner_sha, peer_b->store.identity.peer_id);
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_OFFER, 0U, tx);

    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_REQUEST, rx, sizeof(rx));
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_REQUEST, 0U, "{\"want_attachments\":[],\"want_buffer\":false}");

    (void)snprintf(tx, sizeof(tx), "{\"recent_ancestors\":[],\"text\":\"post-merge-winner\\n\",\"vv\":{\"%s\":1}}", peer_b->store.identity.peer_id);
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_BUFFER, 0x0002U, tx);

    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_ACK, rx, sizeof(rx));
    assert(strstr(rx, winner_sha) != NULL);

    (void)snprintf(tx, sizeof(tx), "{\"state_sha256\":\"%s\",\"vv\":{\"%s\":1}}", winner_sha, peer_b->store.identity.peer_id);
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_ACK, 0U, tx);
    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_BYE, rx, sizeof(rx));
    scratchsync_free(hb);
}

static void test_post_merge_sync_ack_sha256(void) {
    _Static_assert(SCRATCHSYNC_KEY_LEN == 32U, "key length 32");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    init_peer_env(&peer_a, "acka");
    init_peer_env(&peer_b, "ackb");

    pair_thread_arg_t p1;
    pair_thread_arg_t p2;
    run_loopback_pair(&peer_a, &peer_b, true, &p1, &p2);
    assert(p1.result && p2.result);

    const char *winner_text = "post-merge-winner\n";
    uint8_t wdig[SCRATCHSYNC_KEY_LEN];
    char winner_sha[65];
    const int32_t hrc = scratchsync_sha256((const uint8_t *)winner_text, strlen(winner_text), wdig);
    assert(hrc == SCRATCHSYNC_OK);
    bytes_to_hex_test(wdig, SCRATCHSYNC_KEY_LEN, winner_sha, sizeof(winner_sha));

    int sv[2] = { -1, -1 };
    const int sp = socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    assert(sp == 0);

    sync_thread_arg_t sa = { &peer_a.store, &peer_a.paths, sv[0], true, peer_b.store.identity.peer_id, false, false, { 0 }, false };
    pthread_t ta;
    const int c1 = pthread_create(&ta, NULL, run_sync_thread, &sa);
    assert(c1 == 0);

    drive_responder_ack_verification(sv[1], &peer_b, winner_sha);

    const int j1 = pthread_join(ta, NULL);
    assert(j1 == 0 && sa.result && sa.changed);
    (void)close(sv[0]);
    (void)close(sv[1]);

    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
}

/* ==================== Test 10: Long Endpoint, Reload Peers, Stalled Inbound Drain & LSan ==================== */

static void noop_sync_event_cb(void *user_data) {
    (void)user_data;
}

static void verify_long_uri_and_reload_peers(scratch_sync_net_t *net, test_peer_env_t *env) {
    assert(net != NULL && env != NULL);

    uint8_t peer_priv[SCRATCHSYNC_KEY_LEN];
    uint8_t peer_pub[SCRATCHSYNC_KEY_LEN];
    uint8_t peer_psk[SCRATCHSYNC_KEY_LEN];
    assert(scratchsync_generate_keypair(peer_priv, peer_pub) == SCRATCHSYNC_OK);
    assert(scratchsync_random_bytes_32(peer_psk) == SCRATCHSYNC_OK);

    const char *long_ep = "very-long-hostname-for-regression-testing-tailnet-magicdns-endpoint-over-eighty-bytes.example.ts.net:41820";
    assert(strlen(long_ep) > 95U && strlen(long_ep) < SCRATCH_PEER_ENDPOINT_MAX);
    size_t uri_len = 0U;
    uint8_t *uri = scratchsync_build_pairing_uri(
        peer_pub, peer_psk, "LongEP", long_ep, NULL, (uint64_t)time(NULL) + 120U, &uri_len
    );
    assert(uri != NULL && uri_len > 0U);
    char uri_str[1024];
    assert(uri_len < sizeof(uri_str));
    memcpy(uri_str, uri, uri_len);
    uri_str[uri_len] = '\0';
    scratchsync_free_bytes(uri, uri_len);
    assert(scratch_sync_net_begin_pair_initiator(net, uri_str));
    scratch_sync_net_cancel_pair(net);

    scratch_peer_record_t ext_peer;
    memset(&ext_peer, 0, sizeof(ext_peer));
    assert(scratchsync_peer_id(peer_pub, ext_peer.peer_id) == SCRATCHSYNC_OK);
    memcpy(ext_peer.pub_key, peer_pub, SCRATCHSYNC_KEY_LEN);
    memcpy(ext_peer.session_psk, peer_psk, SCRATCHSYNC_KEY_LEN);
    (void)snprintf(ext_peer.name, sizeof(ext_peer.name), "External CLI Peer");
    assert(scratch_peer_store_upsert_peer(&env->store, &ext_peer) == SCRATCH_PEER_OK);
    assert(scratch_sync_net_reload_peers(net));

    scratch_peer_record_t listed[4];
    assert(scratch_sync_net_list_peers(net, listed, 4U) == 1U);
    assert(strcmp(listed[0].peer_id, ext_peer.peer_id) == 0);
}

static void test_net_lifecycle_long_uri_reload_and_stalled_drain(void) {
    _Static_assert(SCRATCH_PEER_ENDPOINT_MAX == 128U, "endpoint max 128");
    test_peer_env_t env;
    init_peer_env(&env, "life");

    scratch_config_t cfg;
    scratch_config_init_defaults(&cfg);
    cfg.sync_enabled = true;
    cfg.sync_listen_port = 0U;
    cfg.sync_mdns_enabled = false;
    cfg.sync_bluetooth_enabled = false;

    scratch_sync_net_t *net = scratch_sync_net_create(&env.paths, &cfg, NULL, noop_sync_event_cb, &env);
    assert(net != NULL);
    const bool started = scratch_sync_net_start(net);
    assert(started);

    scratch_sync_status_info_t st;
    scratch_sync_net_get_status(net, &st);
    assert(st.listen_port > 0U);

    /* Connect a stalled inbound client (sends 0 bytes) so inbound_conn_thread blocks on read_outer_frame. */
    const int stall_fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    assert(stall_fd >= 0);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(st.listen_port);
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int crc = connect(stall_fd, (const struct sockaddr *)&sin, (socklen_t)sizeof(sin));
    assert(crc == 0);

    verify_long_uri_and_reload_peers(net, &env);

    /* Queue idle callbacks + notify_local_edit without running GLib main loop, then destroy cleanly. */
    scratch_sync_net_notify_local_edit(net);
    scratch_sync_net_sync_now(net);
    scratch_sync_net_destroy(net);
    (void)close(stall_fd);
    cleanup_peer_env(&env);
}

/* ==================== Test 11: Zero-QR SPAKE2 PIN + ML-KEM-1024 + Safety Words ==================== */

static void sleep_ms_short(unsigned int ms) {
    assert(ms > 0U && ms <= 1000U);
    struct timespec ts = { 0, (long)ms * 1000000L };
    (void)nanosleep(&ts, NULL);
}

static scratch_sync_net_t *start_loopback_net(const test_peer_env_t *env, const char *dev_name) {
    assert(env != NULL);
    assert(dev_name != NULL);
    scratch_config_t cfg;
    scratch_config_init_defaults(&cfg);
    cfg.sync_enabled = true;
    cfg.sync_listen_port = 0U;
    cfg.sync_mdns_enabled = false;
    cfg.sync_bluetooth_enabled = false;
    (void)snprintf(cfg.sync_device_name, sizeof(cfg.sync_device_name), "%s", dev_name);
    scratch_sync_net_t *net = scratch_sync_net_create(&env->paths, &cfg, NULL, noop_sync_event_cb, NULL);
    assert(net != NULL);
    assert(scratch_sync_net_start(net));
    return net;
}

static void wait_pin_pair_converged(
    scratch_sync_net_t *host,
    scratch_sync_net_t *client,
    scratch_sync_status_info_t *st_h,
    scratch_sync_status_info_t *st_c
) {
    assert(host != NULL && client != NULL);
    assert(st_h != NULL && st_c != NULL);
    for (size_t wait = 0U; wait < 250U; ++wait) {
        scratch_sync_net_get_status(host, st_h);
        scratch_sync_net_get_status(client, st_c);
        if (st_h->peer_count == 1U && st_c->peer_count == 1U
            && st_h->pairing_succeeded && st_c->pairing_succeeded
            && !st_h->pairing_pin_active
            && strcmp(st_c->pairing_stage, "Paired & synced!") == 0
            && strcmp(st_h->pairing_stage, "Paired & synced!") == 0) {
            return;
        }
        sleep_ms_short(20U);
    }
    assert(false);
}

static void test_spake2_pin_pairing_sync_and_safety_words(void) {
    _Static_assert(SCRATCHSYNC_PIN_LEN == 6U, "PIN must be 6 digits");
    test_peer_env_t env_h;
    test_peer_env_t env_c;
    init_peer_env(&env_h, "pakeh");
    init_peer_env(&env_c, "pakec");
    save_and_bump(&env_h, "Host initial note\n");
    save_and_bump(&env_c, "Client initial note\n");

    scratch_sync_net_t *host = start_loopback_net(&env_h, "Linux-Host");
    scratch_sync_net_t *client = start_loopback_net(&env_c, "Linux-Client");

    scratch_sync_status_info_t st_h;
    scratch_sync_status_info_t st_c;
    scratch_sync_net_get_status(host, &st_h);
    assert(st_h.listen_port > 0U);

    char pin[SCRATCHSYNC_PIN_BUF_LEN] = { 0 };
    uint64_t exp_unix = 0U;
    assert(scratch_sync_net_start_pin_pair(host, pin, &exp_unix));
    assert(strlen(pin) == SCRATCHSYNC_PIN_LEN && exp_unix > 0U);
    scratch_sync_net_get_status(host, &st_h);
    assert(st_h.pairing_pin_active && strcmp(st_h.pairing_pin, pin) == 0);

    assert(scratch_sync_net_pair_with_pin(client, "127.0.0.1", st_h.listen_port, pin));
    wait_pin_pair_converged(host, client, &st_h, &st_c);
    assert(st_h.pairing_pin[0] == '\0');

    char *buf_h = NULL;
    char *buf_c = NULL;
    size_t len_h = 0U;
    size_t len_c = 0U;
    assert(scratch_storage_load_buffer(&env_h.paths, SCRATCH_FORMAT_MARKDOWN, &buf_h, &len_h) == SCRATCH_STORAGE_OK);
    assert(scratch_storage_load_buffer(&env_c.paths, SCRATCH_FORMAT_MARKDOWN, &buf_c, &len_c) == SCRATCH_STORAGE_OK);
    assert(len_h == len_c && strcmp(buf_h, buf_c) == 0);
    assert(strstr(buf_h, "Host initial note") != NULL && strstr(buf_h, "Client initial note") != NULL);
    free(buf_h);
    free(buf_c);

    char words_h[128] = { 0 };
    char words_c[128] = { 0 };
    assert(scratch_sync_net_peer_safety_words(host, st_c.local_peer_id, words_h, sizeof(words_h)));
    assert(scratch_sync_net_peer_safety_words(client, st_h.local_peer_id, words_c, sizeof(words_c)));
    assert(words_h[0] != '\0' && strcmp(words_h, words_c) == 0);

    scratch_sync_net_destroy(client);
    scratch_sync_net_destroy(host);
    cleanup_peer_env(&env_h);
    cleanup_peer_env(&env_c);
}

/* ==================== Test 12: Wrong PIN & 3-Strike Lockout ==================== */

static void wait_pair_client_finished(scratch_sync_net_t *client) {
    assert(client != NULL);
    for (size_t i = 0U; i < 200U; ++i) {
        scratch_pairing_info_t pi;
        scratch_sync_net_get_pairing_info(client, &pi);
        if (!pi.active) {
            assert(pi.failed && !pi.completed);
            return;
        }
        sleep_ms_short(20U);
    }
    assert(false);
}

static void test_spake2_wrong_pin_three_strike_lockout(void) {
    _Static_assert(SCRATCHSYNC_PIN_LEN == 6U, "PIN must be 6 digits");
    test_peer_env_t env_h;
    test_peer_env_t env_c;
    init_peer_env(&env_h, "lockh");
    init_peer_env(&env_c, "lockc");

    scratch_sync_net_t *host = start_loopback_net(&env_h, "Lock-Host");
    scratch_sync_net_t *client = start_loopback_net(&env_c, "Lock-Client");

    scratch_sync_status_info_t st_h;
    scratch_sync_net_get_status(host, &st_h);
    char pin[SCRATCHSYNC_PIN_BUF_LEN] = { 0 };
    assert(scratch_sync_net_start_pin_pair(host, pin, NULL));

    char wrong[SCRATCHSYNC_PIN_BUF_LEN];
    memcpy(wrong, pin, sizeof(wrong));
    wrong[0] = (pin[0] == '0') ? '1' : '0';

    for (size_t attempt = 1U; attempt <= 3U; ++attempt) {
        assert(scratch_sync_net_pair_with_pin(client, "127.0.0.1", st_h.listen_port, wrong));
        wait_pair_client_finished(client);
        sleep_ms_short(40U);
        scratch_sync_net_get_status(host, &st_h);
        if (attempt < 3U) {
            assert(st_h.pairing_pin_active);
        } else {
            assert(!st_h.pairing_pin_active && st_h.pairing_pin[0] == '\0');
        }
    }

    /* 4th attempt even with the original correct PIN must fail because PIN was wiped! */
    assert(scratch_sync_net_pair_with_pin(client, "127.0.0.1", st_h.listen_port, pin));
    wait_pair_client_finished(client);
    scratch_sync_net_get_status(host, &st_h);
    assert(st_h.peer_count == 0U);

    scratch_sync_net_destroy(client);
    scratch_sync_net_destroy(host);
    cleanup_peer_env(&env_h);
    cleanup_peer_env(&env_c);
}

/* ==================== Test 13: SMR-2 Concurrent EOF Appends & Same-Line HLC Conflict ==================== */

static void test_smr2_eof_appends_and_hlc_conflict(void) {
    _Static_assert(SCRATCHSYNC_HLC_MAX_LEN == 54U, "HLC length must be 54");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    init_peer_env(&peer_a, "smr2a");
    init_peer_env(&peer_b, "smr2b");

    pair_thread_arg_t p1;
    pair_thread_arg_t p2;
    run_loopback_pair(&peer_a, &peer_b, true, &p1, &p2);
    assert(p1.result && p2.result);

    /* 1. Concurrent EOF appends (no trailing newline on base) converge cleanly without conflict. */
    const char *base_eof = "Line 1\nLine 2";
    assert(scratch_peer_store_save_base(&peer_a.store, peer_b.store.identity.peer_id, base_eof, strlen(base_eof)) == SCRATCH_PEER_OK);
    assert(scratch_peer_store_save_base(&peer_b.store, peer_a.store.identity.peer_id, base_eof, strlen(base_eof)) == SCRATCH_PEER_OK);
    save_and_bump(&peer_a, "Line 1\nLine 2\nAppended by A\n");
    save_and_bump(&peer_b, "Line 1\nLine 2\nAppended by B\n");

    sync_thread_arg_t sa;
    sync_thread_arg_t sb;
    run_loopback_sync(&peer_a, &peer_b, peer_b.store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result && !sa.conflict && !sb.conflict);

    char *buf_a = NULL;
    char *buf_b = NULL;
    size_t len_a = 0U;
    size_t len_b = 0U;
    assert(scratch_storage_load_buffer(&peer_a.paths, SCRATCH_FORMAT_MARKDOWN, &buf_a, &len_a) == SCRATCH_STORAGE_OK);
    assert(scratch_storage_load_buffer(&peer_b.paths, SCRATCH_FORMAT_MARKDOWN, &buf_b, &len_b) == SCRATCH_STORAGE_OK);
    assert(len_a == len_b && strcmp(buf_a, buf_b) == 0);
    assert(strstr(buf_a, "Appended by A") != NULL && strstr(buf_a, "Appended by B") != NULL);
    free(buf_a);
    free(buf_b);

    /* 2. Same-line HLC conflict keeps newer HLC line + preserves disjoint edits + archives loser. */
    const char *base_c = "Header\nShared line\nMiddle\nFooter A\nFooter B\n";
    assert(scratch_peer_store_save_base(&peer_a.store, peer_b.store.identity.peer_id, base_c, strlen(base_c)) == SCRATCH_PEER_OK);
    assert(scratch_peer_store_save_base(&peer_b.store, peer_a.store.identity.peer_id, base_c, strlen(base_c)) == SCRATCH_PEER_OK);
    save_and_bump(&peer_a, "Header\nShared from A\nMiddle\nFooter A edited\nFooter B\n");
    save_and_bump(&peer_b, "Header\nShared from B\nMiddle\nFooter A\nFooter B edited\n");

    /* Deterministically stamp Peer A with an earlier HLC and Peer B with a newer HLC. */
    assert(scratchsync_hlc_tick(NULL, 1700000001000ULL, peer_a.store.identity.peer_id,
                                peer_a.store.local_hlc, sizeof(peer_a.store.local_hlc)) == SCRATCHSYNC_OK);
    assert(scratchsync_hlc_tick(NULL, 1700000009000ULL, peer_b.store.identity.peer_id,
                                peer_b.store.local_hlc, sizeof(peer_b.store.local_hlc)) == SCRATCHSYNC_OK);
    assert(scratch_peer_store_save_state(&peer_a.store) == SCRATCH_PEER_OK);
    assert(scratch_peer_store_save_state(&peer_b.store) == SCRATCH_PEER_OK);

    run_loopback_sync(&peer_a, &peer_b, peer_b.store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result && sa.conflict && sb.conflict);
    assert(sa.conflict_archive[0] != '\0' && sb.conflict_archive[0] != '\0');
    const char *expected_hlc = "Header\nShared from B\nMiddle\nFooter A edited\nFooter B edited\n";
    assert_buffer_equals(&peer_a, expected_hlc);
    assert_buffer_equals(&peer_b, expected_hlc);

    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
}

/* ==================== Test 14: Built-In RFC 6762 mDNS Builder & Hardened Parser ==================== */

static void test_mdns_fallback_builder_and_hardened_parser(void) {
    _Static_assert(SCRATCH_MDNS_MAX_PACKET == 4096U, "mDNS packet cap must be 4096");
    const char *pid = "0123456789abcdef0123456789abcdef";
    struct in_addr lan_ip;
    assert(inet_pton(AF_INET, "192.168.1.42", &lan_ip) == 1);
    const uint32_t addrs[1] = { lan_ip.s_addr };

    uint8_t pkt[SCRATCH_MDNS_MAX_PACKET];
    const size_t plen = scratch_mdns_build_announcement(
        "Arch-Laptop", "arch-host", pid, "Arch-Laptop", 41820U, true, 120U,
        addrs, 1U, pkt, sizeof(pkt)
    );
    assert(plen > 64U && plen <= SCRATCH_MDNS_MAX_PACKET);

    scratch_mdns_service_t svcs[4];
    size_t count = 0U;
    assert(scratch_mdns_parse_response(pkt, plen, svcs, 4U, &count));
    assert(count == 1U);
    assert(strcmp(svcs[0].peer_id, pid) == 0);
    assert(strcmp(svcs[0].name, "Arch-Laptop") == 0);
    assert(strcmp(svcs[0].host, "192.168.1.42") == 0);
    assert(svcs[0].port == 41820U);
    assert(svcs[0].ready_to_pair && !svcs[0].removed);

    /* Public non-LAN IP (8.8.8.8) must be filtered out by scratchsync_is_allowed_mdns_ip(). */
    struct in_addr pub_ip;
    assert(inet_pton(AF_INET, "8.8.8.8", &pub_ip) == 1);
    const uint32_t pub_addrs[1] = { pub_ip.s_addr };
    const size_t pub_len = scratch_mdns_build_announcement(
        "Public-Box", "pub-host", pid, "Public-Box", 41820U, false, 120U,
        pub_addrs, 1U, pkt, sizeof(pkt)
    );
    assert(pub_len > 0U);
    assert(scratch_mdns_parse_response(pkt, pub_len, svcs, 4U, &count));
    assert(count == 0U);

    /* PTR query builds cleanly. */
    uint8_t qpkt[128];
    const size_t qlen = scratch_mdns_build_ptr_query(qpkt, sizeof(qpkt));
    assert(qlen > 20U && qpkt[2] == 0U && qpkt[5] == 1U);

    /* Malicious compression pointer self-loop (0xC0 0x0C at offset 12) MUST be rejected. */
    const uint8_t loop_pkt[] = {
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04,
        192U, 168U, 1U, 1U
    };
    assert(!scratch_mdns_parse_response(loop_pkt, sizeof(loop_pkt), svcs, 4U, &count));

    /* Malicious truncated RDATA (rdlength=200 > remaining bytes) MUST be rejected. */
    const uint8_t trunc_pkt[] = {
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x04, 't', 'e', 's', 't', 0x05, 'l', 'o', 'c', 'a', 'l', 0x00,
        0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0xC8,
        0x03, 'v', '=', '1'
    };
    assert(!scratch_mdns_parse_response(trunc_pkt, sizeof(trunc_pkt), svcs, 4U, &count));
}

static void test_mdns_txt_name_strips_control_chars(void) {
    _Static_assert(SCRATCH_MDNS_MAX_PACKET == 4096U, "mDNS packet cap must be 4096");
    const char *pid = "0123456789abcdef0123456789abcdef";
    struct in_addr lan_ip;
    assert(inet_pton(AF_INET, "192.168.1.42", &lan_ip) == 1);
    const uint32_t addrs[1] = { lan_ip.s_addr };

    uint8_t pkt[SCRATCH_MDNS_MAX_PACKET];
    const char *evil_name = "\x1b]52;evil\x07Laptop\n\x7f";
    const size_t evil_len = scratch_mdns_build_announcement(
        "Evil-Host", "evil-host", pid, evil_name, 41820U, true, 120U,
        addrs, 1U, pkt, sizeof(pkt)
    );
    assert(evil_len > 64U && evil_len <= SCRATCH_MDNS_MAX_PACKET);

    scratch_mdns_service_t svcs[4];
    size_t count = 0U;
    assert(scratch_mdns_parse_response(pkt, evil_len, svcs, 4U, &count));
    assert(count == 1U);
    assert(strcmp(svcs[0].name, "]52;evilLaptop") == 0);
    for (size_t i = 0U; svcs[0].name[i] != '\0'; ++i) {
        const uint8_t ch = (uint8_t)svcs[0].name[i];
        assert(ch >= 0x20U && ch != 0x7FU);
    }
}

/* ==================== Test 15: Malformed Loaded/Wire HLC Sanitization ==================== */

static void drive_responder_invalid_hlc(
    int fd,
    const test_peer_env_t *peer_b,
    const char *remote_sha
) {
    assert(fd >= 0 && peer_b != NULL && remote_sha != NULL);
    ScratchSyncHandle *hb = scratchsync_new_responder(
        peer_b->store.identity.priv_key, peer_b->store.identity.pub_key
    );
    assert(hb != NULL);

    uint8_t msg[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t mlen = 0U;
    assert(read_test_outer_frame(fd, msg, sizeof(msg), &mlen));
    uint8_t rpk[SCRATCHSYNC_KEY_LEN];
    assert(scratchsync_read_msg1_extract_peer_pk(hb, msg, mlen, rpk) == SCRATCHSYNC_OK);
    assert(scratchsync_responder_accept_with_psk(
        hb, peer_b->store.peers[0].session_psk, msg, sizeof(msg), &mlen
    ) == SCRATCHSYNC_OK);
    assert(write_test_outer_frame(fd, msg, mlen));

    uint8_t pq_in[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    uint8_t pq_out[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t pq_in_len = 0U;
    size_t pq_out_len = 0U;
    assert(read_test_outer_frame(fd, pq_in, sizeof(pq_in), &pq_in_len));
    assert(scratchsync_process_pq_kem_ek_build_ct(
        hb, pq_in, pq_in_len, pq_out, sizeof(pq_out), &pq_out_len
    ) == SCRATCHSYNC_OK);
    assert(write_test_outer_frame(fd, pq_out, pq_out_len));

    char rx[4096];
    char tx[1024];
    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_HELLO, rx, sizeof(rx));
    (void)snprintf(tx, sizeof(tx), "{\"name\":\"B\",\"peer_id\":\"%s\",\"protocol_version\":1}", peer_b->store.identity.peer_id);
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_HELLO, 0U, tx);

    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_OFFER, rx, sizeof(rx));
    (void)snprintf(
        tx, sizeof(tx),
        "{\"attachments\":[],\"hlc\":\"invalid\",\"recent_ancestors\":[],\"state_sha256\":\"%s\",\"vv\":{\"%s\":1}}",
        remote_sha, peer_b->store.identity.peer_id
    );
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_OFFER, 0U, tx);

    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_REQUEST, rx, sizeof(rx));
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_REQUEST, 0U, "{\"want_attachments\":[],\"want_buffer\":false}");

    (void)snprintf(
        tx, sizeof(tx),
        "{\"hlc\":\"invalid\",\"recent_ancestors\":[],\"text\":\"remote-with-bad-hlc\\n\",\"vv\":{\"%s\":1}}",
        peer_b->store.identity.peer_id
    );
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_BUFFER, 0x0002U, tx);

    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_ACK, rx, sizeof(rx));
    (void)snprintf(tx, sizeof(tx), "{\"state_sha256\":\"%s\",\"vv\":{\"%s\":1}}", remote_sha, peer_b->store.identity.peer_id);
    send_test_ssy1(hb, fd, SCRATCHSYNC_MSG_SYNC_ACK, 0U, tx);
    recv_test_ssy1(hb, fd, SCRATCHSYNC_MSG_BYE, rx, sizeof(rx));
    scratchsync_free(hb);
}

static void test_malformed_hlc_sanitized_loaded_and_wire(void) {
    _Static_assert(SCRATCHSYNC_HLC_MAX_LEN == 54U, "HLC len must be 54");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    init_peer_env(&peer_a, "bhlca");
    init_peer_env(&peer_b, "bhlcb");

    pair_thread_arg_t p1;
    pair_thread_arg_t p2;
    run_loopback_pair(&peer_a, &peer_b, true, &p1, &p2);
    assert(p1.result && p2.result);

    /* 1. Malformed sync_state.json local_hlc ("invalid" and over-long) loads cleanly as "". */
    const char *bad_state = "{\"last_known_disk_sha\":\"\",\"last_known_vv_counter\":0,\"local_hlc\":\"invalid\"}\n";
    write_file_bytes(peer_a.store.state_file, (const uint8_t *)bad_state, strlen(bad_state));
    scratch_peer_store_t reloaded;
    assert(scratch_peer_store_load(&peer_a.paths, &reloaded) == SCRATCH_PEER_OK);
    assert(reloaded.local_hlc[0] == '\0');
    scratch_peer_store_zeroize(&reloaded);

    const char *long_bad = "{\"last_known_disk_sha\":\"\",\"last_known_vv_counter\":0,\"local_hlc\":\"zzz_not_canonical_hlc_over_fifty_four_bytes_long_0123456789\"}\n";
    write_file_bytes(peer_a.store.state_file, (const uint8_t *)long_bad, strlen(long_bad));
    assert(scratch_peer_store_load(&peer_a.paths, &reloaded) == SCRATCH_PEER_OK);
    assert(reloaded.local_hlc[0] == '\0');
    scratch_peer_store_zeroize(&reloaded);

    /* 2. Malformed wire HLC ("invalid") in OFFER & BUFFER is sanitized to "" and never bricks merge. */
    const char *rem_text = "remote-with-bad-hlc\n";
    uint8_t dig[SCRATCHSYNC_KEY_LEN];
    char rem_sha[65];
    assert(scratchsync_sha256((const uint8_t *)rem_text, strlen(rem_text), dig) == SCRATCHSYNC_OK);
    bytes_to_hex_test(dig, SCRATCHSYNC_KEY_LEN, rem_sha, sizeof(rem_sha));

    int sv[2] = { -1, -1 };
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    sync_thread_arg_t sa = { &peer_a.store, &peer_a.paths, sv[0], true, peer_b.store.identity.peer_id, false, false, { 0 }, false };
    pthread_t ta;
    assert(pthread_create(&ta, NULL, run_sync_thread, &sa) == 0);
    drive_responder_invalid_hlc(sv[1], &peer_b, rem_sha);
    assert(pthread_join(ta, NULL) == 0);
    (void)close(sv[0]);
    (void)close(sv[1]);

    assert(sa.result && sa.changed && !sa.conflict);
    assert_buffer_equals(&peer_a, rem_text);
    assert(strcmp(peer_a.store.local_hlc, "invalid") != 0);

    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
}

/* ==================== Test 16: First-Pair Mid-Sync CAS Re-Merge (Zero Data Wipe) ==================== */

static void test_cas_first_pair_preserves_all_three_edits(void) {
    _Static_assert(SCRATCHSYNC_MAX_BUFFER_BYTES == 1048576U, "max buffer 1 MiB");
    test_peer_env_t peer_a;
    test_peer_env_t peer_b;
    init_peer_env(&peer_a, "c1pa");
    init_peer_env(&peer_b, "c1pb");

    pair_thread_arg_t p1;
    pair_thread_arg_t p2;
    run_loopback_pair(&peer_a, &peer_b, true, &p1, &p2);
    assert(p1.result && p2.result);

    /* First-pair sync (no shared base): Linux has "Linux notes\n", iPhone has "iPhone notes\n". */
    save_and_bump(&peer_a, "Linux notes\n");
    save_and_bump(&peer_b, "iPhone notes\n");

    /* Mid-sync, Linux user appends "extra\n" before remote merge commits. */
    run_cas_relayed_sync(&peer_a, &peer_b, "Linux notes\nextra\n");

    char *buf_a = NULL;
    size_t len_a = 0U;
    assert(scratch_storage_load_buffer(&peer_a.paths, SCRATCH_FORMAT_MARKDOWN, &buf_a, &len_a) == SCRATCH_STORAGE_OK);
    assert(buf_a != NULL);
    assert(strstr(buf_a, "Linux notes") != NULL);
    assert(strstr(buf_a, "extra") != NULL);
    assert(strstr(buf_a, "iPhone notes") != NULL);
    free(buf_a);

    /* Pinned peer_base for iPhone must point to initial_winner (not overwritten by final_winner). */
    char *pinned_base = NULL;
    size_t pinned_len = 0U;
    assert(scratch_peer_store_load_base(&peer_a.store, peer_b.store.identity.peer_id, &pinned_base, &pinned_len) == SCRATCH_PEER_OK);
    assert(pinned_base != NULL && pinned_len > 0U);
    assert(strstr(pinned_base, "Linux notes") != NULL && strstr(pinned_base, "iPhone notes") != NULL);
    assert(strstr(pinned_base, "extra") == NULL);
    free(pinned_base);

    /* Follow-up sync propagates reconciled mid-sync edit cleanly to iPhone with zero conflict. */
    sync_thread_arg_t sa;
    sync_thread_arg_t sb;
    run_loopback_sync(&peer_a, &peer_b, peer_b.store.identity.peer_id, &sa, &sb);
    assert(sa.result && sb.result && !sa.conflict && !sb.conflict);

    char *buf_b = NULL;
    size_t len_b = 0U;
    assert(scratch_storage_load_buffer(&peer_a.paths, SCRATCH_FORMAT_MARKDOWN, &buf_a, &len_a) == SCRATCH_STORAGE_OK);
    assert(scratch_storage_load_buffer(&peer_b.paths, SCRATCH_FORMAT_MARKDOWN, &buf_b, &len_b) == SCRATCH_STORAGE_OK);
    assert(len_a == len_b && strcmp(buf_a, buf_b) == 0);
    assert(strstr(buf_b, "Linux notes") != NULL && strstr(buf_b, "extra") != NULL && strstr(buf_b, "iPhone notes") != NULL);
    free(buf_a);
    free(buf_b);

    cleanup_peer_env(&peer_a);
    cleanup_peer_env(&peer_b);
}

int main(void) {
    _Static_assert(SCRATCHSYNC_MAX_PEERS == 16U, "max peers must be 16");
    _Static_assert(SCRATCHSYNC_MAX_BUFFER_BYTES == 1048576U, "max buffer 1 MiB");

    test_peer_store_permissions_and_eviction();
    test_full_loopback_pairing_and_sync();
    test_triangle_lca_via_recent_ancestors();
    test_cas_preserves_concurrent_local_edit();
    test_ble_seqpacket_bridge_large_sync();
    test_empty_vv_first_sync_preserves_local_notes();
    test_post_merge_sync_ack_sha256();
    test_net_lifecycle_long_uri_reload_and_stalled_drain();
    test_spake2_pin_pairing_sync_and_safety_words();
    test_spake2_wrong_pin_three_strike_lockout();
    test_smr2_eof_appends_and_hlc_conflict();
    test_mdns_fallback_builder_and_hardened_parser();
    test_mdns_txt_name_strips_control_chars();
    test_malformed_hlc_sanitized_loaded_and_wire();
    test_cas_first_pair_preserves_all_three_edits();
    printf("PASS: test_sync_loopback (all 15 suites: ML-KEM-1024 PQ + SPAKE2 PIN + 3-strike lockout + SMR-2 + HLC + CAS + RFC 6762 mDNS)\n");
    return 0;
}
