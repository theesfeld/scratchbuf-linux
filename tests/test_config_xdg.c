/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file test_config_xdg.c
 * @brief Deterministic offline unit test suite for xdg.c, config.c, and themes.c.
 */

#include "config.h"
#include "themes.h"
#include "xdg.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);\
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static void clear_scratch_env(void) {
    static const char *const vars[] = {
        "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_HOME",
        "XDG_STATE_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
        "SCRATCHBUF_THEME_PRESET", "SCRATCHBUF_THEME_OLED_BLACK",
        "SCRATCHBUF_THEME_FONT_FAMILY", "SCRATCHBUF_THEME_FONT_SIZE",
        "SCRATCHBUF_THEME_ANIMATE", "SCRATCHBUF_WINDOW_MODE",
        "SCRATCHBUF_WINDOW_DROPDOWN_EDGE", "SCRATCHBUF_WINDOW_WIDTH",
        "SCRATCHBUF_WINDOW_HEIGHT", "SCRATCHBUF_WINDOW_ESC_HIDES",
        "SCRATCHBUF_WINDOW_START_HIDDEN", "SCRATCHBUF_EDITOR_FORMAT_MODE",
        "SCRATCHBUF_EDITOR_INLINE_MATH", "SCRATCHBUF_HOTKEY_ACCELERATOR",
        "SCRATCHBUF_SYNC_ENABLED", "SCRATCHBUF_SYNC_DEVICE_NAME",
        "SCRATCHBUF_SYNC_LISTEN_PORT", "SCRATCHBUF_SYNC_MDNS_ENABLED",
        "SCRATCHBUF_SYNC_BLUETOOTH_ENABLED", "SCRATCHBUF_SYNC_AUTO_SYNC_SECS",
        "SCRATCHBUF_EMACS_INJECT_SCRATCH", "SCRATCHBUF_EMACS_SOCKET_NAME"
    };
    const size_t count = sizeof(vars) / sizeof(vars[0]);
    assert(count > 10U);
    assert(vars[0] != NULL);
    for (size_t i = 0U; i < count; ++i) {
        (void)unsetenv(vars[i]);
    }
}

static void write_text_file(const char *path, const char *content) {
    assert(path != NULL);
    assert(content != NULL);
    FILE *fp = fopen(path, "wb");
    CHECK(fp != NULL);
    const size_t len = strlen(content);
    const size_t written = fwrite(content, 1U, len, fp);
    CHECK(written == len);
    CHECK(fclose(fp) == 0);
}

static void test_xdg_defaults_and_relative_ignored(const char *root) {
    assert(root != NULL);
    assert(root[0] == '/');

    clear_scratch_env();
    CHECK(setenv("HOME", root, 1) == 0);
    CHECK(setenv("XDG_CONFIG_HOME", "relative/config", 1) == 0);
    CHECK(setenv("XDG_DATA_HOME", "relative/data", 1) == 0);
    CHECK(setenv("XDG_STATE_HOME", "./rel/state", 1) == 0);
    CHECK(setenv("XDG_CACHE_HOME", "../rel/cache", 1) == 0);
    CHECK(setenv("XDG_RUNTIME_DIR", "relative/run", 1) == 0);
    CHECK(setenv("XDG_CONFIG_DIRS", "/etc/a:relative/skip:/etc/b", 1) == 0);

    scratch_xdg_paths_t paths;
    CHECK(scratch_xdg_resolve(&paths) == SCRATCH_XDG_OK);

    char expected[SCRATCH_PATH_MAX];
    (void)snprintf(expected, sizeof(expected), "%s/.config/scratchbuf", root);
    CHECK(strcmp(paths.config_home, expected) == 0);

    (void)snprintf(expected, sizeof(expected), "%s/.local/share/scratchbuf", root);
    CHECK(strcmp(paths.data_home, expected) == 0);

    (void)snprintf(expected, sizeof(expected), "%s/.local/state/scratchbuf/run", root);
    CHECK(strcmp(paths.runtime_dir, expected) == 0);

    CHECK(paths.config_dir_count == 2U);
    CHECK(strcmp(paths.config_dirs[0], "/etc/b/scratchbuf/config.ini") == 0);
    CHECK(strcmp(paths.config_dirs[1], "/etc/a/scratchbuf/config.ini") == 0);
}

static void test_xdg_dirs_runtime_and_init_config(const char *root) {
    assert(root != NULL);
    assert(root[0] == '/');

    char rt_dir[SCRATCH_PATH_MAX];
    (void)snprintf(rt_dir, sizeof(rt_dir), "%s/rt", root);
    CHECK(mkdir(rt_dir, 0700U) == 0);

    clear_scratch_env();
    CHECK(setenv("HOME", root, 1) == 0);
    CHECK(setenv("XDG_RUNTIME_DIR", rt_dir, 1) == 0);

    scratch_xdg_paths_t paths;
    CHECK(scratch_xdg_resolve(&paths) == SCRATCH_XDG_OK);
    CHECK(scratch_xdg_ensure_dirs(&paths) == SCRATCH_XDG_OK);

    struct stat st;
    CHECK(stat(paths.data_home, &st) == 0);
    CHECK((st.st_mode & 0777U) == 0700U);
    CHECK(stat(paths.runtime_dir, &st) == 0);
    CHECK((st.st_mode & 0777U) == 0700U);

    char buf_path[SCRATCH_PATH_MAX];
    CHECK(scratch_xdg_buffer_path(&paths, "md", buf_path, sizeof(buf_path)) == SCRATCH_XDG_OK);
    CHECK(strstr(buf_path, "/scratch.md") != NULL);
    CHECK(scratch_xdg_buffer_path(&paths, "exe", buf_path, sizeof(buf_path)) == SCRATCH_XDG_ERR_INVALID);

    CHECK(scratch_xdg_init_config(paths.config_file, false) == SCRATCH_XDG_OK);
    CHECK(scratch_xdg_init_config(paths.config_file, false) == SCRATCH_XDG_ERR_EXISTS);
    CHECK(scratch_xdg_init_config(paths.config_file, true) == SCRATCH_XDG_OK);

    scratch_config_t cfg;
    scratch_config_init_defaults(&cfg);
    scratch_config_error_t err;
    CHECK(scratch_config_load_file(&cfg, paths.config_file, true, &err) == SCRATCH_CFG_OK);
}

static void test_config_strict_parsing_and_errors(void) {
    scratch_config_t cfg;
    scratch_config_error_t err;
    scratch_config_init_defaults(&cfg);

    static const char good_ini[] =
        "# comment line\n"
        "; semicolon comment\n"
        "[theme]\npreset = gruvbox\noled_black = true\nfont_family = JetBrains Mono\nfont_size = 18\nanimate = false\n"
        "[window]\nmode = window\ndropdown_edge = bottom\nwidth = 640\nheight = 720\nesc_hides = false\nstart_hidden = true\n"
        "[editor]\nformat_mode = org\ninline_math = false\nheading_folding = false\nsmart_typing = false\n"
        "daily_date_divider = true\nprepend_captures = true\nclean_tracking_links = true\n"
        "[hotkey]\naccelerator = <Control><Alt>s\n"
        "[sync]\nenabled = true\ndevice_name = thinkpad-x1\nlisten_port = 0\n"
        "mdns_enabled = false\nbluetooth_enabled = true\nauto_sync_secs = 120\n"
        "[emacs]\ninject_scratch = true\nsocket_name = /run/user/1000/emacs/work_srv-1\n";

    CHECK(scratch_config_parse_string(&cfg, good_ini, strlen(good_ini), &err) == SCRATCH_CFG_OK);
    CHECK(cfg.theme_preset == SCRATCH_THEME_GRUVBOX);
    CHECK(cfg.theme_oled_black && cfg.theme_font_size == 18);
    CHECK(cfg.window_mode == SCRATCH_WINDOW_NORMAL && cfg.window_dropdown_edge == SCRATCH_EDGE_BOTTOM);
    CHECK(cfg.editor_format_mode == SCRATCH_FORMAT_ORG);
    CHECK(cfg.sync_enabled && cfg.sync_listen_port == 0U && cfg.sync_auto_sync_secs == 120);
    CHECK(cfg.emacs_inject_scratch);
    CHECK(strcmp(cfg.emacs_socket_name, "/run/user/1000/emacs/work_srv-1") == 0);

    char formatted[2048];
    const int n = scratch_config_format_ini(&cfg, formatted, sizeof(formatted));
    CHECK(n > 0);
    scratch_config_t rt;
    scratch_config_init_defaults(&rt);
    CHECK(scratch_config_parse_string(&rt, formatted, (size_t)n, &err) == SCRATCH_CFG_OK);
    CHECK(strcmp(rt.sync_device_name, "thinkpad-x1") == 0 && rt.window_width == 640);
    CHECK(rt.emacs_inject_scratch);
    CHECK(strcmp(rt.emacs_socket_name, "/run/user/1000/emacs/work_srv-1") == 0);

    static const char empty_sock_ini[] = "[emacs]\ninject_scratch = false\nsocket_name =\n";
    CHECK(scratch_config_parse_string(&rt, empty_sock_ini, strlen(empty_sock_ini), &err) == SCRATCH_CFG_OK);
    CHECK(!rt.emacs_inject_scratch && rt.emacs_socket_name[0] == '\0');
}

static void test_config_rejects_invalid_inputs(void) {
    scratch_config_t cfg;
    scratch_config_error_t err;
    scratch_config_init_defaults(&cfg);

    static const char *const bad_cases[] = {
        "preset = nord\n",
        "[unknown]\nfoo = bar\n",
        "[theme]\nunknown_key = true\n",
        "[theme]\npreset = solarized\n",
        "[theme]\nfont_size = 9\n",
        "[theme]\nfont_size = 33\n",
        "[theme]\noled_black = maybe\n",
        "[window]\nwidth = 339\n",
        "[window]\nheight = 1601\n",
        "[sync]\nlisten_port = 80\n",
        "[sync]\nauto_sync_secs = 4\n",
        "[theme]\nfont_family = Bad\"Font;\n",
        "[emacs]\ninject_scratch = yes\n",
        "[emacs]\nunknown_key = true\n",
        "[emacs]\nsocket_name = -e\n",
        "[emacs]\nsocket_name = --eval\n",
        "[emacs]\nsocket_name = ../escape\n",
        "[emacs]\nsocket_name = bad server\n",
        "[emacs]\nsocket_name = bad;cmd\n"
    };
    const size_t count = sizeof(bad_cases) / sizeof(bad_cases[0]);
    assert(count == 19U);
    assert(bad_cases[0] != NULL);

    for (size_t i = 0U; i < count; ++i) {
        const scratch_cfg_status_t st = scratch_config_parse_string(
            &cfg, bad_cases[i], strlen(bad_cases[i]), &err
        );
        CHECK(st != SCRATCH_CFG_OK);
    }
}

static void mkdir_layer_tree(const char *root, const char *name) {
    assert(root != NULL);
    assert(name != NULL);
    char p1[SCRATCH_PATH_MAX];
    char p2[SCRATCH_PATH_MAX];
    (void)snprintf(p1, sizeof(p1), "%s/%s", root, name);
    (void)snprintf(p2, sizeof(p2), "%s/%s/scratchbuf", root, name);
    CHECK(mkdir(p1, 0700U) == 0);
    CHECK(mkdir(p2, 0700U) == 0);
}

static void test_config_layered_precedence(const char *root) {
    assert(root != NULL);
    assert(root[0] == '/');

    mkdir_layer_tree(root, "sys_low");
    mkdir_layer_tree(root, "sys_high");
    mkdir_layer_tree(root, "user_cfg");

    char f_low[SCRATCH_PATH_MAX];
    char f_high[SCRATCH_PATH_MAX];
    char f_user[SCRATCH_PATH_MAX];
    char f_cli[SCRATCH_PATH_MAX];
    (void)snprintf(f_low, sizeof(f_low), "%s/sys_low/scratchbuf/config.ini", root);
    (void)snprintf(f_high, sizeof(f_high), "%s/sys_high/scratchbuf/config.ini", root);
    (void)snprintf(f_user, sizeof(f_user), "%s/user_cfg/scratchbuf/config.ini", root);
    (void)snprintf(f_cli, sizeof(f_cli), "%s/explicit.ini", root);

    write_text_file(f_low, "[theme]\npreset = nord\nfont_size = 11\n[window]\nwidth = 400\nheight = 410\n");
    write_text_file(f_high, "[theme]\nfont_size = 12\n[window]\nwidth = 500\n");
    write_text_file(f_user, "[window]\nwidth = 600\n");
    write_text_file(f_cli, "[window]\nheight = 777\n");

    clear_scratch_env();
    char dirs_env[SCRATCH_PATH_MAX];
    char user_env[SCRATCH_PATH_MAX];
    (void)snprintf(dirs_env, sizeof(dirs_env), "%s/sys_high:%s/sys_low", root, root);
    (void)snprintf(user_env, sizeof(user_env), "%s/user_cfg", root);
    CHECK(setenv("HOME", root, 1) == 0);
    CHECK(setenv("XDG_CONFIG_DIRS", dirs_env, 1) == 0);
    CHECK(setenv("XDG_CONFIG_HOME", user_env, 1) == 0);
    CHECK(setenv("SCRATCHBUF_THEME_FONT_SIZE", "20", 1) == 0);
    CHECK(setenv("SCRATCHBUF_EMACS_INJECT_SCRATCH", "true", 1) == 0);
    CHECK(setenv("SCRATCHBUF_EMACS_SOCKET_NAME", "dev-emacs", 1) == 0);

    scratch_xdg_paths_t paths;
    CHECK(scratch_xdg_resolve(&paths) == SCRATCH_XDG_OK);

    scratch_config_t cfg;
    scratch_config_error_t err;
    CHECK(scratch_config_load_layered(&cfg, &paths, f_cli, &err) == SCRATCH_CFG_OK);

    CHECK(cfg.theme_preset == SCRATCH_THEME_NORD);
    CHECK(cfg.theme_font_size == 20);
    CHECK(cfg.window_width == 600);
    CHECK(cfg.window_height == 777);
    CHECK(cfg.emacs_inject_scratch);
    CHECK(strcmp(cfg.emacs_socket_name, "dev-emacs") == 0);
}

static void test_themes_wcag_and_css(void) {
    static const scratch_theme_preset_t presets[] = {
        SCRATCH_THEME_DAYLIGHT,
        SCRATCH_THEME_TOKYO_NIGHT,
        SCRATCH_THEME_GRUVBOX,
        SCRATCH_THEME_NORD
    };
    const size_t count = sizeof(presets) / sizeof(presets[0]);
    assert(count == 4U);
    assert(presets[0] == SCRATCH_THEME_DAYLIGHT);

    for (size_t i = 0U; i < count; ++i) {
        for (int oled = 0; oled <= 1; ++oled) {
            for (int hc = 0; hc <= 1; ++hc) {
                scratch_palette_t pal;
                scratch_theme_resolve(presets[i], oled != 0, true, hc != 0, &pal);

                CHECK(scratch_theme_contrast_ratio(pal.fg_primary, pal.bg_canvas) >= 7.0);
                CHECK(scratch_theme_contrast_ratio(pal.fg_secondary, pal.bg_canvas) >= 4.5);
                CHECK(scratch_theme_contrast_ratio(pal.accent, pal.bg_canvas) >= 4.5);
                CHECK(scratch_theme_contrast_ratio(pal.ghost_fg, pal.bg_canvas) >= 4.5);
                CHECK(scratch_theme_contrast_ratio(pal.danger, pal.bg_canvas) >= 4.5);

                char css[SCRATCH_THEME_CSS_MAX];
                const int len = scratch_theme_build_css(&pal, "Intel One Mono", 14, oled == 0, css, sizeof(css));
                CHECK(len > 200);
                CHECK(strstr(css, "@define-color scratch_bg_canvas") != NULL);
                CHECK(strstr(css, "Intel One Mono") != NULL);
                CHECK(strstr(css, (oled == 0) ? "140ms ease" : "transition: none") != NULL);
            }
        }
    }

    scratch_palette_t auto_light;
    scratch_palette_t auto_dark;
    scratch_theme_resolve(SCRATCH_THEME_AUTO, false, false, false, &auto_light);
    scratch_theme_resolve(SCRATCH_THEME_AUTO, true, true, false, &auto_dark);
    CHECK(!auto_light.is_dark && strcmp(auto_light.bg_canvas, "#FAF9F5") == 0);
    CHECK(auto_dark.is_dark && strcmp(auto_dark.bg_canvas, "#000000") == 0);
}

int main(void) {
    char tmpl[] = "/tmp/scratchbuf-test-XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL);
    assert(root[0] == '/');
    assert(SCRATCH_PATH_MAX == 4096U);

    test_xdg_defaults_and_relative_ignored(root);
    test_xdg_dirs_runtime_and_init_config(root);
    test_config_strict_parsing_and_errors();
    test_config_rejects_invalid_inputs();
    test_config_layered_precedence(root);
    test_themes_wcag_and_css();

#ifdef SCRATCHBUF_EXAMPLE_CONFIG
    {
        scratch_config_t example_cfg;
        scratch_config_error_t example_err;
        scratch_config_init_defaults(&example_cfg);
        CHECK(scratch_config_load_file(&example_cfg, SCRATCHBUF_EXAMPLE_CONFIG, true, &example_err) == SCRATCH_CFG_OK);
    }
#endif

    (void)printf("All scratchbuf-linux XDG, Strict INI config, and WCAG 2.2 AA theme tests passed.\n");
    return 0;
}
