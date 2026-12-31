/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file main.c
 * @brief Entry point for `scratch` (POSIX CLI pipeline, XDG Strict INI config
 *        bootstrap, and GTK4 + libadwaita GUI/daemon launch).
 */

#include "cli.h"
#include "config.h"
#include "ui_app.h"
#include "xdg.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int launch_gui_from_cli(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(opts != NULL);
    assert(paths != NULL && cfg != NULL);

    const bool explicit_open = (opts->cmd == SCRATCH_CMD_SHOW || opts->cmd == SCRATCH_CMD_TOGGLE);
    const scratch_ui_launch_opts_t ui_opts = {
        .start_hidden = opts->daemon || (!explicit_open && cfg->window_start_hidden),
        .daemon_mode = opts->daemon,
        .prefer_show = (opts->cmd == SCRATCH_CMD_SHOW),
        .open_settings = false,
        .open_pair_dialog = false,
        .verbose = opts->verbose,
        .no_anim = opts->no_anim,
        .explicit_config_path = opts->config_path
    };
    return scratch_ui_run(paths, cfg, &ui_opts);
}

int main(int argc, char **argv) {
    assert(argc >= 0);
    assert(argc == 0 || argv != NULL);

    scratch_cli_opts_t opts;
    char parse_err[256];
    if (!scratch_cli_parse(argc, argv, &opts, parse_err, sizeof(parse_err))) {
        (void)fprintf(stderr, "scratch: %s\nTry 'scratch --help' for more information.\n",
                      (parse_err[0] != '\0') ? parse_err : "invalid command-line arguments");
        return 2;
    }

    if (opts.cmd == SCRATCH_CMD_HELP || opts.cmd == SCRATCH_CMD_VERSION) {
        return scratch_cli_execute(&opts, NULL, NULL);
    }

    scratch_xdg_paths_t paths;
    if (scratch_xdg_resolve(&paths) != SCRATCH_XDG_OK) {
        (void)fputs("scratch: failed to resolve XDG Base Directory paths (is HOME set?)\n", stderr);
        return 1;
    }
    if (opts.cmd == SCRATCH_CMD_INIT_CONFIG) {
        return scratch_cli_execute(&opts, &paths, NULL);
    }
    if (scratch_xdg_ensure_dirs(&paths) != SCRATCH_XDG_OK) {
        (void)fputs("scratch: failed to create required XDG application directories\n", stderr);
        return 1;
    }

    scratch_config_t cfg;
    scratch_config_error_t cfg_err;
    memset(&cfg_err, 0, sizeof(cfg_err));
    if (scratch_config_load_layered(&cfg, &paths, opts.config_path, &cfg_err) != SCRATCH_CFG_OK) {
        if (cfg_err.line > 0U) {
            (void)fprintf(stderr, "scratch: configuration error at line %zu: %s\n",
                          cfg_err.line, cfg_err.message);
        } else {
            (void)fprintf(stderr, "scratch: configuration error: %s\n",
                          (cfg_err.message[0] != '\0') ? cfg_err.message : "invalid config");
        }
        return 2;
    }

    const int rc = scratch_cli_execute(&opts, &paths, &cfg);
    return (rc == SCRATCH_CLI_RC_LAUNCH_GUI) ? launch_gui_from_cli(&opts, &paths, &cfg) : rc;
}
