/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file cli.h
 * @brief POSIX CLI argument parser, color/TTY policy, and Unix pipeline command runner.
 */

#ifndef SCRATCHBUF_CLI_H
#define SCRATCHBUF_CLI_H

#include "config.h"
#include "xdg.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Special return value indicating `main()` should launch the GTK4 GUI/daemon. */
#define SCRATCH_CLI_RC_LAUNCH_GUI 200

/** Color output policy (`--color=auto|always|never`, honoring `NO_COLOR`). */
typedef enum {
    SCRATCH_COLOR_AUTO = 0,
    SCRATCH_COLOR_ALWAYS = 1,
    SCRATCH_COLOR_NEVER = 2
} scratch_color_mode_t;

/** Primary CLI command selected by invocation flags / subcommand / TTY state. */
typedef enum {
    SCRATCH_CMD_AUTO = 0,
    SCRATCH_CMD_GUI,
    SCRATCH_CMD_PRINT,
    SCRATCH_CMD_APPEND,
    SCRATCH_CMD_PREPEND,
    SCRATCH_CMD_TOGGLE,
    SCRATCH_CMD_SHOW,
    SCRATCH_CMD_HIDE,
    SCRATCH_CMD_MATH,
    SCRATCH_CMD_OCCUR,
    SCRATCH_CMD_PAIR,
    SCRATCH_CMD_SYNC,
    SCRATCH_CMD_STATUS,
    SCRATCH_CMD_PEERS,
    SCRATCH_CMD_EMACS_INJECT,
    SCRATCH_CMD_INIT_CONFIG,
    SCRATCH_CMD_HELP,
    SCRATCH_CMD_VERSION
} scratch_cli_cmd_t;

/** Parsed CLI invocation options. */
typedef struct {
    scratch_cli_cmd_t cmd;
    scratch_color_mode_t color_mode;
    bool daemon;
    bool force;
    bool verbose;
    bool no_anim;
    bool ascii_qr;
    bool json_output;
    bool daily_divider;
    const char *config_path;
    const char *arg_text;
    const char *peer_id;
    const char *peer_endpoint;
    bool peer_remove;
} scratch_cli_opts_t;

/**
 * Parse `argc`/`argv` according to POSIX CLI conventions (`-h`, `-V`, `-v`,
 * `-c`, `-p`, `-a`, `--prepend`, `--daemon`, `--math`, `--occur`, `--init-config`,
 * `--force`, `--color=...`, `--no-anim`, `--ascii`, `--json`, and subcommands
 * `cat`, `toggle`, `show`, `hide`, `pair`, `sync`, `status`, `peers`, `emacs-inject`).
 *
 * @param argc     Argument count.
 * @param argv     Argument vector.
 * @param out_opts Destination options struct.
 * @param err_buf  Optional error message buffer on parse failure.
 * @param err_cap  Capacity of `err_buf`.
 * @return true on valid invocation, false on usage error.
 */
bool scratch_cli_parse(
    int argc,
    char **argv,
    scratch_cli_opts_t *out_opts,
    char *err_buf,
    size_t err_cap
);

/**
 * Resolve whether ANSI colors should be emitted for `fd` given `mode`, `isatty`,
 * and `NO_COLOR`.
 */
bool scratch_cli_use_color(scratch_color_mode_t mode, int fd);

/**
 * Execute a parsed CLI command.
 * Returns `SCRATCH_CLI_RC_LAUNCH_GUI` when `main()` should start the GTK4 GUI;
 * otherwise returns a deterministic POSIX exit code (`0`, `1`, `2`, etc.).
 */
int scratch_cli_execute(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_CLI_H */
