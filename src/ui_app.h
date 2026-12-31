/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file ui_app.h
 * @brief Native GTK4 + libadwaita `*scratch*` application entry point supporting
 *        Taskbar Dropdown and Normal Tray Window modes.
 */

#ifndef SCRATCHBUF_UI_APP_H
#define SCRATCHBUF_UI_APP_H

#include "config.h"
#include "xdg.h"

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Options passed from `main()` into the GTK4 + libadwaita application loop. */
typedef struct {
    bool start_hidden;
    bool daemon_mode;
    bool prefer_show;
    bool open_settings;
    bool open_pair_dialog;
    bool verbose;
    bool no_anim;
    const char *explicit_config_path;
} scratch_ui_launch_opts_t;

/**
 * Run the GTK4 + libadwaita `*scratch*` desktop application (`net.theesfeld.scratchbuf`),
 * wiring persistent buffer editing, live `scratchbuf-core` highlighting/folding/math,
 * StatusNotifierItem tray, Portal/X11 global hotkey, `$XDG_RUNTIME_DIR` IPC server,
 * and zero-server Peer Sync.
 *
 * @param paths Resolved XDG paths.
 * @param cfg   Loaded runtime configuration.
 * @param opts  Launch flags (daemon/hidden start, settings, pairing, verbose).
 * @return POSIX exit code (`0` on clean shutdown).
 */
int scratch_ui_run(
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    const scratch_ui_launch_opts_t *opts
);

#ifdef __cplusplus
}
#endif

#endif /* SCRATCHBUF_UI_APP_H */
