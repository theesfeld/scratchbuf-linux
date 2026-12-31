/* SPDX-License-Identifier: LicenseRef-MITNC-1.0 */
/* Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net> */

/**
 * @file cli.c
 * @brief POSIX CLI argument parser, color/TTY policy, Unix pipeline commands,
 *        terminal QR pairing, status cards, and peer management (NASA Power of 10).
 */

#include "cli.h"

#include "core_bridge.h"
#include "emacs_bridge.h"
#include "ipc.h"
#include "peer_store.h"
#include "scratchbuf_sync.h"
#include "storage.h"
#include "sync_net.h"

#include <arpa/inet.h>
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/** Application semantic version string. */
#define SCRATCH_CLI_VERSION "1.2.0"

/** Maximum CLI argument count accepted by parser. */
#define SCRATCH_CLI_MAX_ARGS 256

/** Maximum occur matches displayed in a single CLI run. */
#define SCRATCH_CLI_MAX_OCCUR_MATCHES 2048U

/** Maximum endpoints parsed from a pairing URI metadata JSON payload. */
#define SCRATCH_CLI_MAX_URI_ENDPOINTS 8U

/** Maximum addrinfo records attempted when dialing a pairing endpoint. */
#define SCRATCH_CLI_MAX_ADDRINFO_STEPS 16U

/** Ephemeral pairing session TTL in seconds. */
#define SCRATCH_CLI_PAIR_TTL_SECS 120U

/** Number of 100ms poll ticks for 120s pairing accept wait. */
#define SCRATCH_CLI_PAIR_POLL_TICKS 1200U

/** Maximum bytes scanned inside pairing URI metadata JSON. */
#define SCRATCH_CLI_MAX_JSON_SCAN 4096U

/** Maximum string bytes emitted by JSON string escaper. */
#define SCRATCH_CLI_JSON_ESCAPE_MAX 8192U

/** Maximum chunk size per stdin read iteration. */
#define SCRATCH_CLI_STDIN_CHUNK 4096U

/** Maximum loop iterations while reading stdin up to SCRATCH_MAX_BUFFER_BYTES. */
#define SCRATCH_CLI_MAX_STDIN_LOOPS (SCRATCH_MAX_BUFFER_BYTES + 64U)

/** Socket timeout in seconds for CLI pairing TCP operations. */
#define SCRATCH_CLI_NET_TIMEOUT_SECS 10

/** Maximum socket send/recv loop iterations per CLI frame. */
#define SCRATCH_CLI_MAX_IO_LOOPS 4096U

/** Post-pair first-sync accept wait window in milliseconds (host mode). */
#define SCRATCH_CLI_FIRST_SYNC_WAIT_MS 3000

/** Maximum scan length for 6-digit PIN normalization. */
#define SCRATCH_CLI_PIN_SCAN_MAX 32U

/** Local parse tracker for subcommand-specific option validation. */
typedef struct {
    bool saw_remove;
    bool saw_add_endpoint;
    bool saw_pin;
    bool saw_connect;
} cli_parse_state_t;

/** ANSI style escape sequences. */
#define ANSI_RESET  "\x1b[0m"
#define ANSI_BOLD   "\x1b[1m"
#define ANSI_DIM    "\x1b[2m"
#define ANSI_CYAN   "\x1b[36m"
#define ANSI_GREEN  "\x1b[32m"
#define ANSI_YELLOW "\x1b[33m"

/** Context passed into the interactive SAS verification prompt callback. */
typedef struct {
    bool use_color;
    bool use_utf8;
} cli_sas_ctx_t;

/* ============================== Utility Helpers ============================== */

static void cli_scrub_bytes(void *ptr, size_t len) {
    assert(ptr != NULL || len == 0U);
    assert(len <= SCRATCH_MAX_BUFFER_BYTES);
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    const size_t bound = (len <= SCRATCH_MAX_BUFFER_BYTES) ? len : SCRATCH_MAX_BUFFER_BYTES;
    for (size_t i = 0U; i < bound; ++i) {
        p[i] = 0U;
    }
}

static void cli_set_err(char *err_buf, size_t err_cap, const char *msg) {
    assert(msg != NULL);
    assert(err_cap == 0U || err_buf != NULL);
    if (err_buf == NULL || err_cap == 0U) {
        return;
    }
    (void)snprintf(err_buf, err_cap, "%s", msg);
}

static void cli_set_err_arg(
    char *err_buf,
    size_t err_cap,
    const char *prefix,
    const char *arg
) {
    assert(prefix != NULL);
    assert(arg != NULL);
    if (err_buf == NULL || err_cap == 0U) {
        return;
    }
    (void)snprintf(err_buf, err_cap, "%s: %s", prefix, arg);
}

static bool cli_is_utf8_locale(void) {
    const char *const vars[3] = {
        getenv("LC_ALL"),
        getenv("LC_CTYPE"),
        getenv("LANG")
    };
    const char *loc = NULL;
    for (size_t i = 0U; i < 3U; ++i) {
        if (vars[i] != NULL && vars[i][0] != '\0') {
            loc = vars[i];
            break;
        }
    }
    assert(vars[0] == NULL || vars[0][0] != '\0' || loc != vars[0]);
    if (loc == NULL) {
        return false;
    }
    assert(loc[0] != '\0');
    return (strstr(loc, "UTF-8") != NULL || strstr(loc, "utf-8") != NULL
            || strstr(loc, "UTF8") != NULL || strstr(loc, "utf8") != NULL);
}

static void cli_fprint_json_str(FILE *fp, const char *s) {
    assert(fp != NULL);
    if (s == NULL) {
        (void)fputs("null", fp);
        return;
    }
    assert(s != NULL);
    (void)fputc('"', fp);
    for (size_t i = 0U; i < SCRATCH_CLI_JSON_ESCAPE_MAX && s[i] != '\0'; ++i) {
        const unsigned char c = (unsigned char)s[i];
        if (c == '"') {
            (void)fputs("\\\"", fp);
        } else if (c == '\\') {
            (void)fputs("\\\\", fp);
        } else if (c == '\n') {
            (void)fputs("\\n", fp);
        } else if (c == '\r') {
            (void)fputs("\\r", fp);
        } else if (c == '\t') {
            (void)fputs("\\t", fp);
        } else if (c < 0x20U) {
            (void)fprintf(fp, "\\u%04x", (unsigned int)c);
        } else {
            (void)fputc((int)c, fp);
        }
    }
    (void)fputc('"', fp);
}

static void cli_ignore_sigpipe(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    assert(SIGPIPE > 0);
    assert(sa.sa_handler == SIG_IGN);
    (void)sigaction(SIGPIPE, &sa, NULL);
}

static void cli_notify_daemon_reload_peers(const scratch_xdg_paths_t *paths) {
    assert(paths != NULL);
    assert(paths->control_sock[0] != '\0');
    scratch_ipc_response_t resp;
    memset(&resp, 0, sizeof(resp));
    if (scratch_ipc_send(paths->control_sock, SCRATCH_IPC_OP_RELOAD_PEERS, 0U, NULL, 0U, &resp)
        == SCRATCH_IPC_OK) {
        scratch_ipc_response_free(&resp);
    }
}

/* ============================== Color Policy ============================== */

bool scratch_cli_use_color(scratch_color_mode_t mode, int fd) {
    assert(mode == SCRATCH_COLOR_AUTO || mode == SCRATCH_COLOR_ALWAYS
           || mode == SCRATCH_COLOR_NEVER);

    if (mode == SCRATCH_COLOR_NEVER) {
        return false;
    }
    if (mode == SCRATCH_COLOR_ALWAYS) {
        return true;
    }

    const char *no_color = getenv("NO_COLOR");
    if (no_color != NULL && no_color[0] != '\0') {
        return false;
    }

    const char *term = getenv("TERM");
    if (term != NULL && strcmp(term, "dumb") == 0) {
        return false;
    }

    if (fd < 0) {
        return false;
    }
    assert(fd >= 0);
    return isatty(fd) == 1;
}

/* ============================== Argument Parser ============================== */

static bool cli_parse_color_value(
    const char *val,
    scratch_color_mode_t *out_mode,
    char *err_buf,
    size_t err_cap
) {
    assert(val != NULL);
    assert(out_mode != NULL);

    if (strcmp(val, "auto") == 0) {
        *out_mode = SCRATCH_COLOR_AUTO;
        return true;
    }
    if (strcmp(val, "always") == 0) {
        *out_mode = SCRATCH_COLOR_ALWAYS;
        return true;
    }
    if (strcmp(val, "never") == 0) {
        *out_mode = SCRATCH_COLOR_NEVER;
        return true;
    }
    cli_set_err_arg(err_buf, err_cap, "invalid --color value (expected auto|always|never)", val);
    return false;
}

static bool cli_set_primary_cmd(
    scratch_cli_opts_t *opts,
    scratch_cli_cmd_t next_cmd,
    char *err_buf,
    size_t err_cap
) {
    assert(opts != NULL);
    assert(next_cmd != SCRATCH_CMD_AUTO);

    if (next_cmd == SCRATCH_CMD_HELP || next_cmd == SCRATCH_CMD_VERSION) {
        opts->cmd = next_cmd;
        return true;
    }
    if (opts->cmd == SCRATCH_CMD_HELP || opts->cmd == SCRATCH_CMD_VERSION) {
        return true;
    }
    if (opts->cmd != SCRATCH_CMD_AUTO && opts->cmd != next_cmd) {
        cli_set_err(err_buf, err_cap, "conflicting commands or action flags specified");
        return false;
    }
    opts->cmd = next_cmd;
    return true;
}

static bool cli_consume_optional_text(
    int argc,
    char **argv,
    int *idx,
    const char **out_text
) {
    assert(argv != NULL);
    assert(idx != NULL);
    assert(out_text != NULL);

    const int next = *idx + 1;
    if (next >= argc || argv[next] == NULL) {
        return true;
    }
    if (strcmp(argv[next], "--") == 0) {
        if (next + 1 < argc && argv[next + 1] != NULL) {
            *out_text = argv[next + 1];
            *idx = next + 1;
        }
        return true;
    }
    if (argv[next][0] != '-') {
        *out_text = argv[next];
        *idx = next;
    }
    return true;
}

static bool cli_parse_expr_flag(
    int argc,
    char **argv,
    int *idx,
    scratch_cli_opts_t *opts,
    char *err_buf,
    size_t err_cap,
    bool *out_handled
) {
    assert(argv != NULL);
    assert(idx != NULL);
    assert(opts != NULL);
    assert(out_handled != NULL);

    const char *arg = argv[*idx];
    const bool is_math = (strcmp(arg, "--math") == 0 || strncmp(arg, "--math=", 7U) == 0);
    const bool is_occur = (strcmp(arg, "--occur") == 0 || strncmp(arg, "--occur=", 8U) == 0);
    if (!is_math && !is_occur) {
        *out_handled = false;
        return true;
    }
    *out_handled = true;

    const size_t eq_pos = is_math ? 6U : 7U;
    const char *val = (arg[eq_pos] == '=') ? (arg + eq_pos + 1U) : NULL;
    if (val == NULL) {
        if (*idx + 1 >= argc || argv[*idx + 1] == NULL) {
            cli_set_err(err_buf, err_cap, is_math ? "missing expression for --math"
                                                  : "missing pattern for --occur");
            return false;
        }
        *idx += 1;
        val = argv[*idx];
    }
    if (val[0] == '\0') {
        cli_set_err(err_buf, err_cap, is_math ? "empty expression for --math"
                                              : "empty pattern for --occur");
        return false;
    }
    opts->arg_text = val;
    return cli_set_primary_cmd(opts, is_math ? SCRATCH_CMD_MATH : SCRATCH_CMD_OCCUR,
                               err_buf, err_cap);
}

static bool cli_parse_flag_with_value(
    int argc,
    char **argv,
    int *idx,
    scratch_cli_opts_t *opts,
    char *err_buf,
    size_t err_cap,
    bool *out_handled
) {
    assert(argv != NULL);
    assert(idx != NULL);
    assert(opts != NULL);
    assert(out_handled != NULL);

    const char *arg = argv[*idx];
    *out_handled = true;

    if (strcmp(arg, "-c") == 0 || strcmp(arg, "--config") == 0) {
        if (*idx + 1 >= argc || argv[*idx + 1] == NULL || argv[*idx + 1][0] == '\0') {
            cli_set_err(err_buf, err_cap, "missing PATH argument for --config");
            return false;
        }
        *idx += 1;
        opts->config_path = argv[*idx];
        return true;
    }
    if (strncmp(arg, "--config=", 9U) == 0) {
        if (arg[9] == '\0') {
            cli_set_err(err_buf, err_cap, "empty PATH argument for --config=");
            return false;
        }
        opts->config_path = arg + 9;
        return true;
    }
    if (strncmp(arg, "--color=", 8U) == 0) {
        return cli_parse_color_value(arg + 8, &opts->color_mode, err_buf, err_cap);
    }
    if (strcmp(arg, "--color") == 0) {
        if (*idx + 1 >= argc || argv[*idx + 1] == NULL) {
            cli_set_err(err_buf, err_cap, "missing value for --color");
            return false;
        }
        *idx += 1;
        return cli_parse_color_value(argv[*idx], &opts->color_mode, err_buf, err_cap);
    }
    return cli_parse_expr_flag(argc, argv, idx, opts, err_buf, err_cap, out_handled);
}

static bool cli_is_known_subcommand(const char *arg) {
    assert(arg != NULL);
    assert(arg[0] != '\0');
    return strcmp(arg, "cat") == 0 || strcmp(arg, "toggle") == 0
        || strcmp(arg, "show") == 0 || strcmp(arg, "hide") == 0
        || strcmp(arg, "pair") == 0 || strcmp(arg, "sync") == 0
        || strcmp(arg, "status") == 0 || strcmp(arg, "peers") == 0
        || strcmp(arg, "emacs-inject") == 0;
}

static bool cli_normalize_pin6(const char *raw, char out_pin[SCRATCHSYNC_PIN_BUF_LEN]) {
    assert(raw != NULL);
    assert(out_pin != NULL);

    size_t n = 0U;
    for (size_t i = 0U; i < SCRATCH_CLI_PIN_SCAN_MAX && raw[i] != '\0'; ++i) {
        const unsigned char c = (unsigned char)raw[i];
        if (c >= (unsigned char)'0' && c <= (unsigned char)'9') {
            if (n >= SCRATCHSYNC_PIN_LEN) {
                return false;
            }
            out_pin[n++] = (char)c;
        } else if (c != (unsigned char)' ' && c != (unsigned char)'-') {
            return false;
        }
    }
    if (n != SCRATCHSYNC_PIN_LEN) {
        return false;
    }
    out_pin[SCRATCHSYNC_PIN_LEN] = '\0';
    return true;
}

static bool cli_parse_pair_flags(
    int argc,
    char **argv,
    int *idx,
    scratch_cli_opts_t *opts,
    cli_parse_state_t *pstate,
    char *err_buf,
    size_t err_cap,
    bool *out_handled
) {
    assert(argv != NULL && idx != NULL && opts != NULL);
    assert(pstate != NULL && out_handled != NULL);

    const char *arg = argv[*idx];
    *out_handled = true;

    if (strcmp(arg, "--pin") == 0) {
        pstate->saw_pin = true;
        const int next = *idx + 1;
        if (next < argc && argv[next] != NULL && argv[next][0] != '\0'
            && argv[next][0] != '-' && !cli_is_known_subcommand(argv[next])) {
            opts->peer_id = argv[next];
            *idx = next;
        } else {
            opts->peer_id = "";
        }
        return true;
    }
    if (strncmp(arg, "--pin=", 6U) == 0) {
        pstate->saw_pin = true;
        opts->peer_id = arg + 6;
        return true;
    }
    if (strcmp(arg, "--connect") == 0) {
        if (*idx + 1 >= argc || argv[*idx + 1] == NULL || argv[*idx + 1][0] == '\0') {
            cli_set_err(err_buf, err_cap, "missing HOST:PORT argument for --connect");
            return false;
        }
        *idx += 1;
        pstate->saw_connect = true;
        opts->peer_endpoint = argv[*idx];
        return true;
    }
    if (strncmp(arg, "--connect=", 10U) == 0) {
        if (arg[10] == '\0') {
            cli_set_err(err_buf, err_cap, "empty HOST:PORT argument for --connect=");
            return false;
        }
        pstate->saw_connect = true;
        opts->peer_endpoint = arg + 10;
        return true;
    }

    *out_handled = false;
    return true;
}

static bool cli_parse_peer_flags(
    int argc,
    char **argv,
    int *idx,
    scratch_cli_opts_t *opts,
    cli_parse_state_t *pstate,
    char *err_buf,
    size_t err_cap,
    bool *out_handled
) {
    assert(argv != NULL);
    assert(idx != NULL);
    assert(opts != NULL);
    assert(pstate != NULL && out_handled != NULL);

    const char *arg = argv[*idx];
    *out_handled = true;

    if (strcmp(arg, "--remove") == 0) {
        if (*idx + 1 >= argc || argv[*idx + 1] == NULL || argv[*idx + 1][0] == '\0') {
            cli_set_err(err_buf, err_cap, "missing peer ID for --remove");
            return false;
        }
        if (pstate->saw_add_endpoint) {
            cli_set_err(err_buf, err_cap, "--remove cannot be combined with --add-endpoint");
            return false;
        }
        *idx += 1;
        pstate->saw_remove = true;
        opts->peer_remove = true;
        opts->peer_id = argv[*idx];
        return true;
    }
    if (strcmp(arg, "--add-endpoint") == 0) {
        if (*idx + 2 >= argc || argv[*idx + 1] == NULL || argv[*idx + 2] == NULL
            || argv[*idx + 1][0] == '\0' || argv[*idx + 2][0] == '\0') {
            cli_set_err(err_buf, err_cap, "usage: peers --add-endpoint <peer_id> <host:port>");
            return false;
        }
        if (pstate->saw_remove) {
            cli_set_err(err_buf, err_cap, "--add-endpoint cannot be combined with --remove");
            return false;
        }
        pstate->saw_add_endpoint = true;
        opts->peer_id = argv[*idx + 1];
        opts->peer_endpoint = argv[*idx + 2];
        *idx += 2;
        return true;
    }

    *out_handled = false;
    return true;
}

static bool cli_parse_bool_flag(const char *arg, scratch_cli_opts_t *opts) {
    assert(arg != NULL);
    assert(opts != NULL);

    if (strcmp(arg, "-v") == 0 || strcmp(arg, "--verbose") == 0) {
        opts->verbose = true;
        return true;
    }
    if (strcmp(arg, "--force") == 0) {
        opts->force = true;
        return true;
    }
    if (strcmp(arg, "--no-anim") == 0) {
        opts->no_anim = true;
        return true;
    }
    if (strcmp(arg, "--ascii") == 0) {
        opts->ascii_qr = true;
        return true;
    }
    if (strcmp(arg, "--json") == 0) {
        opts->json_output = true;
        return true;
    }
    if (strcmp(arg, "--daily-divider") == 0) {
        opts->daily_divider = true;
        return true;
    }
    return false;
}

static bool cli_parse_simple_flag(
    int argc,
    char **argv,
    int *idx,
    scratch_cli_opts_t *opts,
    char *err_buf,
    size_t err_cap,
    bool *out_handled
) {
    assert(argv != NULL);
    assert(idx != NULL);
    assert(opts != NULL);
    assert(out_handled != NULL);

    const char *arg = argv[*idx];
    *out_handled = true;

    if (cli_parse_bool_flag(arg, opts)) {
        return true;
    }
    if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_HELP, err_buf, err_cap);
    }
    if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_VERSION, err_buf, err_cap);
    }
    if (strcmp(arg, "--init-config") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_INIT_CONFIG, err_buf, err_cap);
    }
    if (strcmp(arg, "--daemon") == 0) {
        opts->daemon = true;
        return cli_set_primary_cmd(opts, SCRATCH_CMD_GUI, err_buf, err_cap);
    }
    if (strcmp(arg, "-p") == 0 || strcmp(arg, "--print") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_PRINT, err_buf, err_cap);
    }
    if (strcmp(arg, "--toggle") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_TOGGLE, err_buf, err_cap);
    }
    if (strcmp(arg, "--show") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_SHOW, err_buf, err_cap);
    }
    if (strcmp(arg, "--hide") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_HIDE, err_buf, err_cap);
    }
    if (strcmp(arg, "--sync-now") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_SYNC, err_buf, err_cap);
    }
    if (strcmp(arg, "-a") == 0 || strcmp(arg, "--append") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_APPEND, err_buf, err_cap)
            && cli_consume_optional_text(argc, argv, idx, &opts->arg_text);
    }
    if (strncmp(arg, "--append=", 9U) == 0) {
        opts->arg_text = arg + 9;
        return cli_set_primary_cmd(opts, SCRATCH_CMD_APPEND, err_buf, err_cap);
    }
    if (strcmp(arg, "--prepend") == 0) {
        return cli_set_primary_cmd(opts, SCRATCH_CMD_PREPEND, err_buf, err_cap)
            && cli_consume_optional_text(argc, argv, idx, &opts->arg_text);
    }
    if (strncmp(arg, "--prepend=", 10U) == 0) {
        opts->arg_text = arg + 10;
        return cli_set_primary_cmd(opts, SCRATCH_CMD_PREPEND, err_buf, err_cap);
    }

    *out_handled = false;
    return true;
}

static bool cli_parse_subcommand(
    const char *arg,
    scratch_cli_opts_t *opts,
    char *err_buf,
    size_t err_cap
) {
    assert(arg != NULL);
    assert(opts != NULL);

    if (opts->cmd == SCRATCH_CMD_PAIR && opts->arg_text == NULL) {
        opts->arg_text = arg;
        return true;
    }

    scratch_cli_cmd_t sub = SCRATCH_CMD_AUTO;
    if (strcmp(arg, "cat") == 0) {
        sub = SCRATCH_CMD_PRINT;
    } else if (strcmp(arg, "toggle") == 0) {
        sub = SCRATCH_CMD_TOGGLE;
    } else if (strcmp(arg, "show") == 0) {
        sub = SCRATCH_CMD_SHOW;
    } else if (strcmp(arg, "hide") == 0) {
        sub = SCRATCH_CMD_HIDE;
    } else if (strcmp(arg, "pair") == 0) {
        sub = SCRATCH_CMD_PAIR;
    } else if (strcmp(arg, "sync") == 0) {
        sub = SCRATCH_CMD_SYNC;
    } else if (strcmp(arg, "status") == 0) {
        sub = SCRATCH_CMD_STATUS;
    } else if (strcmp(arg, "peers") == 0) {
        sub = SCRATCH_CMD_PEERS;
    } else if (strcmp(arg, "emacs-inject") == 0) {
        sub = SCRATCH_CMD_EMACS_INJECT;
    } else {
        cli_set_err_arg(err_buf, err_cap, "unknown subcommand or unexpected argument", arg);
        return false;
    }
    return cli_set_primary_cmd(opts, sub, err_buf, err_cap);
}

static bool cli_validate_parsed_opts(
    const scratch_cli_opts_t *opts,
    const cli_parse_state_t *pstate,
    char *err_buf,
    size_t err_cap
) {
    assert(opts != NULL);
    assert(pstate != NULL);

    const bool is_meta = (opts->cmd == SCRATCH_CMD_HELP || opts->cmd == SCRATCH_CMD_VERSION);
    if ((pstate->saw_remove || pstate->saw_add_endpoint)
        && opts->cmd != SCRATCH_CMD_PEERS && !is_meta) {
        cli_set_err(err_buf, err_cap, "--remove/--add-endpoint require the 'peers' subcommand");
        return false;
    }
    if ((pstate->saw_pin || pstate->saw_connect) && opts->cmd != SCRATCH_CMD_PAIR && !is_meta) {
        cli_set_err(err_buf, err_cap, "--pin/--connect require the 'pair' subcommand");
        return false;
    }
    if (pstate->saw_connect && !pstate->saw_pin) {
        cli_set_err(err_buf, err_cap, "--connect requires --pin <6digits>");
        return false;
    }
    if (pstate->saw_connect && (opts->peer_id == NULL || opts->peer_id[0] == '\0')) {
        cli_set_err(err_buf, err_cap, "--connect requires a 6-digit code with --pin <6digits>");
        return false;
    }
    if (pstate->saw_pin && opts->peer_id != NULL && opts->peer_id[0] != '\0') {
        char norm[SCRATCHSYNC_PIN_BUF_LEN];
        if (!cli_normalize_pin6(opts->peer_id, norm)) {
            cli_set_err(err_buf, err_cap, "--pin code must be exactly 6 digits");
            return false;
        }
        if (!pstate->saw_connect) {
            cli_set_err(err_buf, err_cap, "--pin <6digits> requires --connect <host:port>");
            return false;
        }
    }
    if ((pstate->saw_pin || pstate->saw_connect) && opts->arg_text != NULL) {
        cli_set_err(err_buf, err_cap, "--pin/--connect cannot be combined with a pairing URI");
        return false;
    }
    return true;
}

bool scratch_cli_parse(
    int argc,
    char **argv,
    scratch_cli_opts_t *out_opts,
    char *err_buf,
    size_t err_cap
) {
    if (out_opts == NULL || argc < 0 || argc > SCRATCH_CLI_MAX_ARGS
        || (argc > 0 && argv == NULL)) {
        cli_set_err(err_buf, err_cap, "invalid argument vector");
        return false;
    }
    assert(out_opts != NULL);
    assert(argc <= SCRATCH_CLI_MAX_ARGS);

    memset(out_opts, 0, sizeof(*out_opts));
    cli_parse_state_t pstate;
    memset(&pstate, 0, sizeof(pstate));
    if (err_buf != NULL && err_cap > 0U) {
        err_buf[0] = '\0';
    }

    for (int i = 1; i < argc && i < SCRATCH_CLI_MAX_ARGS; ++i) {
        const char *arg = argv[i];
        if (arg == NULL || arg[0] == '\0') {
            cli_set_err(err_buf, err_cap, "empty argument encountered");
            return false;
        }
        bool handled = false;
        if (!cli_parse_simple_flag(argc, argv, &i, out_opts, err_buf, err_cap, &handled)) {
            return false;
        }
        if (handled) {
            continue;
        }
        if (!cli_parse_flag_with_value(argc, argv, &i, out_opts, err_buf, err_cap, &handled)) {
            return false;
        }
        if (handled) {
            continue;
        }
        if (!cli_parse_peer_flags(argc, argv, &i, out_opts, &pstate, err_buf, err_cap, &handled)) {
            return false;
        }
        if (handled) {
            continue;
        }
        if (!cli_parse_pair_flags(argc, argv, &i, out_opts, &pstate, err_buf, err_cap, &handled)) {
            return false;
        }
        if (handled) {
            continue;
        }
        if (arg[0] == '-') {
            cli_set_err_arg(err_buf, err_cap, "unknown option", arg);
            return false;
        }
        if (!cli_parse_subcommand(arg, out_opts, err_buf, err_cap)) {
            return false;
        }
    }

    return cli_validate_parsed_opts(out_opts, &pstate, err_buf, err_cap);
}

/* ============================== Help & Version ============================== */

static void cli_print_help_header(bool color, bool utf8) {
    assert(stdout != NULL);
    const char *b = color ? ANSI_BOLD : "";
    const char *c = color ? ANSI_CYAN : "";
    const char *d = color ? ANSI_DIM : "";
    const char *r = color ? ANSI_RESET : "";
    assert(b != NULL && r != NULL);

    if (utf8) {
        (void)fprintf(stdout, "%s%s╭─ *scratch* %s%s %s(MITNC-1.0)%s\n",
                      b, c, SCRATCH_CLI_VERSION, r, d, r);
        (void)fprintf(stdout, "%s%s╰─%s Persistent Emacs *scratch* buffer, Unix pipeline & P2P sync\n\n",
                      b, c, r);
    } else {
        (void)fprintf(stdout, "%s*scratch* %s%s (MITNC-1.0)\n", b, SCRATCH_CLI_VERSION, r);
        (void)fputs("Persistent Emacs *scratch* buffer, Unix pipeline & P2P sync\n\n", stdout);
    }
}

static int cli_cmd_help(const scratch_cli_opts_t *opts) {
    assert(opts != NULL);
    assert(stdout != NULL);

    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    const char *b = color ? ANSI_BOLD : "";
    const char *c = color ? ANSI_CYAN : "";
    const char *r = color ? ANSI_RESET : "";

    cli_print_help_header(color, cli_is_utf8_locale());
    (void)fprintf(stdout, "%sUSAGE:%s\n  scratch [OPTIONS] [COMMAND]\n\n", b, r);
    (void)fprintf(stdout, "%sCOMMANDS:%s\n", b, r);
    (void)fprintf(stdout, "  %scat%s                 Write raw UTF-8 scratch buffer to stdout\n", c, r);
    (void)fprintf(stdout, "  %stoggle%s              Toggle window visibility (launches GUI if stopped)\n", c, r);
    (void)fprintf(stdout, "  %sshow%s | %shide%s         Show or hide the running scratch window\n", c, r, c, r);
    (void)fprintf(stdout, "  %spair%s [--pin]        Zero-QR 6-digit PIN pair, QR code, or dial URI/--connect\n", c, r);
    (void)fprintf(stdout, "  %ssync%s                Sync now via daemon or one-shot peer sweep\n", c, r);
    (void)fprintf(stdout, "  %sstatus%s              Show daemon, buffer, and ScratchSync status\n", c, r);
    (void)fprintf(stdout, "  %speers%s [FLAGS]       List, --remove <id>, or --add-endpoint <id> <host:port>\n", c, r);
    (void)fprintf(stdout, "  %semacs-inject%s        Inject current buffer into running Emacs *scratch*\n\n", c, r);
    (void)fprintf(stdout, "%sOPTIONS:%s\n", b, r);
    (void)fputs(
        "  -h, --help                Show this help summary and exit\n"
        "  -V, --version             Show version string and exit\n"
        "  -v, --verbose             Enable verbose diagnostic output on stderr\n"
        "  -c, --config PATH         Load an explicit Strict INI config file\n"
        "  --init-config [--force]   Write default XDG Strict INI config file\n"
        "  -p, --print               Write raw scratch buffer to stdout\n"
        "  -a, --append [TEXT]       Append TEXT or stdin to buffer\n"
        "  --prepend [TEXT]          Prepend TEXT or stdin to buffer\n"
        "  --daily-divider           Insert today's ISO date divider on capture\n"
        "  --daemon                  Launch GUI hidden in the system tray\n"
        "  --math EXPR               Evaluate inline math expression via core engine\n"
        "  --occur PATTERN           Filter buffer lines matching PATTERN\n"
        "  --color=auto|always|never Control ANSI color output (honors NO_COLOR)\n"
        "  --no-anim                 Disable terminal countdown/spinner animation\n"
        "  --pin [CODE]              Pair using 6-digit PIN (omit CODE for host mode)\n"
        "  --connect HOST:PORT       Connect directly to peer host:port with --pin CODE\n"
        "  --ascii                   Render ASCII-only QR code for 'scratch pair'\n"
        "  --json                    Machine-readable JSON for status / peers\n\n",
        stdout
    );
    (void)fprintf(stdout, "%sPIPELINES:%s\n", b, r);
    (void)fputs(
        "  echo \"quick note\" | scratch        Append stdin automatically\n"
        "  scratch | grep TODO                Stream raw buffer automatically\n"
        "  scratch --math \"100 km to mi\"      Evaluate inline math & units\n\n",
        stdout
    );
    (void)fprintf(stdout, "%sEXIT STATUS:%s 0 ok, 1 runtime/I/O error, 2 usage/config error, 3 config exists\n", b, r);
    (void)fflush(stdout);
    return 0;
}

static int cli_cmd_version(void) {
    assert(stdout != NULL);
    const char *ver = SCRATCH_CLI_VERSION;
    assert(ver[0] != '\0');
    (void)fprintf(stdout, "scratch %s (MITNC-1.0)\n", ver);
    (void)fflush(stdout);
    return 0;
}

static int cli_cmd_init_config(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths
) {
    assert(opts != NULL);
    assert(paths != NULL);

    const char *target = (opts->config_path != NULL) ? opts->config_path : paths->config_file;
    const scratch_xdg_status_t st = scratch_xdg_init_config(target, opts->force);
    if (st == SCRATCH_XDG_OK) {
        const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
        (void)fprintf(stdout, "%sInitialized configuration:%s %s\n",
                      color ? ANSI_GREEN : "", color ? ANSI_RESET : "", target);
        (void)fflush(stdout);
        return 0;
    }
    if (st == SCRATCH_XDG_ERR_EXISTS) {
        (void)fprintf(stderr, "scratch: configuration already exists at %s (use --force to overwrite)\n", target);
        return 3;
    }
    (void)fprintf(stderr, "scratch: failed to initialize configuration at %s\n", target);
    return 1;
}

/* ============================== Buffer Commands ============================== */

static int cli_load_effective_buffer(
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    char **out_text,
    size_t *out_len
) {
    assert(paths != NULL);
    assert(cfg != NULL);
    assert(out_text != NULL);
    assert(out_len != NULL);

    *out_text = NULL;
    *out_len = 0U;

    scratch_ipc_response_t resp;
    memset(&resp, 0, sizeof(resp));
    if (scratch_ipc_send(paths->control_sock, IPC_OP_GET_BUFFER, 0U, NULL, 0U, &resp)
        == SCRATCH_IPC_OK) {
        if ((resp.flags & SCRATCH_IPC_FLAG_ERR) == 0U && resp.payload_len <= SCRATCH_MAX_BUFFER_BYTES) {
            char *copy = (char *)malloc(resp.payload_len + 1U);
            if (copy == NULL) {
                scratch_ipc_response_free(&resp);
                return -1;
            }
            if (resp.payload_len > 0U && resp.payload != NULL) {
                memcpy(copy, resp.payload, resp.payload_len);
            }
            copy[resp.payload_len] = '\0';
            *out_text = copy;
            *out_len = resp.payload_len;
            scratch_ipc_response_free(&resp);
            return 0;
        }
        scratch_ipc_response_free(&resp);
    }

    if (scratch_storage_load_buffer(paths, cfg->editor_format_mode, out_text, out_len)
        != SCRATCH_STORAGE_OK) {
        return -1;
    }
    return 0;
}

static int cli_cmd_print(
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(paths != NULL);
    assert(cfg != NULL);

    char *text = NULL;
    size_t len = 0U;
    if (cli_load_effective_buffer(paths, cfg, &text, &len) != 0) {
        (void)fputs("scratch: failed to read scratch buffer\n", stderr);
        return 1;
    }
    int rc = 0;
    if (len > 0U && text != NULL) {
        if (fwrite(text, 1U, len, stdout) != len) {
            rc = 1;
        }
    }
    if (fflush(stdout) != 0) {
        rc = 1;
    }
    free(text);
    return rc;
}

static int cli_read_stdin_bounded(char **out_buf, size_t *out_len) {
    assert(out_buf != NULL);
    assert(out_len != NULL);

    *out_buf = NULL;
    *out_len = 0U;

    size_t cap = SCRATCH_CLI_STDIN_CHUNK;
    char *buf = (char *)malloc(cap + 1U);
    if (buf == NULL) {
        return -1;
    }

    size_t total = 0U;
    for (size_t iter = 0U; iter < SCRATCH_CLI_MAX_STDIN_LOOPS; ++iter) {
        const size_t avail = cap - total;
        const size_t to_read = (avail > SCRATCH_CLI_STDIN_CHUNK) ? SCRATCH_CLI_STDIN_CHUNK : avail;
        const ssize_t n = read(STDIN_FILENO, buf + total, to_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            return -1;
        }
        if (n == 0) {
            buf[total] = '\0';
            *out_buf = buf;
            *out_len = total;
            return 0;
        }
        total += (size_t)n;
        if (total > SCRATCH_MAX_BUFFER_BYTES) {
            free(buf);
            return -2;
        }
        if (total == cap) {
            const size_t limit = SCRATCH_MAX_BUFFER_BYTES + 1U;
            const size_t next_cap = (cap <= limit / 2U) ? (cap * 2U) : limit;
            if (next_cap <= cap) {
                free(buf);
                return -2;
            }
            char *grown = (char *)realloc(buf, next_cap + 1U);
            if (grown == NULL) {
                free(buf);
                return -1;
            }
            buf = grown;
            cap = next_cap;
        }
    }

    free(buf);
    return -2;
}

static int cli_resolve_capture_input(
    const scratch_cli_opts_t *opts,
    const char **out_data,
    size_t *out_len,
    char **out_owned
) {
    assert(opts != NULL);
    assert(out_data != NULL && out_len != NULL && out_owned != NULL);

    *out_data = NULL;
    *out_len = 0U;
    *out_owned = NULL;

    if (opts->arg_text != NULL) {
        const size_t len = strnlen(opts->arg_text, SCRATCH_MAX_BUFFER_BYTES + 1U);
        if (len > SCRATCH_MAX_BUFFER_BYTES) {
            (void)fputs("scratch: capture text exceeds 1 MiB limit\n", stderr);
            return 1;
        }
        *out_data = opts->arg_text;
        *out_len = len;
        return 0;
    }

    const int r = cli_read_stdin_bounded(out_owned, out_len);
    if (r == -2) {
        (void)fputs("scratch: stdin input exceeds 1 MiB buffer limit\n", stderr);
        return 1;
    }
    if (r != 0 || *out_owned == NULL) {
        (void)fputs("scratch: failed to read stdin\n", stderr);
        return 1;
    }
    *out_data = *out_owned;
    return 0;
}

static int cli_cmd_capture(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    bool force_prepend
) {
    assert(opts != NULL);
    assert(paths != NULL);
    assert(cfg != NULL);

    const char *data = NULL;
    size_t data_len = 0U;
    char *stdin_buf = NULL;
    if (cli_resolve_capture_input(opts, &data, &data_len, &stdin_buf) != 0) {
        return 1;
    }

    const bool prepend = force_prepend || cfg->editor_prepend_captures;
    const bool daily = opts->daily_divider || cfg->editor_daily_date_divider;
    const scratch_ipc_op_t op = prepend ? IPC_OP_PREPEND : IPC_OP_APPEND;
    const uint8_t flags = daily ? (uint8_t)SCRATCH_IPC_FLAG_DAILY_DIVIDER : 0U;

    scratch_ipc_response_t resp;
    memset(&resp, 0, sizeof(resp));
    const scratch_ipc_status_t ipc_rc = scratch_ipc_send(
        paths->control_sock, op, flags, (const uint8_t *)data, data_len, &resp
    );
    if (ipc_rc == SCRATCH_IPC_OK) {
        const bool ok = (resp.flags & SCRATCH_IPC_FLAG_ERR) == 0U;
        scratch_ipc_response_free(&resp);
        free(stdin_buf);
        if (!ok) {
            (void)fputs("scratch: daemon rejected capture update\n", stderr);
            return 1;
        }
        return 0;
    }

    const scratch_storage_status_t st = scratch_storage_append_buffer(
        paths, cfg->editor_format_mode, data, data_len, prepend, daily, NULL
    );
    free(stdin_buf);
    if (st != SCRATCH_STORAGE_OK) {
        (void)fputs("scratch: failed to persist capture to scratch buffer\n", stderr);
        return 1;
    }
    if (cfg->emacs_inject_scratch) {
        char buf_path[SCRATCH_PATH_MAX];
        const char *ext = scratch_format_mode_extension(cfg->editor_format_mode);
        if (scratch_xdg_buffer_path(paths, ext, buf_path, sizeof(buf_path)) == SCRATCH_XDG_OK) {
            (void)scratch_emacs_inject_sync(buf_path, cfg->emacs_socket_name, SCRATCH_EMACS_DEFAULT_TIMEOUT_MS);
        }
    }
    return 0;
}

static int cli_cmd_window_ipc(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    scratch_ipc_op_t op,
    bool launch_if_stopped
) {
    assert(opts != NULL);
    assert(paths != NULL);

    scratch_ipc_response_t resp;
    memset(&resp, 0, sizeof(resp));
    const scratch_ipc_status_t rc = scratch_ipc_send(
        paths->control_sock, op, 0U, NULL, 0U, &resp
    );
    if (rc == SCRATCH_IPC_OK) {
        const bool ok = (resp.flags & SCRATCH_IPC_FLAG_ERR) == 0U;
        scratch_ipc_response_free(&resp);
        return ok ? 0 : 1;
    }
    if (launch_if_stopped) {
        return SCRATCH_CLI_RC_LAUNCH_GUI;
    }
    if (opts->verbose) {
        (void)fputs("scratch: daemon is not running\n", stderr);
    }
    return 0;
}

/* ============================== Math & Occur ============================== */

static int cli_cmd_math(const scratch_cli_opts_t *opts) {
    assert(opts != NULL);
    assert(opts->arg_text != NULL);

    char result[256];
    bool is_approx = false;
    const scratch_core_status_t st = scratch_core_eval_math_line(
        opts->arg_text, result, sizeof(result), &is_approx
    );
    if (st != SCRATCH_CORE_OK) {
        (void)fprintf(stderr, "scratch: could not evaluate expression '%s'\n", opts->arg_text);
        return 1;
    }
    (void)is_approx;
    (void)fprintf(stdout, "%s\n", result);
    (void)fflush(stdout);
    return 0;
}

static int cli_cmd_occur(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(opts != NULL);
    assert(opts->arg_text != NULL);
    assert(paths != NULL);
    assert(cfg != NULL);

    char *text = NULL;
    size_t len = 0U;
    if (cli_load_effective_buffer(paths, cfg, &text, &len) != 0) {
        (void)fputs("scratch: failed to load buffer for --occur\n", stderr);
        return 1;
    }

    scratch_occur_match_t *matches = (scratch_occur_match_t *)calloc(
        SCRATCH_CLI_MAX_OCCUR_MATCHES, sizeof(*matches)
    );
    if (matches == NULL) {
        free(text);
        (void)fputs("scratch: out of memory\n", stderr);
        return 1;
    }

    size_t count = 0U;
    const scratch_core_status_t st = scratch_core_occur_filter(
        (text != NULL) ? text : "", len, opts->arg_text,
        matches, SCRATCH_CLI_MAX_OCCUR_MATCHES, &count
    );
    if (st != SCRATCH_CORE_OK) {
        free(matches);
        free(text);
        (void)fputs("scratch: occur filter failed\n", stderr);
        return 1;
    }

    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    const size_t limit = (count <= SCRATCH_CLI_MAX_OCCUR_MATCHES)
        ? count : SCRATCH_CLI_MAX_OCCUR_MATCHES;
    for (size_t i = 0U; i < limit; ++i) {
        if (color) {
            (void)fprintf(stdout, "%s%u%s: %s\n",
                          ANSI_CYAN, matches[i].line_number, ANSI_RESET, matches[i].preview);
        } else {
            (void)fprintf(stdout, "%u: %s\n", matches[i].line_number, matches[i].preview);
        }
    }
    (void)fflush(stdout);
    free(matches);
    free(text);
    return 0;
}

/* ============================== Pairing Helpers ============================== */

static bool cli_sas_confirm_prompt(
    const char *sas_words,
    const char *remote_name,
    const char *remote_peer_id,
    void *user_data
) {
    assert(sas_words != NULL);
    assert(remote_peer_id != NULL);

    const cli_sas_ctx_t *ctx = (const cli_sas_ctx_t *)user_data;
    const bool color = (ctx != NULL) && ctx->use_color;
    const char *name = (remote_name != NULL && remote_name[0] != '\0')
        ? remote_name : "Unknown device";

    (void)fprintf(stdout, "\n%sRemote device:%s %s (%s)\n",
                  color ? ANSI_BOLD : "", color ? ANSI_RESET : "", name, remote_peer_id);
    (void)fprintf(stdout, "%s6-Word Security Code (SAS):%s %s%s%s\n",
                  color ? ANSI_BOLD : "", color ? ANSI_RESET : "",
                  color ? ANSI_YELLOW : "", sas_words, color ? ANSI_RESET : "");
    (void)fputs("Do these 6 words match on the other device? [y/N]: ", stdout);
    (void)fflush(stdout);

    char line[64];
    if (fgets(line, (int)sizeof(line), stdin) == NULL) {
        return false;
    }

    size_t pos = 0U;
    for (; pos < sizeof(line) && line[pos] != '\0'; ++pos) {
        if (line[pos] != ' ' && line[pos] != '\t') {
            break;
        }
    }
    char c0 = '\0';
    if (pos < sizeof(line)) {
        c0 = line[pos];
    }
    if (c0 != 'y' && c0 != 'Y') {
        return false;
    }
    char next = '\0';
    if (pos + 1U < sizeof(line)) {
        next = line[pos + 1U];
    }
    if (next == '\0' || next == '\n' || next == '\r' || next == ' ' || next == '\t') {
        return true;
    }
    if (pos + 3U < sizeof(line)
        && (line[pos + 1U] == 'e' || line[pos + 1U] == 'E')
        && (line[pos + 2U] == 's' || line[pos + 2U] == 'S')) {
        const char tail = line[pos + 3U];
        return (tail == '\0' || tail == '\n' || tail == '\r' || tail == ' ' || tail == '\t');
    }
    return false;
}

static void cli_set_socket_timeouts(int fd, int secs) {
    assert(fd >= 0);
    assert(secs > 0);
    struct timeval tv;
    tv.tv_sec = secs;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv));
}

static int cli_try_bind_listener(uint16_t bind_port, uint16_t *out_port) {
    assert(out_port != NULL);
    *out_port = 0U;

    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd >= 0) {
        int reuse = 1;
        int v6only = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, (socklen_t)sizeof(reuse));
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, (socklen_t)sizeof(v6only));

        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_addr = in6addr_any;
        addr6.sin6_port = htons(bind_port);

        if (bind(fd, (const struct sockaddr *)&addr6, (socklen_t)sizeof(addr6)) == 0
            && listen(fd, 4) == 0) {
            socklen_t alen = (socklen_t)sizeof(addr6);
            if (getsockname(fd, (struct sockaddr *)&addr6, &alen) == 0) {
                *out_port = ntohs(addr6.sin6_port);
                assert(*out_port != 0U);
                return fd;
            }
        }
        (void)close(fd);
    }

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int reuse4 = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse4, (socklen_t)sizeof(reuse4));

    struct sockaddr_in addr4;
    memset(&addr4, 0, sizeof(addr4));
    addr4.sin_family = AF_INET;
    addr4.sin_addr.s_addr = htonl(INADDR_ANY);
    addr4.sin_port = htons(bind_port);
    if (bind(fd, (const struct sockaddr *)&addr4, (socklen_t)sizeof(addr4)) != 0
        || listen(fd, 4) != 0) {
        (void)close(fd);
        return -1;
    }
    socklen_t alen4 = (socklen_t)sizeof(addr4);
    if (getsockname(fd, (struct sockaddr *)&addr4, &alen4) != 0) {
        (void)close(fd);
        return -1;
    }
    *out_port = ntohs(addr4.sin_port);
    assert(*out_port != 0U);
    return fd;
}

static int cli_open_pair_listener(uint16_t preferred_port, uint16_t *out_port) {
    assert(out_port != NULL);
    *out_port = 0U;

    if (preferred_port > 0U) {
        const int fd = cli_try_bind_listener(preferred_port, out_port);
        if (fd >= 0) {
            assert(*out_port != 0U);
            return fd;
        }
    }
    const int ephem_fd = cli_try_bind_listener(0U, out_port);
    assert(ephem_fd < 0 || *out_port != 0U);
    return ephem_fd;
}

static bool cli_split_endpoint(
    const char *ep,
    char *host_out,
    size_t host_cap,
    char *port_out,
    size_t port_cap
) {
    assert(ep != NULL);
    assert(host_out != NULL && host_cap > 1U);
    assert(port_out != NULL && port_cap > 1U);

    const char *host_start = ep;
    const char *host_end = NULL;
    const char *port_start = NULL;

    if (ep[0] == '[') {
        const char *rb = strchr(ep + 1, ']');
        if (rb == NULL || rb[1] != ':') {
            return false;
        }
        host_start = ep + 1;
        host_end = rb;
        port_start = rb + 2;
    } else {
        const char *colon = strrchr(ep, ':');
        if (colon == NULL || colon == ep) {
            return false;
        }
        host_end = colon;
        port_start = colon + 1;
    }

    const size_t hlen = (size_t)(host_end - host_start);
    const size_t plen = strnlen(port_start, 8U);
    if (hlen == 0U || hlen >= host_cap || plen == 0U || plen > 5U || plen >= port_cap) {
        return false;
    }

    unsigned int pval = 0U;
    for (size_t i = 0U; i < plen; ++i) {
        if (!isdigit((unsigned char)port_start[i])) {
            return false;
        }
        pval = (pval * 10U) + (unsigned int)(port_start[i] - '0');
    }
    if (pval == 0U || pval > 65535U) {
        return false;
    }

    memcpy(host_out, host_start, hlen);
    host_out[hlen] = '\0';
    memcpy(port_out, port_start, plen);
    port_out[plen] = '\0';
    return true;
}

static size_t cli_extract_json_endpoints(
    const char *json,
    size_t json_len,
    char endpoints[][SCRATCH_PEER_ENDPOINT_MAX],
    size_t max_eps
) {
    assert(json != NULL);
    assert(max_eps <= SCRATCH_CLI_MAX_URI_ENDPOINTS);

    const size_t scan_len = (json_len < SCRATCH_CLI_MAX_JSON_SCAN)
        ? json_len : SCRATCH_CLI_MAX_JSON_SCAN;
    const char *key = "\"endpoints\"";
    size_t pos = scan_len;

    for (size_t i = 0U; i + 11U <= scan_len; ++i) {
        if (memcmp(json + i, key, 11U) == 0) {
            pos = i + 11U;
            break;
        }
    }
    for (; pos < scan_len && json[pos] != '['; ++pos) {
        /* advance to opening bracket */
    }
    if (pos >= scan_len) {
        return 0U;
    }
    pos++;

    size_t count = 0U;
    for (; pos < scan_len && count < max_eps; ++pos) {
        if (json[pos] == ']') {
            break;
        }
        if (json[pos] != '"') {
            continue;
        }
        pos++;
        size_t w = 0U;
        for (; pos < scan_len; ++pos) {
            char ch = json[pos];
            if (ch == '\\' && pos + 1U < scan_len) {
                pos++;
                ch = json[pos];
            } else if (ch == '"') {
                break;
            }
            if (w + 1U < SCRATCH_PEER_ENDPOINT_MAX) {
                endpoints[count][w] = ch;
                w++;
            }
        }
        endpoints[count][w] = '\0';
        if (w > 0U) {
            count++;
        }
    }
    return count;
}

static int cli_dial_endpoint(const char *endpoint) {
    assert(endpoint != NULL);

    char host[SCRATCH_PEER_ENDPOINT_MAX];
    char port[8];
    if (!cli_split_endpoint(endpoint, host, sizeof(host), port, sizeof(port))) {
        return -1;
    }
    assert(host[0] != '\0' && port[0] != '\0');

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0 || res == NULL) {
        return -1;
    }

    int connected = -1;
    size_t step = 0U;
    for (struct addrinfo *rp = res;
         rp != NULL && step < SCRATCH_CLI_MAX_ADDRINFO_STEPS;
         rp = rp->ai_next, ++step) {
        const int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            continue;
        }
        cli_set_socket_timeouts(fd, SCRATCH_CLI_NET_TIMEOUT_SECS);
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) {
            connected = fd;
            break;
        }
        (void)close(fd);
    }

    freeaddrinfo(res);
    return connected;
}

static int cli_dial_any_endpoint(
    char endpoints[][SCRATCH_PEER_ENDPOINT_MAX],
    size_t ep_count,
    const char **out_used_ep
) {
    assert(out_used_ep != NULL);
    assert(ep_count <= SCRATCH_CLI_MAX_URI_ENDPOINTS);
    *out_used_ep = NULL;

    for (size_t i = 0U; i < ep_count && i < SCRATCH_CLI_MAX_URI_ENDPOINTS; ++i) {
        const int fd = cli_dial_endpoint(endpoints[i]);
        if (fd >= 0) {
            *out_used_ep = endpoints[i];
            return fd;
        }
    }
    return -1;
}

static int cli_wait_for_pair_accept(
    int listen_fd,
    const scratch_cli_opts_t *opts,
    uint64_t expires_unix
) {
    assert(listen_fd >= 0);
    assert(opts != NULL);

    const bool interactive_err = !opts->no_anim && isatty(STDERR_FILENO) == 1;
    const bool color = scratch_cli_use_color(opts->color_mode, STDERR_FILENO);
    uint64_t last_shown = SCRATCH_CLI_PAIR_TTL_SECS + 1U;

    for (size_t tick = 0U; tick < SCRATCH_CLI_PAIR_POLL_TICKS; ++tick) {
        const uint64_t now = (uint64_t)time(NULL);
        if (now >= expires_unix) {
            break;
        }
        const uint64_t rem = expires_unix - now;
        if (interactive_err && rem != last_shown) {
            last_shown = rem;
            (void)fprintf(stderr, "\r%sWaiting for peer connection (%llu s remaining)...%s  ",
                          color ? ANSI_DIM : "", (unsigned long long)rem,
                          color ? ANSI_RESET : "");
            (void)fflush(stderr);
        }

        struct pollfd pfd;
        pfd.fd = listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        const int prc = poll(&pfd, 1U, 100);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc > 0 && (((unsigned int)pfd.revents & (unsigned int)POLLIN) != 0U)) {
            const int conn_fd = accept(listen_fd, NULL, NULL);
            if (interactive_err) {
                (void)fputs("\r                                                    \r", stderr);
                (void)fflush(stderr);
            }
            return conn_fd;
        }
    }

    if (interactive_err) {
        (void)fputs("\r                                                    \r", stderr);
        (void)fflush(stderr);
    }
    return -1;
}

static void cli_format_peer_ip(int fd, uint16_t default_port, char *out, size_t out_cap) {
    assert(fd >= 0);
    assert(out != NULL && out_cap > 0U);
    out[0] = '\0';

    if (default_port == 0U) {
        return;
    }
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &slen) != 0) {
        return;
    }

    char ip[INET6_ADDRSTRLEN];
    memset(ip, 0, sizeof(ip));
    if (ss.ss_family == AF_INET) {
        const struct sockaddr_in *in4 = (const struct sockaddr_in *)&ss;
        if (inet_ntop(AF_INET, &in4->sin_addr, ip, (socklen_t)sizeof(ip)) != NULL) {
            (void)snprintf(out, out_cap, "%s:%u", ip, (unsigned int)default_port);
        }
    } else if (ss.ss_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)&ss;
        if (inet_ntop(AF_INET6, &in6->sin6_addr, ip, (socklen_t)sizeof(ip)) != NULL) {
            if (strncmp(ip, "::ffff:", 7U) == 0) {
                (void)snprintf(out, out_cap, "%s:%u", ip + 7, (unsigned int)default_port);
            } else {
                (void)snprintf(out, out_cap, "[%s]:%u", ip, (unsigned int)default_port);
            }
        }
    }
}

static void cli_print_pairing_qr(
    const scratch_cli_opts_t *opts,
    const uint8_t *uri,
    size_t uri_len,
    bool color,
    bool utf8
) {
    assert(opts != NULL);
    assert(uri != NULL && uri_len > 0U);

    size_t qr_len = 0U;
    uint8_t *qr = (opts->ascii_qr || !utf8)
        ? scratchsync_render_qr_ascii(uri, uri_len, &qr_len)
        : scratchsync_render_qr_utf8(uri, uri_len, color ? 1U : 0U, &qr_len);

    (void)fprintf(stdout, "%sScan this QR code in Scratchbuf (valid %u s):%s\n\n",
                  color ? ANSI_BOLD : "", SCRATCH_CLI_PAIR_TTL_SECS, color ? ANSI_RESET : "");
    if (qr != NULL && qr_len > 0U) {
        (void)fwrite(qr, 1U, qr_len, stdout);
        (void)fputc('\n', stdout);
        scratchsync_free_bytes(qr, qr_len);
    }
    (void)fprintf(stdout, "%sURI:%s ", color ? ANSI_CYAN : "", color ? ANSI_RESET : "");
    (void)fwrite(uri, 1U, uri_len, stdout);
    (void)fputc('\n', stdout);
    (void)fflush(stdout);
}

static bool cli_sock_write_all(int fd, const uint8_t *buf, size_t len) {
    assert(fd >= 0);
    assert(buf != NULL || len == 0U);

    size_t off = 0U;
    for (size_t i = 0U; i < SCRATCH_CLI_MAX_IO_LOOPS && off < len; ++i) {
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

static bool cli_sock_read_exact(int fd, uint8_t *buf, size_t len) {
    assert(fd >= 0);
    assert(buf != NULL || len == 0U);

    size_t off = 0U;
    for (size_t i = 0U; i < SCRATCH_CLI_MAX_IO_LOOPS && off < len; ++i) {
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

static bool cli_write_outer_frame(int fd, const uint8_t *data, size_t len, bool is_hs) {
    assert(fd >= 0);
    assert(data != NULL);

    const size_t min_len = is_hs ? 1U : SCRATCHSYNC_MIN_TRANSPORT_BYTES;
    const size_t max_len = is_hs ? SCRATCHSYNC_MAX_HANDSHAKE_BYTES : SCRATCHSYNC_MAX_TRANSPORT_BYTES;
    if (len < min_len || len > max_len) {
        return false;
    }
    uint8_t hdr[2];
    hdr[0] = (uint8_t)((len >> 8U) & 0xFFU);
    hdr[1] = (uint8_t)(len & 0xFFU);
    return cli_sock_write_all(fd, hdr, 2U) && cli_sock_write_all(fd, data, len);
}

static bool cli_read_outer_frame(
    int fd,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len,
    bool is_hs
) {
    assert(fd >= 0);
    assert(out != NULL && out_len != NULL);

    *out_len = 0U;
    uint8_t hdr[2];
    if (!cli_sock_read_exact(fd, hdr, 2U)) {
        return false;
    }
    const size_t len = ((size_t)hdr[0] << 8U) | (size_t)hdr[1];
    const size_t min_len = is_hs ? 1U : SCRATCHSYNC_MIN_TRANSPORT_BYTES;
    const size_t max_len = is_hs ? SCRATCHSYNC_MAX_HANDSHAKE_BYTES : SCRATCHSYNC_MAX_TRANSPORT_BYTES;
    if (len < min_len || len > max_len || len > out_cap) {
        return false;
    }
    if (!cli_sock_read_exact(fd, out, len)) {
        return false;
    }
    *out_len = len;
    return true;
}

static bool cli_pair_exchange_nonces(ScratchPairHandle *h, int fd, bool is_initiator) {
    assert(h != NULL);
    assert(fd >= 0);

    uint8_t buf[512];
    uint8_t pbuf[256];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    size_t plen = 0U;

    if (is_initiator) {
        return scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_NONCE, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK
            && cli_write_outer_frame(fd, buf, len, false)
            && cli_read_outer_frame(fd, buf, sizeof(buf), &len, false)
            && scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK
            && mtype == SCRATCHSYNC_MSG_PAIR_NONCE;
    }
    return cli_read_outer_frame(fd, buf, sizeof(buf), &len, false)
        && scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK
        && mtype == SCRATCHSYNC_MSG_PAIR_NONCE
        && scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_NONCE, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK
        && cli_write_outer_frame(fd, buf, len, false);
}

static bool cli_pair_exchange_pq_kem(ScratchPairHandle *h, int fd, bool is_initiator) {
    assert(h != NULL);
    assert(fd >= 0);

    uint8_t buf[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    uint8_t out_buf[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t len = 0U;
    size_t out_len = 0U;

    if (is_initiator) {
        return scratchpair_build_pq_ek(h, buf, sizeof(buf), &len) == SCRATCHSYNC_OK
            && cli_write_outer_frame(fd, buf, len, false)
            && cli_read_outer_frame(fd, buf, sizeof(buf), &len, false)
            && scratchpair_process_pq_ct(h, buf, len) == SCRATCHSYNC_OK;
    }
    return cli_read_outer_frame(fd, buf, sizeof(buf), &len, false)
        && scratchpair_process_pq_ek_build_ct(h, buf, len, out_buf, sizeof(out_buf), &out_len) == SCRATCHSYNC_OK
        && cli_write_outer_frame(fd, out_buf, out_len, false);
}

static bool cli_pair_run_v2_handshake(ScratchPairHandle *h, int fd, bool is_initiator) {
    assert(h != NULL);
    assert(fd >= 0);

    uint8_t buf[SCRATCHSYNC_MAX_HANDSHAKE_BYTES];
    size_t len = 0U;
    bool ok = false;
    if (is_initiator) {
        ok = scratchpair_write_handshake(h, buf, sizeof(buf), &len) == SCRATCHSYNC_OK
            && cli_write_outer_frame(fd, buf, len, true)
            && cli_read_outer_frame(fd, buf, sizeof(buf), &len, true)
            && scratchpair_read_handshake(h, buf, len) == SCRATCHSYNC_OK
            && scratchpair_write_handshake(h, buf, sizeof(buf), &len) == SCRATCHSYNC_OK
            && cli_write_outer_frame(fd, buf, len, true);
    } else {
        ok = cli_read_outer_frame(fd, buf, sizeof(buf), &len, true)
            && scratchpair_read_handshake(h, buf, len) == SCRATCHSYNC_OK
            && scratchpair_write_handshake(h, buf, sizeof(buf), &len) == SCRATCHSYNC_OK
            && cli_write_outer_frame(fd, buf, len, true)
            && cli_read_outer_frame(fd, buf, sizeof(buf), &len, true)
            && scratchpair_read_handshake(h, buf, len) == SCRATCHSYNC_OK;
    }
    return ok && scratchpair_is_handshake_done(h) == 1
        && cli_pair_exchange_nonces(h, fd, is_initiator)
        && cli_pair_exchange_pq_kem(h, fd, is_initiator);
}

static bool cli_pair_confirm_and_save(
    ScratchPairHandle *h,
    int fd,
    bool is_initiator,
    scratch_peer_store_t *store,
    const char *rname,
    const char *initial_ep,
    scratch_peer_record_t *out_peer
) {
    assert(h != NULL && store != NULL);
    assert(fd >= 0 && rname != NULL);

    uint8_t buf[512];
    uint8_t pbuf[256];
    uint8_t mtype = 0U;
    uint16_t flags = 0U;
    size_t len = 0U;
    size_t plen = 0U;

    bool ok = false;
    if (is_initiator) {
        ok = scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_CONFIRM, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK
            && cli_write_outer_frame(fd, buf, len, false)
            && cli_read_outer_frame(fd, buf, sizeof(buf), &len, false)
            && scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK
            && mtype == SCRATCHSYNC_MSG_PAIR_CONFIRM;
    } else {
        ok = cli_read_outer_frame(fd, buf, sizeof(buf), &len, false)
            && scratchpair_decrypt_frame(h, buf, len, &mtype, &flags, pbuf, sizeof(pbuf), &plen) == SCRATCHSYNC_OK
            && mtype == SCRATCHSYNC_MSG_PAIR_CONFIRM
            && scratchpair_encrypt_frame(h, SCRATCHSYNC_MSG_PAIR_CONFIRM, 0U, NULL, 0U, buf, sizeof(buf), &len) == SCRATCHSYNC_OK
            && cli_write_outer_frame(fd, buf, len, false);
    }
    if (!ok) {
        return false;
    }

    scratch_peer_record_t rec;
    memset(&rec, 0, sizeof(rec));
    uint8_t *fin_sas = NULL;
    size_t fin_sas_len = 0U;
    const int32_t frc = scratchpair_finalize_credentials(
        h, rec.peer_id, rec.pub_key, rec.session_psk, &fin_sas, &fin_sas_len
    );
    scratchsync_free_bytes(fin_sas, fin_sas_len);
    if (frc != SCRATCHSYNC_OK) {
        cli_scrub_bytes(&rec, sizeof(rec));
        return false;
    }
    (void)snprintf(rec.name, sizeof(rec.name), "%s", rname);
    if (initial_ep != NULL && initial_ep[0] != '\0') {
        (void)snprintf(rec.endpoints[0], SCRATCH_PEER_ENDPOINT_MAX, "%s", initial_ep);
        rec.endpoint_count = 1U;
    }
    const time_t now_raw = time(NULL);
    const uint64_t ts = (now_raw > 0) ? (uint64_t)now_raw : 1U;
    rec.created_unix = ts;
    rec.last_seen_unix = ts;

    const bool saved = (scratch_peer_store_upsert_peer(store, &rec) == SCRATCH_PEER_OK);
    if (saved && out_peer != NULL) {
        *out_peer = rec;
    }
    cli_scrub_bytes(&rec, sizeof(rec));
    return saved;
}

static void cli_notify_daemon_reload_disk(const scratch_xdg_paths_t *paths) {
    assert(paths != NULL);
    assert(paths->control_sock[0] != '\0');

    scratch_ipc_response_t resp;
    memset(&resp, 0, sizeof(resp));
    if (scratch_ipc_send(paths->control_sock, IPC_OP_RELOAD_DISK, 0U, NULL, 0U, &resp)
        == SCRATCH_IPC_OK) {
        scratch_ipc_response_free(&resp);
    }
}

static int cli_finish_pair_handshake(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    scratch_peer_store_t *store,
    int conn_fd,
    bool is_initiator,
    const uint8_t expected_pub[SCRATCHSYNC_KEY_LEN],
    const uint8_t qr_psk[SCRATCHSYNC_KEY_LEN],
    const char *initial_ep
) {
    assert(opts != NULL && paths != NULL && cfg != NULL && store != NULL);
    assert(conn_fd >= 0 && qr_psk != NULL);
    (void)cfg;

    ScratchPairHandle *h = is_initiator
        ? scratchpair_new_initiator(store->identity.priv_key, store->identity.pub_key, expected_pub, qr_psk)
        : scratchpair_new_responder(store->identity.priv_key, store->identity.pub_key, qr_psk);
    if (h == NULL) {
        (void)fputs("scratch: failed to initialize QR pairing session\n", stderr);
        return 1;
    }

    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    cli_sas_ctx_t sas_ctx = { .use_color = color, .use_utf8 = cli_is_utf8_locale() };
    scratch_peer_record_t paired;
    memset(&paired, 0, sizeof(paired));

    bool ok = cli_pair_run_v2_handshake(h, conn_fd, is_initiator);
    if (ok) {
        uint8_t *sas_raw = NULL;
        size_t sas_len = 0U;
        if (scratchpair_sas_words(h, &sas_raw, &sas_len) == SCRATCHSYNC_OK
            && sas_raw != NULL && sas_len < 128U) {
            char sas_str[128];
            memcpy(sas_str, sas_raw, sas_len);
            sas_str[sas_len] = '\0';
            scratchsync_free_bytes(sas_raw, sas_len);
            char rid[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN] = "pending";
            if (is_initiator && expected_pub != NULL) {
                (void)scratchsync_peer_id(expected_pub, rid);
            }
            ok = cli_sas_confirm_prompt(sas_str, "New Paired Device", rid, &sas_ctx)
                && cli_pair_confirm_and_save(
                    h, conn_fd, is_initiator, store, "New Paired Device", initial_ep, &paired
                );
        } else {
            scratchsync_free_bytes(sas_raw, sas_len);
            ok = false;
        }
    }
    scratchpair_free(h);
    cli_scrub_bytes(paired.session_psk, sizeof(paired.session_psk));

    if (!ok) {
        (void)fputs("scratch: pairing handshake failed or was rejected\n", stderr);
        return 1;
    }
    cli_notify_daemon_reload_peers(paths);
    (void)fprintf(stdout, "%sPaired with:%s %s (%s)\n",
                  color ? ANSI_GREEN : "", color ? ANSI_RESET : "",
                  paired.name, paired.peer_id);
    (void)fflush(stdout);
    return 0;
}

static ScratchPairHandle *cli_run_pake_exchange(
    const scratch_peer_store_t *store,
    int fd,
    bool is_initiator,
    const char *pin6
) {
    assert(store != NULL && pin6 != NULL);
    assert(fd >= 0);

    uint8_t local_msg[SCRATCHSYNC_PAKE_MSG_LEN];
    uint8_t peer_msg[SCRATCHSYNC_PAKE_MSG_LEN];
    uint8_t pake_psk[SCRATCHSYNC_KEY_LEN];
    uint8_t prologue[SCRATCHSYNC_PAKE_PROLOGUE_LEN];
    size_t got_len = 0U;
    ScratchPakeHandle *pake = NULL;
    bool ok = false;

    if (is_initiator) {
        pake = scratchpake_new_initiator(pin6, local_msg, sizeof(local_msg));
        ok = (pake != NULL)
            && cli_write_outer_frame(fd, local_msg, sizeof(local_msg), true)
            && cli_read_outer_frame(fd, peer_msg, sizeof(peer_msg), &got_len, true)
            && got_len == SCRATCHSYNC_PAKE_MSG_LEN
            && peer_msg[0] == SCRATCHSYNC_PAKE_FRAME_TAG
            && scratchpake_finish_initiator(
                pake, peer_msg, got_len, pake_psk, prologue, sizeof(prologue)
            ) == SCRATCHSYNC_OK;
    } else {
        ok = cli_read_outer_frame(fd, peer_msg, sizeof(peer_msg), &got_len, true)
            && got_len == SCRATCHSYNC_PAKE_MSG_LEN
            && peer_msg[0] == SCRATCHSYNC_PAKE_FRAME_TAG;
        if (ok) {
            pake = scratchpake_new_responder(pin6, peer_msg, got_len, local_msg, sizeof(local_msg));
            ok = (pake != NULL)
                && cli_write_outer_frame(fd, local_msg, sizeof(local_msg), true)
                && scratchpake_finish_responder(
                    pake, pake_psk, prologue, sizeof(prologue)
                ) == SCRATCHSYNC_OK;
        }
    }
    scratchpake_free(pake);

    ScratchPairHandle *h = NULL;
    if (ok) {
        h = is_initiator
            ? scratchpair_new_pake_initiator(store->identity.priv_key, pake_psk, prologue, sizeof(prologue))
            : scratchpair_new_pake_responder(store->identity.priv_key, pake_psk, prologue, sizeof(prologue));
    }
    cli_scrub_bytes(pake_psk, sizeof(pake_psk));
    cli_scrub_bytes(prologue, sizeof(prologue));
    return h;
}

static void cli_host_first_sync(
    int listen_fd,
    scratch_peer_store_t *store,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    const char *peer_id
) {
    assert(listen_fd >= 0 && store != NULL);
    assert(paths != NULL && cfg != NULL && peer_id != NULL);

    struct pollfd pfd = { .fd = listen_fd, .events = POLLIN, .revents = 0 };
    if (poll(&pfd, 1U, SCRATCH_CLI_FIRST_SYNC_WAIT_MS) <= 0
        || (((unsigned int)pfd.revents & (unsigned int)POLLIN) == 0U)) {
        return;
    }
    const int sync_fd = accept(listen_fd, NULL, NULL);
    if (sync_fd < 0) {
        return;
    }
    cli_set_socket_timeouts(sync_fd, SCRATCH_CLI_NET_TIMEOUT_SECS);
    bool changed = false;
    bool conflict = false;
    if (scratch_sync_net_exchange_fd(
            store, paths, cfg->editor_format_mode, sync_fd, false, peer_id,
            &changed, &conflict, NULL, 0U) && changed) {
        cli_notify_daemon_reload_disk(paths);
    }
    (void)conflict;
    (void)close(sync_fd);
}

static void cli_print_pin_host_banner(
    const scratch_cli_opts_t *opts,
    const char pin[SCRATCHSYNC_PIN_BUF_LEN],
    uint16_t port
) {
    assert(opts != NULL && pin != NULL);
    assert(port > 0U);

    char eps[512];
    if (scratch_peer_store_detect_local_endpoints(port, eps, sizeof(eps)) == 0U) {
        (void)snprintf(eps, sizeof(eps), "127.0.0.1:%u", (unsigned int)port);
    }
    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    (void)fprintf(stdout, "%sPairing Code (valid %u s):%s %s%.3s %.3s%s\n",
                  color ? ANSI_BOLD : "", SCRATCH_CLI_PAIR_TTL_SECS, color ? ANSI_RESET : "",
                  color ? ANSI_CYAN : "", pin, pin + 3, color ? ANSI_RESET : "");
    (void)fprintf(stdout, "%sListening on:%s %s\n",
                  color ? ANSI_DIM : "", color ? ANSI_RESET : "", eps);
    (void)fflush(stdout);
}

static int cli_cmd_pair_pin_host(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    scratch_peer_store_t *store
) {
    assert(opts != NULL && paths != NULL && cfg != NULL && store != NULL);

    char pin[SCRATCHSYNC_PIN_BUF_LEN];
    if (scratchsync_generate_pin(pin, sizeof(pin)) != SCRATCHSYNC_OK) {
        (void)fputs("scratch: RNG failure generating pairing PIN\n", stderr);
        return 1;
    }

    uint16_t port = 0U;
    const int listen_fd = cli_open_pair_listener(cfg->sync_listen_port, &port);
    if (listen_fd < 0 || port == 0U) {
        cli_scrub_bytes(pin, sizeof(pin));
        (void)fputs("scratch: failed to bind pairing TCP listener\n", stderr);
        return 1;
    }

    cli_print_pin_host_banner(opts, pin, port);
    const uint64_t expires_unix = (uint64_t)time(NULL) + SCRATCH_CLI_PAIR_TTL_SECS;
    const int conn_fd = cli_wait_for_pair_accept(listen_fd, opts, expires_unix);
    if (conn_fd < 0) {
        (void)close(listen_fd);
        cli_scrub_bytes(pin, sizeof(pin));
        (void)fputs("scratch: pairing timed out waiting for peer connection\n", stderr);
        return 1;
    }

    cli_set_socket_timeouts(conn_fd, SCRATCH_CLI_NET_TIMEOUT_SECS);
    char peer_ep[SCRATCH_PEER_ENDPOINT_MAX];
    cli_format_peer_ip(conn_fd, cfg->sync_listen_port, peer_ep, sizeof(peer_ep));

    ScratchPairHandle *h = cli_run_pake_exchange(store, conn_fd, false, pin);
    cli_scrub_bytes(pin, sizeof(pin));
    scratch_peer_record_t paired;
    memset(&paired, 0, sizeof(paired));
    const char *init_ep = (peer_ep[0] != '\0') ? peer_ep : NULL;
    const bool ok = (h != NULL) && cli_pair_run_v2_handshake(h, conn_fd, false)
        && cli_pair_confirm_and_save(h, conn_fd, false, store, "Paired Device", init_ep, &paired);
    scratchpair_free(h);
    (void)close(conn_fd);

    if (!ok) {
        (void)close(listen_fd);
        cli_scrub_bytes(paired.session_psk, sizeof(paired.session_psk));
        (void)fputs("scratch: PIN pairing failed (incorrect code or handshake error)\n", stderr);
        return 1;
    }
    cli_notify_daemon_reload_peers(paths);
    cli_host_first_sync(listen_fd, store, paths, cfg, paired.peer_id);
    (void)close(listen_fd);
    cli_scrub_bytes(paired.session_psk, sizeof(paired.session_psk));
    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    (void)fprintf(stdout, "%sPaired & synced with:%s %s (%s)\n",
                  color ? ANSI_GREEN : "", color ? ANSI_RESET : "", paired.name, paired.peer_id);
    (void)fflush(stdout);
    return 0;
}

static int cli_cmd_pair_pin_connect(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    scratch_peer_store_t *store
) {
    assert(opts != NULL && opts->peer_endpoint != NULL && opts->peer_id != NULL);
    assert(paths != NULL && cfg != NULL && store != NULL);

    char pin[SCRATCHSYNC_PIN_BUF_LEN];
    if (!cli_normalize_pin6(opts->peer_id, pin)) {
        (void)fputs("scratch: --pin code must be exactly 6 digits\n", stderr);
        return 2;
    }

    const int conn_fd = cli_dial_endpoint(opts->peer_endpoint);
    if (conn_fd < 0) {
        cli_scrub_bytes(pin, sizeof(pin));
        (void)fprintf(stderr, "scratch: could not connect to %s\n", opts->peer_endpoint);
        return 1;
    }

    ScratchPairHandle *h = cli_run_pake_exchange(store, conn_fd, true, pin);
    cli_scrub_bytes(pin, sizeof(pin));
    scratch_peer_record_t paired;
    memset(&paired, 0, sizeof(paired));
    const bool ok = (h != NULL)
        && cli_pair_run_v2_handshake(h, conn_fd, true)
        && cli_pair_confirm_and_save(
            h, conn_fd, true, store, "Paired Device", opts->peer_endpoint, &paired
        );
    scratchpair_free(h);
    (void)close(conn_fd);

    if (!ok) {
        cli_scrub_bytes(paired.session_psk, sizeof(paired.session_psk));
        (void)fputs("scratch: PIN pairing failed (incorrect code or handshake error)\n", stderr);
        return 1;
    }

    cli_notify_daemon_reload_peers(paths);
    const int sync_fd = cli_dial_endpoint(opts->peer_endpoint);
    if (sync_fd >= 0) {
        bool changed = false;
        bool conflict = false;
        if (scratch_sync_net_exchange_fd(
                store, paths, cfg->editor_format_mode, sync_fd, true, paired.peer_id,
                &changed, &conflict, NULL, 0U) && changed) {
            cli_notify_daemon_reload_disk(paths);
        }
        (void)conflict;
        (void)close(sync_fd);
    }
    cli_scrub_bytes(paired.session_psk, sizeof(paired.session_psk));

    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    (void)fprintf(stdout, "%sPaired & synced with:%s %s (%s)\n",
                  color ? ANSI_GREEN : "", color ? ANSI_RESET : "",
                  paired.name, paired.peer_id);
    (void)fflush(stdout);
    return 0;
}

static int cli_cmd_pair_responder(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    scratch_peer_store_t *store
) {
    assert(opts != NULL && paths != NULL && cfg != NULL && store != NULL);

    uint8_t qr_psk[SCRATCHSYNC_KEY_LEN];
    if (scratchsync_random_bytes_32(qr_psk) != SCRATCHSYNC_OK) {
        (void)fputs("scratch: RNG failure generating pairing PSK\n", stderr);
        return 1;
    }

    uint16_t port = 0U;
    const int listen_fd = cli_open_pair_listener(cfg->sync_listen_port, &port);
    if (listen_fd < 0 || port == 0U) {
        cli_scrub_bytes(qr_psk, sizeof(qr_psk));
        (void)fputs("scratch: failed to bind pairing TCP listener\n", stderr);
        return 1;
    }

    char endpoints_csv[512];
    if (scratch_peer_store_detect_local_endpoints(port, endpoints_csv, sizeof(endpoints_csv)) == 0U) {
        (void)snprintf(endpoints_csv, sizeof(endpoints_csv), "127.0.0.1:%u", (unsigned int)port);
    }

    const uint64_t expires_unix = (uint64_t)time(NULL) + SCRATCH_CLI_PAIR_TTL_SECS;
    size_t uri_len = 0U;
    uint8_t *uri = scratchsync_build_pairing_uri(
        store->identity.pub_key, qr_psk, cfg->sync_device_name,
        endpoints_csv, NULL, expires_unix, &uri_len
    );
    if (uri == NULL || uri_len == 0U) {
        (void)close(listen_fd);
        cli_scrub_bytes(qr_psk, sizeof(qr_psk));
        (void)fputs("scratch: failed to construct pairing URI\n", stderr);
        return 1;
    }

    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    cli_print_pairing_qr(opts, uri, uri_len, color, cli_is_utf8_locale());
    scratchsync_free_bytes(uri, uri_len);

    const int conn_fd = cli_wait_for_pair_accept(listen_fd, opts, expires_unix);
    (void)close(listen_fd);
    if (conn_fd < 0) {
        cli_scrub_bytes(qr_psk, sizeof(qr_psk));
        (void)fputs("scratch: pairing timed out waiting for peer connection\n", stderr);
        return 1;
    }

    cli_set_socket_timeouts(conn_fd, SCRATCH_CLI_NET_TIMEOUT_SECS);
    char peer_ep[SCRATCH_PEER_ENDPOINT_MAX];
    cli_format_peer_ip(conn_fd, cfg->sync_listen_port, peer_ep, sizeof(peer_ep));
    const int rc = cli_finish_pair_handshake(
        opts, paths, cfg, store, conn_fd, false, NULL, qr_psk,
        (peer_ep[0] != '\0') ? peer_ep : NULL
    );
    (void)close(conn_fd);
    cli_scrub_bytes(qr_psk, sizeof(qr_psk));
    return rc;
}

static int cli_cmd_pair_initiator(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg,
    scratch_peer_store_t *store
) {
    assert(opts != NULL && opts->arg_text != NULL);
    assert(paths != NULL && cfg != NULL && store != NULL);

    uint8_t expected_pub[SCRATCHSYNC_KEY_LEN];
    uint8_t qr_psk[SCRATCHSYNC_KEY_LEN];
    uint64_t expires_unix = 0U;
    uint8_t *meta_json = NULL;
    size_t meta_len = 0U;

    const size_t uri_len = strnlen(opts->arg_text, 4096U);
    if (scratchsync_parse_pairing_uri(
            (const uint8_t *)opts->arg_text, uri_len,
            expected_pub, qr_psk, &expires_unix, &meta_json, &meta_len) != SCRATCHSYNC_OK) {
        (void)fputs("scratch: invalid pairing URI\n", stderr);
        return 1;
    }
    if ((uint64_t)time(NULL) > expires_unix) {
        scratchsync_free_bytes(meta_json, meta_len);
        cli_scrub_bytes(qr_psk, sizeof(qr_psk));
        (void)fputs("scratch: pairing URI has expired\n", stderr);
        return 1;
    }

    char eps[SCRATCH_CLI_MAX_URI_ENDPOINTS][SCRATCH_PEER_ENDPOINT_MAX];
    memset(eps, 0, sizeof(eps));
    const size_t ep_count = (meta_json != NULL && meta_len > 0U)
        ? cli_extract_json_endpoints((const char *)meta_json, meta_len, eps, SCRATCH_CLI_MAX_URI_ENDPOINTS)
        : 0U;
    scratchsync_free_bytes(meta_json, meta_len);

    const char *used_ep = NULL;
    const int conn_fd = (ep_count > 0U) ? cli_dial_any_endpoint(eps, ep_count, &used_ep) : -1;
    if (conn_fd < 0) {
        cli_scrub_bytes(qr_psk, sizeof(qr_psk));
        cli_scrub_bytes(expected_pub, sizeof(expected_pub));
        (void)fputs("scratch: could not connect to any endpoint in pairing URI\n", stderr);
        return 1;
    }

    /* Persist the dialed endpoint only when it has a valid non-zero port. */
    char used_host[SCRATCH_PEER_ENDPOINT_MAX];
    char used_port[8];
    const char *saved_ep = (used_ep != NULL &&
                            cli_split_endpoint(used_ep, used_host, sizeof(used_host),
                                               used_port, sizeof(used_port)))
        ? used_ep
        : NULL;

    const int rc = cli_finish_pair_handshake(
        opts, paths, cfg, store, conn_fd, true, expected_pub, qr_psk, saved_ep
    );
    (void)close(conn_fd);
    cli_scrub_bytes(qr_psk, sizeof(qr_psk));
    cli_scrub_bytes(expected_pub, sizeof(expected_pub));
    return rc;
}

static int cli_cmd_pair(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(opts != NULL);
    assert(paths != NULL);
    assert(cfg != NULL);

    cli_ignore_sigpipe();
    scratch_peer_store_t *store = (scratch_peer_store_t *)calloc(1U, sizeof(*store));
    if (store == NULL) {
        (void)fputs("scratch: out of memory\n", stderr);
        return 1;
    }
    if (scratch_peer_store_load(paths, store) != SCRATCH_PEER_OK) {
        scratch_peer_store_zeroize(store);
        free(store);
        (void)fputs("scratch: failed to load local ScratchSync identity/peer store\n", stderr);
        return 1;
    }

    int rc = 1;
    if (opts->peer_endpoint != NULL) {
        rc = cli_cmd_pair_pin_connect(opts, paths, cfg, store);
    } else if (opts->peer_id != NULL) {
        rc = cli_cmd_pair_pin_host(opts, paths, cfg, store);
    } else if (opts->arg_text != NULL) {
        rc = cli_cmd_pair_initiator(opts, paths, cfg, store);
    } else {
        rc = cli_cmd_pair_responder(opts, paths, cfg, store);
    }

    scratch_peer_store_zeroize(store);
    free(store);
    return rc;
}

/* ============================== Sync / Status / Peers ============================== */

static int cli_cmd_sync(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(opts != NULL);
    assert(paths != NULL);
    assert(cfg != NULL);

    cli_ignore_sigpipe();
    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    scratch_ipc_response_t resp;
    memset(&resp, 0, sizeof(resp));
    if (scratch_ipc_send(paths->control_sock, IPC_OP_SYNC_NOW, 0U, NULL, 0U, &resp)
        == SCRATCH_IPC_OK) {
        const bool ok = (resp.flags & SCRATCH_IPC_FLAG_ERR) == 0U;
        if (!ok) {
            (void)fputs("scratch: daemon sync request failed\n", stderr);
            scratch_ipc_response_free(&resp);
            return 1;
        }
        if (resp.payload != NULL && resp.payload_len > 0U) {
            (void)fwrite(resp.payload, 1U, resp.payload_len, stdout);
            if (resp.payload[resp.payload_len - 1U] != '\n') {
                (void)fputc('\n', stdout);
            }
        } else {
            (void)fprintf(stdout, "%sSync triggered via running daemon.%s\n",
                          color ? ANSI_GREEN : "", color ? ANSI_RESET : "");
        }
        (void)fflush(stdout);
        scratch_ipc_response_free(&resp);
        return 0;
    }

    const int synced = scratch_sync_net_cli_sync_once(paths, cfg);
    if (synced < 0) {
        (void)fputs("scratch: one-shot peer sync failed\n", stderr);
        return 1;
    }
    (void)fprintf(stdout, "%sOne-shot sync complete:%s %d peer(s) synchronized\n",
                  color ? ANSI_GREEN : "", color ? ANSI_RESET : "", synced);
    (void)fflush(stdout);
    return 0;
}

static void cli_count_buffer_metrics(
    const char *text,
    size_t len,
    size_t *out_lines,
    size_t *out_words
) {
    assert(out_lines != NULL);
    assert(out_words != NULL);

    *out_lines = 0U;
    *out_words = 0U;
    if (text == NULL || len == 0U) {
        return;
    }

    size_t lines = 1U;
    size_t words = 0U;
    bool in_word = false;
    const size_t bound = (len <= SCRATCH_MAX_BUFFER_BYTES) ? len : SCRATCH_MAX_BUFFER_BYTES;

    for (size_t i = 0U; i < bound; ++i) {
        const unsigned char c = (unsigned char)text[i];
        if (c == '\n') {
            if (i + 1U < bound) {
                lines++;
            }
            in_word = false;
        } else if (c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f') {
            in_word = false;
        } else if (!in_word) {
            words++;
            in_word = true;
        }
    }
    *out_lines = lines;
    *out_words = words;
}

static void cli_print_status_json(
    bool daemon_running,
    const char *daemon_detail,
    const char *buf_path,
    const scratch_config_t *cfg,
    size_t buf_bytes,
    size_t buf_lines,
    size_t buf_words,
    const char *local_peer_id,
    size_t peer_count
) {
    assert(cfg != NULL);
    assert(buf_path != NULL);

    (void)fputs("{\"version\":", stdout);
    cli_fprint_json_str(stdout, SCRATCH_CLI_VERSION);
    (void)fprintf(stdout, ",\"daemon_running\":%s,\"daemon_status\":",
                  daemon_running ? "true" : "false");
    cli_fprint_json_str(stdout, (daemon_detail[0] != '\0') ? daemon_detail : NULL);
    (void)fputs(",\"buffer_path\":", stdout);
    cli_fprint_json_str(stdout, buf_path);
    (void)fputs(",\"format_mode\":", stdout);
    cli_fprint_json_str(stdout, scratch_format_mode_name(cfg->editor_format_mode));
    (void)fprintf(stdout, ",\"buffer_bytes\":%zu,\"buffer_lines\":%zu,\"buffer_words\":%zu",
                  buf_bytes, buf_lines, buf_words);
    (void)fputs(",\"window_mode\":", stdout);
    cli_fprint_json_str(stdout, scratch_window_mode_name(cfg->window_mode));
    (void)fputs(",\"theme_preset\":", stdout);
    cli_fprint_json_str(stdout, scratch_theme_preset_name(cfg->theme_preset));
    (void)fprintf(stdout, ",\"sync_enabled\":%s,\"device_name\":",
                  cfg->sync_enabled ? "true" : "false");
    cli_fprint_json_str(stdout, cfg->sync_device_name);
    (void)fputs(",\"local_peer_id\":", stdout);
    cli_fprint_json_str(stdout, (local_peer_id[0] != '\0') ? local_peer_id : NULL);
    (void)fprintf(stdout, ",\"peer_count\":%zu,\"emacs_inject_scratch\":%s}\n",
                  peer_count, cfg->emacs_inject_scratch ? "true" : "false");
    (void)fflush(stdout);
}

static void cli_print_status_card(
    const scratch_cli_opts_t *opts,
    bool daemon_running,
    const char *daemon_detail,
    const char *buf_path,
    const scratch_config_t *cfg,
    size_t buf_bytes,
    size_t buf_lines,
    size_t buf_words,
    const char *local_peer_id,
    size_t peer_count
) {
    assert(opts != NULL);
    assert(cfg != NULL);

    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    const bool utf8 = cli_is_utf8_locale();
    const char *b = color ? ANSI_BOLD : "";
    const char *c = color ? ANSI_CYAN : "";
    const char *g = color ? ANSI_GREEN : "";
    const char *y = color ? ANSI_YELLOW : "";
    const char *r = color ? ANSI_RESET : "";

    const char *bar = utf8 ? "│" : "|";
    const char *bot = utf8 ? "╰──────────────────────────────────────────────"
                           : "+----------------------------------------------";

    if (utf8) {
        (void)fprintf(stdout, "%s%s╭─ *scratch* status%s (v%s)\n", b, c, r, SCRATCH_CLI_VERSION);
    } else {
        (void)fprintf(stdout, "%s+--- *scratch* status%s (v%s)\n", b, r, SCRATCH_CLI_VERSION);
    }
    (void)fprintf(stdout, "%s%s%s Daemon   : %s%s%s%s%s\n",
                  c, bar, r, daemon_running ? g : y, daemon_running ? "running" : "stopped",
                  r, (daemon_detail[0] != '\0') ? " — " : "", daemon_detail);
    (void)fprintf(stdout, "%s%s%s Buffer   : %s\n", c, bar, r, buf_path);
    (void)fprintf(stdout, "%s%s%s Size     : %zu bytes, %zu lines, %zu words (%s)\n",
                  c, bar, r, buf_bytes, buf_lines, buf_words,
                  scratch_format_mode_name(cfg->editor_format_mode));
    (void)fprintf(stdout, "%s%s%s UI       : %s window, %s theme\n",
                  c, bar, r, scratch_window_mode_name(cfg->window_mode),
                  scratch_theme_preset_name(cfg->theme_preset));
    (void)fprintf(stdout, "%s%s%s Sync     : %s (device: %s, peers: %zu)\n",
                  c, bar, r, cfg->sync_enabled ? "enabled" : "disabled",
                  cfg->sync_device_name, peer_count);
    (void)fprintf(stdout, "%s%s%s Emacs    : %s%s%s\n",
                  c, bar, r, cfg->emacs_inject_scratch ? "enabled" : "disabled",
                  (cfg->emacs_socket_name[0] != '\0') ? " — socket: " : "",
                  cfg->emacs_socket_name);
    if (local_peer_id[0] != '\0') {
        (void)fprintf(stdout, "%s%s%s Peer ID  : %s\n", c, bar, r, local_peer_id);
    }
    (void)fprintf(stdout, "%s%s%s\n", c, bot, r);
    (void)fflush(stdout);
}

static bool cli_query_daemon_status(
    const scratch_xdg_paths_t *paths,
    char *detail_buf,
    size_t detail_cap
) {
    assert(paths != NULL);
    assert(detail_buf != NULL && detail_cap > 0U);
    detail_buf[0] = '\0';

    scratch_ipc_response_t resp;
    memset(&resp, 0, sizeof(resp));
    if (scratch_ipc_send(paths->control_sock, IPC_OP_STATUS, 0U, NULL, 0U, &resp)
        != SCRATCH_IPC_OK) {
        return false;
    }

    bool running = false;
    if ((resp.flags & SCRATCH_IPC_FLAG_ERR) == 0U) {
        running = true;
        if (resp.payload != NULL && resp.payload_len > 0U) {
            const size_t copy_len = (resp.payload_len < detail_cap - 1U)
                ? resp.payload_len : (detail_cap - 1U);
            memcpy(detail_buf, resp.payload, copy_len);
            detail_buf[copy_len] = '\0';
        }
    }
    scratch_ipc_response_free(&resp);
    return running;
}

static int cli_cmd_status(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(opts != NULL);
    assert(paths != NULL);
    assert(cfg != NULL);

    char daemon_detail[256];
    const bool daemon_running = cli_query_daemon_status(paths, daemon_detail, sizeof(daemon_detail));

    char buf_path[SCRATCH_PATH_MAX];
    buf_path[0] = '\0';
    (void)scratch_xdg_buffer_path(
        paths, scratch_format_mode_extension(cfg->editor_format_mode), buf_path, sizeof(buf_path)
    );

    char *buf_text = NULL;
    size_t buf_len = 0U;
    size_t buf_lines = 0U;
    size_t buf_words = 0U;
    if (cli_load_effective_buffer(paths, cfg, &buf_text, &buf_len) == 0) {
        cli_count_buffer_metrics(buf_text, buf_len, &buf_lines, &buf_words);
        free(buf_text);
    }

    char local_peer_id[SCRATCHSYNC_PEER_ID_HEX_BUF_LEN];
    local_peer_id[0] = '\0';
    size_t peer_count = 0U;
    scratch_peer_store_t *store = (scratch_peer_store_t *)calloc(1U, sizeof(*store));
    if (store != NULL) {
        if (scratch_peer_store_load(paths, store) == SCRATCH_PEER_OK) {
            (void)snprintf(local_peer_id, sizeof(local_peer_id), "%s", store->identity.peer_id);
            peer_count = store->peer_count;
        }
        scratch_peer_store_zeroize(store);
        free(store);
    }

    if (opts->json_output) {
        cli_print_status_json(daemon_running, daemon_detail, buf_path, cfg,
                              buf_len, buf_lines, buf_words, local_peer_id, peer_count);
    } else {
        cli_print_status_card(opts, daemon_running, daemon_detail, buf_path, cfg,
                              buf_len, buf_lines, buf_words, local_peer_id, peer_count);
    }
    return 0;
}

static void cli_print_peers_json(const scratch_peer_store_t *store) {
    assert(store != NULL);
    assert(store->peer_count <= SCRATCHSYNC_MAX_PEERS);

    (void)fputs("{\"local_peer_id\":", stdout);
    cli_fprint_json_str(stdout, store->identity.peer_id);
    (void)fprintf(stdout, ",\"peer_count\":%zu,\"peers\":[", store->peer_count);

    const size_t n = (store->peer_count <= SCRATCHSYNC_MAX_PEERS)
        ? store->peer_count : SCRATCHSYNC_MAX_PEERS;
    for (size_t i = 0U; i < n; ++i) {
        const scratch_peer_record_t *p = &store->peers[i];
        if (i > 0U) {
            (void)fputc(',', stdout);
        }
        (void)fputs("{\"peer_id\":", stdout);
        cli_fprint_json_str(stdout, p->peer_id);
        (void)fputs(",\"name\":", stdout);
        cli_fprint_json_str(stdout, p->name);
        (void)fputs(",\"endpoints\":[", stdout);
        const size_t ep_n = (p->endpoint_count <= SCRATCH_PEER_MAX_ENDPOINTS)
            ? p->endpoint_count : SCRATCH_PEER_MAX_ENDPOINTS;
        for (size_t j = 0U; j < ep_n; ++j) {
            if (j > 0U) {
                (void)fputc(',', stdout);
            }
            cli_fprint_json_str(stdout, p->endpoints[j]);
        }
        (void)fputs("],\"ble_hint\":", stdout);
        cli_fprint_json_str(stdout, (p->ble_hint[0] != '\0') ? p->ble_hint : NULL);
        (void)fprintf(stdout, ",\"last_seen_unix\":%llu,\"created_unix\":%llu}",
                      (unsigned long long)p->last_seen_unix,
                      (unsigned long long)p->created_unix);
    }
    (void)fputs("]}\n", stdout);
    (void)fflush(stdout);
}

static void cli_print_peers_table(
    const scratch_cli_opts_t *opts,
    const scratch_peer_store_t *store
) {
    assert(opts != NULL);
    assert(store != NULL);

    const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
    const char *b = color ? ANSI_BOLD : "";
    const char *c = color ? ANSI_CYAN : "";
    const char *d = color ? ANSI_DIM : "";
    const char *r = color ? ANSI_RESET : "";

    (void)fprintf(stdout, "%sLocal Peer ID:%s %s\n", b, r, store->identity.peer_id);
    if (store->peer_count == 0U) {
        (void)fprintf(stdout, "%sNo paired peers. Run 'scratch pair' to pair a device.%s\n", d, r);
        (void)fflush(stdout);
        return;
    }

    (void)fprintf(stdout, "%s%-34s %-20s %s%s\n", c, "PEER ID", "NAME", "ENDPOINTS", r);
    const size_t n = (store->peer_count <= SCRATCHSYNC_MAX_PEERS)
        ? store->peer_count : SCRATCHSYNC_MAX_PEERS;
    for (size_t i = 0U; i < n; ++i) {
        const scratch_peer_record_t *p = &store->peers[i];
        (void)fprintf(stdout, "%-34s %-20s ", p->peer_id, p->name);
        const size_t ep_n = (p->endpoint_count <= SCRATCH_PEER_MAX_ENDPOINTS)
            ? p->endpoint_count : SCRATCH_PEER_MAX_ENDPOINTS;
        if (ep_n == 0U) {
            (void)fputs("(mDNS only)", stdout);
        } else {
            for (size_t j = 0U; j < ep_n; ++j) {
                if (j > 0U) {
                    (void)fputs(", ", stdout);
                }
                (void)fputs(p->endpoints[j], stdout);
            }
        }
        (void)fputc('\n', stdout);
    }
    (void)fflush(stdout);
}

static int cli_cmd_peers_mutate(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    scratch_peer_store_t *store
) {
    assert(opts != NULL && paths != NULL && store != NULL);
    assert(opts->peer_id != NULL);

    if (opts->peer_remove) {
        if (scratch_peer_store_remove_peer(store, opts->peer_id) != SCRATCH_PEER_OK) {
            (void)fprintf(stderr, "scratch: peer not found or failed to remove: %s\n", opts->peer_id);
            return 1;
        }
        cli_notify_daemon_reload_peers(paths);
        if (opts->json_output) {
            (void)fputs("{\"ok\":true,\"removed\":", stdout);
            cli_fprint_json_str(stdout, opts->peer_id);
            (void)fputs("}\n", stdout);
        } else {
            (void)fprintf(stdout, "Removed peer %s\n", opts->peer_id);
        }
        (void)fflush(stdout);
        return 0;
    }

    if (scratch_peer_store_add_endpoint(store, opts->peer_id, opts->peer_endpoint)
        != SCRATCH_PEER_OK) {
        (void)fprintf(stderr, "scratch: failed to add endpoint %s for peer %s\n",
                      opts->peer_endpoint, opts->peer_id);
        return 1;
    }
    cli_notify_daemon_reload_peers(paths);
    if (opts->json_output) {
        (void)fputs("{\"ok\":true,\"peer_id\":", stdout);
        cli_fprint_json_str(stdout, opts->peer_id);
        (void)fputs(",\"endpoint\":", stdout);
        cli_fprint_json_str(stdout, opts->peer_endpoint);
        (void)fputs("}\n", stdout);
    } else {
        (void)fprintf(stdout, "Added endpoint %s to peer %s\n", opts->peer_endpoint, opts->peer_id);
    }
    (void)fflush(stdout);
    return 0;
}

static int cli_cmd_peers(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths
) {
    assert(opts != NULL);
    assert(paths != NULL);

    cli_ignore_sigpipe();
    scratch_peer_store_t *store = (scratch_peer_store_t *)calloc(1U, sizeof(*store));
    if (store == NULL) {
        (void)fputs("scratch: out of memory\n", stderr);
        return 1;
    }
    if (scratch_peer_store_load(paths, store) != SCRATCH_PEER_OK) {
        scratch_peer_store_zeroize(store);
        free(store);
        (void)fputs("scratch: failed to load peer store\n", stderr);
        return 1;
    }

    int rc = 0;
    if (opts->peer_remove || opts->peer_endpoint != NULL) {
        rc = cli_cmd_peers_mutate(opts, paths, store);
    } else if (opts->json_output) {
        cli_print_peers_json(store);
    } else {
        cli_print_peers_table(opts, store);
    }

    scratch_peer_store_zeroize(store);
    free(store);
    return rc;
}

static int cli_cmd_emacs_inject(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(opts != NULL);
    assert(paths != NULL && cfg != NULL);

    char buf_path[SCRATCH_PATH_MAX];
    const char *ext = scratch_format_mode_extension(cfg->editor_format_mode);
    if (scratch_xdg_buffer_path(paths, ext, buf_path, sizeof(buf_path)) != SCRATCH_XDG_OK) {
        (void)fputs("scratch: invalid buffer path for Emacs injection\n", stderr);
        return 1;
    }
    if (access(buf_path, R_OK) != 0) {
        (void)fprintf(stderr, "scratch: buffer file not readable: %s\n", buf_path);
        return 1;
    }

    const scratch_emacs_status_t st = scratch_emacs_inject_sync(
        buf_path, cfg->emacs_socket_name, SCRATCH_EMACS_DEFAULT_TIMEOUT_MS
    );
    if (st == SCRATCH_EMACS_OK) {
        const bool color = scratch_cli_use_color(opts->color_mode, STDOUT_FILENO);
        (void)fprintf(stdout, "%s%s%s\n",
                      color ? ANSI_GREEN : "",
                      scratch_emacs_status_message(st),
                      color ? ANSI_RESET : "");
        (void)fflush(stdout);
        return 0;
    }
    (void)fprintf(stderr, "scratch: %s\n", scratch_emacs_status_message(st));
    return 1;
}

/* ============================== Top-Level Dispatcher ============================== */

static bool cli_fd_is_pipe_or_file(int fd) {
    assert(fd >= 0);
    struct stat st;
    if (fstat(fd, &st) != 0) {
        return false;
    }
    return S_ISFIFO(st.st_mode) || S_ISREG(st.st_mode);
}

static int cli_dispatch_command(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    assert(opts != NULL);
    assert(paths != NULL && cfg != NULL);

    switch (opts->cmd) {
        case SCRATCH_CMD_GUI:
            return SCRATCH_CLI_RC_LAUNCH_GUI;
        case SCRATCH_CMD_AUTO:
            if (opts->daemon) {
                return SCRATCH_CLI_RC_LAUNCH_GUI;
            }
            if (isatty(STDOUT_FILENO) == 0 && cli_fd_is_pipe_or_file(STDOUT_FILENO)) {
                return cli_cmd_print(paths, cfg);
            }
            if (isatty(STDIN_FILENO) == 0 && cli_fd_is_pipe_or_file(STDIN_FILENO)) {
                return cli_cmd_capture(opts, paths, cfg, false);
            }
            return cli_cmd_window_ipc(opts, paths, IPC_OP_TOGGLE, true);
        case SCRATCH_CMD_PRINT:
            return cli_cmd_print(paths, cfg);
        case SCRATCH_CMD_APPEND:
            return cli_cmd_capture(opts, paths, cfg, false);
        case SCRATCH_CMD_PREPEND:
            return cli_cmd_capture(opts, paths, cfg, true);
        case SCRATCH_CMD_TOGGLE:
            return cli_cmd_window_ipc(opts, paths, IPC_OP_TOGGLE, true);
        case SCRATCH_CMD_SHOW:
            return cli_cmd_window_ipc(opts, paths, IPC_OP_SHOW, true);
        case SCRATCH_CMD_HIDE:
            return cli_cmd_window_ipc(opts, paths, IPC_OP_HIDE, false);
        case SCRATCH_CMD_OCCUR:
            return cli_cmd_occur(opts, paths, cfg);
        case SCRATCH_CMD_PAIR:
            return cli_cmd_pair(opts, paths, cfg);
        case SCRATCH_CMD_SYNC:
            return cli_cmd_sync(opts, paths, cfg);
        case SCRATCH_CMD_STATUS:
            return cli_cmd_status(opts, paths, cfg);
        case SCRATCH_CMD_PEERS:
            return cli_cmd_peers(opts, paths);
        case SCRATCH_CMD_EMACS_INJECT:
            return cli_cmd_emacs_inject(opts, paths, cfg);
        case SCRATCH_CMD_INIT_CONFIG:
        case SCRATCH_CMD_MATH:
        case SCRATCH_CMD_HELP:
        case SCRATCH_CMD_VERSION:
        default:
            return 2;
    }
}

int scratch_cli_execute(
    const scratch_cli_opts_t *opts,
    const scratch_xdg_paths_t *paths,
    const scratch_config_t *cfg
) {
    if (opts == NULL) {
        return 2;
    }
    assert(opts != NULL);

    if (opts->cmd == SCRATCH_CMD_HELP) {
        return cli_cmd_help(opts);
    }
    if (opts->cmd == SCRATCH_CMD_VERSION) {
        return cli_cmd_version();
    }
    if (opts->cmd == SCRATCH_CMD_INIT_CONFIG) {
        return (paths != NULL) ? cli_cmd_init_config(opts, paths) : 1;
    }
    if (opts->cmd == SCRATCH_CMD_MATH) {
        return cli_cmd_math(opts);
    }
    if (paths == NULL || cfg == NULL) {
        return 1;
    }
    assert(paths->data_home[0] != '\0');
    return cli_dispatch_command(opts, paths, cfg);
}
