# Changelog

All notable changes to `scratchbuf-linux` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-31

### Added
- **Hybrid Post-Quantum Encryption (`X25519 + FIPS 203 ML-KEM-1024`, CNSA 2.0 / NIST Category 5):**
  - Mandatory `ML-KEM-1024` hybrid key establishment on both pairing (`PAIR_PQ_EK`/`PAIR_PQ_CT` bound into `session_psk` and constant-time `PAIR_CONFIRM`) and every sync session (`PQ_KEM_EK`/`PQ_KEM_CT` ratcheting Noise `ChaCha20-Poly1305` keys with strict anti-downgrade gates).
- **Zero-QR Seamless Nearby Pairing (`RFC 9382 SPAKE2` 6-Digit PIN + Built-In Zero-Avahi mDNS Fallback):**
  - Added hardened pure-C17 RFC 6762/6763 mDNS responder & browser (`src/mdns_fallback.{h,c}`) automatically activating whenever `avahi-daemon` is unavailable or masked (e.g., Arch Linux), advertising `_scratchbuf._tcp.local.` with dynamic `pair=1` strictly scoped to the active 120s pairing window.
  - Reordered Settings → Peer Sync around **`Nearby`** auto-discovery and a centered 6-digit PIN modal (`Pair a Device`, auto-enabling Peer Sync, zero clicks required on host, live `Connecting → Securing (ML-KEM-1024) → Syncing → ✓ Paired & synced` stages, 1.1s auto-dismiss), with One-Scan QR & Manual URI tucked under **Remote or Manual Pairing**, deterministic 6-word **Safety Words** per peer, and CLI `scratch pair --pin` / `--connect <host:port> --pin <6digits>`.
- **SMR-2 Multi-Device Deterministic Merge Engine:**
  - Hybrid Logical Clock (`HLC`) recency priority (`sync_state.json`), external disk edit detection (Emacs/Vim), strictly symmetric LCA selection, lossless concurrent EOF/BOF append merging, clean first-pair dual-content union (no scary false conflicts), 2-step mid-sync CAS reconciliation, and calm `"Review copy"` / `"Both devices edited the same lines offline"` UX.

### Fixed & Optimized
- **BLE L2CAP CoC Interop & Async BlueZ:** Bridged `SOCK_SEQPACKET` L2CAP sockets through a bounded `socketpair(AF_UNIX, SOCK_STREAM)` pump with `BT_SNDMTU`/`BT_RCVMTU` (min 23B per BT Core Spec), fixing `EMSGSIZE` & SDU truncation with iOS `CBL2CAPChannel`; made BlueZ `RegisterApplication`/`RegisterAdvertisement` async (eliminating 2s main-thread self-deadlock) and moved BLE scanning/dialing off the GTK4 UI thread with `StartDiscovery` and multi-peer matching.
- **Shutdown, Memory Safety & Single-Instance Hygiene:** Fixed `on_app_shutdown` teardown order (`gtk_window_destroy` before editor/subsystem cleanup, no `dlclose` on active layer-shell), `AdwAlertDialog` `GWeakRef` lifecycle, `daemon.lock` `flock()` single-instance enforcement, `window_start_hidden` explicit `show` visibility, `SCRATCH_IPC_OP_RELOAD_PEERS`, tracked `g_idle_add` & inbound fd drains, `O_CLOEXEC`/`SOCK_CLOEXEC`/`close_range`, `systemd --user` unit templating & prefix path detection, and `SIGPIPE` ignoring.
- **Editor, Tray & Hotkey Polish:** Preserved cursor & scroll on sync reloads without double analysis; fixed inline math ghost freshness/bounds, smart Enter on Org H1 & mid-line items, drag-selection checkbox guard, fold cursor relocation, CSS font-family validation, `jump_popover` parenting, DBusMenu `EventGroup`/`GetProperty`, Hotkey Portal `ListShortcuts` + Wayland `activation_token` + X11 error-handler/XKB group mask, and multi-monitor tray edge detection.
- **Performance:** Reduced idle daemon CPU wakeups from **9 Hz to 0 Hz**, eliminated per-keystroke full-buffer copy/`strlen` and main-thread `sync_vv.json` `fsync()`, switched `append_attach_chunk` to 2x geometric growth and JSON string encode/decode to bulk `memcpy`, added `applied_tag_mask` + walking `GtkTextIter` + Cairo viewport culling, and reduced archive path selection from 100 `lstat` calls to 1.

## [1.1.1] - 2026-12-30

### Fixed
- Desktop launcher (`net.theesfeld.scratchbuf.desktop`) now runs `Exec=scratch show` (and `Exec=scratch toggle` for the Toggle action) so desktop app launchers whose `stdout` is redirected to `journald` or `/dev/null` always open the GUI window instead of triggering bare-`scratch` stdout auto-piping.
- Bare `scratch` auto-piping (`src/cli.c`) now triggers only when `stdout`/`stdin` is an actual FIFO pipe or regular file (`S_ISFIFO`/`S_ISREG`), not a socket (`journald`) or `/dev/null`.
- Explicit `scratch show` and `scratch toggle` invocations (`src/main.c`) now always present the window visibly even when `[window] start_hidden = true` is configured for background daemon autostart.

## [1.1.0] - 2026-12-30

### Added
- Opt-in live and one-shot Emacs `*scratch*` buffer injection (`src/emacs_bridge.h`, `src/emacs_bridge.c`, `[emacs]` Strict INI section with `inject_scratch` and `socket_name`, `SCRATCHBUF_EMACS_INJECT_SCRATCH` / `SCRATCHBUF_EMACS_SOCKET_NAME` environment overrides, **Settings -> Behavior -> Inject into Emacs `*scratch*`**, and `scratch emacs-inject` CLI subcommand) using safe `fork` + `execvp` `emacsclient` invocation without ever evaluating buffer text as Emacs Lisp.
- Companion iOS & iPadOS app links (`theesfeld/scratchbuf-ios` and `theesfeld.net`) in the About dialog and documentation.
- Arch Linux AUR packaging (`packaging/aur/PKGBUILD` and `packaging/aur/.SRCINFO`) with `makepkg`-verified metadata, `optdepends` (`gtk4-layer-shell`, `bluez`, `emacs`), and `MITNC-1.0` license installation.
- GitHub sponsor configuration (`.github/FUNDING.yml`) for GitHub Sponsors and Buy Me a Coffee (`theesfeld`).
- Automated `emacs_bridge_tests` unit test suite and updated NASA NPR 7150.2 traceability in `docs/SRS.md`, `docs/SDD.md`, and `docs/VERIFICATION.md`.

## [1.0.1] - 2026-12-30

### Fixed
- Use `SCRATCHSYNC_XXPSK3_MSG1_LEN` (48 bytes) in the inbound single-port Noise dispatcher (`src/sync_net.c`) so paired `Noise_IKpsk2` and pairing `Noise_XXpsk3` handshakes demultiplex reliably on a single TCP port.

## [1.0.0] - 2026-12-30

### Added
- Initial Linux companion repository scaffold (`CMakeLists.txt`, `Makefile` with `PREFIX` + `DESTDIR` staging, `.clang-tidy`, GitHub Actions CI & Release workflows, `MITNC-1.0` license).
- Full XDG Base Directory Specification engine (`src/xdg.h`, `src/xdg.c`) with relative-path rejection, `$XDG_RUNTIME_DIR` ownership validation, `$XDG_STATE_HOME/scratchbuf/run` fallback, `0700` directory permissions, and atomic `--init-config`.
- Zero-dependency Strict INI parser, validator, serializer, and layered precedence loader (`src/config.h`, `src/config.c`, `config/config.ini.example`) covering `[theme]`, `[window]`, `[editor]`, `[hotkey]`, and `[sync]`.
- WCAG 2.2 AA semantic palette tables mirroring iOS `ScratchbufTheme` (`Daylight Paper`, `Tokyo Night`, `Gruvbox`, `Nord`, `OLED Black`, Light/Dark High Contrast) with GTK4/libadwaita CSS generator (`src/themes.h`, `src/themes.c`).
- Bespoke Emacs `;;` vector application and symbolic tray icons (`assets/net.theesfeld.scratchbuf.svg`, `assets/net.theesfeld.scratchbuf-symbolic.svg`), Freedesktop desktop entry (`data/net.theesfeld.scratchbuf.desktop`), and `systemd --user` service unit (`data/scratchbuf.service`).
- NASA NPR 7150.2 documentation suite (`docs/SRS.md`, `docs/SDD.md`, `docs/VERIFICATION.md`) and `groff`-verified Linux manual page (`docs/scratch.1`).
- Deterministic offline unit test suite (`tests/test_config_xdg.c`) verified under `-Werror`, ASan, and UBSan.
