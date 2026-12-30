# Changelog

All notable changes to `scratchbuf-linux` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
