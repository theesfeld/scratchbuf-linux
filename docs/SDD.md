# Software Design Description (SDD) — `scratchbuf-linux`

- **Document ID**: `SBL-SDD-001`
- **Version**: `1.1.0`
- **Standard**: NASA NPR 7150.2 & NASA/JPL Power of 10
- **License**: `LicenseRef-MITNC-1.0`

---

## 1. System Architecture

`scratchbuf-linux` separates deterministic, UI-independent foundation code (`scratch_foundation`) from the GTK4/libadwaita presentation, IPC, optional Emacs bridge, and ScratchSync runtime (`scratch`), linking the shared Rust static libraries from `SCRATCHBUF_CORE_DIR`.

```text
+----------------------------------------------------------------------+
|  scratch (GTK4 + libadwaita GUI / dropdown / daemon / CLI frontend)  |
+------------------+---------------------------+-----------------------+
                   |                           |
      +------------v------------+   +----------v-------------------+
      |   scratch_foundation    |   | Shared Rust Staticlibs (FFI) |
      |  - xdg.c (XDG Spec)     |   | - libscratchbuf_core.a       |
      |  - config.c (Strict INI)|   |   (math, MD/Org, folds)      |
      |  - themes.c (WCAG CSS)  |   | - libscratchbuf_sync.a       |
      +-------------------------+   |   (Noise_IK / snow 0.10.3)   |
                   |                +------------------------------+
      +------------v------------+
      |   scratch_core_io       |
      |  - storage.c / ipc.c    |
      |  - core_bridge.c        |
      |  - emacs_bridge.c (opt) |
      +-------------------------+
```

## 2. Verified Governing Standards & Dependency Versions

Verified locally via `pkg-config` and upstream specifications before coding (Directives 5 & 13):

| Component / Standard | Verified Version / Reference |
| :--- | :--- |
| Language & OS API | ISO/IEC 9899:2018 (C17), POSIX.1-2008 / POSIX.1-2024 |
| Compilers & Analysis | GCC 16.2.1, Clang 23.1.7, `clang-tidy` 23.1.7, CMake 4.5.2 |
| GTK4 | `gtk4` `4.24.2` |
| libadwaita | `libadwaita-1` `1.10.0` |
| GIO / GLib | `gio-2.0` `2.90.3` |
| Avahi mDNS Client | `avahi-client` `0.9-rc5` |
| ScratchSync Crypto | `snow` `0.10.3` (Noise_XXpsk3 / Noise_IKpsk2) |
| Desktop & Directory Specs | XDG Base Directory Specification, Freedesktop Desktop Entry 1.5, FHS 3.0, `man-pages(7)` |
| Linux Packaging | Arch Linux PKGBUILD / `.SRCINFO` specification (`makepkg`) |
| Accessibility | WCAG 2.2 AA/AAA relative luminance contrast formula |

## 3. Module Design & Static Bounds

### 3.1 `src/xdg.h` / `src/xdg.c`

- **Responsibility**: Pure-C17 XDG path resolution, directory creation (`0700`), buffer path construction (`scratch.{md,org,txt}`), and atomic `--init-config`.
- **Bounds**:
  - `SCRATCH_PATH_MAX = 4096U`
  - `SCRATCH_MAX_CONFIG_DIRS = 32U`
  - `SCRATCH_MAX_PATH_DEPTH = 128U` (iterative `mkdir_p_mode`, zero recursion)
  - `SCRATCH_MAX_ENV_SCAN = 16384U`
  - `SCRATCH_MAX_WRITE_LOOPS = 64U`
- **Security Invariants**:
  - Relative `XDG_*` values are silently ignored per XDG Base Directory Specification.
  - `$XDG_RUNTIME_DIR` is checked with `lstat()` for `S_ISDIR` and `st_uid == geteuid()`; invalid paths fall back to `$XDG_STATE_HOME/scratchbuf/run`, never `/tmp`.
  - `--init-config` without `--force` uses `open(..., O_WRONLY | O_CREAT | O_EXCL, 0600)` to eliminate TOCTOU races; `--force` uses `mkstemp()` + `fchmod(0600)` + `rename()`.

### 3.2 `src/config.h` / `src/config.c`

- **Responsibility**: Strict INI parser, typed range validator, `SCRATCHBUF_*` environment override applier, layered precedence loader, and canonical INI serializer.
- **Bounds**:
  - `SCRATCH_CONFIG_MAX_LINES = 512U`
  - `SCRATCH_CONFIG_MAX_LINE_LEN = 1024U`
  - `SCRATCH_CONFIG_STR_MAX = 128U`
  - `SCRATCH_CONFIG_MAX_FILE_BYTES = 524288U`
- **Validation Ranges**:
  - `[theme]`: `preset` in `{auto, daylight, tokyo-night, gruvbox, nord}`, `oled_black` bool, `font_family` CSS-safe non-empty string, `font_size` in `10..32`, `animate` bool.
  - `[window]`: `mode` in `{dropdown, window}`, `dropdown_edge` in `{auto, top, bottom}`, `width` in `340..2400`, `height` in `280..1600`, `esc_hides` bool, `start_hidden` bool.
  - `[editor]`: `format_mode` in `{none, markdown, org}`, `inline_math`, `heading_folding`, `smart_typing`, `daily_date_divider`, `prepend_captures`, `clean_tracking_links` bools.
  - `[hotkey]`: `accelerator` printable non-empty string.
  - `[sync]`: `enabled` bool, `device_name` non-empty string (hostname default), `listen_port` `0` or `1024..65535`, `mdns_enabled` bool, `bluetooth_enabled` bool, `auto_sync_secs` in `5..3600`.
  - `[emacs]`: `inject_scratch` bool (default `false`), `socket_name` optional validated server socket identifier (empty uses Emacs default server socket).

### 3.3 `src/themes.h` / `src/themes.c`

- **Responsibility**: Semantic color token resolution (exact hex parity with `ScratchbufTheme.swift` and `ScratchbufSharedTypes.swift`), WCAG 2.2 luminance contrast calculation, and GTK4/libadwaita CSS generation.
- **Bounds**:
  - `SCRATCH_THEME_CSS_MAX = 8192U`
  - Fixed-size hex (`char[8]`) and `rgba()` (`char[32]`) token buffers in `scratch_palette_t` (zero dynamic memory allocation).

### 3.4 `src/emacs_bridge.h` / `src/emacs_bridge.c`

- **Responsibility**: Opt-in mirror of the persisted scratch buffer file into a running Emacs daemon's `*scratch*` buffer (`REQ-EMACS-001`), invoked on save when `[emacs].inject_scratch = true` or explicitly via `scratch emacs-inject`.
- **Security & Safety Invariants**:
  - Uses direct `fork(2)` + `execvp(3)` targeting `emacsclient` (never `system()` or `popen()`), passing optional `-s <socket_name>` when configured.
  - Constructs a fixed, static Emacs Lisp form using `(insert-file-contents "<escaped-path>")` where only the escaped absolute path to the persisted scratch buffer is passed; arbitrary buffer contents are **never** interpolated into or evaluated as Emacs Lisp.
  - Rejects control characters or invalid paths before spawning, and enforces a bounded wait loop so an unresponsive Emacs server cannot hang the caller or GUI thread.

## 4. Packaging & Installation Layout

All installed artifacts respect `$(DESTDIR)$(PREFIX)` (default `PREFIX=~/.local`):

- `bin/scratch`
- `share/man/man1/scratch.1`
- `share/applications/net.theesfeld.scratchbuf.desktop`
- `share/icons/hicolor/scalable/apps/net.theesfeld.scratchbuf.svg`
- `share/icons/hicolor/symbolic/apps/net.theesfeld.scratchbuf-symbolic.svg`
- `share/scratchbuf/config.ini.example`
- `share/doc/scratchbuf/{README.md,LICENSE,CHANGELOG.md}`
- `lib/systemd/user/scratchbuf.service`

Arch Linux AUR packaging (`packaging/aur/PKGBUILD` and `packaging/aur/.SRCINFO`) builds against the tagged `scratchbuf-linux` release tarball and the pinned `scratchbuf-ios` `v2.1.0` Rust core tarball, runs `ctest` and `groff -ww -z -man` in `check()`, stages via `DESTDIR="${pkgdir}" cmake --install build`, and installs `LICENSE` to `/usr/share/licenses/scratchbuf/LICENSE`.
