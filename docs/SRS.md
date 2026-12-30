# Software Requirements Specification (SRS) — `scratchbuf-linux`

- **Document ID**: `SBL-SRS-001`
- **Version**: `1.1.0`
- **Standard**: NASA NPR 7150.2 (concise, traceable engineering specification)
- **License**: `LicenseRef-MITNC-1.0`

---

## 1. Purpose & Scope

`scratchbuf-linux` is a standalone native C17/GTK4/libadwaita Linux desktop application and Unix CLI utility that pairs natively with the companion `scratchbuf-ios` app. It provides a persistent Emacs `*scratch*` buffer with instant dropdown summoning, shared Rust inline-math/Markdown/Org analysis (`libscratchbuf_core`), strict XDG configuration, WCAG 2.2 AA theming, opt-in safe Emacs `*scratch*` injection, and optional encrypted local peer-to-peer synchronization (`libscratchbuf_sync`).

## 2. Functional Requirements

| ID | Category | Requirement |
| :--- | :--- | :--- |
| `REQ-XDG-001` | XDG Spec | Resolve `$XDG_CONFIG_HOME`, `$XDG_CONFIG_DIRS` (default `/etc/xdg`, rightmost first), `$XDG_DATA_HOME`, `$XDG_STATE_HOME`, `$XDG_CACHE_HOME`, and `$XDG_RUNTIME_DIR` strictly per the XDG Base Directory Specification. |
| `REQ-XDG-002` | XDG Spec | Ignore any relative path (not beginning with `/`) supplied in any `XDG_*` environment variable and fall back to the spec-mandated `$HOME`-based default. |
| `REQ-XDG-003` | Security | Validate that `$XDG_RUNTIME_DIR` is an absolute path to a real directory (`lstat`, non-symlink) owned by `geteuid()`; otherwise fall back to `$XDG_STATE_HOME/scratchbuf/run` (`0700`) and NEVER use `/tmp`. |
| `REQ-XDG-004` | Permissions | Create application data, state, cache, config, attachments, archives, and runtime directories with restrictive `0700` permissions and sensitive files (`config.ini`, `identity.key`, `peers.json`, `control.sock`) with `0600`. |
| `REQ-XDG-005` | Config Init | Support `--init-config` writing a valid documented `config.ini`; refuse overwrite (`SCRATCH_XDG_ERR_EXISTS`) unless `--force` is given, using atomic `mkstemp` + `fchmod(0600)` + `rename()`. |
| `REQ-CFG-001` | Strict INI | Parse Strict INI (`[section]`, `key = value`, `#`/`;` comments) with zero external parser dependencies, enforcing bounded line length (`<= 1024` bytes) and line count (`<= 512` lines). |
| `REQ-CFG-002` | Validation | Reject unknown sections, unknown keys, malformed syntax, invalid booleans, invalid enums, CSS-unsafe font names, invalid Emacs socket names, and out-of-range integers (`font_size: 10..32`, `width: 340..2400`, `height: 280..1600`, `listen_port: 0 or 1024..65535`, `auto_sync_secs: 5..3600`). |
| `REQ-CFG-003` | Precedence | Apply layered configuration precedence strictly from lowest to highest: defaults -> `$XDG_CONFIG_DIRS` (rightmost first) -> `$XDG_CONFIG_HOME` -> `SCRATCHBUF_*` env -> `--config <path>` -> CLI flags. |
| `REQ-CFG-004` | Round-Trip | Serialize any valid `scratch_config_t` back into canonical Strict INI that parses losslessly to an identical configuration. |
| `REQ-THM-001` | Visual Parity | Provide exact hex semantic palettes mirroring iOS `ScratchbufTheme` for `auto`, `daylight`, `tokyo-night`, `gruvbox`, `nord`, `oled_black`, and Light/Dark High Contrast variants. |
| `REQ-THM-002` | Accessibility | Guarantee WCAG 2.2 AA/AAA contrast (`>= 7.0:1` primary text, `>= 4.5:1` secondary, accent, math ghost, and danger tokens against `bg_canvas`) across every theme, OLED Black, and High Contrast combination. |
| `REQ-THM-003` | GTK4 CSS | Generate valid GTK4 / libadwaita CSS defining `@define-color` tokens, editor typography, and animation transitions (emitting `transition: none` when `animate = false`). |
| `REQ-EMACS-001` | Emacs Bridge | Provide opt-in live (default off) and one-shot (`scratch emacs-inject`) injection into a running Emacs daemon's `*scratch*` buffer configured via `[emacs]` (`inject_scratch`, `socket_name`) and `SCRATCHBUF_EMACS_*`, invoking `emacsclient` strictly via `fork` + `execvp` (never `system()`/`popen()`) and loading the persisted buffer file verbatim without ever evaluating buffer text as Emacs Lisp. |
| `REQ-PKG-001` | Packaging | Provide `CMakeLists.txt` + `Makefile` Standard Project Contract (`all`, `build`, `test`, `sanitize`, `lint`, `man-lint`, `install`, `uninstall`, `clean`) with `PREFIX` and `DESTDIR` staging. |
| `REQ-PKG-002` | Desktop/AUR | Ship bespoke Emacs `;;` SVG scalable & symbolic icons (zero asterisk), validated Freedesktop `.desktop` entry, `systemd --user` service unit, `groff`-clean `scratch(1)` manual page, and Arch Linux AUR packaging (`packaging/aur/PKGBUILD` + `.SRCINFO` verified via `makepkg`). |

## 3. Non-Functional & Engineering Constraints

| ID | Constraint |
| :--- | :--- |
| `REQ-ENG-001` | Strict ISO C17 (`-std=c17`, `-D_POSIX_C_SOURCE=200809L`) with zero Python scripts or tooling. |
| `REQ-ENG-002` | NASA/JPL Power of 10 conformance: no `goto`, no recursion, provably bounded loops, functions `<= 60` lines, `>= 2` side-effect-free `assert()` checks per function, zero compiler warnings (`-Werror`), zero `clang-tidy` warnings (`WarningsAsErrors: '*'`), clean ASan + UBSan execution. |
| `REQ-ENG-003` | Zero placeholders, stubs, or production mocks; all unit tests deterministic and offline-capable. |
