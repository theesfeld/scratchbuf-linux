# *scratch* (`scratchbuf-linux`)

A native Linux companion to [scratchbuf for iOS & iPadOS](https://github.com/theesfeld/scratchbuf-ios) — a persistent Emacs `*scratch*` buffer built in strict C17 with GTK4, libadwaita, shared Rust inline-math/Markdown/Org analysis (`libscratchbuf_core`), and encrypted local peer-to-peer ScratchSync (`libscratchbuf_sync`).

[![CI](https://github.com/theesfeld/scratchbuf-linux/actions/workflows/ci.yml/badge.svg)](https://github.com/theesfeld/scratchbuf-linux/actions/workflows/ci.yml)
[![C17](https://img.shields.io/badge/C-17%20NASA%20P10-555555)](docs/SDD.md)
[![GTK4 + libadwaita](https://img.shields.io/badge/UI-GTK4%20%2B%20libadwaita-4A86CF)](docs/SDD.md)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)

---

## Features

- **One persistent buffer**: opens directly into your scratch buffer with automatic atomic saving, searchable archive snapshots, and attachment storage under `$XDG_DATA_HOME/scratchbuf/`.
- **Dropdown or window mode**: summon from anywhere with `<Super><Shift>s` (XDG Desktop Portal GlobalShortcuts / Wayland / X11), dismiss with `Escape`, or run as a background `systemd --user` daemon (`scratch --daemon`).
- **Inline `=` math & formatting**: powered by the shared Rust `libscratchbuf_core` static library — live ghost math evaluations (`200 + 15%=`, `0xff to bin=`, `60 mph to km/h=`), mutually exclusive `None` / `Markdown` / `Org-Mode` styling, interactive checkboxes, and unified heading folding.
- **WCAG 2.2 AA curated themes**: exact parity with iOS `ScratchbufTheme` (`auto`, `daylight`, `tokyo-night`, `gruvbox`, `nord`), optional pure `#000000` `oled_black` mode, and automatic Light/Dark/High-Contrast support.
- **ScratchSync (optional, off by default)**: encrypted local peer-to-peer synchronization with iOS and other Linux devices over LAN (Avahi mDNS + Noise_IK via `snow 0.10.3`) and optional Bluetooth fallback, using zero cloud servers or accounts.

## Build & Install

### Dependencies

- C17 compiler (`gcc` or `clang`), `cmake >= 3.20`, `pkg-config`, `groff`
- Development headers: `gtk4`, `libadwaita-1`, `gio-2.0`, `avahi-client`
- Optional static analysis: `clang-tidy`
- Shared Rust workspace (`SCRATCHBUF_CORE_DIR`, defaults to `../scratchbuf-ios/Core`) with `cargo` when building the full GUI binary

### Standard Project Contract Targets

```sh
make build                              # Release build (-O2, strict -Werror)
make test                               # Deterministic offline unit tests (ctest)
make sanitize                           # Debug build + tests under ASan & UBSan
make lint                               # clang-tidy static analysis (WarningsAsErrors)
make man-lint                           # groff -ww -z -man docs/scratch.1
make install                            # Install to PREFIX (default ~/.local)
DESTDIR=/tmp/stage PREFIX=/usr make install  # Staged Linux packaging install
make uninstall                          # Remove installed files
make clean                              # Remove build artifacts
```

Enable the optional user daemon after installation:

```sh
systemctl --user daemon-reload
systemctl --user enable --now scratchbuf.service
```

## XDG Base Directory & Strict INI Configuration

Scratchbuf strictly implements the [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/) and ignores relative paths in `XDG_*` environment variables.

### Configuration Precedence (lowest to highest)

1. Compiled-in defaults
2. `$XDG_CONFIG_DIRS/scratchbuf/config.ini` (default `/etc/xdg`, rightmost entry applied first)
3. `$XDG_CONFIG_HOME/scratchbuf/config.ini` (default `~/.config/scratchbuf/config.ini`)
4. `SCRATCHBUF_*` environment variables
5. `--config <path>` CLI argument
6. Explicit CLI flags

Generate a documented configuration file with:

```sh
scratch --init-config          # Refuses to overwrite an existing file
scratch --init-config --force  # Atomically replaces an existing file
```

### Runtime & Data Paths

| Purpose | Path | Mode |
| :--- | :--- | :--- |
| User configuration | `$XDG_CONFIG_HOME/scratchbuf/config.ini` | `0600` |
| Persistent buffer | `$XDG_DATA_HOME/scratchbuf/scratch.{md,org,txt}` | `0600` |
| Attachments & archives | `$XDG_DATA_HOME/scratchbuf/{attachments,archives}/` | `0700` |
| ScratchSync identity & peers | `$XDG_DATA_HOME/scratchbuf/{identity.key,peers.json}` | `0600` |
| Window geometry & logs | `$XDG_STATE_HOME/scratchbuf/window.ini` | `0700` |
| Cache directory | `$XDG_CACHE_HOME/scratchbuf/` | `0700` |
| Single-instance control socket | `$XDG_RUNTIME_DIR/scratchbuf/control.sock` (fallback `$XDG_STATE_HOME/scratchbuf/run/control.sock`, never `/tmp`) | `0700` / `0600` |

See [`config/config.ini.example`](config/config.ini.example) and `man 1 scratch` for every section, key, type, default, and validated range.

## CLI Usage & Exit Codes

```text
scratch [OPTIONS]
  -h, --help             Show usage and exit
  -V, --version          Print version and exit
  -v, --verbose          Enable diagnostic logging on stderr
  -c, --config PATH      Load explicit Strict INI configuration file
      --init-config      Write default config.ini to $XDG_CONFIG_HOME/scratchbuf/
      --force            Allow --init-config to overwrite an existing file
      --daemon           Run resident background daemon (start hidden)
      --toggle           Toggle running Scratchbuf window visibility via control socket
      --append TEXT      Append text to the persistent scratch buffer
      --print            Print current scratch buffer contents to stdout
      --sync-now         Trigger an immediate ScratchSync pass
```

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | Runtime or I/O failure |
| `2` | Invalid CLI usage or Strict INI configuration validation error |
| `3` | Target file already exists (`--init-config` without `--force`) |

## Documentation

- [Software Requirements Specification (SRS)](docs/SRS.md)
- [Software Design Description (SDD)](docs/SDD.md)
- [Verification & Validation Matrix](docs/VERIFICATION.md)
- [Manual Page (`scratch(1)`)](docs/scratch.1)
- [Changelog](CHANGELOG.md)

## License

`Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net>`

Licensed under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`).
