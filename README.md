<div align="center">

<img src="assets/net.theesfeld.scratchbuf.svg" alt="scratchbuf app icon" width="112" />

# *scratch* (`scratchbuf-linux`)

a persistent Emacs `*scratch*` buffer for Linux — GTK4/libadwaita + Unix CLI

[![CI](https://github.com/theesfeld/scratchbuf-linux/actions/workflows/ci.yml/badge.svg)](https://github.com/theesfeld/scratchbuf-linux/actions/workflows/ci.yml)
[![C17](https://img.shields.io/badge/C-17%20NASA%20P10-555555)](docs/SDD.md)
[![GTK4 + libadwaita](https://img.shields.io/badge/UI-GTK4%20%2B%20libadwaita-4A86CF)](docs/SDD.md)
[![AUR](https://img.shields.io/badge/AUR-scratchbuf-1793D1?logo=archlinux&logoColor=white)](packaging/aur/PKGBUILD)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](https://github.com/the-shop/mitnc/blob/main/LICENSE)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-theesfeld-FFDD00?logo=buymeacoffee&logoColor=111111)](https://buymeacoffee.com/theesfeld)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-theesfeld-ea4aaa?logo=githubsponsors&logoColor=white)](https://github.com/sponsors/theesfeld)

[theesfeld.net](https://theesfeld.net)

</div>

---

i wanted an Emacs `*scratch*` buffer on Linux that never forgets what i wrote, pops down from the taskbar with one shortcut, and acts like a normal Unix citizen in the terminal (`scratch | grep`, `echo "note" | scratch`). no folders, no tabs, no titles, no "create new note" button — you open it and you're right where you left off.

**works 100% standalone on Linux** — zero accounts, zero cloud servers, zero tracking, free forever. and if you also use an iPhone or iPad, it **pairs natively with the companion `*scratch*` app for iOS & iPadOS** ([`theesfeld/scratchbuf-ios`](https://github.com/theesfeld/scratchbuf-ios) · [theesfeld.net](https://theesfeld.net)) over encrypted zero-server peer-to-peer sync (LAN mDNS, direct Tailscale / WireGuard / IPv6 endpoints, and opt-in Bluetooth LE L2CAP).

## what it does

- **one persistent buffer**: saves atomically under `$XDG_DATA_HOME/scratchbuf/`, remembers your window state, and keeps searchable archive snapshots plus local attachments.
- **dropdown or regular window**: anchor as a taskbar dropdown (`gtk4-layer-shell` on wlroots Wayland compositors like Hyprland, Sway, and COSMIC) or run as a normal tray window; toggle globally with `<Super><Shift>s`, dismiss with `Escape`, or keep resident with `systemd --user`.
- **first-class Unix CLI**: pipe straight into or out of your buffer (`echo "note" | scratch`, `scratch | grep TODO`), run inline math from the shell (`scratch --math "100 km to mi"`), or filter matching lines (`scratch --occur`).
- **inline `=` math & formatting**: powered by the shared Rust `libscratchbuf_core` engine — live ghost answers after `=` (`5+5=`, `200 + 15%=`, `0xff to bin=`, `60 mph to km/h=`), mutually exclusive `None` / `Markdown` / `Org-Mode` styling, interactive checkboxes, and unified `#` / `*` heading folding.
- **WCAG 2.2 AA themes**: exact parity with the iOS app (`auto`, `daylight`, `tokyo-night`, `gruvbox`, `nord`), optional `#000000` `oled_black` mode, and automatic Light / Dark / High-Contrast switching.
- **optional Emacs `*scratch*` injection**: mirror your scratch buffer straight into a running Emacs daemon's `*scratch*` buffer via `emacsclient`, without ever evaluating buffer text as Lisp.
- **optional zero-server P2P sync (off by default)**: pair devices with a terminal QR code and 6-word SAS check (`Noise_XXpsk3` + `Noise_IKpsk2`) over LAN (Avahi mDNS), direct TCP/IPv6 endpoints (Tailscale, WireGuard, LAN), or opt-in Bluetooth LE L2CAP.

## install

### Arch Linux (AUR)

with an AUR helper:

```sh
yay -S scratchbuf
# or
paru -S scratchbuf
```

or build manually from the included [`packaging/aur/PKGBUILD`](packaging/aur/PKGBUILD):

```sh
cd packaging/aur
makepkg -si
```

optional runtime packages on Arch:

- `gtk4-layer-shell` — native taskbar dropdown anchoring on wlroots Wayland compositors (Hyprland, Sway, COSMIC)
- `bluez` — opt-in Bluetooth LE L2CAP proximity sync
- `emacs` — opt-in live injection into the Emacs `*scratch*` buffer

### build from source

dependencies:

- C17 compiler (`gcc` or `clang`), `cmake >= 3.20`, `pkg-config`, `groff`
- dev packages: `gtk4`, `libadwaita-1`, `gio-2.0`, `avahi-client`
- Rust toolchain (`cargo`) + shared core checkout (`SCRATCHBUF_CORE_DIR`, defaults to `../scratchbuf-ios/Core`)
- optional: `clang-tidy` for `make lint`

```sh
make build                              # Release build (-O2, strict -Werror)
make test                               # Offline unit tests (ctest)
make sanitize                           # Debug build + tests under ASan & UBSan
make lint                               # clang-tidy static analysis (WarningsAsErrors)
make man-lint                           # groff -ww -z -man docs/scratch.1
make install                            # Install to PREFIX (default ~/.local)
DESTDIR=/tmp/stage PREFIX=/usr make install  # Staged install for packagers
make uninstall                          # Remove installed files
make clean                              # Remove build artifacts
```

enable the optional background daemon so your global shortcut and tray icon are always ready:

```sh
systemctl --user daemon-reload
systemctl --user enable --now scratchbuf.service
```

## Emacs `*scratch*` injection (optional)

if you live in Emacs, Scratchbuf can push your buffer straight into your running Emacs daemon's `*scratch*` buffer whenever it changes (or on demand from the terminal).

turn it on in **Settings → Behavior → Inject into Emacs `*scratch*`**, or in `$XDG_CONFIG_HOME/scratchbuf/config.ini`:

```ini
[emacs]
inject_scratch = true
# Optional: target a named Emacs server socket (emacsclient -s <name>)
# socket_name = default
```

or trigger a one-shot push anytime from the CLI:

```sh
scratch emacs-inject
```

**safety note**: Scratchbuf spawns `emacsclient` directly via `fork` + `execvp` (never a shell) and tells Emacs to read the saved buffer file from disk (`insert-file-contents`) — your scratch text is **never** interpolated into or evaluated as Emacs Lisp.

if you also want edits you make inside Emacs `*scratch*` to mirror back to Scratchbuf automatically, drop this 6-line snippet into your `init.el` (change `scratch.md` to `scratch.org` or `scratch.txt` if you use Org or Plain Text mode):

```elisp
(run-with-idle-timer 2 t (lambda ()
  (when-let ((buf (get-buffer "*scratch*")))
    (with-current-buffer buf
      (when (buffer-modified-p)
        (write-region (point-min) (point-max) "~/.local/share/scratchbuf/scratch.md" nil 'silent)
        (set-buffer-modified-p nil))))))
```

## CLI & Unix pipelines

when called with no arguments, `scratch` adapts to whether stdin/stdout is a TTY:

```sh
# Pipe buffer contents out
scratch | grep -i TODO
scratch cat

# Pipe text into the buffer (or prepend with today's date heading)
echo "Remember to verify release checksums" | scratch
git log -1 --oneline | scratch --prepend --daily-divider

# Interactive toggle / show / hide
scratch toggle
scratch show
scratch hide

# Inline math & occur filtering from the shell
scratch --math "100 km to mi"
scratch --math "(19.99 * 3) * 1.0825"
scratch --occur "release"

# Push buffer into a running Emacs *scratch* buffer
scratch emacs-inject

# Zero-server P2P sync (LAN mDNS, Tailscale/WireGuard/IPv6, BLE)
scratch pair
scratch pair --ascii "scratchsync://pair/v1?..."
scratch peers --add-endpoint <peer_id> 100.64.0.12:47291
scratch status --json
scratch sync
```

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | Runtime, IPC, math, pairing, Emacs injection, or I/O error |
| `2` | Invalid CLI usage or Strict INI configuration validation error |
| `3` | Target file already exists (`--init-config` without `--force`) |

see `man 1 scratch` for every subcommand, flag, and `SCRATCHBUF_*` environment variable.

## configuration & XDG paths

Scratchbuf follows the [XDG Base Directory Specification](https://specifications.freedesktop.org/basedir-spec/latest/) strictly (relative paths in `XDG_*` variables are ignored).

precedence (lowest to highest):

1. compiled-in defaults
2. `$XDG_CONFIG_DIRS/scratchbuf/config.ini` (default `/etc/xdg`, rightmost first)
3. `$XDG_CONFIG_HOME/scratchbuf/config.ini` (default `~/.config/scratchbuf/config.ini`)
4. `SCRATCHBUF_*` environment variables
5. `--config <path>` CLI argument
6. explicit CLI flags

generate a documented Strict INI config file with:

```sh
scratch --init-config          # refuses to overwrite an existing file
scratch --init-config --force  # atomically replaces an existing file
```

| Purpose | Path | Mode |
| :--- | :--- | :---: |
| User configuration | `$XDG_CONFIG_HOME/scratchbuf/config.ini` | `0600` |
| Persistent buffer | `$XDG_DATA_HOME/scratchbuf/scratch.{md,org,txt}` | `0600` |
| Attachments & archives | `$XDG_DATA_HOME/scratchbuf/{attachments,archives}/` | `0700` |
| ScratchSync identity & peers | `$XDG_DATA_HOME/scratchbuf/{identity.key,peers.json}` | `0600` |
| Window geometry & logs | `$XDG_STATE_HOME/scratchbuf/window.ini` | `0700` |
| Cache directory | `$XDG_CACHE_HOME/scratchbuf/` | `0700` |
| Single-instance control socket | `$XDG_RUNTIME_DIR/scratchbuf/control.sock` (fallback `$XDG_STATE_HOME/scratchbuf/run/control.sock`, never `/tmp`) | `0700` / `0600` |

see [`config/config.ini.example`](config/config.ini.example) for every section (`[theme]`, `[window]`, `[editor]`, `[hotkey]`, `[sync]`, `[emacs]`), key, default, and valid range.

## companion apps & support

- **website**: [theesfeld.net](https://theesfeld.net)
- **companion iOS & iPadOS app**: [`theesfeld/scratchbuf-ios`](https://github.com/theesfeld/scratchbuf-ios)
- **support development**: [Buy Me a Coffee (`theesfeld`)](https://buymeacoffee.com/theesfeld) · [GitHub Sponsors (`theesfeld`)](https://github.com/sponsors/theesfeld)

## docs

- [SRS](docs/SRS.md) · [SDD](docs/SDD.md) · [verification](docs/VERIFICATION.md) · [man page (`scratch(1)`)](docs/scratch.1) · [changelog](CHANGELOG.md)

## license

`Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net>`

source-available under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`, see [the-shop/mitnc](https://github.com/the-shop/mitnc)).
