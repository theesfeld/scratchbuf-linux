# Verification & Validation Matrix — `scratchbuf-linux`

- **Document ID**: `SBL-VV-001`
- **Version**: `1.1.0`
- **Standard**: NASA NPR 7150.2
- **License**: `LicenseRef-MITNC-1.0`

---

## 1. Requirement Traceability Matrix

| Requirement | Verification Method | Test / Tool Reference | Status |
| :--- | :--- | :--- | :--- |
| `REQ-XDG-001` | Automated Test | `tests/test_config_xdg.c::test_xdg_defaults_and_relative_ignored` | Verified |
| `REQ-XDG-002` | Automated Test | `tests/test_config_xdg.c::test_xdg_defaults_and_relative_ignored` | Verified |
| `REQ-XDG-003` | Automated Test | `tests/test_config_xdg.c::test_xdg_defaults_and_relative_ignored`, `test_xdg_dirs_runtime_and_init_config` | Verified |
| `REQ-XDG-004` | Automated Test | `tests/test_config_xdg.c::test_xdg_dirs_runtime_and_init_config` | Verified |
| `REQ-XDG-005` | Automated Test | `tests/test_config_xdg.c::test_xdg_dirs_runtime_and_init_config` | Verified |
| `REQ-CFG-001` | Automated Test | `tests/test_config_xdg.c::test_config_strict_parsing_and_errors` | Verified |
| `REQ-CFG-002` | Automated Test | `tests/test_config_xdg.c::test_config_rejects_invalid_inputs` | Verified |
| `REQ-CFG-003` | Automated Test | `tests/test_config_xdg.c::test_config_layered_precedence` | Verified |
| `REQ-CFG-004` | Automated Test | `tests/test_config_xdg.c::test_config_strict_parsing_and_errors` | Verified |
| `REQ-THM-001` | Automated Test | `tests/test_config_xdg.c::test_themes_wcag_and_css` | Verified |
| `REQ-THM-002` | Automated Test | `tests/test_config_xdg.c::test_themes_wcag_and_css` (WCAG 2.2 luminance math) | Verified |
| `REQ-THM-003` | Automated Test | `tests/test_config_xdg.c::test_themes_wcag_and_css` | Verified |
| `REQ-EMACS-001` | Automated Test | `emacs_bridge_tests` (`tests/test_emacs_bridge.c` — safe `fork`+`execvp` `emacsclient` invocation, path escaping, zero Lisp eval of buffer text) | Verified |
| `REQ-PKG-001` | Build & Stage Check | `make test`, `make sanitize`, `DESTDIR=/tmp/stage make install` | Verified |
| `REQ-PKG-002` | Static & Package Validation | `make man-lint` (`groff -ww -z -man docs/scratch.1`), `desktop-file-validate`, `bash -n packaging/aur/PKGBUILD`, `makepkg --printsrcinfo` | Verified |
| `REQ-ENG-001` | Compiler Gate | `-std=c17 -D_POSIX_C_SOURCE=200809L` (GCC & Clang) | Verified |
| `REQ-ENG-002` | Static & Dynamic Analysis | `make lint` (`clang-tidy` `WarningsAsErrors: '*'`), `make sanitize` (ASan + UBSan), `agy-harness audit .` | Verified |
| `REQ-ENG-003` | Code Audit | `agy-harness audit .` zero-placeholder/zero-mock verification | Verified |

## 2. Standard Verification Commands

```sh
make test
make sanitize
make lint
make man-lint
desktop-file-validate data/net.theesfeld.scratchbuf.desktop
bash -n packaging/aur/PKGBUILD
(cd packaging/aur && makepkg --printsrcinfo > /dev/null)
DESTDIR=/tmp/scratchbuf-stage PREFIX=/usr/local make install
agy-harness audit .
```
