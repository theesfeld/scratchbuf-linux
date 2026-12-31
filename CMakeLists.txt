# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net>

cmake_minimum_required(VERSION 3.20)
project(scratchbuf
    VERSION 1.2.0
    DESCRIPTION "Persistent Emacs *scratch* buffer for Linux with inline math, Markdown, Org-mode, and P2P sync"
    LANGUAGES C
)

include(GNUInstallDirs)
include(CTest)

option(ENABLE_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
set(SCRATCHBUF_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../scratchbuf-ios/Core"
    CACHE PATH "Path to shared Rust Core workspace containing scratchbuf-core and scratchbuf-sync")
set(SCRATCHBUF_CORE_LIB "" CACHE FILEPATH "Optional prebuilt libscratchbuf_core.a override")
set(SCRATCHBUF_SYNC_LIB "" CACHE FILEPATH "Optional prebuilt libscratchbuf_sync.a override")

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(STRICT_C_FLAGS
    -D_POSIX_C_SOURCE=200809L
    -Wall
    -Wextra
    -Wpedantic
    -Werror
    -Wshadow
    -Wconversion
    -Wstrict-prototypes
    -Wmissing-prototypes
    -Wformat=2
    -Wnull-dereference
    -Wundef
    -Wcast-qual
)

if(ENABLE_SANITIZERS)
    list(APPEND STRICT_C_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer -g)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(GTK4 REQUIRED IMPORTED_TARGET gtk4)
pkg_check_modules(LIBADWAITA REQUIRED IMPORTED_TARGET libadwaita-1)
pkg_check_modules(GIO REQUIRED IMPORTED_TARGET gio-2.0)
pkg_check_modules(GIO_UNIX REQUIRED IMPORTED_TARGET gio-unix-2.0)
pkg_check_modules(AVAHI REQUIRED IMPORTED_TARGET avahi-client)

# Shared Rust scratchbuf-core static library
set(_SCRATCHBUF_CORE_ARCHIVE "")
if(SCRATCHBUF_CORE_LIB AND EXISTS "${SCRATCHBUF_CORE_LIB}")
    set(_SCRATCHBUF_CORE_ARCHIVE "${SCRATCHBUF_CORE_LIB}")
elseif(EXISTS "${SCRATCHBUF_CORE_DIR}/scratchbuf-core/Cargo.toml")
    set(_SCRATCHBUF_CORE_ARCHIVE "${SCRATCHBUF_CORE_DIR}/scratchbuf-core/target/release/libscratchbuf_core.a")
    add_custom_command(
        OUTPUT "${_SCRATCHBUF_CORE_ARCHIVE}"
        COMMAND cargo build --release --manifest-path "${SCRATCHBUF_CORE_DIR}/scratchbuf-core/Cargo.toml"
        WORKING_DIRECTORY "${SCRATCHBUF_CORE_DIR}/scratchbuf-core"
        COMMENT "Building Rust libscratchbuf_core.a"
    )
    add_custom_target(rust_scratchbuf_core DEPENDS "${_SCRATCHBUF_CORE_ARCHIVE}")
endif()

# Shared Rust scratchbuf-sync static library
set(_SCRATCHBUF_SYNC_ARCHIVE "")
if(SCRATCHBUF_SYNC_LIB AND EXISTS "${SCRATCHBUF_SYNC_LIB}")
    set(_SCRATCHBUF_SYNC_ARCHIVE "${SCRATCHBUF_SYNC_LIB}")
elseif(EXISTS "${SCRATCHBUF_CORE_DIR}/scratchbuf-sync/Cargo.toml")
    set(_SCRATCHBUF_SYNC_ARCHIVE "${SCRATCHBUF_CORE_DIR}/scratchbuf-sync/target/release/libscratchbuf_sync.a")
    add_custom_command(
        OUTPUT "${_SCRATCHBUF_SYNC_ARCHIVE}"
        COMMAND cargo build --release --manifest-path "${SCRATCHBUF_CORE_DIR}/scratchbuf-sync/Cargo.toml"
        WORKING_DIRECTORY "${SCRATCHBUF_CORE_DIR}/scratchbuf-sync"
        COMMENT "Building Rust libscratchbuf_sync.a"
    )
    add_custom_target(rust_scratchbuf_sync DEPENDS "${_SCRATCHBUF_SYNC_ARCHIVE}")
endif()

# Foundation library (XDG Base Directory Spec, Strict INI Config, WCAG 2.2 AA Themes)
add_library(scratch_foundation STATIC
    src/xdg.c
    src/config.c
    src/themes.c
)
target_include_directories(scratch_foundation PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_options(scratch_foundation PRIVATE ${STRICT_C_FLAGS})
target_link_libraries(scratch_foundation PUBLIC m)
if(ENABLE_SANITIZERS)
    target_link_options(scratch_foundation PUBLIC -fsanitize=address,undefined)
endif()

# Core I/O & Engine Bridge library (Atomic Storage, control.sock IPC, SBW1 Core Bridge)
set_source_files_properties(src/ipc.c PROPERTIES COMPILE_DEFINITIONS _GNU_SOURCE)
add_library(scratch_core_io STATIC
    src/storage.c
    src/ipc.c
    src/core_bridge.c
    src/emacs_bridge.c
)
target_include_directories(scratch_core_io PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_include_directories(scratch_core_io SYSTEM PUBLIC "${SCRATCHBUF_CORE_DIR}/scratchbuf-core/include")
target_compile_options(scratch_core_io PRIVATE ${STRICT_C_FLAGS})
target_link_libraries(scratch_core_io PUBLIC
    scratch_foundation
    PkgConfig::GIO
    PkgConfig::GIO_UNIX
    pthread
    dl
    m
)
if(_SCRATCHBUF_CORE_ARCHIVE)
    if(TARGET rust_scratchbuf_core)
        add_dependencies(scratch_core_io rust_scratchbuf_core)
    endif()
    target_link_libraries(scratch_core_io PUBLIC "${_SCRATCHBUF_CORE_ARCHIVE}")
endif()

# Peer Sync library (Peer Store, Noise XXpsk3/IKpsk2, Avahi + RFC 6762 mDNS, BlueZ BLE L2CAP)
set_source_files_properties(src/peer_store.c src/mdns_fallback.c src/sync_net.c src/ble_sync.c
    PROPERTIES COMPILE_DEFINITIONS _DEFAULT_SOURCE)
add_library(scratch_sync STATIC
    src/peer_store.c
    src/mdns_fallback.c
    src/ble_sync.c
    src/sync_net.c
)
target_include_directories(scratch_sync PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_include_directories(scratch_sync SYSTEM PUBLIC "${SCRATCHBUF_CORE_DIR}/scratchbuf-sync/include")
target_compile_options(scratch_sync PRIVATE ${STRICT_C_FLAGS})
target_link_libraries(scratch_sync PUBLIC
    scratch_core_io
    PkgConfig::GIO
    PkgConfig::GIO_UNIX
    PkgConfig::AVAHI
    pthread
    dl
    m
)
if(_SCRATCHBUF_SYNC_ARCHIVE)
    if(TARGET rust_scratchbuf_sync)
        add_dependencies(scratch_sync rust_scratchbuf_sync)
    endif()
    target_link_libraries(scratch_sync PUBLIC "${_SCRATCHBUF_SYNC_ARCHIVE}")
endif()

# Desktop Integration library (GDBus SNI Tray + DBusMenu, Portal/X11 Hotkey, Layer-Shell Loader)
add_library(scratch_desktop STATIC
    src/tray.c
    src/hotkey.c
    src/window_platform.c
)
target_include_directories(scratch_desktop PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_options(scratch_desktop PRIVATE ${STRICT_C_FLAGS})
target_link_libraries(scratch_desktop PUBLIC
    scratch_foundation
    PkgConfig::GTK4
    PkgConfig::GIO
    PkgConfig::GIO_UNIX
    dl
    pthread
    m
)

# CLI parser & command runner library
add_library(scratch_cli STATIC
    src/cli.c
)
target_include_directories(scratch_cli PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_include_directories(scratch_cli SYSTEM PUBLIC
    "${SCRATCHBUF_CORE_DIR}/scratchbuf-core/include"
    "${SCRATCHBUF_CORE_DIR}/scratchbuf-sync/include"
)
target_compile_options(scratch_cli PRIVATE ${STRICT_C_FLAGS})
target_link_libraries(scratch_cli PUBLIC
    scratch_sync
    scratch_core_io
    scratch_foundation
    pthread
    dl
    m
)

# Full native Linux GUI + CLI binary
add_executable(scratch
    src/ui_editor.c
    src/ui_settings.c
    src/ui_app.c
    src/main.c
)
target_compile_options(scratch PRIVATE ${STRICT_C_FLAGS})
target_include_directories(scratch PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_include_directories(scratch SYSTEM PRIVATE
    "${SCRATCHBUF_CORE_DIR}/scratchbuf-core/include"
    "${SCRATCHBUF_CORE_DIR}/scratchbuf-sync/include"
)
target_link_libraries(scratch PRIVATE
    scratch_cli
    scratch_sync
    scratch_desktop
    scratch_core_io
    scratch_foundation
    PkgConfig::GTK4
    PkgConfig::LIBADWAITA
    PkgConfig::GIO
    PkgConfig::GIO_UNIX
    PkgConfig::AVAHI
    dl
    pthread
    m
)

install(TARGETS scratch RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")

if(BUILD_TESTING)
    add_executable(test_config_xdg tests/test_config_xdg.c)
    target_compile_options(test_config_xdg PRIVATE ${STRICT_C_FLAGS} -UNDEBUG)
    target_compile_definitions(test_config_xdg PRIVATE
        SCRATCHBUF_EXAMPLE_CONFIG="${CMAKE_CURRENT_SOURCE_DIR}/config/config.ini.example"
    )
    target_link_libraries(test_config_xdg PRIVATE scratch_foundation)
    add_test(NAME config_xdg_tests COMMAND test_config_xdg)

    add_executable(test_storage_ipc tests/test_storage_ipc.c)
    target_compile_options(test_storage_ipc PRIVATE ${STRICT_C_FLAGS} -UNDEBUG)
    target_link_libraries(test_storage_ipc PRIVATE scratch_core_io scratch_desktop)
    add_test(NAME storage_ipc_tests COMMAND test_storage_ipc)

    add_executable(test_sync_loopback tests/test_sync_loopback.c)
    target_compile_options(test_sync_loopback PRIVATE ${STRICT_C_FLAGS} -UNDEBUG)
    target_link_libraries(test_sync_loopback PRIVATE scratch_sync scratch_core_io)
    add_test(NAME sync_loopback_tests COMMAND test_sync_loopback)

    add_executable(test_cli tests/test_cli.c)
    target_compile_options(test_cli PRIVATE ${STRICT_C_FLAGS} -UNDEBUG)
    target_link_libraries(test_cli PRIVATE scratch_cli scratch_sync scratch_core_io)
    add_test(NAME cli_tests COMMAND test_cli)

    add_executable(test_emacs_bridge tests/test_emacs_bridge.c)
    target_compile_options(test_emacs_bridge PRIVATE ${STRICT_C_FLAGS} -UNDEBUG)
    target_link_libraries(test_emacs_bridge PRIVATE scratch_core_io)
    add_test(NAME emacs_bridge_tests COMMAND test_emacs_bridge)
endif()

# Standard FHS / Freedesktop / systemd install layout (supports PREFIX and DESTDIR)
install(FILES docs/scratch.1
    DESTINATION "${CMAKE_INSTALL_MANDIR}/man1"
)
install(FILES data/net.theesfeld.scratchbuf.desktop
    DESTINATION "${CMAKE_INSTALL_DATADIR}/applications"
)
install(FILES assets/net.theesfeld.scratchbuf.svg
    DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps"
)
install(FILES assets/net.theesfeld.scratchbuf-symbolic.svg
    DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/symbolic/apps"
)
install(FILES config/config.ini.example
    DESTINATION "${CMAKE_INSTALL_DATADIR}/scratchbuf"
)
install(FILES README.md LICENSE CHANGELOG.md
    DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/scratchbuf"
)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/data/scratchbuf.service.in"
    "${CMAKE_CURRENT_BINARY_DIR}/scratchbuf.service"
    @ONLY
)
set(SCRATCH_SYSTEMD_USER_UNIT_DIR ""
    CACHE STRING "Optional override for systemd --user service unit install directory")
if(SCRATCH_SYSTEMD_USER_UNIT_DIR STREQUAL "")
    if(CMAKE_INSTALL_PREFIX MATCHES "^/usr(/|$)")
        set(_SCRATCH_SYSTEMD_DIR "lib/systemd/user")
    else()
        set(_SCRATCH_SYSTEMD_DIR "${CMAKE_INSTALL_DATADIR}/systemd/user")
    endif()
else()
    set(_SCRATCH_SYSTEMD_DIR "${SCRATCH_SYSTEMD_USER_UNIT_DIR}")
endif()
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/scratchbuf.service"
    DESTINATION "${_SCRATCH_SYSTEMD_DIR}"
)
