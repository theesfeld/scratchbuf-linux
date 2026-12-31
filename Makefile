# SPDX-License-Identifier: LicenseRef-MITNC-1.0
# Copyright (c) 2026 TJ Theesfeld <william@theesfeld.net>

PREFIX              ?= $(HOME)/.local
DESTDIR             ?=
BUILD_DIR           ?= build
SAN_DIR             ?= build-sanitize
BUILD_TYPE          ?= Release
SCRATCHBUF_CORE_DIR ?= ../scratchbuf-ios/Core

.PHONY: all build test sanitize lint man-lint install uninstall clean

all: build

build:
	cmake -S . -B $(BUILD_DIR) \
		-DCMAKE_BUILD_TYPE=$(BUILD_TYPE) \
		-DCMAKE_INSTALL_PREFIX=$(PREFIX) \
		-DSCRATCHBUF_CORE_DIR=$(SCRATCHBUF_CORE_DIR)
	cmake --build $(BUILD_DIR) --parallel

test: build
	ctest --test-dir $(BUILD_DIR) --output-on-failure

sanitize:
	cmake -S . -B $(SAN_DIR) \
		-DCMAKE_BUILD_TYPE=Debug \
		-DENABLE_SANITIZERS=ON \
		-DSCRATCHBUF_CORE_DIR=$(SCRATCHBUF_CORE_DIR)
	cmake --build $(SAN_DIR) --parallel
	ctest --test-dir $(SAN_DIR) --output-on-failure

lint: build
	clang-tidy -p $(BUILD_DIR) src/*.c

man-lint:
	groff -ww -z -man docs/scratch.1

install: build
	DESTDIR=$(DESTDIR) cmake --install $(BUILD_DIR) --prefix $(PREFIX)

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/scratch
	rm -f $(DESTDIR)$(PREFIX)/share/man/man1/scratch.1
	rm -f $(DESTDIR)$(PREFIX)/share/applications/net.theesfeld.scratchbuf.desktop
	rm -f $(DESTDIR)$(PREFIX)/share/icons/hicolor/scalable/apps/net.theesfeld.scratchbuf.svg
	rm -f $(DESTDIR)$(PREFIX)/share/icons/hicolor/symbolic/apps/net.theesfeld.scratchbuf-symbolic.svg
	rm -f $(DESTDIR)$(PREFIX)/lib/systemd/user/scratchbuf.service
	rm -f $(DESTDIR)$(PREFIX)/share/systemd/user/scratchbuf.service
	rm -rf $(DESTDIR)$(PREFIX)/share/scratchbuf
	rm -rf $(DESTDIR)$(PREFIX)/share/doc/scratchbuf

clean:
	rm -rf $(BUILD_DIR) $(SAN_DIR)
