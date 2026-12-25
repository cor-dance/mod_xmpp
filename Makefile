# Copyright (C) 2026 Arc Riley
# SPDX-License-Identifier: AGPL-3.0-or-later

APXS ?= $(shell command -v apxs 2>/dev/null || command -v apxs2 2>/dev/null || echo apxs)
CC ?= gcc
CARGO ?= cargo

HTTPD_INC := $(shell $(APXS) -q INCLUDEDIR)
APR_INC   := $(shell apr-1-config --includes)
APU_INC   := $(shell apu-1-config --includes)
MODULES_DIR := $(shell $(APXS) -q LIBEXECDIR)

STATICLIB := target/release/libmod_xmpp.a
OUTPUT_SO := target/release/mod_xmpp.so

.PHONY: all clean install test

all: $(OUTPUT_SO)

$(STATICLIB): Cargo.toml Cargo.lock $(wildcard src/*.rs)
	$(CARGO) build --release --features apache

$(OUTPUT_SO): $(STATICLIB) csrc/mod_xmpp_shim.c
	$(CC) -shared -fPIC -O2 -D_REENTRANT -D_GNU_SOURCE \
		-I$(HTTPD_INC) $(APR_INC) $(APU_INC) \
		-Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers \
		csrc/mod_xmpp_shim.c $(STATICLIB) \
		-Wl,-z,relro,-z,now \
		-o $(OUTPUT_SO)

test:
	$(CARGO) test

install: $(OUTPUT_SO)
	install -m 0755 $(OUTPUT_SO) $(MODULES_DIR)/mod_xmpp.so

clean:
	$(CARGO) clean
