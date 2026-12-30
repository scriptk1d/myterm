# SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
# Copyright (c) 2026 scriptk1d
#
# Standalone Zero-Dependency Multi-Architecture C11 Build System for mydeskd
# (MRLY v1 Public NAT Traversal Relay Hub + MRDP v1 E2EE Controlled Host Agent)
#
# Supports native compilation and 1-command LLVM/Clang (--target=<triple>)
# cross-compilation across Linux (amd64, arm64, armv7, riscv64, mipsel),
# Windows (x86_64 MinGW-w64), and macOS (arm64, x86_64).

CLANG ?= clang
ifeq ($(origin CC),default)
CC := $(shell command -v $(CLANG) >/dev/null 2>&1 && echo $(CLANG) || echo cc)
endif

HAS_CLANG := $(shell command -v $(CLANG) >/dev/null 2>&1 && echo 1 || echo 0)

BUILD_DIR ?= build

PLAT_SRCS := src/mydesk_plat.c \
             src/mydesk_plat_posix.c \
             src/mydesk_plat_win32.c

OS_BACKEND_SRCS := src/mydesk_os_backend.c \
                   src/mydesk_os_backend_linux.c \
                   src/mydesk_os_backend_darwin.c \
                   src/mydesk_os_backend_win32.c \
                   src/mydesk_os_backend_stub.c

HOST_SRCS := src/mydesk_host.c \
             src/mydesk_host_plat_posix.c \
             src/mydesk_host_plat_win32.c

LIB_SRCS := $(PLAT_SRCS) \
            src/mydesk_crypto.c \
            src/mydesk_json.c \
            src/mydesk_relay.c \
            src/mydesk_codec.c \
            $(OS_BACKEND_SRCS) \
            $(HOST_SRCS)

APP_SRCS := $(LIB_SRCS) src/main.c

BASE_CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -Iinclude
SYSROOT ?=
CLANG_LD_FLAGS ?=
USE_LLD ?= 0

ifeq ($(USE_LLD),1)
CLANG_LD_FLAGS += -fuse-ld=lld
endif

ifneq ($(SYSROOT),)
CLANG_SYSROOT_FLAG := --sysroot=$(SYSROOT)
else
CLANG_SYSROOT_FLAG :=
endif

UNAME_S := $(shell uname -s 2>/dev/null || echo Unknown)
ifeq ($(findstring MINGW,$(UNAME_S))$(findstring MSYS,$(UNAME_S))$(findstring CYGWIN,$(UNAME_S)),)
CFLAGS  ?= $(BASE_CFLAGS) -pthread
LDFLAGS ?= -pthread
NATIVE_EXT :=
else
CFLAGS  ?= $(BASE_CFLAGS)
LDFLAGS ?= -lws2_32 -lgdi32 -luser32 -lbcrypt
NATIVE_EXT := .exe
endif

APP_BIN := $(BUILD_DIR)/mydeskd$(NATIVE_EXT)
WIN_LIBS := -lws2_32 -lgdi32 -luser32 -lbcrypt
WIN_CLANG_WARN := -Wno-pragma-pack
MINGW_LIBGCC_DIR := $(shell command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 && dirname "$$(x86_64-w64-mingw32-gcc -print-libgcc-file-name)" 2>/dev/null)
ifneq ($(MINGW_LIBGCC_DIR),)
WIN_CLANG_LD := -L$(MINGW_LIBGCC_DIR)
else
WIN_CLANG_LD :=
endif

.PHONY: all daemon test clean multiarch clang-multiarch gcc-multiarch \
        clang-linux-x86_64 clang-linux-arm64 clang-linux-armv7 \
        clang-linux-riscv64 clang-linux-mipsel clang-windows-x86_64 \
        clang-darwin-arm64 clang-darwin-x86_64 \
        linux-x86_64 linux-arm64 linux-armv7 linux-riscv64 linux-mipsel \
        windows-x86_64 darwin-arm64 darwin-x86_64

all: daemon

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

daemon: $(APP_BIN)

$(APP_BIN): $(APP_SRCS) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(APP_SRCS) -o $(APP_BIN) $(LDFLAGS)

$(BUILD_DIR)/test_crypto_and_plat$(NATIVE_EXT): $(PLAT_SRCS) src/mydesk_crypto.c src/mydesk_json.c tests/test_crypto_and_plat.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(PLAT_SRCS) src/mydesk_crypto.c src/mydesk_json.c tests/test_crypto_and_plat.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_relay$(NATIVE_EXT): $(PLAT_SRCS) src/mydesk_crypto.c src/mydesk_json.c src/mydesk_relay.c tests/test_relay.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(PLAT_SRCS) src/mydesk_crypto.c src/mydesk_json.c src/mydesk_relay.c tests/test_relay.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_track3$(NATIVE_EXT): $(LIB_SRCS) tests/test_track3.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(LIB_SRCS) tests/test_track3.c -o $@ $(LDFLAGS)

test: $(APP_BIN) $(BUILD_DIR)/test_crypto_and_plat$(NATIVE_EXT) $(BUILD_DIR)/test_relay$(NATIVE_EXT) $(BUILD_DIR)/test_track3$(NATIVE_EXT)
	$(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))/test_crypto_and_plat$(NATIVE_EXT)
	$(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))/test_relay$(NATIVE_EXT)
	$(if $(filter /%,$(BUILD_DIR)),$(BUILD_DIR),./$(BUILD_DIR))/test_track3$(NATIVE_EXT)

# ----------------------------------------------------------------------------
# First-Class LLVM / Clang Cross-Compilation Targets (clang --target=<triple>)
# ----------------------------------------------------------------------------

clang-linux-x86_64: | $(BUILD_DIR)
	$(CLANG) --target=x86_64-linux-gnu $(CLANG_SYSROOT_FLAG) $(BASE_CFLAGS) -pthread \
		$(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-amd64 $(CLANG_LD_FLAGS) -pthread

clang-linux-arm64: | $(BUILD_DIR)
	$(CLANG) --target=aarch64-linux-gnu $(CLANG_SYSROOT_FLAG) $(BASE_CFLAGS) -pthread \
		$(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-arm64 $(CLANG_LD_FLAGS) -pthread

clang-linux-armv7: | $(BUILD_DIR)
	$(CLANG) --target=arm-linux-gnueabihf $(CLANG_SYSROOT_FLAG) $(BASE_CFLAGS) -pthread \
		$(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-armv7 $(CLANG_LD_FLAGS) -pthread

clang-linux-riscv64: | $(BUILD_DIR)
	$(CLANG) --target=riscv64-linux-gnu $(CLANG_SYSROOT_FLAG) $(BASE_CFLAGS) -pthread \
		$(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-riscv64 $(CLANG_LD_FLAGS) -pthread

clang-linux-mipsel: | $(BUILD_DIR)
	$(CLANG) --target=mipsel-linux-gnu $(CLANG_SYSROOT_FLAG) $(BASE_CFLAGS) -pthread \
		$(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-mipsel $(CLANG_LD_FLAGS) -pthread

WINDRES ?= $(shell command -v x86_64-w64-mingw32-windres 2>/dev/null || command -v llvm-windres 2>/dev/null)
WIN_RES_OBJ = $(if $(WINDRES),$(BUILD_DIR)/mydeskd_res.o,)

$(BUILD_DIR)/mydeskd_res.o: src/mydeskd.rc src/mydeskd.manifest | $(BUILD_DIR)
	$(WINDRES) -I src src/mydeskd.rc -o $(BUILD_DIR)/mydeskd_res.o

clang-windows-x86_64: $(WIN_RES_OBJ) | $(BUILD_DIR)
	$(CLANG) --target=x86_64-w64-mingw32 $(CLANG_SYSROOT_FLAG) $(BASE_CFLAGS) $(WIN_CLANG_WARN) \
		$(APP_SRCS) $(WIN_RES_OBJ) -o $(BUILD_DIR)/mydeskd-windows-amd64.exe $(WIN_CLANG_LD) $(CLANG_LD_FLAGS) $(WIN_LIBS)

clang-darwin-arm64: | $(BUILD_DIR)
	$(CLANG) --target=arm64-apple-darwin $(CLANG_SYSROOT_FLAG) $(BASE_CFLAGS) -pthread \
		$(APP_SRCS) -o $(BUILD_DIR)/mydeskd-darwin-arm64 $(CLANG_LD_FLAGS) -pthread

clang-darwin-x86_64: | $(BUILD_DIR)
	$(CLANG) --target=x86_64-apple-darwin $(CLANG_SYSROOT_FLAG) $(BASE_CFLAGS) -pthread \
		$(APP_SRCS) -o $(BUILD_DIR)/mydeskd-darwin-amd64 $(CLANG_LD_FLAGS) -pthread

clang-multiarch: clang-linux-x86_64 clang-linux-arm64 clang-linux-armv7 clang-linux-riscv64 clang-linux-mipsel clang-windows-x86_64

# ----------------------------------------------------------------------------
# Fallback GCC Cross-Compilation Targets
# ----------------------------------------------------------------------------

linux-x86_64: | $(BUILD_DIR)
	x86_64-linux-gnu-gcc $(BASE_CFLAGS) -pthread $(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-amd64 -pthread

linux-arm64: | $(BUILD_DIR)
	aarch64-linux-gnu-gcc $(BASE_CFLAGS) -pthread $(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-arm64 -pthread

linux-armv7: | $(BUILD_DIR)
	arm-linux-gnueabihf-gcc $(BASE_CFLAGS) -pthread $(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-armv7 -pthread

linux-riscv64: | $(BUILD_DIR)
	riscv64-linux-gnu-gcc $(BASE_CFLAGS) -pthread $(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-riscv64 -pthread

linux-mipsel: | $(BUILD_DIR)
	mipsel-linux-gnu-gcc $(BASE_CFLAGS) -pthread $(APP_SRCS) -o $(BUILD_DIR)/mydeskd-linux-mipsel -pthread

windows-x86_64: $(WIN_RES_OBJ) | $(BUILD_DIR)
	x86_64-w64-mingw32-gcc $(BASE_CFLAGS) $(APP_SRCS) $(WIN_RES_OBJ) -o $(BUILD_DIR)/mydeskd-windows-amd64.exe $(WIN_LIBS)

darwin-arm64: clang-darwin-arm64
darwin-x86_64: clang-darwin-x86_64

gcc-multiarch: linux-x86_64 linux-arm64 linux-armv7 linux-riscv64 linux-mipsel windows-x86_64

ifeq ($(HAS_CLANG),1)
multiarch: clang-multiarch
else
multiarch: gcc-multiarch
endif

clean:
	rm -rf $(BUILD_DIR)
