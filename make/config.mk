SHELL := /usr/bin/env bash

# Only build in release mode if explicitly requested by
# setting the `RELEASE` variable to any non-empty value, e.g.
#
#   make wasm RELEASE=1
#
# This will also optimize the Wasm binary.
ifeq ($(RELEASE),)
  CARGO_BUILD_ARGS :=
  UBRN_PROFILE := debug
  XCODE_CONFIG := Debug
  GRADLE_BUILD_TYPE := Debug
  RELEASE_MODE := debug
else
  CARGO_BUILD_ARGS := --release
  UBRN_PROFILE := release-small
  XCODE_CONFIG := Release
  GRADLE_BUILD_TYPE := Release
  RELEASE_MODE := release
endif

UBRN_BUILD_ARGS := --profile $(UBRN_PROFILE)

# Has rustc write the static library's linker options next to it, for Kotlin/Native.
# `=`, not `:=`, so that `$(@D)` is the directory of the library being built.
NATIVE_STATIC_LIBS_FLAGS = --print native-static-libs=$(abspath $(@D))/core_crypto_ffi.native-static-libs

NATIVE_CARGO_BUILD_ARGS := $(CARGO_BUILD_ARGS) --features cancellable-transactions
DARWIN_CARGO_BUILD_ARGS := $(CARGO_BUILD_ARGS) --features cancellable-transactions,cross-process-lock

TARGET_DIR := target/$(RELEASE_MODE)

# Detect host platform for NDK and library extensions
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Linux)
  PLATFORM_DIR       := linux-x86_64
  LIBRARY_EXTENSION  := so
else ifeq ($(UNAME_S),Darwin)
  PLATFORM_DIR       := darwin-x86_64
  LIBRARY_EXTENSION  := dylib
else ifneq ($(filter MINGW% MSYS%,$(UNAME_S)),)
  PLATFORM_DIR       := windows-x86_64
  LIBRARY_EXTENSION  := dll
  # fd separates paths with backslashes on Windows, which make doesn't take. MSYS passes `//` on as `/`.
  FD_ARGS            := --path-separator //
else
  $(error Unsupported host platform $(UNAME_S))
endif

FD := fd $(FD_ARGS)

# Make platform-specific LLVM toolchain available to Android builds.
export PATH := $(PATH):$(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/$(PLATFORM_DIR)/bin

# Directory we store timestamps in
STAMPS := .stamps

# We're writing a timestamp into the file because CI relies on file hashes to
# change when the stamp files are updated.
TOUCH_STAMP = @mkdir -p $(STAMPS) && echo "$$(date)" > $@

RUST_STRIP_FLAGS :=
ifeq ($(RELEASE_MODE),release)
RUST_STRIP_FLAGS := -C strip=symbols
endif
