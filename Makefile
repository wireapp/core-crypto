# Makefile: Always run Cargo steps, but only re-run downstream generators when inputs change

.PHONY: help
# Parse the comment starting with a double ## next to a target as the target description
# in the help message
help: ## Show this help message
	@grep -hE '^[a-zA-Z0-9_.-]+:.*?## ' $(MAKEFILE_LIST) | \
		sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-25s\033[0m %s\n", $$1, $$2}'

# Default goal
.DEFAULT_GOAL := local

include make/config.mk
include make/sources.mk
include make/ffi.mk
include make/ios.mk
include make/android.mk
include make/jvm.mk
include make/kmp.mk
include make/ts.mk
include make/interop.mk
include make/docs.mk
include make/fmt.mk

#-------------------------------------------------------------------------------
# Aggregate targets
#-------------------------------------------------------------------------------

.PHONY: ts wasm bindings local all clean
ts: $(BROWSER_OUT) $(TS_NATIVE_OUT) ## Build all TypeScript wrappers
wasm: ts-browser  ## Alias for ts-browser
bindings: bindings-kotlin $(if $(filter Darwin,$(UNAME_S)),bindings-swift) ts ## Generate all bindings
local: bindings ts-fmt ## Generate and format all bindings
all: android wasm jvm $(if $(filter Darwin,$(UNAME_S)),ios) docs ## Generate bindings for all platforms (android, iOS, wasm) and generate docs
clean: ts-clean ## Run cargo clean and the ts-clean target, remove all stamps
	cargo clean
	rm -rf $(STAMPS)

#-------------------------------------------------------------------------------
# Lazy targets
#-------------------------------------------------------------------------------

# Test targets have two run modes controlled by the LAZY_MAKE variable.
#
# DEFAULT (LAZY_MAKE unset) — always re-run:
#   Each phony target deletes its stamp file before delegating to the real
#   stamp target, so Make always sees it as out-of-date and re-runs the tests.
#   This is what CI wants: tests run unconditionally on every invocation.
#
# LAZY (LAZY_MAKE=1) — skip when fresh:
#   The phony targets become simple aliases for their stamp-file counterparts,
#   so Make skips the tests when all prerequisite files are older than the
#   stamp. Useful locally when iterating on non-test code and you are
#   confident the inputs haven't changed.
#
# The real test logic and its prerequisites live in the per-platform sub-makefiles
# as $(STAMPS)/<target> rules (e.g. $(STAMPS)/jvm-test in make/jvm.mk).
LAZY_TARGETS := jvm-test android-test ios-test interop-test \
	ts-browser-test ts-native-test ts-test \
	kmp-jvm-test kmp-jvm-bundle-test kmp-android-test kmp-ios-test kmp-macos-test

ts-browser-test: ## Run browser TypeScript wrapper tests via wdio and bun/wasm. Optionally pass TEST=<test> to filter by test name.
ts-native-test: ## Run native TypeScript wrapper tests via bun/napi. Optionally pass TEST=<test> to filter by test name.
ts-test: ## Run all TypeScript wrapper tests. Optionally pass TEST=<test> to filter by test name.
kmp-jvm-test: ## Run Kotlin multi-platform tests on JVM
kmp-jvm-bundle-test: ## Run the Kotlin multi-platform JVM tests in the bundle kmp-jvm-test-bundle builds
kmp-android-test: ## Run Kotlin multi-platform tests on Android
kmp-ios-test: ## Run Kotlin multi-platform tests on the iOS simulator (macOS only)
kmp-macos-test: ## Run Kotlin multi-platform tests on macOS (macOS only)
jvm-test: ## Run Kotlin tests on JVM
android-test: ## Run Kotlin tests on Android
ios-test: ## Run Swift tests on iOS (macOS only)
interop-test: ## Run e2e interop test

ifeq ($(LAZY_MAKE),)

.PHONY: $(LAZY_TARGETS)
$(LAZY_TARGETS):
	@rm -f $(STAMPS)/$@
	@$(MAKE) $(STAMPS)/$@

else
$(LAZY_TARGETS): %: $(STAMPS)/%

endif
