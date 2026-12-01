#-------------------------------------------------------------------------------
# interop test
#-------------------------------------------------------------------------------

# We're not building the interop binary in release mode, so it's in `target/debug`.
INTEROP_OUT := target/debug/interop

.PHONY: interop-build
interop-build: $(INTEROP_OUT)  ## Build the interop test binary (in debug mode, ignores any `RELEASE` value)

# The interop binary is the native client in the test, so it links all of
# core-crypto, not only the `interop` crate. Its artifact must be rebuilt
# whenever any of that changes, as well as when the `interop` crate does.
interop-build-deps := $(RUST_SOURCES) $(INTEROP_RS_FILES) $(INTEROP_TS_FILES) $(INTEROP_MANIFEST)

$(INTEROP_OUT): $(interop-build-deps)
	cargo build --bin interop

# The iOS interop app, built for the arm64 simulator so that CI can build it once
# and install it on any simulator.
INTEROP_IOS_APP_DIR := interop/src/clients/InteropClient
INTEROP_IOS_APP := $(INTEROP_IOS_APP_DIR)/Products/Applications/InteropClient.app

# The Xcode projects, sources, assets and settings of the app and of the Swift
# wrapper it links. The test targets, docs and the install script aren't part of
# the app. `Preview Content` only holds assets for Xcode's previews, and its path
# contains a space, which make can't handle in a list of prerequisites.
INTEROP_IOS_APP_SOURCES := $(shell $(FD) --type f \
	--exclude 'Preview Content' --exclude TestHost --exclude WireCoreCryptoTests --exclude '*.docc' --exclude '*.sh' \
	. $(INTEROP_IOS_APP_DIR) crypto-ffi/bindings/swift | LC_ALL=C sort)

# The app links the static library, which is built together with
# `$(IOS_SIMULATOR_ARM)`, so that stands in for it here.
interop-ios-app-deps := $(IOS_SIMULATOR_ARM) $(UNIFFI_SWIFT_OUTPUT) $(SWIFT_WRAPPER_GENERATED) $(INTEROP_IOS_APP_SOURCES)

# `ARCHS=arm64` because we only build the Rust library for the arm64 simulator,
# and a Release build would otherwise try to build an x86_64 slice as well.
$(STAMPS)/interop-ios-app: $(interop-ios-app-deps)
	cd $(INTEROP_IOS_APP_DIR) && xcodebuild \
	  -scheme InteropClient \
	  -configuration $(XCODE_CONFIG) \
	  -sdk iphonesimulator \
	  -destination 'generic/platform=iOS Simulator' \
	  ARCHS=arm64 \
	  build install DSTROOT=./Products
	$(TOUCH_STAMP)

.PHONY: interop-ios-app
interop-ios-app: $(STAMPS)/interop-ios-app ## Build the iOS interop app for the simulator (macOS only)

# The Android interop app. By default it only bundles the library for the
# host's ABI, which is what an emulator on the same machine runs. CI builds it
# on Linux but installs it on an arm64 emulator on macOS, so it sets
# INTEROP_APK_ALL_ABIS to bundle the libraries for every Android ABI instead
# (see `coreCryptoAndroidBuildAllAbis` in `crypto-ffi/bindings/android/build.gradle.kts`).
INTEROP_APK := interop/src/clients/android-interop/build/outputs/apk/$(RELEASE_MODE)/android-interop-$(RELEASE_MODE).apk

ifeq ($(INTEROP_APK_ALL_ABIS),)
INTEROP_APK_LIBS := $(ANDROID_TEST_LIB)
INTEROP_APK_GRADLE_FLAGS :=
else
INTEROP_APK_LIBS := $(ANDROID_ARMv7) $(ANDROID_ARMv8) $(ANDROID_X86)
INTEROP_APK_GRADLE_FLAGS := -DcoreCryptoAndroidBuildAllAbis=true
endif

# Besides the Kotlin sources and Gradle scripts, the app's manifest and the
# Gradle settings, wrappers and version catalogs of both builds.
INTEROP_ANDROID_APP_SOURCES := $(shell $(FD) --type f \
	. interop/src/clients/android-interop interop/src/clients/gradle crypto-ffi/bindings/gradle | LC_ALL=C sort) \
	interop/src/clients/gradle.properties crypto-ffi/bindings/gradle.properties crypto-ffi/bindings/android/gradle.properties

interop-android-app-deps := $(INTEROP_APK_LIBS) $(UNIFFI_ANDROID_OUTPUT) \
	$(KT_FILES) $(KT_GRADLE_FILES) $(INTEROP_ANDROID_APP_SOURCES)

$(INTEROP_APK): $(interop-android-app-deps)
	cd interop/src/clients && \
	./gradlew android-interop:assemble$(GRADLE_BUILD_TYPE) $(INTEROP_APK_GRADLE_FLAGS)

.PHONY: interop-android-app
interop-android-app: $(INTEROP_APK) ## Build the Android interop app. Set INTEROP_APK_ALL_ABIS=1 to bundle every Android ABI, not only the host's.

# The test runs against these. The script installs the apps; it doesn't build
# them.
INTEROP_TEST_ARTIFACTS := $(INTEROP_OUT) $(BROWSER_OUT) $(BROWSER_OUT_DIR)/core_crypto_ffi.wasm $(INTEROP_APK)
ifeq ($(UNAME_S),Darwin)
INTEROP_TEST_ARTIFACTS += $(STAMPS)/interop-ios-app
endif

INTEROP_TEST_SCRIPTS := scripts/run-interop-test.sh scripts/adb-env.sh scripts/start-android-emulator.sh \
	scripts/delete-android-emulator.sh scripts/create-ios-sim-device.sh scripts/delete-ios-sim-device.sh \
	$(INTEROP_IOS_APP_DIR)/install-interop-client.sh

INTEROP_TEST_RUN := INTEROP_APK="$(abspath $(INTEROP_APK))" INTEROP_IOS_APP="$(abspath $(INTEROP_IOS_APP))" \
	$(SHELL) scripts/run-interop-test.sh

# Locally, `make interop-test` builds whatever the test needs, then runs it.
interop-test-deps := $(INTEROP_TEST_ARTIFACTS)

$(STAMPS)/interop-test: $(interop-test-deps)
	$(INTEROP_TEST_RUN)
	$(TOUCH_STAMP)

# CI downloads everything the test needs instead, and has neither the inputs nor
# the toolchains to build any of it. This target has no prerequisites, so make
# never looks at how they would be built. Its prerequisites-in-spirit are only
# listed in `interop-test-prebuilt-deps`, so that CI can compute a key from them
# and skip a run whose exact inputs have passed before.
interop-test-prebuilt-deps := $(INTEROP_TEST_ARTIFACTS) $(INTEROP_TEST_SCRIPTS)

.PHONY: interop-test-prebuilt
interop-test-prebuilt: ## Run the e2e interop test against apps and binaries that are already built, without checking or building them
	$(INTEROP_TEST_RUN)
	@mkdir -p $(STAMPS) && echo "$$(date)" > $(STAMPS)/$@
