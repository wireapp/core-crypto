#-------------------------------------------------------------------------------
# Documentation targets
#-------------------------------------------------------------------------------

# Rust generic docs
$(STAMPS)/docs-rust-generic: $(WORKSPACE_RUST_SOURCES)
	cargo doc --no-deps
	$(TOUCH_STAMP)

.PHONY: docs-rust-generic
docs-rust-generic: $(STAMPS)/docs-rust-generic ## Generate Rust docs for the host platform's default target ("generic")

# Rust WASM docs
$(STAMPS)/docs-rust-wasm: $(WORKSPACE_RUST_SOURCES)
	cargo doc --no-deps --target=wasm32-unknown-unknown --features core-crypto-ffi/wasm
	$(TOUCH_STAMP)

.PHONY: docs-rust-wasm
docs-rust-wasm: $(STAMPS)/docs-rust-wasm ## Generate Rust docs for wasm32-unknown-unknown

# Kotlin docs
KOTLIN_SOURCES := $(shell $(FD) --type f --extension kt . crypto-ffi/bindings/shared/src/commonMain/kotlin | LC_ALL=C sort)

docs-kotlin-deps := $(UNIFFI_JVM_OUTPUT) $(KOTLIN_SOURCES)
$(STAMPS)/docs-kotlin: $(docs-kotlin-deps)
	cd crypto-ffi/bindings && ./gradlew jvm:dokkaGeneratePublicationHtml
	mkdir -p target/kotlin/doc
	cp -R crypto-ffi/bindings/jvm/build/dokka/html target/kotlin/doc
	$(TOUCH_STAMP)

.PHONY: docs-kotlin
docs-kotlin: $(STAMPS)/docs-kotlin ## Generate Kotlin docs

# TypeScript docs via Typedoc
$(STAMPS)/docs-ts: $(BROWSER_OUT) $(TS_NATIVE_OUT)
	cd crypto-ffi/bindings/js/typedoc && \
	bun install && \
	bun typedoc \
		--basePath ../ \
		--displayBasePath ../packages \
		--entryPoints ../packages/browser/src/CoreCrypto.ts \
		--entryPoints ../packages/native/src/CoreCrypto.ts \
		--tsconfig ../tsconfig.typedoc.json \
		--out ../../../../target/typescript/doc \
		--readme none \
		--treatWarningsAsErrors \
		--plugin ../typedoc-ignore-warnings.cjs
	$(TOUCH_STAMP)

.PHONY: docs-ts
docs-ts: $(STAMPS)/docs-ts ## Generate TypeScript docs for the browser

# Swift docs via Jazzy (macOS only)
SWIFT_WRAPPER_SOURCES := $(shell $(FD) --type f --extension swift . $(SWIFT_WRAPPER) | LC_ALL=C sort)

docs-swift-deps := $(IOS_DEVICE) $(IOS_SIMULATOR_ARM) $(UNIFFI_SWIFT_OUTPUT) $(SWIFT_WRAPPER_SOURCES) $(SWIFT_WRAPPER_GENERATED)
$(STAMPS)/docs-swift: $(docs-swift-deps)
	mkdir -p target/swift/doc
	cd crypto-ffi/bindings/swift/WireCoreCrypto && \
	jazzy \
	  --modules WireCoreCrypto,WireCoreCryptoUniffi \
	  --build-tool-arguments -project,WireCoreCrypto.xcodeproj,-scheme,WireCoreCrypto,-configuration,$(XCODE_CONFIG) \
	  -o ../../../../target/swift/doc
	$(TOUCH_STAMP)

.PHONY: docs-swift
docs-swift: $(STAMPS)/docs-swift ## Generate Swift iOS docs (macOS only)

# Group all docs
.PHONY: docs
docs: docs-rust-generic docs-rust-wasm docs-kotlin docs-ts $(if $(filter Darwin,$(UNAME_S)),docs-swift) ## Generate all docs (excluding Swift on non-Darwin platforms)

# Build the CC book using mdbook
.PHONY: cc-book
cc-book: ## Build the CoreCrypto Book
	mdbook build cc-book
