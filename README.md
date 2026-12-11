# Wire CoreCrypto<a name="wire-corecrypto"></a>

[![scheduled](https://github.com/wireapp/core-crypto/actions/workflows/scheduled.yml/badge.svg)](https://github.com/wireapp/core-crypto/actions/workflows/scheduled.yml)
[![benchmarks](https://github.com/wireapp/core-crypto/actions/workflows/benchmarks.yml/badge.svg?branch=main)](https://github.com/wireapp/core-crypto/actions/workflows/benchmarks.yml)
[![🚀 pipeline](https://github.com/wireapp/core-crypto/actions/workflows/pipeline.yml/badge.svg?branch=main)](https://github.com/wireapp/core-crypto/actions/workflows/pipeline.yml)

This repository is part of the source code of Wire. You can find more information at [wire.com](https://wire.com) or by
contacting <opensource@wire.com>.

You can find the published source code at [github.com/wireapp/wire](https://github.com/wireapp/wire).

For licensing information, see the attached LICENSE file and the list of third-party licenses at
[wire.com/legal/licenses/](https://wire.com/legal/licenses/).

No license is granted to the Wire trademark and its associated logos, all of which will continue to be owned exclusively
by Wire Swiss GmbH. Any use of the Wire trademark and/or its associated logos is expressly prohibited without the
express prior written consent of Wire Swiss GmbH.

<!-- mdformat-toc start --slug=github --maxlevel=6 --minlevel=1 -->

- [Wire CoreCrypto](#wire-corecrypto)
  - [Documentation](#documentation)
  - [Building](#building)
    - [General Requirements](#general-requirements)
      - [Pre-commit](#pre-commit)
    - [JVM](#jvm)
    - [Android](#android)
    - [KMP](#kmp)
    - [iOS](#ios)
    - [MacOS](#macos)
    - [Linux](#linux)
    - [Windows](#windows)
    - [WASM](#wasm)
    - [Bindings](#bindings)
  - [Testing](#testing)
    - [Rust Unit/Integration Tests](#rust-unitintegration-tests)
      - [All Cipher Suites](#all-cipher-suites)
      - [Keystore Wasm tests](#keystore-wasm-tests)
    - [Platform-specific tests for WASM/Web](#platform-specific-tests-for-wasmweb)
    - [Platform-specific tests for Kotlin/JVM](#platform-specific-tests-for-kotlinjvm)
    - [Platform-specific tests for Android](#platform-specific-tests-for-android)
    - [Platform-specific tests for KMP](#platform-specific-tests-for-kmp)
    - [Swift/iOS](#swiftios)
    - [Interop](#interop)
    - [End-to-end-identity (E2EI) testing](#end-to-end-identity-e2ei-testing)
      - [Preparing the container runtime environment](#preparing-the-container-runtime-environment)
        - [On Linux with Docker](#on-linux-with-docker)
        - [On Linux with Podman](#on-linux-with-podman)
        - [On macOS with Docker](#on-macos-with-docker)
        - [On macOS with Podman](#on-macos-with-podman)
      - [Choosing the OIDC identity provider](#choosing-the-oidc-identity-provider)
      - [Running all tests at once](#running-all-tests-at-once)
      - [Running specific tests](#running-specific-tests)
      - [Manually invoking tests](#manually-invoking-tests)
  - [Formatting and Linting](#formatting-and-linting)
    - [Requirements](#requirements)
      - [Swift](#swift)
      - [Kotlin](#kotlin)
      - [Markdown](#markdown)
      - [Toml](#toml)
  - [Benchmarks](#benchmarks)
    - [Nightly run](#nightly-run)
    - [FFI Bindings](#ffi-bindings)
      - [JVM](#jvm-1)
      - [Browser](#browser)
      - [TS-Native](#ts-native)
  - [Profiling](#profiling)
  - [Git workflow](#git-workflow)
  - [Publishing](#publishing)
    - [Versioning](#versioning)
    - [Making a new release](#making-a-new-release)
      - [Consider when making a release from a release branch](#consider-when-making-a-release-from-a-release-branch)

<!-- mdformat-toc end -->

## Documentation<a name="documentation"></a>

- [Docs home](https://wireapp.github.io/core-crypto/)
- [Architecture](https://wireapp.github.io/core-crypto/ARCHITECTURE.html)
- [Publish Manually](https://wireapp.github.io/core-crypto/MANUAL_PUBLISH.html)

## Building<a name="building"></a>

### General Requirements<a name="general-requirements"></a>

- rust: <https://rustup.rs/>
- GNU make: <https://www.gnu.org/software/make/> (min version: 4.3)
- nextest: <https://nexte.st/>: `cargo install --locked cargo-nextest`
- Ensure your git is configured to
  [sign commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits)
- fd: <https://github.com/sharkdp/fd>
- yq v4: <https://github.com/mikefarah/yq>. The Python `yq` that some Linux distributions package under the same name
  won't work.

#### Pre-commit<a name="pre-commit"></a>

- Install the [`pre-commit` framework](https://pre-commit.com/)
- Run `pre-commit install` to initialize the pre-commit hooks

### JVM<a name="jvm"></a>

- Install [SDKMAN!](https://sdkman.io/): `curl -s "https://get.sdkman.io" | bash`
- Install Java 25 (Temurin), e.g. `sdk install java 25.0.5-tem`
- Install Kotlin: `sdk install kotlin`

```sh
make jvm       # make the JVM target
make jvm-test  # make and test the JVM target
```

### Android<a name="android"></a>

[Install Android SDK](https://developer.android.com/studio) with the platform for API level 37, which the bindings
compile against, and Build-Tools.

> [!IMPORTANT]
> If you are building on macOS you'll need to setup `$ANDROID_SDK_ROOT` path variable manually:
>
> ```sh
> export ANDROID_SDK_ROOT=~/Android/Sdk
> ```

[Install the Android NDK](https://developer.android.com/studio/projects/install-ndk). Make sure to set the
`ANDROID_NDK_HOME` variable to point to the NDK installation.

Install android rust targets:

```sh
rustup target add x86_64-linux-android aarch64-linux-android armv7-linux-androideabi
```

Build:

```sh
make android
```

### KMP<a name="kmp"></a>

The Kotlin Multiplatform package covers Android, iOS and macOS, and Linux and Windows through its JVM target. It needs
the [JVM](#jvm) and [Android](#android) requirements above: Gradle only includes the KMP module when `ANDROID_HOME` is
set. Building the Apple targets needs macOS with Xcode; elsewhere they're skipped.

```sh
make kmp           # build the package
make kmp-jvm-test  # run the JVM tests
```

make builds the Rust libraries, and [OxiKT](https://oxikt.dev) packages them. Debug builds only need the host's
libraries. Release builds (`RELEASE=1`) need the libraries of every platform the package ships, so they're made in CI,
where each library is built by its own job. The Windows library is cross-compiled with `mingw-w64`, see
[Windows](#windows).

### iOS<a name="ios"></a>

Install Xcode & its command-line tools: [https://developer.apple.com/xcode/](https://developer.apple.com/xcode/).

Install [Sourcery](https://github.com/krzysztofzablocki/sourcery)

```sh
brew install sourcery
```

Install iOS rust targets:

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
```

Build:

```sh
make ios
# Additionally, if you want to export a .XCFramework:
make ios-create-xcframework
```

### MacOS<a name="macos"></a>

Install macOS rust targets:

```sh
rustup target add aarch64-apple-darwin
rustup target add x86_64-apple-darwin  # for make jvm-darwin-x86
```

### Linux<a name="linux"></a>

> [!NOTE]
> If cross-compiling from macOS, you'll need to install
> [https://github.com/messense/homebrew-macos-cross-toolchains](https://github.com/messense/homebrew-macos-cross-toolchains).

Install Linux targets:

```sh
rustup target add x86_64-unknown-linux-gnu
```

### Windows<a name="windows"></a>

The Windows library for the JVM is cross-compiled from macOS or Linux with `mingw-w64`:

```sh
brew install mingw-w64                        # macOS
sudo apt-get install gcc-mingw-w64-x86-64     # Debian, Ubuntu
```

Install Windows targets:

```sh
rustup target add x86_64-pc-windows-gnu
```

Build the JVM Windows lib:

```sh
make jvm-windows
```

### WASM<a name="wasm"></a>

Make sure you have all prerequisites:

- Install the `wasm32-unknown-unknown` toolchain: `rustup target add wasm32-unknown-unknown`

- Install node.js (recommended way is via [Volta](https://volta.sh/))

- Install Bun (follow the instructions on [Bun's website](https://bun.sh/))

- Install chrome via puppeteer for browser tests and benchmarks:

  ```sh
  cd crypto-ffi/bindings/js && bun x puppeteer browsers install chrome-headless-shell
  ```

- Install [wasm-bindgen-cli](https://github.com/wasm-bindgen/wasm-bindgen):

  ```sh
  wasm_bindgen_version="$(
    yq -p toml -o toml -r '.package[] | select(.name == "wasm-bindgen") | .version' Cargo.lock
  )"
  cargo install wasm-bindgen-cli --version $wasm_bindgen_version
  ```

  It is important to ensure that the `wasm-bindgen-cli` version always precisely matches the `wasm-bindgen` version in
  `Cargo.lock` (as shown by `cargo info wasm-bindgen`), because otherwise the wasm tests will not run.

- Install chromedriver

  ```sh
  bunx @puppeteer/browsers install --path ~/bin chrome-headless-shell
  bunx @puppeteer/browsers install --path ~/bin chromedriver
  ```

- Install [binaryen tools](https://github.com/WebAssembly/binaryen#tools):

  ```sh
  td="$(mktemp -d)"
  pushd "$td"
  case "$(uname -s)" in
    Linux)  os=linux ;;
    Darwin) os=macos ;;
    MINGW*|MSYS*|CYGWIN*) os=windows ;;
    *) echo "unsupported OS: $(uname -s)" >&2; exit 1 ;;
  esac

  case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    aarch64|arm64) [[ "$os" == linux ]] && arch=aarch64 || arch=arm64 ;;
    *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
  esac

  version="$(gh release view --repo WebAssembly/binaryen --json tagName --jq .tagName)"

  tarball="binaryen-${version}-${arch}-${os}.tar.gz"
  gh release download --repo webassembly/binaryen --pattern "$tarball" --pattern "${tarball}.sha256"
  sha256sum -c "${tarball}.sha256"
  tar -xzf "$tarball"
  mkdir -p "$HOME/bin"
  cp "binaryen-$version"/bin/* "$HOME/bin/"

  popd
  rm -rf "$td"
  ```

Build:

```sh
make ts       # make the typescript target
make ts-test  # make the typescript target and run tests
```

### Bindings<a name="bindings"></a>

Build bindings for Android, JVM, iOS and WASM

```sh
# builds bindings and targets for the JVM (macOS / Linux)
make jvm

# builds bindings and targets for Android
make android

# builds the Kotlin Multiplatform package
make kmp

# builds iOS framework
make ios-create-xcframework

# builds wasm binary & TS bindings
make ts
```

## Testing<a name="testing"></a>

### Rust Unit/Integration Tests<a name="rust-unitintegration-tests"></a>

```sh
cargo nextest run
```

#### All Cipher Suites<a name="all-cipher-suites"></a>

> [!WARNING]
> This takes quite a while.

```sh
cargo nextest run --features test-all-cipher
```

#### Keystore Wasm tests<a name="keystore-wasm-tests"></a>

Sometimes for the Keystore it is valuable to run Rust unit/integration tests on the WASM target.

- Ensure you are set up to [build wasm](#wasm)
- Install `wasm-pack`: `cargo install wasm-pack`.

Then, just use `wasm-pack` to run the tests:

```sh
wasm-pack test --headless --chrome -- ./keystore --locked
```

Run tests containing the word _proteus_, additionally enabling the feature `proteus-keystore`:

```sh
wasm-pack test --headless --chrome -- ./keystore --locked --features proteus-keystore -- proteus
```

Unfortunately it appears that nextest doesn't work well with the wasm runner, so we're stuck with the basic test runner.

### Platform-specific tests for WASM/Web<a name="platform-specific-tests-for-wasmweb"></a>

```sh
make ts-test
```

Note the `CC_TEST_LOG_LEVEL` environment variable. At 1 it emits browser console logs; at 2 it also emits CoreCrypto
logs.

### Platform-specific tests for Kotlin/JVM<a name="platform-specific-tests-for-kotlinjvm"></a>

```sh
make jvm-test
```

### Platform-specific tests for Android<a name="platform-specific-tests-for-android"></a>

```sh
make android-test
```

### Platform-specific tests for KMP<a name="platform-specific-tests-for-kmp"></a>

```sh
make kmp-jvm-test
```

### Swift/iOS<a name="swiftios"></a>

Currently works on macOS only.

```sh
make ios-test
```

### Interop<a name="interop"></a>

1. Make sure you've successfully run each platform-specific test suite that is supported on your machine, since the
   setup required for this test is a superset of the requirements for each platform.
1. Install Chrome and `chromedriver`
1. `make interop-test`

### End-to-end-identity (E2EI) testing<a name="end-to-end-identity-e2ei-testing"></a>

#### Preparing the container runtime environment<a name="preparing-the-container-runtime-environment"></a>

Some tests require a working container runtime, so make sure to prepare one before running all tests. Platform-specific
instructions follow below.

##### On Linux with Docker<a name="on-linux-with-docker"></a>

Make sure to start the Docker service if it is not already running:

```sh
systemctl start docker.service
```

##### On Linux with Podman<a name="on-linux-with-podman"></a>

```sh
# start socket activation, which will cause Podman to start once
# anything connects to the socket:
systemctl --user start podman.socket

# check that socket activation works
podman version

# if the above didn't work, depending on the distribution and installed packages,
# it may be necessary to configure the DOCKER_HOST variable to point to Podman's socket
export DOCKER_HOST=unix:///run/user/$UID/podman/podman.sock
```

##### On macOS with Docker<a name="on-macos-with-docker"></a>

Note: Docker under macOS requires Docker Desktop, which must run as a GUI application.

```sh
# install docker and docker-desktop
brew install docker docker-desktop

# start the Docker daemon by launching docker-desktop as a GUI application

# check if everything went fine
docker version
```

##### On macOS with Podman<a name="on-macos-with-podman"></a>

```sh
# install Podman
brew install podman

# install podman-mac-helper
sudo podman-mac-helper install

# create new VM based on machine-os:5.5; note that we're explicitly specifying
# an older image version because the newest one seems to be broken
podman machine init --image docker://quay.io/podman/machine-os:5.5

# start the machine
podman machine start

# if everything went well, this should print server version `5.5.x`
podman version

# symlink docker to podman (test scripts and code assume existence
# of the `docker` command)
ln -s /opt/homebrew/bin/podman /opt/homebrew/bin/docker
```

#### Choosing the OIDC identity provider<a name="choosing-the-oidc-identity-provider"></a>

Choose the OIDC identity provider to use in tests by setting the `TEST_IDP` variable:

```sh
# use Keycloak
export TEST_IDP=keycloak

# or Authelia
export TEST_IDP=authelia
```

#### Running all tests at once<a name="running-all-tests-at-once"></a>

Simply execute the `run-e2ei-tests.sh` script:

```sh
bash scripts/run-e2ei-tests.sh
```

The script will take care of cleaning up processes and containers that are started during tests.

#### Running specific tests<a name="running-specific-tests"></a>

`run-e2ei-tests.sh` forwards its arguments to `cargo nextest`, which can be used to run a specific test, or any subset
of tests, e.g.

```sh
bash scripts/run-e2ei-tests.sh alg::p256
```

#### Manually invoking tests<a name="manually-invoking-tests"></a>

First, you need to start `test-wire-server`:

```sh
$ cargo run --locked --bin test-wire-server
[...]
127.0.0.1:20530
```

Note the IP and port printed by `test-wire-server` and export that as `TEST_WIRE_SERVER_ADDR`:

```sh
export TEST_WIRE_SERVER_ADDR=127.0.0.1:20530
```

Now that the environment is ready, you can run a specific test, or any subset of tests, e.g.

```sh
cargo nextest run --locked --ignore-default-filter -p wire-e2e-identity alg::p256
```

Once you are done with testing, terminate the IdP container that has been started:

```sh
# if you're using Keycloak
docker kill keycloak && docker rm keycloak

# if you're using Authelia
docker kill authelia.local && docker rm authelia.local
```

as well as the `test-wire-server` instance.

## Formatting and Linting<a name="formatting-and-linting"></a>

For all languages we provide make rules for formatting and checking.

- `make fmt`
  - `make rust-fmt`
  - `make swift-fmt`
  - `make kotlin-fmt`
  - `make ts-fmt`
- `make check`
  - `make rust-check`
  - `make swift-check`
  - `make kotlin-check`
  - `make ts-check`

### Requirements<a name="requirements"></a>

#### Swift<a name="swift"></a>

We're using [swift-format](https://github.com/swiftlang/swift-format) to format swift files and use
[swiftlint](https://github.com/realm/SwiftLint) for linting.

#### Kotlin<a name="kotlin"></a>

We're using [ktlint](https://github.com/pinterest/ktlint) to format and lint kotlin files.

#### Markdown<a name="markdown"></a>

We're using `mdformat` for consistent formatting of our markdown files. Install it with the following extensions

- `mdformat-gfm`
- `mdformat-frontmatter`
- `mdformat-footnote`
- `mdformat-gfm-alerts`
- `mdformat-toc`

#### Toml<a name="toml"></a>

We're using [taplo](https://taplo.tamasfe.dev/) to format .toml files.

## Benchmarks<a name="benchmarks"></a>

### Nightly run<a name="nightly-run"></a>

Every night we run benchmarks on the `main` branch and publish the results on the
[CoreCrypto Benchmarks dashboard](https://grafana.nexus.zinfra.io/d/ja65pzb/corecrypto-benchmarks) (restricted read
access).

### FFI Bindings<a name="ffi-bindings"></a>

There are benchmarks for jvm, browser, and ts-native bindings run via the corresponding make rule. You can filter
Benchmarks by setting `BENCH`.

#### JVM<a name="jvm-1"></a>

```sh
make jvm-bench
```

#### Browser<a name="browser"></a>

```sh
make ts-browser-bench
```

#### TS-Native<a name="ts-native"></a>

```sh
make ts-native-bench
```

## Profiling<a name="profiling"></a>

We can attach a profiler to the JVM benchmarks. We provide configuration for async-profiler via make.

Install [async-profiler](https://github.com/async-profiler/async-profiler)

Set `ASYNC_PROFILER_LIB` to the `.so` or `.dylib` file of the installation, e.g. :
`export ASYNC_PROFILER_LIB=<install-path>/async-profiler/4.3/lib/libasyncProfiler.dylib`

You can then create flamegraphs for any jvm benchmarks using:

```sh
make jvm-bench PROFILE=1
```

Results are saved to `core-crypto/crypto-ffi/bindings/jvm/build/reports/async`.

## Git workflow<a name="git-workflow"></a>

- The `main` branch is used as the everyday development branch.
- No merge commits. Always rebase on top of `main`.
- Release branches are named `release/<series>`, e.g. `release/1.x`, `release/2.x`.
- Release branches contain fixes relevant to their specific release series and are never merged to `main`.
- Release branches always branch off their first major release tag. For example, the output of
  `git merge-base main release/2.x` must be a commit pointed to by tag `v2.0.0`.
- Release branches are created lazily, that is, only when the first fix needs to be applied and released for a specific
  release series.
- Use [conventional commits](https://www.conventionalcommits.org/en/v1.0.0/).
- If there is a JIRA ticket related to the change, you should mention it in either the PR title or the commit(s), with
  the following format: `[TICKET_ID]`.
- Sign your [commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits)
  and [tags](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-tags).
- Remove branches from the remote once you don't need them anymore.

## Publishing<a name="publishing"></a>

### Versioning<a name="versioning"></a>

The versioning scheme used is [SemVer AKA Semantic Versioning](https://semver.org).

### Making a new release<a name="making-a-new-release"></a>

1. Run `./scripts/prerelease.sh $major_version` to determine whether we can release from `main` or a release branch.

- If necessary, [cherry-pick the required PRs](https://github.com/134130/gh-cherry-pick#installation) onto the relevant
  release branch:

  ```sh
  gh cherry-pick "$pr_number"
  ```

1. Make a branch based on `main` or the relevant release branch to prepare for release
   (`git checkout -b prepare-release/X.Y.Z`)

1. Adjust the release notes of the cc-book. Rename the *Unreleased* section to the current release title and summarize
   highlights of the release in the first paragraph:

   ```markdown
   ### v1.0.2 - 2024-08-16

   - foo
   - bar
   - baz
   ```

1. In [index.md](docs/index.md), copy the commented-out table row template and paste to the appropriate place in the
   table, ordering by version number, descending. Replace its occurrences of `x.x.x` with `X.Y.Z`. If this is the first
   release of a new major version, also add it to the list of book editions.

1. Commit your changes and retain the commit hash for later.

1. Run `sh scripts/update-versions.sh X.Y.Z` to update the versions of

   - all workspace member crates
   - `package.json`
   - `crypto-ffi/bindings/gradle.properties` Make sure the result of the script run is correct.

1. Commit these changes separately.

1. Make sure the changes look reasonable and complete; you can use the previous release as a reference

1. Push your `prepare-release/X.Y.Z` branch and create a PR for it. Ensure you target the correct branch!

1. Get it reviewed and merged

1. Pull the current state of the release branch

1. Create the release tag: `git tag -s vX.Y.Z`

1. Push the new tag: `git push origin tag vX.Y.Z`

1. Create a new release on github, copying the release notes

1. If your release was based on a release branch and not `main`:

   1. Check out a new branch based on the head of `main`

   1. Cherry-pick in the docs commit you made earlier.

   1. Get this PR approved and merged.

1. Voilà!

#### Consider when making a release from a release branch<a name="consider-when-making-a-release-from-a-release-branch"></a>

1. Isolate the changes to [index.md](docs/index.md) and [release notes](cc-book/src/release_notes.md) from the release
   commit itself
1. After the release is finished, cherry-pick the changes to [index.md](docs/index.md) and
   [release notes](cc-book/src/release_notes.md) and get them into `main`
