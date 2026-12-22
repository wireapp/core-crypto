# Release Artifacts

Core-Crypto publishes releases to a variety of platforms.

## Typescript

TypeScript releases are published on NPM as separate packages:

- [@wireapp/core-crypto](https://www.npmjs.com/package/@wireapp/core-crypto) for browsers.
- [@wireapp/core-crypto-native](https://www.npmjs.com/package/@wireapp/core-crypto-native) for native javascript
  runtimes.

## Kotlin (JVM / Android / KMP)

Kotlin bindings are published to Wire's Maven repository, <https://maven.wire.com>, in the `com.wire` group:

- `core-crypto-jvm` for the JVM
- `core-crypto-android` for Android
- `core-crypto-kmp` for [Kotlin Multiplatform](#kotlin-multiplatform)

Add the repository to your build:

```kotlin
repositories {
    maven { url = uri("https://maven.wire.com") }
}
```

or, for Maven:

```xml
<repositories>
    <repository>
        <id>wire</id>
        <url>https://maven.wire.com</url>
    </repository>
</repositories>
```

Earlier releases were published to Maven Central, where they remain; keep `mavenCentral()` among your repositories to
resolve them.

### Kotlin Multiplatform

Depend on `core-crypto-kmp` in `commonMain`. Gradle then picks the artifact for each of your targets. Each of them
contains the native library, so nothing else needs to be installed:

| Artifact                            | Format | Supported platforms                                                                 |
| ----------------------------------- | ------ | ----------------------------------------------------------------------------------- |
| `core-crypto-kmp`                   | jar    | none by itself: the common API and references to the artifacts below                |
| `core-crypto-kmp-android`           | AAR    | Android 8.0 (API level 26) and later: arm64-v8a, armeabi-v7a, x86_64                |
| `core-crypto-kmp-jvm`               | jar    | Java 17 and later: macOS on aarch64, Linux on aarch64 and x86_64, Windows on x86_64 |
| `core-crypto-kmp-iosarm64`          | klib   | iOS 16.4 and later                                                                  |
| `core-crypto-kmp-iossimulatorarm64` | klib   | the iOS simulator on Apple silicon                                                  |
| `core-crypto-kmp-macosarm64`        | klib   | Kotlin/Native on macOS on Apple silicon                                             |

## Swift

Swift bindings are published as a pair of `.xcframework.zip` files on the
[Github release](https://github.com/wireapp/core-crypto/releases/latest).

## Rust

We do _not_ publish releases to [crates.io](https://crates.io/). Instead, if you need to include CC as a dependency, add
it via the repo:

```toml
core-crypto = { version = "10.0.0", tag = "v10.0.0", git = "https://github.com/wireapp/core-crypto" }
```
