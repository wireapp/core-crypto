package testutils

import com.wire.crypto.Uuid

/** How Rust displays this UUID. With `async_delivery`, `toString` is Kotlin's default. */
suspend fun Uuid.displayed(): String = asyncToString()
