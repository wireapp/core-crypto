package testutils

import com.wire.crypto.Uuid

/** How Rust displays this UUID. The KMP bindings display it with `asyncToString` instead. */
@Suppress("RedundantSuspendModifier")
suspend fun Uuid.displayed(): String = toString()
