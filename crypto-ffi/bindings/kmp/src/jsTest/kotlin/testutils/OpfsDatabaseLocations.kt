@file:OptIn(ExperimentalStdlibApi::class)
@file:Suppress("DEPRECATION")

package testutils

/** Names databases, which the keystore keeps in OPFS. */
object OpfsDatabaseLocations : DatabaseLocations {
    override fun new(prefix: String) = DatabaseLocation(prefix + randomIdentifier()) {
        // The test runner starts the browser with a new profile, whose OPFS is empty.
    }

    override fun same(a: String, b: String) = a == b
}

// Top-level properties are initialized lazily, so this one is eager to replace the locations when
// the test module loads, before the first test.
@EagerInitialization
private val useOpfs = run { databaseLocations = OpfsDatabaseLocations }
