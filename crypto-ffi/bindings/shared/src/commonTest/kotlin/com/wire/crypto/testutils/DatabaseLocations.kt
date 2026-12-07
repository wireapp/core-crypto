package testutils

import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem

/** Where a test database lives, and how to delete it once nothing uses it anymore. */
class DatabaseLocation(val path: String, val delete: () -> Unit)

/** Where the tests keep their databases. */
interface DatabaseLocations {
    /** A location no database uses yet, named after [prefix]. */
    fun new(prefix: String): DatabaseLocation

    /** Whether [a] and [b] are the same location, even if they're written differently. */
    fun same(a: String, b: String): Boolean
}

/** Keeps each database in a temporary directory of its own. */
object TempDirectoryLocations : DatabaseLocations {
    override fun new(prefix: String): DatabaseLocation {
        val directory = newTempDirectory(prefix)
        return DatabaseLocation(Path(directory, "keystore").toString()) { deleteRecursively(directory) }
    }

    override fun same(a: String, b: String) = SystemFileSystem.resolve(Path(a)) == SystemFileSystem.resolve(Path(b))
}

/**
 * Where the tests keep their databases.
 *
 * Browsers keep databases in OPFS, which isn't a file system the tests can reach, so the Kotlin/JS
 * tests replace this before they run. It isn't an `expect` declaration because the JVM and Android
 * projects compile these tests as plain Kotlin.
 */
var databaseLocations: DatabaseLocations = TempDirectoryLocations
