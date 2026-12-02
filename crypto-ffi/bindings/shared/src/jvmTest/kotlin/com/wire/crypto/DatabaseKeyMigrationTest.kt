package com.wire.crypto

import kotlinx.coroutines.test.runTest
import testutils.genDatabaseKey
import java.nio.file.Files
import kotlin.io.path.absolutePathString
import kotlin.io.path.createTempDirectory
import kotlin.io.path.div
import kotlin.test.Test

/** Only on the JVM, where the database to migrate is a resource on the classpath. */
class DatabaseKeyMigrationTest {
    @Test
    fun migrating_key_type_to_bytes_works() = runTest {
        val oldKey = "secret"
        val tmpdir = createTempDirectory("cc-test-")
        val path = tmpdir / "db-v10002003.sqlite"
        object {}.javaClass.getResourceAsStream("/db-v10002003.sqlite")!!.use { Files.copy(it, path) }

        val newKey = genDatabaseKey()
        migrateDatabaseKeyTypeToBytes(path.absolutePathString(), oldKey, newKey)
        val db = openDatabase(path.absolutePathString(), newKey)

        CoreCrypto(db).close()
        db.close()

        tmpdir.toFile().deleteRecursively()
    }
}
