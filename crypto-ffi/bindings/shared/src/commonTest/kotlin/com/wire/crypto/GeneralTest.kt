@file:Suppress("ktlint:standard:no-wildcard-imports", "WildcardImport")

package com.wire.crypto

import kotlinx.coroutines.test.runTest
import testutils.MockMlsTransportSuccessProvider
import testutils.databaseLocations
import testutils.displayed
import testutils.genClientId
import testutils.genDatabaseKey
import kotlin.test.*
import kotlin.uuid.Uuid as KotlinUuid

class GeneralTest {
    @Test
    fun uuid_to_string() = runTest {
        val rawUuid = KotlinUuid.random().toString()
        val uuid = Uuid(rawUuid)

        assertEquals(rawUuid, uuid.displayed())
    }

    @Test
    fun get_version() = runTest {
        val version = version()

        assertTrue(version.isNotEmpty())
    }

    @Test
    fun get_build_metadata() = runTest {
        val metadata = buildMetadata()

        assertTrue(metadata.gitDescribe.isNotEmpty())
    }
}

class DatabaseTest {
    suspend fun <T> withDatabase(block: suspend (String, DatabaseKey) -> T): T {
        val location = databaseLocations.new("cc-test-")
        val key = genDatabaseKey()
        return try {
            block(location.path, key)
        } finally {
            location.delete()
        }
    }

    @Test
    fun givenDatabase_getLocation_shouldSucceed() = runTest {
        withDatabase { path, key ->
            val db = Database.open(path, key)
            val location = db.getLocation()
            assertNotNull(location)
            assertTrue(databaseLocations.same(path, location), "expected $path, got $location")
            db.close()
        }
    }

    @Test
    fun givenDatabase_whenUsingSameNameAndKey_thenOpenShouldSucceed() = runTest {
        withDatabase { path, key ->
            val db = Database.open(path, key)
            db.close()

            openDatabase(path, key).close()
        }
    }

    @Test
    fun givenDatabase_whenUsingWrongKey_thenOpenShouldFail() = runTest {
        withDatabase { path, key ->
            val db = Database.open(path, key)

            val key2 = genDatabaseKey()
            val exception = assertFailsWith<CoreCryptoException.Other> { Database.open(path, key2) }
            // On iOS, the start of the file is left unencrypted, and while another connection has
            // the database open, a wrong key only shows when the database is written to.
            val messages = setOf("msg=file is not a database", "msg=attempt to write a readonly database")
            assertContains(messages, exception.message)
            db.close()
        }
    }

    @Test
    fun givenDataSetInATransaction_whenTheDatabaseIsReopened_thenTheDataIsStillThere() = runTest {
        withDatabase { path, key ->
            val data = "persisted".encodeToByteArray()
            val db = openDatabase(path, key)
            val cc = CoreCrypto(db)
            cc.transaction { ctx -> ctx.setData(data) }
            cc.close()
            db.close()

            val reopened = openDatabase(path, key)
            val reopenedCc = CoreCrypto(reopened)
            assertContentEquals(data, reopenedCc.transaction { ctx -> ctx.getData() })
            reopenedCc.close()
            reopened.close()
        }
    }
}

class DatabaseKeyTest {
    @Test
    fun invalid_length() = runTest {
        val exc = assertFailsWith<CoreCryptoException.Other> { DatabaseKey(ByteArray(48)) }
        assertTrue(exc.msg.contains("Invalid database key size, expected 32, got 48"))
    }

    @Test
    fun update_database_key_works() = runTest {
        val location = databaseLocations.new("cc-test-")
        val oldKey = genDatabaseKey()
        val clientId = genClientId()
        val db = openDatabase(location.path, oldKey)
        var cc = CoreCrypto(db)
        val transport = MockMlsTransportSuccessProvider()
        cc.transaction { ctx ->
            ctx.mlsInit(clientId = clientId, transport)
            ctx.addCredential(Credential.basic(CIPHERSUITE_DEFAULT, clientId))
        }
        val credentialRef1 = cc.findCredentials(clientId = clientId).first()
        cc.close()

        val newKey = genDatabaseKey()
        assertNotEquals(oldKey, newKey)

        db.updateKey(newKey)
        cc = CoreCrypto(db)
        cc.transaction { ctx ->
            ctx.mlsInit(clientId = clientId, transport)
        }
        val credentialRef2 = cc.findCredentials(clientId = clientId).first()
        cc.close()
        assertContentEquals(credentialRef1.publicKeyHash(), credentialRef2.publicKeyHash())

        db.close()
        location.delete()
    }
}
